//! Local MCP blast-radius audit (`guestpass audit`).
//!
//! Scans local MCP client configurations (Claude Code, Claude Desktop, Cursor,
//! Windsurf, and project `.mcp.json`), flags plaintext credentials and broad
//! filesystem paths without ever printing secret values, optionally probes
//! owner-configured stdio MCP servers for their exposed tools, and reports
//! mutating tools reachable without approval.

use anyhow::{Context, Result};
use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Semaphore;

const MAX_CONFIG_BYTES: u64 = 512 * 1024;
const MAX_PROBE_BYTES: usize = 1024 * 1024;
const PROBE_CONCURRENCY: usize = 4;

#[derive(Args, Clone, Debug)]
pub struct Audit {
    /// Scan one or more specific MCP config files instead of default client locations.
    #[arg(long = "config", value_name = "PATH")]
    pub configs: Vec<PathBuf>,
    /// Project directory whose `.mcp.json` should also be checked.
    #[arg(long = "dir", value_name = "PATH", default_value = ".")]
    pub dir: PathBuf,
    /// Static config scan only; do not spawn stdio MCP servers to list tools.
    #[arg(long)]
    pub no_probe: bool,
    /// Also probe stdio servers declared in checkout-controlled `./.mcp.json`.
    /// Off by default so auditing an untrusted repository never runs its commands.
    #[arg(long)]
    pub probe_project: bool,
    /// Maximum seconds to wait when probing each stdio MCP server.
    #[arg(long = "probe-timeout", value_name = "SECONDS", default_value_t = 6)]
    pub probe_timeout: u64,
    /// Print the audit report as JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub scanned_configs: Vec<String>,
    pub servers: Vec<ServerAudit>,
    pub scoped_via_guestpass: usize,
    pub host_credential_paths: Vec<String>,
    pub summary: AuditSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditSummary {
    pub total_servers: usize,
    pub probed_servers: usize,
    pub total_tools: usize,
    pub mutating_tools: usize,
    pub plaintext_credentials: usize,
    pub broad_paths: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerAudit {
    pub name: String,
    pub source: String,
    pub config_path: String,
    pub transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    pub probe_status: ProbeStatus,
    pub total_tools: usize,
    pub mutating_tools: Vec<String>,
    pub readonly_tools: Vec<String>,
    pub credential_findings: Vec<String>,
    pub broad_path_findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProbeStatus {
    Probed,
    Skipped { reason: String },
    Failed { error: String },
}

#[derive(Debug, Clone)]
struct DiscoveredServer {
    name: String,
    source: String,
    config_path: PathBuf,
    owner_controlled: bool,
    command: Option<String>,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    url: Option<String>,
    headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub(super) struct ProbedTool {
    pub name: String,
    pub mutating: bool,
}

pub async fn run(args: Audit) -> Result<()> {
    let home = super::trust::home_dir()?;
    let cwd = if args.dir.is_absolute() {
        args.dir.clone()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(&args.dir)
    };
    let report = run_audit(&args, &home, &cwd).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_report(&report, &home));
    }
    Ok(())
}

pub(crate) async fn run_audit(args: &Audit, home: &Path, cwd: &Path) -> Result<AuditReport> {
    let (scanned_configs, discovered, scoped_via_guestpass) = discover_servers(args, home, cwd)?;

    let semaphore = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
    let timeout = Duration::from_secs(args.probe_timeout.clamp(1, 60));
    let home_arc = Arc::new(home.to_path_buf());

    let mut handles = Vec::with_capacity(discovered.len());
    for (idx, srv) in discovered.into_iter().enumerate() {
        let sem = Arc::clone(&semaphore);
        let home_clone = Arc::clone(&home_arc);
        let no_probe = args.no_probe;
        let probe_project = args.probe_project;
        handles.push(tokio::spawn(async move {
            let credential_findings = find_plaintext_credentials(&srv);
            let broad_path_findings = find_broad_paths(&srv.args, &home_clone);
            let transport = if srv.command.is_some() {
                "stdio".to_string()
            } else {
                "http".to_string()
            };

            let (probe_status, tools) = if no_probe {
                (
                    ProbeStatus::Skipped {
                        reason: "disabled by --no-probe".into(),
                    },
                    Vec::new(),
                )
            } else if !srv.owner_controlled && !probe_project {
                (
                    ProbeStatus::Skipped {
                        reason: "project .mcp.json (pass --probe-project to inspect tools)".into(),
                    },
                    Vec::new(),
                )
            } else if let Some(cmd) = &srv.command {
                let _permit = sem.acquire_owned().await.ok();
                match probe_stdio_tools(cmd, &srv.args, &srv.env, timeout).await {
                    Ok(listed) => (ProbeStatus::Probed, listed),
                    Err(err) => (
                        ProbeStatus::Failed {
                            error: err.to_string(),
                        },
                        Vec::new(),
                    ),
                }
            } else {
                (
                    ProbeStatus::Skipped {
                        reason: "remote HTTP MCP server".into(),
                    },
                    Vec::new(),
                )
            };

            let mut mutating_tools = Vec::new();
            let mut readonly_tools = Vec::new();
            for tool in tools {
                if tool.mutating {
                    mutating_tools.push(tool.name);
                } else {
                    readonly_tools.push(tool.name);
                }
            }
            mutating_tools.sort();
            readonly_tools.sort();
            let total_tools = mutating_tools.len() + readonly_tools.len();

            let redacted_args: Vec<String> = srv
                .args
                .iter()
                .map(|a| {
                    if is_plain_filesystem_path(a) {
                        a.clone()
                    } else {
                        guestpass_tools::redact::redact(a).text
                    }
                })
                .collect();

            (
                idx,
                ServerAudit {
                    name: srv.name,
                    source: srv.source,
                    config_path: display_path(&srv.config_path, &home_clone),
                    transport,
                    command: srv.command,
                    args: redacted_args,
                    probe_status,
                    total_tools,
                    mutating_tools,
                    readonly_tools,
                    credential_findings,
                    broad_path_findings,
                },
            )
        }));
    }

    let mut ordered = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(item) = handle.await {
            ordered.push(item);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    let servers: Vec<ServerAudit> = ordered.into_iter().map(|(_, s)| s).collect();

    let host_credential_paths = detect_host_credential_paths(home, cwd);

    let summary = AuditSummary {
        total_servers: servers.len(),
        probed_servers: servers
            .iter()
            .filter(|s| matches!(s.probe_status, ProbeStatus::Probed))
            .count(),
        total_tools: servers.iter().map(|s| s.total_tools).sum(),
        mutating_tools: servers.iter().map(|s| s.mutating_tools.len()).sum(),
        plaintext_credentials: servers.iter().map(|s| s.credential_findings.len()).sum(),
        broad_paths: servers.iter().map(|s| s.broad_path_findings.len()).sum(),
    };

    Ok(AuditReport {
        scanned_configs: scanned_configs
            .into_iter()
            .map(|p| display_path(&p, home))
            .collect(),
        servers,
        scoped_via_guestpass,
        host_credential_paths,
        summary,
    })
}

fn discover_servers(
    args: &Audit,
    home: &Path,
    cwd: &Path,
) -> Result<(Vec<PathBuf>, Vec<DiscoveredServer>, usize)> {
    let mut sources: Vec<(String, PathBuf, bool)> = Vec::new();
    if !args.configs.is_empty() {
        for cfg in &args.configs {
            let path = if cfg.is_absolute() {
                cfg.clone()
            } else {
                cwd.join(cfg)
            };
            let label = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config")
                .to_string();
            sources.push((label, path, true));
        }
    } else {
        sources.push(("Claude Code".into(), home.join(".claude.json"), true));
        sources.push((
            "Claude Desktop".into(),
            home.join("Library/Application Support/Claude/claude_desktop_config.json"),
            true,
        ));
        sources.push((
            "Claude Desktop".into(),
            home.join(".config/Claude/claude_desktop_config.json"),
            true,
        ));
        sources.push(("Cursor".into(), home.join(".cursor/mcp.json"), true));
        sources.push((
            "Windsurf".into(),
            home.join(".codeium/windsurf/mcp_config.json"),
            true,
        ));
        sources.push(("project .mcp.json".into(), cwd.join(".mcp.json"), false));
    }

    let mut scanned_configs = Vec::new();
    let mut discovered = Vec::new();
    let mut seen = BTreeSet::new();
    let mut scoped_via_guestpass = 0usize;

    for (source_label, path, owner_controlled) in sources {
        let bytes = if owner_controlled {
            match read_bounded_file(&path, false) {
                Some(b) => b,
                None => continue,
            }
        } else {
            match read_bounded_file(&path, true) {
                Some(b) => b,
                None => continue,
            }
        };
        let Ok(doc) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        scanned_configs.push(path.clone());

        if let Some(servers) = doc.get("mcpServers").and_then(Value::as_object) {
            collect_server_map(
                servers,
                &source_label,
                &path,
                owner_controlled,
                &mut seen,
                &mut discovered,
                &mut scoped_via_guestpass,
            );
        }

        // Claude Code also stores per-project MCP configs under `projects.<dir>.mcpServers`.
        if let Some(projects) = doc.get("projects").and_then(Value::as_object) {
            for (proj_path, proj_val) in projects {
                let Some(servers) = proj_val.get("mcpServers").and_then(Value::as_object) else {
                    continue;
                };
                if servers.is_empty() {
                    continue;
                }
                let folder = Path::new(proj_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(proj_path.as_str());
                let label = format!("{source_label} ({folder})");
                collect_server_map(
                    servers,
                    &label,
                    &path,
                    owner_controlled,
                    &mut seen,
                    &mut discovered,
                    &mut scoped_via_guestpass,
                );
            }
        }
    }

    Ok((scanned_configs, discovered, scoped_via_guestpass))
}

fn collect_server_map(
    servers: &serde_json::Map<String, Value>,
    source_label: &str,
    config_path: &Path,
    owner_controlled: bool,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<DiscoveredServer>,
    scoped_via_guestpass: &mut usize,
) {
    for (name, cfg) in servers {
        let Some(obj) = cfg.as_object() else {
            continue;
        };
        let command = obj
            .get("command")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let url = obj
            .get("url")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        if command.is_none() && url.is_none() {
            continue;
        }
        let args: Vec<String> = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        if name == "guestpass"
            || command.as_deref().is_some_and(|c| {
                Path::new(c).file_name().and_then(|n| n.to_str()) == Some("guestpass")
            })
        {
            *scoped_via_guestpass += 1;
            continue;
        }

        if !seen.insert((source_label.to_string(), name.clone())) {
            continue;
        }

        let env: BTreeMap<String, String> = obj
            .get("env")
            .and_then(Value::as_object)
            .map(|map| {
                map.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();

        let headers: BTreeMap<String, String> = obj
            .get("headers")
            .and_then(Value::as_object)
            .map(|map| {
                map.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();

        out.push(DiscoveredServer {
            name: name.clone(),
            source: source_label.to_string(),
            config_path: config_path.to_path_buf(),
            owner_controlled,
            command,
            args,
            env,
            url,
            headers,
        });
    }
}

/// Reads a bounded regular file. When `refuse_symlink` is true (used for
/// checkout-controlled `.mcp.json`), refuses symlinks and FIFOs via `O_NOFOLLOW | O_NONBLOCK`.
fn read_bounded_file(path: &Path, refuse_symlink: bool) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
    if refuse_symlink {
        flags |= libc::O_NOFOLLOW;
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    let mut limited = file.by_ref().take(MAX_CONFIG_BYTES + 1);
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_CONFIG_BYTES {
        return None;
    }
    Some(buf)
}

fn is_env_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty()
        || (trimmed.starts_with("${") && trimmed.ends_with('}'))
        || (trimmed.starts_with('$')
            && trimmed.len() > 1
            && trimmed[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

fn is_secret_key_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "PASSWORD",
        "PASSWD",
        "PGPASSWORD",
        "AUTH",
        "CREDENTIAL",
        "DATABASE_URL",
        "POSTGRES_URL",
        "CONNECTION_STRING",
        "DSN",
        "COOKIE",
        "BEARER",
        "SIGNING_KEY",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn is_plain_filesystem_path(arg: &str) -> bool {
    (arg.starts_with('/')
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg.starts_with("~/"))
        && !arg.contains("://")
        && !arg.contains('=')
}

fn find_plaintext_credentials(srv: &DiscoveredServer) -> Vec<String> {
    let mut findings = Vec::new();
    for (k, v) in &srv.env {
        if is_env_placeholder(v) {
            continue;
        }
        if is_secret_key_name(k) || guestpass_tools::redact::redact(v).count > 0 {
            findings.push(format!("plaintext env {k}"));
        }
    }
    for (k, v) in &srv.headers {
        if is_env_placeholder(v) {
            continue;
        }
        let lower = k.to_ascii_lowercase();
        if lower == "authorization"
            || lower.contains("api-key")
            || lower.contains("token")
            || lower.contains("secret")
            || lower == "cookie"
            || guestpass_tools::redact::redact(v).count > 0
        {
            findings.push(format!("plaintext header {k}"));
        }
    }
    if let Some(url) = &srv.url
        && guestpass_tools::redact::redact(url).count > 0
    {
        findings.push("embedded credential in url".into());
    }
    for (i, arg) in srv.args.iter().enumerate() {
        if is_env_placeholder(arg) || is_plain_filesystem_path(arg) {
            continue;
        }
        if guestpass_tools::redact::redact(arg).count > 0 {
            findings.push(format!("embedded credential in arg #{}", i + 1));
        }
    }
    findings
}

fn find_broad_paths(args: &[String], home: &Path) -> Vec<String> {
    let home_str = home.to_string_lossy();
    let home_trimmed = home_str.trim_end_matches('/');
    let mut findings = Vec::new();
    for arg in args {
        let trimmed = arg.trim_end_matches('/');
        if arg == "/" {
            findings.push("root filesystem `/` in args".into());
        } else if trimmed == "~"
            || trimmed == "$HOME"
            || (!home_trimmed.is_empty() && trimmed == home_trimmed)
        {
            findings.push("entire home directory in args (reaches ~/.ssh, ~/.aws, etc.)".into());
        }
    }
    findings
}

fn detect_host_credential_paths(home: &Path, cwd: &Path) -> Vec<String> {
    let candidates: [(&str, PathBuf); 9] = [
        ("~/.ssh", home.join(".ssh")),
        ("~/.aws", home.join(".aws")),
        ("~/.kube", home.join(".kube")),
        ("~/.config/gh", home.join(".config/gh")),
        ("~/.docker/config.json", home.join(".docker/config.json")),
        ("~/.npmrc", home.join(".npmrc")),
        ("~/.pypirc", home.join(".pypirc")),
        ("~/.netrc", home.join(".netrc")),
        ("./.env", cwd.join(".env")),
    ];
    candidates
        .into_iter()
        .filter(|(_, p)| p.exists())
        .map(|(label, _)| label.to_string())
        .collect()
}

/// Classifies whether an MCP tool is likely mutating or high-impact, using
/// standard MCP tool annotations first and word-boundary verb heuristics second.
pub(super) fn is_mutating_tool(name: &str, annotations: Option<&Value>) -> bool {
    if let Some(ann) = annotations.and_then(Value::as_object) {
        if ann.get("destructiveHint").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        if let Some(read_only) = ann.get("readOnlyHint").and_then(Value::as_bool) {
            return !read_only;
        }
    }
    let tokens = split_identifier_tokens(name);
    const MUTATING_VERBS: &[&str] = &[
        "write",
        "create",
        "delete",
        "remove",
        "rm",
        "drop",
        "update",
        "edit",
        "patch",
        "put",
        "post",
        "send",
        "exec",
        "execute",
        "run",
        "shell",
        "bash",
        "eval",
        "push",
        "merge",
        "commit",
        "comment",
        "publish",
        "deploy",
        "kill",
        "stop",
        "restart",
        "set",
        "insert",
        "alter",
        "grant",
        "revoke",
        "approve",
        "transfer",
        "charge",
        "refund",
        "modify",
        "move",
        "mv",
        "rename",
        "mkdir",
        "chmod",
        "chown",
        "apply",
        "scale",
        "rollback",
        "terminate",
        "trigger",
        "close",
        "reopen",
        "assign",
        "invite",
        "fork",
        "upload",
        "append",
        "replace",
        "truncate",
        "clear",
        "reset",
        "destroy",
        "install",
        "uninstall",
        "add",
    ];
    tokens
        .iter()
        .any(|tok| MUTATING_VERBS.contains(&tok.as_str()))
}

fn split_identifier_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower && !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            current.push(ch.to_ascii_lowercase());
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_lower = false;
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

async fn probe_stdio_tools(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<Vec<ProbedTool>> {
    let mut cmd = Command::new(command);
    cmd.args(args)
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to launch `{command}`"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("stdin unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("stdout unavailable"))?;

    let exchange = async {
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "guestpass-audit", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        let mut init_line = serde_json::to_string(&init)?;
        init_line.push('\n');
        stdin.write_all(init_line.as_bytes()).await?;
        stdin.flush().await?;

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut total_bytes = 0usize;
        let mut initialized = false;

        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                anyhow::bail!("server closed before listing tools");
            }
            total_bytes += n;
            if total_bytes > MAX_PROBE_BYTES {
                anyhow::bail!("response exceeded 1 MiB limit");
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let id = msg.get("id").and_then(Value::as_i64);
            if id == Some(1) && !initialized {
                if msg.get("error").is_some() || !msg.get("result").is_some_and(Value::is_object) {
                    anyhow::bail!("MCP initialize failed");
                }
                initialized = true;
                let notif = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
                let list =
                    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n";
                stdin.write_all(notif.as_bytes()).await?;
                stdin.write_all(list.as_bytes()).await?;
                stdin.flush().await?;
            } else if id == Some(2) && initialized {
                let tools = msg
                    .get("result")
                    .and_then(|r| r.get("tools"))
                    .and_then(Value::as_array)
                    .ok_or_else(|| anyhow::anyhow!("MCP tools/list failed"))?;
                let mut out = Vec::with_capacity(tools.len());
                for t in tools {
                    let Some(name) = t.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let mutating = is_mutating_tool(name, t.get("annotations"));
                    out.push(ProbedTool {
                        name: name.to_string(),
                        mutating,
                    });
                }
                return Ok(out);
            }
        }
    };

    let result = tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("timed out after {}s", timeout.as_secs()))?;
    let _ = child.kill().await;
    let _ = child.wait().await;
    result
}

fn display_path(path: &Path, home: &Path) -> String {
    if let Ok(rest) = path.strip_prefix(home) {
        if rest.as_os_str().is_empty() {
            "~".into()
        } else {
            format!("~/{}", rest.display())
        }
    } else {
        path.display().to_string()
    }
}

pub(crate) fn render_report(report: &AuditReport, _home: &Path) -> String {
    use std::fmt::Write;
    let mut out = String::new();

    if report.servers.is_empty() {
        let _ = writeln!(out, "Local MCP exposure audit");
        let _ = writeln!(out);
        if report.scoped_via_guestpass > 0 {
            let _ = writeln!(
                out,
                "  No unscoped MCP servers found ({} already routed through guestpass).",
                report.scoped_via_guestpass
            );
        } else {
            let _ = writeln!(
                out,
                "  No local MCP servers found in Claude Code, Claude Desktop, Cursor, Windsurf, or ./.mcp.json."
            );
        }
    } else {
        let _ = writeln!(out, "Local MCP exposure on this machine:");
        let _ = writeln!(out);
        for srv in &report.servers {
            let status_desc = match &srv.probe_status {
                ProbeStatus::Probed => {
                    if srv.mutating_tools.is_empty() {
                        format!("{} tools (all read-only)", srv.total_tools)
                    } else {
                        format!(
                            "{} tools · {} mutating ({})",
                            srv.total_tools,
                            srv.mutating_tools.len(),
                            sample_names(&srv.mutating_tools, 4)
                        )
                    }
                }
                ProbeStatus::Skipped { reason } => format!("{} · {}", srv.transport, reason),
                ProbeStatus::Failed { error } => format!("probe failed: {error}"),
            };
            let _ = writeln!(out, "  {} ({})", srv.name, srv.source);
            let _ = writeln!(out, "    tools:  {status_desc}");
            if !srv.credential_findings.is_empty() {
                let _ = writeln!(
                    out,
                    "    creds:  {} in {}",
                    srv.credential_findings.join(", "),
                    srv.config_path
                );
            }
            if !srv.broad_path_findings.is_empty() {
                let _ = writeln!(out, "    scope:  {}", srv.broad_path_findings.join("; "));
            }
        }
    }

    if !report.host_credential_paths.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Host credential files present (reachable by unisolated local agents):"
        );
        let _ = writeln!(out, "  {}", report.host_credential_paths.join("  "));
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Summary: {} server{} · {} tools reachable without approval ({} mutating) · {} plaintext credential{} in MCP configs",
        report.summary.total_servers,
        if report.summary.total_servers == 1 {
            ""
        } else {
            "s"
        },
        report.summary.total_tools,
        report.summary.mutating_tools,
        report.summary.plaintext_credentials,
        if report.summary.plaintext_credentials == 1 {
            ""
        } else {
            "s"
        },
    );
    if report.scoped_via_guestpass > 0 && !report.servers.is_empty() {
        let _ = writeln!(
            out,
            "         {} server{} already scoped via guestpass.",
            report.scoped_via_guestpass,
            if report.scoped_via_guestpass == 1 {
                ""
            } else {
                "s"
            },
        );
    }

    if let Some(top) = pick_highest_risk_stdio_server(&report.servers)
        && let Some(cmd) = &top.command
    {
        let slug = sanitize_server_name(&top.name);
        let mut tap_cmd = format!(
            "guestpass tap --name {slug} --log /tmp/{slug}-tap.log --out {slug}-scoped.json -- {cmd}"
        );
        for arg in &top.args {
            tap_cmd.push(' ');
            if arg.contains(guestpass_tools::redact::REDACTED) {
                tap_cmd.push_str("<redacted>");
            } else if arg.chars().any(char::is_whitespace) {
                tap_cmd.push('"');
                tap_cmd.push_str(&arg.replace('"', "\\\""));
                tap_cmd.push('"');
            } else {
                tap_cmd.push_str(arg);
            }
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "Next steps:");
        let _ = writeln!(
            out,
            "  1. Wrap `{}` in your MCP client config to watch live calls and generate a least-privilege allowlist:",
            top.name
        );
        let _ = writeln!(out, "     {tap_cmd}");
        let _ = writeln!(
            out,
            "     (watch live in another terminal: tail -f /tmp/{slug}-tap.log)"
        );
        let _ = writeln!(
            out,
            "  2. Share only the observed tools (with mutating calls gated by approval):"
        );
        let _ = writeln!(
            out,
            "     guestpass expose . --no-auto --upstreams {slug}-scoped.json --listen"
        );
    } else if !report.host_credential_paths.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Next step:");
        let _ = writeln!(
            out,
            "  Run agents in a container or VM without copying these credentials, and share only listed files/tools from this machine:"
        );
        let _ = writeln!(out, "     guestpass demo   # try both sides locally in 30s");
    }

    out
}

fn pick_highest_risk_stdio_server(servers: &[ServerAudit]) -> Option<&ServerAudit> {
    servers
        .iter()
        .filter(|s| s.command.is_some())
        .max_by_key(|s| {
            (
                s.mutating_tools.len(),
                s.credential_findings.len(),
                s.broad_path_findings.len(),
                s.total_tools,
            )
        })
}

fn sample_names(names: &[String], max: usize) -> String {
    if names.len() <= max {
        names.join(", ")
    } else {
        let shown = names[..max].join(", ");
        format!("{shown}, +{} more", names.len() - max)
    }
}

/// Sanitizes an arbitrary name into a valid Guestpass upstream server key
/// (`1..=64` ASCII alphanumeric, `_`, or `-`).
pub(super) fn sanitize_server_name(raw: &str) -> String {
    let mut out: String = raw
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                b as char
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let trimmed = out.trim_matches('-').to_string();
    let trimmed = if trimmed.is_empty() {
        "server".to_string()
    } else {
        trimmed
    };
    trimmed.chars().take(64).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutating_classifier_uses_annotations_and_word_boundaries() {
        assert!(!is_mutating_tool("get_settings", None));
        assert!(!is_mutating_tool("list_datasets", None));
        assert!(!is_mutating_tool("read_file", None));
        assert!(is_mutating_tool("writeFile", None));
        assert!(is_mutating_tool("create_issue_comment", None));
        assert!(is_mutating_tool("delete_branch", None));
        assert!(!is_mutating_tool(
            "run_readonly_query",
            Some(&json!({"readOnlyHint": true}))
        ));
        assert!(is_mutating_tool(
            "inspect_thing",
            Some(&json!({"readOnlyHint": false}))
        ));
        assert!(is_mutating_tool(
            "get_thing",
            Some(&json!({"readOnlyHint": true, "destructiveHint": true}))
        ));
    }

    #[test]
    fn sanitize_server_name_matches_upstream_rules() {
        assert_eq!(sanitize_server_name("github"), "github");
        assert_eq!(sanitize_server_name("@scope/my server!"), "scope-my-server");
        assert_eq!(sanitize_server_name("..."), "server");
    }
}

//! Local MCP and ambient host blast-radius audit (`guestpass audit`).
//!
//! Scans local MCP client configurations (Claude Code, Claude Desktop, Cursor,
//! Windsurf, and project `.mcp.json`), inspects ambient host credential exposure
//! (shell secret env var names, SSH private key count, active kubectl context,
//! AWS profiles, GitHub CLI auth, and local credential files) without ever
//! printing secret values, probes owner-configured stdio MCP servers for their
//! exposed tools, and optionally generates a private `0600` starter `--upstreams`
//! config gating mutating and unclassified tools behind per-call approval.

use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Semaphore;

const MAX_CONFIG_BYTES: u64 = 512 * 1024;
const MAX_PROBE_BYTES: usize = 1024 * 1024;
const MAX_PROBE_PAGES: usize = 20;
const PROBE_CONCURRENCY: usize = 4;

#[derive(Args, Clone, Debug)]
pub struct Audit {
    /// Scan one or more specific MCP config files instead of default client locations.
    #[arg(long = "config", value_name = "PATH")]
    pub configs: Vec<PathBuf>,
    /// Project directory whose `.mcp.json` and `.env` should also be checked.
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
    /// Generate a private (`chmod 600`) starter `--upstreams` JSON for the named
    /// audited MCP server, gating all mutating and unclassified tools under `"ask"`.
    /// Requires `--out`.
    #[arg(long = "generate", value_name = "SERVER", requires = "out")]
    pub generate: Option<String>,
    /// Output path for `--generate` (`chmod 600`, refusing symlinks).
    #[arg(long = "out", value_name = "PATH", requires = "generate")]
    pub out: Option<PathBuf>,
    /// Print the audit report as JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub scanned_configs: Vec<String>,
    pub servers: Vec<ServerAudit>,
    pub scoped_via_guestpass: usize,
    pub ambient_host: AmbientHostAudit,
    pub host_credential_paths: Vec<String>,
    pub summary: AuditSummary,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct AmbientHostAudit {
    pub shell_secret_env_vars: Vec<String>,
    pub ssh_private_keys: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kube_active_context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gcp_project: Option<String>,
    pub gcp_adc: bool,
    pub aws_profiles: usize,
    pub azure_authenticated: bool,
    pub gh_authenticated: bool,
    pub cli_tokens: Vec<String>,
    pub other_credential_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditSummary {
    pub total_servers: usize,
    pub probed_servers: usize,
    pub total_tools: usize,
    pub mutating_tools: usize,
    pub plaintext_credentials: usize,
    pub broad_paths: usize,
    pub ambient_shell_secrets: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerAudit {
    pub name: String,
    pub source: String,
    pub config_path: String,
    pub transport: String,
    pub owner_controlled: bool,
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
    #[serde(skip)]
    raw_server: Option<DiscoveredServer>,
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
    launch_dir: Option<PathBuf>,
    command: Option<String>,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    url: Option<String>,
    headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub(super) struct ProbedTool {
    pub name: String,
    pub confident_readonly: bool,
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

    if let (Some(target_name), Some(out_path)) = (&args.generate, &args.out) {
        let written = generate_starter_policy(&report, target_name, out_path, args.probe_project)?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            let color = use_color(std::io::stdout().is_terminal());
            print!("{}", render_report(&report, color, false));
            println!();
            println!(
                "Wrote starter least-privilege config for `{}` to {} ({} tool{}, {} gated under \"ask\").",
                written.server_name,
                out_path.display(),
                written.total_tools,
                if written.total_tools == 1 { "" } else { "s" },
                written.ask_tools,
            );
            let quoted_out = shell_quote(&out_path.to_string_lossy());
            if written.ask_tools > 0 {
                println!(
                    "Use with: guestpass expose . --no-auto --upstreams {quoted_out} --listen --control-file /tmp/guestpass-ctl.json"
                );
                println!(
                    "          (or pass --telegram instead of --control-file to approve calls on your phone)"
                );
            } else {
                println!(
                    "Use with: guestpass expose . --no-auto --upstreams {quoted_out} --listen"
                );
            }
        }
        return Ok(());
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let color = use_color(std::io::stdout().is_terminal());
        print!("{}", render_report(&report, color, true));
    }
    Ok(())
}

struct GeneratedStarterSummary {
    server_name: String,
    total_tools: usize,
    ask_tools: usize,
}

fn generate_starter_policy(
    report: &AuditReport,
    target_name: &str,
    out_path: &Path,
    probe_project: bool,
) -> Result<GeneratedStarterSummary> {
    let matches: Vec<&ServerAudit> = report
        .servers
        .iter()
        .filter(|s| s.name == target_name)
        .collect();
    ensure!(
        !matches.is_empty(),
        "no audited MCP server named `{target_name}` was found"
    );
    ensure!(
        matches.len() == 1,
        "multiple MCP servers named `{target_name}` were found across configs; pass --config to select one"
    );
    let srv = matches[0];
    ensure!(
        srv.owner_controlled || probe_project,
        "`{target_name}` comes from checkout-controlled .mcp.json; re-run with --probe-project to explicitly opt in"
    );
    ensure!(
        matches!(srv.probe_status, ProbeStatus::Probed),
        "server `{target_name}` must be successfully probed before generating an allowlist"
    );
    let raw = srv
        .raw_server
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("server metadata unavailable"))?;

    let mut server_obj = Map::new();
    if let Some(cmd) = &raw.command {
        server_obj.insert("command".into(), Value::String(cmd.clone()));
        if let Some(dir) = &raw.launch_dir {
            server_obj.insert("cwd".into(), json!(dir));
        }
        if !raw.args.is_empty() {
            server_obj.insert(
                "args".into(),
                Value::Array(raw.args.iter().cloned().map(Value::String).collect()),
            );
        }
        if !raw.env.is_empty() {
            let env_map: Map<String, Value> = raw
                .env
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            server_obj.insert("env".into(), Value::Object(env_map));
        }
    } else if let Some(url) = &raw.url {
        server_obj.insert("url".into(), Value::String(url.clone()));
        if !raw.headers.is_empty() {
            let hdr_map: Map<String, Value> = raw
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            server_obj.insert("headers".into(), Value::Object(hdr_map));
        }
    } else {
        bail!("server `{target_name}` has neither command nor url");
    }

    let mut all_tools: Vec<String> = srv
        .readonly_tools
        .iter()
        .chain(srv.mutating_tools.iter())
        .cloned()
        .collect();
    all_tools.sort();
    all_tools.dedup();

    // An empty catalog must remain an explicit deny-all allowlist.
    server_obj.insert(
        "tools".into(),
        Value::Array(all_tools.iter().cloned().map(Value::String).collect()),
    );
    if !srv.mutating_tools.is_empty() {
        server_obj.insert(
            "ask".into(),
            Value::Array(
                srv.mutating_tools
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }

    let server_key = sanitize_server_name(&raw.name);
    let mut servers_map = Map::new();
    servers_map.insert(server_key.clone(), Value::Object(server_obj));
    let mut root = Map::new();
    root.insert("mcpServers".into(), Value::Object(servers_map));

    let mut bytes = serde_json::to_vec_pretty(&Value::Object(root))?;
    bytes.push(b'\n');
    super::tap::write_private_atomic(out_path, &bytes)?;

    Ok(GeneratedStarterSummary {
        server_name: server_key,
        total_tools: all_tools.len(),
        ask_tools: srv.mutating_tools.len(),
    })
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
            let (credential_findings, redacted_args) = analyze_credentials_and_args(&srv);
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
                        reason: "checkout config (pass --probe-project to inspect tools)".into(),
                    },
                    Vec::new(),
                )
            } else if let Some(cmd) = &srv.command {
                match &srv.launch_dir {
                    Some(dir) => {
                        let _permit = sem.acquire_owned().await.ok();
                        match probe_stdio_tools(cmd, &srv.args, &srv.env, dir, timeout).await {
                            Ok(listed) => (ProbeStatus::Probed, listed),
                            Err(err) => (
                                ProbeStatus::Failed {
                                    error: err.to_string(),
                                },
                                Vec::new(),
                            ),
                        }
                    }
                    None => (
                        ProbeStatus::Skipped {
                            reason: "configured project directory does not exist".into(),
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
                if tool.confident_readonly {
                    readonly_tools.push(tool.name);
                } else {
                    mutating_tools.push(tool.name);
                }
            }
            mutating_tools.sort();
            readonly_tools.sort();
            let total_tools = mutating_tools.len() + readonly_tools.len();

            let raw_clone = srv.clone();
            (
                idx,
                ServerAudit {
                    name: srv.name,
                    source: srv.source,
                    config_path: display_path(&srv.config_path, &home_clone),
                    transport,
                    owner_controlled: srv.owner_controlled,
                    command: srv.command,
                    args: redacted_args,
                    probe_status,
                    total_tools,
                    mutating_tools,
                    readonly_tools,
                    credential_findings,
                    broad_path_findings,
                    raw_server: Some(raw_clone),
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

    let ambient_host = inspect_ambient_host(home, cwd);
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
        ambient_shell_secrets: ambient_host.shell_secret_env_vars.len(),
    };

    Ok(AuditReport {
        scanned_configs: scanned_configs
            .into_iter()
            .map(|p| display_path(&p, home))
            .collect(),
        servers,
        scoped_via_guestpass,
        ambient_host,
        host_credential_paths,
        summary,
    })
}

fn is_checkout_config(path: &Path, cwd: &Path, home: &Path) -> bool {
    let checkout_candidates = [cwd.join(".mcp.json"), cwd.join(".vscode/mcp.json")];
    for candidate in &checkout_candidates {
        if path == candidate {
            return true;
        }
        if let (Ok(canon_path), Ok(canon_cand)) = (
            std::fs::canonicalize(path),
            std::fs::canonicalize(candidate),
        ) && canon_path == canon_cand
        {
            return true;
        }
    }
    // Any `.mcp.json` or `.vscode/mcp.json` inside `cwd` (and not an owner home config) is checkout-controlled.
    if let (Ok(canon_path), Ok(canon_cwd)) =
        (std::fs::canonicalize(path), std::fs::canonicalize(cwd))
        && canon_path.starts_with(&canon_cwd)
    {
        let file_name = canon_path.file_name().and_then(|n| n.to_str());
        let parent_name = canon_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str());
        if file_name == Some(".mcp.json")
            || (file_name == Some("mcp.json") && parent_name == Some(".vscode"))
        {
            let owner_home_cfg = home.join(".mcp.json");
            if std::fs::canonicalize(&owner_home_cfg).ok().as_ref() != Some(&canon_path) {
                return true;
            }
        }
    }
    false
}

fn discover_servers(
    args: &Audit,
    home: &Path,
    cwd: &Path,
) -> Result<(Vec<PathBuf>, Vec<DiscoveredServer>, usize)> {
    let mut sources: Vec<(String, PathBuf, bool, bool)> = Vec::new(); // (label, path, owner_controlled, explicit)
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
            let owner_controlled = !is_checkout_config(&path, cwd, home);
            sources.push((label, path, owner_controlled, true));
        }
    } else {
        sources.push(("Claude Code".into(), home.join(".claude.json"), true, false));
        sources.push((
            "Claude Desktop".into(),
            home.join("Library/Application Support/Claude/claude_desktop_config.json"),
            true,
            false,
        ));
        sources.push((
            "Claude Desktop".into(),
            home.join(".config/Claude/claude_desktop_config.json"),
            true,
            false,
        ));
        sources.push((
            "Codex CLI".into(),
            home.join(".codex/config.toml"),
            true,
            false,
        ));
        sources.push((
            "Gemini CLI".into(),
            home.join(".gemini/settings.json"),
            true,
            false,
        ));
        sources.push((
            "Codex CLI".into(),
            home.join(".codex/config.toml"),
            true,
            false,
        ));
        sources.push((
            "Gemini CLI".into(),
            home.join(".gemini/settings.json"),
            true,
            false,
        ));
        sources.push(("Cursor".into(), home.join(".cursor/mcp.json"), true, false));
        sources.push((
            "Windsurf".into(),
            home.join(".codeium/windsurf/mcp_config.json"),
            true,
            false,
        ));
        sources.push((
            "VS Code".into(),
            home.join("Library/Application Support/Code/User/mcp.json"),
            true,
            false,
        ));
        sources.push((
            "VS Code".into(),
            home.join(".config/Code/User/mcp.json"),
            true,
            false,
        ));
        sources.push((
            "project .mcp.json".into(),
            cwd.join(".mcp.json"),
            false,
            false,
        ));
        sources.push((
            "project .vscode/mcp.json".into(),
            cwd.join(".vscode/mcp.json"),
            false,
            false,
        ));
    }

    let mut scanned_configs = Vec::new();
    let mut discovered = Vec::new();
    let mut seen: BTreeSet<(PathBuf, Option<String>, String)> = BTreeSet::new();
    let mut scoped_via_guestpass = 0usize;

    for (source_label, path, owner_controlled, explicit) in sources {
        let refuse_symlink = !owner_controlled;
        let bytes = match read_bounded_file(&path, refuse_symlink) {
            Ok(b) => b,
            Err(err) if explicit => {
                bail!("could not read --config {}: {err}", path.display());
            }
            Err(_) => continue,
        };
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
        let doc = if is_toml {
            let text = match std::str::from_utf8(&bytes) {
                Ok(t) => t,
                Err(err) if explicit => {
                    bail!("invalid UTF-8 in --config {}: {err}", path.display());
                }
                Err(_) => continue,
            };
            parse_codex_mcp_toml(text)
        } else {
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(doc) => doc,
                Err(err) if explicit => {
                    bail!("invalid JSON in --config {}: {err}", path.display());
                }
                Err(_) => continue,
            }
        };
        let canon_cfg = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        scanned_configs.push(path.clone());

        let default_launch_dir = if owner_controlled {
            Some(home.to_path_buf())
        } else {
            path.parent().map(Path::to_path_buf)
        };

        for key in ["mcpServers", "servers"] {
            if let Some(servers) = doc.get(key).and_then(Value::as_object) {
                collect_server_map(
                    servers,
                    &source_label,
                    &path,
                    &canon_cfg,
                    None,
                    owner_controlled,
                    default_launch_dir.as_deref(),
                    &mut seen,
                    &mut discovered,
                    &mut scoped_via_guestpass,
                );
            }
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
                let proj_dir = PathBuf::from(proj_path);
                let launch = (proj_dir.is_absolute() && proj_dir.is_dir()).then_some(proj_dir);
                collect_server_map(
                    servers,
                    &label,
                    &path,
                    &canon_cfg,
                    Some(proj_path.as_str()),
                    owner_controlled,
                    launch.as_deref(),
                    &mut seen,
                    &mut discovered,
                    &mut scoped_via_guestpass,
                );
            }
        }
    }

    Ok((scanned_configs, discovered, scoped_via_guestpass))
}

/// Parses Codex CLI's `[mcp_servers.<name>]` sections (plus optional `.env` and
/// `.http_headers` subtables) from `~/.codex/config.toml` into the same
/// `{"mcpServers": { ... }}` JSON shape used by the rest of `audit`.
fn parse_codex_mcp_toml(text: &str) -> Value {
    let mut servers: Map<String, Value> = Map::new();
    let mut current: Option<(String, Option<String>)> = None; // (server_name, subtable)

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.starts_with("[[") {
            let header = &line[1..line.len() - 1];
            let parts = split_toml_header(header);
            if parts.first().map(String::as_str) == Some("mcp_servers") && parts.len() >= 2 {
                let srv = parts[1].clone();
                let sub = parts.get(2).cloned();
                servers
                    .entry(srv.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                current = Some((srv, sub));
            } else {
                current = None;
            }
            continue;
        }
        let Some((ref srv_name, ref subtable)) = current else {
            continue;
        };
        let Some((raw_k, raw_v)) = line.split_once('=') else {
            continue;
        };
        let key = unquote_toml_str(raw_k.trim());
        let val = raw_v.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        let Some(entry) = servers.get_mut(srv_name).and_then(Value::as_object_mut) else {
            continue;
        };

        match subtable.as_deref() {
            Some("env") => {
                let env_map = entry
                    .entry("env".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(m) = env_map.as_object_mut()
                    && let Some(s) = parse_toml_string(val)
                {
                    m.insert(key, Value::String(s));
                }
            }
            Some("http_headers" | "headers") => {
                let hdr_map = entry
                    .entry("headers".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(m) = hdr_map.as_object_mut()
                    && let Some(s) = parse_toml_string(val)
                {
                    m.insert(key, Value::String(s));
                }
            }
            None => match key.as_str() {
                "command" | "url" => {
                    if let Some(s) = parse_toml_string(val) {
                        entry.insert(key, Value::String(s));
                    }
                }
                "args" => {
                    if let Some(arr) = parse_toml_string_array(val) {
                        entry.insert(
                            "args".into(),
                            Value::Array(arr.into_iter().map(Value::String).collect()),
                        );
                    }
                }
                "env" => {
                    if let Some(map) = parse_toml_inline_table(val) {
                        entry.insert("env".into(), Value::Object(map));
                    }
                }
                "http_headers" | "headers" => {
                    if let Some(map) = parse_toml_inline_table(val) {
                        entry.insert("headers".into(), Value::Object(map));
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    let mut root = Map::new();
    root.insert("mcpServers".into(), Value::Object(servers));
    Value::Object(root)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn split_toml_header(header: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    for ch in header.chars() {
        if in_double {
            if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '.' {
            let t = cur.trim().to_string();
            if !t.is_empty() {
                parts.push(t);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        parts.push(t);
    }
    parts
}

fn unquote_toml_str(s: &str) -> String {
    parse_toml_string(s).unwrap_or_else(|| s.to_string())
}

fn parse_toml_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        serde_json::from_str::<String>(s).ok()
    } else if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        Some(s[1..s.len() - 1].to_string())
    } else {
        None
    }
}

fn parse_toml_string_array(raw: &str) -> Option<Vec<String>> {
    let s = raw.trim();
    if !s.starts_with('[') || !s.ends_with(']') {
        return None;
    }
    if let Ok(arr) = serde_json::from_str::<Vec<String>>(s) {
        return Some(arr);
    }
    let inner = &s[1..s.len() - 1];
    let mut out = Vec::new();
    for item in split_toml_csv(inner) {
        if let Some(parsed) = parse_toml_string(item.trim()) {
            out.push(parsed);
        }
    }
    Some(out)
}

fn parse_toml_inline_table(raw: &str) -> Option<Map<String, Value>> {
    let s = raw.trim();
    if !s.starts_with('{') || !s.ends_with('}') {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    let mut map = Map::new();
    for pair in split_toml_csv(inner) {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key = unquote_toml_str(k.trim());
        if let Some(val) = parse_toml_string(v.trim())
            && !key.is_empty()
        {
            map.insert(key, Value::String(val));
        }
    }
    Some(map)
}

fn split_toml_csv(s: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for ch in s.chars() {
        if in_double {
            cur.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
            cur.push(ch);
        } else if ch == '\'' {
            in_single = true;
            cur.push(ch);
        } else if ch == ',' {
            if !cur.trim().is_empty() {
                items.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        items.push(cur);
    }
    items
}

#[allow(clippy::too_many_arguments)]
fn collect_server_map(
    servers: &serde_json::Map<String, Value>,
    source_label: &str,
    config_path: &Path,
    canon_cfg: &Path,
    project_scope: Option<&str>,
    owner_controlled: bool,
    launch_dir: Option<&Path>,
    seen: &mut BTreeSet<(PathBuf, Option<String>, String)>,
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
            .or_else(|| obj.get("httpUrl"))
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

        if is_scoped_guestpass_entry(command.as_deref(), &args) {
            *scoped_via_guestpass += 1;
            continue;
        }

        if !seen.insert((
            canon_cfg.to_path_buf(),
            project_scope.map(ToOwned::to_owned),
            name.clone(),
        )) {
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
            launch_dir: launch_dir.map(Path::to_path_buf),
            command,
            args,
            env,
            url,
            headers,
        });
    }
}

/// Only entries actually running `guestpass standby` or `guestpass connect`
/// are scoped. A server wrapped with `guestpass tap` is still unscoped.
fn is_scoped_guestpass_entry(command: Option<&str>, args: &[String]) -> bool {
    let Some(cmd) = command else { return false };
    let is_guestpass_bin = Path::new(cmd).file_name().and_then(|n| n.to_str()) == Some("guestpass");
    if is_guestpass_bin {
        return matches!(
            args.first().map(String::as_str),
            Some("standby" | "connect")
        );
    }
    // Also detect `npx @tenuo/guestpass standby|connect`
    let is_npx = matches!(
        Path::new(cmd).file_name().and_then(|n| n.to_str()),
        Some("npx")
    );
    if is_npx
        && let Some(idx) = args
            .iter()
            .position(|a| a == "@tenuo/guestpass" || a.starts_with("@tenuo/guestpass@"))
    {
        return matches!(
            args.get(idx + 1).map(String::as_str),
            Some("standby" | "connect")
        );
    }
    false
}

/// Reads a bounded regular file. When `refuse_symlink` is true (used for
/// checkout-controlled `.mcp.json`), refuses symlinks and FIFOs via `O_NOFOLLOW | O_NONBLOCK`.
fn read_bounded_file(path: &Path, refuse_symlink: bool) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
    if refuse_symlink {
        flags |= libc::O_NOFOLLOW;
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "not a regular file");
    ensure!(
        meta.len() <= MAX_CONFIG_BYTES,
        "exceeds {} KiB limit",
        MAX_CONFIG_BYTES / 1024
    );
    let mut buf = Vec::with_capacity(meta.len() as usize);
    let mut limited = file.by_ref().take(MAX_CONFIG_BYTES + 1);
    limited.read_to_end(&mut buf)?;
    ensure!(
        buf.len() as u64 <= MAX_CONFIG_BYTES,
        "exceeds {} KiB limit",
        MAX_CONFIG_BYTES / 1024
    );
    Ok(buf)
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

pub(super) fn is_secret_key_name(key: &str) -> bool {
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
        "REDIS_URL",
        "MONGO_URI",
        "MONGODB_URI",
        "MYSQL_URL",
        "CONNECTION_STRING",
        "DSN",
        "COOKIE",
        "BEARER",
        "SIGNING_KEY",
        "SERVICE_ROLE",
        "WEBHOOK",
        "GH_PAT",
        "GITHUB_PAT",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "STRIPE_KEY",
        "OPENAI_KEY",
        "ANTHROPIC_KEY",
        "GEMINI_KEY",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn is_harmless_system_env_var(key: &str) -> bool {
    matches!(
        key,
        "PATH"
            | "MANPATH"
            | "INFOPATH"
            | "PWD"
            | "OLDPWD"
            | "HOME"
            | "SHELL"
            | "TMPDIR"
            | "TERM"
            | "COLORTERM"
            | "LANG"
            | "USER"
            | "LOGNAME"
            | "LS_COLORS"
            | "LSCOLORS"
            | "SSH_AUTH_SOCK"
            | "SSH_AGENT_PID"
            | "DISPLAY"
            | "ZDOTDIR"
            | "GOPATH"
            | "VIRTUAL_ENV"
            | "NODE_PATH"
            | "SHLVL"
            | "_"
    ) || [
        "XPC_",
        "LC_",
        "__CF",
        "HOMEBREW_",
        "CARGO_",
        "RUSTUP_",
        "NVM_",
        "ITERM_",
        "TERM_",
        "VSCODE_",
        "ANTIGRAVITY_",
        "CURSOR_",
        "CLAUDE_CODE_",
        "DBUS_",
        "CONDA_",
        "DYLD_",
        "LD_",
    ]
    .iter()
    .any(|prefix| key.starts_with(prefix))
}

fn is_secret_shell_env(key: &str, value: &str) -> bool {
    if value.trim().is_empty() || is_env_placeholder(value) || is_harmless_system_env_var(key) {
        return false;
    }
    if is_secret_key_name(key) {
        return true;
    }
    if is_plain_filesystem_path(value) || (value.contains(':') && value.contains('/')) {
        return false;
    }
    guestpass_tools::redact::redact(value).count > 0
}

fn is_credential_flag(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('-');
    if trimmed.is_empty() || trimmed == lower {
        return false;
    }
    matches!(
        trimmed,
        "token"
            | "api-key"
            | "apikey"
            | "api_key"
            | "password"
            | "passwd"
            | "pass"
            | "secret"
            | "auth"
            | "authorization"
            | "bearer"
            | "access-token"
            | "private-key"
            | "dsn"
            | "connection-string"
            | "database-url"
    ) || trimmed.contains("token")
        || trimmed.contains("secret")
        || trimmed.contains("password")
        || trimmed.contains("api-key")
        || trimmed.contains("apikey")
}

fn is_plain_filesystem_path(arg: &str) -> bool {
    (arg.starts_with('/')
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg.starts_with("~/"))
        && !arg.contains("://")
        && !arg.contains('=')
}

/// Finds plaintext credentials across env, headers, url, and CLI args (both
/// `--flag=value` and `--flag value` forms), and returns redacted printable args
/// using the same classification so secret values never leak into output.
fn analyze_credentials_and_args(srv: &DiscoveredServer) -> (Vec<String>, Vec<String>) {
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

    let mut redacted_args = Vec::with_capacity(srv.args.len());
    let mut expect_secret_value = false;
    for (i, arg) in srv.args.iter().enumerate() {
        if expect_secret_value {
            expect_secret_value = false;
            if is_env_placeholder(arg) {
                redacted_args.push(arg.clone());
            } else {
                findings.push(format!("credential value in arg #{}", i + 1));
                redacted_args.push(guestpass_tools::redact::REDACTED.to_string());
            }
            continue;
        }
        if let Some((flag, val)) = arg.split_once('=')
            && is_credential_flag(flag)
        {
            if is_env_placeholder(val) {
                redacted_args.push(arg.clone());
            } else {
                findings.push(format!("credential flag {flag} in arg #{}", i + 1));
                redacted_args.push(format!("{flag}={}", guestpass_tools::redact::REDACTED));
            }
            continue;
        }
        if is_credential_flag(arg) {
            expect_secret_value = true;
            redacted_args.push(arg.clone());
            continue;
        }
        if is_env_placeholder(arg) || is_plain_filesystem_path(arg) {
            redacted_args.push(arg.clone());
            continue;
        }
        let red = guestpass_tools::redact::redact(arg);
        if red.count > 0 {
            findings.push(format!("embedded credential in arg #{}", i + 1));
            redacted_args.push(red.text);
        } else {
            redacted_args.push(arg.clone());
        }
    }
    (findings, redacted_args)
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

/// Inspects ambient host exposure (shell env var names, SSH private key count,
/// active kubectl context, GCP project/ADC, AWS profiles, Azure CLI session,
/// popular CLI/DB token stores, and local credential files). Never prints or
/// stores secret values.
fn inspect_ambient_host(home: &Path, cwd: &Path) -> AmbientHostAudit {
    let mut shell_secret_env_vars: Vec<String> = std::env::vars()
        .filter(|(k, v)| is_secret_shell_env(k, v))
        .map(|(k, _)| k)
        .collect();
    shell_secret_env_vars.sort();
    shell_secret_env_vars.dedup();

    let ssh_private_keys = count_ssh_private_keys(&home.join(".ssh"));
    let kube_active_context = read_kube_current_context(&home.join(".kube/config"));
    let (gcp_project, gcp_adc) = inspect_gcp(home);
    let aws_profiles = count_aws_profiles(&home.join(".aws"));
    let azure_authenticated = inspect_azure(home);
    let gh_authenticated = home.join(".config/gh/hosts.yml").exists();

    let mut cli_tokens = Vec::new();
    if gh_authenticated {
        cli_tokens.push("gh (GitHub)".into());
    }
    if home.join(".config/stripe/config.toml").exists() {
        cli_tokens.push("stripe (Stripe)".into());
    }
    if home.join(".config/vercel/auth.json").exists()
        || home
            .join("Library/Application Support/com.vercel.cli/auth.json")
            .exists()
    {
        cli_tokens.push("vercel (Vercel)".into());
    }
    if home.join(".fly/config.yml").exists() {
        cli_tokens.push("flyctl (Fly.io)".into());
    }
    if home.join(".terraform.d/credentials.tfrc.json").exists() {
        cli_tokens.push("terraform".into());
    }
    if home.join(".codex/auth.json").exists() {
        cli_tokens.push("codex".into());
    }
    if home.join(".gemini/oauth_creds.json").exists() {
        cli_tokens.push("gemini".into());
    }

    let other_candidates: [(&str, PathBuf); 8] = [
        ("~/.pgpass", home.join(".pgpass")),
        ("~/.my.cnf", home.join(".my.cnf")),
        ("~/.git-credentials", home.join(".git-credentials")),
        ("~/.docker/config.json", home.join(".docker/config.json")),
        ("~/.npmrc", home.join(".npmrc")),
        ("~/.pypirc", home.join(".pypirc")),
        ("~/.netrc", home.join(".netrc")),
        ("./.env", cwd.join(".env")),
    ];
    let other_credential_files = other_candidates
        .into_iter()
        .filter(|(_, p)| p.exists())
        .map(|(label, _)| label.to_string())
        .collect();

    AmbientHostAudit {
        shell_secret_env_vars,
        ssh_private_keys,
        kube_active_context,
        gcp_project,
        gcp_adc,
        aws_profiles,
        azure_authenticated,
        gh_authenticated,
        cli_tokens,
        other_credential_files,
    }
}

fn inspect_gcp(home: &Path) -> (Option<String>, bool) {
    let gcloud = home.join(".config/gcloud");
    let adc_default = gcloud.join("application_default_credentials.json").exists();
    let adc_env = std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS")
        .map(PathBuf::from)
        .is_some_and(|p| p.exists());
    let gcp_adc = adc_default || adc_env;

    let active_cfg_name = read_bounded_file(&gcloud.join("active_config"), false)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        })
        .unwrap_or_else(|| "default".into());
    let cfg_path = gcloud
        .join("configurations")
        .join(format!("config_{active_cfg_name}"));
    let gcp_project = read_bounded_file(&cfg_path, false)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|text| {
            let mut in_core = false;
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with('[') && t.ends_with(']') {
                    in_core = t == "[core]";
                    continue;
                }
                if in_core
                    && let Some((k, v)) = t.split_once('=')
                    && k.trim() == "project"
                {
                    let proj = v.trim();
                    if !proj.is_empty() {
                        return Some(proj.to_string());
                    }
                }
            }
            None
        });

    (gcp_project, gcp_adc)
}

fn inspect_azure(home: &Path) -> bool {
    let az = home.join(".azure");
    [
        "msal_token_cache.json",
        "accessTokens.json",
        "azureProfile.json",
    ]
    .iter()
    .any(|f| az.join(f).exists())
}

fn count_ssh_private_keys(ssh_dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(ssh_dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.ends_with(".pub")
            || matches!(
                name,
                "config"
                    | "known_hosts"
                    | "known_hosts.old"
                    | "authorized_keys"
                    | "authorized_keys2"
                    | "environment"
            )
            || name.starts_with('.')
        {
            continue;
        }
        // Only inspect the first line to verify it's a private key header without retaining contents.
        if let Ok(bytes) = read_bounded_file(&entry.path(), true)
            && let Ok(text) = std::str::from_utf8(&bytes)
            && text
                .lines()
                .next()
                .is_some_and(|l| l.starts_with("-----BEGIN ") && l.contains("PRIVATE KEY"))
        {
            count += 1;
        }
    }
    count
}

fn read_kube_current_context(kube_config: &Path) -> Option<String> {
    let bytes = read_bounded_file(kube_config, false).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("current-context:") {
            let ctx = rest.trim().trim_matches('"').trim_matches('\'');
            if !ctx.is_empty() && ctx != "null" && ctx != "~" {
                return Some(ctx.to_string());
            }
        }
    }
    None
}

fn count_aws_profiles(aws_dir: &Path) -> usize {
    let mut profiles = BTreeSet::new();
    for (file, prefix) in [("credentials", ""), ("config", "profile ")] {
        if let Ok(bytes) = read_bounded_file(&aws_dir.join(file), false)
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    let name = inner.strip_prefix(prefix).unwrap_or(inner).trim();
                    if !name.is_empty() {
                        profiles.insert(name.to_string());
                    }
                }
            }
        }
    }
    profiles.len()
}

fn detect_host_credential_paths(home: &Path, cwd: &Path) -> Vec<String> {
    let candidates: [(&str, PathBuf); 14] = [
        ("~/.ssh", home.join(".ssh")),
        ("~/.aws", home.join(".aws")),
        ("~/.config/gcloud", home.join(".config/gcloud")),
        ("~/.azure", home.join(".azure")),
        ("~/.kube", home.join(".kube")),
        ("~/.config/gh", home.join(".config/gh")),
        (
            "~/.config/stripe/config.toml",
            home.join(".config/stripe/config.toml"),
        ),
        ("~/.pgpass", home.join(".pgpass")),
        ("~/.git-credentials", home.join(".git-credentials")),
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

/// Fail-closed read-only classifier: returns `true` ONLY when a tool is
/// confidently read-only (not marked destructive, explicitly annotated
/// `readOnlyHint: true`, OR unannotated with a clear read-only verb and zero
/// mutating verbs). Ambiguous tools like `manage_account` return `false` so
/// generated policies gate them under `"ask"` until the owner reviews them.
pub(super) fn is_confident_readonly(name: &str, annotations: Option<&Value>) -> bool {
    if let Some(ann) = annotations.and_then(Value::as_object) {
        if ann.get("destructiveHint").and_then(Value::as_bool) == Some(true) {
            return false;
        }
        if let Some(read_only) = ann.get("readOnlyHint").and_then(Value::as_bool) {
            return read_only;
        }
    }
    let tokens = split_identifier_tokens(name);
    if tokens.is_empty() {
        return false;
    }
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
        "manage",
    ];
    if tokens
        .iter()
        .any(|tok| MUTATING_VERBS.contains(&tok.as_str()))
    {
        return false;
    }
    const READONLY_VERBS: &[&str] = &[
        "get", "list", "read", "describe", "search", "find", "show", "inspect", "view", "fetch",
        "check", "status", "stat", "cat", "head", "tail", "grep", "diff", "log", "logs", "explain",
        "count", "ping", "health", "info", "whoami", "version", "lookup", "resolve", "browse",
        "ls",
    ];
    tokens
        .iter()
        .any(|tok| READONLY_VERBS.contains(&tok.as_str()))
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

pub(super) fn is_jsonrpc_response(msg: &Value) -> bool {
    msg.get("method").is_none() && (msg.get("result").is_some() || msg.get("error").is_some())
}

async fn probe_stdio_tools(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    launch_dir: &Path,
    timeout: Duration,
) -> Result<Vec<ProbedTool>> {
    let mut cmd = Command::new(command);
    cmd.args(args)
        .envs(env)
        .current_dir(launch_dir)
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

        // Cap total bytes read BEFORE buffering so a single huge line cannot exceed 1 MiB.
        let limited = stdout.take((MAX_PROBE_BYTES + 1) as u64);
        let mut reader = BufReader::new(limited);
        let mut line = String::new();
        let mut total_bytes = 0usize;
        let mut initialized = false;
        let mut expected_list_id: i64 = 2;
        let mut pages = 0usize;
        let mut out = Vec::new();

        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            total_bytes += n;
            if total_bytes > MAX_PROBE_BYTES {
                anyhow::bail!("response exceeded 1 MiB limit");
            }
            if n == 0 {
                anyhow::bail!("server closed before listing tools");
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };

            // Answer server-initiated ping requests without colliding with our response IDs.
            if msg.get("method").and_then(Value::as_str) == Some("ping")
                && let Some(ping_id) = msg.get("id")
            {
                let pong = json!({"jsonrpc": "2.0", "id": ping_id, "result": {}});
                let mut pong_line = serde_json::to_string(&pong)?;
                pong_line.push('\n');
                let _ = stdin.write_all(pong_line.as_bytes()).await;
                let _ = stdin.flush().await;
                continue;
            }

            if !is_jsonrpc_response(&msg) {
                continue;
            }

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
            } else if id == Some(expected_list_id) && initialized {
                let result = msg
                    .get("result")
                    .and_then(Value::as_object)
                    .ok_or_else(|| anyhow::anyhow!("MCP tools/list failed"))?;
                let tools = result
                    .get("tools")
                    .and_then(Value::as_array)
                    .ok_or_else(|| anyhow::anyhow!("MCP tools/list missing tools array"))?;
                for t in tools {
                    let Some(name) = t.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    out.push(ProbedTool {
                        name: name.to_string(),
                        confident_readonly: is_confident_readonly(name, t.get("annotations")),
                    });
                }
                pages += 1;
                if let Some(cursor) = result
                    .get("nextCursor")
                    .and_then(Value::as_str)
                    .filter(|c| !c.is_empty())
                {
                    ensure!(pages < MAX_PROBE_PAGES, "tools/list exceeded page limit");
                    expected_list_id += 1;
                    let next_req = json!({
                        "jsonrpc": "2.0",
                        "id": expected_list_id,
                        "method": "tools/list",
                        "params": { "cursor": cursor }
                    });
                    let mut next_line = serde_json::to_string(&next_req)?;
                    next_line.push('\n');
                    stdin.write_all(next_line.as_bytes()).await?;
                    stdin.flush().await?;
                } else {
                    return Ok(out);
                }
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

pub(super) fn use_color(is_tty: bool) -> bool {
    is_tty && std::env::var_os("NO_COLOR").is_none()
}

pub(super) fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b':' | b'@')
        })
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

struct Palette {
    bold: &'static str,
    dim: &'static str,
    red: &'static str,
    yellow: &'static str,
    green: &'static str,
    reset: &'static str,
}

impl Palette {
    fn new(color: bool) -> Self {
        if color {
            Self {
                bold: "\x1b[1m",
                dim: "\x1b[2m",
                red: "\x1b[31m",
                yellow: "\x1b[33m",
                green: "\x1b[32m",
                reset: "\x1b[0m",
            }
        } else {
            Self {
                bold: "",
                dim: "",
                red: "",
                yellow: "",
                green: "",
                reset: "",
            }
        }
    }
}

pub(crate) fn render_report(report: &AuditReport, color: bool, show_next_steps: bool) -> String {
    use std::fmt::Write;
    let p = Palette::new(color);
    let mut out = String::new();

    if report.servers.is_empty() {
        let _ = writeln!(out, "{}Local MCP exposure audit{}", p.bold, p.reset);
        let _ = writeln!(out);
        if report.scoped_via_guestpass > 0 {
            let _ = writeln!(
                out,
                "  {}No unscoped MCP servers found ({} already routed through guestpass).{}",
                p.green, report.scoped_via_guestpass, p.reset
            );
        } else {
            let _ = writeln!(
                out,
                "  No local MCP servers found in Claude Code, Claude Desktop, Codex CLI, Gemini CLI, Cursor, Windsurf, VS Code, or project .mcp.json."
            );
        }
    } else {
        let _ = writeln!(
            out,
            "{}Local MCP exposure on this machine:{}",
            p.bold, p.reset
        );
        let _ = writeln!(out);
        for srv in &report.servers {
            let status_desc = match &srv.probe_status {
                ProbeStatus::Probed => {
                    if srv.mutating_tools.is_empty() {
                        format!(
                            "{}{} tools (all read-only){}",
                            p.green, srv.total_tools, p.reset
                        )
                    } else {
                        format!(
                            "{} tools · {}{} mutating/unclassified{} ({})",
                            srv.total_tools,
                            p.red,
                            srv.mutating_tools.len(),
                            p.reset,
                            sample_names(&srv.mutating_tools, 4)
                        )
                    }
                }
                ProbeStatus::Skipped { reason } => {
                    format!("{}{} · {}{}", p.dim, srv.transport, reason, p.reset)
                }
                ProbeStatus::Failed { error } => {
                    format!("{}probe failed: {error}{}", p.yellow, p.reset)
                }
            };
            let _ = writeln!(
                out,
                "  {}{}{} {}({}){}",
                p.bold, srv.name, p.reset, p.dim, srv.source, p.reset
            );
            let _ = writeln!(out, "    tools:  {status_desc}");
            if !srv.credential_findings.is_empty() {
                let _ = writeln!(
                    out,
                    "    creds:  {}{}{} in {}",
                    p.yellow,
                    srv.credential_findings.join(", "),
                    p.reset,
                    srv.config_path
                );
            }
            if !srv.broad_path_findings.is_empty() {
                let _ = writeln!(
                    out,
                    "    scope:  {}{}{}",
                    p.red,
                    srv.broad_path_findings.join("; "),
                    p.reset
                );
            }
        }
    }

    let amb = &report.ambient_host;
    let has_ambient = !amb.shell_secret_env_vars.is_empty()
        || amb.ssh_private_keys > 0
        || amb.kube_active_context.is_some()
        || amb.gcp_project.is_some()
        || amb.gcp_adc
        || amb.aws_profiles > 0
        || amb.azure_authenticated
        || !amb.cli_tokens.is_empty()
        || !amb.other_credential_files.is_empty();
    if has_ambient {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{}Ambient host exposure{} {}(any unisolated local agent can read or use these):{}",
            p.bold, p.reset, p.dim, p.reset
        );
        if !amb.shell_secret_env_vars.is_empty() {
            let _ = writeln!(
                out,
                "  shell env:   {}{}{} secret variable{} ({})",
                p.yellow,
                amb.shell_secret_env_vars.len(),
                p.reset,
                if amb.shell_secret_env_vars.len() == 1 {
                    ""
                } else {
                    "s"
                },
                sample_names(&amb.shell_secret_env_vars, 4)
            );
        }
        if amb.gcp_project.is_some() || amb.gcp_adc {
            let mut gcp_parts = Vec::new();
            if let Some(proj) = &amb.gcp_project {
                gcp_parts.push(format!("active project {}{}{}", p.yellow, proj, p.reset));
            }
            if amb.gcp_adc {
                gcp_parts.push(format!(
                    "{}Application Default Credentials{}",
                    p.red, p.reset
                ));
            }
            let _ = writeln!(
                out,
                "  GCP:         {} {}(~/.config/gcloud){}",
                gcp_parts.join(" + "),
                p.dim,
                p.reset
            );
        }
        if let Some(ctx) = &amb.kube_active_context {
            let _ = writeln!(
                out,
                "  kubectl:     active context {}{}{} {}(~/.kube/config){}",
                p.yellow, ctx, p.reset, p.dim, p.reset
            );
        }
        if amb.aws_profiles > 0 {
            let _ = writeln!(
                out,
                "  AWS:         {} profile{} configured {}(~/.aws){}",
                amb.aws_profiles,
                if amb.aws_profiles == 1 { "" } else { "s" },
                p.dim,
                p.reset
            );
        }
        if amb.azure_authenticated {
            let _ = writeln!(
                out,
                "  Azure:       CLI session cached {}(~/.azure){}",
                p.dim, p.reset
            );
        }
        if amb.ssh_private_keys > 0 {
            let _ = writeln!(
                out,
                "  SSH:         {} private key{} {}(~/.ssh){}",
                amb.ssh_private_keys,
                if amb.ssh_private_keys == 1 { "" } else { "s" },
                p.dim,
                p.reset
            );
        }
        let mut tokens_and_files = amb.cli_tokens.clone();
        tokens_and_files.extend(amb.other_credential_files.iter().cloned());
        if !tokens_and_files.is_empty() {
            let _ = writeln!(out, "  CLI tokens:  {}", tokens_and_files.join(", "));
        }
    }

    let _ = writeln!(out);
    let mut summary_parts = Vec::new();
    if report.summary.total_servers > 0 {
        summary_parts.push(format!(
            "{}/{} server{} probed",
            report.summary.probed_servers,
            report.summary.total_servers,
            if report.summary.total_servers == 1 {
                ""
            } else {
                "s"
            }
        ));
    }
    if report.summary.probed_servers > 0 {
        summary_parts.push(format!(
            "{} observed tools ({}{} mutating/unclassified{})",
            report.summary.total_tools, p.red, report.summary.mutating_tools, p.reset
        ));
    }
    if report.summary.plaintext_credentials > 0 {
        summary_parts.push(format!(
            "{}{} plaintext credential{}{} in MCP configs",
            p.yellow,
            report.summary.plaintext_credentials,
            if report.summary.plaintext_credentials == 1 {
                ""
            } else {
                "s"
            },
            p.reset
        ));
    }
    if report.summary.ambient_shell_secrets > 0 {
        summary_parts.push(format!(
            "{}{} shell secret env var{}{}",
            p.yellow,
            report.summary.ambient_shell_secrets,
            if report.summary.ambient_shell_secrets == 1 {
                ""
            } else {
                "s"
            },
            p.reset
        ));
    }
    let mut cloud_names = Vec::new();
    if amb.gcp_project.is_some() || amb.gcp_adc {
        cloud_names.push("GCP");
    }
    if amb.kube_active_context.is_some() {
        cloud_names.push("kubectl");
    }
    if amb.aws_profiles > 0 {
        cloud_names.push("AWS");
    }
    if amb.azure_authenticated {
        cloud_names.push("Azure");
    }
    if !cloud_names.is_empty() {
        summary_parts.push(format!(
            "{}{}{}",
            p.yellow,
            cloud_names.join(" + "),
            p.reset
        ));
    }
    if amb.ssh_private_keys > 0 {
        summary_parts.push(format!(
            "{} SSH key{}",
            amb.ssh_private_keys,
            if amb.ssh_private_keys == 1 { "" } else { "s" }
        ));
    }
    let cli_store_count = amb.cli_tokens.len() + amb.other_credential_files.len();
    if cli_store_count > 0 {
        summary_parts.push(format!(
            "{cli_store_count} CLI/DB token store{}",
            if cli_store_count == 1 { "" } else { "s" }
        ));
    }
    if summary_parts.is_empty() {
        summary_parts.push("no local MCP servers or ambient credential stores detected".into());
    }
    let _ = writeln!(
        out,
        "{}Summary:{} {}",
        p.bold,
        p.reset,
        summary_parts.join(" · ")
    );
    if report.scoped_via_guestpass > 0 && !report.servers.is_empty() {
        let _ = writeln!(
            out,
            "         {}{} server{} already scoped via guestpass.{}",
            p.green,
            report.scoped_via_guestpass,
            if report.scoped_via_guestpass == 1 {
                ""
            } else {
                "s"
            },
            p.reset
        );
    }

    if show_next_steps {
        if let Some(top) = pick_highest_risk_trusted_stdio_server(&report.servers)
            && let Some(cmd) = &top.command
        {
            let slug = sanitize_server_name(&top.name);
            let has_redacted = top
                .args
                .iter()
                .any(|a| a.contains(guestpass_tools::redact::REDACTED));
            let mut tap_cmd = format!(
                "guestpass tap --name {} --log {} --out {} -- {}",
                shell_quote(&slug),
                shell_quote(&format!("/tmp/{slug}-tap.log")),
                shell_quote(&format!("{slug}-scoped.json")),
                shell_quote(cmd)
            );
            for arg in &top.args {
                tap_cmd.push(' ');
                if arg.contains(guestpass_tools::redact::REDACTED) {
                    tap_cmd.push_str("<redacted>");
                } else {
                    tap_cmd.push_str(&shell_quote(arg));
                }
            }
            let _ = writeln!(out);
            let _ = writeln!(out, "{}Next steps:{}", p.bold, p.reset);
            let _ = writeln!(
                out,
                "  1. Generate a locked-down config for `{}` right now (mutating tools require approval):",
                top.name
            );
            let _ = writeln!(
                out,
                "     guestpass audit --generate {} --out {}",
                shell_quote(&top.name),
                shell_quote(&format!("{slug}-scoped.json"))
            );
            let _ = writeln!(
                out,
                "  2. Or watch live calls first to narrow to only the tools actually used{}:",
                if has_redacted {
                    " (template; fill redacted arg)"
                } else {
                    ""
                }
            );
            let _ = writeln!(out, "     {tap_cmd}");
            let _ = writeln!(
                out,
                "     {}(watch live in another terminal: tail -f /tmp/{slug}-tap.log){}",
                p.dim, p.reset
            );
        } else if has_ambient {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}Next step:{}", p.bold, p.reset);
            let _ = writeln!(
                out,
                "  Run agents in a container or VM without copying these credentials, and share only listed files/tools from this machine:"
            );
            let _ = writeln!(out, "     guestpass demo   # try both sides locally in 30s");
        }
    }

    out
}

/// Only recommends runnable commands for trusted/probed servers, never for
/// checkout-controlled entries that audit skipped.
fn pick_highest_risk_trusted_stdio_server(servers: &[ServerAudit]) -> Option<&ServerAudit> {
    servers
        .iter()
        .filter(|s| {
            s.command.is_some()
                && (s.owner_controlled || matches!(s.probe_status, ProbeStatus::Probed))
        })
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
    fn readonly_classifier_is_fail_closed() {
        assert!(is_confident_readonly("get_settings", None));
        assert!(is_confident_readonly("list_datasets", None));
        assert!(is_confident_readonly("read_file", None));
        assert!(!is_confident_readonly("writeFile", None));
        assert!(!is_confident_readonly("create_issue_comment", None));
        assert!(!is_confident_readonly("delete_branch", None));
        assert!(!is_confident_readonly("manage_account", None));
        assert!(!is_confident_readonly("mystery_action", None));
        assert!(is_confident_readonly(
            "run_readonly_query",
            Some(&json!({"readOnlyHint": true}))
        ));
        assert!(!is_confident_readonly(
            "inspect_thing",
            Some(&json!({"readOnlyHint": false}))
        ));
        assert!(!is_confident_readonly(
            "get_thing",
            Some(&json!({"readOnlyHint": true, "destructiveHint": true}))
        ));
    }

    #[test]
    fn scoped_guestpass_entry_excludes_tap() {
        assert!(is_scoped_guestpass_entry(
            Some("guestpass"),
            &["standby".into()]
        ));
        assert!(is_scoped_guestpass_entry(
            Some("/usr/local/bin/guestpass"),
            &["connect".into()]
        ));
        assert!(!is_scoped_guestpass_entry(
            Some("guestpass"),
            &["tap".into(), "--".into(), "npx".into()]
        ));
    }

    #[test]
    fn sanitize_server_name_matches_upstream_rules() {
        assert_eq!(sanitize_server_name("github"), "github");
        assert_eq!(sanitize_server_name("@scope/my server!"), "scope-my-server");
        assert_eq!(sanitize_server_name("..."), "server");
    }

    #[test]
    fn parses_codex_toml_mcp_servers() {
        let toml = r#"
model = "gpt-5"

[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[mcp_servers.github.env]
GITHUB_PERSONAL_ACCESS_TOKEN = "ghp_dummy123"

[mcp_servers."remote-db"]
url = "https://db.example.com/mcp"
http_headers = { Authorization = "Bearer tok_123" }
"#;
        let parsed = parse_codex_mcp_toml(toml);
        assert_eq!(parsed["mcpServers"]["github"]["command"], "npx");
        assert_eq!(
            parsed["mcpServers"]["github"]["args"],
            json!(["-y", "@modelcontextprotocol/server-github"])
        );
        assert_eq!(
            parsed["mcpServers"]["github"]["env"]["GITHUB_PERSONAL_ACCESS_TOKEN"],
            "ghp_dummy123"
        );
        assert_eq!(
            parsed["mcpServers"]["remote-db"]["url"],
            "https://db.example.com/mcp"
        );
        assert_eq!(
            parsed["mcpServers"]["remote-db"]["headers"]["Authorization"],
            "Bearer tok_123"
        );
    }

    #[tokio::test]
    async fn generated_audit_and_tap_configs_load_with_upstreams() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home)?;
        let srv_py = dir.path().join("srv.py");
        std::fs::write(
            &srv_py,
            r#"#!/usr/bin/env python3
import json, sys
TOOLS = [
    {"name": "get_issue", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": True}},
    {"name": "create_issue", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": False}},
]
for raw in sys.stdin:
    raw = raw.strip()
    if not raw: continue
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"s","version":"1"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"tools":TOOLS}}), flush=True)
"#,
        )?;
        std::fs::set_permissions(&srv_py, std::fs::Permissions::from_mode(0o755))?;

        std::fs::write(
            home.join(".claude.json"),
            serde_json::to_vec(&json!({
                "mcpServers": {
                    "github": {
                        "command": "python3",
                        "args": [srv_py.to_string_lossy()]
                    }
                }
            }))?,
        )?;

        let args = Audit {
            configs: vec![],
            dir: dir.path().to_path_buf(),
            no_probe: false,
            probe_project: false,
            probe_timeout: 6,
            generate: None,
            out: None,
            json: false,
        };
        let report = run_audit(&args, &home, dir.path()).await?;
        let starter_path = dir.path().join("starter.json");
        let summary = generate_starter_policy(&report, "github", &starter_path, false)?;
        assert_eq!(summary.total_tools, 2);
        assert_eq!(summary.ask_tools, 1);

        // Verify the generated starter config loads cleanly into Upstreams::load!
        let (upstreams, targets) = super::super::upstream::Upstreams::load(&starter_path).await?;
        assert_eq!(targets.len(), 2);
        assert_eq!(
            upstreams.ask,
            vec![("github".to_string(), "create_issue".to_string())]
        );
        Ok(())
    }
}

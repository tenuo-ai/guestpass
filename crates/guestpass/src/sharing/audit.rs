//! Discover what agents can use on this machine and how to share each one
//! cleanly without copying credentials (`guestpass audit`).
//!
//! Static and offline by default (starts zero subprocesses). Pass `--probe` to
//! start owner-configured stdio MCP servers and inspect their tools, or
//! `--generate <SERVER> --out <PATH>` to probe one server and write a private
//! (`chmod 600`) starter `--upstreams` config gating mutating/unclassified
//! tools under `"ask"`.

use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, IsTerminal};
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
    /// Scan specific MCP config files instead of default client locations.
    #[arg(long = "config", value_name = "PATH")]
    pub configs: Vec<PathBuf>,
    /// Project directory whose `.mcp.json`, `.vscode/mcp.json`, and `.env` are checked.
    #[arg(long = "dir", value_name = "PATH", default_value = ".")]
    pub dir: PathBuf,
    /// Start owner-configured stdio MCP servers to list their tools and mark mutating ones.
    /// Off by default so a first run never launches servers, downloads packages, or opens sign-ins.
    #[arg(long)]
    pub probe: bool,
    /// Static scan only (default; kept for compatibility).
    #[arg(long, hide = true, conflicts_with = "probe")]
    pub no_probe: bool,
    /// Also allow probing stdio servers declared in checkout-controlled `.mcp.json` or `.vscode/mcp.json`.
    #[arg(long)]
    pub probe_project: bool,
    /// Maximum seconds to wait when probing each stdio MCP server.
    #[arg(long = "probe-timeout", value_name = "SECONDS", default_value_t = 6)]
    pub probe_timeout: u64,
    /// Probe the named MCP server and write a private (`chmod 600`) starter
    /// `--upstreams` JSON gating mutating and unclassified tools under `"ask"`.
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
    /// Names (never values) of shell variables that look like keys.
    #[serde(rename = "shell_secret_env_vars")]
    pub shell_key_env_names: Vec<String>,
    pub ssh_private_keys: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kube_active_context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kube_config_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gcp_project: Option<String>,
    pub gcp_adc: bool,
    pub aws_profiles: usize,
    pub azure_authenticated: bool,
    pub gh_authenticated: bool,
    pub postgres_config_present: bool,
    pub cli_tokens: Vec<String>,
    pub other_credential_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditSummary {
    pub total_servers: usize,
    pub stdio_servers: usize,
    pub probed_servers: usize,
    pub total_tools: usize,
    pub mutating_tools: usize,
    pub plaintext_credentials: usize,
    pub broad_paths: usize,
    #[serde(rename = "ambient_shell_secrets")]
    pub ambient_shell_key_names: usize,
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
    pub probe_status: ProbeStatus,
    pub total_tools: usize,
    pub mutating_tools: Vec<String>,
    pub readonly_tools: Vec<String>,
    pub credential_findings: Vec<String>,
    pub broad_path_findings: Vec<String>,
    /// A helper shipped inside an application, such as the ChatGPT app's
    /// own servers: listed, never started or suggested.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub app_bundled: bool,
    #[serde(skip)]
    raw_server: Option<DiscoveredServer>,
}

impl ServerAudit {
    /// A stdio server guestpass may start: not an app's own helper, and
    /// with arguments it could read.
    fn startable(&self) -> bool {
        self.command.is_some()
            && !self.app_bundled
            && !self.raw_server.as_ref().is_some_and(|raw| raw.unreadable)
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProbeStatus {
    Probed,
    Skipped { reason: String },
    Failed { error: String },
}

#[derive(Debug, Clone)]
pub(super) struct DiscoveredServer {
    pub name: String,
    pub source: String,
    pub config_path: PathBuf,
    pub owner_controlled: bool,
    pub launch_dir: Option<PathBuf>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
    /// Its arguments could not be read from the config: never started.
    pub unreadable: bool,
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
                plural(written.total_tools),
                written.ask_tools,
            );
            print!(
                "{}",
                use_with(
                    &out_path.to_string_lossy(),
                    written.ask_tools > 0,
                    agent_of(&report, &written.server_name),
                )
            );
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
        "`{target_name}` comes from a checkout config; re-run with --probe-project to opt in"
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
            server_obj.insert(
                "env".into(),
                Value::Object(
                    raw.env
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
    } else if let Some(url) = &raw.url {
        server_obj.insert("url".into(), Value::String(url.clone()));
        if !raw.headers.is_empty() {
            server_obj.insert(
                "headers".into(),
                Value::Object(
                    raw.headers
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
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
    ensure!(
        !all_tools.is_empty(),
        "server `{target_name}` exposes 0 tools; refusing to write an empty --upstreams config that `guestpass expose` cannot load"
    );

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

    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty())
        && parent.components().any(|c| c.as_os_str() == ".guestpass")
    {
        ensure_private_dir(parent)?;
    }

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
    let generate_target = args.generate.clone();

    let mut handles = Vec::with_capacity(discovered.len());
    for (idx, srv) in discovered.into_iter().enumerate() {
        let sem = Arc::clone(&semaphore);
        let home_clone = Arc::clone(&home_arc);
        let probe_all = args.probe && !args.no_probe;
        let probe_this_for_generate =
            !args.no_probe && generate_target.as_deref().is_some_and(|t| t == srv.name);
        let should_probe = probe_all || probe_this_for_generate;
        let probe_project = args.probe_project;

        handles.push(tokio::spawn(async move {
            let credential_findings = analyze_credentials_and_args(&srv);
            let broad_path_findings = find_broad_paths(&srv.args, &home_clone);
            let transport = if srv.command.is_some() {
                "stdio"
            } else {
                "http"
            }
            .to_string();

            let app_bundled = srv.command.as_deref().is_some_and(is_app_bundled);
            let (probe_status, tools) = if srv.unreadable {
                (
                    ProbeStatus::Skipped {
                        reason: "its arguments could not be read from the config; not started"
                            .into(),
                    },
                    Vec::new(),
                )
            } else if app_bundled {
                (
                    ProbeStatus::Skipped {
                        reason: "part of an installed app; left alone".into(),
                    },
                    Vec::new(),
                )
            } else if !should_probe {
                let reason = if srv.command.is_some() {
                    "not started (pass --probe to inspect tools)"
                } else {
                    "remote HTTP MCP server"
                };
                (
                    ProbeStatus::Skipped {
                        reason: reason.into(),
                    },
                    Vec::new(),
                )
            } else if srv.command.is_some() && !srv.owner_controlled && !probe_project {
                (
                    ProbeStatus::Skipped {
                        reason: "checkout config (pass --probe --probe-project to inspect tools)"
                            .into(),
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
                    probe_status,
                    total_tools,
                    mutating_tools,
                    readonly_tools,
                    credential_findings,
                    broad_path_findings,
                    app_bundled,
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

    let (ambient_host, host_credential_paths) = inspect_ambient_host(home, cwd);
    let summary = AuditSummary {
        total_servers: servers.len(),
        stdio_servers: servers.iter().filter(|s| s.command.is_some()).count(),
        probed_servers: servers
            .iter()
            .filter(|s| matches!(s.probe_status, ProbeStatus::Probed))
            .count(),
        total_tools: servers.iter().map(|s| s.total_tools).sum(),
        mutating_tools: servers.iter().map(|s| s.mutating_tools.len()).sum(),
        plaintext_credentials: servers.iter().map(|s| s.credential_findings.len()).sum(),
        broad_paths: servers.iter().map(|s| s.broad_path_findings.len()).sum(),
        ambient_shell_key_names: ambient_host.shell_key_env_names.len(),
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

/// Discovers owner-controlled Claude Code MCP servers (top-level `~/.claude.json`
/// plus matching project entry for `cwd`) for `guestpass tap --claude`.
/// Returns `(servers_by_name, raw_passthrough_by_name)` where `raw_passthrough_by_name`
/// holds entries already routed through `guestpass` or non-stdio entries so
/// `--strict-mcp-config` never drops them during a tapped session.
pub(super) fn discover_claude_code_servers(
    home: &Path,
    cwd: &Path,
) -> Result<(BTreeMap<String, DiscoveredServer>, BTreeMap<String, Value>)> {
    let claude_path = home.join(".claude.json");
    if !claude_path.exists() {
        bail!(
            "no ~/.claude.json found; configure a stdio MCP server in Claude Code first, or run `guestpass tap -- <server-cmd>`"
        );
    }
    ensure!(
        config_is_owner_controlled(&claude_path, cwd, home),
        "~/.claude.json is not yours, or it is inside {}: its servers are not started from here",
        cwd.display()
    );
    let bytes = read_bounded_file(&claude_path, false)
        .with_context(|| format!("could not read {}", claude_path.display()))?;
    let doc: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid JSON in {}", claude_path.display()))?;
    let canon_cfg = std::fs::canonicalize(&claude_path).unwrap_or_else(|_| claude_path.clone());
    let canon_cwd = std::fs::canonicalize(cwd).ok();

    let mut stdio_by_name: BTreeMap<String, DiscoveredServer> = BTreeMap::new();
    let mut passthrough_by_name: BTreeMap<String, Value> = BTreeMap::new();

    let mut apply_map = |servers: &Map<String, Value>, launch_dir: Option<&Path>| {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut scoped = 0usize;
        collect_server_map(
            servers,
            "Claude Code",
            &claude_path,
            &canon_cfg,
            None,
            true,
            launch_dir,
            &mut seen,
            &mut out,
            &mut scoped,
        );
        let discovered_names: BTreeSet<String> = out.iter().map(|s| s.name.clone()).collect();
        for srv in out {
            if srv.command.is_some() {
                passthrough_by_name.remove(&srv.name);
                stdio_by_name.insert(srv.name.clone(), srv);
            } else if let Some(raw) = servers.get(&srv.name) {
                stdio_by_name.remove(&srv.name);
                passthrough_by_name.insert(srv.name.clone(), raw.clone());
            }
        }
        // Preserve already-scoped guestpass entries (skipped by collect_server_map).
        for (name, val) in servers {
            if !discovered_names.contains(name) && val.is_object() {
                stdio_by_name.remove(name);
                passthrough_by_name.insert(name.clone(), val.clone());
            }
        }
    };

    if let Some(servers) = doc.get("mcpServers").and_then(Value::as_object) {
        apply_map(servers, Some(home));
    }
    if let Some(projects) = doc.get("projects").and_then(Value::as_object) {
        for (proj_path, proj_val) in projects {
            let p = Path::new(proj_path);
            let matches_cwd =
                p == cwd || (canon_cwd.is_some() && std::fs::canonicalize(p).ok() == canon_cwd);
            if !matches_cwd {
                continue;
            }
            if let Some(servers) = proj_val.get("mcpServers").and_then(Value::as_object) {
                apply_map(servers, p.is_dir().then_some(p));
            }
        }
    }
    Ok((stdio_by_name, passthrough_by_name))
}

/// The names of every MCP server in `~/.codex/config.toml`: those a `-c
/// mcp_servers.NAME...` override can name, and the others.
/// A config it cannot read is an error: Codex would start servers this
/// could not name, let alone turn off.
pub(super) fn codex_server_names(home: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let path = home.join(".codex/config.toml");
    if !path.exists() {
        return Ok((vec![], vec![]));
    }
    let bytes = read_bounded_file(&path, false)
        .with_context(|| format!("could not read {}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("invalid UTF-8 in {}", path.display()))?;
    let doc =
        parse_codex_mcp_toml(text).with_context(|| format!("could not read {}", path.display()))?;
    Ok(doc["mcpServers"]
        .as_object()
        .map(|m| m.keys().cloned().partition(|n| codex_key_ok(n)))
        .unwrap_or_default())
}

/// A server name Codex reads in a `-c mcp_servers.NAME.KEY=...` override.
pub(super) fn codex_key_ok(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Codex CLI's MCP servers from `~/.codex/config.toml`, for `guestpass tap
/// --codex`. Servers turned off there, or already routed through guestpass,
/// are left out.
pub(super) fn discover_codex_servers(
    home: &Path,
    cwd: &Path,
) -> Result<(Vec<DiscoveredServer>, PathBuf)> {
    let path = home.join(".codex/config.toml");
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!(
                "no ~/.codex/config.toml found; add a stdio MCP server to Codex first, or run `guestpass tap -- <server-cmd>`"
            );
        }
        Err(err) => {
            return Err(err).with_context(|| format!("could not read {}", path.display()));
        }
    }
    ensure!(
        config_is_owner_controlled(&path, cwd, home),
        "~/.codex/config.toml is not yours, or it is inside {}: its servers are not started from here",
        cwd.display()
    );
    let bytes = read_bounded_file(&path, false)
        .with_context(|| format!("could not read {}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("invalid UTF-8 in {}", path.display()))?;
    let doc =
        parse_codex_mcp_toml(text).with_context(|| format!("could not read {}", path.display()))?;
    let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    let mut out = Vec::new();
    if let Some(servers) = doc.get("mcpServers").and_then(Value::as_object) {
        collect_server_map(
            servers,
            "Codex CLI",
            &path,
            &canon,
            None,
            true,
            Some(home),
            &mut BTreeSet::new(),
            &mut out,
            &mut 0,
        );
    }
    Ok((out, path))
}

/// Both where a config sits (its folder resolved, the file itself not) and
/// the file it resolves to must be the owner's: a link inside the checkout
/// to a file elsewhere is still the checkout's.
fn config_is_owner_controlled(path: &Path, cwd: &Path, home: &Path) -> bool {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let placed = match (
        path.parent()
            .and_then(|dir| std::fs::canonicalize(dir).ok()),
        path.file_name(),
    ) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    };
    is_owner_controlled_config(&canon, cwd, home) && is_owner_controlled_config(&placed, cwd, home)
}

/// Returns `true` only when `canon` is verified as an owner-controlled config
/// (owned by current euid, not a project `.mcp.json` or `.vscode/mcp.json`, and
/// not located inside the inspected project directory `cwd` unless `cwd` is `home`).
fn is_owner_controlled_config(canon: &Path, cwd: &Path, home: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::metadata(canon) else {
        return false;
    };
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return false;
    }
    let fname = canon.file_name().and_then(|n| n.to_str());
    let pname = canon
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    let canon_home = std::fs::canonicalize(home).ok();
    if fname == Some(".mcp.json") || (fname == Some("mcp.json") && pname == Some(".vscode")) {
        // Only treat `~/.mcp.json` as owner-controlled if it is literally directly under `$HOME`.
        if !(fname == Some(".mcp.json")
            && canon_home
                .as_deref()
                .is_some_and(|h| canon.parent() == Some(h)))
        {
            return false;
        }
    }
    if let Ok(canon_cwd) = std::fs::canonicalize(cwd)
        && canon.starts_with(&canon_cwd)
    {
        let inside_home_under_cwd = canon_home
            .as_deref()
            .is_some_and(|h| canon.starts_with(h) && h.starts_with(&canon_cwd));
        if !inside_home_under_cwd {
            return false;
        }
    }
    true
}

/// Default client configuration locations: `(label, relative_path, owner_controlled)`.
const OWNER_CLIENT_CONFIGS: &[(&str, &str)] = &[
    ("Claude Code", ".claude.json"),
    (
        "Claude Desktop",
        "Library/Application Support/Claude/claude_desktop_config.json",
    ),
    (
        "Claude Desktop",
        ".config/Claude/claude_desktop_config.json",
    ),
    ("Codex CLI", ".codex/config.toml"),
    ("Gemini CLI", ".gemini/settings.json"),
    ("Cursor", ".cursor/mcp.json"),
    ("Windsurf", ".codeium/windsurf/mcp_config.json"),
    ("VS Code", "Library/Application Support/Code/User/mcp.json"),
    ("VS Code", ".config/Code/User/mcp.json"),
];

fn discover_servers(
    args: &Audit,
    home: &Path,
    cwd: &Path,
) -> Result<(Vec<PathBuf>, Vec<DiscoveredServer>, usize)> {
    let mut sources: Vec<(String, PathBuf, bool, bool)> = Vec::new();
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
            sources.push((label, path, true, true));
        }
    } else {
        for &(label, rel) in OWNER_CLIENT_CONFIGS {
            sources.push((label.into(), home.join(rel), true, false));
        }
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

    for (source_label, path, hint_owner, explicit) in sources {
        let bytes = match read_bounded_file(&path, !hint_owner) {
            Ok(b) => b,
            Err(err) if explicit => bail!("could not read --config {}: {err}", path.display()),
            Err(_) => continue,
        };
        let canon_cfg = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let owner_controlled = hint_owner && config_is_owner_controlled(&path, cwd, home);
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
        let doc = if is_toml {
            let text = match std::str::from_utf8(&bytes) {
                Ok(t) => t,
                Err(err) if explicit => {
                    bail!("invalid UTF-8 in --config {}: {err}", path.display())
                }
                Err(_) => continue,
            };
            match parse_codex_mcp_toml(text) {
                Ok(doc) => doc,
                Err(err) if explicit => {
                    bail!("invalid TOML in --config {}: {err:#}", path.display())
                }
                Err(_) => continue,
            }
        } else {
            // VS Code's mcp.json is JSONC: comments and trailing commas.
            match serde_json::from_str::<Value>(&strip_jsonc(&String::from_utf8_lossy(&bytes))) {
                Ok(doc) => doc,
                Err(err) if explicit => bail!("invalid JSON in --config {}: {err}", path.display()),
                Err(_) => continue,
            }
        };
        scanned_configs.push(path.clone());

        let default_launch = if owner_controlled {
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
                    default_launch.as_deref(),
                    &mut seen,
                    &mut discovered,
                    &mut scoped_via_guestpass,
                );
            }
        }

        if let Some(projects) = doc.get("projects").and_then(Value::as_object) {
            for (proj_path, proj_val) in projects {
                let Some(servers) = proj_val
                    .get("mcpServers")
                    .and_then(Value::as_object)
                    .filter(|m| !m.is_empty())
                else {
                    continue;
                };
                let folder = Path::new(proj_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(proj_path.as_str());
                let proj_dir = PathBuf::from(proj_path);
                let launch = proj_dir.is_dir().then_some(proj_dir);
                collect_server_map(
                    servers,
                    &format!("{source_label} ({folder})"),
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

/// JSON with comments (`//`, `/* */`) and trailing commas removed, outside
/// strings: what VS Code accepts in mcp.json. Plain JSON is unchanged.
fn strip_jsonc(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match (c, chars.get(i + 1)) {
            ('"', _) => {
                in_string = true;
                out.push(c);
                i += 1;
            }
            ('/', Some('/')) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
            }
            (',', _) => {
                // A comma whose next non-space, non-comment character closes
                // the object or array is dropped.
                let mut j = i + 1;
                loop {
                    while j < chars.len() && chars[j].is_whitespace() {
                        j += 1;
                    }
                    if chars.get(j) == Some(&'/') && chars.get(j + 1) == Some(&'/') {
                        while j < chars.len() && chars[j] != '\n' {
                            j += 1;
                        }
                    } else if chars.get(j) == Some(&'/') && chars.get(j + 1) == Some(&'*') {
                        j += 2;
                        while j + 1 < chars.len() && !(chars[j] == '*' && chars[j + 1] == '/') {
                            j += 1;
                        }
                        j += 2;
                    } else {
                        break;
                    }
                }
                if !matches!(chars.get(j), Some('}' | ']')) {
                    out.push(c);
                }
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Reads Codex CLI's `mcp_servers` table into `{"mcpServers": { ... }}`,
/// with a full TOML parser: a config it cannot read is an error, never a
/// partial list. `http_headers` becomes `headers`; arguments that are not
/// all strings mark the server `args_unreadable`.
fn parse_codex_mcp_toml(text: &str) -> Result<Value> {
    // The parser's own message quotes the line, which may hold a token:
    // only where it is and what kind of error is said.
    let doc: toml::Table = toml::from_str(text).map_err(|err| {
        let line = err
            .span()
            .map(|span| text[..span.start.min(text.len())].lines().count().max(1));
        match line {
            Some(line) => anyhow::anyhow!("not valid TOML at line {line}"),
            None => anyhow::anyhow!("not valid TOML"),
        }
    })?;
    let mut servers = Map::new();
    if let Some(table) = doc.get("mcp_servers") {
        let table = table.as_table().context("mcp_servers is not a table")?;
        for (name, server) in table {
            let server = server
                .as_table()
                .with_context(|| format!("mcp_servers.{name} is not a table"))?;
            let mut entry = Map::new();
            for (key, value) in server {
                let key = match key.as_str() {
                    "http_headers" => "headers",
                    other => other,
                };
                entry.insert(key.to_string(), serde_json::to_value(value)?);
            }
            let args_ok = match server.get("args") {
                None => true,
                Some(args) => args
                    .as_array()
                    .is_some_and(|items| items.iter().all(toml::Value::is_str)),
            };
            if !args_ok {
                entry.remove("args");
                entry.insert("args_unreadable".into(), Value::Bool(true));
            }
            servers.insert(name.clone(), Value::Object(entry));
        }
    }
    let mut root = Map::new();
    root.insert("mcpServers".into(), Value::Object(servers));
    Ok(Value::Object(root))
}

#[allow(clippy::too_many_arguments)]
fn collect_server_map(
    servers: &Map<String, Value>,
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
        let Some(obj) = cfg.as_object() else { continue };
        // Turned off in the client: it does not run, so there is nothing to share.
        if obj.get("enabled").and_then(Value::as_bool) == Some(false)
            || obj.get("disabled").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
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
            .map(|a| {
                a.iter()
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
        let read_str_map = |field: &str| -> BTreeMap<String, String> {
            obj.get(field)
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default()
        };
        // A server's own `cwd` is where it starts; a relative one is taken
        // from the folder it would otherwise start in.
        let own_dir = obj
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .map(|dir| match (dir.is_absolute(), launch_dir) {
                (false, Some(base)) => base.join(dir),
                _ => dir,
            });
        out.push(DiscoveredServer {
            name: name.clone(),
            source: source_label.to_string(),
            config_path: config_path.to_path_buf(),
            owner_controlled,
            launch_dir: own_dir.or_else(|| launch_dir.map(Path::to_path_buf)),
            command,
            args,
            env: read_str_map("env"),
            url,
            headers: read_str_map("headers"),
            unreadable: obj.get("args_unreadable").and_then(Value::as_bool) == Some(true),
        });
    }
}

/// A command inside an application bundle: the app's own helper, which it
/// starts with what it needs. Sharing it on its own is not useful.
pub(super) fn is_app_bundled(command: &str) -> bool {
    command.contains(".app/Contents/")
}

fn is_scoped_guestpass_entry(command: Option<&str>, args: &[String]) -> bool {
    let Some(cmd) = command else { return false };
    let bin = Path::new(cmd).file_name().and_then(|n| n.to_str());
    if bin == Some("guestpass") {
        return matches!(
            args.first().map(String::as_str),
            Some("standby" | "connect")
        );
    }
    if bin == Some("npx")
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
    file.by_ref()
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)?;
    ensure!(
        buf.len() as u64 <= MAX_CONFIG_BYTES,
        "exceeds {} KiB limit",
        MAX_CONFIG_BYTES / 1024
    );
    Ok(buf)
}

pub(super) fn ensure_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    if !path.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
    }
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "{} must be a regular directory",
        path.display()
    );
    let euid = rustix::process::geteuid().as_raw();
    ensure!(
        meta.uid() == euid && (meta.mode() & 0o077) == 0,
        "{} must be owned by you and private (chmod 700)",
        path.display()
    );
    Ok(())
}

fn is_valid_env_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Exempts only simple variable references (`$VAR` or `${VAR}`) with no
/// literal fallback such as `${VAR:-secret}`.
fn is_env_placeholder(value: &str) -> bool {
    let t = value.trim();
    if t.is_empty() {
        return true;
    }
    if let Some(inner) = t.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        return is_valid_env_ident(inner);
    }
    if let Some(inner) = t.strip_prefix('$') {
        return is_valid_env_ident(inner);
    }
    false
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

fn is_flag_or_metadata_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if upper == "GOOGLE_APPLICATION_CREDENTIALS" {
        return false;
    }
    upper.starts_with("HAS_")
        || upper.contains("_HAS_")
        || [
            "_ENABLED",
            "_DISABLED",
            "_REFRESH",
            "_TIMEOUT",
            "_TTL",
            "_MODE",
            "_COUNT",
            "_MAX",
            "_MIN",
            "_VERSION",
            "_PORT",
            "_HOST",
            "_USER",
            "_EMAIL",
            "_REGION",
            "_PROJECT",
            "_DIR",
            "_SOCK",
            "_PID",
        ]
        .iter()
        .any(|suffix| upper.ends_with(suffix))
}

fn looks_like_secret_value(value: &str) -> bool {
    let t = value.trim();
    if t.len() < 8 {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true"
            | "false"
            | "enabled"
            | "disabled"
            | "default"
            | "standard"
            | "required"
            | "optional"
    ) || t.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    if t.contains("://") && t.contains('@') {
        return true;
    }
    if guestpass_tools::redact::redact(t).count > 0 {
        return true;
    }
    // For named secret vars, require a non-prose token shape (no whitespace, has digit/symbol/mixed case).
    !t.chars().any(char::is_whitespace)
        && (t.bytes().any(|b| b.is_ascii_digit())
            || t.bytes()
                .any(|b| matches!(b, b'_' | b'-' | b'+' | b'/' | b'=' | b'.' | b':')))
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
            | "CARGO_HOME"
            | "CARGO_TARGET_DIR"
            | "CARGO_PKG_NAME"
            | "CARGO_PKG_VERSION"
            | "CARGO_MANIFEST_DIR"
            | "CARGO_TERM_COLOR"
            | "CARGO_INCREMENTAL"
    ) || [
        "XPC_",
        "LC_",
        "__CF",
        "HOMEBREW_",
        "RUSTUP_",
        "NVM_",
        "ITERM_",
        "TERM_",
        "VSCODE_",
        "ANTIGRAVITY_",
        "CURSOR_",
        "DBUS_",
        "CONDA_",
        "DYLD_",
        "LD_",
    ]
    .iter()
    .any(|prefix| key.starts_with(prefix))
}

/// Value-verified shell env check: avoids false positives on boolean/flag vars
/// such as `CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH=1` while catching real keys.
pub(super) fn is_secret_shell_env(key: &str, value: &str) -> bool {
    if value.trim().is_empty() || is_env_placeholder(value) || is_harmless_system_env_var(key) {
        return false;
    }
    if key == "GOOGLE_APPLICATION_CREDENTIALS" {
        return Path::new(value).exists();
    }
    if is_flag_or_metadata_key(key) {
        return false;
    }
    if is_secret_key_name(key) {
        return is_password_name(key) || looks_like_secret_value(value);
    }
    if is_plain_filesystem_path(value) || (value.contains(':') && value.contains('/')) {
        return false;
    }
    guestpass_tools::redact::redact(value).count > 0
}

/// A name that says it holds a password: its value counts even when it is
/// plain words, as a password may be.
fn is_password_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    ["PASSWORD", "PASSWD", "PASSPHRASE"]
        .iter()
        .any(|needle| upper.contains(needle))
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
    ) || ["token", "secret", "password", "api-key", "apikey"]
        .iter()
        .any(|w| trimmed.contains(w))
}

fn is_plain_filesystem_path(arg: &str) -> bool {
    (arg.starts_with('/')
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg.starts_with("~/"))
        && !arg.contains("://")
        && !arg.contains('=')
}

fn url_credential_values(raw_url: &str) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(parsed) = url::Url::parse(raw_url) else {
        return found;
    };
    let mut push = |raw: &str| {
        found.push(raw.to_string());
        if let Ok(decoded) = percent_encoding::percent_decode_str(raw).decode_utf8()
            && decoded != raw
        {
            found.push(decoded.into_owned());
        }
    };
    match parsed.password() {
        Some(pw) if !pw.is_empty() && !is_env_placeholder(pw) => push(pw),
        // A token given as the user name, as in https://TOKEN@host/: a web
        // URL's user name that looks like a key, not a login such as `git`.
        _ if matches!(parsed.scheme(), "http" | "https" | "ws" | "wss")
            && !parsed.username().is_empty()
            && !is_env_placeholder(parsed.username())
            && looks_like_secret_value(parsed.username()) =>
        {
            push(parsed.username())
        }
        _ => {}
    }
    for (k, v) in parsed.query_pairs() {
        if v.is_empty() || is_env_placeholder(&v) {
            continue;
        }
        let name = k.to_ascii_lowercase();
        if is_secret_key_name(&k)
            || is_credential_flag(&format!("--{k}"))
            || matches!(
                name.as_str(),
                "key" | "sig" | "signature" | "access_token" | "x-amz-signature" | "code"
            )
        {
            found.push(v.into_owned());
        }
    }
    found
}

/// A credential in launch arguments: the argument's index, how it was
/// given, and the literal values to keep out of results.
struct ArgCredential {
    index: usize,
    label: String,
    values: Vec<String>,
}

/// The value itself, plus any password, token or key inside it when it is a URL.
fn value_and_url_parts(value: &str) -> Vec<String> {
    let mut values = vec![value.to_string()];
    if value.contains("://") {
        values.extend(url_credential_values(value));
    }
    values
}

/// Walks launch arguments once. `--flag=value` is split first, so a URL in
/// the value is never read as a flag name, and URL values give up their
/// parts as well as their whole text.
fn arg_credentials(args: &[String]) -> Vec<ArgCredential> {
    let mut found = Vec::new();
    let mut awaiting: Option<String> = None;
    for (index, arg) in args.iter().enumerate() {
        let n = index + 1;
        if let Some(flag) = awaiting.take() {
            if !arg.is_empty() && !is_env_placeholder(arg) {
                found.push(ArgCredential {
                    index,
                    label: format!("credential value for {flag} in arg #{n}"),
                    values: value_and_url_parts(arg),
                });
            }
            continue;
        }
        if arg.starts_with('-') {
            if let Some((flag, value)) = arg.split_once('=') {
                if is_credential_flag(flag) {
                    if !value.is_empty() && !is_env_placeholder(value) {
                        found.push(ArgCredential {
                            index,
                            label: format!("credential flag {flag} in arg #{n}"),
                            values: value_and_url_parts(value),
                        });
                    }
                } else {
                    let mut values = if value.contains("://") {
                        url_credential_values(value)
                    } else {
                        vec![]
                    };
                    if guestpass_tools::redact::redact(value).count > 0 {
                        values.push(value.to_string());
                    }
                    if !values.is_empty() {
                        found.push(ArgCredential {
                            index,
                            label: format!("arg #{n} credential"),
                            values,
                        });
                    }
                }
                continue;
            }
            if is_credential_flag(arg) {
                awaiting = Some(arg.clone());
                continue;
            }
        }
        if is_env_placeholder(arg) || is_plain_filesystem_path(arg) {
            continue;
        }
        let mut values = if arg.contains("://") {
            url_credential_values(arg)
        } else {
            vec![]
        };
        // NAME=value with a credential name, as given to `env`.
        if let Some((name, value)) = arg.split_once('=')
            && is_valid_env_ident(name)
            && is_secret_key_name(name)
            && !is_flag_or_metadata_key(name)
            && !value.is_empty()
            && !is_env_placeholder(value)
        {
            values.extend(value_and_url_parts(value));
        }
        // A token recognized by its pattern is held as given.
        if guestpass_tools::redact::redact(arg).count > 0 {
            values.push(arg.clone());
        }
        if !values.is_empty() {
            found.push(ArgCredential {
                index,
                label: format!("arg #{n} credential"),
                values,
            });
        }
    }
    found
}

/// Extracts literal credential values embedded in upstream launch `args` or
/// `url` userinfo/query parameters so `Upstreams::load` can register them in
/// `held_secrets` for output redaction.
pub(super) fn extract_arg_and_url_secrets(args: &[String], url: Option<&str>) -> Vec<String> {
    let mut secrets = Vec::new();
    if let Some(u) = url {
        secrets.extend(url_credential_values(u));
    }
    for credential in arg_credentials(args) {
        secrets.extend(credential.values);
    }
    secrets.sort();
    secrets.dedup();
    secrets
}

fn analyze_credentials_and_args(srv: &DiscoveredServer) -> Vec<String> {
    let mut findings = Vec::new();
    for (k, v) in &srv.env {
        if is_env_placeholder(v) {
            continue;
        }
        if (is_secret_key_name(k) && !is_flag_or_metadata_key(k))
            || guestpass_tools::redact::redact(v).count > 0
        {
            findings.push(format!("env {k}"));
        }
    }
    for (k, v) in &srv.headers {
        if is_env_placeholder(v) {
            continue;
        }
        let lower = k.to_ascii_lowercase();
        if lower == "authorization"
            || lower == "cookie"
            || ["api-key", "token", "secret"]
                .iter()
                .any(|w| lower.contains(w))
            || guestpass_tools::redact::redact(v).count > 0
        {
            findings.push(format!("header {k}"));
        }
    }
    if let Some(url) = &srv.url
        && (guestpass_tools::redact::redact(url).count > 0
            || !url_credential_values(url).is_empty())
    {
        findings.push("URL credential".into());
    }

    let mut seen = BTreeSet::new();
    for credential in arg_credentials(&srv.args) {
        if seen.insert(credential.index) {
            findings.push(credential.label);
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

fn inspect_ambient_host(home: &Path, cwd: &Path) -> (AmbientHostAudit, Vec<String>) {
    let mut shell_key_env_names: Vec<String> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let ks = k.to_str()?;
            let vs = v.to_str()?;
            is_secret_shell_env(ks, vs).then(|| ks.to_string())
        })
        .collect();
    shell_key_env_names.sort();
    shell_key_env_names.dedup();

    let ssh_private_keys = count_ssh_private_keys(&home.join(".ssh"));
    let (kube_active_context, kube_config_source) = read_active_kube_context(home);
    let (gcp_project, gcp_adc) = inspect_gcp(home);
    let aws_profiles = count_aws_profiles(&home.join(".aws"));
    let azure_authenticated = [
        "msal_token_cache.json",
        "accessTokens.json",
        "azureProfile.json",
    ]
    .iter()
    .any(|f| home.join(".azure").join(f).exists());
    let gh_authenticated = home.join(".config/gh/hosts.yml").exists();
    let pgpass_exists = home.join(".pgpass").exists();
    let postgres_env = shell_key_env_names
        .iter()
        .any(|k| matches!(k.as_str(), "DATABASE_URL" | "POSTGRES_URL" | "PGPASSWORD"));
    let postgres_config_present = pgpass_exists || postgres_env;

    let mut cli_tokens = Vec::new();
    for (label, paths) in [
        ("gh (GitHub)", vec![home.join(".config/gh/hosts.yml")]),
        (
            "stripe (Stripe)",
            vec![home.join(".config/stripe/config.toml")],
        ),
        (
            "vercel (Vercel)",
            vec![
                home.join(".config/vercel/auth.json"),
                home.join("Library/Application Support/com.vercel.cli/auth.json"),
            ],
        ),
        ("flyctl (Fly.io)", vec![home.join(".fly/config.yml")]),
        (
            "terraform",
            vec![home.join(".terraform.d/credentials.tfrc.json")],
        ),
        ("codex", vec![home.join(".codex/auth.json")]),
        ("gemini", vec![home.join(".gemini/oauth_creds.json")]),
    ] {
        if paths.iter().any(|p| p.exists()) {
            cli_tokens.push(label.to_string());
        }
    }

    let other_files_spec: [(&str, PathBuf); 7] = [
        ("~/.my.cnf", home.join(".my.cnf")),
        ("~/.git-credentials", home.join(".git-credentials")),
        ("~/.docker/config.json", home.join(".docker/config.json")),
        ("~/.npmrc", home.join(".npmrc")),
        ("~/.pypirc", home.join(".pypirc")),
        ("~/.netrc", home.join(".netrc")),
        ("./.env", cwd.join(".env")),
    ];
    let other_credential_files: Vec<String> = other_files_spec
        .iter()
        .filter(|(_, p)| p.exists())
        .map(|(l, _)| (*l).to_string())
        .collect();

    let mut host_credential_paths = Vec::new();
    for (label, present) in [
        ("~/.ssh", home.join(".ssh").exists()),
        ("~/.aws", home.join(".aws").exists()),
        ("~/.config/gcloud", home.join(".config/gcloud").exists()),
        ("~/.azure", home.join(".azure").exists()),
        ("~/.kube", home.join(".kube").exists()),
        ("~/.config/gh", home.join(".config/gh").exists()),
        ("~/.pgpass", pgpass_exists),
        (
            "~/.config/stripe/config.toml",
            home.join(".config/stripe/config.toml").exists(),
        ),
    ] {
        if present {
            host_credential_paths.push(label.to_string());
        }
    }
    host_credential_paths.extend(other_credential_files.iter().cloned());

    (
        AmbientHostAudit {
            shell_key_env_names,
            ssh_private_keys,
            kube_active_context,
            kube_config_source,
            gcp_project,
            gcp_adc,
            aws_profiles,
            azure_authenticated,
            gh_authenticated,
            postgres_config_present,
            cli_tokens,
            other_credential_files,
        },
        host_credential_paths,
    )
}

fn inspect_gcp(home: &Path) -> (Option<String>, bool) {
    let gcloud = home.join(".config/gcloud");
    let adc = gcloud.join("application_default_credentials.json").exists()
        || std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS")
            .map(PathBuf::from)
            .is_some_and(|p| p.exists());
    let active = read_bounded_file(&gcloud.join("active_config"), false)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        })
        .unwrap_or_else(|| "default".into());
    let proj = read_bounded_file(
        &gcloud
            .join("configurations")
            .join(format!("config_{active}")),
        false,
    )
    .ok()
    .and_then(|b| String::from_utf8(b).ok())
    .and_then(|text| {
        let mut in_core = false;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') && t.ends_with(']') {
                in_core = t == "[core]";
            } else if in_core
                && let Some((k, v)) = t.split_once('=')
                && k.trim() == "project"
                && !v.trim().is_empty()
            {
                return Some(v.trim().to_string());
            }
        }
        None
    });
    (proj, adc)
}

fn count_ssh_private_keys(ssh_dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(ssh_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            let Ok(ft) = e.file_type() else { return false };
            if !ft.is_file() {
                return false;
            }
            let name = e.file_name();
            let Some(name) = name.to_str() else {
                return false;
            };
            if name.ends_with(".pub")
                || name.starts_with('.')
                || matches!(
                    name,
                    "config"
                        | "known_hosts"
                        | "known_hosts.old"
                        | "authorized_keys"
                        | "authorized_keys2"
                        | "environment"
                )
            {
                return false;
            }
            read_bounded_file(&e.path(), true)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .is_some_and(|t| {
                    t.lines()
                        .next()
                        .is_some_and(|l| l.starts_with("-----BEGIN ") && l.contains("PRIVATE KEY"))
                })
        })
        .count()
}

fn read_active_kube_context(home: &Path) -> (Option<String>, Option<String>) {
    if let Some(kc) = std::env::var_os("KUBECONFIG")
        && !kc.is_empty()
    {
        for p in std::env::split_paths(&kc) {
            if let Some(ctx) = read_kube_current_context(&p) {
                return (Some(ctx), Some(display_path(&p, home)));
            }
        }
        return (None, None);
    }
    let default_path = home.join(".kube/config");
    let ctx = read_kube_current_context(&default_path);
    let src = ctx.as_ref().map(|_| "~/.kube/config".to_string());
    (ctx, src)
}

fn read_kube_current_context(kube_config: &Path) -> Option<String> {
    let bytes = read_bounded_file(kube_config, false).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("current-context:") {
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
                if let Some(inner) = line
                    .trim()
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                {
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

/// Fail-closed read-only classifier: returns `true` ONLY when MCP tool
/// metadata explicitly marks `readOnlyHint: true` and does not mark
/// `destructiveHint: true`. Unannotated tools default to gated (`"ask"`).
pub(super) fn is_confident_readonly(_name: &str, annotations: Option<&Value>) -> bool {
    let Some(ann) = annotations.and_then(Value::as_object) else {
        return false;
    };
    if ann.get("destructiveHint").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    ann.get("readOnlyHint").and_then(Value::as_bool) == Some(true)
}

pub(super) fn is_jsonrpc_response(msg: &Value) -> bool {
    msg.get("method").is_none() && (msg.get("result").is_some() || msg.get("error").is_some())
}

async fn write_probe_line(stdin: &mut tokio::process::ChildStdin, data: &[u8]) -> Result<()> {
    let map_err = |e: std::io::Error| {
        if matches!(
            e.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof
        ) {
            anyhow::anyhow!("the server exited before answering")
        } else {
            e.into()
        }
    };
    stdin.write_all(data).await.map_err(map_err)?;
    stdin.flush().await.map_err(map_err)?;
    Ok(())
}

async fn probe_stdio_tools(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    launch_dir: &Path,
    timeout: Duration,
) -> Result<Vec<ProbedTool>> {
    let mut child = Command::new(command)
        .args(args)
        .envs(env)
        .current_dir(launch_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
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
        write_probe_line(&mut stdin, init_line.as_bytes()).await?;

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
                bail!("response exceeded 1 MiB limit");
            }
            if n == 0 {
                bail!("the server exited before answering");
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if msg.get("method").and_then(Value::as_str) == Some("ping")
                && let Some(ping_id) = msg.get("id")
            {
                let mut pong =
                    serde_json::to_string(&json!({"jsonrpc": "2.0", "id": ping_id, "result": {}}))?;
                pong.push('\n');
                let _ = write_probe_line(&mut stdin, pong.as_bytes()).await;
                continue;
            }
            if !is_jsonrpc_response(&msg) {
                continue;
            }
            let id = msg.get("id").and_then(Value::as_i64);
            if id == Some(1) && !initialized {
                if msg.get("error").is_some() || !msg.get("result").is_some_and(Value::is_object) {
                    bail!("MCP initialize failed");
                }
                initialized = true;
                write_probe_line(
                    &mut stdin,
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
                )
                .await?;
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
                    if let Some(name) = t.get("name").and_then(Value::as_str) {
                        out.push(ProbedTool {
                            name: name.to_string(),
                            confident_readonly: is_confident_readonly(name, t.get("annotations")),
                        });
                    }
                }
                pages += 1;
                if let Some(cursor) = result
                    .get("nextCursor")
                    .and_then(Value::as_str)
                    .filter(|c| !c.is_empty())
                {
                    ensure!(pages < MAX_PROBE_PAGES, "tools/list exceeded page limit");
                    expected_list_id += 1;
                    let mut next = serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "id": expected_list_id,
                        "method": "tools/list",
                        "params": { "cursor": cursor }
                    }))?;
                    next.push('\n');
                    write_probe_line(&mut stdin, next.as_bytes()).await?;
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
    match path.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

pub(super) fn use_color(is_tty: bool) -> bool {
    is_tty && std::env::var_os("NO_COLOR").is_none()
}

/// How to use an `--upstreams` file from here, for this machine as it is
/// now: with an agent it has paired, the address that agent asks at; with
/// none, an agent on this machine, which needs nothing paired. `upstreams`
/// is the file as the user would type it; `gated` when some tools wait for
/// approval. Each line ends with a line break.
/// The next step for a scoped config. `agent` is "Claude Code" or "Codex",
/// the client on this machine the config came from.
pub(super) fn use_with(upstreams: &str, gated: bool, agent: &str) -> String {
    let quoted = shell_quote(upstreams);
    let control = if gated {
        " --control-file ~/.guestpass/control.json"
    } else {
        ""
    };
    let paired = super::trust::home_dir()
        .map(|home| !super::trust::load_best_effort(&home).is_empty())
        .unwrap_or(false);
    if paired {
        return format!(
            "Use it with your paired agent:\n  guestpass expose . --no-auto --upstreams {quoted}{control} --listen\n"
        );
    }
    let flag = if agent == "Codex" {
        "--codex"
    } else {
        "--claude"
    };
    format!(
        "Try it with {agent} here:\n  guestpass expose . --no-auto --upstreams {quoted}{control} --admit \"$(guestpass identity 2>/dev/null)\"\nthen, in another terminal, the connect line it prints, with --identity ~/.guestpass/ci.key {flag} if the line has no --identity.\nFor an agent on another machine, pair it first: guestpass pair\n"
    )
}

pub(super) fn shell_quote(arg: &str) -> String {
    let safe_rest = arg.strip_prefix("~/").unwrap_or(arg);
    if !safe_rest.is_empty()
        && safe_rest.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b':' | b'@')
        })
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

pub(crate) fn render_report(report: &AuditReport, color: bool, show_next_steps: bool) -> String {
    use std::fmt::Write;
    let (b, d, r, y, g, x) = if color {
        (
            "\x1b[1m", "\x1b[2m", "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "")
    };
    let mut out = String::new();
    let _ = writeln!(out, "{b}What an agent on this machine can reach{x}");

    // 1. Local MCP servers, one line each.
    let _ = writeln!(out);
    if report.servers.is_empty() && report.scoped_via_guestpass == 0 {
        let _ = writeln!(out, "No local MCP servers found.");
    } else {
        let _ = writeln!(out, "{b}MCP servers{x}");
        let width = report
            .servers
            .iter()
            .map(|s| s.name.chars().count())
            .max()
            .unwrap_or(0)
            .min(24);
        for srv in &report.servers {
            let client = srv.source.split(" (").next().unwrap_or(&srv.source);
            let tools = match &srv.probe_status {
                ProbeStatus::Probed if srv.mutating_tools.is_empty() => {
                    format!("{g}{} tools, all read-only{x}", srv.total_tools)
                }
                ProbeStatus::Probed => format!(
                    "{} tools, {r}{} can change things{x}",
                    srv.total_tools,
                    srv.mutating_tools.len()
                ),
                ProbeStatus::Skipped { .. } if srv.app_bundled => {
                    format!("{d}part of an installed app, left alone{x}")
                }
                ProbeStatus::Skipped { reason } if reason.starts_with("checkout config") => {
                    format!(
                        "{d}{} (checkout, pass --probe-project to inspect){x}",
                        srv.transport
                    )
                }
                ProbeStatus::Skipped { .. } => format!("{d}{}{x}", srv.transport),
                ProbeStatus::Failed { error } => format!("{y}probe failed: {error}{x}"),
            };
            let mut line = format!("  {b}{:<width$}{x}  {client} · {tools}", srv.name);
            if !srv.credential_findings.is_empty() {
                let _ = write!(
                    line,
                    " · {y}{}{x} in config",
                    srv.credential_findings.join(", ")
                );
            }
            if !srv.broad_path_findings.is_empty() {
                let _ = write!(line, " · {r}{}{x}", srv.broad_path_findings.join("; "));
            }
            let _ = writeln!(out, "{line}");
        }
        if report.scoped_via_guestpass > 0 {
            let _ = writeln!(
                out,
                "  {g}{}{} already go{} through guestpass{x}",
                report.scoped_via_guestpass,
                if report.servers.is_empty() {
                    ""
                } else {
                    " more"
                },
                if report.scoped_via_guestpass == 1 {
                    "es"
                } else {
                    ""
                }
            );
        }
    }

    // 2. Host access: what a recipe can share, then the rest in one line.
    let amb = &report.ambient_host;
    let has_recipe_host = amb.ssh_private_keys > 0
        || amb.kube_active_context.is_some()
        || amb.postgres_config_present;
    if has_recipe_host || has_other_host(amb) {
        let _ = writeln!(out);
        let _ = writeln!(out, "{b}Host access{x}");
        if let Some(ctx) = &amb.kube_active_context {
            let _ = writeln!(
                out,
                "  kubectl   context {y}{ctx}{x} {d}· recipe k8s-readonly{x}"
            );
        }
        if amb.ssh_private_keys > 0 {
            let _ = writeln!(
                out,
                "  SSH       {} private key{} {d}· recipe servers, or expose --ssh-sign-in{x}",
                amb.ssh_private_keys,
                plural(amb.ssh_private_keys)
            );
        }
        if amb.postgres_config_present {
            let _ = writeln!(
                out,
                "  Postgres  credentials found {d}· recipe postgres-readonly{x}"
            );
        }
        let mut other = Vec::new();
        if amb.gcp_project.is_some() || amb.gcp_adc {
            other.push("GCP".to_string());
        }
        if amb.aws_profiles > 0 {
            other.push("AWS".into());
        }
        if amb.azure_authenticated {
            other.push("Azure".into());
        }
        if !amb.shell_key_env_names.is_empty() {
            other.push(format!(
                "{} shell key{}",
                amb.shell_key_env_names.len(),
                plural(amb.shell_key_env_names.len())
            ));
        }
        other.extend(
            amb.cli_tokens
                .iter()
                .map(|t| t.split(" (").next().unwrap_or(t).to_string()),
        );
        other.extend(amb.other_credential_files.iter().cloned());
        if !other.is_empty() {
            let _ = writeln!(
                out,
                "  Also      {} {d}(no recipe yet){x}",
                other.join(", ")
            );
        }
    }

    // 3. At most two next steps.
    if !show_next_steps {
        return out;
    }
    let mut steps: Vec<(String, String)> = Vec::new();
    let own_stdio = |client: &str| {
        report.servers.iter().any(|s| {
            s.owner_controlled
                && s.command.is_some()
                && s.startable()
                && s.source.starts_with(client)
        })
    };
    if own_stdio("Claude Code") {
        steps.push((
            "Watch a Claude Code session and keep only the tools it uses:".into(),
            "guestpass tap --claude".into(),
        ));
    }
    if own_stdio("Codex CLI") {
        steps.push((
            "Watch a Codex session and keep only the tools it uses:".into(),
            "guestpass tap --codex".into(),
        ));
    }
    if let Some(top) = first_server_to_scope(&report.servers) {
        let unprobed = report.servers.iter().any(|s| {
            s.owner_controlled
                && s.command.is_some()
                && s.startable()
                && matches!(s.probe_status, ProbeStatus::Skipped { .. })
        });
        if unprobed {
            steps.push((
                "List each server's tools (starts them briefly):".into(),
                "guestpass audit --probe".into(),
            ));
        } else {
            let slug = sanitize_server_name(&top.name);
            steps.push((
                format!(
                    "Write a config for `{}` that asks before changes:",
                    top.name
                ),
                format!(
                    "guestpass audit --generate {} --out {}",
                    shell_quote(&top.name),
                    shell_quote(&format!("~/.guestpass/upstreams/{slug}.json"))
                ),
            ));
        }
        steps.truncate(2);
        let _ = writeln!(out);
        let _ = writeln!(out, "{b}Next{x}");
        for (what, command) in steps {
            let _ = writeln!(out, "  {what}");
            let _ = writeln!(out, "    {command}");
        }
        return out;
    }

    // No MCP server to scope: offer the recipes that fit, without assuming
    // the owner wants an agent to use any of them.
    let mut offers = Vec::new();
    if amb.kube_active_context.is_some() {
        offers.push((
            "Check one Kubernetes deployment, read-only:",
            "guestpass preset new k8s --from k8s-readonly",
        ));
    }
    if amb.ssh_private_keys > 0 {
        offers.push((
            "Run named commands on your servers, no shell:",
            "guestpass preset new ops --from servers",
        ));
    }
    if amb.postgres_config_present {
        offers.push((
            "Run read-only queries you approve one by one:",
            "guestpass preset new db --from postgres-readonly",
        ));
    }
    let _ = writeln!(out);
    if offers.is_empty() {
        let _ = writeln!(
            out,
            "{b}Next{x}  Try a session on a sample project: guestpass demo"
        );
    } else {
        let _ = writeln!(out, "{b}Next{x}, only if you want an agent to:");
        for (what, command) in offers {
            let _ = writeln!(out, "  {what}");
            let _ = writeln!(out, "    {command}");
        }
        let _ = writeln!(
            out,
            "  Or try a session on a sample project: guestpass demo"
        );
    }
    out
}

/// The client a server's config belongs to, for the next step's wording.
fn agent_of(report: &AuditReport, server: &str) -> &'static str {
    match report.servers.iter().find(|s| s.name == server) {
        Some(s) if s.source.starts_with("Codex CLI") => "Codex",
        _ => "Claude Code",
    }
}

/// Credentials found that no recipe shares yet.
fn has_other_host(amb: &AmbientHostAudit) -> bool {
    amb.gcp_project.is_some()
        || amb.gcp_adc
        || amb.aws_profiles > 0
        || amb.azure_authenticated
        || !amb.shell_key_env_names.is_empty()
        || !amb.cli_tokens.is_empty()
        || !amb.other_credential_files.is_empty()
}

fn first_server_to_scope(servers: &[ServerAudit]) -> Option<&ServerAudit> {
    servers
        .iter()
        .filter(|s| {
            s.command.is_some()
                && s.startable()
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
    let trimmed = out.trim_matches('-');
    let trimmed = if trimmed.is_empty() {
        "server"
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
        assert!(!is_confident_readonly("get_settings", None));
        assert!(!is_confident_readonly("list_datasets", None));
        assert!(!is_confident_readonly("writeFile", None));
        assert!(!is_confident_readonly("manage_account", None));
        assert!(is_confident_readonly(
            "run_readonly_query",
            Some(&json!({"readOnlyHint": true}))
        ));
        assert!(!is_confident_readonly(
            "get_thing",
            Some(&json!({"readOnlyHint": true, "destructiveHint": true}))
        ));
        assert!(!is_confident_readonly(
            "get_thing",
            Some(&json!({"readOnlyHint": false}))
        ));
    }

    #[test]
    fn shell_env_check_rejects_boolean_and_flag_false_positives() {
        assert!(!is_secret_shell_env(
            "CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH",
            "1"
        ));
        assert!(!is_secret_shell_env("MY_AUTH_ENABLED", "true"));
        assert!(!is_secret_shell_env("AUTH_TIMEOUT", "30000"));
        assert!(!is_secret_shell_env("TOKEN_COUNT", "12345678"));
        assert!(is_secret_shell_env(
            "GITHUB_TOKEN",
            "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"
        ));
        let synthetic_stripe = format!("{}_{}_{}", "sk", "live", "51H1234567890ABCDEFGHIJKLMNOP");
        assert!(is_secret_shell_env("MY_LIVE_STRIPE", &synthetic_stripe));
        assert!(is_secret_shell_env(
            "DATABASE_URL",
            "postgresql://admin:secret@db.internal:5432/app"
        ));
    }

    #[test]
    fn scoped_guestpass_entry_excludes_tap() {
        assert!(is_scoped_guestpass_entry(
            Some("guestpass"),
            &["standby".into()]
        ));
        assert!(!is_scoped_guestpass_entry(
            Some("guestpass"),
            &["tap".into(), "--".into(), "npx".into()]
        ));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn parses_codex_toml_mcp_servers() {
        let toml = r#"
[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[mcp_servers.github.env]
GITHUB_PERSONAL_ACCESS_TOKEN = "ghp_dummy123"

[mcp_servers."remote-db"]
url = "https://db.example.com/mcp"
http_headers = { Authorization = "Bearer tok_123" }
"#;
        let parsed = parse_codex_mcp_toml(toml).unwrap();
        assert_eq!(parsed["mcpServers"]["github"]["command"], "npx");
        assert_eq!(
            parsed["mcpServers"]["github"]["env"]["GITHUB_PERSONAL_ACCESS_TOKEN"],
            "ghp_dummy123"
        );
        assert_eq!(
            parsed["mcpServers"]["remote-db"]["headers"]["Authorization"],
            "Bearer tok_123"
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn credentials_without_a_recipe_are_not_offered_as_shareable() {
        let report = AuditReport {
            scanned_configs: vec![],
            servers: vec![],
            scoped_via_guestpass: 0,
            ambient_host: AmbientHostAudit {
                gcp_project: Some("proj".into()),
                ssh_private_keys: 1,
                ..Default::default()
            },
            host_credential_paths: vec![],
            summary: AuditSummary {
                total_servers: 0,
                stdio_servers: 0,
                probed_servers: 0,
                total_tools: 0,
                mutating_tools: 0,
                plaintext_credentials: 0,
                broad_paths: 0,
                ambient_shell_key_names: 0,
            },
        };
        let text = render_report(&report, false, true);
        let ssh = text.find("SSH ").unwrap();
        let other = text.find("Also      GCP (no recipe yet)").unwrap();
        assert!(ssh < other, "{text}");
        // Only GCP: no recipe line.
        let mut only_gcp = report.clone();
        only_gcp.ambient_host.ssh_private_keys = 0;
        let text = render_report(&only_gcp, false, true);
        assert!(
            !text.contains("· recipe") && text.contains("GCP (no recipe yet)"),
            "{text}"
        );
    }

    #[test]
    fn next_steps_offer_only_the_recipes_that_fit_and_ask_first() {
        let mut report = AuditReport {
            scanned_configs: vec![],
            servers: vec![],
            scoped_via_guestpass: 0,
            ambient_host: AmbientHostAudit {
                kube_active_context: Some("gke_p_z_c".into()),
                ..Default::default()
            },
            host_credential_paths: vec![],
            summary: AuditSummary {
                total_servers: 0,
                stdio_servers: 0,
                probed_servers: 0,
                total_tools: 0,
                mutating_tools: 0,
                plaintext_credentials: 0,
                broad_paths: 0,
                ambient_shell_key_names: 0,
            },
        };
        let text = render_report(&report, false, true);
        let steps = &text[text.find("Next").unwrap_or(0)..];
        assert!(
            steps.starts_with("Next, only if you want an agent")
                && steps.contains("guestpass preset new k8s --from k8s-readonly")
                && !steps.contains("--from servers")
                && steps.contains("guestpass demo"),
            "{text}"
        );
        // Without a cluster, no Kubernetes step.
        report.ambient_host.kube_active_context = None;
        report.ambient_host.ssh_private_keys = 2;
        let text = render_report(&report, false, true);
        assert!(
            !text.contains("k8s-readonly") && text.contains("--from servers"),
            "{text}"
        );
        // Only credentials with no recipe: the general step.
        report.ambient_host.ssh_private_keys = 0;
        report.ambient_host.aws_profiles = 1;
        let text = render_report(&report, false, true);
        assert!(
            text.contains("guestpass demo") && !text.contains("only if you want"),
            "{text}"
        );
        // Every server already goes through guestpass: no "more".
        report.scoped_via_guestpass = 2;
        let text = render_report(&report, false, true);
        assert!(text.contains("  2 already go through guestpass"), "{text}");
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn app_helpers_and_disabled_servers_are_not_suggested() {
        let toml = r#"
[mcp_servers.node_repl]
command = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"

[mcp_servers.off]
command = "python3"
enabled = false
"#;
        let parsed = parse_codex_mcp_toml(toml).unwrap();
        assert_eq!(parsed["mcpServers"]["off"]["enabled"], false);
        let mut out = Vec::new();
        collect_server_map(
            parsed["mcpServers"].as_object().unwrap(),
            "Codex CLI",
            Path::new("/x"),
            Path::new("/x"),
            None,
            true,
            None,
            &mut BTreeSet::new(),
            &mut out,
            &mut 0,
        );
        assert_eq!(out.len(), 1);
        assert!(is_app_bundled(out[0].command.as_deref().unwrap()));
        assert!(!is_app_bundled("/usr/local/bin/github-mcp"));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn multi_line_toml_arrays_are_read_and_unreadable_args_mark_the_server() {
        let toml = r#"
[mcp_servers.db]
command = "npx"
args = [
  "-y", # the package
  "@example/db-mcp",
  "--read-only",
]

[mcp_servers.odd]
command = "run"
args = ["a", 3]
"#;
        let parsed = parse_codex_mcp_toml(toml).unwrap();
        assert_eq!(
            parsed["mcpServers"]["db"]["args"],
            serde_json::json!(["-y", "@example/db-mcp", "--read-only"])
        );
        assert_eq!(parsed["mcpServers"]["odd"]["args_unreadable"], true);
    }

    #[test]
    fn credentials_in_flags_and_urls_are_found_whole_and_in_parts() {
        let args: Vec<String> = [
            "--database-url",
            "postgres://alice:opaque-pass-42@db/app",
            "--url=https://h/mcp?api_token=opaque-key-123",
            "--endpoint=https://h/mcp?key=opaque-service-key",
            "https://ghp1234567890abcdefghij@api.example.com/mcp",
            "https://git@github.com/org/repo",
            "--password=abc123",
        ]
        .map(String::from)
        .to_vec();
        let found = extract_arg_and_url_secrets(&args, None);
        for value in [
            "postgres://alice:opaque-pass-42@db/app",
            "opaque-pass-42",
            "opaque-key-123",
            "opaque-service-key",
            "ghp1234567890abcdefghij",
            "abc123",
        ] {
            assert!(found.iter().any(|f| f == value), "a value is missing");
        }
        assert!(!found.iter().any(|f| f == "git"));
        // A URL in a --flag=value is read as a value, not as the flag.
        assert!(!found.iter().any(|f| f.starts_with("--")));
        let srv = DiscoveredServer {
            name: "x".into(),
            source: "test".into(),
            config_path: PathBuf::from("/x"),
            owner_controlled: true,
            launch_dir: None,
            command: Some("x".into()),
            args,
            env: BTreeMap::new(),
            url: None,
            headers: BTreeMap::new(),
            unreadable: false,
        };
        let findings = analyze_credentials_and_args(&srv);
        assert_eq!(findings.len(), 5, "{findings:?}");
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn codex_configs_are_read_as_toml_inline_tables_and_cwd_included() {
        let toml = r#"
[mcp_servers]
github = { command = '''python3''', args = ["server.py"], cwd = "/workspace" }

[mcp_servers.notes]
command = "notes"
cwd = "tools"
"#;
        let parsed = parse_codex_mcp_toml(toml).unwrap();
        assert_eq!(parsed["mcpServers"]["github"]["command"], "python3");
        let mut out = Vec::new();
        collect_server_map(
            parsed["mcpServers"].as_object().unwrap(),
            "Codex CLI",
            Path::new("/x"),
            Path::new("/x"),
            None,
            true,
            Some(Path::new("/home/me")),
            &mut BTreeSet::new(),
            &mut out,
            &mut 0,
        );
        let dir = |name: &str| {
            out.iter()
                .find(|s| s.name == name)
                .and_then(|s| s.launch_dir.clone())
                .unwrap()
        };
        assert_eq!(dir("github"), PathBuf::from("/workspace"));
        assert_eq!(dir("notes"), PathBuf::from("/home/me/tools"));
        assert!(parse_codex_mcp_toml("[mcp_servers\ncommand = 1").is_err());
    }

    #[test]
    fn pattern_tokens_and_named_assignments_are_held_too() {
        let token = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let args: Vec<String> = vec![
            format!("--option={token}"),
            "DEMO_API_KEY=opaque-pwd-42".into(),
            "LOG_LEVEL=debug".into(),
        ];
        let found = extract_arg_and_url_secrets(&args, None);
        assert!(found.contains(&token));
        assert!(found.iter().any(|f| f == "opaque-pwd-42"));
        assert!(!found.iter().any(|f| f == "debug"));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn jsonc_comments_and_trailing_commas_are_read() {
        let text = "{\n  // VS Code\n  \"servers\": {\n    \"db\": { \"command\": \"x\", \"args\": [\"a//b\", \"c,]\"], },\n    /* old */\n  },\n}";
        let doc: Value = serde_json::from_str(&strip_jsonc(text)).unwrap();
        assert_eq!(
            doc["servers"]["db"]["args"],
            serde_json::json!(["a//b", "c,]"])
        );
        let plain = r#"{"a": [1, 2], "b": "x"}"#;
        assert_eq!(strip_jsonc(plain), plain);
    }

    #[test]
    fn toml_errors_do_not_quote_the_config() {
        let err =
            parse_codex_mcp_toml("[mcp_servers.x]\nGITHUB_TOKEN = \"opaque-secret\" trailing\n")
                .err()
                .map(|e| format!("{e:#}"))
                .unwrap_or_default();
        assert!(err.contains("line 2"), "{err}");
        assert!(!err.contains("opaque-secret"));
    }

    #[test]
    fn a_url_in_a_named_assignment_gives_up_its_password() {
        let args = vec!["DATABASE_URL=postgres://alice:opaque-pwd-42@db/app".to_string()];
        let found = extract_arg_and_url_secrets(&args, None);
        assert!(found.iter().any(|f| f == "opaque-pwd-42"));
    }

    #[test]
    fn registry_tokens_and_plain_word_passwords_count_as_keys() {
        assert!(is_secret_shell_env(
            "CARGO_REGISTRY_TOKEN",
            "cioAbCdEf0123456789xyz"
        ));
        assert!(!is_secret_shell_env("CARGO_HOME", "/Users/x/.cargo"));
        assert!(is_secret_shell_env(
            "PGPASSWORD",
            "correcthorsebatterystaple"
        ));
        assert!(!is_secret_shell_env("PGPASSWORD", "${PGPASSWORD}"));
    }

    #[cfg(unix)]
    #[test]
    fn a_config_linked_from_inside_the_checkout_is_the_checkout_s() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = dir.path().join("home");
        let checkout = dir.path().join("checkout");
        std::fs::create_dir_all(home.join("x"))?;
        std::fs::create_dir_all(checkout.join("nested"))?;
        let target = dir.path().join("servers.json");
        std::fs::write(&target, "{}")?;
        let link = checkout.join("nested/servers.json");
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(config_is_owner_controlled(&target, &checkout, &home));
        assert!(!config_is_owner_controlled(&link, &checkout, &home));
        Ok(())
    }

    #[tokio::test]
    async fn generated_audit_config_loads_with_upstreams() -> Result<()> {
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
            probe: false,
            no_probe: false,
            probe_project: false,
            probe_timeout: 6,
            generate: Some("github".into()),
            out: Some(dir.path().join("starter.json")),
            json: false,
        };
        let report = run_audit(&args, &home, dir.path()).await?;
        let starter_path = dir.path().join("starter.json");
        let summary = generate_starter_policy(&report, "github", &starter_path, false)?;
        assert_eq!(summary.total_tools, 2);
        assert_eq!(summary.ask_tools, 1);

        let (upstreams, targets) = super::super::upstream::Upstreams::load(&starter_path).await?;
        assert_eq!(targets.len(), 2);
        assert_eq!(
            upstreams.ask,
            vec![("github".to_string(), "create_issue".to_string())]
        );
        Ok(())
    }
}

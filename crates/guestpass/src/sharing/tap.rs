//! Live MCP stdio traffic inspector and record-to-policy generator (`guestpass tap`).
//!
//! Sits transparently between an MCP client and a stdio MCP server, forwards
//! every JSON-RPC line unchanged without blocking calls, logs safe call metadata
//! (tool name, argument keys/size, latency, mutating status, and secret-pattern
//! counts — never raw argument or response values) to stderr and an optional
//! private `0600` log file, and generates a least-privilege `--upstreams`
//! configuration containing only confirmed tools observed during the session.

use super::audit::{
    DiscoveredServer, codex_key_ok, discover_claude_code_servers, discover_codex_servers,
    ensure_private_dir, is_app_bundled, is_confident_readonly, is_jsonrpc_response,
    sanitize_server_name, use_color,
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::io::{IsTerminal, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;

const LOG_QUEUE_CAPACITY: usize = 256;
const FORWARD_CHUNK_BYTES: usize = 8 * 1024;
const MAX_INSPECT_LINE_BYTES: usize = 256 * 1024;

#[derive(Args, Clone, Debug)]
pub struct Tap {
    /// Start Claude Code with a temporary MCP config wrapping every stdio MCP
    /// server in `~/.claude.json` with `guestpass tap` (leaving `~/.claude.json`
    /// untouched). Logs and generated configs are written under `~/.guestpass/tap/`.
    #[arg(long, conflicts_with_all = ["name", "log", "out", "codex"])]
    pub claude: bool,
    /// Start Codex with every stdio MCP server in `~/.codex/config.toml`
    /// wrapped with `guestpass tap`, through `-c` overrides (the file is
    /// untouched). Logs and generated configs are written under `~/.guestpass/tap/`.
    #[arg(long, conflicts_with_all = ["name", "log", "out"])]
    pub codex: bool,
    /// Override the Codex binary path for `--codex` (hidden; for tests).
    #[arg(long = "codex-bin", hide = true, default_value = "codex")]
    pub codex_bin: PathBuf,
    /// Project directory used with `--claude` to also pick up project-scoped
    /// MCP servers from `~/.claude.json`.
    #[arg(long = "dir", value_name = "PATH", default_value = ".")]
    pub dir: PathBuf,
    /// Override the Claude Code binary path for `--claude` (hidden; for tests).
    #[arg(long = "claude-bin", hide = true, default_value = "claude")]
    pub claude_bin: PathBuf,
    /// Upstream server name used in logs and the generated `--upstreams` config
    /// (defaults to the command's basename).
    #[arg(long = "name", value_name = "NAME")]
    pub name: Option<String>,
    /// Append live tap lines and summary to a private (`chmod 600`) log file
    /// (helpful when an MCP client hides stderr).
    #[arg(long = "log", value_name = "PATH")]
    pub log: Option<PathBuf>,
    /// Write the generated least-privilege `--upstreams` JSON to PATH on exit
    /// (`chmod 600`, refusing symlinks).
    #[arg(long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Forward the upstream MCP server's raw stderr to this terminal (off by
    /// default so server diagnostics do not leak credentials into logs).
    #[arg(long)]
    pub show_server_stderr: bool,
    /// Do not print the generated `--upstreams` JSON on exit.
    #[arg(long)]
    pub no_policy: bool,
    /// Set by `--claude` and `--codex` for each server they wrap: this tap
    /// makes PATH.running when it starts and renames it to PATH once its
    /// `--out` is written, so the launcher knows when to read it.
    #[arg(long = "done-file", hide = true, value_name = "PATH")]
    pub done_file: Option<PathBuf>,
    /// Command and arguments of the stdio MCP server to wrap (or extra args
    /// passed through to Claude Code or Codex with `--claude` or `--codex`).
    #[arg(
        required_unless_present_any = ["claude", "codex"],
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    pub command: Vec<String>,
}

struct PendingCall {
    tool: String,
    started: Instant,
}

#[derive(Default)]
struct ToolStats {
    calls: usize,
    errors: usize,
    confirmed: bool,
    secret_hits: u32,
}

struct LogLine {
    plain: String,
    colored: String,
}

impl LogLine {
    fn same(text: String) -> Self {
        Self {
            colored: text.clone(),
            plain: text,
        }
    }
}

pub(crate) struct TapRecorder {
    server_name: String,
    command: String,
    args: Vec<String>,
    /// Maps discovered tool name -> `confident_readonly`.
    exposed_tools: BTreeMap<String, bool>,
    /// Staging buffer for an in-progress paginated `tools/list` sequence.
    staged_catalog: BTreeMap<String, bool>,
    /// True once at least one complete (non-truncated) `tools/list` finished
    /// and has not been invalidated by `notifications/tools/list_changed`.
    catalog_complete: bool,
    /// True when the latest `tools/list` response returned a non-empty `nextCursor`,
    /// meaning the client did not fetch the full catalog.
    catalog_incomplete: bool,
    observed: BTreeMap<String, ToolStats>,
    pending_calls: HashMap<String, PendingCall>,
    /// Maps in-flight `tools/list` request id -> its cursor (`None` for a
    /// first page).
    pending_list_ids: HashMap<String, Option<String>>,
    /// True while every page since the latest first page was read, each
    /// asked for with the cursor the page before it returned. A page that
    /// could not be inspected, or one from another sequence, breaks it until
    /// the next first page.
    sequence_intact: bool,
    /// The `nextCursor` of the latest page in the staged sequence.
    expected_cursor: Option<String>,
    total_calls: usize,
    total_gated_calls: usize,
    total_secret_hits: u32,
}

impl TapRecorder {
    pub(crate) fn new(server_name: String, command: String, args: Vec<String>) -> Self {
        Self {
            server_name,
            command,
            args,
            exposed_tools: BTreeMap::new(),
            staged_catalog: BTreeMap::new(),
            catalog_complete: false,
            catalog_incomplete: false,
            observed: BTreeMap::new(),
            pending_calls: HashMap::new(),
            pending_list_ids: HashMap::new(),
            sequence_intact: false,
            expected_cursor: None,
            total_calls: 0,
            total_gated_calls: 0,
            total_secret_hits: 0,
        }
    }

    fn is_tool_readonly(&self, tool: &str) -> bool {
        self.exposed_tools.get(tool).copied().unwrap_or(false)
    }

    fn on_client_line(&mut self, line: &str) -> Option<LogLine> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let msg: Value = serde_json::from_str(trimmed).ok()?;
        let method = msg.get("method").and_then(Value::as_str)?;
        let id_key = msg.get("id").filter(|v| !v.is_null()).map(Value::to_string);

        if method == "tools/list" {
            if let Some(id) = id_key {
                let cursor = msg
                    .get("params")
                    .and_then(|p| p.get("cursor"))
                    .and_then(Value::as_str)
                    .filter(|c| !c.is_empty())
                    .map(String::from);
                self.pending_list_ids.insert(id, cursor);
            }
            return None;
        }

        if method == "tools/call" {
            let params = msg.get("params")?;
            let tool = params.get("name").and_then(Value::as_str)?.to_string();
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let raw_args = serde_json::to_string(&arguments).unwrap_or_else(|_| "{}".into());
            let secret_hits = scan_secret_count(&raw_args);
            let readonly = self.is_tool_readonly(&tool);

            self.total_calls += 1;
            if !readonly {
                self.total_gated_calls += 1;
            }
            self.total_secret_hits += secret_hits;

            let in_catalog = self.exposed_tools.contains_key(&tool);
            let entry = self.observed.entry(tool.clone()).or_default();
            entry.calls += 1;
            if in_catalog {
                entry.confirmed = true;
            }
            entry.secret_hits += secret_hits;
            let confirmed_so_far = entry.confirmed;

            if let Some(id) = id_key {
                self.pending_calls.insert(
                    id,
                    PendingCall {
                        tool: tool.clone(),
                        started: Instant::now(),
                    },
                );
            }

            let display_tool = safe_display_tool_name(&tool, confirmed_so_far);
            let meta = summarize_arguments(&arguments, raw_args.len());
            let secret_plain = if secret_hits > 0 {
                format!(
                    "  [!] {} secret pattern{} in args",
                    secret_hits,
                    if secret_hits == 1 { "" } else { "s" }
                )
            } else {
                String::new()
            };
            let secret_colored = if secret_hits > 0 {
                format!("  \x1b[33m{}\x1b[0m", secret_plain.trim_start())
            } else {
                String::new()
            };
            let ts = utc_hms();
            let (tag_plain, tag_colored) = if readonly {
                ("", "")
            } else {
                (" [MUTATING]", " \x1b[31m[MUTATING]\x1b[0m")
            };
            return Some(LogLine {
                plain: format!("{ts}  CALL{tag_plain}  {display_tool}  {meta}{secret_plain}"),
                colored: format!(
                    "\x1b[2m{ts}\x1b[0m  CALL{tag_colored}  \x1b[1m{display_tool}\x1b[0m  {meta}{secret_colored}"
                ),
            });
        }

        None
    }

    fn on_server_line(&mut self, line: &str) -> Option<LogLine> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let msg: Value = serde_json::from_str(trimmed).ok()?;
        if msg.get("method").and_then(Value::as_str) == Some("notifications/tools/list_changed") {
            self.forget_catalog(false);
            return None;
        }
        if !is_jsonrpc_response(&msg) {
            return None;
        }
        let id_key = msg
            .get("id")
            .filter(|v| !v.is_null())
            .map(Value::to_string)?;

        if let Some(cursor) = self.pending_list_ids.remove(&id_key) {
            if let Some(result) = msg.get("result")
                && let Some(tools) = result.get("tools").and_then(Value::as_array)
            {
                match cursor {
                    None => {
                        self.staged_catalog.clear();
                        self.sequence_intact = true;
                    }
                    // Not the page the staged sequence asked for next: an
                    // overlapping or repeated fetch.
                    Some(c) if self.expected_cursor.as_deref() != Some(c.as_str()) => {
                        self.sequence_intact = false;
                    }
                    Some(_) => {}
                }
                for t in tools {
                    let Some(name) = t.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let readonly = is_confident_readonly(name, t.get("annotations"));
                    self.staged_catalog.insert(name.to_string(), readonly);
                    if let Some(obs) = self.observed.get_mut(name) {
                        obs.confirmed = true;
                    }
                }
                self.expected_cursor = result
                    .get("nextCursor")
                    .and_then(Value::as_str)
                    .filter(|c| !c.is_empty())
                    .map(String::from);
                if self.expected_cursor.is_some() {
                    self.catalog_incomplete = true;
                    self.catalog_complete = false;
                    self.exposed_tools = self.staged_catalog.clone();
                } else {
                    // Complete only when every page from the first was read.
                    self.catalog_complete = self.sequence_intact;
                    self.catalog_incomplete = !self.sequence_intact;
                    self.exposed_tools = std::mem::take(&mut self.staged_catalog);
                    // Ended: a later page without a new first page is partial.
                    self.sequence_intact = false;
                }
                let gated_count = self.exposed_tools.values().filter(|&&ro| !ro).count();
                let ts = utc_hms();
                let plus = if self.catalog_incomplete { "+" } else { "" };
                let partial = if self.catalog_incomplete {
                    ", partial list"
                } else {
                    ""
                };
                let plain = format!(
                    "{ts}  LIST  {}{plus} tools listed ({gated_count} mutating/unannotated{partial})",
                    self.exposed_tools.len()
                );
                let colored = format!(
                    "\x1b[2m{ts}\x1b[0m  LIST  {}{plus} tools listed (\x1b[31m{gated_count} mutating/unannotated\x1b[0m{partial})",
                    self.exposed_tools.len()
                );
                return Some(LogLine { plain, colored });
            }
            return None;
        }

        if let Some(pending) = self.pending_calls.remove(&id_key) {
            let elapsed_ms = pending.started.elapsed().as_millis();
            let rpc_err = msg.get("error").is_some();
            let tool_err = msg
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(Value::as_bool)
                == Some(true);
            let is_err = rpc_err || tool_err;
            let secret_hits = scan_secret_count(trimmed);
            self.total_secret_hits += secret_hits;

            let mut verified = self.exposed_tools.contains_key(&pending.tool);
            if let Some(entry) = self.observed.get_mut(&pending.tool) {
                if is_err {
                    entry.errors += 1;
                }
                // Confirm the tool exists when the server returned a normal result
                // (not a JSON-RPC protocol/unknown-tool error).
                if !rpc_err {
                    entry.confirmed = true;
                    verified = true;
                }
                entry.secret_hits += secret_hits;
            }

            let display_tool = safe_display_tool_name(&pending.tool, verified);
            let status_plain = if is_err { "ERR " } else { "OK  " };
            let status_colored = if is_err {
                "\x1b[31mERR \x1b[0m"
            } else {
                "\x1b[32mOK  \x1b[0m"
            };
            let secret_plain = if secret_hits > 0 {
                format!(
                    "  [!] {} secret pattern{} in response",
                    secret_hits,
                    if secret_hits == 1 { "" } else { "s" }
                )
            } else {
                String::new()
            };
            let secret_colored = if secret_hits > 0 {
                format!("  \x1b[33m{}\x1b[0m", secret_plain.trim_start())
            } else {
                String::new()
            };
            let ts = utc_hms();
            let size = format_bytes(trimmed.len());
            return Some(LogLine {
                plain: format!(
                    "{ts}  {status_plain}  {display_tool}  ({elapsed_ms}ms, {size}){secret_plain}",
                ),
                colored: format!(
                    "\x1b[2m{ts}\x1b[0m  {status_colored}  {display_tool}  \x1b[2m({elapsed_ms}ms, {size})\x1b[0m{secret_colored}",
                ),
            });
        }

        None
    }

    /// Drops what the catalog said, including list requests still in flight,
    /// so nothing read before can count as read-only again. `partial` marks
    /// the catalog as not fully seen.
    fn forget_catalog(&mut self, partial: bool) {
        self.exposed_tools.clear();
        self.staged_catalog.clear();
        self.pending_list_ids.clear();
        self.sequence_intact = false;
        self.expected_cursor = None;
        self.catalog_complete = false;
        self.catalog_incomplete = partial;
    }

    /// A line too large to inspect was passed on unread, either way: it may
    /// have been a catalog that changed, or a list request whose answer
    /// would go unread, so the read-only evidence goes.
    pub(crate) fn line_skipped(&mut self) {
        self.forget_catalog(true);
    }

    /// Re-evaluates every confirmed observed tool against the latest catalog
    /// (failing closed into `"ask"` for any tool without explicit `readOnlyHint: true`,
    /// and omitting tools removed from a refreshed complete catalog).
    fn confirmed_tools_and_ask(&self) -> (Vec<String>, Vec<String>) {
        let mut tools = Vec::new();
        let mut ask = Vec::new();
        for (name, st) in &self.observed {
            if !st.confirmed {
                continue;
            }
            if self.catalog_complete && !self.exposed_tools.contains_key(name) {
                continue;
            }
            tools.push(name.clone());
            if !self.is_tool_readonly(name) {
                ask.push(name.clone());
            }
        }
        (tools, ask)
    }

    pub(crate) fn generated_policy(&self) -> Option<Value> {
        let (tools, ask) = self.confirmed_tools_and_ask();
        if tools.is_empty() {
            return None;
        }
        let mut server_obj = Map::new();
        server_obj.insert("command".into(), Value::String(self.command.clone()));
        if let Ok(cwd) = std::env::current_dir() {
            server_obj.insert("cwd".into(), json!(cwd));
        }
        if !self.args.is_empty() {
            server_obj.insert(
                "args".into(),
                Value::Array(self.args.iter().cloned().map(Value::String).collect()),
            );
        }
        server_obj.insert(
            "tools".into(),
            Value::Array(tools.into_iter().map(Value::String).collect()),
        );
        if !ask.is_empty() {
            server_obj.insert(
                "ask".into(),
                Value::Array(ask.into_iter().map(Value::String).collect()),
            );
        }

        let mut servers = Map::new();
        servers.insert(self.server_name.clone(), Value::Object(server_obj));
        let mut root = Map::new();
        root.insert("mcpServers".into(), Value::Object(servers));
        Some(Value::Object(root))
    }

    pub(crate) fn render_summary(
        &self,
        out_path: Option<&Path>,
        print_policy: bool,
        dropped_logs: usize,
    ) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        let _ = writeln!(s);
        let _ = writeln!(s, "── guestpass tap summary: {} ──", self.server_name);
        if self.observed.is_empty() {
            let _ = writeln!(s, "No tool calls were observed during this session.");
            if dropped_logs > 0 {
                let _ = writeln!(
                    s,
                    "({dropped_logs} log lines dropped while output was slow)"
                );
            }
            return s;
        }
        let (confirmed_tools, ask_tools) = self.confirmed_tools_and_ask();
        let listed_called = confirmed_tools
            .iter()
            .filter(|t| self.exposed_tools.contains_key(*t))
            .count();
        let unlisted_called = confirmed_tools.len().saturating_sub(listed_called);
        let exposed_note = if self.exposed_tools.is_empty() {
            format!("{} distinct tools", confirmed_tools.len())
        } else if self.catalog_incomplete {
            if unlisted_called > 0 {
                format!(
                    "{listed_called} of {}+ listed tools (partial list; +{unlisted_called} outside listed pages)",
                    self.exposed_tools.len()
                )
            } else {
                format!(
                    "{listed_called} of {}+ listed tools (partial list)",
                    self.exposed_tools.len()
                )
            }
        } else if unlisted_called > 0 {
            format!(
                "{listed_called} of {} listed tools (+{unlisted_called} outside listed pages)",
                self.exposed_tools.len()
            )
        } else {
            format!(
                "{listed_called} of {} listed tools",
                self.exposed_tools.len()
            )
        };
        let _ = writeln!(
            s,
            "Observed: {} call{} across {} ({} mutating/unannotated, {} secret pattern{} flagged)",
            self.total_calls,
            if self.total_calls == 1 { "" } else { "s" },
            exposed_note,
            self.total_gated_calls,
            self.total_secret_hits,
            if self.total_secret_hits == 1 { "" } else { "s" },
        );
        let display_rows: Vec<(String, &ToolStats, &str)> = self
            .observed
            .iter()
            .map(|(name, st)| {
                let display = safe_display_tool_name(name, st.confirmed);
                let kind = if !st.confirmed {
                    "rejected / unknown tool (excluded from policy)"
                } else if self.catalog_complete && !self.exposed_tools.contains_key(name) {
                    "removed from latest tool list (excluded from policy)"
                } else if !self.is_tool_readonly(name) {
                    "mutating/unannotated -> gate with \"ask\""
                } else {
                    "read-only"
                };
                (display, st, kind)
            })
            .collect();
        let width = display_rows
            .iter()
            .map(|(d, _, _)| d.len())
            .max()
            .unwrap_or(10)
            .min(40);
        for (display, st, kind) in display_rows {
            let err_note = if st.errors > 0 {
                format!(", {} err", st.errors)
            } else {
                String::new()
            };
            let _ = writeln!(
                s,
                "  {:<width$}  {} call{} ({}{})",
                display,
                st.calls,
                if st.calls == 1 { "" } else { "s" },
                kind,
                err_note,
                width = width
            );
        }
        if dropped_logs > 0 {
            let _ = writeln!(
                s,
                "  ({dropped_logs} live log lines dropped to keep MCP traffic unblocked)"
            );
        }

        let gated = !ask_tools.is_empty();

        let default_out = format!("~/.guestpass/tap/{}-scoped.json", self.server_name);
        if let Some(policy) = self.generated_policy() {
            if let Some(path) = out_path {
                let _ = writeln!(s);
                let _ = writeln!(s, "Wrote least-privilege config to {}", path.display());
                let _ = write!(
                    s,
                    "{}",
                    super::audit::use_with(&path.to_string_lossy(), gated, "Claude Code")
                );
                let _ = writeln!(
                    s,
                    "  Note: if this server needs per-server env vars from your MCP client config, add an \"env\" object to that private file."
                );
            } else if print_policy {
                let _ = writeln!(s);
                if self.args.is_empty() {
                    let _ = writeln!(
                        s,
                        "Least-privilege upstreams config (only confirmed observed tools; mutating/unannotated calls require approval):"
                    );
                    if let Ok(pretty) = serde_json::to_string_pretty(&policy) {
                        let _ = writeln!(s, "{pretty}");
                    }
                    let _ = writeln!(s, "Save with --out {default_out}. Then:");
                    let _ = write!(
                        s,
                        "{}",
                        super::audit::use_with(&default_out, gated, "Claude Code")
                    );
                } else {
                    // Do not echo raw launch arguments to terminal/log output; direct user to private --out file.
                    let _ = writeln!(
                        s,
                        "Re-run with --out {default_out} to write a private (chmod 600) least-privilege config without echoing launch arguments here."
                    );
                    let _ = writeln!(s, "Then:");
                    let _ = write!(
                        s,
                        "{}",
                        super::audit::use_with(&default_out, gated, "Claude Code")
                    );
                }
            }
        }

        s
    }
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct WrappedClaudeServer {
    name: String,
    slug: String,
    log_path: PathBuf,
    /// This session's own output, published to `published` at the end.
    out_path: PathBuf,
    published: PathBuf,
    /// The wrapped tap's marker: `.running` while it runs, plain when done.
    done_file: PathBuf,
    server: DiscoveredServer,
}

fn ensure_guestpass_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && parent.components().any(|c| c.as_os_str() == ".guestpass")
    {
        ensure_private_dir(parent)?;
    }
    Ok(())
}

async fn run_claude_tap(args: Tap) -> Result<()> {
    let home = super::trust::home_dir()?;
    let cwd = if args.dir.is_absolute() {
        args.dir.clone()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(&args.dir)
    };
    let (stdio_servers, passthrough_servers) = discover_claude_code_servers(&home, &cwd)?;
    ensure!(
        !stdio_servers.is_empty(),
        "no stdio MCP servers found in ~/.claude.json for this directory; add one or run `guestpass tap -- <server-cmd>`"
    );

    let guestpass_dir = home.join(".guestpass");
    ensure_private_dir(&guestpass_dir)?;
    let tap_dir = guestpass_dir.join("tap");
    ensure_private_dir(&tap_dir)?;

    let exe = std::env::current_exe().context("could not locate current `guestpass` executable")?;
    let exe_str = exe.to_string_lossy().to_string();

    let mut mcp_servers = Map::new();
    for (name, val) in passthrough_servers {
        mcp_servers.insert(name, val);
    }

    let session = format!("{:016x}", rand::random::<u64>());
    let mut used_slugs = BTreeSet::new();
    let mut wrapped = Vec::with_capacity(stdio_servers.len());
    for (name, srv) in stdio_servers {
        let Some((w, tap_args)) = wrap_server(
            &tap_dir,
            &session,
            &mut used_slugs,
            name.clone(),
            srv,
            args.show_server_stderr,
        ) else {
            continue;
        };
        let srv = &w.server;

        let mut entry = Map::new();
        entry.insert("command".into(), Value::String(exe_str.clone()));
        entry.insert(
            "args".into(),
            Value::Array(tap_args.into_iter().map(Value::String).collect()),
        );
        if !srv.env.is_empty() {
            entry.insert(
                "env".into(),
                Value::Object(
                    srv.env
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect(),
                ),
            );
        }
        mcp_servers.insert(name, Value::Object(entry));
        wrapped.push(w);
    }

    let mut root = Map::new();
    root.insert("mcpServers".into(), Value::Object(mcp_servers));
    let mut cfg_bytes = serde_json::to_vec_pretty(&Value::Object(root))?;
    cfg_bytes.push(b'\n');

    let nonce: u64 = rand::random();
    let tmp_cfg = tap_dir.join(format!(".claude-tap-{nonce:016x}.json"));
    write_private_atomic(&tmp_cfg, &cfg_bytes)?;
    let _guard = TempFileGuard(tmp_cfg.clone());

    print_watching(
        "--claude",
        &wrapped,
        "~/.claude.json is untouched; temporary MCP config will be removed on exit.",
    );
    if cwd.join(".mcp.json").exists() {
        eprintln!(
            "  Note: project .mcp.json in this folder is not watched (only ~/.claude.json servers are wrapped)."
        );
    }

    let mut child = Command::new(&args.claude_bin)
        .arg("--strict-mcp-config")
        .arg("--mcp-config")
        .arg(&tmp_cfg)
        .args(&args.command)
        // The project whose servers were picked up is the one Claude opens.
        .current_dir(&cwd)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| {
            format!(
                "could not start `{}` (is Claude Code installed and on PATH?)",
                args.claude_bin.display()
            )
        })?;
    let status = wait_for_client(&mut child).await?;

    drop(_guard);

    summarize(&wrapped, "--claude").await?;

    if !status.success() && status.code() != Some(130) {
        bail!("`{}` exited with {status}", args.claude_bin.display());
    }
    Ok(())
}

/// Wraps one stdio server with `guestpass tap`, logging and writing its
/// scoped config under `tap_dir`. Returns the record and the tap arguments.
fn wrap_server(
    tap_dir: &Path,
    session: &str,
    used_slugs: &mut BTreeSet<String>,
    name: String,
    srv: DiscoveredServer,
    show_server_stderr: bool,
) -> Option<(WrappedClaudeServer, Vec<String>)> {
    let cmd = srv.command.clone()?;
    let base_slug = sanitize_server_name(&name);
    let mut slug = base_slug.clone();
    let mut n = 2usize;
    while !used_slugs.insert(slug.clone()) {
        slug = format!("{base_slug}-{n}");
        n += 1;
    }
    let log_path = tap_dir.join(format!("{slug}.log"));
    // Files of this session only: another session wrapping a server of the
    // same name never reads or overwrites them.
    let out_path = tap_dir.join(format!(".{slug}-{session}.json"));
    let done_file = tap_dir.join(format!(".{slug}-{session}.done"));
    let published = tap_dir.join(format!("{slug}-scoped.json"));
    let mut tap_args = vec![
        "tap".to_string(),
        "--name".to_string(),
        name.clone(),
        "--log".to_string(),
        log_path.to_string_lossy().to_string(),
        "--out".to_string(),
        out_path.to_string_lossy().to_string(),
        "--done-file".to_string(),
        done_file.to_string_lossy().to_string(),
    ];
    if show_server_stderr {
        tap_args.push("--show-server-stderr".to_string());
    }
    tap_args.push("--".to_string());
    tap_args.push(cmd);
    tap_args.extend(srv.args.iter().cloned());
    Some((
        WrappedClaudeServer {
            name,
            slug,
            log_path,
            out_path,
            published,
            done_file,
            server: srv,
        },
        tap_args,
    ))
}

fn print_watching(flag: &str, wrapped: &[WrappedClaudeServer], untouched: &str) {
    let watched_names: Vec<&str> = wrapped.iter().map(|w| w.name.as_str()).collect();
    eprintln!(
        "guestpass tap {flag}: watching {} stdio MCP server{} ({})",
        wrapped.len(),
        if wrapped.len() == 1 { "" } else { "s" },
        watched_names.join(", ")
    );
    eprintln!("  {untouched}");
    match wrapped {
        [only] => eprintln!("  Live log: tail -f ~/.guestpass/tap/{}.log", only.slug),
        many if many.len() <= 3 => {
            let paths: Vec<String> = many
                .iter()
                .map(|w| format!("~/.guestpass/tap/{}.log", w.slug))
                .collect();
            eprintln!("  Live logs: tail -f {}", paths.join(" "));
        }
        _ => eprintln!("  Live logs: tail -f ~/.guestpass/tap/*.log"),
    }
}

/// Adds each server's `env` and `cwd` to the scoped configs written during
/// the session and prints what was made, with the next step.
/// Waits for the client, staying alive through the terminal's Ctrl-C (the
/// client gets it too, and decides what it means) and passing SIGTERM or
/// SIGHUP on to it, so the summary and cleanup always run.
async fn wait_for_client(child: &mut tokio::process::Child) -> Result<std::process::ExitStatus> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let forward = |child: &tokio::process::Child, sig: rustix::process::Signal| {
        if let Some(pid) = child
            .id()
            .and_then(|id| rustix::process::Pid::from_raw(id as i32))
        {
            let _ = rustix::process::kill_process(pid, sig);
        }
    };
    loop {
        tokio::select! {
            status = child.wait() => return Ok(status?),
            _ = interrupt.recv() => {}
            _ = terminate.recv() => forward(child, rustix::process::Signal::TERM),
            _ = hangup.recv() => forward(child, rustix::process::Signal::HUP),
        }
    }
}

/// Resolves `${NAME}` and `${NAME:-default}` from this process's
/// environment, which the client was started with, as Claude Code does for
/// an MCP server's env. A reference to an unset name with no default is
/// left as written.
fn expand_env_refs(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let inner = &after[..end];
        let (name, default) = match inner.split_once(":-") {
            Some((name, default)) => (name, Some(default)),
            None => (inner, None),
        };
        match (std::env::var(name), default) {
            (Ok(found), _) => out.push_str(&found),
            (Err(_), Some(default)) => out.push_str(default),
            (Err(_), None) => out.push_str(&rest[start..start + 3 + end]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The marker a wrapped tap holds while it runs.
fn running_marker(done_file: &Path) -> PathBuf {
    done_file.with_extension("running")
}

/// Waits a little for wrapped taps that are still writing, once their
/// client has exited and closed their input.
async fn wait_for_taps(wrapped: &[WrappedClaudeServer]) {
    // A tap may drain its server for 5 s after its input closes and wait 5 s
    // more for the server to exit before it writes: wait out both.
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline
        && wrapped
            .iter()
            .any(|w| running_marker(&w.done_file).exists())
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn summarize(wrapped: &[WrappedClaudeServer], flag: &str) -> Result<()> {
    wait_for_taps(wrapped).await;
    let result = publish(wrapped, flag);
    for w in wrapped {
        for leftover in [&w.out_path, &w.done_file, &running_marker(&w.done_file)] {
            let _ = std::fs::remove_file(leftover);
        }
    }
    result
}

fn publish(wrapped: &[WrappedClaudeServer], flag: &str) -> Result<()> {
    let mut written_any = false;
    eprintln!();
    eprintln!("── guestpass tap {flag} summary ──");
    for w in wrapped {
        let Ok(bytes) = std::fs::read(&w.out_path) else {
            continue;
        };
        let Ok(mut policy) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let server_key = sanitize_server_name(&w.name);
        let mut tool_count = 0usize;
        let mut ask_count = 0usize;
        if let Some(srv_obj) = policy
            .get_mut("mcpServers")
            .and_then(Value::as_object_mut)
            .and_then(|m| m.get_mut(&server_key))
            .and_then(Value::as_object_mut)
        {
            // The folder the server ran in, as the tap recorded it; the
            // configured one only when none was recorded.
            if !srv_obj.contains_key("cwd")
                && let Some(dir) = &w.server.launch_dir
            {
                srv_obj.insert("cwd".into(), json!(dir));
            }
            if !w.server.env.is_empty() {
                // As the client resolved them for the server: `expose` starts
                // it with these values, not the client's `${VAR}` references.
                srv_obj.insert(
                    "env".into(),
                    Value::Object(
                        w.server
                            .env
                            .iter()
                            .map(|(k, v)| (k.clone(), Value::String(expand_env_refs(v))))
                            .collect(),
                    ),
                );
            }
            tool_count = srv_obj
                .get("tools")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            ask_count = srv_obj
                .get("ask")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
        }
        let mut enriched = serde_json::to_vec_pretty(&policy)?;
        enriched.push(b'\n');
        write_private_atomic(&w.published, &enriched)?;

        written_any = true;
        let display_out = format!("~/.guestpass/tap/{}-scoped.json", w.slug);
        eprintln!(
            "  {}: kept {} tool{}, {} ask{} first -> {display_out}",
            w.name,
            tool_count,
            if tool_count == 1 { "" } else { "s" },
            ask_count,
            if ask_count == 1 { "s" } else { "" }
        );
        for line in super::audit::use_with(
            &display_out,
            ask_count > 0,
            if flag == "--codex" {
                "Codex"
            } else {
                "Claude Code"
            },
        )
        .lines()
        {
            eprintln!("    {line}");
        }
    }
    if !written_any {
        eprintln!("No MCP tool calls were observed during this session.");
        if let Some(dir) = wrapped.first().and_then(|w| w.log_path.parent()) {
            eprintln!("Logs: {}", dir.display());
        }
    }

    Ok(())
}

/// A TOML value for a `-c` override: JSON strings and arrays of strings are
/// also TOML.
fn toml_value(value: &Value) -> String {
    value.to_string()
}

async fn run_codex_tap(args: Tap) -> Result<()> {
    let home = super::trust::home_dir()?;
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (servers, _) = discover_codex_servers(&home, &cwd)?;
    let mut skipped = Vec::new();
    let stdio: Vec<DiscoveredServer> = servers
        .into_iter()
        .filter(|s| match s.command.as_deref() {
            Some(cmd) if is_app_bundled(cmd) => false,
            Some(_) if s.unreadable => {
                skipped.push(s.name.clone());
                false
            }
            Some(_) if !codex_key_ok(&s.name) => {
                skipped.push(s.name.clone());
                false
            }
            Some(_) => true,
            None => false,
        })
        .collect();
    if stdio.is_empty() {
        if !skipped.is_empty() {
            bail!(
                "none of the stdio MCP servers in ~/.codex/config.toml can be wrapped with -c ({}); run `guestpass tap -- <server-cmd>` for one directly",
                skipped.join(", ")
            );
        }
        bail!(
            "no stdio MCP servers of your own found in ~/.codex/config.toml; add one or run `guestpass tap -- <server-cmd>`"
        );
    }

    let tap_dir = home.join(".guestpass").join("tap");
    ensure_private_dir(&home.join(".guestpass"))?;
    ensure_private_dir(&tap_dir)?;
    let exe = std::env::current_exe().context("could not locate current `guestpass` executable")?;
    let exe = Value::String(exe.to_string_lossy().into_owned());

    let mut used_slugs = BTreeSet::new();
    let mut wrapped = Vec::with_capacity(stdio.len());
    let mut overrides = Vec::new();
    let session = format!("{:016x}", rand::random::<u64>());
    for srv in stdio {
        let name = srv.name.clone();
        let Some((w, tap_args)) = wrap_server(
            &tap_dir,
            &session,
            &mut used_slugs,
            name.clone(),
            srv,
            args.show_server_stderr,
        ) else {
            continue;
        };
        overrides.push("-c".to_string());
        overrides.push(format!("mcp_servers.{name}.command={}", toml_value(&exe)));
        overrides.push("-c".to_string());
        overrides.push(format!(
            "mcp_servers.{name}.args={}",
            toml_value(&json!(tap_args))
        ));
        wrapped.push(w);
    }

    print_watching(
        "--codex",
        &wrapped,
        "~/.codex/config.toml is untouched; the wrapping lasts for this session only.",
    );
    if !skipped.is_empty() {
        eprintln!(
            "  Not watched (a name Codex cannot override with -c, or arguments that could not be read): {}",
            skipped.join(", ")
        );
    }

    let mut child = Command::new(&args.codex_bin)
        .args(&overrides)
        .args(&args.command)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| {
            format!(
                "could not start `{}` (is Codex installed and on PATH?)",
                args.codex_bin.display()
            )
        })?;

    let status = wait_for_client(&mut child).await?;
    summarize(&wrapped, "--codex").await?;
    if !status.success() && status.code() != Some(130) {
        bail!("`{}` exited with {status}", args.codex_bin.display());
    }
    Ok(())
}

pub async fn run(args: Tap) -> Result<()> {
    if args.claude {
        return run_claude_tap(args).await;
    }
    if args.codex {
        return run_codex_tap(args).await;
    }
    let (cmd_bin, cmd_args) = args
        .command
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("missing MCP server command after `--`"))?;

    let derived_name = Path::new(cmd_bin)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("server");
    let server_name = sanitize_server_name(args.name.as_deref().unwrap_or(derived_name));

    let log_file = match &args.log {
        Some(path) => Some(open_private_log(path)?),
        None => None,
    };
    if let Some(done) = &args.done_file {
        write_private_atomic(&running_marker(done), b"")?;
    }

    let stderr_color = use_color(std::io::stderr().is_terminal());
    let (log_tx, mut log_rx) = mpsc::channel::<LogLine>(LOG_QUEUE_CAPACITY);
    let dropped_logs = Arc::new(AtomicUsize::new(0));

    let writer_task = tokio::task::spawn_blocking(move || {
        let mut log_file = log_file;
        while let Some(line) = log_rx.blocking_recv() {
            if stderr_color {
                eprintln!("{}", line.colored);
            } else {
                eprintln!("{}", line.plain);
            }
            if let Some(f) = log_file.as_mut() {
                let _ = writeln!(f, "{}", line.plain);
                let _ = f.flush();
            }
        }
    });

    let try_emit = |tx: &mpsc::Sender<LogLine>, dropped: &AtomicUsize, line: LogLine| {
        if tx.try_send(line).is_err() {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    };

    try_emit(
        &log_tx,
        &dropped_logs,
        LogLine::same(format!(
            "guestpass tap: watching \"{server_name}\" (stdio passthrough; no calls blocked)"
        )),
    );
    if std::io::stdin().is_terminal() {
        try_emit(
            &log_tx,
            &dropped_logs,
            LogLine::same("  Waiting for an MCP client on stdin (Ctrl-C to stop).".into()),
        );
        try_emit(
            &log_tx,
            &dropped_logs,
            LogLine::same(
                "  Tip: wrap your server command in Claude Code or Cursor with --log and run `tail -f` on it.".into(),
            ),
        );
    }

    let mut child = Command::new(cmd_bin)
        .args(cmd_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(if args.show_server_stderr {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to launch `{cmd_bin}`"))?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to open child stdin"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to open child stdout"))?;

    let recorder = Arc::new(Mutex::new(TapRecorder::new(
        server_name.clone(),
        cmd_bin.clone(),
        cmd_args.to_vec(),
    )));

    // Client stdin -> child stdin (bounded chunk forwarding + capped line inspection)
    let rec_in = Arc::clone(&recorder);
    let tx_in = log_tx.clone();
    let drop_in = Arc::clone(&dropped_logs);
    let in_task = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut chunk = [0u8; FORWARD_CHUNK_BYTES];
        let mut inspect_buf = Vec::new();
        let mut oversized = false;
        while let Ok(n) = stdin.read(&mut chunk).await {
            if n == 0 {
                if !oversized && !inspect_buf.is_empty() {
                    let log_line = std::str::from_utf8(&inspect_buf)
                        .ok()
                        .and_then(|text| rec_in.lock().ok()?.on_client_line(text));
                    if let Some(line) = log_line
                        && tx_in.try_send(line).is_err()
                    {
                        drop_in.fetch_add(1, Ordering::Relaxed);
                    }
                }
                break;
            }
            let slice = &chunk[..n];
            feed_inspect_chunk(
                slice,
                &mut inspect_buf,
                &mut oversized,
                &rec_in,
                &tx_in,
                &drop_in,
                true,
            );
            if child_stdin.write_all(slice).await.is_err() {
                break;
            }
            if child_stdin.flush().await.is_err() {
                break;
            }
        }
        let _ = child_stdin.shutdown().await;
    });

    // Child stdout -> client stdout (bounded chunk forwarding + capped line inspection)
    let rec_out = Arc::clone(&recorder);
    let tx_out = log_tx.clone();
    let drop_out = Arc::clone(&dropped_logs);
    let out_task = tokio::spawn(async move {
        let mut child_stdout = child_stdout;
        let mut stdout = tokio::io::stdout();
        let mut chunk = [0u8; FORWARD_CHUNK_BYTES];
        let mut inspect_buf = Vec::new();
        let mut oversized = false;
        loop {
            let n = child_stdout
                .read(&mut chunk)
                .await
                .context("failed reading wrapped MCP server stdout")?;
            if n == 0 {
                if oversized && let Ok(mut recorder) = rec_out.lock() {
                    recorder.line_skipped();
                }
                if !oversized && !inspect_buf.is_empty() {
                    let log_line = std::str::from_utf8(&inspect_buf)
                        .ok()
                        .and_then(|text| rec_out.lock().ok()?.on_server_line(text));
                    if let Some(line) = log_line
                        && tx_out.try_send(line).is_err()
                    {
                        drop_out.fetch_add(1, Ordering::Relaxed);
                    }
                }
                break;
            }
            let slice = &chunk[..n];
            feed_inspect_chunk(
                slice,
                &mut inspect_buf,
                &mut oversized,
                &rec_out,
                &tx_out,
                &drop_out,
                false,
            );
            stdout
                .write_all(slice)
                .await
                .context("failed forwarding MCP server response to client stdout")?;
            stdout
                .flush()
                .await
                .context("failed flushing MCP server response to client stdout")?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut in_task = in_task;
    let mut out_task = out_task;
    let mut signal_shutdown = false;
    let mut forward_err: Option<anyhow::Error> = None;

    // Wait for child stdout EOF, client stdin EOF (followed by a bounded stdout drain),
    // or explicit SIGINT/SIGTERM shutdown.
    tokio::select! {
        res = &mut out_task => {
            in_task.abort();
            if let Ok(Err(e)) = res {
                forward_err = Some(e);
            }
        }
        _ = &mut in_task => {
            // Client closed stdin; allow a bounded drain for in-flight server responses.
            match tokio::time::timeout(Duration::from_secs(5), &mut out_task).await {
                Ok(Ok(Err(e))) => forward_err = Some(e),
                Ok(_) => {}
                Err(_) => out_task.abort(),
            }
        }
        _ = tokio::signal::ctrl_c() => {
            signal_shutdown = true;
            in_task.abort();
            out_task.abort();
        }
        _ = async {
            match sigterm.as_mut() {
                Some(sig) => { sig.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {
            signal_shutdown = true;
            in_task.abort();
            out_task.abort();
        }
    }

    let exit_status = if signal_shutdown {
        let _ = child.kill().await;
        child.wait().await.ok()
    } else {
        match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
            Ok(Ok(status)) => Some(status),
            _ => {
                let _ = child.kill().await;
                child.wait().await.ok()
            }
        }
    };

    let policy = {
        let guard = recorder.lock().expect("tap recorder lock");
        guard.generated_policy()
    };

    // Write the private policy BEFORE rendering the summary so success instructions
    // are only printed when the file was actually written.
    let write_res = if let (Some(path), Some(policy_val)) = (&args.out, &policy) {
        let mut bytes = serde_json::to_vec_pretty(policy_val)?;
        bytes.push(b'\n');
        write_private_atomic(path, &bytes)
    } else {
        Ok(())
    };
    // Written, or nothing to write: the launcher may read it now.
    if let Some(done) = &args.done_file {
        let _ = std::fs::rename(running_marker(done), done);
    }

    let dropped = dropped_logs.load(Ordering::Relaxed);
    let summary = {
        let guard = recorder.lock().expect("tap recorder lock");
        let write_target = if policy.is_some() && write_res.is_ok() {
            args.out.as_deref()
        } else {
            None
        };
        guard.render_summary(write_target, !args.no_policy, dropped)
    };

    let drain_deadline = Instant::now() + Duration::from_secs(1);
    for line in summary.lines() {
        let remaining = drain_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if tokio::time::timeout(remaining, log_tx.send(LogLine::same(line.to_string())))
            .await
            .is_err()
        {
            break;
        }
    }
    drop(log_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;

    write_res?;
    if let Some(err) = forward_err {
        return Err(err);
    }

    if !signal_shutdown
        && let Some(status) = exit_status
        && !status.success()
    {
        bail!("wrapped MCP server `{cmd_bin}` exited with {status}");
    }

    Ok(())
}

fn feed_inspect_chunk(
    slice: &[u8],
    inspect_buf: &mut Vec<u8>,
    oversized: &mut bool,
    recorder: &Arc<Mutex<TapRecorder>>,
    tx: &mpsc::Sender<LogLine>,
    dropped: &AtomicUsize,
    from_client: bool,
) {
    let mut start = 0usize;
    for (idx, &b) in slice.iter().enumerate() {
        if b == b'\n' {
            let part = &slice[start..idx];
            let fits = !*oversized && inspect_buf.len() + part.len() <= MAX_INSPECT_LINE_BYTES;
            if !fits && let Ok(mut guard) = recorder.lock() {
                guard.line_skipped();
            }
            if fits {
                inspect_buf.extend_from_slice(part);
                let log_line = std::str::from_utf8(inspect_buf).ok().and_then(|text| {
                    let mut guard = recorder.lock().ok()?;
                    if from_client {
                        guard.on_client_line(text)
                    } else {
                        guard.on_server_line(text)
                    }
                });
                if let Some(line) = log_line
                    && tx.try_send(line).is_err()
                {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            inspect_buf.clear();
            *oversized = false;
            start = idx + 1;
        }
    }
    let tail = &slice[start..];
    if !tail.is_empty() && !*oversized {
        if inspect_buf.len() + tail.len() <= MAX_INSPECT_LINE_BYTES {
            inspect_buf.extend_from_slice(tail);
        } else {
            inspect_buf.clear();
            *oversized = true;
            // At once, not when the line ends: a shutdown may cut it short.
            if let Ok(mut guard) = recorder.lock() {
                guard.line_skipped();
            }
        }
    }
}

/// Sanitizes tool names for terminal/log display and hides unverified names so
/// rejected requests cannot smuggle secrets or terminal control sequences into logs.
fn safe_display_tool_name(name: &str, verified: bool) -> String {
    if !verified {
        return "<unverified tool>".to_string();
    }
    let cleaned: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    if cleaned.is_empty() {
        "<unverified tool>".to_string()
    } else {
        cleaned
    }
}

/// Summarizes tool arguments by key count and payload size only — never logs
/// raw argument values or caller-controlled key strings.
fn summarize_arguments(arguments: &Value, raw_bytes: usize) -> String {
    match arguments.as_object() {
        Some(map) if map.is_empty() => "{}".to_string(),
        Some(map) => format!(
            "{} key{} ({})",
            map.len(),
            if map.len() == 1 { "" } else { "s" },
            format_bytes(raw_bytes)
        ),
        None => format!("({})", format_bytes(raw_bytes)),
    }
}

fn scan_secret_count(text: &str) -> u32 {
    let scan_slice = if text.len() <= 256 * 1024 {
        text
    } else {
        let mut end = 256 * 1024;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    };
    guestpass_tools::redact::redact(scan_slice).count
}

fn open_private_log(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    ensure_guestpass_parent(path)?;
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("could not open tap log {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file(),
        "tap log {} must be a regular file",
        path.display()
    );
    let euid = rustix::process::geteuid().as_raw();
    ensure!(
        meta.uid() == euid && (meta.mode() & 0o077) == 0,
        "tap log {} must be owned by you and private (chmod 600)",
        path.display()
    );
    Ok(file)
}

pub(crate) fn write_private_atomic(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    ensure_guestpass_parent(path)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "{} must be a regular file (refusing symlink)",
            path.display()
        );
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid output path: {}", path.display()))?;
    let nonce: u64 = rand::random();
    let tmp = parent.join(format!(".{file_name}.{nonce:016x}.tmp"));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .with_context(|| format!("could not create temporary file {}", tmp.display()))?;
    if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        bail!("could not write {}: {err}", path.display());
    }
    Ok(())
}

fn format_bytes(n: usize) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", n as f64 / (1024.0 * 1024.0))
    }
}

fn utc_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day_secs = secs % 86_400;
    let h = day_secs / 3600;
    let m = (day_secs % 3600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn recorder() -> TapRecorder {
        TapRecorder::new("srv".into(), "srv".into(), vec![])
    }

    fn list(rec: &mut TapRecorder, id: u32, cursor: Option<&str>) {
        let params = match cursor {
            Some(c) => json!({"cursor": c}),
            None => json!({}),
        };
        rec.on_client_line(
            &json!({"jsonrpc":"2.0","id":id,"method":"tools/list","params":params}).to_string(),
        );
    }

    fn page(rec: &mut TapRecorder, id: u32, tools: &[(&str, bool)], next: Option<&str>) {
        let tools: Vec<Value> = tools
            .iter()
            .map(|(name, ro)| json!({"name": name, "annotations": {"readOnlyHint": ro}}))
            .collect();
        let mut result = json!({"tools": tools});
        if let Some(n) = next {
            result["nextCursor"] = json!(n);
        }
        rec.on_server_line(&json!({"jsonrpc":"2.0","id":id,"result":result}).to_string());
    }

    fn call(rec: &mut TapRecorder, id: u32, tool: &str) {
        rec.on_client_line(
            &json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":{}}})
                .to_string(),
        );
        rec.on_server_line(
            &json!({"jsonrpc":"2.0","id":id,"result":{"content":[],"isError":false}}).to_string(),
        );
    }

    fn policy(rec: &TapRecorder) -> (Value, Value) {
        let p = rec.generated_policy().unwrap();
        let srv = &p["mcpServers"]["srv"];
        (
            srv["tools"].clone(),
            srv.get("ask").cloned().unwrap_or(json!([])),
        )
    }

    #[test]
    fn a_list_answered_after_list_changed_does_not_restore_read_only() {
        let mut rec = recorder();
        list(&mut rec, 1, None);
        rec.on_server_line(
            &json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}).to_string(),
        );
        // The answer to the request made before the change.
        page(&mut rec, 1, &[("write", true)], None);
        call(&mut rec, 2, "write");
        assert_eq!(policy(&rec).1, json!(["write"]));
    }

    #[test]
    fn a_final_page_without_the_first_does_not_complete_the_catalog() {
        let mut rec = recorder();
        list(&mut rec, 1, None);
        // The first page was too large to read.
        rec.line_skipped();
        list(&mut rec, 2, Some("p2"));
        page(&mut rec, 2, &[("read", true)], None);
        call(&mut rec, 3, "delete");
        let (tools, ask) = policy(&rec);
        assert_eq!(tools, json!(["delete"]));
        assert_eq!(ask, json!(["delete"]));
    }

    #[test]
    fn a_skipped_server_line_drops_read_only_evidence() {
        let mut rec = recorder();
        list(&mut rec, 1, None);
        page(&mut rec, 1, &[("lookup", true)], None);
        call(&mut rec, 2, "lookup");
        assert_eq!(policy(&rec).1, json!([]));
        // A refreshed catalog too large to inspect may have changed it.
        rec.line_skipped();
        assert_eq!(policy(&rec).1, json!(["lookup"]));
    }

    #[test]
    fn a_last_page_fetched_again_alone_is_partial() {
        let mut rec = recorder();
        list(&mut rec, 1, None);
        page(&mut rec, 1, &[("a", true)], Some("p2"));
        list(&mut rec, 2, Some("p2"));
        page(&mut rec, 2, &[("b", true)], None);
        call(&mut rec, 3, "a");
        // Only the last page, again: "a" must not drop out.
        list(&mut rec, 4, Some("p2"));
        page(&mut rec, 4, &[("b", true)], None);
        assert_eq!(policy(&rec).0, json!(["a"]));
    }

    #[test]
    fn env_references_resolve_as_the_client_would() {
        let name = "GUESTPASS_TAP_TEST_UNSET_NAME";
        assert_eq!(
            expand_env_refs(&format!("${{{name}}}")),
            format!("${{{name}}}")
        );
        assert_eq!(
            expand_env_refs(&format!("${{{name}:-fallback}}")),
            "fallback"
        );
        let home = std::env::var("HOME").unwrap();
        assert_eq!(
            expand_env_refs("pre-${HOME}-post"),
            format!("pre-{home}-post")
        );
        assert_eq!(expand_env_refs("plain"), "plain");
        assert_eq!(expand_env_refs("${UNCLOSED"), "${UNCLOSED");
    }

    #[test]
    fn an_oversized_line_either_way_drops_read_only_at_once() {
        for from_client in [true, false] {
            let mut rec = recorder();
            list(&mut rec, 1, None);
            page(&mut rec, 1, &[("lookup", true)], None);
            call(&mut rec, 2, "lookup");
            let shared = Arc::new(Mutex::new(rec));
            let (tx, _rx) = mpsc::channel(4);
            let dropped = AtomicUsize::new(0);
            let (mut buf, mut oversized) = (Vec::new(), false);
            // Past the cap, with no newline yet.
            let big = vec![b'x'; MAX_INSPECT_LINE_BYTES + 1];
            feed_inspect_chunk(
                &big,
                &mut buf,
                &mut oversized,
                &shared,
                &tx,
                &dropped,
                from_client,
            );
            assert_eq!(policy(&shared.lock().unwrap()).1, json!(["lookup"]));
        }
    }

    #[test]
    fn overlapping_list_sequences_do_not_complete_the_catalog() {
        let mut rec = recorder();
        list(&mut rec, 1, None);
        page(&mut rec, 1, &[("a", true)], Some("p2"));
        list(&mut rec, 2, Some("p2"));
        page(&mut rec, 2, &[("b", true)], Some("p3"));
        // A second sequence starts before the first one ends.
        list(&mut rec, 3, None);
        page(&mut rec, 3, &[("a", true)], Some("p2"));
        list(&mut rec, 4, Some("p3"));
        page(&mut rec, 4, &[("c", true)], None);
        call(&mut rec, 5, "b");
        assert_eq!(policy(&rec).0, json!(["b"]));
    }

    #[test]
    fn whole_pages_from_the_first_complete_the_catalog() {
        let mut rec = recorder();
        list(&mut rec, 1, None);
        page(&mut rec, 1, &[("a", true)], Some("p2"));
        list(&mut rec, 2, Some("p2"));
        page(&mut rec, 2, &[("b", false)], None);
        call(&mut rec, 3, "a");
        call(&mut rec, 4, "b");
        call(&mut rec, 5, "gone");
        let (tools, ask) = policy(&rec);
        assert_eq!(tools, json!(["a", "b"]));
        assert_eq!(ask, json!(["b"]));
    }
}

//! Live MCP stdio traffic inspector and record-to-policy generator (`guestpass tap`).
//!
//! Sits transparently between an MCP client and a stdio MCP server, forwards
//! every JSON-RPC line unchanged without blocking calls, logs safe call metadata
//! (tool name, argument keys/size, latency, mutating status, and secret-pattern
//! counts — never raw argument or response values) to stderr and an optional
//! private `0600` log file, and generates a least-privilege `--upstreams`
//! configuration containing only confirmed tools observed during the session.

use super::audit::{
    is_confident_readonly, is_jsonrpc_response, sanitize_server_name, shell_quote, use_color,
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
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

const LOG_QUEUE_CAPACITY: usize = 256;

#[derive(Args, Clone, Debug)]
pub struct Tap {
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
    /// Command and arguments of the stdio MCP server to wrap.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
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
    observed: BTreeMap<String, ToolStats>,
    pending_calls: HashMap<String, PendingCall>,
    pending_list_ids: BTreeSet<String>,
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
            observed: BTreeMap::new(),
            pending_calls: HashMap::new(),
            pending_list_ids: BTreeSet::new(),
            total_calls: 0,
            total_gated_calls: 0,
            total_secret_hits: 0,
        }
    }

    fn is_tool_readonly(&self, tool: &str) -> bool {
        self.exposed_tools
            .get(tool)
            .copied()
            .unwrap_or_else(|| is_confident_readonly(tool, None))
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
                self.pending_list_ids.insert(id);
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

            if let Some(id) = id_key {
                self.pending_calls.insert(
                    id,
                    PendingCall {
                        tool: tool.clone(),
                        started: Instant::now(),
                    },
                );
            }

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
                format!("  \x1b[33m{secret_plain}\x1b[0m").replace("  \x1b[33m  ", "  \x1b[33m")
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
                plain: format!("{ts}  CALL{tag_plain}  {tool}  {meta}{secret_plain}"),
                colored: format!(
                    "\x1b[2m{ts}\x1b[0m  CALL{tag_colored}  \x1b[1m{tool}\x1b[0m  {meta}{secret_colored}"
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
        if !is_jsonrpc_response(&msg) {
            return None;
        }
        if !is_jsonrpc_response(&msg) {
            return None;
        }
        let id_key = msg
            .get("id")
            .filter(|v| !v.is_null())
            .map(Value::to_string)?;

        if self.pending_list_ids.remove(&id_key) {
            if let Some(tools) = msg
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(Value::as_array)
            {
                for t in tools {
                    let Some(name) = t.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let readonly = is_confident_readonly(name, t.get("annotations"));
                    self.exposed_tools.insert(name.to_string(), readonly);
                    if let Some(obs) = self.observed.get_mut(name) {
                        obs.confirmed = true;
                    }
                }
                let gated_count = self.exposed_tools.values().filter(|&&ro| !ro).count();
                let ts = utc_hms();
                let plain = format!(
                    "{ts}  LIST  {} tools exposed ({gated_count} mutating/unclassified)",
                    self.exposed_tools.len()
                );
                let colored = format!(
                    "\x1b[2m{ts}\x1b[0m  LIST  {} tools exposed (\x1b[31m{gated_count} mutating/unclassified\x1b[0m)",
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

            if let Some(entry) = self.observed.get_mut(&pending.tool) {
                if is_err {
                    entry.errors += 1;
                }
                // Confirm the tool exists when the server returned a normal result
                // (not a JSON-RPC protocol/unknown-tool error).
                if !rpc_err {
                    entry.confirmed = true;
                }
                entry.secret_hits += secret_hits;
            }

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
                    "{ts}  {status_plain}  {}  ({elapsed_ms}ms, {size}){secret_plain}",
                    pending.tool
                ),
                colored: format!(
                    "\x1b[2m{ts}\x1b[0m  {status_colored}  {}  \x1b[2m({elapsed_ms}ms, {size})\x1b[0m{secret_colored}",
                    pending.tool
                ),
            });
        }

        None
    }

    /// Re-evaluates every confirmed observed tool against the latest catalog
    /// (failing closed into `"ask"` for any tool not confidently read-only).
    fn confirmed_tools_and_ask(&self) -> (Vec<String>, Vec<String>) {
        let mut tools = Vec::new();
        let mut ask = Vec::new();
        for (name, st) in &self.observed {
            if !st.confirmed {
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
            if dropped_logs > 0 {
                let _ = writeln!(
                    s,
                    "({dropped_logs} log lines dropped while output was slow)"
                );
            }
            return s;
        }
        let (confirmed_tools, ask_tools) = self.confirmed_tools_and_ask();
        let exposed_note = if self.exposed_tools.is_empty() {
            format!("{} distinct tools", self.observed.len())
        } else {
            format!(
                "{} of {} exposed tools",
                confirmed_tools.len(),
                self.exposed_tools.len()
            )
        };
        let _ = writeln!(
            s,
            "Observed: {} call{} across {} ({} mutating/unclassified, {} secret pattern{} flagged)",
            self.total_calls,
            if self.total_calls == 1 { "" } else { "s" },
            exposed_note,
            self.total_gated_calls,
            self.total_secret_hits,
            if self.total_secret_hits == 1 { "" } else { "s" },
        );
        let width = self
            .observed
            .keys()
            .map(String::len)
            .max()
            .unwrap_or(10)
            .min(40);
        for (name, st) in &self.observed {
            let kind = if !st.confirmed {
                "rejected / unknown tool (excluded from policy)"
            } else if !self.is_tool_readonly(name) {
                "mutating/unclassified -> gate with \"ask\""
            } else {
                "read-only"
            };
            let err_note = if st.errors > 0 {
                format!(", {} err", st.errors)
            } else {
                String::new()
            };
            let _ = writeln!(
                s,
                "  {:<width$}  {} call{} ({}{})",
                name,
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

        let expose_hint = |path_display: &str| {
            let quoted = shell_quote(path_display);
            if ask_tools.is_empty() {
                format!("guestpass expose . --no-auto --upstreams {quoted} --listen")
            } else {
                format!(
                    "guestpass expose . --no-auto --upstreams {quoted} --listen --control-file /tmp/guestpass-ctl.json\n  (or replace --control-file with --telegram to approve gated calls on your phone)"
                )
            }
        };

        if let Some(policy) = self.generated_policy() {
            if let Some(path) = out_path {
                let _ = writeln!(s);
                let _ = writeln!(s, "Wrote least-privilege config to {}", path.display());
                let _ = writeln!(s, "Use with: {}", expose_hint(&path.to_string_lossy()));
            } else if print_policy {
                let _ = writeln!(s);
                if self.args.is_empty() {
                    let _ = writeln!(
                        s,
                        "Least-privilege upstreams config (only confirmed observed tools; mutating/unclassified calls require approval):"
                    );
                    if let Ok(pretty) = serde_json::to_string_pretty(&policy) {
                        let _ = writeln!(s, "{pretty}");
                    }
                    let _ = writeln!(
                        s,
                        "Save with --out {}-scoped.json, then run: {}",
                        self.server_name,
                        expose_hint(&format!("{}-scoped.json", self.server_name))
                    );
                } else {
                    // Do not echo raw launch arguments to terminal/log output; direct user to private --out file.
                    let _ = writeln!(
                        s,
                        "Re-run with --out {}-scoped.json to write a private (chmod 600) least-privilege config without echoing launch arguments here.",
                        self.server_name
                    );
                    let _ = writeln!(
                        s,
                        "Then run: {}",
                        expose_hint(&format!("{}-scoped.json", self.server_name))
                    );
                }
            }
        }

        s
    }
}

pub async fn run(args: Tap) -> Result<()> {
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

    // Client stdin -> child stdin (lock released before non-blocking log enqueue)
    let rec_in = Arc::clone(&recorder);
    let tx_in = log_tx.clone();
    let drop_in = Arc::clone(&dropped_logs);
    let in_task = tokio::spawn(async move {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = match reader.read_until(b'\n', &mut buf).await {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            let log_line = std::str::from_utf8(&buf)
                .ok()
                .and_then(|text| rec_in.lock().ok()?.on_client_line(text));
            if let Some(line) = log_line
                && tx_in.try_send(line).is_err()
            {
                drop_in.fetch_add(1, Ordering::Relaxed);
            }
            if child_stdin.write_all(&buf).await.is_err() {
                break;
            }
            if child_stdin.flush().await.is_err() {
                break;
            }
        }
        let _ = child_stdin.shutdown().await;
    });

    // Child stdout -> client stdout (lock released before non-blocking log enqueue)
    let rec_out = Arc::clone(&recorder);
    let tx_out = log_tx.clone();
    let drop_out = Arc::clone(&dropped_logs);
    let out_task = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stdout);
        let mut stdout = tokio::io::stdout();
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = match reader.read_until(b'\n', &mut buf).await {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            let log_line = std::str::from_utf8(&buf)
                .ok()
                .and_then(|text| rec_out.lock().ok()?.on_server_line(text));
            if let Some(line) = log_line
                && tx_out.try_send(line).is_err()
            {
                drop_out.fetch_add(1, Ordering::Relaxed);
            }
            if stdout.write_all(&buf).await.is_err() {
                break;
            }
            if stdout.flush().await.is_err() {
                break;
            }
        }
    });

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut out_task = out_task;
    let mut signal_shutdown = false;

    // Wait for child stdout EOF (natural end, even after client half-closes stdin)
    // or explicit SIGINT/SIGTERM shutdown.
    tokio::select! {
        _ = &mut out_task => {
            in_task.abort();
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
        // Child closed stdout; wait briefly for natural exit before forcing termination.
        match tokio::time::timeout(std::time::Duration::from_secs(5), child.wait()).await {
            Ok(Ok(status)) => Some(status),
            _ => {
                let _ = child.kill().await;
                child.wait().await.ok()
            }
        }
    };

    let dropped = dropped_logs.load(Ordering::Relaxed);
    let (policy, summary) = {
        let guard = recorder.lock().expect("tap recorder lock");
        let policy = guard.generated_policy();
        let write_target = if policy.is_some() {
            args.out.as_deref()
        } else {
            None
        };
        let summary = guard.render_summary(write_target, !args.no_policy, dropped);
        (policy, summary)
    };

    let write_res = if let (Some(path), Some(policy_val)) = (&args.out, &policy) {
        let mut bytes = serde_json::to_vec_pretty(policy_val)?;
        bytes.push(b'\n');
        write_private_atomic(path, &bytes)
    } else {
        Ok(())
    };

    for line in summary.lines() {
        let _ = log_tx.send(LogLine::same(line.to_string())).await;
    }
    drop(log_tx);
    let _ = writer_task.await;

    write_res?;

    if !signal_shutdown
        && let Some(status) = exit_status
        && !status.success()
    {
        bail!("wrapped MCP server `{cmd_bin}` exited with {status}");
    }

    Ok(())
}

/// Summarizes tool arguments by key names and payload size only — never logs
/// raw argument values so short credentials in ordinary fields cannot leak.
fn summarize_arguments(arguments: &Value, raw_bytes: usize) -> String {
    match arguments.as_object() {
        Some(map) if map.is_empty() => "{}".to_string(),
        Some(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            let shown = if keys.len() <= 5 {
                keys.join(", ")
            } else {
                format!("{}, +{} more", keys[..5].join(", "), keys.len() - 5)
            };
            format!("keys=[{shown}] ({})", format_bytes(raw_bytes))
        }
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

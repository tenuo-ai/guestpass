//! Live MCP stdio traffic inspector and record-to-policy generator (`guestpass tap`).
//!
//! Sits transparently between an MCP client and a stdio MCP server, forwards
//! every JSON-RPC line unchanged without blocking calls, logs each tool call
//! (with latency, size, mutating status, and secret-pattern flags) to stderr
//! and an optional log file, and generates a least-privilege `--upstreams`
//! configuration containing only the tools observed during the session.

use super::audit::{is_mutating_tool, sanitize_server_name};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[derive(Args, Clone, Debug)]
pub struct Tap {
    /// Upstream server name used in logs and the generated `--upstreams` config
    /// (defaults to the command's basename).
    #[arg(long = "name", value_name = "NAME")]
    pub name: Option<String>,
    /// Append live tap lines and summary to a file (helpful when an MCP client
    /// hides stderr).
    #[arg(long = "log", value_name = "PATH")]
    pub log: Option<PathBuf>,
    /// Write the generated least-privilege `--upstreams` JSON to PATH on exit
    /// (`chmod 600`, refusing symlinks).
    #[arg(long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Do not print the generated `--upstreams` JSON on exit.
    #[arg(long)]
    pub no_policy: bool,
    /// Command and arguments of the stdio MCP server to wrap.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

struct PendingCall {
    tool: String,
    mutating: bool,
    started: Instant,
}

#[derive(Default)]
struct ToolStats {
    calls: usize,
    errors: usize,
    mutating: bool,
    secret_hits: u32,
}

pub(crate) struct TapRecorder {
    server_name: String,
    command: String,
    args: Vec<String>,
    exposed_tools: BTreeMap<String, bool>,
    observed: BTreeMap<String, ToolStats>,
    pending_calls: HashMap<String, PendingCall>,
    pending_list_ids: BTreeSet<String>,
    total_calls: usize,
    total_mutating_calls: usize,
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
            total_mutating_calls: 0,
            total_secret_hits: 0,
        }
    }

    pub(crate) fn on_client_line(&mut self, line: &str) -> Option<String> {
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
            let redacted = guestpass_tools::redact::redact(&raw_args);
            let mutating = self
                .exposed_tools
                .get(&tool)
                .copied()
                .unwrap_or_else(|| is_mutating_tool(&tool, None));

            self.total_calls += 1;
            if mutating {
                self.total_mutating_calls += 1;
            }
            self.total_secret_hits += redacted.count;

            let entry = self.observed.entry(tool.clone()).or_default();
            entry.calls += 1;
            entry.mutating = entry.mutating || mutating;
            entry.secret_hits += redacted.count;

            if let Some(id) = id_key {
                self.pending_calls.insert(
                    id,
                    PendingCall {
                        tool: tool.clone(),
                        mutating,
                        started: Instant::now(),
                    },
                );
            }

            let tag = if mutating { " [MUTATING]" } else { "" };
            let preview = compact_preview(&redacted.text, 120);
            let secret_note = if redacted.count > 0 {
                format!(
                    "  [!] {} secret pattern{} in args",
                    redacted.count,
                    if redacted.count == 1 { "" } else { "s" }
                )
            } else {
                String::new()
            };
            return Some(format!(
                "{}  CALL{}  {}  {}{}",
                utc_hms(),
                tag,
                tool,
                preview,
                secret_note
            ));
        }

        None
    }

    pub(crate) fn on_server_line(&mut self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let msg: Value = serde_json::from_str(trimmed).ok()?;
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
                let mut mutating_count = 0usize;
                for t in tools {
                    let Some(name) = t.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let mutating = is_mutating_tool(name, t.get("annotations"));
                    if mutating {
                        mutating_count += 1;
                    }
                    self.exposed_tools.insert(name.to_string(), mutating);
                }
                return Some(format!(
                    "{}  LIST  {} tools exposed ({} mutating)",
                    utc_hms(),
                    self.exposed_tools.len(),
                    mutating_count
                ));
            }
            return None;
        }

        if let Some(pending) = self.pending_calls.remove(&id_key) {
            let elapsed_ms = pending.started.elapsed().as_millis();
            let is_err = msg.get("error").is_some()
                || msg
                    .get("result")
                    .and_then(|r| r.get("isError"))
                    .and_then(Value::as_bool)
                    == Some(true);
            let scan_slice = if trimmed.len() <= 256 * 1024 {
                trimmed
            } else {
                let mut end = 256 * 1024;
                while end > 0 && !trimmed.is_char_boundary(end) {
                    end -= 1;
                }
                &trimmed[..end]
            };
            let secret_hits = guestpass_tools::redact::redact(scan_slice).count;
            self.total_secret_hits += secret_hits;

            if let Some(entry) = self.observed.get_mut(&pending.tool) {
                if is_err {
                    entry.errors += 1;
                }
                entry.secret_hits += secret_hits;
                entry.mutating = entry.mutating || pending.mutating;
            }

            let status = if is_err { "ERR " } else { "OK  " };
            let secret_note = if secret_hits > 0 {
                format!(
                    "  [!] {} secret pattern{} in response",
                    secret_hits,
                    if secret_hits == 1 { "" } else { "s" }
                )
            } else {
                String::new()
            };
            return Some(format!(
                "{}  {}  {}  ({}ms, {}){}",
                utc_hms(),
                status,
                pending.tool,
                elapsed_ms,
                format_bytes(trimmed.len()),
                secret_note
            ));
        }

        None
    }

    pub(crate) fn generated_policy(&self, redact_args: bool) -> Option<Value> {
        if self.observed.is_empty() {
            return None;
        }
        let tools: Vec<String> = self.observed.keys().cloned().collect();
        let ask: Vec<String> = self
            .observed
            .iter()
            .filter(|(_, st)| st.mutating)
            .map(|(name, _)| name.clone())
            .collect();

        let mut server_obj = Map::new();
        server_obj.insert("command".into(), Value::String(self.command.clone()));
        if !self.args.is_empty() {
            let args: Vec<Value> = self
                .args
                .iter()
                .map(|a| {
                    if redact_args {
                        Value::String(guestpass_tools::redact::redact(a).text)
                    } else {
                        Value::String(a.clone())
                    }
                })
                .collect();
            server_obj.insert("args".into(), Value::Array(args));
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

    pub(crate) fn render_summary(&self, out_path: Option<&Path>, print_policy: bool) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        let _ = writeln!(s);
        let _ = writeln!(s, "── guestpass tap summary: {} ──", self.server_name);
        if self.observed.is_empty() {
            let _ = writeln!(s, "No tool calls were observed during this session.");
            return s;
        }
        let exposed_note = if self.exposed_tools.is_empty() {
            format!("{} distinct tools", self.observed.len())
        } else {
            format!(
                "{} of {} exposed tools",
                self.observed.len(),
                self.exposed_tools.len()
            )
        };
        let _ = writeln!(
            s,
            "Observed: {} call{} across {} ({} mutating, {} secret pattern{} flagged)",
            self.total_calls,
            if self.total_calls == 1 { "" } else { "s" },
            exposed_note,
            self.total_mutating_calls,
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
            let kind = if st.mutating {
                "mutating -> gate with \"ask\""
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

        if let Some(policy) = self.generated_policy(true) {
            if let Some(path) = out_path {
                let _ = writeln!(s);
                let _ = writeln!(s, "Wrote least-privilege config to {}", path.display());
                let _ = writeln!(
                    s,
                    "Use with: guestpass expose . --no-auto --upstreams {} --listen",
                    path.display()
                );
            } else if print_policy {
                let _ = writeln!(s);
                let _ = writeln!(
                    s,
                    "Least-privilege upstreams config (only observed tools; mutating calls require approval):"
                );
                if let Ok(pretty) = serde_json::to_string_pretty(&policy) {
                    let _ = writeln!(s, "{pretty}");
                }
                let _ = writeln!(
                    s,
                    "Save with --out {}-scoped.json, then run: guestpass expose . --no-auto --upstreams {}-scoped.json --listen",
                    self.server_name, self.server_name
                );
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
        Some(path) => Some(Arc::new(Mutex::new(open_private_log(path)?))),
        None => None,
    };

    let emit = {
        let log_file = log_file.clone();
        move |line: &str| {
            eprintln!("{line}");
            if let Some(lf) = &log_file
                && let Ok(mut f) = lf.lock()
            {
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
        }
    };

    emit(&format!(
        "guestpass tap: watching \"{server_name}\" (stdio passthrough; no calls blocked)"
    ));
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        emit("  Waiting for an MCP client on stdin (Ctrl-C to stop).");
        emit(
            "  Tip: wrap your server command in Claude Code or Cursor with --log and run `tail -f` on it.",
        );
    }

    let mut child = Command::new(cmd_bin)
        .args(cmd_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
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

    // Client stdin -> child stdin
    let rec_in = Arc::clone(&recorder);
    let log_in = log_file.clone();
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
            if let Ok(text) = std::str::from_utf8(&buf)
                && let Ok(mut guard) = rec_in.lock()
                && let Some(line) = guard.on_client_line(text)
            {
                eprintln!("{line}");
                if let Some(lf) = &log_in
                    && let Ok(mut f) = lf.lock()
                {
                    let _ = writeln!(f, "{line}");
                    let _ = f.flush();
                }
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

    // Child stdout -> client stdout
    let rec_out = Arc::clone(&recorder);
    let log_out = log_file.clone();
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
            if let Ok(text) = std::str::from_utf8(&buf)
                && let Ok(mut guard) = rec_out.lock()
                && let Some(line) = guard.on_server_line(text)
            {
                eprintln!("{line}");
                if let Some(lf) = &log_out
                    && let Ok(mut f) = lf.lock()
                {
                    let _ = writeln!(f, "{line}");
                    let _ = f.flush();
                }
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
    let mut in_task = in_task;
    tokio::select! {
        _ = &mut out_task => {
            in_task.abort();
        }
        _ = &mut in_task => {
            // Client closed stdin; give the child a moment to flush final responses.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut out_task).await;
            out_task.abort();
        }
        _ = tokio::signal::ctrl_c() => {
            in_task.abort();
            out_task.abort();
        }
        _ = async {
            match sigterm.as_mut() {
                Some(sig) => { sig.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {
            in_task.abort();
            out_task.abort();
        }
    }

    let _ = child.kill().await;
    let _ = child.wait().await;

    let (policy, summary) = {
        let guard = recorder.lock().expect("tap recorder lock");
        let policy = guard.generated_policy(false);
        let write_target = if policy.is_some() {
            args.out.as_deref()
        } else {
            None
        };
        let summary = guard.render_summary(write_target, !args.no_policy);
        (policy, summary)
    };

    if let (Some(path), Some(policy_val)) = (&args.out, &policy) {
        let mut bytes = serde_json::to_vec_pretty(policy_val)?;
        bytes.push(b'\n');
        write_private_atomic(path, &bytes)?;
    }

    for line in summary.lines() {
        emit(line);
    }

    Ok(())
}

fn open_private_log(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "{} must be a regular file (refusing symlink)",
            path.display()
        );
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("could not open tap log {}", path.display()))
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

fn compact_preview(text: &str, max_chars: usize) -> String {
    let single: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut iter = single.chars();
    let prefix: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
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

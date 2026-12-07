//! `guestpass receipt`: a session's receipt in plain words (spec §13.1).
//! Everything the bot was sent, call by call, exactly as it was sent, its
//! requests and how the session ended. It reads the receipt only:
//! `guestpass verify` checks its signatures against GitHub.

use crate::proof::Receipt;
use clap::Args;
use guestpass_session::messages::ItemRequest;
use guestpass_session::record::{CallOutcome, Entry, RunNetwork, Sent};
use guestpass_session::review::Decision;
use guestpass_tools::ToolOutput;
use std::fmt::Write;
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct ReceiptArgs {
    /// A receipt file (default: the project's latest).
    file: Option<PathBuf>,
    /// The project whose receipts to read (default: the current directory).
    #[arg(long)]
    project: Option<PathBuf>,
    /// List the project's receipts instead.
    #[arg(long, conflicts_with = "file")]
    list: bool,
}

pub fn run(args: ReceiptArgs) -> anyhow::Result<()> {
    let project = match args.project {
        Some(p) => p,
        None => std::env::current_dir()?,
    };
    let dir = project.join(".guestpass").join("receipts");
    if args.list {
        let files = receipts(&dir);
        if files.is_empty() {
            println!("No receipts in {}.", dir.display());
        }
        for path in files.iter().rev() {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            match read(path) {
                Ok(r) => println!("{name}  {}", heading(&r)),
                Err(_) => println!("{name}  (not a receipt this guestpass can read)"),
            }
        }
        return Ok(());
    }
    let path = match args.file {
        Some(file) => file,
        None => receipts(&dir).pop().ok_or_else(|| {
            anyhow::anyhow!(
                "no receipts in {}: a session leaves one there when it ends",
                dir.display()
            )
        })?,
    };
    let receipt = read(&path)?;
    print!("{}", plain(&receipt, &path));
    Ok(())
}

/// Receipt files, oldest first: their names start with the time.
fn receipts(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    files
}

fn read(path: &Path) -> anyhow::Result<Receipt> {
    use anyhow::Context;
    serde_json::from_slice(&std::fs::read(path)?)
        .with_context(|| format!("{} is not a guestpass receipt", path.display()))
}

/// One line: whose bot, when, and how it ended.
fn heading(r: &Receipt) -> String {
    let s = &r.record.start;
    let run = match is_local(r) {
        true => "your own agent".to_string(),
        false => format!("run {}", s.run_id),
    };
    format!("{} · {} · {run} · {}", s.repository, when(s.at), ended(r))
}

/// A `guestpass local` session: the reporter's own agent, not a run.
fn is_local(r: &Receipt) -> bool {
    r.record.start.run_id == "local"
}

fn ended(r: &Receipt) -> String {
    if is_local(r) && r.decision == Some(Decision::Post) {
        return "you approved the diagnosis (posting it was a separate question)".into();
    }
    match r.decision {
        Some(Decision::Post) if r.removed.is_empty() => "you posted the diagnosis".into(),
        Some(Decision::Post) => format!(
            "you posted the diagnosis without passage{} {}",
            if r.removed.len() == 1 { "" } else { "s" },
            r.removed
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Some(Decision::Decline) => "you declined: nothing was posted".into(),
        None => "no diagnosis was reviewed".into(),
    }
}

/// `2026-10-30 14:02 UTC`.
fn when(unix: i64) -> String {
    let (y, m, d) = crate::share::civil(unix.div_euclid(86_400));
    let secs = unix.rem_euclid(86_400);
    format!(
        "{y}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        secs / 60 % 60
    )
}

/// The whole receipt in words.
fn plain(r: &Receipt, path: &Path) -> String {
    let s = &r.record.start;
    let mut out = String::new();
    let _ = match is_local(r) {
        true => writeln!(
            out,
            "Session with your own agent, for {}, {}",
            s.repository,
            when(s.at)
        ),
        false => writeln!(out, "Session with {}'s bot, {}", s.repository, when(s.at)),
    };
    if s.run_id.bytes().all(|b| b.is_ascii_digit()) && !s.run_id.is_empty() {
        let _ = writeln!(
            out,
            "Run: https://github.com/{}/actions/runs/{}",
            s.repository, s.run_id
        );
    }
    let _ = writeln!(out, "Ended: {}.", ended(r));
    let calls = r
        .record
        .entries
        .iter()
        .filter(|e| matches!(e, Entry::Call { .. }))
        .count();
    let _ = writeln!(
        out,
        "\nWhat {} got: {calls} call{}, each output exactly as it was sent.",
        if is_local(r) { "your agent" } else { "the bot" },
        if calls == 1 { "" } else { "s" }
    );
    for (entry, n) in r.record.entries.iter().zip(1u32..) {
        let sent = r.sent.iter().find(|s| s.entry == n);
        out.push_str(&entry_text(entry, sent));
    }
    let _ = writeln!(out);
    match r.version {
        1 => {
            let _ = writeln!(
                out,
                "This receipt predates kept outputs: it has only their fingerprints."
            );
        }
        _ => {
            let _ = match r.record.check_sent(&r.sent) {
                Ok(_) => writeln!(
                    out,
                    "✓ Every output above matches its fingerprint in the session record."
                ),
                Err(e) => writeln!(out, "✗ The kept outputs do not match the record: {e}"),
            };
        }
    }
    if !is_local(r) {
        let _ = writeln!(
            out,
            "To check the record's signatures and which run made the calls: guestpass verify {}",
            path.display()
        );
    }
    out
}

fn entry_text(entry: &Entry, sent: Option<&Sent>) -> String {
    let mut out = String::new();
    match entry {
        Entry::Call { outcome, .. } => match outcome {
            CallOutcome::Answered {
                item,
                target,
                network,
                ..
            } => {
                let output = sent.and_then(|s| s.output.as_ref());
                let mut head = format!("[{item}] {target}");
                if let Some(o) = output {
                    head.push_str(&facts(o));
                }
                match network {
                    Some(RunNetwork::Online) => head.push_str(" · online"),
                    Some(RunNetwork::Offline) => head.push_str(" · offline"),
                    None => {}
                }
                let _ = writeln!(out, "\n── {head}");
                match output {
                    Some(o) => out.push_str(&body(o)),
                    None => {
                        let _ = writeln!(out, "(only its fingerprint is kept)");
                    }
                }
            }
            CallOutcome::Failed { item, target } => {
                let _ = writeln!(out, "\n── [{item}] {target} · failed");
                if let Some(e) = sent.and_then(|s| s.error.as_ref()) {
                    let _ = writeln!(out, "The bot was told: {e}");
                }
            }
            CallOutcome::Cancelled { item, target } => {
                let _ = writeln!(out, "\n── [{item}] {target} · stopped before it finished");
            }
            CallOutcome::Refused { reason } => {
                let _ = writeln!(out, "\n── refused, nothing sent: {reason}");
            }
        },
        Entry::Request {
            request,
            reason,
            added,
            refused,
            ..
        } => {
            let what = match request {
                ItemRequest::ReadFile { path } => format!("to read {path}"),
                ItemRequest::Stat { path } => format!("for the metadata of {path}"),
                ItemRequest::ListDir { path, depth } => format!("to list {path} (depth {depth})"),
                ItemRequest::Run { argv } => format!("to run {}", argv.join(" ")),
            };
            let answer = match (added, refused) {
                (Some(id), _) => format!("you approved it as [{id}]"),
                (None, Some(why)) => format!("not added: {why}"),
                (None, None) => "not added".into(),
            };
            let _ = writeln!(out, "\n── asked {what} · {answer}");
            let _ = writeln!(out, "Its reason: {reason}");
        }
    }
    out
}

/// Sizes and counts for the heading of one output.
fn facts(output: &ToolOutput) -> String {
    let redacted = |n: u32| match n {
        0 => String::new(),
        1 => " · 1 value redacted".into(),
        n => format!(" · {n} values redacted"),
    };
    match output {
        ToolOutput::Read {
            text,
            size,
            truncated,
            redactions,
        } => format!(
            " · {size} bytes{}{}{}",
            if text.is_none() { " · binary" } else { "" },
            if *truncated { " · cut short" } else { "" },
            redacted(*redactions)
        ),
        ToolOutput::Run {
            exit_code,
            stopped,
            redactions,
            ..
        } => format!(
            " · {}{}",
            match (exit_code, stopped) {
                (_, Some(why)) => format!("stopped: {why}"),
                (Some(c), None) => format!("exit code {c}"),
                (None, None) => "no exit code".into(),
            },
            redacted(*redactions)
        ),
        ToolOutput::List {
            entries,
            hidden,
            truncated,
        } => format!(
            " · {} entries{}{}",
            entries.len(),
            match hidden {
                0 => String::new(),
                n => format!(" · {n} names left out (secrets or your never-share list)"),
            },
            if *truncated { " · cut short" } else { "" }
        ),
        ToolOutput::Stat(_) | ToolOutput::EnvInfo(_) => String::new(),
    }
}

/// What the bot read, as it read it.
fn body(output: &ToolOutput) -> String {
    let text = match output {
        ToolOutput::Read { text: Some(t), .. } => t.clone(),
        ToolOutput::Read { text: None, .. } => "(binary: only its size was sent)".into(),
        ToolOutput::Run { stdout, stderr, .. } => {
            let mut t = String::new();
            for (name, s) in [("stdout", stdout), ("stderr", stderr)] {
                match s.trim_end().is_empty() {
                    true => {
                        let _ = writeln!(t, "{name}: (empty)");
                    }
                    false => {
                        let _ = writeln!(t, "{name}:\n{}", s.trim_end());
                    }
                }
            }
            t
        }
        ToolOutput::List { entries, .. } => entries
            .iter()
            .map(|e| e.path.clone())
            .collect::<Vec<_>>()
            .join("\n"),
        ToolOutput::EnvInfo(env) => crate::report::environment(env),
        ToolOutput::Stat(stat) => serde_json::to_string_pretty(stat).unwrap_or_default(),
    };
    let text = guestpass_session::review::without_hidden(&text);
    let mut out = text.trim_end().to_string();
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_utc() {
        assert_eq!(when(0), "1970-01-01 00:00 UTC");
        assert_eq!(when(1_761_833_000), "2025-10-30 14:03 UTC");
    }

    #[test]
    fn a_request_and_a_refusal_read_as_sentences() {
        let request = Entry::Request {
            request: ItemRequest::ReadFile {
                path: "config/app.yml".into(),
            },
            reason: "to see the port".into(),
            added: None,
            refused: Some("you said no".into()),
            at: 0,
        };
        let text = entry_text(&request, None);
        assert!(
            text.contains("asked to read config/app.yml · not added: you said no"),
            "{text}"
        );
        assert!(text.contains("Its reason: to see the port"), "{text}");
        let refused = Entry::Call {
            tool: "read_file".into(),
            args: Default::default(),
            chain: Vec::new(),
            pop: guestpass_session::messages::B64::encode(&[0u8; 4]),
            at: 0,
            outcome: CallOutcome::Refused {
                reason: "not in the warrant".into(),
            },
        };
        assert!(entry_text(&refused, None).contains("refused, nothing sent: not in the warrant"));
    }

    #[test]
    fn an_output_shows_as_sent_with_its_facts() {
        let output = ToolOutput::Run {
            exit_code: Some(1),
            stdout: String::new(),
            stderr: "Error: boom\u{200b}\n".into(),
            redactions: 2,
            isolation: "sandboxed".into(),
            stopped: None,
        };
        assert_eq!(facts(&output), " · exit code 1 · 2 values redacted");
        assert_eq!(body(&output), "stdout: (empty)\nstderr:\nError: boom\n");
    }
}

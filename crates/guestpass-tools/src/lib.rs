//! Executes approved items on the sharer's machine (spec §8.7, §9).
//!
//! Callers authorize first (`guestpass-authz`); [`execute`] assumes the
//! item was approved and enforces what the item itself pins: exact paths
//! and file identity, the exact command line, timeouts and network mode.
//! Everything returned has been through [`redact`].

mod env_info;
mod files;
#[cfg(target_os = "macos")]
mod git_view;
pub mod host_grant;
mod leak_rules;
pub mod redact;
pub mod remote;
pub mod run;
pub mod secrets;
pub mod ssh_sign;

pub use files::{
    MAX_FILE_BYTES, MAX_LIST_DEPTH, MAX_LIST_ENTRIES, MAX_READ_BYTES, ReadPart, is_secret_file,
    is_secret_path, offered, on_disk, spelled,
};
pub use run::{
    DEFAULT_MAX_OUTPUT, FIXED_RUN_ENV, MAX_TIMEOUT_SECS, RunContext, RunError, RunOutput, pin_run,
    pin_run_with_params, run, run_env, run_with_args,
};

use guestpass_manifest::Target;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What a tool returns to the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolOutput {
    EnvInfo(EnvInfo),
    List {
        entries: Vec<ListEntry>,
        /// Entries left out because they match the always-deny list or the
        /// sharer's never-share list.
        hidden: u32,
        truncated: bool,
    },
    Read {
        /// `None` for binary files.
        text: Option<String>,
        size: u64,
        truncated: bool,
        redactions: u32,
    },
    Stat(StatInfo),
    Run {
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        redactions: u32,
        /// How the command was isolated, as shown to the sharer.
        isolation: String,
        /// Why the command was stopped early; the output is what it wrote
        /// until then.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stopped: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvInfo {
    pub os: String,
    pub os_version: Option<String>,
    pub arch: String,
    /// `node`, `npm`, ... to the version the files of their installation
    /// state. One that is missing here may still be installed.
    pub versions: BTreeMap<String, String>,
    pub lockfiles: Vec<String>,
    /// `packageManager` from `package.json`.
    pub package_manager: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListEntry {
    pub path: String,
    pub kind: EntryKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatInfo {
    /// Serialized as `entry_kind`: `kind` is [`ToolOutput`]'s tag, and a
    /// second `kind` key made every stat output unreadable on the other side.
    #[serde(rename = "entry_kind")]
    pub kind: EntryKind,
    pub size: u64,
    /// For symlinks: the target as written, with the home directory as `~`.
    pub target: Option<String>,
    /// For symlinks: whether the target resolves inside the project
    /// (`None` if it does not resolve).
    pub target_in_project: Option<bool>,
}

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("{0} is outside the project")]
    OutsideProject(String),
    #[error("{0} is on the always-deny list")]
    Secret(String),
    #[error("{0} is on the sharer's never-share list")]
    NeverShared(String),
    #[error("{0} was not found")]
    NotFound(String),
    #[error("{0} is not a file")]
    NotAFile(String),
    #[error("{0} is not a directory")]
    NotADirectory(String),
    #[error("{0} is no longer the file you approved")]
    Changed(String),
    #[error("{0} has grown past what can be read")]
    TooLarge(String),
    #[error(transparent)]
    Run(#[from] RunError),
    #[error(transparent)]
    Remote(#[from] remote::RemoteError),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// What leaves the sharer's machine from one run: the start and, where
/// errors usually are, the end of each stream. Agents drop a tool result
/// over their limit (Claude Code's is about 25,000 tokens) entirely, and
/// cutting here also sends the bot less of the sharer's output.
pub const RUN_STDOUT_CHARS: (usize, usize) = (4_000, 16_000);
pub const RUN_STDERR_CHARS: (usize, usize) = (2_000, 10_000);

/// Most characters of file text one read returns, for the same reason.
pub const MAX_READ_CHARS: usize = 32_000;

/// The first `head` and last `tail` characters of `text`, with a marker
/// between them, and whether anything was left out.
pub fn head_tail(text: &str, (head, tail): (usize, usize)) -> (String, bool) {
    let total = text.chars().count();
    if total <= head + tail {
        return (text.to_string(), false);
    }
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(total - tail).collect();
    let omitted = total - head - tail;
    let marker = match tail {
        0 => format!("\n[... {omitted} more characters not shown ...]"),
        _ => format!("\n[... {omitted} characters not shown ...]\n"),
    };
    (format!("{start}{marker}{end}"), true)
}

/// The license of the vendored Betterleaks rules, shown by
/// `guestpass --licenses`.
pub const BETTERLEAKS_LICENSE: &str = include_str!("../rules/LICENSE-betterleaks");

/// Room around what is sent that pattern redaction also reads, longer
/// than any bounded pattern match, so a secret that reaches into the sent
/// part is matched whole.
const REDACTION_MARGIN: usize = 8_192;

/// What leaves of `text`: the sharer's known values scrubbed from all of
/// it (`cut`: it was cut off at its end), then pattern redaction over the
/// start and end that are sent, with a margin, then the cut to `keep`.
/// The count covers what was read for sending.
pub(crate) fn sendable(
    text: &str,
    ctx: &RunContext,
    cut: bool,
    (head, tail): (usize, usize),
) -> Sendable {
    let known = ctx.secrets.scrub(text, cut);
    let total = known.text.chars().count();
    let whole = || {
        let r = redact::redact(&known.text);
        let (text, omitted) = head_tail(&r.text, (head, tail));
        Sendable {
            text,
            count: known.count + r.count,
            cut: omitted,
        }
    };
    if total <= head + tail + 2 * REDACTION_MARGIN {
        return whole();
    }
    let start: String = known.text.chars().take(head + REDACTION_MARGIN).collect();
    let end: String = match tail {
        0 => String::new(),
        _ => known
            .text
            .chars()
            .skip(total - tail - REDACTION_MARGIN)
            .collect(),
    };
    let (start, end) = (redact::redact(&start), redact::redact(&end));
    // Replacements shorter than what they replace pull text from past the
    // margin into what is sent; if they ate into the margin, read it all.
    let room = REDACTION_MARGIN / 2;
    if start.text.chars().count() < head + room
        || (tail > 0 && end.text.chars().count() < tail + room)
    {
        return whole();
    }
    let head_text: String = start.text.chars().take(head).collect();
    let end_chars = end.text.chars().count();
    let tail_text: String = end
        .text
        .chars()
        .skip(end_chars.saturating_sub(tail))
        .collect();
    let omitted = total - head - tail;
    let marker = match tail {
        0 => format!("\n[... {omitted} more characters not shown ...]"),
        _ => format!("\n[... {omitted} characters not shown ...]\n"),
    };
    Sendable {
        text: format!("{head_text}{marker}{tail_text}"),
        count: known.count + start.count + end.count,
        cut: true,
    }
}

pub(crate) struct Sendable {
    pub text: String,
    pub count: u32,
    /// Whether some of the text was left out.
    pub cut: bool,
}

/// What sending an offered file would remove from it, found before the
/// sharer approves, in words: where each of the sharer's values in it came
/// from, and how many strings look like keys. Never the values. `None`
/// when nothing would be removed, or the item is not a readable text file.
/// Advisory: what is read when the bot asks is scrubbed again.
pub fn secret_risk(ctx: &RunContext, target: &Target) -> Option<String> {
    risk_in(ctx, target, false)
}

/// As [`secret_risk`], for a session that reads a file a part at a time
/// ([`read_part`]): there all of the file's text can be asked for, so all
/// of it is looked at, not only the start one read returns.
pub fn secret_risk_whole(ctx: &RunContext, target: &Target) -> Option<String> {
    risk_in(ctx, target, true)
}

fn risk_in(ctx: &RunContext, target: &Target, whole: bool) -> Option<String> {
    let Target::Read {
        path, max_bytes, ..
    } = target
    else {
        return None;
    };
    let full = files::resolve(ctx, path).ok()?;
    if !std::fs::metadata(&full).ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(
            std::fs::File::open(&full).ok()?,
            (*max_bytes).min(if whole {
                MAX_FILE_BYTES
            } else {
                MAX_READ_BYTES
            }),
        ),
        &mut buf,
    )
    .ok()?;
    // As a read sends it: text, possibly cut mid-character; binary is
    // described, not sent.
    let text = match std::str::from_utf8(&buf) {
        Ok(t) => t,
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&buf[..e.valid_up_to()]).ok()?,
        Err(_) => return None,
    };
    // What is sent, or can be.
    let sent: String = match whole {
        true => text.to_string(),
        false => text.chars().take(MAX_READ_CHARS).collect(),
    };
    let known = ctx.secrets.found_in(&sent);
    let patterns = redact::redact(&ctx.secrets.scrub(&sent, false).text).count;
    let mut parts = Vec::new();
    match known.len() {
        0 => {}
        1 => parts.push(format!("1 of your secret values ({})", known[0])),
        n => parts.push(format!(
            "{n} of your secret values ({}{})",
            known.iter().take(3).copied().collect::<Vec<_>>().join(", "),
            if n > 3 { ", ..." } else { "" }
        )),
    }
    match patterns {
        0 => {}
        1 => parts.push("1 string that looks like a key".into()),
        n => parts.push(format!("{n} strings that look like keys")),
    }
    (!parts.is_empty()).then(|| {
        format!(
            "contains {}; they would be sent as [redacted].",
            parts.join(" and ")
        )
    })
}

/// Reads one part of an approved file, for a session whose guest can ask
/// for the next: see [`ReadPart`]. `None` when the item is not a read.
pub fn read_part(
    target: &Target,
    ctx: &RunContext,
    offset: i64,
) -> Option<Result<(ToolOutput, ReadPart), ToolError>> {
    match target {
        Target::Read {
            path,
            max_bytes,
            file_id,
        } => Some(files::read_part(ctx, path, *max_bytes, *file_id, offset)),
        _ => None,
    }
}

/// Executes an approved item.
pub async fn execute(target: &Target, ctx: &RunContext) -> Result<ToolOutput, ToolError> {
    match target {
        Target::Mcp { .. } => Err(ToolError::NotFound(
            "upstream tools require the sharing proxy".into(),
        )),
        Target::EnvInfo => Ok(ToolOutput::EnvInfo(env_info::env_info(ctx).await)),
        Target::List { path, depth } => files::list(ctx, path, *depth),
        Target::Read {
            path,
            max_bytes,
            file_id,
        } => files::read(ctx, path, *max_bytes, *file_id),
        Target::Stat { path } => files::stat(ctx, path),
        Target::Run { .. } => {
            let out = run(target, ctx).await?;
            Ok(format_run_output(out, ctx))
        }
        Target::Remote { .. } => Ok(remote::run_remote(target, &serde_json::json!({}), ctx).await?),
        Target::SignIn { .. } => Err(ToolError::NotFound(
            "a sign-in runs with its request, through the sharing host".into(),
        )),
    }
}

/// Executes an approved `run` item (exact or parameterized) with guest arguments.
pub async fn execute_run_with_args(
    target: &Target,
    arguments: &serde_json::Value,
    ctx: &RunContext,
) -> Result<ToolOutput, ToolError> {
    if matches!(target, Target::Remote { .. }) {
        return Ok(remote::run_remote(target, arguments, ctx).await?);
    }
    let out = run_with_args(target, arguments, ctx).await?;
    Ok(format_run_output(out, ctx))
}

fn format_run_output(out: RunOutput, ctx: &RunContext) -> ToolOutput {
    // A stopped run may have been cut off mid-value.
    let cut = out.stopped.is_some();
    let stdout = sendable(
        &String::from_utf8_lossy(&out.stdout),
        ctx,
        cut,
        RUN_STDOUT_CHARS,
    );
    let stderr = sendable(
        &String::from_utf8_lossy(&out.stderr),
        ctx,
        cut,
        RUN_STDERR_CHARS,
    );
    ToolOutput::Run {
        exit_code: out.exit_code,
        stdout: stdout.text,
        stderr: stderr.text,
        redactions: stdout.count + stderr.count,
        isolation: out.isolation.describe().into(),
        stopped: out.stopped,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Every output crosses the session as JSON and is kept in receipts, so
    /// each variant must read back as it was written.
    #[test]
    fn every_output_round_trips_through_json() {
        let outputs = [
            ToolOutput::EnvInfo(EnvInfo {
                os: "macos".into(),
                os_version: Some("15.1".into()),
                arch: "aarch64".into(),
                versions: BTreeMap::from([("node".into(), "v22.1.0".into())]),
                lockfiles: vec!["package-lock.json".into()],
                package_manager: None,
            }),
            ToolOutput::List {
                entries: vec![ListEntry {
                    path: "src".into(),
                    kind: EntryKind::Dir,
                }],
                hidden: 1,
                truncated: false,
            },
            ToolOutput::Read {
                text: Some("x".into()),
                size: 1,
                truncated: false,
                redactions: 0,
            },
            ToolOutput::Stat(StatInfo {
                kind: EntryKind::Symlink,
                size: 12,
                target: Some("../vite".into()),
                target_in_project: Some(true),
            }),
            ToolOutput::Run {
                exit_code: Some(1),
                stdout: "out".into(),
                stderr: "err".into(),
                redactions: 2,
                isolation: "Seatbelt".into(),
                stopped: Some("timeout".into()),
            },
        ];
        for output in outputs {
            let json = serde_json::to_string(&output).unwrap();
            let back: ToolOutput = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("{json} does not read back: {e}"));
            assert_eq!(back, output, "{json}");
        }
    }
}

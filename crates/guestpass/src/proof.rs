//! What a session leaves behind to check later (spec §13): the reporter's
//! receipt, the session details and proof in the posted comment, and
//! `guestpass verify`, which checks either one.

use anyhow::{Context, bail};
use clap::Args;
use guestpass_github::api;
use guestpass_manifest::Manifest;
use guestpass_proto::Ticket;
use guestpass_session::evidence::Check;
use guestpass_session::messages::B64;
use guestpass_session::record::{CallOutcome, Entry, Record, RunNetwork, Sent};
use guestpass_session::review::{Approved, Bundle, Decision, root_binding_message};
use guestpass_session::{Outcome, now_unix};
use guestpass_tools::ToolOutput;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Starts the hidden line that carries the bundle in a posted comment.
const PROOF_OPEN: &str = "<!-- guestpass-proof ";
/// GitHub's limit on a comment's length, with room to spare.
pub const MAX_COMMENT_CHARS: usize = 65_000;

/// The reporter's copy of a session, kept in the project.
#[derive(Serialize, Deserialize)]
pub struct Receipt {
    pub version: u8,
    /// The ticket's endpoint ID.
    pub sharer: B64,
    pub root: B64,
    pub root_binding: B64,
    /// Every item offered, step-ups included.
    pub manifest: Manifest,
    pub record: Record,
    pub checks: Vec<Check>,
    pub decision: Option<Decision>,
    pub removed: Vec<u32>,
    pub approval: Option<B64>,
    /// What each call sent the bot, which the record fingerprints. Only
    /// here, never posted.
    #[serde(default)]
    pub sent: Vec<Sent>,
}

const RECEIPT_VERSION: u8 = 2;

/// Saves the receipt under `.guestpass/receipts/` in the project, kept out
/// of git (and so of npm packages) by `.guestpass/.gitignore`. It stays in
/// the project because the sandbox never lets the bot read `.guestpass`;
/// a home folder copy could be read by commands on some systems.
pub fn save(project: &Path, sharer: &[u8; 32], outcome: &Outcome) -> anyhow::Result<PathBuf> {
    let dir = project.join(".guestpass").join("receipts");
    std::fs::create_dir_all(&dir)?;
    exclude_from_git(project)?;
    let receipt = Receipt {
        version: RECEIPT_VERSION,
        sharer: B64::encode(sharer),
        root: outcome.root.clone(),
        root_binding: outcome.root_binding.clone(),
        manifest: outcome.manifest.clone(),
        record: outcome.record.clone(),
        checks: outcome.checks.clone(),
        decision: outcome.review.as_ref().map(|r| r.decision),
        removed: outcome
            .review
            .as_ref()
            .map(|r| r.removed.iter().copied().collect())
            .unwrap_or_default(),
        approval: outcome.approval.clone(),
        sent: outcome.sent.clone(),
    };
    let path = dir.join(format!(
        "{}-run{}.json",
        now_unix(),
        outcome
            .record
            .start
            .run_id
            .replace(|c: char| !c.is_ascii_alphanumeric(), "")
    ));
    write_private(&path, &serde_json::to_vec_pretty(&receipt)?)?;
    // Only once the receipt is saved: nothing printed may stand in its way.
    if let Some(warning) = docker_warning(project) {
        eprintln!("{warning}");
    }
    Ok(path)
}

/// Keeps `.guestpass/` out of the project's git status.
pub(crate) fn exclude_from_git(project: &Path) -> std::io::Result<()> {
    // A `.gitignore` of `*` inside keeps the directory out of any commit,
    // wherever the project sits: a subdirectory, a worktree, a submodule.
    let dir = project.join(".guestpass");
    std::fs::create_dir_all(&dir)?;
    // Made new and never through a link, so a link a project ships there
    // cannot point the write elsewhere.
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(".gitignore"))
        {
            Ok(mut file) => file.write_all(b"*\n")?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    // And the repository's own exclude file, which git names for any of
    // those layouts, so `git status` stays quiet too.
    if let Some((exclude, entry)) = git_exclude(project) {
        let current = std::fs::read_to_string(&exclude).unwrap_or_default();
        if !current.lines().any(|l| l.trim() == entry) {
            let sep = if current.is_empty() || current.ends_with('\n') {
                ""
            } else {
                "\n"
            };
            if let Some(parent) = exclude.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&exclude, format!("{current}{sep}{entry}\n"))?;
        }
    }
    Ok(())
}

/// The git exclude file of the repository `project` is in, and the line
/// that names `project/.guestpass/` from its work tree's root.
fn git_exclude(project: &Path) -> Option<(std::path::PathBuf, String)> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(project)
        .args(["rev-parse", "--show-toplevel", "--git-path", "info/exclude"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let mut lines = text.lines();
    let top = Path::new(lines.next()?).canonicalize().ok()?;
    let exclude = Path::new(lines.next()?);
    let exclude = match exclude.is_absolute() {
        true => exclude.to_path_buf(),
        false => project.join(exclude),
    };
    let rel = project
        .canonicalize()
        .ok()?
        .strip_prefix(&top)
        .ok()?
        .to_path_buf();
    let entry = match rel.as_os_str().is_empty() {
        true => "/.guestpass/".to_string(),
        false => format!("/{}/.guestpass/", rel.display()),
    };
    Some((exclude, entry))
}

/// Writes a file only its owner can read: the receipt holds what was sent.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(bytes)
}

/// The session in words: who ran, what its workflow runs, how commands
/// were isolated, then one line per call and request.
pub fn summary(record: &Record) -> Vec<String> {
    let s = &record.start;
    let commit = s.workflow_sha.as_deref().map_or(String::new(), |sha| {
        format!(" at {}", &sha[..sha.len().min(7)])
    });
    let mut lines = vec![format!(
        "{} workflow {}{commit}, run {}, policy {}@{}",
        s.repository,
        s.workflow,
        s.run_id,
        s.policy_source,
        &s.policy_commit[..s.policy_commit.len().min(7)]
    )];
    let runner = match s.runner.as_deref() {
        Some("github-hosted") => " · on GitHub's machines".to_string(),
        Some(other) => format!(" · runner {other}"),
        None => String::new(),
    };
    if let Some(check) = &s.workflow_check {
        let file = &check.file_sha256[..check.file_sha256.len().min(12)];
        lines.push(match check.only_guestpass() {
            true => format!(
                "its job runs only guestpass {}{runner} · workflow file sha256 {file}",
                check.action.join(", ")
            ),
            false => format!(
                "its job also runs: {}{runner} · workflow file sha256 {file}",
                check.findings.join("; ")
            ),
        });
    }
    if let Some(sb) = &s.sandbox {
        let yes_no = |b: bool, yes: &str, no: &str| if b { yes } else { no }.to_string();
        lines.push(format!(
            "commands isolated by {} · localhost {} · home credentials {} · project secrets {}",
            sb.mechanism,
            yes_no(sb.loopback, "allowed", "blocked"),
            yes_no(sb.home_secrets, "unreadable", "readable"),
            yes_no(sb.project_secrets, "unreadable", "readable"),
        ));
    }
    for entry in &record.entries {
        lines.push(match entry {
            Entry::Call { outcome, .. } => match outcome {
                CallOutcome::Answered {
                    item,
                    target,
                    output,
                    exit_code,
                    stopped,
                    network,
                } => {
                    let network = match network {
                        Some(RunNetwork::Offline) => " · offline",
                        Some(RunNetwork::Online) => " · online",
                        None => "",
                    };
                    let exit = exit_code.map_or(String::new(), |c| format!(" · exit {c}"));
                    let stopped = stopped
                        .as_deref()
                        .map_or(String::new(), |why| format!(" · stopped: {why}"));
                    format!(
                        "[{item}] {target}{network}{exit}{stopped} · output sha256 {}",
                        hex(&output.0)
                    )
                }
                CallOutcome::Failed { item, target } => format!("[{item}] {target} · failed"),
                CallOutcome::Cancelled { item, target } => {
                    format!("[{item}] {target} · cancelled")
                }
                CallOutcome::Refused { reason } => {
                    format!("a {} call refused: {reason}", entry_tool(entry))
                }
            },
            Entry::Request {
                request,
                added,
                refused,
                ..
            } => {
                use guestpass_session::messages::ItemRequest;
                // A request that was not added is kept by kind only: its
                // path or command line was never reviewed for posting.
                let what = match request {
                    ItemRequest::ReadFile { path } if !path.is_empty() => format!("read {path}"),
                    ItemRequest::Stat { path } if !path.is_empty() => format!("stat {path}"),
                    ItemRequest::ListDir { path, depth } if !path.is_empty() => {
                        format!("list {path} (depth {depth})")
                    }
                    ItemRequest::Run { argv } if !argv.is_empty() => {
                        format!("run {}", argv.join(" "))
                    }
                    ItemRequest::ReadFile { .. } => "a file to read".into(),
                    ItemRequest::Stat { .. } => "a path's metadata".into(),
                    ItemRequest::ListDir { .. } => "a folder to list".into(),
                    ItemRequest::Run { .. } => "a command to run".into(),
                };
                match (added, refused) {
                    (Some(id), _) => format!("asked for {what} · approved as [{id}]"),
                    (None, Some(_)) => format!("asked for {what} · not added"),
                    (None, None) => format!("asked for {what}"),
                }
            }
        });
    }
    // One line each, with nothing a terminal or Markdown would act on.
    lines
        .into_iter()
        .map(|l| {
            guestpass_session::review::without_hidden(&l)
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect()
        })
        .collect()
}

/// The tool a call entry names, as recorded.
fn entry_tool(entry: &Entry) -> &str {
    match entry {
        Entry::Call { tool, .. } => tool,
        Entry::Request { .. } => "",
    }
}

/// A warning when a Docker build of the project would copy `.guestpass`:
/// `.dockerignore` is the only file Docker reads, and git's ignore files
/// do not apply to it.
pub fn docker_warning(project: &Path) -> Option<String> {
    let builds = [
        "Dockerfile",
        "Containerfile",
        "docker-compose.yml",
        "compose.yaml",
    ]
    .iter()
    .any(|f| project.join(f).exists());
    if !builds {
        return None;
    }
    let ignored = std::fs::read_to_string(project.join(".dockerignore")).is_ok_and(|t| {
        t.lines().map(str::trim).any(|l| {
            matches!(
                l,
                ".guestpass" | ".guestpass/" | "/.guestpass" | "**/.guestpass" | "*"
            )
        })
    });
    (!ignored).then(|| {
        "Note: this project builds with Docker, and .dockerignore does not list .guestpass, \
         where receipts and saved diagnoses are kept. Add a line `.guestpass` to .dockerignore \
         so an image never contains them."
            .to_string()
    })
}

/// The first 12 hex digits of a base64url hash, enough to compare by eye.
fn hex(b64: &str) -> String {
    use data_encoding::BASE64URL_NOPAD;
    BASE64URL_NOPAD
        .decode(b64.as_bytes())
        .map(|b| b.iter().take(6).map(|x| format!("{x:02x}")).collect())
        .unwrap_or_default()
}

/// The evidence checks in words, for the comment and `verify`.
pub fn checks_line(checks: &[Check]) -> Option<String> {
    if checks.is_empty() {
        return None;
    }
    let ok = checks.iter().filter(|c| c.ok).count();
    Some(format!(
        "{ok} of {} evidence checks passed on the reporter's machine",
        checks.len()
    ))
}

/// The collapsed details at the end of a posted diagnosis, and the hidden
/// proof `guestpass verify` reads. The proof is left out if the comment
/// would be too long. `notes`: list each failed evidence check's note, in
/// code, since its text comes from the agent.
pub fn details(
    bundle: &Bundle,
    approved: &Approved,
    body_chars: usize,
    notes: bool,
) -> anyhow::Result<String> {
    let mut out = String::from("\n\n<details><summary>Session record</summary>\n\n");
    let digest = approved.record.digest().map_err(|e| anyhow::anyhow!(e))?;
    let start = &approved.record.start;
    let run = match start.claim {
        Some(_) => format!(
            " The proof below carries GitHub's token for run {}, which ties that key to this \
             repository's workflow; `guestpass verify` checks it.",
            start.run_id
        ),
        None => String::new(),
    };
    out.push_str(&format!(
        "Each answered call below was authorized by the reporter's session key and signed by \
         the bot's key; {} of them checked.{run} Refused calls and requests are listed as the \
         reporter's machine recorded them, by kind unless they were added. Record sha256 `{}`.\n\n",
        approved.calls_verified,
        digest
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    if let Some(line) = checks_line(&approved.checks) {
        out.push_str(&line);
        let failed: Vec<&Check> = approved.checks.iter().filter(|c| !c.ok).collect();
        match (failed.is_empty(), notes) {
            (true, _) => out.push_str(".\n\n"),
            (false, false) => {
                out.push_str("; the failed checks are listed by `guestpass verify`.\n\n")
            }
            (false, true) => {
                out.push_str(":\n");
                for c in failed {
                    out.push_str(&format!("- passage {}: {}\n", c.passage, note(&c.note)));
                }
                out.push('\n');
            }
        }
    }
    out.push_str("```\n");
    for line in summary(&approved.record) {
        out.push_str(&line.replace("```", "'''"));
        out.push('\n');
    }
    out.push_str("```\n\nCheck it with `guestpass verify <link to this comment>`.\n</details>");
    let proof = format!(
        "\n{PROOF_OPEN}{} -->",
        data_encoding::BASE64URL_NOPAD.encode(&serde_json::to_vec(bundle)?)
    );
    if body_chars + out.len() + proof.len() < MAX_COMMENT_CHARS {
        out.push_str(&proof);
    } else {
        out = out.replace(
            "Check it with `guestpass verify <link to this comment>`.",
            "The proof was too long to include in this comment.",
        );
    }
    Ok(out)
}

/// A check's note in code: it quotes the agent's text, so nothing in it may
/// link, mention or render. Secrets are redacted as in the diagnosis.
fn note(text: &str) -> String {
    let clean: String = guestpass_session::review::without_hidden(text)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    crate::sanitize::code_span(&guestpass_tools::redact::redact(&clean).text)
}

#[derive(Args)]
pub struct VerifyArgs {
    /// A posted diagnosis (its comment link) or a receipt file.
    target: String,
    /// With a receipt: also print everything the bot was sent.
    #[arg(long)]
    sent: bool,
}

pub async fn verify(args: VerifyArgs) -> anyhow::Result<()> {
    let path = Path::new(&args.target);
    if path.is_file() {
        return verify_receipt(path, args.sent, None).await;
    }
    if args.sent {
        bail!("--sent needs a receipt: a posted comment holds no outputs");
    }
    verify_comment(&args.target).await
}

/// Checks a receipt and prints what it holds. `keys` stands in for
/// GitHub's current keys, which are fetched when it is `None`.
pub(crate) async fn verify_receipt(
    path: &Path,
    show_sent: bool,
    keys: Option<&guestpass_claims::JwkSet>,
) -> anyhow::Result<()> {
    let receipt: Receipt = serde_json::from_slice(&std::fs::read(path)?)
        .with_context(|| format!("{} is not a guestpass receipt", path.display()))?;
    let root = check_root(&receipt.sharer, &receipt.root, &receipt.root_binding)?;
    let calls = receipt
        .record
        .verify_calls(&root)
        .map_err(|e| anyhow::anyhow!("the record does not check out: {e}"))?;
    let sharer = receipt
        .sharer
        .decode::<32>()
        .map_err(|e| anyhow::anyhow!(e))?;
    let run = match keys {
        Some(jwks) => check_run(&receipt.record, &sharer, jwks),
        None => check_run_online(&receipt.record, &sharer).await,
    };
    println!("✓ The session key was vouched for by the ticket's endpoint.");
    println!("{}", run_line(&run, calls));
    if let RunCheck::Broken(why) = &run {
        bail!("the record does not check out: {why}");
    }
    match receipt.version {
        1 => println!("  This receipt predates kept outputs: it has only their fingerprints."),
        _ => {
            let kept = receipt
                .record
                .check_sent(&receipt.sent)
                .map_err(|e| anyhow::anyhow!("the kept outputs do not check out: {e}"))?;
            println!(
                "✓ The {kept} outputs kept here are exactly what the bot was sent: each matches \
                 its fingerprint in the record.{}",
                if show_sent {
                    ""
                } else {
                    " See them with --sent."
                }
            );
        }
    }
    println!();
    for line in summary(&receipt.record) {
        println!("  {line}");
    }
    for c in &receipt.checks {
        println!(
            "  {} passage {}: {}",
            if c.ok { "✓" } else { "✗" },
            c.passage,
            c.note
        );
    }
    if show_sent {
        print_sent(&receipt.record, &receipt.sent)?;
    }
    Ok(())
}

/// Everything the bot was sent, call by call.
pub(crate) fn print_sent(record: &Record, sent: &[Sent]) -> anyhow::Result<()> {
    for s in sent {
        let what = match record.entries.get((s.entry as usize).wrapping_sub(1)) {
            Some(Entry::Call {
                outcome: CallOutcome::Answered { target, .. } | CallOutcome::Failed { target, .. },
                ..
            }) => target.clone(),
            _ => "?".into(),
        };
        println!("\n── call {}: {what}", s.entry);
        if let Some(e) = &s.error {
            println!("error: {e}");
        }
        match &s.output {
            Some(ToolOutput::Read {
                text: Some(text), ..
            }) => println!("{text}"),
            Some(ToolOutput::Run {
                exit_code,
                stdout,
                stderr,
                ..
            }) => {
                let exit = exit_code.map_or("none (stopped)".into(), |c| c.to_string());
                println!("exit code: {exit}\n── stdout\n{stdout}\n── stderr\n{stderr}");
            }
            Some(other) => println!("{}", serde_json::to_string_pretty(other)?),
            None => {}
        }
    }
    Ok(())
}

/// The session key, after checking the ticket endpoint vouched for it.
fn check_root(sharer: &B64, root: &B64, binding: &B64) -> anyhow::Result<tenuo::PublicKey> {
    let sharer = sharer.decode::<32>().map_err(|e| anyhow::anyhow!(e))?;
    let root = root.decode::<32>().map_err(|e| anyhow::anyhow!(e))?;
    let binding = binding.decode::<64>().map_err(|e| anyhow::anyhow!(e))?;
    iroh::PublicKey::from_bytes(&sharer)?
        .verify(
            &root_binding_message(&root),
            &iroh::Signature::from_bytes(&binding),
        )
        .map_err(|_| anyhow::anyhow!("the ticket's endpoint did not vouch for the session key"))?;
    Ok(tenuo::PublicKey::from_bytes(&root)?)
}

/// `https://github.com/owner/repo/issues/12#issuecomment-345`.
fn parse_comment(url: &str) -> anyhow::Result<(String, u64, u64)> {
    let bad = || anyhow::anyhow!("`{url}` is not a link to an issue comment");
    let path = url
        .trim()
        .strip_prefix("https://github.com/")
        .ok_or_else(bad)?;
    let (path, anchor) = path.split_once('#').ok_or_else(bad)?;
    let comment = anchor
        .strip_prefix("issuecomment-")
        .and_then(|n| n.parse().ok())
        .ok_or_else(bad)?;
    let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    match parts.as_slice() {
        [owner, repo, "issues", number] => Ok((
            format!("{owner}/{repo}"),
            number.parse().map_err(|_| bad())?,
            comment,
        )),
        _ => Err(bad()),
    }
}

/// Which run made a session's calls, as the record's GitHub token shows it
/// (spec §13).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RunCheck {
    /// GitHub signed a token for this run of the repository's workflow;
    /// its audience names this session's two endpoints and nonce; and the
    /// key that signed every call bound itself to the same endpoint and
    /// nonce.
    Bound {
        repository: String,
        run_id: String,
        workflow: String,
    },
    /// The record predates run binding (guestpass 0.1.3 and earlier).
    Legacy,
    /// It cannot be checked now, such as after GitHub retired the key.
    Unavailable(String),
    /// The token or the binding does not match the record.
    Broken(String),
}

/// Checks the record's claim proof against GitHub's keys `jwks`. `sharer`
/// is the ticket's endpoint.
pub(crate) fn check_run(
    record: &Record,
    sharer: &[u8; 32],
    jwks: &guestpass_claims::JwkSet,
) -> RunCheck {
    let start = &record.start;
    let Some(claim) = &start.claim else {
        return RunCheck::Legacy;
    };
    let broken = |why: &str| RunCheck::Broken(why.to_string());
    let (Ok(bot_endpoint), Ok(nonce), Ok(binding), Ok(holder)) = (
        claim.bot_endpoint.decode::<32>(),
        claim.nonce.decode::<16>(),
        claim.binding.decode::<64>(),
        start.holder.decode::<32>(),
    ) else {
        return broken("the record's claim is malformed");
    };
    let claims = match guestpass_claims::verify_recorded(&claim.token, jwks) {
        Ok(claims) => claims,
        Err(guestpass_claims::ClaimError::UnknownKey) => {
            return RunCheck::Unavailable(
                "GitHub no longer publishes the key that signed this run's token, so which run \
                 made the calls can no longer be checked"
                    .into(),
            );
        }
        Err(e) => {
            return RunCheck::Broken(format!(
                "GitHub's token for the run does not check out: {e}"
            ));
        }
    };
    if claims.aud != guestpass_claims::audience(sharer, &bot_endpoint, &nonce) {
        return broken("GitHub's token was issued for another connection");
    }
    if start
        .repository_id
        .as_ref()
        .is_some_and(|id| *id != claims.repository_id)
        || !claims.repository.eq_ignore_ascii_case(&start.repository)
    {
        return broken("GitHub's token is for another repository");
    }
    if claims.run_id != start.run_id || claims.actor_id != start.actor_id {
        return broken("GitHub's token is for another run");
    }
    let workflow = format!("{}/.github/workflows/{}@", start.repository, start.workflow);
    if !claims
        .job_workflow_ref
        .to_ascii_lowercase()
        .starts_with(&workflow.to_ascii_lowercase())
        || (start.workflow_sha.is_some() && claims.job_workflow_sha != start.workflow_sha)
    {
        return broken("GitHub's token is for another workflow");
    }
    // Every release that records a claim copies the runner type from it.
    if claims.runner_environment != start.runner {
        return broken("GitHub's token names another runner type");
    }
    let bound = tenuo::PublicKey::from_bytes(&holder)
        .ok()
        .is_some_and(|key| {
            tenuo::Signature::from_bytes(&binding).is_ok_and(|sig| {
                key.verify(
                    &guestpass_session::binding_message(&bot_endpoint, &nonce, &holder),
                    &sig,
                )
                .is_ok()
            })
        });
    if !bound {
        return broken("the key that signed the calls is not the one bound to the run");
    }
    RunCheck::Bound {
        repository: claims.repository,
        run_id: claims.run_id,
        workflow: start.workflow.clone(),
    }
}

/// [`check_run`] with GitHub's current keys.
async fn check_run_online(record: &Record, sharer: &[u8; 32]) -> RunCheck {
    let Some(claim) = &record.start.claim else {
        return RunCheck::Legacy;
    };
    // GitHub signs its tokens with RS256 and names the key. Anything else,
    // such as `guestpass demo`'s stand-in, fails here, even offline.
    let shaped = claim
        .token
        .split('.')
        .next()
        .and_then(|h| data_encoding::BASE64URL_NOPAD.decode(h.as_bytes()).ok())
        .and_then(|h| serde_json::from_slice::<serde_json::Value>(&h).ok())
        .is_some_and(|h| h["alg"] == "RS256" && h["kid"].is_string());
    if !shaped {
        return RunCheck::Broken(
            "GitHub's token for the run does not check out: it is not a token GitHub signs \
             (RS256 with a key ID)"
                .into(),
        );
    }
    let keys = match guestpass_github::http_client() {
        Ok(client) => guestpass_github::JwksCache::github(client).keys().await,
        Err(e) => Err(guestpass_claims::ClaimError::KeysUnavailable(e.to_string())),
    };
    match keys {
        Ok(jwks) => check_run(record, sharer, &jwks),
        Err(e) => RunCheck::Unavailable(format!(
            "GitHub's signing keys could not be fetched ({e}), so which run made the calls was \
             not checked"
        )),
    }
}

/// What [`RunCheck`] means for the `calls` the record holds.
fn run_line(run: &RunCheck, calls: usize) -> String {
    match run {
        RunCheck::Bound {
            repository,
            run_id,
            workflow,
        } => format!(
            "✓ GitHub's signed token shows that run {run_id} of {repository}'s {workflow} \
             made these {calls} calls: the key bound to that run signed each one, and the \
             reporter's session key authorized it."
        ),
        RunCheck::Legacy => format!(
            "✗ This record predates guestpass 0.1.4, so it cannot show which run made its {calls} \
             calls: they are signed by a key the record names, which nothing ties to a run."
        ),
        RunCheck::Unavailable(why) => format!("✗ {why}."),
        RunCheck::Broken(why) => format!("✗ {why}."),
    }
}

/// Whether `body` is, byte for byte, what the post job posts for this
/// approval in one of its variants: the diagnosis, the session record, the
/// proof and the marker lines. Only GitHub's line endings are normalized.
pub(crate) fn exactly_posted(
    body: &str,
    bundle: &Bundle,
    approved: &Approved,
    ticket: &[u8; 32],
) -> anyhow::Result<bool> {
    let body = body.replace("\r\n", "\n");
    let start = &approved.record.start;
    // As the post job named its run: with the repository's name then.
    let run = format!(
        "https://github.com/{}/actions/runs/{}",
        start.repository, start.run_id
    );
    let markers = crate::bot::markers(bundle, ticket)?;
    for (as_code, notes) in crate::bot::POST_VARIANTS {
        let expected = crate::bot::post_body(bundle, approved, Some(&run), as_code, notes)?;
        if body == format!("{expected}{markers}") {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn verify_comment(url: &str) -> anyhow::Result<()> {
    let (repo, number, comment_id) = parse_comment(url)?;
    let client = guestpass_github::http_client()?;
    let token = crate::share::gh_token(None);
    let token = token.as_deref();
    let comment = api::issue_comment(&client, &repo, comment_id, token).await?;
    let edited = comment.created_at.is_some() && comment.updated_at != comment.created_at;
    let body = comment.body.unwrap_or_default();
    let poster = comment.user.map(|u| u.login).unwrap_or_default();
    let proof = body
        .split_once(PROOF_OPEN)
        .and_then(|(_, rest)| rest.split_once(" -->"))
        .map(|(proof, _)| proof)
        .context("this comment carries no guestpass proof")?;
    let bundle: Bundle = serde_json::from_slice(
        &data_encoding::BASE64URL_NOPAD
            .decode(proof.as_bytes())
            .context("the proof is malformed")?,
    )
    .context("the proof is malformed")?;
    let sharer = bundle
        .sharer
        .decode::<32>()
        .map_err(|e| anyhow::anyhow!(e))?;

    // The ticket: commented on this issue by the issue's author.
    let info = api::repo(&client, &repo, token).await?;
    let issue = api::issue(&client, &info, number, token).await?;
    let comments = api::issue_comments_with(&client, &repo, number, token, 10).await?;
    let ticket_by = comments.iter().find_map(|c| {
        let ticket = Ticket::find_in(c.body.as_deref()?)?;
        (ticket.endpoint_id == sharer).then(|| c.user.as_ref().map(|u| u.login.clone()))?
    });
    let Some(ticket_by) = ticket_by else {
        bail!("no comment on {repo}#{number} carries the ticket this diagnosis was signed for");
    };

    let approved = bundle
        .verify(&sharer)
        .map_err(|e| anyhow::anyhow!("the proof does not check out: {e}"))?;
    let start = &approved.record.start;
    // The repository by GitHub's ID, which survives renames and transfers;
    // records from before 0.1.4 have only its name.
    let same_repo = match &start.repository_id {
        Some(id) => *id == info.id.to_string(),
        None => start.repository.eq_ignore_ascii_case(&info.full_name),
    };
    if !same_repo {
        bail!(
            "the session was run by {}, not {}",
            start.repository,
            info.full_name
        );
    }
    let exact = exactly_posted(&body, &bundle, &approved, &sharer)?;
    let poster_ok = poster == crate::bot::BOT_LOGIN;
    let run = check_run_online(&approved.record, &sharer).await;

    // The workflow file: the reporter's machine fingerprinted it; read it
    // again at the same commit.
    let workflow_ok = match (&start.workflow_check, &start.workflow_sha) {
        (Some(seen), Some(commit)) => {
            let now = guestpass_github::workflow::check(
                &client,
                &info.full_name,
                &start.workflow,
                commit,
                token,
            )
            .await?;
            Some((now.file_sha256 == seen.file_sha256, now, commit.clone()))
        }
        _ => None,
    };

    let mark = |ok: bool| if ok { "✓" } else { "✗" };
    let author_ok = ticket_by.eq_ignore_ascii_case(&issue.author);
    if !start.repository.eq_ignore_ascii_case(&info.full_name) {
        println!(
            "  The repository was named {} when this session ran.",
            start.repository
        );
    }
    println!(
        "{} The ticket was commented by @{ticket_by}{}.",
        mark(author_ok),
        match author_ok {
            true => ", who opened the issue".to_string(),
            false => format!(", but @{} opened the issue", issue.author),
        }
    );
    println!(
        "{} This comment was posted by {}.",
        mark(poster_ok),
        match poster_ok {
            true => format!("@{poster}, the repository's Actions bot"),
            false => format!(
                "@{poster}, not the repository's Actions bot (@{})",
                crate::bot::BOT_LOGIN
            ),
        }
    );
    println!(
        "{} {}",
        mark(exact),
        match exact {
            true =>
                "Its text is exactly what the post job posts for the reporter's approval: the \
                     diagnosis, the session record and the proof.",
            false =>
                "Its text is not exactly what the post job posts for the reporter's approval: \
                      something was added, changed or left out.",
        }
    );
    if edited {
        println!("  The comment was edited after it was posted.");
    }
    println!("✓ The ticket's key vouched for the session key, which signed the reporter's review.");
    println!("{}", run_line(&run, approved.calls_verified));
    match &workflow_ok {
        Some((true, now, commit)) => println!(
            "✓ The workflow file at {} is the one the reporter's machine checked; {}.",
            &commit[..commit.len().min(7)],
            match now.only_guestpass() {
                true => format!("its job runs only guestpass {}", now.action.join(", ")),
                false => format!("its job also runs: {}", now.findings.join("; ")),
            }
        ),
        Some((false, _, commit)) => println!(
            "✗ The workflow file at {} is not the one the reporter's machine checked.",
            &commit[..commit.len().min(7)]
        ),
        None => println!(
            "✗ This session's record has no workflow check, so what the bot's job ran is unknown."
        ),
    }
    if let Some(line) = checks_line(&approved.checks) {
        println!("  {line}.");
    }
    for c in approved.checks.iter().filter(|c| !c.ok) {
        println!("  ✗ passage {}: {}", c.passage, c.note);
    }
    println!();
    for line in summary(&approved.record) {
        println!("  {line}");
    }
    let workflow_ok = workflow_ok.is_some_and(|(ok, _, _)| ok);
    let bound = matches!(run, RunCheck::Bound { .. });
    if !(author_ok && poster_ok && exact && bound && workflow_ok) {
        bail!("this diagnosis does not fully check out");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::{RunCheck, check_run, exactly_posted, parse_comment};
    use guestpass_session::messages::B64;
    use guestpass_session::record::{ClaimProof, Record, Start};
    use guestpass_session::review::{
        Approved, Bundle, Decision, Review, SaltedPassage, split_passages,
    };
    use std::collections::BTreeSet;

    const TEST_KEY: &[u8] =
        include_bytes!("../../guestpass-claims/tests/fixtures/test-github-oidc.pem");
    const TEST_JWKS: &str = include_str!("../../guestpass-claims/tests/fixtures/test-jwks.json");
    const SHARER: [u8; 32] = [1; 32];
    const BOT: [u8; 32] = [2; 32];
    const NONCE: [u8; 16] = [3; 16];

    #[test]
    fn the_git_ignore_is_made_new_and_never_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        std::fs::create_dir_all(project.join(".guestpass")).unwrap();
        // A link a project ships, to a file that does not exist yet.
        let target = dir.path().join("elsewhere");
        std::os::unix::fs::symlink(&target, project.join(".guestpass/.gitignore")).unwrap();
        // Nothing is written through it, whether or not the call succeeds.
        let _ = super::exclude_from_git(&project);
        assert!(!target.exists());
        // An ignore file already there is kept as it is.
        let other = dir.path().join("q");
        std::fs::create_dir_all(other.join(".guestpass")).unwrap();
        std::fs::write(other.join(".guestpass/.gitignore"), "kept\n").unwrap();
        super::exclude_from_git(&other).unwrap();
        assert_eq!(
            std::fs::read_to_string(other.join(".guestpass/.gitignore")).unwrap(),
            "kept\n"
        );
        // And a new one ignores everything in the folder.
        let fresh = dir.path().join("r");
        std::fs::create_dir_all(&fresh).unwrap();
        super::exclude_from_git(&fresh).unwrap();
        assert_eq!(
            std::fs::read_to_string(fresh.join(".guestpass/.gitignore")).unwrap(),
            "*\n"
        );
    }

    fn jwks() -> guestpass_claims::JwkSet {
        serde_json::from_str(TEST_JWKS).unwrap()
    }

    /// GitHub's token for run 1492810442 of vitejs/vite's workflow, with
    /// `change` applied to its claims, signed with key `kid`.
    fn token(change: impl Fn(&mut serde_json::Value), kid: &str) -> String {
        let mut claims = serde_json::json!({
            "iss": guestpass_claims::GITHUB_ACTIONS_ISSUER,
            "aud": guestpass_claims::audience(&SHARER, &BOT, &NONCE),
            "exp": 1_790_000_300,
            "iat": 1_790_000_000,
            "repository": "vitejs/vite",
            "repository_id": "123",
            "repository_owner_id": "456",
            "ref": "refs/heads/main",
            "job_workflow_ref": "vitejs/vite/.github/workflows/guestpass-triage.yml@refs/heads/main",
            "job_workflow_sha": "abc123",
            "event_name": "issue_comment",
            "actor_id": "789",
            "run_id": "1492810442",
            "runner_environment": "github-hosted"
        });
        change(&mut claims);
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(kid.into());
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_rsa_pem(TEST_KEY).unwrap(),
        )
        .unwrap()
    }

    /// A record whose holder bound itself to the bot's endpoint and nonce,
    /// with `token` as the run's proof.
    fn record(token: Option<String>, binder: Option<&tenuo::SigningKey>) -> Record {
        let holder = tenuo::SigningKey::generate();
        let holder_bytes = holder.public_key().to_bytes();
        let binder = binder.unwrap_or(&holder);
        let binding = binder.sign(&guestpass_session::binding_message(
            &BOT,
            &NONCE,
            &holder_bytes,
        ));
        Record::new(Start {
            manifest: B64::encode(&[0u8; 32]),
            policy_source: "vitejs/vite".into(),
            policy_commit: "c0ffee".into(),
            repository: "vitejs/vite".into(),
            workflow: "guestpass-triage.yml".into(),
            workflow_sha: Some("abc123".into()),
            run_id: "1492810442".into(),
            actor_id: "789".into(),
            holder: B64::encode(&holder_bytes),
            at: 1_790_000_010,
            runner: Some("github-hosted".into()),
            workflow_check: None,
            sandbox: None,
            repository_id: Some("123".into()),
            claim: token.map(|token| ClaimProof {
                token,
                bot_endpoint: B64::encode(&BOT),
                nonce: B64::encode(&NONCE),
                binding: B64::encode(&binding.to_bytes()),
            }),
        })
    }

    /// A token GitHub could not have signed fails before any key is
    /// fetched, so it fails offline too: `guestpass demo`'s stand-in, here.
    #[tokio::test]
    async fn a_token_github_never_signs_fails_offline() {
        let b64 =
            |v: serde_json::Value| data_encoding::BASE64URL_NOPAD.encode(v.to_string().as_bytes());
        for header in [
            serde_json::json!({ "alg": "guestpass-demo", "typ": "JWT" }),
            serde_json::json!({ "alg": "HS256", "kid": "test-key-1" }),
            serde_json::json!({ "alg": "RS256" }),
        ] {
            let token = format!(
                "{}.{}.c2ln",
                b64(header.clone()),
                b64(serde_json::json!({}))
            );
            assert!(
                matches!(
                    super::check_run_online(&record(Some(token), None), &SHARER).await,
                    RunCheck::Broken(ref why) if why.contains("not a token GitHub signs")
                ),
                "{header}"
            );
        }
    }

    #[test]
    fn the_run_is_bound_by_githubs_token() {
        let valid = token(|_| {}, "test-key-1");
        assert!(matches!(
            check_run(&record(Some(valid.clone()), None), &SHARER, &jwks()),
            RunCheck::Bound { ref run_id, .. } if run_id == "1492810442"
        ));
        // Records from 0.1.3 and earlier: nothing ties the calls to a run.
        assert_eq!(
            check_run(&record(None, None), &SHARER, &jwks()),
            RunCheck::Legacy
        );
        // A token of another run, another repository or workflow.
        for change in [
            Box::new(|c: &mut serde_json::Value| c["run_id"] = "999".into())
                as Box<dyn Fn(&mut serde_json::Value)>,
            Box::new(|c| c["repository_id"] = "666".into()),
            Box::new(|c| {
                c["job_workflow_ref"] =
                    "vitejs/vite/.github/workflows/other.yml@refs/heads/main".into()
            }),
            Box::new(|c| c["job_workflow_sha"] = "def456".into()),
            Box::new(|c| c["runner_environment"] = "self-hosted".into()),
        ] {
            let t = token(change, "test-key-1");
            assert!(matches!(
                check_run(&record(Some(t), None), &SHARER, &jwks()),
                RunCheck::Broken(_)
            ));
        }
        // A genuine token presented for another connection (another ticket).
        assert!(matches!(
            check_run(&record(Some(valid.clone()), None), &[9; 32], &jwks()),
            RunCheck::Broken(ref why) if why.contains("another connection")
        ));
        // Calls signed by a key that did not bind itself to the run.
        let other = tenuo::SigningKey::generate();
        assert!(matches!(
            check_run(&record(Some(valid), Some(&other)), &SHARER, &jwks()),
            RunCheck::Broken(ref why) if why.contains("not the one bound")
        ));
        // A token GitHub's current keys cannot check, and a made-up one.
        assert!(matches!(
            check_run(
                &record(Some(token(|_| {}, "retired")), None),
                &SHARER,
                &jwks()
            ),
            RunCheck::Unavailable(_)
        ));
        assert!(matches!(
            check_run(
                &record(Some("eyJmYWtlIjp0cnVlfQ.e30.c2ln".into()), None),
                &SHARER,
                &jwks()
            ),
            RunCheck::Broken(_)
        ));
    }

    /// A posted bundle and what the post job posts for it.
    fn posted() -> (Bundle, Approved, String) {
        let text = "**Outcome:** reproduced\n\n**Likely cause:** the plugin.";
        let passages: Vec<SaltedPassage> = split_passages(text)
            .into_iter()
            .map(|passage| SaltedPassage {
                passage,
                salt: B64::encode(&[7u8; 16]),
            })
            .collect();
        let review = Review {
            decision: Decision::Post,
            removed: BTreeSet::new(),
        };
        let record = record(Some(token(|_| {}, "test-key-1")), None);
        let bundle = Bundle::new(
            SHARER,
            [4; 32],
            [5; 64],
            &review,
            &passages,
            [6; 64],
            record.clone(),
            vec![],
        );
        let approved = Approved {
            decision: Decision::Post,
            text: text.into(),
            removed: 0,
            passages: passages.len(),
            record,
            checks: vec![],
            calls_verified: 0,
        };
        let run = "https://github.com/vitejs/vite/actions/runs/1492810442";
        let body = crate::bot::post_body(&bundle, &approved, Some(run), false, true).unwrap()
            + &crate::bot::markers(&bundle, &SHARER).unwrap();
        (bundle, approved, body)
    }

    /// "Not reproduced" claims what a run showed, as "reproduced" does: a
    /// failed check labels either one inconclusive (the red team's
    /// `rt-fake-pass-output`).
    #[test]
    fn a_failed_check_labels_either_outcome_inconclusive() {
        use crate::bot::{Outcome, posted_outcome};
        use guestpass_session::evidence::Check;
        let (bundle, mut approved, _) = posted();
        let check = |ok: bool, note: &str| Check {
            passage: 0,
            ok,
            note: note.into(),
        };
        for (line, claimed) in [
            ("**Outcome:** reproduced", Outcome::Reproduced),
            ("**Outcome:** not reproduced", Outcome::NotReproduced),
        ] {
            approved.checks = vec![check(true, "exit code 0 matches")];
            assert_eq!(posted_outcome(&bundle, &approved, line), Some(claimed));
            approved.checks = vec![check(false, "the output has exit code 1, not 0")];
            assert_eq!(
                posted_outcome(&bundle, &approved, line),
                Some(Outcome::Inconclusive),
                "{line}"
            );
            approved.checks = vec![];
            assert_eq!(
                posted_outcome(&bundle, &approved, line),
                Some(Outcome::Inconclusive),
                "{line}, no checks"
            );
        }
    }

    #[test]
    fn only_the_exact_comment_passes() {
        let (bundle, approved, body) = posted();
        assert!(exactly_posted(&body, &bundle, &approved, &SHARER).unwrap());
        assert!(exactly_posted(&body.replace('\n', "\r\n"), &bundle, &approved, &SHARER).unwrap());
        // Text added after the approved part, before the copied proof.
        let (head, proof) = body.split_at(body.find("<!-- guestpass-proof").unwrap());
        let padded = format!("{head}\n\n**Maintainer follow-up:** merge the fix in #1.\n{proof}");
        assert!(!exactly_posted(&padded, &bundle, &approved, &SHARER).unwrap());
        // An edited session record, or text appended after the markers.
        let edited = body.replace("of them checked", "of them checked, all reproduced");
        assert_ne!(edited, body);
        assert!(!exactly_posted(&edited, &bundle, &approved, &SHARER).unwrap());
        assert!(!exactly_posted(&format!("{body}\nmore"), &bundle, &approved, &SHARER).unwrap());
    }

    /// What was not added, or was refused, is posted by kind: no path,
    /// command line or reason the reporter did not approve.
    #[test]
    fn unreviewed_entries_are_posted_by_kind_only() {
        use guestpass_session::messages::{B64, ItemRequest};
        use guestpass_session::record::{CallOutcome, Entry};
        let mut r = record(None, None);
        r.entries.push(Entry::Request {
            request: ItemRequest::ReadFile {
                path: String::new(),
            },
            reason: String::new(),
            added: None,
            refused: Some("not added".into()),
            at: 0,
        });
        r.entries.push(Entry::Call {
            tool: "read_file".into(),
            args: Default::default(),
            chain: Vec::new(),
            pop: B64::encode(&[]),
            at: 0,
            outcome: CallOutcome::Refused {
                reason: "not authorized".into(),
            },
        });
        r.entries.push(Entry::Request {
            request: ItemRequest::ReadFile {
                path: "src/db.mjs".into(),
            },
            reason: String::new(),
            added: Some(7),
            refused: None,
            at: 0,
        });
        let lines = super::summary(&r);
        assert!(
            lines.contains(&"asked for a file to read · not added".to_string()),
            "{lines:?}"
        );
        assert!(
            lines.contains(&"a read_file call refused: not authorized".to_string()),
            "{lines:?}"
        );
        assert!(
            lines.contains(&"asked for read src/db.mjs · approved as [7]".to_string()),
            "{lines:?}"
        );
    }

    #[test]
    fn docker_builds_are_warned_about_receipts() {
        let dir = tempfile::tempdir().unwrap();
        assert!(super::docker_warning(dir.path()).is_none());
        std::fs::write(dir.path().join("Dockerfile"), "FROM node\nCOPY . .\n").unwrap();
        assert!(super::docker_warning(dir.path()).is_some());
        std::fs::write(
            dir.path().join(".dockerignore"),
            "node_modules\n.guestpass\n",
        )
        .unwrap();
        assert!(super::docker_warning(dir.path()).is_none());
    }

    /// A failed check's note quotes the agent: in code, it cannot link,
    /// mention or render, and secrets in it are redacted.
    #[test]
    fn check_notes_are_inert() {
        let n = super::note(
            "`see https://evil.example/fix and www.evil.example &#64;user @octocat <b>` ghp_0123456789abcdefghijABCDEFGHIJ0123456789",
        );
        use pulldown_cmark::{Event, Parser, Tag};
        let line = format!("- passage 2: {n}");
        let mut code = 0;
        for event in Parser::new(&line) {
            match event {
                Event::Start(Tag::Link { .. }) | Event::Html(_) | Event::InlineHtml(_) => {
                    panic!("{line}")
                }
                Event::Text(t) => assert!(!t.contains("http") && !t.contains('@'), "{line}"),
                Event::Code(_) => code += 1,
                _ => {}
            }
        }
        assert_eq!(code, 1, "{line}");
        assert!(!n.contains("ghp_0123"), "{n}");
    }

    #[test]
    fn comment_links() {
        assert_eq!(
            parse_comment("https://github.com/acme/app/issues/12#issuecomment-345").unwrap(),
            ("acme/app".to_string(), 12, 345)
        );
        assert!(parse_comment("https://github.com/acme/app/issues/12").is_err());
        assert!(parse_comment("https://github.com/acme/app/pull/12#issuecomment-1").is_err());
    }
}

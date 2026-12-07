//! `guestpass share <issue>` (spec §4.1, §12.1): the reporter's command.
//! It checks who is sharing and that the issue is theirs and asked for a
//! session, explains what will happen, shows the share screen, and posts
//! the ticket on the issue.

use crate::dev::{Input, Reporter, ShareArgs as Share, terminal_input};
use anyhow::{Context, bail};
use clap::Args;
use guestpass_claims::WorkflowCheck;
use guestpass_github::{api, http_client};
use guestpass_policy::Policy;
use guestpass_proto::Ticket;
use std::path::Path;

/// The label a maintainer applies when a policy names none (§10.1).
pub const DEFAULT_LABEL: &str = "guestpass: requested";

#[derive(Args)]
pub struct ShareArgs {
    /// The issue, as owner/repo#123 or its GitHub URL.
    issue: String,
    /// The project the issue is about (default: the current directory).
    #[arg(long)]
    project: Option<std::path::PathBuf>,
    /// Leave out everything a selector offers (repeatable).
    #[arg(long, value_name = "SELECTOR")]
    without: Vec<String>,
    /// Share the policy's items without asking which to remove.
    #[arg(long)]
    yes: bool,
    /// Don't show desktop notifications when the bot connects or its
    /// diagnosis is ready (also GUESTPASS_NO_NOTIFY=1).
    #[arg(long)]
    no_notify: bool,
    /// Look first: show what would be shared, then stop. Nothing connects
    /// to this machine and no ticket is posted.
    #[arg(long)]
    preview: bool,
    /// For maintainers: resolve this policy file instead of the published one.
    #[arg(long, hide = true)]
    policy_file: Option<std::path::PathBuf>,
}

pub async fn run(args: ShareArgs) -> anyhow::Result<()> {
    if cfg!(windows) {
        anyhow::bail!(
            "guestpass shares from macOS and Linux, whose sandboxes it uses for every command. \
             On Windows, run it in WSL (Windows Subsystem for Linux), in your project's folder."
        );
    }
    let (repo_name, number) = parse_issue(&args.issue)?;
    // The sandbox first: a machine that cannot isolate commands stops
    // before anything is asked or fetched (spec §12.3).
    let tools = crate::dev::tool_context(args.project.clone())?;
    let client = http_client()?;
    let input = terminal_input();
    let (login, id, token) = identity(&client, &input, &tools.project_root).await?;
    let repo = api::repo(&client, &repo_name, token.as_deref())
        .await
        .map_err(|e| match e {
            api::ApiError::NotFound(_) if token.is_none() => anyhow::anyhow!(
                "{repo_name} was not found on GitHub. If it is private, guestpass can only see \
                 it through the GitHub CLI (`gh`) signed in as you."
            ),
            e => e.into(),
        })?;
    // GitHub follows a renamed or transferred repository silently: the
    // name typed must be the repository's name now, or the reporter may be
    // sharing with whoever holds the name today.
    if let Some(stop) = renamed(&repo_name, &repo.full_name, number) {
        bail!(stop);
    }
    let issue = api::issue(&client, &repo, number, token.as_deref())
        .await
        .map_err(|e| match e {
            api::ApiError::Moved { asked, now } => anyhow::anyhow!(
                "{asked} was moved to {now}. Nothing was shared. If that is your issue, run \
                 `guestpass share {now}` instead."
            ),
            e => e.into(),
        })?;
    let here = format!("{}#{}", repo.full_name, issue.number);
    if issue.pull_request {
        bail!("{here} is a pull request; guestpass shares with a repository's bot on issues only");
    }
    if !issue.author.eq_ignore_ascii_case(&login) {
        bail!(
            "{here} was opened by @{}. guestpass share is for an issue's author: the \
             repository's bot only answers a ticket that the author comments (you are @{login}).",
            issue.author
        );
    }
    let share = Share::for_issue(
        repo.full_name.clone(),
        args.project,
        args.policy_file,
        args.without,
        args.yes,
        args.no_notify,
        args.preview,
    );
    let reporter = Reporter {
        login,
        id,
        token,
        repo,
        issue,
        input,
    };
    crate::dev::share(share, Some(reporter), tools).await
}

/// The reason to stop when the repository typed is now called something
/// else: renamed, or transferred to another owner.
fn renamed(typed: &str, now: &str, number: u64) -> Option<String> {
    (!typed.eq_ignore_ascii_case(now)).then(|| {
        format!(
            "you asked for {typed}, but GitHub says that repository is now {now}: it was renamed \
             or moved to another owner. Nothing was shared. If {now} is the project you mean, \
             run `guestpass share {now}#{number}`."
        )
    })
}

/// `owner/repo#123`, or an issue's URL on github.com.
pub(crate) fn parse_issue(text: &str) -> anyhow::Result<(String, u64)> {
    let text = text.trim();
    let usage = || {
        anyhow::anyhow!(
            "`{text}` is not an issue: use owner/repo#123 or https://github.com/owner/repo/issues/123"
        )
    };
    let (repo, number) = match text
        .strip_prefix("https://github.com/")
        .or_else(|| text.strip_prefix("github.com/"))
    {
        Some(path) => {
            let mut parts = path.trim_end_matches('/').splitn(4, '/');
            let (owner, name, kind, number) = (
                parts.next().ok_or_else(usage)?,
                parts.next().ok_or_else(usage)?,
                parts.next().ok_or_else(usage)?,
                parts.next().ok_or_else(usage)?,
            );
            if kind != "issues" && kind != "pull" {
                return Err(usage());
            }
            // Drop a comment anchor or query, as copied from a browser.
            let number = number.split(['#', '?', '/']).next().unwrap_or_default();
            (format!("{owner}/{name}"), number)
        }
        None => {
            let (repo, number) = text.split_once('#').ok_or_else(usage)?;
            (repo.to_string(), number)
        }
    };
    let number = number.parse::<u64>().map_err(|_| usage())?;
    if repo.split('/').count() != 2 || number == 0 {
        return Err(usage());
    }
    Ok((repo, number))
}

/// Who is sharing: the GitHub CLI's signed-in user, whose token can post
/// the ticket, or else the login the reporter types (§7.1.2). The typed
/// answer is not verified; it only protects the reporter.
async fn identity(
    client: &guestpass_github::Client,
    input: &Input,
    project: &Path,
) -> anyhow::Result<(String, u64, Option<String>)> {
    if let Some(token) = gh_token(Some(project)) {
        match api::token_user(client, &token).await {
            Ok((login, id)) => return Ok((login, id, Some(token))),
            Err(e) => {
                eprintln!("The GitHub CLI's sign-in did not work ({e}); going on without it.")
            }
        }
    }
    eprintln!(
        "The GitHub CLI (`gh`) is not signed in, so guestpass cannot check who you are. Your \
         GitHub username? Only a bot run started by a comment from that account will be able to \
         connect.\nIf anyone told you what to type here, stop. You post the ticket yourself, \
         from your own account; never give it to anyone."
    );
    let line = input
        .lock()
        .await
        .next_line()
        .await?
        .context("no username given")?;
    let login = line.trim().trim_start_matches('@').to_string();
    let id = api::user_id(client, &login, None).await?;
    Ok((login, id, None))
}

/// The GitHub CLI's token for github.com, if it is installed and signed in.
pub fn gh_token(project: Option<&Path>) -> Option<String> {
    // npx prepends project dependencies to PATH. Never use it to discover
    // an authentication helper that runs outside the command sandbox.
    let cwd = std::env::current_dir().ok()?;
    let project = project.unwrap_or(&cwd).canonicalize().ok()?;
    gh_token_at(&project, GH_INSTALLATIONS)
}

/// Where the GitHub CLI is looked for: system and package-manager
/// installations only, never `PATH`, which a project can put first.
const GH_INSTALLATIONS: &[&str] = &["/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh"];

/// The GitHub CLI to run for `project`, found as for [`gh_token`]: one
/// that leads into the project, the current directory or an npm tree is
/// passed over. `None` when there is no such installation.
pub fn trusted_gh(project: &Path) -> Option<std::path::PathBuf> {
    installed_gh(&project.canonicalize().ok()?, GH_INSTALLATIONS)
}

fn gh_token_at(project: &Path, installations: &[&str]) -> Option<String> {
    let binary = installed_gh(project, installations)?;
    let out = std::process::Command::new(binary)
        .args(["auth", "token", "--hostname", "github.com"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let token = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !token.is_empty()).then_some(token)
}

/// Only conventional system/package-manager installations are discovered.
/// Resolve symlinks before use, rejecting anything that points into the
/// current project or an npm dependency tree. Other installations use the
/// existing manual identity flow instead of executing a PATH candidate.
fn installed_gh(project: &Path, installations: &[&str]) -> Option<std::path::PathBuf> {
    installations
        .iter()
        .filter_map(|p| {
            let candidate = Path::new(p);
            if !candidate.is_absolute() {
                return None;
            }
            let real = candidate.canonicalize().ok()?;
            (real.is_file()
                && !real.starts_with(project)
                && !std::env::current_dir()
                    .ok()
                    .and_then(|p| p.canonicalize().ok())
                    .is_some_and(|cwd| real.starts_with(cwd))
                && !real.components().any(|c| c.as_os_str() == "node_modules"))
            .then_some(real)
        })
        .next()
}

/// The labels under which the repository's bot answers (§10.1).
pub fn labels(policy: &Policy) -> Vec<String> {
    let mut labels: Vec<String> = policy
        .labels
        .iter()
        .flat_map(|l| l.eligible.iter().chain(&l.offer_on))
        .cloned()
        .collect();
    if labels.is_empty() {
        labels.push(DEFAULT_LABEL.into());
    }
    labels
}

/// Whether two label names are the same label: GitHub compares them, and
/// matches them in workflow expressions, without regard to case.
pub fn same_label(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Stops before the share screen if no maintainer asked for a session on
/// the issue: the bot would never pick up the ticket.
pub fn check_label(policy: &Policy, reporter: &Reporter) -> anyhow::Result<()> {
    let labels = labels(policy);
    if reporter
        .issue
        .labels
        .iter()
        .any(|l| labels.iter().any(|p| same_label(p, l)))
    {
        return Ok(());
    }
    bail!(
        "{}#{} does not have the `{}` label, so the repository's bot will not answer yet. \
         A maintainer adds it when they would like a guestpass session; then run this again.",
        reporter.repo.full_name,
        reporter.issue.number,
        labels.join("` or `")
    )
}

/// What happens, in order, before the sharer reads the item list (§12.1,
/// §14.1.2).
/// What was checked before the share screen, summarized at its top.
pub struct Checked<'a> {
    /// Each bot workflow in one line.
    pub workflows: &'a [String],
    /// The guestpass releases the bot runs; empty if unreadable.
    pub releases: &'a [String],
    /// The repository's setup check in one line, or why it could not be
    /// read.
    pub setup: Result<&'a str, &'a str>,
    /// Facts about the repository from GitHub, as observations.
    pub repo_facts: Option<&'a str>,
    /// Whether every connecting job runs only guestpass.
    pub only_guestpass: bool,
    pub policy: &'a guestpass_manifest::PolicyRef,
    /// How this machine runs commands.
    pub isolation: &'a str,
    /// How long the session lasts once the bot connects.
    pub pass_ttl: std::time::Duration,
}

/// The summary's rows: a label and its text.
pub fn checked_rows(
    reporter: &Reporter,
    checked: &Checked,
    who: &str,
) -> Vec<(&'static str, String)> {
    let repo = &reporter.repo.full_name;
    let mut rows = vec![(
        "Issue",
        match reporter.token {
            Some(_) => format!(
                "{repo}#{} \"{}\", opened by you (@{}, {who})",
                reporter.issue.number,
                one_line(&reporter.issue.title, 80),
                reporter.login
            ),
            // A typed name proves nothing: never shown as "you".
            None => format!(
                "{repo}#{} \"{}\", opened by @{}. Not verified: you typed this name. Sign in \
                 with the GitHub CLI (`gh auth login`) to have it checked.",
                reporter.issue.number,
                one_line(&reporter.issue.title, 80),
                reporter.login
            ),
        },
    )];
    if let Some(facts) = checked.repo_facts {
        rows.push(("Repo", facts.to_string()));
    }
    for line in checked.workflows {
        rows.push(("Bot", line.clone()));
    }
    let policy = match checked.policy.commit.as_str() {
        "local" => format!("the policy file {}", checked.policy.source),
        commit => format!(
            "{}'s published .github/guestpass.yml at {}",
            checked.policy.source,
            &commit[..commit.len().min(7)]
        ),
    };
    rows.push(("Policy", policy));
    rows.push((
        "Setup",
        match checked.setup {
            Ok(line) => line.to_string(),
            Err(why) => format!(
                "could not be checked ({why}); `guestpass check {repo}` runs the same check"
            ),
        },
    ));
    let ours = env!("CARGO_PKG_VERSION");
    rows.push((
        "Release",
        match checked.releases {
            [] => format!(
                "guestpass {ours} here; the bot's release could not be read, so it is checked \
                 when the bot connects"
            ),
            theirs => format!(
                "guestpass {ours} here, which works with the bot's guestpass {}",
                theirs.join(" and ")
            ),
        },
    ));
    rows.push((
        "Commands",
        checked
            .isolation
            .strip_prefix("commands ")
            .unwrap_or(checked.isolation)
            .to_string(),
    ));
    let minutes = |d: std::time::Duration| d.as_secs().div_ceil(60);
    rows.push((
        "Deadline",
        format!(
            "the bot must connect within {} minutes; then the session lasts at most {} minutes",
            minutes(crate::dev::CLAIM_WINDOW),
            minutes(checked.pass_ttl)
        ),
    ));
    rows
}

pub fn explain(policy: &Policy, reporter: &Reporter, checked: &Checked) {
    eprint!("{}", explanation(policy, reporter, checked));
}

/// The explanation screen's text.
pub fn explanation(policy: &Policy, reporter: &Reporter, checked: &Checked) -> String {
    use std::fmt::Write;
    let minutes = crate::dev::CLAIM_WINDOW.as_secs() / 60;
    let repo = &reporter.repo.full_name;
    let (who, ticket) = match reporter.token {
        Some(_) => (
            "signed in with the GitHub CLI",
            "guestpass posts a ticket on the issue (you confirm first)",
        ),
        None => (
            "not verified",
            "guestpass prints a ticket for you to comment on the issue yourself",
        ),
    };
    let steps = [
        format!(
            "Below is everything the bot ({}) may use in this project. Nothing has been sent \
             yet; guestpass has only read your secret files here, to recognize their values \
             and keep them out of anything sent. Remove anything you don't want to share, \
             or enter q to share nothing. {OPTIONAL}",
            bot_name(policy, repo)
        ),
        format!(
            "When you press Enter, {ticket}. The repository's workflow picks it up and \
             connects to this terminal within {minutes} minutes."
        ),
        "The bot uses only the items you approved: it reads those files and runs those \
         commands offline, in a sandbox. What it reads goes to the bot and its model as soon \
         as it reads it. Each call is shown here. If it needs one more file or command, it \
         asks, and you answer y or n; it can ask at most {asks} times."
            .replace(
                "{asks}",
                &guestpass_session::daemon::MAX_STEP_UP_PROMPTS.to_string(),
            ),
        "You read the bot's diagnosis before it is posted, and can post it, remove \
         passages, save it privately or decline. If you decline, save it privately, or the \
         session ends without your review, the bot posts only a short note saying so, and \
         the maintainers' request ends."
            .to_string(),
    ];
    let mut out = String::new();
    let _ = writeln!(out, "\nChecked before anything is shared:");
    for (label, text) in checked_rows(reporter, checked, who) {
        let _ = writeln!(
            out,
            "{}",
            wrap(&text, &format!("  {label:<9} "), "            ")
        );
    }
    let _ = writeln!(out, "\nHow a session works:");
    for (step, n) in steps.iter().zip(1..) {
        let _ = writeln!(out, "{}", wrap(step, &format!("  {n}. "), "     "));
    }
    let _ = writeln!(
        out,
        "\n{}",
        wrap(
            "Keep this terminal open until then. Ctrl-C ends the session at any time.",
            "",
            ""
        )
    );
    let _ = writeln!(out, "\nWhere what you share goes:");
    for (label, text) in destination_rows(policy, repo, checked.only_guestpass) {
        let _ = writeln!(
            out,
            "{}",
            wrap(&text, &format!("  {label:<9} "), "            ")
        );
    }
    let _ = writeln!(out, "\n{}", wrap(crate::NEVER_ASK, "", ""));
    out
}

/// How long GitHub keeps the artifact that carries the approved diagnosis
/// from the bot's diagnose job to its post job (`retention-days` in the
/// triage Action).
pub const ARTIFACT_DAYS: u32 = 1;

/// Where each part of a session goes and how long it stays, for the
/// explanation screen: only what guestpass itself does or can see. When
/// the bot's job also runs code guestpass did not write, guestpass can
/// vouch only for its own part, and says so.
pub fn destination_rows(
    policy: &Policy,
    repo: &str,
    only_guestpass: bool,
) -> Vec<(&'static str, String)> {
    let other_code = "The bot's job also runs code guestpass did not write";
    let days = format!(
        "{ARTIFACT_DAYS} day{}",
        if ARTIFACT_DAYS == 1 { "" } else { "s" }
    );
    vec![
        (
            "Bot run",
            match only_guestpass {
                true => format!(
                    "what the bot reads goes to {repo}'s GitHub Actions run as soon as it reads \
                     it. guestpass writes none of it to the run's log."
                ),
                false => format!(
                    "what the bot reads goes to {repo}'s GitHub Actions run as soon as it reads \
                     it. {other_code}, so guestpass cannot say whether it is written to the \
                     run's log."
                ),
            },
        ),
        (
            "Model",
            format!(
                "{}. The provider keeps what it is sent as its own terms say; guestpass cannot \
                 shorten that.",
                destination(policy, only_guestpass)
            ),
        ),
        (
            "Issue",
            format!(
                "guestpass posts a diagnosis only if you approve it, with a session record that \
                 names the items the bot used and fingerprints of their outputs, never file \
                 contents or command output; otherwise at most a short note saying how the \
                 session ended. They, and the ticket if guestpass posts it for you, stay on the \
                 issue until someone deletes them.{}",
                match only_guestpass {
                    true => String::new(),
                    false => format!(" {other_code}, which could post what it sees."),
                }
            ),
        ),
        (
            "Artifact",
            match only_guestpass {
                true => format!(
                    "if you approve posting, the text you kept and the session record pass from \
                     the bot's job that talks to you to the one that posts; otherwise only how \
                     the session ended, with timings and counts. Either goes as a GitHub artifact \
                     of the run, kept {days}."
                ),
                false => format!(
                    "guestpass's Action passes the approved text and session record, or how the \
                     session ended, between the bot's jobs as an artifact kept {days}. \
                     {other_code}, so guestpass cannot say what else the run keeps, or for how \
                     long."
                ),
            },
        ),
        (
            "Relay",
            "the connection goes through n0's public relay only, so the bot never learns your \
             IP address; the relay sees it, not what is sent."
                .into(),
        ),
        (
            "Here",
            "a receipt with everything the bot was sent stays in .guestpass/receipts in this \
             project until you delete it."
                .into(),
        ),
    ]
}

/// The bot's name as its maintainers give it: quoted and attributed, never
/// read as guestpass's own words.
pub fn bot_name(policy: &Policy, repo: &str) -> String {
    format!(
        "named \"{}\" by {repo}'s maintainers",
        one_line(&policy.display_name, 60)
    )
}

/// Where model requests go, as guestpass knows it: its proxy sends only to
/// Anthropic, but only a job that runs nothing besides guestpass is held
/// to that. The policy's `model_provider` is the maintainers' text and is
/// shown as theirs.
pub fn destination(policy: &Policy, only_guestpass: bool) -> String {
    let named = policy
        .model_provider
        .as_deref()
        .filter(|m| !m.trim().eq_ignore_ascii_case("anthropic"))
        .map(|m| {
            format!(
                " (the policy names its model provider as \"{}\"; guestpass's proxy does not \
                 send there)",
                one_line(m, 40)
            )
        })
        .unwrap_or_default();
    let model = format!(
        "its model requests go to Anthropic (api.anthropic.com), through guestpass's proxy{named}"
    );
    match only_guestpass {
        true => model,
        false => format!(
            "{model}; the bot's job also runs code guestpass did not write, so guestpass cannot \
             say where else what it reads may go"
        ),
    }
}

/// The setup check in words, for the share screen: how many rules it
/// could check are met, and each one that is not.
pub fn setup_line(report: &crate::check::Report) -> String {
    use crate::check::Status;
    let checked: Vec<_> = report
        .criteria
        .iter()
        .filter(|c| c.status != Status::Skip)
        .collect();
    let met = checked
        .iter()
        .filter(|c| matches!(c.status, Status::Pass | Status::Warn))
        .count();
    let failing: Vec<String> = report
        .criteria
        .iter()
        .filter(|c| c.status == Status::Fail)
        .map(|c| one_line(&c.detail, 90))
        .collect();
    let base = format!(
        "{met} of {} checked rules met (it checks the setup, not the people or the diagnosis)",
        checked.len()
    );
    match failing.is_empty() {
        true => base,
        false => format!("{base}; not met: {}", failing.join("; ")),
    }
}

/// Facts about the repository, from GitHub: shown as observations, so a
/// young repository or a fork stands out. Nothing here is a check.
pub fn facts_line(facts: &api::RepoFacts, today: &str) -> String {
    let created = facts.created_at.get(..10).unwrap_or(&facts.created_at);
    let young = days_between(created, today).is_some_and(|d| d < 30);
    let owner = match facts.owner_type.as_str() {
        "Organization" => "an organization",
        _ => "a user",
    };
    let mut line = format!(
        "{}created {created}, {} stars, owned by {owner}",
        if young { "! " } else { "" },
        facts.stars
    );
    if let Some(parent) = &facts.parent {
        line.push_str(&format!(", a fork of {parent}"));
    }
    if young {
        line.push_str("; this repository is less than 30 days old");
    }
    line.push_str(" (facts from GitHub, not a check)");
    line
}

/// Today, as `YYYY-MM-DD` (UTC).
pub fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs()) as i64;
    let (y, m, d) = civil(secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// The year, month and day `days` after 1970-01-01 (Howard Hinnant's
/// civil-from-days algorithm).
pub(crate) fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Whole days from one `YYYY-MM-DD` date to another.
fn days_between(from: &str, to: &str) -> Option<i64> {
    fn days(d: &str) -> Option<i64> {
        let mut parts = d.split('-').map(|p| p.parse::<i64>().ok());
        let (y, m, d) = (parts.next()??, parts.next()??, parts.next()??);
        // Days from civil (Howard Hinnant's algorithm).
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        Some(era * 146_097 + doe)
    }
    Some(days(to)? - days(from)?)
}

/// The labels a workflow's connecting jobs (those that can mint an
/// identity token) require in their `if:`, from
/// `contains(github.event.issue.labels.*.name, '<label>')`. `None` when a
/// connecting job is not gated on labels, or the file cannot be read.
pub fn workflow_labels(text: &str) -> Option<Vec<String>> {
    use serde_yaml::Value;
    let doc: Value = serde_yaml::from_str(text).ok()?;
    let grants = |p: Option<&Value>| match p {
        Some(Value::String(s)) => Some(s == "write-all"),
        Some(Value::Mapping(m)) => Some(
            m.get(Value::from("id-token"))
                .and_then(Value::as_str)
                .is_some_and(|v| v == "write"),
        ),
        Some(_) => Some(false),
        None => None,
    };
    let top = grants(doc.get("permissions"));
    let re = regex::Regex::new(
        r"contains\(\s*github\.event\.issue\.labels\.\*\.name\s*,\s*'([^']*)'\s*\)",
    )
    .ok()?;
    let mut labels = Vec::new();
    let mut any = false;
    for (_, job) in doc.get("jobs")?.as_mapping()? {
        if !grants(job.get("permissions")).or(top).unwrap_or(false) {
            continue;
        }
        any = true;
        let condition = job.get("if").and_then(Value::as_str).unwrap_or_default();
        let found: Vec<String> = re
            .captures_iter(condition)
            .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
            .collect();
        if found.is_empty() {
            return None;
        }
        labels.extend(found);
    }
    (any && !labels.is_empty()).then_some(labels)
}

/// Said wherever a reporter can stop: guestpass is one way to help.
pub const OPTIONAL: &str = "Running guestpass is optional: you can reply on the issue instead.";

/// A bot workflow as GitHub says it is now (`state`, or why it could not
/// be read).
pub enum WorkflowState {
    On,
    /// GitHub starts no run for it: why, in words, and whether it was
    /// deleted rather than turned off.
    Off {
        why: String,
        deleted: bool,
    },
    /// A state this release does not know, or none could be read: it may
    /// still run, so the share goes on and says so.
    Unknown(String),
}

impl WorkflowState {
    pub fn of(repo: &str, file: &str, state: Result<&str, &str>) -> WorkflowState {
        let off = |why: String| WorkflowState::Off {
            why,
            deleted: false,
        };
        match state {
            Ok("active") => WorkflowState::On,
            Ok("disabled_manually") => off(format!(
                "{repo}'s maintainers have paused guestpass: they turned off its workflow {file}"
            )),
            Ok("disabled_inactivity") => off(format!(
                "GitHub turned off {repo}'s workflow {file} because the repository had no recent \
                 activity"
            )),
            Ok("disabled_fork") => off(format!(
                "{repo}'s workflow {file} is turned off, as GitHub turns off workflows in forks \
                 until their owners turn them on"
            )),
            Ok("deleted") => WorkflowState::Off {
                why: format!("{repo}'s workflow {file} was deleted"),
                deleted: true,
            },
            Ok(other) => WorkflowState::Unknown(format!(
                "GitHub says the workflow {file} is \"{}\", which this guestpass does not know. \
                 If it is turned off, it will not connect.",
                one_line(other, 40)
            )),
            Err(e) => WorkflowState::Unknown(format!(
                "Could not read whether {file} is turned on ({}). If {repo}'s maintainers paused \
                 guestpass, the bot will not connect.",
                one_line(e, 80)
            )),
        }
    }
}

/// Whether a share goes on, given each of the policy's workflows and its
/// state. `Err`, to stop before a ticket is posted, only when none of them
/// can start a run, so no bot would connect; otherwise the notes to show.
pub fn workflows_running(states: &[(String, WorkflowState)]) -> Result<Vec<String>, String> {
    let off: Vec<(&str, &str, bool)> = states
        .iter()
        .filter_map(|(file, state)| match state {
            WorkflowState::Off { why, deleted } => Some((file.as_str(), why.as_str(), *deleted)),
            _ => None,
        })
        .collect();
    let notes = states.iter().filter_map(|(_, state)| match state {
        WorkflowState::Unknown(note) => Some(note.clone()),
        _ => None,
    });
    if off.is_empty() {
        return Ok(notes.collect());
    }
    if off.len() == states.len() {
        let why: Vec<&str> = off.iter().map(|(_, why, _)| *why).collect();
        let again = match (off.iter().all(|(_, _, deleted)| *deleted), off.len()) {
            (true, _) => "",
            (false, 1) => " Or run the same command once it is turned on again.",
            (false, _) => " Or run the same command once one is turned on again.",
        };
        return Err(format!(
            "{}, so no bot would connect. Nothing was posted. {OPTIONAL}{again}",
            why.join("; ")
        ));
    }
    let on: Vec<&str> = states
        .iter()
        .filter(|(_, state)| matches!(state, WorkflowState::On))
        .map(|(file, _)| file.as_str())
        .collect();
    let still = match on.is_empty() {
        true => String::new(),
        false => format!(" {} can still connect.", on.join(" and ")),
    };
    Ok(off
        .iter()
        .map(|(file, _, deleted)| {
            format!(
                "The workflow {file} {}, so it starts no runs.{still}",
                match deleted {
                    true => "was deleted",
                    false => "is turned off",
                }
            )
        })
        .chain(notes)
        .collect())
}

/// What the bot's workflow runs, shown before the ticket is posted
/// (§7.1.3).
pub fn workflow_report(file: &str, commit: &str, check: &WorkflowCheck, repo: &str) -> String {
    let mut out = format!(
        "The bot's workflow, {file} at {}:\n",
        &commit[..commit.len().min(7)]
    );
    match check.only_guestpass() {
        true => out.push_str(&wrap(
            &format!(
                "The job that connects to you runs only guestpass {}, and nothing written by \
                 {repo}'s maintainers. guestpass checks this again when the bot connects, with \
                 GitHub's word that the job runs on GitHub's own machines.",
                check.action.join(" and ")
            ),
            "  ✓ ",
            "    ",
        )),
        false => {
            out.push_str(&wrap(
                "The job that connects to you also runs code guestpass did not write:",
                "  ! ",
                "    ",
            ));
            for finding in &check.findings {
                out.push('\n');
                out.push_str(&wrap(finding, "      - ", "        "));
            }
            out.push('\n');
            out.push_str(&wrap(
                &format!(
                    "That code can see what you share. Share only if you trust {repo}'s \
                     maintainers with it."
                ),
                "    ",
                "    ",
            ));
        }
    }
    out
}

/// `text` wrapped at 80 columns, the first line after `first`, the rest
/// after `rest`.
pub(crate) fn wrap(text: &str, first: &str, rest: &str) -> String {
    const WIDTH: usize = 80;
    let mut out = first.to_string();
    let mut column = first.chars().count();
    let mut empty = true;
    for word in text.split_whitespace() {
        let len = word.chars().count();
        if !empty && column + 1 + len > WIDTH {
            out.push('\n');
            out.push_str(rest);
            column = rest.chars().count();
            empty = true;
        }
        if !empty {
            out.push(' ');
            column += 1;
        }
        out.push_str(word);
        column += len;
        empty = false;
    }
    out
}

/// Text from GitHub, safe to print on one terminal line.
pub(crate) fn one_line(text: &str, max_chars: usize) -> String {
    use guestpass_manifest::is_hidden;
    let clean: String = text
        .chars()
        .filter(|c| !c.is_control() && !is_hidden(*c))
        .collect();
    match clean.chars().count() > max_chars {
        true => format!("{}…", clean.chars().take(max_chars).collect::<String>()),
        false => clean,
    }
}

/// Warnings about the project that would make the session fail or waste
/// the reporter's time, shown above the share prompt.
/// `yes`: no prompt follows, so the advice does not offer to stop there.
pub fn preflight(project: &Path, yes: bool) -> Vec<String> {
    let has = |name: &str| project.join(name).exists();
    if !has("package.json") {
        return vec![format!(
            "{} has no package.json. Run guestpass share in the project the issue is about \
             (or pass --project).",
            project.display()
        )];
    }
    let dependencies = std::fs::read(project.join("package.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .is_some_and(|v| {
            ["dependencies", "devDependencies"].iter().any(|k| {
                v.get(k)
                    .and_then(|d| d.as_object())
                    .is_some_and(|d| !d.is_empty())
            })
        });
    if has("node_modules") || !dependencies {
        return Vec::new();
    }
    let install = if has("pnpm-lock.yaml") {
        "pnpm install"
    } else if has("yarn.lock") {
        "yarn install"
    } else if has("bun.lockb") || has("bun.lock") {
        "bun install"
    } else if has("package-lock.json") || has("npm-shrinkwrap.json") {
        "npm ci"
    } else {
        "npm install"
    };
    let stop = if yes { "" } else { "; q stops here" };
    vec![format!(
        "This project has no node_modules, so the bot cannot run its tools. Install its \
         dependencies first (`{install}`), then run guestpass share again{stop}."
    )]
}

/// Gets the ticket onto the issue: posted with the GitHub CLI's token
/// after the reporter confirms, or printed for them to comment.
pub async fn hand_over(
    ticket: &Ticket,
    reporter: &Reporter,
    client: &guestpass_github::Client,
) -> anyhow::Result<()> {
    let repo = &reporter.repo.full_name;
    let number = reporter.issue.number;
    let url = format!("https://github.com/{repo}/issues/{number}");
    let waiting = format!(
        "Waiting for the bot to connect (up to {} minutes). Keep this terminal open.",
        crate::dev::CLAIM_WINDOW.as_secs() / 60
    );
    if let Some(token) = &reporter.token {
        crate::stderr_reset();
        eprintln!(
            "\nPost the ticket on {repo}#{number} as @{}? Enter: post it. n: show it, and I'll \
             comment it myself.",
            reporter.login
        );
        // Only an answer typed after this question counts, and none to a
        // question that could not be shown.
        let shown = tokio::time::Instant::now();
        let line = match crate::stderr_failed() {
            true => None,
            false => {
                let asked = crate::study::Asked::now(crate::study::Prompt::TicketPost);
                let mut lines = reporter.input.lock().await;
                let line = crate::dev::fresh_line(&mut lines, shown).await;
                asked.answered(match &line {
                    Some(line) => crate::study::Answer::yes_no(line),
                    None => crate::study::Answer::Closed,
                });
                line
            }
        };
        if matches!(line.as_deref().map(str::trim), Some("" | "y" | "Y")) {
            let body = format!(
                "{ticket}\n\n<sub>guestpass ticket: lets this repository's triage bot run one \
                 session on my machine, with only the items I approved.</sub>"
            );
            match api::comment_on_issue(client, repo, number, &body, token).await {
                Ok(()) => {
                    eprintln!("Posted on {url}.\n{waiting}");
                    return Ok(());
                }
                Err(e) => eprintln!("Could not post it ({e})."),
            }
        }
    }
    println!("\n{ticket}\n");
    eprintln!(
        "Comment the line above on {url} yourself, from your own GitHub account; never give it \
         to anyone. The repository's bot uses it to connect here, with only the items you \
         approved.\n{waiting}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::{
        OPTIONAL, WorkflowState, days_between, destination, destination_rows, facts_line,
        parse_issue, setup_line, workflow_labels, workflows_running, wrap,
    };
    use crate::dev::{Reporter, terminal_input};
    use guestpass_github::api::{IssueInfo, RepoFacts, RepoInfo};
    use guestpass_policy::Policy;

    #[test]
    fn the_destination_is_where_requests_go_not_what_the_policy_says() {
        let policy = |extra: &str| {
            Policy::parse(&format!(
                "version: 1\ndisplay_name: t\nworkflows: [t.yml]\n{extra}selectors:\n  env:\n    \
                 tier: grant\n    env_info: true\n"
            ))
            .unwrap()
        };
        let named = destination(&policy("model_provider: Acme On-Prem\n"), true);
        assert!(
            named.starts_with("its model requests go to Anthropic"),
            "{named}"
        );
        assert!(
            named.contains("names its model provider as \"Acme On-Prem\""),
            "{named}"
        );
        assert!(named.contains("does not send there"), "{named}");
        let mixed = destination(&policy(""), false);
        assert!(mixed.contains("cannot say where else"), "{mixed}");
        assert!(!destination(&policy(""), true).contains("names"));
    }

    /// Before anything is shared, the reporter reads where each part of a
    /// session goes and how long it stays; the artifact's retention is the
    /// one the triage Action sets.
    #[test]
    fn where_what_you_share_goes_and_how_long_it_stays() {
        let policy = Policy::parse(
            "version: 1\ndisplay_name: t\nworkflows: [t.yml]\nselectors:\n  env:\n    \
             tier: grant\n    env_info: true\n",
        )
        .unwrap();
        let rows = destination_rows(&policy, "o/r", true);
        let labels: Vec<&str> = rows.iter().map(|(l, _)| *l).collect();
        assert_eq!(
            labels,
            ["Bot run", "Model", "Issue", "Artifact", "Relay", "Here"]
        );
        let text = |label: &str| rows.iter().find(|(l, _)| *l == label).unwrap().1.clone();
        assert!(text("Bot run").contains("o/r's GitHub Actions run"));
        assert!(text("Model").starts_with("its model requests go to Anthropic"));
        assert!(text("Model").contains("cannot shorten that"));
        assert!(text("Issue").contains("never file contents or command output"));
        assert!(
            text("Artifact").contains("kept 1 day."),
            "{}",
            text("Artifact")
        );
        assert!(text("Artifact").contains("otherwise only how the session ended"));
        assert!(text("Here").contains(".guestpass/receipts"));
        // A job running code guestpass did not write: guestpass vouches
        // only for its own part.
        let mixed = destination_rows(&policy, "o/r", false);
        let mixed = |label: &str| mixed.iter().find(|(l, _)| *l == label).unwrap().1.clone();
        assert!(
            !mixed("Bot run").contains("writes none of it"),
            "{}",
            mixed("Bot run")
        );
        assert!(mixed("Bot run").contains("cannot say whether it is written"));
        assert!(mixed("Issue").contains("could post what it sees"));
        assert!(mixed("Artifact").contains("kept 1 day."));
        assert!(mixed("Artifact").contains("cannot say what else the run keeps"));
        let action = include_str!("../../../actions/triage/action.yml");
        assert!(
            action.contains(&format!("retention-days: {}\n", super::ARTIFACT_DAYS)),
            "the triage Action keeps the bundle for another number of days"
        );
    }

    #[test]
    fn repository_facts_are_observations() {
        let facts = |created: &str, parent: Option<&str>| RepoFacts {
            created_at: created.into(),
            stars: 3,
            owner_type: "User".into(),
            parent: parent.map(String::from),
        };
        let young = facts_line(&facts("2026-10-20T08:00:00Z", Some("a/b")), "2026-10-27");
        assert!(young.starts_with("! created 2026-10-20"), "{young}");
        assert!(young.contains("a fork of a/b"), "{young}");
        assert!(young.contains("less than 30 days old"), "{young}");
        assert!(
            young.ends_with("(facts from GitHub, not a check)"),
            "{young}"
        );
        let old = facts_line(&facts("2019-01-02T00:00:00Z", None), "2026-10-27");
        assert!(
            old.starts_with("created 2019-01-02, 3 stars, owned by a user"),
            "{old}"
        );
        assert_eq!(days_between("2024-02-28", "2024-03-01"), Some(2));
        assert_eq!(days_between("2025-12-31", "2026-01-01"), Some(1));
        assert_eq!(days_between("bad", "2026-01-01"), None);
    }

    #[test]
    fn the_setup_line_names_what_is_not_met() {
        use crate::check::{Criterion, Kind2, Report, Status};
        let rule = |id, status, detail: &str| Criterion {
            id,
            kind: Kind2::Code,
            status,
            detail: detail.into(),
        };
        let report = Report {
            repo: None,
            commit: None,
            guestpass: "0",
            criteria: vec![
                rule("a", Status::Pass, "ok"),
                rule("b", Status::Fail, "the workflow runs a third-party step"),
                rule("c", Status::Skip, "not applicable"),
            ],
        };
        let line = setup_line(&report);
        assert!(line.starts_with("1 of 2 checked rules met"), "{line}");
        assert!(
            line.ends_with("not met: the workflow runs a third-party step"),
            "{line}"
        );
    }

    #[test]
    fn the_labels_a_connecting_job_starts_on() {
        let gated = "on: issue_comment\njobs:\n  bot:\n    permissions:\n      id-token: write\n    \
                     if: contains(github.event.issue.labels.*.name, 'needs-repro')\n    \
                     runs-on: ubuntu-latest\n  other:\n    runs-on: ubuntu-latest\n";
        assert_eq!(
            workflow_labels(gated),
            Some(vec!["needs-repro".to_string()])
        );
        let top = "on: issue_comment\npermissions: write-all\njobs:\n  bot:\n    \
                   if: ${{ contains(github.event.issue.labels.*.name, 'a') || \
                   contains(github.event.issue.labels.*.name, 'b') }}\n    runs-on: x\n";
        assert_eq!(
            workflow_labels(top),
            Some(vec!["a".to_string(), "b".to_string()])
        );
        let ungated = "on: issue_comment\njobs:\n  bot:\n    permissions:\n      id-token: write\n    \
                       runs-on: x\n";
        assert_eq!(workflow_labels(ungated), None);
        assert_eq!(workflow_labels("not: [yaml"), None);
    }

    fn reporter(token: Option<&str>, labels: &[&str]) -> Reporter {
        Reporter {
            login: "sam".into(),
            id: 1,
            token: token.map(String::from),
            repo: RepoInfo {
                full_name: "acme/app".into(),
                id: 2,
                owner_id: 3,
                default_branch: "main".into(),
                private: false,
            },
            issue: IssueInfo {
                number: 7,
                title: "it breaks".into(),
                body: String::new(),
                open: true,
                author: "sam".into(),
                labels: labels.iter().map(|l| l.to_string()).collect(),
                pull_request: false,
            },
            input: terminal_input(),
        }
    }

    #[tokio::test]
    async fn the_ticket_question_logs_no_content() {
        let log = tempfile::tempdir().unwrap();
        let log = log.path().join("study.jsonl");
        let _log = crate::study::log_to(&log);
        let (typing, input) = crate::dev::piped();
        let reporter = Reporter {
            input,
            ..reporter(Some("not-a-token"), &[])
        };
        let ticket = guestpass_proto::Ticket {
            endpoint_id: [7; 32],
            relay_hint: "relay".into(),
            claim_secret: None,
        };
        // Anything but Enter or y shows the ticket instead of posting it.
        let typed = tokio::spawn(crate::dev::type_answers(typing, &["no, typed-word"]));
        super::hand_over(
            &ticket,
            &reporter,
            &guestpass_github::http_client().unwrap(),
        )
        .await
        .unwrap();
        typed.await.unwrap();
        assert_eq!(
            crate::study::read(&log),
            [("ticket_post".to_string(), "other".to_string())]
        );
        let text = std::fs::read_to_string(&log).unwrap();
        for content in ["typed-word", "acme", "sam", &ticket.to_string()] {
            assert!(!text.contains(content), "{content} in the log: {text}");
        }
    }

    #[test]
    fn authentication_helper_cannot_come_from_the_project_or_dependencies() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project = root.join("project");
        let dependency = root.join("node_modules/.bin");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&dependency).unwrap();
        std::fs::write(project.join("gh"), "not executed").unwrap();
        std::fs::write(dependency.join("gh"), "not executed").unwrap();
        let installed = root.join("gh");
        for malicious in [project.join("gh"), dependency.join("gh")] {
            symlink(&malicious, &installed).unwrap();
            assert!(super::installed_gh(&project, &[installed.to_str().unwrap()]).is_none());
            std::fs::remove_file(&installed).unwrap();
        }
        assert!(super::installed_gh(&project, &["gh", "./gh", ""]).is_none());
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&installed, "#!/bin/sh\nprintf test-token-no-credentials\n").unwrap();
        std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            super::gh_token_at(&project, &[installed.to_str().unwrap()]),
            Some("test-token-no-credentials".into())
        );
        assert!(super::gh_token_at(&project, &[]).is_none());
        assert_eq!(
            super::installed_gh(&project, &[installed.to_str().unwrap()]),
            Some(installed)
        );
        assert!(super::installed_gh(&project, &[]).is_none());
    }

    fn checked<'a>(policy: &'a guestpass_manifest::PolicyRef) -> super::Checked<'a> {
        super::Checked {
            workflows: &[],
            releases: &[],
            setup: Err("not checked in this test"),
            repo_facts: None,
            only_guestpass: true,
            policy,
            isolation: "commands run offline (Seatbelt)",
            pass_ttl: std::time::Duration::from_secs(900),
        }
    }

    /// The first screen says guestpass is optional and where what is
    /// shared goes, row by row, before anything is shared.
    #[tokio::test]
    async fn the_first_screen_says_it_is_optional_and_where_things_go() {
        let policy_ref = guestpass_manifest::PolicyRef {
            source: "acme/app".into(),
            commit: "3f9c2e1".into(),
        };
        let policy = Policy::parse(
            "version: 1\ndisplay_name: t\nworkflows: [t.yml]\nselectors:\n  env:\n    \
             tier: grant\n    env_info: true\n",
        )
        .unwrap();
        let text = super::explanation(&policy, &reporter(Some("t"), &[]), &checked(&policy_ref));
        // Wrapped to the terminal's width: compare it as one line.
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains(OPTIONAL), "{text}");
        let rows = text.split_once("Where what you share goes:").unwrap().1;
        for (label, _) in destination_rows(&policy, "acme/app", true) {
            assert!(rows.contains(&format!("  {label:<9} ")), "{label}: {rows}");
        }
    }

    #[tokio::test]
    async fn a_typed_name_is_never_shown_as_you() {
        let policy = guestpass_manifest::PolicyRef {
            source: "acme/app".into(),
            commit: "abcdef0123".into(),
        };
        let issue = |token| {
            super::checked_rows(&reporter(token, &[]), &checked(&policy), "who")
                .into_iter()
                .find(|(l, _)| *l == "Issue")
                .unwrap()
                .1
        };
        assert!(issue(Some("t")).contains("opened by you (@sam"));
        let typed = issue(None);
        assert!(!typed.contains("opened by you"), "{typed}");
        assert!(
            typed.contains("Not verified: you typed this name"),
            "{typed}"
        );
    }

    #[tokio::test]
    async fn labels_match_without_regard_to_case() {
        let policy = guestpass_policy::Policy::parse(
            "version: 1\ndisplay_name: t\nworkflows: [t.yml]\nlabels:\n  eligible: [\"guestpass: requested\"]\nselectors:\n  env:\n    tier: grant\n    env_info: true\n",
        )
        .unwrap();
        assert!(
            super::check_label(&policy, &reporter(Some("t"), &["Guestpass: Requested"])).is_ok()
        );
        assert!(super::check_label(&policy, &reporter(Some("t"), &["bug"])).is_err());
        assert!(super::same_label(
            "GUESTPASS: requested",
            "guestpass: Requested"
        ));
    }

    #[test]
    fn a_renamed_or_moved_repository_stops_the_share() {
        assert_eq!(super::renamed("Acme/App", "acme/app", 7), None);
        let stop = super::renamed("acme/app", "evil/app", 7).unwrap();
        assert!(
            stop.contains("now evil/app") && stop.contains("guestpass share evil/app#7"),
            "{stop}"
        );
    }

    #[test]
    fn wrapping_keeps_words_and_indents() {
        let text = "one two three four five six seven eight nine ten eleven twelve thirteen \
                    fourteen fifteen sixteen seventeen";
        let out = wrap(text, "  1. ", "     ");
        assert!(out.lines().all(|l| l.chars().count() <= 80), "{out}");
        assert!(out.starts_with("  1. one two"), "{out}");
        assert!(out.lines().skip(1).all(|l| l.starts_with("     ")), "{out}");
        assert_eq!(out.split_whitespace().count(), 18);
    }

    #[test]
    fn issues_by_name_or_url() {
        for text in [
            "vitejs/vite#19982",
            "https://github.com/vitejs/vite/issues/19982",
            "https://github.com/vitejs/vite/issues/19982/",
            "https://github.com/vitejs/vite/issues/19982#issuecomment-1",
            "github.com/vitejs/vite/issues/19982?x=1",
        ] {
            assert_eq!(
                parse_issue(text).unwrap(),
                ("vitejs/vite".to_string(), 19982),
                "{text}"
            );
        }
        for text in [
            "vitejs/vite",
            "vite#1",
            "vitejs/vite#",
            "vitejs/vite#0",
            "vitejs/vite#x",
            "https://github.com/vitejs/vite",
            "https://github.com/vitejs/vite/tree/main",
            "https://gitlab.com/vitejs/vite/issues/1",
        ] {
            assert!(parse_issue(text).is_err(), "{text}");
        }
    }

    /// The share stops before a ticket is posted only when no workflow
    /// the policy names can start a run, saying who turned them off; one
    /// of several off, an unknown state or an unreadable one is only noted.
    #[test]
    fn a_paused_bot_stops_the_share_before_the_ticket() {
        let state = |file: &str, st: Result<&str, &str>| {
            (file.to_string(), WorkflowState::of("o/r", file, st))
        };
        assert_eq!(
            workflows_running(&[state("t.yml", Ok("active"))]),
            Ok(vec![])
        );
        for (st, says) in [
            (
                "disabled_manually",
                "o/r's maintainers have paused guestpass",
            ),
            (
                "disabled_inactivity",
                "GitHub turned off o/r's workflow t.yml",
            ),
            ("disabled_fork", "turns off workflows in forks"),
        ] {
            let stop = workflows_running(&[state("t.yml", Ok(st))]).unwrap_err();
            assert!(stop.contains(says), "{stop}");
            assert!(stop.contains("Nothing was posted"), "{stop}");
            assert!(stop.contains(OPTIONAL), "{stop}");
            assert!(stop.contains("turned on again"), "{stop}");
        }
        // Deleted: it can only be restored, not turned on.
        let stop = workflows_running(&[state("t.yml", Ok("deleted"))]).unwrap_err();
        assert!(
            stop.contains("was deleted") && !stop.contains("turned on again"),
            "{stop}"
        );
        // One of two off: the other can still connect.
        let notes = workflows_running(&[
            state("a.yml", Ok("active")),
            state("b.yml", Ok("disabled_manually")),
        ])
        .unwrap();
        assert_eq!(
            notes,
            ["The workflow b.yml is turned off, so it starts no runs. a.yml can still connect."]
        );
        // Two off: either may be turned back on.
        let stop = workflows_running(&[
            state("a.yml", Ok("disabled_manually")),
            state("b.yml", Ok("disabled_manually")),
        ])
        .unwrap_err();
        assert!(stop.contains("once one is turned on again"), "{stop}");
        // An unknown state may still run: noted, cleaned for the terminal.
        let notes = workflows_running(&[state("t.yml", Ok("paused\u{1b}[2J"))]).unwrap();
        assert!(
            notes[0].contains("does not know") && !notes[0].contains('\u{1b}'),
            "{notes:?}"
        );
        // Unreadable: the share goes on, and says what it could not check.
        let notes = workflows_running(&[state("t.yml", Err("HTTP 403"))]).unwrap();
        assert!(
            notes[0].contains("Could not read whether t.yml is turned on (HTTP 403)"),
            "{notes:?}"
        );
    }
}

//! `guestpass dev share`, `dev claim` and `dev mcp`: Flow A against real
//! GitHub tokens, keys and relays, before the share screen and policies
//! exist. The manifest is fixed, plus any `--read` and `--run` items.

use crate::bot::{N0_RELAYS, claim as claim_ticket, close};
use crate::narrow::Narrowing;
use crate::study;
use anyhow::{Context, bail};
use clap::{Args, Subcommand};
use guestpass_claims::VerifiedBot;
use guestpass_github::{GithubVerifier, JwksCache, WorkflowGate, api, http_client, workflow};
use guestpass_manifest::{FileId, Manifest, Network, PolicyRef, Target};
use guestpass_policy::{MAX_POLICY_BYTES, POLICY_PATH, Policy, Requested};
use guestpass_proto::Ticket;
use guestpass_session::evidence::Check;
use guestpass_session::messages::ItemRequest;
use guestpass_session::review::{Decision, Passage, REMOVED, Review};
use guestpass_session::{
    ALPN, BoxFuture, CallRecord, Daemon, DaemonConfig, Outcome, Proposal, Reviewer, SessionError,
    StepUpAsk, StepUps,
};
use iroh::Endpoint;
use iroh::endpoint::presets;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncBufReadExt;
use tokio::task::JoinSet;

pub(crate) mod demo;
#[cfg(feature = "evals")]
mod eval;
pub(crate) mod local;

pub const CLAIM_WINDOW: Duration = Duration::from_secs(15 * 60);

#[derive(Subcommand)]
pub enum DevCommand {
    /// Wait for one bot claim from a repository's workflow and log it.
    Share(ShareArgs),
    /// Inside GitHub Actions: claim the pass in a ticket as this workflow's bot.
    Claim(ClaimArgs),
    /// Inside GitHub Actions: claim the pass in a ticket and serve its
    /// items to an agent as MCP tools on stdin and stdout.
    Mcp(ClaimArgs),
    /// Run a command in the `run` sandbox, as an approved item would.
    SandboxRun(SandboxRunArgs),
    /// Check that this machine can isolate the bot's agent (Linux, sudo).
    IsolationCheck,
    /// Run one case of the diagnosis suite on this machine (evals/README.md).
    #[cfg(feature = "evals")]
    EvalRun(eval::EvalRunArgs),
}

#[derive(Args)]
pub struct SandboxRunArgs {
    #[command(flatten)]
    grants: crate::command_grants::CommandGrants,
    /// The project root (default: the current directory).
    #[arg(long)]
    project: Option<std::path::PathBuf>,
    /// Allow network access, as an approved step-up would.
    #[arg(long)]
    online: bool,
    /// Timeout in seconds (at most 120).
    #[arg(long, default_value_t = 60)]
    timeout: u32,
    /// The command and its arguments.
    #[arg(last = true, required = true)]
    argv: Vec<std::ffi::OsString>,
}

#[derive(Args)]
pub struct ShareArgs {
    /// The repository whose bot may claim, as owner/repo.
    #[arg(long = "for")]
    repo: String,
    /// Resolve this policy file instead of the repository's published
    /// `.github/guestpass.yml`, for trying a policy before publishing it.
    #[arg(long, conflicts_with = "no_policy")]
    policy_file: Option<std::path::PathBuf>,
    /// Share hand-picked items (`--read`, `--run`) instead of a policy.
    #[arg(long)]
    no_policy: bool,
    /// Leave out everything a selector offers (repeatable).
    #[arg(long, value_name = "SELECTOR", conflicts_with = "no_policy")]
    without: Vec<String>,
    /// Share the policy's items without the interactive screen.
    #[arg(long, conflicts_with = "no_policy")]
    yes: bool,
    /// With --no-policy: the workflow file the bot must run from
    /// (repeatable). A policy names its own.
    #[arg(
        long = "workflow",
        default_value = "guestpass-triage.yml",
        requires = "no_policy"
    )]
    workflows: Vec<String>,
    /// GitHub login whose comment must start the run.
    #[arg(long, required_unless_present = "any_actor")]
    actor: Option<String>,
    /// Accept a run started by anyone.
    #[arg(long, conflicts_with = "actor")]
    any_actor: bool,
    /// Keep logging connections after the pass is claimed, such as re-runs
    /// (which are refused, since a pass is claimed once).
    #[arg(long)]
    keep_waiting: bool,
    /// Don't show desktop notifications (also GUESTPASS_NO_NOTIFY=1).
    #[arg(long)]
    no_notify: bool,
    /// The project to share (default: the current directory).
    #[arg(long)]
    project: Option<std::path::PathBuf>,
    /// With --no-policy: also approve reading this file, relative to the
    /// project (repeatable).
    #[arg(long = "read", requires = "no_policy")]
    reads: Vec<String>,
    /// With --no-policy: also approve this command, as space-separated argv
    /// run offline in the sandbox from the project root (repeatable).
    #[arg(long = "run", requires = "no_policy")]
    runs: Vec<String>,
    /// Show the share screen, then stop: no endpoint is opened, nothing
    /// can connect and no ticket is posted.
    #[arg(long, conflicts_with = "no_policy")]
    preview: bool,
}

#[derive(Args)]
pub struct ClaimArgs {
    /// A ticket, or text containing one (such as an issue comment).
    text: String,
    /// Print this job's token claims (without the signature) to the log.
    #[arg(long)]
    show_claims: bool,
}

pub async fn run(command: DevCommand) -> anyhow::Result<()> {
    match command {
        DevCommand::Share(args) => {
            let tools = tool_context(args.project.clone())?;
            share(args, None, tools).await
        }
        DevCommand::Claim(args) => claim(args).await,
        DevCommand::Mcp(args) => mcp(args).await,
        DevCommand::SandboxRun(args) => sandbox_run(args).await,
        DevCommand::IsolationCheck => crate::isolate::dev_check().await,
        #[cfg(feature = "evals")]
        DevCommand::EvalRun(args) => eval::run(args).await,
    }
}

impl ShareArgs {
    /// `guestpass share`: the repository's published policy (or a policy
    /// file being tried), a run started by the reporter's own comment.
    pub fn for_issue(
        repo: String,
        project: Option<std::path::PathBuf>,
        policy_file: Option<std::path::PathBuf>,
        without: Vec<String>,
        yes: bool,
        no_notify: bool,
        preview: bool,
    ) -> ShareArgs {
        ShareArgs {
            repo,
            policy_file,
            no_policy: false,
            without,
            yes,
            workflows: Vec::new(),
            actor: None,
            any_actor: false,
            keep_waiting: false,
            no_notify,
            project,
            reads: Vec::new(),
            runs: Vec::new(),
            preview,
        }
    }
}

/// The author of an issue, sharing with that repository's bot
/// (`guestpass share`), as checked before anything is resolved.
pub struct Reporter {
    pub login: String,
    pub id: u64,
    /// The GitHub CLI's token, which posts the ticket; `None` when the
    /// reporter typed their login.
    pub token: Option<String>,
    pub repo: api::RepoInfo,
    pub issue: api::IssueInfo,
    pub input: Input,
}

/// `tools` is this machine's sandbox and the project, probed first: a
/// machine that cannot isolate commands stops before anything is asked.
pub async fn share(
    args: ShareArgs,
    reporter: Option<Reporter>,
    mut tools: guestpass_tools::RunContext,
) -> anyhow::Result<()> {
    let client = http_client()?;
    // Only needed to look up private repositories.
    let gh_token = match &reporter {
        Some(r) => r.token.clone(),
        None => std::env::var("GH_TOKEN").ok().filter(|t| !t.is_empty()),
    };
    let repo = match &reporter {
        Some(r) => r.repo.clone(),
        None => api::repo(&client, &args.repo, gh_token.as_deref()).await?,
    };
    let actor_id = match (&reporter, &args.actor) {
        (Some(r), _) => Some(r.id),
        (None, Some(login)) => Some(api::user_id(&client, login, gh_token.as_deref()).await?),
        (None, None) => None,
    };
    let project_root = tools.project_root.clone();
    study::start(&project_root);
    let input = match &reporter {
        Some(r) => r.input.clone(),
        None => terminal_input(),
    };

    // Everything that can stop the share, or that the sharer should know,
    // comes before the items they review (spec §12.1).
    let fetched = match args.no_policy {
        true => None,
        false => Some(
            fetch_policy(
                &client,
                &repo,
                args.policy_file.as_deref(),
                gh_token.as_deref(),
            )
            .await?,
        ),
    };
    let policy = match &fetched {
        None => None,
        Some((_, text)) => Some(parse_policy(&client, &repo, text, gh_token.clone()).await?),
    };
    if let (Some(policy), Some(reporter)) = (&policy, &reporter) {
        crate::share::check_label(policy, reporter)?;
    }
    let workflows = match &policy {
        Some(p) => p.workflows.clone(),
        None => args.workflows.clone(),
    };
    eprintln!("Checking {}'s bot and the connection.", repo.full_name);
    let cache = Arc::new(JwksCache::github(client.clone()));
    let (_, endpoint, checked, setup, facts) = tokio::try_join!(
        // Fail before showing anything if GitHub's keys cannot be fetched.
        async { cache.keys().await.map(|_| ()).map_err(anyhow::Error::from) },
        // A preview opens no endpoint, so nothing can reach this machine.
        async {
            match args.preview {
                true => Ok(None),
                false => bind_endpoint().await.map(Some),
            }
        },
        check_workflows(&client, &repo, &workflows, gh_token.clone()),
        // The repository's setup against the Good Guest rules: shown, never
        // a gate; if it cannot be read in time, the screen says so.
        async {
            let snapshot =
                crate::check::Snapshot::remote(&repo.full_name, gh_token.as_deref(), false);
            Ok::<_, anyhow::Error>(
                match tokio::time::timeout(Duration::from_secs(8), snapshot).await {
                    Ok(Ok(s)) => Ok(crate::share::setup_line(&crate::check::evaluate(&s))),
                    Ok(Err(e)) => Err(crate::share::one_line(&e.to_string(), 80)),
                    Err(_) => Err("it took too long".to_string()),
                },
            )
        },
        // Facts about the repository, as observations for the reporter.
        async {
            Ok(
                api::repo_facts(&client, &repo.full_name, gh_token.as_deref())
                    .await
                    .ok()
                    .map(|f| crate::share::facts_line(&f, &crate::share::today())),
            )
        },
    )?;
    let Workflows {
        gate,
        reports,
        releases,
        commit,
        running,
    } = checked;
    // From here on, only the workflows that can start a run count: one
    // turned off is neither checked nor expected, so if it is turned back
    // on during the session, its claim is refused.
    let workflows = running;
    // The bot answers only issues its connecting job's `if:` accepts; a
    // policy label the workflow does not check would leave the sharer
    // waiting for nothing.
    if let Some(reporter) = &reporter {
        let mut required: Vec<String> = Vec::new();
        for file in &workflows {
            let path = format!(".github/workflows/{file}");
            if let Ok(Some(bytes)) = api::file_at(
                &client,
                &repo.full_name,
                &path,
                &commit,
                256 << 10,
                gh_token.as_deref(),
            )
            .await
                && let Some(labels) =
                    crate::share::workflow_labels(&String::from_utf8_lossy(&bytes))
            {
                required.extend(labels);
            }
        }
        let has = |l: &String| {
            reporter
                .issue
                .labels
                .iter()
                .any(|have| crate::share::same_label(have, l))
        };
        // A policy label the workflow does not start on: said, since the
        // maintainers' instructions may name it.
        if let Some(policy) = &policy {
            let unused: Vec<String> = crate::share::labels(policy)
                .into_iter()
                .filter(|l| {
                    !required.is_empty() && !required.iter().any(|r| crate::share::same_label(r, l))
                })
                .collect();
            if !unused.is_empty() {
                eprintln!(
                    "! {}'s guestpass policy names the label `{}`, but its bot workflow starts \
                     only on `{}`.",
                    repo.full_name,
                    unused.join("` and `"),
                    required.join("` or `")
                );
            }
        }
        if !required.is_empty() && !required.iter().any(has) {
            if let Some(endpoint) = &endpoint {
                close(endpoint).await;
            }
            anyhow::bail!(
                "{}#{} has none of the labels {}'s bot workflow starts on (`{}`), so the bot \
                 would not answer. Nothing was shared; a maintainer can add the label.",
                repo.full_name,
                reporter.issue.number,
                repo.full_name,
                required.join("` or `")
            );
        }
    }
    // One line per workflow, for the summary of what was checked.
    let workflow_lines: Vec<String> = gate
        .shown
        .iter()
        .map(|(file, check)| {
            let at = &commit[..commit.len().min(7)];
            match check.only_guestpass() {
                true => format!(
                    "{file} at {at}: its job runs only guestpass {}",
                    check.action.join(" and ")
                ),
                false => format!(
                    "{file} at {at}: its job also runs code guestpass did not write (see below)"
                ),
            }
        })
        .collect();
    // The sharer's own secret values, read here and never sent: every
    // output is scrubbed of them (spec §9.3).
    let held: Vec<(String, String)> = gh_token
        .clone()
        .map(|t| ("your GitHub CLI token".to_string(), t))
        .into_iter()
        .collect();
    let loaded = guestpass_tools::secrets::SecretValues::load(
        &tools.project_root,
        &tools.home,
        std::env::vars(),
        held,
    );
    tools.secrets = Arc::new(loaded.values);
    let shared = match (fetched, policy) {
        (Some((source, _)), Some(policy)) => {
            let shown = Shown {
                reports: &reports,
                workflow_lines: &workflow_lines,
                releases: &releases,
                setup: setup.as_deref().map_err(String::as_str),
                repo_facts: facts.as_deref(),
                tools: &tools,
                secret_notes: &loaded.notes,
                only_guestpass: gate.shown.values().all(|c| c.only_guestpass()),
                demo: false,
                local: None,
            };
            match from_policy(
                policy,
                source,
                &tools.project_root,
                shown,
                &args,
                &input,
                reporter.as_ref(),
            )
            .await
            {
                Ok(shared) => shared,
                Err(e) if e.is::<PreviewEnded>() => {
                    eprintln!("\n{}", crate::share::wrap(PREVIEW_ENDED, "", ""));
                    return Ok(());
                }
                Err(e) => {
                    if let Some(endpoint) = &endpoint {
                        close(endpoint).await;
                    }
                    return Err(e);
                }
            }
        }
        _ => {
            for report in &reports {
                eprintln!("\n{report}");
            }
            eprintln!("On this machine: {}.", tools.isolation.describe());
            hand_picked(&args, &tools.project_root, &repo.full_name)?
        }
    };
    let Some(endpoint) = endpoint else {
        anyhow::bail!("no endpoint was opened");
    };
    let Shared {
        manifest,
        approved,
        pass_ttl,
        step_ups,
    } = shared;
    let verifier = GithubVerifier {
        cache,
        expected: repo.expected(workflows.clone(), actor_id),
        workflows: Some(gate),
    };
    let reviewer = Arc::new(TerminalReviewer {
        repository: Default::default(),
        sharer: reporter.as_ref().map(|r| r.login.clone()),
        input: input.clone(),
        tools: tools.clone(),
        notify: crate::notify::Notifier::new(
            !args.no_notify,
            &repo.full_name,
            reporter.as_ref().map(|r| r.issue.number),
        ),
        answer: Default::default(),
        claim: tokio::sync::Notify::new(),
        demo: false,
        local: None,
    });
    let daemon = Daemon::new(
        endpoint.secret_key(),
        manifest,
        Arc::new(verifier),
        Arc::new(tools.clone()),
        reviewer.clone(),
        DaemonConfig {
            approved,
            pass_ttl,
            claim_window: CLAIM_WINDOW,
            handshake_timeout: Duration::from_secs(10),
        },
    )?;
    if let Some(step_ups) = step_ups {
        daemon.take_requests(step_ups);
    }
    // To end a claimed session cleanly, with its record so far.
    let stopper = daemon.clone();

    let ticket = Ticket {
        endpoint_id: *endpoint.id().as_bytes(),
        relay_hint: N0_RELAYS.into(),
        claim_secret: None,
    };
    match &reporter {
        Some(r) => crate::share::hand_over(&ticket, r, &client).await?,
        None => {
            println!("{ticket}");
            eprintln!(
                "\nPost the line above as a comment on the issue. The repository's triage bot \
                 uses it to reach only the items you approved here."
            );
            let who = match (&args.actor, actor_id) {
                (Some(login), Some(id)) => format!("started by {login} ({id})"),
                _ => "started by anyone".into(),
            };
            eprintln!(
                "Waiting up to {} minutes for {} (repository {}, owner {}), workflow {}, {who}.",
                CLAIM_WINDOW.as_secs() / 60,
                repo.full_name,
                repo.id,
                repo.owner_id,
                workflows.join(" or "),
            );
        }
    }

    let (tx, mut outcomes) = tokio::sync::mpsc::unbounded_channel();
    let ep = endpoint.clone();
    // Each connection's session, so ending can stop them all: dropping a
    // session drops its running call, which kills its process group.
    let sessions: Arc<tokio::sync::Mutex<JoinSet<()>>> = Default::default();
    let accepting = sessions.clone();
    let accept = tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let (daemon, tx) = (daemon.clone(), tx.clone());
            accepting.lock().await.spawn(async move {
                let result = match incoming.await {
                    Ok(conn) => daemon.handle(conn).await,
                    Err(e) => Err(SessionError::Connection(e.to_string())),
                };
                let _ = tx.send(result);
            });
        }
    });

    // The terminal closing (SIGHUP) and SIGTERM end the session as Ctrl-C
    // does, instead of killing guestpass before it can stop the bot's runs.
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminated = signal(SignalKind::terminate())?;
    let mut hung_up = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    let interrupted = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => anyhow::anyhow!("stopped"),
            _ = terminated.recv() => anyhow::anyhow!("stopped (SIGTERM)"),
            _ = hung_up.recv() => anyhow::anyhow!("stopped: the terminal closed"),
            _ = quit.recv() => anyhow::anyhow!("stopped (SIGQUIT)"),
        }
    };
    let waiting = Waiting {
        claim_window: CLAIM_WINDOW,
        session_limit: pass_ttl + REVIEW_WAIT + Duration::from_secs(30),
        keep_waiting: args.keep_waiting,
        issue: reporter
            .as_ref()
            .map(|r| (r.repo.full_name.clone(), r.issue.number)),
    };
    let (result, ending) = wait_for_session(
        &stopper,
        &mut outcomes,
        &reviewer.claim,
        &|| reviewer.answer(),
        &project_root,
        endpoint.id().as_bytes(),
        &waiting,
        interrupted,
    )
    .await;
    // Nothing more may connect, and nothing the bot started may outlive
    // the session, however it ended.
    accept.abort();
    stop_sessions(&sessions).await;
    close(&endpoint).await;
    print_ending(
        ending.as_ref(),
        endpoint.is_closed(),
        DataDestination::Workflow,
    );
    result
}

/// How long the sharer's side waits, and what for.
struct Waiting {
    /// For the bot to claim the pass.
    claim_window: Duration,
    /// Then for its session to end: the pass's time to live and the
    /// review's wait.
    session_limit: Duration,
    /// Accept more sessions after one ends (`--keep-waiting`).
    keep_waiting: bool,
    /// The issue the pass answers, where the bot posts.
    issue: Option<(String, u64)>,
}

/// Waits for the bot to claim the pass and for its session to end, however
/// it does: the bot finishes, the connection fails, time runs out, or the
/// sharer stops it (`interrupted`, such as Ctrl-C). Once the pass is
/// claimed, every way out saves a receipt of what was sent, or says why
/// none was saved.
#[allow(clippy::too_many_arguments)]
async fn wait_for_session(
    daemon: &Daemon,
    outcomes: &mut tokio::sync::mpsc::UnboundedReceiver<Result<Outcome, SessionError>>,
    claim: &tokio::sync::Notify,
    answered: &dyn Fn() -> Option<Answer>,
    project_root: &std::path::Path,
    sharer: &[u8; 32],
    waiting: &Waiting,
    interrupted: impl std::future::Future<Output = anyhow::Error>,
) -> (anyhow::Result<()>, Option<Ending>) {
    let on_issue = waiting.issue.is_some();
    let ended = |outcome: &Outcome| Ending {
        // The daemon keeps the answer only once it was sent, so without it
        // the bot never learned of the sharer's answer.
        decision: match (&outcome.review, answered()) {
            (
                review,
                Some(Answer {
                    saved: Some(path), ..
                }),
            ) => Ended::Saved {
                path,
                sent: review.is_some(),
            },
            (Some(review), _) if review.decision == Decision::Post => Ended::Posted,
            (Some(_), _) => Ended::Declined,
            (None, Some(answer)) => Ended::Unsent(answer.decision),
            (None, None) => Ended::Unreviewed,
        },
        used: Some(used_summary(&outcome.record)),
        receipt: crate::proof::save(project_root, sharer, outcome),
        on_issue,
    };
    tokio::pin!(interrupted);
    // The claim window, until the bot connects; then the session's own
    // limits: the pass's time to live and the review's wait.
    let deadline = tokio::time::sleep(waiting.claim_window);
    tokio::pin!(deadline);
    let mut claimed = false;
    let mut timed_out = false;
    let mut refused = 0u32;
    let mut ending: Option<Ending> = None;
    let result = loop {
        tokio::select! {
            () = claim.notified(), if !claimed => {
                claimed = true;
                deadline
                    .as_mut()
                    .reset(tokio::time::Instant::now() + waiting.session_limit);
            }
            Some(result) = outcomes.recv() => match result {
                Ok(outcome) => {
                    ending = Some(ended(&outcome));
                    if !waiting.keep_waiting {
                        break match &outcome.interrupted {
                            None => Ok(()),
                            Some(e) => Err(anyhow::anyhow!(
                                "{}",
                                crate::share::one_line(
                                    &format!("the session with the bot ended early: {e}"),
                                    300
                                )
                            )),
                        };
                    }
                }
                Err(e) => {
                    refused += 1;
                    // Tickets are public: a refused connection may be anyone,
                    // so what it sent is never shown, and only the first few
                    // are reported at all.
                    match refused {
                        n if n <= SHOWN_REFUSALS => eprintln!(
                            "{}",
                            match &e {
                                SessionError::Unverified(_) =>
                                    "A connection that was not your bot was refused.".to_string(),
                                e => crate::share::one_line(&format!("Connection refused or failed: {e}"), 300),
                            }
                        ),
                        n if n == SHOWN_REFUSALS + 1 => {
                            eprintln!("More connections were refused; they are not shown.")
                        }
                        _ => {}
                    }
                    if !claimed && daemon.refusing() {
                        break Err(anyhow::anyhow!(
                            "{} connections that were not your bot were refused, so this pass \
                             accepts no more and nothing was shared. Someone may be dialing \
                             tickets on purpose; to try again, run guestpass share again.",
                            guestpass_session::daemon::MAX_FAILED_HANDSHAKES
                        ));
                    }
                }
            },
            _ = &mut deadline => break match (waiting.keep_waiting, &waiting.issue) {
                (true, _) => Ok(()),
                // Said once the receipt is saved, or known not to be.
                (false, _) if claimed => {
                    timed_out = true;
                    Ok(())
                }
                (false, Some((repo, issue))) => Err(anyhow::anyhow!(
                    "the bot did not connect within {} minutes, so nothing was shared. \
                     The issue may have a note from the bot saying why; to try again, run \
                     `guestpass share {repo}#{issue}`",
                    waiting.claim_window.as_secs() / 60,
                )),
                (false, None) => Err(anyhow::anyhow!("no bot claimed the pass in time")),
            },
            e = &mut interrupted => break Err(e),
        }
    };
    // A claimed session still running ends with its record so far, so the
    // sharer keeps a receipt of what was sent.
    if claimed && ending.is_none() {
        daemon.stop();
        let stopped = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(result) = outcomes.recv().await {
                if let Ok(outcome) = result {
                    return Some(outcome);
                }
            }
            None
        })
        .await;
        ending = Some(match stopped {
            Ok(Some(outcome)) => ended(&outcome),
            _ => Ending {
                decision: Ended::Unreviewed,
                used: None,
                receipt: Err(anyhow::anyhow!("the session did not stop in time")),
                on_issue,
            },
        });
    }
    let result = match (result, &ending) {
        (
            Ok(()),
            Some(Ending {
                decision: Ended::Unreviewed,
                receipt,
                ..
            }),
        ) if timed_out => Err(anyhow::anyhow!(
            "the session reached its time limit before you reviewed a diagnosis, so nothing \
             will be posted{}",
            match receipt {
                Ok(_) => "; what the bot was sent is in the receipt",
                Err(_) => "",
            }
        )),
        (result, _) => result,
    };
    (result, ending)
}

async fn mcp(args: ClaimArgs) -> anyhow::Result<()> {
    let (endpoint, session) = claim_ticket(&args.text, args.show_claims).await?;
    let served = guestpass_mcp::serve(session, rmcp::transport::stdio()).await;
    close(&endpoint).await;
    served.map_err(|e| anyhow::anyhow!("MCP server failed: {e}"))?;
    eprintln!("The agent disconnected; the session has ended.");
    Ok(())
}

async fn claim(args: ClaimArgs) -> anyhow::Result<()> {
    let (endpoint, session) = claim_ticket(&args.text, args.show_claims).await?;
    let items: Vec<(u32, &'static str)> = session
        .manifest
        .items
        .iter()
        .map(|item| (item.id, item.target.tool().name()))
        .collect();
    for (id, tool) in items {
        match session.call_item(id).await {
            Ok(called) => match called.output {
                Ok(output) => println!(
                    "  allowed  {tool} item {id}:\n{}",
                    serde_json::to_string_pretty(&output).unwrap_or_default()
                ),
                Err(e) => println!("  failed   {tool} item {id}: {e}"),
            },
            Err(reason) => println!("  denied   {tool} item {id}: {reason}"),
        }
    }
    session.finish().await;
    close(&endpoint).await;
    Ok(())
}

/// A `run` item for `argv`, its binary pinned by its current hash.
/// What a share offers: the manifest, the items approved in it, and who
/// may claim it for how long.
struct Shared {
    manifest: Manifest,
    approved: BTreeSet<u32>,
    pass_ttl: Duration,
    /// Set when the bot may ask for single items (policy mode).
    step_ups: Option<Arc<dyn StepUps>>,
}

/// Checks a bot's request for one more item against the ceiling, the
/// published policy and what the sharer removed (§8.4).
struct PolicyStepUps {
    policy: Policy,
    source: String,
    project: std::path::PathBuf,
    path: Option<String>,
    left_out: LeftOut,
    /// The sharer's never-share list, which refuses before the policy.
    never: Option<Arc<crate::never_share::NeverShare>>,
}

/// What the sharer removed on the share screen, refused even where a
/// selector describes it (§8.4).
struct LeftOut {
    /// Each removed item, the file or directory it was at share time, and
    /// where a listing or command led, so another spelling of it
    /// (`Vite.config.ts` on a case-insensitive file system, a symlinked
    /// directory, a hard link) is refused too, even once recreated.
    removed: Vec<(Target, Option<FileId>, Option<Lead>)>,
    /// What was shared, which the daemon answers with its number.
    kept: Vec<Target>,
}

impl LeftOut {
    fn new(narrowing: &Narrowing, project: &std::path::Path) -> LeftOut {
        LeftOut {
            removed: narrowing
                .removed()
                .into_iter()
                .map(|t| {
                    let id = identity(project, &t);
                    let lead = leads_to(project, &t);
                    (t, id, lead)
                })
                .collect(),
            kept: narrowing.kept().into_iter().flat_map(|(_, t)| t).collect(),
        }
    }

    /// What becomes of `target` (§8.4). An item the sharer removed is
    /// refused: the same path or command line, the same file or directory
    /// on disk, or a listing or command leading where a removed one did. A
    /// removed file replaced since stays refused by its path; a shared item
    /// is not, even if a removed one is a hard link to it.
    /// `granted`: matched by a grant-tier selector, whose items the sharer
    /// kept or removed on the share screen; an ask-tier one may offer the
    /// same path or command line with other settings, to be asked about.
    fn decide(&self, project: &std::path::Path, target: &Target, granted: bool) -> LeftOutDecision {
        if self.kept.contains(target) {
            return LeftOutDecision::Ask;
        }
        // The same path or command line kept under another selector: what
        // the kept item covers is answered with its number; another depth
        // or other settings stay refused if removed; a file replaced since
        // sharing goes to the sharer (§8.2).
        let kept: Vec<&Target> = self
            .kept
            .iter()
            .filter(|k| same_kind(k, target) && same_subject(k, target))
            .collect();
        if granted && let Some(k) = kept.iter().find(|k| covers(k, target)) {
            return LeftOutDecision::Kept((*k).clone());
        }
        let refused = match kept.is_empty() {
            false => self
                .removed
                .iter()
                .any(|(t, ..)| same_kind(t, target) && same_subject(t, target)),
            true => {
                let id = identity(project, target);
                let lead = leads_to(project, target);
                self.removed.iter().any(|(t, was, led)| {
                    same_subject(t, target)
                        || (was.is_some() && *was == id)
                        || (led.is_some() && *led == lead)
                })
            }
        };
        match refused {
            true => LeftOutDecision::Refuse,
            false => LeftOutDecision::Ask,
        }
    }
}

enum LeftOutDecision {
    /// Not removed: on to the daemon, which answers a shared item with its
    /// number and puts anything else to the sharer.
    Ask,
    /// This shared item answers it.
    Kept(Target),
    Refuse,
}

/// Whether the shared item `kept` gives what `target` asks for: the same
/// file, a listing at least as deep, the same binary.
fn covers(kept: &Target, target: &Target) -> bool {
    match (kept, target) {
        (Target::Read { file_id: a, .. }, Target::Read { file_id: b, .. }) => a == b,
        (Target::List { depth: a, .. }, Target::List { depth: b, .. }) => a >= b,
        (
            Target::Run {
                host_grants: None,
                binary_sha256: a,
                ..
            },
            Target::Run {
                host_grants: None,
                binary_sha256: b,
                ..
            },
        ) => a == b,
        (Target::Stat { .. }, Target::Stat { .. }) => true,
        _ => false,
    }
}

impl StepUps for PolicyStepUps {
    fn propose(&self, request: &ItemRequest) -> Result<Proposal, String> {
        let requested = match request {
            ItemRequest::ReadFile { path } => Requested::Read(path.clone()),
            ItemRequest::Stat { path } => Requested::Stat(path.clone()),
            ItemRequest::ListDir { path, depth } => Requested::List {
                path: path.clone(),
                depth: *depth,
            },
            ItemRequest::Run { argv } => Requested::Run(argv.clone()),
        };
        // Said to the bot without the sharer's patterns.
        let path = match request {
            ItemRequest::ReadFile { path }
            | ItemRequest::Stat { path }
            | ItemRequest::ListDir { path, .. } => Some(path.as_str()),
            ItemRequest::Run { .. } => None,
        };
        // By the path asked for, and where it leads on disk, so a link
        // to a covered file is refused too.
        let resolved = path.and_then(|p| {
            let root = self.project.canonicalize().ok()?;
            let real = self.project.join(p).canonicalize().ok()?;
            Some(
                real.strip_prefix(&root)
                    .ok()?
                    .to_string_lossy()
                    .into_owned(),
            )
        });
        if let Some(never) = &self.never
            && path
                .into_iter()
                .chain(resolved.as_deref())
                .any(|p| never.covers_path(p))
        {
            return Err("the sharer's own never-share list covers this path".into());
        }
        let matched = guestpass_policy::match_request(
            &self.policy,
            &self.project,
            self.path.as_ref(),
            &requested,
        )
        .map_err(|why| {
            why.replace(
                "the published policy",
                &format!("{}'s published policy", self.source),
            )
        })?;
        // Only removed items are refused here: a kept one asked for again
        // gets its number from the daemon, and one created or replaced
        // since sharing is put to the sharer (§8.2).
        let granted = matched
            .selector
            .as_ref()
            .and_then(|name| self.policy.selectors.get(name))
            .is_some_and(|s| s.tier == guestpass_policy::Tier::Grant);
        let target = match self
            .left_out
            .decide(&self.project, &matched.target, granted)
        {
            LeftOutDecision::Ask => matched.target,
            LeftOutDecision::Kept(kept) => kept,
            LeftOutDecision::Refuse => {
                return Err("the sharer left this item out when sharing".into());
            }
        };
        let (selector, source, in_policy) = match matched.selector {
            Some(name) => {
                let reason = self
                    .policy
                    .selectors
                    .get(&name)
                    .and_then(|s| s.reason.as_deref())
                    .map(|r| {
                        format!(
                            " Its maintainers say: \"{}\"",
                            crate::share::one_line(r, 160)
                        )
                    })
                    .unwrap_or_default();
                (
                    name.clone(),
                    format!(
                        "It is in {}'s published policy (selector `{name}`).{reason}",
                        self.source
                    ),
                    true,
                )
            }
            None => (
                "outside".to_string(),
                format!(
                    "This is NOT in {}'s published policy; the policy lets the bot ask anyway.",
                    self.source
                ),
                false,
            ),
        };
        Ok(Proposal {
            selector,
            target,
            effect: matched.effect,
            source,
            in_policy,
        })
    }
}

/// The file or directory an item is about: a read's bound file, a stat's
/// entry (a symlink itself), a listing's directory.
fn identity(project: &std::path::Path, target: &Target) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = match target {
        Target::Read { file_id, .. } => return Some(*file_id),
        Target::Stat { path } => std::fs::symlink_metadata(project.join(path)),
        Target::List { path, .. } => std::fs::metadata(project.join(path)),
        Target::Mcp { .. }
        | Target::EnvInfo
        | Target::Run { .. }
        | Target::Remote { .. }
        | Target::SignIn { .. } => {
            return None;
        }
    };
    meta.ok().map(|m| FileId {
        dev: m.dev(),
        ino: m.ino(),
    })
}

/// Where a listing or a command spelled as a path leads, as the disk
/// spells it: `DIST`, or a symlink to `dist`, leads to `dist` even after
/// `rm -rf dist` recreated it, when its inode no longer matches.
#[derive(Debug, PartialEq)]
enum Lead {
    Dir(std::path::PathBuf),
    Run(std::path::PathBuf, Vec<String>),
}

fn leads_to(project: &std::path::Path, target: &Target) -> Option<Lead> {
    let root = project.canonicalize().ok()?;
    let spelled = |p: std::path::PathBuf| guestpass_tools::spelled(&root, &p.canonicalize().ok()?);
    match target {
        Target::List { path, .. } => spelled(root.join(path)).map(Lead::Dir),
        // A bare name is found on PATH, outside the project.
        Target::Run { argv, .. } if argv[0].contains('/') => {
            spelled(root.join(&argv[0])).map(|bin| Lead::Run(bin, argv[1..].to_vec()))
        }
        _ => None,
    }
}

fn same_kind(a: &Target, b: &Target) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}

/// Whether two items name the same path or command line, whatever their
/// file identity, depth or settings. A command line is also the same with
/// its binary spelled another way (`alias/node_modules/.bin/vite`).
fn same_subject(a: &Target, b: &Target) -> bool {
    fn path(t: &Target) -> Option<&str> {
        match t {
            Target::Read { path, .. } | Target::Stat { path } | Target::List { path, .. } => {
                Some(path)
            }
            Target::Mcp { .. }
            | Target::EnvInfo
            | Target::Run { .. }
            | Target::Remote { .. }
            | Target::SignIn { .. } => None,
        }
    }
    match (a, b) {
        (
            Target::Run {
                argv: x,
                host_grants: None,
                binary_sha256: p,
                ..
            },
            Target::Run {
                argv: y,
                host_grants: None,
                binary_sha256: q,
                ..
            },
        ) => x == y || (p == q && x.get(1..) == y.get(1..)),
        _ => path(a).is_some() && path(a) == path(b),
    }
}

/// Resolves a policy on the project, shows the sharer the result, and lets
/// them remove items or whole selectors before anything is shared (§8.2).
/// Removed items are left out of the manifest, so the bot never sees them.
/// The sharer's next line, typed after the question shown at `shown`.
/// Lines that arrive at once were typed before it (for an earlier question
/// that timed out), so they are dropped rather than taken as its answer.
pub(crate) async fn fresh_line(
    lines: &mut InputLines,
    shown: tokio::time::Instant,
) -> Option<String> {
    loop {
        let line = lines.next_line().await.ok()??;
        if shown.elapsed() >= Duration::from_millis(400) {
            return Some(line);
        }
        eprintln!("  (Ignored input typed before this question.)");
    }
}

/// Saves a diagnosis the sharer keeps to themselves, under the project's
/// `.guestpass/diagnoses/` (never readable by the bot), readable only by
/// its owner.
pub(crate) fn save_diagnosis(
    project: &std::path::Path,
    text: &str,
) -> std::io::Result<std::path::PathBuf> {
    let dir = project.join(".guestpass").join("diagnoses");
    std::fs::create_dir_all(&dir)?;
    crate::proof::exclude_from_git(project)?;
    let path = dir.join(format!("{}.md", guestpass_session::now_unix()));
    crate::proof::write_private(&path, format!("{text}\n").as_bytes())?;
    Ok(path)
}

/// How a session ended, for the ending screen.
enum Ended {
    Posted,
    Declined,
    /// `sent`: the decline was sent to the bot before the session ended.
    Saved {
        path: std::path::PathBuf,
        sent: bool,
    },
    /// The sharer answered, but the session ended before the answer was
    /// sent to the bot.
    Unsent(Decision),
    Unreviewed,
}

/// The sharer's answer to the review as given here, whether or not it
/// reached the bot.
#[derive(Clone)]
struct Answer {
    decision: Decision,
    /// Where they saved the diagnosis privately, if they did.
    saved: Option<std::path::PathBuf>,
}

struct Ending {
    decision: Ended,
    /// What the bot used, in counts, from the session's record.
    used: Option<String>,
    receipt: anyhow::Result<std::path::PathBuf>,
    /// Whether the session answered an issue, where the bot posts.
    on_issue: bool,
}

/// Stops every session: each is aborted, and waited for until dropped, so
/// a call that was running has had its process group killed.
async fn stop_sessions(sessions: &tokio::sync::Mutex<JoinSet<()>>) {
    let mut sessions = sessions.lock().await;
    sessions.abort_all();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
}

/// Processes guestpass started that are still running, by name, besides
/// desktop notifications. `None` when that cannot be checked here.
fn children_left() -> Option<Vec<String>> {
    let out = std::process::Command::new("pgrep")
        .args(["-l", "-P", &std::process::id().to_string()])
        .output()
        .ok()?;
    // pgrep exits 1 when nothing matches, 2 or more on errors.
    if out.status.code().is_none_or(|c| c > 1) {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1).map(String::from))
            .filter(|name| name != "osascript" && name != "notify-send")
            .collect(),
    )
}

/// What the bot used, from the session's record, in counts the sharer
/// can check against the receipt: "The bot read 3 files and ran 2
/// commands (all offline). It asked for 2 more items: you approved 1.
/// 1 call was refused."
fn used_summary(record: &guestpass_session::record::Record) -> String {
    use guestpass_session::record::{CallOutcome, Entry, RunNetwork};
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut online, mut refused, mut asked, mut added) = (0, 0, 0, 0);
    for entry in &record.entries {
        match entry {
            Entry::Call { tool, outcome, .. } => match outcome {
                CallOutcome::Refused { .. } => refused += 1,
                CallOutcome::Answered { network, .. } => {
                    *counts.entry(tool.as_str()).or_default() += 1;
                    online += usize::from(*network == Some(RunNetwork::Online));
                }
                _ => *counts.entry(tool.as_str()).or_default() += 1,
            },
            Entry::Request { added: a, .. } => {
                asked += 1;
                added += usize::from(a.is_some());
            }
        }
    }
    let n = |tool: &str| counts.get(tool).copied().unwrap_or(0);
    let plural = |n: usize, one: &str, many: &str| match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    };
    let mut did: Vec<String> = Vec::new();
    if n("read_file") > 0 {
        did.push(format!("read {}", plural(n("read_file"), "file", "files")));
    }
    if n("list_dir") > 0 {
        did.push(format!(
            "listed {}",
            plural(n("list_dir"), "folder", "folders")
        ));
    }
    if n("stat") > 0 {
        did.push(format!(
            "looked up {}",
            plural(n("stat"), "file's metadata", "files' metadata")
        ));
    }
    if n("run") > 0 {
        did.push(format!(
            "ran {} ({})",
            plural(n("run"), "command", "commands"),
            match online {
                0 => "all offline".to_string(),
                k if k == n("run") => "all with network access".to_string(),
                k => format!("{k} with network access"),
            }
        ));
    }
    if n("env_info") > 0 {
        did.push("read your OS and tool versions".into());
    }
    let mut out = match did.len() {
        0 => "The bot used nothing you shared.".to_string(),
        1 => format!("The bot {}.", did[0]),
        k => format!("The bot {} and {}.", did[..k - 1].join(", "), did[k - 1]),
    };
    if asked > 0 {
        out.push_str(&format!(
            " It asked for {}: you approved {added}.",
            plural(asked, "more item", "more items")
        ));
    }
    if refused > 0 {
        out.push_str(&format!(
            " {} refused.",
            match refused {
                1 => "1 call was".to_string(),
                k => format!("{k} calls were"),
            }
        ));
    }
    out
}

/// The actual destination, independent of whether the session has an issue.
#[derive(Clone, Copy)]
enum DataDestination {
    Workflow,
    LocalDemo,
    /// `guestpass local`: the sharer's own agent.
    LocalAgent,
}

/// What the ending screen says about the sharer's answer and the receipt.
fn ending_lines(ending: &Ending, destination: DataDestination) -> [(bool, String); 3] {
    // What the bot posts is the bot's to do, so only the reporter's
    // own answer is marked as checked.
    let after = match ending.on_issue {
        true => {
            " The bot posts only a one-line note on the issue that you chose not to \
                 share the findings, and the maintainers' request ends: another session \
                 needs them to ask again."
        }
        false => "",
    };
    let unanswered = match ending.on_issue {
        true => " The bot posts only a short note on the issue, with no diagnosis.",
        false => "",
    };
    let decision = match &ending.decision {
        Ended::Posted if matches!(destination, DataDestination::LocalDemo) => (
            true,
            "You approved the demo's local comment preview; nothing was posted.".into(),
        ),
        Ended::Posted if matches!(destination, DataDestination::LocalAgent) => (
            true,
            "You approved the diagnosis, with the passages you kept; guestpass asks before \
             posting it."
                .into(),
        ),
        Ended::Posted => (
            true,
            "You approved the diagnosis for posting, with the passages you kept.".into(),
        ),
        Ended::Declined => (false, format!("You declined the diagnosis.{after}")),
        Ended::Saved { path, sent: true } => (
            false,
            format!(
                "You saved the diagnosis privately to {}.{after}",
                path.display()
            ),
        ),
        // The bot then posts the note for how its job ended (not reviewed,
        // the reporter left, its agent failed, ...), not the decline's.
        Ended::Saved { path, sent: false } => (
            false,
            format!(
                "You saved the diagnosis privately to {}, but the session ended before your \
                 answer was sent to the bot, so no diagnosis is sent.{unanswered}",
                path.display()
            ),
        ),
        Ended::Unsent(decision) => (
            false,
            format!(
                "You {}, but the session ended before your answer was sent to the bot, so no \
                 diagnosis is sent.{unanswered}",
                match decision {
                    Decision::Post => "approved the diagnosis for posting",
                    Decision::Decline => "declined the diagnosis",
                }
            ),
        ),
        Ended::Unreviewed => (
            false,
            format!("The session ended without your review, so no diagnosis is sent.{unanswered}"),
        ),
    };
    let receipt = match (&ending.receipt, destination) {
        (Ok(path), DataDestination::LocalAgent) => (
            true,
            format!(
                "Receipt saved: {}. Your agent's identity was made on this machine, so the \
                 receipt cannot verify as a GitHub session.",
                path.display()
            ),
        ),
        (Ok(path), DataDestination::LocalDemo) => (
            true,
            format!(
                "Demo receipt saved: {}. Its identity is synthetic; it cannot verify as a real \
                 GitHub session.",
                path.display()
            ),
        ),
        (Ok(path), DataDestination::Workflow) => (
            true,
            format!(
                "Receipt saved: {} (check it with `guestpass verify <file>`).",
                path.display()
            ),
        ),
        (Err(e), _) => (false, format!("The receipt could not be saved: {e}.")),
    };
    let stays = match destination {
        DataDestination::Workflow => SENT_STAYS,
        DataDestination::LocalDemo => {
            "What the demo bot read stayed in this process; nothing left this machine. \
             Removing the sample removes its receipt and other demo files."
        }
        DataDestination::LocalAgent => {
            "What your agent read went to its model provider under your account, and stays \
             there as its terms say; none of it went to the repository's maintainers."
        }
    };
    [decision, receipt, (false, stays.into())]
}

/// The ending screen. Each ✓ line states something checked here; what
/// could not be checked is said plainly.
fn print_ending(ending: Option<&Ending>, closed: bool, destination: DataDestination) {
    let mut lines: Vec<(bool, String)> = Vec::new();
    lines.push(match (closed, ending.is_some()) {
        (true, true) => (
            true,
            format!(
                "{} can no longer connect: this machine's endpoint is closed, and the pass was \
                 claimed once, so no other connection was accepted.",
                match destination {
                    DataDestination::LocalAgent => "Your agent",
                    _ => "The bot",
                }
            ),
        ),
        (true, false) => (
            true,
            "Nothing can connect: this machine's endpoint is closed.".into(),
        ),
        (false, _) => (false, "The endpoint is still closing.".into()),
    });
    // guestpass kills each run's process group and sees its own children;
    // a process a command moved out of its group (a daemon it started) is
    // outside both, so this is said, not checked.
    lines.push(match children_left() {
        Some(left) if left.is_empty() => (
            false,
            "Every command the bot started was stopped with its process group, and guestpass \
             has no processes left. A background process a command detached on its own would \
             not be tracked."
                .into(),
        ),
        Some(left) => (
            false,
            format!("Still running after the session: {}.", left.join(", ")),
        ),
        None => (
            false,
            "Commands the bot started were stopped when the session ended.".into(),
        ),
    });
    if let Some(ending) = ending {
        if let Some(used) = &ending.used {
            let used = match destination {
                DataDestination::LocalAgent => used.replacen("The bot", "Your agent", 1),
                _ => used.clone(),
            };
            lines.push((true, used));
        }
        lines.extend(ending_lines(ending, destination));
    }
    eprintln!("\nSession ended");
    for (checked, line) in lines {
        let first = if checked { "  ✓ " } else { "    " };
        eprintln!("{}", crate::share::wrap(&line, first, "    "));
    }
}

/// One answer on the share screen.
#[derive(Debug, PartialEq, Eq)]
enum ShareAnswer<'a> {
    Share,
    Cancel,
    /// `v 3`: show item 3 as the bot would be sent it.
    Preview(usize),
    /// A preview asked for in a form other than one item number.
    PreviewHelp,
    /// Numbers, ranges or selector names to remove or restore.
    Narrow(&'a str),
}

/// Reads an answer. A line whose first word is `v` or `v` and digits is a
/// preview, never a change to what is shared, unless a selector has that
/// name: a selector's name keeps its meaning. Other words, such as a
/// mistyped selector name, are narrowing's to accept or report as ignored.
fn share_answer<'a>(
    line: Option<&'a str>,
    narrowing: &crate::narrow::Narrowing,
) -> ShareAnswer<'a> {
    let words = match line.map(str::trim) {
        None | Some("q") => return ShareAnswer::Cancel,
        Some("") => return ShareAnswer::Share,
        Some(words) => words,
    };
    // Words as narrowing splits them, so `v2,3` names selector `v2` when
    // there is one.
    let first = words
        .split([' ', ','])
        .find(|w| !w.is_empty())
        .unwrap_or_default();
    let digits = match first.strip_prefix(['v', 'V']) {
        Some(digits)
            if digits.bytes().all(|b| b.is_ascii_digit()) && !narrowing.has_selector(first) =>
        {
            digits
        }
        _ => return ShareAnswer::Narrow(words),
    };
    // One number: in the same word (`v3`) or as the only other word.
    let after =
        words[words.find(first).unwrap_or_default() + first.len()..].trim_matches([' ', ',']);
    let number = match (digits.is_empty(), after.is_empty()) {
        (false, true) => digits,
        (true, false) => after,
        _ => return ShareAnswer::PreviewHelp,
    };
    match number.parse() {
        Ok(n) => ShareAnswer::Preview(n),
        Err(_) => ShareAnswer::PreviewHelp,
    }
}

/// Item `n` as the bot would be sent it if it used it: the same tool,
/// redaction and cuts as a call. Nothing is sent, and nothing is run:
/// commands run only if the bot uses them.
async fn preview(
    narrowing: &crate::narrow::Narrowing,
    n: usize,
    tools: &guestpass_tools::RunContext,
) -> String {
    let Some(target) = narrowing.target(n) else {
        return format!(
            "There is no item {n}: the items are numbered 1 to {}.",
            narrowing.total()
        );
    };
    match target {
        Target::Run { .. } => {
            return format!(
                "[{n}] is a command. Its output exists only once it runs, and it runs only if \
                 the bot uses it, so it cannot be shown now. What it prints is sent with the \
                 same redaction as files."
            );
        }
        Target::Read { path, file_id, .. }
            if !still_the_file(&tools.project_root, path, file_id) =>
        {
            let what = match tools.project_root.join(path).symlink_metadata() {
                Ok(_) => {
                    "has been replaced since this list was made (an editor saving it can do \
                          that)"
                }
                Err(_) => "is no longer there",
            };
            return format!(
                "[{n}] {} {what}, so the bot could not read it either. Enter q, then run the same \
                 command again to list the project as it is now.",
                terminal_safe(path).0
            );
        }
        _ => {}
    }
    let shown = match guestpass_session::Executor::execute(tools, target).await {
        Ok(output) => output,
        Err(e) => return format!("[{n}] cannot be read now: {}", terminal_safe(&e).0),
    };
    let framed = |text: &str| {
        text.lines()
            .map(|l| format!("  │ {l}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let body = match &shown {
        guestpass_tools::ToolOutput::Read {
            text: Some(text),
            size,
            truncated,
            redactions,
        } => {
            // Line endings are the file's own; shown as plain line breaks.
            let crlf = text.contains("\r\n");
            let (safe, marked) = terminal_safe(&text.replace("\r\n", "\n"));
            let mut notes = vec![format!("{size} bytes"), format!("{redactions} redacted")];
            if *truncated {
                notes.push("cut to its first part".into());
            }
            if crlf {
                notes.push("Windows line endings, shown as plain line breaks".into());
            }
            if marked > 0 {
                notes.push(format!(
                    "{marked} control or invisible character{} shown as ?, sent as they are",
                    if marked == 1 { "" } else { "s" }
                ));
            }
            format!("{}:\n{}", notes.join(", "), framed(&safe))
        }
        // The JSON the bot receives, with every control or invisible
        // character written as a JSON escape: the same text, safe to show.
        other => format!(
            "as JSON:\n{}",
            framed(
                &serde_json::to_string_pretty(other)
                    .unwrap_or_default()
                    .chars()
                    .map(|c| match invisible(c) {
                        true => c
                            .encode_utf16(&mut [0; 2])
                            .iter()
                            .map(|unit| format!("\\u{unit:04x}"))
                            .collect(),
                        false => c.to_string(),
                    })
                    .collect::<String>()
            )
        ),
    };
    format!(
        "[{n}] as the bot would be sent it if it used it (nothing has been sent; it is read again \
         if the bot uses it), {body}"
    )
}

/// Whether `path` is still the file a read item was listed for: the same
/// device and inode, not a symlink, as a call checks.
fn still_the_file(project: &std::path::Path, path: &str, file_id: &FileId) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(project.join(path)).is_ok_and(|m| {
        !m.file_type().is_symlink()
            && FileId {
                dev: m.dev(),
                ino: m.ino(),
            } == *file_id
    })
}

/// Control, bidi and zero-width characters, the soft hyphen and Unicode
/// tags: what a terminal acts on, or shows as nothing.
fn invisible(c: char) -> bool {
    guestpass_manifest::is_hidden(c)
        || matches!(c, '\u{00ad}' | '\u{2060}'..='\u{2064}' | '\u{e0000}'..='\u{e007f}')
}

/// Text for the terminal, and how many characters it changed: control,
/// bidi and zero-width characters other than line breaks and tabs shown
/// as `?`. What is sent is not changed.
fn terminal_safe(text: &str) -> (String, usize) {
    let mut marked = 0;
    let safe = text
        .chars()
        .map(|c| match invisible(c) {
            true => {
                marked += 1;
                '?'
            }
            false => c,
        })
        .collect();
    (safe, marked)
}

/// The closing screen's reminder: a receipt is a copy, not the only one.
const SENT_STAYS: &str = "What the bot read went to its GitHub Actions run and its model as it \
                          read it; deleting the receipt or this project does not take that back.";

/// Said when a share starts with `--preview`.
const PREVIEW_STARTS: &str = "Preview: this shows what guestpass share would ask you to share. \
                              Nothing connects to this machine, nothing runs and no ticket is \
                              posted.";

/// How the share screen ends in a preview: before any manifest is made.
#[derive(Debug)]
struct PreviewEnded;

impl std::fmt::Display for PreviewEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("preview ended")
    }
}

impl std::error::Error for PreviewEnded {}

/// Said when a preview ends, however the screen was left.
const PREVIEW_ENDED: &str = "Preview ended: nothing was shared and nothing was posted. To \
                             share, run the same command without --preview.";

/// Said next to bot-written text that asks the reader to act.
const NEVER_ASK_HERE: &str = "guestpass never asks you to enter a password, token or one-time \
                              code, sign in, install or download anything, paste from your \
                              clipboard or run a command yourself: answer here only with the \
                              keys shown.";

/// What the share screen shows before the items: the bot's workflow and
/// how this machine runs commands.
struct Shown<'a> {
    reports: &'a [String],
    /// Each workflow in one line, for the summary.
    workflow_lines: &'a [String],
    /// The bot's guestpass releases.
    releases: &'a [String],
    /// The setup check, in one line, or why it could not be read.
    setup: Result<&'a str, &'a str>,
    /// Facts about the repository from GitHub.
    repo_facts: Option<&'a str>,
    tools: &'a guestpass_tools::RunContext,
    /// Secret sources that could not be read.
    secret_notes: &'a [String],
    /// Whether every checked workflow's connecting jobs run only guestpass.
    only_guestpass: bool,
    /// `guestpass demo`: the bot is in this process, so what it reads goes
    /// nowhere else.
    demo: bool,
    /// `guestpass local`: the agent is the sharer's own, named here, and
    /// what it reads goes to its model provider under their account.
    local: Option<String>,
}

async fn from_policy(
    policy: Policy,
    source: PolicyRef,
    project: &std::path::Path,
    shown: Shown<'_>,
    args: &ShareArgs,
    input: &Input,
    reporter: Option<&Reporter>,
) -> anyhow::Result<Shared> {
    let header = match source.commit.as_str() {
        "local" => format!("the policy in {}", source.source),
        commit => format!(
            "{}'s published policy at {}",
            source.source,
            &commit[..commit.len().min(7)]
        ),
    };
    let path = std::env::var("PATH").ok();
    let resolution = guestpass_policy::resolve(&policy, project, path.as_ref())?;
    if resolution.groups.is_empty() {
        anyhow::bail!(
            "{} offers nothing to share up front in {}{}. Run guestpass share in the project \
             the issue is about (or pass --project).",
            policy.display_name,
            project.display(),
            match resolution.ask.is_empty() {
                true => "",
                false => " (it only asks for items one at a time)",
            }
        );
    }
    let scripts = guestpass_policy::project_scripts(project);
    // Grouped by what the items can do; the manifest keeps this order, so
    // the numbers shown are the bot's.
    let mut narrowing = Narrowing::new(crate::approval::by_purpose(
        resolution.groups.clone(),
        &scripts,
    ));
    for selector in &args.without {
        if !narrowing.without(selector) {
            anyhow::bail!("the policy offers no selector `{selector}` on this project");
        }
    }
    let never = shown.tools.never.clone();
    let never_removed = never.as_ref().map_or(0, |never| {
        narrowing.lock(|t| crate::never_share::covers(never, t))
    });
    let pass_ttl = policy
        .ttl_seconds
        .map_or(CLAIM_WINDOW, |s| Duration::from_secs(u64::from(s)));
    if args.preview {
        eprintln!("\n{}", crate::share::wrap(PREVIEW_STARTS, "", ""));
    }
    if let Some(reporter) = reporter {
        let checked = crate::share::Checked {
            workflows: shown.workflow_lines,
            releases: shown.releases,
            setup: shown.setup,
            repo_facts: shown.repo_facts,
            only_guestpass: shown.only_guestpass,
            policy: &source,
            isolation: shown.tools.isolation.describe(),
            pass_ttl,
        };
        crate::share::explain(&policy, reporter, &checked);
    }
    for report in shown.reports {
        eprintln!("\n{report}");
    }
    let isolation = shown.tools.isolation;
    eprintln!("\nOn this machine: {}.", isolation.describe());
    let secrets = &shown.tools.secrets;
    if !secrets.is_empty() {
        let sources: Vec<String> = secrets
            .sources()
            .into_iter()
            .map(|(source, n)| match source.as_str() {
                "environment" => format!("{n} in the environment"),
                "held" => "your GitHub CLI token".to_string(),
                _ => source,
            })
            .collect();
        let weak = match isolation.protects_project_secrets() && isolation.protects_home_secrets() {
            true => "",
            false => {
                " On this machine commands can read those files, so this is what keeps \
                      their values out of command output."
            }
        };
        eprintln!(
            "{}",
            crate::share::wrap(
                &format!(
                    "guestpass found {} secret values on this machine ({}). Wherever one appears \
                     in a file or command output, it is replaced with [redacted] before it is \
                     sent; they are never shown or sent.{weak}",
                    secrets.len(),
                    sources.join(", ")
                ),
                "",
                ""
            )
        );
    }
    for note in shown.secret_notes {
        eprintln!("Note: {note}.");
    }
    if let Some(never) = &never {
        eprintln!(
            "\n{}",
            crate::share::wrap(
                &format!(
                    "Your never-share list ({}) {}. {} it during the session is refused \
                     without asking you, and listings leave it out.{}",
                    never.file.display(),
                    match never_removed {
                        0 => "covers none of these items".to_string(),
                        1 => "removed 1 item; it cannot be restored here".to_string(),
                        n => format!("removed {n} items; they cannot be restored here"),
                    },
                    match &shown.local {
                        Some(_) => "Your agent asking for anything in",
                        None => "The bot asking for anything in",
                    },
                    match isolation.protects_project_secrets() {
                        true =>
                            " Commands cannot read it either: the sandbox hides it as it \
                                 hides secrets.",
                        false =>
                            " This machine cannot hide files inside the project from \
                                  commands, so commands can still read it: remove any that \
                                  could print those files.",
                    }
                ),
                "",
                ""
            )
        );
    }
    let warnings = before_list(isolation, &resolution, project, reporter, args.yes);
    if !warnings.is_empty() {
        eprintln!("\nBefore you share:");
        for warning in &warnings {
            eprintln!(
                "{}",
                crate::share::wrap(&format!("! {warning}"), "  ", "    ")
            );
        }
    }
    let sizes = resolution
        .groups
        .iter()
        .flat_map(|(_, targets)| targets)
        .filter_map(|t| match t {
            Target::Read { path, .. } => std::fs::metadata(project.join(path))
                .ok()
                .map(|m| (path.clone(), m.len())),
            _ => None,
        })
        .collect();
    // Which offered files would lose something to redaction, without
    // saying what.
    let sensitive = resolution
        .groups
        .iter()
        .flat_map(|(_, targets)| targets)
        .filter_map(|t| match t {
            Target::Read { path, .. } => {
                guestpass_tools::secret_risk(shown.tools, t).map(|why| (path.clone(), why))
            }
            _ => None,
        })
        .collect();
    let screen = crate::approval::Screen {
        policy: &policy,
        source: &source.source,
        resolution: &resolution,
        isolation: Some(isolation),
        scripts,
        sizes,
        sensitive,
        known_values: !shown.tools.secrets.is_empty(),
        only_guestpass: Some(shown.only_guestpass),
    };
    crate::stderr_reset();
    let quoted = narrowing.groups().any(|(name, _, _)| {
        policy
            .selectors
            .get(name)
            .is_some_and(|s| s.reason.is_some())
    });
    eprintln!(
        "\n{}",
        crate::share::wrap(
            &format!(
                "{} asks to use these {} items from {}, under {header}. {}.{}",
                match &shown.local {
                    Some(_) => "Your agent".to_string(),
                    None => format!(
                        "The bot, {},",
                        crate::share::bot_name(&policy, &source.source)
                    ),
                },
                narrowing.total(),
                project.display(),
                match (shown.demo, &shown.local) {
                    (_, Some(agent)) => format!(
                        "What it reads goes to your own agent ({agent}), and from there to its \
                         model provider under your account; nothing goes to {}'s maintainers \
                         unless you post the diagnosis",
                        source.source
                    ),
                    (true, None) => "What it reads goes only to the demo bot, in this process; \
                                     nothing leaves this machine"
                        .to_string(),
                    (false, None) => format!(
                        "What it reads goes to the bot's GitHub Actions run; {}",
                        crate::share::destination(&policy, shown.only_guestpass)
                    ),
                },
                match quoted {
                    true => format!(
                        " Quoted reasons are {}'s maintainers' words.",
                        source.source
                    ),
                    false => String::new(),
                }
            ),
            "",
            ""
        )
    );
    let mut first = true;
    loop {
        let full = std::mem::take(&mut first);
        screen.render(&narrowing, full || args.yes, &mut std::io::stderr())?;
        if full && !warnings.is_empty() {
            eprintln!(
                "\n  {} {} above, under \"Before you share\".",
                warnings.len(),
                if warnings.len() == 1 {
                    "warning"
                } else {
                    "warnings"
                }
            );
        }
        if args.yes {
            break;
        }
        let enter = match args.preview {
            true => "Enter or q: end the preview (nothing is shared)".to_string(),
            false => format!(
                "Enter: share the {} items not marked -",
                narrowing.kept_count()
            ),
        };
        eprintln!(
            "\n{}",
            crate::share::wrap(
                &format!(
                    "{enter}. Numbers or ranges (such as 3 7-9) or a selector name: remove or \
                     restore. v and a number (such as v 3): see that item as the bot would be \
                     sent it.{}",
                    match args.preview {
                        true => "",
                        false => " q: cancel.",
                    }
                ),
                "",
                ""
            )
        );
        if crate::stderr_failed() {
            anyhow::bail!("cancelled: the share screen could not be shown; nothing was shared");
        }
        // Only an answer typed after this screen counts: an Enter pressed
        // while guestpass was still checking must not share everything.
        let shown_at = tokio::time::Instant::now();
        let asked = study::Asked::now(study::Prompt::ShareScreen);
        let line = {
            let mut lines = input.lock().await;
            fresh_line(&mut lines, shown_at).await
        };
        match share_answer(line.as_deref(), &narrowing) {
            ShareAnswer::Cancel if args.preview => {
                asked.answered(study::Answer::Quit);
                break;
            }
            ShareAnswer::Cancel => {
                asked.answered(match line.is_none() {
                    true => study::Answer::Closed,
                    false => study::Answer::Quit,
                });
                anyhow::bail!("cancelled; nothing was shared. {}", crate::share::OPTIONAL)
            }
            ShareAnswer::Share => {
                asked.answered(study::Answer::Enter);
                break;
            }
            ShareAnswer::Preview(n) => {
                asked.answered(study::Answer::View);
                eprintln!("\n{}", preview(&narrowing, n, shown.tools).await);
            }
            ShareAnswer::PreviewHelp => {
                asked.answered(study::Answer::Other);
                eprintln!(
                    "\nTo see an item, enter v and one item number, such as v 3. Nothing was \
                     changed."
                )
            }
            ShareAnswer::Narrow(words) => {
                let locked = narrowing.locked_in(words);
                let ignored = narrowing.apply(words);
                if let (Some(never), false) = (&never, locked.is_empty()) {
                    eprintln!(
                        "\n{}",
                        crate::share::wrap(
                            &format!(
                                "{} stays removed: your never-share list covers it. To share \
                                 it, edit {} first.",
                                locked
                                    .iter()
                                    .map(|n| format!("[{n}]"))
                                    .collect::<Vec<_>>()
                                    .join(" "),
                                never.file.display()
                            ),
                            "",
                            ""
                        )
                    );
                }
                asked.answered(study::Answer::words(words, ignored.len()));
                if !ignored.is_empty() {
                    eprintln!(
                        "\nIgnored {}: use item numbers 1 to {}, ranges, or selector names.",
                        ignored.join(" "),
                        narrowing.total()
                    );
                }
                eprintln!();
            }
        }
    }
    if args.preview {
        return Err(PreviewEnded.into());
    }
    let kept = narrowing.kept();
    if kept.is_empty() {
        anyhow::bail!("every item is removed, so there is nothing to share");
    }
    let manifest = Manifest::from_groups(source, kept)?;
    if narrowing.any_removed() {
        eprintln!(
            "\nSharing {} items. The bot sees only these, numbered as in the calls below:\n",
            manifest.items.len()
        );
        for item in &manifest.items {
            eprintln!(
                "  [{:>3}] {}",
                item.id,
                crate::policy::describe(&item.target)
            );
        }
    }
    let approved = manifest.items.iter().map(|i| i.id).collect();
    let ttl = pass_ttl;
    let source_name = manifest.policy.source.clone();
    Ok(Shared {
        manifest,
        approved,
        pass_ttl: ttl,
        step_ups: Some(Arc::new(PolicyStepUps {
            policy,
            source: source_name,
            project: project.to_path_buf(),
            path,
            left_out: LeftOut::new(&narrowing, project),
            never,
        })),
    })
}

/// `--no-policy`: environment, layout and the hand-picked items, with a
/// stat of README.md left unapproved to show a denial.
fn hand_picked(args: &ShareArgs, project: &std::path::Path, repo: &str) -> anyhow::Result<Shared> {
    let mut extra = Vec::new();
    for path in &args.reads {
        use std::os::unix::fs::MetadataExt;
        let meta =
            std::fs::metadata(project.join(path)).with_context(|| format!("cannot read {path}"))?;
        extra.push(Target::Read {
            path: path.clone(),
            max_bytes: guestpass_tools::MAX_READ_BYTES,
            file_id: FileId {
                dev: meta.dev(),
                ino: meta.ino(),
            },
        });
    }
    for command in &args.runs {
        let argv: Vec<String> = command.split_whitespace().map(String::from).collect();
        extra.push(run_item(argv, project, 60, Network::Offline)?);
    }
    let extra_ids = 4..4 + u32::try_from(extra.len())?;
    let mut groups = vec![
        ("env".into(), vec![Target::EnvInfo]),
        (
            "layout".into(),
            vec![Target::List {
                path: ".".into(),
                depth: 1,
            }],
        ),
        (
            "readme".into(),
            vec![Target::Stat {
                path: "README.md".into(),
            }],
        ),
    ];
    if !extra.is_empty() {
        groups.push(("approved".into(), extra));
    }
    let manifest = Manifest::from_groups(
        PolicyRef {
            source: repo.to_string(),
            commit: "dev".into(),
        },
        groups,
    )?;
    Ok(Shared {
        manifest,
        approved: BTreeSet::from([1, 2])
            .into_iter()
            .chain(extra_ids)
            .collect(),
        pass_ttl: CLAIM_WINDOW,
        step_ups: None,
    })
}

pub(crate) fn run_item(
    argv: Vec<String>,
    project: &std::path::Path,
    timeout_s: u32,
    network: Network,
) -> anyhow::Result<Target> {
    let path = std::env::var("PATH").ok();
    Ok(guestpass_tools::pin_run(
        argv,
        project,
        path.as_ref(),
        timeout_s,
        network,
        Default::default(),
    )?)
}

async fn sandbox_run(args: SandboxRunArgs) -> anyhow::Result<()> {
    use guestpass_tools::run;
    let mut ctx = tool_context(args.project)?;
    eprintln!("On this machine: {}.", ctx.isolation.describe());
    let project = ctx.project_root.clone();

    // Build the item a share would: the binary pinned by its current hash.
    let argv: Vec<String> = args
        .argv
        .iter()
        .map(|a| {
            a.to_str()
                .map(String::from)
                .context("arguments must be UTF-8")
        })
        .collect::<anyhow::Result<_>>()?;
    let network = match args.online {
        true => Network::Online,
        false => Network::Offline,
    };
    let mut item = run_item(argv, &project, args.timeout, network)?;
    args.grants.attach(&mut item, &mut ctx)?;

    // Ending on Ctrl-C, SIGTERM or the terminal closing drops the run,
    // which kills its process group, rather than leaving it behind.
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminated = signal(SignalKind::terminate())?;
    let mut hung_up = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    let out = tokio::select! {
        out = run(&item, &ctx) => out?,
        _ = tokio::signal::ctrl_c() => bail!("stopped"),
        _ = terminated.recv() => bail!("stopped (SIGTERM)"),
        _ = quit.recv() => bail!("stopped (SIGQUIT)"),
        _ = hung_up.recv() => bail!("stopped: the terminal closed"),
    };
    use std::io::Write;
    if ctx.secrets.is_empty() {
        std::io::stdout().write_all(&out.stdout)?;
        std::io::stderr().write_all(&out.stderr)?;
    } else {
        std::io::stdout().write_all(
            ctx.secrets
                .scrub(&String::from_utf8_lossy(&out.stdout), out.stopped.is_some())
                .text
                .as_bytes(),
        )?;
        std::io::stderr().write_all(
            ctx.secrets
                .scrub(&String::from_utf8_lossy(&out.stderr), out.stopped.is_some())
                .text
                .as_bytes(),
        )?;
    }
    eprintln!("exited with {:?}", out.exit_code);
    if out.exit_code != Some(0) {
        bail!("command failed");
    }
    Ok(())
}

/// Reads the bot's workflow files as they are now and says what they run
/// (§7.1.3). A claim is checked again against what this showed.
async fn check_workflows(
    client: &guestpass_github::Client,
    repo: &api::RepoInfo,
    workflows: &[String],
    token: Option<String>,
) -> anyhow::Result<Workflows> {
    let commit = api::head_commit(client, repo, token.as_deref()).await?;
    let mut shown = BTreeMap::new();
    let mut reports = Vec::new();
    let mut versions = Vec::new();
    // A turned-off workflow starts no run: stop before a ticket is posted
    // when no listed workflow can connect. If GitHub cannot say, go on and
    // say so.
    let mut states = Vec::new();
    for file in workflows {
        let state = api::workflow_state(client, &repo.full_name, file, token.as_deref())
            .await
            .map_err(|e| e.to_string());
        let state = state.as_deref().map_err(String::as_str);
        states.push((
            file.clone(),
            crate::share::WorkflowState::of(&repo.full_name, file, state),
        ));
    }
    reports.extend(crate::share::workflows_running(&states).map_err(anyhow::Error::msg)?);
    let mut running = Vec::new();
    for (file, state) in &states {
        if matches!(state, crate::share::WorkflowState::Off { .. }) {
            continue;
        }
        running.push(file.clone());
        let check = workflow::check(client, &repo.full_name, file, &commit, token.as_deref())
            .await
            .with_context(|| format!("could not read {}'s workflow {file}", repo.full_name))?;
        reports.push(crate::share::workflow_report(
            file,
            &commit,
            &check,
            &repo.full_name,
        ));
        // Stop before a ticket is posted for a bot that would refuse this
        // release; the handshake checks again.
        match workflow::bot_releases(client, &check, token.as_deref()).await {
            Ok(releases) => {
                versions.extend(releases.iter().map(|r| r.version.clone()));
                if let Some(other) = releases
                    .iter()
                    .find(|r| !guestpass_proto::compatible(Some(&r.version), r.wire))
                {
                    anyhow::bail!(
                        "{}'s bot runs guestpass {}, which cannot work with this guestpass ({}). \
                         Nothing was posted. Run the same command with guestpass {}.",
                        repo.full_name,
                        other.version,
                        guestpass_proto::GUESTPASS_VERSION,
                        other.version
                    );
                }
            }
            Err(e) => reports.push(format!(
                "Could not read which guestpass release the bot runs ({e}); the bot checks again \
                 when it connects."
            )),
        }
        shown.insert(file.clone(), check);
    }
    Ok(Workflows {
        gate: WorkflowGate {
            client: client.clone(),
            token,
            shown,
        },
        reports,
        releases: versions,
        commit,
        running,
    })
}

/// The bot's workflows as checked, and what to tell the sharer about them.
struct Workflows {
    gate: WorkflowGate,
    reports: Vec<String>,
    /// The guestpass releases the bot's jobs use, such as `0.1.3`.
    releases: Vec<String>,
    /// The commit the workflows were read at.
    commit: String,
    /// The workflows that can start a run: every one the policy names but
    /// those GitHub says are turned off or deleted.
    running: Vec<String>,
}

/// An endpoint online at a relay, for the ticket.
/// Relay-only: this endpoint has no direct IP transports, so no peer,
/// the bot included, learns this machine's IP addresses (anyone who sees
/// the public ticket can dial it). The relay's operator still sees them.
async fn bind_endpoint() -> anyhow::Result<Endpoint> {
    let endpoint = Endpoint::builder(presets::N0)
        .clear_ip_transports()
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    tokio::time::timeout(Duration::from_secs(20), endpoint.online())
        .await
        .context("could not reach a relay")?;
    Ok(endpoint)
}

/// How many refused connections are reported before the rest go quiet.
const SHOWN_REFUSALS: u32 = 3;

/// The policy's text and where it came from: the repository's published
/// policy at its default branch, or a file being tried.
async fn fetch_policy(
    client: &guestpass_github::Client,
    repo: &api::RepoInfo,
    file: Option<&std::path::Path>,
    token: Option<&str>,
) -> anyhow::Result<(PolicyRef, String)> {
    if let Some(file) = file {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("cannot read {}", file.display()))?;
        let source = PolicyRef {
            source: file.display().to_string(),
            commit: "local".into(),
        };
        return Ok((source, text));
    }
    let (commit, text) =
        api::published_policy(client, repo, POLICY_PATH, MAX_POLICY_BYTES, token).await?;
    let text = text.with_context(|| {
        format!(
            "{} has not set up guestpass: it publishes no {POLICY_PATH}",
            repo.full_name
        )
    })?;
    let source = PolicyRef {
        source: repo.full_name.clone(),
        commit,
    };
    Ok((source, text))
}

/// Parses the policy. One this release cannot read may be written for a
/// newer one: then the bot's release, read from the workflows the policy
/// names, says which guestpass to use.
async fn parse_policy(
    client: &guestpass_github::Client,
    repo: &api::RepoInfo,
    text: &str,
    token: Option<String>,
) -> anyhow::Result<Policy> {
    let error = match Policy::parse(text) {
        Ok(policy) => return Ok(policy),
        Err(e) => e,
    };
    let workflows: Vec<String> = serde_yaml::from_str::<serde_yaml::Value>(text)
        .ok()
        .and_then(|v| v.get("workflows").cloned())
        .and_then(|w| serde_yaml::from_value::<Vec<String>>(w).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|w| {
            (w.ends_with(".yml") || w.ends_with(".yaml"))
                && w.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
        .collect();
    if !workflows.is_empty() {
        // Stops with "use guestpass X" when the bot's release cannot work
        // with this one; a newer bot may also read policy settings this
        // release does not know.
        let checked = check_workflows(client, repo, &workflows, token).await?;
        let ours = version_parts(guestpass_proto::GUESTPASS_VERSION);
        if let Some(newer) = checked.releases.iter().find(|v| version_parts(v) > ours) {
            anyhow::bail!(
                "{}'s policy uses settings from guestpass {newer}, its bot's release; this is \
                 guestpass {}. Nothing was shared. Run the same command with guestpass {newer}.",
                repo.full_name,
                guestpass_proto::GUESTPASS_VERSION
            );
        }
    }
    Err(anyhow::anyhow!(
        "{}'s guestpass policy is not valid for guestpass {} ({error}). Nothing was shared; \
         the repository's maintainers can fix it.",
        repo.full_name,
        guestpass_proto::GUESTPASS_VERSION
    ))
}

/// `0.1.3` as numbers, for comparing releases.
fn version_parts(version: &str) -> Vec<u64> {
    version.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

/// Warnings for the sharer before the items: each a reason the session may
/// fail or reach more than they expect.
fn before_list(
    isolation: guestpass_sandbox::Isolation,
    resolution: &guestpass_policy::Resolution,
    project: &std::path::Path,
    reporter: Option<&Reporter>,
    yes: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(r) = reporter
        && !r.issue.open
    {
        out.push(format!(
            "{}#{} is closed; its bot may not answer.",
            r.repo.full_name, r.issue.number
        ));
    }
    let commands = resolution
        .groups
        .iter()
        .filter(|(_, items)| items.iter().any(|t| matches!(t, Target::Run { .. })))
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>();
    if let Some(caveat) = isolation.caveat()
        && !commands.is_empty()
    {
        out.push(format!(
            "On this machine, {caveat}. To share files only, remove: {}.",
            commands.join(" ")
        ));
    }
    // A daemon or watch-mode warning predicts a failed run.
    out.extend(
        resolution
            .notes
            .iter()
            .filter(|n| n.contains("Watchman") || n.contains("never finish"))
            .cloned(),
    );
    if reporter.is_some() {
        out.extend(crate::share::preflight(project, yes));
    }
    out
}

/// How runs start their sandbox: this binary, as its launcher.
pub(crate) fn sandbox_launcher() -> std::io::Result<guestpass_sandbox::Launcher> {
    Ok(guestpass_sandbox::Launcher {
        program: std::env::current_exe()?,
        prefix: vec![crate::SANDBOX_EXEC.into()],
    })
}

/// How this machine runs tools for a share of `project` (default: the
/// current directory).
pub(crate) fn tool_context(
    project: Option<std::path::PathBuf>,
) -> anyhow::Result<guestpass_tools::RunContext> {
    let launcher = sandbox_launcher()?;
    let isolation = guestpass_sandbox::probe(&launcher)?;
    let project = match project {
        Some(p) => p,
        None => std::env::current_dir()?,
    }
    .canonicalize()?;
    // The project's secret files must be findable before anything is
    // offered: the sandbox hides them and redaction learns their values
    // from this search. A project too large to search stops here rather
    // than share partly protected.
    guestpass_sandbox::scan(&project).map_err(|e| {
        anyhow::anyhow!(
            "guestpass cannot search this project for secret files ({e}), so it could not keep \
             them from the bot. Nothing was shared. Run it in the folder of the package the \
             issue is about (--project)."
        )
    })?;
    let home: std::path::PathBuf = std::env::var_os("HOME").context("HOME is not set")?.into();
    // The sharer's never-share list, read once: every item, request,
    // listing and command of the session goes by it.
    let never = crate::never_share::load(&home)?.map(Arc::new);
    Ok(guestpass_tools::RunContext {
        project_root: project,
        home,
        isolation,
        launcher,
        env: guestpass_tools::run_env(std::env::vars()),
        max_output: guestpass_tools::DEFAULT_MAX_OUTPUT,
        host_grant: None,
        secrets: Default::default(),
        never,
    })
}

/// The sharer's terminal input, read one line at a time by the share
/// screen and later by the review. One reader for both, so neither can
/// buffer away the other's lines.
pub type Input = Arc<tokio::sync::Mutex<InputLines>>;

/// Lines from the terminal, or from a test's pipe.
pub type InputLines =
    tokio::io::Lines<tokio::io::BufReader<Box<dyn tokio::io::AsyncRead + Send + Unpin>>>;

pub fn terminal_input() -> Input {
    let stdin: Box<dyn tokio::io::AsyncRead + Send + Unpin> = Box::new(tokio::io::stdin());
    Arc::new(tokio::sync::Mutex::new(
        tokio::io::BufReader::new(stdin).lines(),
    ))
}

/// Asks on the terminal (§10.7): post the diagnosis as shown, remove
/// passages first, or decline. No answer within the wait posts nothing.
struct TerminalReviewer {
    /// The repository whose bot claimed the pass, named in the review.
    repository: std::sync::Mutex<Option<String>>,
    /// The reporter's login, when only runs started by them may claim.
    sharer: Option<String>,
    input: Input,
    /// To check requested files and the diagnosis for the sharer's values.
    tools: guestpass_tools::RunContext,
    /// Off with `--no-notify`. Only after a verified claim: anyone can
    /// dial a ticket, so a refused connection never notifies.
    notify: Option<crate::notify::Notifier>,
    /// The sharer's answer to the review, once given, even if it never
    /// reaches the bot.
    answer: std::sync::Mutex<Option<Answer>>,
    /// Signalled once a claim is verified: the share's wait then runs on
    /// the session's own time, not the claim window's.
    claim: tokio::sync::Notify,
    /// `guestpass demo`: the bot is a local stand-in, not verified by
    /// GitHub, and says so.
    demo: bool,
    /// `guestpass local`: the agent is the sharer's own, named here, and
    /// nothing is posted unless they post it.
    local: Option<String>,
}

impl TerminalReviewer {
    fn answer(&self) -> Option<Answer> {
        self.answer.lock().ok().and_then(|a| a.clone())
    }

    /// Where each of the sharer's values in `text` came from, found as
    /// written and as a reader sees it (Markdown rendered, invisible
    /// characters dropped), so a value split by emphasis or a zero-width
    /// space is still found.
    fn values_in(&self, text: &str) -> Vec<&str> {
        let secrets = &self.tools.secrets;
        let mut found = secrets.found_in(text);
        found.extend(secrets.found_in(&as_read(text)));
        found.sort_unstable();
        found.dedup();
        found
    }

    /// `text` as shown to the sharer: scrubbed of their values, and as a
    /// reader sees it when only that reveals one.
    fn shown(&self, text: &str) -> String {
        let secrets = &self.tools.secrets;
        let read = as_read(text);
        match secrets.found_in(text).is_empty() && !secrets.found_in(&read).is_empty() {
            true => secrets.scrub(&read, false).text,
            false => secrets.scrub(text, false).text,
        }
    }
}

/// Why a passage looks private, so the review removes it unless the sharer
/// keeps it (spec §10.7 step 2): a path on this machine, the user's name,
/// an email address, an internal host, or a private package scope.
pub(crate) fn private_reason(
    text: &str,
    project: &std::path::Path,
    home: &std::path::Path,
    user: Option<&str>,
    private_scopes: &[String],
) -> Option<&'static str> {
    use regex::Regex;
    use std::sync::OnceLock;
    static PATTERNS: OnceLock<[Regex; 4]> = OnceLock::new();
    let [abs, email, host, ip] = PATTERNS.get_or_init(|| {
        let re = |p: &str| Regex::new(p).unwrap_or_else(|e| panic!("{p}: {e}"));
        [
            re(r#"(?:^|[\s"'`(\[=:])(?:/Users/|/home/|/root/|/private/var/|/var/folders/|[A-Za-z]:\\Users\\)"#),
            re(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"),
            re(r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:internal|local|corp|lan|intranet|home\.arpa)\b"),
            re(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"),
        ]
    });
    let shown = |p: &std::path::Path| p.display().to_string();
    if [shown(project), shown(home)]
        .iter()
        .any(|p| p.len() > 1 && text.contains(p.as_str()))
        || abs.is_match(text)
    {
        return Some("a path on your machine");
    }
    const COMMON: &[&str] = &[
        "admin", "user", "root", "runner", "dev", "test", "node", "app",
    ];
    if let Some(user) = user
        && user.len() >= 3
        && !COMMON.contains(&user.to_ascii_lowercase().as_str())
        && Regex::new(&format!(r"(?i)\b{}\b", regex::escape(user)))
            .is_ok_and(|re| re.is_match(text))
    {
        return Some("your user name");
    }
    if email.find_iter(text).any(|m| {
        !m.as_str().ends_with("@users.noreply.github.com") && !m.as_str().ends_with("example.com")
    }) {
        return Some("an email address");
    }
    if host.is_match(text) || ip.is_match(text) {
        return Some("an internal host name or address");
    }
    if private_scopes
        .iter()
        .any(|scope| text.contains(&format!("{scope}/")))
    {
        return Some("a private package scope");
    }
    None
}

/// Package scopes the project's `.npmrc` sends to a registry of their own,
/// such as `@acme`: their names are often private.
fn private_scopes(project: &std::path::Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(project.join(".npmrc")) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let (key, _) = l.split_once('=')?;
            let scope = key.trim().strip_suffix(":registry")?;
            (scope.starts_with('@') && scope.len() > 1).then(|| scope.to_string())
        })
        .collect()
}

/// The paths and command lines the record names, for warning when a
/// removed passage still appears there.
fn record_targets(record: &guestpass_session::record::Record) -> Vec<String> {
    use guestpass_session::record::{CallOutcome, Entry};
    record
        .entries
        .iter()
        .filter_map(|e| match e {
            Entry::Call {
                outcome:
                    CallOutcome::Answered { target, .. }
                    | CallOutcome::Failed { target, .. }
                    | CallOutcome::Cancelled { target, .. },
                ..
            } => Some(target),
            _ => None,
        })
        .filter_map(|t| {
            let (_, rest) = t.split_once(' ')?;
            let rest = rest.split(" (depth").next().unwrap_or(rest).trim();
            (rest.len() >= 3 && rest != ".").then(|| rest.to_string())
        })
        .collect()
}

/// Markdown text as a reader sees it once rendered: emphasis, escapes and
/// code marks gone, invisible characters dropped.
fn as_read(text: &str) -> String {
    use pulldown_cmark::{Event, Options, Parser, TagEnd};
    let options = Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TABLES
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES;
    let mut out = String::with_capacity(text.len());
    for event in Parser::new_ext(text, options) {
        match event {
            Event::Text(t) | Event::Code(t) | Event::Html(t) | Event::InlineHtml(t) => {
                out.push_str(&t)
            }
            Event::SoftBreak
            | Event::HardBreak
            | Event::End(
                TagEnd::Paragraph
                | TagEnd::Item
                | TagEnd::Heading(_)
                | TagEnd::CodeBlock
                | TagEnd::TableCell,
            ) => out.push('\n'),
            _ => {}
        }
    }
    out.chars().filter(|c| !is_invisible(*c)).collect()
}

/// Characters that render as nothing: format characters, zero-width and
/// bidirectional marks, fillers, variation selectors and tags.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

const REVIEW_WAIT: Duration = Duration::from_secs(10 * 60);

impl Reviewer for TerminalReviewer {
    fn claimed(&self, bot: &VerifiedBot) {
        if let Ok(mut repository) = self.repository.lock() {
            *repository = Some(bot.repository.clone());
        }
        // Kept until the wait loop takes it, if it is not waiting yet.
        self.claim.notify_one();
        if let Some(agent) = &self.local {
            eprintln!(
                "\nYour agent ({agent}) connected through guestpass's handshake, on this machine. \
                 Its calls, as they happen:"
            );
            return;
        }
        if self.demo {
            eprintln!(
                "\nThe demo bot connected through guestpass's handshake, on this machine, with \
                 the demo's stand-in for a GitHub token. Its calls, as they happen:"
            );
            return;
        }
        match &self.sharer {
            Some(login) => eprintln!(
                "\nThe bot connected, verified by GitHub: {} workflow {}, run {}, started by \
                 your comment (@{login}). Its calls, as they happen:",
                bot.repository, bot.workflow, bot.run_id
            ),
            None => eprintln!(
                "Claimed by {} workflow {}, run {}, started by user {}. The bot's calls:",
                bot.repository, bot.workflow, bot.run_id, bot.actor_id
            ),
        }
        if let Some(check) = &bot.workflow_check {
            match check.only_guestpass() {
                true => eprintln!(
                    "  Its job runs only guestpass {}, on GitHub's own machines.",
                    check.action.join(" and ")
                ),
                false => eprintln!(
                    "  Its job also runs code guestpass did not write, as shown before you shared."
                ),
            }
        }
        if let Some(notify) = &self.notify {
            notify.send(crate::notify::Event::Connected);
        }
    }

    fn approve<'a>(&'a self, ask: &'a StepUpAsk) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            if let Some(notify) = &self.notify {
                notify.send(crate::notify::Event::Ask);
            }
            crate::stderr_reset();
            let p = &ask.proposal;
            let who = match &self.local {
                Some(agent) => format!("Your agent ({agent})"),
                None => "The bot".to_string(),
            };
            eprintln!(
                "\n{who} asks to {}.\n  {}\n  {who} says (its own words): \"{}\"\n",
                p.effect, p.source, ask.reason
            );
            // What a requested command could do, as the share screen would
            // have grouped it.
            let scripts = guestpass_policy::project_scripts(&self.tools.project_root);
            for warning in crate::approval::run_warnings(&p.target, &scripts, self.tools.isolation)
            {
                eprintln!(
                    "{}",
                    crate::share::wrap(&format!("! {warning}"), "  ", "    ")
                );
            }
            if crate::approval::asks_for_action(&ask.reason) {
                eprintln!("{}\n", crate::share::wrap(NEVER_ASK_HERE, "  ", "    "));
            }
            if let Some(why) = guestpass_tools::secret_risk(&self.tools, &p.target) {
                eprintln!(
                    "{}\n",
                    crate::share::wrap(&format!("! This file {why}"), "  ", "    ")
                );
            }
            eprintln!(
                "y: allow this one item. Enter or n: decline. ({} more request{} allowed after this one.)",
                ask.remaining,
                if ask.remaining == 1 { "" } else { "s" }
            );
            // A question the sharer may not have seen is not answered.
            if crate::stderr_failed() {
                return false;
            }
            // Answered before the session gives up on it (3 minutes), so
            // the sharer sees that it was declined.
            let shown = tokio::time::Instant::now();
            let asked = study::Asked::now(study::Prompt::StepUp);
            let answer = tokio::time::timeout(Duration::from_secs(170), async {
                let mut lines = self.input.lock().await;
                fresh_line(&mut lines, shown).await
            })
            .await;
            let (yes, typed) = match answer {
                Ok(Some(l)) => (
                    l.trim().eq_ignore_ascii_case("y"),
                    study::Answer::yes_no(&l),
                ),
                Ok(None) => (false, study::Answer::Closed),
                Err(_) => {
                    eprintln!("  No answer in time.");
                    (false, study::Answer::Timeout)
                }
            };
            asked.answered(typed);
            eprintln!("  {}", if yes { "Allowed." } else { "Declined." });
            yes
        })
    }

    fn called(&self, call: &CallRecord) {
        let tool = &call.tool;
        match (&call.authorized, &call.error) {
            (Ok(item), None) => match &call.stopped {
                Some(why) => {
                    eprintln!("  stopped  {tool} item {item}: {why}; its output so far was sent")
                }
                None => eprintln!("  allowed  {tool} item {item}"),
            },
            (Ok(item), Some(e)) => eprintln!("  failed   {tool} item {item}: {e}"),
            (Err(denial), _) => eprintln!("  denied   {tool}: {denial}"),
        }
    }

    fn request_refused(&self, request: &ItemRequest, why: &str) {
        let what = match request {
            ItemRequest::ReadFile { path } => format!("read {path}"),
            ItemRequest::Stat { path } => format!("stat {path}"),
            ItemRequest::ListDir { path, depth } => format!("list {path} (depth {depth})"),
            ItemRequest::Run { argv } => format!("run {}", argv.join(" ")),
        };
        eprintln!(
            "{}",
            crate::share::wrap(
                &format!(
                    "{} asked to {}; not added, without asking you ({}). It was told only \
                     that it was not added.",
                    match &self.local {
                        Some(_) => "Your agent",
                        None => "The bot",
                    },
                    crate::share::one_line(&what, 120),
                    crate::share::one_line(why, 160)
                ),
                "  ",
                "    "
            )
        );
    }

    fn review<'a>(
        &'a self,
        passages: &'a [Passage],
        checks: &'a [Check],
        record: &'a guestpass_session::record::Record,
    ) -> BoxFuture<'a, Option<Review>> {
        Box::pin(async move {
            if let Some(notify) = &self.notify {
                notify.send(crate::notify::Event::Review);
            }
            let deadline = tokio::time::Instant::now() + REVIEW_WAIT;
            // A passage holding one of the sharer's values: the bot could
            // only have guessed it. Removing just that passage would tell
            // the bot which guess was right, so declining is the advice,
            // and posting takes a word, not Enter.
            let flagged: Vec<(u32, Vec<&str>)> = passages
                .iter()
                .zip(1u32..)
                .map(|(p, id)| (id, self.values_in(&p.text)))
                .filter(|(_, found)| !found.is_empty())
                .collect();
            // Passages that look private start out removed (spec §10.7):
            // the sharer restores any they want posted.
            let user = std::env::var("USER").ok().or_else(|| {
                self.tools
                    .home
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            });
            let scopes = private_scopes(&self.tools.project_root);
            // So do passages that ask the reader for what guestpass never
            // asks for: keeping one takes a keypress.
            let private: BTreeMap<u32, String> = passages
                .iter()
                .zip(1u32..)
                .filter_map(|(p, id)| {
                    private_reason(
                        &p.text,
                        &self.tools.project_root,
                        &self.tools.home,
                        user.as_deref(),
                        &scopes,
                    )
                    .map(|why| format!("holds {why}"))
                    .or_else(|| guestpass_session::never_ask::never_asks(&p.text).map(String::from))
                    .map(|why| (id, why))
                })
                .collect();
            // The record posted with the diagnosis, as it will read.
            let record_lines = crate::proof::summary(record);
            let targets = record_targets(record);
            let mut saved = None;
            let ask = async {
                let mut lines = self.input.lock().await;
                let mut removed: BTreeSet<u32> = private.keys().copied().collect();
                loop {
                    crate::stderr_reset();
                    let repository = self.repository.lock().ok().and_then(|r| r.clone());
                    eprintln!(
                        "\nThe bot's diagnosis, as it would be posted on {}:\n",
                        repository.as_deref().unwrap_or("the issue")
                    );
                    for (passage, id) in passages.iter().zip(1u32..) {
                        // A value of the sharer's is not shown even here.
                        let scrubbed = self.shown(&passage.text);
                        let text = match removed.contains(&id) {
                            true => REMOVED,
                            false => scrubbed.as_str(),
                        };
                        let text = text.replace('\n', "\n      ");
                        eprintln!("  [{id:>2}] {}{text}", passage.prefix.trim_start());
                        if let Some(why) = private.get(&id)
                            && removed.contains(&id)
                        {
                            eprintln!("         removed for you: it {why}; type {id} to keep it");
                        }
                        for check in checks.iter().filter(|c| c.passage == id) {
                            let mark = if check.ok { "✓" } else { "✗" };
                            eprintln!("         {mark} {}", check.note);
                        }
                    }
                    // Text the bot wrote that asks the reader to act.
                    let asking: Vec<String> = passages
                        .iter()
                        .zip(1u32..)
                        .filter(|(p, id)| {
                            !removed.contains(id) && crate::approval::asks_for_action(&p.text)
                        })
                        .map(|(_, id)| id.to_string())
                        .collect();
                    if !asking.is_empty() {
                        eprintln!(
                            "\n{}",
                            crate::share::wrap(
                                &format!(
                                    "! [{}] {} the bot's own words and {} you to do something. \
                                     {NEVER_ASK_HERE}",
                                    asking.join(", "),
                                    if asking.len() == 1 { "is" } else { "are" },
                                    if asking.len() == 1 { "asks" } else { "ask" },
                                ),
                                "  ",
                                "    "
                            )
                        );
                    }
                    let note = match checks.is_empty() {
                        true => "The passages are the bot's own words. ",
                        false => {
                            "The passages are the bot's own words; ✓/✗ marks evidence \
                                  checked against what the bot actually used. "
                        }
                    };
                    eprintln!(
                        "\n{}",
                        crate::share::wrap(
                            &match self.local {
                                Some(_) => format!(
                                    "{note}Only the passages you keep are posted, after you \
                                     confirm. This Session record stays in your receipt; it \
                                     names the items your agent used, not their contents:"
                                ),
                                None => format!(
                                    "{note}Posting also adds this Session record, collapsed, \
                                     with a proof anyone can check. It names the items the bot \
                                     used, not their contents; requests that were not added are \
                                     listed by kind only:"
                                ),
                            },
                            "  ",
                            "  "
                        )
                    );
                    for line in &record_lines {
                        eprintln!("    {}", crate::share::one_line(line, 160));
                    }
                    // A removed passage can still be named by the record.
                    for id in &removed {
                        let Some(p) = passages.get(*id as usize - 1) else {
                            continue;
                        };
                        if let Some(target) = targets.iter().find(|t| p.text.contains(t.as_str())) {
                            eprintln!(
                                "{}",
                                crate::share::wrap(
                                    &format!(
                                        "! [{id}] is removed, but `{}` is still named in the \
                                         Session record, since the bot used it. Declining (d) is \
                                         the only way to keep it out.",
                                        crate::share::one_line(target, 80)
                                    ),
                                    "  ",
                                    "    "
                                )
                            );
                        }
                    }
                    // Kept passages with one of the sharer's values: these
                    // cannot be posted, since posting would publish it.
                    let held: Vec<&(u32, Vec<&str>)> = flagged
                        .iter()
                        .filter(|(id, _)| !removed.contains(id))
                        .collect();
                    for (id, found) in &held {
                        eprintln!(
                            "{}",
                            crate::share::wrap(
                                &format!(
                                    "! [{id}] contains one of your secret values ({}), shown as \
                                     [redacted]; posting would publish it. Declining (d) is \
                                     safest: removing only this passage would tell the bot which \
                                     passage held it.",
                                    found.join(", ")
                                ),
                                "  ",
                                "    "
                            )
                        );
                    }
                    let minutes = deadline
                        .saturating_duration_since(tokio::time::Instant::now())
                        .as_secs()
                        .div_ceil(60);
                    let post = if held.is_empty() {
                        "Enter: post · "
                    } else {
                        ""
                    };
                    match self.demo {
                        _ if self.local.is_some() => eprintln!(
                            "\n{post}numbers: remove/restore · s: save privately · d: decline   ({minutes} min left)\n\
                             Nothing is posted yet: if you choose post, guestpass shows the comment and asks before posting it from your GitHub account."
                        ),
                        true => eprintln!(
                            "\n{post}numbers: remove/restore · s: save privately · d: decline   ({minutes} min left; in this demo nothing is posted)\n\
                             In a real session, saving privately or declining posts only a one-line note that you chose not to share the findings, and with no answer the bot posts only a short note that you did not review it."
                        ),
                        false => eprintln!(
                            "\n{post}numbers: remove/restore · s: save privately · d: decline   ({minutes} min left; with no answer, the bot posts only a short note that you did not review it, and the request ends)\n\
                             Saving privately or declining posts only a one-line note that you chose not to share the findings, and ends the request."
                        ),
                    }
                    // A diagnosis the sharer may not have seen is not
                    // answered: Enter would post it.
                    if crate::stderr_failed() {
                        return None;
                    }
                    let shown = tokio::time::Instant::now();
                    let asked = study::Asked::now(study::Prompt::Review);
                    let line = match tokio::time::timeout_at(
                        deadline,
                        fresh_line(&mut lines, shown),
                    )
                    .await
                    {
                        Ok(Some(line)) => line,
                        Ok(None) => {
                            asked.answered(study::Answer::Closed);
                            return None;
                        }
                        Err(_) => {
                            asked.answered(study::Answer::Timeout);
                            return None;
                        }
                    };
                    match line.trim() {
                        "s" => {
                            asked.answered(study::Answer::S);
                            // What the sharer kept, as they read it: removed
                            // passages stay out.
                            let text: Vec<String> = passages
                                .iter()
                                .zip(1u32..)
                                .map(|(p, id)| match removed.contains(&id) {
                                    true => format!("{}{REMOVED}", p.prefix),
                                    false => format!("{}{}", p.prefix, self.shown(&p.text)),
                                })
                                .collect();
                            match save_diagnosis(&self.tools.project_root, &text.join("\n")) {
                                Ok(path) => {
                                    eprintln!(
                                        "\nSaved privately to {}. The bot posts only a one-line note that you chose not to share the findings, and the request ends.",
                                        path.display()
                                    );
                                    saved = Some(path);
                                    return Some(Review {
                                        decision: Decision::Decline,
                                        removed: BTreeSet::new(),
                                    });
                                }
                                Err(e) => eprintln!("\nCould not save it ({e}); choose again."),
                            }
                        }
                        "" if !held.is_empty() => {
                            asked.answered(study::Answer::Enter);
                            eprintln!(
                                "\nThis cannot be posted as it is: remove those passages, or d to decline."
                            );
                        }
                        "" => {
                            asked.answered(study::Answer::Enter);
                            return Some(Review {
                                decision: Decision::Post,
                                removed,
                            });
                        }
                        "d" => {
                            asked.answered(study::Answer::D);
                            return Some(Review {
                                decision: Decision::Decline,
                                removed: BTreeSet::new(),
                            });
                        }
                        numbers => {
                            let mut ignored = Vec::new();
                            for word in numbers.split([' ', ',']).filter(|w| !w.is_empty()) {
                                match word.parse::<u32>() {
                                    Ok(n) if (1..=passages.len()).contains(&(n as usize)) => {
                                        if !removed.remove(&n) {
                                            removed.insert(n);
                                        }
                                    }
                                    _ => ignored.push(word),
                                }
                            }
                            asked.answered(study::Answer::words(numbers, ignored.len()));
                            if !ignored.is_empty() {
                                eprintln!(
                                    "\nIgnored {}: passages are numbered 1 to {}.",
                                    ignored.join(" "),
                                    passages.len()
                                );
                            }
                            if removed.len() == passages.len() {
                                eprintln!(
                                    "\nEvery passage is removed: posting now only says that you removed it all. To share nothing, enter d or s."
                                );
                            }
                        }
                    }
                }
            };
            let review = tokio::time::timeout(REVIEW_WAIT, ask).await.ok().flatten();
            if let (Some(review), Ok(mut answer)) = (&review, self.answer.lock()) {
                *answer = Some(Answer {
                    decision: review.decision,
                    saved,
                });
            }
            review
        })
    }
}

#[cfg(test)]
mod ending_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn only_removed_items_are_refused_where_both_tiers_describe_them() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for file in ["vite.config.ts", "vitest.config.ts", "app.ts"] {
            std::fs::write(root.join(file), "").unwrap();
        }
        let policy = Policy::parse(
            r#"version: 1
display_name: t
workflows: [t.yml]
selectors:
  tool-config:
    tier: grant
    files: ["vite.config.ts", "vitest.config.ts"]
    max_matches: 5
  sources:
    tier: ask
    files: ["*.ts"]
    max_matches: 100
"#,
        )
        .unwrap();
        let resolution = guestpass_policy::resolve(&policy, &root, None).unwrap();
        let offered: Vec<Target> = resolution
            .groups
            .iter()
            .flat_map(|(_, t)| t.clone())
            .collect();
        let at = |p: &str| {
            offered
                .iter()
                .position(|t| matches!(t, Target::Read { path, .. } if path == p))
                .unwrap()
        };
        let mut narrowing = Narrowing::new(resolution.groups.clone());
        narrowing.apply(&(at("vite.config.ts") + 1).to_string());
        let step_ups = PolicyStepUps {
            policy,
            source: "o/r".into(),
            project: root.clone(),
            path: None,
            left_out: LeftOut::new(&narrowing, &root),
            never: None,
        };
        let read = |p: &str| ItemRequest::ReadFile { path: p.into() };

        for request in [
            read("vite.config.ts"),
            ItemRequest::Stat {
                path: "vite.config.ts".into(),
            },
        ] {
            let err = step_ups.propose(&request).unwrap_err();
            assert!(err.contains("left this item out"), "{request:?}: {err}");
        }
        // Kept: proposed as the same item, which the daemon answers with
        // its number.
        let kept = step_ups.propose(&read("vitest.config.ts")).unwrap();
        assert_eq!(kept.selector, "sources");
        assert_eq!(kept.target, offered[at("vitest.config.ts")]);
        // Replaced since sharing (an editor's atomic save): a new item the
        // sharer is asked about.
        std::fs::write(root.join("new.tmp"), "x").unwrap();
        std::fs::rename(root.join("new.tmp"), root.join("vitest.config.ts")).unwrap();
        let replaced = step_ups.propose(&read("vitest.config.ts")).unwrap();
        assert_ne!(replaced.target, offered[at("vitest.config.ts")]);
        assert_eq!(
            step_ups.propose(&read("app.ts")).unwrap().selector,
            "sources"
        );
    }

    /// The share's step-ups once the sharer removes the items `remove`
    /// picks (by selector and item) from what `policy` offers on `root`,
    /// and what it offered.
    fn shared(
        policy: &str,
        root: &std::path::Path,
        remove: impl Fn(&str, &Target) -> bool,
    ) -> (PolicyStepUps, Vec<Target>) {
        let policy = Policy::parse(policy).unwrap();
        let path = std::env::var("PATH").ok();
        let resolution = guestpass_policy::resolve(&policy, root, path.as_ref()).unwrap();
        let mut narrowing = Narrowing::new(resolution.groups);
        let offered: Vec<(String, Target)> = narrowing
            .groups()
            .flat_map(|(name, targets, _)| targets.iter().map(move |t| (name.into(), t.clone())))
            .collect();
        let positions: Vec<String> = (1..=offered.len())
            .filter(|i| remove(&offered[i - 1].0, &offered[i - 1].1))
            .map(|i| i.to_string())
            .collect();
        narrowing.apply(&positions.join(" "));
        let step_ups = PolicyStepUps {
            policy,
            source: "o/r".into(),
            project: root.to_path_buf(),
            path,
            left_out: LeftOut::new(&narrowing, root),
            never: None,
        };
        (step_ups, offered.into_iter().map(|(_, t)| t).collect())
    }

    /// The path an item names, or a command's last argument.
    fn subject(t: &Target) -> &str {
        match t {
            Target::Read { path, .. } | Target::Stat { path } | Target::List { path, .. } => path,
            Target::Run { argv, .. } => &argv[argv.len() - 1],
            Target::Mcp { .. }
            | Target::EnvInfo
            | Target::Remote { .. }
            | Target::SignIn { .. } => "",
        }
    }

    fn read(path: &str) -> ItemRequest {
        ItemRequest::ReadFile { path: path.into() }
    }

    fn stat(path: &str) -> ItemRequest {
        ItemRequest::Stat { path: path.into() }
    }

    fn list(path: &str) -> ItemRequest {
        ItemRequest::ListDir {
            path: path.into(),
            depth: 1,
        }
    }

    #[test]
    fn the_never_share_list_refuses_requests_before_the_policy() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("customers")).unwrap();
        std::fs::write(root.join("customers/list.csv"), "x").unwrap();
        std::fs::write(root.join("app.ts"), "").unwrap();
        std::os::unix::fs::symlink(root.join("customers"), root.join("c")).unwrap();
        let (mut step_ups, _) = shared(
            "version: 1\ndisplay_name: t\nworkflows: [t.yml]\noutside: ask\nselectors:\n  \
             sources:\n    tier: ask\n    files: [\"*.ts\"]\n    max_matches: 10\n",
            &root,
            |_, _| false,
        );
        step_ups.never = Some(Arc::new(
            crate::never_share::NeverShare::parse("/customers/\n", "never-share".into()).unwrap(),
        ));
        for request in [
            read("customers/list.csv"),
            read("Customers/list.csv"),
            read("c/list.csv"),
            list("customers"),
            stat("c"),
        ] {
            let err = step_ups.propose(&request).unwrap_err();
            // The bot is told why without the sharer's patterns.
            assert_eq!(
                err, "the sharer's own never-share list covers this path",
                "{request:?}"
            );
        }
        assert!(step_ups.propose(&read("app.ts")).is_ok());
    }

    #[test]
    fn other_names_for_a_removed_item_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for sub in ["packages/api", "old"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
        }
        for file in [
            "vite.config.ts",
            "caf\u{e9}.config.ts",
            "app.ts",
            "packages/api/index.ts",
        ] {
            std::fs::write(root.join(file), "").unwrap();
        }
        std::fs::hard_link(root.join("vite.config.ts"), root.join("old/vite.config.ts")).unwrap();
        std::os::unix::fs::symlink(root.join("packages"), root.join("pk")).unwrap();
        // Sources beside config files, as init writes them, with `outside:
        // ask` so that any spelling reaches the sharer unless the share
        // refuses it.
        let (step_ups, _) = shared(
            r#"version: 1
display_name: t
workflows: [t.yml]
outside: ask
selectors:
  tool-config:
    tier: grant
    files: ["*.config.ts"]
    max_matches: 5
  layout:
    tier: grant
    dirs: ["packages"]
  sources:
    tier: ask
    files: ["*.ts"]
    max_matches: 100
"#,
            &root,
            |_, _| true,
        );
        let left_out = |request: &ItemRequest| {
            let err = step_ups.propose(request).unwrap_err();
            assert!(err.contains("left this item out"), "{request:?}: {err}");
        };
        // A hard link and a symlinked directory, on any file system.
        for request in [
            read("old/vite.config.ts"),
            stat("old/vite.config.ts"),
            list("pk"),
        ] {
            left_out(&request);
        }
        // Other spellings name the same entry only where the file system
        // folds case and Unicode normalization (macOS by default); elsewhere
        // there is nothing there.
        for (spelled, request) in [
            ("Vite.config.ts", stat("Vite.config.ts")),
            ("VITE.CONFIG.TS", read("VITE.CONFIG.TS")),
            ("cafe\u{301}.config.ts", stat("cafe\u{301}.config.ts")),
            ("Packages", list("Packages")),
        ] {
            match root.join(spelled).symlink_metadata().is_ok() {
                true => left_out(&request),
                false => assert!(step_ups.propose(&request).is_err(), "{request:?}"),
            }
        }
        assert_eq!(
            step_ups.propose(&read("app.ts")).unwrap().selector,
            "sources"
        );
    }

    #[test]
    fn a_recreated_directory_stays_refused_under_another_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("dist")).unwrap();
        std::os::unix::fs::symlink(root.join("dist"), root.join("out")).unwrap();
        let (step_ups, _) = shared(
            r#"version: 1
display_name: t
workflows: [t.yml]
outside: ask
selectors:
  build:
    tier: grant
    dirs: ["dist"]
"#,
            &root,
            |_, _| true,
        );
        // A build run since sharing replaced it, so its inode is new.
        std::fs::remove_dir_all(root.join("dist")).unwrap();
        std::fs::create_dir_all(root.join("dist")).unwrap();
        let mut requests = vec![list("dist"), list("out")];
        if root.join("DIST").exists() {
            requests.push(list("DIST"));
        }
        for request in requests {
            let err = step_ups.propose(&request).unwrap_err();
            assert!(err.contains("left this item out"), "{request:?}: {err}");
        }
    }

    #[test]
    fn a_command_line_kept_under_one_selector_is_answered_with_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let vite = root.join("node_modules/.bin/vite");
        std::fs::create_dir_all(vite.parent().unwrap()).unwrap();
        std::fs::write(&vite, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&vite, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (step_ups, offered) = shared(
            r#"version: 1
display_name: t
workflows: [t.yml]
outside: deny
selectors:
  quick:
    tier: grant
    command: ["node_modules/.bin/vite", "--debug", "hmr"]
    timeout_s: 10
  slow:
    tier: grant
    command: ["node_modules/.bin/vite", "--debug", "hmr"]
    timeout_s: 60
"#,
            &root,
            |_, t| matches!(t, Target::Run { timeout_s: 10, .. }),
        );
        // Matched under `quick`, which was removed, but the sharer kept the
        // same command line under `slow`: the daemon answers with its
        // number, and the removed settings are never asked for.
        let kept = offered
            .iter()
            .find(|t| matches!(t, Target::Run { timeout_s: 60, .. }))
            .unwrap();
        let run = ItemRequest::Run {
            argv: ["node_modules/.bin/vite", "--debug", "hmr"]
                .map(String::from)
                .into(),
        };
        assert_eq!(&step_ups.propose(&run).unwrap().target, kept);
    }

    #[test]
    fn what_a_kept_item_does_not_cover_stays_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("packages/api/src")).unwrap();
        std::fs::write(root.join("notes.ts"), "").unwrap();
        let (step_ups, offered) = shared(
            r#"version: 1
display_name: t
workflows: [t.yml]
outside: ask
selectors:
  deep-layout:
    tier: grant
    dirs: ["packages"]
    depth: 3
  layout:
    tier: grant
    dirs: ["packages"]
    depth: 1
  names:
    tier: grant
    access: stat
    files: ["notes.ts"]
    max_matches: 1
  contents:
    tier: grant
    files: ["notes.ts"]
    max_matches: 1
"#,
            &root,
            |name, _| name == "deep-layout" || name == "contents",
        );
        let deep = |depth| ItemRequest::ListDir {
            path: "packages".into(),
            depth,
        };
        for request in [deep(3), deep(2), read("notes.ts")] {
            let err = step_ups.propose(&request).unwrap_err();
            assert!(err.contains("left this item out"), "{request:?}: {err}");
        }
        // What was kept is answered with the kept item.
        for (request, kind) in [(deep(1), "list"), (stat("notes.ts"), "stat")] {
            let target = step_ups.propose(&request).unwrap().target;
            assert!(offered.contains(&target), "{kind}: {target:?}");
        }
    }

    #[test]
    fn a_grant_pattern_does_not_open_another_spelling_of_a_secret() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("config")).unwrap();
        for file in ["config/app.json", "config/credentials.json"] {
            std::fs::write(root.join(file), "{}").unwrap();
        }
        let (step_ups, offered) = shared(
            r#"version: 1
display_name: t
workflows: [t.yml]
outside: deny
selectors:
  config:
    tier: grant
    files: ["config/*.json"]
    max_matches: 5
"#,
            &root,
            |_, _| false,
        );
        assert_eq!(
            offered.iter().map(subject).collect::<Vec<_>>(),
            ["config/app.json"]
        );
        // Whether or not the file system folds it onto the secret.
        for path in ["config/credentials.json", "config/Credentials.json"] {
            let err = step_ups.propose(&read(path)).unwrap_err();
            assert!(err.contains("never shared"), "{path}: {err}");
        }
    }

    #[test]
    fn a_removed_command_line_is_refused_whatever_its_settings() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let vite = root.join("node_modules/.bin/vite");
        std::fs::create_dir_all(vite.parent().unwrap()).unwrap();
        std::fs::write(&vite, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&vite, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (step_ups, offered) = shared(
            r#"version: 1
display_name: t
workflows: [t.yml]
outside: ask
selectors:
  debug:
    tier: grant
    command: ["node_modules/.bin/vite", "--debug", { one_of: ["hmr", "deps"] }]
    timeout_s: 10
  debug-more:
    tier: ask
    command: ["node_modules/.bin/vite", "--debug", { one_of: ["hmr", "deps", "all"] }]
    timeout_s: 20
    env: { DEBUG_COLORS: "0" }
"#,
            &root,
            |_, t| subject(t) == "hmr",
        );
        std::os::unix::fs::symlink(&root, root.join("alias")).unwrap();
        let run = |bin: &str, mode: &str| ItemRequest::Run {
            argv: vec![bin.into(), "--debug".into(), mode.into()],
        };
        // The same command line under the ask tier's timeout and variables,
        // or with its binary reached through a symlink.
        for bin in ["node_modules/.bin/vite", "alias/node_modules/.bin/vite"] {
            let err = step_ups.propose(&run(bin, "hmr")).unwrap_err();
            assert!(err.contains("left this item out"), "{bin}: {err}");
        }
        for mode in ["deps", "all"] {
            let p = step_ups
                .propose(&run("node_modules/.bin/vite", mode))
                .unwrap();
            assert_eq!(p.selector, "debug-more");
            assert!(!offered.contains(&p.target), "{mode}");
        }
        let p = step_ups
            .propose(&run("alias/node_modules/.bin/vite", "deps"))
            .unwrap();
        assert_eq!(p.selector, "outside");
    }

    #[test]
    fn grant_tier_items_are_answered_refused_or_asked_about() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for file in [
            "package.json",
            "package-lock.json",
            "tsconfig.json",
            "keep.json",
        ] {
            std::fs::write(root.join(file), "{}").unwrap();
        }
        std::fs::hard_link(root.join("keep.json"), root.join("drop.json")).unwrap();
        // Under `outside: deny`, and package.json under two selectors.
        let (step_ups, offered) = shared(
            r#"version: 1
display_name: t
workflows: [t.yml]
selectors:
  config:
    tier: grant
    files: ["package.json", "package-lock.json", "tsconfig*.json"]
    max_matches: 3
  manifests:
    tier: grant
    files: ["package.json", "keep.json", "drop.json"]
    max_matches: 3
"#,
            &root,
            |selector, t| match subject(t) {
                "package.json" => selector == "config",
                path => matches!(path, "tsconfig.json" | "drop.json"),
            },
        );
        let kept = |path: &str| offered.iter().find(|t| subject(t) == path).unwrap().clone();
        // Kept, in one selector or the other, even with a hard link
        // removed: proposed as that item, which the daemon answers with its
        // number.
        for path in ["package.json", "package-lock.json", "keep.json"] {
            assert_eq!(step_ups.propose(&read(path)).unwrap().target, kept(path));
        }
        for path in ["tsconfig.json", "drop.json"] {
            let err = step_ups.propose(&read(path)).unwrap_err();
            assert!(err.contains("left this item out"), "{path}: {err}");
        }
        // Replaced since sharing (npm install), or created since, past
        // `max_matches`: new items, put to the sharer.
        std::fs::write(root.join("new.tmp"), "{}").unwrap();
        std::fs::rename(root.join("new.tmp"), root.join("package-lock.json")).unwrap();
        std::fs::write(root.join("tsconfig.app.json"), "{}").unwrap();
        for path in ["package-lock.json", "tsconfig.app.json"] {
            let p = step_ups.propose(&read(path)).unwrap();
            assert_eq!(p.selector, "config", "{path}");
            assert!(p.in_policy, "{path}");
            assert!(!offered.contains(&p.target), "{path}");
        }
    }

    #[test]
    fn private_looking_passages_are_found() {
        let project = std::path::Path::new("/Users/sam/code/acme-app");
        let home = std::path::Path::new("/Users/sam");
        let scopes = vec!["@acme".to_string()];
        let why = |t: &str| private_reason(t, project, home, Some("sam"), &scopes);
        for (text, want) in [
            (
                "The config is at /Users/sam/code/acme-app/vite.config.ts",
                Some("a path on your machine"),
            ),
            ("see C:\\Users\\Sam\\app", Some("a path on your machine")),
            ("built by sam last week", Some("your user name")),
            ("contact ops@acme.io for access", Some("an email address")),
            (
                "the API at db.acme.internal times out",
                Some("an internal host name or address"),
            ),
            (
                "connects to 10.2.3.4:5432",
                Some("an internal host name or address"),
            ),
            (
                "`@acme/billing` resolves to 2.1",
                Some("a private package scope"),
            ),
            ("`npm run build` exits 1 in src/app.ts", None),
            ("noreply 1234+x@users.noreply.github.com", None),
        ] {
            assert_eq!(why(text), want, "{text}");
        }
        // A common account name is not treated as the user's name.
        assert_eq!(
            private_reason("the runner failed", project, home, Some("runner"), &[]),
            None
        );
    }

    #[test]
    fn private_scopes_come_from_the_project_npmrc() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".npmrc"),
            "@acme:registry=https://npm.acme.dev\nregistry=https://registry.npmjs.org\n",
        )
        .unwrap();
        assert_eq!(private_scopes(dir.path()), ["@acme"]);
    }

    #[test]
    fn a_private_diagnosis_is_saved_for_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        // A project in a monorepo's subdirectory, as `git` sees it.
        let repo = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(repo.path())
                .args(args)
                .output()
                .unwrap()
        };
        if !git(&["init", "-q"]).status.success() {
            return;
        }
        let project = repo.path().join("packages/app");
        std::fs::create_dir_all(&project).unwrap();
        let path = save_diagnosis(&project, "**Outcome:** reproduced").unwrap();
        assert!(path.starts_with(project.join(".guestpass/diagnoses")));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "**Outcome:** reproduced\n"
        );
        // Nothing of it shows to git, from the subdirectory or the root.
        let status = git(&["status", "--porcelain", "--untracked-files=all"]);
        let status = String::from_utf8_lossy(&status.stdout);
        assert!(!status.contains(".guestpass"), "{status}");
        let exclude = std::fs::read_to_string(repo.path().join(".git/info/exclude")).unwrap();
        assert!(
            exclude.lines().any(|l| l == "/packages/app/.guestpass/"),
            "{exclude}"
        );
        // The bot can never read it.
        assert!(guestpass_sandbox::is_secret_name(".guestpass"));
    }

    #[test]
    fn a_value_split_by_markdown_or_invisible_characters_is_still_found() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join(".env"), "API_TOKEN=Zq8vL2mN4pR7sT1w\n").unwrap();
        let secrets = guestpass_tools::secrets::SecretValues::load(
            &project,
            dir.path(),
            Vec::new(),
            Vec::new(),
        )
        .values;
        for text in [
            "the token is Zq8v**L2mN4pR7sT1w**",
            "the token is Zq8vL2m\u{200B}N4pR7sT1w",
            "the token is Zq8v\u{00AD}L2mN4p*R7sT1w*",
            "the token is `Zq8vL2mN4pR7sT1w`",
        ] {
            assert!(
                !secrets.found_in(&as_read(text)).is_empty(),
                "{text:?} as read: {:?}",
                as_read(text)
            );
        }
    }

    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn stopping_drops_every_running_session() {
        let sessions: tokio::sync::Mutex<JoinSet<()>> = Default::default();
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(dropped.clone());
        sessions.lock().await.spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        stop_sessions(&sessions).await;
        // Dropped means a running call's process group was killed.
        assert!(dropped.load(Ordering::SeqCst));
        assert!(sessions.lock().await.is_empty());
    }

    #[test]
    fn processes_left_running_are_found() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let left = children_left();
        let _ = child.kill();
        let _ = child.wait();
        if let Some(left) = left {
            assert!(left.iter().any(|n| n == "sleep"), "{left:?}");
        }
    }
}

#[cfg(test)]
mod receipt_tests {
    //! Once the bot has claimed the pass, every way the session ends leaves
    //! a receipt, and the closing text says what is true of it.
    #![allow(clippy::unwrap_used)]
    use super::*;
    use guestpass_session::record::Record;
    use guestpass_session::{Executor, JwksVerifier, ShimSession, TokenSource, claim_as_bot};
    use guestpass_tools::ToolOutput;
    use tokio::sync::mpsc::UnboundedReceiver;

    const TEST_KEY: &[u8] =
        include_bytes!("../../guestpass-claims/tests/fixtures/test-github-oidc.pem");
    const TEST_JWKS: &str = include_str!("../../guestpass-claims/tests/fixtures/test-jwks.json");

    /// GitHub's token for run 1492810442 of vitejs/vite's workflow,
    /// started by user 789, signed with the test key.
    struct TestTokens;

    impl TokenSource for TestTokens {
        fn token<'a>(&'a self, audience: &'a str) -> BoxFuture<'a, Result<String, SessionError>> {
            let now = guestpass_session::now_unix();
            let claims = serde_json::json!({
                "iss": guestpass_claims::GITHUB_ACTIONS_ISSUER,
                "aud": audience,
                "exp": now + 300,
                "iat": now - 5,
                "nbf": now - 5,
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
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
            header.kid = Some("test-key-1".into());
            let token = jsonwebtoken::encode(
                &header,
                &claims,
                &jsonwebtoken::EncodingKey::from_rsa_pem(TEST_KEY).unwrap(),
            )
            .map_err(|e| SessionError::Token(e.to_string()));
            Box::pin(std::future::ready(token))
        }
    }

    /// A read returns its path, except `slow.log`, which never finishes.
    struct Stub;

    impl Executor for Stub {
        fn execute<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<ToolOutput, String>> {
            match target {
                Target::Read { path, .. } if path == "slow.log" => Box::pin(std::future::pending()),
                Target::Read { path, .. } => Box::pin(std::future::ready(Ok(ToolOutput::Read {
                    text: Some(path.clone()),
                    size: 0,
                    truncated: false,
                    redactions: 0,
                }))),
                _ => Box::pin(std::future::ready(Err("unexpected item".into()))),
            }
        }
    }

    /// A sharer away during the review: told (`left`) that the bot has
    /// left, they answer with `gives`.
    struct Away {
        claim: tokio::sync::Notify,
        /// The review is shown.
        asked: tokio::sync::Notify,
        left: tokio::sync::Notify,
        gives: Answer,
        answer: std::sync::Mutex<Option<Answer>>,
        /// Its callbacks for the claim and for a stopped call panic, as
        /// std's printing did once the terminal had closed.
        hung_up: std::sync::atomic::AtomicBool,
    }

    /// Saved privately, which declines.
    fn saved_privately() -> Answer {
        Answer {
            decision: Decision::Decline,
            saved: Some("diagnosis.md".into()),
        }
    }

    impl Reviewer for Away {
        fn review<'a>(
            &'a self,
            _passages: &'a [Passage],
            _checks: &'a [Check],
            _record: &'a Record,
        ) -> BoxFuture<'a, Option<Review>> {
            Box::pin(async {
                self.asked.notify_one();
                self.left.notified().await;
                *self.answer.lock().unwrap() = Some(self.gives.clone());
                Some(Review {
                    decision: self.gives.decision,
                    removed: BTreeSet::new(),
                })
            })
        }

        fn claimed(&self, _bot: &VerifiedBot) {
            self.claim.notify_one();
            if self.hung_up.load(std::sync::atomic::Ordering::Relaxed) {
                panic!("failed printing to stderr: Input/output error (os error 5)");
            }
        }

        fn called(&self, call: &CallRecord) {
            let hung_up = self.hung_up.load(std::sync::atomic::Ordering::Relaxed);
            if hung_up && call.error.as_deref() == Some(guestpass_session::CANCELLED) {
                panic!("failed printing to stderr: Input/output error (os error 5)");
            }
        }
    }

    struct Pass {
        sharer: Endpoint,
        daemon: Arc<Daemon>,
        reviewer: Arc<Away>,
        outcomes: UnboundedReceiver<Result<Outcome, SessionError>>,
        project: tempfile::TempDir,
    }

    impl Pass {
        /// Waits as `guestpass share` does, until the session ends or
        /// `stopped` resolves.
        async fn wait(
            &mut self,
            session_limit: Duration,
            stopped: impl std::future::Future<Output = anyhow::Error>,
        ) -> (anyhow::Result<()>, Ending) {
            let waiting = Waiting {
                claim_window: Duration::from_secs(60),
                session_limit,
                keep_waiting: false,
                issue: Some(("vitejs/vite".into(), 1)),
            };
            let (result, ending) = wait_for_session(
                &self.daemon,
                &mut self.outcomes,
                &self.reviewer.claim,
                &|| self.reviewer.answer.lock().unwrap().clone(),
                self.project.path(),
                self.sharer.id().as_bytes(),
                &waiting,
                stopped,
            )
            .await;
            (result, ending.expect("the pass was claimed"))
        }
    }

    async fn local_endpoint(alpn: bool) -> Endpoint {
        let mut builder = Endpoint::builder(presets::Minimal)
            .bind_addr("127.0.0.1:0")
            .unwrap();
        if alpn {
            builder = builder.alpns(vec![ALPN.to_vec()]);
        }
        builder.bind().await.unwrap()
    }

    /// Shares `vite.config.ts` (item 1) and `slow.log` (item 2), and lets
    /// a bot claim them; the sharer answers the review with `gives`.
    async fn claimed(gives: Answer) -> (Pass, Endpoint, ShimSession) {
        claimed_hung_up(gives, false).await
    }

    /// [`claimed`], with the reviewer's claim and stopped-call callbacks
    /// panicking from the start if `hung_up`.
    async fn claimed_hung_up(gives: Answer, hung_up: bool) -> (Pass, Endpoint, ShimSession) {
        let read = |path: &str, ino| Target::Read {
            path: path.into(),
            max_bytes: 1024,
            file_id: FileId { dev: 1, ino },
        };
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "vitejs/vite".into(),
                commit: "3f9c2e1".into(),
            },
            vec![(
                "files".into(),
                vec![read("vite.config.ts", 10), read("slow.log", 11)],
            )],
        )
        .unwrap();
        let sharer = local_endpoint(true).await;
        let reviewer = Arc::new(Away {
            claim: Default::default(),
            asked: Default::default(),
            left: Default::default(),
            gives,
            answer: Default::default(),
            hung_up: hung_up.into(),
        });
        let daemon = Daemon::new(
            sharer.secret_key(),
            manifest,
            Arc::new(JwksVerifier {
                jwks: serde_json::from_str(TEST_JWKS).unwrap(),
                expected: guestpass_claims::Expected {
                    repository: "vitejs/vite".into(),
                    repository_id: "123".into(),
                    repository_owner_id: "456".into(),
                    default_branch: "main".into(),
                    workflows: vec!["guestpass-triage.yml".into()],
                    sharer_actor_id: Some("789".into()),
                    audience: String::new(),
                },
            }),
            Arc::new(Stub),
            reviewer.clone(),
            DaemonConfig {
                approved: BTreeSet::from([1, 2]),
                pass_ttl: Duration::from_secs(600),
                claim_window: Duration::from_secs(60),
                handshake_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();
        let (tx, outcomes) = tokio::sync::mpsc::unbounded_channel();
        let (ep, serving) = (sharer.clone(), daemon.clone());
        tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let (daemon, tx) = (serving.clone(), tx.clone());
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        let _ = tx.send(daemon.handle(conn).await);
                    }
                });
            }
        });
        let mut addr = sharer.addr();
        while addr.ip_addrs().next().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
            addr = sharer.addr();
        }
        let bot = local_endpoint(false).await;
        let session = claim_as_bot(&bot, addr, &TestTokens, tenuo::SigningKey::generate())
            .await
            .unwrap();
        let pass = Pass {
            sharer,
            daemon,
            reviewer,
            outcomes,
            project: tempfile::tempdir().unwrap(),
        };
        (pass, bot, session)
    }

    /// The receipt passes `guestpass verify <file>`, against the test key
    /// in place of GitHub's.
    async fn verifies(ending: &Ending) {
        verifies_sending(ending, 1).await;
    }

    /// The receipt is saved, verifies, and keeps `sent` outputs and no
    /// approval.
    async fn verifies_sending(ending: &Ending, sent: usize) -> crate::proof::Receipt {
        let path = ending.receipt.as_ref().unwrap();
        let jwks = serde_json::from_str(TEST_JWKS).unwrap();
        crate::proof::verify_receipt(path, false, Some(&jwks))
            .await
            .unwrap();
        let receipt: crate::proof::Receipt =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(receipt.sent.len(), sent);
        assert!(receipt.approval.is_none());
        receipt
    }

    #[tokio::test]
    async fn the_bot_leaving_mid_session_leaves_a_receipt() {
        let (mut pass, bot, session) = claimed(saved_privately()).await;
        let leave = async {
            session.call_item(1).await.unwrap();
            // Gone without finishing the session, as when its job is
            // cancelled.
            bot.close().await;
        };
        let ((result, ending), ()) = tokio::join!(
            pass.wait(Duration::from_secs(3), std::future::pending()),
            leave
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("the session with the bot ended early"),
            "{err}"
        );
        assert!(matches!(ending.decision, Ended::Unreviewed));
        // What it used, in counts, before the receipt line.
        assert_eq!(ending.used.as_deref(), Some("The bot read 1 file."));
        verifies(&ending).await;
        let [(_, decision), (checked, receipt), (_, stays)] =
            ending_lines(&ending, DataDestination::Workflow);
        // Deleting the receipt is not deleting what was sent.
        assert_eq!(stays, SENT_STAYS);
        // The bot posts its note for an unfinished session, not a decline's.
        assert!(!decision.contains("chose not to share"), "{decision}");
        assert!(checked && receipt.starts_with("Receipt saved"), "{receipt}");
    }

    #[tokio::test]
    async fn an_answer_the_bot_never_got_is_said_not_to_have_been_sent() {
        let answers = [
            (saved_privately(), "saved the diagnosis privately"),
            (
                Answer {
                    decision: Decision::Post,
                    saved: None,
                },
                "approved the diagnosis for posting",
            ),
            (
                Answer {
                    decision: Decision::Decline,
                    saved: None,
                },
                "declined the diagnosis",
            ),
        ];
        for (gives, said) in answers {
            let (mut pass, bot, session) = claimed(gives).await;
            let reviewer = pass.reviewer.clone();
            let leave = async {
                session.call_item(1).await.unwrap();
                let review = session.review("The config sets the base path.");
                let left = async {
                    reviewer.asked.notified().await;
                    bot.close().await;
                    reviewer.left.notify_one();
                };
                let (reviewed, ()) = tokio::join!(review, left);
                assert!(reviewed.is_err());
            };
            let ((result, ending), ()) = tokio::join!(
                pass.wait(Duration::from_secs(10), std::future::pending()),
                leave
            );
            let err = result.unwrap_err().to_string();
            assert!(
                err.contains("the session with the bot ended early"),
                "{err}"
            );
            verifies(&ending).await;
            let [(_, decision), ..] = ending_lines(&ending, DataDestination::Workflow);
            assert!(decision.contains(said), "{decision}");
            assert!(!decision.contains("without your review"), "{decision}");
            assert!(
                decision.contains("before your answer was sent to the bot"),
                "{decision}"
            );
            // The bot saw the connection lost, so it posts that note, not a
            // decline's.
            assert!(!decision.contains("chose not to share"), "{decision}");
            assert!(decision.contains("with no diagnosis"), "{decision}");
        }
    }

    #[tokio::test]
    async fn at_the_time_limit_the_receipt_is_kept_or_said_not_to_be() {
        for writable in [true, false] {
            let (mut pass, _bot, session) = claimed(saved_privately()).await;
            if !writable {
                std::fs::write(pass.project.path().join(".guestpass"), "").unwrap();
            }
            session.call_item(1).await.unwrap();
            let running = tokio::spawn(async move {
                let _ = session.call_item(2).await;
            });
            let (result, ending) = pass
                .wait(Duration::from_millis(500), std::future::pending())
                .await;
            running.abort();
            let err = result.unwrap_err().to_string();
            assert!(err.contains("time limit"), "{err}");
            match writable {
                true => {
                    assert!(
                        err.contains("what the bot was sent is in the receipt"),
                        "{err}"
                    );
                    verifies(&ending).await;
                }
                false => {
                    assert!(!err.contains("receipt"), "{err}");
                    let [_, (checked, receipt), _] =
                        ending_lines(&ending, DataDestination::Workflow);
                    assert!(
                        !checked && receipt.contains("could not be saved"),
                        "{receipt}"
                    );
                }
            }
        }
    }

    /// Ctrl-C, SIGTERM or the terminal closing.
    #[tokio::test]
    async fn stopping_the_session_leaves_a_receipt() {
        let (mut pass, _bot, session) = claimed(saved_privately()).await;
        session.call_item(1).await.unwrap();
        let running = tokio::spawn(async move {
            let _ = session.call_item(2).await;
        });
        let stopped = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            anyhow::anyhow!("stopped")
        };
        let (result, ending) = pass.wait(Duration::from_secs(60), stopped).await;
        running.abort();
        assert_eq!(result.unwrap_err().to_string(), "stopped");
        verifies(&ending).await;
    }

    /// The terminal closing stops the session, and a reviewer callback
    /// then panics on the stopped call; the session still ends with what
    /// it did, and its receipt is saved and verifies.
    #[tokio::test]
    async fn a_receipt_is_saved_when_printing_fails_as_the_session_stops() {
        let (mut pass, _bot, session) = claimed(saved_privately()).await;
        session.call_item(1).await.unwrap();
        pass.reviewer
            .hung_up
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let running = tokio::spawn(async move {
            let _ = session.call_item(2).await;
        });
        let stopped = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            anyhow::anyhow!("stopped: the terminal closed")
        };
        let (result, ending) = pass.wait(Duration::from_secs(60), stopped).await;
        running.abort();
        assert_eq!(
            result.unwrap_err().to_string(),
            "stopped: the terminal closed"
        );
        verifies(&ending).await;
    }

    /// The reviewer's callback for the claim panics; the session ends at
    /// once all the same, with a receipt of the claim that verifies.
    #[tokio::test]
    async fn a_receipt_is_saved_when_the_claim_callback_panics() {
        let (mut pass, _bot, _session) = claimed_hung_up(saved_privately(), true).await;
        let (result, ending) = tokio::time::timeout(
            Duration::from_secs(5),
            pass.wait(Duration::from_secs(60), std::future::pending()),
        )
        .await
        .expect("the session ended at once");
        let err = result.unwrap_err().to_string();
        assert!(err.contains("failed printing"), "{err}");
        let receipt = verifies_sending(&ending, 0).await;
        assert!(receipt.record.entries.is_empty());
    }
}

#[cfg(test)]
mod transport_tests {
    #![allow(clippy::unwrap_used)]

    /// The sharer's relay-only endpoint is reachable the way the bot dials
    /// it (by ID, through n0's address lookup and relay), and publishes no
    /// IP address. Needs the network: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn the_sharer_is_reachable_through_the_relay_only() {
        let sharer = super::bind_endpoint().await.unwrap();
        assert!(
            sharer.bound_sockets().is_empty(),
            "{:?}",
            sharer.bound_sockets()
        );
        assert!(
            sharer.addr().addrs.iter().all(|a| a.is_relay()),
            "{:?}",
            sharer.addr()
        );
        let served = sharer.clone();
        tokio::spawn(async move {
            let conn = served.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut buf = [0u8; 5];
            recv.read_exact(&mut buf).await.unwrap();
            send.write_all(&buf).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
        });
        let bot = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
            .bind()
            .await
            .unwrap();
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            bot.connect(sharer.id(), guestpass_session::ALPN),
        )
        .await
        .unwrap()
        .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 5];
        recv.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hello");
        assert!(
            conn.paths().iter().all(|p| p.is_relay()),
            "a direct path was used"
        );
    }
}

#[cfg(test)]
mod preview_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::narrow::Narrowing;

    /// A read offered on the share screen, shown as the bot would be sent
    /// it: the sharer's secret value redacted, and nothing the terminal
    /// would act on. A command is not run to show it.
    #[tokio::test]
    async fn a_preview_shows_an_item_as_it_would_be_sent() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("p")).unwrap();
        let project = dir.path().join("p").canonicalize().unwrap();
        std::fs::write(project.join(".env"), "API_TOKEN=Zq8vL2mN4pR7sT1w\n").unwrap();
        std::fs::write(
            project.join("config.txt"),
            "token = Zq8vL2mN4pR7sT1w\n\u{1b}[2Jcleared\n",
        )
        .unwrap();
        let secrets = guestpass_tools::secrets::SecretValues::load(
            &project,
            dir.path(),
            Vec::new(),
            Vec::new(),
        )
        .values;
        let launcher = guestpass_sandbox::Launcher {
            program: "/usr/bin/false".into(),
            prefix: Vec::new(),
        };
        let tools = guestpass_tools::RunContext {
            project_root: project.clone(),
            home: dir.path().into(),
            isolation: guestpass_sandbox::Isolation::Seatbelt,
            launcher,
            env: Default::default(),
            max_output: guestpass_tools::DEFAULT_MAX_OUTPUT,
            host_grant: None,
            secrets: Arc::new(secrets),
            never: None,
        };
        let file_id = identity(
            &project,
            &Target::Stat {
                path: "config.txt".into(),
            },
        )
        .unwrap();
        let narrowing = Narrowing::new(vec![
            (
                "files".into(),
                vec![Target::Read {
                    path: "config.txt".into(),
                    max_bytes: 1024,
                    file_id,
                }],
            ),
            (
                "commands".into(),
                vec![Target::Run {
                    argv: vec!["npm".into(), "test".into()],
                    params: Default::default(),
                    host_grants: None,
                    binary_sha256: "9f2c".into(),
                    cwd: ".".into(),
                    timeout_s: 10,
                    network: guestpass_manifest::Network::Offline,
                    env: Default::default(),
                }],
            ),
        ]);
        let shown = preview(&narrowing, 1, &tools).await;
        assert!(shown.contains("token = [redacted]"), "{shown}");
        assert!(!shown.contains("Zq8vL2mN4pR7sT1w"), "{shown}");
        assert!(
            !shown.contains('\u{1b}') && shown.contains("?[2Jcleared"),
            "{shown}"
        );
        assert!(shown.contains("nothing has been sent"), "{shown}");
        assert!(
            shown.contains("1 control or invisible character shown as ?"),
            "{shown}"
        );
        let stat = Narrowing::new(vec![(
            "links".into(),
            vec![Target::Stat {
                path: "config.txt".into(),
            }],
        )]);
        let shown = preview(&stat, 1, &tools).await;
        assert!(shown.contains("as JSON:\n  │ {"), "{shown}");
        let command = preview(&narrowing, 2, &tools).await;
        assert!(command.contains("cannot be shown now"), "{command}");
        let none = preview(&narrowing, 3, &tools).await;
        assert!(none.contains("numbered 1 to 2"), "{none}");
        let env = Narrowing::new(vec![("env".into(), vec![Target::EnvInfo])]);
        let summary = preview(&env, 1, &tools).await;
        assert!(summary.contains("as JSON:"), "{summary}");
        assert!(summary.contains("\"versions\": {"), "{summary}");
        // A file replaced since the list was made, as an editor saves it
        // (a new file renamed over it: a delete and recreate can get the
        // same inode back), and one deleted: said, not read.
        std::fs::write(project.join("config.new"), "new\n").unwrap();
        std::fs::rename(project.join("config.new"), project.join("config.txt")).unwrap();
        let replaced = preview(&narrowing, 1, &tools).await;
        assert!(
            replaced.contains("has been replaced since this list was made"),
            "{replaced}"
        );
        std::fs::remove_file(project.join("config.txt")).unwrap();
        let gone = preview(&narrowing, 1, &tools).await;
        assert!(gone.contains("is no longer there"), "{gone}");
    }

    /// Answers on the share screen: a selector's name keeps its meaning,
    /// and a line starting with v is a preview, never a change to what is
    /// shared.
    #[test]
    fn share_answers() {
        let narrowing = Narrowing::new(vec![
            ("v2".into(), vec![Target::EnvInfo]),
            ("vite-config".into(), vec![Target::EnvInfo]),
        ]);
        let answer = |line: Option<&'static str>| share_answer(line, &narrowing);
        assert_eq!(answer(None), ShareAnswer::Cancel);
        assert_eq!(answer(Some(" q ")), ShareAnswer::Cancel);
        assert_eq!(answer(Some("")), ShareAnswer::Share);
        assert_eq!(answer(Some("v 3")), ShareAnswer::Preview(3));
        assert_eq!(answer(Some("V3")), ShareAnswer::Preview(3));
        assert_eq!(answer(Some("v2")), ShareAnswer::Narrow("v2"));
        assert_eq!(
            answer(Some("vite-config")),
            ShareAnswer::Narrow("vite-config")
        );
        assert_eq!(answer(Some("v 3-5")), ShareAnswer::PreviewHelp);
        assert_eq!(answer(Some("v 3 4")), ShareAnswer::PreviewHelp);
        assert_eq!(answer(Some("v")), ShareAnswer::PreviewHelp);
        assert_eq!(answer(Some("v3,4")), ShareAnswer::PreviewHelp);
        assert_eq!(answer(Some("v,3")), ShareAnswer::Preview(3));
        assert_eq!(answer(Some("v2,3")), ShareAnswer::Narrow("v2,3"));
        assert_eq!(
            answer(Some("vite-config, docs")),
            ShareAnswer::Narrow("vite-config, docs")
        );
        // A mistyped selector name is narrowing's to report as ignored.
        assert_eq!(answer(Some("vite")), ShareAnswer::Narrow("vite"));
        assert_eq!(answer(Some("3 7-9")), ShareAnswer::Narrow("3 7-9"));
    }

    /// A listing's names reach the terminal with control and invisible
    /// characters as JSON escapes: the same JSON the bot gets, safe to show.
    #[tokio::test]
    async fn a_listing_preview_escapes_invisible_characters() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("p")).unwrap();
        let project = dir.path().join("p").canonicalize().unwrap();
        std::fs::write(project.join("a\u{202e}txt.exe"), "").unwrap();
        std::fs::write(project.join("b\u{9b}31m"), "").unwrap();
        std::fs::write(project.join("c\u{e0041}"), "").unwrap();
        let tools = guestpass_tools::RunContext {
            project_root: project.clone(),
            home: dir.path().into(),
            isolation: guestpass_sandbox::Isolation::Seatbelt,
            launcher: guestpass_sandbox::Launcher {
                program: "/usr/bin/false".into(),
                prefix: Vec::new(),
            },
            env: Default::default(),
            max_output: guestpass_tools::DEFAULT_MAX_OUTPUT,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        };
        let narrowing = Narrowing::new(vec![(
            "layout".into(),
            vec![Target::List {
                path: ".".into(),
                depth: 1,
            }],
        )]);
        let shown = preview(&narrowing, 1, &tools).await;
        assert!(shown.contains("a\\u202etxt.exe"), "{shown}");
        assert!(shown.contains("b\\u009b31m"), "{shown}");
        assert!(shown.contains("c\\udb40\\udc41"), "{shown}");
        assert!(
            !shown.contains('\u{202e}') && !shown.contains('\u{9b}'),
            "{shown}"
        );
    }
}

/// Input from a pipe, for tests that answer the sharer's questions.
#[cfg(test)]
pub(crate) fn piped() -> (tokio::io::DuplexStream, Input) {
    let (typing, reading) = tokio::io::duplex(1024);
    let reading: Box<dyn tokio::io::AsyncRead + Send + Unpin> = Box::new(reading);
    let input = Arc::new(tokio::sync::Mutex::new(
        tokio::io::BufReader::new(reading).lines(),
    ));
    (typing, input)
}

/// Types each answer once its question has been up long enough to take
/// one (see [`fresh_line`]).
#[cfg(test)]
pub(crate) async fn type_answers(
    mut typing: tokio::io::DuplexStream,
    answers: &'static [&'static str],
) {
    use tokio::io::AsyncWriteExt;
    for answer in answers {
        tokio::time::sleep(Duration::from_millis(700)).await;
        let _ = typing.write_all(format!("{answer}\n").as_bytes()).await;
    }
}

#[cfg(test)]
mod study_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// File names, contents and the bot's words a session shows, none of
    /// which may reach the study log.
    const SHOWN: [&str; 6] = [
        "secret-db",
        "hunter2",
        "BOT-REASON",
        "DIAGNOSIS-TEXT",
        "selector-name",
        "typed-word",
    ];

    fn assert_no_content(log: &std::path::Path, project: &std::path::Path) {
        let text = std::fs::read_to_string(log).unwrap();
        for shown in SHOWN {
            assert!(!text.contains(shown), "{shown} in the log: {text}");
        }
        assert!(!text.contains(&project.display().to_string()));
    }

    fn project() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"orders"}"#).unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/secret-db.mjs"),
            "export const url = 'postgres://study:hunter2@db';\n",
        )
        .unwrap();
        dir
    }

    fn tools(project: &std::path::Path) -> guestpass_tools::RunContext {
        guestpass_tools::RunContext {
            project_root: project.canonicalize().unwrap(),
            home: project.canonicalize().unwrap(),
            isolation: guestpass_sandbox::Isolation::Seatbelt,
            launcher: guestpass_sandbox::Launcher {
                program: "/bin/false".into(),
                prefix: Vec::new(),
            },
            env: Default::default(),
            max_output: guestpass_tools::DEFAULT_MAX_OUTPUT,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        }
    }

    fn record() -> guestpass_session::record::Record {
        use guestpass_session::messages::B64;
        guestpass_session::record::Record::new(guestpass_session::record::Start {
            manifest: B64::encode(&[0u8; 32]),
            policy_source: "acme/app".into(),
            policy_commit: "c0ffee".into(),
            repository: "acme/app".into(),
            workflow: "guestpass-triage.yml".into(),
            workflow_sha: None,
            run_id: "1".into(),
            actor_id: "1".into(),
            holder: B64::encode(&[0u8; 32]),
            at: 1_790_000_000,
            runner: None,
            workflow_check: None,
            sandbox: None,
            repository_id: None,
            claim: None,
        })
    }

    fn reviewer(project: &std::path::Path, input: Input) -> TerminalReviewer {
        TerminalReviewer {
            repository: Default::default(),
            sharer: Some("sam".into()),
            input,
            tools: tools(project),
            notify: None,
            answer: Default::default(),
            claim: tokio::sync::Notify::new(),
            demo: false,
            local: None,
        }
    }

    // Start each answer's delay when the screen actually asks for input.
    // A separate typing task can otherwise get ahead while a preview renders,
    // and fresh_line correctly discards that early answer on a busy runner.
    fn scripted_input(answers: &[&str]) -> Input {
        struct Answers {
            lines: std::collections::VecDeque<Vec<u8>>,
            delay: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
        }
        impl tokio::io::AsyncRead for Answers {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                use std::future::Future;
                if self.lines.is_empty() || buf.remaining() == 0 {
                    return std::task::Poll::Ready(Ok(()));
                }
                let delay = self.delay.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(Duration::from_millis(450)))
                });
                if delay.as_mut().poll(cx).is_pending() {
                    return std::task::Poll::Pending;
                }
                let line = self.lines.front_mut().unwrap();
                let count = buf.remaining().min(line.len());
                buf.put_slice(&line[..count]);
                line.drain(..count);
                if line.is_empty() {
                    self.lines.pop_front();
                    self.delay = None;
                }
                std::task::Poll::Ready(Ok(()))
            }
        }
        let reading: Box<dyn tokio::io::AsyncRead + Send + Unpin> = Box::new(Answers {
            lines: answers
                .iter()
                .map(|s| format!("{s}\n").into_bytes())
                .collect(),
            delay: None,
        });
        Arc::new(tokio::sync::Mutex::new(
            tokio::io::BufReader::new(reading).lines(),
        ))
    }

    #[tokio::test]
    async fn the_share_screen_logs_no_file_or_selector_names() {
        let project = project();
        let log = tempfile::tempdir().unwrap();
        let log = log.path().join("study.jsonl");
        let _log = study::log_to(&log);
        let policy = Policy::parse(
            "version: 1\ndisplay_name: t\nworkflows: [t.yml]\nselectors:\n  manifests:\n    \
             tier: grant\n    files: [\"package.json\"]\n    max_matches: 5\n    reason: r\n  \
             selector-name:\n    tier: grant\n    files: [\"src/**/*.mjs\"]\n    max_matches: 5\n    \
             reason: r\n",
        )
        .unwrap();
        let tools = tools(project.path());
        let shown = Shown {
            reports: &[],
            workflow_lines: &[],
            releases: &[],
            setup: Ok(""),
            repo_facts: None,
            tools: &tools,
            secret_notes: &[],
            only_guestpass: true,
            demo: false,
            local: None,
        };
        let args = ShareArgs::for_issue(
            "acme/app".into(),
            None,
            None,
            Vec::new(),
            false,
            true,
            false,
        );
        let input = scripted_input(&[
            "1 secret-db.mjs",
            "1",
            "v 2",
            "v typed-word",
            "selector-name",
            "selector-name typed-word",
            "",
        ]);
        let shared = from_policy(
            policy,
            PolicyRef {
                source: "acme/app".into(),
                commit: "local".into(),
            },
            &tools.project_root,
            shown,
            &args,
            &input,
            None,
        )
        .await
        .unwrap();
        assert_eq!(shared.manifest.items.len(), 2);
        let answers: Vec<String> = study::read(&log).into_iter().map(|(_, a)| a).collect();
        assert_eq!(
            answers,
            [
                "other",
                "numbers",
                "view",
                "other",
                "selectors",
                "other",
                "enter"
            ]
        );
        assert!(
            study::read(&log)
                .iter()
                .all(|(prompt, _)| prompt == "share_screen")
        );
        assert_no_content(&log, project.path());
    }

    #[tokio::test]
    async fn the_step_up_and_review_log_no_content() {
        let project = project();
        let log = tempfile::tempdir().unwrap();
        let log = log.path().join("study.jsonl");
        let _log = study::log_to(&log);
        let (typing, input) = piped();
        let reviewer = reviewer(project.path(), input);
        let ask = StepUpAsk {
            proposal: Proposal {
                selector: "selector-name".into(),
                target: Target::Read {
                    path: "src/secret-db.mjs".into(),
                    max_bytes: 1024,
                    file_id: FileId { dev: 1, ino: 2 },
                },
                effect: "read `src/secret-db.mjs` (50 bytes)".into(),
                source: "in acme/app's published policy".into(),
                in_policy: true,
            },
            reason: "BOT-REASON: the cause is in src/secret-db.mjs".into(),
            remaining: 2,
        };
        let passages = [
            Passage {
                sep: String::new(),
                prefix: "**Likely cause:** ".into(),
                text: "DIAGNOSIS-TEXT: nothing loads .env in src/secret-db.mjs".into(),
            },
            Passage {
                sep: "\n\n".into(),
                prefix: "- ".into(),
                text: "DIAGNOSIS-TEXT: it holds postgres://study:hunter2@db".into(),
            },
        ];
        let record = record();
        let typed = tokio::spawn(type_answers(
            typing,
            &["yes please typed-word", "y", "2 typed-word", ""],
        ));
        assert!(!reviewer.approve(&ask).await);
        assert!(reviewer.approve(&ask).await);
        let review = reviewer.review(&passages, &[], &record).await.unwrap();
        typed.await.unwrap();
        assert!(matches!(review.decision, Decision::Post));
        assert_eq!(review.removed, BTreeSet::from([2]));
        assert_eq!(
            study::read(&log),
            [
                ("step_up".to_string(), "other".to_string()),
                ("step_up".to_string(), "y".to_string()),
                ("review".to_string(), "other".to_string()),
                ("review".to_string(), "enter".to_string()),
            ]
        );
        assert_no_content(&log, project.path());
    }

    #[tokio::test]
    async fn a_review_the_session_drops_is_logged_as_ended() {
        let project = project();
        let log = tempfile::tempdir().unwrap();
        let log = log.path().join("study.jsonl");
        let _log = study::log_to(&log);
        let (_typing, input) = piped();
        let reviewer = reviewer(project.path(), input);
        let passages = [Passage {
            sep: String::new(),
            prefix: String::new(),
            text: "DIAGNOSIS-TEXT".into(),
        }];
        let record = record();
        // Stopped, as Ctrl-C stops a session, while the question is up.
        let review = tokio::time::timeout(
            Duration::from_millis(500),
            reviewer.review(&passages, &[], &record),
        )
        .await;
        assert!(review.is_err());
        assert_eq!(
            study::read(&log),
            [("review".to_string(), "ended".to_string())]
        );
        assert_no_content(&log, project.path());
    }
}

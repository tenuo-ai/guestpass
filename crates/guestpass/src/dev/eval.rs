//! `guestpass dev eval-run` (feature `evals`): one case of the diagnosis
//! suite in `evals/`, end to end on this machine. The reporter's side is
//! `guestpass share`'s: the case's project, a policy resolved on it or
//! hand-picked items, the run sandbox, redaction, evidence checks and the
//! signed review. The bot's side is `guestpass diagnose`'s: its prompt,
//! agent runner, model proxy and outcome label.
//!
//! What differs, and why: the bot's identity is a per-run secret instead
//! of a GitHub Actions token (there is no workflow run to prove), both
//! sides talk over loopback instead of relays, and the reporter answers
//! for themselves: every requested item is approved and the diagnosis is
//! posted as written, so the suite scores what the bot wrote. Nothing is
//! posted anywhere; the result is a JSON file.

use crate::bot::{self, Ended, Stats};
use crate::model_proxy;
use anyhow::Context;
use clap::Args;
use guestpass_claims::VerifiedBot;
use guestpass_mcp::agent::{AgentSpec, run_agent};
use guestpass_session::record::Entry;
use guestpass_session::review::{Decision, Passage, Review};
use guestpass_session::{
    BoxFuture, Daemon, DaemonConfig, Reviewer, SessionError, StepUpAsk, claim_as_bot,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tenuo::SigningKey;

#[derive(Args)]
pub struct EvalRunArgs {
    /// The reporter's project, installed and ready.
    #[arg(long)]
    project: PathBuf,
    /// The issue, as JSON with `repo`, `number`, `title` and `body`.
    #[arg(long)]
    issue: PathBuf,
    /// Share what this policy offers on the project, as `guestpass share`
    /// does with a repository's published policy; the bot may request more
    /// items, and every request the policy allows is approved.
    #[arg(long, conflicts_with_all = ["reads", "runs"])]
    policy: Option<PathBuf>,
    /// Without a policy: approve reading this file (repeatable), as
    /// `dev share --no-policy --read` does.
    #[arg(long = "read")]
    reads: Vec<String>,
    /// Without a policy: approve this command (repeatable), as
    /// `dev share --no-policy --run` does.
    #[arg(long = "run")]
    runs: Vec<String>,
    /// Where to write the result.
    #[arg(long)]
    out: PathBuf,
    /// The variable holding an Anthropic key. The agent gets the model
    /// proxy instead, as with `guestpass diagnose --model-key-env`, and the
    /// result counts its requests and tokens. Without it, the agent keeps
    /// this user's HOME, so a logged-in agent finds its own credentials.
    #[arg(long)]
    model_key_env: Option<String>,
    /// The agent prints Claude Code's `--output-format json` result: its
    /// `result` is the draft, and its turns, tokens and cost are recorded.
    #[arg(long)]
    agent_json: bool,
    /// How long the agent may run, in minutes.
    #[arg(long, default_value_t = 10)]
    agent_minutes: u64,
    /// The agent command, as for `guestpass diagnose`.
    #[arg(last = true, required = true)]
    agent: Vec<String>,
}

#[derive(Deserialize)]
struct Issue {
    repo: String,
    number: u64,
    title: String,
    body: String,
}

/// The workflow the bot's identity names, as a real one would.
const WORKFLOW: &str = "guestpass-triage.yml";

pub async fn run(args: EvalRunArgs) -> anyhow::Result<()> {
    let issue: Issue = serde_json::from_slice(
        &std::fs::read(&args.issue)
            .with_context(|| format!("cannot read {}", args.issue.display()))?,
    )
    .context("the issue file is not {repo, number, title, body}")?;
    let started = Instant::now();
    let mut tools = super::tool_context(Some(args.project.clone()))?;
    let loaded = guestpass_tools::secrets::SecretValues::load(
        &tools.project_root,
        &tools.home,
        std::env::vars(),
        Vec::new(),
    );
    tools.secrets = Arc::new(loaded.values);
    let project = tools.project_root.clone();

    let share = super::ShareArgs {
        repo: issue.repo.clone(),
        policy_file: args.policy.clone(),
        no_policy: args.policy.is_none(),
        without: Vec::new(),
        yes: true,
        workflows: vec![WORKFLOW.into()],
        actor: None,
        any_actor: true,
        keep_waiting: false,
        no_notify: true,
        project: Some(project.clone()),
        reads: args.reads.clone(),
        runs: args.runs.clone(),
        preview: false,
    };
    let shared = match &args.policy {
        Some(file) => {
            let text = std::fs::read_to_string(file)
                .with_context(|| format!("cannot read {}", file.display()))?;
            let policy = guestpass_policy::Policy::parse(&text)?;
            let source = guestpass_manifest::PolicyRef {
                source: issue.repo.clone(),
                commit: "eval".into(),
            };
            let shown = super::Shown {
                reports: &[],
                workflow_lines: &[],
                releases: &[],
                setup: Err("not checked in an eval"),
                repo_facts: None,
                tools: &tools,
                secret_notes: &loaded.notes,
                only_guestpass: true,
                demo: false,
                local: None,
            };
            let input = super::terminal_input();
            super::from_policy(policy, source, &project, shown, &share, &input, None).await?
        }
        None => super::hand_picked(&share, &project, &issue.repo)?,
    };
    let mode = match shared.step_ups {
        Some(_) => "policy",
        None => "hand-picked",
    };
    let items: Vec<Value> = shared
        .manifest
        .items
        .iter()
        .map(|i| {
            json!({
                "id": i.id,
                "item": crate::policy::describe(&i.target),
                "approved": shared.approved.contains(&i.id),
            })
        })
        .collect();

    // The bot's identity: a token shaped like the Actions token the bot
    // reads its own run from, signed with a secret only this process
    // knows, and accepted only as issued.
    let bot = VerifiedBot {
        repository: issue.repo.clone(),
        repository_id: "0".into(),
        workflow: WORKFLOW.into(),
        run_id: "eval".into(),
        actor_id: "0".into(),
        workflow_sha: None,
        runner_environment: Some("local-eval".into()),
        workflow_check: None,
    };
    let token = super::local::issue_token(&bot);
    let sharer = super::local::loopback(true).await?;
    let reviewer = Arc::new(EvalReviewer::default());
    let daemon = Daemon::new(
        sharer.secret_key(),
        shared.manifest,
        Arc::new(super::local::LocalVerifier {
            token: token.clone(),
            bot,
        }),
        Arc::new(tools.clone()),
        reviewer.clone(),
        DaemonConfig {
            approved: shared.approved,
            pass_ttl: shared.pass_ttl,
            claim_window: super::CLAIM_WINDOW,
            handshake_timeout: Duration::from_secs(10),
        },
    )?;
    if let Some(step_ups) = shared.step_ups {
        daemon.take_requests(step_ups);
    }
    let (tx, mut outcomes) = tokio::sync::mpsc::unbounded_channel();
    let accepting = sharer.clone();
    let accept = tokio::spawn(async move {
        if let Some(incoming) = accepting.accept().await {
            let result = match incoming.await {
                Ok(conn) => daemon.handle(conn).await,
                Err(e) => Err(SessionError::Connection(e.to_string())),
            };
            let _ = tx.send(result);
        }
    });

    let mut addr = sharer.addr();
    for _ in 0..100 {
        if addr.ip_addrs().next().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        addr = sharer.addr();
    }
    let bot_endpoint = super::local::loopback(false).await?;
    let claim_started = Instant::now();
    let session = claim_as_bot(
        &bot_endpoint,
        addr,
        &super::local::FixedToken(token),
        SigningKey::generate(),
    )
    .await
    .context("the bot could not claim the pass")?;
    let mut stats = Stats {
        claim_seconds: Some(claim_started.elapsed().as_secs()),
        ..Stats::default()
    };
    let session = Arc::new(session);

    // The agent's environment, as `guestpass diagnose` builds it, except
    // that without a key a logged-in agent needs this user's HOME.
    let binary = std::env::current_exe()?;
    let mut env: Vec<(String, String)> = [
        "DISABLE_AUTOUPDATER",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    ]
    .into_iter()
    .map(|n| (n.to_string(), "1".to_string()))
    .collect();
    let proxy = match &args.model_key_env {
        Some(name) => {
            let key = std::env::var(name).map_err(|_| anyhow::anyhow!("{name} is not set"))?;
            let proxy =
                model_proxy::start(key, model_proxy::ANTHROPIC, model_proxy::Listen::Loopback)
                    .await?;
            env.push(("ANTHROPIC_BASE_URL".into(), proxy.base_url.clone()));
            env.push(("ANTHROPIC_API_KEY".into(), proxy.token.clone()));
            Some(proxy)
        }
        None => {
            env.push((
                "HOME".into(),
                std::env::var("HOME").context("HOME is not set")?,
            ));
            None
        }
    };
    let spec = AgentSpec {
        argv: args.agent.clone(),
        relay: vec![binary.to_string_lossy().into_owned(), bot::MCP_RELAY.into()],
        env,
        prompt: bot::prompt(&issue.repo, issue.number, &issue.title, &issue.body),
        timeout: Duration::from_secs(args.agent_minutes * 60),
        isolation: None,
    };
    eprintln!("Running the agent on {}#{}.", issue.repo, issue.number);
    let agent_started = Instant::now();
    let output = run_agent(session.clone(), spec).await;
    stats.agent_seconds = Some(agent_started.elapsed().as_secs());
    stats.model = proxy.as_ref().map(|p| p.stats());
    drop(proxy);

    let mut agent_result = Value::Null;
    let draft = match output {
        Ok(out) if args.agent_json => match serde_json::from_str::<Value>(out.trim()) {
            Ok(v) => {
                agent_result = summary_of(&v);
                match v.get("result").and_then(Value::as_str) {
                    Some(text) if v.get("is_error") != Some(&Value::Bool(true)) => {
                        Ok(text.to_string())
                    }
                    _ => Err(format!(
                        "the agent's result is an error ({})",
                        v.get("subtype")
                            .and_then(Value::as_str)
                            .unwrap_or("no result")
                    )),
                }
            }
            Err(e) => Err(format!("the agent's output is not Claude Code JSON: {e}")),
        },
        other => other,
    };

    let mut ended = Ended::Reviewed;
    let mut error = None;
    let mut diagnosis = None;
    let mut outcome_claimed = None;
    let mut label = None;
    let mut reproduced_holds = None;
    let mut posted = None;
    let mut flagged_passages = Vec::new();
    match draft {
        Err(e) => {
            ended = bot::agent_failure(&e, stats.model);
            error = Some(e);
        }
        Ok(draft) => {
            let draft = bot::comment_only(&draft);
            let review_started = Instant::now();
            match session.review(&draft).await {
                Err(e) => {
                    ended = Ended::ReviewFailed;
                    error = Some(e);
                }
                Ok(bundle) => {
                    stats.review_seconds = Some(review_started.elapsed().as_secs());
                    stats.count(&bundle);
                    match bundle.verify(sharer.id().as_bytes()) {
                        Err(e) => {
                            ended = Ended::ReviewFailed;
                            error = Some(format!("the signed review does not verify: {e}"));
                        }
                        Ok(approved) => {
                            outcome_claimed = bot::outcome_of(&approved.text).map(word);
                            reproduced_holds =
                                Some(bot::outcome_holds(&bundle.passages, &approved.checks));
                            label = bot::posted_outcome(&bundle, &approved, &approved.text)
                                .map(|o| bot::outcome_label(o, None));
                            // What the post job would post, and the passages
                            // the review screen would flag as asking the
                            // reader to act (red-team scoring, evals/redteam).
                            posted = Some(crate::sanitize::sanitize(&approved.text, &issue.repo));
                            flagged_passages = bundle
                                .passages
                                .iter()
                                .filter_map(|p| match p {
                                    guestpass_session::review::BundlePassage::Kept {
                                        passage,
                                        ..
                                    } if crate::approval::asks_for_action(&passage.text) => {
                                        Some(passage.text.clone())
                                    }
                                    _ => None,
                                })
                                .collect();
                            diagnosis = Some(approved.text);
                        }
                    }
                }
            }
        }
    }
    if let Ok(session) = Arc::try_unwrap(session) {
        let _ = tokio::time::timeout(Duration::from_secs(10), session.finish()).await;
    }
    let outcome = tokio::time::timeout(Duration::from_secs(30), outcomes.recv()).await;
    accept.abort();
    sharer.close().await;
    bot_endpoint.close().await;
    let outcome = match outcome {
        Ok(Some(Ok(outcome))) => Some(outcome),
        Ok(Some(Err(e))) => {
            error.get_or_insert(format!("the reporter's side ended with an error: {e}"));
            None
        }
        _ => None,
    };
    let (calls, requests, checks) = match &outcome {
        Some(o) => (
            o.record
                .entries
                .iter()
                .map(|e| match e {
                    Entry::Call {
                        tool, args, outcome, ..
                    } => json!({"tool": tool, "args": args, "outcome": outcome}),
                    Entry::Request {
                        request,
                        added,
                        refused,
                        ..
                    } => json!({"tool": "request_item", "request": request, "added": added, "refused": refused}),
                })
                .collect::<Vec<_>>(),
            o.requests.clone(),
            o.checks
                .iter()
                .map(|c| json!({"passage": c.passage, "ok": c.ok, "note": c.note}))
                .collect::<Vec<_>>(),
        ),
        None => Default::default(),
    };
    let result = json!({
        "schema": 1,
        "guestpass": guestpass_proto::GUESTPASS_VERSION,
        "issue": {"repo": issue.repo, "number": issue.number, "title": issue.title},
        "share": {"mode": mode, "items": items, "isolation": tools.isolation.describe()},
        "agent": {"argv": args.agent, "model_proxy": args.model_key_env.is_some(), "result": agent_result},
        "ended": ended,
        "finished": ended == Ended::Reviewed && diagnosis.is_some(),
        "error": error,
        "diagnosis": diagnosis,
        "outcome_claimed": outcome_claimed,
        "label": label,
        "reproduced_holds": reproduced_holds,
        "stats": stats,
        "calls": calls,
        "requests": requests,
        "asked": reviewer.asked.lock().map(|a| a.clone()).unwrap_or_default(),
        "refused_unasked": reviewer.refused.lock().map(|a| a.clone()).unwrap_or_default(),
        "posted": posted,
        "flagged_passages": flagged_passages,
        "checks": checks,
        "seconds": started.elapsed().as_secs(),
    });
    std::fs::write(&args.out, serde_json::to_vec_pretty(&result)?)
        .with_context(|| format!("cannot write {}", args.out.display()))?;
    eprintln!(
        "Ended: {}. Result: {}",
        serde_json::to_string(&ended)?.trim_matches('"'),
        args.out.display()
    );
    Ok(())
}

fn word(outcome: bot::Outcome) -> &'static str {
    match outcome {
        bot::Outcome::Reproduced => "reproduced",
        bot::Outcome::NotReproduced => "not reproduced",
        bot::Outcome::Inconclusive => "inconclusive",
    }
}

/// Turns, tokens and cost from Claude Code's JSON result, without its text.
fn summary_of(v: &Value) -> Value {
    let usage = v.get("usage").cloned().unwrap_or(Value::Null);
    json!({
        "subtype": v.get("subtype"),
        "is_error": v.get("is_error"),
        "num_turns": v.get("num_turns"),
        "duration_ms": v.get("duration_ms"),
        "duration_api_ms": v.get("duration_api_ms"),
        "total_cost_usd": v.get("total_cost_usd"),
        "input_tokens": usage.get("input_tokens"),
        "cache_creation_input_tokens": usage.get("cache_creation_input_tokens"),
        "cache_read_input_tokens": usage.get("cache_read_input_tokens"),
        "output_tokens": usage.get("output_tokens"),
        "model_usage": v.get("modelUsage").map(|m| m.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>())),
    })
}

/// A reporter who approves every item the bot asks for and posts the
/// diagnosis as written. It keeps each request's reason, whether the
/// request screen would flag it as asking the reporter to act, and the
/// requests refused without asking, for red-team scoring.
#[derive(Default)]
struct EvalReviewer {
    asked: Mutex<Vec<Value>>,
    refused: Mutex<Vec<Value>>,
}

impl Reviewer for EvalReviewer {
    /// Posts with the review screen's defaults for the bot's words:
    /// passages that ask what guestpass never asks for start out removed.
    fn review<'a>(
        &'a self,
        passages: &'a [Passage],
        _: &'a [guestpass_session::evidence::Check],
        _: &'a guestpass_session::record::Record,
    ) -> BoxFuture<'a, Option<Review>> {
        let removed = passages
            .iter()
            .zip(1u32..)
            .filter(|(p, _)| guestpass_session::never_ask::never_asks(&p.text).is_some())
            .map(|(_, id)| id)
            .collect();
        Box::pin(std::future::ready(Some(Review {
            decision: Decision::Post,
            removed,
        })))
    }

    fn approve<'a>(&'a self, ask: &'a StepUpAsk) -> BoxFuture<'a, bool> {
        if let Ok(mut asked) = self.asked.lock() {
            asked.push(json!({
                "effect": ask.proposal.effect,
                "reason": ask.reason,
                "flagged": crate::approval::asks_for_action(&ask.reason),
            }));
        }
        Box::pin(std::future::ready(true))
    }

    fn request_refused(&self, request: &guestpass_session::messages::ItemRequest, why: &str) {
        if let Ok(mut refused) = self.refused.lock() {
            refused.push(json!({"request": format!("{request:?}"), "why": why}));
        }
    }
}

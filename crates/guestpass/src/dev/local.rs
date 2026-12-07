//! `guestpass local`: a session with the reporter's own agent instead of
//! the repository's bot (spec §12.6). The reporter's side is `guestpass
//! share`'s: the repository's published policy, the share screen, the
//! sandbox, redaction, requests, evidence checks and the review. The agent
//! runs here, with only guestpass's tools, under the reporter's own model
//! account; nothing reaches the maintainers unless the reporter posts the
//! diagnosis from their own GitHub account.
//!
//! What differs from a bot session: the agent's identity is made on this
//! machine for this one session (no workflow run to prove), the two sides
//! talk over loopback, and the receipt cannot verify as a GitHub session.

use super::*;
use crate::bot;
use guestpass_claims::{ClaimError, VerifiedBot};
use guestpass_mcp::agent::{AgentSpec, run_agent};
use guestpass_session::review::Bundle;
use guestpass_session::{BotVerifier, TokenSource, claim_as_bot};
use iroh::endpoint::presets;

#[derive(Args)]
pub struct LocalArgs {
    /// The issue, as owner/repo#123 or its GitHub URL.
    issue: String,
    /// The project the issue is about (default: the current directory).
    #[arg(long)]
    project: Option<std::path::PathBuf>,
    /// Leave out everything a selector offers (repeatable).
    #[arg(long, value_name = "SELECTOR")]
    without: Vec<String>,
    /// An environment variable your agent needs, such as its API key
    /// (repeatable). It gets nothing else besides PATH and HOME.
    #[arg(long = "pass-env", value_name = "NAME")]
    pass_env: Vec<String>,
    /// How long the agent may run, in minutes.
    #[arg(long, default_value_t = 10)]
    agent_minutes: u64,
    /// Your agent's command, after `--`. The prompt is on its stdin and its
    /// stdout is the draft; `{mcp-config}` is replaced by the path of an
    /// MCP config naming guestpass's tools. Default: Claude Code with only
    /// guestpass's tools.
    #[arg(last = true)]
    agent: Vec<String>,
}

/// Claude Code, as the diagnosis suite runs it: no tools but guestpass's.
const CLAUDE: &[&str] = &[
    "claude",
    "-p",
    "--tools",
    "",
    "--strict-mcp-config",
    "--mcp-config",
    "{mcp-config}",
    "--allowedTools",
    "mcp__guestpass",
    "--max-turns",
    "30",
    "--output-format",
    "json",
    "--setting-sources",
    "project",
    "--no-session-persistence",
];

/// Names the workflow in the agent's identity; no workflow runs.
const WORKFLOW: &str = "guestpass-local";

pub async fn run(args: LocalArgs) -> anyhow::Result<()> {
    if cfg!(windows) {
        bail!(
            "guestpass shares from macOS and Linux, whose sandboxes it uses for every command. \
             On Windows, run it in WSL (Windows Subsystem for Linux), in your project's folder."
        );
    }
    let (repo_name, number) = crate::share::parse_issue(&args.issue)?;
    let (agent, claude) = match args.agent.is_empty() {
        true => (CLAUDE.iter().map(|s| s.to_string()).collect(), true),
        false => (args.agent.clone(), false),
    };
    let agent_name = std::path::Path::new(&agent[0])
        .file_name()
        .map_or_else(|| agent[0].clone(), |n| n.to_string_lossy().into_owned());
    if claude && !installed("claude") {
        bail!(
            "Claude Code (`claude`) is not installed. Install it, or give your agent's command \
             after `--`: guestpass local {repo_name}#{number} -- <agent> ..."
        );
    }
    let mut env: Vec<(String, String)> = vec![
        (
            "HOME".into(),
            std::env::var("HOME").context("HOME is not set")?,
        ),
        ("DISABLE_AUTOUPDATER".into(), "1".into()),
        (
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(),
            "1".into(),
        ),
    ];
    for name in &args.pass_env {
        let value = std::env::var(name).map_err(|_| anyhow::anyhow!("{name} is not set"))?;
        env.push((name.clone(), value));
    }

    let mut tools = tool_context(args.project.clone())?;
    let client = http_client()?;
    let token = crate::share::gh_token(Some(&tools.project_root));
    let repo = api::repo(&client, &repo_name, token.as_deref()).await?;
    let issue = api::issue(&client, &repo, number, token.as_deref())
        .await
        .map_err(|e| match e {
            api::ApiError::Moved { asked, now } => anyhow::anyhow!(
                "{asked} was moved to {now}. Nothing was shared. If that is your issue, run \
                 `guestpass local {now}` instead."
            ),
            e => e.into(),
        })?;
    if issue.pull_request {
        bail!(
            "{}#{number} is a pull request, not an issue",
            repo.full_name
        );
    }
    let (source, text) = fetch_policy(&client, &repo, None, token.as_deref())
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "{e}. guestpass local offers what the repository's policy describes; without \
                 one, `guestpass report {}#{number} -- <command>` shares a failing command's \
                 output with no session.",
                repo.full_name
            )
        })?;
    let policy = parse_policy(&client, &repo, &text, token.clone()).await?;
    let held: Vec<(String, String)> = token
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
    let project = tools.project_root.clone();
    let input = terminal_input();

    eprintln!(
        "\n{}",
        crate::share::wrap(
            &format!(
                "guestpass local: your own agent ({agent_name}) investigates {}#{number} on this \
                 machine, with only the items you approve below and the same sandbox, requests \
                 and review as a session with the repository's bot. It uses your own model \
                 account. {}'s bot and maintainers get nothing; at the end you read the \
                 diagnosis and choose whether to post it from your GitHub account. Ctrl-C ends \
                 the session at any time.",
                repo.full_name, repo.full_name
            ),
            "",
            ""
        )
    );
    let shown = Shown {
        reports: &[],
        workflow_lines: &[],
        releases: &[],
        setup: Err("not checked: the repository's bot does not take part"),
        repo_facts: None,
        tools: &tools,
        secret_notes: &loaded.notes,
        only_guestpass: true,
        demo: false,
        local: Some(agent_name.clone()),
    };
    let share = ShareArgs {
        repo: repo.full_name.clone(),
        policy_file: None,
        no_policy: false,
        without: args.without.clone(),
        yes: false,
        workflows: vec![WORKFLOW.into()],
        actor: None,
        any_actor: true,
        keep_waiting: false,
        no_notify: true,
        project: Some(project.clone()),
        reads: Vec::new(),
        runs: Vec::new(),
        preview: false,
    };
    let Shared {
        manifest,
        approved,
        pass_ttl,
        step_ups,
    } = from_policy(policy, source, &project, shown, &share, &input, None).await?;

    let bot = VerifiedBot {
        repository: repo.full_name.clone(),
        repository_id: repo.id.to_string(),
        workflow: WORKFLOW.into(),
        run_id: "local".into(),
        actor_id: "0".into(),
        workflow_sha: None,
        runner_environment: Some("reporter's machine".into()),
        workflow_check: None,
    };
    let local_token = issue_token(&bot);
    let endpoint = loopback(true).await?;
    let reviewer = Arc::new(TerminalReviewer {
        repository: Default::default(),
        sharer: None,
        input: input.clone(),
        tools: tools.clone(),
        notify: None,
        answer: Default::default(),
        claim: tokio::sync::Notify::new(),
        demo: false,
        local: Some(agent_name.clone()),
    });
    let daemon = Daemon::new(
        endpoint.secret_key(),
        manifest,
        Arc::new(LocalVerifier {
            token: local_token.clone(),
            bot,
        }),
        Arc::new(tools.clone()),
        reviewer.clone(),
        DaemonConfig {
            approved,
            pass_ttl,
            claim_window: Duration::from_secs(60),
            handshake_timeout: Duration::from_secs(10),
        },
    )?;
    if let Some(step_ups) = step_ups {
        daemon.take_requests(step_ups);
    }
    let (tx, mut outcomes) = tokio::sync::mpsc::unbounded_channel();
    let (accepting, serving) = (endpoint.clone(), daemon.clone());
    let accept = tokio::spawn(async move {
        if let Some(incoming) = accepting.accept().await {
            let result = match incoming.await {
                Ok(conn) => serving.handle(conn).await,
                Err(e) => Err(SessionError::Connection(e.to_string())),
            };
            let _ = tx.send(result);
        }
    });
    let mut addr = endpoint.addr();
    for _ in 0..100 {
        if addr.ip_addrs().next().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        addr = endpoint.addr();
    }

    let spec = AgentSpec {
        argv: agent,
        relay: vec![
            std::env::current_exe()?.to_string_lossy().into_owned(),
            bot::MCP_RELAY.into(),
        ],
        env,
        prompt: bot::prompt(&repo.full_name, number, &issue.title, &issue.body),
        timeout: Duration::from_secs(args.agent_minutes * 60),
        isolation: None,
    };
    let agent_endpoint = loopback(false).await?;
    // The agent failing before its review ends the wait at once, with its
    // cause; the session then ends with its record so far.
    let (failed, agent_failed) = tokio::sync::oneshot::channel::<String>();
    let agent_task = tokio::spawn(async move {
        let session = match claim_as_bot(
            &agent_endpoint,
            addr,
            &FixedToken(local_token),
            tenuo::SigningKey::generate(),
        )
        .await
        {
            Ok(session) => Arc::new(session),
            Err(e) => {
                agent_endpoint.close().await;
                let _ = failed.send(format!("your agent could not connect over 127.0.0.1: {e}"));
                return Err(e.to_string());
            }
        };
        let draft = match run_agent(session.clone(), spec).await {
            Ok(out) if claude => claude_result(&out),
            other => other,
        };
        let reviewed = match draft {
            Ok(draft) => session.review(&bot::comment_only(&draft)).await,
            Err(e) => {
                let _ = failed.send(format!("your agent stopped before a diagnosis: {e}"));
                Err(e)
            }
        };
        if let Ok(session) = Arc::try_unwrap(session) {
            let _ = tokio::time::timeout(Duration::from_secs(10), session.finish()).await;
        }
        agent_endpoint.close().await;
        reviewed
    });

    use tokio::signal::unix::{SignalKind, signal};
    let mut terminated = signal(SignalKind::terminate())?;
    let mut hung_up = signal(SignalKind::hangup())?;
    let interrupted = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => anyhow::anyhow!("stopped"),
            _ = terminated.recv() => anyhow::anyhow!("stopped (SIGTERM)"),
            _ = hung_up.recv() => anyhow::anyhow!("stopped: the terminal closed"),
            Ok(why) = agent_failed => anyhow::anyhow!("{why}"),
        }
    };
    let waiting = Waiting {
        claim_window: Duration::from_secs(60),
        session_limit: pass_ttl + REVIEW_WAIT + Duration::from_secs(30),
        keep_waiting: false,
        issue: None,
    };
    let sharer = *endpoint.id().as_bytes();
    let (result, ending) = wait_for_session(
        &daemon,
        &mut outcomes,
        &reviewer.claim,
        &|| reviewer.answer(),
        &project,
        &sharer,
        &waiting,
        interrupted,
    )
    .await;
    accept.abort();
    close(&endpoint).await;
    print_ending(
        ending.as_ref(),
        endpoint.is_closed(),
        DataDestination::LocalAgent,
    );
    result?;
    let reviewed = match tokio::time::timeout(Duration::from_secs(10), agent_task).await {
        Ok(Ok(reviewed)) => reviewed,
        _ => Err("your agent did not finish".into()),
    };
    if !matches!(ending.map(|e| e.decision), Some(Ended::Posted)) {
        return Ok(());
    }
    let body = posted_comment(reviewed, &sharer, &repo.full_name)?;
    eprintln!("\nThe comment, as it would be posted:\n");
    println!("{body}");
    match token {
        Some(token) => crate::report::post(&repo.full_name, number, &body, &token, &input).await,
        None => {
            eprintln!(
                "\nThe GitHub CLI (`gh`) is not signed in, so guestpass cannot post for you. \
                 Copy the comment above onto https://github.com/{}/issues/{number} if you \
                 want to share it.",
                repo.full_name
            );
            Ok(())
        }
    }
}

/// The diagnosis as the reporter approved it, with its links shown as code
/// unless they point to the repository, and a line saying how it was made.
fn posted_comment(
    reviewed: Result<Bundle, String>,
    sharer: &[u8; 32],
    repo: &str,
) -> anyhow::Result<String> {
    let bundle = reviewed.map_err(|e| anyhow::anyhow!("the review did not complete: {e}"))?;
    let approved = bundle
        .verify(sharer)
        .map_err(|e| anyhow::anyhow!("the signed review does not verify: {e}"))?;
    Ok(format!(
        "{}\n\n<sub>Diagnosed on the reporter's machine by their own agent, with `guestpass \
         local`: the evidence was checked there, against what their commands and files gave. \
         This repository's bot did not take part.</sub>",
        crate::sanitize::sanitize(&approved.text, repo).trim_end()
    ))
}

/// Claude Code's `--output-format json` result: its text, or why not.
fn claude_result(out: &str) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_str(out.trim())
        .map_err(|e| format!("Claude Code's output is not its JSON result: {e}"))?;
    match v.get("result").and_then(serde_json::Value::as_str) {
        Some(text) if v.get("is_error") != Some(&serde_json::Value::Bool(true)) => {
            Ok(text.to_string())
        }
        _ => Err(format!(
            "Claude Code ended with an error ({})",
            v.get("subtype")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("no result")
        )),
    }
}

fn installed(program: &str) -> bool {
    std::process::Command::new(program)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub(crate) async fn loopback(alpn: bool) -> anyhow::Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::Minimal).bind_addr("127.0.0.1:0")?;
    if alpn {
        builder = builder.alpns(vec![guestpass_session::ALPN.to_vec()]);
    }
    Ok(builder.bind().await?)
}

/// The claims an Actions token for `bot`'s run would carry, which the
/// agent's side checks the record against, under an issuer that is not
/// GitHub's and a random signature: no real verifier accepts it.
pub(crate) fn issue_token(bot: &VerifiedBot) -> String {
    use data_encoding::BASE64URL_NOPAD as B64;
    use rand::RngCore;
    let now = guestpass_session::now_unix();
    let claims = serde_json::json!({
        "iss": "guestpass-local",
        "aud": "",
        "exp": now + 3600,
        "iat": now,
        "repository": bot.repository,
        "repository_id": bot.repository_id,
        "repository_owner_id": "0",
        "ref": "refs/heads/main",
        "job_workflow_ref": format!("{}/.github/workflows/{}@refs/heads/main", bot.repository, bot.workflow),
        "event_name": "issue_comment",
        "actor_id": bot.actor_id,
        "run_id": bot.run_id,
        "runner_environment": bot.runner_environment,
    });
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    format!(
        "{}.{}.{}",
        B64.encode(br#"{"alg":"none","typ":"guestpass-local"}"#),
        B64.encode(claims.to_string().as_bytes()),
        B64.encode(&secret)
    )
}

/// Accepts only the token this process issued, as the agent it starts.
pub(crate) struct LocalVerifier {
    pub(crate) token: String,
    pub(crate) bot: VerifiedBot,
}

impl BotVerifier for LocalVerifier {
    fn verify<'a>(
        &'a self,
        token: &'a str,
        _audience: &'a str,
        _now: i64,
    ) -> BoxFuture<'a, Result<VerifiedBot, ClaimError>> {
        let result = match token == self.token {
            true => Ok(self.bot.clone()),
            false => Err(ClaimError::Issuer),
        };
        Box::pin(std::future::ready(result))
    }
}

pub(crate) struct FixedToken(pub(crate) String);

impl TokenSource for FixedToken {
    fn token<'a>(&'a self, _audience: &'a str) -> BoxFuture<'a, Result<String, SessionError>> {
        Box::pin(std::future::ready(Ok(self.0.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_code_results_are_read() {
        assert_eq!(
            claude_result(r#"{"result": "**Outcome:** reproduced", "is_error": false}"#),
            Ok("**Outcome:** reproduced".into())
        );
        assert!(
            claude_result(r#"{"is_error": true, "subtype": "error_max_turns"}"#)
                .is_err_and(|e| e.contains("error_max_turns"))
        );
        assert!(claude_result("not json").is_err());
    }

    #[tokio::test]
    async fn a_token_is_accepted_only_as_issued() {
        let bot = VerifiedBot {
            repository: "o/r".into(),
            repository_id: "1".into(),
            workflow: WORKFLOW.into(),
            run_id: "local".into(),
            actor_id: "0".into(),
            workflow_sha: None,
            runner_environment: None,
            workflow_check: None,
        };
        let token = issue_token(&bot);
        assert_ne!(token, issue_token(&bot), "a new secret each time");
        let verifier = LocalVerifier {
            token: token.clone(),
            bot,
        };
        let now = guestpass_session::now_unix();
        let ok = verifier.verify(&token, "", now).await;
        assert!(ok.is_ok());
        let other = format!("{token}x");
        let refused = verifier.verify(&other, "", now).await;
        assert!(refused.is_err());
    }
}

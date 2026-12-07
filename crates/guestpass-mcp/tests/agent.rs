//! The agent runs as a scrubbed child process and reaches the pass only
//! through the server's socket.
#![allow(clippy::unwrap_used)]

mod common;

use common::{NOTES, Pass};
use guestpass_mcp::agent::{AgentSpec, MCP_CONFIG_ARG, run_agent};
use std::sync::Arc;
use std::time::Duration;

const FAKE_AGENT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_agent.py");

fn spec(argv: &[&str]) -> AgentSpec {
    AgentSpec {
        argv: argv.iter().map(|a| a.to_string()).collect(),
        relay: vec!["unused-relay".into()],
        env: vec![("GUESTPASS_TEST_ALLOWED".into(), "yes".into())],
        prompt: "Diagnose issue 7.".into(),
        timeout: Duration::from_secs(30),
        isolation: None,
    }
}

#[tokio::test]
async fn the_agent_gets_the_tools_and_nothing_else() {
    let mut pass = Pass::claim().await;
    let session = Arc::new(pass.session);
    let draft = run_agent(
        session.clone(),
        spec(&["python3", "-I", FAKE_AGENT, MCP_CONFIG_ARG]),
    )
    .await
    .unwrap();

    assert!(
        draft.starts_with("**Prompt:** Diagnose issue 7."),
        "{draft}"
    );
    assert!(draft.ends_with(&format!("**File:** {NOTES}")), "{draft}");
    // Only what the agent was given. `cargo test` sets CARGO_* variables
    // in this process, and none of them may reach the agent.
    let variables = draft
        .lines()
        .find_map(|l| l.strip_prefix("- variables: "))
        .unwrap();
    for name in variables.split(',') {
        assert!(
            ["GUESTPASS_TEST_ALLOWED", "HOME", "PATH"].contains(&name)
                // Set by the interpreter itself.
                || name.starts_with("__CF") || name == "LC_CTYPE",
            "unexpected variable {name} in {variables}"
        );
    }
    assert!(draft.contains("- working directory entries: 0"), "{draft}");
    assert!(draft.contains("- home: fresh"), "{draft}");
    assert!(draft.contains("- allowed: yes"), "{draft}");

    // The session is still open for the review.
    let bundle = session.review(&draft).await.unwrap();
    assert!(bundle.verify(pass.sharer.id().as_bytes()).is_ok());
    drop(session);
    let outcome = pass.outcomes.recv().await.unwrap().unwrap();
    assert_eq!(outcome.calls.len(), 1);
    assert!(outcome.review.is_some());
    pass.sharer.close().await;
}

#[tokio::test]
async fn a_failing_or_silent_agent_yields_no_draft() {
    let pass = Pass::claim().await;
    let session = Arc::new(pass.session);
    let err = run_agent(session.clone(), spec(&["false"]))
        .await
        .unwrap_err();
    assert!(err.contains("failed"), "{err}");
    let err = run_agent(session.clone(), spec(&["true"]))
        .await
        .unwrap_err();
    assert!(err.contains("no diagnosis"), "{err}");
    let err = run_agent(
        session,
        AgentSpec {
            timeout: Duration::from_millis(300),
            ..spec(&["sleep", "30"])
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("out of time"), "{err}");
    pass.sharer.close().await;
}

#[tokio::test]
async fn the_agent_stops_when_the_sharer_leaves() {
    let pass = Pass::claim().await;
    let session = Arc::new(pass.session);
    let sharer = pass.sharer.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        sharer.close().await;
    });
    let started = std::time::Instant::now();
    let err = run_agent(session, spec(&["sleep", "30"]))
        .await
        .unwrap_err();
    assert_eq!(err, guestpass_mcp::agent::SESSION_ENDED);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

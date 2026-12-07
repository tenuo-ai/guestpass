//! Runs an agent against a test pass the way `guestpass diagnose` does,
//! for trying agents locally, and prints the diagnosis the sharer's stub
//! reviewer approves as is. The sharer's tools are stubs: reads return a
//! fixed text and runs never finish.
//!
//! ```text
//! cargo build -p guestpass
//! cargo run -p guestpass-mcp --example local_diagnose -- target/debug/guestpass \
//!     claude -p --tools "" --strict-mcp-config --mcp-config {mcp-config} --allowedTools mcp__guestpass
//! ```
#![allow(clippy::unwrap_used)]

#[path = "../tests/common/mod.rs"]
mod common;

use guestpass_mcp::agent::{AgentSpec, run_agent};
use std::sync::Arc;
use std::time::Duration;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let guestpass = std::fs::canonicalize(args.next().expect("path to the guestpass binary"))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let mut pass = common::Pass::claim().await;
    let session = Arc::new(pass.session);
    // Without an API key, keep the real HOME so a logged-in agent can
    // find its credentials. `guestpass diagnose` never does this.
    let keep = match std::env::var_os("ANTHROPIC_API_KEY") {
        Some(_) => "ANTHROPIC_API_KEY",
        None => "HOME",
    };
    let env = [keep]
        .iter()
        .filter_map(|name| Some((name.to_string(), std::env::var(name).ok()?)))
        .collect();
    let spec = AgentSpec {
        argv: args.collect(),
        relay: vec![guestpass, "__mcp-relay".into()],
        env,
        prompt: "Issue #7: the build fails on my machine. Use the guestpass tools to look at \
                 what the reporter approved (skip run items: they never finish in this test), then \
                 answer with a two-line diagnosis."
            .into(),
        timeout: Duration::from_secs(120),
        isolation: None,
    };
    match run_agent(session.clone(), spec).await {
        Ok(draft) => {
            let bundle = session.review(&draft).await.unwrap();
            let approved = bundle.verify(pass.sharer.id().as_bytes()).unwrap();
            println!("{}", approved.text);
        }
        Err(e) => eprintln!("No diagnosis: {e}"),
    }
    drop(session);
    let outcome = pass.outcomes.recv().await.unwrap().unwrap();
    eprintln!("The sharer saw {} calls:", outcome.calls.len());
    for call in &outcome.calls {
        eprintln!("  {} {:?} {:?}", call.tool, call.authorized, call.error);
    }
    pass.sharer.close().await;
}

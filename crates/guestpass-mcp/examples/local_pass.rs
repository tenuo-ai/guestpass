//! Serves a test pass on stdin and stdout, for trying MCP clients locally.
//! The sharer is an in-process daemon with stub tools: reads return a fixed
//! text and runs never finish (cancel them). Summaries go to stderr.
//!
//! ```text
//! cargo run -p guestpass-mcp --example local_pass
//! ```
#![allow(clippy::unwrap_used)]

#[path = "../tests/common/mod.rs"]
mod common;

#[tokio::main]
async fn main() {
    let mut pass = common::Pass::claim().await;
    guestpass_mcp::serve(pass.session, rmcp::transport::stdio())
        .await
        .unwrap();
    let outcome = pass.outcomes.recv().await.unwrap().unwrap();
    eprintln!("The sharer saw {} calls:", outcome.calls.len());
    for call in &outcome.calls {
        eprintln!("  {} {:?} {:?}", call.tool, call.authorized, call.error);
    }
    eprintln!(
        "Run stopped: {}",
        pass.run_stopped.load(std::sync::atomic::Ordering::SeqCst)
    );
    pass.sharer.close().await;
}

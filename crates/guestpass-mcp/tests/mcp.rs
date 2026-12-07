//! The shim's MCP server, driven by an rmcp client, against a real daemon.
#![allow(clippy::unwrap_used)]

mod common;

use common::{Fixture, NOTES, RUN_ARGV, SECRET, text};
use serde_json::json;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[tokio::test]
async fn lists_the_tools_and_only_the_approved_items() {
    let f = Fixture::start().await;
    let tools: Vec<String> = f
        .client
        .list_all_tools()
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.name.into_owned())
        .collect();
    assert_eq!(
        tools,
        [
            "list_items",
            "request_item",
            "env_info",
            "list_dir",
            "read_file",
            "stat",
            "run"
        ]
    );

    // Item 4 is approved too, but the ceiling never allows it.
    let listing = f.call("list_items", json!({})).await;
    let items = listing.structured_content.unwrap();
    assert_eq!(items["total"], 2);
    assert_eq!(items["items"][0]["item"], 1);
    assert_eq!(items["items"][0]["path"], "notes.txt");
    assert_eq!(items["items"][1]["item"], 3);
    assert_eq!(items["items"][1]["argv"], json!(RUN_ARGV));

    let runs = f.call("list_items", json!({ "tool": "run" })).await;
    assert_eq!(runs.structured_content.unwrap()["total"], 1);

    // Answered by the shim: the sharer sees no calls.
    assert!(f.finish().await.calls.is_empty());
}

#[tokio::test]
async fn read_file_returns_the_file_text() {
    let f = Fixture::start().await;
    let result = f
        .call("read_file", json!({ "item": 1, "path": "notes.txt" }))
        .await;
    assert_eq!(result.is_error, Some(false));
    assert!(text(&result).contains(NOTES), "{result:?}");
    assert_eq!(result.structured_content.unwrap()["kind"], "read");
    let outcome = f.finish().await;
    assert_eq!(outcome.calls[0].authorized, Ok(1));
}

/// The shim signs only an approved item, with its tool and exactly its
/// path or argv, within the ceiling. Anything else is refused before it is
/// signed, and the sharer's machine never sees it.
#[tokio::test]
async fn calls_that_are_not_exactly_an_approved_item_are_never_sent() {
    let f = Fixture::start().await;
    for (tool, args) in [
        // In the manifest but not approved.
        ("read_file", json!({ "item": 2, "path": "private.txt" })),
        // Approved, but the path is not the item's.
        (
            "read_file",
            json!({ "item": 1, "path": "../.ssh/id_ed25519" }),
        ),
        // Approved, with another tool.
        ("stat", json!({ "item": 1, "path": "notes.txt" })),
        // Approved, but the argv is not the item's.
        ("run", json!({ "item": 3, "argv": ["node", "-e", "1"] })),
        // Not in the manifest.
        ("read_file", json!({ "item": 99, "path": "notes.txt" })),
        // Approved by the sharer's machine, but on the always-deny list.
        ("read_file", json!({ "item": 4, "path": SECRET })),
    ] {
        let result = f.call(tool, args).await;
        assert_eq!(result.is_error, Some(true));
        assert!(text(&result).starts_with("refused:"), "{result:?}");
    }
    // Malformed calls are answered by the shim too.
    let malformed = f.call("read_file", json!({ "item": 1 })).await;
    assert_eq!(malformed.is_error, Some(true));
    assert!(text(&malformed).contains("`path`"));

    let exact = f
        .call("read_file", json!({ "item": 1, "path": "notes.txt" }))
        .await;
    assert_eq!(exact.is_error, Some(false), "{exact:?}");
    let outcome = f.finish().await;
    assert_eq!(outcome.calls.len(), 1);
    assert_eq!(outcome.calls[0].authorized, Ok(1));
}

#[tokio::test]
async fn an_abandoned_call_is_cancelled_on_the_sharer() {
    let f = Fixture::start().await;
    let gave_up = tokio::time::timeout(
        Duration::from_millis(300),
        f.call("run", json!({ "item": 3, "argv": RUN_ARGV })),
    )
    .await;
    assert!(gave_up.is_err());

    // Calls are sent one at a time, so this one is answered only after the
    // sharer has stopped the run.
    let result = f
        .call("read_file", json!({ "item": 1, "path": "notes.txt" }))
        .await;
    assert_eq!(result.is_error, Some(false), "{result:?}");
    assert!(f.run_stopped.load(Ordering::SeqCst));

    let outcome = f.finish().await;
    let errors: Vec<Option<&str>> = outcome.calls.iter().map(|c| c.error.as_deref()).collect();
    assert_eq!(errors, [Some(guestpass_session::CANCELLED), None]);
}

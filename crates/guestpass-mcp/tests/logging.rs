//! Tool results never reach a log (§10.4), even at trace level. Its own test
//! binary, because it installs a `tracing` subscriber.
#![allow(clippy::unwrap_used)]

mod common;

use common::{Fixture, NOTES};
use serde_json::json;
use std::io::Write;
use std::sync::{Arc, Mutex};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::{LevelFilter, filter_fn};
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// Reads `notes.txt` through the MCP server with everything logged at
/// trace level, filtered by `payload_free` or not, and returns the log.
async fn log_of_a_read(filtered: bool) -> String {
    let log = Captured::default();
    let writer = log.clone();
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(move || writer.clone())
        .with_filter(LevelFilter::TRACE)
        .with_filter(filter_fn(move |meta| {
            !filtered || guestpass_mcp::payload_free(meta)
        }));
    let _default = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));

    let f = Fixture::start().await;
    let result = f
        .call("read_file", json!({ "item": 1, "path": "notes.txt" }))
        .await;
    assert_eq!(result.is_error, Some(false));
    f.finish().await;
    log.text()
}

#[tokio::test]
async fn file_contents_never_reach_the_log() {
    // Without the filter, rmcp logs the result: the check below is real.
    let unfiltered = log_of_a_read(false).await;
    assert!(unfiltered.contains(NOTES), "rmcp no longer logs results");

    let filtered = log_of_a_read(true).await;
    assert!(!filtered.contains(NOTES), "{filtered}");
    // The subscriber was working: other crates still log.
    assert!(!filtered.is_empty());
}

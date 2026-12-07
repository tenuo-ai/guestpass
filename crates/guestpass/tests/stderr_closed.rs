//! guestpass prints its messages to stderr, and must not panic when that
//! fails (main.rs): `guestpass share` would end before saving its receipt.
#![allow(clippy::unwrap_used)]

use std::process::{Command, Stdio};

#[test]
fn a_closed_stderr_is_no_reason_to_panic() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let status = Command::new(env!("CARGO_BIN_EXE_guestpass"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(writer)
        .status()
        .unwrap();
    // With no command, guestpass prints its usage and exits 2; a panic on
    // the failed write would exit 101.
    assert_eq!(status.code(), Some(2));
}

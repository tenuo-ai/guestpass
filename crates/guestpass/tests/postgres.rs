//! Real PostgreSQL TLS/authentication and live-session tests.
//! Run with scripts/test-postgres.sh (creates and removes its own container).
#![allow(clippy::unwrap_used)]
#[test]
#[ignore = "requires the TLS PostgreSQL fixture from scripts/test-postgres.sh"]
fn postgres_tools_end_to_end() {
    assert!(
        std::env::var_os("GUESTPASS_TEST_PG_FIXTURE").is_some(),
        "run scripts/test-postgres.sh"
    );
    let out = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/postgres_e2e.py"
        ))
        .arg(env!("CARGO_BIN_EXE_guestpass"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    print!("{}", String::from_utf8_lossy(&out.stdout));
}

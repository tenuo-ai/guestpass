//! `guestpass identity`: the default key a CI job's `GUESTPASS_KEY` names
//! is made once and kept, so running the command again never replaces it.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn identity(home: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_guestpass"))
        .arg("identity")
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_default_key_is_made_once_and_kept() {
    let home = tempfile::tempdir().unwrap();
    let first = identity(home.path(), &[]);
    let key = home.path().join(".guestpass/ci.key");
    let bytes = std::fs::read(&key).unwrap();
    assert_eq!(mode(&home.path().join(".guestpass")), 0o700);
    assert_eq!(mode(&key), 0o600);

    let second = identity(home.path(), &[]);
    assert_eq!(first, second, "the same public key both times");
    assert_eq!(
        std::fs::read(&key).unwrap(),
        bytes,
        "the private key is not rewritten"
    );
}

#[test]
fn out_makes_a_missing_folder_private() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("keys/ci/agent.key");
    identity(home.path(), &["--out", key.to_str().unwrap()]);
    assert_eq!(mode(&key), 0o600);
    assert_eq!(mode(&home.path().join("keys/ci")), 0o700);
    assert_eq!(mode(&home.path().join("keys")), 0o700);
}

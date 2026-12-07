//! Sessions between this build and past releases with the same wire
//! version, in both directions, over loopback: the claim with a stand-in
//! GitHub token, calls, a refused call, a step-up, the review and the post
//! job's check of the bundle. Each sharer's receipt is then checked by
//! `guestpass verify` of every binary passed on the command line.
//!
//! Usage: `guestpass-interop [GUESTPASS_BINARY...]` after `./fetch.sh`.

use anyhow::{Context, bail, ensure};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;
use std::path::{Path, PathBuf};

const REPO: &str = "vitejs/vite";
const RUN_ARGV: [&str; 2] = ["node", "--version"];
const RUN_STDOUT: &str = "v20.11.1\n";
const STEP_UP_PATH: &str = "src/db.mjs";
const TEST_KEY: &[u8] =
    include_bytes!("../../crates/guestpass-claims/tests/fixtures/test-github-oidc.pem");
const TEST_JWKS: &str = include_str!("../../crates/guestpass-claims/tests/fixtures/test-jwks.json");

/// The bot's diagnosis; the sharer removes passage 2.
const DRAFT: &str = "**Outcome:** reproduced\n\nThe notes mention a private detail.\n\n**Evidence**\n- `notes.txt` says `the build fails when the cache is cold`\n- `node --version` (exit 0): `v20.11.1`\n- `src/db.mjs` opens the database lazily";
const REMOVED_PASSAGE: u32 = 2;

fn file_text(path: &str) -> String {
    match path {
        "notes.txt" => "the build fails when the cache is cold\n".into(),
        _ => format!("// {path}\nexport const db = lazy(open);\n"),
    }
}

/// A GitHub Actions OIDC token for `audience`, signed with the test key.
/// Its key ID is not one GitHub publishes, so `guestpass verify` reports
/// the run as uncheckable rather than broken, and goes on to check the rest.
fn test_token(audience: &str, now: i64) -> Result<String, String> {
    let claims = json!({
        "iss": guestpass_claims::GITHUB_ACTIONS_ISSUER,
        "aud": audience,
        "exp": now + 300,
        "iat": now - 5,
        "nbf": now - 5,
        "repository": REPO,
        "repository_id": "123",
        "repository_owner_id": "456",
        "ref": "refs/heads/main",
        "job_workflow_ref": format!("{REPO}/.github/workflows/guestpass-triage.yml@refs/heads/main"),
        "event_name": "issue_comment",
        "actor_id": "789",
        "run_id": "1492810442",
        "runner_environment": "github-hosted",
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key-1".into());
    let key = EncodingKey::from_rsa_pem(TEST_KEY).map_err(|e| e.to_string())?;
    jsonwebtoken::encode(&header, &claims, &key).map_err(|e| e.to_string())
}

macro_rules! release {
    ($name:ident, $session:ident, $manifest:ident, $claims:ident, $proto:ident, $tools:ident) => {
        mod $name {
            use $claims as gc;
            use $manifest as gm;
            use $proto as gp;
            use $session as gs;
            use $tools as gt;
            pub const NAME: &str = stringify!($name);
            include!("side.rs");
        }
    };
}

release!(
    current,
    guestpass_session,
    guestpass_manifest,
    guestpass_claims,
    guestpass_proto,
    guestpass_tools
);
// Add past public releases with the same wire version here alongside
// interop/Cargo.toml and interop/fetch.sh once shipped.

/// One session: `sharer` shares, `bot` claims. Returns the receipt's path.
macro_rules! session {
    ($sharer:ident, $bot:ident, $dir:expr) => {{
        let label = format!(
            "sharer {} ({}) ⇄ bot {} ({})",
            $sharer::NAME,
            $sharer::VERSION,
            $bot::NAME,
            $bot::VERSION
        );
        let shared = $sharer::share().await.with_context(|| label.clone())?;
        let (addr, id) = (shared.addr.clone(), shared.endpoint_id);
        let bot = tokio::spawn(async move { $bot::work(addr, id).await });
        let receipt = shared.receipt().await.with_context(|| label.clone());
        let text = bot.await?.with_context(|| label.clone())?;
        let receipt = receipt?;
        ensure!(
            !text.contains("private detail"),
            "{label}: removed text was posted"
        );
        ensure!(text.contains("[removed by reporter]"), "{label}: {text}");
        let path = $dir.join(format!("sharer-{}-bot-{}.json", $sharer::NAME, $bot::NAME));
        std::fs::write(&path, serde_json::to_vec_pretty(&receipt)?)?;
        println!("✓ {label}: claim, calls, step-up, review, bundle");
        Ok::<PathBuf, anyhow::Error>(path)
    }};
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let binaries: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let dir = std::env::temp_dir().join(format!("guestpass-interop-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;

    let receipts = vec![session!(current, current, dir)?];

    for binary in &binaries {
        for receipt in &receipts {
            verify(binary, receipt).await?;
        }
    }
    std::fs::remove_dir_all(&dir)?;
    if binaries.is_empty() {
        println!("(no binaries given: receipts were not checked with `guestpass verify`)");
    }
    Ok(())
}

/// `guestpass verify` on a receipt: the session key, every call's warrant
/// chain and signature, and every kept output must check out. Only the
/// run's GitHub token cannot, as GitHub never signed it.
async fn verify(binary: &Path, receipt: &Path) -> anyhow::Result<()> {
    let out = tokio::process::Command::new(binary)
        .arg("verify")
        .arg(receipt)
        .output()
        .await
        .with_context(|| format!("running {}", binary.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let label = format!(
        "{} verify {}",
        binary.display(),
        receipt.file_name().unwrap_or_default().to_string_lossy()
    );
    if !out.status.success() {
        bail!(
            "{label} failed:\n{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for want in [
        "✓ The session key was vouched for by the ticket's endpoint.",
        "outputs kept here are exactly what the bot was sent",
    ] {
        ensure!(stdout.contains(want), "{label}: no {want:?} in\n{stdout}");
    }

    // The same receipt with one kept output changed must fail.
    let mut tampered: serde_json::Value = serde_json::from_slice(&std::fs::read(receipt)?)?;
    let text = tampered
        .pointer_mut("/sent/0/output/text")
        .context("the receipt keeps no read output")?;
    *text = json!(format!("{}!", text.as_str().unwrap_or_default()));
    let path = receipt.with_extension("tampered.json");
    std::fs::write(&path, serde_json::to_vec(&tampered)?)?;
    let out = tokio::process::Command::new(binary)
        .arg("verify")
        .arg(&path)
        .output()
        .await?;
    ensure!(!out.status.success(), "{label}: a changed output passed");
    println!("✓ {label}, and refuses it with an output changed");
    Ok(())
}

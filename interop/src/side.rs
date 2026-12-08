// One release's side of a session, included once per release by main.rs:
// `gs`, `gm`, `gc`, `gp` and `gt` name that release's session, manifest,
// claims, proto and tools crates. Only JSON and iroh types cross between
// releases, as only bytes on the wire do in a real session.

use anyhow::{Context, anyhow, bail, ensure};
use gc::{Expected, JwkSet};
use gm::{FileId, Manifest, Network, PolicyRef, Target};
use gs::messages::ItemRequest;
use gs::review::{Decision, Passage, Review};
use gs::{
    BoxFuture, Daemon, DaemonConfig, Executor, JwksVerifier, Outcome, Proposal, Reviewer,
    SessionError, StepUpAsk, StepUps, TokenSource, claim_as_bot,
};
use gt::ToolOutput;
use iroh::{Endpoint, EndpointAddr};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use tenuo::ConstraintValue;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

pub const VERSION: &str = gp::GUESTPASS_VERSION;

/// Item 1 `notes.txt` and 3 a run are approved; 2 `private.txt` is not.
fn manifest() -> Manifest {
    let read = |path: &str, ino| Target::Read {
        path: path.into(),
        max_bytes: 262_144,
        file_id: FileId { dev: 1, ino },
    };
    Manifest::from_groups(
        PolicyRef {
            source: crate::REPO.into(),
            commit: "3f9c2e1".into(),
        },
        vec![
            (
                "files".into(),
                vec![read("notes.txt", 10), read("private.txt", 11)],
            ),
            (
                "scripts".into(),
                // Decode the legacy wire shape so this fixture compiles with
                // releases both before and after optional run fields are added.
                vec![serde_json::from_value(json!({
                    "kind": "run",
                    "argv": crate::RUN_ARGV,
                    "binary_sha256": "9f2c",
                    "cwd": ".",
                    "timeout_s": 60,
                    "network": Network::Offline,
                    "env": {},
                })).expect("legacy run target is valid")],
            ),
        ],
    )
    .expect("the manifest is valid")
}

/// Reads return the file's stand-in text; the run prints a version.
struct StubTools;

impl Executor for StubTools {
    fn execute<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<ToolOutput, String>> {
        let output = match target {
            Target::Read { path, .. } => {
                let text = crate::file_text(path);
                Ok(ToolOutput::Read {
                    size: text.len() as u64,
                    text: Some(text),
                    truncated: false,
                    redactions: 0,
                })
            }
            Target::Run { .. } => Ok(ToolOutput::Run {
                exit_code: Some(0),
                stdout: crate::RUN_STDOUT.into(),
                stderr: String::new(),
                redactions: 0,
                isolation: "stand-in".into(),
                stopped: None,
            }),
            _ => Err("unexpected item".into()),
        };
        Box::pin(std::future::ready(output))
    }
}

/// Removes passage [`crate::REMOVED_PASSAGE`], posts the rest, and approves
/// every step-up.
struct Sharer;

impl Reviewer for Sharer {
    fn review<'a>(
        &'a self,
        _: &'a [Passage],
        _: &'a [gs::evidence::Check],
        _: &'a gs::record::Record,
    ) -> BoxFuture<'a, Option<Review>> {
        Box::pin(std::future::ready(Some(Review {
            decision: Decision::Post,
            removed: BTreeSet::from([crate::REMOVED_PASSAGE]),
        })))
    }

    fn approve<'a>(&'a self, _: &'a StepUpAsk) -> BoxFuture<'a, bool> {
        Box::pin(std::future::ready(true))
    }
}

/// Files under `src/` may be asked for.
struct SrcReads;

impl StepUps for SrcReads {
    fn propose(&self, request: &ItemRequest) -> Result<Proposal, String> {
        match request {
            ItemRequest::ReadFile { path } if path.starts_with("src/") => Ok(Proposal {
                selector: "sources".into(),
                target: Target::Read {
                    path: path.clone(),
                    max_bytes: 4096,
                    file_id: FileId { dev: 1, ino: 99 },
                },
                effect: format!("read `{path}`"),
                source: format!("It is in {}'s published policy.", crate::REPO),
                in_policy: true,
            }),
            _ => Err("it is outside the published policy".into()),
        }
    }
}

/// GitHub's token for the run, signed with the test key the daemon's
/// stand-in JWKS holds.
struct TestTokens;

impl TokenSource for TestTokens {
    fn token<'a>(&'a self, audience: &'a str) -> BoxFuture<'a, Result<String, SessionError>> {
        let token = crate::test_token(audience, gs::now_unix()).map_err(SessionError::Token);
        Box::pin(std::future::ready(token))
    }
}

async fn local_endpoint(alpn: bool) -> anyhow::Result<Endpoint> {
    let mut builder = Endpoint::builder(iroh::endpoint::presets::Minimal).bind_addr("127.0.0.1:0")?;
    if alpn {
        builder = builder.alpns(vec![gs::ALPN.to_vec()]);
    }
    Ok(builder.bind().await?)
}

/// A pass shared by this release's daemon on a loopback endpoint.
pub struct Shared {
    pub addr: EndpointAddr,
    pub endpoint_id: [u8; 32],
    endpoint: Endpoint,
    outcome: oneshot::Receiver<Result<Outcome, SessionError>>,
}

pub async fn share() -> anyhow::Result<Shared> {
    let endpoint = local_endpoint(true).await?;
    let mut addr = endpoint.addr();
    for _ in 0..100 {
        if addr.ip_addrs().next().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        addr = endpoint.addr();
    }
    let verifier = Arc::new(JwksVerifier {
        jwks: serde_json::from_str::<JwkSet>(crate::TEST_JWKS)?,
        expected: Expected {
            repository: crate::REPO.into(),
            repository_id: "123".into(),
            repository_owner_id: "456".into(),
            default_branch: "main".into(),
            workflows: vec!["guestpass-triage.yml".into()],
            sharer_actor_id: Some("789".into()),
            audience: String::new(),
        },
    });
    let config = DaemonConfig {
        approved: BTreeSet::from([1, 3]),
        pass_ttl: Duration::from_secs(600),
        claim_window: Duration::from_secs(900),
        handshake_timeout: Duration::from_secs(10),
    };
    let daemon = Daemon::new(
        endpoint.secret_key(),
        manifest(),
        verifier,
        Arc::new(StubTools),
        Arc::new(Sharer),
        config,
    )
    .map_err(|e| anyhow!("{e}"))?;
    daemon.take_requests(Arc::new(SrcReads));
    let (tx, outcome) = oneshot::channel();
    let ep = endpoint.clone();
    tokio::spawn(async move {
        if let Some(incoming) = ep.accept().await {
            let result = match incoming.await {
                Ok(conn) => daemon.handle(conn).await,
                Err(e) => Err(SessionError::Connection(e.to_string())),
            };
            let _ = tx.send(result);
        }
    });
    let endpoint_id = *endpoint.id().as_bytes();
    Ok(Shared {
        addr,
        endpoint_id,
        endpoint,
        outcome,
    })
}

impl Shared {
    /// Waits for the session to end and returns the sharer's receipt, as
    /// `guestpass share` saves it (receipt version 2).
    pub async fn receipt(self) -> anyhow::Result<Value> {
        let outcome = tokio::time::timeout(Duration::from_secs(60), self.outcome)
            .await
            .context("the daemon did not finish")??
            .map_err(|e| anyhow!("the daemon's session failed: {e}"))?;
        self.endpoint.close().await;
        if let Some(e) = &outcome.interrupted {
            bail!("the session was interrupted: {e}");
        }
        let review = outcome.review.as_ref().context("no review")?;
        ensure!(review.decision == Decision::Post, "the review was not posted");
        ensure!(outcome.calls.len() == 4, "{} calls", outcome.calls.len());
        ensure!(outcome.requests.len() == 1, "{:?}", outcome.requests);
        ensure!(outcome.manifest.items.len() == 4, "the step-up was not added");
        ensure!(outcome.approval.is_some(), "no approval");
        Ok(json!({
            "version": 2,
            "sharer": gs::messages::B64::encode(&self.endpoint_id),
            "root": outcome.root,
            "root_binding": outcome.root_binding,
            "manifest": outcome.manifest,
            "record": outcome.record,
            "checks": outcome.checks,
            "decision": review.decision,
            "removed": review.removed,
            "approval": outcome.approval,
            "sent": outcome.sent,
        }))
    }
}

/// Claims the pass at `addr` as the bot and works through a session: two
/// calls, a refused one, a step-up and the call it allows, then the
/// review. Returns the approved text, checked as the post job checks it.
pub async fn work(addr: EndpointAddr, sharer: [u8; 32]) -> anyhow::Result<String> {
    let endpoint = local_endpoint(false).await?;
    let session = claim_as_bot(&endpoint, addr, &TestTokens, tenuo::SigningKey::generate())
        .await
        .map_err(|e| anyhow!("the claim failed: {e}"))?;

    let read = session.call_item(1).await.map_err(|e| anyhow!("call 1: {e}"))?;
    match read.output {
        Ok(ToolOutput::Read { text: Some(t), .. }) if t == crate::file_text("notes.txt") => {}
        other => bail!("call 1 read {other:?}"),
    }
    let run = session.call_item(3).await.map_err(|e| anyhow!("call 3: {e}"))?;
    match run.output {
        Ok(ToolOutput::Run {
            exit_code: Some(0),
            stdout,
            ..
        }) if stdout == crate::RUN_STDOUT => {}
        other => bail!("call 3 ran {other:?}"),
    }
    // Not approved: this shim would not sign it, so it is sent raw, and
    // the sharer refuses it.
    let unapproved = session.item(2).context("no item 2")?;
    let args = HashMap::from([
        ("item".to_string(), ConstraintValue::Integer(2)),
        ("path".to_string(), ConstraintValue::String("private.txt".into())),
    ]);
    let tool = unapproved.target.tool().name();
    if let Ok(called) = session
        .call_raw(&session.chain_for(1), session.holder(), tool, args)
        .await
    {
        bail!("an unapproved item was answered: {called:?}");
    }

    let added = session
        .request_item(
            ItemRequest::ReadFile {
                path: crate::STEP_UP_PATH.into(),
            },
            "to see how the database is opened",
        )
        .await
        .map_err(|e| anyhow!("the step-up failed: {e}"))?;
    let read = session
        .call_item(added.id)
        .await
        .map_err(|e| anyhow!("the step-up item's call: {e}"))?;
    match read.output {
        Ok(ToolOutput::Read { text: Some(t), .. }) if t == crate::file_text(crate::STEP_UP_PATH) => {}
        other => bail!("the step-up item read {other:?}"),
    }

    let bundle = session
        .review(crate::DRAFT)
        .await
        .map_err(|e| anyhow!("the review failed: {e}"))?;
    let approved = bundle
        .verify(&sharer)
        .map_err(|e| anyhow!("the bundle does not verify: {e}"))?;
    ensure!(approved.calls_verified == 3, "{} calls verified", approved.calls_verified);
    ensure!(approved.removed == 1, "{} removed", approved.removed);
    session.finish().await;
    endpoint.close().await;
    Ok(approved.text)
}

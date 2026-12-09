//! A sharer's daemon and a claimed shim over local iroh endpoints, with the
//! shim's MCP server connected to an rmcp client over an in-memory pipe.
#![allow(clippy::unwrap_used, dead_code)]

use guestpass_claims::{Expected, GITHUB_ACTIONS_ISSUER, JwkSet};
use guestpass_manifest::{FileId, Manifest, Network, PolicyRef, Target};
use guestpass_session::review::{Decision, Passage, Review};
use guestpass_session::{
    ALPN, BoxFuture, Daemon, DaemonConfig, Executor, JwksVerifier, Outcome, Reviewer, SessionError,
    ShimSession, TokenSource, claim_as_bot,
};
use guestpass_tools::ToolOutput;
use iroh::Endpoint;
use iroh::endpoint::presets;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rmcp::model::{CallToolRequestParams, CallToolResult, JsonObject};
use rmcp::service::{RoleClient, RunningService, ServiceExt};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tenuo::SigningKey;
use tokio::sync::mpsc;

const TEST_KEY: &[u8] =
    include_bytes!("../../../guestpass-claims/tests/fixtures/test-github-oidc.pem");
const TEST_JWKS: &str = include_str!("../../../guestpass-claims/tests/fixtures/test-jwks.json");

/// What `notes.txt` contains on the sharer's machine.
pub const NOTES: &str = "file text that must never reach a log 7f3a91";

pub const RUN_ARGV: [&str; 2] = ["node", "--version"];

/// A file on the always-deny list, which this sharer's machine offers anyway.
pub const SECRET: &str = ".env.local";

/// Items: 1 `notes.txt` and 3 a run are approved; 2 `private.txt` is not.
/// 4 is [`SECRET`], approved, as a modified sharer's machine could.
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
                "files".into(),
                vec![read("notes.txt", 10), read("private.txt", 11)],
            ),
            (
                "scripts".into(),
                vec![Target::Run {
                    argv: RUN_ARGV.map(String::from).to_vec(),
                    params: Default::default(),
                    host_grants: None,
                    binary_sha256: "9f2c".into(),
                    cwd: ".".into(),
                    timeout_s: 60,
                    network: Network::Offline,
                    env: Default::default(),
                }],
            ),
            ("secrets".into(), vec![read(SECRET, 12)]),
        ],
    )
    .unwrap()
}

/// Reads return [`NOTES`]; a run never finishes until it is stopped.
struct StubTools {
    notes: String,
    run_stopped: Arc<AtomicBool>,
}

struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Executor for StubTools {
    fn execute<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<ToolOutput, String>> {
        match target {
            Target::Read { .. } => Box::pin(std::future::ready(Ok(ToolOutput::Read {
                text: Some(self.notes.clone()),
                size: self.notes.len() as u64,
                truncated: false,
                redactions: 0,
            }))),
            Target::Run { .. } => {
                let stopped = SetOnDrop(self.run_stopped.clone());
                Box::pin(async move {
                    let _stopped = stopped;
                    std::future::pending().await
                })
            }
            _ => Box::pin(std::future::ready(Err("unexpected item".into()))),
        }
    }
}

/// Posts every diagnosis as is.
struct PostAsIs;

impl Reviewer for PostAsIs {
    fn review<'a>(
        &'a self,
        _: &'a [Passage],
        _: &'a [guestpass_session::evidence::Check],
        _record: &'a guestpass_session::record::Record,
    ) -> BoxFuture<'a, Option<Review>> {
        Box::pin(std::future::ready(Some(Review {
            decision: Decision::Post,
            removed: BTreeSet::new(),
        })))
    }
}

struct TestTokens;

impl TokenSource for TestTokens {
    fn token<'a>(&'a self, audience: &'a str) -> BoxFuture<'a, Result<String, SessionError>> {
        let now = guestpass_session::now_unix();
        let claims = json!({
            "iss": GITHUB_ACTIONS_ISSUER,
            "aud": audience,
            "exp": now + 300,
            "iat": now - 5,
            "nbf": now - 5,
            "repository": "vitejs/vite",
            "repository_id": "123",
            "repository_owner_id": "456",
            "ref": "refs/heads/main",
            "job_workflow_ref": "vitejs/vite/.github/workflows/guestpass-triage.yml@refs/heads/main",
            "event_name": "issue_comment",
            "actor_id": "789",
            "run_id": "1492810442"
        });
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key-1".into());
        let token = jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(TEST_KEY).unwrap(),
        )
        .map_err(|e| SessionError::Token(e.to_string()));
        Box::pin(std::future::ready(token))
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

/// A pass shared by a local daemon and claimed by a local shim.
pub struct Pass {
    pub session: ShimSession,
    pub outcomes: mpsc::UnboundedReceiver<Result<Outcome, SessionError>>,
    pub run_stopped: Arc<AtomicBool>,
    pub sharer: Endpoint,
    pub bot: Endpoint,
}

impl Pass {
    pub async fn claim() -> Pass {
        Self::claim_with_notes(NOTES).await
    }

    pub async fn claim_with_notes(notes: &str) -> Pass {
        let sharer = local_endpoint(true).await;
        let mut addr = sharer.addr();
        for _ in 0..100 {
            if addr.ip_addrs().next().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            addr = sharer.addr();
        }
        let run_stopped = Arc::new(AtomicBool::new(false));
        let verifier = Arc::new(JwksVerifier {
            jwks: serde_json::from_str::<JwkSet>(TEST_JWKS).unwrap(),
            expected: Expected {
                repository: "vitejs/vite".into(),
                repository_id: "123".into(),
                repository_owner_id: "456".into(),
                default_branch: "main".into(),
                workflows: vec!["guestpass-triage.yml".into()],
                sharer_actor_id: Some("789".into()),
                audience: String::new(),
            },
        });
        let tools = Arc::new(StubTools {
            notes: notes.into(),
            run_stopped: run_stopped.clone(),
        });
        let config = DaemonConfig {
            approved: BTreeSet::from([1, 3, 4]),
            pass_ttl: Duration::from_secs(600),
            claim_window: Duration::from_secs(900),
            handshake_timeout: Duration::from_secs(5),
        };
        let daemon = Daemon::new(
            sharer.secret_key(),
            manifest(),
            verifier,
            tools,
            Arc::new(PostAsIs),
            config,
        )
        .unwrap();
        let (tx, outcomes) = mpsc::unbounded_channel();
        let ep = sharer.clone();
        tokio::spawn(async move {
            if let Some(incoming) = ep.accept().await {
                let conn = incoming.await.unwrap();
                let _ = tx.send(daemon.handle(conn).await);
            }
        });

        let bot = local_endpoint(false).await;
        let session = claim_as_bot(&bot, addr, &TestTokens, SigningKey::generate())
            .await
            .unwrap();
        Pass {
            session,
            outcomes,
            run_stopped,
            sharer,
            bot,
        }
    }
}

pub struct Fixture {
    pub client: RunningService<RoleClient, ()>,
    pub outcomes: mpsc::UnboundedReceiver<Result<Outcome, SessionError>>,
    pub run_stopped: Arc<AtomicBool>,
    pub server: tokio::task::JoinHandle<Result<(), String>>,
    sharer: Endpoint,
}

impl Fixture {
    pub async fn start() -> Fixture {
        let pass = Pass::claim().await;
        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        let (session, bot) = (pass.session, pass.bot);
        let server = tokio::spawn(async move {
            let _bot = bot;
            guestpass_mcp::serve(session, server_io).await
        });
        let client = ().serve(client_io).await.unwrap();
        Fixture {
            client,
            outcomes: pass.outcomes,
            run_stopped: pass.run_stopped,
            server,
            sharer: pass.sharer,
        }
    }

    pub async fn call(&self, tool: &str, args: Value) -> CallToolResult {
        let Value::Object(args) = args else {
            panic!("arguments must be an object")
        };
        self.client
            .call_tool(CallToolRequestParams::new(tool.to_string()).with_arguments(args))
            .await
            .unwrap()
    }

    /// Disconnects the agent and returns the sharer's record of the session.
    pub async fn finish(mut self) -> Outcome {
        self.client.cancel().await.unwrap();
        self.server.await.unwrap().unwrap();
        let outcome = self.outcomes.recv().await.unwrap().unwrap();
        self.sharer.close().await;
        outcome
    }
}

/// The text of every content block, joined.
pub fn text(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|block| block.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(o) => o,
        _ => panic!("not an object"),
    }
}

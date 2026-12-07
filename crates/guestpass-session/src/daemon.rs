//! The sharer's side: verifies the bot's claim, mints its warrant, and
//! authorizes every call (spec §7.1, §8).

use crate::evidence::{self, Check, Used};
use crate::messages::{
    B64, Incoming, ItemRequest, ToDaemon, ToShim, decode_warrant, encode_warrant, read_msg,
    write_msg,
};
use crate::record::{
    self, CallOutcome, ClaimProof, Entry, Record, RunNetwork, Sandbox, Sent, Start,
};
use crate::review::{self, Decision, Passage, Review};
use crate::{BoxFuture, CANCELLED, SessionError, binding_message, now_unix, version_mismatch};
use futures_util::FutureExt;
use guestpass_authz::{Denial, Session, mint_claimant, mint_step_up};
use guestpass_claims::{ClaimError, Expected, JwkSet, VerifiedBot, verify_token};
use guestpass_manifest::{Manifest, Target, Tool};
use guestpass_proto::{GUESTPASS_VERSION, PROTOCOL_VERSION};
use guestpass_tools::{RunContext, ToolOutput};
use iroh::endpoint::{Connection, SendStream};
use rand::RngCore;
use std::collections::BTreeSet;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tenuo::{PublicKey, Signature, SigningKey};

/// Checks a bot's identity token for this connection's audience. Async
/// because a production verifier may need to refetch GitHub's keys.
pub trait BotVerifier: Send + Sync {
    fn verify<'a>(
        &'a self,
        token: &'a str,
        audience: &'a str,
        now: i64,
    ) -> BoxFuture<'a, Result<VerifiedBot, ClaimError>>;
}

/// Verifies against a fixed JWKS and the claims the sharer approved.
pub struct JwksVerifier {
    pub jwks: JwkSet,
    pub expected: Expected,
}

impl BotVerifier for JwksVerifier {
    fn verify<'a>(
        &'a self,
        token: &'a str,
        audience: &'a str,
        now: i64,
    ) -> BoxFuture<'a, Result<VerifiedBot, ClaimError>> {
        let expected = Expected {
            audience: audience.to_string(),
            ..self.expected.clone()
        };
        let result = verify_token(token, &self.jwks, &expected, now);
        Box::pin(std::future::ready(result))
    }
}

/// Executes authorized items. Production uses [`RunContext`], which runs
/// the real tools; tests can substitute a stub.
pub trait Executor: Send + Sync {
    fn execute<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<ToolOutput, String>>;

    /// How runs are isolated, for the record.
    fn sandbox(&self) -> Option<Sandbox> {
        None
    }
}

impl Executor for RunContext {
    fn execute<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<ToolOutput, String>> {
        Box::pin(async move {
            // Errors can quote paths and command output: scrubbed too.
            guestpass_tools::execute(target, self).await.map_err(|e| {
                guestpass_tools::redact::redact_with(&e.to_string(), &self.secrets).text
            })
        })
    }

    fn sandbox(&self) -> Option<Sandbox> {
        Some(Sandbox {
            mechanism: self.isolation.mechanism().into(),
            loopback: self.isolation.loopback(),
            home_secrets: self.isolation.protects_home_secrets(),
            project_secrets: self.isolation.protects_project_secrets(),
        })
    }
}

/// The sharer's side of a session: sees the claim and each call as they
/// happen, and reviews the bot's diagnosis (§10.7).
pub trait Reviewer: Send + Sync {
    /// `passages` are numbered from 1 in the answer's `removed`; `checks`
    /// are the evidence checks of each (§10.7). `None` means no answer, for
    /// example because the sharer was away; nothing is posted.
    /// `record` is the session record as it would be posted with the
    /// diagnosis, so the sharer can see it before choosing.
    fn review<'a>(
        &'a self,
        passages: &'a [Passage],
        checks: &'a [Check],
        record: &'a Record,
    ) -> BoxFuture<'a, Option<Review>>;

    /// A bot's claim was accepted.
    fn claimed(&self, _bot: &VerifiedBot) {}

    /// A call was answered, refused or cancelled.
    fn called(&self, _call: &CallRecord) {}

    /// Asks whether to add one requested item (§8.4). No answer is a no.
    fn approve<'a>(&'a self, _ask: &'a StepUpAsk) -> BoxFuture<'a, bool> {
        Box::pin(std::future::ready(false))
    }

    /// A request was refused without asking the sharer, and why. The bot
    /// is told only that it was not added.
    fn request_refused(&self, _request: &ItemRequest, _why: &str) {}
}

/// Turns a bot's request into one exact item, or says why not (§8.4):
/// the ceiling, the published policy's selectors (ask tier first), its
/// `outside` setting and the items the sharer removed.
pub trait StepUps: Send + Sync {
    fn propose(&self, request: &ItemRequest) -> Result<Proposal, String>;
}

/// A requested item, resolved and ready to put to the sharer.
#[derive(Debug, Clone)]
pub struct Proposal {
    /// The selector it falls under, or `outside` when the policy allows
    /// asking for items it does not describe.
    pub selector: String,
    pub target: Target,
    /// The effect in words: "read `src/db.mjs` (210 bytes, full contents,
    /// redacted)".
    pub effect: String,
    /// Where the item comes from: "in owner/repo's published policy", or a
    /// warning that it is not.
    pub source: String,
    pub in_policy: bool,
}

/// What the sharer is asked.
#[derive(Debug, Clone)]
pub struct StepUpAsk {
    pub proposal: Proposal,
    /// The bot's words, cleaned of control characters and cut to length.
    pub reason: String,
    /// Prompts left after this one.
    pub remaining: u32,
}

/// Most step-up prompts per session, and how many declines in a row stop
/// further prompts (§8.5).
pub const MAX_STEP_UP_PROMPTS: u32 = 5;
pub const MAX_DECLINES_IN_A_ROW: u32 = 3;
/// Most requests refused without asking the sharer (outside the policy,
/// not in the project, ...) before every further request is refused: each
/// one would otherwise be a free probe of the sharer's machine.
pub const MAX_UNASKED_REFUSALS: u32 = 10;
/// What the bot hears when a request is not added, whatever the reason:
/// the reason can depend on what exists on the sharer's machine, so it
/// stays there (§8.4).
pub const NOT_ADDED: &str = "not available in this session; the reason is private. Do not retry \
    or attribute this to a reporter decision";
/// How long the sharer has to answer one prompt.
const APPROVE_WAIT: Duration = Duration::from_secs(180);
/// Longest reason shown.
const MAX_REASON_CHARS: usize = 300;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub approved: BTreeSet<u32>,
    pub pass_ttl: Duration,
    /// How long after sharing a claim is accepted (§7.1).
    pub claim_window: Duration,
    /// How long an unauthenticated connection may take to claim (§11.2).
    pub handshake_timeout: Duration,
}

/// The record of one claimed session, for receipts and the live view.
#[derive(Debug)]
pub struct Outcome {
    pub bot: VerifiedBot,
    pub calls: Vec<CallRecord>,
    /// The sharer's answer to the diagnosis, if the bot sent one.
    pub review: Option<Review>,
    /// Each request for another item and what became of it.
    pub requests: Vec<String>,
    /// Everything the bot did, as signed with the approval (§13).
    pub record: Record,
    /// The manifest at the end, step-ups included.
    pub manifest: Manifest,
    /// The evidence checks of the kept passages and the session key's
    /// approval, when the sharer answered the review.
    pub checks: Vec<Check>,
    pub approval: Option<B64>,
    /// The session key and the ticket endpoint's signature over it.
    pub root: B64,
    pub root_binding: B64,
    /// What each call sent the bot, for the sharer's receipt only.
    pub sent: Vec<Sent>,
    /// What ended the session early, after the claim: the connection
    /// failed, or the bot sent something it should not have. `None` when
    /// the bot finished or the sharer stopped the session.
    pub interrupted: Option<SessionError>,
}

/// One call: what was asked, whether it was authorized, and whether the
/// tool then succeeded. Outputs are not kept here.
#[derive(Debug)]
pub struct CallRecord {
    pub tool: String,
    pub authorized: Result<u32, Denial>,
    pub error: Option<String>,
    /// Why a run was stopped early; its output so far was still returned.
    pub stopped: Option<String>,
}

pub struct Daemon {
    endpoint_id: [u8; 32],
    root: SigningKey,
    /// The endpoint key's signature over `root`'s public key.
    root_binding: [u8; 64],
    session: Mutex<Session>,
    verifier: Arc<dyn BotVerifier>,
    executor: Arc<dyn Executor>,
    reviewer: Arc<dyn Reviewer>,
    config: DaemonConfig,
    shared_at: Instant,
    claimed: Mutex<bool>,
    step_ups: std::sync::OnceLock<Arc<dyn StepUps>>,
    /// Set by [`Daemon::stop`]: a claimed session ends at once, stopping
    /// a running call, and returns its record so far.
    stop: tokio::sync::watch::Sender<bool>,
    /// One handshake at a time until the pass is claimed (spec §11.2):
    /// tickets are public, so anyone can dial one.
    handshake: tokio::sync::Semaphore,
    /// Connections waiting for the handshake slot.
    waiting: AtomicU32,
    /// Handshakes that failed; at [`MAX_FAILED_HANDSHAKES`] the pass stops
    /// accepting connections.
    failed: AtomicU32,
}

/// Most failed handshakes before a pass stops accepting connections
/// (spec §11.2).
pub const MAX_FAILED_HANDSHAKES: u32 = 10;

/// Most connections waiting for the handshake slot; more are refused.
const MAX_WAITING: u32 = 8;

/// A connection that completed its claim, ready to be served.
struct Claim {
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
    bot: VerifiedBot,
    holder: B64,
    holder_key: PublicKey,
    manifest: Manifest,
    manifest_hash: [u8; 32],
    /// What ties the record to the bot's run (§13).
    proof: ClaimProof,
}

/// What a claimed session has done so far.
struct Served {
    record: Record,
    used: Vec<Used>,
    calls: Vec<CallRecord>,
    sent: Vec<Sent>,
    requests: Vec<String>,
    review: Option<Review>,
    checks: Vec<Check>,
    approval: Option<B64>,
}

impl Daemon {
    /// `endpoint_key` is the key of the endpoint named in the ticket.
    pub fn new(
        endpoint_key: &iroh::SecretKey,
        manifest: Manifest,
        verifier: Arc<dyn BotVerifier>,
        executor: Arc<dyn Executor>,
        reviewer: Arc<dyn Reviewer>,
        config: DaemonConfig,
    ) -> Result<Arc<Daemon>, SessionError> {
        let root = SigningKey::generate();
        let root_binding = endpoint_key
            .sign(&review::root_binding_message(&root.public_key().to_bytes()))
            .to_bytes();
        let session = Session::new(root.public_key(), manifest)?;
        Ok(Arc::new(Daemon {
            endpoint_id: *endpoint_key.public().as_bytes(),
            root,
            root_binding,
            session: Mutex::new(session),
            verifier,
            executor,
            reviewer,
            config,
            shared_at: Instant::now(),
            claimed: Mutex::new(false),
            step_ups: std::sync::OnceLock::new(),
            stop: tokio::sync::watch::Sender::new(false),
            handshake: tokio::sync::Semaphore::new(1),
            waiting: AtomicU32::new(0),
            failed: AtomicU32::new(0),
        }))
    }

    /// Ends a claimed session now, as when the sharer stops it: a running
    /// call is stopped (its process group killed), a pending request or
    /// review goes unanswered, and [`Daemon::handle`] returns the record so
    /// far, so the sharer keeps a receipt of what was sent.
    pub fn stop(&self) {
        self.stop.send_replace(true);
    }

    /// Resolves once [`Daemon::stop`] has been called.
    async fn stopping(&self) {
        let mut stopped = self.stop.subscribe();
        let _ = stopped.wait_for(|s| *s).await;
    }

    /// Lets the bot request items one at a time. Without this, every
    /// request is refused.
    pub fn take_requests(&self, step_ups: Arc<dyn StepUps>) {
        let _ = self.step_ups.set(step_ups);
    }

    /// The handshake up to a granted pass. Until the token verifies, any
    /// failure is [`SessionError::Unverified`]: it says nothing the peer
    /// chose, and the peer is refused within one handshake timeout.
    async fn claim(&self, conn: &Connection) -> Result<Claim, SessionError> {
        let deadline = self.config.handshake_timeout;
        let (mut send, recv, nonce, oidc_token, holder, binding) =
            match tokio::time::timeout(deadline, self.hello(conn)).await {
                Ok(Ok(opened)) => opened,
                Ok(Err(e)) => return Err(SessionError::Unverified(e.to_string())),
                Err(_) => {
                    conn.close(0u32.into(), b"timeout");
                    return Err(SessionError::Unverified("timed out".into()));
                }
            };
        if self.shared_at.elapsed() > self.config.claim_window {
            return refuse(
                &mut send,
                "the claim window for this pass has closed".into(),
            )
            .await;
        }

        let bot_endpoint = *conn.remote_id().as_bytes();
        let audience = guestpass_claims::audience(&self.endpoint_id, &bot_endpoint, &nonce);
        let bot = match self
            .verifier
            .verify(&oidc_token, &audience, now_unix())
            .await
        {
            Ok(bot) => bot,
            Err(e) => return refuse(&mut send, e.to_string()).await,
        };

        let holder_bytes: [u8; 32] = holder.decode()?;
        let holder_key = PublicKey::from_bytes(&holder_bytes)?;
        let binding_sig = Signature::from_bytes(&binding.decode()?)?;
        if holder_key
            .verify(
                &binding_message(&bot_endpoint, &nonce, &holder_bytes),
                &binding_sig,
            )
            .is_err()
        {
            return refuse(
                &mut send,
                "the holder key is not bound to this connection".into(),
            )
            .await;
        }

        let already_claimed = {
            let mut claimed = self.claimed.lock().map_err(|_| poisoned())?;
            std::mem::replace(&mut *claimed, true)
        };
        if already_claimed {
            return refuse(&mut send, "this pass has already been claimed".into()).await;
        }

        let (warrant, manifest) = {
            let session = self.session.lock().map_err(|_| poisoned())?;
            let warrant = mint_claimant(
                &self.root,
                holder_key.clone(),
                session.manifest(),
                &self.config.approved,
                self.config.pass_ttl,
            )?;
            (warrant, session.manifest().clone())
        };
        let manifest_hash = manifest
            .hash()
            .map_err(|e| SessionError::Protocol(e.to_string()))?;
        write_msg(
            &mut send,
            &ToShim::Granted {
                warrant: encode_warrant(&warrant)?,
                manifest: manifest.clone(),
                root_binding: B64::encode(&self.root_binding),
            },
        )
        .await?;
        let proof = ClaimProof {
            token: oidc_token,
            bot_endpoint: B64::encode(&bot_endpoint),
            nonce: B64::encode(&nonce),
            binding,
        };
        Ok(Claim {
            send,
            recv,
            bot,
            holder,
            holder_key,
            manifest,
            manifest_hash,
            proof,
        })
    }

    /// Hello, the challenge and the bot's claim message, as sent.
    #[allow(clippy::type_complexity)]
    async fn hello(
        &self,
        conn: &Connection,
    ) -> Result<
        (
            iroh::endpoint::SendStream,
            iroh::endpoint::RecvStream,
            [u8; 16],
            String,
            B64,
            B64,
        ),
        SessionError,
    > {
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| SessionError::Connection(e.to_string()))?;

        let hello: ToDaemon = read_msg(&mut recv)
            .await?
            .ok_or_else(|| SessionError::Protocol("closed before hello".into()))?;
        let (helper_version, helper_wire) = match hello {
            ToDaemon::Hello {
                protocol,
                version,
                wire,
            } if protocol == PROTOCOL_VERSION => (version, wire),
            ToDaemon::Hello { protocol, .. } => {
                let reason = format!(
                    "this pass speaks guestpass protocol {PROTOCOL_VERSION}, the helper speaks {protocol}; use a guestpass release that speaks protocol {PROTOCOL_VERSION}."
                );
                return refuse(&mut send, reason).await;
            }
            _ => return Err(SessionError::Protocol("expected hello".into())),
        };
        if !guestpass_proto::compatible(helper_version.as_deref(), helper_wire) {
            return refuse(
                &mut send,
                version_mismatch("helper", helper_version.as_deref()),
            )
            .await;
        }

        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        write_msg(
            &mut send,
            &ToShim::Challenge {
                nonce: B64::encode(&nonce),
                sharer: B64::encode(&self.endpoint_id),
                version: Some(GUESTPASS_VERSION.into()),
                wire: Some(guestpass_proto::WIRE_VERSION),
            },
        )
        .await?;

        let claim: ToDaemon = read_msg(&mut recv)
            .await?
            .ok_or_else(|| SessionError::Protocol("closed before claim".into()))?;
        let ToDaemon::BotClaim {
            oidc_token,
            holder,
            binding,
        } = claim
        else {
            return Err(SessionError::Protocol("expected a bot claim".into()));
        };

        Ok((send, recv, nonce, oidc_token, holder, binding))
    }

    /// Whether the pass has stopped accepting connections, after
    /// [`MAX_FAILED_HANDSHAKES`] failed ones.
    pub fn refusing(&self) -> bool {
        self.failed.load(Ordering::Relaxed) >= MAX_FAILED_HANDSHAKES
    }

    /// Serves one incoming connection to completion. Before a claim
    /// verifies, a connection is anyone's: what it sent is never put in
    /// the error (see [`SessionError::Unverified`]), one handshake runs at
    /// a time, and after [`MAX_FAILED_HANDSHAKES`] the pass accepts no more.
    /// After the claim it returns the session's [`Outcome`] however the
    /// session ended, with what ended it early in
    /// [`Outcome::interrupted`], so the sharer keeps a receipt of what was
    /// sent.
    pub async fn handle(self: Arc<Self>, conn: Connection) -> Result<Outcome, SessionError> {
        if self.refusing() {
            conn.close(0u32.into(), b"refused");
            return Err(SessionError::Unverified(
                "this pass accepts no more connections".into(),
            ));
        }
        if self.waiting.fetch_add(1, Ordering::Relaxed) >= MAX_WAITING {
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            self.failed.fetch_add(1, Ordering::Relaxed);
            conn.close(0u32.into(), b"busy");
            return Err(SessionError::Unverified(
                "too many connections were waiting".into(),
            ));
        }
        let permit = self.handshake.acquire().await;
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        let claimed = self.claim(&conn).await;
        drop(permit);
        let Claim {
            mut send,
            recv,
            bot,
            holder,
            holder_key,
            manifest,
            manifest_hash,
            proof,
        } = match claimed {
            Ok(claim) => claim,
            Err(e) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };
        let start = Start {
            manifest: B64::encode(&manifest_hash),
            policy_source: manifest.policy.source.clone(),
            policy_commit: manifest.policy.commit.clone(),
            repository: bot.repository.clone(),
            workflow: bot.workflow.clone(),
            workflow_sha: bot.workflow_sha.clone(),
            run_id: bot.run_id.clone(),
            actor_id: bot.actor_id.clone(),
            holder: holder.clone(),
            at: now_unix(),
            runner: bot.runner_environment.clone(),
            workflow_check: bot.workflow_check.clone(),
            sandbox: self.executor.sandbox(),
            repository_id: Some(bot.repository_id.clone()),
            claim: Some(proof),
        };
        let mut served = Served {
            record: Record::new(start),
            used: Vec::new(),
            calls: Vec::new(),
            sent: Vec::new(),
            requests: Vec::new(),
            review: None,
            checks: Vec::new(),
            approval: None,
        };
        let mut incoming = Incoming::<ToDaemon>::spawn(recv);
        // A panic from here on (in a reviewer's callback, say) ends the
        // session like any other failure: what was done so far is still
        // returned, so a receipt is still saved.
        let serving = async {
            self.reviewer.claimed(&bot);
            self.serve(&mut send, &mut incoming, &holder_key, &mut served)
                .await
        };
        let interrupted = match AssertUnwindSafe(serving).catch_unwind().await {
            Ok(served) => served.err(),
            Err(panic) => Some(SessionError::Internal(panic_message(&*panic))),
        };
        // Read even after a panic elsewhere poisoned the lock: the receipt
        // needs the manifest, and nothing writes it from here on.
        let manifest = self
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .manifest()
            .clone();
        Ok(Outcome {
            bot,
            calls: served.calls,
            review: served.review,
            requests: served.requests,
            record: served.record,
            manifest,
            checks: served.checks,
            approval: served.approval,
            root: B64::encode(&self.root.public_key().to_bytes()),
            root_binding: B64::encode(&self.root_binding),
            sent: served.sent,
            interrupted,
        })
    }

    /// The claimed session, until the bot finishes it, the sharer stops it
    /// or it fails. Everything done is put in `s` as it happens, so a
    /// failure still leaves the record so far and every output sent.
    async fn serve(
        &self,
        send: &mut SendStream,
        incoming: &mut Incoming<ToDaemon>,
        holder_key: &PublicKey,
        s: &mut Served,
    ) -> Result<(), SessionError> {
        let claimed_at = Instant::now();
        let (mut prompts, mut declines, mut refusals) = (0u32, 0u32, 0u32);
        loop {
            let msg = tokio::select! {
                msg = incoming.next() => match msg {
                    Some(msg) => msg,
                    None => return Ok(()),
                },
                () = self.stopping() => return Ok(()),
            };
            let (id, chain, tool, args, pop) = match msg? {
                ToDaemon::Call {
                    id,
                    chain,
                    tool,
                    args,
                    pop,
                } => (id, chain, tool, args, pop),
                // The call it names has already finished.
                ToDaemon::Cancel { .. } => continue,
                ToDaemon::Review { passages } => return self.review(send, &passages, s).await,
                ToDaemon::RequestItem { request, reason } => {
                    let ttl = self.config.pass_ttl.saturating_sub(claimed_at.elapsed());
                    let (reply, line) = tokio::select! {
                        answered = self.step_up(
                            &request,
                            &reason,
                            holder_key.clone(),
                            ttl,
                            &mut prompts,
                            &mut declines,
                            &mut refusals,
                        ) => answered,
                        () = self.stopping() => return Ok(()),
                        // The bot left: nobody is there to use the item, so
                        // the sharer is not kept at the prompt. A review is
                        // different: its prompt stays, since the sharer can
                        // still keep the diagnosis for themselves.
                        msg = incoming.next() => return peer_during_prompt(msg),
                    };
                    let (added, refused) = match &reply {
                        ToShim::ItemAdded { item, .. } => (Some(item.id), None),
                        ToShim::ItemNotAdded { .. } => (None, Some("not added".to_string())),
                        _ => (None, None),
                    };
                    // The record is posted with the diagnosis. What the bot
                    // asked for is kept only when the sharer added it (it
                    // is then an item they approved); its reason never is.
                    // Neither was reviewed for posting.
                    s.record.entries.push(Entry::Request {
                        request: match added {
                            Some(_) => request.clone(),
                            None => record::unrecorded(&request),
                        },
                        reason: String::new(),
                        added,
                        refused,
                        at: now_unix(),
                    });
                    s.requests.push(line);
                    if !self.send_unless_stopped(send, &reply).await? {
                        return Ok(());
                    }
                    continue;
                }
                _ => return Err(SessionError::Protocol("expected a call".into())),
            };
            let received_at = now_unix();
            let authorized = self.authorize_call(&chain, holder_key, &tool, &args, &pop);
            let (reply, error, stopped) = match &authorized {
                Ok((item, target)) => {
                    // Calls run one at a time. While one runs, the helper may
                    // only cancel it; dropping the execution stops it.
                    let execution = self.executor.execute(target);
                    tokio::pin!(execution);
                    // `Err` when the call cannot finish: the sharer stopped
                    // the session or the helper left (`None`), or the helper
                    // sent something it should not have.
                    let result = loop {
                        tokio::select! {
                            result = &mut execution => break Ok(result),
                            // The sharer stopped the session: the call is
                            // dropped, which kills its process group.
                            () = self.stopping() => break Err(None),
                            msg = incoming.next() => match msg {
                                Some(Ok(ToDaemon::Cancel { id: cancelled })) if cancelled == id => {
                                    break Ok(Err(CANCELLED.to_string()));
                                }
                                Some(Ok(ToDaemon::Cancel { .. })) => {}
                                Some(Ok(_)) => {
                                    break Err(Some(SessionError::Protocol(
                                        "a call arrived while another was running".into(),
                                    )));
                                }
                                Some(Err(e)) => break Err(Some(e)),
                                // The helper left; stop the call and end.
                                None => break Err(None),
                            },
                        }
                    };
                    let result = match result {
                        Ok(result) => result,
                        Err(ended) => {
                            s.record.call(
                                &tool,
                                &args,
                                &chain,
                                &pop,
                                received_at,
                                CallOutcome::Cancelled {
                                    item: *item,
                                    target: record::describe(target),
                                },
                            );
                            let call = CallRecord {
                                tool,
                                authorized: Ok(*item),
                                error: Some(CANCELLED.into()),
                                stopped: None,
                            };
                            s.calls.push(call);
                            self.reviewer.called(&s.calls[s.calls.len() - 1]);
                            return ended.map_or(Ok(()), Err);
                        }
                    };
                    let (output, error) = match result {
                        Ok(output) => (Some(output), None),
                        Err(e) => (None, Some(e)),
                    };
                    let stopped = match &output {
                        Some(ToolOutput::Run { stopped, .. }) => stopped.clone(),
                        _ => None,
                    };
                    let outcome = match (&output, &error) {
                        (Some(out), _) => CallOutcome::Answered {
                            item: *item,
                            target: record::describe(target),
                            output: B64::encode(&s.record.output_hash(out)),
                            exit_code: match out {
                                ToolOutput::Run { exit_code, .. } => *exit_code,
                                _ => None,
                            },
                            stopped: stopped.clone(),
                            network: RunNetwork::of(target),
                        },
                        (None, e) => match e.as_deref() {
                            Some(CANCELLED) => CallOutcome::Cancelled {
                                item: *item,
                                target: record::describe(target),
                            },
                            _ => CallOutcome::Failed {
                                item: *item,
                                target: record::describe(target),
                            },
                        },
                    };
                    s.record
                        .call(&tool, &args, &chain, &pop, received_at, outcome);
                    if output.is_some() || error.as_deref().is_some_and(|e| e != CANCELLED) {
                        s.sent.push(Sent {
                            entry: s.record.entries.len() as u32,
                            output: output.clone(),
                            error: error.clone(),
                        });
                    }
                    s.used.push(Used {
                        target: target.clone(),
                        output: output.clone(),
                    });
                    let reply = ToShim::CallResult {
                        id,
                        item: Some(*item),
                        denied: None,
                        output,
                        error: error.clone(),
                    };
                    (reply, error, stopped)
                }
                Err(denial) => {
                    // A refused call is recorded by kind only: its arguments,
                    // warrants and signature are the bot's own, unchecked,
                    // and would be posted without the sharer's review.
                    s.record.entries.push(Entry::Call {
                        tool: Tool::from_name(&tool)
                            .map_or("unknown", Tool::name)
                            .to_string(),
                        args: Default::default(),
                        chain: Vec::new(),
                        pop: B64::encode(&[]),
                        at: received_at,
                        outcome: CallOutcome::Refused {
                            reason: denial.kind(),
                        },
                    });
                    let reply = ToShim::CallResult {
                        id,
                        item: None,
                        denied: Some(denial.to_string()),
                        output: None,
                        error: None,
                    };
                    (reply, None, None)
                }
            };
            // Kept before the reply is sent: if sending fails part of it may
            // still have left, so the receipt keeps it.
            let call = CallRecord {
                tool,
                authorized: authorized.map(|(id, _)| id),
                error,
                stopped,
            };
            s.calls.push(call);
            self.reviewer.called(&s.calls[s.calls.len() - 1]);
            if !self.send_unless_stopped(send, &reply).await? {
                return Ok(());
            }
        }
    }

    /// Sends `msg`, unless the sharer stops the session first (`false`):
    /// a bot that stops reading must not keep the session, and with it the
    /// sharer's receipt, from ending.
    async fn send_unless_stopped(
        &self,
        send: &mut SendStream,
        msg: &ToShim,
    ) -> Result<bool, SessionError> {
        tokio::select! {
            sent = write_msg(send, msg) => sent.map(|()| true),
            () = self.stopping() => Ok(false),
        }
    }

    /// Asks the sharer about a diagnosis and sends their signed answer.
    /// One request for another item (§8.4). Returns the answer for the bot
    /// and a line for the record.
    #[allow(clippy::too_many_arguments)]
    async fn step_up(
        &self,
        request: &ItemRequest,
        reason: &str,
        holder: PublicKey,
        ttl: Duration,
        prompts: &mut u32,
        declines: &mut u32,
        refusals: &mut u32,
    ) -> (ToShim, String) {
        let not = |why: String| {
            let record = format!("{request:?}: not added, {why}");
            (
                ToShim::ItemNotAdded {
                    reason: NOT_ADDED.into(),
                },
                record,
            )
        };
        // Refused without asking the sharer: the bot hears only that it
        // was not added; the sharer sees why.
        let unasked = |why: String, refusals: &mut u32| {
            *refusals += 1;
            self.reviewer.request_refused(request, &why);
            let record = format!("{request:?}: not added, {why}");
            (
                ToShim::ItemNotAdded {
                    reason: NOT_ADDED.into(),
                },
                record,
            )
        };
        if *refusals >= MAX_UNASKED_REFUSALS {
            return not(format!(
                "{MAX_UNASKED_REFUSALS} requests were refused, so no more are considered; work with the approved items"
            ));
        }
        let Some(step_ups) = self.step_ups.get() else {
            return not("this pass does not take requests for more items".into());
        };
        if *declines >= MAX_DECLINES_IN_A_ROW {
            return not(format!(
                "the sharer declined {MAX_DECLINES_IN_A_ROW} requests in a row, so no more are asked; work with the approved items"
            ));
        }
        if *prompts >= MAX_STEP_UP_PROMPTS {
            return not(format!(
                "this session's {MAX_STEP_UP_PROMPTS} requests are used up; work with the approved items"
            ));
        }
        if ttl.is_zero() {
            return not("the pass has expired".into());
        }
        let proposal = match step_ups.propose(request) {
            Ok(p) => p,
            Err(why) => return unasked(why, refusals),
        };
        let existing = self.session.lock().ok().and_then(|session| {
            session
                .manifest()
                .items
                .iter()
                .find(|item| item.target == proposal.target)
                .map(|item| item.id)
        });
        if let Some(id) = existing {
            // Counted, so asking again for shared items cannot keep the
            // sharer's machine resolving and hashing for the whole pass.
            *refusals += 1;
            return not(format!("that is already item {id}; use it directly"));
        }
        let reason: String = review::without_hidden(reason)
            .trim()
            .chars()
            .take(MAX_REASON_CHARS)
            .collect();
        // A reason that asks the sharer for what guestpass never asks for
        // cannot be legitimate, so the sharer is not asked to weigh it.
        if let Some(kind) = crate::never_ask::never_asks(&reason) {
            return unasked(
                format!("its reason {kind}, which guestpass never asks of you"),
                refusals,
            );
        }
        *prompts += 1;
        let ask = StepUpAsk {
            proposal: proposal.clone(),
            reason,
            remaining: MAX_STEP_UP_PROMPTS - *prompts,
        };
        let approved = tokio::time::timeout(APPROVE_WAIT, self.reviewer.approve(&ask))
            .await
            .unwrap_or(false);
        if !approved {
            *declines += 1;
            return not(NOT_ADDED.into());
        }
        *declines = 0;
        let added = self
            .session
            .lock()
            .map_err(|_| "poisoned".to_string())
            .and_then(|mut session| {
                let id = session
                    .append(&proposal.selector, proposal.target.clone())
                    .map_err(|e| e.to_string())?;
                let item = session
                    .manifest()
                    .get(id)
                    .cloned()
                    .ok_or("lost the new item")?;
                let warrant = mint_step_up(&self.root, holder, session.manifest(), id, ttl)
                    .map_err(|e| e.to_string())?;
                Ok((item, warrant))
            });
        match added.and_then(|(item, w)| Ok((item, encode_warrant(&w).map_err(|e| e.to_string())?)))
        {
            Ok((item, warrant)) => {
                let record = format!("{}: added as item {}", proposal.effect, item.id);
                (ToShim::ItemAdded { item, warrant }, record)
            }
            Err(e) => not(format!("could not add it: {e}")),
        }
    }

    /// Checks the draft's evidence against the session, asks the sharer,
    /// and sends their answer signed over the passages, the record and the
    /// checks of the kept passages. Once sent, the answer is kept in `s`.
    async fn review(
        &self,
        send: &mut SendStream,
        passages: &[review::SaltedPassage],
        s: &mut Served,
    ) -> Result<(), SessionError> {
        let shown: Vec<Passage> = passages.iter().map(|p| p.passage.clone()).collect();
        let offered: Vec<Target> = self
            .session
            .lock()
            .map_err(|_| poisoned())?
            .manifest()
            .items
            .iter()
            .map(|i| i.target.clone())
            .collect();
        let checks = evidence::check(&shown, &s.used, &offered);
        let record = &s.record;
        let answer = match review::check_for_review(passages) {
            Err(e) => Err(e),
            Ok(commitment) => match tokio::select! {
                answered = self.reviewer.review(&shown, &checks, record) => answered,
                // Unanswered: nothing is approved for posting.
                () = self.stopping() => return Ok(()),
            } {
                None => Err(review::NO_ANSWER.into()),
                Some(answer)
                    if answer.removed.iter().any(|&id| {
                        id == 0 || usize::try_from(id).map_or(true, |id| id > shown.len())
                    }) =>
                {
                    Err("the review named a passage that does not exist".into())
                }
                // A decline shares nothing: every passage is removed, so
                // no text of it reaches the bot's artifact.
                Some(answer) if answer.decision == Decision::Decline => Ok((
                    commitment,
                    Review {
                        decision: Decision::Decline,
                        removed: (1..=shown.len() as u32).collect(),
                    },
                )),
                Some(answer) => Ok((commitment, answer)),
            },
        };
        let digests = |kept: &[Check]| -> Result<_, String> {
            Ok((record.digest()?, review::checks_digest(kept)?))
        };
        let (reply, review, kept, approval) = match answer {
            Ok((commitment, answer)) => {
                let kept: Vec<Check> = checks
                    .iter()
                    .filter(|c| !answer.removed.contains(&c.passage))
                    .cloned()
                    .collect();
                match digests(&kept) {
                    Ok((record_digest, checks_digest)) => {
                        let msg = review::approval_message(
                            answer.decision,
                            &commitment,
                            &answer.removed,
                            &record_digest,
                            &checks_digest,
                        );
                        let approval = B64::encode(&self.root.sign(&msg).to_bytes());
                        let reply = ToShim::Reviewed {
                            decision: answer.decision,
                            removed: answer.removed.iter().copied().collect(),
                            approval: approval.clone(),
                            record: Box::new(record.clone()),
                            checks: kept.clone(),
                        };
                        (reply, Some(answer), kept, Some(approval))
                    }
                    Err(reason) => (ToShim::Refused { reason }, None, Vec::new(), None),
                }
            }
            Err(reason) => (ToShim::Refused { reason }, None, Vec::new(), None),
        };
        if !self.send_unless_stopped(send, &reply).await? {
            return Ok(());
        }
        // Sent, so it stays in the receipt even if the session is stopped
        // while the bot reads it.
        (s.review, s.checks, s.approval) = (review, kept, approval);
        let _ = send.finish();
        tokio::select! {
            _ = tokio::time::timeout(Duration::from_secs(10), send.stopped()) => {}
            () = self.stopping() => {}
        }
        Ok(())
    }

    /// Authorizes one call by `holder`, the key that claimed the pass.
    fn authorize_call(
        &self,
        chain: &[B64],
        holder: &PublicKey,
        tool: &str,
        args: &std::collections::HashMap<String, tenuo::ConstraintValue>,
        pop: &B64,
    ) -> Result<(u32, Target), Denial> {
        let malformed = |what: &str| Denial::Unauthorized(format!("malformed {what}"));
        let chain = chain
            .iter()
            .map(decode_warrant)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| malformed("warrant chain"))?;
        let pop = pop
            .decode::<64>()
            .ok()
            .and_then(|b| Signature::from_bytes(&b).ok())
            .ok_or_else(|| malformed("proof of possession"))?;
        let session = self
            .session
            .lock()
            .map_err(|_| Denial::Unauthorized("internal error".into()))?;
        session
            .authorize(&chain, holder, tool, args, &pop)
            .map(|item| (item.id, item.target.clone()))
    }
}

/// What the bot's side did while the sharer was asked for one more item.
/// No request is legal then. The stream closing ends the session, a
/// transport failure stays a failure, and anything else is a protocol
/// error: it is never taken for the sharer's answer.
fn peer_during_prompt(message: Option<Result<ToDaemon, SessionError>>) -> Result<(), SessionError> {
    match message {
        None => Ok(()),
        Some(Err(error)) => Err(error),
        Some(Ok(_)) => Err(SessionError::Protocol(
            "a message arrived while the sharer was being asked".into(),
        )),
    }
}

fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    match (panic.downcast_ref::<&str>(), panic.downcast_ref::<String>()) {
        (Some(message), _) => (*message).to_string(),
        (_, Some(message)) => message.clone(),
        _ => "a panic".into(),
    }
}

fn poisoned() -> SessionError {
    SessionError::Protocol("internal state lock poisoned".into())
}

async fn refuse<T>(
    send: &mut iroh::endpoint::SendStream,
    reason: String,
) -> Result<T, SessionError> {
    write_msg(
        send,
        &ToShim::Refused {
            reason: reason.clone(),
        },
    )
    .await?;
    let _ = send.finish();
    // Keep the connection open until the refusal is delivered, so the helper
    // sees the reason rather than a dropped connection.
    let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
    Err(SessionError::Refused(reason))
}

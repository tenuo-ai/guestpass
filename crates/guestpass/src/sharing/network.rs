use super::{Host, Ticket};
use anyhow::{Result, ensure};
use guestpass_session::messages::{B64, read_msg, write_msg};
use guestpass_session::room::{parse_key, public, random_id};
use iroh::{Endpoint, endpoint::presets};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tenuo::{Signature, SigningKey};

pub(super) const ALPN: &[u8] = b"guestpass/sharing/2";
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum Request {
    Claim {
        invitation: String,
        secret: String,
    },
    ClaimManaged {
        invitation: String,
        secret: String,
        gateway: String,
    },
    Status {
        grant: String,
    },
    Call {
        grant: String,
        item: u32,
        pop: B64,
    },
    CallMcp {
        grant: String,
        item: u32,
        pop: B64,
        arguments: Value,
        /// The id the host gave when it said this call waits for the
        /// owner: the same call, asked again with a fresh proof.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        answered: Option<String>,
    },
    Delegate {
        grant: String,
        name: String,
        chain: Vec<B64>,
    },
    /// A visit to a public demo: admitted at once, if the host runs one.
    DemoClaim {
        gateway: String,
    },
    /// The guest is finished: its own access ends now.
    Leave {
        grant: String,
    },
    /// The guest asks a machine that waits for requests to be let in. No
    /// invitation was sent: what speaks for the guest is its key, which
    /// the owner keeps. `want` is one line on what it needs.
    Ask {
        want: String,
    },
    /// The guest asks for one more item: a file, a folder's names or an
    /// exact command. The session's owner key answers.
    Want {
        grant: String,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        argv: Vec<String>,
        reason: String,
        /// In a session whose guests answer their own requests: what the
        /// person at the guest's keyboard said when its guestpass asked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asked_user: Option<bool>,
        /// With that answer: the `seen` the host gave for what the person
        /// was shown. An answer counts only for that very item.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asked_about: Option<String>,
    },
    /// How a request made with `Want` stands.
    Wanted {
        want: String,
    },
    /// The owner, from another machine, under the key named with --owner:
    /// `status`, or `approve` or `deny` with a request's id.
    Owner {
        action: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
}
#[derive(Serialize, Deserialize)]
struct Envelope {
    holder: B64,
    request: Request,
    signature: B64,
}
#[derive(Serialize, Deserialize)]
struct Challenge {
    nonce: String,
    endpoint: String,
    root: B64,
}
fn binding(challenge: &Challenge, holder: &B64, request: &Request) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(
        &json!({"domain":"guestpass/sharing/2/request", "nonce":challenge.nonce,
        "endpoint":challenge.endpoint, "root":challenge.root, "holder":holder, "request":request}),
    )?)
}
pub(super) async fn endpoint() -> Result<Endpoint> {
    endpoint_as(None).await
}
/// As [`endpoint`], under a key that lasts when one is given: the
/// endpoint's address is that key's public half, so it stays the same
/// from one session to the next.
pub(super) async fn endpoint_as(key: Option<iroh::SecretKey>) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::N0)
        .clear_ip_transports()
        .alpns(vec![ALPN.to_vec()]);
    if let Some(key) = key {
        builder = builder.secret_key(key);
    }
    let endpoint = builder.bind().await?;
    tokio::time::timeout(Duration::from_secs(20), endpoint.online()).await?;
    Ok(endpoint)
}
/// An endpoint for `guestpass demo`, on 127.0.0.1 only: no IPv6 socket on
/// every interface, no relay, and no port mapping, which would probe the
/// local router. It knows no other endpoint than `known`.
pub(super) async fn local_endpoint(known: Option<iroh::EndpointAddr>) -> Result<Endpoint> {
    let lookup = iroh::address_lookup::memory::MemoryLookup::new();
    if let Some(known) = known {
        lookup.add_endpoint_info(known);
    }
    Ok(Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .address_lookup(lookup)
        .bind_addr("127.0.0.1:0")?
        .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?)
}
/// The host answered, and its answer was no. Any other failure means the
/// host could not be asked.
#[derive(Debug)]
pub(super) struct Refused(String);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Refused {}
/// The host answered that it is running as many calls as it takes at once.
/// Nothing was checked or recorded, and the same call can be made again.
#[derive(Debug)]
pub(super) struct Busy;
impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(BUSY)
    }
}
impl std::error::Error for Busy {}
/// The host answered that it refused the call before running anything:
/// the grant, the holder or the proof did not stand. Only then can the
/// same call be made again, under a grant that does stand, with nothing
/// run twice.
#[derive(Debug)]
pub(super) struct NotRun;
impl std::fmt::Display for NotRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REFUSED)
    }
}
impl std::error::Error for NotRun {}
/// The owner was asked about this call and it did not run: they said no,
/// or (`answered` false) did not answer in time. Said to the guest as it
/// is, so an agent does not take it for a fault and try again blindly.
#[derive(Debug)]
pub(super) struct OwnerSaidNo {
    pub answered: bool,
}
impl OwnerSaidNo {
    pub fn text(&self) -> &'static str {
        match self.answered {
            true => {
                "The owner was asked to approve this call and refused it. It did not run. Do not make it again unless they ask you to."
            }
            false => {
                "The owner was asked to approve this call and did not answer in time. It did not run. Tell them what you need it for before asking again."
            }
        }
    }
}
impl std::fmt::Display for OwnerSaidNo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text())
    }
}
impl std::error::Error for OwnerSaidNo {}
/// The call waits for the owner's approval, under this id. Nothing ran:
/// the caller asks again, with the id, until the owner has answered.
#[derive(Debug)]
pub(super) struct Waits(pub String);
impl std::fmt::Display for Waits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the owner's approval is needed for this call")
    }
}
impl std::error::Error for Waits {}
/// A call that failed on the host for one of a few reasons the guest is
/// told: each is a code on the wire and a fixed text here, so no path or
/// error from the host's machine reaches the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Failed {
    /// The file or program the item names is not there any more.
    Missing,
    /// It changed since the owner approved it.
    Changed,
    /// The file grew past what can be read.
    TooLarge,
    /// The command created a protected entry, which was removed.
    Protected,
    /// The command created a protected entry that could not be removed.
    ProtectedLeft,
}
impl Failed {
    fn of(error: &anyhow::Error) -> Option<Self> {
        use guestpass_tools::{ToolError, run::RunError};
        let run = |e: &RunError| match e {
            RunError::NotFound(_) => Some(Failed::Missing),
            RunError::BinaryChanged { .. } => Some(Failed::Changed),
            RunError::CreatedProtected(_) => Some(Failed::Protected),
            RunError::NotRemoved(_) => Some(Failed::ProtectedLeft),
            _ => None,
        };
        error.chain().find_map(|cause| {
            if let Some(tool) = cause.downcast_ref::<ToolError>() {
                return match tool {
                    ToolError::NotFound(_) => Some(Failed::Missing),
                    ToolError::Changed(_) => Some(Failed::Changed),
                    ToolError::TooLarge(_) => Some(Failed::TooLarge),
                    ToolError::Run(e) => run(e),
                    _ => None,
                };
            }
            cause.downcast_ref::<RunError>().and_then(run)
        })
    }
    pub fn code(&self) -> &'static str {
        match self {
            Failed::Missing => "missing",
            Failed::Changed => "changed",
            Failed::TooLarge => "too_large",
            Failed::Protected => "protected",
            Failed::ProtectedLeft => "protected_left",
        }
    }
    fn from_code(code: &str) -> Option<Self> {
        [
            Failed::Missing,
            Failed::Changed,
            Failed::TooLarge,
            Failed::Protected,
            Failed::ProtectedLeft,
        ]
        .into_iter()
        .find(|f| f.code() == code)
    }
    pub fn text(&self) -> &'static str {
        match self {
            Failed::Missing => {
                "The file or program this item names is no longer on the machine that shares it. Tell its owner; your access has not changed."
            }
            Failed::Changed => {
                "The file or program this item names has changed since the owner approved it, so it was not used. Tell its owner; your access has not changed."
            }
            Failed::TooLarge => {
                "The file has grown past what can be read. Tell its owner; your access has not changed."
            }
            Failed::Protected => {
                "The command created a file where code could later run outside the sandbox (such as .git, .claude or CI settings). guestpass removed it and did not send the output. Your access has not changed."
            }
            Failed::ProtectedLeft => {
                "The command created a file where code could later run outside the sandbox (such as .git, .claude or CI settings), and guestpass could not remove it. The output was not sent, and the owner was told."
            }
        }
    }
}
impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text())
    }
}
impl std::error::Error for Failed {}
/// What a call is told when the host did not answer: nothing says whether
/// the call reached it.
pub(super) const NO_ANSWER: &str = "The machine that shares this guestpass did not answer. Its session may have ended or it went offline, and this call may or may not have run. Ask its owner before trying again.";
/// As [`NO_ANSWER`], when the host did not answer before the call was
/// sent.
pub(super) const NOT_SENT: &str = "The machine that shares this guestpass did not answer, so the call was not sent. Its session may have ended or it went offline. Ask its owner.";
/// Whether a request failed without any answer from the host: every
/// answer it gives is one of these.
pub(super) fn unanswered(error: &anyhow::Error) -> bool {
    !(error.is::<Refused>()
        || error.is::<NotRun>()
        || error.is::<Busy>()
        || error.is::<Waits>()
        || error.is::<OwnerSaidNo>()
        || error.is::<Failed>()
        || error.is::<super::remote::AccessEnded>())
}
const REFUSED: &str =
    "Request refused, expired, revoked, or failed. Ask the owner to check the session.";
pub(super) const BUSY: &str = "The host is running as many calls as it takes at once. Make this call again in a moment, with fewer calls at a time. Your access has not changed.";
pub(super) async fn rpc(
    endpoint: &Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
    request: Request,
) -> Result<Value> {
    rpc_sent(
        endpoint,
        ticket,
        key,
        request,
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await
}
/// As [`rpc`]. `sent` turns true once the signed request is on its way: a
/// failure after that leaves open whether the host acted on it.
pub(super) async fn rpc_sent(
    endpoint: &Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
    request: Request,
    sent: &std::sync::atomic::AtomicBool,
) -> Result<Value> {
    exchange(
        endpoint,
        &ticket.endpoint,
        Some(&ticket.root),
        key,
        request,
        sent,
    )
    .await
    .map(|(value, _)| value)
}
/// Asks the machine at `address` to be let in, under `key`, and gives the
/// ticket to ask about the answer with. The address is the public half of
/// the key the machine's endpoint answers under, and the connection is
/// made to that key and no other: who answers is the machine addressed.
/// Its session's key is learnt here and kept in the ticket, so every
/// later request is checked against it.
pub(super) async fn ask(
    endpoint: &Endpoint,
    address: &str,
    key: &SigningKey,
    want: &str,
) -> Result<Ticket> {
    let (value, root) = exchange(
        endpoint,
        address,
        None,
        key,
        Request::Ask { want: want.into() },
        &std::sync::atomic::AtomicBool::new(false),
    )
    .await?;
    Ok(Ticket {
        version: 2,
        endpoint: address.into(),
        root,
        id: value["pending"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("the machine's answer names no request"))?
            .into(),
        secret: None,
    })
}
/// One request to a host and its answer, with the key of the host's
/// session. `root` is that key when the caller knows it: an answer under
/// another is refused.
async fn exchange(
    endpoint: &Endpoint,
    address: &str,
    root: Option<&B64>,
    key: &SigningKey,
    request: Request,
    sent: &std::sync::atomic::AtomicBool,
) -> Result<(Value, B64)> {
    tokio::time::timeout(Duration::from_secs(130), async {
        let remote: iroh::EndpointId = address.parse()?;
        let conn = endpoint.connect(remote, ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        // Opening a QUIC stream isn't visible remotely until data is sent.
        write_msg(&mut send, &2u32).await?;
        let challenge: Challenge = read_msg(&mut recv)
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing challenge"))?;
        ensure!(
            root.is_none_or(|root| challenge.root == *root) && challenge.endpoint == address,
            "host identity changed"
        );
        let holder = public(&key.public_key());
        let signature = B64::encode(
            &key.sign(&binding(&challenge, &holder, &request)?)
                .to_bytes(),
        );
        sent.store(true, std::sync::atomic::Ordering::Relaxed);
        write_msg(
            &mut send,
            &Envelope {
                holder,
                request,
                signature,
            },
        )
        .await?;
        let value: Value = read_msg(&mut recv)
            .await?
            .ok_or_else(|| anyhow::anyhow!("host disconnected"))?;
        conn.close(0u32.into(), b"complete");
        if value["busy"] == true {
            return Err(Busy.into());
        }
        if let Some(waits) = value["waits"].as_str() {
            return Err(Waits(waits.into()).into());
        }
        if let Some(answered) = value["owner_answered"].as_bool() {
            return Err(OwnerSaidNo { answered }.into());
        }
        if value["not_run"] == true {
            return Err(NotRun.into());
        }
        if let Some(failed) = value["failed"].as_str().and_then(Failed::from_code) {
            return Err(failed.into());
        }
        if let Some(error) = value.get("error") {
            return Err(Refused(error.as_str().unwrap_or("request refused").into()).into());
        }
        Ok((value, challenge.root))
    })
    .await?
}
/// How long a call waits for the owner's approval before it is refused.
pub(super) const OWNER_WAIT: Duration =
    Duration::from_secs(guestpass_session::room::OWNER_WAIT_SECONDS);
/// Guest connections answered at one time.
pub(super) const CONNECTIONS: usize = 32;
/// Connections that have not yet sent a signed request, at one time. One
/// costs little and has [`ARRIVAL`] to send it, so that opening connections
/// and saying nothing does not keep guests out.
const ARRIVING: usize = 256;
/// From a connection's first packet to its signed request.
const ARRIVAL: Duration = Duration::from_secs(10);
/// How long an answer is given to arrive before its connection is closed.
pub(super) const DELIVERY: Duration = Duration::from_secs(60);

pub(super) async fn serve(endpoint: Endpoint, host: Arc<Host>) {
    let slots = host.connections.clone();
    let arriving = Arc::new(tokio::sync::Semaphore::new(ARRIVING));
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let Ok(arrival) = arriving.clone().try_acquire_owned() else { incoming.refuse(); continue; };
                let host = host.clone();
                let slots = slots.clone();
                tasks.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(135), async {
                        // Until its signed request is in, a connection holds no
                        // place among those being answered.
                        let (arrival, _conn, mut send, envelope) = tokio::time::timeout(ARRIVAL, async {
                            let conn = incoming.await?;
                            let (mut send, mut recv) = conn.accept_bi().await?;
                            let version: Option<u32> = read_msg(&mut recv).await?;
                            ensure!(version == Some(2), "wrong version");
                            let challenge = Challenge { nonce: random_id(), endpoint: host.endpoint.clone(), root: host.room.lock().await.root() };
                            write_msg(&mut send, &challenge).await?;
                            let envelope: Envelope = read_msg(&mut recv).await?.ok_or_else(|| anyhow::anyhow!("no request"))?;
                            ensure!(serde_json::to_vec(&envelope)?.len() <= 65536, "request too large");
                            parse_key(&envelope.holder)?.verify(&binding(&challenge, &envelope.holder, &envelope.request)?, &Signature::from_bytes(&envelope.signature.decode::<64>()?)?)?;
                            Ok::<_, anyhow::Error>((arrival, conn, send, envelope))
                        }).await??;
                        let Ok(_permit) = slots.try_acquire_owned() else {
                            // Every place is taken: said as it is, and the caller tries again.
                            // It stays counted among the arriving while that is delivered,
                            // and is given no longer for it than it had to arrive.
                            write_msg(&mut send, &json!({"error":BUSY,"busy":true})).await?;
                            send.finish()?;
                            let _ = tokio::time::timeout(ARRIVAL, send.stopped()).await;
                            return Ok(());
                        };
                        drop(arrival);
                        let result = dispatch(&host, &envelope.holder, envelope.request).await;
                        // Never send internal paths or execution errors to a guest.
                        let value = match result {
                            Ok(value) => value,
                            // Busy is said as it is: it tells nothing about the session, and the caller should try again.
                            Err(error) if error.is::<Busy>() => json!({"error":BUSY,"busy":true}),
                            // Refused before anything ran: said in the same words as any refusal, and marked, so the caller knows nothing would run twice.
                            // Held for the owner: the caller asks again with this id.
                            Err(error) if error.is::<Waits>() => json!({"error":REFUSED,"not_run":true,"waits":error.downcast_ref::<Waits>().map(|w| w.0.clone())}),
                            // The owner's own no: said as theirs. Nothing ran.
                            Err(error) if error.is::<OwnerSaidNo>() => json!({"error":REFUSED,"not_run":true,"owner_answered":error.downcast_ref::<OwnerSaidNo>().is_some_and(|no| no.answered)}),
                            Err(error) if error.is::<NotRun>() => json!({"error":REFUSED,"not_run":true}),
                            // A fixed reason, by its code: never the error itself.
                            Err(error) if error.is::<Failed>() => json!({"error":REFUSED,"failed":error.downcast_ref::<Failed>().map(|f| f.code())}),
                            Err(_) => json!({"error":REFUSED}),
                        };
                        host.save().await?;
                        write_msg(&mut send, &value).await?;
                        send.finish()?;
                        // The answer is on its way, not there: closing now would cut it
                        // short. The caller closes the connection once it has read it
                        // all, which ends this wait; a slow path, such as a relay with
                        // several answers in flight, is given the time it needs.
                        let _ = tokio::time::timeout(DELIVERY, send.stopped()).await;
                        Ok::<_, anyhow::Error>(())
                    }).await;
                });
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}
async fn dispatch(host: &Host, holder: &B64, request: Request) -> Result<Value> {
    match request {
        Request::ClaimManaged {
            invitation,
            secret,
            gateway,
        } => {
            let mut room = host.room.lock().await;
            // A named key is the guest's own, and its claim is its
            // admission: a claim that says a gateway holds the key is
            // refused before it uses the invitation.
            ensure!(!room.is_named(&invitation), "invitation unavailable");
            let id = room.claim(&invitation, &secret, holder.clone())?;
            room.disclose_custody(&id, &gateway)?;
            Ok(json!({"pending":id}))
        }
        Request::DemoClaim { gateway } => {
            let mut room = host.room.lock().await;
            let id = room.demo_claim(holder.clone(), &gateway)?;
            let expires = room.active(&id)?.expires;
            Ok(json!({"grant":id,"expires":expires}))
        }
        Request::Claim { invitation, secret } => {
            let id = host
                .room
                .lock()
                .await
                .claim(&invitation, &secret, holder.clone())?;
            Ok(json!({"pending":id}))
        }
        Request::Ask { want } => {
            Ok(json!({"pending": host.asked_at_address(holder, &want).await?}))
        }
        Request::Want {
            grant,
            kind,
            path,
            argv,
            reason,
            asked_user,
            asked_about,
        } => {
            super::wants::ask(
                host,
                holder,
                &grant,
                &kind,
                path.as_deref(),
                argv,
                &reason,
                asked_user.map(|yes| (yes, asked_about.unwrap_or_default())),
            )
            .await
        }
        Request::Wanted { want } => super::wants::asked(host, holder, &want),
        Request::Owner { action, id } => {
            super::wants::owner(host, holder, &action, id.as_deref()).await
        }
        Request::Status { grant } => {
            let room = host.room.lock().await;
            if let Some(pending) = room.pending.get(&grant) {
                ensure!(pending.holder == *holder, "wrong holder");
                room.live()?;
                return Ok(json!({"pending":grant}));
            }
            let mut current = grant.as_str();
            for _ in 0..64 {
                match room.replacements.get(current) {
                    Some(next) => current = next,
                    None => break,
                }
            }
            let access = room.access_state(current, holder)?;
            if access != "active" {
                return Ok(json!({"access": access}));
            }
            let grant = room.active(current)?;
            ensure!(grant.holder == *holder, "wrong holder");
            let items = grant
                .items
                .iter()
                .filter_map(|id| room.manifest().get(*id))
                .collect::<Vec<_>>();
            let mut scoped = room.manifest().clone();
            scoped.items.retain(|item| grant.items.contains(&item.id));
            // `read_parts`: this host reads a file a part at a time, so
            // the guest's side may offer the offset to its agent.
            // `can_request`: this guestpass may ask for one more item, and
            // `request_answered_by` says who answers: the owner key, or the
            // person at the guest's keyboard, asked by its guestpass.
            Ok(
                json!({"grant":grant, "items":items, "manifest":scoped, "read_parts":true,
                       // When the session ends, which nothing extends: past
                       // it, the guest's side answers without asking.
                       "deadline":room.deadline,
                       "can_request":(host.owner.is_some() || host.asks_guest) && grant.parent.is_none(),
                       "request_answered_by": if host.owner.is_some() { "owner" } else { "guest_user" }}),
            )
        }
        Request::Leave { grant } => {
            host.room.lock().await.leave(&grant, holder)?;
            Ok(json!({"left":grant}))
        }
        Request::Delegate { grant, name, chain } => {
            let id = host
                .room
                .lock()
                .await
                .delegate(&grant, holder, name, chain)?;
            let ticket = Ticket {
                version: 2,
                endpoint: host.endpoint.clone(),
                root: host.room.lock().await.root(),
                id,
                secret: None,
            };
            Ok(
                json!({"ticket":ticket.encode()?, "status":"owner approval required; recipient must use the bound identity"}),
            )
        }
        request @ (Request::Call { .. } | Request::CallMcp { .. }) => {
            let (grant, item, pop, arguments, answered) = match request {
                Request::Call { grant, item, pop } => (grant, item, pop, json!({}), None),
                Request::CallMcp {
                    grant,
                    item,
                    pop,
                    arguments,
                    answered,
                } => (grant, item, pop, arguments, answered),
                _ => unreachable!(),
            };
            // No unbounded work queue: callers retry explicitly if all slots are busy.
            let slot = host.execution.try_acquire().map_err(|_| Busy)?;
            // A call the owner asked to approve is not held here: the
            // caller is told it waits, and asks again with the id it was
            // given, each time with a fresh proof, until the owner has
            // answered or the wait is over.
            let (target, authorization_sequence) = {
                let mut room = host.room.lock().await;
                room.expire_waiting();
                let unanswered = answered
                    .as_deref()
                    .is_some_and(|asked| room.call_unanswered(asked));
                // A sign-in that fails its checks is refused before the
                // owner is asked about it: no answer could make it pass.
                // The refusal counts against the grant's share of the log.
                // Only this grant's active holder, for an item of the
                // grant, gets the request checked at all.
                if let Some(found) = room.manifest().get(item).cloned()
                    && matches!(found.target, guestpass_manifest::Target::SignIn { .. })
                    && room
                        .active(&grant)
                        .is_ok_and(|g| g.holder == *holder && g.items.contains(&item))
                    && let Err(problem) =
                        guestpass_tools::ssh_sign::request(&arguments).and_then(|request| {
                            guestpass_tools::ssh_sign::check(&found.target, &request)
                        })
                {
                    let recorded = room.refuse_call(
                        &grant,
                        holder,
                        item,
                        "sign_in_refused",
                        &problem.to_string(),
                    )?;
                    drop(room);
                    if recorded {
                        eprintln!("Refused an SSH sign-in for item {item}: {problem}");
                        host.save().await?;
                    }
                    return Err(NotRun.into());
                }
                // Nothing has run yet: a refusal here is said to be one.
                let outcome = (|| {
                    ensure!(room.active(&grant)?.holder == *holder, "wrong holder");
                    room.authorize_call(&grant, holder, item, &pop, &arguments, answered.as_deref())
                })();
                match outcome {
                    Ok(target) => (target, room.last_sequence()),
                    Err(error) => {
                        let Some(waits) =
                            error.downcast_ref::<guestpass_session::room::WaitsForOwner>()
                        else {
                            // Asked, and the answer was no or none.
                            if error.downcast_ref::<guestpass_authz::Denial>().is_some_and(
                                |denial| {
                                    matches!(denial, guestpass_authz::Denial::ApprovalNeeded(_))
                                },
                            ) {
                                drop(room);
                                host.save().await?;
                                return Err(OwnerSaidNo {
                                    answered: !unanswered,
                                }
                                .into());
                            }
                            return Err(NotRun.into());
                        };
                        if answered.as_deref() != Some(waits.0.as_str()) {
                            let what = room
                                .manifest()
                                .get(item)
                                .and_then(|found| {
                                    guestpass_tools::ssh_sign::describe(&found.target, &arguments)
                                })
                                .map(|lines| {
                                    // The user name is the guest's: shown so
                                    // that no hidden character changes it.
                                    let said: String = lines
                                        .join(", ")
                                        .chars()
                                        .map(|c| match super::telegram::written_as_number(c) {
                                            true => format!("\\u{{{:04x}}}", c as u32),
                                            false => c.to_string(),
                                        })
                                        .collect();
                                    // The server waits for the signature only
                                    // as long as its LoginGraceTime.
                                    format!(
                                        "An SSH sign-in ({said}; answer within 2 minutes, or the server may close it)"
                                    )
                                })
                                .unwrap_or_else(|| format!("A call of item {item}"));
                            match host.answer_where.get() {
                                Some(place) => eprintln!("{}", place.call_waits(&what, &waits.0)),
                                None => eprintln!(
                                    "{what} waits for your approval: guestpass owner approve-call {}  (or deny-call). `status` shows its arguments.",
                                    waits.0
                                ),
                            }
                        }
                        return Err(Waits(waits.0.clone()).into());
                    }
                }
            };
            let _slot = slot;
            host.save().await?;
            let result: Result<Value> = async {
                let execute = async {
                    if matches!(target.target, guestpass_manifest::Target::Mcp { .. }) {
                        let mut value = host.upstreams.call(&target.target, &arguments).await?;
                        scrub_output(&mut value, &host.tools().secrets);
                        Ok(value)
                    } else if matches!(target.target, guestpass_manifest::Target::Read { .. }) {
                        // A file is read a part at a time. All of it is
                        // redacted on each call, off the request threads.
                        let offset = guestpass_authz::read_offset(&arguments).unwrap_or(0);
                        let (read, tools) = (target.target.clone(), host.tools());
                        let (output, part) = tokio::task::spawn_blocking(move || {
                            guestpass_tools::read_part(&read, &tools, offset)
                        })
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("not a read"))??;
                        let mut value = serde_json::to_value(output)?;
                        if let (Some(fields), serde_json::Value::Object(part)) =
                            (value.as_object_mut(), serde_json::to_value(part)?)
                        {
                            fields.extend(part);
                        }
                        Ok(value)
                    } else if matches!(target.target, guestpass_manifest::Target::SignIn { .. }) {
                        // Signed by the owner's own SSH agent, the one
                        // this session was started with.
                        let agent = std::env::var_os("SSH_AUTH_SOCK")
                            .filter(|path| !path.is_empty())
                            .map(std::path::PathBuf::from);
                        Ok(guestpass_tools::ssh_sign::sign_in(
                            &target.target,
                            &arguments,
                            agent.as_deref(),
                        )
                        .await?)
                    } else if matches!(
                        target.target,
                        guestpass_manifest::Target::Run { .. }
                            | guestpass_manifest::Target::Remote { .. }
                    ) {
                        Ok(serde_json::to_value(
                            guestpass_tools::execute_run_with_args(
                                &target.target,
                                &arguments,
                                &host.tools(),
                            )
                            .await?,
                        )?)
                    } else {
                        Ok(serde_json::to_value(
                            guestpass_tools::execute(&target.target, &host.tools()).await?,
                        )?)
                    }
                };
                tokio::pin!(execute);
                let mut timer = tokio::time::interval(Duration::from_millis(100));
                loop {
                    tokio::select! {
                        result = &mut execute => return result,
                        _ = timer.tick() => { host.room.lock().await.active(&grant)?; }
                    }
                }
            }
            .await;
            let mut room = host.room.lock().await;
            // Recheck before releasing output after a concurrent revocation.
            let result = result.and_then(|value| {
                room.active(&grant)?;
                Ok(value)
            });
            match result {
                Ok(output) => {
                    let hash = B64::encode(&Sha256::digest(serde_json::to_vec(&output)?));
                    let mut outcome = json!({"grant":grant, "item":item, "authorization_sequence":authorization_sequence, "output_hash":hash, "tool_error":matches!(target.target, guestpass_manifest::Target::Mcp { .. }).then(||output.get("isError").and_then(Value::as_bool).unwrap_or(false))});
                    // A sign-in is recorded with where, as whom and with
                    // which key, as checked.
                    if matches!(target.target, guestpass_manifest::Target::SignIn { .. }) {
                        outcome["sign_in"] = json!({"host": output["host"], "user": output["user"],
                            "key": output["key"], "host_key": output["host_key"]});
                    }
                    room.record_outcome("completed", outcome)?;
                    Ok(json!({"output":output}))
                }
                Err(error) => {
                    room.record_outcome("failed_or_cancelled", json!({"grant":grant,"item":item,"authorization_sequence":authorization_sequence}))?;
                    // A few failures are told as a fixed reason, with no
                    // path or detail: the guest's agent can act on those.
                    match Failed::of(&error) {
                        Some(failed) => Err(failed.into()),
                        None => anyhow::bail!("execution failed or authority ended"),
                    }
                }
            }
        }
    }
}

/// Takes known secrets out of a result, in its values and in its keys, at
/// every depth. A key that comes out the same as another after redaction is
/// numbered, so that no value takes the place of another.
fn scrub_output(value: &mut Value, secrets: &guestpass_tools::secrets::SecretValues) {
    let redact = |text: &str| guestpass_tools::redact::redact_with(text, secrets).text;
    match value {
        Value::String(text) => *text = redact(text),
        Value::Array(values) => values.iter_mut().for_each(|v| scrub_output(v, secrets)),
        Value::Object(values) => {
            let mut scrubbed = serde_json::Map::with_capacity(values.len());
            // The next number to try for each redacted name: many keys
            // that redact alike are numbered in one pass, not one search
            // from the start each.
            let mut next: std::collections::HashMap<String, usize> = Default::default();
            for (key, mut inner) in std::mem::take(values) {
                scrub_output(&mut inner, secrets);
                let clean = redact(&key);
                let mut name = clean.clone();
                if scrubbed.contains_key(&name) {
                    let n = next.entry(clean.clone()).or_insert(2);
                    loop {
                        name = format!("{clean} ({n})");
                        *n += 1;
                        if !scrubbed.contains_key(&name) {
                            break;
                        }
                    }
                }
                scrubbed.insert(name, inner);
            }
            *values = scrubbed;
        }
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use guestpass_authz::call_args;

    #[test]
    fn a_failure_is_told_by_a_fixed_reason_and_nothing_else() {
        use guestpass_tools::{ToolError, run::RunError};
        let of = |e: anyhow::Error| Failed::of(&e);
        assert_eq!(
            of(ToolError::NotFound("/home/me/x".into()).into()),
            Some(Failed::Missing)
        );
        assert_eq!(
            of(ToolError::Run(RunError::CreatedProtected(".claude".into())).into()),
            Some(Failed::Protected)
        );
        assert_eq!(
            of(anyhow::Error::from(RunError::NotRemoved(".git".into())).context("run")),
            Some(Failed::ProtectedLeft)
        );
        assert_eq!(of(ToolError::Secret(".env".into()).into()), None);
        assert_eq!(of(anyhow::anyhow!("/home/me/x: denied")), None);
        for failed in [
            Failed::Missing,
            Failed::Changed,
            Failed::TooLarge,
            Failed::Protected,
            Failed::ProtectedLeft,
        ] {
            assert_eq!(Failed::from_code(failed.code()), Some(failed));
            assert!(!failed.text().contains('/'), "{}", failed.text());
        }
        // A code this side does not know is no reason at all.
        assert_eq!(Failed::from_code("/home/me/x was not found"), None);
    }
    use guestpass_manifest::{FileId, Manifest, PolicyRef, Target};
    use guestpass_session::{messages::decode_warrant, room::Room};
    use std::collections::BTreeSet;
    use std::os::unix::fs::MetadataExt;
    use tokio::sync::Mutex;

    async fn local() -> Endpoint {
        Endpoint::builder(presets::Minimal)
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }
    async fn request(
        endpoint: &Endpoint,
        addr: iroh::EndpointAddr,
        key: &SigningKey,
        request: Request,
    ) -> Value {
        let conn = endpoint.connect(addr, ALPN).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        write_msg(&mut send, &2u32).await.unwrap();
        let challenge: Challenge = read_msg(&mut recv).await.unwrap().unwrap();
        let holder = public(&key.public_key());
        let signature = B64::encode(
            &key.sign(&binding(&challenge, &holder, &request).unwrap())
                .to_bytes(),
        );
        write_msg(
            &mut send,
            &Envelope {
                holder,
                request,
                signature,
            },
        )
        .await
        .unwrap();
        let result = read_msg(&mut recv).await.unwrap().unwrap();
        conn.close(0u32.into(), b"test complete");
        result
    }
    /// A secret in a key is taken out as in a value, at any depth, and two
    /// keys that redact alike both keep their values.
    #[test]
    fn a_secret_in_a_result_key_is_scrubbed() {
        let token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
        let other = "ghp_zYxWvUtSrQpOnMlKjIhGfEdCbA9876543210";
        let mut value = serde_json::json!({
            "outer": {token: "first", other: "second", "plain": token},
            "list": [{token: 1}]
        });
        scrub_output(&mut value, &Default::default());
        let text = value.to_string();
        assert!(!text.contains(token) && !text.contains(other), "{text}");
        let outer = value["outer"].as_object().unwrap();
        assert_eq!(outer.len(), 3, "{text}");
        let kept: Vec<&str> = outer.values().filter_map(Value::as_str).collect();
        assert!(
            kept.contains(&"first") && kept.contains(&"second"),
            "{text}"
        );
    }

    #[test]
    fn request_signature_binds_nonce_host_holder_and_operation() {
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let mut challenge = Challenge {
            nonce: random_id(),
            endpoint: "host".into(),
            root: holder.clone(),
        };
        let request = Request::Status {
            grant: "grant".into(),
        };
        let signature = key.sign(&binding(&challenge, &holder, &request).unwrap());
        assert!(
            key.public_key()
                .verify(&binding(&challenge, &holder, &request).unwrap(), &signature)
                .is_ok()
        );
        challenge.nonce = random_id();
        assert!(
            key.public_key()
                .verify(&binding(&challenge, &holder, &request).unwrap(), &signature)
                .is_err()
        );
    }
    #[tokio::test]
    async fn real_transport_claim_read_wrong_holder_and_revocation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.json");
        std::fs::write(&path, "{\"mode\":\"test\"}").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "config".into(),
                vec![Target::Read {
                    path: "config.json".into(),
                    max_bytes: 1000,
                    file_id: FileId {
                        dev: meta.dev(),
                        ino: meta.ino(),
                    },
                }],
            )],
        )
        .unwrap();
        let mut room = Room::new(manifest, 600).unwrap();
        let invitation = room
            .invite("Bob".into(), BTreeSet::from([1]), 300, 60, 1)
            .unwrap();
        let server = local().await;
        let client = local().await;
        let host = Arc::new(Host {
            answer_where: std::sync::OnceLock::new(),
            room: Mutex::new(room),
            never: Default::default(),
            tools: std::sync::RwLock::new(guestpass_tools::RunContext {
                project_root: temp.path().canonicalize().unwrap(),
                home: temp.path().to_path_buf(),
                isolation: guestpass_sandbox::Isolation::Seatbelt,
                launcher: guestpass_sandbox::Launcher {
                    program: "unused".into(),
                    prefix: vec![],
                },
                env: Default::default(),
                max_output: 1000,
                host_grant: None,
                secrets: Default::default(),
                never: None,
            }),
            endpoint: server.id().to_string(),
            control: random_id(),
            evidence: temp.path().join("evidence.json"),
            execution: tokio::sync::Semaphore::new(4),
            connections: Arc::new(tokio::sync::Semaphore::new(CONNECTIONS)),
            retain_evidence: std::sync::atomic::AtomicBool::new(false),
            record_sent: std::sync::atomic::AtomicBool::new(false),
            upstreams: Default::default(),
            gateway: None,
            request: None,
            listen: None,
            owner: None,
            wants: std::sync::Mutex::new(Vec::new()),
            asks_guest: false,
        });
        host.save().await.unwrap();
        let task = tokio::spawn(serve(server.clone(), host.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let dashboard = tokio::spawn(super::super::owner::serve(listener, host.clone()));
        let http = crate::sharing::http_client_builder()
            .no_proxy()
            .build()
            .unwrap();
        let state_url = format!("{url}/state");
        assert!(
            !http
                .get(&state_url)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        assert!(
            !http
                .get(&state_url)
                .bearer_auth(&host.control)
                .header("Origin", "https://untrusted.example")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        assert!(
            !http
                .get(&state_url)
                .bearer_auth(&host.control)
                .header("Host", "untrusted.example")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let state: Value = http
            .get(&state_url)
            .bearer_auth(&host.control)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(state["invitations"][0]["id"], invitation.id);
        assert!(state["invitations"][0].get("secret").is_none());
        let key = SigningKey::generate();
        let value = request(
            &client,
            server.addr(),
            &key,
            Request::Claim {
                invitation: invitation.id.clone(),
                secret: invitation.secret,
            },
        )
        .await;
        assert_eq!(value["pending"], invitation.id);
        let pending = request(
            &client,
            server.addr(),
            &key,
            Request::Status {
                grant: invitation.id.clone(),
            },
        )
        .await;
        assert!(pending.get("grant").is_none());
        host.room.lock().await.decide(&invitation.id, true).unwrap();
        let status = request(
            &client,
            server.addr(),
            &key,
            Request::Status {
                grant: invitation.id.clone(),
            },
        )
        .await;
        let grant: guestpass_session::room::Grant =
            serde_json::from_value(status["grant"].clone()).unwrap();
        let item: guestpass_manifest::Item =
            serde_json::from_value(status["items"][0].clone()).unwrap();
        let leaf = decode_warrant(grant.chain.last().unwrap()).unwrap();
        let pop = B64::encode(
            &leaf
                .sign(&key, item.target.tool().name(), &call_args(&item))
                .unwrap()
                .to_bytes(),
        );
        let value = request(
            &client,
            server.addr(),
            &key,
            Request::Call {
                grant: grant.id.clone(),
                item: 1,
                pop: pop.clone(),
            },
        )
        .await;
        assert_eq!(value["output"]["text"], "{\"mode\":\"test\"}");
        // A read says where its text lies in the file, and takes where to
        // start: the same proof, since the offset is not authority.
        assert_eq!(status["read_parts"], true);
        assert_eq!(value["output"]["offset"], 0);
        assert_eq!(value["output"]["chars"], 15);
        assert_eq!(value["output"]["next_offset"], Value::Null);
        let from = |arguments: Value| Request::CallMcp {
            grant: grant.id.clone(),
            item: 1,
            pop: pop.clone(),
            arguments,
            answered: None,
        };
        // Connections that say nothing take no place among those answered:
        // more of them than there are places, and guests still get through.
        let mut silent = Vec::new();
        for _ in 0..CONNECTIONS + 8 {
            silent.push(client.connect(server.addr(), ALPN).await.unwrap());
        }
        let value = request(&client, server.addr(), &key, from(json!({"offset": 9}))).await;
        assert_eq!(value["output"]["text"], "test\"}", "{value}");
        assert_eq!(value["output"]["offset"], 9);
        let value = request(&client, server.addr(), &key, from(json!({"offset": -2}))).await;
        assert_eq!(value["output"]["text"], "\"}", "{value}");
        for bad in [json!({"offset": "9"}), json!({"offset": 9, "path": ".env"})] {
            let value = request(&client, server.addr(), &key, from(bad)).await;
            assert!(value.get("error").is_some(), "{value}");
        }
        // With every slot taken the host says it is busy, and checks and
        // records nothing: the same call goes through once a slot is free.
        let slots = host.execution.acquire_many(4).await.unwrap();
        let before = host.room.lock().await.last_sequence();
        let call = || Request::Call {
            grant: grant.id.clone(),
            item: 1,
            pop: pop.clone(),
        };
        let value = request(&client, server.addr(), &key, call()).await;
        assert_eq!(value["busy"], true, "{value}");
        assert_eq!(value["error"], BUSY);
        assert_eq!(host.room.lock().await.last_sequence(), before);
        drop(slots);
        let value = request(&client, server.addr(), &key, call()).await;
        assert_eq!(value["output"]["text"], "{\"mode\":\"test\"}");
        // Any other refusal says nothing of why.
        let thief = SigningKey::generate();
        let value = request(
            &client,
            server.addr(),
            &thief,
            Request::Call {
                grant: grant.id.clone(),
                item: 1,
                pop: pop.clone(),
            },
        )
        .await;
        assert!(value.get("error").is_some());
        assert!(value.get("busy").is_none(), "{value}");
        // It was refused before anything ran, and says so. A call that
        // was let through and then failed does not.
        assert_eq!(value["not_run"], true, "{value}");
        std::fs::remove_file(&path).unwrap();
        let value = request(&client, server.addr(), &key, call()).await;
        assert!(value.get("error").is_some(), "{value}");
        assert!(value.get("not_run").is_none(), "{value}");
        host.room.lock().await.revoke(&grant.id).unwrap();
        let value = request(
            &client,
            server.addr(),
            &key,
            Request::Call {
                grant: grant.id,
                item: 1,
                pop,
            },
        )
        .await;
        assert!(value.get("error").is_some());
        // A revoked grant, too, is refused before anything runs.
        assert_eq!(value["not_run"], true, "{value}");
        // An invitation for one named key. A claim that says a gateway
        // holds that key is refused, and so is a claim by another key:
        // both leave the invitation for its key.
        let named = SigningKey::generate();
        let named_invitation = {
            let mut room = host.room.lock().await;
            let items = room.manifest().items.iter().map(|i| i.id).collect();
            room.invite_for("laptop".into(), items, 60, public(&named.public_key()))
                .unwrap()
        };
        let managed = request(
            &client,
            server.addr(),
            &named,
            Request::ClaimManaged {
                invitation: named_invitation.id.clone(),
                secret: named_invitation.secret.clone(),
                gateway: "https://gateway.example".into(),
            },
        )
        .await;
        assert!(managed.get("error").is_some(), "{managed}");
        let claim = || Request::Claim {
            invitation: named_invitation.id.clone(),
            secret: named_invitation.secret.clone(),
        };
        let stranger = SigningKey::generate();
        let refused = request(&client, server.addr(), &stranger, claim()).await;
        assert!(refused.get("error").is_some(), "{refused}");
        {
            let room = host.room.lock().await;
            assert!(room.is_named(&named_invitation.id));
            assert!(!room.grants.contains_key(&named_invitation.id));
        }
        // The key's own claim is its admission. Nobody decides.
        let claimed = request(&client, server.addr(), &named, claim()).await;
        assert_eq!(claimed["pending"], named_invitation.id, "{claimed}");
        {
            let room = host.room.lock().await;
            let grant = room.active(&named_invitation.id).unwrap();
            assert!(grant.custody.is_none());
        }
        // It ends its own access. Nobody else ends it for them.
        let status = || Request::Status {
            grant: named_invitation.id.clone(),
        };
        let leave = || Request::Leave {
            grant: named_invitation.id.clone(),
        };
        let admitted = request(&client, server.addr(), &named, status()).await;
        assert_eq!(admitted["grant"]["id"], named_invitation.id, "{admitted}");
        let refused = request(&client, server.addr(), &stranger, leave()).await;
        assert!(refused.get("error").is_some(), "{refused}");
        let left = request(&client, server.addr(), &named, leave()).await;
        assert_eq!(left["left"], named_invitation.id, "{left}");
        let after = request(&client, server.addr(), &named, status()).await;
        assert_eq!(after["access"], "revoked", "{after}");
        // Close/export must drain admitted work, seal once and remain retryable.
        let root = host.room.lock().await.root();
        let permit = host.execution.acquire().await.unwrap();
        let close_http = http.clone();
        let close_url = format!("{url}/action");
        let token = host.control.clone();
        let closing = tokio::spawn(async move {
            close_http
                .post(close_url)
                .bearer_auth(token)
                .json(&json!({"op":"close"}))
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while host.room.lock().await.live().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!closing.is_finished(), "close must wait for admitted work");
        drop(permit);
        let exported = closing.await.unwrap();
        let evidence: guestpass_session::room::Evidence =
            serde_json::from_value(exported.clone()).unwrap();
        assert!(evidence.verify(&root).unwrap());
        assert_eq!(evidence.events.last().unwrap().event.kind, "closed");
        assert!(
            host.retain_evidence
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        let again: Value = http
            .post(format!("{url}/action"))
            .bearer_auth(&host.control)
            .json(&json!({"op":"close"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            again, exported,
            "retry cannot append another closing checkpoint"
        );
        let disk: Value = serde_json::from_slice(&std::fs::read(&host.evidence).unwrap()).unwrap();
        assert_eq!(disk, exported);
        let after: Value = http
            .post(format!("{url}/action"))
            .bearer_auth(&host.control)
            .json(&json!({"op":"invite","all":true,"name":"too late"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(after.get("error").is_some());
        http.post(format!("{url}/action"))
            .bearer_auth(&host.control)
            .json(&json!({"op":"stop"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert!(
            !host
                .retain_evidence
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        task.abort();
        dashboard.abort();
        server.close().await;
        client.close().await;
    }
}

//! The helper's side: claims a pass as a repository bot and makes calls
//! with proof of possession (spec §6, §7.1).
//!
//! The shim signs a call only for an item it holds, exactly as the sharer
//! granted it and within the ceiling (§8.5), and only when the call is
//! sent. It checks every warrant it is given, and that the sharer's record
//! of the session is of its own key and claim before it builds a bundle.

use crate::messages::{
    B64, Incoming, ItemRequest, ToDaemon, ToShim, decode_warrant, encode_warrant, read_msg,
    write_msg,
};
use crate::record::{self, CallOutcome, ClaimProof, Entry, Record, RunNetwork};
use crate::review::{self, Bundle, Review, SaltedPassage};
use crate::{
    ALPN, BoxFuture, CANCELLED, SessionError, binding_message, now_unix, version_mismatch,
};
use guestpass_authz::{Denial, ITEM_ARG, MANIFEST_EXTENSION, call_args, granted_ids};
use guestpass_claims::GithubClaims;
use guestpass_manifest::{Item, Manifest, Target, Tool};
use guestpass_proto::{GUESTPASS_VERSION, PROTOCOL_VERSION};
use guestpass_tools::{ToolOutput, is_secret_path};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr};
use rand::RngCore;
use std::collections::{BTreeSet, HashMap};
use std::path::{Component, Path};
use std::sync::{Arc, Mutex};
use tenuo::{ConstraintValue, PublicKey, SigningKey, Warrant};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// Obtains a GitHub Actions OIDC token for a given audience. In a workflow
/// this calls `ACTIONS_ID_TOKEN_REQUEST_URL`; only the shim may hold it.
pub trait TokenSource: Send + Sync {
    fn token<'a>(&'a self, audience: &'a str) -> BoxFuture<'a, Result<String, SessionError>>;
}

fn require_peer_version(
    peer: &str,
    found: Option<&str>,
    wire: Option<u32>,
) -> Result<(), SessionError> {
    if guestpass_proto::compatible(found, wire) {
        Ok(())
    } else {
        Err(SessionError::Refused(version_mismatch(peer, found)))
    }
}

/// The answer to an authorized call: the item it used, and the tool's
/// output or the reason the tool failed.
#[derive(Debug)]
pub struct Called {
    pub item: u32,
    pub output: Result<ToolOutput, String>,
}

/// A claimed pass. Calls may be made from several tasks; they are sent one
/// at a time. Dropping a call's future cancels it on the sharer's side.
pub struct ShimSession {
    conn: Connection,
    jobs: mpsc::Sender<Job>,
    driver: JoinHandle<()>,
    holder: SigningKey,
    sharer: [u8; 32],
    root_binding: [u8; 64],
    /// The claim as this shim sent it, which the sharer's record must name
    /// exactly (§13).
    claim: ClaimProof,
    pub warrant: Warrant,
    /// The manifest as granted, before any item was added.
    pub manifest: Manifest,
    /// The manifest items the claimant warrant grants.
    granted: BTreeSet<u32>,
    added: Arc<Mutex<Added>>,
    /// Every call and request sent, with its answer, in order: what the
    /// sharer's record must list (§13).
    exchanged: Arc<Mutex<Vec<Exchange>>>,
}

/// A call or request this shim sent, and how the sharer answered it.
enum Exchange {
    Call {
        tool: String,
        args: HashMap<String, ConstraintValue>,
        chain: Vec<B64>,
        pop: B64,
        /// The item the sharer ran, unless it refused the call.
        item: Option<u32>,
        denied: bool,
        output: Option<Box<ToolOutput>>,
        error: Option<String>,
    },
    Request {
        request: ItemRequest,
        added: Option<u32>,
        /// "not added" whenever it was not added, whether the sharer
        /// declined it or it was refused without asking them; `None` when
        /// it was added.
        refused: Option<String>,
    },
}

impl Exchange {
    /// The exchange of `msg` and its `answer`, for the answers the
    /// sharer records an entry for.
    fn of(msg: &ToDaemon, answer: &ToShim) -> Option<Exchange> {
        match (msg, answer) {
            (
                ToDaemon::Call {
                    tool,
                    args,
                    chain,
                    pop,
                    ..
                },
                ToShim::CallResult {
                    item,
                    denied,
                    output,
                    error,
                    ..
                },
            ) => Some(Exchange::Call {
                tool: tool.clone(),
                args: args.clone(),
                chain: chain.clone(),
                pop: pop.clone(),
                item: *item,
                denied: denied.is_some(),
                output: output.clone().map(Box::new),
                error: error.clone(),
            }),
            (ToDaemon::RequestItem { request, .. }, answer) => {
                let (added, refused) = match answer {
                    ToShim::ItemAdded { item, .. } => (Some(item.id), None),
                    ToShim::ItemNotAdded { .. } => (None, Some("not added".to_string())),
                    _ => (None, None),
                };
                Some(Exchange::Request {
                    request: request.clone(),
                    added,
                    refused,
                })
            }
            _ => None,
        }
    }
}

/// Items the sharer added during the session, as the driver checked them.
struct Added {
    /// The session root, which must have issued every added item's warrant.
    root: PublicKey,
    /// This shim's key, which must hold it.
    holder: PublicKey,
    /// The manifest as the sharer's daemon holds it: as granted, then each
    /// added item in the order it was added.
    manifest: Manifest,
    /// Each with the warrant that grants exactly it.
    items: Vec<(Item, Warrant)>,
    /// Why this shim ended the session, once it has.
    ended: Option<String>,
}

/// Why the session ends when an added item does not check out.
pub const ADDED_MISMATCH: &str = "the sharer's machine sent a warrant that does not grant this bot exactly the item it added, so the session has ended";

impl Added {
    /// Keeps an item the sharer added (§8.4) if its warrant is what the
    /// sharer's daemon mints for it: issued by the session root, held by
    /// this shim's key, granting only that item, over the manifest with
    /// the item appended.
    fn add(&mut self, item: &Item, warrant: &B64) -> Result<(), String> {
        let warrant = decode_warrant(warrant).map_err(|_| ADDED_MISMATCH.to_string())?;
        let mut manifest = self.manifest.clone();
        let id = manifest.append(&item.selector, item.target.clone()).ok();
        let hash = manifest.hash().ok();
        let committed = warrant.extension(MANIFEST_EXTENSION);
        let exact = id == Some(item.id)
            && warrant.issuer() == &self.root
            && warrant.authorized_holder() == &self.holder
            && granted_ids(&warrant) == BTreeSet::from([item.id])
            && hash.is_some_and(|h| committed.is_some_and(|c| c.as_slice() == h));
        if !exact {
            return Err(ADDED_MISMATCH.into());
        }
        self.manifest = manifest;
        self.items.push((item.clone(), warrant));
        Ok(())
    }
}

/// Whether the ceiling built into guestpass (§8.5) allows `target`: every
/// path it opens or runs from relative, without `..` and off the
/// always-deny list. A sharer's manifest cannot widen it, so the bot never
/// signs a call for `.env` or `/etc/passwd`, whatever the sharer's machine
/// offers. A command's arguments are not paths the tools open; its program
/// and working directory are.
fn within_ceiling(target: &Target) -> bool {
    let plain = |path: &str| {
        let path = Path::new(path);
        path.components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
            && !is_secret_path(path)
    };
    match target {
        Target::Mcp { .. } | Target::Remote { .. } | Target::SignIn { .. } => false,
        Target::EnvInfo => true,
        Target::List { path, .. } | Target::Read { path, .. } | Target::Stat { path } => {
            plain(path)
        }
        Target::Run { argv, cwd, .. } => {
            argv.first().is_some_and(|program| plain(program)) && plain(cwd)
        }
    }
}

struct Job {
    request: Request,
    /// The sharer's answer: a `CallResult`, `Reviewed` or `Refused`.
    reply: oneshot::Sender<Result<ToShim, String>>,
}

enum Request {
    /// Signed by the driver when it is sent, not when it is queued.
    Call {
        chain: Vec<Warrant>,
        signer: SigningKey,
        tool: String,
        args: HashMap<String, ConstraintValue>,
    },
    Review {
        passages: Vec<SaltedPassage>,
    },
    Item {
        request: ItemRequest,
        reason: String,
    },
}

/// Connects to a sharer and claims the pass as a repository bot.
pub async fn claim_as_bot(
    endpoint: &Endpoint,
    sharer: impl Into<EndpointAddr>,
    tokens: &dyn TokenSource,
    holder: SigningKey,
) -> Result<ShimSession, SessionError> {
    claim(endpoint, sharer.into(), tokens, holder, now_unix).await
}

/// [`claim_as_bot`], signing calls at the times `clock` gives, so tests can
/// make a queued call wait as long as they like.
#[cfg(feature = "test-support")]
pub async fn claim_as_bot_with_clock(
    endpoint: &Endpoint,
    sharer: impl Into<EndpointAddr>,
    tokens: &dyn TokenSource,
    holder: SigningKey,
    clock: fn() -> i64,
) -> Result<ShimSession, SessionError> {
    claim(endpoint, sharer.into(), tokens, holder, clock).await
}

async fn claim(
    endpoint: &Endpoint,
    sharer: EndpointAddr,
    tokens: &dyn TokenSource,
    holder: SigningKey,
    clock: fn() -> i64,
) -> Result<ShimSession, SessionError> {
    let expected_sharer = *sharer.id.as_bytes();
    let conn = endpoint
        .connect(sharer, ALPN)
        .await
        .map_err(|e| SessionError::Connection(e.to_string()))?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| SessionError::Connection(e.to_string()))?;

    write_msg(
        &mut send,
        &ToDaemon::Hello {
            protocol: PROTOCOL_VERSION,
            version: Some(GUESTPASS_VERSION.into()),
            wire: Some(guestpass_proto::WIRE_VERSION),
        },
    )
    .await?;

    let (nonce, sharer_id) = match next(&mut recv).await? {
        ToShim::Challenge {
            nonce,
            sharer,
            version,
            wire,
        } => {
            require_peer_version("sharer's pass", version.as_deref(), wire)?;
            (nonce.decode::<16>()?, sharer.decode::<32>()?)
        }
        ToShim::Refused { reason } => return Err(SessionError::Refused(reason)),
        other => return Err(unexpected(&other)),
    };
    // The daemon must be the endpoint the ticket named, as authenticated by
    // TLS, before any token is minted for it.
    if sharer_id != expected_sharer || sharer_id != *conn.remote_id().as_bytes() {
        return Err(SessionError::Impostor);
    }

    let bot_endpoint = *endpoint.id().as_bytes();
    let audience = guestpass_claims::audience(&sharer_id, &bot_endpoint, &nonce);
    let oidc_token = tokens.token(&audience).await?;
    let holder_bytes = holder.public_key().to_bytes();
    let binding = holder.sign(&binding_message(&bot_endpoint, &nonce, &holder_bytes));
    let claim = ClaimProof {
        token: oidc_token.clone(),
        bot_endpoint: B64::encode(&bot_endpoint),
        nonce: B64::encode(&nonce),
        binding: B64::encode(&binding.to_bytes()),
    };
    write_msg(
        &mut send,
        &ToDaemon::BotClaim {
            oidc_token,
            holder: B64::encode(&holder_bytes),
            binding: claim.binding.clone(),
        },
    )
    .await?;

    match next(&mut recv).await? {
        ToShim::Granted {
            warrant,
            manifest,
            root_binding,
        } => {
            let warrant = decode_warrant(&warrant)?;
            // The sharer's endpoint key must vouch for the key that issued
            // the warrant, which will later sign the diagnosis approval.
            let root_binding = root_binding.decode::<64>()?;
            let vouched = iroh::PublicKey::from_bytes(&sharer_id)
                .ok()
                .is_some_and(|key| {
                    key.verify(
                        &review::root_binding_message(&warrant.issuer().to_bytes()),
                        &iroh::Signature::from_bytes(&root_binding),
                    )
                    .is_ok()
                });
            if !vouched {
                return Err(SessionError::Protocol(
                    "the sharer's endpoint did not vouch for its warrant".into(),
                ));
            }
            // And the warrant must be this bot's, for the manifest that came
            // with it: the items the agent is shown are the ones it grants.
            // It need not be terminal; releases up to 0.1.5 mint it without.
            if warrant.authorized_holder() != &holder.public_key() {
                return Err(SessionError::Protocol(
                    "the sharer's warrant is not held by this bot's key".into(),
                ));
            }
            let hash = manifest
                .hash()
                .map_err(|e| SessionError::Protocol(e.to_string()))?;
            if warrant
                .extension(MANIFEST_EXTENSION)
                .is_none_or(|committed| committed.as_slice() != hash)
            {
                return Err(SessionError::Protocol(
                    "the sharer's warrant is for another manifest than the one it sent".into(),
                ));
            }
            let added = Arc::new(Mutex::new(Added {
                root: warrant.issuer().clone(),
                holder: holder.public_key(),
                manifest: manifest.clone(),
                items: Vec::new(),
                ended: None,
            }));
            let exchanged = Arc::new(Mutex::new(Vec::new()));
            let (jobs, queue) = mpsc::channel(16);
            let driver = tokio::spawn(drive(
                send,
                Incoming::spawn(recv),
                queue,
                added.clone(),
                exchanged.clone(),
                clock,
            ));
            Ok(ShimSession {
                conn,
                jobs,
                driver,
                holder,
                sharer: sharer_id,
                root_binding,
                claim,
                granted: granted_ids(&warrant),
                warrant,
                manifest,
                added,
                exchanged,
            })
        }
        ToShim::Refused { reason } => Err(SessionError::Refused(reason)),
        other => Err(unexpected(&other)),
    }
}

impl ShimSession {
    pub fn holder(&self) -> &SigningKey {
        &self.holder
    }

    /// Uses `item_id` under the claimant warrant, or its own warrant for an
    /// added item. `Err` means the call was refused, here or by the sharer;
    /// a tool failure is in [`Called::output`].
    pub async fn call_item(&self, item_id: u32) -> Result<Called, String> {
        let (item, chain) = self.granted(item_id)?;
        let args = call_args(&item);
        let tool = item.target.tool().name();
        self.send_call(chain, self.holder.clone(), tool, args).await
    }

    /// Uses an item as the agent named it: `tool` must be the item's, and
    /// `args` exactly its ID and its path or argv. Anything else is refused
    /// here, unsigned, and never reaches the sharer, so the agent cannot
    /// get the bot's signature on a path or command of its own choosing.
    pub async fn call_named(
        &self,
        tool: Tool,
        args: &HashMap<String, ConstraintValue>,
    ) -> Result<Called, String> {
        let id = match args.get(ITEM_ARG) {
            Some(ConstraintValue::Integer(n)) => u32::try_from(*n).ok(),
            _ => None,
        }
        .ok_or_else(|| Denial::MissingItem.to_string())?;
        let (item, chain) = self.granted(id)?;
        if item.target.tool() != tool {
            return Err(Denial::WrongKind(id).to_string());
        }
        let exact = call_args(&item);
        if exact != *args {
            return Err(Denial::TargetMismatch(id).to_string());
        }
        self.send_call(chain, self.holder.clone(), tool.name(), exact)
            .await
    }

    /// A granted item and the chain to use it under, or why the shim will
    /// not sign a call for it: the warrants do not grant it, or the ceiling
    /// never allows it, whatever the sharer's manifest says.
    fn granted(&self, id: u32) -> Result<(Item, Vec<Warrant>), String> {
        let found = match self.manifest.get(id) {
            Some(item) if self.granted.contains(&id) => Some((item.clone(), self.warrant.clone())),
            _ => self
                .added
                .lock()
                .ok()
                .and_then(|added| added.items.iter().find(|(item, _)| item.id == id).cloned()),
        };
        let (item, warrant) =
            found.ok_or_else(|| format!("item {id} is not one of the approved items"))?;
        if !within_ceiling(&item.target) {
            return Err(format!(
                "item {id} is never shared: it is outside the project or on the always-deny list"
            ));
        }
        Ok((item, vec![warrant]))
    }

    /// The items calls can use: the approved manifest items, then the items
    /// added during the session, each within the ceiling.
    pub fn granted_items(&self) -> Vec<Item> {
        self.manifest
            .items
            .iter()
            .filter(|item| self.granted.contains(&item.id))
            .cloned()
            .chain(self.added_items())
            .filter(|item| within_ceiling(&item.target))
            .collect()
    }

    /// An item from the manifest or added during the session.
    pub fn item(&self, id: u32) -> Option<Item> {
        self.manifest
            .get(id)
            .cloned()
            .or_else(|| self.added_items().into_iter().find(|item| item.id == id))
    }

    /// Items the sharer added during the session.
    pub fn added_items(&self) -> Vec<Item> {
        self.added
            .lock()
            .map(|added| added.items.iter().map(|(item, _)| item.clone()).collect())
            .unwrap_or_default()
    }

    /// The chain to use `id` under: its own warrant for an added item, the
    /// claimant warrant otherwise.
    pub fn chain_for(&self, id: u32) -> Vec<Warrant> {
        let added = self.added.lock().ok().and_then(|added| {
            added
                .items
                .iter()
                .find(|(item, _)| item.id == id)
                .map(|(_, w)| w.clone())
        });
        vec![added.unwrap_or_else(|| self.warrant.clone())]
    }

    /// Asks the sharer to add one item (§8.4). `reason` is shown to them as
    /// the bot's words. Returns the new item, or why it was not added.
    pub async fn request_item(&self, request: ItemRequest, reason: &str) -> Result<Item, String> {
        let answer = self
            .send(Request::Item {
                request,
                reason: reason.to_string(),
            })
            .await?;
        match answer {
            // The driver has checked and kept it.
            ToShim::ItemAdded { item, .. } => Ok(item),
            ToShim::ItemNotAdded { reason } | ToShim::Refused { reason } => Err(reason),
            other => Err(unexpected(&other).to_string()),
        }
    }

    /// Uses `item_id` under `chain` (for example a skill warrant), signing
    /// with `signer`, which must hold the chain's last warrant. The item
    /// must be one the shim holds, as for [`ShimSession::call_item`].
    pub async fn call_item_with(
        &self,
        chain: &[Warrant],
        signer: &SigningKey,
        item_id: u32,
    ) -> Result<Called, String> {
        let (item, _) = self.granted(item_id)?;
        let args = call_args(&item);
        let tool = item.target.tool().name();
        self.send_call(chain.to_vec(), signer.clone(), tool, args)
            .await
    }

    /// Sends a call exactly as given, unchecked, for tests of the sharer's
    /// refusals. Not in release builds: there, the shim signs only the
    /// items it holds.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn call_raw(
        &self,
        chain: &[Warrant],
        signer: &SigningKey,
        tool: &str,
        args: HashMap<String, ConstraintValue>,
    ) -> Result<Called, String> {
        self.send_call(chain.to_vec(), signer.clone(), tool, args)
            .await
    }

    async fn send_call(
        &self,
        chain: Vec<Warrant>,
        signer: SigningKey,
        tool: &str,
        args: HashMap<String, ConstraintValue>,
    ) -> Result<Called, String> {
        let request = Request::Call {
            chain,
            signer,
            tool: tool.to_string(),
            args,
        };
        match self.send(request).await? {
            ToShim::CallResult {
                item,
                denied,
                output,
                error,
                ..
            } => called(item, denied, output, error),
            other => Err(unexpected(&other).to_string()),
        }
    }

    /// Sends the diagnosis to the sharer for review (§10.7) and returns
    /// the bundle for the post job, which ends the call phase. `Err` means
    /// nothing may be posted: the sharer refused, did not answer, or left,
    /// or its record is not of this session. A declined diagnosis is `Ok`,
    /// with the decision in the bundle.
    pub async fn review(&self, draft: &str) -> Result<Bundle, String> {
        let passages: Vec<SaltedPassage> = review::split_passages(&review::without_hidden(draft))
            .into_iter()
            .map(|passage| {
                let mut salt = [0u8; 16];
                rand::rngs::OsRng.fill_bytes(&mut salt);
                SaltedPassage {
                    passage,
                    salt: B64::encode(&salt),
                }
            })
            .collect();
        let request = Request::Review {
            passages: passages.clone(),
        };
        let (decision, removed, approval, record, checks) = match self.send(request).await? {
            ToShim::Reviewed {
                decision,
                removed,
                approval,
                record,
                checks,
            } => (decision, removed, approval, *record, checks),
            ToShim::Refused { reason } => return Err(reason),
            other => return Err(unexpected(&other).to_string()),
        };
        self.own_record(&record)?;
        let review = Review {
            decision,
            removed: removed.into_iter().collect::<BTreeSet<_>>(),
        };
        let approval = approval.decode::<64>().map_err(|e| e.to_string())?;
        let bundle = Bundle::new(
            self.sharer,
            self.warrant.issuer().to_bytes(),
            self.root_binding,
            &review,
            &passages,
            approval,
            record,
            checks,
        );
        // The post job checks this too; failing here names the culprit.
        // It also checks that every call the sharer did not refuse was
        // signed by the key the record names, which `own_record` showed is
        // this shim's.
        bundle
            .verify(&self.sharer)
            .map_err(|e| format!("the sharer's approval is invalid: {e}"))?;
        Ok(bundle)
    }

    /// Checks that `record` is of this session: it names this shim's key,
    /// exactly the claim it sent and the manifest it was granted, and it
    /// lists exactly the calls and requests this shim sent, in order, each
    /// answered as it was. Its own checks cannot show this: a reporter's
    /// machine could name a key it made itself, with a binding and calls
    /// signed by that key, or relabel, repeat or add entries around the
    /// bot's real calls, and they would all check out (§13).
    fn own_record(&self, record: &Record) -> Result<(), String> {
        if record.start.holder != B64::encode(&self.holder.public_key().to_bytes()) {
            return Err("the sharer's record names another key than this bot's".into());
        }
        if record.start.claim.as_ref() != Some(&self.claim) {
            return Err("the sharer's record names another claim than this bot's".into());
        }
        // The run as GitHub's token, which this shim fetched itself, names
        // it; the sharer's daemon copies each of these from the token.
        let run = self
            .own_claims()
            .ok_or("this bot's own identity token is unreadable")?;
        let start = &record.start;
        let workflow = format!("{}/.github/workflows/{}@", start.repository, start.workflow);
        if start.repository != run.repository
            || !run
                .job_workflow_ref
                .to_ascii_lowercase()
                .starts_with(&workflow.to_ascii_lowercase())
            || start.repository_id.as_deref() != Some(run.repository_id.as_str())
            || start.run_id != run.run_id
            || start.actor_id != run.actor_id
            || start.workflow_sha != run.job_workflow_sha
            || start.runner != run.runner_environment
        {
            return Err("the sharer's record names another run than this bot's".into());
        }
        let granted = self
            .warrant
            .extension(MANIFEST_EXTENSION)
            .map(|hash| B64::encode(hash));
        if granted.as_ref() != Some(&record.start.manifest)
            || record.start.policy_source != self.manifest.policy.source
            || record.start.policy_commit != self.manifest.policy.commit
        {
            return Err(
                "the sharer's record names another policy or manifest than this bot was granted"
                    .into(),
            );
        }
        let exchanged = self
            .exchanged
            .lock()
            .map_err(|_| "the bot's own log of the session is unreadable".to_string())?;
        if record.entries.len() != exchanged.len() {
            return Err(format!(
                "the sharer's record lists {} calls and requests, and this bot made {}",
                record.entries.len(),
                exchanged.len()
            ));
        }
        for ((entry, exchange), n) in record.entries.iter().zip(exchanged.iter()).zip(1..) {
            if !self.shows(record, entry, exchange) {
                return Err(format!(
                    "entry {n} of the sharer's record is not the call or request this bot made, answered as it was"
                ));
            }
        }
        Ok(())
    }

    /// GitHub's claims in this shim's own token, read without checking
    /// its signature: the shim fetched it from GitHub itself.
    fn own_claims(&self) -> Option<GithubClaims> {
        let payload = self.claim.token.split('.').nth(1)?;
        let json = data_encoding::BASE64URL_NOPAD
            .decode(payload.trim_end_matches('=').as_bytes())
            .ok()?;
        serde_json::from_slice(&json).ok()
    }

    /// Whether `entry` is what the sharer's daemon records for `exchange`.
    fn shows(&self, record: &Record, entry: &Entry, exchange: &Exchange) -> bool {
        match (entry, exchange) {
            (
                Entry::Call {
                    tool,
                    args,
                    chain,
                    pop,
                    outcome,
                    ..
                },
                Exchange::Call {
                    tool: sent_tool,
                    args: sent_args,
                    chain: sent_chain,
                    pop: sent_pop,
                    item,
                    denied,
                    output,
                    error,
                },
            ) => {
                if *denied {
                    // Kept by kind only: nothing the bot sent, and no text
                    // of the sharer's machine's own.
                    return *tool == Tool::from_name(sent_tool).map_or("unknown", Tool::name)
                        && args.is_empty()
                        && chain.is_empty()
                        && *pop == B64::encode(&[])
                        && matches!(outcome, CallOutcome::Refused { reason } if Denial::is_kind(reason));
                }
                let Some(item) = item.and_then(|id| self.item(id)) else {
                    return false;
                };
                let as_sent = tool == sent_tool
                    && call_args(&item) == *sent_args
                    && args.len() == sent_args.len()
                    && args.iter().all(|(k, v)| sent_args.get(k) == Some(v))
                    && pop == sent_pop
                    && chain
                        .iter()
                        .map(|&i| record.warrants.get(i as usize))
                        .eq(sent_chain.iter().map(Some));
                let target = record::describe(&item.target);
                let named = |id: &u32, named: &String| *id == item.id && *named == target;
                as_sent
                    && match (output.as_deref(), error.as_deref(), outcome) {
                        (
                            Some(output),
                            None,
                            CallOutcome::Answered {
                                item: id,
                                target: named_target,
                                output: hash,
                                exit_code,
                                stopped,
                                network,
                            },
                        ) => {
                            let ran = match output {
                                ToolOutput::Run {
                                    exit_code, stopped, ..
                                } => (*exit_code, stopped.clone()),
                                _ => (None, None),
                            };
                            named(id, named_target)
                                && *hash == B64::encode(&record.output_hash(output))
                                && (*exit_code, stopped.clone()) == ran
                                && *network == RunNetwork::of(&item.target)
                        }
                        (None, Some(CANCELLED), CallOutcome::Cancelled { item: id, target }) => {
                            named(id, target)
                        }
                        (None, Some(e), CallOutcome::Failed { item: id, target }) => {
                            e != CANCELLED && named(id, target)
                        }
                        _ => false,
                    }
            }
            (
                Entry::Request {
                    request,
                    reason,
                    added,
                    refused,
                    ..
                },
                Exchange::Request {
                    request: sent,
                    added: sent_added,
                    refused: sent_refused,
                },
            ) => {
                // What the bot asked for is kept only when it was added;
                // its reason never is.
                let kept = match sent_added {
                    Some(_) => sent.clone(),
                    None => record::unrecorded(sent),
                };
                reason.is_empty()
                    && added == sent_added
                    && refused == sent_refused
                    && *request == kept
            }
            _ => false,
        }
    }

    async fn send(&self, request: Request) -> Result<ToShim, String> {
        let ended = || {
            self.added
                .lock()
                .ok()
                .and_then(|added| added.ended.clone())
                .unwrap_or_else(|| SESSION_ENDED.to_string())
        };
        let (reply, answer) = oneshot::channel();
        let job = Job { request, reply };
        self.jobs.send(job).await.map_err(|_| ended())?;
        answer.await.map_err(|_| ended())?
    }

    /// Resolves when the connection to the sharer has closed, for example
    /// because the sharer stopped sharing.
    pub async fn ended(&self) {
        let _ = self.conn.closed().await;
    }

    /// Ends the session cleanly, after any call already sent.
    pub async fn finish(self) {
        drop(self.jobs);
        let _ = self.driver.await;
    }
}

/// The error for a request after the sharer has gone.
pub const SESSION_ENDED: &str = "the session with the sharer has ended";

/// The chain and proof of possession for a call, signed at `at`.
fn sign_call(
    chain: &[Warrant],
    signer: &SigningKey,
    tool: &str,
    args: &HashMap<String, ConstraintValue>,
    at: i64,
) -> Result<(Vec<B64>, B64), String> {
    let leaf = chain.last().ok_or("empty chain")?;
    let pop = leaf
        .sign_with_timestamp(signer, tool, args, Some(at))
        .map_err(|e| e.to_string())?;
    let chain = chain
        .iter()
        .map(encode_warrant)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok((chain, B64::encode(&pop.to_bytes())))
}

/// Owns the stream: sends queued requests one at a time and matches the
/// answers. If a caller stops waiting for a call, the call is cancelled on
/// the sharer's side; the driver still reads its result, so the stream
/// stays in step.
async fn drive(
    mut send: SendStream,
    mut incoming: Incoming<ToShim>,
    mut queue: mpsc::Receiver<Job>,
    added: Arc<Mutex<Added>>,
    exchanged: Arc<Mutex<Vec<Exchange>>>,
    clock: fn() -> i64,
) {
    let mut next_id = 0u64;
    while let Some(mut job) = queue.recv().await {
        // Its caller stopped waiting before it was sent: nothing is signed
        // or asked for it.
        if job.reply.is_closed() {
            continue;
        }
        let (msg, id) = match job.request {
            Request::Call {
                chain,
                signer,
                tool,
                args,
            } => {
                // Signed now, as it is sent: a call that waited behind a
                // long run or a request for an item would otherwise reach
                // the sharer with a proof too old to accept.
                let (chain, pop) = match sign_call(&chain, &signer, &tool, &args, clock()) {
                    Ok(signed) => signed,
                    Err(e) => {
                        let _ = job.reply.send(Err(e));
                        continue;
                    }
                };
                next_id += 1;
                let call = ToDaemon::Call {
                    id: next_id,
                    chain,
                    tool,
                    args,
                    pop,
                };
                (call, Some(next_id))
            }
            Request::Review { passages } => (ToDaemon::Review { passages }, None),
            Request::Item { request, reason } => (ToDaemon::RequestItem { request, reason }, None),
        };
        if let Err(e) = write_msg(&mut send, &msg).await {
            let _ = job.reply.send(Err(e.to_string()));
            return;
        }
        let mut cancelled = false;
        // `Err` here means the stream itself failed, which ends the session.
        let result = loop {
            tokio::select! {
                msg = incoming.next() => match (msg, id) {
                    (Some(Ok(answer @ ToShim::CallResult { id: result_id, .. })), Some(id))
                        if result_id == id => break Ok(answer),
                    // Checked here, in the order the sharer added them, so
                    // the manifest it commits to can be followed.
                    (Some(Ok(answer @ ToShim::ItemAdded { .. })), None) => {
                        break keep_added(&added, &answer).map(|()| answer);
                    }
                    (Some(Ok(answer @ (ToShim::Reviewed { .. }
                        | ToShim::Refused { .. }
                        | ToShim::ItemNotAdded { .. }))), None) => {
                        break Ok(answer);
                    }
                    (Some(Ok(other)), _) => break Err(unexpected(&other).to_string()),
                    (Some(Err(e)), _) => break Err(e.to_string()),
                    (None, _) => break Err(SESSION_ENDED.to_string()),
                },
                () = job.reply.closed(), if !cancelled => {
                    cancelled = true;
                    if let Some(id) = id
                        && write_msg(&mut send, &ToDaemon::Cancel { id }).await.is_err()
                    {
                        return;
                    }
                }
            }
        };
        match result {
            Ok(answer) => {
                if let Some(exchange) = Exchange::of(&msg, &answer)
                    && let Ok(mut exchanged) = exchanged.lock()
                {
                    exchanged.push(exchange);
                }
                let _ = job.reply.send(Ok(answer));
            }
            Err(e) => {
                let _ = job.reply.send(Err(e));
                return;
            }
        }
    }
    let _ = send.finish();
    let _ = send.stopped().await;
}

/// Keeps an added item if it checks out. Otherwise the session ends, and
/// every later request is told why.
fn keep_added(added: &Mutex<Added>, answer: &ToShim) -> Result<(), String> {
    let ToShim::ItemAdded { item, warrant } = answer else {
        return Ok(());
    };
    let mut added = added.lock().map_err(|_| ADDED_MISMATCH.to_string())?;
    added
        .add(item, warrant)
        .inspect_err(|why| added.ended = Some(why.clone()))
}

fn called(
    item: Option<u32>,
    denied: Option<String>,
    output: Option<ToolOutput>,
    error: Option<String>,
) -> Result<Called, String> {
    if let Some(reason) = denied {
        return Err(reason);
    }
    let item = item.ok_or("the sharer named no item")?;
    Ok(Called {
        item,
        output: match (output, error) {
            (Some(output), None) => Ok(output),
            (_, Some(error)) => Err(error),
            (None, None) => Err("the sharer returned no output".into()),
        },
    })
}

async fn next(recv: &mut RecvStream) -> Result<ToShim, SessionError> {
    read_msg(recv)
        .await?
        .ok_or_else(|| SessionError::Protocol("the sharer closed the session".into()))
}

fn unexpected(msg: &ToShim) -> SessionError {
    SessionError::Protocol(format!("unexpected message: {msg:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_requires_a_compatible_release() {
        let wire = Some(guestpass_proto::WIRE_VERSION);
        assert!(require_peer_version("sharer's pass", Some(GUESTPASS_VERSION), None).is_ok());
        assert!(require_peer_version("sharer's pass", Some("9.9.9"), wire).is_ok());

        for (found, wire) in [
            (Some("0.0.7"), None),
            (None, None),
            (Some("9.9.9"), Some(guestpass_proto::WIRE_VERSION + 1)),
        ] {
            let Err(err) = require_peer_version("sharer's pass", found, wire) else {
                panic!("accepted mismatched version {found:?}");
            };
            let message = err.to_string();
            assert!(message.contains("cannot work together"), "{message}");
            assert!(message.contains(GUESTPASS_VERSION), "{message}");
        }
    }
}

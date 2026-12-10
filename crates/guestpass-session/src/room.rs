//! Multi-user authority registry. The owner admits every new holder. A grant
//! is one complete Tenuo chain; grants never combine to authorize a call.
//! Transport authentication and execution cancellation belong to the caller.
use crate::messages::{B64, decode_warrant, encode_warrant};
use anyhow::{Result, bail, ensure};
use guestpass_authz::{Denial, Session, SignedApproval, item_ids, mint_guest_asking};
use guestpass_manifest::{Item, Manifest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tenuo::{Authorizer, PublicKey, Signature, SigningKey, Warrant};

pub const VERSION: u32 = 2;
/// A record in which items were added after the session opened. Its
/// entries are version [`VERSION`] entries; only the record says so, so a
/// verifier that predates additions refuses it by its version, not as a
/// record whose list was changed.
pub const VERSION_WITH_ADDITIONS: u32 = 3;
pub const MAX_GUESTS: usize = 64;
pub const MAX_EVENTS: usize = 20_000;
/// Entries kept back for the owner. Guests stop adding entries this far
/// below [`MAX_EVENTS`], so admissions, replacements and revocations can
/// still be recorded after guests have used their share.
pub const OWNER_RESERVE: usize = 1_000;
/// Entries one grant may add: each call it is allowed counts two (the call
/// and its outcome), each recorded refusal one.
pub const GRANT_EVENTS: usize = 4_000;
/// The same, for one visitor of a public demo: enough to look around, not
/// to use up a session every other visitor shares.
pub const DEMO_GRANT_EVENTS: usize = 120;
/// How long a demo visitor's access lasts, and how long after it ends the
/// session still remembers the visitor.
pub const DEMO_SECONDS: u64 = 600;
/// Refusals recorded per grant. Later ones are refused all the same and
/// leave no entry.
pub const GRANT_DENIALS: usize = 100;
pub const MAX_DEPTH: u32 = 4;
pub const MAX_TTL: u64 = 24 * 3600;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn random_id() -> String {
    B64::encode(&rand::random::<[u8; 32]>()).0
}
pub fn public(key: &PublicKey) -> B64 {
    B64::encode(&key.to_bytes())
}
pub fn parse_key(key: &B64) -> Result<PublicKey> {
    Ok(PublicKey::from_bytes(&key.decode::<32>()?)?)
}
fn hash(value: &impl Serialize) -> Result<String> {
    Ok(B64::encode(&Sha256::digest(serde_jcs::to_vec(value)?)).0)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Grant {
    pub id: String,
    pub name: String,
    pub holder: B64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody: Option<String>,
    pub parent: Option<String>,
    pub chain: Vec<B64>,
    pub items: BTreeSet<u32>,
    /// Items whose every call waits for the owner's approval.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ask: BTreeSet<u32>,
    pub expires: u64,
    pub revoked: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invitation {
    pub id: String,
    pub name: String,
    pub items: BTreeSet<u32>,
    /// Items whose every call waits for the owner's approval.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ask: BTreeSet<u32>,
    pub claim_by: u64,
    pub ttl: u64,
    pub depth: u32,
    /// A bearer invitation only requests admission: it never grants access.
    #[serde(skip_serializing)]
    pub secret: String,
    /// The one key this invitation is for. Its claim is admitted without
    /// the owner's approval; a claim by any other key is refused and
    /// leaves the invitation as it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<B64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pending {
    pub id: String,
    pub name: String,
    pub holder: B64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody: Option<String>,
    pub items: BTreeSet<u32>,
    /// Items whose every call waits for the owner's approval.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ask: BTreeSet<u32>,
    pub expires: u64,
    pub parent: Option<String>,
    pub depth: u32,
    pub chain: Vec<B64>,
    /// Set when the guest asked the machine itself to be let in, without
    /// an invitation from the owner: the line they wrote on what they
    /// need, which may be empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked_for: Option<String>,
}
/// How often one key may be refused when it asks a waiting machine to be
/// let in, before its requests are no longer put to the owner.
pub const MAX_REFUSED_ASKS: u32 = 3;
/// A call of an item the owner asked to approve, held until they answer.
#[derive(Clone, Debug, Serialize)]
pub struct Asking {
    pub id: String,
    pub grant: String,
    pub name: String,
    /// The guest's key.
    pub holder: String,
    pub item: u32,
    pub arguments: Value,
    pub since: u64,
    /// When the wait is over, answered or not.
    pub until: u64,
    /// The owner's answer, once given.
    pub approved: Option<bool>,
    /// Where the answer came from: the machine, a phone, or nobody in time.
    pub via: Option<String>,
    /// What the owner's approval is signed over: this exact call.
    #[serde(skip)]
    hash: [u8; 32],
    /// The owner's yes, signed when they gave it, and until when it is
    /// good.
    #[serde(skip)]
    approval: Option<(SignedApproval, u64)>,
}
/// How the record names a waiting call nobody answered in time.
const UNANSWERED: &str = "unanswered";
/// How long a call waits for the owner's answer, in seconds. The guest's
/// side asks again through the wait, each time with a fresh proof.
pub const OWNER_WAIT_SECONDS: u64 = 300;
/// The same for a guest whose key a gateway holds. Their call is one web
/// request held open at the gateway, which gives a request 270 seconds:
/// this wait and a call's longest run fit in that.
pub const GATEWAY_WAIT_SECONDS: u64 = 120;
// The wait and a call's longest run (120 seconds) fit in a gateway's 270.
const _: () = assert!(GATEWAY_WAIT_SECONDS + 120 < 270);
/// Calls that may wait for the owner at one time.
pub const MAX_ASKING: usize = 8;
/// And for one guest: asking is not a way to fill the owner's screen.
pub const MAX_ASKING_EACH: usize = 2;
/// Requests to pass access on that one guestpass may have waiting for the
/// owner: without a limit of its own, one guest could take every place.
pub const MAX_PASSING_EACH: usize = 4;
/// Guestpasses forgotten to make room whose end is still told to their
/// holders.
const MAX_FORGOTTEN: usize = 256;
/// Answers kept for callers who have not come back for them.
const MAX_ANSWERS_KEPT: usize = 32;
/// What a caller is told when a call waits for the owner's approval.
#[derive(Debug)]
pub struct WaitsForOwner(pub String);
impl std::fmt::Display for WaitsForOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the owner's approval is needed for this call")
    }
}
impl std::error::Error for WaitsForOwner {}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub version: u32,
    pub session: String,
    pub sequence: u64,
    pub time: u64,
    pub previous: String,
    pub kind: String,
    pub details: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedEvent {
    pub event: Event,
    pub signature: B64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evidence {
    pub version: u32,
    pub root: B64,
    pub manifest: Manifest,
    pub events: Vec<SignedEvent>,
}
impl Evidence {
    /// The caller supplies a trusted fingerprint, obtained from the invitation
    /// or owner. A self-signed export alone does not identify its creator.
    pub fn verify(&self, expected_root: &B64) -> Result<bool> {
        ensure!(
            (self.version == VERSION || self.version == VERSION_WITH_ADDITIONS)
                && self.root == *expected_root,
            "wrong evidence version or signer"
        );
        let key = parse_key(&self.root)?;
        ensure!(
            self.manifest
                .items
                .iter()
                .enumerate()
                .all(|(idx, item)| item.id as usize == idx + 1),
            "manifest item ids are not sequential"
        );
        let added_events = self
            .events
            .iter()
            .filter(|e| e.event.kind == "item_added")
            .count();
        ensure!(
            added_events == 0 || self.version == VERSION_WITH_ADDITIONS,
            "a record of this version has no added items"
        );
        ensure!(
            added_events <= self.manifest.items.len(),
            "more added items than manifest items"
        );
        let initial_len = self.manifest.items.len() - added_events;
        let mut running = Manifest {
            version: self.manifest.version,
            policy: self.manifest.policy.clone(),
            items: self.manifest.items[..initial_len].to_vec(),
        };
        // Each state the list has been in, with how many items it had: a
        // grant commits to one of them, and may name only items it held.
        let mut states: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        let mut previous = String::new();
        let mut session = None;
        let mut closed = false;
        let mut last_time = 0;
        let mut grants: BTreeMap<String, Grant> = BTreeMap::new();
        // Invitations made for one key, by their id, which the grant keeps.
        let mut named: BTreeMap<String, String> = BTreeMap::new();
        let authorizer = Authorizer::new().with_trusted_root(key.clone());
        let mut deadline = 0;
        for (i, signed) in self.events.iter().enumerate() {
            let event = &signed.event;
            ensure!(!closed, "events after closing checkpoint");
            ensure!(
                event.version == VERSION
                    && event.sequence == i as u64
                    && event.previous == previous,
                "broken event chain"
            );
            ensure!(event.time >= last_time, "clock went backwards");
            last_time = event.time;
            if i == 0 {
                ensure!(
                    event.kind == "opened" && event.details["manifest_hash"] == hash(&running)?,
                    "{}",
                    match added_events {
                        0 => "manifest does not match opening event",
                        _ =>
                            "manifest does not match the opening event and the items added since: the record may be cut short, or its list changed",
                    }
                );
                states.insert(running.hash()?, running.items.len());
                session = Some(event.session.clone());
                deadline = event.details["deadline"]
                    .as_u64()
                    .ok_or_else(|| anyhow::anyhow!("missing deadline"))?;
            }
            ensure!(session.as_ref() == Some(&event.session), "mixed sessions");
            key.verify(
                &serde_jcs::to_vec(event)?,
                &Signature::from_bytes(&signed.signature.decode::<64>()?)?,
            )?;
            match event.kind.as_str() {
                "item_added" => {
                    let id: u32 = event.details["item"]
                        .as_u64()
                        .ok_or_else(|| anyhow::anyhow!("missing added item id"))?
                        .try_into()?;
                    ensure!(
                        id as usize == running.items.len() + 1
                            && (id as usize) <= self.manifest.items.len(),
                        "unexpected added item id"
                    );
                    let item = self.manifest.items[id as usize - 1].clone();
                    running.items.push(item);
                    ensure!(
                        event.details["manifest_hash"] == hash(&running)?,
                        "manifest does not match item_added event"
                    );
                    states.insert(running.hash()?, running.items.len());
                }
                "invited" => {
                    if let (Some(id), Some(holder)) = (
                        event.details["id"].as_str(),
                        event.details["holder"].as_str(),
                    ) {
                        named.insert(id.into(), holder.into());
                    }
                }
                "admitted" | "reissued" => {
                    let grant: Grant = serde_json::from_value(if event.kind == "reissued" {
                        event.details["grant"].clone()
                    } else {
                        event.details.clone()
                    })?;
                    ensure!(
                        event.kind != "admitted"
                            || named
                                .get(&grant.id)
                                .is_none_or(|key| *key == grant.holder.0),
                        "an invitation made for one key admitted another"
                    );
                    let chain: Vec<Warrant> = grant
                        .chain
                        .iter()
                        .map(decode_warrant)
                        .collect::<Result<_, _>>()?;
                    authorizer.verify_chain_as_of(&chain, event.time.try_into()?)?;
                    let leaf = chain.last().ok_or_else(|| anyhow::anyhow!("empty grant"))?;
                    ensure!(
                        public(leaf.authorized_holder()) == grant.holder
                            && item_ids(leaf)? == grant.items,
                        "grant metadata disagrees with warrant"
                    );
                    ensure!(
                        grant.items.iter().all(|id| running.get(*id).is_some()),
                        "grant references item not yet in manifest"
                    );
                    ensure!(
                        grant.expires <= deadline
                            && grant.expires <= leaf.expires_at().timestamp() as u64,
                        "grant exceeds deadline"
                    );
                    // The list as it was when the grant's first warrant was
                    // made, and nothing named that it did not hold then.
                    let held = chain[0]
                        .extension(guestpass_authz::MANIFEST_EXTENSION)
                        .and_then(|ext| <[u8; 32]>::try_from(ext.as_slice()).ok())
                        .and_then(|ext| states.get(&ext).copied());
                    ensure!(held.is_some(), "wrong grant manifest");
                    ensure!(
                        grant
                            .items
                            .iter()
                            .all(|id| held.is_some_and(|held| *id as usize <= held)),
                        "grant names an item added after its warrant"
                    );
                    if let Some(parent) = &grant.parent {
                        let parent = grants
                            .get(parent)
                            .ok_or_else(|| anyhow::anyhow!("missing parent"))?;
                        ensure!(
                            grant.chain.len() == parent.chain.len() + 1
                                && grant.chain[..parent.chain.len()] == parent.chain,
                            "wrong parent chain"
                        );
                    } else {
                        ensure!(chain.len() == 1, "root grant contains hidden ancestors");
                    }
                    if event.kind == "reissued" {
                        let old = event.details["old"]
                            .as_str()
                            .ok_or_else(|| anyhow::anyhow!("missing replaced grant"))?;
                        grants
                            .get_mut(old)
                            .ok_or_else(|| anyhow::anyhow!("unknown replaced grant"))?
                            .revoked = true;
                    }
                    ensure!(!grants.contains_key(&grant.id), "grant id reused");
                    grants.insert(grant.id.clone(), grant);
                }
                "revoked" => {
                    let id = event.details["id"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("missing revoked grant"))?;
                    grants
                        .get_mut(id)
                        .ok_or_else(|| anyhow::anyhow!("unknown revoked grant"))?
                        .revoked = true;
                }
                "allowed" => {
                    let id = event.details["grant"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("missing grant"))?;
                    let grant = grants
                        .get(id)
                        .ok_or_else(|| anyhow::anyhow!("unknown call grant"))?;
                    let mut ancestor = grant;
                    loop {
                        ensure!(
                            !ancestor.revoked
                                && event.time < ancestor.expires
                                && event.time < deadline,
                            "call after revocation or expiry"
                        );
                        match &ancestor.parent {
                            None => break,
                            Some(id) => {
                                ancestor = grants
                                    .get(id)
                                    .ok_or_else(|| anyhow::anyhow!("missing ancestor"))?
                            }
                        }
                    }
                    let holder: B64 = serde_json::from_value(event.details["holder"].clone())?;
                    ensure!(holder == grant.holder, "call holder mismatch");
                    let item: u32 = event.details["item"]
                        .as_u64()
                        .ok_or_else(|| anyhow::anyhow!("missing item"))?
                        .try_into()?;
                    ensure!(grant.items.contains(&item), "call outside grant items");
                    let item = running
                        .get(item)
                        .ok_or_else(|| anyhow::anyhow!("unknown item"))?;
                    let args = guestpass_authz::call_args_with(
                        item,
                        event.details.get("arguments").unwrap_or(&json!({})),
                    )?;
                    let pop: B64 = serde_json::from_value(event.details["pop"].clone())?;
                    let chain: Vec<Warrant> = grant
                        .chain
                        .iter()
                        .map(decode_warrant)
                        .collect::<Result<_, _>>()?;
                    // A call the owner had to approve carries their
                    // approval, checked as the host checked it.
                    let approvals: Vec<SignedApproval> = match event.details.get("approvals") {
                        Some(given) => serde_json::from_value(given.clone())?,
                        None => vec![],
                    };
                    ensure!(
                        approvals.iter().all(|approval| {
                            guestpass_authz::approval_is_for(
                                approval,
                                event.details.get("arguments").unwrap_or(&json!({})),
                            )
                        }),
                        "an approval was given for another call"
                    );
                    authorizer.check_chain_with_pop_args_as_of(
                        &chain,
                        item.target.tool().name(),
                        &args,
                        &args,
                        Some(&Signature::from_bytes(&pop.decode::<64>()?)?),
                        &approvals,
                        event.time.try_into()?,
                    )?;
                }
                _ => {}
            }
            previous = hash(signed)?;
            closed = event.kind == "closed";
        }
        ensure!(!self.events.is_empty(), "empty evidence");
        ensure!(
            running.items.len() == self.manifest.items.len(),
            "manifest items do not match item_added events"
        );
        Ok(closed)
    }
}

pub struct Room {
    root: SigningKey,
    single_guest: bool,
    pub id: String,
    authz: Session,
    pub deadline: u64,
    pub grants: BTreeMap<String, Grant>,
    pub invitations: BTreeMap<String, Invitation>,
    pub pending: BTreeMap<String, Pending>,
    events: Vec<SignedEvent>,
    closed: bool,
    stopping: bool,
    /// The owner said stop or close; sealing stops a session too, and is
    /// not this.
    stopped_by_owner: bool,
    started: std::time::Instant,
    started_at: u64,
    pub replacements: BTreeMap<String, String>,
    /// Invitations made for one named key, by their id.
    named: BTreeSet<String>,
    /// Calls waiting for the owner's approval, by an id made for each.
    asking: BTreeMap<String, Asking>,
    /// What the invitation being made asks approval for.
    pending_ask: BTreeSet<u32>,
    /// Items whose every call waits for the owner, whoever the guest is.
    always_ask: BTreeSet<u32>,
    /// Per key: how often the owner refused its request to be let in.
    refused_asks: BTreeMap<String, u32>,
    /// Per grant: entries added and refusals recorded.
    usage: BTreeMap<String, (usize, usize)>,
    /// Guestpasses forgotten to make room, newest last: whose each was and
    /// how it ended, so its holder is still told so.
    forgotten: std::collections::VecDeque<(String, B64, &'static str)>,
    /// How many entries the last saved evidence held.
    saved: usize,
    /// A public demo: visitors are admitted without the owner.
    demo: bool,
    /// Entries one grant may add: [`GRANT_EVENTS`], less in a demo.
    grant_events: usize,
    /// Allowed calls whose outcome is not recorded yet. Each holds one
    /// place in the log, counted in every limit, so the outcome of a call
    /// that ran can always be recorded.
    outstanding: usize,
}
impl Room {
    fn clock(&self) -> u64 {
        now().max(
            self.started_at
                .saturating_add(self.started.elapsed().as_secs()),
        )
    }
    pub fn new(manifest: Manifest, ttl: u64) -> Result<Self> {
        ensure!(
            ttl > 0 && ttl <= MAX_TTL,
            "session lifetime must be 1..86400 seconds"
        );
        let root = SigningKey::generate();
        let mut room = Self {
            authz: Session::new(root.public_key(), manifest)?,
            root,
            single_guest: false,
            id: random_id(),
            deadline: now() + ttl,
            grants: BTreeMap::new(),
            invitations: BTreeMap::new(),
            pending: BTreeMap::new(),
            events: vec![],
            closed: false,
            stopping: false,
            stopped_by_owner: false,
            started: std::time::Instant::now(),
            started_at: now(),
            replacements: BTreeMap::new(),
            named: BTreeSet::new(),
            asking: BTreeMap::new(),
            pending_ask: BTreeSet::new(),
            always_ask: BTreeSet::new(),
            refused_asks: BTreeMap::new(),
            usage: BTreeMap::new(),
            forgotten: std::collections::VecDeque::new(),
            saved: 0,
            demo: false,
            grant_events: GRANT_EVENTS,
            outstanding: 0,
        };
        room.record(
            "opened",
            json!({"manifest_hash": hash(room.authz.manifest())?, "deadline": room.deadline}),
        )?;
        Ok(room)
    }
    /// Single-guest policy: one invitation over the session lifetime, no delegation.
    /// Makes this a public demo: every visitor is admitted without the
    /// owner, for [`DEMO_SECONDS`], with no delegation. The record says so
    /// first, so no admission in it reads as a person's approval.
    pub fn public_demo(&mut self) -> Result<()> {
        ensure!(
            self.events.len() == 1 && !self.single_guest,
            "demo policy must precede invitations"
        );
        // Strangers read the files and run the exact commands the owner
        // listed, as any guest would. They never reach an upstream server,
        // which acts with the owner's credentials on arguments they choose.
        ensure!(
            self.manifest().items.iter().all(|i| match &i.target {
                guestpass_manifest::Target::Read { .. } => true,
                guestpass_manifest::Target::Run { params, .. } => params.is_empty(),
                _ => false,
            }),
            "a public demo shares files and exact commands only"
        );
        self.demo = true;
        self.grant_events = DEMO_GRANT_EVENTS;
        self.record(
            "demo_policy",
            json!({"admission":"automatic","seconds":DEMO_SECONDS,"delegation_depth":0}),
        )
    }
    pub fn is_demo(&self) -> bool {
        self.demo
    }
    /// Whether this session has no room left for another visit.
    pub fn guest_share_spent(&self) -> bool {
        self.room_for_guest_events(6).is_err()
    }
    /// One demo visitor: invited to every item, claimed and admitted in
    /// one step. Called only after the transport verifies a fresh holder
    /// signature, as [`Room::claim`] is.
    pub fn demo_claim(&mut self, holder: B64, gateway: &str) -> Result<String> {
        ensure!(self.demo, "not a demo session");
        self.live()?;
        // Before anything is created: a claim that would be refused for
        // its gateway's name must not take a place while it waits to expire.
        Self::check_gateway(gateway)?;
        let now = self.clock();
        // Asked again for a key it already admitted (the first answer may
        // not have arrived), the session answers with that visit.
        if let Some((id, _)) = self
            .grants
            .iter()
            .find(|(_, g)| g.holder == holder && !g.revoked && g.expires > now)
        {
            return Ok(id.clone());
        }
        self.forget_ended();
        // Visits that are over stay a while to explain themselves, but
        // never at the cost of a place for a new one.
        if self.invitations.len() + self.pending.len() + self.grants.len() >= MAX_GUESTS {
            let over: Vec<String> = self
                .grants
                .iter()
                .filter(|(_, g)| g.expires <= now)
                .map(|(id, _)| id.clone())
                .collect();
            for id in over {
                self.grants.remove(&id);
                self.usage.remove(&id);
            }
        }
        // A visit's own four entries and its first call, from the guests'
        // share of the log.
        self.room_for_guest_events(6)?;
        let items = self.manifest().items.iter().map(|i| i.id).collect();
        let invitation = self.invite("Demo visitor".into(), items, DEMO_SECONDS, 60, 0)?;
        let id = self.claim(&invitation.id, &invitation.secret, holder)?;
        self.disclose_custody(&id, gateway)?;
        self.decide(&id, true)?;
        Ok(id)
    }
    /// In a demo, visits that are over free their places. Their entries
    /// stay in the record.
    fn forget_ended(&mut self) {
        let now = self.clock();
        self.invitations.retain(|_, i| i.claim_by > now);
        self.pending.retain(|_, p| p.expires > now);
        let ended: Vec<String> = self
            .grants
            .iter()
            .filter(|(_, g)| g.revoked || g.expires + DEMO_SECONDS <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ended {
            self.grants.remove(&id);
            self.usage.remove(&id);
        }
    }
    /// Forgets invitations and requests whose time has passed, and
    /// guestpasses that ended, to make room for a new request. Their
    /// entries stay in the record.
    fn forget_over(&mut self) {
        let now = self.clock();
        self.invitations.retain(|_, i| i.claim_by > now);
        // Over by its own time or revocation, or by that of what it was
        // passed on from. A guest named when the session started is kept:
        // that it came is what lets the session end by itself.
        let over: Vec<(String, B64, &'static str)> = self
            .grants
            .iter()
            .filter(|(id, _)| !self.named.contains(*id) && self.active(id).is_err())
            .map(|(id, grant)| {
                let how = match self.access_state(id, &grant.holder) {
                    Ok("expired") => "expired",
                    _ => "revoked",
                };
                (id.clone(), grant.holder.clone(), how)
            })
            .collect();
        for (id, holder, how) in over {
            self.grants.remove(&id);
            self.usage.remove(&id);
            if self.forgotten.len() == MAX_FORGOTTEN {
                self.forgotten.pop_front();
            }
            self.forgotten.push_back((id, holder, how));
        }
        // A request to pass on a guestpass that is gone is gone with it.
        let grants = &self.grants;
        self.pending.retain(|_, p| {
            p.expires > now
                && p.parent
                    .as_ref()
                    .is_none_or(|parent| grants.contains_key(parent))
        });
    }
    pub fn single_guest(&mut self) -> Result<()> {
        ensure!(
            self.events.len() == 1 && !self.demo,
            "a support session is set up before any invitation"
        );
        self.single_guest = true;
        self.record("pilot_policy", json!({"max_guests":1,"delegation_depth":0}))
    }
    pub fn root(&self) -> B64 {
        public(&self.root.public_key())
    }
    pub fn manifest(&self) -> &Manifest {
        self.authz.manifest()
    }
    /// Appends one new item to this session's manifest and records a signed
    /// `item_added` event. Existing grants keep working against their original
    /// manifest commitment; new invitations and reissued grants can include
    /// the added item. Returns the existing ID if an identical target is
    /// already offered.
    pub fn add_item(
        &mut self,
        selector: &str,
        target: guestpass_manifest::Target,
    ) -> Result<(u32, bool)> {
        self.may_add()?;
        self.append_item(selector, target)
    }
    /// Whether this session takes additions now. Asked once for a step,
    /// however many items it adds.
    fn may_add(&self) -> Result<()> {
        self.live()?;
        ensure!(
            !self.single_guest && !self.demo,
            "items cannot be added to a support or demo session"
        );
        Ok(())
    }
    /// Appends `target` unless it is offered already, with its entry.
    fn append_item(
        &mut self,
        selector: &str,
        target: guestpass_manifest::Target,
    ) -> Result<(u32, bool)> {
        if let Some(existing) = self.manifest().items.iter().find(|i| i.target == target) {
            return Ok((existing.id, false));
        }
        self.room_for_event()?;
        let id = self.authz.append(selector, target)?;
        self.record(
            "item_added",
            json!({"item": id, "manifest_hash": hash(self.authz.manifest())?}),
        )?;
        Ok((id, true))
    }
    /// Appends several items as one step: all of them, or none. A batch
    /// that would pass the limit on items or on entries changes nothing,
    /// so a folder is never left half added.
    pub fn add_items(
        &mut self,
        selector: &str,
        targets: Vec<guestpass_manifest::Target>,
    ) -> Result<Vec<(u32, bool)>> {
        // Asked once: a deadline that passes while the items go in does
        // not leave some of them out.
        self.may_add()?;
        // The ones not offered yet, each counted once.
        let mut fresh: Vec<&guestpass_manifest::Target> = Vec::new();
        for target in &targets {
            if !self.manifest().items.iter().any(|i| i.target == *target)
                && !fresh.contains(&target)
            {
                fresh.push(target);
            }
        }
        ensure!(
            self.manifest().items.len() + fresh.len() <= guestpass_manifest::MAX_ITEMS,
            "a session offers at most {} items",
            guestpass_manifest::MAX_ITEMS
        );
        ensure!(
            self.events.len() + self.outstanding + fresh.len() < MAX_EVENTS,
            "session event limit reached"
        );
        targets
            .into_iter()
            .map(|target| self.append_item(selector, target))
            .collect()
    }
    pub fn live(&self) -> Result<()> {
        self.live_at(self.clock())
    }
    /// As [`live`](Self::live), judged at the time `now`.
    fn live_at(&self, now: u64) -> Result<()> {
        ensure!(
            !self.closed && !self.stopping && now < self.deadline,
            "session ended"
        );
        Ok(())
    }
    fn room_for_event(&self) -> Result<()> {
        ensure!(
            self.events.len() + self.outstanding < MAX_EVENTS - 1,
            "session event limit reached"
        );
        Ok(())
    }
    /// For entries a guest causes: claims, delegation requests and calls.
    fn room_for_guest_events(&self, entries: usize) -> Result<()> {
        ensure!(
            self.events.len() + self.outstanding + entries <= MAX_EVENTS - OWNER_RESERVE,
            "session event limit reached"
        );
        Ok(())
    }
    /// Records how an allowed call ended, in the place kept for it when
    /// the call was allowed.
    pub fn record_outcome(&mut self, kind: &str, details: Value) -> Result<()> {
        self.outstanding = self.outstanding.saturating_sub(1);
        self.record(kind, details)
    }
    /// Whether the evidence has grown, or closed, since [`Room::mark_saved`].
    pub fn unsaved(&self) -> bool {
        self.saved != self.events.len()
    }
    pub fn mark_saved(&mut self) {
        self.saved = self.events.len();
    }
    /// The time the next entry carries: now, and never before the last.
    fn next_time(&self) -> u64 {
        self.clock()
            .max(self.events.last().map_or(0, |e| e.event.time))
    }
    pub fn record(&mut self, kind: &str, details: Value) -> Result<()> {
        self.record_at(kind, details, self.next_time())
    }
    /// As [`record`](Self::record), at a time read earlier with
    /// [`next_time`](Self::next_time) and with no entry made since.
    fn record_at(&mut self, kind: &str, details: Value, time: u64) -> Result<()> {
        ensure!(!self.closed, "session closed");
        if kind != "closed" {
            self.room_for_event()?;
        }
        let time = time.max(self.events.last().map_or(0, |e| e.event.time));
        let event = Event {
            version: VERSION,
            session: self.id.clone(),
            sequence: self.events.len() as u64,
            time,
            previous: self
                .events
                .last()
                .map(hash)
                .transpose()?
                .unwrap_or_default(),
            kind: kind.into(),
            details,
        };
        let signature = B64::encode(&self.root.sign(&serde_jcs::to_vec(&event)?).to_bytes());
        self.events.push(SignedEvent { event, signature });
        Ok(())
    }
    fn validate_items(&self, items: &BTreeSet<u32>) -> Result<()> {
        ensure!(
            !items.is_empty() && items.iter().all(|id| self.manifest().get(*id).is_some()),
            "choose existing manifest items"
        );
        Ok(())
    }
    pub fn invite(
        &mut self,
        name: String,
        items: BTreeSet<u32>,
        ttl: u64,
        claim_seconds: u64,
        depth: u32,
    ) -> Result<Invitation> {
        ensure!(
            claim_seconds > 0 && claim_seconds <= 900,
            "invalid time or delegation depth"
        );
        let claim_by = self.clock() + claim_seconds;
        self.issue(name, items, ttl, claim_by, depth, None)
    }
    /// An invitation for one named key, for a host with nobody at it: that
    /// key is admitted when it claims, at any time in the session, and
    /// cannot pass its access on. The record's `invited` entry names the
    /// key, so it shows why nobody approved the guest.
    pub fn invite_for(
        &mut self,
        name: String,
        items: BTreeSet<u32>,
        ttl: u64,
        holder: B64,
    ) -> Result<Invitation> {
        parse_key(&holder)?;
        let invitation = self.issue(name, items, ttl, self.deadline, 0, Some(holder))?;
        self.named.insert(invitation.id.clone());
        Ok(invitation)
    }
    /// An invitation in which every call of the items in `ask` waits for
    /// the owner's approval. The guest's warrant will say so, so such a
    /// guestpass is not passed on.
    pub fn invite_asking(
        &mut self,
        name: String,
        items: BTreeSet<u32>,
        ask: BTreeSet<u32>,
        ttl: u64,
        claim_seconds: u64,
    ) -> Result<Invitation> {
        ensure!(
            ask.is_subset(&items),
            "approval can be asked only for items in the guestpass"
        );
        ensure!(
            claim_seconds > 0 && claim_seconds <= 900,
            "invalid time or delegation depth"
        );
        let claim_by = self.clock() + claim_seconds;
        self.pending_ask = ask;
        let made = self.issue(name, items, ttl, claim_by, 0, None);
        self.pending_ask = BTreeSet::new();
        made
    }
    fn issue(
        &mut self,
        name: String,
        items: BTreeSet<u32>,
        ttl: u64,
        claim_by: u64,
        depth: u32,
        holder: Option<B64>,
    ) -> Result<Invitation> {
        self.live()?;
        self.room_for_event()?;
        self.validate_items(&items)?;
        if self.single_guest {
            ensure!(
                depth == 0,
                "a support session's guestpass cannot be passed on"
            );
            ensure!(
                !self.events.iter().any(|e| e.event.kind == "invited"),
                "a support session has one guestpass; start a new session to invite someone else"
            );
        }
        ensure!(
            self.invitations.len() + self.pending.len() + self.grants.len() < MAX_GUESTS,
            "guest limit reached"
        );
        ensure!(
            !name.is_empty() && name.len() <= 80 && guestpass_manifest::is_one_line(&name),
            "invalid guest name"
        );
        ensure!(
            ttl > 0 && ttl <= MAX_TTL && depth <= MAX_DEPTH,
            "invalid time or delegation depth"
        );
        let ask = self
            .pending_ask
            .union(&self.always_ask)
            .filter(|id| items.contains(id))
            .copied()
            .collect();
        let invitation = Invitation {
            id: random_id(),
            name,
            items,
            claim_by: claim_by.min(self.deadline),
            ttl,
            ask,
            depth,
            secret: random_id(),
            holder,
        };
        self.record("invited", serde_json::to_value(&invitation)?)?;
        self.invitations
            .insert(invitation.id.clone(), invitation.clone());
        Ok(invitation)
    }
    /// Whether this invitation is for one named key. The guest holds such
    /// a key itself: nobody claims for it and keeps it.
    pub fn is_named(&self, id: &str) -> bool {
        self.invitations
            .get(id)
            .is_some_and(|invitation| invitation.holder.is_some())
    }
    /// Called only after the transport verifies a fresh holder signature.
    pub fn claim(&mut self, id: &str, secret: &str, holder: B64) -> Result<String> {
        self.live()?;
        parse_key(&holder)?;
        let invitation = self
            .invitations
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("invitation unavailable"))?;
        ensure!(
            invitation.secret == secret && self.clock() < invitation.claim_by,
            "invitation unavailable"
        );
        // Another key leaves a named invitation unused, for its own key.
        let named = invitation.holder.is_some();
        ensure!(
            invitation.holder.as_ref().is_none_or(|key| *key == holder),
            "invitation unavailable"
        );
        // A named key's claim also takes the entry of its admission.
        self.room_for_guest_events(if named { 2 } else { 1 })?;
        let pending = Pending {
            id: invitation.id.clone(),
            name: invitation.name.clone(),
            holder,
            custody: None,
            items: invitation.items.clone(),
            ask: invitation.ask.clone(),
            expires: self.deadline.min(self.clock() + invitation.ttl),
            parent: None,
            depth: invitation.depth,
            chain: vec![],
            asked_for: None,
        };
        self.record("claim_requested", serde_json::to_value(&pending)?)?;
        self.pending.insert(id.into(), pending);
        self.invitations.remove(id);
        if named {
            self.decide(id, true)?;
        }
        Ok(id.into())
    }
    fn check_gateway(gateway: &str) -> Result<()> {
        // An address, in plain characters: it is shown to the owner as the
        // claimant gave it, so nothing in it may read as something else.
        let host = gateway
            .strip_prefix("https://")
            .or_else(|| gateway.strip_prefix("http://"))
            .and_then(|rest| rest.split(['/', '?', '#']).next())
            .unwrap_or_default();
        ensure!(
            gateway.len() <= 256
                && gateway.bytes().all(|b| b.is_ascii_graphic())
                && !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)),
            "invalid gateway identity"
        );
        Ok(())
    }
    pub fn disclose_custody(&mut self, id: &str, gateway: &str) -> Result<()> {
        Self::check_gateway(gateway)?;
        self.record("gateway_custody", json!({"grant":id,"gateway":gateway}))?;
        self.pending
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("unknown admission"))?
            .custody = Some(gateway.into());
        Ok(())
    }
    /// A guest asks the machine itself to be let in, under a key the
    /// owner keeps: no invitation was sent. The request waits for the
    /// owner like any claim, for `items` and `ttl` the owner fixed when
    /// the session started. The id is the one the guest asks about
    /// afterwards. A key that already waits, or already has access, is
    /// given that same id again, so asking twice is asking once.
    pub fn ask(
        &mut self,
        name: String,
        holder: B64,
        asked_for: String,
        items: BTreeSet<u32>,
        ttl: u64,
    ) -> Result<String> {
        self.ask_noting_new(name, holder, asked_for, items, ttl)
            .map(|(id, _)| id)
    }
    /// As [`Room::ask`], and whether this made a new request: false when
    /// the key already waits or already has access.
    pub fn ask_noting_new(
        &mut self,
        name: String,
        holder: B64,
        asked_for: String,
        items: BTreeSet<u32>,
        ttl: u64,
    ) -> Result<(String, bool)> {
        self.live()?;
        parse_key(&holder)?;
        // A request nobody answered in its time is over: asking again
        // starts a new one.
        let now = self.clock();
        self.pending
            .retain(|_, p| p.holder != holder || p.expires > now);
        if let Some(waiting) = self.pending.values().find(|p| p.holder == holder) {
            return Ok((waiting.id.clone(), false));
        }
        let has = self
            .grants
            .values()
            .find(|grant| grant.holder == holder && self.active(&grant.id).is_ok())
            .map(|grant| grant.id.clone());
        if let Some(has) = has {
            return Ok((has, false));
        }
        ensure!(
            self.refused_asks.get(&holder.0).copied().unwrap_or(0) < MAX_REFUSED_ASKS,
            "this key was refused too often"
        );
        // A machine that waits runs long: what is over makes room.
        if self.invitations.len() + self.pending.len() + self.grants.len() >= MAX_GUESTS {
            self.forget_over();
        }
        // Its own entry, the invitation's and the claim's.
        self.room_for_guest_events(3)?;
        self.record(
            "asked",
            json!({"holder": holder, "name": name, "asked_for": asked_for}),
        )?;
        let invitation = self.invite(name, items, ttl, 60, 0)?;
        let id = self.claim(&invitation.id, &invitation.secret, holder)?;
        if let Some(pending) = self.pending.get_mut(&id) {
            pending.asked_for = Some(asked_for);
        }
        Ok((id, true))
    }
    /// As [`decide`](Self::decide), for an answer given somewhere other
    /// than the machine: the record says where.
    pub fn decide_via(&mut self, id: &str, approve: bool, via: &str) -> Result<()> {
        ensure!(self.pending.contains_key(id), "unknown admission");
        self.record(
            "admission_answered",
            json!({"id": id, "approved": approve, "via": via}),
        )?;
        self.decide(id, approve)
    }
    pub fn decide(&mut self, id: &str, approve: bool) -> Result<()> {
        self.live()?;
        self.room_for_event()?;
        let pending = self
            .pending
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("unknown admission"))?
            .clone();
        if !approve {
            self.record("admission_denied", json!({"id": id}))?;
            self.pending.remove(id);
            // A key that asked on its own, and was refused, has one ask
            // fewer left: asking is not a way to keep at the owner.
            if pending.asked_for.is_some() {
                *self.refused_asks.entry(pending.holder.0).or_default() += 1;
            }
            return Ok(());
        }
        ensure!(
            pending.expires > self.clock(),
            "requested authority expired"
        );
        if let Some(parent) = &pending.parent {
            self.active(parent)?;
        }
        let chain = if pending.parent.is_none() {
            vec![encode_warrant(&mint_guest_asking(
                &self.root,
                parse_key(&pending.holder)?,
                self.manifest(),
                &pending.items,
                &pending.ask,
                Duration::from_secs(pending.expires - self.clock()),
                pending.depth,
            )?)?]
        } else {
            pending.chain.clone()
        };
        let leaf = decode_warrant(chain.last().ok_or_else(|| anyhow::anyhow!("empty chain"))?)?;
        let grant = Grant {
            id: id.into(),
            name: pending.name,
            holder: pending.holder,
            custody: pending.custody,
            parent: pending.parent,
            chain,
            items: pending.items,
            ask: pending.ask,
            expires: pending.expires.min(leaf.expires_at().timestamp() as u64),
            revoked: false,
        };
        self.record("admitted", serde_json::to_value(&grant)?)?;
        self.grants.insert(id.into(), grant);
        self.pending.remove(id);
        Ok(())
    }
    /// Reveal lifecycle state only to the cryptographically authenticated holder.
    pub fn access_state(&self, id: &str, holder: &B64) -> Result<&'static str> {
        let Some(leaf) = self.grants.get(id) else {
            // One forgotten to make room: its holder is told how it ended.
            return self
                .forgotten
                .iter()
                .find(|(was, whose, _)| was == id && whose == holder)
                .map(|(_, _, how)| *how)
                .ok_or_else(|| anyhow::anyhow!("unknown grant"));
        };
        ensure!(leaf.holder == *holder, "wrong holder");
        let mut current = leaf;
        for _ in 0..=MAX_DEPTH + 1 {
            if current.revoked {
                return Ok("revoked");
            }
            if self.clock() >= current.expires {
                return Ok("expired");
            }
            match &current.parent {
                None => {
                    return Ok(if self.live().is_ok() {
                        "active"
                    } else {
                        "ended"
                    });
                }
                Some(parent) => {
                    current = self
                        .grants
                        .get(parent)
                        .ok_or_else(|| anyhow::anyhow!("missing ancestor"))?
                }
            }
        }
        bail!("delegation depth exceeded")
    }
    pub fn active(&self, id: &str) -> Result<&Grant> {
        self.active_at(id, self.clock())
    }
    /// As [`active`](Self::active), judged at the time `now`: the one a
    /// call's entry will carry, so the session's end and a guestpass's are
    /// judged when the call's proof is.
    fn active_at(&self, id: &str, now: u64) -> Result<&Grant> {
        self.live_at(now)?;
        let leaf = self
            .grants
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("unknown grant"))?;
        let mut current = leaf;
        for _ in 0..=MAX_DEPTH + 1 {
            ensure!(
                !current.revoked && now < current.expires,
                "grant or ancestor revoked or expired"
            );
            match &current.parent {
                None => return Ok(leaf),
                Some(parent) => {
                    current = self
                        .grants
                        .get(parent)
                        .ok_or_else(|| anyhow::anyhow!("missing ancestor"))?
                }
            }
        }
        bail!("delegation depth exceeded")
    }
    /// The parent holder submits a cryptographically attenuated chain. Owner
    /// admission remains separate from the parent's permission to delegate.
    pub fn delegate(
        &mut self,
        parent_id: &str,
        actor: &B64,
        name: String,
        encoded: Vec<B64>,
    ) -> Result<String> {
        self.live()?;
        self.room_for_guest_events(1)?;
        // This guestpass's requests that nobody answered in their time
        // are over, and give their places back.
        let now = self.clock();
        self.pending
            .retain(|_, p| p.parent.as_deref() != Some(parent_id) || p.expires > now);
        ensure!(
            self.pending.len() + self.grants.len() < MAX_GUESTS,
            "guest limit reached"
        );
        ensure!(
            !name.is_empty() && name.len() <= 80 && guestpass_manifest::is_one_line(&name),
            "invalid guest name"
        );
        let parent = self.active(parent_id)?.clone();
        ensure!(
            self.pending
                .values()
                .filter(|p| p.parent.as_deref() == Some(parent_id))
                .count()
                < MAX_PASSING_EACH,
            "too many requests to pass this guestpass on are waiting"
        );
        ensure!(
            parent.holder == *actor,
            "only the parent holder may delegate"
        );
        ensure!(
            encoded.len() == parent.chain.len() + 1
                && encoded[..parent.chain.len()] == parent.chain,
            "child must extend this exact chain"
        );
        let chain: Vec<Warrant> = encoded
            .iter()
            .map(decode_warrant)
            .collect::<Result<_, _>>()?;
        Authorizer::new()
            .with_trusted_root(self.root.public_key())
            .verify_chain(&chain)?;
        let child = chain.last().ok_or_else(|| anyhow::anyhow!("empty chain"))?;
        // Strict: the owner admits exactly the items the child's warrant
        // allows, whichever way the parent holder wrote them.
        let items = item_ids(child)?;
        self.validate_items(&items)?;
        ensure!(items.is_subset(&parent.items), "child cannot widen items");
        let pending = Pending {
            id: random_id(),
            name,
            holder: public(child.authorized_holder()),
            custody: parent.custody.clone(),
            ask: parent.ask.intersection(&items).copied().collect(),
            items,
            expires: parent.expires.min(child.expires_at().timestamp() as u64),
            parent: Some(parent_id.into()),
            depth: 0,
            chain: encoded,
            asked_for: None,
        };
        self.record("delegation_requested", serde_json::to_value(&pending)?)?;
        let id = pending.id.clone();
        self.pending.insert(id.clone(), pending);
        Ok(id)
    }
    /// Whether grant `id` can be replaced by one that also holds `target`,
    /// with `entries` more entries recorded around it: asked before
    /// anything changes, so a step that cannot finish changes nothing.
    pub fn may_reissue_with(
        &self,
        id: &str,
        target: &guestpass_manifest::Target,
        entries: usize,
    ) -> Result<()> {
        self.may_add()?;
        let fresh = !self.manifest().items.iter().any(|i| i.target == *target);
        ensure!(
            !fresh || self.manifest().items.len() < guestpass_manifest::MAX_ITEMS,
            "a session offers at most {} items",
            guestpass_manifest::MAX_ITEMS
        );
        ensure!(
            self.events.len() + self.outstanding + entries < MAX_EVENTS - 1,
            "session event limit reached"
        );
        ensure!(
            self.grants.len() + self.pending.len() < MAX_GUESTS,
            "guest limit reached"
        );
        let old = self
            .grants
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("unknown grant"))?;
        ensure!(
            old.parent.is_none() && !old.revoked,
            "replace a direct, non-revoked guest grant"
        );
        Ok(())
    }
    /// Owner replacement: new signed authority for this holder. The old
    /// branch is revoked; descendants never inherit the extension.
    pub fn reissue(&mut self, id: &str, items: BTreeSet<u32>, ttl: u64) -> Result<String> {
        self.live()?;
        self.room_for_event()?;
        self.validate_items(&items)?;
        ensure!(ttl > 0 && ttl <= MAX_TTL, "invalid lifetime");
        ensure!(
            self.grants.len() + self.pending.len() < MAX_GUESTS,
            "guest limit reached"
        );
        let old = self
            .grants
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("unknown grant"))?
            .clone();
        ensure!(
            old.parent.is_none() && !old.revoked,
            "replace a direct, non-revoked guest grant"
        );
        let previous = decode_warrant(&old.chain[0])?;
        let expires = self.deadline.min(self.clock() + ttl);
        // What asked before still asks, and so does anything the session
        // marks for every guestpass, including an item added just now.
        let ask: BTreeSet<u32> = old
            .ask
            .union(&self.always_ask)
            .filter(|id| items.contains(id))
            .copied()
            .collect();
        let warrant = mint_guest_asking(
            &self.root,
            parse_key(&old.holder)?,
            self.manifest(),
            &items,
            &ask,
            Duration::from_secs(expires - self.clock()),
            previous.max_depth().unwrap_or(0),
        )?;
        let grant = Grant {
            id: random_id(),
            name: old.name,
            holder: old.holder,
            custody: old.custody,
            parent: None,
            chain: vec![encode_warrant(&warrant)?],
            items,
            ask,
            expires: expires.min(warrant.expires_at().timestamp() as u64),
            revoked: false,
        };
        // One atomic signed event establishes both revocation and replacement.
        self.record("reissued", json!({"old":id,"grant":grant}))?;
        if let Some(old) = self.grants.get_mut(id) {
            old.revoked = true;
        }
        // Every ticket this guest was given before leads straight to the
        // one it has now, however often it was replaced and whichever of
        // the earlier ones have been forgotten since.
        for next in self.replacements.values_mut() {
            if next == id {
                next.clone_from(&grant.id);
            }
        }
        self.replacements.insert(id.into(), grant.id.clone());
        let new_id = grant.id.clone();
        self.grants.insert(new_id.clone(), grant);
        Ok(new_id)
    }
    pub fn revoke(&mut self, id: &str) -> Result<()> {
        // Authority ends first: a full log never keeps a grant alive.
        self.grants
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("unknown grant"))?
            .revoked = true;
        self.record("revoked", json!({"id": id, "descendants": true}))
    }
    /// The guest's own word that it is finished. Its access ends at once,
    /// as when the owner revokes it, and the record says the guest ended
    /// it. Said twice, it is recorded once.
    pub fn leave(&mut self, id: &str, holder: &B64) -> Result<()> {
        // The owner may have replaced the grant since the guest last
        // asked. The guest means the access it has now: ending the one it
        // had would leave that in place.
        let mut id = id.to_string();
        for _ in 0..64 {
            match self.replacements.get(&id) {
                Some(next) => id = next.clone(),
                None => break,
            }
        }
        let grant = self
            .grants
            .get_mut(&id)
            .ok_or_else(|| anyhow::anyhow!("unknown grant"))?;
        ensure!(grant.holder == *holder, "wrong holder");
        if grant.revoked {
            return Ok(());
        }
        grant.revoked = true;
        self.record(
            "revoked",
            json!({"id": id, "descendants": true, "by": "guest"}),
        )
    }
    /// Whether a session started for named keys has nothing left to wait
    /// for: one of them came, and nobody holds or awaits access any more.
    /// A named key that never came does not keep the session open.
    ///
    /// What can no longer lead to access does not count: an invitation or a
    /// request past its time, a request to pass on access that has ended,
    /// and access under a grant that has ended. A session that is already
    /// over is not done in this sense: it has ended, and stays as it is
    /// until the owner stops it.
    pub fn named_guests_done(&self) -> bool {
        self.live().is_ok()
            && self.named.iter().any(|id| self.grants.contains_key(id))
            && !self
                .invitations
                .values()
                .any(|invitation| invitation.holder.is_none() && self.clock() < invitation.claim_by)
            && !self.pending.values().any(|pending| {
                self.clock() < pending.expires
                    && pending
                        .parent
                        .as_ref()
                        .is_none_or(|parent| self.active(parent).is_ok())
            })
            && !self.grants.keys().any(|id| self.active(id).is_ok())
    }
    pub fn authorize(&mut self, id: &str, holder: &B64, item: u32, pop: &B64) -> Result<Item> {
        self.authorize_with(id, holder, item, pop, &json!({}))
    }
    pub fn authorize_with(
        &mut self,
        id: &str,
        holder: &B64,
        item: u32,
        pop: &B64,
        arguments: &Value,
    ) -> Result<Item> {
        self.authorize_call(id, holder, item, pop, arguments, None)
    }
    /// Authorizes one call. A call of an item the owner asked to approve
    /// is not refused: it is held, the error is [`WaitsForOwner`] with an
    /// id, and the caller comes back with that id in `answered` once the
    /// owner has said yes or no. A yes is the owner's approval, signed by
    /// the session's key over that exact call, checked by the authorizer
    /// and kept in the record with the call.
    pub fn authorize_call(
        &mut self,
        id: &str,
        holder: &B64,
        item: u32,
        pop: &B64,
        arguments: &Value,
        answered: Option<&str>,
    ) -> Result<Item> {
        // A call needs two places: its own entry and its outcome's.
        self.room_for_guest_events(2)?;
        let (added, denials) = self.usage.get(id).copied().unwrap_or_default();
        ensure!(added + 2 <= self.grant_events, "grant call limit reached");
        self.expire_waiting();
        // The owner's answer, if this call waited for one: it counts only
        // for the call it was asked about.
        let answer = answered
            .and_then(|asked| self.asking.get(asked))
            .filter(|asked| {
                asked.grant == id && asked.item == item && asked.arguments == *arguments
            })
            .map(|asked| {
                (
                    asked.approved,
                    asked.hash,
                    asked.via.clone(),
                    asked.approval.clone(),
                )
            });
        let via = answer.as_ref().and_then(|(_, _, via, _)| via.clone());
        // The owner's yes is the approval they signed when they gave it,
        // and only for a call with these very arguments.
        let approvals: Vec<SignedApproval> = answer
            .as_ref()
            .filter(|(approved, ..)| *approved == Some(true))
            .and_then(|(.., approval)| approval.as_ref())
            .filter(|(approval, _)| guestpass_authz::approval_is_for(approval, arguments))
            .map(|(approval, _)| vec![approval.clone()])
            .unwrap_or_default();
        let answer = answer.map(|(approved, hash, ..)| (approved, hash));
        // One reading of the clock for the check and for the entry: the
        // record is verified at the entry's time, so a call judged at any
        // other could pass here and fail there.
        let at = self.next_time();
        let result = (|| {
            let grant = self.active_at(id, at)?;
            ensure!(grant.holder == *holder, "wrong holder");
            ensure!(grant.items.contains(&item), "item outside this grant");
            let item = self
                .manifest()
                .get(item)
                .ok_or_else(|| anyhow::anyhow!("unknown item"))?;
            let chain: Vec<Warrant> = grant
                .chain
                .iter()
                .map(decode_warrant)
                .collect::<Result<_, _>>()?;
            Ok(self
                .authz
                .authorize_approved_at(
                    &chain,
                    &parse_key(holder)?,
                    item.target.tool().name(),
                    &guestpass_authz::call_args_with(item, arguments)?,
                    &Signature::from_bytes(&pop.decode::<64>()?)?,
                    &approvals,
                    Some(at),
                )?
                .clone())
        })();
        let needed = match &result {
            Err(error) => match error.downcast_ref::<Denial>() {
                Some(Denial::ApprovalNeeded(hash)) => Some(*hash),
                _ => None,
            },
            Ok(_) => None,
        };
        // Held for the owner, unless they have already answered it.
        if let Some(hash) = needed
            && answer.is_none_or(|(approved, _)| approved.is_none())
        {
            if let Some(asked) = answered.filter(|_| answer.is_some()) {
                return Err(WaitsForOwner(asked.into()).into());
            }
            // Only calls that still wait count: an answer nobody came
            // back for takes no place from a new question.
            let waits = |asked: &&Asking| asked.approved.is_none();
            ensure!(
                self.asking.values().filter(waits).count() < MAX_ASKING
                    && self
                        .asking
                        .values()
                        .filter(waits)
                        .filter(|asked| asked.grant == id)
                        .count()
                        < MAX_ASKING_EACH,
                "too many calls are waiting for the owner"
            );
            let asked = random_id();
            let (name, wait) = self
                .grants
                .get(id)
                .map(|g| {
                    let wait = match g.custody {
                        Some(_) => GATEWAY_WAIT_SECONDS,
                        None => OWNER_WAIT_SECONDS,
                    };
                    (g.name.clone(), wait)
                })
                .unwrap_or((String::new(), OWNER_WAIT_SECONDS));
            self.record(
                "approval_asked",
                json!({"id": asked, "grant": id, "item": item, "holder": holder, "arguments": arguments}),
            )?;
            self.asking.insert(
                asked.clone(),
                Asking {
                    id: asked.clone(),
                    grant: id.into(),
                    name,
                    holder: holder.0.clone(),
                    item,
                    arguments: arguments.clone(),
                    since: self.clock(),
                    until: self.clock() + wait,
                    approved: None,
                    via: None,
                    hash,
                    approval: None,
                },
            );
            return Err(WaitsForOwner(asked).into());
        }
        // The answer is used up by the call it was for, and by no other.
        if let Some(asked) = answered.filter(|_| answer.is_some()) {
            self.asking.remove(asked);
        }
        // One grant cannot fill the log with refusals, and a refusal that
        // names no grant of this session leaves no entry at all.
        if result.is_err() && (denials >= GRANT_DENIALS || !self.grants.contains_key(id)) {
            return result;
        }
        let mut details = json!({"grant": id, "item": item, "holder": holder, "pop": pop, "arguments": arguments});
        if result.is_ok() && !approvals.is_empty() {
            details["approvals"] = serde_json::to_value(&approvals)?;
        }
        // Where the owner answered, or that nobody did in time.
        if needed.is_some() || !approvals.is_empty() {
            let unanswered = via.as_deref() == Some(UNANSWERED);
            if result.is_err() {
                details["by"] = json!(if unanswered { "nobody" } else { "owner" });
            }
            if let Some(via) = via.filter(|_| !unanswered) {
                details["via"] = json!(via);
            }
        }
        self.record_at(
            if result.is_ok() { "allowed" } else { "denied" },
            details,
            at,
        )?;
        let usage = self.usage.entry(id.into()).or_default();
        if result.is_ok() {
            usage.0 += 2;
            self.outstanding += 1;
        } else {
            usage.0 += 1;
            usage.1 += 1;
        }
        result
    }
    /// Records a call refused before it was judged, for a reason found by
    /// what would run it, such as an SSH sign-in that fails its checks.
    /// It counts as one of the grant's refusals, so one grant cannot fill
    /// the log with them, and nothing is recorded for a grant, holder or
    /// item that is not this session's. Whether it was recorded.
    pub fn refuse_call(
        &mut self,
        id: &str,
        holder: &B64,
        item: u32,
        kind: &str,
        reason: &str,
    ) -> Result<bool> {
        let Ok(grant) = self.active(id) else {
            return Ok(false);
        };
        if grant.holder != *holder || !grant.items.contains(&item) {
            return Ok(false);
        }
        let (added, denials) = self.usage.get(id).copied().unwrap_or_default();
        if denials >= GRANT_DENIALS
            || added + 1 > self.grant_events
            || self.room_for_guest_events(1).is_err()
        {
            return Ok(false);
        }
        self.record(
            kind,
            json!({"grant": id, "item": item, "holder": holder, "reason": reason}),
        )?;
        let usage = self.usage.entry(id.into()).or_default();
        usage.0 += 1;
        usage.1 += 1;
        Ok(true)
    }
    /// The calls waiting for the owner's word.
    pub fn asking(&self) -> Vec<&Asking> {
        let now = self.clock();
        self.asking
            .values()
            .filter(|asked| asked.approved.is_none() && asked.until > now)
            .collect()
    }
    /// A call that waited its whole time is answered by nobody, and one
    /// whose caller never came back for the answer is forgotten.
    pub fn expire_waiting(&mut self) {
        let now = self.clock();
        self.end_waits(now, false);
        // Answers are kept a while for callers still on their way, and
        // never more than a fixed number of them.
        self.asking
            .retain(|_, asked| asked.since + 3 * OWNER_WAIT_SECONDS > now);
        let mut answered: Vec<(u64, String)> = self
            .asking
            .values()
            .filter(|asked| asked.approved.is_some())
            .map(|asked| (asked.since, asked.id.clone()))
            .collect();
        answered.sort();
        let over = answered.len().saturating_sub(MAX_ANSWERS_KEPT);
        for (_, id) in answered.into_iter().take(over) {
            self.asking.remove(&id);
        }
    }
    /// Ends the waits that are over: a call nobody answered in time, and a
    /// yes that ran out before the guest came back for it. With `all`,
    /// every call still waiting, as when the session closes. Each is
    /// recorded once, here, whether or not its guest ever asks again.
    fn end_waits(&mut self, now: u64, all: bool) {
        let mut ended = vec![];
        for asked in self.asking.values_mut() {
            let unanswered = asked.approved.is_none() && (all || asked.until <= now);
            let ran_out = asked.approved == Some(true)
                && asked
                    .approval
                    .as_ref()
                    .is_some_and(|(_, until)| *until <= now);
            if !unanswered && !ran_out {
                continue;
            }
            asked.approved = Some(false);
            asked.via = Some(UNANSWERED.into());
            asked.approval = None;
            let why = match (ran_out, all) {
                (true, _) => "the approval ran out before the guest came back",
                (false, true) => "the session ended",
                (false, false) => "no answer in time",
            };
            ended.push(
                json!({"id": asked.id, "grant": asked.grant, "item": asked.item, "why": why}),
            );
        }
        for entry in ended {
            // A full log does not keep a wait open.
            let _ = self.record("approval_unanswered", entry);
        }
    }
    /// Whether this waiting call got no answer in time.
    pub fn call_unanswered(&self, asked: &str) -> bool {
        self.asking
            .get(asked)
            .is_some_and(|call| call.via.as_deref() == Some(UNANSWERED))
    }
    /// The owner's answer to a waiting call, and where they gave it.
    pub fn answer_call(&mut self, asked: &str, approve: bool, via: &str) -> Result<()> {
        self.expire_waiting();
        let now = self.clock();
        let call = self
            .asking
            .get(asked)
            .ok_or_else(|| anyhow::anyhow!("no call with this id is waiting"))?;
        ensure!(call.approved.is_none(), "this call was already answered");
        // The answer is in the record when it is given, whether or not
        // the guest comes back for it. A yes that cannot be recorded is
        // not given; a no holds either way.
        // A yes is the owner's signed approval of this exact call, made
        // now: its time is the time of the answer, whenever the guest
        // comes back for it.
        let approval = match approve {
            true => Some(guestpass_authz::approve(
                &self.root,
                call.hash,
                now,
                &call.arguments,
            )?),
            false => None,
        };
        let mut entry = json!({"id": asked, "grant": call.grant, "item": call.item, "approved": approve, "via": via});
        if let Some(approval) = &approval {
            entry["approval"] = serde_json::to_value(approval)?;
        }
        let recorded = self.record("approval_answered", entry);
        if approve {
            recorded?;
        }
        let call = self
            .asking
            .get_mut(asked)
            .ok_or_else(|| anyhow::anyhow!("no call with this id is waiting"))?;
        call.approved = Some(approve);
        call.via = Some(via.into());
        call.approval =
            approval.map(|approval| (approval, now + guestpass_authz::APPROVAL_SECONDS));
        Ok(())
    }
    /// The owner did not answer a waiting call in time: it is refused.
    pub fn unanswered_call(&mut self, asked: &str) -> Result<()> {
        let call = self
            .asking
            .get_mut(asked)
            .ok_or_else(|| anyhow::anyhow!("no call with this id is waiting"))?;
        ensure!(call.approved.is_none(), "this call was already answered");
        call.approved = Some(false);
        call.via = Some(UNANSWERED.into());
        let entry = json!({"id": asked, "grant": call.grant, "item": call.item, "why": "no answer in time"});
        let _ = self.record("approval_unanswered", entry);
        Ok(())
    }
    /// Marks items whose every call waits for the owner's approval, in
    /// every guestpass made from now on.
    pub fn always_ask(&mut self, items: BTreeSet<u32>) -> Result<()> {
        self.validate_items(&items)?;
        self.always_ask = items;
        Ok(())
    }
    /// The items marked with [`always_ask`](Self::always_ask).
    pub fn asks_always(&self) -> &BTreeSet<u32> {
        &self.always_ask
    }
    /// The owner's answer to a waiting call, if they have given one.
    pub fn call_answer(&self, asked: &str) -> Option<bool> {
        self.asking.get(asked).and_then(|call| call.approved)
    }
    pub fn snapshot(&self) -> Value {
        json!({"version": VERSION, "session": self.id, "root": self.root(), "deadline": self.deadline,
            "closed": self.closed, "single_guest": self.single_guest, "can_add_items": !self.single_guest && !self.demo && !self.closed, "invitation_used": self.events.iter().any(|e| e.event.kind == "invited"), "manifest": self.manifest(), "invitations": self.invitations.values().collect::<Vec<_>>(),
            "pending": self.pending.values().collect::<Vec<_>>(), "asking": self.asking(), "grants": self.grants.values().map(|g| json!({"grant": g, "active": self.active(&g.id).is_ok()})).collect::<Vec<_>>(),
            "events": self.events.iter().rev().take(100).collect::<Vec<_>>()})
    }
    pub fn evidence(&self) -> Evidence {
        Evidence {
            version: match self.events.iter().any(|e| e.event.kind == "item_added") {
                true => VERSION_WITH_ADDITIONS,
                false => VERSION,
            },
            root: self.root(),
            manifest: self.manifest().clone(),
            events: self.events.clone(),
        }
    }
    pub fn stop(&mut self) {
        self.stopping = true;
    }
    /// The owner's stop or close: the session ends, and a host that starts
    /// sessions one after another does not start the next.
    pub fn stop_by_owner(&mut self) {
        self.stopping = true;
        self.stopped_by_owner = true;
    }
    pub fn stopped_by_owner(&self) -> bool {
        self.stopped_by_owner
    }
    /// Whether this session was explicitly stopped or closed (as opposed to
    /// reaching its natural deadline).
    pub fn was_stopped(&self) -> bool {
        self.closed || self.stopping
    }
    pub fn last_sequence(&self) -> u64 {
        self.events.len().saturating_sub(1) as u64
    }
    pub fn close(&mut self) -> Result<()> {
        if !self.closed {
            // No call is left waiting in a closed record.
            let now = self.clock();
            self.end_waits(now, true);
            self.record("closed", json!({"grants": self.grants.len()}))?;
            self.closed = true;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use guestpass_authz::call_args;
    use guestpass_authz::narrow;
    use guestpass_manifest::{FileId, PolicyRef, Target};
    #[test]
    fn only_the_owners_stop_is_told_apart() {
        let mut sealed = room();
        sealed.stop();
        sealed.close().unwrap();
        assert!(sealed.was_stopped() && !sealed.stopped_by_owner());
        let mut asked = room();
        asked.stop_by_owner();
        assert!(asked.was_stopped() && asked.stopped_by_owner());
    }
    fn room() -> Room {
        let m = Manifest::from_groups(
            PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "files".into(),
                vec![
                    Target::Read {
                        path: "a.txt".into(),
                        max_bytes: 100,
                        file_id: FileId { dev: 1, ino: 1 },
                    },
                    Target::Read {
                        path: "b.txt".into(),
                        max_bytes: 100,
                        file_id: FileId { dev: 1, ino: 2 },
                    },
                ],
            )],
        )
        .unwrap();
        Room::new(m, 600).unwrap()
    }
    fn guest(room: &mut Room, key: &SigningKey, items: &[u32], depth: u32) -> String {
        let invitation = room
            .invite(
                "Helper".into(),
                items.iter().copied().collect(),
                300,
                60,
                depth,
            )
            .unwrap();
        let id = room
            .claim(
                &invitation.id,
                &invitation.secret,
                public(&key.public_key()),
            )
            .unwrap();
        assert!(room.active(&id).is_err());
        room.decide(&id, true).unwrap();
        id
    }
    #[test]
    fn lifecycle_details_require_the_bound_holder() {
        let mut room = room();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let other = public(&SigningKey::generate().public_key());
        let id = guest(&mut room, &key, &[1], 0);
        assert_eq!(room.access_state(&id, &holder).unwrap(), "active");
        room.revoke(&id).unwrap();
        assert_eq!(room.access_state(&id, &holder).unwrap(), "revoked");
        assert!(room.access_state(&id, &other).is_err());
        assert!(room.access_state("unknown", &holder).is_err());
        let id = guest(&mut room, &key, &[1], 0);
        room.stop();
        assert_eq!(room.access_state(&id, &holder).unwrap(), "ended");
        room.grants.get_mut(&id).unwrap().expires = 0;
        assert_eq!(room.access_state(&id, &holder).unwrap(), "expired");
    }
    /// A host with nobody at it names the key it will let in. Whoever
    /// else holds the ticket is refused and cannot use it up.
    #[test]
    fn a_named_invitation_admits_its_key_and_no_other() {
        let mut room = room();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let other = public(&SigningKey::generate().public_key());
        let invitation = room
            .invite_for("laptop".into(), BTreeSet::from([1]), 300, holder.clone())
            .unwrap();
        assert_eq!(invitation.claim_by, room.deadline);
        assert!(room.is_named(&invitation.id) && !room.is_named("unknown"));
        assert!(
            room.claim(&invitation.id, &invitation.secret, other.clone())
                .is_err()
        );
        assert!(room.claim(&invitation.id, "wrong", holder.clone()).is_err());
        assert!(room.pending.is_empty() && room.grants.is_empty());
        // Nobody decides: the claim of the named key is its admission.
        let id = room
            .claim(&invitation.id, &invitation.secret, holder.clone())
            .unwrap();
        assert!(room.pending.is_empty());
        assert_eq!(room.active(&id).unwrap().holder, holder);
        assert!(call(&mut room, &id, &key, 1).is_ok());
        assert!(call(&mut room, &id, &key, 2).is_err());
        // Used once: not again by its key, and never by another.
        assert!(
            room.claim(&invitation.id, &invitation.secret, holder.clone())
                .is_err()
        );
        assert!(
            room.claim(&invitation.id, &invitation.secret, other)
                .is_err()
        );
        // The record names the key, so it shows why nobody approved.
        let invited = room
            .events
            .iter()
            .find(|e| e.event.kind == "invited")
            .unwrap();
        assert_eq!(invited.event.details["holder"], json!(holder.0));
        assert!(invited.event.details.get("secret").is_none());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn a_named_invitation_takes_a_key_and_cannot_be_passed_on() {
        let mut room = room();
        assert!(
            room.invite_for("x".into(), BTreeSet::from([1]), 300, B64("no".into()))
                .is_err()
        );
        let key = SigningKey::generate();
        let invitation = room
            .invite_for(
                "laptop".into(),
                BTreeSet::from([1]),
                300,
                public(&key.public_key()),
            )
            .unwrap();
        assert_eq!(invitation.depth, 0);
        // An invitation without a name keeps its rules.
        assert!(
            room.invite("Helper".into(), BTreeSet::from([1]), 300, 901, 0)
                .is_err()
        );
        let open = room
            .invite("Helper".into(), BTreeSet::from([1]), 300, 60, 0)
            .unwrap();
        assert!(open.holder.is_none() && !room.is_named(&open.id));
        let id = room
            .claim(&open.id, &open.secret, public(&key.public_key()))
            .unwrap();
        assert!(room.pending.contains_key(&id) && room.active(&id).is_err());
    }
    /// A guest that has what it came for says so. A host with nobody at
    /// it then has nothing to wait for.
    #[test]
    fn a_guest_ends_its_own_access_and_a_named_session_is_then_done() {
        let mut room = room();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let other = public(&SigningKey::generate().public_key());
        let absent = public(&SigningKey::generate().public_key());
        let invitation = room
            .invite_for("laptop".into(), BTreeSet::from([1]), 300, holder.clone())
            .unwrap();
        room.invite_for("desk".into(), BTreeSet::from([1]), 300, absent)
            .unwrap();
        assert!(!room.named_guests_done(), "nobody came yet");
        let id = room
            .claim(&invitation.id, &invitation.secret, holder.clone())
            .unwrap();
        assert!(call(&mut room, &id, &key, 1).is_ok());
        assert!(!room.named_guests_done(), "a guest is at work");
        assert!(room.leave(&id, &other).is_err());
        assert!(room.leave("unknown", &holder).is_err());
        room.leave(&id, &holder).unwrap();
        assert_eq!(room.access_state(&id, &holder).unwrap(), "revoked");
        assert!(call(&mut room, &id, &key, 1).is_err());
        let entries = room.events.len();
        room.leave(&id, &holder).unwrap();
        assert_eq!(room.events.len(), entries, "said twice, recorded once");
        let ended = room
            .events
            .iter()
            .rev()
            .find(|e| e.event.kind == "revoked")
            .unwrap();
        assert_eq!(ended.event.details["by"], "guest");
        // The named key that never came does not keep the session open.
        assert!(room.named_guests_done());
        // A guest the owner invited does.
        let open = room
            .invite("Helper".into(), BTreeSet::from([1]), 300, 60, 0)
            .unwrap();
        assert!(!room.named_guests_done());
        let helper = room
            .claim(&open.id, &open.secret, public(&key.public_key()))
            .unwrap();
        assert!(!room.named_guests_done());
        room.decide(&helper, true).unwrap();
        assert!(!room.named_guests_done());
        room.revoke(&helper).unwrap();
        assert!(room.named_guests_done());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// Only what can still lead to access keeps a named session open.
    #[test]
    fn what_can_no_longer_lead_to_access_does_not_keep_a_named_session_open() {
        let mut room = room();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let invitation = room
            .invite_for("laptop".into(), BTreeSet::from([1]), 300, holder.clone())
            .unwrap();
        let id = room
            .claim(&invitation.id, &invitation.secret, holder.clone())
            .unwrap();
        room.leave(&id, &holder).unwrap();
        assert!(room.named_guests_done());
        // An invitation nobody took in time.
        let open = room
            .invite("Late".into(), BTreeSet::from([1]), 300, 60, 0)
            .unwrap();
        assert!(!room.named_guests_done());
        room.invitations.get_mut(&open.id).unwrap().claim_by = 0;
        assert!(room.named_guests_done());
        // A request the owner did not answer in time.
        let waiting = room
            .invite("Waiting".into(), BTreeSet::from([1]), 300, 60, 0)
            .unwrap();
        let other = SigningKey::generate();
        let request = room
            .claim(&waiting.id, &waiting.secret, public(&other.public_key()))
            .unwrap();
        assert!(!room.named_guests_done());
        room.pending.get_mut(&request).unwrap().expires = 0;
        assert!(room.named_guests_done());
        // Access passed on, and a request to pass it on, under a grant
        // that has ended.
        let helper = SigningKey::generate();
        let helped = guest(&mut room, &helper, &[1], 2);
        let specialist = SigningKey::generate();
        let child = delegate(&mut room, &helped, &helper, &specialist);
        room.decide(&child, true).unwrap();
        let asked = delegate(&mut room, &helped, &helper, &SigningKey::generate());
        assert!(room.pending.contains_key(&asked));
        assert!(!room.named_guests_done());
        room.revoke(&helped).unwrap();
        assert!(!room.grants[&child].revoked, "the child keeps its own flag");
        assert!(room.active(&child).is_err());
        assert!(room.named_guests_done());
        // A session that is over is left to the owner.
        room.close().unwrap();
        assert!(!room.named_guests_done());
    }
    /// A session that is done stops admitting before it ends: another
    /// named key that claims then is refused, not let in and cut off.
    #[test]
    fn a_session_that_is_ending_admits_no_other_named_key() {
        let mut room = room();
        let first = SigningKey::generate();
        let second = SigningKey::generate();
        let one = room
            .invite_for(
                "laptop".into(),
                BTreeSet::from([1]),
                300,
                public(&first.public_key()),
            )
            .unwrap();
        let two = room
            .invite_for(
                "desk".into(),
                BTreeSet::from([1]),
                300,
                public(&second.public_key()),
            )
            .unwrap();
        let id = room
            .claim(&one.id, &one.secret, public(&first.public_key()))
            .unwrap();
        room.leave(&id, &public(&first.public_key())).unwrap();
        assert!(room.named_guests_done());
        room.stop();
        assert!(
            room.claim(&two.id, &two.secret, public(&second.public_key()))
                .is_err()
        );
        assert!(room.grants.len() == 1 && room.pending.is_empty());
    }
    /// The owner may replace a grant between the guest's look at it and
    /// its word that it is done. The guest's word ends the one it has.
    #[test]
    fn leaving_ends_the_grant_that_replaced_the_one_named() {
        let mut room = room();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let old = guest(&mut room, &key, &[1], 0);
        let new = room.reissue(&old, BTreeSet::from([1, 2]), 300).unwrap();
        assert!(room.active(&new).is_ok());
        room.leave(&old, &holder).unwrap();
        assert!(room.active(&new).is_err());
        let ended = room.events.last().unwrap();
        assert_eq!(ended.event.kind, "revoked");
        assert_eq!(ended.event.details["id"], json!(new));
        assert_eq!(ended.event.details["by"], "guest");
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// A guest keeps the ticket it was first given. However often the
    /// owner replaces its guestpass since, that ticket leads to the one it
    /// has now, also after the earlier ones were forgotten to make room.
    #[test]
    fn a_guestpass_replaced_many_times_is_found_by_its_first_ticket() {
        let mut room = room();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let first = guest(&mut room, &key, &[1], 0);
        let mut current = first.clone();
        let mut made_room = 0;
        for _ in 0..MAX_GUESTS * 2 + 10 {
            current = match room.reissue(&current, BTreeSet::from([1]), 300) {
                Ok(id) => id,
                Err(_) => {
                    // Another key's request makes room among those replaced.
                    let other = public(&SigningKey::generate().public_key());
                    let asked = room
                        .ask(
                            "my-vps-agent".into(),
                            other,
                            "the build log".into(),
                            BTreeSet::from([1]),
                            900,
                        )
                        .unwrap();
                    room.decide_via(&asked, false, "telegram").unwrap();
                    made_room += 1;
                    room.reissue(&current, BTreeSet::from([1]), 300).unwrap()
                }
            };
        }
        assert!(made_room > 1, "earlier guestpasses were forgotten");
        assert!(room.active(&current).is_ok());
        assert!(room.replacements.values().all(|next| *next == current));
        assert_eq!(room.replacements.get(&first), Some(&current));
        room.leave(&first, &holder).unwrap();
        assert!(room.active(&current).is_err());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// The owner asks to approve each call of one item. Such a call is
    /// held, not refused. Their yes lets that call run and is kept in the
    /// record as an approval their key signed; their no refuses it.
    #[test]
    fn a_call_the_owner_asked_about_is_held_for_their_answer() {
        let mut room = room();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        assert!(
            room.invite_asking(
                "Dana".into(),
                BTreeSet::from([1]),
                BTreeSet::from([2]),
                300,
                60
            )
            .is_err(),
            "approval is asked only for what is in the guestpass"
        );
        let invitation = room
            .invite_asking(
                "Dana".into(),
                BTreeSet::from([1, 2]),
                BTreeSet::from([2]),
                300,
                60,
            )
            .unwrap();
        let id = room
            .claim(&invitation.id, &invitation.secret, holder.clone())
            .unwrap();
        room.decide(&id, true).unwrap();
        assert_eq!(room.grants[&id].ask, BTreeSet::from([2]));
        let pop = |room: &Room, item: u32| {
            let leaf = decode_warrant(room.grants[&id].chain.last().unwrap()).unwrap();
            let target = room.manifest().get(item).unwrap();
            B64::encode(
                &leaf
                    .sign(&key, target.target.tool().name(), &call_args(target))
                    .unwrap()
                    .to_bytes(),
            )
        };
        let nothing = json!({});
        // An item they did not ask about runs as before.
        let free = pop(&room, 1);
        assert!(
            room.authorize_call(&id, &holder, 1, &free, &nothing, None)
                .is_ok()
        );
        // The one they asked about is held.
        let gated = pop(&room, 2);
        let held = room
            .authorize_call(&id, &holder, 2, &gated, &nothing, None)
            .unwrap_err();
        let asked = held.downcast_ref::<WaitsForOwner>().unwrap().0.clone();
        assert_eq!(room.asking().len(), 1);
        assert_eq!(room.asking()[0].item, 2);
        assert_eq!(room.call_answer(&asked), None);
        // Asked again before the answer, it is still held, as the same call.
        let again = room
            .authorize_call(&id, &holder, 2, &gated, &nothing, Some(&asked))
            .unwrap_err();
        assert_eq!(again.downcast_ref::<WaitsForOwner>().unwrap().0, asked);
        assert_eq!(room.asking().len(), 1);
        // An answer is for the call it was asked about, not for another.
        room.answer_call(&asked, true, "machine").unwrap();
        assert!(room.answer_call(&asked, false, "machine").is_err());
        assert!(
            room.authorize_call(&id, &holder, 1, &free, &nothing, Some(&asked))
                .is_ok(),
            "an item that needs no approval takes none"
        );
        assert!(
            room.authorize_call(&id, &holder, 2, &gated, &nothing, Some(&asked))
                .is_ok()
        );
        assert!(room.asking().is_empty());
        let allowed = room
            .events
            .iter()
            .rev()
            .find(|e| e.event.kind == "allowed")
            .unwrap();
        assert_eq!(allowed.event.details["item"], 2);
        assert_eq!(
            allowed.event.details["approvals"].as_array().unwrap().len(),
            1
        );
        assert_eq!(allowed.event.details["via"], "machine");
        // The next call of that item is held again, and a no refuses it.
        let held = room
            .authorize_call(&id, &holder, 2, &gated, &nothing, None)
            .unwrap_err();
        let asked = held.downcast_ref::<WaitsForOwner>().unwrap().0.clone();
        room.answer_call(&asked, false, "machine").unwrap();
        let refused = room
            .authorize_call(&id, &holder, 2, &gated, &nothing, Some(&asked))
            .unwrap_err();
        assert!(refused.downcast_ref::<WaitsForOwner>().is_none());
        let denied = room.events.last().unwrap();
        assert_eq!(denied.event.kind, "denied");
        assert_eq!(denied.event.details["by"], "owner");
        let kinds: Vec<&str> = room.events.iter().map(|e| e.event.kind.as_str()).collect();
        assert_eq!(kinds.iter().filter(|k| **k == "approval_asked").count(), 2);
        // The record verifies, approvals and all.
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// An item marked for the whole session waits for the owner in every
    /// guestpass, however it was made, and a call nobody answers in time
    /// is refused and recorded as answered by nobody.
    #[test]
    fn an_item_marked_for_the_session_waits_in_every_guestpass() {
        let mut room = room();
        assert!(room.always_ask(BTreeSet::from([99])).is_err());
        room.always_ask(BTreeSet::from([2])).unwrap();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let id = guest(&mut room, &key, &[1, 2], 0);
        assert_eq!(room.grants[&id].ask, BTreeSet::from([2]));
        let other = SigningKey::generate();
        let without = guest(&mut room, &other, &[1], 0);
        assert!(room.grants[&without].ask.is_empty());
        let named = SigningKey::generate();
        let invitation = room
            .invite_for(
                "ci".into(),
                BTreeSet::from([1, 2]),
                300,
                public(&named.public_key()),
            )
            .unwrap();
        assert_eq!(invitation.ask, BTreeSet::from([2]));
        let leaf = decode_warrant(room.grants[&id].chain.last().unwrap()).unwrap();
        let target = room.manifest().get(2).unwrap().clone();
        let pop = B64::encode(
            &leaf
                .sign(&key, target.target.tool().name(), &call_args(&target))
                .unwrap()
                .to_bytes(),
        );
        let nothing = json!({});
        let held = room
            .authorize_call(&id, &holder, 2, &pop, &nothing, None)
            .unwrap_err();
        let asked = held.downcast_ref::<WaitsForOwner>().unwrap().0.clone();
        room.unanswered_call(&asked).unwrap();
        assert!(
            room.authorize_call(&id, &holder, 2, &pop, &nothing, Some(&asked))
                .is_err()
        );
        let denied = room.events.last().unwrap();
        assert_eq!(denied.event.kind, "denied");
        assert_eq!(denied.event.details["by"], "nobody");
        assert!(denied.event.details.get("via").is_none());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// One held call of item 2 for `key` under `id`: the id it waits by.
    fn held(room: &mut Room, id: &str, key: &SigningKey, arguments: &Value) -> (String, B64) {
        let leaf = decode_warrant(room.grants[id].chain.last().unwrap()).unwrap();
        let target = room.manifest().get(2).unwrap().clone();
        let pop = B64::encode(
            &leaf
                .sign(key, target.target.tool().name(), &call_args(&target))
                .unwrap()
                .to_bytes(),
        );
        let waits = room
            .authorize_call(id, &public(&key.public_key()), 2, &pop, arguments, None)
            .unwrap_err();
        (
            waits.downcast_ref::<WaitsForOwner>().unwrap().0.clone(),
            pop,
        )
    }
    /// A guestpass changed to hold an item the session marks for every
    /// guest asks for that item too.
    #[test]
    fn a_changed_guestpass_asks_for_an_item_added_to_it() {
        let mut room = room();
        room.always_ask(BTreeSet::from([2])).unwrap();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        assert!(room.grants[&id].ask.is_empty());
        let wider = room.reissue(&id, BTreeSet::from([1, 2]), 300).unwrap();
        assert_eq!(room.grants[&wider].ask, BTreeSet::from([2]));
        let (asked, _) = held(&mut room, &wider, &key, &json!({}));
        assert_eq!(room.asking()[0].id, asked);
    }
    /// A guest whose key a gateway holds waits a shorter time: their call
    /// is one request held open at the gateway, which has its own limit.
    #[test]
    fn a_gateway_guests_call_waits_as_long_as_the_gateway_holds_a_request() {
        let mut room = room();
        room.always_ask(BTreeSet::from([2])).unwrap();
        let own = SigningKey::generate();
        let id = guest(&mut room, &own, &[1, 2], 0);
        let (asked, _) = held(&mut room, &id, &own, &json!({}));
        let call = &room.asking[&asked];
        assert_eq!(call.until - call.since, OWNER_WAIT_SECONDS);
        let kept = SigningKey::generate();
        let through = guest(&mut room, &kept, &[1, 2], 0);
        room.grants.get_mut(&through).unwrap().custody = Some("https://guest.example".into());
        let (asked, _) = held(&mut room, &through, &kept, &json!({}));
        let call = &room.asking[&asked];
        assert_eq!(call.until - call.since, GATEWAY_WAIT_SECONDS);
    }
    /// The owner's yes is signed and recorded when they give it, and that
    /// approval is the one the call runs under when the guest comes back.
    #[test]
    fn a_yes_is_signed_when_it_is_given() {
        let mut room = room();
        room.always_ask(BTreeSet::from([2])).unwrap();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let id = guest(&mut room, &key, &[1, 2], 0);
        let nothing = json!({});
        let (asked, pop) = held(&mut room, &id, &key, &nothing);
        room.answer_call(&asked, true, "telegram").unwrap();
        let answered = room.events.last().unwrap().event.clone();
        assert_eq!(answered.kind, "approval_answered");
        let given: SignedApproval =
            serde_json::from_value(answered.details["approval"].clone()).unwrap();
        assert!(guestpass_authz::approval_is_for(&given, &nothing));
        // The guest never came back, and the approval is in the record
        // all the same. When they do, the call runs under that one.
        room.authorize_call(&id, &holder, 2, &pop, &nothing, Some(&asked))
            .unwrap();
        let allowed = room.events.last().unwrap();
        let used: Vec<SignedApproval> =
            serde_json::from_value(allowed.event.details["approvals"].clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&used[0]).unwrap(),
            serde_json::to_value(&given).unwrap()
        );
        // A yes that ran out before the guest came back is no yes.
        let (late, pop) = held(&mut room, &id, &key, &nothing);
        room.answer_call(&late, true, "telegram").unwrap();
        room.asking
            .get_mut(&late)
            .unwrap()
            .approval
            .as_mut()
            .unwrap()
            .1 = 0;
        assert!(
            room.authorize_call(&id, &holder, 2, &pop, &nothing, Some(&late))
                .is_err()
        );
        let kinds: Vec<&str> = room.events.iter().map(|e| e.event.kind.as_str()).collect();
        assert!(kinds.contains(&"approval_unanswered"));
        assert_eq!(room.events.last().unwrap().event.details["by"], "nobody");
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// Answers nobody came back for take no place from new questions, a
    /// wait that ran out is recorded without the guest asking again, and
    /// a closed record leaves no call waiting.
    #[test]
    fn waits_end_in_the_record_whether_or_not_the_guest_comes_back() {
        let mut room = room();
        room.always_ask(BTreeSet::from([2])).unwrap();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1, 2], 0);
        // Five rounds of two calls, each denied and never collected: more
        // than may wait at one time, and the next question still goes out.
        for round in 0..5 {
            for part in 0..2 {
                let (asked, _) = held(&mut room, &id, &key, &json!({"offset": round * 10 + part}));
                room.answer_call(&asked, false, "machine").unwrap();
            }
        }
        assert!(room.asking().is_empty());
        // One that nobody answers: after its time it is recorded as such,
        // by the next thing that happens, with no word from the guest.
        let (unanswered, _) = held(&mut room, &id, &key, &json!({"offset": 100}));
        room.asking.get_mut(&unanswered).unwrap().until -= OWNER_WAIT_SECONDS + 1;
        assert!(room.asking().is_empty(), "no longer shown as waiting");
        room.expire_waiting();
        let last = room.events.last().unwrap().event.clone();
        assert_eq!(last.kind, "approval_unanswered");
        assert_eq!(last.details["id"], unanswered.as_str());
        assert_eq!(last.details["why"], "no answer in time");
        room.expire_waiting();
        let count = |room: &Room| {
            room.events
                .iter()
                .filter(|e| e.event.kind == "approval_unanswered")
                .count()
        };
        assert_eq!(count(&room), 1, "recorded once");
        assert!(room.answer_call(&unanswered, true, "telegram").is_err());
        // One still waiting when the session closes.
        let (open, _) = held(&mut room, &id, &key, &json!({"offset": 200}));
        room.close().unwrap();
        assert_eq!(count(&room), 2);
        let ended = room
            .events
            .iter()
            .rev()
            .find(|e| e.event.kind == "approval_unanswered")
            .unwrap();
        assert_eq!(ended.event.details["id"], open.as_str());
        assert_eq!(ended.event.details["why"], "the session ended");
        assert_eq!(room.events.last().unwrap().event.kind, "closed");
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// What was passed on from a guestpass that ended is over with it, and
    /// makes room too; a guest named at the start is kept.
    #[test]
    fn what_was_passed_on_from_an_ended_guestpass_makes_room_too() {
        let mut room = room();
        let parent = SigningKey::generate();
        let invitation = room
            .invite("Dana".into(), BTreeSet::from([1]), 300, 60, 1)
            .unwrap();
        let id = room
            .claim(
                &invitation.id,
                &invitation.secret,
                public(&parent.public_key()),
            )
            .unwrap();
        room.decide(&id, true).unwrap();
        let child_key = SigningKey::generate();
        let child = delegate(&mut room, &id, &parent, &child_key);
        room.decide(&child, true).unwrap();
        let waiting = delegate(&mut room, &id, &parent, &SigningKey::generate());
        room.revoke(&id).unwrap();
        room.forget_over();
        assert!(room.grants.is_empty(), "{:?}", room.grants.keys());
        assert!(!room.pending.contains_key(&waiting));
        assert_eq!(
            room.access_state(&child, &public(&child_key.public_key()))
                .unwrap(),
            "revoked"
        );

        // A guest named when the session started stays, ended or not.
        let named = SigningKey::generate();
        let invitation = room
            .invite_for(
                "Sam".into(),
                BTreeSet::from([1]),
                300,
                public(&named.public_key()),
            )
            .unwrap();
        let sam = room
            .claim(
                &invitation.id,
                &invitation.secret,
                public(&named.public_key()),
            )
            .unwrap();
        if room.pending.contains_key(&sam) {
            room.decide(&sam, true).unwrap();
        }
        room.revoke(&sam).unwrap();
        room.forget_over();
        assert!(room.grants.contains_key(&sam));
    }
    /// A request nobody answered in time does not stand in the way of the
    /// next one, and in a session that runs long, what is over makes room.
    #[test]
    fn a_machine_that_waits_long_keeps_answering() {
        let mut room = room();
        let ask_for = |room: &mut Room, holder: &B64, seconds: u64| {
            room.ask(
                "my-vps-agent".into(),
                holder.clone(),
                "the build log".into(),
                BTreeSet::from([1]),
                seconds,
            )
        };
        let ask = |room: &mut Room, holder: &B64| ask_for(room, holder, 900);
        let holder = public(&SigningKey::generate().public_key());
        let first = ask_for(&mut room, &holder, 1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let second = ask(&mut room, &holder).unwrap();
        assert_ne!(second, first, "a request whose time passed is not kept");
        assert_eq!(room.pending.len(), 1);
        room.decide_via(&second, true, "telegram").unwrap();
        assert!(room.active(&second).is_ok());

        // More guestpasses than the session has places, one after another.
        let mut last = None;
        for _ in 0..MAX_GUESTS + 4 {
            let holder = public(&SigningKey::generate().public_key());
            let id = ask(&mut room, &holder).unwrap();
            room.decide_via(&id, true, "telegram").unwrap();
            room.revoke(&id).unwrap();
            last = Some((id, holder));
        }
        assert!(room.grants.len() <= MAX_GUESTS);
        assert!(room.active(&second).is_ok(), "one still running is kept");
        // One whose guestpass was forgotten to make room is still told
        // how it ended, and nobody else is.
        let forgotten = room.forgotten.front().cloned().unwrap();
        assert!(!room.grants.contains_key(&forgotten.0));
        assert_eq!(
            room.access_state(&forgotten.0, &forgotten.1).unwrap(),
            "revoked"
        );
        let (last_id, last_holder) = last.unwrap();
        assert_eq!(
            room.access_state(&last_id, &last_holder).unwrap(),
            "revoked"
        );
        assert!(room.access_state(&forgotten.0, &last_holder).is_err());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// Only the first ask is a new request: asking again while it waits,
    /// or once it is granted, is the same one.
    #[test]
    fn only_the_first_ask_is_new() {
        let mut room = room();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let ask = |room: &mut Room| {
            room.ask_noting_new(
                "my-vps-agent".into(),
                holder.clone(),
                "the build log".into(),
                BTreeSet::from([1]),
                900,
            )
            .unwrap()
        };
        let (id, new) = ask(&mut room);
        assert!(new);
        assert_eq!(ask(&mut room), (id.clone(), false), "still waiting");
        room.decide(&id, true).unwrap();
        assert_eq!(ask(&mut room), (id, false), "already granted");
    }
    /// A guest who asks the machine itself waits like one who claimed an
    /// invitation, for what the owner fixed. Asking twice is asking once,
    /// a key with access is given its own guestpass again, and a key
    /// refused too often is no longer put to the owner.
    #[test]
    fn a_guest_who_asks_the_machine_waits_for_the_owner() {
        let mut room = room();
        let key = SigningKey::generate();
        let holder = public(&key.public_key());
        let ask = |room: &mut Room, holder: &B64| {
            room.ask(
                "my-vps-agent".into(),
                holder.clone(),
                "the build log".into(),
                BTreeSet::from([1]),
                900,
            )
        };
        let id = ask(&mut room, &holder).unwrap();
        assert!(room.active(&id).is_err(), "nothing is theirs yet");
        let waiting = &room.pending[&id];
        assert_eq!(waiting.asked_for.as_deref(), Some("the build log"));
        assert_eq!(waiting.items, BTreeSet::from([1]));
        assert_eq!(
            ask(&mut room, &holder).unwrap(),
            id,
            "asked twice, waits once"
        );
        assert_eq!(room.pending.len(), 1);
        let kinds: Vec<&str> = room.events.iter().map(|e| e.event.kind.as_str()).collect();
        assert_eq!(kinds.iter().filter(|k| **k == "asked").count(), 1);
        // Let in, they have exactly that; asking again gives the same
        // guestpass back, as an agent that restarted would need.
        room.decide_via(&id, true, "telegram").unwrap();
        assert_eq!(room.active(&id).unwrap().items, BTreeSet::from([1]));
        assert_eq!(ask(&mut room, &holder).unwrap(), id);
        // Another key, refused each time: after the last refusal its
        // requests no longer reach the owner.
        let other = public(&SigningKey::generate().public_key());
        for _ in 0..MAX_REFUSED_ASKS {
            let waits = ask(&mut room, &other).unwrap();
            room.decide(&waits, false).unwrap();
        }
        assert!(ask(&mut room, &other).is_err());
        assert!(room.pending.is_empty());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// An answer about a waiting guest that was given away from the
    /// machine says where it was given, before what it led to.
    #[test]
    fn an_admission_answered_elsewhere_says_where() {
        let mut room = room();
        let key = SigningKey::generate();
        let invitation = room
            .invite("Dana".into(), BTreeSet::from([1]), 300, 60, 0)
            .unwrap();
        let id = room
            .claim(
                &invitation.id,
                &invitation.secret,
                public(&key.public_key()),
            )
            .unwrap();
        assert!(room.decide_via("unknown", true, "telegram").is_err());
        room.decide_via(&id, true, "telegram").unwrap();
        assert!(room.active(&id).is_ok());
        let kinds: Vec<&str> = room.events.iter().map(|e| e.event.kind.as_str()).collect();
        let answered = kinds
            .iter()
            .position(|k| *k == "admission_answered")
            .unwrap();
        assert_eq!(kinds[answered + 1], "admitted");
        let details = &room.events[answered].event.details;
        assert_eq!(details["via"], "telegram");
        assert_eq!(details["approved"], true);
        // A no leaves nobody in.
        let other = SigningKey::generate();
        let invitation = room
            .invite("Eve".into(), BTreeSet::from([1]), 300, 60, 0)
            .unwrap();
        let refused = room
            .claim(
                &invitation.id,
                &invitation.secret,
                public(&other.public_key()),
            )
            .unwrap();
        room.decide_via(&refused, false, "telegram").unwrap();
        assert!(room.active(&refused).is_err());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// A session the owner runs by hand never ends because a guest left.
    #[test]
    fn a_session_without_named_keys_is_never_done_by_itself() {
        let mut room = room();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        room.leave(&id, &public(&key.public_key())).unwrap();
        assert!(!room.named_guests_done());
    }
    /// A record in which a host admitted another key than the one it
    /// named does not verify.
    #[test]
    fn a_record_that_admits_another_key_than_the_named_one_fails() {
        let mut room = room();
        let named = public(&SigningKey::generate().public_key());
        let other = public(&SigningKey::generate().public_key());
        let invitation = room
            .invite_for("laptop".into(), BTreeSet::from([1]), 300, named)
            .unwrap();
        let taken = room.invitations.remove(&invitation.id).unwrap();
        let expires = room.deadline;
        room.pending.insert(
            taken.id.clone(),
            Pending {
                id: taken.id.clone(),
                name: taken.name,
                holder: other,
                custody: None,
                items: taken.items,
                ask: BTreeSet::new(),
                expires,
                parent: None,
                depth: 0,
                chain: vec![],
                asked_for: None,
            },
        );
        room.decide(&taken.id, true).unwrap();
        room.close().unwrap();
        let error = room.evidence().verify(&room.root()).unwrap_err();
        assert!(error.to_string().contains("admitted another"), "{error}");
    }
    fn call(room: &mut Room, id: &str, key: &SigningKey, item: u32) -> Result<Item> {
        call_as(room, id, id, key, item)
    }
    /// A call naming grant `named`, signed with the warrant of grant `id`.
    fn call_as(
        room: &mut Room,
        named: &str,
        id: &str,
        key: &SigningKey,
        item: u32,
    ) -> Result<Item> {
        let grant = &room.grants[id];
        let leaf = decode_warrant(grant.chain.last().unwrap()).unwrap();
        let target = room.manifest().get(item).unwrap();
        let pop = leaf.sign(key, target.target.tool().name(), &call_args(target))?;
        room.authorize(
            named,
            &public(&key.public_key()),
            item,
            &B64::encode(&pop.to_bytes()),
        )
    }
    fn delegate(room: &mut Room, id: &str, parent: &SigningKey, child: &SigningKey) -> String {
        let grant = &room.grants[id];
        let leaf = decode_warrant(grant.chain.last().unwrap()).unwrap();
        let child_warrant = narrow(
            &leaf,
            parent,
            child.public_key(),
            room.manifest(),
            &BTreeSet::from([1]),
            Duration::from_secs(60),
        )
        .unwrap();
        let mut chain = grant.chain.clone();
        chain.push(encode_warrant(&child_warrant).unwrap());
        room.delegate(
            id,
            &public(&parent.public_key()),
            "Specialist".into(),
            chain,
        )
        .unwrap()
    }
    /// Two files and one stat item, so a grant spans two tools.
    fn two_tool_room() -> Room {
        let m = Manifest::from_groups(
            PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "files".into(),
                vec![
                    Target::Read {
                        path: "a.txt".into(),
                        max_bytes: 100,
                        file_id: FileId { dev: 1, ino: 1 },
                    },
                    Target::Read {
                        path: "b.txt".into(),
                        max_bytes: 100,
                        file_id: FileId { dev: 1, ino: 2 },
                    },
                    Target::Stat {
                        path: "a.txt".into(),
                    },
                ],
            )],
        )
        .unwrap();
        Room::new(m, 600).unwrap()
    }
    /// A child the parent holder builds by hand: `read_file` narrowed to
    /// item 1 as a set, `stat` narrowed to item 3 as a single value.
    fn hand_built_child(
        room: &Room,
        id: &str,
        parent: &SigningKey,
        child: &SigningKey,
        stat: tenuo::Constraint,
    ) -> Vec<B64> {
        use guestpass_authz::{ITEM_ARG, PATH_ARG};
        use tenuo::{ConstraintSet, OneOf, Wildcard};
        let grant = &room.grants[id];
        let leaf = decode_warrant(grant.chain.last().unwrap()).unwrap();
        let mut read = ConstraintSet::new();
        read.insert(ITEM_ARG, OneOf::from_values([1i64]));
        read.insert(PATH_ARG, Wildcard::new());
        let mut stat_set = ConstraintSet::new();
        stat_set.insert(ITEM_ARG, stat);
        stat_set.insert(PATH_ARG, Wildcard::new());
        let warrant = leaf
            .attenuate()
            .capability("read_file", read)
            .capability("stat", stat_set)
            .holder(child.public_key())
            .ttl(Duration::from_secs(60))
            .build(parent)
            .unwrap();
        let mut chain = grant.chain.clone();
        chain.push(encode_warrant(&warrant).unwrap());
        chain
    }
    #[test]
    fn owner_sees_every_item_a_delegated_child_holds() {
        let mut room = two_tool_room();
        let parent = SigningKey::generate();
        let child = SigningKey::generate();
        let id = guest(&mut room, &parent, &[1, 2, 3], 1);
        let chain = hand_built_child(&room, &id, &parent, &child, tenuo::Exact::new(3i64).into());
        let pending = room
            .delegate(
                &id,
                &public(&parent.public_key()),
                "Specialist".into(),
                chain,
            )
            .unwrap();
        assert_eq!(room.pending[&pending].items, BTreeSet::from([1, 3]));
        room.decide(&pending, true).unwrap();
        assert!(call(&mut room, &pending, &child, 3).is_ok());
        assert!(call(&mut room, &pending, &child, 2).is_err());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn one_guest_cannot_fill_the_log_with_refusals() {
        let mut room = room();
        let noisy = SigningKey::generate();
        let quiet = SigningKey::generate();
        let n = guest(&mut room, &noisy, &[1], 0);
        let q = guest(&mut room, &quiet, &[2], 0);
        let before = room.events.len();
        for _ in 0..GRANT_DENIALS + 50 {
            assert!(call(&mut room, &n, &noisy, 2).is_err());
        }
        assert_eq!(room.events.len(), before + GRANT_DENIALS);
        // A refusal naming no grant of this session leaves no entry.
        assert!(call_as(&mut room, "no-such-grant", &n, &noisy, 1).is_err());
        assert_eq!(room.events.len(), before + GRANT_DENIALS);
        assert!(call(&mut room, &n, &noisy, 1).is_ok());
        assert!(call(&mut room, &q, &quiet, 2).is_ok());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn refusals_found_before_a_call_share_the_grants_limit() {
        let mut room = room();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        let holder = public(&key.public_key());
        let before = room.events.len();
        // Not this grant's item, or not its holder: nothing is recorded.
        assert!(
            !room
                .refuse_call(&id, &holder, 2, "sign_in_refused", "x")
                .unwrap()
        );
        let other = public(&SigningKey::generate().public_key());
        assert!(
            !room
                .refuse_call(&id, &other, 1, "sign_in_refused", "x")
                .unwrap()
        );
        assert_eq!(room.events.len(), before);
        for _ in 0..GRANT_DENIALS + 20 {
            room.refuse_call(&id, &holder, 1, "sign_in_refused", "x")
                .unwrap();
        }
        assert_eq!(room.events.len(), before + GRANT_DENIALS);
        // Ordinary refusals are counted against the same share.
        assert!(call(&mut room, &id, &key, 2).is_err());
        assert_eq!(room.events.len(), before + GRANT_DENIALS);
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn a_grant_has_its_own_share_of_the_log() {
        let mut room = room();
        let busy = SigningKey::generate();
        let other = SigningKey::generate();
        let b = guest(&mut room, &busy, &[1], 0);
        let o = guest(&mut room, &other, &[2], 0);
        for _ in 0..GRANT_EVENTS / 2 {
            assert!(call(&mut room, &b, &busy, 1).is_ok());
        }
        assert!(call(&mut room, &b, &busy, 1).is_err());
        assert!(call(&mut room, &o, &other, 2).is_ok());
    }
    #[test]
    fn the_owner_keeps_control_when_guests_have_used_the_log() {
        let mut room = room();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        while room.events.len() < MAX_EVENTS - OWNER_RESERVE {
            room.record("note", json!({})).unwrap();
        }
        // Guests add nothing more.
        assert!(call(&mut room, &id, &key, 1).is_err());
        // Nor does a late claim; the owner still invites and revokes, on
        // the record.
        let late = room
            .invite("Late".into(), BTreeSet::from([2]), 300, 60, 0)
            .unwrap();
        assert!(
            room.claim(
                &late.id,
                &late.secret,
                public(&SigningKey::generate().public_key())
            )
            .is_err()
        );
        room.revoke(&id).unwrap();
        assert_eq!(room.events.last().unwrap().event.kind, "revoked");
        assert!(room.active(&id).is_err());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn an_allowed_call_keeps_a_place_for_its_outcome() {
        let mut room = room();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        while room.events.len() < MAX_EVENTS - OWNER_RESERVE - 2 {
            room.record("note", json!({})).unwrap();
        }
        // The last two guest places: this call and its outcome.
        assert!(call(&mut room, &id, &key, 1).is_ok());
        assert!(call(&mut room, &id, &key, 1).is_err());
        // The owner uses everything else while the call runs.
        while room.record("note", json!({})).is_ok() {}
        assert_eq!(room.events.len(), MAX_EVENTS - 2);
        room.record_outcome("completed", json!({"grant": id}))
            .unwrap();
        room.close().unwrap();
        assert_eq!(room.events.len(), MAX_EVENTS);
    }
    #[test]
    fn revocation_holds_even_when_it_cannot_be_recorded() {
        let mut room = room();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        while room.events.len() < MAX_EVENTS - 1 {
            room.record("note", json!({})).unwrap();
        }
        assert!(room.revoke(&id).is_err());
        assert!(room.active(&id).is_err());
        // The closing checkpoint always fits.
        room.close().unwrap();
    }
    #[test]
    fn a_public_demo_admits_each_visitor_briefly_and_says_so() {
        let mut room = room();
        room.public_demo().unwrap();
        assert_eq!(room.events[1].event.kind, "demo_policy");
        // A claim with a gateway name that would be refused takes no place.
        let stranger = SigningKey::generate();
        for gateway in ["g".repeat(257), "https://gateway.example\n".to_string()] {
            assert!(
                room.demo_claim(public(&stranger.public_key()), &gateway)
                    .is_err()
            );
        }
        assert!(room.invitations.is_empty() && room.pending.is_empty() && room.grants.is_empty());
        let key = SigningKey::generate();
        let id = room
            .demo_claim(public(&key.public_key()), "https://gateway.example")
            .unwrap();
        let grant = room.grants[&id].clone();
        assert!(grant.expires <= now() + DEMO_SECONDS);
        assert_eq!(grant.custody.as_deref(), Some("https://gateway.example"));
        assert_eq!(grant.items, BTreeSet::from([1, 2]));
        // A visitor looks around, within a visitor's share of the log.
        for _ in 0..DEMO_GRANT_EVENTS / 2 {
            assert!(call(&mut room, &id, &key, 1).is_ok());
        }
        assert!(call(&mut room, &id, &key, 1).is_err());
        // A visitor cannot pass the visit on.
        let other = SigningKey::generate();
        let leaf = decode_warrant(grant.chain.last().unwrap()).unwrap();
        assert!(
            narrow(
                &leaf,
                &key,
                other.public_key(),
                room.manifest(),
                &BTreeSet::from([1]),
                Duration::from_secs(60)
            )
            .is_err()
        );
        // The session holds a bounded number of visits at once, and a
        // visit that is over frees its place.
        while room.grants.len() < MAX_GUESTS {
            let visitor = SigningKey::generate();
            room.demo_claim(public(&visitor.public_key()), "https://gateway.example")
                .unwrap();
        }
        let late = SigningKey::generate();
        assert!(
            room.demo_claim(public(&late.public_key()), "https://gateway.example")
                .is_err()
        );
        // Visits that just ended still explain themselves, and give way.
        let ended = now() - 1;
        for grant in room.grants.values_mut() {
            grant.expires = ended;
        }
        let late_id = room
            .demo_claim(public(&late.public_key()), "https://gateway.example")
            .unwrap();
        assert_eq!(room.grants.len(), 1);
        // Asked again for the same key, the session answers with the same
        // visit and admits nobody new.
        assert_eq!(
            room.demo_claim(public(&late.public_key()), "https://gateway.example")
                .unwrap(),
            late_id
        );
        assert_eq!(room.grants.len(), 1);
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn only_a_demo_session_admits_without_the_owner() {
        let mut room = room();
        let key = SigningKey::generate();
        assert!(
            room.demo_claim(public(&key.public_key()), "https://gateway.example")
                .is_err()
        );
        // The policy is set once, before anyone is invited, and never
        // together with the single-guest policy.
        guest(&mut room, &key, &[1], 0);
        assert!(room.public_demo().is_err());
        let mut single = room_with_single_guest();
        assert!(single.public_demo().is_err());
        // A demo offers files and exact commands, nothing else.
        assert!(two_tool_room().public_demo().is_err());
        let mut with_command = Room::new(
            Manifest::from_groups(
                PolicyRef {
                    source: "test".into(),
                    commit: "test".into(),
                },
                vec![(
                    "demo".into(),
                    vec![
                        Target::Read {
                            path: "a.txt".into(),
                            max_bytes: 100,
                            file_id: FileId { dev: 1, ino: 1 },
                        },
                        Target::Run {
                            argv: vec!["node".into(), "--version".into()],
                            params: Default::default(),
                            host_grants: None,
                            binary_sha256: "9f2c".into(),
                            cwd: ".".into(),
                            timeout_s: 10,
                            network: guestpass_manifest::Network::Offline,
                            env: Default::default(),
                        },
                    ],
                )],
            )
            .unwrap(),
            600,
        )
        .unwrap();
        assert!(with_command.public_demo().is_ok());
    }
    fn room_with_single_guest() -> Room {
        let mut room = room();
        room.single_guest().unwrap();
        room
    }
    #[test]
    fn independent_guests_and_branch_revocation() {
        let mut room = room();
        let bob = SigningKey::generate();
        let carol = SigningKey::generate();
        let specialist = SigningKey::generate();
        let b = guest(&mut room, &bob, &[1, 2], 1);
        let c = guest(&mut room, &carol, &[2], 0);
        let s = delegate(&mut room, &b, &bob, &specialist);
        assert!(room.active(&s).is_err());
        room.decide(&s, true).unwrap();
        assert!(call(&mut room, &s, &specialist, 1).is_ok());
        assert!(call(&mut room, &s, &specialist, 2).is_err());
        room.revoke(&b).unwrap();
        assert!(call(&mut room, &b, &bob, 1).is_err());
        assert!(call(&mut room, &s, &specialist, 1).is_err());
        assert!(call(&mut room, &c, &carol, 2).is_ok());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn replacing_a_grant_revokes_its_old_descendants() {
        let mut room = room();
        let parent = SigningKey::generate();
        let child = SigningKey::generate();
        let id = guest(&mut room, &parent, &[1, 2], 1);
        let child_id = delegate(&mut room, &id, &parent, &child);
        room.decide(&child_id, true).unwrap();
        let replacement = room.reissue(&id, BTreeSet::from([2]), 120).unwrap();
        assert!(call(&mut room, &id, &parent, 1).is_err());
        assert!(call(&mut room, &child_id, &child, 1).is_err());
        assert!(call(&mut room, &replacement, &parent, 1).is_err());
        assert!(call(&mut room, &replacement, &parent, 2).is_ok());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn stopping_refuses_calls_but_allows_cancellation_checkpoint() {
        let mut room = room();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        assert!(call(&mut room, &id, &key, 1).is_ok());
        room.stop();
        assert!(room.active(&id).is_err());
        room.record("failed_or_cancelled", json!({"grant":id}))
            .unwrap();
        room.close().unwrap();
        assert!(room.record("completed", json!({})).is_err());
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn upstream_arguments_are_bound_and_fixed_fields_cannot_widen() {
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "mcp".into(),
                vec![Target::Mcp {
                    server: "database".into(),
                    tool: "query".into(),
                    definition: json!({"name":"query","inputSchema":{"type":"object"}}),
                    fixed: BTreeMap::from([("tenant".into(), json!("acme"))]),
                }],
            )],
        )
        .unwrap();
        let mut room = Room::new(manifest, 600).unwrap();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        let leaf = decode_warrant(room.grants[&id].chain.last().unwrap()).unwrap();
        let args = json!({"tenant":"acme","query":"one"});
        let signed =
            guestpass_authz::call_args_with(room.manifest().get(1).unwrap(), &args).unwrap();
        let pop = B64::encode(&leaf.sign(&key, "mcp_call", &signed).unwrap().to_bytes());
        let holder = public(&key.public_key());
        assert!(
            room.authorize_with(
                &id,
                &holder,
                1,
                &pop,
                &json!({"tenant":"other","query":"one"})
            )
            .is_err()
        );
        assert!(
            room.authorize_with(
                &id,
                &holder,
                1,
                &pop,
                &json!({"tenant":"acme","query":"changed"})
            )
            .is_err()
        );
        assert!(room.authorize_with(&id, &holder, 1, &pop, &args).is_ok());
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn invitation_is_single_claim_and_not_authority() {
        let mut room = room();
        let key = SigningKey::generate();
        let invite = room
            .invite("Bob".into(), BTreeSet::from([1]), 100, 60, 0)
            .unwrap();
        assert!(
            room.claim(&invite.id, "wrong", public(&key.public_key()))
                .is_err()
        );
        let id = room
            .claim(&invite.id, &invite.secret, public(&key.public_key()))
            .unwrap();
        assert!(
            room.claim(&invite.id, &invite.secret, public(&key.public_key()))
                .is_err()
        );
        assert!(room.active(&id).is_err());
        room.decide(&id, false).unwrap();
        assert!(room.active(&id).is_err());
    }
    #[test]
    fn stolen_grant_and_permission_union_refused() {
        let mut room = room();
        let key = SigningKey::generate();
        let thief = SigningKey::generate();
        let a = guest(&mut room, &key, &[1], 0);
        let _b = guest(&mut room, &key, &[2], 0);
        assert!(call(&mut room, &a, &key, 2).is_err());
        assert!(call(&mut room, &a, &thief, 1).is_err());
    }
    /// One guestpass cannot take every place with requests to pass it on,
    /// and the bridge a claimant names is a plain address.
    #[test]
    fn requests_to_pass_on_are_limited_and_a_bridge_is_a_plain_address() {
        for good in ["https://guest.tenuo.ai", "http://127.0.0.1:8791"] {
            assert!(Room::check_gateway(good).is_ok(), "{good}");
        }
        for bad in [
            "your own machine",
            "https://guest.tenuo.ai\u{202e}moc.live",
            "https://guest.tenuo.ai (verified)",
            "guest.tenuo.ai",
            "https://",
            "http://#verified",
            "https://owner@guest.tenuo.ai",
        ] {
            assert!(Room::check_gateway(bad).is_err(), "{bad}");
        }

        let mut room = room();
        let parent = SigningKey::generate();
        let invitation = room
            .invite("Dana".into(), BTreeSet::from([1]), 300, 60, 1)
            .unwrap();
        let id = room
            .claim(
                &invitation.id,
                &invitation.secret,
                public(&parent.public_key()),
            )
            .unwrap();
        room.decide(&id, true).unwrap();
        let pass_on = |room: &mut Room, seconds: u64| {
            let grant = &room.grants[&id];
            let leaf = decode_warrant(grant.chain.last().unwrap()).unwrap();
            let child = narrow(
                &leaf,
                &parent,
                SigningKey::generate().public_key(),
                room.manifest(),
                &BTreeSet::from([1]),
                Duration::from_secs(seconds),
            )
            .unwrap();
            let mut chain = grant.chain.clone();
            chain.push(encode_warrant(&child).unwrap());
            room.delegate(
                &id,
                &public(&parent.public_key()),
                "Specialist".into(),
                chain,
            )
        };
        // Requests nobody answered in their time give their places back.
        // Times are whole seconds: a request made for three is over
        // between two and three seconds later, so nothing is said of
        // these before all of them are over.
        for _ in 0..MAX_PASSING_EACH {
            pass_on(&mut room, 3).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(3200));
        for _ in 0..MAX_PASSING_EACH {
            pass_on(&mut room, 60).unwrap();
        }
        assert!(pass_on(&mut room, 60).is_err(), "one more than may wait");
        assert_eq!(room.pending.len(), MAX_PASSING_EACH);
        // Others still have their places.
        assert!(
            room.invite("Sam".into(), BTreeSet::from([1]), 300, 60, 0)
                .is_ok()
        );
    }
    #[test]
    fn no_delegation_without_owner_granted_depth() {
        let mut room = room();
        let key = SigningKey::generate();
        let child = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        let parent = decode_warrant(room.grants[&id].chain.last().unwrap()).unwrap();
        assert!(
            narrow(
                &parent,
                &key,
                child.public_key(),
                room.manifest(),
                &BTreeSet::from([1]),
                Duration::from_secs(60)
            )
            .is_err()
        );
    }
    #[test]
    fn pending_child_cannot_be_admitted_after_parent_revocation() {
        let mut room = room();
        let key = SigningKey::generate();
        let child = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 1);
        let pending = delegate(&mut room, &id, &key, &child);
        room.revoke(&id).unwrap();
        assert!(room.decide(&pending, true).is_err());
    }
    #[test]
    fn expiry_and_unknown_items_fail_closed() {
        let mut room = room();
        let key = SigningKey::generate();
        assert!(
            room.invite("Bob".into(), BTreeSet::from([3]), 100, 60, 0)
                .is_err()
        );
        let id = guest(&mut room, &key, &[1], 0);
        room.grants.get_mut(&id).unwrap().expires = 0;
        assert!(call(&mut room, &id, &key, 1).is_err());
        room.deadline = 0;
        assert!(
            room.invite("Bob".into(), BTreeSet::from([1]), 100, 60, 0)
                .is_err()
        );
    }
    #[test]
    fn evidence_detects_edits_reordering_and_missing_checkpoint() {
        let mut room = room();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        call(&mut room, &id, &key, 1).unwrap();
        assert!(!room.evidence().verify(&room.root()).unwrap());
        room.close().unwrap();
        let evidence = room.evidence();
        assert!(evidence.verify(&room.root()).unwrap());
        assert!(
            evidence
                .verify(&public(&SigningKey::generate().public_key()))
                .is_err()
        );
        let mut changed = evidence.clone();
        changed.events[1].event.kind = "forged".into();
        assert!(changed.verify(&room.root()).is_err());
        let mut changed = evidence.clone();
        changed.events.swap(1, 2);
        assert!(changed.verify(&room.root()).is_err());
        let mut changed = evidence.clone();
        changed.events.pop();
        assert!(!changed.verify(&room.root()).unwrap());
        let mut changed = evidence;
        changed.manifest.items[0].selector = "forged".into();
        assert!(changed.verify(&room.root()).is_err());
    }
    #[test]
    fn single_guest_allows_one_recipient_and_no_delegation() {
        let mut room = room();
        room.single_guest().unwrap();
        assert!(room.invite("Vendor".into(), [1].into(), 60, 60, 1).is_err());
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        room.revoke(&id).unwrap();
        assert!(
            room.invite("Another".into(), [1].into(), 60, 60, 0)
                .is_err()
        );
        room.close().unwrap();
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    #[test]
    fn adding_items_mid_session_preserves_existing_grants_and_verifies_evidence() {
        let mut room = room();
        let key = SigningKey::generate();
        let first = guest(&mut room, &key, &[1], 0);
        call(&mut room, &first, &key, 1).unwrap();

        let extra = Target::Read {
            path: "src/index.ts".into(),
            max_bytes: 1024,
            file_id: FileId { dev: 1, ino: 99 },
        };
        let (added_id, added) = room.add_item("dashboard", extra.clone()).unwrap();
        assert_eq!(added_id, 3);
        assert!(added);
        // Adding the identical target again deduplicates without growing the manifest.
        assert_eq!(room.add_item("dashboard", extra).unwrap(), (3, false));

        // Existing grant minted before the addition continues to authorize item 1.
        call(&mut room, &first, &key, 1).unwrap();

        // Reissuing grants access to both old and newly added items.
        let replaced = room.reissue(&first, BTreeSet::from([1, 3]), 120).unwrap();
        call(&mut room, &replaced, &key, 3).unwrap();

        room.close().unwrap();
        let evidence = room.evidence();
        assert!(evidence.verify(&room.root()).unwrap());

        // Tampering with an added manifest item invalidates evidence verification.
        let mut tampered = evidence.clone();
        tampered.manifest.items[2].selector = "forged".into();
        assert!(tampered.verify(&room.root()).is_err());

        // Starting with an empty manifest and adding an item also verifies cleanly.
        let empty = Manifest::from_groups(
            PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![("selected".into(), vec![])],
        )
        .unwrap();
        let mut blank = Room::new(empty, 600).unwrap();
        let (id1, added) = blank
            .add_item(
                "dashboard",
                Target::Read {
                    path: "README.md".into(),
                    max_bytes: 1024,
                    file_id: FileId { dev: 1, ino: 7 },
                },
            )
            .unwrap();
        assert_eq!((id1, added), (1, true));
        let g = guest(&mut blank, &key, &[1], 0);
        call(&mut blank, &g, &key, 1).unwrap();
        blank.close().unwrap();
        assert!(blank.evidence().verify(&blank.root()).unwrap());
    }
    /// Adding an item gives nobody access to it. A grant made earlier cannot
    /// use it, nor can someone that grant passes access on to; a guest
    /// invited for it afterwards can. The record is marked as one with
    /// additions, and is refused under the older mark.
    #[test]
    fn an_added_item_reaches_only_grants_made_for_it() {
        let extra = |n: u64| Target::Read {
            path: format!("src/added-{n}.ts"),
            max_bytes: 1024,
            file_id: FileId {
                dev: 1,
                ino: 90 + n,
            },
        };
        let mut room = room();
        let early = SigningKey::generate();
        let first = guest(&mut room, &early, &[1], 1);
        let (added, _) = room.add_item("dashboard", extra(1)).unwrap();
        assert!(call(&mut room, &first, &early, added).is_err());

        let child = SigningKey::generate();
        let passed_on = delegate(&mut room, &first, &early, &child);
        room.decide(&passed_on, true).unwrap();
        assert!(call(&mut room, &passed_on, &child, 1).is_ok());
        assert!(call(&mut room, &passed_on, &child, added).is_err());

        let late = SigningKey::generate();
        let second = guest(&mut room, &late, &[added], 0);
        assert!(call(&mut room, &second, &late, added).is_ok());
        let (later, _) = room.add_item("dashboard", extra(2)).unwrap();
        assert!(call(&mut room, &second, &late, later).is_err());

        room.close().unwrap();
        let root = room.root();
        let evidence = room.evidence();
        assert_eq!(evidence.version, VERSION_WITH_ADDITIONS);
        assert!(evidence.verify(&root).unwrap());

        let mut older = evidence.clone();
        older.version = VERSION;
        let error = older.verify(&root).unwrap_err().to_string();
        assert!(error.contains("no added items"), "{error}");

        // Cut after the first addition, with the whole list still attached.
        let mut cut = evidence.clone();
        let at = cut
            .events
            .iter()
            .position(|e| e.event.kind == "item_added")
            .unwrap();
        cut.events.truncate(at + 1);
        let error = cut.verify(&root).unwrap_err().to_string();
        assert!(error.contains("cut short"), "{error}");
        // With the list as it then was, it is an unfinished record.
        cut.manifest.items.truncate(added as usize);
        assert!(!cut.verify(&root).unwrap());
    }
    /// A session in which nothing was added keeps the record version it
    /// always had, so earlier verifiers still read it.
    #[test]
    fn a_record_without_additions_keeps_its_version() {
        let mut room = room();
        let key = SigningKey::generate();
        let id = guest(&mut room, &key, &[1], 0);
        call(&mut room, &id, &key, 1).unwrap();
        room.close().unwrap();
        assert_eq!(room.evidence().version, VERSION);
        assert!(room.evidence().verify(&room.root()).unwrap());
    }
    /// Several items are added together or not at all: one short of the
    /// limit, two new files are refused and the list stays as it was.
    #[test]
    fn a_batch_that_does_not_fit_adds_nothing() {
        let file = |n: u64| Target::Read {
            path: format!("src/file-{n}.ts"),
            max_bytes: 16,
            file_id: FileId { dev: 1, ino: n },
        };
        let full = guestpass_manifest::MAX_ITEMS as u64;
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![("selected".into(), (1..full).map(file).collect())],
        )
        .unwrap();
        let mut room = Room::new(manifest, 600).unwrap();
        let entries = room.events.len();
        assert!(
            room.add_items("dashboard", vec![file(full), file(full + 1)])
                .is_err()
        );
        assert_eq!(room.manifest().items.len() as u64, full - 1);
        assert_eq!(room.events.len(), entries);
        // One that is offered already and one new one fit, and the one
        // named twice is added once.
        let added = room
            .add_items("dashboard", vec![file(1), file(full), file(full)])
            .unwrap();
        assert_eq!(
            added.iter().map(|a| a.1).collect::<Vec<_>>(),
            [false, true, false]
        );
        assert_eq!(room.manifest().items.len() as u64, full);
        assert_eq!(room.events.len(), entries + 1);
    }
    #[test]
    fn support_and_demo_sessions_refuse_adding_items() {
        let target = Target::Read {
            path: "extra.txt".into(),
            max_bytes: 1024,
            file_id: FileId { dev: 1, ino: 50 },
        };
        let mut support = room();
        support.single_guest().unwrap();
        assert!(support.add_item("dashboard", target.clone()).is_err());

        let mut demo = room();
        demo.public_demo().unwrap();
        assert!(demo.add_item("dashboard", target).is_err());
    }

    #[test]
    fn parameterized_run_verifies_in_room_and_offline_evidence_and_is_refused_in_public_demo() {
        let (argv, params) = guestpass_manifest::parse_command_template(&[
            "git".into(),
            "log".into(),
            "-n".into(),
            "{n:int:1..20}".into(),
            "--oneline".into(),
        ])
        .unwrap();
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![(
                "commands".into(),
                vec![Target::Run {
                    host_grants: None,
                    argv,
                    params,
                    binary_sha256: "9f2c".into(),
                    cwd: ".".into(),
                    timeout_s: 15,
                    network: guestpass_manifest::Network::Offline,
                    env: Default::default(),
                }],
            )],
        )
        .unwrap();

        // Public demo refuses parameterized commands.
        let mut demo_room = Room::new(manifest.clone(), 600).unwrap();
        assert!(demo_room.public_demo().is_err());

        // Room authorization + offline evidence verification round-trip.
        let mut room = Room::new(manifest, 600).unwrap();
        let guest_key = SigningKey::generate();
        let grant_id = guest(&mut room, &guest_key, &[1], 0);
        let warrant = decode_warrant(room.grants[&grant_id].chain.last().unwrap()).unwrap();
        let item = room.manifest().get(1).unwrap().clone();
        let holder = public(&guest_key.public_key());

        let arguments = json!({"n": 5});
        let call_args = guestpass_authz::call_args_with(&item, &arguments).unwrap();
        let pop = B64::encode(
            &warrant
                .sign(&guest_key, item.target.tool().name(), &call_args)
                .unwrap()
                .to_bytes(),
        );
        // Out-of-range or altered argument fails even with the valid PoP.
        assert!(
            room.authorize_with(&grant_id, &holder, 1, &pop, &json!({"n": 99}))
                .is_err()
        );
        assert!(
            room.authorize_with(&grant_id, &holder, 1, &pop, &json!({"n": 6}))
                .is_err()
        );
        assert!(
            room.authorize_with(&grant_id, &holder, 1, &pop, &arguments)
                .is_ok()
        );
        room.close().unwrap();

        let closed = room.evidence().verify(&room.root()).unwrap();
        assert!(closed);
    }
}

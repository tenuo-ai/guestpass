//! Browser admission and OAuth MCP access. The gateway is an explicit key custodian.
mod auth;
mod guides;
use super::{
    B64, Ticket,
    network::{self, Request as Wire},
    remote,
};
use anyhow::{Result, ensure};
use auth::{AuthProvider, digest, params};
use bytes::Bytes;
use clap::Args;
use guestpass_session::room::{now, public, random_id};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tenuo::SigningKey;
use tokio::sync::Mutex;

#[derive(Args)]
pub struct Gateway {
    /// Public authorization-service issuer origin.
    #[arg(long)]
    auth_issuer: String,
    /// Private authorization-service admin origin.
    #[arg(long)]
    auth_admin_url: String,
    /// Private file containing the shared authorization-service secret.
    #[arg(long)]
    auth_secret_file: std::path::PathBuf,
    /// Bind behind an HTTPS reverse proxy. Use loopback for local development.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// Public origin, e.g. https://share.example.com (no path).
    #[arg(long)]
    public_url: String,
    /// Offer a public demo at /demo, on the host whose address
    /// `guestpass expose --public-demo FILE` writes to this file.
    #[arg(long, value_name = "FILE")]
    demo_file: Option<std::path::PathBuf>,
    /// Take a caller's address from the last X-Forwarded-For entry, which
    /// the reverse proxy in front of this gateway sets. Without it, the
    /// address is that of the connection itself. Set it only behind a
    /// proxy you run.
    #[arg(long)]
    trust_proxy: bool,
    /// Optional private Ed25519 key file (32 raw bytes or base64url) used to
    /// sign /.well-known/guestpass-gateway.json. When omitted, a fresh key is
    /// generated for this process.
    #[arg(long, value_name = "FILE")]
    identity_key_file: Option<std::path::PathBuf>,
}
pub(super) struct Access {
    ticket: Ticket,
    key: Arc<SigningKey>,
    browser: String,
    claimed: AtomicU64,
    /// A visit to the public demo, as opposed to an invited guest.
    demo: bool,
    /// When to ask the host about this connection again: the end of its
    /// wait for approval, then the grant's own expiry. Nothing is dropped
    /// on this time alone; see [`State::reconcile`].
    expires: AtomicU64,
    /// When the host first said this access was over, or 0. From then the
    /// connection is kept [`ENDED_SECONDS`] to say why, and nothing else.
    ended: AtomicU64,
    /// This connection's share of the gateway's capacity. Given back when
    /// the connection is dropped, or sooner by [`Access::release`].
    capacity: std::sync::Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
    /// What the host last said of this connection, kept a short while for
    /// a run of calls. See [`remote::Recent`].
    recent: Arc<remote::Recent>,
}
impl Access {
    /// Gives this connection's place back now. Removing it from the map is
    /// not enough while something else still holds it, such as a sweep in
    /// progress.
    fn release(&self) {
        if let Ok(mut capacity) = self.capacity.lock() {
            capacity.take();
        }
    }
}
/// Connections this gateway holds at once, and how many of them may belong
/// to one host. A host admits at most 64 guests.
const CONNECTIONS: usize = 1024;
const HOST_CONNECTIONS: usize = 64;
/// How long a claimed connection waits for the owner's approval.
const PENDING_SECONDS: u64 = 3600;
/// How long a claim whose answer never arrived is kept before the host is
/// asked whether it took it.
const UNCONFIRMED_SECONDS: u64 = 300;
/// How long a connection its host has ended is kept, to explain itself.
const ENDED_SECONDS: u64 = 600;
/// How old a demo host's published address may be: the host rewrites it
/// every half minute while it runs.
const DEMO_FRESH_SECONDS: u64 = 120;
/// How long the key of a demo admission with a lost answer is kept.
const DEMO_KEY_SECONDS: u64 = 600;
/// One question to a host during [`State::reconcile`].
const RECONCILE_SECONDS: u64 = 10;
/// How long a request for a guestpass waits to be granted.
const REQUEST_SECONDS: u64 = 86400;
/// Requests waiting at once on this gateway, and for one browser.
const REQUESTS: usize = 256;
const BROWSER_REQUESTS: usize = 4;
/// And for one caller's address, whatever cookies it sends: without this,
/// one client that sends none could fill every place.
const CALLER_REQUESTS: usize = 8;
/// A requester's page asks about its request every few seconds: one that
/// asked within this time is taken to be open.
const WAITING_SECONDS: u64 = 15;
/// How long the body of a request may take to arrive. Bodies are small
/// and sent at once; one that trickles in holds a connection.
const BODY_SECONDS: u64 = if cfg!(test) { 1 } else { 10 };
/// Connections served at a time, from a proxy or from browsers.
const SERVED: usize = 256;
/// Requests one caller may have in progress at a time, so that no one
/// address holds every connection.
const CALLER_IN_PROGRESS: usize = 16;
enum AskedKey {
    /// Browser requester: gateway holds the ephemeral signing key for this pass.
    Gateway(Arc<SigningKey>),
    /// CLI/VPS agent requester: caller holds its own private key; gateway is
    /// rendezvous-only and never sees tool calls or holds signing custody.
    SelfHeld {
        holder: B64,
        ticket: std::sync::Mutex<Option<String>>,
    },
}
/// Someone who asked for a guestpass, and the key the grant will be bound to.
/// Browser requesters use a gateway-held key; CLI/VPS agents supply their own
/// public key so all tool calls flow directly over P2P without gateway custody.
struct Asked {
    /// The name they typed. Shown as typed, never verified.
    name: String,
    /// One line the asker wrote on what they need. A hint, not verified.
    want: Option<String>,
    key: AskedKey,
    browser: String,
    /// The address the request came from.
    caller: std::net::IpAddr,
    created: u64,
    /// How long it waits to be granted: a day, or less when its asker
    /// said for how long they will wait.
    lasts: u64,
    /// When their page or CLI last asked about this request.
    seen: AtomicU64,
    /// The gateway connection the request became, once granted (Gateway custody only).
    connection: std::sync::Mutex<Option<String>>,
    /// When its asker ended it, or 0 while it is open. An ended request
    /// can no longer be answered. It is kept a short while, so that a
    /// host told twice of an answer it gave before is told the same.
    ended: AtomicU64,
}
/// How long an ended request is remembered for a host's retry.
const REQUEST_ENDED_SECONDS: u64 = 120;
impl Asked {
    fn expires(&self) -> u64 {
        self.created + self.lasts
    }
    /// Whether its asker ended it.
    fn gone(&self) -> bool {
        self.ended.load(Ordering::Relaxed) != 0
    }
    /// Whether it is still kept. An open request, until its time is
    /// over. An ended one, for as long as a host's retry needs, whatever
    /// its own time was: one answered and taken up in its last second is
    /// remembered as long as any other.
    fn kept(&self) -> bool {
        match self.ended.load(Ordering::Relaxed) {
            0 => self.expires() > now(),
            ended => ended + REQUEST_ENDED_SECONDS > now(),
        }
    }
    /// Ends the request on its asker's word. Under the locks an answer is
    /// stored under: an answer being stored at this moment is either in
    /// before the request ends, or finds it ended and is not stored.
    fn end(&self) {
        let _connection = self.connection.lock();
        let _ticket = match &self.key {
            AskedKey::SelfHeld { ticket, .. } => ticket.lock().ok(),
            AskedKey::Gateway(_) => None,
        };
        self.ended.store(now().max(1), Ordering::Relaxed);
    }
    /// Ends a request that has no answer, to give its place to another.
    /// Under the locks an answer is stored under, like [`Self::end`]: an
    /// answer on its way either is in first, and the request stays, or
    /// finds the request ended and is not stored. Says whether it ended.
    fn end_unanswered(&self) -> bool {
        let Ok(connection) = self.connection.lock() else {
            return false;
        };
        let ticket = match &self.key {
            AskedKey::SelfHeld { ticket, .. } => match ticket.lock() {
                Ok(ticket) => Some(ticket),
                Err(_) => return false,
            },
            AskedKey::Gateway(_) => None,
        };
        if connection.is_some() || ticket.as_ref().is_some_and(|ticket| ticket.is_some()) {
            return false;
        }
        if !self.gone() {
            self.ended.store(now().max(1), Ordering::Relaxed);
        }
        true
    }
    fn waiting(&self) -> bool {
        self.seen.load(Ordering::Relaxed) + WAITING_SECONDS > now()
    }
    fn holder(&self) -> B64 {
        match &self.key {
            AskedKey::Gateway(key) => public(&key.public_key()),
            AskedKey::SelfHeld { holder, .. } => holder.clone(),
        }
    }
    fn is_self_held(&self) -> bool {
        matches!(self.key, AskedKey::SelfHeld { .. })
    }
    fn granted(&self) -> Option<String> {
        self.connection.lock().ok().and_then(|c| c.clone())
    }
    fn granted_ticket(&self) -> Option<String> {
        match &self.key {
            AskedKey::Gateway(_) => None,
            AskedKey::SelfHeld { ticket, .. } => ticket.lock().ok().and_then(|t| t.clone()),
        }
    }
    /// Whether the request still counts against what one browser and one
    /// address may have waiting. One answered through the gateway has
    /// become a connection, which has limits of its own. One whose asker
    /// holds the key stays a request for as long as it is kept, answered
    /// or not: anyone can answer it, so an answer frees no place.
    ///
    /// One its asker ended counts for the short while it is kept: ending
    /// requests is then no way to make more of them than the limit.
    fn counts(&self) -> bool {
        self.is_self_held() || !self.is_granted()
    }
    fn is_granted(&self) -> bool {
        self.granted().is_some() || self.granted_ticket().is_some()
    }
}
/// A claim is a short exchange; a host that does not answer in this time
/// must not hold one of the few claim slots for longer.
const CLAIM_SECONDS: u64 = 20;
struct State {
    origin: String,
    authority: String,
    secure: bool,
    endpoint: iroh::Endpoint,
    accesses: Mutex<BTreeMap<String, Arc<Access>>>,
    auth: AuthProvider,
    claims: tokio::sync::Semaphore,
    capacity: Arc<tokio::sync::Semaphore>,
    /// Claims in flight, per host: they count toward the host's share
    /// before their connection is stored.
    claiming: Arc<std::sync::Mutex<BTreeMap<String, usize>>>,
    /// Requests in progress, per caller.
    in_progress: std::sync::Mutex<BTreeMap<std::net::IpAddr, usize>>,
    /// Claims and answered requests under way, per caller.
    claiming_by: std::sync::Mutex<BTreeMap<std::net::IpAddr, usize>>,
    /// Where the public demo's host publishes its address, if there is one.
    demo: Option<std::path::PathBuf>,
    /// Demo admissions in flight. Their own pool: a slow demo host never
    /// takes a claim slot from an invited guest of another host.
    demo_claims: tokio::sync::Semaphore,
    /// One demo admission at a time per browser, so two tabs share a visit.
    demo_turns: std::sync::Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    /// Keys of demo admissions whose answer was lost, per browser, with
    /// when. The next attempt uses the same key, and the host answers with
    /// the visit it already admitted for it.
    demo_keys: std::sync::Mutex<BTreeMap<String, (Arc<SigningKey>, u64)>>,
    /// Requests for a guestpass, by their code.
    requests: std::sync::Mutex<BTreeMap<String, Arc<Asked>>>,
    /// Short-lived one-shot 6-digit pairing slots (`NNN-NNN` -> host iroh address).
    pairs: std::sync::Mutex<BTreeMap<String, PairSlot>>,
    /// Per-IP lookup timestamps (last 60s) to rate-limit 6-digit pairing lookups.
    pair_lookups: std::sync::Mutex<BTreeMap<std::net::IpAddr, Vec<u64>>>,
    /// Whether a caller's address is read from X-Forwarded-For.
    trust_proxy: bool,
    /// Gateway identity signing key for /.well-known/guestpass-gateway.json.
    identity: Arc<SigningKey>,
    /// Whether `identity` was loaded from a configured file or generated per process.
    identity_scope: &'static str,
    /// Unix timestamp when this gateway process started.
    started_at: u64,
}
const PAIR_SECONDS: u64 = 180;
const MAX_PAIR_SLOTS: usize = 256;
const MAX_PAIR_SLOTS_PER_CALLER: usize = 4;
const MAX_PAIR_LOOKUPS_PER_MINUTE: usize = 10;

struct PairSlot {
    address: String,
    host_name: String,
    expires: u64,
    caller: std::net::IpAddr,
}

/// One claim in flight for a host; gone when dropped.
struct Claiming {
    host: String,
    counts: Arc<std::sync::Mutex<BTreeMap<String, usize>>>,
}
impl Drop for Claiming {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.counts.lock() {
            match counts.get_mut(&self.host) {
                Some(n) if *n > 1 => *n -= 1,
                _ => {
                    counts.remove(&self.host);
                }
            }
        }
    }
}
pub(super) const GATEWAY_INFO_PATH: &str = "/.well-known/guestpass-gateway.json";
/// The same document under the bridge's name.
pub(super) const BRIDGE_INFO_PATH: &str = "/.well-known/guestpass-bridge.json";
const GATEWAY_INFO_SCHEMA: &str = "guestpass-gateway-info/v1";
const GATEWAY_SOURCE_REPOSITORY: &str = "https://github.com/tenuo-ai/guestpass";

struct CustodyClaims<'a> {
    role: &'a str,
    keys_in_memory_only: bool,
    host_enforces_policy: bool,
    host_signs_evidence: bool,
    cli_bypasses_gateway: bool,
}

#[allow(clippy::too_many_arguments)]
fn gateway_info_signing_payload(
    origin: &str,
    version: &str,
    git_commit: &str,
    source_repository: &str,
    started_at: u64,
    identity_key: &str,
    identity_scope: &str,
    custody: &CustodyClaims<'_>,
) -> String {
    format!(
        "{GATEWAY_INFO_SCHEMA}\n{origin}\n{version}\n{git_commit}\n{source_repository}\n{started_at}\n{identity_key}\n{identity_scope}\n{}\n{}\n{}\n{}\n{}",
        custody.role,
        custody.keys_in_memory_only,
        custody.host_enforces_policy,
        custody.host_signs_evidence,
        custody.cli_bypasses_gateway,
    )
}

pub(super) fn verify_gateway_info(expected_origin: &str, value: &Value) -> Result<()> {
    let schema = value["schema"].as_str().unwrap_or("");
    ensure!(
        schema == GATEWAY_INFO_SCHEMA,
        "unsupported gateway info schema"
    );
    let origin = value["origin"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing gateway origin"))?;
    ensure!(
        origin == expected_origin,
        "gateway info origin does not match requested origin"
    );
    let version = value["version"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing gateway version"))?;
    let git_commit = value["git_commit"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing gateway git_commit"))?;
    let source_repository = value["source_repository"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing gateway source_repository"))?;
    ensure!(
        source_repository.starts_with("https://"),
        "gateway source_repository must use https"
    );
    let started_at = value["started_at"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("missing gateway started_at"))?;
    let identity_key = value["identity_key"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing gateway identity_key"))?;
    let identity_scope = value["identity_scope"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing gateway identity_scope"))?;
    let custody_obj = value["custody_model"]
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("missing gateway custody_model"))?;
    let custody = CustodyClaims {
        role: custody_obj
            .get("role")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing custody_model.role"))?,
        keys_in_memory_only: custody_obj
            .get("keys_in_memory_only")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| anyhow::anyhow!("missing custody_model.keys_in_memory_only"))?,
        host_enforces_policy: custody_obj
            .get("host_enforces_policy")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| anyhow::anyhow!("missing custody_model.host_enforces_policy"))?,
        host_signs_evidence: custody_obj
            .get("host_signs_evidence")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| anyhow::anyhow!("missing custody_model.host_signs_evidence"))?,
        cli_bypasses_gateway: custody_obj
            .get("cli_bypasses_gateway")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| anyhow::anyhow!("missing custody_model.cli_bypasses_gateway"))?,
    };
    let sig_b64 = value["statement_signature"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing gateway statement_signature"))?;

    let pubkey = guestpass_session::room::parse_key(&B64(identity_key.to_string()))?;
    let sig = tenuo::Signature::from_bytes(&B64(sig_b64.to_string()).decode::<64>()?)?;
    let payload = gateway_info_signing_payload(
        origin,
        version,
        git_commit,
        source_repository,
        started_at,
        identity_key,
        identity_scope,
        &custody,
    );
    pubkey.verify(payload.as_bytes(), &sig)?;
    Ok(())
}

fn load_identity_key(path: &std::path::Path) -> Result<SigningKey> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file() && metadata.len() <= 256 && metadata.mode() & 0o077 == 0,
        "identity key must be a private regular file"
    );
    let raw = std::fs::read(path)?;
    if raw.len() == 32 {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        return Ok(SigningKey::from_bytes(&bytes));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow::anyhow!("identity key must be 32 raw bytes or base64url"))?
        .trim();
    let bytes = B64(text.to_string()).decode::<32>()?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub(super) fn public_url(value: &str) -> Result<String> {
    let url = super::upstream::validate_url(value)?;
    ensure!(
        url.path() == "/" && url.query().is_none(),
        "gateway URL must be an origin without a path or query"
    );
    Ok(url.as_str().trim_end_matches('/').into())
}
pub async fn run(args: Gateway) -> Result<()> {
    let origin = public_url(&args.public_url)?;
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(&args.auth_secret_file)?;
    ensure!(
        metadata.is_file() && metadata.len() <= 4096 && metadata.mode() & 0o077 == 0,
        "auth secret must be a private regular file"
    );
    let secret = std::fs::read_to_string(&args.auth_secret_file)?;
    let auth = AuthProvider::new(&args.auth_issuer, &args.auth_admin_url, secret.trim())?;
    ensure!(
        origin.starts_with("https:") || args.listen.ip().is_loopback(),
        "HTTP development gateway must bind loopback"
    );
    let endpoint = network::endpoint().await?;
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    let mut state = State::new(origin, endpoint.clone(), auth)?;
    if let Some(path) = &args.identity_key_file {
        state.identity = Arc::new(load_identity_key(path)?);
        state.identity_scope = "configured";
    }
    state.demo = args.demo_file;
    state.trust_proxy = args.trust_proxy;
    let state = Arc::new(state);
    eprintln!(
        "Guestpass gateway: {} · listening on {}",
        state.origin,
        listener.local_addr()?
    );
    eprintln!(
        "Use --gateway {} on the host. This gateway holds guest signing keys; restarting it ends gateway connections.",
        state.origin
    );
    tokio::select! { _ = serve(listener,state) => {}, _ = tokio::signal::ctrl_c() => {} }
    endpoint.close().await;
    Ok(())
}
impl State {
    fn new(origin: String, endpoint: iroh::Endpoint, auth: AuthProvider) -> Result<Self> {
        let url = reqwest::Url::parse(&origin)?;
        let authority = url[url::Position::BeforeHost..url::Position::AfterPort].to_string();
        Ok(Self {
            secure: url.scheme() == "https",
            origin,
            authority,
            endpoint,
            accesses: Mutex::new(BTreeMap::new()),
            auth,
            claims: tokio::sync::Semaphore::new(8),
            capacity: Arc::new(tokio::sync::Semaphore::new(CONNECTIONS)),
            claiming: Arc::default(),
            in_progress: Default::default(),
            claiming_by: Default::default(),
            demo: None,
            demo_claims: tokio::sync::Semaphore::new(4),
            demo_turns: Default::default(),
            demo_keys: Default::default(),
            requests: Default::default(),
            pairs: Default::default(),
            pair_lookups: Default::default(),
            trust_proxy: false,
            identity: Arc::new(SigningKey::generate()),
            identity_scope: "ephemeral_process",
            started_at: now(),
        })
    }
    fn register_pair(
        &self,
        caller: std::net::IpAddr,
        address: &str,
        host_name: &str,
    ) -> Result<(String, u64)> {
        let address = super::machine_address(address)?;
        let host_name = host_name.trim();
        ensure!(
            host_name.len() <= 64 && guestpass_manifest::is_one_line(host_name),
            "host_name must be a single line of at most 64 bytes"
        );
        let now_ts = now();
        let mut pairs = self.pairs.lock().unwrap_or_else(|e| e.into_inner());
        pairs.retain(|_, slot| slot.expires > now_ts);
        let mine = pairs.values().filter(|s| s.caller == caller).count();
        ensure!(
            mine < MAX_PAIR_SLOTS_PER_CALLER,
            "too many active pairing codes from your network; wait for one to expire"
        );
        ensure!(
            pairs.len() < MAX_PAIR_SLOTS,
            "pairing service is busy; try again shortly or use --direct"
        );
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let mut digits = None;
        for _ in 0..32 {
            let candidate = format!("{:06}", rng.gen_range(0..1_000_000u32));
            if !pairs.contains_key(&candidate) {
                digits = Some(candidate);
                break;
            }
        }
        let digits = digits.ok_or_else(|| anyhow::anyhow!("could not allocate pairing code"))?;
        let expires = now_ts + PAIR_SECONDS;
        pairs.insert(
            digits.clone(),
            PairSlot {
                address,
                host_name: host_name.to_string(),
                expires,
                caller,
            },
        );
        let formatted = format!("{}-{}", &digits[..3], &digits[3..]);
        Ok((formatted, expires))
    }

    fn lookup_pair(
        &self,
        caller: std::net::IpAddr,
        raw_code: &str,
    ) -> std::result::Result<Option<(String, String)>, &'static str> {
        let now_ts = now();
        {
            let mut lookups = self.pair_lookups.lock().unwrap_or_else(|e| e.into_inner());
            const MAX_PAIR_LOOKUP_CALLERS: usize = 4096;
            // Keep the rate-limit table strictly bounded even under spoofed/distributed load.
            if !lookups.contains_key(&caller) && lookups.len() >= MAX_PAIR_LOOKUP_CALLERS {
                lookups.retain(|_, times| {
                    times.retain(|&t| now_ts.saturating_sub(t) < 60);
                    !times.is_empty()
                });
                if lookups.len() >= MAX_PAIR_LOOKUP_CALLERS {
                    return Err("rate_limited");
                }
            }
            let entry = lookups.entry(caller).or_default();
            entry.retain(|&t| now_ts.saturating_sub(t) < 60);
            if entry.len() >= MAX_PAIR_LOOKUPS_PER_MINUTE {
                return Err("rate_limited");
            }
            entry.push(now_ts);
        }
        let digits: String = raw_code
            .chars()
            .filter(|c| !matches!(c, '-' | ' ' | '\t'))
            .collect();
        if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(None);
        }
        let mut pairs = self.pairs.lock().unwrap_or_else(|e| e.into_inner());
        pairs.retain(|_, slot| slot.expires > now_ts);
        Ok(pairs
            .remove(&digits)
            .map(|slot| (slot.address, slot.host_name)))
    }

    fn gateway_info(&self) -> Value {
        let version = env!("CARGO_PKG_VERSION");
        let git_commit = option_env!("GUESTPASS_GIT_COMMIT").unwrap_or("unknown");
        let identity_key = public(&self.identity.public_key()).0;
        let custody = CustodyClaims {
            role: "explicit_key_custodian_for_browser_guests",
            keys_in_memory_only: true,
            host_enforces_policy: true,
            host_signs_evidence: true,
            cli_bypasses_gateway: true,
        };
        let payload = gateway_info_signing_payload(
            &self.origin,
            version,
            git_commit,
            GATEWAY_SOURCE_REPOSITORY,
            self.started_at,
            &identity_key,
            self.identity_scope,
            &custody,
        );
        let signature = B64::encode(&self.identity.sign(payload.as_bytes()).to_bytes()).0;
        json!({
            "schema": GATEWAY_INFO_SCHEMA,
            "origin": self.origin,
            "version": version,
            "git_commit": git_commit,
            "source_repository": GATEWAY_SOURCE_REPOSITORY,
            "started_at": self.started_at,
            "identity_key": identity_key,
            "identity_scope": self.identity_scope,
            "custody_model": {
                "role": custody.role,
                "keys_in_memory_only": custody.keys_in_memory_only,
                "host_enforces_policy": custody.host_enforces_policy,
                "host_signs_evidence": custody.host_signs_evidence,
                "cli_bypasses_gateway": custody.cli_bypasses_gateway
            },
            "signed_payload_format": "newline-delimited-v1",
            "statement_signature": signature
        })
    }
    fn cookie_name(&self) -> &str {
        if self.secure {
            "__Host-guestpass"
        } else {
            "guestpass"
        }
    }
    fn browser(&self, req: &Request<Incoming>) -> Option<String> {
        req.headers()
            .get("cookie")?
            .to_str()
            .ok()?
            .split(';')
            .find_map(|cookie| {
                let (name, value) = cookie.trim().split_once('=')?;
                (name == self.cookie_name() && value.len() == 43).then(|| value.into())
            })
    }
    async fn access(&self, id: &str, browser: Option<&str>) -> Result<Arc<Access>> {
        let accesses = self.accesses.lock().await;
        let access = accesses
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("connection unavailable"))?;
        if let Some(browser) = browser {
            ensure!(access.browser == digest(browser), "wrong browser");
        }
        Ok(access.clone())
    }
    /// What the host says about a connection. One the host refuses (denied,
    /// revoked, expired, or its session over) is dropped here at once; one
    /// the host admitted is kept for as long as its grant.
    /// As [`State::current`], for a request on the way to a call: what
    /// the host said a short while ago will do, since it checks the call
    /// itself. A page that shows the connection's state asks afresh.
    async fn current_recent(&self, id: &str, access: &Access) -> Result<Value> {
        match access.recent.get() {
            Some(kept) => Ok(kept),
            None => self.current(id, access).await,
        }
    }
    async fn current(&self, id: &str, access: &Access) -> Result<Value> {
        // Past the session's end, the host that may be gone is not asked.
        if access.recent.ended() {
            let _ = access
                .ended
                .compare_exchange(0, now(), Ordering::Relaxed, Ordering::Relaxed);
            return Err(remote::AccessEnded("session_ended").into());
        }
        match remote::status_fresh(&self.endpoint, &access.ticket, &access.key, &access.recent)
            .await
        {
            Ok(current) => {
                let claimed = access.claimed.load(Ordering::Relaxed);
                if let Some(expires) = current["grant"]["expires"].as_u64() {
                    access
                        .expires
                        .store(expires.min(claimed + 86400), Ordering::Relaxed);
                } else if current.get("pending").is_some() {
                    // The host has the claim: it waits its full hour, even
                    // if its answer to the claim itself was lost.
                    access
                        .expires
                        .fetch_max(claimed + PENDING_SECONDS, Ordering::Relaxed);
                }
                Ok(current)
            }
            Err(error) => {
                if error.downcast_ref::<network::Refused>().is_some() {
                    self.accesses.lock().await.remove(id);
                } else if error.downcast_ref::<remote::AccessEnded>().is_some() {
                    // The host says this access is over, whether revoked,
                    // expired or with its session. Note when that was first
                    // heard: the connection stays a short while from then,
                    // so its page can still say why.
                    let _ = access.ended.compare_exchange(
                        0,
                        now(),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
                Err(error)
            }
        }
    }
    /// Records a request for a guestpass and returns its code.
    /// Browser callers omit `holder` (gateway generates a key); headless CLI/VPS
    /// callers pass their own Ed25519 `holder` public key so the gateway acts
    /// purely as a rendezvous mailbox without signing custody.
    fn ask(
        &self,
        browser_hash: &str,
        caller: std::net::IpAddr,
        name: &str,
        holder: Option<&str>,
        want: Option<&str>,
        seconds: Option<u64>,
    ) -> Result<String> {
        let name = name.trim();
        ensure!(!name.is_empty(), "enter your name");
        // The limit a guest's name has in a session: 80 bytes, one line.
        ensure!(
            name.len() <= 80 && guestpass_manifest::is_one_line(name),
            "that name is too long, or not on one line"
        );
        let want = match want.map(str::trim).filter(|s| !s.is_empty()) {
            Some(w) => {
                ensure!(
                    w.len() <= 120 && guestpass_manifest::is_one_line(w),
                    "requested scope hint must be a single line (max 120 bytes)"
                );
                Some(w.to_string())
            }
            None => None,
        };
        let key = match holder.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let parsed = guestpass_session::room::parse_key(&B64(raw.to_string()))?;
                AskedKey::SelfHeld {
                    holder: public(&parsed),
                    ticket: std::sync::Mutex::new(None),
                }
            }
            None => AskedKey::Gateway(Arc::new(SigningKey::generate())),
        };
        let mut requests = self
            .requests
            .lock()
            .map_err(|_| anyhow::anyhow!("gateway unavailable"))?;
        requests.retain(|_, r| r.kept());
        ensure!(
            requests
                .values()
                .filter(|r| r.browser == browser_hash && r.counts())
                .count()
                < BROWSER_REQUESTS,
            "this browser already has requests waiting"
        );
        ensure!(
            requests
                .values()
                .filter(|r| r.caller == caller && r.counts())
                .count()
                < CALLER_REQUESTS,
            "too many requests are waiting from your network"
        );
        // Every place taken: the oldest request whose asker is not at their
        // page makes room for this one. Only now, with this caller within
        // its own allowance: a request that is refused takes nobody's place.
        // Never one that has its answer: the host that gave it may say so
        // again, and must be told the same.
        if requests.len() >= REQUESTS {
            let mut idle: Vec<(&String, &Arc<Asked>)> = requests
                .iter()
                .filter(|(_, r)| !r.is_granted() && !r.waiting())
                .collect();
            idle.sort_by_key(|(_, r)| r.created);
            // Ended before it is removed: an answer on its way to it is
            // then refused, not stored where nobody can find it.
            let oldest = idle
                .into_iter()
                .find(|(_, r)| r.end_unanswered())
                .map(|(code, _)| code.clone());
            if let Some(code) = oldest {
                requests.remove(&code);
            }
        }
        ensure!(requests.len() < REQUESTS, "too many requests are waiting");
        // Short enough to read out, from letters and digits only.
        let code = loop {
            let code: String = random_id()
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .take(10)
                .collect();
            if code.len() == 10 && !requests.contains_key(&code) {
                break code;
            }
        };
        requests.insert(
            code.clone(),
            Arc::new(Asked {
                name: name.into(),
                want,
                key,
                browser: browser_hash.into(),
                caller,
                created: now(),
                // No shorter than a person needs to answer at all.
                lasts: seconds
                    .unwrap_or(REQUEST_SECONDS)
                    .clamp(30, REQUEST_SECONDS),
                seen: AtomicU64::new(now()),
                connection: std::sync::Mutex::new(None),
                ended: AtomicU64::new(0),
            }),
        );
        Ok(code)
    }
    /// Ends a request on its asker's word: they no longer wait for it, or
    /// they have what it was answered with. It can then not be answered,
    /// and takes no place among the requests that wait.
    fn end_request(&self, code: &str, browser_hash: &str) -> bool {
        let Ok(requests) = self.requests.lock() else {
            return false;
        };
        match requests.get(code) {
            Some(asked) if asked.browser == browser_hash && asked.kept() => {
                if !asked.gone() {
                    asked.end();
                }
                true
            }
            _ => false,
        }
    }
    /// A request that is open: not expired, and not ended by its asker.
    fn asked(&self, code: &str) -> Option<Arc<Asked>> {
        self.remembered(code).filter(|r| !r.gone())
    }
    /// A request that is open, or was ended a short while ago.
    fn remembered(&self, code: &str) -> Option<Arc<Asked>> {
        let requests = self.requests.lock().ok()?;
        requests.get(code).filter(|r| r.kept()).cloned()
    }
    /// Turns a request into a connection, on the word of the host that
    /// granted it. The host is asked first: only a grant it holds for the
    /// request's own key is taken, and a request is granted once.
    ///
    /// A request its asker ended takes no new answer. A host that is told
    /// so ends the grant it made. The same answer given a second time,
    /// because the first reply to the host was lost, is still taken as
    /// given: the asker may have used it and ended the request since.
    async fn fulfil(&self, code: &str, endpoint: &str, root: B64, grant: &str) -> Result<()> {
        let asked = self
            .remembered(code)
            .ok_or_else(|| anyhow::anyhow!("request unavailable"))?;
        ensure!(
            (1..=128).contains(&endpoint.len()) && (1..=128).contains(&grant.len()),
            "invalid grant"
        );
        let gateway_key = match &asked.key {
            AskedKey::SelfHeld { ticket, .. } => {
                // The first answer is the one kept, so only an answer the
                // asker could connect with is taken: a host's address, a
                // grant's id and a key, each in the form it has.
                endpoint
                    .parse::<iroh::EndpointId>()
                    .map_err(|_| anyhow::anyhow!("invalid host address"))?;
                ensure!(
                    grant
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                    "invalid grant"
                );
                guestpass_session::room::parse_key(&root)?;
                let encoded = Ticket {
                    version: 2,
                    endpoint: endpoint.into(),
                    root,
                    id: grant.into(),
                    secret: None,
                }
                .encode()?;
                let mut slot = ticket
                    .lock()
                    .map_err(|_| anyhow::anyhow!("gateway unavailable"))?;
                if let Some(existing) = slot.as_ref() {
                    ensure!(*existing == encoded, "request already granted");
                    return Ok(());
                }
                // Checked under the lock the request is ended under.
                ensure!(!asked.gone(), "request unavailable");
                *slot = Some(encoded);
                return Ok(());
            }
            AskedKey::Gateway(key) => key.clone(),
        };
        if let Some(connection) = asked.granted() {
            // Told twice of the same grant, because the first answer was
            // lost on its way to the host: it is the same connection.
            let same = self
                .accesses
                .lock()
                .await
                .get(&connection)
                .is_some_and(|a| {
                    a.ticket.endpoint == endpoint && a.ticket.id == grant && a.ticket.root == root
                });
            ensure!(same, "request already granted");
            return Ok(());
        }
        ensure!(!asked.gone(), "request unavailable");
        // No room, or no word from the host, is not a no: the host that
        // approved is told to try again, and keeps what it granted.
        let _claiming = self
            .reserve(endpoint)
            .await
            .map_err(|_| later("the bridge has no room for this host right now"))?;
        let capacity = self
            .capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| later("the bridge has no room right now"))?;
        let ticket = Ticket {
            version: 2,
            endpoint: endpoint.into(),
            root,
            id: grant.into(),
            secret: None,
        };
        let current = tokio::time::timeout(
            Duration::from_secs(CLAIM_SECONDS),
            remote::status(&self.endpoint, &ticket, &gateway_key),
        )
        .await
        .map_err(|_| later("the host did not answer"))?
        // What the host itself said stands. Anything else is the way to it.
        .map_err(|error| {
            match error.is::<remote::AccessEnded>() || error.is::<network::Refused>() {
                true => error,
                false => later("the host could not be reached"),
            }
        })?;
        let expires = current["grant"]["expires"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("the host has not granted this request"))?;
        let id = random_id();
        let mut accesses = self.accesses.lock().await;
        let mut taken = asked
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("gateway unavailable"))?;
        if let Some(connection) = taken.as_ref() {
            // Another delivery of the same grant got here first, such as
            // the one this is a retry of: it is the same connection.
            let same = accesses.get(connection).is_some_and(|a| {
                a.ticket.endpoint == ticket.endpoint
                    && a.ticket.id == ticket.id
                    && a.ticket.root == ticket.root
            });
            ensure!(same, "request already granted");
            return Ok(());
        }
        // Ended while the host was being asked: under the lock the
        // request is ended under, so no connection is made for it. The
        // place reserved for it is given back as this returns.
        ensure!(!asked.gone(), "request unavailable");
        accesses.insert(
            id.clone(),
            Arc::new(Access {
                ticket,
                key: gateway_key,
                browser: asked.browser.clone(),
                claimed: AtomicU64::new(now()),
                expires: AtomicU64::new(expires.min(now() + 86400)),
                demo: false,
                ended: AtomicU64::new(0),
                capacity: std::sync::Mutex::new(Some(capacity)),
                recent: Default::default(),
            }),
        );
        *taken = Some(id);
        Ok(())
    }
    /// The public demo's host, as it last published itself. `None` when
    /// this gateway offers no demo or the host has not started.
    fn demo_host(&self) -> Option<super::DemoHost> {
        use std::io::Read;
        let mut bytes = Vec::new();
        let mut file = std::fs::File::open(self.demo.as_ref()?).ok()?;
        // A running host rewrites its address every half minute. An old
        // file is a host that stopped: no demo is offered on its word.
        let age = file.metadata().ok()?.modified().ok()?.elapsed().ok()?;
        if age > Duration::from_secs(DEMO_FRESH_SECONDS) {
            return None;
        }
        (&mut file).take(4097).read_to_end(&mut bytes).ok()?;
        let host: super::DemoHost = serde_json::from_slice(&bytes).ok()?;
        (bytes.len() <= 4096 && host.version == 1).then_some(host)
    }
    /// Opens this browser's visit to the public demo, or resumes it.
    async fn demo_visit(&self, browser_hash: &str) -> Result<String> {
        let host = self
            .demo_host()
            .ok_or_else(|| anyhow::anyhow!("no demo here"))?;
        // One admission at a time per browser: a second tab waits here and
        // then finds the first tab's visit.
        let turn = self
            .demo_turns
            .lock()
            .map_err(|_| anyhow::anyhow!("gateway unavailable"))?
            .entry(browser_hash.into())
            .or_default()
            .clone();
        let visit = {
            let _turn = turn.lock().await;
            self.demo_admit(browser_hash, host).await
        };
        if let Ok(mut turns) = self.demo_turns.lock() {
            // Nobody else is waiting on this browser's turn: forget it.
            if Arc::strong_count(&turn) == 2 {
                turns.remove(browser_hash);
            }
        }
        visit
    }
    async fn demo_admit(&self, browser_hash: &str, host: super::DemoHost) -> Result<String> {
        let existing = self
            .accesses
            .lock()
            .await
            .iter()
            .find(|(_, a)| {
                a.browser == browser_hash
                    && a.demo
                    && a.ticket.endpoint == host.endpoint
                    && a.ticket.root == host.root
                    && a.ended.load(Ordering::Relaxed) == 0
                    && a.expires.load(Ordering::Relaxed) > now()
            })
            .map(|(id, _)| id.clone());
        if let Some(id) = existing {
            return Ok(id);
        }
        let _slot = self.demo_claims.try_acquire()?;
        // The place first: taking it may free a finished connection's
        // share of the gateway's capacity.
        let _claiming = self.reserve(&host.endpoint).await?;
        let capacity = self.capacity.clone().try_acquire_owned()?;
        let kept = {
            let mut keys = self
                .demo_keys
                .lock()
                .map_err(|_| anyhow::anyhow!("gateway unavailable"))?;
            keys.retain(|_, (_, since)| *since + DEMO_KEY_SECONDS > now());
            keys.remove(browser_hash)
        };
        // A key kept from an earlier try, and since when.
        let (key, uncertain) = match kept {
            Some((key, since)) => (key, Some(since)),
            None => (Arc::new(SigningKey::generate()), None),
        };
        let mut ticket = Ticket {
            version: 2,
            endpoint: host.endpoint,
            root: host.root,
            id: String::new(),
            secret: None,
        };
        let sent = AtomicBool::new(false);
        let answer = tokio::time::timeout(
            Duration::from_secs(CLAIM_SECONDS),
            network::rpc_sent(
                &self.endpoint,
                &ticket,
                &key,
                Wire::DemoClaim {
                    gateway: self.origin.clone(),
                },
                &sent,
            ),
        )
        .await;
        let admitted = match answer {
            Ok(Ok(admitted)) => admitted,
            other => {
                // The request went out and no answer came back, now or on
                // an earlier try: the host may have admitted this key.
                // Keep it for the next try, from when that first happened.
                let refused =
                    matches!(&other, Ok(Err(e)) if e.downcast_ref::<network::Refused>().is_some());
                let since = uncertain.or_else(|| sent.load(Ordering::Relaxed).then(now));
                if !refused
                    && let Some(since) = since
                    && let Ok(mut keys) = self.demo_keys.lock()
                    && keys.len() < 256
                {
                    keys.insert(browser_hash.into(), (key, since));
                }
                anyhow::bail!("demo host did not admit the visit");
            }
        };
        ticket.id = admitted["grant"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("demo host gave no grant"))?
            .into();
        // The host says when the visit ends; never later than a visit lasts.
        let expires = admitted["expires"]
            .as_u64()
            .unwrap_or(0)
            .min(now() + guestpass_session::room::DEMO_SECONDS);
        let id = random_id();
        self.accesses.lock().await.insert(
            id.clone(),
            Arc::new(Access {
                ticket,
                key,
                browser: browser_hash.into(),
                claimed: AtomicU64::new(now()),
                expires: AtomicU64::new(expires),
                demo: true,
                ended: AtomicU64::new(0),
                capacity: std::sync::Mutex::new(Some(capacity)),
                recent: Default::default(),
            }),
        );
        // Counts, never who: no address, cookie or key is logged.
        eprintln!("demo: visit opened");
        Ok(id)
    }
    /// A place for one more claim on `host`, counting stored connections
    /// and claims in flight together, so concurrent claims cannot each see
    /// the last place free.
    async fn reserve(&self, host: &str) -> Result<Claiming> {
        let mut accesses = self.accesses.lock().await;
        let mut stored = accesses
            .values()
            .filter(|a| a.ticket.endpoint == host)
            .count();
        if stored >= HOST_CONNECTIONS || accesses.len() >= CONNECTIONS {
            // A connection that is over stays a while to explain itself,
            // but never at the cost of a place for a new one, whether the
            // host's share is full or the whole gateway. A demo visit is
            // over at its deadline; any other when the host has said so.
            let over = accesses
                .iter()
                .filter(|(_, a)| {
                    a.ticket.endpoint == host
                        && (a.ended.load(Ordering::Relaxed) != 0
                            || (a.demo && a.expires.load(Ordering::Relaxed) <= now()))
                })
                .min_by_key(|(_, a)| a.claimed.load(Ordering::Relaxed))
                .map(|(id, _)| id.clone());
            if let Some(access) = over.and_then(|id| accesses.remove(&id)) {
                access.release();
                stored -= 1;
            }
        }
        ensure!(accesses.len() < CONNECTIONS, "gateway capacity reached");
        let mut counts = self
            .claiming
            .lock()
            .map_err(|_| anyhow::anyhow!("gateway unavailable"))?;
        let flying = counts.entry(host.into()).or_insert(0);
        // One host cannot take every place on a shared gateway.
        if stored + *flying >= HOST_CONNECTIONS {
            if *flying == 0 {
                counts.remove(host);
            }
            anyhow::bail!("host capacity reached");
        }
        *flying += 1;
        Ok(Claiming {
            host: host.into(),
            counts: self.claiming.clone(),
        })
    }
    /// Asks the host about every connection whose time has come, and keeps
    /// those whose time the host's answer moves on. A connection approved
    /// while its guest was away is found here and kept for its grant's
    /// lifetime; one still waiting after its hour, refused, or with no
    /// answer at its deadline goes. One the host has ended stays
    /// [`ENDED_SECONDS`] from when that was first heard, to explain itself.
    async fn reconcile(&self) {
        let due: Vec<(String, Arc<Access>)> = self
            .accesses
            .lock()
            .await
            .iter()
            .filter(|(_, a)| {
                a.expires.load(Ordering::Relaxed) <= now() || a.ended.load(Ordering::Relaxed) != 0
            })
            .map(|(id, a)| (id.clone(), a.clone()))
            .collect();
        for batch in due.chunks(32) {
            futures_util::future::join_all(batch.iter().map(|(id, access)| async move {
                let ended = access.ended.load(Ordering::Relaxed);
                if ended != 0 {
                    if ended + ENDED_SECONDS <= now() {
                        self.accesses.lock().await.remove(id);
                    }
                    return;
                }
                let answered = matches!(
                    tokio::time::timeout(
                        Duration::from_secs(RECONCILE_SECONDS),
                        self.current(id, access),
                    )
                    .await,
                    Ok(Ok(_))
                );
                let kept = (answered
                    && access.expires.load(Ordering::Relaxed) > now()
                    && access.claimed.load(Ordering::Relaxed) + 86400 > now())
                    // Just heard that it is over: kept to say so.
                    || access.ended.load(Ordering::Relaxed) != 0;
                if !kept {
                    self.accesses.lock().await.remove(id);
                }
            }))
            .await;
        }
    }
}
/// Stops the background task it holds when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn serve(listener: tokio::net::TcpListener, state: Arc<State>) {
    let _sweeper = AbortOnDrop(tokio::spawn({
        let state = state.clone();
        async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                state.reconcile().await;
            }
        }
    }));
    let slots = Arc::new(tokio::sync::Semaphore::new(SERVED));
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            incoming = listener.accept() => {
                let Ok((stream,peer)) = incoming else { break };
                let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                let state = state.clone();
                tasks.spawn(async move { let _slot = slot;
                    let service = service_fn(move |req| { let state=state.clone(); async move {
                        let response = handle(req,state,peer.ip()).await.unwrap_or_else(request_error);
                        Ok::<_,Infallible>(response)
                    }});
                    // The proxy in front keeps its connections open and reuses
                    // them, and drops one it has not used for two minutes. This
                    // is longer, so a connection is never closed as a request
                    // is sent on it.
                    super::serve_for(stream, service, Duration::from_secs(135)).await;
                });
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}
fn request_error(
    error: anyhow::Error,
) -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
    if let Some(ended) = error.downcast_ref::<remote::AccessEnded>() {
        return json_response(
            403,
            json!({"error":ended.0,"error_description":ended.message()}),
        );
    }
    json_response(
        400,
        json!({"error":"invalid_request","error_description":"This request is unavailable. Reopen your invitation in the same browser, or contact the owner if the problem continues."}),
    )
}
/// The page, with this build's version in its footer and this bridge's
/// public address where a link preview needs it in full.
fn guest_page(origin: &str) -> String {
    static PAGE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        include_str!("guest.html").replace("{{version}}", env!("CARGO_PKG_VERSION"))
    });
    PAGE.replace("{{origin}}", &guides::escape(origin))
}
const FAVICON_SVG: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 30\"><path fill=\"#ba3c21\" d=\"M0 0h24v12l-3.4 3L24 18v12H0V18l3.4-3L0 12z\"/><text x=\"12\" y=\"21\" text-anchor=\"middle\" fill=\"#fff\" font-family=\"Georgia,serif\" font-weight=\"700\" font-size=\"20\">g</text></svg>";
const ROBOTS_TXT: &str = "User-agent: *\nAllow: /\nDisallow: /r/\nDisallow: /login\nDisallow: /consent\nDisallow: /passes\nDisallow: /guest/\nDisallow: /oauth/\nDisallow: /mcp\n";

fn response(
    status: u16,
    kind: &str,
    body: impl Into<Bytes>,
) -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
    head_response(status, kind, body, false)
}
fn head_response(
    status: u16,
    kind: &str,
    body: impl Into<Bytes>,
    head_only: bool,
) -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
    let bytes = body.into();
    let len = bytes.len();
    let payload = if head_only { Bytes::new() } else { bytes };
    let mut r = Response::new(Full::new(payload).boxed());
    *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::BAD_REQUEST);
    for (k, v) in [
        ("content-type", kind),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    ] {
        if let Ok(v) = v.parse() {
            r.headers_mut()
                .insert(hyper::header::HeaderName::from_static(k), v);
        }
    }
    if head_only && let Ok(v) = len.to_string().parse() {
        r.headers_mut().insert(hyper::header::CONTENT_LENGTH, v);
    }
    r
}
fn json_response(
    status: u16,
    value: Value,
) -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
    response(status, "application/json", value.to_string())
}
async fn body(req: Request<Incoming>) -> Result<Bytes> {
    received(req.into_body()).await
}
/// A request's body, whole: at most 64 KiB, within [`BODY_SECONDS`].
async fn received(incoming: Incoming) -> Result<Bytes> {
    let whole = Limited::new(incoming, 65536).collect();
    Ok(
        tokio::time::timeout(Duration::from_secs(BODY_SECONDS), whole)
            .await
            .map_err(|_| anyhow::anyhow!("body took too long"))?
            .map_err(|_| anyhow::anyhow!("body too large"))?
            .to_bytes(),
    )
}
/// Claims and answered requests one caller may have under way at a time.
/// Each holds one of the few claim slots while a host is asked, and one
/// address must not hold them all.
const CALLER_CLAIMS: usize = 2;
/// Not now, and not a refusal: the caller should try again. Said with 503,
/// so that a host does not take it for the bridge's no.
#[derive(Debug)]
struct Later(&'static str);
impl std::fmt::Display for Later {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Later {}
fn later(why: &'static str) -> anyhow::Error {
    anyhow::Error::new(Later(why))
}
fn busy() -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
    json_response(
        503,
        json!({"error":"busy","error_description":"The bridge is busy. Try again in a moment."}),
    )
}
/// One claim or answered request under way for a caller, until dropped.
struct ClaimingBy(Arc<State>, std::net::IpAddr);
impl ClaimingBy {
    /// `None` when the caller has [`CALLER_CLAIMS`] already.
    fn begin(state: &Arc<State>, caller: std::net::IpAddr) -> Option<Self> {
        let mut counts = state.claiming_by.lock().ok()?;
        let count = counts.entry(caller).or_default();
        if *count >= CALLER_CLAIMS {
            return None;
        }
        *count += 1;
        Some(Self(state.clone(), caller))
    }
}
impl Drop for ClaimingBy {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.0.claiming_by.lock() {
            match counts.get_mut(&self.1) {
                Some(count) if *count > 1 => *count -= 1,
                _ => {
                    counts.remove(&self.1);
                }
            }
        }
    }
}
/// One request in progress for a caller, until dropped.
struct InProgress(Arc<State>, std::net::IpAddr);
impl InProgress {
    /// `None` when the caller has [`CALLER_IN_PROGRESS`] already.
    fn begin(state: &Arc<State>, caller: std::net::IpAddr) -> Option<Self> {
        let mut counts = state.in_progress.lock().ok()?;
        let count = counts.entry(caller).or_default();
        if *count >= CALLER_IN_PROGRESS {
            return None;
        }
        *count += 1;
        Some(Self(state.clone(), caller))
    }
}
impl Drop for InProgress {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.0.in_progress.lock() {
            match counts.get_mut(&self.1) {
                Some(count) if *count > 1 => *count -= 1,
                _ => {
                    counts.remove(&self.1);
                }
            }
        }
    }
}
/// Where an authorization sends its result, for the person who approves:
/// a program on their own computer, a website by its host, or the address
/// as it is. The client's name is its own claim; this is not.
fn destination(redirect_uri: Option<&str>) -> Value {
    let Some(url) = redirect_uri.and_then(|uri| reqwest::Url::parse(uri).ok()) else {
        return json!({"kind":"unknown"});
    };
    let host = url.host_str().unwrap_or_default();
    let local = ["localhost", "127.0.0.1", "[::1]"].contains(&host);
    match url.scheme() {
        // This computer, over either scheme: registration takes both.
        "http" | "https" if local => json!({"kind":"local"}),
        "https" if !host.is_empty() => json!({"kind":"site","host":host}),
        _ => json!({"kind":"other","host":url.as_str()}),
    }
}
/// Whose request this is, as an address. Behind a trusted proxy it is the
/// last address the proxy appended to X-Forwarded-For: anything before it
/// is the caller's own word. Otherwise it is the connection's.
fn caller(trust_proxy: bool, forwarded: Option<&str>, peer: std::net::IpAddr) -> std::net::IpAddr {
    network(
        forwarded
            .filter(|_| trust_proxy)
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(peer),
    )
}
/// The caller an address counts as. One IPv6 subscriber holds a whole
/// /64, so every address in it is the same caller.
fn network(address: std::net::IpAddr) -> std::net::IpAddr {
    match address {
        std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() => {
            let mut parts = v6.segments();
            parts[4..].fill(0);
            std::net::IpAddr::V6(parts.into())
        }
        other => other,
    }
}
/// Sets the browser's cookie again, for another day from now: a connection
/// can outlast the day the cookie was first given.
fn keep_browser(
    state: &State,
    response: &mut Response<http_body_util::combinators::BoxBody<Bytes, Infallible>>,
    browser: &str,
) -> Result<()> {
    response.headers_mut().insert(
        "set-cookie",
        format!(
            "{}={browser}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400{}",
            state.cookie_name(),
            if state.secure { "; Secure" } else { "" }
        )
        .parse()?,
    );
    Ok(())
}
async fn handle(
    req: Request<Incoming>,
    state: Arc<State>,
    peer: std::net::IpAddr,
) -> Result<Response<http_body_util::combinators::BoxBody<Bytes, Infallible>>> {
    let caller = caller(
        state.trust_proxy,
        req.headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok()),
        peer,
    );
    let Some(_in_progress) = InProgress::begin(&state, caller) else {
        return Ok(json_response(
            429,
            json!({"error":"too_many_requests","error_description":"Too many requests are in progress from your network. Try again in a moment."}),
        ));
    };
    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    ensure!(host == state.authority, "invalid host");
    let origin = req.headers().get("origin").and_then(|v| v.to_str().ok());
    if origin.is_some_and(|origin| origin != state.origin) {
        return Ok(json_response(403, json!({"error":"invalid_origin"})));
    }
    let method = req.method().clone();
    let is_head = method == hyper::Method::HEAD;
    let wants_html = req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html"));
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let browser = state.browser(&req);
    let is_post = method == hyper::Method::POST;
    if is_post
        && (path.starts_with("/guest/") || (path == "/oauth/approve" || path == "/oauth/deny"))
    {
        ensure!(
            origin == Some(state.origin.as_str()),
            "same-origin browser request required"
        );
        ensure!(
            req.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/json")),
            "JSON required"
        );
    }
    if method == hyper::Method::GET || is_head {
        match path.as_str() {
            "/" | "/login" | "/consent" | "/demo" | "/send" | "/passes" | "/ask" => {
                return Ok(head_response(
                    200,
                    "text/html; charset=utf-8",
                    guest_page(&state.origin),
                    is_head,
                ));
            }
            "/guest.js" => {
                return Ok(head_response(
                    200,
                    "text/javascript; charset=utf-8",
                    include_str!("guest.js"),
                    is_head,
                ));
            }
            "/guide.js" => {
                return Ok(head_response(
                    200,
                    "text/javascript; charset=utf-8",
                    include_str!("guide.js"),
                    is_head,
                ));
            }
            "/guest.css" => {
                return Ok(head_response(
                    200,
                    "text/css; charset=utf-8",
                    include_str!("guest.css"),
                    is_head,
                ));
            }
            // The recordings on the home page, of real sessions, a still frame
            // of each, and the picture a link to this site is shown with. They
            // may be kept for an hour: they change only with a build.
            "/social-card.jpg"
            | "/ci-demo.gif"
            | "/container-demo.gif"
            | "/mac-app-demo.gif"
            | "/ci-demo.jpg"
            | "/container-demo.jpg"
            | "/mac-app-demo.jpg" => {
                let (kind, bytes): (&str, &'static [u8]) = match req.uri().path() {
                    "/ci-demo.gif" => (
                        "image/gif",
                        include_bytes!("../../../../../docs/media/ci-demo.gif"),
                    ),
                    "/container-demo.gif" => (
                        "image/gif",
                        include_bytes!("../../../../../docs/media/container-demo.gif"),
                    ),
                    "/mac-app-demo.gif" => (
                        "image/gif",
                        include_bytes!("../../../../../docs/media/mac-app-demo.gif"),
                    ),
                    "/mac-app-demo.jpg" => (
                        "image/jpeg",
                        include_bytes!("../../../../../docs/media/mac-app-demo.jpg"),
                    ),
                    "/ci-demo.jpg" => (
                        "image/jpeg",
                        include_bytes!("../../../../../docs/media/ci-demo.jpg"),
                    ),
                    "/social-card.jpg" => (
                        "image/jpeg",
                        include_bytes!("../../../../../docs/media/social-card.jpg"),
                    ),
                    _ => (
                        "image/jpeg",
                        include_bytes!("../../../../../docs/media/container-demo.jpg"),
                    ),
                };
                let mut answer = head_response(200, kind, bytes, is_head);
                answer.headers_mut().insert(
                    hyper::header::CACHE_CONTROL,
                    hyper::header::HeaderValue::from_static("public, max-age=3600"),
                );
                return Ok(answer);
            }
            "/favicon.svg" | "/favicon.ico" => {
                return Ok(head_response(
                    200,
                    "image/svg+xml; charset=utf-8",
                    FAVICON_SVG,
                    is_head,
                ));
            }
            "/robots.txt" => {
                return Ok(head_response(
                    200,
                    "text/plain; charset=utf-8",
                    ROBOTS_TXT,
                    is_head,
                ));
            }
            "/health" => {
                return Ok(head_response(
                    200,
                    "application/json",
                    json!({"ok":true}).to_string(),
                    is_head,
                ));
            }
            GATEWAY_INFO_PATH | BRIDGE_INFO_PATH => {
                return Ok(head_response(
                    200,
                    "application/json",
                    state.gateway_info().to_string(),
                    is_head,
                ));
            }
            "/guides" => {
                return Ok(head_response(
                    200,
                    "text/html; charset=utf-8",
                    guides::index(&state.origin),
                    is_head,
                ));
            }
            _ => {}
        }
        // A request's own page, for whoever was sent its link.
        if path.starts_with("/r/") {
            return Ok(head_response(
                200,
                "text/html; charset=utf-8",
                guest_page(&state.origin),
                is_head,
            ));
        }
        if let Some(slug) = path.strip_prefix("/guides/") {
            return Ok(match guides::page(&state.origin, slug) {
                Some(page) => head_response(200, "text/html; charset=utf-8", page, is_head),
                None if wants_html => head_response(
                    404,
                    "text/html; charset=utf-8",
                    guides::not_found(&state.origin),
                    is_head,
                ),
                None => head_response(
                    404,
                    "application/json",
                    json!({"error":"not_found"}).to_string(),
                    is_head,
                ),
            });
        }
    }
    if method == hyper::Method::GET {
        if path == "/guest/request" {
            // For the page a request's link opens, and for the requester's
            // own page. Only the requester's browser learns the connection.
            let p = params(&query)?;
            let code = p.get("id").map(String::as_str).unwrap_or("");
            let Some(asked) = state.asked(code) else {
                return Ok(json_response(
                    404,
                    json!({"error":"request_unavailable","error_description":"This request has expired or does not exist. Ask for a new link."}),
                ));
            };
            let mine = browser.as_deref().map(digest).as_deref() == Some(asked.browser.as_str());
            if mine {
                asked.seen.store(now(), Ordering::Relaxed);
            }
            let mut r = json_response(
                200,
                json!({
                    "name": asked.name,
                    "want": asked.want,
                    "custody": if asked.is_self_held() { "self" } else { "gateway" },
                    "expires": asked.expires(),
                    "waiting": asked.waiting(),
                    "granted": asked.is_granted(),
                    "mine": mine,
                    "connection": if mine { asked.granted() } else { None },
                    "ticket": if mine { asked.granted_ticket() } else { None },
                    "link": format!("{}/r/{code}", state.origin),
                }),
            );
            if let (true, Some(browser)) = (mine, browser.as_deref()) {
                // A request can wait a day and its grant last longer.
                keep_browser(&state, &mut r, browser)?;
            }
            return Ok(r);
        }
        if path == "/host/request" {
            // For the host that was given the link: who asked, and the key
            // to grant to.
            let p = params(&query)?;
            let code = p.get("id").map(String::as_str).unwrap_or("");
            let Some(asked) = state.asked(code).filter(|a| !a.is_granted()) else {
                return Ok(json_response(404, json!({"error":"request_unavailable"})));
            };
            return Ok(json_response(
                200,
                json!({
                    "name": asked.name,
                    "want": asked.want,
                    "holder": asked.holder(),
                    "custody": if asked.is_self_held() { "self" } else { "gateway" },
                    "expires": asked.expires(),
                    "waiting": asked.waiting(),
                }),
            ));
        }
        if path == "/.well-known/oauth-protected-resource/mcp"
            || path == "/.well-known/oauth-protected-resource"
        {
            return Ok(json_response(
                200,
                json!({"resource":format!("{}/mcp",state.origin),"authorization_servers":[state.auth.issuer],"scopes_supported":["guestpass"],"bearer_methods_supported":["header"]}),
            ));
        }
        if path == "/guest/demo" {
            // Whether this gateway offers a live example, and its address
            // as a code to scan.
            let Some(host) = state.demo_host() else {
                return Ok(json_response(200, json!({"available":false})));
            };
            let link = format!("{}/demo", state.origin);
            let qr = super::qr::encode(&link)?;
            // What the host says a visit may use, for the page's example
            // pass. Shown only when it is short, plain text: otherwise the
            // pass stays an illustration.
            let plain = |list: &[String]| {
                list.len() <= 16
                    && list.iter().all(|e| {
                        !e.is_empty() && e.len() <= 120 && guestpass_manifest::is_one_line(e)
                    })
            };
            let (files, commands) = if plain(&host.files) && plain(&host.commands) {
                (host.files, host.commands)
            } else {
                (Vec::new(), Vec::new())
            };
            return Ok(json_response(
                200,
                json!({"available":true,"link":link,"qr":{"size":qr.size,"modules":qr.modules()},"files":files,"commands":commands}),
            ));
        }
        if path == "/guest/connections" {
            // Every page asks, to show its "your passes" link: a browser
            // that has never opened an invitation simply holds none.
            let Some(browser) = browser.as_deref() else {
                return Ok(json_response(200, json!({"connections": []})));
            };
            let accesses = state.accesses.lock().await;
            let ids: Vec<_> = accesses
                .iter()
                .filter(|(_, a)| a.browser == digest(browser))
                .map(|(id, _)| id.clone())
                .collect();
            return Ok(json_response(200, json!({"connections":ids})));
        }
        if path == "/guest/state" {
            let p = params(&query)?;
            let id = p
                .get("id")
                .ok_or_else(|| anyhow::anyhow!("missing connection"))?;
            let access = state
                .access(
                    id,
                    Some(
                        browser
                            .as_deref()
                            .ok_or_else(|| anyhow::anyhow!("open invitation in this browser"))?,
                    ),
                )
                .await?;
            let current = state.current(id, &access).await?;
            let tools = remote::items(&current)
                .map(|items| {
                    let parts = remote::reads_parts(&current);
                    items
                        .iter()
                        .map(|item| remote::definition(item, parts))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let mut r = json_response(
                200,
                json!({"pending":current.get("pending").is_some(),"holder":public(&access.key.public_key()),"root":access.ticket.root,"name":current["grant"]["name"],"expires":current["grant"]["expires"],"tools":tools,"url":format!("{}/mcp",state.origin)}),
            );
            if let Some(browser) = browser.as_deref() {
                keep_browser(&state, &mut r, browser)?;
            }
            return Ok(r);
        }
    }
    if is_post && path == "/guest/demo" {
        body(req).await?;
        if state.demo.is_none() {
            return Ok(json_response(404, json!({"error":"not_found"})));
        }
        let browser = browser.unwrap_or_else(random_id);
        // A visitor cannot reopen an invitation or ask an owner: a demo
        // that is full, restarting or unreachable says to come back.
        let mut r = match state.demo_visit(&digest(&browser)).await {
            Ok(id) => json_response(200, json!({"id":id})),
            Err(_) => json_response(
                503,
                json!({"error":"demo_busy","error_description":"The demo is busy or restarting. Try again in a minute."}),
            ),
        };
        // Set either way, so a second try is known as the same browser.
        r.headers_mut().insert(
            "set-cookie",
            format!(
                "{}={browser}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400{}",
                state.cookie_name(),
                if state.secure { "; Secure" } else { "" }
            )
            .parse()?,
        );
        return Ok(r);
    }
    if is_post && path == "/guest/pair" {
        let input: Value = serde_json::from_slice(&body(req).await?)?;
        let address = input["address"].as_str().unwrap_or("");
        let host_name = input["host_name"].as_str().unwrap_or("");
        return Ok(match state.register_pair(caller, address, host_name) {
            Ok((code, expires)) => json_response(
                200,
                json!({"code": code, "expires": expires, "seconds": PAIR_SECONDS}),
            ),
            Err(error) => json_response(
                400,
                json!({"error": "pair_refused", "error_description": error.to_string()}),
            ),
        });
    }
    if is_post && path == "/guest/pair/lookup" {
        let input: Value = serde_json::from_slice(&body(req).await?)?;
        let code = input["code"].as_str().unwrap_or("");
        return Ok(match state.lookup_pair(caller, code) {
            Ok(Some((address, host_name))) => {
                json_response(200, json!({"address": address, "host_name": host_name}))
            }
            Ok(None) => json_response(
                404,
                json!({"error": "pair_unavailable", "error_description": "Pairing code not found or expired."}),
            ),
            Err(_) => json_response(
                429,
                json!({"error": "too_many_requests", "error_description": "Too many pairing attempts. Wait a minute and try again."}),
            ),
        });
    }
    if is_post && path == "/guest/request" {
        let input: Value = serde_json::from_slice(&body(req).await?)?;
        let browser = browser.unwrap_or_else(random_id);
        // What went wrong here is the requester's to fix: say it.
        let code = match state.ask(
            &digest(&browser),
            caller,
            input["name"].as_str().unwrap_or(""),
            input["holder"].as_str(),
            input["want"].as_str(),
            input["seconds"].as_u64(),
        ) {
            Ok(code) => code,
            Err(error) => {
                return Ok(json_response(
                    400,
                    json!({"error":"request_refused","error_description":format!("Could not create the request: {error}.")}),
                ));
            }
        };
        let expires = state
            .asked(&code)
            .map_or(now() + REQUEST_SECONDS, |asked| asked.expires());
        let mut r = json_response(
            200,
            json!({"id":code,"link":format!("{}/r/{code}",state.origin),"expires":expires}),
        );
        r.headers_mut().insert(
            "set-cookie",
            format!(
                "{}={browser}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400{}",
                state.cookie_name(),
                if state.secure { "; Secure" } else { "" }
            )
            .parse()?,
        );
        return Ok(r);
    }
    if is_post && path == "/guest/request/end" {
        // From the asker, known by the cookie the request was made with:
        // they stopped waiting, or took up the answer.
        let input: Value = serde_json::from_slice(&body(req).await?)?;
        let ended = browser.as_deref().is_some_and(|browser| {
            state.end_request(input["id"].as_str().unwrap_or(""), &digest(browser))
        });
        return Ok(match ended {
            true => json_response(200, json!({"ended": true})),
            false => json_response(404, json!({"error":"request_unavailable"})),
        });
    }
    if is_post && path == "/host/fulfil" {
        // From a host, not a browser: it granted a request and says where.
        // The host shows its owner why a grant was not taken.
        // The body first: a slot is for the work, not for the wait.
        let input: Value = serde_json::from_slice(&body(req).await?)?;
        let Some(_mine) = ClaimingBy::begin(&state, caller) else {
            return Ok(busy());
        };
        let Ok(_slot) = state.claims.try_acquire() else {
            return Ok(busy());
        };
        let taken = state
            .fulfil(
                input["id"].as_str().unwrap_or(""),
                input["endpoint"].as_str().unwrap_or(""),
                serde_json::from_value(input["root"].clone())?,
                input["grant"].as_str().unwrap_or(""),
            )
            .await;
        return Ok(match taken {
            Ok(()) => json_response(200, json!({"ok":true})),
            Err(error) if error.is::<Later>() => {
                json_response(503, json!({"error":error.to_string()}))
            }
            Err(error) => json_response(400, json!({"error":error.to_string()})),
        });
    }
    if is_post && path == "/guest/claim" {
        let input: Value = serde_json::from_slice(&body(req).await?)?;
        let Some(_mine) = ClaimingBy::begin(&state, caller) else {
            return Ok(busy());
        };
        let Ok(_slot) = state.claims.try_acquire() else {
            return Ok(busy());
        };
        let Ok(ticket) = Ticket::parse(input["ticket"].as_str().unwrap_or("")) else {
            return Ok(json_response(
                400,
                json!({
                    "error": "invalid_invitation",
                    "error_description": "This invitation link is invalid or incomplete. Ask the owner to send it again."
                }),
            ));
        };
        if ticket.endpoint.parse::<iroh::EndpointId>().is_err() {
            return Ok(json_response(
                400,
                json!({
                    "error": "invalid_invitation",
                    "error_description": "This invitation link is invalid or incomplete. Ask the owner to send it again."
                }),
            ));
        }
        if ticket.secret.is_none() {
            return Ok(json_response(
                400,
                json!({
                    "error": "invalid_invitation",
                    "error_description": "Open a direct invitation link. Delegated invitations require the Guestpass CLI with their bound identity."
                }),
            ));
        }
        let browser = browser.unwrap_or_else(random_id);
        let browser_hash = digest(&browser);
        // Reopening the same link in the same browser resumes the existing identity.
        let existing = {
            let accesses = state.accesses.lock().await;
            accesses
                .iter()
                .find(|(_, a)| {
                    a.browser == browser_hash
                        && a.ticket.id == ticket.id
                        && a.ticket.endpoint == ticket.endpoint
                        && a.ticket.root == ticket.root
                })
                .map(|(id, _)| id.clone())
        };
        let id = if let Some(id) = existing {
            id
        } else {
            let _claiming = state.reserve(&ticket.endpoint).await?;
            let capacity = state.capacity.clone().try_acquire_owned()?;
            let key = SigningKey::generate();
            let sent = AtomicBool::new(false);
            let answer = tokio::time::timeout(
                Duration::from_secs(CLAIM_SECONDS),
                network::rpc_sent(
                    &state.endpoint,
                    &ticket,
                    &key,
                    Wire::ClaimManaged {
                        invitation: ticket.id.clone(),
                        secret: ticket.secret.clone().unwrap_or_default(),
                        gateway: state.origin.clone(),
                    },
                    &sent,
                ),
            )
            .await;
            let wait = match answer {
                Ok(Ok(_)) => PENDING_SECONDS,
                // The host explicitly refused the claim (already used, expired, or unknown).
                Ok(Err(error)) if error.downcast_ref::<network::Refused>().is_some() => {
                    return Ok(json_response(
                        400,
                        json!({
                            "error": "invitation_refused",
                            "error_description": "This invitation was already claimed, expired, or refused. If you already opened it in another browser, return there; otherwise ask the owner for a new link."
                        }),
                    ));
                }
                // The host could not be reached before the claim was sent.
                Ok(Err(_)) | Err(_) if !sent.load(Ordering::Relaxed) => {
                    return Ok(json_response(
                        503,
                        json!({
                            "error": "host_unreachable",
                            "error_description": "Could not reach the owner's machine. Make sure their sharing session is still running and try again."
                        }),
                    ));
                }
                // The claim went out and no answer came back. The host may
                // have taken it, and an invitation is claimed once, so this
                // key is the only one that can ever use it: keep it, and
                // let the host's status say what happened.
                _ => UNCONFIRMED_SECONDS,
            };
            let id = random_id();
            state.accesses.lock().await.insert(
                id.clone(),
                Arc::new(Access {
                    ticket,
                    key: Arc::new(key),
                    browser: browser_hash,
                    claimed: AtomicU64::new(now()),
                    expires: AtomicU64::new(now() + wait),
                    demo: false,
                    ended: AtomicU64::new(0),
                    capacity: std::sync::Mutex::new(Some(capacity)),
                    recent: Default::default(),
                }),
            );
            id
        };
        let mut r = json_response(200, json!({"id":id}));
        r.headers_mut().insert(
            "set-cookie",
            format!(
                "{}={browser}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400{}",
                state.cookie_name(),
                if state.secure { "; Secure" } else { "" }
            )
            .parse()?,
        );
        return Ok(r);
    }
    if is_post && path == "/guest/call" {
        let input: Value = serde_json::from_slice(&body(req).await?)?;
        let id = input["id"].as_str().unwrap_or("");
        let access = state
            .access(
                id,
                Some(
                    browser
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("no browser session"))?,
                ),
            )
            .await?;
        // What the host said a short while ago will do before a call: it
        // checks the call itself. A status asked for every time would be
        // one more request to the host for each call from the page.
        remote::items(&state.current_recent(id, &access).await?)?;
        let server = remote::McpServer {
            endpoint: state.endpoint.clone(),
            ticket: access.ticket.clone(),
            key: access.key.clone(),
            recent: access.recent.clone(),
        };
        let result = match server
            .invoke(
                input["name"].as_str().unwrap_or(""),
                input["arguments"].clone(),
            )
            .await
        {
            Ok(result) => result,
            Err(error) => {
                // The call could not be made. If that is because access
                // has ended, the host says so now, and the page is told
                // with that code rather than as a bad request.
                state.current(id, &access).await?;
                return Err(error.into());
            }
        };
        return Ok(json_response(200, json!({"result": result})));
    }
    if is_post
        && (path == "/guest/authorize" || (path == "/oauth/approve" || path == "/oauth/deny"))
    {
        let input: Value = serde_json::from_slice(&body(req).await?)?;
        let p = params(input["query"].as_str().unwrap_or(""))?;
        let (kind, challenge) = match (p.get("login_challenge"), p.get("consent_challenge")) {
            (Some(c), None) => ("login", c),
            (None, Some(c)) => ("consent", c),
            _ => anyhow::bail!("missing AuthProvider challenge"),
        };
        let browser = browser
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("open invitation in this browser first"))?;
        let auth = state.auth.request(kind, challenge).await?;
        let resource = auth::requested_resource(&auth)?;
        ensure!(
            resource == format!("{}/mcp", state.origin),
            "wrong resource"
        );
        let id = if kind == "consent" {
            auth["subject"].as_str().unwrap_or("")
        } else {
            input["connection"].as_str().unwrap_or("")
        };
        let access = state.access(id, Some(browser)).await?;
        let current = state.current(id, &access).await?;
        remote::items(&current)?;
        let subject = id;
        if kind == "consent" {
            ensure!(auth["subject"] == subject, "wrong consent subject");
            ensure!(
                auth["requested_scope"]
                    .as_array()
                    .is_some_and(|s| s.iter().any(|v| v == "guestpass")),
                "missing guestpass scope"
            );
            ensure!(
                auth["requested_resources"]
                    .as_array()
                    .is_some_and(|r| r.len() == 1 && r[0] == resource),
                "resource indicators required"
            );
        }
        if path == "/guest/authorize" {
            return Ok(json_response(
                200,
                json!({"client":auth["client"]["client_name"].as_str().unwrap_or("MCP client"), "destination":destination(auth["redirect_uri"].as_str()), "resource":resource, "redirect":auth["client"]["redirect_uris"], "kind":kind,"name":current["grant"]["name"],"expires":current["grant"]["expires"],"tools":remote::items(&current)?.iter().map(|item| remote::definition(item, remote::reads_parts(&current))).collect::<Vec<_>>()}),
            ));
        }
        if path == "/oauth/deny" {
            let redirect = state.auth.reject(kind, challenge).await?;
            return Ok(json_response(200, json!({"redirect":redirect})));
        }
        let payload = if kind == "login" {
            json!({"subject":subject,"remember":false})
        } else {
            let mut scopes = vec!["guestpass"];
            if auth["requested_scope"]
                .as_array()
                .is_some_and(|s| s.iter().any(|v| v == "offline_access"))
            {
                scopes.push("offline_access");
            }
            json!({"grant_scope":scopes,"grant_access_token_audience":[resource],"remember":false})
        };
        let redirect = state.auth.accept(kind, challenge, payload).await?;
        if kind == "consent" && access.demo {
            // Which agents try the demo: the name the client gave itself.
            let name: String = auth["client"]["client_name"]
                .as_str()
                .unwrap_or("")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || " ._-".contains(*c))
                .take(60)
                .collect();
            eprintln!("demo: agent connected, client \"{name}\"");
        }
        return Ok(json_response(200, json!({"redirect":redirect})));
    }
    if path == "/mcp" {
        let resource = format!("{}{path}", state.origin);
        let token = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        let subject = state.auth.token(token, &resource).await;
        let access = match &subject {
            Ok(id) => state.access(id, None).await,
            Err(_) => Err(anyhow::anyhow!("unauthorized")),
        };
        if access.is_err() {
            let mut r = json_response(401, json!({"error":"unauthorized"}));
            r.headers_mut().insert("www-authenticate",format!("Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\", scope=\"guestpass\"",state.origin).parse()?);
            return Ok(r);
        }
        let access = access?;
        // Authenticate every request, including initialize, GET and DELETE.
        let id = subject.as_deref().unwrap_or_default();
        remote::items(&state.current_recent(id, &access).await?)?;
        use rmcp::transport::streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
        };
        let server = remote::McpServer {
            endpoint: state.endpoint.clone(),
            ticket: access.ticket.clone(),
            key: access.key.clone(),
            recent: access.recent.clone(),
        };
        let mut config = StreamableHttpServerConfig::default();
        config.legacy_session_mode = false;
        config.json_response = true;
        config.max_request_body_bytes = 65536;
        config.allowed_hosts = vec![state.authority.clone()];
        config.allowed_origins = vec![state.origin.clone()];
        let service = StreamableHttpService::new(
            move || Ok(server.clone()),
            Arc::new(LocalSessionManager::default()),
            config,
        );
        // The body is taken in first, in its own time: what the call then
        // does has as long as it needs.
        let (head, incoming) = req.into_parts();
        let req = Request::from_parts(head, Full::new(received(incoming).await?));
        let mut response = service.handle(req).await;
        response
            .headers_mut()
            .insert("cache-control", "no-store".parse()?);
        return Ok(response);
    }
    if (method == hyper::Method::GET || is_head)
        && wants_html
        && !path.starts_with("/guest/")
        && !path.starts_with("/oauth/")
        && !path.starts_with("/host/")
        && !path.starts_with("/.well-known/")
        && path != "/mcp"
    {
        return Ok(head_response(
            404,
            "text/html; charset=utf-8",
            guides::not_found(&state.origin),
            is_head,
        ));
    }
    Ok(head_response(
        404,
        "application/json",
        json!({"error":"not_found"}).to_string(),
        is_head,
    ))
}

#[cfg(test)]
mod tests;

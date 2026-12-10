//! Zero-trust 6-digit pairing between a host machine and an agent box.
//!
//! Host runs `guestpass pair`, which binds the machine's persistent iroh
//! address (`~/.guestpass/address.key`), registers a short-lived 6-digit
//! rendezvous code on the bridge (or prints a direct `pair:<addr>:<code>`
//! token with `--direct`), and waits for one pairing handshake.
//!
//! Agent runs `guestpass join <CODE>`, which resolves the host's iroh
//! address, connects directly over iroh QUIC (`guestpass/pair/1`), proves
//! possession of both the 6-digit code and its own Ed25519 identity key
//! (`~/.guestpass/agent.key`, created automatically if absent), and displays
//! a 3-word confirmation code (with commit-reveal nonces) bound to
//! `(code, host_address, guest_pubkey, host_nonce, guest_nonce)` so a
//! compromised bridge cannot MITM or adaptively grind the exchange. MCP
//! installation flags also require `--clients-stopped`, after stopping the
//! clients that write their configuration.
//!
//! Once the owner confirms on the host, the host saves the guest's Ed25519
//! public key into `~/.guestpass/known-guests`, and the agent saves the
//! host's address into `~/.guestpass/hosts.json` and optionally installs the
//! `guestpass standby --to <address>` MCP server entry into Claude Code,
//! Cursor, or `./.mcp.json`.

use super::{client, mcp_install, standby, trust};
use anyhow::{Result, bail, ensure};
use clap::Args;
use guestpass_session::messages::{B64, read_msg, write_msg};
use guestpass_session::room::{parse_key, public, random_id};
use iroh::{Endpoint, endpoint::presets};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tenuo::{Signature, SigningKey};

pub(super) const PAIR_ALPN: &[u8] = b"guestpass/pair/1";
const PAIR_PROTOCOL_VERSION: u32 = 1;
const DEFAULT_PAIR_SECONDS: u64 = 180;
const MIN_PAIR_SECONDS: u64 = 15;
const MAX_PAIR_SECONDS: u64 = 600;
const MAX_FAILED_ATTEMPTS: u32 = 3;
const ARRIVAL_TIMEOUT: Duration = Duration::from_secs(15);
const DECISION_WAIT: Duration = Duration::from_secs(180);
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HOSTS_BYTES: u64 = 128 * 1024;
const MAX_HOSTS: usize = 256;

/// 128 short, distinct English words for the 3-word MITM confirmation code
/// (128^3 = 2,097,152 values, 21 bits, combined with commit-reveal nonces so
/// neither party can adaptively grind keys after seeing the other's nonce).
const WORDS: [&str; 128] = [
    "acorn", "amber", "anchor", "apple", "aspen", "atlas", "badge", "basil", "birch", "bison",
    "bloom", "brisk", "brook", "cabin", "cedar", "chalk", "cider", "cliff", "cloud", "clover",
    "cobalt", "coral", "crane", "creek", "crown", "daisy", "delta", "drift", "eagle", "ember",
    "fable", "fern", "finch", "fjord", "flame", "flint", "frost", "glade", "grain", "grove",
    "harbor", "hazel", "heron", "ivory", "jasper", "kelp", "larch", "lemon", "lilac", "linden",
    "lotus", "maple", "marsh", "meadow", "mint", "moss", "olive", "opal", "orchid", "otter",
    "pebble", "pine", "quartz", "river", "agate", "alder", "anvil", "arbor", "arrow", "azure",
    "barley", "bayou", "beech", "berry", "blaze", "bluff", "bough", "breeze", "briar", "brine",
    "cairn", "canyon", "cargo", "carve", "cavern", "chime", "citron", "comet", "copper", "cove",
    "crest", "crisp", "cypress", "dapple", "dawn", "dune", "echo", "elm", "estuary", "falcon",
    "fennel", "ferry", "field", "fig", "fir", "flare", "flax", "flora", "flute", "forge", "gale",
    "garnet", "gecko", "geyser", "ginger", "glacier", "gleam", "gorge", "granite", "gull", "heath",
    "hemlock", "holly", "honey", "horizon", "indigo", "inlet", "island",
];

#[derive(Args)]
pub struct Pair {
    /// Name for this host shown to the joining agent. Defaults to the local hostname.
    #[arg(long)]
    name: Option<String>,
    /// Bridge URL for short-lived 6-digit code lookup. Defaults to GUESTPASS_BRIDGE
    /// or https://guest.tenuo.ai.
    #[arg(
        long = "via",
        alias = "bridge",
        alias = "gateway",
        value_name = "URL",
        conflicts_with = "direct"
    )]
    gateway: Option<String>,
    /// Skip the bridge and print a self-contained `pair:<address>:<code>` token instead.
    #[arg(long)]
    direct: bool,
    /// Accept the pairing without an interactive prompt (still verifies the code and signature).
    #[arg(long, short = 'y')]
    yes: bool,
    /// How long to wait for the agent to connect, in seconds.
    #[arg(long, default_value_t = DEFAULT_PAIR_SECONDS)]
    timeout: u64,
}

#[derive(Args)]
pub struct Join {
    /// 6-digit pairing code (e.g. 605-271) or direct `pair:<address>:<code>` token.
    code: String,
    /// Name for this agent shown on the host. Defaults to the local hostname.
    #[arg(long)]
    name: Option<String>,
    /// Private Ed25519 key file for this agent. Defaults to ~/.guestpass/agent.key
    /// (created automatically with chmod 600 if it does not exist).
    #[arg(long, value_name = "FILE")]
    identity: Option<PathBuf>,
    /// Bridge URL used to look up a 6-digit code. Defaults to GUESTPASS_BRIDGE
    /// or https://guest.tenuo.ai.
    #[arg(long = "via", alias = "bridge", alias = "gateway", value_name = "URL")]
    gateway: Option<String>,
    /// Install `guestpass` into Claude Code (`~/.claude.json`).
    #[arg(long)]
    claude: bool,
    /// Install `guestpass` into Cursor (`~/.cursor/mcp.json`).
    #[arg(long)]
    cursor: bool,
    /// Install `guestpass` into `./.mcp.json` in the current directory.
    #[arg(long)]
    mcp_json: bool,
    /// Confirm all clients that write this config are stopped until installation finishes.
    #[arg(long)]
    clients_stopped: bool,
    /// Print the MCP configuration JSON to stdout after pairing.
    #[arg(long)]
    print_config: bool,
    /// Request wait timeout in seconds written to the standby MCP configuration.
    #[arg(long, default_value_t = standby::USUAL_WAIT)]
    timeout: u64,
    /// Let `ssh` and `git` here sign in to the hosts your laptop offers,
    /// with its SSH key, through a socket at ~/.guestpass/ssh-agent.sock.
    /// Set SSH_AUTH_SOCK to it.
    #[arg(long)]
    ssh_sign_in: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairInit {
    version: u32,
    commit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairChallenge {
    nonce: String,
    address: String,
    host_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairHello {
    holder: B64,
    name: String,
    guest_nonce: String,
    proof: String,
    signature: B64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairDecision {
    approved: bool,
    host_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PairOutcome {
    pub guest_name: String,
    pub guest_key: String,
    pub confirm: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct JoinOutcome {
    pub host_name: String,
    pub host_address: String,
    pub confirm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct HostStore {
    version: u32,
    #[serde(default)]
    hosts: BTreeMap<String, PairedHost>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PairedHost {
    address: String,
    paired_at: u64,
}

fn default_machine_name(fallback: &str) -> String {
    let raw = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    let short = raw.split('.').next().unwrap_or(&raw).trim();
    let cleaned: String = short
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn validate_label(name: &str, flag: &str) -> Result<String> {
    ensure!(
        guestpass_manifest::is_one_line(name),
        "{flag} contains unsafe terminal text"
    );
    let trimmed = name.trim();
    ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= 64
            && guestpass_manifest::is_one_line(trimmed)
            && !trimmed.contains('\t'),
        "{flag} must be a single line (1..64 bytes)"
    );
    Ok(trimmed.to_string())
}

/// Normalizes a 6-digit pairing code (`605-271`, `605271`, `605 271`) to 6 ASCII digits.
pub(super) fn normalize_code(raw: &str) -> Result<String> {
    let digits: String = raw
        .trim()
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .collect();
    ensure!(
        digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit()),
        "pairing code must be 6 digits (e.g. 605-271)"
    );
    Ok(digits)
}

pub(super) fn format_code(digits: &str) -> String {
    if digits.len() == 6 {
        format!("{}-{}", &digits[..3], &digits[3..])
    } else {
        digits.to_string()
    }
}

fn generate_code() -> String {
    let value: u32 = rand::thread_rng().gen_range(0..1_000_000);
    format!("{value:06}")
}

/// Parses either a direct token (`pair:<64-hex-address>:<code-digits>`) or a 6-digit bridge code.
pub(super) enum JoinTarget {
    BridgeCode(String),
    Direct { address: String, digits: String },
}

pub(super) fn parse_join_target(raw: &str) -> Result<JoinTarget> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("pair:") {
        let (addr, code) = rest.split_once(':').ok_or_else(|| {
            anyhow::anyhow!("direct pairing token must have the form pair:<address>:<6-digit-code>")
        })?;
        let address = super::machine_address(addr)?;
        let digits = normalize_code(code)?;
        return Ok(JoinTarget::Direct { address, digits });
    }
    Ok(JoinTarget::BridgeCode(normalize_code(trimmed)?))
}

pub(super) fn direct_token(address: &str, digits: &str) -> String {
    format!("pair:{address}:{}", format_code(digits))
}

fn guest_commitment(guest_pubkey: &str, guest_nonce: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"guestpass/pair/1/commit\0");
    hasher.update(guest_pubkey.as_bytes());
    hasher.update(b"\0");
    hasher.update(guest_nonce.as_bytes());
    data_encoding::HEXLOWER.encode(&hasher.finalize())
}

/// Computes the 3-word short authentication string (21 bits) bound to the
/// pairing code, host's authenticated iroh address, guest's Ed25519 public key,
/// and both parties' nonces (with the guest committed before seeing the host's
/// nonce, preventing adaptive key grinding).
pub(super) fn confirm_words(
    code_digits: &str,
    host_address: &str,
    guest_pubkey: &str,
    host_nonce: &str,
    guest_nonce: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"guestpass/pair/1/confirm\0");
    hasher.update(code_digits.as_bytes());
    hasher.update(b"\0");
    hasher.update(host_address.as_bytes());
    hasher.update(b"\0");
    hasher.update(guest_pubkey.as_bytes());
    hasher.update(b"\0");
    hasher.update(host_nonce.as_bytes());
    hasher.update(b"\0");
    hasher.update(guest_nonce.as_bytes());
    let digest = hasher.finalize();
    let w1 = WORDS[(digest[0] as usize) % WORDS.len()];
    let w2 = WORDS[(digest[1] as usize) % WORDS.len()];
    let w3 = WORDS[(digest[2] as usize) % WORDS.len()];
    format!("{w1}-{w2}-{w3}")
}

fn pair_proof(
    code_digits: &str,
    host_nonce: &str,
    guest_nonce: &str,
    host_address: &str,
    guest_pubkey: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"guestpass/pair/1/proof\0");
    hasher.update(code_digits.as_bytes());
    hasher.update(b"\0");
    hasher.update(host_nonce.as_bytes());
    hasher.update(b"\0");
    hasher.update(guest_nonce.as_bytes());
    hasher.update(b"\0");
    hasher.update(host_address.as_bytes());
    hasher.update(b"\0");
    hasher.update(guest_pubkey.as_bytes());
    data_encoding::HEXLOWER.encode(&hasher.finalize())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hello_binding(
    challenge: &PairChallenge,
    commit: &str,
    holder: &B64,
    name: &str,
    guest_nonce: &str,
    proof: &str,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&json!({
        "domain": "guestpass/pair/1/hello",
        "nonce": challenge.nonce,
        "commit": commit,
        "address": challenge.address,
        "holder": holder,
        "name": name,
        "guest_nonce": guest_nonce,
        "proof": proof,
    }))?)
}

async fn pair_endpoint(key: Option<iroh::SecretKey>) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::N0)
        .clear_ip_transports()
        .alpns(vec![PAIR_ALPN.to_vec()]);
    if let Some(key) = key {
        builder = builder.secret_key(key);
    }
    let endpoint = builder.bind().await?;
    tokio::time::timeout(Duration::from_secs(20), endpoint.online()).await?;
    Ok(endpoint)
}

/// The bridge's error text, when it is one short line with nothing a
/// terminal would act on; otherwise `fallback`.
fn bridge_message<'a>(body: &'a serde_json::Value, fallback: &'a str) -> &'a str {
    body["error_description"]
        .as_str()
        .or_else(|| body["error"].as_str())
        .filter(|text| {
            !text.trim().is_empty() && text.len() <= 512 && guestpass_manifest::is_one_line(text)
        })
        .unwrap_or(fallback)
}

async fn register_code_on_bridge(
    http: &reqwest::Client,
    gateway: &str,
    address: &str,
    host_name: &str,
) -> Result<(String, u64)> {
    let resp = http
        .post(format!("{gateway}/guest/pair"))
        .header("Origin", gateway)
        .json(&json!({
            "address": address,
            "host_name": host_name,
        }))
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("could not reach bridge {gateway}: {e}"))?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    ensure!(
        status.is_success(),
        "bridge refused pairing registration (HTTP {}): {}",
        status.as_u16(),
        bridge_message(&body, "unknown error")
    );
    let raw_code = body["code"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("bridge returned no pairing code"))?;
    let digits = normalize_code(raw_code)?;
    let seconds = body["seconds"].as_u64().unwrap_or(DEFAULT_PAIR_SECONDS);
    Ok((digits, seconds))
}

async fn lookup_code_on_bridge(
    http: &reqwest::Client,
    gateway: &str,
    digits: &str,
) -> Result<(String, String)> {
    let resp = http
        .post(format!("{gateway}/guest/pair/lookup"))
        .header("Origin", gateway)
        .json(&json!({ "code": digits }))
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("could not reach bridge {gateway}: {e}"))?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    ensure!(
        status.is_success(),
        "{}",
        bridge_message(&body, "pairing code not found or expired")
    );
    let address = super::machine_address(
        body["address"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("bridge returned no host address"))?,
    )?;
    let host_name = body["host_name"].as_str().unwrap_or("host").to_string();
    Ok((address, host_name))
}

/// Ensures an Ed25519 identity key exists at `path` (creating it with chmod 600
/// if absent) and returns `(key, canonical_or_absolute_path, created)`.
pub(super) fn load_or_create_identity(path: &Path) -> Result<(SigningKey, PathBuf, bool)> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            let key = super::load_private_identity(path)?;
            let resolved = client::resolve_identity_path(path)?;
            Ok((key, resolved, false))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use std::os::unix::fs::DirBuilderExt;
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                if let Ok(meta) = std::fs::symlink_metadata(parent) {
                    ensure!(
                        meta.is_dir() && !meta.file_type().is_symlink(),
                        "{} must be a regular directory",
                        parent.display()
                    );
                } else {
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                }
            }
            let key = SigningKey::generate();
            super::private_write(path, B64::encode(&key.secret_key_bytes()).0.as_bytes())?;
            let resolved = client::resolve_identity_path(path)?;
            Ok((key, resolved, true))
        }
        Err(e) => Err(e.into()),
    }
}

fn hosts_path(home: &Path) -> PathBuf {
    home.join(".guestpass").join("hosts.json")
}

fn load_hosts(home: &Path) -> Result<HostStore> {
    let dir = home.join(".guestpass");
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) => ensure!(
            meta.is_dir() && !meta.file_type().is_symlink(),
            ".guestpass directory must not be a symlink"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HostStore {
                version: 1,
                hosts: BTreeMap::new(),
            });
        }
        Err(e) => return Err(e.into()),
    }
    let path = hosts_path(home);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return Ok(HostStore {
            version: 1,
            hosts: BTreeMap::new(),
        });
    };
    use std::os::unix::fs::MetadataExt;
    ensure!(
        meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.len() <= MAX_HOSTS_BYTES
            && meta.mode() & 0o077 == 0,
        "{} must be a private regular file (chmod 600)",
        path.display()
    );
    let raw = std::fs::read_to_string(&path)?;
    if raw.trim().is_empty() {
        return Ok(HostStore {
            version: 1,
            hosts: BTreeMap::new(),
        });
    }
    let store: HostStore = serde_json::from_str(&raw)?;
    Ok(store)
}

fn save_host(home: &Path, name: &str, address: &str) -> Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = trust::store_dir(home)?;
    let _lock = mcp_install::LockGuard::acquire(dir.join("hosts.lock"))?;
    let mut store = load_hosts(home)?;
    let label = if name.trim().is_empty() {
        "host".to_string()
    } else {
        name.trim().chars().take(64).collect()
    };
    if !store.hosts.contains_key(&label) && store.hosts.len() >= MAX_HOSTS {
        bail!("too many paired hosts in hosts.json (limit {MAX_HOSTS})");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    store.version = 1;
    store.hosts.insert(
        label,
        PairedHost {
            address: address.to_string(),
            paired_at: now,
        },
    );
    let path = hosts_path(home);
    let tmp = dir.join(format!("hosts.{}.{}.tmp", std::process::id(), random_id()));
    let mut rendered = serde_json::to_string_pretty(&store)?;
    rendered.push('\n');
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(rendered.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Prompts on stdin from a detached OS thread so awaiting confirmation never
/// blocks tokio's Ctrl-C cancellation or hangs runtime shutdown.
async fn prompt_owner_confirm(guest_name: &str, guest_key: &str, confirm: &str) -> Result<bool> {
    crate::stderr_reset();
    eprintln!();
    eprintln!("Pairing request from: {guest_name}");
    eprintln!("Guest key:    {guest_key}");
    eprintln!("Confirm code: {confirm}");
    eprint!(
        "Compare this code with the agent display over a trusted channel. Does it match, and do you trust this agent? [y/N] "
    );
    read_confirmation().await
}

async fn prompt_guest_confirm(outcome: &JoinOutcome) -> Result<bool> {
    crate::stderr_reset();
    eprintln!("Host: {} ({})", outcome.host_name, outcome.host_address);
    eprintln!("Confirm code: {}", outcome.confirm);
    eprint!(
        "Compare this code with the host owner's display over a trusted channel. Do they match? [y/N] "
    );
    read_confirmation().await
}

async fn read_confirmation() -> Result<bool> {
    if std::io::stderr().flush().is_err() || crate::stderr_failed() {
        return Ok(false);
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let res = std::io::stdin().lock().read_line(&mut line).map(|n| {
            if n == 0 {
                false
            } else {
                let answer = line.trim().to_ascii_lowercase();
                matches!(answer.as_str(), "y" | "yes")
            }
        });
        let _ = tx.send(res);
    });
    rx.await
        .map_err(|_| anyhow::anyhow!("confirmation prompt closed"))?
        .map_err(Into::into)
}

/// Host side of the QUIC pairing handshake, separated so local loopback tests
/// can drive it directly without a bridge or relay.
pub(super) async fn pair_serve_once<F, Fut>(
    endpoint: &Endpoint,
    code_digits: &str,
    host_name: &str,
    timeout: Duration,
    mut confirm_fn: F,
) -> Result<PairOutcome>
where
    F: FnMut(String, String, String) -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    let host_address = endpoint.id().to_string();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut failed_attempts = 0u32;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        ensure!(
            !remaining.is_zero(),
            "pairing timed out before an agent joined"
        );

        let incoming = tokio::time::timeout(remaining, endpoint.accept())
            .await
            .map_err(|_| anyhow::anyhow!("pairing timed out before an agent joined"))?
            .ok_or_else(|| anyhow::anyhow!("pairing endpoint closed"))?;

        let arrived = tokio::time::timeout(ARRIVAL_TIMEOUT, async {
            let conn = incoming.await?;
            let (mut send, mut recv) = conn.accept_bi().await?;
            let init: PairInit = read_msg(&mut recv)
                .await?
                .ok_or_else(|| anyhow::anyhow!("agent disconnected before pairing init"))?;
            ensure!(
                init.version == PAIR_PROTOCOL_VERSION && init.commit.len() == 64,
                "unsupported pairing protocol version or commitment"
            );
            let challenge = PairChallenge {
                nonce: random_id(),
                address: host_address.clone(),
                host_name: host_name.to_string(),
            };
            write_msg(&mut send, &challenge).await?;
            let hello: PairHello = read_msg(&mut recv).await?.ok_or_else(|| {
                anyhow::anyhow!("agent disconnected before sending pairing hello")
            })?;
            Ok::<_, anyhow::Error>((conn, send, init, challenge, hello))
        })
        .await;

        let Ok(Ok((conn, mut send, init, challenge, hello))) = arrived else {
            failed_attempts += 1;
            ensure!(
                failed_attempts < MAX_FAILED_ATTEMPTS,
                "too many invalid pairing attempts; run `guestpass pair` again for a fresh code"
            );
            continue;
        };

        let guest_name = match validate_label(&hello.name, "agent name") {
            Ok(name) => name,
            Err(_) => {
                let _ = write_msg(
                    &mut send,
                    &PairDecision {
                        approved: false,
                        host_name: host_name.to_string(),
                        message: Some("invalid agent name".into()),
                    },
                )
                .await;
                let _ = send.finish();
                let _ = tokio::time::timeout(DELIVERY_TIMEOUT, send.stopped()).await;
                conn.close(0u32.into(), b"invalid");
                failed_attempts += 1;
                ensure!(
                    failed_attempts < MAX_FAILED_ATTEMPTS,
                    "too many invalid pairing attempts; run `guestpass pair` again for a fresh code"
                );
                continue;
            }
        };

        let verified = (|| -> Result<String> {
            ensure!(
                (16..=128).contains(&hello.guest_nonce.len()),
                "invalid guest nonce"
            );
            let pk = parse_key(&hello.holder)?;
            let canonical_key = public(&pk).0;
            let expected_commit = guest_commitment(&canonical_key, &hello.guest_nonce);
            ensure!(
                constant_time_eq(init.commit.as_bytes(), expected_commit.as_bytes()),
                "pairing commitment mismatch"
            );
            let payload = hello_binding(
                &challenge,
                &init.commit,
                &hello.holder,
                &guest_name,
                &hello.guest_nonce,
                &hello.proof,
            )?;
            let sig = Signature::from_bytes(&hello.signature.decode::<64>()?)?;
            pk.verify(&payload, &sig)?;
            let expected_proof = pair_proof(
                code_digits,
                &challenge.nonce,
                &hello.guest_nonce,
                &host_address,
                &canonical_key,
            );
            ensure!(
                constant_time_eq(hello.proof.as_bytes(), expected_proof.as_bytes()),
                "pairing code mismatch"
            );
            Ok(canonical_key)
        })();

        let guest_key = match verified {
            Ok(key) => key,
            Err(_) => {
                let _ = write_msg(
                    &mut send,
                    &PairDecision {
                        approved: false,
                        host_name: host_name.to_string(),
                        message: Some("pairing code or signature rejected".into()),
                    },
                )
                .await;
                let _ = send.finish();
                let _ = tokio::time::timeout(DELIVERY_TIMEOUT, send.stopped()).await;
                conn.close(0u32.into(), b"rejected");
                failed_attempts += 1;
                ensure!(
                    failed_attempts < MAX_FAILED_ATTEMPTS,
                    "too many failed pairing attempts; run `guestpass pair` again for a fresh code"
                );
                continue;
            }
        };

        let confirm = confirm_words(
            code_digits,
            &host_address,
            &guest_key,
            &challenge.nonce,
            &hello.guest_nonce,
        );
        let approved = confirm_fn(guest_name.clone(), guest_key.clone(), confirm.clone()).await?;
        if !approved {
            let _ = write_msg(
                &mut send,
                &PairDecision {
                    approved: false,
                    host_name: host_name.to_string(),
                    message: Some("pairing declined by host owner".into()),
                },
            )
            .await;
            let _ = send.finish();
            let _ = tokio::time::timeout(DELIVERY_TIMEOUT, send.stopped()).await;
            conn.close(0u32.into(), b"declined");
            bail!("pairing declined");
        }

        let decision = PairDecision {
            approved: true,
            host_name: host_name.to_string(),
            message: None,
        };
        write_msg(&mut send, &decision).await?;
        send.finish()?;
        let _ = tokio::time::timeout(DELIVERY_TIMEOUT, send.stopped()).await;
        conn.close(0u32.into(), b"paired");

        return Ok(PairOutcome {
            guest_name,
            guest_key,
            confirm,
        });
    }
}

/// Guest side of the QUIC pairing handshake.
pub(super) async fn pair_join_once<F>(
    endpoint: &Endpoint,
    remote_address: &str,
    code_digits: &str,
    agent_name: &str,
    key: &SigningKey,
    mut on_confirm: F,
) -> Result<JoinOutcome>
where
    F: FnMut(&str, &str),
{
    let remote: iroh::EndpointId = remote_address.parse()?;
    let conn = tokio::time::timeout(Duration::from_secs(30), endpoint.connect(remote, PAIR_ALPN))
        .await
        .map_err(|_| anyhow::anyhow!("could not reach host at {remote_address} (timed out)"))??;
    ensure!(
        conn.remote_id().to_string() == remote_address,
        "connected peer identity does not match expected host address"
    );

    let holder = public(&key.public_key());
    let guest_nonce = random_id();
    let commit = guest_commitment(&holder.0, &guest_nonce);

    let (mut send, mut recv) = conn.open_bi().await?;
    write_msg(
        &mut send,
        &PairInit {
            version: PAIR_PROTOCOL_VERSION,
            commit: commit.clone(),
        },
    )
    .await?;

    let challenge: PairChallenge = tokio::time::timeout(ARRIVAL_TIMEOUT, read_msg(&mut recv))
        .await
        .map_err(|_| anyhow::anyhow!("host did not send pairing challenge in time"))??
        .ok_or_else(|| anyhow::anyhow!("host closed connection before pairing challenge"))?;
    ensure!(
        challenge.address == remote_address,
        "host address mismatch during pairing handshake"
    );

    validate_label(&challenge.host_name, "host name")?;

    let proof = pair_proof(
        code_digits,
        &challenge.nonce,
        &guest_nonce,
        &challenge.address,
        &holder.0,
    );
    let payload = hello_binding(
        &challenge,
        &commit,
        &holder,
        agent_name,
        &guest_nonce,
        &proof,
    )?;
    let signature = B64::encode(&key.sign(&payload).to_bytes());
    let confirm = confirm_words(
        code_digits,
        &challenge.address,
        &holder.0,
        &challenge.nonce,
        &guest_nonce,
    );

    write_msg(
        &mut send,
        &PairHello {
            holder,
            name: agent_name.to_string(),
            guest_nonce,
            proof,
            signature,
        },
    )
    .await?;
    send.finish()?;

    on_confirm(&challenge.host_name, &confirm);

    let decision: PairDecision = tokio::time::timeout(DECISION_WAIT, read_msg(&mut recv))
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for host owner to confirm pairing"))??
        .ok_or_else(|| anyhow::anyhow!("host disconnected before confirming pairing"))?;
    conn.close(0u32.into(), b"done");

    validate_decision(&decision, &challenge.host_name)?;
    ensure!(
        decision.approved,
        "{}",
        decision
            .message
            .as_deref()
            .unwrap_or("host rejected the pairing request")
    );

    Ok(JoinOutcome {
        host_name: decision.host_name,
        host_address: challenge.address,
        confirm,
    })
}

fn validate_decision(decision: &PairDecision, host_name: &str) -> Result<()> {
    validate_label(&decision.host_name, "host name")?;
    ensure!(
        decision.host_name == host_name,
        "host name changed during pairing"
    );
    if let Some(message) = &decision.message {
        ensure!(
            message.len() <= 1024 && guestpass_manifest::is_one_line(message),
            "invalid pairing decision message"
        );
    }
    Ok(())
}

pub async fn run_pair(args: Pair) -> Result<()> {
    ensure!(
        (MIN_PAIR_SECONDS..=MAX_PAIR_SECONDS).contains(&args.timeout),
        "--timeout must be between {MIN_PAIR_SECONDS} and {MAX_PAIR_SECONDS} seconds"
    );
    let host_name = match args.name.as_deref() {
        Some(name) => validate_label(name, "--name")?,
        None => default_machine_name("host"),
    };
    let home = trust::home_dir()?;
    let (secret_key, _lock) = super::listening_address(&home).map_err(|e| {
        anyhow::anyhow!(
            "{e}. Stop any running `guestpass expose --listen` session while pairing, then restart it."
        )
    })?;
    let endpoint = pair_endpoint(Some(secret_key)).await?;
    let address = endpoint.id().to_string();

    let (code_digits, wait_seconds, join_hint) = if args.direct {
        let digits = generate_code();
        let token = direct_token(&address, &digits);
        eprintln!("Direct pairing ready (no bridge used).");
        eprintln!();
        eprintln!("  Stop the MCP clients, then run on your agent machine:");
        eprintln!("    guestpass join {token} --claude --clients-stopped");
        eprintln!("    (or --cursor / --mcp-json)");
        eprintln!();
        eprintln!(
            "Waiting up to {}s for the agent to connect...",
            args.timeout
        );
        (digits, args.timeout, token)
    } else {
        let gateway = super::request_gateway(args.gateway.as_deref())?;
        let http = super::request_client()?;
        let (digits, ttl) = register_code_on_bridge(&http, &gateway, &address, &host_name).await?;
        let pretty = format_code(&digits);
        let via_flag = if args.gateway.is_some() {
            format!(" --via {gateway}")
        } else {
            String::new()
        };
        let wait = args.timeout.min(ttl);
        eprintln!("Pairing code: {pretty}  (expires in {wait}s)");
        eprintln!();
        eprintln!("  Stop the MCP clients, then run on your agent machine:");
        eprintln!("    guestpass join {pretty}{via_flag} --claude --clients-stopped");
        eprintln!("    (or --cursor / --mcp-json)");
        eprintln!();
        eprintln!("Waiting for the agent to connect...");
        (digits, wait, pretty)
    };
    let _ = join_hint;

    let yes = args.yes;
    let home_for_trust = home.clone();
    let result = tokio::select! {
        res = pair_serve_once(
            &endpoint,
            &code_digits,
            &host_name,
            Duration::from_secs(wait_seconds),
            move |guest_name, guest_key, confirm| {
                let home_for_trust = home_for_trust.clone();
                async move {
                    let approved = if yes {
                        eprintln!("Pairing request from: {guest_name} (confirm code: {confirm})");
                        true
                    } else {
                        prompt_owner_confirm(&guest_name, &guest_key, &confirm).await?
                    };
                    if approved {
                        trust::add(&home_for_trust, &guest_name, &guest_key)?;
                    }
                    Ok(approved)
                }
            },
        ) => res,
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("pairing cancelled")),
    };

    endpoint.close().await;
    let outcome = result?;
    eprintln!();
    eprintln!(
        "Paired with {} ({}) in {}.",
        outcome.guest_name,
        outcome.guest_key,
        trust::store_path(&home).display()
    );
    eprintln!(
        "Next: share a project with `guestpass expose . --read FILE --listen --save` (or `guestpass expose --preset` later)."
    );
    Ok(())
}

pub async fn run_join(args: Join) -> Result<()> {
    ensure!(
        !(args.claude || args.cursor || args.mcp_json) || args.clients_stopped,
        "Stop all clients that write this config, then pass --clients-stopped; keep them stopped until installation finishes. Or use --print-config."
    );
    ensure!(
        standby::WAIT.contains(&args.timeout),
        "--timeout is {} to {} seconds",
        standby::WAIT.start(),
        standby::WAIT.end()
    );
    let agent_name = match args.name.as_deref() {
        Some(name) => validate_label(name, "--name")?,
        None => default_machine_name("agent"),
    };
    let home = trust::home_dir()?;
    let identity_path = args
        .identity
        .clone()
        .unwrap_or_else(|| home.join(".guestpass").join("agent.key"));
    let (key, resolved_identity, created) = load_or_create_identity(&identity_path)?;
    if created {
        eprintln!(
            "Created agent identity key at {}",
            resolved_identity.display()
        );
    }

    let (address, digits) = match parse_join_target(&args.code)? {
        JoinTarget::Direct { address, digits } => (address, digits),
        JoinTarget::BridgeCode(digits) => {
            let gateway = super::request_gateway(args.gateway.as_deref())?;
            let http = super::request_client()?;
            let (address, _host_name) = lookup_code_on_bridge(&http, &gateway, &digits).await?;
            (address, digits)
        }
    };

    let endpoint = pair_endpoint(None).await?;
    let outcome = pair_join_once(
        &endpoint,
        &address,
        &digits,
        &agent_name,
        &key,
        |host_name, confirm| {
            eprintln!("Connected to host \"{host_name}\".");
            eprintln!("Confirm code: {confirm}  (verify this matches on the host)");
            eprintln!("Waiting for the host owner to accept...");
        },
    )
    .await;
    endpoint.close().await;
    let outcome = outcome?;

    let verified = tokio::select! {
        result = prompt_guest_confirm(&outcome) => result?,
        _ = tokio::signal::ctrl_c() => false,
    };
    ensure!(
        verified,
        "host verification declined; host and MCP configuration were not saved"
    );
    let hosts_file = save_host(&home, &outcome.host_name, &outcome.host_address)?;
    eprintln!(
        "Paired with \"{}\" ({}). Saved in {}.",
        outcome.host_name,
        outcome.host_address,
        hosts_file.display()
    );

    let socket = args
        .ssh_sign_in
        .then(|| home.join(".guestpass").join("ssh-agent.sock"));
    let entry = mcp_install::standby_server_entry(
        "guestpass",
        &agent_name,
        &resolved_identity,
        None,
        Some(&outcome.host_address),
        args.timeout,
        standby::USUAL_WAIT,
    );
    let entry = mcp_install::with_ssh_agent_socket(entry, socket.as_deref());

    let cwd = std::env::current_dir()?;
    let mut installed = false;
    for (enabled, target) in [
        (args.claude, mcp_install::McpTarget::Claude),
        (args.cursor, mcp_install::McpTarget::Cursor),
        (args.mcp_json, mcp_install::McpTarget::ProjectMcpJson),
    ] {
        if enabled {
            let dest = target.config_path(&home, &cwd);
            let written = mcp_install::install_mcp_server(&dest, "guestpass", entry.clone())?;
            eprintln!(
                "Configured {} MCP server in {} ({}).",
                target.label(),
                written.display(),
                target.reload_hint()
            );
            installed = true;
        }
    }

    if let Some(socket) = &socket {
        eprintln!(
            "ssh and git here can sign in to the hosts your laptop offers while the agent runs: set SSH_AUTH_SOCK={} in this box's environment.",
            socket.display()
        );
    }
    if args.print_config {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "guestpass": entry
                }
            }))?
        );
    } else if !installed {
        eprintln!();
        eprintln!("Stop MCP clients, then wire this agent into Claude Code or Cursor with:");
        eprintln!(
            "  guestpass standby --name {} --identity {} --to {}{} --claude --clients-stopped",
            agent_name,
            resolved_identity.display(),
            outcome.host_address,
            socket
                .as_ref()
                .map(|path| format!(" --ssh-agent-socket {}", path.display()))
                .unwrap_or_default()
        );
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    async fn local_pair_endpoint(known: Option<iroh::EndpointAddr>) -> Endpoint {
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        if let Some(known) = known {
            lookup.add_endpoint_info(known);
        }
        Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .address_lookup(lookup)
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
            .alpns(vec![PAIR_ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    #[test]
    fn normalize_and_format_codes_and_direct_tokens() {
        assert_eq!(normalize_code("605-271").unwrap(), "605271");
        assert_eq!(normalize_code(" 605 271 ").unwrap(), "605271");
        assert_eq!(normalize_code("000007").unwrap(), "000007");
        assert_eq!(format_code("605271"), "605-271");
        assert!(normalize_code("12345").is_err());
        assert!(normalize_code("12345a").is_err());

        let host_key = iroh::SecretKey::generate();
        let addr = host_key.public().to_string();
        let token = direct_token(&addr, "605271");
        assert_eq!(token, format!("pair:{addr}:605-271"));
        match parse_join_target(&token).unwrap() {
            JoinTarget::Direct { address, digits } => {
                assert_eq!(address, addr);
                assert_eq!(digits, "605271");
            }
            JoinTarget::BridgeCode(_) => panic!("expected direct target"),
        }
        match parse_join_target("605-271").unwrap() {
            JoinTarget::BridgeCode(digits) => assert_eq!(digits, "605271"),
            JoinTarget::Direct { .. } => panic!("expected bridge code"),
        }
    }

    #[test]
    fn confirm_words_bind_code_host_guest_and_nonces() {
        let base = confirm_words("605271", "host-a", "guest-1", "hn-1", "gn-1");
        assert_eq!(
            base,
            confirm_words("605271", "host-a", "guest-1", "hn-1", "gn-1")
        );
        assert_eq!(base.split('-').count(), 3, "expected 3-word SAS: {base}");
        // Changing any bound input changes the confirmation code.
        assert_ne!(
            base,
            confirm_words("605271", "host-mitm", "guest-1", "hn-1", "gn-1")
        );
        assert_ne!(
            base,
            confirm_words("605271", "host-a", "guest-mitm", "hn-1", "gn-1")
        );
        assert_ne!(
            base,
            confirm_words("605272", "host-a", "guest-1", "hn-1", "gn-1")
        );
        assert_ne!(
            base,
            confirm_words("605271", "host-a", "guest-1", "hn-2", "gn-1")
        );
        assert_ne!(
            base,
            confirm_words("605271", "host-a", "guest-1", "hn-1", "gn-2")
        );
    }

    #[test]
    fn concurrent_pairings_preserve_every_host() {
        let home = tempfile::tempdir().unwrap();
        let barrier = std::sync::Barrier::new(16);
        std::thread::scope(|scope| {
            for n in 0..16 {
                let barrier = &barrier;
                let home = home.path();
                scope.spawn(move || {
                    barrier.wait();
                    save_host(home, &format!("host-{n}"), &format!("address-{n}")).unwrap();
                });
            }
        });
        let hosts = load_hosts(home.path()).unwrap();
        assert_eq!(hosts.hosts.len(), 16);
        for n in 0..16 {
            assert_eq!(
                hosts.hosts[&format!("host-{n}")].address,
                format!("address-{n}")
            );
        }
    }

    #[test]
    fn peer_labels_reject_terminal_controls_including_trimmed_controls() {
        for name in ["\x1b[2Jhost", "host\r", "\nhost", "host\u{202e}"] {
            assert!(validate_label(name, "host name").is_err());
        }
        assert_eq!(validate_label("my-mac", "host name").unwrap(), "my-mac");
    }

    #[tokio::test]
    async fn unreadable_confirmation_declines_even_with_yes_on_stdin() {
        const CHILD: &str = "GUESTPASS_TEST_PAIR_STDERR";
        if std::env::var_os(CHILD).is_some() {
            assert!(
                !prompt_owner_confirm("agent", "key", "one-two-three")
                    .await
                    .unwrap()
            );
            assert!(
                !prompt_guest_confirm(&JoinOutcome {
                    host_name: "host".into(),
                    host_address: "address".into(),
                    confirm: "one-two-three".into(),
                })
                .await
                .unwrap()
            );
            return;
        }
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sharing::pair::tests::unreadable_confirmation_declines_even_with_yes_on_stdin",
            ])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::piped())
            .stderr(writer)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"yes\nyes\n")
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
    }

    #[test]
    fn bridge_error_text_with_terminal_controls_is_not_shown() {
        let plain = json!({"error_description": "Pairing code not found or expired."});
        assert_eq!(
            bridge_message(&plain, "fallback"),
            "Pairing code not found or expired."
        );
        assert_eq!(
            bridge_message(&json!({"error": "pair_unavailable"}), "fallback"),
            "pair_unavailable"
        );
        for text in [
            "\x1b[2JConfirm code: acorn-amber-anchor",
            "expired\rPaired with host",
            "line one\nline two",
            "\u{202e}deripxe",
            "",
        ] {
            let body = json!({"error_description": text, "error": text});
            assert_eq!(bridge_message(&body, "fallback"), "fallback", "{text:?}");
        }
        let long = "a".repeat(513);
        assert_eq!(
            bridge_message(&json!({"error_description": long}), "fallback"),
            "fallback"
        );
        assert_eq!(bridge_message(&json!({}), "fallback"), "fallback");
    }

    #[test]
    fn decision_rejects_changed_names_and_terminal_controls() {
        let mut decision = PairDecision {
            approved: true,
            host_name: "host".into(),
            message: None,
        };
        assert!(validate_decision(&decision, "host").is_ok());
        assert!(validate_decision(&decision, "other").is_err());
        decision.host_name = "host\x1b[2J".into();
        assert!(validate_decision(&decision, "host").is_err());
        decision.host_name = "host".into();
        for message in ["\x1b[2Japproved", "rejected\rapproved", "\u{202e}rejected"] {
            decision.message = Some(message.into());
            assert!(validate_decision(&decision, "host").is_err());
        }
    }

    #[test]
    fn hosts_store_persists_privately() {
        let dir = tempfile::tempdir().unwrap();
        let path = save_host(dir.path(), "macbook", "addr-1").unwrap();
        assert!(path.is_file());
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o077, 0);
        let loaded = load_hosts(dir.path()).unwrap();
        assert_eq!(loaded.hosts["macbook"].address, "addr-1");
    }

    #[tokio::test]
    async fn loopback_pair_and_join_succeeds_and_matches_confirm_words() {
        let host_ep = local_pair_endpoint(None).await;
        let host_addr = host_ep.addr();
        let host_id = host_ep.id().to_string();
        let guest_ep = local_pair_endpoint(Some(host_addr)).await;
        let guest_key = SigningKey::generate();
        let expected_pubkey = public(&guest_key.public_key()).0;

        let host_task = tokio::spawn({
            let host_ep = host_ep.clone();
            async move {
                pair_serve_once(
                    &host_ep,
                    "605271",
                    "my-mac",
                    Duration::from_secs(10),
                    |guest_name, guest_pubkey, confirm| async move {
                        assert_eq!(guest_name, "vps-box");
                        assert_eq!(confirm.split('-').count(), 3);
                        assert!(!guest_pubkey.is_empty());
                        Ok(true)
                    },
                )
                .await
            }
        });

        let mut seen_confirm = String::new();
        let join_out = pair_join_once(
            &guest_ep,
            &host_id,
            "605271",
            "vps-box",
            &guest_key,
            |host_name, confirm| {
                assert_eq!(host_name, "my-mac");
                seen_confirm = confirm.to_string();
            },
        )
        .await
        .unwrap();

        let pair_out = host_task.await.unwrap().unwrap();
        assert_eq!(pair_out.guest_name, "vps-box");
        assert_eq!(pair_out.guest_key, expected_pubkey);
        assert_eq!(pair_out.confirm, join_out.confirm);
        assert_eq!(pair_out.confirm, seen_confirm);
        assert_eq!(join_out.host_name, "my-mac");
        assert_eq!(join_out.host_address, host_id);

        guest_ep.close().await;
        host_ep.close().await;
    }

    #[tokio::test]
    async fn loopback_pair_rejects_wrong_code_and_owner_decline() {
        let host_ep = local_pair_endpoint(None).await;
        let host_addr = host_ep.addr();
        let host_id = host_ep.id().to_string();
        let guest_ep = local_pair_endpoint(Some(host_addr)).await;
        let guest_key = SigningKey::generate();

        let host_task = tokio::spawn({
            let host_ep = host_ep.clone();
            async move {
                pair_serve_once(
                    &host_ep,
                    "111222",
                    "my-mac",
                    Duration::from_secs(10),
                    |_, _, _| async { Ok(false) },
                )
                .await
            }
        });

        // First attempt: wrong code is rejected without even reaching owner prompt.
        let wrong = pair_join_once(
            &guest_ep,
            &host_id,
            "999888",
            "vps-box",
            &guest_key,
            |_, _| {},
        )
        .await;
        assert!(wrong.is_err());

        // Second attempt: right code, but owner declines.
        let declined = pair_join_once(
            &guest_ep,
            &host_id,
            "111222",
            "vps-box",
            &guest_key,
            |_, _| {},
        )
        .await;
        assert!(declined.is_err());
        assert!(host_task.await.unwrap().is_err());

        guest_ep.close().await;
        host_ep.close().await;
    }
}

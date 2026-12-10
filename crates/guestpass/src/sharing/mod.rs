//! Multi-user sharing commands. The original GitHub `share` flow stays intact.
pub mod apparmor;
pub mod audit;
mod client;
pub mod control;
pub mod demo;
pub mod gateway;
mod github;
pub mod kubernetes;
pub mod mcp_install;
mod network;
mod owner;
pub mod pair;
mod picker;
pub mod postgres;
pub mod presets;
mod qr;
pub mod recipes;
mod remote;
pub mod servers;
mod sign_in;
pub mod ssh_agent;
pub mod standby;
pub mod support;
pub mod systemd;
pub mod tap;
pub mod telegram;
pub mod trust;
mod upstream;
mod wants;
use anyhow::{Result, ensure};
use clap::Args;
use guestpass_manifest::{FileId, Manifest, Network, PolicyRef, Target};
use guestpass_session::messages::B64;
use guestpass_session::room::{Evidence, Room, public};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};
use tenuo::SigningKey;
use tokio::sync::Mutex;

#[derive(Args, Clone)]
#[command(group(clap::ArgGroup::new("github_source").multiple(true)))]
pub struct Expose {
    #[command(flatten)]
    grants: crate::command_grants::CommandGrants,
    /// The project folder to share from.
    #[arg(default_value = ".")]
    project: PathBuf,
    /// A file to offer, as a path inside the project. Repeatable. Without
    /// it (and without --upstreams or --no-auto), the project's top-level
    /// configuration files are offered; more can be added on the dashboard.
    #[arg(long = "read", value_name = "FILE")]
    reads: Vec<String>,
    /// A folder whose files are offered for reading, each as --read offers
    /// one: the files it holds now, up to 50 in all, without those whose
    /// names mark secrets. Repeatable.
    #[arg(long = "read-dir", value_name = "DIR")]
    read_dirs: Vec<String>,
    /// A folder whose file names the guest may list, three levels deep, as
    /// a path inside the project (`.` for all of it). Names only: a file
    /// is read when it is offered with --read or --read-dir. Repeatable.
    #[arg(long = "list", value_name = "DIR")]
    lists: Vec<String>,
    /// Offer facts about this machine: its system and architecture, and
    /// the versions of the tools the project uses, such as Node and npm.
    #[arg(long)]
    env_info: bool,
    /// A command to offer, as a JSON array of its exact words, such as
    /// '["npm","run","build"]'. Repeatable. Runs offline in the sandbox.
    #[arg(long = "run-json", value_name = "JSON")]
    runs: Vec<String>,
    /// A command to offer on a server, run with your own ssh: a JSON
    /// object with name, host, host_key and command, and optionally sudo,
    /// ask and timeout_s. Repeatable. `guestpass preset new NAME --from
    /// servers` writes these for you.
    #[arg(long = "server-json", value_name = "JSON", value_parser = servers::ServerCommand::parse)]
    servers: Vec<servers::ServerCommand>,
    /// Let `ssh` and `git` on the guest's side sign in to this host with
    /// your SSH key, through `guestpass ssh-agent` there. The key stays in
    /// your SSH agent, and the host must be in your known_hosts. Each
    /// sign-in asks you first. Repeatable.
    #[arg(long = "ssh-sign-in", value_name = "HOST")]
    ssh_sign_in: Vec<String>,
    /// The key for --ssh-sign-in, when your SSH agent holds more than one:
    /// its .pub file, or its SHA256 fingerprint.
    #[arg(long, value_name = "KEY")]
    ssh_key: Option<String>,
    /// Sign in to the --ssh-sign-in hosts without asking you each time.
    #[arg(long)]
    ssh_sign_in_without_asking: bool,
    /// Do not offer the project's configuration files on their own: only
    /// what you name is offered.
    #[arg(long)]
    no_auto: bool,
    /// Share the tools of MCP servers: a file with an `mcpServers` object
    /// (`command` and `args`, or `url`).
    #[arg(long, value_name = "FILE")]
    upstreams: Option<PathBuf>,
    /// Share read-only GitHub tools for one repository, with your own
    /// GitHub sign-in kept on this machine. OWNER/REPO, or no value (or
    /// `.`) inside a checkout to use its `origin` remote.
    #[arg(
        long,
        value_name = "OWNER/REPO",
        num_args = 0..=1,
        default_missing_value = ".",
        conflicts_with = "public_demo",
        group = "github_source"
    )]
    github: Option<String>,
    /// With --github: hold the tools to one pull request, its diff, its
    /// comments and the logs of its checks.
    #[arg(long, value_name = "NUMBER", requires = "github_source")]
    pr: Option<u64>,
    /// With --github: also offer posting a comment on a pull request or
    /// an issue. Each comment waits for your approval, and nothing else
    /// is written: no merge, push or close.
    #[arg(long, requires = "github_source")]
    allow_comments: bool,
    /// With --github: a private file that holds the GitHub token to use,
    /// instead of GITHUB_TOKEN or the one `gh` has.
    #[arg(long, value_name = "FILE", requires = "github_source")]
    github_token_file: Option<PathBuf>,
    #[arg(long, value_name = "URL", requires = "github_source", hide = true)]
    github_api_url: Option<String>,
    /// The bridge that gives your guests a link to open and a remote MCP
    /// address, such as https://guest.tenuo.ai. The GUESTPASS_BRIDGE
    /// environment variable sets it too. Without one, guests connect with
    /// `guestpass connect`. `--gateway` and GUESTPASS_GATEWAY are the
    /// earlier names, and still work.
    #[arg(long = "via", alias = "bridge", alias = "gateway", value_name = "URL")]
    gateway: Option<String>,
    /// How long the session lasts, in seconds (default 1800).
    #[arg(long)]
    seconds: Option<u64>,
    /// Where to write the session's record. An existing file is never
    /// overwritten.
    #[arg(long, value_name = "FILE", conflicts_with = "evidence_dir")]
    evidence: Option<PathBuf>,
    /// Directory where each session writes a new `sharing-<id>.json` record.
    /// Safe for services that restart or rotate sessions with `--keep-listening`.
    #[arg(long, value_name = "DIR", conflicts_with = "evidence")]
    evidence_dir: Option<PathBuf>,
    /// For a server without a browser: write the private file that
    /// `guestpass owner` uses to run this session. Never overwritten.
    #[arg(long, value_name = "FILE")]
    control_file: Option<PathBuf>,
    /// Open the dashboard in your browser.
    #[arg(long, conflicts_with_all = ["control_file", "public_demo"])]
    open: bool,
    /// Run a public demo: every visitor of the gateway's /demo page is
    /// admitted without your approval, for ten minutes, to the files and
    /// exact commands given with --read, --run-json, or after `--`. This
    /// session's public address is written to FILE, for the gateway's
    /// --demo-file. Share nothing private.
    #[arg(long, value_name = "FILE")]
    public_demo: Option<PathBuf>,
    /// Answer a request for a guestpass: the link someone sent you, such as
    /// https://guest.tenuo.ai/r/CODE. Its gateway is used, and the request
    /// waits on your dashboard for the files and commands you approve.
    #[arg(long = "for", value_name = "LINK", conflicts_with = "public_demo")]
    request: Option<String>,
    /// With --for: answer the request without asking, when it comes from a
    /// key you keep with `guestpass trust` and you named what to offer
    /// with --read, --run-json, --upstreams or after `--`. Everything
    /// named goes into the guestpass, for 15 minutes.
    #[arg(long, requires = "request")]
    approve_trusted: bool,
    /// Let in the guest who holds this key without asking, for a session
    /// with nobody at it, such as a CI job. KEY is the public key that
    /// `guestpass identity` prints. Repeatable. The session prints one
    /// `guestpass connect` line for each key, which no other key can use.
    /// That guest's pass holds everything named with --read, --run-json,
    /// --upstreams or after `--`, until the session ends.
    #[arg(
        long,
        value_name = "KEY",
        allow_hyphen_values = true,
        conflicts_with_all = ["request", "public_demo"]
    )]
    admit: Vec<String>,
    /// A key that owns this session from another machine: its holder
    /// answers a guest's requests for one more file, folder listing or
    /// command with `guestpass owner --remote`. KEY is the public key that
    /// `guestpass identity` prints, and never one named with --admit: the
    /// key that answers is not the key that asks.
    #[arg(
        long,
        value_name = "KEY",
        allow_hyphen_values = true,
        conflicts_with_all = ["request", "public_demo"]
    )]
    owner: Option<String>,
    /// Let a guest named with --admit ask for one more file, folder listing
    /// or command while the session runs. Its own guestpass asks the person
    /// at its keyboard, in the agent's window, and a yes adds the item. With
    /// --owner, the owner key answers instead.
    #[arg(long, requires = "admit")]
    allow_requests: bool,
    /// Wait for requests from the keys you keep with `guestpass trust`.
    /// This machine gets an address that stays the same from one session
    /// to the next; a guest who has it asks with `guestpass request --to
    /// ADDRESS`, and no link is sent. Each request waits for your answer,
    /// on the dashboard, with `guestpass owner`, or on your phone with
    /// --telegram. Its guestpass holds everything named with --read,
    /// --run-json, --upstreams or after `--`, for 15 minutes. A key you
    /// do not keep is refused without a word to you.
    #[arg(long, conflicts_with_all = ["request", "public_demo"])]
    listen: bool,
    /// With --listen: when a session reaches its deadline (default 24 hours),
    /// seal its signed record and immediately start a fresh session on the
    /// same persistent address until stopped with Ctrl-C, SIGTERM or
    /// `guestpass owner stop`.
    #[arg(long, conflicts_with_all = ["evidence", "request", "public_demo"])]
    keep_listening: bool,
    /// Answer from your Telegram: guests who wait to be let in, and calls
    /// that wait for your approval, each shown whole. Link a bot of your
    /// own first with `guestpass telegram link`. Tools wait for your
    /// approval when the --upstreams file lists them under "ask".
    #[arg(long, conflicts_with = "public_demo")]
    telegram: bool,
    /// Save this session's flags as a private preset in ~/.guestpass/presets.json
    /// (keyed by project directory, or under NAME if given).
    #[arg(
        long,
        value_name = "NAME",
        num_args = 0..=1,
        default_missing_value = "",
        conflicts_with = "public_demo"
    )]
    save: Option<String>,
    /// Load a saved preset from ~/.guestpass/presets.json (for this project
    /// directory, or under NAME if given). Extra flags on the command line merge
    /// with the preset.
    #[arg(
        long,
        value_name = "NAME",
        num_args = 0..=1,
        default_missing_value = "",
        conflicts_with = "public_demo",
        group = "github_source"
    )]
    preset: Option<String>,
    /// A command to offer, after `--`, such as `-- npm run build`. Runs
    /// offline in the sandbox, with these words and no others.
    #[arg(last = true, value_name = "COMMAND")]
    command: Vec<String>,
    /// `guestpass demo`: the session stays on this machine, and a script
    /// plays the guest.
    #[arg(skip)]
    demo: bool,
}
/// How long a guestpass lasts when its owner says nothing else.
pub(super) const PASS_SECONDS: u64 = 900;
/// How long a session that answers without asking waits before it offers
/// the bridge a guestpass it could not take.
const OFFER_AGAIN: std::time::Duration = std::time::Duration::from_secs(15);
/// The bridge could not be reached, or was busy: it is not known whether
/// it took the approval, and it did not refuse it. The grant is kept.
#[derive(Debug)]
struct Undelivered;
impl std::fmt::Display for Undelivered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the gateway could not be reached or was busy, so it is not known whether it took the approval. The grant is kept: approve again to retry, or revoke it",
        )
    }
}
impl std::error::Error for Undelivered {}
/// The request has its answer, and the bridge took it: this guestpass.
#[derive(Debug)]
struct AlreadyApproved(String);
impl std::fmt::Display for AlreadyApproved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this request was already approved")
    }
}
impl std::error::Error for AlreadyApproved {}
/// A request for a guestpass this session was started to answer.
pub(super) struct Asked {
    code: String,
    /// The name the requester typed at the gateway. Not verified.
    name: String,
    /// One line the asker wrote on what they need. A hint, not verified.
    want: Option<String>,
    /// The key the grant is made for.
    holder: B64,
    /// Whether the asker holds that key themselves. Then the gateway only
    /// passes the request and the answer: it signs nothing and sees no call.
    self_held: bool,
    /// The items the owner named when they started the session. The
    /// dashboard starts with exactly those chosen: files guestpass
    /// suggested on its own start unchosen, also next to a command the
    /// owner named.
    named: Vec<u32>,
    /// The grant made for it, and whether its gateway has taken it.
    grant: std::sync::Mutex<Option<(String, bool)>>,
    /// One approval at a time.
    turn: Mutex<()>,
}
/// A request link, as its gateway and its code.
fn request_link(link: &str) -> Result<(String, String)> {
    const SHAPE: &str = "--for takes the link you were sent, such as https://guest.tenuo.ai/r/CODE";
    let url = reqwest::Url::parse(link.trim()).map_err(|_| anyhow::anyhow!(SHAPE))?;
    let code = url.path().strip_prefix("/r/").unwrap_or("");
    ensure!(
        (6..=32).contains(&code.len())
            && code.chars().all(|c| c.is_ascii_alphanumeric())
            && url.query().is_none(),
        SHAPE
    );
    let origin = url.origin().ascii_serialization();
    Ok((gateway::public_url(&origin)?, code.to_string()))
}
/// Asks a request's gateway who asked and which key to grant to.
async fn asked(gateway: &str, code: &str) -> Result<Asked> {
    let answer = http_client_builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?
        .get(format!("{gateway}/host/request"))
        .query(&[("id", code)])
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("the gateway of this request could not be reached"))?;
    ensure!(
        answer.status().is_success(),
        "this request has expired, was already answered, or does not exist: ask for a new link"
    );
    let answer: serde_json::Value = answer.json().await?;
    // The limit a guest's name has in a session.
    let name = answer["name"].as_str().unwrap_or("").to_string();
    ensure!(
        !name.is_empty() && name.len() <= 80 && guestpass_manifest::is_one_line(&name),
        "the request has no usable name"
    );
    let holder = asker_key(&answer["holder"])?;
    let self_held = answer["custody"].as_str() == Some("self");
    let want = answer["want"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 120 && guestpass_manifest::is_one_line(s))
        .map(String::from);
    Ok(Asked {
        code: code.into(),
        name,
        want,
        holder,
        self_held,
        named: Vec::new(),
        grant: std::sync::Mutex::new(None),
        turn: Mutex::new(()),
    })
}
/// The link an asker sends, made here from the gateway they named and the
/// code that gateway gave. What the gateway calls the link is not used:
/// the asker is shown this text and told to send it on, and a line of the
/// gateway's making has no place there. The code has the form the owner's
/// side asks of one.
fn request_url(gateway: &str, code: &str) -> Result<String> {
    // The code itself is checked, as given: a link built from it and then
    // parsed would read past a `#` and whatever follows it.
    ensure!(
        (6..=32).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric()),
        "the gateway's answer names no usable request"
    );
    let link = format!("{gateway}/r/{code}");
    let (_, parsed) = request_link(&link)
        .map_err(|_| anyhow::anyhow!("the gateway's answer names no usable request"))?;
    ensure!(
        parsed == code,
        "the gateway's answer names no usable request"
    );
    Ok(link)
}
/// The owner's answer as a gateway handed it on: the ticket in its one
/// form, and the key of the machine that answered. That key is shown to
/// the asker, so it is a key or the answer is refused.
fn answered(ticket: &str) -> Result<(String, String)> {
    let mut ticket = Ticket::parse(ticket)?;
    let host = public(
        &guestpass_session::room::parse_key(&ticket.root)
            .map_err(|_| anyhow::anyhow!("the answer names no usable key"))?,
    );
    ticket.root = host.clone();
    Ok((ticket.encode()?, host.0))
}
/// The asker's key as a gateway gave it, in the one form a key has. The
/// owner is shown it before they approve, and it comes from whatever
/// gateway the link names: anything that is not a key is refused, so no
/// text of the gateway's making reaches the owner's terminal.
fn asker_key(given: &serde_json::Value) -> Result<B64> {
    let key = given
        .as_str()
        .and_then(|text| guestpass_session::room::parse_key(&B64(text.into())).ok())
        .ok_or_else(|| anyhow::anyhow!("the request has no usable key"))?;
    Ok(public(&key))
}
/// What a yes in the terminal or `--approve-trusted` puts into a
/// guestpass: what the owner named. The files guestpass picked stay on
/// offer for the dashboard and are never approved in one go.
fn named_items(
    manifest: &Manifest,
    picked: &std::collections::BTreeSet<String>,
) -> Vec<(u32, String)> {
    manifest
        .items
        .iter()
        .filter(|item| !matches!(&item.target, Target::Read { path, .. } if picked.contains(path)))
        .map(|item| {
            let what = match &item.target {
                Target::Read { path, .. } => format!("read {path}"),
                Target::Run {
                    argv,
                    params,
                    host_grants,
                    ..
                } => {
                    let mut description = format!(
                        "run {}",
                        guestpass_manifest::format_run_command(argv, params)
                    );
                    if let Some(grants) = host_grants {
                        description.push_str(&format!(" ({})", grants.describe()));
                    }
                    description
                }
                Target::Mcp { server, tool, .. } => format!("tool {server}/{tool}"),
                Target::List { path, .. } => format!("list {path}"),
                Target::Stat { path, .. } => format!("stat {path}"),
                Target::EnvInfo => "tool versions".to_string(),
                target @ Target::Remote { .. } => format!(
                    "run {}",
                    guestpass_manifest::remote_summary(target).unwrap_or_default()
                ),
                target @ Target::SignIn { .. } => {
                    guestpass_manifest::sign_in_summary(target).unwrap_or_default()
                }
            };
            (item.id, what)
        })
        .collect()
}
/// Whether `--approve-trusted` may answer a request without asking: the
/// owner named what to offer, and keeps the asker's key.
fn known_key_may_be_answered(
    named_scope: bool,
    named: &[(u32, String)],
    known_as: Option<&str>,
    holder: &str,
) -> Result<()> {
    ensure!(
        named_scope && !named.is_empty(),
        "--approve-trusted answers without asking: name what to offer with --read, --run-json, --upstreams, --github or -- <command>"
    );
    ensure!(
        known_as.is_some(),
        "--approve-trusted: the request comes from a key you do not keep ({holder}). Keep it with `guestpass trust add NAME {holder}`, or approve the request yourself"
    );
    Ok(())
}
/// A tool result from its JSON, as the SDK's type. A host or upstream
/// answers in the shape of an older protocol revision, without
/// `resultType`. Revision 2026-07-28 requires it in every result, so it is
/// set here; the SDK takes it out again for a peer on an older revision.
pub(super) fn tool_result(
    value: serde_json::Value,
) -> serde_json::Result<rmcp::model::CallToolResult> {
    let mut result: rmcp::model::CallToolResult = serde_json::from_value(value)?;
    result
        .result_type
        .get_or_insert(rmcp::model::ResultType::COMPLETE);
    Ok(result)
}
/// Where a public demo's host is reached: public values, read by a gateway.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DemoHost {
    pub version: u32,
    pub endpoint: String,
    pub root: B64,
    /// What a visit may read and run, for the gateway's page to show.
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub commands: Vec<String>,
}
#[derive(Args)]
pub struct Connect {
    /// The guestpass you were sent: the text that starts with `guestpass2:`.
    ticket: String,
    /// A key of your own from `guestpass identity`, in a private file. A
    /// guestpass that was passed on to you needs the key it was made for.
    /// For any other, a key is made the first time and kept for it.
    #[arg(long, value_name = "FILE")]
    identity: Option<PathBuf>,
    /// Print the MCP configuration to paste into your agent, and exit.
    #[arg(long, conflicts_with_all = ["claude", "codex", "agent"])]
    print_config: bool,
    /// Start Claude Code with this guestpass as its only MCP server.
    #[arg(long, conflicts_with_all = ["agent", "codex"])]
    claude: bool,
    /// Start Codex with this guestpass in place of the MCP servers in
    /// `~/.codex/config.toml`. Codex keeps its own built-in tools.
    #[arg(long, conflicts_with = "agent")]
    codex: bool,
    /// Start another agent, after `--`. `{mcp-config}` in the command is
    /// replaced with the path of a temporary MCP configuration file.
    #[arg(last = true, value_name = "AGENT")]
    agent: Vec<String>,
}
#[derive(Args)]
pub struct Identity {
    /// Where to write a new key, in a file only you can read. Without it the
    /// key is `~/.guestpass/ci.key`, made the first time and reused after.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}
#[derive(Args)]
pub struct RequestPass {
    /// Your name, as the owner will see it. It is not verified. Not
    /// needed with --to: there the owner sees the name they keep your
    /// key under.
    #[arg(long, required_unless_present = "to")]
    name: Option<String>,
    /// Ask a machine that waits for requests, at the address its owner
    /// gave you, instead of making a link. The owner is asked on their
    /// side, and must keep your key with `guestpass trust`. No gateway
    /// takes part.
    #[arg(long, value_name = "ADDRESS", conflicts_with = "gateway")]
    to: Option<String>,
    /// Your key, in a private file: `guestpass identity --out FILE` makes
    /// one. Your calls are signed with it, on this machine.
    #[arg(long, value_name = "FILE")]
    identity: PathBuf,
    /// The bridge that passes your request to the owner and their answer
    /// back. It does not hold your key and sees none of your calls. The
    /// GUESTPASS_BRIDGE environment variable sets it too; without either,
    /// https://guest.tenuo.ai. `--gateway` and GUESTPASS_GATEWAY are the
    /// earlier names, and still work.
    #[arg(long = "via", alias = "bridge", alias = "gateway", value_name = "URL")]
    gateway: Option<String>,
    /// One line for the owner on what you need, such as "the build log".
    /// It is a hint: the owner decides what to offer.
    #[arg(long, value_name = "TEXT")]
    want: Option<String>,
    /// How long to wait for the owner's answer, in seconds.
    #[arg(long, default_value_t = 900)]
    timeout: u64,
    /// When the owner has answered, print the `guestpass connect` ticket
    /// and stop, without connecting.
    #[arg(long, conflicts_with_all = ["claude", "agent"])]
    ticket_only: bool,
    /// When the owner has answered, open Claude Code on the guestpass and
    /// nothing else.
    #[arg(long, conflicts_with = "agent")]
    claude: bool,
    /// When the owner has answered, start this agent command, after `--`.
    /// `{mcp-config}` in it becomes the path of a temporary MCP
    /// configuration file.
    #[arg(last = true, value_name = "AGENT")]
    agent: Vec<String>,
}
#[derive(Args)]
pub struct VerifyRoom {
    /// The record: the file downloaded from the dashboard, or the one the
    /// session wrote in the project's `.guestpass` folder.
    file: PathBuf,
    // Keys and ids are base64url text: one in 64 starts with a hyphen.
    /// The session's key, as the dashboard shows it.
    #[arg(long, allow_hyphen_values = true, value_name = "KEY")]
    root: String,
    /// Accept a record without its closing entry, such as one from a
    /// session that is still running or was cut short.
    #[arg(long)]
    allow_incomplete: bool,
}
#[derive(Args)]
pub struct SummaryRoom {
    /// The record file to summarize without verifying signatures.
    file: PathBuf,
}
/// Evidence that verifies as far as it goes but does not end with the
/// closing checkpoint: the session was cut short, or the file was.
pub(super) const INCOMPLETE: &str = "the evidence has no closing checkpoint: the session or the file was cut short. \
     Pass --allow-incomplete to accept the part that is there";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Ticket {
    version: u32,
    endpoint: String,
    root: B64,
    id: String,
    secret: Option<String>,
}
impl Ticket {
    fn encode(&self) -> Result<String> {
        Ok(format!(
            "guestpass2:{}",
            B64::encode(&serde_json::to_vec(self)?).0
        ))
    }
    /// Extract a `guestpass2:...` ticket from either a raw ticket string or a
    /// pasted gateway invitation URL (`https://.../#guestpass2:...`).
    fn extract(raw: &str) -> Result<&str> {
        let s = raw.trim();
        ensure!(s.len() < 8192, "invitation too large");
        if s.starts_with("guestpass2:") {
            return Ok(s);
        }
        if s.starts_with("https://") || s.starts_with("http://") {
            if let Some((_, fragment)) = s.split_once('#') {
                let fragment = fragment.trim();
                if fragment.starts_with("guestpass2:") {
                    return Ok(fragment);
                }
            }
            anyhow::bail!(
                "expected a guestpass2 invitation (or a gateway link ending in #guestpass2:...)"
            );
        }
        anyhow::bail!("expected a guestpass2 invitation")
    }
    fn parse(s: &str) -> Result<Self> {
        let raw = Self::extract(s)?;
        let encoded = raw
            .strip_prefix("guestpass2:")
            .ok_or_else(|| anyhow::anyhow!("expected a guestpass2 invitation"))?;
        let bytes = B64(encoded.into()).decode_vec().map_err(|_| {
            anyhow::anyhow!(
                "invalid guestpass2 invitation (the link may be truncated or corrupted)"
            )
        })?;
        let ticket: Self = serde_json::from_slice(&bytes).map_err(|_| {
            anyhow::anyhow!(
                "invalid guestpass2 invitation (the link may be truncated or corrupted)"
            )
        })?;
        ensure!(ticket.version == 2, "unsupported invitation version");
        Ok(ticket)
    }
}
/// The sharer's never-share list as this session has it: where it is
/// kept, and its patterns as read at the start plus those added since.
#[derive(Default)]
pub(super) struct NeverList {
    pub file: PathBuf,
    pub patterns: std::sync::Mutex<Vec<String>>,
}

pub(super) struct Host {
    room: Mutex<Room>,
    /// Behind a lock for one reason: a pattern added to the never-share
    /// list during the session takes effect at once.
    tools: std::sync::RwLock<guestpass_tools::RunContext>,
    never: NeverList,
    endpoint: String,
    control: String,
    evidence: PathBuf,
    execution: tokio::sync::Semaphore,
    /// One place for each guest connection being answered, held until its
    /// answer has arrived. A session that ends by itself waits for them.
    connections: Arc<tokio::sync::Semaphore>,
    // Close/export retains owner control until an explicit stop or process signal.
    retain_evidence: std::sync::atomic::AtomicBool,
    /// The dashboard has fetched the record of the session once it ended.
    record_sent: std::sync::atomic::AtomicBool,
    upstreams: upstream::Upstreams,
    gateway: Option<String>,
    /// The request this session answers, when started with `--for`.
    request: Option<Asked>,
    /// What a guest who asks this machine itself would get, when the
    /// session was started with `--listen`.
    listen: Option<std::collections::BTreeSet<u32>>,
    /// The key that may answer requests for more from another machine,
    /// when the session was started with `--owner`.
    owner: Option<B64>,
    /// Those requests, waiting or answered.
    wants: std::sync::Mutex<Vec<wants::Want>>,
    /// Requests are answered by the person at the guest's own keyboard,
    /// asked by its guestpass, when started with --allow-requests and no
    /// owner key.
    asks_guest: bool,
    /// Where the owner answers a request made at this machine's address,
    /// for the line printed when one arrives.
    answer_where: std::sync::OnceLock<AnswerWhere>,
}

/// Where a request made at this machine's address is answered.
struct AnswerWhere {
    /// The dashboard's address, or the descriptor `guestpass owner` reads.
    place: AnswerPlace,
    telegram: bool,
}

enum AnswerPlace {
    Dashboard(String),
    ControlFile(PathBuf),
}

impl AnswerWhere {
    /// Where a call that waits is answered, with the line to answer it.
    fn call_waits(&self, what: &str, id: &str) -> String {
        match &self.place {
            // The dashboard does not answer calls that wait: without a
            // control file, Telegram is where they are answered.
            AnswerPlace::Dashboard(_) => format!("{what} waits for your approval in Telegram."),
            AnswerPlace::ControlFile(path) => {
                let line = format!(
                    "{what} waits for your approval: guestpass owner --control-file {} approve-call {id}  (or deny-call). `status` shows its arguments",
                    crate::dev::demo::sh_quote(path)
                );
                if self.telegram {
                    format!("{line}, or answer in Telegram.")
                } else {
                    format!("{line}.")
                }
            }
        }
    }

    fn say(&self, id: &str, holder: &B64) -> String {
        let place = match &self.place {
            AnswerPlace::Dashboard(url) => format!("Answer it on the dashboard, {url}"),
            AnswerPlace::ControlFile(path) => {
                // Quoted for the shell, so the command pastes as printed.
                let path = crate::dev::demo::sh_quote(path);
                format!(
                    "Approve it with `guestpass owner --control-file {path} approve --holder {} {id}`, or refuse it with `guestpass owner --control-file {path} deny {id}`",
                    holder.0
                )
            }
        };
        if self.telegram {
            format!("{place}, or in Telegram.")
        } else {
            format!("{place}.")
        }
    }
}
/// Top-level manifest and configuration files offered automatically by
/// `guestpass expose` when the owner does not pass `--read`, `--upstreams`,
/// `--no-auto`, or `--public-demo`. Every match still goes through the
/// ceiling, never-share, size, and secret-file checks before being offered.
const AUTO_READ_CANDIDATES: &[&str] = &[
    // JavaScript / TypeScript
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "yarn.lock",
    "bun.lock",
    "tsconfig.json",
    "jsconfig.json",
    "vite.config.ts",
    "vite.config.js",
    "vite.config.mjs",
    "vite.config.cjs",
    "vitest.config.ts",
    "vitest.config.js",
    "vitest.config.mjs",
    "vitest.config.cjs",
    "next.config.ts",
    "next.config.js",
    "next.config.mjs",
    "next.config.cjs",
    "nuxt.config.ts",
    "nuxt.config.js",
    "nuxt.config.mjs",
    "nuxt.config.cjs",
    "astro.config.ts",
    "astro.config.js",
    "astro.config.mjs",
    "astro.config.cjs",
    "svelte.config.ts",
    "svelte.config.js",
    "svelte.config.mjs",
    "svelte.config.cjs",
    "webpack.config.ts",
    "webpack.config.js",
    "webpack.config.mjs",
    "webpack.config.cjs",
    "jest.config.ts",
    "jest.config.js",
    "jest.config.mjs",
    "jest.config.cjs",
    "eslint.config.ts",
    "eslint.config.js",
    "eslint.config.mjs",
    "eslint.config.cjs",
    "babel.config.json",
    "babel.config.js",
    "babel.config.mjs",
    "babel.config.cjs",
    "turbo.json",
    "biome.json",
    // Python
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "requirements-dev.txt",
    "Pipfile",
    "poetry.lock",
    "uv.lock",
    "pytest.ini",
    "ruff.toml",
    "mypy.ini",
    "tox.ini",
    // Rust
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "rust-toolchain",
    "clippy.toml",
    "rustfmt.toml",
    // Go
    "go.mod",
    "go.sum",
    "go.work",
    // Containers and build files
    "Dockerfile",
    "compose.yml",
    "compose.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
    "Makefile",
    "justfile",
    "README.md",
];

const MAX_AUTO_READS: usize = 32;

fn parse_run_argvs(runs: &[String], command: &[String]) -> Result<Vec<Vec<String>>> {
    let mut argvs = Vec::with_capacity(runs.len() + usize::from(!command.is_empty()));
    for run in runs {
        let argv: Vec<String> = serde_json::from_str(run).map_err(|_| {
            anyhow::anyhow!(
                "--run-json takes one command as a JSON array of strings, such as '[\"npm\",\"test\"]'"
            )
        })?;
        ensure!(
            !argv.is_empty(),
            "--run-json takes a non-empty command array"
        );
        argvs.push(argv);
    }
    if !command.is_empty() {
        argvs.push(command.to_vec());
    }
    Ok(argvs)
}

fn discover_read_targets(tools: &guestpass_tools::RunContext) -> Vec<Target> {
    use std::collections::BTreeSet;
    use std::os::unix::fs::MetadataExt;

    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for candidate in AUTO_READ_CANDIDATES {
        if targets.len() >= MAX_AUTO_READS {
            break;
        }
        if guestpass_tools::is_secret_path(std::path::Path::new(candidate)) {
            continue;
        }
        let Ok(relative) = guestpass_tools::offered(tools, candidate) else {
            continue;
        };
        if !seen.insert(relative.clone()) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(tools.project_root.join(&relative)) else {
            continue;
        };
        if !meta.is_file() || meta.len() > guestpass_tools::MAX_READ_BYTES {
            continue;
        }
        if meta.nlink() != 1 && guestpass_tools::is_secret_file(&tools.project_root, &meta) {
            continue;
        }
        targets.push(Target::Read {
            path: relative,
            max_bytes: guestpass_tools::MAX_READ_BYTES,
            file_id: FileId {
                dev: meta.dev(),
                ino: meta.ino(),
            },
        });
    }
    targets
}

/// Files offered with --read-dir in one session, with those named one by
/// one: each is a tool of its own for the guest's agent.
const MAX_FOLDER_READS: usize = 50;
/// Directory entries visited by one --read-dir walk before refusing the folder.
const MAX_FOLDER_WALK_ENTRIES: usize = 20_000;

/// The files under a folder, each as [`validate_read_target`] offers one,
/// in name order, and how many were left out: files that may not be
/// offered, and those past `room`. Links to folders are not followed.
fn folder_read_targets(
    tools: &guestpass_tools::RunContext,
    dir: &str,
    room: usize,
    have: &[Target],
) -> Result<(Vec<Target>, usize)> {
    folder_read_targets_limited(tools, dir, room, have, MAX_FOLDER_WALK_ENTRIES)
}

/// Heavy VCS, dependency, and build directories skipped when walking a parent
/// folder for `--read-dir` (an explicitly targeted path inside one is still
/// walked because `root` itself is pushed before this filter runs).
const READ_DIR_SKIP_SUBDIRS: &[&str] = &[
    ".git",
    ".guestpass",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
];

fn skip_read_dir_subdir(name: &std::ffi::OsStr) -> bool {
    let lower = guestpass_sandbox::folded(&name.to_string_lossy());
    READ_DIR_SKIP_SUBDIRS.contains(&lower.as_str())
}

fn folder_read_targets_limited(
    tools: &guestpass_tools::RunContext,
    dir: &str,
    room: usize,
    have: &[Target],
    max_entries: usize,
) -> Result<(Vec<Target>, usize)> {
    let relative = guestpass_tools::offered(tools, dir).map_err(|error| match error {
        guestpass_tools::ToolError::OutsideProject(_) => {
            anyhow::anyhow!("{dir}: the folder is outside the project")
        }
        other => anyhow::anyhow!("{dir}: {other}"),
    })?;
    let root = tools.project_root.join(&relative);
    ensure!(
        root.is_dir(),
        "{dir}: not a folder (name a file with --read)"
    );
    let mut files = Vec::new();
    let mut visited = 0usize;
    let mut stack = vec![root];
    while let Some(folder) = stack.pop() {
        for entry in std::fs::read_dir(&folder)?.flatten() {
            // Count every visited entry inside the loop so a tree of empty
            // directories or a huge flat folder is bounded before allocation.
            visited += 1;
            ensure!(
                visited <= max_entries,
                "{dir}: too many entries to look through; name a smaller folder"
            );
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if !skip_read_dir_subdir(&entry.file_name()) {
                    stack.push(entry.path());
                }
            } else if kind.is_file()
                && let Ok(inside) = entry.path().strip_prefix(&tools.project_root)
                && let Some(text) = inside.to_str()
            {
                files.push(text.to_string());
            }
        }
    }
    files.sort();
    let named = |path: &str| {
        have.iter()
            .any(|target| matches!(target, Target::Read { path: had, .. } if had == path))
    };
    let (mut found, mut left_out) = (Vec::new(), 0);
    for path in files {
        if named(&path) {
            continue;
        }
        if found.len() >= room || tools.secrets.in_name(&path) {
            left_out += 1;
            continue;
        }
        match validate_read_target(tools, &path) {
            Ok(target) => found.push(target),
            Err(_) => left_out += 1,
        }
    }
    Ok((found, left_out))
}

/// A folder whose names are offered, as the list tool will look at it.
async fn validate_list_target(tools: &guestpass_tools::RunContext, dir: &str) -> Result<Target> {
    let relative = guestpass_tools::offered(tools, dir).map_err(|error| match error {
        guestpass_tools::ToolError::OutsideProject(_) => {
            anyhow::anyhow!("{dir}: the folder is outside the project")
        }
        other => anyhow::anyhow!("{dir}: {other}"),
    })?;
    let target = Target::List {
        path: match relative.is_empty() {
            true => ".".into(),
            false => relative,
        },
        depth: guestpass_tools::MAX_LIST_DEPTH,
    };
    guestpass_tools::execute(&target, tools)
        .await
        .map_err(|error| anyhow::anyhow!("{dir}: {error}"))?;
    Ok(target)
}

pub(super) fn validate_read_target(
    tools: &guestpass_tools::RunContext,
    path: &str,
) -> Result<Target> {
    use std::os::unix::fs::MetadataExt;
    ensure!(
        !guestpass_tools::is_secret_path(std::path::Path::new(path)),
        "{path}: refused, the name marks a file that holds secrets"
    );
    // The same check the read tool makes on every call.
    let relative = guestpass_tools::offered(tools, path).map_err(|error| {
        use guestpass_tools::ToolError;
        match error {
            ToolError::OutsideProject(_) => {
                anyhow::anyhow!("{path}: the file is outside the project")
            }
            ToolError::Secret(_) => {
                anyhow::anyhow!("{path}: refused, it leads to a file that holds secrets")
            }
            ToolError::NeverShared(_) => {
                anyhow::anyhow!("{path}: the file is on your never-share list")
            }
            ToolError::Io(error) => anyhow::anyhow!("{path}: {error}"),
            other => anyhow::anyhow!("{path}: {other}"),
        }
    })?;
    let meta = std::fs::metadata(tools.project_root.join(&relative))?;
    ensure!(
        !meta.is_dir(),
        "{path}: is a directory (to offer a folder's files, add it on the dashboard)"
    );
    ensure!(meta.is_file(), "{path}: not a regular file");
    // A guest reads a file a part at a time, so the limit is on what the
    // host will redact for one call, not on what one call returns.
    ensure!(
        meta.len() <= guestpass_tools::MAX_FILE_BYTES,
        "{path}: file is over {} MiB and cannot be shared",
        guestpass_tools::MAX_FILE_BYTES / (1024 * 1024)
    );
    // Another name for a secret file: a hard link. Looked for only
    // when the file has more than one name.
    ensure!(
        meta.nlink() == 1 || !guestpass_tools::is_secret_file(&tools.project_root, &meta),
        "{path}: refused, it is another name for a file that holds secrets"
    );
    Ok(Target::Read {
        path: relative,
        max_bytes: guestpass_tools::MAX_FILE_BYTES,
        file_id: FileId {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    })
}

pub(super) fn validate_command_isolation(tools: &guestpass_tools::RunContext) -> Result<()> {
    ensure!(
        tools.isolation.protects_home_secrets()
            && tools.isolation.protects_project_secrets()
            && tools.isolation.confines_writes()
            && tools.isolation.protects_later_code(),
        "command sharing requires credential protection and write confinement; use file-only sharing on this machine{}",
        // Two reasons on Linux have a remedy, which is named with it.
        {
            let without_namespaces = matches!(
                tools.isolation,
                guestpass_sandbox::Isolation::Seccomp { .. }
            );
            apparmor::container_remedy(without_namespaces)
                .or_else(|| apparmor::remedy(without_namespaces))
                .unwrap_or("")
        }
    );
    // Said at the start: a guest would only see a refused command.
    let found = guestpass_sandbox::scan(&tools.project_root).map_err(anyhow::Error::msg)?;
    if let Some(path) =
        guestpass_sandbox::second_name(&tools.project_root, &found).map_err(anyhow::Error::msg)?
    {
        anyhow::bail!(guestpass_sandbox::second_name_refusal(
            &tools.project_root,
            &path
        ));
    }
    Ok(())
}

pub(super) fn validate_run_target(
    tools: &guestpass_tools::RunContext,
    argv: Vec<String>,
) -> Result<Target> {
    ensure!(!argv.is_empty(), "enter a command to run");
    validate_command_isolation(tools)?;
    let (argv, params) = guestpass_manifest::parse_command_template(&argv)?;
    Ok(guestpass_tools::pin_run_with_params(
        argv,
        params,
        &tools.project_root,
        tools.env.get("PATH"),
        60,
        Network::Offline,
        BTreeMap::new(),
    )?)
}

fn extend_unique(target: &mut Vec<String>, items: Vec<String>) {
    let mut merged = Vec::with_capacity(items.len() + target.len());
    for item in items.into_iter().chain(std::mem::take(target)) {
        if !merged.contains(&item) {
            merged.push(item);
        }
    }
    *target = merged;
}

fn resolve_preset_path(path: &std::path::Path) -> Result<PathBuf> {
    if let Ok(canon) = path.canonicalize() {
        return Ok(canon);
    }
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn apply_preset(args: &mut Expose, spec: presets::PresetSpec) {
    extend_unique(&mut args.reads, spec.reads);
    extend_unique(&mut args.read_dirs, spec.read_dirs);
    extend_unique(&mut args.lists, spec.lists);
    extend_unique(&mut args.runs, spec.runs);
    for command in spec.servers {
        if !args.servers.contains(&command) {
            args.servers.push(command);
        }
    }
    extend_unique(&mut args.ssh_sign_in, spec.ssh_sign_in);
    if args.ssh_key.is_none() {
        args.ssh_key = spec.ssh_key;
    }
    args.ssh_sign_in_without_asking |= spec.ssh_sign_in_without_asking;
    args.env_info |= spec.env_info;
    args.no_auto |= spec.no_auto;
    args.listen |= spec.listen;
    args.keep_listening |= spec.keep_listening;
    args.telegram |= spec.telegram;
    args.allow_comments |= spec.allow_comments;
    if args.evidence_dir.is_none() && args.evidence.is_none() {
        args.evidence_dir = spec.evidence_dir;
    }
    if args.command.is_empty() {
        args.command = spec.command;
    }
    if args.upstreams.is_none() {
        args.upstreams = spec.upstreams;
    }
    if args.control_file.is_none() {
        args.control_file = spec.control_file;
    }
    if args.github.is_none() {
        args.github = spec.github;
    }
    if args.gateway.is_none() {
        args.gateway = spec.gateway;
    }
    if args.github_token_file.is_none() {
        args.github_token_file = spec.github_token_file;
    }
    if args.github_api_url.is_none() {
        args.github_api_url = spec.github_api_url;
    }
    if args.pr.is_none() {
        args.pr = spec.pr;
    }
    if args.seconds.is_none() {
        args.seconds = spec.seconds;
    }
}

fn capture_preset(args: &Expose) -> Result<presets::PresetSpec> {
    let upstreams = args
        .upstreams
        .as_deref()
        .map(resolve_preset_path)
        .transpose()?;
    let control_file = args
        .control_file
        .as_deref()
        .map(resolve_preset_path)
        .transpose()?;
    // Kept as written, so a link there is refused when the preset runs.
    let cwd = std::env::current_dir()?;
    let evidence_dir = args
        .evidence_dir
        .as_deref()
        .map(|dir| absolute_unresolved(dir, &cwd));
    // A key named by its file is kept as an absolute path, so the preset
    // finds the same file from any folder; a fingerprint is kept as it is.
    let ssh_key = args
        .ssh_key
        .as_deref()
        .map(|key| match key.starts_with("SHA256:") {
            true => key.to_string(),
            false => absolute_unresolved(std::path::Path::new(key), &cwd)
                .to_string_lossy()
                .into_owned(),
        });
    Ok(presets::PresetSpec {
        project_path: Some(resolve_preset_path(&args.project)?),
        reads: args.reads.clone(),
        read_dirs: args.read_dirs.clone(),
        lists: args.lists.clone(),
        env_info: args.env_info,
        runs: args.runs.clone(),
        servers: args.servers.clone(),
        ssh_sign_in: args.ssh_sign_in.clone(),
        ssh_key,
        ssh_sign_in_without_asking: args.ssh_sign_in_without_asking,
        command: args.command.clone(),
        no_auto: args.no_auto,
        upstreams,
        control_file,
        github: args.github.clone(),
        gateway: args.gateway.clone(),
        github_token_file: args
            .github_token_file
            .as_deref()
            .map(resolve_preset_path)
            .transpose()?,
        github_api_url: args.github_api_url.clone(),
        pr: args.pr,
        allow_comments: args.allow_comments,
        listen: args.listen,
        keep_listening: args.keep_listening,
        evidence_dir,
        telegram: args.telegram,
        seconds: args.seconds,
        from: None,
    })
}

fn validate_merged_expose(args: &Expose) -> Result<()> {
    ensure!(
        args.github.is_some()
            || (args.pr.is_none()
                && !args.allow_comments
                && args.github_token_file.is_none()
                && args.github_api_url.is_none()),
        "--pr, --allow-comments, and --github-token-file require --github (or a saved preset with --github)"
    );
    ensure!(
        !(args.open && args.control_file.is_some()),
        "--open cannot be combined with --control-file"
    );
    ensure!(
        !(args.listen && args.request.is_some()),
        "--listen cannot be combined with --for"
    );
    ensure!(
        !(args.evidence.is_some() && args.evidence_dir.is_some()),
        "--evidence and --evidence-dir cannot both be set"
    );
    if args.keep_listening {
        ensure!(args.listen, "--keep-listening requires --listen");
        ensure!(
            args.evidence.is_none(),
            "--keep-listening rotates sessions and cannot write to a single --evidence file; use --evidence-dir DIR instead"
        );
        ensure!(
            args.request.is_none() && args.public_demo.is_none() && !args.demo,
            "--keep-listening cannot be combined with --for, --public-demo, or demo mode"
        );
    }
    Ok(())
}

/// `path` made absolute against `cwd` and cleaned of `.` and trailing
/// slashes, without following links: `records/` and `records/.` name the
/// link `records` itself, which the evidence directory must not be.
pub(super) fn absolute_unresolved(path: &std::path::Path, cwd: &std::path::Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    joined.components().collect()
}

fn prepare_evidence_in_dir(directory: &std::path::Path, room_id: &str) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let directory = &absolute_unresolved(directory, &std::env::current_dir()?);
    match std::fs::symlink_metadata(directory) {
        Ok(meta) => ensure!(meta.is_dir(), "evidence directory must not be a symlink"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(directory)?;
            ensure!(
                std::fs::symlink_metadata(directory)?.is_dir(),
                "evidence directory must not be a symlink"
            );
        }
        Err(err) => return Err(err.into()),
    }
    Ok(directory.join(format!("sharing-{room_id}.json")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEnd {
    Stop,
    Rotate,
}

pub async fn expose(args: Expose) -> Result<()> {
    expose_session(args, None).await
}
async fn expose_session(mut args: Expose, profile: Option<serde_json::Value>) -> Result<()> {
    if let Some(preset_arg) = args.preset.clone() {
        let home = trust::home_dir()?;
        let name = (!preset_arg.is_empty() && preset_arg != ".").then_some(preset_arg.as_str());
        let (label, spec) = presets::load_preset(&home, &args.project, name)?;
        eprintln!("Using saved preset {label}: {}", spec.describe());
        apply_preset(&mut args, spec);
    }
    validate_merged_expose(&args)?;
    ensure!(
        args.grants.is_empty() || (args.save.is_none() && args.public_demo.is_none()),
        "command grants cannot be saved in presets or used in public demos"
    );
    let keep_listening = args.keep_listening;
    let shutdown = shutdown_signal()?;
    loop {
        let run_args = args.clone();
        // Save the preset at most once (on the initial session start).
        args.save = None;
        match expose_session_once(run_args, profile.clone(), shutdown.clone()).await? {
            SessionEnd::Stop => return Ok(()),
            // A Ctrl-C or SIGTERM that came while the session closed stops
            // the command here, rather than starting another session.
            _ if *shutdown.borrow() => return Ok(()),
            SessionEnd::Rotate if keep_listening => {
                eprintln!(
                    "Session window ended; starting a fresh listening session on the same address."
                );
            }
            SessionEnd::Rotate => return Ok(()),
        }
    }
}

/// Ctrl-C and SIGTERM for the whole command, latched: one that arrives
/// while a session closes, or before the next one listens, is kept, not
/// lost between the two.
fn shutdown_signal() -> Result<tokio::sync::watch::Receiver<bool>> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
        let _ = tx.send(true);
        // The sender stays, so the latched value is never a closed channel.
        std::future::pending::<()>().await;
    });
    Ok(rx)
}

/// Removes the control file at `path` only if it is still this session's
/// (its token), under the same lock a starting host takes: a host that
/// started on the path meanwhile keeps its file.
fn remove_own_control_file(path: &std::path::Path, token: &str) {
    let Ok(_lock) = control_file_lock(path) else {
        return;
    };
    let ours = std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<control::Descriptor>(&bytes).ok())
        .is_some_and(|descriptor| descriptor.token == token);
    if ours {
        let _ = std::fs::remove_file(path);
    }
}

/// An exclusive lock on `<path>.lock`, for as long as it is held.
fn control_file_lock(path: &std::path::Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(std::path::PathBuf::from(name))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
    Ok(file)
}

/// A control file left by a session that is gone (a crash, a killed
/// service) is removed, so a restarted service can write its own. One that
/// a session still answers at, or that is not a control file, stays.
async fn clear_stale_control_file(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    let not_ours = || {
        anyhow::anyhow!(
            "{} exists and is not a control file this command can replace; remove it or name another",
            path.display()
        )
    };
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.len() > 4096 {
        return Err(not_ours());
    }
    // Only what `guestpass owner` itself accepts as a descriptor is ever
    // removed: anything else at this path is the owner's, and stays.
    let descriptor: control::Descriptor =
        serde_json::from_slice(&std::fs::read(path)?).map_err(|_| not_ours())?;
    let origin = reqwest::Url::parse(&descriptor.url).map_err(|_| not_ours())?;
    let (Some("127.0.0.1"), Some(port)) = (origin.host_str(), origin.port()) else {
        return Err(not_ours());
    };
    if origin.scheme() != "http"
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || !origin.username().is_empty()
        || origin.password().is_some()
        || descriptor.token.len() != 43
    {
        return Err(not_ours());
    }
    let answering = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .is_ok_and(|connected| connected.is_ok());
    ensure!(
        !answering,
        "{} belongs to a session that is still running (127.0.0.1:{port}); stop it with `guestpass owner --control-file {} stop`",
        path.display(),
        path.display()
    );
    std::fs::remove_file(path)?;
    eprintln!(
        "Replaced {}, left by a session that has ended.",
        path.display()
    );
    Ok(())
}

async fn expose_session_once(
    args: Expose,
    profile: Option<serde_json::Value>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<SessionEnd> {
    let session_seconds = args.seconds.unwrap_or(if args.keep_listening {
        guestpass_session::room::MAX_TTL
    } else {
        1800
    });
    let preset_to_save = match args.save.clone() {
        Some(save_arg) => {
            let name = (!save_arg.is_empty() && save_arg != ".").then_some(save_arg);
            Some((name, capture_preset(&args)?))
        }
        None => None,
    };
    // A request names its own gateway: the one its requester is waiting at.
    let request = args.request.as_deref().map(request_link).transpose()?;
    let gateway = match &request {
        Some((gateway, _)) => {
            ensure!(
                args.gateway.is_none(),
                "--for names the bridge itself: leave --via out"
            );
            ensure!(profile.is_none(), "a support session takes no --for");
            Some(gateway.clone())
        }
        // The demo uses no gateway, whatever the environment names.
        None if args.demo => None,
        None => args
            .gateway
            .or_else(bridge_from_environment)
            .map(|value| {
                gateway::public_url(&value).map(|url| url.trim_end_matches('/').to_string())
            })
            .transpose()?,
    };
    let run_argvs = parse_run_argvs(&args.runs, &args.command)?;
    if args.public_demo.is_some() {
        // Anyone may visit a demo. A visitor gets what any guest gets: the
        // listed files and the exact listed commands, sandboxed. No
        // upstream server is reached for a stranger.
        ensure!(
            args.upstreams.is_none()
                && args.github.is_none()
                && args.servers.is_empty()
                && args.ssh_sign_in.is_empty()
                && profile.is_none(),
            "a public demo shares files and exact commands: use --read, --run-json, or -- <command>, without --upstreams, --server-json, --ssh-sign-in or --github"
        );
        ensure!(
            !args.reads.is_empty() || !run_argvs.is_empty(),
            "a public demo requires explicit --read, --run-json, or -- <command> items"
        );
        ensure!(
            gateway.is_some(),
            "a public demo is reached through a bridge: add --via"
        );
    }
    let interactive_dashboard =
        args.control_file.is_none() && args.public_demo.is_none() && profile.is_none();
    // Whether the owner named what to offer. What guestpass picked for
    // the dashboard is theirs to choose from there, not to approve whole.
    let named_scope = !args.reads.is_empty()
        || !args.read_dirs.is_empty()
        || !args.lists.is_empty()
        || args.env_info
        || !run_argvs.is_empty()
        || !args.servers.is_empty()
        || !args.ssh_sign_in.is_empty()
        || args.upstreams.is_some()
        || args.github.is_some();
    let auto_reads = args.reads.is_empty()
        && args.read_dirs.is_empty()
        && args.lists.is_empty()
        && !args.env_info
        && args.upstreams.is_none()
        && args.servers.is_empty()
        && args.ssh_sign_in.is_empty()
        && args.github.is_none()
        && args.public_demo.is_none()
        && !args.no_auto
        // Nobody is there to choose for a guest named with --admit, and a
        // machine that waits gives what was named.
        && args.admit.is_empty()
        && !args.listen;
    if !auto_reads && !interactive_dashboard {
        ensure!(
            named_scope,
            "select files, commands, --github or an --upstreams configuration"
        );
    }
    let (files, commands) = (args.reads.len(), run_argvs.len());
    let mut tools = crate::dev::tool_context(Some(args.project))?;
    let loaded = guestpass_tools::secrets::SecretValues::load(
        &tools.project_root,
        &tools.home,
        std::env::vars(),
        vec![],
    );
    ensure!(
        loaded.notes.is_empty(),
        "secret scan incomplete: {}",
        loaded.notes.join("; ")
    );
    tools.secrets = Arc::new(loaded.values);
    if !args.grants.is_empty() {
        ensure!(
            run_argvs.len() == 1,
            "--reach and --secret-env require exactly one command"
        );
        let mut target = validate_run_target(&tools, run_argvs[0].clone())?;
        args.grants.attach(&mut target, &mut tools)?;
    }
    let mut targets = Vec::new();
    for path in &args.reads {
        targets.push(
            validate_read_target(&tools, path)
                .map_err(|error| anyhow::anyhow!("--read {error}"))?,
        );
    }
    // A folder's files, each offered as --read offers one. What the
    // folder holds later is not offered.
    for dir in &args.read_dirs {
        let room = MAX_FOLDER_READS.saturating_sub(targets.len());
        let (found, left_out) = folder_read_targets(&tools, dir, room, &targets)
            .map_err(|error| anyhow::anyhow!("--read-dir {error}"))?;
        eprintln!(
            "Offered {} file(s) of {dir}{}.",
            found.len(),
            match left_out {
                0 => String::new(),
                n => format!(
                    " ({n} left out: secret names, too large, or past the {MAX_FOLDER_READS} files a session offers this way)"
                ),
            }
        );
        targets.extend(found);
    }
    for dir in &args.lists {
        targets.push(
            validate_list_target(&tools, dir)
                .await
                .map_err(|error| anyhow::anyhow!("--list {error}"))?,
        );
    }
    if args.env_info {
        targets.push(Target::EnvInfo);
    }
    // The files guestpass picked: offered for the dashboard to choose
    // from, and never part of what is approved in one go.
    let mut picked = std::collections::BTreeSet::new();
    if auto_reads {
        let discovered = discover_read_targets(&tools);
        picked.extend(discovered.iter().filter_map(|target| match target {
            Target::Read { path, .. } => Some(path.clone()),
            _ => None,
        }));
        if !discovered.is_empty() {
            let names: Vec<&str> = discovered
                .iter()
                .filter_map(|t| match t {
                    Target::Read { path, .. } => Some(path.as_str()),
                    _ => None,
                })
                .collect();
            eprintln!(
                "Offered {} project file(s): {} (add or change items on the dashboard, or pass --read / --no-auto).",
                names.len(),
                names.join(", ")
            );
            targets.extend(discovered);
        } else if targets.is_empty() && interactive_dashboard {
            eprintln!("No files offered yet (add files, folders, or commands on the dashboard).");
        }
    }
    if !run_argvs.is_empty() {
        validate_command_isolation(&tools)?;
        if args.grants.reach.is_empty() {
            eprintln!("Command isolation: {}", tools.isolation.describe());
        } else {
            eprintln!("Command isolation: Seatbelt with the named local destinations.");
        }
    }
    for argv in run_argvs {
        if let Some(grant) = &tools.host_grant {
            targets.push(grant.target.clone());
            continue;
        }
        let (argv, params) = guestpass_manifest::parse_command_template(&argv)?;
        targets.push(guestpass_tools::pin_run_with_params(
            argv,
            params,
            &tools.project_root,
            tools.env.get("PATH"),
            60,
            Network::Offline,
            BTreeMap::new(),
        )?);
    }
    // Each runs with the owner's own ssh, outside the sandbox: the server
    // decides what its account may do.
    let mut server_asks = Vec::new();
    if !args.servers.is_empty() {
        let mut hosts: Vec<&str> = args.servers.iter().map(|c| c.host.as_str()).collect();
        hosts.dedup();
        eprintln!(
            "Server commands run with your own ssh on {}, each server checked against the key you pinned. Your SSH key stays on this machine.",
            hosts.join(", ")
        );
    }
    for command in &args.servers {
        let target = command.target()?;
        if command.ask {
            server_asks.push(target.clone());
        }
        targets.push(target);
    }
    ensure!(
        !args.ssh_sign_in.is_empty()
            || (args.ssh_key.is_none() && !args.ssh_sign_in_without_asking),
        "--ssh-key and --ssh-sign-in-without-asking go with --ssh-sign-in HOST"
    );
    if !args.ssh_sign_in.is_empty() {
        let target =
            sign_in::target(&tools.home, &args.ssh_sign_in, args.ssh_key.as_deref()).await?;
        eprintln!(
            "SSH sign-ins: the guest's ssh and git may {}, through `guestpass ssh-agent`. Each server is checked against your known_hosts, and your key stays in your SSH agent.{}",
            guestpass_manifest::sign_in_summary(&target).unwrap_or_default(),
            if args.ssh_sign_in_without_asking {
                " Sign-ins do not ask you."
            } else {
                " Each sign-in asks you first."
            }
        );
        if !args.ssh_sign_in_without_asking {
            server_asks.push(target.clone());
        }
        targets.push(target);
    }
    let mut upstreams = if let Some(path) = args.upstreams {
        eprintln!(
            "Connecting to owner-configured MCP servers. Upstream programs run with your configured credentials, outside the diagnostic sandbox."
        );
        let (upstreams, offered) = upstream::Upstreams::load(&path).await?;
        targets.extend(offered);
        upstreams
    } else {
        upstream::Upstreams::default()
    };
    if let Some(repo) = args.github {
        let connector = github::Connector::open(
            &github::Options {
                repo,
                pr: args.pr,
                allow_comments: args.allow_comments,
                token_file: args.github_token_file,
                api_base: args.github_api_url,
            },
            &tools.project_root,
        )
        .await?;
        eprintln!(
            "GitHub tools for {}: {}. Your GitHub token stays on this machine.",
            connector.scope_summary(),
            match args.allow_comments {
                true => "reading, and comments that each wait for your approval",
                false => "reading only",
            }
        );
        targets.extend(upstreams.attach_github(connector)?);
    }
    if !interactive_dashboard {
        ensure!(
            !targets.is_empty(),
            "no project config files found to offer; pass --read <file>, -- <command>, --github or --upstreams <file>"
        );
    }
    if !upstreams.held_secrets.is_empty() || !upstreams.explicit_secrets.is_empty() {
        let loaded = guestpass_tools::secrets::SecretValues::load(
            &tools.project_root,
            &tools.home,
            std::env::vars(),
            upstreams
                .held_secrets
                .iter()
                .cloned()
                .map(|v| ("upstream".into(), v))
                .collect(),
        );
        ensure!(loaded.notes.is_empty(), "secret scan incomplete");
        tools.secrets = Arc::new(loaded.values);
        for value in &upstreams.explicit_secrets {
            Arc::make_mut(&mut tools.secrets)
                .register_explicit("upstream credential", value)
                .map_err(anyhow::Error::msg)?;
        }
        if let Some(grant) = &tools.host_grant {
            grant
                .register(Arc::make_mut(&mut tools.secrets))
                .map_err(anyhow::Error::msg)?;
        }
    }
    let manifest = Manifest::from_groups(
        PolicyRef {
            source: "owner-selected".into(),
            commit: "sharing-v2".into(),
        },
        vec![("selected".into(), targets)],
    )?;
    if let Some((save_name, spec)) = preset_to_save {
        let label =
            presets::save_preset(&tools.home, &tools.project_root, save_name.as_deref(), spec)?;
        let rerun = match save_name.as_deref() {
            Some(name) => format!("guestpass expose --preset {name}"),
            None => "guestpass expose --preset".into(),
        };
        eprintln!(
            "Saved preset {label} in {}. Re-run anytime with: {rerun}",
            presets::store_path(&tools.home).display()
        );
    }
    let mut room = Room::new(manifest, session_seconds)?;
    // Tools the owner approves call by call, in every guestpass.
    let asks: std::collections::BTreeSet<u32> = room
        .manifest()
        .items
        .iter()
        .filter(|item| match &item.target {
            guestpass_manifest::Target::Mcp { server, tool, .. } => {
                upstreams.ask.iter().any(|(s, t)| s == server && t == tool)
            }
            target @ (guestpass_manifest::Target::Remote { .. }
            | guestpass_manifest::Target::SignIn { .. }) => server_asks.contains(target),
            _ => false,
        })
        .map(|item| item.id)
        .collect();
    if !asks.is_empty() {
        room.always_ask(asks.clone())?;
    }
    let phone = match args.telegram {
        true => Some(telegram::load(&tools.home)?.ok_or_else(|| {
            anyhow::anyhow!(
                "--telegram needs a linked bot: make one with @BotFather, then `guestpass telegram link --token-file FILE`"
            )
        })?),
        false => None,
    };
    // A call that waits needs somewhere for the owner to answer it: the
    // dashboard does not show waiting calls.
    ensure!(
        asks.is_empty() || phone.is_some() || args.control_file.is_some(),
        "a tool under \"ask\", a server command with \"ask\" or an SSH sign-in waits for your answer at each call, and this session has nowhere for you to give it: start it with --telegram, or with --control-file FILE to answer with `guestpass owner`"
    );
    if !asks.is_empty() || phone.is_some() {
        eprintln!(
            "{} tool(s) wait for your approval at each call. {}",
            asks.len(),
            match &phone {
                Some(linked) => telegram::start_note(&linked.bot, args.control_file.is_some()),
                None => "Answer each with `guestpass owner approve-call` or `deny-call`.".into(),
            }
        );
    }
    if args.public_demo.is_some() {
        room.public_demo()?;
    }
    if let Some(profile) = profile {
        room.single_guest()?;
        room.record("support_profile", profile)?;
    }
    let evidence = match (&args.evidence, &args.evidence_dir) {
        (Some(path), _) => path.clone(),
        (None, Some(directory)) => prepare_evidence_in_dir(directory, &room.id)?,
        (None, None) => {
            let directory = tools.project_root.join(".guestpass");
            let path = prepare_evidence_in_dir(&directory, &room.id)?;
            // The record stays in the project, out of its commits.
            crate::proof::exclude_from_git(&tools.project_root)?;
            path
        }
    };
    // Reserve a private evidence destination before opening any network endpoint.
    private_write(&evidence, &serde_json::to_vec_pretty(&room.evidence())?)?;
    let request = match &request {
        Some((gateway, code)) => Some(Asked {
            named: named_items(room.manifest(), &picked)
                .into_iter()
                .map(|(id, _)| id)
                .collect(),
            ..asked(gateway, code).await?
        }),
        None => None,
    };
    // The name the owner keeps the asker's key under, if they keep it.
    let known_as = request
        .as_ref()
        .and_then(|asked| trust::load_best_effort(&tools.home).remove(&asked.holder.0));
    let offered = named_items(room.manifest(), &picked);
    if args.approve_trusted {
        let asked = request
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--approve-trusted goes with --for"))?;
        known_key_may_be_answered(named_scope, &offered, known_as.as_deref(), &asked.holder.0)?;
    }
    // A machine that waits for requests is known by an address that
    // lasts, and one session at a time answers at it.
    let (address, _listening) = match args.listen {
        true => {
            ensure!(
                named_scope && !room.manifest().items.is_empty(),
                "--listen lets a guest ask without an invitation: name what they would get with --read, --run-json, --upstreams, --github or -- <command>"
            );
            let (key, held) = listening_address(&tools.home)?;
            (Some(key), Some(held))
        }
        false => (None, None),
    };
    let endpoint = match args.demo {
        true => network::local_endpoint(None).await?,
        false => network::endpoint_as(address).await?,
    };
    // The list applied and the patterns shown come from one read of the file.
    let mut tools = tools;
    let (list, shown) = crate::never_share::read(&tools.home)?;
    tools.never = list.map(Arc::new);
    let never = NeverList {
        patterns: std::sync::Mutex::new(shown),
        file: crate::never_share::location(&tools.home),
    };
    // Nobody chooses for a guest named with --admit, so the owner names
    // what they get, and each gets an invitation only their key can use.
    let mut admitted = Vec::new();
    if !args.admit.is_empty() {
        ensure!(
            !room.manifest().items.is_empty(),
            "--admit lets a guest in without asking: name what they get with --read, --run-json, --upstreams, --github or -- <command>"
        );
        let items: std::collections::BTreeSet<u32> =
            room.manifest().items.iter().map(|item| item.id).collect();
        let mut keys = std::collections::BTreeSet::new();
        for key in &args.admit {
            let holder = public(
                &guestpass_session::room::parse_key(&B64(key.trim().into())).map_err(|_| {
                    anyhow::anyhow!("--admit takes the public key that `guestpass identity` prints")
                })?,
            );
            if !keys.insert(holder.0.clone()) {
                continue;
            }
            let invitation = room.invite_for(
                format!("named key {}", holder.0.get(..8).unwrap_or(&holder.0)),
                items.clone(),
                session_seconds,
                holder.clone(),
            )?;
            admitted.push((
                holder.0,
                Ticket {
                    version: 2,
                    endpoint: endpoint.id().to_string(),
                    root: room.root(),
                    id: invitation.id,
                    secret: Some(invitation.secret),
                }
                .encode()?,
            ));
        }
    }
    // The key that answers a guest's requests from another machine. It is
    // never a guest's: a guest who could answer its own requests would
    // hold whatever it asked for.
    let owner = match &args.owner {
        Some(key) => {
            let owner = public(
                &guestpass_session::room::parse_key(&B64(key.trim().into())).map_err(|_| {
                    anyhow::anyhow!("--owner takes the public key that `guestpass identity` prints")
                })?,
            );
            ensure!(
                admitted.iter().all(|(holder, _)| *holder != owner.0),
                "--owner and --admit name the same key: the key that answers a request must not be the key that asks"
            );
            Some(owner)
        }
        None => None,
    };
    let owner_ticket = match &owner {
        Some(_) => Some(
            Ticket {
                version: 2,
                endpoint: endpoint.id().to_string(),
                root: room.root(),
                id: "owner".into(),
                secret: None,
            }
            .encode()?,
        ),
        None => None,
    };
    let room_items: std::collections::BTreeSet<u32> =
        room.manifest().items.iter().map(|item| item.id).collect();
    let host = Arc::new(Host {
        room: Mutex::new(room),
        tools: std::sync::RwLock::new(tools),
        never,
        endpoint: endpoint.id().to_string(),
        control: guestpass_session::room::random_id(),
        evidence,
        execution: tokio::sync::Semaphore::new(4),
        connections: Arc::new(tokio::sync::Semaphore::new(network::CONNECTIONS)),
        retain_evidence: std::sync::atomic::AtomicBool::new(false),
        record_sent: std::sync::atomic::AtomicBool::new(false),
        upstreams,
        gateway,
        request,
        listen: args.listen.then_some(room_items),
        asks_guest: args.allow_requests && owner.is_none(),
        answer_where: std::sync::OnceLock::new(),
        owner,
        wants: std::sync::Mutex::new(Vec::new()),
    });
    if let Some(path) = &args.public_demo {
        // Public values, replaced whole at each start: a gateway never
        // reads half of one.
        publish_demo(path, &host).await?;
        eprintln!(
            "PUBLIC DEMO: every visitor of {}/demo is admitted without your approval, for ten minutes, to the {} file(s) and {} command(s) you listed. Share nothing private.",
            host.gateway.as_deref().unwrap_or(""),
            files,
            commands
        );
    }
    // Read before anything is written for the session's owner to use: a
    // list that cannot be read would refuse everyone, without a word, for
    // as long as the session runs.
    let kept = match host.listen {
        Some(_) => Some(
            trust::load(&host.tools().home)
                .map_err(|e| anyhow::anyhow!("the keys you keep could not be read: {e}"))?
                .len(),
        ),
        None => None,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let dashboard_url = if let Some(path) = &args.control_file {
        // Held while a left-over file is checked, removed and replaced, so
        // two hosts starting on one path cannot remove each other's file.
        use anyhow::Context as _;
        // A folder that is not there yet, such as ~/.guestpass on a new
        // machine, is made, private to the owner.
        if let Some(parent) = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && !p.exists())
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .with_context(|| format!("could not make {}", parent.display()))?;
        }
        let _lock = control_file_lock(path)
            .with_context(|| format!("could not use --control-file {}", path.display()))?;
        clear_stale_control_file(path).await?;
        private_write(
            path,
            &serde_json::to_vec(&control::Descriptor {
                url: format!("http://{address}/"),
                token: host.control.clone(),
            })?,
        )?;
        eprintln!(
            "Owner control descriptor written. Use guestpass owner --control-file {} status.",
            crate::dev::demo::sh_quote(path)
        );
        None
    } else {
        // The demo's page says "the agent" rather than "a guest", and has no bridge.
        let demo = if args.demo { "?demo" } else { "" };
        let url = format!("http://{address}/{demo}#{}", host.control);
        eprintln!("Owner dashboard (keep private): {url}");
        Some(url)
    };
    if let Some(place) = match (&dashboard_url, &args.control_file) {
        (Some(url), _) => Some(AnswerPlace::Dashboard(url.clone())),
        (None, Some(path)) => Some(AnswerPlace::ControlFile(path.clone())),
        (None, None) => None,
    } {
        let _ = host.answer_where.set(AnswerWhere {
            place,
            telegram: phone.is_some(),
        });
    }
    let _session_registration = if interactive_dashboard {
        let (home, project_root) = {
            let tools = host.tools();
            (tools.home.clone(), tools.project_root.clone())
        };
        register_local_session(
            &home,
            &format!("http://{address}/"),
            &host.control,
            &project_root,
            &host.evidence,
        )
        .ok()
    } else {
        None
    };
    // A request is approved in this terminal when the owner named what to
    // offer and is at it; otherwise on the dashboard or through its file.
    let ask_here = host.request.is_some()
        && !args.approve_trusted
        && named_scope
        && !offered.is_empty()
        && !args.open
        && args.control_file.is_none()
        && std::io::IsTerminal::is_terminal(&std::io::stdin());
    if let Some(asked) = &host.request {
        eprintln!(
            "Request from \"{}\" (the name they typed, not verified), through {}.",
            asked.name,
            host.gateway.as_deref().unwrap_or("")
        );
        match &known_as {
            Some(name) => eprintln!(
                "  Their key is one you keep, as \"{name}\": {}",
                asked.holder.0
            ),
            None => eprintln!("  Their key is not one you keep: {}", asked.holder.0),
        }
        eprintln!(
            "  {}",
            if asked.self_held {
                "They hold that key themselves. The gateway passes the request and sees none of their calls."
            } else {
                "The gateway holds that key and signs their calls with it."
            }
        );
        if let Some(want) = &asked.want {
            eprintln!("  They say they need: {want}");
        }
        if named_scope && !offered.is_empty() {
            let shown: Vec<&str> = offered
                .iter()
                .take(8)
                .map(|(_, what)| what.as_str())
                .collect();
            let more = offered.len() - shown.len();
            eprintln!(
                "  You offer: {}{}",
                shown.join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                }
            );
        }
        if !args.approve_trusted {
            eprintln!(
                "Nothing is shared until you approve it {}. Ctrl-C ends the session.",
                match &args.control_file {
                    Some(path) => format!(
                        "with guestpass owner --control-file {} answer",
                        crate::dev::demo::sh_quote(path)
                    ),
                    None if ask_here => "here or on the dashboard".into(),
                    None => "on the dashboard".into(),
                }
            );
        }
    } else if args.public_demo.is_none() && !args.demo {
        // The key `guestpass identity` keeps, when it is one let in: then
        // the agent is on this machine, and its connect line can be given
        // whole.
        let own_key = trust::home_dir()
            .ok()
            .map(|home| home.join(".guestpass").join("ci.key"))
            .filter(|path| path.is_file())
            .and_then(|path| load_private_identity(&path).ok())
            .map(|key| public(&key.public_key()).0);
        let is_own = |key: &str| own_key.as_deref() == Some(key);
        let only_local = !admitted.is_empty() && admitted.iter().all(|(key, _)| is_own(key));
        if host.gateway.is_none() && host.listen.is_none() && !only_local {
            eprintln!(
                "No --via set: guests connect with the guestpass CLI. Pass --via https://guest.tenuo.ai for browser links and QR codes."
            );
        }
        for (key, ticket) in &admitted {
            if !is_own(key) {
                eprintln!(
                    "The guest with key {key} is let in without asking, until the session ends. No other key can use this:"
                );
                println!("guestpass connect {ticket}");
                continue;
            }
            // This machine's own key: the whole line, for the agent here.
            let codex = client::on_path("codex");
            let agent = if client::on_path("claude") || !codex {
                "claude"
            } else {
                "codex"
            };
            eprintln!(
                "In another terminal, start {} with these tools:",
                if agent == "claude" {
                    "Claude Code"
                } else {
                    "Codex"
                }
            );
            let _ = std::io::Write::flush(&mut std::io::stderr());
            let whole =
                format!("guestpass connect {ticket} --identity ~/.guestpass/ci.key --{agent}");
            // Scripts read the bare line from stdout; a person gets the whole one.
            if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                println!("  {whole}");
            } else {
                println!("guestpass connect {ticket}");
                let _ = std::io::Write::flush(&mut std::io::stdout());
                eprintln!("  {whole}");
            }
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if agent == "claude" && codex {
                eprintln!("For Codex, use --codex in place of --claude.");
            }
        }
        if host.asks_guest {
            eprintln!(
                "The guest may ask for one more file, folder listing or command. Its guestpass asks the person at its keyboard, and a yes adds it."
            );
        }
        if let (Some(owner), Some(ticket)) = (&host.owner, &owner_ticket) {
            eprintln!(
                "The holder of key {} owns this session from another machine: a guest may ask for one more file, folder listing or command, and that key answers with this:",
                owner.0
            );
            let _ = std::io::Write::flush(&mut std::io::stderr());
            println!("guestpass owner --remote {ticket}");
        }
        if let Some(kept) = kept {
            eprintln!(
                "Waiting for requests from the {kept} agent key(s) this machine keeps (paired with `guestpass pair` or added with `guestpass trust`). Each request waits for your answer; any other key is refused.\nThis machine's address, for them to ask at:"
            );
            if kept == 0 {
                eprintln!(
                    "No agent key is kept here yet, so no agent can ask. Pair one first: `guestpass pair` here, then `guestpass join CODE` where the agent runs. For an agent on this machine, use --admit \"$(guestpass identity 2>/dev/null)\" in place of --listen."
                );
            }
            let _ = std::io::Write::flush(&mut std::io::stderr());
            println!("{}", host.endpoint);
        }
        let only_own = !admitted.is_empty()
            && admitted
                .iter()
                .all(|(key, _)| own_key.as_deref() == Some(key.as_str()));
        if only_own && host.listen.is_none() {
            eprintln!("Ctrl-C ends the session.");
        } else {
            eprintln!(
                "{} Ctrl-C ends the session for all guests.",
                if admitted.is_empty() && host.listen.is_some() {
                    "Nothing is shared until you approve a request."
                } else if admitted.is_empty() {
                    "No guest has access until you create an invitation and approve its claimant."
                } else {
                    "Any other guest needs an invitation and your approval."
                }
            );
        }
    }
    let remote = tokio::spawn(network::serve(endpoint.clone(), host.clone()));
    let ui = tokio::spawn(owner::serve(listener, host.clone()));
    let phone = match &phone {
        Some(linked) => Some(telegram::start(
            host.clone(),
            linked,
            args.control_file.is_some(),
        )?),
        None => None,
    };
    let mut guest = args
        .demo
        .then(|| tokio::spawn(demo::guest(host.clone(), endpoint.addr())));
    if args.open
        && let Some(url) = &dashboard_url
    {
        open_dashboard_in_browser(url);
    }
    let all_offered: std::collections::BTreeSet<u32> = offered.iter().map(|(id, _)| *id).collect();
    // Why a guestpass offered again later was refused in the end.
    let refused_later = Arc::new(std::sync::Mutex::new(None::<anyhow::Error>));
    let answering = if args.approve_trusted {
        // The record says why nobody approved this guest.
        let answered = host
            .approve_known(known_as.as_deref().unwrap_or(""), all_offered.clone())
            .await;
        let approved = |known_as: &str| {
            eprintln!(
                "Approved without asking: the request comes from the key you keep as \"{known_as}\". The guestpass lasts {} minutes. Ctrl-C ends the session.",
                PASS_SECONDS / 60
            );
        };
        match answered {
            Ok(_) => {
                approved(known_as.as_deref().unwrap_or(""));
                None
            }
            // Not the bridge's no. Nobody is here to approve again, so
            // the session stays and offers the same guestpass until the
            // bridge takes it or refuses it.
            Err(error) if error.is::<Undelivered>() => {
                eprintln!(
                    "The gateway could not be reached or was busy. The guestpass is kept and offered to it again every {} seconds. Ctrl-C ends the session.",
                    OFFER_AGAIN.as_secs()
                );
                let (host, refused_later) = (host.clone(), refused_later.clone());
                let known_as = known_as.clone().unwrap_or_default();
                Some(tokio::spawn(async move {
                    match host.keep_offering(all_offered, OFFER_AGAIN).await {
                        Ok(_) => approved(&known_as),
                        Err(error) => {
                            if let Ok(mut why) = refused_later.lock() {
                                *why = Some(error);
                            }
                            // Nobody else can be let in: the session ends.
                            host.room.lock().await.stop();
                        }
                    }
                }))
            }
            Err(error) => {
                host.seal().await?;
                remote.abort();
                ui.abort();
                endpoint.close().await;
                if let Some(path) = &args.control_file {
                    remove_own_control_file(path, &host.control);
                }
                return Err(error);
            }
        }
    } else if ask_here {
        let host = host.clone();
        let count = all_offered.len();
        Some(tokio::spawn(async move {
            eprint!(
                "Approve {} for {} minutes? [y/N] ",
                if count == 1 {
                    "this item".to_string()
                } else {
                    format!("these {count} items")
                },
                PASS_SECONDS / 60
            );
            let line = tokio::task::spawn_blocking(|| {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).ok().map(|_| line)
            })
            .await
            .ok()
            .flatten();
            let yes = line.is_some_and(|line| {
                let line = line.trim();
                line.eq_ignore_ascii_case("y") || line.eq_ignore_ascii_case("yes")
            });
            if !yes {
                eprintln!("Not approved here. The dashboard still can.");
                return;
            }
            match host.fulfil(all_offered, PASS_SECONDS).await {
                Ok(_) => eprintln!(
                    "Approved. Revoke it or end the session on the dashboard, or with Ctrl-C."
                ),
                // Approved on the dashboard meanwhile, or the gateway did
                // not take it: said as it is.
                Err(error) => eprintln!("Not approved here: {error}."),
            }
        }))
    } else {
        None
    };
    let end = async {
        let mut published = std::time::Instant::now();
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            // A demo's address is written again every half minute: a
            // gateway takes a file older than that for a stopped host.
            if let Some(path) = &args.public_demo
                && published.elapsed() >= std::time::Duration::from_secs(30)
            {
                let _ = publish_demo(path, &host).await;
                published = std::time::Instant::now();
            }
            let mut room = host.room.lock().await;
            if room.live().is_err()
                && !host
                    .retain_evidence
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                break;
            }
            // A session started for named keys ends when its guest says
            // it is done: nobody is there to end it.
            if room.named_guests_done() {
                // Nobody is admitted from here on, under the lock that
                // found the session done: a key that claimed just after
                // would be let in only to be cut off.
                room.stop();
                drop(room);
                // The guest is told so before the session ends: the answer
                // to its last word, and any other on its way, is given the
                // time an answer gets. No new connection starts meanwhile.
                let _ = tokio::time::timeout(
                    network::DELIVERY,
                    host.connections.acquire_many(network::CONNECTIONS as u32),
                )
                .await;
                eprintln!("The guest you named is done.");
                break;
            }
            // A demo whose session has no room for another visit ends, so
            // that whatever keeps it running starts a fresh one.
            if room.is_demo() && room.guest_share_spent() {
                break;
            }
        }
    };
    // The demo ends by itself once its session is over.
    let played = async {
        match guest.as_mut() {
            Some(guest) => {
                let _ = guest.await;
            }
            None => std::future::pending().await,
        }
    };
    let mut ended_by_signal = false;
    tokio::select! {
        _ = shutdown.wait_for(|stop| *stop) => { ended_by_signal = true; },
        _ = end => {},
        _ = played => { ended_by_signal = true; },
    }
    let was_stopped = host.room.lock().await.was_stopped();
    if let Some(answering) = answering {
        answering.abort();
    }
    host.seal().await?;
    if let Some(phone) = phone {
        phone.finish(&host).await;
    }
    remote.abort();
    ui.abort();
    if let Some(guest) = guest {
        guest.abort();
        endpoint.close().await;
        demo::closing(&host).await;
        return Ok(SessionEnd::Stop);
    }
    endpoint.close().await;
    if let Some(path) = &args.control_file {
        remove_own_control_file(path, &host.control);
    }
    if let Some(path) = &args.public_demo {
        // The demo is over with this host: stop offering it.
        let _ = std::fs::remove_file(path);
    }
    eprintln!("Session ended. Evidence: {}", host.evidence.display());
    if let Some(error) = refused_later.lock().ok().and_then(|mut why| why.take()) {
        return Err(error);
    }
    // The owner may have said stop while the session was closing: read
    // again now that the owner's page is down.
    let stopped_by_owner = host.room.lock().await.stopped_by_owner();
    if !ended_by_signal && !was_stopped && !stopped_by_owner && args.keep_listening {
        Ok(SessionEnd::Rotate)
    } else {
        Ok(SessionEnd::Stop)
    }
}
/// Writes a demo host's public address, replacing the file whole: a
/// gateway never reads half of one.
async fn publish_demo(path: &std::path::Path, host: &Host) -> Result<()> {
    let room = host.room.lock().await;
    let (mut files, mut commands) = (Vec::new(), Vec::new());
    for item in &room.manifest().items {
        match &item.target {
            guestpass_manifest::Target::Read { path, .. } => files.push(path.clone()),
            guestpass_manifest::Target::Run { argv, .. } => commands.push(argv.join(" ")),
            _ => {}
        }
    }
    let mut host = DemoHost {
        version: 1,
        endpoint: host.endpoint.clone(),
        root: room.root(),
        files,
        commands,
    };
    drop(room);
    let mut described = serde_json::to_vec(&host)?;
    if described.len() > 4096 {
        // Too much to describe: a gateway then shows no live pass, and
        // the demo itself is offered as before.
        (host.files, host.commands) = (Vec::new(), Vec::new());
        described = serde_json::to_vec(&host)?;
    }
    let temp = path.with_extension(format!("{}.tmp", guestpass_session::room::random_id()));
    std::fs::write(&temp, described)?;
    std::fs::rename(&temp, path)?;
    Ok(())
}
impl Host {
    /// The tools as they are now, with the never-share list as it stands.
    pub(super) fn tools(&self) -> guestpass_tools::RunContext {
        self.tools
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    /// Adds a pattern to the sharer's never-share list and applies it to
    /// this session at once: what it covers is no longer offered, read or
    /// visible to commands. The list is the sharer's own file, so it
    /// holds for later sessions too.
    pub(super) fn never_add(&self, pattern: &str) -> Result<()> {
        // One addition at a time: each reads the file, then replaces it.
        let mut shown = self
            .never
            .patterns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_, on_file) = crate::never_share::add(&self.never.file, pattern)?;
        // A session's list only grows: what it started with and what was
        // added since stay in force here, whatever the file holds now.
        let mut patterns = shown.clone();
        for pattern in on_file {
            if !patterns.contains(&pattern) {
                patterns.push(pattern);
            }
        }
        let list =
            guestpass_sandbox::NeverShare::parse(&patterns.join("\n"), self.never.file.clone())
                .map_err(anyhow::Error::msg)?;
        self.tools
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .never = Some(Arc::new(list));
        *shown = patterns;
        Ok(())
    }
    /// The request this session answers, for the dashboard.
    fn asked(&self) -> Option<serde_json::Value> {
        let asked = self.request.as_ref()?;
        let made = asked.grant.lock().ok().and_then(|g| g.clone());
        Some(serde_json::json!({
            "name": asked.name,
            "want": asked.want,
            "holder": asked.holder,
            "self_held": asked.self_held,
            "named_items": asked.named,
            "gateway": self.gateway,
            "grant": made.as_ref().filter(|(_, taken)| *taken).map(|(grant, _)| grant),
            "undelivered": made.as_ref().is_some_and(|(_, taken)| !*taken),
        }))
    }
    /// A guest asks this machine to be let in, at its address. Only a key
    /// the owner keeps is heard: its request waits for the owner, under
    /// the name they keep it by, for what they named when the session
    /// started. Any other key is refused, and the owner is not troubled.
    pub(super) async fn asked_at_address(&self, holder: &B64, want: &str) -> Result<String> {
        let items = self
            .listen
            .clone()
            .ok_or_else(|| anyhow::anyhow!("this session takes no requests"))?;
        let want = want.trim();
        ensure!(
            want.len() <= 120 && guestpass_manifest::is_one_line(want),
            "what is asked for is one line of at most 120 bytes"
        );
        let name = trust::load_best_effort(&self.tools().home)
            .remove(&holder.0)
            .ok_or_else(|| anyhow::anyhow!("this key is not one the owner keeps"))?;
        let (id, new) = self.room.lock().await.ask_noting_new(
            name.clone(),
            holder.clone(),
            want.to_string(),
            items,
            PASS_SECONDS,
        )?;
        self.save().await?;
        // Only a request that now waits for the owner is announced: asking
        // again, or with access already, is the same request. Quoted, so
        // nothing in a name or a wish can act on the terminal.
        if new {
            eprintln!(
                "\nRequest from {name:?}{}. {}",
                if want.is_empty() {
                    String::new()
                } else {
                    format!(", for {want:?}")
                },
                self.answer_where.get().map_or_else(
                    || "Answer it on the dashboard.".to_string(),
                    |answer| answer.say(&id, holder)
                )
            );
        }
        Ok(id)
    }
    /// Answers the request without asking, for a key the owner keeps under
    /// `known_as`. The record says so first, so it shows why nobody
    /// approved this guest. The guestpass lasts as long as one does when
    /// its owner says nothing else.
    async fn approve_known(
        &self,
        known_as: &str,
        items: std::collections::BTreeSet<u32>,
    ) -> Result<String> {
        let holder = self.request.as_ref().map(|asked| asked.holder.0.clone());
        self.room.lock().await.record(
            "known_key",
            serde_json::json!({"holder":holder,"name":known_as,"admission":"automatic"}),
        )?;
        self.fulfil(items, PASS_SECONDS).await
    }
    /// Grants the request these items for this long, and tells its gateway,
    /// which turns the requester's page into the guestpass. One approval
    /// runs at a time. A gateway that refuses means the grant is revoked:
    /// nobody could use it. A gateway that cannot be reached leaves the
    /// outcome unknown, so the grant is kept and the same one is offered
    /// again on the next try: the gateway takes the same grant twice.
    async fn fulfil(&self, items: std::collections::BTreeSet<u32>, seconds: u64) -> Result<String> {
        let asked = self
            .request
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this session was not started for a request"))?;
        let gateway = self
            .gateway
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no gateway"))?;
        let _turn = asked.turn.lock().await;
        let known = asked.grant.lock().ok().and_then(|g| g.clone());
        let (grant, root) = match known {
            Some((grant, true)) => return Err(AlreadyApproved(grant).into()),
            Some((grant, false)) => {
                let room = self.room.lock().await;
                if let Err(ended) = room.active(&grant) {
                    // What was kept ran out or was revoked since: offered
                    // now, it would be a guestpass that does not work.
                    if let Ok(mut made) = asked.grant.lock() {
                        *made = None;
                    }
                    anyhow::bail!(
                        "the guestpass kept for this request is over ({ended}); approve again to make a new one"
                    );
                }
                (grant, room.root())
            }
            None => {
                let mut room = self.room.lock().await;
                let invitation = room.invite(asked.name.clone(), items, seconds, 900, 0)?;
                let grant = room.claim(&invitation.id, &invitation.secret, asked.holder.clone())?;
                if !asked.self_held {
                    room.disclose_custody(&grant, &gateway)?;
                }
                room.decide(&grant, true)?;
                if let Ok(mut made) = asked.grant.lock() {
                    *made = Some((grant.clone(), false));
                }
                (grant, room.root())
            }
        };
        self.save().await?;
        let http = http_client_builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        for attempt in 0..3u64 {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_secs(attempt)).await;
            }
            let answer = http
                .post(format!("{gateway}/host/fulfil"))
                .json(&serde_json::json!({"id":asked.code,"endpoint":self.endpoint,"root":root,"grant":grant}))
                .send()
                .await;
            // No answer, or a failing gateway, says nothing about whether
            // the approval was taken.
            let Ok(answer) = answer else { continue };
            if answer.status().is_success() {
                if let Ok(mut made) = asked.grant.lock() {
                    *made = Some((grant.clone(), true));
                }
                return Ok(grant);
            }
            // Busy is not a no: it is asked again, and the grant is kept.
            if answer.status().is_client_error() && answer.status().as_u16() != 429 {
                let why: serde_json::Value = answer.json().await.unwrap_or_default();
                let _ = self.room.lock().await.revoke(&grant);
                if let Ok(mut made) = asked.grant.lock() {
                    *made = None;
                }
                self.save().await?;
                anyhow::bail!(
                    "the gateway did not take the approval ({}); nothing was granted",
                    why["error"].as_str().unwrap_or("refused")
                );
            }
        }
        Err(Undelivered.into())
    }
    /// Offers the bridge a guestpass it could not take before, again and
    /// again until it takes it or refuses it. For a session nobody is at:
    /// there is no one to approve a second time.
    async fn keep_offering(
        &self,
        items: std::collections::BTreeSet<u32>,
        every: std::time::Duration,
    ) -> Result<String> {
        loop {
            tokio::time::sleep(every).await;
            match self.fulfil(items.clone(), PASS_SECONDS).await {
                Err(error) if error.is::<Undelivered>() => {}
                // Delivered meanwhile, by the owner on the dashboard:
                // that is the answer this was after.
                Err(error) => {
                    return match error.downcast::<AlreadyApproved>() {
                        Ok(AlreadyApproved(grant)) => Ok(grant),
                        Err(error) => Err(error),
                    };
                }
                Ok(grant) => return Ok(grant),
            }
        }
    }
    async fn seal(&self) -> Result<()> {
        self.room.lock().await.stop();
        // Cancel and drain admitted executions before the final signed event.
        let _drained = self.execution.acquire_many(4).await?;
        self.room.lock().await.close()?;
        self.save().await
    }
    async fn save(&self) -> Result<()> {
        // Serialize snapshots and disk writes under the same lock; a later
        // checkpoint can never be replaced by an older concurrent snapshot.
        let mut room = self.room.lock().await;
        // Most requests add nothing; rewriting the whole history for each
        // would hold this lock, which revocation also needs.
        if !room.unsaved() {
            return Ok(());
        }
        let bytes = serde_json::to_vec_pretty(&room.evidence())?;
        let temp = self
            .evidence
            .with_extension(format!("{}.tmp", guestpass_session::room::random_id()));
        private_write(&temp, &bytes)?;
        std::fs::rename(&temp, &self.evidence)?;
        room.mark_saved();
        Ok(())
    }
}
fn open_dashboard_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let launch = tokio::process::Command::new("/usr/bin/open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let launch = {
        let has_display = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !has_display {
            eprintln!(
                "Could not open a browser automatically (no graphical session found); open the dashboard URL above."
            );
            return;
        }
        tokio::process::Command::new("xdg-open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
    };
    #[cfg(not(unix))]
    let launch: std::io::Result<tokio::process::Child> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "unsupported platform",
    ));
    match launch {
        Ok(mut child) => {
            // Reap the launcher in the background and report non-zero exits.
            tokio::spawn(async move {
                match child.wait().await {
                    Ok(status) if status.success() => {}
                    Ok(status) => {
                        eprintln!(
                            "Could not open a browser automatically (launcher exited with {status}); open the dashboard URL above."
                        );
                    }
                    Err(error) => {
                        eprintln!(
                            "Could not open a browser automatically ({error}); open the dashboard URL above."
                        );
                    }
                }
            });
        }
        Err(error) => {
            eprintln!(
                "Could not open a browser automatically ({error}); open the dashboard URL above."
            );
        }
    }
}

fn private_write(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Private descriptor for an interactive local session under
/// `~/.guestpass/sessions/<pid>.json`, automatically removed when the session ends.
struct SessionRegistration {
    path: PathBuf,
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn register_local_session(
    home: &std::path::Path,
    url: &str,
    token: &str,
    root: &std::path::Path,
    evidence: &std::path::Path,
) -> Result<SessionRegistration> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let base = trust::store_dir(home)?;
    let sessions_dir = base.join("sessions");
    if !sessions_dir.exists() {
        match std::fs::DirBuilder::new().mode(0o700).create(&sessions_dir) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(error.into());
            }
            _ => {}
        }
    }
    let dir_meta = std::fs::symlink_metadata(&sessions_dir)?;
    ensure!(
        dir_meta.is_dir(),
        ".guestpass/sessions must be a directory and not a symlink"
    );
    if dir_meta.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(&sessions_dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let pid = std::process::id();
    let target = sessions_dir.join(format!("{pid}.json"));
    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        ensure!(
            meta.is_file(),
            "session descriptor path must not be a symlink or directory"
        );
    }

    let cwd = std::env::current_dir().ok();
    let abs_evidence = if evidence.is_absolute() {
        evidence.to_path_buf()
    } else if let Some(dir) = &cwd {
        dir.join(evidence)
    } else {
        evidence.to_path_buf()
    };

    let started_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let payload = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "url": url,
        "token": token,
        "pid": pid,
        "root": root.display().to_string(),
        "cwd": cwd.as_ref().map(|d| d.display().to_string()),
        "evidence_path": abs_evidence.display().to_string(),
        "started_at": started_at,
    }))?;
    let tmp = sessions_dir.join(format!(
        ".{pid}.{}.tmp",
        guestpass_session::room::random_id()
    ));
    private_write(&tmp, &payload)?;
    if let Err(error) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error.into());
    }
    Ok(SessionRegistration { path: target })
}
pub fn identity(args: Identity) -> Result<()> {
    let custom = args.out.is_some();
    let (key, path, created) = match args.out {
        Some(out) => {
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
                && !parent.exists()
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            let key = SigningKey::generate();
            private_write(&out, B64::encode(&key.secret_key_bytes()).0.as_bytes())?;
            (key, out, true)
        }
        None => {
            pair::load_or_create_identity(&trust::home_dir()?.join(".guestpass").join("ci.key"))?
        }
    };
    let public_key = public(&key.public_key()).0;
    println!("{public_key}");
    eprintln!(
        "{}",
        identity_next_steps(&public_key, &path, custom, created)
    );
    Ok(())
}

/// What `guestpass identity` says on stderr after the public key: where the
/// private key is, and how a GitHub Actions job is told to admit it.
fn identity_next_steps(
    public_key: &str,
    path: &std::path::Path,
    custom: bool,
    created: bool,
) -> String {
    let made = if created {
        "Made a key in"
    } else {
        "Your key is already in"
    };
    let mut out = format!(
        "\n{made} {}. It stays on this machine; the line above is its public half.\n\n\
         For a GitHub Actions job, name that key in the repository (a public key is not a secret):\n\n    \
         gh variable set GUESTPASS_KEY --body {public_key}\n",
        path.display()
    );
    if custom {
        out.push_str(&format!(
            "\nFor a CI job: its `guestpass connect` line expects ~/.guestpass/ci.key, so change its --identity to {}.\n",
            path.display()
        ));
    }
    out
}
fn format_session_summary(evidence: &Evidence, header: String) -> String {
    let mut grants = 0usize;
    let mut reissued = 0usize;
    let mut holders = std::collections::BTreeSet::new();
    let mut allowed = 0usize;
    let mut denied = 0usize;
    let mut approvals_approved = 0usize;
    let mut approvals_denied = 0usize;
    let mut bridge_custody = 0usize;
    let (mut more_approved, mut more_refused) = (0usize, 0usize);

    for signed in &evidence.events {
        let ev = &signed.event;
        match ev.kind.as_str() {
            "admitted" => {
                grants += 1;
                if let Some(holder) = ev.details["holder"].as_str() {
                    holders.insert(holder);
                }
            }
            "reissued" => {
                grants += 1;
                reissued += 1;
                if let Some(holder) = ev.details["grant"]["holder"].as_str() {
                    holders.insert(holder);
                }
            }
            "allowed" => allowed += 1,
            "denied" | "sign_in_refused" => denied += 1,
            "approval_answered" => match ev.details["approved"].as_bool() {
                Some(true) => approvals_approved += 1,
                Some(false) => approvals_denied += 1,
                None => {}
            },
            "gateway_custody" => bridge_custody += 1,
            "item_request_answered" => match ev.details["approved"].as_bool() {
                Some(true) => more_approved += 1,
                Some(false) => more_refused += 1,
                None => {}
            },
            _ => {}
        }
    }

    let mut lines = vec![header];
    let items = evidence.manifest.items.len();
    let reissue_note = if reissued > 0 {
        format!(", {reissued} reissued")
    } else {
        String::new()
    };
    lines.push(format!(
        "Warrants: {grants} Tenuo {} ({} holder {}{reissue_note}); {items} offered {}.",
        if grants == 1 { "grant" } else { "grants" },
        holders.len(),
        if holders.len() == 1 { "key" } else { "keys" },
        if items == 1 { "item" } else { "items" },
    ));
    lines.push(format!("Calls: {allowed} allowed, {denied} denied."));
    if approvals_approved > 0 || approvals_denied > 0 {
        lines.push(format!(
            "Approval answers: {approvals_approved} approved, {approvals_denied} denied.",
        ));
    }
    if more_approved > 0 || more_refused > 0 {
        lines.push(format!(
            "Requests for one more item: {more_approved} approved, {more_refused} refused.",
        ));
    }
    if bridge_custody > 0 {
        lines.push(format!(
            "Bridge custody: {bridge_custody} recorded {}.",
            if bridge_custody == 1 {
                "disclosure"
            } else {
                "disclosures"
            },
        ));
    }
    lines
        .push("Grants in this record are Tenuo warrants: https://github.com/tenuo-ai/tenuo".into());
    lines.join("\n")
}

fn verify_summary(evidence: &Evidence, closed: bool) -> String {
    format_session_summary(
        evidence,
        format!(
            "Signatures and event chain valid. Closing checkpoint: {}. Host attestations do not prove execution effects or diagnostic correctness.",
            if closed {
                "present"
            } else {
                "absent; incomplete session"
            }
        ),
    )
}

fn unverified_summary(evidence: &Evidence) -> String {
    let closed = evidence
        .events
        .last()
        .is_some_and(|e| e.event.kind == "closed");
    format_session_summary(
        evidence,
        format!(
            "Unverified session summary (signatures not checked here). Closing checkpoint: {}.",
            if closed {
                "present"
            } else {
                "absent; incomplete session"
            }
        ),
    )
}

pub fn verify(args: VerifyRoom) -> Result<()> {
    let evidence: Evidence = serde_json::from_slice(&std::fs::read(args.file)?)?;
    let closed = evidence.verify(&B64(args.root))?;
    ensure!(closed || args.allow_incomplete, INCOMPLETE);
    println!("{}", verify_summary(&evidence, closed));
    Ok(())
}

pub fn summarize(args: SummaryRoom) -> Result<()> {
    let evidence: Evidence = serde_json::from_slice(&std::fs::read(args.file)?)?;
    println!("{}", unverified_summary(&evidence));
    Ok(())
}
pub async fn connect(args: Connect) -> Result<()> {
    client::connect(args).await
}

fn load_private_identity(path: &std::path::Path) -> Result<SigningKey> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && meta.mode() & 0o077 == 0 && meta.len() < 128,
        "identity must be a private regular file (chmod 600); create one with `guestpass identity --out PATH`"
    );
    let bytes = B64(std::fs::read_to_string(path)?.trim().into()).decode::<32>()?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Asks for a guestpass with a key of the asker's own. The gateway passes
/// the request to the owner and the owner's answer back: it holds no key
/// and sees no call. When the owner has answered, connects to their
/// machine as `guestpass connect` does, or prints the ticket.
/// A request for a guestpass, made at a gateway under a key of the
/// asker's own. The gateway passes the request to the owner and their
/// answer back: it does not hold the key and sees no call.
pub(super) struct Requested {
    /// The link the owner answers.
    pub link: String,
    id: String,
    /// What lets the asker, and nobody else, ask about it again.
    cookie: String,
}

/// The bridge named in the environment: under its name, or under the
/// earlier one.
pub(super) fn bridge_from_environment() -> Option<String> {
    std::env::var("GUESTPASS_BRIDGE")
        .ok()
        .or_else(|| std::env::var("GUESTPASS_GATEWAY").ok())
}

/// The bridge a request goes through, as given or as the environment
/// or the default names it.
pub(super) fn request_gateway(given: Option<&str>) -> Result<String> {
    Ok(gateway::public_url(
        &given
            .map(String::from)
            .or_else(bridge_from_environment)
            .unwrap_or_else(|| "https://guest.tenuo.ai".into()),
    )?
    .trim_end_matches('/')
    .to_string())
}

pub(super) fn request_client() -> Result<reqwest::Client> {
    Ok(http_client_builder()
        .timeout(std::time::Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// Makes the request, and gives back its link for the owner.
pub(super) async fn send_request(
    http: &reqwest::Client,
    gateway: &str,
    name: &str,
    holder: &str,
    want: Option<&str>,
    seconds: u64,
) -> Result<Requested> {
    let created = http
        .post(format!("{gateway}/guest/request"))
        .header("Origin", gateway)
        .json(&serde_json::json!({
            "name": name,
            "holder": holder,
            "want": want,
            // The gateway keeps the request no longer than its asker waits.
            "seconds": seconds,
        }))
        .send()
        .await?;
    ensure!(
        created.status().is_success(),
        "the gateway did not take the request (HTTP {})",
        created.status().as_u16()
    );
    let cookie = created
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");
    ensure!(
        !cookie.is_empty(),
        "the gateway gave no way to ask about the request again"
    );
    let body: serde_json::Value = created.json().await?;
    let id = body["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("the gateway's answer names no request"))?
        .to_string();
    Ok(Requested {
        link: request_url(gateway, &id)?,
        id,
        cookie,
    })
}

/// The owner's answer to a request, if they have given one: the ticket
/// of the guestpass, and the key of the machine that answered. A link
/// someone else read can be answered from their machine: the owner can
/// say which key is theirs.
pub(super) async fn request_answer(
    http: &reqwest::Client,
    gateway: &str,
    requested: &Requested,
) -> Result<Option<(String, String)>> {
    let resp = http
        .get(format!("{gateway}/guest/request"))
        .query(&[("id", requested.id.as_str())])
        .header("Cookie", &requested.cookie)
        .send()
        .await?;
    ensure!(
        resp.status().is_success(),
        "the gateway no longer has the request: it has ended or was answered elsewhere"
    );
    let status: serde_json::Value = resp.json().await?;
    match status["ticket"]
        .as_str()
        .filter(|ticket| !ticket.is_empty())
    {
        Some(ticket) => Ok(Some(answered(ticket)?)),
        None => Ok(None),
    }
}

/// Tells the gateway the asker is done with a request: they stopped
/// waiting, or took up its answer. It can then not be answered and takes
/// no place among their requests. A gateway that does not know how is
/// left alone: the request ends there at its own time.
pub(super) async fn end_request(http: &reqwest::Client, gateway: &str, requested: &Requested) {
    let _ = http
        .post(format!("{gateway}/guest/request/end"))
        .header("Origin", gateway)
        .header("Cookie", &requested.cookie)
        .json(&serde_json::json!({"id": requested.id}))
        .send()
        .await;
}

/// What an owner is told to run to answer a request. When the asker
/// said they need a GitHub repository or one of its pull requests, as
/// `github:OWNER/REPO` or `github:OWNER/REPO#NUMBER`, the command offers
/// that; otherwise it leaves the owner to name a file.
pub(super) fn answer_command(link: &str, want: Option<&str>) -> String {
    if let Some(rest) = want.and_then(|want| want.trim().strip_prefix("github:")) {
        if let Some((repo, number)) = rest.split_once('#')
            && github::parse_repo_spec(repo).is_ok()
            && number.parse::<u64>().is_ok_and(|number| number >= 1)
        {
            return format!("guestpass expose --for {link} --github {repo} --pr {number}");
        }
        if github::parse_repo_spec(rest).is_ok() {
            return format!("guestpass expose --for {link} --github {rest}");
        }
    }
    format!("guestpass expose --for {link} --read FILE")
}

/// The address of a machine that waits for requests, as its session
/// prints it.
pub(super) fn machine_address(given: &str) -> Result<String> {
    Ok(given
        .trim()
        .parse::<iroh::EndpointId>()
        .map_err(|_| {
            anyhow::anyhow!(
                "that is not a machine's address: it is the line `guestpass expose --listen` prints on the owner's machine"
            )
        })?
        .to_string())
}

/// Asks the machine at `address` to be let in. The ticket is the one to
/// ask about the owner's answer with, and to connect with once let in.
pub(super) async fn ask_machine(
    endpoint: &iroh::Endpoint,
    address: &str,
    key: &SigningKey,
    want: &str,
) -> Result<Ticket> {
    network::ask(endpoint, address, key, want).await.map_err(|error| {
        match error.downcast_ref::<network::Refused>() {
            Some(_) => anyhow::anyhow!(
                "the machine did not take the request. Its owner does not keep your key, its session is not waiting for requests, or you were refused before. Your key, for them to keep with `guestpass trust add NAME KEY`: {}",
                public(&key.public_key()).0
            ),
            None => anyhow::anyhow!(
                "no machine answered at that address: its session is not running, or the address is another machine's ({error})"
            ),
        }
    })
}

/// Whether the owner has let the asker in: `false` while they have not
/// answered. An error once they said no, or the session is over.
pub(super) async fn machine_answer(
    endpoint: &iroh::Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
) -> Result<bool> {
    let status = network::rpc(
        endpoint,
        ticket,
        key,
        network::Request::Status {
            grant: ticket.id.clone(),
        },
    )
    .await
    .map_err(|error| match error.downcast_ref::<network::Refused>() {
        Some(_) => anyhow::anyhow!("the owner said no, or their session has ended"),
        None => error,
    })?;
    Ok(status.get("pending").is_none())
}

/// `guestpass request --to`: asks a waiting machine and, once its owner
/// has answered, gives the ticket to connect with.
async fn request_at(args: &RequestPass, address: &str, key: &SigningKey) -> Result<String> {
    let address = machine_address(address)?;
    let endpoint = network::endpoint().await?;
    let want = args.want.as_deref().unwrap_or("");
    let ticket = ask_machine(&endpoint, &address, key, want).await?;
    eprintln!(
        "Asked the machine at {address}. Its owner is asked on their side: there is no link to send.\nWaiting up to {} seconds for their answer.",
        args.timeout
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(args.timeout.max(1));
    loop {
        ensure!(
            std::time::Instant::now() < deadline,
            "the owner did not answer in time"
        );
        if machine_answer(&endpoint, &ticket, key).await? {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    endpoint.close().await;
    ticket.encode()
}

pub async fn request(args: RequestPass) -> Result<()> {
    let key = load_private_identity(&args.identity)?;
    let holder = public(&key.public_key()).0;
    if let Some(address) = args.to.clone() {
        let ticket = request_at(&args, &address, &key).await?;
        if args.ticket_only {
            eprintln!("The owner let you in.");
            println!("{ticket}");
            return Ok(());
        }
        eprintln!("The owner let you in. Connecting.");
        return client::connect(Connect {
            ticket,
            identity: Some(args.identity),
            print_config: false,
            claude: args.claude,
            codex: false,
            agent: args.agent,
        })
        .await;
    }
    let name = args.name.clone().unwrap_or_default();
    let gateway = request_gateway(args.gateway.as_deref())?;
    let http = request_client()?;
    let requested = send_request(
        &http,
        &gateway,
        &name,
        &holder,
        args.want.as_deref(),
        args.timeout.max(1),
    )
    .await?;
    let link = &requested.link;
    eprintln!("Send this link to the owner: {link}");
    eprintln!(
        "They answer on their machine, naming what to offer:\n  {}",
        answer_command(link, args.want.as_deref())
    );
    eprintln!(
        "Your key, which they see with the request: {holder}\nIf they keep it with `guestpass trust add NAME {holder}`, their side says the request is from you."
    );
    eprintln!("Waiting up to {} seconds for their answer.", args.timeout);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(args.timeout.max(1));
    let answer = async {
        loop {
            // Each question gets no longer than what is left, and an
            // answer counts only if it is here before the time is over.
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            ensure!(!left.is_zero(), "the owner did not answer in time");
            let asked =
                tokio::time::timeout(left, request_answer(&http, &gateway, &requested)).await;
            match asked {
                Ok(Ok(Some(answer))) if std::time::Instant::now() < deadline => {
                    return Ok(answer);
                }
                Ok(Ok(_)) | Err(_) => {}
                Ok(Err(error)) => return Err(error),
            }
            tokio::time::sleep(std::time::Duration::from_secs(2).min(left)).await;
        }
    }
    .await;
    // However the wait ended, with an answer, without one or with an
    // error, the request is done with at the gateway: it is not left
    // there to be answered, and takes no place.
    end_request(&http, &gateway, &requested).await;
    let (ticket, host) = answer?;

    if args.ticket_only {
        eprintln!("Answered by the machine with key {host}.");
        println!("{ticket}");
        return Ok(());
    }
    eprintln!("Answered by the machine with key {host}. Connecting to it.");
    client::connect(Connect {
        ticket,
        identity: Some(args.identity),
        print_config: false,
        claude: args.claude,
        codex: false,
        agent: args.agent,
    })
    .await
}

/// The key this machine's address is the public half of, kept in a
/// private file and made the first time, and the lock that says a
/// session is answering at that address. Two sessions at one address
/// would each get some of the requests.
fn listening_address(home: &std::path::Path) -> Result<(iroh::SecretKey, ListeningLock)> {
    use std::os::unix::fs::MetadataExt;
    let dir = trust::store_dir(home)?;
    let lock = dir.join("address.lock");
    // A lock left by a session that is gone is taken over.
    if let Ok(left) = std::fs::read_to_string(&lock) {
        let alive = left
            .trim()
            .parse::<i32>()
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .is_some_and(|pid| rustix::process::test_kill_process(pid).is_ok());
        ensure!(
            !alive,
            "another session on this machine is already waiting for requests (process {}). One session answers at the machine's address at a time",
            left.trim()
        );
        let _ = std::fs::remove_file(&lock);
    }
    private_write(&lock, std::process::id().to_string().as_bytes())?;
    let held = ListeningLock(lock);
    let file = dir.join("address.key");
    let key = match std::fs::symlink_metadata(&file) {
        Ok(meta) => {
            ensure!(
                meta.is_file() && meta.mode() & 0o077 == 0 && meta.len() < 128,
                "{} must be a private regular file (chmod 600)",
                file.display()
            );
            iroh::SecretKey::from_bytes(
                &B64(std::fs::read_to_string(&file)?.trim().into()).decode::<32>()?,
            )
        }
        Err(_) => {
            let key = iroh::SecretKey::generate();
            private_write(&file, B64::encode(&key.to_bytes()).0.as_bytes())?;
            key
        }
    };
    Ok((key, held))
}
/// Held while a session answers at the machine's address.
struct ListeningLock(std::path::PathBuf);
impl Drop for ListeningLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(super) fn http_client_builder() -> reqwest::ClientBuilder {
    guestpass_github::http_client_builder()
}

/// Serves one connection, for a web server with a proxy or a browser in
/// front that keeps its connections open and uses them again.
///
/// Whoever is in front may send a request on a connection at any moment it
/// has not itself given up on. A request sent as this side closes is lost,
/// so a connection that has just delivered an answer is never closed
/// unless that answer said so. It ends in one of three ways:
///
/// - An answer made once the connection is older than `life` says the
///   connection closes, and it closes after that answer.
/// - Nothing has come in and nothing has been sent for `life`, which is
///   longer than a proxy keeps a connection it does not use: it is closed.
///   A request still being worked on then is given as long again, and its
///   answer says the connection closes.
/// - An answer is not delivered: nothing of it could be sent for `life`,
///   or it is still held up twice `life` after its request. It is cut
///   short, and the connection with it.
pub(crate) async fn serve_for<S, B>(
    stream: tokio::net::TcpStream,
    service: S,
    life: std::time::Duration,
) where
    S: hyper::service::Service<
            hyper::Request<hyper::body::Incoming>,
            Response = hyper::Response<B>,
        >,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: hyper::body::Body + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    use std::sync::atomic::Ordering::Relaxed;
    let opened = tokio::time::Instant::now();
    let used = Used {
        opened,
        life,
        asked: Default::default(),
        at: Default::default(),
        working: Default::default(),
        closing: Default::default(),
    };
    let (used, service) = (&used, &service);
    let timed = hyper::service::service_fn(move |request| {
        used.asked();
        let answer = service.call(request);
        async move {
            let answer = answer.await;
            used.working.store(false, Relaxed);
            let mut response = answer?;
            if opened.elapsed() >= life || used.closing.load(Relaxed) {
                response.headers_mut().insert(
                    hyper::header::CONNECTION,
                    hyper::header::HeaderValue::from_static("close"),
                );
            }
            Ok::<_, S::Error>(response)
        }
    });
    let connection = hyper::server::conn::http1::Builder::new().serve_connection(
        Sending {
            io: hyper_util::rt::TokioIo::new(stream),
            used,
        },
        timed,
    );
    tokio::pin!(connection);
    loop {
        tokio::select! {
            _ = connection.as_mut() => return,
            () = tokio::time::sleep_until(used.last() + life) => {
                if used.last() + life > tokio::time::Instant::now() {
                    continue;
                }
                // A request still being worked on: as long again, once.
                if used.working.load(Relaxed) && !used.closing.swap(true, Relaxed) {
                    used.at.store(used.since_opened(), Relaxed);
                    continue;
                }
                return;
            }
        }
    }
}

/// When a connection was last in use: a request came in, or part of an
/// answer was sent.
struct Used {
    opened: tokio::time::Instant,
    life: std::time::Duration,
    /// When the last request came in, in milliseconds since `opened`.
    asked: std::sync::atomic::AtomicU64,
    /// When the connection was last in use, in milliseconds since `opened`.
    at: std::sync::atomic::AtomicU64,
    /// A request has come in and its answer is not made yet.
    working: std::sync::atomic::AtomicBool,
    /// The next answer says the connection closes.
    closing: std::sync::atomic::AtomicBool,
}

impl Used {
    fn since_opened(&self) -> u64 {
        u64::try_from(self.opened.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
    fn asked(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let now = self.since_opened();
        self.asked.store(now, Relaxed);
        self.at.store(now, Relaxed);
        self.working.store(true, Relaxed);
    }
    fn last(&self) -> tokio::time::Instant {
        let at = self.at.load(std::sync::atomic::Ordering::Relaxed);
        self.opened + std::time::Duration::from_millis(at)
    }
    /// Notes what a write of `whole` bytes did. Bytes sent are use. A
    /// write that could not take everything, twice `life` after the
    /// request, is an answer held up too long: the error ends the
    /// connection. Such a write always leaves part of the answer unsent,
    /// so an answer that was delivered is never followed by this.
    fn wrote(
        &self,
        sent: &std::task::Poll<std::io::Result<usize>>,
        whole: usize,
    ) -> std::io::Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        use std::task::Poll;
        let now = self.since_opened();
        if matches!(sent, Poll::Ready(Ok(n)) if *n > 0) {
            self.at.store(now, Relaxed);
        }
        let held_up = match sent {
            Poll::Pending => true,
            Poll::Ready(Ok(n)) => *n < whole,
            Poll::Ready(Err(_)) => false,
        };
        let limit = u64::try_from(self.life.as_millis()).unwrap_or(u64::MAX);
        if held_up && now.saturating_sub(self.asked.load(Relaxed)) > limit.saturating_mul(2) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the answer was not delivered in time",
            ));
        }
        Ok(())
    }
}

/// A connection that notes each time bytes of an answer are sent. An
/// answer is done when it has been sent, not when it is ready: one that
/// takes a while to deliver keeps its connection in use until then.
/// Bytes that come in are not counted, so a request that never arrives
/// whole keeps nothing open.
struct Sending<'a> {
    io: hyper_util::rt::TokioIo<tokio::net::TcpStream>,
    used: &'a Used,
}

impl hyper::rt::Read for Sending<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Sending<'_> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let sent = std::pin::Pin::new(&mut self.io).poll_write(cx, buf);
        match self.used.wrote(&sent, buf.len()) {
            Ok(()) => sent,
            Err(held_up) => std::task::Poll::Ready(Err(held_up)),
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let sent = std::pin::Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        let whole = bufs.iter().map(|buf| buf.len()).sum();
        match self.used.wrote(&sent, whole) {
            Ok(()) => sent,
            Err(held_up) => std::task::Poll::Ready(Err(held_up)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod naming_tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        expose: Expose,
    }

    /// The environment names the bridge under its name or the earlier
    /// one, and the lookup ends when neither is set.
    #[test]
    fn the_environment_names_the_bridge_under_either_name() {
        // Read only: other tests run in this process too.
        let expected = std::env::var("GUESTPASS_BRIDGE")
            .ok()
            .or_else(|| std::env::var("GUESTPASS_GATEWAY").ok());
        assert_eq!(bridge_from_environment(), expected);
    }

    /// The bridge is named with --via; the earlier names still work.
    #[test]
    fn the_bridge_is_named_with_via_and_the_earlier_names_still_work() {
        for flag in ["--via", "--bridge", "--gateway"] {
            let parsed = Wrapper::try_parse_from(["expose", ".", flag, "https://guest.tenuo.ai"])
                .unwrap()
                .expose;
            assert_eq!(
                parsed.gateway.as_deref(),
                Some("https://guest.tenuo.ai"),
                "{flag}"
            );
        }
    }

    #[test]
    fn github_is_named_or_found_and_its_options_need_it() {
        let found = Wrapper::try_parse_from(["expose", ".", "--github", "--pr", "73"])
            .unwrap()
            .expose;
        assert_eq!(found.github.as_deref(), Some("."));
        assert_eq!(found.pr, Some(73));
        let named = Wrapper::try_parse_from([
            "expose",
            ".",
            "--github",
            "tenuo-ai/guestpass",
            "--allow-comments",
        ])
        .unwrap()
        .expose;
        assert_eq!(named.github.as_deref(), Some("tenuo-ai/guestpass"));
        assert!(named.allow_comments);
        for alone in [
            vec!["expose", ".", "--pr", "73"],
            vec!["expose", ".", "--allow-comments"],
            vec!["expose", ".", "--github-token-file", "t"],
        ] {
            assert!(Wrapper::try_parse_from(alone).is_err());
        }
    }

    /// An asker who says they need a repository or a pull request gets a
    /// command for the owner that offers that, and nothing they wrote is
    /// run as part of it unless it reads as one.
    #[test]
    fn the_command_for_the_owner_offers_what_was_asked_for() {
        let link = "https://guest.tenuo.ai/r/Ab3dE5gH1j";
        assert_eq!(
            answer_command(link, Some("github:tenuo-ai/guestpass#73")),
            format!("guestpass expose --for {link} --github tenuo-ai/guestpass --pr 73")
        );
        assert_eq!(
            answer_command(link, Some("github:tenuo-ai/guestpass")),
            format!("guestpass expose --for {link} --github tenuo-ai/guestpass")
        );
        for other in [
            None,
            Some("the build log"),
            Some("github:not a repo; rm -rf ~"),
            Some("github:tenuo-ai/guestpass#0"),
            Some("github:tenuo-ai/guestpass#73; echo"),
        ] {
            assert_eq!(
                answer_command(link, other),
                format!("guestpass expose --for {link} --read FILE"),
                "{other:?}"
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod connection_tests {
    use std::convert::Infallible;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: test\r\n\r\n";
    const LARGE: &[u8] = b"GET /large HTTP/1.1\r\nhost: test\r\n\r\n";
    /// More than a connection holds unread.
    const LARGE_BYTES: usize = 64 * 1024 * 1024;

    /// A server that answers after `work`. Its answer to `/large` is
    /// `LARGE_BYTES` long.
    async fn serve(
        life: Duration,
        work: Duration,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(super::serve_for(
                    stream,
                    hyper::service::service_fn(move |request: hyper::Request<_>| async move {
                        tokio::time::sleep(work).await;
                        let size = match request.uri().path() {
                            "/large" => LARGE_BYTES,
                            _ => 4,
                        };
                        Ok::<_, Infallible>(hyper::Response::new(http_body_util::Full::new(
                            bytes::Bytes::from(vec![b'x'; size]),
                        )))
                    }),
                    life,
                ));
            }
        });
        (addr, server)
    }

    /// Reads one answer with a `content-length` from a connection kept
    /// open, and returns its head in lower case.
    async fn answer(stream: &mut tokio::net::TcpStream) -> String {
        let mut got = Vec::new();
        let mut whole = None;
        loop {
            if whole.is_none()
                && let Some(end) = got.windows(4).position(|four| four == b"\r\n\r\n")
            {
                let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
                let length: usize = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                whole = Some((head, end + 4 + length));
            }
            if let Some((head, all)) = &whole
                && got.len() >= *all
            {
                return head.clone();
            }
            let mut part = vec![0u8; 64 * 1024];
            let read = tokio::time::timeout(Duration::from_secs(20), stream.read(&mut part))
                .await
                .unwrap()
                .unwrap();
            assert!(read > 0, "closed before an answer");
            if whole.is_some() {
                // Only the length of the rest matters.
                let have = got.len();
                got.resize(have + read, 0);
            } else {
                got.extend_from_slice(&part[..read]);
            }
        }
    }

    /// The connection is closed: nothing more comes, and it ends.
    async fn closed(stream: &mut tokio::net::TcpStream) {
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut rest))
            .await
            .unwrap();
        // An end, or a reset where this side had not read everything.
        assert!(
            read.is_err() || rest.is_empty(),
            "{} more bytes",
            rest.len()
        );
    }

    #[tokio::test]
    async fn a_request_being_worked_on_when_the_time_is_up_is_answered() {
        let (addr, server) = serve(Duration::from_millis(1000), Duration::from_millis(1400)).await;
        // Nothing came in or went out for the connection's time while the
        // request was worked on. It is answered whole, and told the
        // connection is closing.
        let mut busy = tokio::net::TcpStream::connect(addr).await.unwrap();
        busy.write_all(REQUEST).await.unwrap();
        let head = answer(&mut busy).await;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert!(head.contains("connection: close"), "{head}");
        closed(&mut busy).await;
        // One that nothing uses is closed at its time.
        let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
        closed(&mut idle).await;
        server.abort();
    }

    /// A proxy sends its next request on a connection it used a moment
    /// ago. That connection is never closed under it: past its time, the
    /// answer says it closes, and then it does.
    #[tokio::test]
    async fn a_connection_in_use_closes_after_an_answer_and_not_between_two() {
        let (addr, server) = serve(Duration::from_millis(2000), Duration::ZERO).await;
        let mut kept = tokio::net::TcpStream::connect(addr).await.unwrap();
        kept.write_all(REQUEST).await.unwrap();
        let first = answer(&mut kept).await;
        assert!(first.starts_with("http/1.1 200"), "{first}");
        assert!(!first.contains("connection: close"), "{first}");
        tokio::time::sleep(Duration::from_millis(1200)).await;
        kept.write_all(REQUEST).await.unwrap();
        assert!(answer(&mut kept).await.starts_with("http/1.1 200"));
        // Older than its time now, and used less than that long ago: still
        // open, answered, and closed once the answer is sent.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        kept.write_all(REQUEST).await.unwrap();
        let last = answer(&mut kept).await;
        assert!(last.starts_with("http/1.1 200"), "{last}");
        assert!(last.contains("connection: close"), "{last}");
        closed(&mut kept).await;
        server.abort();
    }

    /// An answer is in use until it has been sent. One that was ready at
    /// once and took longer than the connection's time to deliver leaves
    /// the connection open for the next request as long as any other.
    #[tokio::test]
    async fn an_answer_slow_to_deliver_keeps_its_connection_in_use() {
        let (addr, server) = serve(Duration::from_millis(2000), Duration::ZERO).await;
        let mut kept = tokio::net::TcpStream::connect(addr).await.unwrap();
        kept.write_all(LARGE).await.unwrap();
        // The answer is ready at once. It is read a part at a time, and
        // its last part is sent a second and a half later.
        let (mut got, mut part) = (0usize, vec![0u8; 1024 * 1024]);
        let (mut pauses, mut whole) = (0, usize::MAX);
        while got < whole {
            let read = tokio::time::timeout(Duration::from_secs(20), kept.read(&mut part))
                .await
                .unwrap()
                .unwrap();
            assert!(read > 0, "closed after {got} bytes");
            if got == 0 {
                // The head comes with the first bytes.
                let head = part[..read].windows(4).position(|four| four == b"\r\n\r\n");
                whole = head.unwrap() + 4 + LARGE_BYTES;
            }
            got += read;
            if got / (4 * 1024 * 1024) > pauses && pauses < 15 {
                pauses += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        // Longer after the answer was ready than a connection may be
        // quiet, and not that long after it was sent.
        tokio::time::sleep(Duration::from_millis(1000)).await;
        kept.write_all(REQUEST).await.unwrap();
        let next = answer(&mut kept).await;
        assert!(next.starts_with("http/1.1 200"), "{next}");
        assert!(next.contains("connection: close"), "{next}");
        closed(&mut kept).await;
        server.abort();
    }

    /// An answer that is still held up twice the connection's time after
    /// its request is cut short, however steadily it is being taken. It
    /// is never delivered whole and then followed by a close it did not
    /// announce.
    #[tokio::test]
    async fn an_answer_held_up_too_long_is_cut_short() {
        let (addr, server) = serve(Duration::from_millis(300), Duration::ZERO).await;
        let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
        slow.write_all(LARGE).await.unwrap();
        // Taken steadily, at a rate that needs well over a second.
        let (mut got, mut part) = (0usize, vec![0u8; 2 * 1024 * 1024]);
        loop {
            let read = tokio::time::timeout(Duration::from_secs(20), slow.read(&mut part))
                .await
                .unwrap();
            match read {
                Ok(read) if read > 0 => got += read,
                _ => break,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(got < LARGE_BYTES, "{got}");
        server.abort();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod result_tests {
    use serde_json::json;

    /// An agent on protocol revision 2026-07-28 refuses a result without
    /// `resultType`. A host's answer has none; the result sent on has one,
    /// whether the call worked or failed.
    #[test]
    fn a_tool_result_says_it_is_complete() {
        for answer in [
            json!({"content":[{"type":"text","text":"x"}]}),
            json!({"content":[{"type":"text","text":"no"}],"isError":true}),
            json!({"content":[],"resultType":"complete"}),
        ] {
            let failed = answer.get("isError").cloned();
            let sent = serde_json::to_value(super::tool_result(answer).unwrap()).unwrap();
            assert_eq!(sent["resultType"], "complete");
            assert_eq!(sent.get("isError").cloned(), failed);
        }
        assert!(super::tool_result(json!({"content":"not a list"})).is_err());
    }

    /// A request link names its gateway and its code, and nothing else.
    #[test]
    fn a_request_link_is_a_gateway_and_a_code() {
        assert_eq!(
            super::request_link(" https://guest.tenuo.ai/r/Abc123xyz9 ").unwrap(),
            (
                "https://guest.tenuo.ai".to_string(),
                "Abc123xyz9".to_string()
            )
        );
        assert_eq!(
            super::request_link("http://127.0.0.1:8080/r/Abc123xyz9")
                .unwrap()
                .0,
            "http://127.0.0.1:8080"
        );
        for bad in [
            "Abc123xyz9",
            "https://guest.tenuo.ai/",
            "https://guest.tenuo.ai/r/",
            "https://guest.tenuo.ai/r/short",
            "https://guest.tenuo.ai/r/Abc123-yz9",
            "https://guest.tenuo.ai/r/Abc123xyz9/more",
            "https://guest.tenuo.ai/r/Abc123xyz9?x=1",
            "https://guest.tenuo.ai/demo",
            "http://guest.example/r/Abc123xyz9",
        ] {
            assert!(super::request_link(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn expose_parses_trailing_command_and_flags() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            expose: super::Expose,
        }

        let bare = Wrapper::try_parse_from(["expose"]).unwrap().expose;
        assert_eq!(bare.project, std::path::PathBuf::from("."));
        assert!(bare.reads.is_empty());
        assert!(bare.command.is_empty());
        assert!(!bare.no_auto);

        let with_cmd = Wrapper::try_parse_from(["expose", ".", "--", "npm", "run", "build"])
            .unwrap()
            .expose;
        assert_eq!(with_cmd.project, std::path::PathBuf::from("."));
        assert_eq!(with_cmd.command, vec!["npm", "run", "build"]);

        let implicit_dir = Wrapper::try_parse_from(["expose", "--no-auto", "--", "pytest", "-q"])
            .unwrap()
            .expose;
        assert_eq!(implicit_dir.project, std::path::PathBuf::from("."));
        assert!(implicit_dir.no_auto);
        assert_eq!(implicit_dir.command, vec!["pytest", "-q"]);
    }

    #[test]
    fn parse_run_argvs_combines_json_and_trailing_command() {
        let combined = super::parse_run_argvs(
            &[r#"["node","--version"]"#.into()],
            &["npm".into(), "test".into()],
        )
        .unwrap();
        assert_eq!(
            combined,
            vec![
                vec!["node".to_string(), "--version".to_string()],
                vec!["npm".to_string(), "test".to_string()],
            ]
        );
        assert!(super::parse_run_argvs(&["[]".into()], &[]).is_err());
        assert!(super::parse_run_argvs(&["not-json".into()], &[]).is_err());
    }

    fn test_tools(root: &std::path::Path) -> guestpass_tools::RunContext {
        guestpass_tools::RunContext {
            project_root: root.canonicalize().unwrap(),
            home: root.to_path_buf(),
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
        }
    }

    #[test]
    fn auto_discovery_finds_configs_across_stacks_and_skips_secrets_and_oversized() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("pyproject.toml"), "[project]\nname = \"demo\"\n").unwrap();
        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        std::fs::write(root.join("Dockerfile"), "FROM alpine\n").unwrap();
        std::fs::write(root.join(".env"), "API_KEY=supersecretvalue12345\n").unwrap();
        // Oversized lockfile exceeds MAX_READ_BYTES and should be skipped.
        std::fs::write(
            root.join("package-lock.json"),
            vec![b' '; (guestpass_tools::MAX_READ_BYTES + 1) as usize],
        )
        .unwrap();
        // Hard link to .env under a candidate name must be refused.
        std::fs::hard_link(root.join(".env"), root.join("Makefile")).unwrap();

        let tools = test_tools(root);
        let found: Vec<String> = super::discover_read_targets(&tools)
            .into_iter()
            .filter_map(|t| match t {
                guestpass_manifest::Target::Read { path, .. } => Some(path),
                _ => None,
            })
            .collect();
        assert!(found.contains(&"pyproject.toml".to_string()), "{found:?}");
        assert!(found.contains(&"Cargo.toml".to_string()), "{found:?}");
        assert!(found.contains(&"Dockerfile".to_string()), "{found:?}");
        assert!(!found.contains(&".env".to_string()), "{found:?}");
        assert!(!found.contains(&"Makefile".to_string()), "{found:?}");
        assert!(
            !found.contains(&"package-lock.json".to_string()),
            "{found:?}"
        );
    }

    #[test]
    fn auto_discovery_returns_empty_for_empty_directory() {
        let dir = tempfile::tempdir().unwrap();
        let tools = test_tools(dir.path());
        assert!(super::discover_read_targets(&tools).is_empty());
    }

    #[test]
    fn validate_read_target_rejects_directories_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("big.log"),
            vec![b'x'; (guestpass_tools::MAX_FILE_BYTES + 1) as usize],
        )
        .unwrap();
        // Larger than one read returns, and shared all the same.
        std::fs::write(
            root.join("build.log"),
            vec![b'x'; (guestpass_tools::MAX_READ_BYTES + 1) as usize],
        )
        .unwrap();
        let tools = test_tools(root);
        assert!(matches!(
            super::validate_read_target(&tools, "build.log"),
            Ok(guestpass_manifest::Target::Read { max_bytes, .. })
                if max_bytes == guestpass_tools::MAX_FILE_BYTES
        ));

        let dir_err = super::validate_read_target(&tools, "src").unwrap_err();
        assert!(dir_err.to_string().contains("is a directory"), "{dir_err}");

        let size_err = super::validate_read_target(&tools, "big.log").unwrap_err();
        assert!(size_err.to_string().contains("over 16 MiB"), "{size_err}");
    }

    /// A folder's files are offered one by one, in name order: none with a
    /// secret's name, none twice, none past the room there is, and none
    /// from outside the project.
    #[test]
    fn a_folder_offers_its_files_one_by_one() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("out/sub")).unwrap();
        for (name, text) in [
            ("out/a.xml", "a"),
            ("out/sub/b.log", "b"),
            ("out/c.txt", "c"),
            ("out/.env", "TOKEN=1"),
            ("other.txt", "o"),
        ] {
            std::fs::write(root.join(name), text).unwrap();
        }
        let tools = test_tools(root);
        let paths = |targets: &[guestpass_manifest::Target]| -> Vec<String> {
            targets
                .iter()
                .filter_map(|target| match target {
                    guestpass_manifest::Target::Read { path, .. } => Some(path.clone()),
                    _ => None,
                })
                .collect()
        };

        let (found, left_out) = super::folder_read_targets(&tools, "out", 50, &[]).unwrap();
        assert_eq!(paths(&found), ["out/a.xml", "out/c.txt", "out/sub/b.log"]);
        assert_eq!(left_out, 1, "the secret-named file");

        // Room for two: the third is counted, not offered.
        let (found, left_out) = super::folder_read_targets(&tools, "out", 2, &[]).unwrap();
        assert_eq!(paths(&found), ["out/a.xml", "out/c.txt"]);
        assert_eq!(left_out, 2);

        // A file already named with --read is not offered again.
        let had = [super::validate_read_target(&tools, "out/a.xml").unwrap()];
        let (found, _) = super::folder_read_targets(&tools, "out", 50, &had).unwrap();
        assert_eq!(paths(&found), ["out/c.txt", "out/sub/b.log"]);

        let file = super::folder_read_targets(&tools, "other.txt", 50, &[]).unwrap_err();
        assert!(file.to_string().contains("not a folder"), "{file}");
        let outside = super::folder_read_targets(&tools, "..", 50, &[]).unwrap_err();
        assert!(
            outside.to_string().contains("outside the project"),
            "{outside}"
        );
    }

    #[test]
    fn folder_reads_skip_secret_values_in_names_and_bound_all_entries() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("out")).unwrap();
        std::fs::write(root.join(".env"), "API_TOKEN=Zq8vL2mN4pR7sT1w\n").unwrap();
        std::fs::write(root.join("out/ok.txt"), "ok").unwrap();
        std::fs::write(root.join("out/cache-Zq8vL2mN4pR7sT1w.json"), "{}").unwrap();

        let mut tools = test_tools(root);
        tools.secrets =
            guestpass_tools::secrets::SecretValues::load(root, root, Vec::new(), Vec::new())
                .values
                .into();

        let (found, left_out) = super::folder_read_targets(&tools, "out", 50, &[]).unwrap();
        let paths: Vec<_> = found
            .iter()
            .filter_map(|t| match t {
                guestpass_manifest::Target::Read { path, .. } => Some(path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(paths, ["out/ok.txt"]);
        assert_eq!(left_out, 1, "filename carrying a known secret is omitted");

        // Room exhausted skips validation while keeping the omission count.
        let (found, left_out) = super::folder_read_targets(&tools, "out", 0, &[]).unwrap();
        assert!(found.is_empty());
        assert_eq!(left_out, 2);

        // Empty directories count toward the traversal budget inside the loop.
        for i in 0..12 {
            std::fs::create_dir_all(root.join(format!("empty/d{i}"))).unwrap();
        }
        let err = super::folder_read_targets_limited(&tools, "empty", 50, &[], 10).unwrap_err();
        assert!(err.to_string().contains("too many entries"), "{err}");

        // Parent `--read-dir .` skips noisy VCS/dependency/build subdirectories
        // (and does not spend its walk budget inside them), while an explicit
        // target inside a build folder still works.
        for rel in [
            ".git/objects/ab/cdef",
            ".guestpass/history.json",
            "node_modules/pkg/index.js",
            "target/debug/out.log",
            ".venv/lib/site.py",
            "__pycache__/mod.pyc",
        ] {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "content").unwrap();
        }
        std::fs::write(root.join("README.md"), "# hi").unwrap();
        let (found, _) = super::folder_read_targets(&tools, ".", 50, &[]).unwrap();
        let root_paths: Vec<_> = found
            .iter()
            .filter_map(|t| match t {
                guestpass_manifest::Target::Read { path, .. } => Some(path.as_str()),
                _ => None,
            })
            .collect();
        assert!(root_paths.contains(&"README.md"), "{root_paths:?}");
        assert!(root_paths.contains(&"out/ok.txt"), "{root_paths:?}");
        for skipped in [
            ".git/objects/ab/cdef",
            ".guestpass/history.json",
            "node_modules/pkg/index.js",
            "target/debug/out.log",
            ".venv/lib/site.py",
            "__pycache__/mod.pyc",
        ] {
            assert!(
                !root_paths.contains(&skipped),
                "{skipped} should be pruned from --read-dir .: {root_paths:?}"
            );
        }
        let (explicit, _) = super::folder_read_targets(&tools, "target/debug", 50, &[]).unwrap();
        let explicit_paths: Vec<_> = explicit
            .iter()
            .filter_map(|t| match t {
                guestpass_manifest::Target::Read { path, .. } => Some(path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(explicit_paths, ["target/debug/out.log"]);
    }

    /// A folder to list is checked as the list tool will look at it, and
    /// the project itself is named `.`.
    #[tokio::test]
    async fn a_folder_to_list_is_checked_when_it_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/index.js"), "x").unwrap();
        let tools = test_tools(root);
        assert_eq!(
            super::validate_list_target(&tools, ".").await.unwrap(),
            guestpass_manifest::Target::List {
                path: ".".into(),
                depth: guestpass_tools::MAX_LIST_DEPTH
            }
        );
        assert!(matches!(
            super::validate_list_target(&tools, "src").await.unwrap(),
            guestpass_manifest::Target::List { path, .. } if path == "src"
        ));
        assert!(
            super::validate_list_target(&tools, "src/index.js")
                .await
                .is_err()
        );
        assert!(super::validate_list_target(&tools, "..").await.is_err());
        assert!(
            super::validate_list_target(&tools, "missing")
                .await
                .is_err()
        );
    }

    /// What the asker is shown and told to send comes from the gateway it
    /// named and a code of the usual form, not from the gateway's words.
    #[test]
    fn the_link_and_the_answering_key_are_made_here_not_taken_as_text() {
        let gateway = "https://guest.tenuo.ai";
        assert_eq!(
            super::request_url(gateway, "Ab3dE5gH1j").unwrap(),
            "https://guest.tenuo.ai/r/Ab3dE5gH1j"
        );
        for code in [
            "",
            "short",
            "Ab3dE5gH1j\n  rm -rf ~",
            "Ab3dE5gH1j\u{1b}[2K",
            "Ab3dE5gH1j --read /etc/passwd",
            "Ab3dE5gH1j?x=1",
            "../../etc",
            "Ab3dE5gH1j#\n  rm -rf ~",
            "Ab3dE5gH1j#\u{1b}[2K",
            "Ab3dE5gH1j#frag",
            "Ab3dE5gH1j/more",
            "Ab3dE5gH1j%0a",
        ] {
            assert!(super::request_url(gateway, code).is_err(), "{code:?}");
        }
        let root = super::public(&tenuo::SigningKey::generate().public_key());
        let ticket = |root: &str| {
            super::Ticket {
                version: 2,
                endpoint: "0".repeat(64),
                root: super::B64(root.into()),
                id: "grant-1".into(),
                secret: None,
            }
            .encode()
            .unwrap()
        };
        let (kept, host) = super::answered(&ticket(&root.0)).unwrap();
        assert_eq!(host, root.0);
        assert_eq!(super::Ticket::parse(&kept).unwrap().root, root);
        for not_a_key in [
            "\u{1b}[2J\u{1b}[Hthe owner's machine",
            "key\nAnswered by",
            "",
        ] {
            assert!(
                super::answered(&ticket(not_a_key)).is_err(),
                "{not_a_key:?}"
            );
        }
        assert!(super::answered("not a ticket").is_err());
    }

    /// What a gateway says the asker's key is reaches the owner's terminal
    /// only as a key.
    #[test]
    fn the_askers_key_is_a_key_or_the_request_is_refused() {
        let key = super::public(&tenuo::SigningKey::generate().public_key());
        assert_eq!(super::asker_key(&serde_json::json!(key)).unwrap(), key);
        for not_a_key in [
            serde_json::json!("\u{1b}[2J\u{1b}[HApproved by you"),
            serde_json::json!("key\nTheir key is one you keep"),
            serde_json::json!(""),
            serde_json::json!(format!("{} ", key.0)),
            serde_json::json!(7),
            serde_json::Value::Null,
        ] {
            assert!(super::asker_key(&not_a_key).is_err(), "{not_a_key}");
        }
    }

    #[test]
    fn approving_a_known_key_goes_with_a_request_and_request_takes_its_flags() {
        use clap::Parser;
        let link = "https://guest.tenuo.ai/r/Abc123xyz9";
        assert!(
            crate::Cli::try_parse_from([
                "guestpass",
                "expose",
                ".",
                "--read",
                "a.log",
                "--for",
                link,
                "--approve-trusted",
            ])
            .is_ok()
        );
        assert!(
            crate::Cli::try_parse_from(["guestpass", "expose", ".", "--approve-trusted"]).is_err()
        );
        let request = |extra: &[&str]| {
            crate::Cli::try_parse_from(
                [
                    "guestpass",
                    "request",
                    "--name",
                    "ci",
                    "--identity",
                    "me.key",
                ]
                .iter()
                .chain(extra)
                .copied(),
            )
        };
        assert!(request(&[]).is_ok());
        assert!(request(&["--want", "the build log", "--ticket-only"]).is_ok());
        assert!(request(&["--claude"]).is_ok());
        assert!(request(&["--ticket-only", "--claude"]).is_err());
        assert!(crate::Cli::try_parse_from(["guestpass", "request", "--name", "ci"]).is_err());
        assert!(crate::Cli::try_parse_from(["guestpass", "trust", "list"]).is_ok());
        assert!(
            crate::Cli::try_parse_from(["guestpass", "trust", "add", "laptop", "-AbC"]).is_ok()
        );
    }

    #[test]
    fn expose_admit_takes_keys_and_not_a_request_or_a_demo() {
        use clap::Parser;
        let parse = |extra: &[&str]| {
            crate::Cli::try_parse_from(
                ["guestpass", "expose", ".", "--read", "a.log"]
                    .iter()
                    .chain(extra)
                    .copied(),
            )
        };
        // A key is base64url: one in 64 starts with a hyphen.
        assert!(parse(&["--admit", "-AXXAcfl2stiepYIdwzh_2x3lQWs2rVHy4QD69cFuAg"]).is_ok());
        assert!(parse(&["--admit", "a", "--admit", "b"]).is_ok());
        assert!(
            parse(&[
                "--admit",
                "a",
                "--for",
                "https://guest.tenuo.ai/r/Abc123xyz9"
            ])
            .is_err()
        );
        assert!(parse(&["--admit", "a", "--public-demo", "demo.json"]).is_err());
    }

    #[test]
    fn expose_open_flag_conflicts_with_control_file_and_public_demo() {
        use clap::Parser;
        assert!(crate::Cli::try_parse_from(["guestpass", "expose", ".", "--open"]).is_ok());
        assert!(
            crate::Cli::try_parse_from([
                "guestpass",
                "expose",
                ".",
                "--open",
                "--control-file",
                "owner.json",
            ])
            .is_err()
        );
        assert!(
            crate::Cli::try_parse_from([
                "guestpass",
                "expose",
                ".",
                "--open",
                "--public-demo",
                "demo.json",
            ])
            .is_err()
        );
    }

    #[test]
    fn a_control_file_request_notice_pastes_as_printed() {
        let answer = super::AnswerWhere {
            place: super::AnswerPlace::ControlFile("ctl-$(printf x) it's.json".into()),
            telegram: false,
        };
        let said = answer.say("ID", &guestpass_session::messages::B64("KEY".into()));
        assert!(
            said.contains(r"--control-file 'ctl-$(printf x) it'\''s.json' approve --holder KEY ID"),
            "{said}"
        );
        assert!(said.contains(r"--control-file 'ctl-$(printf x) it'\''s.json' deny ID"));
        let plain = super::AnswerWhere {
            place: super::AnswerPlace::ControlFile("/tmp/ctl.json".into()),
            telegram: true,
        };
        assert!(
            plain
                .say("ID", &guestpass_session::messages::B64("KEY".into()))
                .ends_with("--control-file /tmp/ctl.json deny ID`, or in Telegram.")
        );
    }

    #[test]
    fn a_waiting_call_names_the_real_control_file() {
        let file = super::AnswerWhere {
            place: super::AnswerPlace::ControlFile("/home/me/.guestpass/control/ops.json".into()),
            telegram: false,
        };
        let said = file.call_waits("A call of item 3", "ID");
        assert_eq!(
            said,
            "A call of item 3 waits for your approval: guestpass owner --control-file /home/me/.guestpass/control/ops.json approve-call ID  (or deny-call). `status` shows its arguments."
        );
        assert!(!said.contains("PATH"));
        let dashboard = super::AnswerWhere {
            place: super::AnswerPlace::Dashboard("http://127.0.0.1:1/#t".into()),
            telegram: true,
        };
        assert_eq!(
            dashboard.call_waits("A call of item 1", "ID"),
            "A call of item 1 waits for your approval in Telegram."
        );
    }

    #[test]
    fn register_local_session_writes_private_descriptor_and_cleans_up_on_drop() -> anyhow::Result<()>
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir()?;
        let project = tmp.path().join("demo-repo");
        std::fs::create_dir_all(&project)?;
        let expected_path = tmp
            .path()
            .join(".guestpass")
            .join("sessions")
            .join(format!("{}.json", std::process::id()));
        {
            let _guard = super::register_local_session(
                tmp.path(),
                "http://127.0.0.1:45123/",
                "secret-token-123",
                &project,
                std::path::Path::new("receipts/session.json"),
            )?;
            let dir_mode = std::fs::symlink_metadata(tmp.path().join(".guestpass/sessions"))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            let file_mode = std::fs::symlink_metadata(&expected_path)?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
            let parsed: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&expected_path)?)?;
            assert_eq!(parsed["version"], 1);
            assert_eq!(parsed["url"], "http://127.0.0.1:45123/");
            assert_eq!(parsed["token"], "secret-token-123");
            assert_eq!(parsed["pid"], std::process::id());
            assert_eq!(parsed["root"], project.display().to_string());
            let ev = parsed["evidence_path"].as_str().unwrap_or("");
            assert!(
                std::path::Path::new(ev).is_absolute() && ev.ends_with("receipts/session.json"),
                "expected absolute evidence_path, got {ev:?}"
            );
        }
        assert!(
            !expected_path.exists(),
            "session descriptor should be removed on drop"
        );
        Ok(())
    }

    #[test]
    fn register_local_session_rejects_symlink_sessions_dir_and_target() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let decoy = tmp.path().join("decoy");
        std::fs::create_dir_all(&decoy)?;
        let gp_dir = tmp.path().join(".guestpass");
        std::fs::create_dir_all(&gp_dir)?;
        std::os::unix::fs::symlink(&decoy, gp_dir.join("sessions"))?;
        assert!(
            super::register_local_session(
                tmp.path(),
                "http://127.0.0.1:1/",
                "tok",
                tmp.path(),
                std::path::Path::new("session.json"),
            )
            .is_err()
        );

        std::fs::remove_file(gp_dir.join("sessions"))?;
        std::fs::create_dir_all(gp_dir.join("sessions"))?;
        let target = gp_dir
            .join("sessions")
            .join(format!("{}.json", std::process::id()));
        std::os::unix::fs::symlink(decoy.join("out.json"), &target)?;
        assert!(
            super::register_local_session(
                tmp.path(),
                "http://127.0.0.1:1/",
                "tok",
                tmp.path(),
                std::path::Path::new("session.json"),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn cli_help_lists_bridge_standby_and_telegram() {
        use clap::CommandFactory;
        let help = crate::Cli::command().render_help().to_string();
        assert!(help.contains("owner, bridge, support"), "{help}");
        assert!(help.contains("trust, telegram"), "{help}");
        // The CI flow starts with `guestpass identity`: it is listed with
        // the main commands.
        assert!(help.contains("\n  identity "), "{help}");
        assert!(help.contains("request, standby"), "{help}");
        assert!(!help.contains("owner, gateway"), "{help}");
    }

    #[test]
    fn verify_summary_reports_warrants_calls_approvals_and_tenuo_link() {
        let manifest = guestpass_manifest::Manifest::from_groups(
            guestpass_manifest::PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![(
                "selected".into(),
                vec![
                    guestpass_manifest::Target::Read {
                        path: "Cargo.toml".into(),
                        max_bytes: 1024,
                        file_id: guestpass_manifest::FileId { dev: 1, ino: 1 },
                    },
                    guestpass_manifest::Target::Read {
                        path: "README.md".into(),
                        max_bytes: 1024,
                        file_id: guestpass_manifest::FileId { dev: 1, ino: 2 },
                    },
                ],
            )],
        )
        .unwrap();
        let mut room = guestpass_session::room::Room::new(manifest, 600).unwrap();
        let holder = tenuo::SigningKey::generate();
        let inv = room
            .invite("bot".into(), [1u32].into_iter().collect(), 300, 300, 0)
            .unwrap();
        let grant = room
            .claim(
                &inv.id,
                &inv.secret,
                guestpass_session::room::public(&holder.public_key()),
            )
            .unwrap();
        room.decide(&grant, true).unwrap();
        room.record("allowed", json!({"grant": grant, "item": 1}))
            .unwrap();
        room.record("denied", json!({"grant": grant, "item": 2}))
            .unwrap();
        room.record(
            "approval_answered",
            json!({"id": "a1", "grant": grant, "item": 1, "approved": true, "via": "telegram"}),
        )
        .unwrap();
        room.record(
            "approval_answered",
            json!({"id": "a2", "grant": grant, "item": 1, "approved": false, "via": "telegram"}),
        )
        .unwrap();
        room.close().unwrap();

        let evidence = room.evidence();
        let summary = super::verify_summary(&evidence, true);
        assert!(
            summary.starts_with("Signatures and event chain valid. Closing checkpoint: present.")
        );
        assert!(
            summary.contains("Warrants: 1 Tenuo grant (1 holder key); 2 offered items."),
            "{summary}"
        );
        assert!(summary.contains("Calls: 1 allowed, 1 denied."), "{summary}");
        assert!(
            summary.contains("Approval answers: 1 approved, 1 denied."),
            "{summary}"
        );
        assert!(!summary.contains("Bridge custody:"), "{summary}");
        assert!(
            summary.contains("https://github.com/tenuo-ai/tenuo"),
            "{summary}"
        );
    }

    #[test]
    fn verify_summary_counts_reissued_grants_nested_holders_and_custody_disclosures() {
        let manifest = guestpass_manifest::Manifest::from_groups(
            guestpass_manifest::PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![(
                "selected".into(),
                vec![
                    guestpass_manifest::Target::Read {
                        path: "Cargo.toml".into(),
                        max_bytes: 1024,
                        file_id: guestpass_manifest::FileId { dev: 1, ino: 1 },
                    },
                    guestpass_manifest::Target::Read {
                        path: "README.md".into(),
                        max_bytes: 1024,
                        file_id: guestpass_manifest::FileId { dev: 1, ino: 2 },
                    },
                ],
            )],
        )
        .unwrap();
        let mut room = guestpass_session::room::Room::new(manifest, 600).unwrap();
        let holder = tenuo::SigningKey::generate();
        let inv = room
            .invite("bot".into(), [1u32].into_iter().collect(), 300, 300, 0)
            .unwrap();
        let grant = room
            .claim(
                &inv.id,
                &inv.secret,
                guestpass_session::room::public(&holder.public_key()),
            )
            .unwrap();
        room.disclose_custody(&grant, "https://bridge.example")
            .unwrap();
        room.decide(&grant, true).unwrap();
        let replacement = room
            .reissue(&grant, [1u32, 2u32].into_iter().collect(), 300)
            .unwrap();
        room.reissue(&replacement, [2u32].into_iter().collect(), 300)
            .unwrap();
        room.close().unwrap();

        let evidence = room.evidence();
        let closed = evidence.verify(&evidence.root).unwrap();
        assert!(closed);
        let summary = super::verify_summary(&evidence, closed);
        assert!(
            summary
                .contains("Warrants: 3 Tenuo grants (1 holder key, 2 reissued); 2 offered items."),
            "{summary}"
        );
        assert!(
            summary.contains("Bridge custody: 1 recorded disclosure."),
            "{summary}"
        );

        // Also ensure a distinct nested holder inside `details.grant.holder` is counted.
        let mut synthetic = evidence;
        let second_holder = tenuo::SigningKey::generate();
        let mut extra = synthetic.events.last().unwrap().clone();
        extra.event.kind = "reissued".into();
        extra.event.details = json!({
            "old": replacement,
            "grant": {
                "holder": guestpass_session::room::public(&second_holder.public_key()),
            }
        });
        synthetic.events.push(extra);
        let synthetic_summary = super::verify_summary(&synthetic, true);
        assert!(
            synthetic_summary
                .contains("Warrants: 4 Tenuo grants (2 holder keys, 3 reissued); 2 offered items."),
            "{synthetic_summary}"
        );

        let unverified_incomplete = super::unverified_summary(&synthetic);
        assert!(
            unverified_incomplete.starts_with(
                "Unverified session summary (signatures not checked here). Closing checkpoint: absent; incomplete session."
            ),
            "{unverified_incomplete}"
        );
        assert!(
            !unverified_incomplete.contains("Signatures and event chain valid"),
            "{unverified_incomplete}"
        );

        room.close().unwrap();
        let closed_evidence = room.evidence();
        let unverified_closed = super::unverified_summary(&closed_evidence);
        assert!(
            unverified_closed.starts_with(
                "Unverified session summary (signatures not checked here). Closing checkpoint: present."
            ),
            "{unverified_closed}"
        );
        assert!(
            !unverified_closed.contains("Signatures and event chain valid"),
            "{unverified_closed}"
        );
    }

    #[test]
    fn mcp_registry_manifest_matches_package_and_workspace_version() {
        let server: serde_json::Value =
            serde_json::from_str(include_str!("../../../../server.json")).unwrap();
        let pkg: serde_json::Value =
            serde_json::from_str(include_str!("../../../../npm/guestpass/package.json")).unwrap();
        let version = env!("CARGO_PKG_VERSION");

        assert_eq!(
            server["$schema"].as_str(),
            Some("https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json")
        );
        let name = server["name"].as_str().unwrap();
        assert_eq!(Some(name), pkg["mcpName"].as_str());
        assert_eq!(server["version"].as_str(), Some(version));

        let description = server["description"].as_str().unwrap();
        assert!(
            !description.is_empty() && description.chars().count() <= 100,
            "MCP Registry enforces 1..=100 chars on description, got {}",
            description.chars().count()
        );

        let first = &server["packages"][0];
        assert_eq!(first["registryType"].as_str(), Some("npm"));
        assert_eq!(first["identifier"].as_str(), pkg["name"].as_str());
        assert_eq!(first["version"].as_str(), Some(version));
        assert_eq!(first["transport"]["type"].as_str(), Some("stdio"));

        let args = first["packageArguments"].as_array().unwrap();
        assert_eq!(args[0]["type"].as_str(), Some("positional"));
        assert_eq!(args[0]["value"].as_str(), Some("standby"));
        for named in &args[1..] {
            assert_eq!(
                named["isRequired"].as_bool(),
                Some(false),
                "standby must start with zero args for MCP tool discovery: {named}"
            );
        }
    }

    #[test]
    fn agent_skill_has_valid_frontmatter() {
        let skill = include_str!("../../../../skills/guestpass/SKILL.md");
        let rest = skill
            .strip_prefix("---\n")
            .expect("SKILL.md must start with YAML frontmatter");
        let (frontmatter, body) = rest
            .split_once("\n---\n")
            .expect("SKILL.md frontmatter must end with ---");
        let parsed: serde_yaml::Value = serde_yaml::from_str(frontmatter).unwrap();
        assert_eq!(parsed["name"].as_str(), Some("guestpass"));
        assert!(
            parsed["description"]
                .as_str()
                .is_some_and(|d| !d.trim().is_empty())
        );
        assert!(!body.trim().is_empty());
    }

    #[test]
    fn expose_preset_save_and_merge_preserves_extra_cli_flags() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            expose: super::Expose,
        }

        let initial = Wrapper::try_parse_from([
            "expose",
            ".",
            "--read",
            "Cargo.toml",
            "--list",
            ".",
            "--env-info",
            "--no-auto",
            "--github",
            "tenuo-ai/guestpass",
            "--listen",
            "--via",
            "https://bridge.example",
            "--github-token-file",
            "token.txt",
            "--seconds",
            "28800",
            "--save",
            "--",
            "cargo",
            "test",
        ])
        .unwrap()
        .expose;
        assert_eq!(initial.save.as_deref(), Some(""));
        let captured = super::capture_preset(&initial).unwrap();
        assert_eq!(captured.reads, vec!["Cargo.toml"]);
        assert_eq!(captured.lists, vec!["."]);
        assert!(captured.env_info);
        assert!(captured.no_auto);
        assert!(captured.listen);
        assert_eq!(captured.command, vec!["cargo", "test"]);
        assert_eq!(captured.seconds, Some(28800));
        assert_eq!(captured.gateway.as_deref(), Some("https://bridge.example"));
        assert!(captured.github_token_file.as_ref().unwrap().is_absolute());
        let roundtrip: super::presets::PresetSpec =
            serde_json::from_str(&serde_json::to_string(&captured).unwrap()).unwrap();
        assert_eq!(roundtrip, captured);
        let mut conflict =
            Wrapper::try_parse_from(["expose", "--preset", "--for", "https://example.com/request"])
                .unwrap()
                .expose;
        super::apply_preset(&mut conflict, captured.clone());
        assert!(
            super::validate_merged_expose(&conflict)
                .unwrap_err()
                .to_string()
                .contains("--listen")
        );

        // Explicit --seconds 1800 and --pr 74 without repeating --github both work with --preset.
        let mut loaded = Wrapper::try_parse_from([
            "expose",
            ".",
            "--preset",
            "--read",
            "README.md",
            "--read",
            "Cargo.toml",
            "--pr",
            "74",
            "--seconds",
            "1800",
            "--telegram",
        ])
        .unwrap()
        .expose;
        assert_eq!(loaded.preset.as_deref(), Some(""));
        super::apply_preset(&mut loaded, captured);
        assert_eq!(loaded.reads, vec!["Cargo.toml", "README.md"]);
        assert_eq!(loaded.lists, vec!["."]);
        assert!(loaded.env_info);
        assert!(loaded.no_auto);
        assert!(loaded.listen);
        assert!(loaded.telegram);
        assert_eq!(loaded.github.as_deref(), Some("tenuo-ai/guestpass"));
        assert_eq!(loaded.pr, Some(74));
        assert_eq!(loaded.gateway.as_deref(), Some("https://bridge.example"));
        assert!(loaded.github_token_file.as_ref().unwrap().is_absolute());
        let mut overrides = Wrapper::try_parse_from([
            "expose",
            "--preset",
            "--via",
            "https://other.example",
            "--github-token-file",
            "other.txt",
        ])
        .unwrap()
        .expose;
        super::apply_preset(&mut overrides, super::capture_preset(&initial).unwrap());
        assert_eq!(overrides.gateway.as_deref(), Some("https://other.example"));
        assert_eq!(overrides.github_token_file, Some("other.txt".into()));
        assert_eq!(loaded.seconds, Some(1800));
        assert_eq!(loaded.command, vec!["cargo", "test"]);

        let named = Wrapper::try_parse_from(["expose", "--preset", "backend"])
            .unwrap()
            .expose;
        assert_eq!(named.preset.as_deref(), Some("backend"));
    }

    /// A file at the control-file path that `guestpass owner` would not
    /// accept is never removed, even when nothing answers its port.
    /// A host that ends removes its control file only while the file is
    /// still its own: a host that started on the path meanwhile keeps its.
    #[test]
    fn a_host_removes_only_its_own_control_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owner.json");
        let mine = "m".repeat(43);
        let theirs = "t".repeat(43);
        let write = |token: &str| {
            std::fs::write(
                &path,
                format!(r#"{{"url":"http://127.0.0.1:1/","token":"{token}"}}"#),
            )
            .unwrap()
        };
        write(&theirs);
        super::remove_own_control_file(&path, &mine);
        assert!(path.exists(), "another host's file stays");
        write(&mine);
        super::remove_own_control_file(&path, &mine);
        assert!(!path.exists(), "its own file goes");
    }

    #[tokio::test]
    async fn only_a_dead_control_file_is_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owner.json");
        let write = |body: &str| {
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        // A closed port: bind one, note it, let it go.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        write(&format!(
            r#"{{"url":"http://127.0.0.1:{port}/api","token":"x"}}"#
        ));
        assert!(super::clear_stale_control_file(&path).await.is_err());
        assert!(path.exists(), "a file that is not a descriptor stays");
        let token = "a".repeat(43);
        write(&format!(
            r#"{{"url":"http://127.0.0.1:{port}/","token":"{token}"}}"#
        ));
        super::clear_stale_control_file(&path).await.unwrap();
        assert!(!path.exists(), "a dead session's descriptor goes");
        // One a session still answers at stays.
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = live.local_addr().unwrap().port();
        write(&format!(
            r#"{{"url":"http://127.0.0.1:{port}/","token":"{token}"}}"#
        ));
        assert!(super::clear_stale_control_file(&path).await.is_err());
        assert!(path.exists());
    }

    #[test]
    fn keep_listening_and_evidence_dir_presets_and_validation() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            expose: super::Expose,
        }

        let initial = Wrapper::try_parse_from([
            "expose",
            ".",
            "--read",
            "Cargo.toml",
            "--listen",
            "--keep-listening",
            "--evidence-dir",
            "/tmp/gp-records",
        ])
        .unwrap()
        .expose;
        super::validate_merged_expose(&initial).unwrap();
        let captured = super::capture_preset(&initial).unwrap();
        assert!(captured.keep_listening);
        assert_eq!(
            captured.evidence_dir,
            Some(std::path::PathBuf::from("/tmp/gp-records"))
        );

        // Applying a keep-listening preset with a single --evidence file is refused.
        let mut bad =
            Wrapper::try_parse_from(["expose", ".", "--preset", "--evidence", "/tmp/single.json"])
                .unwrap()
                .expose;
        super::apply_preset(&mut bad, captured);
        assert!(super::validate_merged_expose(&bad).is_err());

        // prepare_evidence_in_dir creates distinct paths and refuses symlinks (including dangling).
        let temp = tempfile::tempdir().unwrap();
        let records = temp.path().join("records/sub");
        let first = super::prepare_evidence_in_dir(&records, "room1").unwrap();
        let second = super::prepare_evidence_in_dir(&records, "room2").unwrap();
        assert_ne!(first, second);
        assert!(first.ends_with("sharing-room1.json"));
        #[cfg(unix)]
        {
            let link = temp.path().join("link-records");
            std::os::unix::fs::symlink(&records, &link).unwrap();
            assert!(super::prepare_evidence_in_dir(&link, "room3").is_err());
            // A trailing slash or `/.` still names the link, not its target.
            for spelling in [
                format!("{}/", link.display()),
                format!("{}/.", link.display()),
            ] {
                assert!(
                    super::prepare_evidence_in_dir(std::path::Path::new(&spelling), "room5")
                        .is_err(),
                    "{spelling}"
                );
            }
            assert_eq!(
                super::absolute_unresolved(std::path::Path::new("link-records/."), temp.path()),
                link
            );

            let dangling = temp.path().join("dangling-records");
            std::os::unix::fs::symlink(temp.path().join("missing"), &dangling).unwrap();
            assert!(super::prepare_evidence_in_dir(&dangling, "room4").is_err());
        }
    }
}

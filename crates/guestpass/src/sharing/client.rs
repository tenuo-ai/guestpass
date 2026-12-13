use super::{
    Connect, Ticket,
    network::{self, Request},
};
use anyhow::{Result, ensure};
use guestpass_authz::narrow;
use guestpass_manifest::{Item, Manifest};
use guestpass_mcp::agent::MCP_CONFIG_ARG;
use guestpass_session::{
    messages::{B64, decode_warrant, encode_warrant},
    room::{Grant, parse_key, public},
};
use rmcp::ServiceExt;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tenuo::SigningKey;
use tokio::sync::Mutex;

const CLAUDE_INTERACTIVE: &[&str] = &[
    "claude",
    "--tools",
    "",
    "--strict-mcp-config",
    "--mcp-config",
    MCP_CONFIG_ARG,
];

fn mcp_config_json(command: &str, ticket: &str, identity: Option<&Path>) -> Value {
    let mut args = vec!["connect".to_string(), ticket.to_string()];
    if let Some(path) = identity {
        args.push("--identity".into());
        args.push(path.to_string_lossy().into_owned());
    }
    json!({
        "mcpServers": {
            "guestpass": {
                "command": command,
                "args": args,
            }
        }
    })
}

fn expand_agent_argv(template: &[String], config_path: &Path) -> Vec<String> {
    let config = config_path.to_string_lossy();
    template
        .iter()
        .map(|arg| arg.replace(MCP_CONFIG_ARG, &config))
        .collect()
}

pub(super) fn on_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

pub(super) fn resolve_identity_path(path: &Path) -> Result<PathBuf> {
    if let Ok(canonical) = path.canonicalize() {
        return Ok(canonical);
    }
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

/// The holder key file for `ticket`: the one given, or the one made for
/// this guestpass the first time and kept after.
pub(super) fn identity_for(ticket: &Ticket, identity: Option<PathBuf>) -> Result<PathBuf> {
    let identity = match identity {
        Some(path) => path,
        None => {
            ensure!(
                ticket.secret.is_some(),
                "delegated connections require --identity for the recipient key"
            );
            use sha2::{Digest, Sha256};
            use std::os::unix::fs::DirBuilderExt;
            let home = std::env::var_os("HOME")
                .ok_or_else(|| anyhow::anyhow!("HOME is unavailable; pass --identity"))?;
            let directory = std::path::PathBuf::from(home).join(".guestpass-identities");
            if !directory.exists() {
                std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
            }
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(&directory)?;
            ensure!(
                meta.is_dir() && meta.mode() & 0o077 == 0,
                "identity directory must be private"
            );
            let name = B64::encode(&Sha256::digest(format!(
                "{}:{}:{}",
                ticket.endpoint, ticket.root.0, ticket.id
            )));
            let path = directory.join(format!("{}.key", name.0));
            if !path.exists() {
                let key = SigningKey::generate();
                super::private_write(&path, B64::encode(&key.secret_key_bytes()).0.as_bytes())?;
            }
            path
        }
    };
    Ok(identity)
}

/// Reads a holder key, which must be in a private file.
pub(super) fn holder_key(identity: &Path) -> Result<SigningKey> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(identity)?;
    ensure!(
        meta.is_file() && meta.mode() & 0o077 == 0 && meta.len() < 128,
        "identity must be a private regular file"
    );
    Ok(SigningKey::from_bytes(
        &B64(std::fs::read_to_string(identity)?.trim().into()).decode::<32>()?,
    ))
}

pub(super) async fn connect(args: Connect) -> Result<()> {
    let raw_ticket = Ticket::extract(&args.ticket)?;
    let ticket = Ticket::parse(raw_ticket)?;
    if args.print_config {
        ensure!(
            ticket.secret.is_some() || args.identity.is_some(),
            "delegated connections require --identity for the recipient key"
        );
        let identity = args
            .identity
            .as_deref()
            .map(resolve_identity_path)
            .transpose()?;
        let config = mcp_config_json("guestpass", raw_ticket, identity.as_deref());
        println!("{}", serde_json::to_string_pretty(&config)?);
        return Ok(());
    }
    let identity = identity_for(&ticket, args.identity)?;
    let key = holder_key(&identity)?;
    let endpoint = network::endpoint().await?;
    eprintln!("Guest holder key: {}", public(&key.public_key()).0);
    eprintln!("Host evidence key: {}", ticket.root.0);
    if args.claude || args.codex || !args.agent.is_empty() {
        let known = take_up(&endpoint, &ticket, &key)
            .await
            .map_err(|error| anyhow::anyhow!(not_reached(error)))?;
        let standing = standing(&endpoint, &ticket, &key, known).await;
        endpoint.close().await;
        let agent = if args.codex {
            Agent::Codex
        } else if args.claude {
            Agent::Claude
        } else {
            Agent::Custom(&args.agent)
        };
        return launch_agent(&ticket, &identity, agent, standing).await;
    }
    eprintln!("This command serves MCP on stdin/stdout; configure it in your agent.");
    let key = Arc::new(key);
    // The invitation is taken up after MCP starts, so a host that is slow
    // to answer, or gone, never holds up the agent's `initialize`: clients
    // give up on a server that does not answer it within seconds.
    let (joined, join) = tokio::sync::watch::channel(None);
    tokio::spawn({
        let (endpoint, ticket, key) = (endpoint.clone(), ticket.clone(), key.clone());
        async move {
            match take_up(&endpoint, &ticket, &key).await {
                Ok(known) => {
                    let _ = joined.send(Some(None));
                    let standing = standing(&endpoint, &ticket, &key, known).await;
                    eprintln!("{}", standing.note("Waiting for owner approval."));
                }
                Err(error) => {
                    let message = not_reached(error);
                    eprintln!("guestpass: {message}");
                    let _ = joined.send(Some(Some(message)));
                }
            }
        }
    });
    let server = NativeServer::new(
        super::remote::McpServer {
            endpoint: endpoint.clone(),
            ticket,
            key,
            recent: Default::default(),
        },
        join,
    );
    server
        .serve(rmcp::transport::stdio())
        .await?
        .waiting()
        .await?;
    endpoint.close().await;
    Ok(())
}

/// Whether a request failed because nothing answered in time.
fn timed_out(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<tokio::time::error::Elapsed>())
        || error.to_string().contains("timed out")
}

/// What the agent and its user are told when the invitation cannot be
/// taken up: the host's refusal as it is, and otherwise, since nothing
/// answered, that the session cannot be reached.
fn not_reached(error: anyhow::Error) -> String {
    if error.downcast_ref::<network::Refused>().is_some()
        || error.to_string().starts_with("Invitation was refused")
    {
        return error.to_string();
    }
    "This guestpass session cannot be reached. It has ended (a kept CI runner stops when its minutes run out), or the machine that shares it is offline. Ask its owner for a new line.".into()
}

/// Takes up an invitation with this key, unless the key already has its
/// guestpass: a ticket that carries a secret is claimed once.
pub(super) async fn take_up(
    endpoint: &iroh::Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
) -> Result<Option<Value>> {
    let Some(secret) = &ticket.secret else {
        return Ok(None);
    };
    // The host's answer, when it gave one on the way, so that the caller
    // need not ask again.
    match network::rpc(
        endpoint,
        ticket,
        key,
        Request::Status {
            grant: ticket.id.clone(),
        },
    )
    .await
    {
        Ok(status) => return Ok(Some(status)),
        // Nothing answered: the claim would wait as long again for nothing.
        Err(error) if timed_out(&error) => return Err(error),
        Err(_) => {}
    }
    network::rpc(
        endpoint,
        ticket,
        key,
        Request::Claim {
            invitation: ticket.id.clone(),
            secret: secret.clone(),
        },
    )
    .await
    .map_err(|error| {
        if error.downcast_ref::<network::Refused>().is_some() {
            anyhow::anyhow!(
                "Invitation was refused, already claimed, or expired. Ask the owner for a new invitation."
            )
        } else {
            error
        }
    })?;
    Ok(None)
}

/// The agent `connect` starts.
enum Agent<'a> {
    Claude,
    Codex,
    Custom(&'a [String]),
}

/// Codex arguments that make the guestpass server Codex's MCP server and
/// turn off the others in `~/.codex/config.toml` for this run.
fn codex_args(exe: &str, server_args: &[String], others: &[String]) -> Vec<String> {
    let mut argv = vec![
        "-c".to_string(),
        format!("mcp_servers.guestpass.command={}", Value::from(exe)),
        "-c".to_string(),
        format!("mcp_servers.guestpass.args={}", json!(server_args)),
        // On, even where the config has a guestpass entry turned off.
        "-c".to_string(),
        "mcp_servers.guestpass.enabled=true".to_string(),
    ];
    for name in others.iter().filter(|n| n.as_str() != "guestpass") {
        argv.push("-c".into());
        argv.push(format!("mcp_servers.{name}.enabled=false"));
    }
    argv
}

async fn launch_agent(
    ticket: &Ticket,
    identity: &Path,
    agent: Agent<'_>,
    standing: Standing,
) -> Result<()> {
    let template: Vec<String> = match agent {
        Agent::Claude => {
            ensure!(
                on_path("claude"),
                "Claude Code (`claude`) is not installed. Install it, pass a custom command after `--`, or use `--print-config`."
            );
            CLAUDE_INTERACTIVE
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        }
        Agent::Codex => {
            ensure!(
                on_path("codex"),
                "Codex (`codex`) is not installed. Install it, pass a custom command after `--`, or use `--print-config`."
            );
            vec!["codex".to_string()]
        }
        Agent::Custom(custom) => custom.to_vec(),
    };
    let codex = matches!(agent, Agent::Codex);
    let (program, rest) = template
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("agent command after `--` cannot be empty"))?;
    let exe = std::env::current_exe()?;
    let identity = resolve_identity_path(identity)?;
    // The invitation was already claimed with this holder key; omit the
    // one-time secret so it is never written to the temporary config file.
    let child_ticket = Ticket {
        secret: None,
        ..ticket.clone()
    }
    .encode()?;
    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("mcp.json");
    let config = mcp_config_json(
        &exe.to_string_lossy(),
        &child_ticket,
        Some(identity.as_path()),
    );
    super::private_write(&config_path, &serde_json::to_vec_pretty(&config)?)?;
    let mut argv = expand_agent_argv(rest, &config_path);
    if codex {
        let home = super::trust::home_dir()?;
        let (others, odd) = super::audit::codex_server_names(&home)
            .map_err(|e| e.context("Codex's own MCP servers could not be listed, so they cannot be turned off for this run"))?;
        // Codex's -c cannot name these, so they would stay on beside
        // guestpass with none of its checks.
        ensure!(
            odd.is_empty(),
            "these Codex MCP servers cannot be turned off for this run: {}. Rename them in ~/.codex/config.toml (letters, digits, - and _), or use --print-config",
            odd.join(", ")
        );
        let server = &config["mcpServers"]["guestpass"];
        let server_args: Vec<String> = server["args"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        argv = codex_args(
            server["command"].as_str().unwrap_or("guestpass"),
            &server_args,
            &others,
        );
    }
    eprintln!(
        "Launching {program} with this guestpass's MCP server. {}",
        standing.note("Ask the owner to approve your holder key on their dashboard.")
    );
    let status = tokio::process::Command::new(program)
        .args(&argv)
        .env("GUESTPASS_MCP_CONFIG", &config_path)
        .status()
        .await
        .map_err(|e| anyhow::anyhow!("could not start `{program}`: {e}"))?;
    drop(dir);
    check_agent_status(program, status)
}

fn check_agent_status(program: &str, status: std::process::ExitStatus) -> Result<()> {
    if status.success() || status.code() == Some(130) {
        return Ok(());
    }
    if let Some(code) = status.code() {
        anyhow::bail!("`{program}` exited with status {code}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            anyhow::bail!("`{program}` terminated by signal {signal}");
        }
    }
    anyhow::bail!("`{program}` terminated abnormally")
}
pub(super) const WATCH_INTERVAL: Duration = Duration::from_millis(1500);
/// How long a request for one more item waits for the owner's answer
/// before the agent is told to go on.
const REQUEST_WAIT: Duration = Duration::from_secs(120);
/// How long the question to the agent's user stays open.
const USER_WAIT: Duration = Duration::from_secs(300);

fn can_delegate(grant: &Grant) -> bool {
    let Some(encoded) = grant.chain.last() else {
        return false;
    };
    let Ok(warrant) = decode_warrant(encoded) else {
        return false;
    };
    warrant.depth() < warrant.max_depth().unwrap_or(0)
}

fn active_grant(status: &Value) -> Option<Grant> {
    if !is_admitted(status) {
        return None;
    }
    serde_json::from_value(status["grant"].clone()).ok()
}

/// Whether the host has let this key in: it holds a grant and is not
/// waiting for the owner.
fn is_admitted(status: &Value) -> bool {
    status.get("pending").is_none() && !status["grant"].is_null()
}

/// Where this key stands with the host, as told to the person once while
/// their agent starts.
#[derive(Debug, PartialEq)]
enum Standing {
    /// Let in: named by the owner beforehand, or approved already.
    Admitted,
    /// The host said it waits for the owner.
    Pending,
    /// The guestpass is over, and why.
    Ended(&'static str),
    /// No answer that says, in time or at all.
    Unknown,
}

/// How long the launch waits to say where the key stands.
const STANDING_WAIT: Duration = Duration::from_secs(5);

/// Where the key stands: from the status the host already gave, when
/// there is one, and otherwise by asking it, for a few seconds at most.
async fn standing(
    endpoint: &iroh::Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
    known: Option<Value>,
) -> Standing {
    let answer = match known {
        Some(status) => super::remote::check_access(&status).map(|()| status),
        None => {
            match tokio::time::timeout(STANDING_WAIT, super::remote::status(endpoint, ticket, key))
                .await
            {
                Ok(answer) => answer,
                Err(_) => return Standing::Unknown,
            }
        }
    };
    Standing::of(answer)
}

impl Standing {
    fn of(answer: Result<Value>) -> Self {
        match answer {
            Ok(status) if is_admitted(&status) => Self::Admitted,
            Ok(status) if status.get("pending").is_some() => Self::Pending,
            Ok(_) => Self::Unknown,
            Err(error) => match error.downcast_ref::<super::remote::AccessEnded>() {
                Some(ended) => Self::Ended(ended.message()),
                None => Self::Unknown,
            },
        }
    }

    /// The line to show, with `pending` the one each caller already used
    /// for a key that waits for the owner.
    fn note(&self, pending: &'static str) -> &'static str {
        match self {
            Self::Admitted => "Your key is admitted, so nobody needs to approve it.",
            Self::Pending => pending,
            Self::Ended(message) => message,
            Self::Unknown => "The host has not said yet whether your key is admitted.",
        }
    }
}

pub(super) fn tool_fingerprint(status: &Result<Value>) -> String {
    match status {
        Ok(s) => {
            if let Ok(items) = super::remote::items(s) {
                let grant_id = s["grant"]["id"].as_str().unwrap_or("");
                let delegable = active_grant(s).is_some_and(|g| can_delegate(&g));
                let parts = super::remote::reads_parts(s);
                let ids: Vec<u32> = items.iter().map(|i| i.id).collect();
                format!("active:{grant_id}:{delegable}:{parts}:{ids:?}")
            } else {
                "pending".into()
            }
        }
        Err(error) => match error.downcast_ref::<super::remote::AccessEnded>() {
            Some(ended) if ended.0 == "access_expired" => "expired".into(),
            Some(_) => "ended".into(),
            None => "pending".into(),
        },
    }
}

/// The tool list as the SDK's result. The SDK's constructor sets
/// `resultType`, which revision 2026-07-28 requires in every result. A
/// list read from plain JSON has none, and an agent on that revision then
/// shows no tools for this guestpass.
fn tool_list(status: Option<&Value>) -> serde_json::Result<rmcp::model::ListToolsResult> {
    tool_list_of(build_tools(status))
}

/// Tools written as JSON, as the SDK's result with its `resultType`.
pub(super) fn tool_list_of(tools: Vec<Value>) -> serde_json::Result<rmcp::model::ListToolsResult> {
    let tools = tools
        .into_iter()
        .map(serde_json::from_value)
        .collect::<serde_json::Result<Vec<_>>>()?;
    Ok(rmcp::model::ListToolsResult::with_all_items(tools))
}

pub(super) fn build_tools(status: Option<&Value>) -> Vec<Value> {
    // Stable control tools let an agent wait for admission and refresh
    // after approval without relying on a client's cached empty list.
    let mut tools = vec![
        json!({
            "name": "guestpass_status",
            "title": "Check guestpass status",
            "description": "Check owner admission and list the exact granted items. Call this after the owner approves access.",
            "annotations": {"title": "Check guestpass status", "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "guestpass_call",
            "title": "Call granted guestpass item",
            "description": "Execute one exact item returned by guestpass_status. Prefer the dedicated gp<id>_* tools when available. Pass optional `offset` for read_file items or `arguments` for upstream MCP tools.",
            "annotations": {"title": "Call granted guestpass item", "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": {"type": "integer", "description": "Item ID from guestpass_status."},
                    "offset": {"type": "integer", "description": "Optional character offset for read_file items (negative counts from the end)."},
                    "arguments": {"type": "object", "description": "Optional arguments object for upstream MCP tools or read_file offset."}
                },
                "required": ["item"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "guestpass_done",
            "title": "End guestpass session",
            "description": "Tell the owner you are finished. Your access through this guestpass ends at once and cannot be taken up again, so call it only when you have what you came for.",
            "annotations": {"title": "End guestpass session", "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false},
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
    ];
    if let Some(status) = status
        && let Ok(items) = super::remote::items(status)
    {
        if active_grant(status).is_some_and(|g| can_delegate(&g)) {
            tools.push(json!({
                "name": "guestpass_delegate",
                "title": "Propose narrower grant",
                "description": "Propose a narrower grant for another agent's public key. Requires owner admission. Never ask for a private key.",
                "annotations": {"title": "Propose narrower grant", "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "recipient_key": {"type": "string"},
                        "items": {"type": "array", "items": {"type": "integer"}},
                        "seconds": {"type": "integer", "minimum": 1, "maximum": 86400}
                    },
                    "required": ["name", "recipient_key", "items", "seconds"],
                    "additionalProperties": false
                }
            }));
        }
        if status["can_request"] == true {
            tools.push(json!({
                "name": "guestpass_request_item",
                "title": "Request another host item",
                "description": "Ask the owner for one more item on the host when what you were given is not enough: a file to read (kind \"file\", with `path`), the file names under a folder (kind \"list\", with `path`), or one exact command to run (kind \"run\", with `argv`). Say why in `reason`: the person who decides reads it. This waits up to two minutes for the answer. On approval the item appears as a new tool and in guestpass_status.",
                "annotations": {"title": "Request another host item", "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": {"type": "string", "enum": ["file", "list", "run"]},
                        "path": {"type": "string", "description": "For file and list: a path inside the project."},
                        "argv": {"type": "array", "items": {"type": "string"}, "description": "For run: the exact words of the command."},
                        "reason": {"type": "string", "description": "One line on why you need it."}
                    },
                    "required": ["kind", "reason"],
                    "additionalProperties": false
                }
            }));
        }
        let parts = super::remote::reads_parts(status);
        tools.extend(
            items
                .iter()
                .map(|item| super::remote::definition(item, parts)),
        );
    }
    tools.shrink_to_fit();
    tools
}

fn extract_guestpass_call_args(args: &Value) -> std::result::Result<Value, String> {
    let mut map = match args.get("arguments") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(obj)) => obj.clone(),
        Some(_) => return Err("Invalid arguments: 'arguments' must be a JSON object.".into()),
    };
    if let Some(offset) = args.get("offset")
        && !offset.is_null()
    {
        if let Some(existing) = map.get("offset")
            && existing != offset
        {
            return Err(
                "Invalid arguments: conflicting 'offset' values in top-level and 'arguments'."
                    .into(),
            );
        }
        map.insert("offset".into(), offset.clone());
    }
    Ok(Value::Object(map))
}

pub(super) async fn handle_control(
    remote: &super::remote::McpServer,
    name: &str,
    args: &Value,
) -> Result<Value> {
    handle_control_asking(remote, name, args, Asker::Nobody).await
}

/// The question the person at the agent's keyboard is shown, in the words
/// the host checked: what it resolved the request to, and the reason.
fn question(checked: &Value) -> String {
    format!(
        "Your agent asks to {} on the machine it is connected to.\nReason it gives: {}",
        checked["asks_to"].as_str().unwrap_or("use something more"),
        checked["reason"].as_str().unwrap_or("none given")
    )
}

/// The one answer asked for. Accept allows it and Decline refuses it, in
/// one step: the box starts ticked and nothing has to be filled in first.
fn allow_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"allow": {"type": "boolean", "title": "Allow", "default": true,
                                 "description": "Accept adds it to the guestpass. Decline refuses it."}}
    })
}

/// Whether an answer to that question was a yes: Accept, unless the box was
/// unticked. Anything else is a no: Decline, a closed question, a timeout.
fn said_yes(answer: &rmcp::model::ElicitResult) -> bool {
    matches!(answer.action, rmcp::model::ElicitationAction::Accept)
        && answer
            .content
            .as_ref()
            .and_then(|content| content.get("allow"))
            .is_none_or(|allow| allow.as_bool() == Some(true))
}

/// Whether a client on the stateless protocol can show its user a form
/// question: said so, or, as older clients have it, said nothing.
fn can_ask(capabilities: Option<rmcp::model::ClientCapabilities>) -> bool {
    capabilities
        .and_then(|capabilities| capabilities.elicitation)
        .is_some_and(|elicitation| elicitation.form.is_some() || elicitation.url.is_none())
}

/// How the person at the agent's keyboard is asked, if they can be.
pub(super) enum Asker<'a> {
    /// In the call itself, through the client that runs the agent.
    Peer(&'a rmcp::Peer<rmcp::RoleServer>),
    /// Already asked: the client brought their answer back with the call,
    /// as the stateless protocol has it, with the `seen` the host gave for
    /// what they were shown.
    Answered(bool, String),
    /// Asked once the call returns, as the stateless protocol has it: the
    /// host's check is left here, for the client to put its question to
    /// its user.
    Later(&'a mut Option<Value>),
    /// Nobody can be asked from here.
    Nobody,
}

/// Asks the person at the agent's keyboard, in the agent's own window,
/// through the client that runs it. `None`: this client cannot ask them.
/// The model cannot answer it: the client shows the question to its user.
async fn ask_user(peer: &rmcp::Peer<rmcp::RoleServer>, question: String) -> Option<bool> {
    use rmcp::model::ElicitRequestParams;
    if !peer
        .supported_elicitation_modes()
        .contains(&rmcp::service::ElicitationMode::Form)
    {
        return None;
    }
    let schema = serde_json::from_value(allow_schema()).ok()?;
    let answer = peer
        .create_elicitation_with_timeout(
            ElicitRequestParams::FormElicitationParams {
                meta: None,
                message: question,
                requested_schema: schema,
            },
            Some(USER_WAIT),
        )
        .await;
    Some(answer.is_ok_and(|answer| said_yes(&answer)))
}

/// As [`handle_control`], with the client that runs the agent, which can
/// ask its user before a request for more is sent.
pub(super) async fn handle_control_asking(
    remote: &super::remote::McpServer,
    name: &str,
    args: &Value,
    asker: Asker<'_>,
) -> Result<Value> {
    // Said before anything is asked about the guest's access: a guest that
    // says it again, after access has ended or an answer was lost, is told
    // the same. The host ends the grant this guestpass has become.
    if name == "guestpass_done" {
        network::rpc(
            &remote.endpoint,
            &remote.ticket,
            &remote.key,
            Request::Leave {
                grant: remote.ticket.id.clone(),
            },
        )
        .await?;
        return Ok(content(json!({
            "ended": true,
            "message": "This guestpass has ended. The owner's record says you ended it."
        })));
    }
    // Past the grant's end, nothing is asked of a host that may be gone.
    if remote.recent.ended() {
        return Err(super::remote::AccessEnded("session_ended").into());
    }
    let status = match network::rpc(
        &remote.endpoint,
        &remote.ticket,
        &remote.key,
        Request::Status {
            grant: remote.ticket.id.clone(),
        },
    )
    .await
    {
        Ok(status) => status,
        // No answer at all: said as such, and nothing was sent.
        Err(error) if network::unanswered(&error) => {
            return Ok(
                json!({"content":[{"type":"text","text":network::NOT_SENT}],"isError":true}),
            );
        }
        Err(error) => return Err(error),
    };
    remote.recent.put(&status);
    if name == "guestpass_status" {
        return Ok(content(status));
    }
    super::remote::check_access(&status)?;
    ensure!(
        status.get("pending").is_none(),
        "Owner approval is pending. Ask the owner to review the dashboard."
    );
    ensure!(
        !status["grant"].is_null(),
        "No active guestpass grant is available. Ask the owner to check the session."
    );
    let grant: Grant = serde_json::from_value(status["grant"].clone())?;
    let items: Vec<Item> = super::remote::items(&status)?;
    match name {
        "guestpass_call" => {
            let id: u32 = args["item"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("item is required"))?
                .try_into()?;
            let failed =
                |text: &str| json!({"content":[{"type":"text","text":text}],"isError":true});
            // The host refuses and records what this side refuses for
            // being outside the guestpass.
            let refuse = |arguments: Value| {
                super::remote::refused_call(
                    &remote.endpoint,
                    &remote.ticket,
                    &remote.key,
                    &status,
                    id,
                    arguments,
                )
            };
            // The arguments are read first, so that a call to an item that
            // is not granted is told to the host with what was asked. A
            // malformed call is answered here, whatever item it names.
            let call_args = match extract_guestpass_call_args(args) {
                Ok(a) => a,
                Err(msg) => return Ok(failed(&msg)),
            };
            let Some(item) = items.iter().find(|i| i.id == id) else {
                if let Some(ran) = refuse(call_args).await {
                    return Ok(ran);
                }
                anyhow::bail!("item not granted");
            };
            let parts = super::remote::reads_parts(&status);
            if let Err(msg) = super::remote::validate_arguments(item, parts, &call_args) {
                if super::remote::outside_pass(item, parts, &call_args)
                    && let Some(ran) = refuse(call_args.clone()).await
                {
                    return Ok(ran);
                }
                return Ok(failed(&msg));
            }
            match super::remote::call(
                &remote.endpoint,
                &remote.ticket,
                &remote.key,
                &status,
                item,
                call_args,
            )
            .await
            {
                Ok(result) => Ok(result),
                Err(error) if error.is::<network::Busy>() => Ok(failed(network::BUSY)),
                Err(error) if error.is::<network::OwnerSaidNo>() => Ok(failed(&error.to_string())),
                Err(error) if error.is::<network::Failed>() => Ok(failed(&error.to_string())),
                // No answer at all: the host may be gone.
                Err(error) if network::unanswered(&error) => Ok(failed(network::NO_ANSWER)),
                Err(_) => Ok(failed(
                    "Call refused or failed. Access may have expired, been revoked, or the upstream tool changed.",
                )),
            }
        }
        "guestpass_request_item" => {
            let failed =
                |text: &str| json!({"content":[{"type":"text","text":text}],"isError":true});
            let ask = |request: Request| {
                network::rpc(&remote.endpoint, &remote.ticket, &remote.key, request)
            };
            let argv: Vec<String> = match args.get("argv") {
                None | Some(Value::Null) => Vec::new(),
                Some(words) => match serde_json::from_value(words.clone()) {
                    Ok(words) => words,
                    Err(_) => return Ok(failed("argv is an array of strings")),
                },
            };
            let want = |asked_user: Option<(bool, String)>| Request::Want {
                grant: remote.ticket.id.clone(),
                kind: args["kind"].as_str().unwrap_or_default().into(),
                path: args["path"].as_str().map(str::to_string),
                argv: argv.clone(),
                reason: args["reason"].as_str().unwrap_or_default().into(),
                asked_about: asked_user.as_ref().map(|(_, seen)| seen.clone()),
                asked_user: asked_user.map(|(yes, _)| yes),
            };
            // In a session whose guests answer their own requests, the host
            // checks the request first and says what to ask, as it resolved
            // it. Then the person at this keyboard is asked, in the agent's
            // window, and the host is sent their answer for that very item.
            let mut answer = match (status["request_answered_by"] == "guest_user", asker) {
                (true, Asker::Answered(yes, seen)) => ask(want(Some((yes, seen)))).await?,
                (true, asker) => {
                    let checked = ask(want(None)).await?;
                    if checked["state"] == "ask" {
                        let yes = match asker {
                            Asker::Peer(peer) => ask_user(peer, question(&checked)).await,
                            Asker::Later(check) => {
                                *check = Some(checked);
                                return Ok(Value::Null);
                            }
                            _ => None,
                        };
                        let Some(yes) = yes else {
                            return Ok(failed(
                                "This agent cannot show its user a question, so it cannot ask for more here. Go on with what you have.",
                            ));
                        };
                        let seen = checked["seen"].as_str().unwrap_or_default().to_string();
                        ask(want(Some((yes, seen)))).await?
                    } else {
                        checked
                    }
                }
                (false, _) => ask(want(None)).await?,
            };
            if answer["state"] == "ask" {
                return Ok(failed(
                    "What this request comes to changed while its user was asked, so the answer was not used. Ask again.",
                ));
            }
            if answer["state"] == "not_possible" {
                return Ok(failed(
                    answer["message"]
                        .as_str()
                        .unwrap_or("This request cannot be taken."),
                ));
            }
            // The owner answers from another machine, when they see it.
            let until = tokio::time::Instant::now() + REQUEST_WAIT;
            while answer["state"] == "waiting" && tokio::time::Instant::now() < until {
                tokio::time::sleep(WATCH_INTERVAL).await;
                let Some(want) = answer["want"].as_str().map(str::to_string) else {
                    break;
                };
                // An answer that does not arrive is asked for again, and a
                // host that stops answering does not hold the agent past
                // the time it was told.
                if let Ok(Ok(now)) =
                    tokio::time::timeout_at(until, ask(Request::Wanted { want })).await
                {
                    answer = now;
                }
            }
            Ok(match answer["state"].as_str() {
                Some("approved") => content(json!({
                    "state": "approved", "item": answer["item"],
                    "message": "Approved. Call the item with guestpass_call, or its own tool once your client lists it."
                })),
                Some("offered") => content(json!({
                    "state": "offered", "item": answer["item"],
                    "message": "You already have this item."
                })),
                Some("refused") => failed(
                    "This request was refused. Do not ask for it again unless you are told to.",
                ),
                _ => content(json!({
                    "state": "waiting", "want": answer["want"],
                    "message": "The owner has not answered yet. Go on with what you have, and check guestpass_status later: an approved item appears there."
                })),
            })
        }
        "guestpass_delegate" => {
            ensure!(
                can_delegate(&grant),
                "Delegation is disabled for this grant."
            );
            let recipient = parse_key(&B64(args["recipient_key"].as_str().unwrap_or("").into()))?;
            let ids: BTreeSet<u32> = serde_json::from_value(args["items"].clone())?;
            ensure!(
                !ids.is_empty() && ids.is_subset(&grant.items),
                "choose a nonempty subset of your items"
            );
            let seconds = args["seconds"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("seconds required"))?;
            ensure!(seconds > 0 && seconds <= 86400, "invalid lifetime");
            let manifest: Manifest = serde_json::from_value(status["manifest"].clone())?;
            let parent = decode_warrant(
                grant
                    .chain
                    .last()
                    .ok_or_else(|| anyhow::anyhow!("empty chain"))?,
            )?;
            let child = narrow(
                &parent,
                &remote.key,
                recipient,
                &manifest,
                &ids,
                Duration::from_secs(seconds),
            )?;
            let mut chain = grant.chain;
            chain.push(encode_warrant(&child)?);
            let value = network::rpc(
                &remote.endpoint,
                &remote.ticket,
                &remote.key,
                Request::Delegate {
                    grant: grant.id,
                    name: args["name"].as_str().unwrap_or("").into(),
                    chain,
                },
            )
            .await?;
            Ok(content(value))
        }
        _ => anyhow::bail!("unknown tool"),
    }
}

pub(super) fn content(value: Value) -> Value {
    json!({"content":[{"type":"text","text":value.to_string()}],"isError":false})
}

#[derive(Clone)]
struct NativeServer {
    remote: super::remote::McpServer,
    watcher_started: Arc<AtomicBool>,
    last_fingerprint: Arc<Mutex<Option<String>>>,
    /// Requests for more whose question the client was handed to ask its
    /// user, by the state it brings back with its answer: kept here, so
    /// what it brings back is only a handle. With the host's `seen` for
    /// what was shown, and when it was asked: an answer that comes later
    /// than a question may wait is a no.
    asking: Arc<Mutex<std::collections::HashMap<String, Asked>>>,
    /// Whether the invitation was taken up: `None` while it is under way,
    /// then `Some(None)`, or `Some(Some(why))` when it could not be.
    joined: tokio::sync::watch::Receiver<Option<Option<String>>>,
}

/// A question handed to a client on the stateless protocol.
struct Asked {
    args: Value,
    seen: String,
    since: tokio::time::Instant,
}

/// Questions a client may have open at once on the stateless protocol.
const OPEN_QUESTIONS: usize = 16;

/// How long a tool call waits for the invitation to be taken up.
const JOIN_WAIT: Duration = Duration::from_secs(90);
/// How long listing the tools waits on the host before it lists the ones
/// that need no answer from it.
const LIST_WAIT: Duration = Duration::from_secs(5);

impl NativeServer {
    fn new(
        remote: super::remote::McpServer,
        joined: tokio::sync::watch::Receiver<Option<Option<String>>>,
    ) -> Self {
        Self {
            remote,
            watcher_started: Arc::new(AtomicBool::new(false)),
            last_fingerprint: Arc::new(Mutex::new(None)),
            asking: Arc::new(Mutex::new(std::collections::HashMap::new())),
            joined,
        }
    }

    /// Waits up to `wait` for the invitation to be taken up. `Err` says
    /// why it could not be; a wait that runs out is not an error.
    async fn joined(&self, wait: Duration) -> std::result::Result<bool, String> {
        let mut joined = self.joined.clone();
        match tokio::time::timeout(wait, joined.wait_for(Option::is_some)).await {
            Ok(Ok(state)) => match state.as_ref() {
                Some(Some(why)) => Err(why.clone()),
                _ => Ok(true),
            },
            _ => Ok(false),
        }
    }
}

impl NativeServer {
    /// The question the host's `checked` gives, for the client to put to
    /// its user, on the stateless protocol: the answer comes back with the
    /// next call. `None` while as many questions as may be are open: an
    /// open question is never dropped to make room.
    async fn input_required(
        &self,
        checked: &Value,
        args: &Value,
    ) -> serde_json::Result<Option<rmcp::model::InputRequiredResult>> {
        let input: rmcp::model::InputRequest = serde_json::from_value(json!({
            "method": "elicitation/create",
            "params": {"mode": "form", "message": question(checked), "requestedSchema": allow_schema()}
        }))?;
        let mut asking = self.asking.lock().await;
        // Questions no longer answerable are dropped; open ones are kept.
        asking.retain(|_, asked| asked.since.elapsed() < USER_WAIT);
        if asking.len() >= OPEN_QUESTIONS {
            return Ok(None);
        }
        let state = guestpass_session::room::random_id();
        asking.insert(
            state.clone(),
            Asked {
                args: args.clone(),
                seen: checked["seen"].as_str().unwrap_or_default().to_string(),
                since: tokio::time::Instant::now(),
            },
        );
        Ok(Some(rmcp::model::InputRequiredResult::new(
            Some(std::collections::BTreeMap::from([(
                "allow".to_string(),
                input,
            )])),
            Some(state),
        )))
    }
}

impl rmcp::ServerHandler for NativeServer {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        rmcp::model::ServerConfig::new(
            rmcp::model::ServerCapabilities::builder()
                .enable_tools()
                .enable_tool_list_changed()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "guestpass",
            env!("CARGO_PKG_VERSION"),
        ))
    }
    async fn on_initialized(&self, context: rmcp::service::NotificationContext<rmcp::RoleServer>) {
        if self.watcher_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let server = self.clone();
        let peer = context.peer;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(WATCH_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if peer.is_transport_closed() {
                    break;
                }
                match server.joined(Duration::ZERO).await {
                    Err(_) => break,
                    Ok(false) => continue,
                    Ok(true) => {}
                }
                // What the watcher learns is kept for the calls that follow.
                let status = super::remote::status_fresh(
                    &server.remote.endpoint,
                    &server.remote.ticket,
                    &server.remote.key,
                    &server.remote.recent,
                )
                .await;
                let fp = tool_fingerprint(&status);
                let changed = {
                    let mut guard = server.last_fingerprint.lock().await;
                    match guard.as_deref() {
                        Some(prev) if prev != fp => {
                            *guard = Some(fp.clone());
                            true
                        }
                        None => {
                            *guard = Some(fp.clone());
                            false
                        }
                        _ => false,
                    }
                };
                if changed && peer.notify_tool_list_changed().await.is_err() {
                    break;
                }
            }
        });
    }
    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        // Never long: the tools that need no answer from the host are
        // listed meanwhile, and the list is updated once it answers.
        if self.joined(LIST_WAIT).await != Ok(true) {
            // Said as what the client now has, so the watcher tells it when
            // the granted tools come.
            *self.last_fingerprint.lock().await =
                Some(tool_fingerprint(&Err(anyhow::anyhow!("not joined yet"))));
            return tool_list(None).map_err(native_error);
        }
        let status = tokio::time::timeout(
            LIST_WAIT,
            super::remote::status_fresh(
                &self.remote.endpoint,
                &self.remote.ticket,
                &self.remote.key,
                &self.remote.recent,
            ),
        )
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("the host did not answer in time")));
        let fp = tool_fingerprint(&status);
        *self.last_fingerprint.lock().await = Some(fp);
        tool_list(status.as_ref().ok()).map_err(native_error)
    }
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        if let Err(why) = self.joined(JOIN_WAIT).await {
            let failed = json!({"content":[{"type":"text","text":why}],"isError":true});
            return Ok(super::tool_result(failed).map_err(native_error)?.into());
        }
        let args = Value::Object(request.arguments.clone().unwrap_or_default());
        // On the stateless protocol a server may not ask the client anything
        // in the middle of a call. It answers that input is required, and
        // the client asks its user and calls again with the answer.
        let stateless = context.peer.peer_info().is_none();
        let mut asker = Asker::Peer(&context.peer);
        if request.name == "guestpass_request_item" && stateless {
            asker = Asker::Nobody;
            if let (Some(responses), Some(state)) =
                (&request.input_responses, &request.request_state)
            {
                // Only for the very request that was put to the user, and
                // only while a question may wait: a later yes is a no.
                let asked = self.asking.lock().await.remove(state);
                let Some(asked) = asked.filter(|asked| asked.args == args) else {
                    return failed_result(
                        "This answer is not for a question this guestpass asked. Ask again.",
                    );
                };
                let yes = asked.since.elapsed() < USER_WAIT
                    && responses
                        .get("allow")
                        .and_then(|answer| {
                            serde_json::from_value::<rmcp::model::ElicitResult>(answer.clone()).ok()
                        })
                        .is_some_and(|answer| said_yes(&answer));
                asker = Asker::Answered(yes, asked.seen);
            } else if can_ask(context.client_capabilities()) {
                let mut checked = None;
                let value = handle_control_asking(
                    &self.remote,
                    &request.name,
                    &args,
                    Asker::Later(&mut checked),
                )
                .await
                .map_err(native_error)?;
                let Some(checked) = checked else {
                    return Ok(super::tool_result(value).map_err(native_error)?.into());
                };
                return match self
                    .input_required(&checked, &args)
                    .await
                    .map_err(native_error)?
                {
                    Some(required) => Ok(required.into()),
                    None => failed_result(
                        "Several questions to your user are open already. Wait for their answers, then ask again.",
                    ),
                };
            }
        }
        let value = if request.name.starts_with("gp") {
            self.remote.invoke(&request.name, args).await?
        } else {
            handle_control_asking(&self.remote, &request.name, &args, asker)
                .await
                .map_err(native_error)?
        };
        Ok(super::tool_result(value).map_err(native_error)?.into())
    }
}
/// A tool call that did not go through, said to the agent.
fn failed_result(
    text: &str,
) -> std::result::Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
    let failed = json!({"content":[{"type":"text","text":text}],"isError":true});
    Ok(super::tool_result(failed).map_err(native_error)?.into())
}

pub(super) fn native_error(error: impl std::fmt::Display) -> rmcp::ErrorData {
    rmcp::ErrorData::invalid_params(error.to_string(), None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        connect: Connect,
    }

    #[test]
    fn connect_parses_launcher_and_print_config_flags() {
        let raw = Wrapper::try_parse_from(["connect", "guestpass2:abc"])
            .unwrap()
            .connect;
        assert!(!raw.claude);
        assert!(!raw.print_config);
        assert!(raw.agent.is_empty());

        let claude = Wrapper::try_parse_from(["connect", "guestpass2:abc", "--claude"])
            .unwrap()
            .connect;
        assert!(claude.claude);

        let print_cfg = Wrapper::try_parse_from(["connect", "guestpass2:abc", "--print-config"])
            .unwrap()
            .connect;
        assert!(print_cfg.print_config);

        let custom = Wrapper::try_parse_from([
            "connect",
            "guestpass2:abc",
            "--",
            "my-agent",
            "--mcp",
            "{mcp-config}",
        ])
        .unwrap()
        .connect;
        assert_eq!(custom.agent, vec!["my-agent", "--mcp", "{mcp-config}"]);

        assert!(
            Wrapper::try_parse_from(["connect", "guestpass2:abc", "--claude", "--print-config"])
                .is_err()
        );
        assert!(
            Wrapper::try_parse_from(["connect", "guestpass2:abc", "--claude", "--", "other"])
                .is_err()
        );
    }

    #[test]
    fn mcp_config_and_template_expansion_work() {
        let plain = mcp_config_json("guestpass", "guestpass2:xyz", None);
        assert_eq!(
            plain["mcpServers"]["guestpass"],
            json!({"command": "guestpass", "args": ["connect", "guestpass2:xyz"]})
        );

        let with_id = mcp_config_json(
            "/usr/local/bin/guestpass",
            "guestpass2:xyz",
            Some(Path::new("/tmp/holder.key")),
        );
        assert_eq!(
            with_id["mcpServers"]["guestpass"],
            json!({
                "command": "/usr/local/bin/guestpass",
                "args": ["connect", "guestpass2:xyz", "--identity", "/tmp/holder.key"]
            })
        );

        let expanded = expand_agent_argv(
            &[
                "--mcp-config".into(),
                "{mcp-config}".into(),
                "--flag={mcp-config}".into(),
            ],
            Path::new("/tmp/gp/mcp.json"),
        );
        assert_eq!(
            expanded,
            vec![
                "--mcp-config",
                "/tmp/gp/mcp.json",
                "--flag=/tmp/gp/mcp.json"
            ]
        );
    }

    #[test]
    fn resolve_identity_path_makes_relative_paths_absolute() {
        let resolved = resolve_identity_path(Path::new("./holder.key")).unwrap();
        assert!(resolved.is_absolute(), "{resolved:?}");
        assert!(resolved.ends_with("holder.key"), "{resolved:?}");

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("real.key");
        std::fs::write(&file, "k").unwrap();
        assert_eq!(
            resolve_identity_path(&file).unwrap(),
            file.canonicalize().unwrap()
        );
    }

    #[test]
    fn codex_args_swap_in_guestpass_and_turn_the_others_off() {
        let argv = codex_args(
            "/bin/guest pass",
            &["connect".into(), "T".into()],
            &["github".into(), "guestpass".into(), "docs-2".into()],
        );
        assert_eq!(
            argv,
            [
                "-c",
                "mcp_servers.guestpass.command=\"/bin/guest pass\"",
                "-c",
                "mcp_servers.guestpass.args=[\"connect\",\"T\"]",
                "-c",
                "mcp_servers.guestpass.enabled=true",
                "-c",
                "mcp_servers.github.enabled=false",
                "-c",
                "mcp_servers.docs-2.enabled=false",
            ]
        );
        let parsed = Wrapper::try_parse_from(["connect", "guestpass2:abc", "--codex"])
            .unwrap()
            .connect;
        assert!(parsed.codex && !parsed.claude);
        assert!(
            Wrapper::try_parse_from(["connect", "guestpass2:abc", "--codex", "--claude"]).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn check_agent_status_rejects_signal_and_nonzero_exits() {
        use std::os::unix::process::ExitStatusExt;

        // Raw wait status on Unix: exit code in high byte, signal in low 7 bits.
        assert!(check_agent_status("claude", std::process::ExitStatus::from_raw(0)).is_ok());
        assert!(check_agent_status("claude", std::process::ExitStatus::from_raw(130 << 8)).is_ok());
        let nonzero =
            check_agent_status("claude", std::process::ExitStatus::from_raw(1 << 8)).unwrap_err();
        assert!(nonzero.to_string().contains("status 1"), "{nonzero}");
        let killed =
            check_agent_status("claude", std::process::ExitStatus::from_raw(9)).unwrap_err();
        assert!(killed.to_string().contains("signal 9"), "{killed}");
    }

    #[test]
    fn ticket_extract_accepts_gateway_urls_and_reports_corruption_cleanly() {
        let sample = Ticket {
            version: 2,
            endpoint: "ep1".into(),
            root: B64("r".repeat(43)),
            id: "inv1".into(),
            secret: Some("sec1".into()),
        };
        let encoded = sample.encode().unwrap();
        let url = format!("  https://guest.tenuo.ai/#{encoded}  ");
        assert_eq!(Ticket::extract(&url).unwrap(), encoded);
        assert_eq!(Ticket::parse(&url).unwrap().id, "inv1");

        let no_frag = Ticket::extract("https://guest.tenuo.ai/ask").unwrap_err();
        assert!(no_frag.to_string().contains("#guestpass2:"), "{no_frag}");

        let corrupt = Ticket::parse("guestpass2:not-valid-b64!!!").err().unwrap();
        assert!(
            corrupt.to_string().contains("truncated or corrupted"),
            "{corrupt}"
        );
    }

    #[test]
    fn guestpass_call_args_merge_offset_and_arguments() {
        assert_eq!(
            extract_guestpass_call_args(&json!({"item": 1})).unwrap(),
            json!({})
        );
        assert_eq!(
            extract_guestpass_call_args(&json!({"item": 2, "offset": -200})).unwrap(),
            json!({"offset": -200})
        );
        assert_eq!(
            extract_guestpass_call_args(&json!({"item": 4, "arguments": {"incident": "INC-1"}}))
                .unwrap(),
            json!({"incident": "INC-1"})
        );
        assert!(
            extract_guestpass_call_args(&json!({"item": 4, "arguments": "bad"}))
                .unwrap_err()
                .contains("JSON object")
        );
        assert!(
            extract_guestpass_call_args(
                &json!({"item": 2, "offset": -10, "arguments": {"offset": 0}})
            )
            .unwrap_err()
            .contains("conflicting")
        );
    }

    /// An agent on protocol revision 2026-07-28 refuses a tool list
    /// without `resultType`, before and after the owner's approval.
    #[test]
    fn the_tool_list_says_it_is_complete() {
        let sent = serde_json::to_value(tool_list(None).unwrap()).unwrap();
        assert_eq!(sent["resultType"], "complete");
        let names: Vec<_> = sent["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        let call = &sent["tools"][1]["annotations"];
        assert_eq!(call["destructiveHint"], true);
        assert_eq!(call["openWorldHint"], true);
        assert_eq!(
            names,
            vec!["guestpass_status", "guestpass_call", "guestpass_done"]
        );
    }

    #[test]
    fn build_tools_hides_delegate_when_pending_or_depth_zero() {
        let pending_tools = build_tools(None);
        let names: Vec<_> = pending_tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["guestpass_status", "guestpass_call", "guestpass_done"]
        );
        assert!(
            pending_tools[1]["inputSchema"]["properties"]
                .get("offset")
                .is_some()
        );
        assert!(
            pending_tools[1]["inputSchema"]["properties"]
                .get("arguments")
                .is_some()
        );

        let manifest = Manifest::from_groups(
            guestpass_manifest::PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "file".into(),
                vec![guestpass_manifest::Target::Read {
                    path: "a.txt".into(),
                    max_bytes: 1024,
                    file_id: guestpass_manifest::FileId { dev: 1, ino: 1 },
                }],
            )],
        )
        .unwrap();
        let root_key = SigningKey::generate();
        let holder_key = SigningKey::generate();
        let make_status = |max_depth: u32| {
            let warrant = guestpass_authz::mint_guest(
                &root_key,
                holder_key.public_key(),
                &manifest,
                &[1].into_iter().collect(),
                Duration::from_secs(60),
                max_depth,
            )
            .unwrap();
            let grant = Grant {
                id: format!("g-{max_depth}"),
                name: "Guest".into(),
                holder: public(&holder_key.public_key()),
                custody: None,
                parent: None,
                chain: vec![encode_warrant(&warrant).unwrap()],
                items: [1].into_iter().collect(),
                ask: Default::default(),
                expires: 9999999999,
                revoked: false,
            };
            json!({
                "grant": grant,
                "items": [manifest.get(1).unwrap()],
                "read_parts": true,
            })
        };

        let s0 = make_status(0);
        let names0: Vec<_> = build_tools(Some(&s0))
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert!(
            !names0.contains(&"guestpass_delegate".to_string()),
            "{names0:?}"
        );
        assert!(names0.contains(&"gp1_read_file".to_string()), "{names0:?}");

        let s1 = make_status(1);
        let names1: Vec<_> = build_tools(Some(&s1))
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert!(
            names1.contains(&"guestpass_delegate".to_string()),
            "{names1:?}"
        );
        assert!(names1.contains(&"gp1_read_file".to_string()), "{names1:?}");

        assert!(is_admitted(&s0) && is_admitted(&s1));
        assert!(!is_admitted(&json!({"pending": "abc"})));
        assert!(!is_admitted(
            &json!({"pending": "abc", "grant": {"id": "g"}})
        ));
        assert_eq!(Standing::of(Ok(s0.clone())), Standing::Admitted);
        assert_eq!(
            Standing::of(Ok(json!({"pending": "abc"}))),
            Standing::Pending
        );
        assert_eq!(
            Standing::Pending.note("Waiting for owner approval."),
            "Waiting for owner approval."
        );
        // A status reused from the claim is checked for an ended guestpass
        // as a fresh one is.
        let ended = json!({"access": "expired", "grant": {"id": "g"}});
        assert!(matches!(
            Standing::of(super::super::remote::check_access(&ended).map(|()| ended)),
            Standing::Ended(_)
        ));
        assert_eq!(Standing::of(Ok(json!({}))), Standing::Unknown);
        assert_eq!(
            Standing::of(Err(anyhow::anyhow!("no route to the host"))),
            Standing::Unknown
        );
        let expired = Standing::of(Err(
            super::super::remote::AccessEnded("access_expired").into()
        ));
        assert_eq!(
            expired.note("pending"),
            "Your access window has expired. Ask the owner for a new invitation to continue."
        );
        assert_ne!(tool_fingerprint(&Ok(s0)), tool_fingerprint(&Ok(s1)));
        assert_eq!(
            tool_fingerprint(&Err(
                super::super::remote::AccessEnded("access_expired").into()
            )),
            "expired"
        );
        assert_eq!(
            tool_fingerprint(&Err(
                super::super::remote::AccessEnded("access_revoked").into()
            )),
            "ended"
        );
    }
}

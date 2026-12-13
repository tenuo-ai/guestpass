//! A guest that stays. `guestpass standby` is an MCP server an agent keeps
//! configured, on a server of its own or anywhere else. It has no access
//! to anything until the agent asks for a guestpass and an owner answers.
//!
//! The agent asks with `guestpass_request`. That makes a request at the
//! gateway under the agent's own key and gives back a link. The owner
//! answers the link on their machine with `guestpass expose --for LINK`,
//! naming what to offer. The tools of that guestpass then appear in this
//! server, and the agent's calls go to the owner's machine, signed here.
//! When the guestpass ends, the server has no access again and can ask
//! for another.
//!
//! The gateway passes the request and the answer. It does not hold the
//! key and sees no call.
use super::{Ticket, client, mcp_install, network, public, remote, trust};
use anyhow::{Result, ensure};
use clap::Args;
use rmcp::ServiceExt;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tenuo::SigningKey;
use tokio::sync::Mutex;

#[derive(Args)]
pub struct Standby {
    /// Your agent's name, as an owner will see it with a request. It is
    /// not verified.
    #[arg(long, default_value = "agent")]
    name: String,
    /// Your agent's key, in a private file: `guestpass identity --out
    /// FILE` makes one. Its calls are signed with it, on this machine.
    /// Optional for MCP tool discovery (`initialize` and `tools/list`);
    /// required before calling `guestpass_request`, with `--to`, or when
    /// printing or installing MCP configuration.
    #[arg(long, value_name = "FILE")]
    identity: Option<PathBuf>,
    /// The bridge that passes requests to owners and their answers back.
    /// It does not hold the key and sees none of the calls. The
    /// GUESTPASS_BRIDGE environment variable sets it too; without
    /// either, https://guest.tenuo.ai. `--gateway` is the earlier name,
    /// and still works.
    #[arg(long = "via", alias = "bridge", alias = "gateway", value_name = "URL")]
    gateway: Option<String>,
    /// Ask one machine that waits for requests, at the address its owner
    /// gave you, instead of making links. Its owner is asked on their
    /// side and must keep this key with `guestpass trust`. No gateway
    /// takes part.
    #[arg(long, value_name = "ADDRESS", conflicts_with = "gateway")]
    to: Option<String>,
    /// How long a request waits for its owner's answer, in seconds, when
    /// the agent does not say.
    #[arg(long, default_value_t = 900)]
    timeout: u64,
    /// Print the MCP configuration to paste into your agent, and exit.
    #[arg(long)]
    print_config: bool,
    /// Install `guestpass` into Claude Code (`~/.claude.json`) and exit.
    #[arg(long)]
    claude: bool,
    /// Install `guestpass` into Cursor (`~/.cursor/mcp.json`) and exit.
    #[arg(long)]
    cursor: bool,
    /// Install `guestpass` into `./.mcp.json` in the current directory and exit.
    #[arg(long)]
    mcp_json: bool,
    /// Confirm all clients that write this config are stopped until installation finishes.
    #[arg(long)]
    clients_stopped: bool,
    /// Serve an SSH agent socket here, for `ssh` and `git` to sign in
    /// through the guestpass in use, to the hosts its owner offers. Set
    /// SSH_AUTH_SOCK to it. It holds no key, and signs nothing while no
    /// guestpass is in use.
    #[arg(long, value_name = "PATH")]
    ssh_agent_socket: Option<PathBuf>,
}

/// The shortest and the longest a request may wait, in seconds.
pub(super) const WAIT: std::ops::RangeInclusive<u64> = 30..=3600;
/// The wait a request gets when nobody says otherwise.
pub(super) const USUAL_WAIT: u64 = 900;
/// How long the agent's client is given to take a notice that its tools
/// changed.
const NOTICE: Duration = Duration::from_secs(2);

enum State {
    /// No guestpass, and none asked for.
    Idle,
    /// A request is being made, and is not yet one the owner can answer.
    Starting,
    /// What was open is being let go: the gateway and the owner's machine
    /// are being told. Until they have been, nothing new is asked, so a
    /// new request does not meet the old one's leave on its way.
    Closing,
    /// A request the owner has not answered yet.
    Asked {
        /// The link the owner answers. None when a machine was asked at
        /// its address: its owner is asked there, and nothing is sent.
        link: Option<String>,
        /// The request as the gateway knows it, to end it there.
        requested: Option<Arc<super::Requested>>,
        want: Option<String>,
        until: Instant,
    },
    /// A guestpass in use.
    Active {
        remote: remote::McpServer,
        /// The key of the machine that answered.
        host: String,
        want: Option<String>,
        /// Which guestpass of this server's it is. Its tools carry the
        /// number, so one named for an earlier guestpass is not used on
        /// this one.
        pass: u64,
        /// When the owner's machine last said it ends, in Unix seconds.
        expires: Option<u64>,
    },
}

/// What a clean-up tells, and to whom.
#[derive(Default)]
struct Telling {
    /// To the gateway: this request is ended.
    requested: Option<Arc<super::Requested>>,
    /// To the owner's machine: the guestpass it made for an answer will
    /// not be used.
    unused: Option<Ticket>,
    /// To the owner's machine: the guestpass in use is ended by the guest.
    ending: Option<remote::McpServer>,
}

/// What a disconnect found and dropped.
#[derive(Clone, Copy)]
enum Dropped {
    InUse,
    Asked,
    Starting,
    Closing,
    Nothing,
}

/// The state, and what tells one request from the next.
struct Shared {
    state: State,
    /// Counts requests and disconnects. Whatever was started under an
    /// earlier count has been overtaken, and changes nothing any more.
    turn: u64,
    /// Counts the guestpasses this server has had.
    passes: u64,
    /// The task that waits for the owner's answer to the open request.
    /// Kept with the turn, so that the request it belongs to and no
    /// other is the one a disconnect stops.
    poller: Option<tokio::task::JoinHandle<()>>,
    /// An answer that is being confirmed: the owner's machine has made a
    /// guestpass for it. If it is given up before it is in use, by a
    /// timeout or a disconnect, that machine is told the guest has left.
    confirming: Option<Ticket>,
    /// The tellings still under way. Each runs as a task of its own, so
    /// stopping whoever started one does not stop it.
    closing: Vec<tokio::task::JoinHandle<()>>,
}

#[derive(Clone)]
struct ReadyIdentity {
    holder: String,
    key: Arc<SigningKey>,
    endpoint: iroh::Endpoint,
}

#[derive(Clone)]
struct Server {
    name: String,
    gateway: String,
    /// The one machine to ask, when the agent was set up for one.
    to: Option<String>,
    timeout: u64,
    identity: Option<ReadyIdentity>,
    http: reqwest::Client,
    shared: Arc<Mutex<Shared>>,
    /// Woken when the state changes.
    changed: Arc<tokio::sync::Notify>,
    peer: Arc<Mutex<Option<rmcp::Peer<rmcp::RoleServer>>>>,
    watching: Arc<AtomicBool>,
    last_tools: Arc<Mutex<Option<String>>>,
}

/// The tools this server has whatever its state. `at_address` when it
/// asks one machine at its address, and no link is made.
fn own_tools(at_address: bool) -> Vec<Value> {
    let (how, wait) = match at_address {
        true => (
            "The owner of the machine this agent was set up for is asked on their side: there is no link and nothing to send them. With wait=true the call returns once they have answered, with what was granted.",
            json!({
                "type": "boolean",
                "description": "Wait for the owner's answer before returning. Default: false."
            }),
        ),
        false => (
            "Returns a link at once. Give the link to the owner: they answer it on their machine with the command returned. Then wait for their answer with guestpass_session, action=wait.",
            json!({
                "type": "boolean",
                "description": "Not used here: the call returns the link at once, because the owner cannot answer before they have it."
            }),
        ),
    };
    vec![
        json!({
            "name": "guestpass_request",
            "title": "Request a guestpass",
            "description": format!("Ask an owner for a guestpass: temporary access to what they choose to offer on their machine. {how} Nothing is shared until they answer. The granted tools then appear in this server, named p<guestpass>_gp<item>_..., and guestpass_session tells where things stand. One request is open at a time."),
            "annotations": {"title": "Request a guestpass", "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "want": {
                        "type": "string",
                        "description": "One line for the owner on what you need, such as \"the build log\". A hint: the owner decides what to offer.",
                        "maxLength": 120
                    },
                    "wait": wait,
                    "timeout_seconds": {
                        "type": "integer",
                        "minimum": 30,
                        "maximum": 3600,
                        "description": "How long the request waits for the owner's answer."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "guestpass_session",
            "title": "Check or manage guestpass session",
            "description": "Where things stand: no guestpass, a request the owner has not answered (with its link), or a guestpass in use (with its number and its items). action=wait waits for the owner's answer to an open request. action=disconnect drops an open request, or ends the guestpass in use.",
            "annotations": {"title": "Check or manage guestpass session", "readOnlyHint": false, "destructiveHint": true, "openWorldHint": false},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "wait", "disconnect"],
                        "description": "Default: status."
                    },
                    "timeout_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 3600,
                        "description": "With action=wait: how long to wait this time."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "guestpass_call",
            "title": "Call granted guestpass item",
            "description": "Use one item of the guestpass in use, by the guestpass's number and the item's. It works when your client has not yet shown the item's own tool. A number from an earlier guestpass is refused.",
            "annotations": {"title": "Call granted guestpass item", "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pass": {"type": "integer", "description": "The number of the guestpass in use, from guestpass_session."},
                    "item": {"type": "integer", "description": "The item's number, from guestpass_session."},
                    "offset": {"type": "integer", "description": "For a file: where to start reading, in characters. Negative counts from the end."},
                    "arguments": {"type": "object", "description": "For a tool: its arguments."}
                },
                "required": ["pass", "item"],
                "additionalProperties": false
            }
        }),
    ]
}

/// A number of seconds an agent gave, within what is allowed.
fn seconds(args: &Value, least: u64, otherwise: u64) -> Result<u64> {
    match args.get("timeout_seconds") {
        None | Some(Value::Null) => Ok(otherwise.clamp(least, *WAIT.end())),
        Some(given) => {
            let given = given
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("timeout_seconds must be a whole number"))?;
            ensure!(
                (least..=*WAIT.end()).contains(&given),
                "timeout_seconds must be {least} to {}",
                WAIT.end()
            );
            Ok(given)
        }
    }
}

/// The line an agent wrote for the owner, if it wrote one.
fn want(args: &Value) -> Result<Option<String>> {
    let Some(given) = args.get("want").filter(|given| !given.is_null()) else {
        return Ok(None);
    };
    let given = given
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("want must be text"))?
        .trim();
    ensure!(
        given.len() <= 120 && guestpass_manifest::is_one_line(given),
        "want must be one line of at most 120 bytes"
    );
    Ok((!given.is_empty()).then(|| given.to_string()))
}

/// The name a guestpass's tool has in this server: the guestpass's number
/// first, so the same item of another guestpass has another name.
fn tool_name(pass: u64, tool: &str) -> String {
    format!("p{pass}_{tool}")
}

/// The guestpass a tool's name is for, and the tool's name in it.
fn named_for(name: &str) -> Option<(u64, &str)> {
    let (pass, tool) = name.strip_prefix('p')?.split_once('_')?;
    tool.starts_with("gp")
        .then(|| pass.parse().ok().map(|pass| (pass, tool)))
        .flatten()
}

/// Whether an answer from the owner's machine says the guestpass is over,
/// or was never given: refused, revoked, expired or ended.
fn over(error: &anyhow::Error) -> bool {
    error.is::<network::Refused>() || error.downcast_ref::<remote::AccessEnded>().is_some()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

const EARLIER: &str = "that is from an earlier guestpass, which is no longer the one in use. Ask guestpass_session what is in use now, and list your tools again";

impl Server {
    fn holder(&self) -> Option<&str> {
        self.identity.as_ref().map(|id| id.holder.as_str())
    }

    fn require_identity(&self) -> Result<&ReadyIdentity> {
        self.identity.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "no identity key configured: create one with `guestpass identity --out ~/.guestpass/agent.key` and start with `guestpass standby --name {} --identity ~/.guestpass/agent.key` (or run `guestpass join`)",
                self.name
            )
        })
    }

    /// Wakes whoever waits on the state and tells the agent's client that
    /// its tools are no longer the same. The client is given a short time
    /// to take that: one that has stopped reading holds nothing up here.
    /// It learns of the change at its next list of tools all the same.
    async fn tools_changed(&self) {
        *self.last_tools.lock().await = None;
        self.changed.notify_waiters();
        let peer = self.peer.lock().await.clone();
        if let Some(peer) = peer {
            let _ = tokio::time::timeout(NOTICE, peer.notify_tool_list_changed()).await;
        }
    }

    /// Tells the owner's machine that this guest has left a guestpass it
    /// was given and will not use. Bounded: a machine that does not
    /// answer keeps nothing waiting here.
    async fn leave_unused(&self, ticket: Ticket) {
        let Some(id) = &self.identity else {
            return;
        };
        let remote = remote::McpServer {
            endpoint: id.endpoint.clone(),
            ticket,
            key: id.key.clone(),
            recent: Default::default(),
        };
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            client::handle_control(&remote, "guestpass_done", &json!({})),
        )
        .await;
    }

    /// Tells the other sides that something is let go, each at once and
    /// each bounded, in a task of its own that is started before the lock
    /// is given back: from that moment it runs to its end whatever
    /// happens to its caller, also when the call that started it is
    /// cancelled. With `then_idle`, the state becomes idle when all is
    /// told, if that turn is still the current one. What comes back says,
    /// once all of that is done, whether the owner's machine was told of
    /// the end of a guestpass in use.
    fn clean_up(
        &self,
        shared: &mut Shared,
        telling: Telling,
        then_idle: Option<u64>,
    ) -> tokio::sync::oneshot::Receiver<bool> {
        let (done, told) = tokio::sync::oneshot::channel();
        let Telling {
            requested,
            unused,
            ending,
        } = telling;
        if requested.is_none() && unused.is_none() && ending.is_none() && then_idle.is_none() {
            let _ = done.send(false);
            return told;
        }
        let server = self.clone();
        shared.closing.retain(|task| !task.is_finished());
        shared.closing.push(tokio::spawn(async move {
            let at_gateway = async {
                if let Some(requested) = &requested {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        super::end_request(&server.http, &server.gateway, requested),
                    )
                    .await;
                }
            };
            let unused_at_machine = async {
                if let Some(ticket) = unused {
                    server.leave_unused(ticket).await;
                }
            };
            let ended_at_machine = async {
                match &ending {
                    Some(remote) => matches!(
                        tokio::time::timeout(
                            Duration::from_secs(5),
                            client::handle_control(remote, "guestpass_done", &json!({})),
                        )
                        .await,
                        Ok(Ok(_))
                    ),
                    None => false,
                }
            };
            let ((), (), ended) = tokio::join!(at_gateway, unused_at_machine, ended_at_machine);
            if let Some(turn) = then_idle {
                let idle = {
                    let mut shared = server.shared.lock().await;
                    let ours = shared.turn == turn && matches!(shared.state, State::Closing);
                    if ours {
                        shared.state = State::Idle;
                    }
                    ours
                };
                // Whoever waits for this clean-up has its result before the
                // client is told: telling the client is the last thing,
                // and bounded, so the task always comes to its end.
                let _ = done.send(ended);
                if idle {
                    server.tools_changed().await;
                }
                return;
            }
            let _ = done.send(ended);
        }));
        told
    }

    /// Waits, for at most `most`, until nothing is being told any more.
    async fn settled(&self, most: Duration) {
        let until = Instant::now() + most;
        loop {
            {
                let mut shared = self.shared.lock().await;
                shared.closing.retain(|task| !task.is_finished());
                if shared.closing.is_empty() {
                    return;
                }
            }
            if Instant::now() >= until {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Gives up the request made at `turn`, if it is still the open one:
    /// an answer, a disconnect or another request since then is left
    /// alone. The gateway is told, so the request can no longer be
    /// answered and takes none of the agent's places there, and so is the
    /// owner's machine, if an answer was being confirmed. Until both have
    /// been told, no new request is made.
    async fn give_up(&self, turn: u64) {
        let mut shared = self.shared.lock().await;
        if shared.turn != turn || !matches!(shared.state, State::Asked { .. } | State::Starting) {
            return;
        }
        let unused = shared.confirming.take();
        let was = std::mem::replace(&mut shared.state, State::Closing);
        let requested = match was {
            State::Asked { requested, .. } => requested,
            _ => None,
        };
        drop(self.clean_up(
            &mut shared,
            Telling {
                requested,
                unused,
                ending: None,
            },
            Some(turn),
        ));
    }

    /// Whether the owner's machine says this key has the guestpass now:
    /// `None` while it still waits there. Asked with a signed request, so
    /// a ticket for a machine that does not answer, or for a guestpass
    /// that is not this key's, never counts as one in use.
    ///
    /// An error once the machine says the guestpass is over: revoked,
    /// expired, ended, or refused. That is an answer, and not a reason to
    /// ask again.
    async fn has(&self, ticket: &Ticket) -> Result<Option<Option<u64>>> {
        let id = self.require_identity()?;
        let status = remote::status(&id.endpoint, ticket, &id.key).await?;
        Ok(
            match status.get("pending").is_some() || status["grant"].is_null() {
                true => None,
                false => Some(status["grant"]["expires"].as_u64()),
            },
        )
    }

    /// The owner answered: the guestpass is taken up, confirmed with the
    /// owner's machine, and only then the one in use. If it cannot be
    /// confirmed before the request's time is over, the request is given
    /// up, and so it is when something else has happened meanwhile.
    async fn pick_up(
        &self,
        turn: u64,
        ticket: Ticket,
        host: String,
        want: Option<String>,
        until: Instant,
    ) -> bool {
        let Ok(id) = self.require_identity() else {
            return false;
        };
        // Kept where a timeout or a disconnect finds it: from here on the
        // owner's machine holds a guestpass for this answer.
        {
            let mut shared = self.shared.lock().await;
            if shared.turn != turn {
                drop(self.clean_up(
                    &mut shared,
                    Telling {
                        unused: Some(ticket),
                        ..Telling::default()
                    },
                    None,
                ));
                return false;
            }
            shared.confirming = Some(ticket.clone());
        }
        let confirmed = async {
            loop {
                if self.shared.lock().await.turn != turn {
                    return None;
                }
                let tried = async {
                    client::take_up(&id.endpoint, &ticket, &id.key).await?;
                    self.has(&ticket).await
                };
                match tried.await {
                    Ok(Some(expires)) => return Some(expires),
                    // Not let in after all, or let in and put out again.
                    Err(error) if over(&error) => return None,
                    // Still waiting there, or the machine did not answer:
                    // asked again until the request's time is over.
                    Ok(None) | Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
                }
            }
        };
        let left = until.saturating_duration_since(Instant::now());
        let expires = match tokio::time::timeout(left, confirmed).await {
            Ok(Some(expires)) => expires,
            _ => {
                eprintln!("The owner's answer could not be taken up in time.");
                self.give_up(turn).await;
                return false;
            }
        };
        let remote = remote::McpServer {
            endpoint: id.endpoint.clone(),
            ticket,
            key: id.key.clone(),
            recent: Default::default(),
        };
        {
            let mut shared = self.shared.lock().await;
            if shared.turn != turn || !matches!(shared.state, State::Asked { .. }) {
                // Overtaken while it was being confirmed. Whoever overtook
                // it took the answer with the turn, and tells the owner's
                // machine; if it is still here, this does.
                let unused = shared
                    .confirming
                    .take_if(|kept| kept.id == remote.ticket.id);
                drop(self.clean_up(
                    &mut shared,
                    Telling {
                        unused,
                        ..Telling::default()
                    },
                    None,
                ));
                return false;
            }
            shared.confirming = None;
            shared.passes += 1;
            let pass = shared.passes;
            let was = std::mem::replace(
                &mut shared.state,
                State::Active {
                    remote,
                    host,
                    want,
                    pass,
                    expires,
                },
            );
            // Taken up: the request is done with at the gateway. Told from
            // a task of its own, started here, so a disconnect right after
            // cannot leave it untold.
            if let State::Asked { requested, .. } = was {
                drop(self.clean_up(
                    &mut shared,
                    Telling {
                        requested,
                        ..Telling::default()
                    },
                    None,
                ));
            }
        }
        self.tools_changed().await;
        true
    }

    /// The guestpass in use, as an agent reads it: its number, who
    /// answered, until when, and each item with the tool that uses it.
    async fn in_use(
        &self,
        remote: &remote::McpServer,
        host: &str,
        want: Option<&str>,
        pass: u64,
    ) -> Value {
        let mut told = json!({
            "state": "active",
            "pass": pass,
            "your_key": self.holder(),
            "answered_by": host,
            "want": want,
        });
        if let Ok(status) = remote::status_fresh(
            &remote.endpoint,
            &remote.ticket,
            &remote.key,
            &remote.recent,
        )
        .await
        {
            told["expires"] = status["grant"]["expires"].clone();
            if let Ok(items) = remote::items(&status) {
                let parts = remote::reads_parts(&status);
                told["items"] = items
                    .iter()
                    .map(|item| {
                        let tool = remote::definition(item, parts);
                        json!({
                            "item": item.id,
                            "tool": tool_name(pass, tool["name"].as_str().unwrap_or("")),
                            "description": tool["description"],
                            "inputSchema": tool["inputSchema"],
                        })
                    })
                    .collect();
            }
        }
        told
    }

    /// What an agent is told of a request the owner has not answered.
    fn open_request(&self, link: Option<&str>, want: Option<&str>, until: Instant) -> Value {
        let mut told = json!({
            "state": "asked",
            "your_key": self.holder(),
            "want": want,
            "seconds_left": until.saturating_duration_since(Instant::now()).as_secs(),
        });
        match link {
            Some(link) => {
                told["link"] = json!(link);
                told["owner_runs"] = json!(super::answer_command(link, want));
                told["message"] = json!(
                    "Give the link to the owner. They answer it on their machine with the command in owner_runs, naming what to offer. Nothing is shared until they do. Wait for their answer with guestpass_session, action=wait."
                );
            }
            None => {
                told["message"] = json!(
                    "The owner of the machine has been asked on their side. There is nothing to send them. Nothing is shared until they answer."
                );
            }
        }
        told
    }

    /// Waits for the open request to be answered, for at most `most`.
    /// With `turn`, only for the request made at that turn: once it has
    /// been overtaken, its waiter is told so and not what came after.
    async fn wait(&self, turn: Option<u64>, most: Duration) -> Result<Value> {
        let until = Instant::now() + most;
        loop {
            let woken = self.changed.notified();
            let now = {
                let shared = self.shared.lock().await;
                ensure!(
                    turn.is_none_or(|turn| shared.turn == turn),
                    "the request was dropped while it waited"
                );
                match &shared.state {
                    State::Active {
                        remote,
                        host,
                        want,
                        pass,
                        ..
                    } => Some((remote.clone(), host.clone(), want.clone(), *pass)),
                    State::Asked {
                        link,
                        want,
                        until: ends,
                        ..
                    } => {
                        if Instant::now() >= until {
                            let mut told =
                                self.open_request(link.as_deref(), want.as_deref(), *ends);
                            told["message"] = json!(
                                "The owner has not answered yet. Wait again with guestpass_session, action=wait."
                            );
                            return Ok(told);
                        }
                        None
                    }
                    State::Starting => {
                        ensure!(Instant::now() < until, "the request is still being made");
                        None
                    }
                    State::Closing => anyhow::bail!(
                        "the request was dropped, or the owner did not answer in time. Ask again with guestpass_request"
                    ),
                    State::Idle => anyhow::bail!(
                        "no request is open: the owner did not answer in time or said no, or none was made. Ask with guestpass_request"
                    ),
                }
            };
            if let Some((remote, host, want, pass)) = now {
                return Ok(self.in_use(&remote, &host, want.as_deref(), pass).await);
            }
            let left = until.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(left.min(Duration::from_secs(2)), woken).await;
        }
    }

    async fn request(&self, args: &Value) -> Result<Value> {
        let id = self.require_identity()?;
        let want = want(args)?;
        let wait = match args.get("wait") {
            None | Some(Value::Null) => false,
            Some(given) => given
                .as_bool()
                .ok_or_else(|| anyhow::anyhow!("wait must be true or false"))?,
        };
        let most = seconds(args, *WAIT.start(), self.timeout)?;
        // One request at a time, and none while a guestpass is in use:
        // nothing that is open or in use is replaced by asking again.
        let turn = {
            let mut shared = self.shared.lock().await;
            shared.closing.retain(|task| !task.is_finished());
            ensure!(
                shared.closing.is_empty() && !matches!(shared.state, State::Closing),
                "the last request is still being closed with the owner's side. Ask again in a moment"
            );
            match shared.state {
                State::Active { .. } => anyhow::bail!(
                    "a guestpass is in use. Use it, or end it with guestpass_session, action=disconnect, before asking for another"
                ),
                State::Asked { .. } | State::Starting => anyhow::bail!(
                    "a request is open. Wait for its answer with guestpass_session, action=wait, or drop it with action=disconnect before asking again"
                ),
                State::Idle | State::Closing => {}
            }
            shared.state = State::Starting;
            shared.turn += 1;
            shared.turn
        };
        let until = Instant::now() + Duration::from_secs(most);
        // Made without holding the state: a disconnect meanwhile is seen
        // below, by the turn having moved on.
        let making = async {
            match &self.to {
                Some(address) => super::ask_machine(
                    &id.endpoint,
                    address,
                    &id.key,
                    want.as_deref().unwrap_or(""),
                )
                .await
                .map(|ticket| (None, Some(ticket))),
                None => super::send_request(
                    &self.http,
                    &self.gateway,
                    &self.name,
                    &id.holder,
                    want.as_deref(),
                    most,
                )
                .await
                .map(|requested| (Some(Arc::new(requested)), None)),
            }
        };
        // Within the request's own time, like everything after it: the
        // network's longer patience does not keep a short request open.
        let made = match tokio::time::timeout(Duration::from_secs(most), making).await {
            Ok(made) => made,
            Err(_) => Err(anyhow::anyhow!(
                "the request could not be made within its {most} seconds"
            )),
        };
        let (requested, ticket) = match made {
            Ok(made) => made,
            Err(error) => {
                self.give_up(turn).await;
                return Err(error);
            }
        };
        let link = requested.as_ref().map(|requested| requested.link.clone());
        {
            let mut shared = self.shared.lock().await;
            if shared.turn != turn {
                drop(shared);
                // Dropped while it was being made: it is not left open.
                if let Some(requested) = &requested {
                    super::end_request(&self.http, &self.gateway, requested).await;
                }
                anyhow::bail!("the request was dropped while it was being made");
            }
            shared.state = State::Asked {
                link: link.clone(),
                requested: requested.clone(),
                want: want.clone(),
                until,
            };
        }
        self.tools_changed().await;
        // Said where the person running the agent sees it, too.
        match (&link, &self.to) {
            (Some(link), _) => eprintln!(
                "A guestpass was asked for. The owner answers this link on their machine: {link}\n  {}",
                super::answer_command(link, want.as_deref())
            ),
            (None, Some(address)) => {
                eprintln!("Asked the machine at {address}. Its owner is asked on their side.")
            }
            (None, None) => {}
        }

        let server = self.clone();
        let asked_for = want.clone();
        let task = tokio::spawn(async move {
            loop {
                // An answer counts only if it comes before the time is
                // over: each question to the gateway or the machine is
                // given no longer than what is left.
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    eprintln!("The owner did not answer in time.");
                    return server.give_up(turn).await;
                }
                let asked = async {
                    match (&requested, &ticket) {
                        (Some(requested), _) => {
                            match super::request_answer(&server.http, &server.gateway, requested)
                                .await?
                            {
                                Some((ticket, host)) => Ok(Some((Ticket::parse(&ticket)?, host))),
                                None => Ok(None),
                            }
                        }
                        (None, Some(ticket)) => match server.has(ticket).await {
                            Ok(Some(_)) => Ok(Some((ticket.clone(), ticket.root.0.clone()))),
                            Ok(None) => Ok(None),
                            Err(error) if over(&error) => Err(anyhow::anyhow!(
                                "the owner said no, or their session has ended"
                            )),
                            // The machine did not answer this time.
                            Err(_) => Ok(None),
                        },
                        (None, None) => Ok(None),
                    }
                };
                let answer: Result<Option<(Ticket, String)>> =
                    match tokio::time::timeout(left, asked).await {
                        Ok(answer) => answer,
                        Err(_) => continue,
                    };
                match answer {
                    Ok(Some((ticket, host))) if Instant::now() < until => {
                        if server
                            .pick_up(turn, ticket, host.clone(), asked_for.clone(), until)
                            .await
                        {
                            eprintln!("Answered by the machine with key {host}.");
                        }
                        return;
                    }
                    Ok(Some(_)) => continue,
                    Ok(None) => {}
                    Err(error) => {
                        eprintln!("{error}");
                        return server.give_up(turn).await;
                    }
                }
                tokio::time::sleep(Duration::from_secs(2).min(left)).await;
            }
        });
        // Installed for this turn only. A disconnect since then has moved
        // the turn on: its request is gone, and so is this task.
        {
            let mut shared = self.shared.lock().await;
            match shared.turn == turn {
                true => shared.poller = Some(task),
                false => task.abort(),
            }
        }

        // With a link, the call returns at once: the owner cannot answer
        // before the agent has passed the link on.
        match (wait, &link) {
            (true, None) => self.wait(Some(turn), Duration::from_secs(most)).await,
            _ => Ok(self.open_request(link.as_deref(), want.as_deref(), until)),
        }
    }

    /// Drops whatever is open or in use, and tells the other side: a
    /// guestpass in use is ended on the owner's machine, so its record
    /// says the guest ended it; an open request is ended at the gateway.
    async fn disconnect(&self) -> &'static str {
        // The turn moves on, and with it go the task of the request that
        // was open and any answer it was confirming: taken under the one
        // lock, so a request made right after keeps its own. Everything
        // that follows from it, telling the gateway and the owner's
        // machine and becoming idle again, is done by a task started under
        // that lock. This call only waits for it: if the call is
        // cancelled, the task still runs to its end, and nothing stays
        // closed or untold.
        let (dropped, poller, told) = {
            let mut shared = self.shared.lock().await;
            shared.turn += 1;
            let turn = shared.turn;
            let unused = shared.confirming.take();
            let (dropped, requested, ending) =
                match std::mem::replace(&mut shared.state, State::Closing) {
                    State::Active { remote, .. } => (Dropped::InUse, None, Some(remote)),
                    State::Asked { requested, .. } => (Dropped::Asked, requested, None),
                    State::Starting => (Dropped::Starting, None, None),
                    State::Closing => (Dropped::Closing, None, None),
                    State::Idle => (Dropped::Nothing, None, None),
                };
            let told = self.clean_up(
                &mut shared,
                Telling {
                    requested,
                    unused,
                    ending,
                },
                Some(turn),
            );
            (dropped, shared.poller.take(), told)
        };
        if let Some(poller) = poller {
            poller.abort();
        }
        let ended = told.await.unwrap_or(false);
        // What earlier turns were still telling is waited for too.
        self.settled(Duration::from_secs(6)).await;
        match (dropped, ended) {
            (Dropped::InUse, true) => {
                "The guestpass has ended. The owner's record says you ended it."
            }
            (Dropped::InUse, false) => {
                "The guestpass is dropped here. The owner's machine could not be told: it ends there at its own time."
            }
            (Dropped::Asked, _) => {
                "The request is dropped. An answer to it no longer leads to this agent."
            }
            (Dropped::Starting, _) => "The request being made is dropped.",
            (Dropped::Closing, _) => "The last request was already being closed.",
            (Dropped::Nothing, _) => "There was nothing to drop.",
        }
    }

    async fn session(&self, args: &Value) -> Result<Value> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("status");
        match action {
            "wait" => {
                let most = seconds(args, 1, self.timeout)?;
                self.wait(None, Duration::from_secs(most)).await
            }
            "disconnect" => Ok(json!({
                "state": if self.identity.is_some() { "idle" } else { "unconfigured" },
                "your_key": self.holder(),
                "message": self.disconnect().await,
            })),
            "status" => {
                let now = {
                    let shared = self.shared.lock().await;
                    match &shared.state {
                        State::Idle => {
                            if self.identity.is_none() {
                                return Ok(json!({
                                    "state": "unconfigured",
                                    "your_key": Value::Null,
                                    "message": format!(
                                        "No identity key configured. Create one with `guestpass identity --out ~/.guestpass/agent.key` and start with `guestpass standby --name {} --identity ~/.guestpass/agent.key` (or run `guestpass join`).",
                                        self.name
                                    ),
                                }));
                            }
                            return Ok(json!({
                                "state": "idle",
                                "your_key": self.holder(),
                                "message": "No guestpass. Ask an owner for one with guestpass_request.",
                            }));
                        }
                        State::Starting => {
                            return Ok(json!({
                                "state": "asking",
                                "your_key": self.holder(),
                                "message": "A request is being made.",
                            }));
                        }
                        State::Closing => {
                            return Ok(json!({
                                "state": "closing",
                                "your_key": self.holder(),
                                "message": "The last request is being closed with the owner's side. Ask again in a moment.",
                            }));
                        }
                        State::Asked {
                            link, want, until, ..
                        } => {
                            return Ok(self.open_request(link.as_deref(), want.as_deref(), *until));
                        }
                        State::Active {
                            remote,
                            host,
                            want,
                            pass,
                            ..
                        } => (remote.clone(), host.clone(), want.clone(), *pass),
                    }
                };
                Ok(self.in_use(&now.0, &now.1, now.2.as_deref(), now.3).await)
            }
            _ => anyhow::bail!("action is status, wait or disconnect"),
        }
    }

    /// The guestpass in use and its number.
    async fn active(&self) -> Option<(remote::McpServer, u64)> {
        match &self.shared.lock().await.state {
            State::Active { remote, pass, .. } => Some((remote.clone(), *pass)),
            _ => None,
        }
    }

    /// The guestpass has ended on the owner's side, or its time is over:
    /// this server has no access again. Only if it is still the one in
    /// use.
    async fn ended(&self, grant: &str) -> bool {
        let mut shared = self.shared.lock().await;
        let same =
            matches!(&shared.state, State::Active { remote, .. } if remote.ticket.id == grant);
        if same {
            shared.state = State::Idle;
        }
        same
    }

    /// The owner's side as it is now, for the guestpass in use: `None`
    /// once it has ended, and then this server has no access again. A
    /// machine that no longer answers ends it too, once the time it last
    /// gave for the guestpass is over: an owner who is gone does not keep
    /// this server from asking someone else.
    async fn current(&self, remote: &remote::McpServer) -> Option<Result<Value>> {
        let status = remote::status_fresh(
            &remote.endpoint,
            &remote.ticket,
            &remote.key,
            &remote.recent,
        )
        .await;
        match &status {
            Err(error) if error.downcast_ref::<remote::AccessEnded>().is_some() => {
                self.ended(&remote.ticket.id).await;
                return None;
            }
            Err(_) => {
                let over = match &self.shared.lock().await.state {
                    State::Active {
                        remote: active,
                        expires: Some(expires),
                        ..
                    } if active.ticket.id == remote.ticket.id => *expires <= unix_now(),
                    _ => false,
                };
                if over {
                    self.ended(&remote.ticket.id).await;
                    return None;
                }
            }
            Ok(status) => {
                // The time the machine gives now is the one that counts.
                if let Some(now) = status["grant"]["expires"].as_u64()
                    && let State::Active {
                        remote: active,
                        expires,
                        ..
                    } = &mut self.shared.lock().await.state
                    && active.ticket.id == remote.ticket.id
                {
                    *expires = Some(now);
                }
            }
        }
        Some(status)
    }

    /// What is done when the agent goes, however it goes: nothing stays
    /// open at the gateway or in use on an owner's machine. Bounded, so a
    /// machine that does not answer does not keep the process.
    async fn leave(&self) {
        if self.identity.is_none() {
            return;
        }
        let _ = tokio::time::timeout(Duration::from_secs(8), self.disconnect()).await;
    }
}

impl rmcp::ServerHandler for Server {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        rmcp::model::ServerConfig::new(
            rmcp::model::ServerCapabilities::builder()
                .enable_tools()
                .enable_tool_list_changed()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "guestpass-standby",
            env!("CARGO_PKG_VERSION"),
        ))
    }

    async fn on_initialized(&self, context: rmcp::service::NotificationContext<rmcp::RoleServer>) {
        *self.peer.lock().await = Some(context.peer.clone());
        if self.watching.swap(true, Ordering::AcqRel) {
            return;
        }
        // The owner may change or end the guestpass at any time: the
        // agent's client is told when its tools are no longer the same.
        let server = self.clone();
        let peer = context.peer;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(client::WATCH_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if peer.is_transport_closed() {
                    break;
                }
                let Some((remote, pass)) = server.active().await else {
                    continue;
                };
                let tools = match server.current(&remote).await {
                    Some(status) => format!("{pass}:{}", client::tool_fingerprint(&status)),
                    None => "idle".into(),
                };
                let changed = {
                    let mut last = server.last_tools.lock().await;
                    let changed = last.as_deref().is_some_and(|last| last != tools);
                    *last = Some(tools);
                    changed
                };
                // A client that does not take the notice in time is not
                // waited for; one whose connection is gone ends the watch.
                if changed
                    && matches!(
                        tokio::time::timeout(NOTICE, peer.notify_tool_list_changed()).await,
                        Ok(Err(_))
                    )
                {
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
        let mut tools = own_tools(self.to.is_some());
        let mut shown = "idle".to_string();
        if let Some((remote, pass)) = self.active().await
            && let Some(status) = self.current(&remote).await
        {
            shown = format!("{pass}:{}", client::tool_fingerprint(&status));
            tools.extend(pass_tools(pass, status.as_ref().ok()));
        }
        *self.last_tools.lock().await = Some(shown);
        // The SDK's own result: a list read from plain JSON has no
        // `resultType`, and a client on the 2026-07-28 revision then
        // shows no tools at all.
        client::tool_list_of(tools).map_err(client::native_error)
    }

    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        let mut args = Value::Object(request.arguments.unwrap_or_default());
        let value = match request.name.as_ref() {
            "guestpass_request" => self
                .request(&args)
                .await
                .map(client::content)
                .map_err(client::native_error)?,
            "guestpass_session" => self
                .session(&args)
                .await
                .map(client::content)
                .map_err(client::native_error)?,
            name => {
                let (remote, pass) = self.active().await.ok_or_else(|| {
                    client::native_error(
                        "no guestpass is in use: ask an owner for one with guestpass_request",
                    )
                })?;
                // A tool or an item is used on the guestpass it was named
                // for, and on no other: what an agent kept from an
                // earlier guestpass does not reach into this one.
                if name == "guestpass_call" {
                    let given = args.as_object_mut().and_then(|args| args.remove("pass"));
                    match given.and_then(|given| given.as_u64()) {
                        Some(given) if given == pass => {}
                        Some(_) => return Err(client::native_error(EARLIER)),
                        None => {
                            return Err(client::native_error(
                                "say which guestpass: its number is `pass` in guestpass_session",
                            ));
                        }
                    }
                    client::handle_control(&remote, name, &args)
                        .await
                        .map_err(client::native_error)?
                } else {
                    match named_for(name) {
                        Some((named, tool)) if named == pass => remote.invoke(tool, args).await?,
                        Some(_) => return Err(client::native_error(EARLIER)),
                        None => {
                            return Err(client::native_error(
                                "this server has no such tool: list its tools again",
                            ));
                        }
                    }
                }
            }
        };
        Ok(super::tool_result(value)
            .map_err(client::native_error)?
            .into())
    }
}

/// The tools of the guestpass in use, as `connect` lists them, each
/// under a name that carries the guestpass's number. Only the items'
/// own tools: this server has its own way to call an item by number, to
/// say where things stand and to end a guestpass.
fn pass_tools(pass: u64, status: Option<&Value>) -> Vec<Value> {
    client::build_tools(status)
        .into_iter()
        .filter_map(|mut tool| {
            let name = tool["name"].as_str()?;
            if !name.starts_with("gp") {
                return None;
            }
            tool["name"] = json!(tool_name(pass, name));
            Some(tool)
        })
        .collect()
}

/// The MCP configuration that starts this server in an agent.
#[cfg(test)]
fn config(
    command: &str,
    name: &str,
    identity: &std::path::Path,
    gateway: Option<&str>,
    to: Option<&str>,
    timeout: u64,
) -> Value {
    let entry = mcp_install::standby_server_entry(
        command, name, identity, gateway, to, timeout, USUAL_WAIT,
    );
    json!({"mcpServers": {"guestpass": entry}})
}

pub async fn run(args: Standby) -> Result<()> {
    ensure!(
        !(args.claude || args.cursor || args.mcp_json) || args.clients_stopped,
        "Stop all clients that write this config, then pass --clients-stopped; keep them stopped until installation finishes. Or use --print-config."
    );
    let name = args.name.trim().to_string();
    ensure!(
        !name.is_empty() && name.len() <= 80 && guestpass_manifest::is_one_line(&name),
        "--name is one line of at most 80 bytes"
    );
    ensure!(
        WAIT.contains(&args.timeout),
        "--timeout is {} to {} seconds",
        WAIT.start(),
        WAIT.end()
    );
    let to = args.to.as_deref().map(super::machine_address).transpose()?;
    // Absolute, so that the agent finds it from whatever folder it starts
    // in, and the configuration written names the same place.
    let cwd = std::env::current_dir()?;
    let ssh_agent_socket = args
        .ssh_agent_socket
        .as_deref()
        .map(|path| super::absolute_unresolved(path, &cwd));
    if args.print_config || args.claude || args.cursor || args.mcp_json {
        let identity_path = args.identity.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "--identity FILE is required when printing or installing MCP configuration (create one with `guestpass identity --out PATH`)"
            )
        })?;
        // The gateway is written only when one was named: the default
        // stays the default if it changes.
        let gateway = args
            .gateway
            .as_deref()
            .map(|given| super::request_gateway(Some(given)))
            .transpose()?;
        let identity = client::resolve_identity_path(identity_path)?;
        let entry = mcp_install::with_ssh_agent_socket(
            mcp_install::standby_server_entry(
                "guestpass",
                &name,
                &identity,
                gateway.as_deref(),
                to.as_deref(),
                args.timeout,
                USUAL_WAIT,
            ),
            ssh_agent_socket.as_deref(),
        );
        if args.claude || args.cursor || args.mcp_json {
            let home = trust::home_dir()?;
            let cwd = std::env::current_dir()?;
            for (enabled, target) in [
                (args.claude, mcp_install::McpTarget::Claude),
                (args.cursor, mcp_install::McpTarget::Cursor),
                (args.mcp_json, mcp_install::McpTarget::ProjectMcpJson),
            ] {
                if enabled {
                    let dest = target.config_path(&home, &cwd);
                    let written =
                        mcp_install::install_mcp_server(&dest, "guestpass", entry.clone())?;
                    eprintln!(
                        "Configured {} MCP server in {} ({}).",
                        target.label(),
                        written.display(),
                        target.reload_hint()
                    );
                }
            }
        }
        if args.print_config {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"mcpServers": {"guestpass": entry}}))?
            );
        }
        return Ok(());
    }
    ensure!(
        to.is_none() || args.identity.is_some(),
        "--identity FILE is required with --to (create one with `guestpass identity --out PATH`)"
    );
    let gateway = super::request_gateway(args.gateway.as_deref())?;
    let identity = match args.identity.as_deref() {
        Some(path) => {
            let key = Arc::new(super::load_private_identity(path)?);
            let holder = public(&key.public_key()).0;
            let endpoint = network::endpoint().await?;
            eprintln!(
                "Standing by, with no access to anything. Requests are made under this key: {holder}\n{} This command serves MCP on stdin and stdout: configure it in your agent.",
                match &to {
                    Some(address) => format!(
                        "They go to the machine at {address}, whose owner is asked on their side and must keep this key."
                    ),
                    None =>
                        format!("They go through {gateway}, which passes them and their answers."),
                }
            );
            Some(ReadyIdentity {
                holder,
                key,
                endpoint,
            })
        }
        None => {
            eprintln!(
                "Standing by without an identity key (tool discovery mode). Pass --identity FILE (create one with `guestpass identity --out FILE`) before calling guestpass_request."
            );
            None
        }
    };
    let server = Server {
        name,
        gateway,
        to,
        timeout: args.timeout,
        identity,
        http: super::request_client()?,
        shared: Arc::new(Mutex::new(Shared {
            state: State::Idle,
            turn: 0,
            passes: 0,
            poller: None,
            confirming: None,
            closing: Vec::new(),
        })),
        changed: Default::default(),
        peer: Default::default(),
        watching: Default::default(),
        last_tools: Default::default(),
    };
    // Sign-ins go through whichever guestpass is in use when ssh asks.
    let socket = match &ssh_agent_socket {
        Some(path) => match super::ssh_agent::listen_at(path) {
            Ok((listener, lock)) => {
                let shared = server.shared.clone();
                let current: super::ssh_agent::Current = Arc::new(move || {
                    let shared = shared.clone();
                    Box::pin(async move {
                        match &shared.lock().await.state {
                            State::Active { remote, .. } => Some(remote.clone()),
                            _ => None,
                        }
                    })
                });
                eprintln!(
                    "SSH sign-ins: {} serves ssh and git, through the guestpass in use.",
                    path.display()
                );
                Some((
                    tokio::spawn(super::ssh_agent::serve_socket(listener, current)),
                    lock,
                ))
            }
            // Asked for and not had, such as when another agent's
            // standby serves it: ssh there would go through that agent's
            // guestpass, so this one does not start.
            Err(error) => {
                if let Some(id) = &server.identity {
                    id.endpoint.close().await;
                }
                return Err(error.context(
                    "the SSH sign-in socket asked for with --ssh-agent-socket cannot be served: only one agent in this box can use it at a time",
                ));
            }
        },
        None => None,
    };
    // The agent's client may end this process with a signal instead of
    // closing its input: either way, and when serving fails, nothing is
    // left open at the gateway or in use on an owner's machine.
    let mut stopped = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let served = async {
        server
            .clone()
            .serve(rmcp::transport::stdio())
            .await?
            .waiting()
            .await?;
        anyhow::Ok(())
    };
    let outcome = tokio::select! {
        served = served => served,
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = stopped.recv() => Ok(()),
    };
    // The socket is removed while its lock is still held.
    if let Some((serving, lock)) = socket {
        serving.abort();
        if let Some(path) = &ssh_agent_socket {
            let _ = std::fs::remove_file(path);
        }
        drop(lock);
    }
    server.leave().await;
    if let Some(id) = &server.identity {
        id.endpoint.close().await;
    }
    outcome
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_tool_list_is_one_a_current_client_takes() {
        // The list as the SDK's own result carries `resultType`; one read
        // from plain JSON does not, and such a client then shows no tools.
        let list = client::tool_list_of(own_tools(false)).unwrap();
        let sent = serde_json::to_value(&list).unwrap();
        assert!(sent.get("resultType").is_some(), "{sent}");
        let names: Vec<&str> = sent["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        let call = &sent["tools"][2]["annotations"];
        assert_eq!(call["destructiveHint"], true);
        assert_eq!(call["openWorldHint"], true);
        assert_eq!(
            names,
            ["guestpass_request", "guestpass_session", "guestpass_call"]
        );
        // Asking a machine at its address makes no link, and says so.
        let at = own_tools(true);
        assert!(at[0]["description"].as_str().unwrap().contains("no link"));
        // With a link, the call returns it at once: waiting in the call
        // would keep the link from the one who has to pass it on.
        let with_link = own_tools(false);
        assert!(
            with_link[0]["description"]
                .as_str()
                .unwrap()
                .contains("Returns a link at once")
        );
    }

    /// A tool or an item belongs to one guestpass. What an agent kept
    /// from an earlier one has another name, and is not used on the next.
    #[test]
    fn a_tool_is_named_for_its_guestpass() {
        assert_eq!(tool_name(3, "gp1_read_file"), "p3_gp1_read_file");
        assert_eq!(named_for("p3_gp1_read_file"), Some((3, "gp1_read_file")));
        assert_eq!(named_for("p12_gp7_run"), Some((12, "gp7_run")));
        for other in [
            "gp1_read_file",
            "p_gp1_read_file",
            "px_gp1_read_file",
            "p3_guestpass_done",
            "p3",
            "guestpass_call",
        ] {
            assert_eq!(named_for(other), None, "{other}");
        }
        // Only the items' own tools are listed for a guestpass: this
        // server's ways to call by number, to say where things stand and
        // to end a guestpass are there once, under their own names.
        assert!(pass_tools(2, None).is_empty());
        let own: Vec<String> = own_tools(false)
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_string())
            .collect();
        assert!(!own.iter().any(|name| name == "guestpass_done"));
        // Calling an item by number names the guestpass too.
        let call = &own_tools(false)[2];
        assert_eq!(call["inputSchema"]["required"], json!(["pass", "item"]));
    }

    #[test]
    fn what_an_agent_gives_is_checked() {
        assert_eq!(want(&json!({})).unwrap(), None);
        assert_eq!(want(&json!({"want": "  "})).unwrap(), None);
        assert_eq!(
            want(&json!({"want": " the build log "}))
                .unwrap()
                .as_deref(),
            Some("the build log")
        );
        assert!(want(&json!({"want": 3})).is_err());
        assert!(want(&json!({"want": "two\nlines"})).is_err());
        assert!(want(&json!({"want": "x".repeat(121)})).is_err());

        assert_eq!(seconds(&json!({}), 30, 900).unwrap(), 900);
        assert_eq!(seconds(&json!({}), 30, 5).unwrap(), 30);
        assert_eq!(
            seconds(&json!({"timeout_seconds": 45}), 30, 900).unwrap(),
            45
        );
        assert!(seconds(&json!({"timeout_seconds": 29}), 30, 900).is_err());
        assert!(seconds(&json!({"timeout_seconds": 3601}), 1, 900).is_err());
        assert!(seconds(&json!({"timeout_seconds": "soon"}), 1, 900).is_err());
    }

    #[test]
    fn the_configuration_starts_this_server_as_it_was_set_up() {
        let key = std::path::Path::new("/home/a/agent.key");
        let made = config("guestpass", "vps agent", key, None, None, USUAL_WAIT);
        assert_eq!(
            made["mcpServers"]["guestpass"]["args"],
            json!([
                "standby",
                "--name",
                "vps agent",
                "--identity",
                "/home/a/agent.key"
            ])
        );
        let args = |made: &Value| -> Vec<String> {
            made["mcpServers"]["guestpass"]["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|arg| arg.as_str().unwrap().to_string())
                .collect()
        };
        let made = config(
            "guestpass",
            "vps agent",
            key,
            Some("https://guest.example"),
            None,
            USUAL_WAIT,
        );
        assert!(args(&made).ends_with(&["--via".into(), "https://guest.example".into()]));
        // Set up for one machine, it asks that machine and no gateway.
        let made = config(
            "guestpass",
            "vps agent",
            key,
            None,
            Some("the-address"),
            USUAL_WAIT,
        );
        assert!(args(&made).ends_with(&["--to".into(), "the-address".into()]));
        // A wait that is not the usual one is kept.
        let made = config("guestpass", "vps agent", key, None, None, 60);
        assert!(args(&made).ends_with(&["--timeout".into(), "60".into()]));
        let made = config("guestpass", "vps agent", key, None, Some("the-address"), 60);
        let all = args(&made);
        assert!(all.contains(&"--to".to_string()));
        assert!(all.ends_with(&["--timeout".into(), "60".into()]));
    }

    #[test]
    fn standby_parses_with_zero_arguments_for_tool_discovery() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            standby: Standby,
        }
        let parsed = Wrapper::try_parse_from(["standby"]).unwrap().standby;
        assert_eq!(parsed.name, "agent");
        assert!(parsed.identity.is_none());
        assert!(parsed.to.is_none());
    }

    #[tokio::test]
    async fn unconfigured_standby_refuses_requests_and_config_writes() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            standby: Standby,
        }

        let print_args = Wrapper::try_parse_from(["standby", "--print-config"])
            .unwrap()
            .standby;
        let err = run(print_args).await.unwrap_err().to_string();
        assert!(err.contains("--identity"), "{err}");

        let direct_args = Wrapper::try_parse_from([
            "standby",
            "--to",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .unwrap()
        .standby;
        let err = run(direct_args).await.unwrap_err().to_string();
        assert!(err.contains("--identity"), "{err}");

        let server = Server {
            name: "agent".into(),
            gateway: "https://guest.tenuo.ai".into(),
            to: None,
            timeout: USUAL_WAIT,
            identity: None,
            http: super::super::request_client().unwrap(),
            shared: Arc::new(Mutex::new(Shared {
                state: State::Idle,
                turn: 0,
                passes: 0,
                poller: None,
                confirming: None,
                closing: Vec::new(),
            })),
            changed: Default::default(),
            peer: Default::default(),
            watching: Default::default(),
            last_tools: Default::default(),
        };

        let status = server.session(&json!({"action": "status"})).await.unwrap();
        assert_eq!(status["state"], "unconfigured");
        assert!(status["your_key"].is_null());

        let err = server
            .request(&json!({"want": "build log"}))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("--identity"), "{err}");
        assert!(matches!(server.shared.lock().await.state, State::Idle));

        let disc = server
            .session(&json!({"action": "disconnect"}))
            .await
            .unwrap();
        assert_eq!(disc["state"], "unconfigured");
    }
}

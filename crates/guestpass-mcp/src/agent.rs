//! Runs the bot's agent with no local tools and a scrubbed environment
//! (spec §10.4).
//!
//! The shim keeps the identity token and the session; the agent is a child
//! process that gets only `PATH`, an empty home and working directory, and
//! the variables it is explicitly given. Its only route to the sharer is
//! the guestpass MCP server, reached through a Unix socket that accepts
//! only the agent's user. Its final answer, on stdout, is the draft
//! diagnosis.
//!
//! With an [`Isolation`] (Linux, passwordless `sudo`), the agent runs as
//! its own unprivileged user, with no new privileges, in its own
//! namespaces:
//! - network: loopback only. One port on it leads to the model proxy over
//!   a Unix socket; there is no DNS and no route out.
//! - mount: `/run` and `/home` are empty, hiding the system bus, the DNS
//!   resolver's sockets, the Docker socket and the runner's files.
//! - process and IPC: it sees only its own processes and IPC objects;
//!   `/dev/shm` and `/var/tmp` are its own.
//! - system calls: no new user namespaces, no tracing, io_uring, keyrings,
//!   BPF or perf events (`guestpass_sandbox::restrict_agent`).
//!
//! So it cannot read this process's environment or memory, where the model
//! key and the Actions tokens are, and it can send what it learns nowhere
//! but the model provider, through the proxy.

use guestpass_session::ShimSession;
use rand::RngCore;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// An argument of the agent command that is replaced by the path of an MCP
/// config naming the guestpass server.
pub const MCP_CONFIG_ARG: &str = "{mcp-config}";

/// The MCP server's name in that config.
pub const SERVER_NAME: &str = "guestpass";

/// The error when the sharer leaves while the agent runs.
pub const SESSION_ENDED: &str = "the sharer ended the session while the agent was running";

/// Most bytes of draft read from the agent.
pub const MAX_DRAFT_BYTES: usize = 64 << 10;

pub struct AgentSpec {
    /// The agent command and its arguments.
    pub argv: Vec<String>,
    /// The command the agent runs to reach the server, such as
    /// `guestpass __mcp-relay`; the socket path is appended.
    pub relay: Vec<String>,
    /// Variables the agent gets besides `PATH` and `HOME`.
    pub env: Vec<(String, String)>,
    /// Written to the agent's stdin.
    pub prompt: String,
    pub timeout: Duration,
    /// Isolate the agent (Linux only).
    pub isolation: Option<Isolation>,
}

/// How to isolate the agent.
#[derive(Debug, Clone)]
pub struct Isolation {
    /// An unprivileged user to run it as.
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    /// The port inside its network namespace that leads to `model_socket`.
    pub model_port: u16,
    /// The model proxy's Unix socket.
    pub model_socket: PathBuf,
}

/// The hidden command, run as the agent's user inside its namespaces, that
/// relays `127.0.0.1:<port>` to the model proxy's socket and then runs the
/// agent: `guestpass __agent-net <port> <socket> -- <agent...>`.
pub const AGENT_NET: &str = "__agent-net";

/// Sets up the namespaces as root, then becomes the agent's user:
/// `sh -c SCRIPT sh <uid> <gid> <dir> <env...> <command...>`.
const ISOLATE: &str = r#"set -e
uid=$1; gid=$2; dir=$3; work=$4; model_dir=$5; shift 5
ip link set lo up
mount -t tmpfs -o mode=0755 tmpfs /run
# Keep only this session's work and model sockets across the private /tmp.
mkdir /run/guestpass-work /run/guestpass-model
mount --bind "$dir" /run/guestpass-work
mount --bind "$model_dir" /run/guestpass-model
mount -t tmpfs -o mode=1777 tmpfs /tmp
mkdir -p "$dir" "$model_dir"
mount --bind /run/guestpass-work "$dir"
mount --bind /run/guestpass-model "$model_dir"
umount /run/guestpass-work /run/guestpass-model
rmdir /run/guestpass-work /run/guestpass-model
mount -t tmpfs -o mode=0755 tmpfs /home
mount -t tmpfs -o mode=1777 tmpfs /dev/shm
mount -t tmpfs -o mode=1777 tmpfs /var/tmp
exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs -- /usr/bin/env -i -C "$work" "$@""#;

/// The command that runs `argv` isolated, in `work`, with only `env`.
/// `relay` is the guestpass binary the agent's user can run.
pub fn isolated(
    iso: &Isolation,
    relay: &Path,
    work: &Path,
    env: &[(String, String)],
    argv: &[String],
) -> tokio::process::Command {
    let mut c = tokio::process::Command::new("sudo");
    c.args([
        "-n",
        "unshare",
        "--net",
        "--mount",
        "--propagation",
        "private",
        "--ipc",
        "--pid",
        "--fork",
        "--mount-proc",
        "--",
        "/bin/sh",
        "-c",
        ISOLATE,
        "sh",
    ])
    .arg(iso.uid.to_string())
    .arg(iso.gid.to_string())
    .arg(relay.parent().unwrap_or(work))
    .arg(work)
    .arg(
        iso.model_socket
            .parent()
            .unwrap_or(Path::new("/nonexistent")),
    )
    .args(env.iter().map(|(k, v)| format!("{k}={v}")))
    .arg(relay)
    .arg(AGENT_NET)
    .arg(iso.model_port.to_string())
    .arg(&iso.model_socket)
    .arg("--")
    .args(argv)
    .env_clear()
    .env("PATH", std::env::var_os("PATH").unwrap_or_default());
    c
}

/// Runs `sudo -n <args>`, failing with its stderr.
pub fn sudo(args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new("sudo")
        .arg("-n")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("could not run sudo: {e}"))?;
    match out.status.success() {
        true => Ok(()),
        false => Err(format!(
            "`sudo {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )),
    }
}

/// Both local services authenticate the session's unique OS account.
pub fn is_agent_peer(stream: &UnixStream, uid: u32) -> bool {
    stream.peer_cred().is_ok_and(|c| c.uid() == uid)
}

/// Runs the agent to completion and returns its draft.
pub async fn run_agent(session: Arc<ShimSession>, spec: AgentSpec) -> Result<String, String> {
    let dir = WorkDir::create(spec.isolation.as_ref().map(|i| i.user.clone()))
        .map_err(|e| format!("could not create a work directory: {e}"))?;
    let result = run_in(&dir.path, session, spec).await;
    drop(dir);
    result
}

async fn run_in(dir: &Path, session: Arc<ShimSession>, spec: AgentSpec) -> Result<String, String> {
    let io = |what: &str| {
        let what = what.to_string();
        move |e: std::io::Error| format!("{what}: {e}")
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (home, work) = (dir.join("home"), dir.join("work"));
    for path in [&home, &work] {
        match &spec.isolation {
            Some(iso) => sudo(&[
                "install",
                "-d",
                "-o",
                &iso.user,
                "-g",
                &iso.gid.to_string(),
                "-m",
                "0700",
                &path.to_string_lossy(),
            ])?,
            None => std::fs::create_dir(path).map_err(io("directory"))?,
        }
    }

    let socket = dir.join("mcp.sock");
    let listener = UnixListener::bind(&socket).map_err(io("socket"))?;
    // Only the agent's user may connect: the socket is open to every user
    // when the agent runs as another one, and each peer is checked.
    let allowed = match &spec.isolation {
        Some(iso) => {
            std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666))
                .map_err(io("socket"))?;
            iso.uid
        }
        None => std::fs::metadata(&socket).map_err(io("socket"))?.uid(),
    };

    let (program, relay_args) = spec.relay.split_first().ok_or("no relay command")?;
    // The agent's user may not be able to open this user's home, where the
    // Action keeps the binary, so it gets its own copy.
    let program = match &spec.isolation {
        Some(_) => copy_binary(Path::new(program), dir)
            .map_err(io("relay"))?
            .to_string_lossy()
            .into_owned(),
        None => program.clone(),
    };
    let mut args: Vec<String> = relay_args.to_vec();
    args.push(socket.to_string_lossy().into_owned());
    let config = json!({
        "mcpServers": { SERVER_NAME: { "type": "stdio", "command": program, "args": args } }
    });
    let config_path = dir.join("mcp.json");
    std::fs::write(&config_path, config.to_string()).map_err(io("MCP config"))?;
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o644))
        .map_err(io("MCP config"))?;

    let (agent, agent_args) = spec.argv.split_first().ok_or("no agent command")?;
    // The triage action downloads the standalone agent into host /tmp.
    // Stage that executable beside the relay before hiding host temporary files.
    let staged_agent = dir.join("agent");
    let agent = if spec.isolation.is_some() && Path::new(agent).starts_with("/tmp") {
        std::fs::create_dir(&staged_agent).map_err(io("agent directory"))?;
        copy_binary(Path::new(agent), &staged_agent)
            .map_err(io("agent executable"))?
            .to_string_lossy()
            .into_owned()
    } else {
        agent.clone()
    };
    let agent_args: Vec<String> = agent_args
        .iter()
        .map(|a| match a.as_str() {
            MCP_CONFIG_ARG => config_path.to_string_lossy().into_owned(),
            _ => a.clone(),
        })
        .collect();
    let path = std::env::var("PATH").unwrap_or_default();
    let mut command = match &spec.isolation {
        Some(iso) => {
            let mut env = vec![
                ("PATH".to_string(), path.clone()),
                ("HOME".to_string(), home.to_string_lossy().into_owned()),
            ];
            env.extend(spec.env.iter().cloned());
            let mut argv = vec![agent.clone()];
            argv.extend(agent_args.iter().cloned());
            isolated(iso, Path::new(&program), &work, &env, &argv)
        }
        None => {
            let mut c = tokio::process::Command::new(&agent);
            c.args(&agent_args)
                .env_clear()
                .env("PATH", &path)
                .env("HOME", &home)
                .envs(spec.env)
                .current_dir(&work);
            c
        }
    };
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // Never to the job log: that would be a way out that skips the
        // reporter's review. Read, counted and dropped.
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|e| format!("could not start {agent}: {e}"))?;

    // Start serving only after all fallible setup and process creation.
    let served = session.clone();
    let accept = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if !is_agent_peer(&stream, allowed) {
                continue;
            }
            let session = served.clone();
            tokio::spawn(async move {
                let _ = crate::serve_shared(session, stream.into_split()).await;
            });
        }
    });

    let stderr = child.stderr.take().map(|mut err| {
        tokio::spawn(async move {
            let mut sink = tokio::io::sink();
            tokio::io::copy(&mut err, &mut sink).await.unwrap_or(0)
        })
    });
    let run = async {
        if let Some(mut stdin) = child.stdin.take() {
            // An agent that exits without reading its prompt is judged by
            // its exit status, not by the broken pipe.
            match stdin.write_all(spec.prompt.as_bytes()).await {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
                    return Err(io("prompt")(e));
                }
                _ => {}
            }
        }
        let mut draft = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            stdout
                .take(MAX_DRAFT_BYTES as u64 + 1)
                .read_to_end(&mut draft)
                .await
                .map_err(io("agent output"))?;
        }
        if draft.len() > MAX_DRAFT_BYTES {
            // `sudo` runs as root, so the agent's user is what to stop.
            match &spec.isolation {
                Some(iso) => {
                    let _ = sudo(&["pkill", "-KILL", "-u", &iso.user]);
                }
                None => {
                    let _ = child.start_kill();
                }
            }
        }
        let status = child.wait().await.map_err(io("agent"))?;
        Ok::<_, String>((status, draft))
    };
    // The agent stops when the sharer leaves: its tools could only fail.
    let result = tokio::select! {
        result = tokio::time::timeout(spec.timeout, run) => {
            result.map_err(|_| "the agent ran out of time".to_string())
        }
        () = session.ended() => Err(SESSION_ENDED.to_string()),
    };
    accept.abort();
    // On a timeout or the sharer leaving, the agent is still running: stop
    // it now, so its stderr closes, rather than when this returns.
    if result.is_err() {
        match &spec.isolation {
            Some(iso) => {
                let _ = sudo(&["pkill", "-KILL", "-u", &iso.user]);
            }
            None => {
                let _ = child.start_kill();
            }
        }
    }
    if let Some(stderr) = stderr {
        // The agent has exited or been stopped, so its stderr has closed.
        if let Ok(Ok(bytes)) = tokio::time::timeout(Duration::from_secs(5), stderr).await
            && bytes > 0
        {
            eprintln!("The agent wrote {bytes} bytes of diagnostics, not shown.");
        }
    }
    let (status, draft) = result??;
    if !status.success() {
        return Err(format!("the agent failed ({status})"));
    }
    if draft.len() > MAX_DRAFT_BYTES {
        return Err("the agent's diagnosis is too long".into());
    }
    let draft = String::from_utf8(draft).map_err(|_| "the agent's diagnosis is not UTF-8")?;
    let draft = draft.trim();
    if draft.is_empty() {
        return Err("the agent wrote no diagnosis".into());
    }
    Ok(draft.to_string())
}

/// The agent's directory, removed on drop. Only this user can open it,
/// unless the agent runs as another user: then others may pass through it
/// (not list it) to the agent's own home and working directory.
pub struct WorkDir {
    pub path: PathBuf,
    user: Option<String>,
}

impl WorkDir {
    /// `user`: the agent's user, when it is isolated.
    pub fn create(user: Option<String>) -> std::io::Result<WorkDir> {
        use std::os::unix::fs::DirBuilderExt;
        let mut name = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut name);
        let name: String = name.iter().map(|b| format!("{b:02x}")).collect();
        // Short, so the socket path stays under the platform's limit. Not
        // under this user's home, which another user may not enter.
        let base = match user {
            Some(_) => PathBuf::from("/tmp"),
            None => std::env::temp_dir(),
        };
        let path = base.join(format!("gp-{name}"));
        let mode = if user.is_some() { 0o711 } else { 0o700 };
        std::fs::DirBuilder::new().mode(mode).create(&path)?;
        Ok(WorkDir { path, user })
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if let Some(user) = &self.user {
            // Whatever the agent started ends with it; `sudo` then exits.
            // Checked, since a process can fork between scan and kill.
            for _ in 0..20 {
                let _ = sudo(&["pkill", "-KILL", "-u", user]);
                if sudo(&["pgrep", "-u", user]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = sudo(&["rm", "-rf", "--", &self.path.to_string_lossy()]);
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A copy of `binary` in `dir` that any user can run: the agent's user may
/// not be able to open this user's home, where the Action keeps it.
pub fn copy_binary(binary: &Path, dir: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let copy = dir.join("guestpass");
    if !copy.exists() {
        std::fs::copy(binary, &copy)?;
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(copy)
}

/// Connects stdin and stdout to the server's socket: the command an agent
/// runs as its guestpass MCP server.
pub async fn relay(socket: &Path) -> std::io::Result<()> {
    let mut stream = UnixStream::connect(socket).await?;
    let mut stdio = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    tokio::io::copy_bidirectional(&mut stream, &mut stdio).await?;
    Ok(())
}

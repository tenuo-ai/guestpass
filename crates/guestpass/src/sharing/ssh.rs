//! Named commands on the owner's servers, run with the owner's own OpenSSH
//! client. No shell, no forwarding, and no host, command or argument the
//! guest chooses beyond the bounded values the owner listed.
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use rmcp::{ServerHandler, ServiceExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{io::AsyncReadExt, sync::Semaphore};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
pub(super) const MAX_SERVERS: usize = 8;
const MAX_NAMES: usize = 32;
const MAX_OUTPUT: usize = 64 * 1024;
const DEFAULT_LINES: u64 = 200;
const MAX_LINES: u64 = 2000;

#[derive(Args)]
pub struct SshTools {
    /// Owner-written configuration: the servers and the commands each offers.
    #[arg(long)]
    config: PathBuf,
    /// Seconds one command may run, connection included.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout_seconds: u64,
    /// The OpenSSH client to run. Tests point this at a stand-in.
    #[arg(long, default_value = "ssh", hide = true)]
    ssh_program: PathBuf,
}

/// A command the owner can offer. Each runs a fixed command line on the
/// server; the only variable parts are a unit or container name from the
/// owner's list and a bounded line count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Status,
    Processes,
    Logs,
    ServiceStatus,
    ContainerLogs,
    Restart,
    ContainerRestart,
    Reboot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Name {
    Unit,
    Container,
}

impl Command {
    pub const ALL: [Command; 8] = [
        Command::Status,
        Command::Processes,
        Command::Logs,
        Command::ServiceStatus,
        Command::ContainerLogs,
        Command::Restart,
        Command::ContainerRestart,
        Command::Reboot,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Command::Status => "status",
            Command::Processes => "processes",
            Command::Logs => "logs",
            Command::ServiceStatus => "service_status",
            Command::ContainerLogs => "container_logs",
            Command::Restart => "restart",
            Command::ContainerRestart => "container_restart",
            Command::Reboot => "reboot",
        }
    }

    pub fn parse(id: &str) -> Option<Command> {
        Command::ALL.into_iter().find(|c| c.id() == id)
    }

    /// Commands that change the server. Recipes always put these under
    /// "ask", so each call waits for the owner.
    pub fn changes_server(self) -> bool {
        matches!(
            self,
            Command::Restart | Command::ContainerRestart | Command::Reboot
        )
    }

    fn name(self) -> Option<Name> {
        match self {
            Command::Logs | Command::ServiceStatus | Command::Restart => Some(Name::Unit),
            Command::ContainerLogs | Command::ContainerRestart => Some(Name::Container),
            _ => None,
        }
    }

    pub fn needs_units(self) -> bool {
        self.name() == Some(Name::Unit)
    }

    pub fn needs_containers(self) -> bool {
        self.name() == Some(Name::Container)
    }

    fn takes_lines(self) -> bool {
        matches!(self, Command::Logs | Command::ContainerLogs)
    }

    /// What the command runs, as the owner and the agent read it.
    pub fn shown(self) -> &'static str {
        match self {
            Command::Status => "uptime; df -h; free -m",
            Command::Processes => "ps aux --sort=-%cpu | head -n 51",
            Command::Logs => "journalctl -u UNIT -n LINES --no-pager",
            Command::ServiceStatus => "systemctl status UNIT --no-pager",
            Command::ContainerLogs => "docker logs --tail LINES CONTAINER",
            Command::Restart => "sudo -n systemctl restart UNIT",
            Command::ContainerRestart => "docker restart CONTAINER",
            Command::Reboot => "sudo -n systemctl reboot",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub servers: BTreeMap<String, Server>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// What `ssh` connects to: a `Host` alias from `~/.ssh/config`, a
    /// hostname, or `user@host`. The owner's SSH configuration applies.
    pub host: String,
    pub commands: Vec<Command>,
    /// systemd units that `logs`, `service_status` and `restart` may name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<String>,
    /// Docker containers that `container_logs` and `container_restart` may name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<String>,
}

/// A server's name in tool names: `web1` gives `web1_logs`.
pub fn server_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// An `ssh` destination. Never starts with `-`, so it cannot be read as an
/// option, and holds nothing a shell or `ssh` treats specially.
pub fn host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host.as_bytes()[0].is_ascii_alphanumeric()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@:".contains(&b))
}

/// A unit or container name. Letters, digits and `@._:-` only, starting
/// with a letter or digit: no quotes, spaces, `$`, backslashes or other
/// characters any login shell (sh, bash, zsh, fish) gives meaning to, so a
/// listed name reaches the command as one literal word.
pub fn word_ok(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 128
        && word.as_bytes()[0].is_ascii_alphanumeric()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._:-".contains(&b))
}

/// One POSIX shell word. Values are already limited by [`word_ok`]; quoting
/// is a second wall, not the only one.
fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.servers.is_empty() && self.servers.len() <= MAX_SERVERS,
            "configure 1..{MAX_SERVERS} servers"
        );
        for (name, server) in &self.servers {
            ensure!(
                server_name_ok(name),
                "server name \"{name}\" must be 1..32 lowercase letters, digits or '-'"
            );
            ensure!(
                host_ok(&server.host),
                "server {name}: host must be an ssh alias, hostname or user@host"
            );
            ensure!(
                !server.commands.is_empty(),
                "server {name}: offer at least one command"
            );
            let mut seen = server.commands.clone();
            seen.sort();
            seen.dedup();
            ensure!(
                seen.len() == server.commands.len(),
                "server {name}: a command is listed twice"
            );
            for (list, what) in [(&server.units, "unit"), (&server.containers, "container")] {
                ensure!(
                    list.len() <= MAX_NAMES,
                    "server {name}: at most {MAX_NAMES} {what}s"
                );
                for word in list {
                    ensure!(
                        word_ok(word),
                        "server {name}: {what} \"{word}\" may hold only letters, digits and @._:- and must start with a letter or digit"
                    );
                }
            }
            if server.commands.iter().any(|c| c.needs_units()) {
                ensure!(
                    !server.units.is_empty(),
                    "server {name}: logs, service_status and restart need at least one unit"
                );
            }
            if server.commands.iter().any(|c| c.needs_containers()) {
                ensure!(
                    !server.containers.is_empty(),
                    "server {name}: container_logs and container_restart need at least one container"
                );
            }
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Config> {
        use std::os::unix::fs::MetadataExt;
        let meta =
            std::fs::symlink_metadata(path).with_context(|| format!("{}", path.display()))?;
        ensure!(
            meta.is_file() && meta.len() <= MAX_CONFIG_BYTES && meta.mode() & 0o022 == 0,
            "{} must be a regular file no larger than 64 KiB that only its owner can change",
            path.display()
        );
        let config: Config = serde_json::from_slice(&std::fs::read(path)?).with_context(|| {
            format!("{} is not a valid ssh-tools configuration", path.display())
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Tool names, as `upstreams` lists them under "ask".
    pub fn changing_tools(&self) -> Vec<String> {
        self.servers
            .iter()
            .flat_map(|(name, server)| {
                server
                    .commands
                    .iter()
                    .filter(|c| c.changes_server())
                    .map(move |c| tool_name(name, *c))
            })
            .collect()
    }
}

pub fn tool_name(server: &str, command: Command) -> String {
    format!("{server}_{}", command.id())
}

/// The command line the server runs, built from fixed text and checked
/// values only.
fn remote_command(command: Command, name: Option<&str>, lines: u64) -> String {
    let word = || quote(name.unwrap_or_default());
    match command {
        Command::Status => "uptime; df -h; free -m".into(),
        Command::Processes => "ps aux --sort=-%cpu | head -n 51".into(),
        Command::Logs => format!("journalctl -u {} -n {lines} --no-pager", word()),
        Command::ServiceStatus => format!("systemctl status {} --no-pager", word()),
        Command::ContainerLogs => format!("docker logs --tail {lines} {}", word()),
        Command::Restart => format!("sudo -n systemctl restart {}", word()),
        Command::ContainerRestart => format!("docker restart {}", word()),
        Command::Reboot => "sudo -n systemctl reboot".into(),
    }
}

/// The `ssh` arguments. Options are fixed here, after the owner's
/// configuration is read, so a session can never forward the agent, ports,
/// X11 or a terminal, or connect to a host whose key is not already known.
fn ssh_args(host: &str, remote: &str) -> Vec<String> {
    let mut args = vec!["-T".to_string()];
    for option in [
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "ForwardAgent=no",
        "ForwardX11=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "RequestTTY=no",
        "ConnectTimeout=15",
        "LogLevel=ERROR",
    ] {
        args.push("-o".into());
        args.push(option.into());
    }
    args.push("--".into());
    args.push(host.into());
    args.push(remote.into());
    args
}

struct Connector {
    config: Config,
    ssh: PathBuf,
    timeout: Duration,
    capacity: Arc<Semaphore>,
}

impl Connector {
    fn definitions(&self) -> Vec<Value> {
        let mut tools = vec![];
        for (name, server) in &self.config.servers {
            for &command in &server.commands {
                let mut properties = serde_json::Map::new();
                let mut required = vec![];
                match command.name() {
                    Some(Name::Unit) => {
                        properties.insert(
                            "unit".into(),
                            json!({"type":"string","enum":server.units,"description":"The systemd unit."}),
                        );
                        required.push("unit");
                    }
                    Some(Name::Container) => {
                        properties.insert(
                            "container".into(),
                            json!({"type":"string","enum":server.containers,"description":"The Docker container."}),
                        );
                        required.push("container");
                    }
                    None => {}
                }
                if command.takes_lines() {
                    properties.insert(
                        "lines".into(),
                        json!({"type":"integer","minimum":1,"maximum":MAX_LINES,"default":DEFAULT_LINES}),
                    );
                }
                tools.push(json!({
                    "name": tool_name(name, command),
                    "description": format!("Run `{}` on the server {name}, over SSH, with bounded output.", command.shown()),
                    "inputSchema": {"type":"object","properties":properties,"required":required,"additionalProperties":false},
                    "annotations": {
                        "readOnlyHint": !command.changes_server(),
                        "destructiveHint": command.changes_server(),
                        "openWorldHint": false,
                    },
                }));
            }
        }
        tools
    }

    fn find(&self, tool: &str) -> Option<(&str, &Server, Command)> {
        self.config.servers.iter().find_map(|(name, server)| {
            server
                .commands
                .iter()
                .find(|c| tool_name(name, **c) == tool)
                .map(|c| (name.as_str(), server, *c))
        })
    }

    /// Checks a call against the tool's bounds and returns the server and the
    /// command line it would run.
    fn plan(&self, tool: &str, arguments: &Value) -> Result<(String, Command, Value, String)> {
        let (name, server, command) = self.find(tool).context("unknown server command")?;
        let args = arguments.as_object().context("expected tool arguments")?;
        let mut allowed = vec![];
        let mut shown = json!({"server": name, "command": command.id()});
        let word = match command.name() {
            Some(kind) => {
                let (key, list) = match kind {
                    Name::Unit => ("unit", &server.units),
                    Name::Container => ("container", &server.containers),
                };
                allowed.push(key);
                let value = args
                    .get(key)
                    .and_then(Value::as_str)
                    .with_context(|| format!("{key} is required"))?;
                ensure!(
                    list.iter().any(|listed| listed == value),
                    "{key} must be one of: {}",
                    list.join(", ")
                );
                shown[key] = json!(value);
                Some(value)
            }
            None => None,
        };
        let mut lines = DEFAULT_LINES;
        if command.takes_lines() {
            allowed.push("lines");
            if let Some(value) = args.get("lines") {
                lines = value.as_u64().context("lines must be an integer")?;
                ensure!(
                    (1..=MAX_LINES).contains(&lines),
                    "lines must be between 1 and {MAX_LINES}"
                );
            }
            shown["lines"] = json!(lines);
        }
        ensure!(
            args.keys().all(|key| allowed.contains(&key.as_str())),
            "unexpected argument; this command takes {}",
            if allowed.is_empty() {
                "no arguments".to_string()
            } else {
                allowed.join(", ")
            }
        );
        if let Some(word) = word {
            // Checked when the configuration was loaded; checked again here
            // because this is what reaches a shell.
            ensure!(word_ok(word), "invalid name");
        }
        Ok((
            server.host.clone(),
            command,
            shown,
            remote_command(command, word, lines),
        ))
    }

    async fn invoke(&self, tool: &str, arguments: Value) -> Result<Value> {
        let (host, _command, mut shown, remote) = self.plan(tool, &arguments)?;
        let _permit = self
            .capacity
            .try_acquire()
            .context("two server commands are already running; retry when one finishes")?;
        let server = shown["server"].as_str().unwrap_or_default().to_string();
        let argv = ssh_args(&host, &remote);
        let run = run_ssh(&self.ssh, &argv);
        let output = tokio::time::timeout(self.timeout, run)
            .await
            .map_err(|_| anyhow::anyhow!("the command on {server} did not finish in time"))??;
        if output.code == Some(255) {
            // ssh's own messages name hosts, users and keys on the owner's
            // side: they go to the owner's terminal, not to the guest.
            eprintln!(
                "ssh-tools: ssh to {host} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
            bail!("ssh could not run the command on {server}; the owner's terminal shows why");
        }
        shown["exit_code"] = json!(output.code);
        shown["stdout"] = json!(String::from_utf8_lossy(&output.stdout));
        shown["stderr"] = json!(String::from_utf8_lossy(&output.stderr));
        shown["truncated"] = json!(output.truncated);
        Ok(shown)
    }
}

struct Output {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    truncated: bool,
}

/// Keeps the first [`MAX_OUTPUT`] bytes and drains the rest, so a chatty
/// command neither fills memory nor blocks on a full pipe.
async fn bounded(
    mut reader: impl tokio::io::AsyncRead + Unpin,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Ok((kept, truncated));
        }
        let room = MAX_OUTPUT.saturating_sub(kept.len());
        kept.extend_from_slice(&chunk[..n.min(room)]);
        truncated |= n > room;
    }
}

async fn run_ssh(program: &Path, args: &[String]) -> Result<Output> {
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("could not start {}", program.display()))?;
    let stdout = child.stdout.take().context("no stdout")?;
    let stderr = child.stderr.take().context("no stderr")?;
    let (out, err, status) = tokio::join!(bounded(stdout), bounded(stderr), child.wait());
    let (stdout, out_cut) = out?;
    let (stderr, err_cut) = err?;
    Ok(Output {
        code: status?.code(),
        stdout,
        stderr,
        truncated: out_cut || err_cut,
    })
}

impl ServerHandler for Connector {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        rmcp::model::ServerConfig::new(
            rmcp::model::ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "guestpass-ssh",
            env!("CARGO_PKG_VERSION"),
        ))
    }
    async fn list_tools(
        &self,
        _: Option<rmcp::model::PaginatedRequestParams>,
        _: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        let tools = self
            .definitions()
            .into_iter()
            .map(serde_json::from_value)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| rmcp::ErrorData::internal_error("invalid tool definitions", None))?;
        Ok(rmcp::model::ListToolsResult::with_all_items(tools))
    }
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        let result = tokio::select! {
            result = self.invoke(&request.name, Value::Object(request.arguments.unwrap_or_default())) => result,
            _ = context.ct.cancelled() => Err(anyhow::anyhow!("server command cancelled")),
        };
        let result = match result {
            Ok(value) => {
                json!({"content":[{"type":"text","text":value.to_string()}],"structuredContent":value,"isError":false})
            }
            Err(error) => {
                json!({"content":[{"type":"text","text":error.to_string()}],"isError":true})
            }
        };
        super::tool_result(result)
            .map(Into::into)
            .map_err(|_| rmcp::ErrorData::internal_error("invalid tool result", None))
    }
}

pub async fn run(args: SshTools) -> Result<()> {
    let config = Config::load(&args.config)?;
    Connector {
        config,
        ssh: args.ssh_program,
        timeout: Duration::from_secs(args.timeout_seconds),
        capacity: Arc::new(Semaphore::new(2)),
    }
    .serve(rmcp::transport::stdio())
    .await?
    .waiting()
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn config() -> Config {
        serde_json::from_value(json!({"servers": {"web1": {
            "host": "deploy@web1.example.com",
            "commands": ["status", "logs", "restart", "container_logs"],
            "units": ["api.service", "getty@tty1"],
            "containers": ["app"],
        }}}))
        .unwrap()
    }

    fn connector(ssh: PathBuf) -> Connector {
        Connector {
            config: config(),
            ssh,
            timeout: Duration::from_secs(10),
            capacity: Arc::new(Semaphore::new(2)),
        }
    }

    #[test]
    fn names_that_a_shell_could_read_are_refused() {
        for good in ["api", "api.service", "getty@tty1", "a:b", "x-1_2"] {
            assert!(word_ok(good), "{good}");
        }
        for bad in [
            "", "-x", "--help", "a b", "a;b", "a'b", "a\"b", "$(id)", "`id`", "a|b", "a&b", "a\\b",
            "a\nb", "a*", "~root", "é", "a>b", "(a)", "{a,b}", "a#b",
        ] {
            assert!(!word_ok(bad), "{bad:?}");
        }
        assert!(host_ok("web1") && host_ok("deploy@10.0.0.5") && host_ok("web1.example.com"));
        for bad in ["", "-oProxyCommand=x", "a b", "a;b", "host$(id)", "[::1]"] {
            assert!(!host_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn command_lines_are_fixed_text_and_one_quoted_word() {
        assert_eq!(
            remote_command(Command::Logs, Some("api.service"), 50),
            "journalctl -u 'api.service' -n 50 --no-pager"
        );
        assert_eq!(
            remote_command(Command::Restart, Some("getty@tty1"), DEFAULT_LINES),
            "sudo -n systemctl restart 'getty@tty1'"
        );
        assert_eq!(quote("it's"), r"'it'\''s'");
        let args = ssh_args("web1", "uptime");
        let at = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(&args[at + 1..], ["web1", "uptime"]);
        for option in [
            "ForwardAgent=no",
            "ClearAllForwardings=yes",
            "StrictHostKeyChecking=yes",
            "BatchMode=yes",
            "RequestTTY=no",
            "PermitLocalCommand=no",
        ] {
            assert!(args.iter().any(|a| a == option), "{option}");
        }
    }

    #[test]
    fn configuration_is_checked() {
        config().validate().unwrap();
        let mut no_units = config();
        no_units.servers.get_mut("web1").unwrap().units.clear();
        assert!(no_units.validate().is_err());
        let mut bad_unit = config();
        bad_unit
            .servers
            .get_mut("web1")
            .unwrap()
            .units
            .push("a;b".into());
        assert!(bad_unit.validate().is_err());
        let mut twice = config();
        twice
            .servers
            .get_mut("web1")
            .unwrap()
            .commands
            .push(Command::Status);
        assert!(twice.validate().is_err());
        assert!(
            serde_json::from_value::<Config>(
                json!({"servers":{"web1":{"host":"web1","commands":["shell"]}}})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<Config>(
                json!({"servers":{"web1":{"host":"web1","commands":["status"],"port":22}}})
            )
            .is_err()
        );
        assert_eq!(config().changing_tools(), ["web1_restart"]);
    }

    #[test]
    fn tools_list_bounded_arguments_and_mark_changes() {
        let tools = connector("ssh".into()).definitions();
        let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            [
                "web1_status",
                "web1_logs",
                "web1_restart",
                "web1_container_logs"
            ]
        );
        let logs = &tools[1];
        assert_eq!(
            logs["inputSchema"]["properties"]["unit"]["enum"],
            json!(["api.service", "getty@tty1"])
        );
        assert_eq!(logs["inputSchema"]["additionalProperties"], json!(false));
        assert_eq!(tools[2]["annotations"]["destructiveHint"], json!(true));
        assert_eq!(tools[0]["annotations"]["readOnlyHint"], json!(true));
    }

    #[test]
    fn calls_outside_the_bounds_are_refused() {
        let c = connector("ssh".into());
        assert!(c.plan("web1_logs", &json!({})).is_err());
        assert!(c.plan("web1_logs", &json!({"unit": "nginx"})).is_err());
        assert!(
            c.plan("web1_logs", &json!({"unit": "api.service; id"}))
                .is_err()
        );
        assert!(
            c.plan("web1_logs", &json!({"unit": "api.service", "lines": 0}))
                .is_err()
        );
        assert!(
            c.plan("web1_logs", &json!({"unit": "api.service", "lines": 5000}))
                .is_err()
        );
        assert!(
            c.plan(
                "web1_logs",
                &json!({"unit": "api.service", "host": "other"})
            )
            .is_err()
        );
        assert!(c.plan("web1_status", &json!({"lines": 3})).is_err());
        assert!(c.plan("web1_reboot", &json!({})).is_err());
        assert!(c.plan("web2_status", &json!({})).is_err());
        let (host, _, shown, remote) = c
            .plan("web1_logs", &json!({"unit": "api.service", "lines": 20}))
            .unwrap();
        assert_eq!(host, "deploy@web1.example.com");
        assert_eq!(remote, "journalctl -u 'api.service' -n 20 --no-pager");
        assert_eq!(shown["unit"], "api.service");
    }

    fn stand_in(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("ssh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[tokio::test]
    async fn runs_ssh_with_fixed_options_and_returns_bounded_output() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = stand_in(dir.path(), r#"printf '%s\n' "$@"; echo oops >&2; exit 3"#);
        let result = connector(ssh)
            .invoke("web1_logs", json!({"unit": "api.service", "lines": 7}))
            .await
            .unwrap();
        let argv: Vec<&str> = result["stdout"].as_str().unwrap().lines().collect();
        assert_eq!(argv[0], "-T");
        assert_eq!(
            &argv[argv.len() - 3..],
            [
                "--",
                "deploy@web1.example.com",
                "journalctl -u 'api.service' -n 7 --no-pager"
            ]
        );
        assert_eq!(result["exit_code"], 3);
        assert_eq!(result["stderr"], "oops\n");
        assert_eq!(result["truncated"], false);
    }

    #[tokio::test]
    async fn long_output_is_cut_and_ssh_failures_stay_on_the_owners_side() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = stand_in(dir.path(), "head -c 200000 /dev/zero | tr '\\0' x");
        let result = connector(ssh)
            .invoke("web1_status", json!({}))
            .await
            .unwrap();
        assert_eq!(result["stdout"].as_str().unwrap().len(), MAX_OUTPUT);
        assert_eq!(result["truncated"], true);

        let dir = tempfile::tempdir().unwrap();
        let ssh = stand_in(
            dir.path(),
            "echo 'Host key verification failed for secret-host' >&2; exit 255",
        );
        let error = connector(ssh)
            .invoke("web1_status", json!({}))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("could not run"), "{error}");
        assert!(!error.contains("secret-host"), "{error}");
    }
}

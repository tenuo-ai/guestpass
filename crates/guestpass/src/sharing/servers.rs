//! Commands on servers, run with the owner's own `ssh` (spec §12).
//!
//! The owner names each command, the server it runs on and that server's
//! host key. Each becomes one remote item: the agent calls it like any
//! command item, nothing is installed on the server, and the SSH key stays
//! on this machine. See `guestpass_tools::remote` for how a call runs.

use anyhow::{Context, Result, ensure};
use guestpass_manifest::{RemoteHost, Target, parse_command_template, remote_problem};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Time a server command gets unless it says otherwise, connection included.
pub const DEFAULT_TIMEOUT_S: u32 = 60;

fn is_false(value: &bool) -> bool {
    !*value
}

/// One command on one server, as `--server-json` and presets give it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerCommand {
    /// What the agent sees after the server's name: `logs` gives `web1_logs`.
    pub name: String,
    /// A `Host` from `~/.ssh/config`, or a host name.
    pub host: String,
    /// The one key the server must present, as `known_hosts` writes it.
    pub host_key: String,
    /// The exact words run on the server, with bounded parameters such as
    /// `{unit:enum:api.service,worker.service}` or `{lines:int:1..2000}`.
    pub command: Vec<String>,
    /// Run under `sudo -n`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sudo: bool,
    /// Each call waits for the owner's answer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ask: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u32>,
}

impl ServerCommand {
    /// Reads `--server-json`.
    pub fn parse(json: &str) -> std::result::Result<Self, String> {
        let command: Self = serde_json::from_str(json).map_err(|e| {
            format!(
                "--server-json takes one object such as '{{\"name\":\"uptime\",\"host\":\"web1\",\"host_key\":\"ssh-ed25519 AAAA…\",\"command\":[\"uptime\"]}}': {e}"
            )
        })?;
        command.target().map_err(|e| e.to_string())?;
        Ok(command)
    }

    /// The item this command offers.
    pub fn target(&self) -> Result<Target> {
        let (argv, params) = parse_command_template(&self.command)
            .with_context(|| format!("server command {}", self.name))?;
        let target = Target::Remote {
            name: self.name.clone(),
            host: RemoteHost {
                alias: self.host.clone(),
                host_key: self.host_key.trim().to_string(),
            },
            argv,
            params,
            sudo: self.sudo,
            timeout_s: self.timeout_s.unwrap_or(DEFAULT_TIMEOUT_S),
        };
        if let Some(problem) = remote_problem(&target) {
            anyhow::bail!("server command {}: {problem}", self.name);
        }
        Ok(target)
    }
}

/// The settings `ssh -G` reports for `host`, read with the owner's
/// configuration at `home/.ssh/config` (or none).
fn resolved(home: &Path, host: &str) -> Result<Vec<(String, String)>> {
    let mut ssh = std::process::Command::new("ssh");
    ssh.arg("-G");
    // For the account's own home, ssh reads what it always reads, system
    // configuration included, as it does for each call. Any other home,
    // as in tests, is read on its own.
    if ssh_home().as_deref() != Some(home) {
        let config = home.join(".ssh").join("config");
        ssh.arg("-F").arg(match config.is_file() {
            true => config,
            false => "/dev/null".into(),
        });
    }
    let out = ssh
        .arg("--")
        .arg(host)
        .output()
        .context("could not run ssh: is OpenSSH installed?")?;
    ensure!(
        out.status.success(),
        "ssh cannot read the settings for {host}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect())
}

/// Preferred key types, best first. `ssh` offers the type it finds in
/// the known-hosts file it is given, so the pinned type is the one used.
const KEY_ORDER: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "ssh-rsa",
];

/// The key `known_hosts` already holds for `host`, as `type base64`.
/// The owner checked it when they first connected; nothing is fetched.
pub fn known_host_key(home: &Path, host: &str) -> Result<String> {
    known_host_keys(home, host).map(|mut keys| keys.remove(0))
}

/// The home ssh itself uses, from the known-hosts file it names when it
/// reads no configuration.
pub(super) fn ssh_home() -> Option<PathBuf> {
    static HOME: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let out = std::process::Command::new("ssh")
            .args(["-G", "-F", "/dev/null", "--", "guestpass.invalid"])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|line| {
                let files = line.strip_prefix("userknownhostsfile ")?;
                let first = files.split_whitespace().next()?;
                Some(PathBuf::from(first.strip_suffix("/.ssh/known_hosts")?))
            })
    })
    .clone()
}

/// Every key `known_hosts` holds for `host`, the preferred type first,
/// leaving out any key marked `@revoked` in a known-hosts file. An error
/// when there is none.
pub fn known_host_keys(home: &Path, host: &str) -> Result<Vec<String>> {
    ensure!(
        guestpass_manifest::remote_alias_ok(host),
        "\"{host}\" is not a host name or a Host from ~/.ssh/config (set the user in ~/.ssh/config, not as user@host)"
    );
    let settings = resolved(home, host)?;
    let get = |key: &str| {
        settings
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    // As ssh looks a host up: a HostKeyAlias as it is, and otherwise the
    // host name, with the port when it is not 22.
    let lookup = match get("hostkeyalias") {
        Some(alias) => alias,
        None => {
            let name = get("hostname").unwrap_or_else(|| host.to_string());
            match get("port").as_deref() {
                None | Some("22") => name,
                Some(port) => format!("[{name}]:{port}"),
            }
        }
    };
    let files = |key: &str| -> Vec<String> {
        get(key)
            .map(|v| v.split_whitespace().map(String::from).collect())
            .unwrap_or_default()
    };
    // Every file ssh trusts a key from, the system's included.
    let mut found = Vec::new();
    let mut revoked = Vec::new();
    for file in files("userknownhostsfile")
        .iter()
        .chain(files("globalknownhostsfile").iter())
    {
        if !Path::new(file).is_file() {
            continue;
        }
        let out = std::process::Command::new("ssh-keygen")
            .args(["-F", &lookup, "-f", file])
            .output()
            .context("could not run ssh-keygen")?;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words[..] {
                ["@revoked", _, kind, body, ..] => revoked.push(format!("{kind} {body}")),
                [first, ..] if first.starts_with('#') || first.starts_with('@') => {}
                [_, kind, body, ..] => found.push(format!("{kind} {body}")),
                _ => {}
            }
        }
    }
    // Each key once, in the order first found; the sort below is stable.
    // Only a key of a type ssh is set to accept for this host is pinned:
    // one it cannot agree on with the server would fail every call.
    let algorithms = get("hostkeyalgorithms").unwrap_or_default();
    let mut seen = std::collections::BTreeSet::new();
    found.retain(|key| {
        guestpass_manifest::host_key_ok(key)
            && !revoked.contains(key)
            && accepted(key.split(' ').next().unwrap_or_default(), &algorithms)
            && seen.insert(key.clone())
    });
    found.sort_by_key(|key| {
        let kind = key.split(' ').next().unwrap_or_default();
        KEY_ORDER
            .iter()
            .position(|k| *k == kind)
            .unwrap_or(KEY_ORDER.len())
    });
    ensure!(
        !found.is_empty(),
        "{host}'s key is not in your known_hosts: connect once with `ssh {host}`, check the fingerprint it shows, then run this again"
    );
    Ok(found)
}

/// Whether a host key of type `kind` can be used with the host key
/// algorithms ssh is set to, as `ssh -G` lists them. An RSA key is used
/// with `rsa-sha2-512`, `rsa-sha2-256` or `ssh-rsa`. With no list, any.
fn accepted(kind: &str, algorithms: &str) -> bool {
    if algorithms.trim().is_empty() {
        return true;
    }
    algorithms.split(',').any(|algorithm| match kind {
        "ssh-rsa" => matches!(algorithm, "rsa-sha2-512" | "rsa-sha2-256" | "ssh-rsa"),
        _ => algorithm == kind,
    })
}

/// Runs one fixed command on `host` the way a call would, for the owner
/// while setting up: what it prints is shown to them, not to an agent.
/// Blocking: it runs on a thread of its own, so it may be called from
/// async code.
pub fn look(host: &str, host_key: &str, command: &[&str]) -> Result<String> {
    let host = RemoteHost {
        alias: host.into(),
        host_key: host_key.into(),
    };
    let command: Vec<String> = command.iter().map(|s| s.to_string()).collect();
    let out = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(guestpass_tools::remote::ssh(
                        Path::new("ssh"),
                        &host,
                        &command,
                        Duration::from_secs(20),
                    ))
                    .map_err(anyhow::Error::from)
            })
            .join()
            .map_err(|_| anyhow::anyhow!("the ssh thread stopped"))?
    })?;
    ensure!(
        out.exit_code == Some(0),
        "{} on {} exited with {:?}",
        command.join(" "),
        host.alias,
        out.exit_code
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    fn command(json: serde_json::Value) -> std::result::Result<ServerCommand, String> {
        ServerCommand::parse(&json.to_string())
    }

    #[test]
    fn a_server_command_becomes_one_remote_item() {
        let c = command(serde_json::json!({
            "name": "logs",
            "host": "web1",
            "host_key": KEY,
            "command": ["journalctl", "-u", "{unit:enum:api.service}", "-n", "{lines:int:1..2000}", "--no-pager"],
        }))
        .unwrap();
        let Target::Remote {
            argv,
            params,
            timeout_s,
            sudo,
            ..
        } = c.target().unwrap()
        else {
            panic!("not remote");
        };
        assert_eq!(argv[2], "{unit}");
        assert_eq!(params.len(), 2);
        assert_eq!(timeout_s, DEFAULT_TIMEOUT_S);
        assert!(!sudo);
    }

    #[test]
    fn unsafe_server_commands_are_refused() {
        let base = serde_json::json!({"name": "x", "host": "web1", "host_key": KEY, "command": ["uptime"]});
        assert!(command(base.clone()).is_ok());
        for (field, value) in [
            ("host", serde_json::json!("-oProxyCommand=id")),
            ("host", serde_json::json!("deploy@web1")),
            ("host", serde_json::json!("web1 web2")),
            ("host_key", serde_json::json!("not a key")),
            (
                "host_key",
                serde_json::json!(format!("{KEY}\nssh-rsa AAAA")),
            ),
            ("name", serde_json::json!("Logs!")),
            ("command", serde_json::json!([])),
            ("command", serde_json::json!(["cat", "{file:path}"])),
            ("command", serde_json::json!(["echo", "a\nb"])),
            (
                "command",
                serde_json::json!(["systemctl", "status", "{u:enum:-x,api}"]),
            ),
            ("timeout_s", serde_json::json!(0)),
            ("timeout_s", serde_json::json!(1000)),
            ("shell", serde_json::json!(true)),
        ] {
            let mut bad = base.clone();
            bad[field] = value.clone();
            assert!(command(bad).is_err(), "{field}={value}");
        }
    }

    #[test]
    fn a_command_must_fit_the_limits_a_call_has() {
        let with = |words: usize, sudo: bool| {
            let argv: Vec<String> = std::iter::once("echo".to_string())
                .chain((1..words).map(|i| format!("w{i}")))
                .collect();
            command(
                serde_json::json!({"name": "x", "host": "web1", "host_key": KEY,
                "command": argv, "sudo": sudo}),
            )
        };
        assert!(with(64, false).is_ok());
        assert!(with(65, false).is_err());
        // sudo -n -- takes three of the 64.
        assert!(with(61, true).is_ok());
        assert!(with(62, true).is_err());
        let long = "x".repeat(4097);
        assert!(
            command(
                serde_json::json!({"name": "x", "host": "web1", "host_key": KEY,
            "command": ["echo", long]})
            )
            .is_err()
        );
    }

    #[test]
    fn the_pinned_key_comes_from_known_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let known = home.join("kh");
        std::fs::write(
            &known,
            format!("10.0.0.5 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7\n10.0.0.5 {KEY}\n[10.0.0.6]:2222 {KEY}\n"),
        )
        .unwrap();
        std::fs::write(
            home.join(".ssh/config"),
            format!(
                "Host web1\n  HostName 10.0.0.5\n  UserKnownHostsFile {k}\nHost web2\n  HostName 10.0.0.6\n  Port 2222\n  UserKnownHostsFile {k}\nHost web3\n  HostName 10.0.0.7\n  UserKnownHostsFile {k}\n",
                k = known.display()
            ),
        )
        .unwrap();
        assert_eq!(known_host_key(home, "web1").unwrap(), KEY);
        assert_eq!(known_host_key(home, "web2").unwrap(), KEY);
        let missing = known_host_key(home, "web3").unwrap_err().to_string();
        assert!(missing.contains("ssh web3"), "{missing}");
        assert!(known_host_key(home, "deploy@web1").is_err());
    }

    #[test]
    fn a_revoked_key_is_never_pinned_and_an_alias_is_looked_up_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let known = home.join("kh");
        std::fs::write(
            &known,
            format!("10.0.0.5 {KEY}\n@revoked 10.0.0.5 {KEY}\nprod-key {KEY}\n"),
        )
        .unwrap();
        std::fs::write(
            home.join(".ssh/config"),
            format!(
                "Host web1\n  HostName 10.0.0.5\n  UserKnownHostsFile {k}\nHost prod\n  HostName 10.0.0.9\n  Port 2222\n  HostKeyAlias prod-key\n  UserKnownHostsFile {k}\n",
                k = known.display()
            ),
        )
        .unwrap();
        assert!(known_host_key(home, "web1").is_err());
        assert_eq!(known_host_key(home, "prod").unwrap(), KEY);
    }

    #[test]
    fn a_key_ssh_cannot_use_is_not_pinned() {
        assert!(accepted("ssh-ed25519", "ssh-ed25519,rsa-sha2-512"));
        assert!(accepted("ssh-rsa", "rsa-sha2-512"));
        assert!(!accepted("ssh-ed25519", "rsa-sha2-512,rsa-sha2-256"));
        assert!(!accepted("ecdsa-sha2-nistp256", "ssh-ed25519"));
        assert!(accepted("ecdsa-sha2-nistp256", ""));
    }

    #[test]
    fn each_key_is_listed_once() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let (a, b) = (home.join("a"), home.join("b"));
        let other =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL1NlzSxF9toiP7yjEnfz/LDN5jaP+30ESS6WG781dqm";
        std::fs::write(&a, format!("10.0.0.5 {KEY}\n10.0.0.5 {other}\n")).unwrap();
        std::fs::write(&b, format!("10.0.0.5 {KEY}\n")).unwrap();
        std::fs::write(
            home.join(".ssh/config"),
            format!(
                "Host web1\n  HostName 10.0.0.5\n  UserKnownHostsFile {} {}\n",
                a.display(),
                b.display()
            ),
        )
        .unwrap();
        assert_eq!(known_host_keys(home, "web1").unwrap(), [KEY, other]);
    }
}

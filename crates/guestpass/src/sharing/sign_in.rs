//! The owner's side of SSH sign-ins: which key, and which hosts.
//!
//! The key is one the owner's SSH agent holds; it never leaves the agent.
//! Each host is pinned to every key `known_hosts` holds for it, so a
//! server is recognised whichever of its keys it proves.

use anyhow::{Context, Result, ensure};
use guestpass_manifest::{RemoteHost, Target};
use std::path::Path;

/// The owner's SSH agent, as this process was started with it.
pub(super) fn agent_socket() -> Result<std::path::PathBuf> {
    std::env::var_os("SSH_AUTH_SOCK")
        .filter(|path| !path.is_empty())
        .map(std::path::PathBuf::from)
        .context("SSH sign-ins are signed by your SSH agent, and SSH_AUTH_SOCK is not set here. Start guestpass from a terminal where `ssh-add -l` lists your key.")
}

/// The sign-in item for `hosts`, with `key` (a `.pub` file, a `SHA256:`
/// fingerprint, or nothing when the agent holds exactly one key).
pub(super) async fn target(home: &Path, hosts: &[String], key: Option<&str>) -> Result<Target> {
    let socket = agent_socket()?;
    let held = guestpass_tools::ssh_sign::agent_keys(&socket)
        .await
        .with_context(|| {
            format!(
                "could not list the keys in your SSH agent at {}",
                socket.display()
            )
        })?;
    let key = chosen_key(&held, key)?;
    let mut pinned = Vec::new();
    let mut plain = Vec::new();
    for host in hosts {
        for host_key in super::servers::known_host_keys(home, host)? {
            pinned.push(RemoteHost {
                alias: host.clone(),
                host_key,
            });
        }
        // Only a server that is seen not to offer host-bound sign-in takes
        // a plain one. One that cannot be reached now gets the stricter
        // rule.
        match offers_hostbound(home, host).await {
            Some(true) => {}
            Some(false) => {
                eprintln!(
                    "{host} does not offer host-bound sign-in, so a plain sign-in is accepted there."
                );
                plain.push(host.clone());
            }
            None => eprintln!(
                "Could not reach {host} to see how it takes sign-ins: only host-bound sign-ins (OpenSSH 8.9 or later on the server) are accepted there."
            ),
        }
    }
    let target = Target::SignIn {
        key,
        hosts: pinned,
        plain,
    };
    if let Some(problem) = guestpass_manifest::sign_in_problem(&target) {
        anyhow::bail!("SSH sign-in: {problem}");
    }
    Ok(target)
}

/// Whether the server `host` offers host-bound sign-in, as ssh sees it
/// before signing in: no key is offered, and the server must show a key
/// `known_hosts` holds for it. `None` when it cannot be reached.
async fn offers_hostbound(home: &Path, host: &str) -> Option<bool> {
    let mut ssh = tokio::process::Command::new("ssh");
    if super::servers::ssh_home().as_deref() != Some(home) {
        let config = home.join(".ssh").join("config");
        if config.is_file() {
            ssh.arg("-F").arg(config);
        }
    }
    ssh.arg("-vv").arg("-T");
    for option in [
        "BatchMode=yes",
        "PreferredAuthentications=none",
        "IdentityAgent=none",
        "IdentitiesOnly=yes",
        "StrictHostKeyChecking=yes",
        "UpdateHostKeys=no",
        "ConnectTimeout=10",
        "RemoteCommand=none",
        "ControlMaster=no",
        "ControlPath=none",
    ] {
        ssh.arg("-o").arg(option);
    }
    let asked = ssh
        .arg("--")
        .arg(host)
        .arg("true")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(std::time::Duration::from_secs(30), asked)
        .await
        .ok()?
        .ok()?;
    said_hostbound(&String::from_utf8_lossy(&out.stderr))
}

/// What `ssh -vv` said about host-bound sign-in, once it got as far as
/// the server's list of extensions.
fn said_hostbound(said: &str) -> Option<bool> {
    if said.contains("publickey-hostbound@openssh.com") {
        Some(true)
    } else if said.contains("SSH2_MSG_EXT_INFO received") {
        Some(false)
    } else {
        None
    }
}

/// The key to sign with: the one named, which the agent must hold, or the
/// agent's only key.
fn chosen_key(held: &[(String, String)], named: Option<&str>) -> Result<String> {
    let listed = || {
        held.iter()
            .map(|(key, comment)| {
                format!(
                    "  {}  {comment}",
                    guestpass_manifest::host_key_fingerprint(key).unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    ensure!(
        !held.is_empty(),
        "your SSH agent holds no key: add one with `ssh-add`, then run this again"
    );
    let Some(named) = named else {
        ensure!(
            held.len() == 1,
            "your SSH agent holds {} keys: name one with --ssh-key (a .pub file or a fingerprint):\n{}",
            held.len(),
            listed()
        );
        return Ok(held[0].0.clone());
    };
    let wanted = if named.starts_with("SHA256:") {
        named.to_string()
    } else {
        let path = Path::new(named);
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("could not read the public key {named}"))?;
        let key: String = text
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        ensure!(
            guestpass_manifest::host_key_ok(&key),
            "{named} is not a public key file such as ~/.ssh/id_ed25519.pub"
        );
        guestpass_manifest::host_key_fingerprint(&key).unwrap_or_default()
    };
    held.iter()
        .find(|(key, _)| guestpass_manifest::host_key_fingerprint(key).as_deref() == Some(&wanted))
        .map(|(key, _)| key.clone())
        .with_context(|| {
            format!(
                "your SSH agent does not hold {wanted}. It holds:\n{}",
                listed()
            )
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEr/1jivRd3VWwmIZz+CrvCvuWaQUY1Esk+7y8qOP5S2";
    const B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL1NlzSxF9toiP7yjEnfz/LDN5jaP+30ESS6WG781dqm";

    #[test]
    fn host_bound_sign_in_is_read_from_what_ssh_says() {
        let github = "debug1: SSH2_MSG_EXT_INFO received\ndebug1: kex_ext_info_check_ver: publickey-hostbound@openssh.com=<0>\n";
        let gitlab = "debug1: SSH2_MSG_EXT_INFO received\ndebug1: kex_ext_info_check_ver: ping@openssh.com=<0>\n";
        assert_eq!(said_hostbound(github), Some(true));
        assert_eq!(said_hostbound(gitlab), Some(false));
        assert_eq!(
            said_hostbound("ssh: connect to host x port 22: Connection refused"),
            None
        );
    }

    #[test]
    fn the_only_key_is_taken_and_several_must_be_named() {
        let one = vec![(A.to_string(), "laptop".to_string())];
        assert_eq!(chosen_key(&one, None).unwrap(), A);
        let two = vec![
            (A.to_string(), "laptop".to_string()),
            (B.to_string(), "work".to_string()),
        ];
        let error = chosen_key(&two, None).unwrap_err().to_string();
        assert!(
            error.contains("--ssh-key") && error.contains("work"),
            "{error}"
        );
        let fingerprint = guestpass_manifest::host_key_fingerprint(B).unwrap();
        assert_eq!(chosen_key(&two, Some(&fingerprint)).unwrap(), B);
        assert!(chosen_key(&[], None).is_err());
    }

    #[test]
    fn a_named_file_must_be_a_key_the_agent_holds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.pub");
        std::fs::write(&path, format!("{B} me@laptop\n")).unwrap();
        let path = path.to_str().unwrap();
        let only_a = vec![(A.to_string(), "laptop".to_string())];
        assert!(chosen_key(&only_a, Some(path)).is_err());
        let both = vec![
            (A.to_string(), "laptop".to_string()),
            (B.to_string(), "work".to_string()),
        ];
        assert_eq!(chosen_key(&both, Some(path)).unwrap(), B);
    }
}

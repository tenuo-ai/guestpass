//! SSH sign-ins through a live session, against a real `sshd` and a real
//! `ssh-agent`: `expose --ssh-sign-in` on the owner's side, `guestpass
//! ssh-agent -- ssh …` on the guest's. Two servers accept the owner's key;
//! only one is listed. Skipped where OpenSSH's server is not installed or
//! cannot run as this user.
#![allow(clippy::unwrap_used)]
// A skipped run says why on stderr.
#![allow(clippy::disallowed_macros)]

use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const GUESTPASS: &str = env!("CARGO_BIN_EXE_guestpass");

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sshd() -> Option<PathBuf> {
    [
        "/usr/sbin/sshd",
        "/usr/local/sbin/sshd",
        "/opt/homebrew/sbin/sshd",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn keygen(path: &Path, comment: &str) -> String {
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(path)
        .status()
        .unwrap();
    assert!(made.success());
    let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
    public
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A user-only sshd on `port` that accepts `authorized`, or `None` when it
/// cannot run here.
fn start_sshd(program: &Path, dir: &Path, port: u16, authorized: &str) -> Option<Running> {
    std::fs::create_dir_all(dir).unwrap();
    keygen(&dir.join("host"), "host");
    std::fs::write(dir.join("authorized_keys"), authorized).unwrap();
    let config = dir.join("sshd_config");
    std::fs::write(
        &config,
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {host}\nAuthorizedKeysFile {keys}\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n\
             StrictModes no\nPidFile {pid}\n",
            host = dir.join("host").display(),
            keys = dir.join("authorized_keys").display(),
            pid = dir.join("sshd.pid").display(),
        ),
    )
    .unwrap();
    let mut child = Command::new(program)
        .arg("-D")
        .arg("-f")
        .arg(&config)
        .arg("-E")
        .arg(dir.join("sshd.log"))
        .stdin(Stdio::null())
        .spawn()
        .ok()?;
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Some(Running(child));
        }
        if child.try_wait().ok().flatten().is_some() {
            eprintln!(
                "sshd could not run here: {}",
                std::fs::read_to_string(dir.join("sshd.log")).unwrap_or_default()
            );
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

#[test]
fn ssh_signs_in_to_a_listed_host_only() {
    let Some(program) = sshd() else {
        eprintln!("skipped: no sshd");
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let user = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_string();

    let owner_home = base.join("owner");
    let project = owner_home.join("project");
    std::fs::create_dir_all(owner_home.join(".ssh")).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    let owner_key = owner_home.join("id");
    let owner_public = keygen(&owner_key, "owner");

    let (listed_port, other_port) = (free_port(), free_port());
    let Some(_listed) = start_sshd(&program, &base.join("listed"), listed_port, &owner_public)
    else {
        return;
    };
    let Some(_other) = start_sshd(&program, &base.join("other"), other_port, &owner_public) else {
        return;
    };
    let host_key = |name: &str| {
        let text = std::fs::read_to_string(base.join(name).join("host.pub")).unwrap();
        text.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    };

    // The owner's own agent, with their key.
    let agent = base.join("agent.sock");
    let _agent = Running(
        Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&agent)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(10);
    while !agent.exists() {
        assert!(Instant::now() < until, "ssh-agent made no socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let added = Command::new("ssh-add")
        .arg(&owner_key)
        .env("SSH_AUTH_SOCK", &agent)
        .output()
        .unwrap();
    assert!(added.status.success(), "{added:?}");

    // The owner knows only the listed server.
    let known = owner_home.join(".ssh").join("known_hosts");
    std::fs::write(
        &known,
        format!("[127.0.0.1]:{listed_port} {}\n", host_key("listed")),
    )
    .unwrap();
    std::fs::write(
        owner_home.join(".ssh").join("config"),
        format!(
            "Host listed\n  HostName 127.0.0.1\n  Port {listed_port}\n  User {user}\n  UserKnownHostsFile {}\n",
            known.display()
        ),
    )
    .unwrap();

    // The guest knows both, and has no key of its own.
    let guest_home = base.join("guest");
    std::fs::create_dir_all(&guest_home).unwrap();
    let guest_known = guest_home.join("known_hosts");
    std::fs::write(
        &guest_known,
        format!(
            "[127.0.0.1]:{listed_port} {}\n[127.0.0.1]:{other_port} {}\n",
            host_key("listed"),
            host_key("other")
        ),
    )
    .unwrap();
    let common = format!(
        "  HostName 127.0.0.1\n  User {user}\n  UserKnownHostsFile {}\n  GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n  BatchMode yes\n  IdentityFile {}\n",
        guest_known.display(),
        guest_home.join("no-key").display()
    );
    let guest_config = guest_home.join("config");
    std::fs::write(
        &guest_config,
        format!(
            "Host listed\n  Port {listed_port}\n{common}\nHost other\n  Port {other_port}\n{common}"
        ),
    )
    .unwrap();

    let guest_key = guest_home.join("guest.key");
    let made = Command::new(GUESTPASS)
        .args(["identity", "--out"])
        .arg(&guest_key)
        .env("HOME", &guest_home)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let public = String::from_utf8(made.stdout).unwrap();
    let public = public.lines().last().unwrap().trim().to_string();

    let mut host = Command::new(GUESTPASS)
        .arg("expose")
        .arg(&project)
        .args(["--no-auto", "--seconds", "120"])
        .arg("--control-file")
        .arg(base.join("control.json"))
        .args([
            "--ssh-sign-in",
            "listed",
            "--ssh-sign-in-without-asking",
            "--admit",
            &public,
        ])
        .env("HOME", &owner_home)
        .env("SSH_AUTH_SOCK", &agent)
        .current_dir(&project)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = BufReader::new(host.stdout.take().unwrap());
    let stderr = host.stderr.take().unwrap();
    let _host = Running(host);
    let mut ticket = None;
    for line in stdout.lines() {
        let line = line.unwrap();
        if let Some(rest) = line.strip_prefix("guestpass connect ") {
            ticket = Some(rest.split_whitespace().next().unwrap().to_string());
            break;
        }
    }
    let Some(ticket) = ticket else {
        let mut said = String::new();
        std::io::Read::read_to_string(&mut BufReader::new(stderr), &mut said).unwrap();
        panic!("the session printed no connect line:\n{said}");
    };

    let ssh = |host: &str| {
        Command::new(GUESTPASS)
            .args(["ssh-agent", &ticket, "--identity"])
            .arg(&guest_key)
            .args(["--", "ssh", "-F"])
            .arg(&guest_config)
            .args([host, "echo", "signed-in-to", host])
            .env("HOME", &guest_home)
            .env_remove("SSH_AUTH_SOCK")
            .output()
            .unwrap()
    };

    let listed = ssh("listed");
    let said = String::from_utf8_lossy(&listed.stderr);
    assert!(listed.status.success(), "{said}");
    assert_eq!(
        String::from_utf8_lossy(&listed.stdout).trim(),
        "signed-in-to listed"
    );
    assert!(said.contains("signed in to listed as"), "{said}");

    // The other server takes the same key, but is not listed: nothing is
    // signed for it.
    let other = ssh("other");
    let said = String::from_utf8_lossy(&other.stderr);
    assert!(!other.status.success(), "{said}");
    assert!(other.stdout.is_empty());
    assert!(said.contains("sign-in refused"), "{said}");
}

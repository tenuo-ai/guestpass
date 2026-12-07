//! Isolating the bot's agent on the runner (spec §10.4). The agent runs as
//! its own user in its own namespaces (`guestpass_mcp::agent::Isolation`),
//! reaching the model only through the proxy's socket. Before it runs,
//! [`check`] runs a probe the same way and refuses to go on unless every
//! property holds.

use anyhow::{Context, bail};
use guestpass_mcp::agent::{self, Isolation, WorkDir};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

/// A fresh OS account for one session. It outlives the session's work
/// directories, whose drops terminate its processes before account removal.
pub struct AgentUser {
    pub name: String,
}

impl AgentUser {
    pub fn create() -> anyhow::Result<Self> {
        use rand::RngCore;
        if !cfg!(target_os = "linux") {
            bail!("the agent can be isolated only on Linux");
        }
        let mut random = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let name = format!("gp-{}", data_encoding::HEXLOWER.encode(&random));
        // Never reuse an existing account: useradd fails on a collision.
        agent::sudo(&[
            "useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
            &name,
        ])
        .map_err(anyhow::Error::msg)?;
        Ok(Self { name })
    }
}

impl Drop for AgentUser {
    fn drop(&mut self) {
        // No force: a failed process cleanup must not make its uid available
        // for another session while that process is still running.
        let _ = agent::sudo(&["userdel", &self.name]);
    }
}

/// The port in the agent's network namespace that leads to the proxy.
pub const MODEL_PORT: u16 = 8787;

/// The hidden command that checks the isolation from inside it.
pub const PROBE: &str = "__isolation-probe";

/// A proxy token for the probe's model request, in tests only.
const PROBE_TOKEN: &str = "GUESTPASS_PROBE_TOKEN";

/// Describe the isolation using this session's unique account.
pub fn prepare(dir: &Path, user: &AgentUser) -> anyhow::Result<Isolation> {
    let id = |flag: &str| -> Option<u32> {
        let out = Command::new("id").args([flag, &user.name]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok()?.trim().parse().ok()
    };
    Ok(Isolation {
        user: user.name.clone(),
        uid: id("-u").context("the agent's user has no uid")?,
        gid: id("-g").context("the agent's user has no gid")?,
        model_port: MODEL_PORT,
        model_socket: dir.join("model.sock"),
    })
}

/// Runs the probe isolated as the agent will be, and returns what it
/// confirmed. Any property that does not hold is an error.
/// With `token`, the probe also makes a model request with it, which only
/// a test upstream should answer.
pub async fn check(
    iso: &Isolation,
    binary: &Path,
    token: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    let dir = WorkDir::create(Some(iso.user.clone()))?;
    let relay = agent::copy_binary(binary, &dir.path)?;
    let mut env = vec![(
        "PATH".to_string(),
        std::env::var("PATH").unwrap_or_default(),
    )];
    if let Some(token) = token {
        env.push((PROBE_TOKEN.into(), token.into()));
    }
    let argv = vec![
        relay.to_string_lossy().into_owned(),
        PROBE.into(),
        iso.model_port.to_string(),
    ];
    let out = agent::isolated(iso, &relay, &dir.path, &env, &argv)
        .stdin(Stdio::null())
        .output()
        .await
        .context("could not run the isolation check")?;
    let text = String::from_utf8_lossy(&out.stdout);
    let (ok, failed): (Vec<&str>, Vec<&str>) = text
        .lines()
        .filter(|l| !l.is_empty())
        .partition(|l| l.starts_with("ok "));
    if !out.status.success() || !failed.is_empty() || ok.is_empty() {
        bail!(
            "the agent is not isolated as it must be: {}{}",
            failed.join("; "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(ok.iter().map(|l| l["ok ".len()..].to_string()).collect())
}

/// `__agent-net <port> <socket> -- <command...>`: as the agent's user, in
/// its network namespace, relays `127.0.0.1:<port>` to the proxy's socket,
/// then runs the command with this process's stdio and exits as it does.
pub fn agent_net(args: Vec<std::ffi::OsString>) -> ExitCode {
    // Before any thread starts, so the relay and the agent are covered.
    if let Err(e) = guestpass_sandbox::restrict_agent() {
        eprintln!("guestpass: cannot restrict the agent: {e}");
        return ExitCode::from(125);
    }
    let mut args = args.into_iter();
    let port: Option<u16> = args.next().and_then(|p| p.to_str()?.parse().ok());
    let socket = args.next().map(PathBuf::from);
    let (Some(port), Some(socket), Some(dash)) = (port, socket, args.next()) else {
        return ExitCode::from(2);
    };
    let command: Vec<_> = args.collect();
    if dash != "--" || command.is_empty() {
        return ExitCode::from(2);
    }
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("guestpass: cannot listen on the model port: {e}");
            return ExitCode::from(125);
        }
    };
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let socket = socket.clone();
            std::thread::spawn(move || {
                let Ok(upstream) = UnixStream::connect(&socket) else {
                    return;
                };
                let (Ok(mut client_r), Ok(mut up_w)) = (client.try_clone(), upstream.try_clone())
                else {
                    return;
                };
                let (mut client_w, mut up_r) = (client, upstream);
                let up = std::thread::spawn(move || {
                    let _ = std::io::copy(&mut client_r, &mut up_w);
                    let _ = up_w.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut up_r, &mut client_w);
                let _ = client_w.shutdown(std::net::Shutdown::Write);
                let _ = up.join();
            });
        }
    });
    match Command::new(&command[0]).args(&command[1..]).status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1).clamp(0, 255) as u8),
        Err(e) => {
            eprintln!("guestpass: cannot run the agent: {e}");
            ExitCode::from(127)
        }
    }
}

/// `__isolation-probe <port>`: run isolated, prints `ok <property>` or
/// `failed <property>: <why>` for each property the agent relies on.
pub fn probe(args: Vec<std::ffi::OsString>) -> ExitCode {
    let port: u16 = match args.first().and_then(|p| p.to_str()?.parse().ok()) {
        Some(p) => p,
        None => return ExitCode::from(2),
    };
    let mut all = true;
    let mut report = |what: &str, result: Result<(), String>| {
        let mut out = std::io::stdout();
        let _ = match result {
            Ok(()) => writeln!(out, "ok {what}"),
            Err(why) => {
                all = false;
                writeln!(out, "failed {what}: {why}")
            }
        };
    };
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.split_whitespace().map(String::from).collect::<Vec<_>>())
            .unwrap_or_default()
    };
    let uids = field("Uid:");
    report(
        "runs as an unprivileged user",
        match uids.iter().all(|u| u != "0") && !uids.is_empty() {
            true => Ok(()),
            false => Err(format!("uids {uids:?}")),
        },
    );
    report(
        "cannot gain privileges",
        match field("NoNewPrivs:").first().map(String::as_str) {
            Some("1") => Ok(()),
            other => Err(format!("NoNewPrivs {other:?}")),
        },
    );
    let me = uids.first().cloned().unwrap_or_default();
    let others: Vec<String> = std::fs::read_dir("/proc")
        .map(|d| {
            d.flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .bytes()
                        .all(|b| b.is_ascii_digit())
                })
                .filter(|e| {
                    std::fs::read_to_string(e.path().join("status"))
                        .ok()
                        .and_then(|s| {
                            s.lines()
                                .find_map(|l| l.strip_prefix("Uid:"))
                                .and_then(|v| v.split_whitespace().next().map(String::from))
                        })
                        .is_some_and(|uid| uid != me && uid != "0")
                })
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    report(
        "sees no other user's processes",
        match others.is_empty() {
            true => Ok(()),
            false => Err(format!("processes {others:?}")),
        },
    );
    report(
        "cannot create user namespaces",
        match Command::new("unshare")
            .args(["--user", "true"])
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) if !status.success() => Ok(()),
            Ok(_) => Err("unshare --user succeeded".into()),
            Err(e) => Err(format!("could not test: {e}")),
        },
    );
    let timeout = Duration::from_secs(3);
    let outside: Vec<SocketAddr> = ["1.1.1.1:443", "8.8.8.8:53", "[2606:4700:4700::1111]:443"]
        .iter()
        .filter_map(|a| a.parse().ok())
        .collect();
    let reached: Vec<String> = outside
        .iter()
        .filter(|a| TcpStream::connect_timeout(a, timeout).is_ok())
        .map(|a| a.to_string())
        .collect();
    let dns = UdpSocket::bind("0.0.0.0:0").and_then(|s| {
        s.set_read_timeout(Some(timeout))?;
        // A query for the root's name servers.
        s.send_to(
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01",
            "8.8.8.8:53",
        )?;
        let mut buf = [0u8; 512];
        s.recv(&mut buf)
    });
    report(
        "reaches no network",
        match (reached.is_empty(), dns.is_err()) {
            (true, true) => Ok(()),
            _ => Err(format!(
                "reached {reached:?}, DNS answered: {}",
                dns.is_ok()
            )),
        },
    );
    let model = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), timeout)
        .and_then(|mut s| {
            s.set_read_timeout(Some(timeout))?;
            s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")?;
            let mut answer = String::new();
            s.read_to_string(&mut answer)?;
            Ok(answer)
        });
    report(
        "reaches the model proxy",
        match model {
            // No token: the proxy itself answers 401.
            Ok(a) if a.starts_with("HTTP/1.1 401") => Ok(()),
            Ok(a) => Err(format!("unexpected answer {:?}", a.lines().next())),
            Err(e) => Err(e.to_string()),
        },
    );
    if let Ok(token) = std::env::var(PROBE_TOKEN) {
        let answer = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), timeout)
            .and_then(|mut s| {
                s.set_read_timeout(Some(timeout))?;
                write!(
                    s,
                    "POST /v1/messages HTTP/1.1\r\nhost: x\r\nx-api-key: {token}\r\n\
                     content-length: 2\r\nconnection: close\r\n\r\n{{}}"
                )?;
                let mut answer = String::new();
                s.read_to_string(&mut answer)?;
                Ok(answer)
            });
        report(
            "gets model answers through the proxy, which adds the key",
            match answer {
                Ok(a) if a.starts_with("HTTP/1.1 200") => Ok(()),
                Ok(a) => Err(format!("unexpected answer {:?}", a.lines().next())),
                Err(e) => Err(e.to_string()),
            },
        );
    }
    let services: Vec<&str> = [
        "/run/dbus/system_bus_socket",
        "/run/systemd/resolve",
        "/var/run/docker.sock",
        "/run/docker.sock",
    ]
    .into_iter()
    .filter(|p| Path::new(p).exists())
    .collect();
    report(
        "reaches no system services",
        match services.is_empty() {
            true => Ok(()),
            false => Err(format!("found {services:?}")),
        },
    );
    let homes = std::fs::read_dir("/home").map(|d| d.count()).unwrap_or(0);
    report(
        "sees none of the runner's files",
        match homes {
            0 => Ok(()),
            n => Err(format!("{n} entries in /home")),
        },
    );
    match all {
        true => ExitCode::SUCCESS,
        false => ExitCode::FAILURE,
    }
}

/// `guestpass dev isolation-check`: isolates a probe as the agent would be,
/// against a test upstream that answers only requests carrying its key.
pub async fn dev_check() -> anyhow::Result<()> {
    const KEY: &str = "test-key";
    let upstream = TcpListener::bind(("127.0.0.1", 0))?;
    let url = format!("http://{}", upstream.local_addr()?);
    std::thread::spawn(move || {
        for mut client in upstream.incoming().flatten() {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).is_ok_and(|n| n == 1) {
                head.push(byte[0]);
            }
            let keyed = String::from_utf8_lossy(&head)
                .to_ascii_lowercase()
                .contains(&format!("x-api-key: {KEY}"));
            let status = if keyed { "200 OK" } else { "403 Forbidden" };
            let _ = write!(
                client,
                "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
        }
    });
    let user = AgentUser::create()?;
    let dir = WorkDir::create(Some(user.name.clone()))?;
    let iso = prepare(&dir.path, &user)?;
    let proxy = crate::model_proxy::start(
        KEY.into(),
        &url,
        crate::model_proxy::Listen::Unix {
            path: iso.model_socket.clone(),
            uid: iso.uid,
        },
    )
    .await?;
    let held = check(&iso, &std::env::current_exe()?, Some(&proxy.token)).await?;
    for property in &held {
        println!("ok: the agent {property}");
    }
    // This user is not the agent's: the proxy must not serve it.
    let mut stream = UnixStream::connect(&iso.model_socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let _ = write!(
        stream,
        "POST /v1/messages HTTP/1.1\r\nhost: x\r\nx-api-key: {}\r\ncontent-length: 2\r\n\r\n{{}}",
        proxy.token
    );
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    if !answer.is_empty() {
        bail!("the proxy served a user other than the agent's");
    }
    println!("ok: the proxy serves no other user");
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../../guestpass-mcp/tests/common/mod.rs"]
mod test_pass;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use guestpass_mcp::agent::{AgentSpec, MCP_CONFIG_ARG, run_agent};
    use std::sync::Arc;

    async fn ready(path: &Path) -> anyhow::Result<serde_json::Value> {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Ok(bytes) = std::fs::read(path)
                    && let Ok(value) = serde_json::from_slice(&bytes)
                {
                    return value;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("isolated agent did not become ready")
    }

    #[tokio::test]
    #[ignore = "requires Linux, built guestpass, and passwordless sudo"]
    async fn concurrent_sessions_have_distinct_authority_and_cleanup() -> anyhow::Result<()> {
        let binary = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/debug/guestpass")
            .canonicalize()
            .context("build guestpass before running the isolation integration test")?;
        // Match the action's temporary standalone executable installation.
        let installation = tempfile::tempdir()?;
        let installed_agent = installation.path().join("claude");
        std::fs::copy("/usr/bin/python3", &installed_agent)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(installation.path(), std::fs::Permissions::from_mode(0o755))?;
        let a = AgentUser::create()?;
        let b = AgentUser::create()?;
        let a_dir = WorkDir::create(Some(a.name.clone()))?;
        let b_dir = WorkDir::create(Some(b.name.clone()))?;
        let a_iso = prepare(&a_dir.path, &a)?;
        let b_iso = prepare(&b_dir.path, &b)?;
        assert_ne!(a_iso.uid, b_iso.uid);
        assert_ne!(a_iso.gid, b_iso.gid);
        // Failed staging must leave no server task retaining the session.
        let failed_pass = super::test_pass::Pass::claim_with_notes("failed launch").await;
        let failed_session = Arc::new(failed_pass.session);
        let error = run_agent(
            failed_session.clone(),
            AgentSpec {
                argv: vec![
                    installation
                        .path()
                        .join("missing-agent")
                        .to_string_lossy()
                        .into_owned(),
                ],
                relay: vec![binary.to_string_lossy().into_owned()],
                env: Vec::new(),
                prompt: String::new(),
                timeout: Duration::from_secs(5),
                isolation: Some(a_iso.clone()),
            },
        )
        .await
        .err()
        .context("missing temporary executable unexpectedly launched")?;
        assert!(error.contains("agent executable"), "{error}");
        assert_eq!(Arc::strong_count(&failed_session), 1);
        drop(failed_session);
        failed_pass.sharer.close().await;
        failed_pass.bot.close().await;
        let mut agents = Vec::new();
        let mut proxies = Vec::new();
        let mut passes = Vec::new();
        let script = include_str!("../tests/fixtures/isolated_sessions.py");
        for (iso, dir, note) in [(&a_iso, &a_dir, "session A"), (&b_iso, &b_dir, "session B")] {
            let control = dir.path.join("control");
            agent::sudo(&[
                "install",
                "-d",
                "-m",
                "0777",
                "-o",
                &iso.user,
                control.to_str().context("control path")?,
            ])
            .map_err(anyhow::Error::msg)?;
            proxies.push(
                crate::model_proxy::start(
                    "test-key".into(),
                    "http://127.0.0.1:9",
                    crate::model_proxy::Listen::Unix {
                        path: iso.model_socket.clone(),
                        uid: iso.uid,
                    },
                )
                .await?,
            );
            let pass = super::test_pass::Pass::claim_with_notes(note).await;
            let session = Arc::new(pass.session);
            let spec = AgentSpec {
                argv: vec![
                    installed_agent.to_string_lossy().into_owned(),
                    "-I".into(),
                    "-c".into(),
                    script.into(),
                    MCP_CONFIG_ARG.into(),
                ],
                relay: vec![binary.to_string_lossy().into_owned()],
                env: vec![
                    ("CONTROL".into(), control.to_string_lossy().into_owned()),
                    ("EXPECTED".into(), note.into()),
                    (
                        "MODEL_SOCKET".into(),
                        iso.model_socket.to_string_lossy().into_owned(),
                    ),
                ],
                prompt: "test".into(),
                timeout: Duration::from_secs(90),
                isolation: Some(iso.clone()),
            };
            agents.push(tokio::spawn(run_agent(session, spec)));
            // Keep both endpoints alive for the production MCP sessions.
            passes.push((pass.sharer, pass.bot));
        }
        let a_ready = ready(&a_dir.path.join("control/ready.json")).await?;
        let b_ready = ready(&b_dir.path.join("control/ready.json")).await?;
        // Host-side controls deliberately bypass mount hiding. Both sockets
        // must accept connections, then authenticate the actual peer UID.
        for (owner, other, endpoints) in [(&a_iso, &b_iso, &a_ready), (&b_iso, &a_iso, &b_ready)] {
            for (identity, allowed) in [(owner, true), (other, false)] {
                let output = tokio::process::Command::new("sudo")
                    .args([
                        "-n",
                        "setpriv",
                        "--reuid",
                        &identity.uid.to_string(),
                        "--regid",
                        &identity.gid.to_string(),
                        "--clear-groups",
                        "/usr/bin/python3",
                        "-I",
                        "-c",
                        include_str!("../tests/fixtures/socket_credentials.py"),
                    ])
                    .arg(endpoints.to_string())
                    .arg(if allowed { "allow" } else { "deny" })
                    .output()
                    .await?;
                assert!(
                    output.status.success(),
                    "credential control: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
        // Each child has already made real MCP/model calls under its assigned
        // UID, and published readiness. No spawn/cleanup race is possible.
        std::fs::write(
            a_dir.path.join("control/other.json"),
            serde_json::to_vec(&b_ready)?,
        )?;
        std::fs::write(
            b_dir.path.join("control/other.json"),
            serde_json::to_vec(&a_ready)?,
        )?;
        ready(&a_dir.path.join("control/checked.json")).await?;
        ready(&b_dir.path.join("control/checked.json")).await?;
        let a_task = agents.remove(0);
        std::fs::write(a_dir.path.join("control/finish"), "")?;
        assert!(
            a_task
                .await?
                .map_err(anyhow::Error::msg)?
                .contains("session A")
        );
        drop(a_dir);
        drop(a);
        // B must still be able to call its own services after A's cleanup.
        std::fs::write(b_dir.path.join("control/finish"), "")?;
        assert!(
            agents
                .remove(0)
                .await?
                .map_err(anyhow::Error::msg)?
                .contains("session B")
        );
        assert!(!Path::new("/tmp/guestpass-session-private-marker").exists());
        drop(proxies);
        for (sharer, bot) in passes {
            sharer.close().await;
            bot.close().await;
        }
        Ok(())
    }
}

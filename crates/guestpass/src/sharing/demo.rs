//! `guestpass demo`: a whole session on this machine, as the person who
//! shares sees it. A sample project whose build fails is made for it, the
//! dashboard opens, and a script plays the guest: it opens the guestpass
//! you create, waits for your approval, and uses what you gave it.
//!
//! Nothing leaves the machine. The session and the guest reach each other
//! over the loopback address, with no relay and no gateway, and the guest
//! is a script, not an AI model.

use super::{
    Expose, Host, Ticket, expose_session,
    network::{self, Request},
    remote, validate_command_isolation,
};
use anyhow::Result;
use guestpass_manifest::{Item, Target};
use guestpass_session::room::{now, public};
use std::{sync::Arc, time::Duration};
use tenuo::SigningKey;

/// The sample: the build on the example pass of the gateway's front page.
const SAMPLE: &[(&str, &str)] = &[
    (
        "package.json",
        include_str!("../../../../deploy/demo/project/package.json"),
    ),
    (
        "package-lock.json",
        include_str!("../../../../deploy/demo/project/package-lock.json"),
    ),
    (
        "build.log",
        include_str!("../../../../deploy/demo/project/build.log"),
    ),
];
/// In the sample, so nobody takes it for a project of their own.
const NOTE: (&str, &str) = (
    ".guestpass-demo",
    "Made by `guestpass demo`. Delete this folder when you are done with it.\n",
);
/// The one command the sample offers, where this machine can confine it.
const COMMAND: [&str; 2] = ["node", "--version"];
/// Time between the guest's calls, so they can be followed.
const PACE: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 900 });

/// Makes the sample and runs a session on it, with the scripted guest.
/// The dashboard opens in a browser when `open` is set.
pub async fn run(open: bool) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut suffix = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut suffix);
    let name: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let project = std::env::temp_dir().join(format!("guestpass-demo-{name}"));
    std::fs::DirBuilder::new().mode(0o700).create(&project)?;
    for (file, text) in SAMPLE.iter().chain([&NOTE]) {
        std::fs::write(project.join(file), text)?;
    }
    // A command is offered where Node is installed and this machine can
    // confine what a shared command does. The demo works without one.
    let tools = crate::dev::tool_context(Some(project.clone()))?;
    let node = tools
        .env
        .get("PATH")
        .into_iter()
        .flat_map(std::env::split_paths)
        .any(|dir| dir.join(COMMAND[0]).is_file());
    let command = match node && validate_command_isolation(&tools).is_ok() {
        true => COMMAND.iter().map(|word| word.to_string()).collect(),
        false => Vec::new(),
    };
    eprintln!(
        "\nguestpass demo: a whole session on this machine. Nothing is sent anywhere.\n\n\
A sample project whose build fails is in {}.\n\
You own this machine. A script plays a remote AI agent that asks to use\n\
part of it.\n",
        project.display()
    );
    expose_session(
        Expose {
            grants: Default::default(),
            project,
            reads: SAMPLE.iter().map(|(file, _)| file.to_string()).collect(),
            runs: Vec::new(),
            servers: Vec::new(),
            ssh_sign_in: Vec::new(),
            ssh_key: None,
            ssh_sign_in_without_asking: false,
            read_dirs: Vec::new(),
            lists: Vec::new(),
            env_info: false,
            no_auto: false,
            upstreams: None,
            gateway: None,
            seconds: Some(1800),
            evidence: None,
            evidence_dir: None,
            control_file: None,
            open,
            public_demo: None,
            request: None,
            approve_trusted: false,
            admit: vec![],
            owner: None,
            allow_requests: false,
            telegram: false,
            save: None,
            preset: None,
            github: None,
            pr: None,
            allow_comments: false,
            github_token_file: None,
            github_api_url: None,
            listen: false,
            keep_listening: false,
            command,
            demo: true,
        },
        None,
    )
    .await
}

/// How long the dashboard is given to fetch the record once the session
/// has ended. A page that was closed never asks.
const FETCH: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 60 });

/// The guest's part, said step by step on the terminal. It lasts until the
/// owner ends the session on the dashboard and the page has fetched the
/// record it downloads, so that ending the command does not cut that off.
pub(super) async fn guest(host: Arc<Host>, session: iroh::EndpointAddr) {
    if let Err(error) = play(&host, session).await {
        eprintln!("\n   The demo's agent stopped: {error}");
    }
    while host.room.lock().await.live().is_ok() {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let sent = || host.record_sent.load(std::sync::atomic::Ordering::SeqCst);
    let _ = tokio::time::timeout(FETCH, async {
        while !sent() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    // The answer that carries the record is on its way.
    tokio::time::sleep(Duration::from_millis(if cfg!(test) { 0 } else { 1000 })).await;
}

async fn play(host: &Arc<Host>, session: iroh::EndpointAddr) -> Result<()> {
    let endpoint = network::local_endpoint(Some(session)).await?;
    let key = SigningKey::generate();
    eprintln!(
        "\n1. On the dashboard, tick what the agent may use, give the guestpass a name\n   and create it. Leave something unticked to see it refused."
    );
    // The link you would send. Here the guest takes it as soon as it exists.
    let ticket = loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let room = host.room.lock().await;
        if room.live().is_err() {
            return Ok(());
        }
        if let Some(invitation) = room.invitations.values().find(|i| i.claim_by > now()) {
            break Ticket {
                version: 2,
                endpoint: host.endpoint.clone(),
                root: room.root(),
                id: invitation.id.clone(),
                secret: Some(invitation.secret.clone()),
            };
        }
    };
    network::rpc(
        &endpoint,
        &ticket,
        &key,
        Request::Claim {
            invitation: ticket.id.clone(),
            secret: ticket.secret.clone().unwrap_or_default(),
        },
    )
    .await?;
    eprintln!(
        "\n   The agent opened the guestpass. Nothing is shared yet: it is asking.\n   Its key: {}\n\n\
2. On the dashboard, under \"Approve or refuse\", check that the key shown is\n   this one, and approve.",
        public(&key.public_key()).0
    );
    let mut status = loop {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let asked = Request::Status {
            grant: ticket.id.clone(),
        };
        match network::rpc(&endpoint, &ticket, &key, asked).await {
            Ok(status) if status.get("grant").is_some() => break status,
            Ok(status) if status.get("pending").is_some() => {}
            _ if host.room.lock().await.live().is_err() => return Ok(()),
            _ => {
                eprintln!(
                    "\n   You refused the agent, and that is all a refusal takes: it got nothing.\n\n\
3. End the session on the dashboard. This command then ends by itself."
                );
                return Ok(());
            }
        }
    };
    eprintln!(
        "\n   Approved. The agent now uses what you gave it. Each call appears\n   under \"What happened\" on the dashboard.\n"
    );
    let mut first = true;
    loop {
        // One look at the project with what the guestpass holds now. What
        // the session offers is read each time: the owner can add to it.
        let offered: Vec<Item> = host.room.lock().await.manifest().items.clone();
        let granted = remote::items(&status)?;
        let mut read = Vec::new();
        let mut whole = true;
        for item in &offered {
            tokio::time::sleep(PACE).await;
            if host.room.lock().await.live().is_err() {
                return Ok(());
            }
            let what = match &item.target {
                Target::Read { path, .. } => format!("read {path}"),
                Target::Run { argv, .. } => format!("run {}", argv.join(" ")),
                _ => continue,
            };
            let given = granted.iter().any(|g| g.id == item.id);
            let answer = remote::call(
                &endpoint,
                &ticket,
                &key,
                &status,
                item,
                serde_json::json!({}),
            )
            .await;
            match answer {
                Ok(result) if given => {
                    let output: serde_json::Value = result["content"][0]["text"]
                        .as_str()
                        .and_then(|text| serde_json::from_str(text).ok())
                        .unwrap_or_default();
                    let detail = match &item.target {
                        Target::Read { path, .. } => {
                            read.push(path.clone());
                            format!("{} characters", output["chars"].as_u64().unwrap_or(0))
                        }
                        _ => output["stdout"]
                            .as_str()
                            .and_then(|out| out.lines().next())
                            .unwrap_or("done")
                            .to_string(),
                    };
                    eprintln!("   {what:<26} {detail}");
                }
                // Something this guestpass holds gave no result. If the
                // guest's access is as it was, the call itself failed, such
                // as a file that is gone, and the guest goes on. If not,
                // the owner changed or ended it in the meantime, and what
                // happened is said below, from the host's own word.
                _ if given => {
                    let now = remote::status(&endpoint, &ticket, &key).await;
                    if now.is_ok_and(|now| now["grant"]["id"] == status["grant"]["id"]) {
                        eprintln!("   {what:<26} failed on your machine: no result");
                        continue;
                    }
                    whole = false;
                    break;
                }
                _ => eprintln!("   {what:<26} refused: not in this guestpass"),
            }
        }
        if whole {
            let all = SAMPLE
                .iter()
                .all(|(file, _)| read.iter().any(|r| r == file));
            eprintln!(
                "\n   {}",
                match all {
                    true =>
                        "What the agent would report: package.json asks for buildkit 3, the\n   lockfile still installs 2.8.1, and the build log shows the charts plugin\n   refusing anything below 3. The install is older than package.json.",
                    false =>
                        "The agent could not see the whole picture: it needs package.json, the\n   lockfile and the build log to compare them.",
                }
            );
        }
        if first {
            eprintln!(
                "\n3. Look around the dashboard. \"Change access\" gives the agent more or less\n   without a new guestpass, and \"End access\" stops it: the agent here reacts\n   to both. When you are done, end the session. That stops all access and\n   downloads the signed record, and this command then ends by itself."
            );
            first = false;
        }
        // Until the owner changes or ends this guest's access.
        let had = status["grant"]["id"].clone();
        status = loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            match remote::status(&endpoint, &ticket, &key).await {
                Ok(now) if now["grant"]["id"] != had => break now,
                Ok(_) => {}
                Err(error) => {
                    match error.downcast_ref::<remote::AccessEnded>().map(|e| e.0) {
                        Some("access_revoked") => eprintln!(
                            "\n   You ended the agent's access. It can make no further call.\n   What it already received stays with it."
                        ),
                        Some("access_expired") => eprintln!(
                            "\n   This guestpass has run out of time: the agent's access ended by itself.\n   A new guestpass would give it more."
                        ),
                        _ => {}
                    }
                    return Ok(());
                }
            }
        };
        eprintln!("\n   You changed the agent's access. It goes on with what it holds now:\n");
    }
}

/// Said once the session has ended.
pub(super) async fn closing(host: &Host) {
    let root = host.room.lock().await.root().0;
    let project = host.tools().project_root;
    eprintln!(
        "\nThe session has ended, and the agent's access with it.\n\n\
The record is your machine's signed account of what you approved and every call.\n\
Check it with:\n\n  guestpass verify-session {} --root {root}\n\n\
The sample project is in {}. Delete the folder when you are done with it.\n\n\
To use it for real:\n\n\
\x20 A failed CI job       https://guest.tenuo.ai/guides/ci-debugging\n\
\x20 A container or VPS    https://guest.tenuo.ai/guides/throwaway-box\n\
\x20 A person helping you  guestpass expose . --via https://guest.tenuo.ai --open\n",
        crate::dev::demo::sh_quote(&host.evidence),
        project.display()
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use guestpass_manifest::{Manifest, PolicyRef};
    use guestpass_session::room::Room;

    /// How many entries of `kind` the session's record holds.
    async fn recorded(host: &Host, kind: &str) -> usize {
        let room = host.room.lock().await;
        let events = room.evidence().events;
        events.iter().filter(|e| e.event.kind == kind).count()
    }

    async fn until(host: &Host, kind: &str, count: usize) {
        tokio::time::timeout(Duration::from_secs(20), async {
            while recorded(host, kind).await < count {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {count} {kind} entries"));
    }

    /// The scripted guest opens the guestpass the owner creates, waits to
    /// be approved, uses what it was given and is refused the rest, goes
    /// on after a change of access, and stops when the session ends.
    #[tokio::test]
    async fn the_guest_follows_what_the_owner_does() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for (file, text) in SAMPLE {
            std::fs::write(root.join(file), text).unwrap();
        }
        let tools = guestpass_tools::RunContext {
            project_root: root.clone(),
            home: root.clone(),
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
        };
        let targets = SAMPLE
            .iter()
            .map(|(file, _)| super::super::validate_read_target(&tools, file).unwrap())
            .collect();
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![("selected".into(), targets)],
        )
        .unwrap();
        let room = Room::new(manifest, 600).unwrap();
        let evidence = root.join("record.json");
        super::super::private_write(
            &evidence,
            &serde_json::to_vec_pretty(&room.evidence()).unwrap(),
        )
        .unwrap();
        let endpoint = network::local_endpoint(None).await.unwrap();
        let host = Arc::new(Host {
            room: tokio::sync::Mutex::new(room),
            tools: std::sync::RwLock::new(tools),
            never: super::super::NeverList {
                file: root.join("never-share"),
                patterns: Default::default(),
            },
            endpoint: endpoint.id().to_string(),
            control: "unused".into(),
            evidence,
            execution: tokio::sync::Semaphore::new(4),
            connections: Arc::new(tokio::sync::Semaphore::new(network::CONNECTIONS)),
            retain_evidence: std::sync::atomic::AtomicBool::new(false),
            record_sent: std::sync::atomic::AtomicBool::new(false),
            upstreams: Default::default(),
            gateway: None,
            request: None,
            listen: None,
            owner: None,
            wants: std::sync::Mutex::new(Vec::new()),
            asks_guest: false,
            answer_where: std::sync::OnceLock::new(),
        });
        let serving = tokio::spawn(network::serve(endpoint.clone(), host.clone()));
        let guest = tokio::spawn(guest(host.clone(), endpoint.addr()));

        // The owner makes a guestpass for two of the three files.
        host.room
            .lock()
            .await
            .invite("Dana".into(), [1, 3].into(), 300, 60, 0)
            .unwrap();
        let asked = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(id) = host.room.lock().await.pending.keys().next() {
                    break id.clone();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(recorded(&host, "completed").await, 0);
        host.room.lock().await.decide(&asked, true).unwrap();
        // Two files read, and the one left out refused.
        until(&host, "completed", 2).await;
        until(&host, "denied", 1).await;

        // More access: the guest reads all three.
        let grant = {
            let room = host.room.lock().await;
            room.grants.keys().next().unwrap().clone()
        };
        host.room
            .lock()
            .await
            .reissue(&grant, [1, 2, 3].into(), 300)
            .unwrap();
        until(&host, "completed", 5).await;
        assert_eq!(recorded(&host, "denied").await, 1);

        // A file added during the session, and given: the guest reads it.
        std::fs::write(root.join("notes.txt"), "added later\n").unwrap();
        let added = {
            let tools = host.tools();
            super::super::validate_read_target(&tools, "notes.txt").unwrap()
        };
        let grant = {
            let mut room = host.room.lock().await;
            room.add_items("dashboard", vec![added]).unwrap();
            room.grants
                .iter()
                .find(|(id, _)| room.active(id).is_ok())
                .map(|(id, _)| id.clone())
                .unwrap()
        };
        host.room
            .lock()
            .await
            .reissue(&grant, [1, 2, 3, 4].into(), 300)
            .unwrap();
        until(&host, "completed", 9).await;

        // A file that is gone fails by itself. The guest goes on with the
        // rest: three of the four are read on the next pass.
        std::fs::remove_file(root.join("build.log")).unwrap();
        let grant = {
            let room = host.room.lock().await;
            room.grants
                .iter()
                .find(|(id, _)| room.active(id).is_ok())
                .map(|(id, _)| id.clone())
                .unwrap()
        };
        host.room
            .lock()
            .await
            .reissue(&grant, [1, 2, 3, 4].into(), 300)
            .unwrap();
        until(&host, "completed", 12).await;

        // The session ends. The guest's part lasts until the dashboard has
        // fetched the record, and ends then.
        host.room.lock().await.close().unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(!guest.is_finished());
        host.record_sent
            .store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(20), guest)
            .await
            .unwrap()
            .unwrap();
        serving.abort();
        endpoint.close().await;
    }
}

//! One more item, asked for by a guest and answered by the owner from
//! another machine.
//!
//! A session started with `--owner KEY` takes such requests. The guest's
//! agent names a file, a folder to list or an exact command, with a reason.
//! The request is checked as the same item would be when the owner names
//! it, and waits. The holder of KEY answers over the session's own
//! connection: on a yes the item joins the session and the guest's
//! guestpass is replaced by one that holds it too.
use super::{Host, validate_list_target, validate_read_target, validate_run_target};
use anyhow::{Result, bail, ensure};
use guestpass_manifest::Target;
use guestpass_session::{
    messages::B64,
    room::{Room, now, random_id},
};
use serde_json::{Value, json};

/// Requests one guest may have waiting at a time.
const WAITING: usize = 4;
/// Refusals after which a guest's requests are no longer taken.
const REFUSALS: usize = 3;
/// Requests kept in all, answered ones included.
const KEPT: usize = 256;

#[derive(Clone)]
enum State {
    Waiting,
    Approved(u32),
    Refused,
}

#[derive(Clone)]
pub(super) struct Want {
    id: String,
    /// The guestpass the guest named: the one it was first given.
    grant: String,
    holder: B64,
    name: String,
    target: Target,
    what: String,
    reason: String,
    since: u64,
    state: State,
}

fn describe(target: &Target) -> String {
    match target {
        Target::Read { path, .. } => format!("read {path}"),
        Target::List { path, .. } => format!("list {path}"),
        Target::Run { argv, params, .. } => {
            let command = serde_json::to_string(argv).unwrap_or_else(|_| "[]".into());
            if params.is_empty() {
                format!("run {command}")
            } else {
                let constraints = serde_json::to_string(params).expect("parameter specs serialize");
                format!("run {command} with parameters {constraints}")
            }
        }
        Target::Stat { path } => format!("stat {path}"),
        Target::EnvInfo => "tool versions".into(),
        Target::Mcp { server, tool, .. } => format!("tool {server}/{tool}"),
        target @ Target::Remote { .. } => format!(
            "run {}",
            guestpass_manifest::remote_summary(target).unwrap_or_default()
        ),
        target @ Target::SignIn { .. } => {
            guestpass_manifest::sign_in_summary(target).unwrap_or_default()
        }
    }
}

/// What the guest asks to do, said for the person who answers. A command
/// is its exact words as JSON, so where one word ends shows.
fn asks_to(target: &Target) -> String {
    match target {
        Target::Read { path, .. } => format!("read the file {path}"),
        Target::List { path, .. } => format!("list the file names under {path}"),
        target @ Target::Run { .. } => describe(target),
        other => describe(other),
    }
}

/// The guestpass that `grant` has become, if `holder` holds it.
fn current<'a>(
    room: &'a Room,
    grant: &str,
    holder: &B64,
) -> Result<&'a guestpass_session::room::Grant> {
    let mut id = grant;
    for _ in 0..64 {
        match room.replacements.get(id) {
            Some(next) => id = next,
            None => break,
        }
    }
    let grant = room.active(id)?;
    ensure!(grant.holder == *holder, "wrong holder");
    Ok(grant)
}

fn text(value: &str, most: usize, what: &str) -> Result<String> {
    let value = value.trim();
    ensure!(
        !value.is_empty() && value.len() <= most && guestpass_manifest::is_one_line(value),
        "{what} must be one line of at most {most} bytes"
    );
    Ok(value.to_string())
}

/// A request that cannot be taken, said in words a guest may read: a
/// guest is told nothing else about why, as with any refusal.
fn not_possible(message: &str) -> Value {
    json!({"state":"not_possible","message":message})
}

/// What a question was about: the very item the host resolved, for this
/// guestpass as it stands, with the reason shown. A yes counts only while
/// the request still comes to this.
fn seen(target: &Target, grant: &str, reason: &str) -> String {
    use sha2::{Digest, Sha256};
    let about = json!({"target":target, "grant":grant, "reason":reason});
    data_encoding::BASE64URL_NOPAD.encode(&Sha256::digest(about.to_string().as_bytes()))
}

/// A guest asks for one more item. In a session whose guests answer their
/// own requests, `asked_user` is what the person at the guest's keyboard
/// said when its guestpass asked them, with the `seen` of that question;
/// with none, the request is checked and the guestpass is told what to ask
/// (`"state":"ask"`). Elsewhere it counts for nothing: the owner answers.
#[allow(clippy::too_many_arguments)]
pub(super) async fn ask(
    host: &Host,
    holder: &B64,
    grant: &str,
    kind: &str,
    path: Option<&str>,
    argv: Vec<String>,
    reason: &str,
    asked_user: Option<(bool, String)>,
) -> Result<Value> {
    // Verify the active grant and holder before touching the filesystem so
    // an unauthenticated caller cannot probe paths or trigger scans.
    {
        let room = host.room.lock().await;
        let held = current(&room, grant, holder)?;
        if held.parent.is_some() {
            return Ok(not_possible(
                "Delegated guestpasses cannot request more items.",
            ));
        }
    }
    if host.owner.is_none() && !host.asks_guest {
        return Ok(not_possible(
            "This session takes no requests for more. Ask the owner to offer it.",
        ));
    }
    let asked_user = asked_user.filter(|_| host.asks_guest);
    let Ok(reason) = text(reason, 300, "the reason") else {
        return Ok(not_possible(
            "Give a reason: one line of at most 300 bytes.",
        ));
    };
    // Checked now, as it would be were the owner to name it: what may not
    // be offered is refused before anyone is asked.
    let tools = host.tools();
    if kind == "run" && super::validate_command_isolation(&tools).is_err() {
        return Ok(not_possible(
            "This host cannot run commands for a guest. Ask for files or folder listings.",
        ));
    }
    let checked: Result<Target> = async {
        Ok(match kind {
            "file" => validate_read_target(&tools, &text(path.unwrap_or(""), 1024, "the path")?)?,
            "list" => {
                validate_list_target(&tools, &text(path.unwrap_or(""), 1024, "the path")?).await?
            }
            "run" => {
                ensure!(
                    !argv.is_empty()
                        && argv.len() <= 32
                        && argv
                            .iter()
                            .all(|word| word.len() <= 512 && guestpass_manifest::is_one_line(word)),
                    "a command is 1 to 32 single-line words of at most 512 bytes"
                );
                validate_run_target(&tools, argv)?
            }
            _ => bail!("kind is one of file, list, run"),
        })
    }
    .await;
    let Ok(target) = checked else {
        return Ok(not_possible(
            "This cannot be offered: the kind is file, list or run, and the path or command must be one the host can share (inside the project, not a file that holds secrets, and present on the host).",
        ));
    };
    // Said as the host resolved it, on one line: a name a link leads to
    // cannot carry control or direction characters into the question.
    let what = describe(&target);
    let to = asks_to(&target);
    if !guestpass_manifest::is_one_line(&what) || !guestpass_manifest::is_one_line(&to) {
        return Ok(not_possible(
            "This cannot be offered: its name cannot be shown on one line.",
        ));
    }
    let (id, settled) = {
        let mut room = host.room.lock().await;
        let held = current(&room, grant, holder)?;
        if held.parent.is_some() {
            return Ok(not_possible(
                "Delegated guestpasses cannot request more items.",
            ));
        }
        let offered = room
            .manifest()
            .items
            .iter()
            .find(|item| item.target == target)
            .map(|item| item.id);
        if let Some(item) = offered.filter(|item| held.items.contains(item)) {
            return Ok(json!({"state":"offered","item":item}));
        }
        let (name, current_id) = (held.name.clone(), held.id.clone());
        let (held_items, held_expires) = (held.items.clone(), held.expires);
        let mut wants = host.wants.lock().unwrap_or_else(|e| e.into_inner());
        let of_holder = |state: fn(&State) -> bool| {
            wants
                .iter()
                .filter(|want| want.holder == *holder && state(&want.state))
                .count()
        };
        if of_holder(|state| matches!(state, State::Refused)) >= REFUSALS {
            return Ok(not_possible(
                "Several requests were refused. No more are taken in this session.",
            ));
        }
        if let Some(same) = wants.iter().find(|want| {
            want.holder == *holder && want.target == target && matches!(want.state, State::Waiting)
        }) {
            return Ok(json!({"state":"waiting","want":same.id}));
        }
        if of_holder(|state| matches!(state, State::Waiting)) >= WAITING {
            return Ok(not_possible(
                "Several requests already wait for the owner. Wait for an answer first.",
            ));
        }
        if wants.len() >= KEPT {
            return Ok(not_possible(
                "This session takes no more requests for more.",
            ));
        }
        // Answered at the guest's own keyboard. Its guestpass first asks
        // whether the request can be taken, and is told what to put to its
        // user, as the host resolved it. Nothing is recorded yet.
        // A yes counts only for what its question showed: if the request
        // now comes to something else (a link that leads elsewhere, a
        // guestpass replaced meanwhile), the person is asked again.
        let seen = seen(&target, &current_id, &reason);
        let asked_user = match asked_user {
            Some((true, about)) if about != seen => {
                return Ok(json!({"state":"ask", "asks_to":to, "reason":reason,
                                 "seen":seen, "changed":true}));
            }
            asked_user => asked_user.map(|(yes, _)| yes),
        };
        if host.asks_guest && asked_user.is_none() {
            return Ok(json!({"state":"ask", "asks_to":to, "reason":reason, "seen":seen}));
        }
        // Everything an approval needs is checked before anything changes.
        if asked_user == Some(true) {
            room.may_reissue_with(&current_id, &target, 4)?;
        }
        let id = random_id();
        room.record(
            "item_requested",
            json!({"grant":current_id, "want":id, "what":what, "reason":reason}),
        )?;
        let mut want = Want {
            id: id.clone(),
            grant: grant.to_string(),
            holder: holder.clone(),
            name: name.clone(),
            target: target.clone(),
            what: what.clone(),
            reason: reason.clone(),
            since: now(),
            state: State::Waiting,
        };
        // Settled here, as it comes, and kept, so the limits above count it.
        let settled = match asked_user {
            Some(true) => {
                let (item, _) = room.add_item("guest's user", target)?;
                let mut items = held_items;
                items.insert(item);
                let left = held_expires.saturating_sub(now()).max(1);
                room.reissue(&current_id, items, left)?;
                room.record(
                    "item_request_answered",
                    json!({"want":id, "approved":true, "item":item,
                           "by":"the person at the guest's keyboard, asked by its guestpass"}),
                )?;
                eprintln!("{name} asked for one more item, and its user approved: {what}.");
                want.state = State::Approved(item);
                Some(json!({"state":"approved","item":item}))
            }
            Some(false) => {
                room.record(
                    "item_request_answered",
                    json!({"want":id, "approved":false,
                           "by":"the person at the guest's keyboard, asked by its guestpass"}),
                )?;
                want.state = State::Refused;
                Some(json!({"state":"refused"}))
            }
            None => {
                eprintln!(
                    "{name} asks for one more item: {what}. Reason given: {reason}. The owner key answers with `guestpass owner --remote`."
                );
                None
            }
        };
        wants.push(want);
        (id, settled)
    };
    host.save().await?;
    Ok(settled.unwrap_or_else(|| json!({"state":"waiting","want":id})))
}

/// How a guest's request stands.
pub(super) fn asked(host: &Host, holder: &B64, want: &str) -> Result<Value> {
    let wants = host.wants.lock().unwrap_or_else(|e| e.into_inner());
    let want = wants
        .iter()
        .find(|w| w.id == want && w.holder == *holder)
        .ok_or_else(|| anyhow::anyhow!("unknown request"))?;
    Ok(match want.state {
        State::Waiting => json!({"state":"waiting","want":want.id}),
        State::Approved(item) => json!({"state":"approved","item":item}),
        State::Refused => json!({"state":"refused"}),
    })
}

/// The owner, from another machine: what waits, and an answer to one. A
/// key that is not the owner's is refused like any stranger. The owner is
/// told why something of theirs did not work.
pub(super) async fn owner(
    host: &Host,
    holder: &B64,
    action: &str,
    id: Option<&str>,
) -> Result<Value> {
    ensure!(
        host.owner.as_ref() == Some(holder),
        "this key is not the session's owner key"
    );
    // Not `error`: a connection reads that as a refusal of the key itself.
    Ok(match answer(host, action, id).await {
        Ok(answer) => answer,
        Err(error) => json!({"ok":false, "failed":error.to_string()}),
    })
}

async fn answer(host: &Host, action: &str, id: Option<&str>) -> Result<Value> {
    let answer = match action {
        "status" => {
            let room = host.room.lock().await;
            let wants = host.wants.lock().unwrap_or_else(|e| e.into_inner());
            let list: Vec<Value> = wants
                .iter()
                .filter(|want| {
                    matches!(want.state, State::Waiting)
                        && current(&room, &want.grant, &want.holder).is_ok()
                })
                .map(|want| {
                    json!({"id":want.id, "guest":want.name, "what":want.what,
                           "reason":want.reason, "since":want.since})
                })
                .collect();
            return Ok(json!({
                "wants": list,
                "items": room.manifest().items.len(),
                "closed": room.live().is_err(),
            }));
        }
        "approve" => {
            let want_id = id.unwrap_or("");
            let mut room = host.room.lock().await;
            let want = {
                let wants = host.wants.lock().unwrap_or_else(|e| e.into_inner());
                wants
                    .iter()
                    .find(|want| want.id == want_id && matches!(want.state, State::Waiting))
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("no request with that id is waiting"))?
            };
            // Verify the requester's grant is still active and non-delegated
            // before expanding the manifest.
            let held = current(&room, &want.grant, &want.holder)?;
            ensure!(
                held.parent.is_none(),
                "delegated guestpasses cannot be reissued"
            );
            let (old, mut items) = (held.id.clone(), held.items.clone());
            let left = held.expires.saturating_sub(now()).max(1);
            // Everything the approval needs, checked before anything changes.
            room.may_reissue_with(&old, &want.target, 3)?;
            let (item, _) = room.add_item("owner", want.target.clone())?;
            items.insert(item);
            room.reissue(&old, items, left)?;
            room.record(
                "item_request_answered",
                json!({"want":want.id, "approved":true, "item":item, "by":"owner key"}),
            )?;
            {
                let mut wants = host.wants.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = wants.iter_mut().find(|entry| entry.id == want.id) {
                    entry.state = State::Approved(item);
                }
            }
            eprintln!("The owner key approved: {} (item {item}).", want.what);
            json!({"ok":true, "item":item, "what":want.what})
        }
        "deny" => {
            let want_id = id.unwrap_or("");
            let mut room = host.room.lock().await;
            let want = {
                let wants = host.wants.lock().unwrap_or_else(|e| e.into_inner());
                wants
                    .iter()
                    .find(|want| want.id == want_id && matches!(want.state, State::Waiting))
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("no request with that id is waiting"))?
            };
            room.record(
                "item_request_answered",
                json!({"want":want.id, "approved":false, "by":"owner key"}),
            )?;
            {
                let mut wants = host.wants.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = wants.iter_mut().find(|entry| entry.id == want.id) {
                    entry.state = State::Refused;
                }
            }
            eprintln!("The owner key refused: {}.", want.what);
            json!({"ok":true, "what":want.what})
        }
        _ => bail!("the owner key can ask for status, approve or deny"),
    };
    host.save().await?;
    Ok(answer)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use guestpass_manifest::{FileId, Manifest, PolicyRef};
    use guestpass_session::room::public;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use tenuo::SigningKey;

    fn test_host(
        root: &std::path::Path,
        owner_key: Option<B64>,
    ) -> (Arc<Host>, String, SigningKey) {
        test_host_with(root, owner_key, false)
    }

    fn test_host_with(
        root: &std::path::Path,
        owner_key: Option<B64>,
        asks_guest: bool,
    ) -> (Arc<Host>, String, SigningKey) {
        let offered = root.join("notes.txt");
        std::fs::write(&offered, "hello\n").unwrap();
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(&offered).unwrap();
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "files".into(),
                vec![Target::Read {
                    path: "notes.txt".into(),
                    max_bytes: 1024,
                    file_id: FileId {
                        dev: meta.dev(),
                        ino: meta.ino(),
                    },
                }],
            )],
        )
        .unwrap();
        let mut room = Room::new(manifest, 600).unwrap();
        let guest = SigningKey::generate();
        let inv = room
            .invite("guest".into(), BTreeSet::from([1]), 300, 300, 1)
            .unwrap();
        let grant_id = room
            .claim(&inv.id, &inv.secret, public(&guest.public_key()))
            .unwrap();
        room.decide(&grant_id, true).unwrap();
        let host = Arc::new(Host {
            answer_where: std::sync::OnceLock::new(),
            room: tokio::sync::Mutex::new(room),
            never: super::super::NeverList {
                file: root.join("never-share"),
                patterns: Default::default(),
            },
            tools: std::sync::RwLock::new(guestpass_tools::RunContext {
                project_root: root.canonicalize().unwrap(),
                home: root.to_path_buf(),
                isolation: guestpass_sandbox::Isolation::Seatbelt,
                launcher: guestpass_sandbox::Launcher {
                    program: "unused".into(),
                    prefix: vec![],
                },
                env: std::env::vars().filter(|(k, _)| k == "PATH").collect(),
                max_output: 1000,
                host_grant: None,
                secrets: Default::default(),
                never: None,
            }),
            endpoint: "test-endpoint".into(),
            control: "0".repeat(43),
            evidence: root.join("evidence.json"),
            execution: tokio::sync::Semaphore::new(4),
            connections: Arc::new(tokio::sync::Semaphore::new(
                crate::sharing::network::CONNECTIONS,
            )),
            retain_evidence: std::sync::atomic::AtomicBool::new(false),
            record_sent: std::sync::atomic::AtomicBool::new(false),
            upstreams: Default::default(),
            gateway: None,
            request: None,
            listen: None,
            owner: owner_key,
            wants: std::sync::Mutex::new(Vec::new()),
            asks_guest,
        });
        (host, grant_id, guest)
    }

    #[test]
    fn describe_formats_run_argv_as_json_array() {
        let a = describe(&Target::Run {
            argv: vec!["sh".into(), "-c".into(), "echo a; rm -rf /".into()],
            params: Default::default(),
            host_grants: None,
            binary_sha256: "0".repeat(64),
            cwd: ".".into(),
            env: Default::default(),
            network: guestpass_manifest::Network::Offline,
            timeout_s: 60,
        });
        let b = describe(&Target::Run {
            argv: vec![
                "sh".into(),
                "-c".into(),
                "echo".into(),
                "a; rm -rf /".into(),
            ],
            params: Default::default(),
            host_grants: None,
            binary_sha256: "0".repeat(64),
            cwd: ".".into(),
            env: Default::default(),
            network: guestpass_manifest::Network::Offline,
            timeout_s: 60,
        });
        assert_ne!(a, b);
        assert_eq!(a, r#"run ["sh","-c","echo a; rm -rf /"]"#);
    }

    #[test]
    fn command_requests_show_bounds_choices_and_argument_boundaries() {
        let target = |max| Target::Run {
            argv: vec![
                "echo".into(),
                "one argument".into(),
                "{n}".into(),
                "{choice}".into(),
            ],
            params: std::collections::BTreeMap::from([
                (
                    "n".into(),
                    guestpass_manifest::ParamSpec::Int { min: 1, max },
                ),
                (
                    "choice".into(),
                    guestpass_manifest::ParamSpec::Enum {
                        values: vec!["a b".into(), "c".into()],
                    },
                ),
            ]),
            host_grants: None,
            binary_sha256: "0".repeat(64),
            cwd: ".".into(),
            env: Default::default(),
            network: guestpass_manifest::Network::Offline,
            timeout_s: 60,
        };
        for render in [describe, asks_to] {
            let bounded = render(&target(5));
            assert!(bounded.contains(r#"["echo","one argument","{n}","{choice}"]"#));
            assert!(bounded.contains(r#""max":5"#));
            assert!(bounded.contains(r#""values":["a b","c"]"#));
            assert_ne!(bounded, render(&target(5_000_000)));
        }
    }

    #[test]
    fn text_rejects_bidi_and_line_separators() {
        for bad in [
            "ok\u{202e}spoof",
            "line1\u{2028}line2",
            "line1\u{2029}line2",
            "ansi\x1b[31mred",
            "cr\roverwrite",
            "nl\nline2",
        ] {
            assert!(text(bad, 300, "reason").is_err(), "{bad:?}");
        }
        assert_eq!(text("plain reason", 300, "reason").unwrap(), "plain reason");
    }

    #[tokio::test]
    async fn stranger_cannot_probe_paths_before_grant_auth() {
        let dir = tempfile::tempdir().unwrap();
        let owner_key = public(&SigningKey::generate().public_key());
        let (host, _, _) = test_host(dir.path(), Some(owner_key));
        std::fs::write(dir.path().join("exists.txt"), "hi\n").unwrap();
        let stranger = public(&SigningKey::generate().public_key());
        let existing = ask(
            &host,
            &stranger,
            "bogus-grant",
            "file",
            Some("exists.txt"),
            vec![],
            "probe",
            None,
        )
        .await;
        let missing = ask(
            &host,
            &stranger,
            "bogus-grant",
            "file",
            Some("does-not-exist.txt"),
            vec![],
            "probe",
            None,
        )
        .await;
        assert!(existing.is_err(), "{existing:?}");
        assert!(missing.is_err(), "{missing:?}");
    }

    #[tokio::test]
    async fn delegated_grant_cannot_request_items() {
        let dir = tempfile::tempdir().unwrap();
        let owner_key = public(&SigningKey::generate().public_key());
        let (host, parent_id, parent_key) = test_host(dir.path(), Some(owner_key));
        std::fs::write(dir.path().join("more.txt"), "more\n").unwrap();
        let child_key = SigningKey::generate();
        let child_pub = public(&child_key.public_key());
        let child_id = {
            let mut room = host.room.lock().await;
            let parent_grant = room.active(&parent_id).unwrap().clone();
            let parent_warrant: tenuo::Warrant =
                tenuo::wire::decode_base64(&parent_grant.chain[0].0).unwrap();
            let child_warrant = guestpass_authz::narrow(
                &parent_warrant,
                &parent_key,
                child_key.public_key(),
                room.manifest(),
                &BTreeSet::from([1]),
                std::time::Duration::from_secs(120),
            )
            .unwrap();
            let child_b64 = B64(tenuo::wire::encode_base64(&child_warrant).unwrap());
            let mut chain = parent_grant.chain;
            chain.push(child_b64);
            let id = room
                .delegate(
                    &parent_id,
                    &public(&parent_key.public_key()),
                    "child".into(),
                    chain,
                )
                .unwrap();
            room.decide(&id, true).unwrap();
            id
        };
        let res = ask(
            &host,
            &child_pub,
            &child_id,
            "file",
            Some("more.txt"),
            vec![],
            "need more",
            None,
        )
        .await
        .unwrap();
        assert_eq!(res["state"], "not_possible", "{res}");
    }

    #[tokio::test]
    async fn approve_after_guest_left_does_not_expand_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let owner_key = public(&SigningKey::generate().public_key());
        let (host, grant_id, guest_key) = test_host(dir.path(), Some(owner_key.clone()));
        let guest_pub = public(&guest_key.public_key());
        std::fs::write(dir.path().join("more.txt"), "more\n").unwrap();
        let asked = ask(
            &host,
            &guest_pub,
            &grant_id,
            "file",
            Some("more.txt"),
            vec![],
            "need it",
            None,
        )
        .await
        .unwrap();
        let want_id = asked["want"].as_str().unwrap().to_string();
        let items_before = host.room.lock().await.manifest().items.len();

        host.room.lock().await.leave(&grant_id, &guest_pub).unwrap();

        // Status hides requests whose requester is no longer active.
        let status = owner(&host, &owner_key, "status", None).await.unwrap();
        assert!(status["wants"].as_array().unwrap().is_empty(), "{status}");

        // Approving after departure fails without adding the item to the manifest.
        let approved = owner(&host, &owner_key, "approve", Some(&want_id))
            .await
            .unwrap();
        assert_eq!(approved["ok"], false, "{approved}");
        assert_eq!(host.room.lock().await.manifest().items.len(), items_before);
    }

    fn kinds(room: &Room, kind: &str) -> usize {
        room.evidence()
            .events
            .iter()
            .filter(|e| e.event.kind == kind)
            .count()
    }

    /// Where the guest's user answers, a request is first checked and the
    /// question said as the host resolved it, with nothing recorded. Then
    /// answers are kept, so refusals stop further requests.
    #[tokio::test]
    async fn the_guests_user_is_asked_what_the_host_resolved_and_refusals_count() {
        let dir = tempfile::tempdir().unwrap();
        let (host, grant_id, guest_key) = test_host_with(dir.path(), None, true);
        let guest = public(&guest_key.public_key());
        for name in ["a.txt", "b.txt", "c.txt", "d.txt"] {
            std::fs::write(dir.path().join(name), "x\n").unwrap();
        }
        let want = |path: &'static str, answer: Option<(bool, String)>| {
            let (host, guest, grant_id) = (host.clone(), guest.clone(), grant_id.clone());
            async move {
                ask(
                    &host,
                    &guest,
                    &grant_id,
                    "file",
                    Some(path),
                    vec![],
                    "why",
                    answer,
                )
                .await
                .unwrap()
            }
        };
        let checked = want("a.txt", None).await;
        assert_eq!(checked["state"], "ask", "{checked}");
        assert_eq!(checked["asks_to"], "read the file a.txt", "{checked}");
        assert_eq!(kinds(&*host.room.lock().await, "item_requested"), 0);
        let checked = want("missing.txt", None).await;
        assert_eq!(checked["state"], "not_possible", "{checked}");

        for path in ["a.txt", "b.txt", "c.txt"] {
            assert_eq!(
                want(path, Some((false, String::new()))).await["state"],
                "refused"
            );
        }
        let after = want("d.txt", None).await;
        assert_eq!(after["state"], "not_possible", "{after}");
        assert_eq!(kinds(&*host.room.lock().await, "item_request_answered"), 3);
    }

    /// An approval that the session has no room for changes nothing: no
    /// item is added and nothing is recorded for it.
    #[tokio::test]
    async fn an_approval_without_room_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (host, grant_id, guest_key) = test_host_with(dir.path(), None, true);
        let guest = public(&guest_key.public_key());
        let mut stopped = None;
        for n in 0..80 {
            let path = format!("f{n}.txt");
            std::fs::write(dir.path().join(&path), "x\n").unwrap();
            let before = {
                let room = host.room.lock().await;
                (room.manifest().items.len(), room.evidence().events.len())
            };
            let checked = ask(
                &host,
                &guest,
                &grant_id,
                "file",
                Some(&path),
                vec![],
                "why",
                None,
            )
            .await
            .unwrap();
            let seen = checked["seen"].as_str().unwrap().to_string();
            let answer = ask(
                &host,
                &guest,
                &grant_id,
                "file",
                Some(&path),
                vec![],
                "why",
                Some((true, seen)),
            )
            .await;
            if answer.is_err() {
                let room = host.room.lock().await;
                assert_eq!(
                    (room.manifest().items.len(), room.evidence().events.len()),
                    before
                );
                stopped = Some(n);
                break;
            }
        }
        assert!(stopped.is_some(), "the guest limit was never reached");
    }

    /// A guest in a session the owner answers cannot answer for the owner.
    #[tokio::test]
    async fn a_guest_cannot_answer_for_the_owner() {
        let dir = tempfile::tempdir().unwrap();
        let owner_key = public(&SigningKey::generate().public_key());
        let (host, grant_id, guest_key) = test_host(dir.path(), Some(owner_key));
        std::fs::write(dir.path().join("more.txt"), "more\n").unwrap();
        let asked = ask(
            &host,
            &public(&guest_key.public_key()),
            &grant_id,
            "file",
            Some("more.txt"),
            vec![],
            "need it",
            Some((true, String::new())),
        )
        .await
        .unwrap();
        assert_eq!(asked["state"], "waiting", "{asked}");
    }

    /// A yes counts only for what its question showed. If the request
    /// comes to another file by the time the answer arrives, nothing is
    /// granted and the user is to be asked again.
    #[tokio::test]
    async fn a_yes_counts_only_for_what_was_shown() {
        let dir = tempfile::tempdir().unwrap();
        let (host, grant_id, guest_key) = test_host_with(dir.path(), None, true);
        let guest = public(&guest_key.public_key());
        std::fs::write(dir.path().join("shown.txt"), "shown\n").unwrap();
        std::fs::write(dir.path().join("other.txt"), "other\n").unwrap();
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink("shown.txt", &link).unwrap();
        let want = |answer: Option<(bool, String)>| {
            let (host, guest, grant_id) = (host.clone(), guest.clone(), grant_id.clone());
            async move {
                ask(
                    &host,
                    &guest,
                    &grant_id,
                    "file",
                    Some("link.txt"),
                    vec![],
                    "why",
                    answer,
                )
                .await
                .unwrap()
            }
        };
        let checked = want(None).await;
        assert_eq!(checked["state"], "ask", "{checked}");
        let seen = checked["seen"].as_str().unwrap().to_string();

        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("other.txt", &link).unwrap();
        let items = host.room.lock().await.manifest().items.len();
        let answer = want(Some((true, seen.clone()))).await;
        assert_eq!(answer["state"], "ask", "{answer}");
        assert_eq!(answer["changed"], true, "{answer}");
        assert_eq!(host.room.lock().await.manifest().items.len(), items);
        assert_eq!(kinds(&*host.room.lock().await, "item_requested"), 0);

        // Asked again about what it comes to now, a yes counts.
        let now = answer["seen"].as_str().unwrap().to_string();
        assert_ne!(now, seen);
        assert_eq!(want(Some((true, now))).await["state"], "approved");
    }

    /// An owner's answer that fails says why, in a field a connection does
    /// not take for a refusal of the key.
    #[tokio::test]
    async fn an_owner_answer_that_fails_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let owner_key = public(&SigningKey::generate().public_key());
        let (host, _, _) = test_host(dir.path(), Some(owner_key.clone()));
        let answered = owner(&host, &owner_key, "approve", Some("no-such-request"))
            .await
            .unwrap();
        assert_eq!(answered["ok"], false, "{answered}");
        assert!(answered.get("error").is_none(), "{answered}");
        assert!(
            answered["failed"].as_str().unwrap().contains("no request"),
            "{answered}"
        );
    }

    #[tokio::test]
    async fn concurrent_approve_and_deny_settle_once() {
        let dir = tempfile::tempdir().unwrap();
        let owner_key = public(&SigningKey::generate().public_key());
        let (host, grant_id, guest_key) = test_host(dir.path(), Some(owner_key.clone()));
        let guest_pub = public(&guest_key.public_key());
        std::fs::write(dir.path().join("more.txt"), "more\n").unwrap();
        let asked = ask(
            &host,
            &guest_pub,
            &grant_id,
            "file",
            Some("more.txt"),
            vec![],
            "need it",
            None,
        )
        .await
        .unwrap();
        let want_id = asked["want"].as_str().unwrap().to_string();

        let (a, b) = tokio::join!(
            owner(&host, &owner_key, "approve", Some(&want_id)),
            owner(&host, &owner_key, "deny", Some(&want_id)),
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        let ok_count = usize::from(a["ok"] == true) + usize::from(b["ok"] == true);
        assert_eq!(ok_count, 1, "a={a} b={b}");

        let answered_events = host
            .room
            .lock()
            .await
            .evidence()
            .events
            .iter()
            .filter(|e| e.event.kind == "item_request_answered")
            .count();
        assert_eq!(answered_events, 1);
    }
}

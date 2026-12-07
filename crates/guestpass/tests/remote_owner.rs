//! The owner of a session answers from another machine, under a key of
//! their own: a guest asks for one more item, and `guestpass owner
//! --remote` says yes or no. Each side is the guestpass binary itself, in
//! its own process, found through the public relay as real ones are.
#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

const GUESTPASS: &str = env!("CARGO_BIN_EXE_guestpass");

/// The lines a child writes to one of its outputs, as they come.
fn lines(output: impl std::io::Read + Send + 'static) -> Receiver<String> {
    let (send, receive) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            let Ok(line) = line else { break };
            if send.send(line).is_err() {
                break;
            }
        }
    });
    receive
}

/// All a child wrote to an output, once it has exited: what is still on
/// its way from the reader, up to the end of the output.
fn drain(output: &Receiver<String>) -> String {
    let mut said = Vec::new();
    while let Ok(line) = output.recv_timeout(Duration::from_secs(10)) {
        said.push(line);
    }
    said.join("\n")
}

/// Kills a child that is still running when the test ends, however it ends.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An MCP client over a child's standard input and output.
struct Guest {
    stdin: ChildStdin,
    answers: Receiver<String>,
    next: u64,
}

impl Guest {
    fn send(&mut self, message: &Value) {
        writeln!(self.stdin, "{message}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn ask(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let line = self
                .answers
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no answer to {method}"));
            let answer: Value = serde_json::from_str(&line).unwrap();
            if answer["id"] == id {
                return answer;
            }
        }
    }

    /// A tool's result: its text, read as JSON, and whether it is an error.
    fn tool(&mut self, name: &str, arguments: Value) -> (Value, bool) {
        let answer = self.ask("tools/call", json!({"name": name, "arguments": arguments}));
        if let Some(error) = answer.get("error") {
            return (error.clone(), true);
        }
        let result = &answer["result"];
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        let value = serde_json::from_str(text).unwrap_or_else(|_| json!(text));
        (value, result["isError"] == true)
    }
}

/// What `guestpass owner --remote` printed, under the key in `identity`.
fn owner(home: &Path, line: &str, identity: &Path, args: &[&str]) -> String {
    let out = Command::new(GUESTPASS)
        .args(["owner", "--remote", line, "--identity"])
        .arg(identity)
        .args(args)
        .env("HOME", home)
        .output()
        .unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The id of the request that waits for the owner, once it is there.
fn waiting(home: &Path, line: &str, identity: &Path) -> String {
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let said = owner(home, line, identity, &["requests"]);
        if let Some(asked) = said.lines().find(|l| l.contains(" asks: ")) {
            return asked.split_whitespace().next().unwrap().to_string();
        }
        assert!(Instant::now() < until, "the owner saw no request: {said}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn key(home: &Path, file: &Path) -> String {
    let made = Command::new(GUESTPASS)
        .args(["identity", "--out"])
        .arg(file)
        .env("HOME", home)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let public = String::from_utf8(made.stdout).unwrap();
    public.lines().last().unwrap().trim().to_string()
}

#[test]
fn the_owner_key_answers_requests_for_more_from_another_machine() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let home = base.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(project.join("notes.txt"), "offered at the start\n").unwrap();
    std::fs::write(project.join("src/more.txt"), "asked for later\n").unwrap();
    std::fs::write(project.join(".env"), "TOKEN=abc\n").unwrap();
    let (guest_key, owner_key) = (home.join("guest.key"), home.join("owner.key"));
    let (guest_public, owner_public) = (key(&home, &guest_key), key(&home, &owner_key));

    // One key cannot both ask and answer.
    let both = Command::new(GUESTPASS)
        .arg("expose")
        .arg(&project)
        .args(["--no-auto", "--read", "notes.txt"])
        .args(["--admit", &guest_public, "--owner", &guest_public])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(!both.status.success());
    assert!(
        String::from_utf8_lossy(&both.stderr).contains("name the same key"),
        "{both:?}"
    );

    let record = base.join("record.json");
    let mut host = Command::new(GUESTPASS)
        .arg("expose")
        .arg(&project)
        .args(["--no-auto", "--seconds", "180"])
        .arg("--control-file")
        .arg(base.join("owner.json"))
        .arg("--evidence")
        .arg(&record)
        .args(["--read", "notes.txt"])
        .args(["--admit", &guest_public, "--owner", &owner_public])
        .env("HOME", &home)
        .current_dir(&project)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let host_out = lines(host.stdout.take().unwrap());
    let host_err = lines(host.stderr.take().unwrap());
    let mut host = Running(host);

    // The line for the guest, and the line for the owner.
    let until = Instant::now() + Duration::from_secs(60);
    let (mut ticket, mut owner_line) = (None, None);
    while ticket.is_none() || owner_line.is_none() {
        if let Ok(line) = host_out.recv_timeout(Duration::from_millis(200)) {
            if let Some(rest) = line.strip_prefix("guestpass connect ") {
                ticket = rest.split_whitespace().next().map(str::to_string);
            }
            if let Some(rest) = line.strip_prefix("guestpass owner --remote ") {
                owner_line = rest.split_whitespace().next().map(str::to_string);
            }
        }
        if let Some(status) = host.0.try_wait().unwrap() {
            panic!(
                "the session ended before it started ({status}):\n{}",
                drain(&host_err)
            );
        }
        assert!(Instant::now() < until, "the session printed no lines");
    }
    let (ticket, owner_line) = (ticket.unwrap(), owner_line.unwrap());

    let mut connect = Command::new(GUESTPASS)
        .args(["connect", &ticket, "--identity"])
        .arg(&guest_key)
        .env("HOME", &home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut guest = Guest {
        stdin: connect.stdin.take().unwrap(),
        answers: lines(connect.stdout.take().unwrap()),
        next: 0,
    };
    let _connect = Running(connect);
    guest.ask(
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "remote-owner-test", "version": "0"}}),
    );
    guest.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let (status, _) = guest.tool("guestpass_status", json!({}));
        if status["items"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
        {
            assert_eq!(status["can_request"], true, "{status}");
            break;
        }
        assert!(Instant::now() < until, "nothing was granted: {status}");
        std::thread::sleep(Duration::from_millis(300));
    }
    let tools = guest.ask("tools/list", json!({}));
    assert!(
        tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "guestpass_request_item"),
        "{tools}"
    );

    // A key that is not the owner's is told nothing.
    let stranger = owner(&home, &owner_line, &guest_key, &["requests"]);
    assert!(stranger.contains("refused this key"), "{stranger}");
    assert!(owner(&home, &owner_line, &owner_key, &["requests"]).contains("No request waits"),);

    // What may not be offered is not put to the owner at all.
    for path in [".env", "../outside.txt", "missing.txt"] {
        let (said, refused) = guest.tool(
            "guestpass_request_item",
            json!({"kind": "file", "path": path, "reason": "to look"}),
        );
        assert!(refused, "{path}: {said}");
    }
    assert!(owner(&home, &owner_line, &owner_key, &["requests"]).contains("No request waits"),);

    // The guest asks, on a thread of its own, and waits. The owner sees
    // the request with its reason, and says yes.
    let asked = std::thread::scope(|scope| {
        let asking = scope.spawn(|| {
            guest.tool(
                "guestpass_request_item",
                json!({"kind": "file", "path": "src/more.txt", "reason": "to read the rest"}),
            )
        });
        let id = waiting(&home, &owner_line, &owner_key);
        let listed = owner(&home, &owner_line, &owner_key, &["requests"]);
        assert!(listed.contains("read src/more.txt"), "{listed}");
        assert!(listed.contains("to read the rest"), "{listed}");
        let said = owner(&home, &owner_line, &owner_key, &["approve-item", &id]);
        assert!(said.contains("Approved: read src/more.txt"), "{said}");
        asking.join().unwrap()
    });
    let (answer, refused) = asked;
    assert!(!refused, "{answer}");
    assert_eq!(answer["state"], "approved", "{answer}");
    let (read, refused) = guest.tool("guestpass_call", json!({"item": answer["item"]}));
    assert!(!refused, "{read}");
    assert_eq!(read["text"], "asked for later\n", "{read}");

    // A no reaches the guest as a no, and nothing is added.
    let asked = std::thread::scope(|scope| {
        let asking = scope.spawn(|| {
            guest.tool(
                "guestpass_request_item",
                json!({"kind": "list", "path": "src", "reason": "to see what is there"}),
            )
        });
        let id = waiting(&home, &owner_line, &owner_key);
        let said = owner(&home, &owner_line, &owner_key, &["deny-item", &id]);
        assert!(said.contains("Refused: list src"), "{said}");
        asking.join().unwrap()
    });
    assert!(asked.1, "{}", asked.0);

    let (done, refused) = guest.tool("guestpass_done", json!({}));
    assert!(!refused, "{done}");
    let until = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = host.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < until, "the session did not end");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(status.success(), "{status}:\n{}", drain(&host_err));

    // The record holds the requests and their answers, and verifies.
    let evidence: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let kinds: Vec<&str> = evidence["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["event"]["kind"].as_str())
        .collect();
    for kind in [
        "item_requested",
        "item_added",
        "reissued",
        "item_request_answered",
    ] {
        assert!(kinds.contains(&kind), "{kind} missing from {kinds:?}");
    }
    let verified = Command::new(GUESTPASS)
        .arg("verify-session")
        .arg(&record)
        .args(["--root", evidence["root"].as_str().unwrap()])
        .output()
        .unwrap();
    assert!(verified.status.success(), "{verified:?}");
    assert!(
        String::from_utf8_lossy(&verified.stdout).contains("1 approved, 1 refused"),
        "{verified:?}"
    );
}

/// With --allow-requests and no owner key, the guest's own guestpass asks
/// the person at its keyboard, through its MCP client, before a request
/// for more is sent. A client that cannot ask is told so, and nothing is
/// put to anyone.
#[test]
fn the_guests_user_answers_in_the_agents_window() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let home = base.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(project.join("notes.txt"), "offered at the start\n").unwrap();
    std::fs::write(project.join("src/more.txt"), "asked for later\n").unwrap();
    std::fs::write(
        project.join("src/other.txt"),
        "asked for on the new protocol\n",
    )
    .unwrap();
    let guest_key = home.join("guest.key");
    let guest_public = key(&home, &guest_key);

    let record = base.join("record.json");
    let mut host = Command::new(GUESTPASS)
        .arg("expose")
        .arg(&project)
        .args(["--no-auto", "--seconds", "180"])
        .arg("--control-file")
        .arg(base.join("owner.json"))
        .arg("--evidence")
        .arg(&record)
        .args([
            "--read",
            "notes.txt",
            "--admit",
            &guest_public,
            "--allow-requests",
        ])
        .env("HOME", &home)
        .current_dir(&project)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let host_out = lines(host.stdout.take().unwrap());
    let host_err = lines(host.stderr.take().unwrap());
    let mut host = Running(host);
    let until = Instant::now() + Duration::from_secs(60);
    let ticket = loop {
        if let Ok(line) = host_out.recv_timeout(Duration::from_millis(200))
            && let Some(rest) = line.strip_prefix("guestpass connect ")
        {
            break rest.split_whitespace().next().unwrap().to_string();
        }
        if let Some(status) = host.0.try_wait().unwrap() {
            panic!(
                "the session ended before it started ({status}):\n{}",
                drain(&host_err)
            );
        }
        assert!(
            Instant::now() < until,
            "the session printed no connect line"
        );
    };

    // An MCP client whose user answers each question it is shown with
    // the next of `answers`, or one that cannot show any.
    let open = |can_ask: bool| {
        let mut connect = Command::new(GUESTPASS)
            .args(["connect", &ticket, "--identity"])
            .arg(&guest_key)
            .env("HOME", &home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let guest = Guest {
            stdin: connect.stdin.take().unwrap(),
            answers: lines(connect.stdout.take().unwrap()),
            next: 0,
        };
        (Running(connect), guest, can_ask)
    };
    let start = |guest: &mut Guest, can_ask: bool| {
        let capabilities = match can_ask {
            true => json!({"elicitation": {"form": {}}}),
            false => json!({}),
        };
        guest.ask(
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": capabilities,
                   "clientInfo": {"name": "ask-user-test", "version": "0"}}),
        );
        guest.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let (status, _) = guest.tool("guestpass_status", json!({}));
            if status["items"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
            {
                assert_eq!(status["request_answered_by"], "guest_user", "{status}");
                break;
            }
            assert!(Instant::now() < until, "nothing was granted: {status}");
            std::thread::sleep(Duration::from_millis(300));
        }
    };

    // A client that cannot show its user a question cannot ask for more.
    {
        let (_running, mut guest, can_ask) = open(false);
        start(&mut guest, can_ask);
        let (said, refused) = guest.tool(
            "guestpass_request_item",
            json!({"kind": "file", "path": "src/more.txt", "reason": "to read the rest"}),
        );
        assert!(refused, "{said}");
        assert!(
            said.to_string().contains("cannot show its user a question"),
            "{said}"
        );
    }

    // On the stateless protocol (no initialize, what the client can do in
    // each call's _meta) the question comes back as input required, and the
    // client calls again with its user's answer and the state it was given.
    {
        let (_running, mut guest, _) = open(true);
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "ask-user-test", "version": "0"},
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}}
        });
        let mut call = |extra: Value| {
            let mut params = json!({"name": "guestpass_request_item", "_meta": meta.clone(),
                       "arguments": {"kind": "file", "path": "src/other.txt", "reason": "to compare"}});
            params
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            guest.ask("tools/call", params)["result"].clone()
        };
        let until = Instant::now() + Duration::from_secs(60);
        let first = loop {
            let first = call(json!({}));
            if first["resultType"] == "input_required" {
                break first;
            }
            // The guestpass is not there yet.
            assert!(Instant::now() < until, "no question: {first}");
            std::thread::sleep(Duration::from_millis(300));
        };
        let question = first["inputRequests"]["allow"]["params"]["message"].to_string();
        assert!(question.contains("read the file src/other.txt"), "{first}");
        // Accept alone is a yes: nothing has to be ticked first.
        let schema = &first["inputRequests"]["allow"]["params"]["requestedSchema"];
        assert_eq!(schema["properties"]["allow"]["default"], true, "{schema}");
        assert!(schema.get("required").is_none(), "{schema}");
        let yes = json!({"allow": {"action": "accept"}});
        let state = first["requestState"].clone();
        let made_up = call(json!({"inputResponses": yes, "requestState": "made-up"}));
        assert_eq!(
            made_up["isError"], true,
            "a state it was not given is a no: {made_up}"
        );
        assert!(
            made_up.to_string().contains("not for a question"),
            "and is not recorded as an answer: {made_up}"
        );
        let again = call(json!({}));
        assert_eq!(again["resultType"], "input_required", "{again}");
        let approved = call(json!({"inputResponses": yes, "requestState": again["requestState"]}));
        assert_ne!(approved["isError"], true, "{approved}");
        let used = call(json!({"inputResponses": yes, "requestState": state}));
        assert!(
            used["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("already have"),
            "{used}"
        );
    }

    let (_running, mut guest, can_ask) = open(true);
    start(&mut guest, can_ask);
    // Asks, and answers the question the client is shown, as its user.
    let mut ask = |args: Value, allow: Option<bool>| -> (Value, bool, String) {
        guest.next += 1;
        let id = guest.next;
        guest.send(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                           "params": {"name": "guestpass_request_item", "arguments": args}}));
        let mut shown = String::new();
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let line = guest.answers.recv_timeout(left).expect("no answer");
            let message: Value = serde_json::from_str(&line).unwrap();
            if message["method"] == "elicitation/create" {
                shown = message["params"]["message"].as_str().unwrap().to_string();
                let result = match allow {
                    Some(allow) => json!({"action": "accept", "content": {"allow": allow}}),
                    None => json!({"action": "cancel"}),
                };
                guest.send(&json!({"jsonrpc": "2.0", "id": message["id"], "result": result}));
                continue;
            }
            if message["id"] == id {
                let result = &message["result"];
                let text = result["content"][0]["text"].as_str().unwrap_or_default();
                let value = serde_json::from_str(text).unwrap_or_else(|_| json!(text));
                return (value, result["isError"] == true, shown);
            }
        }
    };

    let (answer, refused, shown) = ask(
        json!({"kind": "file", "path": "src/more.txt", "reason": "to read the rest"}),
        Some(true),
    );
    assert!(!refused, "{answer}");
    assert!(shown.contains("read the file src/more.txt"), "{shown}");
    assert!(shown.contains("to read the rest"), "{shown}");
    let item = answer["item"].clone();
    let (_, refused, _) = ask(
        json!({"kind": "list", "path": "src", "reason": "to see what is there"}),
        Some(false),
    );
    assert!(refused);
    let (_, refused, _) = ask(
        json!({"kind": "list", "path": ".", "reason": "to see the project"}),
        None,
    );
    assert!(refused, "a closed question is a no");
    let (read, refused) = guest.tool("guestpass_call", json!({"item": item}));
    assert!(!refused, "{read}");
    assert_eq!(read["text"], "asked for later\n", "{read}");

    let (done, refused) = guest.tool("guestpass_done", json!({}));
    assert!(!refused, "{done}");
    let until = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = host.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < until, "the session did not end");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(status.success(), "{status}:\n{}", drain(&host_err));
    let evidence: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let verified = Command::new(GUESTPASS)
        .arg("verify-session")
        .arg(&record)
        .args(["--root", evidence["root"].as_str().unwrap()])
        .output()
        .unwrap();
    assert!(verified.status.success(), "{verified:?}");
    assert!(
        String::from_utf8_lossy(&verified.stdout).contains("2 approved, 2 refused"),
        "{verified:?}"
    );
}

/// A session that has ended still lets an agent start its MCP server at
/// once, and the first call says the session cannot be reached. A client
/// that waited on the host before `initialize` would give up on the server
/// with no reason given.
#[test]
fn a_session_that_has_ended_is_said_so_at_once() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let home = base.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("notes.txt"), "hello\n").unwrap();
    let guest_key = home.join("guest.key");
    let guest_public = key(&home, &guest_key);
    let mut host = Command::new(GUESTPASS)
        .arg("expose")
        .arg(&project)
        .args(["--no-auto", "--seconds", "120"])
        .arg("--control-file")
        .arg(base.join("owner.json"))
        .args(["--read", "notes.txt", "--admit", &guest_public])
        .env("HOME", &home)
        .current_dir(&project)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let host_out = lines(host.stdout.take().unwrap());
    let until = Instant::now() + Duration::from_secs(60);
    let ticket = loop {
        if let Ok(line) = host_out.recv_timeout(Duration::from_millis(200))
            && let Some(rest) = line.strip_prefix("guestpass connect ")
        {
            break rest.split_whitespace().next().unwrap().to_string();
        }
        assert!(
            Instant::now() < until,
            "the session printed no connect line"
        );
    };
    // The session ends before anyone connects.
    drop(Running(host));

    let mut connect = Command::new(GUESTPASS)
        .args(["connect", &ticket, "--identity"])
        .arg(&guest_key)
        .env("HOME", &home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut guest = Guest {
        stdin: connect.stdin.take().unwrap(),
        answers: lines(connect.stdout.take().unwrap()),
        next: 0,
    };
    let _connect = Running(connect);
    let started = Instant::now();
    guest.ask(
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": {},
               "clientInfo": {"name": "ended-test", "version": "0"}}),
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "initialize took {:?}",
        started.elapsed()
    );
    guest.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let started = Instant::now();
    let tools = guest.ask("tools/list", json!({}));
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "tools/list took {:?}",
        started.elapsed()
    );
    assert!(tools["result"]["tools"].as_array().is_some(), "{tools}");
    let (said, failed) = guest.tool("guestpass_status", json!({}));
    assert!(failed, "{said}");
    assert!(said.to_string().contains("cannot be reached"), "{said}");
}

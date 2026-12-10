//! A shared command, run through a live session by the guestpass binary
//! itself: `expose` on one side, `connect` on the other, each in its own
//! process with its runtime's own threads. A debug build once ran out of
//! stack here, on a runtime thread, and no test that called the tools
//! directly could see it.
//!
//! The session finds its guest through the public relay, as a real one
//! does. A machine that cannot share commands (Linux without user
//! namespaces) says so, and the test stops there, unless
//! `GUESTPASS_EXPECT_COMMANDS` is set, as on the CI runner that can.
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

#[test]
fn a_guest_runs_a_shared_command_through_a_live_session() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    // A home of its own: nothing of the person running the tests is read.
    let home = base.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("notes.txt"), "kept on the host\n").unwrap();
    let key = home.join("guest.key");
    let made = Command::new(GUESTPASS)
        .args(["identity", "--out"])
        .arg(&key)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let public = String::from_utf8(made.stdout).unwrap();
    let public = public.lines().last().unwrap().trim().to_string();

    let record = base.join("record.json");
    let mut host = Command::new(GUESTPASS)
        .arg("expose")
        .arg(&project)
        .args(["--no-auto", "--seconds", "120"])
        .arg("--control-file")
        .arg(base.join("owner.json"))
        .arg("--evidence")
        .arg(&record)
        .args([
            "--read",
            "notes.txt",
            "--run-json",
            r#"["echo","ran on the host"]"#,
        ])
        .args(["--admit", &public])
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

    // The line the session prints for the admitted key.
    let until = Instant::now() + Duration::from_secs(60);
    let ticket = loop {
        if let Ok(line) = host_out.recv_timeout(Duration::from_millis(200))
            && let Some(rest) = line.strip_prefix("guestpass connect ")
        {
            break rest.split_whitespace().next().unwrap().to_string();
        }
        if let Some(status) = host.0.try_wait().unwrap() {
            let said = drain(&host_err);
            if said.contains("command sharing requires")
                && std::env::var_os("GUESTPASS_EXPECT_COMMANDS").is_none()
            {
                println!("This machine cannot share commands, so the test stops here:\n{said}");
                return;
            }
            panic!("the session ended before it started ({status}):\n{said}");
        }
        assert!(
            Instant::now() < until,
            "the session printed no connect line"
        );
    };

    let mut connect = Command::new(GUESTPASS)
        .args(["connect", &ticket, "--identity"])
        .arg(&key)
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
               "clientInfo": {"name": "shared-command-test", "version": "0"}}),
    );
    guest.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    // The admitted key is let in without anyone deciding; what it was
    // given shows up once the claim is through.
    let until = Instant::now() + Duration::from_secs(60);
    let items = loop {
        let (status, _) = guest.tool("guestpass_status", json!({}));
        if let Some(items) = status["items"].as_array().filter(|items| !items.is_empty()) {
            break items.clone();
        }
        assert!(Instant::now() < until, "nothing was granted: {status}");
        std::thread::sleep(Duration::from_millis(300));
    };
    let id = |kind: &str| {
        items
            .iter()
            .find(|item| item["target"]["kind"] == kind)
            .and_then(|item| item["id"].as_u64())
            .unwrap_or_else(|| panic!("no {kind} item in {items:?}"))
    };

    let (read, refused) = guest.tool("guestpass_call", json!({"item": id("read")}));
    assert!(!refused, "{read}");
    assert_eq!(read["text"], "kept on the host\n", "{read}");

    // The command runs on the host, in its sandbox, and the session goes on.
    let (ran, refused) = guest.tool("guestpass_call", json!({"item": id("run")}));
    assert!(!refused, "{ran}");
    assert_eq!(ran["exit_code"], 0, "{ran}");
    assert_eq!(ran["stdout"], "ran on the host\n", "{ran}");
    let (again, refused) = guest.tool("guestpass_call", json!({"item": id("run")}));
    assert!(!refused, "the session did not survive the command: {again}");

    let (done, refused) = guest.tool("guestpass_done", json!({}));
    assert!(!refused, "{done}");

    // The guest's leaving ends the session, and the host writes its record.
    let until = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = host.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < until, "the session did not end");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(status.success(), "{status}:\n{}", drain(&host_err));
    assert!(record_verifies(&record), "the record does not verify");
}

fn record_verifies(record: &Path) -> bool {
    let root = serde_json::from_slice::<Value>(&std::fs::read(record).unwrap()).unwrap()["root"]
        .as_str()
        .unwrap()
        .to_string();
    Command::new(GUESTPASS)
        .arg("verify-session")
        .arg(record)
        .args(["--root", &root])
        .status()
        .unwrap()
        .success()
}

/// What a guest is told when a call fails on the host, and once the
/// session is over: the reason, and at once, not after the host has had
/// its time to answer. Read only, so it runs on any machine. The session
/// starts on a home with no `~/.guestpass`, the folder of its control file.
#[test]
fn a_guest_is_told_why_a_call_failed_and_when_the_session_is_over() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let home = base.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("gone.txt"), "soon gone\n").unwrap();
    let key = base.join("guest.key");
    let made = Command::new(GUESTPASS)
        .args(["identity", "--out"])
        .arg(&key)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let public = String::from_utf8(made.stdout).unwrap();
    let public = public.lines().last().unwrap().trim().to_string();

    let control = home.join(".guestpass/control/owner.json");
    assert!(!home.join(".guestpass/control").exists());
    let seconds = 25;
    let mut host = Command::new(GUESTPASS)
        .arg("expose")
        .arg(&project)
        .args(["--no-auto", "--seconds", &seconds.to_string()])
        .arg("--control-file")
        .arg(&control)
        .arg("--evidence")
        .arg(base.join("record.json"))
        .args(["--read", "gone.txt", "--admit", &public])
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
    // The control file's folder was made, private to the owner.
    use std::os::unix::fs::PermissionsExt;
    let folder = std::fs::metadata(home.join(".guestpass/control")).unwrap();
    assert_eq!(folder.permissions().mode() & 0o777, 0o700);
    assert!(control.exists());

    let mut connect = Command::new(GUESTPASS)
        .args(["connect", &ticket, "--identity"])
        .arg(&key)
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
               "clientInfo": {"name": "shared-command-test", "version": "0"}}),
    );
    guest.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let until = Instant::now() + Duration::from_secs(60);
    let (item, ends) = loop {
        let (status, _) = guest.tool("guestpass_status", json!({}));
        if let Some(id) = status["items"][0]["id"].as_u64() {
            break (id, status["deadline"].as_u64().unwrap());
        }
        assert!(Instant::now() < until, "nothing was granted: {status}");
        std::thread::sleep(Duration::from_millis(300));
    };
    let (read, refused) = guest.tool("guestpass_call", json!({"item": item}));
    assert!(!refused, "{read}");

    // The file goes: the guest is told so, and nothing of the host's path.
    std::fs::remove_file(project.join("gone.txt")).unwrap();
    let (missing, refused) = guest.tool("guestpass_call", json!({"item": item}));
    assert!(refused, "{missing}");
    let said = missing.to_string();
    assert!(said.contains("no longer on the machine"), "{said}");
    assert!(!said.contains(&*base.to_string_lossy()), "{said}");

    // Past the session's end, as the host gave it, the guest is told at once.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    std::thread::sleep(Duration::from_secs(ends.saturating_sub(now) + 2));
    let asked = Instant::now();
    let (after, refused) = guest.tool("guestpass_call", json!({"item": item}));
    assert!(refused, "{after}");
    assert!(after.to_string().contains("session has ended"), "{after}");
    assert!(
        asked.elapsed() < Duration::from_secs(5),
        "answered after {:?}: {after}",
        asked.elapsed()
    );
}

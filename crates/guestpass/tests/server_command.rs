//! A server command through a live session: `expose --server-json` on one
//! side, `connect` on the other. A stand-in `ssh` plays the server: it
//! keeps the arguments it was given, prints what a startup file would,
//! and runs the command string with `/bin/sh`, as a login shell would.
#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

const GUESTPASS: &str = env!("CARGO_BIN_EXE_guestpass");
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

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

fn drain(output: &Receiver<String>) -> String {
    let mut said = Vec::new();
    while let Ok(line) = output.recv_timeout(Duration::from_secs(5)) {
        said.push(line);
    }
    said.join("\n")
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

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
fn a_guest_runs_a_server_command_through_a_live_session() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let home = base.join("home");
    let project = home.join("project");
    let bin = base.join("bin");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    let log = base.join("ssh.log");
    let ssh = bin.join("ssh");
    std::fs::write(
        &ssh,
        "#!/bin/sh\n\
         printf '%s\\n' \"$@\" > \"$SSH_LOG\"\n\
         for a; do case \"$a\" in UserKnownHostsFile=*) cat \"${a#UserKnownHostsFile=}\" > \"$SSH_LOG.kh\";; esac; done\n\
         for last; do :; done\n\
         echo 'Welcome to the test server'\n\
         exec /bin/sh -c \"$last\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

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

    let command = json!({
        "name": "say",
        "host": "web1",
        "host_key": KEY,
        "command": ["printf", "[%s]", "{word:enum:a b,$(id)}"],
    });
    let mut host = Command::new(GUESTPASS)
        .arg("expose")
        .arg(&project)
        .args(["--no-auto", "--seconds", "120"])
        .arg("--control-file")
        .arg(base.join("owner.json"))
        .args(["--server-json", &command.to_string()])
        .args(["--admit", &public])
        .env("HOME", &home)
        .env("PATH", &path)
        .env("SSH_LOG", &log)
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
               "clientInfo": {"name": "server-command-test", "version": "0"}}),
    );
    guest.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    let until = Instant::now() + Duration::from_secs(60);
    let items = loop {
        let (status, _) = guest.tool("guestpass_status", json!({}));
        if let Some(items) = status["items"].as_array().filter(|items| !items.is_empty()) {
            break items.clone();
        }
        assert!(Instant::now() < until, "nothing was granted: {status}");
        std::thread::sleep(Duration::from_millis(300));
    };
    let item = items
        .iter()
        .find(|item| item["target"]["kind"] == "remote")
        .unwrap_or_else(|| panic!("no remote item in {items:?}"));
    assert_eq!(item["target"]["host"]["alias"], "web1");
    let id = item["id"].as_u64().unwrap();

    // The agent sees a tool named for the server and the command.
    let tools = guest.ask("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.iter().any(|n| n.ends_with("_web1_say")), "{names:?}");

    // A listed value reaches the program as one literal word, and what
    // the startup file printed is not sent.
    let (ran, refused) = guest.tool(
        "guestpass_call",
        json!({"item": id, "arguments": {"word": "$(id)"}}),
    );
    assert!(!refused, "{ran}");
    assert_eq!(ran["exit_code"], 0, "{ran}");
    assert_eq!(ran["stdout"], "[$(id)]", "{ran}");

    // ssh was given the constant command string and nothing of the call,
    // with forwarding off and only the pinned key to trust.
    let args = std::fs::read_to_string(&log).unwrap();
    assert!(!args.contains("$(id)"), "{args}");
    for option in [
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "StrictHostKeyChecking=yes",
        "HostKeyAlias=web1",
    ] {
        assert!(args.lines().any(|l| l == option), "{option} in {args}");
    }
    let known = std::fs::read_to_string(format!("{}.kh", log.display())).unwrap();
    assert_eq!(known, format!("web1 {KEY}\n"));

    // A value outside the list is refused before anything runs.
    std::fs::remove_file(&log).unwrap();
    let (_, refused) = guest.tool(
        "guestpass_call",
        json!({"item": id, "arguments": {"word": "rm"}}),
    );
    assert!(refused);
    assert!(!log.exists(), "ssh ran for a refused value");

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
}

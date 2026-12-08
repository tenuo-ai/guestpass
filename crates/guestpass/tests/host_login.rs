#![allow(clippy::unwrap_used)]
#![cfg(target_os = "macos")]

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
#[ignore = "requires Seatbelt and live session networking"]
fn a_granted_endpoint_and_secret_are_usable_without_revealing_the_secret() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    // A home of its own: nothing of the person running the tests is read.
    let home = base.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("notes.txt"), "kept on the host\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    let secret = "OpaqueHostCredential2749";
    std::fs::write(home.join(".pgpass"), "host-password-not-granted").unwrap();
    std::fs::create_dir(home.join(".kube")).unwrap();
    std::fs::write(home.join(".kube/config"), "host-kube-not-granted").unwrap();
    let source = project.join("private-password");
    std::fs::write(&source, format!("{secret}\n")).unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = allowed.local_addr().unwrap();
    let _udp = std::net::UdpSocket::bind(address).unwrap();
    let denied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let other = denied.local_addr().unwrap();
    let socket = base.join("service.sock");
    let unix = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let blocked_socket = base.join("blocked.sock");
    let _blocked = std::os::unix::net::UnixListener::bind(&blocked_socket).unwrap();
    std::thread::spawn(move || {
        use std::io::Read;
        for stream in allowed.incoming() {
            let mut stream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut data = [0; 128];
            let n = stream.read(&mut data).unwrap();
            assert_eq!(&data[..n], secret.as_bytes());
            stream.write_all(b"authenticated").unwrap();
        }
    });
    std::thread::spawn(move || {
        for stream in unix.incoming() {
            stream.unwrap().write_all(b"unix-connected").unwrap();
        }
    });
    let script = project.join("check.py");
    std::fs::write(&script, include_str!("fixtures/host_grants.py")).unwrap();
    let command = json!([
        "python3",
        script,
        address.port().to_string(),
        other.port().to_string(),
        socket,
        blocked_socket,
        source
    ]);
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
        .args(["--read", "notes.txt", "--run-json", &command.to_string()])
        .args([
            "--reach",
            &address.to_string(),
            "--reach",
            &format!("unix:{}", socket.display()),
            "--secret-env",
            &format!("PGPASSWORD={}", source.display()),
        ])
        .env("UNGRANTED_PASSWORD", "parent-must-not-be-inherited")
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
    let run_target = &items
        .iter()
        .find(|item| item["target"]["kind"] == "run")
        .unwrap()["target"];
    assert_eq!(
        run_target["host_grants"]["secret_env"],
        json!(["PGPASSWORD"])
    );
    assert!(!run_target.to_string().contains(secret));
    assert!(
        run_target["host_grants"]["destinations"]
            .as_array()
            .unwrap()
            .contains(&json!(format!("localhost:{}", address.port())))
    );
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
    assert!(
        ran["stdout"]
            .as_str()
            .unwrap()
            .contains("authenticated unix-connected denied"),
        "{ran}"
    );
    assert!(
        ran["stdout"].as_str().unwrap().contains("[redacted]"),
        "{ran}"
    );
    assert!(!ran.to_string().contains(secret), "{ran}");
    assert!(
        ran["stderr"].as_str().unwrap().contains("[redacted]"),
        "{ran}"
    );
    let (persisted, refused) = guest.tool("guestpass_call", json!({"item": id("read")}));
    assert!(
        !refused && !persisted.to_string().contains(secret),
        "{persisted}"
    );
    assert!(
        persisted["text"].as_str().unwrap().contains("[redacted]"),
        "{persisted}"
    );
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
    assert!(!std::fs::read_to_string(&record).unwrap().contains(secret));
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

#[test]
#[ignore = "requires Seatbelt"]
fn network_and_secret_grants_are_independent_in_sandbox_run() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(&project).unwrap();
    let source = project.join("ordinary-name");
    std::fs::write(&source, "ExplicitSecret9357\r\n").unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let script = project.join("probe.py");
    std::fs::write(
        &script,
        r#"
import os, socket, sys
has_secret, has_network, port, source = sys.argv[1:]
assert 'UNGRANTED_PASSWORD' not in os.environ
if has_secret == 'yes':
    assert os.environ['PGPASSWORD'] == 'ExplicitSecret9357'
    try: open(source).read()
    except OSError: pass
    else: raise AssertionError('secret file readable')
    print(os.environ['PGPASSWORD'])
else:
    assert 'PGPASSWORD' not in os.environ
try:
    socket.create_connection(('127.0.0.1', int(port)), timeout=2).close()
except OSError:
    assert has_network == 'no'
else:
    assert has_network == 'yes'
print('probe passed')
"#,
    )
    .unwrap();
    for (secret, network) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut cmd = Command::new(GUESTPASS);
        cmd.args(["dev", "sandbox-run", "--project"]).arg(&project);
        if secret {
            cmd.args(["--secret-env", &format!("PGPASSWORD={}", source.display())]);
        }
        if network {
            cmd.args(["--reach", &address.to_string()]);
        }
        let output = cmd
            .args(["--", "python3"])
            .arg(&script)
            .arg(if secret { "yes" } else { "no" })
            .arg(if network { "yes" } else { "no" })
            .arg(address.port().to_string())
            .arg(&source)
            .env("HOME", &home)
            .env("GUESTPASS_DEV", "1")
            .env("PGPASSWORD", "ungranted-parent-password")
            .env("UNGRANTED_PASSWORD", "ungranted-parent-password")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "secret={secret} network={network}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("probe passed"), "{stdout}");
        assert!(!stdout.contains("ExplicitSecret9357"), "{stdout}");
        if secret {
            assert!(stdout.contains("[redacted]"), "{stdout}");
        }
    }
}

#[test]
#[ignore = "requires Seatbelt"]
fn invalid_secret_sources_and_ambiguous_commands_fail_before_execution() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(&project).unwrap();
    let source = project.join("private-password");
    let marker = project.join("executed");
    let run = |bindings: &[String]| {
        let mut cmd = Command::new(GUESTPASS);
        cmd.args(["dev", "sandbox-run", "--project"]).arg(&project);
        for binding in bindings {
            cmd.arg("--secret-env").arg(binding);
        }
        let out = cmd
            .args(["--", "touch"])
            .arg(&marker)
            .env("HOME", &home)
            .env("GUESTPASS_DEV", "1")
            .output()
            .unwrap();
        assert!(!out.status.success(), "invalid configuration succeeded");
        assert!(!marker.exists(), "invalid configuration executed command");
    };
    let binding = format!("PGPASSWORD={}", source.display());
    std::fs::write(&source, "OpaqueTestSecret2468").unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o644)).unwrap();
    run(std::slice::from_ref(&binding));
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
    run(&[format!("PATH={}", source.display())]);
    run(&[binding.clone(), binding.clone()]);
    std::fs::hard_link(&source, project.join("alias")).unwrap();
    run(std::slice::from_ref(&binding));
    std::fs::remove_file(project.join("alias")).unwrap();
    for value in [String::new(), "abc\0def".into(), "a".repeat(16_387)] {
        std::fs::write(&source, value).unwrap();
        run(std::slice::from_ref(&binding));
    }
    std::fs::write(&source, "OpaqueTestSecret2468").unwrap();
    for extra in [
        vec!["--read", "private-password"],
        vec!["--run-json", "[\"true\"]"],
    ] {
        let out = Command::new(GUESTPASS)
            .arg("expose")
            .arg(&project)
            .args([
                "--no-auto",
                "--secret-env",
                &binding,
                "--run-json",
                "[\"true\"]",
            ])
            .args(extra)
            .arg("--control-file")
            .arg(project.join("owner.json"))
            .env("HOME", &home)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "invalid expose configuration succeeded"
        );
        assert!(
            !project.join("owner.json").exists(),
            "invalid session started"
        );
    }
}

#[test]
fn the_redaction_fixture_never_emits_an_unexpected_credential() {
    let dir = tempfile::tempdir().unwrap();
    let unexpected = "UnexpectedCredentialMustNotBeEmitted8792";
    let out = Command::new("python3")
        .args(["-c", include_str!("fixtures/host_grants.py")])
        .args(["1", "2", "unused.sock", "blocked.sock", "unused-file"])
        .env("PGPASSWORD", unexpected)
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains(unexpected));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(unexpected));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("expected the public host-login test credential")
    );
    assert!(!dir.path().join("notes.txt").exists());
}

#[test]
#[ignore = "requires Seatbelt"]
fn granted_secrets_cannot_enter_command_metadata() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(&project).unwrap();
    let source = home.join("credential");
    std::fs::write(&source, "a\"b").unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
    for argument in ["a\"b", r#"a\"b"#, "a%22b"] {
        let out = Command::new(GUESTPASS)
            .args(["dev", "sandbox-run", "--project"])
            .arg(&project)
            .arg("--secret-env")
            .arg(format!("PGPASSWORD={}", source.display()))
            .args(["--", "echo", argument])
            .env("HOME", &home)
            .env("GUESTPASS_DEV", "1")
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            error.contains("command metadata contains a granted secret"),
            "{error}"
        );
        assert!(!error.contains(argument));
    }
    let owner = home.join("owner.json");
    let record = home.join("record.json");
    let out = Command::new(GUESTPASS)
        .arg("expose")
        .arg(&project)
        .args([
            "--no-auto",
            "--run-json",
            &json!(["echo", "a\"b"]).to_string(),
        ])
        .arg("--secret-env")
        .arg(format!("PGPASSWORD={}", source.display()))
        .arg("--control-file")
        .arg(&owner)
        .arg("--evidence")
        .arg(&record)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!owner.exists() && !record.exists());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("command metadata contains a granted secret")
    );
}

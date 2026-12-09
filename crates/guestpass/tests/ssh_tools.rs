//! `guestpass ssh-tools` over stdio MCP, with a stand-in for `ssh` that
//! prints the arguments it was given.
#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

fn request(
    stdin: &mut impl Write,
    lines: &mut impl Iterator<Item = std::io::Result<String>>,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    let message = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
    writeln!(stdin, "{message}").unwrap();
    stdin.flush().unwrap();
    loop {
        let line = lines.next().unwrap().unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        if reply["id"] == id {
            return reply;
        }
    }
}

#[test]
fn named_commands_reach_ssh_as_fixed_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let ssh = dir.path().join("ssh");
    std::fs::write(&ssh, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n").unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let config = dir.path().join("servers.json");
    std::fs::write(
        &config,
        json!({"servers": {"web1": {
            "host": "web1",
            "commands": ["status", "logs", "restart"],
            "units": ["api.service"],
        }}})
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_guestpass"))
        .args(["ssh-tools", "--config"])
        .arg(&config)
        .arg("--ssh-program")
        .arg(&ssh)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    let init = request(
        &mut stdin,
        &mut lines,
        1,
        "initialize",
        json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "guestpass-ssh");
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )
    .unwrap();

    let listed = request(&mut stdin, &mut lines, 2, "tools/list", json!({}));
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["web1_status", "web1_logs", "web1_restart"]);

    let called = request(
        &mut stdin,
        &mut lines,
        3,
        "tools/call",
        json!({"name":"web1_logs","arguments":{"unit":"api.service","lines":5}}),
    );
    let result = &called["result"]["structuredContent"];
    let argv: Vec<&str> = result["stdout"].as_str().unwrap().lines().collect();
    assert_eq!(
        &argv[argv.len() - 3..],
        ["--", "web1", "journalctl -u 'api.service' -n 5 --no-pager"]
    );
    assert!(argv.contains(&"ForwardAgent=no"));
    assert_eq!(result["exit_code"], 0);

    let refused = request(
        &mut stdin,
        &mut lines,
        4,
        "tools/call",
        json!({"name":"web1_logs","arguments":{"unit":"api.service; reboot"}}),
    );
    assert_eq!(refused["result"]["isError"], true);

    drop(stdin);
    child.wait().unwrap();
}

#[test]
fn a_configuration_others_can_change_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("servers.json");
    std::fs::write(
        &config,
        json!({"servers": {"web1": {"host": "web1", "commands": ["status"]}}}).to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o666)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_guestpass"))
        .args(["ssh-tools", "--config"])
        .arg(&config)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("only its owner can change"));
}

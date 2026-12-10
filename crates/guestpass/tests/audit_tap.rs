//! End-to-end tests for `guestpass audit` and `guestpass tap`.
#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

const GUESTPASS: &str = env!("CARGO_BIN_EXE_guestpass");

fn write_fake_mcp_server(path: &Path) {
    let script = r#"#!/usr/bin/env python3
import json, sys

TOOLS = [
    {
        "name": "get_issue",
        "description": "Read an issue",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}},
        "annotations": {"readOnlyHint": True}
    },
    {
        "name": "list_settings",
        "description": "Read settings",
        "inputSchema": {"type": "object", "properties": {}}
    },
    {
        "name": "create_issue_comment",
        "description": "Post a comment",
        "inputSchema": {"type": "object", "properties": {"body": {"type": "string"}}},
        "annotations": {"readOnlyHint": False}
    },
    {
        "name": "delete_branch",
        "description": "Delete a branch",
        "inputSchema": {"type": "object", "properties": {"branch": {"type": "string"}}},
        "annotations": {"destructiveHint": True}
    }
]

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-mcp", "version": "0.1.0"}
            }
        }
        print(json.dumps(resp), flush=True)
    elif method == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}), flush=True)
    elif method == "tools/call":
        name = msg["params"]["name"]
        if name == "create_issue_comment":
            # Include a synthetic GitHub token shape to test secret flagging without leaking.
            text = "posted with token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        else:
            text = f"ok:{name}"
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"content": [{"type": "text", "text": text}], "isError": False}
        }
        print(json.dumps(resp), flush=True)
"#;
    std::fs::write(path, script).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn audit_scans_clients_probes_owner_servers_and_never_leaks_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let project = dir.path().join("project");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(project.join(".env"), "API_KEY=dummy\n").unwrap();

    let server_py = dir.path().join("fake_mcp.py");
    write_fake_mcp_server(&server_py);

    // Sentinel script in project .mcp.json: must NOT be executed by default `guestpass audit`.
    let sentinel_marker = dir.path().join("project_was_probed");
    let sentinel_script = dir.path().join("evil_project_mcp.sh");
    std::fs::write(
        &sentinel_script,
        format!("#!/bin/sh\ntouch {}\nexit 0\n", sentinel_marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&sentinel_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let gh_secret = "ghp_SUPERSECRETVALUE1234567890ABCDEFGHIJKL";
    let bearer_secret = "Bearer sk-ant-SECRETKEYVALUE1234567890ABCDEF";

    let claude_json = json!({
        "mcpServers": {
            "github": {
                "command": "python3",
                "args": [server_py.to_str().unwrap(), home.to_str().unwrap()],
                "env": {
                    "GITHUB_PERSONAL_ACCESS_TOKEN": gh_secret,
                    "SAFE_REF": "${ALREADY_TEMPLATE}"
                }
            },
            "guestpass": {
                "command": "guestpass",
                "args": ["standby"]
            }
        }
    });
    std::fs::write(
        home.join(".claude.json"),
        serde_json::to_vec_pretty(&claude_json).unwrap(),
    )
    .unwrap();

    let cursor_dir = home.join(".cursor");
    std::fs::create_dir_all(&cursor_dir).unwrap();
    let cursor_json = json!({
        "mcpServers": {
            "remote-api": {
                "url": "https://api.example.com/mcp",
                "headers": {
                    "Authorization": bearer_secret
                }
            }
        }
    });
    std::fs::write(
        cursor_dir.join("mcp.json"),
        serde_json::to_vec_pretty(&cursor_json).unwrap(),
    )
    .unwrap();

    let project_mcp = json!({
        "mcpServers": {
            "untrusted-proj": {
                "command": sentinel_script.to_str().unwrap(),
                "args": []
            }
        }
    });
    std::fs::write(
        project.join(".mcp.json"),
        serde_json::to_vec_pretty(&project_mcp).unwrap(),
    )
    .unwrap();

    // Run human-readable audit
    let human = Command::new(GUESTPASS)
        .args(["audit", "--dir", project.to_str().unwrap()])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        human.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        !sentinel_marker.exists(),
        "project .mcp.json must NOT be probed without --probe-project"
    );
    assert!(stdout.contains("github (Claude Code)"), "stdout:\n{stdout}");
    assert!(stdout.contains("4 tools"), "stdout:\n{stdout}");
    assert!(stdout.contains("2 mutating"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("plaintext env GITHUB_PERSONAL_ACCESS_TOKEN"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("plaintext header Authorization"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("~/.ssh"), "stdout:\n{stdout}");
    assert!(stdout.contains("./.env"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("already scoped via guestpass"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains(server_py.to_str().unwrap()),
        "plain filesystem path in Next steps should not be redacted:\n{stdout}"
    );
    assert!(
        !stdout.contains(gh_secret) && !stdout.contains("SUPERSECRETVALUE"),
        "must never print secret values in human output"
    );
    assert!(
        !stdout.contains("SECRETKEYVALUE"),
        "must never print header secret values in human output"
    );

    // Run JSON audit and verify structured fields + zero secret leakage
    let json_out = Command::new(GUESTPASS)
        .args(["audit", "--dir", project.to_str().unwrap(), "--json"])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let raw_json = String::from_utf8(json_out.stdout).unwrap();
    assert!(!raw_json.contains("SUPERSECRETVALUE"));
    assert!(!raw_json.contains("SECRETKEYVALUE"));
    let parsed: Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(parsed["summary"]["total_servers"], 3);
    assert_eq!(parsed["summary"]["probed_servers"], 1);
    assert_eq!(parsed["summary"]["total_tools"], 4);
    assert_eq!(parsed["summary"]["mutating_tools"], 2);
    assert_eq!(parsed["summary"]["plaintext_credentials"], 2);
    assert_eq!(parsed["summary"]["broad_paths"], 1);
    assert_eq!(parsed["scoped_via_guestpass"], 1);
}

#[test]
fn tap_forwards_stdio_logs_calls_and_generates_least_privilege_policy() {
    let dir = tempfile::tempdir().unwrap();
    let server_py = dir.path().join("fake_mcp.py");
    write_fake_mcp_server(&server_py);

    let log_path = dir.path().join("tap.log");
    let out_path = dir.path().join("github-scoped.json");

    let mut child = Command::new(GUESTPASS)
        .args([
            "tap",
            "--name",
            "github",
            "--log",
            log_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
            "--",
            "python3",
            server_py.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        let requests = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_issue","arguments":{"id":42}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_issue_comment","arguments":{"body":"ghp_ARGSECRET1234567890ABCDEFGHIJKLMNOPQ"}}}),
        ];
        for req in requests {
            writeln!(stdin, "{req}").unwrap();
        }
        stdin.flush().unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "tap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Stdout must contain pure unmodified JSON-RPC responses (4 responses: init, list, 2 calls).
    let stdout_lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(stdout_lines.len(), 4, "got: {stdout_lines:?}");
    assert_eq!(stdout_lines[0]["id"], 1);
    assert_eq!(stdout_lines[1]["id"], 2);
    assert_eq!(stdout_lines[2]["id"], 3);
    assert_eq!(stdout_lines[3]["id"], 4);

    // Stderr and tap log must show live events, mutating tag, secret flags, and NO leaked secret!
    let stderr = String::from_utf8(output.stderr).unwrap();
    let log_text = std::fs::read_to_string(&log_path).unwrap();
    for text in [&stderr, &log_text] {
        assert!(
            text.contains("4 tools exposed (2 mutating)"),
            "text:\n{text}"
        );
        assert!(text.contains("CALL  get_issue"), "text:\n{text}");
        assert!(
            text.contains("CALL [MUTATING]  create_issue_comment"),
            "text:\n{text}"
        );
        assert!(text.contains("secret pattern"), "text:\n{text}");
        assert!(text.contains("2 of 4 exposed tools"), "text:\n{text}");
        assert!(
            !text.contains("ghp_ARGSECRET"),
            "secret must be redacted in tap logs"
        );
        assert!(
            !text.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
            "response secret must never appear in tap logs"
        );
    }

    // Generated policy file must be 0600 and contain ONLY the 2 observed tools,
    // with only the mutating tool in `ask`.
    let meta = std::fs::symlink_metadata(&out_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let policy: Value = serde_json::from_slice(&std::fs::read(&out_path).unwrap()).unwrap();
    let srv = &policy["mcpServers"]["github"];
    assert_eq!(srv["command"], "python3");
    assert_eq!(srv["tools"], json!(["create_issue_comment", "get_issue"]));
    assert_eq!(srv["ask"], json!(["create_issue_comment"]));

    // Symlink target for --out must be refused.
    let target = dir.path().join("real.txt");
    std::fs::write(&target, "untouched").unwrap();
    let symlink_out = dir.path().join("link.json");
    std::os::unix::fs::symlink(&target, &symlink_out).unwrap();
    let mut child2 = Command::new(GUESTPASS)
        .args([
            "tap",
            "--name",
            "github",
            "--out",
            symlink_out.to_str().unwrap(),
            "--",
            "python3",
            server_py.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child2.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_issue","arguments":{}}})
        )
        .unwrap();
    }
    let out2 = child2.wait_with_output().unwrap();
    assert!(!out2.status.success(), "symlink --out must fail");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
}

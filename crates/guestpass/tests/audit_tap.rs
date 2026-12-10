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

PAGE1 = [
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
]
PAGE2 = [
    {
        "name": "create_issue_comment",
        "description": "Post a comment",
        "inputSchema": {"type": "object", "properties": {"body": {"type": "string"}}},
        "annotations": {"readOnlyHint": False}
    },
    {
        "name": "manage_account",
        "description": "Ambiguous unannotated tool",
        "inputSchema": {"type": "object", "properties": {}}
    },
]

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        # Send a server-initiated ping with id=1 before responding to verify response matching.
        print(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}), flush=True)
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
        cursor = (msg.get("params") or {}).get("cursor")
        if cursor == "page2":
            print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": PAGE2}}), flush=True)
        else:
            print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": PAGE1, "nextCursor": "page2"}}), flush=True)
    elif method == "tools/call":
        name = msg["params"]["name"]
        if name == "nonexistent_tool":
            resp = {
                "jsonrpc": "2.0",
                "id": mid,
                "error": {"code": -32601, "message": "unknown tool"}
            }
            print(json.dumps(resp), flush=True)
            continue
        if name == "create_issue_comment":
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
fn audit_scans_clients_ambient_host_generates_policy_and_never_leaks_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let project = dir.path().join("project");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::create_dir_all(home.join(".kube")).unwrap();
    std::fs::create_dir_all(home.join(".aws")).unwrap();
    std::fs::create_dir_all(home.join(".config/gh")).unwrap();
    std::fs::create_dir_all(home.join(".config/gcloud/configurations")).unwrap();
    std::fs::create_dir_all(home.join(".config/stripe")).unwrap();
    std::fs::create_dir_all(home.join(".azure")).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::create_dir_all(home.join(".gemini")).unwrap();
    std::fs::create_dir_all(project.join(".vscode")).unwrap();

    // Realistic ambient host artifacts (synthetic, never real secrets)
    std::fs::write(
        home.join(".ssh/id_ed25519"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    std::fs::write(home.join(".ssh/id_ed25519.pub"), "ssh-ed25519 AAA fake\n").unwrap();
    std::fs::write(
        home.join(".kube/config"),
        "apiVersion: v1\ncurrent-context: prod-us-east-1\n",
    )
    .unwrap();
    std::fs::write(
        home.join(".config/gcloud/configurations/config_default"),
        "[core]\nproject = acme-prod\n",
    )
    .unwrap();
    std::fs::write(
        home.join(".config/gcloud/application_default_credentials.json"),
        "{}\n",
    )
    .unwrap();
    std::fs::write(home.join(".azure/msal_token_cache.json"), "{}\n").unwrap();
    std::fs::write(home.join(".config/stripe/config.toml"), "[default]\n").unwrap();
    std::fs::write(home.join(".pgpass"), "localhost:5432:*:app:fake\n").unwrap();
    std::fs::write(home.join(".aws/credentials"), "[default]\n[staging]\n").unwrap();
    std::fs::write(home.join(".config/gh/hosts.yml"), "github.com:\n").unwrap();
    std::fs::write(project.join(".env"), "API_KEY=dummy\n").unwrap();

    let server_py = dir.path().join("fake_mcp.py");
    write_fake_mcp_server(&server_py);

    // Sentinel script in project .mcp.json: must NOT be executed by default or via `--config .mcp.json`.
    let sentinel_marker = dir.path().join("project_was_probed");
    let sentinel_script = dir.path().join("evil_project_mcp.sh");
    std::fs::write(
        &sentinel_script,
        format!("#!/bin/sh\ntouch {}\nexit 0\n", sentinel_marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&sentinel_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let gh_secret = "ghp_SUPERSECRETVALUE1234567890ABCDEFGHIJKL";
    let opaque_flag_secret = "short-opaque-pwd-42";
    let bearer_secret = "Bearer sk-ant-SECRETKEYVALUE1234567890ABCDEF";

    let claude_json = json!({
        "mcpServers": {
            "github": {
                "command": "python3",
                "args": [server_py.to_str().unwrap(), "--token", opaque_flag_secret, home.to_str().unwrap()],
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

    // Codex CLI (~/.codex/config.toml) and Gemini CLI (~/.gemini/settings.json)
    std::fs::write(
        home.join(".codex/config.toml"),
        format!(
            "[mcp_servers.codex-srv]\nurl = \"https://codex-mcp.example.com\"\n[mcp_servers.codex-srv.http_headers]\nAuthorization = \"{bearer_secret}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        home.join(".gemini/settings.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "gemini-srv": {
                    "httpUrl": "https://gemini-mcp.example.com",
                    "headers": { "X-API-Key": opaque_flag_secret }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Project .vscode/mcp.json must also be treated as untrusted checkout config
    std::fs::write(
        project.join(".vscode/mcp.json"),
        serde_json::to_vec_pretty(&json!({
            "servers": {
                "vscode-untrusted": {
                    "command": sentinel_script.to_str().unwrap(),
                    "args": []
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let starter_out = dir.path().join("github-starter.json");

    // Run human-readable audit with `--generate github --out ...` and a synthetic shell secret env var
    let human = Command::new(GUESTPASS)
        .args([
            "audit",
            "--dir",
            project.to_str().unwrap(),
            "--generate",
            "github",
            "--out",
            starter_out.to_str().unwrap(),
        ])
        .env("HOME", &home)
        .env("DEMO_TEST_API_TOKEN", "shell-secret-value-never-print")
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
    assert!(
        stdout.contains("4 tools") && stdout.contains("2 mutating/unclassified"),
        "paginated tools/list + fail-closed manage_account:\n{stdout}"
    );
    assert!(
        stdout.contains("plaintext env GITHUB_PERSONAL_ACCESS_TOKEN"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("credential value in arg #3"),
        "flag-value credential detected:\n{stdout}"
    );
    assert!(
        stdout.contains("plaintext header Authorization"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("prod-us-east-1"),
        "kubectl context:\n{stdout}"
    );
    assert!(
        stdout.contains("active project acme-prod")
            && stdout.contains("Application Default Credentials"),
        "GCP exposure:\n{stdout}"
    );
    assert!(stdout.contains("Azure:"), "Azure exposure:\n{stdout}");
    assert!(stdout.contains("stripe (Stripe)"), "Stripe CLI:\n{stdout}");
    assert!(stdout.contains("~/.pgpass"), "pgpass:\n{stdout}");
    assert!(
        stdout.contains("codex-srv (Codex CLI)"),
        "Codex CLI:\n{stdout}"
    );
    assert!(
        stdout.contains("gemini-srv (Gemini CLI)"),
        "Gemini CLI:\n{stdout}"
    );
    assert!(
        stdout.contains("vscode-untrusted (project .vscode/mcp.json)"),
        "VS Code project config:\n{stdout}"
    );
    assert!(stdout.contains("1 private key"), "ssh keys:\n{stdout}");
    assert!(
        stdout.contains("2 profiles configured"),
        "aws profiles:\n{stdout}"
    );
    assert!(
        stdout.contains("DEMO_TEST_API_TOKEN"),
        "shell env var name:\n{stdout}"
    );
    assert!(
        stdout.contains("--control-file"),
        "ask guidance includes --control-file:\n{stdout}"
    );
    assert!(
        stdout.contains("already scoped via guestpass"),
        "stdout:\n{stdout}"
    );
    for forbidden in [
        gh_secret,
        "SUPERSECRETVALUE",
        opaque_flag_secret,
        "SECRETKEYVALUE",
        "shell-secret-value-never-print",
    ] {
        assert!(
            !stdout.contains(forbidden),
            "must never print secret `{forbidden}` in human output"
        );
    }

    // Verify starter policy file generated by `--generate`
    let starter_meta = std::fs::symlink_metadata(&starter_out).unwrap();
    assert_eq!(starter_meta.permissions().mode() & 0o777, 0o600);
    let starter: Value = serde_json::from_slice(&std::fs::read(&starter_out).unwrap()).unwrap();
    let srv = &starter["mcpServers"]["github"];
    assert_eq!(
        srv["tools"],
        json!([
            "create_issue_comment",
            "get_issue",
            "list_settings",
            "manage_account"
        ])
    );
    assert_eq!(
        srv["ask"],
        json!(["create_issue_comment", "manage_account"])
    );
    assert_eq!(srv["env"]["GITHUB_PERSONAL_ACCESS_TOKEN"], gh_secret);
    assert_eq!(srv["cwd"], json!(home));

    // Explicit `--config .mcp.json` must STILL refuse probing checkout file without `--probe-project`
    let explicit_proj = Command::new(GUESTPASS)
        .args([
            "audit",
            "--dir",
            project.to_str().unwrap(),
            "--config",
            project.join(".mcp.json").to_str().unwrap(),
        ])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(explicit_proj.status.success());
    assert!(
        !sentinel_marker.exists(),
        "--config .mcp.json must not execute checkout server without --probe-project"
    );

    // Explicit missing `--config` must fail instead of silently reporting 0 findings
    let missing_cfg = Command::new(GUESTPASS)
        .args([
            "audit",
            "--config",
            dir.path().join("nope.json").to_str().unwrap(),
        ])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(!missing_cfg.status.success());

    // Run JSON audit and verify structured fields + zero secret leakage
    let json_out = Command::new(GUESTPASS)
        .args(["audit", "--dir", project.to_str().unwrap(), "--json"])
        .env("HOME", &home)
        .env("DEMO_TEST_API_TOKEN", "shell-secret-value-never-print")
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let raw_json = String::from_utf8(json_out.stdout).unwrap();
    for forbidden in [
        "SUPERSECRETVALUE",
        opaque_flag_secret,
        "SECRETKEYVALUE",
        "shell-secret-value-never-print",
    ] {
        assert!(!raw_json.contains(forbidden), "JSON leaked `{forbidden}`");
    }
    let parsed: Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(parsed["summary"]["total_servers"], 6);
    assert_eq!(parsed["summary"]["probed_servers"], 1);
    assert_eq!(parsed["summary"]["total_tools"], 4);
    assert_eq!(parsed["summary"]["mutating_tools"], 2);
    assert_eq!(parsed["summary"]["plaintext_credentials"], 5);
    assert_eq!(parsed["summary"]["broad_paths"], 1);
    assert_eq!(parsed["ambient_host"]["ssh_private_keys"], 1);
    assert_eq!(
        parsed["ambient_host"]["kube_active_context"],
        "prod-us-east-1"
    );
    assert_eq!(parsed["ambient_host"]["gcp_project"], "acme-prod");
    assert_eq!(parsed["ambient_host"]["gcp_adc"], true);
    assert_eq!(parsed["ambient_host"]["azure_authenticated"], true);
    assert_eq!(parsed["ambient_host"]["aws_profiles"], 2);
    assert_eq!(parsed["ambient_host"]["gh_authenticated"], true);
}

#[test]
fn tap_forwards_stdio_redacts_values_excludes_unknown_tools_and_preserves_exit_status() {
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
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_issue_comment","arguments":{"body":"short-secret-in-body ghp_ARGSECRET1234567890ABCDEFGHIJKLMNOPQ"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}),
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

    // Stdout must contain pure unmodified JSON-RPC messages (1 server ping + 5 responses).
    let stdout_lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(stdout_lines.len(), 6, "got: {stdout_lines:?}");

    // Stderr and tap log must log argument keys/size ONLY (never raw values like short-secret-in-body!).
    let stderr = String::from_utf8(output.stderr).unwrap();
    let log_text = std::fs::read_to_string(&log_path).unwrap();
    for text in [&stderr, &log_text] {
        assert!(text.contains("CALL  get_issue  keys=[id]"), "text:\n{text}");
        assert!(
            text.contains("CALL [MUTATING]  create_issue_comment  keys=[body]"),
            "text:\n{text}"
        );
        assert!(text.contains("secret pattern"), "text:\n{text}");
        assert!(text.contains("excluded from policy"), "text:\n{text}");
        assert!(text.contains("--control-file"), "text:\n{text}");
        assert!(
            !text.contains("short-secret-in-body"),
            "raw argument values must never appear in tap logs"
        );
        assert!(
            !text.contains("ghp_ARGSECRET"),
            "secret must never appear in tap logs"
        );
        assert!(
            !text.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
            "response secret must never appear in tap logs"
        );
    }

    // Generated policy file must be 0600, contain ONLY the 2 confirmed tools (excluding nonexistent_tool!),
    // and gate create_issue_comment under `ask`.
    let meta = std::fs::symlink_metadata(&out_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let policy: Value = serde_json::from_slice(&std::fs::read(&out_path).unwrap()).unwrap();
    let srv = &policy["mcpServers"]["github"];
    assert_eq!(srv["command"], "python3");
    assert_eq!(srv["cwd"], json!(std::env::current_dir().unwrap()));
    assert_eq!(srv["tools"], json!(["create_issue_comment", "get_issue"]));
    assert_eq!(srv["ask"], json!(["create_issue_comment"]));

    // Pre-existing world-readable `--log` file must be refused.
    let public_log = dir.path().join("public.log");
    std::fs::write(&public_log, "").unwrap();
    std::fs::set_permissions(&public_log, std::fs::Permissions::from_mode(0o644)).unwrap();
    let bad_log = Command::new(GUESTPASS)
        .args([
            "tap",
            "--log",
            public_log.to_str().unwrap(),
            "--",
            "python3",
            server_py.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!bad_log.status.success(), "world-readable --log must fail");

    // Non-zero server exit must propagate as non-zero tap exit.
    let failing = Command::new(GUESTPASS)
        .args(["tap", "--", "python3", "-c", "import sys; sys.exit(7)"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        !failing.status.success(),
        "natural non-zero server exit must not report success"
    );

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

#[test]
fn audit_generation_requires_complete_catalog_and_preserves_empty_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("catalog.py");
    std::fs::write(
        &script,
        r#"
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg: continue
    result = {} if msg.get("method") == "initialize" else {"tools": []}
    if msg.get("method") == "tools/list" and sys.argv[1] == "endless":
        result["nextCursor"] = "again"
    print(json.dumps({"jsonrpc":"2.0", "id":msg["id"], "result":result}), flush=True)
"#,
    )
    .unwrap();
    let cfg = dir.path().join("config.json");
    for mode in ["static", "endless", "empty"] {
        std::fs::write(
            &cfg,
            serde_json::to_vec(&json!({"mcpServers":{"test":{
                "command":"python3", "args":[script, mode]
            }}}))
            .unwrap(),
        )
        .unwrap();
        let out = dir.path().join(format!("{mode}.json"));
        let mut cmd = Command::new(GUESTPASS);
        cmd.env("HOME", dir.path())
            .args(["audit", "--config"])
            .arg(&cfg)
            .args(["--generate", "test", "--out"])
            .arg(&out);
        if mode == "static" {
            cmd.arg("--no-probe");
        }
        let result = cmd.output().unwrap();
        if mode == "empty" {
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let policy: Value = serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap();
            assert_eq!(policy["mcpServers"]["test"]["tools"], json!([]));
        } else {
            assert!(
                !result.status.success(),
                "{mode} must not generate an unbounded policy"
            );
            assert!(!out.exists());
        }
    }
}

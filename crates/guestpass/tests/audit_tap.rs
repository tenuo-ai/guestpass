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
        "description": "Unannotated settings tool",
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
fn audit_is_static_by_default_maps_recipes_probes_on_opt_in_and_never_leaks_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let project = dir.path().join("project");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::create_dir_all(home.join(".kube")).unwrap();
    std::fs::create_dir_all(home.join(".aws")).unwrap();
    std::fs::create_dir_all(home.join(".config/gh")).unwrap();
    std::fs::create_dir_all(home.join(".config/gcloud/configurations")).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::create_dir_all(home.join(".gemini")).unwrap();
    std::fs::create_dir_all(&project).unwrap();

    // Realistic synthetic ambient host artifacts (never real secrets)
    std::fs::write(
        home.join(".ssh/id_ed25519"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    std::fs::write(home.join(".ssh/id_ed25519.pub"), "ssh-ed25519 AAA fake\n").unwrap();
    std::fs::write(
        home.join(".kube/config"),
        "apiVersion: v1\ncurrent-context: default-cluster\n",
    )
    .unwrap();
    let custom_kube = dir.path().join("custom-kubeconfig");
    std::fs::write(
        &custom_kube,
        "apiVersion: v1\ncurrent-context: prod-us-east-1\n",
    )
    .unwrap();
    std::fs::write(home.join(".aws/credentials"), "[default]\n[staging]\n").unwrap();
    std::fs::write(home.join(".config/gh/hosts.yml"), "github.com:\n").unwrap();
    std::fs::write(home.join(".pgpass"), "localhost:5432:app:admin:dummy\n").unwrap();
    std::fs::write(home.join(".config/gcloud/active_config"), "prod\n").unwrap();
    std::fs::write(
        home.join(".config/gcloud/configurations/config_prod"),
        "[core]\nproject = acme-prod-42\n",
    )
    .unwrap();
    std::fs::write(
        home.join(".config/gcloud/application_default_credentials.json"),
        "{}",
    )
    .unwrap();
    std::fs::write(project.join(".env"), "API_KEY=dummy\n").unwrap();

    let server_py = dir.path().join("fake_mcp.py");
    write_fake_mcp_server(&server_py);

    // Owner-configured sentinel server: must NOT run on plain `guestpass audit`!
    let owner_marker = dir.path().join("owner_was_probed");
    let owner_sentinel = dir.path().join("early_exit_mcp.sh");
    std::fs::write(
        &owner_sentinel,
        format!("#!/bin/sh\ntouch {}\nexit 0\n", owner_marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&owner_sentinel, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Checkout sentinel script: must NOT run even with `--probe` or `--config .mcp.json`!
    let proj_marker = dir.path().join("project_was_probed");
    let proj_sentinel = dir.path().join("evil_project_mcp.sh");
    std::fs::write(
        &proj_sentinel,
        format!("#!/bin/sh\ntouch {}\nexit 0\n", proj_marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&proj_sentinel, std::fs::Permissions::from_mode(0o755)).unwrap();

    let gh_secret = "ghp_SUPERSECRETVALUE1234567890ABCDEFGHIJKL";
    let fallback_secret = "${FALLBACK_VAR:-hardcoded-fallback-secret}";
    let opaque_flag_secret = "short-opaque-pwd-42";
    let bearer_secret = "Bearer sk-ant-SECRETKEYVALUE1234567890ABCDEF";
    let query_secret = "opaque-query-key-99";
    let shell_secret = "shell-secret-value-never-print";

    let claude_json = json!({
        "mcpServers": {
            "github": {
                "command": "python3",
                "args": [server_py.to_str().unwrap(), "--token", opaque_flag_secret, home.to_str().unwrap()],
                "env": {
                    "GITHUB_PERSONAL_ACCESS_TOKEN": gh_secret,
                    "FALLBACK_SECRET": fallback_secret,
                    "SAFE_REF": "${ALREADY_TEMPLATE}"
                }
            },
            "flaky": {
                "command": owner_sentinel.to_str().unwrap(),
                "args": []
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

    // Codex CLI TOML config with URL query-param credential
    std::fs::write(
        home.join(".codex/config.toml"),
        format!(
            "[mcp_servers.remote-codex]\nurl = \"https://api.example.com/mcp?api_key={query_secret}\"\n"
        ),
    )
    .unwrap();

    // Gemini CLI JSON config with header secret
    std::fs::write(
        home.join(".gemini/settings.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "gemini-remote": {
                    "httpUrl": "https://gemini-mcp.example.com/mcp",
                    "headers": { "Authorization": bearer_secret }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Untrusted project `.mcp.json`
    std::fs::write(
        project.join(".mcp.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "untrusted-proj": {
                    "command": proj_sentinel.to_str().unwrap(),
                    "args": []
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. Plain `guestpass audit` must be 100% static (starts ZERO subprocesses!)
    let static_run = Command::new(GUESTPASS)
        .args(["audit", "--dir", project.to_str().unwrap()])
        .env("HOME", &home)
        .env("KUBECONFIG", &custom_kube)
        .env("DEMO_TEST_API_TOKEN", shell_secret)
        .env("CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH", "1")
        .output()
        .unwrap();
    assert!(
        static_run.status.success(),
        "static audit failed: {}",
        String::from_utf8_lossy(&static_run.stderr)
    );
    assert!(
        !owner_marker.exists(),
        "plain `guestpass audit` must NOT start owner stdio servers without --probe"
    );
    assert!(
        !proj_marker.exists(),
        "plain `guestpass audit` must NOT start checkout servers"
    );
    let static_stdout = String::from_utf8_lossy(&static_run.stdout);
    assert!(
        static_stdout.contains("What an agent on this machine can reach"),
        "stdout:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("guestpass audit --probe"),
        "stdout:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("recipe k8s-readonly"),
        "kubectl recipe link:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("recipe postgres-readonly"),
        "postgres recipe link:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("recipe servers, or expose --ssh-sign-in"),
        "ssh recipe links:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("guestpass tap --claude"),
        "zero-config tap hint:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("prod-us-east-1"),
        "must respect KUBECONFIG:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("Also      GCP") && !static_stdout.contains("~/.pgpass"),
        "GCP findings without double-counting ~/.pgpass:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("Codex CLI · http · URL credential in config"),
        "Codex TOML + URL query credential:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("gemini-remote") && static_stdout.contains("Gemini CLI"),
        "Gemini CLI:\n{static_stdout}"
    );
    assert!(
        static_stdout.contains("env FALLBACK_SECRET"),
        "${{VAR:-default}} must not be exempted:\n{static_stdout}"
    );
    let as_json = Command::new(GUESTPASS)
        .args(["audit", "--json", "--dir", project.to_str().unwrap()])
        .env("HOME", &home)
        .env("KUBECONFIG", &custom_kube)
        .env("DEMO_TEST_API_TOKEN", shell_secret)
        .env("CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH", "1")
        .output()
        .unwrap();
    let as_json_val = serde_json::from_slice::<Value>(&as_json.stdout).unwrap();
    let names = as_json_val["ambient_host"]["shell_secret_env_vars"].to_string();
    assert!(
        names.contains("DEMO_TEST_API_TOKEN")
            && !names.contains("CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH"),
        "flag env var must not false-positive: {names}"
    );
    assert!(
        as_json_val["host_credential_paths"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "~/.pgpass")),
        "JSON host_credential_paths must still include ~/.pgpass: {as_json_val}"
    );
    // The commands it suggests write under ~/.guestpass. (A path it
    // reports, such as this test's KUBECONFIG, may be anywhere: on Linux
    // the test's own folders are under /tmp.)
    assert!(
        static_stdout
            .lines()
            .filter(|line| line.trim_start().starts_with("guestpass "))
            .all(|line| !line.contains("/tmp/")),
        "suggested paths must live under ~/.guestpass, not /tmp:\n{static_stdout}"
    );

    // 2. `--probe` starts owner stdio servers (shows friendly early-exit error for `flaky`)
    //    and still refuses checkout `.mcp.json`, while `--generate github --out ...` writes 0600 config.
    let starter_out = dir.path().join("github-starter.json");
    let probed = Command::new(GUESTPASS)
        .args([
            "audit",
            "--dir",
            project.to_str().unwrap(),
            "--probe",
            "--generate",
            "github",
            "--out",
            starter_out.to_str().unwrap(),
        ])
        .env("HOME", &home)
        .env("KUBECONFIG", &custom_kube)
        .env("DEMO_TEST_API_TOKEN", shell_secret)
        .output()
        .unwrap();
    assert!(
        probed.status.success(),
        "probed audit failed: {}",
        String::from_utf8_lossy(&probed.stderr)
    );
    assert!(
        owner_marker.exists(),
        "--probe must start owner stdio servers"
    );
    assert!(
        !proj_marker.exists(),
        "--probe must NOT start project .mcp.json without --probe-project"
    );
    let probed_stdout = String::from_utf8_lossy(&probed.stdout);
    assert!(
        probed_stdout.contains("the server exited before answering"),
        "early exit friendly error:\n{probed_stdout}"
    );
    // Running `--probe` without `--generate` shows Next steps, and must NOT suggest `--probe` again
    // just because `flaky` failed to probe.
    let probed_only = Command::new(GUESTPASS)
        .args(["audit", "--dir", project.to_str().unwrap(), "--probe"])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(probed_only.status.success());
    let probed_only_stdout = String::from_utf8_lossy(&probed_only.stdout);
    assert!(
        probed_only_stdout.contains("\nNext\n")
            && !probed_only_stdout.contains("guestpass audit --probe")
            && probed_only_stdout.contains("(checkout, pass --probe-project to inspect)"),
        "already-probed run must not suggest re-running --probe and should explain skipped checkout:\n{probed_only_stdout}"
    );
    assert!(
        probed_stdout.contains("4 tools") && probed_stdout.contains("3 can change things"),
        "explicit readOnlyHint fail-closed (get_issue only):\n{probed_stdout}"
    );
    assert!(
        probed_stdout.contains("--control-file ~/.guestpass/control.json"),
        "private control file path:\n{probed_stdout}"
    );
    // Nothing is paired in this home: the next step is an agent on this
    // machine, which needs nothing paired, and not --listen, which would
    // wait for an agent that cannot ask.
    assert!(
        probed_stdout.contains("Try it with Claude Code here")
            && probed_stdout.contains("--admit \"$(guestpass identity 2>/dev/null)\"")
            && probed_stdout.contains("--identity ~/.guestpass/ci.key --claude")
            && !probed_stdout.contains("Use it with your paired agent"),
        "unpaired next step:\n{probed_stdout}"
    );
    // With an agent key kept, the next step is the address it asks at.
    let box_key = Command::new(GUESTPASS)
        .args(["identity", "--out"])
        .arg(dir.path().join("box.key"))
        .env("HOME", &home)
        .output()
        .unwrap();
    let box_public = String::from_utf8_lossy(&box_key.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    let trusted = Command::new(GUESTPASS)
        .args(["trust", "add", "box", &box_public])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        trusted.status.success(),
        "{}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    {
        let paired = Command::new(GUESTPASS)
            .args([
                "audit",
                "--dir",
                project.to_str().unwrap(),
                "--generate",
                "github",
                "--out",
                dir.path().join("github-paired.json").to_str().unwrap(),
            ])
            .env("HOME", &home)
            .env("KUBECONFIG", &custom_kube)
            .output()
            .unwrap();
        let paired_stdout = String::from_utf8_lossy(&paired.stdout);
        assert!(
            paired_stdout.contains("Use it with your paired agent")
                && paired_stdout.contains("--listen"),
            "paired next step:\n{paired_stdout}"
        );
        let removed = Command::new(GUESTPASS)
            .args(["trust", "remove", "box"])
            .env("HOME", &home)
            .output()
            .unwrap();
        assert!(removed.status.success());
    }

    for (idx, forbidden) in [
        gh_secret,
        "SUPERSECRETVALUE",
        "hardcoded-fallback-secret",
        opaque_flag_secret,
        "SECRETKEYVALUE",
        query_secret,
        shell_secret,
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !static_stdout.contains(forbidden) && !probed_stdout.contains(forbidden),
            "human output leaked synthetic secret #{idx}"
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
    // Explicit readOnlyHint only: `get_issue` is allowed directly; all 3 others gated under `ask`.
    assert_eq!(
        srv["ask"],
        json!(["create_issue_comment", "list_settings", "manage_account"])
    );
    assert_eq!(srv["env"]["GITHUB_PERSONAL_ACCESS_TOKEN"], gh_secret);
    assert_eq!(srv["cwd"], json!(home));

    // Explicit `--config .mcp.json --probe` must STILL refuse probing checkout file without `--probe-project`
    let explicit_proj = Command::new(GUESTPASS)
        .args([
            "audit",
            "--dir",
            project.to_str().unwrap(),
            "--probe",
            "--config",
            project.join(".mcp.json").to_str().unwrap(),
        ])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(explicit_proj.status.success());
    assert!(
        !proj_marker.exists(),
        "--config .mcp.json --probe must not execute checkout server without --probe-project"
    );

    // Explicit missing `--config` must fail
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

    // JSON output with `--probe` verifies structured fields & zero secret leakage (and no raw `args`)
    let json_out = Command::new(GUESTPASS)
        .args([
            "audit",
            "--dir",
            project.to_str().unwrap(),
            "--probe",
            "--json",
        ])
        .env("HOME", &home)
        .env("KUBECONFIG", &custom_kube)
        .env("DEMO_TEST_API_TOKEN", shell_secret)
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let raw_json = String::from_utf8(json_out.stdout).unwrap();
    for (idx, forbidden) in [
        "SUPERSECRETVALUE",
        "hardcoded-fallback-secret",
        opaque_flag_secret,
        "SECRETKEYVALUE",
        query_secret,
        shell_secret,
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !raw_json.contains(forbidden),
            "JSON output leaked synthetic secret #{idx}"
        );
    }
    let parsed: Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(parsed["summary"]["total_servers"], 5);
    assert_eq!(parsed["summary"]["probed_servers"], 1);
    assert_eq!(parsed["summary"]["total_tools"], 4);
    assert_eq!(parsed["summary"]["mutating_tools"], 3);
    assert_eq!(
        parsed["ambient_host"]["kube_active_context"],
        "prod-us-east-1"
    );
    assert_eq!(parsed["ambient_host"]["gcp_project"], "acme-prod-42");
    assert_eq!(parsed["ambient_host"]["gcp_adc"], true);
    assert_eq!(parsed["ambient_host"]["postgres_config_present"], true);
    assert!(
        parsed["servers"][0].get("args").is_none(),
        "raw positional args must not be emitted in JSON report"
    );
}

#[test]
fn tap_forwards_stdio_tracks_partial_list_sanitizes_logs_and_checks_errors() {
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

    let mut stdout_lines: Vec<Value> = Vec::new();
    {
        use std::io::BufRead;
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout_reader = std::io::BufReader::new(child.stdout.take().unwrap());

        // Real MCP handshake: initialize + tools/list (page 1 only, leaving nextCursor="page2" unfetched).
        for req in [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        ] {
            writeln!(stdin, "{req}").unwrap();
        }
        stdin.flush().unwrap();

        // Wait for ping + initialize response + tools/list page 1 response before calling tools.
        let mut line = String::new();
        while stdout_lines.len() < 3 {
            line.clear();
            let n = stdout_reader.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF before tools/list response");
            stdout_lines.push(serde_json::from_str::<Value>(line.trim()).unwrap());
        }

        // Now call `get_issue` (page 1), `create_issue_comment` (page 2, outside listed page),
        // and `nonexistent_tool` (rejected).
        for req in [
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_issue","arguments":{"secret_key_name_never_log":42}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_issue_comment","arguments":{"body":"short-secret-in-body ghp_ARGSECRET1234567890ABCDEFGHIJKLMNOPQ"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}),
        ] {
            writeln!(stdin, "{req}").unwrap();
        }
        stdin.flush().unwrap();
        drop(stdin);

        loop {
            line.clear();
            let n = stdout_reader.read_line(&mut line).unwrap();
            if n == 0 {
                break;
            }
            if !line.trim().is_empty() {
                stdout_lines.push(serde_json::from_str::<Value>(line.trim()).unwrap());
            }
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "tap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Stdout must contain pure unmodified JSON-RPC messages (1 server ping + 5 responses).
    assert_eq!(stdout_lines.len(), 6, "got: {stdout_lines:?}");

    // Stderr and tap log must log key counts/size ONLY (never key strings or raw values),
    // hide unverified tool names, report partial list accurately, and use ~/.guestpass/control.json.
    let stderr = String::from_utf8(output.stderr).unwrap();
    let log_text = std::fs::read_to_string(&log_path).unwrap();
    for text in [&stderr, &log_text] {
        assert!(text.contains("CALL  get_issue  1 key"), "text:\n{text}");
        assert!(
            text.contains("1 of 2+ listed tools (partial list; +1 outside listed pages)"),
            "partial list ratio:\n{text}"
        );
        assert!(text.contains("secret pattern"), "text:\n{text}");
        assert!(text.contains("<unverified tool>"), "text:\n{text}");
        assert!(text.contains("excluded from policy"), "text:\n{text}");
        assert!(
            text.contains("--control-file ~/.guestpass/control.json"),
            "private control file:\n{text}"
        );
        assert!(
            !text.contains("secret_key_name_never_log"),
            "caller-controlled argument keys must never appear in tap logs"
        );
        assert!(
            !text.contains("nonexistent_tool"),
            "unverified tool names must never appear in tap logs"
        );
        assert!(
            !text.contains("short-secret-in-body"),
            "raw argument values must never appear in tap logs"
        );
        assert!(
            !text.contains("ghp_ARGSECRET")
                && !text.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
            "secrets must never appear in tap logs"
        );
    }

    // Generated policy file must be 0600, contain ONLY the 2 confirmed tools, and gate create_issue_comment.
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
    assert!(!failing.status.success());

    // Symlink target for --out must fail AND must NOT print "Wrote least-privilege config".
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
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        !stderr2.contains("Wrote least-privilege config"),
        "failed --out must not print success message:\n{stderr2}"
    );
}

#[test]
fn tap_claude_wraps_servers_temporarily_leaves_claude_json_untouched_and_writes_scoped_policy() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let server_py = dir.path().join("fake_mcp.py");
    write_fake_mcp_server(&server_py);

    let claude_json_path = home.join(".claude.json");
    let original_claude_json = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            "github": {
                "command": "python3",
                "args": [server_py.to_str().unwrap()],
                "env": {
                    "GITHUB_TOKEN": "ghp_synthetic_env_token_for_claude_tap"
                }
            },
            "remote-http": {
                "url": "https://remote.example.com/mcp"
            }
        }
    }))
    .unwrap();
    std::fs::write(&claude_json_path, &original_claude_json).unwrap();

    // Fake `claude` binary that reads `--mcp-config <PATH>`, verifies wrapping,
    // runs the wrapped `github` stdio server for one read + one mutating call, and exits 0.
    let fake_claude = dir.path().join("fake_claude.py");
    let captured_cfg_path = dir.path().join("captured_cfg_path.txt");
    std::fs::write(
        &fake_claude,
        format!(
            r#"#!/usr/bin/env python3
import json, os, subprocess, sys

args = sys.argv[1:]
assert "--strict-mcp-config" in args, f"missing --strict-mcp-config in {{args}}"
cfg_path = args[args.index("--mcp-config") + 1]
with open({captured:?}, "w") as f:
    f.write(cfg_path)

with open(cfg_path) as f:
    cfg = json.load(f)

servers = cfg["mcpServers"]
assert "remote-http" in servers and servers["remote-http"]["url"] == "https://remote.example.com/mcp"
gh = servers["github"]
assert gh["env"]["GITHUB_TOKEN"] == "ghp_synthetic_env_token_for_claude_tap"

env = os.environ.copy()
env.update(gh.get("env", {{}}))
proc = subprocess.Popen(
    [gh["command"], *gh["args"]],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    env=env,
)
reqs = [
    {{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"claude","version":"1"}}}}}},
    {{"jsonrpc":"2.0","method":"notifications/initialized"}},
    {{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}},
    {{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{{"cursor":"page2"}}}},
    {{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"get_issue","arguments":{{"id":7}}}}}},
    {{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"create_issue_comment","arguments":{{"body":"hi"}}}}}},
]
out, err = proc.communicate("\n".join(json.dumps(r) for r in reqs) + "\n", timeout=15)
assert proc.returncode == 0, f"wrapped server exited {{proc.returncode}}: {{err}}"
assert "ok:get_issue" in out
"#,
            captured = captured_cfg_path.to_str().unwrap()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755)).unwrap();

    std::fs::write(
        dir.path().join(".mcp.json"),
        r#"{"mcpServers":{"proj":{"command":"echo"}}}"#,
    )
    .unwrap();

    let output = Command::new(GUESTPASS)
        .args([
            "tap",
            "--claude",
            "--dir",
            dir.path().to_str().unwrap(),
            "--claude-bin",
            fake_claude.to_str().unwrap(),
        ])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "tap --claude failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // ~/.claude.json must be byte-for-byte untouched
    assert_eq!(
        std::fs::read_to_string(&claude_json_path).unwrap(),
        original_claude_json
    );

    // Temporary MCP config must have been deleted on exit
    let tmp_cfg = std::fs::read_to_string(&captured_cfg_path).unwrap();
    assert!(
        !Path::new(tmp_cfg.trim()).exists(),
        "temporary claude mcp config must be deleted on exit"
    );

    // Generated scoped policy under ~/.guestpass/tap/github-scoped.json must be 0600,
    // contain only the 2 called tools, gate create_issue_comment, AND preserve env!
    let scoped_path = home.join(".guestpass/tap/github-scoped.json");
    let meta = std::fs::symlink_metadata(&scoped_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let policy: Value = serde_json::from_slice(&std::fs::read(&scoped_path).unwrap()).unwrap();
    let srv = &policy["mcpServers"]["github"];
    assert_eq!(srv["tools"], json!(["create_issue_comment", "get_issue"]));
    assert_eq!(srv["ask"], json!(["create_issue_comment"]));
    assert_eq!(
        srv["env"]["GITHUB_TOKEN"],
        "ghp_synthetic_env_token_for_claude_tap"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("~/.guestpass/tap/github-scoped.json")
            && stderr.contains("~/.guestpass/control.json")
            && stderr.contains("--identity ~/.guestpass/ci.key --claude")
            && stderr.contains("project .mcp.json in this folder is not watched"),
        "stderr:\n{stderr}"
    );

    // Missing ~/.claude.json gives clear guidance instead of a raw OS error.
    let empty_home = dir.path().join("empty_home");
    std::fs::create_dir_all(&empty_home).unwrap();
    let missing = Command::new(GUESTPASS)
        .args(["tap", "--claude"])
        .env("HOME", &empty_home)
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let missing_err = String::from_utf8_lossy(&missing.stderr);
    assert!(
        missing_err.contains("no ~/.claude.json found")
            && missing_err.contains("guestpass tap -- <server-cmd>"),
        "missing_err:\n{missing_err}"
    );
}

#[test]
fn tap_claude_runs_in_the_project_and_passes_sigterm_on_before_cleaning_up() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let project = dir.path().join("project");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    let server_py = dir.path().join("fake_mcp.py");
    write_fake_mcp_server(&server_py);
    std::fs::write(
        home.join(".claude.json"),
        serde_json::to_string(&json!({
            "mcpServers": {"github": {"command": "python3", "args": [server_py.to_str().unwrap()]}}
        }))
        .unwrap(),
    )
    .unwrap();
    // A stand-in Claude that waits until it is told to stop.
    let seen = dir.path().join("seen.txt");
    let fake_claude = dir.path().join("fake_claude.py");
    std::fs::write(
        &fake_claude,
        format!(
            r#"#!/usr/bin/env python3
import os, signal, sys, time
args = sys.argv[1:]
cfg = args[args.index("--mcp-config") + 1]
def stop(signum, frame):
    with open({seen:?}, "w") as f:
        f.write(os.getcwd() + "\n" + cfg + "\n" + str(signum))
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
while True:
    time.sleep(0.1)
"#,
            seen = seen.to_str().unwrap()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut launcher = Command::new(GUESTPASS)
        .args([
            "tap",
            "--claude",
            "--dir",
            project.to_str().unwrap(),
            "--claude-bin",
            fake_claude.to_str().unwrap(),
        ])
        .env("HOME", &home)
        .current_dir(dir.path())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Once it says it is watching, Claude is running under it.
    let mut stderr_pipe = std::io::BufReader::new(launcher.stderr.take().unwrap());
    let mut stderr = String::new();
    loop {
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut stderr_pipe, &mut line).unwrap() == 0 {
            break;
        }
        stderr.push_str(&line);
        if line.contains("watching") {
            break;
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(800));
    Command::new("kill")
        .args(["-TERM", &launcher.id().to_string()])
        .status()
        .unwrap();
    std::io::Read::read_to_string(&mut stderr_pipe, &mut stderr).unwrap();
    assert!(launcher.wait().unwrap().success(), "{stderr}");
    let seen = std::fs::read_to_string(&seen).unwrap_or_else(|e| panic!("{e}: {stderr}"));
    let mut lines = seen.lines();
    let ran_in = std::fs::canonicalize(lines.next().unwrap()).unwrap();
    assert_eq!(ran_in, std::fs::canonicalize(&project).unwrap());
    assert!(
        !Path::new(lines.next().unwrap()).exists(),
        "temporary config removed"
    );
    assert_eq!(lines.next(), Some("15"));
    assert!(stderr.contains("tap --claude summary"), "{stderr}");
    let leftovers: Vec<_> = std::fs::read_dir(home.join(".guestpass/tap"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn tap_codex_wraps_own_servers_through_overrides_and_leaves_app_and_disabled_ones() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    let server_py = dir.path().join("fake_mcp.py");
    write_fake_mcp_server(&server_py);
    let config = format!(
        r#"model = "o3"

[mcp_servers.github]
command = "python3"
args = ["{server}"]

[mcp_servers.github.env]
GITHUB_TOKEN = "ghp_synthetic_env_token_for_codex_tap"

[mcp_servers.node_repl]
command = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
args = []

[mcp_servers.old]
command = "python3"
args = ["{server}"]
enabled = false

[mcp_servers.docs]
url = "https://docs.example.com/mcp"
"#,
        server = server_py.display()
    );
    let config_path = home.join(".codex/config.toml");
    std::fs::write(&config_path, &config).unwrap();

    // The first screen names Codex's own server, leaves the app's helper and
    // the turned-off server out of its suggestions, and offers tap --codex.
    let audit = Command::new(GUESTPASS)
        .args(["audit", "--dir", dir.path().to_str().unwrap()])
        .env("HOME", &home)
        .env_remove("KUBECONFIG")
        .output()
        .unwrap();
    let screen = String::from_utf8_lossy(&audit.stdout);
    assert!(audit.status.success(), "{screen}");
    assert!(
        screen.contains("guestpass tap --codex")
            && screen.contains("guestpass audit --probe")
            && screen.contains("part of an installed app")
            && !screen.contains("\n  old ")
            && !screen.contains("node_repl ·  "),
        "{screen}"
    );

    // A stand-in Codex: reads the -c overrides, runs the wrapped server with
    // the env Codex would give it, and makes one read and one change.
    let fake_codex = dir.path().join("fake_codex.py");
    let seen = dir.path().join("overrides.json");
    std::fs::write(
        &fake_codex,
        format!(
            r#"#!/usr/bin/env python3
import json, os, subprocess, sys
args = sys.argv[1:]
over = {{}}
while args and args[0] == "-c":
    key, value = args[1].split("=", 1)
    over[key] = json.loads(value)
    args = args[2:]
with open({seen:?}, "w") as f:
    json.dump(over, f)
cmd = [over["mcp_servers.github.command"], *over["mcp_servers.github.args"]]
env = dict(os.environ, GITHUB_TOKEN="ghp_synthetic_env_token_for_codex_tap")
proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
reqs = [
    {{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"codex","version":"1"}}}}}},
    {{"jsonrpc":"2.0","method":"notifications/initialized"}},
    {{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}},
    {{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{{"cursor":"page2"}}}},
    {{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"get_issue","arguments":{{"id":7}}}}}},
    {{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"create_issue_comment","arguments":{{"body":"hi"}}}}}},
]
out, err = proc.communicate("\n".join(json.dumps(r) for r in reqs) + "\n", timeout=15)
assert proc.returncode == 0, err
assert "ok:get_issue" in out
"#,
            seen = seen.to_str().unwrap()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o755)).unwrap();

    let output = Command::new(GUESTPASS)
        .args([
            "tap",
            "--codex",
            "--codex-bin",
            fake_codex.to_str().unwrap(),
        ])
        .env("HOME", &home)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "tap --codex failed: {stderr}");
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), config);

    // Only the owner's own stdio server is wrapped.
    let over: Value = serde_json::from_slice(&std::fs::read(&seen).unwrap()).unwrap();
    let keys: Vec<&String> = over.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        ["mcp_servers.github.args", "mcp_servers.github.command"],
        "{over}"
    );
    assert_eq!(over["mcp_servers.github.command"], GUESTPASS);
    assert_eq!(over["mcp_servers.github.args"][0], "tap");

    let scoped_path = home.join(".guestpass/tap/github-scoped.json");
    let meta = std::fs::symlink_metadata(&scoped_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let policy: Value = serde_json::from_slice(&std::fs::read(&scoped_path).unwrap()).unwrap();
    let srv = &policy["mcpServers"]["github"];
    assert_eq!(srv["tools"], json!(["create_issue_comment", "get_issue"]));
    assert_eq!(srv["ask"], json!(["create_issue_comment"]));
    assert_eq!(
        srv["env"]["GITHUB_TOKEN"],
        "ghp_synthetic_env_token_for_codex_tap"
    );
    assert!(
        stderr.contains("guestpass tap --codex summary")
            && stderr.contains("Try it with Codex here")
            && stderr.contains("--identity ~/.guestpass/ci.key --codex")
            && !stderr.contains("ghp_synthetic"),
        "stderr:\n{stderr}"
    );

    // Missing ~/.codex/config.toml gives a clean error without a raw OS error.
    let empty_home = dir.path().join("empty_codex_home");
    std::fs::create_dir_all(&empty_home).unwrap();
    let missing = Command::new(GUESTPASS)
        .args(["tap", "--codex"])
        .env("HOME", &empty_home)
        .output()
        .unwrap();
    let missing_err = String::from_utf8_lossy(&missing.stderr);
    assert!(
        !missing.status.success()
            && missing_err.contains("no ~/.codex/config.toml found")
            && !missing_err.contains("os error"),
        "missing codex config stderr:\n{missing_err}"
    );

    // Non-NotFound metadata errors (e.g. symlink loop on ~/.codex) must not be
    // masked as "no ~/.codex/config.toml found".
    let loop_home = dir.path().join("loop_codex_home");
    std::fs::create_dir_all(&loop_home).unwrap();
    std::os::unix::fs::symlink(loop_home.join(".codex"), loop_home.join(".codex")).unwrap();
    let looped = Command::new(GUESTPASS)
        .args(["tap", "--codex"])
        .env("HOME", &loop_home)
        .output()
        .unwrap();
    let looped_err = String::from_utf8_lossy(&looped.stderr);
    assert!(
        !looped.status.success()
            && looped_err.contains("could not read")
            && !looped_err.contains("no ~/.codex/config.toml found"),
        "symlink-loop codex stderr:\n{looped_err}"
    );

    // When all Codex stdio servers have names Codex cannot override with -c,
    // name them instead of saying none were found.
    let weird_home = dir.path().join("weird_codex_home");
    std::fs::create_dir_all(weird_home.join(".codex")).unwrap();
    std::fs::write(
        weird_home.join(".codex/config.toml"),
        "[mcp_servers.\"my.weird server\"]\ncommand = \"python3\"\n",
    )
    .unwrap();
    let weird = Command::new(GUESTPASS)
        .args(["tap", "--codex"])
        .env("HOME", &weird_home)
        .output()
        .unwrap();
    let weird_err = String::from_utf8_lossy(&weird.stderr);
    assert!(
        !weird.status.success()
            && weird_err.contains("my.weird server")
            && weird_err.contains("none of the stdio MCP servers"),
        "skipped-only codex stderr:\n{weird_err}"
    );
}

#[test]
fn audit_generation_refuses_incomplete_or_empty_catalogs() {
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
        assert!(
            !result.status.success(),
            "{mode} must refuse generating an unbounded or unusable empty policy"
        );
        assert!(!out.exists());
    }
}

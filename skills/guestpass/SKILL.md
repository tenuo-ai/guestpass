---
name: guestpass
description: Let an AI coding agent use another machine with only the files, folder listings, exact offline commands, GitHub or Kubernetes read-only tools, or local MCP tools you choose, under time-limited Tenuo warrants, per-call approval gates, and signed session records. Use when setting up a Guestpass host or guest, debugging a failing GitHub Actions Linux or macOS runner without SSH (actions/hold), running an autonomous agent in Docker or on a VPS (--listen, standby, --telegram), or verifying a session record (verify-session).
---

# Guestpass Usage Guide

Guestpass lets an AI coding agent use another machine with only the files, folder listings, exact offline commands, or local MCP tools you choose, while credentials stay on that machine. Every grant is a signed Tenuo warrant verified on the host on every call, and every session produces an offline-verifiable Ed25519 hash-chained record.

## 1. Choose the Right Mode

| Goal | Host side | Guest / agent side | Bridge involved? |
| --- | --- | --- | --- |
| Quick help from a human or remote agent (no guest install) | `guestpass expose . --via https://guest.tenuo.ai --open -- <cmd>` | Browser link -> remote MCP URL (Claude Code, Cursor) | Yes (bridge holds guest key and sees tool traffic) |
| Direct peer-to-peer sharing (guest holds own key) | `env -u GUESTPASS_BRIDGE -u GUESTPASS_GATEWAY guestpass expose . --read <file> -- <cmd>` | `guestpass connect guestpass2:... --claude` | No |
| Failing GitHub Actions Linux or macOS runner (no SSH, no runner secrets) | `tenuo-ai/guestpass/actions/hold@<SHA>` with `admit: ${{ vars.GUESTPASS_KEY }}` | `guestpass connect guestpass2:... --identity ~/.guestpass/ci.key --claude` | No |
| Autonomous agent in a container or on a VPS | `guestpass pair` (once), then `guestpass expose ... --listen --save` (`--preset` later) | `guestpass join <code> --claude --clients-stopped` (or `--cursor` / `--mcp-json`), runs `standby --to <HOST_ADDRESS>` | Pairing lookup only (skip with `--direct`); sessions are direct P2P |
| Headless server (no browser) | `guestpass expose ... --control-file /private/owner.json` | `guestpass owner --control-file ...` manages invites, approvals, and close | Optional (`--via`) |

Use `actions/hold` to debug failing Linux or macOS CI jobs directly on the runner (flaky test reruns with debug flags, inspecting logs/JUnit/dumps, platform-specific repros). Combine `list: .`, `env-info: true`, `read-dir`, and `allow-requests: true` (or a separate `owner` key) so the agent can inspect project layout and tool versions and ask you for one more file, folder listing, or exact command while the runner is kept. Do not treat it as an interactive SSH shell: commands run offline without runner secrets, and `actions/hold` cannot reach GitHub Actions service containers. When the step finishes, it writes a readable verification summary to the GitHub Actions job summary and uploads `record.json` as an artifact.

## 2. Pair Machines or Create Keys Safely

For a laptop and container/VPS pair, prefer 6-digit pairing:

```sh
# On the host (prints a 6-digit code, or a direct token with --direct):
guestpass pair

# Stop MCP clients on the agent box until installation finishes.
# On the agent box (creates ~/.guestpass/agent.key if absent and wires the MCP config):
guestpass join 605-271 --name my-box --claude --clients-stopped    # or --cursor / --mcp-json / --print-config
```

Both terminals display a 3-word confirmation code bound to `(code, host_address, guest_pubkey, host_nonce, guest_nonce)` with commit-reveal. Compare and confirm the code on both machines; the guest saves the host and installs MCP configuration only after guest-side confirmation.

For manual or CI provisioning, Guestpass requires private key files to be `chmod 600` regular files under 128 bytes. `guestpass identity` writes one that way, and makes a missing parent directory with `0700` permissions:

```sh
guestpass identity --out ~/.guestpass/agent.key
```

The command prints the base64 public key on stdout. Share only that public key (for `guestpass trust add <name> <PUBKEY>` or `admit: ${{ vars.GUESTPASS_KEY }}`). Never copy or transmit the `.key` file.

## 3. Scope Host Access Tightly

### Files, project layout, and offline commands

- Pass exact paths with `--read FILE` (repeatable; max 16 MiB per file, 32,000 characters per call). Add `--no-auto` to suppress auto-suggested top-level config files.
- Pass `--read-dir DIR` (or `read-dir` in `actions/hold`) to offer every non-secret file currently inside a folder, up to 50 files total (useful for logs or test reports whose names vary).
- Pass `--list DIR` (or `list` in `actions/hold`, e.g. `.`) to let the agent list file names up to three levels deep without granting read access to their contents.
- Pass `--env-info` (or `env-info: true` in `actions/hold`) to expose the host OS, architecture, and versions of the tools the project uses.
- Pass `--allow-requests` (with `--admit`, or `allow-requests: true` in `actions/hold`) to let the agent ask for one more file, folder listing, or exact command via `guestpass_request_item`, answered in the agent's own window. For a stricter split, pass `--owner KEY` (or `owner:` in `actions/hold`) with a separate public key and answer requests from a second terminal with `guestpass owner --remote <TICKET> --identity <OWNER_KEY_FILE>`.
- Pass `--save [NAME]` on `guestpass expose` to store the current flags privately in `~/.guestpass/presets.json` (`chmod 600`, never inside a repository), and `--preset [NAME]` to reload them. Manage presets with `guestpass preset list|show|remove`.
- Pass exact command argvs after `--` (for one command) or with repeatable `--run-json '["cmd","arg1"]'`.
- Shared commands run offline in a sandbox for at most 60 seconds and cannot read common credential filenames or alter `.claude`, `.cursor`, CI workflows, or hook configs. They can still read other non-secret files inside the shared project root, and files outside the home folder such as system files, so only offer commands you would run yourself.
- On Ubuntu 23.10+, unprivileged user namespaces require an AppArmor profile bound to a fixed binary path (do not rely on `npx` for AppArmor). Install a release binary at `/usr/local/bin/guestpass`, generate the profile with `/usr/local/bin/guestpass apparmor-profile`, and load it with `apparmor_parser -r`. On disposable runners only, `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` works until reboot.

### GitHub tools (`--github`)

```sh
guestpass expose . --no-auto --github owner/repo --pr 42 --listen --telegram
```

- Uses your local `gh` login, `GITHUB_TOKEN`, or `--github-token-file FILE` on the host; the token never leaves the host.
- Read-only by default. Adding `--allow-comments` enables posting PR/issue comments under `"ask"` (every comment waits for host approval). No push, merge, or close tools exist.
- `--allow-comments` requires `--telegram` or `--control-file`; the browser dashboard handles session admission, not per-call `"ask"` answers.

### Kubernetes tools (`k8s-tools` via `--upstreams`)

`guestpass k8s-tools` is a read-only stdio MCP server scoped to one namespace (and optionally one `--deployment`). It does **not** read `~/.kube/config`; pass explicit `--api-server`, `--token-file`, and `--ca-file` flags in an `--upstreams` JSON file:

```json
{
  "mcpServers": {
    "k8s": {
      "command": "guestpass",
      "args": [
        "k8s-tools",
        "--namespace", "staging",
        "--api-server", "https://YOUR_CLUSTER_API",
        "--token-file", "/path/to/sa.token",
        "--ca-file", "/path/to/ca.crt"
      ],
      "tools": ["k8s_list", "k8s_get", "k8s_events"]
    }
  }
}
```

To expose bounded pod logs (at most 32 KiB, 1,000 lines, 24 hours; no follow), add `--allow-logs` to `args` and `"k8s_pod_logs"` to `tools`. To expose cluster API health, add `--allow-cluster-health` to `args` and `"k8s_api_health"` to `tools`.

### Upstream MCP servers (`--upstreams`)

- List only the exact tool names to expose in `"tools"`.
- Pin constant arguments in `"fixed": {"tool_name": {"arg": "value"}}`. The host enforces fixed values before forwarding; verify that the upstream server itself respects them.
- Put mutating or sensitive tools in `"ask": ["tool_name"]` so every call pauses for an explicit host-signed approval.
- Upstream stdio servers run as your own local process outside the shared-command sandbox.

## 4. Configure Per-Call Approvals (`"ask"`), `--telegram`, and Privacy

Any tool listed in `"ask"` (including `--allow-comments`) requires either `--control-file FILE` or `--telegram`:

- **Local-only CLI approval (`--control-file` without `--telegram`):**
  ```sh
  guestpass owner --control-file /private/owner.json status
  guestpass owner --control-file /private/owner.json approve-call CALL_ID
  guestpass owner --control-file /private/owner.json deny-call CALL_ID
  ```
- **Phone approval (`--telegram`):** Link a dedicated `@BotFather` bot once with `guestpass telegram link --token-file FILE`, then start `guestpass expose` with `--telegram`.
- **Privacy rule:** `--telegram` sends pending call arguments through Telegram's servers even if `--control-file` is also passed (`--control-file` alongside `--telegram` only adds a local fallback for calls whose arguments are too long to display in Telegram). If sensitive tool arguments must never traverse Telegram, omit `--telegram` and use `--control-file` exclusively.
- Pending calls time out after 5 minutes on direct connections (2 minutes through a bridge), with at most 2 pending calls per guest. Each approval signs over that single call and its exact arguments.

## 5. Operate Cleanly on the Guest / Agent Side

### With `guestpass connect` (tickets / `actions/hold`)

Exposed control tools: `guestpass_status`, `guestpass_call`, `guestpass_done`, `guestpass_request_item` (when the host runs with `--allow-requests` or `--owner`), and (when delegation depth > 0) `guestpass_delegate`.

1. Call `guestpass_status` (or inspect `gp<id>_*` tools) first to see granted items and schemas.
2. Do not retry denied calls with ungranted paths or altered command arguments. If `guestpass_request_item` is available and another file, folder listing, or exact command is genuinely needed, ask once with a concise reason.
3. Call `guestpass_done` when finished. In `--admit` and `actions/hold` sessions, this exits the host immediately instead of burning the remaining session deadline and records a clean guest revocation in the evidence chain.

### With `guestpass standby` (throwaway boxes / on-demand passes)

Exposed control tools: `guestpass_request`, `guestpass_session`, and `guestpass_call` (plus `p<pass>_gp<item>_...` tools while a pass is active).

1. Start idle with zero access (`guestpass standby --name <name> --identity <key> --to <HOST_ADDRESS>` or through a bridge).
2. Call `guestpass_request` with a concise `want` string describing the specific task.
3. Wait for owner approval with `guestpass_session` (`action: "wait"`).
4. When done, call `guestpass_session` with `action: "disconnect"` (not `guestpass_done`) to drop the active 15-minute pass cleanly and return to idle.

## 6. Seal and Verify Session Records Offline

- With `--control-file`, always run `close` and verify the file is saved before `stop`:
  ```sh
  guestpass owner --control-file /private/owner.json close > record.json
  guestpass owner --control-file /private/owner.json stop
  ```
- With interactive `guestpass expose` or `expose --listen`, pass `--evidence PATH` (must not exist yet) or use the default `.guestpass/sharing-<SESSION>.json`, and stop the host cleanly (`Ctrl+C`) so the closing checkpoint is written.
- Verify offline against the session root key obtained out-of-band (for `connect`, printed on stderr as `Host evidence key: ...`; for the host, shown in the dashboard / output):
  ```sh
  guestpass verify-session record.json --root SESSION_ROOT_KEY
  ```
  Pass `--allow-incomplete` only when inspecting an in-progress snapshot from a still-running host.

## 7. Security Boundaries (What Guestpass Does Not Protect Against)

- **Model provider visibility:** Anything returned by an allowed tool can be sent by the guest agent to its LLM provider. Revoking stops future calls; it cannot recall data already sent.
- **LLM credentials on a throwaway box:** A compromised throwaway box still exposes whatever model API key or login lives inside that box.
- **Compromised host machine:** The host holds `~/.guestpass/address.key`, enforces Tenuo warrants, and signs the evidence chain.
- **Never run `guestpass dev` in real sessions:** `GUESTPASS_DEV=1` skips safety checks and approval screens and is strictly for Guestpass's own development.

## Further Reading

- [Send and receive a guestpass](../../docs/multi-user-sharing.md)
- [CI debugging recipe](../../docs/ci-debugging.md)
- [Throwaway agent box recipe](../../docs/throwaway-agent-box.md)
- [Tenuo human approvals](https://tenuo.ai/approvals) and [Tenuo quickstart](https://tenuo.ai/quickstart/)

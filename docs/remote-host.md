# Expose a container or remote VM as a scoped MCP server

Turn a running Docker container, staging VM or headless Linux server into a temporary, scoped MCP server for your local AI agent (Claude Code, Cursor or any MCP client).

File tools read only the files you list. Your agent can also run the exact commands you allow, offline and without a shell. Those commands can read or change other non-secret project files inside the sandbox. There is no SSH daemon to expose, no inbound port to open, and every session produces an offline-verifiable signed record.

## Why this instead of `ssh-mcp` or `docker exec`

| | Guestpass | `ssh-mcp`, raw SSH, `docker exec` |
| --- | --- | --- |
| What your agent gets | Listed files, folder listings and exact offline commands | An interactive shell |
| Secrets on the host | Secret files skipped by `--read-dir`; commands run in an OS sandbox without credential files | Accessible to any shell command |
| Network from commands | Offline (Landlock + network namespaces on Linux; Seatbelt on macOS) | Full container or host network |
| Inbound ports or SSH daemon | None needed (E2E-encrypted over iroh QUIC) | Requires SSH/Docker daemon access or VPN |
| Runtime expansion | Optional `--allow-requests`: agent asks for one more item in your window | Unbounded shell |
| Afterwards | Hash-chained Ed25519 `record.json` verified offline | None, or raw terminal logs |

## Quickstart

### 1. Create a key on your machine (once)

Install Guestpass on your laptop via npm (`npm install -g @tenuo/guestpass`) or Homebrew (`brew install tenuo-ai/tap/guestpass`) and create a private key that stays on your machine:

```sh
mkdir -m 700 -p ~/.guestpass
guestpass identity --out ~/.guestpass/remote.key
```

Copy the single-line **public key** printed to stdout. A public key is not a secret.

### 2. Start Guestpass on the container or remote VM

Install Guestpass on the target machine:

- **With Node.js (containers or VMs):** run directly with `npx --yes @tenuo/guestpass ...` (works even in minimal images such as `node:22-slim`).
- **With Homebrew on Linux:** `brew install tenuo-ai/tap/guestpass`
- **Standalone Linux binary (`x64` or `arm64`, glibc 2.34+):** download `guestpass-linux-x64` (or `guestpass-linux-arm64`) and `SHA256SUMS` from [GitHub Releases](https://github.com/tenuo-ai/guestpass/releases) and verify with `sha256sum --check --ignore-missing SHA256SUMS`.

After verifying a standalone download, install it on your PATH (use `guestpass-linux-arm64` instead on ARM64):

```sh
sudo install -m 755 guestpass-linux-x64 /usr/local/bin/guestpass
guestpass --version
```

Then expose only what you want your agent to inspect, naming your public key with `--admit`:

```sh
guestpass expose /app \
  --list . \
  --read-dir logs \
  --env-info \
  --admit YOUR_PUBLIC_KEY \
  --allow-requests \
  --seconds 1800 \
  --evidence /tmp/guestpass-record.json \
  -- pg_isready --version
```

What each flag does:

- `/app` is the project or service root. All `--read`, `--read-dir` and `--list` paths stay inside it.
- `--list .` lets your agent list file names up to three levels deep (names only; reading still requires `--read` or `--read-dir`).
- `--read-dir logs` offers up to 50 non-secret files currently inside `/app/logs` (files whose names mark secrets are skipped). Repeat `--read FILE` for individual files, or add `--no-auto` to omit top-level config files.
- `--env-info` offers OS, architecture and project tool versions.
- `--admit YOUR_PUBLIC_KEY` admits only the holder of that key without a browser dashboard on the remote host.
- `--allow-requests` lets your agent ask for one more file, folder listing or exact command while debugging; Guestpass prompts you in your agent's own window before adding it.
- `-- pg_isready --version` checks the PostgreSQL client version with one exact offline command (use repeatable `--run-json '["cmd","arg"]'` to offer more than one command).
- `--seconds 1800` sets a hard deadline (30 minutes; up to 24 hours).

The host prints one `guestpass connect ...` line. Only your key can use it.

### 3. Connect your local agent

Run the printed `guestpass connect` line on your laptop with your private key:

```sh
guestpass connect guestpass2:... --identity ~/.guestpass/remote.key --claude
```

Use `--print-config` instead of `--claude` for Cursor or any other stdio MCP client.

Save the `Host evidence key:` printed on stderr when Guestpass connects. With `--claude`, it appears in your terminal. With `--print-config`, the command only prints configuration; after adding that configuration and starting Guestpass in your MCP client, retrieve the key from that client’s MCP server stderr logs. When your agent finishes and calls `guestpass_done`, the remote host ends the session immediately and writes the signed record to `--evidence`.

### 4. Verify the session record offline

Copy `guestpass-record.json` from the container or VM and verify it against the `Host evidence key` from step 3:

```sh
guestpass verify-session guestpass-record.json --root SESSION_ROOT_KEY
```

This checks the Ed25519 signature chain and confirms nothing in the record was modified after the host signed it.

## Interactive approvals without SSH

If you prefer to approve each connection from your phone or a second terminal instead of pre-admitting a key with `--admit`:

- **Approve from Telegram (`--listen --telegram`):** keep trusted keys with `guestpass trust add` on the host, then start `guestpass expose /app --read-dir logs --listen --telegram`. Your local agent requests access with `guestpass request --to ADDRESS --identity ~/.guestpass/remote.key`, and you tap **Let in** or **Deny** on Telegram.
- **Approve from a second terminal (`--control-file`):** start `guestpass expose` with `--control-file /private/path/owner.json` and manage invitations and approvals with `guestpass owner`.

See [Run on a server](multi-user-sharing.md#run-on-a-server) for the full command reference.

## Container and Ubuntu notes

- **Inside a Docker container:** shared commands run in a Linux user namespace + Landlock sandbox. Standard unprivileged Docker containers may block nested `unshare(CLONE_NEWUSER)` under the default seccomp profile; if you only need read-only file/log inspection (`--read`, `--read-dir`, `--list`, `--env-info`), no command sandbox is needed. Command sharing needs a seccomp profile that permits the required namespace and mount operations (`--security-opt seccomp=unconfined` removes the seccomp restriction). On AppArmor-enabled hosts, Docker’s `docker-default` profile also denies mounts used to hide secret files; a compatible AppArmor profile is required as well. Disabling seccomp alone is not sufficient. See [Docker AppArmor profiles](https://docs.docker.com/engine/security/apparmor/) for loading and selecting a custom profile.
- **Ubuntu 23.10+ VMs:** Ubuntu restricts unprivileged user namespaces by default. Install the standalone binary at a fixed path and load the Guestpass AppArmor profile as described in [Commands on Ubuntu](multi-user-sharing.md#commands-on-ubuntu).
- **Transport:** key-based sessions (`--admit`, `--listen`) travel end-to-end encrypted over iroh QUIC through the iroh relay with no Guestpass bridge in the path. The host needs outbound HTTPS/QUIC access to the relay and zero open inbound ports.


# Run your agent unattended in a container, with your laptop's tools

When you run Claude Code (`--dangerously-skip-permissions`), OpenClaw, or another coding agent inside a disposable Docker container or VPS, you want it to run freely without handing that box your `~/.ssh` keys, Kubernetes API tokens, `gh` sign-in, or full host filesystem.

With `guestpass expose --listen` on your trusted machine and `guestpass standby --to ADDRESS` inside the throwaway box, the agent holds no host access while idle and connects end-to-end encrypted over iroh QUIC (through the iroh relay, with no Guestpass bridge) when it needs a local file, an offline host command, a local MCP server, a scoped Kubernetes API adapter (`k8s-tools`), or a scoped GitHub PR view. Every request and every sensitive tool call waits for your approval, on your machine (`guestpass owner`) or in Telegram, and leaves a signed session record.

## Which credentials stay home (and which stay on the box)

| Stays on your trusted machine | Stays on the throwaway box |
| --- | --- |
| Personal GitHub token / `gh` login | The agent's **LLM API key or model login** |
| `~/.ssh` keys and Kubernetes service-account token / CA files | The box's own `agent.key` (grants nothing by itself) |
| Local project files and `.env` files | Whatever temporary code or workspace you put on the box |
| Local MCP server credentials and headers | |

Because the model key or login still lives on the throwaway box, this does **not** make the box credential-free. It keeps your **non-LLM host and account credentials** (and the files, commands, and local tools on your machine) off the untrusted box.

## How this differs from credential gateways and in-agent hooks

- **Compared with network credential-injecting gateways (such as OneCLI):** A credential gateway injects API keys into outbound HTTP requests. Guestpass lets a throwaway box use things that need **your machine itself** (selected project files by inode, exact offline sandboxed commands, local MCP servers, a scoped Kubernetes adapter (`k8s-tools`), or a PR-pinned GitHub view), bounded by a 15-minute Tenuo warrant and verified in a signed receipt.
- **Compared with in-agent `PreToolUse` hooks and agent allowlists:** Hooks running inside the container or VPS share the box's trust boundary. With Guestpass, the warrant check, OS command sandbox, secret redaction, and Telegram `Approve / Deny` gate run **outside** the throwaway box on your trusted machine.
- **Compared with request links (`--for`):** Using `--listen` and `--to ADDRESS` connects end-to-end encrypted over iroh QUIC through the iroh relay with no Guestpass bridge in the path. Relay access is required (direct IP transports are disabled), and the relay sees only encrypted packets and cannot read tool calls or forge grants. Unknown keys are refused silently without notifying you, and an unattended agent can only talk to your machine's address.

## Setup

Install the Guestpass CLI on both machines first (macOS or Linux, x64 or arm64):

```sh
npm install -g @tenuo/guestpass
```

The package is `@tenuo/guestpass`. The unscoped `guestpass` on npm is a different project.

### 1. Pair your machine and the throwaway box (once)

On your trusted laptop or home server:

```sh
guestpass pair
```

This prints a short-lived 6-digit pairing code (valid for 3 minutes). To skip the bridge lookup completely, pass `--direct` to print a self-contained `pair:<address>:<code>` token instead.

Inside the Docker container or VPS, run `guestpass join` with the code and your agent flag (`--claude`, `--cursor`, `--mcp-json`, or `--print-config`):

```sh
guestpass join 605-271 --claude --clients-stopped
```

Stop Claude Code, Cursor, and any other clients that write the selected configuration before installing. `--clients-stopped` acknowledges they will remain stopped until installation completes. Use `--print-config` to configure a running client yourself instead.

What `pair` + `join` does:

1. On the throwaway box, creates `~/.guestpass/agent.key` (`0600`) automatically if it does not exist yet.
2. Connects directly over iroh QUIC (`guestpass/pair/1`) with a commit-reveal handshake and displays a 3-word confirmation code on both terminals (bound to the pairing code, host address, agent public key, and both nonces so a compromised bridge cannot MITM or grind the exchange).
3. Compare the codes over a trusted channel and confirm on both machines. Only after guest-side confirmation does the box save the host or install MCP configuration. Host-side confirmation saves the agent's public key in `~/.guestpass/known-guests`. Guest-side confirmation saves your laptop's persistent address in `~/.guestpass/hosts.json` on the box, and atomically merges the `mcpServers.guestpass` entry into `~/.claude.json` (`--claude`), `~/.cursor/mcp.json` (`--cursor`), or `./.mcp.json` (`--mcp-json`). Restart Claude Code or Cursor to load the server.

*(For automated or scripted provisioning without interactive pairing, you can still run `guestpass identity --out ~/.guestpass/agent.key` on the box, `guestpass trust add throwaway-agent AGENT_PUBLIC_KEY` on your laptop, and `guestpass standby --name throwaway-agent --identity ~/.guestpass/agent.key --to HOST_ADDRESS --claude --clients-stopped` or `--print-config` on the box.)*

### 2. Link a Telegram bot for phone approvals (optional, once)

If you want to approve session requests and individual sensitive tool calls from your phone:

1. Create a dedicated bot with [@BotFather](https://t.me/BotFather) (`/newbot`) and save the token to a private file (`chmod 600`).
2. Link your Telegram account once on your trusted machine:

   ```sh
   guestpass telegram link --token-file /private/path/bot.token
   ```

   Open the link (or scan the QR code) in Telegram and press **Start**. Guestpass stores the token in `~/.guestpass/telegram.json` (`0600`), so you can delete the original token file.

*(If you prefer approving on the machine instead of Telegram, omit `--telegram` and pass `--control-file /private/path/owner.json` so you can answer both session requests and waiting tool calls with `guestpass owner`. The local browser dashboard handles session admission, but sessions with per-call approval tools like `--allow-comments` or `"ask"` require `--telegram` or `--control-file` to start.)*

### 3. Start the waiting host on your trusted machine (and save a preset)

Name the exact resources the throwaway box may request (for example, two local files, one offline test command, and a PR-pinned GitHub view where posting a comment waits for per-call approval), and pass `--save` to remember those flags for this project:

```sh
guestpass expose . \
  --read Cargo.toml \
  --read src/lib.rs \
  --github owner/repo --pr 73 --allow-comments \
  --listen --telegram --seconds 28800 --save \
  -- cargo test --lib
```

Next time in this project, start the exact same session with one command:

```sh
guestpass expose --preset
```

You can also save named presets (`--save api-tests` / `--preset api-tests`) and manage them with `guestpass preset list`, `guestpass preset show [NAME]`, and `guestpass preset remove [NAME]`. Presets are stored strictly in your private `~/.guestpass/presets.json` (`chmod 600`) and are never loaded from inside a git repository.

What this starts:

- Prints a persistent host `ADDRESS` (the public half of `~/.guestpass/address.key`, which stays the same across restarts).
- Offers only the files, commands, GitHub tools, or `--upstreams` MCP servers you named on the command line (auto-discovered project files are not added under `--listen`).
- Keeps every GitHub tool read-only and pinned to numeric `repo.id` and PR `#73` (`--allow-comments` adds comment-only posting, never merge, push, or close, and requires your explicit approval on every comment call).
- To add pinned arguments or per-call approval gates to **any** custom MCP server, list it in `--upstreams servers.json` under `"fixed"` and `"ask"` (see [Copy-paste recipes](#copy-paste-recipes-credentials-stay-on-your-machine) below for `k8s-tools` and staging PostgreSQL):

  ```json
  {
    "mcpServers": {
      "tickets": {
        "url": "https://mcp.example.com/mcp",
        "headers": {"Authorization": "Bearer YOUR_TOKEN"},
        "tools": ["lookup_ticket", "close_ticket"],
        "fixed": {"close_ticket": {"workspace": "acme"}},
        "ask": ["close_ticket"]
      }
    }
  }
  ```

### 4. Re-wire or inspect `guestpass standby` inside the throwaway box (optional)

If you paired with `guestpass join ... --claude` (or `--cursor` / `--mcp-json`) in step 1, your agent is already configured. To add another client later or print the JSON for another MCP client:

```sh
guestpass standby \
  --name throwaway-agent \
  --identity ~/.guestpass/agent.key \
  --to HOST_ADDRESS \
  --cursor --clients-stopped
```

Pass `--claude`, `--cursor`, `--mcp-json`, or `--print-config` depending on the client.

## Copy-paste recipes (credentials stay on your machine)

Each recipe below runs on your trusted machine while the agent inside the throwaway box calls the resulting MCP tools, so no GitHub token, Kubernetes token, or database password is placed on the box.

### 1. Read-only GitHub (`gh` login stays on your machine)

Uses your host's `gh auth` login (or `GITHUB_TOKEN`) and pins every call to one repository and pull request:

```sh
guestpass expose . \
  --no-auto \
  --github owner/repo --pr 73 \
  --listen --telegram
```

Add `--allow-comments` if you want the agent to propose PR comments while every `gh_comment_pr` call waits for your explicit Telegram approval.

### 2. Read-only Kubernetes in one namespace (`kubectl` credentials stay on your machine)

Create `k8s-tools.json` pointing `guestpass k8s-tools` at one namespace and deployment using a read-only ServiceAccount token and cluster CA file on your machine (see [Guestpass for a Kubernetes application](kubernetes-support.md)):

```json
{
  "mcpServers": {
    "k8s": {
      "command": "guestpass",
      "args": [
        "k8s-tools",
        "--namespace", "staging",
        "--deployment", "api",
        "--api-server", "https://k8s.example.com:6443",
        "--token-file", "/private/path/k8s.token",
        "--ca-file", "/private/path/k8s-ca.crt"
      ],
      "tools": ["k8s_list", "k8s_get", "k8s_events"]
    }
  }
}
```

Start the waiting host:

```sh
guestpass expose . --no-auto --upstreams k8s-tools.json --listen --telegram
```

Secrets in the namespace are never exposed (`k8s-tools` allows only Deployment, Pod, ReplicaSet, and Event status/logs for the named deployment). Add `"--allow-logs"` to `args` and `"k8s_pod_logs"` to `"tools"` to opt into bounded pod logs.

### 3. Read-only PostgreSQL against a staging database (`psql` credentials stay on your machine)

Keep the staging connection string on your host by wrapping a local read-only stdio Postgres MCP server such as [`crystaldba/postgres-mcp`](https://github.com/crystaldba/postgres-mcp) (`--access-mode=restricted`) in `postgres.json` (`chmod 600`), connecting with a dedicated read-only PostgreSQL role:

```json
{
  "mcpServers": {
    "staging_db": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "DATABASE_URI",
        "crystaldba/postgres-mcp",
        "--access-mode=restricted"
      ],
      "env": {
        "DATABASE_URI": "postgresql://readonly_user:PASSWORD@staging-db.internal:5432/app"
      },
      "tools": ["list_schemas", "list_objects", "get_object_details", "execute_sql"],
      "ask": ["execute_sql"]
    }
  }
}
```

Start the waiting host:

```sh
guestpass expose . --no-auto --upstreams postgres.json --listen --telegram
```

- Guestpass registers every `"env"` value from `--upstreams` for host-side output redaction (`held_secrets`).
- Schema discovery (`list_schemas`, `list_objects`, `get_object_details`) runs without prompting, while every `execute_sql` query pauses for your approval in Telegram (or `--control-file`) showing the exact SQL statement. Remove `"ask": ["execute_sql"]` if you want unattended read-only queries against a strictly read-only staging role.

## How the runtime loop works

1. **Idle (no access):** The agent sees only three control tools: `guestpass_request`, `guestpass_session`, and `guestpass_call`. It has no access to your machine.
2. **Agent requests access:** When the agent needs your machine, it calls `guestpass_request` with a short `want` note (and optionally `wait: true` when connected via `--to ADDRESS`).
3. **You approve:** Telegram (or your local dashboard / `guestpass owner`) shows the agent's trusted label, its `want` note, and the exact items it would receive for 15 minutes, with **Deny** and **Let in** buttons. (Three refusals in one session silence that key for the rest of the session.)
4. **Scoped execution:** Once let in, tools appear with a per-pass prefix (such as `p1_gp1_read_file` or `p1_gp3_gh_get_pr`; clients that ignore `tools/list_changed` can call `guestpass_call` with `pass` and `item`). Read-only items run immediately inside their sandbox/pins.
5. **Per-call approval gates:** When the agent calls a tool under `"ask"` (or `gh_comment_pr` with `--allow-comments`), execution pauses and Telegram shows the exact JSON arguments with **Deny** and **Approve**. After a **Deny**, Telegram also offers **End this guest's access**. Every active pass message keeps an **End this guest's access** kill button.
6. **End and verify:** After 15 minutes (or sooner when the agent calls `guestpass_session` with `action: "disconnect"`, or you tap **End this guest's access**), the throwaway box returns to idle while your `expose --listen` host stays running for future requests. When you are done with the host session, stop `expose` (`Ctrl-C`, or `guestpass owner --control-file ... close` then `stop`) so it writes the closing checkpoint to `.guestpass/sharing-SESSION_ID.json`, then verify the sealed record offline:

   ```sh
   guestpass verify-session .guestpass/sharing-SESSION_ID.json --root SESSION_ROOT_KEY
   ```

   *(To inspect a record while the host session is still running, pass `--allow-incomplete`.)*

## Built on Tenuo approval gates

Each granted pass is a [Tenuo](https://github.com/tenuo-ai/tenuo) warrant bound to the throwaway box's public key, the offered items, and a 15-minute deadline. Tools under `"ask"` (including `--allow-comments`) carry a Tenuo approval gate in the warrant: your **Approve** tap produces a host-signed approval bound to that exact call's arguments, recorded in the evidence chain and checked by `verify-session`. To embed the same warrant and per-call approval-gate model directly inside your own Python, TypeScript, or Rust agents, see [Tenuo human approvals](https://tenuo.ai/approvals), the [Tenuo quickstart](https://tenuo.ai/quickstart/), and the [Tenuo repository](https://github.com/tenuo-ai/tenuo).

## What this does not protect against

- **The LLM key on the throwaway box:** A compromised box still holds whatever model API key or login you placed inside it.
- **Data sent to the model provider:** Anything the throwaway agent reads during an approved 15-minute pass can be sent to its LLM provider; revoking stops future calls but cannot recall data already sent.
- **Telegram visibility on `--telegram`:** Telegram's servers and your Telegram account carry your approve/deny taps and see the argument text of every pending call, even if `--control-file` is also set (`--control-file` alongside `--telegram` only adds a local fallback for calls too long to display in Telegram). When sensitive tool arguments must never traverse Telegram, omit `--telegram` and use `--control-file` with `guestpass owner` exclusively.
- **A compromised host machine:** The host holds `~/.guestpass/address.key`, enforces all boundaries, and signs the record.

See [Send and receive a guestpass](multi-user-sharing.md#wait-for-requests) for complete `--listen`, `standby`, `--github`, and `--telegram` reference details.


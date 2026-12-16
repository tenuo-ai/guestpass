# <img src="docs/media/guestpass-mark.svg" alt="" height="30" align="absmiddle"> guestpass

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-tenuo-ai-guestpass-50bbf187/badge.svg)](https://www.tensorblock.co/mcp/servers/github-tenuo-ai-guestpass-50bbf187)

**Turn any machine into a scoped MCP server.**

Share exact files, commands and tools from any laptop, container, VM or CI runner. No shell, no copied secrets, and every session produces a signed record.

```sh
# npm (macOS and Linux)
npm install -g @tenuo/guestpass
guestpass demo

# or Homebrew (macOS and Linux)
brew install tenuo-ai/tap/guestpass
guestpass demo
```

For macOS, you can also install the signed, Apple-notarized menu-bar app via Homebrew (`brew install --cask tenuo-ai/tap/guestpass-app`) or download the universal `.dmg` from [GitHub Releases](https://github.com/tenuo-ai/guestpass/releases).

`guestpass demo` runs a whole session on a sample project: it opens the dashboard, a script plays the agent, and nothing is sent anywhere. Works on macOS and Linux (`x64`, `arm64`) with Claude Code, Cursor and any MCP client. No account required.

![Guestpass macOS menu-bar app showing a project approval card with exact files and commands, plus live session activity.](docs/media/mac-app-demo.gif)

## How it works

Run Guestpass on the **host** (the machine with the files, commands or credentials) to turn it into a temporary, scoped MCP server. The **agent** connects from somewhere else with a key: its own, or for a browser link, one the bridge holds for it.

1. **Offer.** On the host, you list the files, commands and local MCP tools to expose, and set a deadline. That list is the guestpass.
2. **Connect.** The agent connects as an MCP client with that key. The host admits only keys it trusts.
3. **Call.** The host checks every call against the guestpass. Calls you mark for approval wait for you.
4. **End.** You end the session, or the deadline passes. The host signs a record of every call, which you can verify offline.

| Use case | Agent runs on | Host (MCP server) | How the host learns the agent's key |
| --- | --- | --- | --- |
| [Container or VPS agent](#run-your-agent-unattended-in-a-container-with-your-laptops-tools) | Docker container or VPS | Your laptop | `guestpass pair` on the laptop, `guestpass join` in the box |
| [Failed CI runner](#debug-the-ci-job-that-only-fails-on-the-runner) | Your laptop | The failed CI runner | The repository variable `GUESTPASS_KEY` |
| [Remote VM or container](docs/remote-host.md) | Your laptop | A container, staging VM or headless box | `guestpass expose --admit` (no SSH shell) |
| [Check and fix your servers](docs/servers.md) | A container, VPS or your laptop | Your laptop, which runs the commands you pick over your own `ssh` | `guestpass pair` and `join` for a box, or an invitation for an agent on your laptop |
| [Use your SSH key from a box](docs/ssh-sign-in.md) | A container or VPS | Your laptop, whose SSH agent signs each sign-in to the hosts you list | `guestpass join --ssh-sign-in`, or `guestpass expose --admit` with the box's key |
| [A person helping you](docs/multi-user-sharing.md) | Their machine | Your laptop | A link you send; you approve when the key their page shows matches the one on your dashboard |

## Use cases

### Run your agent unattended in a container, with your laptop's tools

Run your agent without permission prompts in Docker or on a VPS, and let it use what is on your laptop: the files and commands you list, your local MCP servers, and read-only tools for GitHub, Kubernetes and your staging database. Your credentials stay on your laptop. Calls that change things can wait for your approval in Telegram or the terminal.

![On your laptop you choose what to offer. An agent running unattended in a container asks for your laptop, you approve on your dashboard, it reads your file and runs your tests there, and your laptop keeps a signed record.](docs/media/container-demo.gif)

```sh
# On your laptop (once): prints a 6-digit pairing code (use --direct to skip the bridge)
guestpass pair

# In the container or VPS (once), with its MCP clients stopped: pairs, names the box
# as your laptop shows it, and wires Claude Code (or --cursor / --mcp-json)
guestpass join 605-271 --name my-box --claude --clients-stopped

# On your laptop: share a project and save it as a private preset
guestpass expose . --read package.json --listen --save -- npm test

# Next time in this project:
guestpass expose --preset
```

Both terminals show the same three words; confirm on each that they match before your laptop trusts the agent's key. When the agent asks for your laptop, its terminal prints the request and where to answer it: the dashboard, `guestpass owner`, or Telegram. Presets live privately in `~/.guestpass/presets.json` (`chmod 600`), never inside the repository. [Container and VPS guide](docs/throwaway-agent-box.md), with recipes for `gh`, [`k8s-tools`](docs/kubernetes-support.md), [`postgres-mcp`](docs/throwaway-agent-box.md#3-read-only-postgresql-against-a-staging-database-psql-credentials-stay-on-your-machine) and Telegram approvals.

### Debug the CI job that only fails on the runner

Your agent looks and tries things on the runner itself. You stop pushing debug commits and waiting for each run.

![A test fails on the GitHub Actions runner, the job keeps the runner and prints a connect line, your agent reads the listed files and runs the listed commands there, finds the cause, and the job ends with a signed record](docs/media/ci-demo.gif)

When a Linux or macOS job fails, the hold step keeps the runner up for your agent instead of shutting down. Your agent sees the project layout and tool versions, reads the files you listed, reruns the exact commands you listed (offline, without the job's secrets), and can ask you for one more file or command in its own window. When it calls `guestpass_done`, the step ends, writes a summary to the job page and uploads the signed record.

```yaml
- if: failure()
  uses: tenuo-ai/guestpass-hold@v0.1.16
  with:
    admit: ${{ vars.GUESTPASS_KEY }}
    list: .
    env-info: true
    allow-requests: true
    read: test-results/failure.json
    run: '["npm","test"]'
```

`GUESTPASS_KEY` is a repository variable holding your agent's public key: `guestpass identity` makes the key and prints the `gh variable set` line. When the job fails, its log prints a `guestpass connect` line to run on your machine. Only your key can use it, so it is safe in a public log. [CI debugging guide](docs/ci-debugging.md)

To try it first, fork [tenuo-ai/guestpass-hold-demo](https://github.com/tenuo-ai/guestpass-hold-demo): its test passes on your machine and fails on the runner, and the job log does not say why.

## Limits and where your data goes

- **Commands:** Exact argv, or a template whose values you bound by type (a path matching a glob, a number in a range, one of a list; [bounded parameters](docs/multi-user-sharing.md#bounded-command-parameters)), offline (no outbound network; `actions/hold` cannot reach GitHub Actions service containers), 60-second timeout, in an OS sandbox (Landlock + network namespaces on Linux; Seatbelt on macOS) that hides credential files and blocks writes to Git hooks, CI workflows, and agent configs. A command can still read other non-secret files in the project, and files outside your home folder such as system files, while running, so offer only commands you would run yourself.
- **Files:** Exact paths listed (or non-secret files under `--read-dir`, up to 50), max 16 MiB each, read 32,000 characters at a time. Known secret formats are redacted before leaving the host; redaction reduces risk and does not catch every secret.
- **MCP servers (`--upstreams`):** Local stdio MCP servers run as you, outside the command sandbox, so they can use your local network and credentials while keeping those credentials off the agent's machine. Guestpass checks pinned arguments and per-call approval gates before forwarding.
- **Platforms:** macOS and Linux (`x64`, `arm64`). Not native Windows (use WSL on Windows).
- **Between host and agent:**
  - **Relay:** key-based sessions (`actions/hold`, `pair` and `join`, `--listen` + `--to`, `--admit`) travel end-to-end encrypted over iroh QUIC through the iroh relay. Direct IP connections are off, so the relay must be reachable. It sees only encrypted packets: it cannot read calls or results, or forge a guestpass.
  - **Bridge, for pairing:** `guestpass pair` registers its 6-digit code on the bridge so that `join` can find the host. The 3-word confirmation code is bound to both keys, so a bridge that swapped a key would show different words. `pair --direct` prints a token with the host's address instead and does not use the bridge.
  - **Bridge, for browser links:** with `--via https://guest.tenuo.ai`, the bridge sees tool calls and results, holds the browser guest's signing key, and can use it within your guestpass, but cannot widen it.

  [Self-host the bridge](deploy/gateway/README.md) · [Keys and what is checked where](docs/gateway-architecture.md)
- **Record:** Every session produces a hash-chained Ed25519 record verified offline with `guestpass verify-session`. Whatever an agent reads may be sent to its model provider; revoking stops future calls and cannot recall data already sent.

## More

- **Connect from Claude.ai, ChatGPT, or any remote MCP client:** Add `https://guest.tenuo.ai/mcp` as a remote MCP server (Streamable HTTP + OAuth; zero install on the client side). Sign in through the browser to connect your own machine or try the live sample project. Calls over this remote URL pass through the bridge; use `guestpass connect` / `pair` + `join` for end-to-end encrypted peer-to-peer sessions.
- **Share a local repro with a teammate:** Send a browser and remote-MCP link with zero install on their side (`npx @tenuo/guestpass expose . --via https://guest.tenuo.ai --open -- npm run build`). [Sharing guide](docs/multi-user-sharing.md)
- **GitHub issue triage bot:** Label an issue and a GitHub Action asks the reporter for a guestpass, investigates what they approve, and posts a diagnosis they review (`npx @tenuo/guestpass init`). [GitHub guide](docs/github-triage.md)
- **Container or remote VM as host:** Expose files, logs and exact diagnostic commands inside a running container, staging VM or headless server without SSH. [Container and VM host guide](docs/remote-host.md)
- **Database, Kubernetes and MCP upstreams:** [Postgres (`postgres-tools`)](docs/postgres-support.md) · [Kubernetes (`k8s-tools`)](docs/kubernetes-support.md) · [MCP servers (`--upstreams`)](docs/multi-user-sharing.md#share-tools-from-an-mcp-server)
- **macOS menu-bar app:** Pairing, saved projects, local MCP tool selection and approvals, with each request showing who asks, why and what it gets. Install via `brew install --cask tenuo-ai/tap/guestpass-app`, download the signed universal `.dmg` from [GitHub Releases](https://github.com/tenuo-ai/guestpass/releases) (macOS 14 or later), or [build it from source](apps/macos/README.md).
- **Agent skill & MCP Registry:** [`skills/guestpass/SKILL.md`](skills/guestpass/SKILL.md) · [`server.json`](server.json) (`io.github.tenuo-ai/guestpass`) · [Glama](https://glama.ai/mcp/servers/tenuo-ai/guestpass) · [mcpservers.org](https://mcpservers.org/servers/tenuo-ai/guestpass)

[![Guestpass MCP server](https://glama.ai/mcp/servers/tenuo-ai/guestpass/badges/score.svg)](https://glama.ai/mcp/servers/tenuo-ai/guestpass)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/tenuo-ai/guestpass)

---

Built on [Tenuo](https://github.com/tenuo-ai/tenuo) warrants and [human approvals](https://tenuo.ai/approvals) ([quickstart](https://tenuo.ai/quickstart/)). Preview status: tested with Claude Code and Cursor; stopping a host ends its session. [Architecture](ARCHITECTURE.md) · [Security policy](SECURITY.md)

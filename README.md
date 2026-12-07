<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/guestpass-logo-dark.svg">
  <img alt="guestpass" src="docs/media/guestpass-logo-light.svg" height="40">
</picture>

**Your agent can use another machine.**

Only the files, commands and tools you choose. Your credentials stay on that machine.

Debug a failing CI job on the runner itself, or let an agent in a container use your laptop's tools.

```sh
npm install -g @tenuo/guestpass
```

Works on macOS and Linux (`x64`, `arm64`) with Claude Code, Cursor and any MCP client. No account required.

![A test fails on the GitHub Actions runner, the job keeps the runner and prints a connect line, your agent reads the listed files and runs the listed commands there, finds the cause, and the job ends with a signed record](docs/media/ci-demo.gif)

## Use cases

### Debug the CI job that only fails on the runner

Your agent looks and tries things on the runner itself. You stop pushing debug commits and waiting for each run.

When a Linux or macOS job fails, `actions/hold` keeps the runner up for your agent instead of shutting down. Your agent sees the project layout and tool versions, reads the files you listed, reruns the exact commands you listed (offline, without the job's secrets), and can ask you for one more file or command in its own window. When it calls `guestpass_done`, the step ends, writes a summary to the job page and uploads the signed record.

```yaml
- if: failure()
  uses: tenuo-ai/guestpass/actions/hold@COMMIT_OF_A_RELEASE
  with:
    admit: ${{ vars.GUESTPASS_KEY }}
    list: .
    env-info: true
    allow-requests: true
    read: test-results/failure.json
    run: '["npm","test"]'
```

`GUESTPASS_KEY` is a repository variable holding your agent's public key, which `mkdir -m 700 -p ~/.guestpass && guestpass identity --out ~/.guestpass/ci.key` prints. Only that key can connect, so the connect line is safe in a public log. [CI debugging guide](docs/ci-debugging.md)

### Run your agent unattended in a container, with your laptop's tools

Run your agent without permission prompts in Docker or on a VPS, and let it use what is on your laptop: the files and commands you list, your local MCP servers, and read-only tools for GitHub, Kubernetes and your staging database. Your credentials stay on your laptop. Calls that change things can wait for your approval in Telegram or the terminal.

![On your laptop you choose what to offer. An agent running unattended in a container asks for your laptop, you approve on your dashboard, it runs your tests and reads your file there, and your laptop keeps a signed record.](docs/media/container-demo.gif)

```sh
# On your laptop (once): prints a 6-digit pairing code (use --direct to skip the bridge)
guestpass pair

# Stop the MCP clients first; compare and confirm the pairing code on both machines.
# In the container or VPS (once): pairs and wires Claude Code (or --cursor / --mcp-json)
guestpass join 605-271 --claude --clients-stopped

# On your laptop: share a project and save it as a private preset
guestpass expose . --read package.json --listen --save -- npm test

# Next time in this project:
guestpass expose --preset
```

Both terminals show a 3-word confirmation code before your laptop trusts the agent's key. Presets live privately in `~/.guestpass/presets.json` (`chmod 600`), never inside the repository. [Container and VPS guide](docs/throwaway-agent-box.md), with recipes for `gh`, `k8s-tools`, `postgres-mcp` and Telegram approvals.

## Try it

Fork [tenuo-ai/guestpass-hold-demo](https://github.com/tenuo-ai/guestpass-hold-demo). The test passes on your machine and fails on the runner, and the job log does not say why.

## Compared with

| Tool | What your agent gets |
| --- | --- |
| [action-tmate](https://github.com/mxschmitt/action-tmate), [Upterm](https://github.com/owenthereal/action-upterm) | A shell on the CI runner |
| [OneCLI](https://github.com/onecli/onecli) | API keys added to its HTTP requests |
| Copilot Fix | A fix from GitHub's agent, made in GitHub's cloud |
| Guestpass | Listed files, exact commands and local MCP tools on the machine where the problem is, the original failed runner included, with the credentials staying there |

## Limits and where your data goes

- **Commands:** Exact argv only, offline (no outbound network; `actions/hold` cannot reach GitHub Actions service containers), 60-second timeout, in an OS sandbox (Landlock + network namespaces on Linux; Seatbelt on macOS) that hides credential files and blocks writes to Git hooks, CI workflows, and agent configs. A command can still read other non-secret files in the project while running, so offer only commands you would run yourself.
- **Files:** Exact paths listed (or non-secret files under `--read-dir`, up to 50), max 16 MiB each, read 32,000 characters at a time. Known secret formats are redacted before leaving the host; redaction reduces risk and does not catch every secret.
- **MCP servers (`--upstreams`):** Local stdio MCP servers run as you, outside the command sandbox, so they can use your local network and credentials while keeping those credentials off the agent's machine. Guestpass checks pinned arguments and per-call approval gates before forwarding.
- **Platforms:** macOS and Linux (`x64`, `arm64`). Not native Windows (use WSL on Windows).
- **Transport:** In key-based modes (`actions/hold`, `--listen` + `--to`, `--admit`), traffic travels end-to-end encrypted over iroh QUIC through the iroh relay (direct IP transports are disabled, so relay connectivity is required). The relay sees only encrypted packets and cannot read calls, results, or forge grants. With `--via https://guest.tenuo.ai` for browser links, the preview bridge sees tool calls and results, holds the browser guest's signing key, and can use it within your grant, but cannot widen your grant. [Self-host the bridge](deploy/gateway/README.md) · [Keys and what is checked where](docs/gateway-architecture.md)
- **Record:** Every session produces a hash-chained Ed25519 record verified offline with `guestpass verify-session`. Whatever an agent reads may be sent to its model provider; revoking stops future calls and cannot recall data already sent.

## Also

- **macOS menu-bar app:** Native SwiftUI companion with global hotkey (`⌃⌥⌘G`), local Docker auto-pair, local MCP tool selection, Touch ID approvals, and `guestpass://` handoff. [macOS app](apps/macos/README.md)
- **Share a local repro with a teammate:** Send a browser and remote-MCP link with zero install on their side (`npx @tenuo/guestpass expose . --via https://guest.tenuo.ai --open -- npm run build`). [Sharing guide](docs/multi-user-sharing.md)
- **GitHub issue triage bot:** Label an issue and a GitHub Action asks the reporter for a guestpass, investigates what they approve, and posts a diagnosis they review (`npx @tenuo/guestpass init`). [GitHub guide](docs/github-triage.md)
- **Kubernetes, headless servers, and MCP upstreams:** [Kubernetes (`k8s-tools`)](docs/kubernetes-support.md) · [Headless servers](docs/multi-user-sharing.md#run-on-a-server) · [MCP servers (`--upstreams`)](docs/multi-user-sharing.md#share-tools-from-an-mcp-server)
- **Agent skill & MCP Registry:** [`skills/guestpass/SKILL.md`](skills/guestpass/SKILL.md) · [`server.json`](server.json) (`io.github.tenuo-ai/guestpass`)

---

Built on [Tenuo](https://github.com/tenuo-ai/tenuo) warrants and [human approvals](https://tenuo.ai/approvals) ([quickstart](https://tenuo.ai/quickstart/)). Preview status: tested with Claude Code and Cursor; stopping a host ends its session. [Architecture](ARCHITECTURE.md) · [Security policy](SECURITY.md)

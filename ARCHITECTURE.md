# guestpass architecture

How guestpass is built, for contributors. The technical specification is [docs/spec.md](docs/spec.md); the README introduces the sharing product. See [gateway architecture](docs/gateway-architecture.md) for browser/MCP sharing and [GitHub triage](docs/github-triage.md) for the reporter workflow.

## Crates

Implemented components (spec §7, §8.2.1, §14.1.1):

| Crate | Purpose | State |
|---|---|---|
| `guestpass-proto` | Tickets and protocol versioning (§11.2) | ticket encoding |
| `guestpass-manifest` | Grant manifest, item IDs, canonical hash (§8.2) | model and hashing |
| `guestpass-claims` | GitHub Actions OIDC verification for bot claims (§7.1) | RS256 signature against a JWKS, then claim checks |
| `guestpass-authz` | Warrants over item IDs, per-call authorization (§8.2.1) | mint (terminal until skill warrants exist, §8.1), narrow, authorize calls by the claimant's key only |
| `guestpass-session` | Daemon and shim protocol over iroh (§6, §7.1, §10.7) | handshake, claim, per-call authorization, tool execution, the reporter's signed review of the diagnosis |
| `guestpass-github` | GitHub's Actions keys, Actions OIDC tokens, repository lookups (§7.1) | JWKS fetch and cache, token source |
| `guestpass-sandbox` | OS sandbox for `run` (§9.4) | Seatbelt; Linux namespaces + Landlock + seccomp; seccomp-only fallback; conformance suite |
| `guestpass-tools` | Executes approved items (§8.7, §9) | `env_info`, `list_dir`, `read_file` (file identity, size cap), `stat`, `run` (hash-pinned binary, `proc_jail`, sandbox); redaction (§9.3) |
| `guestpass-mcp` | The helper's stdio MCP server and the bot's agent host (§10.4), on `rmcp` | the five tools plus `list_items`; cancellation; progress while waiting; log filter that keeps tool results out of logs; the agent as a scrubbed child process |
| `guestpass-policy` | The published policy, `.github/guestpass.yml` (§8.3, §10.1) | parsing that fails closed, selector and command checks (§9.2, including daemon and watch-mode commands), the glob subset with its conformance table, resolution into exact items after the ceiling |
| `guestpass` | The CLI binary | `share <owner/repo>#<issue>` for reporters (below; `--preview` shows the screen and stops, opening nothing), `receipt` (a receipt in plain words: what the bot was sent, exactly as sent), and two optional lighter ways in: `report <owner/repo>#<issue> -- <command>` (runs the failing command once, offline, and offers its output and versions as a comment; nothing connects) and `local <owner/repo>#<issue>` (a session with the reporter's own agent, Claude Code by default, under their own model account; posted only if they confirm); `demo` (both sides of a session on a sample project, with a scripted local bot and a stand-in token; nothing leaves the machine), `init` (`--preview` writes nothing) and `policy check` for maintainers; hidden `offer`, `diagnose` and `post` (the triage Action), and, only with `GUESTPASS_DEV=1` (they skip share's checks and approval screen), `dev share` (resolves the repository's policy, or `--policy-file`, then a share screen where the reporter removes items or selectors, or `--without`/`--yes`; hand-picked items with `--no-policy`) / `dev claim` / `dev mcp` / `dev sandbox-run` test commands |

## Implemented, measured and proposed

- **Implemented:** the Flow A session, review and verification paths described below; `report` and `local` (spec §12.5, §12.6); `share --preview`, `receipt` and the reporter's never-share list (§12.1, §13, §8.5); the local scripted `demo`; `init --preview`; setup checks; and the opt-in local study timing log. The demo exercises the real session machinery with a synthetic identity, not a real model or GitHub workflow.
- **Evaluation tooling, not proof of diagnosis quality:** the feature-gated diagnosis runner and [14-case suite](evals/README.md). The committed baselines include a scripted floor, an initial real-model case, and a complete 14-case real-model run. These use prepared grants and automatic review, not unfamiliar reporters or live GitHub identities. `evals/compare.py` re-scores saved runs with the same rubric and detects per-case regressions; it neither calls a model nor certifies a release.
- **Verification limits:** CI checks and local tests are not an independent security audit.
- **Not implemented:** relays other than n0's, `get_output`, `.guestpassignore`, skill warrants, a structured diagnosis schema, and configurable policy link allowlists. The current Markdown diagnosis has evidence checks, and posting already neutralizes outside links; neither is the corresponding proposed feature.


## Packing the npm packages

To pack them from a release's binaries, or from a local build for testing:

```bash
gh release download v0.1.3 -R tenuo-ai/guestpass -D /tmp/gp-0.1.3
node scripts/npm-pack.mjs --version 0.1.3 --binaries /tmp/gp-0.1.3 --out /tmp/gp-npm
node scripts/npm-pack.mjs --version 0.1.3 --out /tmp/gp-npm --local darwin-arm64=target/debug/guestpass
```


## Sandbox

`guestpass dev sandbox-run -- <command>` runs a command the way an approved `run` item will:

| | macOS | Linux, user namespaces | Linux, seccomp only |
|---|---|---|---|
| Network | loopback only | loopback only (own network namespace) | none, loopback included |
| Secret files in the project (`.env`, `*.pem`, `.git/config`, ...) | appear absent | appear empty | readable |
| Home directory | unreadable except the project, runtimes and caches | same | same, with Landlock |
| Writes | project, caches, temp dirs; not `.git`, `.envrc`, editor config | same | same, except `.git` and `.envrc` stay writable |
| Other processes' environment | hidden | hidden | hidden with Landlock |

The conformance suite (`cargo test -p guestpass-sandbox`) runs on all three in CI. The Seatbelt profile builds on OpenAI Codex's base policy (Apache-2.0), noted in `crates/guestpass-sandbox/src/seatbelt_base.sbpl`.

## Live test against GitHub

A private test repository runs the triage Action from `guestpass-triage.yml`. Labelling an issue `guestpass: requested` posts the offer. A ticket commented by the issue's author starts a session. In a project, run:

```bash
cargo run -p guestpass -- share OWNER/REPO#<issue>
```

`dev share --for <owner/repo> --actor <login>` is the older test path, with `--no-policy` for hand-picked items. `actions/dev-claim` claims a pass as the calling workflow's bot and runs no tools.

## MCP

The shim serves the sharer's approved items to an agent as MCP tools. Calls name an item by ID and repeat its path or argv. The shim signs and sends a call only if it is exactly an item the pass grants and the ceiling allows; it refuses anything else itself, and the sharer never sees it. The sharer's daemon decides and records every call it receives, including refused ones. A call is signed when it is sent, so one that waited behind a long run still has a fresh proof. An agent's client that abandons a call sends `notifications/cancelled`, and the sharer stops it (every process the run started is killed). Clients that time out without saying so (the MCP Python SDK, as of 1.26) leave the call running until its own timeout, and the session's later calls wait behind it.

To try a client locally against an in-process sharer with stub tools:

```bash
cargo run -p guestpass-mcp --example local_pass
```

`actions/dev-mcp` drives `guestpass dev mcp` in a workflow with the MCP Python SDK. Set `GUESTPASS_LOG` (for example `debug`) to log to stderr; tool results are filtered out of logs at every level.

## Triage Action

`actions/triage` is the spec's workflow (§10.3), pre-release:

- **`diagnose`** (`id-token: write`, no write access) claims the pass in the triggering comment, then runs Claude Code as a child process with no built-in tools, no MCP servers but guestpass, an empty home and working directory, and only the variables it is given. Claude Code is its native binary from the npm platform package, checked against a pinned integrity hash; no package code runs at install. The agent runs isolated (`--isolate-agent`): as its own unprivileged user that cannot gain privileges, in its own network, mount, IPC and process namespaces, under a seccomp filter that blocks new user namespaces, tracing, io_uring, keyrings, BPF and perf events. Its network has only loopback, where one port leads to guestpass's model proxy; `/run` and `/home` are empty, so the system bus, DNS resolver, Docker socket and runner's files are out of reach. Its stderr is counted and dropped, never logged. The proxy passes only model requests (`POST /v1/messages`), up to 400 per session and 4 at a time, from that user only, adding the API key. It passes only the headers and beta features the pinned Claude Code uses, and refuses requests that would have the provider reach out: MCP servers, server tools such as web fetch or code execution, URL or file sources. So the agent never holds the key, the identity token or the Actions tokens, and can send what it reads only to the model provider. Before the pass is claimed, a probe isolated the same way checks every one of these from inside, and the job stops if any fails; CI runs the same check on GitHub's runner (`guestpass dev isolation-check`). The shim keeps the identity token. The agent reaches the pass through a Unix socket that serves only its user, using `guestpass __mcp-relay` as its MCP server. The draft is trimmed to its first `**Outcome:**` heading (or an older prompt's `**Environment:**` heading); without either heading it is kept whole. The reporter's machine checks the evidence against the session's real outputs, marking each named file or command, exit code and excerpt ✓ or ✗. Those checks establish output consistency, not the correctness of a causal explanation. The rest goes to the reporter, who posts it as is, removes passages, or declines; the reporter's daemon signs the decision, and the job uploads the `guestpass-bundle` artifact. Removed text is not in it.
- **Session record (§13).** The reporter's approval also covers a record of the session: every call, with the bot's signature, warrant chain and output hash, and every request. The post job posts it under the diagnosis in a collapsed section, with a hidden proof; the diagnose job uploads it only if it names the bot's own key and claim and lists exactly the calls and requests the bot made, each answered as it was. `guestpass verify <comment link>` checks the ticket's author, the signatures, every call and the posted text. The reporter's receipt is saved in `.guestpass/receipts/` with everything the bot was sent, however the session ends once the bot has claimed the pass, and `guestpass verify <file>` checks it (`--sent` prints what was sent).
- **Workflow check (§7.1.3).** Before the ticket is posted, the CLI reads the bot's workflow and says whether the job that connects runs only a released guestpass Action, or what else it runs. A claim from a workflow with anything new since then is refused. The record names the workflow file's SHA-256, the runner type and how commands were sandboxed.
- **`offer`** (`issues: write`, `contents: read`), on `issues: labeled`, checks the label against the published policy's labels. It then comments once with the command, a link to the policy at its commit, a line saying that running it is optional and the reporter can reply on the issue instead, and the never-ask list. Turning off the triage workflow pauses guestpass: no offers, no sessions; `share` reads each workflow's state from GitHub and stops before posting a ticket when every workflow the policy names is turned off, and `guestpass check owner/repo` warns (`workflow.on`).
- **`post`** (`issues: write`, no agent) checks that the sharer named in the triggering comment's ticket signed exactly this text, sanitizes it (secrets, HTML, mentions, images), and comments.

Use the Action at a release, as `guestpass init` writes it: the tag's commit, with the tag in a comment. A release tag bundles the Linux x64 and arm64 binaries with their checksums under `actions/triage/bin`, so neither job builds anything. At any other ref (such as `@main`), or on other runners, the Action builds guestpass from source, about 3 minutes per job; the post job then builds without a cache.

Each release binary has a build provenance attestation: `gh attestation verify <binary> -R tenuo-ai/guestpass`. To release, set `[workspace.package] version` in `Cargo.toml`, then run the `release` workflow from main (`gh workflow run release.yml`). It builds Linux and macOS binaries, tags `v<version>` on a commit that adds the Linux binaries to `actions/triage/bin` (main never holds binaries), and publishes a GitHub release with every binary and `SHA256SUMS` for sharers. It refuses a version that is already tagged. Nothing is published until the full CI suite (`ci.yml`, called by the release) has passed on that exact commit and the packed npm packages have installed and run through the launcher on Linux and macOS (`scripts/npm-smoke.mjs`); `gh workflow run release.yml -f dry_run=true` does all of that and publishes nothing. With the repository variable `GUESTPASS_NPM_PUBLISH` set to `true` (and an `NPM_TOKEN` secret), the release also publishes the npm packages and builds a bot whose offer names `npx @tenuo/guestpass@<version>`; without it, the offer names `guestpass share`.

`guestpass dev share` asks for the review on the terminal; `--read <path>` and `--run "<argv>"` add approved items. To try an agent locally against stub tools:

```bash
cargo build -p guestpass
cargo run -p guestpass-mcp --example local_diagnose -- target/debug/guestpass \
  claude -p --tools "" --strict-mcp-config --mcp-config {mcp-config} --allowedTools mcp__guestpass
```

## Development

```bash
cargo test --workspace
cargo test -p guestpass-github -- --ignored   # fetches GitHub's live key set
cargo clippy --workspace --all-targets -- -D warnings
```

The gateway and its sign-in service have their own tests. Use Node 24 (set `GUESTPASS_TEST_NODE` to its path if `node` is another version):

```bash
(cd services/auth && npm ci --ignore-scripts && npm test)
cargo test -p guestpass live_oauth_sdk -- --ignored
python services/auth/test/browser_flow.py   # needs Python Playwright and Chromium
```

`npm test` runs the real `oidc-provider`: discovery, registration, PKCE, consent, repeated and parallel code exchange, refresh and replay, revocation, and persistence across a restart. `live_oauth_sdk` starts that service and a gateway, approves two guests with different grants, signs in through the consent API and calls tools with the official MCP client; CI runs it. `browser_flow.py` drives the guest page in Chromium against canned answers. Tests for Kubernetes support sessions are in [docs/kubernetes-support-testing.md](docs/kubernetes-support-testing.md).

## Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for every parser of input another party controls. It is outside the workspace and needs nightly Rust. Each target checks the code's own invariants, not only that nothing panics:

| Target | Input | Invariants |
|---|---|---|
| `wire_frames` | a peer's byte stream, read as `read_msg` reads it | oversized lengths refused before allocation; every decoded `ToDaemon` and `ToShim` re-encodes to the same message; record digest, checks digest and review commitment unchanged by the round trip |
| `ticket` | comment text | a ticket parses only from its canonical spelling and prints back to it; `find_in` returns only a ticket the text holds; debug output never shows the claim secret |
| `policy` | `.github/guestpass.yml` | parsing is bounded; every selector has one kind; command templates stay within 64 lines, each passing the command rules |
| `glob` | a selector pattern and a path | agrees with a backtracking matcher; the walker never prunes a directory on the way to a match; `*` never crosses `/`; dot components need a literal `.` |
| `sanitize` | approved diagnosis text | re-parsed output has no HTML, image, mention, or link or bare URL except to the repository; its HTML passes `rendered_is_inert`; the code-block form shows the redacted text exactly |
| `passages` | the bot's draft | every passage the shim makes is one the daemon accepts; no line is lost, repeated or reordered |
| `bundle` | raw bundle JSON, or a draft reviewed and signed as the daemon does | `Bundle::verify` never panics; an honest approval verifies to exactly the approved text; a bundle with one byte changed that still verifies approves the same passages, decision, record and checks (only the layout between passages, `sep` and `prefix`, is not covered by the approval) |
| `evidence` | a draft and the items the bot used | checks name passages under the Evidence heading; with nothing used none pass; with every output holding the draft no excerpt check fails; notes are one bounded line |

```bash
cd fuzz
cargo +nightly fuzz run bundle corpus/bundle seeds/bundle -- -max_total_time=600
```

`seeds/` has a few valid inputs per target. On macOS 26, AddressSanitizer hangs before `main`. Fuzz without it, with debug assertions on; iroh-relay's dylib then needs its coverage symbols resolved at load time:

```bash
RUSTFLAGS="-Clink-arg=-Wl,-undefined,dynamic_lookup" cargo +nightly fuzz run -s none -a bundle corpus/bundle seeds/bundle
```

The workspace forbids `unsafe`, so the invariants matter more than the sanitizer. The `fuzz` workflow runs each target for three minutes, weekly and by hand, with AddressSanitizer on Linux.

## Cross-release sessions

Releases with the same `WIRE_VERSION` must work together: a reporter's CLI and a bot's Action are rarely the same release. `interop/` runs local sessions between this build and past releases, in both directions, over loopback with a stand-in GitHub token signed by the test key in `crates/guestpass-claims/tests/fixtures`. Each session covers the claim, two calls, a call the sharer refuses, a step-up request and the call it allows, the review with one passage removed, and the post job's check of the bundle. `guestpass verify` from this build and from each release then checks every sharer's receipt. The stand-in token's key is not one GitHub publishes, so `verify` reports the run as uncheckable and checks the rest: the session key, every call's warrant chain and signature, and the kept outputs.

Released binaries reach each other only through n0's relays and accept only GitHub's keys, so the sessions use each release's session crates, built from its tag as git dependencies. Only bytes on the wire and the receipt pass between releases. The receipt is written in `guestpass share`'s format (receipt version 2).

```bash
cargo build -p guestpass
interop/fetch.sh > /tmp/releases.txt   # release binaries, checked against SHA256SUMS
cargo run --manifest-path interop/Cargo.toml -- "$PWD/target/debug/guestpass" $(cat /tmp/releases.txt)
```

CI's `interop` job runs this on every push and pull request. When a release ships, add its tag to `interop/Cargo.toml`, `src/main.rs` and `fetch.sh`. When `WIRE_VERSION` changes, `fetch.sh` refuses older releases: drop them.

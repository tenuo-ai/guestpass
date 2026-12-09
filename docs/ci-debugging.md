# Debug a failing GitHub Actions job with Claude Code

When a test passes locally and fails only on a Linux or macOS GitHub Actions runner, `tenuo-ai/guestpass/actions/hold` keeps the failing runner alive for one named key, exposes only the files and exact offline commands declared in your workflow, ends the step as soon as your agent calls `guestpass_done`, writes a readable session summary to the GitHub Actions job summary, and uploads a signed session record as a workflow artifact.

No interactive shell is opened, no Guestpass bridge is required, and no job secrets enter the command sandbox.

## Quick start

1. Install guestpass where your agent runs, and make its key:

   ```sh
   npm install -g @tenuo/guestpass
   guestpass identity
   ```

2. Run the `gh variable set GUESTPASS_KEY …` line it prints, in your repository, and add the [`actions/hold` step](#2-add-a-failing-test-and-the-actionshold-step) after your tests with `if: failure()`.
3. When the job fails, run the `guestpass connect` line its log prints, and ask your agent why the test fails.

The rest of this guide explains what fits, walks through a complete example and lists every input. To start from a repository that already fails on the runner, fork [tenuo-ai/guestpass-hold-demo](https://github.com/tenuo-ai/guestpass-hold-demo).

## When this fits (and when it does not)

Your agent can look around the checkout (file names, the runner's system and tool versions, and every file in the folders you name), and run the exact commands you list. What it may use is declared in workflow YAML before the failure, and commands run offline in an OS sandbox (Landlock + network namespaces on Linux; Seatbelt `sandbox-exec` on macOS), `actions/hold` fits predictable CI failure classes:

- Rerunning a flaky test suite on the runner with verbose or debug flags
- Reading generated logs, JUnit reports, snapshots, or crash dumps left on the runner
- Reproducing Linux- or macOS-specific build, path, libc, SDK, or locale failures with an AI coding agent

It is **not** a drop-in interactive SSH shell:

- If you need ad-hoc exploratory shelling (`strace`, `ps`, inspecting arbitrary paths not listed in advance), use an SSH debug action instead.
- If the failing test requires reaching GitHub Actions service containers (such as Postgres or Redis) or external networks, the offline command sandbox will not reach them.

## Minimal reproducible example

A ready-to-fork repository, whose test passes on your machine and fails on the runner for a reason the log does not show, is at [tenuo-ai/guestpass-hold-demo](https://github.com/tenuo-ai/guestpass-hold-demo). You can also test the full loop in your own repository as follows.

### 1. Create a holder key on your machine

On the machine where you run Claude Code (or another MCP client), install guestpass and make a key:

```sh
npm install -g @tenuo/guestpass
guestpass identity
```

The private key stays in `~/.guestpass/ci.key` (mode `0600`); running `guestpass identity` again reuses it. The command prints one base64url **public key** to stdout, and on stderr the `gh variable set GUESTPASS_KEY --body …` line that saves it in your repository.

Run that line in your repository, or add the key by hand as a **Variables** entry named `GUESTPASS_KEY` (**Settings → Secrets and variables → Actions → Variables**). A public key is not a secret.

### 2. Add a failing test and the `actions/hold` step

Add a tiny test script (`test.mjs`) that writes diagnostics and fails on Linux:

```js
import fs from "node:fs";

const details = {
  platform: process.platform,
  arch: process.arch,
  node: process.version,
  expected: "darwin",
};
fs.mkdirSync("test-results", { recursive: true });
fs.writeFileSync("test-results/failure.json", JSON.stringify(details, null, 2));

if (process.platform === "linux") {
  console.error("Expected darwin, got linux (see test-results/failure.json)");
  process.exit(1);
}
```

Add `.github/workflows/ci-hold-example.yml` pinned to a release commit SHA of `tenuo-ai/guestpass` (at a tagged release the action runs the bundled Linux or macOS binary with SHA-256 verification; at a non-release commit it builds from source):

```yaml
name: CI hold example

on:
  workflow_dispatch:

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run test
        run: node test.mjs

      - name: Hold runner on failure
        if: failure()
        uses: tenuo-ai/guestpass/actions/hold@ff60f7810c39493d0c290e352c53f4e0385639b4 # v0.1.14
        with:
          admit: ${{ vars.GUESTPASS_KEY }}
          read: |
            test.mjs
          read-dir: |
            test-results
          list: |
            .
          env-info: true
          run: |
            ["node","test.mjs"]
          minutes: 15
```

`uses: tenuo-ai/guestpass-hold@v0.1.14` is the same action from its own repository, with the same inputs, for a shorter line that pins a tag instead of a commit.

Notes on the workflow inputs:

- `admit`: one or more public keys, one per line. Only those keys can connect.
- `read`: project-relative files, one per line. Nothing else on the runner can be read through the file tools.
- `read-dir`: folders, one per line. Every file a folder holds when the step starts is offered for reading, up to 50 files in all, without files whose names mark secrets (such as `.env`). Use it for logs and test reports whose names you don't know in advance.
- `list`: folders, one per line (`.` for the whole project). Your agent can list their file names, three levels deep. Names only: a file is read when `read` or `read-dir` offers it.
- `env-info`: `true` to offer the runner's system, architecture and the versions of the tools the project uses.
- `run`: exact command arrays in JSON, one per line. A command can also take a bounded value: `["npm","test","--","{file:path:test/**}"]` lets your agent pick a test file under `test/` and nothing else ([bounded parameters](multi-user-sharing.md#bounded-command-parameters)). Each command runs offline in an OS sandbox (Landlock + network namespaces on Linux; Seatbelt on macOS) without the job's secrets in its environment. On Ubuntu 23.10+ runners, the action installs an AppArmor profile for the `guestpass` binary alone so unprivileged user namespaces work.
- `allow-requests`: `true` to let your agent ask for one more file, folder listing or command while the runner is kept. You answer in its window. See [Let your agent ask for more](#let-your-agent-ask-for-more).
- `owner`: a second public key, yours, that answers those requests from a second terminal instead.
- `allow-forks`: defaults to `false`. Pull requests from another repository are refused unless you opt in explicitly.

### Let your agent ask for more

What you list in the workflow is fixed when the step starts. Add one line, and your agent can ask for one more file, folder listing or exact command while the runner is kept:

```yaml
with:
  admit: ${{ vars.GUESTPASS_KEY }}
  allow-requests: true
```

When your agent asks, Claude Code shows you the question in its own window, with the reason your agent gives:

```text
Your agent asks to run `git log --oneline -5` on the machine it is connected to.
Reason it gives: to see how much history the runner has
```

Choose Accept and your agent uses it at once. Choose Decline, or close the question, and nothing is added. The model cannot answer this question: Claude Code shows it to you. A file that holds secrets, or a path outside the project, is never put to you. Every request and every answer is in the signed record.

This needs an agent that can show its user a question from a tool, as Claude Code does. With one that cannot, your agent is told it cannot ask for more here.

#### Answer from another machine instead (owner key)

For a stricter split, name a second key of yours, and answer from a second terminal rather than the agent's window. The runner then takes answers only from that key.

1. Make the key. It must not be the key your agent connects with: the key that answers is not the key that asks.

   ```sh
   guestpass identity --out ~/.guestpass/owner.key
   ```

2. Save its public key as the repository variable `GUESTPASS_OWNER_KEY`, and name it in the step:

   ```yaml
   with:
     admit: ${{ vars.GUESTPASS_KEY }}
     owner: ${{ vars.GUESTPASS_OWNER_KEY }}
   ```

3. When the runner is kept, the job log prints a second line beside the connect line. Run it in a second terminal. It shows each request with its reason and asks `Allow? [y/N]`:

   ```sh
   guestpass owner --remote guestpass2:... --identity ~/.guestpass/owner.key
   ```

After three refusals the session takes no more requests from that agent. Keep the owner key where your agent cannot read it: `guestpass connect ... --claude` gives Claude Code only the guestpass tools, so it cannot read the key file or run `guestpass owner`.

### 3. Trigger the failure and connect your agent

1. Dispatch the **CI hold example** workflow from the **Actions** tab.
2. When `Run test` fails, open the **Hold runner on failure** step log. It prints one connect line for your key:

   ```sh
   guestpass connect guestpass2:... --identity ~/.guestpass/ci.key --claude
   ```

3. Run that line on your machine. It opens Claude Code on the runner. For Cursor or another MCP client, replace `--claude` with `--print-config`; for a key kept elsewhere, change `--identity`.

   `guestpass connect` prints `Host evidence key: <SESSION_ROOT_KEY>` on stderr; keep that key to verify the artifact afterward.

4. Ask Claude Code to inspect `test-results/failure.json` and `test.mjs`, rerun `node test.mjs` on the runner, explain why it failed, and call `guestpass_done` when finished.

When Claude calls `guestpass_done`, the host exits immediately rather than waiting out the remaining `minutes`, writes a readable verification summary (grants, allowed calls, denied calls, and closing-checkpoint status) to the workflow's **Summary** tab, and uploads `record.json` as an artifact named `guestpass-record-test-0` (overridable via `artifact:`).

### 4. Verify the session record offline

Download `record.json` from the workflow's `guestpass-record-test-0` artifact and verify it against the `Host evidence key` printed when you connected:

```sh
guestpass verify-session record.json --root SESSION_ROOT_KEY
```

The verifier checks the Ed25519 signature chain, confirms that the admitted key matches the key named in `admit`, and covers every allowed call, every denied out-of-scope attempt (such as an ungranted file or altered argument), output hashes, and the `revoked` (`by: "guest"`) closing checkpoint.

## Comparison with `action-tmate` and `action-upterm`

| | `guestpass/actions/hold` | `mxschmitt/action-tmate` | `owenthereal/action-upterm` |
| --- | --- | --- | --- |
| **Access model** | Pre-declared files and exact offline commands over MCP (`guestpass connect`) | Interactive SSH / web shell | Interactive SSH shell |
| **Hosted server status** | End-to-end encrypted iroh QUIC over the iroh relay (no Guestpass bridge; relay sees only encrypted packets) | Public `ssh.tmate.io` shut down in July 2025 (rewrite tracked in `tmate-io/tmate#336`) | Active (`lhotari/action-upterm` is archived; `owenthereal/action-upterm` is maintained) |
| **Runner secrets & env** | Hidden from shared commands; secret filenames blocked by file tools | Exposed in the shell environment | Exposed in the shell environment |
| **Key restriction** | Only keys listed in `admit` can connect (safe in public job logs) | Anyone with the session URL unless SSH keys are restricted | Restricted to configured GitHub users / keys |
| **Step shutdown** | Ends immediately when agent calls `guestpass_done` (or at `minutes`) | Waits for user exit / `touch continue` / timeout | Waits for user exit / `touch continue` / timeout |
| **Audit trail** | Readable job summary + signed `record.json` artifact (allowed calls, denied attempts, output hashes) | None | None |
| **Runners supported** | Linux (`x64`, `arm64`) and macOS (`arm64`, `x64`) | Linux, macOS, Windows (self-hosted server) | Linux, macOS |

## Built on Tenuo

Under the hood, the runner mints a [Tenuo](https://github.com/tenuo-ai/tenuo) warrant bound to your `admit` public key, the listed files and exact commands, and the `minutes` deadline. Every tool call is authorized against that warrant on the runner and written into the hash-chained evidence record. If you want the same warrant-scoped enforcement inside your own Python, TypeScript, or Rust agents, start with the [Tenuo quickstart](https://tenuo.ai/quickstart/) or the [Tenuo repository](https://github.com/tenuo-ai/tenuo).

## What this does not protect against

- **Model provider exposure:** Whatever your local agent reads from the runner may be sent to its LLM provider.
- **Writable project files during an allowed command:** A shared command runs offline and cannot read secret filenames or modify `.claude`, `.cursor`, CI workflows, or hook configurations, but it can still read other non-secret files in the project directory while executing.
- **Fork pull requests when `allow-forks: true` is set:** A fork PR controls the repository code and workflow inputs on the runner, so leave `allow-forks` at its default (`false`) unless you trust the fork's code.

See [Send and receive a guestpass](multi-user-sharing.md#after-a-failed-ci-job) for full flag documentation and Ubuntu AppArmor details.


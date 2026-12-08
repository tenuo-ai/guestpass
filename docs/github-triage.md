# Guestpass for a GitHub repository

Some bugs only happen on the reporter's machine, and a public reproduction is hard or impossible to make. With Guestpass on your repository, your bot investigates on the reporter's machine, with what they approve, and posts a diagnosis they have reviewed.

- **You** apply one label. The bot asks the reporter for a guestpass once, investigates, and posts a diagnosis that leads with the likely cause, the evidence and a suggested next step, then labels the issue by its outcome. It can also finish without a diagnosis. It never closes issues.
- **The reporter** runs one command in their project, sees exactly what the bot may read and run and why, removes anything they don't want to share, watches every call, and approves the diagnosis before it is posted.
- **Anyone** can check a posted diagnosis afterwards with `guestpass verify <comment link>`: who ran it, every call it made, and that the text is what the reporter approved.

It works with npm, pnpm, Yarn and Bun projects, on macOS and Linux. The bot runs in your GitHub Actions, with your Anthropic API key. What the bot may do in a session is a [Tenuo warrant](https://tenuo.ai/concepts#what-a-warrant-changes): a signed grant the reporter's machine checks on every call.

To share with a person and their agent instead of a repository's bot, see [Send and receive a guestpass](multi-user-sharing.md).

## Try it first

```bash
npm install -g @tenuo/guestpass
guestpass demo --bot
```

It makes a small sample project whose build fails, in a temporary folder, and walks you through both sides of a session in four steps:

1. See the failure.
2. Choose what the bot may use, on the share screen a reporter sees.
3. Watch the bot investigate, and answer its one request. You can allow or decline; it finishes either way.
4. Review its diagnosis and the exact comment it would post.

No GitHub repository, API key or second person is needed. Nothing leaves your machine and nothing is posted: the bot is a script written for the demo, not an AI model. It connects over 127.0.0.1 through guestpass's real handshake, with a key the demo makes standing in for GitHub's.

At the end you remove the sample or keep it to inspect. `guestpass demo --bot --project <folder>` runs again on a kept one.

To see what guestpass would offer and set up for your own repository without writing anything or contacting GitHub:

```bash
guestpass init --preview
```

## Set up your repository

At your repository's root:

```bash
guestpass init
```

In one run it:

- writes `.github/guestpass.yml`, a policy for the project's stack with a `reason` on every selector. It knows npm, pnpm, Yarn and Bun, and has packs for Vite, Vitest, Jest, Next.js, Nuxt, Astro, SvelteKit, webpack, Babel, ESLint, TypeScript and Turborepo;
- writes `.github/workflows/guestpass-triage.yml`, pinned to this release;
- adds a "Why this repository uses guestpass" section to `SUPPORT.md` (`--support-doc` for another file), generated from the policy: what the bot may use and why, what it never can, how reporters stay in control and can check it, and how to report a concern. Only its first paragraph is yours to edit. The policy's `support_doc` links to it, and every offer comment links there. After you change the policy, `guestpass check --dir . --fix` updates the generated part and keeps your paragraph;
- with the GitHub CLI signed in, offers to create the `guestpass: requested` label and to set the `ANTHROPIC_API_KEY` secret (gh asks for the key itself; guestpass never sees it). `--yes` accepts without asking;
- prints a checklist of what is done and what is left, including any `actions/stale` workflow to exempt the label from, and a test issue to open yourself to try a whole session.

It refuses to replace existing files without `--force` (which also updates the trust page's generated part), and never writes through a symbolic link or outside the repository. It sets up the repository `origin` names on github.com, or the one `origin` is a fork of (`--repo owner/name` to choose), and writes `.github/` at the repository's root even when your package lives in a subfolder.

The policy is resolved on the reporter's project, so `init` asks who reports bugs (`--for`):

- **`consumers`**, the default when the repository publishes packages: reporters' own projects use them. The policy covers any package manager and the usual layouts, the config files of the published tools (Vite's `vite.config.*` for Vite), and asks the tree which versions of the published packages it resolved. `guestpass policy check --project <path>` shows what it offers on a sample project.
- **`checkout`**: reporters run this repository, such as an application. The policy is fitted to this checkout: its package manager, workspaces, tools and `build`, `test`, `lint` and `typecheck` scripts, and `init` shows what a reporter would be offered.

Every file selector is written out, so what is published is what is reviewed.


## Updating

The two workflows pin one guestpass release, by commit. `guestpass init` prints a Dependabot configuration that opens a pull request when a new release is out. After you move to a new release, run `guestpass check --dir . --fix` with that release. It updates the generated part of the trust page, which a reporter's guestpass compares with your policy before sharing.

## Show that you use it responsibly

`init` also writes `.github/workflows/guestpass-check.yml`, which runs `guestpass check` on every push, label change and once a day, and prints a badge for your README:

```markdown
[![guestpass setup check](https://github.com/OWNER/REPO/actions/workflows/guestpass-check.yml/badge.svg?branch=main)](https://github.com/OWNER/REPO/blob/main/SUPPORT.md#why-this-repository-uses-guestpass)
```

The check covers about 20 rules a skeptic would want, from public data: the bot's workflow runs only a released guestpass Action, pinned by commit, on GitHub's machines, gated by your label and the issue author; the job that runs the agent cannot write; the policy refuses anything it doesn't list, keeps source files to one-at-a-time requests and gives a reason for everything; the trust page matches the policy and carries the Good Guest pledge (we ask, we don't push; no is a fine answer; nothing more in private; a person reads it; changes in public; we answer concerns). The pledge items are promises, labelled as such; everything else is checked. Anyone can run the same check (`guestpass check owner/repo`), and the reporter's CLI runs it again on the share screen: the badge is a claim, the CLI is the check. It never says "verified" or "safe", and a red check doesn't stop guestpass from working.

## What a malicious reporter can't do

The reporter's machine runs the commands and the reporter controls the session, so guestpass treats everything from it as untrusted:

- **Steal your keys or tokens.** The bot's agent runs as its own unprivileged user with no network but a proxy that adds your model key to model requests only; it never holds the key, the job's identity token or the Actions tokens. The job that runs the agent has no write permission.
- **Rewrite the diagnosis under your bot's name.** During review, the reporter can only remove passages, never add or rewrite them. The post job posts only text the reporter's signed approval covers, with mentions, images, HTML and outside links made inert. This does not prevent misleading inputs or prompt injection from influencing what the model writes.
- **Run up your bill without limit.** Sessions start only on your label and the issue author's own ticket comment, one at a time per issue, with a per-session cap on model requests and tokens and a job timeout. Put the key in its own Anthropic workspace with a spend limit for a hard ceiling.
- **Use your bot against other people.** The bot can only connect to the reporter who posted the ticket, proven by GitHub's signed identity for your workflow run.

What remains: the reporter decides what the bot sees, so a diagnosis is only as honest as their machine; the agent reads text the reporter controls, so treat a diagnosis as evidence to weigh, not a verdict. The [threat model](spec.md#14-threat-model) has the full table.

## What it costs and where data goes

Each session uses your Anthropic API key, through the model the workflow names. The files and command output the reporter approves go to your workflow run and to Anthropic for analysis, under your account; they are posted on the issue only if the reporter approves. The session runs only through n0's public iroh relay, so neither the bot nor anyone else who dials a ticket learns the reporter's IP address; the relay sees IP addresses and encrypted traffic, not content. Nothing goes to Tenuo. To remove guestpass, delete `.github/guestpass.yml`, the two guestpass workflows and the trust page section; reporters' tickets then go unanswered.

Before a reporter shares anything, the CLI lists where each part of a session goes and how long it stays: what the bot reads goes to your workflow run as it reads it (with the workflow `guestpass init` writes, guestpass writes none of it to the run's log; a job that also runs other code is shown as such), and to Anthropic, which keeps it as its own terms say; only the approved diagnosis and a session record of names and output fingerprints are posted (otherwise at most a short note), and they stay on the issue until someone deletes them; the approved text and record, or how the session ended, pass between the bot's two jobs as an artifact kept 1 day; the reporter keeps a receipt in `.guestpass/receipts`.

## Pausing guestpass

Turn off the triage workflow, in the repository's Actions tab ("Disable workflow") or with `gh workflow disable guestpass-triage.yml`. GitHub then starts no runs for it, so the bot neither offers sessions on labelled issues nor connects to tickets. A reporter who runs the command anyway is told before anything is posted that the maintainers have paused guestpass, and that they can reply on the issue instead (if the policy names several workflows, only when all of them are off). `guestpass check owner/repo` shows a paused bot as a warning; the repository's own setup check skips this rule. A session that is already running ends when you cancel its run. Turn the workflow back on to resume (`gh workflow enable guestpass-triage.yml`).

## For reporters

When a maintainer asks for a session, the bot comments once with the command to run in your project:

```bash
npx @tenuo/guestpass@<version> share owner/repo#123
```

Before anything is shared you see who is asking and what they can do: the repository and issue, the bot's workflow and whether it runs anything besides a released guestpass, the policy, and how your machine isolates commands. Then every item the bot may use, grouped by purpose with the maintainers' reason for each, and what the bot cannot do. Remove anything you don't want to share, or press Enter; `v` and an item's number shows a file, listing or stat as the bot would be sent it, with control, bidi and zero-width characters marked, and nothing sent or run (a command runs only if the bot uses it). Running guestpass is optional: enter `q` to share nothing, and reply on the issue instead. To look before deciding, add `--preview`: the same checks and screen, then it stops, with nothing connecting and no ticket posted.

Paths you never want to share with any repository go in `~/.config/guestpass/never-share`, one per line as in `.gitignore` (`*.pem`, `customers/`, `config/production.*`). Items they cover start removed and cannot be restored on the screen, the bot's requests for them are refused without asking you, listings leave them out, and the sandbox hides them from commands as it hides secrets (where it can hide project files; the screen says when it cannot).

Before sending file contents or command output, guestpass replaces recognized secret values with `[redacted]`. It detects values from recognized secret files (including `.env` files), npm and git credentials, and secret-looking environment variables, as well as common token formats. The screen tells you which offered files would have something redacted. **Redaction reduces risk; it cannot guarantee that every secret is caught.** Short values, fragments and unrecognized transformations can be missed ([limits](spec.md#93-redaction)). Preview files and share only what you are comfortable sending to the repository's workflow and Anthropic.

You watch every call, answer each request for one more item, and review the diagnosis: post it, remove passages, save it privately, or decline. Afterwards, `guestpass receipt` shows the session in plain words: every file, listing and command output exactly as the bot got it, its requests and how the session ended (`--list` for older ones). Reviewing the diagnosis controls what gets posted publicly; it does not undo data already sent to the workflow and model during investigation. Ctrl-C ends the session at any time.

If you would rather not have anything connect to your machine, two lighter options are yours to choose (the bot's offer names them too):

- `guestpass report owner/repo#123 -- npm run build` runs the failing command once, offline, in the same sandbox, and shows its output and your tool versions as a comment. You post it from your own account, or copy it. Nothing connects and nothing keeps running.
- `guestpass local owner/repo#123` investigates with your own agent (Claude Code by default) instead of the repository's bot: the same share screen, sandbox, requests and review, your own model account, and nothing sent to the repository's workflow or maintainers. At the end it shows the comment and asks before posting it.

Guestpass will never ask you to enter a password, token or one-time code; sign in or authorize an app; install an extension or download a file; paste from your clipboard; run `curl … | sh`, `sudo`, or any command other than the `guestpass share`, `report` or `local` command the repository's bot posts; turn off a security feature; or continue a conversation in private messages.

## Installing

Reporters run guestpass through npm, with nothing installed beforehand:

```bash
npx @tenuo/guestpass@<version> share owner/repo#123
```

The `@tenuo/guestpass` package has no dependencies and no install scripts. npm installs the one `@tenuo/guestpass-<platform>` package that matches the machine (macOS or Linux, x64 or arm64), and the launcher checks that binary's SHA-256 against the release's checksums before running it. Each release is built, packed, installed and run on Linux and macOS before it is published. The same binaries are on the GitHub release, with their checksums.

To keep the command on your own machine, for `guestpass init` and `guestpass check`: `npm install -g @tenuo/guestpass`.

## More

- [The specification](spec.md): how a session works in full, including the threat model.
- [Architecture](../ARCHITECTURE.md): how guestpass is built, the sandbox and the session protocol.
- [Security policy](../SECURITY.md): reporting a vulnerability.
- [Anthropic workload identity federation](anthropic-federation.md): authenticate
  the bot with short-lived GitHub Actions identity instead of an API-key secret.


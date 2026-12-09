# Recipes: built-in starting points for presets

| | |
|---|---|
| Status | Draft for review, nothing built |
| Date | 2026-12-08 |
| Extends | [spec.md](spec.md) §5 (concepts), §10.8 (authoring), presets (`~/.guestpass/presets.json`) |
| Depends on | Bounded command parameters (#34), `--upstreams` pinning (`fixed`, `ask`), `k8s-tools`, `postgres-tools`, and one new tool server, `ssh-tools` (§9) |

## 1. Summary

A **recipe** is a built-in starting point that produces a preset. The person sharing picks one (for example "My servers, by named commands"), answers at most three questions, reviews the exact items, and saves or shares. What gets saved is an ordinary preset, the same one they could have written by hand with flags and an upstreams file.

Recipes add one word and no enforcement of their own. Everything a recipe produces is checked by the code that already checks hand-written presets. The one new capability in this document, `ssh-tools` (§9), is a tool server in the same mould as `k8s-tools` and `postgres-tools`, and is specified on its own terms.

The lead recipe gives an AI agent work on the owner's servers as **named commands over plain SSH, not a shell**: the SSH key stays on the owner's laptop, risky commands wait for approval, and every call is in the signed record. §6.0 explains why it comes first.

## 2. Problem

**Setup is long.** The two use cases the README leads with take the most setup: a container or VPS agent using the laptop (`pair`, `join`, then `expose --listen` with an approval channel, plus a JSON file per tool) and a failed CI job (a workflow step, a repository variable, the owner key). Presets can be saved and reused, but there is nothing to start one from.

**Agents on servers get too much.** When an agent needs a server today, it gets one of three things, each broader than the task:

- **A shell**, through an SSH MCP server holding a key or password on the agent's machine (the two most used have about 1,100 and 940 stars; all take a key, a password or `SSH_AUTH_SOCK`). openai/codex#59060 (3,487 reactions, November 2026) is what that can cost: asked to reboot a server, the agent broke systemd, mounts and containers.
- **The owner's whole SSH agent**, forwarded into the box. Docker Sandboxes does this by default; docker/sbx-releases#121 (+20, open) reports the agent using it to clone a private repository nobody authorised, while #305 asks for a way to turn it off and #835 complains when it breaks.
- **A key copied into the box**, long-lived and readable.

The closest request to a fix comes from SSH MCP users: tufantunc/ssh-mcp#348 keeps the key and config outside the agent's sandbox so "a prompt-injected agent cannot read the key", and its approval prompts for destructive commands break on the way through the gateway.

## 3. Goals and non-goals

**Goals**

1. A person new to guestpass can set up any built-in case in under a minute, from the prompt text alone.
2. What a recipe offers is visible before it is saved, in the same words the approval card uses.
3. Recipes cannot widen anything a hand-written preset could not; the fixed protections are not blanks.
4. The same recipe names work in the CLI, the Mac app and `guestpass init`.

**Non-goals**

- Recipes from a repository, a URL or another person. Presets live outside repositories so a clone cannot inject commands; loading recipes from elsewhere would undo that.
- A recipe language. Built-in recipes are Rust code with tests.
- Unattended CI deploys over SSH (§6.0).
- Server-side changes. Nothing in this document asks the owner to install anything on a server or change its sshd configuration.

## 4. Concepts

| Term | Meaning |
|---|---|
| **Recipe** | A built-in, versioned starting point. It has a title, one sentence saying what the agent can do, one line saying what it never can, up to three blanks, and fixed parts. Running it produces a preset, or, for a repository recipe, the files `init` writes (§7.3). |
| **Blank** | A question the recipe asks: a folder, a choice from a list detected on this machine, a duration, a name, or a secret read without echo. Each blank has a type and a safe default. |
| **Preset** | Unchanged: a saved sharing setup in `~/.guestpass/presets.json`. A preset made from a recipe also records which recipe and version it came from (§8). |

A recipe is to a preset what a template is to a document. Users meet the word "recipe" only when starting something new; afterwards they work with their preset.

**Vocabulary cleanup (decision).** spec.md §5 defines a selector as "a deterministic recipe". Change it to "a deterministic rule in a published policy that proposes exact items", so "recipe" has one meaning. The docs' "copy-paste recipes" become the built-in recipes of §6, with the manual setup kept as "what this recipe writes".

## 5. Recipe format (internal)

Each built-in recipe is a Rust value in `crates/guestpass/src/sharing/recipes.rs`:

| Field | Purpose |
|---|---|
| `id` | Stable, lowercase, used on the command line: `servers`. |
| `version` | Integer. Raised when what the recipe produces changes. |
| `title`, `does`, `never` | The card text: "My servers, by named commands", "Your agent can run the commands you name on your servers. Risky ones wait for your OK", "No shell. Your SSH key stays on this laptop. Every call is in the record." |
| `blanks` | At most three, of the types in §4. |
| `produce` | A function from the answers to a `PresetSpec`, plus, for tool recipes, the content of one upstreams file and any tool configuration file. |

Rules enforced by tests, for every built-in recipe:

1. No more than three blanks. A recipe that needs more is two recipes.
2. With all defaults accepted, `produce` returns a preset that `expose` accepts, and the rendered items match a committed snapshot.
3. The approval preview for the produced preset offers nothing the `does` sentence leaves out. A person checks this whenever the snapshot changes.
4. No blank can set the never-list, the sandbox mode, redaction, `--allow-comments` or any `"ask"` removal that the recipe marks fixed. Those are fixed parts.
5. A produced preset that uses `--listen` always names an approval channel (Telegram, a control file or the dashboard).

## 6. Built-in recipes, first set

### 6.0 How the first set was chosen

A recipe earns a place when it matches something people do today, the manual path is long, and guestpass does it in a way the alternatives do not. Evidence gathered 2026-12-08 (GitHub code search counts are GitHub's estimates):

| Need | Evidence | Reading |
|---|---|---|
| An agent working on the owner's servers | codex#59060 (3,487 reactions); sbx-releases#121 (+20), #305, #835; ssh-mcp#348; SSH MCP servers at about 1,100 and 940 stars, all holding the key next to the agent; agent trackers asking for several named SSH remotes (+21) | Sharpest pain, and the harm comes from what the agent may run, not only whose key it uses |
| Debugging a failed CI job on its runner | About 5,550 workflow files use `mxschmitt/action-tmate`; its public relay has been down since 2025 | Strongest counted behaviour for interactive debugging |
| An agent in a container or VPS using the laptop's files and tools | The README's first use case; passed end to end on 2026-12-03 | Product bet, thin outside demand |
| A staging database without the password in the box | sbx-releases#843 | One live thread, on point |
| Kubernetes, read-only | Sandbox users mention `kubectl` next to `psql` | Weak but specific |

**Not chosen, and why:**

- **Unattended CI deploys over SSH.** This is where the volume is: about 118,700 workflow files use `appleboy/ssh-action` and about 67,300 reference an `SSH_PRIVATE_KEY` secret, against about 4,900 for `tailscale/github-action`. But those users' issue trackers ask about host key errors and bastions, not about removing the stored key, and a deploy runs when nobody is at the laptop. A design that signs on the laptop does not fit. Revisit only with evidence that deployers want this.
- **Raw key forwarding with a host check as the headline.** OpenSSH already does the host check (`ssh-add -h`), and a forwarded session still lets the agent run anything the account can. It stays as an add-on (§6.6) for the cases that need a session.
- **Read-only GitHub for a pull request, debugging on a helper's machine, a generic server checkup on the box itself.** Low or zero counted demand, or covered elsewhere (Docker Sandboxes injects `gh`; `guestpass demo` covers first use).

**Why `servers` comes first.** The existing options either change the servers or give a session:

| Alternative | Server changes | What the agent gets | Key | Approval and record |
|---|---|---|---|---|
| Tailscale SSH, Teleport, Cloudflare Access, OPKSSH, step-ca or Vault certificates, cloud provider access | A daemon, CA trust or `AuthorizedKeysCommand` on every host | A session | New identities; hardware and enclave keys unused | Per session; Tailscale's check mode cannot apply to tagged (CI) sources |
| SSH MCP servers | None | A shell | On the agent's machine | Prompts that break across gateways; no signed record |
| Forwarded agent (Docker Sandboxes, Coder, 1Password) | None | The whole agent | Stays home | 1Password asks once per key per session; others never |
| `ssh-add -h` | None | Sign-in to listed hosts | Stays home | None; not documented for 1Password or Secretive |

None offers per-call access over plain SSH with no server changes, the owner's own key (including Secure Enclave and YubiKey keys), approval from another device and a signed record. Guestpass already has the per-call parts (warrants per item, bounded parameters, approval channels outside the MCP client, signed records); `ssh-tools` connects them to SSH.

### 6.1 `servers`: My servers, by named commands

- **Does:** "Your agent can run the commands you name on your servers. Risky ones wait for your OK."
- **Never:** "No shell. Your SSH key stays on this laptop. Every call is in the record."
- **Blanks:**
  1. **Servers** (`choose` from host aliases in `~/.ssh/config`, at most eight).
  2. **Commands** (`choose` from the list below; each choice shows whether it runs without asking or waits for approval).
  3. **Where to approve** (`choose`: Telegram, the dashboard, this terminal).
- **Asked once per server, not a blank:** the systemd units or containers the parameterised commands may name, detected over SSH with the owner watching (`systemctl list-units --type=service`, `docker ps --format`), and confirmed.
- **Saves:** an `ssh-tools` configuration in `~/.guestpass/servers/NAME.json` (§9.2), an upstreams entry pointing at it with the risky tools under `"ask"`, and the preset: `expose . --no-auto --upstreams FILE` plus `--listen` and the approval channel.
- **Command list (first version):**

  | Name | Runs on the server | Default |
  |---|---|---|
  | `status` | `uptime`, `df -h`, `free -m` | runs |
  | `logs` | `journalctl -u {unit} -n {lines} --no-pager`, `unit` one of the confirmed units, `lines` 1–2000 | runs |
  | `container_logs` | `docker logs --tail {lines} {container}`, `container` one of the confirmed names | runs |
  | `service_status` | `systemctl status {unit} --no-pager` | runs |
  | `processes` | `ps aux --sort=-%cpu` (first 50 lines) | runs |
  | `restart` | `sudo -n systemctl restart {unit}` | asks, fixed |
  | `container_restart` | `docker restart {container}` | asks, fixed |
  | `reboot` | `sudo -n systemctl reboot` | asks, fixed; off unless chosen |

  `sudo -n` fails instead of prompting when the account has no passwordless rule for that command, so the owner decides on the server what `restart` can do, with an ordinary `sudoers` line, and guestpass never handles a sudo password.
- **Works where:** from the laptop for a local agent, and as tools for an agent in a box paired with the laptop (`box`, §6.3), which is the case in sbx-releases#121.

### 6.2 `ci-runner`: Debug a failed CI job on its runner (repository recipe)

- **Does:** "When this job fails, the runner waits for your agent, with the files and commands you list."
- **Never:** "No shell for anyone else. Only your key gets in. The runner stops after the minutes you set."
- **Blanks:** workflow and job (`choose` from `.github/workflows`); commands (`choose` from the job's own single-command `run:` steps, so the agent can rerun them); minutes (default 30, at most 60).
- **Writes:** one `actions/hold` step at the end of the chosen job with `if: failure()`, filling `read`, `run`, `env-info` and `minutes`, and offers to set the `GUESTPASS_KEY` repository variable with `gh` (the person's public key, not a secret). With an owner key it also fills `owner` for approvals from the laptop.
- **Scope:** interactive debugging while the owner is present. It is not a deploy tool (§6.0).

### 6.3 `box`: Agent in a box, with my laptop

- **Does:** "Your agent in a container or VPS can read the files and run the commands you pick on this laptop, while it asks."
- **Never:** "Your logins and keys stay on this laptop. Commands run offline. Nothing is offered until you approve the box's request."
- **Blanks:** project folder (default: current directory); commands (`choose` from detected scripts); where to approve.
- **Saves:** `expose FOLDER --env-info --run-json '[...]' --listen` plus the approval channel. If no box is paired yet, it runs `guestpass pair` first and prints the `join` line for the box.

### 6.4 `postgres-readonly`: Staging database, read-only

- **Does:** "Your agent can look at the schema and run read-only queries you approve one at a time."
- **Never:** "No writes through this tool. Every query waits for your approval. The password stays on this laptop."
- **Blanks:** host and database; role (must be a dedicated reader; `postgres-tools` refuses superusers and roles with `BYPASSRLS`); password (`secret_prompt`, §7.4).
- **Saves:** a `postgres-tools` upstreams entry with `postgres_schema` free and `postgres_query` under `"ask"`, and a password file for it.
- **Says before saving:** what the role can read is decided by its grants, and links the reader-role SQL in [postgres-support.md](postgres-support.md).

### 6.5 `k8s-readonly`: Kubernetes, read-only, one deployment

- **Does:** "Your agent can see one deployment's status and events in one namespace."
- **Never:** "No Secrets, no exec, no changes. The cluster token stays on this laptop."
- **Blanks:** namespace; deployment; pod logs (`choose`: off, on).
- **Asked once, not a blank:** API server, token file and CA file paths, read from the current kubeconfig context when possible and confirmed.
- **Saves:** a `k8s-tools` upstreams entry as in the throwaway agent box guide.

### 6.6 `ssh-key`: My SSH key, for these hosts only (add-on)

For the cases that need an SSH session rather than a named command: `git fetch` of private dependencies, `git push` of the agent's branch to a self-hosted git server, `scp` of a build, `ssh -L` to reach a staging database through a host the owner allows.

- **Does:** "Git and SSH in your box or runner can sign in to the hosts you list with your key, through this laptop. The key never leaves it."
- **Never:** "No other host. No signing when this laptop is off or the session has ended. Every sign-in is in the record."
- **Blanks:** hosts (default: the SSH hosts of this project's git remotes); approval (`choose`: the first sign-in per session, every sign-in, none for listed hosts; default the first); duration (default the session).
- **Says before saving, for GitHub, GitLab and Bitbucket:** a repository-scoped token is narrower than an SSH key, because SSH cannot be limited to one repository at sign-in. Offer to continue anyway.
- **Mechanism:** §9.3.

### 6.7 Recipes that add to a preset

`servers`, `postgres-readonly`, `k8s-readonly` and `ssh-key` can start a preset or be added to one, usually `box`:

```sh
guestpass preset add my-box --recipe servers
```

Adding runs the recipe's blanks, merges its items and upstreams entries into the named preset, and shows the review screen with the added lines marked. It never removes or changes existing items.

### 6.8 Later

- More `servers` commands (disk usage by folder, `nginx -t`, reading a named config file), added one at a time with tests.
- Passes that cover several machines (an agent reaching a database host through a staging server, narrowed at each hop), if sessions show it is needed.

## 7. Flows

### 7.1 CLI

```sh
guestpass recipe list
guestpass recipe show servers
guestpass expose --recipe servers                     # answer, review, share now
guestpass preset new NAME --from servers              # answer, review, save
guestpass preset add NAME --recipe postgres-readonly  # add to an existing preset
```

- `recipe list` prints id, title and the `does` sentence.
- `recipe show ID` prints the blanks, their defaults and the preset the defaults would produce.
- Blanks can be answered with flags for scripts: `--set servers=web1,web2 --set approve=telegram`. A missing blank on a non-terminal is an error naming the blank, never a silent default for a `choose` blank.
- Every flow ends with the same review screen `share --preview` shows: the items, then the sentence the approval card will use.

### 7.2 Mac app

"New preset" opens a sheet of recipe cards (title, `does`, `never`). Choosing one shows its blanks as at most three controls, then the review screen, then **Save** or **Share now**. An existing preset has **Add…**, which lists the recipes that can be added. "Blank preset" stays at the end of the list for people who want the toggles directly.

### 7.3 `guestpass init` (repository side)

`init` already writes the policy from "starter selectors", which spec §10.8 calls "versioned, documented templates shipped with guestpass". Those become repository recipes under the same word:

- `init` prints which recipe it picked from detection ("Node tests"), and `init --recipe ID` overrides it.
- `ci-runner` (§6.2) is a repository recipe too: it edits a workflow file instead of writing a policy, and shows the diff before writing.
- The generated `.github/guestpass.yml` still contains the expanded selectors, not a reference to the recipe (unchanged from §10.8), so what is published is what is reviewed.
- A comment at the top of the generated file records `recipe: ID@VERSION`, so `guestpass check` can say when a newer version of the starter offers different selectors.

Repository recipes and preset recipes share the name and the card format. They are separate lists, because one writes a public policy and the other a private preset. Repository recipes never set `servers` or `ssh-key`: a published policy cannot name the reporter's servers or hosts.

### 7.4 Secrets the recipe asks for

A `secret_prompt` blank reads without echo and writes the value only into a private file under `~/.guestpass/` (`0600`, created with `O_EXCL`, no hard links, not a symlink, the checks `postgres-tools` already applies to its password file). The tool reads that file; the value never goes into `presets.json`, an upstreams file, the review screen or the record.

`servers` and `ssh-key` ask for no secret: signing goes through the owner's own SSH agent.

Limit: a password file sits on disk, as it does in the hand-written setup today. Reading it from the system keychain is an open question (§11).

## 8. Saving and updates

A preset made from a recipe stores one more optional field:

```json
"from": {"recipe": "servers", "version": 1}
```

`PresetSpec` gains `from: Option<RecipeRef>` with `skip_serializing_if`, so the store stays at version 1 and existing presets are unchanged. Older binaries should ignore the field, because `PresetSpec` does not reject unknown fields; test this before release.

When a newer guestpass ships a new version of that recipe:

- **The new version offers less** (an item removed, a limit lowered, a command moved to "asks"): the preset is narrowed the next time it is used, and the review screen says what changed and why.
- **The new version offers more:** nothing changes on its own. `guestpass preset show NAME` and the Mac app show "This recipe now also offers …" with **Add** and **Keep as is**.
- **A preset edited by hand after it was made** keeps its `from` field, and update suggestions are computed against the recipe's previous output, so a hand edit is never overwritten.

## 9. SSH on the laptop side

Two capabilities, each to be specified in full in its own document before its recipe ships. This section fixes their shape.

### 9.1 The SSH scenarios and where each lands

| Scenario | Today | With this document |
|---|---|---|
| An agent needs to look at or restart something on a server | A shell (SSH MCP server) or a forwarded agent | `servers`: named commands, risky ones approved, no session |
| An agent in a box needs the same | The whole forwarded agent (Docker Sandboxes default) | `box` + `servers` |
| An agent in a box needs `git fetch`/`push`, `scp` or a tunnel | Forwarded agent or a copied key | `box` + `ssh-key`: sign-in for listed hosts only |
| A failed CI job needs a staging host while the owner debugs | A key stored as a repository secret | `ci-runner` + `servers` or `ssh-key` |
| Unattended deploys | A key stored as a repository secret | Not covered (§6.0) |
| Hops (box → staging → database) | Agent forwarding along the chain | Not covered (§6.8) |

### 9.2 `ssh-tools`: named commands over SSH

`guestpass ssh-tools --config FILE` is an MCP tool server run by the host, like `k8s-tools` and `postgres-tools`: "a deliberately small surface". Its configuration lists, per server alias, the commands from §6.1 and the values their parameters may take. Each command becomes one tool (`web1_logs`, `web1_restart`); its arguments are the bounded parameters.

How a call runs:

1. The host checks the call against the pass, as for any upstream tool; tools under `"ask"` wait for approval in the owner's channel. Approval happens in guestpass, not in the MCP client, so it does not depend on the client supporting prompts (the problem in ssh-mcp#348 and #335).
2. `ssh-tools` builds the remote command from a fixed template. Each parameter value is checked against its bound (one of a list, a number in a range) before use, then quoted as one POSIX shell word. Values outside the bound are refused, never escaped and sent.
3. It runs the owner's OpenSSH client outside the guestpass sandbox (the sandbox hides `~/.ssh` and the agent socket by design; `ssh-tools` is host code, like the other tool servers), with options fixed in code: `-T`, `BatchMode=yes`, `StrictHostKeyChecking=yes`, `ForwardAgent=no`, `ClearAllForwardings=yes`, `PermitLocalCommand=no`, `RequestTTY=no`. The owner's `~/.ssh/config` still applies for user, port, identity and `ProxyJump`, which covers bastions.
4. Output is bounded in size and time, passes through guestpass redaction, and is recorded with the server, the command name, the parameters and who approved it.

Limits to state in the product:

- **The account decides what a command can reach.** `restart` works only where the owner's `sudoers` allows it; reading logs works only where the account can read them. Guestpass narrows what is asked; the server still decides what is allowed.
- **Host keys must already be known.** `StrictHostKeyChecking=yes` refuses unknown hosts; the recipe offers to connect once with the owner watching to record the key.
- **Remote shell interpretation** is the main design risk: the command string is parsed by the account's login shell on the server. The template set is fixed, parameters are bounded and quoted, and the test suite must include injection attempts against `sh`, `bash`, `zsh` and `fish` as login shells before release. An account whose `authorized_keys` entry has `command=` or `restrict` is safer still, and the guide says so.

### 9.3 Sign-in for listed hosts (`ssh-key`)

1. In the box or on the runner, `SSH_AUTH_SOCK` points at a socket served by guestpass (`join` for a box, `actions/hold` for a runner), so `git` and `ssh` need no change.
2. OpenSSH 8.9 and later sends `session-bind@openssh.com` to the agent for each connection: the server's host key, the session identifier and the server's signature over it. Guestpass forwards that, and the signing request, to the laptop over the existing encrypted connection. The SSH session's data goes directly from the box to the server; only the sign-in crosses the relay.
3. The laptop checks that the host key is one pinned for a listed host and that the server's signature is valid, applies the approval setting, asks the owner's own SSH agent (Secretive, 1Password, `ssh-agent`, a YubiKey) to sign, and records host, user, key fingerprint and approver.
4. Anything else is refused: an unlisted host, a missing `session-bind` (OpenSSH older than 8.9), an ended session, the laptop offline.

Limits: one sign-in opens a whole SSH session and the server decides what it may do; for GitHub that means every repository the key can push to. The laptop must be online. During the session, the box can sign in to the listed hosts.

### 9.4 Preset and policy fields

- `servers`: an upstreams entry for `ssh-tools`, its configuration file under `~/.guestpass/servers/`, and `"ask"` for the fixed risky tools. No new preset field.
- `ssh-key`: `ssh_sign_in: {hosts: [...], approve: first|every|none}` in a private preset.
- Published policies cannot name servers or sign-in hosts. A shared laptop command that runs `git push` may carry `sign_in: remote` (the host its git remote points to on the sharer's machine), only with `tier: ask`; `guestpass check` rejects anything else.

### 9.5 Prior art

OpenSSH's destination-constrained keys (`ssh-add -h`, 8.9) use the same `session-bind` check as §9.3, inside the local agent, with every hop's host key needed up front. Stanford's guardian-agent (2017, inactive since 2023) checks commands at a trusted local agent. SSH MCP servers offer command allowlists with the key on the agent's machine. The 2026-12-08 scan found no tool that runs named commands over plain SSH from the owner's machine with per-call approval from another device and a signed record.

## 10. Acceptance

The first set ships when:

1. Each recipe's snapshot test passes on macOS and Linux CI.
2. `servers` has run end to end against a real Linux server: logs and status without asking, a `restart` approved from Telegram and one refused, a `ProxyJump` host, an unknown host key refused, and the injection tests of §9.2 passing for four login shells.
3. `box` with `servers` added has run with a real agent in a container, and the agent could not reach the server any other way.
4. `ci-runner` has added a working step to the live-test repository and a failed job waited for an agent.
5. Two people who have not used guestpass set up `servers` and `ci-runner` from the CLI prompts alone, without docs, and can say what the agent could and could not do. Their wording goes into the next revision of the `does` and `never` lines.
6. Guides lead with the recipe command and keep the manual setup as "what this recipe writes".
7. A measure for each lead recipe is agreed before launch; for `ci-runner`, public workflows containing its step (code search) at day 30 and day 60.

`ssh-key` ships later, with its own acceptance: a push from a box and from a runner to a self-hosted git server, and refusals for an unlisted host and an OpenSSH older than 8.9.

## 11. Open questions

1. **Keychain for secrets.** Store `secret_prompt` values in the macOS keychain or a Secret Service on Linux? Better at rest, more code and more platform cases.
2. **Commands beyond the first list.** Let owners add their own named commands to `servers` (template plus bounds), or keep the list built in? Owner-defined commands are what SSH MCP users want; each is also a new chance of shell injection.
3. **Detecting the job's commands.** `ci-runner` offers the job's own `run:` steps. Multi-line steps and steps with `${{ }}` expressions do not map to one exact argv; offer only single-command steps, or let the person type one?
4. **Windows servers.** OpenSSH on Windows defaults to `cmd.exe` or PowerShell, where §9.2's quoting does not apply. Refuse non-POSIX login shells in the first version?
5. **Names.** `servers`, `box` and `ci-runner` are working ids. The titles matter more; test them with the two new users in §10.

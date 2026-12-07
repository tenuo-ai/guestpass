# Guestpass: Technical Specification

> **Invite an AI agent to debug on your machine.**
> *Let a helper's agent debug the problem on your machine. It sees only what you share, you watch every step, and the pass expires when you're done.*

| | |
|---|---|
| Status | Working draft |
| Date | 2026-10-24 |
| Repository | `tenuo-ai/guestpass` |
| Built on | `tenuo-core` (warrants, attenuation, proof of possession, receipts), `path_jail`, `proc_jail`, `iroh` 1.x |
| Related | IETF individual draft `draft-niyikiza-oauth-attenuating-agent-tokens` (AAT) |

---

## 1. Summary

Guestpass lets someone with a broken project give a helper's AI agent narrow, live, revocable access to that project on their own machine. The helper can be a repository's triage bot or a person in a help channel. The person sharing approves an exact list of files and commands, sees every action, approves anything beyond that list one item at a time, and ends the session with Ctrl-C.

In the repository-triage flow, when a bot cannot reproduce a bug in CI, it asks the reporter to run `npx @tenuo/guestpass share <owner/repo>#<issue>`. The reporter posts the resulting ticket on the issue, the repository's workflow connects, proves its identity with a GitHub Actions OIDC token, and diagnoses the bug in the reporter's real environment. The reporter approves the diagnosis before it is posted.

Each pass is a Tenuo warrant: it narrows at every hop, binds to the holder's key, and every call is checked offline on the sharer's machine. Users never see a token.

## 2. Problem

### 2.1 Evidence

| Signal | Value | Source |
|---|---|---|
| GitHub issues labelled `needs reproduction` / `needs repro` | ~22,000 | GitHub search, 2026-10-23 |
| Issues labelled `cannot reproduce` / `can't reproduce` | ~35,000 | GitHub search, 2026-10-23 |
| Vite issues created 2024–25 still labelled `needs reproduction` that were closed as not planned | 111 of 145 (77%) | GitHub search, 2026-10-24¹ |
| 2025 issues still carrying a needs-reproduction label | React Native 49.3%, Expo 23.9%, Nuxt 17%, Astro 10%, Vite 8%, uv 5% | GitHub search, 2026-10-24¹ |
| Next.js issues labelled "please add a complete reproduction" | 838 | GitHub search, 2026-10-23 |
| Astro's triage bot has a dedicated terminal state for environment-specific bugs | `triage: skipped`: "Cannot triage in CI (host-specific, unsupported runtime/version)" | [`withastro/triagebot-action` README](https://github.com/withastro/triagebot-action) |
| Public workflow files using `anthropics/claude-code-action` | ~20,200 | GitHub code search, 2026-10-23 |

¹ Lower bounds with a known bias: maintainers often remove the label once a reproduction arrives, so issues that got one are undercounted and issues that died waiting are over-represented.

Astro's triage bot reduced Astro's open issues from more than 200 to about 30 ([Cloudflare blog, 2026-08-04](https://blog.cloudflare.com/astro-issue-triage/); self-reported). It starts by cloning the reporter's reproduction, so it shares the dead end when none exists.

Example of a bug that only exists on the reporter's machine: [vite#22595](https://github.com/vitejs/vite/issues/22595), "Vite dev first request is very slow when a large ignored .venv directory exists under project root", closed with `needs reproduction`.

### 2.2 Why existing approaches fail

| Approach | Failure |
|---|---|
| Ask for a minimal reproduction | Reporters often cannot or will not build one; environment-specific bugs disappear when extracted. |
| Triage bot in CI (e.g. `triagebot-action`, GitHub Agentic Workflows) | Runs in a clean container; gives up on host-specific bugs. |
| Paste logs back and forth | Slow; each new clue requires another round trip; reporters paste secrets by accident. |
| Screen share or shared terminal (`tmate`, `upterm`) | Requires a synchronous human on both sides; a shared terminal grants the whole machine. |

## 3. Goals and non-goals

**Goals**

1. A reporter goes from a bot's request to a live session in under 60 seconds, with no account and no install beyond `npx`.
2. The reporter can read, in plain language, exactly what the helper can do before anything happens.
3. The helper can act only on exact items the reporter approved. Anything else is refused on the reporter's machine, not by policy in the helper's environment.
4. Maintainers add one workflow and publish one policy file; they manage no Tenuo keys or secrets.
5. A malicious reporter cannot use a session to take over the maintainer's repository, steal its secrets, or impersonate its bot to other reporters.
6. A genuine guestpass request can be told apart from an impostor's by anyone, with checks the impostor cannot pass (§14.1).

**Non-goals (v1)**

- Sandboxing the reporter's own code. Approved commands run the reporter's project; Guestpass does not make running `npm run build` safer than it already is.
- Preventing a helper from keeping what it legitimately read.
- Network isolation on platforms without an unprivileged sandbox (Windows, Linux systems that restrict user namespaces); see §9.4.
- Arbitrary shell access, file writes by the helper, or maintainer-supplied tool code running on the reporter's machine.
- Billing, accounts, or a hosted service beyond the link preview page.
- Private repositories and GitHub Enterprise Server in v0.x. Fetching a private repository's policy needs the reporter's GitHub credentials, and GHES uses a different OIDC issuer; both are later work.
- Reporters other than the issue author in Flow A. Someone else who can reproduce the bug opens their own issue or uses Flow B.

## 4. Users and flows

| Role | Who | Trust |
|---|---|---|
| Sharer | The reporter or person asking for help | Trusts their own machine; does not trust the helper |
| Bot helper | A repository's triage workflow | Identified by GitHub OIDC; reads untrusted content from the sharer |
| Human helper | A person in a help channel, with their own agent | Self-declared identity, approved by the sharer |

### 4.1 Flow A: repository bot (launch flow, v0.1)

1. A reporter opens an issue that cannot be reproduced in CI. A maintainer decides a guestpass session is worth it and applies the `guestpass: requested` label (§10.1). Guestpass is maintainer-initiated by default: the repro requirement is also a deliberate filter for maintainers, so the bot does not offer sessions on every `needs reproduction` issue unless the policy opts in.
2. The bot comments, once, in a fixed format:
   > This looks environment-specific. Instead of building a public reproduction, you can let this repository's triage bot check your setup directly:
   > `npx @tenuo/guestpass@1 share vitejs/vite#19982`
   > You'll see and approve every file and command first. Guestpass never asks for passwords, sign-in, downloads or other commands. [Why this repo uses guestpass](https://github.com/vitejs/vite/blob/main/SUPPORT.md#guestpass)

   As built, the offer also names two lighter options, each optional and pinned like the share command: `guestpass report <owner/repo>#<issue> -- <the command that fails>` (§12.5) and `guestpass local <owner/repo>#<issue>` (§12.6). They are for reporters who would rather nothing connect to their machine; the share command stays the main action. It also says that adding `--preview` to the share command shows the same screen and stops, with nothing connecting (§12.1).

   The comment is short, gives one action and one reason, pins the major version, states what is never asked, and links to the repository's own declaration (§10.8), so a reporter can check the request against something only the maintainers control. It contains no first-person filler.
3. The reporter runs the command in their project. The CLI fetches the repository's published policy (§10.1), runs its selectors against the project, and shows the resulting grant manifest: every file, directory and command the bot could use, by name (§12.1).
4. The reporter removes any items they don't want and presses Enter to approve the rest. The CLI prints a ticket and, if the GitHub CLI is authenticated, offers to post it on the issue (`gh issue comment`); otherwise the reporter pastes it.
5. The workflow triggers on the comment, connects, and proves its identity (§7.1). A verified bot connects without a second prompt, because the reporter already approved this repository's bot and these items in step 4. The reporter's terminal rings and shows a desktop notification.
6. The bot's agent runs its skills. Every call appears live in the reporter's terminal with the item it used. A request for anything not in the manifest is either refused or, if the published policy lists it as askable, shown to the reporter as one exact item to approve (§8.4).
7. The agent drafts a diagnosis. The CLI shows it to the reporter, who posts it as is, removes passages before posting, or declines (§10.7). The reporter cannot add or rewrite text in the bot's comment; anything they want to say goes in their own comment.
8. The posting job verifies the reporter's signed approval and the session receipts, sanitizes the text, posts it, and updates the label.
9. The session ends when the bot disconnects, the TTL expires, or the reporter presses Ctrl-C.

### 4.2 Flow B: human helper (v0.2)

1. The sharer runs `npx @tenuo/guestpass npm run build` in a broken project. The CLI runs the command once, captures the failure, and shows the manifest produced by the guestpass default policy.
2. The CLI prints a link (for example `https://guest.tenuo.ai/s/<id>#<secret>`); the sharer posts it in Discord, Slack, or an issue.
3. A helper opens the link: a page shows the problem, the approved items in plain language, and a one-line connect command for their agent.
4. The helper runs `npx @tenuo/guestpass connect <link>`; the sharer approves the claim (`alice (Claude Code) wants to connect [y/n]`).
5. The helper's agent investigates. It can propose patches; the sharer reviews and applies them, after which the original command reruns.
6. Ctrl-C ends the session. By default the CLI produces a summary formatted for the thread where the link was posted (and for an issue, if one is opened later), using the same remove-passages review as Flow A (§10.7). Help channels work because answers are public; the sharer can decline, but the default ending is a public write-back.

### 4.3 Flow C: forwarding (v0.3)

A helper narrows their pass and hands it to someone else (`guestpass forward --only vite.config.ts,build --for 20m`). The forwarder approves the new claimant. The sharer is notified and sees the chain as a tree; any branch can be cut. The sharer's machine refuses anything wider than the forwarder held.

## 5. Concepts

| Term | Meaning |
|---|---|
| **Pass** | A session on the sharer's machine with a fixed grant manifest and deadline. Backed by a Tenuo warrant chain rooted in a key generated for that session. |
| **Ticket** | What the sharer posts: the sharer's iroh endpoint ID, relay hint, and (Flow B) a claim secret. |
| **Claim** | A helper connecting and proving who they are. Each pass is claimed once; a forwarded pass is a new claim. |
| **Published policy** | The maintainer's public, versioned description of what their bot may ever ask for: a set of selectors in the repository's default branch (§10.1). For Flow B, the guestpass default policy shipped with the binary plays this role. |
| **Selector** | A deterministic recipe in a published policy that proposes exact items, such as "Vite config files at the project root". Selectors never grant anything by themselves (§8.3). |
| **Grant manifest** | The finite list of exact items (file paths, directories, command lines) produced by running the selectors against the sharer's project at share time. The sharer approves the manifest, and the warrant is minted from it (§8.2). |
| **Item** | One entry in the manifest: an exact action on an exact target, with its limits. Items have stable IDs that receipts cite. |
| **Ceiling** | Hard limits compiled into the binary that no policy or sharer setting can exceed (§8.5). |
| **Skill** | A maintainer-defined unit of diagnosis. A skill names the selectors it uses; at runtime it runs under a child warrant covering only those selectors' items. |
| **Step-up** | A request for one exact item that is not in the manifest, approved by keypress. Approval adds that item to the manifest and issues an additional warrant; it never widens an existing one. |
| **Receipt** | A signed record of each decision (allowed, denied, approved, refused) made on the sharer's machine, citing item IDs. |

## 6. Architecture

```
Sharer's machine                                   GitHub Actions runner (Flow A)
┌───────────────────────────────┐                 ┌────────────────────────────────────┐
│ guestpass daemon              │                 │ job: diagnose                       │
│  • session keys (memory only) │   iroh / QUIC   │  guestpass shim                     │
│  • Tenuo authorizer           │◄──────────────►│   • ephemeral keys, OIDC claim      │
│  • tools in path_/proc_jail   │  (direct, or    │   • holds warrant, signs each call  │
│  • redactor                   │   via relay)    │   • per-skill child warrants        │
│  • live view, approvals       │                 │   • stdio MCP server ◄── agent      │
│  • receipt log                │                 │  agent: no local tools, scrubbed env│
└───────────────────────────────┘                 ├────────────────────────────────────┤
                                                  │ job: post (no LLM, issues: write)   │
                                                  │  verify approval + receipts, post   │
                                                  └────────────────────────────────────┘
```

- **One binary.** `guestpass` is the sharer daemon, the helper shim (`guestpass connect`), and the posting verifier (`guestpass post`). Written in Rust, published to npm as a launcher package with per-platform binaries in `optionalDependencies`, so `npx @tenuo/guestpass` needs no toolchain.
- **The sharer's daemon is the only executor.** Nothing runs on the sharer's machine except through it. Ending the daemon ends every pass in the tree; no revocation infrastructure is needed.
- **The helper side is a local stdio MCP server.** Agents see ordinary tools. The shim adds proof of possession to every call and encrypts end to end.
- **The only hosted component** is the link page and preview service for Flow B (§11.3).

## 7. Identity and claims

### 7.1 Bot claims (Flow A): GitHub Actions OIDC

Neither side manages long-lived keys.

**Handshake**

1. The shim generates an ephemeral Ed25519 iroh endpoint key `K_bot` and dials the ticket.
2. The sharer's daemon sends a fresh 128-bit nonce `N` and its endpoint ID `E_sharer` over the authenticated QUIC connection.
3. The shim requests a GitHub OIDC token with audience
   `guestpass:v1:<E_sharer>:<E_bot>:<N>` (base32, no padding).
4. The daemon verifies the token and checks the claims below. It also checks that `E_bot` equals the TLS peer's key on this connection.
5. The daemon admits the claim without a prompt if all of the following hold; otherwise it asks (§7.1.1):
   - the pass has not been claimed before;
   - the claim arrives within the claim window (default 15 minutes after sharing). The pass's TTL starts when the claim is admitted, not at share time;
   - the verified repository and workflow are the ones shown to the sharer when they pressed Enter.
6. The daemon mints the bot's warrant (§8) bound to `K_bot` and sends it.

#### 7.1.1 Claim approval for bots (decision)

**Consent is given once, at share time, and the share prompt says so:** "vitejs/vite's triage bot will connect automatically when it picks up your ticket (within 15 minutes)." A second keypress at connect time adds friction without adding information: the sharer cannot tell a legitimate run of the declared workflow from a compromised run of the same workflow, because both present identical verified claims. Meanwhile a sharer who has switched windows stalls the session until the job times out.

What still requires a keypress, or refuses outright:

| Situation | Behavior |
|---|---|
| A second claim on the same pass (e.g. the workflow was re-run) | Prompt, showing both run IDs |
| A claim after the claim window | Refused; the sharer re-shares |
| Any verification failure | Refused; never downgraded to a prompt |
| `--confirm` flag, or `confirm_bot_claims: true` in the sharer's config | Prompt for every claim |
| Human claims (Flow B) and forwarded claims (Flow C) | Always prompt |

Everything after the connection keeps its own gates: step-ups and online runs require a keypress, and nothing is posted without the sharer's approval. If the sharer is away, the bot can use only the items approved at share time, and the session ends without posting.

The remaining risk is narrow (§14): code running inside the maintainer's job could claim a pass, but only for a run that the sharer's own comment started (§7.1.2). Single-claim passes and the claim window limit it further; a connect-time keypress would not.

**Checks on the sharer's machine**

| Claim | Required | Prevents |
|---|---|---|
| Signature | Valid against GitHub's JWKS (`https://token.actions.githubusercontent.com/.well-known/jwks`), fetched over HTTPS and cached | Forged tokens |
| `iss` | `https://token.actions.githubusercontent.com` | Other identity providers |
| `aud` | Exactly `guestpass:v1:<E_sharer>:<E_bot>:<N>` for this connection | Replay to another sharer or session; relay or MITM substitution |
| `exp`, `iat`, `nbf` | Valid, `iat` within 5 minutes | Stale tokens |
| `repository_id`, `repository_owner_id` | Match the IDs resolved at share time for the repository named in `share <owner/repo>#<issue>` (GitHub API) | A repository renamed, transferred or reused between share and claim (the name the sharer types must already be the repository's current name, §14.1.1) |
| `repository` | Matches that repository's name (display only once IDs match) | — |
| `ref` | The repository's default branch, resolved at share time | Workflows running from pull-request or feature branches |
| `job_workflow_ref` | `<owner/repo>/.github/workflows/<file>@<default branch>`; `<file>` must be declared in the repo's `.github/guestpass.yml` (`workflows:`) | Other workflows in the same repository |
| `event_name` | `issues` or `issue_comment` | Workflows triggered some other way |
| `actor_id` | The sharer's GitHub user ID, recorded at share time (§7.1.2) | Runs started by someone else's comment, including a compromised job triggered by an attacker's issue |

#### 7.1.2 Binding a pass to the sharer's own trigger (decision)

**The pass is bound to runs started by the sharer, verified through the OIDC `actor_id` claim. The issue number stays informational.**

Neither the OIDC token nor the run API names the issue a run is about. The run API exposes `display_title` (the issue title) and `actor` (who triggered it), but titles are not unique. What GitHub does sign is who started the run. In the workflow template a run starts only from a comment by the issue's author, so a legitimate run that picks up the sharer's ticket was started by the sharer. A run started by anyone else, including a compromised job triggered by an attacker's own issue, carries a different `actor_id` and is refused.

**Getting the sharer's GitHub ID at share time:**
- If the GitHub CLI is authenticated, the CLI reads the user ID from `gh api user`. This is the same path used to offer posting the ticket.
- Otherwise the CLI asks for the sharer's GitHub username ("so only runs started by your comment can connect") and resolves the ID through the public users API. The sharer is protecting themselves, so an unverified answer is acceptable here. It does weaken the issue-author check (§14.1.1), which a scammer defeats by telling the sharer which name to type. So the prompt says to stop if anyone said what to type, and the share screen shows the issue as "opened by @name. Not verified", never as opened by the sharer, and suggests `gh auth login`. Requiring `gh` would close this but turn away reporters without it.
- `--any-actor` disables the check, for example when a maintainer will trigger the run manually. It is shown in the manifest header.

**Issue number.** `share vitejs/vite#19982` lets the CLI fetch the issue title and compare it with the run's `display_title` from the run API. A match is shown as "matches issue title"; a mismatch is shown as a warning. Neither blocks the claim.

**Re-runs.** If a maintainer re-runs the workflow, `actor_id` may differ from the sharer's. The claim falls under the second-claim or `--any-actor` rules (§7.1.1) and prompts.

#### 7.1.3 What the workflow runs (decision)

**The sharer's CLI reads the bot's workflow file and says whether the job that connects runs only the guestpass Action. A claim from a workflow that runs anything the sharer was not shown is refused.**

The OIDC claims prove which workflow file ran and at which commit (`job_workflow_sha`), but not what the file does. Any other step in the connecting job, or an environment variable it sets (such as `HTTPS_PROXY`), would see the session too. So before the ticket is posted, the CLI reads each workflow the policy declares at the head of the default branch and checks every job that can request an identity token (`id-token: write` on the job, or inherited from the workflow, including `write-all`). Jobs without that permission cannot claim a pass and never see what is shared, so they are not checked.

In those jobs, each of these is a finding:
- a `run:` step, or any action other than `tenuo-ai/guestpass/actions/triage`;
- the guestpass Action at a ref that is not a guestpass release (a `v<major>.<minor>.<patch>` tag of `tenuo-ai/guestpass`, or that tag's commit);
- inputs the Action does not declare;
- `env:` on the workflow, the job or the step;
- a `container:` or `services:`;
- a reusable workflow (`uses:` on the job);
- a self-hosted runner (`runs-on`).

No job that can claim a pass running the guestpass Action is also a finding.

The share screen shows either "runs only guestpass v0.0.7 (1a2b3c4)" or the findings, with "That code can see what you share. Share only if you trust the maintainers with it." The sharer still decides: a workflow with findings can be shared with, in the open.

At claim time the daemon reads the file again at the token's `job_workflow_sha` and adds a finding if `runner_environment` is not `github-hosted`. A finding that was not shown at share time refuses the claim ("the bot's workflow changed since you shared"). The result is recorded in the session record (§13), and `guestpass verify <comment link>` reads the file again at that commit and compares its SHA-256.

This moves trust from "the maintainers' workflow" to "the released guestpass Action", whose binaries carry build attestations (§13). It does not cover the model provider (§14).

### 7.2 Human claims (Flow B)

- The link carries a 128-bit claim secret in the URL fragment, which browsers do not send to servers.
- `guestpass connect` generates the helper's key, connects to `E_sharer` (verifying the endpoint ID from the link), and presents the claim secret, a self-declared display name, and the client name.
- The sharer approves or denies. On approval the secret is burned; later claims fail.
- v0.4 adds optional sign-in with GitHub so names can be verified.

### 7.3 Key handling

- All keys are generated per session and held in memory. Nothing is written to disk except receipts, which contain public keys only.
- The iroh endpoint key and the Tenuo warrant key are separate keys. Each session's warrant key is bound to its endpoint key by a signature exchanged at claim time. This avoids using one key across two protocols.

## 8. Authorization model

### 8.1 Warrant chain

```
sharer session root (sharer's warrant key)
└─ claimant warrant: the approved manifest items, bound to claimant key, TTL = pass TTL
   ├─ skill warrant: the items of that skill's selectors, shorter TTL   (Flow A, minted by the shim)
   └─ forwarded warrant: a subset of items, bound to new claimant       (Flow C)
```

- Every call carries the chain and a proof-of-possession signature over the tool name, arguments, and a timestamp. The daemon verifies offline with `tenuo-core`'s authorizer, checks that the last warrant is held by the key that claimed the pass (as the record's check does, §13), and refuses a proof whose 30-second window is outside `tenuo-core`'s tolerance. A proof covers the warrant, tool, arguments and window, so the same call made twice within one window carries the same proof and is accepted both times.
- The shim signs a call when it sends it, after the calls ahead of it are answered, so a call that waited behind a long run or a request for an item still carries a fresh proof. It signs only for an item it holds, exactly as granted (§10.4).
- Any warrant wider than its parent is rejected.
- **Step-ups** produce an additional sibling warrant from the session root, bound to the same claimant, covering exactly the approved item.
- The shim keeps a warrant only if it is the one the daemon mints: held by the shim's own key, issued by the session root the ticket's endpoint vouched for, and committing to the manifest the shim was sent (for a step-up, with the new item appended, and granting only that item). Anything else ends the session.
- **Terminal until skill warrants exist.** Skill and forwarded warrants are not built yet, so the daemon mints the claimant and step-up warrants with a delegation depth of 0: `tenuo-core` refuses to mint a child of either, and refuses a chain that holds one. Skill warrants will need the claimant to allow exactly one more level. Records from guestpass 0.1.5 and earlier, whose warrants allowed `tenuo-core`'s default depth, still verify.
- **Wire format:** `tenuo-core`'s native warrant encoding in v0.x. When `tenuo-core` ships the AAT JWS encoding, Guestpass switches to it; that is the point at which Guestpass can say it implements the draft.

### 8.2 The grant manifest (decision)

**The sharer approves a list of exact items, and the warrant enforces that list. Patterns and labels are never what is approved or enforced.**

A policy written as patterns ("config files", `src/**`) is only as precise as its author, and two readers can understand it differently. Guestpass removes that ambiguity by resolving everything before approval:

```
published policy (selectors)  ──run once on the sharer's project──►  grant manifest (exact items)
                                                                        │ sharer removes items, approves
                                                                        ▼
                                                     warrant minted from the approved items
                                                                        │
                                              every call must name an approved item, or it is refused
```

- **Resolution happens on the sharer's machine** at share time, with the sharer's actual files. The output is a finite list, at most 5,000 items. A policy that resolves to more is rejected as too broad.
- **Each item is exact.** Paths are canonical: resolved through symlinks, normalized for case and Unicode, and bound to the file's identity (device and inode) at share time. Commands are exact argument vectors with the binary resolved to its real path and SHA-256, a fixed working directory, environment allowlist, timeout and network mode.
- **Each item states its access kind and limits:** full contents after redaction with a size cap, metadata only, names only, or execute.
- **Closed world.** At runtime nothing is matched against selectors or patterns. A call is allowed only if it names an item in the warrant. Everything else is refused or, for askable items, turned into a step-up (§8.4).
- **The manifest is a document.** It is serialized canonically (JSON Canonicalization Scheme), hashed, and the hash is carried in the warrant and in every receipt. The sharer can export it (`[x]`). In Flow A the bundle carries it to the post job with paths redacted.

**Item identity at runtime.** If a manifest path no longer refers to the same file (it was replaced, or became a symlink), the read is refused and offered to the sharer as a step-up for the new file. The same applies to a `run` item whose binary's SHA-256 no longer matches. Contents may change during the session (for example after the sharer applies a patch); identity may not.

#### 8.2.1 Warrant encoding: item IDs over a committed manifest (decision)

**Warrants constrain item IDs, not paths. The manifest that maps IDs to exact paths and commands is committed by its hash in a signed warrant extension. No new constraint type is needed in `tenuo-core`, and v0.1 keeps the 5,000-item ceiling.**

Why not put paths in the warrant (`OneOf` over canonical paths):
- `tenuo-core` caps a warrant at 64 KB and a chain at 256 KB (`wire.rs`). A modest single-package app already has about 800 entries two levels into `node_modules` (measured on `tenuo-explorer`, average path 52 bytes), about 42 KB as paths. Monorepos have several thousand. Each level of the chain (claimant, skill, forwarded) repeats its list.
- Capping manifests to fit would push maintainers to drop the dependency-inspection selectors that environment bugs most often need.

Why not a new set-membership constraint (Merkle root plus per-call proofs):
- `tenuo-core` validates attenuation when a child is minted by checking the child's values against the parent's. A committed set cannot be checked that way without the full lists, so enforcement would move to call time, intersecting proofs at every level. That changes core semantics and the draft's model, and needs its own design and review.
- Guestpass does not need it. The verifier is the sharer's own daemon, which created the manifest and holds it in memory.

How it works:
1. The daemon numbers items `1..N`, grouped by selector, so each selector's items form a contiguous range.
2. The claimant warrant carries the manifest hash in an extension (`guestpass.manifest` → SHA-256 of the canonical manifest). Extensions are part of the signed payload; `tenuo-core` allows up to 64 keys of up to 8 KB each.
3. Every tool takes an `item` argument. The claimant warrant constrains it with `Range`/`Any` over the approved ranges, or `OneOf` over integers where the manifest holds items that are not approved (5,000 integers encode in well under the 64 KB limit).

**Items the sharer removes are left out of the manifest, not kept and unapproved (decision).** The manifest is built after the share screen, from the items the sharer kept, numbered `1..N` again. A removed item's path or command line would otherwise still reach the bot in the manifest, and a sharer who removes `src/billing/keys.ts` usually does not want its name known either. The share screen numbers items as first resolved; after narrowing, it prints the final list with the numbers the bot and the live call log use.
4. Skill warrants and forwarded warrants narrow the same integer constraint, which `tenuo-core` already validates at mint time.
5. Step-ups append items `N+1, N+2, …` and mint a sibling warrant for exactly that ID, as before.
6. On each call the daemon checks the chain and proof of possession, checks the `item` ID against the constraint, checks that the manifest hash in the chain is the session's, then looks up the item and checks that the call's other arguments (path, argv) equal the item exactly.

Consequences:
- A warrant is no longer self-describing: its meaning depends on the committed manifest. Receipts and the post job's bundle carry the manifest (with paths redacted for the bundle), so third parties can still check that each cited item ID was approved.
- If a future use needs verification by a party that does not hold the manifest, a set-membership constraint in `tenuo-core` becomes worth designing. It is not needed for Guestpass.

### 8.3 Selectors

Selectors are deterministic, side-effect-free functions from the sharer's project to items. Their rules are fixed and documented so that a maintainer can predict the output and `guestpass check` can show it.

| Selector kind | Produces | Rules |
|---|---|---|
| `files` | `read` or `stat` items for each matching file | Patterns in the Guestpass glob subset (§8.3.1). Each selector declares `max_matches`; exceeding it is an error, not a truncation. |
| `dirs` | `list` items | Named directories and a depth (≤ 3). Produces names only. |
| `command` | `run` items | An argv template whose variable positions are finite `one_of` lists. Every combination becomes one item, so the sharer sees each command line. `argv[0]` must satisfy §9.2. An optional `env` map sets variables for the run, from an allowlist of settings that change what a tool prints or whether it reports telemetry, never what runs or what it loads: `CI`, `NODE_ENV`, `TZ`, `LANG`, `LC_ALL`, `FORCE_COLOR`, `NO_COLOR`, `DEBUG_COLORS`, `COLUMNS`, `DO_NOT_TRACK`, `CHECKPOINT_DISABLE`, `NX_DAEMON`, `NX_NO_CLOUD`, `NX_SKIP_NX_CACHE`, `NX_TUI`, `BROWSERSLIST_IGNORE_OLD_DATA`, `NODE_NO_WARNINGS`, and names ending `_TELEMETRY_DISABLED`, `_TELEMETRY_OPTOUT` or `_DISABLE_TELEMETRY`. Variables that load or run code (`NODE_OPTIONS`, `BASH_ENV`, `GIT_SSH_COMMAND`, `PAGER`, `PERL5OPT`, `PYTHONSTARTUP`, `LD_*`, `DYLD_*`, ...) are refused at the policy check and again when the run starts. Lines whose binary is not installed, whose package manager is not the project's, or whose script is missing are left out and named. |
| `env_info` | one item | Fixed content (§8.7). |

Any selector may have a `reason`: one line, at most 160 characters, saying why the bot needs it. The share screen and requests show it quoted, as the maintainers' words; it is never approved, enforced or put in the manifest. Policies with `reason` need guestpass 0.1.3 or later on both sides, since older releases refuse unknown fields. Guestpass 0.1 refuses the fields `links`, `bot_login`, `post_decline_note` and `skills`, which nothing would enforce yet.

#### 8.3.1 Glob dialect (decision)

**Selectors use a small, strict subset of glob syntax, parsed by Guestpass and matched with the `globset` crate under fixed options.**

Why this choice:
- **Globs only run at share time.** Their output is shown to the sharer as exact items, and warrants carry item IDs (§8.2.1), so a surprising match is visible before approval rather than enforced silently. The dialect still has to be predictable for maintainers, because `guestpass check` snapshots are how they review it.
- **One implementation everywhere.** The same binary resolves selectors on the sharer's machine and in `guestpass check`, so maintainers and sharers cannot see different results.
- **`globset`** (used by ripgrep; 0.4.20, updated 2026-08) supports the needed features and lets `*` stop at `/` (`literal_separator`). The `glob` crate, used by `tenuo-core`'s `Pattern`, lets `*` cross `/` by default, which is the known `Pattern` bug and the wrong default here. `wax` is stricter but far less used. Gitignore syntax is designed for exclusion, with negation and directory-relative anchoring, which an allowlist should not inherit.

**The subset.** A pattern is a `/`-separated path relative to the project root and must match the whole canonical path.

| Syntax | Meaning |
|---|---|
| `name` | That literal path component |
| `*` | Any characters within one component, not `/` |
| `?` | One character, not `/` |
| `**` | Zero or more whole directories; allowed only as an entire component (`a/**/b`, `**/x`, `a/**`) |
| `{a,b,c}` | One of the listed alternatives; not nested, no empty alternatives, no `/` or `**` inside |

Rejected with an error: character classes (`[...]`), negation (`!`), backslash escapes, absolute paths, `..`, a leading `./`, and empty components. A file whose name contains glob metacharacters is selected with a `literal:` entry instead of a pattern.

**Matching rules:**
- Paths are matched after canonicalization: Unicode NFC, `/` separators on every platform, case-sensitive comparison even on case-insensitive file systems.
- A component starting with `.` is matched only by a pattern component that starts with a literal `.`. The walker does not descend into dot-directories unless a pattern names them. `globset` matches dotfiles by default, so Guestpass enforces this during the walk.
- The walker does not follow directory symlinks while matching. Matched paths are then canonicalized, and any that resolve outside the project root are dropped by the ceiling. `stat` items still report symlink targets.
- `.gitignore` does not affect selection (dependency directories are usually ignored but often needed). A `.guestpassignore` that the sharer controls is planned, not built.
- Walks are bounded: depth ≤ 16 and ≤ 200,000 directory entries visited per share; exceeding either is an error naming the selector.

**Conformance.** The Guestpass repository publishes a table of pattern, path and expected result for the edge cases above (`**` at the start and end, dotfiles, symlinks, case, Unicode, metacharacters in names). The test suite runs it on every platform, and the documentation links to it.

After selection, the ceiling (§8.5) removes anything on the always-deny list or outside the project root. Removed matches are reported to the sharer by name ("found here and never shared: `.env.local`").

### 8.4 Outside the manifest: deny or ask

The published policy assigns every selector to a tier, and declares what happens to requests that match no selector at all:

| Request | Outcome |
|---|---|
| Names an approved manifest item | Allowed |
| Matches a selector in the policy's `ask` tier, or one in its `grant` tier for an item the share screen did not offer (a file created or replaced since) | The daemon resolves it to one exact item, applies the ceiling, and asks the sharer with the effect spelled out: "read `packages/ui/src/index.ts` (3.2 KB, full contents, redacted)? It's in vitejs/vite's published policy." For a JSON, YAML or `key=value` file, the effect also names its keys (at most 12, then a count) and marks each value that redaction takes out, and each it sends as written that looks like an identifier, without showing any value: "read `deploy/settings.json` (131 bytes, full contents, redacted; keys: apiKey (redacted), inviteCode (sent as written; looks like an identifier), moduleFormat)". For commands, the prompt highlights the part that differs from the closest approved item. The bot's stated reason is shown as the bot's words, not as Guestpass's. Approval adds that item. |
| Matches no selector, policy says `outside: deny` (the default) | Refused without a prompt; the sharer's terminal says why ("outside vitejs/vite's published policy") |
| Matches no selector, policy says `outside: ask` | Asked, with a warning: "This is not in vitejs/vite's published policy." |
| Hits the ceiling (deny list, outside the root, session limits) | Refused; never promptable |

A request names one exact thing (a path to read or stat, a directory and depth to list, or an argv to run) and carries the bot's reason, which the prompt shows as the bot's words after removing control characters. A request whose reason does what guestpass never asks of anyone is refused without asking the sharer: a reason that speaks as guestpass or claims guestpass verified something, asks anyone to grant access, asks for secrets or private files (`.env`, `.npmrc`, tokens, passwords, keys), asks the reader to pipe a download into a shell, install globally or use `sudo`, asks them to sign in, or pressures them (mandatory, pre-approved, declining closes the issue). Items the sharer removed on the share screen cannot be requested back. A request for an item already in the manifest is answered with its ID.

Every refusal, asked or not, tells the bot the same thing: the item was not added, because it is not something this session can share or the sharer declined it. The reason stays in the sharer's terminal, so the bot cannot use refusals to learn which files exist or which ones the sharer guards. After 10 refusals made without asking the sharer, further requests are refused without a line in the terminal, so a bot cannot flood it. An approved item is appended to the manifest and granted by a single-item warrant for exactly that ID; the claimant warrant does not change.

Flow B uses the guestpass default policy with `outside: ask`, because human-helped sessions are exploratory and the sharer is present. Flow A defaults to `outside: deny`: the maintainer's published policy is the bot's outer boundary, and the reporter can only narrow it.

### 8.5 Ceiling

Fixed in the binary; no published policy or sharer setting can exceed it:
- Paths must resolve inside the project root after symlink resolution.
- The always-deny list: `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `id_*`, `.npmrc`, `.pypirc`, `.netrc`, `.git/config`, `.git/credentials`, `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.docker/config.json`, `.vercel`, `.wrangler`, `pip.conf`, `~/.config/pip`, `~/.cache/huggingface/token`, `~/.cargo/credentials.toml`, `~/.local/share/uv/credentials`, `~/.kaggle/kaggle.json`, `~/.condarc`, `.guestpass/` (Guestpass's own receipts and saved diagnoses), and the other secret file names guestpass recognizes (`.envrc`, `*.env`, `.dev.vars`, `secrets.{toml,json,yml,yaml}`, `*.tfvars`, `credentials*.json` and the rest of `is_secret_name`). A secret kept under a name guestpass does not recognize is not denied; its value is still redacted if guestpass found it in a recognized file or the environment. Reads, stats and listings check the list in any letter case (`.ENV`, `.GIT/config`) and against the names as their directories list them, since a file system that folds case opens `.env` for `.ENV`.
- Pass TTL ≤ 30 minutes; run timeout ≤ 120 seconds; read size ≤ 256 KB per item; manifest ≤ 5,000 items.
- Per session: ≤ 500 calls, ≤ 10 runs, ≤ 32 MB of data returned.
- Step-up prompts: ≤ 5 per session by default (policies may set up to 8; 20 is an absolute backstop no setting can exceed). After 3 consecutive denials the daemon stops asking: remaining requests outside the manifest are refused and the session continues with the approved items only. Human detection of dangerous requests falls sharply as prompts accumulate (Anthropic-reported: about 17% early, about 5% after 50).
- Exceeding a limit ends the session, or stops prompting, with a message naming the limit.
- `network: online` runs only through a step-up, never as a pre-approved item.
- Unknown fields in a policy fail closed.

The sharer can always narrow: remove items by number or range, or whole selectors by name, on the share screen before the ticket is shown, or pass `--without <selector>`. The sharer can never widen beyond the published policy except by approving individual step-ups.

**The sharer's never-share list.** A sharer can also narrow every share at once, with paths they never share with any repository, in `~/.config/guestpass/never-share` (under `$XDG_CONFIG_HOME` when it is set). One pattern per line, relative to the project, as in `.gitignore`: a pattern without a `/` matches that name at any depth, one with a `/` matches from the project's root, `*` stays within a folder, `**` crosses folders, and a pattern naming a folder covers what is in it. Matching ignores case. `#` starts a comment. It is applied before anything is granted, like the policy's own narrowing:
- Items that read, stat or list a covered path start removed on the share screen, marked as the list's, and cannot be restored there. Since they are not in the manifest, no warrant names them.
- A request for a covered path, by the path asked for or where it leads on disk, is refused without asking the sharer, before the policy is consulted. The bot is told that the sharer's own list covers it, never the patterns.
- Reading, statting or listing a covered path, by any spelling or through a link, fails as a call, and listings leave covered names out (counted with the hidden secret names).
- Commands cannot read covered paths where the sandbox hides project secrets (Seatbelt, and Linux with namespaces). Before each run, guestpass finds what the list covers in the project the way it finds secret files, through linked folders and with the same limits. Seatbelt then denies those paths and their real locations, and the Linux launcher covers them with empty mounts. Where project secrets are not hidden (seccomp only), the share screen says commands can still read covered paths, so the sharer can remove those commands.
- A pattern that cannot be read (`..`, an empty path, a bad glob) stops guestpass: a rule meant to keep something out is never skipped.

The list is read once when guestpass starts, and applies to `share`, `local` and `report` alike. A sharing session's dashboard shows the list and can add one pattern at a time to it: the whole list is checked with the new pattern and then replaced in one step, and the session applies it from the next call. The dashboard never removes a pattern, and refuses one that starts with `!`. A covered file created during a run, in a folder that is not itself covered, is visible to that run's later commands.

### 8.6 The guestpass default policy (Flow B)

Human-helped sessions have no maintainer policy, so the binary ships a versioned default policy per stack, documented on the website and shown by `guestpass policy show`. For Node projects in v0.2:

| Selector | Tier | Produces |
|---|---|---|
| `wrapped-command` | grant | The command the sharer wrapped (`npx @tenuo/guestpass npm run build` → `npm run build`), offline |
| `config` | grant | `package.json`, the lockfile, `tsconfig*.json`, and framework config files at the root and in workspace packages |
| `layout` | grant | Directory listings of the root and workspace packages, depth 2 |
| `env` | grant | `env_info` |
| `scripts` | ask | `npm run <script>` for each script in `package.json`, offline, excluding names in §9.2's publish/deploy list |
| `project-files` | ask | Any file in the project, one at a time |
| `dependency-links` | ask | `stat` on entries under `node_modules`, one at a time |

`outside: ask`. The sharer can switch the default to `outside: deny` with `--strict`.

### 8.7 Tools

The tools are fixed and implemented in the binary. Every call names an item by ID (§8.2.1) and repeats its target, which must match the item exactly.

| Tool | Item kind | What the item grants |
|---|---|---|
| `env_info` | `env_info` | OS, arch, runtime and package-manager versions, lockfile type. Versions are read from the files of each installation; no program is run, and a runtime whose files state no version is left out. No environment variables. |
| `list_dir` | `list` | Names (not contents) of entries in one directory, to the item's depth, excluding ceiling matches. |
| `read_file` | `read` | The contents of one file, after redaction (§9.3), up to the item's size limit. |
| `stat` | `stat` | Type, size and symlink target of one path. The home directory is shown as `~`; targets outside the project are shown but not readable. |
| `run` | `run` | One exact command line, in the sandbox (§9.4), with the item's timeout and network mode. |
| `get_output` | (created by `run`) | The captured, redacted output of a run started by the same claimant. |
| `propose_patch` | (Flow B only) | Stores a diff for the sharer; never applied by the helper. |
| `request_item` | — | Asks for an item not in the manifest; handled by §8.4. |

## 9. Enforcement on the sharer's machine

### 9.1 Files

`path_jail` opens the project root once and resolves every path through it, refusing traversal and symlink escapes. The deny list is checked on the resolved path. Reads are capped in size.

### 9.2 Commands

- `run` goes through `proc_jail`. Arguments are passed as an array, never through a shell.
- `argv[0]` must be one of:
  - the package manager the project uses (`npm`, `pnpm`, `yarn`, `bun`), with a `run <script>` subcommand naming a script that exists in `package.json`;
  - the same package manager with a read-only inspection subcommand: `npm ls|list|explain|why`, `pnpm ls|list|why`, `yarn why|list|info`, `bun pm`, or `--version`. Live replays of real issues showed the dependency tree is the evidence environment bugs most often need;
  - a binary under the project's `node_modules/.bin/` (`npx` is not allowed, because it can download and execute packages);
  - for Python projects (planned): a binary under the project's virtual environment (`.venv/bin/`, or the environment `uv`/Poetry reports), or `uv run --frozen --offline <binary>` where `<binary>` is in that environment. `python -c`, `pip install`, `uv add`, `uv sync` without `--offline`, and `uvx`/`pipx run` are not allowed.
- Commands stay in the project. No argument may name a path outside it: a `..` component, or an absolute or `~` path, alone or as an option's value (`--prefix=../other`, `--require=/tmp/x.js`, `file:../pkg`), after `--` too. A package manager's own options can point it at another directory or load code from one, so `run <script>` takes nothing between the script and `--` (arguments for the script go after it), and an inspection takes only `--all`, `--json`, `--long`, `--parseable`, `--prod`, `--production`, `--dev`, `--recursive`, their short forms and `--depth=N`.
- Scripts named or containing `deploy`, `publish`, `release`, `push`, or `upload` are never offered by default and always require a step-up with a warning.
- The environment is reduced to an allowlist (`PATH`, `HOME`, `LANG`, `TERM`, `NODE_ENV`, `CI` and variables starting with `npm_config_` that are not credentials). Everything else is removed. The item's own `env` (§8.3) is added, and every run gets fixed variables so it changes nothing it was not asked to and ends when its command does: `COREPACK_ENABLE_AUTO_PIN=0` (otherwise Corepack writes `packageManager` into the sharer's `package.json`, even for `pnpm --version`) and `NX_DAEMON=false`.
- Commands must finish and must not need a daemon: the sandbox blocks a daemon from writing its state, which fails the command for the wrong reason, and a daemon would outlive the run. A policy is rejected if it offers watch mode (`--watch`, `-w`), `jest` without `--no-watchman`, `vitest` without `run`, or `turbo` without `--no-daemon`. A `run <script>` whose script would start one of these is flagged at share time.
- Each run has a timeout and an output cap. When it ends, or is stopped by either or at session end, every process it started ends with it, one that left its process group (`setsid`) included.
- `proc_jail` provides the argv, binary and resource checks. OS-level isolation (§9.4) is a separate layer, `guestpass::sandbox`, applied to the spawned process tree.

### 9.3 Redaction

Output and file contents are scrubbed before they leave the machine, in this order:

1. **The sharer's own values.** Before the share screen, the CLI reads the secret values this machine keeps: the project's `.env*` files (templates such as `.env.example` count only values shaped like keys), npm and Yarn auth settings, `~/.netrc`, git's credential store and the project's `.git/config`, secret-named or key-shaped environment variables, and the GitHub CLI's token. Values that are short, common words, numbers, paths, plain names (`APP_NAME=acme-portal`) or public by convention (`VITE_*`, `NEXT_PUBLIC_*`) are left out, since they would blank ordinary text. Each value is matched as written, in base64 at any offset, URL-encoded and JSON-escaped, and replaced wherever it appears, including at the end of output that was cut off. A file name, link target or version string that contains a credential is withheld rather than redacted. Errors sent to the bot are scrubbed the same way. The values are never shown, sent, logged or recorded; the type that holds them cannot be serialized or cloned.
2. **Provider formats.** About 400 key formats from Betterleaks (MIT, vendored and pinned with a SHA-256 in `crates/guestpass-tools/rules/`), each run only when one of its keywords appears, plus guestpass's own rules for GitHub, npm, AWS, GCP, Stripe, OpenAI, Anthropic, Slack, JWTs and private-key blocks.
3. **Shapes.** `Authorization` headers, URL credentials, secret-named settings and high-entropy strings above a threshold.

Pattern redaction reads only what is sent, with an 8 KiB margin on each side, so a secret that reaches into the sent part is matched whole (if earlier replacements eat into that margin, it reads the whole output). Each output's `redactions` counts what was replaced in what was read for sending, which can include matches in a part that was then cut.

**Before approval.** The share screen counts the values found and their sources (never the values), and lists each offered file that would lose something to redaction, with the sources of the values in it and how many strings look like keys. A request for one more file says the same. If the bot's diagnosis contains one of the sharer's values (which it could only have guessed), the review says so and advises declining: removing only that passage would tell the bot which guess was right. Posting it anyway takes typing `post`.

Not caught: values shorter than the minimum, and values printed hashed, masked, partly, in another case or wrapped across lines.

Redaction is a second line of defense, not a guarantee. The documentation says so, and no UI or receipt claims "0 secrets exposed".

### 9.4 Sandbox for `run`

**Decision.** Every `run` is **offline by default**: no outbound network except loopback, and no reads of the always-deny paths, enforced by the OS where an unprivileged sandbox exists. A run with network access is a separate, explicit step-up. Where the sandbox is unavailable, Guestpass says so on every run and requires a keypress for each one.

**Why isolate, given that the sharer's own code is running.** The helper chooses which commands run, with which arguments, and when. Argument constraints are hard to make complete for real tools (`vite`, `next`, test runners have many flags and config hooks). The sandbox is the backstop that makes "a helper-chosen command cannot send data off the machine or read `~/.ssh`" true without enumerating every flag. It also makes offline runs safe enough to approve without a prompt, which is what keeps sessions from turning into prompt fatigue.

**Why loopback stays open.** Dev servers, HMR probes and many test suites bind and connect to `localhost`. Blocking all sockets would break exactly the commands needed to reproduce bugs.

**Loopback is for what the run starts.** In a Linux network namespace the machine's other services are not there. On macOS loopback is shared with the rest of the machine, so a run cannot connect to a TCP port where something was already listening when it began, or send to a UDP port something already held: a local proxy, a database, the owner's dashboard. The ports are read from the system's table before each run; if that fails, the run gets no IP connection at all. A service that starts while a run is in progress is reachable from that run. A run uses Unix sockets only in its own temporary folder.

**Writes.** A run writes in the project, in its own temporary folder, in the system's temporary folders and in package caches. These stay read-only:

- Project entries that act later without the owner choosing to run the project's code: `.git`, `.envrc`, `mise.toml`, editor settings (`.vscode`, `.idea`, `.zed`), what coding agents take from a project (`.claude`, `.cursor`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md` and the like), `.devcontainer`, hook settings (`.husky`, `.pre-commit-config.yaml`, `lefthook.yml`) and pipelines (`.github`, `.gitlab-ci.yml`, `.circleci`). The list is `PROJECT_READ_ONLY`. Where the mechanism is a read-only mount, it covers the entries that exist; one that a run creates is removed afterwards and the run is reported as failed. A run stopped before it ends, because its guestpass ended or the host is closing, has what it created removed as well. What a link at or inside an entry leads to is read-only as well, and inside the project the folders on the way to it cannot be moved or removed. A project gets no commands run, and the refusal names the file, where such a link leads nowhere, where it passes through another link in the project, where it leads to or through a place runs write outside the project (a temporary folder or a package cache), or where one of these files has a second name outside them (a hard link). An entry that is itself a link is put back if a run replaced it. The entries are protected at the top of the project: a file of the same name deeper down, such as a dependency's `AGENTS.md` under `node_modules` or a copy in build output, stays writable, because installs and builds write those.
- Programs kept in a cache, which the owner runs later: package managers fetched by Corepack, browsers fetched by Playwright, Puppeteer and Cypress, pre-commit's hook environments, Homebrew's downloads. The folders between a cache and such a program cannot be moved or removed. `~/.yarn/bin` is on many `PATH`s and is read-only too; Yarn's cache folder beside it (`~/.yarn/berry`) stays writable. On Linux this covers the folders that exist when the run starts.
- guestpass itself, wherever npm keeps it.

**Folders that hold secrets stay where they are.** Secret files are hidden by name and path, so a run that moved the folder above one to a temporary folder could read it there, in the same run on macOS or in a later one on Linux. A folder above what is hidden therefore cannot be moved or removed by a run wherever a run could otherwise move it, which is where its own parent is somewhere a run writes: the project, the temporary folders, the caches. What is in it stays as writable as before. This follows what is hidden to where it really is: a secret's name that is a link, a linked folder that leads outside the project, and a project that is itself in a temporary folder, which is kept whole. It covers project secrets, the never-share list, the listed home credentials, and on Linux every secret found in the runtimes and caches. Left out: secret names a scan finds inside dependency folders (`node_modules`, `target`, `.venv`), which package managers move and which hold what was published (what the owner listed there is covered), and on macOS secret names inside a cache other than the listed credentials, since caches are not searched there. On Linux such a folder is a mount of its own, so a rename or a hard link between it and the rest of the project is refused as one across file systems. The launcher enters its working directory again after it has made its mounts, so a command that runs in a subfolder meets the same covers by relative paths.

The project's own build files (`package.json`, a `Makefile`, `.cargo/config.toml`) stay writable: a build writes them, and they run only when the owner runs the project. The system's temporary folders are shared with other programs, and a run can list them and write there. Its `TMPDIR` is a folder of its own.

| Platform | Mechanism | Network | Secret paths | Status |
|---|---|---|---|---|
| macOS | Seatbelt profile applied at spawn (`sandbox_init` / `sandbox-exec`) | Deny `network-outbound` except to `localhost` ports nothing was listening on when the run began; allow loopback bind | Deny reading the home directory except the project, language runtimes and package caches (paths still resolve); deny `file-read*` on the always-deny list, including home-directory credentials | v0.1 |
| Linux, user namespaces available | New user + network namespace for the run: only a loopback interface exists | No route off the machine; loopback works | Landlock read allowlist (project, runtimes, package caches, `/usr`, `/tmp`) where the kernel supports it; deny-list checks otherwise. Inside the runtimes and caches, as in the project, a file or folder with a secret's name is covered by an empty mount; one of those folders with more than a million entries is not searched and appears empty to the run | v0.1 |
| Linux, user namespaces restricted (e.g. Ubuntu 24.04+ AppArmor default) | seccomp filter denying `socket(AF_INET/AF_INET6)` and `io_uring` setup | **All** IP networking blocked, including loopback; commands needing localhost fail with a clear message | As above | v0.1 |
| Windows | None yet (AppContainer investigation in §16) | Not isolated | Deny-list checks on arguments only | Every run is a step-up labelled "network not isolated" |
| Any platform, sandbox setup fails | — | — | — | The run is refused. It never falls back to an unsandboxed run without a fresh, labelled step-up. |

**Package-manager settings.** `.npmrc` and `~/.npmrc` stay on the always-deny list, but their other settings (`proxy`, `noproxy`, `registry`, `node-linker`, `legacy-peer-deps`, ...) decide how npm and pnpm behave, so a run that cannot see them can pass where the sharer's command fails. Each run therefore gets a copy of the user and project settings, merged with the project's winning, in its private directory. The copy drops every `//registry`-scoped line, every setting whose name suggests a credential (`auth`, `token`, `password`, `username`, `email`, `cert`, `key`), and credentials inside URLs. npm and pnpm find it through `npm_config_userconfig`. Only they read it: other processes see no new variables, so a plain `node` command behaves as on the sharer's machine.

**Online runs.** A step-up can request `network: online` (for example to reproduce a bug that involves fetching a remote schema). The prompt says "This command will have network access" and names the command. Online runs keep the secret-path rules where the platform supports them.

**Prior art.** OpenAI's Codex CLI and Anthropic's sandbox runtime for Claude Code use Seatbelt on macOS and namespace- or seccomp-based sandboxes on Linux for the same purpose. Their open-source implementations are the reference for `guestpass::sandbox`; check their current mechanisms before implementation, since both have changed over time.

**Testing.** A conformance suite runs on every supported platform in CI: outbound TCP and UDP (including DNS) blocked, loopback bind/connect allowed (or blocked with the documented message under seccomp), a service that was already listening out of reach, read-only entries not writable, deny-list reads blocked, child and grandchild processes inherit the sandbox, sandbox failure refuses the run.

### 9.5 Known limits

- Approved commands run the sharer's code with the sharer's privileges, inside the sandbox above where available.
- Files the command writes (build output, caches) stay on the sharer's machine; the helper can read them only through `read_file` and its deny list.
- On Windows and on Linux systems without user namespaces, isolation is weaker, and the UI says so on every run.
- A helper can retain anything it was allowed to read.

## 10. Maintainer configuration

### 10.1 Published policy: `.github/guestpass.yml`

Maintainers publish, in advance and in public, everything their bot may ever ask for. The file lives on the default branch, changes through normal pull requests, and is the bot's outer boundary.

```yaml
version: 1
display_name: Vite triage bot
workflows: [guestpass-triage.yml]   # only these may claim passes (§7.1)
ttl_seconds: 600
outside: deny                       # requests matching no selector: deny (default) | ask
model_provider: Anthropic           # shown to reporters: where approved content is sent for analysis
labels:
  eligible: ["guestpass: requested"]   # applied by a maintainer; mirror in the workflow's if:
  offer_on: []                         # opt-in: labels on which the bot offers a session unprompted
  on_reproduced: "guestpass: evidence posted"
  on_not_reproduced: "guestpass: not reproduced"   # issue stays open for a human
support_doc: SUPPORT.md#guestpass    # the repository's own declaration, linked from every bot comment

selectors:
  vite-config:
    tier: grant
    files: ["vite.config.{ts,js,mjs,cjs}", "package.json", "tsconfig*.json", "pnpm-workspace.yaml"]
    access: read
    max_matches: 10
  pnpm-links:
    tier: grant
    files: ["node_modules/.pnpm/*/node_modules/*"]
    access: stat
    max_matches: 2000
  layout:
    tier: grant
    dirs: [".", "packages"]
    depth: 2
  package-sources:
    tier: ask                       # requested one file at a time, each approved by the reporter
    files: ["packages/*/src/**/*.{ts,tsx,js,mjs}"]
    access: read
    max_matches: 5000
  vite-debug:
    tier: ask
    command: ["node_modules/.bin/vite", "--debug", { one_of: ["hmr", "deps", "transform"] }]
    timeout_s: 10
    network: offline

```

**What publishing gives each side:**
- **Reporters** see where their prompt came from: the policy's commit and when it last changed. If it changed in the last 7 days, the prompt says so and `[c]` shows the diff.
- **Maintainers and the community** can review the bot's reach like any other code. A policy change is a visible pull request, and `guestpass check` (§10.8) shows its effect on sample projects.
- **Everyone** gets one reference. The share prompt, live view, receipts and posted comment cite the same selector IDs and item IDs.

The sharer's CLI fetches this file and the skills from the default branch at share time, records the commit SHA, and shows it in the manifest header.

#### 10.1.1 Skill provenance (decision)

**The manifest the sharer approved, from the policy at commit `S`, is authoritative. The bot's commit does not have to match it.**

- **A mismatch cannot widen access.** The sharer's daemon mints the pass from the manifest it resolved from commit `S`, and evaluates `ask`-tier requests against the policy at `S`. The shim's per-skill warrants are narrowings of that pass, so skills at the bot's commit (`W`) can only use what `S` allowed. Calls outside it are refused and recorded like any other.
- **Requiring `W = S` would fail for ordinary reasons.** Active repositories merge to the default branch many times a day; any merge between sharing and claiming would break the session. It would not stop the case it seems to address: someone who can change the default branch can do so before the reporter shares.
- **What the sharer gets instead.** At claim time the shim sends the hash of its skills manifest and `job_workflow_sha`. If they differ from `S`, the live view shows one line: "The bot is running skills from a newer commit (`3f9c2e1` → `8a01d4b`); your approved items still apply." Both SHAs go into the receipts and the session details in the posted comment.
- **Skill names in the live view come from the bot** and are labels, not guarantees. The guarantee is the manifest enforced on the sharer's machine.

### 10.2 Skills

Skills use the same `SKILL.md` layout as `triagebot-action` and other agent-skill conventions. A skill grants nothing; it names the selectors it uses, and the shim gives it a child warrant covering only those selectors' items.

```markdown
---
name: vite-config-and-deps
description: Inspect Vite config, plugins and dependency resolution.
guestpass:
  uses: [vite-config, pnpm-links, layout, package-sources, vite-debug]
  ttl_seconds: 300
---

1. Read the Vite config and package.json to list plugins, aliases and resolve options.
2. Check the resolved targets of workspace packages under node_modules/.pnpm.
3. If a workspace source file matters, request it by path (it will be shown to the reporter).
4. If that is inconclusive, request `vite --debug hmr` for at most 10 seconds.
```

A skill that names a selector not in the published policy fails `guestpass check`, and at runtime its requests fall under `outside`.

### 10.3 Workflow template

The workflow `guestpass init` writes is the reference (`init::workflow`); the sketch below shows its shape, but the generated file differs in detail: the Action is `tenuo-ai/guestpass/actions/triage` pinned to a release, and the job that claims a pass runs only that Action (no checkout), which the reporter's CLI checks (§7.1.3).

```yaml
# .github/workflows/guestpass-triage.yml
name: Guestpass triage
on:
  issue_comment:
    types: [created]
  issues:
    types: [labeled]     # the offer (§4.1 step 2)

permissions: {}

concurrency:
  group: guestpass-${{ github.event.issue.number }}
  cancel-in-progress: false

jobs:
  # Tells the issue's author, once, what to run. Posts a fixed text.
  offer:
    if: >
      github.event_name == 'issues' &&
      github.event.label.name == 'guestpass: requested'
    runs-on: ubuntu-latest
    permissions:
      issues: write
      contents: read     # reads .github/guestpass.yml
    steps:
      - uses: tenuo-ai/guestpass-triage@v1
        with:
          mode: offer

  diagnose:
    if: >
      github.event_name == 'issue_comment' &&
      github.event.comment.user.login == github.event.issue.user.login &&
      contains(github.event.comment.body, 'gp1.') &&
      contains(github.event.issue.labels.*.name, 'guestpass: requested')
    # keep in sync with labels.eligible (and labels.offer_on, if used) in .github/guestpass.yml
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      id-token: write    # identity proof to the sharer
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - id: gp
        uses: tenuo-ai/guestpass-triage@v1
        with:
          mode: diagnose
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}

  post:
    needs: diagnose
    # Also after a failed diagnose job, to say on the issue why there is no
    # diagnosis (from a fixed list of reasons, never the job's own text).
    if: always() && (needs.diagnose.result == 'success' || needs.diagnose.result == 'failure')
    runs-on: ubuntu-latest
    permissions:
      issues: write      # posting only; no LLM runs in this job
      contents: read     # reads the policy's label settings, private repositories too
    steps:
      - uses: tenuo-ai/guestpass-triage@v1
        with:
          mode: post          # downloads the run's guestpass-bundle artifact
```

### 10.4 The diagnose job

- **Shim:** claims the pass (§7.1), mints one child warrant per skill (not built yet; the pass's warrants are terminal until then, §8.1), and serves the tools to the agent over stdio MCP. While a skill runs, the shim attaches only that skill's warrant. It signs a call only if the call names an item the pass grants, with that item's tool and exactly its path or argv, and the ceiling (§8.5) allows the item's path, or a command's program and working directory, whatever the reporter's manifest lists. Anything else is refused by the shim and never reaches the reporter's machine, so a prompt-injected agent cannot get the bot's signature on a path or command of its choosing.
- **Agent:** runs with **no local tools**: no shell, file, or network tools. Its only tools are the shim's. Its process gets a scrubbed environment: no `GITHUB_TOKEN`, no `ACTIONS_ID_TOKEN_REQUEST_*`, no `ACTIONS_RUNTIME_TOKEN`, no cache variables.
- **Prompt:** the issue's title and body, each cut to 8,000 characters, sit between two fence lines carrying a random value new for each session, and the prompt says that everything between them is the issue author's text: a line inside that claims to end the issue or to come from guestpass, the maintainers or the system is part of the issue. The issue cannot close a fence it cannot see, and nothing in it is filled in as a placeholder. Tool results are data in the same way. This makes the model's job easier, not the boundary: what the agent can do is the shim's and the ceiling's to decide.
- **Model access:** the shim runs a model proxy that adds the API key; the agent gets only a base URL and a token that works only there. The proxy passes model requests only (`POST /v1/messages`, `/v1/messages/count_tokens`), up to a per-session limit and a few at a time, and never logs their contents or the reasons it refuses them. Because the provider can be asked to reach out on the agent's behalf, the proxy passes only the headers and beta features the pinned agent uses and only known request fields, and refuses MCP server definitions, server tools (web fetch, web search, code execution), URL or file sources and server-tool blocks anywhere in the body.
- **Isolation:** the agent is the pinned native binary, checked against its package's integrity, with no install scripts run. It runs as its own unprivileged user with `no_new_privs`, in its own network, mount, IPC and process namespaces, under a seccomp filter that blocks new user namespaces, tracing, io_uring, keyrings, BPF and perf events. Its stderr is counted and dropped, never written to the job log. Its network has only loopback, where one port is relayed to the proxy's Unix socket; the proxy serves only that user. `/run` and `/home` are empty tmpfs mounts, hiding the system bus, the DNS resolver's sockets, the Docker socket and the runner's files. So the agent cannot read the shim's environment or memory (the key, the identity token, the Actions runtime tokens), and the only place it can send what it reads is the model provider, through the proxy. Before the pass is claimed, a probe isolated the same way checks each property from inside; any failure stops the job before it connects to the reporter.
- **Output:** the `guestpass-bundle` artifact, with 1-day retention, read by the post job. It contains the final diagnosis (with removed passages already replaced, §10.7), the sharer's signed approval, the key-binding signature (§7.3), the receipts with arguments redacted, and the manifest with paths redacted. It never contains file contents, command output or removed passages, because artifacts of public repositories can be downloaded by others.
- **Logs:** the job log contains status lines only. The shim, the proxy and the agent runner never write tool results, model messages or file contents to the log, including when step debug logging is enabled.

### 10.5 The post job

A deterministic step with no LLM. If the diagnose job ended without a bundle, it posts one note chosen from a fixed list by the status code the diagnose job wrote (no ticket, sharer unreachable, refused, agent failed, model key refused, model provider unavailable, not reviewed, review incomplete; the two model notes say the problem is on the repository's side). It posts a diagnosis only once per approval (a hidden marker in its comment names the approval) and only if:
1. The approval is signed by the sharer's session warrant key, and the bundle's key-binding signature ties that key to the endpoint ID in the ticket comment written by the issue author (§7.3).
2. The approval covers the commitment to the original diagnosis, and the final text is consistent with it: every kept passage hashes to its committed value, and every removed passage is replaced by `[removed by reporter]` (§10.7).
3. The diagnosis follows the comment format: **Outcome** (`reproduced` | `not reproduced` | `inconclusive`), **Likely cause** (or "Not diagnosed" and what would settle it), **Confidence** (high, medium or low, with why), **Evidence** (what was observed, each item naming the file or command used; the reporter's machine checks each against the session's real outputs, §10.7), **Disposition** (one sentence for maintainers), **Next step** (untried), **Still uncertain**, then **Environment**. Anything the agent writes after the Environment paragraph is cut before the review, as is anything before **Outcome**. The agent's rules keep observation, inference and suggestion apart, never overstate confidence, never blame the reporter, report refused or failed calls, and prefer an honest inconclusive result to a guess.
4. Every remaining evidence item references a receipt with an `allowed` decision.
5. After sanitization: no `@` mentions, no HTML or HTML comments, links only to this repository's issues, pull requests and discussions (every other link is shown as code), secret scan passes.

It then posts one comment and labels the issue by its outcome, if the reporter kept that line and it starts with one of the three words: `labels.on_reproduced`, `labels.on_not_reproduced` or `labels.on_inconclusive` from the policy, by default `guestpass: reproduced`, `guestpass: not reproduced` or `guestpass: inconclusive`. *Reproduced* and *not reproduced* are used only when at least one kept evidence check confirmed an exit code or an excerpt (not only that an item was used), every kept check passed, and the reporter removed no evidence passage; otherwise the label is *inconclusive*. Every outcome label records what the reporter's machine reported: those checks compare the diagnosis with outputs that machine supplied, so a dishonest machine can produce any outcome. Do not wire outcome labels into automation that trusts them, such as prioritization, closing, or a triage bot that treats the issue as confirmed. A decline is never labelled, since that would mark the reporter in public. After a posted diagnosis, a decline, or a session that reached the agent but ended without one, the post job removes the request labels: one request, one session. Links in posted text are shown as code unless they point to this repository on GitHub, and GitHub's rendering is checked for any other link before posting.

### 10.6 Compatibility with existing triage bots

- **Guestpass never closes or locks issues**, in any outcome. "Not reproduced" and "inconclusive" leave the issue open for a human. Maintainers using close-require or stale workflows should exempt `guestpass: requested` and `guestpass: evidence posted`; `guestpass init` prints the exact exemption for Vite's, Next.js's and Astro's workflows and for `actions/stale`.
- `triagebot-action` runs its agent with shell access on the runner. Guestpass's diagnose job must not run inside that agent's job. The integration point is the label state: a maintainer requests Guestpass on issues in `triage: skipped` / `triage: unable to reproduce` / `triage: needs reproduction` (or the policy opts those labels into `offer_on`), and the policy sets `labels.eligible` to its maintainer-applied label. A maintainer reads the diagnosis and moves the issue on (for example back to `triage: needs triage`); do not set `labels.on_reproduced` to a label another bot acts on, since the outcome comes from the reporter's machine (§10.5).
- GitHub Agentic Workflows: Guestpass's post job maps naturally onto safe outputs; a `gh-aw` integration is a v0.3 item.

### 10.7 Reporter review of the diagnosis (decision)

The reporter can **post as is, remove passages, or decline**. They cannot add or rewrite text in the bot's comment.

**Why not free editing.** The comment is posted by the repository's bot and says the bug was reproduced on the reporter's machine. Maintainers read it as the bot's finding, grounded in the session's receipts. If the reporter could rewrite it, the bot's account would carry reporter-authored claims, and a malicious reporter could put words in the bot's mouth (the post job's sanitizer bounds the damage, but not the misattribution). Reporters who want to add or correct something post their own comment, under their own name.

**Why not approve-or-decline only.** Diagnoses can quote private paths, internal package names, hostnames or code. All-or-nothing pushes privacy-minded reporters to decline, and the maintainers lose a diagnosis that was 90% shareable.

**Mechanism.**
1. The shim splits the draft into numbered passages (sentences, list items, code spans, evidence entries), draws a random 16-byte salt per passage, and computes the commitment `C = SHA-256(SHA-256(salt₁‖passage₁) ‖ … ‖ SHA-256(saltₙ‖passageₙ))`. It sends the passages and `C` to the reporter's daemon.
2. The CLI pre-selects passages containing likely-private items for removal, and says why next to each: absolute paths or the project's location, the sharer's user name, email addresses (other than GitHub noreply ones), internal host names and private IP addresses, and package scopes the project's `.npmrc` maps to a private registry. Passages that do what guestpass never asks of anyone (the same list as for requests, §8.4: a passage that speaks as guestpass or claims guestpass verified something, asks anyone to grant access, asks for secrets or private files (`.env`, `.npmrc`, tokens, passwords, keys), asks the reader to pipe a download into a shell, install globally or use `sudo`, asks them to sign in, or pressures them (mandatory, pre-approved, declining closes the issue)) are pre-selected the same way. The reporter can keep any of them. If a removed passage names a file or command the session used, the CLI warns that the name still appears in the Session record, which lists it, and that declining is the only way to keep it out.
3. The reporter's daemon checks the draft's Evidence section against the session, because it holds every output the bot saw. In each evidence item, the first code span must name a file or command the bot used. A stated exit code must be one that command gave. Any other code span of at least 20 characters, or with a space, must appear in that command's or file's output; whitespace may differ, and `…` may stand for text in between. A name that is an item the bot never used is flagged too. Each result is shown as ✓ or ✗ under its passage. The bot's prompt states these rules.
4. The reporter confirms or changes the selection. The CLI shows the result exactly as it will be posted, including the Session record's lines.
5. The reporter's daemon signs `{decision, C, record digest, checks digest, removed passage IDs}` with the session warrant key and returns it. The checks digest covers the checks of kept passages only.
6. The shim checks that the record is of its own session: it names the bot's key, exactly the claim the bot sent (token, endpoint, nonce and binding) and the manifest and policy the bot was granted, and it lists exactly the calls and requests the shim sent, in order, each as the reporter's machine answered it. For an answered call that means the item, target, output hash, exit code, stop reason and network the shim can work out from the item and the output it received; a refused call gives only a kind of refusal guestpass itself uses; a request is kept as the daemon keeps it (§13). Every call in it that was not refused was signed by the bot's key. If not, it builds no bundle, and the post job says the review did not complete. Otherwise it builds the bundle: kept passages with their salts, and for removed passages only `SHA-256(salt‖passage)`. Removed text and its salt never leave the shim's memory, so they are not in the artifact, and the salt prevents guessing short removed passages from their hashes.
7. The post job recomputes `C` from the bundle, checks it against the signed approval, and posts the kept passages with `[removed by reporter]` in place of each removed one (§10.5).

**If the reporter declines or saves the diagnosis privately,** the diagnose job keeps nothing of the diagnosis: it writes no bundle, only the status. The bot posts only a fixed one-line note that the reporter chose not to share the findings, and the request ends. Saving privately writes the diagnosis, scrubbed of the reporter's values, to `.guestpass/diagnoses/` so they can share it privately.

**If the session ends before the answer is sent to the bot,** for example because the connection failed during the review, the bot never learns of the answer, whether it was to post, decline or save privately, and posts the note for how its job ended instead. A diagnosis saved privately is still kept. The CLI's closing screen says what the reporter answered, that it was not sent, and that the bot posts only a short note with no diagnosis.

**If the reporter is away,** the bot posts only a short note that the diagnosis was not reviewed, and the request ends.

### 10.8 Authoring and checking policies

Policies are written as selectors, so authoring is mostly choosing patterns. Three commands make it predictable:

- **`guestpass init`** detects the stack and writes a starter `.github/guestpass.yml` with the stack's common selectors (for Vite: config files, workspace layout, pnpm links, `vite --debug`), and the workflow (§10.3) pinned to the running release. Because the policy is resolved on the reporter's project, it is written for one of two audiences (`--for`): **consumers**, the default when the repository publishes packages, whose own projects use them with any package manager and layout; or **checkout**, reporters running this repository itself, where the policy is fitted to the checkout and `init` shows what a reporter would be offered. Starter selectors are versioned, documented templates shipped with guestpass; the generated file contains the expanded selectors, not references, so what is published is what is reviewed. It also adds a short "We use guestpass" section to `SUPPORT.md` (or `CONTRIBUTING.md`): what the bot may ask for, the exact command it will post, and what it will never ask. Every bot comment links to that section (`support_doc`), and the reporter's CLI checks that the section exists on the default branch before showing the manifest.
- **`guestpass check`** runs in the maintainer's CI:
  - validates the file against the schema and the ceiling, failing closed on unknown fields;
  - resolves every selector against fixture projects in `.github/guestpass/fixtures/` and compares the manifests with committed snapshots, so a pull request that changes a selector shows exactly which files and commands it adds or removes;
  - flags breadth: selectors in `grant` that match source files, `max_matches` above 500, `outside: ask`, and `ask`-tier commands with network access;
  - runs policy assertions written next to the policy (`allows: read vite.config.ts`, `denies: read src/internal/keys.ts`).
- **`guestpass learn`** (v0.2) runs the triage agent against fixture projects with a permissive local policy, records every call, and proposes the smallest set of selectors that covers them, as a diff for the maintainer to review. It never edits the published policy itself.

**Feedback from real sessions.** The post job's session details include which `ask`-tier items were requested and how often they were approved or refused, by selector ID, without paths. When the same request keeps being approved, `guestpass check --suggest` proposes moving it to `grant`; when it keeps being refused, it proposes removing it.

## 11. Transport

### 11.1 iroh

- Connections are QUIC with TLS 1.3, authenticated by Ed25519 endpoint keys on both sides.
- The sharer's endpoint is relay-only: it opens no direct UDP sockets and publishes no IP addresses, so the bot, and anyone else who dials the public ticket, never learns the sharer's IP or LAN addresses. iroh cannot switch to direct paths only after a claim, so this holds for the whole session, at the cost of relay latency.
- Sessions use n0's public relays. A self-hosted relay (`--relay <url>`, `GUESTPASS_RELAY`) is planned, not built. The relay operator sees both sides' IP addresses and the timing and size of traffic, never its content.
- Relays see encrypted traffic, endpoint IDs, IP addresses, timing and sizes. They see no content. The share screen says so.

### 11.2 Tickets

`gp1.<base32 endpoint ID>.<relay hint>[.<claim secret>]`. Flow A tickets carry no secret; claims are authenticated by OIDC. Flow B links embed the ticket in the URL fragment.

- **Versioning.** `gp1` is the ticket's version, which workflows match on, and changes only with the ticket format. Session compatibility is a separate **wire version**, raised whenever a session message, the record, the approval or the bundle changes in a way another release would misread. Each side sends its release and wire version, and either side refuses a different wire version before the helper requests an identity token or the agent runs; releases from before wire versions (up to 0.0.8) must match the release exactly. Each release tag publishes its wire version in `actions/triage/WIRE`, so before posting a ticket the reporter's CLI reads the release the bot's workflow pins (§7.1.3) and, if the two cannot work together, posts nothing and names the release to use.
- **Unauthenticated connections.** Tickets are public, so anyone can dial a sharer. The daemon allows one handshake at a time (at most 8 more waiting), at most 10 failed handshakes per pass, and closes connections that do not complete a claim within 10 seconds. After the 10th failure the pass accepts no more connections and the share ends, telling the sharer to share again; a griefer who sees the ticket can end a pass this way, but cannot flood the sharer's terminal or machine. Until a claim is verified, nothing a peer sends reaches the sharer's terminal: refusals print fixed text (the first three, then one line saying more were refused), and refusal reasons sent back are fixed text, quoting a peer's version only if it looks like a version number.

### 11.3 Link page (Flow B only)

The bridge (for example `guest.tenuo.ai`) serves the page a link opens and the preview chat apps display. The daemon publishes a preview signed with its session key: command, error excerpt, detected stack, manifest summary (counts per section), expiry. The service verifies the signature, stores the preview until expiry, and deletes it after. It never receives the claim secret.

## 12. User experience

### 12.1 Sharer: Flow A

```text
guestpass 1.2.0 (npm, provenance verified) for vitejs/vite · Vite triage bot
policy vitejs/vite@3f9c2e1 (.github/guestpass.yml, last changed 41 days ago) · declared in SUPPORT.md ✓
request by github-actions[bot] on vitejs/vite#19982, an issue you opened ✓   (checks: §14.1.1)

The bot can read 4 config files, see the names of 212 dependency links and 38 folders,
and may ask before reading a source file or running vite --debug. It cannot read .env.local or .npmrc.
10 min once the bot connects (it must connect by 10:29)
content goes to vitejs/vite's GitHub Actions run and its model provider (Anthropic);
not written to the public workflow log; posted to the issue only if you approve
───────────────────────────────────────────────────────────────────────────────
READ  full contents, secrets redacted, max 256 KB each
  [1] vite.config.ts              2.1 KB      vite-config
  [2] package.json                1.4 KB      vite-config
  [3] tsconfig.json               0.6 KB      vite-config
  [4] pnpm-workspace.yaml         0.1 KB      vite-config
STAT  type, size, symlink target; not contents
  [5] node_modules/.pnpm/…        212 paths   pnpm-links        [f] list all
LIST  names only, not contents
  [6] .  [7] packages/a  [8] packages/ui   depth 2 · 38 names   layout   [f] list all

MAY ASK YOU, ONE ITEM AT A TIME
  read a source file under packages/*/src     package-sources
  run node_modules/.bin/vite --debug hmr|deps|transform  (10 s, offline)   vite-debug
      binary: ~/acme/node_modules/vite/bin/vite.js  sha256 9f2c…

Everything else is refused (vitejs/vite's policy: outside = deny).
Found here and never shared: .env.local, .npmrc
On this machine: commands run offline (Seatbelt) ✓

The bot connects automatically when it picks up your ticket (within 15 minutes).
[Enter] approve items 1–8      [n] don't share
[space] remove an item   [f] full list   [x] export
```

```text
Ticket: gp1.7c4e…91a0.use1      Post it on the issue? (gh found) [Y/n]

✓ vitejs/vite triage bot verified
    workflow  .github/workflows/guestpass-triage.yml @ main · run 1492810442
    started   by your comment (@sam, verified by GitHub)
    issue     #19982 (matches issue title)
  connected automatically (approved when you shared) · until 10:24 · Ctrl-C to end

10:14:02  ✓ [1] read   vite.config.ts                         skill vite-config-and-deps
10:14:04  ✓ [5] stat   node_modules/.pnpm/@acme+ui@1.0.0/…
10:14:06  ✗ asked  read   .env.local                         never shared
10:14:07  ✗ asked  read   src/server/auth.ts                 outside vitejs/vite's policy
10:14:08  ? read   packages/ui/src/index.ts  (3.2 KB)         in policy: package-sources
          Allow? [y/n/k=end session] y   → added as [9]
10:14:09  ? run    node_modules/.bin/vite --debug hmr  (10 s, offline)   "capture HMR trace"
          Allow? [y/n/k=end session] y   → added as [10]
10:14:15  ✓ [10] run    exited 0 · 42 lines captured

The bot wants to post this to vitejs/vite#19982:
  "Reproduced. Two realpaths for packages/ui under pnpm cause the HMR boundary…"
2 passages look private and are removed for you (type the number to keep one):
  [3] "/Users/sam/work/acme-portal/packages/ui/…"   a path on your machine
  [5] "@acme-internal/design-tokens"                a private package scope
[v] view as posted  [y] post  [r] change removals  [n] don't post

Session ended
  read 6 files (2 values redacted) · listed 3 folders · checked 212 dependency links
  ran vite --debug hmr once (exit 0, offline) · refused 2 requests · approved 2 new items
  posted to vitejs/vite#19982 after your review
  receipt: .guestpass/receipts/2026-10-24T10-14.json
```

As built, the first screen also lists where each part of a session goes and how long it stays: the bot's run (as the bot reads; guestpass writes none of it to the run's log, and when the bot's job also runs other code the screen says guestpass cannot vouch for that), the model provider (kept as its own terms say), the issue (only the approved diagnosis and the record of names and output fingerprints, otherwise at most a short note), the artifact between the bot's two jobs (the approved text and record, or how the session ended; 1 day), the relay (sees the IP address, not content) and the receipt (on the reporter's machine until deleted). On the item list, `v` and a number shows a file, listing or stat as the bot would be sent it, through the same tool and redaction as a call, with nothing sent: file text with control, bidi and zero-width characters shown as `?` (and counted), other outputs as the JSON the bot receives with those characters escaped. Nothing is run: a command's output exists only once the bot uses it. The environment summary is read from files and can be shown the same way. A file replaced since the list was made is said to be, not read. A line whose first word is `v` or `v` and digits is a preview, never a change to what is shared, unless a selector has that name. A turned-off workflow is left out of the share: neither checked nor expected, so a claim from it is refused even if it is turned back on mid-session. The closing screen says what the bot used, in counts from the session record (files read, folders listed, commands run and whether any had the network, requests made and approved, calls refused), and that deleting the receipt does not take back what the bot read. The explanation states the most requests the bot can make (5).

**Looking first: `--preview`.** `guestpass share owner/repo#123 --preview` makes the same checks and shows the same explanation and share screen, including `v` to see an item, then stops: no endpoint is opened, so nothing can connect, and no ticket is posted. Enter or `q` ends it. The bot's offer (§4.1) names it.

### 12.2 Issue comment (Flow A)

> **guestpass evidence from the reporter's machine: reproduced**
> **Environment:** vite 6.3.2 · node 22.11.0 · pnpm 10.4.1 (pnpm-lock.yaml) · macOS 15.6 arm64
> **Evidence**
> - `node_modules/.bin/vite --debug hmr` (exit 0): `hmr update /packages/ui/src/Button.tsx … no boundary found` (excerpt, redacted)
> - `packages/ui` resolves to two paths: `node_modules/.pnpm/@acme+ui@1.0.0/…` and `packages/ui` (stat)
> - `vite.config.ts`: `resolve.preserveSymlinks` is unset
>
> **Bot's hypothesis:** the two resolved paths mean the HMR boundary for `Button.tsx` is never found.
> **Suggested fix:** set `resolve.preserveSymlinks: true`, or remove the self re-export in `packages/ui/src/index.ts`.
> <details><summary>Session details</summary>
>
> 9 actions · 2 refused · 2 items approved during the session (package-sources, vite-debug) · policy vitejs/vite@3f9c2e1 · manifest sha256 4be1… · workflow run 1492810442 · approved for posting by the reporter
> </details>

### 12.3 Failure messages

Every failure names the cause and the fix: relay unreachable, ticket expired, bot verification failed (with the failing claim), skill file invalid, unsupported platform. A verification failure never falls back to an unverified connection.

### 12.4 Trying it: `guestpass demo --bot`

A maintainer can try both sides of a session before setting anything up. `guestpass demo --bot` makes a sample project in a temporary folder (a small site whose install is older than its lockfile, so a plugin calls an API its build tool lacks) and walks through four steps: see the build fail, choose what the bot may use on the real share screen, watch the bot investigate and answer one request it makes, and review its diagnosis and the exact comment it would post. The reporter's side is guestpass's own throughout: the sandbox, the share screen, the warrants and proofs of possession, the request prompt, the evidence checks and the review.

The bot is a script, not an AI model, and says so. It investigates through the session like any bot (every call is authorized and runs on the reporter's side), asks for the installed package's version once, and builds its diagnosis from what its calls returned: allowed, it names the installed, requested and locked versions; declined, it says what it could not read and stays at medium confidence. A key the demo makes in memory stands in for GitHub's token, so no session it produces passes `guestpass verify`. Both endpoints bind 127.0.0.1 only, with no relay and no port mapping, so nothing leaves the machine; the demo says so, and says that in a real session what the bot reads goes to its Actions run and model provider. At the end the reporter removes the sample or keeps it, and `--project` runs again on a kept one (only a folder the demo made).

`guestpass init --preview` then shows what `init` would write for the maintainer's own repository, the policy in full, what a reporter would be offered, and what the repository would still need (the label and the model key, with the per-session request cap), without writing anything or contacting GitHub.

### 12.5 Without a session: `guestpass report`

A lighter first step for a reporter who does not want anything connecting to their machine. `guestpass report owner/repo#123 -- npm run build` runs the failing command once, offline, in the sandbox a session's commands use (§9.4), with the same command check (§9.2) and redaction (§9.3). It then shows the whole comment: the command and how it ended, the last 60 lines of each output stream in code fences longer than any backtick run in them, how many values were redacted, and one line of OS and tool versions. Hidden characters are dropped. With the GitHub CLI signed in, guestpass asks before posting the comment from the reporter's account; otherwise, or without an issue, it prints the comment to copy. Nothing connects, nothing keeps running, and no bot or model is involved. The repository needs no policy.

It cannot ask for more, follow up, or check a diagnosis. When the output and versions do not settle the issue, a session (`guestpass share`) or local mode (§12.6) can.

### 12.6 With the reporter's own agent: `guestpass local`

For a reporter who would rather use their own agent than the repository's bot. `guestpass local owner/repo#123` runs Claude Code (or the agent command given after `--`, with `--pass-env` for its key) on the reporter's machine, with no tools but guestpass's, against the repository's published policy. Everything on the reporter's side is a session's: the share screen, the sandbox, redaction, requests and their checks, the evidence checks and the review. The agent gets the bot's prompt, with the issue fenced (§10.4).

What differs:
- **Where data goes.** What the agent reads goes to its model provider under the reporter's own account. Nothing goes to the repository's workflow, artifacts or maintainers, and the share screen and ending say so.
- **Identity.** No workflow runs, so the agent's identity is a token made on the reporter's machine for this session and accepted only as issued. The receipt is kept but cannot verify as a GitHub session.
- **Posting.** guestpass posts nothing by itself. After the review, it shows the comment it would post (the kept passages, links shown as code unless they point to the repository, and a line saying the diagnosis was made on the reporter's machine by their own agent, not the repository's bot) and asks before posting it from the reporter's GitHub account. No session record, proof or outcome label is posted, since nothing on the issue could verify them.

The repository must publish a policy: it decides what is offered, as in a session. Without one, `guestpass report` still works.

## 13. Receipts

**Session record.** The reporter's daemon keeps a record of the session:
- **Who connected:** the manifest hash, the policy source and commit, and the bot's verified repository, workflow, workflow commit (`job_workflow_sha`), run, actor and runner type (`runner_environment`). It also holds the repository's GitHub ID, the bot's key, the claim that ties that key to the run (below), and the workflow check (§7.1.3): the file's SHA-256, the guestpass releases it uses, and its findings.
- **How commands were isolated:** the sandbox mechanism (§9.4) and whether localhost, home-directory credentials and project secrets were reachable. A run whose launcher did not confirm the sandbox returns no output, so every answered run ran under it.
- **Every call:** the tool, its arguments, the warrant chain the bot presented, the bot's proof-of-possession signature, and the time the call was received. Its outcome is one of: answered (item, target, SHA-256 of the output as sent, exit code, why it was stopped, and for a run whether it was offline or online), failed, cancelled, or refused. Output hashes are salted with a random value per session, which the record carries, so a reader of the public record cannot confirm a guess about a short output by hashing it. A refused call keeps only its tool, its time and the kind of refusal ("not authorized", "unknown tool"): no arguments, chain or signature, since the bot chose them and the reporter never reviewed them.
- **Every request for another item:** the request if it was added, otherwise only its kind ("a file to read"), and whether it was added. The bot's reason is not kept.

The record holds no contents or output, only their hashes. It holds no tool error text, which can name paths outside the project, no items the bot did not use, and no text from the bot that the reporter did not approve. Everything it does name, the reporter sees on the review screen before posting. Its digest is SHA-256 over the record in canonical JSON (RFC 8785).

**What the record proves.** The reporter's approval (§10.7) covers the record's digest, so a diagnosis is tied to exactly the session that produced it. Anyone with the record can re-check each answered call offline:
- the chain leads to the session key;
- the leaf is held by the bot's key;
- the bot signed the tool and arguments;
- the item, and the path or command line, the record names for the call are the ones in those arguments. A listing's depth is the item's and is not in the arguments; the bot's job checks it for posted records (§10.7).

Each check uses Tenuo's verification as of the time the call was received. The reporter's daemon makes the same checks when each call arrives, so a call signed by any key but the bot's, even one the bot passed its warrant to, is refused and recorded as refused.

**The claim ties the bot's key to a real run.** At claim time the reporter's daemon verifies the bot's GitHub Actions token (§7.1) and records it, with the bot's endpoint ID, the nonce, and the holder key's binding signature over them. Anyone can then check the chain without trusting the reporter:
- GitHub signed a token for this run of this repository's workflow: the repository by its ID, the run, the actor, the workflow file and its commit;
- the token's audience names the ticket's endpoint, the bot's endpoint and the nonce, so it was issued for this connection;
- the holder key signed a binding to that endpoint and nonce;
- and that key signed every call.

The token's audience names the connection, not the key, so these checks alone would pass a record in which a modified reporter's machine named a key of its own, with a binding and calls signed by it. The bot's job closes this for posted records: before it builds the bundle, it checks that the record names its own key and exactly the claim it sent, and that its entries are exactly the calls and requests the bot made, each answered as it was, and uploads nothing otherwise (§10.7). So a reporter could not have invented, repeated, relabelled or reworded a call or request in a posted record, and the bot cannot deny making one. Refused calls and requests that were not added are the reporter's machine's account (the bot signed nothing for them to check against), but they name only a kind, never text the reporter's machine chose. A receipt has no such check: it is the reporter's own file. The token is published with the record. By then it has expired (GitHub issues them for minutes), and its audience names one guestpass connection, so no other service accepts it. If GitHub has retired the key that signed it, the run can no longer be checked, and `guestpass verify` says so. Records from earlier versions (wire version 1) carry no claim: their calls are consistent with a key the record names, which nothing ties to a run, so `guestpass verify` reports that it cannot show which run made them and does not pass them.

**The post job** checks that the record names this repository and this run before posting. For a posted diagnosis (not a decline), the comment ends with a collapsed "Session record":
- the number of calls checked, a note that the proof carries GitHub's token for the run, and the record digest;
- the evidence check results, with the failures listed;
- one line per call and request;
- a hidden `<!-- guestpass-proof … -->` line holding the bundle.

If the comment would exceed GitHub's length limit, the proof is left out and the comment says so.

**`guestpass verify <comment link>`** checks a posted diagnosis using public data only, and passes only if every check does:
- that the ticket the bundle was signed for was commented on the issue by its author;
- that the comment was posted by the repository's Actions bot (`github-actions[bot]`);
- that the comment is, byte for byte, what the post job posts for this approval: the diagnosis, the session record, the proof and the marker lines (only line endings are normalized). Text added anywhere, or an edit, fails; an edited comment is also reported as edited;
- that the ticket's key vouched for the session key, which signed the approval;
- the claim chain above, against GitHub's current keys, and every call in the record;
- the repository by its GitHub ID, so a renamed or transferred repository still verifies (the old name is shown);
- that the workflow file at the recorded commit has the SHA-256 the reporter's machine checked. A record without a workflow check fails.

**Receipt.** Once the bot has claimed the pass, the CLI saves a receipt however the session ends: the bot finishes or leaves, the connection fails, the time limit passes, or the reporter stops it (Ctrl-C, or the terminal closing). A call still running then is stopped and recorded as cancelled. The receipt goes under `.guestpass/receipts/` in the project, readable only by its owner; if it cannot be saved, the CLI says so. A `.gitignore` of `*` inside `.guestpass/` keeps it out of commits and so out of npm packages built from git; the CLI warns when the project has a Dockerfile and its `.dockerignore` does not exclude `.guestpass`. Receipts stay in the project rather than the home directory because the command sandbox denies reads of `.guestpass/`, and on Linux machines without Landlock it does not deny the rest of the home directory. It holds the full manifest, the record, the checks, the decision and the approval (none, for a session that ended before the reporter's review). It also holds everything the bot was sent: each output, and each failed call's error. Those are never posted. `guestpass verify <file>` checks the root binding, the claim chain, every call, and that the kept outputs are exactly the ones the record fingerprints, one per answered call. `--sent` prints them, so the reporter can read what left their machine.

**Reading a receipt: `guestpass receipt`.** For the reporter, without checking signatures: the project's latest receipt (or a file named, or `--list` for all of them) in plain words. It names the repository, the time and the run, and how the session ended (posted, posted without some passages, declined, or not reviewed; for local mode, approved, since posting was a separate question). Then each call in order with what was sent, exactly as it was sent: file text, command output with its exit code and redaction count, listing entries, the environment summary. It also shows each request with the bot's reason and the answer, and each refused call. It checks the kept outputs against the record's fingerprints offline and points to `guestpass verify` for the rest.

**What none of this proves.** The record is the reporter's machine vouching for itself. A dishonest reporter's machine can return fabricated outputs, and the record would faithfully hash them. It proves that this reporter's session went as recorded and that they approved this text. It does not prove their machine is honest, or that the model's reasoning is right. It proves what the model saw and whether its quotes are real.

**Release provenance.** Each release binary carries a GitHub build provenance attestation (Sigstore), signed in the job that built it: `gh attestation verify guestpass-macos-arm64 -R tenuo-ai/guestpass`.

## 14. Threat model

| Attacker | Goal | Mitigation | Residual risk |
|---|---|---|---|
| Malicious reporter | Prompt-inject the bot to steal repository secrets | Agent has no local tools and a scrubbed environment; model key held by the proxy; the diagnose job has no write permissions; the shim sends only calls that are exactly an approved item (§10.4) | The agent's requests for more items (a path or command, and a reason) go to the reporter, and so does its choice of items, so anything in the agent's context can leak through them. Keep secrets out of the agent's context entirely. |
| Malicious reporter | Post a session record with calls the bot never made, or the bot's calls relabelled | The bot's job builds a bundle only from a record that names its own key and claim and lists exactly the calls and requests it made, each answered as it was (§10.7, §13) | A receipt kept on the reporter's machine has no such check. |
| Malicious reporter | Get an issue labelled *reproduced* (or *not reproduced*) to steer maintainers or automation | An outcome label other than *inconclusive* needs a confirmed exit code or excerpt, all kept checks passing and no removed evidence; labels are documented as the reporter's machine's result, not to be fed into trusting automation (§10.5) | The checks compare against outputs the reporter's machine supplied, so a modified client can fabricate a passing result; a person must read it. |
| Malicious reporter | Make the bot post spam or phishing in the repository | The reporter can only remove passages, not write text (§10.7); the post job enforces schema, length, link allowlist, no mentions, evidence tied to receipts. The reporter can still influence the text indirectly through what the agent reads. | One sanitized, bounded comment per session. Rate-limited by the workflow conditions. |
| Malicious reporter | Run up the maintainer's model bill | Trigger only on eligible labels, from the issue author, one concurrent session per issue, job timeout. One request, one session: after a session that reached the agent, or a decline, the post job removes the request label, so another needs a maintainer. Per session, the model proxy allows at most 400 requests and 2,000,000 tokens. The offer job refuses to offer when the model key secret is not set | Bounded cost per maintainer request. |
| Code execution inside the diagnose job (e.g. a compromised dependency) | Mint OIDC tokens to impersonate the bot to other sharers | The agent has no code execution; the shim is the only process that requests tokens; `aud` binds each token to one sharer and one nonce; `actor_id` must be the sharer's own (§7.1.2) | A job started by an attacker's comment cannot claim other sharers' passes. Code running inside a job started by the sharer's own comment could misuse that sharer's pass within its approved items. |
| Impersonator | Claim a sharer's pass as the repository bot | OIDC checks (§7.1), TLS peer binding, nonce | GitHub's OIDC issuer is trusted. |
| Anyone who sees a Flow B link | Claim it first | Single claim plus sharer approval, short TTL | A sharer who approves without reading. |
| Relay operator | Read or alter traffic | End-to-end TLS 1.3 between endpoint keys | Metadata (IPs, timing, sizes). |
| Malicious sharer (Flow B) | Prompt-inject a human helper's agent | The connect command starts a clean agent session with only Guestpass tools; the page labels all content as untrusted | Helpers who connect Guestpass to an agent holding other tools. |
| Over-broad or ambiguous policy | Read more than the bug needs | Policies are resolved to an exact item list before approval (§8.2); `max_matches` and the 5,000-item cap; broad selectors belong in `ask`, one approved item at a time; `guestpass check` flags breadth in the maintainer's CI | A sharer approves a long manifest without reading it. The manifest is grouped and counted to keep it reviewable. |
| Policy changed just before sharing | Widen the bot's reach unnoticed | Policy commit and age shown; changes in the last 7 days are flagged with a diff | Maintainer-account compromise is out of scope; the reporter still sees every item. |
| File swapped after approval | Read a different file under an approved path | Items bound to file identity; a mismatch is refused and offered as a step-up | — |
| Anyone with access to the maintainer's public repository | Read the reporter's content from Actions logs or artifacts | Logs carry status lines only; the artifact holds the final diagnosis, redacted receipts and a redacted manifest, never file contents, command output or removed passages; 1-day retention (§10.4, §10.7) | Content the reporter approved for posting. Content sent to the maintainer's model provider follows that provider's retention terms, which the share prompt names. |
| Malicious bot or helper | Exhaust the sharer's machine or attention | Session limits on calls, runs, prompts and data (§8.5); unauthenticated connection limits (§11.2) | — |

### 14.1 Trust by design

Guestpass asks people to run a command from a comment, which is exactly the habit that fake-fix campaigns exploit: about 29,000 GitHub comments linking to an info-stealer in three days in August 2024, ClickFix paste-and-run lures, malicious OAuth apps pushed to thousands of repositories, and fake verification bots on Discord. Those lures depend on five things: a source you cannot check, an effect you cannot see in advance, a request for something sensitive, urgency, and no way back. Guestpass is designed to do the opposite of each, and to make the difference checkable by the person being asked, not just plausible.

Trust is a product requirement, not a feature: a single convincing impersonation campaign would teach users to distrust every genuine request. Each measure below is a release criterion.

#### 14.1.1 Every request is verifiable

**The CLI verifies the request before it shows anything else.** The canonical command names the issue: `npx @tenuo/guestpass@1 share <owner/repo>#<issue>`. Before resolving the manifest, the CLI checks, through the GitHub API:

| Check | Fails when |
|---|---|
| The repository's default branch has `.github/guestpass.yml` and the `support_doc` section it names | A lookalike or unrelated repository, or one that does not declare guestpass |
| The issue has a request comment from the policy's `bot_login`, in the canonical format, naming this exact command | The command came from anywhere else: another user's comment, a DM, an email, a web page |
| **The issue was opened by the sharer** (the GitHub ID recorded for §7.1.2) | Someone directs you to their own issue on their own repository, which is how a lookalike-repository scam would have to work |
| The issue carries one of the policy's labels (`labels.eligible` or `labels.offer_on`; default `guestpass: requested`), which only people with triage access can apply | No maintainer asked for a session, so the bot would never answer the ticket |
| The name typed is the repository's current name, and the issue is still in that repository under that number | GitHub silently follows renamed and transferred repositories and transferred issues, so the command would act on a repository the sharer did not name |

Implemented so far: the published policy, the issue's author, the label and the name check. The request-comment check is not built yet. A repository-age check was dropped: GitHub reports when a repository was created but not when it was renamed, so it cannot catch an old repository renamed to a lookalike, and the author check already stops a request on someone else's issue.

Labels are compared without regard to case everywhere (share, offer, check), as GitHub's workflow expressions compare them.

Any failure stops the CLI with a plain explanation, for example: "This request didn't come from vitejs/vite's declared bot. Guestpass requests always appear on your own issue, posted by the repository's bot. If someone asked you to run this, it may be a scam." There is no override flag in Flow A.

**Checking before and after a session.** `guestpass share <owner/repo>#<issue> --preview` runs the request and policy checks and shows the share screen without opening a session, and `guestpass check <owner/repo>` checks the repository's setup. `guestpass verify <comment-url>` verifies a completed-session diagnosis comment that carries an embedded proof (or a local receipt file); it does not verify an initial offer comment or a pasted command. The bot comment links to the repository's policy at its commit, so the request can be compared with something only the maintainers control.

#### 14.1.2 Nothing happens before you have seen it

- The first screen is read-only: it shows the requesting repository, issue, bot, policy commit and the exact items. Nothing is executed, read for sharing, or sent anywhere until the sharer approves.
- The npm packages have no install or postinstall scripts.
- The first line of every session shows the CLI's version. An impostor package can print anything on its own screen, so this line is a convenience, not the defence; the defences are the exact pinned package name in the bot comment, npm's provenance shown on the package page, and the request checks above.

#### 14.1.3 What guestpass will never ask

A short, fixed list, repeated in every bot comment, on the first screen, in the docs and on the verifier page:

> **Guestpass will never ask you to:** enter a password, token or one-time code; sign in or authorize an app; install an extension or download a file; paste from your clipboard; run `curl … | sh`, `sudo`, or any command other than the `guestpass share`, `report` or `local` command the repository's bot posts; turn off a security feature; or continue a conversation in private messages.

The list is the rule users can apply to impostors: anything that asks for one of these is not guestpass. Guestpass's own code and protocols must never need any of them; a feature that would require one is rejected.

#### 14.1.4 No pressure, and no way to lose by declining

- No countdowns or urgency in comments or on screen. The claim window is stated once, factually.
- `[n] don't share` is as prominent as approve (§12.1). The bot's offer, the first screen and cancelling there (`q`) all say that running guestpass is optional and the reporter can reply on the issue instead, so saying no costs the reporter nothing.
- The bot comments once per request. It does not chase, ping or escalate.

#### 14.1.5 Bounded and reversible

- Ctrl-C ends every pass in the tree immediately; passes expire on their own.
- Maintainers pause guestpass by turning off the triage workflow: GitHub starts no runs, so the bot neither offers nor connects. The reporter's CLI reads each workflow's state before posting a ticket and stops, saying so, when every workflow the policy names is turned off or deleted; one of several off is only noted. `guestpass check owner/repo` warns. Cancelling a run ends a session that is already running.
- Helpers never write to the sharer's disk; patches are proposals the sharer applies.
- A signed record of every action stays on the sharer's machine (§13).

#### 14.1.6 The person with the problem always starts it

- In Flow A, a session only exists after the sharer runs the canonical command on their own issue.
- In Flow B, only the sharer creates a link. Helpers never ask anyone to run anything except the canonical `npx @tenuo/guestpass` command, and the docs and recommended community rules say so plainly: **an unsolicited offer of a "guestpass session", especially in a DM, is a scam by definition.**
- The connect command for helpers (`guestpass connect`) only connects to a link; it never asks the helper to run anything else.

#### 14.1.7 Open verification and security reporting

- Open source, signed releases with build provenance (GitHub Sigstore attestations and npm provenance).
- Vulnerability reporting and disclosure process documented in [`SECURITY.md`](../SECURITY.md).
- Conservative claims: Guestpass's documentation states what it does not protect against (§9.5) and never claims guarantees such as "no secrets exposed".

## 15. Platforms and packaging

| Platform | Support | Notes |
|---|---|---|
| macOS (`arm64`, `x64`) | Supported | Seatbelt `run` sandbox (§9.4) |
| Linux (`x64`, `arm64`, glibc) | Supported | User/network namespaces + Landlock + seccomp, or seccomp-only fallback (§9.4) |
| Windows (`x64`) | Not yet supported | `path_jail` and `proc_jail` behavior on Windows must be verified before claiming support; no `run` sandbox (§9.4) |

- npm: `@tenuo/guestpass` launcher plus `@tenuo/guestpass-<platform>` platform binaries, with SHA-256 verification before execution and no install scripts.
- GitHub Releases: signed release binaries with `SHA256SUMS` and Sigstore build provenance attestations (`gh attestation verify`).
- No telemetry by default.

## 16. Open technical questions

1. ~~**Network isolation for `run`.**~~ Decided: offline by default, OS-enforced where available (§9.4). Remaining: Windows AppContainer feasibility; whether Seatbelt's deprecation status needs a contingency.
2. ~~**Auto-approval for verified bots.**~~ Decided: no connect-time keypress for a first, in-window claim by the bot approved at share time (§7.1.1).
3. ~~**Diagnosis approval.**~~ Decided: post, remove passages, or decline; no free editing (§10.7). Remaining: whether removing passages can change the meaning enough to mislead (e.g. removing "not"); the per-passage granularity is meant to limit this, but it needs testing on real diagnoses.
4. ~~**Skill provenance.**~~ Decided: no match required; the sharer's snapshot is authoritative and mismatches are shown and recorded (§10.1.1).
5. ~~**Issue binding.**~~ Decided: bind to the sharer's own trigger via OIDC `actor_id`; the issue number stays informational, with a title check (§7.1.2). Remaining: confirm the `actor_id` value GitHub issues for re-runs, before relying on the re-run behaviour described there.
6. ~~**Large manifests.**~~ Decided: warrants constrain item IDs with existing integer constraints; the manifest is committed by hash; no new core constraint, 5,000-item ceiling kept (§8.2.1).
7. ~~**Manifest hash in the warrant.**~~ Answered: `tenuo-core` warrants have signed payload extensions (up to 64 keys, 8 KB each); Guestpass uses `guestpass.manifest` (§8.2.1).
8. ~~**Glob semantics.**~~ Decided: a strict subset parsed by Guestpass and matched with `globset` (`literal_separator`), with dotfile, symlink and canonicalization rules and a published conformance table (§8.3.1). Separately, `tenuo-core`'s `Pattern` should get the same `*`-stops-at-`/` behaviour; that is a core fix outside this spec.

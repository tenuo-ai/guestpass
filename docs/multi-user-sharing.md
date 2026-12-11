# Send and receive a guestpass

A guestpass gives an AI agent scoped, time-limited access to the files, exact commands and tools you pick on a machine, whether it is your own agent on another box or someone helping you. You approve who connects, watch every call, end access when you like, and keep a signed record of the session.

This guide covers both sides, sending and receiving. It then covers tools from an MCP server, servers without a browser, guests who hold their own key, and the record.

The bridge was called the gateway before. `--gateway`, `guestpass gateway` and `GUESTPASS_GATEWAY` still work, and the record still says `gateway_custody`.

## Install

```sh
npm install -g @tenuo/guestpass
```

Guestpass runs on macOS and Linux, x64 and arm64. On Linux it needs glibc 2.34 or later, as in Debian 12, Ubuntu 22.04 and RHEL 9. On Windows, run it in WSL with one of those.

Only the person who sends a guestpass installs it. A guest needs a browser and an AI agent that supports remote MCP servers.

To see a whole session before you share anything of your own, run `guestpass demo`. It makes a sample project, opens the dashboard, and plays your guest with a script on your machine. Nothing is sent anywhere.

## Send a guestpass

In your project, start a session with its config files and an optional command after `--`:

```sh
guestpass expose . --via https://guest.tenuo.ai -- npm run build
```

With no `--read`, guestpass lists the top-level configuration files it recognizes, such as `package.json`, `tsconfig.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, a `Dockerfile` or a `Makefile`, for you to tick on the dashboard. A file it takes for a secret, or one over 256 KiB, is left out. Read what you tick: a configuration file can hold a password that guestpass has no way to recognize. `--no-auto` starts with an empty list, and so do a public demo and a session that shares MCP tools.

On the dashboard you can also add files, a folder's files or commands during the session. A folder shows you its files before any is added. Adding something only offers it: a guest gets it when you include it in a new guestpass or change their access. Each addition is written to the session's record.

Nothing is shared yet. The command prints the address of a private dashboard on your machine. Keep that address: once the page has loaded it removes its access token from the address bar. The tab keeps the token, so you can reload it; to open the dashboard in another tab you need the full address again.

On the dashboard:

1. Tick what this guest may use. Name the guestpass, set how many minutes it lasts, and create it.
2. Send the link to your guest, or let them scan the QR code next to it. A link works once and must be used within 15 minutes.
3. Your guest requests access, and the dashboard shows the connection key of whoever opened the link. Your guest sends you the key their page shows. Paste it into the box under the request, or compare the two yourself, and approve when they match. The name on a guestpass is a label you chose. The key is how you know who is connecting.
4. When you are done, end the session. That stops all access, seals the record and downloads it.

`--via` names the bridge your guest's browser and agent connect to. Tenuo runs `https://guest.tenuo.ai`; you can also [run your own](../deploy/gateway/README.md). Set `GUESTPASS_BRIDGE` to leave the flag out.

### Answer a request

Someone who wants to help may send you a request link, such as `https://guest.tenuo.ai/r/Ab3dE5gH1j`. Start the session with it in place of `--via`:

```sh
guestpass expose . \
  --read package.json --read build.log \
  --for https://guest.tenuo.ai/r/Ab3dE5gH1j
```

The dashboard then shows who asked. Tick what they may use, set how long, and approve. Their page becomes the guestpass; you send nothing back.

The name on a request is what the person typed, and it is not verified. Continue only if you asked that person for help and the link came from them. The dashboard does not show whether they are at their page: the request's own page does, when you open the link in a browser.

When you named what to offer on the command line, the command also asks in the terminal, and `y` approves all of it for 15 minutes. It first says who asked, with which key, whether they hold that key themselves, and what they say they need.

For someone who asks often, such as an agent of yours on a server, keep their key once:

```sh
guestpass trust add my-server-agent THEIR_PUBLIC_KEY
```

A request then says when it comes from that key, in the terminal and on the dashboard. `guestpass trust list` shows the keys you keep, in `~/.guestpass/known-guests`, and `guestpass trust remove` drops one. With `--approve-trusted`, a request from a key you keep is answered without asking, for what you named:

```sh
guestpass expose . --read build.log \
  --for https://guest.tenuo.ai/r/Ab3dE5gH1j --approve-trusted
```

A request from any other key is refused by that command, and the record says the guest was let in because you keep their key.

### Wait for requests

With a request link, you start a session each time someone asks. A machine can also wait, and be asked when it suits the guest:

```sh
guestpass expose . --read build.log --listen --telegram
```

The command prints this machine's address: one long line that stays the same every time you start it. Give it once to the people whose keys you keep. They ask with it, and no link goes back and forth:

```sh
guestpass request --to ADDRESS --identity me.key --want 'the build log'
```

Each request waits for you. With `--telegram` it arrives on your phone with the name you keep the key under, what they say they need, and everything they would get, with Deny and Let in. Without it, the request waits on the dashboard or for `guestpass owner approve`. A guestpass given this way holds everything you named when you started the session, for 15 minutes; after that they ask again.

What to know:

- Only a key you keep with `guestpass trust` is heard. A request from any other key is refused, and you are not told: someone who learns the address cannot reach your phone with it.
- What they say they need is their own line, shown as theirs. What they get is what you named.
- A key you refuse three times in one session is no longer put to you in that session.
- Removing a key with `guestpass trust remove` stops its next request. A guestpass it holds lasts until it ends or you end it.
- A key that is waiting, or already let in, and asks again gets the same request or the same guestpass back.
- One session answers at the address at a time. The address is the public half of a key in `~/.guestpass/address.key`: whoever has that file can answer as this machine, so keep it private. Delete it to get a new address.
- No Guestpass bridge takes part. The connection is end-to-end encrypted over iroh QUIC through the iroh relay to your address and no other (the relay sees only encrypted packets).

### How long access lasts

- A guestpass lasts the time you set for it on the dashboard, 15 minutes unless you change it.
- The session ends 30 minutes after the command starts. `--seconds` sets another length, up to 24 hours. No guestpass outlasts its session.
- Ctrl-C ends the session at once.

Keep the command running while your guest works. A session does not continue after the command stops: start a new one and send a new guestpass.

### Change or end one guest's access

- **Change it.** Replace what a guest may use, or how long, from the dashboard. Their agent picks up the change without connecting again.
- **Revoke it.** That guest's access stops. Other guests keep theirs. A command that is running is canceled and its output is not sent.

Each guest has their own guestpass, with their own items and deadline. Two guestpasses never add up: every call is checked against one.

Revoking stops further calls. It cannot take back what a guest has already received.

### Keep something out of every guestpass

Some files should stay on your machine whatever you tick: a customer export, a private key, a production configuration. Put them on your never-share list. What the list covers is not offered, cannot be read by a guest, and is hidden from the commands you share.

The list is a file of your own, `~/.config/guestpass/never-share` (under `$XDG_CONFIG_HOME` when it is set), with one pattern per line as in `.gitignore`:

```text
*.pem
customers/
config/production.*
```

A name matches at any depth, a path with a `/` starts at the project's folder, and a folder covers what is in it. The list holds for every session on your machine.

On the dashboard, the **Never share** tab shows the list and takes a new pattern, and each file and folder in the file browser has a **Never share** link. An addition applies at once: a guest who was given the file is refused from their next call, and a command that is already running finishes as it started. It cannot take back what a guest has already received.

The dashboard only adds to the list. To take something off it, edit the file. A running session keeps what it started with and what you added since, so a line you take out stops applying with the next session.

## Receive a guestpass

1. Open the link and request access. The page shows a connection key. Send it to the person who sent the guestpass; they approve when it matches the key on their dashboard.
2. Once they approve, the page shows a URL, the command that adds it to Claude Code, and the configuration for other agents. Add it to your agent as a remote MCP server. Your agent opens a sign-in page: use the browser that opened the link, check the tools and the deadline it lists, and allow the connection.
3. Or use the forms on the page to call the shared tools yourself. No agent is needed for that.

No installation is required. Your agent sees only the tools in this guestpass. The page says when access ends, and tells you if the sender ends it sooner.

With more than one guestpass in the same browser, the sign-in page asks which one this agent connects to. An agent uses one guestpass at a time: to switch, sign out in the agent and connect again. **Your guestpasses**, in the page's navigation, lists the guestpasses your browser holds.

Any AI agent that supports remote MCP servers can connect: Streamable HTTP, with OAuth sign-in (PKCE and dynamic client registration).

### Ask for one

If you are the one helping, you can ask for a guestpass with a link.

1. Open `https://guest.tenuo.ai/ask`, enter your name, and create the link. Keep the page open.
2. Send the link to the person with the problem.
3. When they approve on their machine, your page becomes the guestpass. Add its URL to your agent as above.

There is no invitation to send back and no key to compare: the link already carries the key your calls will be signed with. A link works once, for 24 hours.

With guestpass installed, you can ask from a command line and hold the key yourself:

```sh
guestpass identity --out me.key
guestpass request --name 'Dana' --identity me.key --want 'the build log'
```

It prints the link to send and waits. When the owner has answered, it connects as `guestpass connect` does; `--claude` opens Claude Code on the guestpass, and `--ticket-only` prints the ticket to connect with later. The bridge passes your request and the owner's answer. It does not hold your key and sees none of your calls.

If the owner's machine waits for requests and they gave you its address, ask it directly with `--to ADDRESS` in place of `--name`. They are asked on their side, and must keep your key.

The command says which machine answered, by its key. Someone else who read your link can answer it from a machine of their own, which gives you access to theirs and nothing of yours to them. If it matters, ask the owner for the key their session shows.

#### An agent that asks when it needs to

An agent that runs on its own, on a server for instance, can keep guestpass configured and ask when it needs something on someone's machine:

```sh
guestpass identity --out agent.key
guestpass standby --name 'vps agent' --identity agent.key --print-config
```

Paste the configuration it prints into the agent. The server it starts has no access to anything. It gives the agent three tools:

- `guestpass_request` asks for a guestpass, with one line on what is needed, and returns a link at once. The link goes to the owner, who answers it on their machine as above.
- `guestpass_session` says where things stand, waits for the owner's answer, or ends the guestpass in use.
- `guestpass_call` uses an item of the guestpass in use, by the guestpass's number and the item's.

When the owner answers, the server asks their machine whether this key has the guestpass, and only then are its tools in the agent, next to these. Each guestpass has a number, and its tools carry it (`p2_gp1_read_file`): a tool or an item number the agent kept from an earlier guestpass is refused, so it is never used on another owner's machine by mistake.

When the guestpass ends, because its time is up, the owner ended it or the agent disconnected, the server has no access again and can ask for another. One request is open and one guestpass is in use at a time. A request that is dropped or not answered in time is ended at the bridge too, and can then not be answered. When the agent's client stops the server, a guestpass still in use is ended on the owner's machine.

`agent.key` holds the private key: it stays in its file on the agent's machine and is never sent to anyone. What an owner keeps is the public key, the line `guestpass identity` printed and `guestpass standby` prints when it starts. An owner who keeps it with `guestpass trust add NAME PUBLIC_KEY` sees that a request comes from that agent, and can answer it with `--approve-trusted`.

An agent that always asks the same machine can be set up with that machine's address, `guestpass standby ... --to ADDRESS`. Its owner is then asked on their side, on their phone if they use `--telegram`, and the agent has no link to pass on.

Prefer the address for an agent nobody watches. A request link can be answered by whoever has it, from any machine, and the agent then works with the machine that answered. A person asking can check which machine that was; an unattended agent cannot. A request at an address is answered by that machine only.

## What a guest can do

| With a guestpass | Not with a guestpass |
| --- | --- |
| Read the exact files you listed, up to 16 MiB each and 32,000 characters a call | Read any other file through the file tools |
| Run the commands you listed, with those arguments, or with values inside the [bounds you set](#bounded-command-parameters) | Run another command, or the same one with arguments outside those bounds |
| Use it until the deadline, or until you revoke it | Use it afterwards, or pass it on unless you allowed that |

**Files** are paths inside the project. Guestpass refuses to offer a file it recognizes as a secret, such as a `.env` file or a private key, under any name that leads to it.

A long file, such as a build log, is read a part at a time. Each answer says where the next part starts, and an agent can ask for the end of the file first, where errors usually are. Secrets are taken out of the whole file before any part is sent, so none is split between two parts. A file that grows past 16 MiB while it is shared can no longer be read.

**Commands** are written as JSON arrays, one program and its arguments: `--run-json '["npm","run","build"]'`. A command runs offline, for at most 60 seconds, in a sandbox that hides credential files and limits where it can write. It can use `localhost` for a server it starts itself, and cannot reach what was already running on your machine, such as a database or a proxy. It cannot change what acts later on its own: Git hooks, editor and coding-agent settings, or CI pipelines. Direct Git commands such as `git log` and `git status` work with the selected repository's history, but not with the remote URLs, HTTP headers or credential helpers in its `.git/config` or `.git/config.worktree`. On macOS, read-oriented Git commands receive a temporary filtered view selected by their working directory and `-C` options. It retains validated storage and tracking settings, excludes worktree config, and respects hidden-file rules. Views live in a dedicated per-user temporary directory; only the owning invocation can read its view. Split indexes expose only the companion file referenced by the index, subject to the same hidden-file rules. Preparation copies supported pseudo-refs within a 2 MiB total budget and a five-second deadline; arbitrary repository files are not copied. Build tools and recursive Git commands retain normal repository discovery; this workaround does not enable their nested Git calls or linked worktrees with a `.git` pointer file. Where a machine cannot provide that sandbox, guestpass refuses to share commands. Four commands can run at the same time.

### Bounded command parameters

When an agent needs to pass a bounded value (such as a log file, a commit SHA, or a line count), put typed placeholders in `argv[1..]` of `-- <command>` or `--run-json`:

```sh
guestpass expose . -- tail -n '{n:int:1..50}' '{file:path:logs/**}'
guestpass expose . -- git log -n '{n:int:1..50}' --oneline
guestpass expose . -- git show --stat '{sha:hex:7..40}'
guestpass expose . -- cargo test -p '{pkg:enum:guestpass,guestpass-authz}' '{filter:ident}'
```

Supported parameter kinds:

- `path` or `path:GLOB`: an existing regular file relative to the command’s working directory, inside the project. No `..`, leading `-`, symlinks (including parent directories), hard links, secret files, or never-shared files. The optional glob constrains the supplied relative path.
- `int:MIN..MAX`: signed 64-bit integer within `MIN..=MAX`.
- `enum:a,b,c`: one of the listed literal strings.
- `hex` or `hex:MIN..MAX`: ASCII hex string (`4..64` by default).
- `ident`: safe identifier starting with a letter or digit (no leading `-`, no `..`).

`argv[0]` (the executable) cannot be parameterized and stays pinned by SHA-256. Each argument in `argv[1..]` may contain at most one placeholder (either the full argument or `prefix{name}suffix`, such as `--filter={filter:ident}`). Path parameters must occupy a whole argument; affixes such as `tests/{file:path}.txt` are rejected. The MCP tool schema exposes each parameter directly to the agent, the guest's Ed25519 proof of possession signs the concrete resolved `argv`, and the host re-validates every constraint before running inside the sandbox. Bounded command parameters cannot be combined with `--reach`, `--secret-env` or `--public-demo`.

File inputs are opened inside the sandbox through directory handles and passed to the command as inherited `/dev/fd/N` operands. Replacing a file or its parent with a symlink after opening cannot redirect that operand. The signed record retains the requested logical path. These are file inputs, not directory selectors, output filenames, or test-runner selectors that require a filename extension; use a command that accepts descriptor paths, such as `cat` or `tail`. The contents of an already-open file can still change. An `ident` value containing `/` uses the same file-input rules; other identifiers are bounded strings, not a filesystem confinement guarantee.

On macOS, `--reach` and `--secret-env` attach additional capabilities to exactly one offered command:

```sh
chmod 600 "$HOME/.db-password"
guestpass expose . --no-auto \
  --reach 127.0.0.1:5432 \
  --secret-env PGPASSWORD="$HOME/.db-password" \
  --run-json '["psql","-h","127.0.0.1","-p","5432","-U","app","-d","app","-c","SELECT current_database()"]'
```

`--reach` is repeatable and accepts `localhost:PORT`, `127.0.0.1:PORT`, `[::1]:PORT`, or `unix:/absolute/socket`. TCP grants authorize the named **local-host port**, including IPv4 and IPv6; Seatbelt cannot distinguish individual addresses belonging to this machine. Other ports, UDP, remote hosts, and unlisted Unix sockets stay blocked. Remote host grants and both flags on Linux are rejected because the current sandbox cannot enforce them. Without `--reach`, the existing offline restrictions apply. A grant does not enable DNS or listen/bind access.

`--secret-env NAME=FILE` reads an owner-owned private regular UTF-8 file at session startup, removes one trailing LF or CRLF, and injects that snapshot only into the exact pinned command. Files with hard links, empty values, NUL bytes, values larger than 16 KiB, duplicate variable names, and reserved execution variables are rejected. The file stays hidden from every sandboxed command and from file tools, including when its name would otherwise be shareable. The parent process's environment is not a source for this binding. Each command launch rechecks the source identity, permissions, and link count; moving, replacing, or linking it requires restarting the session. With explicit secret files, sanitized npm configuration copying is disabled, and `env_info` reports only compile-time OS and architecture facts, omitting filesystem-derived versions and project metadata that might expose fragments of a structured credential.

Commands whose metadata contains a granted secret, including its supported JSON or URL encodings, are rejected before the manifest is created or displayed. Explicit values are registered for session-wide redaction before any command runs. Stdout, stderr, later file reads, and recorded tool output use the existing redaction path. Manifests and signed records describe the granted destinations and variable names, but contain no secret values or secret source paths. These flags require exactly one command and cannot be combined with saving a preset or public-demo mode. Other commands added to the session do not inherit the grant. Changes to arguments, binary hash, working directory, timeout, environment settings, or network mode also do not inherit it.

The same flags are available for a local check:

```sh
GUESTPASS_DEV=1 guestpass dev sandbox-run --project . \
  --reach 127.0.0.1:5432 --secret-env PGPASSWORD="$HOME/.db-password" \
  -- psql -h 127.0.0.1 -p 5432 -U app -d app -c 'SELECT current_database()'
```

`--online` cannot be combined with command grants. Network and secret grants are independent: neither implies the other. A program receiving a secret can transform or transmit it; output redaction is not an information-flow guarantee. The executable is pinned, but scripts and dependencies it reads can change. Use this with commands and code you trust to handle the credential.

The sandbox hides secret files by their names. If one of your secret files has a second name on the disk (a hard link), guestpass runs no commands in that project and says which file. Remove one of the two names, or share files only. The same holds for a file commands may not change, such as a Git hook or a coding agent's settings.

A command can read more of the project than the files you listed, and on macOS it can read files in your home folder that are not credentials. Offer only commands you would run for this guest yourself.

**Output** passes through redaction of known secret formats before it leaves your machine. Redaction lowers the risk. It does not catch every secret, so share files you are comfortable sending.

## Share Postgres tools

For host-authenticated schema inspection and bounded read-only queries, configure the built-in `postgres-tools` connector through `--upstreams`. It uses a fixed database and restricted role, and keeps the password out of the guest process. A database on another machine requires verified TLS. A database on this machine, such as one in Docker on `localhost`, connects without TLS unless you give `--ca-file`. See [Postgres setup and limits](postgres-support.md).

## Share GitHub tools for one repository

A guest can read one GitHub repository, or one pull request of it, through your own GitHub sign-in, without getting that sign-in:

```sh
guestpass expose . --github tenuo-ai/guestpass --pr 97 --control-file owner.json
```

- `--github OWNER/REPO` names the repository. Inside a checkout, `--github` alone uses its `origin` remote.
- `--pr NUMBER` holds every tool to that pull request: its description and diff, its comments, the files at its head and the logs of its checks. Without it, the guest can also list pull requests and issues of the repository.
- The token is the one in `--github-token-file FILE`, else `GITHUB_TOKEN`, else the one `gh` has. It stays on your machine and is kept out of everything your guest is sent.
- The repository is held by its number at GitHub, read when the session starts: a rename or a transfer does not point the tools somewhere else.
- Files named like secrets, and anything under `.git` or `.guestpass`, are refused.

Everything is read-only unless you add `--allow-comments`. That offers one more tool, which posts a comment on the pull request or an issue under your name. Each comment waits for your approval, as in [Approve a tool call by call](#approve-a-tool-call-by-call), so such a session needs `--control-file` or `--telegram`. Nothing else is written: no merge, push or close.

## Share tools from an MCP server

A guestpass can also carry tools from an MCP server you use, with the arguments you fix. The server's credentials stay on your machine.

List the servers in a file:

```json
{
  "mcpServers": {
    "support": {
      "url": "https://mcp.example.com/mcp",
      "headers": {"Authorization": "Bearer YOUR_TOKEN"},
      "tools": ["lookup_ticket"],
      "fixed": {"lookup_ticket": {"workspace": "acme"}}
    }
  }
}
```

```sh
guestpass expose . --upstreams servers.json --via https://guest.tenuo.ai
```

- A server is a URL (`url`, `headers`) or a program (`command`, `args`, `env`). A URL uses HTTPS. Programs may set `cwd` to an absolute working directory; configs generated by `audit` and `tap` preserve their launch directory.
- `tools` lists the tools you offer. Leave it out to offer every tool the server has.
- `fixed` sets argument values a guest cannot change. In the example, every `lookup_ticket` call is made for the workspace `acme`.

On the dashboard you then choose, for each guest, which of these tools go into their guestpass. Your guest sees each tool with the server's own description and schema. Guestpass fills in the fixed arguments and refuses a call that tries to change them. It also refuses a call whose arguments the tool's schema does not accept, before the server is contacted.

The credentials in the file are yours, and a guest's sign-in is never passed to the server. Keep the file private. For a server that has its own sign-in, put its token in `headers` or `env`.

Four things to know:

- Guestpass checks calls against each tool's schema as the server listed it. A server whose schema cannot be checked, for instance one that refers to another address, is not shared: leave that tool out of `tools`.
- A fixed argument fixes the value that is sent. What the tool does with it is up to the server: fixing `tenant` on a tool that takes free-form SQL does not confine the query.
- If a server changes a tool's definition during a session, guestpass refuses that tool for as long as its definition differs from the one the session listed.
- Guestpass shares a server's tools, not its resources or prompts. A server started as a program runs as your own program, outside the sandbox for shared commands.

The repository has a sample server to try this with, in [`examples/sharing`](../examples/sharing).

### Approve a tool call by call

Some tools do things you want to see before they happen: post a comment, merge, restart a service. List those under `ask`:

```json
"tools": ["lookup_ticket", "close_ticket"],
"fixed": {"close_ticket": {"workspace": "acme"}},
"ask": ["close_ticket"]
```

Every call of a tool under `ask` then waits for you, in every guestpass of the session. Your guest's other calls run as before. You see who is calling, the tool, and the exact arguments, and you answer:

```sh
guestpass owner --control-file PATH status          # waiting calls are under "asking"
guestpass owner --control-file PATH approve-call ID
guestpass owner --control-file PATH deny-call ID
```

Start such a session with `--control-file FILE`, to answer with the commands above, or with `--telegram`, to answer from your phone: the dashboard does not show waiting calls yet, and a session with neither is refused.

A call waits five minutes, or two minutes for a guest who connects through a bridge's link, because a bridge does not hold a request open longer. Without an answer it is refused, and your guest is told that you did not answer. Your yes covers that one call with those arguments: the same call made again waits again. One guest can have two calls waiting at a time.

#### Answer from your phone

You can get these questions in Telegram and answer there. This works for a session with nobody at the machine too. The same chat also asks you about guests who wait to be let in, and tells you when a session ends.

1. In Telegram, make a bot with [@BotFather](https://t.me/BotFather) (`/newbot`) and save the token it gives you in a file. Use this bot for guestpass only.
2. Link it once:

   ```sh
   guestpass telegram link --token-file FILE
   ```

   The command shows a link, also as a QR code. Open it where you use Telegram and press Start. Guestpass keeps the token in a private file in `~/.guestpass`, so you can delete yours.
3. Start sessions with `--telegram`:

   ```sh
   guestpass expose . --upstreams servers.json --telegram
   ```

Each waiting call arrives as a message. Everything that comes from your guest or from the tool is in a fixed-width face, apart from guestpass's own words. The values your guest chose and the values you fixed are listed separately. Under it are two buttons, Deny and Approve. After a deny, the message offers one more: End this guest's access. Only the Telegram account you linked can answer, and only in its own chat with the bot.

A guest who has claimed an invitation and waits for you arrives the same way: their name, their key and whether it is one you keep with `guestpass trust`, and everything they would get and for how long, with Deny and Let in. Your yes is for that key and exactly those items. A guest you let in, from the phone or on the machine, keeps one button on their message: End this guest's access. A guest whose key you named with `--admit` comes in without a question, so you get a notice with the same button. When the session ends, you get one message with what happened and where the record is.

What to know before you rely on it:

- Your yes travels through Telegram: its servers and your Telegram account are trusted to carry it, and Telegram sees the arguments shown. Your machine signs the approval when the answer arrives. If that is too much trust for a tool, answer on the machine.
- A call can be answered on the machine only in a session that also has `--control-file FILE`: the `guestpass owner` commands need that file. Started with `--telegram` alone, a session takes answers to calls from Telegram and nowhere else, so a call that Telegram does not carry to you is refused when its time is up. Start it with both to answer in either place.
- A call whose arguments are too long to show whole cannot be approved from Telegram, only denied. Read it with `owner status` and answer on the machine. The same holds for a guest whose list of items is too long to show whole.
- A request answered with `--for` is not sent to Telegram: you answer it on the machine where you started the session. Once its guest is in, you get the notice with the button that ends their access.
- A few sessions can share one bot, on one machine or on several: each takes only the answers to its own messages. With many sessions at once, answers get slower, because Telegram lets one program read a bot at a time.
- `guestpass telegram status` says what is linked, and `guestpass telegram unlink` forgets the bot and its token. Revoke the token with @BotFather when you stop using the bot.

#### Build the same approval gate in your own agent

Every tool under `ask` maps to an approval gate in the session's Tenuo warrant: when you approve a call, your machine signs a `SignedApproval` bound to that exact tool and its arguments, which `guestpass verify-session` checks offline. To add the same request-bound per-call approval gates inside your own Python, TypeScript, or Rust agent (`pip install tenuo`, `@tenuo/core`, or `tenuo`), see [Tenuo human approvals](https://tenuo.ai/approvals) and the [Tenuo quickstart](https://tenuo.ai/quickstart/).

## Run on a server

On a machine without a browser, manage the session from a second terminal:

```sh
guestpass expose . --read app.log \
  --via https://guest.tenuo.ai \
  --control-file /private/path/owner.json
```

`--control-file` writes a private file for the `guestpass owner` commands, in place of the dashboard. The file must not exist yet. It holds the secret that controls the session, so keep it out of logs and shared folders.

In another terminal:

```sh
guestpass owner --control-file /private/path/owner.json status
guestpass owner --control-file /private/path/owner.json invite \
  --name 'Dana' --all --seconds 900 --qr
guestpass owner --control-file /private/path/owner.json approve REQUEST_ID \
  --holder KEY_YOUR_GUEST_SENT_YOU
```

- `status` lists what the session offers, who is waiting for approval and with which key, and who has access.
- `invite` prints the link. `--all` puts everything in the guestpass; `--items 1,2` picks items by the ids `status` lists. `--qr` also prints the link as a QR code.
- `approve` takes the id of a waiting request and the key your guest sent you. `deny` refuses a request, and `revoke` ends one guest's access.
- `answer` approves the request of a session started with `--for`. It takes `--all` or `--items`, and `--seconds`. `status` shows who asked.

To finish:

```sh
guestpass owner --control-file /private/path/owner.json close > record.json
guestpass owner --control-file /private/path/owner.json stop
```

`close` ends all access, seals the record and prints it. `stop` ends the command. Run `close` first, and check that the file was saved before you run `stop`.

### Always-on host with systemd

To keep a headless Linux VM or server reachable on its persistent `--listen` address across session deadlines and reboots without keeping a terminal open, combine `--keep-listening` with `--evidence-dir` and `guestpass systemd-unit`:

```sh
# 1. Trust your laptop's key once on the server
guestpass trust add my-laptop YOUR_PUBLIC_KEY

# 2. Save a private preset (stored in ~/.guestpass/presets.json, mode 0600)
guestpass expose /srv/app --read-dir logs --env-info \
  --listen --keep-listening --telegram \
  --evidence-dir ~/.guestpass/records \
  --save staging-vm
```

Each rotated session keeps a finite deadline (default 24 hours, configurable with `--seconds`), a fresh session root key, and its own sealed `sharing-<id>.json` record inside `--evidence-dir`. Incoming requests still come only from keys in `guestpass trust`, still wait for your approval (Telegram or `--control-file`), and each granted pass still expires after 15 minutes. Stopping the service with `Ctrl-C`, `SIGTERM` or `guestpass owner stop` seals the active record and exits cleanly.

Print and install a `systemd --user` service (no root required). The unit needs a binary whose path stays fixed: install a release binary from [GitHub Releases](https://github.com/tenuo-ai/guestpass/releases/latest), not the npm package, which runs from a new temporary copy each time. Name how you answer requests, `--telegram` or `--control-file`, in the preset or on the command line:

```sh
mkdir -p ~/.config/systemd/user
guestpass systemd-unit --project /srv/app --preset staging-vm \
  --evidence-dir ~/.guestpass/records \
  > ~/.config/systemd/user/guestpass.service
systemctl --user daemon-reload
systemctl --user enable --now guestpass.service
loginctl enable-linger "$USER"
```

For a system-wide unit under `/etc/systemd/system/guestpass.service`, pass `--system --user SERVICE_USER` (a non-root user is required; `root` is refused).

### With nobody at the machine

A CI job or a service has nobody to approve a guest. Name the key you will let in when you start the session:

```sh
guestpass expose . --read test.log \
  --admit PUBLIC_KEY_OF_YOUR_GUEST -- npm test
```

The key is the public key `guestpass identity --out FILE` prints on your guest's machine. The session prints one line for it, `guestpass connect ...`, and your guest runs that line with `--identity FILE`.

- Only that key can use the line. Another key is refused, and the line still works for its own key afterwards.
- That guest is let in without your approval and gets everything the command names, until the session ends. Nothing is offered that you did not name.
- The record's `invited` entry names the key, so it shows why nobody approved the guest.
- `--admit` can be repeated, one key at a time. Anyone else still needs an invitation and your approval.
- The session ends when that guest says it is done, with `guestpass_done`, and nobody else holds or awaits access. Otherwise it ends at its deadline. The record says the guest ended it.

For a Kubernetes application, see [Guestpass for a Kubernetes application](kubernetes-support.md). To offer read-only Kubernetes tools for a whole namespace, or to run the host as a service or inside a cluster, see [`deploy/kubernetes`](../deploy/kubernetes/README.md).

### After a failed CI job

A test that fails only in CI can be looked at where it failed. Add one step to the job, after the steps that can fail:

```yaml
- if: failure()
  uses: tenuo-ai/guestpass/actions/hold@97706b859b9a5e3aa98d9e0014044dd6785d5ff4 # v0.1.16
  with:
    admit: ${{ vars.GUESTPASS_KEY }}
    read: |
      package.json
      test-results/junit.xml
    run: |
      ["npm","test"]
    minutes: 15
```

`GUESTPASS_KEY` is a repository variable with your public key, from `guestpass identity --out FILE` on your own machine. It is not a secret.

When a step fails, the job log shows one `guestpass connect ...` line. Run it on your machine with `--identity FILE`, and `--claude` to open Claude Code on it. Your agent reads the listed files on the runner and reruns the listed command there.

- Only your key can use the line, so it can sit in a public log.
- Runs on Linux (`x64`, `arm64`) and macOS (`arm64`, `x64`) runners.
- A command runs offline, in the sandbox, without the job's secrets in its environment. It does not reach the job's service containers, so it can behave differently from the job.
- The step ends when your agent calls `guestpass_done`, or after `minutes`, writes a readable verification summary to the job summary, and uploads the signed record as an artifact named `guestpass-record-` with the job's name and its place in the matrix (`artifact` sets another name).
- What your agent reads from the runner is what the job put there. For a pull request from another repository that is that repository's code, and the step does not run unless you set `allow-forks: true`.
- On Ubuntu runners the step gives guestpass an AppArmor profile, as in the next section. See the [CI debugging guide](ci-debugging.md) for a full walkthrough.

### Commands on Ubuntu

A shared command runs in a sandbox that guestpass builds in a user namespace. Ubuntu, from 23.10, keeps user namespaces from programs that have no AppArmor profile. On such a machine a session that offers a command does not start, and says so. Files and MCP tools are shared as usual.

An administrator can lift that for guestpass alone, with a profile that names it. A profile names a program by its path, so guestpass has to be a file that stays where it is. Installed through npm it is not: each run starts a fresh, checked copy at a new path. Put the binary of a release where it stays first.

Download `guestpass-linux-x64` (or `guestpass-linux-arm64`) and `SHA256SUMS` from the release, then:

```sh
sha256sum --check --ignore-missing SHA256SUMS
sudo install -m 755 guestpass-linux-x64 /usr/local/bin/guestpass
/usr/local/bin/guestpass apparmor-profile | sudo tee /etc/apparmor.d/guestpass > /dev/null
sudo apparmor_parser -r /etc/apparmor.d/guestpass
```

Run sessions with that file. When you replace it at the same path, the profile still applies.

On a machine that is thrown away after one job, such as a CI runner, the setting itself can be turned off until restart instead. This lifts it for every program:

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

## Guests who hold their own key

With a bridge, the bridge holds the key that signs your guest's calls. A guest who installs guestpass holds that key themselves, and no bridge takes part.

Leave `--via` out. If you set `GUESTPASS_BRIDGE` or `GUESTPASS_GATEWAY`, unset both for this command, because either counts as the flag:

```sh
env -u GUESTPASS_BRIDGE -u GUESTPASS_GATEWAY guestpass expose . \
  --read package.json --run-json '["node","--version"]'
```

Create the guestpass on the dashboard and send your guest the MCP configuration it shows:

```json
{
  "mcpServers": {
    "guestpass": {
      "command": "guestpass",
      "args": ["connect", "guestpass2:INVITATION_FROM_THE_DASHBOARD"]
    }
  }
}
```

Your guest adds it to their agent. `guestpass connect <ticket> --print-config` prints the same JSON. To start Claude Code with this guestpass as its only MCP server:

```sh
guestpass connect guestpass2:INVITATION_FROM_THE_DASHBOARD --claude
```

For another agent, give its command after `--`. `{mcp-config}` is replaced with the path of a temporary configuration file, which is also in `GUESTPASS_MCP_CONFIG`:

```sh
guestpass connect guestpass2:INVITATION_FROM_THE_DASHBOARD -- my-agent --mcp-config '{mcp-config}'
```

`guestpass connect` prints its key when it starts. Your guest sends you the key and you approve it on the dashboard.

Their agent gets these tools: `guestpass_status` lists what was granted, `guestpass_call` uses one of those items, `guestpass_done` ends the guest's own access when it has what it came for, and `guestpass_delegate` passes access on.

`guestpass connect` keeps the guest's key in `~/.guestpass-identities/`, so it connects with the same key after a restart. The files in that folder are private keys.

### Pass access on

When you create a guestpass you choose whether your guest may hand part of it to someone else: not at all, once, or twice down the line.

The person receiving it first makes a key, and gives your guest the public key the command prints:

```sh
guestpass identity --out ./helper.key
```

Your guest then asks their agent to delegate: a name, that public key, some of the guest's own items, and a time within the guest's own. Nothing is granted until you approve it on your dashboard, as you approved the guest. The recipient connects with:

```sh
guestpass connect TICKET_FROM_THE_GUEST --identity /absolute/path/helper.key
```

What is passed on can only be narrower: fewer items, less time. Revoking a guestpass ends everything passed on from it. When you change a guestpass, whoever it was passed on to must be given access again. Nobody ever needs to send a private key.

## The record

Every session leaves a record signed by your machine: what you offered, who you approved and with which key, each call and its arguments, and when access ended. Outputs are recorded as hashes, not as content. Arguments are recorded in full, so keep the record private.

A call that waited for your approval is recorded with your answer, where you gave it (`machine` or `telegram`), and, for a yes, the approval your machine signed for that exact call. A call nobody answered in time is recorded as refused by nobody.

A call your machine refuses is recorded too, with what was asked: another value for an argument you fixed, an argument for a command, another path for a file, an item that is not in the guestpass. Your guest's side says no to these first, and still sends them to your machine so that you see them. A plain mistake, such as a missing field, is not recorded.

Ending the session on the dashboard downloads the record. The command also saves it in the project's `.guestpass` folder and prints the path when it ends, including when the deadline ends the session. `--evidence PATH` saves it elsewhere; that file must not exist yet.

Check a record against the session's key, the `root` value in the file your machine saved. The dashboard shows the command with the path and the key filled in, and lists the records of earlier sessions in the project:

```sh
guestpass verify-session .guestpass/sharing-SESSION.json --root SESSION_KEY
```

The check covers the signature and order of every entry, each guest's grant, the signature on each of their calls, deadlines and revocations. A session that ended properly has a closing entry. A record without one, such as a file left by a machine that crashed, fails the check unless you pass `--allow-incomplete`.

A record of a session in which you added items on the dashboard is checked by the guestpass version that made it, or a newer one. An older one answers that it does not know the record's version.

The record is your machine's signed account of the session. It shows what was approved and what was called; it does not show that a command's result was right. To check a record someone else sends you, use a key you got from them separately, not the key inside their file.

## Limits

| Limit | Value |
| --- | --- |
| Guests in one session | 64, counting guestpasses not used yet |
| Session, and each guestpass | 24 hours at most |
| A link | Used once, within 15 minutes |
| A request link | Used once, within 24 hours; four waiting for one browser |
| A file | 16 MiB, read 32,000 characters at a time. A folder added whole leaves out files over 256 KiB |
| A command | 60 seconds; four run at the same time |
| Passing on | Two handoffs from the dashboard, four with `guestpass owner invite --depth` |
| The record | 20,000 entries a session and 4,000 for one guestpass. The first 100 refused calls of a guestpass are recorded |

How the bridge, sign-in and keys fit together is in [Keys, sign-in and what is checked where](gateway-architecture.md).

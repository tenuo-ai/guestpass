# guestpass

**Invite an AI agent to debug on your machine.**

Send the person helping you a guestpass: a link that lets their AI agent read
the files and run the commands you pick, for as long as you allow. You approve
who connects, watch every call, end access when you like, and keep a signed
record of the session. No installation is required on their side.

Try both sides of a session on a sample project. It takes about a minute, and
nothing leaves your machine:

    npx @tenuo/guestpass demo

Then share from the project that fails:

    npx @tenuo/guestpass expose . --gateway https://guest.tenuo.ai --open -- npm run build

The command opens a private dashboard on your machine. Pick what your guest may
use, send them the link, and approve them when they open it.

Guides are at [guest.tenuo.ai/guides](https://guest.tenuo.ai/guides), and the
source is at [github.com/tenuo-ai/guestpass](https://github.com/tenuo-ai/guestpass).
Guestpass runs on macOS and Linux, x64 and arm64.

## When a repository's bot asks you to share

Run the command it posted, in the project the issue is about:

    npx @tenuo/guestpass@VERSION share owner/repo#123

You see and approve every file and command first, watch every call, and review
the bot's diagnosis before anything is posted. Ctrl-C ends the session at any
time.

## What this package does

It has no dependencies and no install scripts. npm installs the one
`@tenuo/guestpass-<platform>` package that matches your machine (macOS or Linux, x64
or arm64). Before running it, `bin/guestpass.js` checks the binary's SHA-256
against `checksums.json`, taken from the GitHub release's `SHA256SUMS`, and
refuses to run a binary that does not match. Each binary also has a build
provenance attestation:

    gh attestation verify node_modules/@tenuo/guestpass-<platform>/bin/guestpass -R tenuo-ai/guestpass

guestpass will never ask you to: enter a password, token or one-time code; sign
in or authorize an app; install an extension or download a file; paste from
your clipboard; run `curl … | sh`, `sudo`, or any command other than
`guestpass`; turn off a security feature; or continue a conversation in
private messages.

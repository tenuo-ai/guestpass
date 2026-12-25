# guestpass

**Give your agent part of another machine.**

The files, commands and tools you list, and nothing else: no shell, no copied
secrets. Debug a failing CI job on the runner itself, or let an agent in a
container use your laptop's tools. Every session produces a signed record.

    npm install -g @tenuo/guestpass
    guestpass demo

`guestpass demo` runs a whole session on a sample project: it opens the
dashboard, a script plays the agent, and nothing is sent anywhere. Works on
macOS and Linux (`x64`, `arm64`) with Claude Code, Cursor and any MCP client.
No account required.

![Guestpass macOS menu-bar app showing a project approval card with exact files and commands, plus live session activity.](https://raw.githubusercontent.com/tenuo-ai/guestpass/main/docs/media/mac-app-demo.gif)

## Run your agent unattended in a container, with your laptop's tools

Run your agent without permission prompts in Docker or on a VPS, and let it use
the files, commands and local MCP servers you list on your laptop. Your
credentials stay on your laptop.

    # On your laptop (once): prints a 6-digit pairing code
    guestpass pair

    # In the container or VPS (once), with its MCP clients stopped
    guestpass join 605-271 --name my-box --claude --clients-stopped

    # On your laptop: share a project
    guestpass expose . --read package.json --listen -- npm test

[Container and VPS guide](https://guest.tenuo.ai/guides/throwaway-box)

## Debug the CI job that only fails on the runner

When a Linux or macOS GitHub Actions job fails, the hold step keeps the runner
up for your agent. Your agent reads the files you listed and reruns the exact
commands you listed, offline and without the job's secrets. The step ends with
a summary on the job page and a signed record.

    - if: failure()
      uses: tenuo-ai/guestpass-hold@vVERSION
      with:
        admit: ${{ vars.GUESTPASS_KEY }}
        list: .
        read: test-results/failure.json
        run: '["npm","test"]'

`guestpass identity` makes your agent's key and prints the line that sets
`GUESTPASS_KEY`. [CI debugging guide](https://guest.tenuo.ai/guides/ci-debugging)

More use cases and all guides are at
[guest.tenuo.ai/guides](https://guest.tenuo.ai/guides), and the source is at
[github.com/tenuo-ai/guestpass](https://github.com/tenuo-ai/guestpass).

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

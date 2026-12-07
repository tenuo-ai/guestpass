# Guestpass for macOS

Native SwiftUI menu-bar and utility-window companion for the `guestpass` CLI (macOS 14+, Apple Silicon and Intel).

## Features

- **6-digit and direct pairing:** Pairs remote VPS boxes and containers via `guestpass pair` with 3-word commit-reveal confirmation.
- **Local Docker auto-pair:** Lists running local Docker containers and pairs them via `docker exec -i`, with explicit stopped-client acknowledgment and confirmation of both sides of the exchange.
- **Saved project presets:** Toggle switches backed directly by `~/.guestpass/presets.json` (`0600`), plus one-click web sharing (`--via https://guest.tenuo.ai`).
- **Local MCP server sharing:** Discovers MCP servers configured in Claude Code (`~/.claude.json`) and Cursor (`~/.cursor/mcp.json`), probes stdio tool lists, lets you pick exact tools and per-call approval gates, and writes private `0600` configs under `~/.guestpass/upstreams/`.
- **Native approvals & Touch ID:** macOS notifications, inline approval cards for incoming knocks and per-call `"ask"` tools, optional Touch ID authentication, and a live activity stream with offline receipt verification.
- **Automatic terminal session attach:** Interactive `guestpass expose` runs started in a terminal register a private `0600` descriptor under `~/.guestpass/sessions/<pid>.json` (removed on exit) so the menu-bar app attaches automatically for approvals, countdowns, and revocation.
- **Global shortcut & deep links:** `Control + Option + Command + G` brings Guestpass to the front from any app. Registers `guestpass://pair` and `guestpass://answer?link=...` for handoff from `https://guest.tenuo.ai`.

## Build and install locally

```sh
cargo build --release --bin guestpass
./apps/macos/build.sh --bundle-cli target/release/guestpass --install
open ~/Applications/Guestpass.app
```

`--install` copies `Guestpass.app` into `~/Applications` and registers the `guestpass://` URL scheme with macOS LaunchServices (macOS ignores URL handlers for `.app` bundles located in `/tmp`).

To create a signed `.dmg` with an Apple Developer ID certificate:

```sh
./apps/macos/build.sh \
  --bundle-cli target/release/guestpass \
  --sign-id "Developer ID Application: Your Name (TEAMID)" \
  --dmg
```


Run the macOS regression suite with `bash apps/macos/test.sh`. It covers preset validation and locking, bounded MCP initialization, and session-process replacement. Named presets retain their project directory; legacy named presets prompt for a folder before launch.

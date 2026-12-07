# Guestpass for macOS

Native SwiftUI menu-bar and utility-window companion for the `guestpass` CLI (macOS 14+, Apple Silicon and Intel).

## Features

- **6-digit and direct pairing:** Pairs remote VPS boxes and containers via `guestpass pair` with 3-word commit-reveal confirmation.
- **Local Docker auto-pair:** Lists running local Docker containers and pairs them in one click via `docker exec`.
- **Saved project presets:** Toggle switches backed directly by `~/.guestpass/presets.json` (`0600`), plus one-click web sharing (`--via https://guest.tenuo.ai`).
- **Local MCP server sharing:** Discovers MCP servers configured in Claude Code (`~/.claude.json`) and Cursor (`~/.cursor/mcp.json`), probes stdio tool lists, lets you pick exact tools and per-call approval gates, and writes private `0600` configs under `~/.guestpass/upstreams/`.
- **Native approvals & Touch ID:** macOS notifications, inline approval cards for incoming knocks and per-call `"ask"` tools, optional Touch ID authentication, and a live activity stream with offline receipt verification.
- **Global shortcut & deep links:** `Control + Option + Command + G` brings Guestpass to the front from any app. Registers `guestpass://pair` and `guestpass://answer?link=...` for handoff from `https://guest.tenuo.ai`.

## Build locally

```sh
cargo build --release --bin guestpass
./apps/macos/build.sh --bundle-cli target/release/guestpass
open apps/macos/build/Guestpass.app
```

The app is built for this Mac's architecture; pass `--arch universal` for one that runs on Apple Silicon and Intel. A CLI supplied with `--bundle-cli` must support every requested architecture: the `cargo build` command above produces a native-only CLI, so a universal app requires a universal CLI with both `arm64` and `x86_64` slices. Its version is the workspace version in `Cargo.toml`. CI builds a universal app on every pull request and keeps the unsigned build for seven days as the `Guestpass-macos-unsigned` artifact.

To create a signed `.dmg` with an Apple Developer ID certificate:

```sh
./apps/macos/build.sh \
  --bundle-cli target/release/guestpass \
  --sign-id "Developer ID Application: Your Name (TEAMID)" \
  --dmg
```

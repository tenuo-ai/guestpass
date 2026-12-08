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

The app is built for this Mac's architecture; pass `--arch universal` for one that runs on Apple Silicon and Intel. A CLI supplied with `--bundle-cli` must support every requested architecture: the `cargo build` command above produces a native-only CLI, so a universal app requires a universal CLI with both `arm64` and `x86_64` slices. Its version is the workspace version in `Cargo.toml`. CI builds a universal app on every pull request and keeps the ad-hoc-signed build (not notarized for distribution) for seven days as the `Guestpass-macos-unsigned` artifact.

To create a signed `.dmg` with an Apple Developer ID certificate:

```sh
./apps/macos/build.sh \
  --bundle-cli target/release/guestpass \
  --sign-id "Developer ID Application: Your Name (TEAMID)" \
  --dmg
```


Run the macOS regression suite with `bash apps/macos/test.sh`. It covers preset validation and locking, bounded MCP initialization, and session-process replacement. Named presets retain their project directory; legacy named presets prompt for a folder before launch.

## App icon

`Resources/AppIcon.icns` is made from `Resources/AppIcon.svg`, the guestpass mark from `docs/media/guestpass-logo-light.svg` on a paper tile. After changing the SVG, render it at 16, 32, 128, 256, 512 and 1024 px into an `AppIcon.iconset` folder (`icon_16x16.png`, `icon_16x16@2x.png` and so on) and run `iconutil -c icns AppIcon.iconset -o apps/macos/Resources/AppIcon.icns`.

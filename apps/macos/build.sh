#!/usr/bin/env bash
set -euo pipefail

# Build Guestpass.app (native SwiftUI macOS menu-bar + window app).
# Usage:
#   ./apps/macos/build.sh [--out DIR] [--bundle-cli PATH] [--sign-id IDENTITY] [--dmg] [--install]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/build"
BUNDLE_CLI=""
SIGN_ID="-"
MAKE_DMG=0
INSTALL_APP=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2 ;;
    --bundle-cli) BUNDLE_CLI="$2"; shift 2 ;;
    --sign-id) SIGN_ID="$2"; shift 2 ;;
    --dmg) MAKE_DMG=1; shift ;;
    --install) INSTALL_APP=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

APP="${OUT_DIR}/Guestpass.app"
MACOS="${APP}/Contents/MacOS"
RESOURCES="${APP}/Contents/Resources"
MODULE_CACHE="${OUT_DIR}/module-cache"

rm -rf "$APP"
mkdir -p "$MACOS" "$RESOURCES" "$MODULE_CACHE"

cat > "${APP}/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>Guestpass</string>
  <key>CFBundleIdentifier</key>
  <string>ai.tenuo.guestpass.mac</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Guestpass</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.12</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>LSUIElement</key>
  <false/>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>ai.tenuo.guestpass.url</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>guestpass</string>
      </array>
    </dict>
  </array>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key>
    <true/>
  </dict>
</dict>
</plist>
EOF

ARCH="$(uname -m)"
TARGET="${ARCH}-apple-macos14.0"

swiftc \
  -O \
  -module-cache-path "$MODULE_CACHE" \
  -target "$TARGET" \
  -framework AppKit \
  -framework SwiftUI \
  -framework Carbon \
  -framework LocalAuthentication \
  -framework UserNotifications \
  "${SCRIPT_DIR}/Sources/Models.swift" \
  "${SCRIPT_DIR}/Sources/Safety.swift" \
  "${SCRIPT_DIR}/Sources/HotKeyManager.swift" \
  "${SCRIPT_DIR}/Sources/GuestpassController.swift" \
  "${SCRIPT_DIR}/Sources/PopoverView.swift" \
  "${SCRIPT_DIR}/Sources/GuestpassApp.swift" \
  -o "${MACOS}/Guestpass"

if [[ -n "$BUNDLE_CLI" ]]; then
  install -m 0755 "$BUNDLE_CLI" "${RESOURCES}/guestpass"
fi

if [[ "$SIGN_ID" == "-" ]]; then
  codesign --force --deep --sign - "$APP"
else
  codesign --force --deep --options runtime --timestamp --sign "$SIGN_ID" "$APP"
fi

echo "Built ${APP} ($(du -sh "$APP" | awk '{print $1}'))"

LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [[ "$INSTALL_APP" -eq 1 ]]; then
  DEST_DIR="${HOME}/Applications"
  DEST_APP="${DEST_DIR}/Guestpass.app"
  mkdir -p "$DEST_DIR"
  SRC_CANON="$(cd "$(dirname "$APP")" && pwd)/$(basename "$APP")"
  DEST_CANON="$(cd "$DEST_DIR" && pwd)/Guestpass.app"
  if [[ "$SRC_CANON" != "$DEST_CANON" ]]; then
    rm -rf "$DEST_APP"
    cp -R "$APP" "$DEST_APP"
  fi
  if [[ -x "$LSREGISTER" ]]; then
    "$LSREGISTER" -f "$DEST_APP" >/dev/null 2>&1 || true
  fi
  echo "Installed ${DEST_APP} and registered guestpass:// URL scheme"
else
  case "$APP" in
    /tmp/*|/private/tmp/*)
      echo "Note: macOS LaunchServices does not register guestpass:// links for apps inside /tmp. Re-run with --install to copy to ~/Applications/Guestpass.app."
      ;;
  esac
fi

if [[ "$MAKE_DMG" -eq 1 ]]; then
  DMG="${OUT_DIR}/Guestpass.dmg"
  rm -f "$DMG"
  hdiutil create -volname "Guestpass" -srcfolder "$APP" -ov -format UDZO "$DMG" >/dev/null
  echo "Created ${DMG} ($(du -sh "$DMG" | awk '{print $1}'))"
fi


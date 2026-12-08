#!/usr/bin/env bash
set -euo pipefail

# Build Guestpass.app (native SwiftUI macOS menu-bar + window app).
# Usage:
#   ./apps/macos/build.sh [--out DIR] [--arch arm64|x86_64|universal]
#                         [--bundle-cli PATH] [--sign-id IDENTITY]
#                         [--dmg] [--dmg-name NAME] [--install]
#
# --arch defaults to this Mac's architecture. The app's version is the
# workspace version in Cargo.toml.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${SCRIPT_DIR}/build"
ARCH="$(uname -m)"
BUNDLE_CLI=""
SIGN_ID="-"
MAKE_DMG=0
DMG_NAME="Guestpass.dmg"
INSTALL_APP=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --bundle-cli) BUNDLE_CLI="$2"; shift 2 ;;
    --sign-id) SIGN_ID="$2"; shift 2 ;;
    --dmg) MAKE_DMG=1; shift ;;
    --dmg-name) DMG_NAME="$2"; shift 2 ;;
    --install) INSTALL_APP=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$DMG_NAME" in
  ""|.dmg|*/*|*..*)
    echo "Invalid --dmg-name: $DMG_NAME (must be a plain filename)" >&2
    exit 2
    ;;
  *.dmg) ;;
  *) DMG_NAME="${DMG_NAME}.dmg" ;;
esac

case "$ARCH" in
  arm64|x86_64) ARCHS=("$ARCH") ;;
  universal) ARCHS=(arm64 x86_64) ;;
  *) echo "Unknown --arch: $ARCH (arm64, x86_64 or universal)" >&2; exit 2 ;;
esac

if [[ -n "$BUNDLE_CLI" ]] && ! lipo "$BUNDLE_CLI" -verify_arch "${ARCHS[@]}"; then
  echo "Bundled CLI must support all requested architectures: ${ARCHS[*]} ($BUNDLE_CLI)" >&2
  exit 1
fi

VERSION="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "${REPO_DIR}/Cargo.toml")"
if [[ -z "$VERSION" ]]; then
  echo "No workspace version in ${REPO_DIR}/Cargo.toml" >&2
  exit 1
fi

APP="${OUT_DIR}/Guestpass.app"
MACOS="${APP}/Contents/MacOS"
RESOURCES="${APP}/Contents/Resources"
MODULE_CACHE="${OUT_DIR}/module-cache"

rm -rf "$APP"
mkdir -p "$MACOS" "$RESOURCES" "$MODULE_CACHE"

cat > "${APP}/Contents/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>Guestpass</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>ai.tenuo.guestpass.mac</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Guestpass</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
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

SOURCES=("${SCRIPT_DIR}"/Sources/*.swift)

SLICES=()
for arch in "${ARCHS[@]}"; do
  slice="${OUT_DIR}/Guestpass-${arch}"
  swiftc \
    -O \
    -module-cache-path "$MODULE_CACHE" \
    -target "${arch}-apple-macos14.0" \
    -framework AppKit \
    -framework SwiftUI \
    -framework Carbon \
    -framework LocalAuthentication \
    -framework UserNotifications \
    "${SOURCES[@]}" \
    -o "$slice"
  SLICES+=("$slice")
done
lipo -create "${SLICES[@]}" -output "${MACOS}/Guestpass"
rm -f "${SLICES[@]}"

# Made from Resources/AppIcon.svg; README.md says how to make it again.
install -m 0644 "${SCRIPT_DIR}/Resources/AppIcon.icns" "${RESOURCES}/AppIcon.icns"

if [[ -n "$BUNDLE_CLI" ]]; then
  install -m 0755 "$BUNDLE_CLI" "${RESOURCES}/guestpass"
fi

# Sign nested Mach-O executables explicitly before signing the outer bundle
# (Apple notarization requires inside-out signing rather than --deep).
if [[ "$SIGN_ID" == "-" ]]; then
  if [[ -f "${RESOURCES}/guestpass" ]]; then
    codesign --force --sign - "${RESOURCES}/guestpass"
  fi
  codesign --force --sign - "$APP"
else
  if [[ -f "${RESOURCES}/guestpass" ]]; then
    codesign --force --options runtime --timestamp --sign "$SIGN_ID" "${RESOURCES}/guestpass"
  fi
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP"
fi
codesign --verify --deep --strict "$APP"

echo "Built ${APP} ($(du -sh "$APP" | awk '{print $1}'))"

LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [[ "$INSTALL_APP" -eq 1 ]]; then
  DEST_DIR="${HOME}/Applications"
  DEST_APP="${DEST_DIR}/Guestpass.app"
  mkdir -p "$DEST_DIR"
  SRC_CANON="$(cd "$(dirname "$APP")" && pwd -P)/$(basename "$APP")"
  DEST_CANON="$(cd "$DEST_DIR" && pwd -P)/Guestpass.app"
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
  DMG="${OUT_DIR}/${DMG_NAME}"
  DMG_STAGE="$(mktemp -d "${OUT_DIR}/dmg-stage.XXXXXX")"
  cleanup_dmg_stage() { rm -rf "$DMG_STAGE"; }
  trap cleanup_dmg_stage EXIT
  cp -R "$APP" "${DMG_STAGE}/Guestpass.app"
  ln -s /Applications "${DMG_STAGE}/Applications"
  rm -f "$DMG"
  hdiutil create -volname "Guestpass" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG" >/dev/null
  rm -rf "$DMG_STAGE"
  trap - EXIT
  if [[ "$SIGN_ID" != "-" ]]; then
    codesign --force --timestamp --sign "$SIGN_ID" "$DMG"
    codesign --verify --verbose=1 "$DMG"
  fi
  echo "Created ${DMG} ($(du -sh "$DMG" | awk '{print $1}'))"
fi

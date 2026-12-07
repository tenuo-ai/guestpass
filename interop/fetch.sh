#!/usr/bin/env bash
# Downloads the binary for this machine of each past release the harness
# runs against into releases/<tag>/guestpass, checked against the release's
# SHA256SUMS, after checking the release speaks this build's wire version.
# Needs `gh` signed in to an account that can read the repository (in CI,
# GH_TOKEN). Prints the binaries' paths, for the harness's arguments.
set -euo pipefail

# Add past public release tags with the same wire version once shipped, e.g.:
# TAGS=(v0.1.10)
TAGS=()
here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(git -C "$here" rev-parse --show-toplevel)"
repo="${GUESTPASS_REPO:-tenuo-ai/guestpass}"

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) asset=guestpass-macos-arm64 ;;
  Darwin-x86_64) asset=guestpass-macos-x64 ;;
  Linux-x86_64) asset=guestpass-linux-x64 ;;
  Linux-aarch64) asset=guestpass-linux-arm64 ;;
  *) echo "no release binary for $(uname -s) $(uname -m)" >&2; exit 1 ;;
esac

ours="$(tr -d '[:space:]' < "$repo_root/actions/triage/WIRE")"
for tag in ${TAGS[@]+"${TAGS[@]}"}; do
  out="$here/releases/$tag"
  rm -rf "$out"
  mkdir -p "$out"
  wire="$(gh api "repos/$repo/contents/actions/triage/WIRE?ref=$tag" -H "Accept: application/vnd.github.raw" | tr -d '[:space:]')"
  if [ "$wire" != "$ours" ]; then
    echo "$tag speaks wire version $wire, this build $ours: drop it from the harness" >&2
    exit 1
  fi
  gh release download "$tag" -R "$repo" -p "$asset" -p SHA256SUMS -D "$out" >&2
  (cd "$out" && grep " $asset\$" SHA256SUMS | shasum -a 256 -c - >&2)
  mv "$out/$asset" "$out/guestpass"
  chmod +x "$out/guestpass"
  echo "$tag: $("$out/guestpass" --version)" >&2
  echo "$out/guestpass"
done

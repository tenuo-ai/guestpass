#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/module-cache
swiftc -module-cache-path build/module-cache -target "$(uname -m)-apple-macos14.0" \
  -framework AppKit -framework LocalAuthentication -framework UserNotifications \
  Sources/Models.swift Sources/Safety.swift Sources/GuestpassController.swift Tests/RegressionTests.swift \
  -o build/regression-tests
build/regression-tests

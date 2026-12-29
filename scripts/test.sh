#!/bin/bash
# Runs the tests. With the Command Line Tools alone, `swift test` sometimes does not find the compiler
# plugin behind @Test and fails at random ("TestingMacros not found"), so its folder is passed explicitly.
set -euo pipefail
cd "$(dirname "$0")/.."
plugins="$(dirname "$(xcrun --find swift)")/../lib/swift/host/plugins/testing"
if [ -d "$plugins" ]; then exec swift test -Xswiftc -plugin-path -Xswiftc "$plugins" "$@"; fi
exec swift test "$@"

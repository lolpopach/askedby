#!/bin/bash
# Downloads a whoasked release, checks its SHA-256 and copies one file to a bin folder. Needs no sudo.
#   PREFIX=/somewhere   install to /somewhere/bin (default: ~/.local)
#   VERSION=0.1.0       install this version
set -euo pipefail
version="${VERSION:-0.1.0}"
bin="${PREFIX:-$HOME/.local}/bin"
base="${WHOASKED_BASE_URL:-https://github.com/lolpopach/whoasked/releases/download/v$version}"
name="whoasked-$version-macos-universal"

[ "$(uname)" = Darwin ] || { echo "whoasked works only on macOS." >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL "$base/$name.tar.gz" -o "$tmp/$name.tar.gz"
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
(cd "$tmp" && grep -F "  $name.tar.gz" SHA256SUMS | shasum -a 256 -c - >/dev/null) || { echo "Checksum does not match. Nothing was installed." >&2; exit 1; }
tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
mkdir -p "$bin"
install -m 755 "$tmp/$name/whoasked" "$bin/whoasked"
echo "Installed $("$bin/whoasked" --version) to $bin/whoasked"
case ":$PATH:" in *":$bin:"*) ;; *) echo "$bin is not in your PATH. Add it, or run $bin/whoasked." ;; esac

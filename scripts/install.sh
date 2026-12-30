#!/bin/bash
# Downloads an askedby release and copies one file to a bin folder. Needs no sudo.
# The SHA-256 comes from the same place as the archive. It finds a damaged download, not a forged one.
#   PREFIX=/somewhere   install to /somewhere/bin (default: ~/.local)
#   VERSION=0.1.0       install this version
set -euo pipefail
version="${VERSION:-0.1.0}"
prefix="${PREFIX:-$HOME/.local}"
[[ "$version" =~ ^[0-9]+(\.[0-9]+){1,2}$ ]] || { echo "VERSION has to look like 0.1.0." >&2; exit 2; }
case "$prefix" in
    *$'\n'*|*:*|*/../*|*/..) echo "PREFIX must not contain a line break, a colon or '..'." >&2; exit 2 ;;
    /?*) ;;
    *) echo "PREFIX has to be a full path that starts with /." >&2; exit 2 ;;
esac
bin="${prefix%/}/bin"
base="${ASKEDBY_BASE_URL:-https://github.com/lolpopach/askedby/releases/download/v$version}"
allowed="=https"; [ -z "${ASKEDBY_BASE_URL:-}" ] || allowed="=https,file" # file:// only for tests
name="askedby-$version-macos-universal"

[ "$(uname)" = Darwin ] || { echo "askedby works only on macOS." >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl --proto "$allowed" --proto-redir =https -fsSL "$base/$name.tar.gz" -o "$tmp/$name.tar.gz"
curl --proto "$allowed" --proto-redir =https -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
(cd "$tmp" && grep -F "  $name.tar.gz" SHA256SUMS | shasum -a 256 -c - >/dev/null) || { echo "Checksum does not match. Nothing was installed." >&2; exit 1; }
tar -xzf "$tmp/$name.tar.gz" -C "$tmp" "$name/askedby"
mkdir -p "$bin"
install -m 755 "$tmp/$name/askedby" "$bin/askedby"
echo "Installed $("$bin/askedby" --version) to $bin/askedby"
case ":$PATH:" in
    *":$bin:"*) ;;
    *) printf '%s is not in your PATH. For zsh, add this line to ~/.zshrc and open a new\nterminal:\n\n  export PATH="%s:$PATH"\n' "$bin" "$bin" ;;
esac

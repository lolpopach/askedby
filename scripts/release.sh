#!/bin/bash
# Builds dist/askedby-<version>-macos-universal.tar.gz and SHA256SUMS, and puts the checksum in the Homebrew formula.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^let version = "\(.*\)"$/\1/p' Sources/askedby/main.swift)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "No usable version in Sources/askedby/main.swift: '$version'" >&2; exit 1; }
name="askedby-$version-macos-universal"
rm -rf dist && mkdir -p "dist/$name"

# One build per architecture: building both at once needs Xcode, this works with the Command Line Tools.
slices=()
for arch in arm64 x86_64; do
    swift build -c release --product askedby --triple "$arch-apple-macosx13.0" --scratch-path ".build/$arch"
    slices+=("$(swift build -c release --triple "$arch-apple-macosx13.0" --scratch-path ".build/$arch" --show-bin-path)/askedby")
done
lipo -create "${slices[@]}" -output "dist/$name/askedby"
strip -x "dist/$name/askedby"
# Ad hoc by default. Set SIGN_IDENTITY to a Developer ID to sign for real.
codesign --force --sign "${SIGN_IDENTITY:--}" --identifier io.github.lolpopach.askedby --options runtime "dist/$name/askedby"
cp LICENSE README.md "dist/$name/"

# Without this, macOS packs its own attributes as extra files.
COPYFILE_DISABLE=1 tar -czf "dist/$name.tar.gz" -C dist "$name"
(cd dist && shasum -a 256 "$name.tar.gz" > SHA256SUMS)
sum=$(cut -d' ' -f1 dist/SHA256SUMS)
sed -i '' -e "s/^  sha256 \".*\"/  sha256 \"$sum\"/" -e "s/^  version \".*\"/  version \"$version\"/" Formula/askedby.rb
lipo -archs "dist/$name/askedby"
cat dist/SHA256SUMS

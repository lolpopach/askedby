#!/bin/bash
# Builds dist/whoasked-<version>-macos-universal.tar.gz and SHA256SUMS, and puts the checksum in the Homebrew formula.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^let version = "\(.*\)"$/\1/p' Sources/whoasked/main.swift)
name="whoasked-$version-macos-universal"
rm -rf dist && mkdir -p "dist/$name"

# One build per architecture: building both at once needs Xcode, this works with the Command Line Tools.
slices=()
for arch in arm64 x86_64; do
    swift build -c release --product whoasked --triple "$arch-apple-macosx13.0" --scratch-path ".build/$arch"
    slices+=("$(swift build -c release --triple "$arch-apple-macosx13.0" --scratch-path ".build/$arch" --show-bin-path)/whoasked")
done
lipo -create "${slices[@]}" -output "dist/$name/whoasked"
strip -x "dist/$name/whoasked"
# Ad hoc by default. Set SIGN_IDENTITY to a Developer ID to sign for real.
codesign --force --sign "${SIGN_IDENTITY:--}" --identifier whoasked --options runtime "dist/$name/whoasked"
cp LICENSE README.md "dist/$name/"

tar -czf "dist/$name.tar.gz" -C dist "$name"
(cd dist && shasum -a 256 "$name.tar.gz" > SHA256SUMS)
sum=$(cut -d' ' -f1 dist/SHA256SUMS)
sed -i '' -e "s/^  sha256 \".*\"/  sha256 \"$sum\"/" -e "s/^  version \".*\"/  version \"$version\"/" Formula/whoasked.rb
lipo -archs "dist/$name/whoasked"
cat dist/SHA256SUMS

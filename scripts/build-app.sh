#!/bin/bash
# Builds CometBelt.app into build/.
# Usage: scripts/build-app.sh [version]
#   ARCHS="arm64"            builds for one architecture only (default: arm64 and x86_64)
#   SIGN_IDENTITY="name"     signs with a certificate (default: local signature, no certificate)
set -euo pipefail
cd "$(dirname "$0")/.."

version="${1:-$(git describe --tags --abbrev=0 2>/dev/null || echo 0.1.0)}"
version="${version#v}"
app="build/CometBelt.app"

flags=(-c release)
for arch in ${ARCHS:-arm64 x86_64}; do flags+=(--arch "$arch"); done
swift build "${flags[@]}" --product CometBelt
binary="$(swift build "${flags[@]}" --show-bin-path)/CometBelt"

rm -rf "build/CometBelt.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$binary" "$app/Contents/MacOS/"
cp Resources/AppIcon.icns "$app/Contents/Resources/"
cp Resources/Info.plist "$app/Contents/"
plutil -replace CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$(git rev-list --count HEAD 2>/dev/null || echo 1)" "$app/Contents/Info.plist"

codesign --force --options runtime --sign "${SIGN_IDENTITY:--}" "$app"
codesign --verify --strict "$app"
echo "$app ($version)"

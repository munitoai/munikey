#!/bin/bash
# Builds "Munikey.app" into dist/: the Swift app and the Go broker, each universal for Apple silicon and Intel,
# and the sandbox clients for Linux. It signs each binary with the hardened runtime.
#
#   VERSION         the version in the bundle (default: the version of git describe)
#   SIGN_IDENTITY   a Developer ID Application identity; the default "-" is an ad-hoc signature for this Mac only
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
VERSION="${VERSION#v}"
IDENTITY="${SIGN_IDENTITY:--}"
APP="dist/Munikey.app"
WORK="dist/work"

rm -rf "$APP" "$WORK"
mkdir -p "$WORK" "$APP/Contents/MacOS" "$APP/Contents/Resources/bin"

echo "Go: the broker for macOS, the clients for Linux"
GO_LDFLAGS="-s -w -X main.version=$VERSION"
for arch in arm64 amd64; do
  GOOS=darwin GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$GO_LDFLAGS" -o "$WORK/munikey-$arch" ./cmd/munikey
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/munitoai/munikey/internal/client.Version=$VERSION" \
    -o "$APP/Contents/Resources/bin/munikey-client-linux-$arch" ./cmd/munikey-client
done
lipo -create -output "$APP/Contents/Resources/bin/munikey" "$WORK/munikey-arm64" "$WORK/munikey-amd64"

echo "Swift: the app"
SWIFT=(swift build --package-path app -c release --arch arm64 --arch x86_64)
"${SWIFT[@]}" --product Munikey
# Each build system of SwiftPM keeps its output in its own folder, so the script asks it.
cp "$("${SWIFT[@]}" --show-bin-path)/Munikey" "$APP/Contents/MacOS/Munikey"
archs="$(lipo -archs "$APP/Contents/MacOS/Munikey")"
[[ "$archs" == *arm64* && "$archs" == *x86_64* ]] || { echo "The app is not universal: $archs" >&2; exit 1; }

echo "Bundle"
cp app/Resources/Info.plist "$APP/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "${VERSION%%-*}" "$APP/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$VERSION" "$APP/Contents/Info.plist"
cp examples/munikey.toml "$APP/Contents/Resources/munikey.toml"
cp LICENSE "$APP/Contents/Resources/LICENSE"
swift scripts/make-icon.swift "$WORK/AppIcon.iconset"
iconutil -c icns -o "$APP/Contents/Resources/AppIcon.icns" "$WORK/AppIcon.iconset"

echo "Sign with ${IDENTITY/#-/an ad-hoc signature}"
SIGN=(codesign --force --options runtime --sign "$IDENTITY")
if [ "$IDENTITY" != "-" ]; then SIGN+=(--timestamp); fi
# The Mach-O parts first, then the bundle that seals them. The Linux clients are resources: the seal of the bundle
# covers them, and a signature of their own would sit in extended attributes, which a notarized bundle refuses.
for binary in "$APP"/Contents/Resources/bin/*; do
  if file -b "$binary" | grep -q Mach-O; then "${SIGN[@]}" "$binary"; fi
done
"${SIGN[@]}" "$APP"
codesign --verify --deep --strict "$APP"

rm -rf "$WORK"
(cd dist && ditto -c -k --keepParent "Munikey.app" "Munikey-$VERSION.zip")
echo "Built $APP ($VERSION) and dist/Munikey-$VERSION.zip"

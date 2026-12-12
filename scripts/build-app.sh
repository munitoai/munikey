#!/bin/bash
# Builds "Munito Broker.app" into dist/: the Swift app and the Go broker, each universal for Apple silicon and Intel,
# and the sandbox clients for Linux. It signs each binary with the hardened runtime.
#
#   VERSION         the version in the bundle (default: the version of git describe)
#   SIGN_IDENTITY   a Developer ID Application identity; the default "-" is an ad-hoc signature for this Mac only
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
VERSION="${VERSION#v}"
IDENTITY="${SIGN_IDENTITY:--}"
APP="dist/Munito Broker.app"
WORK="dist/work"

rm -rf "$APP" "$WORK"
mkdir -p "$WORK" "$APP/Contents/MacOS" "$APP/Contents/Resources/bin"

echo "Go: the broker for macOS, the clients for Linux"
GO_LDFLAGS="-s -w -X main.version=$VERSION"
for arch in arm64 amd64; do
  GOOS=darwin GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$GO_LDFLAGS" -o "$WORK/munito-broker-$arch" ./cmd/munito-broker
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/munitoai/broker/internal/client.Version=$VERSION" \
    -o "$APP/Contents/Resources/bin/munito-broker-client-linux-$arch" ./cmd/munito-broker-client
done
lipo -create -output "$APP/Contents/Resources/bin/munito-broker" "$WORK/munito-broker-arm64" "$WORK/munito-broker-amd64"

echo "Swift: the app"
SWIFT=(swift build --package-path app -c release --arch arm64 --arch x86_64)
"${SWIFT[@]}" --product MunitoBroker
# Each build system of SwiftPM keeps its output in its own folder, so the script asks it.
cp "$("${SWIFT[@]}" --show-bin-path)/MunitoBroker" "$APP/Contents/MacOS/MunitoBroker"
archs="$(lipo -archs "$APP/Contents/MacOS/MunitoBroker")"
[[ "$archs" == *arm64* && "$archs" == *x86_64* ]] || { echo "The app is not universal: $archs" >&2; exit 1; }

echo "Bundle"
cp app/Resources/Info.plist "$APP/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "${VERSION%%-*}" "$APP/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$VERSION" "$APP/Contents/Info.plist"
cp examples/broker.toml "$APP/Contents/Resources/broker.toml"
cp LICENSE "$APP/Contents/Resources/LICENSE"
swift scripts/make-icon.swift "$WORK/AppIcon.iconset"
iconutil -c icns -o "$APP/Contents/Resources/AppIcon.icns" "$WORK/AppIcon.iconset"

echo "Sign with ${IDENTITY/#-/an ad-hoc signature}"
SIGN=(codesign --force --options runtime --sign "$IDENTITY")
if [ "$IDENTITY" != "-" ]; then SIGN+=(--timestamp); fi
# The parts first, then the bundle that seals them.
for binary in "$APP"/Contents/Resources/bin/*; do "${SIGN[@]}" "$binary"; done
"${SIGN[@]}" "$APP"
codesign --verify --deep --strict "$APP"

rm -rf "$WORK"
(cd dist && ditto -c -k --keepParent "Munito Broker.app" "Munito-Broker-$VERSION.zip")
echo "Built $APP ($VERSION) and dist/Munito-Broker-$VERSION.zip"

#!/bin/bash
# Builds the command-line files of a release into dist/cli/: munikey for macOS and Linux, on arm64 and amd64, and the
# sandbox client for Linux. It signs the macOS ones with the hardened runtime.
#
#   VERSION         the version in each binary (default: the version of git describe)
#   SIGN_IDENTITY   a Developer ID Application identity; the default "-" is an ad-hoc signature for this Mac only
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
VERSION="${VERSION#v}"
IDENTITY="${SIGN_IDENTITY:--}"
OUT="dist/cli"

rm -rf "$OUT"
mkdir -p "$OUT"
for target in darwin/arm64 darwin/amd64 linux/arm64 linux/amd64; do
  os=${target%/*} arch=${target#*/}
  GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" \
    -o "$OUT/munikey-$os-$arch" ./cmd/munikey
done
for arch in arm64 amd64; do
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/munitoai/munikey/internal/client.Version=$VERSION" \
    -o "$OUT/munikey-client-linux-$arch" ./cmd/munikey-client
done

SIGN=(codesign --force --options runtime --sign "$IDENTITY")
if [ "$IDENTITY" != "-" ]; then SIGN+=(--timestamp); fi
for binary in "$OUT"/munikey-darwin-*; do
  "${SIGN[@]}" "$binary"
  codesign --verify --strict "$binary"
done
echo "Built $OUT ($VERSION), signed with ${IDENTITY/#-/an ad-hoc signature}"

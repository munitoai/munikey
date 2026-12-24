#!/bin/bash
# Notarizes a signed build: the app and the macOS command-line files go to Apple's notary service, the ticket is
# stapled to the app, and the zip of the app is made again from the stapled app. Gatekeeper must then accept the app.
#
#   scripts/notarize.sh dist/Munikey.app [dist/cli/munikey-darwin-arm64 ...]
#
# The credentials of the notary service, one of the two:
#   NOTARY_PROFILE                                  a profile that `xcrun notarytool store-credentials` keeps in the
#                                                   keychain of this Mac
#   NOTARY_KEY_FILE, NOTARY_KEY_ID, NOTARY_ISSUER   an App Store Connect API key (.p8), as CI has it
set -euo pipefail

cd "$(dirname "$0")/.."
APP=${1:?usage: scripts/notarize.sh APP [BINARY...]}
shift

if [ -n "${NOTARY_PROFILE:-}" ]; then
  AUTH=(--keychain-profile "$NOTARY_PROFILE")
elif [ -n "${NOTARY_KEY_FILE:-}" ] && [ -n "${NOTARY_KEY_ID:-}" ] && [ -n "${NOTARY_ISSUER:-}" ]; then
  AUTH=(--key "$NOTARY_KEY_FILE" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER")
else
  echo "No credentials of the notary service: set NOTARY_PROFILE, or NOTARY_KEY_FILE, NOTARY_KEY_ID and NOTARY_ISSUER." >&2
  exit 2
fi

# The service refuses a file with no Developer ID signature, no timestamp or no hardened runtime, so check first.
signed() {
  local info
  info=$(codesign -dvv "$1" 2>&1)
  if ! grep -q '^Authority=Developer ID Application' <<<"$info" || ! grep -q '^Timestamp=' <<<"$info" ||
    ! grep -q 'flags=.*runtime' <<<"$info"; then
    echo "$1 has no Developer ID signature with a timestamp and the hardened runtime" >&2
    exit 1
  fi
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

submit() {
  local result="$WORK/result.plist" status id
  xcrun notarytool submit "$1" "${AUTH[@]}" --wait --output-format plist >"$result" || true
  status=$(plutil -extract status raw "$result" 2>/dev/null || echo unknown)
  id=$(plutil -extract id raw "$result" 2>/dev/null || echo "")
  echo "Notarization of $(basename "$1"): $status ($id)"
  if [ "$status" != "Accepted" ]; then
    [ -n "$id" ] && xcrun notarytool log "$id" "${AUTH[@]}" >&2
    exit 1
  fi
}

signed "$APP"
ditto -c -k --keepParent "$APP" "$WORK/app.zip"
submit "$WORK/app.zip"
xcrun stapler staple "$APP"
xcrun stapler validate "$APP"
spctl --assess --type execute -vv "$APP"

VERSION=$(plutil -extract CFBundleVersion raw "$APP/Contents/Info.plist")
ZIP="$(dirname "$APP")/Munikey-$VERSION.zip"
rm -f "$ZIP"
ditto -c -k --keepParent "$APP" "$ZIP"
echo "Stapled $APP, and made $ZIP again"

# A bare binary cannot hold a ticket: Gatekeeper finds its ticket online.
if [ "$#" -gt 0 ]; then
  mkdir "$WORK/cli"
  for binary in "$@"; do
    signed "$binary"
    cp "$binary" "$WORK/cli/"
  done
  ditto -c -k "$WORK/cli" "$WORK/cli.zip"
  submit "$WORK/cli.zip"
fi

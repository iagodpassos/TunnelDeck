#!/bin/bash
# Builds the macOS release, dist/TunnelDeck-<version>.dmg: the app built by
# make_app.sh into dist/release, signed with the Developer ID Application
# identity in the keychain (or SIGN_IDENTITY) and, when TUNNELDECK_NOTARY_ITEM
# names a 1Password login item (the Apple ID as user name, an app-specific
# password as password; its vault in TUNNELDECK_NOTARY_VAULT when the name is
# not unique), the app and the dmg notarized by Apple and stapled.
#   QT_PREFIX=~/Qt/6.12.0/macos TUNNELDECK_NOTARY_ITEM=... packaging/macos/make_dmg.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

: "${QT_PREFIX:?set it to a Qt installation, like ~/Qt/6.12.0/macos}"
VERSION="$(awk -F '"' '/^version = / { print $2; exit }' Cargo.toml)"
APP=dist/release/TunnelDeck.app
DMG="dist/TunnelDeck-$VERSION.dmg"

fail() {
  echo "make_dmg: $*" >&2
  exit 1
}

IDENTITY="${SIGN_IDENTITY:-$(security find-identity -v -p codesigning |
  awk -F '"' '/Developer ID Application/ { print $2; exit }')}"
[ -n "$IDENTITY" ] || fail "no Developer ID Application identity in the keychain"
# the certificate's name ends with the team
TEAM_RE='\(([A-Z0-9]{10})\)$'
[[ "$IDENTITY" =~ $TEAM_RE ]] || fail "no team in \"$IDENTITY\""
TEAM_ID="${BASH_REMATCH[1]}"

APP="$APP" SIGN_IDENTITY="$IDENTITY" LICENSING=ON packaging/macos/make_app.sh

# Submits $1 to Apple's notary service and waits; Apple's log on a refusal.
notarize() {
  local result status submission
  result="$(xcrun notarytool submit "$1" "${NOTARY[@]}" --wait --timeout 30m --output-format plist)" || true
  status="$(printf '%s' "$result" | plutil -extract status raw -o - - 2> /dev/null)" || status=""
  submission="$(printf '%s' "$result" | plutil -extract id raw -o - - 2> /dev/null)" || submission=""
  if [ "$status" != "Accepted" ]; then
    [ -z "$submission" ] || xcrun notarytool log "$submission" "${NOTARY[@]}" >&2 || true
    fail "notarization ${status:-failed}"
  fi
  echo "notarized: $submission"
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
NOTARIZE=0
if [ -n "${TUNNELDECK_NOTARY_ITEM:-}" ]; then
  NOTARIZE=1
  # one 1Password read, kept in variables only (a here-string would go
  # through a temporary file in bash 3.2); notarytool takes the password on
  # its command line only
  OP_ARGS=(item get "$TUNNELDECK_NOTARY_ITEM" --fields label=username,label=password --reveal)
  [ -z "${TUNNELDECK_NOTARY_VAULT:-}" ] || OP_ARGS+=(--vault "$TUNNELDECK_NOTARY_VAULT")
  CREDENTIALS="$(op "${OP_ARGS[@]}")"
  APPLE_ID="${CREDENTIALS%%,*}"
  NOTARY_PASSWORD="${CREDENTIALS#*,}"
  unset CREDENTIALS
  if [[ "$APPLE_ID" != *@* || -z "$NOTARY_PASSWORD" || "$NOTARY_PASSWORD" == *,* ]]; then
    fail "$TUNNELDECK_NOTARY_ITEM needs the Apple ID as user name and an app-specific password as password"
  fi
  NOTARY=(--apple-id "$APPLE_ID" --team-id "$TEAM_ID" --password "$NOTARY_PASSWORD")
  # the app first, with its ticket stapled: copied out of the dmg (as
  # Homebrew installs it), it then opens offline as well
  ditto -c -k --keepParent "$APP" "$WORK/TunnelDeck.zip"
  notarize "$WORK/TunnelDeck.zip"
  xcrun stapler staple "$APP"
fi

mkdir "$WORK/dmg"
cp -R "$APP" "$WORK/dmg/"
ln -s /Applications "$WORK/dmg/Applications"
rm -f "$DMG"
hdiutil create -volname "TunnelDeck $VERSION" -srcfolder "$WORK/dmg" -ov -format UDZO "$DMG" > /dev/null
codesign --force --timestamp --sign "$IDENTITY" "$DMG"
if [ "$NOTARIZE" = 1 ]; then
  notarize "$DMG"
  unset NOTARY NOTARY_PASSWORD
  xcrun stapler staple "$DMG"
  # what Gatekeeper will say of a downloaded copy
  spctl --assess --type open --context context:primary-signature -v "$DMG"
  spctl --assess --type execute -v "$APP"
else
  echo "TUNNELDECK_NOTARY_ITEM not set: signed, not notarized"
fi
echo "Built $DMG ($(du -h "$DMG" | cut -f1))"

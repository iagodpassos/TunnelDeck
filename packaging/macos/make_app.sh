#!/bin/bash
# Builds dist/TunnelDeck.app, or $APP: self-contained, signed ad hoc, for
# Apple silicon and Intel Macs alike (ARCHS="arm64" for this Mac's only).
#   QT_PREFIX=~/Qt/6.12.0/macos packaging/macos/make_app.sh
# SIGN_IDENTITY="Developer ID Application: ..." signs with that identity
# instead, as the official builds are (make_dmg.sh).
# Built over the copy in use, it would be refused by the service until
# reopened; APP=dist/next/TunnelDeck.app leaves that one alone.
# LICENSING=OFF leaves the license check out: for a person's own copy, or an
# organization with a seat for everyone who uses it (docs/licensing.md).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

: "${QT_PREFIX:?set it to a Qt installation, like ~/Qt/6.12.0/macos}"
ARCHS=${ARCHS:-arm64 x86_64}
APP=${APP:-dist/TunnelDeck.app}
LICENSING=${LICENSING:-ON}
SIGN_IDENTITY=${SIGN_IDENTITY:-}
CONTENTS="$APP/Contents"
PACKAGING=packaging/macos
EXECUTABLES="TunnelDeck tunneldeckd tunneldeckctl"

# One build for each architecture (Corrosion builds Rust for one target at
# a time), joined with lipo. Qt's frameworks already hold both.
builds=()
for arch in $ARCHS; do
  case $arch in
    arm64) target=aarch64-apple-darwin ;;
    x86_64) target=x86_64-apple-darwin ;;
    *) echo "unknown architecture: $arch" >&2 && exit 1 ;;
  esac
  build="build-release-$arch"
  cmake -S . -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    -DCMAKE_PREFIX_PATH="$QT_PREFIX" -DCMAKE_OSX_ARCHITECTURES="$arch" -DRust_CARGO_TARGET="$target" \
    -DTUNNELDECK_LICENSING="$LICENSING"
  cmake --build "$build"
  builds+=("$build")
done

rm -rf "$APP"
mkdir -p "$(dirname "$APP")"
cp -R "${builds[0]}/app/TunnelDeck.app" "$APP"
for exe in $EXECUTABLES; do
  lipo -create "${builds[@]/%//app/TunnelDeck.app/Contents/MacOS/$exe}" -output "$CONTENTS/MacOS/$exe"
done
"$QT_PREFIX/bin/macdeployqt" "$APP" -verbose=1

# Only the plugins the app uses: the others pull in frameworks of their own
# (the PDF one, QtPdf and QtNetwork, 20 MB).
find "$CONTENTS/PlugIns/imageformats" -type f ! -name libqsvg.dylib -delete
# then the frameworks nothing else loads any more (a library lists its own
# name too)
while :; do
  removed=0
  for framework in "$CONTENTS"/Frameworks/Qt*.framework; do
    name="$(basename "$framework")"
    users="$(find "$CONTENTS/MacOS" "$CONTENTS/Frameworks" "$CONTENTS/PlugIns" -type f -perm -u+x \
      ! -path "$framework/*" -exec otool -L {} + 2> /dev/null | grep -c "@rpath/$name/" || true)"
    if [ "$users" -eq 0 ]; then
      rm -rf "$framework"
      removed=1
    fi
  done
  [ "$removed" -eq 0 ] && break
done

mkdir -p "$CONTENTS/Resources"
install -m 755 "$PACKAGING/install-helper.sh" "$PACKAGING/uninstall-helper.sh" "$CONTENTS/Resources/"
install -m 644 "$PACKAGING"/*.daemon.plist LICENSE THIRD-PARTY-NOTICES.txt "$CONTENTS/Resources/"

# The service runs as root from its own copy: it may only load what comes
# with the system, never anything from this bundle.
for tool in tunneldeckd tunneldeckctl; do
  # (one list per architecture, each under a line of its own)
  if otool -L "$CONTENTS/MacOS/$tool" | grep -E '^[[:space:]]' | grep -vE '^[[:space:]]+/(usr/lib|System/Library)/'; then
    echo "$tool depends on the libraries above" >&2
    exit 1
  fi
done

# From the inside out: each signature seals what it contains. A Developer ID
# signs with a secure timestamp, which notarization requires, and gives every
# library in the bundle the app's team: library validation stays on. Signed
# ad hoc there is no team, and the app has to turn it off (docs/security.md).
if [ -n "$SIGN_IDENTITY" ]; then
  SIGN=(--force --sign "$SIGN_IDENTITY" --timestamp)
  APP_ENTITLEMENTS=()
else
  SIGN=(--force --sign - --timestamp=none)
  APP_ENTITLEMENTS=(--entitlements "$PACKAGING/app.entitlements")
fi
find "$CONTENTS/Frameworks" "$CONTENTS/PlugIns" -type f -name '*.dylib' -print0 |
  xargs -0 codesign "${SIGN[@]}"
find "$CONTENTS/Frameworks" -type d -name '*.framework' -prune -print0 |
  xargs -0 codesign "${SIGN[@]}"
for tool in tunneldeckd tunneldeckctl; do
  codesign "${SIGN[@]}" --options runtime \
    --identifier "io.github.iagodpassos.tunneldeck.$tool" "$CONTENTS/MacOS/$tool"
done
# (bash 3.2 takes an empty array for an unset variable)
codesign "${SIGN[@]}" --options runtime ${APP_ENTITLEMENTS[@]+"${APP_ENTITLEMENTS[@]}"} "$APP"
codesign --verify --deep --strict "$APP"
if [ -n "$SIGN_IDENTITY" ]; then
  # one team for everything the app loads, or it would not start
  team() { codesign -dv "$1" 2>&1 | sed -n 's/^TeamIdentifier=//p'; }
  expected="$(team "$APP")"
  [ -n "$expected" ] && [ "$expected" != "not set" ] || { echo "the app has no team" >&2; exit 1; }
  while IFS= read -r -d '' code; do
    [ "$(team "$code")" = "$expected" ] || { echo "$code is not signed by team $expected" >&2; exit 1; }
  done < <(find "$CONTENTS/MacOS" "$CONTENTS/PlugIns" -type f -print0; \
           find "$CONTENTS/Frameworks" -type d -name '*.framework' -prune -print0)
fi
for exe in $EXECUTABLES; do
  echo "$exe: $(lipo -archs "$CONTENTS/MacOS/$exe")"
done
echo "Built $APP ($(du -sh "$APP" | cut -f1))"

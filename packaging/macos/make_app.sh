#!/bin/bash
# Builds dist/TunnelDeck.app, or $APP: self-contained, signed ad hoc, for
# the architecture of this machine.
#   QT_PREFIX=~/Qt/6.12.0/macos packaging/macos/make_app.sh
# Built over the copy in use, it would be refused by the service until
# reopened; APP=dist/next/TunnelDeck.app leaves that one alone.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

: "${QT_PREFIX:?set it to a Qt installation, like ~/Qt/6.12.0/macos}"
BUILD=build-release
APP=${APP:-dist/TunnelDeck.app}
CONTENTS="$APP/Contents"
PACKAGING=packaging/macos

cmake -S . -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
  -DCMAKE_PREFIX_PATH="$QT_PREFIX" -DCMAKE_OSX_ARCHITECTURES="$(uname -m)"
cmake --build "$BUILD"

rm -rf "$APP"
mkdir -p "$(dirname "$APP")"
cp -R "$BUILD/app/TunnelDeck.app" "$APP"
"$QT_PREFIX/bin/macdeployqt" "$APP" -verbose=1

mkdir -p "$CONTENTS/Resources"
install -m 755 "$PACKAGING/install-helper.sh" "$PACKAGING/uninstall-helper.sh" "$CONTENTS/Resources/"
install -m 644 "$PACKAGING"/*.daemon.plist LICENSE "$CONTENTS/Resources/"

# The service runs as root from its own copy: it may only load what comes
# with the system, never anything from this bundle.
for tool in tunneldeckd tunneldeckctl; do
  if otool -L "$CONTENTS/MacOS/$tool" | tail -n +2 | grep -vE '^[[:space:]]+/(usr/lib|System/Library)/'; then
    echo "$tool depends on the libraries above" >&2
    exit 1
  fi
done

# From the inside out: each signature seals what it contains.
find "$CONTENTS/Frameworks" "$CONTENTS/PlugIns" -type f -name '*.dylib' -print0 |
  xargs -0 codesign --force --sign - --timestamp=none
find "$CONTENTS/Frameworks" -type d -name '*.framework' -prune -print0 |
  xargs -0 codesign --force --sign - --timestamp=none
for tool in tunneldeckd tunneldeckctl; do
  codesign --force --sign - --timestamp=none --options runtime \
    --identifier "io.github.iagodpassos.tunneldeck.$tool" "$CONTENTS/MacOS/$tool"
done
codesign --force --sign - --timestamp=none --options runtime \
  --entitlements "$PACKAGING/app.entitlements" "$APP"
codesign --verify --deep --strict "$APP"
echo "Built $APP ($(du -sh "$APP" | cut -f1))"

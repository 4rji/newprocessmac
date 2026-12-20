#!/usr/bin/env bash
# Build NewProcess.app (release, ad-hoc signed) next to this script.
set -euo pipefail
# SwiftUI macros (@State) ship with Xcode, not with the Command Line Tools.
if [ -z "${DEVELOPER_DIR:-}" ]; then
  XCODE=/Applications/Xcode.app
  [ -d "$XCODE" ] || XCODE="$(mdfind "kMDItemCFBundleIdentifier == 'com.apple.dt.Xcode'" 2>/dev/null | head -n1)"
  if [ -n "$XCODE" ] && [ -d "$XCODE" ]; then
    export DEVELOPER_DIR="$XCODE/Contents/Developer"
  else
    echo "warning: Xcode.app not found; Command Line Tools lack SwiftUI macros (@State) and the build will likely fail" >&2
  fi
fi
cd "$(dirname "$0")"

swift build -c release
BIN="$(swift build -c release --show-bin-path)/NewProcess"

APP="NewProcess.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/NewProcess"
cp Info.plist "$APP/Contents/Info.plist"
cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
codesign --force --sign - "$APP"
echo "Built: $PWD/$APP   (run: open $APP)"

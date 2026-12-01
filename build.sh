#!/usr/bin/env bash
# Build NewProcess.app (release, ad-hoc signed) next to this script.
set -euo pipefail
# SwiftUI macros (@State) ship with Xcode, not with the Command Line Tools.
[ -d /Applications/Xcode.app ] && export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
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

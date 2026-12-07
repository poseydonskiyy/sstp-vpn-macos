#!/bin/bash
set -euo pipefail

app="${1:?Usage: check-bundle.sh APP MINIMUM_MACOS}"
minimum="${2:?Set the expected minimum macOS version, such as 12.0 or 15.0}"
plist="$app/Contents/Info.plist"
[[ "$(/usr/libexec/PlistBuddy -c 'Print LSMinimumSystemVersion' "$plist")" == "$minimum" ]]
/usr/bin/codesign --verify --deep --strict --all-architectures "$app"

for name in SSTPVPN sstp-network sstpc; do
    binary="$app/Contents/MacOS/$name"
    /usr/bin/lipo "$binary" -verify_arch arm64 x86_64
    for chip in arm64 x86_64; do
        target="$(/usr/bin/vtool -arch "$chip" -show-build "$binary" | /usr/bin/awk '$1 == "minos" { print $2 }')"
        if [[ "$target" != "$minimum" ]]; then
            printf '%s (%s) requires macOS %s, expected %s\n' "$name" "$chip" "$target" "$minimum" >&2
            exit 1
        fi
    done
done
printf 'Signed Universal bundle verified for macOS %s (app, helper, engine)\n' "$minimum"

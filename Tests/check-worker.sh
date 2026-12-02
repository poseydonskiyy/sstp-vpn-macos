#!/bin/bash
set -euo pipefail
project="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
/usr/bin/xcrun swiftc -module-cache-path "$tmp/cache" \
    "$project"/Sources/{Localization,Shared,WorkerProtocol,Worker,NetworkService}.swift \
    "$project/Tests/WorkerIPC.swift" -o "$tmp/approved"
cp "$tmp/approved" "$tmp/other"
/usr/bin/codesign --force --options runtime --identifier ru.sstpgui.mac.ipctest --sign - "$tmp/approved"
/usr/bin/codesign --force --options runtime --identifier ru.sstpgui.mac.other --sign - "$tmp/other"
"$tmp/approved" "$tmp/other"

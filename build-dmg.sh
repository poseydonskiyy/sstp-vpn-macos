#!/bin/bash
set -euo pipefail

project="$(cd "$(dirname "$0")" && pwd)"
app="${1:-$project/build/SSTP VPN.app}"
version="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$app/Contents/Info.plist")"
minimum="$(/usr/libexec/PlistBuddy -c 'Print LSMinimumSystemVersion' "$app/Contents/Info.plist")"
volume="SSTP VPN ${version}"
default_output="$project/build/SSTP-VPN-macOS-$version-Universal.dmg"
if [[ "$minimum" == 12.0 ]]; then
    volume="$volume Monterey"
    default_output="${app%/*}/SSTP-VPN-macOS-$version-Monterey-Universal.dmg"
fi
output="${2:-$default_output}"
[[ ! -e "$output" ]] || { printf 'Disk image already exists: %s\n' "$output" >&2; exit 1; }
/usr/bin/codesign --verify --deep --strict "$app"

stage="$(mktemp -d)"
stage="$(cd "$stage" && pwd -P)"
mount="$stage/mount"
layout_volume="SSTP VPN Layout ${stage##*.}"
cleanup() {
    if /sbin/mount | /usr/bin/awk -v path="$mount" 'index($0, " on " path " (") { found = 1 } END { exit !found }'; then
        /usr/bin/hdiutil detach "$mount" -quiet || return
    fi
    /bin/rm -rf -- "$stage"
}
trap cleanup EXIT
mkdir -p "$stage"/{files/.background,mount,cache}
ditto "$app" "$stage/files/SSTP VPN.app"
ln -s /Applications "$stage/files/Applications"
xcrun swift -module-cache-path "$stage/cache" "$project/Resources/MakeDMGBackground.swift" \
    "$stage/files/.background/install.png"

/usr/bin/hdiutil create -quiet -volname "$layout_volume" -fs HFS+ -format UDRW -srcfolder "$stage/files" "$stage/layout.dmg"
/usr/bin/hdiutil attach -quiet -nobrowse -mountpoint "$mount" "$stage/layout.dmg"
/usr/bin/osascript - "$mount" <<'APPLESCRIPT'
on run argv
    set mountedFolder to POSIX file (item 1 of argv) as alias
    tell application "Finder"
        open mountedFolder
        delay 0.5
        set installerWindow to container window of mountedFolder
        set current view of installerWindow to icon view
        set toolbar visible of installerWindow to false
        set statusbar visible of installerWindow to false
        set bounds of installerWindow to {160, 170, 780, 560}
        tell icon view options of installerWindow
            set arrangement to not arranged
            set icon size to 104
            set text size to 14
            set background picture to file ".background:install.png" of mountedFolder
        end tell
        set position of item "SSTP VPN.app" of mountedFolder to {160, 212}
        set position of item "Applications" of mountedFolder to {460, 212}
        update mountedFolder without registering applications
        close installerWindow
        delay 1
    end tell
end run
APPLESCRIPT
/usr/sbin/diskutil renameVolume "$mount" "$volume" > /dev/null
/usr/bin/hdiutil detach "$mount" -quiet
/usr/bin/hdiutil convert -quiet "$stage/layout.dmg" -format UDZO -imagekey zlib-level=9 -o "$output"
/usr/bin/hdiutil verify -quiet "$output"

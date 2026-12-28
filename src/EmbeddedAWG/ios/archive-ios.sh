#!/bin/bash
# Local signing only. The caller supplies export settings and installed profiles.
set -euo pipefail
: "${SE_TEAM_ID:?set the Apple team ID}"
: "${SE_APP_ID:?set the registered app bundle identifier}"
options=${1:?absolute path to ExportOptions.plist}
dest=${2:?new absolute output directory}
[[ "$options" == /* && -f "$options" && "$dest" == /* && ! -e "$dest" ]] || exit 2
cd "$(dirname "$0")"
for input in Native/hamcore.se2 Native/SEAWG.xcframework/Info.plist Native/SECedar.xcframework/Info.plist; do
  test -s "$input" || { echo "Missing $input" >&2; exit 1; }
done
plutil -lint "$options"
# An export must never submit a build to App Store Connect.
mode=$(/usr/libexec/PlistBuddy -c 'Print :destination' "$options" 2>/dev/null || echo export)
[[ "$mode" == export ]] || exit 2
mkdir -p "$dest"
xcodegen generate
xcodebuild -project SoftEtherMobile.xcodeproj -scheme SoftEtherMobile \
  -configuration Release -destination 'generic/platform=iOS' \
  -archivePath "$dest/SoftEtherMobile.xcarchive" \
  DEVELOPMENT_TEAM="$SE_TEAM_ID" SE_APP_ID="$SE_APP_ID" archive
xcodebuild -exportArchive -archivePath "$dest/SoftEtherMobile.xcarchive" \
  -exportOptionsPlist "$options" -exportPath "$dest/export"

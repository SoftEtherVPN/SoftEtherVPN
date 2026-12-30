#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
prefix=$(cd "${1:?directory containing iphoneos and iphonesimulator dependency prefixes}" && pwd)
out="$here/Native"
mkdir -p "$out"
[[ ! -e "$out/SECedar.xcframework" ]] || { echo "Move the existing SECedar.xcframework first" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
args=()
for sdk in iphoneos iphonesimulator; do
  for lib in ssl crypto sodium; do
    xcrun lipo "$prefix/$sdk/lib/lib$lib.a" -verify_arch arm64
  done
  cmake -S "$here/cmake" -B "$tmp/$sdk" -G Ninja \
    -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_OSX_SYSROOT="$(xcrun --sdk "$sdk" --show-sdk-path)" \
    -DCMAKE_OSX_DEPLOYMENT_TARGET=15.0 -DCMAKE_BUILD_TYPE=Release \
    -DSE_PREFIX="$prefix/$sdk"
  cmake --build "$tmp/$sdk" --target SECedar --parallel 3
  archive="$tmp/$sdk/libSECedarBundle.a"
  xcrun nm -gU "$archive" >"$tmp/symbols"
  for symbol in SEIOSOpen SEIOSAttach SEIOSClose SEIOSPoll SEChannelSend SEChannelReceive; do
    grep -Eq " _${symbol}$" "$tmp/symbols"
  done
  args+=(-library "$archive")
done
xcodebuild -create-xcframework "${args[@]}" -output "$out/SECedar.xcframework"

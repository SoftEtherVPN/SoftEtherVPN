#!/bin/bash
# Build the embedded transport only. No signing, entitlements or provisioning.
set -euo pipefail
module=$(cd "${1:?supply the pinned AWG module directory}" && pwd)
output=${2:?supply an absolute output path ending in .xcframework}
[[ "$output" == /*.xcframework && ! -e "$output" ]] || exit 2
src=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$module/seembedded"
cp "$src"/*.go "$module/seembedded/"
cd "$module"
export CGO_ENABLED=1 GOOS=ios GOARCH=arm64
args=()
for sdk in iphoneos iphonesimulator; do
  target=arm64-apple-ios15.0
  if [[ "$sdk" == iphonesimulator ]]; then target+=-simulator; fi
  export CC="$(xcrun --sdk "$sdk" --find clang)"
  export SDKROOT="$(xcrun --sdk "$sdk" --show-sdk-path)"
  export CGO_CFLAGS="-target $target -isysroot $SDKROOT"
  export CGO_LDFLAGS="$CGO_CFLAGS"
  dir="$tmp/$sdk"
  mkdir -p "$dir/headers"
  go build -buildmode=c-archive -o "$dir/libseawg.a" ./seembedded
  mv "$dir/libseawg.h" "$dir/headers/"
  args+=(-library "$dir/libseawg.a" -headers "$dir/headers")
done
xcodebuild -create-xcframework "${args[@]}" -output "$output"

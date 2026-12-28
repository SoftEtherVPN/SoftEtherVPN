#!/bin/bash
# This checks app startup, not VPN connectivity or provisioning.
set -euo pipefail
app=${1:?simulator .app required}
bundle=$(python3 "$(dirname "$0")/check-bundle.py" "$app" iphonesimulator)
device=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = json.load(sys.stdin)["devices"]
for runtime in sorted(devices, reverse=True):
    if ".iOS-" not in runtime:
        continue
    for device in devices[runtime]:
        if device["name"].startswith("iPhone") and device["state"] == "Shutdown":
            print(device["udid"])
            sys.exit(0)
sys.exit("No available powered-off iPhone simulator")
')
clone=$(xcrun simctl clone "$device" "SoftEther CI $$")
cleanup() {
  xcrun simctl shutdown "$clone" >/dev/null 2>&1 || true
  xcrun simctl delete "$clone"
}
trap cleanup EXIT
xcrun simctl bootstatus "$clone" -b
xcrun simctl install "$clone" "$app"
result=$(xcrun simctl launch "$clone" "$bundle")
pid=${result##*: }
[[ "$pid" =~ ^[0-9]+$ ]]
sleep 5
kill -0 "$pid"
xcrun simctl terminate "$clone" "$bundle"
echo "Simulator launch passed for $bundle"

#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MACOS_DIR}/.." && pwd)"
BUILD_DIR="${SE_MACOS_BUILD_DIR:-${REPO_ROOT}/build/macos}"

echo "==> Configuring and building SoftEtherVPN-macOS C/CMake core..."
cmake -S "${MACOS_DIR}" -B "${BUILD_DIR}" -G Ninja
cmake --build "${BUILD_DIR}"

echo "==> Running CTest suite..."
ctest --test-dir "${BUILD_DIR}" --output-on-failure

echo "==> Building and testing SoftEtherKit + SoftEtherMacApp via SwiftPM..."
export SE_MACOS_BUILD_DIR="${BUILD_DIR}"
swift build --package-path "${MACOS_DIR}"
swift test --package-path "${MACOS_DIR}"

SWIFT_BIN_DIR="$(swift build --package-path "${MACOS_DIR}" --show-bin-path)"
echo "==> Ad-hoc codesigning artifacts (local signing only)..."
codesign -s - --force "${BUILD_DIR}/se-macos-helper"
codesign -s - --force "${SWIFT_BIN_DIR}/SoftEtherMacApp"
codesign --verify --strict --verbose=2 "${BUILD_DIR}/se-macos-helper"
codesign --verify --strict --verbose=2 "${SWIFT_BIN_DIR}/SoftEtherMacApp"

echo "==> SoftEtherVPN-macOS build and verification complete."

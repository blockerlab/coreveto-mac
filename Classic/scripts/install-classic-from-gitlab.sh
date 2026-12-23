#!/usr/bin/env bash
# 1-line installer for CoreVeto Classic on OS X 10.9 Mavericks – macOS 13 Ventura.
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

BASE_URL="https://gitlab.com/blockerlab/coreguard-mac/-/releases/permalink/latest/downloads"
echo "==> Downloading CoreVeto-Classic-macOS.zip..."
curl -fSL -o "${TMP_DIR}/CoreVeto-Classic-macOS.zip" "${BASE_URL}/CoreVeto-Classic-macOS.zip"
curl -fSL -o "${TMP_DIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"

echo "==> Verifying SHA-256 checksum..."
EXPECTED="$(grep 'CoreVeto-Classic-macOS.zip' "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' | head -n 1)"
ACTUAL="$(shasum -a 256 "${TMP_DIR}/CoreVeto-Classic-macOS.zip" | awk '{print $1}')"
if [[ -z "$EXPECTED" || "$EXPECTED" != "$ACTUAL" ]]; then
  echo "ERROR: SHA-256 mismatch (expected ${EXPECTED}, got ${ACTUAL})." >&2
  exit 1
fi

echo "==> Installing /Applications/CoreVetoClassic.app..."
unzip -q "${TMP_DIR}/CoreVeto-Classic-macOS.zip" -d "${TMP_DIR}/unpack"
rm -rf /Applications/CoreVetoClassic.app
cp -R "${TMP_DIR}/unpack/CoreVetoClassic.app" /Applications/CoreVetoClassic.app
xattr -dr com.apple.quarantine /Applications/CoreVetoClassic.app 2>/dev/null || true

echo "==> Launching CoreVeto Classic..."
open /Applications/CoreVetoClassic.app
echo "Done! Click 'Install / Repair Root Daemon' inside CoreVeto Classic to enable pf & LaunchDaemon protection."

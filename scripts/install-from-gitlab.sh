#!/usr/bin/env bash
set -euo pipefail

GITLAB_PROJECT="${COREGUARD_GITLAB_PROJECT:-blockerguy/coreguard-mac}"
INSTALL_DEST="/Applications/CoreGuardApp.app"
MODE="release-download"

if [[ "${1:-}" == "--build-from-source" ]]; then
  MODE="source-build"
fi

echo "============================================================"
echo " CoreGuard for macOS Installer ($MODE)"
echo "============================================================"

if [[ "$MODE" == "source-build" ]]; then
  WORK_DIR="$(mktemp -d)"
  trap 'rm -rf "$WORK_DIR"' EXIT
  if [[ -f "Package.swift" && -d "Sources/CoreGuardApp" ]]; then
    SRC_DIR="$(pwd)"
  else
    echo "Cloning https://gitlab.com/${GITLAB_PROJECT}.git..."
    git clone --depth 1 "https://gitlab.com/${GITLAB_PROJECT}.git" "$WORK_DIR/coreguard-mac"
    SRC_DIR="$WORK_DIR/coreguard-mac"
  fi
  cd "$SRC_DIR"
  bash ./scripts/audit-source.sh
  echo "Building CoreGuardApp.app (--release)..."
  swift package --disable-sandbox plugin --allow-writing-to-package-directory package-app -- --release
  rm -rf "$INSTALL_DEST"
  cp -R "dist/CoreGuardApp.app" "$INSTALL_DEST"
else
  WORK_DIR="$(mktemp -d)"
  trap 'rm -rf "$WORK_DIR"' EXIT
  BASE_URL="https://gitlab.com/${GITLAB_PROJECT}/-/releases/permalink/latest/downloads"
  echo "Downloading latest release from https://gitlab.com/${GITLAB_PROJECT}/-/releases ..."
  curl -fL "$BASE_URL/CoreGuard-macOS.zip" -o "$WORK_DIR/CoreGuard-macOS.zip"
  curl -fL "$BASE_URL/SHA256SUMS.txt" -o "$WORK_DIR/SHA256SUMS.txt"

  echo "Verifying cryptographic SHA-256 checksum..."
  (cd "$WORK_DIR" && grep "CoreGuard-macOS.zip" SHA256SUMS.txt | shasum -a 256 -c -)

  ditto -x -k "$WORK_DIR/CoreGuard-macOS.zip" "$WORK_DIR/extracted"
  xattr -dr com.apple.quarantine "$WORK_DIR/extracted/CoreGuardApp.app" 2>/dev/null || true
  codesign --verify --deep --strict "$WORK_DIR/extracted/CoreGuardApp.app"

  rm -rf "$INSTALL_DEST"
  cp -R "$WORK_DIR/extracted/CoreGuardApp.app" "$INSTALL_DEST"
fi

echo "Installed CoreGuard to $INSTALL_DEST"
open "$INSTALL_DEST"

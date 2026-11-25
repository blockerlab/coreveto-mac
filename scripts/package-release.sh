#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "1. Running source transparency & hygiene audit..."
bash ./scripts/audit-source.sh

echo "2. Building Release CoreGuardApp.app..."
if [[ -n "${COREGUARD_SIGN_IDENTITY:-}" ]]; then
  SIGN_IDENTITY="$COREGUARD_SIGN_IDENTITY"
elif DEV_ID="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Developer ID Application:[^"]*\)".*/\1/p' | head -n 1)" && [[ -n "$DEV_ID" ]]; then
  SIGN_IDENTITY="$DEV_ID"
else
  # Public open-source builds use universal Hardened Runtime ad-hoc signing
  # so external Macs do not reject a local machine-specific development certificate.
  SIGN_IDENTITY="-"
fi
echo "   Signing identity: $SIGN_IDENTITY"
swift package --disable-sandbox plugin --allow-writing-to-package-directory package-app -- --release --sign "$SIGN_IDENTITY"

APP_PATH="$REPO_ROOT/dist/CoreGuardApp.app"
ZIP_PATH="$REPO_ROOT/dist/CoreGuard-macOS.zip"
DMG_PATH="$REPO_ROOT/dist/CoreGuard-macOS.dmg"
SUMS_PATH="$REPO_ROOT/dist/SHA256SUMS.txt"

rm -f "$ZIP_PATH" "$DMG_PATH" "$SUMS_PATH"

echo "3. Creating CoreGuard-macOS.zip..."
ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$ZIP_PATH"

echo "4. Creating CoreGuard-macOS.dmg..."
STAGE_DMG="$(mktemp -d)"
cp -R "$APP_PATH" "$STAGE_DMG/CoreGuardApp.app"
ln -s /Applications "$STAGE_DMG/Applications"
hdiutil create -volname "CoreGuard" -srcfolder "$STAGE_DMG" -ov -format UDZO "$DMG_PATH" >/dev/null
rm -rf "$STAGE_DMG"

if [[ -n "${APPLE_NOTARY_PROFILE:-}" ]]; then
  echo "5. Submitting DMG for Apple Notarization (keychain profile: $APPLE_NOTARY_PROFILE)..."
  xcrun notarytool submit "$DMG_PATH" --keychain-profile "$APPLE_NOTARY_PROFILE" --wait
  xcrun stapler staple "$DMG_PATH"
fi

(cd "$REPO_ROOT/dist" && shasum -a 256 CoreGuard-macOS.zip CoreGuard-macOS.dmg > SHA256SUMS.txt)
echo ""
echo "Release artifacts ready in dist/:"
cat "$SUMS_PATH"

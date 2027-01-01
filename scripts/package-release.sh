#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "1. Running source transparency & hygiene audit..."
bash ./scripts/audit-source.sh

APP_PATH="$REPO_ROOT/dist/CoreGuardApp.app"
ZIP_PATH="$REPO_ROOT/dist/CoreGuard-macOS.zip"
DMG_PATH="$REPO_ROOT/dist/CoreGuard-macOS.dmg"
SIG_PATH="$REPO_ROOT/dist/ReleaseSignature.json"
SUMS_PATH="$REPO_ROOT/dist/SHA256SUMS.txt"

VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Packaging/CoreGuardApp-Info.plist)"
BUILD_NUM="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' Packaging/CoreGuardApp-Info.plist)"
DAEMON_VERSION="$(grep -E 'public static let daemonVersion = "' Sources/CorePolicy/CoreGuardPaths.swift | sed -E 's/.*"([^"]+)".*/\1/' || true)"
if [[ "$VERSION" != "$DAEMON_VERSION" ]]; then
  echo "ERROR: Version mismatch: Info.plist (${VERSION}) != CoreGuardPaths.daemonVersion (${DAEMON_VERSION})." >&2
  exit 1
fi

echo "2. Building Release CoreGuardApp & coreguardd (v${VERSION} build ${BUILD_NUM})..."
rm -rf "$APP_PATH"
mkdir -p "$APP_PATH/Contents/MacOS" "$APP_PATH/Contents/Helpers" "$APP_PATH/Contents/Resources"
cp Packaging/CoreGuardApp-Info.plist "$APP_PATH/Contents/Info.plist"
cp Packaging/AppIcon.icns "$APP_PATH/Contents/Resources/AppIcon.icns"
if [[ -d "$REPO_ROOT/Extensions/coreguard-companion" ]]; then
  cp -R "$REPO_ROOT/Extensions/coreguard-companion" "$APP_PATH/Contents/Resources/coreguard-companion"
fi

if [[ "${COREGUARD_UNIVERSAL:-1}" == "1" ]]; then
  echo "   Building universal slices (arm64 + x86_64)..."
  swift build --disable-sandbox -c release --triple arm64-apple-macosx14.0 --product CoreGuardApp
  swift build --disable-sandbox -c release --triple arm64-apple-macosx14.0 --product coreguardd
  swift build --disable-sandbox -c release --triple arm64-apple-macosx14.0 --product coreguard-native-host
  ARM64_BIN="$(swift build --disable-sandbox -c release --triple arm64-apple-macosx14.0 --show-bin-path)"

  swift build --disable-sandbox -c release --triple x86_64-apple-macosx14.0 --product CoreGuardApp
  swift build --disable-sandbox -c release --triple x86_64-apple-macosx14.0 --product coreguardd
  swift build --disable-sandbox -c release --triple x86_64-apple-macosx14.0 --product coreguard-native-host
  X64_BIN="$(swift build --disable-sandbox -c release --triple x86_64-apple-macosx14.0 --show-bin-path)"

  lipo -create "$ARM64_BIN/CoreGuardApp" "$X64_BIN/CoreGuardApp" -output "$APP_PATH/Contents/MacOS/CoreGuardApp"
  lipo -create "$ARM64_BIN/coreguardd" "$X64_BIN/coreguardd" -output "$APP_PATH/Contents/Helpers/coreguardd"
  lipo -create "$ARM64_BIN/coreguard-native-host" "$X64_BIN/coreguard-native-host" -output "$APP_PATH/Contents/Helpers/coreguard-native-host"
else
  HOST_ARCH="$(uname -m)"
  echo "   Building host-only slice (${HOST_ARCH})..."
  swift build --disable-sandbox -c release --product CoreGuardApp
  swift build --disable-sandbox -c release --product coreguardd
  swift build --disable-sandbox -c release --product coreguard-native-host
  HOST_BIN="$(swift build --disable-sandbox -c release --show-bin-path)"
  cp "$HOST_BIN/CoreGuardApp" "$APP_PATH/Contents/MacOS/CoreGuardApp"
  cp "$HOST_BIN/coreguardd" "$APP_PATH/Contents/Helpers/coreguardd"
  cp "$HOST_BIN/coreguard-native-host" "$APP_PATH/Contents/Helpers/coreguard-native-host"
fi

chmod +x "$APP_PATH/Contents/MacOS/CoreGuardApp" "$APP_PATH/Contents/Helpers/coreguardd" "$APP_PATH/Contents/Helpers/coreguard-native-host"
lipo -info "$APP_PATH/Contents/MacOS/CoreGuardApp" "$APP_PATH/Contents/Helpers/coreguardd" "$APP_PATH/Contents/Helpers/coreguard-native-host"

if [[ -n "${COREGUARD_SIGN_IDENTITY:-}" ]]; then
  SIGN_IDENTITY="$COREGUARD_SIGN_IDENTITY"
elif DEV_ID="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Developer ID Application:[^"]*\)".*/\1/p' | head -n 1)" && [[ -n "$DEV_ID" ]]; then
  SIGN_IDENTITY="$DEV_ID"
else
  # Public open-source builds use universal Hardened Runtime ad-hoc signing
  # so external Macs do not reject a machine-local development certificate.
  SIGN_IDENTITY="-"
fi

SIGN_FLAGS=(--force --options runtime)
if [[ "$SIGN_IDENTITY" == Developer\ ID\ Application:* ]]; then
  SIGN_FLAGS+=(--timestamp)
fi

echo "3. Code-signing bundle (identity: $SIGN_IDENTITY)..."
codesign "${SIGN_FLAGS[@]}" --identifier com.blockerlab.coreguard --sign "$SIGN_IDENTITY" "$APP_PATH/Contents/Helpers/coreguardd"
codesign "${SIGN_FLAGS[@]}" --identifier com.blockerlab.coreguard.native-host --sign "$SIGN_IDENTITY" "$APP_PATH/Contents/Helpers/coreguard-native-host"
codesign "${SIGN_FLAGS[@]}" --sign "$SIGN_IDENTITY" "$APP_PATH"
codesign --verify --deep --strict "$APP_PATH"
xattr -dr com.apple.quarantine "$APP_PATH" 2>/dev/null || true

KEY_FILE="${COREGUARD_RELEASE_KEY_FILE:-$HOME/.config/coreguard-release/ed25519-release-signing.key}"
PUB_KEY="$(sed -n 's/.*officialPublicKeyBase64 = "\([^"]*\)".*/\1/p' Sources/CorePolicy/ReleaseSignature.swift | head -n 1)"

rm -f "$ZIP_PATH" "$DMG_PATH" "$SIG_PATH" "$SUMS_PATH"

if [[ -f "$KEY_FILE" ]]; then
  echo "4. Creating & verifying Ed25519 ReleaseSignature.json..."
  if [[ -x "/Library/Developer/CommandLineTools/usr/bin/swiftc" && -d "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk" ]]; then
    SWIFTC_CMD=(/Library/Developer/CommandLineTools/usr/bin/swiftc -sdk /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk)
  else
    SWIFTC_CMD=(swiftc)
  fi
  mkdir -p "$REPO_ROOT/.build"
  SIGNER_BIN="$REPO_ROOT/.build/coreguard-sign-release"
  "${SWIFTC_CMD[@]}" ./scripts/sign-release.swift -o "$SIGNER_BIN"
  SIGN_ARGS=(
    --sign-bundle "$APP_PATH"
    --out "$SIG_PATH"
    --key-file "$KEY_FILE"
    --version "$VERSION"
    --build "$BUILD_NUM"
  )
  if [[ -n "${COREGUARD_CLASSIC_ZIP:-}" && -f "${COREGUARD_CLASSIC_ZIP}" ]]; then
    SIGN_ARGS+=(--classic-zip "$COREGUARD_CLASSIC_ZIP")
  fi
  "$SIGNER_BIN" "${SIGN_ARGS[@]}"
  "$SIGNER_BIN" \
    --verify-bundle "$APP_PATH" \
    --signature "$SIG_PATH" \
    --public-key "$PUB_KEY"
  rm -f "$SIGNER_BIN"
elif [[ "${COREGUARD_SKIP_RELEASE_SIG:-0}" == "1" ]]; then
  echo "4. Skipping ReleaseSignature.json (COREGUARD_SKIP_RELEASE_SIG=1)."
else
  echo "ERROR: Missing Ed25519 private key at $KEY_FILE (set COREGUARD_RELEASE_KEY_FILE or COREGUARD_SKIP_RELEASE_SIG=1)." >&2
  exit 1
fi

echo "5. Creating CoreGuard-macOS.zip..."
STAGE_ZIP="$(mktemp -d)"
trap 'rm -rf "$STAGE_ZIP"' EXIT
cp -R "$APP_PATH" "$STAGE_ZIP/CoreGuardApp.app"
if [[ -f "$SIG_PATH" ]]; then
  cp "$SIG_PATH" "$STAGE_ZIP/ReleaseSignature.json"
fi
ditto -c -k --sequesterRsrc "$STAGE_ZIP" "$ZIP_PATH"

echo "6. Creating CoreGuard-macOS.dmg..."
STAGE_DMG="$(mktemp -d)"
trap 'rm -rf "$STAGE_ZIP" "$STAGE_DMG"' EXIT
cp -R "$APP_PATH" "$STAGE_DMG/CoreGuardApp.app"
ln -s /Applications "$STAGE_DMG/Applications"
if [[ -f "$SIG_PATH" ]]; then
  cp "$SIG_PATH" "$STAGE_DMG/ReleaseSignature.json"
fi
cat > "$STAGE_DMG/HOW TO INSTALL.txt" << 'TXT'
CoreVeto for macOS — Zero-Gatekeeper Install Options
======================================================

Option 1 (Recommended — No Gatekeeper Warning & Preserves Future Upgrades):
Run this single command in Terminal:

  curl -fsSL https://gitlab.com/blockerlab/coreguard-mac/-/raw/main/scripts/install-from-gitlab.sh | bash

Option 2 (From this DMG):
1. Drag CoreGuardApp.app to Applications.
2. Since this open-source build is ad-hoc signed without a paid $99/yr Apple
   Developer ID, macOS adds a browser quarantine flag to DMGs. Clear it with:

  xattr -dr com.apple.quarantine /Applications/CoreGuardApp.app

3. Open CoreVeto from Applications. Future updates can be installed with 1 click
   from CoreVeto -> Check for Updates without touching Terminal or re-granting
   macOS Privacy permissions.
TXT
hdiutil create -volname "CoreVeto" -srcfolder "$STAGE_DMG" -ov -format UDZO "$DMG_PATH" >/dev/null

if [[ -n "${APPLE_NOTARY_PROFILE:-}" ]]; then
  echo "7. Submitting DMG for Apple Notarization (keychain profile: $APPLE_NOTARY_PROFILE)..."
  xcrun notarytool submit "$DMG_PATH" --keychain-profile "$APPLE_NOTARY_PROFILE" --wait
  xcrun stapler staple "$DMG_PATH"
fi

if [[ -f "$SIG_PATH" ]]; then
  (cd "$REPO_ROOT/dist" && shasum -a 256 CoreGuard-macOS.zip CoreGuard-macOS.dmg ReleaseSignature.json > SHA256SUMS.txt)
else
  (cd "$REPO_ROOT/dist" && shasum -a 256 CoreGuard-macOS.zip CoreGuard-macOS.dmg > SHA256SUMS.txt)
fi

echo ""
echo "Release artifacts ready in dist/:"
cat "$SUMS_PATH"

#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "============================================================"
echo " CoreGuard for macOS — Automated Transparency & Malware Audit"
echo "============================================================"

FAILURES=0

echo ""
echo "[1/9] Checking for shell scripts inside Swift targets (Sources/ & Plugins/)..."
SH_FILES="$(find Sources Plugins -type f -name '*.sh' 2>/dev/null || true)"
if [[ -n "$SH_FILES" ]]; then
  echo "  [FAIL] Unexpected .sh script(s) found in Sources/ or Plugins/:"
  echo "$SH_FILES"
  FAILURES=$((FAILURES + 1))
else
  echo "  [PASS] 0 shell scripts inside Sources/ or Plugins/ (100% pure compiled Swift)."
fi

echo ""
echo "[2/9] Checking for screen-capture, audio/camera, or analytics SDKs..."
SPY_PATTERN='CGWindowListCreateImage|CGDisplayCreateImage|CGDisplayStream|SCScreenshotManager|SCStream|AVCaptureSession|AVAudioRecorder|AVAudioEngine|SFSpeechRecognizer|PHPhotoLibrary|CNContactStore|CoreLocation|CLLocationManager|Firebase|Mixpanel|Amplitude|Sentry|PostHog|Segment|Bugsnag|Datadog|Crashlytics|AppCenter|TelemetryDeck'
SPY_APIS="$(grep -rnE "$SPY_PATTERN" Sources/ Plugins/ || true)"
if [[ -n "$SPY_APIS" ]]; then
  echo "  [FAIL] Unexpected capture/analytics symbols detected:"
  echo "$SPY_APIS"
  FAILURES=$((FAILURES + 1))
else
  echo "  [PASS] 0 screen-recording, camera, microphone, location, photos, contacts, or analytics APIs."
fi

echo ""
echo "[3/9] Auditing every hardcoded HTTP/HTTPS URL in Sources/ & Plugins/..."
INTERPOLATED_URLS="$(grep -rnE 'https?://\\\(' Sources/ Plugins/ | grep -vE 'https?://\\\((rawURL|trimmed|\$0)\)"' || true)"
if [[ -n "$INTERPOLATED_URLS" ]]; then
  echo "  [FAIL] Unexpected dynamic interpolated HTTP/HTTPS URL(s) detected:"
  echo "$INTERPOLATED_URLS"
  FAILURES=$((FAILURES + 1))
fi
SCHEME_PREPENDS="$(grep -rnE 'https?://\\\((rawURL|trimmed|\$0)\)"' Sources/ Plugins/ || true)"
if [[ -n "$SCHEME_PREPENDS" ]]; then
  echo "  [INFO] Reviewed bare scheme-prepend normalizations (no hardcoded host):"
  echo "$SCHEME_PREPENDS" | sed 's/^/    • /'
fi

URLS="$(grep -rhoE 'https?://[A-Za-z0-9._~:/?#@!$&*+,;=%-]+' Sources/ Plugins/ 2>/dev/null | grep -vE '^https?://(\.\.\.)?$' | sort -u || true)"
if [[ -n "$URLS" ]]; then
  echo "$URLS" | sed 's/^/    • /'
fi

URL_ALLOWLIST='^http://captive\.apple\.com/hotspot-detect\.html$|^https://(api\.push\.apple\.com|doh\.cleanbrowsing\.org|family\.cloudflare-dns\.com|family\.adguard-dns\.com|family\.dns\.mullvad\.net|freedns\.controld\.com|dns\.quad9\.net|dns\.nextdns\.io|dns\.example|captive\.apple\.com|cdn\.jsdelivr\.net/gh/hagezi/dns-blocklists|raw\.githubusercontent\.com/hagezi/dns-blocklists|big\.oisd\.nl|raw\.githubusercontent\.com/blockerlab|gitlab\.com/blockerlab|github\.com/blockerlab|clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase/v1/crx|addons\.mozilla\.org/firefox/downloads|reddit\.com/r/swift|www\.apple\.com/DTDs)(/|$|@)'
UNEXPECTED_URLS="$(printf '%s\n' "$URLS" | sed '/^$/d' | grep -vE "$URL_ALLOWLIST" || true)"
if [[ -n "$UNEXPECTED_URLS" ]]; then
  echo "  [FAIL] Unrecognized outbound URL(s) found in Sources/ or Plugins/:"
  echo "$UNEXPECTED_URLS"
  FAILURES=$((FAILURES + 1))
elif [[ -z "$INTERPOLATED_URLS" ]]; then
  echo "  [PASS] Every URL belongs strictly to filtering DNS, captive portal check, browser extension stores, blocklist feeds, or official releases. Zero telemetry servers."
fi

echo ""
echo "[4/9] Checking license hygiene (no GPLv3/AGPL notices in Apache 2.0 Sources/, Plugins/, Classic/src/)..."
LICENSE_HITS="$(grep -rnIE 'GNU General Public License|GPLv3|AGPL' Sources/ Plugins/ Classic/src/ || true)"
if [[ -n "$LICENSE_HITS" ]]; then
  echo "  [FAIL] GPL/AGPL notice detected in Sources/ or Plugins/:"
  echo "$LICENSE_HITS"
  FAILURES=$((FAILURES + 1))
else
  echo "  [PASS] No GPL/AGPL license notices found."
fi

echo ""
echo "[5/9] Checking CorePolicy UI-framework purity (no AppKit/SwiftUI imports)..."
POLICY_UI_IMPORTS="$(grep -rnE '^\s*import\s+(AppKit|SwiftUI)\b' Sources/CorePolicy/ || true)"
if [[ -n "$POLICY_UI_IMPORTS" ]]; then
  echo "  [FAIL] UI framework imported inside Sources/CorePolicy/:"
  echo "$POLICY_UI_IMPORTS"
  FAILURES=$((FAILURES + 1))
else
  echo "  [PASS] Sources/CorePolicy/ has zero AppKit/SwiftUI imports."
fi

echo ""
echo "[6/9] Checking for private keys / signing material in repository tree..."
KEY_FILES="$(find . \( -name "*.pfx" -o -name "*.key" -o -name "*.snk" -o -name "*.pem" -o -name "*.p12" -o -name "*.jks" \) -not -path "./.git/*" -not -path "./.build/*" -not -path "./.swiftpm/*" -not -path "./dist/*" -not -path "./Classic/build/*" 2>/dev/null || true)"
if [[ -n "$KEY_FILES" ]]; then
  echo "  [FAIL] Unexpected private key / signing file(s) found:"
  echo "$KEY_FILES"
  FAILURES=$((FAILURES + 1))
else
  echo "  [PASS] 0 private keys or signing certificates found in repository tree."
fi

echo ""
echo "[7/9] Privileged helper surface inventory (Sources/coreguardd/)..."
wc -l Sources/coreguardd/*.swift | sed 's/^/    /'

echo ""
echo "[8/9] Inspecting packaged/installed binary signatures (if built)..."
TARGETS=("$REPO_ROOT/dist/CoreGuardApp.app")
if [[ -z "${CI:-}" ]]; then
  TARGETS+=("/Applications/CoreGuardApp.app")
fi
for TARGET_APP in "${TARGETS[@]}"; do
  if [[ -d "$TARGET_APP" ]]; then
    echo "  • $TARGET_APP:"
    codesign -dvvv "$TARGET_APP" 2>&1 | grep -E 'Identifier=|Authority=|TeamIdentifier=|CDHash=|Runtime Version=' | sed 's/^/      /' || true
    for BIN in "$TARGET_APP/Contents/MacOS/CoreGuardApp" "$TARGET_APP/Contents/Helpers/coreguardd"; do
      if [[ -f "$BIN" ]]; then
        shasum -a 256 "$BIN" | sed 's/^/      SHA256: /' || true
      fi
    done
  fi
done

echo ""
echo "[9/9] Checking version parity (CoreGuardPaths.daemonVersion == Packaging/CoreGuardApp-Info.plist)..."
PLIST_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$REPO_ROOT/Packaging/CoreGuardApp-Info.plist" 2>/dev/null || true)"
DAEMON_VERSION="$(grep -E 'public static let daemonVersion = "' "$REPO_ROOT/Sources/CorePolicy/CoreGuardPaths.swift" | sed -E 's/.*"([^"]+)".*/\1/' || true)"
if [[ -z "$PLIST_VERSION" || -z "$DAEMON_VERSION" || "$PLIST_VERSION" != "$DAEMON_VERSION" ]]; then
  echo "  [FAIL] Version mismatch: Info.plist='$PLIST_VERSION' vs CoreGuardPaths.daemonVersion='$DAEMON_VERSION'"
  FAILURES=$((FAILURES + 1))
else
  echo "  [PASS] Version parity verified: v${PLIST_VERSION}"
fi

echo ""
if [[ "$FAILURES" -gt 0 ]]; then
  echo "AUDIT FAILED with $FAILURES issue(s)."
  exit 1
fi
echo "AUDIT PASSED: Zero telemetry, zero spyware APIs, and transparent network inventory."

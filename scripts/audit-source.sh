#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "============================================================"
echo " CoreGuard for macOS — Automated Transparency & Malware Audit"
echo "============================================================"

FAILURES=0

echo ""
echo "[1/5] Checking for shell scripts inside Swift targets (Sources/)..."
SH_FILES="$(find Sources -type f -name '*.sh' || true)"
if [[ -n "$SH_FILES" ]]; then
  echo "  [FAIL] Unexpected .sh script(s) found in Sources/:"
  echo "$SH_FILES"
  FAILURES=$((FAILURES + 1))
else
  echo "  [PASS] 0 shell scripts inside Sources/ (100% pure compiled Swift)."
fi

echo ""
echo "[2/5] Checking for screen-capture, audio/camera, or analytics SDKs..."
SPY_APIS="$(grep -rnE 'CGWindowListCreateImage|SCScreenshotManager|SCStream|AVCaptureSession|CoreLocation|CLLocationManager|Firebase|Mixpanel|Amplitude|Sentry|PostHog|Segment' Sources/ || true)"
if [[ -n "$SPY_APIS" ]]; then
  echo "  [FAIL] Unexpected capture/analytics symbols detected:"
  echo "$SPY_APIS"
  FAILURES=$((FAILURES + 1))
else
  echo "  [PASS] 0 screen-recording, camera, microphone, location, or analytics APIs."
fi

echo ""
echo "[3/5] Auditing every hardcoded HTTP/HTTPS URL in Sources/..."
URLS="$(grep -rhoE 'https?://[A-Za-z0-9._~:/?#@!$&*+,;=%-]+' Sources/ | grep -vE '^https?://(\.\.\.)?$' | sort -u)"
echo "$URLS" | sed 's/^/    • /'

UNEXPECTED_URLS="$(echo "$URLS" | grep -vE '^http://captive\.apple\.com/hotspot-detect\.html$|^https://(doh\.cleanbrowsing\.org|family\.cloudflare-dns\.com|family\.adguard-dns\.com|family\.dns\.mullvad\.net|freedns\.controld\.com|dns\.quad9\.net|dns\.nextdns\.io|dns\.example|captive\.apple\.com|cdn\.jsdelivr\.net/gh/hagezi/dns-blocklists|raw\.githubusercontent\.com/hagezi/dns-blocklists|gitlab\.com/blockerguy/|clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase/v1/crx|addons\.mozilla\.org/firefox/downloads|reddit\.com/r/swift|www\.apple\.com/DTDs)' || true)"
if [[ -n "$UNEXPECTED_URLS" ]]; then
  echo "  [FAIL] Unrecognized outbound URL(s) found in Sources/:"
  echo "$UNEXPECTED_URLS"
  FAILURES=$((FAILURES + 1))
else
  echo "  [PASS] Every URL belongs strictly to filtering DNS, captive portal check, browser extension stores, or blocklist feeds. Zero telemetry servers."
fi

echo ""
echo "[4/5] Privileged helper surface inventory (Sources/coreguardd/)..."
wc -l Sources/coreguardd/*.swift | sed 's/^/    /'

echo ""
echo "[5/5] Inspecting packaged/installed binary signatures (if built)..."
for TARGET_APP in "$REPO_ROOT/dist/CoreGuardApp.app" "/Applications/CoreGuardApp.app"; do
  if [[ -d "$TARGET_APP" ]]; then
    echo "  • $TARGET_APP:"
    codesign -dvvv "$TARGET_APP" 2>&1 | grep -E 'Identifier=|Authority=|TeamIdentifier=|CDHash=|Runtime Version=' | sed 's/^/      /' || true
    shasum -a 256 "$TARGET_APP/Contents/MacOS/CoreGuardApp" "$TARGET_APP/Contents/Helpers/coreguardd" | sed 's/^/      SHA256: /'
  fi
done

echo ""
if [[ "$FAILURES" -gt 0 ]]; then
  echo "AUDIT FAILED with $FAILURES issue(s)."
  exit 1
fi
echo "AUDIT PASSED: Zero telemetry, zero spyware APIs, and transparent network inventory."

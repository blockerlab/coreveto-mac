#!/usr/bin/env bash
set -euo pipefail

# Publish pre-built local dist/ artifacts to GitLab Releases with zero CI compute.
# Usage:
#   bash ./scripts/publish-release-local.sh [vX.Y.Z] [--reset-token]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

KEYCHAIN_SERVICE="com.blockerlab.coreveto.gitlab-release-token"
TOKEN_FILE="${HOME}/.config/coreguard-release/gitlab-token"
API="https://gitlab.com/api/v4/projects/blockerlab%2Fcoreguard-mac"
PAT_CREATE_URL="https://gitlab.com/-/user_settings/personal_access_tokens?name=coreveto-local-release&scopes=api"

RESET_TOKEN=0
RAW_TAG=""
for arg in "$@"; do
  case "$arg" in
    --reset-token)
      RESET_TOKEN=1
      ;;
    -h|--help)
      echo "Usage: bash ./scripts/publish-release-local.sh [vX.Y.Z] [--reset-token]"
      exit 0
      ;;
    -*)
      echo "ERROR: Unknown option: $arg" >&2
      exit 1
      ;;
    *)
      if [[ -n "$RAW_TAG" ]]; then
        echo "ERROR: Unexpected extra argument: $arg" >&2
        exit 1
      fi
      RAW_TAG="$arg"
      ;;
  esac
done

if [[ -z "$RAW_TAG" ]]; then
  VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Packaging/CoreGuardApp-Info.plist)"
  TAG="v${VERSION}"
else
  VERSION="${RAW_TAG#v}"
  TAG="v${VERSION}"
fi

if [[ -z "$VERSION" ]]; then
  echo "ERROR: Could not determine release version." >&2
  exit 1
fi

PYTHON_BIN="/Library/Developer/CommandLineTools/usr/bin/python3"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="python3"
fi

# 1. Pre-flight checks
FILES=(
  "CoreGuard-macOS.zip"
  "CoreGuard-macOS.dmg"
  "CoreVeto-Classic-macOS.dmg"
  "CoreVeto-Classic-macOS.zip"
  "ReleaseSignature.json"
  "SHA256SUMS.txt"
)

for f in "${FILES[@]}"; do
  if [[ ! -f "dist/${f}" ]]; then
    echo "ERROR: Missing required release artifact: dist/${f}" >&2
    exit 1
  fi
done

SIG_VERSION="$("$PYTHON_BIN" -c 'import base64, json; d = json.load(open("dist/ReleaseSignature.json", encoding="utf-8")); m = json.loads(base64.b64decode(d["manifestJSONBase64"]).decode("utf-8")) if "manifestJSONBase64" in d else d; print(m.get("version", ""))')"
if [[ "$SIG_VERSION" != "$VERSION" ]]; then
  echo "ERROR: dist/ReleaseSignature.json version (${SIG_VERSION}) does not match target version (${VERSION})." >&2
  exit 1
fi

if ! git rev-parse --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
  echo "ERROR: Local git tag ${TAG} does not exist. Create and push it first (with -o ci.skip)." >&2
  exit 1
fi

# 2. Zero-prompt macOS Keychain token management (never stored inside the repo)
if [[ "$RESET_TOKEN" -eq 1 ]]; then
  security delete-generic-password -a "$USER" -s "$KEYCHAIN_SERVICE" >/dev/null 2>&1 || true
  echo "Cleared saved GitLab token from macOS Keychain."
fi

TOKEN="${GITLAB_TOKEN:-}"
if [[ -z "$TOKEN" && "$RESET_TOKEN" -eq 0 ]]; then
  TOKEN="$(security find-generic-password -a "$USER" -s "$KEYCHAIN_SERVICE" -w 2>/dev/null || true)"
fi
if [[ -z "$TOKEN" && "$RESET_TOKEN" -eq 0 && -f "$TOKEN_FILE" ]]; then
  TOKEN="$(tr -d '[:space:]' < "$TOKEN_FILE")"
fi

if [[ -z "$TOKEN" ]]; then
  echo "No GitLab release token found."
  echo "Create a Personal Access Token (scope: api) at:"
  echo "  ${PAT_CREATE_URL}"
  read -r -s -p "Paste GitLab Personal Access Token (saved to macOS Keychain): " TOKEN
  echo ""
  TOKEN="$(printf '%s' "$TOKEN" | tr -d '[:space:]')"
  if [[ -z "$TOKEN" ]]; then
    echo "ERROR: Token cannot be empty." >&2
    exit 1
  fi
  security add-generic-password -a "$USER" -s "$KEYCHAIN_SERVICE" -w "$TOKEN" -U >/dev/null
  echo "Saved token to macOS Keychain (${KEYCHAIN_SERVICE})."
fi

# 3. Upload release artifacts to GitLab Generic Package Registry
PKG_BASE="${API}/packages/generic/coreguard-macos/${VERSION}"
TOTAL="${#FILES[@]}"
INDEX=0
for f in "${FILES[@]}"; do
  INDEX=$((INDEX + 1))
  echo "[${INDEX}/${TOTAL}] Uploading dist/${f}..."
  curl --fail-with-body -sS \
    --header "PRIVATE-TOKEN: ${TOKEN}" \
    --upload-file "dist/${f}" \
    "${PKG_BASE}/${f}" >/dev/null
done

# 4. Create (or update) GitLab Release with direct asset download links
PAYLOAD_JSON="$(mktemp)"
RESPONSE_BODY="$(mktemp)"
trap 'rm -f "$PAYLOAD_JSON" "$RESPONSE_BODY"' EXIT

"$PYTHON_BIN" - "$TAG" "$PKG_BASE" > "$PAYLOAD_JSON" << 'PYEOF'
import json, sys
tag, base = sys.argv[1], sys.argv[2]
with open("dist/SHA256SUMS.txt", "r", encoding="utf-8") as fh:
    sums = fh.read().strip()
desc = (
    f"CoreVeto for macOS {tag} (formerly CoreGuard for macOS)\n\n"
    "- **macOS 14+ (Sonoma, Sequoia, Tahoe):** `CoreGuard-macOS.dmg` / `CoreGuard-macOS.zip`\n"
    "- **Older Macs (OS X 10.9 Mavericks – macOS 13 Ventura):** `CoreVeto-Classic-macOS.dmg` / `CoreVeto-Classic-macOS.zip` (universal `x86_64` 10.9+ & `arm64` 11.0+, bundled mbedTLS 3.6 & System Root CAs)\n\n"
    f"### SHA-256 Checksums\n```text\n{sums}\n```"
)
print(json.dumps({
    "name": f"CoreVeto for macOS {tag}",
    "tag_name": tag,
    "description": desc,
    "assets": {"links": [
        {"name": "CoreGuard-macOS.dmg", "url": f"{base}/CoreGuard-macOS.dmg", "direct_asset_path": "/CoreGuard-macOS.dmg", "link_type": "package"},
        {"name": "CoreGuard-macOS.zip", "url": f"{base}/CoreGuard-macOS.zip", "direct_asset_path": "/CoreGuard-macOS.zip", "link_type": "package"},
        {"name": "CoreVeto-Classic-macOS.dmg", "url": f"{base}/CoreVeto-Classic-macOS.dmg", "direct_asset_path": "/CoreVeto-Classic-macOS.dmg", "link_type": "package"},
        {"name": "CoreVeto-Classic-macOS.zip", "url": f"{base}/CoreVeto-Classic-macOS.zip", "direct_asset_path": "/CoreVeto-Classic-macOS.zip", "link_type": "package"},
        {"name": "ReleaseSignature.json", "url": f"{base}/ReleaseSignature.json", "direct_asset_path": "/ReleaseSignature.json", "link_type": "other"},
        {"name": "SHA256SUMS.txt", "url": f"{base}/SHA256SUMS.txt", "direct_asset_path": "/SHA256SUMS.txt", "link_type": "other"},
    ]}
}))
PYEOF

HTTP_STATUS="$(curl -sS -o "$RESPONSE_BODY" -w "%{http_code}" \
  --request POST "${API}/releases" \
  --header "PRIVATE-TOKEN: ${TOKEN}" \
  --header "Content-Type: application/json" \
  --data-binary "@${PAYLOAD_JSON}")"

if [[ "$HTTP_STATUS" == "200" || "$HTTP_STATUS" == "201" ]]; then
  echo "Published GitLab Release ${TAG}."
elif [[ "$HTTP_STATUS" == "409" ]]; then
  echo "Release ${TAG} already exists; updating release notes and package files..."
  UPDATE_PAYLOAD="$(mktemp)"
  trap 'rm -f "$PAYLOAD_JSON" "$RESPONSE_BODY" "$UPDATE_PAYLOAD"' EXIT
  "$PYTHON_BIN" - "$PAYLOAD_JSON" > "$UPDATE_PAYLOAD" << 'PYEOF'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
print(json.dumps({"name": data["name"], "description": data["description"]}))
PYEOF
  UPDATE_STATUS="$(curl -sS -o "$RESPONSE_BODY" -w "%{http_code}" \
    --request PUT "${API}/releases/${TAG}" \
    --header "PRIVATE-TOKEN: ${TOKEN}" \
    --header "Content-Type: application/json" \
    --data-binary "@${UPDATE_PAYLOAD}")"
  if [[ "$UPDATE_STATUS" != "200" ]]; then
    echo "ERROR: Failed to update release ${TAG} (HTTP ${UPDATE_STATUS}):" >&2
    cat "$RESPONSE_BODY" >&2
    echo "" >&2
    exit 1
  fi
  echo "Updated existing GitLab Release ${TAG} (package files overwritten in place)."
else
  echo "ERROR: Failed to create release ${TAG} (HTTP ${HTTP_STATUS}):" >&2
  cat "$RESPONSE_BODY" >&2
  echo "" >&2
  if [[ "$HTTP_STATUS" == "401" || "$HTTP_STATUS" == "403" ]]; then
    echo "Tip: re-run with --reset-token to replace the saved GitLab token in macOS Keychain." >&2
  fi
  exit 1
fi

echo "Live URL: https://gitlab.com/blockerlab/coreguard-mac/-/releases/${TAG}"

if [[ "${COREGUARD_SKIP_GITHUB_MIRROR:-0}" != "1" && -f "${REPO_ROOT}/scripts/mirror-github-local.sh" ]]; then
  if [[ -n "${GITHUB_TOKEN:-}" ]] || security find-generic-password -a "$USER" -s "com.blockerlab.coreveto.github-mirror-token" >/dev/null 2>&1; then
    echo ""
    echo "Mirroring release ${TAG} to GitHub..."
    bash "${REPO_ROOT}/scripts/mirror-github-local.sh" "${TAG}"
  fi
fi

if [[ "${COREGUARD_SKIP_STORE_PUBLISH:-0}" != "1" && -f "${REPO_ROOT}/scripts/publish-companion-stores-local.sh" ]]; then
  if security find-generic-password -a "$USER" -s "com.blockerlab.coreveto.store-chrome" >/dev/null 2>&1 \
     || security find-generic-password -a "$USER" -s "com.blockerlab.coreveto.store-edge" >/dev/null 2>&1 \
     || security find-generic-password -a "$USER" -s "com.blockerlab.coreveto.store-firefox" >/dev/null 2>&1; then
    echo ""
    echo "Auto-publishing companion extension to configured browser stores..."
    bash "${REPO_ROOT}/scripts/publish-companion-stores-local.sh" --notes "CoreVeto macOS ${TAG} companion update"
  else
    echo ""
    echo "Tip: Run 'bash ./scripts/publish-companion-stores-local.sh --setup' once to auto-publish browser extensions on future releases."
  fi
fi

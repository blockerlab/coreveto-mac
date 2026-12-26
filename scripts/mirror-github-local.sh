#!/usr/bin/env bash
set -euo pipefail

# 1-way local mirror of CoreVeto for macOS (code, tag, and signed dist/ release assets)
# to GitHub using only built-in macOS tools (git, curl, security, python3).
# Zero Homebrew / gh CLI required. Tokens are stored strictly in macOS Keychain.
#
# Usage:
#   bash ./scripts/mirror-github-local.sh [vX.Y.Z] [--code-only] [--reset-token]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

GITHUB_REPO="${COREGUARD_GITHUB_REPO:-blockerlab/coreveto-mac}"
GITHUB_REMOTE_URL="https://github.com/${GITHUB_REPO}.git"
GITHUB_API="https://api.github.com/repos/${GITHUB_REPO}"
GITHUB_UPLOADS_API="https://uploads.github.com/repos/${GITHUB_REPO}"
KEYCHAIN_SERVICE="com.blockerlab.coreveto.github-mirror-token"

CODE_ONLY=0
RESET_TOKEN=0
RAW_TAG=""

for arg in "$@"; do
  case "$arg" in
    --code-only)
      CODE_ONLY=1
      ;;
    --reset-token)
      RESET_TOKEN=1
      ;;
    -h|--help)
      echo "Usage: bash ./scripts/mirror-github-local.sh [vX.Y.Z] [--code-only] [--reset-token]"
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

FILES=(
  "CoreGuard-macOS.zip"
  "CoreGuard-macOS.dmg"
  "CoreVeto-Classic-macOS.dmg"
  "CoreVeto-Classic-macOS.zip"
  "ReleaseSignature.json"
  "SHA256SUMS.txt"
)

if [[ "$CODE_ONLY" -eq 0 ]]; then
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
fi

# Zero-prompt macOS Keychain token management (never stored inside the repo or .git/config)
if [[ "$RESET_TOKEN" -eq 1 ]]; then
  security delete-generic-password -a "$USER" -s "$KEYCHAIN_SERVICE" >/dev/null 2>&1 || true
  echo "Cleared saved GitHub token from macOS Keychain."
fi

TOKEN="${GITHUB_TOKEN:-}"
if [[ -z "$TOKEN" && "$RESET_TOKEN" -eq 0 ]]; then
  TOKEN="$(security find-generic-password -a "$USER" -s "$KEYCHAIN_SERVICE" -w 2>/dev/null || true)"
fi

if [[ -z "$TOKEN" ]]; then
  echo "No GitHub mirror token found in macOS Keychain (${KEYCHAIN_SERVICE})."
  echo "Create a Fine-Grained PAT with Contents: Read and write at:"
  echo "  https://github.com/settings/personal-access-tokens/new"
  read -r -s -p "Paste GitHub Personal Access Token (saved to macOS Keychain): " TOKEN
  echo ""
  TOKEN="$(printf '%s' "$TOKEN" | tr -d '[:space:]')"
  if [[ -z "$TOKEN" ]]; then
    echo "ERROR: Token cannot be empty." >&2
    exit 1
  fi
  security add-generic-password -a "$USER" -s "$KEYCHAIN_SERVICE" -w "$TOKEN" -U >/dev/null
  echo "Saved token to macOS Keychain (${KEYCHAIN_SERVICE})."
fi

# Temp files cleaned up on exit (including ASKPASS helper so token never enters .git/config or argv)
ASKPASS_SCRIPT="$(mktemp)"
PAYLOAD_JSON="$(mktemp)"
RESPONSE_BODY="$(mktemp)"
trap 'rm -f "$ASKPASS_SCRIPT" "$PAYLOAD_JSON" "$RESPONSE_BODY"' EXIT

cat > "$ASKPASS_SCRIPT" << 'ASKEOF'
#!/bin/sh
case "$1" in
  *Username*) printf '%s\n' "x-access-token" ;;
  *) printf '%s\n' "${GITHUB_MIRROR_ASKPASS_TOKEN:-}" ;;
esac
ASKEOF
chmod 700 "$ASKPASS_SCRIPT"

echo "Pushing main to ${GITHUB_REMOTE_URL}..."
REFS=("refs/heads/main:refs/heads/main")
if git rev-parse --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
  REFS+=("refs/tags/${TAG}:refs/tags/${TAG}")
  echo "Including tag ${TAG}..."
fi

GITHUB_MIRROR_ASKPASS_TOKEN="$TOKEN" \
GIT_ASKPASS="$ASKPASS_SCRIPT" \
GIT_TERMINAL_PROMPT=0 \
  git -c credential.helper= push "$GITHUB_REMOTE_URL" "${REFS[@]}"

if [[ "$CODE_ONLY" -eq 1 ]]; then
  echo "Mirrored code to https://github.com/${GITHUB_REPO} (--code-only)."
  exit 0
fi

if ! git rev-parse --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
  echo "ERROR: Local git tag ${TAG} does not exist." >&2
  exit 1
fi

"$PYTHON_BIN" - "$TAG" > "$PAYLOAD_JSON" << 'PYEOF'
import json, sys
tag = sys.argv[1]
with open("dist/SHA256SUMS.txt", "r", encoding="utf-8") as fh:
    sums = fh.read().strip()
body = (
    f"CoreVeto for macOS {tag} (official mirror of https://gitlab.com/blockerlab/coreguard-mac/-/releases/{tag})\n\n"
    "- **macOS 14+ (Sonoma, Sequoia, Tahoe):** `CoreGuard-macOS.dmg` / `CoreGuard-macOS.zip`\n"
    "- **Older Macs (OS X 10.9 Mavericks – macOS 13 Ventura):** `CoreVeto-Classic-macOS.dmg` / `CoreVeto-Classic-macOS.zip` (universal `x86_64` 10.9+ & `arm64` 11.0+, bundled mbedTLS 3.6 & System Root CAs)\n\n"
    "All release binaries are built, signed, and verified locally with offline Ed25519 signatures (`ReleaseSignature.json`).\n\n"
    f"### SHA-256 Checksums\n```text\n{sums}\n```"
)
print(json.dumps({
    "tag_name": tag,
    "name": f"CoreVeto for macOS {tag}",
    "body": body,
    "draft": False,
    "prerelease": False,
}))
PYEOF

GET_STATUS="$(curl -sS -o "$RESPONSE_BODY" -w "%{http_code}" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "${GITHUB_API}/releases/tags/${TAG}")"

if [[ "$GET_STATUS" == "200" ]]; then
  RELEASE_ID="$("$PYTHON_BIN" -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["id"])' "$RESPONSE_BODY")"
  echo "GitHub Release ${TAG} already exists (id=${RELEASE_ID}); updating notes and assets..."
  PATCH_STATUS="$(curl -sS -o "$RESPONSE_BODY" -w "%{http_code}" \
    -X PATCH \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    -H "Content-Type: application/json" \
    --data-binary "@${PAYLOAD_JSON}" \
    "${GITHUB_API}/releases/${RELEASE_ID}")"
  if [[ "$PATCH_STATUS" != "200" ]]; then
    echo "ERROR: Failed to update GitHub release ${TAG} (HTTP ${PATCH_STATUS}):" >&2
    cat "$RESPONSE_BODY" >&2
    echo "" >&2
    exit 1
  fi
elif [[ "$GET_STATUS" == "404" ]]; then
  CREATE_STATUS="$(curl -sS -o "$RESPONSE_BODY" -w "%{http_code}" \
    -X POST \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    -H "Content-Type: application/json" \
    --data-binary "@${PAYLOAD_JSON}" \
    "${GITHUB_API}/releases")"
  if [[ "$CREATE_STATUS" != "201" ]]; then
    echo "ERROR: Failed to create GitHub release ${TAG} (HTTP ${CREATE_STATUS}):" >&2
    cat "$RESPONSE_BODY" >&2
    echo "" >&2
    exit 1
  fi
  RELEASE_ID="$("$PYTHON_BIN" -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["id"])' "$RESPONSE_BODY")"
  echo "Created GitHub Release ${TAG} (id=${RELEASE_ID})."
else
  echo "ERROR: Failed to query GitHub release ${TAG} (HTTP ${GET_STATUS}):" >&2
  cat "$RESPONSE_BODY" >&2
  echo "" >&2
  exit 1
fi

# Delete any pre-existing matching assets before uploading fresh copies
ASSETS_STATUS="$(curl -sS -o "$RESPONSE_BODY" -w "%{http_code}" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "${GITHUB_API}/releases/${RELEASE_ID}/assets")"
if [[ "$ASSETS_STATUS" == "200" ]]; then
  EXISTING_IDS="$("$PYTHON_BIN" - "$RESPONSE_BODY" "${FILES[@]}" << 'PYEOF'
import json, sys
assets = json.load(open(sys.argv[1], encoding="utf-8"))
wanted = set(sys.argv[2:])
for asset in assets:
    if asset.get("name") in wanted:
        print(f"{asset['id']} {asset['name']}")
PYEOF
)"
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    ASSET_ID="${line%% *}"
    ASSET_NAME="${line#* }"
    echo "Removing existing GitHub asset ${ASSET_NAME} (id=${ASSET_ID})..."
    curl -fsS -X DELETE \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: 2022-11-28" \
      "${GITHUB_API}/releases/assets/${ASSET_ID}" >/dev/null
  done <<< "$EXISTING_IDS"
fi

TOTAL="${#FILES[@]}"
INDEX=0
for f in "${FILES[@]}"; do
  INDEX=$((INDEX + 1))
  case "$f" in
    *.zip) CONTENT_TYPE="application/zip" ;;
    *.dmg) CONTENT_TYPE="application/octet-stream" ;;
    *.json) CONTENT_TYPE="application/json" ;;
    *.txt) CONTENT_TYPE="text/plain; charset=utf-8" ;;
    *) CONTENT_TYPE="application/octet-stream" ;;
  esac
  echo "[${INDEX}/${TOTAL}] Uploading dist/${f} to GitHub Release ${TAG}..."
  UP_STATUS="$(curl -sS -o "$RESPONSE_BODY" -w "%{http_code}" \
    -X POST \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    -H "Content-Type: ${CONTENT_TYPE}" \
    --data-binary "@dist/${f}" \
    "${GITHUB_UPLOADS_API}/releases/${RELEASE_ID}/assets?name=${f}")"
  if [[ "$UP_STATUS" != "201" ]]; then
    echo "ERROR: Failed to upload dist/${f} (HTTP ${UP_STATUS}):" >&2
    cat "$RESPONSE_BODY" >&2
    echo "" >&2
    exit 1
  fi
done

unset TOKEN
echo "Published GitHub Release mirror ${TAG}."
echo "Live URL: https://github.com/${GITHUB_REPO}/releases/tag/${TAG}"

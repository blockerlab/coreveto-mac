#!/usr/bin/env bash
set -euo pipefail

# Local Microsoft Edge CRX3 packer & loopback auto-update server for CoreVeto.
# Keeps the dev RSA signing key strictly OUTSIDE the git repo (~/.config/coreguard-dev/)
# so `scripts/audit-source.sh` check [6/8] remains clean.
#
# Usage:
#   bash ./scripts/dev-edge-update.sh build   # Pack CRX3 + write updates.xml
#   bash ./scripts/dev-edge-update.sh start   # Build + start detached background server on http://127.0.0.1:18443/
#   bash ./scripts/dev-edge-update.sh status  # Show background server status and active updates.xml
#   bash ./scripts/dev-edge-update.sh stop    # Stop background server
#   bash ./scripts/dev-edge-update.sh serve   # Build + serve in foreground (Ctrl+C to stop)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT_DIR="$REPO_ROOT/Extensions/coreguard-companion"
UNPACKED_DIR="$REPO_ROOT/dist/edge-local-dev"
DEV_DIR="${HOME}/.config/coreguard-dev"
SERVE_DIR="$DEV_DIR/serve"
KEY_PATH="$DEV_DIR/coreveto-edge-dev.pem"
BUILD_NUM_FILE="$DEV_DIR/build_num"
PID_FILE="$DEV_DIR/server.pid"
LOG_FILE="$DEV_DIR/server.log"
PORT="${COREVETO_DEV_PORT:-18443}"
CMD="${1:-build}"

case "$CMD" in
  build|start|stop|status|serve) ;;
  *)
    echo "Usage: bash ./scripts/dev-edge-update.sh {build|start|status|stop|serve}" >&2
    exit 1
    ;;
esac

mkdir -p "$DEV_DIR" "$SERVE_DIR"

stop_server() {
  local stopped=0
  if [[ -f "$PID_FILE" ]]; then
    local pid
    pid="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null || true
      fi
      stopped=1
    fi
    rm -f "$PID_FILE"
  fi

  if command -v lsof >/dev/null 2>&1; then
    local lpids
    lpids="$(lsof -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)"
    if [[ -n "$lpids" ]]; then
      for lp in $lpids; do
        local cmdline
        cmdline="$(ps -p "$lp" -o command= 2>/dev/null || true)"
        if [[ "$cmdline" == *"$SERVE_DIR"* || ( "$cmdline" == *"python3"* && "$cmdline" == *"ThreadingHTTPServer"* ) ]]; then
          kill "$lp" 2>/dev/null || true
          for _ in $(seq 1 20); do
            kill -0 "$lp" 2>/dev/null || break
            sleep 0.1
          done
          if kill -0 "$lp" 2>/dev/null; then
            kill -9 "$lp" 2>/dev/null || true
          fi
          stopped=1
        fi
      done
    fi
  fi

  return $(( stopped == 1 ? 0 : 0 ))
}

if [[ "$CMD" == "stop" ]]; then
  stop_server
  echo "Stopped local Edge update server on port ${PORT}."
  exit 0
fi

if [[ "$CMD" == "status" ]]; then
  SERVER_PID=""
  PID_ALIVE=0
  if [[ -f "$PID_FILE" ]]; then
    SERVER_PID="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
      PID_ALIVE=1
    fi
  fi
  UPDATES_XML="$(curl -sf --max-time 2 "http://127.0.0.1:${PORT}/updates.xml" 2>/dev/null || true)"
  if [[ "$PID_ALIVE" -eq 1 && -n "$UPDATES_XML" ]]; then
    echo "Status: RUNNING"
    echo "  PID:  ${SERVER_PID}"
    echo "  URL:  http://127.0.0.1:${PORT}/updates.xml"
    echo "  Log:  ${LOG_FILE}"
    echo "  Active updates.xml:"
    printf '%s\n' "$UPDATES_XML" | sed 's/^/    /'
  elif [[ -n "$UPDATES_XML" ]]; then
    echo "Status: RESPONDING (no active PID file)"
    echo "  URL:  http://127.0.0.1:${PORT}/updates.xml"
    echo "  Log:  ${LOG_FILE}"
    echo "  Active updates.xml:"
    printf '%s\n' "$UPDATES_XML" | sed 's/^/    /'
  else
    echo "Status: STOPPED"
    echo "  URL:  http://127.0.0.1:${PORT}/updates.xml"
    echo "  Log:  ${LOG_FILE}"
    if [[ -f "$SERVE_DIR/updates.xml" ]]; then
      echo "  Last built updates.xml:"
      sed 's/^/    /' "$SERVE_DIR/updates.xml"
    fi
  fi
  exit 0
fi

if [[ ! -f "$KEY_PATH" ]]; then
  echo "Generating local dev RSA-2048 signing key at $KEY_PATH (outside git repo)..."
  openssl genrsa -out "$KEY_PATH" 2048 >/dev/null 2>&1
  chmod 600 "$KEY_PATH"
fi

# Ensure bundled ORT + ONNX model assets are present
if [[ ! -f "$EXT_DIR/ort/ort.wasm.min.mjs" || ! -f "$EXT_DIR/models/nsfw_vit_tiny_384_int8.onnx" ]]; then
  bash "$REPO_ROOT/scripts/fetch-visual-assets.sh"
fi

# Bump 4th version component on every build so Edge detects a newer version and auto-updates
BUILD_NUM=1
if [[ -f "$BUILD_NUM_FILE" ]]; then
  BUILD_NUM=$(( $(cat "$BUILD_NUM_FILE") + 1 ))
fi
echo "$BUILD_NUM" > "$BUILD_NUM_FILE"

BASE_VER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$EXT_DIR/manifest.json")"
DEV_VER="${BASE_VER}.${BUILD_NUM}"

STAGE_ROOT="$(mktemp -d)"
STAGE="$STAGE_ROOT/crx"
UNPACKED_STAGE="$STAGE_ROOT/unpacked"
mkdir -p "$STAGE" "$UNPACKED_STAGE" "$UNPACKED_DIR"
trap 'rm -rf "$STAGE_ROOT"' EXIT

PUB_DER="$STAGE_ROOT/pub.der"
openssl rsa -in "$KEY_PATH" -pubout -outform DER -out "$PUB_DER" >/dev/null 2>&1
PUB_KEY_B64="$(python3 -c 'import base64,sys; print(base64.b64encode(open(sys.argv[1],"rb").read()).decode("ascii"))' "$PUB_DER")"

cp "$EXT_DIR/manifest.json" \
   "$EXT_DIR/managed_schema.json" \
   "$EXT_DIR/background.js" \
   "$EXT_DIR/content.js" \
   "$EXT_DIR/picker.js" \
   "$EXT_DIR/offscreen.html" \
   "$EXT_DIR/offscreen.js" \
   "$EXT_DIR/popup.html" \
   "$EXT_DIR/popup.css" \
   "$EXT_DIR/popup.js" \
   "$EXT_DIR/options.html" \
   "$EXT_DIR/options.css" \
   "$EXT_DIR/options.js" \
   "$EXT_DIR/blocked.html" \
   "$EXT_DIR/blocked.js" \
   "$STAGE/"
cp -R "$EXT_DIR/icons" "$STAGE/icons"
cp -R "$EXT_DIR/src" "$STAGE/src"
mkdir -p "$STAGE/ort" "$STAGE/models"
cp "$EXT_DIR/ort/ort.wasm.min.mjs" "$EXT_DIR/ort/ort-wasm-simd-threaded.mjs" "$EXT_DIR/ort/ort-wasm-simd-threaded.wasm" "$STAGE/ort/"
find "$EXT_DIR/models" -maxdepth 1 -name '*.onnx' -exec cp {} "$STAGE/models/" \;
find "$STAGE" -name '.DS_Store' -delete

# Rewrite manifest for Chromium/Edge local CRX3 build
python3 - "$STAGE/manifest.json" "$DEV_VER" << 'PYEOF'
import json, sys
path, dev_ver = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    m = json.load(fh)
m.pop("browser_specific_settings", None)
m.pop("key", None)
m["name"] = "CoreVeto (Local Dev)"
m["version"] = dev_ver
m["background"] = {"service_worker": "background.js", "type": "module"}
m["update_url"] = None
m.pop("update_url", None)
with open(path, "w", encoding="utf-8") as fh:
    json.dump(m, fh, indent=2)
    fh.write("\n")
PYEOF

ZIP_PATH="$STAGE/extension.zip"
(cd "$STAGE" && zip -q -r -X "$ZIP_PATH" .)

# Pack valid CRX3 binary using Python 3 + OpenSSL RSA-SHA256
EXT_ID="$(python3 - "$PUB_DER" "$ZIP_PATH" "$KEY_PATH" "$SERVE_DIR/coreveto.crx" << 'PYEOF'
import hashlib, struct, subprocess, sys

pub_der_path, zip_path, key_path, out_crx_path = sys.argv[1:5]
pub_der = open(pub_der_path, "rb").read()
zip_bytes = open(zip_path, "rb").read()

# Chromium extension ID = first 16 bytes of SHA-256(pub_der), nibbles mapped 0..f -> a..p
digest = hashlib.sha256(pub_der).digest()
crx_id_bytes = digest[:16]
ext_id = "".join(chr(ord("a") + (b >> 4)) + chr(ord("a") + (b & 0x0F)) for b in crx_id_bytes)

# Minimal protobuf varint & length-delimited encoders
def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)

def field_bytes(field_num, data):
    return varint((field_num << 3) | 2) + varint(len(data)) + data

# SignedData { bytes crx_id = 1; }
signed_header_data = field_bytes(1, crx_id_bytes)

# Sign "CRX3 SignedData\x00" + uint32le(len(signed_header_data)) + signed_header_data + zip_bytes
sig_input = b"CRX3 SignedData\x00" + struct.pack("<I", len(signed_header_data)) + signed_header_data + zip_bytes
proc = subprocess.run(
    ["openssl", "dgst", "-sha256", "-sign", key_path],
    input=sig_input,
    capture_output=True,
    check=True,
)
signature = proc.stdout

# AsymmetricKeyProof { bytes public_key = 1; bytes signature = 2; }
proof = field_bytes(1, pub_der) + field_bytes(2, signature)

# CrxFileHeader { repeated AsymmetricKeyProof sha256_with_rsa = 2; bytes signed_header_data = 10000; }
header = field_bytes(2, proof) + field_bytes(10000, signed_header_data)

crx_bytes = b"Cr24" + struct.pack("<II", 3, len(header)) + header + zip_bytes
with open(out_crx_path, "wb") as fh:
    fh.write(crx_bytes)

print(ext_id)
PYEOF
)"

UPDATE_URL="http://127.0.0.1:${PORT}/updates.xml"
CRX_URL="http://127.0.0.1:${PORT}/coreveto.crx"
DEV_BUILD_URL="http://127.0.0.1:${PORT}/dev-build.json"

# Prepare Finder-visible unpacked dev build with deterministic ID key + dev-only auto-reload helper.
# Never modifies Extensions/coreguard-companion/ or the CRX3 staging tree.
cp -R "$STAGE/." "$UNPACKED_STAGE/"
python3 - "$UNPACKED_STAGE/manifest.json" "$DEV_VER" "$PUB_KEY_B64" << 'PYEOF'
import json, sys
path, dev_ver, pub_key_b64 = sys.argv[1:4]
with open(path, "r", encoding="utf-8") as fh:
    m = json.load(fh)
m.pop("browser_specific_settings", None)
m.pop("update_url", None)
m["name"] = "CoreVeto (Local Dev)"
m["version"] = dev_ver
m["key"] = pub_key_b64
m["background"] = {"service_worker": "background.js", "type": "module"}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(m, fh, indent=2)
    fh.write("\n")
PYEOF

cat > "$UNPACKED_STAGE/src/dev-hot-reload.js" << EOF
// Dev-only auto-reload helper injected exclusively into dist/edge-local-dev/.
const LOCAL_BUILD = ${BUILD_NUM};
const DEV_BUILD_URL = "${DEV_BUILD_URL}";
const ALARM_NAME = "coreveto_dev_hot_reload";
let reloading = false;

async function checkForLocalRebuild() {
  if (reloading) return;
  try {
    const res = await fetch(DEV_BUILD_URL, { cache: "no-store" });
    if (!res.ok) return;
    const data = await res.json();
    if (data && typeof data.build === "number" && data.build > LOCAL_BUILD) {
      reloading = true;
      console.log(\`[CoreVeto Local Dev] New local build \${data.version || data.build} detected; reloading extension...\`);
      chrome.runtime.reload();
    }
  } catch (_) {
    // Dev server offline — stay silent and keep working normally.
  }
}

try {
  if (typeof chrome !== "undefined" && chrome.alarms) {
    chrome.alarms.create(ALARM_NAME, { periodInMinutes: 1 });
    chrome.alarms.onAlarm.addListener((alarm) => {
      if (alarm && alarm.name === ALARM_NAME) checkForLocalRebuild();
    });
  }
  if (typeof setInterval === "function") {
    setInterval(checkForLocalRebuild, 3000);
  }
  checkForLocalRebuild();
} catch (_) {}
EOF

python3 - "$UNPACKED_STAGE/background.js" << 'PYEOF'
import sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    content = fh.read()
prefix = 'import "./src/dev-hot-reload.js";\n'
if not content.startswith(prefix):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(prefix + content)
PYEOF

rsync -a --delete "$UNPACKED_STAGE/" "$UNPACKED_DIR/"

cat > "$SERVE_DIR/updates.xml" << EOF
<?xml version='1.0' encoding='UTF-8'?>
<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>
  <app appid='${EXT_ID}'>
    <updatecheck codebase='${CRX_URL}' version='${DEV_VER}' />
  </app>
</gupdate>
EOF

# Write dev-build.json AFTER rsync completes so hot-reload never races a half-synced directory.
python3 - "$SERVE_DIR/dev-build.json" "$EXT_ID" "$DEV_VER" "$BUILD_NUM" "$UNPACKED_DIR" << 'PYEOF'
import json, sys
out_path, ext_id, dev_ver, build_num, unpacked_dir = sys.argv[1:6]
payload = {
    "name": "CoreVeto (Local Dev)",
    "extensionId": ext_id,
    "version": dev_ver,
    "build": int(build_num),
    "unpackedPath": unpacked_dir,
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
PYEOF

echo "============================================================"
echo " CoreVeto Local Edge Dev Build Complete"
echo "============================================================"
echo "  Version:      ${DEV_VER}"
echo "  Extension ID: ${EXT_ID}"
echo "  Unpacked Dir: ${UNPACKED_DIR}"
echo "  Auto-Reload:  ${DEV_BUILD_URL}"
echo "  CRX3 / XML:   ${SERVE_DIR}/coreveto.crx"
echo "                ${UPDATE_URL}"
echo ""
echo "  Non-MDM Mac (Recommended — 1-time load + auto-reload):"
echo "    1. Open edge://extensions -> turn ON Developer mode"
echo "    2. Click Load unpacked -> pick ${UNPACKED_DIR}"
echo "    3. Future 'bash ./scripts/dev-edge-update.sh build' runs auto-reload in ~3s."
echo ""
echo "  MDM-enrolled Mac / Windows enterprise testing:"
echo "    • CoreVeto -> Web & Keywords -> Distractions & Elements -> Companion Extension ID Override:"
echo "      ${EXT_ID}"
echo "    • CoreVeto -> Browsers -> Enforced Extensions:"
echo "      ${EXT_ID};${UPDATE_URL}"
echo ""
echo "  Note: Deterministic ID ${EXT_ID} matches CoreVeto managed policy & Native Messaging."
echo "        Dev key stays outside repo at ${KEY_PATH}."
echo "============================================================"

if [[ "$CMD" == "start" ]]; then
  stop_server
  nohup python3 - "$SERVE_DIR" "$PORT" >"$LOG_FILE" 2>&1 </dev/null << 'PYEOF' &
import functools, http.server, sys

serve_dir, port = sys.argv[1], int(sys.argv[2])

class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".crx": "application/x-chrome-extension",
        ".xml": "application/xml",
        ".json": "application/json",
    }

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        super().end_headers()

handler = functools.partial(Handler, directory=serve_dir)
http.server.ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()
PYEOF
  SERVER_PID=$!
  echo "$SERVER_PID" > "$PID_FILE"
  disown "$SERVER_PID" 2>/dev/null || true

  READY=0
  for _ in $(seq 1 20); do
    if curl -sf --max-time 1 "http://127.0.0.1:${PORT}/updates.xml" >/dev/null 2>&1; then
      READY=1
      break
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done

  if [[ "$READY" -eq 1 ]]; then
    echo "Started local Edge update server in background."
    echo "  PID: ${SERVER_PID}"
    echo "  URL: http://127.0.0.1:${PORT}/updates.xml"
    echo "  Log: ${LOG_FILE}"
  else
    echo "ERROR: Local Edge update server failed to start." >&2
    if [[ -f "$LOG_FILE" ]]; then
      echo "--- ${LOG_FILE} ---" >&2
      tail -n 20 "$LOG_FILE" >&2 || true
    fi
    rm -f "$PID_FILE"
    exit 1
  fi
elif [[ "$CMD" == "serve" ]]; then
  echo "Tip: use 'bash ./scripts/dev-edge-update.sh start' to run in the background without blocking your terminal."
  echo "Serving local Edge update feed on http://127.0.0.1:${PORT}/ (Ctrl+C to stop)..."
  python3 - "$SERVE_DIR" "$PORT" << 'PYEOF'
import functools, http.server, os, sys

serve_dir, port = sys.argv[1], int(sys.argv[2])

class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".crx": "application/x-chrome-extension",
        ".xml": "application/xml",
        ".json": "application/json",
    }

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        super().end_headers()

handler = functools.partial(Handler, directory=serve_dir)
http.server.ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()
PYEOF
fi

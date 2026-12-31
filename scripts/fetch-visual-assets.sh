#!/usr/bin/env bash
set -euo pipefail

# Reproducible fetcher & SHA-256 verifier for CoreVeto's Local Visual Shield assets.
# Bundles strictly permissive open-source artifacts:
#   1. onnxruntime-web@1.21.0 (MIT License) from registry.npmjs.org
#   2. Marqo/nsfw-image-detection-384 INT8 ONNX (Apache-2.0) from Hugging Face

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT_DIR="$REPO_ROOT/Extensions/coreguard-companion"
ORT_DIR="$EXT_DIR/ort"
MODELS_DIR="$EXT_DIR/models"

ORT_VERSION="1.21.0"
ORT_URL="https://registry.npmjs.org/onnxruntime-web/-/onnxruntime-web-${ORT_VERSION}.tgz"

MODEL_FILE="nsfw_vit_tiny_384_int8.onnx"
MODEL_URL="https://huggingface.co/kasimtmc/nsfw-image-detection-384-onnx/resolve/main/${MODEL_FILE}"
MODEL_EXPECTED_SHA256="20cc99a8986320972273253325975203f2a647ca0010a1ac9c869a0dbb9eb77d"
MODEL_EXPECTED_BYTES="6661897"

mkdir -p "$ORT_DIR" "$MODELS_DIR"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Fetch & extract onnxruntime-web@1.21.0 WASM runtime files
if [[ ! -f "$ORT_DIR/ort.wasm.min.mjs" || ! -f "$ORT_DIR/ort-wasm-simd-threaded.mjs" || ! -f "$ORT_DIR/ort-wasm-simd-threaded.wasm" ]]; then
  echo "Fetching onnxruntime-web@${ORT_VERSION} (MIT)..."
  curl -fsSL "$ORT_URL" -o "$TMP_DIR/ort.tgz"
  tar -xzf "$TMP_DIR/ort.tgz" -C "$TMP_DIR" \
    package/dist/ort.wasm.min.mjs \
    package/dist/ort-wasm-simd-threaded.mjs \
    package/dist/ort-wasm-simd-threaded.wasm
  cp "$TMP_DIR/package/dist/ort.wasm.min.mjs" "$ORT_DIR/"
  cp "$TMP_DIR/package/dist/ort-wasm-simd-threaded.mjs" "$ORT_DIR/"
  cp "$TMP_DIR/package/dist/ort-wasm-simd-threaded.wasm" "$ORT_DIR/"
  LIC_ENTRY="$(tar -tzf "$TMP_DIR/ort.tgz" | grep -iE '^package/license' | head -n 1 || true)"
  if [[ -n "$LIC_ENTRY" ]]; then
    tar -xzf "$TMP_DIR/ort.tgz" -C "$TMP_DIR" "$LIC_ENTRY"
    cp "$TMP_DIR/$LIC_ENTRY" "$ORT_DIR/ORT_LICENSE.txt"
  fi
else
  echo "onnxruntime-web@${ORT_VERSION} runtime files already present."
fi

# 2. Fetch & SHA-256 verify Marqo/nsfw-image-detection-384 INT8 ONNX model
verify_model() {
  local target="$MODELS_DIR/$MODEL_FILE"
  if [[ ! -f "$target" ]]; then
    return 1
  fi
  local actual_sha
  actual_sha="$(shasum -a 256 "$target" | awk '{print $1}')"
  [[ "$actual_sha" == "$MODEL_EXPECTED_SHA256" ]]
}

if ! verify_model; then
  echo "Fetching ${MODEL_FILE} (Apache-2.0, 6.35 MB)..."
  curl -fsSL "$MODEL_URL" -o "$TMP_DIR/$MODEL_FILE"
  ACTUAL_BYTES="$(wc -c < "$TMP_DIR/$MODEL_FILE" | tr -d ' ')"
  ACTUAL_SHA="$(shasum -a 256 "$TMP_DIR/$MODEL_FILE" | awk '{print $1}')"
  if [[ "$ACTUAL_SHA" != "$MODEL_EXPECTED_SHA256" ]]; then
    echo "ERROR: SHA-256 mismatch for ${MODEL_FILE}!" >&2
    echo "  Expected: $MODEL_EXPECTED_SHA256" >&2
    echo "  Actual:   $ACTUAL_SHA" >&2
    exit 1
  fi
  if [[ "$ACTUAL_BYTES" != "$MODEL_EXPECTED_BYTES" ]]; then
    echo "ERROR: Size mismatch for ${MODEL_FILE}! expected $MODEL_EXPECTED_BYTES, got $ACTUAL_BYTES" >&2
    exit 1
  fi
  mv "$TMP_DIR/$MODEL_FILE" "$MODELS_DIR/$MODEL_FILE"
else
  echo "${MODEL_FILE} already present and SHA-256 verified."
fi

# 3. Write provenance record for Firefox AMO / transparency review
cat > "$MODELS_DIR/PROVENANCE.txt" << EOF
CoreVeto Local Visual Shield — Bundled Open-Source Assets Provenance
===================================================================

1. ONNX Runtime Web
   Package: onnxruntime-web@${ORT_VERSION}
   License: MIT (see ../ort/ORT_LICENSE.txt)
   Source:  ${ORT_URL}
   Files:   ort/ort.wasm.min.mjs, ort/ort-wasm-simd-threaded.mjs, ort/ort-wasm-simd-threaded.wasm

2. Visual Classification Model
   Base Model:       Marqo/nsfw-image-detection-384 (timm vit_tiny_patch16_384)
   Source Revision:  0c26ec22111b83f106d72a55f611ec35962bcb65
   Quantized Mirror: kasimtmc/nsfw-image-detection-384-onnx (dynamic QInt8, opset 17)
   License:          Apache-2.0
   Source URL:       ${MODEL_URL}
   File:             models/${MODEL_FILE}
   Bytes:            ${MODEL_EXPECTED_BYTES}
   SHA-256:          ${MODEL_EXPECTED_SHA256}
   Input Tensor:     pixel_values float32 [1, 3, 384, 384], RGB NCHW, (x/255 - 0.5) / 0.5
   Output Tensor:    logits float32 [1, 2], order [NSFW, SFW], softmax index 0 = NSFW probability
EOF

echo ""
echo "Verified Local Visual Shield assets:"
ls -lh "$ORT_DIR" "$MODELS_DIR/$MODEL_FILE" "$MODELS_DIR/PROVENANCE.txt"
shasum -a 256 "$MODELS_DIR/$MODEL_FILE"

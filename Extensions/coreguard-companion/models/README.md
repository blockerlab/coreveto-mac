# Local Visual Classifier Models & Runtime Assets

CoreVeto's **opt-in (OFF by default)** Local Visual Shield runs **100% on-device** with zero network telemetry, zero OS Screen Recording prompts, and zero remote WASM downloads.

## Bundled Open-Source Assets (Included Automatically)

Both the runtime and quantized INT8 model are fetched, SHA-256 verified, and bundled automatically by [`scripts/fetch-visual-assets.sh`](../../../scripts/fetch-visual-assets.sh):

1. **ONNX Runtime Web (`onnxruntime-web@1.21.0`, MIT License):**
   - `ort/ort.wasm.min.mjs` (~40 KB)
   - `ort/ort-wasm-simd-threaded.mjs` (~30 KB)
   - `ort/ort-wasm-simd-threaded.wasm` (~12.1 MB uncompressed, ~3.9 MB zipped)
   - Configured with `numThreads = 1` and `simd = true` (zero `SharedArrayBuffer` / COOP / COEP requirement).

2. **Stage 1 Classifier (`Marqo/nsfw-image-detection-384`, Apache-2.0 License):**
   - `models/nsfw_vit_tiny_384_int8.onnx` (**6.35 MB**, `6,661,897` bytes)
   - SHA-256: `20cc99a8986320972273253325975203f2a647ca0010a1ac9c869a0dbb9eb77d`
   - Quantized mirror: `kasimtmc/nsfw-image-detection-384-onnx` (base revision `0c26ec22111b83f106d72a55f611ec35962bcb65`, dynamic QInt8, opset 17).
   - Input tensor `pixel_values`: `float32 [1, 3, 384, 384]`, RGB NCHW, `(x / 255 - 0.5) / 0.5`.
   - Output tensor `logits`: `float32 [1, 2]`, order `[NSFW, SFW]`, `softmax` index `0` = NSFW probability.

3. **Optional Future Stage 2 Object Detector:**
   - `models/stage2-detector-int8.onnx` — if added later under an Apache-2.0/MIT license, CoreVeto automatically invokes it only on borderline Stage 1 scores `[0.35, 0.75)`.

## Reproducing Assets (Firefox AMO Review)

```bash
bash ./scripts/fetch-visual-assets.sh
```

See `models/PROVENANCE.txt` and `ort/ORT_LICENSE.txt` for exact provenance and license records. Store packaging (`scripts/package-companion-stores.sh`) automatically excludes `.md` and `.txt` files? No — only `.md` is banned; `ort/` runtime files and `models/nsfw_vit_tiny_384_int8.onnx` are bundled directly inside both the Chromium and Firefox ZIPs.

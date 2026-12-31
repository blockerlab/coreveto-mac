// SPDX-License-Identifier: Apache-2.0
// MV3-safe ONNX Runtime Web 1.21.0 adapter for CoreVeto's Local Visual Shield.
// Bundled local assets only — zero remote CDN/WASM downloads, no SharedArrayBuffer/COOP/COEP needed.
//
// Bundled model contract (Marqo/nsfw-image-detection-384, Apache-2.0, dynamic INT8):
//   - Input `pixel_values`: float32 [1, 3, 384, 384], RGB NCHW, (x / 255 - 0.5) / 0.5
//   - Output `logits`:      float32 [1, 2], label order [NSFW, SFW], softmax index 0 = NSFW prob

import { preprocessRgbaToNchwFloat32, softmaxNsfwProb } from "./cascade-engine.js";

export const MODEL_INPUT_SIZE = 384;
export const STAGE1_MODEL_PATH = "models/nsfw_vit_tiny_384_int8.onnx";
export const STAGE2_MODEL_PATH = "models/stage2-detector-int8.onnx";
export const ORT_DIR_PATH = "ort/";
export const ORT_JS_PATH = "ort/ort.wasm.min.mjs";
export const ORT_WASM_MJS_PATH = "ort/ort-wasm-simd-threaded.mjs";
export const ORT_WASM_PATH = "ort/ort-wasm-simd-threaded.wasm";

export class OnnxRuntimeAdapter {
  constructor(options = {}) {
    this.getURL =
      options.getURL ||
      ((rel) => (typeof chrome !== "undefined" && chrome.runtime?.getURL ? chrome.runtime.getURL(rel) : rel));
    this.ort = null;
    this.stage1Session = null;
    this.stage2Session = null;
    this.backend = "uninitialized";
    this.readinessCache = null;
  }

  async _assetExists(relPath) {
    try {
      const resp = await fetch(this.getURL(relPath), { method: "HEAD" });
      return resp.ok;
    } catch {
      return false;
    }
  }

  /**
   * Verify local ORT 1.21.0 WASM runtime and quantized INT8 ONNX model are bundled.
   */
  async checkAssetReadiness(force = false) {
    if (this.readinessCache && !force) return this.readinessCache;
    const [ortJsOk, ortWasmMjsOk, ortWasmOk, stage1Ok, stage2Ok] = await Promise.all([
      this._assetExists(ORT_JS_PATH),
      this._assetExists(ORT_WASM_MJS_PATH),
      this._assetExists(ORT_WASM_PATH),
      this._assetExists(STAGE1_MODEL_PATH),
      this._assetExists(STAGE2_MODEL_PATH)
    ]);
    const missingFiles = [];
    if (!ortJsOk) missingFiles.push(ORT_JS_PATH);
    if (!ortWasmMjsOk) missingFiles.push(ORT_WASM_MJS_PATH);
    if (!ortWasmOk) missingFiles.push(ORT_WASM_PATH);
    if (!stage1Ok) missingFiles.push(STAGE1_MODEL_PATH);
    this.readinessCache = {
      ready: ortJsOk && ortWasmMjsOk && ortWasmOk && stage1Ok,
      backend: this.backend === "uninitialized" && ortWasmOk ? "wasm-simd-1t" : this.backend,
      model: "Marqo/nsfw-image-detection-384 (INT8)",
      stage1Available: stage1Ok,
      stage2Available: stage2Ok,
      missingFiles
    };
    return this.readinessCache;
  }

  async _ensureOrt() {
    if (this.ort) return this.ort;
    const mod = await import(this.getURL(ORT_JS_PATH));
    const ort = mod.default || mod;
    // Single-threaded SIMD WASM works reliably across Chrome/Edge/Brave/Firefox MV3 without COOP/COEP
    if (ort?.env?.wasm) {
      ort.env.wasm.wasmPaths = this.getURL(ORT_DIR_PATH);
      ort.env.wasm.numThreads = 1;
      ort.env.wasm.simd = true;
      ort.env.wasm.proxy = false;
    }
    this.ort = ort;
    return ort;
  }

  async _createSession(modelRelPath) {
    const ort = await this._ensureOrt();
    const modelUrl = this.getURL(modelRelPath);
    const session = await ort.InferenceSession.create(modelUrl, {
      executionProviders: ["wasm"],
      graphOptimizationLevel: "all"
    });
    this.backend = "wasm-simd-1t";
    return session;
  }

  async ensureStage1() {
    if (!this.stage1Session) {
      this.stage1Session = await this._createSession(STAGE1_MODEL_PATH);
    }
    return this.stage1Session;
  }

  async ensureStage2() {
    if (!this.stage2Session) {
      const ok = await this._assetExists(STAGE2_MODEL_PATH);
      if (!ok) return null;
      this.stage2Session = await this._createSession(STAGE2_MODEL_PATH);
    }
    return this.stage2Session;
  }

  /**
   * Fetch an HTTPS/HTTP image with cookies (`credentials: "include"`), verify image Content-Type,
   * downscale to 384x384 RGBA, and ALWAYS close the ImageBitmap to protect Android RAM.
   */
  async fetchAndDownscaleTo384(imageUrl) {
    const cleanPath = String(imageUrl || "").split("?")[0].split("#")[0].toLowerCase();
    if (cleanPath.endsWith(".svg") || cleanPath.endsWith(".ico")) {
      return { skipReason: "Vector/icon asset skipped." };
    }
    const resp = await fetch(imageUrl, { credentials: "include" });
    if (!resp.ok) return null;
    const contentType = (resp.headers.get("content-type") || "").toLowerCase();
    if (
      contentType.startsWith("image/svg") ||
      contentType.includes("x-icon") ||
      contentType.includes("vnd.microsoft.icon")
    ) {
      return { skipReason: "Vector/icon Content-Type skipped." };
    }
    if (!contentType.startsWith("image/")) {
      return null;
    }
    const blob = await resp.blob();
    if (typeof createImageBitmap !== "function") return null;

    let bitmap = null;
    try {
      bitmap = await createImageBitmap(blob);
      if (bitmap.width < 96 || bitmap.height < 96) {
        return { skipReason: `Small image (${bitmap.width}x${bitmap.height}) skipped.` };
      }
      let canvas;
      if (typeof OffscreenCanvas !== "undefined") {
        canvas = new OffscreenCanvas(MODEL_INPUT_SIZE, MODEL_INPUT_SIZE);
      } else {
        canvas = document.createElement("canvas");
        canvas.width = MODEL_INPUT_SIZE;
        canvas.height = MODEL_INPUT_SIZE;
      }
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      ctx.drawImage(bitmap, 0, 0, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE);
      const imageData = ctx.getImageData(0, 0, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE);
      return imageData.data; // Uint8ClampedArray (384 * 384 * 4)
    } finally {
      if (bitmap && typeof bitmap.close === "function") {
        bitmap.close();
      }
    }
  }

  // Backward-compatible alias used by callers
  async fetchAndDownscaleTo224(imageUrl) {
    return this.fetchAndDownscaleTo384(imageUrl);
  }

  async runStage1(rgba) {
    const session = await this.ensureStage1();
    const ort = await this._ensureOrt();
    const tensorData = preprocessRgbaToNchwFloat32(rgba, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE);
    const inputName = session.inputNames[0];
    const tensor = new ort.Tensor("float32", tensorData, [1, 3, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE]);
    const results = await session.run({ [inputName]: tensor });
    const logits = results[session.outputNames[0]]?.data;
    // Label order for Marqo/nsfw-image-detection-384 is [NSFW, SFW] -> index 0
    const score = softmaxNsfwProb(logits, 0);
    return { score };
  }

  async runStage2(rgba) {
    const session = await this.ensureStage2();
    if (!session) return { detections: [] };
    const ort = await this._ensureOrt();
    const tensorData = preprocessRgbaToNchwFloat32(rgba, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE);
    const inputName = session.inputNames[0];
    const tensor = new ort.Tensor("float32", tensorData, [1, 3, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE]);
    const results = await session.run({ [inputName]: tensor });
    const raw = results[session.outputNames[0]]?.data;
    const detections = [];
    if (raw && raw.length >= 6) {
      for (let i = 0; i + 5 < raw.length; i += 6) {
        const w = Math.max(0, raw[i + 2] - raw[i]);
        const h = Math.max(0, raw[i + 3] - raw[i + 1]);
        const score = raw[i + 4];
        const clsId = Math.round(raw[i + 5]);
        detections.push({
          label: clsId === 1 ? "unsafe_region" : "face",
          score,
          areaRatio: w * h
        });
      }
    }
    return { detections };
  }
}

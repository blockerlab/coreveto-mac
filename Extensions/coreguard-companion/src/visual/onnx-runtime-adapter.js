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
export const STAGE2_CONFIG_PATH = "models/stage2-config.json";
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
    this.stage1InitPromise = null;
    this.stage2Session = null;
    this.stage2InitPromise = null;
    this.stage2Config = null;
    this.stage2LastUsedAt = 0;
    this.stage2Unavailable = false;
    this._inferenceChain = Promise.resolve();
    this.backend = "uninitialized";
    this.readinessCache = null;
  }

  hasStage2Model() {
    if (this.stage2Unavailable) return false;
    if (this.readinessCache) return Boolean(this.readinessCache.stage2Available);
    return false;
  }

  _serializeInference(fn) {
    const run = this._inferenceChain.then(fn, fn);
    this._inferenceChain = run.catch(() => {});
    return run;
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
      this.stage2Unavailable ? Promise.resolve(false) : this._assetExists(STAGE2_MODEL_PATH)
    ]);
    if (!stage2Ok) {
      this.stage2Unavailable = true;
    }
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
    if (this.stage1Session) return this.stage1Session;
    if (!this.stage1InitPromise) {
      this.stage1InitPromise = this._createSession(STAGE1_MODEL_PATH)
        .then((session) => {
          this.stage1Session = session;
          return session;
        })
        .catch((err) => {
          this.stage1InitPromise = null;
          throw err;
        });
    }
    return this.stage1InitPromise;
  }

  async _loadStage2Config() {
    if (this.stage2Config) return this.stage2Config;
    const defaults = {
      inputSize: MODEL_INPUT_SIZE,
      normMode: "neg_one_one",
      outputFormat: "auto",
      labels: ["face", "unsafe_region"]
    };
    try {
      const resp = await fetch(this.getURL(STAGE2_CONFIG_PATH));
      if (!resp.ok) {
        this.stage2Config = defaults;
        return defaults;
      }
      const parsed = await resp.json();
      this.stage2Config = {
        inputSize: Number(parsed?.inputSize) > 0 ? Number(parsed.inputSize) : defaults.inputSize,
        normMode: parsed?.normMode === "zero_one" ? "zero_one" : "neg_one_one",
        outputFormat: typeof parsed?.outputFormat === "string" ? parsed.outputFormat : "auto",
        labels: Array.isArray(parsed?.labels) && parsed.labels.length > 0 ? parsed.labels : defaults.labels
      };
    } catch {
      this.stage2Config = defaults;
    }
    return this.stage2Config;
  }

  async disposeStage2IfIdle(idleMs = 60_000, nowMs = Date.now()) {
    if (!this.stage2Session) return false;
    if (this.stage2LastUsedAt > 0 && nowMs - this.stage2LastUsedAt < idleMs) return false;
    try {
      await this.stage2Session.release?.();
    } catch {
      // Ignore release errors
    }
    this.stage2Session = null;
    this.stage2InitPromise = null;
    return true;
  }

  async ensureStage2() {
    if (this.stage2Session) return this.stage2Session;
    if (this.stage2Unavailable) return null;
    if (!this.stage2InitPromise) {
      this.stage2InitPromise = (async () => {
        const ok = await this._assetExists(STAGE2_MODEL_PATH);
        if (!ok) {
          this.stage2Unavailable = true;
          return null;
        }
        await this._loadStage2Config();
        const session = await this._createSession(STAGE2_MODEL_PATH);
        this.stage2Session = session;
        this.stage2LastUsedAt = Date.now();
        return session;
      })().catch((err) => {
        this.stage2InitPromise = null;
        throw err;
      });
    }
    return this.stage2InitPromise;
  }

  /**
   * Fetch an HTTPS/HTTP image with cookies (`credentials: "include"`), verify image Content-Type,
   * enforce a 4s timeout + caller AbortSignal, downscale to 384x384 RGBA, and ALWAYS close the ImageBitmap.
   */
  async fetchAndDownscaleTo384(imageUrl, externalSignal = null) {
    if (!imageUrl || typeof imageUrl !== "string") return null;
    const isDataUrl = imageUrl.startsWith("data:");
    if (!isDataUrl) {
      const cleanPath = imageUrl.split("?")[0].split("#")[0].toLowerCase();
      if (cleanPath.endsWith(".svg") || cleanPath.endsWith(".ico")) {
        return { skipReason: "Vector/icon asset skipped." };
      }
    }
    if (externalSignal?.aborted) {
      return { aborted: true };
    }

    const controller = typeof AbortController === "function" ? new AbortController() : null;
    let timeoutId = null;
    let onExternalAbort = null;
    if (controller) {
      if (!isDataUrl) {
        timeoutId = setTimeout(() => controller.abort(), 4000);
      }
      if (externalSignal && typeof externalSignal.addEventListener === "function") {
        onExternalAbort = () => controller.abort();
        externalSignal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }

    let bitmap = null;
    try {
      const fetchOpts = isDataUrl
        ? { signal: controller?.signal }
        : { credentials: "include", signal: controller?.signal };
      const resp = await fetch(imageUrl, fetchOpts);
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
      if (externalSignal?.aborted) return { aborted: true };
      if (typeof createImageBitmap !== "function") return null;

      bitmap = await createImageBitmap(blob);
      if (externalSignal?.aborted) return { aborted: true };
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
    } catch (err) {
      if (err?.name === "AbortError" || externalSignal?.aborted) {
        return externalSignal?.aborted ? { aborted: true } : null;
      }
      return null;
    } finally {
      if (timeoutId !== null) clearTimeout(timeoutId);
      if (externalSignal && onExternalAbort && typeof externalSignal.removeEventListener === "function") {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
      if (bitmap && typeof bitmap.close === "function") {
        bitmap.close();
      }
    }
  }

  // Backward-compatible alias used by callers
  async fetchAndDownscaleTo224(imageUrl, externalSignal = null) {
    return this.fetchAndDownscaleTo384(imageUrl, externalSignal);
  }

  async runStage1(rgba) {
    return this._serializeInference(async () => {
      const session = await this.ensureStage1();
      const ort = await this._ensureOrt();
      const tensorData = preprocessRgbaToNchwFloat32(rgba, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE);
      const inputName = session.inputNames[0];
      let tensor = null;
      let results = null;
      try {
        tensor = new ort.Tensor("float32", tensorData, [1, 3, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE]);
        results = await session.run({ [inputName]: tensor });
        const rawOut = results?.[session.outputNames[0]]?.data;
        const logits = rawOut ? Float32Array.from(rawOut) : null;
        // Label order for Marqo/nsfw-image-detection-384 is [NSFW, SFW] -> index 0
        const score = softmaxNsfwProb(logits, 0);
        return { score };
      } finally {
        tensor?.dispose?.();
        if (results && typeof results === "object") {
          for (const outTensor of Object.values(results)) {
            outTensor?.dispose?.();
          }
        }
      }
    });
  }

  async runStage2(rgba) {
    return this._serializeInference(async () => {
      const session = await this.ensureStage2();
      if (!session) return { detections: [] };
      this.stage2LastUsedAt = Date.now();
      const cfg = await this._loadStage2Config();
      const size = cfg.inputSize || MODEL_INPUT_SIZE;
      const ort = await this._ensureOrt();
      const tensorData = preprocessRgbaToNchwFloat32(
        rgba,
        MODEL_INPUT_SIZE,
        size,
        cfg.normMode === "zero_one" ? [0, 0, 0] : [0.5, 0.5, 0.5],
        cfg.normMode === "zero_one" ? [1, 1, 1] : [0.5, 0.5, 0.5]
      );
      const inputName = session.inputNames[0];
      let tensor = null;
      let results = null;
      try {
        tensor = new ort.Tensor("float32", tensorData, [1, 3, size, size]);
        results = await session.run({ [inputName]: tensor });
        const outTensor = results?.[session.outputNames[0]];
        const rawOut = outTensor?.data;
        const dims = Array.isArray(outTensor?.dims) ? outTensor.dims : [];
        const raw = rawOut ? Float32Array.from(rawOut) : null;
        const detections = decodeStage2Tensor(raw, dims, cfg, size);
        return { detections };
      } finally {
        tensor?.dispose?.();
        if (results && typeof results === "object") {
          for (const outTensor of Object.values(results)) {
            outTensor?.dispose?.();
          }
        }
      }
    });
  }
}

export function decodeStage2Tensor(raw, dims = [], cfg = {}, inputSize = MODEL_INPUT_SIZE) {
  if (!raw || raw.length === 0) return [];
  const labels = Array.isArray(cfg.labels) && cfg.labels.length > 0 ? cfg.labels : ["face", "unsafe_region"];
  const candidates = [];
  const normCoord = (v) => (v > 1.5 ? v / inputSize : v);

  // Anchor-free [1, 4+C, N] or [1, N, 4+C] detector output
  if (dims.length === 3 && dims[0] === 1) {
    const d1 = dims[1];
    const d2 = dims[2];
    const isChannelsFirst = cfg.outputFormat === "channels_first" || (d1 > 4 && d1 <= 128 && d2 > d1);
    const isChannelsLast = cfg.outputFormat === "channels_last" || (d2 > 4 && d2 <= 128 && d1 > d2);
    if (isChannelsFirst || isChannelsLast) {
      const ch = isChannelsFirst ? d1 : d2;
      const n = isChannelsFirst ? d2 : d1;
      const numClasses = ch - 4;
      const valAt = (c, i) => (isChannelsFirst ? raw[c * n + i] : raw[i * ch + c]);
      for (let i = 0; i < n; i++) {
        let bestCls = 0;
        let bestScore = -1;
        for (let c = 0; c < numClasses; c++) {
          const s = valAt(4 + c, i);
          if (s > bestScore) {
            bestScore = s;
            bestCls = c;
          }
        }
        if (bestScore < 0.25) continue;
        const cx = normCoord(valAt(0, i));
        const cy = normCoord(valAt(1, i));
        const w = Math.max(0, normCoord(valAt(2, i)));
        const h = Math.max(0, normCoord(valAt(3, i)));
        candidates.push({
          label: labels[bestCls] || (bestCls === 1 ? "unsafe_region" : "face"),
          score: bestScore,
          box: [cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2],
          areaRatio: w * h
        });
      }
      return greedyNms(candidates, 0.45);
    }
  }

  // Generic 6-tuple [x1, y1, x2, y2, score, clsId]
  if (raw.length >= 6) {
    for (let i = 0; i + 5 < raw.length; i += 6) {
      const x1 = normCoord(raw[i]);
      const y1 = normCoord(raw[i + 1]);
      const x2 = normCoord(raw[i + 2]);
      const y2 = normCoord(raw[i + 3]);
      const w = Math.max(0, x2 - x1);
      const h = Math.max(0, y2 - y1);
      const score = raw[i + 4];
      const clsId = Math.round(raw[i + 5]);
      candidates.push({
        label: labels[clsId] || (clsId === 1 ? "unsafe_region" : "face"),
        score,
        box: [x1, y1, x2, y2],
        areaRatio: w * h
      });
    }
  }
  return greedyNms(candidates, 0.45);
}

function greedyNms(boxes, iouThreshold = 0.45) {
  const sorted = boxes.slice().sort((a, b) => b.score - a.score);
  const kept = [];
  for (const cand of sorted) {
    let suppressed = false;
    for (const prev of kept) {
      if (prev.label !== cand.label) continue;
      if (computeIou(prev.box, cand.box) > iouThreshold) {
        suppressed = true;
        break;
      }
    }
    if (!suppressed) kept.push(cand);
  }
  return kept.map(({ label, score, areaRatio }) => ({ label, score, areaRatio }));
}

function computeIou(a, b) {
  if (!a || !b) return 0;
  const x1 = Math.max(a[0], b[0]);
  const y1 = Math.max(a[1], b[1]);
  const x2 = Math.min(a[2], b[2]);
  const y2 = Math.min(a[3], b[3]);
  const inter = Math.max(0, x2 - x1) * Math.max(0, y2 - y1);
  if (inter === 0) return 0;
  const areaA = Math.max(0, a[2] - a[0]) * Math.max(0, a[3] - a[1]);
  const areaB = Math.max(0, b[2] - b[0]) * Math.max(0, b[3] - b[1]);
  const denom = areaA + areaB - inter;
  return denom > 0 ? inter / denom : 0;
}

/**
 * Conservative sub-millisecond fast-pass helper for standard sensitivity ONLY.
 * Returns true ONLY when the sampled image is clearly colorful (mean RGB spread > 14,
 * so grayscale/B&W images always run ViT) AND has < 0.4% pixels inside a wide
 * YCbCr skin gamut covering diverse human skin tones and warm peach/pink hues.
 */
export function isClearlyNonSkinColorfulGraphic(rgba, width = MODEL_INPUT_SIZE, height = MODEL_INPUT_SIZE) {
  if (!rgba || rgba.length < width * height * 4 || width <= 0 || height <= 0) {
    return false;
  }
  const strideX = Math.max(1, Math.floor(width / 48));
  const strideY = Math.max(1, Math.floor(height / 48));
  let sampled = 0;
  let skinPixels = 0;
  let spreadSum = 0;

  for (let y = 0; y < height; y += strideY) {
    const rowOffset = y * width * 4;
    for (let x = 0; x < width; x += strideX) {
      const idx = rowOffset + x * 4;
      const a = rgba[idx + 3];
      if (a < 32) continue;
      const r = rgba[idx];
      const g = rgba[idx + 1];
      const b = rgba[idx + 2];
      const spread = Math.max(r, g, b) - Math.min(r, g, b);
      spreadSum += spread;
      sampled += 1;

      const yVal = 0.299 * r + 0.587 * g + 0.114 * b;
      const cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b;
      const cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b;
      if (yVal > 35 && cb >= 75 && cb <= 132 && cr >= 130 && cr <= 178) {
        skinPixels += 1;
      }
    }
  }

  if (sampled < 64) return false;
  const meanSpread = spreadSum / sampled;
  if (meanSpread <= 14) return false; // Grayscale / B&W / near-monochrome must run ViT
  return skinPixels / sampled < 0.004;
}

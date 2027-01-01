// SPDX-License-Identifier: Apache-2.0
// 2-Stage Visual Classification Cascade for CoreVeto.
// Stage 1: fast quantized INT8 MobileNetV3 classifier (~25ms).
// Stage 2: compact quantized INT8 object detector invoked ONLY on borderline scores [0.35, 0.75)
// to drastically reduce false positives on normal portraits, hands, beaches, and medical charts.

import { TASK_PRIORITY } from "./inference-queue.js";

export const STAGE1_LOW_THRESHOLD = 0.35;
export const STAGE1_HIGH_THRESHOLD = 0.75;
export const STAGE1_SINGLE_STAGE_THRESHOLD = 0.65;
export const STAGE1_STRICT_THRESHOLD = 0.38;
export const STAGE2_BOX_THRESHOLD = 0.45;
export const STAGE2_MIN_AREA_RATIO = 0.005;

export const BENIGN_REGION_LABELS = new Set([
  "face", "hand", "arm", "feet", "portrait", "beach_background", "medical_chart"
]);

export const UNSAFE_REGION_LABELS = new Set([
  "exposed_explicit", "unsafe_region", "explicit_torso", "explicit_genitalia"
]);

// Default normalization matches Marqo/nsfw-image-detection-384 (vit_tiny_patch16_384):
// (x / 255 - 0.5) / 0.5 -> range [-1, 1]
const DEFAULT_MEAN = [0.5, 0.5, 0.5];
const DEFAULT_STD = [0.5, 0.5, 0.5];

/**
 * Numerically stable 2-class softmax returning the probability at `nsfwIndex`.
 * For Marqo/nsfw-image-detection-384, label order is [NSFW, SFW] so nsfwIndex = 0.
 */
export function softmaxNsfwProb(logits, nsfwIndex = 0) {
  if (!logits || logits.length < 2) {
    return Number(logits?.[0] || 0);
  }
  const l0 = Number(logits[0]) || 0;
  const l1 = Number(logits[1]) || 0;
  const maxVal = Math.max(l0, l1);
  const e0 = Math.exp(l0 - maxVal);
  const e1 = Math.exp(l1 - maxVal);
  const denom = e0 + e1;
  if (denom === 0) return 0.5;
  return nsfwIndex === 0 ? e0 / denom : e1 / denom;
}

/**
 * Convert RGBA pixel buffer (`width * height * 4`) to normalized NCHW Float32Array.
 */
export function preprocessRgbaToNchwFloat32(rgba, width = 384, height = 384, options = {}) {
  const mean = options.mean || DEFAULT_MEAN;
  const std = options.std || DEFAULT_STD;
  const pixelCount = width * height;
  const expectedLen = pixelCount * 4;
  if (!rgba || rgba.length < expectedLen) {
    throw new Error(`Invalid RGBA buffer length: expected >= ${expectedLen}, got ${rgba ? rgba.length : 0}`);
  }
  const out = new Float32Array(3 * pixelCount);
  const gOffset = pixelCount;
  const bOffset = pixelCount * 2;
  for (let i = 0; i < pixelCount; i++) {
    const p = i * 4;
    out[i] = (rgba[p] / 255 - mean[0]) / std[0];
    out[gOffset + i] = (rgba[p + 1] / 255 - mean[1]) / std[1];
    out[bOffset + i] = (rgba[p + 2] / 255 - mean[2]) / std[2];
  }
  return out;
}

/**
 * Evaluate Stage 2 object detector bounding boxes.
 * Filters out benign classes (faces, hands, portraits, medical charts) and micro-noise boxes.
 */
export function evaluateStage2Detections(detections, options = {}) {
  const boxThreshold = options.boxThreshold ?? STAGE2_BOX_THRESHOLD;
  const minAreaRatio = options.minAreaRatio ?? STAGE2_MIN_AREA_RATIO;
  const list = Array.isArray(detections) ? detections : [];

  let maxUnsafeScore = 0;
  let matchedCount = 0;
  const matchedLabels = [];

  for (const det of list) {
    if (!det || typeof det.label !== "string") continue;
    const label = det.label.trim().toLowerCase();
    const score = Number(det.score) || 0;
    const areaRatio = Number(det.areaRatio) || 0;

    if (BENIGN_REGION_LABELS.has(label)) continue;
    if (!UNSAFE_REGION_LABELS.has(label)) continue;
    if (areaRatio < minAreaRatio) continue;
    if (score < boxThreshold) continue;

    matchedCount += 1;
    if (score > maxUnsafeScore) maxUnsafeScore = score;
    if (!matchedLabels.includes(label)) matchedLabels.push(label);
  }

  return {
    flagged: matchedCount > 0,
    maxUnsafeScore,
    matchedCount,
    matchedLabels,
    reason:
      matchedCount > 0
        ? `Stage 2 detector matched ${matchedLabels.join(", ")} (max ${maxUnsafeScore.toFixed(2)})`
        : "Stage 2 detector found no qualifying unsafe regions (benign/below threshold)"
  };
}

export class VisualCascadeEngine {
  constructor(options = {}) {
    this.stage1Runner = options.stage1Runner || null;
    this.stage2Runner = options.stage2Runner || null;
    this.cache = options.cache || null;
    this.queue = options.queue || null;

    this.lowThreshold = options.thresholds?.stage1Low ?? STAGE1_LOW_THRESHOLD;
    this.highThreshold = options.thresholds?.stage1High ?? STAGE1_HIGH_THRESHOLD;
    this.singleStageThreshold =
      options.thresholds?.stage1SingleStage ?? STAGE1_SINGLE_STAGE_THRESHOLD;
    this.stage2BoxThreshold = options.thresholds?.stage2Box ?? STAGE2_BOX_THRESHOLD;
    this.stage2MinAreaRatio = options.thresholds?.stage2MinAreaRatio ?? STAGE2_MIN_AREA_RATIO;
  }

  /**
   * Run cached, priority-queued 2-stage classification.
   */
  async classify({
    taskId = "",
    tabId = -1,
    cacheKey = "",
    priority = TASK_PRIORITY.IN_VIEWPORT,
    sensitivity = "standard",
    getInput,
    nowMs = Date.now()
  }) {
    const isStrictSensitivity = sensitivity === "strict";
    const effectiveCacheKey = cacheKey
      ? (isStrictSensitivity ? `strict:${cacheKey}` : cacheKey)
      : "";
    if (effectiveCacheKey && this.cache) {
      const hit = this.cache.get(effectiveCacheKey, nowMs);
      if (hit) {
        return { ...hit, cached: true };
      }
    }

    if (!this.stage1Runner) {
      return { decision: "unavailable", stage: 0, score: 0, reason: "Model runner not initialized." };
    }

    const execute = async (isCanceled = () => false) => {
      if (isCanceled()) return { decision: "canceled", canceled: true };

      const input = await getInput();
      if (isCanceled()) return { decision: "canceled", canceled: true };
      if (!input) {
        return { decision: "error", stage: 0, score: 0, reason: "Unable to decode media input." };
      }
      if (input.skipReason) {
        const skippedVerdict = { decision: "safe", stage: 0, score: 0, reason: input.skipReason };
        if (effectiveCacheKey && this.cache && !isCanceled()) {
          this.cache.set(effectiveCacheKey, skippedVerdict, Date.now());
        }
        return { ...skippedVerdict, cached: false };
      }

      const s1 = await this.stage1Runner(input);
      if (isCanceled()) return { decision: "canceled", canceled: true };
      const score = Number(s1?.score) || 0;
      const singleThreshold = isStrictSensitivity ? STAGE1_STRICT_THRESHOLD : this.singleStageThreshold;

      let verdict;
      if (isStrictSensitivity && score >= STAGE1_STRICT_THRESHOLD) {
        verdict = {
          decision: "flagged",
          stage: 1,
          score,
          reason: `Strict Visual Shield flagged (${score.toFixed(2)} >= ${STAGE1_STRICT_THRESHOLD})`
        };
      } else if (score < this.lowThreshold) {
        verdict = {
          decision: "safe",
          stage: 1,
          score,
          reason: `Stage 1 safe (${score.toFixed(2)} < ${this.lowThreshold})`
        };
      } else if (score >= this.highThreshold) {
        verdict = {
          decision: "flagged",
          stage: 1,
          score,
          reason: `Stage 1 flagged (${score.toFixed(2)} >= ${this.highThreshold})`
        };
      } else if (typeof this.stage2Runner === "function") {
        // Borderline band [0.35, 0.75): invoke Stage 2 object detector to suppress false positives
        const s2 = await this.stage2Runner(input);
        if (isCanceled()) return { decision: "canceled", canceled: true };
        const evaluated = evaluateStage2Detections(s2?.detections || s2, {
          boxThreshold: this.stage2BoxThreshold,
          minAreaRatio: this.stage2MinAreaRatio
        });
        verdict = {
          decision: evaluated.flagged ? "flagged" : "safe",
          stage: 2,
          score,
          stage2: evaluated,
          reason: evaluated.reason
        };
      } else {
        // Single-stage fallback if Stage 2 detector model is not bundled
        const flagged = score >= singleThreshold;
        verdict = {
          decision: flagged ? "flagged" : "safe",
          stage: 1,
          score,
          reason: flagged
            ? `Stage 1 single-stage flagged (${score.toFixed(2)} >= ${singleThreshold})`
            : `Stage 1 single-stage safe (${score.toFixed(2)} < ${singleThreshold})`
        };
      }

      if (effectiveCacheKey && this.cache && !isCanceled()) {
        this.cache.set(effectiveCacheKey, verdict, Date.now());
      }
      return { ...verdict, cached: false };
    };

    if (this.queue) {
      return this.queue.enqueue({
        taskId,
        tabId,
        dedupeKey: effectiveCacheKey || taskId,
        priority,
        run: execute
      });
    }
    return execute();
  }
}

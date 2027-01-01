// SPDX-License-Identifier: Apache-2.0
// Chromium MV3 Offscreen Document hosting ONNX Runtime Web (WebGPU + 1-thread SIMD WASM).
// Firefox never loads this file; it runs VisualCascadeEngine directly inside its background page.

import { VisualVerdictCache, hashRgb224Buffer } from "./src/visual/lru-cache.js";
import { PriorityInferenceQueue, TASK_PRIORITY } from "./src/visual/inference-queue.js";
import { VisualCascadeEngine } from "./src/visual/cascade-engine.js";
import { OnnxRuntimeAdapter } from "./src/visual/onnx-runtime-adapter.js";

const PERSIST_CACHE_KEY = "cg_visual_verdict_cache_v1";
const PERSIST_MAX_ENTRIES = 500;
const PERSIST_TTL_MS = 24 * 60 * 60 * 1000;

const adapter = new OnnxRuntimeAdapter();
const cache = new VisualVerdictCache({ maxEntries: 2000, ttlMs: PERSIST_TTL_MS });
const queue = new PriorityInferenceQueue({ maxConcurrency: 4 });
let persistTimer = null;

async function hydratePersistedCache() {
  try {
    if (!chrome?.storage?.local?.get) return;
    const wrap = await chrome.storage.local.get(PERSIST_CACHE_KEY);
    const items = wrap && Array.isArray(wrap[PERSIST_CACHE_KEY]) ? wrap[PERSIST_CACHE_KEY] : [];
    const now = Date.now();
    for (const entry of items) {
      if (!entry || !entry.k || !entry.v || now >= (entry.e || 0)) continue;
      cache.map.set(entry.k, { verdict: entry.v, expiresAt: entry.e });
    }
  } catch {
    // Ignore storage hydrate failures
  }
}

function schedulePersistCache() {
  if (persistTimer !== null || !chrome?.storage?.local?.set) return;
  persistTimer = setTimeout(() => {
    persistTimer = null;
    try {
      const now = Date.now();
      const serialized = [];
      for (const [k, entry] of cache.map.entries()) {
        if (!k.startsWith("url:")) continue;
        if (!entry || now >= entry.expiresAt) continue;
        serialized.push({ k, v: entry.verdict, e: entry.expiresAt });
      }
      const trimmed = serialized.slice(-PERSIST_MAX_ENTRIES);
      chrome.storage.local.set({ [PERSIST_CACHE_KEY]: trimmed });
    } catch {
      // Ignore persist failures
    }
  }, 3000);
}

hydratePersistedCache();

// Tune lower memory/concurrency on Android devices (Edge Android / Chromium mobile)
if (chrome?.runtime?.getPlatformInfo) {
  chrome.runtime.getPlatformInfo((info) => {
    if (info?.os === "android") {
      queue.maxConcurrency = 1;
      cache.maxEntries = 750;
    }
  });
}

const engine = new VisualCascadeEngine({
  stage1Runner: (rgba) => adapter.runStage1(rgba),
  stage2Runner: (rgba) => adapter.runStage2(rgba),
  cache,
  queue
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || msg.target !== "offscreen") return false;

  const handle = async () => {
    if (msg.type === "offscreen_status") {
      const readiness = await adapter.checkAssetReadiness();
      return {
        ...readiness,
        cache: cache.stats(),
        queue: queue.stats()
      };
    }

    if (msg.type === "offscreen_clear_cache") {
      cache.clear();
      try {
        chrome.storage?.local?.remove?.(PERSIST_CACHE_KEY);
      } catch {}
      return { ok: true };
    }

    if (msg.type === "offscreen_cancel") {
      return { ok: queue.cancel(msg.taskId) };
    }

    if (msg.type === "offscreen_cancel_tab") {
      return { removed: queue.cancelByTab(msg.tabId) };
    }

    if (msg.type === "offscreen_classify_url") {
      const readiness = await adapter.checkAssetReadiness();
      if (!readiness.ready) {
        return { decision: "unavailable", stage: 0, score: 0, reason: "Local models not bundled." };
      }
      const verdict = await engine.classify({
        taskId: msg.taskId || "",
        tabId: msg.tabId ?? -1,
        cacheKey: `url:${msg.url}`,
        priority: msg.priority ?? TASK_PRIORITY.IN_VIEWPORT,
        sensitivity: msg.sensitivity === "strict" ? "strict" : "standard",
        getInput: () => adapter.fetchAndDownscaleTo224(msg.url)
      });
      if (verdict && (verdict.decision === "safe" || verdict.decision === "flagged") && !verdict.cached) {
        schedulePersistCache();
      }
      return verdict;
    }

    if (msg.type === "offscreen_classify_pixels") {
      const readiness = await adapter.checkAssetReadiness();
      if (!readiness.ready) {
        return { decision: "unavailable", stage: 0, score: 0, reason: "Local models not bundled." };
      }
      const rgba = new Uint8Array(msg.pixels || []);
      const cacheKey = msg.cacheKey || hashRgb224Buffer(rgba);
      return engine.classify({
        taskId: msg.taskId || "",
        tabId: msg.tabId ?? -1,
        cacheKey,
        priority: msg.priority ?? TASK_PRIORITY.IN_VIEWPORT,
        sensitivity: msg.sensitivity === "strict" ? "strict" : "standard",
        getInput: async () => rgba
      });
    }

    return { decision: "error", reason: `Unknown offscreen message: ${msg.type}` };
  };

  handle()
    .then((res) => sendResponse(res))
    .catch((err) => sendResponse({ decision: "error", reason: String(err?.message || err) }));
  return true;
});

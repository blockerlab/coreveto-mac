// SPDX-License-Identifier: Apache-2.0
// Chromium MV3 Offscreen Document hosting ONNX Runtime Web (1-thread SIMD WASM).
// Firefox never loads this file; it runs VisualCascadeEngine directly inside its background page.

import { VisualVerdictCache, hashRgb224Buffer } from "./src/visual/lru-cache.js";
import { PriorityInferenceQueue, TASK_PRIORITY } from "./src/visual/inference-queue.js";
import { VisualCascadeEngine } from "./src/visual/cascade-engine.js";
import { OnnxRuntimeAdapter, isClearlyNonSkinColorfulGraphic } from "./src/visual/onnx-runtime-adapter.js";

const PERSIST_CACHE_KEY = "cg_visual_verdict_cache_v2";
const PERSIST_MAX_ENTRIES = 500;
const PERSIST_TTL_MS = 24 * 60 * 60 * 1000;

const adapter = new OnnxRuntimeAdapter();
const cache = new VisualVerdictCache({ maxEntries: 2000, ttlMs: PERSIST_TTL_MS });
// Fetch/decode concurrency 3; OnnxRuntimeAdapter serializes WASM session.run() 1-at-a-time.
const queue = new PriorityInferenceQueue({ maxConcurrency: 3, maxQueueSize: 24 });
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
  stage2Runner: null,
  fastPassFilter: (rgba) => isClearlyNonSkinColorfulGraphic(rgba),
  cache,
  queue
});

adapter.checkAssetReadiness().then((r) => {
  if (r?.stage2Available) {
    engine.stage2Runner = (rgba) => adapter.runStage2(rgba);
  }
}).catch(() => {});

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
      engine.stage2Runner = readiness.stage2Available ? (rgba) => adapter.runStage2(rgba) : null;
      const verdict = await engine.classify({
        taskId: msg.taskId || "",
        tabId: msg.tabId ?? -1,
        cacheKey: msg.url.startsWith("data:") ? `data:${msg.url.length}:${msg.url.slice(-48)}` : `url:${msg.url}`,
        priority: msg.priority ?? TASK_PRIORITY.IN_VIEWPORT,
        sensitivity: msg.sensitivity === "strict" ? "strict" : "standard",
        contextRisk: msg.contextRisk === "elevated" ? "elevated" : "low",
        getInput: (signal) => adapter.fetchAndDownscaleTo384(msg.url, signal)
      });
      if (verdict && !msg.url.startsWith("data:") && (verdict.decision === "safe" || verdict.decision === "flagged") && !verdict.cached) {
        schedulePersistCache();
      }
      return verdict;
    }

    if (msg.type === "offscreen_classify_pixels") {
      const readiness = await adapter.checkAssetReadiness();
      if (!readiness.ready) {
        return { decision: "unavailable", stage: 0, score: 0, reason: "Local models not bundled." };
      }
      engine.stage2Runner = readiness.stage2Available ? (rgba) => adapter.runStage2(rgba) : null;
      const rgba = new Uint8Array(msg.pixels || []);
      const cacheKey = msg.cacheKey || hashRgb224Buffer(rgba);
      return engine.classify({
        taskId: msg.taskId || "",
        tabId: msg.tabId ?? -1,
        cacheKey,
        priority: msg.priority ?? TASK_PRIORITY.IN_VIEWPORT,
        sensitivity: msg.sensitivity === "strict" ? "strict" : "standard",
        contextRisk: msg.contextRisk === "elevated" ? "elevated" : "low",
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

// SPDX-License-Identifier: Apache-2.0
// Cross-browser InferenceHost adapter solving Trap #1 (Chromium offscreen.html vs
// Firefox MV3 Background Event Page) + Strict-mode session DNR URL locking (Trap #5).

import { TASK_PRIORITY } from "./inference-queue.js";
import { hashRgb224Buffer } from "./lru-cache.js";

export const SESSION_RULE_ID_BASE = 50001;
export const SESSION_RULE_MAX_COUNT = 500;
export const OFFSCREEN_DOCUMENT_PATH = "offscreen.html";

export class InferenceHost {
  constructor(options = {}) {
    this.chromeApi = options.chromeApi || (typeof chrome !== "undefined" ? chrome : null);
    this.inProcessEngine = options.inProcessEngine || null;
    this.inProcessAdapter = options.inProcessAdapter || null;
    this.getInputFromUrl = options.getInputFromUrl || null;
    this.creatingPromise = null;
    this.sessionRingIndex = 0;
    this.lockedUrls = new Set();
  }

  /**
   * True on Chromium MV3 (Chrome / Edge / Brave) where offscreen documents host WASM inference.
   * False on Firefox MV3 where the background Event Page runs inference directly.
   */
  usesOffscreen() {
    return Boolean(
      this.chromeApi &&
        this.chromeApi.offscreen &&
        typeof this.chromeApi.offscreen.createDocument === "function"
    );
  }

  /**
   * Mutex-guarded offscreen document creation (prevents "Only a single offscreen document" races).
   */
  async ensureOffscreenDocument() {
    if (!this.usesOffscreen()) return false;
    if (this.creatingPromise) return this.creatingPromise;

    this.creatingPromise = (async () => {
      try {
        if (typeof this.chromeApi.runtime?.getContexts === "function") {
          const contexts = await this.chromeApi.runtime.getContexts({
            contextTypes: ["OFFSCREEN_DOCUMENT"],
            documentUrls: [this.chromeApi.runtime.getURL(OFFSCREEN_DOCUMENT_PATH)]
          });
          if (Array.isArray(contexts) && contexts.length > 0) {
            return true;
          }
        }
        await this.chromeApi.offscreen.createDocument({
          url: OFFSCREEN_DOCUMENT_PATH,
          reasons: ["WORKERS"],
          justification: "Run local ONNX WASM visual classifier without screen recording."
        });
        return true;
      } catch (err) {
        if (String(err?.message || err).includes("single offscreen document")) {
          return true;
        }
        return false;
      } finally {
        this.creatingPromise = null;
      }
    })();

    return this.creatingPromise;
  }

  async _sendToOffscreen(payload) {
    const ready = await this.ensureOffscreenDocument();
    if (!ready || !this.chromeApi?.runtime?.sendMessage) {
      return { decision: "unavailable", stage: 0, score: 0, reason: "Offscreen document unavailable." };
    }
    return new Promise((resolve) => {
      try {
        const res = this.chromeApi.runtime.sendMessage({ target: "offscreen", ...payload }, (resp) => {
          if (this.chromeApi.runtime?.lastError) {
            resolve({ decision: "error", reason: this.chromeApi.runtime.lastError.message });
          } else {
            resolve(resp || { decision: "unavailable", reason: "Empty offscreen response." });
          }
        });
        if (res && typeof res.then === "function") {
          res.then((r) => resolve(r || { decision: "unavailable" })).catch((e) =>
            resolve({ decision: "error", reason: String(e?.message || e) })
          );
        }
      } catch (err) {
        resolve({ decision: "error", reason: String(err?.message || err) });
      }
    });
  }

  async classifyUrl({ taskId, tabId = -1, url, priority = TASK_PRIORITY.IN_VIEWPORT, sensitivity = "standard", contextRisk = "low" }) {
    const riskBand = contextRisk === "elevated" ? "elevated" : "low";
    if (this.usesOffscreen()) {
      return this._sendToOffscreen({
        type: "offscreen_classify_url",
        taskId,
        tabId,
        url,
        priority,
        sensitivity,
        contextRisk: riskBand
      });
    }
    if (!this.inProcessEngine) {
      return { decision: "unavailable", stage: 0, score: 0, reason: "In-process engine not initialized." };
    }
    const fetchFn = this.getInputFromUrl || (this.inProcessAdapter ? (u, sig) => this.inProcessAdapter.fetchAndDownscaleTo384(u, sig) : null);
    return this.inProcessEngine.classify({
      taskId,
      tabId,
      cacheKey: url.startsWith("data:") ? `data:${url.length}:${url.slice(-48)}` : `url:${url}`,
      priority,
      sensitivity,
      contextRisk: riskBand,
      getInput: (sig) => (fetchFn ? fetchFn(url, sig) : null)
    });
  }

  async classifyPixels({ taskId, tabId = -1, pixels, cacheKey = "", priority = TASK_PRIORITY.IN_VIEWPORT, sensitivity = "standard", contextRisk = "low" }) {
    const riskBand = contextRisk === "elevated" ? "elevated" : "low";
    const rgba = pixels instanceof Uint8Array || pixels instanceof Uint8ClampedArray
      ? pixels
      : new Uint8Array(pixels || []);
    const key = cacheKey || hashRgb224Buffer(rgba);

    if (this.usesOffscreen()) {
      return this._sendToOffscreen({
        type: "offscreen_classify_pixels",
        taskId,
        tabId,
        cacheKey: key,
        pixels: Array.from(rgba),
        priority,
        sensitivity,
        contextRisk: riskBand
      });
    }
    if (!this.inProcessEngine) {
      return { decision: "unavailable", stage: 0, score: 0, reason: "In-process engine not initialized." };
    }
    return this.inProcessEngine.classify({
      taskId,
      tabId,
      cacheKey: key,
      priority,
      sensitivity,
      contextRisk: riskBand,
      getInput: async () => rgba
    });
  }

  async cancelTask(taskId) {
    if (this.usesOffscreen()) {
      return this._sendToOffscreen({ type: "offscreen_cancel", taskId });
    }
    return { ok: this.inProcessEngine?.queue?.cancel(taskId) || false };
  }

  async cancelTab(tabId) {
    if (this.usesOffscreen()) {
      return this._sendToOffscreen({ type: "offscreen_cancel_tab", tabId });
    }
    return { removed: this.inProcessEngine?.queue?.cancelByTab(tabId) || 0 };
  }

  async getStatus() {
    if (this.usesOffscreen()) {
      const resp = await this._sendToOffscreen({ type: "offscreen_status" });
      return {
        hostMode: "offscreen",
        lockedSessionUrlCount: this.lockedUrls.size,
        ...resp
      };
    }
    const readiness = this.inProcessAdapter
      ? await this.inProcessAdapter.checkAssetReadiness()
      : { ready: false, backend: "uninitialized", stage1Available: false, stage2Available: false, missingFiles: [] };
    return {
      hostMode: "background-event-page",
      lockedSessionUrlCount: this.lockedUrls.size,
      ...readiness,
      cache: this.inProcessEngine?.cache?.stats() || null,
      queue: this.inProcessEngine?.queue?.stats() || null
    };
  }

  /**
   * Lock a flagged HTTPS/HTTP media URL in DNR session rules (500-entry ring buffer)
   * to close the "Right-Click -> Open image in new tab" bypass in Strict Mode.
   */
  async lockFlaggedUrlInSessionDnr(url) {
    if (!url || typeof url !== "string") return { locked: false };
    if (!url.startsWith("http://") && !url.startsWith("https://")) return { locked: false };
    if (this.lockedUrls.has(url)) return { locked: true, alreadyLocked: true };
    if (!this.chromeApi?.declarativeNetRequest?.updateSessionRules) return { locked: false };

    const ruleId = SESSION_RULE_ID_BASE + this.sessionRingIndex;
    this.sessionRingIndex = (this.sessionRingIndex + 1) % SESSION_RULE_MAX_COUNT;
    this.lockedUrls.add(url);

    // Trim ring set loosely if wrapped past cap
    if (this.lockedUrls.size > SESSION_RULE_MAX_COUNT) {
      const oldest = this.lockedUrls.values().next().value;
      if (oldest !== undefined) this.lockedUrls.delete(oldest);
    }

    try {
      await this.chromeApi.declarativeNetRequest.updateSessionRules({
        removeRuleIds: [ruleId],
        addRules: [
          {
            id: ruleId,
            priority: 999999999,
            action: { type: "block" },
            condition: {
              urlFilter: url,
              resourceTypes: ["main_frame", "sub_frame", "image", "media"]
            }
          }
        ]
      });
      return { locked: true, ruleId };
    } catch {
      return { locked: false };
    }
  }
}

// SPDX-License-Identifier: Apache-2.0
// Unit tests for CoreVeto Local Visual Classifier modules (`src/visual/*`)
// and `set_visual_shield` asymmetric cooldown transitions.

import { isTrustedVisualDomain } from "../src/visual/trusted-domains.js";
import { hashRgb224Buffer, VisualVerdictCache } from "../src/visual/lru-cache.js";
import { PriorityInferenceQueue, TASK_PRIORITY } from "../src/visual/inference-queue.js";
import {
  evaluateStage2Detections,
  preprocessRgbaToNchwFloat32,
  softmaxNsfwProb,
  VisualCascadeEngine
} from "../src/visual/cascade-engine.js";
import { InferenceHost, SESSION_RULE_ID_BASE, SESSION_RULE_MAX_COUNT } from "../src/visual/inference-host.js";
import {
  classifyMutation,
  confirmChange,
  createDefaultGuardState,
  proposeChange,
  reconcileCooldownQueue
} from "../src/cooldown-queue.js";

export function runVisualClassifierTests({ test, assert, assertEqual, asyncTest }) {
  const T0 = 1798650000000;
  const MIN = 60 * 1000;

  test("visual/trusted-domains: skips work, docs, edu, gov, banking, loopback & user allowed", () => {
    assert(isTrustedVisualDomain("github.com"));
    assert(isTrustedVisualDomain("docs.google.com"));
    assert(isTrustedVisualDomain("en.wikipedia.org"));
    assert(isTrustedVisualDomain("mit.edu"));
    assert(isTrustedVisualDomain("irs.gov"));
    assert(isTrustedVisualDomain("localhost"));
    assert(isTrustedVisualDomain("192.168.1.25"));
    assert(isTrustedVisualDomain("custom.internal", ["custom.internal"]));
    assert(isTrustedVisualDomain("myskip.example", [], ["myskip.example"]));
    assert(!isTrustedVisualDomain("social-feed.example"));
  });

  test("visual/lru-cache: evicts LRU entries and honors TTL + pixel hash determinism", () => {
    const cache = new VisualVerdictCache({ maxEntries: 16, ttlMs: 10000 });
    for (let i = 0; i < 16; i++) {
      cache.set(`k${i}`, { decision: "safe", score: 0.1 }, T0);
    }
    // Promote k0 to MRU, then insert k16 -> k1 must be evicted, k0 must survive
    assertEqual(cache.get("k0", T0 + 100).decision, "safe");
    cache.set("k16", { decision: "flagged", score: 0.9 }, T0 + 200);
    assertEqual(cache.get("k1", T0 + 300), null);
    assertEqual(cache.get("k0", T0 + 300).decision, "safe");
    // TTL expiration
    assertEqual(cache.get("k0", T0 + 15000), null);

    const bufA = new Uint8Array(224 * 224 * 4);
    bufA[0] = 123;
    const bufB = new Uint8Array(224 * 224 * 4);
    bufB[0] = 124;
    const hA1 = hashRgb224Buffer(bufA);
    const hA2 = hashRgb224Buffer(bufA);
    const hB = hashRgb224Buffer(bufB);
    assertEqual(hA1, hA2);
    assert(hA1 !== hB);
  });

  test("visual/cascade: preprocessRgbaToNchwFloat32 uses Marqo ViT-Tiny [-1,1] scaling in NCHW layout", () => {
    const rgba = new Uint8Array(2 * 2 * 4);
    // Pixel 0: pure white (255,255,255,255) -> +1.0
    rgba[0] = 255; rgba[1] = 255; rgba[2] = 255; rgba[3] = 255;
    // Pixel 1: pure black (0,0,0,255) -> -1.0
    rgba[4] = 0; rgba[5] = 0; rgba[6] = 0; rgba[7] = 255;
    // Pixel 2: mid-gray (128,128,128,255) -> ~0.0
    rgba[8] = 128; rgba[9] = 128; rgba[10] = 128; rgba[11] = 255;
    const out = preprocessRgbaToNchwFloat32(rgba, 2, 2);
    assertEqual(out.length, 12);
    assert(Math.abs(out[0] - 1.0) < 1e-4, `Expected +1.0 for white, got ${out[0]}`);
    assert(Math.abs(out[1] + 1.0) < 1e-4, `Expected -1.0 for black, got ${out[1]}`);
    assert(Math.abs(out[2]) < 0.01, `Expected ~0.0 for mid-gray, got ${out[2]}`);
  });

  test("visual/cascade: softmaxNsfwProb handles [NSFW, SFW] order and large-logit stability", () => {
    assert(softmaxNsfwProb([5.0, -5.0], 0) > 0.99);
    assert(softmaxNsfwProb([-5.0, 5.0], 0) < 0.01);
    assert(Math.abs(softmaxNsfwProb([0.0, 0.0], 0) - 0.5) < 1e-6);
    assert(Math.abs(softmaxNsfwProb([1000.0, 1000.0], 0) - 0.5) < 1e-6);
  });

  test("visual/cascade: evaluateStage2Detections suppresses benign faces & micro-noise boxes", () => {
    const benign = evaluateStage2Detections([
      { label: "face", score: 0.99, areaRatio: 0.25 },
      { label: "hand", score: 0.92, areaRatio: 0.08 },
      { label: "unsafe_region", score: 0.85, areaRatio: 0.001 } // micro-noise ignored
    ]);
    assertEqual(benign.flagged, false);

    const unsafe = evaluateStage2Detections([
      { label: "face", score: 0.98, areaRatio: 0.20 },
      { label: "unsafe_region", score: 0.72, areaRatio: 0.09 }
    ]);
    assertEqual(unsafe.flagged, true);
    assertEqual(unsafe.matchedCount, 1);
  });

  test("visual/cooldown: visualShield is OFF by default and classifies transitions asymmetrically", () => {
    let s = createDefaultGuardState(T0);
    assertEqual(s.visualShield.enabled, false);
    assertEqual(s.visualShield.mode, "blur");

    s.defaultDelaySec = 600;
    assertEqual(classifyMutation(s, { operation: "set_visual_shield", enabled: true }), "tightening");
    const onRes = proposeChange(s, { operation: "set_visual_shield", enabled: true, mode: "strict" }, T0);
    assertEqual(onRes.outcome.status, "applied");
    s = onRes.state;
    assertEqual(s.visualShield.enabled, true);
    assertEqual(s.visualShield.mode, "strict");

    // Lowering strict -> blur is loosening (delayed)
    assertEqual(classifyMutation(s, { operation: "set_visual_shield", mode: "blur" }), "loosening");
    // Turning OFF is loosening (delayed + 30m confirm window)
    const offRes = proposeChange(s, { operation: "set_visual_shield", enabled: false }, T0);
    assertEqual(offRes.outcome.status, "cooling_down");
    s = reconcileCooldownQueue(offRes.state, T0 + 10 * MIN).state;
    assertEqual(s.pendingChanges[0].status, "ready_to_confirm");
    assertEqual(s.visualShield.enabled, true, "Must never auto-disable Visual Shield");
    const confirmed = confirmChange(s, offRes.outcome.changeId, T0 + 15 * MIN);
    assertEqual(confirmed.ok, true);
    assertEqual(confirmed.state.visualShield.enabled, false);
  });

  asyncTest("visual/cascade: 2-stage cascade skips Stage 2 outside [0.35, 0.75) and invokes on borderline", async () => {
    let stage2Calls = 0;
    let nextScore = 0.12;
    let nextDetections = [];
    const cache = new VisualVerdictCache({ maxEntries: 64, ttlMs: 60000 });
    const engine = new VisualCascadeEngine({
      stage1Runner: async () => ({ score: nextScore }),
      stage2Runner: async () => {
        stage2Calls += 1;
        return { detections: nextDetections };
      },
      cache
    });

    // Clear safe (< 0.35) -> Stage 2 skipped
    const safe = await engine.classify({ cacheKey: "u1", getInput: async () => new Uint8Array(4) });
    assertEqual(safe.decision, "safe");
    assertEqual(safe.stage, 1);
    assertEqual(stage2Calls, 0);

    // Clear unsafe (>= 0.75) -> Stage 2 skipped
    nextScore = 0.88;
    const high = await engine.classify({ cacheKey: "u2", getInput: async () => new Uint8Array(4) });
    assertEqual(high.decision, "flagged");
    assertEqual(high.stage, 1);
    assertEqual(stage2Calls, 0);

    // Borderline portrait (0.55, benign face) -> Stage 2 clears false positive
    nextScore = 0.55;
    nextDetections = [{ label: "face", score: 0.99, areaRatio: 0.3 }];
    const portrait = await engine.classify({ cacheKey: "u3", getInput: async () => new Uint8Array(4) });
    assertEqual(portrait.decision, "safe");
    assertEqual(portrait.stage, 2);
    assertEqual(stage2Calls, 1);

    // Borderline unsafe (0.55, unsafe_region) -> Stage 2 flags
    nextDetections = [{ label: "unsafe_region", score: 0.81, areaRatio: 0.12 }];
    const flagged = await engine.classify({ cacheKey: "u4", getInput: async () => new Uint8Array(4) });
    assertEqual(flagged.decision, "flagged");
    assertEqual(flagged.stage, 2);
    assertEqual(stage2Calls, 2);

    // Cache hit avoids re-running inference
    const hit = await engine.classify({ cacheKey: "u4", getInput: async () => new Uint8Array(4) });
    assertEqual(hit.cached, true);
    assertEqual(stage2Calls, 2);
  });

  asyncTest("visual/queue: enforces maxConcurrency, priority ordering, dedupe & cancellation", async () => {
    const queue = new PriorityInferenceQueue({ maxConcurrency: 1 });
    const order = [];
    let releaseFirst;
    const firstGate = new Promise((r) => { releaseFirst = r; });

    const p1 = queue.enqueue({
      taskId: "t1", tabId: 1, dedupeKey: "d1", priority: TASK_PRIORITY.BACKGROUND,
      run: async () => { order.push("t1"); await firstGate; return { decision: "safe" }; }
    });
    const pLow = queue.enqueue({
      taskId: "tLow", tabId: 1, dedupeKey: "dLow", priority: TASK_PRIORITY.BACKGROUND,
      run: async () => { order.push("tLow"); return { decision: "safe" }; }
    });
    const pCancel = queue.enqueue({
      taskId: "tCancel", tabId: 2, dedupeKey: "dCancel", priority: TASK_PRIORITY.IN_VIEWPORT,
      run: async () => { order.push("tCancel"); return { decision: "safe" }; }
    });
    const pHigh = queue.enqueue({
      taskId: "tHigh", tabId: 1, dedupeKey: "dHigh", priority: TASK_PRIORITY.IN_VIEWPORT,
      run: async () => { order.push("tHigh"); return { decision: "safe" }; }
    });

    assertEqual(queue.stats().active, 1);
    assertEqual(queue.cancel("tCancel"), true);
    releaseFirst();

    const [r1, rCancel, rHigh, rLow] = await Promise.all([p1, pCancel, pHigh, pLow]);
    assertEqual(r1.decision, "safe");
    assertEqual(rCancel.canceled, true);
    assertEqual(rHigh.decision, "safe");
    assertEqual(rLow.decision, "safe");
    assertEqual(order.join(","), "t1,tHigh,tLow");
  });

  asyncTest("visual/inference-host: routes Chromium offscreen (single-flight) vs Firefox bg + session DNR lock", async () => {
    let createCalls = 0;
    let sentMessages = 0;
    const sessionCalls = [];

    const chromiumApi = {
      offscreen: {
        createDocument: async () => { createCalls += 1; }
      },
      runtime: {
        getURL: (p) => `chrome-extension://abc/${p}`,
        getContexts: async () => [],
        sendMessage: (msg, cb) => {
          sentMessages += 1;
          cb({ decision: "flagged", stage: 1, score: 0.9 });
        }
      },
      declarativeNetRequest: {
        updateSessionRules: async (diff) => { sessionCalls.push(diff); }
      }
    };

    const chHost = new InferenceHost({ chromeApi: chromiumApi });
    assertEqual(chHost.usesOffscreen(), true);
    await Promise.all([chHost.ensureOffscreenDocument(), chHost.ensureOffscreenDocument()]);
    assertEqual(createCalls, 1, "Single-flight mutex must call createDocument only once");

    const v = await chHost.classifyUrl({ taskId: "x1", url: "https://cdn.example/bad.jpg" });
    assertEqual(v.decision, "flagged");
    assertEqual(sentMessages, 1);

    const lockRes = await chHost.lockFlaggedUrlInSessionDnr("https://cdn.example/bad.jpg");
    assertEqual(lockRes.locked, true);
    assertEqual(lockRes.ruleId, SESSION_RULE_ID_BASE);
    assert(SESSION_RULE_MAX_COUNT === 500);
    assertEqual(sessionCalls.length, 1);

    // Firefox path (no chrome.offscreen) routes directly to in-process engine
    let inProcCalled = false;
    const ffHost = new InferenceHost({
      chromeApi: { runtime: {}, declarativeNetRequest: {} },
      inProcessEngine: {
        classify: async () => {
          inProcCalled = true;
          return { decision: "safe", stage: 1, score: 0.05 };
        }
      },
      getInputFromUrl: async () => new Uint8Array(4)
    });
    assertEqual(ffHost.usesOffscreen(), false);
    const ffRes = await ffHost.classifyUrl({ taskId: "f1", url: "https://example.com/ok.jpg" });
    assertEqual(ffRes.decision, "safe");
    assert(inProcCalled);
  });
}

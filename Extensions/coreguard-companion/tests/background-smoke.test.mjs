// SPDX-License-Identifier: Apache-2.0
// Smoke test ensuring background.js parses, links all ES modules, and registers its message listener.

export function runBackgroundSmokeTests(h) {
  h.asyncTest("background.js imports cleanly and registers onMessage listener", async () => {
    const saved = {
      chrome: globalThis.chrome,
      self: globalThis.self,
      fetch: globalThis.fetch,
      setInterval: globalThis.setInterval,
      clearInterval: globalThis.clearInterval,
      setTimeout: globalThis.setTimeout,
      clearTimeout: globalThis.clearTimeout,
    };

    let onMessageRegistered = false;

    let onMessageListener = { fn: null };
    const localStore = {};
    const managedStore = {
      visualShield: { enabled: true, mode: "strict", sensitivity: "strict", trustedDomains: [] },
    };

    globalThis.chrome = {
      runtime: {
        id: "test-extension-id",
        lastError: null,
        getURL: (p) => `chrome-extension://test-extension-id/${p}`,
        onInstalled: { addListener() {} },
        onStartup: { addListener() {} },
        onMessage: {
          addListener(fn) {
            if (typeof fn === "function") {
              onMessageRegistered = true;
              onMessageListener.fn = fn;
            }
          },
        },
        onConnect: { addListener() {} },
        reload() {},
      },
      storage: {
        local: {
          get(k, cb) {
            let out;
            if (typeof k === "string") out = { [k]: localStore[k] };
            else if (Array.isArray(k)) {
              out = {};
              for (const key of k) out[key] = localStore[key];
            } else out = { ...localStore };
            if (typeof cb === "function") cb(out);
            return Promise.resolve(out);
          },
          set(o, cb) {
            Object.assign(localStore, o);
            if (typeof cb === "function") cb();
            return Promise.resolve();
          },
          remove(k, cb) {
            delete localStore[k];
            if (typeof cb === "function") cb();
            return Promise.resolve();
          },
        },
        managed: {
          get(k, cb) {
            const out = typeof k === "string" ? { [k]: managedStore[k] } : { ...managedStore };
            if (typeof cb === "function") cb(out);
            return Promise.resolve(out);
          },
        },
        onChanged: { addListener() {} },
      },
      declarativeNetRequest: {
        getDynamicRules: async () => [],
        updateDynamicRules: async () => {},
        MAX_NUMBER_OF_DYNAMIC_AND_SESSION_RULES: 5000,
      },
      alarms: {
        create() {},
        clear() {},
        onAlarm: { addListener() {} },
      },
      tabs: {
        query: async () => [],
        sendMessage: async () => {},
        onUpdated: { addListener() {} },
        onRemoved: { addListener() {} },
      },
      permissions: {
        contains: async () => false,
      },
      offscreen: {
        hasDocument: async () => false,
        createDocument: async () => {},
      },
      extension: {
        isAllowedIncognitoAccess(cb) {
          if (typeof cb === "function") cb(false);
        },
      },
    };
    if (typeof globalThis.self === "undefined") globalThis.self = globalThis;
    if (typeof globalThis.fetch === "undefined") globalThis.fetch = async () => ({ ok: false });
    if (typeof globalThis.setInterval === "undefined") globalThis.setInterval = () => 1;
    if (typeof globalThis.clearInterval === "undefined") globalThis.clearInterval = () => {};
    if (typeof globalThis.setTimeout === "undefined") globalThis.setTimeout = () => 1;
    if (typeof globalThis.clearTimeout === "undefined") globalThis.clearTimeout = () => {};

    try {
      await import("../background.js");
      h.assert(onMessageRegistered, "Expected background.js to register chrome.runtime.onMessage listener");

      const sendMsg = (msg) =>
        new Promise((resolve) => {
          onMessageListener.fn(msg, {}, (resp) => resolve(resp));
        });

      // Set standalone cooldown delay > 0 to verify test rules cancel immediately with 0 cooldown
      localStore.cg_guard_state = {
        schemaVersion: 1,
        revision: 1,
        updatedAt: Date.now(),
        defaultDelaySec: 600,
        confirmWindowSec: 0,
        safeSearch: false,
        youtubeRestrictedMode: "off",
        visualShield: { enabled: false, mode: "blur", sensitivity: "standard", trustedDomains: [] },
        standalonePresets: [],
        scopedRules: [],
        pendingChanges: [],
        clockGuard: { lastSeenWallMs: Date.now(), clockAnomaly: false, frozenUntilWallCatchupMs: null },
        digestSha256: "",
      };

      // 1. managed.visualShield.sensitivity strict merge overrides local standard
      const polResp = await sendMsg({ type: "cg_get_policy" });
      h.assertEqual(polResp?.policy?.visualShield?.enabled, true);
      h.assertEqual(polResp?.policy?.visualShield?.mode, "strict");
      h.assertEqual(polResp?.policy?.visualShield?.sensitivity, "strict");

      // 2. Add temporary test rule -> cancel immediately with ZERO cooldown
      const add1 = await sendMsg({
        type: "cg_add_test_rule",
        rule: { kind: "block-site", host: "trial-one.example", durationMinutes: 10 },
      });
      h.assertEqual(add1?.ok, true);
      h.assert((add1?.state?.localRules?.testRules || []).length === 1, "Expected 1 active test rule");
      const cancel1 = await sendMsg({ type: "cg_cancel_test_rule", id: add1.id });
      h.assertEqual(cancel1?.ok, true);
      h.assertEqual((cancel1?.state?.localRules?.testRules || []).length, 0);
      h.assertEqual((cancel1?.state?.pendingChanges || []).length, 0);

      // 3. Promote test rule commits it to permanent blockedHosts
      const add2 = await sendMsg({
        type: "cg_add_test_rule",
        rule: { kind: "block-site", host: "trial-two.example", durationMinutes: 10 },
      });
      const promo = await sendMsg({ type: "cg_promote_test_rule", id: add2.id });
      h.assertEqual(promo?.ok, true);
      h.assertEqual((promo?.state?.localRules?.testRules || []).length, 0);
      h.assert((promo?.state?.localRules?.blockedHosts || []).includes("trial-two.example"), "Expected promoted host in blockedHosts");
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (typeof v === "undefined") {
          delete globalThis[k];
        } else {
          globalThis[k] = v;
        }
      }
    }
  });
}

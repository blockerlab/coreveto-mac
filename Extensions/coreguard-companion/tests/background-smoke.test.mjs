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

    globalThis.chrome = {
      runtime: {
        id: "test-extension-id",
        lastError: null,
        getURL: (p) => `chrome-extension://test-extension-id/${p}`,
        onInstalled: { addListener() {} },
        onStartup: { addListener() {} },
        onMessage: {
          addListener(fn) {
            if (typeof fn === "function") onMessageRegistered = true;
          },
        },
        onConnect: { addListener() {} },
        reload() {},
      },
      storage: {
        local: {
          get(_k, cb) {
            if (typeof cb === "function") cb({});
          },
          set(_o, cb) {
            if (typeof cb === "function") cb();
          },
        },
        managed: {
          get(_k, cb) {
            if (typeof cb === "function") cb({});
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

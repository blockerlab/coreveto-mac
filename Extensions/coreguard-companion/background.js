// SPDX-License-Identifier: Apache-2.0
// CoreVeto MV3 background worker.
// 100% local-only: reads managed policy pushed locally on the device, compiles
// declarativeNetRequest rules, tracks expiring rules, and records recent verdicts.

"use strict";

const MAX_VERDICTS = 100;
const EXPIRY_ALARM_NAME = "coreveto-rule-expiry";
const STORAGE_KEY_VERDICTS = "cg_verdicts";
const STORAGE_KEY_POLICY_META = "cg_policy_meta";

const DEFAULT_POLICY = {
  schemaVersion: 1,
  managed: false,
  blockPageStyle: "standard",
  distractionPresets: [],
  mediaRules: [],
  fleeKeywords: [],
  ignoredKeywords: [],
  allowedDomains: [],
  requireIncognitoNotice: true,
  commitmentNote: "",
};

const DISTRACTION_URL_PATTERNS = {
  youtubeShorts: ["||youtube.com/shorts", "||m.youtube.com/shorts"],
  instagramReelsAndExplore: ["||instagram.com/reels", "||instagram.com/explore"],
  facebookFeedAndReels: [
    "||facebook.com/reel",
    "||facebook.com/reels",
    "||facebook.com/watch",
  ],
};

function nowMs() {
  return Date.now();
}

function isRuleActive(rule, currentTimeMs) {
  if (!rule || typeof rule.hostPattern !== "string" || !rule.action) {
    return false;
  }
  if (typeof rule.expiresAtEpochMs === "number" && currentTimeMs >= rule.expiresAtEpochMs) {
    return false;
  }
  return true;
}

function normalizeHost(raw) {
  const trimmed = String(raw || "").trim().toLowerCase();
  if (!trimmed || trimmed === "*") return "*";
  return trimmed
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .split("/")[0]
    .split(":")[0];
}

async function loadManagedPolicy() {
  return new Promise((resolve) => {
    try {
      chrome.storage.managed.get(null, (items) => {
        if (chrome.runtime.lastError || !items || Object.keys(items).length === 0) {
          resolve({ ...DEFAULT_POLICY, managed: false });
          return;
        }
        resolve({
          schemaVersion: Number(items.schemaVersion) || 1,
          managed: true,
          blockPageStyle:
            items.blockPageStyle === "simple" || items.blockPageStyle === "blank"
              ? items.blockPageStyle
              : "standard",
          distractionPresets: Array.isArray(items.distractionPresets)
            ? items.distractionPresets
            : [],
          mediaRules: Array.isArray(items.mediaRules) ? items.mediaRules : [],
          fleeKeywords: Array.isArray(items.fleeKeywords) ? items.fleeKeywords : [],
          ignoredKeywords: Array.isArray(items.ignoredKeywords)
            ? items.ignoredKeywords
            : [],
          allowedDomains: Array.isArray(items.allowedDomains)
            ? items.allowedDomains
            : [],
          requireIncognitoNotice: Boolean(items.requireIncognitoNotice),
          commitmentNote:
            typeof items.commitmentNote === "string" ? items.commitmentNote : "",
        });
      });
    } catch (_err) {
      resolve({ ...DEFAULT_POLICY, managed: false });
    }
  });
}

function getBlockedRedirectURL(style, reason, targetURL) {
  const base = chrome.runtime.getURL("blocked.html");
  const params = new URLSearchParams();
  params.set("style", style || "standard");
  if (reason) params.set("reason", reason);
  if (targetURL) params.set("url", targetURL);
  return `${base}?${params.toString()}`;
}

function buildDNRRules(policy, currentTimeMs) {
  const rules = [];
  let nextId = 1;

  // 1) Distraction preset URL-path redirects
  const style = policy.blockPageStyle || "standard";
  for (const preset of policy.distractionPresets) {
    const patterns = DISTRACTION_URL_PATTERNS[preset];
    if (!patterns) continue;
    for (const urlFilter of patterns) {
      rules.push({
        id: nextId++,
        priority: 30,
        action: {
          type: "redirect",
          redirect: {
            extensionPath: `/blocked.html?style=${encodeURIComponent(
              style
            )}&reason=${encodeURIComponent("Distraction preset: " + preset)}`,
          },
        },
        condition: {
          urlFilter,
          resourceTypes: ["main_frame"],
        },
      });
    }
  }

  // 2) Active media rules (allow > specific block > global "*")
  const activeMedia = (policy.mediaRules || []).filter((r) =>
    isRuleActive(r, currentTimeMs)
  );
  const allAllowedDomains = new Set(
    (policy.allowedDomains || []).map(normalizeHost).filter((h) => h && h !== "*")
  );

  for (const rule of activeMedia) {
    const host = normalizeHost(rule.hostPattern);
    if (rule.action === "allowMedia" && host !== "*") {
      allAllowedDomains.add(host);
      continue;
    }
    if (rule.action === "blotSelectors") {
      continue;
    }

    let resourceTypes = [];
    if (rule.action === "blockMedia") {
      resourceTypes = ["image", "media"];
    } else if (rule.action === "blockImagesOnly") {
      resourceTypes = ["image"];
    } else if (rule.action === "blockVideoAndAudio") {
      resourceTypes = ["media"];
    }
    if (resourceTypes.length === 0) continue;

    if (host === "*") {
      rules.push({
        id: nextId++,
        priority: 5,
        action: { type: "block" },
        condition: {
          urlFilter: "*",
          resourceTypes,
        },
      });
    } else {
      rules.push({
        id: nextId++,
        priority: 10,
        action: { type: "block" },
        condition: {
          initiatorDomains: [host],
          resourceTypes,
        },
      });
    }
  }

  // 3) Allow media exceptions (higher priority than global/site blocks)
  const allowList = Array.from(allAllowedDomains);
  if (allowList.length > 0) {
    rules.push({
      id: nextId++,
      priority: 20,
      action: { type: "allow" },
      condition: {
        initiatorDomains: allowList,
        resourceTypes: ["image", "media"],
      },
    });
  }

  return rules;
}

function scheduleNextExpiryAlarm(policy, currentTimeMs) {
  chrome.alarms.clear(EXPIRY_ALARM_NAME, () => {
    let soonestMs = null;
    for (const rule of policy.mediaRules || []) {
      if (
        typeof rule.expiresAtEpochMs === "number" &&
        rule.expiresAtEpochMs > currentTimeMs
      ) {
        if (soonestMs === null || rule.expiresAtEpochMs < soonestMs) {
          soonestMs = rule.expiresAtEpochMs;
        }
      }
    }
    if (soonestMs !== null) {
      chrome.alarms.create(EXPIRY_ALARM_NAME, { when: soonestMs + 250 });
    }
  });
}

async function appendVerdict(entry) {
  try {
    const store = chrome.storage.session || chrome.storage.local;
    const data = await store.get(STORAGE_KEY_VERDICTS);
    const list = Array.isArray(data[STORAGE_KEY_VERDICTS])
      ? data[STORAGE_KEY_VERDICTS]
      : [];
    list.unshift({
      timestamp: nowMs(),
      tabId: typeof entry.tabId === "number" ? entry.tabId : -1,
      action: entry.action || "blocked",
      reason: entry.reason || "Rule match",
      url: entry.url || "",
      resourceType: entry.resourceType || "page",
    });
    if (list.length > MAX_VERDICTS) {
      list.length = MAX_VERDICTS;
    }
    await store.set({ [STORAGE_KEY_VERDICTS]: list });
  } catch (_err) {
    // Ignore transient session storage errors.
  }
}

async function syncPolicyAndRules() {
  const currentTimeMs = nowMs();
  const policy = await loadManagedPolicy();
  const dnrRules = buildDNRRules(policy, currentTimeMs);

  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map((r) => r.id);

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds,
    addRules: dnrRules,
  });

  scheduleNextExpiryAlarm(policy, currentTimeMs);

  const incognitoAllowed = await new Promise((resolve) => {
    try {
      chrome.extension.isAllowedIncognitoAccess((allowed) => {
        resolve(Boolean(allowed));
      });
    } catch (_err) {
      resolve(false);
    }
  });

  const activeMediaCount = (policy.mediaRules || []).filter((r) =>
    isRuleActive(r, currentTimeMs)
  ).length;

  const store = chrome.storage.session || chrome.storage.local;
  await store.set({
    [STORAGE_KEY_POLICY_META]: {
      managed: policy.managed,
      blockPageStyle: policy.blockPageStyle,
      distractionPresetCount: policy.distractionPresets.length,
      activeMediaRuleCount: activeMediaCount,
      fleeKeywordCount: policy.fleeKeywords.length,
      dnrRuleCount: dnrRules.length,
      incognitoAllowed,
      requireIncognitoNotice: policy.requireIncognitoNotice,
      lastSyncedAt: currentTimeMs,
    },
  });
}

chrome.runtime.onInstalled.addListener(() => {
  syncPolicyAndRules();
});

chrome.runtime.onStartup.addListener(() => {
  syncPolicyAndRules();
});

chrome.storage.onChanged.addListener((_changes, areaName) => {
  if (areaName === "managed") {
    syncPolicyAndRules();
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === EXPIRY_ALARM_NAME) {
    syncPolicyAndRules();
  }
});

if (
  chrome.declarativeNetRequest &&
  chrome.declarativeNetRequest.onRuleMatchedDebug
) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    if (!info || !info.request) return;
    appendVerdict({
      tabId: info.request.tabId,
      action: info.rule && info.rule.ruleId ? `dnr#${info.rule.ruleId}` : "blocked",
      reason:
        info.request.type === "main_frame"
          ? "Blocked URL pattern"
          : `Blocked ${info.request.type}`,
      url: info.request.url || "",
      resourceType: info.request.type || "other",
    });
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "cg_get_policy") {
    loadManagedPolicy().then((policy) => {
      sendResponse({ policy, nowMs: nowMs() });
    });
    return true;
  }

  if (message.type === "cg_record_verdict") {
    appendVerdict({
      tabId: sender && sender.tab ? sender.tab.id : -1,
      action: message.action || "hidden",
      reason: message.reason || "Content rule",
      url: message.url || (sender && sender.tab ? sender.tab.url : ""),
      resourceType: message.resourceType || "dom",
    }).then(() => sendResponse({ ok: true }));
    return true;
  }

  if (message.type === "cg_flee_redirect") {
    const tabId = sender && sender.tab ? sender.tab.id : null;
    const style = message.style || "standard";
    const reason = message.reason || "Keyword match";
    const targetURL = message.url || (sender && sender.tab ? sender.tab.url : "");
    appendVerdict({
      tabId: typeof tabId === "number" ? tabId : -1,
      action: "keyword-redirect",
      reason,
      url: targetURL,
      resourceType: "main_frame",
    }).then(() => {
      if (typeof tabId === "number") {
        chrome.tabs.update(tabId, {
          url: getBlockedRedirectURL(style, reason, targetURL),
        });
      }
      sendResponse({ ok: true });
    });
    return true;
  }

  if (message.type === "cg_get_popup_state") {
    const store = chrome.storage.session || chrome.storage.local;
    store.get([STORAGE_KEY_POLICY_META, STORAGE_KEY_VERDICTS]).then((data) => {
      sendResponse({
        meta: data[STORAGE_KEY_POLICY_META] || null,
        verdicts: Array.isArray(data[STORAGE_KEY_VERDICTS])
          ? data[STORAGE_KEY_VERDICTS]
          : [],
      });
    });
    return true;
  }

  if (message.type === "cg_clear_verdicts") {
    const store = chrome.storage.session || chrome.storage.local;
    store.set({ [STORAGE_KEY_VERDICTS]: [] }).then(() => {
      sendResponse({ ok: true });
    });
    return true;
  }

  if (message.type === "cg_resync") {
    syncPolicyAndRules().then(() => sendResponse({ ok: true }));
    return true;
  }

  return false;
});

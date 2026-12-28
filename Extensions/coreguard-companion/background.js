// SPDX-License-Identifier: Apache-2.0
// CoreVeto MV3 background worker.
// 100% local-only: reads managed policy pushed locally on the device, merges
// optional blocking-only local user rules, compiles declarativeNetRequest rules,
// broadcasts live updates to open tabs, and records recent verdicts.

"use strict";

const MAX_VERDICTS = 100;
const EXPIRY_ALARM_NAME = "coreveto-rule-expiry";
const STORAGE_KEY_VERDICTS = "cg_verdicts";
const STORAGE_KEY_POLICY_META = "cg_policy_meta";
const STORAGE_KEY_LOCAL_RULES = "cg_local_rules";

const DEFAULT_POLICY = {
  schemaVersion: 1,
  managed: false,
  blockPageStyle: "standard",
  distractionPresets: [],
  mediaRules: [],
  fleeKeywords: [],
  ignoredKeywords: [],
  allowedDomains: [],
  localBlockedHosts: [],
  requireIncognitoNotice: true,
  commitmentNote: "",
};

const DEFAULT_LOCAL_RULES = {
  blockedHosts: [],
  mediaRules: [],
};

const BLOCKING_MEDIA_ACTIONS = new Set([
  "blockMedia",
  "blockImagesOnly",
  "blockVideoAndAudio",
]);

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

function sanitizeConcreteHost(raw) {
  const host = normalizeHost(raw);
  if (!host || host === "*" || host.includes("*") || !host.includes(".") || host.includes(" ")) {
    return "";
  }
  return host;
}

function sanitizeSelector(raw) {
  const selector = String(raw || "").trim();
  if (!selector || selector.length > 500) return "";
  if (selector.includes("{") || selector.includes("}") || selector.includes(";")) return "";
  if (["*", "html", "body", "head", ":root"].includes(selector.toLowerCase())) return "";
  return selector;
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
          mediaRules: Array.isArray(items.mediaRules)
            ? items.mediaRules.map((r) => ({ ...r, source: "managed" }))
            : [],
          fleeKeywords: Array.isArray(items.fleeKeywords) ? items.fleeKeywords : [],
          ignoredKeywords: Array.isArray(items.ignoredKeywords)
            ? items.ignoredKeywords
            : [],
          allowedDomains: Array.isArray(items.allowedDomains)
            ? items.allowedDomains
            : [],
          localBlockedHosts: [],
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

async function loadLocalRules() {
  try {
    const data = await chrome.storage.local.get(STORAGE_KEY_LOCAL_RULES);
    const raw = data && data[STORAGE_KEY_LOCAL_RULES];
    if (!raw || typeof raw !== "object") {
      return { ...DEFAULT_LOCAL_RULES };
    }
    const blockedHosts = Array.isArray(raw.blockedHosts)
      ? Array.from(new Set(raw.blockedHosts.map(sanitizeConcreteHost).filter(Boolean))).sort()
      : [];
    const mediaRules = Array.isArray(raw.mediaRules)
      ? raw.mediaRules
          .filter((r) => r && typeof r === "object")
          .map((r) => {
            const host = sanitizeConcreteHost(r.hostPattern);
            if (!host) return null;
            if (r.action === "blotSelectors") {
              const selectors = Array.isArray(r.cssSelectors)
                ? Array.from(new Set(r.cssSelectors.map(sanitizeSelector).filter(Boolean)))
                : [];
              if (selectors.length === 0) return null;
              return {
                id: typeof r.id === "string" && r.id ? r.id : `local-cosmetic-${host}`,
                hostPattern: host,
                action: "blotSelectors",
                cssSelectors: selectors,
                source: "local",
              };
            }
            if (BLOCKING_MEDIA_ACTIONS.has(r.action)) {
              return {
                id: typeof r.id === "string" && r.id ? r.id : `local-media-${host}-${r.action}`,
                hostPattern: host,
                action: r.action,
                cssSelectors: [],
                source: "local",
              };
            }
            return null;
          })
          .filter(Boolean)
      : [];
    return { blockedHosts, mediaRules };
  } catch (_err) {
    return { ...DEFAULT_LOCAL_RULES };
  }
}

async function saveLocalRules(rules) {
  await chrome.storage.local.set({ [STORAGE_KEY_LOCAL_RULES]: rules });
}

function mergeManagedAndLocalPolicy(managed, local) {
  const managedMedia = (managed.mediaRules || []).map((r) => ({ ...r, source: "managed" }));
  const localMedia = (local.mediaRules || []).map((r) => ({ ...r, source: "local" }));
  const blockedHosts = Array.isArray(local.blockedHosts) ? local.blockedHosts : [];

  return {
    ...managed,
    mediaRules: [...managedMedia, ...localMedia],
    localBlockedHosts: blockedHosts,
  };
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
  const style = policy.blockPageStyle || "standard";

  // 1) Distraction preset URL-path redirects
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

  // Local quick site blocks (priority 25; spared by CoreVeto allowedDomains)
  for (const rawHost of policy.localBlockedHosts || []) {
    const host = sanitizeConcreteHost(rawHost);
    if (!host || allAllowedDomains.has(host)) continue;
    rules.push({
      id: nextId++,
      priority: 25,
      action: {
        type: "redirect",
        redirect: {
          extensionPath: `/blocked.html?style=${encodeURIComponent(
            style
          )}&reason=${encodeURIComponent("Site blocked: " + host)}&url=${encodeURIComponent(
            "https://" + host
          )}`,
        },
      },
      condition: {
        urlFilter: `||${host}^`,
        resourceTypes: ["main_frame"],
      },
    });
  }

  for (const rule of activeMedia) {
    const host = normalizeHost(rule.hostPattern);
    if (rule.action === "allowMedia" && host !== "*") {
      if (rule.source !== "local") {
        allAllowedDomains.add(host);
      }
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

async function broadcastPolicyToOpenTabs(effectivePolicy, currentTimeMs) {
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (!tab || typeof tab.id !== "number") continue;
      if (!tab.url || (!tab.url.startsWith("http://") && !tab.url.startsWith("https://"))) {
        continue;
      }
      chrome.tabs.sendMessage(
        tab.id,
        { type: "cg_policy_updated", policy: effectivePolicy, nowMs: currentTimeMs },
        () => {
          // Ignore tabs without an active content script.
          void chrome.runtime.lastError;
        }
      );
    }
  } catch (_err) {
    // Ignore tab query errors.
  }
}

async function syncPolicyAndRules() {
  const currentTimeMs = nowMs();
  const [managed, local] = await Promise.all([loadManagedPolicy(), loadLocalRules()]);
  const policy = mergeManagedAndLocalPolicy(managed, local);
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
  const meta = {
    managed: managed.managed,
    blockPageStyle: policy.blockPageStyle,
    distractionPresetCount: policy.distractionPresets.length,
    activeMediaRuleCount: activeMediaCount,
    localBlockedHostCount: local.blockedHosts.length,
    localMediaRuleCount: local.mediaRules.length,
    fleeKeywordCount: policy.fleeKeywords.length,
    dnrRuleCount: dnrRules.length,
    incognitoAllowed,
    requireIncognitoNotice: policy.requireIncognitoNotice,
    lastSyncedAt: currentTimeMs,
  };
  await store.set({ [STORAGE_KEY_POLICY_META]: meta });
  await broadcastPolicyToOpenTabs(policy, currentTimeMs);
  return { meta, policy, managed, local };
}

async function getPopupState() {
  const store = chrome.storage.session || chrome.storage.local;
  const [data, managed, local] = await Promise.all([
    store.get([STORAGE_KEY_POLICY_META, STORAGE_KEY_VERDICTS]),
    loadManagedPolicy(),
    loadLocalRules(),
  ]);
  return {
    meta: data[STORAGE_KEY_POLICY_META] || null,
    verdicts: Array.isArray(data[STORAGE_KEY_VERDICTS])
      ? data[STORAGE_KEY_VERDICTS]
      : [],
    policy: mergeManagedAndLocalPolicy(managed, local),
    managedPolicy: managed,
    localRules: local,
  };
}

let isApplyingLocalRule = false;

async function addLocalRule(payload) {
  if (!payload || typeof payload !== "object") {
    throw new Error("Invalid rule payload");
  }
  const kind = String(payload.kind || "").trim().toLowerCase();
  const host = sanitizeConcreteHost(payload.host);
  if (!host) {
    throw new Error("Valid site hostname required");
  }

  const local = await loadLocalRules();

  if (kind === "block-site") {
    if (!local.blockedHosts.includes(host)) {
      local.blockedHosts.push(host);
      local.blockedHosts.sort();
    }
  } else if (kind === "media") {
    const action = String(payload.action || "").trim();
    if (!BLOCKING_MEDIA_ACTIONS.has(action)) {
      throw new Error("Unsupported media action");
    }
    const existing = local.mediaRules.find(
      (r) => r.hostPattern === host && r.action === action
    );
    if (!existing) {
      local.mediaRules.push({
        id: `local-media-${host}-${action}`,
        hostPattern: host,
        action,
        cssSelectors: [],
        source: "local",
      });
    }
  } else if (kind === "cosmetic") {
    const selector = sanitizeSelector(payload.selector);
    if (!selector) {
      throw new Error("Invalid CSS selector");
    }
    const existing = local.mediaRules.find(
      (r) => r.hostPattern === host && r.action === "blotSelectors"
    );
    if (existing) {
      if (!existing.cssSelectors.includes(selector)) {
        existing.cssSelectors.push(selector);
      }
    } else {
      local.mediaRules.push({
        id: `local-cosmetic-${host}`,
        hostPattern: host,
        action: "blotSelectors",
        cssSelectors: [selector],
        source: "local",
      });
    }
  } else {
    throw new Error("Unknown rule kind");
  }

  isApplyingLocalRule = true;
  try {
    await saveLocalRules(local);
    await syncPolicyAndRules();
  } finally {
    isApplyingLocalRule = false;
  }
  return getPopupState();
}

async function removeLocalRule(payload) {
  if (!payload || typeof payload !== "object") {
    throw new Error("Invalid remove payload");
  }
  const kind = String(payload.kind || "").trim().toLowerCase();
  const host = sanitizeConcreteHost(payload.host);
  const local = await loadLocalRules();

  if (kind === "block-site") {
    local.blockedHosts = local.blockedHosts.filter((h) => h !== host);
  } else if (kind === "media") {
    const action = String(payload.action || "").trim();
    local.mediaRules = local.mediaRules.filter(
      (r) => !(r.hostPattern === host && (!action || r.action === action))
    );
  } else if (kind === "cosmetic") {
    const selector = String(payload.selector || "").trim();
    local.mediaRules = local.mediaRules
      .map((r) => {
        if (r.hostPattern !== host || r.action !== "blotSelectors") return r;
        if (!selector) return null;
        const nextSelectors = r.cssSelectors.filter((s) => s !== selector);
        if (nextSelectors.length === 0) return null;
        return { ...r, cssSelectors: nextSelectors };
      })
      .filter(Boolean);
  }

  isApplyingLocalRule = true;
  try {
    await saveLocalRules(local);
    await syncPolicyAndRules();
  } finally {
    isApplyingLocalRule = false;
  }
  return getPopupState();
}

chrome.runtime.onInstalled.addListener(() => {
  syncPolicyAndRules();
});

chrome.runtime.onStartup.addListener(() => {
  syncPolicyAndRules();
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === "managed") {
    syncPolicyAndRules();
  } else if (
    areaName === "local" &&
    !isApplyingLocalRule &&
    changes &&
    Object.prototype.hasOwnProperty.call(changes, STORAGE_KEY_LOCAL_RULES)
  ) {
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
    Promise.all([loadManagedPolicy(), loadLocalRules()]).then(([managed, local]) => {
      sendResponse({
        policy: mergeManagedAndLocalPolicy(managed, local),
        managed,
        localRules: local,
        nowMs: nowMs(),
      });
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
    getPopupState().then((state) => sendResponse(state));
    return true;
  }

  if (message.type === "cg_add_local_rule") {
    addLocalRule(message.rule)
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err.message || err) }));
    return true;
  }

  if (message.type === "cg_remove_local_rule") {
    removeLocalRule(message.rule)
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err.message || err) }));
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

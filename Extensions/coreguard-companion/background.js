// SPDX-License-Identifier: Apache-2.0
// CoreVeto MV3 background coordinator (ES module — Chromium Service Worker + Firefox Event Page).
// 100% local-only: merges managed enterprise policy (`storage.managed`), local per-site
// quick rules (`cg_local_rules`), and standalone Guard state (`cg_guard_state`: SafeSearch,
// YouTube Restricted Mode, Asymmetric Cooldown Queue, scoped subpath/exact-URL rules).
//
// Product invariant: NO global all-sites image/video blocking.

import {
  compileCoreVetoDnrRules,
  computeDnrDiff,
  DEFAULT_MAX_DYNAMIC_RULES,
  explainVerdict
} from "./src/rule-compiler.js";
import {
  abortChange,
  computeNextTransition,
  confirmChange,
  createDefaultGuardState,
  proposeChange,
  reconcileCooldownQueue
} from "./src/cooldown-queue.js";
import { getEffectiveDelaySec } from "./src/schedule-engine.js";
import { NativeMessagingBridge, NATIVE_HOST_NAME } from "./src/native-bridge.js";
import { normalizeHost, parseHttpUrl, validateCssSelector } from "./src/url-utils.js";
import { evaluateKeywordPolicy } from "./src/keyword-matcher.js";
import { detectRuntimeCapabilities } from "./src/platform.js";
import {
  classifyBorderlineWithBrowserAi,
  evaluatePageContext,
  evaluateProactiveContext,
  evaluateTelegramChannelContext,
  getBrowserAiStatus,
  triggerBrowserAiDownload
} from "./src/context-brain.js";
import {
  addSpeedBumpAllow,
  computeRiskScore,
  hasActiveSpeedBumpAllow,
  pruneRiskEvents,
  recordRiskEvent,
  removeSpeedBumpAllowsForTab,
  shouldEscalateBorderline,
  SPEED_BUMP_SECONDS
} from "./src/session-risk.js";
import {
  buildCoreVetoWebRulesExport,
  buildPortableExport,
  DEFAULT_MIXED_SITE_NSFW,
  DEFAULT_TELEGRAM_GUARD,
  mergePortableImport,
  normalizeAllowedChatsList,
  normalizeBrainList,
  unwrapProxyUrl
} from "./src/mixed-site-guard.js";
import { isTrustedVisualDomain } from "./src/visual/trusted-domains.js";
import { VisualVerdictCache } from "./src/visual/lru-cache.js";
import { PriorityInferenceQueue, TASK_PRIORITY } from "./src/visual/inference-queue.js";
import { VisualCascadeEngine } from "./src/visual/cascade-engine.js";
import { OnnxRuntimeAdapter, isClearlyNonSkinColorfulGraphic } from "./src/visual/onnx-runtime-adapter.js";
import { InferenceHost } from "./src/visual/inference-host.js";

const MAX_VERDICTS = 100;
const EXPIRY_ALARM_NAME = "coreveto-rule-expiry";
const WATCHDOG_ALARM_NAME = "coreveto-watchdog";
const STORAGE_KEY_VERDICTS = "cg_verdicts";
const STORAGE_KEY_POLICY_META = "cg_policy_meta";
const STORAGE_KEY_LOCAL_RULES = "cg_local_rules";
const STORAGE_KEY_GUARD_STATE = "cg_guard_state";
const STORAGE_KEY_NATIVE_POLICY = "cg_native_managed_policy";
const STORAGE_KEY_BLOCK_DETAILS = "cg_block_details";
const MAX_BLOCK_DETAILS = 25;

const DEFAULT_POLICY = {
  schemaVersion: 1,
  managed: false,
  blockPageStyle: "standard",
  distractionPresets: [],
  mediaRules: [],
  fleeKeywords: [],
  softKeywords: [],
  ignoredKeywords: [],
  allowedDomains: [],
  allowedUrlPatterns: [],
  keywordScannedDomains: [],
  keywordScannedUrlPatterns: [],
  cascadeBlockedSites: [],
  fleeAdultDomains: [],
  blockedDomains: [],
  blockedUrlPatterns: [],
  safeSearch: false,
  youtubeRestrictedMode: "off",
  mixedSiteNsfw: { ...DEFAULT_MIXED_SITE_NSFW },
  telegramGuard: { ...DEFAULT_TELEGRAM_GUARD, allowedChats: [] },
  scopedRules: [],
  requireIncognitoNotice: true,
  commitmentNote: ""
};

const DEFAULT_LOCAL_RULES = {
  blockedHosts: [],
  cascadeBlockedSites: [],
  mediaRules: [],
  blockedKeywords: [],
  ignoredKeywords: [],
  testRules: []
};

const BLOCKING_MEDIA_ACTIONS = new Set([
  "blockMedia",
  "blockImagesOnly",
  "blockVideoAndAudio"
]);

let isApplyingLocalRule = false;
let lastDnrRuleCount = 0;
let cachedPolicyDigest = "";
let cachedRevision = 0;
let cachedMergedPolicy = null;
const tabContextRisk = new Map();
const lastVisualNativeReportByTab = new Map();

function shouldReportVisualNative(tabId) {
  const now = nowMs();
  const prev = lastVisualNativeReportByTab.get(tabId) || 0;
  if (now - prev < 15000) return false;
  lastVisualNativeReportByTab.set(tabId, now);
  return true;
}

function markTabContextRisk(tabId, elevated) {
  if (typeof tabId !== "number" || tabId < 0) return;
  if (elevated) {
    tabContextRisk.set(tabId, { elevated: true, updatedAt: nowMs() });
  } else {
    tabContextRisk.delete(tabId);
    lastVisualNativeReportByTab.delete(tabId);
  }
}

function isTabRiskElevated(tabId) {
  if (typeof tabId !== "number" || tabId < 0) return false;
  const entry = tabContextRisk.get(tabId);
  if (!entry) return false;
  if (nowMs() - entry.updatedAt > 10 * 60 * 1000) {
    tabContextRisk.delete(tabId);
    lastVisualNativeReportByTab.delete(tabId);
    return false;
  }
  return Boolean(entry.elevated);
}
let supportsResponseHeadersCache = null;
let nativeBridge = null;
let inferenceHost = null;
let visualReadyCache = { ready: false, checkedAt: 0 };
let lastTabReconcileAt = 0;

function nowMs() {
  return Date.now();
}

function getMaxDynamicRules() {
  const val = chrome?.declarativeNetRequest?.MAX_NUMBER_OF_DYNAMIC_RULES;
  return typeof val === "number" && val > 0 ? val : DEFAULT_MAX_DYNAMIC_RULES;
}

function detectResponseHeadersSupport() {
  if (supportsResponseHeadersCache !== null) return supportsResponseHeadersCache;
  try {
    const isGecko = typeof browser !== "undefined" && typeof browser.runtime?.getBrowserInfo === "function";
    supportsResponseHeadersCache = !isGecko && typeof chrome?.declarativeNetRequest?.updateDynamicRules === "function";
  } catch {
    supportsResponseHeadersCache = false;
  }
  return supportsResponseHeadersCache;
}

async function isMobileEnvironment() {
  try {
    if (chrome?.runtime?.getPlatformInfo) {
      const info = await chrome.runtime.getPlatformInfo();
      return info?.os === "android";
    }
  } catch {
    // Ignore
  }
  return false;
}

function isRuleActive(rule, currentTimeMs) {
  if (!rule || typeof rule.hostPattern !== "string" || !rule.action) return false;
  if (typeof rule.expiresAtEpochMs === "number" && currentTimeMs >= rule.expiresAtEpochMs) {
    return false;
  }
  return true;
}

function sanitizeConcreteHost(raw) {
  const host = normalizeHost(String(raw || "").replace(/^https?:\/\//, "").replace(/^www\./, "").split("/")[0].split(":")[0]);
  if (!host || host === "*" || host.includes("*") || !host.includes(".") || host.includes(" ")) {
    return "";
  }
  return host;
}

function sanitizeSelector(raw) {
  const res = validateCssSelector(raw);
  return res.valid ? res.selector : "";
}

// ── Storage Loaders ──────────────────────────────────────────────────────────

function normalizeManagedPolicy(items, managedSource) {
  return {
    schemaVersion: Number(items.schemaVersion) || 1,
    managed: true,
    managedSource: managedSource || "enterprise",
    blockPageStyle:
      items.blockPageStyle === "simple" || items.blockPageStyle === "blank"
        ? items.blockPageStyle
        : "standard",
    distractionPresets: Array.isArray(items.distractionPresets)
      ? items.distractionPresets
      : [],
    mediaRules: Array.isArray(items.mediaRules)
      ? items.mediaRules
          // Never accept wildcard "*" all-sites media blocks
          .filter((r) => r && normalizeHost(r.hostPattern) !== "*")
          .map((r) => ({ ...r, source: "managed" }))
      : [],
    fleeKeywords: Array.isArray(items.fleeKeywords) ? items.fleeKeywords : [],
    ignoredKeywords: Array.isArray(items.ignoredKeywords) ? items.ignoredKeywords : [],
    allowedDomains: Array.isArray(items.allowedDomains) ? items.allowedDomains : [],
    allowedUrlPatterns: normalizeStringList(items.allowedUrlPatterns, 500, (v) => v.replace(/^https?:\/\//, "").replace(/^www\./, "")),
    keywordScannedDomains: normalizeStringList(items.keywordScannedDomains, 500, (v) => normalizeHost(v)),
    keywordScannedUrlPatterns: normalizeStringList(items.keywordScannedUrlPatterns, 500, (v) => v.replace(/^https?:\/\//, "").replace(/^www\./, "")),
    cascadeBlockedSites: normalizeStringList(items.cascadeBlockedSites, 2000, (v) => {
      const h = normalizeHost(v);
      return h && h !== "*" ? h : "";
    }),
    fleeAdultDomains: normalizeStringList(items.fleeAdultDomains, 4000, (v) => normalizeHost(v)),
    blockedDomains: Array.isArray(items.blockedDomains) ? items.blockedDomains : [],
    blockedUrlPatterns: Array.isArray(items.blockedUrlPatterns) ? items.blockedUrlPatterns : [],
    safeSearch: Boolean(items.safeSearch),
    youtubeRestrictedMode:
      items.youtubeRestrictedMode === "strict" || items.youtubeRestrictedMode === "moderate"
        ? items.youtubeRestrictedMode
        : "off",
    visualShield:
      items.visualShield && typeof items.visualShield === "object"
        ? {
            enabled: Boolean(items.visualShield.enabled),
            mode: items.visualShield.mode === "strict" ? "strict" : "blur",
            sensitivity: items.visualShield.sensitivity === "strict" ? "strict" : "standard",
            trustedDomains: Array.isArray(items.visualShield.trustedDomains)
              ? items.visualShield.trustedDomains
              : []
          }
        : { enabled: false, mode: "blur", sensitivity: "standard", trustedDomains: [] },
    mixedSiteNsfw:
      items.mixedSiteNsfw && typeof items.mixedSiteNsfw === "object"
        ? {
            enabled: typeof items.mixedSiteNsfw.enabled === "boolean" ? items.mixedSiteNsfw.enabled : true,
            reddit: typeof items.mixedSiteNsfw.reddit === "boolean" ? items.mixedSiteNsfw.reddit : null,
            x: typeof items.mixedSiteNsfw.x === "boolean" ? items.mixedSiteNsfw.x : null,
            bluesky: typeof items.mixedSiteNsfw.bluesky === "boolean" ? items.mixedSiteNsfw.bluesky : null,
            pixiv: typeof items.mixedSiteNsfw.pixiv === "boolean" ? items.mixedSiteNsfw.pixiv : null,
            deviantart: typeof items.mixedSiteNsfw.deviantart === "boolean" ? items.mixedSiteNsfw.deviantart : null,
            tumblr: typeof items.mixedSiteNsfw.tumblr === "boolean" ? items.mixedSiteNsfw.tumblr : null,
            twitch: typeof items.mixedSiteNsfw.twitch === "boolean" ? items.mixedSiteNsfw.twitch : null,
            browserAiEnabled:
              typeof items.mixedSiteNsfw.browserAiEnabled === "boolean"
                ? items.mixedSiteNsfw.browserAiEnabled
                : null,
            contextBrainEnabled:
              typeof items.mixedSiteNsfw.contextBrainEnabled === "boolean"
                ? items.mixedSiteNsfw.contextBrainEnabled
                : null,
            strictTopics: normalizeBrainList(items.mixedSiteNsfw.strictTopics, { maxItems: 30, maxLen: 80 }),
            allowedContextNotes: normalizeBrainList(items.mixedSiteNsfw.allowedContextNotes, { maxItems: 20, maxLen: 100 })
          }
        : null,
    telegramGuard:
      items.telegramGuard && typeof items.telegramGuard === "object"
        ? {
            enabled: typeof items.telegramGuard.enabled === "boolean" ? items.telegramGuard.enabled : null,
            lockContentFilter:
              typeof items.telegramGuard.lockContentFilter === "boolean"
                ? items.telegramGuard.lockContentFilter
                : null,
            hideGlobalSearch:
              typeof items.telegramGuard.hideGlobalSearch === "boolean"
                ? items.telegramGuard.hideGlobalSearch
                : null,
            blockUnofficialViewers:
              typeof items.telegramGuard.blockUnofficialViewers === "boolean"
                ? items.telegramGuard.blockUnofficialViewers
                : null,
            blockForwardedMedia:
              typeof items.telegramGuard.blockForwardedMedia === "boolean"
                ? items.telegramGuard.blockForwardedMedia
                : null,
            blockVideoPlayback:
              typeof items.telegramGuard.blockVideoPlayback === "boolean"
                ? items.telegramGuard.blockVideoPlayback
                : null,
            blockUnapprovedMiniApps:
              typeof items.telegramGuard.blockUnapprovedMiniApps === "boolean"
                ? items.telegramGuard.blockUnapprovedMiniApps
                : null,
            allowlistEnabled:
              typeof items.telegramGuard.allowlistEnabled === "boolean"
                ? items.telegramGuard.allowlistEnabled
                : null,
            allowedChats: normalizeAllowedChatsList(items.telegramGuard.allowedChats)
          }
        : null,
    scopedRules: Array.isArray(items.scopedRules)
      ? items.scopedRules.map((r) => ({ ...r, source: "managed" }))
      : [],
    requireIncognitoNotice: Boolean(items.requireIncognitoNotice),
    commitmentNote: typeof items.commitmentNote === "string" ? items.commitmentNote : ""
  };
}

async function readEnterpriseManagedStorage() {
  return new Promise((resolve) => {
    let settled = false;
    let timerId = null;
    const done = (val) => {
      if (settled) return;
      settled = true;
      if (timerId !== null && typeof clearTimeout === "function") {
        clearTimeout(timerId);
      }
      resolve(val);
    };
    if (typeof setTimeout === "function") {
      timerId = setTimeout(() => done(null), 2000);
    }
    try {
      chrome.storage.managed.get(null, (items) => {
        if (chrome.runtime.lastError || !items || Object.keys(items).length === 0) {
          done(null);
          return;
        }
        done(items);
      });
    } catch {
      done(null);
    }
  });
}

async function loadManagedPolicy() {
  const enterpriseItems = await readEnterpriseManagedStorage();
  if (enterpriseItems && Object.keys(enterpriseItems).length > 0) {
    return normalizeManagedPolicy(enterpriseItems, "enterprise");
  }
  try {
    const cachedWrap = await chrome.storage.local.get(STORAGE_KEY_NATIVE_POLICY);
    const cached = cachedWrap && cachedWrap[STORAGE_KEY_NATIVE_POLICY];
    if (cached && typeof cached === "object" && Object.keys(cached).length > 0) {
      return normalizeManagedPolicy(cached, "native");
    }
  } catch {
    // Ignore local fallback read error
  }
  return { ...DEFAULT_POLICY, managed: false };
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
    const cascadeBlockedSites = Array.isArray(raw.cascadeBlockedSites)
      ? Array.from(new Set(raw.cascadeBlockedSites.map(sanitizeConcreteHost).filter((h) => h && h !== "*"))).sort()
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
                source: "local"
              };
            }
            if (BLOCKING_MEDIA_ACTIONS.has(r.action)) {
              const entry = {
                id: typeof r.id === "string" && r.id ? r.id : `local-media-${host}-${r.action}`,
                hostPattern: host,
                action: r.action,
                cssSelectors: [],
                source: "local"
              };
              if (typeof r.expiresAtEpochMs === "number" && Number.isFinite(r.expiresAtEpochMs)) {
                entry.expiresAtEpochMs = r.expiresAtEpochMs;
              }
              return entry;
            }
            return null;
          })
          .filter(Boolean)
      : [];
    const blockedKeywords = Array.isArray(raw.blockedKeywords)
      ? Array.from(new Set(raw.blockedKeywords.map((k) => String(k || "").trim().toLowerCase()).filter((k) => k.length >= 2))).sort()
      : [];
    const ignoredKeywords = Array.isArray(raw.ignoredKeywords)
      ? Array.from(new Set(raw.ignoredKeywords.map((k) => String(k || "").trim().toLowerCase()).filter(Boolean))).sort()
      : [];
    const testRules = Array.isArray(raw.testRules)
      ? raw.testRules
          .filter((r) => r && typeof r === "object" && typeof r.id === "string" && typeof r.expiresAtEpochMs === "number")
          .map((r) => {
            const host = sanitizeConcreteHost(r.host);
            if (!host) return null;
            const kind = r.kind === "subpath" || r.kind === "media" || r.kind === "keyword" ? r.kind : "block-site";
            const mediaAction = BLOCKING_MEDIA_ACTIONS.has(r.mediaAction) ? r.mediaAction : "blockMedia";
            const pattern = typeof r.pattern === "string" ? r.pattern.trim() : host;
            const keyword = kind === "keyword" ? String(r.keyword || "").trim().toLowerCase() : "";
            if (kind === "keyword" && keyword.length < 2) return null;
            return {
              id: r.id,
              kind,
              host,
              pattern,
              mediaAction,
              ...(kind === "keyword" ? { keyword } : {}),
              ...(kind === "block-site" ? { cascade: r.cascade !== false } : {}),
              expiresAtEpochMs: r.expiresAtEpochMs
            };
          })
          .filter(Boolean)
      : [];
    return { blockedHosts, cascadeBlockedSites, mediaRules, blockedKeywords, ignoredKeywords, testRules };
  } catch {
    return { ...DEFAULT_LOCAL_RULES };
  }
}

async function saveLocalRules(rules) {
  cachedMergedPolicy = null;
  await chrome.storage.local.set({ [STORAGE_KEY_LOCAL_RULES]: rules });
}

async function loadGuardState() {
  try {
    const data = await chrome.storage.local.get(STORAGE_KEY_GUARD_STATE);
    const raw = data && data[STORAGE_KEY_GUARD_STATE];
    if (raw && raw.schemaVersion === 1 && Array.isArray(raw.pendingChanges)) {
      return raw;
    }
  } catch {
    // Ignore
  }
  const fresh = createDefaultGuardState(nowMs());
  await saveGuardState(fresh);
  return fresh;
}

async function saveGuardState(state) {
  cachedMergedPolicy = null;
  await chrome.storage.local.set({ [STORAGE_KEY_GUARD_STATE]: state });
}

const YT_RESTRICT_RANK = { off: 0, moderate: 1, strict: 2 };

/** Trim, lowercase, map, drop empties, dedupe and cap a managed string list. */
function normalizeStringList(value, cap, mapFn = (v) => v) {
  if (!Array.isArray(value)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of value) {
    const v = mapFn(String(raw || "").trim().toLowerCase());
    if (!v || seen.has(v)) continue;
    seen.add(v);
    out.push(v);
    if (out.length >= cap) break;
  }
  return out;
}

/** True when `rawUrl` falls under a managed allowed sub-path exception (`host/path`, optional trailing `*`). */
function urlMatchesAllowedPatterns(rawUrl, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) return false;
  const target = parseHttpUrl(rawUrl || "");
  if (!target) return false;
  const host = String(target.host || "").replace(/^www\./, "");
  const path = String(target.pathname || "/").toLowerCase();
  for (const raw of patterns) {
    let pat = String(raw || "").trim().toLowerCase();
    const wildcard = pat.endsWith("*");
    pat = pat.replace(/\*+$/, "").replace(/\/+$/, "");
    const slash = pat.indexOf("/");
    if (slash <= 0) continue;
    const ph = pat.slice(0, slash);
    const pp = pat.slice(slash);
    if (!(host === ph || host.endsWith(`.${ph}`))) continue;
    if (path === pp || path.startsWith(`${pp}/`) || (wildcard && path.startsWith(pp))) return true;
  }
  return false;
}

/** `policy.allowedDomains`, plus the page host when the URL sits under an allowed sub-path exception. */
function allowedDomainsForUrl(policy, rawUrl) {
  const base = policy.allowedDomains || [];
  if (!urlMatchesAllowedPatterns(rawUrl, policy.allowedUrlPatterns)) return base;
  const parsed = parseHttpUrl(rawUrl || "");
  return parsed ? [...base, parsed.host] : base;
}

/**
 * Domains considered exempt from keyword scanning, Context Brain, and Visual Shield for `rawUrl`.
 * Excludes unblocked (`scanKeywords: true`) sites listed in `keywordScannedDomains` / `keywordScannedUrlPatterns`
 * so "Unblock Site" overrides domain blocking without silently disabling content filters.
 */
function keywordExemptDomainsForUrl(policy, rawUrl) {
  const parsed = parseHttpUrl(rawUrl || "");
  const host = parsed ? parsed.host : "";
  const scannedHosts = Array.isArray(policy.keywordScannedDomains) ? policy.keywordScannedDomains : [];
  const scannedPatterns = Array.isArray(policy.keywordScannedUrlPatterns) ? policy.keywordScannedUrlPatterns : [];
  if (host && scannedHosts.some((d) => {
    const nd = normalizeHost(d);
    return nd && (host === nd || host.endsWith(`.${nd}`));
  })) {
    return (policy.allowedDomains || []).filter((d) => {
      const nd = normalizeHost(d);
      return nd && !(host === nd || host.endsWith(`.${nd}`));
    });
  }
  if (rawUrl && scannedPatterns.length > 0 && urlMatchesAllowedPatterns(rawUrl, scannedPatterns)) {
    return (policy.allowedDomains || []).filter((d) => {
      const nd = normalizeHost(d);
      return nd && !(host === nd || host.endsWith(`.${nd}`));
    });
  }
  return allowedDomainsForUrl(policy, rawUrl);
}

function mergeAllPolicies(managed, local, guardState) {
  const currentTime = nowMs();
  const activeTestRules = (Array.isArray(local.testRules) ? local.testRules : []).filter(
    (t) => t && typeof t.expiresAtEpochMs === "number" && t.expiresAtEpochMs > currentTime
  );
  const testBlockedHosts = activeTestRules.filter((t) => t.kind === "block-site").map((t) => t.host);
  const testCascadeHosts = activeTestRules
    .filter((t) => t.kind === "block-site" && t.cascade !== false)
    .map((t) => t.host);
  const testUrlPatterns = activeTestRules
    .filter((t) => t.kind === "subpath" && t.pattern)
    .map((t) => t.pattern);
  const testKeywords = activeTestRules
    .filter((t) => t.kind === "keyword" && t.keyword)
    .map((t) => t.keyword);
  const testMediaRules = activeTestRules
    .filter((t) => t.kind === "media" && BLOCKING_MEDIA_ACTIONS.has(t.mediaAction))
    .map((t) => ({
      id: `test-${t.id}`,
      hostPattern: t.host,
      action: t.mediaAction,
      cssSelectors: [],
      source: "test",
      expiresAtEpochMs: t.expiresAtEpochMs
    }));

  const managedMedia = (managed.mediaRules || []).map((r) => ({ ...r, source: "managed" }));
  const localMedia = (local.mediaRules || []).map((r) => ({ ...r, source: "local" }));
  const blockedHosts = Array.from(
    new Set([...(Array.isArray(local.blockedHosts) ? local.blockedHosts : []), ...testBlockedHosts])
  );
  const mergedUrlPatterns = Array.from(
    new Set([...(Array.isArray(managed.blockedUrlPatterns) ? managed.blockedUrlPatterns : []), ...testUrlPatterns])
  );

  const presets = Array.from(
    new Set([...(managed.distractionPresets || []), ...(guardState?.standalonePresets || [])])
  );
  const safeSearch = Boolean(managed.safeSearch) || Boolean(guardState?.safeSearch);
  const mYt = managed.youtubeRestrictedMode || "off";
  const gYt = guardState?.youtubeRestrictedMode || "off";
  const youtubeRestrictedMode =
    (YT_RESTRICT_RANK[mYt] ?? 0) >= (YT_RESTRICT_RANK[gYt] ?? 0) ? mYt : gYt;

  const scopedRules = [
    ...(managed.scopedRules || []),
    ...(guardState?.scopedRules || [])
  ];

  const mVis = managed.visualShield || { enabled: false, mode: "blur", sensitivity: "standard", trustedDomains: [] };
  const gVis = guardState?.visualShield || { enabled: false, mode: "blur", sensitivity: "standard", trustedDomains: [] };
  const visEnabled = Boolean(mVis.enabled) || Boolean(gVis.enabled);
  const visMode = (mVis.enabled && mVis.mode === "strict") || (gVis.enabled && gVis.mode === "strict")
    ? "strict"
    : "blur";
  const visSensitivity = (mVis.enabled && mVis.sensitivity === "strict") || (gVis.enabled && gVis.sensitivity === "strict")
    ? "strict"
    : "standard";
  const visTrusted = Array.from(new Set([...(mVis.trustedDomains || []), ...(gVis.trustedDomains || [])]));

  const mNsfw = managed.managed && managed.mixedSiteNsfw ? managed.mixedSiteNsfw : null;
  const gNsfw = guardState?.mixedSiteNsfw || {};
  const boolStrictOrLocal = (mVal, gVal, fallback) => {
    if (mVal === true || gVal === true) return true;
    if (mVal === false) return false;
    if (typeof gVal === "boolean") return gVal;
    return fallback;
  };
  const mixedSiteNsfw = {
    ...DEFAULT_MIXED_SITE_NSFW,
    ...gNsfw,
    enabled: mNsfw ? boolStrictOrLocal(mNsfw.enabled, gNsfw.enabled, true) : (typeof gNsfw.enabled === "boolean" ? gNsfw.enabled : true),
    reddit: mNsfw && typeof mNsfw.reddit === "boolean" ? boolStrictOrLocal(mNsfw.reddit, gNsfw.reddit, true) : (gNsfw.reddit ?? DEFAULT_MIXED_SITE_NSFW.reddit),
    x: mNsfw && typeof mNsfw.x === "boolean" ? boolStrictOrLocal(mNsfw.x, gNsfw.x, true) : (gNsfw.x ?? DEFAULT_MIXED_SITE_NSFW.x),
    bluesky: mNsfw && typeof mNsfw.bluesky === "boolean" ? boolStrictOrLocal(mNsfw.bluesky, gNsfw.bluesky, true) : (gNsfw.bluesky ?? DEFAULT_MIXED_SITE_NSFW.bluesky),
    pixiv: mNsfw && typeof mNsfw.pixiv === "boolean" ? boolStrictOrLocal(mNsfw.pixiv, gNsfw.pixiv, true) : (gNsfw.pixiv ?? DEFAULT_MIXED_SITE_NSFW.pixiv),
    deviantart: mNsfw && typeof mNsfw.deviantart === "boolean" ? boolStrictOrLocal(mNsfw.deviantart, gNsfw.deviantart, true) : (gNsfw.deviantart ?? DEFAULT_MIXED_SITE_NSFW.deviantart),
    tumblr: mNsfw && typeof mNsfw.tumblr === "boolean" ? boolStrictOrLocal(mNsfw.tumblr, gNsfw.tumblr, true) : (gNsfw.tumblr ?? DEFAULT_MIXED_SITE_NSFW.tumblr),
    twitch: mNsfw && typeof mNsfw.twitch === "boolean" ? boolStrictOrLocal(mNsfw.twitch, gNsfw.twitch, true) : (gNsfw.twitch ?? DEFAULT_MIXED_SITE_NSFW.twitch),
    browserAiEnabled:
      mNsfw && typeof mNsfw.browserAiEnabled === "boolean"
        ? mNsfw.browserAiEnabled
        : (typeof gNsfw.browserAiEnabled === "boolean" ? gNsfw.browserAiEnabled : Boolean(DEFAULT_MIXED_SITE_NSFW.browserAiEnabled)),
    contextBrainEnabled:
      mNsfw && typeof mNsfw.contextBrainEnabled === "boolean"
        ? mNsfw.contextBrainEnabled
        : (typeof gNsfw.contextBrainEnabled === "boolean" ? gNsfw.contextBrainEnabled : true),
    strictTopics: normalizeBrainList(
      [...(mNsfw?.strictTopics || []), ...(gNsfw.strictTopics || [])],
      { maxItems: 30, maxLen: 80 }
    ),
    allowedContextNotes: normalizeBrainList(
      [...(mNsfw?.allowedContextNotes || []), ...(gNsfw.allowedContextNotes || [])],
      { maxItems: 20, maxLen: 100 }
    )
  };
  const mTg = managed.managed && managed.telegramGuard ? managed.telegramGuard : null;
  const gTg = guardState?.telegramGuard || {};
  const telegramGuard = {
    ...DEFAULT_TELEGRAM_GUARD,
    ...gTg,
    enabled: mTg && typeof mTg.enabled === "boolean" ? boolStrictOrLocal(mTg.enabled, gTg.enabled, true) : (gTg.enabled ?? DEFAULT_TELEGRAM_GUARD.enabled),
    lockContentFilter: mTg && typeof mTg.lockContentFilter === "boolean" ? boolStrictOrLocal(mTg.lockContentFilter, gTg.lockContentFilter, true) : (gTg.lockContentFilter ?? DEFAULT_TELEGRAM_GUARD.lockContentFilter),
    hideGlobalSearch: mTg && typeof mTg.hideGlobalSearch === "boolean" ? boolStrictOrLocal(mTg.hideGlobalSearch, gTg.hideGlobalSearch, true) : (gTg.hideGlobalSearch ?? DEFAULT_TELEGRAM_GUARD.hideGlobalSearch),
    blockUnofficialViewers: mTg && typeof mTg.blockUnofficialViewers === "boolean" ? boolStrictOrLocal(mTg.blockUnofficialViewers, gTg.blockUnofficialViewers, true) : (gTg.blockUnofficialViewers ?? DEFAULT_TELEGRAM_GUARD.blockUnofficialViewers),
    blockForwardedMedia: mTg && typeof mTg.blockForwardedMedia === "boolean" ? boolStrictOrLocal(mTg.blockForwardedMedia, gTg.blockForwardedMedia, true) : (gTg.blockForwardedMedia ?? DEFAULT_TELEGRAM_GUARD.blockForwardedMedia),
    blockVideoPlayback: mTg && typeof mTg.blockVideoPlayback === "boolean" ? boolStrictOrLocal(mTg.blockVideoPlayback, gTg.blockVideoPlayback, true) : (gTg.blockVideoPlayback ?? DEFAULT_TELEGRAM_GUARD.blockVideoPlayback),
    blockUnapprovedMiniApps: mTg && typeof mTg.blockUnapprovedMiniApps === "boolean" ? boolStrictOrLocal(mTg.blockUnapprovedMiniApps, gTg.blockUnapprovedMiniApps, true) : (gTg.blockUnapprovedMiniApps ?? DEFAULT_TELEGRAM_GUARD.blockUnapprovedMiniApps),
    allowlistEnabled: mTg && typeof mTg.allowlistEnabled === "boolean" ? boolStrictOrLocal(mTg.allowlistEnabled, gTg.allowlistEnabled, false) : (gTg.allowlistEnabled ?? DEFAULT_TELEGRAM_GUARD.allowlistEnabled),
    allowedChats: normalizeAllowedChatsList(
      mTg && Array.isArray(mTg.allowedChats) && mTg.allowedChats.length > 0
        ? [...mTg.allowedChats, ...(gTg.allowedChats || [])]
        : gTg.allowedChats
    )
  };

  const mergedFleeKeywords = Array.from(
    new Set([...(managed.fleeKeywords || []), ...(local.blockedKeywords || []), ...testKeywords])
  );
  const hardSet = new Set(mergedFleeKeywords);
  const mergedSoftKeywords = Array.from(
    new Set((Array.isArray(managed.softKeywords) ? managed.softKeywords : []).filter((k) => k && !hardSet.has(k)))
  );
  const mergedIgnoredKeywords = Array.from(
    new Set([...(managed.ignoredKeywords || []), ...(local.ignoredKeywords || [])])
  );

  const allowedHostSet = new Set((managed.allowedDomains || []).map((d) => normalizeHost(d)).filter(Boolean));
  const mergedCascadeSites = Array.from(
    new Set([
      ...(Array.isArray(managed.cascadeBlockedSites) ? managed.cascadeBlockedSites : []),
      ...(Array.isArray(local.cascadeBlockedSites) ? local.cascadeBlockedSites : []),
      ...testCascadeHosts
    ].map((d) => normalizeHost(d)).filter((d) => d && d !== "*" && !allowedHostSet.has(d)))
  ).sort();
  const mergedFleeAdultDomains = Array.from(
    new Set([
      ...mergedCascadeSites,
      ...(Array.isArray(managed.fleeAdultDomains) ? managed.fleeAdultDomains : [])
    ].map((d) => normalizeHost(d)).filter((d) => d && d !== "*" && !allowedHostSet.has(d)))
  );

  return {
    ...managed,
    cascadeBlockedSites: mergedCascadeSites,
    fleeAdultDomains: mergedFleeAdultDomains,
    distractionPresets: presets,
    mediaRules: [...managedMedia, ...localMedia, ...testMediaRules],
    fleeKeywords: mergedFleeKeywords,
    softKeywords: mergedSoftKeywords,
    ignoredKeywords: mergedIgnoredKeywords,
    localBlockedHosts: blockedHosts,
    blockedUrlPatterns: mergedUrlPatterns,
    safeSearch,
    youtubeRestrictedMode,
    scopedRules,
    visualShield: {
      enabled: visEnabled,
      mode: visMode,
      sensitivity: visSensitivity,
      trustedDomains: visTrusted,
      ready: Boolean(visualReadyCache.ready)
    },
    mixedSiteNsfw,
    telegramGuard
  };
}

// 24h LRU cache for Reddit subreddit NSFW metadata (/r/<sub>/about.json)
const REDDIT_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const REDDIT_CACHE_MAX = 500;
const redditSubredditCache = new Map();

async function checkRedditSubredditNsfw(rawSub) {
  const sub = String(rawSub || "").trim().toLowerCase().replace(/^\/?r\//, "").replace(/[^a-z0-9_]/g, "");
  if (!sub || sub.length < 2) return { subreddit: sub, over18: false, cached: true };
  const now = nowMs();
  const hit = redditSubredditCache.get(sub);
  if (hit && now - hit.at < REDDIT_CACHE_TTL_MS) {
    redditSubredditCache.delete(sub);
    redditSubredditCache.set(sub, hit);
    return { subreddit: sub, over18: hit.over18, cached: true };
  }
  try {
    const resp = await fetch(`https://www.reddit.com/r/${encodeURIComponent(sub)}/about.json`, {
      credentials: "omit",
      headers: { Accept: "application/json" }
    });
    if (!resp.ok) {
      let over18 = false;
      if (resp.status === 403) {
        const body = await resp.json().catch(() => null);
        over18 = Boolean(body?.reason === "quarantined" || body?.data?.over18 === true);
      }
      return { subreddit: sub, over18, status: resp.status, cached: false };
    }
    const json = await resp.json();
    const over18 = Boolean(json?.data?.over18 || json?.data?.subreddit_type === "archived_nsfw");
    redditSubredditCache.set(sub, { over18, at: now });
    while (redditSubredditCache.size > REDDIT_CACHE_MAX) {
      redditSubredditCache.delete(redditSubredditCache.keys().next().value);
    }
    return { subreddit: sub, over18, cached: false };
  } catch {
    return { subreddit: sub, over18: false, error: "fetch_failed", cached: false };
  }
}

const STORAGE_KEY_SESSION_RISK = "cg_session_risk_mem";
const STORAGE_KEY_SPEED_BUMP_ALLOWS = "cg_speed_bump_allows";
let memSessionRiskEvents = [];
let memSpeedBumpAllows = [];

async function loadSessionRiskEvents() {
  if (chrome.storage?.session) {
    try {
      const wrap = await chrome.storage.session.get(STORAGE_KEY_SESSION_RISK);
      const raw = wrap?.[STORAGE_KEY_SESSION_RISK];
      if (Array.isArray(raw)) memSessionRiskEvents = raw;
    } catch {
      // Keep RAM fallback
    }
  }
  memSessionRiskEvents = pruneRiskEvents(memSessionRiskEvents, nowMs());
  return memSessionRiskEvents;
}

async function appendSessionRisk(kind) {
  const current = await loadSessionRiskEvents();
  memSessionRiskEvents = recordRiskEvent(current, kind, nowMs());
  if (chrome.storage?.session) {
    try {
      await chrome.storage.session.set({ [STORAGE_KEY_SESSION_RISK]: memSessionRiskEvents });
    } catch {
      // Keep RAM fallback only — NEVER write risk history to storage.local
    }
  }
  return memSessionRiskEvents;
}

async function loadSpeedBumpAllows() {
  if (chrome.storage?.session) {
    try {
      const wrap = await chrome.storage.session.get(STORAGE_KEY_SPEED_BUMP_ALLOWS);
      const raw = wrap?.[STORAGE_KEY_SPEED_BUMP_ALLOWS];
      if (Array.isArray(raw)) memSpeedBumpAllows = raw;
    } catch {
      // Keep RAM fallback
    }
  }
  const now = nowMs();
  memSpeedBumpAllows = memSpeedBumpAllows.filter((a) => a && a.expiresAt > now);
  return memSpeedBumpAllows;
}

async function saveSpeedBumpAllows(next) {
  memSpeedBumpAllows = next;
  if (chrome.storage?.session) {
    try {
      await chrome.storage.session.set({ [STORAGE_KEY_SPEED_BUMP_ALLOWS]: next });
    } catch {
      // Keep RAM fallback only
    }
  }
}

function getBlockedRedirectURL(style, reason, targetURL, blockId, mode) {
  const base = chrome.runtime.getURL("blocked.html");
  const params = new URLSearchParams();
  params.set("style", mode === "borderline" ? "standard" : (style || "standard"));
  if (mode === "borderline") params.set("mode", "borderline");
  if (blockId) {
    params.set("id", blockId);
  } else {
    if (reason) params.set("reason", reason);
    if (targetURL) params.set("url", targetURL);
  }
  return `${base}?${params.toString()}`;
}

async function saveBlockDetail(blockId, detail) {
  try {
    const store = chrome.storage.session || chrome.storage.local;
    const wrap = await store.get(STORAGE_KEY_BLOCK_DETAILS);
    const map = wrap && wrap[STORAGE_KEY_BLOCK_DETAILS] && typeof wrap[STORAGE_KEY_BLOCK_DETAILS] === "object"
      ? { ...wrap[STORAGE_KEY_BLOCK_DETAILS] }
      : {};
    map[blockId] = { ...detail, ts: nowMs() };
    const entries = Object.entries(map).sort((a, b) => (b[1]?.ts || 0) - (a[1]?.ts || 0)).slice(0, MAX_BLOCK_DETAILS);
    await store.set({ [STORAGE_KEY_BLOCK_DETAILS]: Object.fromEntries(entries) });
  } catch {
    // Ignore transient session storage errors
  }
}

function scheduleAlarms(guardState, policy, currentTimeMs) {
  isMobileEnvironment().then((mobile) => {
    chrome.alarms.create(WATCHDOG_ALARM_NAME, { periodInMinutes: mobile ? 5 : 1 });
  });

  chrome.alarms.clear(EXPIRY_ALARM_NAME, () => {
    let soonestMs = computeNextTransition(guardState, policy.mediaRules || [], currentTimeMs);
    for (const r of policy.mediaRules || []) {
      if (typeof r?.expiresAtEpochMs === "number" && r.expiresAtEpochMs > currentTimeMs) {
        if (soonestMs === null || r.expiresAtEpochMs < soonestMs) soonestMs = r.expiresAtEpochMs;
      }
    }
    if (soonestMs !== null) {
      chrome.alarms.create(EXPIRY_ALARM_NAME, {
        when: Math.max(currentTimeMs + 1000, soonestMs + 250)
      });
    }
  });
}

async function appendVerdict(entry) {
  try {
    const store = chrome.storage.session || chrome.storage.local;
    const data = await store.get(STORAGE_KEY_VERDICTS);
    const list = Array.isArray(data[STORAGE_KEY_VERDICTS]) ? data[STORAGE_KEY_VERDICTS] : [];
    const row = {
      timestamp: nowMs(),
      tabId: typeof entry.tabId === "number" ? entry.tabId : -1,
      action: entry.action || "blocked",
      reason: entry.reason || "Rule match",
      url: entry.url || "",
      resourceType: entry.resourceType || "page"
    };
    if (entry.layer) row.layer = String(entry.layer);
    if (entry.matched) row.matched = String(entry.matched);
    if (typeof entry.mlProbability === "number" && Number.isFinite(entry.mlProbability)) {
      row.mlProbability = entry.mlProbability;
    }
    if (typeof entry.brainScore === "number" && Number.isFinite(entry.brainScore)) {
      row.brainScore = entry.brainScore;
    }
    if (typeof entry.tier === "number") row.tier = entry.tier;
    if (Array.isArray(entry.signals) && entry.signals.length > 0) {
      row.signals = entry.signals.slice(0, 6).map(String);
    }
    list.unshift(row);
    if (list.length > MAX_VERDICTS) list.length = MAX_VERDICTS;
    await store.set({ [STORAGE_KEY_VERDICTS]: list });
  } catch {
    // Ignore transient session storage errors
  }
}

async function broadcastPolicyToOpenTabs(effectivePolicy, currentTimeMs) {
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (!tab || typeof tab.id !== "number") continue;
      if (!tab.url || (!tab.url.startsWith("http://") && !tab.url.startsWith("https://"))) continue;
      chrome.tabs.sendMessage(
        tab.id,
        { type: "cg_policy_updated", policy: effectivePolicy, nowMs: currentTimeMs },
        () => {
          void chrome.runtime.lastError;
        }
      );
    }
  } catch {
    // Ignore tab query errors
  }
}

async function syncPolicyAndRules() {
  const currentTimeMs = nowMs();
  const [managed, rawLocal, rawGuard] = await Promise.all([
    loadManagedPolicy(),
    loadLocalRules(),
    loadGuardState()
  ]);

  // Reconcile standalone cooldown queue & backward clock-jump guard
  const rec = reconcileCooldownQueue(rawGuard, currentTimeMs);
  const guardState = rec.state;
  if (rec.changed) {
    await saveGuardState(guardState);
  }

  // Prune expired timed local media rules & temporary test rules
  const prunedMedia = (rawLocal.mediaRules || []).filter((r) => isRuleActive(r, currentTimeMs));
  const prunedTestRules = (rawLocal.testRules || []).filter((r) => r && r.expiresAtEpochMs > currentTimeMs);
  const localChanged =
    prunedMedia.length !== (rawLocal.mediaRules || []).length ||
    prunedTestRules.length !== (rawLocal.testRules || []).length;
  const local = localChanged
    ? { ...rawLocal, mediaRules: prunedMedia, testRules: prunedTestRules }
    : rawLocal;
  if (localChanged) {
    isApplyingLocalRule = true;
    try {
      await saveLocalRules(local);
    } finally {
      isApplyingLocalRule = false;
    }
  }

  const policy = mergeAllPolicies(managed, local, guardState);
  if (policy.visualShield?.enabled) {
    await refreshVisualReadiness();
    policy.visualShield.ready = Boolean(visualReadyCache.ready);
  }
  cachedMergedPolicy = policy;
  const maxDynamicRules = getMaxDynamicRules();
  const supportsResponseHeaders = detectResponseHeadersSupport();

  let compiled = compileCoreVetoDnrRules(policy, {
    nowMs: currentTimeMs,
    maxDynamicRules,
    supportsResponseHeaders,
    blockedPagePath: "/blocked.html"
  });

  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const diff = computeDnrDiff(existing, compiled.rules);
  if (diff.removeRuleIds.length > 0 || diff.addRules.length > 0) {
    try {
      await chrome.declarativeNetRequest.updateDynamicRules(diff);
    } catch (err) {
      if (supportsResponseHeaders) {
        supportsResponseHeadersCache = false;
        compiled = compileCoreVetoDnrRules(policy, {
          nowMs: currentTimeMs,
          maxDynamicRules,
          supportsResponseHeaders: false,
          blockedPagePath: "/blocked.html"
        });
        const retryDiff = computeDnrDiff(existing, compiled.rules);
        await chrome.declarativeNetRequest.updateDynamicRules(retryDiff);
      } else {
        console.warn("[CoreVeto] DNR update failed:", err);
      }
    }
  }

  lastDnrRuleCount = compiled.rules.length;
  cachedPolicyDigest = guardState.digestSha256 || "";
  cachedRevision = guardState.revision || 0;

  scheduleAlarms(guardState, policy, currentTimeMs);

  const incognitoAllowed = await new Promise((resolve) => {
    try {
      chrome.extension.isAllowedIncognitoAccess((allowed) => resolve(Boolean(allowed)));
    } catch {
      resolve(false);
    }
  });

  const activeMediaCount = (policy.mediaRules || []).filter((r) => isRuleActive(r, currentTimeMs)).length;
  const effectiveDelaySec = getEffectiveDelaySec(
    { defaultDelaySec: guardState.defaultDelaySec || 0, rules: guardState.scopedRules || [] },
    currentTimeMs
  );

  const store = chrome.storage.session || chrome.storage.local;
  const meta = {
    managed: managed.managed,
    managedSource: managed.managed ? (managed.managedSource || "enterprise") : "standalone",
    blockPageStyle: policy.blockPageStyle,
    distractionPresetCount: policy.distractionPresets.length,
    activeMediaRuleCount: activeMediaCount,
    blockedSiteCount: (policy.blockedDomains || []).length + (policy.localBlockedHosts || []).length,
    blockedKeywordCount: (policy.fleeKeywords || []).length,
    managedBlockedDomainCount: (policy.blockedDomains || []).length,
    localBlockedHostCount: local.blockedHosts.length,
    localMediaRuleCount: local.mediaRules.length,
    localBlockedKeywordCount: (local.blockedKeywords || []).length,
    fleeKeywordCount: policy.fleeKeywords.length,
    dnrRuleCount: compiled.rules.length,
    maxDynamicRules,
    safeSearch: policy.safeSearch,
    youtubeRestrictedMode: policy.youtubeRestrictedMode,
    effectiveDelaySec,
    incognitoAllowed,
    requireIncognitoNotice: policy.requireIncognitoNotice,
    lastSyncedAt: currentTimeMs
  };
  await store.set({ [STORAGE_KEY_POLICY_META]: meta });
  await broadcastPolicyToOpenTabs(policy, currentTimeMs);
  return { meta, policy, managed, local, guardState };
}

function ensureInferenceHost() {
  if (inferenceHost) return inferenceHost;
  const usesOffscreen = Boolean(
    chrome?.offscreen && typeof chrome.offscreen.createDocument === "function"
  );
  if (usesOffscreen) {
    inferenceHost = new InferenceHost({ chromeApi: chrome });
  } else {
    // Firefox MV3 Event Page hosts DOM/Canvas/WASM directly without chrome.offscreen
    const adapter = new OnnxRuntimeAdapter();
    const cache = new VisualVerdictCache({ maxEntries: 2000, ttlMs: 30 * 60 * 1000 });
    const queue = new PriorityInferenceQueue({ maxConcurrency: 2, maxQueueSize: 24 });
    isMobileEnvironment().then((mobile) => {
      if (mobile) {
        queue.maxConcurrency = 1;
        cache.maxEntries = 750;
      }
    });
    const engine = new VisualCascadeEngine({
      stage1Runner: (rgba) => adapter.runStage1(rgba),
      stage2Runner: null,
      fastPassFilter: (rgba) => isClearlyNonSkinColorfulGraphic(rgba),
      cache,
      queue
    });
    adapter.checkAssetReadiness().then((r) => {
      if (r?.stage2Available) engine.stage2Runner = (rgba) => adapter.runStage2(rgba);
    }).catch(() => {});
    inferenceHost = new InferenceHost({
      chromeApi: chrome,
      inProcessAdapter: adapter,
      inProcessEngine: engine
    });
  }
  return inferenceHost;
}

async function refreshVisualReadiness() {
  const host = ensureInferenceHost();
  const status = await host.getStatus();
  visualReadyCache = {
    ready: Boolean(status?.ready),
    checkedAt: nowMs()
  };
  return status;
}

function ensureNativeBridge() {
  if (nativeBridge) return nativeBridge;
  nativeBridge = new NativeMessagingBridge({
    hostName: NATIVE_HOST_NAME,
    extensionVersion: chrome?.runtime?.getManifest?.().version || "1.11.0",
    getTelemetry: () => ({
      revision: cachedRevision,
      policyDigest: cachedPolicyDigest,
      dnrRuleCount: lastDnrRuleCount,
      incognitoAllowed: false
    }),
    onPolicyPull: async (policyObj) => {
      if (policyObj && typeof policyObj === "object" && Object.keys(policyObj).length > 0) {
        await chrome.storage.local.set({ [STORAGE_KEY_NATIVE_POLICY]: policyObj });
      }
      await syncPolicyAndRules();
    }
  });
  return nativeBridge;
}

async function tryAutoPullFromNativeIfPermitted() {
  try {
    if (!chrome?.permissions?.contains) return false;
    const granted = await chrome.permissions.contains({ permissions: ["nativeMessaging"] });
    if (!granted) return false;
    const bridge = ensureNativeBridge();
    const connected = await bridge.probeAndConnect();
    if (!connected) return false;
    await bridge.pullRules();
    return true;
  } catch {
    return false;
  }
}

async function getPopupState() {
  const store = chrome.storage.session || chrome.storage.local;
  const [data, managed, local, rawGuard, visualStatus, platform, browserAiStatus] = await Promise.all([
    store.get([STORAGE_KEY_POLICY_META, STORAGE_KEY_VERDICTS]),
    loadManagedPolicy(),
    loadLocalRules(),
    loadGuardState(),
    refreshVisualReadiness().catch(() => ({ ready: false, hostMode: "unknown" })),
    detectRuntimeCapabilities(chrome),
    getBrowserAiStatus().catch(() => ({ supported: false, availability: "unavailable", status: "unavailable" }))
  ]);
  const rec = reconcileCooldownQueue(rawGuard, nowMs());
  const guardState = rec.state;
  if (rec.changed) await saveGuardState(guardState);

  const effectiveDelaySec = getEffectiveDelaySec(
    { defaultDelaySec: guardState.defaultDelaySec || 0, rules: guardState.scopedRules || [] },
    nowMs()
  );
  const pendingChanges = (guardState.pendingChanges || []).filter(
    (c) => c.status === "cooling_down" || c.status === "ready_to_confirm"
  );

  return {
    meta: data[STORAGE_KEY_POLICY_META] || null,
    verdicts: Array.isArray(data[STORAGE_KEY_VERDICTS]) ? data[STORAGE_KEY_VERDICTS] : [],
    policy: mergeAllPolicies(managed, local, guardState),
    managedPolicy: managed,
    localRules: local,
    guardState,
    effectiveDelaySec,
    pendingChanges,
    nativeStatus: ensureNativeBridge().getStatus(),
    visualStatus,
    platform,
    browserAiStatus
  };
}

// ── Local Rule Mutations (With Optional Cooldown on Removals) ────────────────

async function applyRemoveLocalRuleDirect(payload) {
  const kind = String(payload.kind || "").trim().toLowerCase();
  const local = await loadLocalRules();

  if (kind === "keyword") {
    const kw = String(payload.keyword || "").trim().toLowerCase();
    local.blockedKeywords = (local.blockedKeywords || []).filter((k) => k !== kw);
  } else if (kind === "ignored-keyword") {
    const kw = String(payload.keyword || "").trim().toLowerCase();
    local.ignoredKeywords = (local.ignoredKeywords || []).filter((k) => k !== kw);
  } else {
    const host = sanitizeConcreteHost(payload.host);
    if (kind === "block-site") {
      local.blockedHosts = local.blockedHosts.filter((h) => h !== host);
      local.cascadeBlockedSites = (local.cascadeBlockedSites || []).filter((h) => h !== host);
    } else if (kind === "cascade-only") {
      local.cascadeBlockedSites = (local.cascadeBlockedSites || []).filter((h) => h !== host);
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
  }

  isApplyingLocalRule = true;
  try {
    await saveLocalRules(local);
    await syncPolicyAndRules();
  } finally {
    isApplyingLocalRule = false;
  }
}

async function addLocalRule(payload) {
  if (!payload || typeof payload !== "object") throw new Error("Invalid rule payload");
  const kind = String(payload.kind || "").trim().toLowerCase();

  if (kind === "keyword" || kind === "ignored-keyword") {
    const kw = String(payload.keyword || "").trim().toLowerCase();
    if (!kw || (kind === "keyword" && kw.length < 2)) {
      throw new Error("Keyword must be at least 2 characters.");
    }
    const local = await loadLocalRules();
    const listKey = kind === "keyword" ? "blockedKeywords" : "ignoredKeywords";
    if (!Array.isArray(local[listKey])) local[listKey] = [];
    if (!local[listKey].includes(kw)) {
      local[listKey].push(kw);
      local[listKey].sort();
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

  const host = sanitizeConcreteHost(payload.host);
  if (!host) throw new Error("Valid site hostname required");

  const local = await loadLocalRules();
  let addedSelector = null;

  if (kind === "block-site") {
    if (!local.blockedHosts.includes(host)) {
      local.blockedHosts.push(host);
      local.blockedHosts.sort();
    }
    const useCascade = payload.cascade !== false && host !== "*";
    if (useCascade) {
      if (!Array.isArray(local.cascadeBlockedSites)) local.cascadeBlockedSites = [];
      if (!local.cascadeBlockedSites.includes(host)) {
        local.cascadeBlockedSites.push(host);
        local.cascadeBlockedSites.sort();
      }
    }
  } else if (kind === "cascade-upgrade") {
    if (host !== "*") {
      if (!local.blockedHosts.includes(host)) {
        local.blockedHosts.push(host);
        local.blockedHosts.sort();
      }
      if (!Array.isArray(local.cascadeBlockedSites)) local.cascadeBlockedSites = [];
      if (!local.cascadeBlockedSites.includes(host)) {
        local.cascadeBlockedSites.push(host);
        local.cascadeBlockedSites.sort();
      }
    }
  } else if (kind === "media") {
    const action = String(payload.action || "").trim();
    if (!BLOCKING_MEDIA_ACTIONS.has(action)) throw new Error("Unsupported media action");
    const durationMinutes = Number(payload.durationMinutes) || 0;
    const expiresAtEpochMs = durationMinutes > 0 ? nowMs() + durationMinutes * 60000 : undefined;
    const existing = local.mediaRules.find((r) => r.hostPattern === host && r.action === action);
    if (existing) {
      if (expiresAtEpochMs) existing.expiresAtEpochMs = expiresAtEpochMs;
      else delete existing.expiresAtEpochMs;
    } else {
      const entry = {
        id: `local-media-${host}-${action}`,
        hostPattern: host,
        action,
        cssSelectors: [],
        source: "local"
      };
      if (expiresAtEpochMs) entry.expiresAtEpochMs = expiresAtEpochMs;
      local.mediaRules.push(entry);
    }
  } else if (kind === "cosmetic") {
    const selector = sanitizeSelector(payload.selector);
    if (!selector) throw new Error("Invalid CSS selector");
    addedSelector = selector;
    const existing = local.mediaRules.find((r) => r.hostPattern === host && r.action === "blotSelectors");
    if (existing) {
      if (!existing.cssSelectors.includes(selector)) existing.cssSelectors.push(selector);
    } else {
      local.mediaRules.push({
        id: `local-cosmetic-${host}`,
        hostPattern: host,
        action: "blotSelectors",
        cssSelectors: [selector],
        source: "local"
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

  if (addedSelector) {
    ensureNativeBridge().syncPickerSelector({ host, selector: addedSelector, note: "CoreVeto Element Picker" });
  }
  return getPopupState();
}

async function removeLocalRule(payload) {
  if (!payload || typeof payload !== "object") throw new Error("Invalid remove payload");
  const currentTimeMs = nowMs();
  const [managed, guardState] = await Promise.all([loadManagedPolicy(), loadGuardState()]);
  const effectiveDelaySec = getEffectiveDelaySec(
    { defaultDelaySec: guardState.defaultDelaySec || 0, rules: guardState.scopedRules || [] },
    currentTimeMs
  );

  // When unmanaged and standalone cooldown delay is enabled, route removal through the queue!
  if (!managed.managed && effectiveDelaySec > 0) {
    const { state: nextGuard, outcome } = proposeChange(
      guardState,
      { operation: "remove_local_block", localRule: payload },
      currentTimeMs
    );
    await saveGuardState(nextGuard);
    await syncPolicyAndRules();
    return { outcome, state: await getPopupState() };
  }

  await applyRemoveLocalRuleDirect(payload);
  return { outcome: { status: "applied", classification: "loosening", delayAppliedSec: 0 }, state: await getPopupState() };
}

async function importCosmeticFilterList(rawText) {
  const lines = String(rawText || "").split(/\r?\n/);
  const local = await loadLocalRules();
  let importedCount = 0;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("!") || line.startsWith("# ") || line.includes("#@#") || line.includes("#?#")) {
      continue;
    }
    const sepIdx = line.indexOf("##");
    if (sepIdx <= 0) continue;
    const hostPart = line.slice(0, sepIdx).trim();
    const selector = sanitizeSelector(line.slice(sepIdx + 2));
    if (!selector) continue;

    for (const rawHost of hostPart.split(",")) {
      const host = sanitizeConcreteHost(rawHost);
      if (!host) continue;
      const existing = local.mediaRules.find((r) => r.hostPattern === host && r.action === "blotSelectors");
      if (existing) {
        if (!existing.cssSelectors.includes(selector)) {
          existing.cssSelectors.push(selector);
          importedCount += 1;
        }
      } else {
        local.mediaRules.push({
          id: `local-cosmetic-${host}`,
          hostPattern: host,
          action: "blotSelectors",
          cssSelectors: [selector],
          source: "local"
        });
        importedCount += 1;
      }
    }
  }

  if (importedCount > 0) {
    isApplyingLocalRule = true;
    try {
      await saveLocalRules(local);
      await syncPolicyAndRules();
    } finally {
      isApplyingLocalRule = false;
    }
  }
  const state = await getPopupState();
  return { importedCount, state };
}

// ── Top-Level Event Listeners ────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(() => {
  syncPolicyAndRules().then(() => ensureNativeBridge().probeAndConnect());
});

chrome.runtime.onStartup.addListener(() => {
  syncPolicyAndRules().then(() => ensureNativeBridge().probeAndConnect());
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === "managed") {
    cachedMergedPolicy = null;
    syncPolicyAndRules();
  } else if (
    areaName === "local" &&
    !isApplyingLocalRule &&
    changes &&
    Object.prototype.hasOwnProperty.call(changes, STORAGE_KEY_LOCAL_RULES)
  ) {
    cachedMergedPolicy = null;
    syncPolicyAndRules();
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm?.name === EXPIRY_ALARM_NAME || alarm?.name === WATCHDOG_ALARM_NAME) {
    syncPolicyAndRules();
  }
});

if (chrome.tabs && chrome.tabs.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    tabContextRisk.delete(tabId);
    lastVisualNativeReportByTab.delete(tabId);
    ensureInferenceHost().cancelTab(tabId);
    loadSpeedBumpAllows().then((allows) => {
      const next = removeSpeedBumpAllowsForTab(allows, tabId);
      if (next.length !== allows.length) saveSpeedBumpAllows(next);
    });
  });
}

// Reconcile cooldown queue & expired rules when returning to a tab (Android Doze recovery)
if (chrome.tabs && chrome.tabs.onActivated) {
  chrome.tabs.onActivated.addListener(() => {
    const t = nowMs();
    if (t - lastTabReconcileAt < 5000) return;
    lastTabReconcileAt = t;
    syncPolicyAndRules();
  });
}

async function addTestRule(payload) {
  if (!payload || typeof payload !== "object") throw new Error("Invalid test rule payload");
  const host = sanitizeConcreteHost(payload.host);
  if (!host) throw new Error("Invalid host for test rule");
  const kind = payload.kind === "subpath" || payload.kind === "media" || payload.kind === "keyword"
    ? payload.kind
    : "block-site";
  const mediaAction = BLOCKING_MEDIA_ACTIONS.has(payload.mediaAction) ? payload.mediaAction : "blockMedia";
  const durationMinutes = Math.max(1, Math.min(60, Number(payload.durationMinutes) || 10));
  const rawPattern = typeof payload.pattern === "string" ? payload.pattern.trim() : "";
  const keyword = kind === "keyword" ? String(payload.keyword || "").trim().toLowerCase() : "";
  if (kind === "keyword" && keyword.length < 2) throw new Error("Keyword must be at least 2 characters.");
  const pattern = kind === "keyword" ? keyword : (kind === "subpath" ? (rawPattern || `${host}/*`) : host);
  const expiresAtEpochMs = nowMs() + durationMinutes * 60 * 1000;
  const id = `tr-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;

  const local = await loadLocalRules();
  const nextTestRules = (local.testRules || []).filter((t) => !(t.kind === kind && t.host === host && t.pattern === pattern && t.mediaAction === mediaAction));
  const cascadeFlag = kind === "block-site" ? payload.cascade !== false : undefined;
  nextTestRules.push({
    id,
    kind,
    host,
    pattern,
    mediaAction,
    ...(kind === "keyword" ? { keyword } : {}),
    ...(kind === "block-site" ? { cascade: cascadeFlag } : {}),
    expiresAtEpochMs
  });
  local.testRules = nextTestRules;

  isApplyingLocalRule = true;
  try {
    await saveLocalRules(local);
    await syncPolicyAndRules();
  } finally {
    isApplyingLocalRule = false;
  }
  return { ok: true, id, expiresAtEpochMs, state: await getPopupState() };
}

async function cancelTestRule(testRuleId) {
  const local = await loadLocalRules();
  local.testRules = (local.testRules || []).filter((t) => t.id !== testRuleId);
  isApplyingLocalRule = true;
  try {
    await saveLocalRules(local);
    await syncPolicyAndRules();
  } finally {
    isApplyingLocalRule = false;
  }
  return { ok: true, state: await getPopupState() };
}

async function promoteTestRule(testRuleId) {
  const local = await loadLocalRules();
  const target = (local.testRules || []).find((t) => t.id === testRuleId);
  if (!target) throw new Error("Test rule not found");
  local.testRules = (local.testRules || []).filter((t) => t.id !== testRuleId);

  if (target.kind === "block-site") {
    isApplyingLocalRule = true;
    try {
      await saveLocalRules(local);
    } finally {
      isApplyingLocalRule = false;
    }
    return addLocalRule({ kind: "block-site", host: target.host, cascade: target.cascade !== false });
  }
  if (target.kind === "media") {
    isApplyingLocalRule = true;
    try {
      await saveLocalRules(local);
    } finally {
      isApplyingLocalRule = false;
    }
    return addLocalRule({ kind: "media", host: target.host, action: target.mediaAction });
  }
  if (target.kind === "keyword") {
    isApplyingLocalRule = true;
    try {
      await saveLocalRules(local);
    } finally {
      isApplyingLocalRule = false;
    }
    return addLocalRule({ kind: "keyword", keyword: target.keyword });
  }
  // Subpath rule -> commit via standalone guardState scopedRules
  isApplyingLocalRule = true;
  try {
    await saveLocalRules(local);
  } finally {
    isApplyingLocalRule = false;
  }
  const guardState = await loadGuardState();
  const { state: nextGuard } = proposeChange(
    guardState,
    {
      operation: "add_scoped_rule",
      rule: {
        kind: "subpath",
        target: target.pattern,
        schedule: { type: "always" }
      }
    },
    nowMs()
  );
  await saveGuardState(nextGuard);
  await syncPolicyAndRules();
  return getPopupState();
}

async function getMergedPolicyFast() {
  if (cachedMergedPolicy) return cachedMergedPolicy;
  const [managed, local, guardState] = await Promise.all([
    loadManagedPolicy(),
    loadLocalRules(),
    loadGuardState()
  ]);
  cachedMergedPolicy = mergeAllPolicies(managed, local, guardState);
  return cachedMergedPolicy;
}

if (chrome.declarativeNetRequest && chrome.declarativeNetRequest.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    if (!info || !info.request) return;
    appendVerdict({
      tabId: info.request.tabId,
      action: info.rule && info.rule.ruleId ? `dnr#${info.rule.ruleId}` : "blocked",
      reason: info.request.type === "main_frame" ? "Blocked URL pattern" : `Blocked ${info.request.type}`,
      url: info.request.url || "",
      resourceType: info.request.type || "other"
    });
  });
}

// ── Message Router ───────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "cg_get_policy") {
    Promise.all([loadManagedPolicy(), loadLocalRules(), loadGuardState()]).then(
      async ([managed, local, guardState]) => {
        const vsEnabled = Boolean(guardState?.visualShield?.enabled || managed?.visualShield?.enabled);
        if (vsEnabled && (!visualReadyCache.ready || (nowMs() - visualReadyCache.checkedAt) > 30000)) {
          try {
            await refreshVisualReadiness();
          } catch {}
        }
        sendResponse({
          policy: mergeAllPolicies(managed, local, guardState),
          managed,
          localRules: local,
          guardState,
          nowMs: nowMs()
        });
      }
    );
    return true;
  }

  if (message.type === "cg_record_verdict") {
    const tasks = [
      appendVerdict({
        tabId: sender?.tab ? sender.tab.id : -1,
        action: message.action || "hidden",
        reason: message.reason || "Content rule",
        url: message.url || sender?.tab?.url || "",
        resourceType: message.resourceType || "dom"
      })
    ];
    if (message.action === "redirect") {
      tasks.push(appendSessionRisk("hard_block"));
    }
    Promise.all(tasks).then(() => sendResponse({ ok: true }));
    return true;
  }

  if (message.type === "cg_flee_redirect") {
    const tabId = sender?.tab ? sender.tab.id : null;
    const style = message.style || "standard";
    const reason = message.reason || "Keyword match";
    const targetURL = message.url || sender?.tab?.url || "";
    const attribution = message.attribution && typeof message.attribution === "object"
      ? message.attribution
      : null;
    const blockId = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    Promise.all([
      appendVerdict({
        tabId: typeof tabId === "number" ? tabId : -1,
        action: "keyword-redirect",
        reason,
        url: targetURL,
        resourceType: "main_frame",
        layer: attribution?.layer,
        matched: attribution?.matched,
        mlProbability: attribution?.mlProbability,
        brainScore: attribution?.brainScore,
        tier: attribution?.tier,
        signals: attribution?.signals
      }),
      appendSessionRisk("hard_block"),
      saveBlockDetail(blockId, { reason, url: targetURL, style, mode: "block", createdAt: nowMs(), attribution })
    ]).then(() => {
      if (nativeBridge && typeof nativeBridge.reportBlockEvent === "function") {
        nativeBridge.reportBlockEvent({
          action: "keyword-redirect",
          reason,
          url: targetURL,
          layer: attribution?.layer,
          matched: attribution?.matched,
          mlProbability: attribution?.mlProbability,
          signals: attribution?.signals
        });
      }
      if (typeof tabId === "number") {
        chrome.tabs.update(tabId, { url: getBlockedRedirectURL(style, reason, targetURL, blockId) });
      }
      sendResponse({ ok: true, id: blockId });
    });
    return true;
  }

  if (message.type === "cg_borderline_bump") {
    const tabId = sender?.tab ? sender.tab.id : null;
    const reason = message.reason || "Borderline page context — take a 15s pause.";
    const targetURL = message.url || sender?.tab?.url || "";
    const createdAt = nowMs();
    const blockId = `bp-${createdAt.toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    Promise.all([
      appendVerdict({
        tabId: typeof tabId === "number" ? tabId : -1,
        action: "borderline-pause",
        reason,
        url: targetURL,
        resourceType: "main_frame"
      }),
      saveBlockDetail(blockId, {
        reason,
        url: targetURL,
        style: "standard",
        mode: "borderline",
        countdownSec: SPEED_BUMP_SECONDS,
        createdAt,
        riskScore: typeof message.riskScore === "number" ? message.riskScore : 0
      })
    ]).then(() => {
      if (nativeBridge && typeof nativeBridge.reportBlockEvent === "function") {
        nativeBridge.reportBlockEvent({
          action: "borderline-pause",
          reason,
          url: targetURL,
          layer: "context_brain"
        });
      }
      if (typeof tabId === "number") {
        chrome.tabs.update(tabId, { url: getBlockedRedirectURL("standard", reason, targetURL, blockId, "borderline") });
      }
      sendResponse({ ok: true, id: blockId });
    });
    return true;
  }

  if (message.type === "cg_complete_borderline_bump") {
    const tabId = sender?.tab ? sender.tab.id : null;
    const blockId = typeof message.id === "string" ? message.id : "";
    const store = chrome.storage.session || chrome.storage.local;
    store.get(STORAGE_KEY_BLOCK_DETAILS).then(async (wrap) => {
      const map = wrap && wrap[STORAGE_KEY_BLOCK_DETAILS];
      const detail = map && blockId ? map[blockId] || null : null;
      if (!detail || detail.mode !== "borderline" || !detail.url) {
        sendResponse({ ok: false, error: "Speed bump session expired." });
        return;
      }
      const requiredMs = (detail.countdownSec || SPEED_BUMP_SECONDS) * 1000;
      const elapsedMs = nowMs() - (detail.createdAt || detail.ts || nowMs());
      if (elapsedMs < requiredMs) {
        sendResponse({
          ok: false,
          error: "Please wait for the countdown to finish.",
          remainingMs: requiredMs - elapsedMs
        });
        return;
      }
      const target = parseHttpUrl(detail.url);
      if (!target) {
        sendResponse({ ok: false, error: "Invalid destination URL." });
        return;
      }
      if (typeof tabId === "number") {
        const allows = await loadSpeedBumpAllows();
        await saveSpeedBumpAllows(addSpeedBumpAllow(allows, tabId, target.normalizedUrl, nowMs()));
        await appendSessionRisk("speed_bump_continue");
        if (nativeBridge && typeof nativeBridge.reportBorderlineAllow === "function") {
          nativeBridge.reportBorderlineAllow({ url: target.normalizedUrl, source: "speed_bump", ttlSec: 600 });
        }
        chrome.tabs.update(tabId, { url: target.normalizedUrl });
      }
      sendResponse({ ok: true });
    }).catch(() => sendResponse({ ok: false, error: "Failed to complete pause." }));
    return true;
  }

  if (message.type === "cg_close_current_tab") {
    const tabId = sender?.tab ? sender.tab.id : null;
    if (typeof tabId === "number" && chrome.tabs && chrome.tabs.remove) {
      chrome.tabs.remove(tabId).then(() => sendResponse({ ok: true })).catch(() => sendResponse({ ok: false }));
      return true;
    }
    sendResponse({ ok: false });
    return false;
  }

  if (message.type === "cg_find_safe_pivot_tab") {
    const senderTabId = sender?.tab ? sender.tab.id : null;
    const windowId = sender?.tab ? sender.tab.windowId : undefined;
    if (!chrome.tabs?.query) {
      sendResponse({ ok: false });
      return false;
    }
    const query = typeof windowId === "number" ? { windowId } : { currentWindow: true };
    chrome.tabs.query(query).then((tabs) => {
      const candidates = (tabs || []).filter((t) => {
        if (!t || t.id === senderTabId) return false;
        const u = String(t.url || "");
        return /^https?:\/\//i.test(u);
      });
      candidates.sort((a, b) => (Number(b.lastAccessed) || 0) - (Number(a.lastAccessed) || 0));
      const best = candidates[0];
      if (!best) {
        sendResponse({ ok: false });
        return;
      }
      const parsed = parseHttpUrl(best.url || "");
      sendResponse({
        ok: true,
        tabId: best.id,
        title: String(best.title || "").slice(0, 48),
        host: parsed?.host || ""
      });
    }).catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === "cg_pivot_to_tab") {
    const targetId = Number(message.tabId);
    const senderTabId = sender?.tab ? sender.tab.id : null;
    if (!Number.isInteger(targetId) || !chrome.tabs?.update) {
      sendResponse({ ok: false });
      return false;
    }
    chrome.tabs.update(targetId, { active: true })
      .then(() => {
        if (typeof senderTabId === "number" && senderTabId !== targetId && chrome.tabs.remove) {
          return chrome.tabs.remove(senderTabId).catch(() => {});
        }
      })
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === "cg_get_block_detail") {
    const store = chrome.storage.session || chrome.storage.local;
    Promise.all([
      store.get(STORAGE_KEY_BLOCK_DETAILS).catch(() => null),
      loadManagedPolicy().catch(() => ({})),
      loadLocalRules().catch(() => ({})),
      loadGuardState().catch(() => ({})),
      store.get(STORAGE_KEY_POLICY_META).catch(() => null),
      detectRuntimeCapabilities(chrome).catch(() => ({}))
    ]).then(([wrap, managed, local, guardState, metaWrap, platform]) => {
      const map = wrap && wrap[STORAGE_KEY_BLOCK_DETAILS];
      const detail = map && message.id ? map[message.id] || null : null;
      const policy = mergeAllPolicies(managed, local, guardState);
      sendResponse({
        ok: Boolean(detail),
        detail,
        commitmentNote: typeof policy?.commitmentNote === "string" ? policy.commitmentNote : "",
        managed: Boolean(metaWrap && metaWrap[STORAGE_KEY_POLICY_META] && metaWrap[STORAGE_KEY_POLICY_META].managed),
        isMobile: Boolean(platform && platform.isMobile),
        nowMs: nowMs()
      });
    }).catch(() => sendResponse({ ok: false, detail: null, commitmentNote: "" }));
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
      .then(({ outcome, state }) => sendResponse({ ok: true, outcome, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err.message || err) }));
    return true;
  }

  if (message.type === "cg_import_cosmetic_rules") {
    importCosmeticFilterList(message.text)
      .then(({ importedCount, state }) => sendResponse({ ok: true, importedCount, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err.message || err) }));
    return true;
  }

  if (message.type === "cg_propose_guard_change") {
    loadGuardState()
      .then(async (guardState) => {
        const { state: next, outcome } = proposeChange(guardState, message.mutation, nowMs());
        await saveGuardState(next);
        const synced = await syncPolicyAndRules();
        if (outcome.status === "applied") {
          ensureNativeBridge().syncRules({ ...synced.policy, revision: next.revision, digestSha256: next.digestSha256 });
        }
        sendResponse({ ok: true, outcome, state: await getPopupState() });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err.message || err) }));
    return true;
  }

  if (message.type === "cg_confirm_guard_change") {
    loadGuardState()
      .then(async (guardState) => {
        const res = confirmChange(guardState, message.changeId, nowMs());
        if (!res.ok) {
          sendResponse({ ok: false, errorCode: res.errorCode, error: res.error, state: await getPopupState() });
          return;
        }
        await saveGuardState(res.state);
        if (res.appliedPayload?.operation === "remove_local_block" && res.appliedPayload.localRule) {
          await applyRemoveLocalRuleDirect(res.appliedPayload.localRule);
        } else {
          await syncPolicyAndRules();
        }
        sendResponse({ ok: true, state: await getPopupState() });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err.message || err) }));
    return true;
  }

  if (message.type === "cg_abort_guard_change") {
    loadGuardState()
      .then(async (guardState) => {
        const res = abortChange(guardState, message.changeId, nowMs());
        if (res.ok) {
          await saveGuardState(res.state);
          await syncPolicyAndRules();
        }
        sendResponse({ ok: res.ok, error: res.error, state: await getPopupState() });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err.message || err) }));
    return true;
  }

  if (message.type === "cg_test_keyword") {
    Promise.all([loadManagedPolicy(), loadLocalRules(), loadGuardState()]).then(
      ([managed, local, guardState]) => {
        const policy = mergeAllPolicies(managed, local, guardState);
        const unwrapped = unwrapProxyUrl(message.url || "");
        const effectiveUrl = unwrapped ? unwrapped.unwrappedUrl : (message.url || "");
        const result = evaluateKeywordPolicy({
          url: effectiveUrl,
          title: message.title || "",
          headings: message.headings || "",
          metaDescription: message.metaDescription || "",
          bodySample: message.bodySample || "",
          typedInput: message.typedInput || "",
          allowedDomains: keywordExemptDomainsForUrl(policy, effectiveUrl),
          fleeKeywords: policy.fleeKeywords || [],
          ignoredKeywords: policy.ignoredKeywords || []
        });
        sendResponse({ ok: true, result });
      }
    );
    return true;
  }

  if (message.type === "cg_explain_verdict") {
    Promise.all([loadManagedPolicy(), loadLocalRules(), loadGuardState()]).then(
      async ([managed, local, guardState]) => {
        const policy = mergeAllPolicies(managed, local, guardState);
        if (policy.visualShield?.enabled) {
          await refreshVisualReadiness();
          policy.visualShield.ready = Boolean(visualReadyCache.ready);
        }
        const unwrapped = unwrapProxyUrl(message.url || "");
        const effectiveUrl = unwrapped ? unwrapped.unwrappedUrl : (message.url || "");
        const verdict = explainVerdict(policy, {
          url: effectiveUrl,
          initiatorUrl: message.initiatorUrl || "",
          resourceType: message.resourceType || "main_frame",
          mediaType: message.mediaType || null,
          nowMs: nowMs()
        });
        sendResponse({ ok: true, verdict });
      }
    );
    return true;
  }

  if (message.type === "cg_connect_native") {
    const bridge = ensureNativeBridge();
    bridge.probeAndConnect().then(async (connected) => {
      if (connected) {
        await bridge.pullRules();
        const [managed, local, guardState] = await Promise.all([
          loadManagedPolicy(),
          loadLocalRules(),
          loadGuardState()
        ]);
        await bridge.syncRules({
          ...mergeAllPolicies(managed, local, guardState),
          revision: guardState.revision,
          digestSha256: guardState.digestSha256
        });
      }
      sendResponse({ ok: true, connected, status: bridge.getStatus() });
    });
    return true;
  }

  if (message.type === "cg_check_reddit_subreddit") {
    checkRedditSubredditNsfw(message.subreddit).then((result) => sendResponse(result));
    return true;
  }

  if (message.type === "cg_evaluate_proactive_brain") {
    Promise.all([loadManagedPolicy(), loadLocalRules(), loadGuardState()]).then(
      async ([managed, local, guardState]) => {
        const policy = mergeAllPolicies(managed, local, guardState);
        if (policy.paused || policy.mixedSiteNsfw?.contextBrainEnabled === false) {
          sendResponse({ action: "allow", verdict: "allow", skipped: true });
          return;
        }
        const pageUrl = message.url || sender?.tab?.url || "";
        const parsed = parseHttpUrl(pageUrl);
        const host = parsed ? parsed.host : "";
        if (host && keywordExemptDomainsForUrl(policy, pageUrl).some((d) => {
          const nd = normalizeHost(d);
          return nd && (host === nd || host.endsWith(`.${nd}`));
        })) {
          sendResponse({ action: "allow", verdict: "allow", allowlisted: true });
          return;
        }
        const strictTopics = policy.mixedSiteNsfw?.strictTopics || [];
        const allowedContextNotes = policy.mixedSiteNsfw?.allowedContextNotes || [];
        const tier1 = evaluateProactiveContext({
          url: pageUrl,
          title: message.title || "",
          text: String(message.text || "").slice(0, 1500),
          isSearchPage: Boolean(message.isSearchPage),
          isTypedInput: Boolean(message.isTypedInput),
          strictTopics,
          allowedContextNotes
        });
        if (tier1.verdict === "block") {
          await appendSessionRisk("hard_block");
          sendResponse({
            action: "block",
            verdict: "block",
            reason: tier1.reason,
            signals: tier1.signals,
            mlProbability: tier1.mlProbability ?? null,
            brainScore: tier1.score,
            layer: tier1.layer || "smart_shield_proactive",
            tier: 1
          });
          return;
        }
        if (tier1.verdict === "borderline") {
          if (policy.mixedSiteNsfw?.browserAiEnabled) {
            const aiVerdict = await classifyBorderlineWithBrowserAi({
              kind: "page",
              url: pageUrl,
              title: message.title || "",
              snippet: String(message.text || "").slice(0, 600),
              matchedKeywords: tier1.signals || [],
              strictTopics,
              allowedContextNotes
            });
            if (aiVerdict?.verdict === "block") {
              await appendSessionRisk("hard_block");
              sendResponse({
                action: "block",
                verdict: "block",
                reason: aiVerdict.reason || "browser_ai",
                mlProbability: tier1.mlProbability ?? null,
                layer: "browser_ai_tier2",
                tier: 2
              });
              return;
            }
            if (aiVerdict?.verdict === "allow" && nativeBridge && typeof nativeBridge.reportBorderlineAllow === "function") {
              nativeBridge.reportBorderlineAllow({ url: pageUrl, source: "tier2_ai", ttlSec: 600 });
            }
          }
          if (tier1.reason !== "ml_proactive_borderline") {
            const riskEvents = await loadSessionRiskEvents();
            if (shouldEscalateBorderline(riskEvents, nowMs())) {
              await appendSessionRisk("borderline");
              sendResponse({
                action: "block",
                verdict: "block",
                reason: "session_risk_escalated",
                mlProbability: tier1.mlProbability ?? null,
                layer: "session_risk",
                tier: 1
              });
              return;
            }
          }
          markTabContextRisk(sender?.tab?.id ?? -1, true);
          sendResponse({
            action: "allow",
            verdict: "borderline",
            borderline: true,
            wakeVisualShield: true,
            mlProbability: tier1.mlProbability ?? null,
            layer: tier1.layer || "smart_shield_proactive",
            tier: 1
          });
          return;
        }
        if ((tier1.mlProbability ?? 0) >= 0.45) {
          markTabContextRisk(sender?.tab?.id ?? -1, true);
        }
        sendResponse({
          action: "allow",
          verdict: "allow",
          mlProbability: tier1.mlProbability ?? null,
          layer: tier1.layer || "smart_shield_proactive",
          tier: 1
        });
      }
    );
    return true;
  }

  if (message.type === "cg_evaluate_context_brain") {
    Promise.all([loadManagedPolicy(), loadLocalRules(), loadGuardState()]).then(
      async ([managed, local, guardState]) => {
        const policy = mergeAllPolicies(managed, local, guardState);
        const kind = message.kind === "telegram" ? "telegram" : "page";
        const strictTopics = policy.mixedSiteNsfw?.strictTopics || [];
        const allowedContextNotes = policy.mixedSiteNsfw?.allowedContextNotes || [];
        const tier1 = kind === "telegram"
          ? evaluateTelegramChannelContext({
              title: message.title || "",
              bio: message.bio || "",
              captions: message.captions || [],
              recentText: message.snippet || "",
              strictTopics,
              allowedContextNotes
            })
          : evaluatePageContext({
              url: message.url || sender?.tab?.url || "",
              title: message.title || "",
              text: message.snippet || "",
              matchedKeywords: message.matchedKeywords || [],
              softKeywords: Array.isArray(message.softKeywords) ? message.softKeywords : [],
              isSearchPage: Boolean(message.isSearchPage),
              isTypedInput: Boolean(message.isTypedInput),
              strictTopics,
              allowedContextNotes
            });

        const tabId = sender?.tab ? sender.tab.id : -1;
        const pageUrl = message.url || sender?.tab?.url || "";
        const evaluateNow = nowMs();

        if (tier1.verdict === "borderline" && policy.mixedSiteNsfw?.browserAiEnabled) {
          const aiVerdict = await classifyBorderlineWithBrowserAi({
            kind,
            url: pageUrl,
            title: message.title || "",
            snippet: message.snippet || "",
            matchedKeywords: message.matchedKeywords || [],
            strictTopics,
            allowedContextNotes
          });
          if (aiVerdict) {
            if (aiVerdict.verdict === "block") {
              await appendSessionRisk("hard_block");
            } else if (aiVerdict.verdict === "allow" && nativeBridge && typeof nativeBridge.reportBorderlineAllow === "function") {
              nativeBridge.reportBorderlineAllow({ url: pageUrl, source: "tier2_ai", ttlSec: 600 });
            }
            sendResponse({ ...aiVerdict, tier: 2, tier1, layer: "browser_ai_tier2", mlProbability: tier1.mlProbability ?? null });
            return;
          }
        }

        if (tier1.verdict === "block") {
          await appendSessionRisk("hard_block");
          sendResponse({ ...tier1, tier: 1 });
          return;
        }

        if (tier1.verdict === "borderline") {
          const allows = await loadSpeedBumpAllows();
          if (hasActiveSpeedBumpAllow(allows, tabId, pageUrl, evaluateNow)) {
            sendResponse({
              ...tier1,
              verdict: "allow",
              speedBumpCleared: true,
              forceWakeVisual: true,
              tier: 1
            });
            return;
          }
          const riskEvents = await loadSessionRiskEvents();
          const priorScore = computeRiskScore(riskEvents, evaluateNow);
          const escalate = shouldEscalateBorderline(riskEvents, evaluateNow);
          await appendSessionRisk("borderline");
          if (escalate) {
            sendResponse({
              ...tier1,
              verdict: "block",
              reason: "session_risk_escalated",
              escalatedFromBorderline: true,
              riskScore: priorScore,
              tier: 1
            });
            return;
          }
          sendResponse({
            ...tier1,
            riskScore: priorScore,
            speedBumpSec: SPEED_BUMP_SECONDS,
            tier: 1
          });
          return;
        }

        sendResponse({ ...tier1, tier: 1 });
      }
    );
    return true;
  }

  if (message.type === "cg_enable_browser_ai") {
    triggerBrowserAiDownload().then(async (res) => {
      if (res.ok) {
        const guardState = await loadGuardState();
        const next = proposeChange(
          guardState,
          { operation: "set_mixed_site_nsfw", patch: { browserAiEnabled: true } },
          nowMs()
        );
        await saveGuardState(next.state);
        await syncPolicyAndRules();
      }
      const status = await getBrowserAiStatus().catch(() => ({ supported: false, availability: "unavailable", status: "unavailable" }));
      sendResponse({ ...res, browserAiStatus: status, state: await getPopupState() });
    });
    return true;
  }

  if (message.type === "cg_open_deep_link") {
    const link = String(message.url || "").trim();
    if (!/^coreveto:\/\//i.test(link)) {
      sendResponse({ ok: false, error: "Invalid deep link scheme." });
      return true;
    }
    try {
      chrome.tabs.create({ url: link }, () => {
        sendResponse({ ok: !chrome.runtime.lastError });
      });
    } catch (err) {
      sendResponse({ ok: false, error: String(err?.message || err) });
    }
    return true;
  }

  if (message.type === "cg_export_settings") {
    Promise.all([loadLocalRules(), loadGuardState()]).then(([local, guardState]) => {
      const allowedPatterns = Array.from(new Set([
        ...(local.allowedPatterns || []),
        ...((guardState.scopedRules || [])
          .filter((r) => r && r.action === "allow" && r.host)
          .map((r) => r.host))
      ])).filter(Boolean).sort();
      if (message.format === "coreveto-web-rules") {
        const payload = buildCoreVetoWebRulesExport({
          guardState,
          localExtras: {
            blockedHosts: local.blockedHosts || [],
            cascadeBlockedSites: local.cascadeBlockedSites || [],
            allowedPatterns,
            blockedKeywords: local.blockedKeywords || [],
            ignoredKeywords: local.ignoredKeywords || []
          },
          exportedAt: nowMs()
        });
        sendResponse({ ok: true, payload });
        return;
      }
      const payload = buildPortableExport({
        guardState,
        localRules: local.mediaRules || [],
        telegramGuard: guardState.telegramGuard,
        mixedSiteNsfw: guardState.mixedSiteNsfw,
        exportedAt: nowMs()
      });
      // Include local blockedHosts/cascadeBlockedSites/keywords/ignoredKeywords as optional portable extras
      payload.localExtras = {
        blockedHosts: local.blockedHosts || [],
        cascadeBlockedSites: local.cascadeBlockedSites || [],
        allowedPatterns,
        blockedKeywords: local.blockedKeywords || [],
        ignoredKeywords: local.ignoredKeywords || []
      };
      sendResponse({ ok: true, payload });
    });
    return true;
  }

  if (message.type === "cg_import_settings") {
    Promise.all([loadLocalRules(), loadGuardState()]).then(async ([local, guardState]) => {
      let workingGuard = guardState;
      const result = mergePortableImport({
        payload: message.payload,
        currentGuardState: workingGuard,
        currentLocalRules: local.mediaRules || [],
        applyDirectFn: (mut) => {
          const out = proposeChange(workingGuard, mut, nowMs());
          workingGuard = out.state;
          return out.outcome;
        },
        proposeFn: (mut) => {
          const out = proposeChange(workingGuard, mut, nowMs());
          workingGuard = out.state;
          return out.outcome;
        }
      });
      if (!result.ok) {
        sendResponse({ ok: false, error: result.error });
        return;
      }
      // Merge imported local media rules + optional blocked hosts/keywords (tightening-only additions)
      const imp = message.payload?.localExtras || result.importedExtras || {};
      const impCascade = Array.isArray(imp.cascadeBlockedSites)
        ? imp.cascadeBlockedSites.filter((h) => h && h !== "*")
        : null;
      const nextLocal = {
        blockedHosts: Array.from(new Set([...(local.blockedHosts || []), ...(imp.blockedHosts || []), ...(impCascade || [])])).filter((h) => h && h !== "*").sort(),
        cascadeBlockedSites: impCascade !== null
          ? Array.from(new Set([...(local.cascadeBlockedSites || []), ...impCascade])).filter((h) => h && h !== "*").sort()
          : (local.cascadeBlockedSites || []),
        allowedPatterns: Array.from(new Set([...(local.allowedPatterns || []), ...(imp.allowedPatterns || [])])).filter(Boolean).sort(),
        blockedKeywords: Array.from(new Set([...(local.blockedKeywords || []), ...(imp.blockedKeywords || [])])).sort(),
        ignoredKeywords: Array.from(new Set([...(local.ignoredKeywords || []), ...(imp.ignoredKeywords || [])])).sort(),
        mediaRules: [...(local.mediaRules || []), ...(result.importedLocalRules || [])]
      };
      await saveGuardState(workingGuard);
      await saveLocalRules(nextLocal);
      await syncPolicyAndRules();
      sendResponse({ ...result, state: await getPopupState() });
    });
    return true;
  }

  if (message.type === "cg_add_test_rule") {
    addTestRule(message.rule)
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  }

  if (message.type === "cg_cancel_test_rule") {
    cancelTestRule(message.id)
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  }

  if (message.type === "cg_promote_test_rule") {
    promoteTestRule(message.id)
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  }

  if (message.type === "cg_visual_cancel") {
    ensureInferenceHost().cancelTask(message.taskId).then(() => sendResponse({ ok: true }));
    return true;
  }

  if (message.type === "cg_visual_cancel_tab") {
    const tabId = sender?.tab ? sender.tab.id : message.tabId;
    if (typeof tabId === "number") {
      ensureInferenceHost().cancelTab(tabId).then(() => sendResponse({ ok: true }));
      return true;
    }
    sendResponse({ ok: false });
    return false;
  }

  if (message.type === "cg_visual_classify_url") {
    const tabId = sender?.tab ? sender.tab.id : -1;
    const pageUrl = message.pageUrl || sender?.tab?.url || "";
    const parsedPage = parseHttpUrl(pageUrl);
    getMergedPolicyFast().then(async (policy) => {
      if (!policy.visualShield?.enabled) {
        sendResponse({ decision: "skipped", reason: "Visual Shield disabled." });
        return;
      }
      if (
        parsedPage &&
        isTrustedVisualDomain(
          parsedPage.host,
          keywordExemptDomainsForUrl(policy, pageUrl),
          policy.visualShield.trustedDomains || []
        )
      ) {
        sendResponse({ decision: "trusted", reason: "Trusted domain skipped." });
        return;
      }
      const riskEvents = await loadSessionRiskEvents();
      const effectiveContextRisk =
        message.contextRisk === "elevated" || isTabRiskElevated(tabId) || computeRiskScore(riskEvents, nowMs()) >= 1
          ? "elevated"
          : "low";
      const host = ensureInferenceHost();
      const verdict = await host.classifyUrl({
        taskId: message.taskId || "",
        tabId,
        url: message.url,
        priority: message.priority ?? TASK_PRIORITY.IN_VIEWPORT,
        sensitivity: policy.visualShield.sensitivity === "strict" ? "strict" : "standard",
        contextRisk: effectiveContextRisk
      });
      if (verdict?.decision === "flagged") {
        if (policy.visualShield.mode === "strict" && !String(message.url || "").startsWith("data:")) {
          await host.lockFlaggedUrlInSessionDnr(message.url);
        }
        await Promise.all([
          appendSessionRisk("visual_flag"),
          appendVerdict({
            tabId,
            action: policy.visualShield.mode === "strict" ? "visual-blocked" : "visual-blurred",
            reason: verdict.reason || "Visual classifier match",
            url: String(message.url || "").startsWith("data:") ? pageUrl : message.url,
            resourceType: message.resourceType || "image"
          })
        ]);
        if (nativeBridge && typeof nativeBridge.reportBlockEvent === "function" && shouldReportVisualNative(tabId)) {
          nativeBridge.reportBlockEvent({
            action: policy.visualShield.mode === "strict" ? "visual-blocked" : "visual-blurred",
            reason: verdict.reason || "On-device visual blur matched explicit media",
            url: pageUrl,
            layer: policy.visualShield.mode === "strict" ? "visual_block" : "visual_blur",
            matched: parsedPage?.host || ""
          });
        }
      }
      sendResponse(verdict);
    });
    return true;
  }

  if (message.type === "cg_visual_classify_pixels") {
    const tabId = sender?.tab ? sender.tab.id : -1;
    const pageUrl = message.pageUrl || sender?.tab?.url || "";
    const parsedPage = parseHttpUrl(pageUrl);
    getMergedPolicyFast().then(async (policy) => {
      if (!policy.visualShield?.enabled) {
        sendResponse({ decision: "skipped", reason: "Visual Shield disabled." });
        return;
      }
      if (
        parsedPage &&
        isTrustedVisualDomain(
          parsedPage.host,
          keywordExemptDomainsForUrl(policy, pageUrl),
          policy.visualShield.trustedDomains || []
        )
      ) {
        sendResponse({ decision: "trusted", reason: "Trusted domain skipped." });
        return;
      }
      const riskEvents = await loadSessionRiskEvents();
      const effectiveContextRisk =
        message.contextRisk === "elevated" || isTabRiskElevated(tabId) || computeRiskScore(riskEvents, nowMs()) >= 1
          ? "elevated"
          : "low";
      const verdict = await ensureInferenceHost().classifyPixels({
        taskId: message.taskId || "",
        tabId,
        pixels: message.pixels,
        cacheKey: message.cacheKey || "",
        priority: message.priority ?? TASK_PRIORITY.IN_VIEWPORT,
        sensitivity: policy.visualShield.sensitivity === "strict" ? "strict" : "standard",
        contextRisk: effectiveContextRisk
      });
      if (verdict?.decision === "flagged") {
        await Promise.all([
          appendSessionRisk("visual_flag"),
          appendVerdict({
            tabId,
            action: policy.visualShield.mode === "strict" ? "visual-blocked" : "visual-blurred",
            reason: verdict.reason || "Visual classifier match",
            url: pageUrl,
            resourceType: message.resourceType || "image"
          })
        ]);
        if (nativeBridge && typeof nativeBridge.reportBlockEvent === "function" && shouldReportVisualNative(tabId)) {
          nativeBridge.reportBlockEvent({
            action: policy.visualShield.mode === "strict" ? "visual-blocked" : "visual-blurred",
            reason: verdict.reason || "On-device visual blur matched explicit media",
            url: pageUrl,
            layer: policy.visualShield.mode === "strict" ? "visual_block" : "visual_blur",
            matched: parsedPage?.host || ""
          });
        }
      }
      sendResponse(verdict);
    });
    return true;
  }

  if (message.type === "cg_clear_verdicts") {
    const store = chrome.storage.session || chrome.storage.local;
    store.set({ [STORAGE_KEY_VERDICTS]: [] }).then(() => sendResponse({ ok: true }));
    return true;
  }

  if (message.type === "cg_resync") {
    tryAutoPullFromNativeIfPermitted()
      .catch(() => false)
      .then(() => syncPolicyAndRules())
      .then(() => sendResponse({ ok: true }));
    return true;
  }

  return false;
});

// Warm optional native host probe & auto-pull (silent no-op unless optional permission is granted)
tryAutoPullFromNativeIfPermitted();

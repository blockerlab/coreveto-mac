// SPDX-License-Identifier: Apache-2.0
// Deterministic rule precedence engine, declarativeNetRequest compiler, and Verdict Inspector
// for CoreVeto (Extensions/coreguard-companion).
//
// Product invariant: NO global all-sites image/video blocking.
// Media blocking is strictly scoped to concrete sites, hosts, subpaths, or exact URLs.

import {
  buildExactUrlRegex,
  buildSubpathRegex,
  exactUrlMatches,
  getRegistrableSite,
  normalizeHost,
  parseHttpUrl,
  siteMatchesHost,
  subpathMatches
} from "./url-utils.js";
import { computeScheduleNextBoundary, isScheduleActive } from "./schedule-engine.js";
import {
  ALT_TELEGRAM_VIEWER_DOMAINS,
  DEFAULT_MIXED_SITE_NSFW,
  DEFAULT_TELEGRAM_GUARD,
  OFFICIAL_TELEGRAM_WEB_HOSTS
} from "./mixed-site-guard.js";

export const DEFAULT_MAX_DYNAMIC_RULES = 5000; // Firefox-safe baseline
export const DEFAULT_MAX_REGEX_RULES = 1000;   // Chromium regex cap baseline

export const SCOPE_RANK = {
  global_fallback: 0,
  site: 2,
  host: 3,
  subpath: 4,
  exact_url: 5
};

export const MEDIA_SPECIFICITY = {
  all: 0,
  image: 1,
  video: 1,
  audio: 1,
  svg: 2,
  gif: 2
};

// Rule ID partitions
const ID_PRESETS_START = 1;
const ID_PRESETS_END = 29;
const ID_SAFESEARCH_START = 30;
const ID_SAFESEARCH_END = 59;
const ID_YOUTUBE_RESTRICT_START = 60;
const ID_YOUTUBE_RESTRICT_END = 69;
const ID_MIXED_SITE_START = 70;
const ID_MIXED_SITE_END = 99;
const ID_DYNAMIC_START = 100;

const ALL_SUBRESOURCE_TYPES = [
  "sub_frame", "stylesheet", "script", "image", "font",
  "object", "xmlhttprequest", "ping", "media", "websocket", "other"
];
const ALL_NAV_AND_SUB_TYPES = ["main_frame", ...ALL_SUBRESOURCE_TYPES];

export const DISTRACTION_URL_PATTERNS = {
  youtubeShorts: ["||youtube.com/shorts", "||m.youtube.com/shorts"],
  instagramReelsAndExplore: ["||instagram.com/reels", "||instagram.com/explore"],
  facebookFeedAndReels: [
    "||facebook.com/reel",
    "||facebook.com/reels",
    "||facebook.com/watch"
  ]
};

const GOOGLE_SEARCH_DOMAINS = [
  "google.com", "google.co.uk", "google.ca", "google.com.au",
  "google.de", "google.fr", "google.es", "google.it", "google.nl",
  "google.co.jp", "google.com.br", "google.co.in", "google.com.eg",
  "google.ae", "google.com.sa"
];

const YOUTUBE_DOMAINS = ["youtube.com", "youtu.be", "youtube-nocookie.com", "m.youtube.com"];

const MEDIA_ONLY_TYPES = new Set(["image", "video", "audio", "svg", "gif"]);

function isConcreteDomain(raw) {
  const host = normalizeHost(raw);
  if (!host || host === "*" || host.includes("*") || !host.includes(".") || host.includes(" ")) {
    return false;
  }
  return true;
}

function isGlobalMediaBlockRule(rule) {
  if (!rule) return false;
  const scopeType = rule.scope?.type || "site";
  if (scopeType === "global") {
    const types = rule.mediaFilter?.types || ["all"];
    return types.some((t) => MEDIA_ONLY_TYPES.has(t));
  }
  if (typeof rule.hostPattern === "string") {
    const h = normalizeHost(rule.hostPattern);
    if (h === "*" && rule.action !== "allowMedia" && rule.action !== "blotSelectors") {
      return true;
    }
  }
  return false;
}

/**
 * Strictly monotonic positive 32-bit DNR priority integer.
 * At equal priorityOffset and scopeRank, direct request-host rules outrank initiator-only rules
 * (so `block tracker.net` beats `allow example.com image` for tracker pixels).
 */
export function computeDnrPriority({
  priorityOffset = 0,
  scopeRank = 0,
  directTarget = 0,
  contextDepth = 0,
  mediaSpecificity = 0,
  action = "allow"
}) {
  const clampedOffset = Math.max(-3, Math.min(3, Math.round(Number(priorityOffset) || 0)));
  const clampedScope = Math.max(0, Math.min(5, Math.round(Number(scopeRank) || 0)));
  const directBit = directTarget ? 1 : 0;
  const clampedDepth = Math.max(0, Math.min(999, Math.round(Number(contextDepth) || 0)));
  const clampedMedia = Math.max(0, Math.min(2, Math.round(Number(mediaSpecificity) || 0)));
  const actionBit = action === "block" || action === "hide" ? 1 : 0;

  return (
    (clampedOffset + 3) * 100000000 +
    clampedScope * 10000000 +
    directBit * 5000000 +
    clampedDepth * 1000 +
    clampedMedia * 100 +
    actionBit +
    1
  );
}

/**
 * Map a normalized scoped rule to its rank attributes.
 */
export function computeRuleRank(rule) {
  const scopeType = rule?.scope?.type || "site";
  const mediaTypes = rule?.mediaFilter?.types || ["all"];
  const scopeRank = SCOPE_RANK[scopeType] ?? SCOPE_RANK.site;

  let contextDepth = 0;
  const val = String(rule?.scope?.value || "").trim();
  if (scopeType === "host" || scopeType === "site") {
    contextDepth = normalizeHost(val).split(".").filter(Boolean).length;
  } else if (scopeType === "subpath" || scopeType === "exact_url") {
    const parsed = parseHttpUrl(val);
    if (parsed) {
      contextDepth = Math.min(999, parsed.segments.length * 10 + Math.min(parsed.pathname.length, 9));
    }
  }

  let mediaSpecificity = 0;
  for (const t of mediaTypes) {
    const spec = MEDIA_SPECIFICITY[t] ?? 0;
    if (spec > mediaSpecificity) mediaSpecificity = spec;
  }

  const priorityOffset = Math.max(-3, Math.min(3, Math.round(Number(rule?.priorityOffset) || 0)));
  const matchMode = rule?.scope?.domainMatchMode || (rule?.kind === "media" ? "initiator" : "request");
  const directTarget = matchMode === "request" || matchMode === "both" ? 1 : 0;
  const actionBit = rule?.action === "block" || rule?.action === "hide" ? 1 : 0;

  return { priorityOffset, scopeRank, directTarget, contextDepth, mediaSpecificity, actionBit };
}

export function compareRuleRankDesc(a, b) {
  const ra = computeRuleRank(a);
  const rb = computeRuleRank(b);
  if (ra.priorityOffset !== rb.priorityOffset) return rb.priorityOffset - ra.priorityOffset;
  if (ra.scopeRank !== rb.scopeRank) return rb.scopeRank - ra.scopeRank;
  if (ra.directTarget !== rb.directTarget) return rb.directTarget - ra.directTarget;
  if (ra.contextDepth !== rb.contextDepth) return rb.contextDepth - ra.contextDepth;
  if (ra.mediaSpecificity !== rb.mediaSpecificity) return rb.mediaSpecificity - ra.mediaSpecificity;
  if (ra.actionBit !== rb.actionBit) return rb.actionBit - ra.actionBit;
  return String(a.id || "").localeCompare(String(b.id || ""));
}

function resolveResourceTypes(rule) {
  const types = rule?.mediaFilter?.types;
  if (!Array.isArray(types) || types.length === 0 || types.includes("all")) {
    return ALL_NAV_AND_SUB_TYPES;
  }
  const out = new Set();
  for (const t of types) {
    if (t === "image" || t === "svg" || t === "gif") out.add("image");
    else if (t === "video" || t === "audio") out.add("media");
  }
  return out.size > 0 ? Array.from(out) : ALL_NAV_AND_SUB_TYPES;
}

function isMediaOnlyRule(rule) {
  const types = rule?.mediaFilter?.types;
  if (!Array.isArray(types) || types.length === 0) return false;
  return !types.includes("all");
}

function buildHostRegex(host) {
  const clean = normalizeHost(host);
  if (!clean) return null;
  const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return `^https?://${escaped}(:[0-9]+)?(/|$|\\?)`;
}

/**
 * Normalize CoreVeto's merged policy (managed + local + standalone scopedRules) into unified
 * concrete scoped rules. Strictly excludes any wildcard `*` or global all-sites media blocks.
 */
export function normalizeCoreVetoRules(policy, nowMs = Date.now()) {
  const unified = [];
  const allowedDomains = new Set(
    (policy?.allowedDomains || []).map(normalizeHost).filter(isConcreteDomain)
  );

  // Managed blocked websites synced from CoreVeto (custom + services + block sets + remote feeds).
  // Spared by `allowedDomains` and coalesced into 2 DNR rules (1 main_frame redirect + 1 subresource block).
  for (const rawHost of policy?.blockedDomains || []) {
    const host = normalizeHost(rawHost);
    if (!isConcreteDomain(host) || allowedDomains.has(host)) continue;
    unified.push({
      id: `managed-site-${host}`,
      kind: "network",
      action: "block",
      priorityOffset: 1,
      scope: { type: "site", value: host, domainMatchMode: "request" },
      mediaFilter: { types: ["all"] },
      source: "managed"
    });
  }

  // Managed URL subpath patterns synced from CoreVeto
  let urlIdx = 0;
  for (const rawPattern of policy?.blockedUrlPatterns || []) {
    const pat = String(rawPattern || "").trim();
    if (!pat) continue;
    const parsed = parseHttpUrl(pat);
    if (!parsed || !isConcreteDomain(parsed.host) || allowedDomains.has(parsed.host)) continue;
    unified.push({
      id: `managed-url-${urlIdx++}`,
      kind: "network",
      action: "block",
      priorityOffset: 1,
      scope: { type: "subpath", value: pat, domainMatchMode: "request" },
      mediaFilter: { types: ["all"] },
      source: "managed"
    });
  }

  // Local quick site blocks (priorityOffset 1, request-host block; spared by allowedDomains)
  for (const rawHost of policy?.localBlockedHosts || []) {
    const host = normalizeHost(rawHost);
    if (!isConcreteDomain(host) || allowedDomains.has(host)) continue;
    unified.push({
      id: `local-site-${host}`,
      kind: "network",
      action: "block",
      priorityOffset: 1,
      scope: { type: "site", value: host, domainMatchMode: "request" },
      mediaFilter: { types: ["all"] },
      source: "local"
    });
  }

  // Allowed domains (media allow at priorityOffset +1 so CoreVeto exceptions beat site blocks)
  for (const host of allowedDomains) {
    unified.push({
      id: `managed-allow-${host}`,
      kind: "media",
      action: "allow",
      priorityOffset: 1,
      scope: { type: "site", value: host, domainMatchMode: "initiator" },
      mediaFilter: { types: ["image", "video", "audio"] },
      source: "managed"
    });
  }

  // Allowed sub-path exceptions (`host/path`): outrank site blocks and managed URL patterns on that host
  // (priorityOffset 2 + subpath scope rank), so `reddit.com/r/swift` stays reachable while `reddit.com` is blocked.
  let allowUrlIdx = 0;
  for (const rawPattern of policy?.allowedUrlPatterns || []) {
    const pat = String(rawPattern || "").trim().toLowerCase();
    if (!pat) continue;
    const parsed = parseHttpUrl(pat);
    if (!parsed || !isConcreteDomain(parsed.host) || parsed.pathname === "/") continue;
    unified.push({
      id: `managed-allow-url-${allowUrlIdx++}`,
      kind: "network",
      action: "allow",
      priorityOffset: 2,
      scope: { type: "subpath", value: pat, domainMatchMode: "request" },
      mediaFilter: { types: ["all"] },
      source: "managed"
    });
  }

  // CoreVeto per-site mediaRules (strictly reject global `*` media blocking!)
  for (const rule of policy?.mediaRules || []) {
    if (!rule || typeof rule.hostPattern !== "string" || !rule.action) continue;
    if (typeof rule.expiresAtEpochMs === "number" && nowMs >= rule.expiresAtEpochMs) continue;
    if (rule.action === "blotSelectors") continue;
    if (isGlobalMediaBlockRule(rule)) continue;

    const host = normalizeHost(rule.hostPattern);
    if (!isConcreteDomain(host)) continue;

    if (rule.action === "allowMedia") {
      if (rule.source === "local") continue; // local rules remain blocking-only
      unified.push({
        id: rule.id || `managed-media-allow-${host}`,
        kind: "media",
        action: "allow",
        priorityOffset: 1,
        scope: { type: "site", value: host, domainMatchMode: "initiator" },
        mediaFilter: { types: ["image", "video", "audio"] },
        expiresAt: rule.expiresAtEpochMs ?? null,
        source: rule.source || "managed"
      });
      continue;
    }

    let types = [];
    if (rule.action === "blockMedia") types = ["image", "video", "audio"];
    else if (rule.action === "blockImagesOnly") types = ["image"];
    else if (rule.action === "blockVideoAndAudio") types = ["video", "audio"];
    if (types.length === 0) continue;

    unified.push({
      id: rule.id || `media-${host}-${rule.action}`,
      kind: "media",
      action: "block",
      priorityOffset: 0,
      scope: { type: "site", value: host, domainMatchMode: "initiator" },
      mediaFilter: { types },
      expiresAt: rule.expiresAtEpochMs ?? null,
      source: rule.source || "local"
    });
  }

  // Extended scopedRules (site / host / subpath / exact_url with priorityOffset & `when` schedules)
  for (const r of policy?.scopedRules || []) {
    if (!r || (r.kind !== "network" && r.kind !== "media")) continue;
    if (r.expiresAt != null && r.expiresAt <= nowMs) continue;
    if (!isScheduleActive(r.schedule, nowMs)) continue;
    if (isGlobalMediaBlockRule(r)) continue;
    if (r.scope?.type === "global" && r.action === "block") continue; // never emit global all-sites block

    unified.push(r);
  }

  return unified;
}

/**
 * Compile CoreVeto's merged policy into atomic MV3 declarativeNetRequest dynamic rules.
 */
export function compileCoreVetoDnrRules(policy, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const maxDynamicRules = options.maxDynamicRules ?? DEFAULT_MAX_DYNAMIC_RULES;
  const maxRegexRules = options.maxRegexRules ?? DEFAULT_MAX_REGEX_RULES;
  const supportsResponseHeaders = Boolean(options.supportsResponseHeaders);
  const blockedPagePath = options.blockedPagePath || "/blocked.html";
  const style = policy?.blockPageStyle || "standard";

  const rules = [];
  const warnings = [];
  let regexCount = 0;
  let coalescedCount = 0;
  let truncatedCount = 0;

  const pushRule = (rule) => {
    if (rules.length >= maxDynamicRules) {
      truncatedCount += 1;
      return false;
    }
    if (rule.condition && rule.condition.regexFilter) {
      if (regexCount >= maxRegexRules) {
        warnings.push(`Regex rule budget (${maxRegexRules}) exceeded; skipped rule id=${rule.id}`);
        truncatedCount += 1;
        return false;
      }
      regexCount += 1;
    }
    rules.push(rule);
    return true;
  };

  // ── 1. Distraction Preset URL-Path Redirects (IDs 1..29) ───────────────────
  let presetId = ID_PRESETS_START;
  const presetPriority = computeDnrPriority({
    priorityOffset: 2,
    scopeRank: SCOPE_RANK.subpath,
    directTarget: 1,
    contextDepth: 10,
    mediaSpecificity: 0,
    action: "block"
  });
  const LEGACY_PRESET_ALIASES = {
    "yt-home": "youtubeHomeFeed",
    "yt-shorts": "youtubeShorts",
    "yt-sidebar": "youtubeSidebarAndEndScreens",
    "yt-comments": "youtubeComments",
    "x-feed": "xTwitterHomeFeed",
    "reddit-feed": "redditHomeFeed",
    "ig-reels": "instagramReelsAndExplore",
    "fb-feed": "facebookFeedAndReels",
    "li-feed": "linkedInFeed"
  };
  const presets = Array.from(
    new Set((policy?.distractionPresets || []).map((p) => LEGACY_PRESET_ALIASES[p] || p))
  );
  for (const preset of presets) {
    const patterns = DISTRACTION_URL_PATTERNS[preset];
    if (!patterns) continue;
    for (const urlFilter of patterns) {
      if (presetId > ID_PRESETS_END) break;
      pushRule({
        id: presetId++,
        priority: presetPriority,
        action: {
          type: "redirect",
          redirect: {
            extensionPath: `${blockedPagePath}?style=${encodeURIComponent(
              style
            )}&reason=${encodeURIComponent("Distraction preset: " + preset)}`
          }
        },
        condition: {
          urlFilter,
          resourceTypes: ["main_frame"]
        }
      });
    }
  }

  // ── 2. SafeSearch URL Parameter Enforcement (IDs 30..59) ───────────────────
  if (policy?.safeSearch === true) {
    let ssId = ID_SAFESEARCH_START;
    const ssPriority = computeDnrPriority({
      priorityOffset: 2,
      scopeRank: SCOPE_RANK.host,
      directTarget: 1,
      contextDepth: 2,
      mediaSpecificity: 0,
      action: "block"
    });

    const addSafeSearchRedirect = (urlFilter, params, requestDomains) => {
      if (ssId > ID_SAFESEARCH_END) return;
      const cond = { resourceTypes: ["main_frame", "sub_frame"] };
      if (urlFilter) cond.urlFilter = urlFilter;
      if (requestDomains) cond.requestDomains = requestDomains;
      pushRule({
        id: ssId++,
        priority: ssPriority,
        action: {
          type: "redirect",
          redirect: {
            transform: {
              queryTransform: {
                addOrReplaceParams: params
              }
            }
          }
        },
        condition: cond
      });
    };

    addSafeSearchRedirect(
      "/search",
      [
        { key: "safe", value: "active" },
        { key: "ssui", value: "on" }
      ],
      GOOGLE_SEARCH_DOMAINS
    );
    addSafeSearchRedirect("||bing.com/search", [{ key: "adlt", value: "strict" }]);
    addSafeSearchRedirect("||bing.com/images/search", [{ key: "adlt", value: "strict" }]);
    addSafeSearchRedirect("||bing.com/videos/search", [{ key: "adlt", value: "strict" }]);
    addSafeSearchRedirect(undefined, [{ key: "kp", value: "1" }], [
      "duckduckgo.com",
      "html.duckduckgo.com",
      "lite.duckduckgo.com"
    ]);
    addSafeSearchRedirect("||search.brave.com/search", [{ key: "safesearch", value: "strict" }]);
    addSafeSearchRedirect("||search.yahoo.com/search", [{ key: "vm", value: "r" }]);
    addSafeSearchRedirect("||ecosia.org/search", [{ key: "safesearch", value: "2" }]);
    addSafeSearchRedirect(
      "/search",
      [
        { key: "include_over_18", value: "off" },
        { key: "nsfw", value: "0" }
      ],
      ["reddit.com", "old.reddit.com", "new.reddit.com", "www.reddit.com"]
    );

    if (ssId <= ID_SAFESEARCH_END) {
      pushRule({
        id: ssId++,
        priority: ssPriority,
        action: {
          type: "modifyHeaders",
          requestHeaders: [{ header: "Prefer", operation: "set", value: "safe" }]
        },
        condition: {
          requestDomains: [
            ...GOOGLE_SEARCH_DOMAINS,
            "bing.com",
            "duckduckgo.com",
            "search.brave.com",
            "search.yahoo.com",
            "ecosia.org"
          ],
          resourceTypes: ["main_frame", "sub_frame", "xmlhttprequest"]
        }
      });
    }
  }

  // ── 3. YouTube Restricted Mode Headers (IDs 60..69) ────────────────────────
  const ytMode = policy?.youtubeRestrictedMode || "off";
  if (ytMode === "strict" || ytMode === "moderate") {
    const headerValue = ytMode === "strict" ? "Strict" : "Moderate";
    pushRule({
      id: ID_YOUTUBE_RESTRICT_START,
      priority: computeDnrPriority({
        priorityOffset: 2,
        scopeRank: SCOPE_RANK.site,
        directTarget: 1,
        contextDepth: 2,
        mediaSpecificity: 0,
        action: "block"
      }),
      action: {
        type: "modifyHeaders",
        requestHeaders: [
          { header: "YouTube-Restrict", operation: "set", value: headerValue }
        ]
      },
      condition: {
        requestDomains: YOUTUBE_DOMAINS,
        resourceTypes: ["main_frame", "sub_frame", "xmlhttprequest", "other"]
      }
    });
  }

  // ── 3b. Mixed-Site NSFW & Telegram Web Guard (IDs 70..99) ──────────────────
  // Only emit when explicitly supplied & enabled on the merged policy (runtime sets defaults in guardState).
  const mixedNsfw = policy?.mixedSiteNsfw && policy.mixedSiteNsfw.enabled
    ? { ...DEFAULT_MIXED_SITE_NSFW, ...policy.mixedSiteNsfw }
    : { ...DEFAULT_MIXED_SITE_NSFW, enabled: false };
  const tgGuard = policy?.telegramGuard && policy.telegramGuard.enabled
    ? { ...DEFAULT_TELEGRAM_GUARD, ...policy.telegramGuard }
    : { ...DEFAULT_TELEGRAM_GUARD, enabled: false };
  const guardPriority = computeDnrPriority({
    priorityOffset: 2,
    scopeRank: SCOPE_RANK.subpath,
    directTarget: 1,
    contextDepth: 12,
    mediaSpecificity: 0,
    action: "block"
  });

  if (mixedNsfw.enabled && mixedNsfw.reddit) {
    // Also enforce Reddit SafeSearch when Reddit NSFW shield is enabled even if global SafeSearch is off.
    if (policy?.safeSearch !== true && ID_SAFESEARCH_END >= 40) {
      pushRule({
        id: 40,
        priority: guardPriority,
        action: {
          type: "redirect",
          redirect: {
            transform: {
              queryTransform: {
                addOrReplaceParams: [
                  { key: "include_over_18", value: "off" },
                  { key: "nsfw", value: "0" }
                ]
              }
            }
          }
        },
        condition: {
          urlFilter: "/search",
          requestDomains: ["reddit.com", "old.reddit.com", "new.reddit.com", "www.reddit.com"],
          resourceTypes: ["main_frame", "sub_frame"]
        }
      });
    }
    pushRule({
      id: ID_MIXED_SITE_START, // 70: Reddit /over18 gate
      priority: guardPriority,
      action: {
        type: "redirect",
        redirect: {
          extensionPath: `${blockedPagePath}?style=${encodeURIComponent(style)}&reason=${encodeURIComponent("Reddit NSFW gate blocked")}`
        }
      },
      condition: {
        urlFilter: "/over18",
        requestDomains: ["reddit.com", "old.reddit.com", "new.reddit.com", "www.reddit.com"],
        resourceTypes: ["main_frame"]
      }
    });
  }

  if (mixedNsfw.enabled && mixedNsfw.pixiv) {
    pushRule({
      id: ID_MIXED_SITE_START + 1, // 71: Pixiv R-18 URL redirect
      priority: guardPriority,
      action: {
        type: "redirect",
        redirect: {
          extensionPath: `${blockedPagePath}?style=${encodeURIComponent(style)}&reason=${encodeURIComponent("Pixiv R-18 blocked")}`
        }
      },
      condition: {
        regexFilter: "^https?://(www\\.)?pixiv\\.net/.*(mode=r18|/r-?18(/|$|\\?))",
        resourceTypes: ["main_frame"]
      }
    });
  }

  if (tgGuard.enabled && tgGuard.blockUnofficialViewers) {
    pushRule({
      id: ID_MIXED_SITE_START + 2, // 72: Block MTProto WebSocket/XHR/sub_frame from unofficial sites
      priority: guardPriority,
      action: { type: "block" },
      condition: {
        requestDomains: [
          "web.telegram.org",
          "venus.web.telegram.org",
          "pluto.web.telegram.org",
          "flora.web.telegram.org",
          "vesta.web.telegram.org",
          "aurora.web.telegram.org",
          "kws1.web.telegram.org",
          "kws2.web.telegram.org",
          "kws4.web.telegram.org",
          "kws5.web.telegram.org",
          "zws1.web.telegram.org",
          "zws2.web.telegram.org",
          "zws4.web.telegram.org",
          "zws5.web.telegram.org"
        ],
        excludedInitiatorDomains: [...OFFICIAL_TELEGRAM_WEB_HOSTS, "telegram.org"],
        resourceTypes: ["websocket", "xmlhttprequest", "sub_frame"]
      }
    });

    pushRule({
      id: ID_MIXED_SITE_START + 3, // 73: Redirect known alternative Telegram web viewers
      priority: guardPriority,
      action: {
        type: "redirect",
        redirect: {
          extensionPath: `${blockedPagePath}?style=${encodeURIComponent(style)}&reason=${encodeURIComponent("Unofficial Telegram viewer blocked")}`
        }
      },
      condition: {
        requestDomains: ALT_TELEGRAM_VIEWER_DOMAINS,
        resourceTypes: ["main_frame"]
      }
    });
  }

  // ── 4. Unified Per-Site / Host / Subpath / Exact-URL Rules (IDs 100..N) ────
  const unifiedRules = normalizeCoreVetoRules(policy, nowMs).sort(compareRuleRankDesc);
  const siteBuckets = new Map();
  const individualRules = [];

  for (const r of unifiedRules) {
    const rank = computeRuleRank(r);
    const priority = computeDnrPriority({
      priorityOffset: rank.priorityOffset,
      scopeRank: rank.scopeRank,
      directTarget: rank.directTarget,
      contextDepth: rank.contextDepth,
      mediaSpecificity: rank.mediaSpecificity,
      action: r.action
    });
    const resourceTypes = resolveResourceTypes(r);
    const matchMode = r.scope?.domainMatchMode || (r.kind === "media" ? "initiator" : "request");
    const isAllow = r.action === "allow";
    const scopeType = r.scope?.type || "site";
    const scopeVal = String(r.scope?.value || "").trim();

    if (scopeType === "site") {
      const site = normalizeHost(scopeVal);
      if (!isConcreteDomain(site)) continue;
      const sortedTypes = [...resourceTypes].sort().join(",");

      // Full-site block redirects main_frame -> blocked.html and blocks subresources
      if (!isAllow && !isMediaOnlyRule(r) && (matchMode === "request" || matchMode === "both")) {
        const navKey = `nav_block|${priority}`;
        if (!siteBuckets.has(navKey)) {
          siteBuckets.set(navKey, {
            priority,
            action: {
              type: "redirect",
              redirect: {
                extensionPath: `${blockedPagePath}?style=${encodeURIComponent(
                  style
                )}&reason=${encodeURIComponent("Site blocked: " + site)}&url=${encodeURIComponent(
                  "https://" + site
                )}`
              }
            },
            resourceTypes: ["main_frame"],
            domainField: "requestDomains",
            domains: new Set()
          });
        }
        siteBuckets.get(navKey).domains.add(site);

        const subKey = `sub_block|${priority}|${ALL_SUBRESOURCE_TYPES.join(",")}`;
        if (!siteBuckets.has(subKey)) {
          siteBuckets.set(subKey, {
            priority,
            action: { type: "block" },
            resourceTypes: ALL_SUBRESOURCE_TYPES,
            domainField: "requestDomains",
            domains: new Set()
          });
        }
        siteBuckets.get(subKey).domains.add(site);
        continue;
      }

      const emitBucket = (domainField) => {
        const key = `${isAllow ? "allow" : "block"}|${priority}|${domainField}|${sortedTypes}`;
        if (!siteBuckets.has(key)) {
          siteBuckets.set(key, {
            priority,
            action: { type: isAllow ? "allow" : "block" },
            resourceTypes: [...resourceTypes],
            domainField,
            domains: new Set()
          });
        }
        siteBuckets.get(key).domains.add(site);
      };
      if (matchMode === "initiator" || matchMode === "both") emitBucket("initiatorDomains");
      if (matchMode === "request" || matchMode === "both") emitBucket("requestDomains");

      // Optional Chromium responseHeaders enhancement strictly scoped to concrete media-blocked sites
      if (supportsResponseHeaders && !isAllow && resourceTypes.includes("media") && matchMode === "initiator") {
        const hdrKey = `hdr_vid_block|${priority}`;
        if (!siteBuckets.has(hdrKey)) {
          siteBuckets.set(hdrKey, {
            priority,
            action: { type: "block" },
            resourceTypes: ["xmlhttprequest", "other"],
            domainField: "initiatorDomains",
            responseHeaders: [{ header: "content-type", values: ["video/*"] }],
            domains: new Set()
          });
        }
        siteBuckets.get(hdrKey).domains.add(site);
      }
      continue;
    }

    if (scopeType === "host") {
      const host = normalizeHost(scopeVal);
      if (!isConcreteDomain(host)) continue;
      if (matchMode === "initiator" && isMediaOnlyRule(r)) {
        individualRules.push({
          priority,
          action: { type: isAllow ? "allow" : "block" },
          condition: { initiatorDomains: [host], resourceTypes }
        });
      } else {
        const regex = buildHostRegex(host);
        if (!regex) continue;
        if (!isAllow && !isMediaOnlyRule(r)) {
          individualRules.push({
            priority,
            action: {
              type: "redirect",
              redirect: {
                extensionPath: `${blockedPagePath}?style=${encodeURIComponent(
                  style
                )}&reason=${encodeURIComponent("Host blocked: " + host)}&url=${encodeURIComponent(
                  "https://" + host
                )}`
              }
            },
            condition: { regexFilter: regex, resourceTypes: ["main_frame"] }
          });
          individualRules.push({
            priority,
            action: { type: "block" },
            condition: { regexFilter: regex, resourceTypes: ALL_SUBRESOURCE_TYPES }
          });
        } else {
          individualRules.push({
            priority,
            action: { type: isAllow ? "allow" : "block" },
            condition: { regexFilter: regex, resourceTypes }
          });
        }
      }
      continue;
    }

    if (scopeType === "subpath" || scopeType === "exact_url") {
      const parsed = parseHttpUrl(scopeVal);
      if (!parsed || !isConcreteDomain(parsed.host)) continue;
      const regex =
        scopeType === "exact_url" ? buildExactUrlRegex(scopeVal) : buildSubpathRegex(scopeVal);
      if (!regex) continue;

      if (!isAllow && !isMediaOnlyRule(r)) {
        individualRules.push({
          priority,
          action: {
            type: "redirect",
            redirect: {
              extensionPath: `${blockedPagePath}?style=${encodeURIComponent(
                style
              )}&reason=${encodeURIComponent("Blocked URL rule")}&url=${encodeURIComponent(scopeVal)}`
            }
          },
          condition: { regexFilter: regex, resourceTypes: ["main_frame"] }
        });
        individualRules.push({
          priority,
          action: { type: "block" },
          condition: { regexFilter: regex, resourceTypes: ALL_SUBRESOURCE_TYPES }
        });
      } else {
        individualRules.push({
          priority,
          action: { type: isAllow ? "allow" : "block" },
          condition: { regexFilter: regex, resourceTypes }
        });
      }
    }
  }

  let nextId = ID_DYNAMIC_START;

  for (const bucket of siteBuckets.values()) {
    const domains = Array.from(bucket.domains).sort();
    if (domains.length > 1) coalescedCount += domains.length - 1;
    const condition = { resourceTypes: bucket.resourceTypes };
    condition[bucket.domainField] = domains;
    if (bucket.responseHeaders) {
      condition.responseHeaders = bucket.responseHeaders;
    }
    if (!pushRule({ id: nextId++, priority: bucket.priority, action: bucket.action, condition })) {
      break;
    }
  }

  individualRules.sort((a, b) => b.priority - a.priority);
  for (const r of individualRules) {
    if (!pushRule({ id: nextId++, ...r })) break;
  }

  if (rules.length > Math.floor(maxDynamicRules * 0.9)) {
    warnings.push(`DNR rule usage is high (${rules.length}/${maxDynamicRules}).`);
  }

  return {
    rules,
    stats: {
      total: rules.length,
      regexCount,
      coalescedCount,
      truncatedCount,
      maxDynamicRules
    },
    warnings
  };
}

/**
 * Compute atomic { removeRuleIds, addRules } delta between existing and desired DNR rule arrays.
 */
export function computeDnrDiff(existingRules, desiredRules) {
  const existingMap = new Map();
  for (const r of existingRules || []) existingMap.set(r.id, JSON.stringify(r));

  const desiredMap = new Map();
  for (const r of desiredRules || []) desiredMap.set(r.id, r);

  const removeRuleIds = [];
  const addRules = [];

  for (const [id, serialized] of existingMap.entries()) {
    if (!desiredMap.has(id)) {
      removeRuleIds.push(id);
    } else if (JSON.stringify(desiredMap.get(id)) !== serialized) {
      removeRuleIds.push(id);
      addRules.push(desiredMap.get(id));
    }
  }

  for (const [id, rule] of desiredMap.entries()) {
    if (!existingMap.has(id)) {
      addRules.push(rule);
    }
  }

  return { removeRuleIds, addRules };
}

function ruleMatchesMedia(rule, resourceType, mediaType) {
  const types = rule?.mediaFilter?.types;
  if (!Array.isArray(types) || types.length === 0 || types.includes("all")) return true;
  if (mediaType) {
    if (types.includes(mediaType)) return true;
    if ((mediaType === "svg" || mediaType === "gif") && types.includes("image")) return true;
    return false;
  }
  if (resourceType === "image") {
    return types.includes("image") || types.includes("svg") || types.includes("gif");
  }
  if (resourceType === "media") {
    return types.includes("video") || types.includes("audio");
  }
  return false;
}

function ruleMatchesContext(rule, targetParsed, initiatorParsed, targetUrl, initiatorUrl) {
  const scopeType = rule?.scope?.type || "site";
  const val = String(rule?.scope?.value || "").trim();
  const mode = rule?.scope?.domainMatchMode || (rule?.kind === "media" ? "initiator" : "request");

  const checkUrl = (urlStr, parsed) => {
    if (!parsed) return false;
    if (scopeType === "site") return siteMatchesHost(val, parsed.host);
    if (scopeType === "host") return parsed.host === normalizeHost(val);
    if (scopeType === "subpath") return subpathMatches(val, urlStr);
    if (scopeType === "exact_url") return exactUrlMatches(val, urlStr);
    return false;
  };

  if (mode === "initiator") return checkUrl(initiatorUrl || targetUrl, initiatorParsed || targetParsed);
  if (mode === "request") return checkUrl(targetUrl, targetParsed);
  return checkUrl(targetUrl, targetParsed) || (initiatorParsed ? checkUrl(initiatorUrl, initiatorParsed) : false);
}

/**
 * Verdict Inspector: explain which concrete rule wins, which rules are shadowed, and why.
 * Default fallback is always "allow" (NO global all-sites media blocking).
 */
export function explainVerdict(policy, query = {}) {
  const nowMs = query.nowMs ?? Date.now();
  const targetUrl = String(query.url || "");
  const initiatorUrl = query.initiatorUrl ? String(query.initiatorUrl) : targetUrl;
  const resourceType = query.resourceType || "main_frame";
  const mediaType = query.mediaType || null;

  const targetParsed = parseHttpUrl(targetUrl);
  const initiatorParsed = parseHttpUrl(initiatorUrl);

  const candidates = normalizeCoreVetoRules(policy, nowMs).filter((r) => {
    if (!ruleMatchesMedia(r, resourceType, mediaType)) return false;
    return ruleMatchesContext(r, targetParsed, initiatorParsed, targetUrl, initiatorUrl);
  });

  candidates.sort(compareRuleRankDesc);

  if (candidates.length > 0) {
    const winner = candidates[0];
    const rank = computeRuleRank(winner);
    return {
      decision: winner.action,
      winningRule: winner,
      shadowedRules: candidates.slice(1),
      reason: `Matched ${winner.scope?.type || "site"} rule "${winner.id}" (priority ${rank.priorityOffset >= 0 ? "+" : ""}${rank.priorityOffset}, scopeRank ${rank.scopeRank}, depth ${rank.contextDepth}).`,
      activeScheduleEndAt: computeScheduleNextBoundary(winner.schedule, nowMs),
      evaluatedAt: nowMs,
      enforcementLayer: isMediaOnlyRule(winner) ? "hybrid" : "dnr",
      registrableSite: targetParsed ? getRegistrableSite(targetParsed.host) : ""
    };
  }

  return {
    decision: "allow",
    winningRule: null,
    shadowedRules: [],
    reason: "No matching per-site/URL rule; allowed by default (CoreVeto does not block media globally).",
    activeScheduleEndAt: null,
    evaluatedAt: nowMs,
    enforcementLayer: "dnr",
    registrableSite: targetParsed ? getRegistrableSite(targetParsed.host) : ""
  };
}

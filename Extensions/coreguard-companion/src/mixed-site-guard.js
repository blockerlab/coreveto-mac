// SPDX-License-Identifier: Apache-2.0
// Mixed-site NSFW shield definitions, Telegram Web guard, unknown 3rd-party viewer
// detection, and anti-cheat portable JSON export/import.
//
// Product invariant: NO global all-sites image/video blocking.

import { normalizeHost, parseHttpUrl, siteMatchesHost } from "./url-utils.js";

export const OFFICIAL_TELEGRAM_WEB_HOSTS = [
  "web.telegram.org",
  "webk.telegram.org",
  "webz.telegram.org",
  "weba.telegram.org"
];

/**
 * Curated well-known alternative Telegram web viewers, public mirrors, and channel indexes.
 * `t.me` is Telegram's official link preview host and is intentionally NOT in this list.
 */
export const ALT_TELEGRAM_VIEWER_DOMAINS = [
  "tgstat.com",
  "telemetr.io",
  "telemetr.me",
  "lyzem.com",
  "tgchannels.org",
  "telegramchannels.me",
  "tgram.io",
  "tgdr.io",
  "tlgrm.eu",
  "tlgrm.ru",
  "combot.org",
  "web-telegram.ru",
  "telegram-web.ru",
  "evgeny-nadymov.github.io",
  "zhukov.github.io",
  "ajaxy.github.io",
  "kurimuzon.github.io",
  "tweb.vercel.app"
];

export const DEFAULT_MIXED_SITE_NSFW = {
  enabled: true,
  reddit: true,
  x: true,
  bluesky: true,
  pixiv: true,
  deviantart: true,
  tumblr: true,
  twitch: true,
  contextBrainEnabled: true,
  browserAiEnabled: false,
  strictTopics: [],
  allowedContextNotes: []
};

export function normalizeBrainList(list, { maxItems = 30, maxLen = 100 } = {}) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of list) {
    if (raw == null) continue;
    const cleaned = String(raw)
      .replace(/[\u0000-\u001F\u007F]+/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .toLowerCase()
      .slice(0, maxLen)
      .trim();
    if (cleaned.length < 2 || seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
  }
  out.sort();
  return out.slice(0, maxItems);
}

export const DEFAULT_TELEGRAM_GUARD = {
  enabled: true,
  lockContentFilter: true,
  hideGlobalSearch: false,
  blockUnofficialViewers: true,
  blockForwardedMedia: false,
  blockVideoPlayback: false,
  blockUnapprovedMiniApps: true,
  allowlistEnabled: false,
  allowedChats: []
};

export const PORTABLE_EXPORT_SCHEMA = "coreveto.companion.export.v1";

export function isOfficialTelegramWebHost(rawHost) {
  const host = normalizeHost(rawHost);
  if (!host) return false;
  return OFFICIAL_TELEGRAM_WEB_HOSTS.includes(host);
}

export function isTelegramOwnedHost(rawHost) {
  const host = normalizeHost(rawHost);
  if (!host) return false;
  return host === "telegram.org" || host.endsWith(".telegram.org") || host === "t.me";
}

/**
 * Detect known AND completely new/unknown 3rd-party Telegram web viewers.
 * Requires >= 2 distinct structural DOM/storage/protocol fingerprints for unknown domains
 * so ordinary sites mentioning "Telegram" are never falsely flagged.
 */
export function detectUnofficialTelegramViewer({ host = "", url = "", signals = {} } = {}) {
  const resolvedHost = normalizeHost(host || parseHttpUrl(url)?.host || "");
  if (!resolvedHost) {
    return { isUnofficial: false, reason: "no_host", score: 0, matchedSignals: [] };
  }

  if (isTelegramOwnedHost(resolvedHost)) {
    return { isUnofficial: false, reason: "official", score: 0, matchedSignals: [] };
  }

  if (ALT_TELEGRAM_VIEWER_DOMAINS.some((d) => siteMatchesHost(d, resolvedHost))) {
    return {
      isUnofficial: true,
      reason: "known_alt_viewer",
      score: 10,
      matchedSignals: ["known_alt_domain"]
    };
  }

  const fingerprintKeys = [
    "hasMtprotoHost",
    "hasWebSocketTelegram",
    "hasTdlibWasm",
    "hasTelegramLocalStorageKeys",
    "hasTelegramDomShell",
    "hasChatListAndPeerIds",
    "hasBotOrChannelViewerUi"
  ];
  const matchedSignals = fingerprintKeys.filter((k) => Boolean(signals && signals[k]));
  const score = matchedSignals.length;

  if (score >= 2) {
    return {
      isUnofficial: true,
      reason: "dom_fingerprint",
      score,
      matchedSignals
    };
  }

  return {
    isUnofficial: false,
    reason: score === 1 ? "insufficient_signals" : "clean",
    score,
    matchedSignals
  };
}

/**
 * Normalize a Telegram peer identifier (numeric peer id, `#-100...`, `#@username`, or `t.me/name`).
 */
export function normalizeTelegramPeerId(raw) {
  let value = String(raw || "").trim();
  if (!value) return "";
  if (value.toLowerCase() === "saved" || value.toLowerCase() === "saved messages") {
    return "saved";
  }
  const tmeMatch = value.match(/^(?:https?:\/\/)?(?:www\.)?t\.me\/(?:s\/)?([A-Za-z0-9_]{3,})/i);
  if (tmeMatch) {
    return "@" + tmeMatch[1].toLowerCase();
  }
  if (value.includes("#")) {
    value = value.slice(value.lastIndexOf("#") + 1);
  }
  value = value.replace(/^\/+/, "").trim();
  if (/^-?\d{4,}$/.test(value)) {
    return value;
  }
  if (value.startsWith("@")) {
    return value.toLowerCase();
  }
  if (/^[A-Za-z0-9_]{3,}$/.test(value)) {
    return "@" + value.toLowerCase();
  }
  return value.toLowerCase();
}

/**
 * Classify a scanned Telegram chat into `dm | group | channel | bot`.
 */
export function classifyTelegramChatCategory({
  id = "",
  title = "",
  isBot = false,
  isSaved = false,
  isBroadcast = false,
  isGroup = false,
  isUser = false,
  hasSubscribersLabel = false,
  hasMembersLabel = false
} = {}) {
  const normId = normalizeTelegramPeerId(id);
  const normTitle = String(title || "").trim().toLowerCase();

  if (isSaved || normId === "saved" || normTitle === "saved messages") {
    return "dm";
  }
  if (isBot) {
    return "bot";
  }
  if (isBroadcast || hasSubscribersLabel) {
    return "channel";
  }
  if (isGroup || hasMembersLabel) {
    return "group";
  }
  if (normId.startsWith("-100")) {
    return "channel";
  }
  if (/^-\d+/.test(normId)) {
    return "group";
  }
  if (normId.startsWith("@") && normId.endsWith("bot")) {
    return "bot";
  }
  if (isUser) {
    return "dm";
  }
  return "dm";
}

export function normalizeAllowedChatsList(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const rawId = typeof item === "string" ? item : item?.id;
    const id = normalizeTelegramPeerId(rawId);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const categoryRaw = typeof item === "object" ? String(item?.category || "").toLowerCase() : "";
    const category = ["dm", "group", "channel", "bot"].includes(categoryRaw)
      ? categoryRaw
      : classifyTelegramChatCategory({ id, title: item?.title });
    out.push({
      id,
      title: typeof item === "object" && item?.title ? String(item.title).slice(0, 120) : id,
      category
    });
  }
  return out;
}

export function isTelegramChatAllowed(chatOrPeerId, telegramGuard) {
  if (!telegramGuard || !telegramGuard.enabled || !telegramGuard.allowlistEnabled) {
    return true;
  }
  const id = normalizeTelegramPeerId(
    typeof chatOrPeerId === "string" ? chatOrPeerId : chatOrPeerId?.id
  );
  if (!id) return false;
  const allowed = normalizeAllowedChatsList(telegramGuard.allowedChats);
  return allowed.some((c) => c.id === id);
}

/**
 * Extract lowercase subreddit name from a Reddit URL, ignoring meta feeds.
 */
const REDDIT_META_FEEDS = new Set(["all", "popular", "home", "random", "friends", "mod", "saved"]);

export function extractRedditSubreddit(rawUrl) {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return null;
  if (!siteMatchesHost("reddit.com", parsed.host)) return null;
  const m = parsed.pathname.match(/^\/r\/([A-Za-z0-9_]{2,32})(?:\/|$)/);
  if (!m) return null;
  const sub = m[1].toLowerCase();
  if (REDDIT_META_FEEDS.has(sub)) return null;
  return sub;
}

export function isRedditOver18Url(rawUrl) {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed || !siteMatchesHost("reddit.com", parsed.host)) return false;
  if (parsed.pathname === "/over18" || parsed.pathname.startsWith("/over18/")) return true;
  return /[?&]over18=1(?:&|$)/i.test(parsed.search || "");
}

export function isPixivR18Url(rawUrl) {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed || !siteMatchesHost("pixiv.net", parsed.host)) return false;
  const full = `${parsed.pathname}${parsed.search}`.toLowerCase();
  if (/mode=r18(?:&|$)/.test(full)) return true;
  if (/\/tags\/[^/]*\/r-?18(?:\/|$|\?)/.test(full)) return true;
  if (/\/r-?18(?:\/|$|\?)/.test(parsed.pathname.toLowerCase())) return true;
  return false;
}

/**
 * Build a portable, cross-device JSON snapshot (safe for macOS, Windows, Edge Android, Firefox).
 */
export function buildPortableExport({
  guardState = {},
  localRules = [],
  telegramGuard = null,
  mixedSiteNsfw = null,
  exportedAt = Date.now()
} = {}) {
  const tg = {
    ...DEFAULT_TELEGRAM_GUARD,
    ...(telegramGuard || guardState.telegramGuard || {})
  };
  tg.allowedChats = normalizeAllowedChatsList(tg.allowedChats);

  const nsfw = {
    ...DEFAULT_MIXED_SITE_NSFW,
    ...(mixedSiteNsfw || guardState.mixedSiteNsfw || {})
  };
  nsfw.strictTopics = normalizeBrainList(nsfw.strictTopics, { maxItems: 30, maxLen: 80 });
  nsfw.allowedContextNotes = normalizeBrainList(nsfw.allowedContextNotes, { maxItems: 20, maxLen: 100 });

  // Strip runtime-only cooldown queue state so importing onto a fresh device never carries stale timers.
  const portableGuard = {
    defaultDelaySec: Number.isFinite(guardState.defaultDelaySec) ? Math.max(0, guardState.defaultDelaySec) : 0,
    safeSearch: Boolean(guardState.safeSearch),
    youtubeRestrictedMode: ["off", "moderate", "strict"].includes(guardState.youtubeRestrictedMode)
      ? guardState.youtubeRestrictedMode
      : "off",
    visualShield: {
      enabled: Boolean(guardState.visualShield?.enabled),
      mode: guardState.visualShield?.mode === "strict" ? "strict" : "blur",
      trustedDomains: Array.isArray(guardState.visualShield?.trustedDomains)
        ? [...guardState.visualShield.trustedDomains]
        : []
    },
    scopedRules: Array.isArray(guardState.scopedRules)
      ? guardState.scopedRules.filter((r) => !(r?.scope?.type === "global" && r?.kind === "media"))
      : []
  };

  return {
    schema: PORTABLE_EXPORT_SCHEMA,
    exportedAt,
    guardState: portableGuard,
    localRules: Array.isArray(localRules)
      ? localRules.filter((r) => r && r.hostPattern !== "*")
      : [],
    mixedSiteNsfw: nsfw,
    telegramGuard: tg
  };
}

export function buildCoreVetoWebRulesExport({ guardState, localExtras = {}, exportedAt = Date.now() } = {}) {
  const dedupSort = (arr) =>
    Array.from(new Set(Array.isArray(arr) ? arr.map((s) => String(s || "").trim()).filter(Boolean) : [])).sort();
  const cleanCascade = (arr) =>
    Array.from(
      new Set(
        Array.isArray(arr)
          ? arr
              .map((s) => String(s || "").trim().toLowerCase())
              .filter((s) => s && s !== "*" && !/\s/.test(s))
          : []
      )
    ).sort();
  const cascadeBlockedSites = cleanCascade(localExtras.cascadeBlockedSites);
  const unionBlocked = dedupSort([...(Array.isArray(localExtras.blockedHosts) ? localExtras.blockedHosts : []), ...cascadeBlockedSites]);
  return {
    format: "coreveto-web-rules",
    schemaVersion: 1,
    exportedAt: new Date(exportedAt).toISOString(),
    blockedSites: unionBlocked,
    blockedDomains: unionBlocked,
    cascadeBlockedSites,
    allowedSites: dedupSort(localExtras.allowedPatterns),
    allowedWebPatterns: dedupSort(localExtras.allowedPatterns),
    blockedKeywords: dedupSort(localExtras.blockedKeywords),
    ignoredKeywords: dedupSort(localExtras.ignoredKeywords),
    safeSearch: Boolean(guardState?.safeSearch),
    safeSearchEnforced: Boolean(guardState?.safeSearch),
    youtubeMode: guardState?.youtubeRestrictedMode || "off",
    contextBrainEnabled: guardState?.mixedSiteNsfw?.enabled !== false,
    brainStrictTopics: normalizeBrainList(guardState?.mixedSiteNsfw?.strictTopics),
    brainAllowedContextNotes: normalizeBrainList(guardState?.mixedSiteNsfw?.allowedContextNotes)
  };
}

/**
 * Anti-cheat import merger:
 *   - Tightening changes apply immediately.
 *   - Loosening changes (disabling guards, lowering delay, adding chats to an
 *     already-locked Telegram allowlist, removing block rules) are queued through `proposeFn`.
 */
export function mergePortableImport({
  payload,
  currentGuardState,
  currentLocalRules = [],
  proposeFn = null,
  applyDirectFn = null
} = {}) {
  const isCompanionSchema = payload && typeof payload === "object" && payload.schema === PORTABLE_EXPORT_SCHEMA;
  const isWebRulesSchema = payload && typeof payload === "object" && payload.format === "coreveto-web-rules";
  if (!isCompanionSchema && !isWebRulesSchema) {
    return {
      ok: false,
      error: `Invalid export schema. Expected "${PORTABLE_EXPORT_SCHEMA}" or "coreveto-web-rules".`,
      appliedImmediately: [],
      queuedForCooldown: [],
      rejected: []
    };
  }

  // Support cross-platform Android CoreDPC / macOS / Windows `coreveto-web-rules` JSON directly
  if (isWebRulesSchema) {
    const appliedImmediately = [];
    const queuedForCooldown = [];
    const rejected = [];
    const applyOrRecord = (mutation, label) => {
      if (typeof applyDirectFn === "function") applyDirectFn(mutation);
      appliedImmediately.push(label);
    };
    const routeMutation = (mutation, isTightening, label) => {
      if (isTightening) {
        applyOrRecord(mutation, label);
      } else if (typeof proposeFn === "function") {
        const res = proposeFn(mutation);
        if (res?.status === "applied") appliedImmediately.push(label);
        else queuedForCooldown.push(label);
      } else {
        queuedForCooldown.push(label);
      }
    };
    const cleanStrList = (arr) =>
      Array.isArray(arr)
        ? Array.from(new Set(arr.map((s) => String(s || "").trim()).filter(Boolean)))
        : [];
    const normalizeHostEntry = (d) => {
      const parsed = parseHttpUrl(d);
      const h = normalizeHost(parsed ? parsed.host : d);
      return h.startsWith("www.") && h.length > 4 ? h.slice(4) : h;
    };
    const hasCascadeKey =
      Object.prototype.hasOwnProperty.call(payload, "cascadeBlockedSites") ||
      Object.prototype.hasOwnProperty.call(payload, "fleeHosts") ||
      Object.prototype.hasOwnProperty.call(payload, "fleeDomains");
    const cascadeBlockedSites = hasCascadeKey
      ? cleanStrList(
          Object.prototype.hasOwnProperty.call(payload, "cascadeBlockedSites")
            ? payload.cascadeBlockedSites
            : [
                ...(Array.isArray(payload.fleeHosts) ? payload.fleeHosts : []),
                ...(Array.isArray(payload.fleeDomains) ? payload.fleeDomains : [])
              ]
        )
          .map(normalizeHostEntry)
          .filter((d) => d && d !== "*")
      : null;
    const directBlockedHosts = cleanStrList(payload.blockedDomains || payload.blockedSites)
      .map(normalizeHostEntry)
      .filter((d) => d && d !== "*");
    const blockedHosts = Array.from(
      new Set([...directBlockedHosts, ...(cascadeBlockedSites || [])])
    ).sort();
    const blockedKeywords = cleanStrList(payload.blockedKeywords);
    const ignoredKeywords = cleanStrList(payload.ignoredKeywords);
    const allowedPatterns = cleanStrList(payload.allowedWebPatterns || payload.allowedDomains || payload.allowedSites);
    const strictTopics = cleanStrList(payload.brainStrictTopics);
    const contextNotes = cleanStrList(payload.brainAllowedContextNotes);
    if (strictTopics.length > 0) {
      applyOrRecord({ operation: "add_brain_strict_topics", topics: strictTopics }, `strictTopics:+${strictTopics.length}`);
    }
    if (contextNotes.length > 0) {
      routeMutation({ operation: "add_brain_context_notes", notes: contextNotes }, false, `contextNotes:+${contextNotes.length}`);
    }
    const importedSafeSearch =
      typeof payload.safeSearch === "boolean"
        ? payload.safeSearch
        : (typeof payload.safeSearchEnforced === "boolean" ? payload.safeSearchEnforced : undefined);
    if (typeof importedSafeSearch === "boolean") {
      const curSS = Boolean(currentGuardState?.safeSearch);
      if (importedSafeSearch !== curSS) {
        routeMutation(
          { operation: "set_safe_search", enabled: importedSafeSearch },
          importedSafeSearch === true,
          `safeSearch:${importedSafeSearch}`
        );
      }
    }
    if (payload.youtubeMode === "off" || payload.youtubeMode === "moderate" || payload.youtubeMode === "strict") {
      const rank = { off: 0, moderate: 1, strict: 2 };
      const curYT = currentGuardState?.youtubeRestrictedMode || "off";
      if (payload.youtubeMode !== curYT) {
        routeMutation(
          { operation: "set_youtube_restricted", mode: payload.youtubeMode },
          (rank[payload.youtubeMode] || 0) >= (rank[curYT] || 0),
          `youtubeMode:${payload.youtubeMode}`
        );
      }
    }
    if (blockedHosts.length > 0) appliedImmediately.push(`blockedHosts:${blockedHosts.length}`);
    if (allowedPatterns.length > 0) appliedImmediately.push(`allowedPatterns:${allowedPatterns.length}`);
    if (blockedKeywords.length > 0) appliedImmediately.push(`blockedKeywords:${blockedKeywords.length}`);
    if (ignoredKeywords.length > 0) appliedImmediately.push(`ignoredKeywords:${ignoredKeywords.length}`);
    return {
      ok: true,
      appliedImmediately,
      queuedForCooldown,
      rejected,
      importedLocalRules: [],
      importedExtras: { blockedHosts, cascadeBlockedSites, allowedPatterns, blockedKeywords, ignoredKeywords },
      summary: `Imported coreveto-web-rules: ${blockedHosts.length} sites, ${allowedPatterns.length} allowed, ${blockedKeywords.length} keywords, ${strictTopics.length} blocked topics`
    };
  }

  const appliedImmediately = [];
  const queuedForCooldown = [];
  const rejected = [];

  const applyOrRecord = (mutation, label) => {
    if (typeof applyDirectFn === "function") {
      applyDirectFn(mutation);
    }
    appliedImmediately.push(label);
  };

  const routeMutation = (mutation, isTightening, label) => {
    if (isTightening) {
      applyOrRecord(mutation, label);
    } else if (typeof proposeFn === "function") {
      const res = proposeFn(mutation);
      if (res?.status === "applied") {
        appliedImmediately.push(label);
      } else {
        queuedForCooldown.push(label);
      }
    } else {
      queuedForCooldown.push(label);
    }
  };

  // 1. Delay
  const curDelay = Number(currentGuardState?.defaultDelaySec || 0);
  const nextDelay = Number(payload.guardState?.defaultDelaySec);
  if (Number.isFinite(nextDelay) && nextDelay >= 0 && nextDelay !== curDelay) {
    routeMutation(
      { operation: "set_default_delay", delaySec: nextDelay },
      nextDelay > curDelay,
      `delay:${curDelay}->${nextDelay}`
    );
  }

  // 2. SafeSearch
  if (typeof payload.guardState?.safeSearch === "boolean") {
    const cur = Boolean(currentGuardState?.safeSearch);
    const next = payload.guardState.safeSearch;
    if (cur !== next) {
      routeMutation({ operation: "set_safe_search", enabled: next }, next && !cur, `safeSearch:${next}`);
    }
  }

  // 3. YouTube Restricted Mode
  const ytRank = { off: 0, moderate: 1, strict: 2 };
  const nextYt = payload.guardState?.youtubeRestrictedMode;
  if (nextYt && ytRank[nextYt] !== undefined) {
    const curYt = currentGuardState?.youtubeRestrictedMode || "off";
    if (nextYt !== curYt) {
      routeMutation(
        { operation: "set_youtube_restricted", mode: nextYt },
        ytRank[nextYt] > (ytRank[curYt] ?? 0),
        `youtubeRestricted:${nextYt}`
      );
    }
  }

  // 4. Mixed-site NSFW Shield
  if (payload.mixedSiteNsfw && typeof payload.mixedSiteNsfw === "object") {
    const curNsfw = { ...DEFAULT_MIXED_SITE_NSFW, ...(currentGuardState?.mixedSiteNsfw || {}) };
    const tightPatch = {};
    const loosePatch = {};
    for (const key of Object.keys(DEFAULT_MIXED_SITE_NSFW)) {
      if (typeof payload.mixedSiteNsfw[key] === "boolean" && payload.mixedSiteNsfw[key] !== Boolean(curNsfw[key])) {
        if (payload.mixedSiteNsfw[key]) tightPatch[key] = true;
        else loosePatch[key] = false;
      }
    }
    if (Object.keys(tightPatch).length > 0) {
      applyOrRecord({ operation: "set_mixed_site_nsfw", patch: tightPatch }, `mixedSiteNsfw:+${Object.keys(tightPatch).join(",")}`);
    }
    if (Object.keys(loosePatch).length > 0) {
      routeMutation({ operation: "set_mixed_site_nsfw", patch: loosePatch }, false, `mixedSiteNsfw:-${Object.keys(loosePatch).join(",")}`);
    }

    if (Array.isArray(payload.mixedSiteNsfw.strictTopics)) {
      const curStrict = normalizeBrainList(curNsfw.strictTopics, { maxItems: 30, maxLen: 80 });
      const nextStrict = normalizeBrainList(payload.mixedSiteNsfw.strictTopics, { maxItems: 30, maxLen: 80 });
      const curSet = new Set(curStrict);
      const nextSet = new Set(nextStrict);
      const addedStrict = nextStrict.filter((t) => !curSet.has(t));
      const removedStrict = curStrict.filter((t) => !nextSet.has(t));
      if (addedStrict.length > 0) {
        applyOrRecord(
          { operation: "add_brain_strict_topics", topics: addedStrict },
          `brainStrict:+${addedStrict.length}`
        );
      }
      if (removedStrict.length > 0) {
        routeMutation(
          { operation: "remove_brain_strict_topics", topics: removedStrict },
          false,
          `brainStrict:-${removedStrict.length}`
        );
      }
    }

    if (Array.isArray(payload.mixedSiteNsfw.allowedContextNotes)) {
      const curNotes = normalizeBrainList(curNsfw.allowedContextNotes, { maxItems: 20, maxLen: 100 });
      const nextNotes = normalizeBrainList(payload.mixedSiteNsfw.allowedContextNotes, { maxItems: 20, maxLen: 100 });
      const curSet = new Set(curNotes);
      const nextSet = new Set(nextNotes);
      const removedNotes = curNotes.filter((n) => !nextSet.has(n));
      const addedNotes = nextNotes.filter((n) => !curSet.has(n));
      if (removedNotes.length > 0) {
        applyOrRecord(
          { operation: "remove_brain_context_notes", notes: removedNotes },
          `brainContext:-${removedNotes.length}`
        );
      }
      if (addedNotes.length > 0) {
        routeMutation(
          { operation: "add_brain_context_notes", notes: addedNotes },
          false,
          `brainContext:+${addedNotes.length}`
        );
      }
    }
  }

  // 5. Telegram Guard (anti-cheat allowlist diff)
  if (payload.telegramGuard && typeof payload.telegramGuard === "object") {
    const curTg = { ...DEFAULT_TELEGRAM_GUARD, ...(currentGuardState?.telegramGuard || {}) };
    const curChats = normalizeAllowedChatsList(curTg.allowedChats);
    const nextChats = normalizeAllowedChatsList(payload.telegramGuard.allowedChats);
    const boolKeys = [
      "enabled", "lockContentFilter", "hideGlobalSearch",
      "blockUnofficialViewers", "blockForwardedMedia", "blockVideoPlayback",
      "blockUnapprovedMiniApps"
    ];

    const tightPatch = {};
    const loosePatch = {};
    for (const k of boolKeys) {
      if (typeof payload.telegramGuard[k] === "boolean" && payload.telegramGuard[k] !== Boolean(curTg[k])) {
        if (payload.telegramGuard[k]) tightPatch[k] = true;
        else loosePatch[k] = false;
      }
    }
    if (Object.keys(tightPatch).length > 0) {
      applyOrRecord({ operation: "set_telegram_guard", patch: tightPatch }, `telegram:+${Object.keys(tightPatch).join(",")}`);
    }
    if (Object.keys(loosePatch).length > 0) {
      routeMutation({ operation: "set_telegram_guard", patch: loosePatch }, false, `telegram:-${Object.keys(loosePatch).join(",")}`);
    }

    const nextAllowEnabled = typeof payload.telegramGuard.allowlistEnabled === "boolean"
      ? payload.telegramGuard.allowlistEnabled
      : curTg.allowlistEnabled;

    if (!curTg.allowlistEnabled && nextAllowEnabled) {
      // Initial lock-in with snapshot = tightening!
      applyOrRecord(
        { operation: "set_telegram_allowlist", enabled: true, allowedChats: nextChats },
        `telegramAllowlist:lock(${nextChats.length})`
      );
    } else if (curTg.allowlistEnabled && !nextAllowEnabled) {
      routeMutation(
        { operation: "set_telegram_allowlist", enabled: false, allowedChats: curChats },
        false,
        "telegramAllowlist:unlock"
      );
    } else if (curTg.allowlistEnabled && nextAllowEnabled) {
      const curIds = new Set(curChats.map((c) => c.id));
      const nextIds = new Set(nextChats.map((c) => c.id));
      const removed = curChats.filter((c) => !nextIds.has(c.id));
      const added = nextChats.filter((c) => !curIds.has(c.id));
      if (removed.length > 0) {
        applyOrRecord(
          { operation: "remove_telegram_allowed_chats", peerIds: removed.map((c) => c.id) },
          `telegramAllowlist:remove(${removed.length})`
        );
      }
      if (added.length > 0) {
        routeMutation(
          { operation: "add_telegram_allowed_chats", chats: added },
          false,
          `telegramAllowlist:add(${added.length})`
        );
      }
    } else if (!curTg.allowlistEnabled && Array.isArray(payload.telegramGuard.allowedChats)) {
      // Not locked yet — safe to pre-populate chat list
      applyOrRecord(
        { operation: "set_telegram_allowlist", enabled: false, allowedChats: nextChats },
        `telegramAllowlist:draft(${nextChats.length})`
      );
    }
  }

  // 6. Scoped rules (reject global wildcard media)
  const incomingRules = Array.isArray(payload.guardState?.scopedRules) ? payload.guardState.scopedRules : [];
  const existingRuleIds = new Set((currentGuardState?.scopedRules || []).map((r) => r.id));
  for (const rule of incomingRules) {
    if (!rule || typeof rule !== "object") continue;
    if (String(rule.scope?.value || "").trim() === "*" || (rule.scope?.type === "global" && rule.kind === "media")) {
      rejected.push(`global_media_rule:${rule.id || "unnamed"}`);
      continue;
    }
    if (rule.id && existingRuleIds.has(rule.id)) continue;
    const isTight = rule.action === "block" || rule.action === "hide";
    routeMutation({ operation: "add_scoped_rule", rule }, isTight, `scopedRule:${rule.id || rule.scope?.value || "rule"}`);
  }

  // 7. Local cosmetic/media rules (filter out global "*")
  const existingLocalKeys = new Set(
    (currentLocalRules || []).map((r) => `${normalizeHost(r.hostPattern)}|${r.action}|${(r.cssSelectors || []).join(",")}`)
  );
  const importedLocalRules = [];
  for (const rule of (Array.isArray(payload.localRules) ? payload.localRules : [])) {
    if (!rule || !rule.hostPattern || String(rule.hostPattern).trim() === "*") {
      rejected.push(`localRule:${rule?.hostPattern || "invalid"}`);
      continue;
    }
    const key = `${normalizeHost(rule.hostPattern)}|${rule.action}|${(rule.cssSelectors || []).join(",")}`;
    if (existingLocalKeys.has(key)) continue;
    existingLocalKeys.add(key);
    importedLocalRules.push(rule);
    appliedImmediately.push(`localRule:${rule.hostPattern}:${rule.action}`);
  }

  return {
    ok: true,
    appliedImmediately,
    queuedForCooldown,
    rejected,
    importedLocalRules,
    summary: `Applied ${appliedImmediately.length}, queued ${queuedForCooldown.length}, rejected ${rejected.length}`
  };
}

// ---------------------------------------------------------------------------
// Smart Local Brain & Anti-Bypass Signals (Zero extra permissions / Zero bloat)
// ---------------------------------------------------------------------------

/** Pure-adult media CDNs & leak hosts. NEVER include general hosts (mega.nz, gofile.io, linktr.ee). */
export const PURE_ADULT_MEDIA_CDNS = [
  "redgifs.com",
  "erome.com",
  "bunkr.si",
  "bunkr.cr",
  "bunkr.sk",
  "bunkr.su",
  "bunkr.ph",
  "bunkrr.su",
  "phncdn.com",
  "xvideos-cdn.com",
  "xhcdn.com",
  "pornhub.com",
  "xhamster.com",
  "xnxx-cdn.com",
  "spankbang.com",
  "eporner.com",
  "coomer.su",
  "coomer.party",
  "kemono.su",
  "fapello.com",
  "rule34.xxx",
  "gelbooru.com",
  "nhentai.net"
];

/** Pure-adult outbound destination hosts (clean-text promo funnel detection). */
export const PURE_ADULT_OUTBOUND_HOSTS = [
  "onlyfans.com",
  "fansly.com",
  "chaturbate.com",
  "stripchat.com",
  "bongacams.com",
  "cam4.com",
  "myfreecams.com",
  "manyvids.com",
  "loyalfans.com",
  "justfor.fans",
  "fancentro.com",
  "pornhub.com",
  "xvideos.com",
  "xnxx.com",
  "redgifs.com",
  "erome.com",
  "bunkr.si",
  "bunkr.cr",
  "bunkrr.su"
];

/** General-purpose funnel hosts: NEVER auto-block, ONLY wake Brain-Gated Visual Shield. */
export const SOFT_FUNNEL_HOSTS = [
  "linktr.ee",
  "beacons.ai",
  "allmylinks.com",
  "hoo.be",
  "campsite.bio",
  "carrd.co",
  "mega.nz",
  "gofile.io",
  "t.me"
];

/** Mixed/social/image hosts where Brain-Gated Visual Shield stays awake automatically. */
export const MIXED_VISUAL_WAKE_HOSTS = [
  "reddit.com",
  "i.redd.it",
  "v.redd.it",
  "x.com",
  "twitter.com",
  "instagram.com",
  "tiktok.com",
  "facebook.com",
  "bsky.app",
  "tumblr.com",
  "deviantart.com",
  "pixiv.net",
  "twitch.tv",
  "web.telegram.org",
  "webk.telegram.org",
  "webz.telegram.org",
  "weba.telegram.org",
  "imgur.com",
  "4chan.org",
  "boards.4chan.org",
  "vk.com",
  "pinterest.com",
  "threads.net"
];

/** Skeptical TLDs used STRICTLY as a soft Visual Shield wake signal (NEVER auto-block). */
export const SKEPTICAL_TLDS = [
  ".xyz", ".top", ".cam", ".cfd", ".cyou", ".icu", ".vip",
  ".xxx", ".porn", ".sex", ".adult", ".sexy"
];

export const AI_CHAT_PROMPT_HOSTS = [
  "chatgpt.com",
  "chat.openai.com",
  "claude.ai",
  "grok.com",
  "gemini.google.com",
  "copilot.microsoft.com",
  "poe.com",
  "perplexity.ai",
  "character.ai",
  "civitai.com",
  "janitorai.com",
  "crushon.ai",
  "spicychat.ai",
  "chub.ai"
];

export const AI_CHAT_CODING_HOSTS = [
  "chatgpt.com",
  "chat.openai.com",
  "claude.ai",
  "gemini.google.com",
  "copilot.microsoft.com",
  "perplexity.ai"
];

function decodeURIComponentSafe(val) {
  try { return decodeURIComponent(String(val || "")); } catch { return String(val || ""); }
}

function getQueryParamValue(search, keyName) {
  if (!search || search.length < 2) return "";
  const raw = search.startsWith("?") ? search.slice(1) : search;
  for (const pair of raw.split("&")) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const k = decodeURIComponentSafe(pair.slice(0, eq)).toLowerCase();
    if (k === keyName) return decodeURIComponentSafe(pair.slice(eq + 1));
  }
  return "";
}

function stripGoogleTranslateParams(search) {
  if (!search || search.length < 2) return "";
  const raw = search.startsWith("?") ? search.slice(1) : search;
  const kept = [];
  for (const pair of raw.split("&")) {
    if (!pair) continue;
    const eq = pair.indexOf("=");
    const k = decodeURIComponentSafe(eq === -1 ? pair : pair.slice(0, eq)).toLowerCase();
    if (k.startsWith("_x_tr_")) continue;
    kept.push(pair);
  }
  return kept.length > 0 ? `?${kept.join("&")}` : "";
}

function unwrapProxyOnce(rawUrl) {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return null;
  const host = parsed.host;
  const path = parsed.pathname || "/";
  const search = parsed.search || "";

  // 1. Google Translate proxy host (*.translate.goog)
  if (host.endsWith(".translate.goog")) {
    const sub = host.slice(0, -".translate.goog".length);
    if (sub) {
      const placeholder = "\u0000";
      const realHost = normalizeHost(sub.split("--").join(placeholder).replace(/-/g, ".").split(placeholder).join("-"));
      if (realHost && realHost.includes(".")) {
        const cleanSearch = stripGoogleTranslateParams(search);
        return {
          unwrappedUrl: `https://${realHost}${path}${cleanSearch}`,
          unwrappedHost: realHost,
          proxyKind: "translate_goog"
        };
      }
    }
  }

  // 2. translate.google.com/translate?u=...
  if (host === "translate.google.com" && path.startsWith("/translate")) {
    const inner = getQueryParamValue(search, "u");
    const ip = parseHttpUrl(inner);
    if (ip) {
      return { unwrappedUrl: ip.normalizedUrl, unwrappedHost: ip.host, proxyKind: "google_translate" };
    }
  }

  // 3. Wayback Machine (web.archive.org/web/<timestamp>[flags]/<innerUrl>)
  if (host === "web.archive.org") {
    const m = path.match(/^\/web\/[0-9*]+[a-z_]*\/(https?:\/{1,2}.+)$/i);
    if (m) {
      const restored = m[1].replace(/^(https?:)\/+/i, "$1//");
      const ip = parseHttpUrl(restored + search);
      if (ip) {
        return { unwrappedUrl: ip.normalizedUrl, unwrappedHost: ip.host, proxyKind: "wayback" };
      }
    }
  }

  // 4. Archive mirrors (archive.ph / archive.is / archive.today / archive.md)
  if (host === "archive.ph" || host === "archive.is" || host === "archive.today" || host === "archive.md") {
    const qUrl = getQueryParamValue(search, "url");
    if (qUrl) {
      const ip = parseHttpUrl(qUrl);
      if (ip) return { unwrappedUrl: ip.normalizedUrl, unwrappedHost: ip.host, proxyKind: "archive" };
    }
    const pathMatch = path.match(/^\/(?:o\/[^/]+\/)?(https?:\/{1,2}.+)$/i);
    if (pathMatch) {
      const restored = pathMatch[1].replace(/^(https?:)\/+/i, "$1//");
      const ip = parseHttpUrl(restored + search);
      if (ip) return { unwrappedUrl: ip.normalizedUrl, unwrappedHost: ip.host, proxyKind: "archive" };
    }
  }

  // 5. Google AMP (www.google.com/amp/s/<host/path> or /amp/<host/path>)
  if ((host === "google.com" || host === "www.google.com") && path.startsWith("/amp/")) {
    const ampMatch = path.match(/^\/amp\/(?:s\/)?([^/]+\.[^/]+(?:\/.*)?)$/i);
    if (ampMatch) {
      const ip = parseHttpUrl(`https://${ampMatch[1]}${search}`);
      if (ip) return { unwrappedUrl: ip.normalizedUrl, unwrappedHost: ip.host, proxyKind: "google_amp" };
    }
  }

  // 6. Reader proxies (r.jina.ai / 12ft.io)
  if (host === "r.jina.ai" || host === "12ft.io") {
    if (host === "12ft.io" && path.startsWith("/proxy")) {
      const q = getQueryParamValue(search, "q");
      const ip = parseHttpUrl(q);
      if (ip) return { unwrappedUrl: ip.normalizedUrl, unwrappedHost: ip.host, proxyKind: "12ft" };
    }
    const stripped = decodeURIComponentSafe(path.slice(1) + search).replace(/^(https?:)\/+/i, "$1//");
    const ip = parseHttpUrl(stripped);
    if (ip && stripped.match(/^https?:\/\//i)) {
      return { unwrappedUrl: ip.normalizedUrl, unwrappedHost: ip.host, proxyKind: host };
    }
  }

  return null;
}

/**
 * Unwrap Translate / Wayback / archive.ph / AMP / reader proxies up to depth 2.
 * Returns `{ unwrappedUrl, unwrappedHost, proxyKind }` or `null`.
 */
export function unwrapProxyUrl(rawUrl) {
  let current = rawUrl;
  let result = null;
  for (let depth = 0; depth < 2; depth++) {
    const next = unwrapProxyOnce(current);
    if (!next || next.unwrappedUrl === current) break;
    result = next;
    current = next.unwrappedUrl;
  }
  return result;
}

/**
 * Detect embedded media resources hosted on known pure-adult CDNs or leak lockers.
 */
export function detectAdultMediaCdn(mediaUrls, currentPageHost = "") {
  if (!Array.isArray(mediaUrls) || mediaUrls.length === 0) {
    return { matched: false };
  }
  const pageHost = normalizeHost(currentPageHost);
  for (const raw of mediaUrls) {
    if (!raw || typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) continue;
    const parsed = parseHttpUrl(trimmed);
    if (!parsed) continue;
    if (PURE_ADULT_MEDIA_CDNS.some((cdn) => siteMatchesHost(cdn, parsed.host))) {
      return {
        matched: true,
        cdnHost: parsed.host,
        url: trimmed,
        sameHost: pageHost === parsed.host
      };
    }
  }
  return { matched: false };
}

/**
 * Analyze outbound links for clean-text adult promo funnels.
 * Pure-adult outbound targets -> "block". General link hubs (Linktree/mega/t.me) -> "wake_visual".
 */
export function analyzeOutboundLinks(hrefs, currentPageHost = "") {
  if (!Array.isArray(hrefs) || hrefs.length === 0) {
    return { action: "clean", adultLinks: [], softFunnelCount: 0 };
  }
  const adultLinks = [];
  let softFunnelCount = 0;
  const pageHost = normalizeHost(currentPageHost);

  for (const raw of hrefs) {
    if (!raw || typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) continue;
    const parsed = parseHttpUrl(trimmed);
    if (!parsed) continue;
    if (pageHost && parsed.host === pageHost) continue;

    if (PURE_ADULT_OUTBOUND_HOSTS.some((d) => siteMatchesHost(d, parsed.host))) {
      if (!adultLinks.includes(parsed.host)) adultLinks.push(parsed.host);
      continue;
    }
    if (SOFT_FUNNEL_HOSTS.some((d) => siteMatchesHost(d, parsed.host))) {
      if (parsed.host === "t.me" || siteMatchesHost("t.me", parsed.host)) {
        // Only count t.me invite/channel links as soft funnel signal
        if (/^\/(\+|joinchat\/|s\/)/i.test(parsed.pathname || "")) {
          softFunnelCount += 1;
        }
      } else {
        softFunnelCount += 1;
      }
    }
  }

  if (adultLinks.length > 0) {
    return { action: "block", adultLinks, softFunnelCount };
  }
  if (softFunnelCount > 0) {
    return { action: "wake_visual", adultLinks: [], softFunnelCount };
  }
  return { action: "clean", adultLinks: [], softFunnelCount: 0 };
}

function isPublicIpv4Host(rawHost) {
  const m = String(rawHost || "").match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a > 255 || b > 255 || Number(m[3]) > 255 || Number(m[4]) > 255) return false;
  if (a === 10 || a === 127 || a === 0) return false;
  if (a === 192 && b === 168) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  return true;
}

/**
 * Brain-Gated Visual Shield wake decision: keeps ONNX asleep on ordinary sites.
 */
export function shouldWakeBrainGatedVisual({
  host = "",
  url = "",
  largeImageCount = 0,
  textWordCount = 0,
  hasAgeGateText = false,
  softFunnelCount = 0,
  isTrustedDomain = false
} = {}) {
  if (isTrustedDomain) {
    return { wake: false, reason: "trusted" };
  }
  const h = normalizeHost(host || parseHttpUrl(url)?.host || "");
  if (!h) {
    return { wake: false, reason: "no_host" };
  }
  if (MIXED_VISUAL_WAKE_HOSTS.some((d) => siteMatchesHost(d, h))) {
    return { wake: true, reason: "mixed_site" };
  }
  if (largeImageCount >= 6 && textWordCount < 180) {
    return { wake: true, reason: "gallery_layout" };
  }
  if (
    hasAgeGateText ||
    softFunnelCount >= 1 ||
    SKEPTICAL_TLDS.some((tld) => h.endsWith(tld)) ||
    isPublicIpv4Host(h)
  ) {
    return { wake: true, reason: "skeptical_signal" };
  }
  return { wake: false, reason: "normal_site_asleep" };
}

const AI_CHAT_EXPLICIT_PROMPT_RE =
  /\b(nsfw\s+(?:roleplay|rp|story|chat|image|prompt|art|pic|video|gen(?:erator)?)|erotic\s+(?:story|roleplay|rp|scene|fiction)|explicit\s+(?:sex|sexual|nude|erotic)\s*(?:scene|story|roleplay|image)?|generate\s+(?:a\s+)?(?:nude|naked|porn|hentai|nsfw|topless|explicit)|undress\s+(?:her|him|this|photo|image|person)|deepfake\s+(?:nude|porn|sex)|remove\s+(?:her|his|their)\s+clothes|bypass\s+nsfw\s+filter|uncensored\s+(?:sex|porn|nsfw|erotic)|hentai\s+(?:image|story|roleplay|art)|sexting\s+roleplay|make\s+(?:her|him)\s+naked|porn\s+script)\b/i;

/**
 * Explicit-only AI-chat / image-gen prompt check.
 * Leaves ordinary coding/medical prompts ("strip whitespace", "master branch", "breast cancer") untouched.
 */
export function evaluateAiChatPrompt(text) {
  const s = String(text || "").trim();
  if (!s) return { blocked: false, match: null };
  const m = s.match(AI_CHAT_EXPLICIT_PROMPT_RE);
  if (m) {
    return { blocked: true, match: m[0].toLowerCase().slice(0, 64) };
  }
  return { blocked: false, match: null };
}

const RECENT_SEARCH_TERM_KEYS = ["query", "term", "label", "text", "value", "name"];
const RECENT_SEARCH_LIST_KEYS = ["recentSearches", "recent_searches", "items", "queries", "history"];

function extractRecentSearchTerm(entry) {
  if (typeof entry === "string") return entry;
  if (entry && typeof entry === "object") {
    for (const k of RECENT_SEARCH_TERM_KEYS) {
      if (typeof entry[k] === "string" && entry[k].trim()) return entry[k];
    }
  }
  return "";
}

/**
 * Remove ONLY blocked recent-search terms from a JSON localStorage value while
 * leaving clean searches, unknown shapes, and non-JSON strings untouched.
 */
export function scrubRecentSearchStorageValue(rawValue, isBlockedTerm) {
  if (typeof rawValue !== "string" || !rawValue.trim() || typeof isBlockedTerm !== "function") {
    return { changed: false, value: rawValue };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawValue);
  } catch {
    return { changed: false, value: rawValue };
  }

  let changed = false;
  const scrubArray = (arr) => {
    const out = [];
    for (const entry of arr) {
      const term = extractRecentSearchTerm(entry);
      if (term && isBlockedTerm(term)) {
        changed = true;
        continue;
      }
      out.push(entry);
    }
    return out;
  };

  if (Array.isArray(parsed)) {
    const next = scrubArray(parsed);
    return changed ? { changed: true, value: JSON.stringify(next) } : { changed: false, value: rawValue };
  }

  if (parsed && typeof parsed === "object") {
    const clone = { ...parsed };
    for (const key of RECENT_SEARCH_LIST_KEYS) {
      if (Array.isArray(clone[key])) {
        clone[key] = scrubArray(clone[key]);
      }
    }
    return changed ? { changed: true, value: JSON.stringify(clone) } : { changed: false, value: rawValue };
  }

  return { changed: false, value: rawValue };
}

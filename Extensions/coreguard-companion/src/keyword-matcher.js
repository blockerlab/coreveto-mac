// SPDX-License-Identifier: Apache-2.0
// Pure-JS in-browser keyword & search-query matcher for CoreVeto.
// Replaces the need for macOS Accessibility permissions for browser keyword blocking.
// Zero reliance on global `URL` so unit tests run identically in Chrome, Firefox, Node, and `jsc`.

import { normalizeHost, parseHttpUrl, siteMatchesHost } from "./url-utils.js";
import { isTrustedVisualDomain } from "./visual/trusted-domains.js";

const SEARCH_PARAM_KEYS = new Set([
  "q", "query", "search_query", "p", "k", "text", "wd", "s", "term", "keyword"
]);

const INVISIBLE_CHARS_RE = /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const COMBINING_MARKS_RE = /[\u0300-\u036f]/g;
const REGEX_CHUNK_SIZE = 120;

const CONFUSABLE_MAP = {
  "\u0430": "a", "\u0410": "a",
  "\u0435": "e", "\u0415": "e",
  "\u043E": "o", "\u041E": "o",
  "\u0440": "p", "\u0420": "p",
  "\u0441": "c", "\u0421": "c",
  "\u0445": "x", "\u0425": "x",
  "\u0456": "i", "\u0406": "i",
  "\u0443": "y", "\u0423": "y",
  "\u043A": "k", "\u041A": "k",
  "\u043C": "m", "\u041C": "m",
  "\u043D": "h", "\u041D": "h",
  "\u0442": "t", "\u0422": "t",
  "\u03B1": "a", "\u0391": "a",
  "\u03B5": "e", "\u0395": "e",
  "\u03BF": "o", "\u039F": "o",
  "\u03C1": "p", "\u03A1": "p"
};

const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLE_MAP).join("")}]`, "g");
const LEET_MAP = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" };
const LEET_RE = /[013457@$]/g;

export function stripInvisibleChars(str) {
  return String(str || "").replace(INVISIBLE_CHARS_RE, "");
}

function safeDecodeOnce(str, plusAsSpace) {
  const prepared = plusAsSpace ? String(str || "").replace(/\+/g, " ") : String(str || "");
  try {
    return decodeURIComponent(prepared);
  } catch {
    return prepared;
  }
}

export function safeDecode(str) {
  let cur = stripInvisibleChars(str);
  for (let i = 0; i < 2; i++) {
    const next = safeDecodeOnce(cur, i === 0);
    if (next === cur) break;
    cur = next;
  }
  return stripInvisibleChars(cur);
}

export function foldConfusables(str) {
  let s = stripInvisibleChars(str);
  try {
    s = s.normalize("NFKD").replace(COMBINING_MARKS_RE, "");
  } catch {
    // Fallback if runtime lacks normalize
  }
  return s.replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] || ch).toLowerCase();
}

export function foldLeetspeak(str) {
  return String(str || "").replace(LEET_RE, (ch) => LEET_MAP[ch] || ch);
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildChunkedBoundaryRegexes(tokens) {
  if (!tokens || tokens.length === 0) return [];
  // Longest tokens first so multi-word phrases/longer stems match before shorter substrings.
  const sorted = Array.from(new Set(tokens)).sort((a, b) => b.length - a.length);
  const regexes = [];
  for (let i = 0; i < sorted.length; i += REGEX_CHUNK_SIZE) {
    const chunk = sorted.slice(i, i + REGEX_CHUNK_SIZE).map((tok) => {
      const escaped = escapeRegExp(tok).replace(/\\?\s+/g, "\\s+");
      return escaped;
    });
    const source = `(^|[^\\p{L}\\p{N}])(${chunk.join("|")})(?=[^\\p{L}\\p{N}]|$)`;
    regexes.push(new RegExp(source, "giu"));
  }
  return regexes;
}

/**
 * Compile blocked and ignored keywords into batched Unicode word-boundary regexes
 * for fast repeated scanning with zero per-scan RegExp allocation.
 */
export function compileKeywordMatcher(fleeKeywords = [], ignoredKeywords = []) {
  const cleanFlee = [];
  const seenFlee = new Set();
  for (const raw of fleeKeywords || []) {
    const kw = foldConfusables(String(raw || "").trim()).replace(/\s+/g, " ");
    if (!kw || kw.length < 2 || seenFlee.has(kw)) continue;
    seenFlee.add(kw);
    cleanFlee.push(kw);
  }

  const cleanIgnored = [];
  const seenIgnored = new Set();
  for (const raw of ignoredKeywords || []) {
    const ig = foldConfusables(String(raw || "").trim()).replace(/\s+/g, " ");
    if (!ig || seenIgnored.has(ig)) continue;
    seenIgnored.add(ig);
    cleanIgnored.push(ig);
  }

  const leetFlee = cleanFlee.filter((kw) => kw.length >= 4);
  return {
    fleeCount: cleanFlee.length,
    ignoredCount: cleanIgnored.length,
    fleeRegexes: buildChunkedBoundaryRegexes(cleanFlee),
    leetRegexes: buildChunkedBoundaryRegexes(leetFlee),
    ignoredRegexes: buildChunkedBoundaryRegexes(cleanIgnored)
  };
}

/**
 * Redact ONLY word-bounded occurrences of `ignoredKeywords` with a space,
 * preventing an ignored word from disabling blocking across an entire page or search query.
 */
export function redactIgnored(compiled, text) {
  let out = String(text || "");
  if (!out || !compiled || compiled.ignoredRegexes.length === 0) return out;
  for (const re of compiled.ignoredRegexes) {
    re.lastIndex = 0;
    out = out.replace(re, "$1 ");
  }
  return out;
}

function scanRegexes(regexes, haystack, distinctSet, state) {
  for (const re of regexes) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(haystack)) !== null) {
      const hit = String(m[2] || "").replace(/\s+/g, " ").toLowerCase();
      if (hit) {
        if (!state.firstKeyword) state.firstKeyword = hit;
        distinctSet.add(hit);
        state.totalMatches += 1;
      }
      // Advance past zero-width edge if needed
      if (m[0].length === 0) re.lastIndex += 1;
    }
  }
}

/**
 * Scan normalized text against a precompiled keyword matcher across raw, confusable-folded,
 * and conservative (`>= 4`-char) leetspeak-folded variants.
 */
export function matchCompiledText(compiled, rawText) {
  if (!compiled || compiled.fleeCount === 0) {
    return { matched: false, keyword: null, distinctMatches: [], totalMatches: 0 };
  }
  const decoded = safeDecode(rawText);
  if (!decoded.trim()) {
    return { matched: false, keyword: null, distinctMatches: [], totalMatches: 0 };
  }

  const base = redactIgnored(compiled, foldConfusables(decoded));
  const distinct = new Set();
  const state = { firstKeyword: null, totalMatches: 0 };

  scanRegexes(compiled.fleeRegexes, base, distinct, state);

  // Conservative leetspeak pass only for keywords >= 4 chars (avoids "a55" -> "ass" noise on hex/IDs).
  if (compiled.leetRegexes.length > 0) {
    const leet = foldLeetspeak(base);
    if (leet !== base) {
      scanRegexes(compiled.leetRegexes, leet, distinct, state);
    }
  }

  return {
    matched: state.totalMatches > 0,
    keyword: state.firstKeyword,
    distinctMatches: Array.from(distinct),
    totalMatches: state.totalMatches
  };
}

/**
 * Extract 2x URL-decoded search query values and decoded path/hash from a URL.
 */
export function extractDecodedSearchQueries(rawUrl) {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return { queries: [], decodedUrl: safeDecode(rawUrl) };

  const queries = [];
  const rawSearch = parsed.search && parsed.search.startsWith("?") ? parsed.search.slice(1) : "";
  if (rawSearch) {
    for (const pair of rawSearch.split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      const key = (eq === -1 ? pair : pair.slice(0, eq)).toLowerCase();
      const val = eq === -1 ? "" : pair.slice(eq + 1);
      if (SEARCH_PARAM_KEYS.has(key) && val) {
        queries.push(safeDecode(val));
      }
    }
  }
  const decodedUrl = `${parsed.scheme}://${parsed.host}${safeDecode(parsed.pathname)}${safeDecode(parsed.search)}${safeDecode(parsed.hash)}`;
  return { queries, decodedUrl };
}

/**
 * Backwards-compatible single-call helper with Unicode word boundaries, confusable folding,
 * token-level ignoredKeywords redaction, and conservative >=4-char leetspeak resistance.
 */
export function matchKeywordInText(text, keywords, ignoredKeywords = []) {
  const compiled = compileKeywordMatcher(keywords, ignoredKeywords);
  const res = matchCompiledText(compiled, text);
  return {
    matched: res.matched,
    keyword: res.keyword,
    ignoredBy: null,
    distinctMatches: res.distinctMatches,
    totalMatches: res.totalMatches
  };
}

/**
 * Evaluate full in-browser keyword policy with weighted risk scoring:
 * - High-intent channels (`search_query`, `typed_input`, `url_and_title`, `meta_and_headings`): 1 hit blocks immediately.
 * - `page_body`: skipped on trusted work/docs/dev domains; on normal pages requires
 *   >= `bodyMinDistinct` distinct keywords (default 2) OR >= `bodyMinTotal` total hits (default 3).
 * - Non-HTTP(S) URLs (`chrome-extension://`, `edge://`, `about:`, `file://`) are never auto-blocked.
 */
export function evaluateKeywordPolicy({
  url = "",
  title = "",
  headings = "",
  metaDescription = "",
  bodySample = "",
  typedInput = "",
  allowedDomains = [],
  fleeKeywords = [],
  ignoredKeywords = [],
  bodyMinDistinct = 2,
  bodyMinTotal = 3
} = {}) {
  if (!Array.isArray(fleeKeywords) || fleeKeywords.length === 0) {
    return { blocked: false, keyword: null, ignoredBy: null, matchedIn: null, reason: "No keywords configured." };
  }

  const trimmedUrl = String(url || "").trim();
  const parsed = parseHttpUrl(trimmedUrl);
  if (trimmedUrl && !parsed) {
    return {
      blocked: false,
      keyword: null,
      ignoredBy: null,
      matchedIn: null,
      reason: "Non-HTTP(S) page exempted from keyword auto-block."
    };
  }

  if (parsed) {
    for (const d of allowedDomains || []) {
      const clean = normalizeHost(d);
      if (clean && clean !== "*" && siteMatchesHost(clean, parsed.host)) {
        return {
          blocked: false,
          keyword: null,
          ignoredBy: clean,
          matchedIn: null,
          reason: `Domain "${parsed.host}" is exempted by allowedDomains (${clean}).`
        };
      }
    }
  }

  const compiled = compileKeywordMatcher(fleeKeywords, ignoredKeywords);
  const { queries, decodedUrl } = extractDecodedSearchQueries(trimmedUrl);
  const highIntentChannels = [
    ["search_query", queries.join(" ")],
    ["typed_input", typedInput],
    ["url_and_title", `${decodedUrl} ${title || ""}`],
    ["meta_and_headings", `${metaDescription || ""} ${headings || ""}`]
  ];

  for (const [channel, text] of highIntentChannels) {
    if (!text || !String(text).trim()) continue;
    const res = matchCompiledText(compiled, text);
    if (res.matched) {
      return {
        blocked: true,
        keyword: res.keyword,
        ignoredBy: null,
        matchedIn: channel,
        distinctMatches: res.distinctMatches,
        totalMatches: res.totalMatches,
        reason: `Blocked keyword "${res.keyword}" matched in ${channel}.`
      };
    }
  }

  if (bodySample && String(bodySample).trim()) {
    if (parsed && isTrustedVisualDomain(parsed.host, allowedDomains, [])) {
      return {
        blocked: false,
        keyword: null,
        ignoredBy: parsed.host,
        matchedIn: null,
        reason: `Incidental body-text keyword scanning skipped on trusted domain "${parsed.host}".`
      };
    }

    const bodyRes = matchCompiledText(compiled, bodySample);
    if (bodyRes.matched) {
      if (bodyRes.distinctMatches.length >= bodyMinDistinct || bodyRes.totalMatches >= bodyMinTotal) {
        return {
          blocked: true,
          keyword: bodyRes.keyword,
          ignoredBy: null,
          matchedIn: "page_body",
          distinctMatches: bodyRes.distinctMatches,
          totalMatches: bodyRes.totalMatches,
          reason: `Blocked keywords (${bodyRes.distinctMatches.length} distinct, ${bodyRes.totalMatches} hits) matched in page_body.`
        };
      }
      return {
        blocked: false,
        borderline: true,
        keyword: bodyRes.keyword,
        ignoredBy: null,
        matchedIn: "page_body",
        distinctMatches: bodyRes.distinctMatches,
        totalMatches: bodyRes.totalMatches,
        reason: `Single incidental mention "${bodyRes.keyword}" in page_body below threshold.`
      };
    }
  }

  return {
    blocked: false,
    keyword: null,
    ignoredBy: null,
    matchedIn: null,
    reason: "No blocked keywords matched."
  };
}

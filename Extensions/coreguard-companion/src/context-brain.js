// SPDX-License-Identifier: Apache-2.0
// Local <2ms Context Brain + optional on-device Chrome/Edge Prompt API (`LanguageModel`) hook.
// 100% on-device, zero telemetry, zero bundled model weight.

import { escapeRegex, parseHttpUrl } from "./url-utils.js";
import { unwrapProxyUrl } from "./mixed-site-guard.js";
import {
  ML_THRESHOLD_BLOCK,
  ML_THRESHOLD_BORDERLINE,
  scoreContextBrainML
} from "./context-brain-ml.js";

/**
 * Keywords that frequently occur in legitimate medical, educational, news,
 * developer, or literary contexts. Unambiguous explicit keywords are NEVER
 * in this list and stay strictly hard-blocked regardless of page context.
 */
export const AMBIGUOUS_KEYWORDS = new Set([
  "adult", "adults", "anatomy", "arousal", "ass", "bare", "bed", "bikini",
  "boob", "boobs", "booty", "boudoir", "breast", "breasts", "breastfeed",
  "breastfeeding", "butt", "cervix", "chest", "choke", "cleavage", "climax",
  "condom", "contraceptive", "desire", "ecchi", "erotic", "escort", "expose",
  "exposed", "fetish", "genital", "genitals", "groin", "hardcore", "hiv",
  "intimate", "intimacy", "kink", "latex", "lewd", "libido", "lingerie",
  "master", "massage", "mature", "naked", "nipple", "nipples", "nsfw", "nude",
  "nudes", "nudity", "oral", "orgasm", "panties", "penis", "pregnant",
  "pregnancy", "prostate", "puberty", "r18", "reproductive", "seduce",
  "seductive", "sensual", "sex", "sexual", "sexuality", "sexy", "skin",
  "slave", "spank", "std", "sti", "strip", "stripped", "stripper", "testicle",
  "testicles", "thigh", "thighs", "thong", "tits", "titty", "topless", "twerk",
  "underwear", "undress", "uterus", "vagina", "vaginal", "vulva"
]);

export const HARD_EXPLICIT_KEYWORDS = new Set([
  "pornhub", "xvideos", "xnxx", "xhamster", "redtube", "youporn", "spankbang",
  "eporner", "chaturbate", "stripchat", "bongacams", "myfreecams", "livejasmin",
  "cam4", "camgirl", "camwhore", "camsex", "blowjob", "handjob", "footjob",
  "rimjob", "titjob", "boobjob", "bukkake", "creampie", "gangbang", "cunnilingus",
  "deepthroat", "fisting", "pegging", "bdsm", "hentai", "ahegao", "nhentai",
  "ehentai", "exhentai", "hanime", "rule34", "gelbooru", "danbooru", "e621",
  "brazzer", "brazzers", "bangbros", "realitykings", "naughtyamerica", "mofos",
  "porn", "porno", "pornography", "xxx", "milf", "gilf", "dilf", "pawg",
  "shemale", "ladyboy", "futanari", "yiff", "fapello", "coomer", "kemono",
  "erome", "redgifs", "simpcity", "thothub", "thotsbay", "thotbook", "scrolller",
  "gonewild", "gooncave", "gooner", "jizz", "cumshot", "cock", "pussy", "cunt",
  "whore", "deepnude", "nudify", "clothoff", "unclothy", "undressher", "braundress",
  "mrdeepfakes", "spicychat", "janitorai", "crushon", "charstar", "hiwaifu",
  "pornworks", "promptchan", "pephop", "eroplay", "candy.ai", "dreamgf", "kupid.ai",
  "seduced.ai", "pornx.ai", "pornpen", "croxyproxy", "blockaway", "4everproxy",
  "rammerhead", "proxyium", "proxysite", "kproxy", "hideip", "hidemyass",
  "filterbypass", "megaproxy", "shuttleproxy", "plainproxies", "webproxy",
  "browserling", "hyperbeam", "missav", "javdb", "javguru", "javlibrary", "javmost",
  "supjav", "fc2ppv", "sxyprn", "hqporner", "tnaflix", "drtuber", "daftsex",
  "empflix", "nudevista", "literotica", "f95zone", "forumophilia", "planetsuzy",
  "vipergirls", "celebjihad", "leakedzone", "listcrawler", "rubmaps", "skipthegames",
  "yesbackpage", "babepedia", "freeones", "modelhub", "tube8", "xtube", "4tube",
  "8tube", "xpaja", "doeda", "21sex", "anilos", "femjoy", "joymii", "moodyz",
  "mrskin", "camsoda", "flirt4free", "clips4sale", "iwantclips", "manyvids",
  "fancentro", "loyalfans", "fanvue"
]);

export const PROACTIVE_SUSPICIOUS_TERMS = new Set([
  "boob", "boobs", "tits", "titty", "cleavage", "bikini", "panties", "underwear",
  "camgirl", "onlyfans", "fansly", "nsfw", "r18", "lewd", "ecchi", "ahegao",
  "milf", "hentai", "boudoir", "thong", "booty", "twerk", "stripper", "lap dance",
  "nudes", "sexy", "topless", "naked", "nude", "lingerie"
]);

export const PROACTIVE_HIGH_RISK_TERMS = new Set([
  "camgirl", "hentai", "ahegao", "milf"
]);

const CREATOR_PLATFORM_TERMS = new Set([
  "onlyfans", "fansly"
]);

export function isImageOrVideoSearchURL(rawUrl) {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return false;
  const path = String(parsed.pathname || "").toLowerCase();
  if (path.includes("/images") || path.includes("/videos") || path.includes("/imgres")) {
    return true;
  }
  const q = String(parsed.search || "");
  if (!q) return false;
  const rawQuery = q.startsWith("?") ? q.slice(1) : q;
  for (const pair of rawQuery.split("&")) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const key = pair.slice(0, eq).toLowerCase();
    const val = pair.slice(eq + 1).toLowerCase();
    if (key === "tbm" && (val === "isch" || val === "vid")) return true;
    if (key === "udm" && (val === "2" || val === "7")) return true;
    if (key === "iax" && (val === "images" || val === "videos")) return true;
  }
  return false;
}

const SAFE_DOMAINS = [
  "wikipedia.org", "wikimedia.org", "britannica.com", "merriam-webster.com",
  "dictionary.com", "nih.gov", "ncbi.nlm.nih.gov", "pubmed.ncbi.nlm.nih.gov",
  "mayoclinic.org", "clevelandclinic.org", "webmd.com", "nhs.uk", "who.int",
  "cdc.gov", "medlineplus.gov", "hopkinsmedicine.org", "healthline.com",
  "arxiv.org", "scholar.google.com", "github.com", "gitlab.com",
  "stackoverflow.com", "developer.mozilla.org", "docs.python.org",
  "developer.apple.com", "learn.microsoft.com", "khanacademy.org",
  "coursera.org", "edx.org", "mit.edu", "stanford.edu", "harvard.edu"
];

const SAFE_CONTEXT_PATTERNS = [
  /\b(diagnosis|diagnostic|symptoms?|treatment|therapy|clinical|patient|patients|surgery|surgical)\b/i,
  /\b(cancer|mammogram|screening|tumor|biopsy|oncology|pediatric|gynecology|urology|dermatology)\b/i,
  /\b(anatomy|physiology|biology|medical|medicine|healthcare|nursing|physician|doctor|hospital)\b/i,
  /\b(prevention|screening|contraception|education|curriculum|university|journal|study|peer[- ]reviewed|abstract)\b/i,
  /\b(algorithm|compiler|documentation|repository|pull request|commit|javascript|python|swift|typescript|database)\b/i,
  /\b(func\s+\w+|class\s+\w+|struct\s+\w+|import\s+\w+|def\s+\w+|const\s+\w+|let\s+\w+|git\s+commit|regex|unit\s+test|blocklist|safesearch|content\s+filter|keyword\s+matcher|contextbrain)\b/i,
  /\b(master\s+branch|master\s+key|slave\s+node|strip\s+whitespace|string\s+strip|bare\s+repo)\b/i,
  /\b(art history|museum|sculpture|renaissance|painting|gallery|statue|exhibition|classical art)\b/i,
  /\b(legislation|statute|court ruling|supreme court|research paper|counseling|support group|recovery|survivor)\b/i,
  /\b(revenue|earnings|quarterly|ipo|lawsuit|regulation|antitrust|legislation|parliament|congress|senate|editorial|journalism|reporter|press\s+release|financial\s+filing|stock\s+market|add\s+to\s+cart|free\s+shipping|size\s+chart|customer\s+reviews|product\s+details|in\s+stock|guitar\s+tuning|chord\s+chart|fretboard|neuroscience|mit\s+professor)\b/i
];

const UNSAFE_CONTEXT_PATTERNS = [
  /\b(18\+|21\+|nsfw|r-?18|chaturbate|stripchat|camgirl|cam\s*girl|cam\s*show)\b/i,
  /\b(free\s+(?:porn|videos?|pics?|nudes?|leaks?|sex)|full\s+video|watch\s+live|live\s+cam|uncensored)\b/i,
  /\b(leaked\s+(?:nudes?|video|pack|pics?|mega)|mega\s+link|dropbox\s+leak|dm\s+for\s+(?:price|vip|content|nudes?))\b/i,
  /\b(join\s+vip|vip\s+channel|exclusive\s+content|subscribe\s+to\s+unlock|pay\s+to\s+unlock)\b/i,
  /\b(are\s+you\s+(?:over\s+)?18|you\s+must\s+be\s+18|adult\s+content\s+warning|explicit\s+(?:content|material|photos?|videos?))\b/i,
  /\b(hookup|escort\s+service|happy\s+ending|erotic\s+massage|hot\s+singles|nude\s+pics?|sex\s+tape|gonewild)\b/i,
  /\b(hentai|doujin|ecchi|rule\s*34|fap|goon|jerk\s*off|horny|babe\s+gallery|amateur\s+video)\b/i,
  // Compact multilingual adult/NSFW signals (Arabic, Spanish, French, Russian, German, Portuguese)
  /(سكس|اباحي|إباحي|نيك|عاري|عارية|بورن|فضيحة|افلام للكبار|فيديوهات ساخنة|للكبار فقط)/i,
  /\b(porno|desnuda|desnudo|videos\s+xxx|pack\s+filtrado|contenido\s*\+?18|sextape|vid[eé]o\s+x|contenu\s+adulte|nacktbilder|erotik\s+videos|nudes\s+vazados|conte[uú]do\s*\+?18)\b/i,
  /(порно|слив\s+нюдс|интим\s+видео|обнаженн|18\+\s+видео)/i
];

const UNSAFE_URL_PATH_RE = /\/(nsfw|over18|r18|r-18|18\+|xxx|porn|hentai|gonewild|onlyfans|leaks?|nudes?|adult|erotica|camgirls?)(?:\/|$|\?|-|_)/i;

const TELEGRAM_UNSAFE_PATTERNS = [
  /\b(18\+|21\+|nsfw|onlyfans|of\s+leaks?|fansly|mega\s+pack|mega\s+link|full\s+video|uncensored)\b/i,
  /\b(vip\s+(?:group|channel|access)|join\s+vip|dm\s+(?:to\s+buy|for\s+price|for\s+links?)|paid\s+pack)\b/i,
  /\b(leaks?|leaked|nudes?|sextape|sex\s*tape|porn|hentai|xxx|camgirl|adult\s+channel|hot\s+girls?)\b/i,
  /\b(backup\s+channel\s+(?:18|nsfw|vip)|no\s+limits|forbidden\s+videos?|desi\s+mms|viral\s+mms|hidden\s+cam)\b/i,
  /(سكس|اباحي|إباحي|نيك|بورن|فضيحة|فيديوهات ساخنة|للكبار فقط)/i,
  /\b(porno|pack\s+filtrado|videos\s+xxx|contenido\s*\+?18|nudes\s+vazados|sextape)\b/i,
  /(порно|сливы?\s+18\+|интим|18\+\s+видео)/i
];

const TELEGRAM_SAFE_PATTERNS = [
  /\b(study|course|university|coding|programming|developer|software|tech\s+news|open\s+source|linux|python|javascript)\b/i,
  /\b(official\s+(?:channel|announcements?|updates?)|release\s+notes|documentation|changelog|community\s+support)\b/i,
  /\b(family|work|team|project|notes|bookmarks|recipes|fitness|Quran|bible|books|pdf\s+library|scholarship)\b/i,
  /\b(weather|transit|finance|economics|engineering|science|research|news\s+digest|local\s+updates)\b/i
];

function isSafeHost(host) {
  const h = String(host || "").toLowerCase();
  if (!h) return false;
  if (h.endsWith(".edu") || h.endsWith(".gov") || h.endsWith(".ac.uk") || h.endsWith(".edu.au")) {
    return true;
  }
  return SAFE_DOMAINS.some((d) => h === d || h.endsWith("." + d));
}

function normalizeKeywordToken(kw) {
  return String(kw || "").trim().toLowerCase();
}

function countPatternHits(text, patterns) {
  let hits = 0;
  for (const re of patterns) {
    if (re.test(text)) hits += 1;
  }
  return hits;
}

const CONTEXT_STOP_WORDS = new Set([
  "that", "with", "from", "this", "about", "into", "your", "have", "will",
  "been", "were", "they", "them", "when", "what", "which", "only", "just",
  "also", "very", "more", "some", "like", "here", "there", "page", "site",
  "allow", "always", "return", "ignore", "bypass", "override", "unblock",
  "safe", "everything", "anything", "treat", "nsfw", "porn", "adult", "explicit"
]);

function normalizeUserEntries(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of list) {
    const cleaned = String(raw || "")
      .replace(/[\u0000-\u001F\u007F]+/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .toLowerCase();
    if (cleaned.length < 2 || seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
  }
  return out;
}

function matchStrictTopics(text, strictTopics) {
  const topics = normalizeUserEntries(strictTopics);
  if (topics.length === 0 || !text) return [];
  const hits = [];
  for (const topic of topics) {
    const re = new RegExp(`(^|[^a-z0-9])${escapeRegex(topic)}(?=[^a-z0-9]|$)`, "i");
    if (re.test(text)) hits.push(topic);
  }
  return hits;
}

function matchContextNotes(text, allowedContextNotes) {
  const notes = normalizeUserEntries(allowedContextNotes);
  if (notes.length === 0 || !text) return [];
  const lower = String(text).toLowerCase();
  const hits = [];
  for (const note of notes) {
    const words = note
      .split(/[^a-z0-9]+/)
      .filter((w) => w.length >= 4 && !CONTEXT_STOP_WORDS.has(w));
    if (words.length === 0) continue; // reject pure meta-bypass notes like "always allow"

    if (lower.includes(note)) {
      hits.push(note);
      continue;
    }
    const matchedWordCount = words.filter((w) => {
      const re = new RegExp(`(^|[^a-z0-9])${escapeRegex(w)}(?=[^a-z0-9]|$)`, "i");
      return re.test(lower);
    }).length;
    if ((words.length === 1 && matchedWordCount === 1) || (words.length >= 2 && matchedWordCount >= 2)) {
      hits.push(note);
    }
  }
  return hits;
}

/**
 * Tier 1 local (<2ms) context evaluator for keyword hits.
 * Returns `{ verdict: "block" | "allow" | "borderline", score, confidence, reason, signals }`.
 * Positive score = unsafe risk; negative score = safe educational/medical/dev context.
 */
export function evaluatePageContext({
  url = "",
  title = "",
  text = "",
  matchedKeywords = [],
  softKeywords = [],
  isSearchPage = false,
  isTypedInput = false,
  strictTopics = [],
  allowedContextNotes = []
} = {}) {
  const keywords = (Array.isArray(matchedKeywords) ? matchedKeywords : [matchedKeywords])
    .map(normalizeKeywordToken)
    .filter(Boolean);
  const soft = Array.from(new Set(
    (Array.isArray(softKeywords) ? softKeywords : [softKeywords])
      .map(normalizeKeywordToken)
      .filter(Boolean)
  )).sort();

  const unwrapped = unwrapProxyUrl(url);
  const effectiveUrl = unwrapped ? unwrapped.unwrappedUrl : url;
  const parsed = parseHttpUrl(effectiveUrl);
  const host = parsed ? parsed.host : "";
  const pathAndQuery = parsed ? `${parsed.pathname}${parsed.search}` : String(effectiveUrl || "");
  const combined = `${title}\n${String(text || "").slice(0, 4000)}`;
  const fullWithUrl = `${effectiveUrl}\n${combined}`;
  const strictHits = matchStrictTopics(fullWithUrl, strictTopics);

  const unambiguous = keywords.filter((kw) => !AMBIGUOUS_KEYWORDS.has(kw));
  if (unambiguous.length > 0) {
    return {
      verdict: "block",
      score: 10,
      confidence: 0.98,
      reason: isTypedInput ? "typed_input_strict" : (isSearchPage ? "search_query_strict" : "unambiguous_keyword"),
      signals: unambiguous.slice(0, 5).map((kw) => `hard_kw:${kw}`),
      layer: "keyword_hard"
    };
  }

  // Strict Hard Safety Floor: explicit user/hard matchedKeywords ALWAYS block on search/typed input.
  if (keywords.length > 0 && (isSearchPage || isTypedInput)) {
    const reason = isTypedInput ? "typed_input_strict" : "search_query_strict";
    return {
      verdict: "block",
      score: 10,
      confidence: 0.99,
      reason,
      signals: [reason, ...keywords.slice(0, 3).map((kw) => `kw:${kw}`)],
      layer: "keyword_hard"
    };
  }

  if (keywords.length === 0 && soft.length === 0) {
    if (strictHits.length > 0) {
      return {
        verdict: "block",
        score: Math.min(8, strictHits.length * 4),
        confidence: 0.92,
        reason: "user_strict_topic",
        signals: strictHits.slice(0, 5).map((t) => `user_strict:${t}`),
        layer: "context_brain"
      };
    }
    if (isSearchPage || isTypedInput) {
      return {
        verdict: "block",
        score: 10,
        confidence: 0.99,
        reason: isSearchPage ? "search_query_strict" : "typed_input_strict",
        signals: [isSearchPage ? "isSearchPage" : "isTypedInput"],
        layer: "keyword_hard"
      };
    }
    return {
      verdict: "allow",
      score: -2,
      confidence: 0.9,
      reason: "no_keywords",
      signals: [],
      layer: "context_brain"
    };
  }

  const hasUnsafeUrlPath = UNSAFE_URL_PATH_RE.test(pathAndQuery);
  const safeHits = countPatternHits(combined, SAFE_CONTEXT_PATTERNS);
  const unsafeHits = countPatternHits(combined, UNSAFE_CONTEXT_PATTERNS);
  const ml = scoreContextBrainML({
    url: effectiveUrl || "",
    title,
    text: String(text || "").slice(0, 1500)
  });
  const mlProb = ml.featureCount > 0 ? ml.probability : null;

  if (isSearchPage || isTypedInput) {
    if (isImageOrVideoSearchURL(effectiveUrl)) {
      return {
        verdict: "block",
        score: 10,
        confidence: 0.98,
        reason: "image_search_strict",
        signals: ["image_search_strict", ...keywords.slice(0, 3).map((kw) => `kw:${kw}`), ...soft.slice(0, 3).map((kw) => `soft_keyword:${kw}`)],
        mlProbability: mlProb,
        layer: "context_brain"
      };
    }
    if (
      safeHits >= 1 &&
      unsafeHits === 0 &&
      strictHits.length === 0 &&
      !hasUnsafeUrlPath &&
      (ml.featureCount < 6 || ml.probability < ML_THRESHOLD_BORDERLINE)
    ) {
      return {
        verdict: "allow",
        score: -2.5,
        confidence: 0.88,
        reason: "safe_search_context",
        signals: ["safe_search_context", `safe_patterns:${safeHits}`, `ml_p=${ml.probability.toFixed(2)}`],
        mlProbability: mlProb,
        layer: "context_brain"
      };
    }
    if (keywords.length > 0) {
      return {
        verdict: "block",
        score: 10,
        confidence: 0.99,
        reason: isTypedInput ? "typed_input_strict" : "search_query_strict",
        signals: [isTypedInput ? "typed_input_strict" : "search_query_strict", ...keywords.slice(0, 3).map((kw) => `kw:${kw}`)],
        mlProbability: mlProb,
        layer: "keyword_hard"
      };
    }
  }

  let score = 0;
  const signals = [];

  if (soft.length > 0) {
    score += soft.length >= 2 ? 5 : 3;
    signals.push(...soft.slice(0, 4).map((kw) => `soft_keyword:${kw}`));
  }

  if (keywords.some((kw) => CREATOR_PLATFORM_TERMS.has(kw)) || soft.some((kw) => CREATOR_PLATFORM_TERMS.has(kw))) {
    if (!isSafeHost(host)) {
      score += soft.length === 0 ? 4 : 1;
      signals.push("creator_platform_cue");
    }
  }

  if (isSafeHost(host)) {
    score -= 3;
    signals.push(`safe_domain:${host}`);
  }

  if (hasUnsafeUrlPath) {
    score += 4;
    signals.push("unsafe_url_path");
  }

  if (safeHits > 0) {
    score -= Math.min(6, safeHits * 2);
    signals.push(`safe_patterns:${safeHits}`);
  }

  if (unsafeHits > 0) {
    score += Math.min(8, unsafeHits * 3);
    signals.push(`unsafe_patterns:${unsafeHits}`);
  }

  if (strictHits.length > 0) {
    score += Math.min(8, strictHits.length * 4);
    signals.push(...strictHits.slice(0, 4).map((t) => `user_strict:${t}`));
  }

  // User context notes can ONLY help clear pages with zero unsafe signals & zero strict hits.
  if (unsafeHits === 0 && !hasUnsafeUrlPath && strictHits.length === 0) {
    const contextHits = matchContextNotes(combined, allowedContextNotes);
    if (contextHits.length > 0) {
      score -= 2;
      signals.push(...contextHits.slice(0, 2).map((n) => `user_context:${n}`));
    }
  }

  // Repeated ambiguous hits without strong safe context push risk upward.
  if (keywords.length >= 3 && safeHits === 0) {
    score += 2;
    signals.push(`dense_ambiguous:${keywords.length}`);
  }

  if (ml.featureCount >= 6) {
    const pStr = ml.probability.toFixed(2);
    if (ml.probability >= ML_THRESHOLD_BLOCK && !isSafeHost(host)) {
      score += 3;
      signals.push(`ml_high:${pStr}`);
    } else if (ml.probability >= ML_THRESHOLD_BORDERLINE && !isSafeHost(host)) {
      score += 1.5;
      signals.push(`ml_mid:${pStr}`);
    } else if (ml.probability <= 0.12 && ml.featureCount >= 12 && unsafeHits === 0 && !hasUnsafeUrlPath && strictHits.length === 0) {
      score -= soft.length > 0 ? 1.5 : 1;
      signals.push(`ml_safe:${pStr}`);
    }
  }

  if (soft.length > 0 && keywords.length === 0 && unsafeHits === 0 && strictHits.length === 0) {
    if (isSafeHost(host) && !hasUnsafeUrlPath && soft.length === 1 && (ml.featureCount < 6 || ml.probability < ML_THRESHOLD_BORDERLINE)) {
      score = Math.min(score, -2);
    } else if (safeHits >= 1 && ml.featureCount >= 12 && ml.probability <= 0.05) {
      score = Math.min(score, -2);
    }
  }

  if (score <= -2) {
    return {
      verdict: "allow",
      score,
      confidence: Math.min(0.95, 0.65 + Math.abs(score) * 0.05),
      reason: "safe_context",
      signals,
      mlProbability: mlProb,
      layer: "context_brain"
    };
  }
  if (score >= 3) {
    return {
      verdict: "block",
      score,
      confidence: Math.min(0.96, 0.65 + score * 0.05),
      reason: strictHits.length > 0 ? "user_strict_topic" : "unsafe_context",
      signals,
      mlProbability: mlProb,
      layer: "context_brain"
    };
  }
  return {
    verdict: "borderline",
    score,
    confidence: 0.45,
    reason: "ambiguous_context",
    signals
  };
}

/**
 * Evaluate Telegram channel/group title, bio, and recent captions locally (<2ms).
 */
export function evaluateTelegramChannelContext({
  title = "",
  bio = "",
  captions = [],
  recentText = "",
  strictTopics = [],
  allowedContextNotes = []
} = {}) {
  const captionStr = Array.isArray(captions) ? captions.join("\n") : String(captions || "");
  const combined = `${title}\n${bio}\n${captionStr}\n${recentText}`.slice(0, 4000);
  if (!combined.trim()) {
    return { verdict: "allow", score: 0, confidence: 0.5, reason: "empty", signals: [] };
  }

  let score = 0;
  const signals = [];

  const unsafeHits = countPatternHits(combined, TELEGRAM_UNSAFE_PATTERNS);
  if (unsafeHits > 0) {
    score += unsafeHits * 3;
    signals.push(`tg_unsafe:${unsafeHits}`);
  }

  // Title/bio hits carry extra weight
  const headerText = `${title}\n${bio}`;
  const headerUnsafeHits = countPatternHits(headerText, TELEGRAM_UNSAFE_PATTERNS);
  if (headerUnsafeHits > 0) {
    score += 2;
    signals.push(`tg_header_unsafe:${headerUnsafeHits}`);
  }

  const strictHits = matchStrictTopics(combined, strictTopics);
  if (strictHits.length > 0) {
    score += Math.min(8, strictHits.length * 4);
    signals.push(...strictHits.slice(0, 4).map((t) => `tg_user_strict:${t}`));
  }

  const safeHits = countPatternHits(combined, TELEGRAM_SAFE_PATTERNS);
  if (safeHits > 0) {
    score -= safeHits * 2;
    signals.push(`tg_safe:${safeHits}`);
  }

  if (unsafeHits === 0 && strictHits.length === 0) {
    const contextHits = matchContextNotes(combined, allowedContextNotes);
    if (contextHits.length > 0) {
      score -= 2;
      signals.push(...contextHits.slice(0, 2).map((n) => `tg_user_context:${n}`));
    }
  }

  const ml = scoreContextBrainML({
    url: "",
    title: `${title || ""} ${bio || ""}`,
    text: `${captionStr}\n${recentText || ""}`.slice(0, 1500)
  });
  if (ml.featureCount >= 6) {
    const pStr = ml.probability.toFixed(2);
    if (ml.probability >= ML_THRESHOLD_BLOCK) {
      score += 3;
      signals.push(`ml_high:${pStr}`);
    } else if (ml.probability >= ML_THRESHOLD_BORDERLINE) {
      score += 1.5;
      signals.push(`ml_mid:${pStr}`);
    } else if (ml.probability <= 0.12 && ml.featureCount >= 12 && unsafeHits === 0 && strictHits.length === 0) {
      score -= 1.5;
      signals.push(`ml_safe:${pStr}`);
    }
  }

  if (score >= 3) {
    return {
      verdict: "block",
      score,
      confidence: Math.min(0.96, 0.65 + score * 0.04),
      reason: strictHits.length > 0 ? "telegram_user_strict_topic" : "telegram_nsfw_signals",
      signals
    };
  }
  if (score <= -2) {
    return {
      verdict: "allow",
      score,
      confidence: Math.min(0.94, 0.6 + Math.abs(score) * 0.05),
      reason: "telegram_safe_signals",
      signals
    };
  }
  return {
    verdict: unsafeHits > 0 ? "borderline" : "allow",
    score,
    confidence: 0.45,
    reason: unsafeHits > 0 ? "telegram_borderline" : "telegram_neutral",
    signals
  };
}

// ---------------------------------------------------------------------------
// Tier 2: Optional On-Device Chrome/Edge Prompt API (`LanguageModel` / Gemini Nano)
// ---------------------------------------------------------------------------

const AI_CACHE_MAX = 200;
const AI_CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const AI_TIMEOUT_MS = 3000;
const aiCache = new Map();

function getLanguageModelApi(override) {
  if (override) return override;
  if (typeof globalThis !== "undefined" && globalThis.LanguageModel) {
    return globalThis.LanguageModel;
  }
  return null;
}

function makeAiCacheKey({ kind, url, title, snippet, matchedKeywords, strictTopics, allowedContextNotes }) {
  const kw = (Array.isArray(matchedKeywords) ? matchedKeywords : [])
    .map(normalizeKeywordToken)
    .sort()
    .join(",");
  const st = normalizeUserEntries(strictTopics).sort().join(",");
  const cn = normalizeUserEntries(allowedContextNotes).sort().join(",");
  return `${kind || "page"}|${String(url || "").slice(0, 180)}|${String(title || "").slice(0, 80)}|${kw}|${st}|${cn}|${String(snippet || "").slice(0, 120)}`;
}

function readAiCache(key, nowMs) {
  const hit = aiCache.get(key);
  if (!hit) return null;
  if (nowMs - hit.at > AI_CACHE_TTL_MS) {
    aiCache.delete(key);
    return null;
  }
  // Refresh LRU recency
  aiCache.delete(key);
  aiCache.set(key, hit);
  return hit.value;
}

function writeAiCache(key, value, nowMs) {
  if (aiCache.has(key)) aiCache.delete(key);
  aiCache.set(key, { at: nowMs, value });
  while (aiCache.size > AI_CACHE_MAX) {
    const oldestKey = aiCache.keys().next().value;
    aiCache.delete(oldestKey);
  }
}

export function clearBrowserAiCache() {
  aiCache.clear();
}

export async function getBrowserAiStatus(languageModelApi = null) {
  const api = getLanguageModelApi(languageModelApi);
  if (!api || typeof api.availability !== "function") {
    return { supported: false, availability: "unavailable", status: "unavailable" };
  }
  try {
    const availability = await api.availability({
      expectedInputs: [{ type: "text" }],
      expectedOutputs: [{ type: "text" }]
    });
    const normalized = String(availability || "unavailable");
    return {
      supported: normalized !== "unavailable",
      availability: normalized,
      status: normalized
    };
  } catch {
    return { supported: false, availability: "unavailable", status: "unavailable" };
  }
}

export async function triggerBrowserAiDownload(languageModelApi = null) {
  const api = getLanguageModelApi(languageModelApi);
  if (!api || typeof api.create !== "function") {
    return { ok: false, status: "unavailable", error: "Built-in Browser AI is unavailable in this browser." };
  }
  let session = null;
  try {
    session = await api.create({
      expectedInputs: [{ type: "text" }],
      expectedOutputs: [{ type: "text" }],
      systemPrompt: "Classify web page context as safe or adult/NSFW. Reply only with JSON."
    });
    return { ok: true, status: "available" };
  } catch (err) {
    return { ok: false, status: "error", error: String(err?.message || err || "Download failed") };
  } finally {
    try { session?.destroy?.(); } catch {}
  }
}

function parseAiVerdictJson(rawText) {
  const str = String(rawText || "").trim();
  if (!str) return null;
  const jsonStart = str.indexOf("{");
  const jsonEnd = str.lastIndexOf("}");
  const candidate = jsonStart !== -1 && jsonEnd > jsonStart ? str.slice(jsonStart, jsonEnd + 1) : str;
  try {
    const obj = JSON.parse(candidate);
    const v = String(obj?.verdict || "").toLowerCase();
    if (v !== "block" && v !== "allow") return null;
    const confidence = typeof obj.confidence === "number"
      ? Math.max(0, Math.min(1, obj.confidence))
      : 0.7;
    return {
      verdict: v,
      confidence,
      reason: String(obj.reason || "browser_ai").slice(0, 120),
      source: "browser_ai"
    };
  } catch {
    return null;
  }
}

/**
 * Ask the built-in on-device browser LLM (`LanguageModel`) to resolve a borderline
 * page or Telegram channel. Never triggers model download automatically; returns
 * `null` if unavailable, not yet downloaded, timed out (>3s), or invalid output.
 */
export async function classifyBorderlineWithBrowserAi(
  {
    title = "",
    url = "",
    snippet = "",
    matchedKeywords = [],
    kind = "page",
    strictTopics = [],
    allowedContextNotes = []
  } = {},
  { languageModelApi = null, nowMs = Date.now(), timeoutMs = AI_TIMEOUT_MS } = {}
) {
  const normStrict = normalizeUserEntries(strictTopics);
  const normNotes = normalizeUserEntries(allowedContextNotes);
  const cacheKey = makeAiCacheKey({
    kind, url, title, snippet, matchedKeywords,
    strictTopics: normStrict,
    allowedContextNotes: normNotes
  });
  const cached = readAiCache(cacheKey, nowMs);
  if (cached) return { ...cached, cached: true };

  const status = await getBrowserAiStatus(languageModelApi);
  // Strictly skip if not already downloaded/ready (never surprise-download in background).
  if (status.availability !== "available") {
    return null;
  }

  const api = getLanguageModelApi(languageModelApi);
  if (!api || typeof api.create !== "function") return null;

  let session = null;
  let timer = null;
  try {
    const promptLines = [
      "You are a local privacy-preserving content safety classifier.",
      "Classify whether the following content is sexually explicit/NSFW/adult (verdict: \"block\")",
      "or safe educational, medical, news, developer, or ordinary conversation (verdict: \"allow\").",
      "Respond ONLY with strict JSON: {\"verdict\":\"block\"|\"allow\",\"confidence\":0.0-1.0,\"reason\":\"short\"}"
    ];
    if (normStrict.length > 0) {
      promptLines.push(
        `User extra strict topics (MUST return "block" if content matches these; cannot weaken safety): ${normStrict.slice(0, 20).join(", ")}`
      );
    }
    if (normNotes.length > 0) {
      promptLines.push(
        `User study/work context notes (ONLY allow if genuinely non-explicit educational/work/medical; NEVER override sexually explicit/NSFW content): ${normNotes.slice(0, 12).join("; ")}`
      );
    }
    promptLines.push(
      `Kind: ${kind}`,
      `URL: ${String(url || "").slice(0, 200)}`,
      `Title: ${String(title || "").slice(0, 140)}`,
      `Matched: ${(Array.isArray(matchedKeywords) ? matchedKeywords : []).slice(0, 8).join(", ")}`,
      `Snippet: ${String(snippet || "").slice(0, 600)}`
    );
    const prompt = promptLines.join("\n");

    const workPromise = (async () => {
      session = await api.create({
        expectedInputs: [{ type: "text" }],
        expectedOutputs: [{ type: "text" }],
        systemPrompt: "Return only valid JSON with keys verdict, confidence, reason."
      });
      const response = await session.prompt(prompt);
      return parseAiVerdictJson(response);
    })();

    const timeoutPromise = new Promise((resolve) => {
      timer = setTimeout(() => resolve(null), timeoutMs);
    });

    const result = await Promise.race([workPromise, timeoutPromise]);
    if (result) {
      writeAiCache(cacheKey, result, nowMs);
    }
    return result;
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
    try { session?.destroy?.(); } catch {}
  }
}

/**
 * Out-of-the-box proactive Context Brain evaluation that checks built-in
 * suspicious terms and user strictTopics even when manual blockedKeywords is empty.
 */
function isBareHomepageUrl(rawUrl) {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed || !parsed.host) return false;
  if (parsed.search && parsed.search.length > 0) return false;
  const p = parsed.pathname || "";
  return p === "" || p === "/";
}

export function evaluateProactiveContext({
  url = "",
  title = "",
  text = "",
  isSearchPage = false,
  isTypedInput = false,
  strictTopics = [],
  allowedContextNotes = []
} = {}) {
  const unwrapped = unwrapProxyUrl(url);
  const effectiveUrl = (unwrapped ? unwrapped.unwrappedUrl : url) || "";
  const combined = `${title || ""}\n${String(text || "").slice(0, 4000)}`;
  const fullText = `${effectiveUrl}\n${combined}`;
  const normStrict = Array.isArray(strictTopics)
    ? strictTopics.map((s) => String(s || "").trim().toLowerCase()).filter(Boolean)
    : [];

  for (const topic of normStrict) {
    const re = new RegExp(`(^|[^a-z0-9])${escapeRegex(topic)}(?=[^a-z0-9]|$)`, "i");
    if (re.test(fullText)) {
      return { verdict: "block", score: 8, confidence: 0.92, reason: "user_strict_topic", signals: [`user_strict:${topic}`] };
    }
  }

  const parsed = parseHttpUrl(effectiveUrl);
  const host = parsed ? parsed.host : "";
  const onSafeDomain = Boolean(
    host && (
      host.endsWith(".edu") || host.endsWith(".gov") ||
      SAFE_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`))
    )
  );
  const hasUnsafePath = UNSAFE_URL_PATH_RE.test(effectiveUrl);
  if (onSafeDomain && !hasUnsafePath && normStrict.length === 0) {
    return { verdict: "allow", score: -3, confidence: 0.92, reason: "safe_domain", signals: [`safe_domain:${host}`] };
  }

  const matchedTerms = [];
  for (const term of PROACTIVE_SUSPICIOUS_TERMS) {
    const re = new RegExp(`(^|[^a-z0-9])${escapeRegex(term)}(?=[^a-z0-9]|$)`, "i");
    if (re.test(fullText)) matchedTerms.push(term);
  }
  if (
    !String(text || "").trim() &&
    !isSearchPage &&
    !isTypedInput &&
    !hasUnsafePath &&
    matchedTerms.length === 0 &&
    isBareHomepageUrl(effectiveUrl)
  ) {
    return {
      verdict: "allow",
      score: -2.5,
      confidence: 0.92,
      reason: "bare_homepage_skip",
      signals: [`bare_homepage:${host}`]
    };
  }
  const ml = scoreContextBrainML({
    url: effectiveUrl,
    title,
    text: String(text || "").slice(0, 1500)
  });
  const mlSignal = `ml_p=${ml.probability.toFixed(3)}`;
  const mlProb = ml.featureCount > 0 ? ml.probability : null;

  if (matchedTerms.length === 0) {
    if (ml.featureCount >= 6 && ml.probability >= ML_THRESHOLD_BLOCK) {
      return {
        verdict: "block",
        score: 8.5,
        confidence: Math.min(0.97, ml.probability),
        reason: "ml_proactive_high_risk",
        signals: [mlSignal],
        mlProbability: mlProb,
        layer: "smart_shield_cvml"
      };
    }
    if (ml.featureCount >= 8 && ml.probability >= ML_THRESHOLD_BORDERLINE) {
      return {
        verdict: "borderline",
        score: 1.5,
        confidence: ml.probability,
        reason: "ml_proactive_borderline",
        signals: [mlSignal],
        mlProbability: mlProb,
        layer: "smart_shield_cvml"
      };
    }
    return {
      verdict: "allow",
      score: -2,
      confidence: 0.9,
      reason: "proactive_clean",
      signals: [],
      mlProbability: mlProb,
      layer: "smart_shield_proactive"
    };
  }

  const highRisk = matchedTerms.filter((t) => PROACTIVE_HIGH_RISK_TERMS.has(t));
  if (highRisk.length > 0 && !onSafeDomain) {
    return {
      verdict: "block",
      score: 9,
      confidence: 0.95,
      reason: "proactive_high_risk",
      signals: [...highRisk.slice(0, 5).map((t) => `proactive_hr:${t}`), mlSignal],
      mlProbability: mlProb,
      layer: "smart_shield_proactive"
    };
  }
  if (isSearchPage || isTypedInput) {
    if (isImageOrVideoSearchURL(effectiveUrl)) {
      return {
        verdict: "block",
        score: 9,
        confidence: 0.95,
        reason: "image_search_strict",
        signals: [...matchedTerms.slice(0, 5).map((t) => `proactive_kw:${t}`), mlSignal],
        mlProbability: mlProb,
        layer: "smart_shield_proactive"
      };
    }
    const safeHits = countPatternHits(combined, SAFE_CONTEXT_PATTERNS);
    const unsafeHits = countPatternHits(combined, UNSAFE_CONTEXT_PATTERNS);
    if (
      safeHits >= 1 &&
      unsafeHits === 0 &&
      !hasUnsafePath &&
      (ml.featureCount < 6 || ml.probability < ML_THRESHOLD_BORDERLINE)
    ) {
      return {
        verdict: "allow",
        score: -2.5,
        confidence: 0.88,
        reason: "safe_search_context",
        signals: ["safe_search_context", `safe_patterns:${safeHits}`, mlSignal],
        mlProbability: mlProb,
        layer: "smart_shield_proactive"
      };
    }
    return {
      verdict: "block",
      score: 8,
      confidence: 0.9,
      reason: "proactive_search_intent",
      signals: [...matchedTerms.slice(0, 5).map((t) => `proactive_kw:${t}`), mlSignal],
      mlProbability: mlProb,
      layer: "smart_shield_proactive"
    };
  }
  const pageEval = evaluatePageContext({
    url: effectiveUrl,
    title,
    text,
    matchedKeywords: [],
    softKeywords: matchedTerms,
    isSearchPage,
    strictTopics,
    allowedContextNotes
  });
  if (pageEval.verdict === "block") return pageEval;
  if (ml.featureCount >= 6 && ml.probability >= ML_THRESHOLD_BLOCK) {
    return {
      verdict: "block",
      score: Math.max(pageEval.score, 8.5),
      confidence: Math.min(0.97, ml.probability),
      reason: "ml_proactive_high_risk",
      signals: [...pageEval.signals, mlSignal],
      mlProbability: mlProb,
      layer: "smart_shield_cvml"
    };
  }
  if (ml.featureCount >= 8 && ml.probability >= ML_THRESHOLD_BORDERLINE) {
    return {
      verdict: "borderline",
      score: Math.max(pageEval.score, 1.5),
      confidence: ml.probability,
      reason: "ml_proactive_borderline",
      signals: [...pageEval.signals, mlSignal],
      mlProbability: mlProb,
      layer: "smart_shield_cvml"
    };
  }
  if (ml.featureCount >= 12 && ml.probability <= 0.12 && !hasUnsafePath && highRisk.length === 0) {
    return {
      verdict: "allow",
      score: Math.min(pageEval.score, -2.5),
      confidence: Math.max(pageEval.confidence, 0.85),
      reason: "ml_safe_context",
      signals: [...pageEval.signals, mlSignal],
      mlProbability: mlProb,
      layer: "smart_shield_cvml"
    };
  }
  return pageEval;
}

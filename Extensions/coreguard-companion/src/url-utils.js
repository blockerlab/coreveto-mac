// SPDX-License-Identifier: Apache-2.0
// Pure JS URL, domain, subpath, regex, and deterministic digest utilities.
// Deliberately avoids relying on global `URL` so modules run identically in
// Chromium Service Workers, Firefox Event Pages, Node.js, and JavaScriptCore (jsc).

const MULTI_PART_TLDS = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
  "com.br", "net.br", "org.br", "gov.br",
  "co.nz", "net.nz", "org.nz", "govt.nz",
  "co.in", "net.in", "org.in", "gov.in",
  "co.za", "org.za", "gov.za",
  "com.mx", "org.mx", "gob.mx",
  "com.sg", "com.hk", "com.tw", "com.tr", "com.eg", "co.kr", "co.il",
  "com.ar", "com.co", "com.pe", "com.my", "com.ph", "com.vn", "co.id"
]);

/**
 * Normalize a hostname: lowercase, trim, strip leading wildcard/dots and trailing dot.
 */
export function normalizeHost(raw) {
  if (!raw || typeof raw !== "string") return "";
  let host = raw.trim().toLowerCase();
  if (host.startsWith("*.")) host = host.slice(2);
  while (host.startsWith(".")) host = host.slice(1);
  while (host.endsWith(".")) host = host.slice(0, -1);
  // Strip IPv6 brackets only if no port ambiguity; keep simple lowercase host
  return host;
}

/**
 * Compute registrable domain (eTLD+1) using a compact multi-part TLD table.
 */
export function getRegistrableSite(rawHost) {
  const host = normalizeHost(rawHost);
  if (!host) return "";
  // IPv4 or IPv6 literal
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) return host;
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join(".");
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

/**
 * Pure-JS HTTP/HTTPS URL parser returning canonical components.
 */
export function parseHttpUrl(raw) {
  if (!raw || typeof raw !== "string") return null;
  let str = raw.trim();
  if (!str) return null;

  let hash = "";
  const hashIdx = str.indexOf("#");
  if (hashIdx !== -1) {
    hash = str.slice(hashIdx);
    str = str.slice(0, hashIdx);
  }

  let scheme = "";
  const schemeMatch = str.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  if (schemeMatch) {
    scheme = schemeMatch[1].toLowerCase();
    str = str.slice(schemeMatch[0].length);
  } else {
    // Reject non-http special schemes (data:, blob:, javascript:, about:, chrome:)
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(str)) {
      return null;
    }
    scheme = "https";
  }

  if (scheme !== "http" && scheme !== "https") {
    return null;
  }

  let search = "";
  const queryIdx = str.indexOf("?");
  if (queryIdx !== -1) {
    search = str.slice(queryIdx);
    str = str.slice(0, queryIdx);
  }

  let authority = str;
  let pathname = "/";
  const slashIdx = str.indexOf("/");
  if (slashIdx !== -1) {
    authority = str.slice(0, slashIdx);
    pathname = str.slice(slashIdx) || "/";
  }

  // Strip userinfo if present
  const atIdx = authority.lastIndexOf("@");
  if (atIdx !== -1) {
    authority = authority.slice(atIdx + 1);
  }

  let host = authority;
  let port = "";
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    if (closeIdx !== -1) {
      host = authority.slice(0, closeIdx + 1);
      const rest = authority.slice(closeIdx + 1);
      if (rest.startsWith(":")) port = rest.slice(1);
    }
  } else {
    const colonIdx = authority.lastIndexOf(":");
    if (colonIdx !== -1) {
      host = authority.slice(0, colonIdx);
      port = authority.slice(colonIdx + 1);
    }
  }

  host = normalizeHost(host);
  if (!host) return null;

  // Drop default ports
  if ((scheme === "http" && port === "80") || (scheme === "https" && port === "443")) {
    port = "";
  }

  // Normalize repeated slashes in pathname (keep single leading slash)
  if (!pathname.startsWith("/")) pathname = "/" + pathname;
  pathname = pathname.replace(/\/{2,}/g, "/");

  const segments = pathname.split("/").filter(Boolean);
  const hostWithPort = port ? `${host}:${port}` : host;
  const sortedSearch = sortQueryString(search);
  const normalizedUrl = `${scheme}://${hostWithPort}${pathname}${sortedSearch}`;

  return {
    scheme,
    host,
    port,
    pathname,
    search,
    sortedSearch,
    hash,
    segments,
    normalizedUrl
  };
}

/**
 * Sort query string parameters canonically for exact-URL comparison.
 */
export function sortQueryString(search) {
  if (!search || search === "?") return "";
  const raw = search.startsWith("?") ? search.slice(1) : search;
  if (!raw) return "";
  const pairs = raw.split("&").filter(Boolean).map((pair) => {
    const eq = pair.indexOf("=");
    if (eq === -1) return { k: pair, v: "" , hasEq: false };
    return { k: pair.slice(0, eq), v: pair.slice(eq + 1), hasEq: true };
  });
  pairs.sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : a.v < b.v ? -1 : a.v > b.v ? 1 : 0));
  return "?" + pairs.map((p) => (p.hasEq ? `${p.k}=${p.v}` : p.k)).join("&");
}

/**
 * Canonicalize a subpath rule value (strips fragment, trailing slash except root).
 */
export function normalizeSubpath(raw) {
  const parsed = parseHttpUrl(raw);
  if (!parsed) return "";
  let path = parsed.pathname;
  if (path.length > 1 && path.endsWith("/")) {
    path = path.slice(0, -1);
  }
  const hasExplicitScheme = /^https?:\/\//i.test(String(raw || "").trim());
  const portPart = parsed.port ? `:${parsed.port}` : "";
  return hasExplicitScheme
    ? `${parsed.scheme}://${parsed.host}${portPart}${path}`
    : `${parsed.host}${portPart}${path}`;
}

/**
 * Segment-boundary subpath matcher.
 * `/docs` matches `/docs`, `/docs/`, `/docs/guide`, `/docs?v=1` — NEVER `/docs2` or `/docs-old`.
 */
export function subpathMatches(ruleValue, targetUrl) {
  const ruleStr = String(ruleValue || "").trim();
  const hasExplicitScheme = /^https?:\/\//i.test(ruleStr);
  const rule = parseHttpUrl(ruleStr);
  const target = parseHttpUrl(targetUrl);
  if (!rule || !target) return false;

  if (hasExplicitScheme && rule.scheme !== target.scheme) return false;
  if (rule.host !== target.host) return false;
  if (rule.port !== target.port) return false;

  const rulePath = rule.pathname.length > 1 && rule.pathname.endsWith("/")
    ? rule.pathname.slice(0, -1)
    : rule.pathname;
  const targetPath = target.pathname;

  if (rulePath === "/") return true;
  if (targetPath === rulePath) return true;
  return targetPath.startsWith(rulePath + "/");
}

/**
 * Exact URL matcher (ignores fragment; canonicalizes query order and default ports).
 */
export function exactUrlMatches(ruleValue, targetUrl) {
  const ruleStr = String(ruleValue || "").trim();
  const hasExplicitScheme = /^https?:\/\//i.test(ruleStr);
  const rule = parseHttpUrl(ruleStr);
  const target = parseHttpUrl(targetUrl);
  if (!rule || !target) return false;

  if (hasExplicitScheme && rule.scheme !== target.scheme) return false;
  if (rule.host !== target.host) return false;
  if (rule.port !== target.port) return false;
  if (rule.pathname !== target.pathname) return false;
  return rule.sortedSearch === target.sortedSearch;
}

/**
 * Hostname equality or subdomain match for site (eTLD+1) rules.
 */
export function siteMatchesHost(siteValue, targetHost) {
  const site = normalizeHost(siteValue);
  const host = normalizeHost(targetHost);
  if (!site || !host) return false;
  return host === site || host.endsWith("." + site);
}

/**
 * Escape string for safe inclusion in RE2-compatible DNR regexFilter.
 */
export function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Build RE2-compatible DNR regexFilter enforcing segment-boundary subpath matching.
 */
export function buildSubpathRegex(ruleValue) {
  const ruleStr = String(ruleValue || "").trim();
  const hasExplicitScheme = /^https?:\/\//i.test(ruleStr);
  const parsed = parseHttpUrl(ruleStr);
  if (!parsed) return null;

  const schemePart = hasExplicitScheme ? `${escapeRegex(parsed.scheme)}://` : "https?://";
  const hostPart = escapeRegex(parsed.host + (parsed.port ? `:${parsed.port}` : ""));
  const cleanPath = parsed.pathname.length > 1 && parsed.pathname.endsWith("/")
    ? parsed.pathname.slice(0, -1)
    : parsed.pathname;

  if (cleanPath === "/") {
    return `^${schemePart}${hostPart}(/|$|\\?)`;
  }
  return `^${schemePart}${hostPart}${escapeRegex(cleanPath)}(/|$|\\?|#)`;
}

/**
 * Build RE2-compatible DNR regexFilter for exact URL matching (ignoring #fragment).
 */
export function buildExactUrlRegex(ruleValue) {
  const ruleStr = String(ruleValue || "").trim();
  const hasExplicitScheme = /^https?:\/\//i.test(ruleStr);
  const parsed = parseHttpUrl(ruleStr);
  if (!parsed) return null;

  const schemePart = hasExplicitScheme ? `${escapeRegex(parsed.scheme)}://` : "https?://";
  const hostPart = escapeRegex(parsed.host + (parsed.port ? `:${parsed.port}` : ""));
  const pathPart = escapeRegex(parsed.pathname);
  const queryPart = parsed.search ? escapeRegex(parsed.search) : "";
  return `^${schemePart}${hostPart}${pathPart}${queryPart}(#.*)?$`;
}

/**
 * Produce stable canonical JSON string (sorted object keys recursively).
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",") + "}";
}

/**
 * Pure-JS deterministic 64-bit FNV-1a-derived hex digest (synchronous, cross-runtime).
 * For integrity verification of PolicyDocument snapshots across SW/Firefox/JSC/Node.
 */
export function computePolicyDigest(policy) {
  const clone = { ...policy };
  delete clone.digestSha256;
  const text = canonicalJson(clone);

  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + ((h1 >>> 16) & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  h1 ^= text.length;
  h1 = Math.imul(h1 ^ (h1 >>> 16), 0x85ebca6b);
  h2 = Math.imul(h2 ^ (h2 >>> 13), 0xc2b2ae35);
  return (
    (h1 >>> 0).toString(16).padStart(8, "0") +
    (h2 >>> 0).toString(16).padStart(8, "0") +
    ((h1 ^ h2) >>> 0).toString(16).padStart(8, "0") +
    ((h1 + h2) >>> 0).toString(16).padStart(8, "0")
  );
}

/**
 * Validate a CSS selector before saving or injecting.
 * Rejects destructive root selectors and CSS breakout/injection tokens.
 */
const FORBIDDEN_ROOT_SELECTORS = new Set(["html", "body", "*", ":root", "head", "script", "style", "meta", "title"]);

export function validateCssSelector(raw) {
  if (!raw || typeof raw !== "string") {
    return { valid: false, reason: "Selector must be a non-empty string." };
  }
  const selector = raw.trim();
  if (!selector || selector.length > 512) {
    return { valid: false, reason: "Selector length must be between 1 and 512 characters." };
  }
  if (/[{};]/.test(selector) || /<\/style/i.test(selector) || /@import/i.test(selector) || /url\s*\(/i.test(selector)) {
    return { valid: false, reason: "Selector contains disallowed CSS syntax characters." };
  }
  const parts = selector.split(",").map((s) => s.trim().toLowerCase());
  for (const part of parts) {
    if (!part) return { valid: false, reason: "Empty selector segment." };
    if (FORBIDDEN_ROOT_SELECTORS.has(part)) {
      return { valid: false, reason: `Selector "${part}" is too broad and would break the page.` };
    }
  }
  return { valid: true, selector };
}

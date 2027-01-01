// SPDX-License-Identifier: Apache-2.0
// 5-Minute RAM-Only Session Risk Memory & 15-Second Borderline Speed Bump helpers.
// Pure functions (zero DOM/chrome dependencies) so unit tests run directly in `jsc`.
// Privacy invariant: NEVER persist risk events to chrome.storage.local or send over network.

export const RISK_WINDOW_MS = 5 * 60 * 1000;
export const RISK_ESCALATION_THRESHOLD = 4;
export const SPEED_BUMP_SECONDS = 15;
export const SPEED_BUMP_ALLOW_TTL_MS = 10 * 60 * 1000;
export const MAX_RISK_EVENTS = 64;

const RISK_WEIGHTS = Object.freeze({
  hard_block: 2,
  visual_flag: 1,
  borderline: 1,
  speed_bump_continue: 1
});

export function pruneRiskEvents(events, now = Date.now()) {
  if (!Array.isArray(events) || events.length === 0) return [];
  const cutoff = now - RISK_WINDOW_MS;
  const kept = [];
  for (const ev of events) {
    if (!ev || typeof ev.ts !== "number") continue;
    if (ev.ts >= cutoff && ev.ts <= now + 60000) {
      kept.push(ev);
    }
  }
  return kept.length > MAX_RISK_EVENTS ? kept.slice(-MAX_RISK_EVENTS) : kept;
}

export function computeRiskScore(events, now = Date.now()) {
  const active = pruneRiskEvents(events, now);
  let score = 0;
  for (const ev of active) {
    const w = typeof ev.weight === "number" ? ev.weight : (RISK_WEIGHTS[ev.kind] || 0);
    if (w > 0) score += w;
  }
  return score;
}

export function recordRiskEvent(events, kind, now = Date.now()) {
  const active = pruneRiskEvents(events, now);
  const weight = RISK_WEIGHTS[kind] || 0;
  if (weight <= 0) return active;
  active.push({ kind, weight, ts: now });
  return active.length > MAX_RISK_EVENTS ? active.slice(-MAX_RISK_EVENTS) : active;
}

export function shouldEscalateBorderline(events, now = Date.now()) {
  return computeRiskScore(events, now) >= RISK_ESCALATION_THRESHOLD;
}

/**
 * Normalize a URL into a stable per-tab Speed Bump allow key (origin + pathname + sorted search).
 * Ignores URL fragment (#...) so in-page anchors don't re-trigger the 15s pause.
 */
export function normalizeSpeedBumpKey(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  const trimmed = rawUrl.trim();
  const hashIdx = trimmed.indexOf("#");
  const noHash = hashIdx === -1 ? trimmed : trimmed.slice(0, hashIdx);
  const m = noHash.match(/^(https?):\/\/([^/?#]+)([^?#]*)(?:\?(.*))?$/i);
  if (!m) return noHash.toLowerCase();
  const rawAuth = m[2].toLowerCase();
  const authority = rawAuth.startsWith("www.") && rawAuth.length > 4 ? rawAuth.slice(4) : rawAuth;
  const pathname = m[3] || "/";
  const rawQuery = m[4] || "";
  if (!rawQuery) return `${authority}${pathname}`;
  const pairs = rawQuery
    .split("&")
    .filter(Boolean)
    .map((p) => {
      const eq = p.indexOf("=");
      return eq === -1 ? [p, ""] : [p.slice(0, eq), p.slice(eq + 1)];
    })
    .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  return `${authority}${pathname}?${pairs.map(([k, v]) => (v === "" ? k : `${k}=${v}`)).join("&")}`;
}

export function hasActiveSpeedBumpAllow(allows, tabId, rawUrl, now = Date.now()) {
  if (!Array.isArray(allows) || typeof tabId !== "number") return false;
  const key = normalizeSpeedBumpKey(rawUrl);
  if (!key) return false;
  for (const item of allows) {
    if (item && item.tabId === tabId && item.urlKey === key && item.expiresAt > now) {
      return true;
    }
  }
  return false;
}

export function addSpeedBumpAllow(allows, tabId, rawUrl, now = Date.now(), ttlMs = SPEED_BUMP_ALLOW_TTL_MS) {
  const key = normalizeSpeedBumpKey(rawUrl);
  if (!key || typeof tabId !== "number") return Array.isArray(allows) ? allows : [];
  const kept = (Array.isArray(allows) ? allows : []).filter(
    (item) => item && item.expiresAt > now && !(item.tabId === tabId && item.urlKey === key)
  );
  kept.push({ tabId, urlKey: key, expiresAt: now + ttlMs });
  return kept.length > 64 ? kept.slice(-64) : kept;
}

export function removeSpeedBumpAllowsForTab(allows, tabId) {
  if (!Array.isArray(allows)) return [];
  return allows.filter((item) => item && item.tabId !== tabId);
}

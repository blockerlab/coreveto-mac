// SPDX-License-Identifier: Apache-2.0
// Bounded LRU cache and fast sampled pixel-buffer hash for CoreVeto Local Visual Classifier.
// Prevents re-scanning the same image/video poster while scrolling up and down.

/**
 * Compute a fast deterministic sampled FNV-1a hex hash over a 224x224 RGBA buffer.
 * Works identically across Chromium, Firefox, Node.js, and JavaScriptCore (jsc).
 */
export function hashRgb224Buffer(rgba) {
  if (!rgba || !rgba.length) return "";
  const len = rgba.length;
  // Sample evenly (~1024 bytes) for sub-millisecond hashing without blocking UI threads
  const stride = Math.max(4, Math.floor(len / 1024) & ~3);
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < len; i += stride) {
    const v = rgba[i] ^ (rgba[i + 1] << 8) ^ (rgba[i + 2] << 16);
    h1 ^= v;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= v + ((h1 >>> 13) & 0xffff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  h1 ^= len;
  h1 = Math.imul(h1 ^ (h1 >>> 16), 0x85ebca6b);
  h2 = Math.imul(h2 ^ (h2 >>> 13), 0xc2b2ae35);
  return `px:${(h1 >>> 0).toString(16).padStart(8, "0")}${(h2 >>> 0).toString(16).padStart(8, "0")}`;
}

/**
 * O(1) Map-backed LRU verdict cache with TTL expiration.
 */
export class VisualVerdictCache {
  constructor(options = {}) {
    this.maxEntries = Math.max(16, Number(options.maxEntries) || 2000);
    this.ttlMs = Math.max(1000, Number(options.ttlMs) || 30 * 60 * 1000); // 30m default
    this.map = new Map();
    this.hits = 0;
    this.misses = 0;
  }

  get(key, nowMs = Date.now()) {
    if (!key) {
      this.misses += 1;
      return null;
    }
    const entry = this.map.get(key);
    if (!entry) {
      this.misses += 1;
      return null;
    }
    if (nowMs >= entry.expiresAt) {
      this.map.delete(key);
      this.misses += 1;
      return null;
    }
    // Promote to MRU by re-inserting
    this.map.delete(key);
    this.map.set(key, entry);
    this.hits += 1;
    return entry.verdict;
  }

  set(key, verdict, nowMs = Date.now()) {
    if (!key || !verdict) return;
    if (this.map.has(key)) {
      this.map.delete(key);
    } else if (this.map.size >= this.maxEntries) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey !== undefined) this.map.delete(oldestKey);
    }
    this.map.set(key, {
      verdict,
      expiresAt: nowMs + this.ttlMs
    });
  }

  delete(key) {
    return this.map.delete(key);
  }

  clear() {
    this.map.clear();
    this.hits = 0;
    this.misses = 0;
  }

  stats() {
    return {
      size: this.map.size,
      maxEntries: this.maxEntries,
      ttlMs: this.ttlMs,
      hits: this.hits,
      misses: this.misses
    };
  }
}

// SPDX-License-Identifier: Apache-2.0
// CoreVeto content script (document_start).
// Injects clean-room distraction-removal CSS, per-site CSS element-hiding selectors,
// inline media hiding for blocked-media hosts, and Keyword Guard redirect checks.

"use strict";

(function () {
  const STYLE_ELEMENT_ID = "coreveto-element-css";

  // Clean-room CSS selectors for the 9 built-in distraction removal presets.
  const PRESET_CSS = {
    youtubeShorts: {
      hosts: ["youtube.com"],
      css: `
        ytd-reel-shelf-renderer,
        ytd-rich-shelf-renderer[is-shorts],
        ytd-guide-entry-renderer:has(a[title="Shorts"]),
        ytd-mini-guide-entry-renderer:has(a[title="Shorts"]),
        ytm-pivot-bar-item-renderer:has(.pivot-shorts),
        a[href^="/shorts/"] {
          display: none !important;
        }
      `,
    },
    youtubeHomeFeed: {
      hosts: ["youtube.com"],
      css: `
        ytd-browse[page-subtype="home"] ytd-rich-grid-renderer,
        ytd-browse[page-subtype="home"] #contents,
        ytm-browse[page-subtype="home"] ytm-section-list-renderer {
          display: none !important;
        }
      `,
    },
    youtubeSidebarAndEndScreens: {
      hosts: ["youtube.com"],
      css: `
        #secondary #related,
        ytd-watch-next-secondary-results-renderer,
        .ytp-endscreen-content,
        .ytp-ce-element,
        .ytp-autonav-endscreen-upnext-container,
        button[data-tooltip-target-id="ytp-autonav-toggle-button"] {
          display: none !important;
        }
      `,
    },
    youtubeComments: {
      hosts: ["youtube.com"],
      css: `
        #comments,
        ytd-comments,
        ytm-comment-section-renderer {
          display: none !important;
        }
      `,
    },
    instagramReelsAndExplore: {
      hosts: ["instagram.com"],
      css: `
        a[href^="/reels/"],
        a[href^="/explore/"],
        a[href="/reels/"],
        a[href="/explore/"] {
          display: none !important;
        }
      `,
    },
    facebookFeedAndReels: {
      hosts: ["facebook.com"],
      css: `
        div[role="feed"],
        div[aria-label="Reels"],
        a[href*="/reel/"],
        a[href*="/watch/"],
        a[aria-label="Reels"],
        a[aria-label="Video"] {
          display: none !important;
        }
      `,
    },
    redditHomeFeed: {
      hosts: ["reddit.com"],
      css: `
        shreddit-feed[feed-type="home"],
        shreddit-feed[feed-type="popular"],
        main[data-testid="frontpage-sidebar"],
        div[data-testid="frontpage-feed"],
        faceplate-tracker[noun="popular_feed"] {
          display: none !important;
        }
      `,
    },
    xTwitterHomeFeed: {
      hosts: ["x.com", "twitter.com"],
      css: `
        div[aria-label="Timeline: Your Home Timeline"],
        div[aria-label="Timeline: Explore"],
        div[aria-label="Timeline: Trending now"],
        a[data-testid="AppTabBar_Explore_Link"] {
          display: none !important;
        }
      `,
    },
    linkedInFeed: {
      hosts: ["linkedin.com"],
      css: `
        main.scaffold-layout__main div.scaffold-finite-scroll__content,
        div[data-id^="urn:li:activity:"],
        aside.scaffold-layout__aside div.news-module {
          display: none !important;
        }
      `,
    },
  };

  let activePolicy = null;
  let lastCheckedURL = "";
  let fleeReported = false;

  function currentHost() {
    return (location.hostname || "").toLowerCase().replace(/^www\./, "");
  }

  function hostMatches(pattern, host) {
    const clean = String(pattern || "")
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/^www\./, "")
      .split("/")[0];
    if (!clean) return false;
    if (clean === "*") return true;
    return host === clean || host.endsWith("." + clean);
  }

  function isRuleActive(rule, nowMs) {
    if (!rule || !rule.action || !rule.hostPattern) return false;
    if (typeof rule.expiresAtEpochMs === "number" && nowMs >= rule.expiresAtEpochMs) {
      return false;
    }
    return true;
  }

  function injectCSS(cssText) {
    const existing = document.getElementById(STYLE_ELEMENT_ID);
    if (!cssText.trim()) {
      if (existing) existing.remove();
      return;
    }
    const style = existing || document.createElement("style");
    style.id = STYLE_ELEMENT_ID;
    style.textContent = cssText;
    if (!existing) {
      (document.documentElement || document.head || document).appendChild(style);
    }
  }

  function computeEffectiveCSS(policy, nowMs) {
    const host = currentHost();
    const chunks = [];
    const appliedReasons = [];

    // Distraction presets
    for (const preset of policy.distractionPresets || []) {
      const def = PRESET_CSS[preset];
      if (!def) continue;
      if (def.hosts.some((h) => hostMatches(h, host))) {
        chunks.push(def.css);
        appliedReasons.push(`Preset: ${preset}`);
      }
    }

    // Check allowMedia exception first
    const allowedDomains = policy.allowedDomains || [];
    const hasGlobalAllow = allowedDomains.some((d) => hostMatches(d, host));
    let hasRuleAllow = false;
    const blotSelectors = [];
    let blockImages = false;
    let blockVideoAudio = false;

    for (const rule of policy.mediaRules || []) {
      if (!isRuleActive(rule, nowMs)) continue;
      if (!hostMatches(rule.hostPattern, host)) continue;

      if (rule.action === "allowMedia") {
        hasRuleAllow = true;
      } else if (rule.action === "blockMedia") {
        blockImages = true;
        blockVideoAudio = true;
        appliedReasons.push(`Media block (${rule.hostPattern})`);
      } else if (rule.action === "blockImagesOnly") {
        blockImages = true;
        appliedReasons.push(`Image block (${rule.hostPattern})`);
      } else if (rule.action === "blockVideoAndAudio") {
        blockVideoAudio = true;
        appliedReasons.push(`Video/audio block (${rule.hostPattern})`);
      } else if (rule.action === "blotSelectors" && Array.isArray(rule.cssSelectors)) {
        for (const sel of rule.cssSelectors) {
          const trimmed = String(sel || "").trim();
          if (trimmed) blotSelectors.push(trimmed);
        }
        if (rule.cssSelectors.length > 0) {
          appliedReasons.push(`Element hidden (${rule.hostPattern})`);
        }
      }
    }

    if (!hasGlobalAllow && !hasRuleAllow) {
      if (blockImages) {
        chunks.push(`
          img, picture, svg[role="img"] {
            visibility: hidden !important;
          }
        `);
      }
      if (blockVideoAudio) {
        chunks.push(`
          video, audio {
            display: none !important;
          }
        `);
      }
    }

    if (blotSelectors.length > 0) {
      chunks.push(`${blotSelectors.join(",\n")} { display: none !important; }`);
    }

    return { css: chunks.join("\n"), reasons: appliedReasons };
  }

  function checkFleeKeywords(policy) {
    if (fleeReported || window.top !== window) return;
    const host = currentHost();
    if ((policy.allowedDomains || []).some((d) => hostMatches(d, host))) return;

    const flee = policy.fleeKeywords || [];
    if (flee.length === 0) return;

    const ignored = (policy.ignoredKeywords || [])
      .map((k) => String(k || "").trim().toLowerCase())
      .filter(Boolean);
    const haystack = `${location.href} ${document.title || ""}`.toLowerCase();

    for (const ig of ignored) {
      if (haystack.includes(ig)) return;
    }

    for (const rawKW of flee) {
      const kw = String(rawKW || "").trim().toLowerCase();
      if (!kw || kw.length < 2) continue;
      if (haystack.includes(kw)) {
        fleeReported = true;
        chrome.runtime.sendMessage({
          type: "cg_flee_redirect",
          style: policy.blockPageStyle || "standard",
          reason: `Blocked keyword: ${kw}`,
          url: location.href,
        });
        return;
      }
    }
  }

  function applyPolicy(policy, nowMs) {
    activePolicy = policy;
    const { css, reasons } = computeEffectiveCSS(policy, nowMs);
    injectCSS(css);
    if (reasons.length > 0 && window.top === window) {
      chrome.runtime.sendMessage({
        type: "cg_record_verdict",
        action: "hidden",
        reason: reasons[0],
        url: location.href,
        resourceType: "dom",
      });
    }
    checkFleeKeywords(policy);
  }

  function onNavigationTick() {
    if (!activePolicy) return;
    if (location.href !== lastCheckedURL) {
      lastCheckedURL = location.href;
      fleeReported = false;
      applyPolicy(activePolicy, Date.now());
    } else {
      checkFleeKeywords(activePolicy);
    }
  }

  chrome.runtime.sendMessage({ type: "cg_get_policy" }, (response) => {
    if (chrome.runtime.lastError || !response || !response.policy) return;
    lastCheckedURL = location.href;
    applyPolicy(response.policy, response.nowMs || Date.now());
  });

  if (chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((message) => {
      if (!message || message.type !== "cg_policy_updated" || !message.policy) return;
      applyPolicy(message.policy, message.nowMs || Date.now());
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (activePolicy) checkFleeKeywords(activePolicy);
  });
  window.addEventListener("popstate", onNavigationTick);
  window.addEventListener("yt-navigate-finish", onNavigationTick);
  setInterval(onNavigationTick, 1500);
})();

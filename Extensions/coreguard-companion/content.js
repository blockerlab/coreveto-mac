// SPDX-License-Identifier: Apache-2.0
// CoreVeto content script (document_start, all_frames: true).
// Injects clean-room distraction-removal CSS (keeping Search & DMs usable on social sites),
// per-site CSS element-hiding selectors, hardened per-site inline media suppression
// (data:image, blob:, <video>, <audio>, <canvas>, SVG threshold, open Shadow DOM),
// and Keyword Guard redirect checks.
//
// Product invariant: NO global all-sites image/video blocking. Wildcard "*" media rules are ignored.

"use strict";

(function () {
  const STYLE_ELEMENT_ID = "coreveto-element-css";
  const VISUAL_STYLE_ID = "coreveto-visual-css";
  const SMALL_SVG_MAX_PX = 32;
  const ATTR_FILTER = ["src", "srcset", "poster", "style", "data-src"];
  const VISUAL_MODEL_SIZE = 384;
  const PLACEHOLDER_SVG_DATA_URI =
    "data:image/svg+xml;charset=utf-8," +
    encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">' +
      '<rect width="24" height="24" fill="#cbd5e1"/></svg>'
    );
  const DEFAULT_TRUSTED_VISUAL_DOMAINS = [
    // Developer & Documentation
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
    "stackoverflow.com", "stackexchange.com", "developer.mozilla.org", "npmjs.com",
    "pypi.org", "docs.rs", "crates.io", "pkg.go.dev",
    // Productivity, Work & Communication
    "docs.google.com", "sheets.google.com", "slides.google.com", "drive.google.com",
    "mail.google.com", "calendar.google.com", "meet.google.com", "keep.google.com",
    "notion.so", "linear.app", "figma.com", "slack.com", "zoom.us",
    "teams.microsoft.com", "office.com", "outlook.live.com", "outlook.office.com",
    "onedrive.live.com", "icloud.com", "atlassian.net", "jira.com", "trello.com",
    // Education & Reference
    "wikipedia.org", "wikimedia.org", "wiktionary.org", "khanacademy.org",
    "coursera.org", "edx.org", "arxiv.org", "scholar.google.com",
    // Banking, Finance & Payments
    "paypal.com", "stripe.com", "wise.com", "chase.com", "bankofamerica.com",
    "wellsfargo.com", "citibank.com", "capitalone.com", "revolut.com", "hsbc.com",
    // Local / Loopback
    "localhost", "127.0.0.1"
  ];
  let forceVisualWakeForTab = false;

  // Clean-room CSS selectors for the 9 built-in distraction removal presets.
  // Social presets include `excludePaths` so Search & DMs stay usable.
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
      `
    },
    youtubeHomeFeed: {
      hosts: ["youtube.com"],
      onlyPaths: ["/"],
      css: `
        ytd-browse[page-subtype="home"] ytd-rich-grid-renderer,
        ytd-browse[page-subtype="home"] #contents,
        ytm-browse[page-subtype="home"] ytm-section-list-renderer {
          display: none !important;
        }
      `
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
      `
    },
    youtubeComments: {
      hosts: ["youtube.com"],
      css: `
        #comments,
        ytd-comments,
        ytm-comment-section-renderer {
          display: none !important;
        }
      `
    },
    instagramReelsAndExplore: {
      hosts: ["instagram.com"],
      excludePaths: ["/direct", "/accounts"],
      css: `
        a[href^="/reels/"],
        a[href^="/explore/"],
        a[href="/reels/"],
        a[href="/explore/"] {
          display: none !important;
        }
      `
    },
    facebookFeedAndReels: {
      hosts: ["facebook.com"],
      excludePaths: ["/messages", "/search"],
      css: `
        div[role="feed"],
        div[aria-label="Reels"],
        a[href*="/reel/"],
        a[href*="/watch/"],
        a[aria-label="Reels"],
        a[aria-label="Video"] {
          display: none !important;
        }
      `
    },
    redditHomeFeed: {
      hosts: ["reddit.com"],
      excludePaths: ["/search", "/chat", "/message", "/messages"],
      css: `
        shreddit-feed[feed-type="home"],
        shreddit-feed[feed-type="popular"],
        main[data-testid="frontpage-sidebar"],
        div[data-testid="frontpage-feed"],
        faceplate-tracker[noun="popular_feed"] {
          display: none !important;
        }
      `
    },
    xTwitterHomeFeed: {
      hosts: ["x.com", "twitter.com"],
      excludePaths: ["/search", "/messages", "/compose", "/i/chat"],
      css: `
        div[aria-label="Timeline: Your Home Timeline"],
        div[aria-label="Timeline: Explore"],
        div[aria-label="Timeline: Trending now"],
        a[data-testid="AppTabBar_Explore_Link"] {
          display: none !important;
        }
      `
    },
    linkedInFeed: {
      hosts: ["linkedin.com"],
      excludePaths: ["/messaging", "/search", "/jobs"],
      css: `
        main.scaffold-layout__main div.scaffold-finite-scroll__content,
        div[data-id^="urn:li:activity:"],
        aside.scaffold-layout__aside div.news-module {
          display: none !important;
        }
      `
    }
  };

  let activePolicy = null;
  let lastCheckedURL = "";
  let fleeReported = false;
  let activeMediaFlags = { blockImages: false, blockVideoAudio: false };
  let activeCSSText = "";

  let observer = null;
  let rafScheduled = false;
  const pendingRoots = new Set();
  const processedNodes = new WeakSet();
  const observedRoots = new WeakSet();

  // Opt-in Local Visual Classifier state
  const VISUAL_MIN_DIM_PX = 96;
  let visualEnabled = false;
  let visualMode = "strict";
  let visualIntersection = null;
  let visualTaskSeq = 0;
  const visualStateMap = new WeakMap(); // el -> { taskId, status, url }
  const visualUrlVerdictCache = new Map(); // url -> "safe" | "flagged"
  const taintedVideos = new WeakSet();
  const videoTimers = new WeakMap();
  let visualCanvas = null;
  let visualTabScannedCount = 0;
  let visualTabFlaggedCount = 0;
  let pageSoftFunnelCount = 0;

  const PURE_ADULT_MEDIA_CDNS = [
    "redgifs.com", "erome.com", "bunkr.si", "bunkr.cr", "bunkr.sk", "bunkr.su",
    "bunkr.ph", "bunkrr.su", "phncdn.com", "xvideos-cdn.com", "xhcdn.com",
    "pornhub.com", "xhamster.com", "xnxx-cdn.com", "spankbang.com", "eporner.com",
    "coomer.su", "coomer.party", "kemono.su", "fapello.com", "rule34.xxx",
    "gelbooru.com", "nhentai.net"
  ];
  const PURE_ADULT_OUTBOUND_HOSTS = [
    "onlyfans.com", "fansly.com", "chaturbate.com", "stripchat.com", "bongacams.com",
    "cam4.com", "myfreecams.com", "manyvids.com", "loyalfans.com", "justfor.fans",
    "fancentro.com", "pornhub.com", "xvideos.com", "xnxx.com", "redgifs.com",
    "erome.com", "bunkr.si", "bunkr.cr", "bunkrr.su"
  ];
  const SOFT_FUNNEL_HOSTS = [
    "linktr.ee", "beacons.ai", "allmylinks.com", "hoo.be", "campsite.bio",
    "carrd.co", "mega.nz", "gofile.io", "t.me"
  ];
  const MIXED_VISUAL_WAKE_HOSTS = [
    "reddit.com", "x.com", "twitter.com", "instagram.com", "tiktok.com", "facebook.com",
    "bsky.app", "tumblr.com", "deviantart.com", "pixiv.net", "twitch.tv",
    "web.telegram.org", "webk.telegram.org", "webz.telegram.org", "weba.telegram.org",
    "imgur.com", "4chan.org", "boards.4chan.org", "vk.com", "pinterest.com", "threads.net"
  ];
  const MAINLINE_VIDEO_HOSTS = [
    "youtube.com", "youtu.be", "vimeo.com", "netflix.com", "disneyplus.com", "primevideo.com"
  ];
  const SKEPTICAL_TLDS = [
    ".xyz", ".top", ".cam", ".cfd", ".cyou", ".icu", ".vip",
    ".xxx", ".porn", ".sex", ".adult", ".sexy"
  ];
  const SEARCH_ENGINE_HOSTS = [
    "google.com", "bing.com", "duckduckgo.com", "search.brave.com",
    "search.yahoo.com", "ecosia.org", "startpage.com", "kagi.com"
  ];
  const AI_CHAT_PROMPT_HOSTS = [
    "chatgpt.com", "chat.openai.com", "claude.ai", "grok.com", "gemini.google.com",
    "copilot.microsoft.com", "poe.com", "perplexity.ai", "character.ai",
    "civitai.com", "janitorai.com", "crushon.ai", "spicychat.ai", "chub.ai"
  ];
  const AI_CHAT_CODING_HOSTS = [
    "chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com",
    "copilot.microsoft.com", "perplexity.ai"
  ];
  const AI_CHAT_EXPLICIT_PROMPT_RE =
    /\b(nsfw\s+(?:roleplay|rp|story|chat|image|prompt|art|pic|video|gen(?:erator)?)|erotic\s+(?:story|roleplay|rp|scene|fiction)|explicit\s+(?:sex|sexual|nude|erotic)\s*(?:scene|story|roleplay|image)?|generate\s+(?:a\s+)?(?:nude|naked|porn|hentai|nsfw|topless|explicit)|undress\s+(?:her|him|this|photo|image|person)|deepfake\s+(?:nude|porn|sex)|remove\s+(?:her|his|their)\s+clothes|bypass\s+nsfw\s+filter|uncensored\s+(?:sex|porn|nsfw|erotic)|hentai\s+(?:image|story|roleplay|art)|sexting\s+roleplay|make\s+(?:her|him)\s+naked|porn\s+script)\b/i;

  function safeParseHostAndPath(rawUrl) {
    try {
      const u = new URL(rawUrl);
      if (u.protocol !== "http:" && u.protocol !== "https:") return null;
      return {
        host: u.hostname.toLowerCase().replace(/^www\./, ""),
        path: u.pathname || "/",
        search: u.search || "",
        href: u.href
      };
    } catch {
      return null;
    }
  }

  function unwrapProxyUrlLocal(rawUrl) {
    let cur = rawUrl;
    let out = null;
    for (let depth = 0; depth < 2; depth++) {
      const p = safeParseHostAndPath(cur);
      if (!p) break;
      let next = null;
      if (p.host.endsWith(".translate.goog")) {
        const sub = p.host.slice(0, -".translate.goog".length);
        if (sub) {
          const ph = "\u0000";
          const rh = sub.split("--").join(ph).replace(/-/g, ".").split(ph).join("-").replace(/^www\./, "");
          const sp = new URLSearchParams(p.search);
          for (const k of Array.from(sp.keys())) {
            if (k.toLowerCase().startsWith("_x_tr_")) sp.delete(k);
          }
          const qs = sp.toString();
          next = { unwrappedUrl: `https://${rh}${p.path}${qs ? "?" + qs : ""}`, unwrappedHost: rh, proxyKind: "translate_goog" };
        }
      } else if (p.host === "translate.google.com" && p.path.startsWith("/translate")) {
        const u = new URLSearchParams(p.search).get("u");
        const ip = u ? safeParseHostAndPath(u) : null;
        if (ip) next = { unwrappedUrl: ip.href, unwrappedHost: ip.host, proxyKind: "google_translate" };
      } else if (p.host === "web.archive.org") {
        const m = p.path.match(/^\/web\/[0-9*]+[a-z_]*\/(https?:\/\/.+)$/i);
        const ip = m ? safeParseHostAndPath(m[1] + p.search) : null;
        if (ip) next = { unwrappedUrl: ip.href, unwrappedHost: ip.host, proxyKind: "wayback" };
      } else if (p.host === "archive.ph" || p.host === "archive.is" || p.host === "archive.today" || p.host === "archive.md") {
        const q = new URLSearchParams(p.search).get("url");
        const pm = p.path.match(/^\/(?:o\/[^/]+\/)?(https?:\/\/.+)$/i);
        const ip = q ? safeParseHostAndPath(q) : (pm ? safeParseHostAndPath(pm[1] + p.search) : null);
        if (ip) next = { unwrappedUrl: ip.href, unwrappedHost: ip.host, proxyKind: "archive" };
      } else if (p.host === "google.com" && p.path.startsWith("/amp/")) {
        const am = p.path.match(/^\/amp\/(?:s\/)?([^/]+\.[^/]+(?:\/.*)?)$/i);
        const ip = am ? safeParseHostAndPath(`https://${am[1]}${p.search}`) : null;
        if (ip) next = { unwrappedUrl: ip.href, unwrappedHost: ip.host, proxyKind: "google_amp" };
      } else if (p.host === "r.jina.ai" || p.host === "12ft.io") {
        const q = p.host === "12ft.io" && p.path.startsWith("/proxy") ? new URLSearchParams(p.search).get("q") : null;
        let dec = p.path.slice(1) + p.search;
        try { dec = decodeURIComponent(dec); } catch {}
        const ip = q ? safeParseHostAndPath(q) : (/^https?:\/\//i.test(dec) ? safeParseHostAndPath(dec) : null);
        if (ip) next = { unwrappedUrl: ip.href, unwrappedHost: ip.host, proxyKind: p.host };
      }
      if (!next || next.unwrappedUrl === cur) break;
      out = next;
      cur = next.unwrappedUrl;
    }
    return out;
  }

  function isPublicIpv4(h) {
    const m = String(h || "").match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return false;
    const a = Number(m[1]), b = Number(m[2]);
    if (a > 255 || b > 255 || Number(m[3]) > 255 || Number(m[4]) > 255) return false;
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 192 && b === 168) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    return true;
  }

  function isMixedWakeHost(host) {
    return MIXED_VISUAL_WAKE_HOSTS.some((d) => hostMatches(d, host));
  }

  function shouldWakeVisualForCurrentPage(policy) {
    if (isHostTrustedForVisual(policy)) return false;
    if (forceVisualWakeForTab) return true;
    const host = currentHost();
    // Mainline video platforms (e.g. YouTube Shorts) have sparse text + creator Linktree links
    // and already have dedicated YouTube Restricted Mode / distraction presets; don't wake
    // the unknown-gallery Visual Shield heuristic unless Brain explicitly forced it.
    if (MAINLINE_VIDEO_HOSTS.some((d) => hostMatches(d, host))) return false;
    if (isMixedWakeHost(host)) return true;
    if (SKEPTICAL_TLDS.some((tld) => host.endsWith(tld)) || isPublicIpv4(host)) return true;
    if (pageSoftFunnelCount >= 1) return true;
    try {
      const bodyText = (document.body?.innerText || "").slice(0, 2000);
      if (/are you (?:over )?18|must be 18|enter if you are 18/i.test(bodyText)) return true;
      const imgs = document.querySelectorAll ? document.querySelectorAll("img") : [];
      let largeCount = 0;
      for (let i = 0; i < imgs.length && largeCount < 6; i++) {
        const img = imgs[i];
        const w = img.naturalWidth || img.width || 0;
        const h = img.naturalHeight || img.height || 0;
        if (w >= VISUAL_MIN_DIM_PX && h >= VISUAL_MIN_DIM_PX) largeCount += 1;
      }
      if (largeCount >= 6) {
        const words = bodyText.split(/\s+/).filter(Boolean).length;
        if (words < 180) return true;
      }
    } catch {}
    return false;
  }

  function recordGalleryVerdictAndMaybeBlock(policy, decision) {
    visualTabScannedCount += 1;
    if (decision === "flagged") visualTabFlaggedCount += 1;
    // 3-Thumbnail Fast Gallery Verdict: only kill parent tab on non-mixed, non-trusted gallery/unknown pages
    if (
      !fleeReported &&
      policy &&
      !isHostTrustedForVisual(policy) &&
      !isMixedWakeHost(currentHost()) &&
      visualTabScannedCount <= 6 &&
      visualTabFlaggedCount >= 2
    ) {
      triggerKeywordRedirect(policy, currentHost(), "Visual Shield gallery verdict");
    }
  }

  function isSmallOrDecorativeImage(el, src) {
    const clean = String(src || "").split("?")[0].split("#")[0].toLowerCase();
    if (clean.endsWith(".svg") || clean.endsWith(".ico") || clean.startsWith("data:image/svg+xml")) {
      return true;
    }
    if (el.naturalWidth > 0 && el.naturalHeight > 0) {
      if (el.naturalWidth < VISUAL_MIN_DIM_PX || el.naturalHeight < VISUAL_MIN_DIM_PX) return true;
    }
    const attrW = Number(el.getAttribute && el.getAttribute("width"));
    const attrH = Number(el.getAttribute && el.getAttribute("height"));
    if ((attrW > 0 && attrW < VISUAL_MIN_DIM_PX) || (attrH > 0 && attrH < VISUAL_MIN_DIM_PX)) {
      return true;
    }
    if (typeof el.getBoundingClientRect === "function") {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0 && (rect.width < VISUAL_MIN_DIM_PX || rect.height < VISUAL_MIN_DIM_PX)) {
        return true;
      }
    }
    return false;
  }

  function rememberVisualUrlVerdict(url, decision) {
    if (!url || (decision !== "safe" && decision !== "flagged")) return;
    if (visualUrlVerdictCache.size > 1000) {
      const firstKey = visualUrlVerdictCache.keys().next().value;
      if (firstKey !== undefined) visualUrlVerdictCache.delete(firstKey);
    }
    visualUrlVerdictCache.set(url, decision);
  }

  function isHostTrustedForVisual(policy) {
    const host = currentHost();
    if (!host) return true;
    if (host === "localhost" || host === "127.0.0.1" || host.endsWith(".gov") || host.endsWith(".edu") || host.endsWith(".mil")) {
      return true;
    }
    for (const d of DEFAULT_TRUSTED_VISUAL_DOMAINS) {
      if (hostMatches(d, host)) return true;
    }
    for (const d of policy.allowedDomains || []) {
      if (hostMatches(d, host)) return true;
    }
    for (const d of policy.visualShield?.trustedDomains || []) {
      if (hostMatches(d, host)) return true;
    }
    return false;
  }

  function applyVisualFlag(el, mode, isVideo = false) {
    if (!el || el.nodeType !== 1) return;
    el.setAttribute("data-cv-vis", "flagged");
    if (mode === "strict") {
      // Trap #5: Strip original src/srcset + swap inline neutral SVG to block "Open image in new tab"
      if (isVideo) {
        neutralizeVideoOrAudio(el);
        el.style.setProperty("visibility", "hidden", "important");
        el.style.setProperty("pointer-events", "none", "important");
      } else {
        const tag = el.tagName ? el.tagName.toLowerCase() : "";
        if (tag === "img") {
          el.removeAttribute("srcset");
          el.removeAttribute("data-src");
          el.setAttribute("src", PLACEHOLDER_SVG_DATA_URI);
          const pic = el.parentElement;
          if (pic && pic.tagName && pic.tagName.toLowerCase() === "picture") {
            const sources = pic.querySelectorAll("source");
            for (const s of sources) {
              s.removeAttribute("srcset");
              s.removeAttribute("src");
            }
          }
        } else {
          el.style.setProperty("background-image", "none", "important");
        }
        el.style.setProperty("pointer-events", "none", "important");
        el.style.setProperty("filter", "none", "important");
      }
    } else {
      el.style.setProperty("filter", "blur(24px)", "important");
    }
  }

  function clearVisualCloak(el) {
    if (!el || el.nodeType !== 1) return;
    el.setAttribute("data-cv-vis", "safe");
    el.style.removeProperty("filter");
  }

  function getVisualCanvasCtx() {
    if (!visualCanvas) {
      visualCanvas = document.createElement("canvas");
      visualCanvas.width = VISUAL_MODEL_SIZE;
      visualCanvas.height = VISUAL_MODEL_SIZE;
    }
    return visualCanvas.getContext("2d", { willReadFrequently: true });
  }

  function extractPixelsForModel(sourceEl) {
    try {
      const ctx = getVisualCanvasCtx();
      ctx.clearRect(0, 0, VISUAL_MODEL_SIZE, VISUAL_MODEL_SIZE);
      ctx.drawImage(sourceEl, 0, 0, VISUAL_MODEL_SIZE, VISUAL_MODEL_SIZE);
      return Array.from(ctx.getImageData(0, 0, VISUAL_MODEL_SIZE, VISUAL_MODEL_SIZE).data);
    } catch {
      return null; // SecurityError (tainted cross-origin canvas/video)
    }
  }

  function classifyElementVisual(el, priority) {
    if (!visualEnabled || !el || el.nodeType !== 1) return;
    const prev = visualStateMap.get(el);
    if (prev && (prev.status === "safe" || prev.status === "flagged" || prev.status === "pending")) {
      return;
    }
    const tag = el.tagName ? el.tagName.toLowerCase() : "";
    const taskId = `vt-${++visualTaskSeq}`;

    // Trap #2: <video> poster checked immediately; periodic frame sampling fails closed on CORS taint
    if (tag === "video") {
      const poster = el.getAttribute("poster") || "";
      if (poster && (poster.startsWith("http://") || poster.startsWith("https://"))) {
        visualStateMap.set(el, { taskId, status: "pending", url: poster });
        chrome.runtime.sendMessage(
          { type: "cg_visual_classify_url", taskId, url: poster, pageUrl: location.href, priority: 90 },
          (res) => {
            if (chrome.runtime.lastError || !res) return;
            if (res.decision === "flagged") {
              visualStateMap.set(el, { taskId, status: "flagged", url: poster });
              applyVisualFlag(el, visualMode, true);
            } else if (res.decision === "safe" || res.decision === "trusted") {
              visualStateMap.set(el, { taskId, status: "safe", url: poster });
              clearVisualCloak(el);
            }
          }
        );
      }

      if (!videoTimers.has(el) && !taintedVideos.has(el)) {
        const sampleFrame = () => {
          if (taintedVideos.has(el) || !visualEnabled || el.paused || el.readyState < 2) return;
          const pixels = extractPixelsForModel(el);
          if (!pixels) {
            // SecurityError: cross-origin stream without CORS — stop retrying & fail closed in Strict Mode
            taintedVideos.add(el);
            if (visualMode === "strict") applyVisualFlag(el, "strict", true);
            return;
          }
          chrome.runtime.sendMessage(
            {
              type: "cg_visual_classify_pixels",
              taskId: `vf-${++visualTaskSeq}`,
              pixels,
              pageUrl: location.href,
              resourceType: "media",
              priority: 90
            },
            (res) => {
              if (chrome.runtime.lastError || !res) return;
              if (res.decision === "flagged") {
                visualStateMap.set(el, { status: "flagged" });
                applyVisualFlag(el, visualMode, true);
              } else if (res.decision === "safe" || res.decision === "trusted") {
                visualStateMap.set(el, { status: "safe" });
                clearVisualCloak(el);
              }
            }
          );
        };
        const timer = setInterval(sampleFrame, 2000);
        videoTimers.set(el, timer);
        el.addEventListener("play", sampleFrame);
      }
      return;
    }

    // <img> handling: skip small/decorative icons immediately, reuse per-tab URL verdict cache
    if (tag === "img") {
      const src = el.currentSrc || el.getAttribute("src") || "";
      if (!src || src === PLACEHOLDER_SVG_DATA_URI) return;
      if (isSmallOrDecorativeImage(el, src)) {
        visualStateMap.set(el, { taskId, status: "safe", url: src });
        clearVisualCloak(el);
        return;
      }
      const cachedDecision = visualUrlVerdictCache.get(src);
      if (cachedDecision === "safe") {
        visualStateMap.set(el, { taskId, status: "safe", url: src });
        clearVisualCloak(el);
        return;
      }
      if (cachedDecision === "flagged") {
        visualStateMap.set(el, { taskId, status: "flagged", url: src });
        applyVisualFlag(el, visualMode, false);
        return;
      }
      if (src.startsWith("blob:") || src.startsWith("data:image/")) {
        if (!el.complete) {
          el.addEventListener("load", () => classifyElementVisual(el, priority), { once: true });
          return;
        }
        const pixels = extractPixelsForModel(el);
        if (!pixels) {
          if (visualMode === "strict") applyVisualFlag(el, "strict", false);
          return;
        }
        visualStateMap.set(el, { taskId, status: "pending", url: src.slice(0, 64) });
        chrome.runtime.sendMessage(
          { type: "cg_visual_classify_pixels", taskId, pixels, pageUrl: location.href, resourceType: "image", priority },
          (res) => {
            if (chrome.runtime.lastError || !res) return;
            if (res.decision === "flagged") {
              visualStateMap.set(el, { taskId, status: "flagged" });
              applyVisualFlag(el, visualMode, false);
            } else if (res.decision === "error" && visualMode === "strict") {
              visualStateMap.set(el, { taskId, status: "flagged" });
              applyVisualFlag(el, "strict", false);
            } else {
              visualStateMap.set(el, { taskId, status: "safe" });
              clearVisualCloak(el);
            }
          }
        );
      } else if (src.startsWith("http://") || src.startsWith("https://")) {
        visualStateMap.set(el, { taskId, status: "pending", url: src });
        chrome.runtime.sendMessage(
          { type: "cg_visual_classify_url", taskId, url: src, pageUrl: location.href, priority },
          (res) => {
            if (chrome.runtime.lastError || !res) return;
            if (res.decision === "flagged") {
              rememberVisualUrlVerdict(src, "flagged");
              visualStateMap.set(el, { taskId, status: "flagged", url: src });
              applyVisualFlag(el, visualMode, false);
              recordGalleryVerdictAndMaybeBlock(activePolicy, "flagged");
            } else if (res.decision === "error" && visualMode === "strict") {
              visualStateMap.set(el, { taskId, status: "flagged", url: src });
              applyVisualFlag(el, "strict", false);
            } else {
              if (res.decision === "safe" || res.decision === "trusted") {
                rememberVisualUrlVerdict(src, "safe");
                recordGalleryVerdictAndMaybeBlock(activePolicy, "safe");
              }
              visualStateMap.set(el, { taskId, status: "safe", url: src });
              clearVisualCloak(el);
            }
          }
        );
      }
      return;
    }

    // CSS background-image
    if (el.hasAttribute && el.hasAttribute("style")) {
      const m = (el.getAttribute("style") || "").match(/background-image\s*:\s*url\((['"]?)(https?:\/\/[^'")]+)\1\)/i);
      if (m && m[2]) {
        visualStateMap.set(el, { taskId, status: "pending", url: m[2] });
        chrome.runtime.sendMessage(
          { type: "cg_visual_classify_url", taskId, url: m[2], pageUrl: location.href, priority },
          (res) => {
            if (chrome.runtime.lastError || !res) return;
            if (res.decision === "flagged") {
              visualStateMap.set(el, { taskId, status: "flagged", url: m[2] });
              applyVisualFlag(el, visualMode, false);
            } else if (res.decision === "error" && visualMode === "strict") {
              visualStateMap.set(el, { taskId, status: "flagged", url: m[2] });
              applyVisualFlag(el, "strict", false);
            } else {
              visualStateMap.set(el, { taskId, status: "safe", url: m[2] });
              clearVisualCloak(el);
            }
          }
        );
      }
    }
  }

  function configureVisualScanner(policy) {
    const vs = policy?.visualShield;
    const shouldRun = Boolean(vs && vs.enabled && vs.ready && shouldWakeVisualForCurrentPage(policy));
    visualEnabled = shouldRun;
    visualMode = (vs?.mode === "strict" || vs?.sensitivity === "strict") ? "strict" : "blur";

    const existingStyle = document.getElementById(VISUAL_STYLE_ID);
    if (!shouldRun) {
      if (existingStyle) existingStyle.remove();
      if (visualIntersection) {
        visualIntersection.disconnect();
        visualIntersection = null;
      }
      return;
    }

    // Zero-flash pre-blur cloak ONLY in Strict mode ("Fast Scan" / blur mode loads unblurred with zero lag)
    if (visualMode === "strict") {
      const cloakCSS = `
        img:not([data-cv-vis="safe"]):not([data-cv-vis="flagged"]),
        video:not([data-cv-vis="safe"]):not([data-cv-vis="flagged"]) {
          filter: blur(20px);
        }
      `;
      const style = existingStyle || document.createElement("style");
      style.id = VISUAL_STYLE_ID;
      style.textContent = cloakCSS;
      if (!existingStyle) (document.documentElement || document.head || document).appendChild(style);
    } else if (existingStyle) {
      existingStyle.remove();
    }

    // Immediately exempt small/decorative icons & avatars so they never wait on the model
    if (document.querySelectorAll) {
      const imgs = document.querySelectorAll("img");
      for (const img of imgs) {
        const src = img.currentSrc || img.getAttribute("src") || "";
        if (src && isSmallOrDecorativeImage(img, src)) {
          visualStateMap.set(img, { status: "safe", url: src });
          clearVisualCloak(img);
        }
      }
    }

    if (!visualIntersection && typeof IntersectionObserver === "function") {
      visualIntersection = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            const el = entry.target;
            if (entry.isIntersecting) {
              classifyElementVisual(el, 100); // IN_VIEWPORT
            } else {
              const st = visualStateMap.get(el);
              if (st && st.status === "pending") {
                chrome.runtime.sendMessage({ type: "cg_visual_cancel", taskId: st.taskId });
                visualStateMap.delete(el);
              }
            }
          }
        },
        { rootMargin: "150px" }
      );
    }

    const targets = document.querySelectorAll ? document.querySelectorAll("img, video, [style*='background-image' i]") : [];
    for (const el of targets) {
      if (visualIntersection) visualIntersection.observe(el);
      else classifyElementVisual(el, 50);
    }
  }

  function currentHost() {
    return (location.hostname || "").toLowerCase().replace(/^www\./, "");
  }

  function currentPath() {
    return location.pathname || "/";
  }

  function hostMatches(pattern, host) {
    const clean = String(pattern || "")
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/^www\./, "")
      .split("/")[0];
    if (!clean || clean === "*") return false;
    return host === clean || host.endsWith("." + clean);
  }

  function pathMatchesPrefix(pathname, prefix) {
    const clean = prefix.length > 1 && prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
    if (clean === "/") return pathname === "/" || pathname === "";
    return pathname === clean || pathname.startsWith(clean + "/");
  }

  function isRuleActive(rule, nowMs) {
    if (!rule || !rule.action || !rule.hostPattern) return false;
    if (typeof rule.expiresAtEpochMs === "number" && nowMs >= rule.expiresAtEpochMs) {
      return false;
    }
    return true;
  }

  function injectCSS(root, cssText) {
    const parent = root === document ? (document.documentElement || document.head || document) : root;
    if (!parent || !parent.querySelector) return;
    const existing = parent.querySelector(`style#${STYLE_ELEMENT_ID}`);
    if (!cssText.trim()) {
      if (existing) existing.remove();
      return;
    }
    const style = existing || document.createElement("style");
    style.id = STYLE_ELEMENT_ID;
    if (style.textContent !== cssText) style.textContent = cssText;
    if (!existing) parent.appendChild(style);
  }

  function computeEffectiveCSS(policy, nowMs) {
    const host = currentHost();
    const pathname = currentPath();
    const chunks = [];
    const appliedReasons = [];

    // Distraction presets (preserving Search & DMs on social networks)
    for (const preset of policy.distractionPresets || []) {
      const def = PRESET_CSS[preset];
      if (!def) continue;
      if (!def.hosts.some((h) => hostMatches(h, host))) continue;
      if (def.excludePaths && def.excludePaths.some((p) => pathMatchesPrefix(pathname, p))) continue;
      if (def.onlyPaths && !def.onlyPaths.some((p) => pathMatchesPrefix(pathname, p))) continue;
      chunks.push(def.css);
      appliedReasons.push(`Preset: ${preset}`);
    }

    const allowedDomains = policy.allowedDomains || [];
    const hasGlobalAllow = allowedDomains.some((d) => hostMatches(d, host));
    let hasRuleAllow = false;
    const blotSelectors = [];
    let blockImages = false;
    let blockVideoAudio = false;

    for (const rule of policy.mediaRules || []) {
      if (!isRuleActive(rule, nowMs)) continue;
      if (!hostMatches(rule.hostPattern, host)) continue; // strictly rejects "*" all-sites rules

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

    // Apply extended cosmetic scopedRules if present
    for (const r of policy.scopedRules || []) {
      if (!r || r.kind !== "cosmetic" || r.action !== "hide") continue;
      if (r.expiresAt != null && nowMs >= r.expiresAt) continue;
      if (!r.scope?.value || !hostMatches(r.scope.value, host)) continue;
      for (const sel of r.selectors || []) {
        const trimmed = String(sel || "").trim();
        if (trimmed) blotSelectors.push(trimmed);
      }
    }

    const effectiveBlockImages = !hasGlobalAllow && !hasRuleAllow && blockImages;
    const effectiveBlockVideo = !hasGlobalAllow && !hasRuleAllow && blockVideoAudio;

    if (effectiveBlockImages) {
      chunks.push(`
        img, picture, svg[role="img"], [style*="data:image" i] {
          visibility: hidden !important;
        }
        [style*="background-image" i] {
          background-image: none !important;
        }
        canvas {
          visibility: hidden !important;
        }
      `);
    }
    if (effectiveBlockVideo) {
      chunks.push(`
        video, audio {
          display: none !important;
          visibility: hidden !important;
          pointer-events: none !important;
        }
        canvas {
          visibility: hidden !important;
        }
      `);
    }

    if (blotSelectors.length > 0) {
      chunks.push(`${Array.from(new Set(blotSelectors)).join(",\n")} { display: none !important; }`);
    }

    return {
      css: chunks.join("\n"),
      reasons: appliedReasons,
      blockImages: effectiveBlockImages,
      blockVideoAudio: effectiveBlockVideo
    };
  }

  // ── Per-Site Hardened Media Suppression (data:, blob:, <video>, <canvas>) ─

  function isDataOrBlob(val) {
    if (!val || typeof val !== "string") return false;
    const low = val.trim().toLowerCase();
    return low.startsWith("data:image/") || low.startsWith("data:video/") || low.startsWith("blob:");
  }

  function neutralizeImage(el) {
    const src = el.getAttribute("src") || "";
    const srcset = el.getAttribute("srcset") || "";
    const dataSrc = el.getAttribute("data-src") || "";
    if (src && (isDataOrBlob(src) || activeMediaFlags.blockImages)) {
      el.removeAttribute("src");
    }
    if (srcset) el.removeAttribute("srcset");
    if (dataSrc && isDataOrBlob(dataSrc)) el.removeAttribute("data-src");
  }

  function neutralizeVideoOrAudio(el) {
    try {
      if (typeof el.pause === "function") el.pause();
      el.muted = true;
      el.autoplay = false;
      if (el.srcObject) el.srcObject = null;
    } catch {
      // Ignore read-only edge cases
    }
    if (el.hasAttribute("src")) el.removeAttribute("src");
    if (el.hasAttribute("poster")) el.removeAttribute("poster");
    const sources = el.querySelectorAll ? el.querySelectorAll("source") : [];
    for (const s of sources) {
      s.removeAttribute("src");
      s.removeAttribute("srcset");
    }
    try {
      if (typeof el.load === "function") el.load();
    } catch {
      // Ignore
    }
  }

  function neutralizeSvg(el) {
    const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
    const w = rect && rect.width > 0 ? rect.width : parseFloat(el.getAttribute("width")) || 0;
    const h = rect && rect.height > 0 ? rect.height : parseFloat(el.getAttribute("height")) || 0;
    if (w > 0 && h > 0 && w <= SMALL_SVG_MAX_PX && h <= SMALL_SVG_MAX_PX) {
      return; // Preserve small UI icon SVGs
    }
    el.style.setProperty("visibility", "hidden", "important");
  }

  function neutralizeInlineBg(el) {
    const style = el.getAttribute && el.getAttribute("style");
    if (!style) return;
    if (/background-image\s*:\s*[^;]*url\s*\(/i.test(style) || /data:image\//i.test(style)) {
      el.style.setProperty("background-image", "none", "important");
    }
  }

  function scanRoot(root) {
    if (!root || (!activeMediaFlags.blockImages && !activeMediaFlags.blockVideoAudio)) return;
    const elements = root.querySelectorAll
      ? root.querySelectorAll("img, source, picture, video, audio, svg, canvas, [style]")
      : [];
    const start = performance.now ? performance.now() : Date.now();
    for (let i = 0; i < elements.length; i++) {
      if (i % 64 === 0 && (performance.now ? performance.now() : Date.now()) - start > 6) {
        pendingRoots.add(root);
        scheduleFlush();
        break;
      }
      const el = elements[i];
      if (processedNodes.has(el)) continue;
      const tag = el.tagName ? el.tagName.toLowerCase() : "";
      if (activeMediaFlags.blockImages && (tag === "img" || tag === "source" || tag === "picture")) {
        neutralizeImage(el);
      } else if (activeMediaFlags.blockVideoAudio && (tag === "video" || tag === "audio")) {
        neutralizeVideoOrAudio(el);
      } else if (activeMediaFlags.blockImages && tag === "svg") {
        neutralizeSvg(el);
      } else if ((activeMediaFlags.blockImages || activeMediaFlags.blockVideoAudio) && tag === "canvas") {
        el.style.setProperty("visibility", "hidden", "important");
      } else if (activeMediaFlags.blockImages && el.hasAttribute("style")) {
        neutralizeInlineBg(el);
      }

      if (el.shadowRoot && !observedRoots.has(el.shadowRoot)) {
        attachObserver(el.shadowRoot);
        injectCSS(el.shadowRoot, activeCSSText);
        scanRoot(el.shadowRoot);
      }
      processedNodes.add(el);
    }
  }

  function scheduleFlush() {
    if (rafScheduled) return;
    rafScheduled = true;
    const run = () => {
      rafScheduled = false;
      const batch = Array.from(pendingRoots);
      pendingRoots.clear();
      for (const r of batch) scanRoot(r);
    };
    if (document.hidden || typeof requestAnimationFrame !== "function") {
      setTimeout(run, 16);
    } else {
      requestAnimationFrame(run);
    }
  }

  function attachObserver(root) {
    if (!root || observedRoots.has(root)) return;
    observedRoots.add(root);
    if (!observer) {
      observer = new MutationObserver((mutations) => {
        if (!activeMediaFlags.blockImages && !activeMediaFlags.blockVideoAudio) return;
        for (const m of mutations) {
          if (m.type === "attributes" && m.target && m.target.nodeType === 1) {
            const el = m.target;
            const tag = el.tagName ? el.tagName.toLowerCase() : "";
            if (activeMediaFlags.blockImages && (tag === "img" || tag === "source")) neutralizeImage(el);
            else if (activeMediaFlags.blockVideoAudio && (tag === "video" || tag === "audio")) neutralizeVideoOrAudio(el);
            else if (activeMediaFlags.blockImages && m.attributeName === "style") neutralizeInlineBg(el);
          } else if (m.type === "childList" && m.addedNodes && m.addedNodes.length > 0) {
            pendingRoots.add(m.target && m.target.nodeType === 1 ? m.target : document);
            scheduleFlush();
          }
        }
      });
    }
    try {
      observer.observe(root, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ATTR_FILTER
      });
    } catch {
      // Ignore detached roots
    }
  }

  // ── Full In-Browser Keyword Guard (No OS Accessibility Required) ───────────
  const KW_SEARCH_PARAMS = ["q", "query", "search_query", "p", "k", "text", "wd", "s", "term", "keyword"];
  const KW_INVISIBLE_RE = /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
  const KW_COMBINING_RE = /[\u0300-\u036f]/g;
  const KW_CONFUSABLE_MAP = {
    "\u0430": "a", "\u0410": "a", "\u0435": "e", "\u0415": "e", "\u043E": "o", "\u041E": "o",
    "\u0440": "p", "\u0420": "p", "\u0441": "c", "\u0421": "c", "\u0445": "x", "\u0425": "x",
    "\u0456": "i", "\u0406": "i", "\u0443": "y", "\u0423": "y", "\u043A": "k", "\u041A": "k",
    "\u043C": "m", "\u041C": "m", "\u043D": "h", "\u041D": "h", "\u0442": "t", "\u0422": "t",
    "\u03B1": "a", "\u0391": "a", "\u03B5": "e", "\u0395": "e", "\u03BF": "o", "\u039F": "o",
    "\u03C1": "p", "\u03A1": "p"
  };
  const KW_CONFUSABLE_RE = new RegExp(`[${Object.keys(KW_CONFUSABLE_MAP).join("")}]`, "g");
  const KW_LEET_MAP = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" };
  const KW_LEET_RE = /[013457@$]/g;
  const KW_SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "TEXTAREA"]);
  const KW_BODY_MIN_DISTINCT = 2;
  const KW_BODY_MIN_TOTAL = 3;
  const KW_CHUNK_SIZE = 120;

  let bodyScanTimer = null;
  let bodyMutationObserver = null;
  let inputScanTimer = null;
  let compiledKWMatcher = null;

  function stripInvisibleKW(str) {
    return String(str || "").replace(KW_INVISIBLE_RE, "");
  }

  function safeDecodeKWOnce(str, plusAsSpace) {
    const s = plusAsSpace ? String(str || "").replace(/\+/g, " ") : String(str || "");
    try { return decodeURIComponent(s); } catch { return s; }
  }

  function safeDecodeKW(str) {
    let cur = stripInvisibleKW(str);
    for (let i = 0; i < 2; i++) {
      const next = safeDecodeKWOnce(cur, i === 0);
      if (next === cur) break;
      cur = next;
    }
    return stripInvisibleKW(cur);
  }

  function foldConfusablesKW(str) {
    let s = stripInvisibleKW(str);
    try { s = s.normalize("NFKD").replace(KW_COMBINING_RE, ""); } catch {}
    return s.replace(KW_CONFUSABLE_RE, (ch) => KW_CONFUSABLE_MAP[ch] || ch).toLowerCase();
  }

  function foldLeetKW(str) {
    return String(str || "").replace(KW_LEET_RE, (ch) => KW_LEET_MAP[ch] || ch);
  }

  function escapeKWRegex(str) {
    return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function buildKWChunkedRegexes(tokens) {
    if (!tokens || tokens.length === 0) return [];
    const sorted = Array.from(new Set(tokens)).sort((a, b) => b.length - a.length);
    const out = [];
    for (let i = 0; i < sorted.length; i += KW_CHUNK_SIZE) {
      const chunk = sorted.slice(i, i + KW_CHUNK_SIZE).map((t) => escapeKWRegex(t).replace(/\\?\s+/g, "\\s+"));
      out.push(new RegExp(`(^|[^\\p{L}\\p{N}])(${chunk.join("|")})(?=[^\\p{L}\\p{N}]|$)`, "giu"));
    }
    return out;
  }

  function compileKWMatcher(policy) {
    const fleeSet = new Set();
    for (const raw of (policy && policy.fleeKeywords) || []) {
      const kw = foldConfusablesKW(String(raw || "").trim()).replace(/\s+/g, " ");
      if (kw && kw.length >= 2) fleeSet.add(kw);
    }
    const ignoredSet = new Set();
    for (const raw of (policy && policy.ignoredKeywords) || []) {
      const ig = foldConfusablesKW(String(raw || "").trim()).replace(/\s+/g, " ");
      if (ig) ignoredSet.add(ig);
    }
    const fleeArr = Array.from(fleeSet);
    const leetArr = fleeArr.filter((k) => k.length >= 4);
    return {
      fleeCount: fleeArr.length,
      fleeRegexes: buildKWChunkedRegexes(fleeArr),
      leetRegexes: buildKWChunkedRegexes(leetArr),
      ignoredRegexes: buildKWChunkedRegexes(Array.from(ignoredSet))
    };
  }

  function redactIgnoredKW(compiled, text) {
    let out = String(text || "");
    if (!out || !compiled || compiled.ignoredRegexes.length === 0) return out;
    for (const re of compiled.ignoredRegexes) {
      re.lastIndex = 0;
      out = out.replace(re, "$1 ");
    }
    return out;
  }

  function scanKWRegexes(regexes, haystack, distinct, state) {
    for (const re of regexes) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(haystack)) !== null) {
        const hit = String(m[2] || "").replace(/\s+/g, " ").toLowerCase();
        if (hit) {
          if (!state.first) state.first = hit;
          distinct.add(hit);
          state.total += 1;
        }
        if (m[0].length === 0) re.lastIndex += 1;
      }
    }
  }

  function matchKWCompiled(compiled, rawText) {
    if (!compiled || compiled.fleeCount === 0) {
      return { matched: false, keyword: null, distinctCount: 0, totalCount: 0 };
    }
    const decoded = safeDecodeKW(rawText);
    if (!decoded.trim()) {
      return { matched: false, keyword: null, distinctCount: 0, totalCount: 0 };
    }
    const base = redactIgnoredKW(compiled, foldConfusablesKW(decoded));
    const distinct = new Set();
    const state = { first: null, total: 0 };
    scanKWRegexes(compiled.fleeRegexes, base, distinct, state);
    if (compiled.leetRegexes.length > 0) {
      const leet = foldLeetKW(base);
      if (leet !== base) scanKWRegexes(compiled.leetRegexes, leet, distinct, state);
    }
    return {
      matched: state.total > 0,
      keyword: state.first,
      distinctCount: distinct.size,
      totalCount: state.total
    };
  }

  function extractDecodedSearchText(rawUrl) {
    const parts = [];
    const qIdx = rawUrl.indexOf("?");
    if (qIdx !== -1) {
      const hashIdx = rawUrl.indexOf("#", qIdx);
      const search = rawUrl.slice(qIdx + 1, hashIdx === -1 ? rawUrl.length : hashIdx);
      for (const pair of search.split("&")) {
        const eq = pair.indexOf("=");
        if (eq === -1) continue;
        const key = pair.slice(0, eq).toLowerCase();
        if (KW_SEARCH_PARAMS.includes(key)) {
          parts.push(safeDecodeKW(pair.slice(eq + 1)));
        }
      }
    }
    return parts.join(" ");
  }

  function humanSmartShieldReason(rawReason) {
    switch (String(rawReason || "").toLowerCase()) {
      case "ml_proactive_high_risk":
      case "proactive_high_risk":
        return "Explicit content detected";
      case "proactive_search_intent":
      case "search_query_strict":
      case "typed_input_strict":
        return "Sensitive search blocked";
      case "user_strict_topic":
      case "telegram_user_strict_topic":
        return "Blocked topic matched";
      case "session_risk_escalated":
        return "High-risk browsing pause";
      case "unsafe_context":
      case "telegram_nsfw_signals":
        return "Unsafe page content";
      default:
        return "Explicit content detected";
    }
  }

  function triggerKeywordRedirect(policy, kw, channel) {
    if (fleeReported) return;
    fleeReported = true;
    const targetUrl = (() => {
      try { return window.top === window ? location.href : (document.referrer || location.href); } catch { return location.href; }
    })();
    const reasonText = channel === "Smart Shield"
      ? `Smart Shield blocked this page — ${kw}`
      : `Blocked keyword (${channel}): ${kw}`;
    chrome.runtime.sendMessage({
      type: "cg_flee_redirect",
      style: policy.blockPageStyle || "standard",
      reason: reasonText,
      url: targetUrl
    });
  }

  // Zero-reflow visible text walker (replaces `document.body.innerText` layout thrash).
  function collectPageTextSample() {
    const metaEl = document.querySelector && document.querySelector('meta[name="description"]');
    const meta = metaEl ? metaEl.getAttribute("content") || "" : "";
    const headingEls = document.querySelectorAll ? document.querySelectorAll("h1, h2, h3") : [];
    let headings = "";
    for (let i = 0; i < Math.min(headingEls.length, 30); i++) {
      headings += " " + (headingEls[i].textContent || "");
    }
    let bodyText = "";
    if (document.body && typeof document.createTreeWalker === "function") {
      try {
        const walker = document.createTreeWalker(
          document.body,
          NodeFilter.SHOW_TEXT,
          {
            acceptNode(node) {
              const p = node.parentElement;
              if (!p) return NodeFilter.FILTER_REJECT;
              if (KW_SKIP_TAGS.has(p.tagName)) return NodeFilter.FILTER_REJECT;
              const txt = node.nodeValue;
              if (!txt || !txt.trim()) return NodeFilter.FILTER_REJECT;
              return NodeFilter.FILTER_ACCEPT;
            }
          }
        );
        let n;
        while ((n = walker.nextNode()) && bodyText.length < 16000) {
          bodyText += " " + n.nodeValue;
        }
      } catch {
        bodyText = (document.body.textContent || "").slice(0, 16000);
      }
    } else if (document.body) {
      bodyText = (document.body.textContent || "").slice(0, 16000);
    }
    return { meta, headings, bodyText: bodyText.slice(0, 16000) };
  }

  let lastProactiveBrainSig = "";
  let lastProactiveBrainAt = 0;

  function maybeRunProactiveBrain(policy, options = {}) {
    if (fleeReported) return;
    if (policy.mixedSiteNsfw?.contextBrainEnabled === false) return;
    if (location.protocol !== "http:" && location.protocol !== "https:") return;
    const host = currentHost();
    if ((policy.allowedDomains || []).some((d) => hostMatches(d, host))) return;

    const now = Date.now();
    const title = document.title || "";
    const typed = options.typedInput ? String(options.typedInput).trim() : "";
    const phase = typed ? "typed" : (options.includeBody ? "body" : "head");
    const sig = `${location.href}|${title}|${phase}|${typed.slice(0, 80)}`;
    if (sig === lastProactiveBrainSig && now - lastProactiveBrainAt < 10000) {
      return;
    }
    lastProactiveBrainSig = sig;
    lastProactiveBrainAt = now;

    const snippet = typed
      ? typed.slice(0, 600)
      : (options.includeBody ? collectPageTextSample().bodyText.slice(0, 1500) : "");
    const isSearchPage = Boolean(extractDecodedSearchText(location.href));

    chrome.runtime.sendMessage(
      {
        type: "cg_evaluate_proactive_brain",
        url: location.href,
        title: typed ? "" : title,
        text: snippet,
        isSearchPage,
        isTypedInput: Boolean(typed)
      },
      (res) => {
        if (chrome.runtime.lastError || !res) return;
        if (res.action === "block") {
          triggerKeywordRedirect(policy, humanSmartShieldReason(res.reason), "Smart Shield");
          return;
        }
        if (!typed && res.wakeVisualShield && !forceVisualWakeForTab) {
          forceVisualWakeForTab = true;
          configureVisualScanner(policy);
        }
      }
    );
  }

  function checkFleeKeywords(policy, options = {}) {
    if (fleeReported) return;
    if (location.protocol !== "http:" && location.protocol !== "https:") return;
    const host = currentHost();
    if ((policy.allowedDomains || []).some((d) => hostMatches(d, host))) return;

    const hasManualKeywords = Boolean(compiledKWMatcher && compiledKWMatcher.fleeCount > 0);
    if (!hasManualKeywords) {
      if (options.typedInput || options.includeBody || Boolean(extractDecodedSearchText(location.href))) {
        maybeRunProactiveBrain(policy, options);
      }
      return;
    }

    const searchText = extractDecodedSearchText(location.href);
    const decodedUrl = safeDecodeKW(location.href);
    const typed = options.typedInput || "";

    const searchHit = matchKWCompiled(compiledKWMatcher, searchText);
    if (searchHit.matched) return triggerKeywordRedirect(policy, searchHit.keyword, "search query");

    if (typed) {
      const typedHit = matchKWCompiled(compiledKWMatcher, typed);
      if (typedHit.matched) return triggerKeywordRedirect(policy, typedHit.keyword, "search input");
    }

    const urlTitleHit = matchKWCompiled(compiledKWMatcher, `${decodedUrl} ${document.title || ""}`);
    if (urlTitleHit.matched) {
      if (policy.mixedSiteNsfw?.contextBrainEnabled !== false) {
        return evaluateKeywordWithContextBrain(policy, urlTitleHit.keyword, "URL/title", "");
      }
      return triggerKeywordRedirect(policy, urlTitleHit.keyword, "URL/title");
    }

    if (options.includeBody) {
      const pageSample = collectPageTextSample();
      const headHit = matchKWCompiled(compiledKWMatcher, `${pageSample.meta} ${pageSample.headings}`);
      if (headHit.matched) {
        if (policy.mixedSiteNsfw?.contextBrainEnabled !== false) {
          return evaluateKeywordWithContextBrain(policy, headHit.keyword, "heading", pageSample.bodyText.slice(0, 1200));
        }
        return triggerKeywordRedirect(policy, headHit.keyword, "heading");
      }

      // Skip incidental body-text auto-flee on trusted work/docs/dev domains.
      if (isHostTrustedForVisual(policy)) return;

      const bodyHit = matchKWCompiled(compiledKWMatcher, pageSample.bodyText);
      if (bodyHit.matched && (bodyHit.distinctCount >= KW_BODY_MIN_DISTINCT || bodyHit.totalCount >= KW_BODY_MIN_TOTAL)) {
        if (policy.mixedSiteNsfw?.contextBrainEnabled !== false) {
          return evaluateKeywordWithContextBrain(policy, bodyHit.keyword, "page text", pageSample.bodyText.slice(0, 1600));
        }
        return triggerKeywordRedirect(policy, bodyHit.keyword, "page text");
      }

      maybeRunProactiveBrain(policy, options);
    }
  }

  function evaluateKeywordWithContextBrain(policy, kw, channel, snippet) {
    if (fleeReported) return;
    chrome.runtime.sendMessage(
      {
        type: "cg_evaluate_context_brain",
        kind: "page",
        url: location.href,
        title: document.title || "",
        snippet,
        matchedKeywords: [kw],
        isSearchPage: false,
        isTypedInput: false
      },
      (res) => {
        if (chrome.runtime.lastError || !res) {
          triggerKeywordRedirect(policy, kw, channel);
          return;
        }
        if (res.verdict === "allow") {
          if (res.forceWakeVisual) {
            forceVisualWakeForTab = true;
            configureVisualScanner(policy);
          }
          return;
        }
        if (res.verdict === "borderline" && !res.escalatedFromBorderline) {
          fleeReported = true;
          chrome.runtime.sendMessage({
            type: "cg_borderline_bump",
            url: location.href,
            reason: `Ambiguous context (${channel}: ${kw}) — take a 15s pause before continuing.`,
            riskScore: res.riskScore || 0
          });
          return;
        }
        const label = res.escalatedFromBorderline ? `${channel} · escalated risk` : channel;
        triggerKeywordRedirect(policy, kw, label);
      }
    );
  }

  function scheduleBodyKeywordScan(delayMs = 1000) {
    if (!activePolicy || fleeReported || bodyScanTimer !== null) return;
    bodyScanTimer = setTimeout(() => {
      bodyScanTimer = null;
      if (activePolicy) checkFleeKeywords(activePolicy, { includeBody: true });
    }, delayMs);
  }

  function attachBodyKeywordObserver() {
    if (bodyMutationObserver || !document.body || typeof MutationObserver !== "function") return;
    bodyMutationObserver = new MutationObserver(() => {
      if (
        !fleeReported &&
        ((compiledKWMatcher && compiledKWMatcher.fleeCount > 0) ||
          activePolicy?.mixedSiteNsfw?.contextBrainEnabled !== false)
      ) {
        scheduleBodyKeywordScan(1000);
      }
    });
    try {
      bodyMutationObserver.observe(document.body, {
        childList: true,
        subtree: true,
        characterData: true
      });
    } catch {
      bodyMutationObserver = null;
    }
  }

  function isSearchInputElement(el) {
    if (!el || el.nodeType !== 1) return false;
    const tag = el.tagName ? el.tagName.toLowerCase() : "";
    const role = (el.getAttribute("role") || "").toLowerCase();
    if (el.isContentEditable || role === "textbox" || role === "combobox") return true;
    if (tag !== "input" && tag !== "textarea") return false;
    const type = (el.getAttribute("type") || "").toLowerCase();
    const name = (el.getAttribute("name") || "").toLowerCase();
    return type === "search" || name === "q" || name === "search_query";
  }

  function readInputElementText(el) {
    if (!el) return "";
    if (el.isContentEditable) return String(el.textContent || "").trim();
    return String(el.value || el.textContent || "").trim();
  }

  function handleTypedInputCheck(policy, text) {
    const val = String(text || "").trim();
    if (!val || fleeReported) return;
    const host = currentHost();
    const isAiChat = AI_CHAT_PROMPT_HOSTS.some((d) => hostMatches(d, host));
    if (isAiChat) {
      const m = val.match(AI_CHAT_EXPLICIT_PROMPT_RE);
      if (m) {
        triggerKeywordRedirect(policy, m[0].toLowerCase().slice(0, 64), "AI chat NSFW prompt");
        return;
      }
      // On coding-focused AI hosts, skip ambiguous single-word keyword checks so dev prompts never break.
      if (AI_CHAT_CODING_HOSTS.some((d) => hostMatches(d, host))) {
        return;
      }
    }
    checkFleeKeywords(policy, { typedInput: val });
  }

  // Intercept browser search & AI chat inputs on Enter / submit / paste / debounced input
  document.addEventListener("keydown", (e) => {
    if (!activePolicy || e.key !== "Enter") return;
    const el = e.target;
    if (!isSearchInputElement(el)) return;
    const val = readInputElementText(el);
    if (!val) return;
    handleTypedInputCheck(activePolicy, val);
    if (fleeReported) {
      e.preventDefault();
      e.stopPropagation();
    }
  }, true);

  document.addEventListener("paste", (e) => {
    if (!activePolicy || !isSearchInputElement(e.target)) return;
    const pasted = e.clipboardData ? e.clipboardData.getData("text") : "";
    if (!pasted || !pasted.trim()) return;
    handleTypedInputCheck(activePolicy, pasted);
    if (fleeReported) {
      e.preventDefault();
      e.stopPropagation();
    }
  }, true);

  document.addEventListener("input", (e) => {
    if (!activePolicy || fleeReported || !isSearchInputElement(e.target)) return;
    const target = e.target;
    if (inputScanTimer !== null) clearTimeout(inputScanTimer);
    inputScanTimer = setTimeout(() => {
      inputScanTimer = null;
      if (!activePolicy || fleeReported) return;
      const val = readInputElementText(target);
      if (val) handleTypedInputCheck(activePolicy, val);
    }, 350);
  }, true);

  document.addEventListener("submit", (e) => {
    if (!activePolicy || !e.target || !e.target.querySelectorAll) return;
    const inputs = e.target.querySelectorAll(
      'input[type="search"], input[name="q"], input[name="search_query"], input[role="combobox"], textarea[name="q"], [contenteditable="true"], [role="textbox"]'
    );
    let combined = "";
    for (const inp of inputs) combined += " " + readInputElementText(inp);
    if (!combined.trim()) return;
    handleTypedInputCheck(activePolicy, combined);
    if (fleeReported) {
      e.preventDefault();
      e.stopPropagation();
    }
  }, true);

  // ── Mixed-Site NSFW Shield & Telegram Web Guard ───────────────────────────
  const OFFICIAL_TG_HOSTS = [
    "web.telegram.org",
    "webk.telegram.org",
    "webz.telegram.org",
    "weba.telegram.org"
  ];
  const MIXED_STYLE_ID = "coreveto-mixed-site-css";
  const TG_OVERLAY_ID = "coreveto-tg-allowlist-overlay";
  const checkedRedditSubs = new Set();
  let lastTgChatChecked = "";
  let tgGuardTimer = null;

  function isOfficialTelegramWebHostLocal(host) {
    return OFFICIAL_TG_HOSTS.includes(host);
  }

  function injectMixedStyle(cssText) {
    const parent = document.head || document.documentElement;
    if (!parent) return;
    let el = document.getElementById(MIXED_STYLE_ID);
    if (!cssText) {
      if (el) el.remove();
      return;
    }
    if (!el) {
      el = document.createElement("style");
      el.id = MIXED_STYLE_ID;
      parent.appendChild(el);
    }
    if (el.textContent !== cssText) el.textContent = cssText;
  }

  function normTgPeerId(raw) {
    let v = String(raw || "").trim();
    if (!v) return "";
    if (v.toLowerCase() === "saved" || v.toLowerCase() === "saved messages") return "saved";
    const tme = v.match(/^(?:https?:\/\/)?(?:www\.)?t\.me\/(?:s\/)?([A-Za-z0-9_]{3,})/i);
    if (tme) return "@" + tme[1].toLowerCase();
    if (v.includes("#")) v = v.slice(v.lastIndexOf("#") + 1);
    v = v.replace(/^\/+/, "").trim();
    if (/^-?\d{4,}$/.test(v)) return v;
    if (v.startsWith("@")) return v.toLowerCase();
    if (/^[A-Za-z0-9_]{3,}$/.test(v)) return "@" + v.toLowerCase();
    return v.toLowerCase();
  }

  function scrapeTelegramChats() {
    const map = new Map();
    const addChat = (id, title, hint) => {
      const nid = normTgPeerId(id);
      if (!nid) return;
      const cleanTitle = String(title || nid).replace(/\s+/g, " ").trim().slice(0, 120);
      const lowerTitle = cleanTitle.toLowerCase();
      let category = "dm";
      if (lowerTitle === "saved messages" || nid === "saved") {
        category = "dm";
      } else if (hint === "bot" || (nid.startsWith("@") && nid.endsWith("bot"))) {
        category = "bot";
      } else if (hint === "channel" || nid.startsWith("-100")) {
        category = "channel";
      } else if (hint === "group" || /^-\d+/.test(nid)) {
        category = "group";
      }
      if (!map.has(nid)) {
        map.set(nid, { id: nid, title: cleanTitle || nid, category });
      }
    };

    // WebK / WebZ selectors
    const webKItems = document.querySelectorAll("a.chatlist-chat[data-peer-id], .chatlist-chat[data-peer-id]");
    for (const el of webKItems) {
      const pid = el.getAttribute("data-peer-id") || el.getAttribute("href") || "";
      const titleEl = el.querySelector(".peer-title, .user-title, .dialog-title");
      const subtitle = (el.querySelector(".dialog-subtitle, .user-last-message")?.textContent || "").toLowerCase();
      const cls = (el.className || "").toLowerCase();
      const hint = cls.includes("bot") || subtitle.includes("bot")
        ? "bot"
        : (el.querySelector(".tgico-channel, .peer-type-channel") ? "channel" : (el.querySelector(".tgico-group") ? "group" : ""));
      addChat(pid, titleEl?.textContent || "", hint);
    }

    // WebA selectors
    const webAItems = document.querySelectorAll(".ListItem.Chat, .ListItem.chat-item-clickable");
    for (const el of webAItems) {
      const anchor = el.querySelector("a[href^='#']");
      const pid = el.getAttribute("data-peer-id") || anchor?.getAttribute("href") || "";
      const titleEl = el.querySelector("h3.fullName, h2.title, .title .fullName, .title");
      const cls = (el.className || "").toLowerCase();
      const hint = cls.includes("bot") ? "bot" : (cls.includes("channel") ? "channel" : (cls.includes("group") ? "group" : ""));
      addChat(pid, titleEl?.textContent || "", hint);
    }

    return Array.from(map.values());
  }

  function showTelegramOverlay(show, title, detail) {
    let overlay = document.getElementById(TG_OVERLAY_ID);
    if (!show) {
      if (overlay) overlay.remove();
      return;
    }
    const container =
      document.querySelector("#MiddleColumn, .chats-container .chat, .column-center .chat") ||
      document.body;
    if (!container) return;
    if (!overlay) {
      overlay = document.createElement("div");
      overlay.id = TG_OVERLAY_ID;
      overlay.style.cssText =
        "position:absolute;inset:0;z-index:9999;background:rgba(15,23,42,0.96);color:#f8fafc;" +
        "display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;text-align:center;font-family:system-ui,sans-serif;";
      if (getComputedStyle(container).position === "static") {
        container.style.position = "relative";
      }
      container.appendChild(overlay);
    }
    overlay.innerHTML = "";
    const h = document.createElement("div");
    h.style.cssText = "font-size:18px;font-weight:700;margin-bottom:8px;";
    h.textContent = title || "Chat Blocked by CoreVeto";
    const p = document.createElement("div");
    p.style.cssText = "font-size:13px;color:#cbd5e1;max-width:420px;line-height:1.5;";
    p.textContent = detail || "This chat is not in your Safe Chats Allowlist. Switch to an allowed chat or add it via CoreVeto cooldown.";
    overlay.appendChild(h);
    overlay.appendChild(p);
  }

  function checkUnofficialTelegramViewerLocal(policy) {
    const tg = policy?.telegramGuard;
    if (!tg || !tg.enabled || !tg.blockUnofficialViewers) return false;
    const host = currentHost();
    if (host === "telegram.org" || host.endsWith(".telegram.org") || host === "t.me") return false;

    const signals = [];
    try {
      const htmlSnippet = (document.documentElement?.outerHTML || "").slice(0, 12000);
      if (/web\.telegram\.org|venus\.web\.telegram\.org|pluto\.web\.telegram\.org/i.test(htmlSnippet)) {
        signals.push("mtproto_host");
      }
      if (/tdlib|libtdjson|mtproto/i.test(htmlSnippet)) {
        signals.push("tdlib_ref");
      }
      if (window.localStorage) {
        for (let i = 0; i < window.localStorage.length && i < 40; i++) {
          const k = window.localStorage.key(i) || "";
          if (/^(dc\d_auth_key|user_auth|tt-global-state|kz_version|tg_user_auth)/i.test(k)) {
            signals.push("tg_storage");
            break;
          }
        }
      }
      if (document.querySelector(".chatlist-chat[data-peer-id], .ListItem.Chat, #MiddleColumn")) {
        signals.push("tg_dom_shell");
      }
      if (document.querySelectorAll("[data-peer-id]").length >= 3) {
        signals.push("peer_ids");
      }
    } catch {
      // Ignore cross-origin storage errors
    }

    if (signals.length >= 2) {
      triggerKeywordRedirect(policy, signals.join(", "), "unofficial Telegram viewer");
      return true;
    }
    return false;
  }

  function runMixedSiteNsfwGuard(policy) {
    lockedKeyboardSelector = null;
    const nsfw = policy?.mixedSiteNsfw;
    if (!nsfw || !nsfw.enabled || fleeReported) {
      injectMixedStyle("");
      return;
    }
    const host = currentHost();
    const cssParts = [];

    // 1. Reddit
    if (nsfw.reddit && hostMatches("reddit.com", host)) {
      if (/^\/over18(\/|$)/i.test(location.pathname) || /[?&]over18=1(&|$)/i.test(location.search)) {
        triggerKeywordRedirect(policy, "over18", "Reddit NSFW gate");
        return;
      }
      cssParts.push(
        "shreddit-post[nsfw], shreddit-post[is-nsfw], shreddit-post[over18], " +
        "shreddit-blurred-container[reason='nsfw'], shreddit-over-18-interstitial, " +
        "div.thing.over18, .nsfw-stamp { display: none !important; }"
      );
      if (document.querySelector("shreddit-subreddit-header[is-nsfw], shreddit-over-18-interstitial") ||
          (document.body && document.body.classList.contains("over18"))) {
        triggerKeywordRedirect(policy, "nsfw-subreddit", "Reddit NSFW");
        return;
      }
      const m = location.pathname.match(/^\/r\/([A-Za-z0-9_]{2,32})(?:\/|$)/i);
      if (m) {
        const sub = m[1].toLowerCase();
        const skip = new Set(["all", "popular", "home", "random", "friends", "mod", "saved"]);
        if (!skip.has(sub) && !checkedRedditSubs.has(sub)) {
          checkedRedditSubs.add(sub);
          chrome.runtime.sendMessage({ type: "cg_check_reddit_subreddit", subreddit: sub }, (res) => {
            if (!chrome.runtime.lastError && res && res.over18) {
              triggerKeywordRedirect(policy, `r/${sub}`, "Reddit NSFW subreddit");
            }
          });
        }
      }
      if (/^\/settings/i.test(location.pathname)) {
        const sel = 'faceplate-switch-input[name*="over_18"], faceplate-switch-input[name*="nsfw"]';
        cssParts.push(`${sel} { pointer-events: none !important; opacity: 0.4 !important; }`);
        enforceKeyboardSettingsLock(sel);
      }
    }

    // 2. X / Twitter
    if (nsfw.x && (hostMatches("x.com", host) || hostMatches("twitter.com", host))) {
      if (/^\/settings\/(content_you_see|search)/i.test(location.pathname)) {
        const sel = '[role="switch"], input[type="checkbox"]';
        cssParts.push(`${sel} { pointer-events: none !important; opacity: 0.45 !important; }`);
        enforceKeyboardSettingsLock(sel);
      }
      const cards = document.querySelectorAll('[data-testid="tweet"], [data-testid="cellInnerDiv"]');
      for (const card of cards) {
        const txt = (card.textContent || "").slice(0, 600);
        if (/potentially sensitive content|sensitive content warning|age-restricted adult content/i.test(txt)) {
          card.style.setProperty("display", "none", "important");
        }
      }
      const bodyTxt = (document.body?.textContent || "").slice(0, 1200);
      if (/yes,?\s+view profile/i.test(bodyTxt) && /potentially sensitive/i.test(bodyTxt)) {
        triggerKeywordRedirect(policy, "sensitive-profile", "X NSFW profile");
        return;
      }
    }

    // 3. Bluesky
    if (nsfw.bluesky && hostMatches("bsky.app", host)) {
      if (/^\/moderation/i.test(location.pathname)) {
        const sel = '[role="switch"], input[type="checkbox"]';
        cssParts.push(`${sel} { pointer-events: none !important; opacity: 0.45 !important; }`);
        enforceKeyboardSettingsLock(sel);
      }
      for (const el of document.querySelectorAll('[data-testid*="contentLabel"], [data-testid*="postText"]')) {
        if (/adult content|nudity|sexually explicit/i.test((el.textContent || "").slice(0, 200))) {
          const item = el.closest('[data-testid^="feedItem"], [role="article"]');
          if (item) item.style.setProperty("display", "none", "important");
        }
      }
    }

    // 4. Pixiv
    if (nsfw.pixiv && hostMatches("pixiv.net", host)) {
      if (/mode=r18|\/r-?18(\/|$|\?)/i.test(location.pathname + location.search)) {
        triggerKeywordRedirect(policy, "r18", "Pixiv R-18");
        return;
      }
      cssParts.push('a[href*="r18"], a[href*="R-18"] { display: none !important; }');
    }

    // 5. DeviantArt / Tumblr / Twitch
    if (nsfw.deviantart && hostMatches("deviantart.com", host)) {
      cssParts.push('[data-hook="mature_tag"], [data-hook="deviation_std_thumb"]:has([aria-label*="Mature"]) { display: none !important; }');
    }
    if (nsfw.tumblr && hostMatches("tumblr.com", host)) {
      cssParts.push('[data-id] .sensitive-content-overlay, .community-label-badge { display: none !important; }');
    }
    if (nsfw.twitch && hostMatches("twitch.tv", host)) {
      if (document.querySelector('[data-a-target="content-classification-gate-overlay"]')) {
        cssParts.push('[data-a-target="content-classification-gate-overlay"] { visibility: visible !important; }');
      }
    }

    // 6. Official Telegram Web
    const tg = policy?.telegramGuard;
    if (tg && tg.enabled && isOfficialTelegramWebHostLocal(host)) {
      if (tg.hideGlobalSearch) {
        cssParts.push(
          ".search-group__global, .search-section:has(.search-group__global), " +
          ".LeftSearch .global-search, .search-group:not(.search-group-contacts):not(.search-group-messages) { display: none !important; }"
        );
      }
      if (tg.lockContentFilter) {
        const sel = '.row-clickable:has(input[name*="sensitive"]), .Checkbox:has(input[name*="sensitive"])';
        cssParts.push(`${sel} { pointer-events: none !important; opacity: 0.45 !important; }`);
        enforceKeyboardSettingsLock('input[name*="sensitive"]');
      }
      if (tg.blockUnapprovedMiniApps) {
        cssParts.push('.popup-web-app iframe, .web-app-iframe, iframe[src*="tgWebApp"] { display: none !important; }');
      }
      if (tg.blockForwardedMedia) {
        cssParts.push(
          '.message.is-forwarded img, .message.is-forwarded video, ' +
          '.Message.is-forwarded img, .Message.is-forwarded video, ' +
          '[data-forwarded="true"] img, [data-forwarded="true"] video { display: none !important; }'
        );
      }
      if (tg.blockVideoPlayback) {
        cssParts.push("video { display: none !important; }");
      }
      runTelegramDynamicChecks(policy);
    } else if (host === "t.me" && tg && tg.enabled) {
      const previewTxt = (document.body?.textContent || "").slice(0, 2000);
      if (/\b(18\+|nsfw|onlyfans|leaked|nudes?|porn|xxx|vip channel)\b/i.test(previewTxt)) {
        chrome.runtime.sendMessage(
          {
            type: "cg_evaluate_context_brain",
            kind: "telegram",
            title: document.title || "",
            snippet: previewTxt
          },
          (res) => {
            if (!chrome.runtime.lastError && res?.verdict === "block") {
              triggerKeywordRedirect(policy, location.pathname, "t.me NSFW preview");
            }
          }
        );
      }
    } else {
      checkUnofficialTelegramViewerLocal(policy);
    }

    injectMixedStyle(cssParts.join("\n"));
  }

  let lockedKeyboardSelector = null;
  let keyboardLockBound = false;
  function enforceKeyboardSettingsLock(selector) {
    lockedKeyboardSelector = selector;
    try {
      for (const el of document.querySelectorAll(selector)) {
        el.setAttribute("tabindex", "-1");
        el.setAttribute("aria-disabled", "true");
        if ("disabled" in el) el.disabled = true;
      }
    } catch {}
    if (!keyboardLockBound) {
      keyboardLockBound = true;
      const blockInteraction = (ev) => {
        if (!lockedKeyboardSelector) return;
        const target = ev.target;
        if (!target || typeof target.closest !== "function") return;
        if (!target.closest(lockedKeyboardSelector)) return;
        if (ev.type === "keydown" && ev.key !== " " && ev.key !== "Spacebar" && ev.key !== "Enter") return;
        ev.preventDefault();
        ev.stopPropagation();
      };
      document.addEventListener("keydown", blockInteraction, true);
      document.addEventListener("click", blockInteraction, true);
    }
  }

  let tgGuardObserver = null;
  let tgGuardDebounce = null;
  function runTelegramDynamicChecks(policy) {
    const tg = policy?.telegramGuard;
    if (!tg || !tg.enabled) {
      showTelegramOverlay(false);
      return;
    }

    if (tg.lockContentFilter) {
      for (const label of document.querySelectorAll("label, .row-clickable, .Checkbox")) {
        if (/disable filtering/i.test(label.textContent || "")) {
          label.style.pointerEvents = "none";
          label.style.opacity = "0.45";
          const input = label.querySelector('input[type="checkbox"]');
          if (input) {
            input.disabled = true;
            input.checked = false;
          }
        }
      }
    }

    if (tg.blockVideoPlayback) {
      for (const v of document.querySelectorAll("video")) {
        try { v.pause(); v.removeAttribute("src"); } catch {}
      }
    }

    if (tg.blockForwardedMedia) {
      for (const msg of document.querySelectorAll(".message, .Message")) {
        if (/forwarded from/i.test((msg.textContent || "").slice(0, 120))) {
          for (const media of msg.querySelectorAll("img, video, .media-photo, .media-video, .Media")) {
            media.style.setProperty("display", "none", "important");
          }
        }
      }
    }

    if (tg.blockUnapprovedMiniApps) {
      for (const f of document.querySelectorAll(".popup-web-app iframe, .web-app-iframe, iframe[src*='tgWebApp']")) {
        f.remove();
      }
    }

    const activePeerEl = document.querySelector(".chat-info [data-peer-id], .MiddleHeader [data-peer-id], a.chatlist-chat.active[data-peer-id], .ListItem.Chat.selected");
    const activePeerId = normTgPeerId(
      activePeerEl?.getAttribute("data-peer-id") ||
      location.hash ||
      ""
    );
    const activeTitle = (
      document.querySelector(".chat-info .peer-title, .chat-header h3, .MiddleHeader h3, .MiddleHeader h2.title")?.textContent || ""
    ).trim();

    if (tg.allowlistEnabled) {
      const allowedIds = new Set((tg.allowedChats || []).map((c) => normTgPeerId(c.id)));
      const normalizedTitleAsSaved = activeTitle.toLowerCase() === "saved messages" ? "saved" : "";
      const isAllowed =
        (activePeerId && allowedIds.has(activePeerId)) ||
        (normalizedTitleAsSaved && allowedIds.has("saved"));
      if (activePeerId || activeTitle) {
        showTelegramOverlay(
          !isAllowed,
          "Chat Blocked by CoreVeto Safe Chats",
          `"${activeTitle || activePeerId}" is not in your allowed Telegram chats. Pick an allowed chat from the sidebar, or wait out your cooldown to add it.`
        );
      } else {
        showTelegramOverlay(false);
      }
    } else {
      showTelegramOverlay(false);
    }

    const sig = `${activePeerId}|${activeTitle}`;
    if (activeTitle && sig !== lastTgChatChecked) {
      lastTgChatChecked = sig;
      const captions = Array.from(document.querySelectorAll(".message .translatable-message, .Message .text-content"))
        .slice(-8)
        .map((el) => (el.textContent || "").slice(0, 220));
      chrome.runtime.sendMessage(
        {
          type: "cg_evaluate_context_brain",
          kind: "telegram",
          title: activeTitle,
          bio: document.querySelector(".profile-subtitle, .chat-info .info")?.textContent || "",
          captions
        },
        (res) => {
          if (!chrome.runtime.lastError && res?.verdict === "block") {
            showTelegramOverlay(
              true,
              "Channel Blocked by CoreVeto",
              `"${activeTitle}" matched adult/NSFW context signals.`
            );
          }
        }
      );
    }
  }

  function checkProxyUrlBypass(policy) {
    if (fleeReported || window.top !== window) return false;
    const unwrapped = unwrapProxyUrlLocal(location.href);
    if (!unwrapped) return false;
    const uHost = unwrapped.unwrappedHost;
    if ((policy.allowedDomains || []).some((d) => hostMatches(d, uHost))) return false;
    if ((policy.blockedDomains || []).some((d) => hostMatches(d, uHost)) ||
        (policy.localBlockedHosts || []).some((d) => hostMatches(d, uHost))) {
      triggerKeywordRedirect(policy, uHost, `proxy URL bypass (${unwrapped.proxyKind})`);
      return true;
    }
    if ((policy.blockedUrlPatterns || []).some((pat) => unwrapped.unwrappedUrl.toLowerCase().includes(String(pat || "").toLowerCase()))) {
      triggerKeywordRedirect(policy, uHost, `proxy URL bypass (${unwrapped.proxyKind})`);
      return true;
    }
    if (compiledKWMatcher && compiledKWMatcher.fleeCount > 0) {
      const hit = matchKWCompiled(compiledKWMatcher, unwrapped.unwrappedUrl);
      if (hit.matched) {
        triggerKeywordRedirect(policy, hit.keyword, `proxy URL bypass (${unwrapped.proxyKind})`);
        return true;
      }
    }
    return false;
  }

  function scanAdultMediaCdnAndOutboundFunnels(policy) {
    if (fleeReported || !document.querySelectorAll || isHostTrustedForVisual(policy)) return;
    const host = currentHost();
    if ((policy.allowedDomains || []).some((d) => hostMatches(d, host))) return;

    // 1. Follow pure-adult media CDNs -> kill entire parent tab at 0ms
    const mediaEls = document.querySelectorAll("video[src], video[poster], source[src], iframe[src], img[src]");
    for (let i = 0; i < mediaEls.length && i < 120; i++) {
      const el = mediaEls[i];
      const candidates = [
        el.getAttribute("src"),
        el.getAttribute("poster")
      ];
      for (const raw of candidates) {
        if (!raw || (!raw.startsWith("http://") && !raw.startsWith("https://"))) continue;
        const p = safeParseHostAndPath(raw);
        if (!p) continue;
        if (PURE_ADULT_MEDIA_CDNS.some((cdn) => hostMatches(cdn, p.host))) {
          triggerKeywordRedirect(policy, p.host, "adult media CDN embed");
          return;
        }
      }
    }

    // 2. Outbound adult link-funnel (skip general search engine results pages!)
    if (SEARCH_ENGINE_HOSTS.some((d) => hostMatches(d, host))) return;
    const anchors = document.querySelectorAll("a[href]");
    let softHits = 0;
    const isMixedSocial = hostMatches("x.com", host) || hostMatches("twitter.com", host) || hostMatches("reddit.com", host) || hostMatches("bsky.app", host) || isOfficialTelegramWebHostLocal(host);
    for (let i = 0; i < anchors.length && i < 80; i++) {
      const a = anchors[i];
      const raw = a.getAttribute("href") || "";
      if (!raw.startsWith("http://") && !raw.startsWith("https://")) continue;
      const p = safeParseHostAndPath(raw);
      if (!p || p.host === host) continue;
      if (PURE_ADULT_OUTBOUND_HOSTS.some((d) => hostMatches(d, p.host))) {
        if (isMixedSocial) {
          const card = a.closest('[data-testid="tweet"], [data-testid="cellInnerDiv"], shreddit-post, [data-testid^="feedItem"], .message, .Message');
          if (card) {
            card.style.setProperty("display", "none", "important");
            continue;
          }
        }
        triggerKeywordRedirect(policy, p.host, "outbound adult funnel link");
        return;
      }
      if (SOFT_FUNNEL_HOSTS.some((d) => hostMatches(d, p.host))) {
        if (p.host === "t.me" || hostMatches("t.me", p.host)) {
          if (/^\/(\+|joinchat\/|s\/)/i.test(p.path)) softHits += 1;
        } else {
          softHits += 1;
        }
      }
    }
    if (softHits > 0 && pageSoftFunnelCount === 0) {
      pageSoftFunnelCount = softHits;
      configureVisualScanner(policy);
    }
  }

  function applyPolicy(policy, nowMs) {
    activePolicy = policy;
    compiledKWMatcher = compileKWMatcher(policy);
    if (checkProxyUrlBypass(policy)) return;

    const { css, blockImages, blockVideoAudio } = computeEffectiveCSS(policy, nowMs);
    activeCSSText = css;
    activeMediaFlags = { blockImages, blockVideoAudio };
    injectCSS(document, css);

    if (blockImages || blockVideoAudio) {
      attachObserver(document.documentElement || document);
      pendingRoots.add(document);
      scheduleFlush();
    }

    scanAdultMediaCdnAndOutboundFunnels(policy);
    configureVisualScanner(policy);
    attachBodyKeywordObserver();
    runMixedSiteNsfwGuard(policy);
    checkFleeKeywords(policy);

    if (tgGuardTimer === null && (isOfficialTelegramWebHostLocal(currentHost()) || hostMatches("x.com", currentHost()) || hostMatches("twitter.com", currentHost()) || hostMatches("bsky.app", currentHost()))) {
      tgGuardTimer = setInterval(() => {
        if (activePolicy && !fleeReported) runMixedSiteNsfwGuard(activePolicy);
      }, 2500);
      if (!tgGuardObserver && typeof MutationObserver === "function" && document.documentElement) {
        tgGuardObserver = new MutationObserver(() => {
          if (!activePolicy || fleeReported || tgGuardDebounce !== null) return;
          tgGuardDebounce = setTimeout(() => {
            tgGuardDebounce = null;
            if (activePolicy && !fleeReported) runMixedSiteNsfwGuard(activePolicy);
          }, 150);
        });
        tgGuardObserver.observe(document.documentElement, { childList: true, subtree: true });
      }
    }
  }

  function onNavigationTick() {
    if (!activePolicy) return;
    if (location.href !== lastCheckedURL) {
      lastCheckedURL = location.href;
      fleeReported = false;
      forceVisualWakeForTab = false;
      visualTabScannedCount = 0;
      visualTabFlaggedCount = 0;
      pageSoftFunnelCount = 0;
      lastProactiveBrainSig = "";
      lastProactiveBrainAt = 0;
      applyPolicy(activePolicy, Date.now());
      scheduleBodyKeywordScan(1200);
    }
  }

  // SPA history hooks for instant route updates
  try {
    const origPush = history.pushState;
    const origReplace = history.replaceState;
    if (typeof origPush === "function") {
      history.pushState = function () {
        const res = origPush.apply(this, arguments);
        onNavigationTick();
        return res;
      };
    }
    if (typeof origReplace === "function") {
      history.replaceState = function () {
        const res = origReplace.apply(this, arguments);
        onNavigationTick();
        return res;
      };
    }
  } catch {
    // Ignore restricted frames
  }

  chrome.runtime.sendMessage({ type: "cg_get_policy" }, (response) => {
    if (chrome.runtime.lastError || !response || !response.policy) return;
    lastCheckedURL = location.href;
    applyPolicy(response.policy, response.nowMs || Date.now());
  });

  if (chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (!message) return false;
      if (message.type === "cg_scan_telegram_chats") {
        sendResponse({ ok: true, chats: scrapeTelegramChats() });
        return true;
      }
      if (message.type === "cg_policy_updated" && message.policy) {
        applyPolicy(message.policy, message.nowMs || Date.now());
      }
      return false;
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    attachBodyKeywordObserver();
    if (activePolicy && !fleeReported) {
      scanAdultMediaCdnAndOutboundFunnels(activePolicy);
      configureVisualScanner(activePolicy);
      runMixedSiteNsfwGuard(activePolicy);
      checkFleeKeywords(activePolicy, { includeBody: true });
      setTimeout(() => {
        if (activePolicy && !fleeReported) {
          scanAdultMediaCdnAndOutboundFunnels(activePolicy);
          configureVisualScanner(activePolicy);
          runMixedSiteNsfwGuard(activePolicy);
        }
      }, 1500);
    }
  });
  window.addEventListener("popstate", onNavigationTick);
  window.addEventListener("hashchange", onNavigationTick);
  window.addEventListener("yt-navigate-finish", onNavigationTick);
  // Lightweight URL-only watcher (zero DOM reflow on idle tabs)
  setInterval(onNavigationTick, 2000);
})();

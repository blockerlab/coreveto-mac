// SPDX-License-Identifier: Apache-2.0
// Unit tests for CoreVeto src/rule-compiler.js, src/url-utils.js, and src/schedule-engine.js.

import {
  compileCoreVetoDnrRules,
  computeDnrDiff,
  computeDnrPriority,
  explainVerdict,
  SCOPE_RANK
} from "../src/rule-compiler.js";
import {
  buildExactUrlRegex,
  buildSubpathRegex,
  exactUrlMatches,
  getRegistrableSite,
  subpathMatches,
  validateCssSelector
} from "../src/url-utils.js";
import { isScheduleActive, parseWhenString } from "../src/schedule-engine.js";

function basePolicy() {
  return {
    blockPageStyle: "standard",
    distractionPresets: [],
    mediaRules: [],
    allowedDomains: [],
    localBlockedHosts: [],
    safeSearch: false,
    youtubeRestrictedMode: "off",
    scopedRules: []
  };
}

export function runRuleCompilerTests({ test, assert, assertEqual, assertDeepEqual, assertIncludes }) {
  const BASE_NOW = new Date(2026, 11, 30, 12, 0, 0).getTime();

  test("url-utils: registrable site handles multi-part TLDs", () => {
    assertEqual(getRegistrableSite("www.example.com"), "example.com");
    assertEqual(getRegistrableSite("docs.sub.bbc.co.uk"), "bbc.co.uk");
    assertEqual(getRegistrableSite("API.GitHub.IO."), "github.io");
  });

  test("url-utils: subpath matching enforces segment boundaries", () => {
    assert(subpathMatches("https://example.com/docs", "https://example.com/docs"));
    assert(subpathMatches("https://example.com/docs", "https://example.com/docs/"));
    assert(subpathMatches("https://example.com/docs", "https://example.com/docs/guide"));
    assert(!subpathMatches("https://example.com/docs", "https://example.com/docs2"));
    assert(!subpathMatches("https://example.com/docs", "https://example.com/docs-old"));
    assert(!subpathMatches("https://example.com/docs", "http://example.com/docs"));
  });

  test("url-utils: exact URL ignores fragment and sorts query params", () => {
    assert(exactUrlMatches("https://example.com/watch?b=2&a=1", "https://example.com/watch?a=1&b=2#t=30"));
    assert(!exactUrlMatches("https://example.com/watch?a=1&b=2", "https://example.com/watch?a=1&b=3"));
  });

  test("url-utils: selector validator blocks root and CSS breakout injections", () => {
    assert(validateCssSelector("ytd-rich-grid-renderer").valid);
    assert(validateCssSelector('#related, [aria-label="Trending"]').valid);
    assert(!validateCssSelector("html").valid);
    assert(!validateCssSelector("body").valid);
    assert(!validateCssSelector("*").valid);
    assert(!validateCssSelector("div { display: block; }").valid);
    assert(!validateCssSelector("div</style><script>").valid);
  });

  test("rule-compiler: DNR priority algebra is strictly monotonic", () => {
    const siteAllow = computeDnrPriority({ priorityOffset: 0, scopeRank: SCOPE_RANK.site, directTarget: 0, contextDepth: 2, mediaSpecificity: 1, action: "allow" });
    const siteBlockInit = computeDnrPriority({ priorityOffset: 0, scopeRank: SCOPE_RANK.site, directTarget: 0, contextDepth: 2, mediaSpecificity: 1, action: "block" });
    const siteBlockReq = computeDnrPriority({ priorityOffset: 0, scopeRank: SCOPE_RANK.site, directTarget: 1, contextDepth: 2, mediaSpecificity: 0, action: "block" });
    const hostAllow = computeDnrPriority({ priorityOffset: 0, scopeRank: SCOPE_RANK.host, directTarget: 1, contextDepth: 3, mediaSpecificity: 1, action: "allow" });
    const subpathAllow = computeDnrPriority({ priorityOffset: 0, scopeRank: SCOPE_RANK.subpath, directTarget: 1, contextDepth: 20, mediaSpecificity: 1, action: "allow" });
    const exactAllow = computeDnrPriority({ priorityOffset: 0, scopeRank: SCOPE_RANK.exact_url, directTarget: 1, contextDepth: 30, mediaSpecificity: 1, action: "allow" });
    const boostedBlock = computeDnrPriority({ priorityOffset: 1, scopeRank: SCOPE_RANK.site, directTarget: 1, contextDepth: 2, mediaSpecificity: 0, action: "block" });

    assert(siteBlockInit > siteAllow, "Fail-closed: block beats allow on tie");
    assert(siteBlockReq > siteBlockInit, "Direct request-host rule beats initiator-only rule");
    assert(hostAllow > siteBlockReq);
    assert(subpathAllow > hostAllow);
    assert(exactAllow > subpathAllow);
    assert(boostedBlock > exactAllow);
  });

  test("rule-compiler: STRICTLY REJECTS global/all-sites wildcard media blocking", () => {
    const p = basePolicy();
    p.mediaRules.push(
      { id: "wild-img", hostPattern: "*", action: "blockImagesOnly", source: "managed" },
      { id: "wild-all", hostPattern: "*", action: "blockMedia", source: "local" }
    );
    p.scopedRules.push({
      id: "global-vid",
      kind: "media",
      action: "block",
      priorityOffset: 0,
      scope: { type: "global", value: "", domainMatchMode: "initiator" },
      mediaFilter: { types: ["video"] }
    });

    const { rules } = compileCoreVetoDnrRules(p, { nowMs: BASE_NOW });
    assertEqual(rules.length, 0, "Zero DNR rules may be emitted for global/wildcard media blocking");

    const v = explainVerdict(p, {
      url: "https://wikipedia.org/logo.png",
      initiatorUrl: "https://wikipedia.org/",
      resourceType: "image",
      mediaType: "image",
      nowMs: BASE_NOW
    });
    assertEqual(v.decision, "allow", "Default verdict must always be allow");
  });

  test("rule-compiler: per-site mediaRules compile cleanly with Chromium responseHeaders vs Firefox fallback", () => {
    const p = basePolicy();
    p.mediaRules.push({
      id: "block-vid-site",
      hostPattern: "distraction.example",
      action: "blockVideoAndAudio",
      source: "local"
    });

    const chromium = compileCoreVetoDnrRules(p, { nowMs: BASE_NOW, supportsResponseHeaders: true });
    assert(chromium.rules.some((r) => r.condition.initiatorDomains?.includes("distraction.example") && r.condition.resourceTypes?.includes("media")));
    assert(chromium.rules.some((r) => Array.isArray(r.condition.responseHeaders)));

    const firefox = compileCoreVetoDnrRules(p, { nowMs: BASE_NOW, supportsResponseHeaders: false });
    assert(!firefox.rules.some((r) => Array.isArray(r.condition.responseHeaders)));
    assert(firefox.rules.some((r) => r.condition.initiatorDomains?.includes("distraction.example")));
  });

  test("rule-compiler: distraction preset redirects keep main_frame blocked", () => {
    const p = basePolicy();
    p.distractionPresets = ["youtubeShorts", "instagramReelsAndExplore"];
    const { rules } = compileCoreVetoDnrRules(p, { nowMs: BASE_NOW });
    assert(rules.some((r) => r.condition.urlFilter === "||youtube.com/shorts" && r.action.type === "redirect"));
    assert(rules.some((r) => r.condition.urlFilter === "||instagram.com/reels" && r.action.type === "redirect"));
  });

  test("rule-compiler: SafeSearch enforces URL params across all 6 search engines + Prefer header", () => {
    const p = basePolicy();
    p.safeSearch = true;
    const { rules } = compileCoreVetoDnrRules(p, { nowMs: BASE_NOW });
    const redirects = rules.filter((r) => r.action.type === "redirect" && r.action.redirect?.transform?.queryTransform);
    assert(redirects.length >= 8);
    const paramPairs = redirects.flatMap((r) =>
      r.action.redirect.transform.queryTransform.addOrReplaceParams.map((x) => `${x.key}=${x.value}`)
    );
    assertIncludes(paramPairs, "safe=active");
    assertIncludes(paramPairs, "ssui=on");
    assertIncludes(paramPairs, "adlt=strict");
    assertIncludes(paramPairs, "kp=1");
    assertIncludes(paramPairs, "safesearch=strict");
    assertIncludes(paramPairs, "vm=r");
    assertIncludes(paramPairs, "safesearch=2");
    assert(rules.some((r) => r.action.type === "modifyHeaders" && r.action.requestHeaders?.some((h) => h.header === "Prefer" && h.value === "safe")));
  });

  test("rule-compiler: YouTube Restricted Mode sets Strict / Moderate / Off headers", () => {
    const pStrict = basePolicy();
    pStrict.youtubeRestrictedMode = "strict";
    const ytStrict = compileCoreVetoDnrRules(pStrict, { nowMs: BASE_NOW }).rules.find((r) => r.id === 60);
    assert(Boolean(ytStrict));
    assertEqual(ytStrict.action.requestHeaders[0].header, "YouTube-Restrict");
    assertEqual(ytStrict.action.requestHeaders[0].value, "Strict");

    const pMod = basePolicy();
    pMod.youtubeRestrictedMode = "moderate";
    assertEqual(compileCoreVetoDnrRules(pMod, { nowMs: BASE_NOW }).rules.find((r) => r.id === 60).action.requestHeaders[0].value, "Moderate");

    const pOff = basePolicy();
    assert(!compileCoreVetoDnrRules(pOff, { nowMs: BASE_NOW }).rules.find((r) => r.id === 60));
  });

  test("rule-compiler: coalesces site blocks and stays within Firefox 5,000-rule limit", () => {
    const p = basePolicy();
    for (let i = 0; i < 60; i++) {
      p.localBlockedHosts.push(`bad${i}.example`);
    }
    const { rules, stats } = compileCoreVetoDnrRules(p, { nowMs: BASE_NOW, maxDynamicRules: 5000 });
    assert(stats.coalescedCount > 100);
    assert(rules.length < 10, `Expected coalesced rules, got ${rules.length}`);
    assert(rules.length <= 5000);
  });

  test("rule-compiler: computeDnrDiff produces minimal atomic delta", () => {
    const a = { id: 1, priority: 10, action: { type: "block" }, condition: { urlFilter: "a" } };
    const b = { id: 2, priority: 10, action: { type: "block" }, condition: { urlFilter: "b" } };
    const bMod = { id: 2, priority: 20, action: { type: "block" }, condition: { urlFilter: "b" } };
    const c = { id: 3, priority: 10, action: { type: "allow" }, condition: { urlFilter: "c" } };
    const diff = computeDnrDiff([a, b], [a, bMod, c]);
    assertDeepEqual(diff.removeRuleIds, [2]);
    assertDeepEqual(diff.addRules.map((r) => r.id).sort(), [2, 3]);
  });

  test("rule-compiler: explainVerdict resolves initiator allow vs tracker request block", () => {
    const p = basePolicy();
    p.mediaRules.push({ id: "allow-ex", hostPattern: "example.com", action: "allowMedia", source: "managed" });
    p.localBlockedHosts.push("tracker.net");

    const cdnRes = explainVerdict(p, {
      url: "https://cdn.example.net/hero.png",
      initiatorUrl: "https://example.com/article",
      resourceType: "image",
      mediaType: "image",
      nowMs: BASE_NOW
    });
    assertEqual(cdnRes.decision, "allow");

    const trackerRes = explainVerdict(p, {
      url: "https://ads.tracker.net/pixel.png",
      initiatorUrl: "https://example.com/article",
      resourceType: "image",
      mediaType: "image",
      nowMs: BASE_NOW
    });
    assertEqual(trackerRes.decision, "block");
    assertEqual(trackerRes.winningRule.id, "local-site-tracker.net");
  });

  test("rule-compiler: subpath & exact_url regexes match accurately", () => {
    const subRe = new RegExp(buildSubpathRegex("https://example.com/docs"));
    assert(subRe.test("https://example.com/docs"));
    assert(subRe.test("https://example.com/docs/page"));
    assert(!subRe.test("https://example.com/docs2"));

    const exactRe = new RegExp(buildExactUrlRegex("https://example.com/p?x=1"));
    assert(exactRe.test("https://example.com/p?x=1#top"));
    assert(!exactRe.test("https://example.com/p?x=2"));
  });

  test("rule-compiler: managed blockedDomains & blockedUrlPatterns sync and respect allowedDomains", () => {
    const p = basePolicy();
    p.blockedDomains = ["evil-one.example", "evil-two.example", "spared.example"];
    p.allowedDomains = ["spared.example"];
    p.blockedUrlPatterns = ["https://mixed.example/nsfw"];

    const { rules } = compileCoreVetoDnrRules(p, { nowMs: BASE_NOW });
    assert(rules.some((r) => r.condition.requestDomains?.includes("evil-one.example") && r.condition.requestDomains?.includes("evil-two.example")));
    assert(!rules.some((r) => r.condition.requestDomains?.includes("spared.example")));
    assert(rules.some((r) => r.condition.regexFilter && r.condition.regexFilter.includes("mixed\\.example/nsfw")));

    const vBlocked = explainVerdict(p, { url: "https://evil-one.example/page", resourceType: "main_frame", nowMs: BASE_NOW });
    assertEqual(vBlocked.decision, "block");
    assertEqual(vBlocked.winningRule.id, "managed-site-evil-one.example");

    const vSpared = explainVerdict(p, { url: "https://spared.example/", resourceType: "main_frame", nowMs: BASE_NOW });
    assertEqual(vSpared.decision, "allow");

    const vSubpath = explainVerdict(p, { url: "https://mixed.example/nsfw/item", resourceType: "main_frame", nowMs: BASE_NOW });
    assertEqual(vSubpath.decision, "block");
    const vOtherPath = explainVerdict(p, { url: "https://mixed.example/docs", resourceType: "main_frame", nowMs: BASE_NOW });
    assertEqual(vOtherPath.decision, "allow");
  });

  test("rule-compiler: allowedUrlPatterns sub-path exception outranks a site block on the same host", () => {
    const p = basePolicy();
    p.blockedDomains = ["reddit.com"];
    p.allowedUrlPatterns = ["reddit.com/r/swift"];

    const vAllowed = explainVerdict(p, { url: "https://reddit.com/r/swift/comments/1", resourceType: "main_frame", nowMs: BASE_NOW });
    assertEqual(vAllowed.decision, "allow");
    assertEqual(vAllowed.winningRule.id, "managed-allow-url-0");
    const vBlocked = explainVerdict(p, { url: "https://reddit.com/r/other", resourceType: "main_frame", nowMs: BASE_NOW });
    assertEqual(vBlocked.decision, "block");

    const { rules } = compileCoreVetoDnrRules(p, { nowMs: BASE_NOW });
    const allowRule = rules.find((r) => r.action.type === "allow" && r.condition.regexFilter && new RegExp(r.condition.regexFilter).test("https://reddit.com/r/swift/comments/1"));
    assert(Boolean(allowRule), "expected a DNR allow rule for the allowed sub-path");
    const blockRules = rules.filter((r) => r.action.type !== "allow" && r.condition.requestDomains?.includes("reddit.com"));
    assert(blockRules.length > 0, "expected site block rules for reddit.com");
    for (const b of blockRules) assert(allowRule.priority > b.priority, "allow sub-path must outrank the site block");
  });

  test("schedule-engine: parses `when` strings and evaluates midnight wrap", () => {
    const night = parseWhenString("22:00-06:00");
    assert(Boolean(night));
    assert(isScheduleActive(night, new Date(2026, 11, 30, 23, 30, 0).getTime()));
    assert(isScheduleActive(night, new Date(2026, 11, 31, 2, 15, 0).getTime()));
    assert(!isScheduleActive(night, new Date(2026, 11, 30, 12, 0, 0).getTime()));

    const work = parseWhenString("M-F 9-17");
    assert(isScheduleActive(work, new Date(2026, 11, 30, 12, 0, 0).getTime())); // Wed
    assert(!isScheduleActive(work, new Date(2026, 11, 27, 12, 0, 0).getTime())); // Sun
  });
}

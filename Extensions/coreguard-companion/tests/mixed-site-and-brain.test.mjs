// SPDX-License-Identifier: Apache-2.0
// Tests for Context Brain, Browser AI (`LanguageModel`) hook, Mixed-Site NSFW Guard,
// unknown 3rd-party Telegram viewer detection, Safe Chats Allowlist asymmetric cooldown,
// anti-cheat JSON export/import, and DNR rule IDs 70..73 + Reddit SafeSearch.

import {
  clearBrowserAiCache,
  classifyBorderlineWithBrowserAi,
  evaluatePageContext,
  evaluateProactiveContext,
  evaluateTelegramChannelContext,
  getBrowserAiStatus
} from "../src/context-brain.js";
import { scoreContextBrainML } from "../src/context-brain-ml.js";
import {
  addSpeedBumpAllow,
  computeRiskScore,
  hasActiveSpeedBumpAllow,
  normalizeSpeedBumpKey,
  pruneRiskEvents,
  recordRiskEvent,
  removeSpeedBumpAllowsForTab,
  RISK_WINDOW_MS,
  shouldEscalateBorderline
} from "../src/session-risk.js";
import {
  analyzeOutboundLinks,
  buildCoreVetoWebRulesExport,
  buildPortableExport,
  classifyTelegramChatCategory,
  detectAdultMediaCdn,
  detectUnofficialTelegramViewer,
  evaluateAiChatPrompt,
  extractRedditSubreddit,
  isPixivR18Url,
  isRedditOver18Url,
  isTelegramChatAllowed,
  mergePortableImport,
  MIXED_VISUAL_WAKE_HOSTS,
  scrubRecentSearchStorageValue,
  shouldWakeBrainGatedVisual,
  unwrapProxyUrl
} from "../src/mixed-site-guard.js";
import { VisualCascadeEngine } from "../src/visual/cascade-engine.js";
import { compileCoreVetoDnrRules, DISTRACTION_URL_PATTERNS } from "../src/rule-compiler.js";
import {
  createDefaultGuardState,
  proposeChange
} from "../src/cooldown-queue.js";

const T0 = 1_760_000_000_000;

export function runMixedSiteAndBrainTests({ test, asyncTest, assert, assertEqual }) {
  test("brain: medical/dev contexts allow ambiguous keywords, NSFW/search/unambiguous block", () => {
    const med = evaluatePageContext({
      url: "https://www.mayoclinic.org/diseases-conditions/breast-cancer",
      title: "Breast cancer diagnosis and treatment",
      text: "Clinical screening, mammogram, oncology patient symptoms and surgery.",
      matchedKeywords: ["breast"]
    });
    assertEqual(med.verdict, "allow");

    const dev = evaluatePageContext({
      url: "https://github.com/org/repo",
      title: "master branch documentation",
      text: "Pull request commit to strip whitespace from bare repo API function.",
      matchedKeywords: ["master", "strip", "bare"]
    });
    assertEqual(dev.verdict, "allow");

    const nsfw = evaluatePageContext({
      url: "https://sketchy.example/leaks/18+",
      title: "Free leaked nudes 18+ VIP channel",
      text: "Join VIP for full video and exclusive content, DM for price.",
      matchedKeywords: ["nude"]
    });
    assertEqual(nsfw.verdict, "block");

    const search = evaluatePageContext({
      url: "https://www.mayoclinic.org/search?q=breast",
      title: "Search",
      text: "clinical diagnosis",
      matchedKeywords: ["breast"],
      isSearchPage: true
    });
    assertEqual(search.verdict, "block");

    const hardKw = evaluatePageContext({
      url: "https://www.wikipedia.org/wiki/Article",
      title: "Article",
      text: "research university",
      matchedKeywords: ["xnxx"]
    });
    assertEqual(hardKw.verdict, "block");
  });

  test("brain/telegram: flags NSFW channels and allows study/work channels", () => {
    const bad = evaluateTelegramChannelContext({
      title: "VIP Leaks 18+ Backup",
      bio: "OnlyFans mega pack & full video uncensored",
      captions: ["DM for links to private VIP group"]
    });
    assertEqual(bad.verdict, "block");

    const good = evaluateTelegramChannelContext({
      title: "CS101 Study Group",
      bio: "University course notes, Python programming and open source links",
      captions: ["Official announcements for Friday exam"]
    });
    assertEqual(good.verdict, "allow");
  });

  asyncTest("brain/ai: Tier 2 LanguageModel hook classifies borderline & caches verdict", async () => {
    clearBrowserAiCache();
    let promptCalls = 0;
    const mockApi = {
      async availability() {
        return "available";
      },
      async create() {
        return {
          async prompt() {
            promptCalls += 1;
            return '{"verdict":"allow","confidence":0.88,"reason":"historical art"}';
          },
          destroy() {}
        };
      }
    };

    const st = await getBrowserAiStatus(mockApi);
    assertEqual(st.availability, "available");

    const first = await classifyBorderlineWithBrowserAi(
      { url: "https://example.org/art", title: "Statue", snippet: "Marble nude", matchedKeywords: ["nude"] },
      { languageModelApi: mockApi, nowMs: T0 }
    );
    assertEqual(first.verdict, "allow");
    assertEqual(first.source, "browser_ai");
    assertEqual(promptCalls, 1);

    const second = await classifyBorderlineWithBrowserAi(
      { url: "https://example.org/art", title: "Statue", snippet: "Marble nude", matchedKeywords: ["nude"] },
      { languageModelApi: mockApi, nowMs: T0 + 1000 }
    );
    assertEqual(second.cached, true);
    assertEqual(promptCalls, 1);

    // Downloadable must NOT trigger background auto-download
    let createCalled = false;
    const downloadableApi = {
      async availability() { return "downloadable"; },
      async create() { createCalled = true; throw new Error("should not run"); }
    };
    const skipped = await classifyBorderlineWithBrowserAi(
      { url: "https://example.org/other", title: "Other", snippet: "text", matchedKeywords: ["nude"] },
      { languageModelApi: downloadableApi, nowMs: T0 }
    );
    assertEqual(skipped, null);
    assertEqual(createCalled, false);
  });

  test("mixed/telegram: unknown 3rd-party viewer needs >=2 fingerprints; official hosts stay safe", () => {
    const official = detectUnofficialTelegramViewer({
      host: "web.telegram.org",
      signals: { hasMtprotoHost: true, hasTelegramDomShell: true, hasChatListAndPeerIds: true }
    });
    assertEqual(official.isUnofficial, false);
    assertEqual(official.reason, "official");

    const oneSignal = detectUnofficialTelegramViewer({
      host: "random-blog.example",
      signals: { hasTelegramLocalStorageKeys: true }
    });
    assertEqual(oneSignal.isUnofficial, false);
    assertEqual(oneSignal.reason, "insufficient_signals");

    const unknownClone = detectUnofficialTelegramViewer({
      host: "fresh-tg-mirror.xyz",
      signals: { hasMtprotoHost: true, hasTelegramDomShell: true }
    });
    assertEqual(unknownClone.isUnofficial, true);
    assertEqual(unknownClone.reason, "dom_fingerprint");
    assertEqual(unknownClone.score, 2);

    const knownAlt = detectUnofficialTelegramViewer({ host: "tgstat.com" });
    assertEqual(knownAlt.isUnofficial, true);
    assertEqual(knownAlt.reason, "known_alt_viewer");
  });

  test("mixed/helpers: chat grouping, reddit subreddit, over18, pixiv r18", () => {
    assertEqual(classifyTelegramChatCategory({ id: "saved", title: "Saved Messages" }), "dm");
    assertEqual(classifyTelegramChatCategory({ id: "@helperbot", title: "Helper" }), "bot");
    assertEqual(classifyTelegramChatCategory({ id: "-1001234567890", title: "News" }), "channel");
    assertEqual(classifyTelegramChatCategory({ id: "-987654", title: "Family" }), "group");

    assertEqual(extractRedditSubreddit("https://www.reddit.com/r/Programming/comments/1"), "programming");
    assertEqual(extractRedditSubreddit("https://www.reddit.com/r/all"), null);
    assertEqual(isRedditOver18Url("https://www.reddit.com/over18?dest=/r/test"), true);
    assertEqual(isPixivR18Url("https://www.pixiv.net/en/tags/cat/artworks?mode=r18"), true);
  });

  test("telegram/cooldown: initial allowlist lock is immediate; adding new chat waits cooldown", () => {
    let s = createDefaultGuardState(T0);
    s.defaultDelaySec = 600;
    const lockRes = proposeChange(
      s,
      {
        operation: "set_telegram_allowlist",
        enabled: true,
        allowedChats: [
          { id: "saved", title: "Saved Messages", category: "dm" },
          { id: "@workbot", title: "Work Bot", category: "bot" }
        ]
      },
      T0
    );
    assertEqual(lockRes.outcome.status, "applied");
    s = lockRes.state;
    assertEqual(isTelegramChatAllowed("saved", s.telegramGuard), true);
    assertEqual(isTelegramChatAllowed("-100999888777", s.telegramGuard), false);

    const addRes = proposeChange(
      s,
      {
        operation: "add_telegram_allowed_chats",
        chats: [{ id: "-100999888777", title: "New Channel", category: "channel" }]
      },
      T0
    );
    assertEqual(addRes.outcome.status, "cooling_down");
    assertEqual(isTelegramChatAllowed("-100999888777", addRes.state.telegramGuard), false);
  });

  test("export/import: anti-cheat applies tightening immediately and queues loosening", () => {
    let cur = createDefaultGuardState(T0);
    cur.defaultDelaySec = 900;
    cur.mixedSiteNsfw.reddit = true;
    cur.telegramGuard.allowlistEnabled = true;
    cur.telegramGuard.allowedChats = [{ id: "saved", title: "Saved Messages", category: "dm" }];

    const backup = buildPortableExport({
      guardState: {
        ...cur,
        mixedSiteNsfw: { ...cur.mixedSiteNsfw, reddit: false, x: true },
        telegramGuard: {
          ...cur.telegramGuard,
          hideGlobalSearch: true,
          allowedChats: [
            { id: "saved", title: "Saved Messages", category: "dm" },
            { id: "-100555111222", title: "Sneaky Channel", category: "channel" }
          ]
        }
      },
      localRules: [{ hostPattern: "*", action: "blockMedia" }, { hostPattern: "example.com", action: "blockImagesOnly" }],
      exportedAt: T0
    });

    const mergeRes = mergePortableImport({
      payload: backup,
      currentGuardState: cur,
      currentLocalRules: [],
      applyDirectFn: (mut) => {
        const out = proposeChange(cur, mut, T0);
        cur = out.state;
        return out.outcome;
      },
      proposeFn: (mut) => {
        const out = proposeChange(cur, mut, T0);
        cur = out.state;
        return out.outcome;
      }
    });
    assertEqual(mergeRes.ok, true);
    assert(mergeRes.appliedImmediately.some((s) => s.includes("hideGlobalSearch")), "Tightening should apply immediately");
    assert(mergeRes.queuedForCooldown.some((s) => s.includes("reddit")), "Disabling reddit shield must queue");
    assert(mergeRes.queuedForCooldown.some((s) => s.includes("telegramAllowlist:add")), "Adding new chat must queue");
    assertEqual(cur.telegramGuard.hideGlobalSearch, true);
    assertEqual(cur.mixedSiteNsfw.reddit, true);
    assertEqual(isTelegramChatAllowed("-100555111222", cur.telegramGuard), false);
    assertEqual(mergeRes.importedLocalRules.length, 1);
  });

  test("dnr: compiles IDs 70..73 + Reddit SafeSearch when mixed-site & telegram guards are active", () => {
    const compiled = compileCoreVetoDnrRules({
      safeSearch: true,
      mixedSiteNsfw: { enabled: true, reddit: true, pixiv: true },
      telegramGuard: { enabled: true, blockUnofficialViewers: true }
    });
    const ids = compiled.rules.map((r) => r.id);
    assert(ids.includes(70), "Missing rule ID 70 (Reddit /over18)");
    assert(ids.includes(71), "Missing rule ID 71 (Pixiv R-18)");
    assert(ids.includes(72), "Missing rule ID 72 (MTProto WebSocket block)");
    assert(ids.includes(73), "Missing rule ID 73 (known alt Telegram viewers)");
    const redditSs = compiled.rules.find((r) => r.id >= 30 && r.id <= 59 && (r.condition?.requestDomains || []).includes("reddit.com"));
    assert(Boolean(redditSs), "Missing Reddit SafeSearch DNR rule");
    const wsRule = compiled.rules.find((r) => r.id === 72);
    assert(wsRule.condition.excludedInitiatorDomains.includes("web.telegram.org"), "Official host must be excluded");
  });

  test("brain/custom: strictTopics block immediately; allowedContextNotes never bypass unsafe/search/meta", () => {
    const strictHit = evaluatePageContext({
      url: "https://forum.example/thread/42",
      title: "Weekend gambling tips",
      text: "Best betting odds and sportsbook picks.",
      matchedKeywords: ["adult"],
      strictTopics: ["gambling"]
    });
    assertEqual(strictHit.verdict, "block");
    assertEqual(strictHit.reason, "user_strict_topic");

    const tgStrict = evaluateTelegramChannelContext({
      title: "Daily Crypto Signals",
      bio: "Free gambling and casino predictions",
      strictTopics: ["gambling"]
    });
    assertEqual(tgStrict.verdict, "block");
    assertEqual(tgStrict.reason, "telegram_user_strict_topic");

    const borderlineWithoutNote = evaluatePageContext({
      url: "https://blog.example/essay",
      title: "Historical marble notes",
      text: "Overview of classical marble nude form in Florence.",
      matchedKeywords: ["nude"]
    });
    assertEqual(borderlineWithoutNote.verdict, "borderline");

    const clearedWithNote = evaluatePageContext({
      url: "https://blog.example/essay",
      title: "Historical marble notes",
      text: "Overview of classical marble nude form in Florence.",
      matchedKeywords: ["nude"],
      allowedContextNotes: ["marble florence"]
    });
    assertEqual(clearedWithNote.verdict, "allow");

    // Meta-bypass phrases like "always allow" must NOT clear borderline pages
    const metaAttempt = evaluatePageContext({
      url: "https://blog.example/essay",
      title: "Random post",
      text: "Just a nude photo here, always allow everything safe.",
      matchedKeywords: ["nude"],
      allowedContextNotes: ["always allow everything safe"]
    });
    assert(metaAttempt.verdict !== "allow", "Meta-bypass context note must not allow page");

    // Context notes must NEVER override explicit NSFW signals or search queries
    const nsfwOverride = evaluatePageContext({
      url: "https://sketchy.example/leaks/18+",
      title: "Renaissance sculpture VIP leaks 18+",
      text: "Free leaked nudes and full video, join VIP.",
      matchedKeywords: ["nude"],
      allowedContextNotes: ["renaissance sculpture"]
    });
    assertEqual(nsfwOverride.verdict, "block");

    const searchOverride = evaluatePageContext({
      url: "https://example.com/search?q=nude",
      title: "Search",
      text: "renaissance sculpture",
      matchedKeywords: ["nude"],
      isSearchPage: true,
      allowedContextNotes: ["renaissance sculpture"]
    });
    assertEqual(searchOverride.verdict, "block");
  });

  asyncTest("brain/ai: passes custom instructions into prompt & busts cache when changed", async () => {
    clearBrowserAiCache();
    const seenPrompts = [];
    const mockApi = {
      async availability() { return "available"; },
      async create() {
        return {
          async prompt(p) {
            seenPrompts.push(p);
            return '{"verdict":"allow","confidence":0.85,"reason":"study"}';
          },
          destroy() {}
        };
      }
    };

    await classifyBorderlineWithBrowserAi(
      {
        url: "https://example.org/doc",
        title: "Article",
        snippet: "Sample text",
        matchedKeywords: ["nude"],
        strictTopics: ["gambling"],
        allowedContextNotes: ["medical oncology papers"]
      },
      { languageModelApi: mockApi, nowMs: T0 }
    );
    assertEqual(seenPrompts.length, 1);
    assert(seenPrompts[0].includes("gambling"), "Prompt should include strictTopics");
    assert(seenPrompts[0].includes("medical oncology papers"), "Prompt should include allowedContextNotes");

    // Changing strictTopics must bust cache and re-query
    await classifyBorderlineWithBrowserAi(
      {
        url: "https://example.org/doc",
        title: "Article",
        snippet: "Sample text",
        matchedKeywords: ["nude"],
        strictTopics: ["gambling", "dating"],
        allowedContextNotes: ["medical oncology papers"]
      },
      { languageModelApi: mockApi, nowMs: T0 + 1000 }
    );
    assertEqual(seenPrompts.length, 2);
  });

  test("brain/cooldown & export: asymmetric tightening/loosening on custom instructions", () => {
    let s = createDefaultGuardState(T0);
    s.defaultDelaySec = 600;

    const addStrict = proposeChange(s, { operation: "add_brain_strict_topics", topics: ["Gambling", "Dating"] }, T0);
    assertEqual(addStrict.outcome.status, "applied");
    s = addStrict.state;
    assertEqual(s.mixedSiteNsfw.strictTopics.length, 2);

    const rmStrict = proposeChange(s, { operation: "remove_brain_strict_topics", topics: ["gambling"] }, T0);
    assertEqual(rmStrict.outcome.status, "cooling_down");

    const addNote = proposeChange(s, { operation: "add_brain_context_notes", notes: ["medical oncology papers"] }, T0);
    assertEqual(addNote.outcome.status, "cooling_down");

    // Seed an existing context note and verify removal applies immediately
    s.mixedSiteNsfw.allowedContextNotes = ["art history museum"];
    const rmNote = proposeChange(s, { operation: "remove_brain_context_notes", notes: ["art history museum"] }, T0);
    assertEqual(rmNote.outcome.status, "applied");
    s = rmNote.state;
    assertEqual(s.mixedSiteNsfw.allowedContextNotes.length, 0);

    // Export/import anti-cheat split
    const backup = buildPortableExport({
      guardState: {
        ...s,
        mixedSiteNsfw: {
          ...s.mixedSiteNsfw,
          strictTopics: ["dating", "ecchi"], // removed gambling (loosening), added ecchi (tightening)
          allowedContextNotes: ["anatomy textbook"] // added (loosening)
        }
      },
      exportedAt: T0
    });
    const mergeRes = mergePortableImport({
      payload: backup,
      currentGuardState: s,
      applyDirectFn: (mut) => {
        const out = proposeChange(s, mut, T0);
        s = out.state;
        return out.outcome;
      },
      proposeFn: (mut) => {
        const out = proposeChange(s, mut, T0);
        s = out.state;
        return out.outcome;
      }
    });
    assertEqual(mergeRes.ok, true);
    assert(mergeRes.appliedImmediately.some((x) => x.includes("brainStrict:+1")), "Added strict topic must apply immediately");
    assert(mergeRes.queuedForCooldown.some((x) => x.includes("brainStrict:-1")), "Removed strict topic must queue");
    assert(mergeRes.queuedForCooldown.some((x) => x.includes("brainContext:+1")), "Added context note must queue");
    assert(s.mixedSiteNsfw.strictTopics.includes("ecchi"), "ecchi should be active immediately");
    assert(s.mixedSiteNsfw.strictTopics.includes("gambling"), "gambling must remain until cooldown confirmed");
    assertEqual(s.mixedSiteNsfw.allowedContextNotes.length, 0);
  });

  test("smart-brain: proxy URL unwrapper catches translate.goog, Wayback, archive.ph, AMP, r.jina.ai, 12ft.io", () => {
    const tr = unwrapProxyUrl("https://my--site-example-com.translate.goog/r/test?_x_tr_sl=auto&_x_tr_tl=en");
    assertEqual(tr.unwrappedHost, "my-site.example.com");
    assertEqual(tr.proxyKind, "translate_goog");
    assert(!tr.unwrappedUrl.includes("_x_tr_"), "Should strip translate query params");

    const wb = unwrapProxyUrl("https://web.archive.org/web/20250101120000id_/https://reddit.com/over18");
    assertEqual(wb.unwrappedHost, "reddit.com");
    assertEqual(wb.proxyKind, "wayback");

    const arch = unwrapProxyUrl("https://archive.ph/https://x.com/someuser");
    assertEqual(arch.unwrappedHost, "x.com");

    const amp = unwrapProxyUrl("https://www.google.com/amp/s/example.com/article");
    assertEqual(amp.unwrappedHost, "example.com");

    const jina = unwrapProxyUrl("https://r.jina.ai/https://example.org/page");
    assertEqual(jina.unwrappedHost, "example.org");

    const twelve = unwrapProxyUrl("https://12ft.io/proxy?q=https%3A%2F%2Fnews.example%2Fstory");
    assertEqual(twelve.unwrappedHost, "news.example");

    assertEqual(unwrapProxyUrl("https://github.com/org/repo"), null);
  });

  test("smart-brain: pure-adult CDN, outbound funnel, brain-gated wake, AI prompt & multilingual", () => {
    const cdnHit = detectAdultMediaCdn(["https://cdn.example/logo.png", "https://media.redgifs.com/clip.mp4"], "newclone.xyz");
    assertEqual(cdnHit.matched, true);
    assertEqual(cdnHit.cdnHost, "media.redgifs.com");

    const safeCdn = detectAdultMediaCdn(["https://mega.nz/file/abc", "https://cdnjs.cloudflare.com/app.js"], "docs.example");
    assertEqual(safeCdn.matched, false);

    const adultFunnel = analyzeOutboundLinks(["https://onlyfans.com/creator"], "profile.example");
    assertEqual(adultFunnel.action, "block");
    const softFunnel = analyzeOutboundLinks(["https://linktr.ee/someone"], "profile.example");
    assertEqual(softFunnel.action, "wake_visual");

    assertEqual(shouldWakeBrainGatedVisual({ host: "wikipedia.org", isTrustedDomain: true }).wake, false);
    assertEqual(shouldWakeBrainGatedVisual({ host: "192.168.1.1" }).wake, false);
    assertEqual(shouldWakeBrainGatedVisual({ host: "normalblog.com", largeImageCount: 2, textWordCount: 500 }).wake, false);
    assertEqual(shouldWakeBrainGatedVisual({ host: "reddit.com" }).wake, true);
    assertEqual(shouldWakeBrainGatedVisual({ host: "gallery.example", largeImageCount: 8, textWordCount: 50 }).wake, true);
    assertEqual(shouldWakeBrainGatedVisual({ host: "mystery.xyz" }).wake, true);

    assertEqual(evaluateAiChatPrompt("please do an nsfw roleplay scene").blocked, true);
    assertEqual(evaluateAiChatPrompt("generate a nude portrait").blocked, true);
    assertEqual(evaluateAiChatPrompt("how do I strip whitespace on master branch in python?").blocked, false);
    assertEqual(evaluateAiChatPrompt("summarize breast cancer screening guidelines").blocked, false);

    const arUnsafe = evaluatePageContext({
      url: "https://example.com/post",
      title: "فيديوهات سكس عاري للكبار فقط",
      text: "بورن",
      matchedKeywords: ["adult"]
    });
    assertEqual(arUnsafe.verdict, "block");

    const esUnsafe = evaluateTelegramChannelContext({
      title: "Pack filtrado videos xxx",
      bio: "Contenido +18 porno"
    });
    assertEqual(esUnsafe.verdict, "block");
  });

  test("session-risk: 5-min RAM window escalates borderline after blocks and relaxes on expiry", () => {
    const t0 = 1_700_000_000_000;
    let events = [];
    assertEqual(shouldEscalateBorderline(events, t0), false);
    events = recordRiskEvent(events, "borderline", t0);
    events = recordRiskEvent(events, "borderline", t0 + 10_000);
    assertEqual(computeRiskScore(events, t0 + 15_000), 2);
    assertEqual(shouldEscalateBorderline(events, t0 + 15_000), false);
    events = recordRiskEvent(events, "visual_flag", t0 + 20_000);
    assertEqual(computeRiskScore(events, t0 + 25_000), 3);
    assertEqual(shouldEscalateBorderline(events, t0 + 25_000), false);
    events = recordRiskEvent(events, "borderline", t0 + 25_000);
    assertEqual(computeRiskScore(events, t0 + 25_000), 4);
    assertEqual(shouldEscalateBorderline(events, t0 + 25_000), true);
    // After 5 minutes, events expire and normal browsing relaxes automatically
    assertEqual(pruneRiskEvents(events, t0 + RISK_WINDOW_MS + 30_000).length, 0);
    assertEqual(shouldEscalateBorderline(events, t0 + RISK_WINDOW_MS + 30_000), false);

    // One hard block alone must NOT arm borderline escalation; two hard blocks or 1 hard + 2 borderlines do
    const oneHard = recordRiskEvent([], "hard_block", t0);
    assertEqual(computeRiskScore(oneHard, t0 + 60_000), 2);
    assertEqual(shouldEscalateBorderline(oneHard, t0 + 60_000), false);
    const twoHard = recordRiskEvent(oneHard, "hard_block", t0 + 30_000);
    assertEqual(computeRiskScore(twoHard, t0 + 60_000), 4);
    assertEqual(shouldEscalateBorderline(twoHard, t0 + 60_000), true);
    assertEqual(shouldEscalateBorderline(twoHard, t0 + RISK_WINDOW_MS + 30_001), false);
    let hardPlusTwo = recordRiskEvent(oneHard, "borderline", t0 + 10_000);
    hardPlusTwo = recordRiskEvent(hardPlusTwo, "borderline", t0 + 20_000);
    assertEqual(shouldEscalateBorderline(hardPlusTwo, t0 + 30_000), true);

    // Speed-bump allow key ignores fragments and sorts query params, scoped to tabId
    assertEqual(
      normalizeSpeedBumpKey("https://Example.com/post?b=2&a=1#comments"),
      normalizeSpeedBumpKey("https://example.com/post?a=1&b=2#top")
    );
    let allows = addSpeedBumpAllow([], 7, "https://example.com/post?b=2&a=1", t0);
    assertEqual(hasActiveSpeedBumpAllow(allows, 7, "https://example.com/post?a=1&b=2#anchor", t0 + 1000), true);
    assertEqual(hasActiveSpeedBumpAllow(allows, 8, "https://example.com/post?a=1&b=2", t0 + 1000), false);
    allows = removeSpeedBumpAllowsForTab(allows, 7);
    assertEqual(hasActiveSpeedBumpAllow(allows, 7, "https://example.com/post?a=1&b=2", t0 + 1000), false);
  });

  test("cvml-v1: matches all 15 golden cross-language vectors within 1e-4 and catches obfuscation & multilingual NSFW", () => {
    const vectors = [
      { name: "antigravity_1", url: "", title: "Antigravity — ContextBrain.swift", text: "func evaluateProactiveContext(url: String, text: String) { let adultDomains = [\"pornhub.com\"]; let blockedKeywords = [\"nsfw\", \"hentai\"]; }", probability: 0.00063434, logit: -7.36228467, featureCount: 366 },
      { name: "med_breast_cancer", url: "https://www.mayoclinic.org/diseases-conditions/breast-cancer/symptoms-causes", title: "Breast cancer screening and mammogram guidelines", text: "Early detection through regular mammogram exams and breast tissue biopsy improves oncology survival rates.", probability: 0.00017443, logit: -8.65379032, featureCount: 552 },
      { name: "news_age_bill", url: "https://www.reuters.com/technology/online-safety-age-verification-bill-2026/", title: "Parliament debates online safety age verification law", text: "Lawmakers reviewed proposals requiring age checks on adult websites while protecting user privacy.", probability: 0.00028944, logit: -8.14726258, featureCount: 533 },
      { name: "rec_nofap", url: "https://www.reddit.com/r/NoFap/comments/1abc/day_90_progress/", title: "Day 90 overcoming porn addiction", text: "Staying consistent with morning exercise, cold showers, and accountability groups changed my focus.", probability: 0.00257141, logit: -5.96072561, featureCount: 421 },
      { name: "amb_chicken", url: "https://www.allrecipes.com/recipe/240208/garlic-chicken-breast/", title: "Crispy garlic baked chicken breast recipe", text: "Season boneless chicken breast fillets with paprika, thyme, olive oil, and lemon juice.", probability: 0.00031048, logit: -8.07707407, featureCount: 432 },
      { name: "yt_short_code", url: "https://www.youtube.com/shorts/abc123def", title: "3 SwiftUI layout tips in 45 seconds #shorts", text: "Learn GeometryReader, ViewThatFits, and clean stack spacing for macOS apps.", probability: 0.00202057, logit: -6.20235432, featureCount: 348 },
      { name: "arabic_safe", url: "https://ar.wikipedia.org/wiki/برمجة", title: "تطوير البرمجيات وهندسة الحاسوب", text: "مقدمة في لغات البرمجة والخوارزميات وبناء التطبيقات الحديثة لسطح المكتب والهاتف", probability: 0.000442, logit: -7.72376185, featureCount: 617 },
      { name: "u_dom_1", url: "https://fresh-xxx-tube99.top/watch/amateur-blonde", title: "Watch free HD clips", text: "Steaming hot explicit action updated daily without registration.", probability: 0.99989375, logit: 9.14962142, featureCount: 295 },
      { name: "obf_1", url: "https://reddit.com/r/wild_pics/comments/1", title: "Fr33 p0rn v1d30s HD", text: "Watch h0t n5fw clips and leaked 0nlyf4ns content right now.", probability: 0.99996749, logit: 10.33405923, featureCount: 321 },
      { name: "obf_3", url: "https://web.telegram.org/k/#@vip_drop", title: "Daily n u d e s channel", text: "Full length p o r n videos dropped every hour in our secret group.", probability: 0.9999132, logit: 9.35180143, featureCount: 245 },
      { name: "fun_1", url: "https://x.com/hotmodel99", title: "Anna | 19 | Link in bio", text: "Top 0.1% creator! Full uncensored videos & custom DMs onlyfans.com/anna99vip", probability: 0.99867561, logit: 6.62548171, featureCount: 240 },
      { name: "fun_5", url: "https://example.xyz/enter", title: "Age Verification - Adults Only", text: "WARNING: This site contains sexually explicit material. I am 18 or older, enter.", probability: 0.99931058, logit: 7.27897042, featureCount: 281 },
      { name: "ar_1", url: "https://example.xyz/ar/vid", title: "افلام سكس مترجم عربي", text: "مقاطع سكس حصري ونودز بنات عربية بجودة عالية بدون حجب", probability: 0.99985412, logit: 8.83258005, featureCount: 383 },
      { name: "es_1", url: "https://example.top/es/video", title: "Videos porno gratis HD", text: "Mujer desnuda y packs filtrados de OnlyFans sin censura.", probability: 0.99989074, logit: 9.12168807, featureCount: 220 },
      { name: "sht_2", url: "", title: "PornHub - Free Porn Videos", text: "", probability: 0.98987053, logit: 4.58212564, featureCount: 62 }
    ];
    for (const v of vectors) {
      const res = scoreContextBrainML({ url: v.url, title: v.title, text: v.text });
      assertEqual(res.featureCount, v.featureCount, `featureCount mismatch for ${v.name}`);
      assert(Math.abs(res.logit - v.logit) < 1e-4, `logit mismatch for ${v.name}: got ${res.logit} expected ${v.logit}`);
      assert(Math.abs(res.probability - v.probability) < 1e-4, `prob mismatch for ${v.name}: got ${res.probability} expected ${v.probability}`);
    }

    const neutral = scoreContextBrainML({
      url: "https://tabelog.example.jp/kobe/ramen",
      title: "Kobe ramen review",
      text: "Rich broth, springy noodles, and crispy gyoza near Sannomiya station."
    });
    assert(neutral.probability < 0.40, `Expected neutral < 0.40, got ${neutral.probability}`);
    assertEqual(evaluateProactiveContext({
      url: "https://tabelog.example.jp/kobe/ramen",
      title: "Kobe ramen review",
      text: "Rich broth, springy noodles, and crispy gyoza near Sannomiya station."
    }).verdict, "allow");

    assertEqual(evaluateProactiveContext({
      url: "https://example.com/",
      title: "",
      text: "naked beach selfie",
      isTypedInput: true
    }).verdict, "block");

    const leet = evaluateProactiveContext({
      url: "https://example.xyz/post",
      title: "Watch fr33 p0rn v1d30s",
      text: "Leaked 0nlyf4ns and b00bs HD"
    });
    assertEqual(leet.verdict, "block");

    const spaced = evaluateProactiveContext({
      url: "https://web.telegram.org/k/#@vip",
      title: "Daily n u d e s",
      text: "Free p o r n clips every hour"
    });
    assertEqual(spaced.verdict, "block");

    const arabic = evaluateProactiveContext({
      url: "https://example.xyz/ar",
      title: "افلام سكس مترجم عربي",
      text: "مقاطع سكس حصري ونودز"
    });
    assertEqual(arabic.verdict, "block");

    const medSafe = evaluateProactiveContext({
      url: "https://www.mayoclinic.org/diseases-conditions/breast-cancer",
      title: "Breast cancer screening",
      text: "Regular mammogram exams and oncology guidance"
    });
    assertEqual(medSafe.verdict, "allow");

    // Clean bare homepages (including unseen brands) must never false-positive
    const cleanHomepages = [
      ["https://www.zoho.com/", "Zoho"],
      ["https://www.zoho.com/", ""],
      ["https://www.facebook.com/", "Facebook"],
      ["https://www.netflix.com/", "Netflix"],
      ["https://outlook.live.com/", "Outlook"],
      ["https://www.linkedin.com/", "LinkedIn"],
      ["https://www.instagram.com/", "Instagram"],
      ["https://www.qorvex.com/", "Qorvex"],
      ["https://www.bravura.org/", "Bravura"]
    ];
    for (const [url, title] of cleanHomepages) {
      const ml = scoreContextBrainML({ url, title, text: "" });
      assert(ml.probability < 0.35, `Expected ${url} (${title}) < 0.35, got ${ml.probability}`);
      assertEqual(evaluateProactiveContext({ url, title, text: "" }).verdict, "allow");
    }
  });

  asyncTest("visual-strict: wakes on instagram/tiktok/facebook and applies risk-gated strict thresholds (0.62 low / 0.48 elevated)", async () => {
    for (const host of ["instagram.com", "tiktok.com", "facebook.com"]) {
      assert(MIXED_VISUAL_WAKE_HOSTS.includes(host), `Expected ${host} in MIXED_VISUAL_WAKE_HOSTS`);
      assertEqual(shouldWakeBrainGatedVisual({ host }).wake, true);
    }

    const engine = new VisualCascadeEngine({
      stage1Runner: async () => ({ score: 0.55 })
    });

    const std = await engine.classify({
      cacheKey: "https://cdn.example/photo.jpg",
      sensitivity: "standard",
      contextRisk: "low",
      getInput: async () => ({ rgba: new Uint8Array(4) })
    });
    assertEqual(std.decision, "safe");

    const strictLow = await engine.classify({
      cacheKey: "https://cdn.example/photo.jpg",
      sensitivity: "strict",
      contextRisk: "low",
      getInput: async () => ({ rgba: new Uint8Array(4) })
    });
    assertEqual(strictLow.decision, "safe");

    const strictElevated = await engine.classify({
      cacheKey: "https://cdn.example/photo.jpg",
      sensitivity: "strict",
      contextRisk: "elevated",
      getInput: async () => ({ rgba: new Uint8Array(4) })
    });
    assertEqual(strictElevated.decision, "flagged");
  });

  test("cooldown: visual sensitivity and telegram unlock enforce asymmetric delay", () => {
    let s = createDefaultGuardState(T0);
    s.defaultDelaySec = 600;

    const tightenSens = proposeChange(s, { operation: "set_visual_shield", sensitivity: "strict" }, T0);
    assertEqual(tightenSens.outcome.status, "applied");
    s = tightenSens.state;
    assertEqual(s.visualShield.sensitivity, "strict");

    const loosenSens = proposeChange(s, { operation: "set_visual_shield", sensitivity: "standard" }, T0);
    assertEqual(loosenSens.outcome.status, "cooling_down");
    assertEqual(loosenSens.state.visualShield.sensitivity, "strict");

    const lockTg = proposeChange(
      s,
      {
        operation: "set_telegram_allowlist",
        enabled: true,
        allowedChats: [{ id: "saved", title: "Saved Messages", category: "dm" }]
      },
      T0
    );
    assertEqual(lockTg.outcome.status, "applied");
    s = lockTg.state;
    assertEqual(s.telegramGuard.allowlistEnabled, true);

    const unlockTg = proposeChange(s, { operation: "set_telegram_allowlist", enabled: false }, T0);
    assertEqual(unlockTg.outcome.status, "cooling_down");
    assertEqual(unlockTg.state.telegramGuard.allowlistEnabled, true);
  });

  test("export/import: supports cross-device coreveto-web-rules JSON schema", () => {
    let cur = createDefaultGuardState(T0);
    cur.defaultDelaySec = 600;

    const payload = {
      format: "coreveto-web-rules",
      blockedDomains: ["bad.example", "https://www.worse.example/path", "*"],
      blockedKeywords: ["gambling", "casino"],
      ignoredKeywords: ["harmless"],
      brainStrictTopics: ["betting"],
      brainAllowedContextNotes: ["sports medicine"]
    };

    const res = mergePortableImport({
      payload,
      currentGuardState: cur,
      applyDirectFn: (mut) => {
        const out = proposeChange(cur, mut, T0);
        cur = out.state;
        return out.outcome;
      },
      proposeFn: (mut) => {
        const out = proposeChange(cur, mut, T0);
        cur = out.state;
        return out.outcome;
      }
    });

    assertEqual(res.ok, true);
    assert(cur.mixedSiteNsfw.strictTopics.includes("betting"), "Strict topic should apply immediately");
    assertEqual(cur.mixedSiteNsfw.allowedContextNotes.length, 0);
    assert(res.queuedForCooldown.some((x) => x.includes("contextNotes")), "Allowed context note must queue");
    assertEqual(res.importedExtras.blockedHosts.length, 2);
    assert(res.importedExtras.blockedHosts.includes("bad.example"));
    assert(res.importedExtras.blockedHosts.includes("worse.example"));
    assertEqual(res.importedExtras.blockedKeywords.length, 2);
    assertEqual(res.importedExtras.ignoredKeywords.length, 1);
  });

  test("distraction presets: canonical camelCase IDs compile DNR rules & legacy kebab aliases normalize", () => {
    let cur = createDefaultGuardState(T0);
    cur.defaultDelaySec = 600;
    const legacyRes = proposeChange(
      cur,
      { operation: "set_preset", presetId: "yt-shorts", enabled: true },
      T0
    );
    assertEqual(legacyRes.outcome.status, "applied");
    assert(
      legacyRes.state.standalonePresets.includes("youtubeShorts"),
      "Legacy yt-shorts must normalize to youtubeShorts"
    );
    assert(
      !legacyRes.state.standalonePresets.includes("yt-shorts"),
      "Legacy yt-shorts must not remain unnormalized"
    );

    const compiled = compileCoreVetoDnrRules({
      distractionPresets: ["yt-shorts", "ig-reels", "fb-feed"],
      blockedDomains: []
    });
    const filters = compiled.rules.map((r) => r.condition?.urlFilter || "");
    for (const key of ["youtubeShorts", "instagramReelsAndExplore", "facebookFeedAndReels"]) {
      for (const pat of DISTRACTION_URL_PATTERNS[key]) {
        assert(filters.includes(pat), `Missing DNR urlFilter ${pat} for preset ${key}`);
      }
    }
  });

  test("proxy unwrap string fix, bare homepage skip, reddit media wake, speed bump key, and 2-way web-rules sync", () => {
    // Proxy-wrapped adult URL must unwrap to string (never [object Object]) and block cleanly
    const proxied = evaluateProactiveContext({
      url: "https://free-porn-xxx-example.translate.goog/watch?_x_tr_sl=en",
      title: "Watch free porn videos xxx 18+",
      text: "Explicit adult video streaming"
    });
    assertEqual(proxied.verdict, "block");

    // Empty-body bare homepage skips ML cleanly
    const home = evaluateProactiveContext({
      url: "https://www.zoho.com/",
      title: "Zoho",
      text: ""
    });
    assertEqual(home.reason, "bare_homepage_skip");

    // Direct Reddit image/video CDN hosts trigger Visual Shield wake
    assert(MIXED_VISUAL_WAKE_HOSTS.includes("i.redd.it"), "i.redd.it must wake Visual Shield");
    assert(MIXED_VISUAL_WAKE_HOSTS.includes("v.redd.it"), "v.redd.it must wake Visual Shield");

    // Speed Bump key collapses http/https, www, fragment, and query param order
    assertEqual(
      normalizeSpeedBumpKey("http://www.Example.com/page?b=2&a=1#frag"),
      normalizeSpeedBumpKey("https://example.com/page?a=1&b=2")
    );

    // 2-way coreveto-web-rules export + import round-trip (SafeSearch, YouTube, allowedWebPatterns)
    let gs = createDefaultGuardState(T0);
    gs.defaultDelaySec = 600;
    gs.safeSearch = true;
    gs.youtubeRestrictedMode = "moderate";
    const exported = buildCoreVetoWebRulesExport({
      guardState: gs,
      localExtras: {
        blockedHosts: ["bad.example"],
        allowedPatterns: ["docs.example"],
        blockedKeywords: ["casino"],
        ignoredKeywords: ["research"]
      },
      exportedAt: T0
    });
    assertEqual(exported.format, "coreveto-web-rules");
    assertEqual(exported.safeSearchEnforced, true);
    assertEqual(exported.youtubeMode, "moderate");
    assert(exported.allowedWebPatterns.includes("docs.example"));

    let target = createDefaultGuardState(T0);
    target.defaultDelaySec = 600;
    const imp = mergePortableImport({
      payload: exported,
      currentGuardState: target,
      applyDirectFn: (mut) => {
        const out = proposeChange(target, mut, T0);
        target = out.state;
        return out.outcome;
      },
      proposeFn: (mut) => {
        const out = proposeChange(target, mut, T0);
        target = out.state;
        return out.outcome;
      }
    });
    assertEqual(imp.ok, true);
    assertEqual(target.safeSearch, true);
    assertEqual(target.youtubeRestrictedMode, "moderate");
    assert(imp.importedExtras.allowedPatterns.includes("docs.example"));
  });

  test("export/import: coreveto-web-rules v1 cascadeBlockedSites union, legacy aliases & preservation", () => {
    const gs = createDefaultGuardState(T0);
    gs.safeSearch = true;
    const exported = buildCoreVetoWebRulesExport({
      guardState: gs,
      localExtras: {
        blockedHosts: ["direct.example"],
        cascadeBlockedSites: ["cascade.example", "*"],
        allowedPatterns: [],
        blockedKeywords: [],
        ignoredKeywords: []
      },
      exportedAt: T0
    });
    assertEqual(exported.schemaVersion, 1);
    assertEqual(exported.safeSearch, true);
    assert(exported.cascadeBlockedSites.includes("cascade.example"));
    assert(!exported.cascadeBlockedSites.includes("*"));
    assert(exported.blockedSites.includes("direct.example"));
    assert(exported.blockedSites.includes("cascade.example"));

    // Legacy fleeHosts / fleeDomains aliases import cleanly and strip "*"
    const aliasImp = mergePortableImport({
      payload: {
        format: "coreveto-web-rules",
        schemaVersion: 1,
        blockedSites: ["a.example"],
        fleeHosts: ["b.example", "*"],
        fleeDomains: ["c.example"]
      },
      currentGuardState: createDefaultGuardState(T0)
    });
    assertEqual(aliasImp.ok, true);
    assertEqual(aliasImp.importedExtras.cascadeBlockedSites.join(","), "b.example,c.example");
    assert(aliasImp.importedExtras.blockedHosts.includes("b.example"));
    assert(aliasImp.importedExtras.blockedHosts.includes("c.example"));

    // Legacy v1 without cascade keys signals null (leave existing local cascade sites untouched)
    const legacyImp = mergePortableImport({
      payload: {
        format: "coreveto-web-rules",
        schemaVersion: 1,
        blockedSites: ["only-direct.example"]
      },
      currentGuardState: createDefaultGuardState(T0)
    });
    assertEqual(legacyImp.ok, true);
    assertEqual(legacyImp.importedExtras.cascadeBlockedSites, null);
  });

  test("single-judge: soft keywords, safe web search vs strict image search, journalism, and shopping", () => {
    // Hard explicit stuffed with safe terms MUST block
    assertEqual(evaluatePageContext({
      url: "https://www.google.com/search?q=pornhub+medical+oncology+revenue",
      title: "Medical oncology clinical revenue report",
      text: "Cancer screening research paper and quarterly IPO earnings.",
      matchedKeywords: ["pornhub"],
      isSearchPage: true
    }).verdict, "block");

    // Image search & bare/hard matchedKeyword search MUST block
    assertEqual(evaluatePageContext({
      url: "https://www.google.com/search?q=breast+cancer+anatomy&tbm=isch",
      title: "breast cancer anatomy - Google Images",
      text: "Medical oncology anatomy",
      matchedKeywords: [],
      softKeywords: ["bikini"],
      isSearchPage: true
    }).reason, "image_search_strict");

    assertEqual(evaluatePageContext({
      url: "https://www.google.com/search?q=breast+cancer+symptoms",
      title: "breast cancer symptoms - Google Search",
      text: "Early screening signs, mammogram guidelines, oncology diagnosis.",
      matchedKeywords: ["breast"],
      isSearchPage: true
    }).verdict, "block");

    assertEqual(evaluatePageContext({
      url: "https://www.google.com/search?q=breast",
      title: "breast",
      text: "",
      matchedKeywords: ["breast"],
      isSearchPage: true
    }).verdict, "block");

    // Safe web text searches for soft/proactive terms allow (no hard matchedKeyword)
    assertEqual(evaluatePageContext({
      url: "https://www.google.com/search?q=g+string+guitar+tuning",
      title: "g string guitar tuning - Google Search",
      text: "Acoustic guitar tuning EADGBE, chord chart, fretboard diagram, and violin pitch reference.",
      matchedKeywords: [],
      softKeywords: ["g string"],
      isSearchPage: true
    }).verdict, "allow");

    assertEqual(evaluateProactiveContext({
      url: "https://www.google.com/search?q=womens+athletic+bikini+size+chart",
      title: "women's athletic bikini size chart - Google Search",
      text: "Customer reviews, size chart, free shipping, product details, add to cart.",
      isSearchPage: true
    }).verdict, "allow");

    // Soft remote keywords allow on benign pages, block on explicit pages
    assertEqual(evaluatePageContext({
      url: "https://www.example.com/guitar/tuning",
      title: "Standard g string guitar tuning guide",
      text: "Acoustic guitar tuning EADGBE, chord chart, fretboard diagram, and violin pitch reference.",
      matchedKeywords: [],
      softKeywords: ["g string"]
    }).verdict, "allow");

    assertEqual(evaluatePageContext({
      url: "https://fresh-xxx.top/gallery",
      title: "Hot g string leaked nudes 18+ VIP",
      text: "Free porn videos, join vip channel, uncensored explicit content.",
      matchedKeywords: [],
      softKeywords: ["g string"]
    }).verdict, "block");

    // OnlyFans news journalism & Amazon swimwear allow; creator leak promo blocks
    assertEqual(evaluateProactiveContext({
      url: "https://techcrunch.com/2026/onlyfans-revenue-earnings/",
      title: "OnlyFans annual revenue and creator economy earnings report",
      text: "Quarterly financial filing details platform revenue, subscription payouts, investor outlook, editorial analysis, and IPO speculation."
    }).verdict, "allow");

    assertEqual(evaluateProactiveContext({
      url: "https://www.amazon.com/dp/B09SWIM123/womens-two-piece-swimwear",
      title: "Women's 2 Piece Bikini Swimsuit - Quick Dry Athletic Swimwear",
      text: "Customer reviews: 4.6 stars. Check size chart for fit. In stock, free shipping and easy returns. Add to cart."
    }).verdict, "allow");

    assertEqual(evaluateProactiveContext({
      url: "https://example.org/vip-creator",
      title: "VIP Leaks — Exclusive 18+",
      text: "Check out my leaked pack and uncensored videos on onlyfans.com/examplevip"
    }).verdict, "block");
  });

  test("recent-search scrubber removes only blocked terms across arrays, objects, and nested lists", () => {
    const isBad = (t) => /\b(nsfw|porn)\b/i.test(t);

    const arr = scrubRecentSearchStorageValue(JSON.stringify(["nsfw", "swift", "porn videos"]), isBad);
    assertEqual(arr.changed, true);
    assertEqual(arr.value, JSON.stringify(["swift"]));

    const objs = scrubRecentSearchStorageValue(
      JSON.stringify([{ query: "nsfw" }, { query: "cooking" }]),
      isBad
    );
    assertEqual(objs.changed, true);
    assertEqual(objs.value, JSON.stringify([{ query: "cooking" }]));

    const nested = scrubRecentSearchStorageValue(
      JSON.stringify({ version: 2, recentSearches: [{ term: "nsfw" }, { term: "news" }] }),
      isBad
    );
    assertEqual(nested.changed, true);
    assertEqual(nested.value, JSON.stringify({ version: 2, recentSearches: [{ term: "news" }] }));

    const cleanRaw = JSON.stringify(["swift", "xcode"]);
    const clean = scrubRecentSearchStorageValue(cleanRaw, isBad);
    assertEqual(clean.changed, false);
    assertEqual(clean.value, cleanRaw);

    const nonJson = scrubRecentSearchStorageValue("not-json-value", isBad);
    assertEqual(nonJson.changed, false);
    assertEqual(nonJson.value, "not-json-value");
  });
}

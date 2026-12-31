// SPDX-License-Identifier: Apache-2.0
// Tests for Context Brain, Browser AI (`LanguageModel`) hook, Mixed-Site NSFW Guard,
// unknown 3rd-party Telegram viewer detection, Safe Chats Allowlist asymmetric cooldown,
// anti-cheat JSON export/import, and DNR rule IDs 70..73 + Reddit SafeSearch.

import {
  clearBrowserAiCache,
  classifyBorderlineWithBrowserAi,
  evaluatePageContext,
  evaluateTelegramChannelContext,
  getBrowserAiStatus
} from "../src/context-brain.js";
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
  shouldWakeBrainGatedVisual,
  unwrapProxyUrl
} from "../src/mixed-site-guard.js";
import {
  createDefaultGuardState,
  proposeChange
} from "../src/cooldown-queue.js";
import { compileCoreVetoDnrRules } from "../src/rule-compiler.js";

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
    assertEqual(shouldEscalateBorderline(events, t0 + 25_000), true);
    // After 5 minutes, events expire and normal browsing relaxes automatically
    assertEqual(pruneRiskEvents(events, t0 + RISK_WINDOW_MS + 30_000).length, 0);
    assertEqual(shouldEscalateBorderline(events, t0 + RISK_WINDOW_MS + 30_000), false);

    // Hard block alone immediately arms borderline escalation for 5 min
    const hardEvents = recordRiskEvent([], "hard_block", t0);
    assertEqual(shouldEscalateBorderline(hardEvents, t0 + 60_000), true);
    assertEqual(shouldEscalateBorderline(hardEvents, t0 + RISK_WINDOW_MS + 1), false);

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
}

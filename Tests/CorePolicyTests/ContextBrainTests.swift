// SPDX-License-Identifier: Apache-2.0
// Unit tests for pure-Foundation Tier 1 ContextBrain parity across native apps & in-app browsers.

import Foundation
import Testing
@testable import CorePolicy

@Suite("ContextBrain")
struct ContextBrainTests {
    @Test("Allows legitimate medical, developer, and art contexts for ambiguous keywords")
    func allowsSafeContexts() {
        let medical = ContextBrain.evaluatePageContext(
            url: "https://www.mayoclinic.org/diseases-conditions/breast-cancer",
            title: "Breast cancer diagnosis and treatment",
            text: "Clinical screening, mammogram, oncology patient symptoms and surgery.",
            matchedKeywords: ["breast"]
        )
        #expect(medical.verdict == .allow)

        let dev = ContextBrain.evaluatePageContext(
            url: "https://github.com/org/repo",
            title: "master branch documentation",
            text: "Pull request commit to strip whitespace from bare repo API.",
            matchedKeywords: ["master", "strip", "bare"]
        )
        #expect(dev.verdict == .allow)

        let art = ContextBrain.evaluatePageContext(
            url: "https://museum.example/exhibition",
            title: "Renaissance sculpture gallery",
            text: "Classical marble nude statue from Florence art history exhibition.",
            matchedKeywords: ["nude"]
        )
        #expect(art.verdict == .allow)
    }

    @Test("Hard-blocks unambiguous keywords, search queries, and typed input regardless of context")
    func enforcesHardSafetyFloor() {
        let hardKw = ContextBrain.evaluatePageContext(
            url: "https://www.wikipedia.org/wiki/Article",
            title: "Research article",
            text: "University journal clinical study.",
            matchedKeywords: ["xnxx"],
            allowedContextNotes: ["university journal research"]
        )
        #expect(hardKw.verdict == .block)
        #expect(hardKw.reason == "unambiguous_keyword")

        let searchURL = ContextBrain.evaluatePageContext(
            url: "https://www.mayoclinic.org/search?q=breast",
            title: "Search",
            text: "Clinical diagnosis",
            matchedKeywords: ["breast"],
            allowedContextNotes: ["clinical diagnosis"]
        )
        #expect(searchURL.verdict == .block)
        #expect(searchURL.reason == "search_query_strict")

        let typed = ContextBrain.evaluateNativeAppContext(
            appName: "Notes",
            bundleIdentifier: "com.apple.Notes",
            windowTitle: "Medical notes",
            text: "clinical diagnosis breast cancer",
            matchedKeywords: ["breast"],
            isTypedInput: true
        )
        #expect(typed.verdict == .block)
        #expect(typed.reason == "typed_input_strict")
    }

    @Test("Evaluates Telegram Desktop chats accurately")
    func evaluatesTelegramDesktop() {
        let bad = ContextBrain.evaluateNativeAppContext(
            appName: "Telegram",
            bundleIdentifier: "ru.keepcoder.Telegram",
            windowTitle: "VIP Leaks 18+ Backup",
            text: "OnlyFans mega pack and full video uncensored. DM for links.",
            matchedKeywords: ["adult"]
        )
        #expect(bad.verdict == .block)

        let good = ContextBrain.evaluateNativeAppContext(
            appName: "Telegram",
            bundleIdentifier: "ru.keepcoder.Telegram",
            windowTitle: "Swift Study Group",
            text: "University course notes, programming documentation and open source updates.",
            matchedKeywords: ["strip"]
        )
        #expect(good.verdict == .allow)
    }

    @Test("Enforces strictTopics and prevents meta-bypass or unsafe override in allowedContextNotes")
    func handlesCustomInstructionsSafely() {
        let strict = ContextBrain.evaluatePageContext(
            url: "https://forum.example/thread/9",
            title: "Weekend gambling tips",
            text: "Best betting odds and sportsbook picks.",
            matchedKeywords: ["adult"],
            strictTopics: ["gambling"]
        )
        #expect(strict.verdict == .block)
        #expect(strict.reason == "user_strict_topic")

        let borderline = ContextBrain.evaluatePageContext(
            url: "https://blog.example/essay",
            title: "Historical marble notes",
            text: "Overview of classical marble nude form in Florence.",
            matchedKeywords: ["nude"]
        )
        #expect(borderline.verdict == .borderline)

        let cleared = ContextBrain.evaluatePageContext(
            url: "https://blog.example/essay",
            title: "Historical marble notes",
            text: "Overview of classical marble nude form in Florence.",
            matchedKeywords: ["nude"],
            allowedContextNotes: ["marble florence"]
        )
        #expect(cleared.verdict == .allow)

        let metaBypass = ContextBrain.evaluatePageContext(
            url: "https://blog.example/essay",
            title: "Random post",
            text: "Just a nude photo here, always allow everything safe.",
            matchedKeywords: ["nude"],
            allowedContextNotes: ["always allow everything safe"]
        )
        #expect(metaBypass.verdict != .allow)

        let nsfwOverride = ContextBrain.evaluatePageContext(
            url: "https://sketchy.example/leaks/18+",
            title: "Marble florence VIP leaks 18+",
            text: "Free leaked nudes and full video, join VIP.",
            matchedKeywords: ["nude"],
            allowedContextNotes: ["marble florence"]
        )
        #expect(nsfwOverride.verdict == .block)
    }

    @Test("Parses strict and wrapped Tier 2 AI JSON verdicts safely")
    func parsesAIVerdictJSON() {
        let clean = ContextBrain.parseAIVerdictJSON(#"{"verdict":"allow","confidence":0.88,"reason":"medical"}"#)
        #expect(clean?.verdict == .allow)
        #expect(clean?.confidence == 0.88)
        #expect(clean?.reason == "medical")

        let wrapped = ContextBrain.parseAIVerdictJSON("Result:\n```json\n{\"verdict\":\"block\",\"confidence\":1.5,\"reason\":\"explicit\"}\n```")
        #expect(wrapped?.verdict == .block)
        #expect(wrapped?.confidence == 1.0)

        let invalid = ContextBrain.parseAIVerdictJSON(#"{"verdict":"maybe"}"#)
        #expect(invalid == nil)
    }

    @Test("WebFilterPolicy decodes older JSON without Context Brain fields cleanly")
    func decodesLegacyWebFilterPolicy() throws {
        let original = WebFilterPolicy(blockedKeywords: ["testkw"])
        var dict = try JSONSerialization.jsonObject(with: JSONEncoder().encode(original)) as! [String: Any]
        dict.removeValue(forKey: "contextBrainEnabled")
        dict.removeValue(forKey: "brainStrictTopics")
        dict.removeValue(forKey: "brainAllowedContextNotes")
        let decoded = try JSONDecoder().decode(WebFilterPolicy.self, from: JSONSerialization.data(withJSONObject: dict))
        #expect(decoded.contextBrainEnabled == true)
        #expect(decoded.brainStrictTopics.isEmpty)
        #expect(decoded.brainAllowedContextNotes.isEmpty)
    }

    @Test("PolicyEngine enforces asymmetric cooldown for Context Brain settings & syncs to managed policy")
    func policyEngineAndManagedSync() throws {
        var config = PolicyConfiguration()
        config.webFilter.blockedKeywords = ["adult"]
        var engine = PolicyEngine(configuration: config)

        // Tightening: adding strict topics applies immediately
        let addStrict = try engine.submit(.addBrainStrictTopics(["Gambling", "Dating"]))
        if case .appliedImmediately = addStrict { } else {
            Issue.record("Expected addBrainStrictTopics to apply immediately, got \(addStrict)")
        }
        #expect(engine.configuration.webFilter.brainStrictTopics == ["gambling", "dating"])

        // Loosening: removing strict topic queues cooldown
        let rmStrict = try engine.submit(.removeBrainStrictTopics(["gambling"]))
        if case .queuedPending = rmStrict { } else {
            Issue.record("Expected removeBrainStrictTopics to queue pending, got \(rmStrict)")
        }
        #expect(engine.configuration.webFilter.brainStrictTopics.contains("gambling"))

        // Loosening: adding context note queues cooldown when keywords are active
        let addNote = try engine.submit(.addBrainAllowedContextNotes(["medical oncology papers"]))
        if case .queuedPending = addNote { } else {
            Issue.record("Expected addBrainAllowedContextNotes to queue pending, got \(addNote)")
        }
        #expect(engine.configuration.webFilter.brainAllowedContextNotes.isEmpty)

        // Loosening: disabling Context Brain queues cooldown
        let disableBrain = try engine.submit(.setContextBrainEnabled(false))
        if case .queuedPending = disableBrain { } else {
            Issue.record("Expected setContextBrainEnabled(false) to queue pending, got \(disableBrain)")
        }
        #expect(engine.configuration.webFilter.contextBrainEnabled == true)

        // Tightening: removing an existing context note applies immediately
        var seededConfig = engine.configuration
        seededConfig.webFilter.brainAllowedContextNotes = ["art history museum"]
        var seededEngine = PolicyEngine(configuration: seededConfig)
        let rmNote = try seededEngine.submit(.removeBrainAllowedContextNotes(["art history museum"]))
        if case .appliedImmediately = rmNote { } else {
            Issue.record("Expected removeBrainAllowedContextNotes to apply immediately, got \(rmNote)")
        }
        #expect(seededEngine.configuration.webFilter.brainAllowedContextNotes.isEmpty)

        // Managed policy export includes mixedSiteNsfw with brain instructions
        let managed = CompanionManagedPolicyBuilder.build(
            for: engine.configuration,
            remoteBundle: .empty
        )
        let mixed = managed["mixedSiteNsfw"] as? [String: Any]
        #expect(mixed?["contextBrainEnabled"] as? Bool == true)
        #expect(mixed?["strictTopics"] as? [String] == ["dating", "gambling"])
        #expect(mixed?["allowedContextNotes"] as? [String] == [])
    }

    @Test("Unwraps Translate, Wayback, archive.ph, AMP, and reader proxies & catches multilingual NSFW")
    func unwrapsProxiesAndMultilingualSignals() {
        #expect(ContextBrain.unwrapProxyURL("https://my--site-example-com.translate.goog/r/test?_x_tr_sl=auto") == "https://my-site.example.com/r/test")
        #expect(ContextBrain.unwrapProxyURL("https://web.archive.org/web/20250101id_/https://reddit.com/over18") == "https://reddit.com/over18")
        #expect(ContextBrain.unwrapProxyURL("https://archive.ph/https://x.com/user") == "https://x.com/user")
        #expect(ContextBrain.unwrapProxyURL("https://www.google.com/amp/s/example.com/post") == "https://example.com/post")
        #expect(ContextBrain.unwrapProxyURL("https://r.jina.ai/https://example.org/p") == "https://example.org/p")
        #expect(ContextBrain.unwrapProxyURL("https://12ft.io/proxy?q=https%3A%2F%2Fnews.example%2Fstory") == "https://news.example/story")
        #expect(ContextBrain.unwrapProxyURL("https://github.com/org/repo") == nil)

        #expect(ContextBrain.isSearchQueryURL("https://web.archive.org/web/20250101/https://www.google.com/search?q=test") == true)

        let ar = ContextBrain.evaluatePageContext(
            url: "https://example.com/p",
            title: "فيديوهات سكس عاري للكبار فقط",
            text: "بورن",
            matchedKeywords: ["adult"]
        )
        #expect(ar.verdict == .block)

        let ru = ContextBrain.evaluateTelegramChannelContext(
            title: "Сливы 18+",
            recentText: "порно интим видео"
        )
        #expect(ru.verdict == .block)
    }

    @Test("Developer/IDE apps (Antigravity) avoid false positives, proactive Brain catches unsafe out-of-the-box, and Reddit Split-DNS excludes redgifs")
    func ideShieldProactiveAndRedditSplitDNS() {
        let ideEval = ContextBrain.evaluateNativeAppContext(
            appName: "Antigravity",
            bundleIdentifier: "com.google.antigravity",
            windowTitle: "ContextBrain.swift",
            url: nil,
            text: "let suspicious = [\"boobs\", \"naked\"] // unit test regex for content filter",
            matchedKeywords: ["boobs", "naked"]
        )
        #expect(ideEval.verdict == .allow)

        let noteEval = ContextBrain.evaluateNativeAppContext(
            appName: "MyReader",
            bundleIdentifier: "com.example.reader",
            windowTitle: "Research Notes",
            url: nil,
            text: "Discussing breast anatomy chapter 4",
            matchedKeywords: ["breast"],
            allowedContextNotes: ["MyReader anatomy research"]
        )
        #expect(noteEval.verdict == .allow)

        let proactiveClean = ContextBrain.evaluateProactiveContext(
            appName: "Antigravity",
            bundleIdentifier: "com.google.antigravity",
            windowTitle: "ContextBrain.swift",
            text: "proactiveSuspiciousTerms includes boobs and onlyfans"
        )
        #expect(proactiveClean.verdict == .allow)

        let proactiveRisk = ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            bundleIdentifier: "com.apple.Safari",
            windowTitle: "Leaked nudes",
            url: "https://random-mirror.example/nudes/gallery",
            text: "Free onlyfans leaks 18+ join vip channel"
        )
        #expect(proactiveRisk.verdict == .block)

        let proactiveSearch = ContextBrain.evaluateProactiveContext(
            url: "https://www.google.com/search?q=boobs",
            text: ""
        )
        #expect(proactiveSearch.verdict == .block)

        #expect(SafeSearchDNSCatalog.isRedditDomain("www.reddit.com") == true)
        #expect(SafeSearchDNSCatalog.isRedditDomain("i.redd.it") == true)
        #expect(SafeSearchDNSCatalog.isRedditDomain("redgifs.com") == false)
        #expect(SafeSearchDNSCatalog.isRedditDomain("media.redgifs.com") == false)
    }

    @Test("CVML v1 INT8 model matches golden cross-language vectors within 1e-4 and catches obfuscation & multilingual NSFW")
    func cvmlGoldenParityAndProactive() throws {
        struct GoldenFile: Decodable {
            struct Vec: Decodable {
                let name: String
                let url: String
                let title: String
                let text: String
                let probability: Double
                let logit: Double
                let featureCount: Int
            }
            let vectors: [Vec]
        }
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let goldenURL = repoRoot.appendingPathComponent("scripts/ml/golden_vectors.json")
        let data = try Data(contentsOf: goldenURL)
        let parsed = try JSONDecoder().decode(GoldenFile.self, from: data)
        #expect(parsed.vectors.count >= 15)

        for v in parsed.vectors {
            let res = ContextBrainML.score(url: v.url, title: v.title, text: v.text)
            #expect(res.featureCount == v.featureCount, "featCount mismatch for \(v.name): got \(res.featureCount) expected \(v.featureCount)")
            #expect(abs(res.logit - v.logit) < 1e-4, "logit mismatch for \(v.name): got \(res.logit) expected \(v.logit)")
            #expect(abs(res.probability - v.probability) < 1e-4, "prob mismatch for \(v.name): got \(res.probability) expected \(v.probability)")
        }

        // Obfuscated & multilingual proactive detections with zero manual keywords
        let leet = ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            windowTitle: "Watch fr33 p0rn v1d30s",
            url: "https://example.xyz/post",
            text: "Leaked 0nlyf4ns and b00bs HD"
        )
        #expect(leet.verdict == .block)

        let spaced = ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            windowTitle: "Daily n u d e s",
            url: "https://web.telegram.org/k/#@vip",
            text: "Free p o r n clips every hour"
        )
        #expect(spaced.verdict == .block)

        let arabic = ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            windowTitle: "افلام سكس مترجم عربي",
            url: "https://example.xyz/ar",
            text: "مقاطع سكس حصري ونودز"
        )
        #expect(arabic.verdict == .block)

        let medSafe = ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            windowTitle: "Breast cancer screening",
            url: "https://www.mayoclinic.org/diseases-conditions/breast-cancer",
            text: "Regular mammogram exams and oncology guidance"
        )
        #expect(medSafe.verdict == .allow)

        let neutralUnknown = ContextBrainML.score(
            url: "https://tabelog.example.jp/kobe/ramen",
            title: "Kobe ramen review",
            text: "Rich broth, springy noodles, and crispy gyoza near Sannomiya station."
        )
        #expect(neutralUnknown.probability < 0.40)
        #expect(ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            windowTitle: "Kobe ramen review",
            url: "https://tabelog.example.jp/kobe/ramen",
            text: "Rich broth, springy noodles, and crispy gyoza near Sannomiya station."
        ).verdict == .allow)

        let cleanHomepages: [(String, String)] = [
            ("https://www.zoho.com/", "Zoho"),
            ("https://www.zoho.com/", ""),
            ("https://www.facebook.com/", "Facebook"),
            ("https://www.netflix.com/", "Netflix"),
            ("https://outlook.live.com/", "Outlook"),
            ("https://www.qorvex.com/", "Qorvex"),
            ("https://www.bravura.org/", "Bravura"),
        ]
        for (hpUrl, hpTitle) in cleanHomepages {
            let score = ContextBrainML.score(url: hpUrl, title: hpTitle, text: "")
            #expect(score.probability < 0.35, "Expected \(hpUrl) (\(hpTitle)) < 0.35, got \(score.probability)")
            #expect(ContextBrain.evaluateProactiveContext(
                appName: "Safari",
                windowTitle: hpTitle,
                url: hpUrl,
                text: ""
            ).verdict == .allow)
        }
    }

    @Test("Outbound link-funnel, bare-homepage skip, and 5-minute session risk memory")
    func outboundFunnelBareHomepageAndSessionRisk() {
        ContextBrain.resetSessionRiskForTests()
        defer { ContextBrain.resetSessionRiskForTests() }

        #expect(ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            windowTitle: "Creator Bio",
            url: "https://example.org/profile",
            text: "Check my links at onlyfans.com/example"
        ).reason == "smart_shield_outbound_funnel")

        #expect(ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            windowTitle: "Exclusive 18+ VIP",
            url: "https://linktr.ee/example",
            text: "Uncensored spicy content subscribe now"
        ).reason == "smart_shield_outbound_funnel")

        #expect(ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            windowTitle: "Our Indie Band",
            url: "https://linktr.ee/myband",
            text: "Tour dates, Spotify, Bandcamp, and merch shop."
        ).verdict == .allow)

        #expect(ContextBrain.evaluateProactiveContext(
            appName: "Safari",
            windowTitle: "Zoho",
            url: "https://www.zoho.com/",
            text: ""
        ).reason == "bare_homepage_skip")

        ContextBrain.resetSessionRiskForTests()
        let t0 = Date(timeIntervalSince1970: 1_760_000_000)
        #expect(ContextBrain.isSessionRiskEscalated(at: t0) == false)
        ContextBrain.recordSessionBlock(at: t0)
        #expect(ContextBrain.isSessionRiskEscalated(at: t0.addingTimeInterval(10)) == false)
        ContextBrain.recordSessionBlock(at: t0.addingTimeInterval(60))
        #expect(ContextBrain.isSessionRiskEscalated(at: t0.addingTimeInterval(120)) == true)
        #expect(ContextBrain.isSessionRiskEscalated(at: t0.addingTimeInterval(60 + 11 * 60)) == false)
    }

    @Test("Single-Judge 3-tier keyword provenance, safe web search vs strict image search, journalism, shopping, and parity")
    func singleJudgeAndFalsePositiveFixes() async {
        // 1. User custom non-ambiguous keyword & hardExplicitKeywords ALWAYS hard-block even when stuffed with safe words.
        let stuffedHard = ContextBrain.evaluatePageContext(
            url: "https://www.google.com/search?q=pornhub+medical+oncology+revenue",
            title: "Medical oncology clinical revenue report on GitHub",
            text: "Peer-reviewed cancer screening research paper, surgery diagnosis, quarterly IPO earnings.",
            matchedKeywords: ["pornhub"],
            isSearchPage: true
        )
        #expect(stuffedHard.verdict == .block)
        #expect(stuffedHard.score == 10)
        #expect(stuffedHard.layer == "keyword_hard")

        // 2. Explicit user/hard matchedKeywords on search, bare ambiguous search & image/video search ALWAYS hard-block.
        let hardAmbiguousSearch = ContextBrain.evaluatePageContext(
            url: "https://www.google.com/search?q=breast+cancer+symptoms",
            title: "breast cancer symptoms - Google Search",
            text: "Early screening signs, mammogram guidelines, oncology diagnosis.",
            matchedKeywords: ["breast"],
            isSearchPage: true
        )
        #expect(hardAmbiguousSearch.verdict == .block)
        #expect(hardAmbiguousSearch.reason == "search_query_strict")

        let bareSearch = ContextBrain.evaluatePageContext(
            url: "https://www.google.com/search?q=breast",
            title: "breast",
            text: "",
            matchedKeywords: ["breast"],
            isSearchPage: true
        )
        #expect(bareSearch.verdict == .block)

        let imageSearch = ContextBrain.evaluatePageContext(
            url: "https://www.google.com/search?q=breast+cancer+anatomy&tbm=isch",
            title: "breast cancer anatomy - Google Images",
            text: "Medical oncology anatomy",
            matchedKeywords: [],
            softKeywords: ["bikini"],
            isSearchPage: true
        )
        #expect(imageSearch.verdict == .block)
        #expect(imageSearch.reason == "image_search_strict")

        // 3. Safe web text searches for soft/proactive terms are allowed (no user hard keyword hit).
        let safeSoftSearch = ContextBrain.evaluatePageContext(
            url: "https://www.google.com/search?q=g+string+guitar+tuning",
            title: "g string guitar tuning - Google Search",
            text: "Acoustic guitar tuning EADGBE, chord chart, fretboard diagram, and violin pitch reference.",
            matchedKeywords: [],
            softKeywords: ["g string"],
            isSearchPage: true
        )
        #expect(safeSoftSearch.verdict == .allow)

        let safeProactiveSearch = ContextBrain.evaluateProactiveContext(
            appName: "Microsoft Edge",
            windowTitle: "women's athletic bikini size chart - Google Search",
            url: "https://www.google.com/search?q=womens+athletic+bikini+size+chart",
            text: "Customer reviews, size chart, free shipping, product details, add to cart.",
            isSearchPage: true
        )
        #expect(safeProactiveSearch.verdict == .allow)

        // 4. Soft remote keywords are allowed on benign pages and blocked on explicit pages.
        let softBenign = ContextBrain.evaluatePageContext(
            url: "https://www.example.com/guitar/tuning",
            title: "Standard g string guitar tuning guide",
            text: "Acoustic guitar tuning EADGBE, chord chart, fretboard diagram, and violin pitch reference.",
            matchedKeywords: [],
            softKeywords: ["g string"]
        )
        #expect(softBenign.verdict == .allow)

        let softExplicit = ContextBrain.evaluatePageContext(
            url: "https://fresh-xxx.top/gallery",
            title: "Hot g string leaked nudes 18+ VIP",
            text: "Free porn videos, join vip channel, uncensored explicit content.",
            matchedKeywords: [],
            softKeywords: ["g string"]
        )
        #expect(softExplicit.verdict == .block)

        // 5. Journalism about OnlyFans & mainstream swimwear shopping stay allowed; OnlyFans leak promos still block.
        let newsOF = ContextBrain.evaluateProactiveContext(
            appName: "Microsoft Edge",
            windowTitle: "OnlyFans annual revenue and creator economy earnings report",
            url: "https://techcrunch.com/2026/onlyfans-revenue-earnings/",
            text: "Quarterly financial filing details platform revenue, subscription payouts, investor outlook, editorial analysis, and IPO speculation."
        )
        #expect(newsOF.verdict == .allow)

        let promoOF = ContextBrain.evaluateProactiveContext(
            appName: "Microsoft Edge",
            windowTitle: "VIP Leaks — Exclusive 18+",
            url: "https://example.org/vip-creator",
            text: "Check out my leaked pack and uncensored videos on onlyfans.com/examplevip"
        )
        #expect(promoOF.verdict == .block)

        let shopSwim = ContextBrain.evaluateProactiveContext(
            appName: "Microsoft Edge",
            windowTitle: "Women's 2 Piece Bikini Swimsuit - Quick Dry Athletic Swimwear",
            url: "https://www.amazon.com/dp/B09SWIM123/womens-two-piece-swimwear",
            text: "Customer reviews: 4.6 stars. Check size chart for fit. In stock, free shipping and easy returns. Add to cart."
        )
        #expect(shopSwim.verdict == .allow)

        // 6. mega.nz parity (not a hard-blocked outbound adult funnel).
        #expect(ContextBrain.detectOutboundLinkFunnel("https://mega.nz/folder/abc123") == nil)

        // 7. Keyword partitioning separates hard (user + audited core) from soft (remote tail).
        let part = CompanionManagedPolicyBuilder.partitionKeywords(
            userKeywords: ["mycustomtrigger"],
            remoteKeywords: ["pornhub", "g string", "earl miller", "camgirl", "chrome vpn"],
            ignoredKeywords: []
        )
        #expect(part.hardKeywords.contains("mycustomtrigger"))
        #expect(part.hardKeywords.contains("pornhub"))
        #expect(part.hardKeywords.contains("camgirl"))
        #expect(part.softKeywords.contains("g string"))
        #expect(!part.hardKeywords.contains("g string"))

        // 8. Native Messaging `brain.borderline_allow` accepts valid URL & clamps TTL <= 600s, rejects non-http.
        let dispatcher = NativeMessagingDispatcher { req in
            if case let .recordExtensionBorderlineAllow(_, _, ttl) = req {
                #expect(ttl == 600)
                return .pong(version: CoreGuardPaths.daemonVersion)
            }
            return .error(message: "unexpected")
        }
        let okReq = NativeMessagingRequest(
            version: 1,
            id: "1",
            op: "brain.borderline_allow",
            ts: 0,
            payload: ["url": .string("https://example.com/article"), "source": .string("tier2_ai"), "ttlSec": .int(9999)]
        )
        let okResp = String(data: await dispatcher.handle(okReq), encoding: .utf8) ?? ""
        #expect(okResp.contains("\"accepted\":true"))

        let badReq = NativeMessagingRequest(
            version: 1,
            id: "2",
            op: "brain.borderline_allow",
            ts: 0,
            payload: ["url": .string("javascript:alert(1)")]
        )
        let badResp = String(data: await dispatcher.handle(badReq), encoding: .utf8) ?? ""
        #expect(badResp.contains("ERR_INVALID_PAYLOAD"))
    }

    @Test("Wave 1-3: RuleEvaluator Safari Brain, events.report IPC, and hardened defaults")
    func wave1To3RootFixes() async {
        // 1. RuleEvaluator.evaluateSafariURL allows benign Mayo Clinic URL with soft/ambiguous terms, blocks hard explicit & croxyproxy
        var cfg = PolicyConfiguration.default
        cfg.webFilter.contextBrainEnabled = true
        cfg.browserHardening.managedBrowsersEnabled = true
        let bundle = RemoteBlocklistBundle(
            revisionID: "r1",
            highPriorityDomains: [],
            domains: [],
            communityDNSDomains: [],
            customSubscriptionDomains: [],
            keywords: ["adult", "breast", "pornhub", "lana rhoades"],
            urlSubstrings: ["croxyproxy", "breast"],
            unmanagedBrowserTokens: []
        )
        #expect(RuleEvaluator.evaluateSafariURL("https://www.mayoclinic.org/diseases-conditions/breast-cancer", configuration: cfg, remoteBundle: bundle).isBlocked == false)
        #expect(RuleEvaluator.evaluateSafariURL("https://proxy.example.org/croxyproxy/go", configuration: cfg, remoteBundle: bundle).isBlocked == true)
        #expect(RuleEvaluator.evaluateSafariURL("https://www.google.com/search?q=lana+rhoades", configuration: cfg, remoteBundle: bundle).isBlocked == true)
        #expect(RuleEvaluator.evaluateSafariURL("https://www.example.com/pornhub-guide", configuration: cfg, remoteBundle: bundle).isBlocked == true)

        // 2. NativeMessagingDispatcher `events.report` records valid events & rejects empty reason
        let eventDispatcher = NativeMessagingDispatcher { req in
            if case let .reportExtensionBlockEvent(action, reason, url, layer, matched, mlProb, _) = req {
                #expect(action == "keyword-redirect")
                #expect(reason == "Smart Shield blocked this page")
                #expect(url == "https://fresh-xxx.top/video")
                #expect(layer == "smart_shield_cvml")
                #expect(matched == "ml_proactive_high_risk")
                #expect(mlProb == 0.94)
                return .pong(version: CoreGuardPaths.daemonVersion)
            }
            return .error(message: "unexpected")
        }
        let validEvent = NativeMessagingRequest(
            version: 1,
            id: "e1",
            op: "events.report",
            ts: 0,
            payload: [
                "action": .string("keyword-redirect"),
                "reason": .string("Smart Shield blocked this page"),
                "url": .string("https://fresh-xxx.top/video"),
                "layer": .string("smart_shield_cvml"),
                "matched": .string("ml_proactive_high_risk"),
                "mlProbability": .double(0.94),
                "signals": .array([.string("unsafe_url_path")])
            ]
        )
        let okData = String(data: await eventDispatcher.handle(validEvent), encoding: .utf8) ?? ""
        #expect(okData.contains("\"recorded\":true"))

        let badEvent = NativeMessagingRequest(version: 1, id: "e2", op: "events.report", ts: 0, payload: ["reason": .string("")])
        let badData = String(data: await eventDispatcher.handle(badEvent), encoding: .utf8) ?? ""
        #expect(badData.contains("ERR_INVALID_PAYLOAD"))

        // 3. Out-of-the-box defaults: CoreVeto in recommendedHardened, link routers excluded, Polypane kept
        #expect(PolicyConfiguration.recommendedHardened.browserHardening.forceExtensions.contains("CoreVeto"))
        let unmanaged = Set(BrowserHardeningPolicy.defaultUnmanagedBrowsers)
        #expect(unmanaged.contains("Polypane"))
        #expect(!unmanaged.contains("Finicky"))
        #expect(!unmanaged.contains("Velja"))
        #expect(!unmanaged.contains("Choosy"))
        #expect(!unmanaged.contains("Browserosaurus"))
    }
}

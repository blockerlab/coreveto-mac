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
}

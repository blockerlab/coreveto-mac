import Foundation
import Testing
@testable import CorePolicy

@Suite("Flee hosts, Cascade Block, sub-path allow sync, 24h refresh default & deep links")
struct FleeHostsAndSubpathSyncTests {
    @Test("CoreVeto Blocklist auto-refresh defaults to 24 hours (saved values are preserved)")
    func twentyFourHourDefault() throws {
        #expect(RemoteBlocklistsPolicy().autoSyncIntervalHours == 24)
        let decodedDefault = try JSONDecoder().decode(RemoteBlocklistsPolicy.self, from: Data("{}".utf8))
        #expect(decodedDefault.autoSyncIntervalHours == 24)
        let decodedSaved = try JSONDecoder().decode(
            RemoteBlocklistsPolicy.self,
            from: Data(#"{"autoSyncIntervalHours": 6}"#.utf8)
        )
        #expect(decodedSaved.autoSyncIntervalHours == 6)
    }

    @Test("fleeAdultDomains only contains adult + AI-NSFW feeds, never proxies or search engines")
    func fleeAdultDomainsAreStrict() throws {
        let policy = RemoteBlocklistsPolicy(enabled: true)
        let bundle = RemoteBlocklistBundle.build(
            policy: policy,
            entriesByFeed: [
                .adultDomains: ["adult-one.example", "adult-two.example"],
                .aiNSFWDomains: ["ai-nsfw.example"],
                .proxyDomains: ["proxy.example"],
                .searchEnginesHighPriorityDomains: ["search.example"],
            ]
        )
        #expect(bundle.fleeAdultDomains == ["adult-one.example", "adult-two.example", "ai-nsfw.example"])
        #expect(bundle.domains.contains("proxy.example"))
        #expect(!bundle.fleeAdultDomains.contains("proxy.example"))
        #expect(!bundle.fleeAdultDomains.contains("search.example"))

        // Backward compatible decode of an older bundle without the new field.
        let legacyJSON = """
        {"revisionID":"r","highPriorityDomains":[],"domains":[],"keywords":[],"urlSubstrings":[],"unmanagedBrowserTokens":[]}
        """
        let legacy = try JSONDecoder().decode(RemoteBlocklistBundle.self, from: Data(legacyJSON.utf8))
        #expect(legacy.fleeAdultDomains.isEmpty)
    }

    @Test("Companion policy emits allowedUrlPatterns for sub-path allows and fleeAdultDomains minus allowed hosts")
    func companionPolicyPayload() throws {
        var config = PolicyConfiguration()
        config.webFilter.allowlistExemptsKeywords = true
        config.webFilter.allowedWebPatterns = ["reddit.com/r/swift", "wikipedia.org"]
        config.webFilter.cascadeBlockedSites = ["user-cascade.example", "allowed-adult.example", "*"]
        config.dns.allowedDomains = ["allowed-adult.example"]

        let bundle = RemoteBlocklistBundle(
            revisionID: "rev",
            highPriorityDomains: [],
            domains: [],
            keywords: [],
            urlSubstrings: [],
            unmanagedBrowserTokens: [],
            fleeAdultDomains: ["adult-one.example", "allowed-adult.example"]
        )
        let payload = CompanionManagedPolicyBuilder.build(for: config, remoteBundle: bundle)
        let allowedPatterns = payload["allowedUrlPatterns"] as? [String] ?? []
        let allowedDomains = payload["allowedDomains"] as? [String] ?? []
        let cascade = payload["cascadeBlockedSites"] as? [String] ?? []
        let flee = payload["fleeAdultDomains"] as? [String] ?? []

        #expect(allowedPatterns == ["reddit.com/r/swift"])
        #expect(allowedDomains.contains("wikipedia.org"))
        #expect(!allowedDomains.contains("reddit.com"))
        #expect(cascade == ["user-cascade.example"])
        #expect(flee == ["user-cascade.example", "adult-one.example"])
    }

    @Test("Cascade Block tightening is immediate, downgrade requires cooldown, removeBlockedDomains clears both, and * is excluded")
    func cascadeCooldownSemantics() throws {
        var engine = PolicyEngine()
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        _ = try engine.submit(.setStandardDelay(600), at: t0)

        // Adding "*" to cascade is a no-op (standalone "*" stays direct-only)
        let wildcardRes = try engine.submit(.addCascadeBlockedSites(["*"]), at: t0)
        #expect(wildcardRes == .noOp)
        #expect(engine.configuration.webFilter.cascadeBlockedSites.isEmpty)

        // Direct -> Cascade upgrade is immediate tightening and populates both sets
        _ = try engine.submit(.addBlockedDomains(["direct.example"]), at: t0)
        #expect(engine.configuration.webFilter.blockedDomains.contains("direct.example"))
        #expect(!engine.configuration.webFilter.cascadeBlockedSites.contains("direct.example"))
        _ = try engine.submit(.addCascadeBlockedSites(["direct.example", "new-cascade.example"]), at: t0)
        #expect(engine.configuration.webFilter.cascadeBlockedSites == Set(["direct.example", "new-cascade.example"]))
        #expect(engine.configuration.webFilter.effectiveBlockedDomains.contains("new-cascade.example"))

        // Downgrading Cascade -> Direct requires Standard cooldown and keeps direct blocking intact
        let downgrade = try engine.submit(.removeCascadeBlockedSites(["direct.example"]), at: t0)
        guard case let .queuedPending(pending) = downgrade else {
            Issue.record("Expected Cascade downgrade to queue behind cooldown")
            return
        }
        #expect(engine.configuration.webFilter.cascadeBlockedSites.contains("direct.example"))
        _ = try engine.confirmPendingChange(id: pending.id, at: t0.addingTimeInterval(601))
        #expect(!engine.configuration.webFilter.cascadeBlockedSites.contains("direct.example"))
        #expect(engine.configuration.webFilter.blockedDomains.contains("direct.example"))

        // Removing a blocked domain clears both blockedDomains and cascadeBlockedSites after cooldown
        let fullRemove = try engine.submit(.removeBlockedDomains(["new-cascade.example"]), at: t0.addingTimeInterval(602))
        guard case let .queuedPending(removePending) = fullRemove else {
            Issue.record("Expected removeBlockedDomains to queue behind cooldown")
            return
        }
        _ = try engine.confirmPendingChange(id: removePending.id, at: t0.addingTimeInterval(1203))
        #expect(!engine.configuration.webFilter.blockedDomains.contains("new-cascade.example"))
        #expect(!engine.configuration.webFilter.cascadeBlockedSites.contains("new-cascade.example"))
    }

    @Test("Deep links parse keyword and section requests and reject invalid input")
    func keywordAndSubpathDeepLinks() throws {
        let allowKeyword = try #require(URL(string: "coreveto://request-allow?kind=keyword&keyword=Assignment"))
        let parsedAllowKeyword = ExtensionDeepLinkParser.parse(allowKeyword)
        #expect(parsedAllowKeyword == .requestAllowKeyword(keyword: "assignment"))
        #expect(parsedAllowKeyword?.isLooseningRequest == true)

        let blockKeyword = try #require(URL(string: "coreveto://add-rule?kind=keyword&keyword=poker%20night"))
        let parsedBlockKeyword = ExtensionDeepLinkParser.parse(blockKeyword)
        #expect(parsedBlockKeyword == .blockKeyword(keyword: "poker night"))
        #expect(parsedBlockKeyword?.isLooseningRequest == false)
        #expect(parsedBlockKeyword?.rawRulePreview.contains("poker") == false)

        let allowSection = try #require(
            URL(string: "coreveto://request-allow?kind=subpath&pattern=www.reddit.com%2Fr%2Fswift%2F*")
        )
        #expect(ExtensionDeepLinkParser.parse(allowSection) == .requestAllowSubpath(pattern: "reddit.com/r/swift"))

        let blockSection = try #require(URL(string: "coreveto://add-rule?kind=subpath&pattern=example.org%2Fnsfw"))
        #expect(ExtensionDeepLinkParser.parse(blockSection) == .blockSubpath(pattern: "example.org/nsfw"))

        let cascadeSite = try #require(URL(string: "coreveto://add-rule?kind=block-site&host=www.example.org&cascade=1"))
        #expect(ExtensionDeepLinkParser.parse(cascadeSite) == .cascadeBlockSite(host: "example.org"))
        #expect(ExtensionDeepLinkParser.parse(cascadeSite)?.isLooseningRequest == false)

        for bad in [
            "coreveto://request-allow?kind=keyword&keyword=a",
            "coreveto://request-allow?kind=keyword",
            "coreveto://request-allow?kind=subpath&pattern=reddit.com",
            "coreveto://request-allow?kind=subpath&pattern=reddit.com%2F%7Bx%7D",
            "coreveto://add-rule?kind=subpath&pattern=%2F%2Fnope",
        ] {
            let url = try #require(URL(string: bad))
            #expect(ExtensionDeepLinkParser.parse(url) == nil, "should reject \(bad)")
        }
    }
}

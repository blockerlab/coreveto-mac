import Foundation
import Testing
@testable import CorePolicy

@Suite("Phase 1 UX Overhaul — ServiceCatalog, Keyword-Scan Allowlist, Cosmetic Filters, AMO & Community DNS")
struct Phase1UXAndCatalogTests {
    private let baseTime = Date(timeIntervalSince1970: 1_700_000_000)

    // MARK: - Per-Service Catalog & Asymmetric Cooldown

    @Test("ServiceCatalog covers all 10 categories with unique IDs and search")
    func serviceCatalogCoverage() {
        let ids = ServiceCatalog.allServices.map(\.id)
        #expect(Set(ids).count == ids.count)
        for category in ServiceCategory.allCases {
            #expect(!ServiceCatalog.services(in: category).isEmpty)
        }
        #expect(ServiceCatalog.search("reddit").contains { $0.id == "reddit" })
        let social = ServiceCatalog.services(in: .socialMedia)
        #expect(social.contains { $0.id == "instagram" })
        #expect(social.contains { $0.id == "tiktok" })
    }

    @Test("Blocking a service is immediate; unblocking waits out Standard Delay")
    func serviceBlockAsymmetricCooldown() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: .default, cooldown: cooldown)

        guard case .appliedImmediately = try engine.submit(.setServiceBlock(serviceID: "instagram", scope: .appAndWeb), at: baseTime) else {
            Issue.record("Expected immediate apply when blocking a service")
            return
        }
        #expect(engine.configuration.webFilter.effectiveBlockedDomains.contains("instagram.com"))
        #expect(engine.configuration.webFilter.mixedServiceBlockedAppTokens.contains("Instagram"))

        guard case let .queuedPending(unblock) = try engine.submit(.setServiceBlock(serviceID: "instagram", scope: nil), at: baseTime) else {
            Issue.record("Expected queued cooldown when unblocking a service")
            return
        }
        #expect(unblock.tier == .standard)
        #expect(engine.configuration.webFilter.effectiveBlockedDomains.contains("instagram.com"))

        _ = try engine.confirmPendingChange(id: unblock.id, at: baseTime.addingTimeInterval(601))
        #expect(!engine.configuration.webFilter.effectiveBlockedDomains.contains("instagram.com"))
    }

    @Test("Category Select All is immediate; Clear All waits out Standard Delay")
    func serviceCategorySelectAllAndClearAll() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: .default, cooldown: cooldown)

        guard case .appliedImmediately = try engine.submit(.setServiceCategory(category: .gambling, enabled: true), at: baseTime) else {
            Issue.record("Expected immediate apply when enabling category")
            return
        }
        #expect(
            engine.configuration.webFilter.activeServiceCount(in: .gambling)
                == ServiceCatalog.services(in: .gambling).count
        )

        guard case let .queuedPending(clear) = try engine.submit(.setServiceCategory(category: .gambling, enabled: false), at: baseTime) else {
            Issue.record("Expected cooldown when clearing category")
            return
        }
        #expect(clear.tier == .standard)

        _ = try engine.confirmPendingChange(id: clear.id, at: baseTime.addingTimeInterval(601))
        #expect(engine.configuration.webFilter.activeServiceCount(in: .gambling) == 0)
    }

    @Test("Loosening a single service from a legacy pack expands siblings cleanly")
    func legacyPackExpansionOnSingleUnblock() throws {
        var config = PolicyConfiguration.default
        config.webFilter.enabledCategoryPacks = [.socialMedia]
        let cooldown = try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: config, cooldown: cooldown)

        guard case let .queuedPending(unblock) = try engine.submit(.setServiceBlock(serviceID: "instagram", scope: nil), at: baseTime) else {
            Issue.record("Expected queued cooldown when unblocking service covered by legacy pack")
            return
        }

        _ = try engine.confirmPendingChange(id: unblock.id, at: baseTime.addingTimeInterval(301))
        #expect(!engine.configuration.webFilter.enabledCategoryPacks.contains(.socialMedia))
        #expect(!engine.configuration.webFilter.effectiveBlockedDomains.contains("instagram.com"))
        #expect(engine.configuration.webFilter.effectiveBlockedDomains.contains("tiktok.com"))
        #expect(engine.configuration.webFilter.effectiveBlockedDomains.contains("facebook.com"))
    }

    @Test("Legacy WebFilterPolicy JSON decodes cleanly with empty defaults")
    func webFilterLegacyDecode() throws {
        let legacyJSON = """
        {
          "blockedDomains": ["example.com"],
          "blockedKeywords": ["badword"],
          "safeSearchEnforced": true,
          "hostsProtectionEnabled": true,
          "enabledCategoryPacks": ["socialMedia"],
          "keywordScope": "browsersOnly"
        }
        """.data(using: .utf8)!

        let decoded = try CoreGuardCodec.makeDecoder().decode(WebFilterPolicy.self, from: legacyJSON)
        #expect(decoded.serviceBlocks.isEmpty)
        #expect(decoded.keywordScannedAllowedPatterns.isEmpty)
        #expect(decoded.blockedDomains == ["example.com"])
        #expect(decoded.enabledCategoryPacks == [.socialMedia])
    }

    // MARK: - Per-Site Keyword Filtering on Allowed Pages

    @Test("Allowed subpage supports per-site Keep Keyword Scan toggle with cooldown")
    func perSiteKeywordScanOnAllowedPages() throws {
        var config = PolicyConfiguration.default
        config.webFilter.allowlistExemptsKeywords = true
        config.webFilter.blockedKeywords = ["spoiler"]
        config.webFilter.allowedWebPatterns = ["reddit.com/r/swift"]
        config.webFilter.blockedDomains = ["reddit.com"]
        let cooldown = try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: config, cooldown: cooldown)

        // Default: allowed subpage skips keyword scanning.
        #expect(!RuleEvaluator.evaluateURL("https://reddit.com/r/swift/spoiler", configuration: engine.configuration).isBlocked)

        // Enable keyword scanning on allowed pattern: immediate tightening.
        guard case .appliedImmediately = try engine.submit(
            .setAllowedPatternKeywordScan(pattern: "reddit.com/r/swift", scanKeywords: true),
            at: baseTime
        ) else {
            Issue.record("Expected immediate apply when enabling keyword scan on allowed page")
            return
        }
        #expect(RuleEvaluator.evaluateURL("https://reddit.com/r/swift/spoiler", configuration: engine.configuration).isBlocked)
        #expect(!RuleEvaluator.evaluateURL("https://reddit.com/r/swift/hello", configuration: engine.configuration).isBlocked)

        // Disabling keyword scanning queues behind cooldown while blocked keywords exist.
        guard case let .queuedPending(skip) = try engine.submit(
            .setAllowedPatternKeywordScan(pattern: "reddit.com/r/swift", scanKeywords: false),
            at: baseTime
        ) else {
            Issue.record("Expected queued cooldown when skipping keyword scan on allowed page")
            return
        }
        #expect(skip.tier == .standard)

        // Removing the allowed pattern cleans up keywordScannedAllowedPatterns too.
        guard case .appliedImmediately = try engine.submit(.removeAllowedWebPatterns(["reddit.com/r/swift"]), at: baseTime) else {
            Issue.record("Expected immediate removal of allowed pattern")
            return
        }
        #expect(engine.configuration.webFilter.keywordScannedAllowedPatterns.isEmpty)
    }

    // MARK: - uBlock Origin Cosmetic Filter Parser

    @Test("BrowserMediaRule.parseCosmeticFilters parses single, multi-host, global rules and ignores comments")
    func cosmeticFilterParser() {
        let raw = """
        ! Comment line
        # Another comment
        example.com#@#.ignored-exception
        youtube.com###related
        youtube.com##ytd-reel-shelf-renderer
        x.com,twitter.com##[data-testid="trend"]
        ##.cookie-banner
        """
        let rules = BrowserMediaRule.parseCosmeticFilters(raw)
        #expect(rules.count == 4)

        let yt = rules.first { $0.hostPattern == "youtube.com" }
        #expect(yt?.action == .blotSelectors)
        #expect(yt?.cssSelectors == ["#related", "ytd-reel-shelf-renderer"])

        let xRule = rules.first { $0.hostPattern == "x.com" }
        let twitterRule = rules.first { $0.hostPattern == "twitter.com" }
        #expect(xRule?.cssSelectors == ["[data-testid=\"trend\"]"])
        #expect(twitterRule?.cssSelectors == ["[data-testid=\"trend\"]"])

        let global = rules.first { $0.hostPattern == "*" }
        #expect(global?.cssSelectors == [".cookie-banner"])
    }

    // MARK: - Firefox AMO URL Parsing

    @Test("BrowserExtensionParser maps known AMO URLs to presets and custom AMO URLs to latest.xpi")
    func firefoxAMOURLParsing() {
        let known = BrowserExtensionParser.parse("https://addons.mozilla.org/en-US/firefox/addon/ublock-origin/")
        #expect(known?.store == .builtInPreset)
        #expect(known?.normalizedRule == "uBlock Origin")

        let custom = BrowserExtensionParser.parse("https://addons.mozilla.org/en-US/firefox/addon/privacy-badger17/")
        #expect(custom?.store == .firefoxAddons)
        #expect(custom?.normalizedRule == "firefox-amo:privacy-badger17")
        #expect(
            custom?.updateURL
                == "https://addons.mozilla.org/firefox/downloads/latest/privacy-badger17/latest.xpi"
        )

        let reparsed = BrowserExtensionParser.parse("firefox-amo:privacy-badger17")
        #expect(reparsed?.store == .firefoxAddons)
        #expect(reparsed?.updateURL == custom?.updateURL)
    }

    // MARK: - Opt-In Runtime Community DNS Blocklists

    @Test("Community DNS feeds default OFF, stay isolated from remoteBundle.domains, and enforce in DNSFilterEngine")
    func communityDNSFeedsIsolationAndCooldown() throws {
        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.browserHardening.managedBrowsersEnabled = true
        #expect(config.remoteLists.enabledCommunityFeeds.isEmpty)

        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: config, cooldown: cooldown)

        guard case .appliedImmediately = try engine.submit(.setCommunityBlocklistFeed(.hageziMultiPro, enabled: true), at: baseTime) else {
            Issue.record("Expected immediate apply when enabling community DNS feed")
            return
        }
        #expect(engine.configuration.remoteLists.enabledCommunityFeeds.contains(.hageziMultiPro))
        #expect(engine.configuration.remoteLists.hasActiveRestrictions)
        #expect(!engine.configuration.remoteLists.enabled)

        let bundle = RemoteBlocklistBundle.build(
            policy: engine.configuration.remoteLists,
            entriesByFeed: [
                .hageziMultiPro: ["tracker.example.net", "ads.example.org"],
                .adultDomains: ["should-not-appear.example"],
            ]
        )
        #expect(bundle.domains.isEmpty)
        #expect(bundle.communityDNSDomains == ["ads.example.org", "tracker.example.net"])

        let dnsEngine = DNSFilterEngine(configuration: engine.configuration, remoteBundle: bundle)
        #expect(dnsEngine.evaluate(qname: "tracker.example.net", qtype: 1).kind == .blockSinkhole)
        #expect(dnsEngine.evaluate(qname: "should-not-appear.example", qtype: 1).kind == .forwardUpstream)

        let eval = RuleEvaluator.evaluateURL(
            "https://tracker.example.net/script.js",
            configuration: engine.configuration,
            remoteBundle: bundle
        )
        #expect(eval.isBlocked)
        #expect(eval.summary.contains("Community DNS List"))

        guard case let .queuedPending(disable) = try engine.submit(.setCommunityBlocklistFeed(.hageziMultiPro, enabled: false), at: baseTime) else {
            Issue.record("Expected queued cooldown when disabling community DNS feed")
            return
        }
        #expect(disable.tier == .standard)
    }

    @Test("blockAlternativeMirrors blocks mirrors only for blocked services and respects cooldown")
    func alternativeMirrorsShieldingAndCooldown() throws {
        var config = PolicyConfiguration.default
        config.webFilter.serviceBlocks["youtube"] = .webOnly
        #expect(!config.webFilter.blockAlternativeMirrors)
        #expect(!config.webFilter.effectiveBlockedDomains.contains("yewtu.be"))

        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: config, cooldown: cooldown)

        guard case .appliedImmediately = try engine.submit(.setBlockAlternativeMirrors(true), at: baseTime) else {
            Issue.record("Expected immediate apply when enabling mirror shielding")
            return
        }
        #expect(engine.configuration.webFilter.effectiveBlockedDomains.contains("yewtu.be"))
        #expect(engine.configuration.webFilter.effectiveBlockedDomains.contains("piped.video"))
        #expect(!engine.configuration.webFilter.effectiveBlockedDomains.contains("nitter.net"))

        guard case let .queuedPending(disable) = try engine.submit(.setBlockAlternativeMirrors(false), at: baseTime) else {
            Issue.record("Expected cooldown when disabling mirror shielding")
            return
        }
        #expect(disable.tier == .standard)
    }

    @Test("CoreGuardPaths.daemonVersion stays in lockstep with Packaging/CoreGuardApp-Info.plist")
    func daemonVersionMatchesInfoPlist() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let plistURL = repoRoot.appendingPathComponent("Packaging/CoreGuardApp-Info.plist")
        let data = try Data(contentsOf: plistURL)
        let dict = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        let plistVersion = dict?["CFBundleShortVersionString"] as? String
        #expect(plistVersion == CoreGuardPaths.daemonVersion)
    }

    @Test("KeywordBlockingScope decodes legacy modes cleanly and enforces per-app Apple, extra-scanned & binary cooldowns")
    func keywordScopeMigrationAndAppRuleCooldowns() throws {
        let decodeScope = { (raw: String) throws -> KeywordBlockingScope in
            try CoreGuardCodec.makeDecoder().decode(KeywordBlockingScope.self, from: Data("\"\(raw)\"".utf8))
        }
        #expect(try decodeScope("browsersOnly") == .browsersAndWebApps)
        #expect(try decodeScope("browsersOnlyURLs") == .browsersAndWebApps)
        #expect(try decodeScope("browsersAndApps") == .browsersAndWebApps)
        #expect(try decodeScope("browsersAndWindowContent") == .allApps)

        let cooldown = try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 14_400)
        var config = PolicyConfiguration.default
        config.webFilter.keywordScope = .browsersAndWebApps
        config.webFilter.blockedKeywords = ["distraction"]
        var engine = PolicyEngine(configuration: config, cooldown: cooldown)

        // Adding extra scanned app is immediate; removing it queues cooldown
        guard case .appliedImmediately = try engine.submit(.addExtraScannedApps(["com.example.reader"]), at: baseTime) else {
            Issue.record("Expected adding extra scanned app to apply immediately")
            return
        }
        guard case let .queuedPending(remExtra) = try engine.submit(.removeExtraScannedApps(["com.example.reader"]), at: baseTime) else {
            Issue.record("Expected removing extra scanned app to queue cooldown")
            return
        }
        #expect(remExtra.tier == .standard)

        // Unchecking a Verified Apple App (excluded: true) applies immediately; re-checking (excluded: false) queues cooldown
        guard case .appliedImmediately = try engine.submit(.setAutoTrustedAppleAppExcluded(bundleID: "com.apple.Notes", excluded: true), at: baseTime) else {
            Issue.record("Expected unchecking Verified Apple App to tighten immediately")
            return
        }
        #expect(!engine.configuration.webFilter.isEffectivelyAutoTrustedAppleApp("com.apple.Notes"))
        guard case let .queuedPending(reExempt) = try engine.submit(.setAutoTrustedAppleAppExcluded(bundleID: "com.apple.Notes", excluded: false), at: baseTime) else {
            Issue.record("Expected re-exempting Verified Apple App to queue cooldown even in Mode 1")
            return
        }
        #expect(reExempt.tier == .standard)

        // Adding exempt apps in Mode 1 now properly queues cooldown too
        guard case let .queuedPending(trustApp) = try engine.submit(.addTrustedScannerApps(["md.obsidian"]), at: baseTime) else {
            Issue.record("Expected exempting app in Mode 1 to queue cooldown")
            return
        }
        #expect(trustApp.tier == .standard)

        // Unsafe unsigned /tmp binary exemption is rejected as noOp
        let unsafeRule = WebFilterPolicy.TrustedScannerBinaryRule(canonicalPath: "/tmp/helper-bin", displayName: "helper-bin")
        #expect(unsafeRule.isUnsafeUnsignedTempPath == true)
        guard case .noOp = try engine.submit(.addTrustedScannerBinaries([unsafeRule]), at: baseTime) else {
            Issue.record("Expected unsigned /tmp binary rule to be rejected")
            return
        }

        // Valid signed binary rule queues cooldown
        let signedRule = WebFilterPolicy.TrustedScannerBinaryRule(
            canonicalPath: "/opt/tools/mytool",
            displayName: "mytool",
            signingIdentifier: "com.example.mytool",
            cdHash: "abcdef0123456789"
        )
        guard case let .queuedPending(binChange) = try engine.submit(.addTrustedScannerBinaries([signedRule]), at: baseTime) else {
            Issue.record("Expected valid binary rule to queue cooldown")
            return
        }
        #expect(binChange.tier == .standard)
    }

    @Test("BlockedEventRecord exposes human-readable blockerSourceLabel, isActualKeywordEvent, and decodes legacy JSON")
    func blockedEventRecordBlockerSourceLabels() throws {
        let now = Date(timeIntervalSince1970: 1_760_400_000)
        let hardKW = BlockedEventRecord(timestamp: now, kind: .keywordMatch, target: "badword", reason: "Closed 'Chrome'", blockerLayer: "keyword_hard")
        let smart = BlockedEventRecord(timestamp: now, kind: .keywordMatch, target: "Smart Shield (explicit content)", reason: "Context 88%", blockerLayer: "smart_shield_cvml", mlProbability: 0.88)
        let visual = BlockedEventRecord(timestamp: now, kind: .keywordMatch, target: "reddit.com", reason: "Blurred", blockerLayer: "visual_blur")
        let safariURL = BlockedEventRecord(timestamp: now, kind: .keywordMatch, target: "https://blocked.example/path", reason: "Safari: blocked", blockerLayer: "safari_url_guard")

        #expect(hardKW.blockerSourceLabel == "Hard Keyword")
        #expect(hardKW.isActualKeywordEvent == true)
        #expect(smart.blockerSourceLabel == "Smart Shield (Context)")
        #expect(smart.isActualKeywordEvent == false)
        #expect(visual.blockerSourceLabel == "Visual Blur")
        #expect(visual.isActualKeywordEvent == false)
        #expect(safariURL.blockerSourceLabel == "Site / URL Filter")
        #expect(safariURL.isActualKeywordEvent == false)

        // Legacy JSON missing blockerLayer / mlProbability decodes cleanly
        let legacyJSON = """
        {"id":"00000000-0000-0000-0000-000000000001","timestamp":"2025-10-14T02:40:00Z","kind":"keywordMatch","target":"https://example.org","reason":"Safari (PID 12): domain blocked"}
        """.data(using: .utf8)!
        let decoded = try CoreGuardCodec.makeDecoder().decode(BlockedEventRecord.self, from: legacyJSON)
        #expect(decoded.blockerLayer == nil)
        #expect(decoded.blockerSourceLabel == "Site / URL Filter")
        #expect(decoded.isActualKeywordEvent == false)
    }
}

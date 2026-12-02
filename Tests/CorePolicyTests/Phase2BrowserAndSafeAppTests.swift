import CorePolicy
import Foundation
import Testing

@Suite("Phase 2: Browser Extensions, Single-Browser Mode & Safe-App Policy")
struct Phase2BrowserAndSafeAppTests {
    @Test("BrowserExtensionParser parses Chrome Web Store URLs, Edge Add-ons URLs, Firefox IDs, and built-in presets")
    func browserExtensionParsing() {
        let sampleChromeID = "cjpalhdlnbpafiamejdnhcphjbkeiagm"
        let sampleEdgeID = "odfafepnkmbhccpbejgmiehpchacaeak"

        let newChromeURL = "https://chromewebstore.google.com/detail/sample-content-blocker/\(sampleChromeID)?hl=en"
        let parsedNewChrome = BrowserExtensionParser.parse(newChromeURL)
        #expect(parsedNewChrome?.store == .chromeWebStore)
        #expect(parsedNewChrome?.extensionID == sampleChromeID)
        #expect(parsedNewChrome?.updateURL == BrowserExtensionParser.chromeUpdateURL)
        #expect(parsedNewChrome?.normalizedRule == "\(sampleChromeID);\(BrowserExtensionParser.chromeUpdateURL)")
        #expect(parsedNewChrome?.friendlyName == "Sample Content Blocker")

        let legacyChromeURL = "https://chrome.google.com/webstore/detail/privacy-shield/\(sampleChromeID)"
        let parsedLegacy = BrowserExtensionParser.parse(legacyChromeURL)
        #expect(parsedLegacy?.store == .chromeWebStore)
        #expect(parsedLegacy?.normalizedRule == "\(sampleChromeID);\(BrowserExtensionParser.chromeUpdateURL)")

        let edgeURL = "https://microsoftedge.microsoft.com/addons/detail/edge-shield/\(sampleEdgeID)"
        let parsedEdge = BrowserExtensionParser.parse(edgeURL)
        #expect(parsedEdge?.store == .edgeAddons)
        #expect(parsedEdge?.extensionID == sampleEdgeID)
        #expect(parsedEdge?.updateURL == BrowserExtensionParser.edgeUpdateURL)
        #expect(parsedEdge?.normalizedRule == "\(sampleEdgeID);\(BrowserExtensionParser.edgeUpdateURL)")
        #expect(parsedEdge?.friendlyName == "Edge Shield")

        let bareID = BrowserExtensionParser.parse(sampleChromeID.uppercased())
        #expect(bareID?.store == .custom)
        #expect(bareID?.extensionID == sampleChromeID)
        #expect(bareID?.updateURL == nil)
        #expect(bareID?.normalizedRule == sampleChromeID)

        let gecko = BrowserExtensionParser.parse("uBlock0@raymondhill.net")
        #expect(gecko?.store == .firefoxAddons)
        #expect(gecko?.extensionID == "uBlock0@raymondhill.net")

        let preset = BrowserExtensionParser.parse("ublock origin lite")
        #expect(preset?.store == .builtInPreset)
        #expect(preset?.normalizedRule == "uBlock Origin Lite")

        #expect(BrowserExtensionParser.parse("   ") == nil)
    }

    @Test("Backward-compatible decoding preserves defaults when Phase 2 keys are absent")
    func legacyCodableDecodingDefaults() throws {
        var config = PolicyConfiguration.default
        config.browserHardening.allowedManagedBrowsers = [.edge]
        config.browserHardening.blockUnapprovedExtensions = true
        config.webFilter.autoTrustSafeAppleApps = false

        let encodedData = try JSONEncoder().encode(config)
        var json = try #require(JSONSerialization.jsonObject(with: encodedData) as? [String: Any])

        if var browserDict = json["browserHardening"] as? [String: Any] {
            browserDict.removeValue(forKey: "allowedManagedBrowsers")
            browserDict.removeValue(forKey: "blockUnapprovedExtensions")
            json["browserHardening"] = browserDict
        }
        if var webDict = json["webFilter"] as? [String: Any] {
            webDict.removeValue(forKey: "autoTrustSafeAppleApps")
            json["webFilter"] = webDict
        }

        let legacyData = try JSONSerialization.data(withJSONObject: json)
        let decoded = try JSONDecoder().decode(PolicyConfiguration.self, from: legacyData)

        #expect(decoded.browserHardening.allowedManagedBrowsers == Set(ManagedBrowserKind.allCases))
        #expect(decoded.browserHardening.blockUnapprovedExtensions == false)
        #expect(decoded.webFilter.autoTrustSafeAppleApps == true)
    }

    @Test("PolicyEngine enforces critical cooldown on widening browsers/extensions and standard cooldown on safe-app re-trust")
    func asymmetricCooldownsForPhase2Controls() throws {
        let start = Date(timeIntervalSince1970: 1_700_000_000)
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 60, criticalMinimumDelay: 300),
            passcodeDigest: nil
        )

        // Tighten to Single-Browser Mode (Edge only) and block unapproved extensions immediately.
        let r1 = try engine.submit(.setAllowedManagedBrowsers([.edge]), at: start)
        guard case .appliedImmediately = r1 else {
            Issue.record("Expected tightening allowedManagedBrowsers to apply immediately")
            return
        }
        #expect(engine.configuration.browserHardening.allowedManagedBrowsers == [.edge])
        #expect(engine.configuration.browserHardening.hasActiveRestrictions == true)

        let r2 = try engine.submit(.setBlockUnapprovedExtensions(true), at: start)
        guard case .appliedImmediately = r2 else {
            Issue.record("Expected enabling blockUnapprovedExtensions to apply immediately")
            return
        }

        // Re-adding Chrome or switching away from Edge-only while restricted must queue Critical Cooldown.
        let r3 = try engine.submit(.setAllowedManagedBrowsers([.edge, .chrome]), at: start)
        guard case let .queuedPending(changeChrome) = r3 else {
            Issue.record("Expected re-adding Chrome to queue Critical Cooldown")
            return
        }
        #expect(changeChrome.tier == .critical)
        #expect(changeChrome.readyAt == start.addingTimeInterval(300))

        // Disabling blockUnapprovedExtensions queues Critical Cooldown.
        let r4 = try engine.submit(.setBlockUnapprovedExtensions(false), at: start)
        guard case let .queuedPending(changeExt) = r4 else {
            Issue.record("Expected disabling blockUnapprovedExtensions to queue Critical Cooldown")
            return
        }
        #expect(changeExt.tier == .critical)

        // With active window keyword scanning + blocked keywords: turning OFF auto-trust is immediate;
        // turning ON auto-trust queues Standard Delay.
        _ = try engine.submit(.setKeywordScope(.browsersAndWindowContent), at: start)
        _ = try engine.submit(.addBlockedKeywords(["distraction"]), at: start)

        let r5 = try engine.submit(.setAutoTrustSafeAppleApps(false), at: start)
        guard case .appliedImmediately = r5 else {
            Issue.record("Expected disabling autoTrustSafeAppleApps to apply immediately")
            return
        }
        let r6 = try engine.submit(.setAutoTrustSafeAppleApps(true), at: start)
        guard case let .queuedPending(changeSafe) = r6 else {
            Issue.record("Expected re-enabling autoTrustSafeAppleApps to queue Standard Delay")
            return
        }
        #expect(changeSafe.tier == .standard)
        #expect(changeSafe.readyAt == start.addingTimeInterval(60))

        // importBackup replays allowedManagedBrowsers, blockUnapprovedExtensions, and autoTrustSafeAppleApps cleanly.
        var backupConfig = PolicyConfiguration.default
        backupConfig.browserHardening.allowedManagedBrowsers = [.edge]
        backupConfig.browserHardening.blockUnapprovedExtensions = true
        backupConfig.webFilter.autoTrustSafeAppleApps = false

        let backupCooldown = try CooldownSettings(standardDelay: 60, criticalMinimumDelay: 300)
        var freshEngine = PolicyEngine(configuration: .default, cooldown: backupCooldown, passcodeDigest: nil)
        let backup = CoreGuardBackupPayload(configuration: backupConfig, cooldown: backupCooldown)
        _ = freshEngine.importBackup(backup, at: start)
        #expect(freshEngine.configuration.browserHardening.allowedManagedBrowsers == [.edge])
        #expect(freshEngine.configuration.browserHardening.blockUnapprovedExtensions == true)
        #expect(freshEngine.configuration.webFilter.autoTrustSafeAppleApps == false)
    }

    @Test("Expanded auto-trusted Apple app catalog covers offline utilities and PolicyEngine blocks exempting browsers")
    func expandedSafeAppleAppsAndBrowserExemptionGuard() throws {
        let safeIDs = WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers
        #expect(safeIDs.contains("com.apple.notes"))
        #expect(safeIDs.contains("com.apple.freeform"))
        #expect(safeIDs.contains("com.apple.ibooksx"))
        #expect(safeIDs.contains("com.apple.photos"))
        #expect(safeIDs.contains("com.apple.journal"))
        #expect(safeIDs.contains("com.apple.passwords"))
        #expect(safeIDs.contains("com.apple.garageband10"))

        // Browsers, Mail, Messages, Store, and Terminal must never be auto-trusted.
        #expect(!safeIDs.contains("com.apple.safari"))
        #expect(!safeIDs.contains("com.apple.mail"))
        #expect(!safeIDs.contains("com.apple.mobilesms"))
        #expect(!safeIDs.contains("com.apple.appstore"))
        #expect(!safeIDs.contains("com.apple.terminal"))

        let now = Date(timeIntervalSince1970: 1_760_200_000)
        var engine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings(), passcodeDigest: nil)
        let outcome = try engine.submit(
            .addTrustedScannerApps(["com.apple.Safari", "com.microsoft.edgemac", "md.obsidian"]),
            at: now
        )
        guard case .appliedImmediately = outcome else {
            Issue.record("Expected trusting non-browser offline app when scanner inactive to apply immediately")
            return
        }
        #expect(engine.configuration.webFilter.trustedScannerAppBundleIdentifiers == ["md.obsidian"])

        // Pure browser exemption list produces noOp
        let browserOnly = try engine.submit(.addTrustedScannerApps(["com.google.Chrome"]), at: now)
        if case .noOp = browserOnly { } else {
            Issue.record("Expected managed browser trust attempt to be rejected as noOp")
        }
    }

    @Test("NonBrowserKeywordAction enforces asymmetric cooldown, DTO round-trip, and legacy JSON backward compatibility")
    func nonBrowserKeywordActionCooldownAndDecoding() throws {
        let now = Date(timeIntervalSince1970: 1_760_300_000)
        var engine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings(standardDelay: 120), passcodeDigest: nil)
        #expect(engine.configuration.webFilter.nonBrowserKeywordAction == .gracePeriodThenClose)

        // Tightening (gracePeriodThenClose -> closeImmediately) applies immediately.
        let tighten = try engine.submit(.setNonBrowserKeywordAction(.closeImmediately), at: now)
        if case .appliedImmediately = tighten { } else {
            Issue.record("Expected tightening to closeImmediately to apply immediately")
        }
        #expect(engine.configuration.webFilter.nonBrowserKeywordAction == .closeImmediately)

        // Loosening (closeImmediately -> hideApp) waits out Standard Delay.
        let loosen = try engine.submit(.setNonBrowserKeywordAction(.hideApp), at: now)
        guard case let .queuedPending(change) = loosen else {
            Issue.record("Expected loosening nonBrowserKeywordAction to queue cooldown")
            return
        }
        #expect(change.tier == .standard)
        #expect(engine.configuration.webFilter.nonBrowserKeywordAction == .closeImmediately)

        // Confirming after Standard Delay applies hideApp.
        _ = try engine.confirmPendingChange(id: change.id, at: now.addingTimeInterval(125))
        #expect(engine.configuration.webFilter.nonBrowserKeywordAction == .hideApp)

        // Queue loosening to warnOnly, then tighten to gracePeriodThenClose -> cancels pending loosening.
        _ = try engine.submit(.setNonBrowserKeywordAction(.warnOnly), at: now.addingTimeInterval(130))
        #expect(engine.pendingChanges.count == 1)
        let reTighten = try engine.submit(.setNonBrowserKeywordAction(.gracePeriodThenClose), at: now.addingTimeInterval(135))
        if case .appliedImmediately = reTighten { } else {
            Issue.record("Expected tightening from hideApp to gracePeriodThenClose to apply immediately")
        }
        #expect(engine.configuration.webFilter.nonBrowserKeywordAction == .gracePeriodThenClose)
        #expect(engine.pendingChanges.isEmpty)

        let dto = PolicyActionDTO(.setNonBrowserKeywordAction(.hideApp))
        #expect(dto.policyAction == .setNonBrowserKeywordAction(.hideApp))

        // Legacy JSON missing `nonBrowserKeywordAction` decodes cleanly to `.gracePeriodThenClose`.
        let legacyJSON = """
        {
          "blockedDomains": [],
          "blockedKeywords": ["example"],
          "safeSearchEnforced": false,
          "hostsProtectionEnabled": false,
          "enabledCategoryPacks": [],
          "keywordScope": "browsersAndWindowContent"
        }
        """
        let decoded = try CoreGuardCodec.makeDecoder().decode(WebFilterPolicy.self, from: Data(legacyJSON.utf8))
        #expect(decoded.nonBrowserKeywordAction == .gracePeriodThenClose)
    }
}

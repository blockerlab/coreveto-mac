import CorePolicy
import Foundation
import Testing

@Suite("Phase 2: Browser Extensions, Single-Browser Mode & Safe-App Policy")
struct Phase2BrowserAndSafeAppTests {
    @Test("BrowserExtensionParser parses Chrome Web Store URLs, Edge Add-ons URLs, Firefox IDs, and built-in presets")
    func browserExtensionParsing() {
        let sampleChromeID = "abcdefghijklmnopabcdefghijklmnop"
        let sampleEdgeID = "ponmlkjihgfedcbaponmlkjihgfedcba"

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
        _ = try engine.submit(.setKeywordScope(.allApps), at: start)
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
        var inactiveConfig = PolicyConfiguration.default
        inactiveConfig.webFilter.contextBrainEnabled = false
        var engine = PolicyEngine(configuration: inactiveConfig, cooldown: try CooldownSettings(), passcodeDigest: nil)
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

    @Test("Scanner exemption browser guard blocks browsers without false substring collisions (dia/min/arc)")
    func scannerExemptionBrowserGuardSegmentMatching() throws {
        // Managed & unmanaged browsers must be blocked.
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.apple.Safari") == true)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.google.Chrome") == true)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.microsoft.edgemac") == true)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("org.mozilla.firefox") == true)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.brave.Browser") == true)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("company.thebrowser.dia") == true)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.operasoftware.Opera") == true)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("org.torproject.torbrowser") == true)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.vivaldi.Vivaldi") == true)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.arc.browser") == true)

        // Legitimate non-browser apps whose IDs happen to contain short browser tokens must NOT be blocked.
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("md.obsidian") == false)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.apple.Terminal") == false)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.company.searchtool") == false)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.google.antigravity") == false)
        #expect(WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier("com.microsoft.VSCode") == false)

        let now = Date(timeIntervalSince1970: 1_760_250_000)
        var config = PolicyConfiguration.default
        config.webFilter.keywordScope = .allApps
        config.webFilter.blockedKeywords = ["examplebadterm"]
        var engine = PolicyEngine(configuration: config, cooldown: try CooldownSettings(standardDelay: 120), passcodeDigest: nil)
        let outcome = try engine.submit(
            .addTrustedScannerApps(["org.torproject.torbrowser", "com.google.antigravity", "md.obsidian"]),
            at: now
        )
        guard case let .queuedPending(change) = outcome else {
            Issue.record("Expected active keyword scanning exemption to queue standard cooldown")
            return
        }
        #expect(change.tier == .standard)
        #expect(change.mutation == .addTrustedScannerApps(["com.google.antigravity", "md.obsidian"]))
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

    @Test("BrowserProtectionLevel and UnmanagedBrowserBundle enforce asymmetric cooldowns and preserve managedBrowsersEnabled dependencies")
    func browserProtectionLevelAndUnmanagedBundle() throws {
        var engine = PolicyEngine()
        let t0 = Date(timeIntervalSince1970: 1_760_100_000)
        _ = try engine.submit(.setPasscode(newPasscode: "browser-pass-9", currentPasscode: nil), at: t0)

        // 1. Standard applies all 8 standard locks immediately
        let stdOutcome = try engine.submit(.setBrowserProtectionLevel(.standard), at: t0.addingTimeInterval(1))
        guard case .appliedImmediately = stdOutcome else {
            Issue.record("Expected immediate apply for Standard browser protection")
            return
        }
        #expect(engine.configuration.browserHardening.effectiveProtectionLevel == .standard)
        #expect(engine.configuration.browserHardening.isFullStandardProtectionActive == true)
        #expect(engine.configuration.browserHardening.disableHistoryDeletion == false)

        // 2. Strict escalates immediately without touching textOnlyNoImagesMode
        let strictOutcome = try engine.submit(.setBrowserProtectionLevel(.strict), at: t0.addingTimeInterval(2))
        guard case .appliedImmediately = strictOutcome else {
            Issue.record("Expected immediate escalation to Strict")
            return
        }
        #expect(engine.configuration.browserHardening.effectiveProtectionLevel == .strict)
        #expect(engine.configuration.browserHardening.isFullStrictProtectionActive == true)
        #expect(engine.configuration.browserHardening.textOnlyNoImagesMode == false)

        // 3. Stepping down Strict -> Standard queues 1 Critical cooldown (because blockInstallerDownloads is critical)
        let stepDownOutcome = try engine.submit(.setBrowserProtectionLevel(.standard), at: t0.addingTimeInterval(3))
        guard case let .queuedPending(stepDownChange) = stepDownOutcome else {
            Issue.record("Expected Critical cooldown stepping down Strict -> Standard")
            return
        }
        #expect(stepDownChange.tier == .critical)
        #expect(stepDownChange.mutation.isBrowserHardeningRelated == true)
        try engine.confirmPendingChange(id: stepDownChange.id, at: stepDownChange.readyAt)
        #expect(engine.configuration.browserHardening.effectiveProtectionLevel == .standard)
        #expect(engine.configuration.browserHardening.disableHistoryDeletion == false)
        #expect(engine.configuration.browserHardening.disableDeveloperTools == false)
        #expect(engine.configuration.browserHardening.blockInstallerDownloads == false)

        // 4. Adding disableDeveloperTools only (without blockInstallerDownloads) -> stepping down to Standard uses .standard tier
        _ = try engine.submit(.setDisableDeveloperTools(true), at: stepDownChange.readyAt.addingTimeInterval(5))
        #expect(engine.configuration.browserHardening.effectiveProtectionLevel == nil)
        let stdStepOutcome = try engine.submit(.setBrowserProtectionLevel(.standard), at: stepDownChange.readyAt.addingTimeInterval(10))
        guard case let .queuedPending(stdStepChange) = stdStepOutcome else {
            Issue.record("Expected Standard cooldown removing DevTools only")
            return
        }
        #expect(stdStepChange.tier == .standard)
        try engine.confirmPendingChange(id: stdStepChange.id, at: stdStepChange.readyAt)
        #expect(engine.configuration.browserHardening.effectiveProtectionLevel == .standard)

        // 5. Turning .off while SafeSearch is ON respects Commitment Lock, supports passcode override, and keeps managedBrowsersEnabled == true
        _ = try engine.submit(.setSafeSearchEnforced(true), at: stdStepChange.readyAt.addingTimeInterval(5))
        let lockUntil = stdStepChange.readyAt.addingTimeInterval(86_400)
        _ = try engine.submit(.lockFocusSession(until: lockUntil), at: stdStepChange.readyAt.addingTimeInterval(6))
        let offWithSafeSearch = try engine.submit(.setBrowserProtectionLevel(.off), at: stdStepChange.readyAt.addingTimeInterval(10))
        guard case let .queuedPending(offChange) = offWithSafeSearch else {
            Issue.record("Expected Critical cooldown for turning browser hardening off")
            return
        }
        #expect(offChange.tier == .critical)
        #expect(offChange.readyAt >= lockUntil)
        try engine.overridePendingChange(id: offChange.id, passcode: "browser-pass-9", at: stdStepChange.readyAt.addingTimeInterval(15))
        #expect(engine.configuration.browserHardening.effectiveProtectionLevel == .off)
        #expect(engine.configuration.browserHardening.managedBrowsersEnabled == true)

        // 6. Turning .off with NO other managed-browser consumers sets managedBrowsersEnabled = false
        var cleanEngine = PolicyEngine()
        _ = try cleanEngine.submit(.setBrowserProtectionLevel(.standard), at: t0)
        let cleanOff = try cleanEngine.submit(.setBrowserProtectionLevel(.off), at: t0.addingTimeInterval(1))
        guard case let .queuedPending(cleanOffChange) = cleanOff else {
            Issue.record("Expected cooldown on clean off")
            return
        }
        try cleanEngine.confirmPendingChange(id: cleanOffChange.id, at: cleanOffChange.readyAt)
        #expect(cleanEngine.configuration.browserHardening.managedBrowsersEnabled == false)

        // 7. Unmanaged browsers bundle tightens immediately and loosens with 1 Critical cooldown
        let blockUnmanaged = try cleanEngine.submit(.setBlockUnmanagedBrowsersBundle(true), at: cleanOffChange.readyAt.addingTimeInterval(5))
        guard case .appliedImmediately = blockUnmanaged else {
            Issue.record("Expected immediate apply for setBlockUnmanagedBrowsersBundle(true)")
            return
        }
        #expect(cleanEngine.configuration.browserHardening.isFullUnmanagedBrowserBlockActive == true)
        let unblockUnmanaged = try cleanEngine.submit(.setBlockUnmanagedBrowsersBundle(false), at: cleanOffChange.readyAt.addingTimeInterval(10))
        guard case let .queuedPending(unblockChange) = unblockUnmanaged else {
            Issue.record("Expected Critical cooldown for setBlockUnmanagedBrowsersBundle(false)")
            return
        }
        #expect(unblockChange.tier == .critical)
        try cleanEngine.confirmPendingChange(id: unblockChange.id, at: unblockChange.readyAt)
        #expect(cleanEngine.configuration.browserHardening.hasAnyUnmanagedBrowserBlockActive == false)
    }

    @Test("BrowserHardeningPolicy.lockBrowserProxyDirect supports legacy JSON decode, critical cooldown, and .off reset")
    func lockBrowserProxyDirectLifecycle() throws {
        // 1. Legacy JSON without lockBrowserProxyDirect decodes to false
        let baseline = BrowserHardeningPolicy()
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(baseline)) as? [String: Any])
        json.removeValue(forKey: "lockBrowserProxyDirect")
        let decoded = try JSONDecoder().decode(BrowserHardeningPolicy.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(decoded.lockBrowserProxyDirect == false)

        // 2. Enabling applies immediately and auto-sets managedBrowsersEnabled = true
        var engine = PolicyEngine()
        let t0 = Date(timeIntervalSince1970: 1_760_300_000)
        let enableOutcome = try engine.submit(.setLockBrowserProxyDirect(true), at: t0)
        guard case .appliedImmediately = enableOutcome else {
            Issue.record("Expected immediate apply for setLockBrowserProxyDirect(true)")
            return
        }
        #expect(engine.configuration.browserHardening.lockBrowserProxyDirect == true)
        #expect(engine.configuration.browserHardening.managedBrowsersEnabled == true)
        #expect(engine.configuration.browserHardening.hasCriticalHardeningLockActive == true)

        // 3. Disabling queues a .critical cooldown
        let disableOutcome = try engine.submit(.setLockBrowserProxyDirect(false), at: t0.addingTimeInterval(2))
        guard case let .queuedPending(disableChange) = disableOutcome else {
            Issue.record("Expected .critical cooldown for setLockBrowserProxyDirect(false)")
            return
        }
        #expect(disableChange.tier == .critical)
        #expect(disableChange.mutation.isBrowserHardeningRelated == true)
        try engine.confirmPendingChange(id: disableChange.id, at: disableChange.readyAt)
        #expect(engine.configuration.browserHardening.lockBrowserProxyDirect == false)

        // 4. Turning browser protection level .off also resets lockBrowserProxyDirect
        _ = try engine.submit(.setLockBrowserProxyDirect(true), at: disableChange.readyAt.addingTimeInterval(5))
        let offOutcome = try engine.submit(.setBrowserProtectionLevel(.off), at: disableChange.readyAt.addingTimeInterval(10))
        guard case let .queuedPending(offChange) = offOutcome else {
            Issue.record("Expected .critical cooldown when turning .off with lockBrowserProxyDirect active")
            return
        }
        #expect(offChange.tier == .critical)
        try engine.confirmPendingChange(id: offChange.id, at: offChange.readyAt)
        #expect(engine.configuration.browserHardening.lockBrowserProxyDirect == false)
    }
}

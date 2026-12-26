import Foundation
import Testing
@testable import CorePolicy

@Suite("v1.6 Browser Features: Presets, Media/Blot Rules, Watchdog & Extension Parser")
struct BatchV16BrowserFeaturesTests {
    @Test("Legacy BrowserHardeningPolicy JSON decodes cleanly with new v1.6 defaults")
    func legacyBrowserPolicyBackwardCompatibility() throws {
        var baseline = BrowserHardeningPolicy()
        baseline.managedBrowsersEnabled = true
        baseline.disableIncognito = true
        baseline.forceExtensions = ["uBlock Origin Lite"]
        let encoded = try CoreGuardCodec.makeEncoder().encode(baseline)
        var obj = try #require(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        obj.removeValue(forKey: "distractionRemovalPresets")
        obj.removeValue(forKey: "mediaRules")
        obj.removeValue(forKey: "blockPageStyle")
        obj.removeValue(forKey: "extensionTamperWatchdogEnabled")
        obj.removeValue(forKey: "companionExtensionID")
        let legacyData = try JSONSerialization.data(withJSONObject: obj)
        let decoded = try CoreGuardCodec.makeDecoder().decode(
            BrowserHardeningPolicy.self,
            from: legacyData
        )
        #expect(decoded.distractionRemovalPresets.isEmpty)
        #expect(decoded.mediaRules.isEmpty)
        #expect(decoded.blockPageStyle == .standard)
        #expect(decoded.extensionTamperWatchdogEnabled == false)
        #expect(decoded.companionExtensionID.isEmpty)
    }

    @Test("BrowserExtensionParser resolves AdGuard, BlockSite, Blocksi, both Plucky Lite IDs & Firefox IDs")
    func extensionParserPresetsAndIDs() {
        let pluckyIDs = BrowserExtensionParser.knownExtensionIDs(for: "Plucky Lite")
        #expect(pluckyIDs.contains("mbiehjpcjnckjbpegnahbjgeddpmeigj"))
        #expect(pluckyIDs.contains("chnpoommpdaincgmgkdgmgllfppffncf"))

        #expect(BrowserExtensionParser.knownExtensionIDs(for: "AdGuard AdBlocker") == [
            "bgnkhhnnamicmpeenaelnjfhikgbkllg",
            "pdffkfellgipmhklpdmokmckkkfcopbh",
        ])
        #expect(BrowserExtensionParser.knownExtensionIDs(for: "uBlock Origin Lite") == [
            "ddkjiahejlhfcafbddmgiahcphecmpfh",
            "cimighlppcgcoapaliogpjjdehbnofhn",
        ])
        #expect(BrowserExtensionParser.knownExtensionIDs(for: "BlockSite") == ["eiimnmioipafcokbfikbljfdeojpcgbh"])
        #expect(BrowserExtensionParser.knownExtensionIDs(for: "Blocksi") == ["celjchjgliegnlalhjegfcaacphgdkij"])

        #expect(BrowserExtensionParser.knownFirefoxExtensionID(for: "uBlock Origin") == "uBlock0@raymondhill.net")
        #expect(BrowserExtensionParser.knownFirefoxExtensionID(for: "uBlock Origin Lite") == "uBlock0@raymondhill.net")
        #expect(BrowserExtensionParser.knownFirefoxExtensionID(for: "AdGuard") == "adguardadblocker@adguard.com")
        #expect(BrowserExtensionParser.knownFirefoxExtensionID(for: "coreguard-companion@blockerlab.org") == "coreguard-companion@blockerlab.org")
        #expect(BrowserExtensionParser.knownFirefoxExtensionID(for: "Plucky Lite") == nil)

        #expect(BrowserExtensionParser.parse("coreveto")?.normalizedRule == "CoreVeto")
        #expect(BrowserExtensionParser.knownExtensionIDs(for: "CoreVeto") == [
            "iaklhmkmdacfefcfnndhpjegcanbjnag",
            "ojggippnioiklpoieenpbgkndnnmobel",
        ])
        #expect(BrowserExtensionParser.knownFirefoxExtensionID(for: "CoreVeto") == "coreveto@blockerlab.com")

        // Reverse ID lookup normalizes pasted preset store URLs to canonical multi-browser presets.
        let ubolChrome = BrowserExtensionParser.parse("https://chromewebstore.google.com/detail/ublock-origin-lite/ddkjiahejlhfcafbddmgiahcphecmpfh")
        #expect(ubolChrome?.store == .builtInPreset)
        #expect(ubolChrome?.normalizedRule == "uBlock Origin Lite")

        let ubolEdge = BrowserExtensionParser.parse("https://microsoftedge.microsoft.com/addons/detail/ublock-origin-lite/cimighlppcgcoapaliogpjjdehbnofhn")
        #expect(ubolEdge?.store == .builtInPreset)
        #expect(ubolEdge?.normalizedRule == "uBlock Origin Lite")

        let adguardEdge = BrowserExtensionParser.parse("https://microsoftedge.microsoft.com/addons/detail/adguard-adblocker/pdffkfellgipmhklpdmokmckkkfcopbh")
        #expect(adguardEdge?.store == .builtInPreset)
        #expect(adguardEdge?.normalizedRule == "AdGuard AdBlocker")

        #expect(BrowserExtensionParser.displayLabel(for: "uBlock Origin Lite") == "uBlock Origin Lite")
        #expect(BrowserExtensionParser.displayLabel(for: "https://chromewebstore.google.com/detail/ublock-origin-lite/ddkjiahejlhfcafbddmgiahcphecmpfh") == "uBlock Origin Lite")
        #expect(BrowserExtensionParser.displayLabel(for: "https://chromewebstore.google.com/detail/sample-content-blocker/cccccccccccccccccccccccccccccccc") == "Sample Content Blocker (Chrome Store)")
        #expect(BrowserExtensionParser.displayLabel(for: "dddddddddddddddddddddddddddddddd") == "Chromium ID · dddddddd…dddd")
    }

    @Test("Distraction presets obey SEC-07 asymmetry: enable immediate, disable queued")
    func distractionPresetCooldownAsymmetry() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 14_400)
        )

        let enableOutcome = try engine.submit(.setDistractionRemovalPreset(.youtubeShorts, enabled: true), at: now)
        if case .appliedImmediately = enableOutcome {} else { Issue.record("Expected immediate enable") }
        #expect(engine.configuration.browserHardening.distractionRemovalPresets.contains(.youtubeShorts))

        let disableOutcome = try engine.submit(.setDistractionRemovalPreset(.youtubeShorts, enabled: false), at: now)
        if case let .queuedPending(change) = disableOutcome {
            #expect(change.tier == .standard)
        } else {
            Issue.record("Expected queued disable")
        }
    }

    @Test("BrowserMediaRule obeys SEC-07 asymmetry and expiry helpers")
    func mediaRuleCooldownAndExpiry() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 14_400)
        )

        let ruleID = UUID()
        let blockRule = BrowserMediaRule(
            id: ruleID,
            hostPattern: "https://www.reddit.com/r/all",
            action: .blockMedia,
            expiresAt: now.addingTimeInterval(3600)
        ).normalized()
        #expect(blockRule.hostPattern == "reddit.com")
        #expect(blockRule.isActive(at: now))
        #expect(!blockRule.isActive(at: now.addingTimeInterval(3601)))

        let addOutcome = try engine.submit(.upsertBrowserMediaRule(blockRule), at: now)
        if case .appliedImmediately = addOutcome {} else { Issue.record("Expected immediate media block rule") }
        #expect(engine.configuration.browserHardening.mediaRules.count == 1)

        // Host swap, action narrowing, and switching to allowMedia must queue cooldown.
        var hostSwapped = blockRule
        hostSwapped.hostPattern = "other.example"
        if case .queuedPending = try engine.submit(.upsertBrowserMediaRule(hostSwapped), at: now) {
            if let pending = engine.pendingChanges.first {
                try engine.cancelPendingChange(id: pending.id, at: now)
            }
        } else {
            Issue.record("Expected queued cooldown on host swap")
        }

        var narrowed = blockRule
        narrowed.action = .blockImagesOnly
        if case .queuedPending = try engine.submit(.upsertBrowserMediaRule(narrowed), at: now) {
            if let pending = engine.pendingChanges.first {
                try engine.cancelPendingChange(id: pending.id, at: now)
            }
        } else {
            Issue.record("Expected queued cooldown on action narrowing")
        }

        var flippedToAllow = blockRule
        flippedToAllow.action = .allowMedia
        if case .queuedPending = try engine.submit(.upsertBrowserMediaRule(flippedToAllow), at: now) {
            if let pending = engine.pendingChanges.first {
                try engine.cancelPendingChange(id: pending.id, at: now)
            }
        } else {
            Issue.record("Expected queued cooldown when switching blocking rule to allowMedia")
        }

        // Removing an active blocking rule should queue cooldown.
        let removeOutcome = try engine.submit(.removeBrowserMediaRule(id: ruleID), at: now)
        if case let .queuedPending(change) = removeOutcome {
            try engine.cancelPendingChange(id: change.id, at: now)
        } else {
            Issue.record("Expected queued media block removal")
        }

        // Removing an already-expired blocking rule applies immediately.
        let expiredRemoveOutcome = try engine.submit(.removeBrowserMediaRule(id: ruleID), at: now.addingTimeInterval(3601))
        if case .appliedImmediately = expiredRemoveOutcome {} else {
            Issue.record("Expected immediate cleanup of expired blocking rule")
        }
        #expect(engine.configuration.browserHardening.mediaRules.isEmpty)
    }

    @Test("Extension tamper watchdog & companion ID obey SEC-07 cooldown rules")
    func watchdogAndCompanionIDCooldown() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 14_400)
        )

        let enableWatchdog = try engine.submit(.setExtensionTamperWatchdogEnabled(true), at: now)
        if case .appliedImmediately = enableWatchdog {} else { Issue.record("Expected immediate watchdog enable") }

        let disableWatchdog = try engine.submit(.setExtensionTamperWatchdogEnabled(false), at: now)
        if case let .queuedPending(change) = disableWatchdog {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected critical cooldown to disable watchdog")
        }

        let validID = String(repeating: "a", count: 32)
        let setID = try engine.submit(.setCompanionExtensionID(validID), at: now)
        if case .appliedImmediately = setID {} else { Issue.record("Expected immediate companion ID save") }
        #expect(engine.configuration.browserHardening.companionExtensionID == validID)
        #expect(engine.configuration.browserHardening.managedBrowsersEnabled == true)

        // Replacing an active Companion ID with another ID while restricted must queue cooldown.
        let otherID = String(repeating: "b", count: 32)
        let replaceID = try engine.submit(.setCompanionExtensionID(otherID), at: now)
        if case let .queuedPending(change) = replaceID {
            try engine.cancelPendingChange(id: change.id, at: now)
        } else {
            Issue.record("Expected queued cooldown when replacing active companion ID")
        }

        let clearID = try engine.submit(.setCompanionExtensionID(""), at: now)
        if case .queuedPending = clearID {} else { Issue.record("Expected queued cooldown to clear companion ID") }
    }

    @Test("importBackup preserves distraction presets, media rules, block page style, watchdog & companion ID")
    func importBackupRoundTrip() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var source = PolicyConfiguration.default
        source.browserHardening.managedBrowsersEnabled = true
        source.browserHardening.distractionRemovalPresets = [.youtubeShorts, .redditHomeFeed]
        source.browserHardening.mediaRules = [
            BrowserMediaRule(hostPattern: "x.com", action: .blockVideoAndAudio),
        ]
        source.browserHardening.blockPageStyle = .simple
        source.browserHardening.extensionTamperWatchdogEnabled = true
        source.browserHardening.companionExtensionID = String(repeating: "b", count: 32)

        let payload = CoreGuardBackupPayload(
            exportedAt: now,
            configuration: source,
            cooldown: try CooldownSettings()
        )
        var engine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings())
        let summary = engine.importBackup(payload, at: now)
        #expect(summary.queuedCount == 0)
        #expect(engine.configuration.browserHardening.distractionRemovalPresets == [.youtubeShorts, .redditHomeFeed])
        #expect(engine.configuration.browserHardening.mediaRules.count == 1)
        #expect(engine.configuration.browserHardening.blockPageStyle == .simple)
        #expect(engine.configuration.browserHardening.extensionTamperWatchdogEnabled == true)
        #expect(engine.configuration.browserHardening.companionExtensionID == String(repeating: "b", count: 32))
    }

    @Test("DistractionRemovalPreset zero-extension URL flags match urlBlockPatterns")
    func presetURLBlockMetadata() {
        #expect(DistractionRemovalPreset.allCases.count == 9)
        #expect(DistractionRemovalPreset.youtubeShorts.supportsZeroExtensionURLBlock)
        #expect(DistractionRemovalPreset.instagramReelsAndExplore.supportsZeroExtensionURLBlock)
        #expect(DistractionRemovalPreset.facebookFeedAndReels.supportsZeroExtensionURLBlock)
        #expect(!DistractionRemovalPreset.youtubeHomeFeed.supportsZeroExtensionURLBlock)
        #expect(!DistractionRemovalPreset.redditHomeFeed.supportsZeroExtensionURLBlock)
    }

    @Test("CoreVeto display name is protected from blocking in App Blocker")
    func coreVetoSelfProtection() {
        #expect(PolicyConfiguration.default.isProtectedFromBlocking("CoreVeto"))
        #expect(PolicyConfiguration.default.isProtectedFromBlocking("CoreGuard"))
    }
}

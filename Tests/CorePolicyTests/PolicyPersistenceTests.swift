import Darwin
import Foundation
import Testing
@testable import CorePolicy

@Suite("Policy Persistence & IPC Framing")
struct PolicyPersistenceTests {
    private let baseTime = Date(timeIntervalSince1970: 1_700_000_000)

    @Test("PolicyEngine JSON round-trip preserves state and omits plaintext passcodes")
    func jsonRoundTripWithoutPlaintextSecrets() throws {
        let secret = "UltraSecretOverride2026!"
        var engine = try PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 21_600),
            passcode: secret
        )

        _ = try engine.submit(.addBlockedDomains(["social.example"]), at: baseTime)
        _ = try engine.submit(.removeBlockedDomains(["social.example"]), at: baseTime)
        _ = try engine.submit(.setPasscode(newPasscode: "SecondSecret!", currentPasscode: nil), at: baseTime)

        let encoded = try CoreGuardCodec.makePrettyEncoder().encode(engine)
        let jsonString = String(decoding: encoded, as: UTF8.self)

        #expect(!jsonString.contains(secret))
        #expect(!jsonString.contains("SecondSecret!"))

        let decoded = try CoreGuardCodec.makeDecoder().decode(PolicyEngine.self, from: encoded)
        #expect(decoded == engine)
        #expect(decoded.verifyPasscode(secret) == true)
        #expect(decoded.pendingChanges.count == 2)
    }

    @Test("UnixSocketFraming sends and receives DaemonRequest and DaemonResponse frames")
    func socketpairFramingRoundTrip() throws {
        var fds: [Int32] = [-1, -1]
        #expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        defer {
            Darwin.close(fds[0])
            Darwin.close(fds[1])
        }

        let request = DaemonRequest.submitAction(.addBlockedDomains(["test.example"]))
        let requestData = try CoreGuardCodec.makeEncoder().encode(request)
        try UnixSocketFraming.writeFrame(requestData, to: fds[0])

        let receivedRequestData = try UnixSocketFraming.readFrame(from: fds[1])
        let decodedRequest = try CoreGuardCodec.makeDecoder().decode(DaemonRequest.self, from: receivedRequestData)
        #expect(decodedRequest == request)

        let response = DaemonResponse.pong(version: "0.1.0")
        let responseData = try CoreGuardCodec.makeEncoder().encode(response)
        try UnixSocketFraming.writeFrame(responseData, to: fds[1])

        let receivedResponseData = try UnixSocketFraming.readFrame(from: fds[0])
        let decodedResponse = try CoreGuardCodec.makeDecoder().decode(DaemonResponse.self, from: receivedResponseData)
        #expect(decodedResponse == response)
    }

    @Test("Decodes legacy state JSON without new profileRemovalAuthorizedUntil key and gates profile password unlock")
    func backwardCompatibleDecodeAndProfileRemovalUnlockGate() throws {
        let legacyEngine = PolicyEngine(configuration: .recommendedHardened)
        let data = try CoreGuardCodec.makeEncoder().encode(legacyEngine)
        var obj = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        obj.removeValue(forKey: "profileRemovalAuthorizedUntil")
        let strippedData = try JSONSerialization.data(withJSONObject: obj)
        let decoded = try CoreGuardCodec.makeDecoder().decode(PolicyEngine.self, from: strippedData)
        #expect(decoded.configuration == .recommendedHardened)
        #expect(decoded.profileRemovalAuthorizedUntil == nil)

        var protectedEngine = try PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 3600),
            passcode: "MasterOverride123!"
        )
        #expect(!protectedEngine.isProfileRemovalAuthorized(at: baseTime))
        #expect(throws: PolicyError.profileRemovalPasscodeLocked) {
            try protectedEngine.authorizeProfileRemovalAccess(overridePasscode: nil, at: baseTime)
        }
        #expect(throws: PolicyError.invalidPasscode) {
            try protectedEngine.authorizeProfileRemovalAccess(overridePasscode: "WrongCode", at: baseTime)
        }

        let until = try protectedEngine.authorizeProfileRemovalAccess(overridePasscode: "MasterOverride123!", at: baseTime)
        #expect(until == baseTime.addingTimeInterval(15 * 60))
        #expect(protectedEngine.isProfileRemovalAuthorized(at: baseTime.addingTimeInterval(600)))
        #expect(!protectedEngine.isProfileRemovalAuthorized(at: baseTime.addingTimeInterval(16 * 60)))

        // Also ensure DaemonSnapshot decodes seamlessly from an older 0.1.0 daemon lacking profile fields.
        let snapshot = DaemonSnapshot(
            daemonVersion: "0.1.0",
            pid: 42,
            isRunningAsRoot: true,
            serverTimestamp: baseTime,
            engine: legacyEngine
        )
        let snapData = try CoreGuardCodec.makeEncoder().encode(snapshot)
        var snapJSON = try #require(try JSONSerialization.jsonObject(with: snapData) as? [String: Any])
        for key in [
            "profileRemovalAuthorizedUntil",
            "installedProfileIdentifiers",
            "dnsProfileRemovalPasscodeConfigured",
            "browserProfileRemovalPasscodeConfigured",
        ] {
            snapJSON.removeValue(forKey: key)
        }
        let legacySnapData = try JSONSerialization.data(withJSONObject: snapJSON)
        let decodedSnap = try CoreGuardCodec.makeDecoder().decode(DaemonSnapshot.self, from: legacySnapData)
        #expect(decodedSnap.daemonVersion == "0.1.0")
        #expect(decodedSnap.installedProfileIdentifiers.isEmpty)
        #expect(decodedSnap.dnsProfileRemovalPasscodeConfigured == false)
    }

    @Test("Word-boundary KeywordMatcher, RuleEvaluator, DailyAllowances, Weekday Schedules & Backup Import enforce asymmetry")
    func coreDPCEnhancementsAndAsymmetry() throws {
        // 1. Word-boundary matching ignores partial substring collisions (including CamelCase false positives)
        //    while matching genuine CamelCase boundaries and honoring ignored phrases & allowlist exemptions.
        #expect(
            KeywordMatcher.findMatch(
                in: ["Working on classic Assistant GlassChair compilation"],
                blockedKeywords: ["ass"]
            ) == nil
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["PirateProxyClient"],
                blockedKeywords: ["pirateproxy"]
            ) == "pirateproxy"
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["Reading badword docs"],
                blockedKeywords: ["badword"],
                ignoredKeywords: ["badword docs"]
            ) == nil
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["https://reddit.com/r/swift - some badword question"],
                blockedKeywords: ["badword"],
                allowedWebPatterns: ["reddit.com/r/swift"],
                allowlistExemptsKeywords: true
            ) == nil
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["Found badword here"],
                blockedKeywords: ["badword"]
            ) == "badword"
        )
        // Word-bounded ignoredKeywords must not split adjacent blocked tokens
        #expect(
            KeywordMatcher.findMatch(
                in: ["essexporn"],
                blockedKeywords: ["porn"],
                ignoredKeywords: ["essex"]
            ) == nil
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["essex porn"],
                blockedKeywords: ["porn"],
                ignoredKeywords: ["essex"]
            ) == "porn"
        )
        // Cyrillic homoglyph & conservative leetspeak (>= 4 chars)
        #expect(
            KeywordMatcher.findMatch(
                in: ["\u{0440}orn"],
                blockedKeywords: ["porn"]
            ) == "porn"
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["p0rn"],
                blockedKeywords: ["porn"]
            ) == "porn"
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["hex id a55 here"],
                blockedKeywords: ["ass"]
            ) == nil
        )
        // PolicyEngine rejects 1-2 char blocked keywords
        var kwEngine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings(standardDelay: 60), passcodeDigest: nil)
        let shortOutcome = try kwEngine.submit(.addBlockedKeywords(["x", "ab"]), at: Date(timeIntervalSince1970: 1_760_000_000))
        if case .noOp = shortOutcome { } else {
            Issue.record("Expected 1-2 char keywords to be rejected as noOp")
        }
        #expect(
            KeywordMatcher.findMatch(
                in: ["laan fucknig rhoades"],
                blockedKeywords: ["lana rhoades"]
            ) == "lana rhoades"
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["https://www.bing.com/images/search?q=laan+fucknig+rhoades&form=HDRSC3"],
                blockedKeywords: ["lana rhoades"]
            ) == "lana rhoades"
        )
        for variant in ["lana fucking rhoades", "laona rhoades", "lana rohades", "rhoades lana", "rhoades laan"] {
            #expect(
                KeywordMatcher.findMatch(
                    in: [variant],
                    blockedKeywords: ["lana rhoades"]
                ) == "lana rhoades"
            )
        }
        #expect(KeywordMatcher.findMatch(in: ["fucknig"], blockedKeywords: ["fucking"]) == "fucking")
        #expect(KeywordMatcher.findMatch(in: ["pornhbu"], blockedKeywords: ["pornhub"]) == "pornhub")
        #expect(KeywordMatcher.findMatch(in: ["ducking", "duck"], blockedKeywords: ["fucking", "fuck"]) == nil)
        #expect(KeywordMatcher.findMatch(in: ["only true fans"], blockedKeywords: ["only fans"]) == nil)
        #expect(KeywordMatcher.findMatch(in: ["step by mom"], blockedKeywords: ["step mom"]) == nil)
        #expect(
            KeywordMatcher.findMatch(
                in: ["lana discussed weather in a long article about something else before mentioning rhoades"],
                blockedKeywords: ["lana rhoades"]
            ) == nil
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["https://example.org/docs/laan+fucknig+rhoades"],
                blockedKeywords: ["lana rhoades"],
                allowedWebPatterns: ["example.org/docs"],
                allowlistExemptsKeywords: true
            ) == nil
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["laan fucknig rhoades"],
                blockedKeywords: ["lana rhoades"],
                ignoredKeywords: ["laan fucknig rhoades"]
            ) == nil
        )
        // Query-parameter & plain-text mention of allowlisted domains must NOT exempt blocked keywords
        #expect(
            KeywordMatcher.findMatch(
                in: ["https://www.google.com/search?q=badword+swift.org"],
                blockedKeywords: ["badword"],
                allowedWebPatterns: ["swift.org"],
                allowlistExemptsKeywords: true
            ) == "badword"
        )
        #expect(
            KeywordMatcher.findMatch(
                in: ["searching swift.org for badword"],
                blockedKeywords: ["badword"],
                allowedWebPatterns: ["swift.org"],
                allowlistExemptsKeywords: true
            ) == "badword"
        )
        // Zero-width characters, diacritics, and double percent-encoding must still match
        #expect(
            KeywordMatcher.findMatch(
                in: ["b\u{200B}adw\u{00AD}ord", "caf\u{00E9} badw\u{200D}ord", "https://search.example/?q=badw%256Frd"],
                blockedKeywords: ["badword"]
            ) == "badword"
        )

        // 2. DNS presets AdGuard Family & Control D Family
        #expect(DNSProvider.adGuardFamily.serverURL == "https://family.adguard-dns.com/dns-query")
        #expect(DNSProvider.controlDFamily.serverURL == "https://freedns.controld.com/family")

        // 3. RuleEvaluator checks URLAllowlist exceptions vs * wildcard blocks
        var cfg = PolicyConfiguration.recommendedHardened
        cfg.webFilter.blockedDomains = ["*"]
        cfg.webFilter.allowedWebPatterns = ["reddit.com/r/swift", "wikipedia.org"]
        #expect(RuleEvaluator.evaluateURL("https://example.com", configuration: cfg, at: baseTime).isBlocked == true)
        #expect(RuleEvaluator.evaluateURL("https://reddit.com/r/swift/comments/1", configuration: cfg, at: baseTime).isBlocked == false)
        #expect(RuleEvaluator.evaluateURL("https://wikipedia.org/wiki/Swift", configuration: cfg, at: baseTime).isBlocked == false)

        // Ensure hosts file spares hostnames covered by subpage exceptions
        cfg.webFilter.blockedDomains = ["reddit.com", "distraction.example"]
        cfg.webFilter.allowedWebPatterns = ["reddit.com/r/swift"]
        #expect(!cfg.webFilter.effectiveHostBlockedDomains.contains("reddit.com"))
        #expect(cfg.webFilter.effectiveHostBlockedDomains.contains("distraction.example"))

        // 4. Daily Allowance budget + Focus Commitment Lock guard + Backup Import asymmetry
        var engine = PolicyEngine(
            configuration: cfg,
            cooldown: try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3600)
        )
        // Turning ON allowance is loosening (queues pending change)
        let qAllowance = try engine.submit(
            .setDailyAllowance(DailyAllowanceConfig(enabled: true, dailyBudgetMinutes: 10, eligibleAppIdentifiers: ["Discord"])),
            at: baseTime
        )
        guard case let .queuedPending(allowanceChange) = qAllowance else {
            Issue.record("Expected enabling daily allowance to require standard cooldown")
            return
        }
        try engine.confirmPendingChange(id: allowanceChange.id, at: baseTime.addingTimeInterval(600))
        #expect(engine.configuration.appBlocker.dailyAllowance.enabled == true)

        // Starting break consumes today's budget
        _ = try engine.submit(.startAllowanceBreak(minutes: 6), at: baseTime.addingTimeInterval(610))
        #expect(engine.configuration.appBlocker.isAllowanceTemporarilyActive(forCandidates: ["Discord"], at: baseTime.addingTimeInterval(700)))
        // Second 6m request gets clamped to remaining 4m, leaving 0m
        _ = try engine.submit(.startAllowanceBreak(minutes: 6), at: baseTime.addingTimeInterval(700))
        #expect(throws: PolicyError.self) {
            try engine.submit(.startAllowanceBreak(minutes: 5), at: baseTime.addingTimeInterval(705))
        }

        // 5. Safari URL Guard evaluator catches SafeSearch bypass params, installer downloads, and remote URL substrings
        var safariCfg = PolicyConfiguration.default
        safariCfg.webFilter.safeSearchEnforced = true
        safariCfg.browserHardening.lockSafeSearchURLParameters = true
        safariCfg.browserHardening.blockInstallerDownloads = true
        let remoteBundle = RemoteBlocklistBundle(
            revisionID: "r1",
            highPriorityDomains: [],
            domains: [],
            keywords: [],
            urlSubstrings: ["croxyproxy"],
            unmanagedBrowserTokens: []
        )

        #expect(SearchEngineCatalog.matchedSafeSearchBypassPattern(for: "https://www.google.com/search?q=news&safe=off") != nil)
        #expect(SearchEngineCatalog.matchedSafeSearchBypassPattern(for: "https://www.google.com/search?q=news&safe=active") == nil)
        #expect(RuleEvaluator.evaluateSafariURL("https://www.bing.com/search?q=cats&adlt=off", configuration: safariCfg, remoteBundle: remoteBundle).isBlocked == true)
        #expect(RuleEvaluator.evaluateSafariURL("https://example.org/files/OtherBrowser.dmg", configuration: safariCfg, remoteBundle: remoteBundle).isBlocked == true)
        #expect(RuleEvaluator.evaluateSafariURL("https://proxy.example.org/croxyproxy/go", configuration: safariCfg, remoteBundle: remoteBundle).isBlocked == true)
        #expect(RuleEvaluator.evaluateSafariURL("https://www.google.com/search?q=swift&safe=active", configuration: safariCfg, remoteBundle: remoteBundle).isBlocked == false)

        // Import backup: tightening applies immediately, loosening queues pending changes
        var stricterAndLooser = cfg
        stricterAndLooser.webFilter.blockedDomains.insert("newdistraction.org") // tightening
        stricterAndLooser.dns.enforcementEnabled = false // loosening
        let backup = CoreGuardBackupPayload(configuration: stricterAndLooser, cooldown: engine.cooldown)
        let result = engine.importBackup(backup, at: baseTime.addingTimeInterval(800))
        #expect(result.appliedCount >= 1)
        #expect(result.queuedCount >= 1)
        #expect(engine.configuration.webFilter.blockedDomains.contains("newdistraction.org"))
        #expect(engine.configuration.dns.enforcementEnabled == true)

        // 6. Configurable System Settings blocker items tighten immediately and loosen behind Critical Cooldown
        var settingsEngine = PolicyEngine(
            configuration: cfg,
            cooldown: try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3600)
        )
        let addSettingsOutcome = try settingsEngine.submit(.addBlockedSettingsItems(["FileVault"]), at: baseTime)
        guard case .appliedImmediately = addSettingsOutcome else {
            Issue.record("Expected adding a blocked System Settings item to apply immediately")
            return
        }
        #expect(settingsEngine.configuration.shields.blockedSettingsItems.contains("filevault"))

        // Default Settings items keep Date & Time pane browsable while locking Set Time and Date Automatically ON
        #expect(!settingsEngine.configuration.shields.blockedSettingsItems.contains("date & time"))
        #expect(settingsEngine.configuration.shields.blockedSettingsItems.contains("lock_on:set time and date automatically"))

        let removeAutoTimeOutcome = try settingsEngine.submit(
            .removeBlockedSettingsItems(["lock_on:set time and date automatically"]),
            at: baseTime
        )
        guard case let .queuedPending(removeAutoTimeChange) = removeAutoTimeOutcome else {
            Issue.record("Expected removing automatic date & time lock to require critical cooldown")
            return
        }
        #expect(removeAutoTimeChange.tier == .critical)
        #expect(settingsEngine.configuration.shields.blockedSettingsItems.contains("lock_on:set time and date automatically"))

        let addDateTimePane = try settingsEngine.submit(.addBlockedSettingsItems(["Date & Time"]), at: baseTime)
        guard case .appliedImmediately = addDateTimePane else {
            Issue.record("Expected explicitly adding Date & Time whole pane to apply immediately")
            return
        }
        #expect(settingsEngine.configuration.shields.blockedSettingsItems.contains("date & time"))

        let removeSettingsOutcome = try settingsEngine.submit(.removeBlockedSettingsItems(["Date & Time"]), at: baseTime)
        guard case let .queuedPending(removeSettingsChange) = removeSettingsOutcome else {
            Issue.record("Expected removing a blocked System Settings item to require critical cooldown")
            return
        }
        #expect(removeSettingsChange.tier == .critical)
        #expect(settingsEngine.configuration.shields.blockedSettingsItems.contains("date & time"))
    }

    @Test("Direct tightening toggle, App/Folder Protector cooldowns, path guards, and anti-filter-blocking protections")
    func directTighteningAndResourceProtectionRules() throws {
        let baseTime = Date(timeIntervalSince1970: 1_800_000_000)

        // Legacy JSON migration defaults
        let legacyCooldown = try CoreGuardCodec.makeDecoder().decode(
            CooldownSettings.self,
            from: Data(#"{"standardDelay":900,"criticalMinimumDelay":14400}"#.utf8)
        )
        #expect(legacyCooldown.permitDirectTightening == true)

        let legacyConfig = try CoreGuardCodec.makeDecoder().decode(
            PolicyConfiguration.self,
            from: CoreGuardCodec.makeEncoder().encode(PolicyConfiguration.default)
        )
        #expect(legacyConfig.appBlocker.alwaysBlockedAppIdentifiers.isEmpty)
        #expect(legacyConfig.resourceProtection.protectedApps.isEmpty)
        #expect(legacyConfig.resourceProtection.protectedFolders.isEmpty)

        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3600, permitDirectTightening: true)
        )

        // Cannot add CoreGuard, OS networking daemons, or protected filter apps to blocklists
        #expect(throws: PolicyError.self) {
            try engine.submit(.addAlwaysBlockedApps(["com.blockerlab.coreguard"]), at: baseTime)
        }
        #expect(throws: PolicyError.self) {
            try engine.submit(.addBlockedApps(["mDNSResponder"]), at: baseTime)
        }

        // Rejects unsafe root/home folders
        #expect(throws: PolicyError.self) {
            try engine.submit(.protectFolder(ProtectedFolderEntry(path: "/")), at: baseTime)
        }
        #expect(throws: PolicyError.self) {
            try engine.submit(.protectFolder(ProtectedFolderEntry(path: "/Users/alice")), at: baseTime)
        }

        // Protecting an app & safe folder applies immediately while direct tightening is ON
        let appEntry = ProtectedAppEntry(
            bundleIdentifier: "org.sample.DNSGuard",
            displayName: "DNS Guard",
            bundlePath: "/Applications/DNS Guard.app",
            protectBundleImmutable: true
        )
        _ = try engine.submit(.protectApp(appEntry), at: baseTime)
        let folderEntry = ProtectedFolderEntry(
            path: "/Users/alice/Documents/Vault",
            mode: .strictImmutableVault
        )
        _ = try engine.submit(.protectFolder(folderEntry), at: baseTime)

        // Attempting to block the protected companion filter app throws protectedTargetCannotBeBlocked even with instant tightening ON
        #expect(throws: PolicyError.self) {
            try engine.submit(.addAlwaysBlockedApps(["dns guard"]), at: baseTime)
        }
        #expect(throws: PolicyError.self) {
            try engine.submit(.addBlockedApps(["org.sample.DNSGuard"]), at: baseTime)
        }

        // Downgrading folder protection mode or unprotecting requires Critical Cooldown
        let downgrade = try engine.submit(
            .protectFolder(ProtectedFolderEntry(path: folderEntry.path, mode: .preventFolderDeleteAllowAppWrites)),
            at: baseTime
        )
        guard case let .queuedPending(downgradeChange) = downgrade else {
            Issue.record("Expected downgrading Folder Protector mode to queue critical cooldown")
            return
        }
        #expect(downgradeChange.tier == .critical)

        let unprotectAppReq = try engine.submit(.unprotectApp(id: appEntry.id), at: baseTime)
        guard case let .queuedPending(unprotectAppChange) = unprotectAppReq else {
            Issue.record("Expected unprotecting app to queue critical cooldown")
            return
        }
        #expect(unprotectAppChange.tier == .critical)

        // Turning OFF permitDirectTightening is immediate; once OFF, even new domain blocks queue behind Cooldown!
        _ = try engine.submit(.setPermitDirectTightening(false), at: baseTime)
        #expect(engine.cooldown.permitDirectTightening == false)

        let deferredTighten = try engine.submit(.addBlockedDomains(["new-site.example"]), at: baseTime.addingTimeInterval(5))
        guard case let .queuedPending(tightenChange) = deferredTighten else {
            Issue.record("Expected new domain block to queue when permitDirectTightening == false")
            return
        }
        #expect(!engine.configuration.webFilter.blockedDomains.contains("new-site.example"))
        try engine.confirmPendingChange(id: tightenChange.id, at: baseTime.addingTimeInterval(605))
        #expect(engine.configuration.webFilter.blockedDomains.contains("new-site.example"))

        // Re-enabling instant tightening requires Critical Cooldown
        let reenableReq = try engine.submit(.setPermitDirectTightening(true), at: baseTime.addingTimeInterval(610))
        guard case let .queuedPending(reenableChange) = reenableReq else {
            Issue.record("Expected re-enabling instant tightening to require critical cooldown")
            return
        }
        #expect(reenableChange.tier == .critical)
    }

    @Test("Screen Time Guard per-setting locks tighten immediately, queue individual critical removals, and cancel pending unlock on re-lock")
    func screenTimeGuardPerSettingDelaysAndReLockCancellation() throws {
        let baseTime = Date(timeIntervalSince1970: 1_760_100_000)
        var engine = PolicyEngine()

        let presetIDs = Set(ShieldProtectionPolicy.screenTimePresetItems.map(\.id))
        #expect(presetIDs.contains("screen distance"))
        #expect(presetIDs.contains("communication limits"))
        #expect(presetIDs.contains("content & privacy"))
        #expect(presetIDs.contains("apple account sign out"))
        #expect(!engine.configuration.shields.hasActiveScreenTimeLocks)

        _ = try engine.submit(.setProtectSensitiveSettingsPanes(true), at: baseTime)
        let lockOutcome = try engine.submit(
            .addBlockedSettingsItems(["lock_on:screen distance", "communication limits"]),
            at: baseTime
        )
        guard case .appliedImmediately = lockOutcome else {
            Issue.record("Expected locking Screen Time items to apply immediately")
            return
        }
        #expect(engine.configuration.shields.hasActiveScreenTimeLocks)
        #expect(engine.configuration.shields.blockedSettingsItems.contains("lock_on:screen distance"))
        #expect(engine.configuration.shields.blockedSettingsItems.contains("communication limits"))

        // Requesting removal of only one setting queues a critical pending change while the other stays locked
        let unlockOne = try engine.submit(.removeBlockedSettingsItems(["lock_on:screen distance"]), at: baseTime.addingTimeInterval(10))
        guard case let .queuedPending(pendingChange) = unlockOne else {
            Issue.record("Expected unlocking individual Screen Time item to queue critical cooldown")
            return
        }
        #expect(pendingChange.tier == .critical)
        #expect(engine.configuration.shields.blockedSettingsItems.contains("lock_on:screen distance"))
        #expect(engine.configuration.shields.blockedSettingsItems.contains("communication limits"))
        #expect(engine.pendingChanges.count == 1)

        // Re-locking the same setting while cooling down cancels the pending removal immediately
        let relockOutcome = try engine.submit(.addBlockedSettingsItems(["lock_on:screen distance"]), at: baseTime.addingTimeInterval(20))
        guard case .appliedImmediately = relockOutcome else {
            Issue.record("Expected re-locking cooling-down Screen Time item to apply immediately")
            return
        }
        #expect(engine.pendingChanges.isEmpty)
        #expect(engine.configuration.shields.blockedSettingsItems.contains("lock_on:screen distance"))
    }

    @Test("Screen Time lock_value rules, normalized matching, per-rule custom delays (<=48h), and master-switch inheritance")
    func screenTimeLockValueAndMasterDelayInheritance() throws {
        // 1. lock_value round-trip encoding & parsing
        let encoded = ShieldProtectionPolicy.encodeSettingsRule(
            target: "Web Content",
            mode: .lockValue,
            lockedValue: "Limit Adult Websites"
        )
        #expect(encoded == "lock_value:web content=limit adult websites")
        let parsed = ShieldProtectionPolicy.parseSettingsRule(encoded)
        #expect(parsed?.target == "web content")
        #expect(parsed?.mode == .lockValue)
        #expect(parsed?.lockedValue == "limit adult websites")
        #expect(ShieldProtectionPolicy.normalizeSettingsTarget(encoded) == "web content")

        // 2. Normalized text & monotonic value matching
        #expect(
            ShieldProtectionPolicy.normalizeMatchText("Turn off Content and Privacy")
                .contains(ShieldProtectionPolicy.normalizeMatchText("Content & Privacy"))
        )
        #expect(
            ShieldProtectionPolicy.normalizeMatchText("App Store, Media, Web, & Games")
                == ShieldProtectionPolicy.normalizeMatchText("App Store Media Web and Games")
        )
        #expect(
            ShieldProtectionPolicy.isLockedValueSatisfied(
                currentValue: "Limit Adult Websites",
                lockedValue: "limit adult websites"
            )
        )
        #expect(
            !ShieldProtectionPolicy.isLockedValueSatisfied(
                currentValue: "Allowed Websites Only",
                lockedValue: "limit adult websites"
            )
        )
        #expect(
            ShieldProtectionPolicy.isLockedValueSatisfied(
                currentValue: "Allowed Websites Only",
                lockedValue: "allowed websites"
            )
        )
        #expect(
            !ShieldProtectionPolicy.isLockedValueSatisfied(
                currentValue: "Unrestricted",
                lockedValue: "limit adult websites"
            )
        )

        // 3. Codable backward compatibility without settingsRuleCustomDelays
        let legacyShieldJSON = """
        {
          "daemonProtectionEnabled": true,
          "systemTimeAndAuthProtectionEnabled": false,
          "blockTerminalAndActivityMonitorWhenLocked": false,
          "lockEnforcementFilesImmutable": false,
          "blockVPNAndProxyAppsWhenLocked": false,
          "protectSensitiveSettingsPanesWhenLocked": true,
          "demoteAdminWhileLocked": false,
          "blockedSettingsItems": ["lock_on:content & privacy", "lock_value:web content=limit adult websites"]
        }
        """
        let decodedShield = try JSONDecoder().decode(
            ShieldProtectionPolicy.self,
            from: Data(legacyShieldJSON.utf8)
        )
        #expect(decodedShield.settingsRuleCustomDelays.isEmpty)
        #expect(decodedShield.hasActiveScreenTimeLocks)
        #expect(decodedShield.blockIPhoneMirroringWhenLocked == false)
        #expect(decodedShield.blockVMsAndRemoteDesktopWhenLocked == false)
        #expect(decodedShield.blockSSHTunnelsWhenLocked == false)

        // 3b. Escape-hatch shields tighten immediately and require critical cooldown on loosening
        let escapeTime = Date(timeIntervalSince1970: 1_760_150_000)
        var escapeEngine = PolicyEngine()
        _ = try escapeEngine.submit(.setCriticalMinimumDelay(4 * 3600), at: escapeTime)
        let enableMirror = try escapeEngine.submit(.setBlockIPhoneMirroring(true), at: escapeTime)
        let enableVM = try escapeEngine.submit(.setBlockVMsAndRemoteDesktop(true), at: escapeTime)
        let enableSSH = try escapeEngine.submit(.setBlockSSHTunnels(true), at: escapeTime)
        guard case .appliedImmediately = enableMirror,
              case .appliedImmediately = enableVM,
              case .appliedImmediately = enableSSH
        else {
            Issue.record("Expected escape-hatch shields to tighten immediately")
            return
        }
        #expect(escapeEngine.configuration.shields.blockIPhoneMirroringWhenLocked)
        #expect(escapeEngine.configuration.shields.blockVMsAndRemoteDesktopWhenLocked)
        #expect(escapeEngine.configuration.shields.blockSSHTunnelsWhenLocked)
        #expect(escapeEngine.configuration.shields.hasActiveRestrictions)

        let disableMirror = try escapeEngine.submit(.setBlockIPhoneMirroring(false), at: escapeTime)
        let disableVM = try escapeEngine.submit(.setBlockVMsAndRemoteDesktop(false), at: escapeTime)
        let disableSSH = try escapeEngine.submit(.setBlockSSHTunnels(false), at: escapeTime)
        guard case let .queuedPending(mirrorPending) = disableMirror,
              case let .queuedPending(vmPending) = disableVM,
              case let .queuedPending(sshPending) = disableSSH
        else {
            Issue.record("Expected escape-hatch shield disabling to queue critical cooldown")
            return
        }
        #expect(mirrorPending.tier == .critical)
        #expect(vmPending.tier == .critical)
        #expect(sshPending.tier == .critical)
        #expect(mirrorPending.readyAt.timeIntervalSince(mirrorPending.requestedAt) == 4 * 3600)
        #expect(vmPending.readyAt.timeIntervalSince(vmPending.requestedAt) == 4 * 3600)
        #expect(sshPending.readyAt.timeIntervalSince(sshPending.requestedAt) == 4 * 3600)

        // 4. Per-rule custom delay validation (>48h rejected), asymmetric tightening/loosening & master inheritance
        let baseTime = Date(timeIntervalSince1970: 1_760_200_000)
        var engine = PolicyEngine()
        _ = try engine.submit(.setCriticalMinimumDelay(4 * 3600), at: baseTime)
        _ = try engine.submit(.setProtectSensitiveSettingsPanes(true), at: baseTime)
        _ = try engine.submit(
            .addBlockedSettingsItems([
                "lock_value:web content=limit adult websites",
                "lock_on:content & privacy",
                "lock_on:app & website activity",
                "lock_on:screen distance",
            ]),
            at: baseTime
        )

        #expect(throws: PolicyError.delayOutOfBounds(min: 0, max: CooldownConstants.maximumDelay, actual: 72 * 3600)) {
            _ = try engine.submit(
                .setSettingsRuleCustomDelay(rule: encoded, delaySeconds: 72 * 3600),
                at: baseTime
            )
        }

        let tightenDelay = try engine.submit(
            .setSettingsRuleCustomDelay(rule: encoded, delaySeconds: 48 * 3600),
            at: baseTime
        )
        guard case .appliedImmediately = tightenDelay else {
            Issue.record("Expected raising custom rule delay to 48h to apply immediately")
            return
        }
        #expect(engine.configuration.shields.settingsRuleCustomDelays[encoded] == TimeInterval(48 * 3600))

        // Decreasing custom delay while active waits out existing 48h delay
        let lowerDelay = try engine.submit(
            .setSettingsRuleCustomDelay(rule: encoded, delaySeconds: 8 * 3600),
            at: baseTime.addingTimeInterval(5)
        )
        guard case let .queuedPending(lowerChange) = lowerDelay else {
            Issue.record("Expected lowering active custom delay to queue cooldown")
            return
        }
        #expect(lowerChange.readyAt.timeIntervalSince(lowerChange.requestedAt) == 48 * 3600)

        // Removing lock_value rule itself requires 48h
        let removeWebContent = try engine.submit(
            .removeBlockedSettingsItems([encoded]),
            at: baseTime.addingTimeInterval(10)
        )
        guard case let .queuedPending(webChange) = removeWebContent else {
            Issue.record("Expected removing custom-delayed rule to queue pending change")
            return
        }
        #expect(webChange.readyAt.timeIntervalSince(webChange.requestedAt) == 48 * 3600)

        // Removing parent master switches or disabling settings guard inherits 48h delay
        let removeContentPrivacy = try engine.submit(
            .removeBlockedSettingsItems(["lock_on:content & privacy"]),
            at: baseTime.addingTimeInterval(15)
        )
        guard case let .queuedPending(cpChange) = removeContentPrivacy else {
            Issue.record("Expected removing Content & Privacy master lock to queue pending change")
            return
        }
        #expect(cpChange.readyAt.timeIntervalSince(cpChange.requestedAt) == 48 * 3600)

        let removeActivity = try engine.submit(
            .removeBlockedSettingsItems(["lock_on:app & website activity"]),
            at: baseTime.addingTimeInterval(20)
        )
        guard case let .queuedPending(actChange) = removeActivity else {
            Issue.record("Expected removing App & Website Activity lock to queue pending change")
            return
        }
        #expect(actChange.readyAt.timeIntervalSince(actChange.requestedAt) == 48 * 3600)

        let disableGuard = try engine.submit(
            .setProtectSensitiveSettingsPanes(false),
            at: baseTime.addingTimeInterval(25)
        )
        guard case let .queuedPending(guardChange) = disableGuard else {
            Issue.record("Expected disabling settings tamper guard to queue pending change")
            return
        }
        #expect(guardChange.readyAt.timeIntervalSince(guardChange.requestedAt) == 48 * 3600)

        // Unrelated Screen Time rule keeps shorter Critical Default delay (4h)
        let removeDistance = try engine.submit(
            .removeBlockedSettingsItems(["lock_on:screen distance"]),
            at: baseTime.addingTimeInterval(30)
        )
        guard case let .queuedPending(distChange) = removeDistance else {
            Issue.record("Expected removing unrelated Screen Distance lock to queue pending change")
            return
        }
        #expect(distChange.readyAt.timeIntervalSince(distChange.requestedAt) == 4 * 3600)
    }

    @Test("Trap mode rules encode/parse cleanly and normalize targets")
    func trapCloseEncodingAndParsing() {
        let encoded = ShieldProtectionPolicy.encodeSettingsRule(target: "Sign Out", mode: .trapClose)
        #expect(encoded == "trap_close:sign out")
        #expect(ShieldProtectionPolicy.normalizeSettingsTarget(encoded) == "sign out")

        let parsed = ShieldProtectionPolicy.parseSettingsRule("  TRAP_CLOSE:Sign Out  ")
        #expect(parsed?.mode == .trapClose)
        #expect(parsed?.target == "sign out")
        #expect(parsed?.rawEntry == "trap_close:sign out")
    }

    @Test("Temporary Admin Window and custom switch delay enforce custom floor and re-lock immediately")
    func temporaryAdminWindowAndCustomDelayRules() throws {
        let baseTime = Date(timeIntervalSince1970: 1_800_000_000)
        var config = PolicyConfiguration.default
        config.shields.daemonProtectionEnabled = true

        var engine = PolicyEngine(
            configuration: config,
            cooldown: try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3600)
        )

        #expect(try engine.submit(.setDemoteAdminWhileLocked(true), at: baseTime).isApplied)
        #expect(engine.configuration.shields.effectiveDemoteAdmin(at: baseTime) == true)

        // Raising custom delay for temporary admin switch to 6h applies immediately
        #expect(try engine.submit(.setAdminPrivilegeCustomDelay(6 * 3600), at: baseTime).isApplied)
        #expect(engine.configuration.shields.adminPrivilegeCustomDelay == TimeInterval(6 * 3600))

        // Lowering custom delay queues behind critical cooldown using the current 6h delay floor
        let lowerOutcome = try engine.submit(.setAdminPrivilegeCustomDelay(900), at: baseTime.addingTimeInterval(5))
        guard case let .queuedPending(lowerChange) = lowerOutcome else {
            Issue.record("Expected lowering admin custom delay to queue behind cooldown")
            return
        }
        #expect(lowerChange.tier == .critical)
        #expect(lowerChange.readyAt.timeIntervalSince(lowerChange.requestedAt) == 6 * 3600)

        // Requesting a 30m Temporary Admin Window enforces the 6h custom floor (above 1h default critical floor)
        let windowReq = try engine.submit(.requestTemporaryAdminWindow(durationMinutes: 30), at: baseTime.addingTimeInterval(10))
        guard case let .queuedPending(windowChange) = windowReq else {
            Issue.record("Expected requesting temporary admin window to queue pending change")
            return
        }
        #expect(windowChange.tier == .critical)
        #expect(windowChange.readyAt.timeIntervalSince(windowChange.requestedAt) == 6 * 3600)

        _ = try engine.confirmPendingChange(id: windowChange.id, at: windowChange.readyAt.addingTimeInterval(10))
        let activeAt = windowChange.readyAt.addingTimeInterval(15)
        #expect(engine.configuration.shields.isTemporaryAdminWindowActive(at: activeAt) == true)
        #expect(engine.configuration.shields.effectiveDemoteAdmin(at: activeAt) == false)

        // Re-locking ends the window immediately
        #expect(try engine.submit(.endTemporaryAdminWindow, at: activeAt.addingTimeInterval(10)).isApplied)
        #expect(engine.configuration.shields.isTemporaryAdminWindowActive(at: activeAt.addingTimeInterval(10)) == false)
        #expect(engine.configuration.shields.effectiveDemoteAdmin(at: activeAt.addingTimeInterval(10)) == true)
    }

    @Test("YouTube 3-way mode, Plucky Lite parser, disk extension settings protection, and auto-managed browser policies")
    func youtubeModePluckyLiteAndAutoManagedBrowserRules() throws {
        let baseTime = Date(timeIntervalSince1970: 1_800_000_000)
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3600)
        )

        #expect(BrowserExtensionParser.parse("plucky lite")?.normalizedRule == "Plucky Lite")
        #expect(BrowserExtensionParser.knownExtensionIDs(for: "Plucky Lite") == [
            "mbiehjpcjnckjbpegnahbjgeddpmeigj",
            "chnpoommpdaincgmgkdgmgllfppffncf",
        ])

        #expect(try engine.submit(.setYouTubeMode(.moderate), at: baseTime).isApplied)
        #expect(engine.configuration.browserHardening.youtubeMode == .moderate)
        #expect(engine.configuration.browserHardening.strictYouTubeRestrict == false)
        #expect(engine.configuration.browserHardening.managedBrowsersEnabled == true)
        #expect(engine.configuration.browserHardening.hasAnyManagedBrowserRule == true)

        #expect(try engine.submit(.setYouTubeMode(.strict), at: baseTime).isApplied)
        #expect(engine.configuration.browserHardening.youtubeMode == .strict)
        #expect(engine.configuration.browserHardening.strictYouTubeRestrict == true)

        let loosenYT = try engine.submit(.setYouTubeMode(.unrestricted), at: baseTime.addingTimeInterval(5))
        guard case let .queuedPending(loosenYTChange) = loosenYT else {
            Issue.record("Expected lowering YouTube mode to queue behind standard cooldown")
            return
        }
        #expect(loosenYTChange.tier == .standard)

        #expect(try engine.submit(.setProtectForcedExtensionSettingsOnDisk(true), at: baseTime).isApplied)
        let unlockExtDisk = try engine.submit(.setProtectForcedExtensionSettingsOnDisk(false), at: baseTime.addingTimeInterval(5))
        guard case let .queuedPending(unlockExtChange) = unlockExtDisk else {
            Issue.record("Expected unlocking forced extension settings on disk to queue behind critical cooldown")
            return
        }
        #expect(unlockExtChange.tier == .critical)
    }
}

private extension ActionOutcome {
    var isApplied: Bool {
        if case .appliedImmediately = self { return true }
        return false
    }
}

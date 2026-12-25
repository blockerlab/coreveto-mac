import CorePolicy
import Foundation
import Testing

@Suite("Phase 2: Unified App Inbox, Audit Learning & Trust Rules")
struct Phase2UnifiedAppInboxTests {
    @Test("AppGroupKeyBuilder accepts dedicated developer/install folders and rejects broad or transient drop zones")
    func installFolderSafetyAndMegaPublisherDetection() {
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/opt/homebrew/Cellar/bazel/7.4.1/bin/bazel") == "/opt/homebrew/Cellar/bazel")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/opt/homebrew/Caskroom/iterm2/3.5.0/iTerm.app/Contents/MacOS/iTerm2") == "/opt/homebrew/Caskroom/iterm2")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Users/alice/Library/Caches/bazelisk/downloads/bazel") == "/Users/alice/Library/Caches/bazelisk")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Users/alice/Library/Caches/bazel-out/abc123/install/def/process-wrapper") == "/Users/alice/Library/Caches/bazel-out")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Users/alice/Library/Android/sdk/build-tools/35.0.0/aapt2") == "/Users/alice/Library/Android/sdk")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Users/alice/android-tools/jdk/bin/java") == "/Users/alice/android-tools")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Users/alice/.cargo/bin/rustc") == "/Users/alice/.cargo")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Applications/MyTool.app/Contents/MacOS/helper") == "/Applications/MyTool.app")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Users/alice/Library/Application Support/JetBrains/Toolbox/apps/GoLand/GoLand.app/Contents/MacOS/goland") == "/Users/alice/Library/Application Support/JetBrains")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Library/Application Support/Microsoft/EdgeUpdater/160.0/EdgeUpdater.app/Contents/MacOS/EdgeUpdater") == "/Library/Application Support/Microsoft")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Library/Google/GoogleSoftwareUpdate/GoogleSoftwareUpdate.bundle/Contents/MacOS/ksadmin") == "/Library/Google/GoogleSoftwareUpdate")
        #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: "/Users/alice/Library/Google/GoogleSoftwareUpdate/GoogleSoftwareUpdate.bundle/Contents/MacOS/ksadmin") == "/Users/alice/Library/Google/GoogleSoftwareUpdate")

        #expect(AppGroupKeyBuilder.isSafeInstallFolderRuleValue("/opt/homebrew/Cellar/bazel") == true)
        #expect(AppGroupKeyBuilder.isSafeInstallFolderRuleValue("/Users/alice/Library/Caches/bazelisk") == true)
        #expect(AppGroupKeyBuilder.isSafeInstallFolderRuleValue("/Users/alice/Library/Android/sdk") == true)
        #expect(AppGroupKeyBuilder.isSafeInstallFolderRuleValue("/Users/alice/android-tools") == true)
        #expect(AppGroupKeyBuilder.isSafeInstallFolderRuleValue("/Applications/MyTool.app") == true)
        #expect(AppGroupKeyBuilder.isSafeInstallFolderRuleValue("/Library/Application Support/Microsoft") == true)
        #expect(AppGroupKeyBuilder.isSafeInstallFolderRuleValue("/Library/Google/GoogleSoftwareUpdate") == true)
        #expect(AppGroupKeyBuilder.isSafeInstallFolderRuleValue("/Users/alice/Library/Google/GoogleSoftwareUpdate") == true)

        let unsafePaths = [
            "/",
            "/Applications",
            "/Library/Application Support",
            "/Library/Application Support/Apple/Foo",
            "/Library/Application Support/com.apple.foo/Bar",
            "/Users/alice",
            "/Users/alice/Downloads/foo",
            "/Users/alice/Desktop/foo",
            "/tmp/foo",
            "/private/var/tmp/foo",
            "/private/var/tmp/_bazel_alice/abc/install/def/bazel",
            "/Users/alice/Library/Android",
            "/Volumes/Installer/App.app/Contents/MacOS/App",
            "/opt/homebrew/bin/bazel",
            "/usr/local/bin/bazel",
            "/Applications/../tmp/foo",
        ]
        for path in unsafePaths {
            #expect(AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: path) == nil)
            #expect(AppGroupKeyBuilder.isSafeInstallFolderRuleValue(path) == false)
        }

        #expect(AppGroupKeyBuilder.isMegaPublisher(teamIdentifier: "EQHXZ8M8AW", signingIdentifier: "com.google.Chrome") == true)
        #expect(AppGroupKeyBuilder.isMegaPublisher(teamIdentifier: "UBF8T346G9", signingIdentifier: "com.microsoft.VSCode") == true)
        #expect(AppGroupKeyBuilder.isMegaPublisher(teamIdentifier: "2ZEFAR8TH3", signingIdentifier: "com.jetbrains.goland") == true)
        #expect(AppGroupKeyBuilder.isMegaPublisher(teamIdentifier: nil, signingIdentifier: "com.apple.dt.Xcode") == true)
        #expect(AppGroupKeyBuilder.isMegaPublisher(teamIdentifier: "INDIE12345", signingIdentifier: "com.indie.tool") == false)
    }

    @Test("NewAppGuardMode enforces tightening/loosening asymmetry across Audit Learning and Smart Quarantine")
    func newAppGuardModeStrictnessAsymmetry() throws {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        var engine = PolicyEngine(cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3_600))

        // off -> auditLearning -> delayBeforeLaunch -> lockCompletely apply immediately
        let toLearning = try engine.submit(.setNewAppGuardMode(.auditLearning, baselineApprovedApps: []), at: now)
        if case .appliedImmediately = toLearning {} else { Issue.record("Expected immediate tightening to auditLearning") }
        #expect(engine.configuration.appBlocker.newAppGuardMode == .auditLearning)
        #expect(engine.configuration.appBlocker.auditLearningEndsAt != nil)

        let toQuarantine = try engine.submit(.setNewAppGuardMode(.delayBeforeLaunch, baselineApprovedApps: []), at: now.addingTimeInterval(10))
        if case .appliedImmediately = toQuarantine {} else { Issue.record("Expected immediate tightening to delayBeforeLaunch") }
        #expect(engine.configuration.appBlocker.newAppGuardMode == .delayBeforeLaunch)
        #expect(engine.configuration.appBlocker.auditLearningEndsAt == nil)

        // delayBeforeLaunch -> auditLearning is a critical loosening step
        let stepDown = try engine.submit(.setNewAppGuardMode(.auditLearning, baselineApprovedApps: []), at: now.addingTimeInterval(20))
        if case let .queuedPending(change) = stepDown {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected critical cooldown when stepping down from delayBeforeLaunch to auditLearning")
        }
    }

    @Test("recordInboxEntry deduplicates helpers up to 16, caps Inbox at 128, preserves cooldown on repeat hits, and flags explicit-rule shadowing")
    func recordInboxEntryDeduplicationAndCooldownPreservation() throws {
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)
        var engine = PolicyEngine(cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3_600))
        _ = try engine.submit(.setNewAppGuardMode(.delayBeforeLaunch, baselineApprovedApps: []), at: t0)
        _ = try engine.submit(.addAlwaysBlockedApps(["com.explicit.shadowed"]), at: t0)
        _ = try engine.submit(.lockFocusSession(until: t0.addingTimeInterval(1_800)), at: t0)

        let initial = BlockedOrQuarantinedAppEntry(
            groupKey: "bundle:com.explicit.shadowed",
            displayName: "Shadowed",
            reasonTag: "New-App Guard",
            ruleBadge: "Quarantined",
            ruleExplanation: "Blocked by New-App Guard",
            wasDryRunAudit: false,
            isReversibleViaAllow: true,
            sampleExecutablePath: "/Applications/Shadowed.app/Contents/MacOS/Shadowed",
            bundleIdentifier: "com.explicit.shadowed",
            signingIdentifier: "com.explicit.shadowed",
            isValidCodeSignature: true,
            isTrustedSigningAuthority: true,
            firstSeenAt: t0,
            lastSeenAt: t0,
            readyToAllowAt: t0
        )
        engine.recordInboxEntry(initial, at: t0)
        #expect(engine.appInbox.count == 1)
        let firstReadyAt = engine.appInbox[0].readyToAllowAt
        // Respects Commitment Lock (1,800s > 900s)
        #expect(firstReadyAt == t0.addingTimeInterval(1_800))
        #expect(engine.appInbox[0].shadowedByExplicitRuleWarning != nil)

        // Repeat hits aggregate up to 16 unique helpers WITHOUT resetting readyToAllowAt
        for i in 1...20 {
            var repeatHit = initial
            repeatHit.sampleExecutablePath = "/Applications/Shadowed.app/Contents/Helpers/helper-\(i)"
            repeatHit.firstSeenAt = t0.addingTimeInterval(Double(i * 30))
            repeatHit.lastSeenAt = t0.addingTimeInterval(Double(i * 30))
            engine.recordInboxEntry(repeatHit, at: t0.addingTimeInterval(Double(i * 30)))
        }
        #expect(engine.appInbox.count == 1)
        #expect(engine.appInbox[0].hitCount == 21)
        #expect(engine.appInbox[0].helperExecutablePaths.count == BlockedOrQuarantinedAppEntry.maxHelperPaths)
        #expect(engine.appInbox[0].readyToAllowAt == firstReadyAt)

        // Inbox cap at 128 entries
        for i in 1...140 {
            let entry = BlockedOrQuarantinedAppEntry(
                groupKey: "binary:/tmp/tool-\(i)",
                displayName: "tool-\(i)",
                reasonTag: "New-App Guard",
                ruleBadge: "Quarantined",
                ruleExplanation: "Blocked",
                wasDryRunAudit: false,
                isReversibleViaAllow: true,
                sampleExecutablePath: "/tmp/tool-\(i)",
                firstSeenAt: t0.addingTimeInterval(Double(i)),
                lastSeenAt: t0.addingTimeInterval(Double(i)),
                readyToAllowAt: t0
            )
            engine.recordInboxEntry(entry, at: t0.addingTimeInterval(Double(i)))
        }
        #expect(engine.appInbox.count == 128)
    }

    @Test("approveInboxApp enforces anti-bypass on Audit Learning, credits elapsed quarantine cooldown, and validates mega-publishers & unsafe folders")
    func approveInboxAppLifecycleAndSafetyChecks() throws {
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)
        var engine = PolicyEngine(cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3_600))
        _ = try engine.submit(.setBlockEmbeddedWebViewApps(true), at: t0)
        _ = try engine.submit(.setNewAppGuardMode(.auditLearning, baselineApprovedApps: []), at: t0)

        let learningBazel = BlockedOrQuarantinedAppEntry(
            groupKey: "folder:/opt/homebrew/cellar/bazel",
            displayName: "bazel",
            reasonTag: "New-App Guard (Learning)",
            ruleBadge: "Would Block · Learning",
            ruleExplanation: "Dry-run Audit Learning hit",
            wasDryRunAudit: true,
            isReversibleViaAllow: true,
            sampleExecutablePath: "/opt/homebrew/Cellar/bazel/7.4.1/bin/bazel",
            teamIdentifier: "EQHXZ8M8AW",
            isValidCodeSignature: true,
            isTrustedSigningAuthority: true,
            firstSeenAt: t0,
            lastSeenAt: t0,
            readyToAllowAt: t0,
            canTrustInstallFolder: true,
            installFolderRoot: "/opt/homebrew/Cellar/bazel",
            requiresMegaPublisherWarning: true
        )
        engine.recordInboxEntry(learningBazel, at: t0)

        // Mega-publisher Team ID requires explicit confirmation
        #expect(throws: PolicyError.megaPublisherConfirmationRequired("EQHXZ8M8AW")) {
            _ = try engine.submit(.approveInboxApp(groupKey: learningBazel.groupKey, scope: .developerTeamID, confirmedMegaPublisher: false), at: t0)
        }

        // Even in Audit Learning, approving a Mega-Publisher Team ID requires Critical Cooldown (no instant zero-delay escalation)
        let megaQueued = try engine.submit(
            .approveInboxApp(groupKey: learningBazel.groupKey, scope: .developerTeamID, confirmedMegaPublisher: true),
            at: t0.addingTimeInterval(2)
        )
        if case let .queuedPending(megaChange) = megaQueued {
            #expect(megaChange.tier == .critical)
            #expect(abs(megaChange.readyAt.timeIntervalSince(t0.addingTimeInterval(2)) - 3_600) < 1)
            _ = try engine.cancelPendingChange(id: megaChange.id, at: t0.addingTimeInterval(3))
        } else {
            Issue.record("Expected Mega-Publisher Team ID approval to queue critical cooldown even in Audit Learning")
        }

        // Approving in Audit Learning applies immediately with overridesEmbeddedWebEngine == false (anti-bypass)
        let learningApproved = try engine.submit(
            .approveInboxApp(groupKey: learningBazel.groupKey, scope: .installFolder, confirmedMegaPublisher: false),
            at: t0.addingTimeInterval(5)
        )
        if case .appliedImmediately = learningApproved {} else { Issue.record("Expected immediate zero-delay learning approval") }
        #expect(engine.appInbox.isEmpty)
        let rule = try #require(engine.configuration.appBlocker.appTrustRules.first)
        #expect(rule.scope == .installFolder)
        #expect(rule.value == "/opt/homebrew/Cellar/bazel")
        #expect(rule.overridesEmbeddedWebEngine == false)

        // Add another learning entry, promote to Smart Quarantine -> entry rebases to active cooldown
        let secondLearning = BlockedOrQuarantinedAppEntry(
            groupKey: "bundle:com.indie.myide",
            displayName: "MyIDE",
            reasonTag: "New-App Guard (Learning)",
            ruleBadge: "Would Block · Learning",
            ruleExplanation: "Dry-run hit",
            wasDryRunAudit: true,
            isReversibleViaAllow: true,
            sampleExecutablePath: "/Applications/MyIDE.app/Contents/MacOS/MyIDE",
            bundleIdentifier: "com.indie.myide",
            signingIdentifier: "com.indie.myide",
            teamIdentifier: "INDIE12345",
            isValidCodeSignature: true,
            isTrustedSigningAuthority: true,
            firstSeenAt: t0,
            lastSeenAt: t0,
            readyToAllowAt: t0,
            canTrustInstallFolder: true,
            installFolderRoot: "/Applications/MyIDE.app",
            requiresMegaPublisherWarning: false
        )
        engine.recordInboxEntry(secondLearning, at: t0.addingTimeInterval(10))
        _ = try engine.submit(.setNewAppGuardMode(.delayBeforeLaunch, baselineApprovedApps: []), at: t0.addingTimeInterval(20))
        let rebased = try #require(engine.appInbox.first { $0.groupKey == "bundle:com.indie.myide" })
        #expect(rebased.wasDryRunAudit == false)
        #expect(rebased.ruleBadge == "Quarantined")
        #expect(rebased.readyToAllowAt == t0.addingTimeInterval(920))

        // Option A: Approving 2000s later ALWAYS requires a full active cooldown (900s .standard) from the moment Allow is clicked
        let queuedOutcome = try engine.submit(
            .approveInboxApp(groupKey: rebased.groupKey, scope: .bundleOrSigningID, confirmedMegaPublisher: false),
            at: t0.addingTimeInterval(2_000)
        )
        if case let .queuedPending(change) = queuedOutcome {
            let remaining = change.readyAt.timeIntervalSince(t0.addingTimeInterval(2_000))
            #expect(change.tier == .standard)
            #expect(abs(remaining - 900) < 1)
            _ = try engine.confirmPendingChange(id: change.id, at: t0.addingTimeInterval(2_901))
            #expect(engine.appInbox.isEmpty)
            #expect(engine.configuration.appBlocker.appTrustRules.contains { $0.canonicalKey == "bundle:com.indie.myide" })
        } else {
            Issue.record("Expected queuedPending with full active cooldown from request time")
        }

        // Batch learning approval must NOT bypass cooldown for quarantined entries in .delayBeforeLaunch
        let staleQuarantined = BlockedOrQuarantinedAppEntry(
            groupKey: "bundle:com.indie.staleapp",
            displayName: "StaleApp",
            reasonTag: "New-App Guard",
            ruleBadge: "Quarantined",
            ruleExplanation: "Quarantined earlier",
            wasDryRunAudit: false,
            isReversibleViaAllow: true,
            sampleExecutablePath: "/Applications/StaleApp.app/Contents/MacOS/StaleApp",
            bundleIdentifier: "com.indie.staleapp",
            signingIdentifier: "com.indie.staleapp",
            teamIdentifier: "INDIE12345",
            isValidCodeSignature: true,
            isTrustedSigningAuthority: true,
            firstSeenAt: t0,
            lastSeenAt: t0,
            readyToAllowAt: t0
        )
        engine.recordInboxEntry(staleQuarantined, at: t0)
        let batchNoOp = try engine.submit(
            .applyLearningInboxBatch(groupKeys: [staleQuarantined.groupKey], promoteToMode: nil),
            at: t0.addingTimeInterval(5_700)
        )
        if case .noOp = batchNoOp {} else {
            Issue.record("Expected applyLearningInboxBatch to refuse non-learning quarantined entry in delayBeforeLaunch")
        }
        #expect(engine.appInbox.contains { $0.groupKey == staleQuarantined.groupKey })

        // Unsafe install folder and non-reversible entries are rejected
        #expect(throws: PolicyError.unsafeInstallFolder("/Users/alice/Downloads")) {
            _ = try engine.submit(.addAppTrustRule(AppTrustRule(scope: .installFolder, value: "/Users/alice/Downloads", displayName: "Bad")), at: t0)
        }
        let nonReversible = BlockedOrQuarantinedAppEntry(
            groupKey: "bundle:com.tamper.tool",
            displayName: "Terminal",
            reasonTag: "Anti-Tamper Shield",
            ruleBadge: "Anti-Tamper Block",
            ruleExplanation: "Protected by Anti-Tamper Shield",
            wasDryRunAudit: false,
            isReversibleViaAllow: false,
            sampleExecutablePath: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            firstSeenAt: t0,
            lastSeenAt: t0,
            readyToAllowAt: t0
        )
        engine.recordInboxEntry(nonReversible, at: t0)
        #expect(throws: PolicyError.self) {
            _ = try engine.submit(.approveInboxApp(groupKey: nonReversible.groupKey, scope: .exactBinary, confirmedMegaPublisher: false), at: t0)
        }

        // Dismiss removes cleanly from active inbox and retains in recentlyDismissedInboxApps
        _ = try engine.submit(.dismissInboxApp(groupKey: nonReversible.groupKey), at: t0)
        #expect(!engine.appInbox.contains { $0.groupKey == nonReversible.groupKey })
        #expect(engine.recentlyDismissedInboxApps.contains { $0.groupKey == nonReversible.groupKey })

        // Reversible app can be approved straight from recentlyDismissedInboxApps
        var dismissEngine = PolicyEngine()
        _ = try dismissEngine.submit(.setNewAppGuardMode(.auditLearning, baselineApprovedApps: []), at: t0)
        let reversible = BlockedOrQuarantinedAppEntry(
            groupKey: "bundle:com.example.dismissed",
            displayName: "DismissedApp",
            reasonTag: "New-App Guard (Learning)",
            ruleBadge: "Would Block · Learning",
            ruleExplanation: "Learning",
            wasDryRunAudit: true,
            isReversibleViaAllow: true,
            sampleExecutablePath: "/Applications/DismissedApp.app/Contents/MacOS/DismissedApp",
            bundleIdentifier: "com.example.dismissed",
            signingIdentifier: "com.example.dismissed",
            isValidCodeSignature: true,
            isTrustedSigningAuthority: true,
            firstSeenAt: t0,
            lastSeenAt: t0,
            readyToAllowAt: t0
        )
        dismissEngine.recordInboxEntry(reversible, at: t0)
        _ = try dismissEngine.submit(.dismissInboxApp(groupKey: reversible.groupKey), at: t0)
        #expect(dismissEngine.recentlyDismissedInboxApps.contains { $0.groupKey == reversible.groupKey })

        _ = try dismissEngine.submit(.approveInboxApp(groupKey: reversible.groupKey, scope: .bundleOrSigningID, confirmedMegaPublisher: false), at: t0)
        #expect(!dismissEngine.recentlyDismissedInboxApps.contains { $0.groupKey == reversible.groupKey })
        #expect(dismissEngine.configuration.appBlocker.appTrustRules.contains { $0.canonicalKey == "bundle:com.example.dismissed" })
    }

    @Test("applyLearningInboxBatch approves learning items and promotes to Smart Quarantine, and legacy v1.1.1 JSON decodes cleanly")
    func batchLearningAndLegacyJSONCompatibility() throws {
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)
        var engine = PolicyEngine()
        _ = try engine.submit(.setNewAppGuardMode(.auditLearning, baselineApprovedApps: []), at: t0)

        let entry = BlockedOrQuarantinedAppEntry(
            groupKey: "bundle:com.dev.tool",
            displayName: "DevTool",
            reasonTag: "New-App Guard (Learning)",
            ruleBadge: "Would Block · Learning",
            ruleExplanation: "Learning",
            wasDryRunAudit: true,
            isReversibleViaAllow: true,
            sampleExecutablePath: "/Applications/DevTool.app/Contents/MacOS/DevTool",
            bundleIdentifier: "com.dev.tool",
            signingIdentifier: "com.dev.tool",
            isValidCodeSignature: true,
            isTrustedSigningAuthority: true,
            firstSeenAt: t0,
            lastSeenAt: t0,
            readyToAllowAt: t0
        )
        engine.recordInboxEntry(entry, at: t0)

        _ = try engine.submit(
            .applyLearningInboxBatch(groupKeys: [entry.groupKey], promoteToMode: .delayBeforeLaunch),
            at: t0.addingTimeInterval(30)
        )
        #expect(engine.appInbox.isEmpty)
        #expect(engine.configuration.appBlocker.newAppGuardMode == .delayBeforeLaunch)
        #expect(engine.configuration.appBlocker.appTrustRules.contains { $0.canonicalKey == "bundle:com.dev.tool" })

        // Verify revoking a trust rule works immediately
        let ruleID = try #require(engine.configuration.appBlocker.appTrustRules.first?.id)
        _ = try engine.submit(.removeAppTrustRule(id: ruleID), at: t0.addingTimeInterval(40))
        #expect(engine.configuration.appBlocker.appTrustRules.isEmpty)

        // Legacy JSON compatibility: strip Phase 2 keys from encoded PolicyEngine & DaemonSnapshot
        let encodedEngineData = try CoreGuardCodec.makeEncoder().encode(engine)
        var engineObj = try #require(try JSONSerialization.jsonObject(with: encodedEngineData) as? [String: Any])
        engineObj.removeValue(forKey: "appInbox")
        if var configObj = engineObj["configuration"] as? [String: Any],
           var appBlockerObj = configObj["appBlocker"] as? [String: Any]
        {
            appBlockerObj.removeValue(forKey: "appTrustRules")
            appBlockerObj.removeValue(forKey: "auditLearningWindowPreset")
            appBlockerObj.removeValue(forKey: "auditLearningEndsAt")
            configObj["appBlocker"] = appBlockerObj
            engineObj["configuration"] = configObj
        }
        let legacyEngineData = try JSONSerialization.data(withJSONObject: engineObj)
        let decodedEngine = try CoreGuardCodec.makeDecoder().decode(PolicyEngine.self, from: legacyEngineData)
        #expect(decodedEngine.appInbox.isEmpty)
        #expect(decodedEngine.configuration.appBlocker.appTrustRules.isEmpty)
        #expect(decodedEngine.configuration.appBlocker.auditLearningWindowPreset == .hours72)

        let snapshot = DaemonSnapshot(
            daemonVersion: "1.1.1",
            pid: 100,
            isRunningAsRoot: true,
            serverTimestamp: t0,
            engine: engine
        )
        let encodedSnapData = try CoreGuardCodec.makeEncoder().encode(snapshot)
        var snapObj = try #require(try JSONSerialization.jsonObject(with: encodedSnapData) as? [String: Any])
        snapObj.removeValue(forKey: "appInbox")
        let legacySnapData = try JSONSerialization.data(withJSONObject: snapObj)
        let decodedSnap = try CoreGuardCodec.makeDecoder().decode(DaemonSnapshot.self, from: legacySnapData)
        #expect(decodedSnap.appInbox.isEmpty)
    }

    @Test("Generic linker and single-word signing IDs (a.out, adb) are rejected for bundleOrSigningID rules and fall back to exactBinary")
    func genericUnsafeSigningIdentifiersRejected() throws {
        #expect(AppGroupKeyBuilder.isSafeBundleOrSigningIdentifier("a.out") == false)
        #expect(AppGroupKeyBuilder.isSafeBundleOrSigningIdentifier("adb") == false)
        #expect(AppGroupKeyBuilder.isSafeBundleOrSigningIdentifier("main") == false)
        #expect(AppGroupKeyBuilder.isSafeBundleOrSigningIdentifier("helper.bin") == false)
        #expect(AppGroupKeyBuilder.isSafeBundleOrSigningIdentifier("com.microsoft.VSCode") == true)
        #expect(AppGroupKeyBuilder.isSafeBundleOrSigningIdentifier("dev.kdrag0n.MacVirt") == true)

        let genericEntry = BlockedOrQuarantinedAppEntry(
            groupKey: "binary:/opt/tools/a.out",
            displayName: "gitlab-runner",
            reasonTag: "New-App Guard",
            ruleBadge: "Quarantined",
            ruleExplanation: "Blocked",
            wasDryRunAudit: false,
            isReversibleViaAllow: true,
            sampleExecutablePath: "/opt/tools/a.out",
            signingIdentifier: "a.out",
            isValidCodeSignature: true,
            isTrustedSigningAuthority: true,
            firstSeenAt: Date(),
            lastSeenAt: Date(),
            readyToAllowAt: Date()
        )
        #expect(genericEntry.recommendedAllowScope == .exactBinary)
        #expect(
            AppGroupKeyBuilder.computeGroupKey(
                executablePath: "/usr/local/bin/adb",
                signingIdentifier: "adb",
                bundleIdentifier: nil,
                isValidCodeSignature: true,
                isTrustedSigningAuthority: true
            ) == "binary:/usr/local/bin/adb"
        )

        var engine = PolicyEngine()
        #expect(throws: PolicyError.self) {
            _ = try engine.submit(
                .addAppTrustRule(AppTrustRule(scope: .bundleOrSigningID, value: "a.out", displayName: "gitlab-runner")),
                at: Date()
            )
        }
        engine.recordInboxEntry(genericEntry, at: Date())
        #expect(throws: PolicyError.self) {
            _ = try engine.submit(
                .approveInboxApp(groupKey: genericEntry.groupKey, scope: .bundleOrSigningID, confirmedMegaPublisher: false),
                at: Date()
            )
        }
    }

    @Test("pruneObsoleteSystemInboxEntries removes stale Apple SIP/CLT false positives while preserving third-party entries, and AuditEventKind exposes display titles")
    func pruneObsoleteSystemInboxEntriesAndAuditDisplayTitles() {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        var engine = PolicyEngine()
        let stalePaths = [
            "/System/Library/CoreServices/liquiddetectiond.app/liquiddetectiond",
            "/System/Library/PrivateFrameworks/MacinTalk.framework/PlugIns/MacinTalkAUSP.appex/Contents/MacOS/MacinTalkAUSP",
            "/usr/sbin/appleh16camerad",
            "/Library/Developer/CommandLineTools/usr/bin/swift-frontend",
            "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/PlugIns/CacheDeleteExtension.appex/Contents/MacOS/CacheDeleteExtension",
        ]
        for (idx, path) in stalePaths.enumerated() {
            engine.recordInboxEntry(
                BlockedOrQuarantinedAppEntry(
                    groupKey: "stale:\(idx)",
                    displayName: "stale\(idx)",
                    reasonTag: "Anti-Tamper Shield",
                    ruleBadge: "Anti-Tamper Block",
                    ruleExplanation: "stale",
                    wasDryRunAudit: false,
                    isReversibleViaAllow: false,
                    sampleExecutablePath: path,
                    firstSeenAt: now,
                    lastSeenAt: now,
                    readyToAllowAt: now
                ),
                at: now
            )
        }
        engine.recordInboxEntry(
            BlockedOrQuarantinedAppEntry(
                groupKey: "bundle:com.example.thirdparty",
                displayName: "ThirdParty",
                reasonTag: "New-App Guard",
                ruleBadge: "Quarantined",
                ruleExplanation: "legit quarantine",
                wasDryRunAudit: false,
                isReversibleViaAllow: true,
                sampleExecutablePath: "/Applications/ThirdParty.app/Contents/MacOS/ThirdParty",
                firstSeenAt: now,
                lastSeenAt: now,
                readyToAllowAt: now
            ),
            at: now
        )

        let pruned = engine.pruneObsoleteSystemInboxEntries()
        #expect(pruned == stalePaths.count)
        #expect(engine.appInbox.count == 1)
        #expect(engine.appInbox.first?.groupKey == "bundle:com.example.thirdparty")

        #expect(AuditEventKind.appliedImmediately.displayTitle == "Applied")
        #expect(AuditEventKind.queuedPending.displayTitle == "Queued")
        #expect(AuditEventKind.confirmedPending.displayTitle == "Confirmed")
        #expect(AuditEventKind.overriddenWithPasscode.displayTitle == "Passcode Override")
        #expect(AuditEventKind.overrideFailedInvalidPasscode.displayTitle == "Invalid Passcode")
        #expect(AuditEventKind.cancelledPending.displayTitle == "Cancelled")
        #expect(AuditEventKind.expiredPending.displayTitle == "Expired")
        #expect(AuditEventKind.tamperDefended.displayTitle == "Tamper Defended")
        #expect(AuditEventKind.uninstallAuthorized.displayTitle == "Uninstall Authorized")
    }
}

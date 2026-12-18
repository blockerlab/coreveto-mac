import CorePolicy
import Foundation
import Testing

@Suite("Phase 4: Balanced/Strict CLI Shield & Update-Friendly App Protector")
struct Phase4SelfProtectionAndUpdaterTests {
    @Test("Backward-compatible decoding defaults CLISelfProtectionLevel to balanced and decodes legacy ProtectedAppEntry JSON")
    func legacyCodableDecodingDefaults() throws {
        var config = PolicyConfiguration.default
        config.shields.cliSelfProtectionLevel = .strict

        let configData = try JSONEncoder().encode(config)
        var configJSON = try #require(JSONSerialization.jsonObject(with: configData) as? [String: Any])
        if var shieldsDict = configJSON["shields"] as? [String: Any] {
            shieldsDict.removeValue(forKey: "cliSelfProtectionLevel")
            configJSON["shields"] = shieldsDict
        }
        let legacyConfigData = try JSONSerialization.data(withJSONObject: configJSON)
        let decodedConfig = try JSONDecoder().decode(PolicyConfiguration.self, from: legacyConfigData)
        #expect(decodedConfig.shields.cliSelfProtectionLevel == .balanced)
        #expect(PolicyConfiguration.recommendedHardened.shields.cliSelfProtectionLevel == .balanced)

        // Legacy ProtectedAppEntry JSON missing Phase 4 fields decodes safely
        let legacyAppJSON = """
        {
            "bundleIdentifier": "com.example.App",
            "displayName": "ExampleApp",
            "bundlePath": "/Applications/ExampleApp.app",
            "protectBundleImmutable": true
        }
        """
        let decodedApp = try JSONDecoder().decode(ProtectedAppEntry.self, from: Data(legacyAppJSON.utf8))
        #expect(decodedApp.bundleIdentifier == "com.example.App")
        #expect(decodedApp.protectBundleImmutable == true)
        #expect(decodedApp.updateWindowUntil == nil)
        #expect(decodedApp.pinnedTeamID == nil)
        #expect(decodedApp.lastUpdateVerificationWarning == nil)

        // Empty strings for optional fields normalize to nil
        let normalizedApp = ProtectedAppEntry(
            bundleIdentifier: "com.example.App",
            displayName: "ExampleApp",
            bundlePath: "/Applications/ExampleApp.app",
            pinnedTeamID: "   ",
            lastUpdateVerificationWarning: " "
        )
        #expect(normalizedApp.pinnedTeamID == nil)
        #expect(normalizedApp.lastUpdateVerificationWarning == nil)
    }

    @Test("CLISelfProtectionLevel tightens immediately to strict and queues balanced downgrade behind Critical Cooldown")
    func cliSelfProtectionLevelCooldownRules() throws {
        let start = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: try CooldownSettings(standardDelay: 60, criticalMinimumDelay: 600),
            passcodeDigest: nil
        )
        #expect(engine.configuration.shields.cliSelfProtectionLevel == .balanced)

        // Same value -> noOp
        let noOpOutcome = try engine.submit(.setCLISelfProtectionLevel(.balanced), at: start)
        if case .noOp = noOpOutcome { } else {
            Issue.record("Expected same CLI protection level to be noOp")
        }

        // Balanced -> Strict applies immediately
        let escalate = try engine.submit(.setCLISelfProtectionLevel(.strict), at: start)
        guard case .appliedImmediately = escalate else {
            Issue.record("Expected raising CLI shield to .strict to apply immediately")
            return
        }
        #expect(engine.configuration.shields.cliSelfProtectionLevel == .strict)

        // Strict -> Balanced requires Critical Cooldown
        let downgrade = try engine.submit(.setCLISelfProtectionLevel(.balanced), at: start)
        guard case let .queuedPending(change) = downgrade else {
            Issue.record("Expected lowering CLI shield to .balanced to require cooldown")
            return
        }
        #expect(change.tier == .critical)
        #expect(engine.configuration.shields.cliSelfProtectionLevel == .strict)

        _ = try engine.confirmPendingChange(id: change.id, at: start.addingTimeInterval(600))
        #expect(engine.configuration.shields.cliSelfProtectionLevel == .balanced)

        // Backup import restores cliSelfProtectionLevel accurately (immediate up, queued down)
        var strictTarget = PolicyConfiguration.recommendedHardened
        strictTarget.shields.cliSelfProtectionLevel = .strict
        let backup = CoreGuardBackupPayload(
            exportedAt: start,
            configuration: strictTarget,
            cooldown: engine.cooldown
        )
        _ = engine.importBackup(backup, at: start.addingTimeInterval(601))
        #expect(engine.configuration.shields.cliSelfProtectionLevel == .strict)
    }

    @Test("ProtectedAppEntry update windows use Standard Delay, re-lock immediately on end, preserve pinned Team ID, and strip on backup import")
    func protectedAppUpdateWindowAndSignatureState() throws {
        let t0 = Date(timeIntervalSince1970: 1_760_100_000)
        var engine = PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: try CooldownSettings(standardDelay: 120, criticalMinimumDelay: 1_800),
            passcodeDigest: nil
        )

        let updateFriendlyApp = ProtectedAppEntry(
            bundleIdentifier: "com.friendly.Updater",
            displayName: "FriendlyApp",
            bundlePath: "/Applications/FriendlyApp.app",
            protectBundleImmutable: false
        )
        let immutableApp = ProtectedAppEntry(
            bundleIdentifier: "com.locked.Tool",
            displayName: "LockedTool",
            bundlePath: "/Applications/LockedTool.app",
            protectBundleImmutable: true
        )
        _ = try engine.submit(.protectApp(updateFriendlyApp), at: t0)
        _ = try engine.submit(.protectApp(immutableApp), at: t0)

        // Requesting an update window on an Update-Friendly app is a no-op
        let friendlyReq = try engine.submit(.requestProtectedAppUpdateWindow(id: updateFriendlyApp.id, durationMinutes: 15), at: t0)
        if case .noOp = friendlyReq { } else {
            Issue.record("Expected update window request on Update-Friendly app to be noOp")
        }

        // Requesting an update window on a Full-Bundle-Locked app queues behind Standard Delay
        let openReq = try engine.submit(.requestProtectedAppUpdateWindow(id: immutableApp.id, durationMinutes: 15), at: t0)
        guard case let .queuedPending(openChange) = openReq else {
            Issue.record("Expected update window request to queue under Standard Cooldown")
            return
        }
        #expect(openChange.tier == .standard)
        #expect(PolicyAction.requestProtectedAppUpdateWindow(id: immutableApp.id, durationMinutes: 15).tighteningDeferredTier == .standard)

        // Daemon pins initial Team ID while still locked
        let pinChanged = engine.recordProtectedAppSignatureState(
            id: immutableApp.id,
            pinnedTeamID: "TEAMABC123",
            clearExpiredUpdateWindow: false,
            verificationWarning: nil,
            shouldUpdateWarning: false
        )
        #expect(pinChanged == true)

        // Confirm update window after 120s Standard Delay (duration clamped to 5...60)
        let tOpen = t0.addingTimeInterval(120)
        _ = try engine.confirmPendingChange(id: openChange.id, at: tOpen)
        let openedEntry = try #require(engine.configuration.resourceProtection.protectedApps.first(where: { $0.id == immutableApp.id }))
        #expect(openedEntry.isUpdateWindowActive(at: tOpen) == true)
        #expect(openedEntry.isUpdateWindowActive(at: tOpen.addingTimeInterval(15 * 60 + 1)) == false)
        #expect(openedEntry.pinnedTeamID == "TEAMABC123")

        // Duration clamping check (5 min min, 60 min max)
        let clampHighReq = try engine.submit(.requestProtectedAppUpdateWindow(id: immutableApp.id, durationMinutes: 240), at: tOpen.addingTimeInterval(1))
        guard case let .queuedPending(clampChange) = clampHighReq else {
            Issue.record("Expected extending update window to queue")
            return
        }
        let tExtended = tOpen.addingTimeInterval(125)
        _ = try engine.confirmPendingChange(id: clampChange.id, at: tExtended)
        let extendedEntry = try #require(engine.configuration.resourceProtection.protectedApps.first(where: { $0.id == immutableApp.id }))
        #expect(Int(round(extendedEntry.updateWindowRemainingSeconds(at: tExtended) / 60)) == 60)

        // Re-Lock Now (endProtectedAppUpdateWindow) applies immediately and clears updateWindowUntil
        let relockOutcome = try engine.submit(.endProtectedAppUpdateWindow(id: immutableApp.id), at: tExtended.addingTimeInterval(10))
        guard case .appliedImmediately = relockOutcome else {
            Issue.record("Expected endProtectedAppUpdateWindow to apply immediately")
            return
        }
        let relockedEntry = try #require(engine.configuration.resourceProtection.protectedApps.first(where: { $0.id == immutableApp.id }))
        #expect(relockedEntry.updateWindowUntil == nil)
        #expect(relockedEntry.isUpdateWindowActive(at: tExtended.addingTimeInterval(10)) == false)
        #expect(relockedEntry.pinnedTeamID == "TEAMABC123")

        // Submitting .protectApp with updated mode to Update-Friendly preserves pinnedTeamID while queuing downgrade
        var toggledDown = immutableApp
        toggledDown.protectBundleImmutable = false
        let downgradeMode = try engine.submit(.protectApp(toggledDown), at: tExtended.addingTimeInterval(20))
        guard case let .queuedPending(modeChange) = downgradeMode else {
            Issue.record("Expected switching Full Bundle Lock -> Update-Friendly to wait out Critical Cooldown")
            return
        }
        #expect(modeChange.tier == .critical)
        _ = try engine.confirmPendingChange(id: modeChange.id, at: tExtended.addingTimeInterval(1_820))
        var toggleBackUp = immutableApp
        toggleBackUp.protectBundleImmutable = true
        _ = try engine.submit(.protectApp(toggleBackUp), at: tExtended.addingTimeInterval(1_825))
        let backUpEntry = try #require(engine.configuration.resourceProtection.protectedApps.first(where: { $0.id == immutableApp.id }))
        #expect(backUpEntry.pinnedTeamID == "TEAMABC123")

        // Backup import strips stale active updateWindowUntil so restored backups lock immediately
        var backupConfig = PolicyConfiguration.default
        backupConfig.resourceProtection.protectedApps = [
            ProtectedAppEntry(
                bundleIdentifier: "com.backup.App",
                displayName: "BackupApp",
                bundlePath: "/Applications/BackupApp.app",
                protectBundleImmutable: true,
                updateWindowUntil: t0.addingTimeInterval(9_999)
            ),
        ]
        var freshEngine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings(), passcodeDigest: nil)
        _ = freshEngine.importBackup(CoreGuardBackupPayload(exportedAt: t0, configuration: backupConfig, cooldown: try CooldownSettings()), at: t0)
        let importedApp = try #require(freshEngine.configuration.resourceProtection.protectedApps.first)
        #expect(importedApp.updateWindowUntil == nil)
    }

    @Test("TamperProtectionTier applies Standard/Strict immediately without auto-demoting admins and enforces Critical cooldown + Commitment Lock on step-down/off")
    func tamperProtectionTierAsymmetryAndAdminOptInPreservation() throws {
        var engine = PolicyEngine()
        let t0 = Date(timeIntervalSince1970: 1_760_200_000)
        _ = try engine.submit(.setPasscode(newPasscode: "tamper-secret-7", currentPasscode: nil), at: t0)

        // 1. Standard applies 3 core shields immediately, keeps CLI Balanced, and leaves demoteAdminWhileLocked false
        let stdOutcome = try engine.submit(.setTamperProtectionTier(.standard), at: t0.addingTimeInterval(1))
        guard case .appliedImmediately = stdOutcome else {
            Issue.record("Expected immediate apply for Standard tamper protection")
            return
        }
        #expect(engine.configuration.shields.effectiveTamperProtectionTier == .standard)
        #expect(engine.configuration.shields.daemonProtectionEnabled == true)
        #expect(engine.configuration.shields.systemTimeAndAuthProtectionEnabled == true)
        #expect(engine.configuration.shields.lockEnforcementFilesImmutable == true)
        #expect(engine.configuration.shields.cliSelfProtectionLevel == .balanced)
        #expect(engine.configuration.shields.blockTerminalAndActivityMonitorWhenLocked == false)
        #expect(engine.configuration.shields.demoteAdminWhileLocked == false)

        // 2. Strict escalates immediately while still keeping demoteAdminWhileLocked opt-in false
        let strictOutcome = try engine.submit(.setTamperProtectionTier(.strict), at: t0.addingTimeInterval(2))
        guard case .appliedImmediately = strictOutcome else {
            Issue.record("Expected immediate escalation to Strict tamper protection")
            return
        }
        #expect(engine.configuration.shields.effectiveTamperProtectionTier == .strict)
        #expect(engine.configuration.shields.cliSelfProtectionLevel == .strict)
        #expect(engine.configuration.shields.blockTerminalAndActivityMonitorWhenLocked == true)
        #expect(engine.configuration.shields.demoteAdminWhileLocked == false)

        // 3. Stepping down Strict -> Standard queues 1 Critical cooldown and preserves Standard shields
        let stepDownOutcome = try engine.submit(.setTamperProtectionTier(.standard), at: t0.addingTimeInterval(3))
        guard case let .queuedPending(stepDownChange) = stepDownOutcome else {
            Issue.record("Expected Critical cooldown stepping down Strict -> Standard")
            return
        }
        #expect(stepDownChange.tier == .critical)
        try engine.confirmPendingChange(id: stepDownChange.id, at: stepDownChange.readyAt)
        #expect(engine.configuration.shields.effectiveTamperProtectionTier == .standard)
        #expect(engine.configuration.shields.blockTerminalAndActivityMonitorWhenLocked == false)
        #expect(engine.configuration.shields.cliSelfProtectionLevel == .balanced)

        // 4. Turning .off when user opted into demoteAdminWhileLocked queues 1 Critical cooldown naming Standard-User Lock, respects Commitment Lock, and supports override
        _ = try engine.submit(.setDemoteAdminWhileLocked(true), at: stepDownChange.readyAt.addingTimeInterval(5))
        let lockUntil = stepDownChange.readyAt.addingTimeInterval(86_400)
        _ = try engine.submit(.lockFocusSession(until: lockUntil), at: stepDownChange.readyAt.addingTimeInterval(6))

        let offOutcome = try engine.submit(.setTamperProtectionTier(.off), at: stepDownChange.readyAt.addingTimeInterval(10))
        guard case let .queuedPending(offChange) = offOutcome else {
            Issue.record("Expected Critical cooldown for turning off Tamper Protection")
            return
        }
        #expect(offChange.tier == .critical)
        #expect(offChange.readyAt >= lockUntil)
        #expect(offChange.mutation.summary == "Turn Off Tamper Protection & Standard-User Lock")

        #expect(throws: PolicyError.self) {
            try engine.confirmPendingChange(id: offChange.id, at: stepDownChange.readyAt.addingTimeInterval(15_000))
        }
        try engine.overridePendingChange(id: offChange.id, passcode: "tamper-secret-7", at: stepDownChange.readyAt.addingTimeInterval(15))
        #expect(engine.configuration.shields.effectiveTamperProtectionTier == .off)
        #expect(engine.configuration.shields.hasAnyTamperShieldActive == false)
        #expect(engine.configuration.shields.demoteAdminWhileLocked == false)
        #expect(engine.configuration.shields.temporaryAdminWindowUntil == nil)
    }
}

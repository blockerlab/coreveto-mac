import Foundation
import Testing
@testable import CorePolicy

@Suite("Batch M1: Policy & Cooldown Hardening")
struct BatchM1PolicyHardeningTests {
    @Test(".protectApp rejects non-.app paths and actively blocked targets, and never strips blocklists")
    func protectAppValidationAndBlocklistPreservation() throws {
        var config = PolicyConfiguration.recommendedHardened
        config.appBlocker.blockedAppIdentifiers = ["com.google.Chrome", "com.evil.blocked"]
        config.appBlocker.alwaysBlockedAppIdentifiers = ["org.mozilla.firefox"]
        var engine = PolicyEngine(configuration: config)

        let badPathEntry = ProtectedAppEntry(
            bundleIdentifier: "com.example.Root",
            displayName: "BadPath",
            bundlePath: "/Applications",
            protectBundleImmutable: true
        )
        #expect(throws: PolicyError.unsafeProtectedFolderPath("/Applications")) {
            _ = try engine.submit(.protectApp(badPathEntry))
        }
        #expect(engine.configuration.resourceProtection.protectedApps.isEmpty)

        let tmpPathEntry = ProtectedAppEntry(
            bundleIdentifier: "com.example.Tmp",
            displayName: "TmpApp",
            bundlePath: "/tmp/TmpApp.app",
            protectBundleImmutable: true
        )
        #expect(throws: PolicyError.unsafeProtectedFolderPath("/tmp/TmpApp.app")) {
            _ = try engine.submit(.protectApp(tmpPathEntry))
        }
        #expect(engine.configuration.resourceProtection.protectedApps.isEmpty)

        // Attempt to protect an actively blocked browser must fail and NEVER strip it from blocklists.
        let blockedBrowser = ProtectedAppEntry(
            bundleIdentifier: "com.google.Chrome",
            displayName: "Google Chrome",
            bundlePath: "/Applications/Google Chrome.app",
            protectBundleImmutable: true
        )
        do {
            _ = try engine.submit(.protectApp(blockedBrowser))
            Issue.record("Expected protectedTargetCannotBeBlocked error")
        } catch let error as PolicyError {
            guard case .protectedTargetCannotBeBlocked = error else {
                Issue.record("Unexpected PolicyError: \(error)")
                return
            }
        }
        #expect(engine.configuration.resourceProtection.protectedApps.isEmpty)
        #expect(engine.configuration.appBlocker.blockedAppIdentifiers.contains("com.google.Chrome"))

        // Protecting an allowed legitimate .app succeeds without stripping existing blocklists.
        let safeApp = ProtectedAppEntry(
            bundleIdentifier: "com.example.SafeTool",
            displayName: "SafeTool",
            bundlePath: "/Applications/SafeTool.app",
            protectBundleImmutable: true
        )
        _ = try engine.submit(.protectApp(safeApp))
        #expect(engine.configuration.resourceProtection.protectedApps.count == 1)
        #expect(engine.configuration.appBlocker.blockedAppIdentifiers.contains("com.evil.blocked"))
        #expect(engine.configuration.appBlocker.alwaysBlockedAppIdentifiers.contains("org.mozilla.firefox"))
    }

    @Test("App approvals and trust rules enforce Critical Cooldown & Commitment Lock for WebView apps, browsers, and mega-publishers")
    func approvalAndTrustRuleCooldownAndLockGating() throws {
        let baseNow = Date(timeIntervalSince1970: 1_750_000_000)
        var config = PolicyConfiguration.recommendedHardened
        config.appBlocker.newAppGuardMode = .off
        config.appBlocker.lockedUntil = baseNow.addingTimeInterval(86_400)
        config.browserHardening.blockEmbeddedWebViewApps = true
        var engine = PolicyEngine(
            configuration: config,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3_600)
        )

        // Browser via .approveNewApp cannot bypass even when newAppGuardMode == .off
        let browserRes = try engine.submit(.approveNewApp(identifier: "org.mozilla.firefox", isBrowserOrWebEngine: true), at: baseNow)
        if case let .queuedPending(change) = browserRes {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected queuedPending(.critical) for browser under .off mode")
        }

        // Mega-publisher (.developerTeamID) requires explicit confirmation when approving via Inbox,
        // and queues critical cooldown on direct .addAppTrustRule.
        engine.recordInboxEntry(
            BlockedOrQuarantinedAppEntry(
                groupKey: "team:UBF8T346G9",
                displayName: "Microsoft Tool",
                reasonTag: "New App Guard",
                ruleBadge: "Quarantined",
                ruleExplanation: "Pending approval",
                wasDryRunAudit: true,
                isReversibleViaAllow: true,
                isBrowserOrWebEngine: false,
                sampleExecutablePath: "/Applications/Microsoft Tool.app/Contents/MacOS/Tool",
                bundleIdentifier: "com.microsoft.Tool",
                signingIdentifier: "com.microsoft.Tool",
                teamIdentifier: "UBF8T346G9",
                cdHashHex: "deadbeef01",
                isValidCodeSignature: true,
                isTrustedSigningAuthority: true,
                firstSeenAt: baseNow,
                lastSeenAt: baseNow,
                readyToAllowAt: baseNow
            ),
            at: baseNow
        )
        #expect(throws: PolicyError.megaPublisherConfirmationRequired("UBF8T346G9")) {
            _ = try engine.submit(
                .approveInboxApp(groupKey: "team:UBF8T346G9", scope: .developerTeamID, confirmedMegaPublisher: false),
                at: baseNow
            )
        }
        let megaRule = AppTrustRule(
            scope: .developerTeamID,
            value: "UBF8T346G9",
            displayName: "Microsoft",
            approvedAt: baseNow
        )
        let megaRes = try engine.submit(.addAppTrustRule(megaRule), at: baseNow)
        if case let .queuedPending(change) = megaRes {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected critical cooldown for mega-publisher .addAppTrustRule")
        }

        // Exact binary trust rule is gated by critical cooldown + commitment lock
        let exactRule = AppTrustRule(
            scope: .exactBinary,
            value: "cdhash:deadbeef01",
            displayName: "Exact",
            approvedAt: baseNow
        )
        let exactPending = try engine.submit(.addAppTrustRule(exactRule), at: baseNow)
        if case let .queuedPending(change) = exactPending {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected critical cooldown for .addAppTrustRule under commitment lock")
        }

        // Embedded WebView inbox entry under .off + lock requires critical cooldown/lock instead of instant allow
        engine.recordInboxEntry(
            BlockedOrQuarantinedAppEntry(
                groupKey: "path:/Applications/CustomViewer.app",
                displayName: "CustomViewer",
                reasonTag: "Embedded WebView",
                ruleBadge: "Web Engine",
                ruleExplanation: "Contains WebKit/Electron",
                wasDryRunAudit: false,
                isReversibleViaAllow: true,
                isBrowserOrWebEngine: true,
                sampleExecutablePath: "/Applications/CustomViewer.app/Contents/MacOS/CustomViewer",
                bundleIdentifier: "com.example.CustomViewer",
                cdHashHex: "cafe0123",
                isValidCodeSignature: true,
                isTrustedSigningAuthority: true,
                firstSeenAt: baseNow,
                lastSeenAt: baseNow,
                readyToAllowAt: baseNow.addingTimeInterval(3_600)
            ),
            at: baseNow
        )

        let webViewInboxRes = try engine.submit(
            .approveInboxApp(groupKey: "path:/Applications/CustomViewer.app", scope: .bundleOrSigningID, confirmedMegaPublisher: false),
            at: baseNow
        )
        if case let .queuedPending(change) = webViewInboxRes {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected queuedPending(.critical) for embedded webview inbox approval under lock")
        }
    }

    @Test("importBackup preserves trusted rules before enabling .lockCompletely mode")
    func importBackupPreservesTrustRulesUnderLockCompletely() throws {
        var exportedConfig = PolicyConfiguration.recommendedHardened
        exportedConfig.appBlocker.newAppGuardMode = .lockCompletely
        let rule = AppTrustRule(
            scope: .bundleOrSigningID,
            value: "com.example.LegitTool",
            displayName: "LegitTool"
        )
        exportedConfig.appBlocker.appTrustRules = [rule]

        var targetEngine = PolicyEngine(configuration: .recommendedHardened)
        let backup = CoreGuardBackupPayload(
            exportedAt: Date(),
            configuration: exportedConfig,
            cooldown: targetEngine.cooldown
        )
        _ = targetEngine.importBackup(backup, at: Date())

        #expect(targetEngine.configuration.appBlocker.newAppGuardMode == .lockCompletely)
        #expect(targetEngine.configuration.appBlocker.appTrustRules.contains { $0.value == "com.example.LegitTool" })
    }

    @Test("Cross-reboot backward/forward clock tamper freezes offline cooldown confirmation until online verification")
    func clockTamperAndOfflineVerificationFreeze() throws {
        let baseWall = Date(timeIntervalSince1970: 1_750_000_000)
        var engine = PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3_600)
        )
        // Queue a pending loosening action (dropping standardDelay from 900 -> 600)
        let res = try engine.submit(.setStandardDelay(600), at: baseWall)
        guard case let .queuedPending(change) = res else {
            Issue.record("Expected queuedPending change")
            return
        }

        // First anchor at t0 wall=baseWall, mono=100s
        _ = engine.defendClockTamper(wallNow: baseWall, continuousSeconds: 100, bootSessionID: "boot-A")

        // Rebooted with wall clock wound backward by 10 hours (boot-B, mono reset to 20s)
        let tamperedWall = baseWall.addingTimeInterval(-36_000)
        let detected = engine.defendClockTamper(wallNow: tamperedWall, continuousSeconds: 20, bootSessionID: "boot-B")
        #expect(detected != nil)
        #expect(engine.monotonicClockAnchor?.pendingOnlineClockVerification == true)

        // Even if attacker jumps wall clock +2 days into the future offline, effectiveVerificationNow stays frozen!
        let fakeFutureWall = baseWall.addingTimeInterval(172_800)
        do {
            _ = try engine.confirmPendingChange(id: change.id, at: fakeFutureWall)
            Issue.record("Expected cooldownNotElapsed while pendingOnlineClockVerification == true")
        } catch let error as PolicyError {
            guard case .cooldownNotElapsed = error else {
                Issue.record("Unexpected PolicyError: \(error)")
                return
            }
        }

        // Online clock verification once local wall returns to real time (after cooldown elapsed) clears freeze
        // and allows confirmation cleanly.
        let realPastCooldown = change.readyAt.addingTimeInterval(600)
        _ = engine.applyOnlineClockVerification(
            consensusUtc: realPastCooldown,
            localWallNow: realPastCooldown
        )
        #expect(engine.monotonicClockAnchor?.pendingOnlineClockVerification == false)

        // Now confirmation succeeds with real consensus verification complete
        let confirmed = try engine.confirmPendingChange(id: change.id, at: realPastCooldown)
        #expect(confirmed.summary.isEmpty == false)
        #expect(engine.cooldown.standardDelay == 600)
    }
}

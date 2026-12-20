import CorePolicy
import Darwin
import Foundation
import os
import Testing
@testable import coreguardd

private final class M3MockProcessController: ProcessControlling, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock(initialState: ([RunningProcessInfo](), [(Int32, pid_t)]()))

    var processes: [RunningProcessInfo] {
        get { lock.withLock { $0.0 } }
        set { lock.withLock { $0.0 = newValue } }
    }

    var signals: [(Int32, pid_t)] {
        lock.withLock { $0.1 }
    }

    func listRunningProcesses() -> [RunningProcessInfo] {
        lock.withLock { $0.0 }
    }

    @discardableResult
    func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool {
        lock.withLock { $0.1.append((signal, pid)) }
        return true
    }

    @discardableResult
    func sendSignal(_ signal: Int32, to pid: pid_t, expectedStartSec: UInt64?, expectedStartUsec: UInt64?) -> Bool {
        sendSignal(signal, to: pid)
    }
}

@Suite("Batch M3: InstallWindow, DeveloperWorkspaces & SafeSelfUpdate Enforcement")
struct BatchM3EnforcementTests {
    @Test("ProcessEnforcer honors InstallWindow and DeveloperWorkspaces for Tier-6 only while still enforcing quarantine & explicit blocks")
    func installWindowAndDeveloperWorkspacesEnforcement() {
        let controller = M3MockProcessController()
        let now = Date(timeIntervalSince1970: 1_750_000_000)

        let devBinaryClean = RunningProcessInfo(
            pid: 901,
            executablePath: "/Users/alice/Projects/coreguard/build/MyTool",
            processName: "MyTool",
            hasValidCodeSignature: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            hardlinkCount: 1,
            hasQuarantineXattr: false
        )
        let devBinaryQuarantined = RunningProcessInfo(
            pid: 902,
            executablePath: "/Users/alice/Projects/coreguard/build/DownloadedTool",
            processName: "DownloadedTool",
            hasValidCodeSignature: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            hardlinkCount: 1,
            hasQuarantineXattr: true
        )
        let newUnknownApp = RunningProcessInfo(
            pid: 903,
            executablePath: "/Applications/NewInstaller.app/Contents/MacOS/NewInstaller",
            processName: "NewInstaller",
            bundleIdentifier: "com.example.newinstaller",
            signingIdentifier: "com.example.newinstaller",
            teamIdentifier: "TEAMNEW01",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "TEAMNEW01"),
            hardlinkCount: 1,
            hasQuarantineXattr: false
        )
        let explicitBlockedApp = RunningProcessInfo(
            pid: 904,
            executablePath: "/Applications/BlockedGame.app/Contents/MacOS/BlockedGame",
            processName: "BlockedGame",
            bundleIdentifier: "com.example.blockedgame",
            hasValidCodeSignature: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            hardlinkCount: 1
        )
        controller.processes = [devBinaryClean, devBinaryQuarantined, newUnknownApp, explicitBlockedApp]

        var config = PolicyConfiguration.default
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch
        config.appBlocker.protectionMode = .smartProtection
        config.appBlocker.alwaysBlockedAppIdentifiers = ["com.example.blockedgame"]
        config.appBlocker.developerWorkspaces = [
            DeveloperWorkspaceEntry(folderPath: "/Users/alice/Projects/coreguard", displayName: "coreguard", addedAt: now),
        ]
        config.appBlocker.activeInstallWindow = InstallWindowState(
            startedAt: now.addingTimeInterval(-60),
            activeUntil: now.addingTimeInterval(840),
            durationMinutes: 15,
            baselineBundleIDsAtStart: []
        )

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 99999, gracePeriod: 0, tamperGracePeriod: 0)
        let outcome = enforcer.enforce(with: config, at: now)

        // InstallWindow + DevWorkspace clean binary spared; Explicit block still terminated
        #expect(!outcome.sentSIGKILL.contains(901))
        #expect(!outcome.sentSIGKILL.contains(903))
        #expect(outcome.sentSIGKILL.contains(904))

        // Close InstallWindow -> unknown app 903 and quarantined binary 902 inside DevWorkspace are now blocked, while clean dev binary 901 stays spared
        config.appBlocker.activeInstallWindow = InstallWindowState()
        let outcomeClosed = enforcer.enforce(with: config, at: now.addingTimeInterval(10))
        #expect(!outcomeClosed.sentSIGKILL.contains(901))
        #expect(outcomeClosed.sentSIGKILL.contains(902))
        #expect(outcomeClosed.sentSIGKILL.contains(903))
        #expect(outcomeClosed.sentSIGKILL.contains(904))
    }

    @Test("SafeSelfUpdateEvaluator validates same-team parent updaters and rejects quarantined or mega-publisher cross-product launches")
    func safeSelfUpdateEvaluation() {
        var config = PolicyConfiguration.default
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch
        config.appBlocker.protectionMode = .smartProtection
        config.appBlocker.approvedAppIdentifiers = ["com.vendor.notes"]

        let trustedParent = RunningProcessInfo(
            pid: 400,
            executablePath: "/Applications/Notes.app/Contents/MacOS/Notes",
            processName: "Notes",
            bundleIdentifier: "com.vendor.notes",
            signingIdentifier: "com.vendor.notes",
            teamIdentifier: "VENDOR123",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "VENDOR123"),
            hardlinkCount: 1,
            hasQuarantineXattr: false
        )
        let sparkleChild = RunningProcessInfo(
            pid: 401,
            ppid: 400,
            executablePath: "/Users/alice/Library/Caches/com.vendor.notes/Autoupdate.app/Contents/MacOS/Autoupdate",
            processName: "Autoupdate",
            bundleIdentifier: "org.sparkle-project.Sparkle.Autoupdate",
            signingIdentifier: "org.sparkle-project.Sparkle.Autoupdate",
            teamIdentifier: "VENDOR123",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "VENDOR123"),
            hardlinkCount: 1,
            hasQuarantineXattr: false
        )
        let channel = SafeSelfUpdateEvaluator.matchChannel(for: sparkleChild, parent: trustedParent, config: config)
        #expect(channel == .trustedParentSameTeamUpdater)

        // Quarantined child must be rejected
        let quarantinedChild = RunningProcessInfo(
            pid: 402,
            ppid: 400,
            executablePath: "/Users/alice/Library/Caches/com.vendor.notes/Autoupdate.app/Contents/MacOS/Autoupdate",
            processName: "Autoupdate",
            signingIdentifier: "org.sparkle-project.Sparkle.Autoupdate",
            teamIdentifier: "VENDOR123",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "VENDOR123"),
            hardlinkCount: 1,
            hasQuarantineXattr: true
        )
        #expect(SafeSelfUpdateEvaluator.matchChannel(for: quarantinedChild, parent: trustedParent, config: config) == nil)

        // Generic shell parent must be rejected even if somehow same team
        let shellParent = RunningProcessInfo(
            pid: 403,
            executablePath: "/bin/zsh",
            processName: "zsh",
            signingIdentifier: "com.apple.zsh",
            teamIdentifier: "UBF8T346G9",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .applePlatform,
            hardlinkCount: 1
        )
        let unrelatedMegaChild = RunningProcessInfo(
            pid: 404,
            ppid: 403,
            executablePath: "/opt/tools/helper",
            processName: "helper",
            signingIdentifier: "com.microsoft.otherproduct",
            teamIdentifier: "UBF8T346G9",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "UBF8T346G9"),
            hardlinkCount: 1
        )
        #expect(SafeSelfUpdateEvaluator.matchChannel(for: unrelatedMegaChild, parent: shellParent, config: config) == nil)
    }

    @Test("SafeSelfUpdate allows launchd-spawned pinned vendor updaters and approved outer-app nested updaters")
    func safeSelfUpdateVendorBackgroundAndNestedOuterAppUpdaters() {
        var config = PolicyConfiguration.default
        config.browserHardening.allowedManagedBrowsers = [.edge]
        config.appBlocker.approvedAppIdentifiers = ["com.example.MyApp"]

        let mauUpdater = RunningProcessInfo(
            pid: 501,
            ppid: 1,
            executablePath: "/Library/Application Support/Microsoft/MAU2.0/Microsoft AutoUpdate.app/Contents/MacOS/Microsoft AutoUpdate",
            processName: "Microsoft AutoUpdate",
            signingIdentifier: "com.microsoft.autoupdate2",
            teamIdentifier: "UBF8T346G9",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "UBF8T346G9"),
            hardlinkCount: 1
        )
        #expect(SafeSelfUpdateEvaluator.matchChannel(for: mauUpdater, parent: nil, config: config) == .verifiedVendorBackgroundUpdater)

        // Rejected when no Microsoft browser/app is trusted
        var untrustedVendorConfig = config
        untrustedVendorConfig.browserHardening.allowedManagedBrowsers = [.chrome]
        untrustedVendorConfig.appBlocker.approvedAppIdentifiers = []
        #expect(SafeSelfUpdateEvaluator.matchChannel(for: mauUpdater, parent: nil, config: untrustedVendorConfig) == nil)

        // Rejected when quarantined, wrong team, or in Downloads
        let quarantinedMAU = RunningProcessInfo(
            pid: 502,
            ppid: 1,
            executablePath: mauUpdater.executablePath,
            processName: mauUpdater.processName,
            signingIdentifier: mauUpdater.signingIdentifier,
            teamIdentifier: mauUpdater.teamIdentifier,
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "UBF8T346G9"),
            hardlinkCount: 1,
            hasQuarantineXattr: true
        )
        #expect(SafeSelfUpdateEvaluator.matchChannel(for: quarantinedMAU, parent: nil, config: config) == nil)

        let wrongTeamMAU = RunningProcessInfo(
            pid: 503,
            ppid: 1,
            executablePath: mauUpdater.executablePath,
            processName: mauUpdater.processName,
            signingIdentifier: mauUpdater.signingIdentifier,
            teamIdentifier: "BADTEAM123",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "BADTEAM123"),
            hardlinkCount: 1
        )
        #expect(SafeSelfUpdateEvaluator.matchChannel(for: wrongTeamMAU, parent: nil, config: config) == nil)

        let downloadsMAU = RunningProcessInfo(
            pid: 504,
            ppid: 1,
            executablePath: "/Users/alice/Downloads/Microsoft AutoUpdate.app/Contents/MacOS/Microsoft AutoUpdate",
            processName: mauUpdater.processName,
            signingIdentifier: mauUpdater.signingIdentifier,
            teamIdentifier: mauUpdater.teamIdentifier,
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "UBF8T346G9"),
            hardlinkCount: 1
        )
        #expect(SafeSelfUpdateEvaluator.matchChannel(for: downloadsMAU, parent: nil, config: config) == nil)

        // Nested Sparkle helper inside an approved outer /Applications/MyApp.app
        let nestedSparkle = RunningProcessInfo(
            pid: 510,
            ppid: 1,
            executablePath: "/Applications/MyApp.app/Contents/Frameworks/Sparkle.framework/Versions/B/Updater.app/Contents/MacOS/Updater",
            processName: "Updater",
            signingIdentifier: "org.sparkle-project.Sparkle.Updater",
            teamIdentifier: "OTHERTEAM1",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "OTHERTEAM1"),
            hardlinkCount: 1
        )
        let approvedOuterInspector: (URL) -> SafeSelfUpdateEvaluator.OuterAppInfo? = { url in
            guard url.path == "/Applications/MyApp.app" else { return nil }
            return .init(identifier: "com.example.MyApp", teamID: "APPTEM1234", isValidTrusted: true)
        }
        #expect(
            SafeSelfUpdateEvaluator.matchChannel(
                for: nestedSparkle,
                parent: nil,
                config: config,
                outerAppInspector: approvedOuterInspector
            ) == .approvedOuterAppNestedUpdater
        )

        // Rejected if outer app is not approved
        var noApprovedConfig = config
        noApprovedConfig.appBlocker.approvedAppIdentifiers = []
        #expect(
            SafeSelfUpdateEvaluator.matchChannel(
                for: nestedSparkle,
                parent: nil,
                config: noApprovedConfig,
                outerAppInspector: approvedOuterInspector
            ) == nil
        )

        // Rejected if nested helper declares HTTP handler or embeds web engine
        let nestedWebHelper = RunningProcessInfo(
            pid: 511,
            ppid: 1,
            executablePath: nestedSparkle.executablePath,
            processName: nestedSparkle.processName,
            signingIdentifier: nestedSparkle.signingIdentifier,
            teamIdentifier: nestedSparkle.teamIdentifier,
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "OTHERTEAM1"),
            declaresHTTPHandler: true,
            hardlinkCount: 1
        )
        #expect(
            SafeSelfUpdateEvaluator.matchChannel(
                for: nestedWebHelper,
                parent: nil,
                config: config,
                outerAppInspector: approvedOuterInspector
            ) == nil
        )
    }
}

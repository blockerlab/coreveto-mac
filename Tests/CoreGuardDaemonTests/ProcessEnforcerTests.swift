import CorePolicy
import Darwin
import Foundation
import Security
import Testing
@testable import coreguardd

final class MockProcessController: ProcessControlling, @unchecked Sendable {
    private let lock = NSLock()
    var processes: [RunningProcessInfo] = []
    var signalsSent: [(signal: Int32, pid: pid_t)] = []

    func listRunningProcesses() -> [RunningProcessInfo] {
        lock.lock()
        defer { lock.unlock() }
        return processes
    }

    func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool {
        lock.lock()
        signalsSent.append((signal, pid))
        lock.unlock()
        return true
    }
}

@Suite("Clean Process Termination & Coordinator Teardown")
struct ProcessEnforcerTests {
    @Test("Sends SIGTERM first and escalates to SIGKILL after grace period while skipping protected processes")
    func cleanSIGTERMToSIGKILLEscalation() {
        let controller = MockProcessController()
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        controller.processes = [
            RunningProcessInfo(pid: 1, executablePath: "/sbin/launchd"),
            RunningProcessInfo(pid: 999, executablePath: "/Library/PrivilegedHelperTools/coreguardd"),
            RunningProcessInfo(pid: 500, executablePath: "/Applications/CoreGuardApp.app/Contents/MacOS/CoreGuardApp", bundleIdentifier: "com.blockerlab.coreguard"),
            RunningProcessInfo(pid: 101, executablePath: "/Applications/Tor Browser.app/Contents/MacOS/firefox", bundleName: "Tor Browser", bundleIdentifier: "org.torproject.torbrowser"),
            RunningProcessInfo(pid: 102, executablePath: "/Applications/Slack.app/Contents/MacOS/Slack", bundleName: "Slack", bundleIdentifier: "com.tinyspeck.slackmacgap"),
        ]

        var config = PolicyConfiguration.recommendedHardened
        config.appBlocker.focusModeEnabled = true
        config.appBlocker.blockedAppIdentifiers = ["com.tinyspeck.slackmacgap"]

        // First tick sends SIGTERM to Tor Browser and Slack, never to launchd/self/CoreGuardApp
        let first = enforcer.enforce(with: config, at: t0)
        #expect(Set(first.sentSIGTERM) == [101, 102])
        #expect(first.sentSIGKILL.isEmpty)

        // Within grace period (t0 + 1s): no SIGKILL yet
        let mid = enforcer.enforce(with: config, at: t0.addingTimeInterval(1.0))
        #expect(mid.sentSIGTERM.isEmpty)
        #expect(mid.sentSIGKILL.isEmpty)

        // Slack exited cleanly; Tor Browser hung past 2s grace -> escalates to SIGKILL only for Tor Browser
        controller.processes.removeAll { $0.pid == 102 }
        let afterGrace = enforcer.enforce(with: config, at: t0.addingTimeInterval(2.1))
        #expect(afterGrace.sentSIGKILL == [101])
        #expect(!controller.signalsSent.contains { $0.pid == 1 || $0.pid == 999 || $0.pid == 500 })
    }

    @Test("Does not terminate focus-blocked apps when Focus Mode is disabled")
    func respectsFocusModeToggle() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(pid: 202, executablePath: "/Applications/Slack.app/Contents/MacOS/Slack", bundleIdentifier: "com.tinyspeck.slackmacgap"),
        ]
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)

        var config = PolicyConfiguration()
        config.appBlocker.focusModeEnabled = false
        config.appBlocker.blockedAppIdentifiers = ["com.tinyspeck.slackmacgap"]

        let outcome = enforcer.enforce(with: config)
        #expect(outcome.sentSIGTERM.isEmpty)
        #expect(outcome.sentSIGKILL.isEmpty)
    }

    @Test("Enforces Terminal/Activity Monitor anti-tamper and cross-app keyword matching")
    func enforcesAntiTamperAndKeywordProcesses() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(pid: 301, executablePath: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", bundleName: "Terminal", bundleIdentifier: "com.apple.Terminal"),
            RunningProcessInfo(pid: 302, executablePath: "/Applications/PirateProxyClient.app/Contents/MacOS/PirateProxyClient", bundleName: "PirateProxyClient"),
        ]
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)

        var config = PolicyConfiguration.recommendedHardened
        config.shields.blockTerminalAndActivityMonitorWhenLocked = true
        config.webFilter.blockedKeywords = ["pirateproxy"]
        config.webFilter.keywordScope = .allApps

        let outcome = enforcer.enforce(with: config)
        #expect(Set(outcome.sentSIGTERM) == [301, 302])
    }

    @Test("Heuristic browser detection, embedded web-engine blocking, and New-App Guard isolate unknown browsers & DMGs")
    func smartBrowserAndNewAppGuardEnforcement() throws {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(pid: 401, executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", bundleName: "Google Chrome", bundleIdentifier: "com.google.Chrome", declaresHTTPHandler: true),
            RunningProcessInfo(pid: 402, executablePath: "/Applications/NotesRenamed.app/Contents/MacOS/ObscureBrowser", bundleName: "NotesRenamed", bundleIdentifier: "com.obscure.browser", declaresHTTPHandler: true),
            RunningProcessInfo(pid: 403, executablePath: "/Applications/Discord.app/Contents/MacOS/Discord", bundleName: "Discord", bundleIdentifier: "com.hnc.Discord", hasEmbeddedWebEngine: true),
            RunningProcessInfo(pid: 404, executablePath: "/Volumes/NewInstaller/MysteryApp.app/Contents/MacOS/MysteryApp", bundleName: "MysteryApp", bundleIdentifier: "com.mystery.app"),
            RunningProcessInfo(pid: 405, executablePath: "/Applications/ApprovedApp.app/Contents/MacOS/ApprovedApp", bundleName: "ApprovedApp", bundleIdentifier: "com.approved.app"),
        ]
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)

        var config = PolicyConfiguration.recommendedHardened
        config.browserHardening.autoDetectHeuristicBrowsers = true
        config.browserHardening.blockEmbeddedWebViewApps = true
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch
        config.appBlocker.approvedAppIdentifiers = ["com.approved.app"]

        let outcome = enforcer.enforce(with: config)
        #expect(Set(outcome.sentSIGTERM) == [402, 403, 404])

        // AppBundleInspector detects HTTP URL schemes and Electron framework on disk
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-insp-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let fakeApp = tempRoot.appendingPathComponent("FakeBrowser.app", isDirectory: true)
        let contents = fakeApp.appendingPathComponent("Contents", isDirectory: true)
        try FileManager.default.createDirectory(at: contents.appendingPathComponent("Frameworks/Electron Framework.framework"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let plist: [String: Any] = [
            "CFBundleIdentifier": "com.test.fakebrowser",
            "CFBundleName": "FakeBrowser",
            "CFBundleURLTypes": [
                ["CFBundleURLSchemes": ["http", "https"]],
            ],
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: contents.appendingPathComponent("Info.plist"))

        let inspection = try #require(AppBundleInspector.inspectAppBundle(at: fakeApp))
        #expect(inspection.bundleIdentifier == "com.test.fakebrowser")
        #expect(inspection.declaresHTTPHandler == true)
        #expect(inspection.hasEmbeddedWebEngine == true)
        #expect(inspection.hasValidCodeSignature == false)
    }

    @Test("Rejects Info.plist spoofing of CoreGuard, Safari, or approved apps when code signature is invalid")
    func rejectsInfoPlistSpoofing() {
        let controller = MockProcessController()
        controller.processes = [
            // Spoofed Info.plist claiming to be CoreGuardApp without valid signature
            RunningProcessInfo(pid: 501, executablePath: "/Applications/FakeCoreGuard.app/Contents/MacOS/tor.real", bundleName: "CoreGuard", bundleIdentifier: "com.blockerlab.coreguard.app", signingIdentifier: "org.torproject.torbrowser", hasValidCodeSignature: false, declaresHTTPHandler: true),
            // Spoofed Info.plist claiming to be approved Notes.app without valid signature
            RunningProcessInfo(pid: 502, executablePath: "/Applications/NotesSpoof.app/Contents/MacOS/Browser", bundleName: "Notes", bundleIdentifier: "com.apple.Notes", signingIdentifier: nil, hasValidCodeSignature: false),
        ]
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)

        var config = PolicyConfiguration.recommendedHardened
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch
        config.appBlocker.approvedAppIdentifiers = ["com.apple.Notes"]

        let outcome = enforcer.enforce(with: config)
        #expect(Set(outcome.sentSIGTERM) == [501, 502])
    }

    @Test("EnforcementCoordinator tears down all artifacts when uninstall is authorized")
    func coordinatorTeardownOnUninstall() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-td-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let runner = MockCommandRunner()
        runner.stubbedHandler = { _, args in
            if args == ["-listallnetworkservices"] {
                return CommandResult(exitCode: 0, stdout: "Wi-Fi\n")
            }
            return CommandResult(exitCode: 0)
        }

        let coordinator = EnforcementCoordinator(
            environment: env,
            runner: runner,
            captivePortalChecker: MockCaptivePortalChecker(),
            processController: MockProcessController(),
            writeFirefoxIfMissingBundle: true
        )

        var config = PolicyConfiguration.recommendedHardened
        config.webFilter.blockedDomains = ["example.com"]

        let active = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(active.pfLockActive == true)
        #expect(active.browserPoliciesWritten == true)
        #expect(active.hostsProtectionActive == true)
        #expect(active.sudoersHardeningActive == true)
        #expect(active.mobileConfigPath != nil)

        let tornDown = await coordinator.reconcile(with: config, uninstallAuthorized: true)
        #expect(tornDown.pfLockActive == false)
        #expect(tornDown.browserPoliciesWritten == false)
        #expect(!FileManager.default.fileExists(atPath: env.pfAnchorURL.path))
        #expect(!FileManager.default.fileExists(atPath: env.sudoersDropInURL.path))
        #expect(!FileManager.default.fileExists(atPath: env.firefoxPoliciesURL.path))
        #expect(!FileManager.default.fileExists(atPath: env.mobileConfigDirectory.appendingPathComponent(MobileConfigGenerator.fileName).path))
        #expect(!FileManager.default.fileExists(atPath: env.mobileConfigDirectory.appendingPathComponent(MobileConfigGenerator.browserFileName).path))
    }

    @Test("Microsoft Edge (com.microsoft.edgemac) and browser helpers are exempted from heuristic & embedded-web killing")
    func edgeMacAndHelpersAreNeverKilled() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 601,
                executablePath: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                bundleName: "Edge",
                bundleIdentifier: "com.microsoft.edgemac",
                signingIdentifier: "com.microsoft.edgemac",
                hasValidCodeSignature: true,
                declaresHTTPHandler: true,
                hasEmbeddedWebEngine: false
            ),
            RunningProcessInfo(
                pid: 602,
                executablePath: "/Applications/Microsoft Edge.app/Contents/Frameworks/Microsoft Edge Framework.framework/Versions/157.0.4341.60/Helpers/Microsoft Edge Helper (Renderer).app/Contents/MacOS/Microsoft Edge Helper (Renderer)",
                bundleName: "Edge Helper (Renderer)",
                bundleIdentifier: "com.microsoft.edgemac.helper.renderer",
                signingIdentifier: "com.microsoft.edgemac.helper.renderer",
                hasValidCodeSignature: true,
                declaresHTTPHandler: true,
                hasEmbeddedWebEngine: false
            ),
            RunningProcessInfo(
                pid: 603,
                executablePath: "/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Versions/Current/Helpers/Brave Browser Helper (Renderer).app/Contents/MacOS/Brave Browser Helper (Renderer)",
                bundleName: "Brave Browser Helper (Renderer)",
                bundleIdentifier: "com.brave.Browser.helper.renderer",
                signingIdentifier: "com.brave.Browser.helper.renderer",
                hasValidCodeSignature: true,
                declaresHTTPHandler: true
            ),
            RunningProcessInfo(
                pid: 604,
                executablePath: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/Current/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)",
                bundleName: "Google Chrome Helper (Renderer)",
                bundleIdentifier: "com.google.Chrome.helper.renderer",
                signingIdentifier: "com.google.Chrome.helper.renderer",
                hasValidCodeSignature: true,
                declaresHTTPHandler: true
            ),
        ]

        var config = PolicyConfiguration.recommendedHardened
        config.browserHardening.autoDetectHeuristicBrowsers = true
        config.browserHardening.blockEmbeddedWebViewApps = true
        config.appBlocker.newAppGuardMode = .lockCompletely

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
        let outcome = enforcer.enforce(with: config)
        #expect(outcome.sentSIGTERM.isEmpty)
        #expect(outcome.sentSIGKILL.isEmpty)
    }

    @Test("DarwinProcessController enumerates PIDs via proc_listallpids element count rather than byte-count truncation")
    func darwinProcessControllerEnumeratesLowAndHighPIDs() {
        let running = DarwinProcessController().listRunningProcesses()
        // Any macOS host running tests has well over 128 processes and always includes PID 1 or current process PID.
        let selfPID = getpid()
        #expect(running.contains { $0.pid == selfPID })
        #expect(running.count > 128)
    }

    @Test("ProcessEnforcer honors trusted scanner apps and active TemporaryAllowanceLease")
    func honorsTrustedScannerAppsAndAllowanceLease() {
        let now = Date()
        let controller = MockProcessController()
        controller.processes = [
            // Contains blocked keyword in name, but app bundle is explicitly trusted
            RunningProcessInfo(
                pid: 701,
                executablePath: "/Applications/TrustedKeywordNotes.app/Contents/MacOS/badword Notes",
                bundleName: "badword Notes",
                bundleIdentifier: "com.test.trustednotes",
                signingIdentifier: "com.test.trustednotes",
                hasValidCodeSignature: true
            ),
            // Focus-blocked app currently on active allowance lease
            RunningProcessInfo(
                pid: 702,
                executablePath: "/Applications/Discord.app/Contents/MacOS/Discord",
                bundleName: "Discord",
                bundleIdentifier: "com.hnc.Discord",
                signingIdentifier: "com.hnc.Discord",
                hasValidCodeSignature: true
            ),
        ]

        var config = PolicyConfiguration.default
        config.webFilter.keywordScope = .allApps
        config.webFilter.blockedKeywords = ["badword"]
        config.webFilter.trustedScannerAppBundleIdentifiers = ["com.test.trustednotes"]
        config.appBlocker.focusModeEnabled = true
        config.appBlocker.blockedAppIdentifiers = ["com.hnc.Discord"]
        config.appBlocker.dailyAllowance = DailyAllowanceConfig(
            enabled: true,
            dailyBudgetMinutes: 15,
            eligibleAppIdentifiers: ["com.hnc.Discord"]
        )
        config.appBlocker.activeAllowanceLease = TemporaryAllowanceLease(
            dayKey: TemporaryAllowanceLease.dayKey(for: now),
            secondsUsedToday: 300,
            activeUntil: now.addingTimeInterval(300)
        )

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
        let duringLease = enforcer.enforce(with: config, at: now)
        #expect(duringLease.sentSIGTERM.isEmpty)

        // Once lease expires, Focus-blocked Discord is stopped cleanly
        let afterLease = enforcer.enforce(with: config, at: now.addingTimeInterval(301))
        #expect(afterLease.sentSIGTERM == [702])
    }

    @Test("ProcessEnforcer terminates expanded tamper shells/inspectors and VPN/tunnel clients when shields are enabled")
    func expandedTamperToolsAndVPNClientsBlocked() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 801,
                executablePath: "/Applications/Ghostty.app/Contents/MacOS/ghostty",
                bundleName: "Ghostty",
                bundleIdentifier: "com.mitchellh.ghostty",
                signingIdentifier: "com.mitchellh.ghostty",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 802,
                executablePath: "/Applications/Charles.app/Contents/MacOS/Charles",
                bundleName: "Charles",
                bundleIdentifier: "com.xk72.charles",
                signingIdentifier: "com.xk72.charles",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 803,
                executablePath: "/Applications/Mullvad VPN.app/Contents/MacOS/Mullvad VPN",
                bundleName: "Mullvad VPN",
                bundleIdentifier: "net.mullvad.vpn",
                signingIdentifier: "net.mullvad.vpn",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 804,
                executablePath: "/Applications/Tor Browser.app/Contents/MacOS/firefox",
                bundleName: "Tor Browser",
                bundleIdentifier: "org.torproject.torbrowser",
                signingIdentifier: "org.torproject.torbrowser",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 805,
                executablePath: "/usr/bin/tccutil",
                bundleName: nil,
                bundleIdentifier: nil,
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 806,
                executablePath: "/System/Applications/Shortcuts.app/Contents/MacOS/Shortcuts",
                bundleName: "Shortcuts",
                bundleIdentifier: "com.apple.shortcuts",
                signingIdentifier: "com.apple.shortcuts",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 807,
                executablePath: "/System/Library/CoreServices/Applications/Directory Utility.app/Contents/MacOS/Directory Utility",
                bundleName: "Directory Utility",
                bundleIdentifier: "com.apple.DirectoryUtility",
                signingIdentifier: "com.apple.DirectoryUtility",
                hasValidCodeSignature: true
            ),
        ]

        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.shields.blockTerminalAndActivityMonitorWhenLocked = true
        config.shields.blockVPNAndProxyAppsWhenLocked = false

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0, tamperGracePeriod: 0.0)
        let withoutVPNShield = enforcer.enforce(with: config, at: Date())
        #expect(Set(withoutVPNShield.sentSIGTERM) == Set([801, 802, 805, 806, 807]))
        // Tamper tools receive immediate SIGKILL (0s grace) in the very first pass
        #expect(Set(withoutVPNShield.sentSIGKILL) == Set([801, 802, 805, 806, 807]))

        controller.processes.removeAll { [801, 802, 805, 806, 807].contains($0.pid) }
        config.shields.blockVPNAndProxyAppsWhenLocked = true
        let withVPNShield = enforcer.enforce(with: config, at: Date().addingTimeInterval(0.5))
        #expect(Set(withVPNShield.sentSIGTERM) == Set([803, 804]))
        #expect(Set(withVPNShield.sentSIGKILL) == Set([803, 804]))
        #expect(withVPNShield.terminatedDescriptions.contains { $0.contains("VPN & Proxy Bypass Shield") })
    }

    @Test("Escape-Hatch shields terminate iPhone Mirroring, VMs/Remote Desktop, and SSH tunnels while sparing normal SSH and Finder")
    func escapeHatchShieldsEnforcement() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 950,
                executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                bundleName: "Finder",
                bundleIdentifier: "com.apple.finder",
                signingIdentifier: "com.apple.finder",
                hasValidCodeSignature: true,
                codeSignatureStatus: .validTrusted,
                trustOrigin: .applePlatform
            ),
            RunningProcessInfo(
                pid: 951,
                executablePath: "/System/Applications/iPhone Mirroring.app/Contents/MacOS/iPhone Mirroring",
                bundleName: "iPhone Mirroring",
                bundleIdentifier: "com.apple.ScreenContinuity",
                signingIdentifier: "com.apple.ScreenContinuity",
                hasValidCodeSignature: true,
                codeSignatureStatus: .validTrusted,
                trustOrigin: .applePlatform
            ),
            RunningProcessInfo(
                pid: 952,
                executablePath: "/Applications/UTM.app/Contents/MacOS/UTM",
                bundleName: "UTM",
                bundleIdentifier: "com.utmapp.UTM",
                signingIdentifier: "com.utmapp.UTM",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 953,
                executablePath: "/Applications/AnyDesk.app/Contents/MacOS/AnyDesk",
                bundleName: "AnyDesk",
                bundleIdentifier: "com.philandro.anydesk",
                signingIdentifier: "com.philandro.anydesk",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 954,
                executablePath: "/System/Library/CoreServices/Applications/Screen Sharing.app/Contents/MacOS/Screen Sharing",
                bundleName: "Screen Sharing",
                bundleIdentifier: "com.apple.ScreenSharing",
                signingIdentifier: "com.apple.ScreenSharing",
                hasValidCodeSignature: true,
                codeSignatureStatus: .validTrusted,
                trustOrigin: .applePlatform
            ),
            RunningProcessInfo(
                pid: 955,
                executablePath: "/usr/bin/ssh",
                processName: "ssh",
                signingIdentifier: "com.apple.ssh",
                hasValidCodeSignature: true,
                codeSignatureStatus: .validTrusted,
                trustOrigin: .applePlatform,
                commandLineArgs: ["ssh", "-D", "1080", "user@vps"]
            ),
            RunningProcessInfo(
                pid: 956,
                executablePath: "/usr/bin/ssh",
                processName: "ssh",
                signingIdentifier: "com.apple.ssh",
                hasValidCodeSignature: true,
                codeSignatureStatus: .validTrusted,
                trustOrigin: .applePlatform,
                commandLineArgs: ["ssh", "user@vps"]
            ),
        ]

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0, tamperGracePeriod: 0.0)
        let now = Date()

        // All escape-hatch shields off -> nothing terminated
        let offOutcome = enforcer.enforce(with: PolicyConfiguration.default, at: now)
        #expect(offOutcome.sentSIGTERM.isEmpty)

        // All escape-hatch shields on -> blocks 951..955; spares Finder (950) and normal ssh (956)
        var config = PolicyConfiguration.default
        config.shields.blockIPhoneMirroringWhenLocked = true
        config.shields.blockVMsAndRemoteDesktopWhenLocked = true
        config.shields.blockSSHTunnelsWhenLocked = true

        let onOutcome = enforcer.enforce(with: config, at: now.addingTimeInterval(0.5))
        #expect(Set(onOutcome.sentSIGTERM) == Set([951, 952, 953, 954, 955]))
        #expect(Set(onOutcome.sentSIGKILL) == Set([951, 952, 953, 954, 955]))
        #expect(!onOutcome.sentSIGTERM.contains(950))
        #expect(!onOutcome.sentSIGTERM.contains(956))
    }

    @Test("24/7 always-blocked apps match space-tolerant names like 'hand brake' without Focus Mode while protected filter/system apps remain immune")
    func alwaysBlockedAppsAndProtectedFilterImmunity() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 901,
                executablePath: "/Applications/HandBrake.app/Contents/MacOS/HandBrake",
                bundleName: "HandBrake",
                bundleDisplayName: "HandBrake",
                bundleIdentifier: "fr.handbrake.HandBrake",
                signingIdentifier: "fr.handbrake.HandBrake",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 902,
                executablePath: "/Applications/FilterCompanion.app/Contents/MacOS/FilterHelper",
                bundleName: "FilterCompanion",
                bundleDisplayName: "FilterCompanion",
                bundleIdentifier: "com.companion.filter",
                signingIdentifier: "com.companion.filter",
                hasValidCodeSignature: true,
                hasEmbeddedWebEngine: true
            ),
            RunningProcessInfo(
                pid: 903,
                executablePath: "/usr/sbin/mDNSResponder",
                bundleName: nil,
                bundleIdentifier: nil,
                hasValidCodeSignature: true
            ),
        ]

        var config = PolicyConfiguration.default
        config.appBlocker.focusModeEnabled = false
        config.appBlocker.alwaysBlockedAppIdentifiers = ["hand brake"]
        // Even if someone manually injected a protected companion filter or system daemon into Focus/Keyword targets,
        // isProtected must spare them.
        config.appBlocker.blockedAppIdentifiers = ["FilterCompanion", "mDNSResponder"]
        config.browserHardening.blockEmbeddedWebViewApps = true
        config.appBlocker.newAppGuardMode = .lockCompletely
        config.resourceProtection.protectedApps = [
            ProtectedAppEntry(
                bundleIdentifier: "com.companion.filter",
                displayName: "FilterCompanion",
                bundlePath: "/Applications/FilterCompanion.app"
            ),
        ]

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
        let outcome = enforcer.enforce(with: config, at: Date())
        #expect(outcome.sentSIGTERM == [901])
        #expect(outcome.terminatedDescriptions.contains { $0.contains("24/7 App Block") })
    }

    @Test("Telegram/Discord/Reddit switches are OFF by default, and the scope decides whether the installed app is terminated")
    func mixedServiceSwitchesTerminateAppsOnlyWhenScopeIncludesApp() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 1001,
                executablePath: "/Applications/Telegram.app/Contents/MacOS/Telegram",
                bundleName: "Telegram",
                bundleIdentifier: "ru.keepcoder.Telegram",
                signingIdentifier: "ru.keepcoder.Telegram",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 1002,
                executablePath: "/Applications/Discord.app/Contents/MacOS/Discord",
                bundleName: "Discord",
                bundleIdentifier: "com.hnc.Discord",
                signingIdentifier: "com.hnc.Discord",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 1003,
                executablePath: "/Applications/Notes.app/Contents/MacOS/Notes",
                bundleName: "Notes",
                bundleIdentifier: "com.apple.Notes",
                signingIdentifier: "com.apple.Notes",
                hasValidCodeSignature: true
            ),
        ]
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)

        // Default: every switch OFF -> nothing is terminated, even without Focus Mode
        var config = PolicyConfiguration.default
        #expect(enforcer.enforce(with: config, at: Date()).sentSIGTERM.isEmpty)

        // Telegram App + Web -> only Telegram is terminated (24/7, no Focus Mode needed)
        config.webFilter.setMixedServiceScope(.appAndWeb, for: .telegram)
        let telegramOutcome = enforcer.enforce(with: config, at: Date())
        #expect(telegramOutcome.sentSIGTERM == [1001])
        #expect(telegramOutcome.terminatedDescriptions.contains { $0.contains("24/7 App Block") })

        // Web-only scope leaves the installed app alone
        config.webFilter.setMixedServiceScope(.webOnly, for: .telegram)
        config.webFilter.setMixedServiceScope(.webOnly, for: .discord)
        let webOnlyOutcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
            .enforce(with: config, at: Date())
        #expect(webOnlyOutcome.sentSIGTERM.isEmpty)

        // Discord App-only is terminated, Notes is never touched
        config.webFilter.setMixedServiceScope(nil, for: .telegram)
        config.webFilter.setMixedServiceScope(.appOnly, for: .discord)
        let discordOutcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
            .enforce(with: config, at: Date())
        #expect(discordOutcome.sentSIGTERM == [1002])
    }

    @Test("ProcessEnforcer terminates locked macOS System Settings ExtensionKit .appex processes while sparing allowed panes")
    func systemSettingsExtensionKitGuard() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 1101,
                executablePath: "/System/Library/ExtensionKit/Extensions/SecurityPrivacyExtension.appex/Contents/MacOS/SecurityPrivacyExtension",
                bundleName: "SecurityPrivacyExtension",
                bundleIdentifier: "com.apple.settings.PrivacySecurity.extension",
                signingIdentifier: "com.apple.settings.PrivacySecurity.extension",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 1102,
                executablePath: "/System/Library/ExtensionKit/Extensions/LoginItems.appex/Contents/MacOS/LoginItems",
                bundleName: "LoginItems",
                bundleIdentifier: "com.apple.LoginItems-Settings.extension",
                signingIdentifier: "com.apple.LoginItems-Settings.extension",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 1103,
                executablePath: "/System/Library/ExtensionKit/Extensions/DateAndTime Extension.appex/Contents/MacOS/DateAndTime Extension",
                bundleName: "DateAndTime Extension",
                bundleIdentifier: "com.apple.Date-Time-Settings.extension",
                signingIdentifier: "com.apple.Date-Time-Settings.extension",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 1104,
                executablePath: "/System/Library/ExtensionKit/Extensions/ProfilesSettingsExt.appex/Contents/MacOS/ProfilesSettingsExt",
                bundleName: "ProfilesSettingsExt",
                bundleIdentifier: "com.apple.Profiles-Settings.extension",
                signingIdentifier: "com.apple.Profiles-Settings.extension",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 1105,
                executablePath: "/System/Library/ExtensionKit/Extensions/Network.appex/Contents/MacOS/Network",
                bundleName: "Network",
                bundleIdentifier: "com.apple.Network-Settings.extension",
                signingIdentifier: "com.apple.Network-Settings.extension",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 1106,
                executablePath: "/System/Library/ExtensionKit/Extensions/WallpaperAerialsExtension.appex/Contents/MacOS/WallpaperAerialsExtension",
                bundleName: "WallpaperAerialsExtension",
                bundleIdentifier: "com.apple.wallpaper.extension.aerials",
                signingIdentifier: "com.apple.wallpaper.extension.aerials",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 1107,
                executablePath: "/System/Library/ExtensionKit/Extensions/ScreenTimePreferencesExtension.appex/Contents/MacOS/ScreenTimePreferencesExtension",
                bundleName: "ScreenTimePreferencesExtension",
                bundleIdentifier: "com.apple.Screen-Time-Settings.extension",
                signingIdentifier: "com.apple.Screen-Time-Settings.extension",
                hasValidCodeSignature: true
            ),
        ]

        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.shields.protectSensitiveSettingsPanesWhenLocked = true
        // Individual Screen Time item locks keep ScreenTimePreferencesExtension open for surgical per-setting locking
        config.shields.blockedSettingsItems.formUnion(["lock_on:screen distance", "communication limits"])

        // With default blockedSettingsItems + individual Screen Time locks, Date & Time stays browsable (automatic network time locked ON by accessibility guard)
        // while Profiles, Privacy & Security, Login Items, and Screen Time extensions remain open by default.
        let defaultOutcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0, tamperGracePeriod: 0.0)
            .enforce(
                with: config,
                settingsGuardContext: SettingsExtensionGuardContext(
                    allowPrivacySecurityExtension: false,
                    allowProfilesExtension: false
                ),
                at: Date()
            )
        #expect(defaultOutcome.sentSIGTERM.isEmpty)
        #expect(defaultOutcome.sentSIGKILL.isEmpty)
        #expect(!defaultOutcome.sentSIGTERM.contains(1101))
        #expect(!defaultOutcome.sentSIGTERM.contains(1102))
        #expect(!defaultOutcome.sentSIGTERM.contains(1103))
        #expect(!defaultOutcome.sentSIGTERM.contains(1104))
        #expect(!defaultOutcome.sentSIGTERM.contains(1105))
        #expect(!defaultOutcome.sentSIGTERM.contains(1106))
        #expect(!defaultOutcome.sentSIGTERM.contains(1107))

        // When user explicitly adds Date & Time, Privacy & Security, Profiles, Login Items, and whole Screen Time pane to blockedSettingsItems
        config.shields.blockedSettingsItems.formUnion(["date & time", "privacy & security", "device management / profiles", "login items & extensions", "screen time"])
        let expandedOutcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0, tamperGracePeriod: 0.0)
            .enforce(
                with: config,
                settingsGuardContext: SettingsExtensionGuardContext(
                    allowPrivacySecurityExtension: false,
                    allowProfilesExtension: false
                ),
                at: Date()
            )
        #expect(Set(expandedOutcome.sentSIGTERM) == Set([1101, 1102, 1103, 1104, 1107]))
        #expect(Set(expandedOutcome.sentSIGKILL) == Set([1101, 1102, 1103, 1104, 1107]))
        #expect(expandedOutcome.terminatedDescriptions.contains { $0.contains("Locked Settings Extension: Privacy & Security") })
        #expect(expandedOutcome.terminatedDescriptions.contains { $0.contains("Locked Settings Extension: Screen Time") })
        #expect(!expandedOutcome.sentSIGTERM.contains(1105))
        #expect(!expandedOutcome.sentSIGTERM.contains(1106))

        // During FDA recovery / authorized profile removal, Privacy & Profiles extensions are spared while Login Items, Date/Time, and whole Screen Time remain blocked
        let recoveryOutcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0, tamperGracePeriod: 0.0)
            .enforce(
                with: config,
                settingsGuardContext: SettingsExtensionGuardContext(
                    allowPrivacySecurityExtension: true,
                    allowProfilesExtension: true
                ),
                at: Date()
            )
        #expect(Set(recoveryOutcome.sentSIGTERM) == Set([1102, 1103, 1107]))
        #expect(!recoveryOutcome.sentSIGTERM.contains(1101))
        #expect(!recoveryOutcome.sentSIGTERM.contains(1104))
        #expect(!recoveryOutcome.sentSIGTERM.contains(1105))
        #expect(!recoveryOutcome.sentSIGTERM.contains(1106))
    }

    @Test("expectedManagedBrowserTeamID pins official Chrome, Edge, Brave, and Firefox Team IDs only")
    func managedBrowserTeamIDMapping() {
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.google.Chrome") == "EQHXZ8M8AW")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.google.Chrome.helper.renderer") == "EQHXZ8M8AW")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.microsoft.edgemac") == "UBF8T346G9")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.microsoft.edgemac.helper.renderer") == "UBF8T346G9")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.microsoft.EdgeUpdater") == "UBF8T346G9")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.brave.Browser") == "KL8N8XSYF4")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.brave.BraveUpdater") == "KL8N8XSYF4")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "org.mozilla.firefox") == "43AQ936H96")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "org.mozilla.plugincontainer") == "43AQ936H96")

        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "org.torproject.torbrowser") == nil)
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.operasoftware.Opera") == nil)
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.blockerlab.coreguard.app") == nil)
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.apple.Notes") == nil)
    }

    @Test("isManagedBrowserResourceFallbackEligible restricts fallback to missing/nested resource errors with matching Team ID outside transient paths")
    func managedBrowserResourceFallbackEligibility() {
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadResource,
                signingIdentifier: "com.microsoft.edgemac",
                teamIdentifier: "UBF8T346G9",
                bundlePath: "/Applications/Microsoft Edge.app"
            ) == "UBF8T346G9"
        )
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadNestedCode,
                signingIdentifier: "com.microsoft.edgemac",
                teamIdentifier: "UBF8T346G9",
                bundlePath: "/Applications/Microsoft Edge.app"
            ) == "UBF8T346G9"
        )

        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSUnsigned,
                signingIdentifier: "com.microsoft.edgemac",
                teamIdentifier: "UBF8T346G9",
                bundlePath: "/Applications/Microsoft Edge.app"
            ) == nil
        )
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSSignatureFailed,
                signingIdentifier: "com.microsoft.edgemac",
                teamIdentifier: "UBF8T346G9",
                bundlePath: "/Applications/Microsoft Edge.app"
            ) == nil
        )
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadResource,
                signingIdentifier: "com.microsoft.edgemac",
                teamIdentifier: "KL8N8XSYF4",
                bundlePath: "/Applications/Microsoft Edge.app"
            ) == nil
        )
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadResource,
                signingIdentifier: "com.microsoft.edgemac",
                teamIdentifier: nil,
                bundlePath: "/Applications/Microsoft Edge.app"
            ) == nil
        )
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadResource,
                signingIdentifier: "com.apple.Notes",
                teamIdentifier: "UBF8T346G9",
                bundlePath: "/Applications/Notes.app"
            ) == nil
        )
        for transientPath in [
            "/Users/test/Downloads/Microsoft Edge.app",
            "/Volumes/Edge/Microsoft Edge.app",
            "/tmp/Microsoft Edge.app",
        ] {
            #expect(
                AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                    validityStatus: errSecCSBadResource,
                    signingIdentifier: "com.microsoft.edgemac",
                    teamIdentifier: "UBF8T346G9",
                    bundlePath: transientPath
                ) == nil
            )
        }
    }

    @Test("Ad-hoc signed spoof claiming com.microsoft.edgemac is rejected even with resource fallback enabled")
    func adHocSpoofedEdgeBundleIsRejected() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-adhoc-edge-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let fakeApp = tempRoot.appendingPathComponent("Microsoft Edge.app", isDirectory: true)
        let contents = fakeApp.appendingPathComponent("Contents", isDirectory: true)
        let macOS = contents.appendingPathComponent("MacOS", isDirectory: true)
        let resources = contents.appendingPathComponent("Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: macOS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let plist: [String: Any] = [
            "CFBundleIdentifier": "com.microsoft.edgemac",
            "CFBundleName": "Microsoft Edge",
            "CFBundleExecutable": "Microsoft Edge",
            "CFBundlePackageType": "APPL",
            "CFBundleURLTypes": [
                ["CFBundleURLSchemes": ["http", "https"]],
            ],
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: contents.appendingPathComponent("Info.plist"))

        let binaryURL = macOS.appendingPathComponent("Microsoft Edge")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binaryURL)
        let extraResource = resources.appendingPathComponent("dummy.txt")
        try Data("sealed".utf8).write(to: extraResource)

        let signProcess = Process()
        signProcess.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        signProcess.arguments = ["--force", "--sign", "-", "--identifier", "com.microsoft.edgemac", fakeApp.path]
        try signProcess.run()
        signProcess.waitUntilExit()
        #expect(signProcess.terminationStatus == 0)

        try FileManager.default.removeItem(at: extraResource)

        let inspection = try #require(AppBundleInspector.inspectAppBundle(at: fakeApp))
        #expect(inspection.signingIdentifier == "com.microsoft.edgemac")
        #expect(inspection.hasValidCodeSignature == false)
        #expect(AppBundleInspector.inspectCodeSignature(at: fakeApp, allowManagedBrowserResourceFallback: false).isValid == false)
        #expect(AppBundleInspector.inspectCodeSignature(at: fakeApp, allowManagedBrowserResourceFallback: true).isValid == false)
    }

    @Test("Verified managed browser is exempted even when unmanaged browser list contains an overlapping token")
    func verifiedManagedBrowserSparedFromUnmanagedOverlap() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 701,
                executablePath: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                bundleName: "Microsoft Edge",
                bundleIdentifier: "com.microsoft.edgemac",
                signingIdentifier: "com.microsoft.edgemac",
                hasValidCodeSignature: true,
                declaresHTTPHandler: true,
                hasEmbeddedWebEngine: false
            ),
            RunningProcessInfo(
                pid: 702,
                executablePath: "/Applications/Fake Edge.app/Contents/MacOS/Fake Edge",
                bundleName: "Microsoft Edge",
                bundleIdentifier: "com.microsoft.edgemac",
                signingIdentifier: nil,
                hasValidCodeSignature: false,
                declaresHTTPHandler: true,
                hasEmbeddedWebEngine: false
            ),
        ]

        var config = PolicyConfiguration.recommendedHardened
        config.browserHardening.blockUnmanagedBrowsers = true
        config.browserHardening.blockedBrowserNames.insert("edge")
        config.browserHardening.autoDetectHeuristicBrowsers = true

        let outcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
            .enforce(with: config)
        #expect(!outcome.sentSIGTERM.contains(701))
        #expect(outcome.sentSIGTERM.contains(702))
    }

    @Test("Installed Microsoft Edge on disk validates via AppBundleInspector even when sealed widget extension is missing")
    func installedMicrosoftEdgeInspectionIfPresent() throws {
        let edgeURL = URL(fileURLWithPath: "/Applications/Microsoft Edge.app", isDirectory: true)
        guard FileManager.default.fileExists(atPath: edgeURL.path) else {
            return
        }
        let inspection = try #require(AppBundleInspector.inspectAppBundle(at: edgeURL))
        #expect(inspection.signingIdentifier == "com.microsoft.edgemac")
        #expect(inspection.hasValidCodeSignature == true)
        #expect(inspection.declaresHTTPHandler == true)
    }

    @Test("Single-Browser Mode allows only selected managed browsers and terminates excluded managed browsers")
    func singleBrowserModeEnforcesOnlyAllowedManagedBrowsers() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 801,
                executablePath: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                bundleName: "Microsoft Edge",
                bundleIdentifier: "com.microsoft.edgemac",
                signingIdentifier: "com.microsoft.edgemac",
                hasValidCodeSignature: true,
                declaresHTTPHandler: true
            ),
            RunningProcessInfo(
                pid: 802,
                executablePath: "/Applications/Microsoft Edge.app/Contents/Frameworks/Microsoft Edge Helper.app/Contents/MacOS/Microsoft Edge Helper",
                bundleName: "Microsoft Edge Helper",
                bundleIdentifier: "com.microsoft.edgemac.helper",
                signingIdentifier: "com.microsoft.edgemac.helper",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 803,
                executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                bundleName: "Google Chrome",
                bundleIdentifier: "com.google.Chrome",
                signingIdentifier: "com.google.Chrome",
                hasValidCodeSignature: true,
                declaresHTTPHandler: true
            ),
            RunningProcessInfo(
                pid: 804,
                executablePath: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                bundleName: "Brave Browser",
                bundleIdentifier: "com.brave.Browser",
                signingIdentifier: "com.brave.Browser",
                hasValidCodeSignature: true,
                declaresHTTPHandler: true
            ),
        ]

        var config = PolicyConfiguration.default
        config.browserHardening.allowedManagedBrowsers = [.edge]
        config.browserHardening.blockUnmanagedBrowsers = false

        let outcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
            .enforce(with: config)

        #expect(!outcome.sentSIGTERM.contains(801))
        #expect(!outcome.sentSIGTERM.contains(802))
        #expect(outcome.sentSIGTERM.contains(803))
        #expect(outcome.sentSIGTERM.contains(804))
        #expect(outcome.terminatedDescriptions.contains { $0.contains("Disallowed Managed Browser") })
    }

    @Test("AppBundleInspector detects iOS-on-Mac WrappedBundle HTTP handlers and ProcessEnforcer terminates them heuristically")
    func iosOnMacWrappedAppHeuristicDetection() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("coreguard-ioswrap-\(UUID().uuidString)", isDirectory: true)
        let appURL = root.appendingPathComponent("WrappedBrowser.app", isDirectory: true)
        let wrappedURL = appURL.appendingPathComponent("WrappedBundle", isDirectory: true)
        try FileManager.default.createDirectory(at: wrappedURL, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let outerPlist: [String: Any] = [
            "CFBundleIdentifier": "com.example.OuterStub",
            "CFBundleName": "WrappedBrowser",
        ]
        let outerData = try PropertyListSerialization.data(fromPropertyList: outerPlist, format: .xml, options: 0)
        try outerData.write(to: appURL.appendingPathComponent("Info.plist"))

        let wrappedPlist: [String: Any] = [
            "CFBundleIdentifier": "com.example.WrappedIOSBrowser",
            "CFBundleName": "WrappedIOSBrowser",
            "DTPlatformName": "iphoneos",
            "CFBundleURLTypes": [
                ["CFBundleURLSchemes": ["http", "https"]],
            ],
        ]
        let wrappedData = try PropertyListSerialization.data(fromPropertyList: wrappedPlist, format: .xml, options: 0)
        try wrappedData.write(to: wrappedURL.appendingPathComponent("Info.plist"))

        let inspection = try #require(AppBundleInspector.inspectAppBundle(at: appURL))
        #expect(inspection.isIOSAppWrapper == true)
        #expect(inspection.declaresHTTPHandler == true)

        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 810,
                executablePath: appURL.appendingPathComponent("Wrapper/WrappedBrowser.app/WrappedBrowser").path,
                bundleName: inspection.bundleName,
                bundleIdentifier: inspection.bundleIdentifier,
                hasValidCodeSignature: true,
                declaresHTTPHandler: inspection.declaresHTTPHandler,
                hasEmbeddedWebEngine: inspection.hasEmbeddedWebEngine,
                isIOSAppWrapper: inspection.isIOSAppWrapper
            ),
        ]

        var config = PolicyConfiguration.default
        config.browserHardening.autoDetectHeuristicBrowsers = true

        let outcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
            .enforce(with: config)
        #expect(outcome.sentSIGTERM.contains(810))
    }

    @Test("Safe Apple app auto-trust exempts verified Notes from keyword matching but respects explicit blocks and blocks spoofs")
    func safeAppleAppAutoTrustVersusExplicitBlockAndSpoofing() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 820,
                executablePath: "/System/Applications/Notes.app/Contents/MacOS/Notes",
                bundleName: "Notes",
                bundleIdentifier: "com.apple.Notes",
                signingIdentifier: "com.apple.Notes",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 821,
                executablePath: "/Applications/FakeNotes.app/Contents/MacOS/Notes",
                bundleName: "Notes",
                bundleIdentifier: "com.apple.Notes",
                signingIdentifier: nil,
                hasValidCodeSignature: false
            ),
        ]

        var config = PolicyConfiguration.default
        config.webFilter.autoTrustSafeAppleApps = true
        config.webFilter.keywordScope = .allApps
        config.webFilter.blockedKeywords = ["notes"]

        let keywordOutcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
            .enforce(with: config)
        #expect(!keywordOutcome.sentSIGTERM.contains(820))
        #expect(keywordOutcome.sentSIGTERM.contains(821))

        // Tier 2 explicit App Blocker always overrides Tier 3 safe-app auto-trust.
        config.appBlocker.alwaysBlockedAppIdentifiers = ["com.apple.Notes"]
        let blockedOutcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
            .enforce(with: config)
        #expect(blockedOutcome.sentSIGTERM.contains(820))
    }

    @Test("ProcessEnforcer emits structured TerminatedProcessEvent metadata for New-App Guard and Embedded Web Engine blocks")
    func structuredTerminatedEventsForQuarantineInbox() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 830,
                executablePath: "/Applications/CrystalFetch.app/Contents/MacOS/CrystalFetch",
                bundleName: "CrystalFetch",
                bundleDisplayName: "CrystalFetch",
                bundleIdentifier: "llc.turing.CrystalFetch",
                signingIdentifier: "llc.turing.CrystalFetch",
                hasValidCodeSignature: true,
                declaresHTTPHandler: false,
                hasEmbeddedWebEngine: false
            ),
            RunningProcessInfo(
                pid: 831,
                executablePath: "/Applications/WebWrapper.app/Contents/MacOS/WebWrapper",
                bundleName: "WebWrapper",
                bundleDisplayName: "WebWrapper",
                bundleIdentifier: "com.example.WebWrapper",
                signingIdentifier: "com.example.WebWrapper",
                hasValidCodeSignature: true,
                declaresHTTPHandler: false,
                hasEmbeddedWebEngine: true
            ),
            RunningProcessInfo(
                pid: 832,
                executablePath: "/Applications/HandBrake.app/Contents/MacOS/HandBrake",
                bundleName: "HandBrake",
                bundleDisplayName: "HandBrake",
                bundleIdentifier: "fr.handbrake.HandBrake",
                signingIdentifier: "fr.handbrake.HandBrake",
                hasValidCodeSignature: true,
                declaresHTTPHandler: false,
                hasEmbeddedWebEngine: false
            ),
        ]

        var config = PolicyConfiguration.default
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch
        config.appBlocker.approvedAppIdentifiers = ["com.example.ApprovedApp"]
        config.appBlocker.alwaysBlockedAppIdentifiers = ["fr.handbrake.HandBrake"]
        config.browserHardening.blockEmbeddedWebViewApps = true

        let outcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
            .enforce(with: config)

        let crystal = outcome.terminatedEvents.first { $0.pid == 830 }
        #expect(crystal?.verifiedIdentifier == "llc.turing.CrystalFetch")
        #expect(crystal?.displayName == "CrystalFetch")
        #expect(crystal?.reasonTag == "New-App Guard")
        #expect(crystal?.canApproveFromQuarantine == true)
        #expect(crystal?.isBrowserOrWebEngine == false)

        let webWrapper = outcome.terminatedEvents.first { $0.pid == 831 }
        #expect(webWrapper?.verifiedIdentifier == "com.example.WebWrapper")
        #expect(webWrapper?.reasonTag == "Unapproved Embedded Web Engine")
        #expect(webWrapper?.canApproveFromQuarantine == true)
        #expect(webWrapper?.isBrowserOrWebEngine == true)

        let handbrake = outcome.terminatedEvents.first { $0.pid == 832 }
        #expect(handbrake?.reasonTag == "24/7 App Block")
        #expect(handbrake?.canApproveFromQuarantine == false)

        // AppTranslocation quarantined bundles are transient downloads, while standard $TMPDIR compiler helpers are not
        #expect(
            AppBundleInspector.isTransientDownloadLocation(
                "/private/var/folders/g3/abc/T/AppTranslocation/1234/d/BadBrowser.app/Contents/MacOS/BadBrowser"
            ) == true
        )
        #expect(
            AppBundleInspector.isTransientDownloadLocation(
                "/private/var/folders/g3/abc/T/TemporaryDirectory.xyz/coreguard-mac-manifest"
            ) == false
        )
        #expect(
            AppBundleInspector.isTransientDownloadLocation(
                "/Users/alice/Downloads/TorBrowser.app/Contents/MacOS/firefox"
            ) == true
        )
        #expect(
            AppBundleInspector.isTransientDownloadLocation(
                "/Volumes/Installer/BadApp.app/Contents/MacOS/BadApp"
            ) == true
        )
        #expect(
            AppBundleInspector.isTransientDownloadLocation(
                "/private/var/tmp/dropper"
            ) == true
        )
        #expect(
            AppBundleInspector.isTransientDownloadLocation(
                "/Users/alice/Library/Caches/bazelisk/downloads/sha256/abc/bin/bazel"
            ) == false
        )
        #expect(
            AppBundleInspector.isTransientDownloadLocation(
                "/private/var/tmp/_bazel_alice/abc/install/def/bazel"
            ) == true
        )
        #expect(
            AppBundleInspector.isTransientDownloadLocation(
                "/Volumes/USB/var/tmp/_bazel_/Evil.app/Contents/MacOS/Evil"
            ) == true
        )

        // Approved standalone CLI executable path works under New-App Guard, while unapproved Downloads binary is blocked
        let cliController = MockProcessController()
        cliController.processes = [
            RunningProcessInfo(
                pid: 910,
                executablePath: "/Users/alice/Downloads/custom-cli",
                hasValidCodeSignature: false
            ),
            RunningProcessInfo(
                pid: 911,
                executablePath: "/Users/alice/Downloads/blocked-cli",
                hasValidCodeSignature: false
            ),
        ]
        var cliConfig = PolicyConfiguration.default
        cliConfig.appBlocker.newAppGuardMode = .delayBeforeLaunch
        cliConfig.appBlocker.approvedAppIdentifiers = ["/Users/alice/Downloads/custom-cli"]

        let cliOutcome = ProcessEnforcer(controller: cliController, selfPID: 999, gracePeriod: 0)
            .enforce(with: cliConfig)
        #expect(cliOutcome.sentSIGTERM == [911])
        #expect(cliOutcome.terminatedEvents.first?.executablePath == "/Users/alice/Downloads/blocked-cli")
        #expect(cliOutcome.terminatedEvents.first?.canApproveFromQuarantine == true)
    }

    @Test("ProcessEnforcer rejects ad-hoc spoofing of CoreGuard, allowed browser, or Apple Developer signing identifiers")
    func rejectsAdHocSigningSpoofs() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 951,
                executablePath: "/Applications/FakeSpoof.app/Contents/MacOS/FakeSpoof",
                bundleIdentifier: "com.evil.spoof",
                signingIdentifier: "com.blockerlab.coreguard.app",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: false
            ),
            RunningProcessInfo(
                pid: 952,
                executablePath: "/Applications/FakeChrome.app/Contents/MacOS/FakeChrome",
                bundleIdentifier: "com.google.Chrome",
                signingIdentifier: "com.google.Chrome",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: false,
                declaresHTTPHandler: true
            ),
            RunningProcessInfo(
                pid: 953,
                executablePath: "/Applications/FakeDev.app/Contents/MacOS/FakeDev",
                bundleIdentifier: "com.apple.dt.fake",
                signingIdentifier: "com.apple.dt.fake",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: false
            ),
        ]

        var config = PolicyConfiguration.recommendedHardened
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.allowedManagedBrowsers = [.chrome]
        config.appBlocker.newAppGuardMode = .lockCompletely

        let outcome = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 0)
            .enforce(with: config)
        #expect(outcome.sentSIGTERM.contains(951))
        #expect(outcome.sentSIGTERM.contains(952))
        #expect(outcome.sentSIGTERM.contains(953))
    }

    @Test("AppBundleInspector.normalizeLexicalPath & isTransientDownloadLocation handle traversal, Bazel, and cache paths")
    func lexicalPathNormalizationAndTransientDownloadChecks() {
        #expect(AppBundleInspector.normalizeLexicalPath("/Applications/../tmp/evil") == "/tmp/evil")
        #expect(AppBundleInspector.normalizeLexicalPath("/tmp/../Applications/Good.app") == "/Applications/Good.app")
        #expect(AppBundleInspector.normalizeLexicalPath("/private//var/./tmp/_bazel_user/hash/execroot") == "/private/var/tmp/_bazel_user/hash/execroot")

        #expect(AppBundleInspector.isTransientDownloadLocation("/Applications/../tmp/evil") == true)
        #expect(AppBundleInspector.isTransientDownloadLocation("/tmp/../Applications/Good.app") == false)
        #expect(AppBundleInspector.isTransientDownloadLocation("/private/tmp/payload.app/Contents/MacOS/payload") == true)
        #expect(AppBundleInspector.isTransientDownloadLocation("/private/var/tmp/_bazel_yehia/abc123/execroot/tool") == true)
        #expect(AppBundleInspector.isTransientDownloadLocation("/Users/alice/Downloads/Installer.app/Contents/MacOS/Installer") == true)
        #expect(AppBundleInspector.isTransientDownloadLocation("/Users/alice/Library/Caches/bazelisk/downloads/bazel") == false)
        #expect(AppBundleInspector.isTransientDownloadLocation("/Volumes/Installer/App.app/Contents/MacOS/App") == true)
    }

    @Test("DarwinProcessController caches steady-state processes across repeated scans")
    func darwinProcessControllerRepeatedScanCache() {
        let controller = DarwinProcessController()
        let first = controller.listRunningProcesses()
        let start = CFAbsoluteTimeGetCurrent()
        let second = controller.listRunningProcesses()
        let secondElapsed = CFAbsoluteTimeGetCurrent() - start

        let selfPID = getpid()
        #expect(first.count > 128)
        #expect(second.count > 128)
        let firstSelf = first.first { $0.pid == selfPID }
        let secondSelf = second.first { $0.pid == selfPID }
        #expect(firstSelf != nil)
        #expect(firstSelf == secondSelf)
        #expect(secondElapsed < 0.25)
    }

    @Test("ProcessEnforcer invalidates clean-process cache on focus, allowance lease, and settings context transitions")
    func cleanProcessCacheInvalidationAcrossPolicyTransitions() {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 971,
                executablePath: "/Applications/Slack.app/Contents/MacOS/Slack",
                bundleName: "Slack",
                bundleIdentifier: "com.tinyspeck.slackmacgap",
                signingIdentifier: "com.tinyspeck.slackmacgap",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 972,
                executablePath: "/System/Library/ExtensionKit/Extensions/ProfilesSettingsExt.appex/Contents/MacOS/ProfilesSettingsExt",
                bundleName: "ProfilesSettingsExt",
                bundleIdentifier: "com.apple.profiles-settings.extension",
                signingIdentifier: "com.apple.profiles-settings.extension",
                hasValidCodeSignature: true
            ),
        ]

        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.appBlocker.focusModeEnabled = false
        config.appBlocker.blockedAppIdentifiers = ["com.tinyspeck.slackmacgap"]
        config.shields.protectSensitiveSettingsPanesWhenLocked = true
        config.shields.blockedSettingsItems = ["device management / profiles"]

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0, tamperGracePeriod: 0.0)

        // 1. Both spared initially (Focus off, allowProfilesExtension true)
        let pass1 = enforcer.enforce(
            with: config,
            settingsGuardContext: SettingsExtensionGuardContext(allowPrivacySecurityExtension: true, allowProfilesExtension: true),
            at: now
        )
        #expect(pass1.sentSIGTERM.isEmpty)

        // 2. Flip Focus Mode on -> Slack must be terminated immediately despite prior clean cache entry
        config.appBlocker.focusModeEnabled = true
        let pass2 = enforcer.enforce(
            with: config,
            settingsGuardContext: SettingsExtensionGuardContext(allowPrivacySecurityExtension: true, allowProfilesExtension: true),
            at: now.addingTimeInterval(1)
        )
        #expect(pass2.sentSIGTERM == [971])

        // 3. Grant temporary allowance lease to Slack -> spared again; once lease expires -> terminated immediately
        config.appBlocker.dailyAllowance = DailyAllowanceConfig(
            enabled: true,
            dailyBudgetMinutes: 15,
            eligibleAppIdentifiers: ["com.tinyspeck.slackmacgap"]
        )
        config.appBlocker.activeAllowanceLease = TemporaryAllowanceLease(
            dayKey: TemporaryAllowanceLease.dayKey(for: now),
            secondsUsedToday: 60,
            activeUntil: now.addingTimeInterval(120)
        )
        let duringLease = enforcer.enforce(
            with: config,
            settingsGuardContext: SettingsExtensionGuardContext(allowPrivacySecurityExtension: true, allowProfilesExtension: true),
            at: now.addingTimeInterval(2)
        )
        #expect(duringLease.sentSIGTERM.isEmpty)

        let afterLease = enforcer.enforce(
            with: config,
            settingsGuardContext: SettingsExtensionGuardContext(allowPrivacySecurityExtension: true, allowProfilesExtension: true),
            at: now.addingTimeInterval(125)
        )
        #expect(afterLease.sentSIGTERM == [971])

        // 4. Flip allowProfilesExtension to false -> ProfilesSettingsExt terminated immediately
        controller.processes.removeAll { $0.pid == 971 }
        let pass4 = enforcer.enforce(
            with: config,
            settingsGuardContext: SettingsExtensionGuardContext(allowPrivacySecurityExtension: true, allowProfilesExtension: false),
            at: now.addingTimeInterval(126)
        )
        #expect(pass4.sentSIGTERM == [972])
    }

    @Test("ProcessEnforcer evaluates Tier 5 AppTrustRules, respects anti-bypass EmbeddedWeb flag, and never overrides Tier 2/3 blocks")
    func tier5AppTrustRulesAndTierPrecedence() {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let controller = MockProcessController()
        controller.processes = [
            // 1. Covered by .installFolder rule (JetBrains GoLand)
            RunningProcessInfo(
                pid: 1001,
                executablePath: "/Users/alice/Library/Application Support/JetBrains/Toolbox/apps/GoLand/GoLand.app/Contents/MacOS/goland",
                bundleIdentifier: "com.jetbrains.goland",
                signingIdentifier: "com.jetbrains.goland",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: true
            ),
            // 2. Covered by .developerTeamID rule (trusted Team ID)
            RunningProcessInfo(
                pid: 1002,
                executablePath: "/Applications/IndieTool.app/Contents/MacOS/IndieTool",
                bundleIdentifier: "com.indie.tool",
                signingIdentifier: "com.indie.tool",
                teamIdentifier: "INDIE12345",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: true
            ),
            // 3. Ad-hoc spoof claiming the same Team ID -> MUST be blocked
            RunningProcessInfo(
                pid: 1003,
                executablePath: "/Applications/SpoofIndie.app/Contents/MacOS/SpoofIndie",
                bundleIdentifier: "com.evil.spoof",
                signingIdentifier: "com.evil.spoof",
                teamIdentifier: "INDIE12345",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: false,
                isAdHocSignature: true
            ),
            // 4. Covered by .exactBinary rule (CLI in Downloads)
            RunningProcessInfo(
                pid: 1004,
                executablePath: "/Users/alice/Downloads/approved-cli",
                hasValidCodeSignature: false
            ),
            // 5. Unapproved binary in Downloads -> MUST be blocked
            RunningProcessInfo(
                pid: 1005,
                executablePath: "/Users/alice/Downloads/unapproved-cli",
                hasValidCodeSignature: false
            ),
            // 6. Covered by .bundleOrSigningID with overridesEmbeddedWebEngine == false -> still blocked by Embedded Web guard!
            RunningProcessInfo(
                pid: 1006,
                executablePath: "/Applications/LearningWebApp.app/Contents/MacOS/LearningWebApp",
                bundleIdentifier: "com.test.learningweb",
                signingIdentifier: "com.test.learningweb",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: true,
                hasEmbeddedWebEngine: true
            ),
            // 7. Explicitly 24/7 always-blocked app inside a trusted folder -> Tier 3 STILL blocks it!
            RunningProcessInfo(
                pid: 1007,
                executablePath: "/Users/alice/Library/Application Support/JetBrains/BlockedHelper.app/Contents/MacOS/BlockedHelper",
                bundleIdentifier: "com.explicit.blocked",
                signingIdentifier: "com.explicit.blocked",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: true
            ),
        ]

        var config = PolicyConfiguration.default
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch
        config.browserHardening.blockEmbeddedWebViewApps = true
        config.appBlocker.alwaysBlockedAppIdentifiers = ["com.explicit.blocked"]
        config.appBlocker.appTrustRules = [
            AppTrustRule(
                scope: .installFolder,
                value: "/Users/alice/Library/Application Support/JetBrains",
                displayName: "JetBrains"
            ),
            AppTrustRule(
                scope: .developerTeamID,
                value: "INDIE12345",
                displayName: "Indie Studio"
            ),
            AppTrustRule(
                scope: .exactBinary,
                value: "/Users/alice/Downloads/approved-cli",
                displayName: "approved-cli"
            ),
            AppTrustRule(
                scope: .bundleOrSigningID,
                value: "com.test.learningweb",
                displayName: "LearningWebApp",
                overridesEmbeddedWebEngine: false,
                overridesNewAppGuard: true
            ),
        ]

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 0)
        let outcome = enforcer.enforce(with: config, at: now)
        #expect(Set(outcome.sentSIGTERM) == Set([1003, 1005, 1006, 1007]))
    }

    @Test("ProcessEnforcer Audit Learning logs dry-run events with parent attribution without killing or duplicating across ticks")
    func auditLearningDryRunParentAttributionAndDeduplication() {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 1100,
                ppid: 1,
                executablePath: "/Applications/Cursor.app/Contents/MacOS/Cursor",
                bundleName: "Cursor",
                bundleIdentifier: "com.todesktop.230313mzl4w4u92",
                signingIdentifier: "com.todesktop.230313mzl4w4u92",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: true
            ),
            RunningProcessInfo(
                pid: 1101,
                ppid: 1100,
                executablePath: "/bin/zsh",
                processName: "zsh",
                hasValidCodeSignature: true,
                hasTrustedSigningAuthority: true
            ),
            RunningProcessInfo(
                pid: 1102,
                ppid: 1101,
                executablePath: "/Users/alice/Downloads/bazel-helper",
                hasValidCodeSignature: false
            ),
        ]

        var config = PolicyConfiguration.default
        config.appBlocker.newAppGuardMode = .auditLearning
        config.appBlocker.approvedAppIdentifiers = ["com.todesktop.230313mzl4w4u92"]

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 0)

        let tick1 = enforcer.enforce(with: config, at: now)
        #expect(tick1.sentSIGTERM.isEmpty)
        #expect(tick1.sentSIGKILL.isEmpty)
        #expect(tick1.terminatedEvents.isEmpty)
        let dryEvent = tick1.dryRunAuditEvents.first
        #expect(tick1.dryRunAuditEvents.count == 1)
        #expect(dryEvent?.pid == 1102)
        #expect(dryEvent?.wasDryRunAudit == true)
        #expect(dryEvent?.canApproveFromQuarantine == true)
        #expect(dryEvent?.parentDisplayName == "Cursor")
        #expect(dryEvent?.parentAppGroupKey == "bundle:com.todesktop.230313mzl4w4u92")

        // Second tick on same running PID emits 0 duplicate dry-run events
        let tick2 = enforcer.enforce(with: config, at: now.addingTimeInterval(1))
        #expect(tick2.sentSIGTERM.isEmpty)
        #expect(tick2.dryRunAuditEvents.isEmpty)
    }

    @Test("Managed browser updaters are allowed in canonical updater dirs while staged browsers outside /Applications stay rejected")
    func managedBrowserUpdatersCanonicalPathsAndEnforcement() {
        let now = Date(timeIntervalSince1970: 1_750_000_000)

        // Canonical updater path checks
        let edgeUpdaterPath = "/Users/alice/Library/Application Support/Microsoft/EdgeUpdater/160.0.4442.0/EdgeUpdater.app/Contents/MacOS/EdgeUpdater"
        let stagedEdgeBrowserPath = "/Users/alice/Library/Application Support/Microsoft/EdgeUpdater/apps/msedge-stable/159.0.4402.55/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"
        let googleUpdaterPath = "/Library/Application Support/Google/GoogleUpdater/132.0.0.0/GoogleUpdater.app/Contents/MacOS/GoogleUpdater"
        let braveUpdaterPath = "/Users/alice/Library/Application Support/BraveSoftware/BraveUpdater/1.0/BraveUpdater.app/Contents/MacOS/BraveUpdater"
        let mozillaUpdaterPath = "/Users/alice/Library/Caches/Mozilla/updates/Applications/Firefox/updates/0/updater.app/Contents/MacOS/org.mozilla.updater"

        #expect(AppBundleInspector.isCanonicalManagedBrowserLocation(edgeUpdaterPath, forSigningIdentifier: "com.microsoft.EdgeUpdater") == true)
        #expect(AppBundleInspector.isCanonicalManagedBrowserLocation("/Users/alice/Downloads/EdgeUpdater.app/Contents/MacOS/EdgeUpdater", forSigningIdentifier: "com.microsoft.EdgeUpdater") == false)
        #expect(AppBundleInspector.isCanonicalManagedBrowserLocation(stagedEdgeBrowserPath, forSigningIdentifier: "com.microsoft.edgemac") == false)
        #expect(AppBundleInspector.isCanonicalManagedBrowserLocation(googleUpdaterPath, forSigningIdentifier: "com.google.GoogleUpdater") == true)
        #expect(AppBundleInspector.isCanonicalManagedBrowserLocation(braveUpdaterPath, forSigningIdentifier: "com.brave.BraveUpdater") == true)
        #expect(AppBundleInspector.isCanonicalManagedBrowserLocation(mozillaUpdaterPath, forSigningIdentifier: "org.mozilla.updater") == true)

        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.google.GoogleUpdater") == "EQHXZ8M8AW")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.google.Keystone.Agent") == "EQHXZ8M8AW")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.microsoft.EdgeUpdater.helper") == "UBF8T346G9")
        #expect(AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: "com.brave.BraveUpdater.helper") == "KL8N8XSYF4")

        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadResource,
                signingIdentifier: "com.microsoft.EdgeUpdater",
                teamIdentifier: "UBF8T346G9",
                bundlePath: edgeUpdaterPath
            ) == "UBF8T346G9"
        )
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadResource,
                signingIdentifier: "com.google.GoogleUpdater",
                teamIdentifier: "EQHXZ8M8AW",
                bundlePath: googleUpdaterPath
            ) == "EQHXZ8M8AW"
        )
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadResource,
                signingIdentifier: "com.brave.BraveUpdater",
                teamIdentifier: "KL8N8XSYF4",
                bundlePath: braveUpdaterPath
            ) == "KL8N8XSYF4"
        )
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadResource,
                signingIdentifier: "org.mozilla.updater",
                teamIdentifier: "43AQ936H96",
                bundlePath: mozillaUpdaterPath
            ) == "43AQ936H96"
        )
        #expect(
            AppBundleInspector.isManagedBrowserResourceFallbackEligible(
                validityStatus: errSecCSBadResource,
                signingIdentifier: "com.microsoft.edgemac",
                teamIdentifier: "UBF8T346G9",
                bundlePath: stagedEdgeBrowserPath
            ) == nil
        )

        // End-to-end ProcessEnforcer checks
        let validEdgeUpdater = RunningProcessInfo(
            pid: 2101,
            ppid: 1,
            executablePath: edgeUpdaterPath,
            bundleName: "EdgeUpdater",
            bundleIdentifier: "com.microsoft.EdgeUpdater",
            signingIdentifier: "com.microsoft.EdgeUpdater",
            teamIdentifier: "UBF8T346G9",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "UBF8T346G9")
        )
        let wrongTeamEdgeUpdater = RunningProcessInfo(
            pid: 2102,
            ppid: 1,
            executablePath: edgeUpdaterPath,
            bundleName: "EdgeUpdater",
            bundleIdentifier: "com.microsoft.EdgeUpdater",
            signingIdentifier: "com.microsoft.EdgeUpdater",
            teamIdentifier: "EVILTEAM99",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "EVILTEAM99")
        )
        let downloadsEdgeUpdater = RunningProcessInfo(
            pid: 2103,
            ppid: 1,
            executablePath: "/Users/alice/Downloads/EdgeUpdater.app/Contents/MacOS/EdgeUpdater",
            bundleName: "EdgeUpdater",
            bundleIdentifier: "com.microsoft.EdgeUpdater",
            signingIdentifier: "com.microsoft.EdgeUpdater",
            teamIdentifier: "UBF8T346G9",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "UBF8T346G9")
        )

        let controller = MockProcessController()
        controller.processes = [validEdgeUpdater, wrongTeamEdgeUpdater, downloadsEdgeUpdater]

        var allowedConfig = PolicyConfiguration.default
        allowedConfig.browserHardening.managedBrowsersEnabled = true
        allowedConfig.browserHardening.blockUnmanagedBrowsers = true
        allowedConfig.browserHardening.allowedManagedBrowsers = [.edge]
        allowedConfig.appBlocker.newAppGuardMode = .delayBeforeLaunch

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 0)
        let allowedResult = enforcer.enforce(with: allowedConfig, at: now)
        #expect(!allowedResult.sentSIGTERM.contains(2101))
        #expect(allowedResult.dryRunAuditEvents.isEmpty)
        #expect(allowedResult.sentSIGTERM.contains(2102))
        #expect(allowedResult.sentSIGTERM.contains(2103))

        // In Audit Learning mode, valid EdgeUpdater must still not emit a dry-run alert
        var auditConfig = allowedConfig
        auditConfig.appBlocker.newAppGuardMode = .auditLearning
        let auditController = MockProcessController()
        auditController.processes = [validEdgeUpdater]
        let auditEnforcer = ProcessEnforcer(controller: auditController, selfPID: 999, gracePeriod: 0)
        let auditResult = auditEnforcer.enforce(with: auditConfig, at: now)
        #expect(auditResult.sentSIGTERM.isEmpty)
        #expect(auditResult.dryRunAuditEvents.isEmpty)

        // When Edge is NOT allowed, EdgeUpdater is blocked as Disallowed Managed Browser
        var disallowedConfig = allowedConfig
        disallowedConfig.browserHardening.allowedManagedBrowsers = [.chrome]
        let disallowedController = MockProcessController()
        disallowedController.processes = [validEdgeUpdater]
        let disallowedEnforcer = ProcessEnforcer(controller: disallowedController, selfPID: 999, gracePeriod: 0)
        let disallowedResult = disallowedEnforcer.enforce(with: disallowedConfig, at: now)
        #expect(disallowedResult.sentSIGTERM.contains(2101))
        #expect(disallowedResult.terminatedEvents.first?.reasonTag.contains("Disallowed Managed Browser") == true)
    }

    @Test("Safari CacheDeleteExtension.appex is spared when Safari is blocked, and versioned Xcode/Toolchain paths qualify")
    func safariAppexAndAppleDeveloperToolchainPaths() {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let cacheDeleteExt = RunningProcessInfo(
            pid: 2201,
            ppid: 1,
            executablePath: "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/PlugIns/CacheDeleteExtension.appex/Contents/MacOS/CacheDeleteExtension",
            bundleName: "CacheDeleteExtension",
            bundleIdentifier: "com.apple.Safari.CacheDeleteExtension",
            signingIdentifier: "com.apple.Safari.CacheDeleteExtension",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .applePlatform,
            declaresHTTPHandler: false,
            hasEmbeddedWebEngine: false
        )
        let controller = MockProcessController()
        controller.processes = [cacheDeleteExt]

        var config = PolicyConfiguration.recommendedHardened
        config.browserHardening.allowSafari = false
        config.browserHardening.blockUnmanagedBrowsers = true
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 0)
        let result = enforcer.enforce(with: config, at: now)
        #expect(!result.sentSIGTERM.contains(2201))
        #expect(!result.sentSIGKILL.contains(2201))

        #expect(ProcessEnforcer.isAppleDeveloperToolchainPath("/Library/Developer/CommandLineTools/usr/bin/swift-frontend") == true)
        #expect(ProcessEnforcer.isAppleDeveloperToolchainPath("/Library/Developer/Toolchains/swift-latest.xctoolchain/usr/bin/swift") == true)
        #expect(ProcessEnforcer.isAppleDeveloperToolchainPath("/Applications/Xcode.app/Contents/Developer/usr/bin/git") == true)
        #expect(ProcessEnforcer.isAppleDeveloperToolchainPath("/Applications/Xcode-16.2.app/Contents/Developer/usr/bin/clang") == true)
        #expect(ProcessEnforcer.isAppleDeveloperToolchainPath("/Users/alice/Downloads/swift-frontend") == false)
    }

    private static func makeSyntheticThinMachO64(dylibPath: String) -> Data {
        func appendLE32(_ value: UInt32, to data: inout Data) {
            var le = value.littleEndian
            withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
        }
        var pathBytes = Array(dylibPath.utf8)
        pathBytes.append(0)
        let rawCmdSize = 24 + pathBytes.count
        let alignedCmdSize = (rawCmdSize + 7) & ~7

        var cmd = Data()
        appendLE32(0x0c, to: &cmd) // LC_LOAD_DYLIB
        appendLE32(UInt32(alignedCmdSize), to: &cmd)
        appendLE32(24, to: &cmd) // name offset
        appendLE32(0, to: &cmd) // timestamp
        appendLE32(0, to: &cmd) // current_version
        appendLE32(0, to: &cmd) // compatibility_version
        cmd.append(contentsOf: pathBytes)
        while cmd.count < alignedCmdSize {
            cmd.append(0)
        }

        var header = Data()
        appendLE32(0xfeed_facf, to: &header) // MH_MAGIC_64
        appendLE32(0x0100_000c, to: &header) // arm64
        appendLE32(0, to: &header)
        appendLE32(2, to: &header) // MH_EXECUTE
        appendLE32(1, to: &header) // ncmds
        appendLE32(UInt32(cmd.count), to: &header) // sizeofcmds
        appendLE32(0, to: &header) // flags
        appendLE32(0, to: &header) // reserved
        header.append(cmd)
        return header
    }

    private static func makeSyntheticFatMachO(slice: Data) -> Data {
        func appendBE32(_ value: UInt32, to data: inout Data) {
            var be = value.bigEndian
            withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
        }
        var data = Data()
        appendBE32(0xcafe_babe, to: &data) // FAT_MAGIC
        appendBE32(1, to: &data) // nfat_arch
        let sliceOffset: UInt32 = 4096
        appendBE32(0x0100_000c, to: &data) // cputype
        appendBE32(0, to: &data) // cpusubtype
        appendBE32(sliceOffset, to: &data) // offset
        appendBE32(UInt32(slice.count), to: &data) // size
        appendBE32(12, to: &data) // align
        while data.count < Int(sliceOffset) {
            data.append(0)
        }
        data.append(slice)
        return data
    }

    @Test("AppBundleInspector detects Mach-O WebKit/libtorrent, magnet/yt-dlp bundles, and standalone media downloaders")
    func machOWebKitAndDownloaderDetection() throws {
        // Synthetic thin 64-bit Mach-O linking WebKit
        let webKitMachO = Self.makeSyntheticThinMachO64(
            dylibPath: "/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit"
        )
        let webKitSig = AppBundleInspector.inspectMachOLinkedSignals(from: webKitMachO)
        #expect(webKitSig.linksWebKitFramework == true)
        #expect(webKitSig.linksLibTorrent == false)

        // Synthetic FAT Mach-O linking libtorrent
        let torrentSlice = Self.makeSyntheticThinMachO64(dylibPath: "@rpath/libtorrent-rasterbar.2.0.dylib")
        let fatTorrent = Self.makeSyntheticFatMachO(slice: torrentSlice)
        let torrentSig = AppBundleInspector.inspectMachOLinkedSignals(from: fatTorrent)
        #expect(torrentSig.linksWebKitFramework == false)
        #expect(torrentSig.linksLibTorrent == true)

        // Plain non-Mach-O data fails closed safely
        let plainSig = AppBundleInspector.inspectMachOLinkedSignals(from: Data("#!/bin/sh\necho hello\n".utf8))
        #expect(plainSig == AppBundleInspector.MachOLinkedSignals())

        // Temp .app bundle with magnet URL scheme, .torrent doc type, and bundled yt-dlp
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-dl-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let appURL = tempRoot.appendingPathComponent("MediaGrabber.app", isDirectory: true)
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let resDir = appURL.appendingPathComponent("Contents/Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let plist: [String: Any] = [
            "CFBundleName": "MediaGrabber",
            "CFBundleIdentifier": "com.example.mediagrabber",
            "CFBundleExecutable": "MediaGrabber",
            "CFBundleURLTypes": [["CFBundleURLSchemes": ["magnet"]]],
            "CFBundleDocumentTypes": [["CFBundleTypeExtensions": ["torrent"]]],
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: appURL.appendingPathComponent("Contents/Info.plist"))
        try webKitMachO.write(to: macOSDir.appendingPathComponent("MediaGrabber"))
        try Data("#!/bin/sh\n".utf8).write(to: resDir.appendingPathComponent("yt-dlp"))

        let inspected = try #require(AppBundleInspector.inspectAppBundle(at: appURL))
        #expect(inspected.linksWebKitFramework == true)
        #expect(inspected.hasMediaDownloaderOrP2P == true)
        #expect(inspected.mediaDownloaderSignal == "Torrent / P2P")

        // Standalone CLI downloader detection (never flags curl, wget, ffmpeg, or normal scripts)
        #expect(
            AppBundleInspector.detectStandaloneMediaDownloaderSignal(
                executablePath: "/opt/homebrew/bin/yt-dlp",
                processName: "yt-dlp",
                commandLineArgs: ["/opt/homebrew/bin/yt-dlp"]
            ) == "Media Downloader"
        )
        #expect(
            AppBundleInspector.detectStandaloneMediaDownloaderSignal(
                executablePath: "/opt/homebrew/opt/python@3.12/bin/python3.12",
                processName: "python3.12",
                commandLineArgs: ["python3", "-m", "yt_dlp", "example.com"]
            ) == "Media Downloader"
        )
        #expect(
            AppBundleInspector.detectStandaloneMediaDownloaderSignal(
                executablePath: "/usr/bin/curl",
                processName: "curl",
                commandLineArgs: ["curl", "-O", "example.com"]
            ) == nil
        )
        #expect(
            AppBundleInspector.detectStandaloneMediaDownloaderSignal(
                executablePath: "/opt/homebrew/bin/ffmpeg",
                processName: "ffmpeg",
                commandLineArgs: ["ffmpeg", "-version"]
            ) == nil
        )
        #expect(
            AppBundleInspector.detectStandaloneMediaDownloaderSignal(
                executablePath: "/opt/homebrew/bin/python3",
                processName: "python3",
                commandLineArgs: ["python3", "manage.py", "runserver"]
            ) == nil
        )
    }

    @Test("ProcessEnforcer SmartQuarantineScope.webAndDownloaderApps isolates risk apps while allowing harmless utilities")
    func smartQuarantineWebAndDownloaderScopeEnforcement() {
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 3101,
                executablePath: "/Applications/HarmlessCalc.app/Contents/MacOS/HarmlessCalc",
                bundleIdentifier: "com.example.HarmlessCalc",
                signingIdentifier: "com.example.HarmlessCalc",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 3102,
                executablePath: "/Applications/MiniWeb.app/Contents/MacOS/MiniWeb",
                bundleIdentifier: "com.example.MiniWeb",
                signingIdentifier: "com.example.MiniWeb",
                hasValidCodeSignature: true,
                linksWebKitFramework: true
            ),
            RunningProcessInfo(
                pid: 3103,
                executablePath: "/Applications/SomeiOSApp.app/Wrapper/SomeiOSApp.app/SomeiOSApp",
                bundleIdentifier: "com.example.SomeiOSApp",
                signingIdentifier: "com.example.SomeiOSApp",
                hasValidCodeSignature: true,
                isIOSAppWrapper: true
            ),
            RunningProcessInfo(
                pid: 3104,
                executablePath: "/opt/homebrew/opt/python@3.12/bin/python3.12",
                processName: "python3.12",
                hasValidCodeSignature: false,
                commandLineArgs: ["python3", "-m", "yt_dlp", "example.com"]
            ),
            RunningProcessInfo(
                pid: 3105,
                executablePath: "/Applications/ApprovedWebKit.app/Contents/MacOS/ApprovedWebKit",
                bundleIdentifier: "com.example.ApprovedWebKit",
                signingIdentifier: "com.example.ApprovedWebKit",
                hasValidCodeSignature: true,
                linksWebKitFramework: true
            ),
        ]

        var config = PolicyConfiguration.default
        config.appBlocker.protectionMode = .smartProtection
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch
        config.appBlocker.smartQuarantineScope = .webAndDownloaderApps
        config.appBlocker.approvedAppIdentifiers = ["com.example.ApprovedWebKit"]

        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
        let scoped = enforcer.enforce(with: config)

        // Harmless utility & approved WebKit app allowed
        #expect(!scoped.sentSIGTERM.contains(3101))
        #expect(!scoped.sentSIGTERM.contains(3105))

        // Risk apps quarantined with exact tags
        let miniWeb = scoped.terminatedEvents.first { $0.pid == 3102 }
        #expect(miniWeb?.reasonTag == "New-App Guard · In-App Browser (WebKit)")
        #expect(miniWeb?.canApproveFromQuarantine == true)
        #expect(miniWeb?.isBrowserOrWebEngine == true)

        let iosApp = scoped.terminatedEvents.first { $0.pid == 3103 }
        #expect(iosApp?.reasonTag == "New-App Guard · iOS App")
        #expect(iosApp?.isBrowserOrWebEngine == true)

        let ytdlp = scoped.terminatedEvents.first { $0.pid == 3104 }
        #expect(ytdlp?.reasonTag == "New-App Guard · Media Downloader")

        // Under .allNewApps, the harmless utility IS quarantined too
        config.appBlocker.smartQuarantineScope = .allNewApps
        let allNew = enforcer.enforce(with: config)
        let calc = allNew.terminatedEvents.first { $0.pid == 3101 }
        #expect(calc?.reasonTag == "New-App Guard")
    }

    @Test("ProcessEnforcer never blocks or logs CoreVeto native-host signed with matching local signer")
    func coreVetoNativeHostIsProtected() {
        #expect(PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains("com.blockerlab.coreguard.native-host"))
        #expect(PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains("coreguard-native-host"))

        let nativeHost = RunningProcessInfo(
            pid: 4512,
            executablePath: "/Applications/CoreGuardApp.app/Contents/Helpers/coreguard-native-host",
            processName: "coreguard-native-host",
            bundleIdentifier: nil,
            signingIdentifier: "com.blockerlab.coreguard.native-host",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .pinnedLocalMachineSigner(leafSHA256: "deadbeef")
        )
        let controller = MockProcessController()
        controller.processes = [nativeHost]
        let enforcer = ProcessEnforcer(
            controller: controller,
            selfPID: 999,
            selfPinnedLeafCertSHA256: "deadbeef"
        )
        var config = PolicyConfiguration.default
        config.appBlocker.protectionMode = .smartProtection
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch
        config.appBlocker.smartQuarantineScope = .allNewApps
        let result = enforcer.enforce(with: config)
        #expect(result.sentSIGTERM.isEmpty)
        #expect(result.terminatedEvents.isEmpty)
    }
}

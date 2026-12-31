import CorePolicy
import Foundation
import os
import Testing
@testable import coreguardd

final class MockCommandRunner: CommandExecuting, @unchecked Sendable {
    private let lock = NSLock()
    var recordedInvocations: [(executable: String, arguments: [String])] = []
    var stubbedHandler: (@Sendable (String, [String]) -> CommandResult)?

    func run(executable: String, arguments: [String]) throws -> CommandResult {
        lock.lock()
        recordedInvocations.append((executable, arguments))
        let handler = stubbedHandler
        lock.unlock()

        if let handler {
            return handler(executable, arguments)
        }
        return CommandResult(exitCode: 0)
    }
}

final class MockCaptivePortalChecker: CaptivePortalChecking, Sendable {
    private let state = OSAllocatedUnfairLock(initialState: CaptivePortalStatus.clear)

    func setStatus(_ newStatus: CaptivePortalStatus) {
        state.withLock { $0 = newStatus }
    }

    func checkStatus() async -> CaptivePortalStatus {
        state.withLock { $0 }
    }
}

@Suite("PF Anchor, NetworkSetup & Captive Portal Enforcement")
struct PFAndNetworkEnforcementTests {
    @Test("PFAnchorManager validates IP addresses, generates 53/853 lock rules, and updates pf.conf markers")
    func pfAnchorGenerationAndSync() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-pf-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        try FileManager.default.createDirectory(at: env.pfConfURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("scrub-anchor \"com.apple/*\"\n".utf8).write(to: env.pfConfURL)

        let runner = MockCommandRunner()
        let manager = PFAnchorManager(runner: runner)

        #expect(throws: EnforcementError.invalidIPAddress("8.8.8.8; block drop all")) {
            _ = try manager.generateAnchorRules(allowedIPs: ["8.8.8.8; block drop all"])
        }

        try manager.sync(active: true, provider: .cleanBrowsingFamily, in: env)

        let anchorContent = try String(contentsOf: env.pfAnchorURL, encoding: .utf8)
        #expect(anchorContent.contains("table <coreguard_allowed_dns> persist { 185.228.168.168, 185.228.169.168, 2a0d:2a00:1::, 2a0d:2a00:2:: }"))
        #expect(anchorContent.contains("block return out quick proto { tcp, udp } from any to any port { 53, 853 }"))

        let pfConf = try String(contentsOf: env.pfConfURL, encoding: .utf8)
        #expect(pfConf.contains("scrub-anchor \"com.apple/*\""))
        #expect(pfConf.contains("load anchor \"coreguard\" from \"\(env.pfAnchorURL.path)\""))

        #expect(runner.recordedInvocations.contains { $0.executable == "/sbin/pfctl" && $0.arguments == ["-n", "-f", env.pfAnchorURL.path] })
        #expect(runner.recordedInvocations.contains { $0.executable == "/sbin/pfctl" && $0.arguments == ["-a", "coreguard", "-f", env.pfAnchorURL.path] })

        try manager.teardown(in: env)
        #expect(!FileManager.default.fileExists(atPath: env.pfAnchorURL.path))
        let cleanedPfConf = try String(contentsOf: env.pfConfURL, encoding: .utf8)
        #expect(!cleanedPfConf.contains("coreguard"))
        #expect(cleanedPfConf.contains("scrub-anchor \"com.apple/*\""))
    }

    @Test("NetworkSetupManager parses enabled services and applies or restores DNS")
    func networkSetupParsingAndSync() throws {
        let sample = """
        An asterisk (*) denotes that a network service is disabled.
        Wi-Fi
        *Thunderbolt Bridge
        USB 10/100/1000 LAN
        """
        #expect(NetworkSetupManager.parseNetworkServices(from: sample) == ["Wi-Fi", "USB 10/100/1000 LAN"])

        let runner = MockCommandRunner()
        runner.stubbedHandler = { _, args in
            if args == ["-listallnetworkservices"] {
                return CommandResult(exitCode: 0, stdout: sample)
            }
            return CommandResult(exitCode: 0)
        }

        let manager = NetworkSetupManager(runner: runner)
        let managed = try manager.sync(enforcing: true, provider: .cloudflareFamily, previouslyManaged: false)
        #expect(managed == true)
        #expect(runner.recordedInvocations.contains {
            $0.arguments == ["-setdnsservers", "Wi-Fi", "1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"]
        })

        let cleared = try manager.sync(enforcing: false, provider: .cloudflareFamily, previouslyManaged: managed)
        #expect(cleared == false)
        #expect(runner.recordedInvocations.contains {
            $0.arguments == ["-setdnsservers", "Wi-Fi", "Empty"]
        })
    }

    @Test("Captive portal detection temporarily opens DNS lock and re-locks when portal clears")
    func captivePortalGraceAndRelock() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-cap-\(UUID().uuidString.prefix(8))", isDirectory: true)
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
        let portalChecker = MockCaptivePortalChecker()

        let coordinator = EnforcementCoordinator(
            environment: env,
            runner: runner,
            captivePortalChecker: portalChecker,
            processController: MockProcessController(),
            writeFirefoxIfMissingBundle: true
        )

        var config = PolicyConfiguration.recommendedHardened
        config.dns.captivePortalBypassAllowed = true

        // Portal detected -> temporary grace opens pf and clears networksetup
        portalChecker.setStatus(.captivePortalDetected)
        let graceReport = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(graceReport.inCaptiveGrace == true)
        #expect(graceReport.pfLockActive == false)
        #expect(graceReport.dnsManagedActive == false)

        // Portal signed in -> re-locks pf and networksetup immediately
        portalChecker.setStatus(.clear)
        let lockedReport = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(lockedReport.inCaptiveGrace == false)
        #expect(lockedReport.pfLockActive == true)
        #expect(lockedReport.dnsManagedActive == true)
    }

    @Test("PFAnchorManager generates QUIC block, rogue DoH table, Allowlist-Only, and Internet Blackout rules")
    func firewallRulesGeneration() throws {
        let manager = PFAnchorManager(runner: MockCommandRunner())

        let allowlistPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: .cleanBrowsingFamily,
            pfPortBlockEnabled: true,
            firewallMode: .allowlistOnly,
            blockQUICAndDoHBypassIPs: true,
            allowedDomains: ["140.82.121.4", "github.com"]
        )
        let allowlistRules = try manager.generateAnchorRules(dnsPolicy: allowlistPolicy)
        #expect(allowlistRules.contains("table <coreguard_doh_bypass> persist"))
        #expect(allowlistRules.contains("block return out quick proto udp from any to any port 443"))
        #expect(allowlistRules.contains("table <coreguard_allowlist> persist { 185.228.168.168, 185.228.169.168, 2a0d:2a00:1::, 2a0d:2a00:2::, 140.82.121.4 }"))
        #expect(allowlistRules.contains("block return out quick proto { tcp, udp } from any to any port { 80, 443 }"))

        let blackoutRules = try manager.generateAnchorRules(dnsPolicy: DNSPolicy(), scheduleActiveBlackout: true)
        #expect(blackoutRules.contains("block return out quick proto { tcp, udp } from any to any port { 80, 443 }"))
    }

    @Test("SystemHardeningManager expanded sudoers drop-in passes visudo validation and EnforcementCoordinator locks/unlocks immutable enforcement files")
    func sudoersVisudoValidationAndImmutableFileLocks() async throws {
        final class SpyFileFlags: FileFlagControlling, @unchecked Sendable {
            private let lock = NSLock()
            var lockedPaths: Set<String> = []
            var unlockedPaths: Set<String> = []
            private var currentlyImmutable: Set<String> = []

            func setSystemImmutable(_ immutable: Bool, at url: URL) throws {
                lock.lock()
                if immutable {
                    lockedPaths.insert(url.path)
                    currentlyImmutable.insert(url.path)
                } else {
                    unlockedPaths.insert(url.path)
                    currentlyImmutable.remove(url.path)
                }
                lock.unlock()
            }

            func isSystemImmutable(at url: URL) -> Bool {
                lock.lock()
                defer { lock.unlock() }
                return currentlyImmutable.contains(url.path)
            }
        }

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-tamper-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let spyFlags = SpyFileFlags()

        // 1. Validate expanded sudoers syntax directly with system visudo if installed
        let hardening = SystemHardeningManager(fileFlags: spyFlags)
        let rules = hardening.generateSudoersRules()
        #expect(rules.contains("/usr/bin/killall *coreguard*"))
        #expect(rules.contains("/usr/sbin/networksetup -setdnsservers *"))
        #expect(rules.contains("/usr/bin/profiles remove*"))
        #expect(rules.contains("system/\(CoreGuardPaths.launchDaemonLabel)*"))
        #expect(rules.contains("gui/*/\(CoreGuardPaths.launchAgentLabel)*"))
        #expect(rules.contains("/usr/bin/su"))
        #expect(rules.contains("/bin/zsh"))
        #expect(rules.contains("/usr/bin/python*"))
        #expect(rules.contains("/usr/bin/osascript"))
        #expect(rules.contains("/bin/cp"))
        #expect(rules.contains("/usr/bin/install"))
        #expect(rules.contains("/usr/bin/chflags"))
        #expect(rules.contains("/usr/sbin/visudo"))
        #expect(rules.contains("/usr/sbin/dseditgroup"))
        #expect(rules.contains("/usr/bin/tccutil"))
        #expect(rules.contains("/usr/bin/sqlite3"))
        #expect(rules.contains("/usr/bin/sfltool"))
        #expect(rules.contains("/bin/kill"))
        #expect(rules.contains("/bin/rm *CoreGuard*"))
        #expect(rules.contains("/usr/bin/defaults"))
        #expect(rules.contains("/usr/bin/plutil"))
        #expect(rules.contains("/usr/libexec/PlistBuddy"))
        #expect(rules.contains("/sbin/pfctl"))
        #expect(rules.contains("/usr/sbin/sysadminctl"))
        #expect(rules.contains("/bin/rm *ScreenTime*"))
        #expect(rules.contains("/bin/rm *RMAdminStore*"))
        if FileManager.default.isExecutableFile(atPath: "/usr/sbin/visudo") {
            let staged = root.appendingPathComponent("sudoers.test")
            try Data((rules + "\n").utf8).write(to: staged)
            let result = try ProcessCommandRunner().run(executable: "/usr/sbin/visudo", arguments: ["-scf", staged.path])
            #expect(result.exitCode == 0, "visudo stderr: \(result.stderr)")
        }

        // 2. Verify PF external-disable self-healing + chflags schg tracking across sync and teardown
        let runner = MockCommandRunner()
        runner.stubbedHandler = { executable, args in
            if executable == "/sbin/pfctl" && args == ["-s", "info"] {
                return CommandResult(exitCode: 0, stdout: "Status: Disabled\n")
            }
            if executable == "/usr/sbin/networksetup" && args == ["-listallnetworkservices"] {
                return CommandResult(exitCode: 0, stdout: "Wi-Fi\n")
            }
            return CommandResult(exitCode: 0)
        }

        let coordinator = EnforcementCoordinator(
            environment: env,
            runner: runner,
            captivePortalChecker: MockCaptivePortalChecker(),
            processController: MockProcessController(),
            fileFlags: spyFlags,
            writeFirefoxIfMissingBundle: true
        )

        var config = PolicyConfiguration.recommendedHardened
        config.webFilter.blockedDomains = ["example.com"]
        config.shields.lockEnforcementFilesImmutable = true

        let report = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(report.pfDriftSelfHealed == true)
        #expect(spyFlags.lockedPaths.contains(env.pfAnchorURL.path))
        #expect(spyFlags.lockedPaths.contains(env.pfConfURL.path))
        #expect(spyFlags.lockedPaths.contains(env.hostsURL.path))
        #expect(spyFlags.lockedPaths.contains(env.firefoxPoliciesURL.path))
        #expect(spyFlags.lockedPaths.contains(env.sudoersDropInURL.path))

        // Teardown must clear schg on every managed artifact before removing
        _ = await coordinator.reconcile(with: config, uninstallAuthorized: true)
        #expect(spyFlags.unlockedPaths.contains(env.pfAnchorURL.path))
        #expect(spyFlags.unlockedPaths.contains(env.hostsURL.path))
        #expect(spyFlags.unlockedPaths.contains(env.firefoxPoliciesURL.path))
        #expect(spyFlags.unlockedPaths.contains(env.sudoersDropInURL.path))
    }

    @Test("DoHBypassIPSyncManager downloads/caches HaGeZi IPs, rejects HTML, and PFAnchorManager excludes the user's active filtering DNS")
    func dynamicDoHBypassIPTableAndSync() async throws {
        final class MockDoHFeedFetcher: RemoteURLFetching, @unchecked Sendable {
            private let state = OSAllocatedUnfairLock(initialState: (Data(), 200))
            func setResponse(_ data: Data, status: Int) {
                state.withLock { $0 = (data, status) }
            }
            func fetch(url: URL) async throws -> (data: Data, statusCode: Int) {
                state.withLock { $0 }
            }
        }

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-dohips-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fetcher = MockDoHFeedFetcher()
        fetcher.setResponse(
            Data("# HaGeZi DoH IPs\n1.1.1.3\n1.0.0.3\n45.90.28.0\n9.9.9.9\nnot-an-ip\n2606:4700:4700::1111\n".utf8),
            status: 200
        )

        let syncManager = DoHBypassIPSyncManager(
            stateDirectoryURL: root.appendingPathComponent("state", isDirectory: true),
            fetcher: fetcher
        )
        let synced = await syncManager.syncNow()
        #expect(synced.contains("45.90.28.0"))
        #expect(synced.contains("2606:4700:4700::1111"))
        #expect(!synced.contains("not-an-ip"))

        // HTML error page must NOT wipe the valid disk cache
        fetcher.setResponse(Data("<!DOCTYPE html><html>Error 502</html>".utf8), status: 200)
        let preserved = await syncManager.syncNow(at: Date().addingTimeInterval(90_000))
        #expect(preserved == synced)

        // Fresh manager reloads validated cache from disk
        let reloaded = DoHBypassIPSyncManager(
            stateDirectoryURL: root.appendingPathComponent("state", isDirectory: true),
            fetcher: fetcher
        )
        #expect(reloaded.currentIPs() == synced)

        // PFAnchorManager writes persist-file table excluding the user's active Cloudflare Family IPs (1.1.1.3, 1.0.0.3)
        let env = EnforcementEnvironment.testing(rootURL: root)
        let runner = MockCommandRunner()
        let pf = PFAnchorManager(runner: runner)
        let dnsPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: .cloudflareFamily,
            pfPortBlockEnabled: true,
            firewallMode: .standard,
            blockQUICAndDoHBypassIPs: true
        )
        _ = try pf.sync(
            active: true,
            dnsPolicy: dnsPolicy,
            dynamicDoHBypassIPs: synced,
            lockImmutable: false,
            in: env
        )

        let anchorText = try String(contentsOf: env.pfAnchorURL, encoding: .utf8)
        #expect(anchorText.contains("table <coreguard_doh_bypass_ips> persist file \"\(env.dohBypassTableFileURL.path)\""))
        #expect(anchorText.contains("block return out quick proto { tcp, udp } from any to <coreguard_doh_bypass_ips> port 443"))

        let tableText = try String(contentsOf: env.dohBypassTableFileURL, encoding: .utf8)
        #expect(tableText.contains("45.90.28.0"))
        #expect(tableText.contains("2606:4700:4700::1111"))
        #expect(tableText.contains("8.8.8.8")) // baseline fallback merged in
        #expect(!tableText.contains("1.1.1.3")) // active Cloudflare Family resolver spared!
        #expect(!tableText.contains("1.0.0.3"))

        // Teardown removes persist-file table cleanly
        try pf.teardown(in: env)
        #expect(!FileManager.default.fileExists(atPath: env.dohBypassTableFileURL.path))
    }

    @Test("CaptivePortalGraceTracker & EnforcementCoordinator enforce 5-minute safety cap and reset on clear")
    func captivePortalFiveMinuteSafetyCapAndReset() async throws {
        let start = Date(timeIntervalSince1970: 1_750_000_000)
        var tracker = CaptivePortalGraceTracker(maxGraceDuration: 300)

        // Offline never opens captive grace
        let offline = tracker.evaluate(bypassAllowed: true, portalStatus: .offlineOrUnreachable, at: start)
        #expect(offline.inGrace == false)
        #expect(offline.remainingSeconds == nil)

        // Captive portal detected at t=0 enters grace for 300s
        let t0 = tracker.evaluate(bypassAllowed: true, portalStatus: .captivePortalDetected, at: start)
        #expect(t0.inGrace == true)
        #expect(t0.remainingSeconds == 300)

        // Still in grace at t=299s
        let t299 = tracker.evaluate(bypassAllowed: true, portalStatus: .captivePortalDetected, at: start.addingTimeInterval(299))
        #expect(t299.inGrace == true)
        #expect(t299.remainingSeconds == 1)

        // Hard cap expires at t=300s even if portal still reports detected
        let t300 = tracker.evaluate(bypassAllowed: true, portalStatus: .captivePortalDetected, at: start.addingTimeInterval(300))
        #expect(t300.inGrace == false)
        #expect(t300.remainingSeconds == nil)

        // Coordinator integration: re-locks PF & DNS once 300s pass, then grants fresh grace after clear
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-cap5m-\(UUID().uuidString.prefix(8))", isDirectory: true)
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
        let portalChecker = MockCaptivePortalChecker()
        let coordinator = EnforcementCoordinator(
            environment: env,
            runner: runner,
            captivePortalChecker: portalChecker,
            processController: MockProcessController(),
            writeFirefoxIfMissingBundle: true
        )

        let config = PolicyConfiguration.recommendedHardened
        portalChecker.setStatus(.captivePortalDetected)

        let graceReport = await coordinator.reconcile(with: config, uninstallAuthorized: false, at: start)
        #expect(graceReport.inCaptiveGrace == true)
        #expect(graceReport.captiveGraceRemainingSeconds == 300)
        #expect(graceReport.pfLockActive == false)
        #expect(graceReport.dnsManagedActive == false)

        let expiredReport = await coordinator.reconcile(with: config, uninstallAuthorized: false, at: start.addingTimeInterval(300))
        #expect(expiredReport.inCaptiveGrace == false)
        #expect(expiredReport.captiveGraceRemainingSeconds == nil)
        #expect(expiredReport.pfLockActive == true)
        #expect(expiredReport.dnsManagedActive == true)

        portalChecker.setStatus(.clear)
        let clearedReport = await coordinator.reconcile(with: config, uninstallAuthorized: false, at: start.addingTimeInterval(305))
        #expect(clearedReport.inCaptiveGrace == false)

        // Subsequent captive portal on a new network gets a fresh 5-minute window
        portalChecker.setStatus(.captivePortalDetected)
        let freshGraceReport = await coordinator.reconcile(with: config, uninstallAuthorized: false, at: start.addingTimeInterval(310))
        #expect(freshGraceReport.inCaptiveGrace == true)
        #expect(freshGraceReport.captiveGraceRemainingSeconds == 300)
    }

    @Test("Balanced vs Strict CLI self-protection generates visudo-valid drop-ins without blocking dev tools in Balanced mode")
    func balancedVsStrictCLIProtectionAndCoordinatorSync() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-cli-lvl-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let hardening = SystemHardeningManager()
        let app = ProtectedAppEntry(
            bundleIdentifier: "org.sample.Protected",
            displayName: "ProtectedApp",
            bundlePath: "/Applications/ProtectedApp.app"
        )
        let folder = ProtectedFolderEntry(path: root.appendingPathComponent("Vault").path)

        let balancedRules = hardening.generateSudoersRules(
            protectedApps: [app],
            protectedFolders: [folder],
            cliProtectionLevel: .balanced
        )
        let strictRules = hardening.generateSudoersRules(
            protectedApps: [app],
            protectedFolders: [folder],
            cliProtectionLevel: .strict
        )

        // Balanced mode retains full CoreGuard, ScreenTime, DNS, PF, profiles, visudo, and protected-app guards
        #expect(balancedRules.contains("/usr/bin/killall *coreguard*"))
        #expect(balancedRules.contains("/bin/rm *ScreenTime*"))
        #expect(balancedRules.contains("/usr/sbin/networksetup -setdnsservers *"))
        #expect(balancedRules.contains("/sbin/pfctl"))
        #expect(balancedRules.contains("/usr/bin/profiles remove*"))
        #expect(balancedRules.contains("/usr/sbin/visudo"))
        #expect(balancedRules.contains("/usr/bin/killall *ProtectedApp*"))
        #expect(balancedRules.contains("/usr/bin/defaults *coreguard*"))

        // Balanced mode omits unscoped shells, interpreters, and developer copy/build utilities
        #expect(!balancedRules.contains("/bin/cp,"))
        #expect(!balancedRules.contains("/bin/mv,"))
        #expect(!balancedRules.contains("/usr/bin/install,"))
        #expect(!balancedRules.contains("/usr/bin/tar,"))
        #expect(!balancedRules.contains("/bin/bash,"))
        #expect(!balancedRules.contains("/bin/zsh,"))
        #expect(!balancedRules.contains("/usr/bin/python*,"))
        #expect(!balancedRules.contains("/opt/homebrew/bin/python*,"))
        #expect(!balancedRules.contains("/usr/bin/defaults,"))

        // Strict mode includes the full escape-vector restrictions
        #expect(strictRules.contains("/bin/cp"))
        #expect(strictRules.contains("/bin/zsh"))
        #expect(strictRules.contains("/usr/bin/python*"))
        #expect(strictRules.contains("/opt/homebrew/bin/python*"))

        if FileManager.default.isExecutableFile(atPath: "/usr/sbin/visudo") {
            let runner = ProcessCommandRunner()
            for (name, content) in [("balanced", balancedRules), ("strict", strictRules)] {
                let file = root.appendingPathComponent("sudoers.\(name)")
                try Data((content + "\n").utf8).write(to: file)
                let res = try runner.run(executable: "/usr/sbin/visudo", arguments: ["-scf", file.path])
                #expect(res.exitCode == 0, "visudo stderr: \(res.stderr)")
            }
        }

        // Coordinator defaults to .balanced (per PolicyConfiguration.recommendedHardened) and transitions cleanly to .strict
        let spyFlags = MockFileFlagController()
        let coordinator = EnforcementCoordinator(
            environment: env,
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            processController: MockProcessController(),
            fileFlags: spyFlags,
            writeFirefoxIfMissingBundle: true
        )
        var config = PolicyConfiguration.recommendedHardened
        #expect(config.shields.cliSelfProtectionLevel == .balanced)

        _ = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        let writtenBalanced = try String(contentsOf: env.sudoersDropInURL, encoding: .utf8)
        #expect(!writtenBalanced.contains("/bin/zsh"))
        #expect(spyFlags.isSystemImmutable(at: env.sudoersDropInURL) == true)

        config.shields.cliSelfProtectionLevel = .strict
        _ = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        let writtenStrict = try String(contentsOf: env.sudoersDropInURL, encoding: .utf8)
        #expect(writtenStrict.contains("/bin/zsh"))
        #expect(spyFlags.isSystemImmutable(at: env.sudoersDropInURL) == true)
    }

    @Test("PFAnchorManager scopes active CleanBrowsing DoH IP to system resolver uids and blocks sibling CleanBrowsing filter IPs")
    func sharedHostDohPathBypassScopingAndPfctlValidation() throws {
        let manager = PFAnchorManager(runner: MockCommandRunner())
        let policy = DNSPolicy(
            enforcementEnabled: true,
            provider: .cleanBrowsingFamily,
            pfPortBlockEnabled: true,
            firewallMode: .strictAntiBypass,
            blockQUICAndDoHBypassIPs: true
        )

        let rules = try manager.generateAnchorRules(
            dnsPolicy: policy,
            scheduleActiveBlackout: false,
            scopeActiveDoHToSystemResolver: true
        )

        #expect(rules.contains("185.228.168.9"))
        #expect(rules.contains("185.228.168.10"))
        #expect(rules.contains("pass in quick on { bridge100, bridge101, bridge102, bridge103 } proto tcp from any to <coreguard_allowed_dns> port 443 tag COREGUARD_VMNET"))
        #expect(rules.contains("pass out quick proto tcp from any to <coreguard_allowed_dns> port 443 tagged COREGUARD_VMNET"))
        #expect(!rules.contains("bridge0"))
        #expect(rules.contains("pass out quick proto tcp from any to <coreguard_allowed_dns> port 443 user root"))
        #expect(rules.contains("pass out quick proto tcp from any to <coreguard_allowed_dns> port 443 user _mdnsresponder"))
        #expect(rules.contains("block return out quick proto { tcp, udp } from any to <coreguard_allowed_dns> port 443"))

        let blackoutRules = try manager.generateAnchorRules(
            dnsPolicy: policy,
            scheduleActiveBlackout: true,
            scopeActiveDoHToSystemResolver: true
        )
        #expect(!blackoutRules.contains("COREGUARD_VMNET"))

        var internetBlackoutPolicy = policy
        internetBlackoutPolicy.firewallMode = .internetBlackout
        let internetBlackoutRules = try manager.generateAnchorRules(
            dnsPolicy: internetBlackoutPolicy,
            scheduleActiveBlackout: false,
            scopeActiveDoHToSystemResolver: true
        )
        #expect(!internetBlackoutRules.contains("COREGUARD_VMNET"))

        if FileManager.default.isExecutableFile(atPath: "/sbin/pfctl") {
            let tmp = FileManager.default.temporaryDirectory
                .appendingPathComponent("cg-pf-check-\(UUID().uuidString.prefix(8)).conf")
            try Data((rules + "\n").utf8).write(to: tmp)
            defer { try? FileManager.default.removeItem(at: tmp) }
            let res = try ProcessCommandRunner().run(executable: "/sbin/pfctl", arguments: ["-n", "-f", tmp.path])
            #expect(res.exitCode == 0)
        }
    }

    @Test("CaptivePortalDetector caches .clear while interface fingerprint is unchanged and re-probes on change or portal")
    func captivePortalDetectorClearCacheAndInvalidation() async {
        final class StateBox: @unchecked Sendable {
            let lock = NSLock()
            var fingerprint = "en0=192.168.1.10"
            var uptime: TimeInterval = 100.0
            var nextStatus: CaptivePortalStatus = .clear
            var probeCount = 0
        }
        let box = StateBox()
        let detector = CaptivePortalDetector(
            clearCacheTTLSeconds: 180,
            interfaceFingerprintProvider: { box.lock.withLock { box.fingerprint } },
            uptimeProvider: { box.lock.withLock { box.uptime } },
            probeTransport: {
                box.lock.withLock {
                    box.probeCount += 1
                    return box.nextStatus
                }
            }
        )

        #expect(await detector.checkStatus() == .clear)
        #expect(box.lock.withLock { box.probeCount } == 1)

        // Within 180s with unchanged fingerprint -> cache hit, 0 network probes
        box.lock.withLock { box.uptime = 200.0 }
        #expect(await detector.checkStatus() == .clear)
        #expect(box.lock.withLock { box.probeCount } == 1)

        // Fingerprint changes -> immediate re-probe
        box.lock.withLock {
            box.fingerprint = "en0=10.0.0.42"
            box.nextStatus = .captivePortalDetected
        }
        #expect(await detector.checkStatus() == .captivePortalDetected)
        #expect(box.lock.withLock { box.probeCount } == 2)

        // Non-.clear status is never cached -> immediate re-probe on next call
        box.lock.withLock { box.nextStatus = .clear }
        #expect(await detector.checkStatus() == .clear)
        #expect(box.lock.withLock { box.probeCount } == 3)
    }

    @Test("EnforcementCoordinator steady-state reconcile skips redundant PF reloads while still healing Status: Disabled drift")
    func coordinatorSteadyStateReconcileCachingAndDriftHealing() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-reconcile-cache-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let runner = MockCommandRunner()
        let pfInfoStatus = OSAllocatedUnfairLock(initialState: "Status: Enabled\n")
        runner.stubbedHandler = { executable, args in
            if executable == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(exitCode: 0, stdout: pfInfoStatus.withLock { $0 })
            }
            if executable == "/sbin/pfctl", args == ["-s", "rules"] {
                return CommandResult(exitCode: 0, stdout: "anchor \"coreguard\"\n")
            }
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

        let config = PolicyConfiguration.recommendedHardened
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)

        // 1. First reconcile performs full PF anchor load
        let r1 = await coordinator.reconcile(with: config, uninstallAuthorized: false, at: t0)
        #expect(r1.pfLockActive == true)
        #expect(r1.pfDriftSelfHealed == false)
        let loadCountAfter1 = runner.recordedInvocations.filter {
            $0.executable == "/sbin/pfctl" && $0.arguments == ["-a", env.pfAnchorName, "-f", env.pfAnchorURL.path]
        }.count
        #expect(loadCountAfter1 == 1)

        // 2. Second identical reconcile skips redundant pfctl -a coreguard -f reload
        let r2 = await coordinator.reconcile(with: config, uninstallAuthorized: false, at: t0.addingTimeInterval(15))
        #expect(r2.pfDriftSelfHealed == false)
        let loadCountAfter2 = runner.recordedInvocations.filter {
            $0.executable == "/sbin/pfctl" && $0.arguments == ["-a", env.pfAnchorName, "-f", env.pfAnchorURL.path]
        }.count
        #expect(loadCountAfter2 == 1)

        // 3. External PF disable drift is still detected and healed immediately
        pfInfoStatus.withLock { $0 = "Status: Disabled\n" }
        let r3 = await coordinator.reconcile(with: config, uninstallAuthorized: false, at: t0.addingTimeInterval(30))
        #expect(r3.pfDriftSelfHealed == true)
        let loadCountAfter3 = runner.recordedInvocations.filter {
            $0.executable == "/sbin/pfctl" && $0.arguments == ["-a", env.pfAnchorName, "-f", env.pfAnchorURL.path]
        }.count
        #expect(loadCountAfter3 == 2)

        // 4. forceProtectorReapply forces full reload even when Status: Enabled
        pfInfoStatus.withLock { $0 = "Status: Enabled\n" }
        _ = await coordinator.reconcile(with: config, uninstallAuthorized: false, forceProtectorReapply: true, at: t0.addingTimeInterval(35))
        let loadCountAfter4 = runner.recordedInvocations.filter {
            $0.executable == "/sbin/pfctl" && $0.arguments == ["-a", env.pfAnchorName, "-f", env.pfAnchorURL.path]
        }.count
        #expect(loadCountAfter4 == 3)
    }

    @Test("PFAnchorManager NextDNS IPs are never blocked by doh_bypass and QUIC opt-out respects Emergency Lockdown")
    func nextDNSBypassExclusionAndQuicOptOutLockdownSafety() throws {
        let manager = PFAnchorManager(runner: MockCommandRunner())
        let nextDNSProvider = try #require(DNSProvider.nextDNS(profileID: "a1b2c3"))

        // 1. Check #3: fallback table excludes all 4 NextDNS IPs while keeping other DoH IPs blocked
        let strictPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: nextDNSProvider,
            pfPortBlockEnabled: true,
            firewallMode: .strictAntiBypass,
            blockQUICAndDoHBypassIPs: true,
            allowQUICCompatibilityOptOut: true
        )
        let strictRules = try manager.generateAnchorRules(dnsPolicy: strictPolicy, scheduleActiveBlackout: false)
        let allowedLine = try #require(strictRules.split(separator: "\n").first(where: { $0.contains("<coreguard_allowed_dns> persist") }))
        for ip in DNSProvider.nextDNSServerAddresses {
            #expect(allowedLine.contains(ip))
        }
        let bypassLine = try #require(strictRules.split(separator: "\n").first(where: { $0.contains("<coreguard_doh_bypass> persist") }))
        for ip in DNSProvider.nextDNSServerAddresses {
            #expect(!bypassLine.contains(ip))
        }
        #expect(bypassLine.contains("8.8.8.8"))
        // allowQUICCompatibilityOptOut in strictAntiBypass omits blanket UDP 443 block
        #expect(!strictRules.contains("block return out quick proto udp from any to any port 443"))

        // 2. Check #3: sync() dynamic table also excludes NextDNS IPs (including uppercase/expanded IPv6)
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-nextdns-pf-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let env = EnforcementEnvironment.testing(rootURL: root)

        try manager.sync(
            active: true,
            dnsPolicy: strictPolicy,
            dynamicDoHBypassIPs: [
                "45.90.28.0",
                "45.90.30.0",
                "2a07:a8c0::",
                "2A07:A8C1:0:0:0:0:0:0",
                "8.8.8.8",
            ],
            in: env
        )
        let bypassTableText = try String(contentsOf: env.dohBypassTableFileURL, encoding: .utf8)
        let bypassLines = Set(bypassTableText.split(whereSeparator: \.isNewline).map(String.init))
        #expect(!bypassLines.contains("45.90.28.0"))
        #expect(!bypassLines.contains("45.90.30.0"))
        #expect(!bypassLines.contains("2a07:a8c0::"))
        #expect(!bypassLines.contains("2a07:a8c1::"))
        #expect(bypassLines.contains("8.8.8.8"))

        // 3. Check #1: allowQUICCompatibilityOptOut NEVER weakens allowlistOnly, internetBlackout, or scheduleActiveBlackout
        let allowlistPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: nextDNSProvider,
            pfPortBlockEnabled: true,
            firewallMode: .allowlistOnly,
            blockQUICAndDoHBypassIPs: true,
            allowQUICCompatibilityOptOut: true
        )
        let allowlistRules = try manager.generateAnchorRules(dnsPolicy: allowlistPolicy, scheduleActiveBlackout: false)
        #expect(allowlistRules.contains("block return out quick proto udp from any to any port 443"))
        #expect(allowlistRules.contains("block return out quick proto { tcp, udp } from any to any port { 80, 443 }"))

        let blackoutPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: nextDNSProvider,
            pfPortBlockEnabled: true,
            firewallMode: .internetBlackout,
            blockQUICAndDoHBypassIPs: true,
            allowQUICCompatibilityOptOut: true
        )
        let blackoutRules = try manager.generateAnchorRules(dnsPolicy: blackoutPolicy, scheduleActiveBlackout: false)
        #expect(blackoutRules.contains("block return out quick proto udp from any to any port 443"))

        let scheduledBlackoutRules = try manager.generateAnchorRules(dnsPolicy: strictPolicy, scheduleActiveBlackout: true)
        #expect(scheduledBlackoutRules.contains("block return out quick proto udp from any to any port 443"))
    }

    @Test("PFAnchorManager emits youtube override pass rule strictly before doh_bypass and omits it during lockdown/blackout")
    func youtubeSplitDNSOverrideOrderingAndLockdownSafety() throws {
        let manager = PFAnchorManager(runner: MockCommandRunner())
        let cbPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: .cleanBrowsingFamily,
            pfPortBlockEnabled: true,
            firewallMode: .strictAntiBypass,
            blockQUICAndDoHBypassIPs: true
        )
        let cbOverrideIPs = try #require(SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: .cleanBrowsingFamily)?.addresses)

        // 1. Inline fallback table mode: youtube override table & root-only pass rule precede <coreguard_doh_bypass>
        let inlineRules = try manager.generateAnchorRules(
            dnsPolicy: cbPolicy,
            scheduleActiveBlackout: false,
            youtubeOverrideDNSIPs: cbOverrideIPs
        )
        let ytTableIdx = try #require(inlineRules.range(of: "table <coreguard_yt_override_dns> persist")?.lowerBound)
        let ytPassRule = "pass out quick proto tcp from any to <coreguard_yt_override_dns> port 443 user root"
        let ytMDNSRule = "pass out quick proto tcp from any to <coreguard_yt_override_dns> port 443 user _mdnsresponder"
        let ytPassIdx = try #require(inlineRules.range(of: ytPassRule)?.lowerBound)
        let ytMDNSIdx = try #require(inlineRules.range(of: ytMDNSRule)?.lowerBound)
        let dohBlockIdx = try #require(inlineRules.range(of: "table <coreguard_doh_bypass> persist")?.lowerBound)
        #expect(ytTableIdx < ytPassIdx)
        #expect(ytPassIdx < ytMDNSIdx)
        #expect(ytMDNSIdx < dohBlockIdx)
        #expect(inlineRules.contains("185.228.168.10"))

        // 2. Dynamic file-table mode (AdGuard Family -> Cloudflare Family override): also precedes <coreguard_doh_bypass_ips>
        let agPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: .adGuardFamily,
            pfPortBlockEnabled: true,
            firewallMode: .strictAntiBypass,
            blockQUICAndDoHBypassIPs: true
        )
        let agOverrideIPs = try #require(SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: .adGuardFamily)?.addresses)
        let fileTableRules = try manager.generateAnchorRules(
            dnsPolicy: agPolicy,
            scheduleActiveBlackout: false,
            dohBypassTableFilePath: "/tmp/cg-test-doh-bypass.txt",
            youtubeOverrideDNSIPs: agOverrideIPs
        )
        let agPassIdx = try #require(fileTableRules.range(of: ytPassRule)?.lowerBound)
        let agDohIdx = try #require(fileTableRules.range(of: "table <coreguard_doh_bypass_ips> persist file")?.lowerBound)
        #expect(agPassIdx < agDohIdx)
        #expect(fileTableRules.contains("1.1.1.3"))

        // 3. Omitted during allowlistOnly, internetBlackout, and scheduleActiveBlackout
        let allowlistPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: .cleanBrowsingFamily,
            pfPortBlockEnabled: true,
            firewallMode: .allowlistOnly,
            blockQUICAndDoHBypassIPs: true
        )
        #expect(!(try manager.generateAnchorRules(dnsPolicy: allowlistPolicy, youtubeOverrideDNSIPs: cbOverrideIPs)).contains("coreguard_yt_override_dns"))

        let blackoutPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: .cleanBrowsingFamily,
            pfPortBlockEnabled: true,
            firewallMode: .internetBlackout,
            blockQUICAndDoHBypassIPs: true
        )
        #expect(!(try manager.generateAnchorRules(dnsPolicy: blackoutPolicy, youtubeOverrideDNSIPs: cbOverrideIPs)).contains("coreguard_yt_override_dns"))
        #expect(!(try manager.generateAnchorRules(dnsPolicy: cbPolicy, scheduleActiveBlackout: true, youtubeOverrideDNSIPs: cbOverrideIPs)).contains("coreguard_yt_override_dns"))

        // 4. Validate PF syntax via pfctl -n -f when available
        let pfctlPath = "/sbin/pfctl"
        if FileManager.default.isExecutableFile(atPath: pfctlPath) {
            let tmpRuleFile = FileManager.default.temporaryDirectory
                .appendingPathComponent("cg-yt-pf-\(UUID().uuidString.prefix(8)).conf")
            try Data((inlineRules + "\n").utf8).write(to: tmpRuleFile, options: [.atomic])
            defer { try? FileManager.default.removeItem(at: tmpRuleFile) }
            let result = try ProcessCommandRunner().run(executable: pfctlPath, arguments: ["-n", "-f", tmpRuleFile.path])
            #expect(result.exitCode == 0, "pfctl syntax check failed: \(result.stderr)")
        }
    }
}

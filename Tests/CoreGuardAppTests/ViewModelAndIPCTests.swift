import CoreGraphics
import CorePolicy
import Foundation
import Testing
@testable import CoreGuardApp
@testable import coreguardd

@Suite("CoreGuardApp ViewModel & Daemon Unix Socket Integration")
struct ViewModelAndIPCTests {
    private struct HermeticCommandRunner: CommandExecuting {
        func run(executable: String, arguments: [String]) throws -> CommandResult {
            CommandResult(exitCode: 0)
        }
    }

    private struct HermeticPortalChecker: CaptivePortalChecking {
        func checkStatus() async -> CaptivePortalStatus { .clear }
    }

    private struct HermeticProcessController: ProcessControlling {
        func listRunningProcesses() -> [RunningProcessInfo] { [] }
        func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool { true }
    }

    private struct HermeticProfileInspector: InstalledProfileChecking {
        func installedProfileIdentifiers() -> Set<String> { [] }
    }

    @Test("CoreGuardViewModel connects to coreguardd over Unix socket and drives asymmetric cooldown + override")
    @MainActor
    func endToEndUnixSocketRoundTrip() async throws {
        // macOS sockaddr_un.sun_path is limited to 104 bytes, so keep the temp root short in /tmp.
        let shortID = String(UUID().uuidString.prefix(8))
        let tempRoot = URL(fileURLWithPath: "/tmp/cg-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let socketPath = tempRoot.appendingPathComponent("cg.sock").path
        let stateDir = tempRoot.appendingPathComponent("state", isDirectory: true).path

        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: tempRoot),
            runner: HermeticCommandRunner(),
            captivePortalChecker: HermeticPortalChecker(),
            profileInspector: HermeticProfileInspector(),
            processController: HermeticProcessController()
        )
        let stateActor = try DaemonStateActor(
            stateDirectoryPath: stateDir,
            coordinator: coordinator,
            profileInspector: HermeticProfileInspector(),
            enableFileTamperWatcher: false,
            installedAppScanner: { ["com.example.Existing"] }
        )
        let server = UnixSocketServer(socketPath: socketPath, stateActor: stateActor)
        try server.start()
        defer { server.stop() }

        let client = DaemonClient(socketPath: socketPath)
        let viewModel = CoreGuardViewModel(client: client, startBackgroundSync: false)

        await viewModel.refresh()
        #expect(viewModel.isConnectedToDaemon == true)
        #expect(viewModel.activeShieldCount == 1) // hostsProtectionEnabled defaults ON

        await viewModel.submit(.setPasscode(newPasscode: "ui-secret-42", currentPasscode: nil))
        #expect(viewModel.hasPasscodeConfigured == true)

        await viewModel.applyRecommendedHardening()
        #expect(viewModel.activeShieldCount == viewModel.totalShieldCount)
        #expect(viewModel.configuration.dns.enforcementEnabled == true)
        #expect(viewModel.configuration.browserHardening.blockUnmanagedBrowsers == true)

        // Switching active DNS provider queues critical cooldown
        await viewModel.submit(.setDNSProvider(.cloudflareFamily))
        #expect(viewModel.pendingChanges.count == 1)
        #expect(viewModel.coolingDownCount == 1)
        #expect(viewModel.configuration.dns.provider == .cleanBrowsingFamily)

        let pendingID = try #require(viewModel.pendingChanges.first?.id)
        await viewModel.overridePendingChange(pendingID, passcode: "ui-secret-42")
        #expect(viewModel.pendingChanges.isEmpty)
        #expect(viewModel.configuration.dns.provider == .cloudflareFamily)
        #expect(viewModel.auditLog.contains { $0.kind == .overriddenWithPasscode })
    }

    @Test("CoreGuardViewModel transitions cleanly to disconnected when daemon socket is absent")
    @MainActor
    func handlesMissingDaemonGracefully() async {
        let missingSocket = "/tmp/nonexistent-cg-\(UUID().uuidString.prefix(8)).sock"
        let viewModel = CoreGuardViewModel(
            client: DaemonClient(socketPath: missingSocket),
            startBackgroundSync: false
        )

        await viewModel.refresh()
        if case .disconnected = viewModel.connectionMode {
            // expected
        } else {
            Issue.record("Expected disconnected state when Unix socket does not exist")
        }

        viewModel.enableLocalSandbox()
        #expect(viewModel.connectionMode == .localSandbox)
        await viewModel.submit(.addBlockedApps(["com.example.Test"]))
        #expect(viewModel.configuration.appBlocker.blockedAppIdentifiers.contains("com.example.Test"))
    }

    @Test("ContentKeywordScanner detects case-insensitive keyword hits in window titles and visible text")
    func keywordWindowTextMatcher() {
        let hit = ContentKeywordScanner.findMatchingKeyword(
            in: ["General - Discord", "https://example.com/BlockedTopic/feed"],
            keywords: ["blockedtopic", "other"]
        )
        #expect(hit == "blockedtopic")

        let miss = ContentKeywordScanner.findMatchingKeyword(
            in: ["Xcode - CorePolicyTests.swift"],
            keywords: ["blockedtopic"]
        )
        #expect(miss == nil)
    }

    @Test("CoreGuardViewModel exports password-protected .mobileconfig profiles and gates removal passwords via cooldown/SHA-256")
    @MainActor
    func mobileConfigExportAndGatedRevealOverIPC() async throws {
        struct ToggleableProfileInspector: InstalledProfileChecking, @unchecked Sendable {
            final class Box: @unchecked Sendable { var ids: Set<String> = [] }
            let box = Box()
            func installedProfileIdentifiers() -> Set<String> { box.ids }
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let tempRoot = URL(fileURLWithPath: "/tmp/cg-mc-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let socketPath = tempRoot.appendingPathComponent("cg.sock").path
        let stateDir = tempRoot.appendingPathComponent("state", isDirectory: true).path
        let inspector = ToggleableProfileInspector()
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: tempRoot),
            runner: HermeticCommandRunner(),
            captivePortalChecker: HermeticPortalChecker(),
            profileInspector: inspector,
            processController: HermeticProcessController()
        )
        let stateActor = try DaemonStateActor(
            stateDirectoryPath: stateDir,
            coordinator: coordinator,
            profileInspector: inspector,
            enableFileTamperWatcher: false
        )
        let server = UnixSocketServer(socketPath: socketPath, stateActor: stateActor)
        try server.start()
        defer { server.stop() }

        var openedURLs: [URL] = []
        let client = DaemonClient(socketPath: socketPath)
        let viewModel = CoreGuardViewModel(
            client: client,
            startBackgroundSync: false,
            urlOpener: { url in
                openedURLs.append(url)
                return true
            }
        )

        await viewModel.refresh()
        await viewModel.submit(.setPasscode(newPasscode: "profile-secret", currentPasscode: nil))
        await viewModel.applyRecommendedHardening()

        // 1. Export DNS & Browser profiles before OS installation opens staged .mobileconfig files
        await viewModel.installMobileConfig(.dns)
        #expect(viewModel.dnsProfileRemovalPasscodeConfigured == true)
        #expect(openedURLs.contains { $0.lastPathComponent.hasSuffix("coreguard-dns.mobileconfig") })
        let dnsTempURL = try #require(openedURLs.first { $0.lastPathComponent.hasSuffix("coreguard-dns.mobileconfig") })
        let exportedDNSData = try Data(contentsOf: dnsTempURL)
        let dnsPlist = try #require(PropertyListSerialization.propertyList(from: exportedDNSData, format: nil) as? [String: Any])
        #expect(dnsPlist["HasRemovalPasscode"] as? Bool == true)

        await viewModel.installMobileConfig(.browsers)
        #expect(viewModel.browserProfileRemovalPasscodeConfigured == true)

        // Clean up temp staged files before marking installed
        for url in openedURLs where url.isFileURL {
            try? FileManager.default.removeItem(at: url)
        }

        // 2. Simulate macOS installing coreguard-dns.mobileconfig
        inspector.box.ids = [MobileConfigProfileKind.dns.profileIdentifier]
        await viewModel.refresh()
        #expect(viewModel.isProfileInstalled(.dns) == true)
        #expect(viewModel.hasInstalledCoreGuardProfiles == true)

        // 3. Re-exporting or revealing removal passwords while shields are active is rejected without unlock
        await viewModel.revealProfileRemovalPasscodes()
        #expect(viewModel.revealedProfilePasscodes == nil)
        #expect(viewModel.errorBannerMessage != nil)

        await viewModel.installMobileConfig(.dns)
        #expect(viewModel.errorBannerMessage?.contains("already installed") == true)

        // 4. Queuing critical cooldown and overriding via SHA-256 reveals both random removal passwords
        await viewModel.submit(.requestProfileRemovalPasscode)
        let unlockID = try #require(viewModel.pendingChanges.first { $0.mutation == .authorizeProfileRemoval }?.id)
        await viewModel.overridePendingChange(unlockID, passcode: "profile-secret")

        let revealed = try #require(viewModel.revealedProfilePasscodes)
        #expect(revealed.dnsRemovalPasscode?.hasPrefix("CG-") == true)
        #expect(revealed.browserRemovalPasscode?.hasPrefix("CG-") == true)
        #expect(revealed.dnsRemovalPasscode != revealed.browserRemovalPasscode)
    }

    @Test("ContentKeywordScanner detects protected System Settings panes by title and locale-independent AXIdentifier without sidebar false positives")
    func sensitiveSettingsPaneMatcher() {
        // Default blockedSettingsItems protect Set Time and Date Automatically (keeping Date & Time browsable),
        // Users & Groups, Startup Disk, and Sharing, while keeping Device Management / Profiles, Privacy & Security, Accessibility, and Login Items browsable by default.
        #expect(!ShieldProtectionPolicy.defaultBlockedSettingsItems.contains("date & time"))
        #expect(ShieldProtectionPolicy.defaultBlockedSettingsItems.contains("lock_on:set time and date automatically"))
        #expect(!ShieldProtectionPolicy.defaultBlockedSettingsItems.contains("device management / profiles"))
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Date & Time", allowProfilesPane: true) == nil)
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Users & Groups", allowProfilesPane: true) == "Users & Groups")
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Startup Disk", allowProfilesPane: true) == "Startup Disk")
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Sharing", allowProfilesPane: false) == "Sharing")
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Device Management", allowProfilesPane: false) == nil)
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Device Management", allowProfilesPane: true) == nil)
        let profilesBlocked = ShieldProtectionPolicy.defaultBlockedSettingsItems.union(["device management / profiles"])
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Device Management", allowProfilesPane: false, blockedSettingsItems: profilesBlocked) == "Device Management / Profiles")
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Device Management", allowProfilesPane: true, blockedSettingsItems: profilesBlocked) == nil)
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Wi-Fi", allowProfilesPane: false) == nil)
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Privacy & Security", allowProfilesPane: false) == nil)
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Accessibility", allowProfilesPane: false) == nil)
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Full Disk Access", allowProfilesPane: false) == nil)
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "App Management", allowProfilesPane: false) == nil)
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "Login Items & Extensions", allowProfilesPane: true) == nil)
        #expect(ContentKeywordScanner.matchingSensitiveSettingsPane(inWindowTitle: "VPN", allowProfilesPane: false) == nil)

        // Adding optional whole-pane presets or custom items blocks those exact panes/controls
        let expandedBlocked = ShieldProtectionPolicy.defaultBlockedSettingsItems.union([
            "date & time",
            "privacy & security",
            "login items & extensions",
            "vpn",
            "filevault",
            "lockdown mode",
        ])
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Date & Time",
                allowProfilesPane: true,
                blockedSettingsItems: expandedBlocked
            ) == "Date & Time"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "VPN",
                allowProfilesPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "VPN"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "",
                axIdentifier: "com.apple.NetworkExtensionSettingsUI.NESettingsUIExtension",
                allowProfilesPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "VPN"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Login Items & Extensions",
                allowProfilesPane: true,
                blockedSettingsItems: expandedBlocked
            ) == "Login Items & Extensions"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Privacy & Security",
                allowProfilesPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "Privacy & Security"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Accessibility",
                allowProfilesPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "Privacy & Security (Accessibility)"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Full Disk Access",
                allowProfilesPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "Privacy & Security (Full Disk Access)"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "App Management",
                allowProfilesPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "Privacy & Security (App Management)"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Profiles",
                axIdentifier: "com.apple.settings.PrivacySecurity.extension",
                allowProfilesPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "Privacy & Security"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "FileVault",
                allowProfilesPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "filevault"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Lockdown Mode",
                allowProfilesPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "lockdown mode"
        )

        // Switch-level lock_on / lock_off rules allow opening the pane itself so only the switch state is locked
        let switchOnlyRules: Set<String> = ["lock_on:firewall", "lock_off:remote login"]
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Firewall",
                allowProfilesPane: false,
                blockedSettingsItems: switchOnlyRules
            ) == nil
        )
        #expect(
            ShieldProtectionPolicy.parseSettingsRule("lock_on:Firewall")
                == ShieldProtectionPolicy.ParsedSettingsRule(rawEntry: "lock_on:firewall", target: "firewall", mode: .lockOn)
        )
        #expect(
            ShieldProtectionPolicy.parseSettingsRule("lock_off:Remote Login")
                == ShieldProtectionPolicy.ParsedSettingsRule(rawEntry: "lock_off:remote login", target: "remote login", mode: .lockOff)
        )

        // Screen Time sub-pane aliases match specific sub-panes while Apple Account Sign-Out Guard never closes the whole Apple Account pane
        let screenTimeGuardRules: Set<String> = [
            "store, web, siri & game center content",
            "apple account sign out",
            "lock_on:screen distance",
        ]
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "App Store, Media, Web & Games",
                allowProfilesPane: false,
                blockedSettingsItems: screenTimeGuardRules
            ) == "store, web, siri & game center content"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Apple Account",
                allowProfilesPane: false,
                blockedSettingsItems: screenTimeGuardRules
            ) == nil
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Sign Out",
                allowProfilesPane: false,
                blockedSettingsItems: screenTimeGuardRules
            ) == nil
        )

        // When FDA/App Management recovery is temporarily permitted, Accessibility remains blocked when privacy & security is in blockedSettingsItems
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Privacy & Security",
                allowProfilesPane: false,
                allowPrivacyPermissionsPanes: true,
                allowAccessibilityPane: false,
                blockedSettingsItems: expandedBlocked
            ) == nil
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Full Disk Access",
                allowProfilesPane: false,
                allowPrivacyPermissionsPanes: true,
                allowAccessibilityPane: false,
                blockedSettingsItems: expandedBlocked
            ) == nil
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "App Management",
                allowProfilesPane: false,
                allowPrivacyPermissionsPanes: true,
                allowAccessibilityPane: false,
                blockedSettingsItems: expandedBlocked
            ) == nil
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Profiles",
                axIdentifier: "com.apple.settings.PrivacySecurity.extension",
                allowProfilesPane: false,
                allowPrivacyPermissionsPanes: true,
                allowAccessibilityPane: false,
                blockedSettingsItems: expandedBlocked
            ) == nil
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Accessibility",
                allowProfilesPane: false,
                allowPrivacyPermissionsPanes: true,
                allowAccessibilityPane: false,
                blockedSettingsItems: expandedBlocked
            ) == "Privacy & Security (Accessibility)"
        )

        // Localized non-English window titles still match deterministically via Apple's AXIdentifier
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "التاريخ والوقت",
                axIdentifier: "com.apple.Date-Time-Settings.extension",
                allowProfilesPane: true
            ) == nil
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "التاريخ والوقت",
                axIdentifier: "com.apple.Date-Time-Settings.extension",
                allowProfilesPane: true,
                blockedSettingsItems: expandedBlocked
            ) == "Date & Time"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Gestion des appareils",
                axIdentifier: "com.apple.Profiles-Settings.extension",
                allowProfilesPane: false
            ) == nil
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Gestion des appareils",
                axIdentifier: "com.apple.Profiles-Settings.extension",
                allowProfilesPane: false,
                blockedSettingsItems: profilesBlocked
            ) == "Device Management / Profiles"
        )
        #expect(
            ContentKeywordScanner.matchingSensitiveSettingsPane(
                inWindowTitle: "Gestion des appareils",
                axIdentifier: "com.apple.Profiles-Settings.extension",
                allowProfilesPane: true,
                blockedSettingsItems: profilesBlocked
            ) == nil
        )
    }

    @Test("Safari URL normalization and DaemonStateActor Safari violation reporting validate active rules")
    func safariURLNormalizationAndDaemonReporting() async throws {
        #expect(ContentKeywordScanner.normalizedHTTPURLString(from: URL(string: "https://www.google.com/search?q=test&safe=off") as AnyObject) == "https://www.google.com/search?q=test&safe=off")
        #expect(ContentKeywordScanner.normalizedHTTPURLString(from: "  https://duckduckgo.com/?q=test&kp=-1  " as NSString) == "https://duckduckgo.com/?q=test&kp=-1")
        #expect(ContentKeywordScanner.normalizedHTTPURLString(from: "about:blank" as NSString) == nil)

        let shortID = String(UUID().uuidString.prefix(8))
        let tempRoot = URL(fileURLWithPath: "/tmp/cg-safari-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: tempRoot),
            runner: HermeticCommandRunner(),
            captivePortalChecker: HermeticPortalChecker(),
            profileInspector: HermeticProfileInspector(),
            processController: HermeticProcessController()
        )
        let actor = try DaemonStateActor(
            stateDirectoryPath: tempRoot.appendingPathComponent("state", isDirectory: true).path,
            coordinator: coordinator,
            profileInspector: HermeticProfileInspector(),
            enableFileTamperWatcher: false
        )

        _ = await actor.handle(.submitAction(.setSafeSearchEnforced(true)))
        _ = await actor.handle(.submitAction(.setLockSafeSearchURLParameters(true)))

        // Benign URL cannot be spoofed as a violation
        let benignResp = await actor.handle(.reportSafariURLViolation(pid: 99999, urlString: "https://developer.apple.com", reason: "spoof"))
        if case .error = benignResp {
            // expected
        } else {
            Issue.record("Expected benign Safari URL report to be rejected")
        }

        // Valid rule match records blocked event & audit log
        let hitResp = await actor.handle(.reportSafariURLViolation(pid: 99999, urlString: "https://www.google.com/search?q=test&safe=off", reason: "SafeSearch bypass"))
        if case let .actionApplied(_, snap) = hitResp {
            #expect(snap.stats.totalKeywordBlocks >= 1)
            #expect(snap.auditLog.contains { $0.summary.contains("Blocked Safari navigation") })
        } else {
            Issue.record("Expected valid Safari SafeSearch bypass report to be accepted")
        }

        // Managed browser classification for non-destructive tab redirect / close mitigation
        #expect(ContentKeywordScanner.isManagedBrowserBundleID("com.microsoft.edgemac") == true)
        #expect(ContentKeywordScanner.isManagedBrowserBundleID("com.google.Chrome") == true)
        #expect(ContentKeywordScanner.isManagedBrowserBundleID("com.brave.Browser") == true)
        #expect(ContentKeywordScanner.isManagedBrowserBundleID("org.mozilla.firefox") == true)
        #expect(ContentKeywordScanner.isManagedBrowserBundleID("com.apple.Safari") == true)
        #expect(ContentKeywordScanner.isManagedBrowserBundleID("com.apple.Notes") == false)
        #expect(ContentKeywordScanner.isManagedBrowserBundleID(nil) == false)
    }

    @Test("ScreenTimeLocalizationCatalog resolves Content and Privacy and Limit Adult Websites labels across macOS tables")
    func screenTimeLocalizationCatalogResolution() {
        let cpTerms = ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: "content & privacy")
        #expect(cpTerms.contains("content and privacy"))
        #expect(cpTerms.contains("turn off content and privacy"))

        let limitTerms = ScreenTimeLocalizationCatalog.normalizedValueTerms(forValue: "limit adult websites")
        #expect(limitTerms.contains("limit adult websites"))

        let unrestrictedTerms = ScreenTimeLocalizationCatalog.normalizedValueTerms(forValue: "unrestricted")
        #expect(unrestrictedTerms.contains("unrestricted"))
    }

    @Test("SettingsInputInterceptor frontmost routing and intercepted keycode filters exclude CoreGuard and normal typing")
    func settingsInputInterceptorRoutingAndKeyFiltering() {
        let disabled = SettingsInputInterceptor.GuardState.disabled
        #expect(SettingsInputInterceptor.GuardState.shouldInspectFrontmostApp(
            bundleIdentifier: "com.apple.systempreferences",
            state: disabled
        ) == false)

        let settingsOnly = SettingsInputInterceptor.GuardState(
            isEnabled: true,
            blockedSettingsItems: ["lock_on:content & privacy"],
            hasCustomNonSettingsRules: false
        )
        #expect(SettingsInputInterceptor.GuardState.shouldInspectFrontmostApp(
            bundleIdentifier: "com.blockerlab.coreguard",
            state: settingsOnly
        ) == false)
        #expect(SettingsInputInterceptor.GuardState.shouldInspectFrontmostApp(
            bundleIdentifier: "com.blockerlab.coreguard.app",
            state: settingsOnly
        ) == false)
        #expect(SettingsInputInterceptor.GuardState.shouldInspectFrontmostApp(
            bundleIdentifier: "com.apple.systempreferences",
            state: settingsOnly
        ) == true)
        #expect(SettingsInputInterceptor.GuardState.shouldInspectFrontmostApp(
            bundleIdentifier: "com.apple.Safari",
            state: settingsOnly
        ) == false)

        let withCustomAppRules = SettingsInputInterceptor.GuardState(
            isEnabled: true,
            blockedSettingsItems: ["custom button"],
            hasCustomNonSettingsRules: true
        )
        #expect(SettingsInputInterceptor.GuardState.shouldInspectFrontmostApp(
            bundleIdentifier: "com.blockerlab.coreguard",
            state: withCustomAppRules
        ) == false)
        #expect(SettingsInputInterceptor.GuardState.shouldInspectFrontmostApp(
            bundleIdentifier: "com.example.ThirdPartyApp",
            state: withCustomAppRules
        ) == true)

        #expect(ContentKeywordScanner.isInterceptedKeyCode(49) == true)  // Space
        #expect(ContentKeywordScanner.isInterceptedKeyCode(36) == true)  // Return
        #expect(ContentKeywordScanner.isInterceptedKeyCode(76) == true)  // Enter
        #expect(ContentKeywordScanner.isInterceptedKeyCode(51) == true)  // Delete
        #expect(ContentKeywordScanner.isInterceptedKeyCode(117) == true) // Forward Delete
        #expect(ContentKeywordScanner.isInterceptedKeyCode(123) == true) // Left Arrow
        #expect(ContentKeywordScanner.isInterceptedKeyCode(125) == true) // Down Arrow
        #expect(ContentKeywordScanner.isInterceptedKeyCode(0) == false)  // 'a'
        #expect(ContentKeywordScanner.isInterceptedKeyCode(1) == false)  // 's'
        #expect(ContentKeywordScanner.isInterceptedKeyCode(53) == false) // Escape
    }

    @Test("Content & Privacy hub does not trigger Preference Restrictions block while actual leaf sub-pane matches")
    func contentPrivacyHubVsLeafSubPaneMatching() {
        let rules: [ShieldProtectionPolicy.ParsedSettingsRule] = [
            ShieldProtectionPolicy.parseSettingsRule("lock_on:content & privacy")!,
            ShieldProtectionPolicy.parseSettingsRule("lock_value:web content=limit adult websites")!,
            ShieldProtectionPolicy.parseSettingsRule("preference restrictions")!,
        ]

        // 1. Browsing Content & Privacy hub lists child row names (must NOT trigger Preference Restrictions kill)
        let hubHit = ContentKeywordScanner.matchedBlockedScreenTimeSubPane(
            headingTexts: ["Content & Privacy", "Screen Time"],
            visibleTexts: [
                "Content & Privacy Restrictions",
                "App Store, Media, Web, & Games",
                "App & Feature Restrictions",
                "Preference Restrictions",
                "Intelligence & Siri",
            ],
            hasOpenSheet: false,
            blockedRules: rules
        )
        #expect(hubHit == nil)

        // 2. Browsing inside App Store, Media, Web, & Games while Preference Restrictions is blocked (must NOT trigger)
        let storeWebHit = ContentKeywordScanner.matchedBlockedScreenTimeSubPane(
            headingTexts: ["App Store, Media, Web, & Games"],
            visibleTexts: [
                "Web Content",
                "Limit Adult Websites",
                "Allow App Installations",
            ],
            hasOpenSheet: false,
            blockedRules: rules
        )
        #expect(storeWebHit == nil)

        // 3. Actually entering the Preference Restrictions leaf sub-pane MUST match
        let leafHit = ContentKeywordScanner.matchedBlockedScreenTimeSubPane(
            headingTexts: ["Preference Restrictions"],
            visibleTexts: [
                "Preference Restrictions",
                "Allow Passcode Changes",
                "Allow Account Changes",
                "Allow Background Activity",
            ],
            hasOpenSheet: false,
            blockedRules: rules
        )
        #expect(leafHit == "preference restrictions")
    }

    @Test("Web Content Customize button is blocked only inside Web Content when Limit Adult Websites is locked")
    func webContentCustomizeButtonBlocking() {
        let webRule: [ShieldProtectionPolicy.ParsedSettingsRule] = [
            ShieldProtectionPolicy.parseSettingsRule("lock_value:web content=limit adult websites")!,
        ]
        #expect(
            ContentKeywordScanner.shouldBlockWebContentCustomizeAction(
                buttonLabels: ["Customize…"],
                contextTexts: ["Access to Web Content", "Limit Adult Websites", "Unrestricted"],
                parsedRules: webRule
            ) == true
        )
        #expect(
            ContentKeywordScanner.shouldBlockWebContentCustomizeAction(
                buttonLabels: ["Customize Websites"],
                contextTexts: ["Web Content", "Allowed Websites"],
                parsedRules: webRule
            ) == true
        )
        #expect(
            ContentKeywordScanner.shouldBlockWebContentCustomizeAction(
                buttonLabels: ["Customize…"],
                contextTexts: ["Wallpaper", "Screen Saver", "Desktop & Dock"],
                parsedRules: webRule
            ) == false
        )
        #expect(
            ContentKeywordScanner.shouldBlockWebContentCustomizeAction(
                buttonLabels: ["Customize…"],
                contextTexts: ["Web Content", "Limit Adult Websites"],
                parsedRules: [ShieldProtectionPolicy.parseSettingsRule("lock_on:content & privacy")!]
            ) == false
        )
    }

    @Test("Sidebar tabs split Screen Time, Element Picker, and System Profiles and earliestPendingReadyDate tracks next unlock")
    @MainActor
    func phase1NavigationDefaultsAndEarliestPendingReadyDate() async {
        #expect(!ShieldProtectionPolicy.defaultBlockedSettingsItems.contains("device management / profiles"))

        let tabTitles = Set(SidebarTab.allCases.map(\.rawValue))
        #expect(SidebarTab.cooldownShield.rawValue == "Cooldown & Anti-Tampering")
        #expect(SidebarTab.allCases.contains(.focusSchedules))
        #expect(SidebarTab.focusSchedules.rawValue == "Focus & Schedules")
        #expect(SidebarTab.allCases.contains(.screenTimeLocks))
        #expect(SidebarTab.allCases.contains(.elementPicker))
        #expect(SidebarTab.allCases.contains(.systemProfiles))
        #expect(!tabTitles.contains("Settings & Element Blocker"))

        let client = DaemonClient(socketPath: "/tmp/nonexistent-coreguard-\(UUID().uuidString).sock")
        let viewModel = CoreGuardViewModel(client: client, startBackgroundSync: false)
        viewModel.enableLocalSandbox()

        #expect(viewModel.earliestPendingReadyDate == nil)

        await viewModel.submit(.setStandardDelay(60))
        await viewModel.submit(.setCriticalMinimumDelay(180))
        await viewModel.submit(.addBlockedDomains(["example.com"]))
        await viewModel.submit(.setDNSEnforcement(true))

        // Queue critical (180s) first, then standard (60s), and confirm earliest readyAt picks the 60s item.
        await viewModel.submit(.setDNSEnforcement(false))
        await viewModel.submit(.removeBlockedDomains(["example.com"]))

        #expect(viewModel.coolingDownCount == 2)
        let earliest = viewModel.earliestPendingReadyDate
        let expectedMin = viewModel.pendingChanges.map(\.readyAt).min()
        #expect(earliest != nil)
        #expect(earliest == expectedMin)

        for change in viewModel.pendingChanges {
            await viewModel.cancelPendingChange(change.id)
        }
        #expect(viewModel.earliestPendingReadyDate == nil)
    }

    @Test("Safe Apple app exemption spares verified offline Apple tools while Tier 1 element locks still enforce inside them")
    @MainActor
    func safeAppleAppExemptAndRuleHierarchy() {
        #expect(
            ContentKeywordScanner.isSafeAppleAppExempt(
                bundleIdentifier: "com.apple.Notes",
                isVerifiedAppleSigned: true,
                autoTrustSafeAppleApps: true
            ) == true
        )
        #expect(
            ContentKeywordScanner.isSafeAppleAppExempt(
                bundleIdentifier: "com.apple.Notes",
                isVerifiedAppleSigned: false,
                autoTrustSafeAppleApps: true
            ) == false
        )
        #expect(
            ContentKeywordScanner.isSafeAppleAppExempt(
                bundleIdentifier: "com.apple.Notes",
                isVerifiedAppleSigned: true,
                autoTrustSafeAppleApps: false
            ) == false
        )
        // Browsers, Mail, Messages, and App Store are NEVER auto-exempted.
        for sensitiveID in ["com.apple.Safari", "com.apple.mail", "com.apple.MobileSMS", "com.apple.AppStore"] {
            #expect(
                ContentKeywordScanner.isSafeAppleAppExempt(
                    bundleIdentifier: sensitiveID,
                    isVerifiedAppleSigned: true,
                    autoTrustSafeAppleApps: true
                ) == false
            )
        }

        // Tier 1 custom Element Picker enforcement never exempts Notes or other third-party/Apple user apps.
        #expect(ContentKeywordScanner.shouldExemptFromCustomElementGuard(bundleIdentifier: "com.apple.Notes") == false)
        #expect(ContentKeywordScanner.shouldExemptFromCustomElementGuard(bundleIdentifier: "com.apple.systempreferences") == true)
        #expect(ContentKeywordScanner.shouldExemptFromCustomElementGuard(bundleIdentifier: "com.blockerlab.coreguard.app") == true)

        let notesURL = URL(fileURLWithPath: "/System/Applications/Notes.app", isDirectory: true)
        if FileManager.default.fileExists(atPath: notesURL.path) {
            #expect(
                ContentKeywordScanner.isVerifiedAppleSignedBundle(
                    at: notesURL,
                    expectedBundleIdentifier: "com.apple.Notes"
                ) == true
            )
            #expect(
                ContentKeywordScanner.isVerifiedAppleSignedBundle(
                    at: notesURL,
                    expectedBundleIdentifier: "com.apple.Safari"
                ) == false
            )
        }
    }

    @Test("classifyDiscoveredScreenTimeControl handles macOS-agnostic switches, web content options, unknown future items, and filters chrome buttons")
    func liveScreenTimeControlClassification() throws {
        let activity = try #require(
            ContentKeywordScanner.classifyDiscoveredScreenTimeControl(
                title: "App & Website Activity",
                role: "AXCheckBox",
                subrole: "AXSwitch",
                isSwitchOn: true
            )
        )
        #expect(activity.suggestedMode == .lockOn)
        #expect(activity.isRecommended == true)
        #expect(activity.isSwitchOn == true)
        #expect(activity.encodedRule == "lock_on:app & website activity")

        let webContent = try #require(
            ContentKeywordScanner.classifyDiscoveredScreenTimeControl(
                title: "Access to Web Content",
                role: "AXPopUpButton",
                subrole: "",
                currentValue: "Unrestricted"
            )
        )
        #expect(webContent.suggestedMode == .lockValue)
        #expect(webContent.suggestedLockedValue == "limit adult websites")
        #expect(webContent.isRecommended == true)
        #expect(webContent.encodedRule == "lock_value:access to web content=limit adult websites")

        // Future or localized controls still classify cleanly
        let futureControl = try #require(
            ContentKeywordScanner.classifyDiscoveredScreenTimeControl(
                title: "Future AI Restrictions",
                role: "AXCheckBox",
                subrole: "AXSwitch",
                isSwitchOn: false
            )
        )
        #expect(futureControl.suggestedMode == .lockOn)
        #expect(futureControl.isRecommended == false)
        #expect(futureControl.encodedRule == "lock_on:future ai restrictions")

        // Generic dialog buttons are filtered out
        #expect(ContentKeywordScanner.classifyDiscoveredScreenTimeControl(title: "Done", role: "AXButton", subrole: "") == nil)
        #expect(ContentKeywordScanner.classifyDiscoveredScreenTimeControl(title: "Customize…", role: "AXButton", subrole: "") == nil)
        #expect(ContentKeywordScanner.classifyDiscoveredScreenTimeControl(title: "Cancel", role: "AXButton", subrole: "") == nil)
    }

    @Test("PolicyActionDTO round-trips Phase 4 CLI shield level and App Protector update-window actions cleanly")
    func phase4PolicyActionDTORoundTrip() throws {
        let actions: [PolicyAction] = [
            .setCLISelfProtectionLevel(.balanced),
            .setCLISelfProtectionLevel(.strict),
            .setBlockIPhoneMirroring(true),
            .setBlockIPhoneMirroring(false),
            .setBlockVMsAndRemoteDesktop(true),
            .setBlockVMsAndRemoteDesktop(false),
            .setBlockSSHTunnels(true),
            .setBlockSSHTunnels(false),
            .setCustodianPublicKey(publicKeyBase64: "sampleKey==", label: "Partner"),
            .setCustodianPublicKey(publicKeyBase64: nil, label: nil),
            .setWitnessWebhook(
                url: "https://ntfy.example/topic",
                notifyOnTamper: true,
                notifyOnCooldown: false,
                notifyOnOverride: true,
                notifyOnUninstall: true
            ),
            .setCommitmentNote("Stay focused."),
            .setCooldownReflectionSeconds(60),
            .setHardwareBootLockMode(.partnerMDM),
            .setHardwareBootLockMode(.localSelfMDM),
            .requestDisarmHardwareRecoveryLock,
            .requestProtectedAppUpdateWindow(id: "com.example.App", durationMinutes: 15),
            .endProtectedAppUpdateWindow(id: "com.example.App"),
        ]

        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        for original in actions {
            let dto = PolicyActionDTO(original)
            let data = try encoder.encode(dto)
            let decodedDTO = try decoder.decode(PolicyActionDTO.self, from: data)
            let rehydrated = decodedDTO.policyAction
            #expect(PolicyActionDTO(rehydrated) == dto)
        }

        let requests: [DaemonRequest] = [
            .overridePendingChangeWithCustodianToken(id: UUID(), token: "CVTOK1.1234.abcd"),
            .recordLocalReflectionNote(changeSummary: "Test change", note: "Pause and think"),
            .sendWitnessTestPing,
            .refreshHardwareBootStatus,
            .exportMDMRestrictionsProfile(blockEraseAllContentAndSettings: true),
            .importLocalMDMAPNSCert(p12DataBase64: "AQID", passphrase: "pw"),
            .exportLocalSelfMDMEnrollmentProfile,
            .triggerLocalMDMSecurityInfoCheck,
            .prepareRecoveryLockCard(passphrase: "pw"),
            .verifyRecoveryLockCard(cardJSON: "{}", passphrase: "pw"),
            .armLocalMDMRecoveryLock,
            .executeAuthorizedRecoveryLockDisarm,
        ]
        for req in requests {
            let data = try encoder.encode(req)
            let decoded = try decoder.decode(DaemonRequest.self, from: data)
            #expect(decoded == req)
        }
    }

    @Test("Browser mitigation ladder never kills background browsers, AuditLogView retroactively resolves legacy keywords, and safe-app heuristic excludes browsers/chat")
    func browserMitigationRetroactiveKeywordsAndSafeAppHeuristic() {
        // 1. Background browsers only ever redirect to about:blank (never closed/killed)
        #expect(CoreGuardViewModel.browserMitigationStep(attempt: 1, isFrontmost: false) == .redirectToBlankOnly)
        #expect(CoreGuardViewModel.browserMitigationStep(attempt: 5, isFrontmost: false) == .redirectToBlankOnly)

        // Frontmost browsers step through 4 non-destructive tab/window actions before process fallback
        #expect(CoreGuardViewModel.browserMitigationStep(attempt: 1, isFrontmost: true) == .redirectToBlankThenCloseTab)
        #expect(CoreGuardViewModel.browserMitigationStep(attempt: 2, isFrontmost: true) == .closeTabThenCloseWindow)
        #expect(CoreGuardViewModel.browserMitigationStep(attempt: 3, isFrontmost: true) == .closeWindowThenRedirect)
        #expect(CoreGuardViewModel.browserMitigationStep(attempt: 4, isFrontmost: true) == .closeWindowThenRedirect)
        #expect(CoreGuardViewModel.browserMitigationStep(attempt: 5, isFrontmost: true) == .terminateProcessFallback)

        // 2. Retroactive keyword matching recovers exact keyword from recentBlockedEvents for historical entries
        let t = Date(timeIntervalSince1970: 1_760_300_000)
        let legacyEntry = AuditEntry(
            timestamp: t,
            kind: .appliedImmediately,
            tier: nil,
            summary: "Closed 'Microsoft Edge' (PID 1234) due to active window content keyword match"
        )
        let modernEntry = AuditEntry(
            timestamp: t,
            kind: .appliedImmediately,
            tier: nil,
            summary: "Redirected tab to about:blank in 'Microsoft Edge' (PID 1234) — matched keyword 'testword'"
        )
        let events = [
            BlockedEventRecord(timestamp: t.addingTimeInterval(0.3), kind: .keywordMatch, target: "testword", reason: "Microsoft Edge (PID 1234)"),
            BlockedEventRecord(timestamp: t.addingTimeInterval(0.1), kind: .keywordMatch, target: "otherword", reason: "Safari (PID 555)"),
        ]
        #expect(AuditLogView.matchedKeyword(for: legacyEntry, in: events) == "testword")
        #expect(AuditLogView.matchedKeyword(for: modernEntry, in: events) == nil)
        #expect(AuditLogView.matchedKeyword(for: legacyEntry, in: []) == nil)

        // 3. Innocent installed app suggestion filter
        let obsidian = InstalledApplicationInfo(
            name: "Obsidian",
            bundleIdentifier: "md.obsidian",
            bundlePath: "/Applications/Obsidian.app",
            hasEmbeddedWebEngine: false,
            categoryUTI: "public.app-category.productivity",
            declaresHTTPHandler: false
        )
        let browser = InstalledApplicationInfo(
            name: "Arc",
            bundleIdentifier: "company.thebrowser.Browser",
            bundlePath: "/Applications/Arc.app",
            hasEmbeddedWebEngine: false,
            categoryUTI: "public.app-category.productivity",
            declaresHTTPHandler: true
        )
        let telegram = InstalledApplicationInfo(
            name: "Telegram",
            bundleIdentifier: "ru.keepcoder.Telegram",
            bundlePath: "/Applications/Telegram.app",
            hasEmbeddedWebEngine: false,
            categoryUTI: "public.app-category.social-networking",
            declaresHTTPHandler: false
        )
        let electronTool = InstalledApplicationInfo(
            name: "Notion",
            bundleIdentifier: "notion.id",
            bundlePath: "/Applications/Notion.app",
            hasEmbeddedWebEngine: true,
            categoryUTI: "public.app-category.productivity",
            declaresHTTPHandler: false
        )
        let appleNotes = InstalledApplicationInfo(
            name: "Notes",
            bundleIdentifier: "com.apple.Notes",
            bundlePath: "/System/Applications/Notes.app",
            hasEmbeddedWebEngine: false,
            categoryUTI: "public.app-category.productivity",
            declaresHTTPHandler: false
        )
        let vmApps: [InstalledApplicationInfo] = [
            InstalledApplicationInfo(name: "UTM", bundleIdentifier: "com.utmapp.UTM", bundlePath: "/Applications/UTM.app", categoryUTI: "public.app-category.utilities"),
            InstalledApplicationInfo(name: "Parallels Desktop", bundleIdentifier: "com.parallels.desktop.console", bundlePath: "/Applications/Parallels Desktop.app", categoryUTI: "public.app-category.utilities"),
            InstalledApplicationInfo(name: "OrbStack", bundleIdentifier: "dev.kdrag0n.MacVirt", bundlePath: "/Applications/OrbStack.app", categoryUTI: "public.app-category.developer-tools"),
            InstalledApplicationInfo(name: "VMware Fusion", bundleIdentifier: "com.vmware.fusion", bundlePath: "/Applications/VMware Fusion.app", categoryUTI: "public.app-category.utilities"),
            InstalledApplicationInfo(name: "AnyDesk", bundleIdentifier: "com.philandro.anydesk", bundlePath: "/Applications/AnyDesk.app", categoryUTI: "public.app-category.utilities"),
            InstalledApplicationInfo(name: "TeamViewer", bundleIdentifier: "com.teamviewer.TeamViewer", bundlePath: "/Applications/TeamViewer.app", categoryUTI: "public.app-category.productivity"),
            InstalledApplicationInfo(name: "Antigravity", bundleIdentifier: "com.google.antigravity", bundlePath: "/Applications/Antigravity.app", categoryUTI: "public.app-category.developer-tools"),
            InstalledApplicationInfo(name: "Cursor", bundleIdentifier: "com.todesktop.230313mzl4w4u92", bundlePath: "/Applications/Cursor.app", categoryUTI: "public.app-category.productivity"),
            InstalledApplicationInfo(name: "Visual Studio Code", bundleIdentifier: "com.microsoft.VSCode", bundlePath: "/Applications/Visual Studio Code.app", categoryUTI: "public.app-category.developer-tools"),
        ]
        #expect(obsidian.isSuggestedSafeForKeywordExemption == true)
        #expect(browser.isSuggestedSafeForKeywordExemption == false)
        #expect(telegram.isSuggestedSafeForKeywordExemption == false)
        #expect(electronTool.isSuggestedSafeForKeywordExemption == false)
        #expect(appleNotes.isSuggestedSafeForKeywordExemption == false) // Already auto-trusted natively
        for app in vmApps {
            #expect(app.isSuggestedSafeForKeywordExemption == false, "Must never suggest \(app.name) as safe")
        }
    }

    @Test("ImportListsSheet.parse safely imports host##.selector cosmetic rules and rejects wildcards")
    @MainActor
    func importListsSheetSafeCosmeticParsing() {
        let sample = """
        ! Comment line
        example.com##.banner
        ##.global-ad
        *##.wildcard-ad
        blocked.org
        """
        let preview = ImportListsSheet.parse(rawText: sample, mode: .autoDetect)
        #expect(preview.cosmeticRules.count == 1)
        #expect(preview.cosmeticRules.first?.hostPattern == "example.com")
        #expect(preview.cosmeticRules.first?.cssSelectors == [".banner"])
        #expect(preview.skippedWildcardCosmeticCount == 2)
        #expect(preview.cascadeDomains.contains("blocked.org"))
    }

    @Test("Auto-sync iCloud backup writes latest backup on policy change and Guided Quick Setup configures all 4 pillars")
    @MainActor
    func autoSyncICloudBackupAndGuidedQuickSetup() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-icloud-auto-\(UUID().uuidString.prefix(8))", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let client = DaemonClient(socketPath: "/tmp/nonexistent-coreguard-\(UUID().uuidString).sock")
        let viewModel = CoreGuardViewModel(client: client, startBackgroundSync: false)
        viewModel.enableLocalSandbox()
        viewModel.iCloudBackupDirectoryOverride = tempDir
        viewModel.autoSyncICloudBackupEnabled = true

        await viewModel.submit(.addBlockedDomains(["distraction.test"]))
        let backupURL = tempDir.appendingPathComponent("CoreGuard-AutoBackup.json")
        #expect(FileManager.default.fileExists(atPath: backupURL.path))
        #expect(viewModel.lastICloudAutoBackupAt != nil)

        let decoded = try CoreGuardCodec.makeDecoder().decode(
            CoreGuardBackupPayload.self,
            from: Data(contentsOf: backupURL)
        )
        #expect(decoded.configuration.webFilter.blockedDomains.contains("distraction.test"))

        await viewModel.applyGuidedQuickSetup(
            preferredSingleBrowser: .edge,
            forcedExtensions: ["uBlock Origin", "Plucky Lite"],
            youtubeMode: .moderate,
            lockAutomaticDateTimeAndRecommendedScreenTime: true
        )
        #expect(viewModel.configuration.browserHardening.allowedManagedBrowsers == [.edge])
        #expect(viewModel.configuration.browserHardening.allowSafari == false)
        #expect(viewModel.configuration.browserHardening.youtubeMode == .moderate)
        #expect(viewModel.configuration.browserHardening.managedBrowsersEnabled == true)
        #expect(viewModel.configuration.browserHardening.forceExtensions.contains("Plucky Lite"))
        #expect(viewModel.configuration.shields.blockedSettingsItems.contains("lock_on:set time and date automatically"))
    }

    @Test("CoreGuardViewModel quarantinedApps surfaces newly installed unapproved apps like CrystalFetch and tracks pending approvals")
    @MainActor
    func quarantinedAppsInboxSurfacesUnapprovedAndPendingApps() async {
        let client = DaemonClient(socketPath: "/tmp/nonexistent-coreguard-\(UUID().uuidString).sock")
        let viewModel = CoreGuardViewModel(client: client, startBackgroundSync: false)
        viewModel.enableLocalSandbox()

        await viewModel.submit(.setStandardDelay(60))
        await viewModel.submit(.setNewAppGuardMode(.delayBeforeLaunch, baselineApprovedApps: ["com.example.Existing"]))
        await viewModel.submit(.addAlwaysBlockedApps(["fr.handbrake.HandBrake"]))

        let discovered: [InstalledApplicationInfo] = [
            InstalledApplicationInfo(
                name: "Existing",
                bundleIdentifier: "com.example.Existing",
                bundlePath: "/Applications/Existing.app"
            ),
            InstalledApplicationInfo(
                name: "CrystalFetch",
                bundleIdentifier: "llc.turing.CrystalFetch",
                bundlePath: "/Applications/CrystalFetch.app"
            ),
            InstalledApplicationInfo(
                name: "HandBrake",
                bundleIdentifier: "fr.handbrake.HandBrake",
                bundlePath: "/Applications/HandBrake.app"
            ),
            InstalledApplicationInfo(
                name: "Notes",
                bundleIdentifier: "com.apple.Notes",
                bundlePath: "/System/Applications/Notes.app"
            ),
        ]

        let initialQuarantined = viewModel.quarantinedApps(from: discovered)
        #expect(initialQuarantined.count == 1)
        #expect(initialQuarantined.first?.bundleIdentifier == "llc.turing.CrystalFetch")
        #expect(initialQuarantined.first?.displayName == "CrystalFetch")
        #expect(initialQuarantined.first?.isBrowserOrWebEngine == false)
        #expect(initialQuarantined.first?.isPendingApproval == false)

        // Submitting 1-click Allow App queues Standard Delay and marks CrystalFetch as pending approval
        await viewModel.submit(.approveNewApp(identifier: "llc.turing.CrystalFetch", isBrowserOrWebEngine: false))
        let afterQueue = viewModel.quarantinedApps(from: discovered)
        #expect(afterQueue.first?.bundleIdentifier == "llc.turing.CrystalFetch")
        #expect(afterQueue.first?.isPendingApproval == true)
    }

    @Test("CoreGuardViewModel installedAppStatus accurately reports Quarantined, Pending Approval, Blocked 24/7, Browser Blocked, Approved, and System statuses")
    @MainActor
    func installedAppStatusReflectsLiveEnforcementState() async {
        let client = DaemonClient(socketPath: "/tmp/nonexistent-coreguard-\(UUID().uuidString).sock")
        let viewModel = CoreGuardViewModel(client: client, startBackgroundSync: false)
        viewModel.enableLocalSandbox()

        await viewModel.submit(.setStandardDelay(60))
        await viewModel.submit(.setNewAppGuardMode(.delayBeforeLaunch, baselineApprovedApps: ["com.example.Existing"]))
        await viewModel.submit(.addAlwaysBlockedApps(["fr.handbrake.HandBrake"]))
        await viewModel.submit(.setBlockUnmanagedBrowsers(true))

        let existing = InstalledApplicationInfo(
            name: "Existing",
            bundleIdentifier: "com.example.Existing",
            bundlePath: "/Applications/Existing.app"
        )
        let crystalFetch = InstalledApplicationInfo(
            name: "CrystalFetch",
            bundleIdentifier: "llc.turing.CrystalFetch",
            bundlePath: "/Applications/CrystalFetch.app"
        )
        let handBrake = InstalledApplicationInfo(
            name: "HandBrake",
            bundleIdentifier: "fr.handbrake.HandBrake",
            bundlePath: "/Applications/HandBrake.app"
        )
        let notes = InstalledApplicationInfo(
            name: "Notes",
            bundleIdentifier: "com.apple.Notes",
            bundlePath: "/System/Applications/Notes.app"
        )
        let firefox = InstalledApplicationInfo(
            name: "Firefox",
            bundleIdentifier: "org.mozilla.firefox",
            bundlePath: "/Applications/Firefox.app",
            declaresHTTPHandler: true
        )
        let arc = InstalledApplicationInfo(
            name: "Arc",
            bundleIdentifier: "company.thebrowser.Browser",
            bundlePath: "/Applications/Arc.app",
            declaresHTTPHandler: true
        )

        #expect(viewModel.installedAppStatus(for: existing) == .approved)
        #expect(viewModel.installedAppStatus(for: handBrake) == .alwaysBlocked(matchedIdentifier: "fr.handbrake.HandBrake"))
        #expect(viewModel.installedAppStatus(for: notes) == .systemApp)
        #expect(viewModel.installedAppStatus(for: firefox) == .allowedBrowser)

        if case .browserBlocked = viewModel.installedAppStatus(for: arc) {
            // expected
        } else {
            Issue.record("Expected Arc to report .browserBlocked when blockUnmanagedBrowsers is enabled")
        }

        if case let .quarantined(blockedAt, isBrowserOrWebEngine, _) = viewModel.installedAppStatus(for: crystalFetch) {
            #expect(blockedAt == nil)
            #expect(isBrowserOrWebEngine == false)
        } else {
            Issue.record("Expected CrystalFetch to report .quarantined before approval")
        }

        await viewModel.submit(.approveNewApp(identifier: "llc.turing.CrystalFetch", isBrowserOrWebEngine: false))
        if case let .quarantinedPendingApproval(isBrowserOrWebEngine, _) = viewModel.installedAppStatus(for: crystalFetch) {
            #expect(isBrowserOrWebEngine == false)
        } else {
            Issue.record("Expected CrystalFetch to report .quarantinedPendingApproval after clicking Allow App")
        }
    }

    @Test("CoreGuardViewModel sets and locks Web Content option with parent toggles and tracks per-target verification state")
    @MainActor
    func screenTimeWebContentSetAndLockTracksVerificationState() async {
        let client = DaemonClient(socketPath: "/tmp/nonexistent-coreguard-\(UUID().uuidString).sock")
        let viewModel = CoreGuardViewModel(client: client, startBackgroundSync: false)
        viewModel.enableLocalSandbox()

        await viewModel.setAndLockWebContentOption("limit adult websites", autoApply: false)

        #expect(viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked == true)
        #expect(viewModel.activeWebContentLockRule()?.lockedValue == "limit adult websites")
        #expect(viewModel.configuration.shields.blockedSettingsItems.contains("lock_on:content & privacy"))
        #expect(viewModel.configuration.shields.blockedSettingsItems.contains("lock_on:app & website activity"))

        // Live control scan updates per-target verification badges accurately.
        let controls: [DiscoveredScreenTimeControl] = [
            DiscoveredScreenTimeControl(
                id: "cp",
                title: "Content & Privacy",
                roleDescription: "Switch",
                isSwitch: true,
                isSwitchOn: true,
                currentValue: nil,
                suggestedMode: .lockOn,
                suggestedLockedValue: nil,
                isRecommended: true,
                recommendationReason: nil,
                encodedRule: "lock_on:content & privacy"
            ),
            DiscoveredScreenTimeControl(
                id: "web",
                title: "Web Content",
                roleDescription: "Option",
                isSwitch: false,
                isSwitchOn: nil,
                currentValue: "Unrestricted Access",
                suggestedMode: .lockValue,
                suggestedLockedValue: "limit adult websites",
                isRecommended: true,
                recommendationReason: nil,
                encodedRule: "lock_value:web content=limit adult websites"
            ),
        ]

        viewModel.updateScreenTimeVerificationFromDiscoveredControls(controls)
        #expect(viewModel.screenTimeVerificationByTarget["content & privacy"] == .verified)
        #expect(viewModel.screenTimeVerificationByTarget["web content"] == .needsApply)

        let verifiedWebControls: [DiscoveredScreenTimeControl] = [
            DiscoveredScreenTimeControl(
                id: "web",
                title: "Web Content",
                roleDescription: "Option",
                isSwitch: false,
                isSwitchOn: nil,
                currentValue: "Limit Adult Websites",
                suggestedMode: .lockValue,
                suggestedLockedValue: "limit adult websites",
                isRecommended: true,
                recommendationReason: nil,
                encodedRule: "lock_value:web content=limit adult websites"
            ),
        ]
        viewModel.updateScreenTimeVerificationFromDiscoveredControls(verifiedWebControls)
        #expect(viewModel.screenTimeVerificationByTarget["web content"] == .verified)
    }

    @Test("NonBrowserKeywordMitigator enforces grace countdown, anti-flicker reset, hideApp, warnOnly, and immediate close")
    func nonBrowserKeywordMitigatorModes() {
        var mitigator = CoreGuardViewModel.NonBrowserKeywordMitigator(
            graceDurationSeconds: 5.0,
            cleanResetSeconds: 1.5,
            hideThrottleSeconds: 3.0,
            warnLogThrottleSeconds: 10.0
        )
        let t0 = Date(timeIntervalSince1970: 1_760_400_000)
        let hit = KeywordWindowMatch(
            pid: 4242,
            processName: "Antigravity",
            keyword: "exampleblocked",
            bundleIdentifier: "com.google.antigravity",
            isFrontmost: true
        )

        // 1. 5s Grace, Then Close: counts down without terminating early
        let tick0 = mitigator.evaluate(nonBrowserHits: [hit], action: .gracePeriodThenClose, at: t0)
        #expect(tick0.activeWarning?.remainingSeconds == 5)
        #expect(tick0.directives.allSatisfy {
            if case .warnCountdown = $0 { return true }
            return false
        })

        let tick2 = mitigator.evaluate(nonBrowserHits: [hit], action: .gracePeriodThenClose, at: t0.addingTimeInterval(2.1))
        #expect(tick2.activeWarning?.remainingSeconds == 3)

        // Brief 0.5s clean gap does NOT reset the grace clock (anti-flicker), though HUD clears immediately while clean
        let briefClear = mitigator.evaluate(nonBrowserHits: [], action: .gracePeriodThenClose, at: t0.addingTimeInterval(2.6))
        #expect(briefClear.activeWarning == nil)
        #expect(briefClear.directives.isEmpty)

        // Returning at t=5.1s still crosses the 5s window and terminates
        let tickExpired = mitigator.evaluate(nonBrowserHits: [hit], action: .gracePeriodThenClose, at: t0.addingTimeInterval(5.1))
        #expect(tickExpired.directives == [.terminate(pid: 4242, processName: "Antigravity", keyword: "exampleblocked")])
        #expect(tickExpired.activeWarning == nil)

        // Full >=1.5s clean gap resets timer completely
        _ = mitigator.evaluate(nonBrowserHits: [hit], action: .gracePeriodThenClose, at: t0.addingTimeInterval(10.0))
        _ = mitigator.evaluate(nonBrowserHits: [], action: .gracePeriodThenClose, at: t0.addingTimeInterval(11.0))
        _ = mitigator.evaluate(nonBrowserHits: [], action: .gracePeriodThenClose, at: t0.addingTimeInterval(12.6))
        let freshStart = mitigator.evaluate(nonBrowserHits: [hit], action: .gracePeriodThenClose, at: t0.addingTimeInterval(13.0))
        #expect(freshStart.activeWarning?.remainingSeconds == 5)

        // 2. Close Immediately terminates on tick 1
        let immediate = mitigator.evaluate(nonBrowserHits: [hit], action: .closeImmediately, at: t0.addingTimeInterval(20.0))
        #expect(immediate.directives == [.terminate(pid: 4242, processName: "Antigravity", keyword: "exampleblocked")])

        // 3. Hide App hides cleanly and throttles within 3s
        let hide1 = mitigator.evaluate(nonBrowserHits: [hit], action: .hideApp, at: t0.addingTimeInterval(30.0))
        #expect(hide1.directives == [.hideApp(pid: 4242, processName: "Antigravity", keyword: "exampleblocked", shouldLog: true)])
        let hide2 = mitigator.evaluate(nonBrowserHits: [hit], action: .hideApp, at: t0.addingTimeInterval(31.0))
        #expect(hide2.directives.isEmpty)

        // 4. Warn Only never terminates and throttles audit logging to 10s
        let warn1 = mitigator.evaluate(nonBrowserHits: [hit], action: .warnOnly, at: t0.addingTimeInterval(40.0))
        if case let .warnOnly(_, pid, _, _, shouldLog) = warn1.directives.first {
            #expect(pid == 4242)
            #expect(shouldLog == true)
        } else {
            Issue.record("Expected warnOnly directive with shouldLog == true")
        }
        let warn2 = mitigator.evaluate(nonBrowserHits: [hit], action: .warnOnly, at: t0.addingTimeInterval(42.0))
        if case let .warnOnly(_, _, _, _, shouldLog) = warn2.directives.first {
            #expect(shouldLog == false)
        } else {
            Issue.record("Expected throttled warnOnly directive with shouldLog == false")
        }
    }

    @Test("NonBrowserKeywordMitigator grants 15s relaunch recovery grace for synced Telegram search loops")
    func nonBrowserRelaunchRecoveryGrace() {
        var mitigator = CoreGuardViewModel.NonBrowserKeywordMitigator(
            graceDurationSeconds: 5.0,
            cleanResetSeconds: 1.5,
            relaunchRecoveryGraceSeconds: 15.0,
            relaunchRecoveryWindowSeconds: 90.0
        )
        let t0 = Date(timeIntervalSince1970: 1_760_500_000)
        let tgPid1 = KeywordWindowMatch(
            pid: 1001,
            processName: "Telegram",
            keyword: "exampleblocked",
            bundleIdentifier: "ru.keepcoder.telegram",
            isFrontmost: true
        )
        let tgPid2 = KeywordWindowMatch(
            pid: 2002,
            processName: "Telegram",
            keyword: "exampleblocked",
            bundleIdentifier: "ru.keepcoder.telegram",
            isFrontmost: true
        )

        // First termination (even under closeImmediately)
        let first = mitigator.evaluate(nonBrowserHits: [tgPid1], action: .closeImmediately, at: t0)
        #expect(first.directives == [.terminate(pid: 1001, processName: "Telegram", keyword: "exampleblocked")])

        // Relaunch with new PID within 90s gets 15s recovery countdown instead of instant kill loop
        let relaunch = mitigator.evaluate(nonBrowserHits: [tgPid2], action: .closeImmediately, at: t0.addingTimeInterval(10.0))
        #expect(relaunch.activeWarning?.isRelaunchRecovery == true)
        #expect(relaunch.activeWarning?.remainingSeconds == 15)

        // Still terminates after the 15s recovery window if the user never clears it
        let expired = mitigator.evaluate(nonBrowserHits: [tgPid2], action: .closeImmediately, at: t0.addingTimeInterval(26.0))
        #expect(expired.directives == [.terminate(pid: 2002, processName: "Telegram", keyword: "exampleblocked")])
    }

    @Test("QuitProtectionPolicy blocks Dock/Cmd+Q quits while locked and allows shutdown, update, and uninstall")
    func quitProtectionPolicyCases() {
        #expect(QuitProtectionPolicy.shouldBlockUserQuit(
            hasActiveRestrictions: true,
            isConnectedToDaemon: true,
            isUninstallAuthorized: false,
            isExecutingUninstall: false,
            isRelaunchingUpdatedApp: false
        ) == true)

        #expect(QuitProtectionPolicy.shouldBlockUserQuit(
            hasActiveRestrictions: false,
            isConnectedToDaemon: true,
            isUninstallAuthorized: false,
            isExecutingUninstall: false,
            isRelaunchingUpdatedApp: false
        ) == false)

        #expect(QuitProtectionPolicy.shouldBlockUserQuit(
            hasActiveRestrictions: true,
            isConnectedToDaemon: false,
            isUninstallAuthorized: false,
            isExecutingUninstall: false,
            isRelaunchingUpdatedApp: false
        ) == false)

        #expect(QuitProtectionPolicy.shouldBlockUserQuit(
            hasActiveRestrictions: true,
            isConnectedToDaemon: true,
            isUninstallAuthorized: true,
            isExecutingUninstall: false,
            isRelaunchingUpdatedApp: false
        ) == false)

        #expect(QuitProtectionPolicy.shouldBlockUserQuit(
            hasActiveRestrictions: true,
            isConnectedToDaemon: true,
            isUninstallAuthorized: false,
            isExecutingUninstall: true,
            isRelaunchingUpdatedApp: false
        ) == false)

        #expect(QuitProtectionPolicy.shouldBlockUserQuit(
            hasActiveRestrictions: true,
            isConnectedToDaemon: true,
            isUninstallAuthorized: false,
            isExecutingUninstall: false,
            isRelaunchingUpdatedApp: true
        ) == false)

        #expect(QuitProtectionPolicy.shouldBlockUserQuit(
            hasActiveRestrictions: true,
            isConnectedToDaemon: true,
            isUninstallAuthorized: false,
            isExecutingUninstall: false,
            isRelaunchingUpdatedApp: false,
            isSystemShuttingDown: true
        ) == false)
    }

    @Test("CoreGuardViewModel Unified App Inbox round-trips Audit Learning, Install Folder approval, and rule revocation over Unix socket")
    @MainActor
    func unifiedAppInboxEndToEndRoundTrip() async throws {
        final class MutableProcessController: ProcessControlling, @unchecked Sendable {
            private let lock = NSLock()
            var processes: [RunningProcessInfo] = []
            func setProcesses(_ next: [RunningProcessInfo]) { lock.withLock { processes = next } }
            func listRunningProcesses() -> [RunningProcessInfo] { lock.withLock { processes } }
            func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool { true }
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let tempRoot = URL(fileURLWithPath: "/tmp/cg-inbox-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let socketPath = tempRoot.appendingPathComponent("cg.sock").path
        let stateDir = tempRoot.appendingPathComponent("state", isDirectory: true).path
        let processController = MutableProcessController()

        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: tempRoot),
            runner: HermeticCommandRunner(),
            captivePortalChecker: HermeticPortalChecker(),
            profileInspector: HermeticProfileInspector(),
            processController: processController
        )
        let stateActor = try DaemonStateActor(
            stateDirectoryPath: stateDir,
            coordinator: coordinator,
            profileInspector: HermeticProfileInspector(),
            enableFileTamperWatcher: false,
            installedAppScanner: { ["com.example.Existing"] }
        )
        let server = UnixSocketServer(socketPath: socketPath, stateActor: stateActor)
        try server.start()
        defer { server.stop() }

        let client = DaemonClient(socketPath: socketPath)
        let viewModel = CoreGuardViewModel(client: client, startBackgroundSync: false)
        await viewModel.refresh()
        #expect(viewModel.isConnectedToDaemon == true)

        // 1. Switch to Audit Learning
        await viewModel.submit(.setNewAppGuardMode(.auditLearning, baselineApprovedApps: ["com.example.Existing"]))
        #expect(viewModel.configuration.appBlocker.newAppGuardMode == .auditLearning)

        // 2. Simulate JetBrains Toolbox IDE launching -> daemon logs dry-run hit to Unified App Inbox
        processController.setProcesses([
            RunningProcessInfo(
                pid: 4545,
                ppid: 1,
                executablePath: "/Users/alice/Library/Application Support/JetBrains/Toolbox/apps/GoLand/GoLand.app/Contents/MacOS/goland",
                hasValidCodeSignature: false
            ),
        ])
        await stateActor.enforceProcessesNow()
        await viewModel.refresh()

        let inboxEntry = try #require(viewModel.appInbox.first)
        #expect(inboxEntry.wasDryRunAudit == true)
        #expect(inboxEntry.canTrustInstallFolder == true)
        #expect(inboxEntry.installFolderRoot == "/Users/alice/Library/Application Support/JetBrains")

        // 3. Approve via Install Folder with zero delay -> rule added and Inbox cleared
        await viewModel.approveInboxApp(inboxEntry, scope: .installFolder)
        #expect(viewModel.appInbox.isEmpty)
        #expect(viewModel.appTrustRules.count == 1)
        let trustRule = try #require(viewModel.appTrustRules.first)
        #expect(trustRule.scope == .installFolder)
        #expect(trustRule.value == "/Users/alice/Library/Application Support/JetBrains")

        // 4. Subsequent process scan spares the trusted folder, and revoke removes the rule immediately
        await stateActor.enforceProcessesNow()
        await viewModel.refresh()
        #expect(viewModel.appInbox.isEmpty)

        await viewModel.removeAppTrustRule(id: trustRule.id)
        #expect(viewModel.appTrustRules.isEmpty)
    }

    @Test("ContentKeywordScanner web-area selection, tail-first chat slicing, viewport culling, and Edge shims work reliably")
    func webAreaSelectionAndChatSamplingHelpers() {
        #expect(ContentKeywordScanner.isChromiumBrowserOrShimBundleID("com.microsoft.edgemac") == true)
        #expect(ContentKeywordScanner.isChromiumBrowserOrShimBundleID("com.microsoft.edgemac.app.telegramweb") == true)
        #expect(ContentKeywordScanner.isChromiumBrowserOrShimBundleID("com.google.Chrome.canary") == true)
        #expect(ContentKeywordScanner.isChromiumBrowserOrShimBundleID("com.apple.TextEdit") == false)

        // Edge multi-AXWebArea: prefers focused/http(s) main viewport over edge:// sidebar/WebUI panes, keeps 2nd Split-Screen web pane.
        let candidates = [
            ContentKeywordScanner.WebAreaCandidate(element: "edge-sidebar", url: "edge://sidebar", area: 400_000, containsFocus: false),
            ContentKeywordScanner.WebAreaCandidate(element: "tiny-copilot", url: "https://web.telegram.org/widget", area: 8_000, containsFocus: false),
            ContentKeywordScanner.WebAreaCandidate(element: "split-secondary", url: "https://news.example.com", area: 500_000, containsFocus: false),
            ContentKeywordScanner.WebAreaCandidate(element: "telegram-main", url: "https://web.telegram.org/a/", area: 900_000, containsFocus: true),
        ]
        let picked = ContentKeywordScanner.selectPrimaryWebAreas(candidates, maxCount: 2)
        #expect(picked == ["telegram-main", "split-secondary"])

        // Long chat list: newest tail messages (indices 119 down to 70) are visited before older head messages (0..29).
        let indices = ContentKeywordScanner.selectBalancedChildIndices(count: 120, maxTotal: 80, tailBias: 50)
        #expect(indices.count == 80)
        #expect(indices.first == 119)
        #expect(indices.contains(70))
        #expect(indices.contains(0))
        #expect(!indices.contains(45))

        // Long text sampling preserves tail (newest bottom chat), middle (#column-center), and head.
        let head = String(repeating: "H", count: 20_000)
        let middle = "MIDDLE_TELEGRAM_CHAT_MARKER"
        let tail = "TAIL_NEWEST_MESSAGE_MARKER"
        let hugeDoc = head + middle + String(repeating: "B", count: 20_000) + tail
        let chunks = ContentKeywordScanner.sampleLongWebText(hugeDoc, maxChars: 16_000, chunkSize: 8_000)
        let joined = chunks.joined(separator: "\n")
        #expect(joined.contains(tail))
        #expect(joined.contains(middle))
        #expect(joined.hasSuffix(String(repeating: "H", count: 200)))

        // Viewport culling discards off-screen chat bubbles while conservatively keeping empty frames.
        let viewport = CGRect(x: 100, y: 100, width: 1000, height: 800)
        #expect(ContentKeywordScanner.intersectsViewport(elementFrame: CGRect(x: 200, y: 300, width: 300, height: 40), viewport: viewport) == true)
        #expect(ContentKeywordScanner.intersectsViewport(elementFrame: CGRect(x: 200, y: -5_000, width: 300, height: 40), viewport: viewport) == false)
        #expect(ContentKeywordScanner.intersectsViewport(elementFrame: .zero, viewport: viewport) == true)

        // Web content fingerprint is deterministic and reacts to text or URL changes.
        let fp1 = ContentKeywordScanner.webContentTextFingerprint(url: "https://web.telegram.org/a/", texts: ["hello"])
        let fp2 = ContentKeywordScanner.webContentTextFingerprint(url: "https://web.telegram.org/a/", texts: ["hello"])
        let fp3 = ContentKeywordScanner.webContentTextFingerprint(url: "https://web.telegram.org/a/", texts: ["hello world"])
        #expect(fp1 == fp2)
        #expect(fp1 != fp3)
    }

    @Test("ContentKeywordScanner native deep chat helpers prioritize visible rows, probe chat panes, gate input values, and detect embedded web engines")
    func nativeDeepChatScannerHelpers() throws {
        // 1. selectPreferredNativeChildren priority: visibleRows > visibleChildren > rows > children
        #expect(
            ContentKeywordScanner.selectPreferredNativeChildren(
                visibleRows: ["vr1"],
                visibleChildren: ["vc1"],
                rows: ["r1"],
                children: ["c1"]
            ) == ["vr1"]
        )
        #expect(
            ContentKeywordScanner.selectPreferredNativeChildren(
                visibleRows: [],
                visibleChildren: ["vc1"],
                rows: ["r1"],
                children: ["c1"]
            ) == ["vc1"]
        )
        #expect(
            ContentKeywordScanner.selectPreferredNativeChildren(
                visibleRows: nil,
                visibleChildren: [],
                rows: ["r1"],
                children: ["c1"]
            ) == ["r1"]
        )
        #expect(
            ContentKeywordScanner.selectPreferredNativeChildren(
                visibleRows: nil,
                visibleChildren: nil,
                rows: [],
                children: ["c1"]
            ) == ["c1"]
        )
        #expect(
            ContentKeywordScanner.selectPreferredNativeChildren(
                visibleRows: nil,
                visibleChildren: [],
                rows: nil,
                children: []
            ).isEmpty
        )

        // 2. activeContentPaneProbePoints returns 4 in-bounds points for normal windows and [] for tiny windows
        let tinyPoints = ContentKeywordScanner.activeContentPaneProbePoints(for: CGRect(x: 0, y: 0, width: 280, height: 180))
        #expect(tinyPoints.isEmpty)
        let normalRect = CGRect(x: 100, y: 80, width: 1000, height: 700)
        let normalPoints = ContentKeywordScanner.activeContentPaneProbePoints(for: normalRect)
        #expect(normalPoints.count == 4)
        for pt in normalPoints {
            #expect(normalRect.contains(pt))
        }

        // 3. shouldCollectNodeValue reads static/label nodes even when typed-text scanning is off
        #expect(ContentKeywordScanner.shouldCollectNodeValue(role: "AXStaticText", includeTextInputValues: false) == true)
        #expect(ContentKeywordScanner.shouldCollectNodeValue(role: "AXGroup", includeTextInputValues: false) == true)
        #expect(ContentKeywordScanner.shouldCollectNodeValue(role: nil, includeTextInputValues: false) == true)
        #expect(ContentKeywordScanner.shouldCollectNodeValue(role: "AXTextField", includeTextInputValues: false) == false)
        #expect(ContentKeywordScanner.shouldCollectNodeValue(role: "AXTextArea", includeTextInputValues: false) == false)
        #expect(ContentKeywordScanner.shouldCollectNodeValue(role: "AXComboBox", includeTextInputValues: false) == false)
        #expect(ContentKeywordScanner.shouldCollectNodeValue(role: "AXTextField", includeTextInputValues: true) == true)

        // 4. hasEmbeddedWebEngineFramework detects Electron/CEF/NW.js/Qt bundles cleanly
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-native-scan-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let electronApp = root.appendingPathComponent("MockElectron.app", isDirectory: true)
        let electronFW = electronApp
            .appendingPathComponent("Contents/Frameworks/Electron Framework.framework", isDirectory: true)
        let plainApp = root.appendingPathComponent("MockPlain.app", isDirectory: true)
        let plainFW = plainApp.appendingPathComponent("Contents/Frameworks", isDirectory: true)
        try FileManager.default.createDirectory(at: electronFW, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: plainFW, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        #expect(ContentKeywordScanner.hasEmbeddedWebEngineFramework(bundleURL: electronApp) == true)
        #expect(ContentKeywordScanner.hasEmbeddedWebEngineFramework(bundleURL: plainApp) == false)
        #expect(ContentKeywordScanner.hasEmbeddedWebEngineFramework(bundleURL: nil) == false)
    }

    @Test("Visible-only keyword scanner helpers disable whole-DOM markers on embedded apps and clip/prune hidden nodes")
    func visibleOnlyKeywordScannerHelpers() {
        // Real browsers, live http(s) embedded webviews, and chat/social Electron apps keep whole-document
        // AXTextMarkerRange scanning; local non-HTTP Electron IDEs/tools stay strictly visible-only.
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(isRealBrowserWebContent: true, isEmbeddedWebApp: false) == true)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(isRealBrowserWebContent: true, isEmbeddedWebApp: true) == true)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(
            isRealBrowserWebContent: false,
            isEmbeddedWebApp: true,
            webAreaURL: "https://example.com",
            bundleIdentifier: "com.google.antigravity",
            processName: "Antigravity"
        ) == true)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(
            isRealBrowserWebContent: false,
            isEmbeddedWebApp: false,
            webAreaURL: "http://example.org/page"
        ) == true)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(
            isRealBrowserWebContent: false,
            isEmbeddedWebApp: true,
            webAreaURL: nil,
            bundleIdentifier: "com.hnc.Discord",
            processName: "Discord"
        ) == true)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(
            isRealBrowserWebContent: false,
            isEmbeddedWebApp: true,
            webAreaURL: nil,
            bundleIdentifier: "com.tinyspeck.slackmacgap",
            processName: "Slack"
        ) == true)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(
            isRealBrowserWebContent: false,
            isEmbeddedWebApp: true,
            webAreaURL: nil,
            bundleIdentifier: "net.whatsapp.WhatsApp",
            processName: "WhatsApp"
        ) == true)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(
            isRealBrowserWebContent: false,
            isEmbeddedWebApp: true,
            webAreaURL: nil,
            bundleIdentifier: "com.google.antigravity",
            processName: "Antigravity"
        ) == false)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(
            isRealBrowserWebContent: false,
            isEmbeddedWebApp: true,
            webAreaURL: "vscode-file://vscode-app/index.html",
            bundleIdentifier: "com.google.antigravity",
            processName: "Antigravity"
        ) == false)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(
            isRealBrowserWebContent: false,
            isEmbeddedWebApp: true,
            webAreaURL: nil,
            bundleIdentifier: "com.microsoft.VSCode",
            processName: "Visual Studio Code"
        ) == false)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(
            isRealBrowserWebContent: false,
            isEmbeddedWebApp: true,
            webAreaURL: nil,
            bundleIdentifier: "md.obsidian",
            processName: "Obsidian"
        ) == false)
        #expect(ContentKeywordScanner.shouldUseWholeDocumentTextMarker(isRealBrowserWebContent: false, isEmbeddedWebApp: false) == false)

        // Zero-size text extraction guard skips collapsed/0px nodes while allowing unknown (nil) sizes.
        #expect(ContentKeywordScanner.shouldSkipZeroSizeTextExtraction(size: .zero) == true)
        #expect(ContentKeywordScanner.shouldSkipZeroSizeTextExtraction(size: CGSize(width: 120, height: 0.5)) == true)
        #expect(ContentKeywordScanner.shouldSkipZeroSizeTextExtraction(size: CGSize(width: 0, height: 40)) == true)
        #expect(ContentKeywordScanner.shouldSkipZeroSizeTextExtraction(size: CGSize(width: 120, height: 24)) == false)
        #expect(ContentKeywordScanner.shouldSkipZeroSizeTextExtraction(size: nil) == false)

        // Zero-size subtree pruning drops collapsed leaves & strict-mode containers, keeps AXGroup wrappers.
        #expect(ContentKeywordScanner.shouldPruneZeroSizeSubtree(role: "AXStaticText", size: .zero, strictVisibleOnly: false) == true)
        #expect(ContentKeywordScanner.shouldPruneZeroSizeSubtree(role: "AXTextArea", size: CGSize(width: 100, height: 0), strictVisibleOnly: false) == true)
        #expect(ContentKeywordScanner.shouldPruneZeroSizeSubtree(role: "AXScrollArea", size: .zero, strictVisibleOnly: true) == true)
        #expect(ContentKeywordScanner.shouldPruneZeroSizeSubtree(role: "AXWebArea", size: .zero, strictVisibleOnly: true) == true)
        #expect(ContentKeywordScanner.shouldPruneZeroSizeSubtree(role: "AXScrollArea", size: .zero, strictVisibleOnly: false) == false)
        #expect(ContentKeywordScanner.shouldPruneZeroSizeSubtree(role: "AXGroup", size: .zero, strictVisibleOnly: true) == false)
        #expect(ContentKeywordScanner.shouldPruneZeroSizeSubtree(role: "AXScrollArea", size: CGSize(width: 400, height: 300), strictVisibleOnly: true) == false)

        // Scroll/split container viewport clipping intersects parent viewport and yields .null when outside.
        let parent = CGRect(x: 0, y: 0, width: 1000, height: 700)
        let insideScroll = CGRect(x: 200, y: 100, width: 900, height: 500)
        let clipped = ContentKeywordScanner.clippedViewport(
            parentViewport: parent,
            containerRole: "AXScrollArea",
            containerFrame: insideScroll
        )
        #expect(clipped == CGRect(x: 200, y: 100, width: 800, height: 500))

        let offscreenScroll = CGRect(x: 1500, y: 100, width: 400, height: 300)
        let offscreenClipped = ContentKeywordScanner.clippedViewport(
            parentViewport: parent,
            containerRole: "AXScrollArea",
            containerFrame: offscreenScroll
        )
        #expect(offscreenClipped.isNull == true)

        let groupClipped = ContentKeywordScanner.clippedViewport(
            parentViewport: parent,
            containerRole: "AXGroup",
            containerFrame: offscreenScroll
        )
        #expect(groupClipped == parent)
    }

    @Test("SidebarTab grouping, display titles, PolicyActionDTO Phase 1 bundle/QUIC round-trip, and ViewModel DNS cooldown filtering")
    @MainActor
    func phase1SidebarGroupingAndViewModelDNSCooldowns() async throws {
        // 1. Primary (8) + Advanced (1) partition active sidebar cleanly; .auditLog & .systemProfiles stay routable
        #expect(SidebarTab.primaryTabs.count == 8)
        #expect(SidebarTab.primaryTabs.contains(.elementPicker))
        #expect(!SidebarTab.primaryTabs.contains(.auditLog))
        #expect(SidebarTab.allCases.contains(.auditLog))
        #expect(SidebarTab.advancedTabs == [.protector])
        #expect(!SidebarTab.advancedTabs.contains(.systemProfiles))
        #expect(SidebarTab.allCases.contains(.systemProfiles))
        #expect(Set(SidebarTab.primaryTabs).isDisjoint(with: Set(SidebarTab.advancedTabs)))
        #expect(SidebarTab.cooldownShield.displayTitle == "Protection & Cooldown")
        #expect(SidebarTab.webFilter.displayTitle == "Web & Keywords")
        #expect(SidebarTab.elementPicker.displayTitle == "Settings Locks")
        #expect(SidebarTab.elementPicker.isAdvancedTool == false)
        #expect(SidebarTab.systemProfiles.isAdvancedTool == false)
        #expect(SidebarTab.protector.isAdvancedTool == true)
        #expect(SidebarTab.dnsPresets.isAdvancedTool == false)

        // 2. PolicyActionDTO round-trip for Phase 1 + UX refinement actions
        let actions: [PolicyAction] = [
            .setDNSProtectionBundle(true),
            .setDNSProtectionBundle(false),
            .setAllowQUICCompatibilityOptOut(true),
            .setAllowQUICCompatibilityOptOut(false),
            .setUnifiedCooldownDelay(1_800),
            .setLockBrowserProxyDirect(true),
            .setLockBrowserProxyDirect(false),
        ]
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        for original in actions {
            let dto = PolicyActionDTO(original)
            let data = try encoder.encode(dto)
            let decoded = try decoder.decode(PolicyActionDTO.self, from: data)
            #expect(PolicyActionDTO(decoded.policyAction) == dto)
        }

        // 3. ViewModel filters pendingDNSChanges cleanly via daemon IPC
        let shortID = String(UUID().uuidString.prefix(8))
        let tempRoot = URL(fileURLWithPath: "/tmp/cg-p1-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let socketPath = tempRoot.appendingPathComponent("cg.sock").path
        let stateDir = tempRoot.appendingPathComponent("state", isDirectory: true).path
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: tempRoot),
            runner: HermeticCommandRunner(),
            captivePortalChecker: HermeticPortalChecker(),
            profileInspector: HermeticProfileInspector(),
            processController: HermeticProcessController()
        )
        let stateActor = try DaemonStateActor(
            stateDirectoryPath: stateDir,
            coordinator: coordinator,
            profileInspector: HermeticProfileInspector(),
            enableFileTamperWatcher: false,
            installedAppScanner: { ["com.example.Existing"] }
        )
        let server = UnixSocketServer(socketPath: socketPath, stateActor: stateActor)
        try server.start()
        defer { server.stop() }

        let viewModel = CoreGuardViewModel(client: DaemonClient(socketPath: socketPath), startBackgroundSync: false)
        await viewModel.refresh()
        #expect(viewModel.pendingDNSChanges.isEmpty)
        #expect(viewModel.activeAdvancedToolsCount == 0)

        await viewModel.submit(.setDNSProtectionBundle(true))
        #expect(viewModel.configuration.dns.isFullAntiBypassActive == true)
        #expect(viewModel.pendingDNSChanges.isEmpty)

        // Submit non-DNS loosening + DNS bundle loosening; pendingDNSChanges must surface only the DNS item
        await viewModel.submit(.setSafeSearchEnforced(true))
        await viewModel.submit(.setSafeSearchEnforced(false))
        await viewModel.submit(.setDNSProtectionBundle(false))
        #expect(viewModel.pendingChanges.count == 2)
        #expect(viewModel.pendingDNSChanges.count == 1)
        #expect(viewModel.pendingDNSChanges.first?.mutation.summary == "Disable DNS Filtering & Firewall")
    }

    @Test("Phase 2 PolicyActionDTO round-trip and ViewModel pendingBrowserChanges vs pendingWebFilterChanges isolation")
    @MainActor
    func phase2BrowserAndWebFilterCooldownFiltering() async throws {
        let actions: [PolicyAction] = [
            .setBrowserProtectionLevel(.off),
            .setBrowserProtectionLevel(.standard),
            .setBrowserProtectionLevel(.strict),
            .setBlockUnmanagedBrowsersBundle(true),
            .setBlockUnmanagedBrowsersBundle(false),
        ]
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        for original in actions {
            let dto = PolicyActionDTO(original)
            let data = try encoder.encode(dto)
            let decoded = try decoder.decode(PolicyActionDTO.self, from: data)
            #expect(PolicyActionDTO(decoded.policyAction) == dto)
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let tempRoot = URL(fileURLWithPath: "/tmp/cg-p2-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let socketPath = tempRoot.appendingPathComponent("cg.sock").path
        let stateDir = tempRoot.appendingPathComponent("state", isDirectory: true).path
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: tempRoot),
            runner: HermeticCommandRunner(),
            captivePortalChecker: HermeticPortalChecker(),
            profileInspector: HermeticProfileInspector(),
            processController: HermeticProcessController()
        )
        let stateActor = try DaemonStateActor(
            stateDirectoryPath: stateDir,
            coordinator: coordinator,
            profileInspector: HermeticProfileInspector(),
            enableFileTamperWatcher: false,
            installedAppScanner: { ["com.example.Existing"] }
        )
        let server = UnixSocketServer(socketPath: socketPath, stateActor: stateActor)
        try server.start()
        defer { server.stop() }

        let viewModel = CoreGuardViewModel(client: DaemonClient(socketPath: socketPath), startBackgroundSync: false)
        await viewModel.refresh()

        await viewModel.submit(.setBrowserProtectionLevel(.standard))
        await viewModel.submit(.setSafeSearchEnforced(true))
        #expect(viewModel.pendingBrowserChanges.isEmpty)
        #expect(viewModel.pendingWebFilterChanges.isEmpty)

        await viewModel.submit(.setBrowserProtectionLevel(.off))
        await viewModel.submit(.setSafeSearchEnforced(false))
        #expect(viewModel.pendingBrowserChanges.count == 1)
        #expect(viewModel.pendingWebFilterChanges.count == 1)
        #expect(viewModel.pendingDNSChanges.isEmpty)
        #expect(viewModel.pendingBrowserChanges.first?.mutation.summary == "Turn Off Browser Hardening Protections")
        #expect(viewModel.pendingWebFilterChanges.first?.mutation.summary == "Disable SafeSearch")
    }

    @Test("Phase 3 PolicyActionDTO round-trip for TamperProtectionTier and ViewModel IPC escalation/step-down")
    @MainActor
    func phase3TamperProtectionTierIPCRoundTrip() async throws {
        let actions: [PolicyAction] = [
            .setTamperProtectionTier(.off),
            .setTamperProtectionTier(.standard),
            .setTamperProtectionTier(.strict),
        ]
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        for original in actions {
            let dto = PolicyActionDTO(original)
            let data = try encoder.encode(dto)
            let decoded = try decoder.decode(PolicyActionDTO.self, from: data)
            #expect(PolicyActionDTO(decoded.policyAction) == dto)
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let tempRoot = URL(fileURLWithPath: "/tmp/cg-p3-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let socketPath = tempRoot.appendingPathComponent("cg.sock").path
        let stateDir = tempRoot.appendingPathComponent("state", isDirectory: true).path
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: tempRoot),
            runner: HermeticCommandRunner(),
            captivePortalChecker: HermeticPortalChecker(),
            profileInspector: HermeticProfileInspector(),
            processController: HermeticProcessController()
        )
        let stateActor = try DaemonStateActor(
            stateDirectoryPath: stateDir,
            coordinator: coordinator,
            profileInspector: HermeticProfileInspector(),
            enableFileTamperWatcher: false,
            installedAppScanner: { ["com.example.Existing"] }
        )
        let server = UnixSocketServer(socketPath: socketPath, stateActor: stateActor)
        try server.start()
        defer { server.stop() }

        let viewModel = CoreGuardViewModel(client: DaemonClient(socketPath: socketPath), startBackgroundSync: false)
        await viewModel.refresh()

        await viewModel.submit(.setTamperProtectionTier(.strict))
        #expect(viewModel.configuration.shields.effectiveTamperProtectionTier == .strict)
        #expect(viewModel.pendingChanges.isEmpty)

        await viewModel.submit(.setTamperProtectionTier(.standard))
        #expect(viewModel.pendingChanges.count == 1)
        #expect(viewModel.pendingChanges.first?.tier == .critical)
        #expect(viewModel.pendingChanges.first?.mutation.summary == "Lower Tamper Protection Tier to Standard")
    }

    @Test("DaemonStateActor writes state.json.bak, recovers from corrupt state.json, and fails closed when both are corrupt")
    func stateBackupRecoveryAndFailClosed() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("coreguard-bak-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let stateURL = tempRoot.appendingPathComponent("state.json")
        let backupURL = tempRoot.appendingPathComponent("state.json.bak")
        let flags = DarwinFileFlagController(requiresRoot: false)
        defer {
            try? flags.setSystemImmutable(false, at: stateURL)
            try? flags.setSystemImmutable(false, at: backupURL)
            try? FileManager.default.removeItem(at: tempRoot)
        }
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: tempRoot),
            runner: HermeticCommandRunner(),
            captivePortalChecker: HermeticPortalChecker(),
            profileInspector: HermeticProfileInspector(),
            processController: HermeticProcessController()
        )

        let actor1 = try DaemonStateActor(
            stateDirectoryPath: tempRoot.path,
            coordinator: coordinator,
            profileInspector: HermeticProfileInspector(),
            fileFlags: flags,
            enableFileTamperWatcher: false
        )
        _ = await actor1.handle(.submitAction(.setTamperProtectionTier(.strict)))
        #expect(FileManager.default.fileExists(atPath: stateURL.path))
        #expect(FileManager.default.fileExists(atPath: backupURL.path))

        // Corrupt primary state.json and confirm recovery from state.json.bak
        try? flags.setSystemImmutable(false, at: stateURL)
        try Data("{corrupt primary".utf8).write(to: stateURL)
        let recoveredActor = try DaemonStateActor(
            stateDirectoryPath: tempRoot.path,
            coordinator: coordinator,
            profileInspector: HermeticProfileInspector(),
            fileFlags: flags,
            enableFileTamperWatcher: false
        )
        let recoveredSnap = await recoveredActor.handle(.getSnapshot)
        if case let .snapshot(snapshot) = recoveredSnap {
            #expect(snapshot.auditLog.contains { $0.summary.contains("state.json.bak") })
        } else {
            Issue.record("Expected snapshot response after state.json.bak recovery")
        }

        // Corrupt both state.json and state.json.bak and confirm fail-closed throw
        try? flags.setSystemImmutable(false, at: stateURL)
        try? flags.setSystemImmutable(false, at: backupURL)
        try Data("{corrupt primary".utf8).write(to: stateURL)
        try Data("{corrupt backup".utf8).write(to: backupURL)
        #expect(throws: Error.self) {
            _ = try DaemonStateActor(
                stateDirectoryPath: tempRoot.path,
                coordinator: coordinator,
                profileInspector: HermeticProfileInspector(),
                fileFlags: flags,
                enableFileTamperWatcher: false
            )
        }
    }

    @Test("AuditLogView.formatExportText formats audit entries and blocked events cleanly")
    func auditLogExportFormatting() {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let entries = [
            AuditEntry(timestamp: now, kind: .appliedImmediately, summary: "Blocked 'BadApp' (New-App Guard)"),
        ]
        let blocked = [
            BlockedEventRecord(timestamp: now, kind: .processTerminated, target: "BadApp", reason: "Quarantined"),
        ]
        let auditText = AuditLogView.formatExportText(entries: entries, blockedEvents: blocked, tabIsBlockedEvents: false)
        #expect(auditText.contains("appliedImmediately"))
        #expect(auditText.contains("Blocked 'BadApp' (New-App Guard)"))

        let blockedText = AuditLogView.formatExportText(entries: entries, blockedEvents: blocked, tabIsBlockedEvents: true)
        #expect(blockedText.contains("processTerminated"))
        #expect(blockedText.contains("BadApp — Quarantined"))

        #expect(AuditLogView.formatExportText(entries: [], blockedEvents: [], tabIsBlockedEvents: false) == "No matching audit entries.")
        #expect(AuditLogView.formatExportText(entries: [], blockedEvents: [], tabIsBlockedEvents: true) == "No matching blocked events.")
    }

    @Test("DashboardView.buildRecentActivityFeed merges chronologically, deduplicates mirrored block audit entries, and caps at limit")
    func dashboardRecentActivityFeedMergingAndDeduplication() {
        let base = Date(timeIntervalSince1970: 1_750_000_000)

        let block1 = BlockedEventRecord(
            timestamp: base.addingTimeInterval(50),
            kind: .processTerminated,
            target: "BadApp",
            reason: "New-App Guard"
        )
        let block1BurstDuplicate = BlockedEventRecord(
            timestamp: base.addingTimeInterval(45),
            kind: .processTerminated,
            target: "BadApp",
            reason: "New-App Guard"
        )
        let block2 = BlockedEventRecord(
            timestamp: base.addingTimeInterval(30),
            kind: .keywordMatch,
            target: "badword",
            reason: "Keyword match in Safari"
        )
        let mirroredBlockAudit = AuditEntry(
            timestamp: base.addingTimeInterval(50.5),
            kind: .appliedImmediately,
            summary: "Blocked 'BadApp' (New-App Guard)"
        )
        let mirroredKeywordAudit = AuditEntry(
            timestamp: base.addingTimeInterval(31),
            kind: .appliedImmediately,
            summary: "Closed 'Safari' (PID 42) due to active window content keyword match"
        )
        let policy1 = AuditEntry(
            timestamp: base.addingTimeInterval(60),
            kind: .appliedImmediately,
            summary: "Tighten DNS preset"
        )
        let policy2 = AuditEntry(
            timestamp: base.addingTimeInterval(40),
            kind: .queuedPending,
            tier: .critical,
            summary: "Queued loosening"
        )
        let policy3 = AuditEntry(
            timestamp: base.addingTimeInterval(20),
            kind: .appliedImmediately,
            summary: "Enabled Focus Mode"
        )
        let policy4 = AuditEntry(
            timestamp: base.addingTimeInterval(10),
            kind: .appliedImmediately,
            summary: "Enabled Safari hardening"
        )

        let feed = DashboardView.buildRecentActivityFeed(
            blockedEvents: [block1, block1BurstDuplicate, block2],
            auditLog: [mirroredBlockAudit, mirroredKeywordAudit, policy1, policy2, policy3, policy4],
            limit: 5
        )

        #expect(feed.count == 5)
        #expect(feed.map(\.id) == [
            "audit:\(policy1.id.uuidString)",
            "block:\(block1.id.uuidString)",
            "audit:\(policy2.id.uuidString)",
            "block:\(block2.id.uuidString)",
            "audit:\(policy3.id.uuidString)",
        ])
        #expect(!feed.contains { $0.id == "block:\(block1BurstDuplicate.id.uuidString)" })
        #expect(!feed.contains { $0.id == "audit:\(mirroredBlockAudit.id.uuidString)" })
        #expect(!feed.contains { $0.id == "audit:\(mirroredKeywordAudit.id.uuidString)" })
        #expect(!feed.contains { $0.id == "audit:\(policy4.id.uuidString)" })
    }

    @Test("Reconnect guard tracks initial daemon snapshot and blocks production iCloud auto-backup in localSandbox")
    @MainActor
    func reconnectSnapshotFlagAndICloudSandboxGuard() async {
        let client = DaemonClient(socketPath: "/tmp/nonexistent-coreguard-\(UUID().uuidString).sock")
        let vm = CoreGuardViewModel(client: client, startBackgroundSync: false)
        #expect(vm.hasLoadedDaemonSnapshot == false)

        // Production iCloud auto-backup (override == nil) must NOT write when disconnected / localSandbox
        vm.enableLocalSandbox()
        vm.iCloudBackupDirectoryOverride = nil
        vm.autoSyncICloudBackupEnabled = true
        await vm.submit(.addBlockedDomains(["sandbox-only.example"]))
        #expect(vm.lastICloudAutoBackupAt == nil)
        #expect(vm.isAwaitingInitialDaemonSnapshot == false)
    }

    @Test("ContentKeywordScanner skips recent-search dropdowns and recognizes empty search inputs")
    func recentSearchLockoutHelpers() {
        #expect(ContentKeywordScanner.isSearchSuggestionOrRecentSearchContainer(
            role: "AXList",
            subrole: "AXListBox",
            title: nil,
            description: nil
        ) == true)
        #expect(ContentKeywordScanner.isSearchSuggestionOrRecentSearchContainer(
            role: "AXGroup",
            subrole: nil,
            title: "Recent searches",
            description: nil
        ) == true)
        #expect(ContentKeywordScanner.isSearchSuggestionOrRecentSearchContainer(
            role: "AXList",
            subrole: nil,
            title: nil,
            description: "Search suggestions"
        ) == true)
        #expect(ContentKeywordScanner.isSearchSuggestionOrRecentSearchContainer(
            role: "AXGroup",
            subrole: nil,
            title: "Main feed",
            description: "Posts"
        ) == false)

        #expect(ContentKeywordScanner.isEmptySearchInputElement(
            role: "AXSearchField",
            subrole: nil,
            value: "",
            title: nil,
            description: nil
        ) == true)
        #expect(ContentKeywordScanner.isEmptySearchInputElement(
            role: "AXTextField",
            subrole: nil,
            value: "   ",
            title: "Search Reddit",
            description: nil
        ) == true)
        #expect(ContentKeywordScanner.isEmptySearchInputElement(
            role: "AXSearchField",
            subrole: nil,
            value: "nsfw",
            title: "Search Reddit",
            description: nil
        ) == false)
        #expect(ContentKeywordScanner.isEmptySearchInputElement(
            role: "AXTextField",
            subrole: nil,
            value: "",
            title: "Comment",
            description: "Add a comment"
        ) == false)
    }

    @Test("ContentKeywordScanner scans public HTTP(S) webviews inside dev IDEs while exempting editors and localhost")
    func devIDEEmbeddedBrowserScanRules() {
        #expect(ContentKeywordScanner.shouldScanEmbeddedBrowserWebArea(
            bundleIdentifier: "com.google.antigravity",
            webAreaURL: "https://www.google.com/search?q=lana+rhodes"
        ) == true)
        #expect(ContentKeywordScanner.shouldScanEmbeddedBrowserWebArea(
            bundleIdentifier: "com.microsoft.vscode",
            webAreaURL: "https://example.com"
        ) == true)
        #expect(ContentKeywordScanner.shouldScanEmbeddedBrowserWebArea(
            bundleIdentifier: "com.todesktop.230313mzl4w4u92",
            webAreaURL: "http://reddit.com"
        ) == true)

        #expect(ContentKeywordScanner.shouldScanEmbeddedBrowserWebArea(
            bundleIdentifier: "com.google.antigravity",
            webAreaURL: "http://localhost:3000/app"
        ) == false)
        #expect(ContentKeywordScanner.shouldScanEmbeddedBrowserWebArea(
            bundleIdentifier: "com.google.antigravity",
            webAreaURL: "http://127.0.0.1:8080/"
        ) == false)
        #expect(ContentKeywordScanner.shouldScanEmbeddedBrowserWebArea(
            bundleIdentifier: "com.google.antigravity",
            webAreaURL: "file:///Users/test/index.html"
        ) == false)
        #expect(ContentKeywordScanner.shouldScanEmbeddedBrowserWebArea(
            bundleIdentifier: "com.microsoft.vscode",
            webAreaURL: "vscode-webview://panel"
        ) == false)
        #expect(ContentKeywordScanner.shouldScanEmbeddedBrowserWebArea(
            bundleIdentifier: "com.google.antigravity",
            webAreaURL: nil
        ) == false)
        #expect(ContentKeywordScanner.shouldScanEmbeddedBrowserWebArea(
            bundleIdentifier: "com.apple.terminal",
            webAreaURL: "https://www.google.com"
        ) == false)
    }
}

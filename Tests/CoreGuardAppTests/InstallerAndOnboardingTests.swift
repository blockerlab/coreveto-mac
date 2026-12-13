import CorePolicy
import Foundation
import os
import Testing
@testable import CoreGuardApp
@testable import coreguardd

private struct OnboardingTestCommandRunner: CommandExecuting {
    func run(executable: String, arguments: [String]) throws -> CommandResult {
        CommandResult(exitCode: 0)
    }
}

private struct OnboardingTestPortalChecker: CaptivePortalChecking {
    func checkStatus() async -> CaptivePortalStatus { .clear }
}

private struct OnboardingTestProcessController: ProcessControlling {
    func listRunningProcesses() -> [RunningProcessInfo] { [] }
    func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool { true }
}

private struct OnboardingTestProfileInspector: InstalledProfileChecking {
    func installedProfileIdentifiers() -> Set<String> { [] }
}

final class MockPrivilegedInstaller: PrivilegedInstalling, Sendable {
    private let installed = OSAllocatedUnfairLock(initialState: false)
    private let calls = OSAllocatedUnfairLock(initialState: [URL]())
    private let shouldCancel: Bool
    private let daemonURL: URL
    private let onInstall: (@Sendable () async throws -> Void)?

    init(
        initiallyInstalled: Bool = false,
        shouldCancel: Bool = false,
        daemonURL: URL = URL(fileURLWithPath: "/Applications/CoreGuardApp.app/Contents/Helpers/coreguardd"),
        onInstall: (@Sendable () async throws -> Void)? = nil
    ) {
        self.installed.withLock { $0 = initiallyInstalled }
        self.shouldCancel = shouldCancel
        self.daemonURL = daemonURL
        self.onInstall = onInstall
    }

    var installCalls: [URL] {
        calls.withLock { $0 }
    }

    func locateBundledDaemon() -> URL? {
        daemonURL
    }

    func isOSProtectionInstalled() -> Bool {
        installed.withLock { $0 }
    }

    func runPrivilegedInstall(daemonExecutableURL: URL) async throws {
        calls.withLock { $0.append(daemonExecutableURL) }
        if shouldCancel {
            throw InstallerError.authenticationCancelled
        }
        if let onInstall {
            try await onInstall()
        }
        installed.withLock { $0 = true }
    }
}

@Suite("Bundled Daemon Lookup, Onboarding Install & In-App Uninstall")
struct InstallerAndOnboardingTests {
    @Test("Locates bundled coreguardd inside Contents/Helpers and quotes AppleScript paths safely")
    func locatesBundledDaemonAndQuotesPaths() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-bundle-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let appBundle = root.appendingPathComponent("CoreGuard App's.app", isDirectory: true)
        let helpersDir = appBundle.appendingPathComponent("Contents/Helpers", isDirectory: true)
        try FileManager.default.createDirectory(at: helpersDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let daemonURL = helpersDir.appendingPathComponent("coreguardd")
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: daemonURL)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: daemonURL.path)

        let found = AppleScriptPrivilegeInstaller.locateDaemon(bundleURL: appBundle, executableURL: nil)
        #expect(found?.path == daemonURL.path)

        let script = AppleScriptPrivilegeInstaller.buildInstallAppleScript(daemonPath: daemonURL.path)
        #expect(script.contains("with administrator privileges"))
        #expect(script.contains("--install --source"))
    }

    @Test("Onboarding Enable OS Protection installs daemon, configures passcode before shields, and supports in-app Uninstall")
    @MainActor
    func onboardingAndInAppUninstallFlow() async throws {
        let shortID = String(UUID().uuidString.prefix(8))
        let tempRoot = URL(fileURLWithPath: "/tmp/cg-onb-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let socketPath = tempRoot.appendingPathComponent("cg.sock").path
        let stateDir = tempRoot.appendingPathComponent("state", isDirectory: true).path

        let uninstallFlag = OSAllocatedUnfairLock(initialState: false)
        let profileInspector = OnboardingTestProfileInspector()
        let stateActor = try DaemonStateActor(
            stateDirectoryPath: stateDir,
            coordinator: EnforcementCoordinator(
                environment: .testing(rootURL: tempRoot),
                runner: OnboardingTestCommandRunner(),
                captivePortalChecker: OnboardingTestPortalChecker(),
                profileInspector: profileInspector,
                processController: OnboardingTestProcessController()
            ),
            profileInspector: profileInspector,
            enableFileTamperWatcher: false,
            uninstallHandler: {
                uninstallFlag.withLock { $0 = true }
            }
        )
        let server = UnixSocketServer(socketPath: socketPath, stateActor: stateActor)

        let mockInstaller = MockPrivilegedInstaller(initiallyInstalled: false) {
            try server.start()
        }
        defer { server.stop() }

        let viewModel = CoreGuardViewModel(
            client: DaemonClient(socketPath: socketPath),
            installer: mockInstaller,
            startBackgroundSync: false
        )

        #expect(viewModel.shouldShowOnboarding == true)

        await viewModel.enableOSProtection(
            standardDelay: 600,
            criticalMinimumDelay: 14_400,
            passcode: "onboarding-secret",
            applyHardening: true
        )

        #expect(mockInstaller.installCalls.count == 1)
        #expect(viewModel.isConnectedToDaemon == true)
        #expect(viewModel.isOSProtectionInstalled == true)
        #expect(viewModel.shouldShowOnboarding == false)
        #expect(viewModel.hasPasscodeConfigured == true)
        #expect(viewModel.cooldown.standardDelay == 600)
        #expect(viewModel.cooldown.criticalMinimumDelay == 14_400)
        #expect(viewModel.activeShieldCount == viewModel.totalShieldCount)

        // In-app Request Uninstall -> SHA-256 emergency passcode -> automatic coreguardd self-cleanup
        await viewModel.submit(.requestUninstall)
        let pendingID = try #require(viewModel.pendingChanges.first?.id)

        await viewModel.overridePendingChange(pendingID, passcode: "onboarding-secret")
        try await Task.sleep(for: .milliseconds(250))

        #expect(uninstallFlag.withLock { $0 } == true)
        #expect(viewModel.isOSProtectionInstalled == false)
        #expect(viewModel.isConnectedToDaemon == false)
        #expect(viewModel.shouldShowOnboarding == true)
    }

    @Test("Cancelled Touch ID / Admin authentication preserves onboarding and shows clear message")
    @MainActor
    func handlesCancelledAuthentication() async {
        let viewModel = CoreGuardViewModel(
            client: DaemonClient(socketPath: "/tmp/nonexistent-onb.sock"),
            installer: MockPrivilegedInstaller(initiallyInstalled: false, shouldCancel: true),
            startBackgroundSync: false
        )

        await viewModel.enableOSProtection(
            standardDelay: 900,
            criticalMinimumDelay: 14_400,
            passcode: nil,
            applyHardening: true
        )

        #expect(viewModel.shouldShowOnboarding == true)
        #expect(viewModel.isOSProtectionInstalled == false)
        #expect(viewModel.errorBannerMessage == InstallerError.authenticationCancelled.localizedDescription)
    }

    @Test("Onboarding permissions step opens privacy panes cleanly and exits via finishOnboardingPermissionsStep")
    @MainActor
    func onboardingPermissionsStepAndURLOpeners() {
        var openedURLs: [String] = []
        var accessibilityPromptCount = 0
        let viewModel = CoreGuardViewModel(
            client: DaemonClient(socketPath: "/tmp/nonexistent-perm.sock"),
            installer: MockPrivilegedInstaller(initiallyInstalled: true),
            startBackgroundSync: false,
            urlOpener: { url in
                openedURLs.append(url.absoluteString)
                return true
            },
            accessibilityPromptRequester: {
                accessibilityPromptCount += 1
            }
        )

        viewModel.isCompletingOnboardingPermissions = true
        #expect(viewModel.shouldShowOnboarding == true)

        viewModel.openFullDiskAccessSettings()
        viewModel.openAppManagementSettings()
        viewModel.openAccessibilitySettings()
        #expect(accessibilityPromptCount == 1)
        #expect(openedURLs.contains("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"))
        #expect(openedURLs.contains("x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles"))
        #expect(openedURLs.contains("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"))

        viewModel.finishOnboardingPermissionsStep()
        #expect(viewModel.isCompletingOnboardingPermissions == false)
    }

    @Test("SingleInstanceGuard ignores current/terminated PIDs and prefers /Applications copy")
    func singleInstancePrimarySelection() {
        let currentPID: pid_t = 9001

        let onlySelfOrTerminated = [
            SingleInstanceGuard.RunningAppDescriptor(
                pid: currentPID,
                bundlePath: "/Users/example/dist/CoreGuardApp.app",
                isTerminated: false
            ),
            SingleInstanceGuard.RunningAppDescriptor(
                pid: 8000,
                bundlePath: "/Applications/CoreGuardApp.app",
                isTerminated: true
            ),
        ]
        #expect(
            SingleInstanceGuard.selectPrimaryInstance(from: onlySelfOrTerminated, currentPID: currentPID) == nil
        )

        let devOnly = [
            SingleInstanceGuard.RunningAppDescriptor(
                pid: 4100,
                bundlePath: "/Users/example/dist/CoreGuardApp.app",
                isTerminated: false
            ),
            SingleInstanceGuard.RunningAppDescriptor(
                pid: currentPID,
                bundlePath: "/Applications/CoreGuardApp.app",
                isTerminated: false
            ),
        ]
        #expect(
            SingleInstanceGuard.selectPrimaryInstance(from: devOnly, currentPID: currentPID)?.pid == 4100
        )

        let devAndInstalled = [
            SingleInstanceGuard.RunningAppDescriptor(
                pid: 4100,
                bundlePath: "/Users/example/dist/CoreGuardApp.app",
                isTerminated: false
            ),
            SingleInstanceGuard.RunningAppDescriptor(
                pid: 3300,
                bundlePath: "/Applications/CoreGuardApp.app",
                isTerminated: false
            ),
            SingleInstanceGuard.RunningAppDescriptor(
                pid: currentPID,
                bundlePath: "/Users/example/Other/CoreGuardApp.app",
                isTerminated: false
            ),
        ]
        let selected = SingleInstanceGuard.selectPrimaryInstance(from: devAndInstalled, currentPID: currentPID)
        #expect(selected?.pid == 3300)
        #expect(selected?.bundlePath == "/Applications/CoreGuardApp.app")
    }
}

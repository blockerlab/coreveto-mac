import AppKit
import CorePolicy
import Security
import SwiftUI
import UserNotifications

enum SingleInstanceGuard {
    static let activateMainWindowNotification = Notification.Name("com.blockerlab.coreguard.app.activateMainWindow")
    static let replaceStaleInstanceNotification = Notification.Name("com.blockerlab.coreguard.app.replaceStaleInstance")
    static let openDeepLinkURLNotification = Notification.Name("com.blockerlab.coreguard.openDeepLinkURL")

    struct RunningAppDescriptor: Equatable, Sendable {
        let pid: pid_t
        let bundlePath: String?
        let isTerminated: Bool
    }

    static func shouldReplaceExistingInstance(
        existingCodeInvalidOnDisk: Bool,
        newExecutableMTime: Date?,
        existingLaunchDate: Date?
    ) -> Bool {
        if existingCodeInvalidOnDisk {
            return true
        }
        if let mtime = newExecutableMTime, let launched = existingLaunchDate, mtime > launched {
            return true
        }
        return false
    }

    private static func isRunningProcessCodeStale(pid: pid_t) -> Bool {
        var guest: SecCode?
        let attrs: [CFString: Any] = [kSecGuestAttributePid: pid]
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &guest) == errSecSuccess,
              let guest
        else {
            return false
        }
        let status = SecCodeCheckValidity(guest, [], nil)
        return status == errSecCSStaticCodeChanged
    }

    static func selectPrimaryInstance(
        from candidates: [RunningAppDescriptor],
        currentPID: pid_t,
        ignoringPIDs: Set<pid_t> = []
    ) -> RunningAppDescriptor? {
        let activeOthers = candidates.filter { !$0.isTerminated && $0.pid != currentPID && !ignoringPIDs.contains($0.pid) }
        if let installed = activeOthers.first(where: { $0.bundlePath?.hasPrefix("/Applications/") == true }) {
            return installed
        }
        return activeOthers.first
    }

    static func relaunchParentPID(arguments: [String] = CommandLine.arguments) -> pid_t? {
        guard let idx = arguments.firstIndex(of: "--relaunch-from-pid"),
              idx + 1 < arguments.count,
              let parsed = pid_t(arguments[idx + 1]),
              parsed > 1
        else {
            return nil
        }
        return parsed
    }

    @MainActor
    static func handoffAndShouldTerminate(
        isBackgroundAgent: Bool,
        bundleIdentifier: String? = Bundle.main.bundleIdentifier,
        currentPID: pid_t = ProcessInfo.processInfo.processIdentifier,
        arguments: [String] = CommandLine.arguments
    ) -> Bool {
        var ignoredPIDs: Set<pid_t> = []
        if let dyingPID = relaunchParentPID(arguments: arguments), dyingPID != currentPID {
            ignoredPIDs.insert(dyingPID)
            for _ in 0..<100 where Darwin.kill(dyingPID, 0) == 0 {
                Thread.sleep(forTimeInterval: 0.05)
            }
        }
        guard let bundleIdentifier, !bundleIdentifier.isEmpty else {
            return false
        }
        let runningApps = NSRunningApplication.runningApplications(withBundleIdentifier: bundleIdentifier)
        let descriptors = runningApps.map { app in
            RunningAppDescriptor(
                pid: app.processIdentifier,
                bundlePath: app.bundleURL?.path,
                isTerminated: app.isTerminated
            )
        }
        guard let primary = selectPrimaryInstance(from: descriptors, currentPID: currentPID, ignoringPIDs: ignoredPIDs),
              let primaryApp = runningApps.first(where: { $0.processIdentifier == primary.pid })
        else {
            return false
        }

        if !isBackgroundAgent {
            let newExecMTime: Date? = Bundle.main.executableURL.flatMap { url in
                (try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate]) as? Date
            }
            let stale = shouldReplaceExistingInstance(
                existingCodeInvalidOnDisk: isRunningProcessCodeStale(pid: primaryApp.processIdentifier),
                newExecutableMTime: newExecMTime,
                existingLaunchDate: primaryApp.launchDate
            )
            if stale {
                DistributedNotificationCenter.default().postNotificationName(
                    replaceStaleInstanceNotification,
                    object: nil,
                    userInfo: ["newPID": currentPID],
                    deliverImmediately: true
                )
                for _ in 0..<30 where Darwin.kill(primaryApp.processIdentifier, 0) == 0 {
                    Thread.sleep(forTimeInterval: 0.05)
                }
                if Darwin.kill(primaryApp.processIdentifier, 0) == 0 {
                    _ = primaryApp.forceTerminate()
                }
                return false
            }

            DistributedNotificationCenter.default().postNotificationName(
                activateMainWindowNotification,
                object: nil,
                userInfo: nil,
                deliverImmediately: true
            )
            _ = primaryApp.activate(options: [.activateAllWindows])
        }
        return true
    }
}

enum QuitProtectionPolicy {
    static func shouldBlockUserQuit(
        hasActiveRestrictions: Bool,
        isConnectedToDaemon: Bool,
        isUninstallAuthorized: Bool,
        isExecutingUninstall: Bool,
        isRelaunchingUpdatedApp: Bool,
        isSystemShuttingDown: Bool = false
    ) -> Bool {
        if isSystemShuttingDown || isRelaunchingUpdatedApp || isExecutingUninstall || isUninstallAuthorized {
            return false
        }
        return isConnectedToDaemon && hasActiveRestrictions
    }
}

@MainActor
final class CoreGuardAppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    var openMainWindowHandler: (() -> Void)?
    var selectTabFromNotificationHandler: ((String) -> Void)?
    var shouldBlockUserQuitHandler: (() -> Bool)?
    var openURLHandler: ((URL) -> Void)? {
        didSet {
            guard let handler = openURLHandler, !pendingLaunchURLs.isEmpty else { return }
            let queued = pendingLaunchURLs
            pendingLaunchURLs.removeAll()
            for url in queued {
                showMainWindow()
                handler(url)
            }
        }
    }
    private var pendingLaunchURLs: [URL] = []
    private var openURLObserver: NSObjectProtocol?
    let launchedAsBackgroundAgent = CommandLine.arguments.contains("--background-agent")
    var didSuppressInitialBackgroundWindow = false
    private var isSystemShuttingDown = false
    private var activationObserver: NSObjectProtocol?
    private var replaceStaleObserver: NSObjectProtocol?
    private var powerOffObserver: NSObjectProtocol?
    private var windowCloseObserver: NSObjectProtocol?
    private var backgroundProtectionActivity: NSObjectProtocol?

    func showMainWindow() {
        didSuppressInitialBackgroundWindow = true
        NSApplication.shared.setActivationPolicy(.regular)
        NSApplication.shared.activate(ignoringOtherApps: true)
        if let openMainWindowHandler {
            openMainWindowHandler()
        } else {
            NSApplication.shared.windows.first(where: { $0.title == "CoreVeto" || $0.title == "CoreGuard" || $0.identifier?.rawValue == "main" })?.makeKeyAndOrderFront(nil)
        }
    }

    func hideToMenuBar() {
        for window in NSApplication.shared.windows where window.canBecomeMain {
            window.close()
        }
        NSApplication.shared.setActivationPolicy(.accessory)
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls {
            dispatchIncomingURL(url)
        }
    }

    private func dispatchIncomingURL(_ url: URL) {
        if let openURLHandler {
            showMainWindow()
            openURLHandler(url)
        } else {
            pendingLaunchURLs.append(url)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        if Bundle.main.bundleURL.pathExtension == "app",
           Bundle.main.bundleIdentifier != nil
        {
            UNUserNotificationCenter.current().delegate = self
        }
        ProcessInfo.processInfo.disableAutomaticTermination("CoreGuard continuous background protection")
        ProcessInfo.processInfo.disableSuddenTermination()
        backgroundProtectionActivity = ProcessInfo.processInfo.beginActivity(
            options: [.userInitiatedAllowingIdleSystemSleep, .latencyCritical],
            reason: "CoreGuard continuous browser and keyword protection"
        )

        activationObserver = DistributedNotificationCenter.default().addObserver(
            forName: SingleInstanceGuard.activateMainWindowNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.showMainWindow()
            }
        }

        openURLObserver = DistributedNotificationCenter.default().addObserver(
            forName: SingleInstanceGuard.openDeepLinkURLNotification,
            object: nil,
            queue: .main
        ) { [weak self] note in
            guard let raw = note.userInfo?["url"] as? String,
                  let url = URL(string: raw)
            else { return }
            Task { @MainActor [weak self] in
                self?.dispatchIncomingURL(url)
            }
        }

        replaceStaleObserver = DistributedNotificationCenter.default().addObserver(
            forName: SingleInstanceGuard.replaceStaleInstanceNotification,
            object: nil,
            queue: .main
        ) { note in
            let incomingPID = (note.userInfo?["newPID"] as? pid_t) ?? -1
            guard incomingPID != ProcessInfo.processInfo.processIdentifier else { return }
            Task { @MainActor in
                FrozenScreenOverlayController.shared.forceReleaseOverlay()
                Darwin.exit(0)
            }
        }

        powerOffObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.isSystemShuttingDown = true
            }
        }

        windowCloseObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { [weak self] note in
            let closingWindowID = note.object.map { ObjectIdentifier($0 as AnyObject) }
            Task { @MainActor [weak self] in
                guard let self,
                      let closingWindowID,
                      let closingWindow = NSApplication.shared.windows.first(where: { ObjectIdentifier($0) == closingWindowID }),
                      (closingWindow.title == "CoreVeto" || closingWindow.title == "CoreGuard" || closingWindow.identifier?.rawValue == "main"),
                      self.shouldBlockUserQuitHandler?() == true
                else {
                    return
                }
                await Task.yield()
                let hasVisibleMain = NSApplication.shared.windows.contains {
                    $0 !== closingWindow && $0.canBecomeMain && $0.isVisible
                }
                if !hasVisibleMain {
                    NSApplication.shared.setActivationPolicy(.accessory)
                }
            }
        }

        if launchedAsBackgroundAgent {
            NSApplication.shared.setActivationPolicy(.accessory)
            if !didSuppressInitialBackgroundWindow {
                let initialWindows = NSApplication.shared.windows.filter { $0.title == "CoreVeto" || $0.title == "CoreGuard" || $0.identifier?.rawValue == "main" }
                if !initialWindows.isEmpty {
                    for window in initialWindows {
                        window.close()
                    }
                    didSuppressInitialBackgroundWindow = true
                }
            }
        } else {
            NSApplication.shared.setActivationPolicy(.regular)
        }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if !isSystemShuttingDown && (shouldBlockUserQuitHandler?() == true) {
            hideToMenuBar()
            return .terminateCancel
        }
        return .terminateNow
    }

    func applicationWillTerminate(_ notification: Notification) {
        FrozenScreenOverlayController.shared.forceReleaseOverlay()
        if let backgroundProtectionActivity {
            ProcessInfo.processInfo.endActivity(backgroundProtectionActivity)
            self.backgroundProtectionActivity = nil
        }
        ProcessInfo.processInfo.enableAutomaticTermination("CoreGuard continuous background protection")
        ProcessInfo.processInfo.enableSuddenTermination()

        if let activationObserver {
            DistributedNotificationCenter.default().removeObserver(activationObserver)
            self.activationObserver = nil
        }
        if let replaceStaleObserver {
            DistributedNotificationCenter.default().removeObserver(replaceStaleObserver)
            self.replaceStaleObserver = nil
        }
        if let powerOffObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(powerOffObserver)
            self.powerOffObserver = nil
        }
        if let windowCloseObserver {
            NotificationCenter.default.removeObserver(windowCloseObserver)
            self.windowCloseObserver = nil
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            showMainWindow()
        }
        return true
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound]
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        let deepLinkTab = response.notification.request.content.userInfo["deepLinkTab"] as? String
        await MainActor.run {
            self.showMainWindow()
            if let deepLinkTab {
                self.selectTabFromNotificationHandler?(deepLinkTab)
            }
        }
    }
}

@main
struct CoreGuardApp: App {
    @NSApplicationDelegateAdaptor(CoreGuardAppDelegate.self) private var appDelegate
    @State private var viewModel: CoreGuardViewModel
    @Environment(\.openWindow) private var openWindow

    init() {
        Darwin.signal(SIGPIPE, SIG_IGN)
        let isBackgroundAgent = CommandLine.arguments.contains("--background-agent")
        if SingleInstanceGuard.handoffAndShouldTerminate(isBackgroundAgent: isBackgroundAgent) {
            Darwin.exit(0)
        }
        if isBackgroundAgent {
            NSApplication.shared.setActivationPolicy(.accessory)
        } else {
            NSApplication.shared.setActivationPolicy(.regular)
        }
        _viewModel = State(initialValue: CoreGuardViewModel())
    }

    var body: some Scene {
        Window("CoreVeto", id: "main") {
            ContentView(viewModel: viewModel)
                .onAppear {
                    appDelegate.openMainWindowHandler = { [openWindow] in
                        openWindow(id: "main")
                    }
                    appDelegate.selectTabFromNotificationHandler = { [viewModel] tab in
                        switch tab {
                        case "browserHardening":
                            viewModel.selectedTab = .browserHardening
                        case "appBlocker":
                            viewModel.selectedTab = .appBlocker
                        case "activity":
                            viewModel.selectedTab = .auditLog
                        default:
                            break
                        }
                    }
                    appDelegate.shouldBlockUserQuitHandler = { [viewModel] in
                        viewModel.shouldBlockUserQuit
                    }
                    appDelegate.openURLHandler = { [viewModel] url in
                        viewModel.handleIncomingDeepLink(url)
                    }
                    if appDelegate.launchedAsBackgroundAgent && !appDelegate.didSuppressInitialBackgroundWindow {
                        for window in NSApplication.shared.windows where window.title == "CoreVeto" {
                            window.close()
                        }
                        appDelegate.didSuppressInitialBackgroundWindow = true
                    }
                }
        }
        .commands {
            CommandGroup(after: .appInfo) {
                Button(viewModel.isCheckingForUpdates ? "Checking for Updates..." : "Check for Updates…") {
                    Task { await viewModel.checkForUpdates() }
                }
                .disabled(viewModel.isCheckingForUpdates || viewModel.isInstallingAppUpdate || !viewModel.isConnectedToDaemon)

                Button("Quick Setup…") {
                    viewModel.showQuickSetupSheet = true
                }
                .disabled(viewModel.isBusy)
            }
            CommandGroup(after: .toolbar) {
                Button("Refresh Status") {
                    Task { await viewModel.refresh() }
                }
                .keyboardShortcut("r", modifiers: .command)
            }
        }

        MenuBarExtra {
            MenuBarPopoverView(viewModel: viewModel) {
                appDelegate.openMainWindowHandler = { [openWindow] in
                    openWindow(id: "main")
                }
                appDelegate.shouldBlockUserQuitHandler = { [viewModel] in
                    viewModel.shouldBlockUserQuit
                }
                appDelegate.showMainWindow()
            }
        } label: {
            Image(systemName: menuBarSymbolName)
                .accessibilityLabel("CoreVeto")
                .onAppear {
                    if appDelegate.openMainWindowHandler == nil {
                        appDelegate.openMainWindowHandler = { [openWindow] in
                            openWindow(id: "main")
                        }
                    }
                    if appDelegate.selectTabFromNotificationHandler == nil {
                        appDelegate.selectTabFromNotificationHandler = { [viewModel] tab in
                            switch tab {
                            case "browserHardening":
                                viewModel.selectedTab = .browserHardening
                            case "appBlocker":
                                viewModel.selectedTab = .appBlocker
                            case "activity":
                                viewModel.selectedTab = .auditLog
                            default:
                                break
                            }
                        }
                    }
                    if appDelegate.shouldBlockUserQuitHandler == nil {
                        appDelegate.shouldBlockUserQuitHandler = { [viewModel] in
                            viewModel.shouldBlockUserQuit
                        }
                    }
                    if appDelegate.openURLHandler == nil {
                        appDelegate.openURLHandler = { [viewModel] url in
                            viewModel.handleIncomingDeepLink(url)
                        }
                    }
                }
        }
        .menuBarExtraStyle(.window)
    }

    private var menuBarSymbolName: String {
        if !viewModel.isConnectedToDaemon, case .disconnected = viewModel.connectionMode {
            return "exclamationmark.shield"
        }
        if viewModel.isConnectedToDaemon && (!viewModel.accessibilityGranted || !viewModel.daemonHasFullDiskAccess || !viewModel.resourceProtectorErrors.isEmpty) {
            return "exclamationmark.triangle.fill"
        }
        if viewModel.readyToConfirmCount > 0 {
            return "checkmark.shield.fill"
        }
        if viewModel.coolingDownCount > 0 {
            return "hourglass"
        }
        return "shield.lefthalf.filled"
    }
}

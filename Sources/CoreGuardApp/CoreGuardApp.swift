import AppKit
import CorePolicy
import SwiftUI

enum SingleInstanceGuard {
    static let activateMainWindowNotification = Notification.Name("com.blockerlab.coreguard.app.activateMainWindow")

    struct RunningAppDescriptor: Equatable, Sendable {
        let pid: pid_t
        let bundlePath: String?
        let isTerminated: Bool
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
            for _ in 0..<30 where Darwin.kill(dyingPID, 0) == 0 {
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

@MainActor
final class CoreGuardAppDelegate: NSObject, NSApplicationDelegate {
    var openMainWindowHandler: (() -> Void)?
    let launchedAsBackgroundAgent = CommandLine.arguments.contains("--background-agent")
    var didSuppressInitialBackgroundWindow = false
    private var activationObserver: NSObjectProtocol?

    func showMainWindow() {
        didSuppressInitialBackgroundWindow = true
        NSApplication.shared.setActivationPolicy(.regular)
        NSApplication.shared.activate(ignoringOtherApps: true)
        if let openMainWindowHandler {
            openMainWindowHandler()
        } else {
            NSApplication.shared.windows.first(where: { $0.title == "CoreGuard" })?.makeKeyAndOrderFront(nil)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        activationObserver = DistributedNotificationCenter.default().addObserver(
            forName: SingleInstanceGuard.activateMainWindowNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.showMainWindow()
            }
        }

        if launchedAsBackgroundAgent {
            NSApplication.shared.setActivationPolicy(.accessory)
            if !didSuppressInitialBackgroundWindow {
                let initialWindows = NSApplication.shared.windows.filter { $0.title == "CoreGuard" }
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

    func applicationWillTerminate(_ notification: Notification) {
        if let activationObserver {
            DistributedNotificationCenter.default().removeObserver(activationObserver)
            self.activationObserver = nil
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            showMainWindow()
        }
        return true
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
        Window("CoreGuard", id: "main") {
            ContentView(viewModel: viewModel)
                .onAppear {
                    appDelegate.openMainWindowHandler = { [openWindow] in
                        openWindow(id: "main")
                    }
                    if appDelegate.launchedAsBackgroundAgent && !appDelegate.didSuppressInitialBackgroundWindow {
                        for window in NSApplication.shared.windows where window.title == "CoreGuard" {
                            window.close()
                        }
                        appDelegate.didSuppressInitialBackgroundWindow = true
                    }
                }
        }

        MenuBarExtra {
            MenuBarPopoverView(viewModel: viewModel) {
                appDelegate.openMainWindowHandler = { [openWindow] in
                    openWindow(id: "main")
                }
                appDelegate.showMainWindow()
            }
        } label: {
            Label("CoreGuard", systemImage: menuBarSymbolName)
                .onAppear {
                    if appDelegate.openMainWindowHandler == nil {
                        appDelegate.openMainWindowHandler = { [openWindow] in
                            openWindow(id: "main")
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
        if viewModel.readyToConfirmCount > 0 {
            return "checkmark.shield.fill"
        }
        if viewModel.coolingDownCount > 0 {
            return "hourglass"
        }
        return "shield.lefthalf.filled"
    }
}

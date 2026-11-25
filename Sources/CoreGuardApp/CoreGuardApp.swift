import AppKit
import CorePolicy
import SwiftUI

@MainActor
final class CoreGuardAppDelegate: NSObject, NSApplicationDelegate {
    var openMainWindowHandler: (() -> Void)?
    let launchedAsBackgroundAgent = CommandLine.arguments.contains("--background-agent")

    func applicationDidFinishLaunching(_ notification: Notification) {
        if launchedAsBackgroundAgent {
            NSApplication.shared.setActivationPolicy(.accessory)
            for window in NSApplication.shared.windows where window.title == "CoreGuard" {
                window.close()
            }
        } else {
            NSApplication.shared.setActivationPolicy(.regular)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            NSApplication.shared.setActivationPolicy(.regular)
            NSApplication.shared.activate(ignoringOtherApps: true)
            openMainWindowHandler?()
        }
        return true
    }
}

@main
struct CoreGuardApp: App {
    @NSApplicationDelegateAdaptor(CoreGuardAppDelegate.self) private var appDelegate
    @State private var viewModel = CoreGuardViewModel()
    @Environment(\.openWindow) private var openWindow

    init() {
        Darwin.signal(SIGPIPE, SIG_IGN)
        if CommandLine.arguments.contains("--background-agent") {
            NSApplication.shared.setActivationPolicy(.accessory)
        } else {
            NSApplication.shared.setActivationPolicy(.regular)
        }
    }

    var body: some Scene {
        Window("CoreGuard", id: "main") {
            ContentView(viewModel: viewModel)
                .onAppear {
                    appDelegate.openMainWindowHandler = { [openWindow] in
                        openWindow(id: "main")
                    }
                    if appDelegate.launchedAsBackgroundAgent {
                        for window in NSApplication.shared.windows where window.title == "CoreGuard" {
                            window.close()
                        }
                    }
                }
        }

        MenuBarExtra {
            MenuBarPopoverView(viewModel: viewModel) {
                NSApplication.shared.setActivationPolicy(.regular)
                NSApplication.shared.activate(ignoringOtherApps: true)
                openWindow(id: "main")
            }
        } label: {
            Label("CoreGuard", systemImage: menuBarSymbolName)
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

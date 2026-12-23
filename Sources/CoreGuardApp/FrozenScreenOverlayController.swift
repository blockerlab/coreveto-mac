import AppKit
import CoreGraphics
import CorePolicy
import SwiftUI

private final class FrozenOverlayWindow: NSWindow {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }
}

private struct FrozenScreenPrimaryView: View {
    let reasonText: String
    let lockedUntil: Date?
    let canUnlockWithPasscode: Bool
    let onUnlockPasscode: (String) async -> String?
    let onPowerAction: (SystemPowerAction) async -> Void

    @State private var passcode: String = ""
    @State private var errorMessage: String?
    @State private var isUnlocking: Bool = false

    var body: some View {
        ZStack {
            LinearGradient(
                colors: [Color(red: 0.05, green: 0.07, blue: 0.14), Color(red: 0.02, green: 0.03, blue: 0.07)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            .ignoresSafeArea()

            VStack(spacing: 22) {
                Image(systemName: "moon.stars.fill")
                    .font(.system(size: 56))
                    .foregroundStyle(.blue.opacity(0.9))

                VStack(spacing: 6) {
                    Text("Frozen Screen Active")
                        .font(.system(size: 32, weight: .bold))
                        .foregroundStyle(.white)
                    Text(reasonText)
                        .font(.title3)
                        .foregroundStyle(.white.opacity(0.75))
                }

                if let lockedUntil {
                    TimelineView(.periodic(from: .now, by: 1)) { ctx in
                        let remaining = max(0, Int(ceil(lockedUntil.timeIntervalSince(ctx.date))))
                        let hrs = remaining / 3600
                        let mins = (remaining % 3600) / 60
                        let secs = remaining % 60
                        Text(hrs > 0 ? String(format: "%d:%02d:%02d remaining", hrs, mins, secs) : String(format: "%02d:%02d remaining", mins, secs))
                            .font(.system(size: 28, weight: .semibold, design: .monospaced))
                            .foregroundStyle(.cyan)
                            .padding(.horizontal, 20)
                            .padding(.vertical, 8)
                            .background(.white.opacity(0.08), in: Capsule())
                    }
                }

                if canUnlockWithPasscode {
                    VStack(spacing: 10) {
                        HStack(spacing: 8) {
                            SecureField("Emergency override passcode", text: $passcode)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 240)
                                .onSubmit { triggerUnlock() }
                            Button(isUnlocking ? "Checking..." : "Unlock") {
                                triggerUnlock()
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(passcode.isEmpty || isUnlocking)
                        }
                        if let errorMessage {
                            Text(errorMessage)
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                    }
                    .padding(.top, 6)
                }

                HStack(spacing: 14) {
                    Button {
                        Task { await onPowerAction(.sleep) }
                    } label: {
                        Label("Sleep Mac", systemImage: "sleep")
                    }
                    .buttonStyle(.bordered)
                    .tint(.white)

                    Button {
                        Task { await onPowerAction(.restart) }
                    } label: {
                        Label("Restart Mac", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .tint(.white)
                }
                .padding(.top, 10)
            }
            .padding(40)
        }
    }

    private func triggerUnlock() {
        guard !passcode.isEmpty, !isUnlocking else { return }
        isUnlocking = true
        errorMessage = nil
        let submitted = passcode
        Task {
            let err = await onUnlockPasscode(submitted)
            await MainActor.run {
                isUnlocking = false
                if let err {
                    errorMessage = err
                } else {
                    passcode = ""
                }
            }
        }
    }
}

private struct FrozenScreenSecondaryView: View {
    let reasonText: String
    let lockedUntil: Date?

    var body: some View {
        ZStack {
            Color(red: 0.03, green: 0.04, blue: 0.09).ignoresSafeArea()
            VStack(spacing: 12) {
                Image(systemName: "lock.fill")
                    .font(.system(size: 38))
                    .foregroundStyle(.white.opacity(0.6))
                Text(reasonText)
                    .font(.title3)
                    .foregroundStyle(.white.opacity(0.7))
                if let lockedUntil {
                    TimelineView(.periodic(from: .now, by: 1)) { ctx in
                        let remaining = max(0, Int(ceil(lockedUntil.timeIntervalSince(ctx.date))))
                        Text(String(format: "%02d:%02d remaining", remaining / 60, remaining % 60))
                            .font(.body.monospacedDigit())
                            .foregroundStyle(.white.opacity(0.55))
                    }
                }
            }
        }
    }
}

/// Multi-monitor full-screen overlay controller for Bedtime / Deep Work Frozen Screen locks.
/// Automatically tracks display hotplugs/resolutions and always releases `presentationOptions` on exit/unlock.
@MainActor
public final class FrozenScreenOverlayController {
    public static let shared = FrozenScreenOverlayController()

    private var windowsByDisplayID: [CGDirectDisplayID: NSWindow] = [:]
    private var currentSnapshot: FrozenScreenSnapshot = .inactive
    private var onUnlockPasscode: ((String) async -> String?)?
    private var onPowerAction: ((SystemPowerAction) async -> Void)?
    private var observers: [NSObjectProtocol] = []
    private var didApplyPresentationOptions = false

    private init() {}

    public func update(
        snapshot: FrozenScreenSnapshot,
        onUnlockPasscode: @escaping (String) async -> String?,
        onPowerAction: @escaping (SystemPowerAction) async -> Void
    ) {
        self.onUnlockPasscode = onUnlockPasscode
        self.onPowerAction = onPowerAction
        self.currentSnapshot = snapshot

        guard Bundle.main.bundleURL.pathExtension == "app", NSApp != nil else {
            return
        }

        if snapshot.isActive {
            ensureObserversInstalled()
            applyPresentationOptionsIfNeeded()
            reconcileWindows()
        } else {
            forceReleaseOverlay()
        }
    }

    public func forceReleaseOverlay() {
        for observer in observers {
            NotificationCenter.default.removeObserver(observer)
            NSWorkspace.shared.notificationCenter.removeObserver(observer)
        }
        observers.removeAll()

        for (_, window) in windowsByDisplayID {
            window.orderOut(nil)
            window.contentViewController = nil
        }
        windowsByDisplayID.removeAll()

        if didApplyPresentationOptions, NSApp != nil {
            NSApp.presentationOptions = []
            didApplyPresentationOptions = false
        }
        currentSnapshot = .inactive
    }

    private func applyPresentationOptionsIfNeeded() {
        guard !didApplyPresentationOptions, NSApp != nil else { return }
        NSApp.presentationOptions = [
            .disableProcessSwitching,
            .disableForceQuit,
            .disableHideApplication,
            .hideDock,
            .hideMenuBar,
        ]
        didApplyPresentationOptions = true
    }

    private func ensureObserversInstalled() {
        guard observers.isEmpty else { return }
        let screenObs = NotificationCenter.default.addObserver(
            forName: NSApplication.didChangeScreenParametersNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.currentSnapshot.isActive else { return }
                self.reconcileWindows()
            }
        }
        let spaceObs = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.activeSpaceDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.currentSnapshot.isActive else { return }
                self.raiseAllWindows()
            }
        }
        let sessionObs = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.sessionDidBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.currentSnapshot.isActive else { return }
                self.reconcileWindows()
            }
        }
        observers = [screenObs, spaceObs, sessionObs]
    }

    private static func displayID(for screen: NSScreen) -> CGDirectDisplayID {
        (screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber)?.uint32Value ?? CGMainDisplayID()
    }

    private func reconcileWindows() {
        let screens = NSScreen.screens
        guard !screens.isEmpty else { return }

        let primaryScreen = NSScreen.main ?? screens[0]
        let primaryID = Self.displayID(for: primaryScreen)
        let activeIDs = Set(screens.map(Self.displayID(for:)))

        for (id, window) in windowsByDisplayID where !activeIDs.contains(id) {
            window.orderOut(nil)
            windowsByDisplayID.removeValue(forKey: id)
        }

        let reasonText = currentSnapshot.reasonText ?? "Frozen Screen Lock active"
        let lockedUntil = currentSnapshot.lockedUntil
        let canPasscode = currentSnapshot.canEmergencyUnlockWithPasscode
        let unlockHandler = onUnlockPasscode ?? { _ in "Unavailable" }
        let powerHandler = onPowerAction ?? { _ in }

        for screen in screens {
            let id = Self.displayID(for: screen)
            let isPrimary = (id == primaryID)
            let window: NSWindow
            if let existing = windowsByDisplayID[id] {
                window = existing
            } else {
                let created = FrozenOverlayWindow(
                    contentRect: screen.frame,
                    styleMask: [.borderless],
                    backing: .buffered,
                    defer: false,
                    screen: screen
                )
                created.level = .screenSaver
                created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
                created.hidesOnDeactivate = false
                created.isReleasedWhenClosed = false
                created.isOpaque = true
                created.backgroundColor = .black
                created.ignoresMouseEvents = false
                windowsByDisplayID[id] = created
                window = created
            }

            window.setFrame(screen.frame, display: true)
            if isPrimary {
                window.contentView = NSHostingView(
                    rootView: FrozenScreenPrimaryView(
                        reasonText: reasonText,
                        lockedUntil: lockedUntil,
                        canUnlockWithPasscode: canPasscode,
                        onUnlockPasscode: unlockHandler,
                        onPowerAction: powerHandler
                    )
                )
            } else {
                window.contentView = NSHostingView(
                    rootView: FrozenScreenSecondaryView(reasonText: reasonText, lockedUntil: lockedUntil)
                )
            }
        }

        raiseAllWindows()
    }

    private func raiseAllWindows() {
        let primaryID = (NSScreen.main ?? NSScreen.screens.first).map(Self.displayID(for:))
        for (id, window) in windowsByDisplayID {
            if id == primaryID {
                NSApp.activate(ignoringOtherApps: true)
                window.makeKeyAndOrderFront(nil)
            } else {
                window.orderFrontRegardless()
            }
        }
    }
}

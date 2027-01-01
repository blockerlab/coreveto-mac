import AppKit
import CorePolicy
import SwiftUI

/// Snapshot displayed in the non-focus-stealing floating warning HUD when a blocked keyword
/// appears inside a non-browser application window.
public struct NonBrowserKeywordWarningState: Equatable, Sendable {
    public let pid: pid_t
    public let processName: String
    public let action: NonBrowserKeywordAction
    public let remainingSeconds: Int?
    public let totalGraceSeconds: Double
    public let fractionRemaining: Double?
    public let isRelaunchRecovery: Bool

    public init(
        pid: pid_t,
        processName: String,
        action: NonBrowserKeywordAction,
        remainingSeconds: Int?,
        totalGraceSeconds: Double = 5.0,
        fractionRemaining: Double? = nil,
        isRelaunchRecovery: Bool = false
    ) {
        self.pid = pid
        self.processName = processName
        self.action = action
        self.remainingSeconds = remainingSeconds
        self.totalGraceSeconds = totalGraceSeconds
        self.fractionRemaining = fractionRemaining
        self.isRelaunchRecovery = isRelaunchRecovery
    }
}

/// Non-activating, click-through floating HUD shown at top-center of the active screen so the user
/// sees a live grace countdown or warning without ever stealing keyboard focus from their active app.
@MainActor
final class KeywordWarningHUDController {
    static let shared = KeywordWarningHUDController()

    private var panel: NSPanel?
    private var hostingView: NSHostingView<KeywordWarningHUDContent>?
    private var autoDismissTask: Task<Void, Never>?

    private init() {}

    func update(warning: NonBrowserKeywordWarningState?, autoDismissAfter seconds: TimeInterval? = nil) {
        autoDismissTask?.cancel()
        autoDismissTask = nil

        guard Bundle.main.bundleURL.pathExtension == "app", NSApp != nil else {
            return
        }

        guard let warning else {
            panel?.orderOut(nil)
            return
        }

        let content = KeywordWarningHUDContent(warning: warning)
        if let existingHosting = hostingView, let existingPanel = panel {
            existingHosting.rootView = content
            positionPanelTopCenter(existingPanel)
            if !existingPanel.isVisible {
                existingPanel.orderFrontRegardless()
            }
        } else {
            let hosting = NSHostingView(rootView: content)
            let newPanel = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 440, height: 76),
                styleMask: [.borderless, .nonactivatingPanel],
                backing: .buffered,
                defer: false
            )
            newPanel.isFloatingPanel = true
            newPanel.level = .floating
            newPanel.isOpaque = false
            newPanel.backgroundColor = .clear
            newPanel.hasShadow = true
            newPanel.ignoresMouseEvents = true
            newPanel.hidesOnDeactivate = false
            newPanel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
            newPanel.contentView = hosting
            positionPanelTopCenter(newPanel)
            newPanel.orderFrontRegardless()

            self.hostingView = hosting
            self.panel = newPanel
        }

        if let seconds, seconds > 0 {
            autoDismissTask = Task { [weak self] in
                try? await Task.sleep(for: .milliseconds(Int(seconds * 1000)))
                guard !Task.isCancelled else { return }
                self?.panel?.orderOut(nil)
            }
        }
    }

    private func positionPanelTopCenter(_ panel: NSPanel) {
        let width: CGFloat = 440
        let height: CGFloat = 78
        guard let screen = NSScreen.main ?? NSScreen.screens.first else {
            panel.setFrame(NSRect(x: 200, y: 600, width: width, height: height), display: true)
            return
        }
        let frame = screen.visibleFrame
        let originX = frame.midX - (width / 2.0)
        let originY = frame.maxY - height - 18.0
        panel.setFrame(NSRect(x: originX, y: originY, width: width, height: height), display: true)
    }
}

private struct KeywordWarningHUDContent: View {
    let warning: NonBrowserKeywordWarningState

    private var accentColor: Color {
        switch warning.action {
        case .gracePeriodThenClose:
            return (warning.remainingSeconds ?? 5) <= 2 ? .red : .orange
        case .hideApp:
            return .orange
        case .warnOnly:
            return .blue
        case .closeImmediately:
            return .red
        }
    }

    private var subtitle: String {
        if warning.isRelaunchRecovery {
            return "Relaunched with blocked text still open — press Esc, clear the search, or switch chats in \(warning.processName) before the timer ends."
        }
        switch warning.action {
        case .gracePeriodThenClose:
            return "Clear the blocked text or close this tab to keep \(warning.processName) open."
        case .hideApp:
            return "Hid \(warning.processName) to protect your unsaved work (Hide App mode)."
        case .warnOnly:
            return "Logged to Audit Log without closing (Warn Only mode)."
        case .closeImmediately:
            return "Closing \(warning.processName) immediately (Strict mode)."
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.title2)
                    .foregroundStyle(accentColor)

                VStack(alignment: .leading, spacing: 2) {
                    Text("CoreVeto: Blocked keyword in \(warning.processName)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }

                Spacer(minLength: 8)

                if let remaining = warning.remainingSeconds {
                    Text("\(remaining)s")
                        .font(.title3.weight(.bold).monospacedDigit())
                        .foregroundStyle(accentColor)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(accentColor.opacity(0.16), in: Capsule())
                }
            }

            if let fraction = warning.fractionRemaining {
                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        Capsule()
                            .fill(Color.secondary.opacity(0.18))
                        Capsule()
                            .fill(accentColor)
                            .frame(width: max(0, geo.size.width * min(1.0, max(0.0, fraction))))
                    }
                }
                .frame(height: 4)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(width: 440)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(accentColor.opacity(0.45), lineWidth: 1.2)
        )
    }
}

import AppKit
import CorePolicy
import SwiftUI

/// Minimal Control Center-style Menu Bar popover: status header, Needs Attention (when any), and 2 core actions.
struct MenuBarPopoverView: View {
    @Bindable var viewModel: CoreGuardViewModel
    let openDashboard: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Compact 1-line status header
            HStack(spacing: 8) {
                Image(systemName: statusIconName)
                    .font(.title3)
                    .foregroundStyle(statusColor)
                VStack(alignment: .leading, spacing: 1) {
                    Text("CoreVeto")
                        .font(.subheadline.weight(.semibold))
                    Text(connectionDescription)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Button {
                    Task { await viewModel.refresh() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
                .help("Refresh daemon status")
            }

            if viewModel.isAwaitingInitialDaemonSnapshot {
                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Reconnecting to CoreVeto service…")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(8)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
            }

            // Needs Attention (hidden when empty)
            let items = attentionItems
            if !items.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(items) { alert in
                        HStack(spacing: 8) {
                            Image(systemName: alert.icon)
                                .font(.caption)
                                .foregroundStyle(alert.color)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(alert.title)
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(alert.color)
                                Text(alert.detail)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                            }
                            Spacer(minLength: 4)
                            Button(alert.buttonTitle, action: alert.action)
                                .buttonStyle(.borderedProminent)
                                .tint(alert.color)
                                .controlSize(.mini)
                        }
                        .padding(8)
                        .background(alert.color.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }

            // Pending Cooldown Queue (hidden when empty, max 3)
            if !viewModel.pendingChanges.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    ForEach(viewModel.pendingChanges.prefix(3)) { change in
                        menuBarPendingRow(change)
                    }
                    if viewModel.pendingChanges.count > 3 {
                        Button("View all \(viewModel.pendingChanges.count) pending changes…") {
                            viewModel.selectedTab = .cooldownShield
                            openDashboard()
                        }
                        .buttonStyle(.link)
                        .font(.caption2)
                    }
                }
            }

            Divider()

            // Clean 2-button footer
            HStack(spacing: 8) {
                if !viewModel.configuration.appBlocker.focusModeEnabled {
                    quickActionButton(title: "Start Focus", systemImage: "moon.stars.fill", prominent: true) {
                        Task { await viewModel.submit(.setFocusModeEnabled(true)) }
                    }
                } else {
                    quickActionButton(title: "Focus On", systemImage: "checkmark.circle.fill", prominent: false) {
                        viewModel.selectedTab = .focusSchedules
                        openDashboard()
                    }
                }

                quickActionButton(title: "Open CoreVeto", systemImage: "macwindow", prominent: false) {
                    openDashboard()
                }
            }
        }
        .padding(12)
        .frame(width: 308)
    }

    private struct AttentionItem: Identifiable {
        let id: String
        let icon: String
        let color: Color
        let title: String
        let detail: String
        let buttonTitle: String
        let action: () -> Void
    }

    private var attentionItems: [AttentionItem] {
        var result: [AttentionItem] = []

        if case let .disconnected(reason) = viewModel.connectionMode {
            result.append(AttentionItem(
                id: "disconnected",
                icon: "exclamationmark.octagon.fill",
                color: .red,
                title: "Service Disconnected",
                detail: reason,
                buttonTitle: viewModel.isOSProtectionInstalled ? "Repair" : "Retry",
                action: {
                    if viewModel.isOSProtectionInstalled {
                        Task { await viewModel.updateHelperDaemon() }
                    } else {
                        Task { await viewModel.retryDaemonConnection() }
                    }
                }
            ))
            return result
        }
        if viewModel.bootCircuitBreakerTripped {
            result.append(AttentionItem(
                id: "circuit-breaker",
                icon: "bolt.trianglebadge.exclamationmark.fill",
                color: .orange,
                title: "Safety Recovery Active",
                detail: "Boot circuit breaker paused strict shields.",
                buttonTitle: "Re-arm",
                action: { Task { await viewModel.rearmBootCircuitBreaker() } }
            ))
        }
        if viewModel.isConnectedToDaemon && !viewModel.accessibilityGranted {
            result.append(AttentionItem(
                id: "accessibility",
                icon: "hand.raised.fill",
                color: .orange,
                title: "Accessibility Needed",
                detail: "Grant access for window keyword scanning.",
                buttonTitle: "Open",
                action: { viewModel.openAccessibilitySettings() }
            ))
        }
        if viewModel.isConnectedToDaemon && (!viewModel.daemonHasFullDiskAccess || !viewModel.resourceProtectorErrors.isEmpty) {
            result.append(AttentionItem(
                id: "fda",
                icon: "lock.trianglebadge.exclamationmark.fill",
                color: .orange,
                title: "Full Disk Access",
                detail: "Required to lock browser profiles & files.",
                buttonTitle: "Open",
                action: { viewModel.openFullDiskAccessSettings() }
            ))
        }
        let actionableInboxCount = viewModel.appInbox.filter(\.isReversibleViaAllow).count
        if actionableInboxCount > 0 {
            result.append(AttentionItem(
                id: "inbox",
                icon: "tray.full.fill",
                color: .blue,
                title: "\(actionableInboxCount) App\(actionableInboxCount == 1 ? "" : "s") in Inbox",
                detail: "Review newly blocked or quarantined apps.",
                buttonTitle: "Review",
                action: {
                    viewModel.selectedTab = .appBlocker
                    openDashboard()
                }
            ))
        }
        if let newVer = viewModel.pendingAppRelaunchVersion {
            result.append(AttentionItem(
                id: "relaunch-update",
                icon: "checkmark.circle.fill",
                color: .green,
                title: "Update Installed (v\(newVer))",
                detail: "Relaunch CoreVeto to finish updating.",
                buttonTitle: "Relaunch",
                action: { viewModel.relaunchInstalledApp() }
            ))
        } else if viewModel.appUpdateStatus?.updateAvailable == true {
            let latest = viewModel.appUpdateStatus?.latestVersion ?? ""
            result.append(AttentionItem(
                id: "update-ready",
                icon: "arrow.down.circle.fill",
                color: .blue,
                title: latest.isEmpty ? "Update Ready" : "Update Ready (v\(latest))",
                detail: "Open Dashboard to install verified update.",
                buttonTitle: "View",
                action: {
                    viewModel.selectedTab = .dashboard
                    openDashboard()
                }
            ))
        }
        return result
    }

    private func quickActionButton(title: String, systemImage: String, prominent: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: systemImage)
                    .font(.caption2)
                Text(title)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
        }
        .buttonStyle(.bordered)
        .tint(prominent ? .accentColor : .secondary)
        .controlSize(.small)
    }

    private func menuBarPendingRow(_ change: PendingChange) -> some View {
        let status = change.status(at: viewModel.now)
        return HStack(spacing: 6) {
            VStack(alignment: .leading, spacing: 1) {
                Text(change.mutation.summary)
                    .font(.caption2.weight(.medium))
                    .lineLimit(1)
                switch status {
                case let .coolingDown(remaining):
                    Text("Ready in \(CoreGuardFormatters.formatCountdown(remaining))")
                        .font(.system(size: 10).monospacedDigit())
                        .foregroundStyle(.orange)
                case .readyToConfirm:
                    Text("Ready to confirm")
                        .font(.system(size: 10))
                        .foregroundStyle(.green)
                }
            }
            Spacer(minLength: 4)
            if case .readyToConfirm = status {
                Button("Confirm") {
                    Task { await viewModel.confirmPendingChange(change.id) }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.mini)
                .tint(.green)
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
    }

    private var statusIconName: String {
        switch viewModel.connectionMode {
        case .connected:
            if !viewModel.accessibilityGranted || !viewModel.daemonHasFullDiskAccess || !viewModel.resourceProtectorErrors.isEmpty {
                return "exclamationmark.triangle.fill"
            }
            return viewModel.activeShieldCount > 0 ? "checkmark.shield.fill" : "shield.lefthalf.filled"
        case .disconnected:
            return "exclamationmark.shield.fill"
        case .localSandbox:
            return "testtube.2"
        }
    }

    private var statusColor: Color {
        switch viewModel.connectionMode {
        case .connected:
            if !viewModel.accessibilityGranted || !viewModel.daemonHasFullDiskAccess || !viewModel.resourceProtectorErrors.isEmpty {
                return .orange
            }
            return viewModel.activeShieldCount > 0 ? .green : .blue
        case .disconnected:
            return .orange
        case .localSandbox:
            return .blue
        }
    }

    private var connectionDescription: String {
        switch viewModel.connectionMode {
        case let .connected(version, _, _):
            if !viewModel.accessibilityGranted {
                return "Accessibility Required (v\(version))"
            }
            if !viewModel.daemonHasFullDiskAccess || !viewModel.resourceProtectorErrors.isEmpty {
                return "Full Disk Access Needed (v\(version))"
            }
            return "Protection Active (v\(version))"
        case .disconnected:
            return "Reconnecting protection service"
        case .localSandbox:
            return "Local Policy Preview"
        }
    }
}

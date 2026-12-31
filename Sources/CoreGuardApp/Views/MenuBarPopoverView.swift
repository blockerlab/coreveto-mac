import AppKit
import CorePolicy
import SwiftUI

/// Compact Control Center-style Menu Bar popover with consolidated status & 2-column quick actions.
struct MenuBarPopoverView: View {
    @Bindable var viewModel: CoreGuardViewModel
    let openDashboard: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Header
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

            // Single consolidated attention strip (highest priority first)
            if let alert = topAttentionItem {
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

            // 3-tile compact status grid
            let dns = viewModel.configuration.dns
            HStack(spacing: 6) {
                metricTile(
                    label: "Shields",
                    value: "\(viewModel.activeShieldCount)/\(viewModel.totalShieldCount)",
                    color: viewModel.activeShieldCount > 0 ? .green : .secondary
                )
                metricTile(
                    label: "DNS",
                    value: dns.enforcementEnabled ? dns.provider.displayName : "Off",
                    color: dns.enforcementEnabled ? .primary : .secondary
                )
                metricTile(
                    label: "Cooldowns",
                    value: "\(viewModel.pendingChanges.count)",
                    color: viewModel.pendingChanges.isEmpty ? .secondary : .orange
                )
            }

            // Pending Cooldown Queue (max 3)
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

            // 2-column quick action grid
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 6), GridItem(.flexible(), spacing: 6)], spacing: 6) {
                if !viewModel.configuration.appBlocker.focusModeEnabled {
                    quickActionButton(title: "Focus Mode", systemImage: "moon.stars.fill", prominent: true) {
                        Task { await viewModel.submit(.setFocusModeEnabled(true)) }
                    }
                } else {
                    quickActionButton(title: "Focus On", systemImage: "checkmark.circle.fill", prominent: false) {
                        viewModel.selectedTab = .focusSchedules
                        openDashboard()
                    }
                }

                quickActionButton(title: "Dashboard", systemImage: "macwindow", prominent: false) {
                    openDashboard()
                }

                if viewModel.isConnectedToDaemon {
                    let hasUpdate = viewModel.appUpdateStatus?.updateAvailable == true
                    quickActionButton(
                        title: hasUpdate ? "Update Ready" : (viewModel.isCheckingForUpdates ? "Checking…" : "Check Updates"),
                        systemImage: hasUpdate ? "arrow.down.circle.fill" : "arrow.triangle.2.circlepath",
                        prominent: false
                    ) {
                        if hasUpdate {
                            viewModel.selectedTab = .dashboard
                            openDashboard()
                        } else {
                            Task { await viewModel.checkForUpdates() }
                        }
                    }
                }

                quickActionButton(title: "Hide Window", systemImage: "eye.slash", prominent: false) {
                    for window in NSApplication.shared.windows where window.canBecomeMain {
                        window.close()
                    }
                    NSApplication.shared.setActivationPolicy(.accessory)
                }
            }
        }
        .padding(12)
        .frame(width: 316)
    }

    private struct AttentionItem {
        let icon: String
        let color: Color
        let title: String
        let detail: String
        let buttonTitle: String
        let action: () -> Void
    }

    private var topAttentionItem: AttentionItem? {
        if case let .disconnected(reason) = viewModel.connectionMode {
            return AttentionItem(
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
            )
        }
        if viewModel.bootCircuitBreakerTripped {
            return AttentionItem(
                icon: "bolt.trianglebadge.exclamationmark.fill",
                color: .orange,
                title: "Safety Recovery Active",
                detail: "Boot circuit breaker paused strict shields.",
                buttonTitle: "Re-arm",
                action: { Task { await viewModel.rearmBootCircuitBreaker() } }
            )
        }
        if viewModel.isConnectedToDaemon && !viewModel.accessibilityGranted {
            return AttentionItem(
                icon: "hand.raised.fill",
                color: .orange,
                title: "Accessibility Needed",
                detail: "Grant access for window keyword scanning.",
                buttonTitle: "Open",
                action: { viewModel.openAccessibilitySettings() }
            )
        }
        if viewModel.isConnectedToDaemon && (!viewModel.daemonHasFullDiskAccess || !viewModel.resourceProtectorErrors.isEmpty) {
            return AttentionItem(
                icon: "lock.trianglebadge.exclamationmark.fill",
                color: .orange,
                title: "Full Disk Access",
                detail: "Required to lock browser profiles & files.",
                buttonTitle: "Open",
                action: { viewModel.openFullDiskAccessSettings() }
            )
        }
        let actionableInboxCount = viewModel.appInbox.filter(\.isReversibleViaAllow).count
        if actionableInboxCount > 0 {
            return AttentionItem(
                icon: "tray.full.fill",
                color: .blue,
                title: "\(actionableInboxCount) App\(actionableInboxCount == 1 ? "" : "s") in Inbox",
                detail: "Review newly blocked or quarantined apps.",
                buttonTitle: "Review",
                action: {
                    viewModel.selectedTab = .appBlocker
                    openDashboard()
                }
            )
        }
        return nil
    }

    private func metricTile(label: String, value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold))
                .foregroundStyle(color)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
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

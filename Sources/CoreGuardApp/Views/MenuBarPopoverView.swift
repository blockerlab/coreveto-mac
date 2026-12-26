import AppKit
import CorePolicy
import SwiftUI

struct MenuBarPopoverView: View {
    @Bindable var viewModel: CoreGuardViewModel
    let openDashboard: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: statusIconName)
                    .font(.title3)
                    .foregroundStyle(statusColor)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("CoreVeto")
                        .font(.headline)
                    Text(connectionDescription)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task { await viewModel.refresh() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("Refresh protection status")
                .accessibilityLabel("Refresh protection status")
            }

            Divider()

            if case let .disconnected(reason) = viewModel.connectionMode {
                VStack(alignment: .leading, spacing: 6) {
                    Label("Protection Service Disconnected", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    Text(
                        viewModel.isOSProtectionInstalled
                            ? "The background service is restarting or needs re-registration after an update (\(reason))."
                            : "Enable OS protection in CoreVeto to start the background service."
                    )
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        if viewModel.isOSProtectionInstalled {
                            Button(viewModel.isInstallingOSProtection ? "Repairing..." : "Start / Repair Service...") {
                                Task { await viewModel.updateHelperDaemon() }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                            .tint(.orange)
                            .disabled(viewModel.isInstallingOSProtection)
                        }
                        Button("Retry") {
                            Task { await viewModel.retryDaemonConnection() }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            if viewModel.bootCircuitBreakerTripped {
                VStack(alignment: .leading, spacing: 6) {
                    Label("Safe Mode Fallback Active", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    Text(viewModel.bootCircuitBreakerReason ?? "Heuristic new-app blocks are paused; Core DNS/Firewall/Cooldowns remain enforced.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Re-arm Full Protection") {
                        Task { await viewModel.rearmBootCircuitBreaker() }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
                    .tint(.orange)
                    .disabled(viewModel.isRearmingBootCircuitBreaker)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            if viewModel.isConnectedToDaemon && !viewModel.accessibilityGranted {
                VStack(alignment: .leading, spacing: 6) {
                    Label("Keyword Blocker Paused", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    Text("Enable Accessibility for CoreVeto in Privacy & Security. If it is already listed and turning it ON doesn't work, select CoreVeto, click − to remove it, then click + to re-add /Applications/CoreGuardApp.app.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Open Accessibility Settings") {
                        viewModel.openAccessibilitySettings()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
                    .tint(.orange)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            if viewModel.isConnectedToDaemon && (!viewModel.daemonHasFullDiskAccess || !viewModel.resourceProtectorErrors.isEmpty) {
                VStack(alignment: .leading, spacing: 6) {
                    Label("Full Disk Access Needed", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    Text("Enable Full Disk Access for CoreVeto Helper (/Library/PrivilegedHelperTools/coreguardd) to lock protected apps.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Open Full Disk Access Settings") {
                        viewModel.openFullDiskAccessSettings()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
                    .tint(.orange)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Active Shields")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("\(viewModel.activeShieldCount) / \(viewModel.totalShieldCount)")
                        .fontWeight(.semibold)
                }
                HStack {
                    Text("Active DNS")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text(viewModel.configuration.dns.enforcementEnabled ? viewModel.configuration.dns.provider.displayName : "Off")
                        .fontWeight(.medium)
                }
                HStack {
                    Text("Pending Cooldowns")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("\(viewModel.pendingChanges.count)")
                        .fontWeight(.semibold)
                        .foregroundStyle(viewModel.readyToConfirmCount > 0 ? .green : .primary)
                }
            }
            .font(.caption)

            let actionableInboxCount = viewModel.appInbox.filter(\.isReversibleViaAllow).count
            if actionableInboxCount > 0 {
                HStack(spacing: 8) {
                    Image(systemName: "tray.full.fill")
                        .foregroundStyle(.orange)
                    Text("\(actionableInboxCount) app(s) waiting in App Inbox")
                        .font(.caption.weight(.medium))
                    Spacer()
                    Button("Review") {
                        viewModel.selectedTab = .appBlocker
                        openDashboard()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
                .padding(8)
                .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
            }

            if !viewModel.pendingChanges.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: 8) {
                    Text("Cooldown Queue")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    ForEach(viewModel.pendingChanges.prefix(3)) { change in
                        menuBarPendingRow(change)
                    }
                    if viewModel.pendingChanges.count > 3 {
                        Button("View all \(viewModel.pendingChanges.count) pending changes...") {
                            viewModel.selectedTab = .cooldownShield
                            openDashboard()
                        }
                        .buttonStyle(.link)
                        .font(.caption)
                    }
                }
            }

            Divider()

            if !viewModel.configuration.appBlocker.focusModeEnabled {
                Button {
                    Task { await viewModel.submit(.setFocusModeEnabled(true)) }
                } label: {
                    Label("Enable Focus Mode Immediately", systemImage: "bolt.shield")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.bordered)
            }

            Button {
                openDashboard()
            } label: {
                Label("Open CoreVeto Dashboard", systemImage: "macwindow")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderedProminent)

            if viewModel.isConnectedToDaemon {
                Button {
                    Task {
                        if viewModel.appUpdateStatus?.updateAvailable == true {
                            viewModel.selectedTab = .dashboard
                            openDashboard()
                        } else {
                            await viewModel.checkForUpdates()
                        }
                    }
                } label: {
                    if let latest = viewModel.appUpdateStatus?.latestVersion,
                       viewModel.appUpdateStatus?.updateAvailable == true
                    {
                        Label("Update Available (v\(latest))", systemImage: "arrow.down.circle.fill")
                            .font(.caption)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        Label(
                            viewModel.isCheckingForUpdates ? "Checking for Updates..." : "Check for Updates (v\(CoreGuardPaths.daemonVersion))",
                            systemImage: "arrow.down.circle"
                        )
                        .font(.caption)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isCheckingForUpdates || viewModel.isInstallingAppUpdate)
            }

            Button {
                for window in NSApplication.shared.windows where window.canBecomeMain {
                    window.close()
                }
                NSApplication.shared.setActivationPolicy(.accessory)
            } label: {
                Text("Hide Dashboard Window (Protection Stays Active)")
                    .font(.caption)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(width: 320)
    }

    @ViewBuilder
    private func menuBarPendingRow(_ change: PendingChange) -> some View {
        let status = change.status(at: viewModel.now)
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(change.mutation.summary)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
                switch status {
                case let .coolingDown(remaining):
                    Text("Ready in \(CoreGuardFormatters.formatCountdown(remaining))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                case let .readyToConfirm(expiresIn):
                    Text("Confirm within \(CoreGuardFormatters.formatCountdown(expiresIn))")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.green)
                        .monospacedDigit()
                case .expired:
                    Text("Expired")
                        .font(.caption2)
                        .foregroundStyle(.red)
                }
            }
            Spacer()
            if case .readyToConfirm = status {
                Button("Confirm") {
                    Task { await viewModel.confirmPendingChange(change.id) }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.mini)
                .tint(.green)
            }
        }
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

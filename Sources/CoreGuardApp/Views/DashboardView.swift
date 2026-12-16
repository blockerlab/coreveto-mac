import CorePolicy
import SwiftUI

struct DashboardView: View {
    @Bindable var viewModel: CoreGuardViewModel
    @State private var encryptedBackupPassphrase: String = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                heroCard

                if viewModel.bootCircuitBreakerTripped {
                    GroupBox {
                        HStack(spacing: 12) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.title3)
                                .foregroundStyle(.orange)
                            VStack(alignment: .leading, spacing: 3) {
                                Text("Safe Mode Fallback Active (Boot Health Circuit Breaker)")
                                    .font(.subheadline.weight(.semibold))
                                Text((viewModel.bootCircuitBreakerReason ?? "CoreGuard paused heuristic new-app blocks after repeated boot/desktop instability.") + " Core DNS, Firewall, Cooldowns, and explicit blocks stay 100% enforced.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Re-arm Full Protection") {
                                Task { await viewModel.rearmBootCircuitBreaker() }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.orange)
                            .controlSize(.small)
                            .disabled(viewModel.isRearmingBootCircuitBreaker)
                        }
                        .padding(.vertical, 2)
                    }
                }

                if shouldShowUpdateCard {
                    updateBannerCard
                }

                if viewModel.isConnectedToDaemon && (!viewModel.daemonHasFullDiskAccess || !viewModel.accessibilityGranted || !viewModel.resourceProtectorErrors.isEmpty) {
                    permissionsChecklistCard
                }

                if let learningStatus = viewModel.auditLearningStatusText() {
                    GroupBox {
                        HStack(spacing: 12) {
                            Image(systemName: "sparkles.rectangle.stack")
                                .font(.title3)
                                .foregroundStyle(.blue)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(learningStatus)
                                    .font(.subheadline.weight(.semibold))
                                Text("Unapproved apps and developer tools are logged cleanly in the Unified App Inbox for 1-click review.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Review Inbox") {
                                viewModel.selectedTab = .appBlocker
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                        .padding(.vertical, 2)
                    }
                }

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 12)], spacing: 12) {
                    StatusCard(
                        title: "Cooldown & Anti-Tampering",
                        value: "\(CoreGuardFormatters.formatDelay(viewModel.cooldown.standardDelay)) / \(CoreGuardFormatters.formatDelay(viewModel.cooldown.effectiveDelay(for: .critical)))",
                        subtitle: viewModel.hasPasscodeConfigured ? "Override Passcode Active" : "No Emergency Passcode",
                        isActive: viewModel.configuration.shields.daemonProtectionEnabled
                    ) {
                        viewModel.selectedTab = .cooldownShield
                    }

                    StatusCard(
                        title: "DNS Presets & PF",
                        value: viewModel.configuration.dns.enforcementEnabled ? viewModel.configuration.dns.provider.displayName : "Inactive",
                        subtitle: viewModel.configuration.dns.pfPortBlockEnabled ? "DNS Firewall Active" : "DNS Firewall Inactive",
                        isActive: viewModel.configuration.dns.enforcementEnabled
                    ) {
                        viewModel.selectedTab = .dnsPresets
                    }

                    StatusCard(
                        title: "Web & Keyword Filter",
                        value: "\(viewModel.configuration.webFilter.blockedDomains.count) domains • \(viewModel.configuration.webFilter.blockedKeywords.count) keywords",
                        subtitle: viewModel.configuration.webFilter.safeSearchEnforced ? "SafeSearch Enforced" : "SafeSearch Off",
                        isActive: viewModel.configuration.webFilter.hasActiveRestrictions
                    ) {
                        viewModel.selectedTab = .webFilter
                    }

                    StatusCard(
                        title: "Browser Hardening",
                        value: viewModel.configuration.browserHardening.managedBrowsersEnabled ? "Enterprise Policies Active" : "Inactive",
                        subtitle: viewModel.configuration.browserHardening.blockUnmanagedBrowsers ? "Blocking \(viewModel.configuration.browserHardening.blockedBrowserNames.count) unmanaged browsers" : "Unmanaged browsers allowed",
                        isActive: viewModel.configuration.browserHardening.hasActiveRestrictions
                    ) {
                        viewModel.selectedTab = .browserHardening
                    }

                    StatusCard(
                        title: "App Blocker",
                        value: viewModel.configuration.appBlocker.focusModeEnabled ? "Focus Mode On" : "Focus Mode Off",
                        subtitle: "\(viewModel.configuration.appBlocker.blockedAppIdentifiers.count) blocked apps",
                        isActive: viewModel.configuration.appBlocker.hasActiveRestrictions
                    ) {
                        viewModel.selectedTab = .appBlocker
                    }
                }

                statisticsAndBackupSection

                recentAuditSection
            }
            .padding()
        }
    }

    private var heroCard: some View {
        GroupBox {
            if case let .disconnected(reason) = viewModel.connectionMode {
                disconnectedHeroContent(reason: reason)
            } else if case .localSandbox = viewModel.connectionMode {
                sandboxHeroContent
            } else {
                connectedHeroContent
            }
        }
    }

    private var sandboxHeroContent: some View {
        HStack(alignment: .center, spacing: 16) {
            Image(systemName: "testtube.2")
                .font(.system(size: 36))
                .foregroundStyle(.blue)
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text("Local Policy Preview (Not Enforced)")
                        .font(.title3.bold())
                    Text("Sandbox Mode")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.blue.opacity(0.14))
                        .foregroundStyle(.blue)
                        .clipShape(Capsule())
                }
                Text("Rules in sandbox mode are local previews only. Reconnect to the CoreGuard Background Service to enforce shields.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Reconnect Service") {
                Task { await viewModel.retryDaemonConnection() }
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(.vertical, 4)
    }

    private func disconnectedHeroContent(reason: String) -> some View {
        HStack(alignment: .center, spacing: 16) {
            Image(systemName: "exclamationmark.shield.fill")
                .font(.system(size: 36))
                .foregroundStyle(.orange)

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text("Daemon Disconnected")
                        .font(.title3.bold())
                    Text("Saved Policies Preserved")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.orange.opacity(0.14))
                        .foregroundStyle(.orange)
                        .clipShape(Capsule())
                }
                Text(
                    viewModel.isOSProtectionInstalled
                        ? "The CoreGuard Background Service is not running yet (\(reason)). Your saved rules remain intact on disk; start or repair the service to resume enforcement."
                        : "OS Protection is not active yet (\(reason)). Enable OS Protection to install and start the CoreGuard Background Service."
                )
                .font(.subheadline)
                .foregroundStyle(.secondary)
            }

            Spacer()

            if viewModel.isOSProtectionInstalled {
                Button(viewModel.isInstallingOSProtection ? "Repairing Helper..." : "Start / Repair Helper") {
                    Task { await viewModel.updateHelperDaemon() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.isInstallingOSProtection)
            } else {
                Button("Enable OS Protection...") {
                    viewModel.explicitOnboardingRequested = true
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(.vertical, 4)
    }

    private var connectedHeroContent: some View {
        HStack(alignment: .center, spacing: 16) {
            Image(systemName: viewModel.activeShieldCount == viewModel.totalShieldCount ? "checkmark.shield.fill" : "shield.lefthalf.filled")
                .font(.system(size: 36))
                .foregroundStyle(postureColor)

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text(postureTitle)
                        .font(.title3.bold())
                    Text("\(viewModel.activeShieldCount)/\(viewModel.totalShieldCount) shields")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(postureColor.opacity(0.14))
                        .foregroundStyle(postureColor)
                        .clipShape(Capsule())
                }
                Text("Asymmetric policy engine: tightening applies immediately; loosening waits out your cooldown and confirms within 30 minutes.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                ProgressView(value: Double(viewModel.activeShieldCount), total: Double(viewModel.totalShieldCount))
                    .tint(postureColor)
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 8) {
                Button("Quick Setup & Recommended Hardening...") {
                    viewModel.showQuickSetupSheet = true
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.isBusy)

                HStack(spacing: 8) {
                    Text("v\(CoreGuardPaths.daemonVersion)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    Button {
                        Task { await viewModel.checkForUpdates() }
                    } label: {
                        if viewModel.isCheckingForUpdates {
                            Label("Checking...", systemImage: "arrow.triangle.2.circlepath")
                        } else {
                            Label("Check for Updates", systemImage: "arrow.down.circle")
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(viewModel.isCheckingForUpdates || viewModel.isInstallingAppUpdate)
                }
            }
        }
        .padding(.vertical, 4)
    }

    private var shouldShowUpdateCard: Bool {
        viewModel.appUpdateStatus?.updateAvailable == true
            || viewModel.appUpdateMessage != nil
            || viewModel.pendingAppRelaunchVersion != nil
    }

    private var updateBannerCard: some View {
        GroupBox {
            HStack(alignment: .center, spacing: 14) {
                Image(systemName: viewModel.pendingAppRelaunchVersion != nil ? "checkmark.circle.fill" : "arrow.down.app.fill")
                    .font(.title2)
                    .foregroundStyle(viewModel.pendingAppRelaunchVersion != nil ? .green : .blue)

                VStack(alignment: .leading, spacing: 4) {
                    if let newVer = viewModel.pendingAppRelaunchVersion {
                        Text("CoreGuard v\(newVer) Installed")
                            .font(.headline)
                    } else if viewModel.appUpdateStatus?.updateAvailable == true,
                              let latest = viewModel.appUpdateStatus?.latestVersion
                    {
                        Text("Update Available: CoreGuard v\(latest)")
                            .font(.headline)
                    } else {
                        Text("Software Update Status")
                            .font(.headline)
                    }

                    Text(viewModel.appUpdateMessage ?? "Ed25519-verified universal updates upgrade cleanly without resetting macOS permissions.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                if let newVer = viewModel.pendingAppRelaunchVersion {
                    Button("Relaunch CoreGuard v\(newVer)") {
                        viewModel.relaunchInstalledApp()
                    }
                    .buttonStyle(.borderedProminent)
                } else if viewModel.appUpdateStatus?.updateAvailable == true {
                    Button(viewModel.isInstallingAppUpdate ? "Installing Update..." : "Install Verified Update") {
                        Task { await viewModel.installVerifiedUpdate() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.isInstallingAppUpdate)
                } else {
                    Button("Check Again") {
                        Task { await viewModel.checkForUpdates() }
                    }
                    .buttonStyle(.bordered)
                    .disabled(viewModel.isCheckingForUpdates)
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var permissionsChecklistCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Image(systemName: "hand.raised.square.fill")
                        .foregroundStyle(.orange)
                    Text("macOS Privacy Permissions Setup")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Button("Check Now") {
                        Task { await viewModel.refresh() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                if !viewModel.daemonHasFullDiskAccess {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.circle.fill")
                            .foregroundStyle(.orange)
                        Text("Full Disk Access is off for CoreGuard Background Service — required to lock protected applications and folders.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Full Disk Access") {
                            viewModel.openFullDiskAccessSettings()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        Button("App Management") {
                            viewModel.openAppManagementSettings()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                if !viewModel.accessibilityGranted {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.circle.fill")
                            .foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Accessibility is off for `CoreGuard` — required for Safari URL guard, window keyword scanning, and Settings pane tamper guard.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text("If CoreGuard is already toggled ON, select it in Accessibility, click − to remove the stale entry, then click + to re-add /Applications/CoreGuardApp.app.")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                        Spacer()
                        Button("Open Accessibility") {
                            viewModel.openAccessibilitySettings()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }
            }
            .padding(.vertical, 2)
        }
    }

    private var statisticsAndBackupSection: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    PolicySectionHeader(
                        "Protection Statistics, Blocked Verdicts & Backups",
                        systemImage: "chart.bar.doc.horizontal",
                        help: PolicyHelpContent(
                            title: "Statistics, Blocked Verdicts & Backups",
                            summary: "Tracks how many distraction apps and window keyword hits CoreGuard intercepted, and lets you save or restore `.json` backups locally or via iCloud Drive.",
                            howToUse: "Use 'Save to iCloud Drive...' to sync your policy across Macs or recover after a wipe. Restoring a backup applies tighter protections immediately and queues any looser settings under Cooldown."
                        )
                    )
                    Spacer()
                    Button("Save to iCloud Drive...") {
                        viewModel.presentICloudBackupSavePanel()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!viewModel.isICloudDriveAvailable)
                    Button("Restore from iCloud Drive...") {
                        viewModel.presentICloudBackupRestorePanel()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!viewModel.isICloudDriveAvailable)
                    Button("Export JSON...") {
                        viewModel.presentBackupExportPanel()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Button("Import JSON...") {
                        viewModel.presentBackupImportPanel()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                Text(
                    viewModel.isICloudDriveAvailable
                        ? "iCloud Drive backups sync across your Macs and exclude override passcodes so restoring onto a locked Mac never bypasses active cooldowns."
                        : "Export and import portable JSON backups locally (iCloud Drive is unavailable or signed out on this Mac)."
                )
                .font(.caption)
                .foregroundStyle(.secondary)

                HStack(spacing: 12) {
                    Toggle("Auto-Sync Policy Backup to iCloud Drive", isOn: $viewModel.autoSyncICloudBackupEnabled)
                        .toggleStyle(.checkbox)
                        .disabled(!viewModel.isICloudDriveAvailable)
                        .font(.caption)
                    Spacer()
                    if let syncedAt = viewModel.lastICloudAutoBackupAt {
                        Text("Last auto-synced: \(syncedAt.formatted(date: .omitted, time: .shortened))")
                            .font(.caption2)
                            .foregroundStyle(.green)
                    } else if viewModel.isICloudDriveAvailable && viewModel.autoSyncICloudBackupEnabled {
                        Text("Auto-syncs on policy updates")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 8) {
                    SecureField("Encrypted iCloud Backup passphrase (min 6 chars)", text: $encryptedBackupPassphrase)
                        .textFieldStyle(.roundedBorder)
                    Button("Save Encrypted") {
                        let pass = encryptedBackupPassphrase
                        encryptedBackupPassphrase = ""
                        _ = viewModel.exportEncryptedICloudBackup(passphrase: pass)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(encryptedBackupPassphrase.count < CloudBackupCrypto.minimumPassphraseLength)
                    Button("Restore Encrypted") {
                        let pass = encryptedBackupPassphrase
                        encryptedBackupPassphrase = ""
                        Task { _ = await viewModel.restoreEncryptedICloudBackup(passphrase: pass) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(encryptedBackupPassphrase.count < CloudBackupCrypto.minimumPassphraseLength)
                }

                HStack(spacing: 16) {
                    statPill(title: "Processes Stopped", count: viewModel.stats.totalProcessBlocks, color: .orange)
                    statPill(title: "Keyword Hits Closed", count: viewModel.stats.totalKeywordBlocks, color: .red)
                    statPill(title: "Tamper Defenses", count: viewModel.stats.totalTamperBlocks, color: .purple)
                    statPill(title: "Website Exceptions", count: viewModel.configuration.webFilter.allowedWebPatterns.count, color: .green)
                    statPill(title: "Pending Requests", count: viewModel.pendingChanges.count, color: .blue)
                }

                if viewModel.stats.recentBlockedEvents.isEmpty {
                    Text("No process or keyword interceptions recorded yet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Divider()
                    ForEach(Array(viewModel.stats.recentBlockedEvents.suffix(5).reversed())) { event in
                        HStack(spacing: 8) {
                            Text(event.timestamp.formatted(date: .omitted, time: .standard))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Text(event.target)
                                .font(.caption.weight(.semibold))
                            Text(event.reason)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            Spacer()
                            let lowerTarget = event.target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if event.kind == .keywordMatch,
                               !lowerTarget.hasPrefix("http://"),
                               !lowerTarget.hasPrefix("https://")
                            {
                                Button("Ignore Word") {
                                    Task { await viewModel.submit(.addIgnoredKeywords([event.target])) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }
                        }
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    private func statPill(title: String, count: Int, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("\(count)")
                .font(.title3.bold().monospacedDigit())
                .foregroundStyle(color)
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var recentAuditSection: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("Recent Audit Events", systemImage: "list.bullet.clipboard")
                        .font(.headline)
                    Spacer()
                    Button("View Full Audit Log") {
                        viewModel.selectedTab = .auditLog
                    }
                    .buttonStyle(.link)
                }

                if viewModel.auditLog.isEmpty {
                    Text("No audit events recorded yet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(viewModel.auditLog.suffix(5).reversed())) { entry in
                        HStack(spacing: 10) {
                            Text(entry.timestamp.formatted(date: .omitted, time: .standard))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Text(entry.summary)
                                .font(.caption)
                                .lineLimit(1)
                            Spacer()
                            if let tier = entry.tier {
                                TierBadge(tier: tier)
                            }
                        }
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var postureTitle: String {
        if viewModel.activeShieldCount == viewModel.totalShieldCount {
            return "Full Shield Protection Active"
        }
        if viewModel.activeShieldCount > 0 {
            return "Partial Shield Protection"
        }
        return "Shields Unconfigured"
    }

    private var postureColor: Color {
        if viewModel.activeShieldCount == viewModel.totalShieldCount {
            return .green
        }
        if viewModel.activeShieldCount > 0 {
            return .orange
        }
        return .secondary
    }
}

private struct StatusCard: View {
    let title: String
    let value: String
    let subtitle: String
    let isActive: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(title)
                            .font(.headline)
                            .foregroundStyle(.primary)
                        Spacer()
                        Image(systemName: isActive ? "checkmark.shield.fill" : "shield.slash")
                            .foregroundStyle(isActive ? .green : .secondary)
                    }
                    Text(value)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .buttonStyle(.plain)
    }
}

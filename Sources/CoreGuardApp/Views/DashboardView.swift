import CorePolicy
import SwiftUI

struct DashboardView: View {
    @Bindable var viewModel: CoreGuardViewModel
    @State private var encryptedBackupPassphrase: String = ""
    @State private var showBackupsSection: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                heroCard

                if viewModel.bootCircuitBreakerTripped {
                    bootCircuitBreakerBanner
                }

                if shouldShowUpdateCard {
                    updateBannerCard
                }

                if viewModel.isConnectedToDaemon && (!viewModel.daemonHasFullDiskAccess || !viewModel.accessibilityGranted || !viewModel.resourceProtectorErrors.isEmpty) {
                    permissionsChecklistCard
                }

                if let learningStatus = viewModel.auditLearningStatusText() {
                    auditLearningBanner(learningStatus: learningStatus)
                }

                if !viewModel.pendingChanges.isEmpty {
                    InlinePendingCooldownsCard(
                        title: "Pending Cooldowns (\(viewModel.pendingChanges.count))",
                        changes: Array(viewModel.pendingChanges.prefix(3)),
                        viewModel: viewModel
                    )
                }

                activeShieldsGrid
                activityAndStatsCard
                backupsCard
            }
            .padding()
        }
    }

    // MARK: - Hero Card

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
                .font(.system(size: 34))
                .foregroundStyle(.blue)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("Local Policy Preview (Not Enforced)")
                        .font(.title3.bold())
                    Text("Sandbox Mode")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.blue.opacity(0.14), in: Capsule())
                        .foregroundStyle(.blue)
                }
                Text("Reconnect to the CoreGuard Background Service to enforce shields.")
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
                .font(.system(size: 34))
                .foregroundStyle(.orange)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("Background Service Disconnected")
                        .font(.title3.bold())
                    Text("Saved Rules Intact")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.orange.opacity(0.14), in: Capsule())
                        .foregroundStyle(.orange)
                }
                Text(
                    viewModel.isOSProtectionInstalled
                        ? "Service is stopped (\(reason)). Start or repair it to resume enforcement."
                        : "OS Protection is not active yet (\(reason)). Enable OS Protection to start."
                )
                .font(.subheadline)
                .foregroundStyle(.secondary)
            }

            Spacer()

            if viewModel.isOSProtectionInstalled {
                Button(viewModel.isInstallingOSProtection ? "Repairing..." : "Start / Repair Helper") {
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
                .font(.system(size: 34))
                .foregroundStyle(postureColor)

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text(postureTitle)
                        .font(.title3.bold())
                    Text("\(viewModel.activeShieldCount)/\(viewModel.totalShieldCount) shields")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(postureColor.opacity(0.14), in: Capsule())
                        .foregroundStyle(postureColor)
                }
                Text("Tightening applies immediately; loosening waits out your cooldown.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                ProgressView(value: Double(viewModel.activeShieldCount), total: Double(viewModel.totalShieldCount))
                    .tint(postureColor)
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 8) {
                HStack(spacing: 8) {
                    if !viewModel.pendingChanges.isEmpty {
                        Button("\(viewModel.pendingChanges.count) Cooldown\(viewModel.pendingChanges.count == 1 ? "" : "s") →") {
                            viewModel.selectedTab = .cooldownShield
                        }
                        .buttonStyle(.bordered)
                    }
                    Button("Quick Setup...") {
                        viewModel.showQuickSetupSheet = true
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.isBusy)
                }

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
                            Label("Check Updates", systemImage: "arrow.down.circle")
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

    // MARK: - Conditional Action Cards

    private var bootCircuitBreakerBanner: some View {
        GroupBox {
            HStack(spacing: 12) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.title3)
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Safe Mode Fallback Active (Boot Health Circuit Breaker)")
                        .font(.subheadline.weight(.semibold))
                    Text((viewModel.bootCircuitBreakerReason ?? "Paused heuristic new-app blocks after repeated instability.") + " Core DNS, Firewall, Cooldowns, and explicit blocks stay active.")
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

    private var shouldShowUpdateCard: Bool {
        viewModel.appUpdateStatus?.updateAvailable == true
            || viewModel.appUpdateMessage != nil
            || viewModel.pendingAppRelaunchVersion != nil
    }

    private var updateBannerCard: some View {
        GroupBox {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: viewModel.pendingAppRelaunchVersion != nil ? "checkmark.circle.fill" : "arrow.down.app.fill")
                    .font(.title2)
                    .foregroundStyle(viewModel.pendingAppRelaunchVersion != nil ? .green : .blue)

                VStack(alignment: .leading, spacing: 2) {
                    if let newVer = viewModel.pendingAppRelaunchVersion {
                        Text("CoreGuard v\(newVer) Installed")
                            .font(.subheadline.weight(.semibold))
                    } else if viewModel.appUpdateStatus?.updateAvailable == true,
                              let latest = viewModel.appUpdateStatus?.latestVersion
                    {
                        Text("Update Available: CoreGuard v\(latest)")
                            .font(.subheadline.weight(.semibold))
                    } else {
                        Text("Software Update")
                            .font(.subheadline.weight(.semibold))
                    }

                    Text(viewModel.appUpdateMessage ?? "Verified update ready without resetting macOS permissions.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                if let newVer = viewModel.pendingAppRelaunchVersion {
                    Button("Relaunch CoreGuard v\(newVer)") {
                        viewModel.relaunchInstalledApp()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                } else if viewModel.appUpdateStatus?.updateAvailable == true {
                    Button(viewModel.isInstallingAppUpdate ? "Installing Update..." : "Install Verified Update") {
                        Task { await viewModel.installVerifiedUpdate() }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(viewModel.isInstallingAppUpdate)
                } else {
                    Button("Check Again") {
                        Task { await viewModel.checkForUpdates() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(viewModel.isCheckingForUpdates)
                }
            }
            .padding(.vertical, 2)
        }
    }

    private var permissionsChecklistCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "hand.raised.square.fill")
                        .foregroundStyle(.orange)
                    Text("macOS Permissions Needed")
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
                        Text("Full Disk Access is off for CoreGuard Background Service.")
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
                        Text("Accessibility is off for CoreGuard (needed for Safari URL guard, keyword scanning, and Settings locks).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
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

    private func auditLearningBanner(learningStatus: String) -> some View {
        GroupBox {
            HStack(spacing: 12) {
                Image(systemName: "sparkles.rectangle.stack")
                    .font(.title3)
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(learningStatus)
                        .font(.subheadline.weight(.semibold))
                    Text("Review newly observed apps in the Unified App Inbox.")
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

    // MARK: - Active Shields Grid

    private var activeShieldsGrid: some View {
        let dns = viewModel.configuration.dns
        let wf = viewModel.configuration.webFilter
        let bh = viewModel.configuration.browserHardening
        let ab = viewModel.configuration.appBlocker
        let shields = viewModel.configuration.shields

        let dnsSubtitle: String
        if dns.isEmergencyLockdownActive {
            dnsSubtitle = dns.firewallMode.displayName
        } else if dns.isFullAntiBypassActive {
            dnsSubtitle = "Full Anti-Bypass Active"
        } else if dns.hasActiveRestrictions && dns.allowQUICCompatibilityOptOut {
            dnsSubtitle = "QUIC Allowed (Compatibility)"
        } else if dns.hasActiveRestrictions {
            dnsSubtitle = "Partial DNS Protection"
        } else {
            dnsSubtitle = "Filtering Off"
        }

        let totalAllowedBrowsers = bh.allowedManagedBrowsers.count + (bh.allowSafari ? 1 : 0)
        let browserSubtitle: String
        if bh.isSingleBrowserMode, let only = bh.allowedManagedBrowsers.first {
            browserSubtitle = "Single-Browser: \(only.displayName)"
        } else {
            browserSubtitle = "\(totalAllowedBrowsers)/5 browsers allowed"
        }

        let appsSubtitle: String
        if let until = ab.lockedUntil, ab.isLocked(at: viewModel.now) {
            let remaining = max(0, until.timeIntervalSince(viewModel.now))
            appsSubtitle = "Commitment Lock (\(CoreGuardFormatters.formatCountdown(remaining)))"
        } else {
            let blockedTotal = ab.alwaysBlockedAppIdentifiers.count + ab.blockedAppIdentifiers.count
            appsSubtitle = "\(blockedTotal) blocked app\(blockedTotal == 1 ? "" : "s")"
        }

        return LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 12)], spacing: 12) {
            StatusCard(
                title: "DNS & Firewall",
                value: dns.hasActiveRestrictions ? dns.provider.displayName : "Off",
                subtitle: dnsSubtitle,
                isActive: dns.hasActiveRestrictions
            ) {
                viewModel.selectedTab = .dnsPresets
            }

            StatusCard(
                title: "Web & Keywords",
                value: "\(wf.blockedDomains.count) sites · \(wf.blockedKeywords.count) keywords",
                subtitle: wf.safeSearchEnforced ? "SafeSearch On" : "SafeSearch Off",
                isActive: wf.hasActiveRestrictions || viewModel.configuration.remoteLists.enabled
            ) {
                viewModel.selectedTab = .webFilter
            }

            StatusCard(
                title: "Browsers",
                value: browserCardValue(bh),
                subtitle: browserSubtitle,
                isActive: bh.hasActiveRestrictions
            ) {
                viewModel.selectedTab = .browserHardening
            }

            StatusCard(
                title: "Apps",
                value: ab.effectiveProtectionMode.displayTitle,
                subtitle: appsSubtitle,
                isActive: ab.hasActiveRestrictions
            ) {
                viewModel.selectedTab = .appBlocker
            }

            StatusCard(
                title: "Protection & Cooldown",
                value: shields.effectiveTamperProtectionTier?.displayTitle ?? "Custom Tamper",
                subtitle: cooldownSummarySubtitle,
                isActive: shields.hasAnyTamperShieldActive
            ) {
                viewModel.selectedTab = .cooldownShield
            }
        }
    }

    private var cooldownSummarySubtitle: String {
        let std = viewModel.cooldown.standardDelay
        let crit = viewModel.cooldown.effectiveDelay(for: .critical)
        if std == crit {
            return "\(CoreGuardFormatters.formatDelay(std)) cooldown"
        }
        return "\(CoreGuardFormatters.formatDelay(std)) / \(CoreGuardFormatters.formatDelay(crit)) cooldown"
    }

    private func browserCardValue(_ bh: BrowserHardeningPolicy) -> String {
        if let level = bh.effectiveProtectionLevel, level == .off && !bh.lockBrowserProxyDirect {
            return "Off"
        }
        let checks: [Bool] = [
            bh.disableIncognito,
            bh.disableGuestAndProfileCreation,
            bh.lockBrowserProxyDirect,
            bh.blockUnapprovedExtensions,
            bh.blockInternalBrowserEscapeRoutes,
            bh.lockSafeSearchURLParameters,
            bh.blockICloudPrivateRelay,
            bh.protectForcedExtensionSettingsOnDisk,
            bh.disableHistoryDeletion,
            bh.disableDeveloperTools,
            bh.blockInstallerDownloads,
        ]
        let count = checks.filter { $0 }.count
        if count == 0 {
            return bh.hasActiveRestrictions ? "Managed" : "Off"
        }
        return "\(count) lock\(count == 1 ? "" : "s") active"
    }

    // MARK: - Activity & Stats Card

    private var activityAndStatsCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Activity & Stats", systemImage: "chart.bar.doc.horizontal")
                        .font(.headline)
                    Spacer()
                    Button("View Activity Log →") {
                        viewModel.selectedTab = .auditLog
                    }
                    .buttonStyle(.link)
                }

                HStack(spacing: 12) {
                    statPill(title: "Processes Stopped", count: viewModel.stats.totalProcessBlocks, color: .orange)
                    statPill(title: "Keyword Hits", count: viewModel.stats.totalKeywordBlocks, color: .red)
                    statPill(title: "Tamper Defenses", count: viewModel.stats.totalTamperBlocks, color: .purple)
                    statPill(title: "Allowed Sites", count: viewModel.configuration.webFilter.allowedWebPatterns.count, color: .green)
                    statPill(title: "Pending", count: viewModel.pendingChanges.count, color: .blue)
                }

                if !viewModel.stats.recentBlockedEvents.isEmpty {
                    Divider()
                    Text("Recent Blocks")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    ForEach(Array(viewModel.stats.recentBlockedEvents.suffix(4).reversed())) { event in
                        HStack(spacing: 8) {
                            Text(event.timestamp.formatted(date: .omitted, time: .shortened))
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

                if !viewModel.auditLog.isEmpty {
                    Divider()
                    Text("Recent Policy Events")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    ForEach(Array(viewModel.auditLog.suffix(4).reversed())) { entry in
                        HStack(spacing: 10) {
                            Text(entry.timestamp.formatted(date: .omitted, time: .shortened))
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

    // MARK: - Collapsed Backups & iCloud Sync Card

    private var backupsCard: some View {
        GroupBox {
            ClickableDisclosureGroup(isExpanded: $showBackupsSection) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 8) {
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
                            ? "Backups exclude override passcodes so restoring onto a locked Mac never bypasses active cooldowns."
                            : "Export and import portable JSON backups locally (iCloud Drive unavailable on this Mac)."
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
                }
                .padding(.top, 8)
            } label: {
                HStack(spacing: 8) {
                    Label("Backups & iCloud Sync", systemImage: "icloud.and.arrow.up")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    if viewModel.isICloudDriveAvailable && viewModel.autoSyncICloudBackupEnabled {
                        Text("iCloud Auto-Sync On")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.14), in: Capsule())
                            .foregroundStyle(.green)
                    }
                }
            }
            .padding(.vertical, 2)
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
        .background(color.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }

    private var postureTitle: String {
        if viewModel.activeShieldCount == viewModel.totalShieldCount {
            return "Full Protection Active"
        }
        if viewModel.activeShieldCount > 0 {
            return "Partial Protection"
        }
        return "Setup Needed"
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

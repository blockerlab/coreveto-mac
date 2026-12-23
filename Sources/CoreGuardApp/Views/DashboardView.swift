import AppKit
import CorePolicy
import SwiftUI

enum DashboardActivityItem: Identifiable, Equatable {
    case blockedEvent(BlockedEventRecord)
    case auditEntry(AuditEntry)

    var id: String {
        switch self {
        case let .blockedEvent(event):
            return "block:\(event.id.uuidString)"
        case let .auditEntry(entry):
            return "audit:\(entry.id.uuidString)"
        }
    }

    var timestamp: Date {
        switch self {
        case let .blockedEvent(event):
            return event.timestamp
        case let .auditEntry(entry):
            return entry.timestamp
        }
    }
}

struct DashboardView: View {
    @Bindable var viewModel: CoreGuardViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                heroCard

                if hasNeedsAttention {
                    needsAttentionCard
                }

                protectionGrid
                recentActivityCard
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .top)
        }
    }

    // MARK: - Unified Activity Feed Builder

    nonisolated static func buildRecentActivityFeed(
        blockedEvents: [BlockedEventRecord],
        auditLog: [AuditEntry],
        limit: Int = 5
    ) -> [DashboardActivityItem] {
        guard limit > 0 else { return [] }

        var dedupedBlocks: [BlockedEventRecord] = []
        let sortedBlocks = blockedEvents.sorted { $0.timestamp > $1.timestamp }
        for event in sortedBlocks {
            let isBurstDuplicate = dedupedBlocks.contains { existing in
                existing.kind == event.kind
                    && existing.target == event.target
                    && existing.reason == event.reason
                    && abs(existing.timestamp.timeIntervalSince(event.timestamp)) <= 60.0
            }
            if !isBurstDuplicate {
                dedupedBlocks.append(event)
            }
        }

        var items: [DashboardActivityItem] = dedupedBlocks.map { .blockedEvent($0) }

        for entry in auditLog {
            let isMirroredBlockSummary = entry.summary.hasPrefix("Blocked ")
                || entry.summary.localizedCaseInsensitiveContains("keyword match")
                || entry.summary.localizedCaseInsensitiveContains("matched keyword '")

            if isMirroredBlockSummary,
               blockedEvents.contains(where: { abs($0.timestamp.timeIntervalSince(entry.timestamp)) <= 2.0 })
            {
                continue
            }
            items.append(.auditEntry(entry))
        }

        items.sort { lhs, rhs in
            if lhs.timestamp != rhs.timestamp {
                return lhs.timestamp > rhs.timestamp
            }
            switch (lhs, rhs) {
            case (.blockedEvent, .auditEntry): return true
            case (.auditEntry, .blockedEvent): return false
            default: return lhs.id < rhs.id
            }
        }

        return Array(items.prefix(limit))
    }

    // MARK: - Derived State

    private var totalBlocksCount: Int {
        viewModel.stats.totalProcessBlocks
            + viewModel.stats.totalKeywordBlocks
            + viewModel.stats.totalTamperBlocks
    }

    private var needsPermissionsOrProtectorFix: Bool {
        viewModel.isConnectedToDaemon
            && (!viewModel.daemonHasFullDiskAccess
                || !viewModel.accessibilityGranted
                || !viewModel.resourceProtectorErrors.isEmpty)
    }

    private var needsInboxAttention: Bool {
        viewModel.auditLearningStatusText() != nil || !viewModel.appInbox.isEmpty
    }

    private var shouldShowUpdateCard: Bool {
        viewModel.appUpdateStatus?.updateAvailable == true
            || viewModel.appUpdateMessage != nil
            || viewModel.pendingAppRelaunchVersion != nil
    }

    private var needsAttentionCount: Int {
        var count = 0
        if viewModel.bootCircuitBreakerTripped { count += 1 }
        if needsPermissionsOrProtectorFix { count += 1 }
        if !viewModel.pendingChanges.isEmpty { count += 1 }
        if needsInboxAttention { count += 1 }
        if shouldShowUpdateCard { count += 1 }
        return count
    }

    private var hasNeedsAttention: Bool {
        needsAttentionCount > 0
    }

    private var attentionAccentColor: Color {
        if viewModel.bootCircuitBreakerTripped {
            return .red
        }
        if needsPermissionsOrProtectorFix || !viewModel.pendingChanges.isEmpty {
            return .orange
        }
        return .blue
    }

    private var heroAccentColor: Color {
        switch viewModel.connectionMode {
        case .disconnected:
            return .orange
        case .localSandbox:
            return .blue
        case .connected:
            return postureColor
        }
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

    private var heroSubtitle: String {
        let ab = viewModel.configuration.appBlocker
        if let until = ab.lockedUntil, ab.isLocked(at: viewModel.now) {
            let remaining = max(0, until.timeIntervalSince(viewModel.now))
            return "Commitment Lock active · \(CoreGuardFormatters.formatCountdown(remaining)) remaining"
        }
        if ab.focusModeEnabled {
            return "Focus Mode active · distractions and loosening locked"
        }
        if viewModel.activeShieldCount == viewModel.totalShieldCount {
            return "All protection shields armed · tightening applies immediately"
        }
        return "Finish enabling shields to lock down DNS, browsers, and apps."
    }

    // MARK: - Section 1: Protection Hero + Quick Actions

    private var heroCard: some View {
        DashboardCard(accentColor: heroAccentColor, padding: 20) {
            switch viewModel.connectionMode {
            case .localSandbox:
                sandboxHeroContent
            case let .disconnected(reason):
                disconnectedHeroContent(reason: reason)
            case .connected:
                connectedHeroContent
            }
        }
    }

    private var sandboxHeroContent: some View {
        HStack(alignment: .center, spacing: 14) {
            heroIconBadge(systemName: "testtube.2", color: .blue)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("Local Policy Preview (Not Enforced)")
                        .font(.title3.bold())
                    statusCapsule("Sandbox Mode", color: .blue)
                }
                Text("Preview rules safely. Connect to the CoreGuard background service to enforce protection.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button("Reconnect Service") {
                Task { await viewModel.retryDaemonConnection() }
            }
            .buttonStyle(.borderedProminent)
        }
    }

    private func disconnectedHeroContent(reason: String) -> some View {
        HStack(alignment: .center, spacing: 14) {
            heroIconBadge(systemName: "exclamationmark.shield.fill", color: .orange)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("Background Service Disconnected")
                        .font(.title3.bold())
                    statusCapsule("Saved Rules Intact", color: .orange)
                }
                Text(reason)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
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
    }

    private var connectedHeroContent: some View {
        let ab = viewModel.configuration.appBlocker
        let isCommitmentLocked = ab.isLocked(at: viewModel.now)
        let isFullyProtected = viewModel.activeShieldCount == viewModel.totalShieldCount

        return VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 14) {
                heroIconBadge(
                    systemName: isFullyProtected ? "checkmark.shield.fill" : "shield.lefthalf.filled",
                    color: postureColor
                )

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(postureTitle)
                            .font(.title3.bold())
                        statusCapsule(
                            "\(viewModel.activeShieldCount)/\(viewModel.totalShieldCount) Shields",
                            color: postureColor
                        )
                    }
                    Text(heroSubtitle)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }

                Spacer(minLength: 12)

                HStack(spacing: 8) {
                    if totalBlocksCount > 0 {
                        Button {
                            viewModel.selectedTab = .auditLog
                        } label: {
                            Text("\(totalBlocksCount.formatted()) blocked")
                                .font(.caption.weight(.semibold).monospacedDigit())
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .help("View blocked events in Activity Log")
                    }

                    if isFullyProtected {
                        Button("Quick Setup & Profiles...") {
                            viewModel.showQuickSetupSheet = true
                        }
                        .buttonStyle(.bordered)
                        .disabled(viewModel.isBusy)
                    } else {
                        Button("Quick Setup & Profiles...") {
                            viewModel.showQuickSetupSheet = true
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(viewModel.isBusy)
                    }
                }
            }

            if !isFullyProtected {
                ProgressView(
                    value: Double(viewModel.activeShieldCount),
                    total: Double(max(1, viewModel.totalShieldCount))
                )
                .tint(postureColor)
            }

            Divider()

            HStack(spacing: 8) {
                // Focus / Commitment Lock quick action
                if isCommitmentLocked {
                    Button {
                        viewModel.selectedTab = .focusSchedules
                    } label: {
                        Label("Commitment Locked", systemImage: "lock.fill")
                            .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.bordered)
                    .tint(.indigo)
                    .controlSize(.small)
                } else if ab.focusModeEnabled {
                    Button {
                        viewModel.selectedTab = .focusSchedules
                    } label: {
                        Label("Focus Mode Active", systemImage: "moon.stars.fill")
                            .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.bordered)
                    .tint(.green)
                    .controlSize(.small)
                } else {
                    Button {
                        viewModel.selectedTab = .focusSchedules
                    } label: {
                        Label("Focus & Schedules", systemImage: "calendar.badge.clock")
                            .font(.caption.weight(.medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                // Install Window quick action
                if viewModel.isInstallWindowActive {
                    HStack(spacing: 6) {
                        Label(
                            "Install Window · \(viewModel.installWindowRemainingText ?? "Active")",
                            systemImage: "arrow.down.app.fill"
                        )
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(.orange)
                        Button("End") {
                            Task { await viewModel.endInstallWindowEarly() }
                        }
                        .buttonStyle(.bordered)
                        .tint(.orange)
                        .controlSize(.mini)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.orange.opacity(0.12), in: Capsule())
                } else if viewModel.canStartInstallWindow {
                    Button {
                        viewModel.selectedTab = .appBlocker
                    } label: {
                        Label("Install Window", systemImage: "arrow.down.app")
                            .font(.caption.weight(.medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                // App Inbox / Audit Learning shortcut
                if !viewModel.appInbox.isEmpty || viewModel.auditLearningStatusText() != nil {
                    let inboxCount = viewModel.appInbox.count
                    Button {
                        viewModel.selectedTab = .appBlocker
                    } label: {
                        Label(
                            inboxCount > 0 ? "App Inbox (\(inboxCount))" : "Audit Learning",
                            systemImage: inboxCount > 0 ? "tray.full.fill" : "eye.fill"
                        )
                        .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.bordered)
                    .tint(inboxCount > 0 ? .orange : .blue)
                    .controlSize(.small)
                }

                Spacer()

                Button {
                    Task { await viewModel.checkForUpdates() }
                } label: {
                    Text(viewModel.isCheckingForUpdates ? "Checking..." : "v\(CoreGuardPaths.daemonVersion)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.tertiary)
                }
                .buttonStyle(.plain)
                .disabled(viewModel.isCheckingForUpdates || viewModel.isInstallingAppUpdate)
                .help("Check for CoreGuard updates")
            }
        }
    }

    private func heroIconBadge(systemName: String, color: Color) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(color.opacity(0.14))
                .frame(width: 44, height: 44)
            Image(systemName: systemName)
                .font(.system(size: 22, weight: .semibold))
                .foregroundStyle(color)
                .accessibilityHidden(true)
        }
    }

    private func statusCapsule(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption.weight(.semibold).monospacedDigit())
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
            .foregroundStyle(color)
    }

    // MARK: - Section 2: Unified "Needs Attention" Card

    private var needsAttentionCard: some View {
        DashboardCard(accentColor: attentionAccentColor, padding: 18) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(attentionAccentColor)
                    Text("Needs Attention")
                        .font(.headline)
                    statusCapsule("\(needsAttentionCount)", color: attentionAccentColor)
                    Spacer()
                    if needsPermissionsOrProtectorFix {
                        Button("Check Now") {
                            Task { await viewModel.refresh() }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                let sections = activeAttentionSections
                ForEach(Array(sections.enumerated()), id: \.offset) { index, section in
                    if index > 0 {
                        Divider()
                    }
                    section
                }
            }
        }
    }

    private var activeAttentionSections: [AnyView] {
        var rows: [AnyView] = []

        if viewModel.bootCircuitBreakerTripped {
            rows.append(AnyView(bootCircuitBreakerRow))
        }
        if needsPermissionsOrProtectorFix {
            rows.append(AnyView(permissionsAndProtectorRow))
        }
        if !viewModel.pendingChanges.isEmpty {
            rows.append(AnyView(
                InlinePendingCooldownsCard(
                    title: "Pending Cooldowns (\(viewModel.pendingChanges.count))",
                    changes: Array(viewModel.pendingChanges.prefix(3)),
                    viewModel: viewModel,
                    embedInGroupBox: false
                )
            ))
        }
        if needsInboxAttention {
            rows.append(AnyView(auditLearningInboxRow))
        }
        if shouldShowUpdateCard {
            rows.append(AnyView(updateRow))
        }

        return rows
    }

    private var bootCircuitBreakerRow: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "exclamationmark.octagon.fill")
                .font(.title3)
                .foregroundStyle(.red)
            VStack(alignment: .leading, spacing: 3) {
                Text("Safe Mode Fallback Active (Boot Health Circuit Breaker)")
                    .font(.subheadline.weight(.semibold))
                Text(
                    viewModel.bootCircuitBreakerReason
                        ?? "CoreGuard detected repeated restarts and temporarily moved New-App Guard / heuristic browser checks to audit-only. Core DNS, firewall, and tamper shields remain active."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Re-arm Full Protection") {
                Task { await viewModel.rearmBootCircuitBreaker() }
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .controlSize(.small)
            .disabled(viewModel.isRearmingBootCircuitBreaker)
        }
    }

    private var permissionsAndProtectorRow: some View {
        VStack(alignment: .leading, spacing: 8) {
            if !viewModel.daemonHasFullDiskAccess {
                HStack(spacing: 8) {
                    Image(systemName: "hand.raised.square.fill")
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
                    Image(systemName: "figure.walk.circle.fill")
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

            if !viewModel.resourceProtectorErrors.isEmpty {
                let sortedErrors = viewModel.resourceProtectorErrors
                    .sorted { $0.key < $1.key }
                ForEach(Array(sortedErrors.prefix(3)), id: \.key) { path, message in
                    HStack(spacing: 8) {
                        Image(systemName: "lock.trianglebadge.exclamationmark.fill")
                            .foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(URL(fileURLWithPath: path).lastPathComponent)
                                .font(.caption.weight(.semibold))
                            Text(message)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        Spacer()
                        Button("Open Protector") {
                            viewModel.selectedTab = .protector
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
                if sortedErrors.count > 3 {
                    Text("+ \(sortedErrors.count - 3) more protected resource issue\(sortedErrors.count - 3 == 1 ? "" : "s") in App & Folder Protector.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var auditLearningInboxRow: some View {
        let learningStatus = viewModel.auditLearningStatusText()
        let inboxCount = viewModel.appInbox.count
        let titleText = learningStatus
            ?? "\(inboxCount) unreviewed app\(inboxCount == 1 ? "" : "s") in App Inbox"
        let detailText = learningStatus != nil
            ? "Review newly observed apps in the Unified App Inbox to approve them with zero delay."
            : "Approve legitimate apps or leave them blocked in the Unified App Inbox."

        return HStack(spacing: 12) {
            Image(systemName: learningStatus != nil ? "eye.circle.fill" : "tray.full.fill")
                .font(.title3)
                .foregroundStyle(learningStatus != nil ? .blue : .orange)
            VStack(alignment: .leading, spacing: 2) {
                Text(titleText)
                    .font(.subheadline.weight(.semibold))
                Text(detailText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Review Inbox") {
                viewModel.selectedTab = .appBlocker
            }
            .buttonStyle(.borderedProminent)
            .tint(learningStatus != nil ? .blue : .orange)
            .controlSize(.small)
        }
    }

    private var updateRow: some View {
        HStack(spacing: 12) {
            Image(systemName: viewModel.pendingAppRelaunchVersion != nil ? "checkmark.circle.fill" : "arrow.down.circle.fill")
                .font(.title3)
                .foregroundStyle(viewModel.pendingAppRelaunchVersion != nil ? .green : .blue)
            VStack(alignment: .leading, spacing: 2) {
                if let newVer = viewModel.pendingAppRelaunchVersion {
                    Text("CoreGuard v\(newVer) Installed")
                        .font(.subheadline.weight(.semibold))
                    Text("Relaunch CoreGuard to load the updated app. Active shields stay enforced continuously.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if viewModel.appUpdateStatus?.updateAvailable == true,
                          let latest = viewModel.appUpdateStatus?.latestVersion
                {
                    Text("Update Available: CoreGuard v\(latest)")
                        .font(.subheadline.weight(.semibold))
                    Text("Signature-verified with Ed25519 + SHA-256 while keeping all shields locked.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("Software Update")
                        .font(.subheadline.weight(.semibold))
                    if let msg = viewModel.appUpdateMessage {
                        Text(msg)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Spacer()
            if let newVer = viewModel.pendingAppRelaunchVersion {
                Button("Relaunch CoreGuard v\(newVer)") {
                    viewModel.relaunchInstalledApp()
                }
                .buttonStyle(.borderedProminent)
                .tint(.green)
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
    }

    // MARK: - Section 3: Balanced 2x2 Protection Overview

    private var protectionGrid: some View {
        let dns = viewModel.configuration.dns
        let wf = viewModel.configuration.webFilter
        let bh = viewModel.configuration.browserHardening
        let ab = viewModel.configuration.appBlocker
        let shields = viewModel.configuration.shields

        let dnsSubtitle: String
        if dns.isEmergencyLockdownActive {
            dnsSubtitle = dns.firewallMode.displayName
        } else if dns.isFullAntiBypassActive {
            dnsSubtitle = "Firewall Lock · Anti-Bypass · QUIC Blocked"
        } else if dns.hasActiveRestrictions && dns.allowQUICCompatibilityOptOut {
            dnsSubtitle = "Firewall Lock · QUIC Allowed"
        } else if dns.hasActiveRestrictions {
            dnsSubtitle = "Partial DNS Protection"
        } else {
            dnsSubtitle = "Firewall Lock off"
        }

        let webActive = wf.hasActiveRestrictions || viewModel.configuration.remoteLists.enabled || bh.hasActiveRestrictions
        let usedBrowserFallback = wf.blockedDomains.isEmpty && wf.blockedKeywords.isEmpty && bh.hasActiveRestrictions
        let webValue: String
        if usedBrowserFallback {
            webValue = browserCardValue(bh)
        } else {
            webValue = "\(wf.blockedDomains.count.formatted()) sites · \(wf.blockedKeywords.count.formatted()) keywords"
        }
        let totalAllowedBrowsers = bh.allowedManagedBrowsers.count + (bh.allowSafari ? 1 : 0)
        let webSubtitle: String
        if usedBrowserFallback {
            let livePrefix = viewModel.configuration.remoteLists.enabled ? "Live feeds on · " : ""
            webSubtitle = "\(livePrefix)\(totalAllowedBrowsers)/5 browsers allowed · SafeSearch \(wf.safeSearchEnforced ? "On" : "Off")"
        } else {
            let browserSummary = bh.isSingleBrowserMode
                ? (bh.allowedManagedBrowsers.first.map { "Single: \($0.displayName)" } ?? browserCardValue(bh))
                : "\(browserCardValue(bh)) (\(totalAllowedBrowsers)/5)"
            webSubtitle = "\(browserSummary) · SafeSearch \(wf.safeSearchEnforced ? "On" : "Off")"
        }

        let appsSubtitle: String
        if let until = ab.lockedUntil, ab.isLocked(at: viewModel.now) {
            let remaining = max(0, until.timeIntervalSince(viewModel.now))
            appsSubtitle = "Commitment Lock · \(CoreGuardFormatters.formatCountdown(remaining))"
        } else if ab.focusModeEnabled {
            appsSubtitle = "Focus Mode active"
        } else {
            let blockedTotal = ab.alwaysBlockedAppIdentifiers.count + ab.blockedAppIdentifiers.count
            appsSubtitle = "\(blockedTotal) blocked · \(ab.approvedAppIdentifiers.count) approved"
        }

        return LazyVGrid(
            columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)],
            spacing: 12
        ) {
            ProtectionTile(
                title: "DNS & Firewall",
                systemImage: "network.badge.shield.half.filled",
                value: dns.hasActiveRestrictions ? dns.provider.displayName : "DNS Filtering Off",
                subtitle: dnsSubtitle,
                statusColor: dns.hasActiveRestrictions ? .green : .secondary
            ) {
                viewModel.selectedTab = .dnsPresets
            }

            ProtectionTile(
                title: "Web & Browsers",
                systemImage: "globe",
                value: webValue,
                subtitle: webSubtitle,
                statusColor: webActive ? .green : .secondary,
                secondaryActionTitle: "Browsers",
                secondaryAction: {
                    viewModel.selectedTab = .browserHardening
                }
            ) {
                viewModel.selectedTab = .webFilter
            }

            ProtectionTile(
                title: "Apps & Focus",
                systemImage: "app.badge.checkmark",
                value: ab.effectiveProtectionMode.displayTitle,
                subtitle: appsSubtitle,
                statusColor: (ab.hasActiveRestrictions || ab.focusModeEnabled || ab.isLocked(at: viewModel.now)) ? .green : .secondary
            ) {
                viewModel.selectedTab = .appBlocker
            }

            ProtectionTile(
                title: "Tamper & Cooldown",
                systemImage: "lock.shield.fill",
                value: shields.effectiveTamperProtectionTier?.displayTitle ?? "Custom Tamper",
                subtitle: cooldownSummarySubtitle,
                statusColor: shields.hasAnyTamperShieldActive ? .green : .orange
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
            return "Browsers Off"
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
            return bh.hasActiveRestrictions ? "Managed" : "Browsers Off"
        }
        return "\(count) lock\(count == 1 ? "" : "s") active"
    }

    // MARK: - Section 4: Compact Unified Recent Activity Feed

    private var recentActivityCard: some View {
        let feed = Self.buildRecentActivityFeed(
            blockedEvents: viewModel.stats.recentBlockedEvents,
            auditLog: viewModel.auditLog,
            limit: 5
        )

        return DashboardCard(padding: 18) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    Label("Recent Activity", systemImage: "clock.arrow.circlepath")
                        .font(.headline)
                    if totalBlocksCount > 0 {
                        statusCapsule("\(totalBlocksCount.formatted()) blocked", color: .secondary)
                    }
                    Spacer()
                    Button("Full Activity Log →") {
                        viewModel.selectedTab = .auditLog
                    }
                    .buttonStyle(.link)
                }

                if feed.isEmpty {
                    HStack(spacing: 10) {
                        Image(systemName: "checkmark.circle")
                            .foregroundStyle(.secondary)
                        Text("No recent blocks or policy events — CoreGuard is guarding quietly in the background.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 6)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(feed.enumerated()), id: \.element.id) { index, item in
                            if index > 0 {
                                Divider()
                                    .padding(.vertical, 8)
                            }
                            switch item {
                            case let .blockedEvent(event):
                                blockedEventRow(event)
                            case let .auditEntry(entry):
                                auditEntryRow(entry)
                            }
                        }
                    }
                }
            }
        }
    }

    private func blockedEventRow(_ event: BlockedEventRecord) -> some View {
        let iconName: String
        let iconColor: Color
        switch event.kind {
        case .processTerminated:
            iconName = "hand.raised.fill"
            iconColor = .orange
        case .keywordMatch:
            iconName = "text.magnifyingglass"
            iconColor = .red
        case .tamperAttempt:
            iconName = "shield.lefthalf.filled"
            iconColor = .purple
        }

        let lowerTarget = event.target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let isIgnorableKeyword = event.kind == .keywordMatch
            && !lowerTarget.hasPrefix("http://")
            && !lowerTarget.hasPrefix("https://")
        let approvalID = event.canApproveFromQuarantine == true
            ? CoreGuardViewModel.quarantineApprovalIdentifier(for: event)
            : nil
        let showQuarantineActions: Bool = {
            guard let approvalID else { return false }
            return !viewModel.isAppApproved(approvalID) && !viewModel.isAppPendingApproval(approvalID)
        }()

        return HStack(spacing: 10) {
            Image(systemName: iconName)
                .font(.caption.weight(.semibold))
                .foregroundStyle(iconColor)
                .frame(width: 24, height: 24)
                .background(iconColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 1) {
                Text(event.target)
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
                Text(event.reason)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            if isIgnorableKeyword {
                Button("Ignore Word") {
                    Task { await viewModel.submit(.addIgnoredKeywords([event.target])) }
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            } else if showQuarantineActions, let approvalID {
                HStack(spacing: 6) {
                    Button("Allow") {
                        Task {
                            await viewModel.submit(.approveNewApp(
                                identifier: approvalID,
                                isBrowserOrWebEngine: event.isBrowserOrWebEngine ?? false
                            ))
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)

                    Button("Review") {
                        viewModel.inspectBlockedEventInInbox(event)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }

            Text(event.timestamp.formatted(date: .omitted, time: .shortened))
                .font(.caption.monospacedDigit())
                .foregroundStyle(.tertiary)
        }
    }

    private func auditEntryRow(_ entry: AuditEntry) -> some View {
        let iconName: String
        let iconColor: Color
        switch entry.kind {
        case .tamperDefended:
            iconName = "shield.lefthalf.filled"
            iconColor = .purple
        case .overrideFailedInvalidPasscode:
            iconName = "exclamationmark.triangle"
            iconColor = .red
        case .queuedPending:
            iconName = "clock"
            iconColor = .orange
        default:
            iconName = "checkmark.circle"
            iconColor = .blue
        }

        return HStack(spacing: 10) {
            Image(systemName: iconName)
                .font(.caption.weight(.semibold))
                .foregroundStyle(iconColor)
                .frame(width: 24, height: 24)
                .background(iconColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                .accessibilityHidden(true)

            Text(entry.summary)
                .font(.subheadline)
                .lineLimit(1)

            Spacer(minLength: 8)

            if let tier = entry.tier {
                TierBadge(tier: tier)
            }

            Text(entry.timestamp.formatted(date: .omitted, time: .shortened))
                .font(.caption.monospacedDigit())
                .foregroundStyle(.tertiary)
        }
    }
}

// MARK: - Reusable Native Dashboard Components

private struct DashboardCard<Content: View>: View {
    var accentColor: Color? = nil
    var padding: CGFloat = 18
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                ZStack {
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor))
                    if let accentColor {
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .fill(
                                LinearGradient(
                                    colors: [accentColor.opacity(0.07), .clear],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                )
                            )
                    }
                }
            }
            .overlay {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(
                        (accentColor ?? Color(nsColor: .separatorColor)).opacity(accentColor != nil ? 0.28 : 0.45),
                        lineWidth: 1
                    )
            }
            .shadow(color: Color.black.opacity(0.04), radius: 6, y: 2)
    }
}

private struct ProtectionTile: View {
    let title: String
    let systemImage: String
    let value: String
    let subtitle: String
    let statusColor: Color
    var secondaryActionTitle: String? = nil
    var secondaryAction: (() -> Void)? = nil
    let action: () -> Void

    @State private var isHovered: Bool = false

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Image(systemName: systemImage)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(statusColor)
                        .accessibilityHidden(true)
                    Text(title)
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Spacer()
                    if secondaryActionTitle != nil {
                        // Reserve trailing room for the overlaid secondary button
                        Color.clear.frame(width: 68, height: 1)
                            .accessibilityHidden(true)
                    }
                    Circle()
                        .fill(statusColor)
                        .frame(width: 8, height: 8)
                        .accessibilityHidden(true)
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(value)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .monospacedDigit()
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
            }
            .overlay {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(
                        isHovered ? Color.accentColor.opacity(0.45) : Color(nsColor: .separatorColor).opacity(0.45),
                        lineWidth: 1
                    )
            }
            .shadow(color: Color.black.opacity(isHovered ? 0.08 : 0.04), radius: isHovered ? 8 : 6, y: 2)
            .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(title): \(value), \(subtitle)")
        .overlay(alignment: .topTrailing) {
            if let secondaryActionTitle, let secondaryAction {
                Button(secondaryActionTitle, action: secondaryAction)
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .padding(.top, 16)
                    .padding(.trailing, 42)
            }
        }
        .onHover { hovering in
            withAnimation(.easeInOut(duration: 0.12)) {
                isHovered = hovering
            }
        }
    }
}

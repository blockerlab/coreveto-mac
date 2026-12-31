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
    @State private var showHealthCheckSheet: Bool = false
    @State private var showUpdateOptionsPopover: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                statusHeader

                if hasNeedsAttention {
                    needsAttentionCard
                }

                recentActivityCard
            }
            .padding(24)
            .frame(maxWidth: 980, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .top)
        }
        .sheet(isPresented: $showHealthCheckSheet) {
            ProtectionHealthCheckSheet(viewModel: viewModel)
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

    private var needsInitialSetup: Bool {
        viewModel.isConnectedToDaemon && viewModel.activeShieldCount == 0
    }

    private var needsAPNSRenewal: Bool {
        viewModel.localSelfMDM.isAPNSExpiringSoon(at: viewModel.now)
    }

    private var needsAttentionCount: Int {
        var count = 0
        if viewModel.bootCircuitBreakerTripped { count += 1 }
        if needsInitialSetup { count += 1 }
        if needsAPNSRenewal { count += 1 }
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
        if needsPermissionsOrProtectorFix || !viewModel.pendingChanges.isEmpty || needsInitialSetup {
            return .orange
        }
        return .blue
    }

    // MARK: - Section 1: Compact Status Header

    private var statusHeader: some View {
        HStack(alignment: .center, spacing: 12) {
            if viewModel.isConnectedToDaemon {
                let isHealthy = !hasNeedsAttention && viewModel.activeShieldCount > 0
                let statusColor: Color = isHealthy ? .green : attentionAccentColor
                let statusTitle = isHealthy
                    ? "Protected"
                    : (viewModel.activeShieldCount == 0 ? "Setup Needed" : "Action Needed")

                Image(systemName: isHealthy ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                    .font(.title2)
                    .foregroundStyle(statusColor)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: 1) {
                    Text(statusTitle)
                        .font(.title2.weight(.semibold))
                    Text("\(viewModel.activeShieldCount)/\(viewModel.totalShieldCount) shields active")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }

                Spacer(minLength: 12)

                HStack(spacing: 8) {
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
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(Color.orange.opacity(0.12), in: Capsule())
                    }

                    let ab = viewModel.configuration.appBlocker
                    if let until = ab.lockedUntil, ab.isLocked(at: viewModel.now) {
                        let remaining = max(0, until.timeIntervalSince(viewModel.now))
                        Button {
                            viewModel.selectedTab = .focusSchedules
                        } label: {
                            Label(
                                "Commitment Locked · \(CoreGuardFormatters.formatCountdown(remaining))",
                                systemImage: "lock.fill"
                            )
                            .font(.caption.weight(.semibold).monospacedDigit())
                        }
                        .buttonStyle(.bordered)
                        .tint(.indigo)
                        .controlSize(.small)
                    } else if ab.focusModeEnabled {
                        Button {
                            viewModel.selectedTab = .focusSchedules
                        } label: {
                            Label("Focus Active", systemImage: "moon.stars.fill")
                                .font(.caption.weight(.semibold))
                        }
                        .buttonStyle(.bordered)
                        .tint(.green)
                        .controlSize(.small)
                    }

                    Button {
                        showHealthCheckSheet = true
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "checkmark.shield")
                                .foregroundStyle(.secondary)
                            Text("Verify")
                                .foregroundStyle(.primary)
                        }
                        .font(.caption.weight(.medium))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(Color(nsColor: .controlBackgroundColor), in: Capsule())
                        .overlay(Capsule().stroke(Color.secondary.opacity(0.24), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .help("Run a live 6-pillar protection health check")

                    let currentVersion = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? CoreGuardPaths.daemonVersion
                    let isStrictlyNewer: Bool = {
                        guard let latest = viewModel.appUpdateStatus?.latestVersion,
                              let latestSemver = SemanticVersion(latest),
                              let currentSemver = SemanticVersion(currentVersion)
                        else { return false }
                        return latestSemver > currentSemver
                    }()
                    if let pendingVersion = viewModel.pendingAppRelaunchVersion {
                        Button {
                            viewModel.relaunchInstalledApp()
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "arrow.clockwise.circle.fill")
                                Text("Relaunch v\(pendingVersion)")
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 5)
                            .background(Color.green, in: Capsule())
                        }
                        .buttonStyle(.plain)
                    } else if viewModel.isCheckingForUpdates {
                        HStack(spacing: 6) {
                            ProgressView()
                                .controlSize(.small)
                                .scaleEffect(0.75)
                            Text("Checking…")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 11)
                        .padding(.vertical, 5)
                        .background(Color.secondary.opacity(0.10), in: Capsule())
                        .overlay(Capsule().stroke(Color.secondary.opacity(0.22), lineWidth: 1))
                    } else if viewModel.appUpdateStatus?.updateAvailable == true,
                              isStrictlyNewer,
                              !shouldShowUpdateCard,
                              let latest = viewModel.appUpdateStatus?.latestVersion
                    {
                        Button {
                            Task { await viewModel.installVerifiedUpdate() }
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "arrow.down.circle.fill")
                                Text("Update to v\(latest)")
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 5)
                            .background(Color.accentColor, in: Capsule())
                        }
                        .buttonStyle(.plain)
                        .disabled(viewModel.isInstallingAppUpdate)
                        .help("Download, verify Ed25519 signature, and install CoreVeto v\(latest)")
                    } else if viewModel.appUpdateStatus?.updateAvailable == false
                        || (viewModel.appUpdateStatus?.latestVersion != nil && !isStrictlyNewer && viewModel.appUpdateStatus?.errorMessage == nil)
                    {
                        Button {
                            Task { await viewModel.checkForUpdates() }
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(.green)
                                Text("Up to date · v\(currentVersion)")
                                    .foregroundStyle(.primary)
                            }
                            .font(.caption.weight(.medium))
                            .padding(.horizontal, 11)
                            .padding(.vertical, 5)
                            .background(Color.green.opacity(0.10), in: Capsule())
                            .overlay(Capsule().stroke(Color.green.opacity(0.28), lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                        .disabled(viewModel.isInstallingAppUpdate)
                        .help("Click to recheck GitHub & GitLab for signed updates")
                    } else {
                        Button {
                            Task { await viewModel.checkForUpdates() }
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "arrow.triangle.2.circlepath")
                                    .foregroundStyle(.secondary)
                                Text("Check Updates · v\(currentVersion)")
                                    .foregroundStyle(.primary)
                            }
                            .font(.caption.weight(.medium))
                            .padding(.horizontal, 11)
                            .padding(.vertical, 5)
                            .background(Color(nsColor: .controlBackgroundColor), in: Capsule())
                            .overlay(Capsule().stroke(Color.secondary.opacity(0.26), lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                        .disabled(viewModel.isInstallingAppUpdate)
                        .help("Checks GitHub & GitLab for verified Ed25519-signed CoreVeto releases")
                    }

                    Button {
                        showUpdateOptionsPopover.toggle()
                    } label: {
                        Image(systemName: "chevron.down")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.secondary)
                            .frame(width: 22, height: 22)
                            .background(Color(nsColor: .controlBackgroundColor), in: Circle())
                            .overlay(Circle().stroke(Color.secondary.opacity(0.24), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .help("Update settings & auto-install")
                    .popover(isPresented: $showUpdateOptionsPopover, arrowEdge: .bottom) {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Updates · v\(currentVersion)")
                                .font(.subheadline.weight(.semibold))
                            Text("CoreVeto checks GitLab & GitHub automatically every 24 hours.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Divider()
                            Toggle(
                                "Auto-Install Verified Updates",
                                isOn: Binding(
                                    get: { viewModel.configuration.shields.autoInstallVerifiedUpdates },
                                    set: { enabled in Task { await viewModel.submit(.setAutoInstallVerifiedUpdates(enabled)) } }
                                )
                            )
                            .font(.caption)
                            Text("Silently installs Ed25519-verified releases when your Mac is idle. Defers to manual install if Accessibility would reset.")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                                .fixedSize(horizontal: false, vertical: true)
                            Divider()
                            Button {
                                showUpdateOptionsPopover = false
                                Task { await viewModel.checkForUpdates() }
                            } label: {
                                Label("Check for Updates Now", systemImage: "arrow.triangle.2.circlepath")
                                    .font(.caption)
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(viewModel.isCheckingForUpdates || viewModel.isInstallingAppUpdate)
                        }
                        .padding(12)
                        .frame(width: 270)
                    }
                }
            } else {
                Text("Dashboard")
                    .font(.title2.weight(.semibold))
                Spacer()
            }
        }
        .padding(.bottom, 2)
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
        if needsInitialSetup {
            rows.append(AnyView(initialSetupRow))
        }
        if needsAPNSRenewal {
            rows.append(AnyView(apnsRenewalRow))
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

    private var apnsRenewalRow: some View {
        let days = viewModel.localSelfMDM.apnsDaysRemaining(at: viewModel.now) ?? 0
        return HStack(spacing: 12) {
            Image(systemName: "key.radiowaves.forward.fill")
                .font(.title3)
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("Local MDM Push Certificate expires in \(max(0, days)) day\(days == 1 ? "" : "s")")
                    .font(.subheadline.weight(.semibold))
                Text("Renew soon. CoreVeto will automatically disarm Recovery Lock at ≤7 days left so your Mac is never stranded.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Manage") {
                viewModel.selectedTab = .cooldownShield
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .controlSize(.small)
        }
    }

    private var initialSetupRow: some View {
        HStack(spacing: 12) {
            Image(systemName: "shield.slash.fill")
                .font(.title3)
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("No protection shields enabled yet")
                    .font(.subheadline.weight(.semibold))
                Text("Choose a starter profile to turn on DNS, web, and tamper protection.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Quick Setup…") {
                viewModel.showQuickSetupSheet = true
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(viewModel.isBusy)
        }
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
                        ?? "CoreVeto detected repeated restarts and temporarily moved New-App Guard / heuristic browser checks to audit-only. Core DNS, firewall, and tamper shields remain active."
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
                    Text("Full Disk Access is off for CoreVeto Background Service.")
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
                    Text("Accessibility is off for CoreVeto (needed for Safari URL guard, keyword scanning, and Settings locks).")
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
                    Text("CoreVeto v\(newVer) Installed")
                        .font(.subheadline.weight(.semibold))
                    Text("Relaunch CoreVeto to load the updated app. Active shields stay enforced continuously.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if viewModel.appUpdateStatus?.state == "ManualApprovalRequired",
                          let latest = viewModel.appUpdateStatus?.latestVersion
                {
                    Text("Manual Approval Needed: CoreVeto v\(latest)")
                        .font(.subheadline.weight(.semibold))
                    Text(viewModel.appUpdateStatus?.statusMessage ?? "Auto-install paused because macOS Accessibility permission will need to be re-confirmed after updating.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if viewModel.appUpdateStatus?.updateAvailable == true,
                          let latest = viewModel.appUpdateStatus?.latestVersion
                {
                    Text("Update Available: CoreVeto v\(latest)")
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
                Button("Relaunch CoreVeto v\(newVer)") {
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

    // MARK: - Section 3: Compact Unified Recent Activity Feed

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
                    Button("Full Audit & Insights →") {
                        viewModel.selectedTab = .auditLog
                    }
                    .buttonStyle(.link)
                }

                if feed.isEmpty {
                    HStack(spacing: 10) {
                        Image(systemName: "checkmark.circle")
                            .foregroundStyle(.secondary)
                        Text("No recent blocks or policy events — CoreVeto is guarding quietly in the background.")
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

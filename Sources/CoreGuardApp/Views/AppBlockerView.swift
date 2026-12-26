import AppKit
import CorePolicy
import SwiftUI

struct AppBlockerView: View {
    private enum InboxFilter: String, CaseIterable, Identifiable {
        case all = "All"
        case actionable = "Actionable"
        case learning = "Learning"
        case activeBlocks = "Active Blocks"
        var id: Self { self }
    }

    private enum InstalledAppFilter: String, CaseIterable, Identifiable {
        case all = "All"
        case blockedOrUnapproved = "Blocked & Unapproved"
        case allowed = "Allowed"
        var id: Self { self }
    }

    @Bindable var viewModel: CoreGuardViewModel
    @State private var newAlwaysAppIdentifier: String = ""
    @State private var discoveredApps: [InstalledApplicationInfo] = []
    @State private var appSearchText: String = ""
    @State private var installedAppFilter: InstalledAppFilter = .all
    @State private var newApprovedIdentifier: String = ""
    @State private var approveIsBrowserOrEngine: Bool = false
    @State private var inboxFilter: InboxFilter = .all
    @State private var showRecentlyDismissed: Bool = false
    @State private var megaPublisherConfirmationEntry: BlockedOrQuarantinedAppEntry? = nil
    @State private var showAdvancedGuardOptions: Bool = false

    private var quarantinedApps: [QuarantinedAppItem] {
        viewModel.quarantinedApps(from: discoveredApps)
    }

    private func filteredDiscoveredApps(quarantinedByLowerID: [String: QuarantinedAppItem]) -> [InstalledApplicationInfo] {
        let query = appSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return discoveredApps.filter { app in
            if !query.isEmpty {
                let matches = app.name.localizedCaseInsensitiveContains(query)
                    || app.bundleIdentifier.localizedCaseInsensitiveContains(query)
                if !matches { return false }
            }
            guard installedAppFilter != .all else { return true }
            let status = viewModel.installedAppStatus(for: app, quarantinedByLowerID: quarantinedByLowerID)
            switch installedAppFilter {
            case .all:
                return true
            case .blockedOrUnapproved:
                switch status {
                case .alwaysBlocked, .browserBlocked, .quarantinedPendingApproval, .quarantined, .focusOrScheduleBlocked:
                    return true
                case .protected, .allowedBrowser, .systemApp, .approved, .allowed:
                    return false
                }
            case .allowed:
                switch status {
                case .protected, .allowedBrowser, .systemApp, .approved, .allowed:
                    return true
                case .alwaysBlocked, .browserBlocked, .quarantinedPendingApproval, .quarantined, .focusOrScheduleBlocked:
                    return false
                }
            }
        }
    }

    var body: some View {
        let currentQuarantined = quarantinedApps
        let quarantinedByLowerID = Dictionary(
            uniqueKeysWithValues: currentQuarantined.map { ($0.bundleIdentifier.lowercased(), $0) }
        )
        let matchingDiscoveredApps = filteredDiscoveredApps(quarantinedByLowerID: quarantinedByLowerID)
        let visibleDiscoveredApps = Array(matchingDiscoveredApps.prefix(appSearchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && installedAppFilter == .all ? 15 : 40))

        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("App Protection & Blocker")
                    .font(.title2.bold())

                if viewModel.bootCircuitBreakerTripped {
                    GroupBox {
                        HStack(spacing: 12) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.title3)
                                .foregroundStyle(.orange)
                            VStack(alignment: .leading, spacing: 3) {
                                Text("Safe Mode Fallback Active (New-App Guard Paused to Protect Stability)")
                                    .font(.subheadline.weight(.semibold))
                                Text((viewModel.bootCircuitBreakerReason ?? "Repeated boot or desktop process instability detected.") + " Core DNS, Firewall, Anti-Tamper, and explicit blocks remain 100% enforced.")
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

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            PolicySectionHeader(
                                "App & Binary Protection",
                                systemImage: "app.badge.checkmark",
                                help: PolicyHelpContent(
                                    title: "App & Binary Protection",
                                    summary: "Choose how CoreVeto protects your Mac from newly downloaded apps and scripts. Smart Protection works right away without breaking existing apps or SafeSelfUpdate updaters; Strict Lockdown restricts launches to approved apps only.",
                                    howToUse: "• Off: only blocks apps you explicitly list plus tampered binaries.\n• Smart Protection (Recommended): snapshots existing apps cleanly, permits trusted self-updaters (SafeSelfUpdate), and quarantines newly downloaded unknown apps.\n• Strict Lockdown: requires explicit approval or Trust Rules for any non-system app.\n• Install New App ▾: open a temporary 15/30/60m install window that registers newly installed signed apps when closed.",
                                    cooldownNote: "Critical Shield — stepping down waits out Critical Minimum Delay and obeys Commitment Lock."
                                )
                            )
                            Spacer()
                            if viewModel.isInstallWindowActive {
                                Button("Close Install Window & Register Apps") {
                                    Task { await viewModel.endInstallWindowEarly() }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.orange)
                                .controlSize(.small)
                            } else {
                                Menu("Install New App") {
                                    Button("15 Minutes") {
                                        let baseline = Set(discoveredApps.map(\.bundleIdentifier))
                                        Task { await viewModel.requestInstallWindow(minutes: 15, baselineBundleIDs: baseline) }
                                    }
                                    Button("30 Minutes") {
                                        let baseline = Set(discoveredApps.map(\.bundleIdentifier))
                                        Task { await viewModel.requestInstallWindow(minutes: 30, baselineBundleIDs: baseline) }
                                    }
                                    Button("60 Minutes") {
                                        let baseline = Set(discoveredApps.map(\.bundleIdentifier))
                                        Task { await viewModel.requestInstallWindow(minutes: 60, baselineBundleIDs: baseline) }
                                    }
                                }
                                .menuStyle(.borderedButton)
                                .controlSize(.small)
                                .disabled(!viewModel.canStartInstallWindow)
                            }
                        }

                        if let installStatus = viewModel.installWindowRemainingText {
                            HStack(spacing: 8) {
                                Image(systemName: "clock.badge.checkmark")
                                    .foregroundStyle(.orange)
                                Text(installStatus)
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.orange)
                            }
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                        }

                        Text("Smart Protection works on day 1 without breaking existing apps or SafeSelfUpdate updates. Unknown apps stay blocked until approved.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        ForEach(AppProtectionMode.allCases, id: \.self) { mode in
                            let isSelected = viewModel.effectiveAppProtectionMode == mode
                            let showScopePicker = mode == .smartProtection
                                && (viewModel.effectiveAppProtectionMode == .smartProtection || viewModel.effectiveAppProtectionMode == .off)
                            VStack(alignment: .leading, spacing: 8) {
                                Button {
                                    let baseline = Set(discoveredApps.map(\.bundleIdentifier))
                                    Task { await viewModel.setAppProtectionMode(mode, baselineApprovedApps: baseline) }
                                } label: {
                                    HStack(alignment: .top, spacing: 10) {
                                        Image(systemName: isSelected ? "largecircle.fill.circle" : "circle")
                                            .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                                            .padding(.top, 2)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(mode.displayTitle)
                                                .font(.subheadline.weight(.semibold))
                                                .foregroundStyle(.primary)
                                            Text(mode.shortDescription)
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                                .fixedSize(horizontal: false, vertical: true)
                                        }
                                        Spacer()
                                    }
                                }
                                .buttonStyle(.plain)

                                if showScopePicker {
                                    VStack(alignment: .leading, spacing: 4) {
                                        Picker(
                                            "Smart Protection Scope",
                                            selection: Binding(
                                                get: { viewModel.smartQuarantineScope },
                                                set: { scope in
                                                    Task { await viewModel.setSmartQuarantineScope(scope) }
                                                }
                                            )
                                        ) {
                                            ForEach(SmartQuarantineScope.allCases, id: \.self) { scope in
                                                Text(scope.displayTitle).tag(scope)
                                            }
                                        }
                                        .pickerStyle(.segmented)
                                        .labelsHidden()

                                        Text(
                                            viewModel.effectiveAppProtectionMode == .off
                                                ? "\(viewModel.smartQuarantineScope.shortDescription) Select scope, then click Smart Protection above to enable."
                                                : viewModel.smartQuarantineScope.shortDescription
                                        )
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                    }
                                    .padding(.leading, 26)
                                }
                            }
                            .padding(9)
                            .background(isSelected ? Color.accentColor.opacity(0.1) : Color.secondary.opacity(0.05))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                        }

                        Divider()
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("Developer Workspaces (Opt-In)")
                                    .font(.subheadline.weight(.semibold))
                                Spacer()
                                Button("Add Build Folder...") {
                                    chooseDeveloperWorkspaceFolder()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            Text("Allows your own unsigned non-quarantined builds inside explicit project folders (e.g. ~/Projects/my-app) without weakening blocks on downloaded or quarantined files.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)

                            if viewModel.developerWorkspaces.isEmpty {
                                Text("No Developer Workspaces configured.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                ForEach(viewModel.developerWorkspaces) { ws in
                                    HStack(spacing: 8) {
                                        Image(systemName: "folder.badge.gearshape")
                                            .foregroundStyle(.blue)
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text(ws.displayName)
                                                .font(.caption.weight(.semibold))
                                            Text(ws.folderPath)
                                                .font(.caption2.monospaced())
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        Button("Remove", role: .destructive) {
                                            Task { await viewModel.removeDeveloperWorkspace(id: ws.id) }
                                        }
                                        .buttonStyle(.borderless)
                                        .controlSize(.small)
                                    }
                                    .padding(6)
                                    .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                                }
                            }
                        }

                        if viewModel.configuration.appBlocker.newAppGuardMode != .off || !viewModel.appInbox.isEmpty || !currentQuarantined.isEmpty {
                            Divider()
                            let filteredInbox = filteredInboxEntries()
                            let learningEntries = viewModel.appInbox.filter { $0.wasDryRunAudit && $0.isReversibleViaAllow }
                            let totalInboxBadgeCount = viewModel.appInbox.count + unloggedOnDiskQuarantined(currentQuarantined).count

                            HStack(spacing: 8) {
                                Label(
                                    "Unified App Inbox (\(totalInboxBadgeCount))",
                                    systemImage: "tray.full.fill"
                                )
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(totalInboxBadgeCount == 0 ? Color.primary : Color.orange)

                                Spacer()

                                Picker("Filter", selection: $inboxFilter) {
                                    ForEach(InboxFilter.allCases) { filter in
                                        Text(filter.rawValue).tag(filter)
                                    }
                                }
                                .pickerStyle(.segmented)
                                .labelsHidden()
                                .frame(maxWidth: 320)

                                Button("Rescan") {
                                    loadInstalledApps()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }

                            if !filteredInbox.isEmpty || !viewModel.appInbox.isEmpty {
                                Text("Allow trusted apps, or click **Keep Blocked** to clear the inbox. Cleared apps stay blocked and can be allowed anytime from **Installed Apps** below, **Recently Dismissed**, or **Activity & Insights**.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }

                            if viewModel.configuration.appBlocker.newAppGuardMode == .auditLearning && !learningEntries.isEmpty {
                                HStack(spacing: 8) {
                                    Text("\(learningEntries.count) learning app(s)/tool(s) ready for zero-delay approval:")
                                        .font(.caption.weight(.medium))
                                    Spacer()
                                    Button("Approve All Learning (\(learningEntries.count))") {
                                        Task {
                                            await viewModel.applyLearningInboxBatch(
                                                groupKeys: learningEntries.map(\.groupKey),
                                                promoteToMode: nil
                                            )
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)

                                    Button("Approve All & Switch to Quarantine") {
                                        Task {
                                            await viewModel.applyLearningInboxBatch(
                                                groupKeys: learningEntries.map(\.groupKey),
                                                promoteToMode: .delayBeforeLaunch
                                            )
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.small)
                                }
                                .padding(8)
                                .background(Color.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                            }

                            if viewModel.configuration.appBlocker.newAppGuardMode == .lockCompletely {
                                HStack(spacing: 10) {
                                    Image(systemName: "lock.fill")
                                        .foregroundStyle(.orange)
                                    Text("Approvals are frozen while New-App Guard is set to Lock All New Apps Completely. Switch to Smart Quarantine (Delay) to allow apps below.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Button("Switch to Quarantine (Delay)") {
                                        let baseline = Set(discoveredApps.map(\.bundleIdentifier))
                                        Task {
                                            await viewModel.submit(
                                                .setNewAppGuardMode(.delayBeforeLaunch, baselineApprovedApps: baseline)
                                            )
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                                .padding(8)
                                .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
                            }

                            let diskOnlyQuarantined = (inboxFilter == .all || inboxFilter == .actionable)
                                ? unloggedOnDiskQuarantined(currentQuarantined)
                                : []

                            if filteredInbox.isEmpty && diskOnlyQuarantined.isEmpty {
                                Text("No apps waiting in the Unified App Inbox. Blocked or Audit Learning apps and dev tools appear here with 1-click Signed App, Tool Folder, and Publisher approvals.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                VStack(alignment: .leading, spacing: 8) {
                                    ForEach(filteredInbox) { entry in
                                        unifiedInboxCard(entry)
                                    }
                                    ForEach(diskOnlyQuarantined) { item in
                                        onDiskQuarantineRow(item)
                                    }
                                }
                            }

                            if !viewModel.recentlyDismissedInboxApps.isEmpty {
                                ClickableDisclosureGroup(
                                    isExpanded: $showRecentlyDismissed,
                                    content: {
                                        VStack(alignment: .leading, spacing: 6) {
                                            ForEach(viewModel.recentlyDismissedInboxApps) { dismissed in
                                                HStack(spacing: 8) {
                                                    VStack(alignment: .leading, spacing: 1) {
                                                        Text(dismissed.displayName)
                                                            .font(.caption.weight(.semibold))
                                                        Text(dismissed.ruleExplanation)
                                                            .font(.caption2)
                                                            .foregroundStyle(.secondary)
                                                            .lineLimit(1)
                                                    }
                                                    Spacer()
                                                    if dismissed.isReversibleViaAllow && viewModel.configuration.appBlocker.newAppGuardMode != .lockCompletely {
                                                        Button("Allow") {
                                                            Task {
                                                                await viewModel.approveInboxApp(dismissed, scope: dismissed.recommendedAllowScope)
                                                            }
                                                        }
                                                        .buttonStyle(.bordered)
                                                        .controlSize(.mini)
                                                    } else if let tabKey = dismissed.deepLinkTab {
                                                        Button("Rules") {
                                                            viewModel.openDeepLinkTab(tabKey)
                                                        }
                                                        .buttonStyle(.bordered)
                                                        .controlSize(.mini)
                                                    }
                                                }
                                                .padding(.vertical, 2)
                                            }
                                        }
                                        .padding(.top, 4)
                                    },
                                    label: {
                                        Text("Recently Dismissed (\(viewModel.recentlyDismissedInboxApps.count))")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.secondary)
                                    }
                                )
                            }

                            Divider()
                            DisclosureGroup("Advanced & Legacy App Guard Controls", isExpanded: $showAdvancedGuardOptions) {
                                VStack(alignment: .leading, spacing: 10) {
                                    Text("Low-Level 4-Mode Switch (Audit Learning / Delay / Lock)")
                                        .font(.caption.weight(.semibold))
                                    ForEach(NewAppGuardMode.allCases, id: \.self) { mode in
                                        let isSelected = viewModel.configuration.appBlocker.newAppGuardMode == mode
                                        HStack(spacing: 6) {
                                            Button {
                                                let baseline = Set(discoveredApps.map(\.bundleIdentifier))
                                                Task { await viewModel.submit(.setNewAppGuardMode(mode, baselineApprovedApps: baseline)) }
                                            } label: {
                                                HStack {
                                                    Image(systemName: isSelected ? "largecircle.fill.circle" : "circle")
                                                        .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                                                    VStack(alignment: .leading, spacing: 2) {
                                                        Text(mode.displayName)
                                                            .font(.caption.weight(.semibold))
                                                            .foregroundStyle(.primary)
                                                        Text(mode.summary)
                                                            .font(.caption2)
                                                            .foregroundStyle(.secondary)
                                                    }
                                                    Spacer()
                                                }
                                            }
                                            .buttonStyle(.plain)
                                            PolicyHelpButton(content: newAppGuardHelp(mode))
                                        }
                                        .padding(6)
                                        .background(isSelected ? Color.accentColor.opacity(0.08) : Color.secondary.opacity(0.04))
                                        .clipShape(RoundedRectangle(cornerRadius: 6))
                                    }

                                    if viewModel.configuration.appBlocker.newAppGuardMode == .auditLearning {
                                        HStack(spacing: 10) {
                                            Image(systemName: "sparkles.rectangle.stack")
                                                .foregroundStyle(.blue)
                                            Text(viewModel.auditLearningStatusText() ?? "Audit Learning Active")
                                                .font(.caption.weight(.semibold))
                                            Spacer()
                                            Picker("Learning Window", selection: Binding(
                                                get: { viewModel.configuration.appBlocker.auditLearningWindowPreset },
                                                set: { preset in Task { await viewModel.setAuditLearningWindowPreset(preset) } }
                                            )) {
                                                ForEach(AuditLearningWindowPreset.allCases, id: \.self) { preset in
                                                    Text(preset.displayName).tag(preset)
                                                }
                                            }
                                            .labelsHidden()
                                            .frame(width: 190)
                                        }
                                    }

                                    if !viewModel.appTrustRules.isEmpty {
                                        Divider()
                                        DisclosureGroup("Structured Trust Rules (\(viewModel.appTrustRules.count))") {
                                            VStack(alignment: .leading, spacing: 6) {
                                                ForEach(viewModel.appTrustRules) { rule in
                                                    HStack(spacing: 8) {
                                                        Text(rule.scope.displayName)
                                                            .font(.caption2.weight(.semibold))
                                                            .padding(.horizontal, 6)
                                                            .padding(.vertical, 2)
                                                            .background(Color.green.opacity(0.14), in: Capsule())
                                                        VStack(alignment: .leading, spacing: 1) {
                                                            Text(rule.displayName)
                                                                .font(.caption.weight(.semibold))
                                                            Text(rule.value)
                                                                .font(.caption2.monospaced())
                                                                .foregroundStyle(.secondary)
                                                        }
                                                        Spacer()
                                                        if viewModel.configuration.isProtectedFromBlocking(rule.value) {
                                                            Text("Protected")
                                                                .font(.caption2)
                                                                .foregroundStyle(.secondary)
                                                        } else {
                                                            Button("Revoke", role: .destructive) {
                                                                Task { await viewModel.removeAppTrustRule(id: rule.id) }
                                                            }
                                                            .buttonStyle(.borderless)
                                                            .controlSize(.small)
                                                        }
                                                    }
                                                    .padding(.vertical, 2)
                                                }
                                            }
                                            .padding(.top, 4)
                                        }
                                        .font(.caption.weight(.semibold))
                                    }

                                    Divider()
                                    Text("Approved Baseline Apps (\(viewModel.configuration.appBlocker.approvedAppIdentifiers.count))")
                                        .font(.caption.weight(.semibold))

                                    HStack {
                                        TextField("Manual bundle ID (e.g., llc.turing.CrystalFetch)", text: $newApprovedIdentifier)
                                            .textFieldStyle(.roundedBorder)
                                        Toggle("Browser / Web Engine", isOn: $approveIsBrowserOrEngine)
                                            .toggleStyle(.checkbox)
                                        Button("Choose .app...") {
                                            chooseAppForApproval()
                                        }
                                        .buttonStyle(.bordered)
                                        Button("Allow App") {
                                            let id = newApprovedIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
                                            guard !id.isEmpty else { return }
                                            newApprovedIdentifier = ""
                                            Task { await viewModel.submit(.approveNewApp(identifier: id, isBrowserOrWebEngine: approveIsBrowserOrEngine)) }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .disabled(
                                            newApprovedIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                                || viewModel.configuration.appBlocker.newAppGuardMode == .lockCompletely
                                        )
                                    }

                                    if !viewModel.configuration.appBlocker.approvedAppIdentifiers.isEmpty {
                                        DisclosureGroup("View & Revoke Approved Apps (\(viewModel.configuration.appBlocker.approvedAppIdentifiers.count))") {
                                            VStack(alignment: .leading, spacing: 4) {
                                                ForEach(viewModel.configuration.appBlocker.approvedAppIdentifiers.sorted(), id: \.self) { app in
                                                    let isProtected = viewModel.configuration.isProtectedFromBlocking(app)
                                                    HStack {
                                                        Text(app)
                                                            .font(.caption.monospaced())
                                                        Spacer()
                                                        if isProtected {
                                                            Text("Protected")
                                                                .font(.caption2)
                                                                .foregroundStyle(.secondary)
                                                        } else {
                                                            Button("Revoke", role: .destructive) {
                                                                Task { await viewModel.submit(.revokeApprovedApp(identifier: app)) }
                                                            }
                                                            .buttonStyle(.borderless)
                                                            .controlSize(.small)
                                                        }
                                                    }
                                                }
                                            }
                                            .padding(.top, 4)
                                        }
                                        .font(.caption.weight(.medium))
                                    }
                                }
                                .padding(.top, 6)
                            }
                            .font(.subheadline.weight(.semibold))
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Always-Blocked Applications (24/7 — \(viewModel.configuration.appBlocker.alwaysBlockedAppIdentifiers.count))",
                            systemImage: "xmark.app.fill",
                            help: PolicyHelpContent(
                                title: "Always-Blocked Applications (24/7)",
                                summary: "Terminates listed apps immediately whenever CoreVeto runs — even when Focus Mode and Daily Schedules are turned OFF.",
                                howToUse: "Enter a bundle ID or app name, pick any app from the list below, or choose a .app bundle / binary executable from disk (using a .app bundle pins its Bundle ID so renaming the app cannot bypass it).",
                                cooldownNote: "Blocking is immediate; removing an app waits out Standard Delay."
                            )
                        )
                        HStack {
                            TextField("App name or bundle ID (e.g., HandBrake or fr.handbrake.HandBrake)", text: $newAlwaysAppIdentifier)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(addCustomAlwaysApp)
                            Button("Block 24/7", action: addCustomAlwaysApp)
                                .buttonStyle(.borderedProminent)
                                .disabled(newAlwaysAppIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            Button("Choose .app or Binary Executable...") {
                                chooseAppOrBinaryForAlwaysBlock()
                            }
                            .buttonStyle(.bordered)
                        }

                        if viewModel.configuration.appBlocker.alwaysBlockedAppIdentifiers.isEmpty {
                            Text("No applications set to always-blocked (24/7).")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(viewModel.configuration.appBlocker.alwaysBlockedAppIdentifiers.sorted(), id: \.self) { app in
                                HStack {
                                    Text(app)
                                        .font(.body.monospaced())
                                    Spacer()
                                    Button("Remove", role: .destructive) {
                                        Task { await viewModel.submit(.removeAlwaysBlockedApps([app])) }
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        }

                        Divider()

                        Text("Installed Applications (Live Status, Allow & Block 24/7)")
                            .font(.subheadline.weight(.semibold))
                        HStack(spacing: 8) {
                            TextField("Search installed Applications by name or bundle ID...", text: $appSearchText)
                                .textFieldStyle(.roundedBorder)
                            Picker("Filter", selection: $installedAppFilter) {
                                ForEach(InstalledAppFilter.allCases) { filter in
                                    Text(filter.rawValue).tag(filter)
                                }
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .frame(maxWidth: 320)
                            Button("Rescan") {
                                loadInstalledApps()
                            }
                            .buttonStyle(.bordered)
                        }

                        if visibleDiscoveredApps.isEmpty {
                            Text("No matching applications discovered.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(visibleDiscoveredApps) { app in
                                let status = viewModel.installedAppStatus(
                                    for: app,
                                    quarantinedByLowerID: quarantinedByLowerID
                                )
                                let badgeColor = statusBadgeColor(for: status)
                                HStack(spacing: 10) {
                                    if FileManager.default.fileExists(atPath: app.bundlePath) {
                                        Image(nsImage: NSWorkspace.shared.icon(forFile: app.bundlePath))
                                            .resizable()
                                            .frame(width: 24, height: 24)
                                    } else {
                                        Image(systemName: "app.fill")
                                            .font(.title3)
                                            .foregroundStyle(.secondary)
                                            .frame(width: 24, height: 24)
                                    }

                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(app.name)
                                                .font(.subheadline.weight(.medium))
                                            Text(status.badgeLabel)
                                                .font(.caption2.weight(.semibold))
                                                .foregroundStyle(badgeColor)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(badgeColor.opacity(0.14), in: Capsule())
                                        }
                                        Text(app.bundleIdentifier)
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                        if let detail = status.detailText {
                                            Text(detail)
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    Spacer()
                                    installedAppActionButtons(for: app, status: status)
                                }
                                .padding(.vertical, 2)
                            }

                            if matchingDiscoveredApps.count > visibleDiscoveredApps.count {
                                Text("Showing \(visibleDiscoveredApps.count) of \(matchingDiscoveredApps.count) applications — type in search above to narrow results.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    HStack {
                        Image(systemName: "timer")
                            .font(.title3)
                            .foregroundStyle(Color.accentColor)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Focus Sessions, Daily Schedules & Break Allowances")
                                .font(.subheadline.weight(.semibold))
                            Text("Configure time-boxed Focus blocks, recurring daily curfews, scheduled Internet Blackouts, and daily break budgets in Focus & Schedules.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Open Focus & Schedules →") {
                            viewModel.selectedTab = .focusSchedules
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(.vertical, 4)
                }
            }
            .padding()
        }
        .onAppear {
            loadInstalledApps()
        }
        .alert(
            "Trust Mega-Publisher Team ID?",
            isPresented: Binding(
                get: { megaPublisherConfirmationEntry != nil },
                set: { shown in if !shown { megaPublisherConfirmationEntry = nil } }
            ),
            presenting: megaPublisherConfirmationEntry
        ) { entry in
            Button("Trust Entire Publisher", role: .destructive) {
                megaPublisherConfirmationEntry = nil
                Task {
                    await viewModel.approveInboxApp(entry, scope: .developerTeamID, confirmedMegaPublisher: true)
                }
            }
            Button("Cancel", role: .cancel) {
                megaPublisherConfirmationEntry = nil
            }
        } message: { entry in
            Text("Team ID \(entry.teamIdentifier ?? "unknown") belongs to a major publisher whose certificate signs many different apps and tools. Prefer 'Allow App (Signed)' or 'Trust Folder' unless you want to trust every app from this publisher.")
        }
    }

    private func statusBadgeColor(for status: InstalledAppEffectiveStatus) -> Color {
        switch status {
        case .protected, .approved, .allowedBrowser:
            return .green
        case .alwaysBlocked, .browserBlocked:
            return .red
        case .quarantinedPendingApproval:
            return .blue
        case let .quarantined(blockedAt, _, _):
            return blockedAt != nil ? .red : .orange
        case .focusOrScheduleBlocked:
            return .purple
        case .systemApp, .allowed:
            return .secondary
        }
    }

    @ViewBuilder
    private func installedAppActionButtons(
        for app: InstalledApplicationInfo,
        status: InstalledAppEffectiveStatus
    ) -> some View {
        switch status {
        case .protected:
            EmptyView()
        case let .alwaysBlocked(matchedIdentifier):
            Button("Remove", role: .destructive) {
                Task { await viewModel.submit(.removeAlwaysBlockedApps([matchedIdentifier])) }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        case .browserBlocked:
            HStack(spacing: 6) {
                Button("Browser Guard") {
                    viewModel.selectedTab = .browserHardening
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                Button("Block 24/7") {
                    Task { await viewModel.submit(.addAlwaysBlockedApps([app.bundleIdentifier])) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        case .quarantinedPendingApproval:
            HStack(spacing: 6) {
                Button("View Cooldown") {
                    viewModel.selectedTab = .cooldownShield
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                Button("Block 24/7") {
                    Task { await viewModel.submit(.addAlwaysBlockedApps([app.bundleIdentifier])) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        case let .quarantined(_, isBrowserOrWebEngine, _):
            HStack(spacing: 6) {
                Button("Allow App") {
                    Task {
                        await viewModel.submit(
                            .approveNewApp(
                                identifier: app.bundleIdentifier,
                                isBrowserOrWebEngine: isBrowserOrWebEngine
                            )
                        )
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(viewModel.configuration.appBlocker.newAppGuardMode == .lockCompletely)

                Button("Block 24/7") {
                    Task { await viewModel.submit(.addAlwaysBlockedApps([app.bundleIdentifier])) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        case .focusOrScheduleBlocked, .allowedBrowser, .systemApp, .approved, .allowed:
            Button("Block 24/7") {
                Task { await viewModel.submit(.addAlwaysBlockedApps([app.bundleIdentifier])) }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
        }
    }

    private func chooseAppForApproval() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.title = "Choose Newly Installed Application (.app) to Allow"
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }

        if url.pathExtension.lowercased() == "app",
           let bundle = Bundle(url: url),
           let bundleID = bundle.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
           !bundleID.isEmpty
        {
            let matched = discoveredApps.first { $0.bundleIdentifier.caseInsensitiveCompare(bundleID) == .orderedSame }
            newApprovedIdentifier = bundleID
            approveIsBrowserOrEngine = (matched?.declaresHTTPHandler == true) || (matched?.hasEmbeddedWebEngine == true)
        } else {
            newApprovedIdentifier = url.deletingPathExtension().lastPathComponent
        }
    }

    private func chooseDeveloperWorkspaceFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.title = "Choose Developer Workspace Folder (e.g. ~/Projects/my-app)"
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let path = url.path
        let display = url.lastPathComponent
        Task { await viewModel.addDeveloperWorkspace(folderPath: path, displayName: display) }
    }

    private func chooseAppOrBinaryForAlwaysBlock() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false
        panel.title = "Choose Application (.app) or Binary Executable to Block 24/7"
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        guard panel.runModal() == .OK else { return }

        var targets: [String] = []
        for url in panel.urls {
            if url.pathExtension.lowercased() == "app",
               let bundle = Bundle(url: url),
               let bundleID = bundle.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
               !bundleID.isEmpty
            {
                targets.append(bundleID)
            } else {
                let name = url.lastPathComponent.trimmingCharacters(in: .whitespacesAndNewlines)
                if !name.isEmpty {
                    targets.append(name)
                }
            }
        }
        guard !targets.isEmpty else { return }
        Task { await viewModel.submit(.addAlwaysBlockedApps(targets)) }
    }

    private func addCustomAlwaysApp() {
        let app = newAlwaysAppIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !app.isEmpty else { return }
        newAlwaysAppIdentifier = ""
        Task { await viewModel.submit(.addAlwaysBlockedApps([app])) }
    }

    private func loadInstalledApps() {
        Task.detached(priority: .utility) {
            let apps = CoreGuardViewModel.scanInstalledApplications()
            await MainActor.run {
                discoveredApps = apps
            }
        }
    }

    private func filteredInboxEntries() -> [BlockedOrQuarantinedAppEntry] {
        switch inboxFilter {
        case .all:
            return viewModel.appInbox
        case .actionable:
            return viewModel.appInbox.filter(\.isReversibleViaAllow)
        case .learning:
            return viewModel.appInbox.filter(\.wasDryRunAudit)
        case .activeBlocks:
            return viewModel.appInbox.filter { !$0.wasDryRunAudit }
        }
    }

    private func unloggedOnDiskQuarantined(_ items: [QuarantinedAppItem]) -> [QuarantinedAppItem] {
        let inboxIDs = Set(viewModel.appInbox.compactMap { ($0.signingIdentifier ?? $0.bundleIdentifier)?.lowercased() })
        let inboxNames = Set(viewModel.appInbox.map { $0.displayName.lowercased() })
        return items.filter { item in
            let idLower = item.bundleIdentifier.lowercased()
            return !inboxIDs.contains(idLower) && !inboxNames.contains(item.displayName.lowercased())
        }
    }

    @ViewBuilder
    private func unifiedInboxCard(_ entry: BlockedOrQuarantinedAppEntry) -> some View {
        let isHighlighted = viewModel.highlightedInboxGroupKey?.lowercased() == entry.groupKey.lowercased()
        let isPending = viewModel.isInboxEntryPendingApproval(entry)
        let isLockedCompletely = viewModel.configuration.appBlocker.newAppGuardMode == .lockCompletely
        let isLearningMode = viewModel.configuration.appBlocker.newAppGuardMode == .auditLearning
        let isOffMode = viewModel.configuration.appBlocker.newAppGuardMode == .off
        let blocksEmbeddedWeb = viewModel.configuration.browserHardening.blockEmbeddedWebViewApps
        let isCommittedLock = viewModel.configuration.appBlocker.isLocked(at: viewModel.now)
        let activeDelay = activeDelayForEntry(entry)
        let isReadyNow = (entry.wasDryRunAudit && isLearningMode && !entry.isBrowserOrWebEngine)
            || (isOffMode && !entry.isBrowserOrWebEngine && !blocksEmbeddedWeb)
            || (activeDelay == 0 && !isCommittedLock)

        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 10) {
                if FileManager.default.fileExists(atPath: entry.sampleExecutablePath) {
                    Image(nsImage: NSWorkspace.shared.icon(forFile: entry.sampleExecutablePath))
                        .resizable()
                        .frame(width: 30, height: 30)
                } else {
                    Image(systemName: entry.wasDryRunAudit ? "eye.circle.fill" : "exclamationmark.shield.fill")
                        .font(.title2)
                        .foregroundStyle(entry.wasDryRunAudit ? .blue : .orange)
                        .frame(width: 30, height: 30)
                }

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(entry.displayName)
                            .font(.subheadline.weight(.semibold))
                        Text(entry.ruleBadge)
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(entry.wasDryRunAudit ? .blue : (entry.isReversibleViaAllow ? .orange : .red))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(
                                (entry.wasDryRunAudit ? Color.blue : (entry.isReversibleViaAllow ? Color.orange : Color.red)).opacity(0.14),
                                in: Capsule()
                            )
                        if entry.hitCount > 1 {
                            Text("×\(entry.hitCount)")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.14), in: Capsule())
                        }
                        Text(signaturePillLabel(for: entry))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.12), in: Capsule())
                        Text(entry.lastSeenAt.formatted(.relative(presentation: .named)))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }

                    Text(entry.sampleExecutablePath)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)

                    if let parentName = entry.parentDisplayName, !parentName.isEmpty {
                        Text("Launched by: \(parentName)")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.secondary)
                    }

                    if !entry.isReversibleViaAllow && !entry.reasonTag.isEmpty && entry.reasonTag != entry.ruleBadge {
                        Text("Trigger: \(entry.reasonTag)")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.red)
                    }

                    Text(entry.ruleExplanation)
                        .font(.caption2)
                        .foregroundStyle(.secondary)

                    if let shadowWarning = entry.shadowedByExplicitRuleWarning {
                        Text(shadowWarning)
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.orange)
                    }

                    if !entry.helperExecutablePaths.isEmpty {
                        DisclosureGroup("Observed Helper Binaries (\(entry.helperExecutablePaths.count))") {
                            VStack(alignment: .leading, spacing: 2) {
                                ForEach(entry.helperExecutablePaths, id: \.self) { helper in
                                    Text(helper)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.top, 2)
                        }
                        .font(.caption2.weight(.medium))
                    }
                }

                Spacer()
            }

            HStack(spacing: 8) {
                if entry.isReversibleViaAllow {
                    if isPending {
                        Text("Pending Cooldown")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.blue)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(.blue.opacity(0.14), in: Capsule())
                        Button("View") {
                            viewModel.selectedTab = .cooldownShield
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    } else {
                        Text(readinessLabel(for: entry, isReadyNow: isReadyNow))
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(isReadyNow ? .green : .secondary)

                        Spacer()

                        Button(entry.recommendedAllowScope == .bundleOrSigningID ? "Allow App (Signed)" : "Allow Exact Binary") {
                            Task {
                                await viewModel.approveInboxApp(entry, scope: entry.recommendedAllowScope)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(isLockedCompletely)

                        if entry.canTrustInstallFolder, let root = entry.installFolderRoot {
                            Button("Trust Folder") {
                                Task {
                                    await viewModel.approveInboxApp(entry, scope: .installFolder)
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(isLockedCompletely)
                            .help("Allow executables inside dedicated folder: \(root)")
                        }

                        if entry.isTrustedSigningAuthority, let teamID = entry.teamIdentifier, !teamID.isEmpty {
                            Button("Trust Publisher") {
                                if entry.requiresMegaPublisherWarning {
                                    megaPublisherConfirmationEntry = entry
                                } else {
                                    Task {
                                        await viewModel.approveInboxApp(entry, scope: .developerTeamID, confirmedMegaPublisher: false)
                                    }
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(isLockedCompletely)
                            .help("Trust all signed apps by Team ID \(teamID)")
                        }
                    }
                } else {
                    Spacer()
                    if let tabKey = entry.deepLinkTab {
                        Button("Open Rule Settings") {
                            viewModel.openDeepLinkTab(tabKey)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                Button(entry.isReversibleViaAllow ? "Keep Blocked" : "Clear Notice") {
                    Task { await viewModel.dismissInboxApp(entry) }
                }
                .buttonStyle(.borderless)
                .controlSize(.small)
                .foregroundStyle(.secondary)
            }
        }
        .padding(10)
        .background(
            (entry.wasDryRunAudit ? Color.blue.opacity(0.06) : (entry.isReversibleViaAllow ? Color.orange.opacity(0.06) : Color.red.opacity(0.06))),
            in: RoundedRectangle(cornerRadius: 8)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(isHighlighted ? Color.accentColor : Color.clear, lineWidth: 1.5)
        )
    }

    @ViewBuilder
    private func onDiskQuarantineRow(_ item: QuarantinedAppItem) -> some View {
        HStack(spacing: 10) {
            if let path = item.bundlePath, FileManager.default.fileExists(atPath: path) {
                Image(nsImage: NSWorkspace.shared.icon(forFile: path))
                    .resizable()
                    .frame(width: 28, height: 28)
            } else {
                Image(systemName: "app.badge.fill")
                    .font(.title3)
                    .foregroundStyle(.orange)
                    .frame(width: 28, height: 28)
            }

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(item.displayName)
                        .font(.subheadline.weight(.semibold))
                    Text("Installed · Unapproved")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.orange)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.orange.opacity(0.14), in: Capsule())
                    Text(item.isBrowserOrWebEngine ? "Critical Delay • Web/Browser" : "Standard Delay")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.12), in: Capsule())
                }
                Text(item.bundleIdentifier)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }

            Spacer()

            if item.isPendingApproval {
                Button("View Cooldown") {
                    viewModel.selectedTab = .cooldownShield
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            } else {
                Button("Allow App") {
                    Task {
                        await viewModel.submit(
                            .approveNewApp(
                                identifier: item.bundleIdentifier,
                                isBrowserOrWebEngine: item.isBrowserOrWebEngine
                            )
                        )
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(viewModel.configuration.appBlocker.newAppGuardMode == .lockCompletely)
            }
        }
        .padding(8)
        .background(Color.orange.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
    }

    private func signaturePillLabel(for entry: BlockedOrQuarantinedAppEntry) -> String {
        if entry.isValidCodeSignature && entry.isTrustedSigningAuthority {
            if let team = entry.teamIdentifier, !team.isEmpty {
                return "Signed • Team \(team)"
            }
            return "Signed (Trusted)"
        }
        if entry.isAdHocSignature {
            return "Ad-hoc Signed"
        }
        return "Unsigned"
    }

    private func activeDelayForEntry(_ entry: BlockedOrQuarantinedAppEntry) -> TimeInterval {
        let blocksEmbeddedWeb = viewModel.configuration.browserHardening.blockEmbeddedWebViewApps
        let tier: DelayTier = (entry.isBrowserOrWebEngine || blocksEmbeddedWeb) ? .critical : .standard
        return viewModel.cooldown.effectiveDelay(for: tier)
    }

    private func readinessLabel(for entry: BlockedOrQuarantinedAppEntry, isReadyNow: Bool) -> String {
        if entry.wasDryRunAudit && viewModel.configuration.appBlocker.newAppGuardMode == .auditLearning {
            return "Zero-delay approval (Learning)"
        }
        if viewModel.configuration.appBlocker.isLocked(at: viewModel.now) {
            return "Queued until Commitment Lock ends"
        }
        if isReadyNow {
            return "Ready to allow now"
        }
        return "Requires \(CoreGuardFormatters.formatDelay(activeDelayForEntry(entry))) cooldown"
    }

    private func newAppGuardHelp(_ mode: NewAppGuardMode) -> PolicyHelpContent {
        switch mode {
        case .off:
            return PolicyHelpContent(
                title: "New-App Guard: Off",
                summary: "Allows newly installed or downloaded apps to launch unless matched by browser watchdog, Focus Mode, or keyword filters.",
                howToUse: "Use when you frequently install new tools and rely primarily on DNS, Web Filter, and Heuristic Browser Watchdog.",
                cooldownNote: "Stepping down to Off waits out Critical Minimum Delay."
            )
        case .auditLearning:
            return PolicyHelpContent(
                title: "New-App Guard: Audit Learning",
                summary: "Logs unapproved apps and developer CLI tools to the Unified App Inbox without terminating them.",
                howToUse: "Run for 24h–72h on a new setup to review and 1-click approve tools (by Signed App, Tool Folder, or Publisher) before promoting to Smart Quarantine.",
                cooldownNote: "Stepping down to Off waits out Critical Minimum Delay."
            )
        case .delayBeforeLaunch:
            return PolicyHelpContent(
                title: "New-App Guard: Quarantine New Apps",
                summary: "Automatically closes newly installed or temporary apps until you explicitly request approval and wait out Cooldown.",
                howToUse: "Great if you want a cool-off buffer before trying new apps. Standard apps wait Standard Delay; browsers/web engines wait Critical Minimum Delay.",
                cooldownNote: "Critical Shield — stepping down waits out Critical Minimum Delay."
            )
        case .lockCompletely:
            return PolicyHelpContent(
                title: "New-App Guard: Lock New Apps Completely",
                summary: "Blocks all newly installed apps and temporarily freezes new app approvals altogether.",
                howToUse: "Use for maximum lockdown when only pre-approved installed and system apps should ever run.",
                cooldownNote: "Critical Shield — requires stepping down via Critical Minimum Delay before new apps can be approved."
            )
        }
    }
}

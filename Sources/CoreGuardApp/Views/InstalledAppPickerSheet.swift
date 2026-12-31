import AppKit
import CorePolicy
import SwiftUI

/// Shared searchable modal picker for installed applications and binaries.
/// Pins apps with active CoreVeto statuses (Blocked, Quarantined, Pending, Approved, Protected) to the top.
struct InstalledAppPickerSheet: View {
    enum Mode {
        case appBlocker(onBrowseBinary: () -> Void)
        case resourceProtector(lockImmutable: Bool, onBrowseApp: () -> Void)
        case focusApps
    }

    private enum Filter: String, CaseIterable, Identifiable {
        case all = "All Apps"
        case activeStatus = "Active Status"
        case other = "Other Apps"
        var id: Self { self }
    }

    @Bindable var viewModel: CoreGuardViewModel
    let installedApps: [InstalledApplicationInfo]
    let mode: Mode
    let onRescan: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var searchText: String = ""
    @State private var filter: Filter = .all

    var body: some View {
        let quarantinedByLowerID = Dictionary(
            viewModel.quarantinedApps(from: installedApps).map { ($0.bundleIdentifier.lowercased(), $0) },
            uniquingKeysWith: { first, _ in first }
        )

        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let matching = installedApps.filter { app in
            guard !query.isEmpty else { return true }
            return app.name.localizedCaseInsensitiveContains(query)
                || app.bundleIdentifier.localizedCaseInsensitiveContains(query)
        }

        let categorized = matching.map { app -> (app: InstalledApplicationInfo, status: InstalledAppEffectiveStatus, isPinned: Bool) in
            let status = viewModel.installedAppStatus(for: app, quarantinedByLowerID: quarantinedByLowerID)
            let isPinned: Bool
            switch mode {
            case .appBlocker:
                switch status {
                case .alwaysBlocked, .quarantined, .quarantinedPendingApproval, .approved, .protected, .browserBlocked, .focusOrScheduleBlocked:
                    isPinned = true
                case .allowed, .allowedBrowser, .systemApp:
                    isPinned = false
                }
            case .resourceProtector:
                let protected = viewModel.configuration.resourceProtection.protectedApps.contains {
                    $0.bundleIdentifier.lowercased() == app.bundleIdentifier.lowercased()
                }
                let builtIn = PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains(app.bundleIdentifier.lowercased())
                isPinned = protected || builtIn
            case .focusApps:
                isPinned = viewModel.configuration.appBlocker.blockedAppIdentifiers.contains(app.bundleIdentifier)
                    || viewModel.configuration.isProtectedFromBlocking(app.bundleIdentifier)
            }
            return (app, status, isPinned)
        }

        let pinned = categorized.filter(\.isPinned).sorted { $0.app.name.localizedCaseInsensitiveCompare($1.app.name) == .orderedAscending }
        let others = categorized.filter { !$0.isPinned }.sorted { $0.app.name.localizedCaseInsensitiveCompare($1.app.name) == .orderedAscending }

        VStack(spacing: 0) {
            // Header
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(headerTitle)
                        .font(.title3.weight(.semibold))
                    Text("Apps with active status are pinned at the top for fast review and updates.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider()

            // Search & controls bar
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("Search installed apps by name or bundle ID…", text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.subheadline)
                    if !searchText.isEmpty {
                        Button {
                            searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.22), lineWidth: 1))

                Picker("Filter", selection: $filter) {
                    ForEach(Filter.allCases) { f in
                        Text(f.rawValue).tag(f)
                    }
                }
                .pickerStyle(.menu)
                .labelsHidden()
                .frame(width: 130)

                Button("Rescan", action: onRescan)
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                Button(browseButtonLabel) {
                    dismiss()
                    switch mode {
                    case let .appBlocker(onBrowseBinary):
                        onBrowseBinary()
                    case let .resourceProtector(_, onBrowseApp):
                        onBrowseApp()
                    case .focusApps:
                        break
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(isFocusAppsMode)
            }
            .padding(12)

            Divider()

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    if filter != .other && !pinned.isEmpty {
                        sectionHeader("Active Status (\(pinned.count))")
                        ForEach(pinned, id: \.app.id) { entry in
                            appRow(app: entry.app, status: entry.status)
                            Divider().padding(.leading, 48)
                        }
                    }

                    if filter != .activeStatus && !others.isEmpty {
                        sectionHeader("Installed Applications (\(others.count))")
                        ForEach(others, id: \.app.id) { entry in
                            appRow(app: entry.app, status: entry.status)
                            Divider().padding(.leading, 48)
                        }
                    }

                    if (filter == .activeStatus && pinned.isEmpty)
                        || (filter == .other && others.isEmpty)
                        || (filter == .all && pinned.isEmpty && others.isEmpty)
                    {
                        Text("No matching applications found.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 36)
                    }
                }
            }
        }
        .frame(minWidth: 660, minHeight: 520)
    }

    private var isFocusAppsMode: Bool {
        if case .focusApps = mode { return true }
        return false
    }

    private var headerTitle: String {
        switch mode {
        case .appBlocker: return "Select App or Binary"
        case .resourceProtector: return "Select App to Protect"
        case .focusApps: return "Select Focus-Mode Apps"
        }
    }

    private var browseButtonLabel: String {
        switch mode {
        case .appBlocker: return "Browse /Applications / Binary…"
        case .resourceProtector: return "Browse /Applications…"
        case .focusApps: return "Installed Apps"
        }
    }

    private func sectionHeader(_ text: String) -> some View {
        Text(text.uppercased())
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(.tertiary)
            .padding(.horizontal, 14)
            .padding(.top, 10)
            .padding(.bottom, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.secondary.opacity(0.05))
    }

    private func appRow(app: InstalledApplicationInfo, status: InstalledAppEffectiveStatus) -> some View {
        let badgeColor = statusColor(for: status)
        return HStack(spacing: 10) {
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
                    Text(statusBadgeText(for: app, status: status))
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(badgeColor)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(badgeColor.opacity(0.14), in: Capsule())
                }
                Text(app.bundleIdentifier)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 8)

            actionControls(for: app, status: status)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }

    private func statusBadgeText(for app: InstalledApplicationInfo, status: InstalledAppEffectiveStatus) -> String {
        switch mode {
        case .appBlocker:
            return status.badgeLabel
        case .resourceProtector:
            if PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains(app.bundleIdentifier.lowercased()) {
                return "Built-In Guard"
            }
            let isProtected = viewModel.configuration.resourceProtection.protectedApps.contains {
                $0.bundleIdentifier.lowercased() == app.bundleIdentifier.lowercased()
            }
            return isProtected ? "Protected" : "Unprotected"
        case .focusApps:
            if viewModel.configuration.isProtectedFromBlocking(app.bundleIdentifier) {
                return "Protected"
            }
            return viewModel.configuration.appBlocker.blockedAppIdentifiers.contains(app.bundleIdentifier)
                ? "Blocked in Focus"
                : "Allowed"
        }
    }

    private func statusColor(for status: InstalledAppEffectiveStatus) -> Color {
        switch mode {
        case .focusApps:
            switch status {
            case .protected: return .green
            case .focusOrScheduleBlocked: return .purple
            default: return .secondary
            }
        case .resourceProtector:
            switch status {
            case .protected: return .green
            default: return .secondary
            }
        case .appBlocker:
            switch status {
            case .protected, .approved, .allowedBrowser: return .green
            case .alwaysBlocked, .browserBlocked: return .red
            case .quarantinedPendingApproval: return .blue
            case let .quarantined(blockedAt, _, _): return blockedAt != nil ? .red : .orange
            case .focusOrScheduleBlocked: return .purple
            case .systemApp, .allowed: return .secondary
            }
        }
    }

    @ViewBuilder
    private func actionControls(for app: InstalledApplicationInfo, status: InstalledAppEffectiveStatus) -> some View {
        switch mode {
        case .focusApps:
            let isProtectedApp = viewModel.configuration.isProtectedFromBlocking(app.bundleIdentifier)
            let isBlocked = viewModel.configuration.appBlocker.blockedAppIdentifiers.contains(app.bundleIdentifier)
            if isProtectedApp {
                Text("Protected")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else if isBlocked {
                Button("Remove", role: .destructive) {
                    Task { await viewModel.submit(.removeBlockedApps([app.bundleIdentifier])) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            } else {
                Button("Block in Focus") {
                    Task { await viewModel.submit(.addBlockedApps([app.bundleIdentifier])) }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }

        case let .resourceProtector(lockImmutable, _):
            let alreadyProtected = viewModel.configuration.resourceProtection.protectedApps.contains {
                $0.bundleIdentifier.lowercased() == app.bundleIdentifier.lowercased()
            }
            let isCoreGuardSelf = PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains(app.bundleIdentifier.lowercased())
            if isCoreGuardSelf {
                Text("Always On")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else {
                Button(alreadyProtected ? "Protected" : "Protect App") {
                    let entry = ProtectedAppEntry(
                        bundleIdentifier: app.bundleIdentifier,
                        displayName: app.name,
                        bundlePath: app.bundlePath,
                        protectBundleImmutable: lockImmutable
                    )
                    Task { await viewModel.submit(.protectApp(entry)) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(alreadyProtected)
            }

        case .appBlocker:
            switch status {
            case .protected:
                EmptyView()
            case let .alwaysBlocked(matchedIdentifier):
                Button("Unblock", role: .destructive) {
                    Task { await viewModel.submit(.removeAlwaysBlockedApps([matchedIdentifier])) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            case .browserBlocked:
                Button("Block 24/7") {
                    Task { await viewModel.submit(.addAlwaysBlockedApps([app.bundleIdentifier])) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            case .quarantinedPendingApproval:
                Button("View Cooldown") {
                    dismiss()
                    viewModel.selectedTab = .cooldownShield
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            case let .quarantined(_, isBrowserOrWebEngine, _):
                HStack(spacing: 6) {
                    Button("Allow") {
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
            default:
                HStack(spacing: 6) {
                    Button("Allow") {
                        Task {
                            await viewModel.submit(
                                .approveNewApp(
                                    identifier: app.bundleIdentifier,
                                    isBrowserOrWebEngine: app.hasEmbeddedWebEngine
                                )
                            )
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("Block 24/7") {
                        Task { await viewModel.submit(.addAlwaysBlockedApps([app.bundleIdentifier])) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
    }
}

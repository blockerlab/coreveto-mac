import AppKit
import CorePolicy
import SwiftUI

struct AppBlockerView: View {
    @Bindable var viewModel: CoreGuardViewModel
    @State private var newAlwaysAppIdentifier: String = ""
    @State private var discoveredApps: [InstalledApplicationInfo] = []
    @State private var appSearchText: String = ""
    @State private var newApprovedIdentifier: String = ""
    @State private var approveIsBrowserOrEngine: Bool = false

    private var quarantinedApps: [QuarantinedAppItem] {
        viewModel.quarantinedApps(from: discoveredApps)
    }

    private var filteredDiscoveredApps: [InstalledApplicationInfo] {
        let query = appSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return discoveredApps }
        return discoveredApps.filter {
            $0.name.localizedCaseInsensitiveContains(query)
                || $0.bundleIdentifier.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        let currentQuarantined = quarantinedApps
        let quarantinedByLowerID = Dictionary(
            uniqueKeysWithValues: currentQuarantined.map { ($0.bundleIdentifier.lowercased(), $0) }
        )
        let visibleDiscoveredApps = Array(filteredDiscoveredApps.prefix(appSearchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? 15 : 30))

        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("App Blocker & New-App Guard")
                    .font(.title2.bold())

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Smart New-App Quarantine & App Install Lock",
                            systemImage: "app.badge.checkmark",
                            help: PolicyHelpContent(
                                title: "Smart New-App Quarantine",
                                summary: "Snapshots your currently installed applications as an approved baseline and closes any newly downloaded or unknown app until approved.",
                                howToUse: "• Off: any non-browser app can launch freely.\n• Quarantine New Apps: blocks newly downloaded apps until approved via Cooldown Delay (Critical Cooldown for browsers).\n• Lock New Apps Completely: freezes app approvals completely until this mode is stepped down via Critical Cooldown.",
                                cooldownNote: "Critical Shield — stepping down waits out Critical Minimum Delay."
                            )
                        )
                        Text("Prevents launching newly downloaded browsers, installers, or unapproved web apps. Turning this on snapshots your existing apps as a trusted baseline.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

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
                                                .font(.subheadline.weight(.semibold))
                                                .foregroundStyle(.primary)
                                            Text(mode.summary)
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                    }
                                }
                                .buttonStyle(.plain)

                                PolicyHelpButton(content: newAppGuardHelp(mode))
                            }
                            .padding(8)
                            .background(isSelected ? Color.accentColor.opacity(0.1) : Color.secondary.opacity(0.05))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        }

                        if viewModel.configuration.appBlocker.newAppGuardMode != .off || !currentQuarantined.isEmpty {
                            Divider()
                            HStack {
                                Label(
                                    "Quarantined & Newly Installed Apps (\(currentQuarantined.count))",
                                    systemImage: "exclamationmark.shield.fill"
                                )
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(currentQuarantined.isEmpty ? Color.primary : Color.orange)
                                Spacer()
                                Button("Rescan") {
                                    loadInstalledApps()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }

                            if viewModel.configuration.appBlocker.newAppGuardMode == .lockCompletely {
                                HStack(spacing: 10) {
                                    Image(systemName: "lock.fill")
                                        .foregroundStyle(.orange)
                                    Text("Approvals are frozen while New-App Guard is set to Lock New Apps Completely. Switch to Quarantine New Apps (Delay) to allow apps below.")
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

                            if currentQuarantined.isEmpty {
                                Text("No unapproved new apps detected. Newly downloaded apps automatically appear here when installed or blocked so you can allow them manually.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                VStack(alignment: .leading, spacing: 8) {
                                    ForEach(currentQuarantined) { item in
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
                                                    if let blockedAt = item.blockedAt {
                                                        Text("Blocked \(blockedAt.formatted(.relative(presentation: .named)))")
                                                            .font(.caption2.weight(.semibold))
                                                            .foregroundStyle(.red)
                                                            .padding(.horizontal, 6)
                                                            .padding(.vertical, 2)
                                                            .background(.red.opacity(0.14), in: Capsule())
                                                    } else {
                                                        Text("Quarantined")
                                                            .font(.caption2.weight(.semibold))
                                                            .foregroundStyle(.orange)
                                                            .padding(.horizontal, 6)
                                                            .padding(.vertical, 2)
                                                            .background(.orange.opacity(0.14), in: Capsule())
                                                    }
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
                                                if let reason = item.blockReason {
                                                    Text(reason)
                                                        .font(.caption2)
                                                        .foregroundStyle(.secondary)
                                                }
                                            }

                                            Spacer()

                                            if item.isPendingApproval {
                                                HStack(spacing: 6) {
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
                                                }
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
                                        .background(
                                            (item.blockedAt != nil ? Color.red.opacity(0.06) : Color.orange.opacity(0.06)),
                                            in: RoundedRectangle(cornerRadius: 8)
                                        )
                                    }
                                }
                            }

                            Divider()
                            Text("Approved Baseline Apps (\(viewModel.configuration.appBlocker.approvedAppIdentifiers.count))")
                                .font(.subheadline.weight(.semibold))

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
                                summary: "Terminates listed apps immediately whenever CoreGuard runs — even when Focus Mode and Daily Schedules are turned OFF.",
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
                        HStack {
                            TextField("Search installed Applications by name or bundle ID...", text: $appSearchText)
                                .textFieldStyle(.roundedBorder)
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

                            if filteredDiscoveredApps.count > visibleDiscoveredApps.count {
                                Text("Showing \(visibleDiscoveredApps.count) of \(filteredDiscoveredApps.count) applications — type in search above to narrow results.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                MixedServicesSection(viewModel: viewModel)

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

    private func newAppGuardHelp(_ mode: NewAppGuardMode) -> PolicyHelpContent {
        switch mode {
        case .off:
            return PolicyHelpContent(
                title: "New-App Guard: Off",
                summary: "Allows newly installed or downloaded apps to launch unless matched by browser watchdog, Focus Mode, or keyword filters.",
                howToUse: "Use when you frequently install new tools and rely primarily on DNS, Web Filter, and Heuristic Browser Watchdog.",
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

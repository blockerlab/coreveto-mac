import AppKit
import CorePolicy
import SwiftUI

struct ResourceProtectorView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var installedApps: [InstalledApplicationInfo] = []
    @State private var appSearchText: String = ""
    @State private var lockSelectedBundleImmutable: Bool = true
    @State private var selectedFolderMode: FolderProtectionMode = .preventFolderDeleteAllowAppWrites

    private var filteredApps: [InstalledApplicationInfo] {
        let query = appSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return installedApps }
        return installedApps.filter {
            $0.name.localizedCaseInsensitiveContains(query)
                || $0.bundleIdentifier.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("App & Folder Protector")
                    .font(.title2.bold())

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Protected Applications (\(viewModel.configuration.resourceProtection.protectedApps.count))",
                            systemImage: "shield.checkered",
                            help: PolicyHelpContent(
                                title: "App Protector",
                                summary: "Protects chosen applications (such as companion DNS filters, firewalls, password managers, or browsers): exempts them and their helpers from CoreGuard blockers, prevents adding them to App Blocker, shields them with administrative rules, and optionally locks the application bundle on disk.",
                                howToUse: "Use Full Bundle Lock to lock app files read-only on disk and open a temporary 15-minute Update Window whenever updating (CoreGuard re-verifies the developer signature before re-locking). Use Update-Friendly if an app updates frequently in the background.",
                                cooldownNote: "Critical Shield — removing or weakening an app lock waits out Critical Minimum Delay. Temporary 15m Update Windows use Standard Delay."
                            )
                        )

                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 12) {
                                Picker("New App Mode", selection: $lockSelectedBundleImmutable) {
                                    Text("Full Bundle Lock").tag(true)
                                    Text("Update-Friendly").tag(false)
                                }
                                .pickerStyle(.segmented)
                                .labelsHidden()
                                .frame(maxWidth: 300)
                                Spacer()
                                if viewModel.isConnectedToDaemon && (!viewModel.configuration.resourceProtection.protectedApps.isEmpty || !viewModel.configuration.resourceProtection.protectedFolders.isEmpty) {
                                    Button("Re-Verify Locks") {
                                        Task { await viewModel.reapplyResourceProtector() }
                                    }
                                    .buttonStyle(.bordered)
                                }
                                Button("Choose `.app` Bundle...") {
                                    chooseAppBundle()
                                }
                                .buttonStyle(.borderedProminent)
                            }
                            Text(
                                lockSelectedBundleImmutable
                                    ? "Full Bundle Lock: Locks app files immutable on disk against deletion or tampering. Open a 15-minute Update Window whenever an app needs to update."
                                    : "Update-Friendly: Keeps anti-kill, anti-block, and administrative delete protection active while letting background self-updaters write freely."
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }

                        if !viewModel.resourceProtectorErrors.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                Label("macOS Blocked App/Folder Disk Lock (`Operation not permitted`)", systemImage: "exclamationmark.triangle.fill")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.red)
                                Text("macOS privacy protection prevents the background service from locking third-party application bundles or protected folders until granted Full Disk Access (and App Management on macOS Sequoia/Sonoma).")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                HStack(spacing: 8) {
                                    Button("Open Full Disk Access") {
                                        viewModel.openFullDiskAccessSettings()
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.small)

                                    Button("Open App Management") {
                                        viewModel.openAppManagementSettings()
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)

                                    Spacer()

                                    Button("Retry Lock Now") {
                                        Task { await viewModel.reapplyResourceProtector() }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                            .padding(10)
                            .background(.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(.red.opacity(0.35), lineWidth: 1)
                            )
                        }

                        if viewModel.configuration.resourceProtection.protectedApps.isEmpty {
                            Text("No additional user apps protected yet. (CoreGuard itself and essential macOS network services are always protected automatically.)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(viewModel.configuration.resourceProtection.protectedApps) { entry in
                                protectedAppRow(entry)
                            }
                        }

                        Divider()

                        Text("Quick-Protect Installed Application")
                            .font(.subheadline.weight(.semibold))

                        HStack {
                            TextField("Search installed applications...", text: $appSearchText)
                                .textFieldStyle(.roundedBorder)
                            Button("Rescan") {
                                loadInstalledApps()
                            }
                            .buttonStyle(.bordered)
                        }

                        ForEach(filteredApps.prefix(10)) { app in
                            let alreadyProtected = viewModel.configuration.resourceProtection.protectedApps.contains {
                                $0.bundleIdentifier.lowercased() == app.bundleIdentifier.lowercased()
                            }
                            let isCoreGuardSelf = PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains(app.bundleIdentifier.lowercased())
                            HStack {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(app.name)
                                        .font(.subheadline)
                                    Text(app.bundleIdentifier)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if isCoreGuardSelf {
                                    Text("Built-In Guard")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                } else {
                                    Button(alreadyProtected ? "Protected" : "Protect App") {
                                        let entry = ProtectedAppEntry(
                                            bundleIdentifier: app.bundleIdentifier,
                                            displayName: app.name,
                                            bundlePath: app.bundlePath,
                                            protectBundleImmutable: lockSelectedBundleImmutable
                                        )
                                        Task { await viewModel.submit(.protectApp(entry)) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .disabled(alreadyProtected)
                                }
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Protected Folders (\(viewModel.configuration.resourceProtection.protectedFolders.count))",
                            systemImage: "folder.badge.gearshape",
                            help: PolicyHelpContent(
                                title: "Folder Protector",
                                summary: "Locks selected folders at the OS level using anti-delete rules while preserving your chosen write access.",
                                howToUse: "Choose 'No-Delete Folder (Apps Work Normally)' for active app or project folders (prevents trashing the folder while apps save inside); choose 'Append-Only / No-Delete Contents' so reading, editing, and new files keep working while existing items cannot be deleted; choose 'Read-Only Frozen Vault' for a full read-only freeze.",
                                cooldownNote: "Critical Shield — loosening protection mode or removing folder lock waits out Critical Minimum Delay."
                            )
                        )

                        Picker("Protection Mode", selection: $selectedFolderMode) {
                            ForEach(FolderProtectionMode.allCases, id: \.self) { mode in
                                Text(mode.displayName).tag(mode)
                            }
                        }

                        Text(selectedFolderMode.summary)
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        Button("Choose Folder to Protect...") {
                            chooseFolder()
                        }
                        .buttonStyle(.borderedProminent)

                        if viewModel.configuration.resourceProtection.protectedFolders.isEmpty {
                            Text("No protected folders configured.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(viewModel.configuration.resourceProtection.protectedFolders) { folder in
                                let lockError = viewModel.resourceProtectorError(forPath: folder.path)
                                HStack(alignment: .top) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(folder.displayName)
                                                .font(.subheadline.weight(.semibold))
                                            if lockError != nil {
                                                Label("Lock Blocked", systemImage: "exclamationmark.triangle.fill")
                                                    .font(.caption2.weight(.semibold))
                                                    .foregroundStyle(.red)
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(.red.opacity(0.14), in: Capsule())
                                            } else {
                                                Text(folder.mode.displayName)
                                                    .font(.caption2.weight(.semibold))
                                                    .foregroundStyle(.blue)
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(.blue.opacity(0.12), in: Capsule())
                                            }
                                        }
                                        Text(folder.path)
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                        if let lockError {
                                            Text(lockError)
                                                .font(.caption)
                                                .foregroundStyle(.red)
                                        }
                                    }
                                    Spacer()
                                    Menu(folder.mode.displayName) {
                                        ForEach(FolderProtectionMode.allCases, id: \.self) { mode in
                                            Button {
                                                Task {
                                                    await viewModel.protectFolder(
                                                        at: URL(fileURLWithPath: folder.path),
                                                        mode: mode
                                                    )
                                                }
                                            } label: {
                                                if folder.mode == mode {
                                                    Label(mode.displayName, systemImage: "checkmark")
                                                } else {
                                                    Text(mode.displayName)
                                                }
                                            }
                                        }
                                    }
                                    .menuStyle(.borderlessButton)
                                    .fixedSize()
                                    Button("Unprotect", role: .destructive) {
                                        Task { await viewModel.submit(.unprotectFolder(id: folder.id)) }
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
            .padding()
        }
        .onAppear {
            if installedApps.isEmpty {
                loadInstalledApps()
            }
        }
    }

    @ViewBuilder
    private func protectedAppRow(_ entry: ProtectedAppEntry) -> some View {
        if entry.updateWindowUntil != nil {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                protectedAppRowBody(entry, now: context.date)
            }
        } else {
            protectedAppRowBody(entry, now: Date())
        }
    }

    private func protectedAppRowBody(_ entry: ProtectedAppEntry, now: Date) -> some View {
        let lockError = entry.protectBundleImmutable
            ? viewModel.resourceProtectorError(forPath: entry.bundlePath)
            : nil
        let isUpdating = entry.isUpdateWindowActive(at: now)
        let remainingSeconds = entry.updateWindowRemainingSeconds(at: now)

        return VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(entry.displayName)
                            .font(.subheadline.weight(.semibold))

                        if let _ = lockError {
                            Label("Lock Blocked (macOS Permission)", systemImage: "exclamationmark.triangle.fill")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.red)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.red.opacity(0.14), in: Capsule())
                        } else if isUpdating {
                            Text("Updating • \(formatCountdown(remainingSeconds)) left")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(.orange)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.orange.opacity(0.16), in: Capsule())
                        } else if entry.protectBundleImmutable {
                            Text("Full Bundle Lock")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.green)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.green.opacity(0.14), in: Capsule())
                        } else {
                            Text("Update-Friendly")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.blue)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.blue.opacity(0.12), in: Capsule())
                        }

                        if entry.pinnedTeamID != nil {
                            Label("Verified Signature", systemImage: "checkmark.seal.fill")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.teal)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.teal.opacity(0.12), in: Capsule())
                        }
                    }

                    Text("\(entry.bundleIdentifier) • \(entry.bundlePath)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)

                    if let lockError {
                        Text(lockError)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }

                Spacer()

                HStack(spacing: 8) {
                    if let appDataURL = candidateAppSupportFolderURL(for: entry) {
                        let alreadyProtected = viewModel.configuration.resourceProtection.protectedFolders.contains {
                            $0.id == appDataURL.standardizedFileURL.path
                        }
                        if alreadyProtected {
                            Text("Data Folder Protected ✓")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.teal)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.teal.opacity(0.12), in: Capsule())
                        } else {
                            Button("Protect App Data Folder") {
                                Task {
                                    await viewModel.protectFolder(
                                        at: appDataURL,
                                        mode: .preventFolderDeleteAllowAppWrites
                                    )
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }

                    if entry.protectBundleImmutable {
                        if isUpdating {
                            Button("Re-Lock Now") {
                                Task { await viewModel.endProtectedAppUpdateWindow(id: entry.id) }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        } else {
                            Button("Allow Update (15m)") {
                                Task {
                                    await viewModel.requestProtectedAppUpdateWindow(
                                        id: entry.id,
                                        durationMinutes: 15
                                    )
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }

                    Menu(entry.protectBundleImmutable ? "Full Bundle Lock" : "Update-Friendly") {
                        Button {
                            guard !entry.protectBundleImmutable else { return }
                            let updated = ProtectedAppEntry(
                                bundleIdentifier: entry.bundleIdentifier,
                                displayName: entry.displayName,
                                bundlePath: entry.bundlePath,
                                protectBundleImmutable: true,
                                updateWindowUntil: entry.updateWindowUntil,
                                pinnedTeamID: entry.pinnedTeamID,
                                lastUpdateVerificationWarning: entry.lastUpdateVerificationWarning
                            )
                            Task { await viewModel.submit(.protectApp(updated)) }
                        } label: {
                            if entry.protectBundleImmutable {
                                Label("Full Bundle Lock (Immutable)", systemImage: "checkmark")
                            } else {
                                Text("Full Bundle Lock (Immutable)")
                            }
                        }

                        Button {
                            guard entry.protectBundleImmutable else { return }
                            let updated = ProtectedAppEntry(
                                bundleIdentifier: entry.bundleIdentifier,
                                displayName: entry.displayName,
                                bundlePath: entry.bundlePath,
                                protectBundleImmutable: false,
                                updateWindowUntil: entry.updateWindowUntil,
                                pinnedTeamID: entry.pinnedTeamID,
                                lastUpdateVerificationWarning: entry.lastUpdateVerificationWarning
                            )
                            Task { await viewModel.submit(.protectApp(updated)) }
                        } label: {
                            if !entry.protectBundleImmutable {
                                Label("Update-Friendly (Self-Updates OK)", systemImage: "checkmark")
                            } else {
                                Text("Update-Friendly (Self-Updates OK)")
                            }
                        }
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()

                    Button("Unprotect", role: .destructive) {
                        Task { await viewModel.submit(.unprotectApp(id: entry.id)) }
                    }
                    .buttonStyle(.borderless)
                }
            }

            if let warning = entry.lastUpdateVerificationWarning {
                Label(warning, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 6))
            }
        }
        .padding(.vertical, 2)
    }

    private func formatCountdown(_ seconds: TimeInterval) -> String {
        let clamped = max(0, Int(seconds.rounded(.down)))
        let minutes = clamped / 60
        let secs = clamped % 60
        return String(format: "%02d:%02d", minutes, secs)
    }

    private func candidateAppSupportFolderURL(for entry: ProtectedAppEntry) -> URL? {
        let appSupportRoot = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support", isDirectory: true)
        let candidates = [entry.bundleIdentifier, entry.displayName]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        var isDir: ObjCBool = false
        for candidate in candidates {
            let url = appSupportRoot.appendingPathComponent(candidate, isDirectory: true)
            if FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue {
                return url
            }
        }
        return nil
    }

    private func loadInstalledApps() {
        Task.detached(priority: .utility) {
            let apps = CoreGuardViewModel.scanInstalledApplications()
            await MainActor.run {
                installedApps = apps
            }
        }
    }

    @MainActor
    private func chooseAppBundle() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.treatsFilePackagesAsDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.applicationBundle]
        panel.prompt = "Protect Application"
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                await viewModel.protectAppBundle(at: url, protectBundleImmutable: lockSelectedBundleImmutable)
            }
        }
    }

    @MainActor
    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Protect Folder"
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                await viewModel.protectFolder(at: url, mode: selectedFolderMode)
            }
        }
    }
}

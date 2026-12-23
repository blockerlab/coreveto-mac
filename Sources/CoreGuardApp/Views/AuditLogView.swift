import AppKit
import CorePolicy
import SwiftUI
import UniformTypeIdentifiers

struct AuditLogView: View {
    @Bindable var viewModel: CoreGuardViewModel
    @State private var selectedTab: AuditLogTab = .auditLog
    @State private var searchText: String = ""
    @State private var selectedFilter: AuditFilter = .all
    @State private var didCopyFeedback: Bool = false
    @State private var installedApps: [InstalledApplicationInfo] = []
    @State private var pendingEmbeddedWebEngineExemption: (bundleID: String, appName: String)? = nil

    private enum AuditLogTab: String, CaseIterable, Identifiable {
        case auditLog
        case blockedEvents

        var id: String { rawValue }
    }

    private enum AuditFilter: String, CaseIterable, Identifiable {
        case all = "All"
        case immediate = "Immediate"
        case queued = "Queued"
        case confirmed = "Confirmed"
        case overrides = "Overrides"
        case tamper = "Tamper"
        case rejected = "Rejected"
        case closed = "Expired/Cancelled"

        var id: String { rawValue }

        func matches(_ kind: AuditEventKind) -> Bool {
            switch self {
            case .all: return true
            case .immediate: return kind == .appliedImmediately
            case .queued: return kind == .queuedPending
            case .confirmed: return kind == .confirmedPending || kind == .uninstallAuthorized
            case .overrides: return kind == .overriddenWithPasscode
            case .tamper: return kind == .tamperDefended
            case .rejected: return kind == .overrideFailedInvalidPasscode
            case .closed: return kind == .expiredPending || kind == .cancelledPending
            }
        }
    }

    /// Retroactively matches historical keyword-block audit entries (recorded before the keyword was embedded
    /// into the summary string) to the corresponding `BlockedEventRecord` within a short timestamp window.
    nonisolated static func matchedKeyword(for entry: AuditEntry, in blockedEvents: [BlockedEventRecord]) -> String? {
        guard entry.summary.localizedCaseInsensitiveContains("keyword match"),
              !entry.summary.localizedCaseInsensitiveContains("matched keyword '")
        else {
            return nil
        }

        let candidates = blockedEvents.filter { event in
            event.kind == .keywordMatch
                && abs(event.timestamp.timeIntervalSince(entry.timestamp)) <= 2.0
        }
        guard !candidates.isEmpty else { return nil }

        // Prefer a candidate whose reason shares the quoted app/process name (e.g. 'Microsoft Edge').
        if let firstQuote = entry.summary.firstIndex(of: "'"),
           let secondQuote = entry.summary[entry.summary.index(after: firstQuote)...].firstIndex(of: "'")
        {
            let quotedApp = String(entry.summary[entry.summary.index(after: firstQuote)..<secondQuote])
            if !quotedApp.isEmpty,
               let exactMatch = candidates
                   .filter({ $0.reason.localizedCaseInsensitiveContains(quotedApp) })
                   .min(by: {
                       abs($0.timestamp.timeIntervalSince(entry.timestamp))
                           < abs($1.timestamp.timeIntervalSince(entry.timestamp))
                   })
            {
                return exactMatch.target
            }
        }

        return candidates.min(by: {
            abs($0.timestamp.timeIntervalSince(entry.timestamp))
                < abs($1.timestamp.timeIntervalSince(entry.timestamp))
        })?.target
    }

    private var filteredEntries: [AuditEntry] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return viewModel.auditLog.reversed().filter { entry in
            guard selectedFilter.matches(entry.kind) else { return false }
            guard !query.isEmpty else { return true }
            if entry.summary.localizedCaseInsensitiveContains(query)
                || entry.kind.rawValue.localizedCaseInsensitiveContains(query)
                || entry.kind.displayTitle.localizedCaseInsensitiveContains(query)
            {
                return true
            }
            if let retro = Self.matchedKeyword(for: entry, in: viewModel.stats.recentBlockedEvents),
               retro.localizedCaseInsensitiveContains(query)
            {
                return true
            }
            return false
        }
    }

    private var filteredBlockedEvents: [BlockedEventRecord] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return viewModel.stats.recentBlockedEvents.reversed().filter { event in
            guard !query.isEmpty else { return true }
            return event.target.localizedCaseInsensitiveContains(query)
                || event.reason.localizedCaseInsensitiveContains(query)
                || event.kind.rawValue.localizedCaseInsensitiveContains(query)
        }
    }

    nonisolated static func formatExportText(
        entries: [AuditEntry],
        blockedEvents: [BlockedEventRecord],
        tabIsBlockedEvents: Bool
    ) -> String {
        let formatter = ISO8601DateFormatter()
        if tabIsBlockedEvents {
            guard !blockedEvents.isEmpty else {
                return "No matching blocked events."
            }
            return blockedEvents.map { event in
                let ts = formatter.string(from: event.timestamp)
                return "[\(ts)] [\(event.kind.rawValue)] \(event.target) — \(event.reason)"
            }.joined(separator: "\n")
        }
        guard !entries.isEmpty else {
            return "No matching audit entries."
        }
        return entries.map { entry in
            let ts = formatter.string(from: entry.timestamp)
            return "[\(ts)] [\(entry.kind.rawValue)] \(entry.summary)"
        }.joined(separator: "\n")
    }

    private func copyCurrentLog() {
        let text = Self.formatExportText(
            entries: filteredEntries,
            blockedEvents: filteredBlockedEvents,
            tabIsBlockedEvents: selectedTab == .blockedEvents
        )
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
        didCopyFeedback = true
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(1.5))
            didCopyFeedback = false
        }
    }

    private func exportCurrentLog() {
        let panel = NSSavePanel()
        panel.canCreateDirectories = true
        panel.allowedContentTypes = [.plainText, .json]
        panel.nameFieldStringValue = selectedTab == .blockedEvents
            ? "coreguard-blocked-events.txt"
            : "coreguard-audit-log.txt"
        guard panel.runModal() == .OK, let destinationURL = panel.url else { return }

        do {
            if destinationURL.pathExtension.lowercased() == "json" {
                let encoder = CoreGuardCodec.makePrettyEncoder()
                let data: Data
                if selectedTab == .blockedEvents {
                    data = try encoder.encode(filteredBlockedEvents)
                } else {
                    data = try encoder.encode(filteredEntries)
                }
                try data.write(to: destinationURL, options: [.atomic])
            } else {
                let text = Self.formatExportText(
                    entries: filteredEntries,
                    blockedEvents: filteredBlockedEvents,
                    tabIsBlockedEvents: selectedTab == .blockedEvents
                )
                try text.write(to: destinationURL, atomically: true, encoding: .utf8)
            }
        } catch {
            // Leave UI responsive if user chose a read-only destination.
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    Picker("Audit View", selection: $selectedTab) {
                        Text("Audit Log (\(viewModel.auditLog.count.formatted()))").tag(AuditLogTab.auditLog)
                        Text("Blocked Events (\(viewModel.stats.recentBlockedEvents.count.formatted()))").tag(AuditLogTab.blockedEvents)
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 320)

                    Spacer(minLength: 8)

                    Button {
                        copyCurrentLog()
                    } label: {
                        Label(didCopyFeedback ? "Copied" : "Copy", systemImage: didCopyFeedback ? "checkmark" : "doc.on.doc")
                    }
                    .controlSize(.small)

                    Button {
                        exportCurrentLog()
                    } label: {
                        Label("Export…", systemImage: "square.and.arrow.up")
                    }
                    .controlSize(.small)
                }

                HStack {
                    TextField("Filter events or keywords...", text: $searchText)
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 320)
                    Spacer()
                }
            }
            .padding([.horizontal, .top])

            if selectedTab == .auditLog {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(AuditFilter.allCases) { filter in
                            Button(filter.rawValue) {
                                selectedFilter = filter
                            }
                            .buttonStyle(.bordered)
                            .tint(selectedFilter == filter ? .accentColor : .secondary)
                            .controlSize(.small)
                        }
                    }
                    .padding(.horizontal)
                }

                if filteredEntries.isEmpty {
                    ContentUnavailableView(
                        "No Matching Audit Events",
                        systemImage: "doc.text.magnifyingglass",
                        description: Text("Policy tightening, cooldown requests, confirmations, and passcode overrides appear here.")
                    )
                } else {
                    List(filteredEntries) { entry in
                        let retroactiveKeyword = Self.matchedKeyword(
                            for: entry,
                            in: viewModel.stats.recentBlockedEvents
                        )
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: iconName(for: entry.kind))
                                .foregroundStyle(iconColor(for: entry.kind))
                                .frame(width: 20)
                                .accessibilityHidden(true)

                            VStack(alignment: .leading, spacing: 4) {
                                Text(entry.summary)
                                    .fontWeight(.medium)

                                if let retroactiveKeyword {
                                    Text("Matched keyword: \(retroactiveKeyword)")
                                        .font(.caption.monospaced().weight(.semibold))
                                        .foregroundStyle(.orange)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(.orange.opacity(0.14), in: Capsule())
                                }

                                HStack(spacing: 8) {
                                    Text(entry.timestamp.formatted(date: .abbreviated, time: .standard))
                                    Text(entry.kind.displayTitle)
                                        .font(.caption2)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.secondary.opacity(0.15))
                                        .clipShape(Capsule())
                                    if let tier = entry.tier {
                                        TierBadge(tier: tier)
                                    }
                                }
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            } else {
                if filteredBlockedEvents.isEmpty {
                    ContentUnavailableView(
                        "No Blocked Events Recorded",
                        systemImage: "shield.slash",
                        description: Text("Matched keywords, terminated processes, and tamper defense triggers appear here with full details.")
                    )
                } else {
                    List(filteredBlockedEvents) { event in
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: blockedIconName(for: event.kind))
                                .foregroundStyle(blockedIconColor(for: event.kind))
                                .frame(width: 20)
                                .accessibilityHidden(true)

                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 8) {
                                    if event.kind == .keywordMatch {
                                        Text("Keyword: \(event.target)")
                                            .font(.subheadline.monospaced().weight(.semibold))
                                            .foregroundStyle(.orange)
                                            .padding(.horizontal, 7)
                                            .padding(.vertical, 2)
                                            .background(.orange.opacity(0.14), in: Capsule())
                                    } else {
                                        Text(event.target)
                                            .fontWeight(.medium)
                                    }
                                }

                                Text(event.reason)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)

                                Text(event.timestamp.formatted(date: .abbreviated, time: .standard))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }

                            Spacer()

                            let lowerTarget = event.target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if event.kind == .keywordMatch,
                               !lowerTarget.hasPrefix("http://"),
                               !lowerTarget.hasPrefix("https://")
                            {
                                let normalizedKW = lowerTarget
                                let alreadyIgnored = viewModel.configuration.webFilter.ignoredKeywords.contains(normalizedKW)
                                HStack(spacing: 6) {
                                    if let candidate = resolveKeywordExemptCandidate(for: event) {
                                        let alreadyExempt = viewModel.configuration.webFilter.trustedScannerAppBundleIdentifiers.contains {
                                            $0.caseInsensitiveCompare(candidate.bundleID) == .orderedSame
                                        }
                                        Button(alreadyExempt ? "App Exempted" : "Exempt App") {
                                            if candidate.hasEmbeddedWebEngine {
                                                pendingEmbeddedWebEngineExemption = (candidate.bundleID, candidate.appName)
                                            } else {
                                                Task { await viewModel.submit(.addTrustedScannerApps([candidate.bundleID])) }
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        .disabled(alreadyExempt)
                                    }

                                    Button(alreadyIgnored ? "Ignored" : "Ignore Keyword") {
                                        Task { await viewModel.submit(.addIgnoredKeywords([event.target])) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .disabled(alreadyIgnored || normalizedKW.isEmpty)
                                }
                            } else if event.canApproveFromQuarantine == true,
                                      let approvalID = CoreGuardViewModel.quarantineApprovalIdentifier(for: event)
                            {
                                if viewModel.isAppApproved(approvalID) {
                                    Text("Allowed")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.green)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(.green.opacity(0.14), in: Capsule())
                                } else if viewModel.isAppPendingApproval(approvalID) {
                                    Text("Pending Cooldown")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.blue)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(.blue.opacity(0.14), in: Capsule())
                                } else if viewModel.configuration.appBlocker.newAppGuardMode == .lockCompletely {
                                    Text("New Apps Locked")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                } else {
                                    Button("Allow App") {
                                        Task {
                                            await viewModel.submit(
                                                .approveNewApp(
                                                    identifier: approvalID,
                                                    isBrowserOrWebEngine: event.isBrowserOrWebEngine ?? false
                                                )
                                            )
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.small)
                                }
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .task {
            guard installedApps.isEmpty else { return }
            let scanned = await Task.detached(priority: .utility) {
                CoreGuardViewModel.scanInstalledApplications(includeSystemApplications: false)
            }.value
            installedApps = scanned
        }
        .alert(
            "Exempt App with Embedded Web Engine?",
            isPresented: Binding(
                get: { pendingEmbeddedWebEngineExemption != nil },
                set: { if !$0 { pendingEmbeddedWebEngineExemption = nil } }
            ),
            presenting: pendingEmbeddedWebEngineExemption
        ) { pending in
            Button("Exempt Anyway", role: .destructive) {
                pendingEmbeddedWebEngineExemption = nil
                Task { await viewModel.submit(.addTrustedScannerApps([pending.bundleID])) }
            }
            Button("Cancel", role: .cancel) {
                pendingEmbeddedWebEngineExemption = nil
            }
        } message: { pending in
            Text(
                "\(pending.appName) (\(pending.bundleID)) embeds a web engine (Chromium/Electron) and may include a built-in browser. Exempting it disables window keyword scanning for the entire app—including any built-in browser tabs—while DNS/hosts blocking remains active. This change requires the Standard cooldown delay."
            )
        }
    }

    private func resolveKeywordExemptCandidate(
        for event: BlockedEventRecord
    ) -> (bundleID: String, appName: String, hasEmbeddedWebEngine: Bool)? {
        let extractedProcessName: String? = {
            if let name = event.displayName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
                return name
            }
            let reason = event.reason.trimmingCharacters(in: .whitespacesAndNewlines)
            if let range = reason.range(of: " (PID ") {
                return String(reason[..<range.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if let range = reason.range(of: ": ") {
                return String(reason[..<range.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            return nil
        }()

        var resolvedBundleID = event.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines)
        var matchedInstalledApp: InstalledApplicationInfo?

        if let bid = resolvedBundleID, !bid.isEmpty {
            matchedInstalledApp = installedApps.first {
                $0.bundleIdentifier.caseInsensitiveCompare(bid) == .orderedSame
            }
        } else if let procName = extractedProcessName, !procName.isEmpty {
            let matches = installedApps.filter {
                $0.name.caseInsensitiveCompare(procName) == .orderedSame
            }
            if matches.count == 1 {
                matchedInstalledApp = matches[0]
                resolvedBundleID = matches[0].bundleIdentifier
            } else if let running = NSWorkspace.shared.runningApplications.first(where: {
                $0.localizedName?.caseInsensitiveCompare(procName) == .orderedSame
                    && $0.bundleIdentifier != nil
            }) {
                resolvedBundleID = running.bundleIdentifier
                if let rbid = resolvedBundleID {
                    matchedInstalledApp = installedApps.first {
                        $0.bundleIdentifier.caseInsensitiveCompare(rbid) == .orderedSame
                    }
                }
            }
        }

        guard let bundleID = resolvedBundleID, !bundleID.isEmpty else {
            return nil
        }
        let lowerID = bundleID.lowercased()
        guard !WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier(lowerID),
              !WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers.contains(lowerID),
              !PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains(lowerID),
              matchedInstalledApp?.isBrowserLike != true
        else {
            return nil
        }

        let displayName = matchedInstalledApp?.name ?? extractedProcessName ?? bundleID
        let hasEmbeddedWebEngine = (event.isBrowserOrWebEngine == true)
            || (matchedInstalledApp?.hasEmbeddedWebEngine == true)
        return (bundleID, displayName, hasEmbeddedWebEngine)
    }

    private func iconName(for kind: AuditEventKind) -> String {
        switch kind {
        case .appliedImmediately: return "bolt.shield.fill"
        case .queuedPending: return "hourglass"
        case .confirmedPending: return "checkmark.circle.fill"
        case .overriddenWithPasscode: return "key.fill"
        case .overrideFailedInvalidPasscode: return "exclamationmark.triangle.fill"
        case .cancelledPending: return "xmark.circle"
        case .expiredPending: return "clock.badge.xmark"
        case .tamperDefended: return "lock.trianglebadge.exclamationmark.fill"
        case .uninstallAuthorized: return "trash.circle.fill"
        }
    }

    private func iconColor(for kind: AuditEventKind) -> Color {
        switch kind {
        case .appliedImmediately, .confirmedPending: return .green
        case .queuedPending: return .orange
        case .overriddenWithPasscode: return .blue
        case .overrideFailedInvalidPasscode, .tamperDefended, .uninstallAuthorized: return .red
        case .cancelledPending, .expiredPending: return .secondary
        }
    }

    private func blockedIconName(for kind: BlockedEventRecord.Kind) -> String {
        switch kind {
        case .keywordMatch: return "text.magnifyingglass"
        case .processTerminated: return "xmark.octagon.fill"
        case .tamperAttempt: return "lock.trianglebadge.exclamationmark.fill"
        }
    }

    private func blockedIconColor(for kind: BlockedEventRecord.Kind) -> Color {
        switch kind {
        case .keywordMatch: return .orange
        case .processTerminated: return .red
        case .tamperAttempt: return .purple
        }
    }
}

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
    @State private var hideRawTargetsInInsights: Bool = false

    private enum AuditLogTab: String, CaseIterable, Identifiable {
        case auditLog
        case blockedEvents
        case insights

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
            ? "coreveto-blocked-events.txt"
            : "coreveto-audit-log.txt"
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
                    Button {
                        viewModel.selectedTab = .dashboard
                    } label: {
                        Label("Dashboard", systemImage: "chevron.left")
                            .font(.subheadline.weight(.medium))
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)

                    Text("·")
                        .foregroundStyle(.tertiary)

                    Text("Activity & Insights")
                        .font(.headline)

                    Spacer()
                }

                HStack(spacing: 10) {
                    Picker("Audit View", selection: $selectedTab) {
                        Text("Audit Log (\(viewModel.auditLog.count.formatted()))").tag(AuditLogTab.auditLog)
                        Text("Blocked Events (\(viewModel.stats.recentBlockedEvents.count.formatted()))").tag(AuditLogTab.blockedEvents)
                        Text("Insights").tag(AuditLogTab.insights)
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 440)

                    Spacer(minLength: 8)

                    if selectedTab == .insights {
                        Toggle("Hide raw targets", isOn: $hideRawTargetsInInsights)
                            .toggleStyle(.checkbox)
                            .font(.caption)
                    } else {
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
                }

                if selectedTab != .insights {
                    HStack {
                        TextField("Filter events or keywords...", text: $searchText)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 320)
                        Spacer()
                    }
                }
            }
            .padding([.horizontal, .top])

            switch selectedTab {
            case .auditLog:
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
                                }
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            case .blockedEvents:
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
                                HStack(spacing: 6) {
                                    Text(event.blockerSourceLabel)
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(blockedIconColor(for: event.kind))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(blockedIconColor(for: event.kind).opacity(0.12), in: Capsule())

                                    if event.isActualKeywordEvent {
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

                                if let chain = event.ancestryChain, !chain.isEmpty {
                                    Text("Spawn chain: \(chain)")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }

                                Text(event.timestamp.formatted(date: .abbreviated, time: .standard))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }

                            Spacer()

                            let lowerTarget = event.target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if event.kind == .keywordMatch,
                               (lowerTarget.hasPrefix("http://") || lowerTarget.hasPrefix("https://")),
                               let host = WebFilterPolicy.extractHost(from: event.target)
                            {
                                let alreadyAllowed = viewModel.configuration.webFilter.allowedWebPatterns.contains {
                                    $0.caseInsensitiveCompare(host) == .orderedSame
                                }
                                Button(alreadyAllowed ? "Website Allowed" : "Allow Website") {
                                    Task { await viewModel.submit(.addAllowedWebPatterns([host])) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(alreadyAllowed)
                            } else if event.kind == .keywordMatch,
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
            case .insights:
                insightsView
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

    private static let weekdayLabels = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]

    @ViewBuilder
    private var insightsView: some View {
        let report = HabitInsightsEngine.analyze(
            blockedEvents: viewModel.stats.recentBlockedEvents,
            auditLog: viewModel.auditLog,
            configuration: viewModel.configuration
        )
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 10) {
                    insightMetricCard(
                        title: "Cooldown Saves",
                        value: report.cooldownSavesCount.formatted(),
                        subtitle: "Cancelled or expired unlocks",
                        icon: "hourglass.badge.checkmark",
                        color: .green
                    )
                    insightMetricCard(
                        title: "Attempt Episodes",
                        value: report.totalEpisodes.formatted(),
                        subtitle: "From \(report.totalRawEvents.formatted()) raw event(s) (5m bursts)",
                        icon: "chart.bar.fill",
                        color: .blue
                    )
                    insightMetricCard(
                        title: "Peak Window",
                        value: report.peakWindow?.formattedWindow ?? "—",
                        subtitle: report.peakWindow.map { "\(Int(($0.shareOfTotal * 100).rounded()))% of episodes" } ?? "Need 3+ episodes",
                        icon: "clock.badge.exclamationmark",
                        color: .orange
                    )
                    insightMetricCard(
                        title: "Tamper Episodes",
                        value: report.tamperAttemptsCount.formatted(),
                        subtitle: "Defended locally",
                        icon: "lock.shield.fill",
                        color: report.tamperAttemptsCount > 0 ? .red : .secondary
                    )
                }

                GroupBox("Vulnerability Heatmap (100% Local & Offline)") {
                    if report.totalEpisodes == 0 {
                        Text("No blocked episodes yet. Once CoreVeto stops distractions or tamper attempts, your weekday × hour heatmap appears here.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 8)
                    } else {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 2) {
                                Text("")
                                    .frame(width: 34, alignment: .leading)
                                ForEach(0..<24, id: \.self) { hour in
                                    Text(hour % 3 == 0 ? String(format: "%02d", hour) : "")
                                        .font(.system(size: 9, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                        .frame(maxWidth: .infinity)
                                }
                            }
                            ForEach(1...7, id: \.self) { weekday in
                                HStack(spacing: 2) {
                                    Text(Self.weekdayLabels[weekday - 1])
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .frame(width: 34, alignment: .leading)
                                    ForEach(0..<24, id: \.self) { hour in
                                        let count = report.cellCount(weekday: weekday, hour: hour)
                                        RoundedRectangle(cornerRadius: 2)
                                            .fill(heatmapColor(count: count, maxCount: report.maxCellCount))
                                            .frame(height: 16)
                                            .help("\(Self.weekdayLabels[weekday - 1]) \(String(format: "%02d:00", hour)): \(count) episode(s)")
                                    }
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                if !report.suggestions.isEmpty {
                    GroupBox("Local Habit Coaching") {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(report.suggestions) { suggestion in
                                HStack(alignment: .center, spacing: 12) {
                                    Image(systemName: "lightbulb.fill")
                                        .foregroundStyle(.yellow)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(suggestion.title)
                                            .font(.subheadline.weight(.semibold))
                                        Text(suggestion.detail)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if let label = suggestion.actionLabel, let action = suggestion.action {
                                        Button(label) {
                                            applyCoachingAction(action)
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)
                                    }
                                }
                                if suggestion.id != report.suggestions.last?.id {
                                    Divider()
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                GroupBox("Top Trigger Categories") {
                    if report.topTriggers.isEmpty {
                        Text("No recurring triggers recorded yet.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 4)
                    } else {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(report.topTriggers) { stat in
                                HStack {
                                    Image(systemName: blockedIconName(for: stat.kind))
                                        .foregroundStyle(blockedIconColor(for: stat.kind))
                                        .frame(width: 18)
                                    Text(hideRawTargetsInInsights ? stat.categoryLabel : stat.target)
                                        .font(.subheadline.weight(.medium))
                                    Spacer()
                                    Text("\(stat.episodeCount) episode(s)")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .padding()
        }
    }

    private func insightMetricCard(
        title: String,
        value: String,
        subtitle: String,
        icon: String,
        color: Color
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: icon)
                .font(.caption.weight(.semibold))
                .foregroundStyle(color)
            Text(value)
                .font(.title2.bold().monospacedDigit())
            Text(subtitle)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.secondary.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func heatmapColor(count: Int, maxCount: Int) -> Color {
        guard count > 0, maxCount > 0 else {
            return Color.secondary.opacity(0.12)
        }
        let ratio = Double(count) / Double(maxCount)
        return Color.orange.opacity(0.25 + 0.75 * ratio)
    }

    private func applyCoachingAction(_ action: HabitCoachingAction) {
        Task {
            switch action {
            case let .scheduleBedtimeOrPeakLock(startHour, startMinute, endHour, endMinute, weekdays):
                let schedule = DailyScheduleWindow(
                    enabled: true,
                    startHour: startHour,
                    startMinute: startMinute,
                    endHour: endHour,
                    endMinute: endMinute,
                    activeWeekdays: weekdays,
                    enforcesInternetBlackout: viewModel.configuration.appBlocker.dailySchedule.enforcesInternetBlackout,
                    enforcesFocusAppsAndWeb: true,
                    enforcesScreenLock: viewModel.configuration.appBlocker.dailySchedule.enforcesScreenLock
                )
                await viewModel.submit(.setDailySchedule(schedule))
            case let .raiseTamperProtection(tier):
                await viewModel.submit(.setTamperProtectionTier(tier))
            case let .addAlwaysBlockedApp(app):
                await viewModel.submit(.addAlwaysBlockedApps([app]))
            }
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

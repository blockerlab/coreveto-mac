import CorePolicy
import SwiftUI

struct ContentView: View {
    @Bindable var viewModel: CoreGuardViewModel
    @AppStorage("coreguard.sidebar.showAdvancedTools") private var showAdvancedTools: Bool = false
    @State private var sidebarSearchText: String = ""
    @FocusState private var isSidebarSearchFocused: Bool

    private struct GlobalSearchHit: Identifiable {
        let id: String
        let title: String
        let subtitle: String
        let icon: String
        let tab: SidebarTab
    }

    private var globalSearchHits: [GlobalSearchHit] {
        let raw = sidebarSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return [] }
        let q = raw.lowercased()
        var hits: [GlobalSearchHit] = []

        let settingsCatalog: [(String, String, String, SidebarTab)] = [
            ("Dashboard", "Status, Needs Attention & recent blocks", "shield", .dashboard),
            ("DNS & Firewall", "CleanBrowsing, Cloudflare, Split-DNS, .mobileconfig, DoH", "network", .dnsPresets),
            ("YouTube Restricted Mode", "Off, Moderate, Strict & Split-DNS profile", "play.rectangle", .dnsPresets),
            ("CleanBrowsing Family Split-DNS", "Reddit & YouTube override keeping redgifs.com blocked", "network", .dnsPresets),
            ("Websites & Keywords", "Blocked domains, allowlist, keywords, ignored words", "globe", .webFilter),
            ("Smart Content Shield", "Explicit detection, blocked topics, safe context exceptions", "shield.lefthalf.filled", .webFilter),
            ("Visual Shield", "On-device image & reel scanner, strict mode", "eye.slash", .browserHardening),
            ("Telegram Safe Chats", "Allowlist chats, hide global search, mini apps", "paperplane", .browserHardening),
            ("Mixed Sites & Telegram", "Reddit, X, Telegram, Discord switches", "bubble.left.and.bubble.right", .webFilter),
            ("Browsers", "Chrome, Edge, Brave, Firefox policies & Visual Shield", "safari", .browserHardening),
            ("Apps & New-App Guard", "Blocked apps, quarantine & App Inbox", "app.badge.checkmark", .appBlocker),
            ("Focus & Schedules", "Timed locks, daily schedules & allowances", "timer", .focusSchedules),
            ("Independent Block Sets", "Named app/site lock schedules & daily budgets", "calendar.badge.clock", .focusSchedules),
            ("Frozen Screen", "Emergency full-screen break lock", "snowflake", .focusSchedules),
            ("Settings Locks & Element Picker", "Lock System Settings toggles, panes, Date & Time, Firewall, FileVault & custom controls", "scope", .elementPicker),
            ("Screen Time Locks", "Content & Privacy, Web Content, Downtime, App Limits & Apple Account", "hourglass.badge.plus", .elementPicker),
            ("Protection & Cooldown", "Cooldown delay, passcode, profiles & backups", "lock.shield", .cooldownShield),
            ("App & Folder Protector", "Lock apps & folders against deletion", "folder.badge.gearshape", .protector),
            ("Activity Log", "Blocked events, search & insights", "list.bullet.rectangle", .auditLog),
        ]
        for (title, sub, icon, tab) in settingsCatalog {
            if title.lowercased().contains(q) || sub.lowercased().contains(q) {
                hits.append(GlobalSearchHit(id: "set:\(title)", title: title, subtitle: sub, icon: icon, tab: tab))
            }
        }

        let wf = viewModel.configuration.webFilter
        for d in wf.blockedDomains.sorted() where d.lowercased().contains(q) {
            hits.append(GlobalSearchHit(id: "bd:\(d)", title: d, subtitle: "Blocked domain", icon: "hand.raised", tab: .webFilter))
        }
        for p in wf.allowedWebPatterns.sorted() where p.lowercased().contains(q) {
            hits.append(GlobalSearchHit(id: "ad:\(p)", title: p, subtitle: "Allowed web pattern", icon: "checkmark.circle", tab: .webFilter))
        }
        for kw in wf.blockedKeywords.sorted() where kw.lowercased().contains(q) {
            hits.append(GlobalSearchHit(id: "kw:\(kw)", title: kw, subtitle: "Blocked keyword", icon: "text.magnifyingglass", tab: .webFilter))
        }
        for ig in wf.ignoredKeywords.sorted() where ig.lowercased().contains(q) {
            hits.append(GlobalSearchHit(id: "ig:\(ig)", title: ig, subtitle: "Ignored keyword", icon: "minus.circle", tab: .webFilter))
        }
        for topic in wf.brainStrictTopics.sorted() where topic.lowercased().contains(q) {
            hits.append(GlobalSearchHit(id: "bs:\(topic)", title: topic, subtitle: "Smart Shield blocked topic", icon: "brain", tab: .webFilter))
        }
        let allBlockedApps = viewModel.configuration.appBlocker.alwaysBlockedAppIdentifiers
            .union(viewModel.configuration.appBlocker.blockedAppIdentifiers)
            .sorted()
        for appID in allBlockedApps where appID.lowercased().contains(q) {
            hits.append(GlobalSearchHit(id: "ba:\(appID)", title: appID, subtitle: "Blocked app", icon: "app.dashed", tab: .appBlocker))
        }
        for allowed in viewModel.configuration.dns.allowedDomains.sorted() where allowed.lowercased().contains(q) {
            hits.append(GlobalSearchHit(id: "da:\(allowed)", title: allowed, subtitle: "DNS allowed domain", icon: "network", tab: .dnsPresets))
        }
        for set in viewModel.configuration.appBlocker.blockSets where set.name.lowercased().contains(q) {
            hits.append(GlobalSearchHit(id: "bset:\(set.id)", title: set.name, subtitle: "Independent Block Set", icon: "calendar.badge.clock", tab: .focusSchedules))
        }
        for pApp in viewModel.configuration.resourceProtection.protectedApps
            where pApp.displayName.lowercased().contains(q) || pApp.bundleIdentifier.lowercased().contains(q)
        {
            hits.append(GlobalSearchHit(id: "papp:\(pApp.bundleIdentifier)", title: pApp.displayName, subtitle: "Protected app", icon: "folder.badge.gearshape", tab: .protector))
        }
        for pDir in viewModel.configuration.resourceProtection.protectedFolders
            where pDir.displayName.lowercased().contains(q) || pDir.path.lowercased().contains(q)
        {
            hits.append(GlobalSearchHit(id: "pdir:\(pDir.path)", title: pDir.displayName, subtitle: "Protected folder", icon: "folder.badge.gearshape", tab: .protector))
        }
        return Array(hits.prefix(20))
    }

    var body: some View {
        Group {
            if viewModel.shouldShowOnboarding {
                OnboardingView(viewModel: viewModel)
            } else {
                NavigationSplitView {
                    VStack(spacing: 0) {
                        HStack(spacing: 6) {
                            Image(systemName: "magnifyingglass")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("Search settings & rules…", text: $sidebarSearchText)
                                .textFieldStyle(.plain)
                                .font(.callout)
                                .focused($isSidebarSearchFocused)
                            if !sidebarSearchText.isEmpty {
                                Button {
                                    sidebarSearchText = ""
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 6)
                        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 7))
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(Color.secondary.opacity(0.22), lineWidth: 1))
                        .padding(.horizontal, 10)
                        .padding(.top, 8)
                        .padding(.bottom, 6)

                        Button("") {
                            isSidebarSearchFocused = true
                        }
                        .keyboardShortcut("k", modifiers: .command)
                        .frame(width: 0, height: 0)
                        .opacity(0)
                        .accessibilityHidden(true)

                        if !sidebarSearchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            List(globalSearchHits) { hit in
                                Button {
                                    if hit.tab.isAdvancedTool { showAdvancedTools = true }
                                    viewModel.selectedTab = hit.tab
                                    sidebarSearchText = ""
                                    isSidebarSearchFocused = false
                                } label: {
                                    HStack(spacing: 8) {
                                        Image(systemName: hit.icon)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .frame(width: 14)
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text(hit.title)
                                                .font(.callout.weight(.medium))
                                                .lineLimit(1)
                                            Text(hit.subtitle)
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                        }
                                    }
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                            .listStyle(.sidebar)
                            .overlay {
                                if globalSearchHits.isEmpty {
                                    Text("No matches")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        } else {
                            List(selection: sidebarSelection) {
                                Section {
                                    ForEach(SidebarTab.primaryTabs, id: \.self) { tab in
                                        HStack(spacing: 6) {
                                            Label(tab.displayTitle, systemImage: tab.systemImage)
                                            Spacer(minLength: 4)
                                            if let isActive = sidebarShieldActive(for: tab) {
                                                Circle()
                                                    .fill(isActive ? Color.green.opacity(0.85) : Color.secondary.opacity(0.25))
                                                    .frame(width: 6, height: 6)
                                                    .accessibilityLabel(isActive ? "Active" : "Inactive")
                                            }
                                        }
                                        .tag(tab)
                                        .badge(tab == .cooldownShield ? viewModel.pendingChanges.count : 0)
                                    }
                                }

                                Section(isExpanded: $showAdvancedTools) {
                                    ForEach(SidebarTab.advancedTabs, id: \.self) { tab in
                                        Label(tab.displayTitle, systemImage: tab.systemImage)
                                            .tag(tab)
                                            .badge(advancedTabBadge(for: tab))
                                    }
                                } header: {
                                    HStack(spacing: 6) {
                                        Text("Advanced Tools")
                                        if !showAdvancedTools && viewModel.activeAdvancedToolsCount > 0 {
                                            Text("\(viewModel.activeAdvancedToolsCount) active")
                                                .font(.caption2.weight(.semibold))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1)
                                                .background(Color.orange.opacity(0.16), in: Capsule())
                                                .foregroundStyle(.orange)
                                        }
                                    }
                                }
                            }
                            .listStyle(.sidebar)
                        }
                    }
                    .safeAreaInset(edge: .bottom, spacing: 0) {
                        sidebarFooter
                    }
                    .navigationSplitViewColumnWidth(min: 205, ideal: 235)
                } detail: {
                    VStack(spacing: 0) {
                        connectionBanner
                        feedbackBanners
                        pendingCooldownBanner
                        if viewModel.isAwaitingInitialDaemonSnapshot {
                            reconnectingServiceView
                        } else {
                            detailView
                        }
                    }
                }
            }
        }
        .frame(minWidth: 920, minHeight: 620)
        .onAppear {
            if viewModel.selectedTab == .screenTimeLocks {
                viewModel.settingsLockerSubTab = .presets
                viewModel.selectedTab = .elementPicker
            } else if viewModel.selectedTab == .systemProfiles {
                viewModel.shouldExpandProfilesDisclosure = true
                viewModel.selectedTab = .cooldownShield
            } else if viewModel.selectedTab.isAdvancedTool {
                showAdvancedTools = true
            }
        }
        .onChange(of: viewModel.selectedTab) { _, newTab in
            if newTab == .screenTimeLocks {
                viewModel.settingsLockerSubTab = .presets
                viewModel.selectedTab = .elementPicker
            } else if newTab == .systemProfiles {
                viewModel.shouldExpandProfilesDisclosure = true
                viewModel.selectedTab = .cooldownShield
            } else if newTab.isAdvancedTool {
                showAdvancedTools = true
            }
        }
        .task {
            await viewModel.refresh()
        }
        .sheet(item: $viewModel.revealedProfilePasscodes) { passcodes in
            ProfileRemovalPasscodesSheet(viewModel: viewModel, passcodes: passcodes)
        }
        .sheet(isPresented: $viewModel.showQuickSetupSheet) {
            QuickSetupSheetView(viewModel: viewModel)
        }
        .alert(
            viewModel.pendingExtensionDeepLink?.title ?? "Lock Rule from Browser Extension?",
            isPresented: Binding(
                get: { viewModel.pendingExtensionDeepLink != nil },
                set: { if !$0 { viewModel.pendingExtensionDeepLink = nil } }
            ),
            presenting: viewModel.pendingExtensionDeepLink
        ) { req in
            Button(req.isLooseningRequest ? "Request Exception" : "Lock Rule") {
                Task { await viewModel.confirmPendingExtensionDeepLink() }
            }
            Button("Cancel", role: .cancel) {
                viewModel.pendingExtensionDeepLink = nil
            }
        } message: { req in
            if req.isLooseningRequest {
                Text("\(req.detailSummary)\n\nRule: \(req.rawRulePreview)\n\nIf protections are active, this exception will queue behind your Cooldown Delay (no bypass).")
            } else {
                Text("\(req.detailSummary)\n\nRule: \(req.rawRulePreview)\n\nOnce locked in CoreVeto, removing or loosening this rule requires your Cooldown Delay.")
            }
        }
        .overlay(alignment: .topTrailing) {
            if let event = viewModel.latestTriggeredBlockNotification {
                blockNotificationToast(event)
                    .padding(14)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
    }

    private func blockNotificationToast(_ event: BlockedEventRecord) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "shield.lefthalf.filled")
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("Blocked: \(event.target)")
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                Text(event.reason)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            if event.canApproveFromQuarantine == true,
               let bundleID = event.bundleIdentifier,
               !bundleID.isEmpty
            {
                if viewModel.configuration.appBlocker.newAppGuardMode != .lockCompletely
                    && !viewModel.isAppApproved(bundleID)
                    && !viewModel.isAppPendingApproval(bundleID)
                {
                    Button("Allow App") {
                        Task {
                            await viewModel.submit(
                                .approveNewApp(
                                    identifier: bundleID,
                                    isBrowserOrWebEngine: event.isBrowserOrWebEngine ?? false
                                )
                            )
                        }
                        viewModel.dismissTriggeredBlockNotification()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
                }
                Button("Inspect / Allow in Inbox") {
                    viewModel.inspectBlockedEventInInbox(event)
                    viewModel.dismissTriggeredBlockNotification()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            } else {
                Button("Inspect in Inbox") {
                    viewModel.inspectBlockedEventInInbox(event)
                    viewModel.dismissTriggeredBlockNotification()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
            Button {
                viewModel.dismissTriggeredBlockNotification()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption2)
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Color.orange.opacity(0.35), lineWidth: 1)
        )
        .shadow(radius: 6)
    }

    private var reconnectingServiceView: some View {
        VStack(spacing: 14) {
            ProgressView()
                .controlSize(.large)
            Text("Reconnecting to CoreVeto Service…")
                .font(.title3.weight(.semibold))
            Text("Your saved rules, DNS protection, firewall, and cooldowns remain active on disk while the background service restarts.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 420)
            HStack(spacing: 10) {
                Button("Retry Now") {
                    Task { await viewModel.retryDaemonConnection() }
                }
                .buttonStyle(.borderedProminent)
                Button("Start / Repair Service…") {
                    Task { await viewModel.updateHelperDaemon() }
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isInstallingOSProtection)
            }
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding()
    }

    private func sidebarShieldActive(for tab: SidebarTab) -> Bool? {
        if viewModel.isAwaitingInitialDaemonSnapshot {
            return nil
        }
        switch tab {
        case .dashboard:
            return nil
        case .dnsPresets:
            return viewModel.configuration.dns.hasActiveRestrictions
        case .webFilter:
            return viewModel.configuration.webFilter.hasActiveRestrictions
                || viewModel.configuration.remoteLists.hasActiveRestrictions
        case .browserHardening:
            return viewModel.configuration.browserHardening.hasActiveRestrictions
        case .appBlocker:
            return viewModel.configuration.appBlocker.hasActiveRestrictions
        case .focusSchedules:
            return viewModel.configuration.appBlocker.focusModeEnabled
                || viewModel.configuration.appBlocker.isLocked(at: viewModel.now)
                || viewModel.configuration.appBlocker.dailySchedule.enabled
        case .elementPicker:
            return viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked
                && !viewModel.configuration.shields.blockedSettingsItems.isEmpty
        case .cooldownShield:
            return viewModel.configuration.shields.hasAnyTamperShieldActive
        default:
            return nil
        }
    }

    private func advancedTabBadge(for tab: SidebarTab) -> Int {
        switch tab {
        case .protector:
            return viewModel.configuration.resourceProtection.protectedApps.count
                + viewModel.configuration.resourceProtection.protectedFolders.count
        default:
            return 0
        }
    }

    private var sidebarSelection: Binding<SidebarTab?> {
        Binding(
            get: { viewModel.selectedTab },
            set: { newValue in
                if let newValue {
                    viewModel.selectedTab = newValue
                }
            }
        )
    }

    @ViewBuilder
    private var detailView: some View {
        switch viewModel.selectedTab {
        case .dashboard:
            DashboardView(viewModel: viewModel)
        case .cooldownShield:
            CooldownShieldView(viewModel: viewModel)
        case .screenTimeLocks, .elementPicker:
            SettingsAndElementPickerView(viewModel: viewModel)
        case .systemProfiles:
            CooldownShieldView(viewModel: viewModel)
        case .dnsPresets:
            UnifiedDNSView(viewModel: viewModel)
        case .webFilter:
            WebFilterView(viewModel: viewModel)
        case .browserHardening:
            BrowserHardeningView(viewModel: viewModel)
        case .appBlocker:
            AppBlockerView(viewModel: viewModel)
        case .focusSchedules:
            FocusSchedulesView(viewModel: viewModel)
        case .protector:
            ResourceProtectorView(viewModel: viewModel)
        case .auditLog:
            AuditLogView(viewModel: viewModel)
        }
    }

    @ViewBuilder
    private var sidebarFooter: some View {
        let dotColor: Color = {
            switch viewModel.connectionMode {
            case .connected:
                return viewModel.isDaemonUpdateAvailable ? .orange : .green
            case .disconnected:
                return .orange
            case .localSandbox:
                return .blue
            }
        }()

        let appVersion = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? CoreGuardPaths.daemonVersion
        let helpText: String = {
            if case let .connected(daemonVer, _, _) = viewModel.connectionMode {
                if daemonVer != appVersion {
                    return "Connected to CoreVeto (App v\(appVersion), service v\(daemonVer)). Press ⌘R to refresh."
                }
                return "Connected to CoreVeto background service (v\(appVersion)). Press ⌘R to refresh."
            }
            return "Disconnected — click to retry connecting to CoreVeto."
        }()

        VStack(spacing: 0) {
            Divider()
            Button {
                if !viewModel.isConnectedToDaemon {
                    Task { await viewModel.refresh() }
                }
            } label: {
                HStack(spacing: 8) {
                    Circle()
                        .fill(dotColor)
                        .frame(width: 7, height: 7)
                    Text("v\(appVersion)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(helpText)
        }
        .background(.bar)
    }

    @ViewBuilder
    private var pendingCooldownBanner: some View {
        if !viewModel.pendingChanges.isEmpty
            && viewModel.selectedTab != .cooldownShield
            && viewModel.selectedTab != .dashboard
            && viewModel.selectedTab != .dnsPresets
            && viewModel.selectedTab != .webFilter
            && viewModel.selectedTab != .browserHardening
        {
            let readyCount = viewModel.readyToConfirmCount
            let coolingCount = viewModel.coolingDownCount
            let hasReady = readyCount > 0

            HStack(spacing: 8) {
                Image(systemName: "hourglass.circle.fill")
                    .foregroundStyle(hasReady ? .green : .orange)
                Text(pendingCooldownBannerText(readyCount: readyCount, coolingCount: coolingCount))
                    .font(.caption.weight(.medium))
                Spacer()
                if hasReady {
                    Button("View Cooldowns") {
                        viewModel.selectedTab = .cooldownShield
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                    .controlSize(.small)
                } else {
                    Button("View Cooldowns") {
                        viewModel.selectedTab = .cooldownShield
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(.horizontal)
            .padding(.vertical, 6)
            .background((hasReady ? Color.green : Color.orange).opacity(0.10))
        }
    }

    private func pendingCooldownBannerText(readyCount: Int, coolingCount: Int) -> String {
        if readyCount > 0 {
            let base = "\(readyCount) change\(readyCount == 1 ? "" : "s") ready to confirm"
            if coolingCount > 0 {
                return "\(base) · \(coolingCount) cooling down"
            }
            return base
        }
        let total = viewModel.pendingChanges.count
        let prefix = "\(total) pending change\(total == 1 ? "" : "s")"
        if let nextReady = viewModel.earliestPendingReadyDate {
            let remaining = max(0, nextReady.timeIntervalSince(viewModel.now))
            return "\(prefix) · next unlocks in \(CoreGuardFormatters.formatCountdown(remaining))"
        }
        return prefix
    }

    @ViewBuilder
    private var connectionBanner: some View {
        switch viewModel.connectionMode {
        case let .connected(version, _, _):
            if viewModel.isDaemonUpdateAvailable {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                        .foregroundStyle(.orange)
                    Text("Background service update available (v\(version) → v\(CoreGuardPaths.daemonVersion))")
                        .font(.caption.weight(.medium))
                    Spacer()
                    Button(viewModel.isInstallingOSProtection ? "Updating Service..." : "Update Service...") {
                        Task { await viewModel.updateHelperDaemon() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.small)
                    .disabled(viewModel.isInstallingOSProtection)
                }
                .padding(.horizontal)
                .padding(.vertical, 6)
                .background(Color.orange.opacity(0.10))
            }

        case let .disconnected(reason):
            if viewModel.isAwaitingInitialDaemonSnapshot {
                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text(reason)
                        .font(.caption)
                        .lineLimit(1)
                    Spacer()
                    Button("Retry") {
                        Task { await viewModel.retryDaemonConnection() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.horizontal)
                .padding(.vertical, 6)
                .background(Color.blue.opacity(0.08))
            } else {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text("Protection service disconnected: \(reason)")
                        .font(.caption)
                        .lineLimit(1)
                    Spacer()
                    if viewModel.isOSProtectionInstalled {
                        Button(viewModel.isInstallingOSProtection ? "Repairing Service..." : "Start / Repair Service...") {
                            Task { await viewModel.updateHelperDaemon() }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(viewModel.isInstallingOSProtection)
                    } else {
                        Button("Enable OS Protection...") {
                            viewModel.explicitOnboardingRequested = true
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    Button("Retry") {
                        Task { await viewModel.retryDaemonConnection() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Button("Preview Locally") {
                        viewModel.enableLocalSandbox()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.horizontal)
                .padding(.vertical, 8)
                .background(Color.orange.opacity(0.12))
            }

        case .localSandbox:
            HStack(spacing: 8) {
                Image(systemName: "testtube.2")
                    .foregroundStyle(.blue)
                Text("Local Policy Preview Active — Enable Protection to enforce rules")
                    .font(.caption)
                Spacer()
                if viewModel.isOSProtectionInstalled {
                    Button(viewModel.isInstallingOSProtection ? "Repairing Service..." : "Repair Service...") {
                        Task { await viewModel.updateHelperDaemon() }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(viewModel.isInstallingOSProtection)
                } else {
                    Button("Enable OS Protection...") {
                        viewModel.explicitOnboardingRequested = true
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
                Button("Reconnect") {
                    Task { await viewModel.retryDaemonConnection() }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(.horizontal)
            .padding(.vertical, 6)
            .background(Color.blue.opacity(0.08))
        }
    }

    @ViewBuilder
    private var feedbackBanners: some View {
        if let error = viewModel.errorBannerMessage {
            HStack {
                Image(systemName: "xmark.octagon.fill")
                    .foregroundStyle(.red)
                Text(error)
                    .font(.caption)
                Spacer()
                Button("Dismiss") {
                    viewModel.errorBannerMessage = nil
                }
                .buttonStyle(.borderless)
                .font(.caption)
            }
            .padding(.horizontal)
            .padding(.vertical, 6)
            .background(Color.red.opacity(0.12))
        } else if let status = viewModel.statusBannerMessage {
            HStack {
                Image(systemName: "info.circle.fill")
                    .foregroundStyle(.secondary)
                Text(status)
                    .font(.caption)
                Spacer()
                Button("Dismiss") {
                    viewModel.statusBannerMessage = nil
                }
                .buttonStyle(.borderless)
                .font(.caption)
            }
            .padding(.horizontal)
            .padding(.vertical, 5)
            .background(Color.secondary.opacity(0.08))
        }
    }
}

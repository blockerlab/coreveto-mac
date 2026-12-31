import AppKit
import CorePolicy
import SwiftUI

struct WebFilterView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var selectedSubTab: WebFilterSubTab = .websitesAndFilters
    @State private var customSitesMode: CustomSitesMode = .blocked
    @State private var showSafeSearchDetails: Bool = false
    @State private var showFeedTuning: Bool = false
    @State private var showRuleTester: Bool = false
    @State private var showServiceCatalogSheet: Bool = false
    @State private var serviceCatalogInitialSelection: ServiceCatalogSheet.SidebarSelection = .all
    @State private var showAutoExemptAppleList: Bool = false
    @State private var newKeywordTabAllowedInput: String = ""
    @State private var newKeywordTabAllowedScanKeywords: Bool = false

    @State private var remoteBaseURLInput: String = RemoteBlocklistFeed.defaultBaseURL
    @State private var customSubName: String = ""
    @State private var customSubURL: String = ""
    @State private var customSubKind: CustomBlocklistKind = .domains
    @State private var customSubError: String?
    @State private var newDomainsInput: String = ""
    @State private var newAllowedPatternsInput: String = ""
    @State private var newKeywordsInput: String = ""
    @State private var newIgnoredKeywordsInput: String = ""
    @State private var showContextBrain: Bool = false
    @State private var newStrictTopicInput: String = ""
    @State private var newContextNoteInput: String = ""
    @State private var nativeTier2Available: Bool = false
    @State private var appPickerSearchText: String = ""
    @State private var installedAppsForScanner: [InstalledApplicationInfo] = []
    @State private var appIconsByBundleID: [String: NSImage] = [:]
    @State private var trustedAppRejectionNotice: String?
    @State private var pendingEmbeddedWebEngineExemption: (bundleID: String, appName: String)? = nil
    @State private var ruleTestQuery: String = ""
    @State private var ruleTestResult: RuleEvaluationResult?
    @State private var mediaRuleHostInput: String = ""
    @State private var mediaRuleAction: BrowserMediaAction = .blockMedia
    @State private var mediaRuleSelectorsInput: String = ""
    @State private var mediaRuleExpiryMinutes: Int = 0
    @State private var companionIDInput: String = ""
    @State private var showCompanionOverride: Bool = false

    private enum WebFilterSubTab: String, CaseIterable, Identifiable {
        case websitesAndFilters = "Sites & Packs"
        case keywords = "Keywords"
        case distractionsAndMedia = "Distractions & Elements"

        var id: String { rawValue }
    }

    private enum CustomSitesMode: String, CaseIterable, Identifiable {
        case blocked = "Blocked"
        case allowed = "Allowed Exceptions"

        var id: String { rawValue }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Web & Keywords")
                    .font(.title2.bold())

                InlinePendingCooldownsCard(
                    title: "Pending Web & Keyword Changes",
                    changes: viewModel.pendingWebFilterChanges,
                    viewModel: viewModel
                )

                Picker("Web Filter Section", selection: $selectedSubTab) {
                    ForEach(WebFilterSubTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                switch selectedSubTab {
                case .websitesAndFilters:
                    websitesAndFiltersTab
                case .keywords:
                    keywordsTab
                case .distractionsAndMedia:
                    distractionsAndMediaTab
                }
            }
            .padding()
        }
        .onAppear {
            remoteBaseURLInput = viewModel.configuration.remoteLists.baseURL
            if companionIDInput.isEmpty {
                companionIDInput = viewModel.configuration.browserHardening.companionExtensionID
            }
            if installedAppsForScanner.isEmpty {
                loadInstalledAppsForScanner()
            }
        }
        .onChange(of: viewModel.configuration.remoteLists.baseURL) { _, newValue in
            remoteBaseURLInput = newValue
        }
        .onChange(of: viewModel.configuration.browserHardening.companionExtensionID) { _, newValue in
            companionIDInput = newValue
        }
        .sheet(isPresented: $showServiceCatalogSheet) {
            ServiceCatalogSheet(viewModel: viewModel, initialSelection: serviceCatalogInitialSelection)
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
                trustedAppRejectionNotice = nil
                appPickerSearchText = ""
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

    // MARK: - Sub-Tab 1: Websites & Filters

    private var websitesAndFiltersTab: some View {
        let wf = viewModel.configuration.webFilter
        let rl = viewModel.configuration.remoteLists

        return VStack(alignment: .leading, spacing: 16) {
            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    PolicySectionHeader(
                        "SafeSearch & Live Filter Feeds",
                        systemImage: "globe",
                        help: PolicyHelpContent(
                            title: "SafeSearch & Live Filter Feeds",
                            summary: "Forces SafeSearch on major search engines and keeps curated community blocklists automatically synced.",
                            howToUse: "Turn both ON for effortless baseline web filtering, then toggle any Category Packs below.",
                            cooldownNote: "Disabling SafeSearch requires Standard delay; disabling Live Feeds requires Critical delay."
                        )
                    )

                    PolicyToggleRow(
                        title: "Enforce SafeSearch",
                        subtitle: "Forces strict SafeSearch across Google, Bing, DuckDuckGo, Brave, and Yahoo.",
                        isOn: Binding(
                            get: { wf.safeSearchEnforced },
                            set: { value in Task { await viewModel.submit(.setSafeSearchEnforced(value)) } }
                        ),
                        help: PolicyHelpContent(
                            title: "Enforce SafeSearch",
                            summary: "Enforces strict SafeSearch via DNS CNAME rewrites and managed browser policies.",
                            howToUse: "Recommended ON for everyone.",
                            cooldownNote: "Disabling requires Standard cooldown."
                        )
                    )

                    Divider()

                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Search Engine Access Control")
                                .font(.subheadline.weight(.medium))
                            Text("Block unfiltered meta-search engines or restrict to approved SafeSearch engines.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker(
                            "Search Engine Policy",
                            selection: Binding(
                                get: { wf.searchEngineMode },
                                set: { mode in Task { await viewModel.submit(.setSearchEngineMode(mode)) } }
                            )
                        ) {
                            ForEach(SearchEngineEnforcementMode.allCases, id: \.self) { mode in
                                Text(mode.displayName).tag(mode)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                        .frame(width: 220)
                    }

                    if wf.searchEngineMode == .strictAllowlist {
                        FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                            ForEach(SearchEngineCatalog.majorEngines) { engine in
                                let allowed = wf.approvedSearchEngineIDs.contains(engine.id)
                                Button {
                                    var next = wf.approvedSearchEngineIDs
                                    if allowed {
                                        next.remove(engine.id)
                                    } else {
                                        next.insert(engine.id)
                                    }
                                    Task { await viewModel.submit(.setApprovedSearchEngines(next)) }
                                } label: {
                                    HStack(spacing: 4) {
                                        Image(systemName: allowed ? "checkmark.circle.fill" : "circle")
                                            .font(.caption2)
                                            .foregroundStyle(allowed ? Color.green : Color.secondary)
                                        Text(engine.displayName)
                                            .font(.caption)
                                    }
                                    .padding(.horizontal, 9)
                                    .padding(.vertical, 4)
                                    .background(
                                        (allowed ? Color.green : Color.secondary).opacity(allowed ? 0.12 : 0.08),
                                        in: Capsule()
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.leading, 4)
                    }

                    Divider()

                    PolicyToggleRow(
                        title: "Auto-Updated Community Filter Feeds",
                        subtitle: "Automatically syncs curated adult, proxy, AI-NSFW, and anonymous-viewer blocklists.",
                        isOn: Binding(
                            get: { rl.enabled },
                            set: { enabled in Task { await viewModel.submit(.setRemoteListsEnabled(enabled)) } }
                        ),
                        help: PolicyHelpContent(
                            title: "Community Live Filter Feeds",
                            summary: "Downloads plain-text domain, keyword, URL-pattern, and proxy-browser lists from your configured feed source.",
                            howToUse: "Keep ON for automatically refreshed protection. Expand Feed Sync & Source Tuning below to customize individual feeds.",
                            cooldownNote: "Disabling requires Critical cooldown."
                        )
                    )

                    if rl.enabled {
                        HStack(spacing: 10) {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                            Text("Synced: \(viewModel.remoteListsStatus.activeDomainCount.formatted()) domains · \(viewModel.remoteListsStatus.activeKeywordCount.formatted()) keywords · \(viewModel.remoteListsStatus.activeURLSubstringCount.formatted()) URL patterns")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button(viewModel.remoteListsStatus.isSyncing ? "Syncing..." : "Sync Now") {
                                Task { await viewModel.syncRemoteBlocklistsNow() }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(viewModel.remoteListsStatus.isSyncing || !viewModel.isConnectedToDaemon)
                        }
                        .padding(8)
                        .background(Color.green.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                        .padding(.leading, 20)

                        if viewModel.remoteListsStatus.activeKeywordCount > 0
                            && (wf.keywordScope != .browsersAndWindowContent || !viewModel.accessibilityGranted)
                        {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.orange)
                                Text("Live keyword feeds require \"Browsers + Window Content\" scope and macOS Accessibility permission.")
                                    .font(.caption)
                                Spacer()
                                if wf.keywordScope != .browsersAndWindowContent {
                                    Button("Enable Window Scope") {
                                        Task { await viewModel.submit(.setKeywordScope(.browsersAndWindowContent)) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                                if !viewModel.accessibilityGranted {
                                    Button("Accessibility Settings") {
                                        viewModel.openAccessibilitySettings()
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                            .padding(8)
                            .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                            .padding(.leading, 20)
                        }
                    }

                    ClickableDisclosureGroup("Feed Sync & Source Tuning", isExpanded: $showFeedTuning) {
                        feedTuningContent
                            .padding(.top, 8)
                    }
                    .font(.caption.weight(.medium))
                    .padding(.leading, 20)

                    ClickableDisclosureGroup("What this enforces", isExpanded: $showSafeSearchDetails) {
                        VStack(alignment: .leading, spacing: 5) {
                            detailRow(
                                title: "SafeSearch enforcement",
                                detail: "LocalDNSProxyServer rewrites Google/Bing/DuckDuckGo/Brave/Yahoo DNS responses to SafeSearch VIPs, while BrowserPolicyWriter locks ForceGoogleSafeSearch and ForceBingSafeSearch=2."
                            )
                            detailRow(
                                title: "Domain & feed blocking",
                                detail: "LocalDNSProxyServer returns NXDOMAIN for blocked domains and BrowserPolicyWriter blocks them in Chromium URLBlocklist and Firefox WebsiteFilter (plus /etc/hosts when enabled in Categories & Services)."
                            )
                            detailRow(
                                title: "YouTube Filtering",
                                detail: "Configured in DNS & Firewall so YouTube Restricted Mode and Split-DNS stay together in one place."
                            )
                        }
                        .padding(.top, 6)
                    }
                    .font(.caption.weight(.medium))
                    .padding(.leading, 20)
                }
                .padding(.vertical, 4)
            }

            categoriesAndServicesCard

            customWebsitesCard
        }
    }

    private var categoriesAndServicesCard: some View {
        let wf = viewModel.configuration.webFilter
        let rl = viewModel.configuration.remoteLists
        let activeServices = ServiceCatalog.allServices.filter { wf.effectiveServiceScope(for: $0) != nil }

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    PolicySectionHeader(
                        "Categories & Services",
                        systemImage: "square.grid.2x2",
                        help: PolicyHelpContent(
                            title: "Categories & Services",
                            summary: "Browse \(ServiceCatalog.allServices.count) individually toggleable services across 10 categories (with App + Web scope for native apps) plus optional runtime HaGeZi & OISD DNS blocklists.",
                            howToUse: "Click Browse & Customize Services to toggle individual platforms, select whole categories, or opt into runtime community DNS lists.",
                            cooldownNote: "Unblocking a service or category requires your Cooldown Delay."
                        )
                    )
                    Spacer()
                    if !rl.enabledCommunityFeeds.isEmpty {
                        Button {
                            serviceCatalogInitialSelection = .communityDNS
                            showServiceCatalogSheet = true
                        } label: {
                            Label("\(rl.enabledCommunityFeeds.count) DNS List\(rl.enabledCommunityFeeds.count == 1 ? "" : "s")", systemImage: "network.badge.shield.half.filled")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.green)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.green.opacity(0.12), in: Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                    Button {
                        serviceCatalogInitialSelection = .all
                        showServiceCatalogSheet = true
                    } label: {
                        Label("Browse & Customize Services…", systemImage: "slider.horizontal.3")
                            .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                // Category summary pills
                FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                    ForEach(ServiceCategory.allCases) { category in
                        let active = wf.activeServiceCount(in: category)
                        let total = ServiceCatalog.services(in: category).count
                        Button {
                            serviceCatalogInitialSelection = .category(category)
                            showServiceCatalogSheet = true
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: category.symbolName)
                                    .font(.caption2)
                                Text(category.displayName)
                                    .font(.caption.weight(active > 0 ? .semibold : .regular))
                                Text(active > 0 ? "\(active)/\(total)" : "\(total)")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(active > 0 ? Color.accentColor : Color.secondary)
                            }
                            .padding(.horizontal, 9)
                            .padding(.vertical, 5)
                            .background(
                                (active > 0 ? Color.accentColor : Color.secondary).opacity(active > 0 ? 0.13 : 0.08),
                                in: Capsule()
                            )
                            .overlay(
                                Capsule().stroke(
                                    (active > 0 ? Color.accentColor : Color.secondary).opacity(active > 0 ? 0.30 : 0.12),
                                    lineWidth: 1
                                )
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }

                if activeServices.isEmpty {
                    Text("No category services blocked yet. Click any category pill or Browse & Customize Services to pick individual apps and sites.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Divider()
                    Text("Blocked Services (\(activeServices.count))")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                        ForEach(activeServices) { item in
                            if let scope = wf.effectiveServiceScope(for: item) {
                                HStack(spacing: 4) {
                                    Text(item.name)
                                        .font(.caption.weight(.medium))
                                    if item.supportsAppScope {
                                        Text(scope == .appAndWeb ? "App+Web" : (scope == .appOnly ? "App" : "Web"))
                                            .font(.system(size: 9, weight: .semibold))
                                            .foregroundStyle(.secondary)
                                    }
                                    Button {
                                        Task { await viewModel.submit(.setServiceBlock(serviceID: item.id, scope: nil)) }
                                    } label: {
                                        Image(systemName: "xmark.circle.fill")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.plain)
                                    .help("Unblock \(item.name) (Cooldown applies)")
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(Color.red.opacity(0.09), in: Capsule())
                            }
                        }
                    }
                }

                Divider()

                PolicyToggleRow(
                    title: "Enforce Domain Blocks System-Wide (/etc/hosts)",
                    subtitle: "Blocks pure domains in Safari and non-browser apps while preserving Chromium URLBlocklist capacity.",
                    isOn: Binding(
                        get: { wf.hostsProtectionEnabled },
                        set: { value in Task { await viewModel.submit(.setHostsProtectionEnabled(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "System Hosts Protection",
                        summary: "Maintains a managed block inside /etc/hosts for blocked domains without subpage exceptions.",
                        howToUse: "Recommended ON when blocking many domains or using Safari alongside Chromium browsers.",
                        cooldownNote: "Disabling requires Critical cooldown."
                    )
                )
            }
            .padding(.vertical, 4)
        }
    }

    private var customWebsitesCard: some View {
        let wf = viewModel.configuration.webFilter

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    PolicySectionHeader(
                        "Custom Websites",
                        systemImage: "list.bullet.rectangle",
                        help: PolicyHelpContent(
                            title: "Custom Websites",
                            summary: "Add custom blocked websites/paths or allow specific exceptions when a parent domain or category pack is blocked.",
                            howToUse: "Enter comma-separated domains like example.com or paths like reddit.com/r/swift.",
                            cooldownNote: "Removing blocked sites or adding exceptions while filters are active requires Standard cooldown."
                        )
                    )
                    Spacer()
                    Picker("Site List", selection: $customSitesMode) {
                        Text("Blocked (\(wf.blockedDomains.count))").tag(CustomSitesMode.blocked)
                        Text("Allowed Exceptions (\(wf.allowedWebPatterns.count))").tag(CustomSitesMode.allowed)
                    }
                    .pickerStyle(.menu)
                    .labelsHidden()
                    .frame(width: 195)
                }

                if customSitesMode == .blocked {
                    HStack {
                        TextField("Add domain(s), comma-separated (e.g. example.com, site.com/reels)", text: $newDomainsInput)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit(addDomains)
                        Button("Block Domain", action: addDomains)
                            .buttonStyle(.borderedProminent)
                            .disabled(newDomainsInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if wf.blockedDomains.isEmpty {
                        Text("No custom blocked websites added yet (\(wf.effectiveBlockedDomains.count) total active from packs).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(wf.blockedDomains.sorted(), id: \.self) { domain in
                            HStack {
                                Text(domain)
                                    .font(.system(.subheadline, design: .monospaced))
                                Spacer()
                                Button("Remove", role: .destructive) {
                                    Task { await viewModel.submit(.removeBlockedDomains([domain])) }
                                }
                                .buttonStyle(.borderless)
                                .controlSize(.small)
                            }
                        }
                    }
                } else {
                    HStack {
                        TextField("Allow domain or subpage (e.g. wikipedia.org, reddit.com/r/swift)", text: $newAllowedPatternsInput)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit(addAllowedPatterns)
                        Button("Allow Exception", action: addAllowedPatterns)
                            .buttonStyle(.borderedProminent)
                            .disabled(newAllowedPatternsInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if wf.allowedWebPatterns.isEmpty {
                        Text("No allowed website exceptions configured.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(wf.allowedWebPatterns.sorted(), id: \.self) { pattern in
                            let scanActive = wf.isAllowedPatternKeywordScanned(pattern)
                            HStack(spacing: 8) {
                                Text(pattern)
                                    .font(.system(.subheadline, design: .monospaced))
                                Button {
                                    Task {
                                        await viewModel.submit(.setAllowedPatternKeywordScan(pattern: pattern, scanKeywords: !scanActive))
                                    }
                                } label: {
                                    Text(scanActive ? "Scan Keywords" : "Full Allow")
                                        .font(.system(size: 10, weight: .semibold))
                                        .foregroundStyle(scanActive ? .orange : .green)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background((scanActive ? Color.orange : Color.green).opacity(0.14), in: Capsule())
                                }
                                .buttonStyle(.plain)
                                .help(scanActive ? "Click to switch to Full Allow (skip keywords)" : "Click to keep keyword scanning active on this allowed page")
                                Spacer()
                                Button("Remove", role: .destructive) {
                                    Task { await viewModel.submit(.removeAllowedWebPatterns([pattern])) }
                                }
                                .buttonStyle(.borderless)
                                .controlSize(.small)
                            }
                        }
                    }
                }

                Divider()

                ClickableDisclosureGroup("Test a Website (Rule Evaluator)", isExpanded: $showRuleTester) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            TextField("Enter URL or domain to test (e.g. reddit.com/r/swift)", text: $ruleTestQuery)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(runRuleEvaluation)
                            Button("Test Rule", action: runRuleEvaluation)
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .disabled(ruleTestQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }

                        if let result = ruleTestResult {
                            VStack(alignment: .leading, spacing: 6) {
                                Label(
                                    result.isBlocked ? "BLOCKED: \(result.summary)" : "ALLOWED: \(result.summary)",
                                    systemImage: result.isBlocked ? "xmark.octagon.fill" : "checkmark.circle.fill"
                                )
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(result.isBlocked ? .red : .green)
                                ForEach(result.layerNotes, id: \.self) { note in
                                    Text("• \(note)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background((result.isBlocked ? Color.red : Color.green).opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                    .padding(.top, 6)
                }
                .font(.caption.weight(.semibold))
            }
            .padding(.vertical, 4)
        }
    }

    private var feedTuningContent: some View {
        let rl = viewModel.configuration.remoteLists
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                TextField("Base raw feed URL", text: $remoteBaseURLInput)
                    .textFieldStyle(.roundedBorder)
                Button("Update URL") {
                    Task { await viewModel.submit(.setRemoteListsBaseURL(remoteBaseURLInput)) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(remoteBaseURLInput.trimmingCharacters(in: .whitespacesAndNewlines) == rl.baseURL)
            }

            HStack(spacing: 12) {
                Toggle(
                    "Auto-refresh every",
                    isOn: Binding(
                        get: { rl.autoSyncEnabled },
                        set: { enabled in
                            Task {
                                await viewModel.submit(.setRemoteAutoSync(enabled: enabled, intervalHours: rl.autoSyncIntervalHours))
                            }
                        }
                    )
                )
                Picker(
                    "Interval",
                    selection: Binding(
                        get: { rl.autoSyncIntervalHours },
                        set: { hours in
                            Task {
                                await viewModel.submit(.setRemoteAutoSync(enabled: rl.autoSyncEnabled, intervalHours: hours))
                            }
                        }
                    )
                ) {
                    Text("1 hour").tag(1)
                    Text("6 hours").tag(6)
                    Text("12 hours").tag(12)
                    Text("24 hours").tag(24)
                }
                .labelsHidden()
                .frame(width: 110)

                Spacer()
                if let synced = viewModel.remoteListsStatus.lastSucceededAt {
                    Text("Synced \(synced.formatted(date: .abbreviated, time: .shortened)) (\(viewModel.remoteListsStatus.revisionID))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            if let lastError = viewModel.remoteListsStatus.lastError, !lastError.isEmpty {
                Label("Last sync error: \(lastError)", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            VStack(alignment: .leading, spacing: 8) {
                remoteFeedGroupRow(
                    group: .adult,
                    summary: "Enforces \(viewModel.remoteListsStatus.count(for: .adultDomains)) domains, \(viewModel.remoteListsStatus.count(for: .adultKeywords)) keywords, and \(viewModel.remoteListsStatus.count(for: .adultURLSubstrings)) URL patterns"
                )
                remoteFeedGroupRow(
                    group: .proxies,
                    summary: "Enforces \(viewModel.remoteListsStatus.count(for: .proxyDomains)) domains, \(viewModel.remoteListsStatus.count(for: .proxyKeywords)) keywords, and \(viewModel.remoteListsStatus.count(for: .proxyURLSubstrings)) URL patterns"
                )
                remoteFeedGroupRow(
                    group: .aiNSFW,
                    summary: "Enforces \(viewModel.remoteListsStatus.count(for: .aiNSFWDomains)) domains, \(viewModel.remoteListsStatus.count(for: .aiNSFWKeywords)) keywords, and \(viewModel.remoteListsStatus.count(for: .aiNSFWURLSubstrings)) URL patterns"
                )
                remoteFeedGroupRow(
                    group: .anonViewers,
                    summary: "Enforces \(viewModel.remoteListsStatus.count(for: .anonViewerDomains)) domains and \(viewModel.remoteListsStatus.count(for: .anonViewerURLSubstrings)) URL patterns"
                )
                remoteFeedGroupRow(
                    group: .unmanagedBrowsers,
                    summary: "Blocks \(viewModel.remoteListsStatus.count(for: .unmanagedProxyBrowsers)) additional browser package IDs in Unmanaged Browser Protection"
                )

                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Alternative Search Engine Feeds")
                            .font(.caption.weight(.semibold))
                        Text("High-priority (\(viewModel.remoteListsStatus.count(for: .searchEnginesHighPriorityDomains))) & full catalog (\(viewModel.remoteListsStatus.count(for: .searchEnginesDomains))) domains")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Picker(
                        "Search Engine Feeds",
                        selection: Binding(
                            get: { rl.searchEngineFeedMode },
                            set: { mode in Task { await viewModel.submit(.setRemoteSearchEngineFeedMode(mode)) } }
                        )
                    ) {
                        ForEach(RemoteSearchEngineFeedMode.allCases, id: \.self) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 170)
                }
            }
            .opacity(rl.enabled ? 1.0 : 0.55)

            Divider()
                .padding(.vertical, 4)

            customSubscriptionsSection(rl: rl)
        }
    }

    @ViewBuilder
    private func customSubscriptionsSection(rl: RemoteBlocklistsPolicy) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Custom External List Subscriptions")
                    .font(.caption.weight(.semibold))
                Text("Subscribe to any public HTTPS hosts, domain, or IP/CIDR blocklist. Once enabled, disabling or removing a subscription requires your Asymmetric Cooldown Delay.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 8) {
                TextField("List name", text: $customSubName)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 140)
                TextField("Enter public HTTPS list URL", text: $customSubURL)
                    .textFieldStyle(.roundedBorder)
                Picker("Format", selection: $customSubKind) {
                    ForEach(CustomBlocklistKind.allCases, id: \.self) { kind in
                        Text(kind.displayName).tag(kind)
                    }
                }
                .labelsHidden()
                .frame(width: 135)
                Button("Add") {
                    do {
                        let validatedURL = try RemoteBlocklistsPolicy.validateCustomSubscriptionURL(customSubURL)
                        let trimmedName = customSubName.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !trimmedName.isEmpty else {
                            customSubError = "Enter a short name for this subscription."
                            return
                        }
                        customSubError = nil
                        let sub = CustomBlocklistSubscription(
                            name: String(trimmedName.prefix(80)),
                            url: validatedURL,
                            kind: customSubKind,
                            enabled: true
                        )
                        customSubName = ""
                        customSubURL = ""
                        Task { await viewModel.submit(.addCustomBlocklistSubscription(sub)) }
                    } catch {
                        customSubError = error.localizedDescription
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(
                    customSubName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    || customSubURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }

            if let customSubError {
                Label(customSubError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption2)
                    .foregroundStyle(.red)
            }

            if !rl.customSubscriptions.isEmpty {
                VStack(spacing: 0) {
                    ForEach(rl.customSubscriptions) { sub in
                        let entryCount = viewModel.remoteListsStatus.entryCountsByCustomID[sub.id] ?? 0
                        let subError = viewModel.remoteListsStatus.errorsByCustomID[sub.id]
                        let hostLabel = URL(string: sub.url)?.host ?? sub.url
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(sub.name)
                                        .font(.caption.weight(.medium))
                                    Text(sub.kind.displayName)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(Color.secondary.opacity(0.12), in: Capsule())
                                    if entryCount > 0 {
                                        Text("\(entryCount.formatted()) entries")
                                            .font(.caption2)
                                            .foregroundStyle(.green)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Color.green.opacity(0.12), in: Capsule())
                                    }
                                }
                                Text(hostLabel)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                if let subError, !subError.isEmpty {
                                    Text(subError)
                                        .font(.caption2)
                                        .foregroundStyle(.red)
                                        .lineLimit(2)
                                }
                            }
                            Spacer()
                            Toggle(
                                isOn: Binding(
                                    get: { sub.enabled },
                                    set: { enabled in
                                        Task { await viewModel.submit(.setCustomBlocklistSubscriptionEnabled(id: sub.id, enabled: enabled)) }
                                    }
                                )
                            ) {
                                EmptyView()
                            }
                            .toggleStyle(.switch)
                            .labelsHidden()
                            Button(role: .destructive) {
                                Task { await viewModel.submit(.removeCustomBlocklistSubscription(id: sub.id)) }
                            } label: {
                                Image(systemName: "trash")
                                    .font(.caption)
                            }
                            .buttonStyle(.borderless)
                            .help("Remove subscription (requires cooldown if enabled)")
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        if sub.id != rl.customSubscriptions.last?.id {
                            Divider()
                        }
                    }
                }
                .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.14), lineWidth: 1))
            }
        }
    }

    // MARK: - Sub-Tab: Distractions & Elements (Consolidated from Browsers)

    private var distractionsAndMediaTab: some View {
        let activePresets = viewModel.configuration.browserHardening.distractionRemovalPresets
        let groups: [String] = ["YouTube", "Social Feeds"]
        let bh = viewModel.configuration.browserHardening
        let companionIDTrimmed = companionIDInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let savedIDTrimmed = bh.companionExtensionID.trimmingCharacters(in: .whitespacesAndNewlines)
        let idRecognized = BrowserExtensionParser.isValidChromiumExtensionID(savedIDTrimmed.lowercased())
            || BrowserExtensionParser.knownFirefoxExtensionID(for: savedIDTrimmed) != nil

        return VStack(alignment: .leading, spacing: 16) {
            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    PolicySectionHeader(
                        "1-Click Distraction-Removal Presets",
                        systemImage: "sparkles.rectangle.stack",
                        help: PolicyHelpContent(
                            title: "1-Click Distraction-Removal Presets",
                            summary: "Hide algorithmic feeds, Shorts, Reels, and sidebars while keeping Search and DMs usable.",
                            howToUse: "URL-path presets block immediately with zero extensions. DOM hiding uses the CoreVeto companion extension.",
                            cooldownNote: "Standard cooldown to disable."
                        )
                    )

                    ForEach(groups, id: \.self) { group in
                        VStack(alignment: .leading, spacing: 8) {
                            Text(group)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)

                            ForEach(DistractionRemovalPreset.allCases.filter { $0.groupLabel == group }) { preset in
                                HStack(alignment: .top, spacing: 8) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Toggle(
                                                preset.displayName,
                                                isOn: Binding(
                                                    get: { activePresets.contains(preset) },
                                                    set: { enabled in
                                                        Task { await viewModel.submit(.setDistractionRemovalPreset(preset, enabled: enabled)) }
                                                    }
                                                )
                                            )
                                            Text(preset.supportsZeroExtensionURLBlock ? "URL Block + Companion" : "Companion Element Hiding")
                                                .font(.caption2.weight(.medium))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(
                                                    (preset.supportsZeroExtensionURLBlock ? Color.green : Color.blue).opacity(0.14),
                                                    in: Capsule()
                                                )
                                                .foregroundStyle(preset.supportsZeroExtensionURLBlock ? .green : .blue)
                                        }
                                        Text(preset.subtitle)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .padding(.leading, 20)
                                    }
                                    Spacer(minLength: 4)
                                }
                            }
                        }
                        if group != groups.last {
                            Divider()
                        }
                    }
                }
                .padding(.vertical, 2)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    PolicySectionHeader(
                        "Per-Site Media & Element Rules",
                        systemImage: "photo.on.rectangle.angled",
                        help: PolicyHelpContent(
                            title: "Per-Site Media & Element Rules",
                            summary: "Block images, video, or audio per site, hide CSS elements, and choose how blocked pages appear.",
                            howToUse: "Pushed via 3rdparty managed policy to the Apache-2.0 CoreVeto MV3 extension.",
                            cooldownNote: "Loosening or removing blocking rules follows cooldown."
                        )
                    )

                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 10) {
                            Text("Block Page Style")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Picker(
                                "Block Page Style",
                                selection: Binding(
                                    get: { bh.blockPageStyle },
                                    set: { style in Task { await viewModel.submit(.setBrowserBlockPageStyle(style)) } }
                                )
                            ) {
                                ForEach(BrowserBlockPageStyle.allCases) { style in
                                    Text(style.displayName).tag(style)
                                }
                            }
                            .pickerStyle(.menu)
                            .labelsHidden()
                            .frame(width: 180)
                            Spacer()
                        }
                        Text(bh.blockPageStyle.subtitle)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }

                    Divider()

                    HStack(spacing: 8) {
                        Button("Block Media on Reddit") {
                            Task { await viewModel.submit(.upsertBrowserMediaRule(BrowserMediaRule(hostPattern: "reddit.com", action: .blockMedia))) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button("Block Video on X") {
                            Task { await viewModel.submit(.upsertBrowserMediaRule(BrowserMediaRule(hostPattern: "x.com", action: .blockVideoAndAudio))) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    let parsedCosmeticPreview = mediaRuleHostInput.contains("##")
                        ? BrowserMediaRule.parseCosmeticFilters(mediaRuleHostInput)
                        : []

                    HStack(spacing: 8) {
                        TextField("Host or uBlock rule (e.g. reddit.com or x.com##[data-testid=\"trend\"])", text: $mediaRuleHostInput)
                            .textFieldStyle(.roundedBorder)
                        if parsedCosmeticPreview.isEmpty {
                            Picker("Action", selection: $mediaRuleAction) {
                                ForEach(BrowserMediaAction.allCases) { action in
                                    Text(action.displayName).tag(action)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 200)
                        }
                        Picker("Expiry", selection: $mediaRuleExpiryMinutes) {
                            Text("Permanent").tag(0)
                            Text("30m").tag(30)
                            Text("2h").tag(120)
                            Text("24h").tag(1440)
                        }
                        .labelsHidden()
                        .frame(width: 100)
                        Button("Add Rule") {
                            let rawInput = mediaRuleHostInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !rawInput.isEmpty else { return }
                            let expiresAt: Date? = mediaRuleExpiryMinutes > 0
                                ? Date().addingTimeInterval(TimeInterval(mediaRuleExpiryMinutes * 60))
                                : nil
                            if rawInput.contains("##") {
                                let rules = BrowserMediaRule.parseCosmeticFilters(rawInput, expiresAt: expiresAt)
                                guard !rules.isEmpty else { return }
                                Task {
                                    for r in rules {
                                        await viewModel.submit(.upsertBrowserMediaRule(r))
                                    }
                                }
                            } else {
                                let selectors = mediaRuleSelectorsInput
                                    .split(separator: ",")
                                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                                    .filter { !$0.isEmpty }
                                let rule = BrowserMediaRule(
                                    hostPattern: rawInput,
                                    action: mediaRuleAction,
                                    cssSelectors: mediaRuleAction == .blotSelectors ? selectors : [],
                                    expiresAt: expiresAt
                                ).normalized()
                                Task { await viewModel.submit(.upsertBrowserMediaRule(rule)) }
                            }
                            mediaRuleHostInput = ""
                            mediaRuleSelectorsInput = ""
                            mediaRuleExpiryMinutes = 0
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(mediaRuleHostInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if !parsedCosmeticPreview.isEmpty {
                        HStack(spacing: 6) {
                            Image(systemName: "wand.and.stars")
                                .font(.caption2)
                                .foregroundStyle(.green)
                            Text("uBlock cosmetic rule detected → \(parsedCosmeticPreview.map { "\($0.hostPattern) (\($0.cssSelectors.count) selector\($0.cssSelectors.count == 1 ? "" : "s"))" }.joined(separator: ", "))")
                                .font(.caption2)
                                .foregroundStyle(.green)
                        }
                    } else if mediaRuleAction == .blotSelectors {
                        TextField("CSS selectors (comma-separated, e.g. .feed-promo, #sidebar)", text: $mediaRuleSelectorsInput)
                            .textFieldStyle(.roundedBorder)
                            .font(.caption)
                    }

                    if !bh.mediaRules.isEmpty {
                        ForEach(bh.mediaRules.sorted { $0.hostPattern < $1.hostPattern }) { rule in
                            HStack(spacing: 8) {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(rule.hostPattern).font(.caption.weight(.semibold))
                                        Text(rule.action.displayName).font(.caption2).foregroundStyle(.secondary)
                                        if let expiresAt = rule.expiresAt {
                                            let mins = max(0, Int(ceil(expiresAt.timeIntervalSince(viewModel.now) / 60)))
                                            Text(mins > 0 ? "Expires in \(mins)m" : "Expired")
                                                .font(.caption2.weight(.medium))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1)
                                                .background((mins > 0 ? Color.orange : Color.gray).opacity(0.16), in: Capsule())
                                                .foregroundStyle(mins > 0 ? .orange : .secondary)
                                        }
                                    }
                                    if !rule.cssSelectors.isEmpty {
                                        Text(rule.cssSelectors.joined(separator: ", "))
                                            .font(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                                Button {
                                    Task { await viewModel.submit(.removeBrowserMediaRule(id: rule.id)) }
                                } label: {
                                    Image(systemName: "trash").foregroundStyle(.red)
                                }
                                .buttonStyle(.plain)
                                .help("Remove rule")
                            }
                            .padding(8)
                            .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }

                    Divider()

                    ClickableDisclosureGroup(isExpanded: $showCompanionOverride) {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                TextField("Override ID (default: \(BrowserExtensionParser.coreVetoEdgeExtensionID))", text: $companionIDInput)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.caption.monospaced())
                                Button("Save ID") {
                                    Task { await viewModel.submit(.setCompanionExtensionID(companionIDTrimmed)) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(companionIDTrimmed == savedIDTrimmed)
                                if !savedIDTrimmed.isEmpty {
                                    Button("Clear") {
                                        companionIDInput = ""
                                        Task { await viewModel.submit(.setCompanionExtensionID("")) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                                Button("Open Extension Folder") {
                                    let bundledURL = Bundle.main.resourceURL?.appendingPathComponent("coreguard-companion", isDirectory: true)
                                    let devURL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
                                        .appendingPathComponent("Extensions/coreguard-companion", isDirectory: true)
                                    let fm = FileManager.default
                                    if let bundledURL, fm.fileExists(atPath: bundledURL.path) {
                                        NSWorkspace.shared.open(bundledURL)
                                    } else if fm.fileExists(atPath: devURL.path) {
                                        NSWorkspace.shared.open(devURL)
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            if savedIDTrimmed.isEmpty {
                                Text("Built-in CoreVeto IDs for Chrome/Brave, Edge, and Firefox receive managed policy automatically.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            } else if idRecognized {
                                Text("Managed 3rdparty policy active for \(savedIDTrimmed).")
                                    .font(.caption2)
                                    .foregroundStyle(.green)
                            } else {
                                Text("Unrecognized extension ID format.")
                                    .font(.caption2)
                                    .foregroundStyle(.orange)
                            }
                        }
                        .padding(.top, 6)
                    } label: {
                        Text("Companion Extension ID Override (Advanced)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 2)
            }
        }
    }

    // MARK: - Sub-Tab 2: Keywords

    private var keywordsTab: some View {
        let wf = viewModel.configuration.webFilter

        return VStack(alignment: .leading, spacing: 16) {
            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    PolicySectionHeader(
                        "Blocked Keywords (\(wf.blockedKeywords.count))",
                        systemImage: "text.magnifyingglass",
                        help: PolicyHelpContent(
                            title: "Blocked Keywords",
                            summary: "Blocks URLs and optionally on-screen window text containing specific words or phrases.",
                            howToUse: "Pick where CoreVeto should scan, then add comma-separated keywords below.",
                            cooldownNote: "Lowering scan scope or removing keywords requires Standard cooldown."
                        )
                    )

                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text("Where to Scan")
                                .font(.subheadline.weight(.medium))
                            Text("Choose whether keywords scan URLs only or active app windows too.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker(
                            "Enforcement Scope",
                            selection: Binding(
                                get: { wf.keywordScope },
                                set: { scope in Task { await viewModel.submit(.setKeywordScope(scope)) } }
                            )
                        ) {
                            ForEach(KeywordBlockingScope.allCases, id: \.self) { scope in
                                Text(scope.displayName).tag(scope)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                        .frame(width: 220)
                    }

                    if wf.keywordScope == .browsersAndWindowContent {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 8) {
                                Image(systemName: viewModel.accessibilityGranted ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                    .foregroundStyle(viewModel.accessibilityGranted ? .green : .orange)
                                Text(
                                    viewModel.accessibilityGranted
                                        ? "Accessibility permission granted — active window text scanning is live."
                                        : "macOS Accessibility permission is required to read active window text."
                                )
                                .font(.caption)
                                Spacer()
                                if !viewModel.accessibilityGranted {
                                    Button("Open Accessibility Settings") {
                                        viewModel.openAccessibilitySettings()
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                            .padding(8)
                            .background((viewModel.accessibilityGranted ? Color.green : Color.orange).opacity(0.10), in: RoundedRectangle(cornerRadius: 8))

                            HStack(spacing: 10) {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text("Scan Behavior (Non-Browser Apps)")
                                        .font(.subheadline.weight(.medium))
                                    Text(wf.nonBrowserKeywordAction.summary)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Picker(
                                    "Non-Browser Match Action",
                                    selection: Binding(
                                        get: { wf.nonBrowserKeywordAction },
                                        set: { action in Task { await viewModel.submit(.setNonBrowserKeywordAction(action)) } }
                                    )
                                ) {
                                    ForEach(NonBrowserKeywordAction.allCases, id: \.self) { action in
                                        Text(action.displayName).tag(action)
                                    }
                                }
                                .pickerStyle(.menu)
                                .labelsHidden()
                                .frame(width: 220)
                            }

                            Toggle(
                                "Scan Live Text Fields While Typing (may catch partial words mid-sentence)",
                                isOn: Binding(
                                    get: { wf.scanTypedTextFields },
                                    set: { enabled in Task { await viewModel.submit(.setScanTypedTextFields(enabled)) } }
                                )
                            )
                            .font(.caption)
                        }
                    }

                    HStack {
                        TextField("Add keyword(s), comma-separated (e.g. gambling, poker)", text: $newKeywordsInput)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit(addKeywords)
                        Button("Block Keyword", action: addKeywords)
                            .buttonStyle(.borderedProminent)
                            .disabled(newKeywordsInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if wf.blockedKeywords.isEmpty {
                        Text("No blocked keywords configured.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                            ForEach(wf.blockedKeywords.sorted(), id: \.self) { keyword in
                                HStack(spacing: 4) {
                                    Text(keyword)
                                        .font(.caption.weight(.medium))
                                    Button {
                                        Task { await viewModel.submit(.removeBlockedKeywords([keyword])) }
                                    } label: {
                                        Image(systemName: "xmark.circle.fill")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.plain)
                                    .help("Remove blocked keyword (Cooldown applies)")
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(Color.red.opacity(0.09), in: Capsule())
                            }
                        }
                    }
                }
                .padding(.vertical, 4)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    PolicySectionHeader(
                        "False-Positive Protection & Exempt Apps",
                        systemImage: "checkmark.seal",
                        help: PolicyHelpContent(
                            title: "False-Positive Protection & Exempt Apps",
                            summary: "Exempts allowed websites, harmless phrases, and safe non-browser apps from triggering keyword matches.",
                            howToUse: "Auto-exempt Apple offline utilities, click any quick-add chip, or search/browse below to add an app.",
                            cooldownNote: "Adding exemptions while keyword scanning is active requires Standard cooldown."
                        )
                    )

                    PolicyToggleRow(
                        title: "Skip Keyword Checks on Allowed Websites & Subpages",
                        subtitle: "Control per-site below: Full Allow skips keyword checks, or keep Keyword Scan active on allowed pages.",
                        isOn: Binding(
                            get: { wf.allowlistExemptsKeywords },
                            set: { value in Task { await viewModel.submit(.setAllowlistExemptsKeywords(value)) } }
                        ),
                        help: PolicyHelpContent(
                            title: "Allowlist Exempts Keywords",
                            summary: "Skips keyword scanning on pages matching Allowed Websites & Subpage Exceptions unless a specific site is marked Keep Keyword Scan.",
                            howToUse: "Use Full Allow for trusted work sites like github.com, and Keep Keyword Scan for mixed sites like reddit.com/r/swift.",
                            cooldownNote: "Enabling requires Standard cooldown."
                        )
                    )

                    HStack(spacing: 8) {
                        Text("\(wf.allowedWebPatterns.count) allowed site exception(s) configured. Manage per-site Full Allow vs Scan Keywords in Websites & Filters.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Manage Allowed Sites →") {
                            selectedSubTab = .websitesAndFilters
                            customSitesMode = .allowed
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(.leading, 4)

                    Divider()

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Ignored Words & Phrases (\(wf.ignoredKeywords.count))")
                            .font(.caption.weight(.semibold))
                        HStack {
                            TextField("Ignore false-positive word/phrase (e.g. assignment, analysis)", text: $newIgnoredKeywordsInput)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(addIgnoredKeywords)
                            Button("Ignore Word", action: addIgnoredKeywords)
                                .buttonStyle(.bordered)
                                .disabled(newIgnoredKeywordsInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                        if wf.ignoredKeywords.isEmpty {
                            Text("No ignored keywords configured.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        } else {
                            FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                                ForEach(wf.ignoredKeywords.sorted(), id: \.self) { word in
                                    HStack(spacing: 4) {
                                        Text(word)
                                            .font(.caption)
                                        Button {
                                            Task { await viewModel.submit(.removeIgnoredKeywords([word])) }
                                        } label: {
                                            Image(systemName: "xmark.circle.fill")
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.plain)
                                        .help("Remove ignored word")
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(Color.secondary.opacity(0.12), in: Capsule())
                                }
                            }
                        }
                    }

                    Divider()

                    ClickableDisclosureGroup("Local Context Brain & On-Device AI", isExpanded: $showContextBrain) {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Toggle(
                                    "Local <2ms Context Brain",
                                    isOn: Binding(
                                        get: { wf.contextBrainEnabled },
                                        set: { enabled in Task { await viewModel.submit(.setContextBrainEnabled(enabled)) } }
                                    )
                                )
                                .font(.caption.weight(.semibold))
                                Spacer()
                                Text(nativeTier2Available ? "Apple Intelligence Tier 2 Ready" : "Tier 1 Local Active")
                                    .font(.caption2.weight(.medium))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(
                                        (nativeTier2Available ? Color.green : Color.secondary).opacity(0.14),
                                        in: Capsule()
                                    )
                                    .foregroundStyle(nativeTier2Available ? .green : .secondary)
                            }

                            VStack(alignment: .leading, spacing: 6) {
                                Text("Extra Strict Topics (instant, \(wf.brainStrictTopics.count))")
                                    .font(.caption.weight(.semibold))
                                HStack {
                                    TextField("e.g. gambling, dating, ecchi", text: $newStrictTopicInput)
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit(addStrictTopics)
                                    Button("Add", action: addStrictTopics)
                                        .buttonStyle(.borderedProminent)
                                        .disabled(newStrictTopicInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                }
                                if !wf.brainStrictTopics.isEmpty {
                                    FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                                        ForEach(wf.brainStrictTopics.sorted(), id: \.self) { topic in
                                            HStack(spacing: 4) {
                                                Text(topic).font(.caption)
                                                Button {
                                                    Task { await viewModel.submit(.removeBrainStrictTopics([topic])) }
                                                } label: {
                                                    Image(systemName: "xmark.circle.fill")
                                                        .font(.caption2)
                                                        .foregroundStyle(.secondary)
                                                }
                                                .buttonStyle(.plain)
                                                .help("Remove strict topic (cooldown)")
                                            }
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 4)
                                            .background(Color.red.opacity(0.12), in: Capsule())
                                        }
                                    }
                                }
                            }

                            VStack(alignment: .leading, spacing: 6) {
                                Text("Allowed Study/Work Context Notes (cooldown-locked, \(wf.brainAllowedContextNotes.count))")
                                    .font(.caption.weight(.semibold))
                                HStack {
                                    TextField("e.g. medical oncology papers", text: $newContextNoteInput)
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit(addContextNotes)
                                    Button("Add", action: addContextNotes)
                                        .buttonStyle(.bordered)
                                        .disabled(newContextNoteInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                }
                                if !wf.brainAllowedContextNotes.isEmpty {
                                    FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                                        ForEach(wf.brainAllowedContextNotes.sorted(), id: \.self) { note in
                                            HStack(spacing: 4) {
                                                Text(note).font(.caption)
                                                Button {
                                                    Task { await viewModel.submit(.removeBrainAllowedContextNotes([note])) }
                                                } label: {
                                                    Image(systemName: "xmark.circle.fill")
                                                        .font(.caption2)
                                                        .foregroundStyle(.secondary)
                                                }
                                                .buttonStyle(.plain)
                                                .help("Remove context note")
                                            }
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 4)
                                            .background(Color.secondary.opacity(0.12), in: Capsule())
                                        }
                                    }
                                }
                                Text("Hard-blocked keywords, searches, and typed input can never be overridden. Syncs automatically to the CoreVeto browser extension.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.top, 6)
                        .task {
                            nativeTier2Available = await NativeBrainTier2.shared.isAvailable()
                        }
                    }

                    Divider()

                    exemptAppsSection
                }
                .padding(.vertical, 4)
            }
        }
    }

    private var exemptAppsSection: some View {
        let wf = viewModel.configuration.webFilter
        let exemptedIDs = wf.trustedScannerAppBundleIdentifiers.sorted()
        let trimmedQuery = appPickerSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let looksLikeBundleID = trimmedQuery.contains(".")
            && !trimmedQuery.contains(" ")
            && !trimmedQuery.contains("/")
            && !trustedLowerSet.contains(trimmedQuery.lowercased())
            && !installedAppsForScanner.contains { $0.bundleIdentifier.caseInsensitiveCompare(trimmedQuery) == .orderedSame }

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("Exempt Apps (Skip Keyword Scanning)")
                    .font(.caption.weight(.semibold))
                Spacer()
                Button {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        showAutoExemptAppleList.toggle()
                    }
                } label: {
                    Text("\(WebFilterPolicy.autoTrustedSafeAppleAppCatalog.count) Apple apps \(showAutoExemptAppleList ? "▾" : "▸")")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.green)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.green.opacity(0.12), in: Capsule())
                }
                .buttonStyle(.plain)
            }

            PolicyToggleRow(
                title: "Auto-Exempt Verified Apple Apps",
                subtitle: "Skips keyword scanning in Apple-signed offline utilities (Notes, Calculator, Calendar, Pages, Numbers, Keynote, etc.). Strictly excludes Safari, Mail, Messages, FaceTime, App Store, News, and Terminal.",
                isOn: Binding(
                    get: { wf.autoTrustSafeAppleApps },
                    set: { value in Task { await viewModel.submit(.setAutoTrustSafeAppleApps(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Auto-Exempt Verified Apple Apps",
                    summary: "Uses Apple code-signature verification to safely exempt built-in offline Apple productivity, media, and utility apps from keyword scanning.",
                    howToUse: "Keep ON for frictionless daily use. Communication apps, browsers, and stores remain covered.",
                    cooldownNote: "Enabling while window keyword scanning is active requires Standard cooldown."
                )
            )

            if showAutoExemptAppleList {
                FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 5) {
                    ForEach(WebFilterPolicy.autoTrustedSafeAppleAppCatalog) { app in
                        HStack(spacing: 4) {
                            Image(systemName: "checkmark.seal.fill")
                                .font(.system(size: 9))
                                .foregroundStyle(.green)
                            Text(app.displayName)
                                .font(.caption2)
                        }
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Color.green.opacity(0.08), in: Capsule())
                    }
                }
            }

            // Currently Exempted Apps as clean visual chips
            VStack(alignment: .leading, spacing: 5) {
                Text("Exempted (\(exemptedIDs.count))")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                if exemptedIDs.isEmpty {
                    Text("No custom apps exempted yet.")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                } else {
                    FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                        ForEach(exemptedIDs, id: \.self) { appID in
                            let matchedApp = installedAppsForScanner.first {
                                $0.bundleIdentifier.caseInsensitiveCompare(appID) == .orderedSame
                            }
                            let label = matchedApp?.name ?? appID
                            HStack(spacing: 5) {
                                appChipIcon(for: appID)
                                Text(label)
                                    .font(.caption.weight(.medium))
                                    .lineLimit(1)
                                Button {
                                    Task { await viewModel.submit(.removeTrustedScannerApps([appID])) }
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 9, weight: .bold))
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .help("Stop exempting \(label)")
                            }
                            .padding(.leading, 5)
                            .padding(.trailing, 7)
                            .padding(.vertical, 4)
                            .background(Color.accentColor.opacity(0.11), in: Capsule())
                            .help(appID)
                        }
                    }
                }
            }

            // Suggested Safe Installed Apps as clean icon chips (no "Trust " prefix!)
            if !suggestedSafeApps.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Quick-Add Safe Apps (\(suggestedSafeApps.count))")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Exempt All") {
                            trustedAppRejectionNotice = nil
                            let ids = suggestedSafeApps.map(\.bundleIdentifier)
                            Task { await viewModel.submit(.addTrustedScannerApps(ids)) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }

                    FlowChipLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                        ForEach(suggestedSafeApps.prefix(16)) { app in
                            Button {
                                trustedAppRejectionNotice = nil
                                Task { await viewModel.submit(.addTrustedScannerApps([app.bundleIdentifier])) }
                            } label: {
                                HStack(spacing: 5) {
                                    appChipIcon(for: app.bundleIdentifier)
                                    Text(app.name)
                                        .font(.caption)
                                        .lineLimit(1)
                                    Image(systemName: "plus")
                                        .font(.system(size: 9, weight: .bold))
                                        .foregroundStyle(.secondary)
                                }
                                .padding(.leading, 5)
                                .padding(.trailing, 7)
                                .padding(.vertical, 4)
                                .background(Color.secondary.opacity(0.10), in: Capsule())
                            }
                            .buttonStyle(.plain)
                            .help("Exempt \(app.name) (\(app.bundleIdentifier)) from keyword scanning")
                        }
                    }
                }
                .padding(8)
                .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
            }

            // Single Spotlight-style Add Row
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("Search installed apps or paste bundle ID…", text: $appPickerSearchText)
                        .textFieldStyle(.plain)
                        .onSubmit {
                            if looksLikeBundleID {
                                addTrustedScannerAppFromSearch()
                            }
                        }
                    if !appPickerSearchText.isEmpty {
                        Button {
                            appPickerSearchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.caption)
                                .foregroundStyle(.tertiary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 7))
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(Color.secondary.opacity(0.25), lineWidth: 1)
                )

                Button("Browse .app…") {
                    chooseScannerExemptApp()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    loadInstalledAppsForScanner()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("Rescan installed applications")
            }

            if looksLikeBundleID {
                HStack {
                    Text("Add bundle ID:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(trimmedQuery)
                        .font(.caption.monospaced())
                    Spacer()
                    Button("Exempt ID") {
                        addTrustedScannerAppFromSearch()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
                .padding(.horizontal, 6)
            }

            if !searchableSafeApps.isEmpty {
                VStack(spacing: 4) {
                    ForEach(searchableSafeApps.prefix(8)) { app in
                        HStack(spacing: 8) {
                            appChipIcon(for: app.bundleIdentifier, size: 18)
                            VStack(alignment: .leading, spacing: 1) {
                                HStack(spacing: 6) {
                                    Text(app.name)
                                        .font(.subheadline)
                                    if app.hasEmbeddedWebEngine {
                                        Text("Embedded Web Engine")
                                            .font(.caption2.weight(.medium))
                                            .foregroundStyle(.orange)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(.orange.opacity(0.14), in: Capsule())
                                            .help("This app embeds Chromium/Electron and may include a built-in browser.")
                                    }
                                }
                                Text(app.bundleIdentifier)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Exempt") {
                                trustedAppRejectionNotice = nil
                                requestTrustScannerApp(
                                    bundleID: app.bundleIdentifier,
                                    appName: app.name,
                                    hasEmbeddedWebEngine: app.hasEmbeddedWebEngine
                                )
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .padding(.horizontal, 6)
                        .padding(.vertical, 3)
                    }
                }
                .padding(6)
                .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
            }

            if let trustedAppRejectionNotice {
                Text(trustedAppRejectionNotice)
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
    }

    @ViewBuilder
    private func appChipIcon(for bundleID: String, size: CGFloat = 15) -> some View {
        if let icon = appIconsByBundleID[bundleID.lowercased()] {
            Image(nsImage: icon)
                .resizable()
                .frame(width: size, height: size)
        } else {
            Image(systemName: "app.fill")
                .font(.system(size: size - 3))
                .foregroundStyle(.secondary)
                .frame(width: size, height: size)
        }
    }

    // MARK: - Helpers

    private func detailRow(title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text("•")
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.caption.weight(.semibold))
                Text(detail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func remoteFeedGroupRow(group: RemoteFeedGroup, summary: String) -> some View {
        HStack(alignment: .center, spacing: 8) {
            Toggle(
                isOn: Binding(
                    get: { viewModel.configuration.remoteLists.isGroupEnabled(group) },
                    set: { enabled in Task { await viewModel.submit(.setRemoteFeedGroup(group, enabled: enabled)) } }
                )
            ) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(group.displayName)
                        .font(.subheadline.weight(.medium))
                    Text(summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 8)
            PolicyHelpButton(
                content: PolicyHelpContent(
                    title: group.displayName,
                    summary: summary,
                    howToUse: "Fetches directly from your configured GitLab base URL (`\(viewModel.configuration.remoteLists.baseURL)`). Updating the plain-text file on GitLab updates this category automatically.",
                    cooldownNote: "Enabling is immediate; disabling while remote feeds are active requires Critical cooldown."
                )
            )
        }
    }

    private func addDomains() {
        let domains = parseTokens(newDomainsInput)
        guard !domains.isEmpty else { return }
        newDomainsInput = ""
        Task { await viewModel.submit(.addBlockedDomains(domains)) }
    }

    private func addAllowedPatterns() {
        let patterns = parseTokens(newAllowedPatternsInput)
        guard !patterns.isEmpty else { return }
        newAllowedPatternsInput = ""
        Task { await viewModel.submit(.addAllowedWebPatterns(patterns)) }
    }

    private func addKeywords() {
        let keywords = parseTokens(newKeywordsInput)
        guard !keywords.isEmpty else { return }
        newKeywordsInput = ""
        Task { await viewModel.submit(.addBlockedKeywords(keywords)) }
    }

    private func addIgnoredKeywords() {
        let words = parseTokens(newIgnoredKeywordsInput)
        guard !words.isEmpty else { return }
        newIgnoredKeywordsInput = ""
        Task { await viewModel.submit(.addIgnoredKeywords(words)) }
    }

    private func addStrictTopics() {
        let topics = parseTokens(newStrictTopicInput)
        guard !topics.isEmpty else { return }
        newStrictTopicInput = ""
        Task { await viewModel.submit(.addBrainStrictTopics(topics)) }
    }

    private func addContextNotes() {
        let notes = parseTokens(newContextNoteInput)
        guard !notes.isEmpty else { return }
        newContextNoteInput = ""
        Task { await viewModel.submit(.addBrainAllowedContextNotes(notes)) }
    }

    private func isDisallowedScannerExemption(bundleIdentifier: String, bundleURL: URL? = nil) -> Bool {
        if WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier(bundleIdentifier) {
            return true
        }
        if installedAppsForScanner.first(where: { $0.bundleIdentifier.caseInsensitiveCompare(bundleIdentifier) == .orderedSame })?.isBrowserLike == true {
            return true
        }
        if let bundleURL, let urlTypes = Bundle(url: bundleURL)?.object(forInfoDictionaryKey: "CFBundleURLTypes") as? [[String: Any]] {
            var schemes = Set<String>()
            for entry in urlTypes {
                if let list = entry["CFBundleURLSchemes"] as? [String] {
                    schemes.formUnion(list.map { $0.lowercased() })
                }
            }
            if schemes.contains("http") && schemes.contains("https") {
                return true
            }
        }
        return false
    }

    private func requestTrustScannerApp(bundleID: String, appName: String, hasEmbeddedWebEngine: Bool) {
        if hasEmbeddedWebEngine {
            pendingEmbeddedWebEngineExemption = (bundleID: bundleID, appName: appName)
        } else {
            appPickerSearchText = ""
            Task { await viewModel.submit(.addTrustedScannerApps([bundleID])) }
        }
    }

    private func addTrustedScannerAppFromSearch() {
        let id = appPickerSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !id.isEmpty else { return }
        if isDisallowedScannerExemption(bundleIdentifier: id) {
            trustedAppRejectionNotice = "Web browsers cannot be exempted from keyword scanning."
            return
        }
        trustedAppRejectionNotice = nil
        let matchedApp = installedAppsForScanner.first {
            $0.bundleIdentifier.caseInsensitiveCompare(id) == .orderedSame
        }
        requestTrustScannerApp(
            bundleID: id,
            appName: matchedApp?.name ?? id,
            hasEmbeddedWebEngine: matchedApp?.hasEmbeddedWebEngine ?? false
        )
    }

    private var trustedLowerSet: Set<String> {
        Set(viewModel.configuration.webFilter.trustedScannerAppBundleIdentifiers.map { $0.lowercased() })
    }

    private var suggestedSafeApps: [InstalledApplicationInfo] {
        installedAppsForScanner.filter { app in
            app.isSuggestedSafeForKeywordExemption
                && !trustedLowerSet.contains(app.bundleIdentifier.lowercased())
        }
    }

    private var searchableSafeApps: [InstalledApplicationInfo] {
        let q = appPickerSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return [] }
        return installedAppsForScanner.filter { app in
            !app.isBrowserLike
                && !WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers.contains(app.bundleIdentifier.lowercased())
                && !PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains(app.bundleIdentifier.lowercased())
                && !trustedLowerSet.contains(app.bundleIdentifier.lowercased())
                && (app.name.localizedCaseInsensitiveContains(q)
                    || app.bundleIdentifier.localizedCaseInsensitiveContains(q))
        }
    }

    private func loadInstalledAppsForScanner() {
        Task.detached(priority: .utility) {
            let apps = CoreGuardViewModel.scanInstalledApplications(includeSystemApplications: false)
            var cachedIcons: [String: NSImage] = [:]
            for app in apps where FileManager.default.fileExists(atPath: app.bundlePath) {
                let icon = NSWorkspace.shared.icon(forFile: app.bundlePath)
                cachedIcons[app.bundleIdentifier.lowercased()] = icon
            }
            let finalIcons = cachedIcons
            await MainActor.run {
                installedAppsForScanner = apps
                appIconsByBundleID = finalIcons
            }
        }
    }

    @MainActor
    private func chooseScannerExemptApp() {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.treatsFilePackagesAsDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.applicationBundle]
        panel.prompt = "Exempt Application"
        guard panel.runModal() == .OK, let url = panel.url,
              let bundle = Bundle(url: url),
              let bundleID = bundle.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
              !bundleID.isEmpty
        else {
            return
        }
        if isDisallowedScannerExemption(bundleIdentifier: bundleID, bundleURL: url) {
            trustedAppRejectionNotice = "Web browsers cannot be exempted from keyword scanning."
            return
        }
        trustedAppRejectionNotice = nil
        let appName = bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String
            ?? bundle.object(forInfoDictionaryKey: "CFBundleName") as? String
            ?? url.deletingPathExtension().lastPathComponent
        let hasWebEngine = ContentKeywordScanner.hasEmbeddedWebEngineFramework(bundleURL: url)
        requestTrustScannerApp(bundleID: bundleID, appName: appName, hasEmbeddedWebEngine: hasWebEngine)
    }

    private func runRuleEvaluation() {
        ruleTestResult = RuleEvaluator.evaluateURL(
            ruleTestQuery,
            configuration: viewModel.configuration,
            remoteBundle: viewModel.cachedRemoteBundle,
            at: viewModel.now
        )
    }

    private func parseTokens(_ raw: String) -> [String] {
        raw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private func addKeywordTabAllowedPattern() {
        let patterns = parseTokens(newKeywordTabAllowedInput)
        guard !patterns.isEmpty else { return }
        let keepScanning = newKeywordTabAllowedScanKeywords
        newKeywordTabAllowedInput = ""
        Task {
            await viewModel.submit(.addAllowedWebPatterns(patterns))
            if keepScanning {
                for p in patterns {
                    await viewModel.submit(.setAllowedPatternKeywordScan(pattern: p, scanKeywords: true))
                }
            }
        }
    }
}

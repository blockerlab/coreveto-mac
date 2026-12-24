import AppKit
import CorePolicy
import SwiftUI

struct WebFilterView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var selectedSubTab: WebFilterSubTab = .blocklists
    @State private var showSafeSearchDetails: Bool = false
    @State private var showPriorityHierarchy: Bool = false

    @State private var remoteBaseURLInput: String = RemoteBlocklistFeed.defaultBaseURL
    @State private var newDomainsInput: String = ""
    @State private var newAllowedPatternsInput: String = ""
    @State private var newKeywordsInput: String = ""
    @State private var newIgnoredKeywordsInput: String = ""
    @State private var newTrustedAppInput: String = ""
    @State private var appPickerSearchText: String = ""
    @State private var installedAppsForScanner: [InstalledApplicationInfo] = []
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
        case blocklists = "Filters & Services"
        case distractionsAndMedia = "Distractions & Media"
        case keywords = "Keywords"
        case sites = "Sites"
        case advanced = "Advanced"

        var id: String { rawValue }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Web & Keywords")
                    .font(.title2.bold())

                activeAdvancedChipsBar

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
                case .blocklists:
                    blocklistsAndSafeSearchTab
                case .distractionsAndMedia:
                    distractionsAndMediaTab
                case .keywords:
                    keywordsTab
                case .sites:
                    sitesTab
                case .advanced:
                    advancedTab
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
                newTrustedAppInput = ""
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

    // MARK: - Zero-Silent-Locks Active Chips

    @ViewBuilder
    private var activeAdvancedChipsBar: some View {
        let wf = viewModel.configuration.webFilter
        let rl = viewModel.configuration.remoteLists
        let showChips = selectedSubTab != .advanced
            && (selectedSubTab == .keywords
                || rl.enabled
                || wf.searchEngineMode != .unrestricted
                || wf.hostsProtectionEnabled
                || !wf.trustedScannerAppBundleIdentifiers.isEmpty)

        if showChips {
            FlowChipLayout(horizontalSpacing: 8, verticalSpacing: 6) {
                if rl.enabled {
                    advancedJumpChip(
                        title: "Live Feeds Active (\(viewModel.remoteListsStatus.activeDomainCount.formatted()) domains)",
                        systemImage: "arrow.triangle.2.circlepath.circle.fill",
                        tint: .green
                    )
                }
                if wf.searchEngineMode != .unrestricted {
                    advancedJumpChip(
                        title: "Search Lock: \(wf.searchEngineMode.displayName)",
                        systemImage: "magnifyingglass.circle.fill",
                        tint: .orange
                    )
                }
                if wf.hostsProtectionEnabled {
                    advancedJumpChip(
                        title: "System Hosts Blocking Active",
                        systemImage: "doc.text.fill",
                        tint: .blue
                    )
                }
                if selectedSubTab == .keywords {
                    advancedJumpChip(
                        title: "Scanner App Exemptions (\(wf.trustedScannerAppBundleIdentifiers.count))",
                        systemImage: "checkmark.seal",
                        tint: .secondary
                    )
                } else if !wf.trustedScannerAppBundleIdentifiers.isEmpty {
                    advancedJumpChip(
                        title: "\(wf.trustedScannerAppBundleIdentifiers.count) Exempt Scanner App\(wf.trustedScannerAppBundleIdentifiers.count == 1 ? "" : "s")",
                        systemImage: "checkmark.seal",
                        tint: .secondary
                    )
                }
            }
        }
    }

    private func advancedJumpChip(title: String, systemImage: String, tint: Color) -> some View {
        Button {
            withAnimation(.easeInOut(duration: 0.2)) {
                selectedSubTab = .advanced
            }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: systemImage)
                    .font(.caption2)
                    .accessibilityHidden(true)
                Text("\(title) · Manage")
                    .font(.caption2.weight(.semibold))
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(tint.opacity(0.14), in: Capsule())
            .foregroundStyle(tint)
        }
        .buttonStyle(.plain)
    }

    // MARK: - Sub-Tab 1: Blocklists & SafeSearch

    private var blocklistsAndSafeSearchTab: some View {
        VStack(alignment: .leading, spacing: 16) {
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
                            get: { viewModel.configuration.webFilter.safeSearchEnforced },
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

                    PolicyToggleRow(
                        title: "Auto-Updated Community Filter Feeds",
                        subtitle: "Automatically syncs curated adult, proxy, AI-NSFW, and anonymous-viewer blocklists.",
                        isOn: Binding(
                            get: { viewModel.configuration.remoteLists.enabled },
                            set: { enabled in Task { await viewModel.submit(.setRemoteListsEnabled(enabled)) } }
                        ),
                        help: PolicyHelpContent(
                            title: "Community Live Filter Feeds",
                            summary: "Downloads plain-text domain, keyword, URL-pattern, and proxy-browser lists from your configured feed source.",
                            howToUse: "Keep ON for automatically refreshed protection. Customize individual feeds in the Advanced tab.",
                            cooldownNote: "Disabling requires Critical cooldown."
                        )
                    )

                    if viewModel.configuration.remoteLists.enabled {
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

                            Button("Tune Feeds →") {
                                selectedSubTab = .advanced
                            }
                            .buttonStyle(.borderless)
                            .font(.caption)
                        }
                        .padding(8)
                        .background(Color.green.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                        .padding(.leading, 20)

                        if viewModel.remoteListsStatus.activeKeywordCount > 0
                            && (viewModel.configuration.webFilter.keywordScope != .browsersAndWindowContent || !viewModel.accessibilityGranted)
                        {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.orange)
                                Text("Live keyword feeds require \"Browsers + Window Content\" scope and macOS Accessibility permission.")
                                    .font(.caption)
                                Spacer()
                                if viewModel.configuration.webFilter.keywordScope != .browsersAndWindowContent {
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

                    ClickableDisclosureGroup("What this enforces", isExpanded: $showSafeSearchDetails) {
                        VStack(alignment: .leading, spacing: 5) {
                            detailRow(
                                title: "SafeSearch enforcement",
                                detail: "LocalDNSProxyServer rewrites Google/Bing/DuckDuckGo/Brave/Yahoo DNS responses to SafeSearch VIPs, while BrowserPolicyWriter locks ForceGoogleSafeSearch and ForceBingSafeSearch=2."
                            )
                            detailRow(
                                title: "Domain & feed blocking",
                                detail: "LocalDNSProxyServer returns NXDOMAIN for blocked domains and BrowserPolicyWriter blocks them in Chromium URLBlocklist and Firefox WebsiteFilter (plus /etc/hosts if enabled in Advanced)."
                            )
                        }
                        .padding(.top, 6)
                    }
                    .font(.caption.weight(.medium))
                    .padding(.leading, 20)
                }
                .padding(.vertical, 4)
            }

            unifiedYouTubeFilteringCard

            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    PolicySectionHeader(
                        "1-Click Category Packs",
                        systemImage: "square.grid.2x2",
                        help: PolicyHelpContent(
                            title: "Curated Category Packs",
                            summary: "One-click domain bundles covering common distraction or bypass categories.",
                            howToUse: "Toggle any category pack on; domains and companion rules activate immediately.",
                            cooldownNote: "Disabling a category pack requires Standard cooldown."
                        )
                    )

                    ForEach(BlocklistCategoryPack.allCases, id: \.self) { pack in
                        HStack(alignment: .top, spacing: 10) {
                            Toggle(
                                isOn: Binding(
                                    get: { viewModel.configuration.webFilter.enabledCategoryPacks.contains(pack) },
                                    set: { enabled in Task { await viewModel.submit(.setCategoryPack(pack, enabled: enabled)) } }
                                )
                            ) {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(pack.displayName)
                                            .font(.subheadline.weight(.medium))
                                        Text("\(pack.domains.count.formatted()) domains")
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Color.secondary.opacity(0.14), in: Capsule())
                                            .foregroundStyle(.secondary)
                                    }
                                    Text(pack.summary)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        if pack != BlocklistCategoryPack.allCases.last {
                            Divider()
                        }
                    }
                }
                .padding(.vertical, 4)
            }

            MixedServicesSection(viewModel: viewModel)
        }
    }

    // MARK: - Unified YouTube Filtering Card (Single Home)

    private var unifiedYouTubeFilteringCard: some View {
        let bh = viewModel.configuration.browserHardening
        let dns = viewModel.configuration.dns
        let splitDNSActive = dns.enforcementEnabled
            && bh.youtubeMode == .unrestricted
            && SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(dns.provider)
            && !bh.forceBrowserDoH

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    PolicySectionHeader(
                        "YouTube Filtering",
                        systemImage: "play.rectangle.on.rectangle",
                        help: PolicyHelpContent(
                            title: "Unified YouTube Filtering",
                            summary: "Single control coordinating Split-DNS and browser Restricted Mode. Normal preserves comments and everyday videos even under family DNS providers.",
                            howToUse: "Choose Normal, Moderate, or Strict (Kids Only).",
                            cooldownNote: "Loosening from Moderate or Strict requires a cooldown."
                        )
                    )
                    Spacer()
                    if splitDNSActive {
                        Text("Split-DNS Active")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.15), in: Capsule())
                            .foregroundStyle(.green)
                    }
                }

                Picker("YouTube Filtering", selection: Binding(
                    get: { bh.youtubeMode },
                    set: { mode in
                        Task { await viewModel.submit(.setYouTubeMode(mode)) }
                    }
                )) {
                    Text("Normal").tag(YouTubeRestrictionMode.unrestricted)
                    Text("Moderate").tag(YouTubeRestrictionMode.moderate)
                    Text("Strict (Kids)").tag(YouTubeRestrictionMode.strict)
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                if bh.youtubeMode == .strict {
                    Text("Strict mode hides comments and blocks many normal educational, news, and commentary videos.")
                        .font(.caption)
                        .foregroundStyle(.orange)
                } else if bh.forceBrowserDoH && bh.youtubeMode == .unrestricted && SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(dns.provider) {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text("Direct Browser DoH is ON in DNS & Firewall → Advanced; turn it off so YouTube Split-DNS can apply.")
                            .font(.caption)
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Open DNS") {
                            viewModel.selectedTab = .dnsPresets
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: - Sub-Tab: Distractions & Media (Consolidated from Browsers)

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
                            summary: "Block images, video, or audio globally or per site, hide CSS elements, and choose how blocked pages appear.",
                            howToUse: "Pushed via 3rdparty managed policy to the Apache-2.0 CoreVeto MV3 extension.",
                            cooldownNote: "Loosening or removing blocking rules follows cooldown."
                        )
                    )

                    VStack(alignment: .leading, spacing: 6) {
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
                        .pickerStyle(.segmented)
                        Text(bh.blockPageStyle.subtitle)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }

                    Divider()

                    HStack(spacing: 8) {
                        Button("Global Text-Only") {
                            Task { await viewModel.submit(.upsertBrowserMediaRule(BrowserMediaRule(hostPattern: "*", action: .blockMedia))) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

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

                    HStack(spacing: 8) {
                        TextField("Host or * (e.g. reddit.com)", text: $mediaRuleHostInput)
                            .textFieldStyle(.roundedBorder)
                        Picker("Action", selection: $mediaRuleAction) {
                            ForEach(BrowserMediaAction.allCases) { action in
                                Text(action.displayName).tag(action)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 210)
                        Picker("Expiry", selection: $mediaRuleExpiryMinutes) {
                            Text("Permanent").tag(0)
                            Text("30m").tag(30)
                            Text("2h").tag(120)
                            Text("24h").tag(1440)
                        }
                        .labelsHidden()
                        .frame(width: 100)
                        Button("Add Rule") {
                            let host = mediaRuleHostInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !host.isEmpty else { return }
                            let selectors = mediaRuleSelectorsInput
                                .split(separator: ",")
                                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                                .filter { !$0.isEmpty }
                            let expiresAt: Date? = mediaRuleExpiryMinutes > 0
                                ? Date().addingTimeInterval(TimeInterval(mediaRuleExpiryMinutes * 60))
                                : nil
                            let rule = BrowserMediaRule(
                                hostPattern: host,
                                action: mediaRuleAction,
                                cssSelectors: mediaRuleAction == .blotSelectors ? selectors : [],
                                expiresAt: expiresAt
                            ).normalized()
                            Task { await viewModel.submit(.upsertBrowserMediaRule(rule)) }
                            mediaRuleHostInput = ""
                            mediaRuleSelectorsInput = ""
                            mediaRuleExpiryMinutes = 0
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(mediaRuleHostInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if mediaRuleAction == .blotSelectors {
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

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Where to Scan")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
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
                        .pickerStyle(.segmented)
                        .labelsHidden()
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

                            VStack(alignment: .leading, spacing: 4) {
                                Text("Action When Matched in Non-Browser Apps")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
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
                                .pickerStyle(.segmented)
                                .labelsHidden()
                                Text(wf.nonBrowserKeywordAction.summary)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }

                            Toggle(
                                "Scan Live Text Fields While Typing (may catch partial words mid-sentence)",
                                isOn: Binding(
                                    get: { wf.scanTypedTextFields },
                                    set: { enabled in Task { await viewModel.submit(.setScanTypedTextFields(enabled)) } }
                                )
                            )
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
                        ForEach(wf.blockedKeywords.sorted(), id: \.self) { keyword in
                            HStack {
                                Text(keyword)
                                    .font(.subheadline)
                                Spacer()
                                Button("Remove", role: .destructive) {
                                    Task { await viewModel.submit(.removeBlockedKeywords([keyword])) }
                                }
                                .buttonStyle(.borderless)
                                .controlSize(.small)
                            }
                        }
                    }
                }
                .padding(.vertical, 4)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    PolicySectionHeader(
                        "False-Positive Protection",
                        systemImage: "hand.raised",
                        help: PolicyHelpContent(
                            title: "False-Positive Protection",
                            summary: "Exempts allowed websites or specific harmless phrases from triggering keyword matches.",
                            howToUse: "Add words that trigger accidentally, or allow a specific page in Allowed & Blocked Sites.",
                            cooldownNote: "Adding ignored words or enabling exemption while keywords are active requires Standard cooldown."
                        )
                    )

                    PolicyToggleRow(
                        title: "Skip Keyword Checks on Allowed Websites & Subpages",
                        subtitle: "Pages in your Allowed list won't trigger keyword blocks (\(wf.allowedWebPatterns.count) allowed pattern(s)).",
                        isOn: Binding(
                            get: { wf.allowlistExemptsKeywords },
                            set: { value in Task { await viewModel.submit(.setAllowlistExemptsKeywords(value)) } }
                        ),
                        help: PolicyHelpContent(
                            title: "Allowlist Exempts Keywords",
                            summary: "Skips keyword scanning on pages matching Allowed Websites & Subpage Exceptions.",
                            howToUse: "Keep ON so trusted educational/work pages aren't interrupted by news or vocabulary words.",
                            cooldownNote: "Enabling requires Standard cooldown."
                        )
                    )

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
                            ForEach(wf.ignoredKeywords.sorted(), id: \.self) { word in
                                HStack {
                                    Text(word)
                                        .font(.caption)
                                    Spacer()
                                    Button("Remove", role: .destructive) {
                                        Task { await viewModel.submit(.removeIgnoredKeywords([word])) }
                                    }
                                    .buttonStyle(.borderless)
                                    .controlSize(.small)
                                }
                            }
                        }
                    }

                    Divider()

                    HStack {
                        Text("Need to exempt a trusted non-browser app from keyword scanning?")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Manage Trusted Apps →") {
                            selectedSubTab = .advanced
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
                .padding(.vertical, 4)
            }
        }
    }

    // MARK: - Sub-Tab 3: Allowed & Blocked Sites

    private var sitesTab: some View {
        let wf = viewModel.configuration.webFilter

        return VStack(alignment: .leading, spacing: 16) {
            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    PolicySectionHeader(
                        "Custom Blocked Websites (\(wf.blockedDomains.count) custom • \(wf.effectiveBlockedDomains.count) total active)",
                        systemImage: "xmark.shield",
                        help: PolicyHelpContent(
                            title: "Custom Blocked Websites",
                            summary: "Blocks any domain or specific subpage path across DNS and managed browsers.",
                            howToUse: "Enter domains like example.com or paths like example.com/shorts separated by commas.",
                            cooldownNote: "Removing a blocked site requires Standard cooldown."
                        )
                    )

                    HStack {
                        TextField("Add domain(s), comma-separated (e.g. example.com, site.com/reels)", text: $newDomainsInput)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit(addDomains)
                        Button("Block Domain", action: addDomains)
                            .buttonStyle(.borderedProminent)
                            .disabled(newDomainsInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if wf.blockedDomains.isEmpty {
                        Text("No custom blocked websites added yet.")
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
                }
                .padding(.vertical, 4)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    PolicySectionHeader(
                        "Allowed Websites & Subpage Exceptions (\(wf.allowedWebPatterns.count))",
                        systemImage: "checkmark.shield",
                        help: PolicyHelpContent(
                            title: "Allowed Websites & Subpage Exceptions",
                            summary: "Allows a specific website or subpage even when its parent domain or category pack is blocked.",
                            howToUse: "Enter a domain like wikipedia.org or a subpage path like reddit.com/r/swift.",
                            cooldownNote: "Adding an exception while web filters are active requires Standard cooldown; removing applies immediately."
                        )
                    )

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
                            HStack {
                                Text(pattern)
                                    .font(.system(.subheadline, design: .monospaced))
                                Spacer()
                                Button("Remove Immediately", role: .destructive) {
                                    Task { await viewModel.submit(.removeAllowedWebPatterns([pattern])) }
                                }
                                .buttonStyle(.borderless)
                                .controlSize(.small)
                            }
                        }
                    }
                }
                .padding(.vertical, 4)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    PolicySectionHeader(
                        "Test a Website (Rule Evaluator)",
                        systemImage: "waveform.path.ecg",
                        help: PolicyHelpContent(
                            title: "Live Rule Evaluator",
                            summary: "Dry-runs a URL or domain against your active Firewall, Hosts, Browser rules, Search Engine policy, and Keywords without opening a browser.",
                            howToUse: "Type a URL like https://reddit.com/r/swift or a domain name and click Test Rule."
                        )
                    )

                    HStack {
                        TextField("Enter URL or domain to test (e.g. reddit.com/r/swift)", text: $ruleTestQuery)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit(runRuleEvaluation)
                        Button("Test Rule", action: runRuleEvaluation)
                            .buttonStyle(.borderedProminent)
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
                .padding(.vertical, 4)
            }
        }
    }

    // MARK: - Sub-Tab 4: Advanced

    private var advancedTab: some View {
        let wf = viewModel.configuration.webFilter
        let rl = viewModel.configuration.remoteLists

        return VStack(alignment: .leading, spacing: 16) {
            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    PolicySectionHeader(
                        "System Hosts File Fallback",
                        systemImage: "doc.text",
                        help: PolicyHelpContent(
                            title: "System Hosts File Fallback",
                            summary: "Writes pure domain blocks into /etc/hosts (0.0.0.0) so Safari and non-browser apps cannot reach blocked domains even if DNS caching is stale.",
                            howToUse: "Also frees up Chromium's 1,000-rule URLBlocklist budget when Direct Browser DoH is off.",
                            cooldownNote: "Disabling requires Critical cooldown."
                        )
                    )

                    PolicyToggleRow(
                        title: "Also Block Domains in Non-Browser Apps & Safari (System Hosts File)",
                        subtitle: "Adds pure blocked domains to /etc/hosts and preserves Chromium URLBlocklist capacity for subpage rules.",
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

            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    PolicySectionHeader(
                        "Search Engine Access Control",
                        systemImage: "magnifyingglass.circle.fill",
                        help: PolicyHelpContent(
                            title: "Search Engine Access Control",
                            summary: "Blocks proxy/unfiltered meta-search engines or restricts search strictly to SafeSearch-compatible engines you approve.",
                            howToUse: "Choose 'Block Alternative Search Engines' for broad protection or 'Approved SafeSearch Engines Only' to pick exact engines below.",
                            cooldownNote: "Lowering strictness or adding engines requires Standard cooldown."
                        )
                    )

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
                    .pickerStyle(.segmented)

                    Text("Unrestricted allows all search engines; Block Alternative Search Engines blocks proxy/unfiltered meta-search sites while keeping major engines open; Approved Search Engines Only restricts search strictly to the boxes selected below.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))

                    if wf.searchEngineMode == .strictAllowlist {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 8)], spacing: 8) {
                            ForEach(SearchEngineCatalog.majorEngines) { engine in
                                let allowed = wf.approvedSearchEngineIDs.contains(engine.id)
                                Toggle(
                                    engine.displayName,
                                    isOn: Binding(
                                        get: { allowed },
                                        set: { enabled in
                                            var next = wf.approvedSearchEngineIDs
                                            if enabled {
                                                next.insert(engine.id)
                                            } else {
                                                next.remove(engine.id)
                                            }
                                            Task { await viewModel.submit(.setApprovedSearchEngines(next)) }
                                        }
                                    )
                                )
                            }
                        }
                    }
                }
                .padding(.vertical, 4)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    PolicySectionHeader(
                        "Live Feed Sync Tuning",
                        systemImage: "arrow.triangle.2.circlepath",
                        help: PolicyHelpContent(
                            title: "Live Feed Sync Tuning",
                            summary: "Configure the raw plain-text feed URL, auto-refresh cadence, individual feed categories, and alternative search engine feeds.",
                            howToUse: "Disable individual feeds only if needed; lowering or disabling feeds while active requires Critical cooldown."
                        )
                    )

                    HStack(spacing: 8) {
                        TextField("Base raw feed URL", text: $remoteBaseURLInput)
                            .textFieldStyle(.roundedBorder)
                        Button("Update URL") {
                            Task { await viewModel.submit(.setRemoteListsBaseURL(remoteBaseURLInput)) }
                        }
                        .buttonStyle(.bordered)
                        .disabled(remoteBaseURLInput.trimmingCharacters(in: .whitespacesAndNewlines) == rl.baseURL)
                        Button(viewModel.remoteListsStatus.isSyncing ? "Syncing..." : "Sync Now") {
                            Task { await viewModel.syncRemoteBlocklistsNow() }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!rl.enabled || viewModel.remoteListsStatus.isSyncing || !viewModel.isConnectedToDaemon)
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
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Not synced yet")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if let lastError = viewModel.remoteListsStatus.lastError, !lastError.isEmpty {
                        Label("Last sync error: \(lastError)", systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 10) {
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
                                    .font(.subheadline.weight(.medium))
                                Text("High-priority (\(viewModel.remoteListsStatus.count(for: .searchEnginesHighPriorityDomains))) & full catalog (\(viewModel.remoteListsStatus.count(for: .searchEnginesDomains))) domains")
                                    .font(.caption)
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
                            PolicyHelpButton(
                                content: PolicyHelpContent(
                                    title: "Remote Search Engine Feeds",
                                    summary: "Imports alternative, AI, and meta search engine domains into system-wide domain blocking and managed browser blocklists.",
                                    howToUse: "Use High-Priority for the top active search engines or Full Feed for comprehensive coverage.",
                                    cooldownNote: "Lowering strictness waits out Critical Minimum Delay."
                                )
                            )
                        }
                    }
                    .opacity(rl.enabled ? 1.0 : 0.55)
                }
                .padding(.vertical, 4)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    PolicySectionHeader(
                        "Auto-Trusted Apple Apps & Scanner App Exemptions",
                        systemImage: "checkmark.seal",
                        help: PolicyHelpContent(
                            title: "Innocent Apps Exempt from Keyword Scanning",
                            summary: "Trusted apps listed here are skipped by window content scanning and process keyword checks so everyday notes, docs, or creative work never close unexpectedly.",
                            howToUse: "Apple offline utilities can be auto-trusted below. You can also trust suggested offline apps or pick any non-browser `.app` bundle.",
                            cooldownNote: "Adding an app exemption while window keyword scanning is active requires Standard cooldown. Explicit Element Locks and App Blocker still apply."
                        )
                    )

                    PolicyToggleRow(
                        title: "Auto-Trust Verified Safe Apple Apps for Keyword Scanning",
                        subtitle: "Automatically skips keyword scanning inside Apple-signed offline utilities (Notes, Calculator, Calendar, Freeform, Books, Photos, Pages, Numbers, Keynote, etc.). Strictly excludes Safari, Mail, Messages, FaceTime, App Store, News, and Terminal.",
                        isOn: Binding(
                            get: { wf.autoTrustSafeAppleApps },
                            set: { value in Task { await viewModel.submit(.setAutoTrustSafeAppleApps(value)) } }
                        ),
                        help: PolicyHelpContent(
                            title: "Auto-Trust Verified Safe Apple Apps",
                            summary: "Uses Apple code-signature verification to safely exempt built-in offline Apple productivity, media, and utility apps from keyword scanning.",
                            howToUse: "Keep ON for frictionless daily use. Communication apps, browsers, and stores remain covered.",
                            cooldownNote: "Enabling while window keyword scanning is active requires Standard cooldown."
                        )
                    )

                    ClickableDisclosureGroup("View Auto-Trusted Apple Apps (\(WebFilterPolicy.autoTrustedSafeAppleAppCatalog.count))") {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 150), spacing: 6)], alignment: .leading, spacing: 6) {
                            ForEach(WebFilterPolicy.autoTrustedSafeAppleAppCatalog) { app in
                                HStack(spacing: 4) {
                                    Image(systemName: "checkmark.seal.fill")
                                        .font(.caption2)
                                        .foregroundStyle(.green)
                                    Text(app.displayName)
                                        .font(.caption)
                                }
                            }
                        }
                        .padding(.top, 4)
                    }
                    .font(.caption.weight(.medium))

                    if !suggestedSafeApps.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("Suggested Safe Installed Apps (\(suggestedSafeApps.count))")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Button("Trust All Suggested") {
                                    trustedAppRejectionNotice = nil
                                    let ids = suggestedSafeApps.map(\.bundleIdentifier)
                                    Task { await viewModel.submit(.addTrustedScannerApps(ids)) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }

                            LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), spacing: 6)], alignment: .leading, spacing: 6) {
                                ForEach(suggestedSafeApps.prefix(12)) { app in
                                    Button {
                                        trustedAppRejectionNotice = nil
                                        Task { await viewModel.submit(.addTrustedScannerApps([app.bundleIdentifier])) }
                                    } label: {
                                        Label("Trust \(app.name)", systemImage: "plus.circle")
                                            .lineLimit(1)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                        }
                        .padding(8)
                        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                    }

                    HStack(spacing: 8) {
                        TextField("Search installed non-browser apps to trust...", text: $appPickerSearchText)
                            .textFieldStyle(.roundedBorder)
                        Button("Rescan") {
                            loadInstalledAppsForScanner()
                        }
                        .buttonStyle(.bordered)
                        Button("Choose `.app`...") {
                            chooseScannerExemptApp()
                        }
                        .buttonStyle(.bordered)
                    }

                    if !searchableSafeApps.isEmpty {
                        ForEach(searchableSafeApps.prefix(8)) { app in
                            HStack {
                                VStack(alignment: .leading, spacing: 1) {
                                    HStack(spacing: 6) {
                                        Text(app.name)
                                            .font(.subheadline)
                                        if app.hasEmbeddedWebEngine {
                                            Text("Embedded Web Engine")
                                                .font(.caption2.weight(.medium))
                                                .foregroundStyle(.orange)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(.orange.opacity(0.14), in: Capsule())
                                                .help("This app embeds Chromium/Electron and may include a built-in browser.")
                                        }
                                    }
                                    Text(app.bundleIdentifier)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("Trust") {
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
                        }
                    }

                    HStack {
                        TextField("Or enter bundle ID directly (e.g. md.obsidian)", text: $newTrustedAppInput)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit(addTrustedScannerApp)
                        Button("Trust ID", action: addTrustedScannerApp)
                            .buttonStyle(.bordered)
                            .disabled(newTrustedAppInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if let trustedAppRejectionNotice {
                        Text(trustedAppRejectionNotice)
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    ForEach(wf.trustedScannerAppBundleIdentifiers.sorted(), id: \.self) { appID in
                        let resolvedName = installedAppsForScanner.first(where: {
                            $0.bundleIdentifier.caseInsensitiveCompare(appID) == .orderedSame
                        })?.name
                        HStack {
                            if let resolvedName {
                                Text("\(resolvedName) (\(appID))")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            } else {
                                Text(appID)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Untrust", role: .destructive) {
                                Task { await viewModel.submit(.removeTrustedScannerApps([appID])) }
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    ClickableDisclosureGroup("Rule Priority Hierarchy", isExpanded: $showPriorityHierarchy) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("1. Explicit Element Locks & Self-Protection — highest priority; always enforced even inside safe or unblocked apps.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Text("2. Explicit App Blocker & Unapproved Browser Rules — overrides safe-app keyword exemptions.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Text("3. Allowed Websites & Safe-App Keyword Exemptions")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Text("4. Broad Content & Keyword Scanning — lowest priority.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.top, 4)
                    }
                    .font(.caption.weight(.semibold))
                }
                .padding(.vertical, 4)
            }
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
            newTrustedAppInput = ""
            Task { await viewModel.submit(.addTrustedScannerApps([bundleID])) }
        }
    }

    private func addTrustedScannerApp() {
        let id = newTrustedAppInput.trimmingCharacters(in: .whitespacesAndNewlines)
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
            await MainActor.run {
                installedAppsForScanner = apps
            }
        }
    }

    @MainActor
    private func chooseScannerExemptApp() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.applicationBundle]
        panel.prompt = "Trust Application"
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
}

private struct FlowChipLayout: Layout {
    var horizontalSpacing: CGFloat = 8
    var verticalSpacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var currentX: CGFloat = 0
        var currentY: CGFloat = 0
        var rowHeight: CGFloat = 0
        var totalWidth: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if currentX > 0 && currentX + size.width > maxWidth {
                currentX = 0
                currentY += rowHeight + verticalSpacing
                rowHeight = 0
            }
            totalWidth = max(totalWidth, currentX + size.width)
            rowHeight = max(rowHeight, size.height)
            currentX += size.width + horizontalSpacing
        }

        return CGSize(width: min(totalWidth, maxWidth), height: currentY + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var currentX = bounds.minX
        var currentY = bounds.minY
        var rowHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if currentX > bounds.minX && currentX + size.width > bounds.maxX {
                currentX = bounds.minX
                currentY += rowHeight + verticalSpacing
                rowHeight = 0
            }
            subview.place(at: CGPoint(x: currentX, y: currentY), proposal: ProposedViewSize(size))
            rowHeight = max(rowHeight, size.height)
            currentX += size.width + horizontalSpacing
        }
    }
}

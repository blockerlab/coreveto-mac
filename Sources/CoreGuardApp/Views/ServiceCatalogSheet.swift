import CorePolicy
import SwiftUI

/// Modal browser for CoreVeto's built-in clean-room Apache-2.0 per-service catalog
/// and the single home of the CoreVeto Blocklist (recommended groups, optional categories,
/// auto-refresh, and — collapsed under Advanced — individual HaGeZi / OISD / UT1 feeds).
struct ServiceCatalogSheet: View {
    @Bindable var viewModel: CoreGuardViewModel
    @Environment(\.dismiss) private var dismiss

    enum SidebarSelection: Hashable, Identifiable {
        case coreBlocklist
        case category(ServiceCategory)

        var id: String {
            switch self {
            case .coreBlocklist: return "core-blocklist"
            case let .category(cat): return "cat:\(cat.rawValue)"
            }
        }
    }

    @State private var selection: SidebarSelection = .coreBlocklist
    @State private var searchText: String = ""
    @State private var expandedServiceIDs: Set<String> = []
    @State private var showAdvancedLists: Bool = false
    @State private var remoteBaseURLInput: String = ""
    @State private var customSubName: String = ""
    @State private var customSubURL: String = ""
    @State private var customSubKind: CustomBlocklistKind = .domains
    @State private var customSubError: String?

    init(viewModel: CoreGuardViewModel, initialSelection: SidebarSelection = .coreBlocklist) {
        self.viewModel = viewModel
        _selection = State(initialValue: initialSelection)
    }

    var body: some View {
        let rl = viewModel.configuration.remoteLists
        return VStack(spacing: 0) {
            // Top bar: single search across all services + single Apply Recommended button
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Browse & Block Services")
                        .font(.title3.weight(.semibold))
                    Text("Pick blocklists or individual apps & sites. Enabled switches show in green.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("Search services or domains…", text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.caption)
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
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .frame(width: 210)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 7))
                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Color.secondary.opacity(0.22), lineWidth: 1))

                if viewModel.isRecommendedBlocklistActive {
                    Label("Recommended Active", systemImage: "checkmark.seal.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.green)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(Color.green.opacity(0.12), in: Capsule())
                } else {
                    Button("Apply Recommended") {
                        Task { await viewModel.applyRecommendedBlocklists() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                    .controlSize(.small)
                    .disabled(!viewModel.isConnectedToDaemon)
                }

                Button("Done") {
                    dismiss()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider()

            HStack(spacing: 0) {
                sidebar
                    .frame(width: 225)
                Divider()
                detailPane
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            Divider()

            HStack(spacing: 10) {
                Image(systemName: "arrow.triangle.branch")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 1) {
                    Text("Also Block Alternative Front-Ends & Mirrors")
                        .font(.caption.weight(.semibold))
                    Text("Automatically blocks Invidious/Piped for YouTube, Redlib for Reddit, Nitter/xcancel for X, Imginn/Picuki for Instagram, and Urlebird/ProxiTok for TikTok when those services are blocked.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Toggle(
                    isOn: Binding(
                        get: { viewModel.configuration.webFilter.blockAlternativeMirrors },
                        set: { enabled in Task { await viewModel.submit(.setBlockAlternativeMirrors(enabled)) } }
                    )
                ) {
                    EmptyView()
                }
                .toggleStyle(.switch)
                .tint(.green)
                .labelsHidden()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 9)
            .background(Color.secondary.opacity(0.04))
        }
        .frame(minWidth: 780, minHeight: 550)
        .tint(rl.enabled ? .green : .accentColor)
    }

    private var sidebar: some View {
        let wf = viewModel.configuration.webFilter
        let rl = viewModel.configuration.remoteLists

        return ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                sidebarRow(
                    title: "CoreVeto Lists",
                    systemImage: "shield.lefthalf.filled",
                    badge: viewModel.isRecommendedBlocklistActive ? "✓" : (rl.enabled ? "On" : nil),
                    badgeAccent: rl.enabled,
                    isSelected: selection == .coreBlocklist
                ) {
                    searchText = ""
                    selection = .coreBlocklist
                }

                Text("CATEGORIES")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, 10)
                    .padding(.top, 12)
                    .padding(.bottom, 2)

                ForEach(ServiceCategory.allCases) { category in
                    let active = wf.activeServiceCount(in: category)
                    let total = ServiceCatalog.services(in: category).count
                    sidebarRow(
                        title: category.displayName,
                        systemImage: category.symbolName,
                        badge: active > 0 ? "\(active)/\(total)" : "\(total)",
                        badgeAccent: active > 0,
                        isSelected: selection == .category(category)
                    ) {
                        searchText = ""
                        selection = .category(category)
                    }
                }
            }
            .padding(10)
        }
        .background(Color.secondary.opacity(0.04))
    }

    private func sidebarRow(
        title: String,
        systemImage: String,
        badge: String?,
        badgeAccent: Bool,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .font(.caption)
                    .frame(width: 16)
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                Text(title)
                    .font(.caption.weight(isSelected ? .semibold : .regular))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer(minLength: 4)
                if let badge {
                    Text(badge)
                        .font(.caption2.monospacedDigit().weight(.medium))
                        .foregroundStyle(badgeAccent ? Color.accentColor : Color.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(
                            (badgeAccent ? Color.accentColor : Color.secondary).opacity(badgeAccent ? 0.14 : 0.10),
                            in: Capsule()
                        )
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(
                isSelected ? Color.accentColor.opacity(0.14) : Color.clear,
                in: RoundedRectangle(cornerRadius: 7)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private var detailPane: some View {
        let trimmed = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            servicesPane(category: nil)
        } else {
            switch selection {
            case .coreBlocklist:
                coreBlocklistPane
            case let .category(cat):
                servicesPane(category: cat)
            }
        }
    }

    private func servicesPane(category: ServiceCategory?) -> some View {
        let filtered = ServiceCatalog.search(searchText, category: category)
        let wf = viewModel.configuration.webFilter

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField(
                        category == nil ? "Search all \(ServiceCatalog.allServices.count) services or domains…" : "Search \(category!.displayName)…",
                        text: $searchText
                    )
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

                if let category {
                    Button("Select All") {
                        Task { await viewModel.submit(.setServiceCategory(category: category, enabled: true)) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("Clear All") {
                        Task { await viewModel.submit(.setServiceCategory(category: category, enabled: false)) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(wf.activeServiceCount(in: category) == 0)
                }
            }
            .padding(12)

            if let category {
                Text(category.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 14)
                    .padding(.bottom, 8)
            }

            Divider()

            if filtered.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                    Text("No matching services found.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(filtered) { item in
                            serviceRow(item)
                            Divider()
                                .padding(.leading, 14)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Per-service inline controls

    private func inlinePresets(for serviceID: String) -> [DistractionRemovalPreset] {
        switch serviceID {
        case "youtube": return [.youtubeShorts, .youtubeHomeFeed, .youtubeSidebarAndEndScreens, .youtubeComments]
        case "reddit": return [.redditHomeFeed]
        case "x-twitter": return [.xTwitterHomeFeed]
        case "instagram": return [.instagramReelsAndExplore]
        case "facebook": return [.facebookFeedAndReels]
        case "linkedin": return [.linkedInFeed]
        default: return []
        }
    }

    private func inlineMediaRule(for serviceID: String) -> (title: String, host: String, action: BrowserMediaAction)? {
        switch serviceID {
        case "reddit": return ("Block images & video", "reddit.com", .blockMedia)
        case "x-twitter": return ("Block video & audio", "x.com", .blockVideoAndAudio)
        default: return nil
        }
    }

    private func inlineExtensionNote(for serviceID: String) -> String? {
        switch serviceID {
        case "reddit", "x-twitter", "bluesky", "tumblr", "twitch":
            return "NSFW filter is on by default in the CoreVeto browser extension."
        case "telegram":
            return "Telegram Web protection & Safe Chats are managed in the CoreVeto browser extension."
        default:
            return nil
        }
    }

    private func presetShortName(_ preset: DistractionRemovalPreset) -> String {
        switch preset {
        case .youtubeShorts: return "Shorts"
        case .youtubeHomeFeed: return "Home feed"
        case .youtubeSidebarAndEndScreens: return "Sidebar"
        case .youtubeComments: return "Comments"
        case .instagramReelsAndExplore: return "Reels & Explore"
        case .facebookFeedAndReels: return "Feed & Reels"
        case .redditHomeFeed, .xTwitterHomeFeed, .linkedInFeed: return "Feed"
        }
    }

    private func activeInlineLabels(for item: ServiceCatalogItem) -> [String] {
        let bh = viewModel.configuration.browserHardening
        var labels = inlinePresets(for: item.id)
            .filter { bh.distractionRemovalPresets.contains($0) }
            .map(presetShortName)
        if let media = inlineMediaRule(for: item.id),
           bh.mediaRules.contains(where: { $0.enabled && $0.normalized().hostPattern == media.host && $0.action == media.action }) {
            labels.append("Media")
        }
        return labels
    }

    private func hasInlineControls(_ item: ServiceCatalogItem) -> Bool {
        !inlinePresets(for: item.id).isEmpty || inlineMediaRule(for: item.id) != nil || inlineExtensionNote(for: item.id) != nil
    }

    @ViewBuilder
    private func inlineControlsPanel(for item: ServiceCatalogItem) -> some View {
        let bh = viewModel.configuration.browserHardening
        VStack(alignment: .leading, spacing: 6) {
            ForEach(inlinePresets(for: item.id)) { preset in
                Toggle(
                    isOn: Binding(
                        get: { bh.distractionRemovalPresets.contains(preset) },
                        set: { enabled in
                            Task { await viewModel.submit(.setDistractionRemovalPreset(preset, enabled: enabled)) }
                        }
                    )
                ) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Hide \(presetShortName(preset))")
                            .font(.caption.weight(.medium))
                        Text(preset.subtitle)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .toggleStyle(.switch)
                .tint(.green)
                .controlSize(.small)
            }
            if let media = inlineMediaRule(for: item.id) {
                let existing = bh.mediaRules.first {
                    $0.enabled && $0.normalized().hostPattern == media.host && $0.action == media.action
                }
                Toggle(
                    isOn: Binding(
                        get: { existing != nil },
                        set: { enabled in
                            Task {
                                if enabled {
                                    let rule = BrowserMediaRule(hostPattern: media.host, action: media.action).normalized()
                                    await viewModel.submit(.upsertBrowserMediaRule(rule))
                                } else if let existing {
                                    await viewModel.submit(.removeBrowserMediaRule(id: existing.id))
                                }
                            }
                        }
                    )
                ) {
                    Text(media.title)
                        .font(.caption.weight(.medium))
                }
                .toggleStyle(.switch)
                .tint(.green)
                .controlSize(.small)
            }
            if let note = inlineExtensionNote(for: item.id) {
                Label(note, systemImage: "puzzlepiece.extension")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.leading, 2)
        .padding(.top, 2)
    }

    private func serviceRow(_ item: ServiceCatalogItem) -> some View {
        let currentScope = viewModel.configuration.webFilter.effectiveServiceScope(for: item)
        let isBlocked = currentScope != nil
        let showsCustomize = !isBlocked && hasInlineControls(item)
        let isExpanded = expandedServiceIDs.contains(item.id)
        let activeLabels = activeInlineLabels(for: item)

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(item.name)
                            .font(.subheadline.weight(.medium))
                        Text("\(item.domains.count) domain\(item.domains.count == 1 ? "" : "s")")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Color.secondary.opacity(0.10), in: Capsule())
                        if item.supportsAppScope {
                            Text("App + Web")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(Color.accentColor.opacity(0.10), in: Capsule())
                        }
                        if !isBlocked, !activeLabels.isEmpty {
                            Text("Hiding: \(activeLabels.joined(separator: ", "))")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.orange)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(Color.orange.opacity(0.12), in: Capsule())
                        }
                    }
                    Text(item.summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                if showsCustomize {
                    Button {
                        if isExpanded { expandedServiceIDs.remove(item.id) } else { expandedServiceIDs.insert(item.id) }
                    } label: {
                        Label("Customize", systemImage: isExpanded ? "chevron.up" : "chevron.down")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.primary.opacity(0.75))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Color.secondary.opacity(0.11), in: Capsule())
                    }
                    .buttonStyle(.plain)
                    .controlSize(.small)
                }

                if isBlocked, item.supportsAppScope, let activeScope = currentScope {
                    Picker(
                        "Scope",
                        selection: Binding(
                            get: { activeScope },
                            set: { newScope in
                                Task { await viewModel.submit(.setServiceBlock(serviceID: item.id, scope: newScope)) }
                            }
                        )
                    ) {
                        ForEach(MixedServiceScope.allCases, id: \.self) { scope in
                            Text(scope.displayName).tag(scope)
                        }
                    }
                    .pickerStyle(.menu)
                    .labelsHidden()
                    .frame(width: 122)
                }

                Toggle(
                    isOn: Binding(
                        get: { isBlocked },
                        set: { enabled in
                            let scope: MixedServiceScope? = enabled
                                ? (item.supportsAppScope ? .appAndWeb : .webOnly)
                                : nil
                            Task { await viewModel.submit(.setServiceBlock(serviceID: item.id, scope: scope)) }
                        }
                    )
                ) {
                    EmptyView()
                }
                .toggleStyle(.switch)
                .tint(.green)
                .labelsHidden()
            }

            if showsCustomize, isExpanded {
                inlineControlsPanel(for: item)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }

    // MARK: - CoreVeto Blocklist

    private func plainFeedName(_ feed: RemoteBlocklistFeed) -> String {
        switch feed {
        case .hageziGambling: return "Gambling & Betting"
        case .hageziThreatIntel: return "Malware & Phishing"
        case .oisdBig: return "Ads & Trackers"
        case .compiledShortFormVideo: return "Short-Form Video"
        default: return feed.communityDisplayName
        }
    }

    private func plainFeedSummary(_ feed: RemoteBlocklistFeed) -> String {
        switch feed {
        case .hageziGambling: return "Casinos, sportsbooks and betting sites."
        case .hageziThreatIntel: return "Known malware, phishing and scam domains."
        case .oisdBig: return "Ad networks and trackers (can break some sites)."
        case .compiledShortFormVideo: return "TikTok-style short video platforms and CDNs."
        default: return feed.communitySummary
        }
    }

    private func recommendedGroupRow(
        title: String,
        subtitle: String,
        isOn: Bool,
        onChange: @escaping (Bool) -> Void
    ) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.medium))
                Text(subtitle).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Toggle(isOn: Binding(get: { isOn }, set: { value in onChange(value) })) { EmptyView() }
                .toggleStyle(.switch)
                .tint(.green)
                .labelsHidden()
        }
        .padding(12)
    }

    private var coreBlocklistPane: some View {
        let rl = viewModel.configuration.remoteLists
        let status = viewModel.remoteListsStatus
        let dnsEnabled = viewModel.configuration.dns.enforcementEnabled
        let adultGroupOn = rl.syncAdultFeeds && rl.syncAINSFWFeeds
            && rl.enabledCommunityFeeds.contains(.ut1ExplicitAdult)
            && rl.enabledCommunityFeeds.contains(.compiledAIImageCompanion)
        let proxyGroupOn = rl.syncProxyFeeds && rl.syncAnonViewerFeeds && rl.syncUnmanagedProxyBrowsers
            && rl.enabledCommunityFeeds.contains(.hageziDoHVPNProxyBypass)

        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top, spacing: 10) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("CoreVeto Lists")
                            .font(.headline)
                        Text("Automatic protection against adult sites, AI nudity, proxies and bypass tools. Adult & AI-NSFW entries also block host pages that embed or link to them.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        Task { await viewModel.toggleRecommendedProtection() }
                    } label: {
                        Label(
                            viewModel.isRecommendedBlocklistActive ? "Recommended Active" : "Apply Recommended",
                            systemImage: viewModel.isRecommendedBlocklistActive ? "checkmark.shield.fill" : "shield.lefthalf.filled"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(viewModel.isRecommendedBlocklistActive ? .green : .accentColor)
                    .controlSize(.small)
                    .help(viewModel.isRecommendedBlocklistActive
                          ? "Click to queue disabling recommended services and CoreVeto lists (respects cooldown)."
                          : "Enable recommended services, CoreVeto lists, and /etc/hosts enforcement.")
                }

                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Enforce Domain Blocks System-Wide (/etc/hosts)")
                            .font(.subheadline.weight(.medium))
                        Text("Writes blocked hosts to `/etc/hosts` so every browser and app respects them even offline.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Toggle(
                        isOn: Binding(
                            get: { viewModel.configuration.webFilter.hostsProtectionEnabled },
                            set: { enabled in Task { await viewModel.submit(.setHostsProtectionEnabled(enabled)) } }
                        )
                    ) { EmptyView() }
                        .toggleStyle(.switch)
                        .tint(.green)
                        .labelsHidden()
                }
                .padding(12)
                .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))

                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Enable Automatic Blocklists")
                            .font(.subheadline.weight(.medium))
                        Text("Turning this off respects your Cooldown Delay.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Toggle(
                        isOn: Binding(
                            get: { rl.enabled },
                            set: { enabled in Task { await viewModel.submit(.setRemoteListsEnabled(enabled)) } }
                        )
                    ) { EmptyView() }
                        .toggleStyle(.switch)
                        .tint(.green)
                        .labelsHidden()
                }
                .padding(12)
                .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))

                if rl.enabled {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 10) {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                            Text("\(status.activeDomainCount.formatted()) domains · \(status.activeKeywordCount.formatted()) keywords · \(status.activeURLSubstringCount.formatted()) URL patterns")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button(status.isSyncing ? "Syncing…" : "Sync Now") {
                                Task { await viewModel.syncRemoteBlocklistsNow() }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(status.isSyncing || !viewModel.isConnectedToDaemon)
                        }
                        HStack(spacing: 6) {
                            Text("Auto-updates every 24 hours")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            if let synced = status.lastSucceededAt {
                                Text("· Last synced \(synced.formatted(date: .abbreviated, time: .shortened))")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        if let lastError = status.lastError, !lastError.isEmpty {
                            Label("Last sync error: \(lastError)", systemImage: "exclamationmark.triangle.fill")
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                    }
                    .padding(10)
                    .background(Color.green.opacity(0.06), in: RoundedRectangle(cornerRadius: 10))
                }

                if !dnsEnabled {
                    HStack(spacing: 8) {
                        Image(systemName: "info.circle.fill").foregroundStyle(.orange)
                        Text("Turn on a Filtering DNS Provider in DNS & Firewall so CoreVeto's Local DNS Proxy enforces these lists system-wide.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Recommended")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    VStack(spacing: 0) {
                        recommendedGroupRow(
                            title: "Adult & AI NSFW",
                            subtitle: "Adult sites, explicit keywords and AI nudity generators. Pages that embed or link to them are closed automatically.",
                            isOn: adultGroupOn
                        ) { enabled in
                            Task {
                                await viewModel.submit(.setRemoteFeedGroup(.adult, enabled: enabled))
                                await viewModel.submit(.setRemoteFeedGroup(.aiNSFW, enabled: enabled))
                                await viewModel.submit(.setCommunityBlocklistFeed(.ut1ExplicitAdult, enabled: enabled))
                                await viewModel.submit(.setCommunityBlocklistFeed(.compiledAIImageCompanion, enabled: enabled))
                            }
                        }
                        Divider()
                        recommendedGroupRow(
                            title: "Proxies, Anonymous Viewers & Bypass Tools",
                            subtitle: "Web proxies, Nitter/Redlib-style viewers, VPN/DoH bypass domains and proxy browsers.",
                            isOn: proxyGroupOn
                        ) { enabled in
                            Task {
                                await viewModel.submit(.setRemoteFeedGroup(.proxies, enabled: enabled))
                                await viewModel.submit(.setRemoteFeedGroup(.anonViewers, enabled: enabled))
                                await viewModel.submit(.setRemoteFeedGroup(.unmanagedBrowsers, enabled: enabled))
                                await viewModel.submit(.setCommunityBlocklistFeed(.hageziDoHVPNProxyBypass, enabled: enabled))
                            }
                        }
                        Divider()
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Unapproved Search Engines").font(.subheadline.weight(.medium))
                                Text("Blocks alternative search engines that bypass SafeSearch.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Picker(
                                "Search Engines",
                                selection: Binding(
                                    get: { rl.searchEngineFeedMode },
                                    set: { mode in
                                        Task {
                                            await viewModel.submit(.setRemoteSearchEngineFeedMode(mode))
                                            await viewModel.submit(.setCommunityBlocklistFeed(.compiledUnapprovedSearch, enabled: mode != .off))
                                        }
                                    }
                                )
                            ) {
                                ForEach(RemoteSearchEngineFeedMode.allCases, id: \.self) { mode in
                                    Text(mode.displayName).tag(mode)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 170)
                        }
                        .padding(12)
                    }
                    .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.secondary.opacity(0.16), lineWidth: 1))
                }

                communityFeedSection(
                    title: "Optional Categories (off by default)",
                    feeds: [.hageziGambling, .hageziThreatIntel, .oisdBig],
                    rl: rl,
                    friendlyNames: true
                )

                HStack(spacing: 6) {
                    ClickableDisclosureGroup("Advanced: Individual Lists", isExpanded: $showAdvancedLists) {
                        VStack(alignment: .leading, spacing: 12) {
                            VStack(spacing: 0) {
                                ForEach(RemoteFeedGroup.allCases, id: \.self) { group in
                                    HStack(spacing: 12) {
                                        Text(group.displayName)
                                            .font(.caption.weight(.medium))
                                        Spacer()
                                        Toggle(
                                            isOn: Binding(
                                                get: { rl.isGroupEnabled(group) },
                                                set: { enabled in Task { await viewModel.submit(.setRemoteFeedGroup(group, enabled: enabled)) } }
                                            )
                                        ) { EmptyView() }
                                            .toggleStyle(.switch)
                                            .tint(.green)
                                            .labelsHidden()
                                    }
                                    .padding(10)
                                    Divider()
                                }
                            }
                            .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))

                            communityFeedSection(
                                title: "Individual Community DNS Lists",
                                feeds: RemoteBlocklistFeed.communityDNSFeeds,
                                rl: rl
                            )

                            Divider()

                            VStack(alignment: .leading, spacing: 8) {
                                Text("Feed Source URL")
                                    .font(.caption.weight(.semibold))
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
                            }

                            Divider()

                            customSubscriptionsSection(rl: rl)
                        }
                        .padding(.top, 8)
                        .onAppear {
                            if remoteBaseURLInput.isEmpty {
                                remoteBaseURLInput = rl.baseURL
                            }
                        }
                    }
                    .font(.caption.weight(.semibold))
                    PolicyHelpButton(
                        content: PolicyHelpContent(
                            title: "Individual & Community Lists",
                            summary: "These are the underlying curated feeds and third-party open-source community DNS lists (HaGeZi, OISD, UT1) combined behind the recommended switches above.",
                            howToUse: "Most people never need to open this section — use Apply Recommended and the 3 switches above instead.",
                            cooldownNote: "Turning any active list off respects your Cooldown Delay."
                        )
                    )
                }

                Text("Turning a list OFF respects your Cooldown Delay.")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
            .padding(16)
        }
    }

    @ViewBuilder
    private func customSubscriptionsSection(rl: RemoteBlocklistsPolicy) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Custom External List Subscriptions")
                    .font(.caption.weight(.semibold))
                Text("Subscribe to any public HTTPS hosts, domain, or IP/CIDR blocklist. Once enabled, disabling or removing requires your cooldown delay.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 8) {
                TextField("List name", text: $customSubName)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 130)
                TextField("Public HTTPS list URL", text: $customSubURL)
                    .textFieldStyle(.roundedBorder)
                Picker("Format", selection: $customSubKind) {
                    ForEach(CustomBlocklistKind.allCases, id: \.self) { kind in
                        Text(kind.displayName).tag(kind)
                    }
                }
                .labelsHidden()
                .frame(width: 125)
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
                            .tint(.green)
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
            }
        }
    }

    @ViewBuilder
    private func communityFeedSection(
        title: String,
        feeds: [RemoteBlocklistFeed],
        rl: RemoteBlocklistsPolicy,
        friendlyNames: Bool = false
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            VStack(spacing: 0) {
                ForEach(feeds, id: \.self) { feed in
                    let isOn = rl.enabledCommunityFeeds.contains(feed)
                    let count = viewModel.remoteListsStatus.count(for: feed)
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(friendlyNames ? plainFeedName(feed) : feed.communityDisplayName)
                                    .font(.subheadline.weight(.medium))
                                if count > 0 {
                                    Text("\(count.formatted()) domains cached")
                                        .font(.caption2)
                                        .foregroundStyle(.green)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(Color.green.opacity(0.12), in: Capsule())
                                } else if isOn && !feed.builtInBaselineDomains.isEmpty {
                                    Text("Built-in baseline (\(feed.builtInBaselineDomains.count))")
                                        .font(.caption2)
                                        .foregroundStyle(.orange)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(Color.orange.opacity(0.12), in: Capsule())
                                }
                            }
                            Text(friendlyNames ? plainFeedSummary(feed) : feed.communitySummary)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle(
                            isOn: Binding(
                                get: { isOn },
                                set: { enabled in
                                    Task { await viewModel.submit(.setCommunityBlocklistFeed(feed, enabled: enabled)) }
                                }
                            )
                        ) {
                            EmptyView()
                        }
                        .toggleStyle(.switch)
                        .tint(.green)
                        .labelsHidden()
                    }
                    .padding(12)
                    if feed != feeds.last {
                        Divider()
                    }
                }
            }
            .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.secondary.opacity(0.16), lineWidth: 1))
        }
    }
}

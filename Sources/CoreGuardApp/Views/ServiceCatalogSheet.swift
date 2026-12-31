import CorePolicy
import SwiftUI

/// Modal browser for CoreVeto's built-in clean-room Apache-2.0 per-service catalog
/// and opt-in runtime-fetched community DNS blocklists (HaGeZi & OISD).
struct ServiceCatalogSheet: View {
    @Bindable var viewModel: CoreGuardViewModel
    @Environment(\.dismiss) private var dismiss

    enum SidebarSelection: Hashable, Identifiable {
        case all
        case category(ServiceCategory)
        case communityDNS

        var id: String {
            switch self {
            case .all: return "all"
            case let .category(cat): return "cat:\(cat.rawValue)"
            case .communityDNS: return "community-dns"
            }
        }
    }

    @State private var selection: SidebarSelection = .all
    @State private var searchText: String = ""

    init(viewModel: CoreGuardViewModel, initialSelection: SidebarSelection = .all) {
        self.viewModel = viewModel
        _selection = State(initialValue: initialSelection)
    }

    var body: some View {
        VStack(spacing: 0) {
            // Top bar
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Services, Categories & Community Lists")
                        .font(.title3.weight(.semibold))
                    Text("Toggle individual platforms or whole categories with optional App + Web scoping.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Done") {
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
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
                .labelsHidden()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 9)
            .background(Color.secondary.opacity(0.04))
        }
        .frame(minWidth: 760, minHeight: 540)
    }

    private var sidebar: some View {
        let wf = viewModel.configuration.webFilter
        let rl = viewModel.configuration.remoteLists
        let totalActive = ServiceCatalog.allServices.filter { wf.effectiveServiceScope(for: $0) != nil }.count

        return ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                sidebarRow(
                    title: "All Services",
                    systemImage: "square.grid.2x2",
                    badge: totalActive > 0 ? "\(totalActive)" : nil,
                    badgeAccent: totalActive > 0,
                    isSelected: selection == .all
                ) {
                    selection = .all
                }

                Text("CATEGORIES")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, 10)
                    .padding(.top, 10)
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
                        selection = .category(category)
                    }
                }

                Text("RUNTIME DNS LISTS")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, 10)
                    .padding(.top, 12)
                    .padding(.bottom, 2)

                sidebarRow(
                    title: "Community DNS Lists",
                    systemImage: "network.badge.shield.half.filled",
                    badge: rl.enabledCommunityFeeds.isEmpty ? nil : "\(rl.enabledCommunityFeeds.count)",
                    badgeAccent: !rl.enabledCommunityFeeds.isEmpty,
                    isSelected: selection == .communityDNS
                ) {
                    selection = .communityDNS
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
        switch selection {
        case .communityDNS:
            communityDNSListsPane
        case .all:
            servicesPane(category: nil)
        case let .category(cat):
            servicesPane(category: cat)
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

    private func serviceRow(_ item: ServiceCatalogItem) -> some View {
        let currentScope = viewModel.configuration.webFilter.effectiveServiceScope(for: item)
        let isBlocked = currentScope != nil

        return HStack(spacing: 12) {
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
                }
                Text(item.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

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
            .labelsHidden()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }

    private var communityDNSListsPane: some View {
        let rl = viewModel.configuration.remoteLists
        let dnsEnabled = viewModel.configuration.dns.enforcementEnabled

        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top, spacing: 10) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Compiled Switches & Community DNS Lists")
                            .font(.headline)
                        Text("Synced at runtime from first-party compiled feeds with mirror fallback and enforced strictly inside CoreVeto's Local DNS Proxy—never bloating /etc/hosts or browser policy limits.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(viewModel.remoteListsStatus.isSyncing ? "Syncing…" : "Sync Now") {
                        Task { await viewModel.syncRemoteBlocklistsNow() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(viewModel.remoteListsStatus.isSyncing || !rl.hasActiveRestrictions || !viewModel.isConnectedToDaemon)
                }

                if !dnsEnabled {
                    HStack(spacing: 8) {
                        Image(systemName: "info.circle.fill")
                            .foregroundStyle(.orange)
                        Text("Turn on a Filtering DNS Provider in DNS & Firewall so CoreVeto's Local DNS Proxy enforces these lists system-wide.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                }

                communityFeedSection(
                    title: "1-Click Compiled Switches",
                    feeds: RemoteBlocklistFeed.compiledSwitchFeeds,
                    rl: rl
                )

                communityFeedSection(
                    title: "Curated Open-Source Categories",
                    feeds: RemoteBlocklistFeed.communityCategoryFeeds,
                    rl: rl
                )

                Text("Note: Turning a list OFF respects your Cooldown Delay.")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
            .padding(16)
        }
    }

    @ViewBuilder
    private func communityFeedSection(
        title: String,
        feeds: [RemoteBlocklistFeed],
        rl: RemoteBlocklistsPolicy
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
                                Text(feed.communityDisplayName)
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
                            Text(feed.communitySummary)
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

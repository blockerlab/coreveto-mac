import AppKit
import CorePolicy
import SwiftUI

struct WebFilterView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var universalInput: String = ""
    @State private var newBlockUsesCascade: Bool = true
    @State private var newAllowExemptsKeywords: Bool = false
    @State private var expandedRuleCategory: RuleCategoryPill? = nil

    @State private var showImportSheet: Bool = false
    @State private var showServiceCatalogSheet: Bool = false
    @State private var serviceCatalogInitialSelection: ServiceCatalogSheet.SidebarSelection = .coreBlocklist
    @State private var showManageAppsSheet: Bool = false

    @State private var smartTopicMode: SmartTopicMode = .blockTopic
    @State private var smartTopicInput: String = ""
    @State private var showTopicsPopover: Bool = false
    @State private var nativeTier2Available: Bool = false

    @State private var showAdvancedKeywordScope: Bool = false
    @State private var remoteBundleLoadedOnce: Bool = false
    @State private var ruleTestResult: RuleEvaluationResult?
    @State private var checkMatches: [CheckMatch] = []
    @State private var checkIsSite: Bool = false

    private enum RuleCategoryPill: String, CaseIterable, Identifiable {
        case blocked = "Blocked"
        case cascade = "Cascade"
        case allowed = "Allowed"
        case elements = "Elements"
        case keywords = "Keywords"

        var id: String { rawValue }
    }

    private enum SmartTopicMode: String, CaseIterable, Identifiable {
        case blockTopic = "Block Topic"
        case safeContext = "Safe Context"
        var id: String { rawValue }
    }

    private enum UniversalInputKind {
        case empty
        case cosmetic
        case wildcardAll
        case subpath
        case concreteDomain
        case keyword
    }

    private struct CheckMatch: Identifiable {
        let id = UUID()
        let source: String
        let detail: String
        let ignoreWord: String?
    }

    private func consumeRequestedSubTab(scrollProxy: ScrollViewProxy) {
        guard let requested = viewModel.requestedWebFilterSubTab else { return }
        if requested == "keywords" {
            expandedRuleCategory = .keywords
        } else if requested == "smartshields" {
            withAnimation {
                scrollProxy.scrollTo("smart-shields-card", anchor: .top)
            }
        }
        viewModel.requestedWebFilterSubTab = nil
    }

    var body: some View {
        ScrollViewReader { scrollProxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("Web & Keywords")
                        .font(.title2.bold())

                    InlinePendingCooldownsCard(
                        title: "Pending Web & Keyword Changes",
                        changes: viewModel.pendingWebFilterChanges,
                        viewModel: viewModel
                    )

                    universalRulesCard
                    servicesSummaryCard
                    smartShieldsCard
                        .id("smart-shields-card")
                    keywordScopeCard
                }
                .padding(20)
            }
            .onAppear {
                consumeRequestedSubTab(scrollProxy: scrollProxy)
                if !remoteBundleLoadedOnce {
                    remoteBundleLoadedOnce = true
                    Task { await viewModel.fetchRemoteBlocklistBundleIfNeeded() }
                }
            }
            .onChange(of: viewModel.requestedWebFilterSubTab) { _, _ in
                consumeRequestedSubTab(scrollProxy: scrollProxy)
            }
        }
        .sheet(isPresented: $showImportSheet) {
            ImportListsSheet(viewModel: viewModel)
        }
        .sheet(isPresented: $showServiceCatalogSheet) {
            ServiceCatalogSheet(viewModel: viewModel, initialSelection: serviceCatalogInitialSelection)
        }
        .sheet(isPresented: $showManageAppsSheet) {
            ManageKeywordAppsSheet(viewModel: viewModel)
        }
        .task {
            nativeTier2Available = await NativeBrainTier2.shared.isAvailable()
        }
    }

    // MARK: - 1. Universal Rules & Lookup (Pinned Top)

    private var universalRulesCard: some View {
        let wf = viewModel.configuration.webFilter
        let bh = viewModel.configuration.browserHardening
        let trimmed = universalInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let queryLower = trimmed.lowercased()
        let kind = classifyUniversalInput(trimmed)
        let cosmeticPreview = kind == .cosmetic ? BrowserMediaRule.parseCosmeticFilters(trimmed) : []

        let directBlocked = wf.blockedDomains.subtracting(wf.cascadeBlockedSites).sorted()
        let cascadeBlocked = wf.cascadeBlockedSites.sorted()
        let allowedList = wf.allowedWebPatterns.sorted()
        let mediaList = bh.mediaRules.sorted { $0.hostPattern < $1.hostPattern }
        let keywordList = wf.blockedKeywords.sorted()
        let ignoredList = wf.ignoredKeywords.sorted()

        let isSearching = !queryLower.isEmpty

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    PolicySectionHeader(
                        "Rules & Lookup",
                        systemImage: "magnifyingglass",
                        help: PolicyHelpContent(
                            title: "Universal Rules & Lookup",
                            summary: "Check whether any website or word is blocked, or add domains, subpaths, keywords, and `host##.selector` rules from one bar.",
                            howToUse: "Type a site to inspect it. Click Unblock Site to allow access while keeping keyword, Smart Shield, and visual filters active. Full Allow (Skip Keywords) is opt-in.",
                            cooldownNote: "Adding blocks is instant. Allowing sites or removing blocks respects your cooldown delay."
                        )
                    )
                    Spacer()
                    Button {
                        showImportSheet = true
                    } label: {
                        Label("Import Lists…", systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                HStack(spacing: 8) {
                    TextField("Search or add site, subpath, keyword, or host##.selector…", text: $universalInput)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { performUniversalPrimaryAction(kind: kind) }
                        .onChange(of: universalInput) { _, newValue in
                            let q = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
                            if q.isEmpty {
                                ruleTestResult = nil
                                checkMatches = []
                                checkIsSite = false
                            } else {
                                runCheckNow(q)
                            }
                        }

                    if !trimmed.isEmpty {
                        Button {
                            universalInput = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.borderless)
                    }

                    primaryUniversalActionButton(kind: kind, cosmeticPreviewCount: cosmeticPreview.count)
                }

                if kind == .concreteDomain || kind == .subpath {
                    HStack(spacing: 14) {
                        Toggle("Cascade block (closes embedding pages)", isOn: $newBlockUsesCascade)
                            .toggleStyle(.checkbox)
                            .font(.caption)
                        Toggle("Full Allow when allowing (skip keywords)", isOn: $newAllowExemptsKeywords)
                            .toggleStyle(.checkbox)
                            .font(.caption)
                        Spacer()
                    }
                } else if kind == .wildcardAll {
                    Label("Wildcard \"*\" is not allowed here. Enter a specific domain or subpath.", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                } else if kind == .cosmetic {
                    let hostCount = Set(cosmeticPreview.map(\.hostPattern)).count
                    let selectorCount = cosmeticPreview.reduce(0) { $0 + $1.cssSelectors.count }
                    Text(selectorCount > 0
                         ? "Ready to hide \(selectorCount) selector(s) on \(hostCount) host(s)."
                         : "Use format host##.selector (wildcard ## or *## rejected).")
                        .font(.caption)
                        .foregroundStyle(selectorCount > 0 ? Color.secondary : Color.orange)
                }

                // Live Lookup Verdict Banner
                if isSearching, (kind == .concreteDomain || kind == .subpath), let result = ruleTestResult {
                    lookupVerdictBanner(query: trimmed, result: result, wf: wf)
                }

                // Live Service / Feed Matches
                if isSearching, !checkMatches.isEmpty {
                    VStack(spacing: 4) {
                        ForEach(checkMatches) { match in
                            HStack(spacing: 8) {
                                Image(systemName: match.ignoreWord != nil ? "text.magnifyingglass" : "shield.fill")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(match.source).font(.caption.weight(.medium))
                                    Text(match.detail).font(.caption2).foregroundStyle(.secondary)
                                }
                                Spacer()
                                if let ignoreWord = match.ignoreWord {
                                    Button("Ignore") {
                                        Task { await viewModel.submit(.addIgnoredKeywords([ignoreWord])) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }

                // Compact Count Pills (collapsed by default when input is empty!)
                HStack(spacing: 6) {
                    ruleCountPill(.blocked, count: directBlocked.count, tint: .red)
                    ruleCountPill(.cascade, count: cascadeBlocked.count, tint: .purple)
                    ruleCountPill(.allowed, count: allowedList.count, tint: .green)
                    ruleCountPill(.elements, count: mediaList.count, tint: .blue)
                    ruleCountPill(.keywords, count: keywordList.count + ignoredList.count, tint: .orange)
                    Spacer()
                    if !isSearching && expandedRuleCategory != nil {
                        Button("Hide") {
                            expandedRuleCategory = nil
                        }
                        .buttonStyle(.borderless)
                        .font(.caption2)
                    }
                }
                .padding(.top, 2)

                // Rule Rows: shown ONLY when searching OR when a count pill is explicitly clicked
                if isSearching {
                    let fBlocked = directBlocked.filter { $0.lowercased().contains(queryLower) }
                    let fCascade = cascadeBlocked.filter { $0.lowercased().contains(queryLower) }
                    let fAllowed = allowedList.filter { $0.lowercased().contains(queryLower) }
                    let fMedia = mediaList.filter {
                        $0.hostPattern.lowercased().contains(queryLower)
                            || $0.cssSelectors.contains(where: { $0.lowercased().contains(queryLower) })
                    }
                    let fKeywords = keywordList.filter { $0.lowercased().contains(queryLower) }
                    let fIgnored = ignoredList.filter { $0.lowercased().contains(queryLower) }

                    if !fBlocked.isEmpty || !fCascade.isEmpty || !fAllowed.isEmpty || !fMedia.isEmpty || !fKeywords.isEmpty || !fIgnored.isEmpty {
                        Divider()
                        VStack(spacing: 4) {
                            domainRows(fBlocked, isCascade: false)
                            domainRows(fCascade, isCascade: true)
                            allowedRows(fAllowed, wf: wf)
                            mediaRows(fMedia)
                            keywordRows(fKeywords, ignored: fIgnored)
                        }
                    }
                } else if let selected = expandedRuleCategory {
                    Divider()
                    VStack(spacing: 4) {
                        switch selected {
                        case .blocked:
                            if directBlocked.isEmpty { emptyCategoryLabel("No direct-only blocked domains.") }
                            else { domainRows(directBlocked, isCascade: false) }
                        case .cascade:
                            if cascadeBlocked.isEmpty { emptyCategoryLabel("No cascade-blocked sites.") }
                            else { domainRows(cascadeBlocked, isCascade: true) }
                        case .allowed:
                            if allowedList.isEmpty { emptyCategoryLabel("No unblocked or allowed sites.") }
                            else { allowedRows(allowedList, wf: wf) }
                        case .elements:
                            if mediaList.isEmpty { emptyCategoryLabel("No saved element or media rules.") }
                            else { mediaRows(mediaList) }
                        case .keywords:
                            if keywordList.isEmpty && ignoredList.isEmpty { emptyCategoryLabel("No custom blocked or ignored keywords.") }
                            else { keywordRows(keywordList, ignored: ignoredList) }
                        }
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func primaryUniversalActionButton(kind: UniversalInputKind, cosmeticPreviewCount: Int) -> some View {
        switch kind {
        case .empty, .wildcardAll:
            Button("Add") {}
                .buttonStyle(.borderedProminent)
                .disabled(true)
        case .cosmetic:
            Button("Hide Elements") { addUniversalCosmeticRule() }
                .buttonStyle(.borderedProminent)
                .disabled(cosmeticPreviewCount == 0)
        case .keyword:
            Button("Block Word") { performUniversalPrimaryAction(kind: kind) }
                .buttonStyle(.borderedProminent)
        case .concreteDomain, .subpath:
            HStack(spacing: 6) {
                Button("Block") { addUniversalSiteBlock(kind: kind) }
                    .buttonStyle(.borderedProminent)
                Button(newAllowExemptsKeywords ? "Full Allow" : "Unblock") {
                    addUniversalSiteAllow(exemptKeywords: newAllowExemptsKeywords)
                }
                .buttonStyle(.bordered)
            }
        }
    }

    @ViewBuilder
    private func lookupVerdictBanner(query: String, result: RuleEvaluationResult, wf: WebFilterPolicy) -> some View {
        let normHost = WebFilterPolicy.extractHost(from: KeywordMatcher.normalizeWebPattern(query)) ?? query.lowercased()
        let isUserDirectBlocked = wf.blockedDomains.contains(normHost)
        let isUserCascadeBlocked = wf.cascadeBlockedSites.contains(normHost)
        let isUserOnlyBlock = result.isBlocked && (isUserDirectBlocked || isUserCascadeBlocked)
            && !result.summary.localizedCaseInsensitiveContains("feed")
            && !result.summary.localizedCaseInsensitiveContains("list")
            && !result.summary.localizedCaseInsensitiveContains("service")

        HStack(spacing: 8) {
            Image(systemName: result.isBlocked ? "hand.raised.fill" : "checkmark.circle.fill")
                .foregroundStyle(result.isBlocked ? .red : .green)
            VStack(alignment: .leading, spacing: 1) {
                Text(result.isBlocked ? "BLOCKED" : "ALLOWED")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(result.isBlocked ? .red : .green)
                Text(result.summary)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer()
            if result.isBlocked {
                if isUserOnlyBlock {
                    Button("Remove Block") {
                        universalInput = ""
                        Task {
                            if isUserCascadeBlocked {
                                await viewModel.submit(.removeCascadeBlockedSites([normHost]))
                            }
                            if isUserDirectBlocked {
                                await viewModel.submit(.removeBlockedDomains([normHost]))
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.small)
                } else {
                    Button("Unblock Site") {
                        addUniversalSiteAllow(exemptKeywords: false)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                    .controlSize(.small)
                    .help("Overrides /etc/hosts, DNS, URLBlocklist, and extension blocking while keeping keyword, Smart Shield, and visual filters active.")

                    Button("Full Allow") {
                        addUniversalSiteAllow(exemptKeywords: true)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help("Skip keyword, Smart Shield, and visual scanning on this site (opt-in).")
                }
            }
        }
        .padding(10)
        .background(
            (result.isBlocked ? Color.red : Color.green).opacity(0.08),
            in: RoundedRectangle(cornerRadius: 8)
        )
    }

    private func ruleCountPill(_ category: RuleCategoryPill, count: Int, tint: Color) -> some View {
        let isSelected = expandedRuleCategory == category && universalInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return Button {
            if expandedRuleCategory == category {
                expandedRuleCategory = nil
            } else {
                expandedRuleCategory = category
            }
        } label: {
            HStack(spacing: 4) {
                Text(category.rawValue)
                Text("\(count)")
                    .fontWeight(.semibold)
            }
            .font(.caption2)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(
                isSelected ? tint.opacity(0.20) : Color.secondary.opacity(0.09),
                in: Capsule()
            )
            .foregroundStyle(isSelected ? tint : .primary)
        }
        .buttonStyle(.plain)
    }

    private func emptyCategoryLabel(_ text: String) -> some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.tertiary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 4)
    }

    @ViewBuilder
    private func domainRows(_ domains: [String], isCascade: Bool) -> some View {
        ForEach(domains, id: \.self) { domain in
            HStack(spacing: 8) {
                Image(systemName: isCascade ? "rectangle.stack.badge.minus" : "nosign")
                    .font(.caption2)
                    .foregroundStyle(isCascade ? .purple : .red)
                Text(domain)
                    .font(.caption)
                    .lineLimit(1)
                Spacer()
                Button(isCascade ? "Cascade" : "Direct") {
                    Task {
                        if isCascade {
                            await viewModel.submit(.removeCascadeBlockedSites([domain]))
                            await viewModel.submit(.addBlockedDomains([domain]))
                        } else {
                            await viewModel.submit(.addCascadeBlockedSites([domain]))
                        }
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                Button("Remove") {
                    Task {
                        if isCascade {
                            await viewModel.submit(.removeCascadeBlockedSites([domain]))
                        }
                        await viewModel.submit(.removeBlockedDomains([domain]))
                    }
                }
                .buttonStyle(.borderless)
                .font(.caption2)
                .foregroundStyle(.red)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func allowedRows(_ patterns: [String], wf: WebFilterPolicy) -> some View {
        ForEach(patterns, id: \.self) { pattern in
            let keepsScanning = wf.isAllowedPatternKeywordScanned(pattern) || !wf.allowlistExemptsKeywords
            HStack(spacing: 8) {
                Image(systemName: "checkmark.shield")
                    .font(.caption2)
                    .foregroundStyle(.green)
                Text(pattern)
                    .font(.caption)
                    .lineLimit(1)
                Spacer()
                Button(keepsScanning ? "Keywords On" : "Full Allow") {
                    Task {
                        await viewModel.submit(.setAllowedPatternKeywordScan(pattern: pattern, scanKeywords: !keepsScanning))
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .help(keepsScanning ? "Click to switch to Full Allow (skip keywords; cooldown-locked)." : "Click to keep keyword, Smart Shield & visual scanning active.")
                Button("Remove") {
                    Task { await viewModel.submit(.removeAllowedWebPatterns([pattern])) }
                }
                .buttonStyle(.borderless)
                .font(.caption2)
                .foregroundStyle(.red)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func mediaRows(_ rules: [BrowserMediaRule]) -> some View {
        ForEach(rules) { rule in
            HStack(spacing: 8) {
                Image(systemName: "eye.slash")
                    .font(.caption2)
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 1) {
                    Text("\(rule.hostPattern) · \(rule.action.displayName)")
                        .font(.caption.weight(.medium))
                    if !rule.cssSelectors.isEmpty {
                        Text(rule.cssSelectors.joined(separator: ", "))
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer()
                Button("Remove") {
                    Task { await viewModel.submit(.removeBrowserMediaRule(id: rule.id)) }
                }
                .buttonStyle(.borderless)
                .font(.caption2)
                .foregroundStyle(.red)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func keywordRows(_ keywords: [String], ignored: [String]) -> some View {
        ForEach(keywords, id: \.self) { kw in
            HStack(spacing: 8) {
                Image(systemName: "text.badge.xmark")
                    .font(.caption2)
                    .foregroundStyle(.orange)
                Text(kw).font(.caption)
                Spacer()
                Button("Remove") {
                    Task { await viewModel.submit(.removeBlockedKeywords([kw])) }
                }
                .buttonStyle(.borderless)
                .font(.caption2)
                .foregroundStyle(.red)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
        }
        ForEach(ignored, id: \.self) { kw in
            HStack(spacing: 8) {
                Image(systemName: "text.badge.checkmark")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text(kw).font(.caption).foregroundStyle(.secondary)
                Text("Ignored").font(.caption2).foregroundStyle(.tertiary)
                Spacer()
                Button("Remove") {
                    Task { await viewModel.submit(.removeIgnoredKeywords([kw])) }
                }
                .buttonStyle(.borderless)
                .font(.caption2)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
        }
    }

    // MARK: - 2. Browse & Block Services (Summary Only)

    private var servicesSummaryCard: some View {
        let wf = viewModel.configuration.webFilter
        let rl = viewModel.configuration.remoteLists
        let bh = viewModel.configuration.browserHardening
        let activeServicesCount = ServiceCatalog.allServices.reduce(0) { $0 + (wf.effectiveServiceScope(for: $1) != nil ? 1 : 0) }
        let activePresetsCount = bh.distractionRemovalPresets.count
        let activeDomainCount = viewModel.remoteListsStatus.activeDomainCount
        let customSubCount = rl.customSubscriptions.count

        return GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Image(systemName: "square.grid.2x2.fill")
                                .foregroundStyle(.secondary)
                            Text("Browse & Block Services")
                                .font(.subheadline.weight(.semibold))
                        }
                        Text(summaryLine(
                            activeDomains: rl.enabled ? activeDomainCount : 0,
                            activeServices: activeServicesCount,
                            activePresets: activePresetsCount,
                            customSubs: customSubCount
                        ))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        Task { await viewModel.toggleRecommendedProtection() }
                    } label: {
                        Label(
                            viewModel.isRecommendedBlocklistActive ? "Recommended Active" : "Recommended",
                            systemImage: viewModel.isRecommendedBlocklistActive ? "checkmark.shield.fill" : "shield.lefthalf.filled"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(viewModel.isRecommendedBlocklistActive ? .green : .accentColor)
                    .controlSize(.small)
                    .help(viewModel.isRecommendedBlocklistActive
                          ? "Active: recommended services, CoreVeto lists & /etc/hosts. Click to queue disable (respects cooldown)."
                          : "Enable recommended services, CoreVeto lists & /etc/hosts in one click.")

                    Button("Browse & Block Services…") {
                        serviceCatalogInitialSelection = .coreBlocklist
                        showServiceCatalogSheet = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                if !viewModel.accessibilityGranted
                    && (!wf.blockedKeywords.isEmpty || rl.hasActiveRestrictions || wf.contextBrainEnabled)
                {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                            .font(.caption)
                        Text("Accessibility permission is required to scan in-app web views and foreground windows.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Open Settings") {
                            viewModel.openAccessibilitySettings()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(.vertical, 4)
        }
    }

    private func summaryLine(activeDomains: Int, activeServices: Int, activePresets: Int, customSubs: Int) -> String {
        var parts: [String] = []
        if activeDomains > 0 { parts.append("\(activeDomains.formatted()) feed domains") }
        parts.append("\(activeServices) services blocked")
        if activePresets > 0 { parts.append("\(activePresets) distraction presets") }
        if customSubs > 0 { parts.append("\(customSubs) custom lists") }
        return parts.joined(separator: " · ")
    }

    // MARK: - 3. Smart Shield & Browser Extension Image/Video Blur

    private var smartShieldsCard: some View {
        let wf = viewModel.configuration.webFilter
        let bh = viewModel.configuration.browserHardening
        let topicCount = wf.brainStrictTopics.count + wf.brainAllowedContextNotes.count

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    PolicySectionHeader(
                        "Smart Shield (Text Context)",
                        systemImage: "brain",
                        help: PolicyHelpContent(
                            title: "Smart Shield (On-Device Text Context)",
                            summary: "Reads page text locally (<2ms Tier 1 classifier + optional on-device LLM) and judges context so one ambiguous word doesn't block a benign article. Nothing leaves your Mac.",
                            howToUse: "Use Block Topic for extra subjects to block immediately. Use Safe Context for legitimate research/work contexts (cooldown-locked; cannot override hard-blocked keywords, searches, or NSFW).",
                            cooldownNote: "Disabling Smart Shield, removing blocked topics, or adding safe contexts respects your cooldown delay."
                        )
                    )
                    Text(nativeTier2Available ? "Deep Check Ready" : "On-Device Active")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(wf.contextBrainEnabled ? .green : .secondary)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background((wf.contextBrainEnabled ? Color.green : Color.secondary).opacity(0.12), in: Capsule())
                    Spacer()
                    Toggle(
                        isOn: Binding(
                            get: { wf.contextBrainEnabled },
                            set: { enabled in Task { await viewModel.submit(.setContextBrainEnabled(enabled)) } }
                        )
                    ) { EmptyView() }
                    .toggleStyle(.switch)
                    .tint(.green)
                    .labelsHidden()
                }

                if wf.contextBrainEnabled {
                    HStack(spacing: 8) {
                        Picker("Topic Mode", selection: $smartTopicMode) {
                            ForEach(SmartTopicMode.allCases) { mode in
                                Text(mode.rawValue).tag(mode)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                        .frame(width: 130)

                        TextField(
                            smartTopicMode == .blockTopic ? "Add topic to block (e.g. gambling, ecchi)…" : "Add safe context (e.g. medical oncology papers)…",
                            text: $smartTopicInput
                        )
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { addSmartTopic() }

                        Button("Add") { addSmartTopic() }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(smartTopicInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                        Button("Topics (\(topicCount))") {
                            showTopicsPopover.toggle()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .popover(isPresented: $showTopicsPopover, arrowEdge: .bottom) {
                            smartTopicsPopover(wf: wf)
                        }
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    Toggle(
                        "Browser Extension Image & Video Blur (On-Device)",
                        isOn: Binding(
                            get: { bh.extensionVisualShieldEnabled },
                            set: { value in Task { await viewModel.submit(.setExtensionVisualShieldEnabled(value)) } }
                        )
                    )
                    .toggleStyle(.switch)
                    .tint(.green)
                    .font(.subheadline.weight(.semibold))
                    Text("Runs inside the CoreVeto browser extension on macOS, Windows, and Android Edge to detect and blur explicit images & videos locally.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if bh.extensionVisualShieldEnabled {
                        HStack(spacing: 12) {
                            Picker("Blur Mode", selection: Binding(
                                get: { bh.extensionVisualShieldMode },
                                set: { value in Task { await viewModel.submit(.setExtensionVisualShieldMode(value)) } }
                            )) {
                                Text("Fast Blur (no pre-blur)").tag("blur")
                                Text("Strict Pre-Blur").tag("strict")
                            }
                            .pickerStyle(.menu)

                            Picker("Sensitivity", selection: Binding(
                                get: { bh.extensionVisualShieldSensitivity },
                                set: { value in Task { await viewModel.submit(.setExtensionVisualShieldSensitivity(value)) } }
                            )) {
                                Text("Standard (Explicit)").tag("standard")
                                Text("Strict (Suggestive)").tag("strict")
                            }
                            .pickerStyle(.menu)
                        }
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func smartTopicsPopover(wf: WebFilterPolicy) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Smart Shield Topics")
                .font(.subheadline.weight(.semibold))

            if wf.brainStrictTopics.isEmpty && wf.brainAllowedContextNotes.isEmpty {
                Text("No custom blocked topics or safe contexts added yet.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                if !wf.brainStrictTopics.isEmpty {
                    Text("Blocked Topics (cooldown to remove)")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.red)
                    ForEach(wf.brainStrictTopics.sorted(), id: \.self) { topic in
                        HStack {
                            Text(topic).font(.caption)
                            Spacer()
                            Button {
                                Task { await viewModel.submit(.removeBrainStrictTopics([topic])) }
                            } label: {
                                Image(systemName: "xmark.circle.fill").font(.caption).foregroundStyle(.secondary)
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }

                if !wf.brainAllowedContextNotes.isEmpty {
                    Divider()
                    Text("Safe Contexts (cooldown to add)")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    ForEach(wf.brainAllowedContextNotes.sorted(), id: \.self) { note in
                        HStack {
                            Text(note).font(.caption)
                            Spacer()
                            Button {
                                Task { await viewModel.submit(.removeBrainAllowedContextNotes([note])) }
                            } label: {
                                Image(systemName: "xmark.circle.fill").font(.caption).foregroundStyle(.secondary)
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
            }
        }
        .padding(14)
        .frame(width: 300)
    }

    // MARK: - 4. Keyword Scanning Scope & Apps

    private var keywordScopeCard: some View {
        let wf = viewModel.configuration.webFilter
        let customExemptCount = wf.trustedScannerAppBundleIdentifiers.count + wf.trustedScannerBinaryRules.count
        let appleExemptCount = wf.autoTrustSafeAppleApps
            ? max(0, WebFilterPolicy.autoTrustedSafeAppleAppCatalog.count - wf.excludedAutoTrustedAppleBundleIDs.count)
            : 0

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Keyword Scanning Scope")
                            .font(.subheadline.weight(.semibold))
                        Text(wf.keywordScope == .browsersAndWebApps
                             ? "Scans browsers, embedded web-engine / WKWebView apps (e.g. Antigravity, VS Code, Slack, Discord), and social/chat apps."
                             : "Scans all foreground app windows except explicitly exempted apps and checked Verified Apple Apps.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Picker(
                        "Scope",
                        selection: Binding(
                            get: { wf.keywordScope },
                            set: { scope in Task { await viewModel.submit(.setKeywordScope(scope)) } }
                        )
                    ) {
                        ForEach(KeywordBlockingScope.allCases, id: \.self) { scope in
                            Text(scope.shortDisplayName).tag(scope)
                        }
                    }
                    .pickerStyle(.menu)
                    .labelsHidden()
                    .frame(width: 240)
                }

                Divider()

                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(wf.keywordScope == .browsersAndWebApps
                             ? "Auto-scanning web & social apps · \(wf.extraScannedAppIdentifiers.count) extra · \(customExemptCount) exempt"
                             : "Scanning all apps · \(appleExemptCount) Apple + \(customExemptCount) custom exempt")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Manage Scanned & Exempt Apps…") {
                        showManageAppsSheet = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                DisclosureGroup("Advanced Action & Allowlist Behavior", isExpanded: $showAdvancedKeywordScope) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("When a keyword matches inside an app")
                                .font(.caption)
                            Spacer()
                            Picker(
                                "Action",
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
                            "Allow 'Full Allow' sites to skip keyword scanning",
                            isOn: Binding(
                                get: { wf.allowlistExemptsKeywords },
                                set: { exempts in Task { await viewModel.submit(.setAllowlistExemptsKeywords(exempts)) } }
                            )
                        )
                        .font(.caption)
                    }
                    .padding(.top, 6)
                }
                .font(.caption.weight(.semibold))
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: - Helpers

    private func classifyUniversalInput(_ raw: String) -> UniversalInputKind {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return .empty }
        if trimmed.contains("##") { return .cosmetic }
        if trimmed == "*" { return .wildcardAll }
        if trimmed.contains(" ") { return .keyword }
        if trimmed.contains("/") && trimmed.contains(".") { return .subpath }
        if trimmed.contains(".") && !trimmed.hasPrefix(".") && !trimmed.hasSuffix(".") { return .concreteDomain }
        return .keyword
    }

    private func performUniversalPrimaryAction(kind: UniversalInputKind) {
        switch kind {
        case .empty, .wildcardAll:
            return
        case .cosmetic:
            addUniversalCosmeticRule()
        case .keyword:
            let words = parseTokens(universalInput).map { $0.lowercased() }.filter { $0.count >= 3 }
            guard !words.isEmpty else { return }
            universalInput = ""
            Task { await viewModel.submit(.addBlockedKeywords(words)) }
        case .concreteDomain, .subpath:
            addUniversalSiteBlock(kind: kind)
        }
    }

    private func addUniversalSiteBlock(kind: UniversalInputKind) {
        let tokens = parseTokens(universalInput)
        guard !tokens.isEmpty else { return }
        universalInput = ""
        Task {
            if kind == .concreteDomain && newBlockUsesCascade {
                await viewModel.submit(.addCascadeBlockedSites(tokens))
            } else {
                await viewModel.submit(.addBlockedDomains(tokens))
            }
        }
    }

    private func addUniversalSiteAllow(exemptKeywords: Bool) {
        let patterns = parseTokens(universalInput)
        guard !patterns.isEmpty else { return }
        universalInput = ""
        Task {
            if !exemptKeywords {
                // Pre-register scanKeywords: true immediately so keywords/Smart Shield/visual blur stay active
                // even while the allow pattern waits in cooldown.
                for p in patterns {
                    await viewModel.submit(.setAllowedPatternKeywordScan(pattern: p, scanKeywords: true))
                }
            }
            await viewModel.submit(.addAllowedWebPatterns(patterns))
            if exemptKeywords {
                for p in patterns {
                    await viewModel.submit(.setAllowedPatternKeywordScan(pattern: p, scanKeywords: false))
                }
            }
        }
    }

    private func addUniversalCosmeticRule() {
        let raw = universalInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let parsed = BrowserMediaRule.parseCosmeticFilters(raw).filter { rule in
            let h = rule.hostPattern.trimmingCharacters(in: .whitespacesAndNewlines)
            return !h.isEmpty && h != "*" && !rule.cssSelectors.isEmpty
        }
        guard !parsed.isEmpty else { return }
        universalInput = ""
        Task {
            for rule in parsed {
                await viewModel.submit(.upsertBrowserMediaRule(rule))
            }
        }
    }

    private func addSmartTopic() {
        let items = parseTokens(smartTopicInput)
        guard !items.isEmpty else { return }
        smartTopicInput = ""
        Task {
            if smartTopicMode == .blockTopic {
                await viewModel.submit(.addBrainStrictTopics(items))
            } else {
                await viewModel.submit(.addBrainAllowedContextNotes(items))
            }
        }
    }

    private func runCheckNow(_ query: String) {
        let looksLikeSite = query.contains(".") && !query.contains(" ")
        checkIsSite = looksLikeSite
        ruleTestResult = looksLikeSite
            ? RuleEvaluator.evaluateURL(
                query,
                configuration: viewModel.configuration,
                remoteBundle: viewModel.cachedRemoteBundle,
                at: viewModel.now
            )
            : nil
        checkMatches = ruleMatches(for: query.lowercased(), isSite: looksLikeSite)
    }

    private func ruleMatches(for q: String, isSite: Bool) -> [CheckMatch] {
        guard q.count >= 3 else { return [] }
        let cap = 8
        let wf = viewModel.configuration.webFilter
        let bh = viewModel.configuration.browserHardening
        let bundle = viewModel.cachedRemoteBundle
        var out: [CheckMatch] = []

        for item in ServiceCatalog.search(q, category: nil).prefix(4) where wf.effectiveServiceScope(for: item) != nil {
            out.append(CheckMatch(source: "Blocked service: \(item.name)", detail: "Manage in Browse & Block Services.", ignoreWord: nil))
        }
        for preset in DistractionRemovalPreset.allCases where bh.distractionRemovalPresets.contains(preset) {
            if preset.displayName.lowercased().contains(q) || (isSite && preset.urlBlockPatterns.contains { q.contains($0) }) {
                out.append(CheckMatch(source: "Hiding: \(preset.displayName)", detail: "Manage in Browse & Block Services.", ignoreWord: nil))
            }
        }
        if !isSite {
            var remoteShown = 0
            for word in bundle.keywords where word.lowercased().contains(q) && remoteShown < 6 && out.count < cap {
                remoteShown += 1
                out.append(CheckMatch(
                    source: "CoreVeto List keyword",
                    detail: word,
                    ignoreWord: wf.ignoredKeywords.contains(word) ? nil : word
                ))
            }
        }
        return Array(out.prefix(cap))
    }

    private func parseTokens(_ raw: String) -> [String] {
        raw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }
}

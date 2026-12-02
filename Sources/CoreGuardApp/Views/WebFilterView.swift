import AppKit
import CorePolicy
import SwiftUI

struct WebFilterView: View {
    @Bindable var viewModel: CoreGuardViewModel
    @State private var remoteBaseURLInput: String = RemoteBlocklistFeed.defaultBaseURL
    @State private var newDomainsInput: String = ""
    @State private var newAllowedPatternsInput: String = ""
    @State private var newKeywordsInput: String = ""
    @State private var newIgnoredKeywordsInput: String = ""
    @State private var newTrustedAppInput: String = ""
    @State private var installedAppsForScanner: [InstalledApplicationInfo] = []
    @State private var appPickerSearchText: String = ""
    @State private var trustedAppRejectionNotice: String?
    @State private var ruleTestQuery: String = ""
    @State private var ruleTestResult: RuleEvaluationResult?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Web, Category Packs & Keyword Filter")
                    .font(.title2.bold())

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Global Web Protections",
                            systemImage: "globe",
                            help: PolicyHelpContent(
                                title: "Global Web Protections",
                                summary: "Enforces safe search results and system-wide domain blocking across browsers and apps.",
                                howToUse: "Turn both ON for full coverage. System-wide domain blocking works even outside browsers.",
                                cooldownNote: "Hosts protection is a Critical Shield."
                            )
                        )
                        PolicyToggleRow(
                            title: "Enforce SafeSearch across supported search engines",
                            isOn: Binding(
                                get: { viewModel.configuration.webFilter.safeSearchEnforced },
                                set: { value in Task { await viewModel.submit(.setSafeSearchEnforced(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Enforce SafeSearch",
                                summary: "Applies managed SafeSearch across Google, Bing, and supported search engines in Chrome, Edge, Brave, and Firefox.",
                                howToUse: "Keep ON to filter explicit search results. Configure YouTube Restricted Mode separately in Browser Hardening.",
                                cooldownNote: "Standard Shield — turning OFF waits out Standard Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Also Block Domains in Non-Browser Apps & Safari (System Hosts File)",
                            isOn: Binding(
                                get: { viewModel.configuration.webFilter.hostsProtectionEnabled },
                                set: { value in Task { await viewModel.submit(.setHostsProtectionEnabled(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Non-Browser Apps & Safari Domain Blocking",
                                summary: "Enforces your blocked domains and category packs through macOS's system hosts resolver so Safari and non-browser apps (like Curl, Mail, or desktop clients) respect them too.",
                                howToUse: "Keep ON so domain blocks apply across Safari and background apps, not just Chrome/Edge/Brave/Firefox.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Shared Live Filter Feeds (Auto-Sync)",
                            systemImage: "arrow.triangle.2.circlepath.circle.fill",
                            help: PolicyHelpContent(
                                title: "Shared Filter Feeds",
                                summary: "Syncs updated domain, keyword, URL pattern, search engine, and browser filter lists from a shared feed repository so all protections stay up to date automatically.",
                                howToUse: "Enable the master toggle to sync feeds into the protected CoreGuard Background Service cache. Keep System-Wide Domain Blocking ON so all synced domains apply system-wide alongside prioritized browser rules.",
                                cooldownNote: "Enabling feeds or clicking Sync Now is immediate; disabling active feeds or loosening refresh intervals waits out Critical Minimum Delay."
                            )
                        )

                        PolicyToggleRow(
                            title: "Enable Live Feed Sync (Critical Shield)",
                            isOn: Binding(
                                get: { viewModel.configuration.remoteLists.enabled },
                                set: { enabled in Task { await viewModel.submit(.setRemoteListsEnabled(enabled)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Enable Remote Filter Feeds",
                                summary: "Downloads and enforces curated adult, proxy, AI safety, anonymous viewer, search engine, and unmanaged browser filter feeds inside the CoreGuard Background Service.",
                                howToUse: "Toggle ON and click Sync Now (or let auto-sync refresh automatically).",
                                cooldownNote: "Critical Shield — disabling waits out Critical Minimum Delay."
                            )
                        )

                        HStack(spacing: 8) {
                            TextField("Base raw feed URL", text: $remoteBaseURLInput)
                                .textFieldStyle(.roundedBorder)
                                .font(.caption.monospaced())
                            Button("Update URL") {
                                Task { await viewModel.submit(.setRemoteListsBaseURL(remoteBaseURLInput)) }
                            }
                            .buttonStyle(.bordered)
                            .disabled(remoteBaseURLInput.trimmingCharacters(in: .whitespacesAndNewlines) == viewModel.configuration.remoteLists.baseURL)
                            Button(viewModel.remoteListsStatus.isSyncing ? "Syncing..." : "Sync Now") {
                                Task { await viewModel.syncRemoteBlocklistsNow() }
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(!viewModel.configuration.remoteLists.enabled || viewModel.remoteListsStatus.isSyncing || !viewModel.isConnectedToDaemon)
                        }

                        HStack(spacing: 12) {
                            Toggle(
                                "Auto-refresh every",
                                isOn: Binding(
                                    get: { viewModel.configuration.remoteLists.autoSyncEnabled },
                                    set: { autoSync in
                                        Task {
                                            await viewModel.submit(.setRemoteAutoSync(enabled: autoSync, intervalHours: viewModel.configuration.remoteLists.autoSyncIntervalHours))
                                        }
                                    }
                                )
                            )
                            Picker(
                                "Interval",
                                selection: Binding(
                                    get: { viewModel.configuration.remoteLists.autoSyncIntervalHours },
                                    set: { hours in
                                        Task {
                                            await viewModel.submit(.setRemoteAutoSync(enabled: viewModel.configuration.remoteLists.autoSyncEnabled, intervalHours: hours))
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
                            if let syncedAt = viewModel.remoteListsStatus.lastSucceededAt {
                                Text("Synced \(syncedAt.formatted(date: .abbreviated, time: .shortened)) (\(viewModel.remoteListsStatus.revisionID))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                Text("Not synced yet")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        if let syncError = viewModel.remoteListsStatus.lastError {
                            Text(syncError)
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }

                        if viewModel.configuration.remoteLists.enabled {
                            HStack(spacing: 12) {
                                Text("Active synced entries: \(viewModel.remoteListsStatus.activeDomainCount) domains")
                                Text("• \(viewModel.remoteListsStatus.activeKeywordCount) keywords")
                                Text("• \(viewModel.remoteListsStatus.activeURLSubstringCount) URL substrings")
                                Text("• \(viewModel.remoteListsStatus.activeUnmanagedBrowserCount) browser tokens")
                            }
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)

                            if viewModel.remoteListsStatus.activeKeywordCount > 0,
                               viewModel.configuration.webFilter.keywordScope != .browsersAndWindowContent || !viewModel.accessibilityGranted
                            {
                                HStack(spacing: 8) {
                                    Image(systemName: "info.circle.fill")
                                        .foregroundStyle(.orange)
                                    Text(
                                        viewModel.configuration.webFilter.keywordScope != .browsersAndWindowContent
                                            ? "To block Google/browser searches matching the \(viewModel.remoteListsStatus.activeKeywordCount) synced remote keywords, set Keyword Enforcement Scope below to '\(KeywordBlockingScope.browsersAndWindowContent.displayName)' (Chromium caps URLBlocklist at 1,000 rules, so remote keywords are matched via Accessibility window titles/URLs)."
                                            : "Grant Accessibility permission so CoreGuard can match the \(viewModel.remoteListsStatus.activeKeywordCount) synced remote keywords against browser tabs and search queries."
                                    )
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    Spacer()
                                    if viewModel.configuration.webFilter.keywordScope != .browsersAndWindowContent {
                                        Button("Enable Window Content Scope") {
                                            Task { await viewModel.submit(.setKeywordScope(.browsersAndWindowContent)) }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    } else {
                                        Button("Open Accessibility Settings") {
                                            viewModel.openAccessibilitySettings()
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                }
                                .padding(8)
                                .background(Color.orange.opacity(0.1))
                                .clipShape(RoundedRectangle(cornerRadius: 6))
                            }
                        } else {
                            HStack(spacing: 6) {
                                Image(systemName: "pause.circle.fill")
                                    .foregroundStyle(.secondary)
                                Text("Master sync toggle is OFF — turn it ON above to download and enforce these feeds. Checkboxes below are saved defaults.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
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
                                        get: { viewModel.configuration.remoteLists.searchEngineFeedMode },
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
                        .opacity(viewModel.configuration.remoteLists.enabled ? 1.0 : 0.55)
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "1-Click Curated Blocklist Packs",
                            systemImage: "square.stack.3d.up.fill",
                            help: PolicyHelpContent(
                                title: "Curated Category Blocklist Packs",
                                summary: "Pre-built domain and companion-app blocklists you can enable with one click (e.g. Adult, Social Media, Gaming, Streaming, Gambling).",
                                howToUse: "Toggle any pack ON to block its domains immediately across system-wide domain blocking and browser blocklists. When Focus Mode or a scheduled Focus window is active, associated desktop apps in those packs are also blocked.",
                                cooldownNote: "Disabling an active pack waits out Standard Delay."
                            )
                        )
                        Text("Enabling a category pack blocks all its domains (and associated apps when Focus Mode is active) immediately. Disabling waits out the standard cooldown.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        ForEach(BlocklistCategoryPack.allCases, id: \.self) { pack in
                            HStack(alignment: .center, spacing: 8) {
                                Toggle(
                                    isOn: Binding(
                                        get: { viewModel.configuration.webFilter.enabledCategoryPacks.contains(pack) },
                                        set: { enabled in Task { await viewModel.submit(.setCategoryPack(pack, enabled: enabled)) } }
                                    )
                                ) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("\(pack.displayName) (\(pack.domains.count) domains)")
                                            .font(.subheadline.weight(.semibold))
                                        Text(pack.summary)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Spacer(minLength: 8)
                                PolicyHelpButton(
                                    content: PolicyHelpContent(
                                        title: "\(pack.displayName) Pack",
                                        summary: pack.summary,
                                        howToUse: "Blocks \(pack.domains.count) curated domains system-wide\(pack.defaultAppNames.isEmpty ? "" : " and \(pack.defaultAppNames.count) related apps when Focus Mode is enabled").",
                                        cooldownNote: "Enabling is immediate; disabling waits out Standard Delay."
                                    )
                                )
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Custom Blocked Domains (\(viewModel.configuration.webFilter.blockedDomains.count) custom • \(viewModel.configuration.webFilter.effectiveBlockedDomains.count) total active)",
                            systemImage: "hand.raised.fill",
                            help: PolicyHelpContent(
                                title: "Custom Blocked Domains",
                                summary: "Blocks exact domains (and `www.` subdomains) system-wide and across managed browsers.",
                                howToUse: "Type one or more comma-separated domains (like `reddit.com, youtube.com`) and click Block Domain.",
                                cooldownNote: "Blocking is immediate; unblocking waits out Standard Delay."
                            )
                        )
                        HStack {
                            TextField("Add domain(s), comma-separated (e.g., example.com, sub.site.org)", text: $newDomainsInput)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(addDomains)
                            Button("Block Domain", action: addDomains)
                                .buttonStyle(.borderedProminent)
                                .disabled(parseTokens(newDomainsInput).isEmpty)
                        }

                        if viewModel.configuration.webFilter.blockedDomains.isEmpty {
                            Text("No custom domains blocked yet. Adding domains applies immediately; unblocking requires standard cooldown.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(viewModel.configuration.webFilter.blockedDomains.sorted(), id: \.self) { domain in
                                HStack {
                                    Text(domain)
                                        .font(.body.monospaced())
                                    Spacer()
                                    Button("Remove", role: .destructive) {
                                        Task { await viewModel.submit(.removeBlockedDomains([domain])) }
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Blocked Keywords (\(viewModel.configuration.webFilter.blockedKeywords.count))",
                            systemImage: "text.magnifyingglass",
                            help: PolicyHelpContent(
                                title: "Blocked Keywords & Scope",
                                summary: "Blocks URLs containing your keywords inside managed browsers, and can optionally watch app names or live window titles/visible text across apps.",
                                howToUse: "Choose an Enforcement Scope:\n• Browsers Only: checks browser URLs via managed enterprise filters.\n• Browsers & App Names: also closes running apps whose process/bundle name contains a keyword.\n• Browsers + Live App Window Content (AX): scans visible window titles, browser URLs, and shallow app text via macOS Accessibility.",
                                cooldownNote: "Adding keywords is immediate; loosening scope or removing keywords waits out Standard Delay."
                            )
                        )
                        Picker(
                            "Enforcement Scope",
                            selection: Binding(
                                get: { viewModel.configuration.webFilter.keywordScope },
                                set: { scope in Task { await viewModel.submit(.setKeywordScope(scope)) } }
                            )
                        ) {
                            ForEach(KeywordBlockingScope.allCases, id: \.self) { scope in
                                Text(scope.displayName).tag(scope)
                            }
                        }
                        .pickerStyle(.segmented)

                        if viewModel.configuration.webFilter.keywordScope == .browsersAndWindowContent {
                            HStack(spacing: 8) {
                                let granted = viewModel.accessibilityGranted
                                Image(systemName: granted ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                    .foregroundStyle(granted ? .green : .orange)
                                Text(granted
                                    ? "Accessibility permission granted — scanning visible window titles, URLs, and text elements."
                                    : "Accessibility permission required to scan live window titles and visible text across apps.")
                                    .font(.caption)
                                Spacer()
                                if !granted {
                                    Button("Open Accessibility Settings") {
                                        viewModel.openAccessibilitySettings()
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                            .padding(8)
                            .background(Color.secondary.opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 6))

                            VStack(alignment: .leading, spacing: 6) {
                                HStack(spacing: 6) {
                                    Text("When a keyword appears in a non-browser app (AI tools, editors, chat):")
                                        .font(.caption.weight(.semibold))
                                    Spacer()
                                    PolicyHelpButton(
                                        content: PolicyHelpContent(
                                            title: "Non-Browser Window Match Action",
                                            summary: "Controls how CoreGuard reacts when a blocked keyword appears inside a non-browser app window. Browsers always use CoreGuard's graceful redirect/close-tab ladder first.",
                                            howToUse: "• Warn Only: shows a floating warning and logs to Audit Log without closing.\n• Hide App: hides the app (⌘H) to protect unsaved work.\n• 5s Grace, Then Close (Recommended): shows a 5-second non-focus-stealing countdown so you can clear accidental text; closes the app if it stays on screen.\n• Close Immediately: strictest mode — closes the app on the first match.",
                                            cooldownNote: "Tightening to a stricter mode applies immediately; loosening waits out Standard Delay."
                                        )
                                    )
                                }
                                Picker(
                                    "Non-Browser Match Action",
                                    selection: Binding(
                                        get: { viewModel.configuration.webFilter.nonBrowserKeywordAction },
                                        set: { action in
                                            Task { await viewModel.submit(.setNonBrowserKeywordAction(action)) }
                                        }
                                    )
                                ) {
                                    ForEach(NonBrowserKeywordAction.allCases, id: \.self) { action in
                                        Text(action.displayName).tag(action)
                                    }
                                }
                                .pickerStyle(.segmented)
                                .labelsHidden()

                                Text(viewModel.configuration.webFilter.nonBrowserKeywordAction.summary)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(8)
                            .background(Color.accentColor.opacity(0.06))
                            .clipShape(RoundedRectangle(cornerRadius: 6))

                            Toggle(
                                "Scan Live Text Fields While Typing",
                                isOn: Binding(
                                    get: { viewModel.configuration.webFilter.scanTypedTextFields },
                                    set: { enabled in
                                        Task { await viewModel.submit(.setScanTypedTextFields(enabled)) }
                                    }
                                )
                            )
                            Text("When on, CoreGuard inspects active text boxes (search bars, forms, chat fields) and immediately closes/clears the tab or window if a blocked keyword is typed. Turn off to avoid interrupting typing while still scanning committed window titles and URLs.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        HStack {
                            TextField("Add keyword(s), comma-separated", text: $newKeywordsInput)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(addKeywords)
                            Button("Block Keyword", action: addKeywords)
                                .buttonStyle(.borderedProminent)
                                .disabled(parseTokens(newKeywordsInput).isEmpty)
                        }

                        if viewModel.configuration.webFilter.blockedKeywords.isEmpty {
                            Text("No blocked keywords configured. Keywords are enforced via browser URLBlocklist/WebsiteFilter patterns and word-boundary matching.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(viewModel.configuration.webFilter.blockedKeywords.sorted(), id: \.self) { keyword in
                                HStack {
                                    Text(keyword)
                                    Spacer()
                                    Button("Remove", role: .destructive) {
                                        Task { await viewModel.submit(.removeBlockedKeywords([keyword])) }
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        }

                        Divider()

                        PolicyToggleRow(
                            title: "Skip Keyword Checks on Allowed Websites & Subpages",
                            isOn: Binding(
                                get: { viewModel.configuration.webFilter.allowlistExemptsKeywords },
                                set: { value in Task { await viewModel.submit(.setAllowlistExemptsKeywords(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Allowlist Exempts Keywords",
                                summary: "Skips active keyword matching when a browser window is on an explicitly allowed website or subpage.",
                                howToUse: "Keep ON to prevent false positives on trusted educational/work pages added under Allowed Websites & Subpages.",
                                cooldownNote: "Enabling waits out Standard Delay when keywords are active."
                            )
                        )
                        HStack(spacing: 8) {
                            if viewModel.configuration.webFilter.allowlistExemptsKeywords {
                                let exemptCount = viewModel.configuration.webFilter.allowedWebPatterns.count
                                Text("\(exemptCount) website\(exemptCount == 1 ? "" : "s") currently exempt")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(Color.green.opacity(0.14))
                                    .foregroundStyle(.green)
                                    .clipShape(Capsule())
                            }
                            Text("Add websites to 'Allowed Websites & Subpage Exceptions' below to exclude them from keyword blocking.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.leading, 4)

                        Text("Exempt / Ignored Keywords (Overrides Custom & Imported Lists)")
                            .font(.subheadline.weight(.semibold))
                            .padding(.top, 4)
                        Text("Words and phrases added here are skipped during keyword checks—even when matched by custom keywords or imported remote blocklists.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        HStack {
                            TextField("Ignore false-positive word/phrase (e.g. chicken breast, localhost)", text: $newIgnoredKeywordsInput)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(addIgnoredKeywords)
                            Button("Ignore Word", action: addIgnoredKeywords)
                                .buttonStyle(.bordered)
                                .disabled(parseTokens(newIgnoredKeywordsInput).isEmpty)
                            PolicyHelpButton(
                                content: PolicyHelpContent(
                                    title: "Ignored False-Positive Keywords",
                                    summary: "Phrases here are scrubbed before checking blocked keywords so innocent words containing a blocked root don't falsely close an app.",
                                    howToUse: "Add safe phrases or check Blocked Events on the Dashboard to ignore words cleanly.",
                                    cooldownNote: "Adding ignored words while keywords are blocked waits out Standard Delay."
                                )
                            )
                        }

                        ForEach(viewModel.configuration.webFilter.ignoredKeywords.sorted(), id: \.self) { word in
                            HStack {
                                Text("Ignored: \(word)")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Button("Remove", role: .destructive) {
                                    Task { await viewModel.submit(.removeIgnoredKeywords([word])) }
                                }
                                .buttonStyle(.borderless)
                            }
                        }

                        Divider()

                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 6) {
                                Label("Innocent Apps Exempt from Keyword Scanning", systemImage: "checkmark.shield.fill")
                                    .font(.subheadline.weight(.semibold))
                                PolicyHelpButton(
                                    content: PolicyHelpContent(
                                        title: "Innocent Apps Exempt from Keyword Scanning",
                                        summary: "Trusted apps listed here are skipped by both window content scanning and process keyword checks so everyday notes, docs, or creative work never close unexpectedly.",
                                        howToUse: "Built-in Apple offline utilities can be auto-trusted below. You can also trust suggested offline Mac apps with one click or pick any non-browser app by searching or choosing a `.app` bundle.",
                                        cooldownNote: "Adding an app exemption while window keyword scanning is active waits out Standard Delay. Explicit Element Locks and App Blocker still apply."
                                    )
                                )
                            }

                            Text("Exempting an app here only skips keyword scanning. Explicit Element Locks and App Blocker rules remain enforced.")
                                .font(.caption)
                                .foregroundStyle(.secondary)

                            PolicyToggleRow(
                                title: "Auto-Trust Verified Safe Apple Apps for Keyword Scanning",
                                subtitle: "Automatically skips keyword scanning inside Apple-signed offline utilities (Notes, Calculator, Calendar, Freeform, Books, Photos, Pages, Numbers, Keynote, etc.). Strictly excludes Safari, Mail, Messages, FaceTime, App Store, News, and Terminal.",
                                isOn: Binding(
                                    get: { viewModel.configuration.webFilter.autoTrustSafeAppleApps },
                                    set: { value in Task { await viewModel.submit(.setAutoTrustSafeAppleApps(value)) } }
                                ),
                                help: PolicyHelpContent(
                                    title: "Auto-Trust Verified Safe Apple Apps",
                                    summary: "Uses Apple code-signature verification to safely exempt built-in offline Apple productivity, media, and utility apps from keyword scanning.",
                                    howToUse: "Keep ON for frictionless daily use. Communication apps, browsers, and stores remain covered.",
                                    cooldownNote: "Enabling while window keyword scanning is active waits out Standard Delay."
                                )
                            )

                            DisclosureGroup("View Auto-Trusted Apple Apps (\(WebFilterPolicy.autoTrustedSafeAppleAppCatalog.count))") {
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
                                            Text(app.name)
                                                .font(.subheadline)
                                            Text(app.bundleIdentifier)
                                                .font(.caption.monospaced())
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        Button("Trust") {
                                            trustedAppRejectionNotice = nil
                                            Task { await viewModel.submit(.addTrustedScannerApps([app.bundleIdentifier])) }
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

                            ForEach(viewModel.configuration.webFilter.trustedScannerAppBundleIdentifiers.sorted(), id: \.self) { appID in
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
                        }

                        VStack(alignment: .leading, spacing: 4) {
                            Label("Rule Priority Hierarchy", systemImage: "list.number")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.primary)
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
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.08))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Allowed Websites & Subpage Exceptions (\(viewModel.configuration.webFilter.allowedWebPatterns.count))",
                            systemImage: "checkmark.seal.fill",
                            help: PolicyHelpContent(
                                title: "Allowed Websites & Subpages (URLAllowlist)",
                                summary: "Uses browser URLAllowlist / Firefox WebsiteFilter Exceptions so you can allow a specific site (`wikipedia.org`) or subpage (`reddit.com/r/swift`) even when `reddit.com` or `*` (everything) is blocked.",
                                howToUse: "To block the whole web except selected sites: block `*` in Custom Blocked Domains above, then add approved sites/paths here. Hosts file blocking automatically spares hostnames with active exceptions.",
                                cooldownNote: "Adding exceptions while filters are active waits out Standard Delay; removing applies immediately."
                            )
                        )
                        HStack {
                            TextField("Allow domain or subpage (e.g., reddit.com/r/swift, wikipedia.org)", text: $newAllowedPatternsInput)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(addAllowedPatterns)
                            Button("Allow Exception", action: addAllowedPatterns)
                                .buttonStyle(.borderedProminent)
                                .disabled(parseTokens(newAllowedPatternsInput).isEmpty)
                        }
                        if viewModel.configuration.webFilter.allowedWebPatterns.isEmpty {
                            Text("No browser URL exceptions configured yet. Supports exact domains or subpages (`youtube.com/@channel`, `reddit.com/r/learnprogramming`).")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(viewModel.configuration.webFilter.allowedWebPatterns.sorted(), id: \.self) { pattern in
                                HStack {
                                    Text(pattern)
                                        .font(.body.monospaced())
                                    Spacer()
                                    Button("Remove Immediately", role: .destructive) {
                                        Task { await viewModel.submit(.removeAllowedWebPatterns([pattern])) }
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        }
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
                                cooldownNote: "Lowering strictness or adding engines waits out Standard Delay."
                            )
                        )
                        Picker(
                            "Search Engine Policy",
                            selection: Binding(
                                get: { viewModel.configuration.webFilter.searchEngineMode },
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
                            .background(Color.accentColor.opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 6))

                        if viewModel.configuration.webFilter.searchEngineMode == .strictAllowlist {
                            LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 8)], spacing: 8) {
                                ForEach(SearchEngineCatalog.majorEngines) { engine in
                                    let allowed = viewModel.configuration.webFilter.approvedSearchEngineIDs.contains(engine.id)
                                    Toggle(
                                        engine.displayName,
                                        isOn: Binding(
                                            get: { allowed },
                                            set: { enabled in
                                                var next = viewModel.configuration.webFilter.approvedSearchEngineIDs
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
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Rule Evaluator (Test URL / Domain Verdict)",
                            systemImage: "waveform.path.ecg",
                            help: PolicyHelpContent(
                                title: "Live Rule Evaluator",
                                summary: "Dry-runs a URL or domain against your active Firewall, Hosts, Browser URLAllowlist/URLBlocklist, Search Engine, and Keyword rules without actually browsing.",
                                howToUse: "Type any URL like `https://reddit.com/r/swift` or `yandex.com` and click Test Rule."
                            )
                        )
                        HStack {
                            TextField("Enter URL or domain to test (e.g., reddit.com/r/swift)", text: $ruleTestQuery)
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
                            .background((result.isBlocked ? Color.red : Color.green).opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
            .padding()
        }
        .onAppear {
            remoteBaseURLInput = viewModel.configuration.remoteLists.baseURL
            if installedAppsForScanner.isEmpty {
                loadInstalledAppsForScanner()
            }
        }
        .onChange(of: viewModel.configuration.remoteLists.baseURL) { _, newValue in
            remoteBaseURLInput = newValue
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
                    cooldownNote: "Enabling is immediate; disabling while remote feeds are active waits out Critical Minimum Delay."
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
        if WebFilterPolicy.isManagedBrowserBundleIdentifier(bundleIdentifier) {
            return true
        }
        if installedAppsForScanner.first(where: { $0.bundleIdentifier.caseInsensitiveCompare(bundleIdentifier) == .orderedSame })?.isBrowserLike == true {
            return true
        }
        let canon = PolicyConfiguration.canonicalAppToken(bundleIdentifier)
        if !canon.isEmpty && BrowserHardeningPolicy.defaultUnmanagedBrowsers.contains(where: {
            let b = PolicyConfiguration.canonicalAppToken($0)
            return !b.isEmpty && (canon == b || canon.contains(b))
        }) {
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

    private func addTrustedScannerApp() {
        let id = newTrustedAppInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !id.isEmpty else { return }
        if isDisallowedScannerExemption(bundleIdentifier: id) {
            trustedAppRejectionNotice = "Web browsers cannot be exempted from keyword scanning."
            return
        }
        trustedAppRejectionNotice = nil
        newTrustedAppInput = ""
        Task { await viewModel.submit(.addTrustedScannerApps([id])) }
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
        Task { await viewModel.submit(.addTrustedScannerApps([bundleID])) }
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

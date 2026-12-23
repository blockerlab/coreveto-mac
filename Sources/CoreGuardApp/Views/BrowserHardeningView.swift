import AppKit
import CorePolicy
import SwiftUI

struct BrowserHardeningView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var newExtension: String = ""
    @State private var installedEmbeddedApps: [InstalledApplicationInfo] = []

    @State private var showUnmanagedDetails: Bool = false
    @State private var showProtectionDetails: Bool = false
    @State private var showAdvancedSection: Bool = false
    @State private var showEmbeddedAppsPreview: Bool = false
    @State private var mediaRuleHostInput: String = ""
    @State private var mediaRuleAction: BrowserMediaAction = .blockMedia
    @State private var mediaRuleSelectorsInput: String = ""
    @State private var mediaRuleExpiryMinutes: Int = 0
    @State private var companionIDInput: String = ""

    private static let recommendedExtensions = [
        "CoreVeto",
        "uBlock Origin Lite",
        "AdGuard AdBlocker",
        "Blocksi",
        "BlockSite",
        "Plucky Lite",
    ]
    private static let singleBrowserButtonOrder: [(kind: ManagedBrowserKind, label: String)] = [
        (.edge, "Edge Only"),
        (.chrome, "Chrome Only"),
        (.brave, "Brave Only"),
        (.firefox, "Firefox Only"),
    ]

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Browsers")
                        .font(.title2.bold())

                    activeAdvancedChipsBar(proxy: proxy)

                    InlinePendingCooldownsCard(
                        title: "Pending Browser Changes",
                        changes: viewModel.pendingBrowserChanges,
                        viewModel: viewModel
                    )

                    allowedBrowsersCard
                    browserProtectionLevelCard(proxy: proxy)
                    distractionPresetsCard
                    mediaAndBlotRulesCard
                    advancedAndGranularCard
                }
                .padding()
            }
        }
        .onAppear {
            if installedEmbeddedApps.isEmpty {
                loadInstalledEmbeddedApps()
            }
            if companionIDInput.isEmpty {
                companionIDInput = viewModel.configuration.browserHardening.companionExtensionID
            }
        }
        .onChange(of: viewModel.configuration.browserHardening.companionExtensionID) { _, newValue in
            companionIDInput = newValue
        }
    }

    // MARK: - Zero-Silent-Locks Active Chips

    @ViewBuilder
    private func activeAdvancedChipsBar(proxy: ScrollViewProxy) -> some View {
        let bh = viewModel.configuration.browserHardening
        let showChips = bh.textOnlyNoImagesMode
            || bh.blockEmbeddedWebViewApps
            || !bh.forceExtensions.isEmpty
            || bh.forceBrowserDoH

        if showChips {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    if bh.textOnlyNoImagesMode {
                        Button {
                            Task { await viewModel.submit(.setTextOnlyNoImagesMode(false)) }
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "photo.badge.minus")
                                    .font(.caption2)
                                Text("Legacy Text-Only Mode Active · Turn Off")
                                    .font(.caption2.weight(.semibold))
                            }
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(Color.orange.opacity(0.16), in: Capsule())
                            .foregroundStyle(.orange)
                        }
                        .buttonStyle(.plain)
                    }
                    if bh.blockEmbeddedWebViewApps {
                        advancedJumpChip(
                            title: "Embedded Web-Engine Apps Blocked",
                            systemImage: "app.badge.xmark",
                            tint: .orange
                        ) {
                            jumpToAdvanced(anchor: "browser-advanced-media", proxy: proxy)
                        }
                    }
                    if !bh.forceExtensions.isEmpty {
                        advancedJumpChip(
                            title: "\(bh.forceExtensions.count) Forced Extension\(bh.forceExtensions.count == 1 ? "" : "s")",
                            systemImage: "puzzlepiece.extension.fill",
                            tint: .blue
                        ) {
                            jumpToAdvanced(anchor: "browser-advanced-extensions", proxy: proxy)
                        }
                    }
                    if bh.forceBrowserDoH {
                        advancedJumpChip(
                            title: "Direct Browser DoH Active",
                            systemImage: "network",
                            tint: .blue
                        ) {
                            jumpToAdvanced(anchor: "browser-advanced-granular", proxy: proxy)
                        }
                    }
                }
            }
        }
    }

    private func advancedJumpChip(
        title: String,
        systemImage: String,
        tint: Color,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: systemImage)
                    .font(.caption2)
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

    private func jumpToAdvanced(anchor: String, proxy: ScrollViewProxy) {
        withAnimation(.easeInOut(duration: 0.2)) {
            showAdvancedSection = true
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
            withAnimation(.easeInOut(duration: 0.25)) {
                proxy.scrollTo(anchor, anchor: .top)
            }
        }
    }

    // MARK: - Block 1: Allowed Browsers

    private var allowedBrowsersCard: some View {
        let bh = viewModel.configuration.browserHardening
        let allowed = bh.allowedManagedBrowsers
        let totalAllowed = allowed.count + (bh.allowSafari ? 1 : 0)
        let statusText: String
        let statusColor: Color
        if bh.isSingleBrowserMode, let only = allowed.first {
            statusText = "Single-Browser: \(only.displayName)"
            statusColor = .green
        } else if totalAllowed == 5 {
            statusText = "All 5 Browsers Allowed"
            statusColor = .secondary
        } else {
            statusText = "\(totalAllowed)/5 Browsers Allowed"
            statusColor = .blue
        }

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    PolicySectionHeader(
                        "Allowed Browsers",
                        systemImage: "safari",
                        help: PolicyHelpContent(
                            title: "Allowed Browsers",
                            summary: "Choose which browsers are permitted on this Mac, and block every other unmanaged or newly downloaded browser app.",
                            howToUse: "Click any browser card to allow or block it, or pick a 1-click Single-Browser preset.",
                            cooldownNote: "Blocking a browser applies immediately; re-allowing a blocked browser or disabling unmanaged browser blocking requires a Critical cooldown."
                        )
                    )
                    Spacer()
                    Text(statusText)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(statusColor.opacity(0.15), in: Capsule())
                        .foregroundStyle(statusColor)
                }

                VStack(spacing: 10) {
                    browserAllowanceCard(
                        title: "Safari",
                        subtitle: "Apple built-in browser",
                        isAllowed: bh.allowSafari
                    ) {
                        Task { await viewModel.submit(.setAllowSafari(!bh.allowSafari)) }
                    }

                    LazyVGrid(
                        columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
                        spacing: 10
                    ) {
                        ForEach(ManagedBrowserKind.allCases) { kind in
                            let isAllowed = allowed.contains(kind)
                            browserAllowanceCard(
                                title: kind.displayName,
                                subtitle: "Managed policy support",
                                isAllowed: isAllowed
                            ) {
                                var next = allowed
                                if isAllowed {
                                    next.remove(kind)
                                } else {
                                    next.insert(kind)
                                }
                                Task { await viewModel.submit(.setAllowedManagedBrowsers(next)) }
                            }
                        }
                    }
                }

                HStack(spacing: 6) {
                    Text("Quick Setup:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button("Allow All") {
                        Task {
                            await viewModel.submit(.setAllowedManagedBrowsers(Set(ManagedBrowserKind.allCases)))
                            if !viewModel.configuration.browserHardening.allowSafari {
                                await viewModel.submit(.setAllowSafari(true))
                            }
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(totalAllowed == 5)

                    ForEach(Self.singleBrowserButtonOrder, id: \.kind) { item in
                        let isThisSingle = allowed == [item.kind] && !bh.allowSafari && bh.blockUnmanagedBrowsers
                        if isThisSingle {
                            Button(item.label) {
                                Task { await activateSingleBrowserMode(item.kind) }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.green)
                            .controlSize(.small)
                        } else {
                            Button(item.label) {
                                Task { await activateSingleBrowserMode(item.kind) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }

                Divider()

                PolicyToggleRow(
                    title: "Block all other unmanaged browsers",
                    subtitle: "Closes unlisted browsers (Arc, Opera, Vivaldi, Tor, etc.) and auto-detects newly downloaded browser apps.",
                    isOn: Binding(
                        get: { viewModel.configuration.browserHardening.hasAnyUnmanagedBrowserBlockActive },
                        set: { value in
                            Task { await viewModel.submit(.setBlockUnmanagedBrowsersBundle(value)) }
                        }
                    ),
                    help: PolicyHelpContent(
                        title: "Block Unmanaged Browsers",
                        summary: "Prevents bypassing CoreGuard's SafeSearch, blocklists, or extension rules by opening an unsupported or newly downloaded browser.",
                        howToUse: "Recommended ON. Pair with Single-Browser Mode for maximum simplicity.",
                        cooldownNote: "Disabling requires a Critical cooldown."
                    )
                )

                if bh.hasAnyUnmanagedBrowserBlockActive && !bh.isFullUnmanagedBrowserBlockActive {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text(
                            bh.blockUnmanagedBrowsers
                                ? "Auto-detection for newly downloaded browsers is off."
                                : "Known unmanaged browser list blocking is off."
                        )
                        .font(.caption)
                        .foregroundStyle(.orange)
                        Spacer()
                        Button("Enable Full Unmanaged Block") {
                            Task { await viewModel.submit(.setBlockUnmanagedBrowsersBundle(true)) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                    .padding(.leading, 20)
                }

                ClickableDisclosureGroup(isExpanded: $showUnmanagedDetails) {
                    VStack(alignment: .leading, spacing: 5) {
                        detailRow(
                            title: "Known unmanaged browser watchdog",
                            detail: "ProcessEnforcer automatically terminates known unmanaged browser executables (Tor Browser, Arc, Opera, Vivaldi, Orion, DuckDuckGo, Chromium, etc.)."
                        )
                        detailRow(
                            title: "Heuristic HTTP/HTTPS handler detection",
                            detail: "Inspects running app bundles for CFBundleURLTypes declaring http/https handlers and terminates unapproved browsers outside your Allowed Browsers list."
                        )
                    }
                } label: {
                    Text("What this enforces")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
                .padding(.leading, 20)
            }
            .padding(.vertical, 4)
        }
    }

    private func browserAllowanceCard(
        title: String,
        subtitle: String,
        isAllowed: Bool,
        action: @escaping () -> Void
    ) -> some View {
        let iconName = isAllowed ? "checkmark.circle.fill" : "nosign"
        let iconColor: Color = isAllowed ? .green : .secondary
        let titleColor: Color = isAllowed ? .primary : .secondary
        let subText = isAllowed ? subtitle : "Blocked"
        let subColor: Color = isAllowed ? .secondary : .orange
        let fillColor: Color = isAllowed ? Color.green.opacity(0.08) : Color.secondary.opacity(0.05)
        let strokeColor: Color = isAllowed ? Color.green.opacity(0.4) : Color.clear

        return Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: iconName)
                    .foregroundStyle(iconColor)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(titleColor)
                    Text(subText)
                        .font(.caption2)
                        .foregroundStyle(subColor)
                }
                Spacer()
            }
            .padding(9)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(fillColor, in: RoundedRectangle(cornerRadius: 8))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(strokeColor, lineWidth: 1.5)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Block 2: Browser Protections + YouTube Filtering

    private func browserProtectionLevelCard(proxy: ScrollViewProxy) -> some View {
        let bh = viewModel.configuration.browserHardening
        let recommendedAllOn = bh.isFullStandardProtectionActive && bh.lockBrowserProxyDirect

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 8) {
                    PolicySectionHeader(
                        "Browser Protections",
                        systemImage: "lock.shield",
                        help: PolicyHelpContent(
                            title: "Browser Protections",
                            summary: "Directly toggle individual enterprise browser locks for Chrome, Edge, Brave, and Firefox. Every switch takes effect immediately when tightening.",
                            howToUse: "Click Apply Recommended to enable all core anti-bypass browser protections in one step, then customize any individual switch below.",
                            cooldownNote: "Turning off an active lock requires a cooldown."
                        )
                    )
                    Spacer()
                    if recommendedAllOn {
                        Text("Recommended Active")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Color.green.opacity(0.15), in: Capsule())
                            .foregroundStyle(.green)
                    } else {
                        Button("Apply Recommended") {
                            Task {
                                await viewModel.submit(.setBrowserProtectionLevel(.standard))
                                await viewModel.submit(.setLockBrowserProxyDirect(true))
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }

                PolicyToggleRow(
                    title: "Disable Incognito / Private Browsing",
                    subtitle: "Closes private windows so browsing stays filtered.",
                    isOn: Binding(
                        get: { bh.disableIncognito },
                        set: { value in Task { await viewModel.submit(.setDisableIncognito(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Disable Incognito",
                        summary: "Blocks private browsing windows via enterprise policy.",
                        howToUse: "Recommended ON for daily protection.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Disable Guest Mode & New Browser Profiles",
                    subtitle: "Stops creating fresh unconfigured profiles or Guest sessions.",
                    isOn: Binding(
                        get: { bh.disableGuestAndProfileCreation },
                        set: { value in Task { await viewModel.submit(.setDisableGuestAndProfileCreation(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Disable Guest Mode & Profiles",
                        summary: "Prevents creating fresh profiles or using Guest sessions.",
                        howToUse: "Recommended ON.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Block Browser Proxy Extensions & Custom Proxies",
                    subtitle: "Locks browser proxy settings to direct connections so proxy extensions cannot bypass filtering.",
                    isOn: Binding(
                        get: { bh.lockBrowserProxyDirect },
                        set: { value in Task { await viewModel.submit(.setLockBrowserProxyDirect(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Lock Browser Proxy Mode to Direct",
                        summary: "Sets Chromium ProxyMode=direct and Firefox Proxy.Mode=none (locked) so VPN/proxy extensions and PAC scripts cannot tunnel traffic around CoreGuard.",
                        howToUse: "Recommended ON unless you specifically need a custom corporate HTTP proxy.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Block Unapproved Extensions (Allow Forced Only)",
                    subtitle: "Stops installing unapproved VPN or bypass extensions.",
                    isOn: Binding(
                        get: { bh.blockUnapprovedExtensions },
                        set: { value in Task { await viewModel.submit(.setBlockUnapprovedExtensions(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Block Unapproved Extensions",
                        summary: "Sets ExtensionInstallBlocklist=[\"*\"] and blocks developer mode.",
                        howToUse: "Add any extensions you want to keep under Forced Extensions below first.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Block Internal Browser Escape Pages",
                    subtitle: "Blocks chrome://extensions, chrome://flags, edge://settings, and about:config.",
                    isOn: Binding(
                        get: { bh.blockInternalBrowserEscapeRoutes },
                        set: { value in Task { await viewModel.submit(.setBlockInternalBrowserEscapeRoutes(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Block Internal Escape Pages",
                        summary: "Blocks chrome://flags, chrome://extensions, edge://settings, and Firefox about:config.",
                        howToUse: "Recommended ON.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Lock SafeSearch URL Bypass Parameters",
                    subtitle: "Blocks query-string flags like safe=off, kp=-1, or adlt=off.",
                    isOn: Binding(
                        get: { bh.lockSafeSearchURLParameters },
                        set: { value in Task { await viewModel.submit(.setLockSafeSearchURLParameters(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Lock SafeSearch Parameters",
                        summary: "Blocks query-string flags that try to opt out of SafeSearch.",
                        howToUse: "Recommended ON.",
                        cooldownNote: "Standard cooldown to disable."
                    )
                )

                if bh.allowSafari {
                    PolicyToggleRow(
                        title: "Block iCloud Private Relay Canary Domains",
                        subtitle: "Prevents Safari Private Relay from tunneling past your DNS filter.",
                        isOn: Binding(
                            get: { bh.blockICloudPrivateRelay },
                            set: { value in Task { await viewModel.submit(.setBlockICloudPrivateRelay(value)) } }
                        ),
                        help: PolicyHelpContent(
                            title: "Block iCloud Private Relay",
                            summary: "Sinkholes Apple Private Relay canary domains so Safari cannot tunnel DNS/traffic past CoreGuard.",
                            howToUse: "Recommended ON while Safari is allowed.",
                            cooldownNote: "Critical cooldown to disable."
                        )
                    )
                }

                PolicyToggleRow(
                    title: "Protect Forced Extension Settings on Disk",
                    subtitle: "Tamper-locks extension preference folders against manual edits.",
                    isOn: Binding(
                        get: { bh.protectForcedExtensionSettingsOnDisk },
                        set: { value in Task { await viewModel.submit(.setProtectForcedExtensionSettingsOnDisk(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Protect Forced Extension Settings on Disk",
                        summary: "Applies system tamper locks to browser extension storage folders.",
                        howToUse: "Recommended ON when using forced extensions.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Extension Tamper Watchdog",
                    subtitle: "Monitors Chrome, Edge, Brave, and Firefox profiles for disabled or removed forced extensions (60s launch grace, 10s warning before closing).",
                    isOn: Binding(
                        get: { bh.extensionTamperWatchdogEnabled },
                        set: { value in Task { await viewModel.submit(.setExtensionTamperWatchdogEnabled(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Extension Tamper Watchdog",
                        summary: "Inspects Preferences / Secure Preferences and Firefox extensions.json across all profiles. If a forced extension is disabled or its manifest is missing, shows a 10-second HUD warning before closing the browser.",
                        howToUse: "Requires at least one forced extension.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                if !viewModel.extensionTamperAlerts.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(viewModel.extensionTamperAlerts) { alert in
                            let remaining = max(0, Int(ceil(alert.willCloseAt.timeIntervalSince(viewModel.now))))
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: "exclamationmark.shield.fill")
                                    .foregroundStyle(.red)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("\(alert.browserDisplayName) (\(alert.profileName)): \(alert.extensionDisplayName) tampered")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.red)
                                    Text("\(alert.detail) Closing browser in \(remaining)s unless restored.")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                            }
                            .padding(8)
                            .background(Color.red.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }

                ClickableDisclosureGroup(isExpanded: $showProtectionDetails) {
                    VStack(alignment: .leading, spacing: 5) {
                        detailRow(
                            title: "How these locks are enforced",
                            detail: "Writes Chromium MCX plists (/Library/Managed Preferences/com.{google.Chrome,microsoft.Edge,brave.Browser}.plist) and Firefox policies.json: IncognitoModeAvailability=1, BrowserGuestModeEnabled=false, ProxyMode=direct, ExtensionInstallBlocklist=[\"*\"], internal escape URL blocks, SafeSearch opt-out blocks, and iCloud Private Relay canary host blocks."
                        )
                        detailRow(
                            title: "Extra strict locks",
                            detail: "History deletion, Developer Tools, .dmg/.pkg download blocks, and Strict YouTube Mode are available in More Browser Locks & Extensions below."
                        )
                    }
                } label: {
                    Text("What this enforces")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .center, spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("YouTube Filtering")
                                .font(.subheadline.weight(.semibold))
                            Text(bh.youtubeMode == .unrestricted
                                ? "Normal YouTube with comments enabled (uses Split-DNS when needed)."
                                : bh.youtubeMode.displayName)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if bh.youtubeMode != .strict {
                            Picker(
                                "YouTube Filtering",
                                selection: Binding(
                                    get: { viewModel.configuration.browserHardening.youtubeMode },
                                    set: { mode in
                                        Task { await viewModel.submit(.setYouTubeMode(mode)) }
                                    }
                                )
                            ) {
                                Text("Normal").tag(YouTubeRestrictionMode.unrestricted)
                                Text("Moderate").tag(YouTubeRestrictionMode.moderate)
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .frame(maxWidth: 220)
                        }
                    }

                    if bh.youtubeMode == .strict {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text("Strict mode (Kids Only) hides comments and blocks many normal videos.")
                                .font(.caption)
                                .foregroundStyle(.orange)
                            Spacer()
                            Button("Switch to Normal") {
                                Task { await viewModel.submit(.setYouTubeMode(.unrestricted)) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            Button("Switch to Moderate") {
                                Task { await viewModel.submit(.setYouTubeMode(.moderate)) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: - Block 3: More Browser Locks & Extensions

    private var distractionPresetsCard: some View {
        let activePresets = viewModel.configuration.browserHardening.distractionRemovalPresets
        let groups: [String] = ["YouTube", "Social Feeds"]

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "1-Click Distraction-Removal Presets",
                    systemImage: "sparkles.rectangle.stack",
                    help: PolicyHelpContent(
                        title: "1-Click Distraction-Removal Presets",
                        summary: "Hide algorithmic feeds, Shorts, Reels, and sidebars while keeping Search and DMs usable.",
                        howToUse: "URL-path presets (/shorts, /reels, /explore, /watch) block immediately with zero extensions. DOM hiding requires the CoreGuard Companion extension.",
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
    }

    private var mediaAndBlotRulesCard: some View {
        let bh = viewModel.configuration.browserHardening
        let companionIDTrimmed = companionIDInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let savedIDTrimmed = bh.companionExtensionID.trimmingCharacters(in: .whitespacesAndNewlines)
        let idRecognized = BrowserExtensionParser.isValidChromiumExtensionID(savedIDTrimmed.lowercased())
            || BrowserExtensionParser.knownFirefoxExtensionID(for: savedIDTrimmed) != nil

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "Per-Site Media & Element Rules",
                    systemImage: "photo.on.rectangle.angled",
                    help: PolicyHelpContent(
                        title: "Per-Site Media & Element Rules",
                        summary: "Block images, video, or audio globally or per site, carve out allow exceptions, hide CSS elements, and choose how blocked pages appear.",
                        howToUse: "Pushed via 3rdparty managed policy to the Apache-2.0 CoreGuard Companion MV3 extension. Allowed domains in DNS & Firewall automatically act as media exceptions.",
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

                VStack(alignment: .leading, spacing: 6) {
                    Text("Quick Starters")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    HStack(spacing: 8) {
                        Button("Global Text-Only (Keep Allowed Domains)") {
                            Task {
                                await viewModel.submit(.upsertBrowserMediaRule(
                                    BrowserMediaRule(hostPattern: "*", action: .blockMedia)
                                ))
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button("Block Images & Video on Reddit") {
                            Task {
                                await viewModel.submit(.upsertBrowserMediaRule(
                                    BrowserMediaRule(hostPattern: "reddit.com", action: .blockMedia)
                                ))
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button("Block Video on X") {
                            Task {
                                await viewModel.submit(.upsertBrowserMediaRule(
                                    BrowserMediaRule(hostPattern: "x.com", action: .blockVideoAndAudio)
                                ))
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    Text("Add Rule")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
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
                            Task {
                                await viewModel.submit(.upsertBrowserMediaRule(rule))
                            }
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
                }

                if !bh.mediaRules.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(bh.mediaRules.sorted { $0.hostPattern < $1.hostPattern }) { rule in
                            HStack(spacing: 8) {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(rule.hostPattern)
                                            .font(.caption.weight(.semibold))
                                        Text(rule.action.displayName)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                        if let expiresAt = rule.expiresAt {
                                            let mins = max(0, Int(ceil(expiresAt.timeIntervalSince(viewModel.now) / 60)))
                                            Text(mins > 0 ? "Expires in \(mins)m" : "Expired")
                                                .font(.caption2.weight(.medium))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1)
                                                .background((mins > 0 ? Color.orange : Color.gray).opacity(0.16), in: Capsule())
                                                .foregroundStyle(mins > 0 ? .orange : .secondary)
                                        } else {
                                            Text("Permanent")
                                                .font(.caption2)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1)
                                                .background(Color.secondary.opacity(0.12), in: Capsule())
                                                .foregroundStyle(.secondary)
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
                                    Image(systemName: "trash")
                                        .foregroundStyle(.red)
                                }
                                .buttonStyle(.plain)
                                .help("Remove rule")
                            }
                            .padding(8)
                            .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                } else {
                    Text("No custom media or element rules yet. Use a Quick Starter or add a host above.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    Text("CoreVeto Extension ID Override (Optional)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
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
                        Text("Built-in CoreVeto ID (\(BrowserExtensionParser.coreVetoEdgeExtensionID)) receives managed policy automatically. Paste a custom ID here only for local dev overrides.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    } else if idRecognized {
                        Text("Managed 3rdparty policy active for \(savedIDTrimmed).")
                            .font(.caption2)
                            .foregroundStyle(.green)
                    } else {
                        Text("Unrecognized extension ID format. Enter a 32-character a-p Chromium ID or Gecko ID.")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
                }
            }
            .padding(.vertical, 2)
        }
    }

    private var advancedAndGranularCard: some View {
        GroupBox {
            ClickableDisclosureGroup(isExpanded: $showAdvancedSection) {
                VStack(alignment: .leading, spacing: 14) {
                    forcedExtensionsSection
                    Divider()
                    moreBrowserLocksSection
                    Divider()
                    mediaAndContainmentSection
                }
                .padding(.top, 4)
            } label: {
                Text("More Browser Locks & Extensions")
                    .font(.subheadline.weight(.semibold))
            }
            .padding(.vertical, 2)
        }
    }

    private var mediaAndContainmentSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Embedded App Containment")
                .font(.subheadline.weight(.semibold))
                .id("browser-advanced-media")

            PolicyToggleRow(
                title: "Block Unapproved Embedded Web-Engine Apps (Electron, CEF, NW.js, Qt)",
                subtitle: "Closes desktop apps that bundle an embedded browser unless approved below or in Apps.",
                isOn: Binding(
                    get: { viewModel.configuration.browserHardening.blockEmbeddedWebViewApps },
                    set: { value in
                        Task { await viewModel.submit(.setBlockEmbeddedWebViewApps(value)) }
                    }
                ),
                help: PolicyHelpContent(
                    title: "Block Embedded Web-Engine Apps",
                    summary: "Prevents apps built on Electron, CEF, NW.js, or Qt WebEngine from acting as unmanaged mini-browsers.",
                    howToUse: "Inspect affected installed apps below and approve ones you need before turning this on.",
                    cooldownNote: "Disabling requires a Critical cooldown."
                )
            )

            embeddedWebEnginePreviewDisclosure
        }
    }

    private var forcedExtensionsSection: some View {
        let forceExtensions = viewModel.configuration.browserHardening.forceExtensions

        return VStack(alignment: .leading, spacing: 10) {
            PolicySectionHeader(
                "Forced Extensions (\(forceExtensions.count))",
                systemImage: "puzzlepiece.extension",
                help: PolicyHelpContent(
                    title: "Forced Extensions",
                    summary: "Force-installs content blockers or filter extensions into Chrome, Edge, Brave, and Firefox.",
                    howToUse: "Use quick presets or paste a Chrome Web Store / Edge Add-ons URL or extension ID.",
                    cooldownNote: "Removing a forced extension requires a Standard cooldown."
                )
            )
            .id("browser-advanced-extensions")

            PolicyToggleRow(
                title: "Block Unapproved Extensions (Allow Forced Extensions Only)",
                subtitle: "Sets ExtensionInstallBlocklist=[\"*\"] and blocks developer mode.",
                isOn: Binding(
                    get: { viewModel.configuration.browserHardening.blockUnapprovedExtensions },
                    set: { value in
                        Task { await viewModel.submit(.setBlockUnapprovedExtensions(value)) }
                    }
                ),
                help: PolicyHelpContent(
                    title: "Block Unapproved Extensions",
                    summary: "Prevents installing bypass/VPN extensions not in your Forced Extensions allowlist.",
                    howToUse: "Included automatically in Standard and Strict Browser Protection Levels.",
                    cooldownNote: "Disabling requires a Critical cooldown."
                )
            )

            PolicyToggleRow(
                title: "Protect Forced Extension Settings on Disk",
                subtitle: "Locks extension preference/state folders append-only against tampering.",
                isOn: Binding(
                    get: { viewModel.configuration.browserHardening.protectForcedExtensionSettingsOnDisk },
                    set: { value in
                        Task { await viewModel.submit(.setProtectForcedExtensionSettingsOnDisk(value)) }
                    }
                ),
                help: PolicyHelpContent(
                    title: "Protect Forced Extension Settings on Disk",
                    summary: "Applies system tamper locks to browser extension storage folders.",
                    howToUse: "Included automatically in Standard and Strict Browser Protection Levels.",
                    cooldownNote: "Disabling requires a Critical cooldown."
                )
            )

            HStack(spacing: 8) {
                Text("Quick Add:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                ForEach(Self.recommendedExtensions, id: \.self) { ext in
                    let label = ext == "Plucky Lite" ? "+ Plucky Lite (Edge)" : "+ \(ext)"
                    Button(label) {
                        Task { await viewModel.submit(.addForcedExtensions([ext])) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(forceExtensions.contains(ext))
                }
            }

            HStack {
                TextField("Paste Edge Add-ons / Chrome Web Store URL, extension ID, or name...", text: $newExtension)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(addExtension)
                Button("Force Extension", action: addExtension)
                    .buttonStyle(.borderedProminent)
                    .disabled(newExtension.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            if let parsed = BrowserExtensionParser.parse(newExtension), !newExtension.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text(extensionPreviewText(for: parsed))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if forceExtensions.isEmpty {
                Text("No forced extensions configured.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(forceExtensions.sorted(), id: \.self) { ext in
                    HStack {
                        Text(ext)
                            .font(.system(.caption, design: .monospaced))
                        Spacer()
                        Button("Remove", role: .destructive) {
                            Task { await viewModel.submit(.removeForcedExtensions([ext])) }
                        }
                        .buttonStyle(.borderless)
                        .controlSize(.small)
                    }
                }
            }
        }
    }

    private var moreBrowserLocksSection: some View {
        let bh = viewModel.configuration.browserHardening

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Strict & Troubleshooting Locks")
                    .font(.subheadline.weight(.semibold))
                    .id("browser-advanced-granular")
                Spacer()
                if bh.managedBrowsersEnabled {
                    Button("Pause Managed Browser Engine (Cooldown)") {
                        Task { await viewModel.submit(.setManagedBrowsersEnabled(false)) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            PolicyToggleRow(
                title: "Strict YouTube Restricted Mode (Kids Only)",
                subtitle: "Hides comments and blocks many normal educational, news, or commentary videos. Not recommended for most adults.",
                isOn: Binding(
                    get: { bh.youtubeMode == .strict },
                    set: { strict in
                        Task { await viewModel.submit(.setYouTubeMode(strict ? .strict : .unrestricted)) }
                    }
                ),
                help: PolicyHelpContent(
                    title: "Strict YouTube Mode (Kids Only)",
                    summary: "Rewrites YouTube to restrict.youtube.com, the strictest filter designed for young children.",
                    howToUse: "Only enable for young kids. Use Normal or Moderate above for everyday viewing.",
                    cooldownNote: "Disabling requires a cooldown."
                )
            )

            PolicyToggleRow(
                title: "Disable Browser History Deletion",
                isOn: Binding(
                    get: { bh.disableHistoryDeletion },
                    set: { value in Task { await viewModel.submit(.setDisableHistoryDeletion(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Disable History Deletion",
                    summary: "Prevents clearing browsing history.",
                    howToUse: "Optional strict accountability lock.",
                    cooldownNote: "Standard cooldown to disable."
                )
            )

            PolicyToggleRow(
                title: "Disable Browser Developer Tools (DOM & Extension Inspector)",
                isOn: Binding(
                    get: { bh.disableDeveloperTools },
                    set: { value in Task { await viewModel.submit(.setDisableDeveloperTools(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Disable Developer Tools",
                    summary: "Disables DevTools (Inspector/Console/Network) in managed browsers.",
                    howToUse: "Leave OFF if you do web development.",
                    cooldownNote: "Standard cooldown to disable."
                )
            )

            PolicyToggleRow(
                title: "Block .dmg & .pkg Installer Downloads in Managed Browsers",
                isOn: Binding(
                    get: { bh.blockInstallerDownloads },
                    set: { value in Task { await viewModel.submit(.setBlockInstallerDownloads(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Block Installer Downloads",
                    summary: "Blocks downloading macOS .dmg and .pkg files inside managed browsers.",
                    howToUse: "Optional strict lock to prevent downloading new apps/browsers.",
                    cooldownNote: "Critical cooldown to disable."
                )
            )

            PolicyToggleRow(
                title: "Force Direct Browser DoH",
                subtitle: "Off by default so browsers use CoreGuard's local DNS proxy (required for YouTube Split-DNS).",
                isOn: Binding(
                    get: { bh.forceBrowserDoH },
                    set: { value in Task { await viewModel.submit(.setForceBrowserDoH(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Force Direct Browser DoH",
                    summary: "Configures DnsOverHttpsMode=secure directly inside browsers instead of routing through CoreGuard's local 127.0.0.1:53 proxy.",
                    howToUse: "Keep OFF unless diagnosing browser-level DoH.",
                    cooldownNote: "Critical cooldown to disable."
                )
            )

            PolicyToggleRow(
                title: "Block Known Unmanaged Browsers",
                isOn: Binding(
                    get: { bh.blockUnmanagedBrowsers },
                    set: { value in Task { await viewModel.submit(.setBlockUnmanagedBrowsers(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Block Known Unmanaged Browsers",
                    summary: "Automatically closes known unmanaged browsers (Tor, Arc, Opera, Vivaldi, Orion, Chromium, etc.).",
                    howToUse: "Controlled automatically by Block all other unmanaged browsers above.",
                    cooldownNote: "Critical cooldown to disable."
                )
            )

            PolicyToggleRow(
                title: "Auto-Detect Unknown Browsers (HTTP/HTTPS Handlers)",
                isOn: Binding(
                    get: { bh.autoDetectHeuristicBrowsers },
                    set: { value in Task { await viewModel.submit(.setAutoDetectHeuristicBrowsers(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Heuristic Browser Detection",
                    summary: "Detects newly downloaded browsers claiming http/https URL schemes.",
                    howToUse: "Controlled automatically by Block all other unmanaged browsers above.",
                    cooldownNote: "Critical cooldown to disable."
                )
            )
        }
    }

    private var embeddedWebEnginePreviewDisclosure: some View {
        let approvedLower = Set(viewModel.configuration.appBlocker.approvedAppIdentifiers.map { $0.lowercased() })
        let protectedLower = Set(viewModel.configuration.resourceProtection.protectedApps.map { $0.bundleIdentifier.lowercased() })

        return ClickableDisclosureGroup(isExpanded: $showEmbeddedAppsPreview) {
            VStack(alignment: .leading, spacing: 6) {
                if installedEmbeddedApps.isEmpty {
                    Text("No non-browser apps bundling Electron, CEF, NW.js, or Qt WebEngine were found in Applications.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(installedEmbeddedApps) { app in
                        let appLower = app.bundleIdentifier.lowercased()
                        let isApproved = approvedLower.contains(appLower)
                        let isProtected = protectedLower.contains(appLower)
                        HStack(spacing: 8) {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(app.name)
                                    .font(.caption.weight(.semibold))
                                Text(app.bundleIdentifier)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if isApproved {
                                SettingsBadgePill(text: "Approved ✓", color: .green)
                            } else if isProtected {
                                SettingsBadgePill(text: "Protected ✓", color: .blue)
                            } else {
                                SettingsBadgePill(text: "Will Be Blocked", color: .orange)
                                Button("Approve App") {
                                    Task {
                                        await viewModel.submit(
                                            .approveNewApp(identifier: app.bundleIdentifier, isBrowserOrWebEngine: true)
                                        )
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }
                        }
                        if app.id != installedEmbeddedApps.last?.id {
                            Divider()
                        }
                    }
                }
            }
            .padding(.leading, 8)
        } label: {
            Text("Installed Apps Affected by Embedded Web-Engine Rule (\(installedEmbeddedApps.count))")
                .font(.caption.weight(.medium))
        }
    }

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

    // MARK: - Actions & Helpers

    private func activateSingleBrowserMode(_ kind: ManagedBrowserKind) async {
        await viewModel.submit(.setAllowedManagedBrowsers([kind]))
        if viewModel.configuration.browserHardening.allowSafari {
            await viewModel.submit(.setAllowSafari(false))
        }
        if !viewModel.configuration.browserHardening.isFullUnmanagedBrowserBlockActive {
            await viewModel.submit(.setBlockUnmanagedBrowsersBundle(true))
        }
        if !viewModel.configuration.browserHardening.managedBrowsersEnabled {
            await viewModel.submit(.setManagedBrowsersEnabled(true))
        }
    }

    private func loadInstalledEmbeddedApps() {
        Task.detached(priority: .utility) {
            let matches = CoreGuardViewModel.scanInstalledApplications().filter(\.hasEmbeddedWebEngine)
            await MainActor.run {
                installedEmbeddedApps = matches
            }
        }
    }

    private func extensionPreviewText(for parsed: ParsedBrowserExtension) -> String {
        let id = parsed.extensionID ?? ""
        let titlePart = parsed.friendlyName.map { " (\($0))" } ?? ""
        switch parsed.store {
        case .chromeWebStore:
            return "Detected Chrome Web Store\(titlePart) · ID: \(id) — Chrome Web Store URLs work across Chrome, Brave, and Edge."
        case .edgeAddons:
            return "Detected Microsoft Edge Add-ons\(titlePart) · ID: \(id)"
        case .firefoxAddons:
            return "Detected Firefox Add-ons ID: \(id)"
        case .builtInPreset, .custom:
            return "Detected \(parsed.store.rawValue) ID: \(id)"
        }
    }

    private func addExtension() {
        let ext = newExtension.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ext.isEmpty else { return }
        let normalized = BrowserExtensionParser.parse(ext)?.normalizedRule ?? ext
        newExtension = ""
        Task { await viewModel.submit(.addForcedExtensions([normalized])) }
    }
}

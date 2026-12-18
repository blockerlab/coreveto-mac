import AppKit
import CorePolicy
import SwiftUI

struct BrowserHardeningView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var newExtension: String = ""
    @State private var newBrowserName: String = ""
    @State private var installedEmbeddedApps: [InstalledApplicationInfo] = []

    @State private var showUnmanagedDetails: Bool = false
    @State private var showProtectionDetails: Bool = false
    @State private var showAdvancedSection: Bool = false
    @State private var showEmbeddedAppsPreview: Bool = false
    @State private var showUnmanagedBrowserList: Bool = false

    private static let recommendedExtensions = ["uBlock Origin", "uBlock Origin Lite", "Plucky Lite"]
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
                    advancedAndGranularCard
                }
                .padding()
            }
        }
        .onAppear {
            if installedEmbeddedApps.isEmpty {
                loadInstalledEmbeddedApps()
            }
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
            || bh.effectiveProtectionLevel == nil

        if showChips {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    if bh.effectiveProtectionLevel == nil {
                        advancedJumpChip(
                            title: "Custom Browser Locks",
                            systemImage: "slider.horizontal.3",
                            tint: .orange
                        ) {
                            jumpToAdvanced(anchor: "browser-advanced-granular", proxy: proxy)
                        }
                    }
                    if bh.textOnlyNoImagesMode {
                        advancedJumpChip(
                            title: "Text-Only / No-Images Active",
                            systemImage: "photo.badge.minus",
                            tint: .orange
                        ) {
                            jumpToAdvanced(anchor: "browser-advanced-media", proxy: proxy)
                        }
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

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 150), spacing: 10)], spacing: 10) {
                    browserAllowanceCard(
                        title: "Safari",
                        subtitle: "Apple built-in browser",
                        isAllowed: bh.allowSafari
                    ) {
                        Task { await viewModel.submit(.setAllowSafari(!bh.allowSafari)) }
                    }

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

                DisclosureGroup("What this enforces", isExpanded: $showUnmanagedDetails) {
                    VStack(alignment: .leading, spacing: 5) {
                        detailRow(
                            title: "Known unmanaged browser watchdog",
                            detail: "ProcessEnforcer terminates \(bh.blockedBrowserNames.count) known unmanaged browser executables (Tor Browser, Arc, Opera, Vivaldi, Orion, DuckDuckGo, Chromium, etc.)."
                        )
                        detailRow(
                            title: "Heuristic HTTP/HTTPS handler detection",
                            detail: "Inspects running app bundles for CFBundleURLTypes declaring http/https handlers and terminates unapproved browsers outside your Allowed Browsers list."
                        )
                    }
                    .padding(.top, 6)
                }
                .font(.caption.weight(.medium))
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
            .background(fillColor, in: RoundedRectangle(cornerRadius: 8))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(strokeColor, lineWidth: 1.5)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Block 2: Browser Protection Level + YouTube Restricted Mode

    private func browserProtectionLevelCard(proxy: ScrollViewProxy) -> some View {
        let bh = viewModel.configuration.browserHardening
        let activeLevel = bh.effectiveProtectionLevel

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "Browser Protection Level",
                    systemImage: "lock.shield",
                    help: PolicyHelpContent(
                        title: "Browser Protection Level",
                        summary: "Applies native browser enterprise locks to prevent private browsing bypasses, new profiles, extension tampering, and SafeSearch opt-outs.",
                        howToUse: "Choose Standard for most people, or Strict to also lock history deletion, Developer Tools, and installer downloads.",
                        cooldownNote: "Lowering protection level requires a Cooldown (Critical for Standard/Off)."
                    )
                )

                VStack(spacing: 8) {
                    ForEach(BrowserProtectionLevel.allCases, id: \.self) { level in
                        let isSelected = activeLevel == level
                        Button {
                            Task { await viewModel.submit(.setBrowserProtectionLevel(level)) }
                        } label: {
                            HStack(alignment: .top, spacing: 10) {
                                Image(systemName: isSelected ? "largecircle.fill.circle" : "circle")
                                    .font(.body)
                                    .foregroundStyle(isSelected ? Color.accentColor : .secondary)
                                    .padding(.top, 1)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(level.displayTitle)
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(.primary)
                                        if isSelected {
                                            Text("Active")
                                                .font(.caption2.weight(.semibold))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1)
                                                .background(Color.accentColor.opacity(0.16), in: Capsule())
                                                .foregroundStyle(Color.accentColor)
                                        }
                                    }
                                    Text(level.shortDescription)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                Spacer()
                            }
                            .padding(9)
                            .background(
                                isSelected ? Color.accentColor.opacity(0.10) : Color.secondary.opacity(0.05),
                                in: RoundedRectangle(cornerRadius: 8)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(isSelected ? Color.accentColor.opacity(0.5) : Color.clear, lineWidth: 1.5)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }

                if activeLevel == nil {
                    HStack(spacing: 8) {
                        Image(systemName: "slider.horizontal.3")
                            .foregroundStyle(.orange)
                        Text("Custom combination of individual browser locks is active.")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Apply Standard") {
                            Task { await viewModel.submit(.setBrowserProtectionLevel(.standard)) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                        Button("Inspect") {
                            jumpToAdvanced(anchor: "browser-advanced-granular", proxy: proxy)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                }

                DisclosureGroup("What this enforces", isExpanded: $showProtectionDetails) {
                    VStack(alignment: .leading, spacing: 5) {
                        detailRow(
                            title: "Standard policies",
                            detail: "Writes Chromium MCX plists (/Library/Managed Preferences/com.{google.Chrome,microsoft.Edge,brave.Browser}.plist) and Firefox policies.json: IncognitoModeAvailability=1, BrowserGuestModeEnabled=false, ExtensionInstallBlocklist=[\"*\"], BlockAboutConfig/chrome://extensions escape blocks, URLBlocklist SafeSearch opt-out blocks, and iCloud Private Relay canary host blocks."
                        )
                        detailRow(
                            title: "Strict additions",
                            detail: "Also locks AllowDeletingBrowserHistory=false, DeveloperToolsAvailability=2, DownloadRestrictions=4 (.dmg/.pkg), and blocks devtools/safe-mode CLI flags."
                        )
                    }
                    .padding(.top, 6)
                }
                .font(.caption.weight(.medium))

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .center, spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("YouTube Restricted Mode")
                                .font(.subheadline.weight(.semibold))
                            Text(bh.youtubeMode.displayName)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker(
                            "YouTube Restricted Mode",
                            selection: Binding(
                                get: { viewModel.configuration.browserHardening.youtubeMode },
                                set: { mode in
                                    Task { await viewModel.submit(.setYouTubeMode(mode)) }
                                }
                            )
                        ) {
                            Text("Unrestricted").tag(YouTubeRestrictionMode.unrestricted)
                            Text("Moderate").tag(YouTubeRestrictionMode.moderate)
                            Text("Strict").tag(YouTubeRestrictionMode.strict)
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .frame(maxWidth: 300)
                    }

                    if bh.youtubeMode == .strict {
                        Label(
                            "Strict mode hides comments and blocks many educational, news, or commentary videos. Moderate is recommended if you need normal tutorials.",
                            systemImage: "exclamationmark.triangle.fill"
                        )
                        .font(.caption)
                        .foregroundStyle(.orange)
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: - Block 3: Advanced & Granular Controls

    private var advancedAndGranularCard: some View {
        GroupBox {
            DisclosureGroup("Advanced & Granular Controls", isExpanded: $showAdvancedSection) {
                VStack(alignment: .leading, spacing: 14) {
                    mediaAndContainmentSection
                    Divider()
                    forcedExtensionsSection
                    Divider()
                    granularPolicyOverridesSection
                    Divider()
                    SystemProfileStatusCard(
                        viewModel: viewModel,
                        kind: .browsers,
                        title: "Managed Browsers Enterprise Lock Profile",
                        subtitle: "Optional .mobileconfig profile reinforcing structural browser policies in macOS System Settings."
                    )
                }
                .padding(.top, 10)
            }
            .font(.subheadline.weight(.semibold))
            .padding(.vertical, 2)
        }
    }

    private var mediaAndContainmentSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Media & Embedded App Containment")
                .font(.subheadline.weight(.semibold))
                .id("browser-advanced-media")

            PolicyToggleRow(
                title: "Text-Only / No-Images Mode (Blocks Browser Images Except Allowed Domains)",
                subtitle: "Sets DefaultImagesSetting=2 in managed browsers and blocks web images outside allowed exceptions.",
                isOn: Binding(
                    get: { viewModel.configuration.browserHardening.textOnlyNoImagesMode },
                    set: { value in
                        Task { await viewModel.submit(.setTextOnlyNoImagesMode(value)) }
                    }
                ),
                help: PolicyHelpContent(
                    title: "Text-Only / No-Images Mode",
                    summary: "Disables image rendering across managed browsers unless the site is on your allowed list.",
                    howToUse: "Enable only for extreme focus or visual distraction control.",
                    cooldownNote: "Disabling requires a Standard cooldown."
                )
            )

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

    private var granularPolicyOverridesSection: some View {
        let bh = viewModel.configuration.browserHardening

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Individual Policy Overrides")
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
                title: "Disable Incognito / Private Browsing",
                isOn: Binding(
                    get: { bh.disableIncognito },
                    set: { value in Task { await viewModel.submit(.setDisableIncognito(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Disable Incognito",
                    summary: "Blocks private browsing windows via enterprise policy.",
                    howToUse: "Included in Standard & Strict levels.",
                    cooldownNote: "Critical cooldown to disable."
                )
            )

            PolicyToggleRow(
                title: "Disable Guest Mode & New Browser Profiles",
                isOn: Binding(
                    get: { bh.disableGuestAndProfileCreation },
                    set: { value in Task { await viewModel.submit(.setDisableGuestAndProfileCreation(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Disable Guest Mode & Profiles",
                    summary: "Prevents creating fresh profiles or using Guest sessions.",
                    howToUse: "Included in Standard & Strict levels.",
                    cooldownNote: "Critical cooldown to disable."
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
                    howToUse: "Included in Strict level.",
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
                    howToUse: "Included in Strict level.",
                    cooldownNote: "Standard cooldown to disable."
                )
            )

            PolicyToggleRow(
                title: "Block Internal Browser Escape Pages (chrome://extensions, about:config)",
                isOn: Binding(
                    get: { bh.blockInternalBrowserEscapeRoutes },
                    set: { value in Task { await viewModel.submit(.setBlockInternalBrowserEscapeRoutes(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Block Internal Escape Pages",
                    summary: "Blocks chrome://flags, chrome://extensions, edge://settings, and Firefox about:config.",
                    howToUse: "Included in Standard & Strict levels.",
                    cooldownNote: "Critical cooldown to disable."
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
                    howToUse: "Included in Strict level.",
                    cooldownNote: "Critical cooldown to disable."
                )
            )

            PolicyToggleRow(
                title: "Lock SafeSearch URL Bypass Parameters (safe=off, kp=-1, adlt=off)",
                isOn: Binding(
                    get: { bh.lockSafeSearchURLParameters },
                    set: { value in Task { await viewModel.submit(.setLockSafeSearchURLParameters(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Lock SafeSearch Parameters",
                    summary: "Blocks query-string flags that try to opt out of SafeSearch.",
                    howToUse: "Included in Standard & Strict levels.",
                    cooldownNote: "Standard cooldown to disable."
                )
            )

            if bh.allowSafari {
                PolicyToggleRow(
                    title: "Block iCloud Private Relay Canary Domains",
                    isOn: Binding(
                        get: { bh.blockICloudPrivateRelay },
                        set: { value in Task { await viewModel.submit(.setBlockICloudPrivateRelay(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Block iCloud Private Relay",
                        summary: "Sinkholes Apple Private Relay canary domains so Safari cannot tunnel DNS/traffic past CoreGuard.",
                        howToUse: "Included in Standard & Strict levels while Safari is allowed.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )
            }

            PolicyToggleRow(
                title: "Force Direct Browser DoH",
                subtitle: "Off by default so browsers use CoreGuard's local DNS proxy.",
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
                    summary: "Terminates known unmanaged browsers listed below.",
                    howToUse: "Controlled automatically by Block all other unmanaged browsers.",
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
                    howToUse: "Controlled automatically by Block all other unmanaged browsers.",
                    cooldownNote: "Critical cooldown to disable."
                )
            )

            DisclosureGroup(
                "Custom Unmanaged Browser List (\(bh.blockedBrowserNames.count))",
                isExpanded: $showUnmanagedBrowserList
            ) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        TextField("Add unmanaged browser process name", text: $newBrowserName)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit(addBrowser)
                        Button("Add Browser", action: addBrowser)
                            .buttonStyle(.borderedProminent)
                            .disabled(newBrowserName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        Button("Choose .app...") {
                            chooseUnmanagedBrowserApp()
                        }
                        .buttonStyle(.bordered)
                    }

                    ForEach(bh.blockedBrowserNames.sorted(), id: \.self) { name in
                        HStack {
                            Text(name)
                                .font(.caption)
                            Spacer()
                            Button("Allow", role: .destructive) {
                                Task { await viewModel.submit(.removeBlockedBrowserNames([name])) }
                            }
                            .buttonStyle(.borderless)
                            .controlSize(.small)
                        }
                    }
                }
                .padding(.top, 6)
            }
            .font(.caption.weight(.semibold))
        }
    }

    private var embeddedWebEnginePreviewDisclosure: some View {
        let approvedLower = Set(viewModel.configuration.appBlocker.approvedAppIdentifiers.map { $0.lowercased() })
        let protectedLower = Set(viewModel.configuration.resourceProtection.protectedApps.map { $0.bundleIdentifier.lowercased() })

        return DisclosureGroup(
            "Installed Apps Affected by Embedded Web-Engine Rule (\(installedEmbeddedApps.count))",
            isExpanded: $showEmbeddedAppsPreview
        ) {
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
            .padding(.top, 6)
            .padding(.leading, 8)
        }
        .font(.caption.weight(.medium))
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

    private func addBrowser() {
        let name = newBrowserName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        newBrowserName = ""
        Task { await viewModel.submit(.addBlockedBrowserNames([name])) }
    }

    private func chooseUnmanagedBrowserApp() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false
        panel.title = "Choose Unmanaged Browser (.app or Executable)"
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        guard panel.runModal() == .OK else { return }

        var names: [String] = []
        for url in panel.urls {
            if url.pathExtension.lowercased() == "app" {
                let appName = url.deletingPathExtension().lastPathComponent
                if !appName.isEmpty { names.append(appName) }
                if let execName = Bundle(url: url)?.executableURL?.lastPathComponent, !execName.isEmpty {
                    names.append(execName)
                }
            } else if !url.lastPathComponent.isEmpty {
                names.append(url.lastPathComponent)
            }
        }
        guard !names.isEmpty else { return }
        Task { await viewModel.submit(.addBlockedBrowserNames(Array(Set(names)))) }
    }
}

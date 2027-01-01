import AppKit
import CorePolicy
import SwiftUI

struct BrowserHardeningView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var newExtension: String = ""
    @State private var installedEmbeddedApps: [InstalledApplicationInfo] = []

    @State private var showUnmanagedList: Bool = false
    @State private var showProtectionDetails: Bool = false
    @State private var showEmbeddedAppsPreview: Bool = false
    @State private var showAddExtensionPopover: Bool = false
    @State private var inspectedExtensionRule: String? = nil
    @State private var hoveredPresetRule: String? = nil
    @State private var hoveredChipSummary: String? = nil
    @State private var lastAddedExtensionLabel: String? = nil
    @State private var mediaRuleHostInput: String = ""
    @State private var mediaRuleAction: BrowserMediaAction = .blockMedia
    @State private var mediaRuleSelectorsInput: String = ""
    @State private var mediaRuleExpiryMinutes: Int = 0
    @State private var companionIDInput: String = ""
    @State private var showCompanionOptions: Bool = false

    private static let recommendedPresets: [(rule: String, label: String)] = [
        ("CoreVeto", "CoreVeto"),
        ("uBlock Origin Lite", "uBlock Origin Lite"),
        ("uBlock Origin", "uBlock Origin"),
        ("AdGuard AdBlocker", "AdGuard"),
        ("Blocksi AI Web Filter", "Blocksi"),
        ("BlockSite", "BlockSite"),
        ("Plucky Lite", "Plucky Lite (Edge)"),
    ]

    private static let browserChipOrder: [(kind: ManagedBrowserKind?, shortName: String, tooltip: String)] = [
        (.chrome, "Chrome", "Google Chrome — full managed policy, forced extensions, incognito/DevTools/escape locks."),
        (.edge, "Edge", "Microsoft Edge — full managed policy, forced extensions, incognito/DevTools/escape locks."),
        (.brave, "Brave", "Brave Browser — full managed policy, forced extensions, incognito/DevTools/escape locks."),
        (.firefox, "Firefox", "Mozilla Firefox — full policies.json support, forced extensions, private/about:config locks."),
        (nil, "Safari", "Apple Safari — basic URL, DNS, hosts & Private Relay controls only. No managed extension or incognito policies."),
    ]

    private static let statusBrowserOrder: [ManagedBrowserKind] = [.chrome, .edge, .brave, .firefox]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Browsers")
                    .font(.title2.bold())

                legacyTextOnlyBanner

                InlinePendingCooldownsCard(
                    title: "Pending Browser Changes",
                    changes: viewModel.pendingBrowserChanges,
                    viewModel: viewModel
                )

                allowedBrowsersCard
                enforcedExtensionsCard
                companionDistractionsAndMediaSection
                browserProtectionsCard
            }
            .padding()
        }
        .onAppear {
            if companionIDInput.isEmpty {
                companionIDInput = viewModel.configuration.browserHardening.companionExtensionID
            }
            if installedEmbeddedApps.isEmpty {
                loadInstalledEmbeddedApps()
            }
        }
        .onChange(of: viewModel.configuration.browserHardening.companionExtensionID) { _, newValue in
            companionIDInput = newValue
        }
    }

    // MARK: - Legacy Text-Only Banner (Conditional)

    @ViewBuilder
    private var legacyTextOnlyBanner: some View {
        if viewModel.configuration.browserHardening.textOnlyNoImagesMode {
            Button {
                Task { await viewModel.submit(.setTextOnlyNoImagesMode(false)) }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "photo.badge.minus")
                        .font(.caption2)
                    Text("Legacy Text-Only Mode Active · Turn Off")
                        .font(.caption.weight(.semibold))
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(Color.orange.opacity(0.16), in: Capsule())
                .foregroundStyle(.orange)
            }
            .buttonStyle(.plain)
        }
    }

    // MARK: - Card 1: Allowed Browsers & Containment

    private var allowedBrowsersCard: some View {
        let bh = viewModel.configuration.browserHardening
        let allowed = bh.allowedManagedBrowsers
        let totalAllowed = allowed.count + (bh.allowSafari ? 1 : 0)
        let statusText: String
        let statusColor: Color
        if allowed.count == 1, !bh.allowSafari, let only = allowed.first {
            statusText = "\(shortName(for: only)) Only"
            statusColor = .green
        } else if allowed.isEmpty && bh.allowSafari {
            statusText = "Safari Only"
            statusColor = .green
        } else if totalAllowed == 5 {
            statusText = "5/5 Allowed"
            statusColor = .secondary
        } else {
            statusText = "\(totalAllowed)/5 Allowed"
            statusColor = .blue
        }

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    PolicySectionHeader(
                        "Allowed Browsers",
                        systemImage: "safari",
                        help: PolicyHelpContent(
                            title: "Allowed Browsers",
                            summary: "Select which supported browsers may run on this Mac. Unlisted browsers and optional embedded Chromium desktop apps can be blocked automatically.",
                            howToUse: "Click any browser pill to allow or block it, or use the Only menu for 1-click Single-Browser Mode.",
                            cooldownNote: "Blocking a browser applies immediately; re-allowing a blocked browser or disabling unmanaged browser blocking requires a Critical cooldown."
                        )
                    )
                    Spacer()
                    Text(statusText)
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(statusColor.opacity(0.15), in: Capsule())
                        .foregroundStyle(statusColor)

                    Button("All") {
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

                    Menu("Only") {
                        ForEach(ManagedBrowserKind.allCases) { kind in
                            Button("\(kind.displayName) Only") {
                                Task { await activateSingleBrowserMode(kind) }
                            }
                        }
                        Divider()
                        Button("Safari Only") {
                            Task { await activateSafariOnlyMode() }
                        }
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }

                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 112, maximum: 165), spacing: 8)],
                    alignment: .leading,
                    spacing: 8
                ) {
                    ForEach(Array(Self.browserChipOrder.enumerated()), id: \.offset) { _, item in
                        let isAllowed: Bool = item.kind.map { allowed.contains($0) } ?? bh.allowSafari
                        browserPill(
                            title: item.shortName,
                            isBasic: item.kind == nil,
                            isAllowed: isAllowed,
                            tooltip: item.tooltip
                        ) {
                            if let kind = item.kind {
                                var next = allowed
                                if isAllowed {
                                    next.remove(kind)
                                } else {
                                    next.insert(kind)
                                }
                                Task { await viewModel.submit(.setAllowedManagedBrowsers(next)) }
                            } else {
                                Task { await viewModel.submit(.setAllowSafari(!bh.allowSafari)) }
                            }
                        }
                    }
                }

                Text("5 supported browsers (4 full policy + Safari basic). All ~45 other browsers (Arc, Opera, Vivaldi, Zen, Orion, Tor…) are unmanaged.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                Divider()

                PolicyToggleRow(
                    title: "Block all other browsers",
                    subtitle: "Closes unlisted browsers (Arc, Opera, Vivaldi, Zen, Orion, Tor, etc.) outside your allowed list above.",
                    isOn: Binding(
                        get: { bh.hasAnyUnmanagedBrowserBlockActive },
                        set: { value in
                            Task { await viewModel.submit(.setBlockUnmanagedBrowsersBundle(value)) }
                        }
                    ),
                    help: PolicyHelpContent(
                        title: "Block All Other Browsers",
                        summary: "Prevents bypassing SafeSearch, blocklists, or extension rules by opening an unsupported or newly downloaded browser.",
                        howToUse: "Recommended ON. Pair with Single-Browser Mode for maximum simplicity.",
                        cooldownNote: "Disabling requires a Critical cooldown."
                    )
                )

                VStack(alignment: .leading, spacing: 2) {
                    Toggle(
                        isOn: Binding(
                            get: { bh.autoDetectHeuristicBrowsers },
                            set: { value in
                                Task { await viewModel.submit(.setAutoDetectHeuristicBrowsers(value)) }
                            }
                        )
                    ) {
                        Text("Auto-detect unknown browsers (HTTP/HTTPS handlers)")
                            .font(.caption.weight(.medium))
                    }
                    .toggleStyle(.switch)
                    .controlSize(.small)

                    Text("Also closes unlisted apps that register as http/https web browsers (disable if a non-browser app triggers a false positive).")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.leading, 18)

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
                        Button("Enable Both") {
                            Task { await viewModel.submit(.setBlockUnmanagedBrowsersBundle(true)) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                    .padding(.leading, 18)
                }

                ClickableDisclosureGroup(isExpanded: $showUnmanagedList) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Known unmanaged browsers include Arc, Dia, Opera, Opera GX, Vivaldi, Orion, Zen, Tor Browser, DuckDuckGo, Chromium, Waterfox, LibreWolf, Floorp, Mullvad Browser, Pale Moon, SeaMonkey, Min, SigmaOS, Sidekick, Wavebox, and ~25 others.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text("Auto-detection inspects CFBundleURLTypes for http/https handlers and bundled Chromium/Gecko frameworks.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.leading, 8)
                } label: {
                    Text("View unmanaged browser list")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
                .padding(.leading, 18)

                Divider()

                PolicyToggleRow(
                    title: "Embedded App Containment (Electron, CEF, NW.js, Qt)",
                    subtitle: "Closes unapproved Chromium-based desktop apps (e.g. Discord, Slack, VS Code) to prevent built-in browser bypasses. DNS, hosts & keyword rules already filter web traffic inside in-app browsers without closing apps — macOS notifies you whenever an app is closed.",
                    isOn: Binding(
                        get: { bh.blockEmbeddedWebViewApps },
                        set: { value in
                            Task { await viewModel.submit(.setBlockEmbeddedWebViewApps(value)) }
                        }
                    ),
                    help: PolicyHelpContent(
                        title: "Embedded App Containment",
                        summary: "Electron, CEF, NW.js, and Qt WebEngine apps bundle a full Chromium runtime inside the app itself, so closing the engine closes the app. Native macOS WKWebView/SFSafariViewService sheets are not killed.",
                        howToUse: "Approve any desktop apps you need below first. If an app gets closed later, click its macOS notification to jump right here and approve it.",
                        cooldownNote: "Disabling requires a Critical cooldown."
                    )
                )

                embeddedWebEnginePreviewDisclosure
                    .padding(.leading, 18)
            }
            .padding(.vertical, 4)
        }
    }

    private func browserPill(
        title: String,
        isBasic: Bool,
        isAllowed: Bool,
        tooltip: String,
        action: @escaping () -> Void
    ) -> some View {
        let iconName = isAllowed ? "checkmark.circle.fill" : "nosign"
        let iconColor: Color = isAllowed ? .green : .secondary
        let fillColor: Color = isAllowed ? Color.green.opacity(0.09) : Color.secondary.opacity(0.06)
        let strokeColor: Color = isAllowed ? Color.green.opacity(0.45) : Color.secondary.opacity(0.18)

        return Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: iconName)
                    .font(.caption)
                    .foregroundStyle(iconColor)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.callout.weight(.medium))
                    .foregroundStyle(isAllowed ? .primary : .secondary)
                    .lineLimit(1)
                if isBasic {
                    Text("Basic")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)
                        .padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.12), in: Capsule())
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(fillColor, in: RoundedRectangle(cornerRadius: 8))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(strokeColor, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .help(tooltip)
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
                                Button("Approve") {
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
            Text("Installed Electron / CEF apps (\(installedEmbeddedApps.count))")
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - Card 2: Enforced Extensions (Single Home)

    private var enforcedExtensionsCard: some View {
        let bh = viewModel.configuration.browserHardening
        let forceExtensions = bh.forceExtensions
        let sortedExtensions = forceExtensions.sorted()
        let existingCanonical = Set(forceExtensions.map {
            BrowserExtensionParser.parse($0)?.normalizedRule.lowercased() ?? $0.lowercased()
        })
        let statuses = viewModel.forcedExtensionStatuses
        let needsReload = !statuses.isEmpty && statuses.contains { $0.state != .installed }
        let restartKinds = Array(Set(statuses.filter { $0.state == .restartRequired }.map(\.browser)))

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                PolicySectionHeader(
                    "Enforced Extensions (\(forceExtensions.count))",
                    systemImage: "puzzlepiece.extension",
                    help: PolicyHelpContent(
                        title: "Enforced Extensions",
                        summary: "Force-install content blockers or accountability extensions into Chrome, Edge, Brave, and Firefox, and lock down unapproved extensions.",
                        howToUse: "Click a quick-add preset, or paste any Chrome Web Store URL (chromewebstore.google.com) — it works automatically across Chrome, Brave, AND Edge.",
                        cooldownNote: "Removing a forced extension requires a Standard cooldown; disabling unapproved extension blocking or the tamper watchdog requires a Critical cooldown."
                    )
                )

                PolicyToggleRow(
                    title: "Block Unapproved Extensions (Allow Forced Only)",
                    subtitle: "Sets ExtensionInstallBlocklist=[\"*\"] and blocks developer mode so VPN/bypass extensions cannot be installed.",
                    isOn: Binding(
                        get: { bh.blockUnapprovedExtensions },
                        set: { value in Task { await viewModel.submit(.setBlockUnapprovedExtensions(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Block Unapproved Extensions",
                        summary: "Blocks every extension except your enforced list below (and CoreVeto's companion extension).",
                        howToUse: "Add any extensions you want to keep below before enabling.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Extension Tamper Watchdog",
                    subtitle: "Watches Chrome, Edge, Brave, and Firefox profiles for disabled or removed forced extensions (60s launch grace, 10s warning before closing).",
                    isOn: Binding(
                        get: { bh.extensionTamperWatchdogEnabled },
                        set: { value in Task { await viewModel.submit(.setExtensionTamperWatchdogEnabled(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Extension Tamper Watchdog",
                        summary: "Inspects browser Preferences and Firefox extensions.json across profiles. If a forced extension is tampered with, shows a 10-second HUD warning before closing the browser.",
                        howToUse: "Requires at least one enforced extension.",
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

                PolicyToggleRow(
                    title: "Protect Forced Extension Settings on Disk",
                    subtitle: "Locks extension preference and state folders against on-disk tampering.",
                    isOn: Binding(
                        get: { bh.protectForcedExtensionSettingsOnDisk },
                        set: { value in Task { await viewModel.submit(.setProtectForcedExtensionSettingsOnDisk(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Protect Forced Extension Settings on Disk",
                        summary: "Applies system tamper locks to browser extension storage folders.",
                        howToUse: "Recommended ON when enforcing extensions.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                Divider()

                if !sortedExtensions.isEmpty && !bh.disableIncognito {
                    HStack(spacing: 8) {
                        Image(systemName: "eye.slash.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                        Text("Recommended: Block Incognito / Private Browsing so extensions cannot be bypassed in private windows.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer(minLength: 8)
                        Button("Block Incognito") {
                            Task { await viewModel.submit(.setDisableIncognito(true)) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                }

                HStack(spacing: 10) {
                    Text("Installed Rules (\(sortedExtensions.count))")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        showAddExtensionPopover.toggle()
                    } label: {
                        Label("Add Extension…", systemImage: "plus.circle.fill")
                            .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .popover(isPresented: $showAddExtensionPopover, arrowEdge: .bottom) {
                        addExtensionPopover(existingCanonical: existingCanonical)
                    }
                }

                if sortedExtensions.isEmpty {
                    Text("No enforced extensions configured yet. Click Add Extension to pick a preset or paste a store URL.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    FlowChipLayout(horizontalSpacing: 8, verticalSpacing: 8) {
                        ForEach(sortedExtensions, id: \.self) { ext in
                            let displayName = BrowserExtensionParser.displayLabel(for: ext)
                            let matchingStatuses = statuses
                                .filter {
                                    $0.extensionName.caseInsensitiveCompare(ext) == .orderedSame
                                        || $0.extensionName.caseInsensitiveCompare(displayName) == .orderedSame
                                }
                                .sorted { lhs, rhs in
                                    let li = Self.statusBrowserOrder.firstIndex(of: lhs.browser) ?? 99
                                    let ri = Self.statusBrowserOrder.firstIndex(of: rhs.browser) ?? 99
                                    return li < ri
                                }
                            extensionChip(ext: ext, displayName: displayName, statuses: matchingStatuses)
                        }
                    }

                    if let hoverText = hoveredChipSummary {
                        Text(hoverText)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .padding(.top, 2)
                            .transition(.opacity)
                    }

                    if needsReload || lastAddedExtensionLabel != nil {
                        HStack(spacing: 10) {
                            Image(systemName: "arrow.clockwise.circle.fill")
                                .foregroundStyle(.orange)
                            Text(lastAddedExtensionLabel.map { "Added \($0) — quit (⌘Q) & reopen affected browsers so it installs in seconds." }
                                 ?? "Quit (⌘Q) & reopen affected browsers so managed extensions install immediately (no Mac restart needed).")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer(minLength: 8)
                            let targetKinds = restartKinds.isEmpty ? Array(viewModel.configuration.browserHardening.allowedManagedBrowsers) : restartKinds
                            if !targetKinds.isEmpty {
                                Button("Apply & Reload Affected Browsers Now") {
                                    lastAddedExtensionLabel = nil
                                    Task { await viewModel.restartBrowsersForPolicyReload(targetKinds) }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.orange)
                                .controlSize(.small)
                            }
                        }
                        .padding(8)
                        .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    private func addExtensionPopover(existingCanonical: Set<String>) -> some View {
        let inspectedPresetRule = hoveredPresetRule ?? Self.recommendedPresets.first?.rule ?? "CoreVeto"
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 0) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("PRESETS")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.tertiary)
                        .padding(.horizontal, 6)
                        .padding(.bottom, 2)
                    ForEach(Self.recommendedPresets, id: \.rule) { preset in
                        let isAdded = existingCanonical.contains(preset.rule.lowercased())
                        let isHovered = hoveredPresetRule == preset.rule
                        Button {
                            lastAddedExtensionLabel = preset.label
                            Task { await viewModel.submit(.addForcedExtensions([preset.rule])) }
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: isAdded ? "checkmark.circle.fill" : "plus.circle")
                                    .font(.caption2)
                                    .foregroundStyle(isAdded ? Color.green : Color.accentColor)
                                Text(preset.label)
                                    .font(.caption.weight(isHovered ? .semibold : .regular))
                                    .foregroundStyle(.primary)
                                Spacer()
                            }
                            .padding(.horizontal, 6)
                            .padding(.vertical, 5)
                            .background(
                                (isHovered ? Color.accentColor.opacity(0.14) : Color.clear),
                                in: RoundedRectangle(cornerRadius: 6)
                            )
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(isAdded)
                        .onHover { hovering in
                            if hovering { hoveredPresetRule = preset.rule }
                        }
                    }
                }
                .frame(width: 175)
                .padding(.trailing, 8)

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    Text(inspectedPresetRule)
                        .font(.subheadline.weight(.semibold))
                    Text(presetInspectorDescription(for: inspectedPresetRule))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 4)
                    Text("Store Tip: Chrome Web Store URLs cover Chrome, Brave & Edge. Edge Add-ons URLs work only in Edge. Firefox accepts addons.mozilla.org URLs or Gecko IDs.")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.leading, 10)
                .frame(width: 245, alignment: .topLeading)
                .frame(minHeight: 168, alignment: .topLeading)
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    TextField("Paste Chrome, Edge, or Firefox AMO URL / ID…", text: $newExtension)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            addExtension()
                            showAddExtensionPopover = false
                        }
                    Button("Add") {
                        addExtension()
                        showAddExtensionPopover = false
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(newExtension.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                if let parsed = BrowserExtensionParser.parse(newExtension),
                   !newExtension.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                {
                    let isWarning = parsed.store == .edgeAddons
                    HStack(alignment: .top, spacing: 5) {
                        Image(systemName: isWarning ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                            .foregroundStyle(isWarning ? .orange : .green)
                            .font(.caption2)
                        Text(extensionPreviewText(for: parsed))
                            .font(.caption2)
                            .foregroundStyle(isWarning ? .orange : .secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .padding(12)
        .frame(width: 454)
    }

    private func presetInspectorDescription(for rule: String) -> String {
        switch rule.lowercased() {
        case "coreveto":
            return "Official CoreVeto companion: visual element picker, zap mode, timed media blocking, distraction presets, and coreveto:// lock-in. Chrome · Brave · Edge · Firefox."
        case "ublock origin lite":
            return "Lightweight MV3 ad & tracker blocker designed for Chrome, Brave, and Edge."
        case "ublock origin":
            return "Full content & cosmetic element blocker. Chrome · Brave · Edge · Firefox."
        case "adguard adblocker":
            return "Cross-browser ad & privacy shield with broad filter lists. Chrome · Brave · Edge · Firefox."
        case "blocksi ai web filter":
            return "AI-assisted web filtering extension for Chromium browsers."
        case "blocksite":
            return "Simple site & keyword blocker add-on for Chromium browsers."
        case "plucky lite":
            return "Media/element filter extension for Microsoft Edge."
        default:
            return "Auto-maps store IDs per browser when supported."
        }
    }

    private func extensionChip(ext: String, displayName: String, statuses: [ForcedExtensionBrowserStatus]) -> some View {
        let isPopoverPresented = Binding<Bool>(
            get: { inspectedExtensionRule == ext },
            set: { newVal in
                if newVal {
                    inspectedExtensionRule = ext
                } else if inspectedExtensionRule == ext {
                    inspectedExtensionRule = nil
                }
            }
        )
        let worstColor: Color = {
            if statuses.contains(where: { $0.state == .restartRequired }) { return .orange }
            if statuses.contains(where: { $0.state == .installing }) { return .blue }
            if !statuses.isEmpty && statuses.allSatisfy({ $0.state == .installed }) { return .green }
            return .secondary
        }()

        return Button {
            inspectedExtensionRule = (inspectedExtensionRule == ext) ? nil : ext
        } label: {
            HStack(spacing: 6) {
                Text(displayName)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if !statuses.isEmpty {
                    HStack(spacing: 3) {
                        ForEach(statuses) { st in
                            Circle()
                                .fill(statusDotColor(st.state))
                                .frame(width: 6, height: 6)
                        }
                    }
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(worstColor.opacity(0.10), in: Capsule())
            .overlay(Capsule().stroke(worstColor.opacity(0.28), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            if hovering {
                if statuses.isEmpty {
                    hoveredChipSummary = "\(displayName) — click to manage or remove"
                } else {
                    let details = statuses.map { "\($0.browser.displayName): \($0.state.displayLabel)" }.joined(separator: " · ")
                    hoveredChipSummary = "\(displayName) — \(details) (click to manage)"
                }
            } else if hoveredChipSummary?.hasPrefix(displayName) == true {
                hoveredChipSummary = nil
            }
        }
        .help(statuses.isEmpty ? ext : statuses.map { "\($0.browser.displayName): \($0.state.displayLabel)" }.joined(separator: " • "))
        .popover(isPresented: isPopoverPresented, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Text(displayName)
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                }
                Text(ext)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(2)

                if !statuses.isEmpty {
                    Divider()
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(statuses) { status in
                            HStack(alignment: .top, spacing: 8) {
                                inlineStatusPill(status)
                                Text(status.detail)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }

                Divider()

                HStack {
                    Spacer()
                    Button(role: .destructive) {
                        inspectedExtensionRule = nil
                        Task { await viewModel.submit(.removeForcedExtensions([ext])) }
                    } label: {
                        Label("Remove Extension", systemImage: "trash")
                            .font(.caption)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(12)
            .frame(width: 310)
        }
    }

    private func statusDotColor(_ state: ForcedExtensionInstallState) -> Color {
        switch state {
        case .installed: return .green
        case .restartRequired: return .orange
        case .installing: return .blue
        case .notInstalled: return .secondary.opacity(0.6)
        }
    }

    private func inlineStatusPill(_ status: ForcedExtensionBrowserStatus) -> some View {
        let color: Color
        let glyph: String
        switch status.state {
        case .installed:
            color = .green
            glyph = "✓"
        case .restartRequired:
            color = .orange
            glyph = "↻"
        case .installing:
            color = .blue
            glyph = "…"
        case .notInstalled:
            color = .secondary
            glyph = "—"
        }
        return Text("\(shortName(for: status.browser)) \(glyph)")
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.12), in: Capsule())
            .foregroundStyle(color)
            .help("\(status.browser.displayName): \(status.state.displayLabel) — \(status.detail)")
    }

    // MARK: - Card 3: Browser Protections (Unified, No Duplicates)

    private var browserProtectionsCard: some View {
        let bh = viewModel.configuration.browserHardening
        let recommendedAllOn = bh.isFullStandardProtectionActive && bh.lockBrowserProxyDirect

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .center, spacing: 8) {
                    PolicySectionHeader(
                        "Browser Protections",
                        systemImage: "lock.shield",
                        help: PolicyHelpContent(
                            title: "Browser Protections",
                            summary: "Enterprise policy locks for Chrome, Edge, Brave, and Firefox (plus Safari Private Relay sinkholing). Tightening applies immediately.",
                            howToUse: "Click Apply Recommended to enable core anti-bypass locks in one step, then adjust individual locks below.",
                            cooldownNote: "Turning off an active lock requires a Standard or Critical cooldown."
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

                    if bh.managedBrowsersEnabled {
                        Menu {
                            Button("Pause Managed Browser Engine (Cooldown)", role: .destructive) {
                                Task { await viewModel.submit(.setManagedBrowsersEnabled(false)) }
                            }
                        } label: {
                            Image(systemName: "ellipsis.circle")
                                .foregroundStyle(.secondary)
                        }
                        .menuStyle(.borderlessButton)
                        .fixedSize()
                        .help("Troubleshooting actions")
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
                        summary: "Blocks private browsing windows via enterprise policy in Chrome, Edge, Brave, and Firefox.",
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
                        summary: "Sets Chromium ProxyMode=direct and Firefox Proxy.Mode=none (locked) so VPN/proxy extensions and PAC scripts cannot tunnel traffic around CoreVeto.",
                        howToUse: "Recommended ON unless you specifically need a custom corporate HTTP proxy.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Block Internal Browser Escape Pages",
                    subtitle: "Chrome, Edge, Brave & Firefox only (blocks chrome://flags, about:config & CLI bypass flags; does not apply to Safari).",
                    isOn: Binding(
                        get: { bh.blockInternalBrowserEscapeRoutes },
                        set: { value in Task { await viewModel.submit(.setBlockInternalBrowserEscapeRoutes(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Block Internal Escape Pages",
                        summary: "Blocks chrome://flags, chrome://extensions, edge://settings, Firefox about:config/Safe Mode, and extension-override CLI flags.",
                        howToUse: "Applies to Chrome, Edge, Brave, and Firefox only. Safari has no enterprise policy for internal pages.",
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

                PolicyToggleRow(
                    title: "Disable Browser History Deletion",
                    subtitle: "Prevents clearing browsing history in Chrome, Edge, Brave, and Firefox.",
                    isOn: Binding(
                        get: { bh.disableHistoryDeletion },
                        set: { value in Task { await viewModel.submit(.setDisableHistoryDeletion(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Disable History Deletion",
                        summary: "Sets AllowDeletingBrowserHistory=false (Chromium) and DisableForgetButton=true with locked history prefs (Firefox).",
                        howToUse: "Optional accountability lock.",
                        cooldownNote: "Standard cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Disable Browser Developer Tools",
                    subtitle: "Blocks DevTools, DOM/extension inspector, and remote debugging flags.",
                    isOn: Binding(
                        get: { bh.disableDeveloperTools },
                        set: { value in Task { await viewModel.submit(.setDisableDeveloperTools(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Disable Developer Tools",
                        summary: "Disables DevTools (Inspector/Console/Network) in Chrome, Edge, Brave, and Firefox.",
                        howToUse: "Leave OFF if you do web development.",
                        cooldownNote: "Standard cooldown to disable."
                    )
                )

                PolicyToggleRow(
                    title: "Block .dmg & .pkg Installer Downloads",
                    subtitle: "Blocks downloading macOS .dmg and .pkg installers inside allowed browsers.",
                    isOn: Binding(
                        get: { bh.blockInstallerDownloads },
                        set: { value in Task { await viewModel.submit(.setBlockInstallerDownloads(value)) } }
                    ),
                    help: PolicyHelpContent(
                        title: "Block Installer Downloads",
                        summary: "Prevents downloading new macOS installer packages (.dmg / .pkg) through Chrome, Edge, Brave, Firefox, and Safari URL filtering.",
                        howToUse: "Optional strict lock to prevent sideloading new apps or browsers.",
                        cooldownNote: "Critical cooldown to disable."
                    )
                )

                if bh.allowSafari {
                    PolicyToggleRow(
                        title: "Block iCloud Private Relay",
                        subtitle: "Prevents Safari Private Relay from tunneling past your DNS filter.",
                        isOn: Binding(
                            get: { bh.blockICloudPrivateRelay },
                            set: { value in Task { await viewModel.submit(.setBlockICloudPrivateRelay(value)) } }
                        ),
                        help: PolicyHelpContent(
                            title: "Block iCloud Private Relay",
                            summary: "Sinkholes Apple Private Relay canary domains so Safari cannot tunnel DNS/traffic past CoreVeto.",
                            howToUse: "Recommended ON while Safari is allowed.",
                            cooldownNote: "Critical cooldown to disable."
                        )
                    )
                }

                ClickableDisclosureGroup(isExpanded: $showProtectionDetails) {
                    VStack(alignment: .leading, spacing: 5) {
                        detailRow(
                            title: "Chrome, Edge & Brave (Managed Preferences)",
                            detail: "Written to /Library/Managed Preferences/com.{google.Chrome,microsoft.Edge,brave.Browser}.plist (plus static locks in coreguard-browsers.mobileconfig when installed)."
                        )
                        detailRow(
                            title: "Firefox (policies.json)",
                            detail: "Written to /Applications/Firefox.app/Contents/Resources/distribution/policies.json."
                        )
                        detailRow(
                            title: "Safari (Runtime & DNS)",
                            detail: "Apple does not expose enterprise policies for Safari extensions, incognito, or internal pages. CoreVeto enforces Safari via URL/keyword scanning, system DoH, /etc/hosts, PF firewall, and Private Relay canary blocking."
                        )
                    }
                    .padding(.leading, 8)
                } label: {
                    Text("How these locks are enforced")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 4)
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

    private func shortName(for kind: ManagedBrowserKind) -> String {
        switch kind {
        case .chrome: return "Chrome"
        case .edge: return "Edge"
        case .brave: return "Brave"
        case .firefox: return "Firefox"
        }
    }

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

    private func activateSafariOnlyMode() async {
        await viewModel.submit(.setAllowedManagedBrowsers([]))
        if !viewModel.configuration.browserHardening.allowSafari {
            await viewModel.submit(.setAllowSafari(true))
        }
        if !viewModel.configuration.browserHardening.isFullUnmanagedBrowserBlockActive {
            await viewModel.submit(.setBlockUnmanagedBrowsersBundle(true))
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
        switch parsed.store {
        case .builtInPreset:
            let name = parsed.friendlyName ?? parsed.normalizedRule
            return "Multi-browser preset: \(name) — auto-maps the right ID per browser"
        case .chromeWebStore:
            let id = parsed.extensionID ?? ""
            let short = id.count > 12 ? "\(id.prefix(8))…" : id
            return "Chrome Web Store (\(short)) — installs on Chrome, Brave & Edge"
        case .edgeAddons:
            let id = parsed.extensionID ?? ""
            let short = id.count > 12 ? "\(id.prefix(8))…" : id
            return "Edge Add-ons only (\(short)) — tip: paste the Chrome Web Store URL instead to cover Chrome, Brave & Edge"
        case .firefoxAddons:
            return "Firefox Add-on (\(parsed.extensionID ?? parsed.normalizedRule)) — installs on Firefox"
        case .custom:
            if let id = parsed.extensionID, BrowserExtensionParser.isValidChromiumExtensionID(id) {
                let short = id.count > 12 ? "\(id.prefix(8))…" : id
                return "Chromium ID (\(short)) — installs via Chrome Web Store on Chrome, Brave & Edge"
            }
            return "Custom rule: \(parsed.normalizedRule)"
        }
    }

    private func addExtension() {
        let ext = newExtension.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ext.isEmpty else { return }
        let normalized = BrowserExtensionParser.parse(ext)?.normalizedRule ?? ext
        lastAddedExtensionLabel = BrowserExtensionParser.displayLabel(for: normalized)
        newExtension = ""
        Task { await viewModel.submit(.addForcedExtensions([normalized])) }
    }

    // MARK: - Companion Extension, Distractions & Element Rules (Single Home)

    private var companionDistractionsAndMediaSection: some View {
        let bh = viewModel.configuration.browserHardening
        let activePresets = bh.distractionRemovalPresets
        let groups: [String] = ["YouTube", "Social Feeds"]
        let companionIDTrimmed = companionIDInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let savedIDTrimmed = bh.companionExtensionID.trimmingCharacters(in: .whitespacesAndNewlines)
        let idRecognized = BrowserExtensionParser.isValidChromiumExtensionID(savedIDTrimmed.lowercased())
            || BrowserExtensionParser.knownFirefoxExtensionID(for: savedIDTrimmed) != nil

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "Distractions, Media & Element Rules",
                    systemImage: "sparkles.rectangle.stack",
                    help: PolicyHelpContent(
                        title: "Companion Extension, Distractions & Element Rules",
                        summary: "Hide algorithmic feeds, Shorts, Reels, and sidebars while keeping Search and DMs usable, and configure per-site media/CSS rules for the CoreVeto MV3 companion extension.",
                        howToUse: "URL-path presets block immediately with zero extensions. DOM hiding, media rules, and block page styling are pushed automatically via 3rdparty managed policy to the CoreVeto extension.",
                        cooldownNote: "Loosening or removing blocking rules follows cooldown."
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

                Divider()

                VStack(alignment: .leading, spacing: 10) {
                    Text("Per-Site Media & Element Rules")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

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
                }

                Divider()

                ClickableDisclosureGroup(isExpanded: $showCompanionOptions) {
                    VStack(alignment: .leading, spacing: 10) {
                        VStack(alignment: .leading, spacing: 4) {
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

                        VStack(alignment: .leading, spacing: 6) {
                            Text("Companion Extension ID Override")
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
                    }
                    .padding(.top, 6)
                } label: {
                    Text("Block Page Style & Companion Extension ID (Advanced)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 2)
        }
    }
}

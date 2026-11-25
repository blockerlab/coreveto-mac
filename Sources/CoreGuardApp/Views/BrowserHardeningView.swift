import AppKit
import CorePolicy
import SwiftUI

struct BrowserHardeningView: View {
    @Bindable var viewModel: CoreGuardViewModel
    @State private var newExtension: String = ""
    @State private var newBrowserName: String = ""
    @State private var installedEmbeddedApps: [InstalledApplicationInfo] = []
    @State private var showEmbeddedAppsPreview: Bool = false

    private static let recommendedExtensions = ["uBlock Origin", "uBlock Origin Lite", "Plucky Lite"]
    private static let singleBrowserButtonOrder: [(kind: ManagedBrowserKind, label: String)] = [
        (.edge, "Edge Only"),
        (.chrome, "Chrome Only"),
        (.brave, "Brave Only"),
        (.firefox, "Firefox Only"),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Browser Hardening & Media Controls")
                    .font(.title2.bold())

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        PolicySectionHeader(
                            "Native Browser Enterprise Policies",
                            systemImage: "safari.fill",
                            help: PolicyHelpContent(
                                title: "Native Browser Enterprise Policies",
                                summary: "Automatically writes official enterprise policies for Google Chrome, Microsoft Edge, Brave Browser, and Mozilla Firefox whenever any rule below is enabled.",
                                howToUse: "Enable any restriction, forced extension, or SafeSearch/YouTube rule below — enterprise policy writing activates automatically. Restart an already-open browser once if needed.",
                                cooldownNote: "Pausing active managed policies waits out Critical Minimum Delay."
                            )
                        )

                        singleBrowserAndAllowedBrowsersSection

                        Divider()

                        HStack(spacing: 10) {
                            let managedActive = viewModel.configuration.browserHardening.managedBrowsersEnabled
                            Image(systemName: managedActive ? "checkmark.seal.fill" : "circle.dashed")
                                .foregroundStyle(managedActive ? .green : .secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(
                                    managedActive
                                        ? "Managed Browser Policies Active Automatically"
                                        : "Managed Browser Policies Activate Automatically"
                                )
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(managedActive ? .green : .primary)
                                Text(
                                    managedActive
                                        ? "Enterprise policies are actively written whenever browser, extension, SafeSearch, or domain rules are enabled."
                                        : "Enabling any browser hardening, extension, YouTube, or SafeSearch rule below automatically turns enterprise enforcement ON."
                                )
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if managedActive {
                                Button("Pause (Cooldown)") {
                                    Task { await viewModel.submit(.setManagedBrowsersEnabled(false)) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                        .padding(8)
                        .background(
                            (viewModel.configuration.browserHardening.managedBrowsersEnabled ? Color.green : Color.secondary)
                                .opacity(0.08)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        PolicyToggleRow(
                            title: "Disable Incognito / Private Browsing (Critical Shield)",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.disableIncognito },
                                set: { value in Task { await viewModel.submit(.setDisableIncognito(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Disable Incognito / Private Browsing",
                                summary: "Removes Incognito, InPrivate, and Private Window options so extensions and history stay active.",
                                howToUse: "Turn ON so content blockers and extensions remain active in all browser windows.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Disable Guest Mode & Creating New Unmanaged Browser Profiles (Critical Shield)",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.disableGuestAndProfileCreation },
                                set: { value in Task { await viewModel.submit(.setDisableGuestAndProfileCreation(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Disable Guest & New Profiles",
                                summary: "Blocks Guest sessions and prevents adding extra browser user profiles that could skip forced extensions.",
                                howToUse: "Keep ON so browsing stays in your existing managed browser profile.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Disable Browser History Deletion",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.disableHistoryDeletion },
                                set: { value in Task { await viewModel.submit(.setDisableHistoryDeletion(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Disable History Deletion",
                                summary: "Prevents clearing browsing history and disables Firefox's Forget button / sanitize-on-shutdown.",
                                howToUse: "Toggle ON for accountability when keeping persistent browsing history.",
                                cooldownNote: "Standard Shield — turning OFF waits out Standard Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Disable Browser Developer Tools (Prevents DOM & Extension Inspection)",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.disableDeveloperTools },
                                set: { value in Task { await viewModel.submit(.setDisableDeveloperTools(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Disable Developer Tools",
                                summary: "Disables DevTools / Inspect Element across managed Chromium browsers and Firefox.",
                                howToUse: "Turn ON unless you actively need web inspector tools for coding/debugging.",
                                cooldownNote: "Standard Shield — turning OFF waits out Standard Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Force Browser DNS-over-HTTPS (DoH) (Critical Shield)",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.forceBrowserDoH },
                                set: { value in Task { await viewModel.submit(.setForceBrowserDoH(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Force Browser DoH",
                                summary: "Locks Chrome, Edge, Brave, and Firefox to your chosen Filtering DNS-over-HTTPS URL so browsers cannot switch to unfiltered resolvers.",
                                howToUse: "Use alongside DNS Enforcement in DNS Presets for consistent browser + OS filtering.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                        Divider()
                        PolicyToggleRow(
                            title: "Text-Only / No-Images Mode (Blocks Browser Images Except Allowed Domains)",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.textOnlyNoImagesMode },
                                set: { value in Task { await viewModel.submit(.setTextOnlyNoImagesMode(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Text-Only / No-Images Mode",
                                summary: "Sets browser image loading to Blocked by default across Chrome, Edge, Brave, and Firefox.",
                                howToUse: "Turn ON for distraction-free reading or strict visual filtering. Add trusted sites in DNS Presets -> Allowed Domains to allow images only on specific domains.",
                                cooldownNote: "Standard Shield — turning OFF waits out Standard Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Block Internal Browser Configuration & Extension Pages",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.blockInternalBrowserEscapeRoutes },
                                set: { value in Task { await viewModel.submit(.setBlockInternalBrowserEscapeRoutes(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Block Internal Browser Configuration Pages",
                                summary: "Blocks browser extension management, experimental flags, and profile reset pages inside Chrome, Edge, Brave, and Firefox.",
                                howToUse: "Turn ON so extensions and security preferences cannot be inspected or tinkered with via internal browser pages.",
                                cooldownNote: "Critical Shield — disabling waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Block Disk Image & Package Installer Downloads in Managed Browsers",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.blockInstallerDownloads },
                                set: { value in Task { await viewModel.submit(.setBlockInstallerDownloads(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Block Installer Downloads",
                                summary: "Blocks macOS disk image and installer package downloads inside Chrome, Edge, Brave, and Firefox.",
                                howToUse: "Combine with New-App Guard to stop downloading new browsers or installers altogether while locked.",
                                cooldownNote: "Critical Shield — disabling waits out Critical Minimum Delay."
                            )
                        )
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                Text("YouTube Restricted Mode")
                                    .font(.subheadline.weight(.medium))
                                PolicyHelpButton(
                                    content: PolicyHelpContent(
                                        title: "YouTube Restricted Mode",
                                        summary: "Sets Chromium `ForceYouTubeRestrict` to Unrestricted, Moderate (1 — hides comments), or Strict (2 — filters many videos and hides comments).",
                                        howToUse: "Choose Moderate for everyday SafeSearch + comment hiding, or Strict for maximum filtering. Choose Unrestricted to allow normal YouTube videos and comments.",
                                        cooldownNote: "Standard Shield — lowering strictness waits out Standard Delay."
                                    )
                                )
                                Spacer()
                                Picker(
                                    "YouTube Restricted Mode",
                                    selection: Binding(
                                        get: { viewModel.configuration.browserHardening.youtubeMode },
                                        set: { mode in Task { await viewModel.submit(.setYouTubeMode(mode)) } }
                                    )
                                ) {
                                    ForEach(YouTubeRestrictionMode.allCases) { mode in
                                        Text(mode.displayName).tag(mode)
                                    }
                                }
                                .labelsHidden()
                                .pickerStyle(.menu)
                                .frame(maxWidth: 320)
                            }
                            if viewModel.configuration.browserHardening.youtubeMode == .strict {
                                Label(
                                    "Warning: Strict Mode blocks many normal/educational videos and hides all comments.",
                                    systemImage: "exclamationmark.triangle.fill"
                                )
                                .font(.caption)
                                .foregroundStyle(.orange)
                            }
                        }
                        PolicyToggleRow(
                            title: "Lock SafeSearch Opt-Out URL Parameters (`safe=off`, `kp=-1`, `adlt=off`)",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.lockSafeSearchURLParameters },
                                set: { value in Task { await viewModel.submit(.setLockSafeSearchURLParameters(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Lock SafeSearch URL Parameters",
                                summary: "Blocks search queries containing opt-out flags (`safe=off`, `adlt=off`, `kp=-1/-2`, `safesearch=off`) across major search engines.",
                                howToUse: "Enable alongside SafeSearch Enforcement for multi-engine protection.",
                                cooldownNote: "Standard Shield — turning OFF waits out Standard Delay."
                            )
                        )
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Forced Extensions (\(viewModel.configuration.browserHardening.forceExtensions.count))",
                            systemImage: "puzzlepiece.extension",
                            help: PolicyHelpContent(
                                title: "Forced Browser Extensions",
                                summary: "Locks listed extensions as administrator-required so they install automatically and cannot be disabled or removed inside the browser.",
                                howToUse: "Click '+ uBlock Origin' or enter an extension store ID / 'id;updateURL'. Removing a forced extension requires a cooldown.",
                                cooldownNote: "Removing extensions waits out Standard Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Block Unapproved Extensions (Allow Forced Extensions Only)",
                            subtitle: "Blocks installing non-forced extensions (such as proxies or bypass tools) across Chrome, Edge, Brave, and Firefox while keeping forced extensions active.",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.blockUnapprovedExtensions },
                                set: { value in Task { await viewModel.submit(.setBlockUnapprovedExtensions(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Block Unapproved Extensions",
                                summary: "Applies a wildcard extension blocklist across Chrome, Edge, Brave, and Firefox so only the forced extensions listed below can run.",
                                howToUse: "Force your required content blocker first, then turn this ON to prevent installing proxy, VPN, or bypass extensions.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )

                        PolicyToggleRow(
                            title: "Protect Forced Extension Settings on Disk (Critical Shield)",
                            subtitle: "Applies append-only protection to forced Chrome, Edge, and Brave extension storage folders when they exist on disk so filter rules and timers cannot be wiped.",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.protectForcedExtensionSettingsOnDisk },
                                set: { value in Task { await viewModel.submit(.setProtectForcedExtensionSettingsOnDisk(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Protect Forced Extension Settings on Disk",
                                summary: "Uses CoreGuard's Append-Only folder lock on existing Chromium/Edge/Brave extension data directories matching your forced extensions.",
                                howToUse: "Enable after adding content-blocking extensions below and installing/opening your browser once so its extension settings folder exists.",
                                cooldownNote: "Critical Shield — unlocking waits out Critical Minimum Delay."
                            )
                        )

                        Divider()

                        HStack(spacing: 8) {
                            Text("Quick add:")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            ForEach(Self.recommendedExtensions, id: \.self) { ext in
                                let alreadyForced = viewModel.configuration.browserHardening.forceExtensions.contains(ext)
                                Button(ext == "Plucky Lite" ? "+ Plucky Lite (Edge)" : "+ \(ext)") {
                                    Task { await viewModel.submit(.addForcedExtensions([ext])) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(alreadyForced)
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

                        if let parsed = BrowserExtensionParser.parse(newExtension),
                           parsed.extensionID != nil
                        {
                            HStack(spacing: 6) {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.caption)
                                    .foregroundStyle(.blue)
                                Text(extensionPreviewText(for: parsed))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        ForEach(viewModel.configuration.browserHardening.forceExtensions.sorted(), id: \.self) { ext in
                            HStack {
                                Text(ext)
                                Spacer()
                                Button("Remove", role: .destructive) {
                                    Task { await viewModel.submit(.removeForcedExtensions([ext])) }
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Unmanaged Browser Watchdog (\(viewModel.configuration.browserHardening.blockedBrowserNames.count))",
                            systemImage: "eye.trianglebadge.exclamationmark",
                            help: PolicyHelpContent(
                                title: "Unmanaged Browser Watchdog",
                                summary: "System-level enforcement monitor running continuously in the CoreGuard Background Service to close browsers that do not support managed policies.",
                                howToUse: "Only Chrome, Microsoft Edge, Brave, and Firefox are managed browsers. Keep unmanaged browsers blocked so SafeSearch, extensions, and filtering DNS remain enforced across all browsing.",
                                cooldownNote: "Disabling browser blocks waits out Critical Minimum Delay."
                            )
                        )

                        PolicyToggleRow(
                            title: "Block & Terminate Known Unmanaged Browsers (Critical Shield)",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.blockUnmanagedBrowsers },
                                set: { value in Task { await viewModel.submit(.setBlockUnmanagedBrowsers(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Block Known Unmanaged Browsers",
                                summary: "Terminates listed alternative/privacy browsers (Tor Browser, Opera GX, Zen, Nightly/Beta builds, etc.).",
                                howToUse: "Keep ON and add any extra browser name below if needed.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Auto-Detect Newly Downloaded / Unknown Browsers (HTTP/HTTPS Handlers) (Critical Shield)",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.autoDetectHeuristicBrowsers },
                                set: { value in Task { await viewModel.submit(.setAutoDetectHeuristicBrowsers(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Heuristic Browser Auto-Detection",
                                summary: "Automatically detects and closes any macOS or Apple Silicon iOS/iPadOS wrapped app whose bundle registers HTTP/HTTPS URL schemes or embeds a browser engine framework, unless it is an allowed managed browser or Safari (when allowed).",
                                howToUse: "Turn ON to stop newly downloaded, Mac App Store iOS-on-Mac, or renamed browsers without needing to know their names in advance.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Allow Safari (Disable to Require Managed Browsers Only)",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.allowSafari },
                                set: { value in Task { await viewModel.submit(.setAllowSafari(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Allow Safari",
                                summary: "Permits Apple Safari to run. Protected by the System DNS profile, system-wide domain blocking, and (when Accessibility permission is granted) CoreGuard's Safari Active URL Guard for URL substrings, installers, and SafeSearch parameters.",
                                howToUse: "Leave ON if you use Safari alongside CoreGuard's System DNS profile and Accessibility permission; turn OFF to restrict browsing strictly to Chrome, Edge, Brave, or Firefox.",
                                cooldownNote: "Re-allowing Safari after blocking waits out Critical Minimum Delay."
                            )
                        )
                        if viewModel.configuration.browserHardening.allowSafari {
                            PolicyToggleRow(
                                title: "Block iCloud Private Relay Traffic Proxy",
                                isOn: Binding(
                                    get: { viewModel.configuration.browserHardening.blockICloudPrivateRelay },
                                    set: { value in Task { await viewModel.submit(.setBlockICloudPrivateRelay(value)) } }
                                ),
                                help: PolicyHelpContent(
                                    title: "Block iCloud Private Relay (Opt-In)",
                                    summary: "Disables Safari Private Relay tunneling via system-wide domain blocking so local DNS and domain filtering remain active.",
                                    howToUse: "Only affects Safari's Private Relay traffic proxy. Does NOT affect iCloud Drive, Photos, Apple Mail, Find My, or Apple ID sign-in. Pairs best with Strict Network Firewall.",
                                    cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                                )
                            )
                        }
                        PolicyToggleRow(
                            title: "Block Unapproved Embedded Web-Engine Apps (Optional — Strict Mode)",
                            subtitle: "Optional strict mode: terminates third-party desktop apps that bundle Electron, CEF, NW.js, or QtWebEngine unless approved below or protected. Preview affected apps first.",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.blockEmbeddedWebViewApps },
                                set: { value in Task { await viewModel.submit(.setBlockEmbeddedWebViewApps(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Block Embedded Web-Engine Apps",
                                summary: "Terminates non-system desktop apps built on Electron, Chromium Embedded Framework, NW.js, or QtWebEngine unless explicitly approved.",
                                howToUse: "Preview installed apps affected by this rule right below and pre-approve any coding or chat apps you need (e.g. VS Code, Slack) before turning ON.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )

                        embeddedWebEnginePreviewDisclosure

                        HStack {
                            TextField("Add unmanaged browser process name", text: $newBrowserName)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(addBrowser)
                            Button("Add Browser", action: addBrowser)
                                .buttonStyle(.borderedProminent)
                                .disabled(newBrowserName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            Button("Choose Unmanaged Browser .app...") {
                                chooseUnmanagedBrowserApp()
                            }
                            .buttonStyle(.bordered)
                        }

                        ForEach(viewModel.configuration.browserHardening.blockedBrowserNames.sorted(), id: \.self) { name in
                            HStack {
                                Text(name)
                                    .font(.body.monospaced())
                                Spacer()
                                Button("Allow", role: .destructive) {
                                    Task { await viewModel.submit(.removeBlockedBrowserNames([name])) }
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                SystemProfileStatusCard(
                    viewModel: viewModel,
                    kind: .browsers,
                    title: "Managed Browsers Enterprise Lock Profile",
                    subtitle: "Locks structural policies in Chrome, Edge, and Brave directly in macOS System Settings."
                )
            }
            .padding()
        }
        .onAppear {
            if installedEmbeddedApps.isEmpty {
                loadInstalledEmbeddedApps()
            }
            if viewModel.configuration.browserHardening.hasAnyManagedBrowserRule,
               !viewModel.configuration.browserHardening.managedBrowsersEnabled
            {
                Task { await viewModel.submit(.setManagedBrowsersEnabled(true)) }
            }
        }
    }

    private var singleBrowserAndAllowedBrowsersSection: some View {
        let hardening = viewModel.configuration.browserHardening
        let allowed = hardening.allowedManagedBrowsers
        let statusText: String
        let statusColor: Color
        if hardening.isSingleBrowserMode, let only = allowed.first {
            statusText = "Single-Browser Mode: \(only.displayName)"
            statusColor = .green
        } else if allowed.count == 1, let only = allowed.first {
            statusText = "\(only.displayName) + Safari"
            statusColor = .blue
        } else {
            statusText = "\(allowed.count)/\(ManagedBrowserKind.allCases.count) Managed Browsers Allowed"
            statusColor = allowed.count < ManagedBrowserKind.allCases.count ? .blue : .secondary
        }

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("Allowed Managed Browsers & Single-Browser Mode")
                    .font(.subheadline.weight(.semibold))
                Text(statusText)
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(statusColor.opacity(0.15))
                    .foregroundStyle(statusColor)
                    .clipShape(Capsule())
                Spacer()
            }

            HStack(spacing: 6) {
                let allSelected = allowed.count == ManagedBrowserKind.allCases.count
                if allSelected {
                    Button("All 4 Browsers") {
                        Task { await viewModel.submit(.setAllowedManagedBrowsers(Set(ManagedBrowserKind.allCases))) }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                } else {
                    Button("All 4 Browsers") {
                        Task { await viewModel.submit(.setAllowedManagedBrowsers(Set(ManagedBrowserKind.allCases))) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                ForEach(Self.singleBrowserButtonOrder, id: \.kind) { item in
                    let isThisSingleMode = allowed == [item.kind] && !hardening.allowSafari && hardening.blockUnmanagedBrowsers
                    if isThisSingleMode {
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

            LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), spacing: 8)], alignment: .leading, spacing: 6) {
                ForEach(ManagedBrowserKind.allCases) { kind in
                    Toggle(
                        kind.displayName,
                        isOn: Binding(
                            get: { allowed.contains(kind) },
                            set: { enabled in
                                var next = allowed
                                if enabled {
                                    next.insert(kind)
                                } else {
                                    next.remove(kind)
                                }
                                Task { await viewModel.submit(.setAllowedManagedBrowsers(next)) }
                            }
                        )
                    )
                }
            }

            Text("Removing a browser or activating Single-Browser Mode applies immediately; re-adding an excluded browser waits out the Critical Shield cooldown.")
                .font(.caption)
                .foregroundStyle(.secondary)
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

    private func activateSingleBrowserMode(_ kind: ManagedBrowserKind) async {
        await viewModel.submit(.setAllowedManagedBrowsers([kind]))
        if viewModel.configuration.browserHardening.allowSafari {
            await viewModel.submit(.setAllowSafari(false))
        }
        if !viewModel.configuration.browserHardening.blockUnmanagedBrowsers {
            await viewModel.submit(.setBlockUnmanagedBrowsers(true))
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

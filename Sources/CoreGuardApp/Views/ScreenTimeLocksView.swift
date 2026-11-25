import CorePolicy
import SwiftUI

struct ScreenTimeLocksView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var expandedContentPrivacy: Bool = true
    @State private var expandedUsageSchedules: Bool = true
    @State private var expandedCommSafety: Bool = true
    @State private var expandedAppleAccount: Bool = false

    @State private var expandedRecommendedSettings: Bool = true
    @State private var expandedSettingsSecurity: Bool = false
    @State private var expandedSettingsSharing: Bool = false

    private static let keyRecommendedScreenTimeIDs: Set<String> = [
        "app & website activity",
        "content & privacy",
        "web content",
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Screen Time & System Locks")
                    .font(.title2.bold())

                masterShieldCard
                screenTimeGuardCard
                systemSettingsTreeCard
                elementPickerShortcutCard
            }
            .padding()
        }
    }

    private var masterShieldCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "Settings Protection & Critical Self-Protection",
                    systemImage: "switch.2",
                    help: PolicyHelpContent(
                        title: "Surgical System Settings & Switch Guard",
                        summary: "Locks individual switches to ON or OFF, locks option pickers, or blocks sensitive System Settings panes while keeping everything else in System Settings browsable.",
                        howToUse: "Enable the guard below, then lock Screen Time or System Settings items. Turning off CoreGuard's own permissions stays blocked automatically while restrictions are active.",
                        cooldownNote: "Adding or tightening rules applies immediately; unlocking waits out Critical Minimum Delay."
                    )
                )

                PolicyToggleRow(
                    title: "Enable System Settings & Element Guard While Shielded (Critical Shield)",
                    isOn: Binding(
                        get: { viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked },
                        set: { enabled in
                            Task { await viewModel.submit(.setProtectSensitiveSettingsPanes(enabled)) }
                        }
                    ),
                    help: PolicyHelpContent(
                        title: "Master Settings & Element Guard",
                        summary: "Activates CoreGuard's switch, option, button, and settings pane protector whenever shields are active.",
                        howToUse: "Keep ON so CoreGuard's own permissions and your locked switches, options, and panes below are enforced.",
                        cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                    )
                )

                SettingsAccessibilityStatusStrip(viewModel: viewModel, style: .detailed)

                VStack(alignment: .leading, spacing: 4) {
                    Label("Automatic Critical Self-Protection", systemImage: "lock.shield.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.green)
                    Text("Whenever restrictions are active, CoreGuard automatically keeps its own Accessibility, Full Disk Access, App Management, and Background Activity toggles locked ON while leaving other apps and normal Terminal installs unrestricted.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.green.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            .padding(.vertical, 4)
        }
    }

    private var screenTimeGuardCard: some View {
        let adminAntiTamperActive = viewModel.configuration.shields.systemTimeAndAuthProtectionEnabled
            && viewModel.configuration.shields.daemonProtectionEnabled
        let recommendedEncoded = ShieldProtectionPolicy.screenTimePresetItems
            .filter { $0.id != "apple account sign out" && $0.id != "store, web, siri & game center content" }
            .map(\.encodedRule)
        let allRecommendedLocked = recommendedEncoded.allSatisfy {
            viewModel.configuration.shields.blockedSettingsItems.contains($0)
        }
        let knownIDs: Set<String> = [
            "app & website activity",
            "content & privacy",
            "web content",
            "store, web, siri & game center content",
            "preference restrictions",
            "downtime",
            "app limits",
            "always allowed",
            "communication limits",
            "communication safety",
            "screen distance",
            "apple account sign out",
        ]
        let extraItems = ShieldProtectionPolicy.screenTimePresetItems.filter { !knownIDs.contains($0.id) }

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 10) {
                    PolicySectionHeader(
                        "Screen Time Protection Tree",
                        systemImage: "hourglass.badge.plus",
                        help: PolicyHelpContent(
                            title: "Admin-Friendly Screen Time Protection Tree",
                            summary: "Lets you keep your macOS Administrator account and lock Screen Time settings independently by category, including Content & Privacy and Safari Limit Adult Websites, with 0ms pre-click enforcement.",
                            howToUse: "1) Turn on macOS Screen Time in System Settings.\n2) Expand any category below and lock individual switches, options, or sub-panes (or click 'Lock All Recommended').\n3) Locking a child setting automatically locks the parent master switches above it.",
                            cooldownNote: "Locking applies immediately; unlocking waits out Critical Minimum Delay."
                        )
                    )
                    Spacer()

                    Button(viewModel.isApplyingScreenTimeSettings ? "Applying..." : "Apply & Verify Now") {
                        Task { await viewModel.applyLockedScreenTimeSettingsNow() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(
                        viewModel.isApplyingScreenTimeSettings
                            || !viewModel.accessibilityGranted
                            || !viewModel.configuration.shields.hasActiveScreenTimeLocks
                    )

                    Button("Open Screen Time Settings") {
                        viewModel.openScreenTimeSettings()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("Scan Live Tree") {
                        viewModel.scanOpenScreenTimeTree()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!viewModel.accessibilityGranted)

                    Button(allRecommendedLocked ? "Recommended Locked ✓" : "Lock All Recommended") {
                        Task {
                            if !viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked {
                                await viewModel.submit(.setProtectSensitiveSettingsPanes(true))
                            }
                            await viewModel.submit(.addBlockedSettingsItems(recommendedEncoded))
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(allRecommendedLocked && viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked)
                }

                HStack(spacing: 10) {
                    Image(systemName: adminAntiTamperActive ? "checkmark.shield.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(adminAntiTamperActive ? Color.green : Color.orange)
                    Text(
                        adminAntiTamperActive
                            ? "System-Level Screen Time Protection Active"
                            : "System-Level Screen Time Protection is off — enable it for full background enforcement."
                    )
                    .font(.caption)
                    .foregroundStyle(adminAntiTamperActive ? Color.secondary : Color.orange)

                    Spacer()

                    if !adminAntiTamperActive {
                        Button("Enable System Protection") {
                            Task {
                                if !viewModel.configuration.shields.daemonProtectionEnabled {
                                    await viewModel.submit(.setDaemonProtectionEnabled(true))
                                }
                                if !viewModel.configuration.shields.systemTimeAndAuthProtectionEnabled {
                                    await viewModel.submit(.setSystemTimeAndAuthProtectionEnabled(true))
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                    }
                }

                Divider()

                if let activityItem = screenTimePresetItem(id: "app & website activity") {
                    screenTimePresetRow(activityItem)
                    Divider()
                }

                treeDisclosureGroup(
                    title: "Content & Privacy",
                    systemImage: "hand.raised.fill",
                    isExpanded: $expandedContentPrivacy,
                    ids: [
                        "content & privacy",
                        "web content",
                        "store, web, siri & game center content",
                        "preference restrictions",
                    ]
                )

                Divider()

                treeDisclosureGroup(
                    title: "Usage & Schedules",
                    systemImage: "clock.badge.checkmark.fill",
                    isExpanded: $expandedUsageSchedules,
                    ids: ["downtime", "app limits", "always allowed"]
                )

                Divider()

                treeDisclosureGroup(
                    title: "Communication & Safety",
                    systemImage: "message.badge.filled.fill",
                    isExpanded: $expandedCommSafety,
                    ids: ["communication limits", "communication safety", "screen distance"]
                )

                Divider()

                treeDisclosureGroup(
                    title: "Apple Account",
                    systemImage: "person.crop.circle.badge.checkmark",
                    isExpanded: $expandedAppleAccount,
                    ids: ["apple account sign out"]
                )

                if !extraItems.isEmpty {
                    Divider()
                    ForEach(extraItems) { item in
                        screenTimePresetRow(item)
                        if item.id != extraItems.last?.id {
                            Divider()
                        }
                    }
                }

                if !viewModel.discoveredScreenTimeControls.isEmpty {
                    Divider()
                    liveDiscoveredControlsSection
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var liveDiscoveredControlsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label(
                    "Live Discovered Controls from System Settings (\(viewModel.discoveredScreenTimeControls.count))",
                    systemImage: "sparkles"
                )
                .font(.subheadline.weight(.semibold))
                Spacer()
                Button("Clear") {
                    viewModel.clearDiscoveredScreenTimeControls()
                }
                .buttonStyle(.borderless)
                .font(.caption)
            }
            Text("Extracted directly from the open System Settings window regardless of macOS version:")
                .font(.caption)
                .foregroundStyle(.secondary)

            ForEach(viewModel.discoveredScreenTimeControls) { control in
                let isLocked = viewModel.configuration.shields.blockedSettingsItems.contains(control.encodedRule)
                HStack(alignment: .center, spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(control.title)
                                .font(.subheadline.weight(.medium))
                            SettingsBadgePill(text: control.roleDescription, color: .secondary)
                            if control.isRecommended {
                                SettingsBadgePill(text: "Recommended", color: .indigo)
                            }
                            if let on = control.isSwitchOn {
                                SettingsBadgePill(text: on ? "Currently ON" : "Currently OFF", color: on ? .green : .orange)
                            } else if let val = control.currentValue, !val.isEmpty {
                                SettingsBadgePill(text: val, color: .blue)
                            }
                        }
                        if let reason = control.recommendationReason {
                            Text(reason)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    SettingsRuleActionControls(
                        viewModel: viewModel,
                        encodedRule: control.encodedRule,
                        isLocked: isLocked,
                        unlockedButtonLabel: SettingsRuleDisplayHelpers.unlockActionLabel(for: control.suggestedMode)
                    )
                }
                if control.id != viewModel.discoveredScreenTimeControls.last?.id {
                    Divider()
                }
            }
        }
        .padding(10)
        .background(Color.accentColor.opacity(0.06))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var systemSettingsTreeCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "System Settings Protection Tree",
                    systemImage: "gearshape.2.fill",
                    help: PolicyHelpContent(
                        title: "Recommended & Optional System Settings Locks",
                        summary: "Organizes core macOS switches and whole-pane blocks into Recommended system locks and Optional extra locks. Device Management / Profiles is off by default because CoreGuard profiles are already password-protected.",
                        howToUse: "Recommended locks prevent clock/account/sharing tampering. Expand Optional categories only if you want extra whole-pane locks.",
                        cooldownNote: "Adding or tightening rules applies immediately; loosening waits out Critical Minimum Delay."
                    )
                )

                DisclosureGroup(isExpanded: $expandedRecommendedSettings) {
                    VStack(alignment: .leading, spacing: 8) {
                        presetSwitchList(ids: ["set time and date automatically"])
                        Text("Recommended: Keeps network time sync locked ON while allowing you to open and browse Date & Time normally.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Divider()
                        presetPaneList(ids: ["users & groups", "startup disk", "sharing"])
                        Divider()
                        Text("Optional Whole-Pane Date & Time Lock (only enable if you also want to block opening Date & Time completely)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        presetPaneList(ids: ["date & time"])
                    }
                    .padding(.top, 6)
                    .padding(.leading, 12)
                } label: {
                    HStack(spacing: 8) {
                        Label("Recommended System Locks", systemImage: "checkmark.seal.fill")
                            .font(.subheadline.weight(.semibold))
                        SettingsBadgePill(text: "Recommended", color: .indigo)
                    }
                }

                Divider()

                DisclosureGroup(isExpanded: $expandedSettingsSecurity) {
                    VStack(alignment: .leading, spacing: 8) {
                        presetSwitchList(ids: ["firewall", "filevault"])
                        Divider()
                        presetPaneList(ids: [
                            "device management / profiles",
                            "privacy & security",
                            "touch id & password",
                            "firewall",
                            "login items & extensions",
                            "screen time",
                            "vpn",
                        ])
                    }
                    .padding(.top, 6)
                    .padding(.leading, 12)
                } label: {
                    HStack(spacing: 8) {
                        Label("Security, Privacy & Profiles", systemImage: "lock.shield.fill")
                            .font(.subheadline.weight(.semibold))
                        SettingsBadgePill(text: "Optional", color: .secondary)
                    }
                }

                Divider()

                DisclosureGroup(isExpanded: $expandedSettingsSharing) {
                    VStack(alignment: .leading, spacing: 8) {
                        presetSwitchList(ids: ["remote login", "screen sharing", "file sharing", "internet sharing"])
                    }
                    .padding(.top, 6)
                    .padding(.leading, 12)
                } label: {
                    HStack(spacing: 8) {
                        Label("Sharing & Remote Access Switches", systemImage: "network")
                            .font(.subheadline.weight(.semibold))
                        SettingsBadgePill(text: "Optional", color: .secondary)
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var elementPickerShortcutCard: some View {
        GroupBox {
            HStack(spacing: 12) {
                Image(systemName: "scope")
                    .font(.title3)
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Want to lock a button or toggle inside another app?")
                        .font(.subheadline.weight(.semibold))
                    Text("Use Element Picker to capture any button, switch, or option in System Settings or any macOS app.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Open Element Picker →") {
                    viewModel.selectedTab = .elementPicker
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
            .padding(.vertical, 4)
        }
    }

    private func screenTimePresetItem(id: String) -> ShieldProtectionPolicy.ScreenTimeGuardPresetItem? {
        ShieldProtectionPolicy.screenTimePresetItems.first { $0.id == id }
    }

    @ViewBuilder
    private func treeDisclosureGroup(
        title: String,
        systemImage: String,
        isExpanded: Binding<Bool>,
        ids: [String]
    ) -> some View {
        let items = ids.compactMap { screenTimePresetItem(id: $0) }
        let lockedCount = items.filter {
            viewModel.configuration.shields.blockedSettingsItems.contains($0.encodedRule)
        }.count
        DisclosureGroup(isExpanded: isExpanded) {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(items) { item in
                    screenTimePresetRow(item)
                    if item.id != items.last?.id {
                        Divider()
                    }
                }
            }
            .padding(.top, 6)
            .padding(.leading, 14)
        } label: {
            HStack(spacing: 8) {
                Label(title, systemImage: systemImage)
                    .font(.subheadline.weight(.semibold))
                if lockedCount > 0 {
                    SettingsBadgePill(text: "\(lockedCount)/\(items.count) Locked", color: .blue)
                }
            }
        }
    }

    @ViewBuilder
    private func screenTimePresetRow(_ item: ShieldProtectionPolicy.ScreenTimeGuardPresetItem) -> some View {
        let encoded = item.encodedRule
        let isLocked = viewModel.configuration.shields.blockedSettingsItems.contains(encoded)
        let pendingRemoval = SettingsRuleDisplayHelpers.pendingRemovalChange(
            forEncodedRule: encoded,
            in: viewModel
        )

        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(item.title)
                        .font(.subheadline.weight(.medium))
                    if isLocked {
                        SettingsRuleDisplayHelpers.presetRuleBadge(for: item)
                    } else if Self.keyRecommendedScreenTimeIDs.contains(item.id) {
                        SettingsBadgePill(text: "Recommended", color: .indigo)
                    }
                    if let pending = pendingRemoval {
                        SettingsRuleDisplayHelpers.pendingStatusBadge(for: pending, now: viewModel.now)
                    }
                }
                Text(item.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            SettingsRuleActionControls(
                viewModel: viewModel,
                encodedRule: encoded,
                isLocked: isLocked,
                unlockedButtonLabel: SettingsRuleDisplayHelpers.unlockActionLabel(for: item.defaultMode)
            )
        }
    }

    @ViewBuilder
    private func presetSwitchList(ids: [String]) -> some View {
        let items = ids.compactMap { id in
            ShieldProtectionPolicy.presetSwitchItems.first { $0.id == id }
        }
        ForEach(items) { item in
            let activeRule = currentSwitchRule(forTarget: item.id)
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(item.title)
                            .font(.subheadline.weight(.medium))
                        if let activeRule {
                            SettingsRuleDisplayHelpers.ruleBadge(for: activeRule)
                        }
                    }
                    Text(item.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()

                HStack(spacing: 6) {
                    Button(activeRule?.mode == .lockOn ? "Locked ON ✓" : "Lock ON") {
                        Task { await setSwitchPresetMode(target: item.id, mode: .lockOn, existing: activeRule) }
                    }
                    .buttonStyle(.bordered)
                    .tint(activeRule?.mode == .lockOn ? .green : nil)
                    .controlSize(.small)
                    .disabled(activeRule?.mode == .lockOn)

                    Button(activeRule?.mode == .lockOff ? "Locked OFF ✓" : "Lock OFF") {
                        Task { await setSwitchPresetMode(target: item.id, mode: .lockOff, existing: activeRule) }
                    }
                    .buttonStyle(.bordered)
                    .tint(activeRule?.mode == .lockOff ? .orange : nil)
                    .controlSize(.small)
                    .disabled(activeRule?.mode == .lockOff)

                    if let activeRule {
                        Button("Unlock") {
                            Task { await viewModel.submit(.removeBlockedSettingsItems([activeRule.rawEntry])) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            if item.id != items.last?.id {
                Divider()
            }
        }
    }

    @ViewBuilder
    private func presetPaneList(ids: [String]) -> some View {
        let items = ids.compactMap { id in
            ShieldProtectionPolicy.presetSettingsItems.first { $0.id == id }
        }
        ForEach(items) { preset in
            let isBlocked = viewModel.configuration.shields.blockedSettingsItems.contains(preset.id)
            let pendingRemoval = SettingsRuleDisplayHelpers.pendingRemovalChange(
                forEncodedRule: preset.id,
                in: viewModel
            )
            Toggle(
                isOn: Binding(
                    get: { isBlocked },
                    set: { enable in
                        Task {
                            if enable {
                                if !viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked {
                                    await viewModel.submit(.setProtectSensitiveSettingsPanes(true))
                                }
                                await viewModel.submit(.addBlockedSettingsItems([preset.id]))
                            } else {
                                await viewModel.submit(.removeBlockedSettingsItems([preset.id]))
                            }
                        }
                    }
                )
            ) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(preset.title)
                            .font(.subheadline.weight(.medium))
                        if isBlocked {
                            SettingsBadgePill(text: "Pane Blocked", color: .red)
                        }
                        if preset.id == "device management / profiles" {
                            SettingsBadgePill(text: "Optional", color: .secondary)
                        }
                        if let pending = pendingRemoval {
                            SettingsRuleDisplayHelpers.pendingStatusBadge(for: pending, now: viewModel.now)
                        }
                    }
                    Text(preset.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func currentSwitchRule(forTarget target: String) -> ShieldProtectionPolicy.ParsedSettingsRule? {
        let clean = ShieldProtectionPolicy.normalizeSettingsTarget(target)
        return viewModel.configuration.shields.parsedSettingsRules.first {
            $0.target == clean && ($0.mode == .lockOn || $0.mode == .lockOff)
        }
    }

    private func setSwitchPresetMode(
        target: String,
        mode: SettingsControlLockMode,
        existing: ShieldProtectionPolicy.ParsedSettingsRule?
    ) async {
        let encoded = ShieldProtectionPolicy.encodeSettingsRule(target: target, mode: mode)
        guard !encoded.isEmpty else { return }
        if !viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked {
            await viewModel.submit(.setProtectSensitiveSettingsPanes(true))
        }
        await viewModel.submit(.addBlockedSettingsItems([encoded]))
        if let existing, existing.rawEntry != encoded {
            await viewModel.submit(.removeBlockedSettingsItems([existing.rawEntry]))
        }
    }
}

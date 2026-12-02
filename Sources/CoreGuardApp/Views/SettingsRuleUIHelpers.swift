import CorePolicy
import SwiftUI

/// Compact or full Accessibility and `0ms Pre-Click Guard` status strip shared between
/// `ScreenTimeLocksView` and `ElementPickerView`.
struct SettingsAccessibilityStatusStrip: View {
    enum Style {
        case detailed
        case compact
    }

    @Bindable var viewModel: CoreGuardViewModel
    let style: Style

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: viewModel.accessibilityGranted ? "checkmark.shield.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(viewModel.accessibilityGranted ? .green : .orange)
            Text(statusText)
                .font(.caption)
                .foregroundStyle(viewModel.accessibilityGranted ? Color.secondary : Color.orange)

            Spacer()

            if viewModel.isInstantClickGuardActive {
                SettingsBadgePill(text: "0ms Pre-Click Guard Active", color: .green)
            }

            if !viewModel.accessibilityGranted {
                Button("Grant Accessibility...") {
                    viewModel.openAccessibilitySettings()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
        }
    }

    private var statusText: String {
        if !viewModel.accessibilityGranted {
            return "macOS Accessibility permission is required to intercept protected clicks and lock controls inside System Settings."
        }
        switch style {
        case .detailed:
            return "Accessibility permission granted — CoreGuard can enforce switch, option, and sub-pane locks in real time."
        case .compact:
            return "Accessibility active — element capture and instant click protection are ready."
        }
    }
}

struct SettingsBadgePill: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}

@MainActor
enum SettingsRuleDisplayHelpers {
    static func pendingRemovalChange(
        forEncodedRule encoded: String,
        in viewModel: CoreGuardViewModel
    ) -> PendingChange? {
        viewModel.pendingChanges.first { $0.mutation == .removeBlockedSettingsItems([encoded]) }
    }

    static func unlockActionLabel(for mode: SettingsControlLockMode) -> String {
        switch mode {
        case .lockOn: return "Lock ON"
        case .lockOff: return "Lock OFF"
        case .lockValue: return "Lock Option"
        case .block: return "Lock Sub-Pane"
        case .trapClose: return "Close App (Trap)"
        }
    }

    @ViewBuilder
    static func presetRuleBadge(for item: ShieldProtectionPolicy.ScreenTimeGuardPresetItem) -> some View {
        switch item.defaultMode {
        case .lockOn:
            SettingsBadgePill(text: "Locked ON", color: .green)
        case .lockOff:
            SettingsBadgePill(text: "Locked OFF", color: .orange)
        case .lockValue:
            let label = item.defaultLockedValue.map { "Locked: \($0.capitalized)" } ?? "Locked Value"
            SettingsBadgePill(text: label, color: .blue)
        case .block:
            SettingsBadgePill(text: "Locked Sub-Pane", color: .red)
        case .trapClose:
            SettingsBadgePill(text: "Trap: Close App", color: .purple)
        }
    }

    @ViewBuilder
    static func ruleBadge(for rule: ShieldProtectionPolicy.ParsedSettingsRule) -> some View {
        switch rule.mode {
        case .lockOn:
            SettingsBadgePill(text: rule.mode.shortBadge, color: .green)
        case .lockOff:
            SettingsBadgePill(text: rule.mode.shortBadge, color: .orange)
        case .lockValue:
            let label = rule.lockedValue.map { "Locked: \($0)" } ?? rule.mode.shortBadge
            SettingsBadgePill(text: label, color: .blue)
        case .block:
            SettingsBadgePill(text: rule.mode.shortBadge, color: .red)
        case .trapClose:
            SettingsBadgePill(text: rule.mode.shortBadge, color: .purple)
        }
    }

    @ViewBuilder
    static func pendingStatusBadge(for pending: PendingChange, now: Date) -> some View {
        switch pending.status(at: now) {
        case .coolingDown:
            SettingsBadgePill(text: "Cooling Down", color: .orange)
        case .readyToConfirm:
            SettingsBadgePill(text: "Ready to Confirm", color: .green)
        case .expired:
            EmptyView()
        }
    }
}

struct SettingsRuleActionControls: View {
    @Bindable var viewModel: CoreGuardViewModel
    let encodedRule: String
    let isLocked: Bool
    let unlockedButtonLabel: String
    var autoApplyScreenTimeOnLock: Bool = false

    private static let customDelayPresets: [(label: String, seconds: TimeInterval?)] = [
        ("Critical Default", nil),
        ("1h", 3600),
        ("4h", 4 * 3600),
        ("12h", 12 * 3600),
        ("24h", 24 * 3600),
        ("48h", 48 * 3600),
    ]

    var body: some View {
        let normalizedKey = ShieldProtectionPolicy.normalizeSettingsItem(encodedRule)
        let configuredCustomDelay = viewModel.configuration.shields.settingsRuleCustomDelays[normalizedKey]
        let pendingRemoval = SettingsRuleDisplayHelpers.pendingRemovalChange(
            forEncodedRule: encodedRule,
            in: viewModel
        )
        if !isLocked {
            Button(unlockedButtonLabel) {
                Task {
                    if !viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked {
                        await viewModel.submit(.setProtectSensitiveSettingsPanes(true))
                    }
                    let itemsToAdd = [encodedRule] + ShieldProtectionPolicy.requiredParentRules(forEncodedRule: encodedRule)
                    await viewModel.submit(.addBlockedSettingsItems(itemsToAdd))
                    if autoApplyScreenTimeOnLock && viewModel.accessibilityGranted {
                        await viewModel.applyLockedScreenTimeSettingsNow()
                    }
                }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
        } else if let pending = pendingRemoval {
            switch pending.status(at: viewModel.now) {
            case let .coolingDown(remaining):
                HStack(spacing: 8) {
                    Text("Unlocks in \(CoreGuardFormatters.formatCountdown(remaining))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(Color.orange)
                    Button("Cancel") {
                        Task { await viewModel.cancelPendingChange(pending.id) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            case .readyToConfirm:
                Button("Confirm Unlock") {
                    Task { await viewModel.confirmPendingChange(pending.id) }
                }
                .buttonStyle(.borderedProminent)
                .tint(.green)
                .controlSize(.small)
            case .expired:
                lockedActionButtons(configuredCustomDelay: configuredCustomDelay)
            }
        } else {
            lockedActionButtons(configuredCustomDelay: configuredCustomDelay)
        }
    }

    @ViewBuilder
    private func lockedActionButtons(configuredCustomDelay: TimeInterval?) -> some View {
        HStack(spacing: 6) {
            Menu(
                configuredCustomDelay.map { "Delay: \(CoreGuardFormatters.formatDelay($0))" } ?? "Delay"
            ) {
                ForEach(Self.customDelayPresets, id: \.label) { preset in
                    let isSelected: Bool = {
                        switch (preset.seconds, configuredCustomDelay) {
                        case (.none, .none): return true
                        case let (.some(a), .some(b)): return abs(a - b) < 1
                        default: return false
                        }
                    }()
                    Button {
                        Task {
                            await viewModel.submit(
                                .setSettingsRuleCustomDelay(rule: encodedRule, delaySeconds: preset.seconds)
                            )
                        }
                    } label: {
                        if isSelected {
                            Label(preset.label, systemImage: "checkmark")
                        } else {
                            Text(preset.label)
                        }
                    }
                }
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .font(.caption)

            Button("Unlock (Cooldown)") {
                Task { await viewModel.submit(.removeBlockedSettingsItems([encodedRule])) }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
    }
}

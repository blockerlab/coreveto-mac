import CorePolicy
import SwiftUI

struct ElementPickerView: View {
    @Bindable var viewModel: CoreGuardViewModel
    var embedded: Bool = false

    @State private var targetInput: String = ""
    @State private var lockedValueInput: String = ""
    @State private var selectedMode: SettingsControlLockMode = .lockOn
    @State private var detectedElement: DetectedSettingsElement?
    @State private var hoverCaptureCountdown: Int = 0
    @State private var isCapturingHover: Bool = false
    @State private var hoverCaptureTask: Task<Void, Never>?

    var body: some View {
        Group {
            if embedded {
                contentStack
            } else {
                ScrollView {
                    contentStack
                        .padding()
                }
            }
        }
        .onDisappear {
            hoverCaptureTask?.cancel()
            hoverCaptureTask = nil
            isCapturingHover = false
            hoverCaptureCountdown = 0
        }
    }

    private var contentStack: some View {
        VStack(alignment: .leading, spacing: 18) {
            if !embedded {
                Text("Element Picker")
                    .font(.title2.bold())
            }

            statusStripCard
            liveElementLockerCard
            customRulesCard
        }
    }

    private var statusStripCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                SettingsAccessibilityStatusStrip(viewModel: viewModel, style: .compact)

                if !viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked {
                    Divider()
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.circle.fill")
                            .foregroundStyle(.orange)
                        Text("Settings & Element Guard is currently OFF — custom rules below won't enforce until enabled.")
                            .font(.caption)
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Enable Guard") {
                            Task { await viewModel.submit(.setProtectSensitiveSettingsPanes(true)) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)

                        Button("Open 1-Click Presets") {
                            if embedded {
                                viewModel.settingsLockerSubTab = .presets
                            } else {
                                viewModel.settingsLockerSubTab = .presets
                                viewModel.selectedTab = .elementPicker
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var liveElementLockerCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "Interactive Element Picker & Custom Rule Builder",
                    systemImage: "scope",
                    help: PolicyHelpContent(
                        title: "Live Element Capture & Custom Rule Builder",
                        summary: "Capture any switch, option picker, radio choice, button, or pane directly from System Settings or any macOS app — including new or renamed controls in future macOS versions.",
                        howToUse: "Click 'Hover & Capture Element / Sub-Pane (3s)', point at any switch, dropdown, or button inside Screen Time, System Settings, or another app, wait 3 seconds, then click 'Apply Rule'.",
                        cooldownNote: "Adding a rule applies immediately and enforces via 0ms Pre-Click Guard."
                    )
                )

                HStack(spacing: 10) {
                    Button {
                        startThreeSecondHoverCapture()
                    } label: {
                        Label(
                            isCapturingHover
                                ? "Hover over target in System Settings or any App... (\(hoverCaptureCountdown)s)"
                                : "Hover & Capture Element / Sub-Pane (3s)",
                            systemImage: isCapturingHover ? "timer" : "cursorarrow.motionlines"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(isCapturingHover ? .orange : .accentColor)
                    .disabled(isCapturingHover)

                    Button {
                        captureImmediatelyFromOpenSettings()
                    } label: {
                        Label("Capture Open Sub-Pane / Window", systemImage: "macwindow")
                    }
                    .buttonStyle(.bordered)
                    .disabled(isCapturingHover)

                    Spacer()
                }

                if let detected = detectedElement {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Image(systemName: detected.isSwitch ? "switch.2" : "hand.tap.fill")
                                .foregroundStyle(.blue)
                            Text("Detected in \(detected.appName) (\(detected.roleDescription)):")
                                .font(.caption.weight(.semibold))
                            Text(detected.name)
                                .font(.caption.monospaced().weight(.bold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.blue.opacity(0.12))
                                .clipShape(Capsule())
                            if let currentVal = detected.currentValue {
                                Text("= \(currentVal)")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.blue)
                            }
                            Text("• Suggested: \(detected.suggestedMode.displayName)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                        }

                        if detected.alternativeCandidates.count > 1 {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    Text("Detected hierarchy layers (click to pick):")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                    ForEach(detected.alternativeCandidates) { candidate in
                                        let isSelected = targetInput.caseInsensitiveCompare(candidate.name) == .orderedSame
                                            && selectedMode == candidate.suggestedMode
                                            && (lockedValueInput.caseInsensitiveCompare(candidate.currentValue ?? "") == .orderedSame)
                                        Button {
                                            targetInput = candidate.name
                                            selectedMode = candidate.suggestedMode
                                            lockedValueInput = candidate.currentValue ?? ""
                                        } label: {
                                            Text(
                                                candidate.currentValue.map { "\(candidate.roleDescription): \(candidate.name) = \($0)" }
                                                    ?? "\(candidate.roleDescription): \(candidate.name)"
                                            )
                                            .font(.caption2.weight(isSelected ? .bold : .medium))
                                        }
                                        .buttonStyle(.bordered)
                                        .tint(isSelected ? .blue : nil)
                                        .controlSize(.mini)
                                    }
                                }
                            }
                        }
                    }
                }

                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) {
                        TextField(
                            "Switch, option, button, or pane name (e.g. Web Content, Content & Privacy, Firewall)...",
                            text: $targetInput
                        )
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(addCustomRule)

                        Picker("Action", selection: $selectedMode) {
                            ForEach(SettingsControlLockMode.allCases) { mode in
                                Text(mode.displayName).tag(mode)
                            }
                        }
                        .frame(width: 195)

                        Button("Apply Rule", action: addCustomRule)
                            .buttonStyle(.borderedProminent)
                            .disabled(isApplyCustomRuleDisabled)
                    }

                    if selectedMode == .lockValue {
                        TextField(
                            "Locked option value (e.g. Limit Adult Websites)...",
                            text: $lockedValueInput
                        )
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(addCustomRule)
                    }
                }

                HStack(spacing: 14) {
                    Label("Lock Switch to ON: Blocks turning OFF.", systemImage: "checkmark.circle.fill")
                        .font(.caption2)
                        .foregroundStyle(.green)
                    Label("Lock Switch to OFF: Blocks turning ON.", systemImage: "minus.circle.fill")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                    Label("Lock Option / Value: Blocks weaker picker or radio choices.", systemImage: "checklist.checked")
                        .font(.caption2)
                        .foregroundStyle(.blue)
                    Label("Block Element / Pane: Blocks clicking or opening completely.", systemImage: "nosign")
                        .font(.caption2)
                        .foregroundStyle(.red)
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var customRulesCard: some View {
        let presetPaneIDs = Set(ShieldProtectionPolicy.presetSettingsItems.map(\.id))
        let screenTimeEncodedIDs = Set(ShieldProtectionPolicy.screenTimePresetItems.map(\.encodedRule))
        let presetSwitchIDs = Set(ShieldProtectionPolicy.presetSwitchItems.map(\.id))
        let customRules = viewModel.configuration.shields.parsedSettingsRules.filter { rule in
            !(rule.mode == .block && presetPaneIDs.contains(rule.target))
                && !((rule.mode == .lockOn || rule.mode == .lockOff) && presetSwitchIDs.contains(rule.target))
                && !screenTimeEncodedIDs.contains(rule.rawEntry)
        }

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                PolicySectionHeader(
                    "Active Custom Rules (\(customRules.count))",
                    systemImage: "lock.rectangle.stack.fill",
                    help: PolicyHelpContent(
                        title: "Active Custom Rules",
                        summary: "All custom switch locks, option locks, and blocked controls added through Element Picker.",
                        howToUse: "Click 'Unlock (Cooldown)' to queue removal of a custom rule under Critical Minimum Delay (or remove immediately when no shields are active).",
                        cooldownNote: "Removing an active rule requires Critical Minimum Delay."
                    )
                )

                if customRules.isEmpty {
                    Text("No custom Element Picker rules configured yet. Use 'Hover & Capture Element / Sub-Pane (3s)' above to lock any button, switch, option, or pane across System Settings or any app.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(customRules) { rule in
                        let pendingRemoval = SettingsRuleDisplayHelpers.pendingRemovalChange(
                            forEncodedRule: rule.rawEntry,
                            in: viewModel
                        )
                        HStack(spacing: 10) {
                            Text(rule.target)
                                .font(.subheadline.monospaced().weight(.medium))
                            SettingsRuleDisplayHelpers.ruleBadge(for: rule)
                            if let pending = pendingRemoval {
                                SettingsRuleDisplayHelpers.pendingStatusBadge(for: pending, now: viewModel.now)
                            }
                            Spacer()
                            SettingsRuleActionControls(
                                viewModel: viewModel,
                                encodedRule: rule.rawEntry,
                                isLocked: true,
                                unlockedButtonLabel: "Lock"
                            )
                        }
                        if rule.id != customRules.last?.id {
                            Divider()
                        }
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var isApplyCustomRuleDisabled: Bool {
        if targetInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        if selectedMode == .lockValue && lockedValueInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        return false
    }

    private func addCustomRule() {
        let trimmed = targetInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let encoded = ShieldProtectionPolicy.encodeSettingsRule(
            target: trimmed,
            mode: selectedMode,
            lockedValue: lockedValueInput
        )
        guard !encoded.isEmpty else { return }
        targetInput = ""
        lockedValueInput = ""
        Task {
            if !viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked {
                await viewModel.submit(.setProtectSensitiveSettingsPanes(true))
            }
            let itemsToAdd = [encoded] + ShieldProtectionPolicy.requiredParentRules(forEncodedRule: encoded)
            await viewModel.submit(.addBlockedSettingsItems(itemsToAdd))
        }
    }

    private func captureImmediatelyFromOpenSettings() {
        guard viewModel.accessibilityGranted else {
            viewModel.statusBannerMessage = "Accessibility permission is required to capture controls. Enable CoreGuard under Privacy & Security > Accessibility first."
            return
        }
        if let element = viewModel.detectHoveredOrFocusedSettingsElement() {
            detectedElement = element
            targetInput = element.name
            selectedMode = element.suggestedMode
            lockedValueInput = element.currentValue ?? ""
            viewModel.statusBannerMessage = "Captured '\(element.name)' (\(element.roleDescription)) — click Apply Rule to enforce."
        } else if let name = viewModel.detectOpenSettingsItemName() {
            targetInput = name
            selectedMode = .block
            lockedValueInput = ""
            viewModel.statusBannerMessage = "Captured '\(name)' from open System Settings — click Apply Rule to enforce."
        } else {
            viewModel.statusBannerMessage = "Open System Settings to the pane or control you want to capture first."
        }
    }

    private func startThreeSecondHoverCapture() {
        guard !isCapturingHover else { return }
        guard viewModel.accessibilityGranted else {
            viewModel.statusBannerMessage = "Accessibility permission is required to capture controls. Enable CoreGuard under Privacy & Security > Accessibility first."
            return
        }
        isCapturingHover = true
        hoverCaptureCountdown = 3
        hoverCaptureTask?.cancel()
        hoverCaptureTask = Task { @MainActor in
            for remaining in stride(from: 3, through: 1, by: -1) {
                if Task.isCancelled { return }
                hoverCaptureCountdown = remaining
                try? await Task.sleep(for: .seconds(1))
            }
            guard !Task.isCancelled else { return }
            isCapturingHover = false
            captureImmediatelyFromOpenSettings()
        }
    }
}

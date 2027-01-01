import CorePolicy
import SwiftUI

struct SettingsAndElementPickerView: View {
    @Bindable var viewModel: CoreGuardViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Settings Locks & Element Picker")
                        .font(.title2.bold())
                    Text("Lock individual Screen Time or System Settings switches, or capture any control with Element Picker.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicyToggleRow(
                            title: "Settings & Element Guard (Critical Shield)",
                            isOn: Binding(
                                get: { viewModel.configuration.shields.protectSensitiveSettingsPanesWhenLocked },
                                set: { enabled in
                                    Task { await viewModel.submit(.setProtectSensitiveSettingsPanes(enabled)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "Master Settings & Element Guard",
                                summary: "Activates CoreVeto's switch, option, button, and settings pane protector whenever shields are active.",
                                howToUse: "Keep ON so CoreVeto's own permissions and your locked switches, options, and panes below are enforced.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )

                        SettingsAccessibilityStatusStrip(viewModel: viewModel, style: .compact)

                        HStack(spacing: 6) {
                            Image(systemName: "lock.shield.fill")
                                .font(.caption)
                                .foregroundStyle(.green)
                            Text("CoreVeto's own Accessibility, Full Disk Access, App Management, and Background Activity switches stay locked ON automatically while shields are active.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }

                Picker("", selection: $viewModel.settingsLockerSubTab) {
                    ForEach(SettingsLockerSubTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                switch viewModel.settingsLockerSubTab {
                case .presets:
                    ScreenTimeLocksView(viewModel: viewModel)
                case .elementPicker:
                    ElementPickerView(viewModel: viewModel)
                }
            }
            .padding()
        }
    }
}

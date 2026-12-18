import CorePolicy
import SwiftUI

struct SettingsAndElementPickerView: View {
    @Bindable var viewModel: CoreGuardViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Settings & Element Picker")
                        .font(.title2.bold())
                    Text("Hover over any System Settings switch, dropdown, or button to lock it, or use 1-click presets for Screen Time and System Settings.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                Picker("", selection: $viewModel.settingsLockerSubTab) {
                    ForEach(SettingsLockerSubTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                switch viewModel.settingsLockerSubTab {
                case .elementPicker:
                    ElementPickerView(viewModel: viewModel, embedded: true)
                case .presets:
                    ScreenTimeLocksView(viewModel: viewModel, embedded: true)
                }
            }
            .padding()
        }
    }
}

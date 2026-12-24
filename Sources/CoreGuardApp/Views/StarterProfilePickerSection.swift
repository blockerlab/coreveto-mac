import CorePolicy
import SwiftUI

/// Shared 1-click Starter Profile grid and live diff preview used by both
/// `OnboardingView` and `QuickSetupSheetView` (Single Home Rule).
struct StarterProfilePickerSection<Footer: View>: View {
    let title: String
    let subtitle: String
    let allowDeselect: Bool
    @Binding var selectedPreset: StarterProfilePreset?
    let currentConfiguration: PolicyConfiguration
    let currentCooldown: CooldownSettings
    var onSelect: ((StarterProfilePreset) -> Void)? = nil
    @ViewBuilder let footer: (StarterProfilePreset) -> Footer

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)

            LazyVGrid(
                columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
                spacing: 10
            ) {
                ForEach(StarterProfileCatalog.allPresets) { preset in
                    let isSelected = selectedPreset == preset
                    Button {
                        if allowDeselect && isSelected {
                            selectedPreset = nil
                        } else {
                            selectedPreset = preset
                            onSelect?(preset)
                        }
                    } label: {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: preset.systemImage)
                                .font(.title3)
                                .foregroundStyle(isSelected ? .blue : .secondary)
                                .frame(width: 24)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(preset.displayName)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                Text(preset.shortTagline)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.leading)
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(isSelected ? Color.blue.opacity(0.12) : Color.secondary.opacity(0.06))
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(isSelected ? Color.blue : Color.secondary.opacity(0.2), lineWidth: isSelected ? 1.5 : 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                }
            }

            if let preset = selectedPreset {
                let preview = StarterProfileCatalog.previewDiff(
                    preset: preset,
                    against: currentConfiguration,
                    currentCooldown: currentCooldown
                )
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("\(preset.displayName) \(title)")
                            .font(.caption.weight(.semibold))
                        Spacer()
                        Text(preview.cooldownSummary)
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    ForEach(preview.highlights, id: \.self) { bullet in
                        Text("• \(bullet)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if let warning = preview.warningMessage {
                        Label(warning, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
                    footer(preset)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.blue.opacity(0.05))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
        }
        .padding(.vertical, 4)
    }
}

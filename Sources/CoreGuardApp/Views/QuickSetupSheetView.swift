import CorePolicy
import SwiftUI

struct QuickSetupSheetView: View {
    @Bindable var viewModel: CoreGuardViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var standardDelayMinutes: Int = 15
    @State private var criticalDelayMinutes: Int = 240
    @State private var cliLevel: CLISelfProtectionLevel = .balanced
    @State private var enableStandardUserLock: Bool = false

    @State private var enableDNSEnforcement: Bool = true
    @State private var blockVPNApps: Bool = false

    @State private var selectedBrowserChoice: String = "edge_only"
    @State private var youtubeMode: YouTubeRestrictionMode = .moderate
    @State private var includePluckyLite: Bool = true

    @State private var lockAutoDateTimeAndScreenTime: Bool = true
    @State private var selectedPreset: StarterProfilePreset? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Label("Guided Quick Setup & Recommendations", systemImage: "wand.and.stars")
                    .font(.title2.bold())
                Spacer()
                Button("Close") { dismiss() }
                    .buttonStyle(.bordered)
            }

            Text("Review CoreGuard's 4 recommended setup pillars below. Tighten rules anytime, or customize individual controls later.")
                .font(.subheadline)
                .foregroundStyle(.secondary)

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    GroupBox {
                        VStack(alignment: .leading, spacing: 10) {
                            Label("1-Click Starter Profiles (JSON Templates)", systemImage: "square.grid.2x2.fill")
                                .font(.headline)
                            Text("Preview and apply a curated profile in one click, or copy its portable JSON template. Tighter rules apply immediately; looser changes obey Cooldown.")
                                .font(.caption)
                                .foregroundStyle(.secondary)

                            LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                                ForEach(StarterProfileCatalog.allPresets) { preset in
                                    let isSelected = selectedPreset == preset
                                    Button {
                                        selectedPreset = (isSelected ? nil : preset)
                                    } label: {
                                        HStack(alignment: .top, spacing: 8) {
                                            Image(systemName: preset.systemImage)
                                                .foregroundStyle(isSelected ? .blue : .secondary)
                                                .frame(width: 20)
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
                                        .padding(8)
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
                                    against: viewModel.configuration,
                                    currentCooldown: viewModel.cooldown
                                )
                                VStack(alignment: .leading, spacing: 6) {
                                    HStack {
                                        Text("\(preset.displayName) Preview")
                                            .font(.subheadline.weight(.semibold))
                                        Spacer()
                                        Text(preview.cooldownSummary)
                                            .font(.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                    ForEach(preview.highlights, id: \.self) { bullet in
                                        Text("• \(bullet)")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    if let warning = preview.warningMessage {
                                        Label(warning, systemImage: "exclamationmark.triangle.fill")
                                            .font(.caption)
                                            .foregroundStyle(.orange)
                                    }
                                    HStack(spacing: 8) {
                                        Button("Copy JSON Template") {
                                            if let data = try? viewModel.exportStarterProfileJSON(preset),
                                               let json = String(data: data, encoding: .utf8)
                                            {
                                                viewModel.copyToPasteboard(json)
                                                viewModel.statusBannerMessage = "Copied '\(preset.displayName)' JSON template."
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)

                                        Spacer()

                                        Button(viewModel.isBusy ? "Applying..." : "Apply Profile") {
                                            Task {
                                                await viewModel.applyStarterProfile(preset)
                                                dismiss()
                                            }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)
                                        .disabled(viewModel.isBusy)
                                    }
                                    .padding(.top, 2)
                                }
                                .padding(10)
                                .background(Color.blue.opacity(0.05))
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                            }
                        }
                        .padding(.vertical, 4)
                    }

                    GroupBox {
                        VStack(alignment: .leading, spacing: 8) {
                            Label("1. Cooldown & Balanced Anti-Tampering", systemImage: "hourglass.circle.fill")
                                .font(.headline)
                            Text("Recommended: 15m Standard Delay and 4h Critical Floor so impulsive bypasses wait while everyday developer tools (Homebrew, npm, Xcode) keep working via Balanced CLI protection.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 12) {
                                Picker("Delays", selection: $standardDelayMinutes) {
                                    Text("Testing (0m / 0m)").tag(0)
                                    Text("Balanced (15m / 4h Recommended)").tag(15)
                                    Text("Strict (1h / 24h)").tag(60)
                                }
                                .onChange(of: standardDelayMinutes) { _, newValue in
                                    if newValue == 0 { criticalDelayMinutes = 0 }
                                    else if newValue == 15 { criticalDelayMinutes = 240 }
                                    else { criticalDelayMinutes = 1440 }
                                }
                            }
                            Picker("Command-Line Tamper Shield", selection: $cliLevel) {
                                ForEach(CLISelfProtectionLevel.allCases) { level in
                                    Text(level.displayName).tag(level)
                                }
                            }
                            Toggle(
                                "Optional Maximum Self-Control: Temporary Standard-User Lock while shielded (prevents administrator installer overrides)",
                                isOn: $enableStandardUserLock
                            )
                            .toggleStyle(.checkbox)
                            .disabled(!viewModel.isConnectedAsRootDaemon)
                        }
                        .padding(.vertical, 4)
                    }

                    GroupBox {
                        VStack(alignment: .leading, spacing: 8) {
                            Label("2. DNS Filtering & Auto Captive Portal", systemImage: "network.badge.shield.half.filled")
                                .font(.headline)
                            Text("Locks filtering DNS, blocks encrypted DNS bypass channels (Strong Anti-Bypass), and automatically handles hotel/airport Wi-Fi captive portal logins.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Toggle("Enable Filtering DNS + Strong Anti-Bypass + Auto Captive Portal", isOn: $enableDNSEnforcement)
                                .toggleStyle(.checkbox)
                            Toggle("Also block third-party VPN & Tunnel apps while shielded", isOn: $blockVPNApps)
                                .toggleStyle(.checkbox)
                        }
                        .padding(.vertical, 4)
                    }

                    GroupBox {
                        VStack(alignment: .leading, spacing: 8) {
                            Label("3. Browser Hardening, Forced Extensions & YouTube Mode", systemImage: "safari.fill")
                                .font(.headline)
                            Text("Enforces uBlock Origin / Lite across managed browsers, closes unmanaged browsers automatically, and sets your preferred YouTube restriction level.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Picker("Allowed Browser Strategy", selection: $selectedBrowserChoice) {
                                Text("Microsoft Edge Only (Recommended for Plucky Lite + Extensions)").tag("edge_only")
                                Text("Google Chrome Only").tag("chrome_only")
                                Text("Brave Browser Only").tag("brave_only")
                                Text("Keep Current Browsers (Block Unmanaged)").tag("keep_all")
                            }
                            if selectedBrowserChoice == "edge_only" {
                                Toggle("Include Plucky Lite extension (Edge Add-ons)", isOn: $includePluckyLite)
                                    .toggleStyle(.checkbox)
                            }
                            Picker("YouTube Restricted Mode", selection: $youtubeMode) {
                                ForEach(YouTubeRestrictionMode.allCases) { mode in
                                    Text(mode.displayName).tag(mode)
                                }
                            }
                            if youtubeMode == .strict {
                                Text("Note: Strict Mode blocks many normal/educational videos and hides comments. Moderate is recommended for most users.")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                        }
                        .padding(.vertical, 4)
                    }

                    GroupBox {
                        VStack(alignment: .leading, spacing: 8) {
                            Label("4. Screen Time & Automatic Date/Time Lock", systemImage: "switch.2")
                                .font(.headline)
                            Text("Keeps Set Time and Date Automatically locked ON (so Date & Time remains browsable!) while locking recommended Screen Time protections (App & Website Activity, Content & Privacy, Limit Adult Websites).")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Toggle("Lock Automatic Date & Time ON + Recommended Screen Time Rules", isOn: $lockAutoDateTimeAndScreenTime)
                                .toggleStyle(.checkbox)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }

            Divider()

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(.bordered)
                Button(viewModel.isBusy ? "Applying..." : "Apply Recommended Setup") {
                    Task {
                        let singleBrowser: ManagedBrowserKind? = switch selectedBrowserChoice {
                        case "edge_only": .edge
                        case "chrome_only": .chrome
                        case "brave_only": .brave
                        default: nil
                        }
                        var extensions = ["uBlock Origin", "uBlock Origin Lite"]
                        if selectedBrowserChoice == "edge_only" && includePluckyLite {
                            extensions.append("Plucky Lite")
                        }
                        await viewModel.applyGuidedQuickSetup(
                            standardDelayMinutes: standardDelayMinutes,
                            criticalDelayMinutes: criticalDelayMinutes,
                            cliLevel: cliLevel,
                            enableStandardUserLock: enableStandardUserLock,
                            enableDNSEnforcement: enableDNSEnforcement,
                            blockVPNApps: blockVPNApps,
                            preferredSingleBrowser: singleBrowser,
                            forcedExtensions: extensions,
                            youtubeMode: youtubeMode,
                            lockAutomaticDateTimeAndRecommendedScreenTime: lockAutoDateTimeAndScreenTime
                        )
                        dismiss()
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.isBusy)
            }
        }
        .padding(20)
        .frame(width: 640, height: 610)
    }
}

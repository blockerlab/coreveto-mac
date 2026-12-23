import CorePolicy
import SwiftUI

struct OnboardingView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var standardDelayMinutes: Double = 15
    @State private var criticalDelayMinutes: Double = 240
    @State private var emergencyPasscode: String = ""
    @State private var confirmPasscode: String = ""
    @State private var selectedStarterProfile: StarterProfilePreset? = .focusAndStudy
    @State private var applyRecommendedHardening: Bool = true

    private static let delayOptions: [(label: String, minutes: Double)] = [
        ("0m (Instant)", 0),
        ("5m", 5),
        ("15m", 15),
        ("1h", 60),
        ("4h", 240),
        ("12h", 720),
        ("24h", 1440),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if viewModel.isCompletingOnboardingPermissions {
                    permissionsStepView
                } else {
                    installStepView
                }
            }
            .padding(28)
            .frame(maxWidth: 740)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder
    private var installStepView: some View {
        headerSection

        GroupBox("What \"Enable OS Protection\" Sets Up") {
                    VStack(alignment: .leading, spacing: 10) {
                        installChecklistRow(
                            icon: "shippingbox.fill",
                            title: "Background System Protection",
                            detail: "Installs CoreGuard's privileged background service so rules stay active even if you quit this window."
                        )
                        installChecklistRow(
                            icon: "lock.shield.fill",
                            title: "Tamper & Time Guard",
                            detail: "Protects active enforcement state, system clock changes, and service configuration against impulsive removal."
                        )
                        installChecklistRow(
                            icon: "hourglass.circle.fill",
                            title: "Cooldown & Passcode Enforcement",
                            detail: "Enforces your chosen cooldown delay (0m–48h) or optional emergency override passcode before loosening shields."
                        )
                    }
                    .padding(.vertical, 4)
                }

                GroupBox("1-Click Starter Profile") {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Pick a ready-made protection template to start protected in seconds, or choose Custom / Recommended.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                            ForEach(StarterProfileCatalog.allPresets) { preset in
                                let isSelected = selectedStarterProfile == preset
                                Button {
                                    selectedStarterProfile = preset
                                    standardDelayMinutes = Double(preset.suggestedStandardDelayMinutes)
                                    criticalDelayMinutes = Double(preset.suggestedCriticalDelayMinutes)
                                    applyRecommendedHardening = true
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

                        if let preset = selectedStarterProfile {
                            let preview = StarterProfileCatalog.previewDiff(
                                preset: preset,
                                against: viewModel.configuration,
                                currentCooldown: viewModel.cooldown
                            )
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text("\(preset.displayName) includes:")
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
                                        .padding(.top, 2)
                                }
                            }
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.secondary.opacity(0.06))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        }

                        Button {
                            selectedStarterProfile = nil
                        } label: {
                            Label(
                                selectedStarterProfile == nil ? "Using Custom / Recommended Hardening" : "Switch to Custom / Recommended Hardening",
                                systemImage: selectedStarterProfile == nil ? "checkmark.circle.fill" : "slider.horizontal.3"
                            )
                            .font(.caption)
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.vertical, 4)
                }

                GroupBox("Initial Policy Configuration") {
                    VStack(alignment: .leading, spacing: 14) {
                        HStack {
                            Text("Standard Cooldown:")
                            PolicyHelpButton(
                                content: PolicyHelpContent(
                                    title: "Standard Cooldown",
                                    summary: "Waiting period required before loosening everyday filters (domains, keywords, extensions, Focus Mode).",
                                    howToUse: "Use 0m only while testing; choose 5m–1h for daily self-control. You can adjust this later in Cooldown Shield."
                                )
                            )
                            Spacer()
                            Picker("Standard Cooldown", selection: $standardDelayMinutes) {
                                ForEach(Self.delayOptions, id: \.minutes) { option in
                                    Text(option.label).tag(option.minutes)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 120)
                        }

                        HStack {
                            Text("Critical Shield Minimum Floor:")
                            PolicyHelpButton(
                                content: PolicyHelpContent(
                                    title: "Critical Shield Minimum Floor",
                                    summary: "Minimum delay for core protections: DNS lock, firewall, browser enforcement, tamper protection, profile locks, and Uninstall.",
                                    howToUse: "Set 0m for testing or 4h–24h for strong anti-impulse protection."
                                )
                            )
                            Spacer()
                            Picker("Critical Floor", selection: $criticalDelayMinutes) {
                                ForEach(Self.delayOptions, id: \.minutes) { option in
                                    Text(option.label).tag(option.minutes)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 120)
                        }

                        Divider()

                        HStack(spacing: 6) {
                            Text("Optional Emergency Override Passcode")
                                .font(.subheadline.weight(.medium))
                            PolicyHelpButton(
                                content: PolicyHelpContent(
                                    title: "Emergency Override Passcode",
                                    summary: "Optional accountability or recovery key stored as a one-way salted hash (SHA-256) so nobody can read it back.",
                                    howToUse: "Optional: leave empty if you want pure cooldown waiting without any passcode shortcut."
                                )
                            )
                        }
                        Text("If set, this emergency passcode lets you authorize immediate unlocks or uninstalls.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        SecureField("Emergency override passcode (optional)", text: $emergencyPasscode)
                            .textFieldStyle(.roundedBorder)
                        if !emergencyPasscode.isEmpty {
                            SecureField("Confirm override passcode", text: $confirmPasscode)
                                .textFieldStyle(.roundedBorder)
                            if !confirmPasscode.isEmpty, emergencyPasscode != confirmPasscode {
                                Text("Passcodes do not match.")
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }
                        }

                        if selectedStarterProfile == nil {
                            Divider()

                            PolicyToggleRow(
                                title: "Enable Recommended Hardening immediately (CleanBrowsing Family DoH, Network Firewall Lock, Browser Hardening, System Shields)",
                                isOn: $applyRecommendedHardening,
                                help: PolicyHelpContent(
                                    title: "Recommended Hardening Preset",
                                    summary: "Activates CleanBrowsing Family DNS, network firewall filtering, SafeSearch, domain filtering, Managed Browser policies + uBlock Origin, and System Shields right away.",
                                    howToUse: "Leave ON for immediate protection, or customize via Quick Setup right after installing OS Protection."
                                )
                            )
                        }
                    }
                    .padding(.vertical, 4)
                }

                if let error = viewModel.errorBannerMessage {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(error)
                            .font(.subheadline)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.1))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                HStack(spacing: 12) {
                    Button {
                        viewModel.skipOnboardingToLocalSandbox()
                    } label: {
                        Text("Continue in Local Sandbox")
                    }
                    .buttonStyle(.bordered)
                    .disabled(viewModel.isInstallingOSProtection)

                    Spacer()

                    Button {
                        Task {
                            let code = emergencyPasscode.isEmpty ? nil : emergencyPasscode
                            await viewModel.enableOSProtection(
                                standardDelay: standardDelayMinutes * 60,
                                criticalMinimumDelay: criticalDelayMinutes * 60,
                                passcode: code,
                                applyHardening: applyRecommendedHardening,
                                enterPermissionsStepIfNeeded: true,
                                starterProfile: selectedStarterProfile
                            )
                        }
                    } label: {
                        HStack(spacing: 8) {
                            if viewModel.isInstallingOSProtection {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: "touchid")
                            }
                            Text(viewModel.isInstallingOSProtection ? "Installing OS Protection..." : "Enable OS Protection")
                        }
                        .padding(.horizontal, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(
                        viewModel.isInstallingOSProtection
                            || (!emergencyPasscode.isEmpty && emergencyPasscode != confirmPasscode)
                    )
                }
    }

    @ViewBuilder
    private var permissionsStepView: some View {
        HStack(spacing: 16) {
            Image(systemName: (viewModel.daemonHasFullDiskAccess && viewModel.accessibilityGranted) ? "checkmark.seal.fill" : "hand.raised.square.fill")
                .font(.system(size: 46))
                .foregroundStyle((viewModel.daemonHasFullDiskAccess && viewModel.accessibilityGranted) ? .green : .blue)
            VStack(alignment: .leading, spacing: 4) {
                Text("Step 2 of 2: Grant macOS Privacy Permissions")
                    .font(.title.bold())
                Text("CoreGuard's background service is running. macOS requires a one-time manual toggle in System Settings for disk locking and live Accessibility protection.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }

        GroupBox("1. Full Disk Access (App & Folder Protector)") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Image(systemName: viewModel.daemonHasFullDiskAccess ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                        .font(.title3)
                        .foregroundStyle(viewModel.daemonHasFullDiskAccess ? .green : .orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(viewModel.daemonHasFullDiskAccess ? "Full Disk Access Granted" : "Full Disk Access Not Enabled Yet")
                            .font(.subheadline.weight(.semibold))
                        Text(
                            viewModel.daemonHasFullDiskAccess
                                ? "CoreGuard Background Service can now enforce immutable anti-delete locks on protected applications and folders."
                                : "CoreGuard Background Service has been pre-registered automatically. Open Full Disk Access and toggle CoreGuard Background Service ON (on macOS Sequoia/Sonoma, also allow it under App Management if prompted)."
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                    Spacer()
                }

                if !viewModel.daemonHasFullDiskAccess {
                    HStack(spacing: 8) {
                        Button("Open Full Disk Access") {
                            viewModel.openFullDiskAccessSettings()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)

                        Button("Open App Management") {
                            viewModel.openAppManagementSettings()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .padding(.vertical, 4)
        }

        GroupBox("2. Accessibility (Safari URL Guard, Keywords & Settings Shield)") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Image(systemName: viewModel.accessibilityGranted ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                        .font(.title3)
                        .foregroundStyle(viewModel.accessibilityGranted ? .green : .orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(viewModel.accessibilityGranted ? "Accessibility Granted" : "Accessibility Not Enabled Yet")
                            .font(.subheadline.weight(.semibold))
                        Text(
                            viewModel.accessibilityGranted
                                ? "CoreGuard can inspect Safari URLs, window titles for keyword matches, and sensitive System Settings tamper attempts."
                                : "Click below to register CoreGuard in Accessibility and flip the toggle ON. If it is already toggled ON from an older build, select CoreGuard, click − to remove the stale entry, then click + to re-add /Applications/CoreGuardApp.app. (System Settings pane guard is automatically paused during this setup step.)"
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                    Spacer()
                }

                if !viewModel.accessibilityGranted {
                    HStack(spacing: 8) {
                        Button("Open Accessibility Settings") {
                            viewModel.openAccessibilitySettings()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }
            }
            .padding(.vertical, 4)
        }

        HStack(spacing: 12) {
            Button("Check Status Now") {
                Task { await viewModel.refresh() }
            }
            .buttonStyle(.bordered)

            Button("Quick Setup & Recommendations...") {
                viewModel.showQuickSetupSheet = true
            }
            .buttonStyle(.bordered)

            Spacer()

            if !viewModel.daemonHasFullDiskAccess || !viewModel.accessibilityGranted {
                Button("Skip for Now") {
                    viewModel.finishOnboardingPermissionsStep()
                }
                .buttonStyle(.bordered)
            }

            Button("Finish Setup") {
                viewModel.finishOnboardingPermissionsStep()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        }
    }

    private var headerSection: some View {
        HStack(spacing: 16) {
            Image(systemName: "checkmark.shield.fill")
                .font(.system(size: 46))
                .foregroundStyle(.blue)
            VStack(alignment: .leading, spacing: 4) {
                Text("Protect Your Mac with CoreGuard")
                    .font(.largeTitle.bold())
                Text("Zero terminal scripts. Authenticate once with Touch ID or your administrator password to install and start the CoreGuard Background Service.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func installChecklistRow(icon: String, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .foregroundStyle(.blue)
                .frame(width: 20)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

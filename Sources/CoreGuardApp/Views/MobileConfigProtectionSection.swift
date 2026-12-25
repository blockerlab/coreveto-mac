import CorePolicy
import SwiftUI

/// Reusable Configuration Profile (`.mobileconfig`) control section supporting password-locked
/// macOS System Settings profiles for DNS DoH (`coreguard-dns.mobileconfig`) and Managed Browsers
/// (`coreguard-browsers.mobileconfig`).
struct MobileConfigProtectionSection: View {
    @Bindable var viewModel: CoreGuardViewModel
    let kinds: [MobileConfigProfileKind]

    @State private var showUnlockPasscodePrompt: Bool = false
    @State private var overridePasscodeInput: String = ""
    @State private var pendingRemovalKind: MobileConfigProfileKind? = nil

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Configuration Profiles (.mobileconfig — Password-Locked)", systemImage: "lock.doc.fill")
                        .font(.headline)
                    PolicyHelpButton(
                        content: PolicyHelpContent(
                            title: "Password-Locked .mobileconfig Profiles",
                            summary: "macOS Configuration Profiles lock DNS-over-HTTPS and Managed Browser enterprise policies into System Settings with a CoreVeto-generated removal password.",
                            howToUse: "1) Click 'Install in System Settings...' to open the profile.\n2) Approve installation in System Settings -> Device Management / Profiles with Touch ID or Mac password.\n3) Once installed, System Settings will refuse deletion unless you unlock and copy the password from CoreVeto.",
                            cooldownNote: "You do NOT need Apple Configurator or iPhone/MDM supervision. Unlocking removal passwords requires Critical Cooldown or your Emergency Override Passcode."
                        )
                    )
                    Spacer()
                    Button("Open Profiles Settings") {
                        viewModel.openProfilesSettings()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                Text("Each profile embeds a freshly generated random removal password. macOS will not ask for it to install—only if someone tries to remove or replace an installed profile in System Settings.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                ForEach(kinds) { kind in
                    profileRow(for: kind)
                    if kind != kinds.last {
                        Divider()
                    }
                }

                Divider()

                HStack(spacing: 10) {
                    if viewModel.isProfileRemovalAuthorizedNow {
                        Label("Removal password reveal window is unlocked", systemImage: "lock.open.fill")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.green)
                        Spacer()
                        Button("Show & Copy Removal Passwords") {
                            Task { await viewModel.revealProfileRemovalPasscodes() }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    } else {
                        Label("Removal passwords are sealed while shields are active", systemImage: "lock.fill")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.orange)
                        Spacer()
                        if viewModel.hasPasscodeConfigured {
                            Button("Unlock via Override Passcode...") {
                                overridePasscodeInput = ""
                                showUnlockPasscodePrompt = true
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        Button("Request Removal Password (Critical Cooldown)") {
                            Task { await viewModel.submit(.requestProfileRemovalPasscode) }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }
            }
            .padding(.vertical, 4)
        }
        .sheet(isPresented: $showUnlockPasscodePrompt) {
            VStack(alignment: .leading, spacing: 16) {
                Label(
                    pendingRemovalKind.map { "Remove \($0.displayName)" } ?? "Unlock Profile Removal Passwords",
                    systemImage: "key.fill"
                )
                .font(.headline)
                Text(
                    viewModel.hasPasscodeConfigured
                        ? "Enter your emergency override passcode to immediately copy CoreVeto's profile removal password and open System Settings -> Profiles, or request unlock via Critical Cooldown."
                        : "Unlocking profile removal while shields are active requires waiting out the Critical Cooldown."
                )
                .font(.subheadline)
                .foregroundStyle(.secondary)
                if viewModel.hasPasscodeConfigured {
                    SecureField("Enter override passcode", text: $overridePasscodeInput)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(submitDirectOverride)
                }
                HStack {
                    Button("Request via Critical Cooldown") {
                        overridePasscodeInput = ""
                        showUnlockPasscodePrompt = false
                        pendingRemovalKind = nil
                        Task { await viewModel.submit(.requestProfileRemovalPasscode) }
                    }
                    .buttonStyle(.bordered)
                    Spacer()
                    Button("Cancel", role: .cancel) {
                        overridePasscodeInput = ""
                        showUnlockPasscodePrompt = false
                        pendingRemovalKind = nil
                    }
                    if viewModel.hasPasscodeConfigured {
                        Button("Unlock, Copy & Open Profiles") {
                            submitDirectOverride()
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(overridePasscodeInput.isEmpty)
                    }
                }
            }
            .padding()
            .frame(width: 470)
        }
    }

    @ViewBuilder
    private func profileRow(for kind: MobileConfigProfileKind) -> some View {
        let installed = viewModel.isProfileInstalled(kind)
        let passcodeConfigured = viewModel.hasRemovalPasscodeConfigured(for: kind)

        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(kind.displayName)
                        .font(.subheadline.weight(.semibold))
                    Text(installed ? "Installed & Password-Locked" : "Not Installed")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(installed ? Color.green.opacity(0.15) : Color.orange.opacity(0.15))
                        .foregroundStyle(installed ? .green : .orange)
                        .clipShape(Capsule())
                    if passcodeConfigured {
                        Text("Passcode Sealed")
                            .font(.caption2.weight(.medium))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.12))
                            .clipShape(Capsule())
                    }
                }
                Text(profileDescription(for: kind))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Text("Included Payload Summary:")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                        SettingsBadgePill(text: "Live-Enforced Now", color: .green)
                        SettingsBadgePill(text: "Sealed in .mobileconfig", color: .blue)
                    }
                    profilePayloadSummary(for: kind)
                }
                .padding(.top, 4)
            }

            Spacer()

            HStack(spacing: 8) {
                Button(installed ? "Reinstall / Update..." : "Install in System Settings...") {
                    Task { await viewModel.installMobileConfig(kind) }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(installed && !viewModel.isProfileRemovalAuthorizedNow)

                if installed || passcodeConfigured {
                    Button("Remove Profile...", role: .destructive) {
                        if viewModel.isProfileRemovalAuthorizedNow {
                            Task { await viewModel.removeMobileConfig(kind) }
                        } else {
                            pendingRemovalKind = kind
                            overridePasscodeInput = ""
                            showUnlockPasscodePrompt = true
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
    }

    @ViewBuilder
    private func profilePayloadSummary(for kind: MobileConfigProfileKind) -> some View {
        switch kind {
        case .dns:
            let dns = viewModel.configuration.dns
            let ytMode = viewModel.configuration.browserHardening.youtubeMode
            let upstreamForcesYT = SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(dns.provider)
            let summaryText: String = {
                if (ytMode == .unrestricted || ytMode == .moderate) && upstreamForcesYT {
                    return "Payloads: \(dns.provider.displayName) (Global) + YouTube Split-DNS (prevents Strict YouTube override)"
                } else if ytMode == .strict && !upstreamForcesYT {
                    return "Payloads: \(dns.provider.displayName) (Global) + YouTube Strict DNS"
                } else {
                    return "Resolver: \(dns.provider.displayName) (Global HTTPS DoH)"
                }
            }()
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .top, spacing: 8) {
                    Text(summaryText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Edit DNS Preset →") {
                        viewModel.selectedTab = .dnsPresets
                    }
                    .buttonStyle(.link)
                    .font(.caption)
                }
                Text("Optional fallback: CoreVeto's built-in Local DNS Proxy (127.0.0.1:53) already enforces encrypted DoH, custom DNS blocks, and exact Normal/Moderate/Strict YouTube without this profile. Installing this profile routes macOS & Safari system DNS directly through the profile (bypassing local proxy custom blocks; Moderate YouTube still applies in Chromium browsers via policy).")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

        case .browsers:
            let bh = viewModel.configuration.browserHardening
            let activeItems: [String] = [
                bh.disableIncognito ? "No Incognito" : nil,
                bh.disableGuestAndProfileCreation ? "No Guest/New Profiles" : nil,
                bh.disableHistoryDeletion ? "Keep History" : nil,
                bh.disableDeveloperTools ? "No DevTools" : nil,
                viewModel.configuration.webFilter.safeSearchEnforced ? "SafeSearch" : nil,
                bh.youtubeMode != .unrestricted ? "YouTube (\(bh.youtubeMode == .strict ? "Strict" : "Moderate"))" : nil,
                viewModel.configuration.dns.enforcementEnabled ? (bh.browserDoHMode == .localProxy ? "Browser DoH (Local Proxy)" : (bh.browserDoHMode == .directProvider ? "Browser DoH (Direct)" : nil)) : nil,
            ].compactMap { $0 }

            HStack(alignment: .top, spacing: 8) {
                Text(
                    activeItems.isEmpty
                        ? "No static browser locks enabled yet — enable rules in Browser Hardening before installing."
                        : "Locks: \(activeItems.joined(separator: " • ")) (website lists & extensions update live without reinstalling)."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                Spacer()
                Button("Edit Browser Rules →") {
                    viewModel.selectedTab = .browserHardening
                }
                .buttonStyle(.link)
                .font(.caption)
            }
        }
    }

    private func profileDescription(for kind: MobileConfigProfileKind) -> String {
        switch kind {
        case .dns:
            return "Locks macOS & Safari system-wide Encrypted DNS-over-HTTPS (DoH)."
        case .browsers:
            return "Locks core browser restrictions in Chrome, Edge, and Brave at the macOS level."
        }
    }

    private func submitDirectOverride() {
        let code = overridePasscodeInput
        guard !code.isEmpty else { return }
        let targetKind = pendingRemovalKind
        overridePasscodeInput = ""
        showUnlockPasscodePrompt = false
        pendingRemovalKind = nil
        Task {
            if let targetKind {
                await viewModel.removeMobileConfig(targetKind, overridePasscode: code)
            } else {
                await viewModel.revealProfileRemovalPasscodes(overridePasscode: code)
            }
        }
    }
}

/// Modal presenting copy-pasteable `.mobileconfig` removal passwords once unlocked (or during Uninstall).
struct ProfileRemovalPasscodesSheet: View {
    @Bindable var viewModel: CoreGuardViewModel
    let passcodes: RevealedProfilePasscodes

    @State private var copiedKind: MobileConfigProfileKind?
    @State private var showRecoveryExportForm: Bool = false
    @State private var recoveryPassphrase: String = ""
    @State private var confirmRecoveryPassphrase: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Label(
                    viewModel.showUninstallProfileHandoff
                        ? "Copy Removal Passwords Before Uninstalling"
                        : "Unlocked .mobileconfig Removal Passwords",
                    systemImage: "key.viewfinder"
                )
                .font(.headline)
                Spacer()
                Text("Valid until \(passcodes.authorizedUntil.formatted(date: .omitted, time: .shortened))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Text(
                viewModel.showUninstallProfileHandoff
                    ? "Your Mac currently has password-locked CoreVeto profile(s) installed in System Settings. Copy the password(s) below and remove those profiles in System Settings -> Device Management / Profiles before finishing uninstall. (If any profile remains installed, CoreVeto preserves your removal passwords locally, or you can save an Encrypted Recovery Card below.)"
                    : "Copy and paste the required password into System Settings -> Device Management / Profiles when macOS prompts to remove or replace an installed CoreVeto profile."
            )
            .font(.subheadline)
            .foregroundStyle(.secondary)

            passcodeRow(kind: .dns, passcode: passcodes.dnsRemovalPasscode)
            passcodeRow(kind: .browsers, passcode: passcodes.browserRemovalPasscode)

            if passcodes.dnsRemovalPasscode != nil || passcodes.browserRemovalPasscode != nil {
                DisclosureGroup("Save Encrypted Recovery Card (Offline / iCloud Backup)", isExpanded: $showRecoveryExportForm) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Seals both removal passwords with a passphrase you choose so you can recover them anytime even if CoreVeto is deleted.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        SecureField("Choose recovery passphrase", text: $recoveryPassphrase)
                            .textFieldStyle(.roundedBorder)
                        SecureField("Confirm recovery passphrase", text: $confirmRecoveryPassphrase)
                            .textFieldStyle(.roundedBorder)
                        if !confirmRecoveryPassphrase.isEmpty && recoveryPassphrase != confirmRecoveryPassphrase {
                            Text("Passphrases do not match.")
                                .font(.caption2)
                                .foregroundStyle(.red)
                        }
                        HStack {
                            Spacer()
                            Button("Save Recovery Card...") {
                                let phrase = recoveryPassphrase
                                recoveryPassphrase = ""
                                confirmRecoveryPassphrase = ""
                                showRecoveryExportForm = false
                                viewModel.presentExportRecoveryCardPanel(passcodes: passcodes, passphrase: phrase)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(
                                recoveryPassphrase.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                    || recoveryPassphrase != confirmRecoveryPassphrase
                            )
                        }
                    }
                    .padding(.top, 6)
                }
                .font(.caption.weight(.medium))
            }

            Divider()

            HStack {
                Button("Open Profiles in System Settings") {
                    viewModel.openProfilesSettings()
                }
                .buttonStyle(.bordered)

                Spacer()

                if viewModel.showUninstallProfileHandoff {
                    Button("Cancel Uninstall", role: .cancel) {
                        viewModel.showUninstallProfileHandoff = false
                        viewModel.revealedProfilePasscodes = nil
                    }
                    Button(viewModel.isExecutingUninstall ? "Uninstalling..." : "Finish & Uninstall CoreVeto", role: .destructive) {
                        Task { await viewModel.forceExecuteUninstall() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.isExecutingUninstall)
                } else {
                    Button("Done") {
                        viewModel.revealedProfilePasscodes = nil
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(20)
        .frame(width: 560)
    }

    @ViewBuilder
    private func passcodeRow(kind: MobileConfigProfileKind, passcode: String?) -> some View {
        let installed = viewModel.isProfileInstalled(kind)
        GroupBox {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(kind.displayName)
                            .font(.subheadline.weight(.semibold))
                        if installed {
                            Text("Installed")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.15))
                                .foregroundStyle(.green)
                                .clipShape(Capsule())
                        }
                    }
                    if let passcode, !passcode.isEmpty {
                        Text(passcode)
                            .font(.system(.title3, design: .monospaced).weight(.semibold))
                            .textSelection(.enabled)
                    } else {
                        Text("Not generated yet (profile has not been exported for install).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if let passcode, !passcode.isEmpty {
                    Button {
                        viewModel.copyToPasteboard(passcode)
                        copiedKind = kind
                    } label: {
                        Label(copiedKind == kind ? "Copied!" : "Copy Password", systemImage: copiedKind == kind ? "checkmark" : "doc.on.doc")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(copiedKind == kind ? .green : .accentColor)
                }
            }
            .padding(.vertical, 4)
        }
    }
}

/// Compact single-profile status card linking to the dedicated System Profiles tab.
struct SystemProfileStatusCard: View {
    @Bindable var viewModel: CoreGuardViewModel
    let kind: MobileConfigProfileKind
    let title: String
    let subtitle: String

    var body: some View {
        let installed = viewModel.isProfileInstalled(kind)
        let sealed = viewModel.hasRemovalPasscodeConfigured(for: kind)
        GroupBox {
            HStack(spacing: 12) {
                Image(systemName: installed ? "lock.doc.fill" : "doc.badge.gearshape")
                    .font(.title3)
                    .foregroundStyle(installed ? .green : .orange)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(title)
                            .font(.subheadline.weight(.semibold))
                        Text(installed ? "Installed & Password-Locked" : "Not Installed")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background((installed ? Color.green : Color.orange).opacity(0.15))
                            .foregroundStyle(installed ? .green : .orange)
                            .clipShape(Capsule())
                        if sealed {
                            Text("Passcode Sealed")
                                .font(.caption2.weight(.medium))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.12))
                                .clipShape(Capsule())
                        }
                    }
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Manage Profile Hardening →") {
                    viewModel.selectedTab = .systemProfiles
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(.vertical, 4)
        }
    }
}

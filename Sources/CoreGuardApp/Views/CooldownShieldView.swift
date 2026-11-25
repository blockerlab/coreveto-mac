import CorePolicy
import SwiftUI

struct CooldownShieldView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var standardMinutes: Int = 15
    @State private var criticalMinutes: Int = 240
    @State private var newPasscode: String = ""
    @State private var confirmNewPasscode: String = ""
    @State private var currentPasscode: String = ""
    @State private var showUninstallConfirmation: Bool = false
    @State private var showAdminDemotionConfirmation: Bool = false

    private static let adminDelayPresets: [(label: String, seconds: TimeInterval?)] = [
        ("Critical Default", nil),
        ("15m", 15 * 60),
        ("1h", 3600),
        ("3h", 3 * 3600),
        ("6h", 6 * 3600),
        ("12h", 12 * 3600),
        ("24h", 24 * 3600),
    ]

    private static let presetsMinutes: [(label: String, minutes: Int)] = [
        ("0m", 0),
        ("5m", 5),
        ("15m", 15),
        ("1h", 60),
        ("4h", 240),
        ("12h", 720),
        ("24h", 1440),
        ("48h", 2880),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Cooldown & Anti-Tampering")
                    .font(.title2.bold())

                PendingChangesSection(viewModel: viewModel)

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        PolicySectionHeader(
                            "Two-Tier Cooldown Delays (0m – 48h)",
                            systemImage: "hourglass.circle",
                            help: PolicyHelpContent(
                                title: "Asymmetric Two-Tier Cooldown Delays",
                                summary: "Tightening or adding blocks applies immediately, while weakening any protection must wait out a cooldown and then be confirmed within 30 minutes.",
                                howToUse: "• Standard Tier Delay applies to removing domains, keywords, forced extensions, or Focus Mode.\n• Critical Shield Floor applies to DNS enforcement, PF firewall, unmanaged browsers, daemon shields, `.mobileconfig` password reveal, and Uninstall (and automatically stays >= Standard Delay).",
                                cooldownNote: "Raising delays takes effect immediately; lowering either delay must wait out its current delay."
                            )
                        )
                        delaySelectorRow(
                            title: "Standard Tier Delay:",
                            minutes: $standardMinutes,
                            actionTitle: standardButtonTitle,
                            currentConfiguredSeconds: viewModel.cooldown.standardDelay
                        ) { seconds in
                            Task { await viewModel.submit(.setStandardDelay(seconds)) }
                        }

                        Divider()

                        delaySelectorRow(
                            title: "Critical Shield Minimum Delay Floor:",
                            minutes: $criticalMinutes,
                            actionTitle: criticalButtonTitle,
                            currentConfiguredSeconds: viewModel.cooldown.criticalMinimumDelay
                        ) { seconds in
                            Task { await viewModel.submit(.setCriticalMinimumDelay(seconds)) }
                        }
                        Text("Effective critical shield delay: \(CoreGuardFormatters.formatDelay(max(TimeInterval(standardMinutes * 60), TimeInterval(criticalMinutes * 60)))) (enforced on DNS, Network Firewall, unmanaged browsers, system shields, profile unlock, and uninstall).")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        Divider()

                        PolicyToggleRow(
                            title: "Permit Tightening Changes Immediately Without Cooldown",
                            isOn: Binding(
                                get: { viewModel.cooldown.permitDirectTightening },
                                set: { newValue in
                                    Task { await viewModel.submit(.setPermitDirectTightening(newValue)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "Permit Direct Tightening Changes",
                                summary: "When ON (default), adding blocked websites/apps, raising delays, and enabling shields apply immediately while loosening waits out Cooldown. When OFF, even new tightening additions queue behind Cooldown.",
                                howToUse: "Keep ON for everyday self-control. CoreGuard keeps itself and your App Protector apps protected automatically so tightening rules can never disable active protection.",
                                cooldownNote: "Re-enabling instant tightening after turning it OFF waits out Critical Minimum Delay."
                            )
                        )
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Emergency Override Passcode",
                            systemImage: "key.fill",
                            help: PolicyHelpContent(
                                title: "Emergency Override Passcode",
                                summary: "Optional accountability or emergency recovery key. Let a trusted person hold this passcode (or store it safely offline) so you can unlock a pending cooldown or reveal a profile removal password immediately in a genuine emergency. Leave it empty for pure time-based discipline with zero instant override.",
                                howToUse: "Security: Your passcode is never stored in plain text — it is one-way hashed (salted SHA-256) so nobody, including CoreGuard, can read it back.",
                                cooldownNote: "Adding or changing a passcode without supplying the old one while shields are active requires Critical Cooldown."
                            )
                        )
                        HStack {
                            Label(
                                viewModel.hasPasscodeConfigured ? "Override Passcode Active" : "No Override Passcode Set",
                                systemImage: viewModel.hasPasscodeConfigured ? "key.fill" : "key"
                            )
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(viewModel.hasPasscodeConfigured ? .blue : .secondary)
                            Spacer()
                        }

                        Text(viewModel.hasPasscodeConfigured
                            ? "Supply the current passcode to update/remove immediately, or leave blank to queue a critical-tier cooldown."
                            : "If restrictions are already active, configuring a new emergency passcode queues a critical-tier cooldown.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        if viewModel.hasPasscodeConfigured {
                            SecureField("Current passcode (optional — blank queues cooldown)", text: $currentPasscode)
                                .textFieldStyle(.roundedBorder)
                        }
                        SecureField("New override passcode", text: $newPasscode)
                            .textFieldStyle(.roundedBorder)
                        SecureField("Confirm new override passcode", text: $confirmNewPasscode)
                            .textFieldStyle(.roundedBorder)

                        if !confirmNewPasscode.isEmpty, newPasscode != confirmNewPasscode {
                            Text("Passcodes do not match.")
                                .font(.caption)
                                .foregroundStyle(.red)
                        }

                        HStack {
                            Button(viewModel.hasPasscodeConfigured ? "Update Passcode" : "Set Passcode") {
                                let newCode = newPasscode
                                let oldCode = currentPasscode.isEmpty ? nil : currentPasscode
                                newPasscode = ""
                                confirmNewPasscode = ""
                                currentPasscode = ""
                                Task {
                                    await viewModel.submit(.setPasscode(newPasscode: newCode, currentPasscode: oldCode))
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(newPasscode.isEmpty || newPasscode != confirmNewPasscode)

                            if viewModel.hasPasscodeConfigured {
                                Button("Remove Passcode", role: .destructive) {
                                    let oldCode = currentPasscode.isEmpty ? nil : currentPasscode
                                    currentPasscode = ""
                                    Task {
                                        await viewModel.submit(.clearPasscode(currentPasscode: oldCode))
                                    }
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "CoreGuard Anti-Tampering",
                            systemImage: "lock.shield.fill",
                            help: PolicyHelpContent(
                                title: "CoreGuard Anti-Tampering",
                                summary: "Protects CoreGuard's background enforcement service, system clock integrity, and administrative safeguards.",
                                howToUse: "Keep the first two shields ON for persistent protection across reboots and clock consistency.",
                                cooldownNote: "Critical Shields — disabling requires Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Background Service Protection (Always-On Enforcement)",
                            isOn: Binding(
                                get: { viewModel.configuration.shields.daemonProtectionEnabled },
                                set: { newValue in
                                    Task { await viewModel.submit(.setDaemonProtectionEnabled(newValue)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "Background Service Protection",
                                summary: "Protects CoreGuard's background protection service and keeps enforcement active continuously across restarts.",
                                howToUse: "Keep ON at all times for persistent background enforcement.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "System Time & Administrative Lock",
                            isOn: Binding(
                                get: { viewModel.configuration.shields.systemTimeAndAuthProtectionEnabled },
                                set: { newValue in
                                    Task { await viewModel.submit(.setSystemTimeAndAuthProtectionEnabled(newValue)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "System Time & Administrative Lock",
                                summary: "Enforces OS-level administrative restrictions preventing elevated command-line edits to CoreGuard services, network rules, and system clock commands.",
                                howToUse: "Keep ON so schedules, DNS filtering, permissions, and system clock rules remain protected against administrative shell overrides.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )

                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                Text("Command-Line Tamper Shield Mode")
                                    .font(.subheadline)
                                PolicyHelpButton(
                                    content: PolicyHelpContent(
                                        title: "Command-Line Tamper Shield Mode",
                                        summary: "Controls how broadly elevated Terminal sessions are restricted while Administrative Lock is active.",
                                        howToUse: "Use Balanced (Recommended) for everyday development, package managers, and app installers while still blocking commands that tamper with CoreGuard, DNS/firewall rules, system time, profiles, Screen Time, or protected apps. Use Strict for maximum elevated-shell restriction.",
                                        cooldownNote: "Upgrading to Strict applies immediately. Stepping down to Balanced waits out Critical Minimum Delay."
                                    )
                                )
                                Spacer()
                                Picker(
                                    "Command-Line Tamper Shield Mode",
                                    selection: Binding(
                                        get: { viewModel.configuration.shields.cliSelfProtectionLevel },
                                        set: { newValue in
                                            Task { await viewModel.setCLISelfProtectionLevel(newValue) }
                                        }
                                    )
                                ) {
                                    ForEach(CLISelfProtectionLevel.allCases) { level in
                                        Text(level.displayName).tag(level)
                                    }
                                }
                                .labelsHidden()
                                .pickerStyle(.menu)
                                .frame(maxWidth: 220)
                            }
                            Text(viewModel.configuration.shields.cliSelfProtectionLevel.summary)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if !viewModel.configuration.shields.systemTimeAndAuthProtectionEnabled {
                                Text("Applies whenever System Time & Administrative Lock is enabled.")
                                    .font(.caption2)
                                    .foregroundStyle(.orange)
                            }
                        }
                        .padding(.leading, 16)
                        .padding(.vertical, 2)
                        PolicyToggleRow(
                            title: "Lock Configuration Files",
                            isOn: Binding(
                                get: { viewModel.configuration.shields.lockEnforcementFilesImmutable },
                                set: { newValue in
                                    Task { await viewModel.submit(.setLockEnforcementFilesImmutable(newValue)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "Lock Configuration Files",
                                summary: "Applies system-level read-only locks to active CoreGuard firewall, host, and browser policy configurations whenever shields are active.",
                                howToUse: "Turn ON for maximum tamper resistance. CoreGuard automatically manages these locks during rule updates or uninstall.",
                                cooldownNote: "Critical Shield — unlocking requires Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Block Terminal, Shells & System Inspectors While Shielded",
                            isOn: Binding(
                                get: { viewModel.configuration.shields.blockTerminalAndActivityMonitorWhenLocked },
                                set: { newValue in
                                    Task { await viewModel.submit(.setBlockTerminalAndActivityMonitor(newValue)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "Block Terminal, Shells & Inspectors",
                                summary: "Restricts terminal emulators, script editors, and system inspection utilities whenever any shield or restriction is active.",
                                howToUse: "Leave OFF if you use Terminal daily for coding or work. Turn ON only for strict focus setups where you don't need shell or inspector access.",
                                cooldownNote: "Critical Shield — disabling requires Critical Minimum Delay."
                            )
                        )
                        Divider()

                        HStack(spacing: 10) {
                            Image(systemName: "network.badge.shield.half.filled")
                                .foregroundStyle(.secondary)
                            Text("VPN, Tunnel App Blocking & Network Firewall settings live in DNS & Firewall.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("Configure in DNS & Firewall →") {
                                viewModel.selectedTab = .dnsPresets
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        HStack(spacing: 10) {
                            Image(systemName: "switch.2")
                                .foregroundStyle(.secondary)
                            Text("Screen Time locks, automatic Date & Time protection, and System Settings controls live in Screen Time & Settings.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("Configure in Screen Time & Settings →") {
                                viewModel.selectedTab = .screenTimeLocks
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        Divider()

                        PolicyToggleRow(
                            title: "Temporary Standard-User Lock While Shielded (Opt-In)",
                            isOn: Binding(
                                get: { viewModel.configuration.shields.demoteAdminWhileLocked },
                                set: { newValue in
                                    if newValue {
                                        showAdminDemotionConfirmation = true
                                    } else {
                                        Task { await viewModel.submit(.setDemoteAdminWhileLocked(false)) }
                                    }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "Temporary Standard-User Lock",
                                summary: "Temporarily switches your macOS account from Admin to Standard while shields are active, and restores Admin automatically upon unlock or uninstall.",
                                howToUse: "Off by default. When ON, you can request a temporary 15m or 30m Admin window via Cooldown without turning the whole lock off.",
                                cooldownNote: "Critical Shield — requesting a temporary Admin window or turning this off requires Critical Minimum Delay (or your Custom Admin Switch Delay)."
                            )
                        )
                        .disabled(!viewModel.isConnectedAsRootDaemon && !viewModel.configuration.shields.demoteAdminWhileLocked)

                        if !viewModel.isConnectedAsRootDaemon && !viewModel.configuration.shields.demoteAdminWhileLocked {
                            Text("Requires CoreGuard Protection to be enabled to safely restore Admin privileges on unlock.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.leading, 4)
                        }

                        if !viewModel.demotedAdminUsers.isEmpty {
                            Text("Temporarily Standard: \(viewModel.demotedAdminUsers.sorted().joined(separator: ", ")). Admin access restores automatically when disabled, overridden with passcode, or uninstalled.")
                                .font(.caption)
                                .foregroundStyle(.orange)
                                .padding(.leading, 4)
                        }

                        if viewModel.configuration.shields.demoteAdminWhileLocked {
                            VStack(alignment: .leading, spacing: 8) {
                                if viewModel.configuration.shields.isTemporaryAdminWindowActive(at: viewModel.now) {
                                    let remaining = viewModel.configuration.shields.temporaryAdminWindowRemainingSeconds(at: viewModel.now)
                                    HStack(spacing: 8) {
                                        Label(
                                            "Temporary Admin Window active — re-locks in \(CoreGuardFormatters.formatCountdown(remaining))",
                                            systemImage: "person.badge.key.fill"
                                        )
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.orange)
                                        .monospacedDigit()
                                        Spacer()
                                        Button("Re-Lock Standard User Now") {
                                            Task { await viewModel.submit(.endTemporaryAdminWindow) }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)
                                    }
                                } else {
                                    HStack(spacing: 8) {
                                        Text("Need temporary Admin access for software installs?")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                        Spacer()
                                        Button("Request Admin for 15m") {
                                            Task { await viewModel.submit(.requestTemporaryAdminWindow(durationMinutes: 15)) }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        Button("Request Admin for 30m") {
                                            Task { await viewModel.submit(.requestTemporaryAdminWindow(durationMinutes: 30)) }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                }

                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Custom Delay for Temporary Admin Switch")
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(.secondary)
                                    HStack(spacing: 6) {
                                        ForEach(Self.adminDelayPresets, id: \.label) { preset in
                                            let current = viewModel.configuration.shields.adminPrivilegeCustomDelay
                                            let isSelected: Bool = {
                                                switch (preset.seconds, current) {
                                                case (.none, .none): return true
                                                case let (.some(a), .some(b)): return abs(a - b) < 1
                                                default: return false
                                                }
                                            }()
                                            if isSelected {
                                                Button(preset.label) {
                                                    Task { await viewModel.submit(.setAdminPrivilegeCustomDelay(preset.seconds)) }
                                                }
                                                .buttonStyle(.borderedProminent)
                                                .controlSize(.mini)
                                            } else {
                                                Button(preset.label) {
                                                    Task { await viewModel.submit(.setAdminPrivilegeCustomDelay(preset.seconds)) }
                                                }
                                                .buttonStyle(.bordered)
                                                .controlSize(.mini)
                                            }
                                        }
                                    }
                                }
                            }
                            .padding(10)
                            .background(Color.secondary.opacity(0.06))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .padding(.leading, 4)
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Uninstall CoreGuard",
                            systemImage: "trash",
                            help: PolicyHelpContent(
                                title: "Uninstall CoreGuard",
                                summary: "Safely stops CoreGuard background protection, clears locks, and restores your original system network and browser settings.",
                                howToUse: "Click 'Request Uninstall', wait out the Critical Cooldown (or override with your Emergency Override Passcode), then confirm within the 30-minute window. If `.mobileconfig` profiles are installed, CoreGuard shows their removal password before completing.",
                                cooldownNote: "Always enforces Critical Minimum Delay."
                            )
                        )
                        HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            if let authorizedAt = viewModel.uninstallAuthorizedAt {
                                Text("Uninstall authorized at \(authorizedAt.formatted(date: .abbreviated, time: .standard)).")
                                    .foregroundStyle(.red)
                                    .fontWeight(.semibold)
                            } else if let pendingUninstall = pendingUninstallChange {
                                switch pendingUninstall.status(at: viewModel.now) {
                                case let .coolingDown(remaining):
                                    Text("Uninstall cooling down — ready in \(CoreGuardFormatters.formatCountdown(remaining))\(viewModel.hasPasscodeConfigured ? " (or override via Emergency Passcode above)" : "").")
                                        .font(.subheadline)
                                        .foregroundStyle(.orange)
                                case let .readyToConfirm(expiresIn):
                                    Text("Uninstall ready to confirm — 30m window expires in \(CoreGuardFormatters.formatCountdown(expiresIn)).")
                                        .font(.subheadline)
                                        .foregroundStyle(.green)
                                case .expired:
                                    Text("Previous uninstall window expired.")
                                        .font(.subheadline)
                                        .foregroundStyle(.red)
                                }
                            } else {
                                Text("Requesting uninstall waits out the effective critical delay (\(CoreGuardFormatters.formatDelay(viewModel.cooldown.effectiveDelay(for: .critical)))) and requires confirmation within 30 minutes (or emergency passcode) before removing CoreGuard protection.")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                            if viewModel.hasInstalledCoreGuardProfiles {
                                Text("Installed password-locked .mobileconfig profile(s) detected: you will be shown their removal password(s) to copy and remove in System Settings before final uninstall.")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                        }
                        Spacer()
                        if viewModel.uninstallAuthorizedAt != nil, viewModel.isConnectedToDaemon {
                            Button(viewModel.isExecutingUninstall ? "Removing..." : "Complete Uninstall & Remove Protection", role: .destructive) {
                                Task { await viewModel.completeAuthorizedUninstall() }
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(viewModel.isExecutingUninstall)
                        } else if let pendingUninstall = pendingUninstallChange,
                                  case .readyToConfirm = pendingUninstall.status(at: viewModel.now)
                        {
                            Button("Confirm Uninstall", role: .destructive) {
                                Task { await viewModel.confirmPendingChange(pendingUninstall.id) }
                            }
                            .buttonStyle(.borderedProminent)
                        } else {
                            Button("Request Uninstall", role: .destructive) {
                                showUninstallConfirmation = true
                            }
                            .disabled(viewModel.uninstallAuthorizedAt != nil || pendingUninstallChange != nil)
                        }
                    }
                    }
                    .padding(.vertical, 4)
                }
            }
            .padding()
        }
        .onAppear(perform: syncDelayDrafts)
        .onChange(of: viewModel.cooldown) { _, _ in
            syncDelayDrafts()
        }
        .alert("Request CoreGuard Uninstall?", isPresented: $showUninstallConfirmation) {
            Button("Cancel", role: .cancel) {}
            Button("Queue Uninstall Request", role: .destructive) {
                Task { await viewModel.submit(.requestUninstall) }
            }
        } message: {
            Text("This queues a critical-tier pending change waiting \(CoreGuardFormatters.formatDelay(viewModel.cooldown.effectiveDelay(for: .critical))).")
        }
        .alert("Enable Temporary Standard-User Lock?", isPresented: $showAdminDemotionConfirmation) {
            Button("Cancel", role: .cancel) {}
            Button("Enable Standard-User Lock", role: .destructive) {
                Task { await viewModel.submit(.setDemoteAdminWhileLocked(true)) }
            }
        } message: {
            Text("Your macOS account will be temporarily switched from Admin to Standard while shields are locked. CoreGuard automatically restores Admin after waiting \(CoreGuardFormatters.formatDelay(viewModel.cooldown.effectiveDelay(for: .critical))), entering your Emergency Passcode, or uninstalling CoreGuard.")
        }
    }

    @ViewBuilder
    private func delaySelectorRow(
        title: String,
        minutes: Binding<Int>,
        actionTitle: String,
        currentConfiguredSeconds: TimeInterval,
        onCommit: @escaping (TimeInterval) -> Void
    ) -> some View {
        let selectedMinutes = minutes.wrappedValue
        let hours = selectedMinutes / 60
        let remMinutes = selectedMinutes % 60

        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(title)
                Spacer()
                Text(CoreGuardFormatters.formatDelay(TimeInterval(selectedMinutes * 60)))
                    .monospacedDigit()
                    .fontWeight(.semibold)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(Color.accentColor.opacity(0.12))
                    .foregroundStyle(.tint)
                    .clipShape(Capsule())
            }

            HStack(spacing: 6) {
                ForEach(Self.presetsMinutes, id: \.minutes) { preset in
                    if selectedMinutes == preset.minutes {
                        Button(preset.label) { minutes.wrappedValue = preset.minutes }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                    } else {
                        Button(preset.label) { minutes.wrappedValue = preset.minutes }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                }
            }

            HStack(spacing: 12) {
                Text("Custom:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Stepper(
                    value: Binding(
                        get: { hours },
                        set: { newHours in
                            let clampedHours = max(0, min(48, newHours))
                            let nextTotal = clampedHours == 48 ? 2880 : (clampedHours * 60 + remMinutes)
                            minutes.wrappedValue = min(2880, nextTotal)
                        }
                    ),
                    in: 0 ... 48
                ) {
                    Text("\(hours)h")
                        .font(.caption.monospacedDigit().weight(.medium))
                        .frame(minWidth: 28, alignment: .trailing)
                }
                .controlSize(.small)

                Stepper(
                    value: Binding(
                        get: { remMinutes },
                        set: { newMins in
                            let clamped = max(0, min(55, (newMins / 5) * 5))
                            minutes.wrappedValue = min(2880, hours * 60 + clamped)
                        }
                    ),
                    in: 0 ... 55,
                    step: 5
                ) {
                    Text("\(remMinutes)m")
                        .font(.caption.monospacedDigit().weight(.medium))
                        .frame(minWidth: 28, alignment: .trailing)
                }
                .controlSize(.small)
                .disabled(hours == 48)

                Spacer()

                Button(actionTitle) {
                    onCommit(TimeInterval(selectedMinutes * 60))
                }
                .buttonStyle(.borderedProminent)
                .disabled(abs(TimeInterval(selectedMinutes * 60) - currentConfiguredSeconds) < 1)
            }
        }
    }

    private var standardButtonTitle: String {
        let proposed = TimeInterval(standardMinutes * 60)
        if proposed > viewModel.cooldown.standardDelay {
            return "Tighten Standard Delay"
        }
        if proposed < viewModel.cooldown.standardDelay {
            return "Queue Lowering"
        }
        return "Unchanged"
    }

    private var criticalButtonTitle: String {
        let proposed = TimeInterval(criticalMinutes * 60)
        if proposed > viewModel.cooldown.criticalMinimumDelay {
            return "Tighten Critical Floor"
        }
        if proposed < viewModel.cooldown.criticalMinimumDelay {
            return "Queue Lowering"
        }
        return "Unchanged"
    }

    private var pendingUninstallChange: PendingChange? {
        viewModel.pendingChanges.first { $0.mutation == .authorizeUninstall }
    }

    private func syncDelayDrafts() {
        standardMinutes = max(0, min(2880, Int(round(viewModel.cooldown.standardDelay / 60))))
        criticalMinutes = max(0, min(2880, Int(round(viewModel.cooldown.criticalMinimumDelay / 60))))
    }
}

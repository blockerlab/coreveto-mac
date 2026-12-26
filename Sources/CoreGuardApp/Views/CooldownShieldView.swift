import AppKit
import CorePolicy
import SwiftUI
import UniformTypeIdentifiers

struct CooldownShieldView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var unifiedMinutes: Int = 15
    @State private var newPasscode: String = ""
    @State private var confirmNewPasscode: String = ""
    @State private var currentPasscode: String = ""
    @State private var showPasscodeEditor: Bool = false
    @State private var showTamperDetails: Bool = false
    @State private var showAdvancedTamper: Bool = false
    @State private var showUninstallConfirmation: Bool = false
    @State private var showAdminDemotionConfirmation: Bool = false
    @State private var showBackupsSection: Bool = false
    @State private var showUpdatesAndServiceSection: Bool = false
    @State private var encryptedBackupPassphrase: String = ""
    @State private var showAccountabilitySection: Bool = false
    @State private var custodianLabelDraft: String = ""
    @State private var custodianPubKeyDraft: String = ""
    @State private var showExistingCustodianKeyField: Bool = false
    @State private var witnessURLDraft: String = ""
    @State private var witnessTamperDraft: Bool = true
    @State private var witnessCooldownDraft: Bool = true
    @State private var witnessOverrideDraft: Bool = true
    @State private var witnessUninstallDraft: Bool = true
    @State private var commitmentNoteDraft: String = ""
    @State private var reflectionSecondsDraft: Double = 0
    @State private var showWebhookGuide: Bool = false
    @State private var webhookGuideTab: WebhookGuidePlatform = .ntfy
    @State private var showAPNSGuide: Bool = false
    @State private var isTestingWitness: Bool = false
    @State private var showHardwareBootSection: Bool = false
    @State private var apnsPassphraseDraft: String = ""
    @State private var recoveryCardPassphraseDraft: String = ""
    @State private var verifyCardPassphraseDraft: String = ""
    @State private var showProfilesSection: Bool = false

    private static let adminDelayPresets: [(label: String, seconds: TimeInterval?)] = [
        ("Critical Default", nil),
        ("15m", 900),
        ("1h", 3600),
        ("3h", 10800),
        ("6h", 21600),
        ("12h", 43200),
        ("24h", 86400),
    ]

    private static let presetsMinutes: [(label: String, minutes: Int)] = [
        ("0m", 0),
        ("5m", 5),
        ("15m", 15),
        ("30m", 30),
        ("1h", 60),
        ("4h", 240),
        ("12h", 720),
        ("24h", 1440),
        ("48h", 2880),
    ]

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Protection & Cooldown")
                        .font(.title2.bold())

                    activeAdvancedChipsBar(proxy: proxy)
                    pendingSection
                    cooldownDurationCard(proxy: proxy)
                    commitmentAndPasscodeCard
                    accountabilityAndFrictionCard
                    hardwareBootLockCard
                    profileHardeningCard
                    tamperProtectionTierCard(proxy: proxy)
                    advancedTamperCard
                    backupsCard
                    updatesAndServiceCard
                    uninstallCard
                }
                .padding()
            }
        }
        .onAppear {
            syncDelayDrafts()
            syncAccountabilityDrafts()
            if !viewModel.hasPasscodeConfigured {
                showPasscodeEditor = true
            }
            if viewModel.shouldExpandProfilesDisclosure {
                showProfilesSection = true
                viewModel.shouldExpandProfilesDisclosure = false
            }
        }
        .onChange(of: viewModel.shouldExpandProfilesDisclosure) { _, shouldExpand in
            if shouldExpand {
                showProfilesSection = true
                viewModel.shouldExpandProfilesDisclosure = false
            }
        }
        .onChange(of: viewModel.cooldown) { _, _ in
            syncDelayDrafts()
        }
        .onChange(of: viewModel.configuration.accountability) { _, _ in
            syncAccountabilityDrafts()
        }
        .onChange(of: viewModel.hasPasscodeConfigured) { _, configured in
            showPasscodeEditor = !configured
        }
        .alert("Request CoreVeto Uninstall?", isPresented: $showUninstallConfirmation) {
            Button("Cancel", role: .cancel) {}
            Button("Queue Uninstall Request", role: .destructive) {
                Task { await viewModel.submit(.requestUninstall) }
            }
        } message: {
            Text("This queues an uninstall request waiting \(CoreGuardFormatters.formatDelay(viewModel.cooldown.effectiveDelay(for: .critical))).")
        }
        .alert("Enable Temporary Standard-User Lock?", isPresented: $showAdminDemotionConfirmation) {
            Button("Cancel", role: .cancel) {}
            Button("Enable Standard-User Lock", role: .destructive) {
                Task { await viewModel.submit(.setDemoteAdminWhileLocked(true)) }
            }
        } message: {
            Text("Your macOS account will be temporarily switched from Admin to Standard while shields are locked. CoreVeto automatically restores Admin after waiting \(CoreGuardFormatters.formatDelay(viewModel.cooldown.effectiveDelay(for: .critical))), entering your Emergency Passcode, or uninstalling CoreVeto.")
        }
    }

    // MARK: - Zero-Silent-Locks Chips & Pending Queue

    @ViewBuilder
    private func activeAdvancedChipsBar(proxy: ScrollViewProxy) -> some View {
        let shields = viewModel.configuration.shields
        let isCommitted = viewModel.configuration.appBlocker.isLocked(at: viewModel.now)
        let showChips = isCommitted
            || shields.demoteAdminWhileLocked
            || !viewModel.cooldown.permitDirectTightening
            || shields.effectiveTamperProtectionTier == nil

        if showChips {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    if isCommitted {
                        advancedChip(
                            title: "Commitment Lock Active",
                            systemImage: "lock.fill",
                            tint: .red
                        ) {
                            viewModel.selectedTab = .focusSchedules
                        }
                    }
                    if shields.demoteAdminWhileLocked {
                        advancedChip(
                            title: "Standard-User Lock Active",
                            systemImage: "person.badge.shield.checkmark",
                            tint: .orange
                        ) {
                            jumpToAdvanced(anchor: "tamper-advanced-admin", proxy: proxy)
                        }
                    }
                    if !viewModel.cooldown.permitDirectTightening {
                        advancedChip(
                            title: "Tightening Cooldown On",
                            systemImage: "hourglass",
                            tint: .blue
                        ) {
                            jumpToAdvanced(anchor: "tamper-advanced-cooldown", proxy: proxy)
                        }
                    }
                    if shields.effectiveTamperProtectionTier == nil {
                        advancedChip(
                            title: "Custom Tamper Settings",
                            systemImage: "slider.horizontal.3",
                            tint: .orange
                        ) {
                            jumpToAdvanced(anchor: "tamper-advanced-switches", proxy: proxy)
                        }
                    }
                }
            }
        }
    }

    private func advancedChip(
        title: String,
        systemImage: String,
        tint: Color,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: systemImage)
                    .font(.caption2)
                Text("\(title) · Manage")
                    .font(.caption2.weight(.semibold))
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(tint.opacity(0.14), in: Capsule())
            .foregroundStyle(tint)
        }
        .buttonStyle(.plain)
    }

    private func jumpToAdvanced(anchor: String, proxy: ScrollViewProxy) {
        withAnimation(.easeInOut(duration: 0.2)) {
            showAdvancedTamper = true
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
            withAnimation(.easeInOut(duration: 0.25)) {
                proxy.scrollTo(anchor, anchor: .top)
            }
        }
    }

    @ViewBuilder
    private var pendingSection: some View {
        if !viewModel.pendingChanges.isEmpty {
            PendingChangesSection(viewModel: viewModel)
        } else {
            GroupBox {
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.shield.fill")
                        .foregroundStyle(.green)
                    Text("No active cooldowns — tightening applies immediately; loosening waits for your cooldown delay.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.vertical, 2)
            }
        }
    }

    // MARK: - Block 1: Cooldown Delay

    private func cooldownDurationCard(proxy: ScrollViewProxy) -> some View {
        let hasSplitFloor = viewModel.cooldown.criticalMinimumDelay > viewModel.cooldown.standardDelay

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "Cooldown Delay (0m – 48h)",
                    systemImage: "hourglass.circle",
                    help: PolicyHelpContent(
                        title: "Cooldown Delay",
                        summary: "Makes turning any protection OFF or uninstalling CoreGuard wait out a delay plus confirm inside a 30-minute window.",
                        howToUse: "Recommended: 15–30 minutes (under 1 hour) for everyday devices so you stay protected without getting locked out when troubleshooting.",
                        cooldownNote: "Raising your delay applies immediately; lowering it waits out the current delay."
                    )
                )

                Text("Recommended: 15–30 minutes (under 1 hour) so you stay protected from impulse changes without getting locked out during troubleshooting.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                delaySelectorRow(
                    title: "Delay before turning protections off:",
                    minutes: $unifiedMinutes,
                    actionTitle: unifiedButtonTitle,
                    currentConfiguredSeconds: hasSplitFloor ? -1 : viewModel.cooldown.standardDelay
                ) { newDelay in
                    Task { await viewModel.submit(.setUnifiedCooldownDelay(newDelay)) }
                }

                if hasSplitFloor {
                    HStack(spacing: 8) {
                        Image(systemName: "info.circle.fill")
                            .foregroundStyle(.orange)
                        Text("Legacy split delay active (\(CoreGuardFormatters.formatDelay(viewModel.cooldown.standardDelay)) standard / \(CoreGuardFormatters.formatDelay(viewModel.cooldown.criticalMinimumDelay)) critical) — pick any delay above to unify.")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Unify Now") {
                            Task { await viewModel.submit(.setUnifiedCooldownDelay(viewModel.cooldown.standardDelay)) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: - Block 2: Commitment Lock & Emergency Passcode

    private var commitmentAndPasscodeCard: some View {
        let lockedUntil = viewModel.configuration.appBlocker.lockedUntil
        let isCommitted = viewModel.configuration.appBlocker.isLocked(at: viewModel.now)

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "Commitment Lock & Emergency Passcode",
                    systemImage: "key.fill",
                    help: PolicyHelpContent(
                        title: "Commitment Lock & Emergency Passcode",
                        summary: "Commitment Lock blocks confirming any loosening change until a chosen date/time. Emergency Passcode lets a trusted accountability partner override a cooldown.",
                        howToUse: "Set a Commitment Lock in Focus & Schedules, or give an Emergency Passcode to someone you trust.",
                        cooldownNote: "Changing or removing an existing passcode without entering the current one waits out your Cooldown Delay."
                    )
                )

                if let until = lockedUntil, isCommitted {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let remaining = max(0, until.timeIntervalSince(max(context.date, viewModel.now)))
                        HStack(spacing: 10) {
                            Image(systemName: "lock.fill")
                                .foregroundStyle(.red)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Commitment Lock Active — \(CoreGuardFormatters.formatCountdown(remaining)) remaining")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.red)
                                    .monospacedDigit()
                                Text("Locked until \(until.formatted(date: .abbreviated, time: .shortened)). Cooldowns cannot be confirmed early unless overridden by Emergency Passcode.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Manage →") {
                                viewModel.selectedTab = .focusSchedules
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .padding(10)
                        .background(Color.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    }
                } else {
                    HStack(spacing: 10) {
                        Image(systemName: "lock.open")
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Commitment Lock: Off")
                                .font(.subheadline.weight(.medium))
                            Text("Lock all protections until a chosen future date & time.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Set Commitment Lock →") {
                            viewModel.selectedTab = .focusSchedules
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                Divider()

                HStack(spacing: 8) {
                    Label(
                        viewModel.hasPasscodeConfigured ? "Emergency Override Passcode: Active" : "Emergency Override Passcode: Not Set",
                        systemImage: viewModel.hasPasscodeConfigured ? "checkmark.seal.fill" : "exclamationmark.circle"
                    )
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(viewModel.hasPasscodeConfigured ? .green : .secondary)

                    Spacer()

                    if viewModel.hasPasscodeConfigured {
                        Button(showPasscodeEditor ? "Hide" : "Change / Remove...") {
                            withAnimation(.easeInOut(duration: 0.15)) {
                                showPasscodeEditor.toggle()
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                if showPasscodeEditor || !viewModel.hasPasscodeConfigured {
                    VStack(alignment: .leading, spacing: 8) {
                        if viewModel.hasPasscodeConfigured {
                            SecureField("Current passcode (optional — blank queues cooldown)", text: $currentPasscode)
                                .textFieldStyle(.roundedBorder)
                        }
                        SecureField("New override passcode", text: $newPasscode)
                            .textFieldStyle(.roundedBorder)
                        SecureField("Confirm new override passcode", text: $confirmNewPasscode)
                            .textFieldStyle(.roundedBorder)

                        if !confirmNewPasscode.isEmpty && newPasscode != confirmNewPasscode {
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
                                Task { await viewModel.submit(.setPasscode(newPasscode: newCode, currentPasscode: oldCode)) }
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(newPasscode.isEmpty || newPasscode != confirmNewPasscode)

                            if viewModel.hasPasscodeConfigured {
                                Button("Remove Passcode", role: .destructive) {
                                    let oldCode = currentPasscode.isEmpty ? nil : currentPasscode
                                    currentPasscode = ""
                                    Task { await viewModel.submit(.clearPasscode(currentPasscode: oldCode)) }
                                }
                            }
                        }
                    }
                    .padding(10)
                    .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: - Block 2b: Accountability & Unlock Safeguards (Collapsed Disclosure)

    private var accountabilityAndFrictionCard: some View {
        let acc = viewModel.configuration.accountability
        return GroupBox {
            ClickableDisclosureGroup(isExpanded: $showAccountabilitySection) {
                VStack(alignment: .leading, spacing: 14) {
                    Divider()

                    // 1. Offline Custodian Challenge-Response
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Offline Custodian Challenge-Response")
                            .font(.subheadline.weight(.semibold))
                        Text("Zero-server P-256 ECDSA unlock. Save the generated offline HTML signer for a trusted partner; CoreVeto only keeps the public key.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        if acc.hasCustodianConfigured, let fp = acc.custodianFingerprint {
                            HStack(spacing: 8) {
                                Image(systemName: "person.badge.key.fill")
                                    .foregroundStyle(.green)
                                Text("\(acc.custodianLabel ?? "Trusted Custodian") · CV1:\(fp)")
                                    .font(.caption.weight(.semibold).monospaced())
                                Spacer()
                                Button("Remove Custodian", role: .destructive) {
                                    Task { await viewModel.submit(.setCustodianPublicKey(publicKeyBase64: nil, label: nil)) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        } else {
                            HStack(spacing: 8) {
                                TextField("Custodian name (optional)", text: $custodianLabelDraft)
                                    .textFieldStyle(.roundedBorder)
                                    .frame(maxWidth: 220)
                                Button("Generate Keypair & Save Signer HTML…") {
                                    generateAndSaveCustodianSigner()
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                Button(showExistingCustodianKeyField ? "Hide Key Input" : "Enter Existing Public Key") {
                                    showExistingCustodianKeyField.toggle()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            if showExistingCustodianKeyField {
                                HStack(spacing: 8) {
                                    TextField("P-256 X9.63 public key (base64)", text: $custodianPubKeyDraft)
                                        .textFieldStyle(.roundedBorder)
                                    Button("Save Key") {
                                        let key = custodianPubKeyDraft
                                        let label = custodianLabelDraft.isEmpty ? nil : custodianLabelDraft
                                        custodianPubKeyDraft = ""
                                        Task { await viewModel.submit(.setCustodianPublicKey(publicKeyBase64: key, label: label)) }
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(custodianPubKeyDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                }
                            }
                        }
                    }

                    Divider()

                    // 2. Alert Notifications (Webhook)
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Alert Notifications (Webhook)")
                            .font(.subheadline.weight(.semibold))
                        Text("Sends instant push alerts to your phone or a trusted partner via ntfy, Discord, or Slack on tamper, cooldown, override, or uninstall events. Zero websites or browsing history are ever sent.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        HStack(spacing: 8) {
                            TextField("ntfy.sh/your-private-topic (HTTPS URL)", text: $witnessURLDraft)
                                .textFieldStyle(.roundedBorder)

                            Button("Generate Private ntfy Topic") {
                                let token = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(12).lowercased()
                                let schemePrefix = "https://"
                                witnessURLDraft = "\(schemePrefix)ntfy.sh/coreveto-\(token)"
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)

                            if let topic = extractNtfyTopic(from: witnessURLDraft) {
                                Button("Copy Topic") {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString(topic, forType: .string)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .help("Copy '\(topic)' to paste into the ntfy mobile app")
                            }
                        }

                        ClickableDisclosureGroup("How to set up alerts (30 seconds)", isExpanded: $showWebhookGuide) {
                            VStack(alignment: .leading, spacing: 8) {
                                Picker("Alert Service", selection: $webhookGuideTab) {
                                    ForEach(WebhookGuidePlatform.allCases) { tab in
                                        Text(tab.rawValue).tag(tab)
                                    }
                                }
                                .pickerStyle(.segmented)
                                .labelsHidden()
                                .frame(maxWidth: 340)

                                Text(webhookGuideTab.instructions)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                            .padding(.top, 4)
                        }
                        .font(.caption.weight(.medium))

                        HStack(spacing: 16) {
                            Toggle("Tamper", isOn: $witnessTamperDraft).toggleStyle(.checkbox)
                            Toggle("Cooldowns", isOn: $witnessCooldownDraft).toggleStyle(.checkbox)
                            Toggle("Overrides", isOn: $witnessOverrideDraft).toggleStyle(.checkbox)
                            Toggle("Uninstall", isOn: $witnessUninstallDraft).toggleStyle(.checkbox)
                        }
                        .font(.caption)

                        HStack(spacing: 8) {
                            Button("Save Webhook") {
                                let cleaned = witnessURLDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                                Task {
                                    await viewModel.submit(.setWitnessWebhook(
                                        url: cleaned.isEmpty ? nil : cleaned,
                                        notifyOnTamper: witnessTamperDraft,
                                        notifyOnCooldown: witnessCooldownDraft,
                                        notifyOnOverride: witnessOverrideDraft,
                                        notifyOnUninstall: witnessUninstallDraft
                                    ))
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)

                            Button(isTestingWitness ? "Sending…" : "Send Test Ping") {
                                isTestingWitness = true
                                Task {
                                    await viewModel.sendWitnessTestPing()
                                    isTestingWitness = false
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(isTestingWitness || !acc.hasWitnessWebhookConfigured)

                            if acc.hasWitnessWebhookConfigured {
                                Button("Remove Webhook", role: .destructive) {
                                    Task {
                                        await viewModel.submit(.setWitnessWebhook(
                                            url: nil,
                                            notifyOnTamper: true,
                                            notifyOnCooldown: true,
                                            notifyOnOverride: true,
                                            notifyOnUninstall: true
                                        ))
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }

                    Divider()

                    // 3. Block-Page Note & Unlock Pause
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Block-Page Note & Unlock Pause")
                            .font(.subheadline.weight(.semibold))
                        Text("Shows a personal reminder on CoreVeto block pages and adds an optional short pause before confirming unlocks.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        HStack(spacing: 8) {
                            TextField("Why I locked this (shown on block screen)", text: $commitmentNoteDraft)
                                .textFieldStyle(.roundedBorder)
                            Button("Save Note") {
                                Task { await viewModel.submit(.setCommitmentNote(commitmentNoteDraft)) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 10) {
                                Text("Unlock Pause Duration")
                                    .font(.caption.weight(.medium))
                                Slider(
                                    value: $reflectionSecondsDraft,
                                    in: 0...60,
                                    step: 5
                                ) { editing in
                                    if !editing {
                                        let target = Int(reflectionSecondsDraft.rounded())
                                        if target != viewModel.configuration.accountability.cooldownReflectionSeconds {
                                            Task { await viewModel.submit(.setCooldownReflectionSeconds(target)) }
                                        }
                                    }
                                }
                                .frame(maxWidth: 220)
                                Text(Int(reflectionSecondsDraft.rounded()) == 0 ? "Off" : "\(Int(reflectionSecondsDraft.rounded()))s")
                                    .font(.caption.monospacedDigit().weight(.semibold))
                                    .frame(width: 34, alignment: .trailing)
                                    .foregroundStyle(Int(reflectionSecondsDraft.rounded()) == 0 ? .secondary : .primary)
                                Spacer()
                            }

                            Picker(
                                "Unlock Pause Scope",
                                selection: Binding(
                                    get: { acc.cooldownReflectionCriticalOnly },
                                    set: { criticalOnly in
                                        Task { await viewModel.submit(.setCooldownReflectionCriticalOnly(criticalOnly)) }
                                    }
                                )
                            ) {
                                Text("Core Shields & Uninstall Only (Recommended)").tag(true)
                                Text("All Pending Unlocks").tag(false)
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .frame(maxWidth: 420)

                            Text("Recommended: skips the pause on accidental website, keyword, or app false positives while still pausing before disabling core shields or uninstalling. Typing a note is optional.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(.top, 6)
            } label: {
                HStack(spacing: 8) {
                    Label("Accountability & Unlock Safeguards", systemImage: "person.2.badge.key.fill")
                        .font(.headline)
                    if acc.hasAnyAccountabilityFeatureActive {
                        Text("Active")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.15), in: Capsule())
                            .foregroundStyle(.green)
                    }
                    Spacer()
                }
            }
            .padding(.vertical, 4)
        }
    }

    private func syncAccountabilityDrafts() {
        let acc = viewModel.configuration.accountability
        custodianLabelDraft = acc.custodianLabel ?? ""
        witnessURLDraft = acc.witnessWebhookURL ?? ""
        witnessTamperDraft = acc.witnessNotifyOnTamper
        witnessCooldownDraft = acc.witnessNotifyOnCooldown
        witnessOverrideDraft = acc.witnessNotifyOnOverride
        witnessUninstallDraft = acc.witnessNotifyOnUninstall
        commitmentNoteDraft = acc.commitmentNote
        reflectionSecondsDraft = Double(acc.cooldownReflectionSeconds)
    }

    private enum WebhookGuidePlatform: String, CaseIterable, Identifiable {
        case ntfy = "ntfy.sh (Easiest)"
        case discord = "Discord"
        case slack = "Slack"
        var id: String { rawValue }

        var instructions: String {
            switch self {
            case .ntfy:
                return "1. Click 'Generate Private ntfy Topic' above and click 'Save Webhook'.\n2. Install the free ntfy app on your phone (iOS/Android) — no account needed.\n3. Tap '+' → paste the copied topic name (or subscribe to the same topic) → click 'Send Test Ping' to verify."
            case .discord:
                return "1. In a private Discord server, open Channel Settings → Integrations → Webhooks → New Webhook.\n2. Copy the Webhook URL and paste it above, then click 'Save Webhook'.\n3. Click 'Send Test Ping' — CoreVeto formats alerts automatically for Discord."
            case .slack:
                return "1. In Slack, open Your Apps → Incoming Webhooks → Activate → Add New Webhook to Workspace.\n2. Pick a private channel, copy the Webhook URL, paste it above, and click 'Save Webhook'.\n3. Click 'Send Test Ping' — CoreVeto formats alerts automatically for Slack."
            }
        }
    }

    private func extractNtfyTopic(from rawURL: String) -> String? {
        guard let url = URL(string: rawURL.trimmingCharacters(in: .whitespacesAndNewlines)),
              let host = url.host?.lowercased(),
              host.contains("ntfy")
        else {
            return nil
        }
        let topic = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return topic.isEmpty ? nil : topic
    }

    private func generateAndSaveCustodianSigner() {
        let pair = CustodianCrypto.generateKeypair()
        let label = custodianLabelDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        let html = CustodianCrypto.generateOfflineCustodianHTML(
            privateKeyJWKJSON: pair.privateKeyJWKJSON,
            fingerprint: pair.fingerprint,
            label: label.isEmpty ? nil : label
        )

        let panel = NSSavePanel()
        panel.title = "Save Offline Custodian Signer"
        panel.message = "Send this file to your trusted custodian or store it offline. CoreVeto keeps only the public key."
        panel.nameFieldStringValue = "CoreVeto-Custodian.html"
        panel.allowedContentTypes = [.html]
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let destinationURL = panel.url else {
            return
        }

        do {
            try html.write(to: destinationURL, atomically: true, encoding: .utf8)
            Task {
                await viewModel.submit(
                    .setCustodianPublicKey(
                        publicKeyBase64: pair.publicKeyBase64,
                        label: label.isEmpty ? nil : label
                    )
                )
            }
        } catch {
            viewModel.errorBannerMessage = "Could not save signer file: \(error.localizedDescription)"
        }
    }

    // MARK: - Block 2c: Hardware Boot & Recovery Lock (Advanced, Collapsed Disclosure)

    private var hardwareBootLockCard: some View {
        let mode = viewModel.configuration.accountability.hardwareBootLockMode
        let status = viewModel.hardwareBootStatus
        let mdm = viewModel.localSelfMDM
        let preFlight = LocalMDMPreFlightReport.evaluate(bootStatus: status, localState: mdm, at: viewModel.now)

        return GroupBox {
            ClickableDisclosureGroup(isExpanded: $showHardwareBootSection) {
                VStack(alignment: .leading, spacing: 14) {
                    Divider()

                    Text("Apple restricts Apple Silicon Recovery Mode locks (SetRecoveryLock) strictly to enrolled MDM servers — normal apps and even root daemons cannot set it directly. Most users do not need this extra hardware layer.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    HStack(spacing: 12) {
                        Picker("Hardware Lock Mode", selection: Binding(
                            get: { mode },
                            set: { newMode in Task { await viewModel.submit(.setHardwareBootLockMode(newMode)) } }
                        )) {
                            Text("Off").tag(HardwareBootLockMode.off)
                            Text("Partner MDM").tag(HardwareBootLockMode.partnerMDM)
                            Text("Local Self-MDM").tag(HardwareBootLockMode.localSelfMDM)
                        }
                        .pickerStyle(.segmented)
                        .frame(maxWidth: 420)

                        Spacer()

                        Button("Refresh Status") {
                            Task { await viewModel.refreshHardwareBootStatus() }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(!viewModel.isConnectedToDaemon)
                    }

                    // Live Hardware Status Strip
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Hardware Readiness")
                            .font(.subheadline.weight(.semibold))
                        HStack(spacing: 14) {
                            hardwareBadge(
                                label: status.architecture == .appleSilicon ? "Apple Silicon" : (status.architecture == .intel ? "Intel Mac" : "Unknown Arch"),
                                ok: status.architecture != .unknown
                            )
                            hardwareBadge(label: "Supervised", ok: status.isSupervised)
                            hardwareBadge(label: "Bootstrap Token", ok: status.bootstrapTokenEscrowed || mdm.bootstrapTokenEscrowedLocally)
                            hardwareBadge(label: "Volume Owner", ok: status.hasFileVaultVolumeOwner)
                            if let fw = status.intelFirmwarePasswordEnabled {
                                hardwareBadge(label: "EFI Firmware Password", ok: fw)
                            }
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))

                    if mode == .partnerMDM {
                        Divider()
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Partner MDM (Easiest — ~5 min, no certs to manage)")
                                .font(.subheadline.weight(.semibold))
                            VStack(alignment: .leading, spacing: 5) {
                                hardwareBadge(
                                    label: "1. Partner creates a free Jamf Now (3 devices) or ManageEngine MDM Plus (25 devices) account and completes its built-in Apple Push wizard.",
                                    ok: false
                                )
                                hardwareBadge(
                                    label: "2. Install & approve the enrollment profile in System Settings → Device Management.",
                                    ok: status.isSupervised
                                )
                                hardwareBadge(
                                    label: "3. Partner enables Recovery Lock and holds the password (Bootstrap Token escrowed).",
                                    ok: status.bootstrapTokenEscrowed
                                )
                                hardwareBadge(
                                    label: "4. Optionally export the Erase-Lock profile below and lock the Device Management pane.",
                                    ok: viewModel.configuration.shields.blockedSettingsItems.contains("device management / profiles")
                                        || viewModel.configuration.shields.blockedSettingsItems.contains("profiles")
                                )
                            }
                            HStack(spacing: 8) {
                                Button("Export Erase-Lock MDM Profile…") {
                                    Task {
                                        if let payload = await viewModel.exportMDMRestrictionsProfile(blockErase: true) {
                                            saveProfilePayload(payload)
                                        }
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(!viewModel.isConnectedToDaemon)

                                Button("Lock Profiles Settings Pane") {
                                    Task {
                                        await viewModel.submit(.setProtectSensitiveSettingsPanes(true))
                                        await viewModel.submit(.addBlockedSettingsItems(["profiles", "device management"]))
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    } else if mode == .localSelfMDM {
                        Divider()
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Local Loopback Self-MDM (Expert — requires APNs .p12 certificate)")
                                .font(.subheadline.weight(.semibold))
                            Text("Runs strictly on 127.0.0.1:\(mdm.port). Your APNs cert is used solely to wake macOS mdmclient via Apple's push gateway. Auto-disarms at ≤7 days before cert expiry.")
                                .font(.caption)
                                .foregroundStyle(.secondary)

                            // Step 1: APNs Cert Import + Setup Guide
                            Text("Step 1 — Import APNs Push Certificate (.p12)")
                                .font(.caption.weight(.semibold))
                            ClickableDisclosureGroup("Step 1 Guide: How to get an APNs .p12 certificate", isExpanded: $showAPNSGuide) {
                                Text("1. Obtain an Apple MDM vendor-signed CSR (via Apple Developer Enterprise, or a free CSR signer such as mdmcert.download).\n2. Upload that signed CSR to Apple's Push Certificates Portal (identity.apple.com) and download the resulting .pem certificate.\n3. Combine the .pem certificate with its private key into a password-protected .p12 file (via Keychain Access → Export, or openssl pkcs12 -export).\n4. Enter the .p12 passphrase below and click 'Import APNs .p12…'.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                                    .padding(.top, 4)
                            }
                            .font(.caption.weight(.medium))

                            HStack(spacing: 8) {
                                SecureField("APNs .p12 passphrase", text: $apnsPassphraseDraft)
                                    .textFieldStyle(.roundedBorder)
                                    .frame(maxWidth: 200)
                                Button("Import APNs .p12…") {
                                    importAPNSP12()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(!viewModel.isConnectedToDaemon)
                                if let days = mdm.apnsDaysRemaining(at: viewModel.now) {
                                    Text("\(days)d left")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(days <= 30 ? .orange : .green)
                                }
                            }

                            // Step 2: Enrollment & Live Check-In
                            HStack(spacing: 8) {
                                Button("Export Loopback Enrollment Profile…") {
                                    Task {
                                        if let payload = await viewModel.exportLocalSelfMDMEnrollmentProfile() {
                                            saveProfilePayload(payload)
                                        }
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(mdm.apnsTopic == nil || !viewModel.isConnectedToDaemon)

                                Button("Test Live Check-In (SecurityInfo)") {
                                    Task { await viewModel.triggerLocalMDMSecurityInfoCheck() }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(!mdm.hasPushToken || !viewModel.isConnectedToDaemon)
                            }

                            // Step 3: Verify-Before-Arm Recovery Card
                            HStack(spacing: 8) {
                                SecureField("Recovery Card passphrase", text: $recoveryCardPassphraseDraft)
                                    .textFieldStyle(.roundedBorder)
                                    .frame(maxWidth: 200)
                                Button("Export Recovery Card…") {
                                    exportRecoveryLockCard()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(recoveryCardPassphraseDraft.isEmpty || !viewModel.isConnectedToDaemon)
                                Button("Verify Saved Card…") {
                                    verifyRecoveryLockCard()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(recoveryCardPassphraseDraft.isEmpty && verifyCardPassphraseDraft.isEmpty || !viewModel.isConnectedToDaemon)
                            }

                            // Live 6-Gate Pre-Flight List
                            VStack(alignment: .leading, spacing: 3) {
                                hardwareBadge(label: "Apple Silicon + macOS 11.5+", ok: preFlight.appleSiliconAndOSReady)
                                hardwareBadge(label: "Supervised + Push Token", ok: preFlight.supervisedMDMReady)
                                hardwareBadge(label: "Bootstrap Token Escrowed", ok: preFlight.bootstrapTokenReady)
                                hardwareBadge(label: "FileVault Volume Owner", ok: preFlight.volumeOwnerReady)
                                hardwareBadge(label: "APNs >30d + Live Check-In (<15m)", ok: preFlight.apnsAndLiveCheckInReady)
                                hardwareBadge(label: "Recovery Lock Card Verified", ok: preFlight.recoveryCardVerified)
                            }

                            HStack(spacing: 8) {
                                if mdm.recoveryLockVerifiedActive == true {
                                    if viewModel.recoveryLockDisarmAuthorizedAt != nil {
                                        Button("Execute Authorized Disarm") {
                                            Task { await viewModel.executeAuthorizedRecoveryLockDisarm() }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .tint(.orange)
                                        .controlSize(.small)
                                    } else {
                                        Button("Request Recovery Lock Disarm") {
                                            Task { await viewModel.submit(.requestDisarmHardwareRecoveryLock) }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                } else {
                                    Button("Arm Hardware Recovery Lock") {
                                        Task { await viewModel.armLocalMDMRecoveryLock() }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(.red)
                                    .controlSize(.small)
                                    .disabled(!preFlight.canArmRecoveryLock || !viewModel.isConnectedToDaemon)
                                }
                            }

                            if let err = mdm.lastMDMError {
                                Text(err)
                                    .font(.caption2)
                                    .foregroundStyle(.red)
                            }
                        }
                    }
                }
                .padding(.top, 6)
            } label: {
                HStack(spacing: 8) {
                    Label("Hardware Recovery Lock (Expert · MDM Required)", systemImage: "cpu.fill")
                        .font(.headline)
                    if mode != .off {
                        Text(mode == .partnerMDM ? "Partner MDM" : "Local Self-MDM")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.indigo.opacity(0.15), in: Capsule())
                            .foregroundStyle(.indigo)
                    }
                    Spacer()
                }
            }
            .padding(.vertical, 4)
        }
    }

    private func hardwareBadge(label: String, ok: Bool) -> some View {
        HStack(spacing: 4) {
            Image(systemName: ok ? "checkmark.circle.fill" : "circle.dashed")
                .font(.caption2)
                .foregroundStyle(ok ? .green : .secondary)
            Text(label)
                .font(.caption2)
                .foregroundStyle(ok ? .primary : .secondary)
        }
    }

    private func saveProfilePayload(_ payload: MobileConfigExportPayload) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = payload.fileName
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try payload.profileData.write(to: url, options: [.atomic])
            viewModel.statusBannerMessage = "Saved \(payload.fileName)."
        } catch {
            viewModel.errorBannerMessage = "Failed to save profile: \(error.localizedDescription)"
        }
    }

    private func importAPNSP12() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.pkcs12]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let data = try Data(contentsOf: url)
            let pass = apnsPassphraseDraft
            apnsPassphraseDraft = ""
            Task { await viewModel.importLocalMDMAPNSCert(data: data, passphrase: pass) }
        } catch {
            viewModel.errorBannerMessage = "Could not read .p12 file: \(error.localizedDescription)"
        }
    }

    private func exportRecoveryLockCard() {
        let pass = recoveryCardPassphraseDraft
        Task {
            guard let json = await viewModel.prepareRecoveryLockCard(passphrase: pass) else { return }
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "CoreVeto-RecoveryLock-Card.json"
            panel.allowedContentTypes = [.json]
            panel.canCreateDirectories = true
            guard panel.runModal() == .OK, let url = panel.url else { return }
            do {
                try Data(json.utf8).write(to: url, options: [.atomic])
                viewModel.statusBannerMessage = "Saved Recovery Lock Card. Now click 'Verify Saved Card…' to unlock arming."
            } catch {
                viewModel.errorBannerMessage = "Failed to save Recovery Lock Card: \(error.localizedDescription)"
            }
        }
    }

    private func verifyRecoveryLockCard() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let json = try String(contentsOf: url, encoding: .utf8)
            let pass = verifyCardPassphraseDraft.isEmpty ? recoveryCardPassphraseDraft : verifyCardPassphraseDraft
            recoveryCardPassphraseDraft = ""
            verifyCardPassphraseDraft = ""
            Task { await viewModel.verifyRecoveryLockCard(cardJSON: json, passphrase: pass) }
        } catch {
            viewModel.errorBannerMessage = "Could not read Recovery Lock Card: \(error.localizedDescription)"
        }
    }

    private var profileHardeningCard: some View {
        GroupBox {
            ClickableDisclosureGroup(isExpanded: $showProfilesSection) {
                VStack(alignment: .leading, spacing: 10) {
                    Divider()
                    ProfileHardeningSection(viewModel: viewModel)
                }
                .padding(.top, 6)
            } label: {
                HStack(spacing: 8) {
                    Label("Profile Hardening (.mobileconfig)", systemImage: "doc.badge.gearshape")
                        .font(.headline)
                    if viewModel.hasInstalledCoreGuardProfiles {
                        Text("Installed")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.15), in: Capsule())
                            .foregroundStyle(.green)
                    }
                    Spacer()
                }
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: - Block 3: Tamper Protection Tier

    private func tamperProtectionTierCard(proxy: ScrollViewProxy) -> some View {
        let shields = viewModel.configuration.shields
        let activeTier = shields.effectiveTamperProtectionTier

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "Tamper Protection Tier",
                    systemImage: "shield.lefthalf.filled.badge.checkmark",
                    help: PolicyHelpContent(
                        title: "Tamper Protection Tier",
                        summary: "Protects CoreVeto's background service, clock integrity, and config files against bypassing or deletion.",
                        howToUse: "Choose Standard for most users (Terminal keeps working), or Strict to block Terminal, shells, and Activity Monitor while shielded.",
                        cooldownNote: "Lowering tamper protections waits out your Cooldown Delay."
                    )
                )

                VStack(spacing: 8) {
                    ForEach(TamperProtectionTier.allCases, id: \.self) { tier in
                        tamperTierRow(tier: tier, isSelected: activeTier == tier)
                    }
                }

                if activeTier == nil {
                    HStack(spacing: 8) {
                        Image(systemName: "slider.horizontal.3")
                            .foregroundStyle(.orange)
                        Text("Custom combination of individual tamper switches is active.")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Apply Standard") {
                            Task { await viewModel.submit(.setTamperProtectionTier(.standard)) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                        Button("Inspect") {
                            jumpToAdvanced(anchor: "tamper-advanced-switches", proxy: proxy)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                }

                if shields.demoteAdminWhileLocked {
                    activeStandardUserQuickStrip(shields: shields)
                }

                ClickableDisclosureGroup(isExpanded: $showTamperDetails) {
                    VStack(alignment: .leading, spacing: 5) {
                        detailRow(
                            title: "Standard tier",
                            detail: "Enables KeepAlive LaunchDaemon + LaunchAgent watchdog (daemonProtectionEnabled), OnlineClockVerifier NTP rollback defense & visudo-validated sudoers protections (systemTimeAndAuthProtectionEnabled, CLI Balanced), and chflags schg immutable enforcement files (lockEnforcementFilesImmutable)."
                        )
                        detailRow(
                            title: "Strict tier additions",
                            detail: "Raises CLI self-protection to Strict (restricts sudo shell escapes, scripting runtimes, and broad file utilities) and terminates Terminal, iTerm2, Warp, Alacritty, Kitty, and Activity Monitor while shielded (blockTerminalAndActivityMonitorWhenLocked)."
                        )
                    }
                } label: {
                    Text("What this enforces")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 4)
        }
    }

    private func tamperTierRow(tier: TamperProtectionTier, isSelected: Bool) -> some View {
        let iconName = isSelected ? "largecircle.fill.circle" : "circle"
        let iconColor: Color = isSelected ? Color.accentColor : .secondary
        let fillColor: Color = isSelected ? Color.accentColor.opacity(0.10) : Color.secondary.opacity(0.05)
        let strokeColor: Color = isSelected ? Color.accentColor.opacity(0.5) : Color.clear

        return Button {
            Task { await viewModel.submit(.setTamperProtectionTier(tier)) }
        } label: {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: iconName)
                    .font(.body)
                    .foregroundStyle(iconColor)
                    .padding(.top, 1)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(tier.displayTitle)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                        if isSelected {
                            Text("Active")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(Color.accentColor.opacity(0.16), in: Capsule())
                                .foregroundStyle(Color.accentColor)
                        }
                    }
                    Text(tier.shortDescription)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
            }
            .padding(9)
            .background(fillColor, in: RoundedRectangle(cornerRadius: 8))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(strokeColor, lineWidth: 1.5)
            )
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private func activeStandardUserQuickStrip(shields: ShieldProtectionPolicy) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            if shields.isTemporaryAdminWindowActive(at: viewModel.now) {
                let remaining = shields.temporaryAdminWindowRemainingSeconds(at: viewModel.now)
                HStack(spacing: 8) {
                    Label("Temporary Admin Window active — re-locks in \(CoreGuardFormatters.formatCountdown(remaining))", systemImage: "key.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.green)
                    Spacer()
                    Button("Re-Lock Standard User Now") {
                        Task { await viewModel.submit(.endTemporaryAdminWindow) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.small)
                }
            } else {
                HStack(spacing: 8) {
                    Label("Standard-User Lock active", systemImage: "person.badge.shield.checkmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("Request Admin (15m)") {
                        Task { await viewModel.submit(.requestTemporaryAdminWindow(durationMinutes: 15)) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Button("Request Admin (30m)") {
                        Task { await viewModel.submit(.requestTemporaryAdminWindow(durationMinutes: 30)) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            if !viewModel.demotedAdminUsers.isEmpty {
                Text("Standard-mode user(s): \(viewModel.demotedAdminUsers.sorted().joined(separator: ", "))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(8)
        .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Block 4: Advanced & Individual Tamper Controls

    private var advancedTamperCard: some View {
        GroupBox {
            ClickableDisclosureGroup(isExpanded: $showAdvancedTamper) {
                VStack(alignment: .leading, spacing: 14) {
                    individualTamperSwitchesSection
                    Divider()
                    temporaryStandardUserSection
                    Divider()
                    cooldownBehaviorAndLinksSection
                }
                .padding(.top, 4)
            } label: {
                Text("Advanced & Individual Tamper Controls")
                    .font(.subheadline.weight(.semibold))
            }
            .padding(.vertical, 2)
        }
    }

    private var individualTamperSwitchesSection: some View {
        let shields = viewModel.configuration.shields

        return VStack(alignment: .leading, spacing: 10) {
            Text("Individual Tamper Switches")
                .font(.subheadline.weight(.semibold))
                .id("tamper-advanced-switches")

            PolicyToggleRow(
                title: "Background Service Protection (Always-On Enforcement)",
                subtitle: "Keeps CoreVeto running continuously via LaunchDaemon KeepAlive + LaunchAgent watchdog.",
                isOn: Binding(
                    get: { shields.daemonProtectionEnabled },
                    set: { value in Task { await viewModel.submit(.setDaemonProtectionEnabled(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Background Service Protection",
                    summary: "Keeps CoreVeto's background service alive and automatically restarts it if killed.",
                    howToUse: "Included in Standard and Strict tiers.",
                    cooldownNote: "Waits out your Cooldown Delay to disable."
                )
            )

            PolicyToggleRow(
                title: "System Time & Administrative Lock",
                subtitle: "Blocks clock rollback and protects CoreVeto via sudoers + tamper checks.",
                isOn: Binding(
                    get: { shields.systemTimeAndAuthProtectionEnabled },
                    set: { value in Task { await viewModel.submit(.setSystemTimeAndAuthProtectionEnabled(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "System Time & Auth Lock",
                    summary: "Detects clock rollback via NTP (OnlineClockVerifier) and protects CoreVeto directories/daemons from CLI tampering.",
                    howToUse: "Included in Standard and Strict tiers.",
                    cooldownNote: "Waits out your Cooldown Delay to disable."
                )
            )

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Command-Line Tamper Shield Mode")
                            .font(.subheadline.weight(.medium))
                        Text(shields.cliSelfProtectionLevel.summary)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Picker(
                        "Command-Line Tamper Shield",
                        selection: Binding(
                            get: { shields.cliSelfProtectionLevel },
                            set: { level in Task { await viewModel.setCLISelfProtectionLevel(level) } }
                        )
                    ) {
                        ForEach(CLISelfProtectionLevel.allCases, id: \.self) { level in
                            Text(level.displayName).tag(level)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 240)
                }

                if !shields.systemTimeAndAuthProtectionEnabled {
                    Text("Applies whenever System Time & Administrative Lock is enabled.")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
            .padding(.leading, 20)

            PolicyToggleRow(
                title: "Lock Configuration Files (chflags schg)",
                subtitle: "Applies macOS system immutable flag to hosts, pf anchor, and browser policies.",
                isOn: Binding(
                    get: { shields.lockEnforcementFilesImmutable },
                    set: { value in Task { await viewModel.submit(.setLockEnforcementFilesImmutable(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Lock Configuration Files",
                    summary: "Sets chflags schg on managed enforcement files so they cannot be edited directly.",
                    howToUse: "Included in Standard and Strict tiers.",
                    cooldownNote: "Waits out your Cooldown Delay to disable."
                )
            )

            PolicyToggleRow(
                title: "Block Terminal, Shells & System Inspectors While Shielded",
                subtitle: "Closes Terminal, iTerm2, Warp, Alacritty, Kitty, and Activity Monitor.",
                isOn: Binding(
                    get: { shields.blockTerminalAndActivityMonitorWhenLocked },
                    set: { value in Task { await viewModel.submit(.setBlockTerminalAndActivityMonitor(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Block Terminal & Activity Monitor",
                    summary: "Terminates terminal and process-inspector apps while protections are active.",
                    howToUse: "Included in Strict tier.",
                    cooldownNote: "Waits out your Cooldown Delay to disable."
                )
            )

            PolicyToggleRow(
                title: "Block iPhone Mirroring",
                subtitle: "Closes Apple's iPhone Mirroring app so traffic cannot bypass macOS DNS and firewall locks via your phone.",
                isOn: Binding(
                    get: { shields.blockIPhoneMirroringWhenLocked },
                    set: { value in Task { await viewModel.submit(.setBlockIPhoneMirroring(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Block iPhone Mirroring",
                    summary: "Terminates com.apple.ScreenContinuity (iPhone Mirroring) while enabled. Leaves AirDrop, Universal Control, and Continuity Camera untouched.",
                    howToUse: "Enable if you want to close the Apple Continuity bypass without restricting your iPhone separately.",
                    cooldownNote: "Waits out your Cooldown Delay to disable."
                )
            )

            PolicyToggleRow(
                title: "Block VMs & Remote Desktop Clients",
                subtitle: "Closes desktop VMs (UTM, Parallels, VMware, VirtualBox) and remote desktop apps (AnyDesk, TeamViewer, RustDesk, Parsec, RDP, Screen Sharing).",
                isOn: Binding(
                    get: { shields.blockVMsAndRemoteDesktopWhenLocked },
                    set: { value in Task { await viewModel.submit(.setBlockVMsAndRemoteDesktop(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Block VMs & Remote Desktop Clients",
                    summary: "Closes desktop virtual machines and remote-access clients that can present an unfiltered browser. Leaves Docker/OrbStack untouched.",
                    howToUse: "Enable when you do not need desktop VMs or remote control sessions while locked.",
                    cooldownNote: "Waits out your Cooldown Delay to disable."
                )
            )

            PolicyToggleRow(
                title: "Block SSH Proxy & Port-Forward Tunnels",
                subtitle: "Closes ssh/autossh only when used with tunnel flags (-D, -L, -R, -w, or matching -o options) and sshuttle. Normal SSH stays allowed.",
                isOn: Binding(
                    get: { shields.blockSSHTunnelsWhenLocked },
                    set: { value in Task { await viewModel.submit(.setBlockSSHTunnels(value)) } }
                ),
                help: PolicyHelpContent(
                    title: "Block SSH Proxy & Port-Forward Tunnels",
                    summary: "Inspects SSH launch arguments via KERN_PROCARGS2 to block SOCKS proxies, port forwards, and TUN tunnels without blocking regular SSH, ProxyJump (-J/-W), or remote commands.",
                    howToUse: "Recommended for developers using Balanced CLI mode who want to keep Terminal and SSH working.",
                    cooldownNote: "Waits out your Cooldown Delay to disable."
                )
            )
        }
    }

    private var temporaryStandardUserSection: some View {
        let shields = viewModel.configuration.shields

        return VStack(alignment: .leading, spacing: 10) {
            Text("Temporary Standard-User Lock (Opt-In)")
                .font(.subheadline.weight(.semibold))
                .id("tamper-advanced-admin")

            PolicyToggleRow(
                title: "Temporary Standard-User Lock While Shielded (Opt-In)",
                subtitle: "Switches your macOS account from Admin to Standard while shields are locked so macOS asks for an Admin password before system changes.",
                isOn: Binding(
                    get: { shields.demoteAdminWhileLocked },
                    set: { newValue in
                        if newValue {
                            showAdminDemotionConfirmation = true
                        } else {
                            Task { await viewModel.submit(.setDemoteAdminWhileLocked(false)) }
                        }
                    }
                ),
                help: PolicyHelpContent(
                    title: "Temporary Standard-User Lock (Opt-In)",
                    summary: "Temporarily removes your user from the macOS admin group via dseditgroup while protections are active.",
                    howToUse: "Only enable if you want macOS to block system-wide Admin prompts without waiting out a cooldown.",
                    cooldownNote: "Disabling waits out your Cooldown Delay (or Emergency Passcode)."
                )
            )
            .disabled(!viewModel.isConnectedAsRootDaemon && !shields.demoteAdminWhileLocked)

            if !viewModel.isConnectedAsRootDaemon {
                Text("Requires the root background service to be installed and running.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 20)
            }

            if shields.demoteAdminWhileLocked {
                VStack(alignment: .leading, spacing: 8) {
                    activeStandardUserQuickStrip(shields: shields)

                    Text("Custom Delay for Temporary Admin Switch")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    HStack(spacing: 6) {
                        ForEach(Self.adminDelayPresets, id: \.label) { preset in
                            let current = shields.adminPrivilegeCustomDelay
                            let isSelected = (preset.seconds == nil && current == nil)
                                || (preset.seconds != nil && current != nil && abs(preset.seconds! - current!) < 1)
                            if isSelected {
                                Button(preset.label) {
                                    Task { await viewModel.submit(.setAdminPrivilegeCustomDelay(preset.seconds)) }
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            } else {
                                Button(preset.label) {
                                    Task { await viewModel.submit(.setAdminPrivilegeCustomDelay(preset.seconds)) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }
                }
                .padding(.leading, 20)
            }
        }
    }

    private var cooldownBehaviorAndLinksSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Cooldown Behavior & Related Protections")
                .font(.subheadline.weight(.semibold))
                .id("tamper-advanced-cooldown")

            PolicyToggleRow(
                title: "Permit Tightening Changes Immediately Without Cooldown",
                subtitle: "Recommended ON. Turning OFF forces every tightening change to wait out a cooldown too.",
                isOn: Binding(
                    get: { viewModel.cooldown.permitDirectTightening },
                    set: { newValue in Task { await viewModel.submit(.setPermitDirectTightening(newValue)) } }
                ),
                help: PolicyHelpContent(
                    title: "Permit Direct Tightening",
                    summary: "Allows adding blocks and strengthening shields immediately while keeping loosening gated behind cooldowns.",
                    howToUse: "Leave ON unless you want even tightening edits delayed.",
                    cooldownNote: "Re-enabling after turning OFF requires Standard Delay."
                )
            )

            Divider()

            HStack(spacing: 10) {
                Button("Configure VPN & Firewall →") {
                    viewModel.selectedTab = .dnsPresets
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Configure Settings & Element Picker →") {
                    viewModel.settingsLockerSubTab = .presets
                    viewModel.selectedTab = .elementPicker
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
    }

    // MARK: - Block 4.5: Updates & Background Service

    private var updatesAndServiceCard: some View {
        GroupBox {
            ClickableDisclosureGroup(
                isExpanded: $showUpdatesAndServiceSection,
                content: {
                    VStack(alignment: .leading, spacing: 12) {
                        PolicyToggleRow(
                            title: "Auto-Install Verified Updates",
                            subtitle: "Silently installs Ed25519-verified official releases when your Mac is idle. Defers to manual install if Accessibility permission would reset.",
                            isOn: Binding(
                                get: { viewModel.configuration.shields.autoInstallVerifiedUpdates },
                                set: { enabled in Task { await viewModel.submit(.setAutoInstallVerifiedUpdates(enabled)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Auto-Install Verified Updates",
                                summary: "When enabled, CoreVeto installs official Ed25519-verified releases automatically after 10 minutes of inactivity.",
                                howToUse: "If an update would change the signing identity and reset macOS Accessibility permissions, auto-install aborts safely and prompts you on the Dashboard.",
                                cooldownNote: "Optional preference — changes apply immediately."
                            )
                        )

                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Installed Version: v\(CoreGuardPaths.daemonVersion)")
                                    .font(.caption.weight(.semibold))
                                    .monospaced()
                                if let checkedAt = viewModel.appUpdateStatus?.checkedAt {
                                    Text("Last checked \(checkedAt.formatted(date: .abbreviated, time: .shortened)) · Checks automatically every 24h")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                } else {
                                    Text("Checks automatically every 24 hours.")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Button(viewModel.isCheckingForUpdates ? "Checking…" : "Check Now") {
                                Task { await viewModel.checkForUpdates() }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(viewModel.isCheckingForUpdates || viewModel.isInstallingAppUpdate || !viewModel.isConnectedToDaemon)
                        }

                        if case let .connected(_, _, isRoot) = viewModel.connectionMode, isRoot {
                            Divider()
                            HStack(spacing: 12) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Background Service Repair")
                                        .font(.subheadline.weight(.medium))
                                    Text("Reinstalls the root LaunchDaemon and locks without erasing your policies or cooldowns. Only needed if macOS updates interrupt the service.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button(viewModel.isInstallingOSProtection ? "Reinstalling…" : "Reinstall Background Service…") {
                                    Task { await viewModel.updateHelperDaemon() }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(viewModel.isInstallingOSProtection)
                            }
                        }
                    }
                    .padding(.top, 8)
                },
                label: {
                    HStack(spacing: 8) {
                        PolicySectionHeader(
                            "Updates & Background Service",
                            systemImage: "arrow.triangle.2.circlepath",
                            help: PolicyHelpContent(
                                title: "Updates & Background Service",
                                summary: "Controls automatic updates and provides one-click service repair without erasing policies or cooldowns.",
                                howToUse: "CoreVeto automatically checks for signed updates every 24 hours. Opt in to Auto-Install only if you want idle, TCC-safe background upgrades.",
                                cooldownNote: "Auto-install toggle applies immediately."
                            )
                        )
                        Spacer()
                        if viewModel.configuration.shields.autoInstallVerifiedUpdates {
                            Text("Auto-Install ON")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.green)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.14), in: Capsule())
                        }
                    }
                }
            )
            .padding(.vertical, 2)
        }
    }

    // MARK: - Block 5: Uninstall CoreGuard

    private var uninstallCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                PolicySectionHeader(
                    "Uninstall CoreVeto",
                    systemImage: "trash",
                    help: PolicyHelpContent(
                        title: "Uninstall CoreVeto",
                        summary: "Safely stops CoreVeto background protection, clears locks, and restores your original system network and browser settings.",
                        howToUse: "Click 'Request Uninstall', wait out the Critical Cooldown (or override with your Emergency Override Passcode), then confirm within the 30-minute window. If `.mobileconfig` profiles are installed, CoreVeto shows their removal password before completing.",
                        cooldownNote: "Always waits out your Cooldown Delay."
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
                            Text("Safely stops protection and restores network/browser settings after the \(CoreGuardFormatters.formatDelay(viewModel.cooldown.effectiveDelay(for: .critical))) critical cooldown.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        if viewModel.hasInstalledCoreGuardProfiles {
                            Text("Installed password-locked .mobileconfig profile(s) detected: removal password(s) will be shown before uninstall finishes.")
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

    // MARK: - Helpers

    private func detailRow(title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text("•")
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.caption.weight(.semibold))
                Text(detail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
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
                    .background(Color.accentColor.opacity(0.12), in: Capsule())
                    .foregroundStyle(.tint)
            }

            HStack(spacing: 6) {
                ForEach(Self.presetsMinutes, id: \.minutes) { preset in
                    let isSelected = selectedMinutes == preset.minutes
                    Button {
                        minutes.wrappedValue = preset.minutes
                    } label: {
                        Text(preset.label)
                            .font(.caption.weight(isSelected ? .semibold : .medium))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .foregroundStyle(isSelected ? Color.accentColor : Color.primary)
                            .background(
                                isSelected ? Color.accentColor.opacity(0.18) : Color.secondary.opacity(0.10),
                                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(
                                        isSelected ? Color.accentColor.opacity(0.6) : Color.clear,
                                        lineWidth: 1.5
                                    )
                            )
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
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
                .accessibilityLabel("Custom delay hours")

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
                .accessibilityLabel("Custom delay minutes")

                Spacer()

                Button(actionTitle) {
                    onCommit(TimeInterval(selectedMinutes * 60))
                }
                .buttonStyle(.borderedProminent)
                .disabled(abs(TimeInterval(selectedMinutes * 60) - currentConfiguredSeconds) < 1)
            }
        }
    }

    private var unifiedButtonTitle: String {
        let proposed = TimeInterval(unifiedMinutes * 60)
        let currentMax = max(viewModel.cooldown.standardDelay, viewModel.cooldown.criticalMinimumDelay)
        if proposed == viewModel.cooldown.standardDelay && proposed == viewModel.cooldown.criticalMinimumDelay {
            return "Unchanged"
        }
        if proposed >= currentMax {
            return "Apply Delay"
        }
        return "Queue Lowering"
    }

    private var backupsCard: some View {
        GroupBox {
            ClickableDisclosureGroup(isExpanded: $showBackupsSection) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 8) {
                        Button("Save to iCloud Drive...") {
                            viewModel.presentICloudBackupSavePanel()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(!viewModel.isICloudDriveAvailable)

                        Button("Restore from iCloud Drive...") {
                            viewModel.presentICloudBackupRestorePanel()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(!viewModel.isICloudDriveAvailable)

                        Button("Export JSON...") {
                            viewModel.presentBackupExportPanel()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button("Export Portable Web Rules...") {
                            viewModel.presentPortableWebRulesExportPanel()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .help("Export universal web rules, keywords, category packs, SafeSearch, YouTube mode, and DNS preset for Windows & Android.")

                        Button("Import JSON...") {
                            viewModel.presentBackupImportPanel()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .help("Imports full macOS backups or cross-platform Portable Web Rules JSON from Windows/Android.")
                    }

                    Text(
                        viewModel.isICloudDriveAvailable
                            ? "Backups exclude override passcodes so restoring onto a locked Mac never bypasses active cooldowns."
                            : "Export and import portable JSON backups locally (iCloud Drive unavailable on this Mac)."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)

                    HStack(spacing: 12) {
                        Toggle("Auto-Sync Policy Backup to iCloud Drive", isOn: $viewModel.autoSyncICloudBackupEnabled)
                            .toggleStyle(.checkbox)
                            .disabled(!viewModel.isICloudDriveAvailable)
                            .font(.caption)
                        Spacer()
                        if let syncedAt = viewModel.lastICloudAutoBackupAt {
                            Text("Last auto-synced: \(syncedAt.formatted(date: .omitted, time: .shortened))")
                                .font(.caption2)
                                .foregroundStyle(.green)
                        }
                    }

                    HStack(spacing: 8) {
                        SecureField("Encrypted iCloud Backup passphrase (min 6 chars)", text: $encryptedBackupPassphrase)
                            .textFieldStyle(.roundedBorder)
                        Button("Save Encrypted") {
                            let pass = encryptedBackupPassphrase
                            encryptedBackupPassphrase = ""
                            _ = viewModel.exportEncryptedICloudBackup(passphrase: pass)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(encryptedBackupPassphrase.count < CloudBackupCrypto.minimumPassphraseLength)
                        Button("Restore Encrypted") {
                            let pass = encryptedBackupPassphrase
                            encryptedBackupPassphrase = ""
                            Task { _ = await viewModel.restoreEncryptedICloudBackup(passphrase: pass) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(encryptedBackupPassphrase.count < CloudBackupCrypto.minimumPassphraseLength)
                    }
                }
                .padding(.top, 8)
            } label: {
                HStack(spacing: 8) {
                    Label("Backups & iCloud Sync", systemImage: "icloud.and.arrow.up")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    if viewModel.isICloudDriveAvailable && viewModel.autoSyncICloudBackupEnabled {
                        Text("iCloud Auto-Sync On")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.14), in: Capsule())
                            .foregroundStyle(.green)
                    }
                }
            }
            .padding(.vertical, 2)
        }
    }

    private var pendingUninstallChange: PendingChange? {
        viewModel.pendingChanges.first { $0.mutation == .authorizeUninstall }
    }

    private func syncDelayDrafts() {
        let stdMins = max(0, min(2880, Int(round(viewModel.cooldown.standardDelay / 60))))
        let critMins = max(0, min(2880, Int(round(viewModel.cooldown.criticalMinimumDelay / 60))))
        unifiedMinutes = max(stdMins, critMins)
    }
}

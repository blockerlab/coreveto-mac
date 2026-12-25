import AppKit
import CorePolicy
import SwiftUI

private func shouldRequireUnlockPause(for change: PendingChange, accountability: AccountabilitySettings) -> Bool {
    guard accountability.cooldownReflectionSeconds > 0 else { return false }
    if accountability.cooldownReflectionCriticalOnly {
        return change.tier == .critical
    }
    return true
}

struct PendingChangesSection: View {
    @Bindable var viewModel: CoreGuardViewModel
    @State private var activeOverrideTarget: PendingChange?
    @State private var activeReflectionTarget: PendingChange?

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Active Countdowns & Confirmation Windows", systemImage: "hourglass")
                        .font(.headline)
                    Spacer()
                    if viewModel.readyToConfirmCount > 0 {
                        Text("\(viewModel.readyToConfirmCount) Ready to Confirm")
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Color.green.opacity(0.15))
                            .foregroundStyle(.green)
                            .clipShape(Capsule())
                    }
                    Text("\(viewModel.pendingChanges.count) pending")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if viewModel.pendingChanges.isEmpty {
                    ContentUnavailableView(
                        "No Active Cooldowns",
                        systemImage: "checkmark.shield",
                        description: Text("Tightening rules applies immediately. Loosening rules or requesting uninstall creates a timed request here with a 30-minute confirmation window.")
                    )
                    .frame(maxWidth: .infinity, minHeight: 110)
                } else {
                    ForEach(viewModel.pendingChanges) { change in
                        PendingChangeRow(
                            change: change,
                            now: viewModel.now,
                            canOverride: viewModel.hasPasscodeConfigured || viewModel.hasCustodianConfigured,
                            onConfirm: {
                                if shouldRequireUnlockPause(for: change, accountability: viewModel.configuration.accountability) {
                                    activeReflectionTarget = change
                                } else {
                                    Task { await viewModel.confirmPendingChange(change.id) }
                                }
                            },
                            onRequestOverride: {
                                activeOverrideTarget = change
                            },
                            onCancel: {
                                Task { await viewModel.cancelPendingChange(change.id) }
                            }
                        )
                        if change.id != viewModel.pendingChanges.last?.id {
                            Divider()
                        }
                    }
                }
            }
            .padding(.vertical, 4)
        }
        .sheet(item: $activeOverrideTarget) { change in
            PendingChangeOverrideSheet(
                change: change,
                viewModel: viewModel,
                onDismiss: { activeOverrideTarget = nil }
            )
        }
        .sheet(item: $activeReflectionTarget) { change in
            ReflectionPauseSheet(
                change: change,
                reflectionSeconds: viewModel.configuration.accountability.cooldownReflectionSeconds,
                commitmentNote: viewModel.configuration.accountability.commitmentNote,
                onConfirm: { note in
                    activeReflectionTarget = nil
                    let trimmed = note.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        if !trimmed.isEmpty {
                            await viewModel.recordLocalReflectionNote(changeSummary: change.mutation.summary, note: trimmed)
                        }
                        await viewModel.confirmPendingChange(change.id)
                    }
                },
                onCancel: { activeReflectionTarget = nil }
            )
        }
    }
}

/// Compact inline cooldown card used at the top of feature screens so pending changes are immediately actionable.
struct InlinePendingCooldownsCard: View {
    let title: String
    let changes: [PendingChange]
    @Bindable var viewModel: CoreGuardViewModel
    var embedInGroupBox: Bool = true

    @State private var overrideTarget: PendingChange?
    @State private var reflectionTarget: PendingChange?

    var body: some View {
        if !changes.isEmpty {
            Group {
                if embedInGroupBox {
                    GroupBox {
                        contentBody
                    }
                } else {
                    contentBody
                }
            }
            .sheet(item: $overrideTarget) { change in
                PendingChangeOverrideSheet(
                    change: change,
                    viewModel: viewModel,
                    onDismiss: { overrideTarget = nil }
                )
            }
            .sheet(item: $reflectionTarget) { change in
                ReflectionPauseSheet(
                    change: change,
                    reflectionSeconds: viewModel.configuration.accountability.cooldownReflectionSeconds,
                    commitmentNote: viewModel.configuration.accountability.commitmentNote,
                    onConfirm: { note in
                        reflectionTarget = nil
                        Task {
                            await viewModel.recordLocalReflectionNote(changeSummary: change.mutation.summary, note: note)
                            await viewModel.confirmPendingChange(change.id)
                        }
                    },
                    onCancel: { reflectionTarget = nil }
                )
            }
        }
    }

    private var contentBody: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let now = max(context.date, viewModel.now)
            let canOverride = viewModel.hasPasscodeConfigured || viewModel.hasCustodianConfigured
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label(title, systemImage: "hourglass.circle.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("Protection & Cooldown →") {
                        viewModel.selectedTab = .cooldownShield
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                }

                ForEach(changes) { change in
                    let status = change.status(at: now)
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Text(change.mutation.summary)
                                .font(.subheadline.weight(.medium))
                            TierBadge(tier: change.tier)
                            Spacer()
                            if case .readyToConfirm = status {
                                Button("Confirm Change") {
                                    if shouldRequireUnlockPause(for: change, accountability: viewModel.configuration.accountability) {
                                        reflectionTarget = change
                                    } else {
                                        Task { await viewModel.confirmPendingChange(change.id) }
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.green)
                                .controlSize(.small)
                            }
                            if canOverride, status != .expired {
                                Button("Override...") {
                                    overrideTarget = change
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            Button("Cancel", role: .destructive) {
                                Task { await viewModel.cancelPendingChange(change.id) }
                            }
                            .buttonStyle(.borderless)
                            .controlSize(.small)
                        }

                        switch status {
                        case let .coolingDown(remaining):
                            Text("Cooling down — ready to confirm in \(CoreGuardFormatters.formatCountdown(remaining))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                        case let .readyToConfirm(expiresIn):
                            Text("Ready to confirm — window expires in \(CoreGuardFormatters.formatCountdown(expiresIn))")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.green)
                                .monospacedDigit()
                        case .expired:
                            Text("Confirmation window expired")
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(.vertical, 4)
        }
    }
}

private struct PendingChangeOverrideSheet: View {
    let change: PendingChange
    @Bindable var viewModel: CoreGuardViewModel
    let onDismiss: () -> Void

    @State private var passcodeInput: String = ""
    @State private var custodianTokenInput: String = ""
    @State private var copiedChallenge: Bool = false

    private var challengeCode: String? {
        guard let pubKey = viewModel.configuration.accountability.custodianPublicKeyBase64 else { return nil }
        return CustodianCrypto.buildChallenge(changeID: change.id, publicKeyBase64: pubKey, at: viewModel.now)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("Unlock / Override", systemImage: "key.fill")
                .font(.headline)
            Text("Apply immediate override for: \(change.mutation.summary)")
                .font(.subheadline)
                .foregroundStyle(.secondary)

            if viewModel.hasCustodianConfigured, let challenge = challengeCode {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Offline Custodian Challenge")
                        .font(.subheadline.weight(.semibold))
                    HStack(spacing: 8) {
                        Text(challenge)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                            .lineLimit(1)
                            .padding(6)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
                        Button(copiedChallenge ? "Copied" : "Copy Challenge") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(challenge, forType: .string)
                            copiedChallenge = true
                        }
                        .controlSize(.small)
                    }
                    TextField("Paste Custodian Token (CVTOK1...)", text: $custodianTokenInput)
                        .textFieldStyle(.roundedBorder)
                    Button("Unlock with Custodian Token") {
                        let token = custodianTokenInput
                        onDismiss()
                        Task { await viewModel.overridePendingChangeWithCustodianToken(change.id, token: token) }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(custodianTokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }

            if viewModel.hasCustodianConfigured && viewModel.hasPasscodeConfigured {
                Divider()
            }

            if viewModel.hasPasscodeConfigured {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Emergency Passcode")
                        .font(.subheadline.weight(.semibold))
                    SecureField("Enter override passcode", text: $passcodeInput)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            guard !passcodeInput.isEmpty else { return }
                            let code = passcodeInput
                            onDismiss()
                            Task { await viewModel.overridePendingChange(change.id, passcode: code) }
                        }
                }
            }

            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: onDismiss)
                if viewModel.hasPasscodeConfigured {
                    Button("Override Now") {
                        let code = passcodeInput
                        onDismiss()
                        Task { await viewModel.overridePendingChange(change.id, passcode: code) }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(passcodeInput.isEmpty)
                }
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}

private struct ReflectionPauseSheet: View {
    let change: PendingChange
    let reflectionSeconds: Int
    let commitmentNote: String
    let onConfirm: (String) -> Void
    let onCancel: () -> Void

    @State private var remainingSeconds: Int
    @State private var reflectionNote: String = ""

    init(
        change: PendingChange,
        reflectionSeconds: Int,
        commitmentNote: String,
        onConfirm: @escaping (String) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.change = change
        self.reflectionSeconds = reflectionSeconds
        self.commitmentNote = commitmentNote
        self.onConfirm = onConfirm
        self.onCancel = onCancel
        _remainingSeconds = State(initialValue: max(0, reflectionSeconds))
    }

    private var canConfirm: Bool {
        remainingSeconds <= 0
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Take a Moment Before Unlocking", systemImage: "pause.circle.fill")
                .font(.headline)

            Text("About to confirm: \(change.mutation.summary)")
                .font(.subheadline)
                .foregroundStyle(.secondary)

            if !commitmentNote.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Text(commitmentNote)
                    .font(.subheadline)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }

            if remainingSeconds > 0 {
                HStack(spacing: 8) {
                    ProgressView(
                        value: Double(max(0, reflectionSeconds - remainingSeconds)),
                        total: Double(max(1, reflectionSeconds))
                    )
                    Text("\(remainingSeconds)s")
                        .font(.caption.monospacedDigit().weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 32, alignment: .trailing)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("Optional note (saved locally to Audit Log)")
                    .font(.caption.weight(.medium))
                TextField("Optional note (saved locally to Audit Log)...", text: $reflectionNote)
                    .textFieldStyle(.roundedBorder)
            }

            HStack {
                Spacer()
                Button("Keep Protection", role: .cancel, action: onCancel)
                Button(remainingSeconds > 0 ? "Wait \(remainingSeconds)s…" : "Confirm Change") {
                    onConfirm(reflectionNote)
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .disabled(!canConfirm)
            }
        }
        .padding(20)
        .frame(width: 440)
        .task {
            while remainingSeconds > 0 {
                try? await Task.sleep(for: .seconds(1))
                if Task.isCancelled { return }
                remainingSeconds = max(0, remainingSeconds - 1)
            }
        }
    }
}

private struct PendingChangeRow: View {
    let change: PendingChange
    let now: Date
    let canOverride: Bool
    let onConfirm: () -> Void
    let onRequestOverride: () -> Void
    let onCancel: () -> Void

    var body: some View {
        let status = change.status(at: now)

        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 8) {
                Text(change.mutation.summary)
                    .font(.subheadline.weight(.semibold))
                TierBadge(tier: change.tier)
                Spacer()

                if case .readyToConfirm = status {
                    Button("Confirm Change", action: onConfirm)
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                }

                if canOverride, status != .expired {
                    Button("Override...", action: onRequestOverride)
                        .buttonStyle(.bordered)
                }

                Button("Cancel", role: .destructive, action: onCancel)
                    .buttonStyle(.borderless)
            }

            progressView(for: status)

            HStack(spacing: 12) {
                statusSubtitle(for: status)
                Spacer()
                Text("Requested \(change.requestedAt.formatted(date: .omitted, time: .shortened)) • Ready \(change.readyAt.formatted(date: .omitted, time: .shortened)) • Expires \(change.expiresAt.formatted(date: .omitted, time: .shortened))")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private func progressView(for status: PendingChangeStatus) -> some View {
        switch status {
        case .coolingDown:
            let total = max(1, change.readyAt.timeIntervalSince(change.requestedAt))
            let elapsed = max(0, min(total, now.timeIntervalSince(change.requestedAt)))
            ProgressView(value: elapsed, total: total)
                .tint(change.tier == .critical ? .red : .orange)
        case .readyToConfirm:
            let windowTotal = max(1, change.expiresAt.timeIntervalSince(change.readyAt))
            let remaining = max(0, min(windowTotal, change.expiresAt.timeIntervalSince(now)))
            ProgressView(value: remaining, total: windowTotal)
                .tint(.green)
        case .expired:
            ProgressView(value: 0, total: 1)
                .tint(.red)
        }
    }

    @ViewBuilder
    private func statusSubtitle(for status: PendingChangeStatus) -> some View {
        switch status {
        case let .coolingDown(remaining):
            Label(
                "Cooling down — ready in \(CoreGuardFormatters.formatCountdown(remaining))",
                systemImage: "clock"
            )
            .font(.caption)
            .foregroundStyle(.secondary)
            .monospacedDigit()
        case let .readyToConfirm(expiresIn):
            Label(
                "Confirmation window open — expires in \(CoreGuardFormatters.formatCountdown(expiresIn))",
                systemImage: "checkmark.circle.fill"
            )
            .font(.caption.weight(.medium))
            .foregroundStyle(.green)
            .monospacedDigit()
        case .expired:
            Label("30-minute confirmation window expired", systemImage: "clock.badge.xmark")
                .font(.caption)
                .foregroundStyle(.red)
        }
    }
}

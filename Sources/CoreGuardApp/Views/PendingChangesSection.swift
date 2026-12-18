import CorePolicy
import SwiftUI

struct PendingChangesSection: View {
    @Bindable var viewModel: CoreGuardViewModel
    @State private var activeOverrideTarget: PendingChange?
    @State private var passcodeInput: String = ""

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
                            hasPasscodeConfigured: viewModel.hasPasscodeConfigured,
                            onConfirm: {
                                Task { await viewModel.confirmPendingChange(change.id) }
                            },
                            onRequestOverride: {
                                passcodeInput = ""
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
            VStack(alignment: .leading, spacing: 16) {
                Label("Emergency Override", systemImage: "key.fill")
                    .font(.headline)
                Text("Apply immediate override for: \(change.mutation.summary)")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                SecureField("Enter override passcode", text: $passcodeInput)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit {
                        submitOverride(for: change)
                    }
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel) {
                        passcodeInput = ""
                        activeOverrideTarget = nil
                    }
                    Button("Verify & Apply") {
                        submitOverride(for: change)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(passcodeInput.isEmpty)
                }
            }
            .padding()
            .frame(width: 420)
        }
    }

    private func submitOverride(for change: PendingChange) {
        guard !passcodeInput.isEmpty else { return }
        let code = passcodeInput
        passcodeInput = ""
        activeOverrideTarget = nil
        Task { await viewModel.overridePendingChange(change.id, passcode: code) }
    }
}

/// Compact inline cooldown card used at the top of feature screens so pending changes are immediately actionable.
struct InlinePendingCooldownsCard: View {
    let title: String
    let changes: [PendingChange]
    @Bindable var viewModel: CoreGuardViewModel

    @State private var overrideTarget: PendingChange?
    @State private var overridePasscode: String = ""

    var body: some View {
        if !changes.isEmpty {
            GroupBox {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let now = max(context.date, viewModel.now)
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
                                            Task { await viewModel.confirmPendingChange(change.id) }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .tint(.green)
                                        .controlSize(.small)
                                    }
                                    if viewModel.hasPasscodeConfigured, status != .expired {
                                        Button("Override...") {
                                            overridePasscode = ""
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
            .sheet(item: $overrideTarget) { change in
                VStack(alignment: .leading, spacing: 14) {
                    Text("Emergency Passcode Override")
                        .font(.headline)
                    Text("Enter your emergency passcode to apply \"\(change.mutation.summary)\" immediately without waiting for the cooldown.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    SecureField("Emergency passcode", text: $overridePasscode)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            submitOverride(for: change)
                        }
                    HStack {
                        Spacer()
                        Button("Cancel") {
                            overridePasscode = ""
                            overrideTarget = nil
                        }
                        Button("Apply Override") {
                            submitOverride(for: change)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(overridePasscode.isEmpty)
                    }
                }
                .padding(20)
                .frame(width: 420)
            }
        }
    }

    private func submitOverride(for change: PendingChange) {
        guard !overridePasscode.isEmpty else { return }
        let code = overridePasscode
        overridePasscode = ""
        overrideTarget = nil
        Task { await viewModel.overridePendingChange(change.id, passcode: code) }
    }
}

private struct PendingChangeRow: View {
    let change: PendingChange
    let now: Date
    let hasPasscodeConfigured: Bool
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

                if hasPasscodeConfigured, status != .expired {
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

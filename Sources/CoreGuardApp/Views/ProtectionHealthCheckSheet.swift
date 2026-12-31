import CorePolicy
import SwiftUI

/// Compact live self-test sheet verifying all 6 CoreVeto protection pillars with 1-click fixes.
struct ProtectionHealthCheckSheet: View {
    @Bindable var viewModel: CoreGuardViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var isVerifying: Bool = false
    @State private var lastVerifiedAt: Date = Date()

    private struct CheckItem: Identifiable {
        let id: String
        let title: String
        let status: Status
        let detail: String
        let fixLabel: String?
        let fixAction: (() -> Void)?

        enum Status {
            case ok
            case warn
            case fail

            var icon: String {
                switch self {
                case .ok: return "checkmark.circle.fill"
                case .warn: return "exclamationmark.triangle.fill"
                case .fail: return "xmark.octagon.fill"
                }
            }

            var color: Color {
                switch self {
                case .ok: return .green
                case .warn: return .orange
                case .fail: return .red
                }
            }
        }
    }

    var body: some View {
        let items = evaluateChecks()
        let passingCount = items.filter { $0.status == .ok }.count

        VStack(spacing: 0) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Verify Protection Health")
                        .font(.title3.weight(.semibold))
                    Text("\(passingCount) of \(items.count) pillars passing · Checked \(lastVerifiedAt.formatted(date: .omitted, time: .standard))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task { await reverify() }
                } label: {
                    if isVerifying {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Re-Verify", systemImage: "arrow.clockwise")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(isVerifying)

                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider()

            ScrollView {
                VStack(spacing: 0) {
                    ForEach(items) { item in
                        HStack(alignment: .center, spacing: 12) {
                            Image(systemName: item.status.icon)
                                .font(.title3)
                                .foregroundStyle(item.status.color)
                                .frame(width: 24)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.title)
                                    .font(.subheadline.weight(.semibold))
                                Text(item.detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 8)
                            if let fixLabel = item.fixLabel, let fixAction = item.fixAction {
                                Button(fixLabel, action: fixAction)
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 11)
                        if item.id != items.last?.id {
                            Divider().padding(.leading, 52)
                        }
                    }
                }
            }
        }
        .frame(minWidth: 590, minHeight: 420)
        .task {
            await reverify()
        }
    }

    private func reverify() async {
        isVerifying = true
        await viewModel.refresh()
        lastVerifiedAt = Date()
        isVerifying = false
    }

    private func evaluateChecks() -> [CheckItem] {
        let config = viewModel.configuration
        var items: [CheckItem] = []

        // 1. Background Protection Service
        if !viewModel.isConnectedToDaemon {
            items.append(CheckItem(
                id: "daemon",
                title: "Background Protection Service",
                status: .fail,
                detail: "Disconnected from coreguardd. Enforcement cannot apply updates until reconnected.",
                fixLabel: "Retry",
                fixAction: { Task { await viewModel.retryDaemonConnection() } }
            ))
        } else if viewModel.isDaemonUpdateAvailable {
            items.append(CheckItem(
                id: "daemon",
                title: "Background Protection Service",
                status: .warn,
                detail: "Connected, but a newer helper daemon version is bundled and ready to install.",
                fixLabel: "Update Helper",
                fixAction: { Task { await viewModel.updateHelperDaemon() } }
            ))
        } else {
            items.append(CheckItem(
                id: "daemon",
                title: "Background Protection Service",
                status: .ok,
                detail: "coreguardd is connected, healthy, and up to date.",
                fixLabel: nil,
                fixAction: nil
            ))
        }

        // 2. Filtering DNS & Anti-Bypass
        let dns = config.dns
        let dohMode = config.browserHardening.browserDoHMode
        if !dns.enforcementEnabled {
            items.append(CheckItem(
                id: "dns",
                title: "Filtering DNS & Anti-Bypass",
                status: .warn,
                detail: "DNS filtering is currently off (system default resolver).",
                fixLabel: "Open DNS",
                fixAction: { dismiss(); viewModel.selectedTab = .dnsPresets }
            ))
        } else if dohMode == .unlocked {
            items.append(CheckItem(
                id: "dns",
                title: "Filtering DNS & Anti-Bypass",
                status: .warn,
                detail: "\(dns.provider.displayName) is active, but Browser Secure DNS (DoH) is Unlocked.",
                fixLabel: "Lock DoH",
                fixAction: { Task { await viewModel.submit(.setBrowserDoHMode(.localProxy)) } }
            ))
        } else {
            let pfText = dns.pfPortBlockEnabled ? "PF port lock active" : "PF port lock off"
            items.append(CheckItem(
                id: "dns",
                title: "Filtering DNS & Anti-Bypass",
                status: .ok,
                detail: "\(dns.provider.displayName) enforced via \(dohMode.displayName) · \(pfText).",
                fixLabel: nil,
                fixAction: nil
            ))
        }

        // 3. Managed Browsers & Incognito Lock
        let bh = config.browserHardening
        if !bh.managedBrowsersEnabled {
            items.append(CheckItem(
                id: "browsers",
                title: "Managed Browsers & Incognito Lock",
                status: .warn,
                detail: "Managed browser policies are turned off.",
                fixLabel: "Open Browsers",
                fixAction: { dismiss(); viewModel.selectedTab = .browserHardening }
            ))
        } else if !bh.disableIncognito {
            items.append(CheckItem(
                id: "browsers",
                title: "Managed Browsers & Incognito Lock",
                status: .warn,
                detail: "Browser policies are active, but Incognito / Private windows are still allowed.",
                fixLabel: "Block Incognito",
                fixAction: { Task { await viewModel.submit(.setDisableIncognito(true)) } }
            ))
        } else {
            items.append(CheckItem(
                id: "browsers",
                title: "Managed Browsers & Incognito Lock",
                status: .ok,
                detail: "Managed browser policies and Incognito blocking are active.",
                fixLabel: nil,
                fixAction: nil
            ))
        }

        // 4. CoreVeto Companion Extension
        let coreVetoStatuses = viewModel.forcedExtensionStatuses.filter {
            $0.extensionName.caseInsensitiveCompare("CoreVeto") == .orderedSame
        }
        if !bh.forceExtensions.contains(where: { $0.caseInsensitiveCompare("CoreVeto") == .orderedSame }) {
            items.append(CheckItem(
                id: "extension",
                title: "CoreVeto Companion Extension",
                status: .warn,
                detail: "CoreVeto is not in Enforced Extensions yet.",
                fixLabel: "Enforce",
                fixAction: { Task { await viewModel.submit(.addForcedExtensions(["CoreVeto"])) } }
            ))
        } else if coreVetoStatuses.isEmpty {
            items.append(CheckItem(
                id: "extension",
                title: "CoreVeto Companion Extension",
                status: .ok,
                detail: "Enforced via policy (waiting for first browser status scan).",
                fixLabel: nil,
                fixAction: nil
            ))
        } else if coreVetoStatuses.allSatisfy({ $0.state == .installed }) {
            items.append(CheckItem(
                id: "extension",
                title: "CoreVeto Companion Extension",
                status: .ok,
                detail: "Installed & active across \(coreVetoStatuses.count) detected browser(s).",
                fixLabel: nil,
                fixAction: nil
            ))
        } else {
            let pendingKinds = Array(Set(coreVetoStatuses.filter { $0.state != .installed }.map(\.browser)))
            items.append(CheckItem(
                id: "extension",
                title: "CoreVeto Companion Extension",
                status: .warn,
                detail: "Pending activation in \(pendingKinds.map(\.displayName).joined(separator: ", ")).",
                fixLabel: "Reload Browsers",
                fixAction: { Task { await viewModel.restartBrowsersForPolicyReload(pendingKinds) } }
            ))
        }

        // 5. macOS Permissions
        if !viewModel.accessibilityGranted {
            items.append(CheckItem(
                id: "permissions",
                title: "macOS Permissions (Accessibility & FDA)",
                status: .warn,
                detail: "Accessibility permission is missing — window keyword scanning is paused.",
                fixLabel: "Accessibility",
                fixAction: { viewModel.openAccessibilitySettings() }
            ))
        } else if !viewModel.daemonHasFullDiskAccess {
            items.append(CheckItem(
                id: "permissions",
                title: "macOS Permissions (Accessibility & FDA)",
                status: .warn,
                detail: "Full Disk Access is not granted to coreguardd (needed for full browser profile protection).",
                fixLabel: "Full Disk Access",
                fixAction: { viewModel.openFullDiskAccessSettings() }
            ))
        } else {
            items.append(CheckItem(
                id: "permissions",
                title: "macOS Permissions (Accessibility & FDA)",
                status: .ok,
                detail: "Accessibility and Full Disk Access permissions are granted.",
                fixLabel: nil,
                fixAction: nil
            ))
        }

        // 6. Resource & Tamper Integrity
        if viewModel.resourceProtectorErrors.isEmpty {
            items.append(CheckItem(
                id: "integrity",
                title: "Resource & Tamper Integrity",
                status: .ok,
                detail: "Zero protected app/folder lock errors reported.",
                fixLabel: nil,
                fixAction: nil
            ))
        } else {
            items.append(CheckItem(
                id: "integrity",
                title: "Resource & Tamper Integrity",
                status: .fail,
                detail: "\(viewModel.resourceProtectorErrors.count) protected path error(s) need attention.",
                fixLabel: "Inspect",
                fixAction: { dismiss(); viewModel.selectedTab = .protector }
            ))
        }

        return items
    }
}

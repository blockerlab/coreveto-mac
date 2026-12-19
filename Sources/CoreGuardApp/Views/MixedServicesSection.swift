import CorePolicy
import SwiftUI

/// Per-service switches for mixed-content platforms (Telegram, Reddit, Discord, ...).
/// Every switch is OFF by default; once ON, a scope picker chooses between blocking the
/// native app, the web version, or both.
struct MixedServicesSection: View {
    @Bindable var viewModel: CoreGuardViewModel

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "Telegram, Reddit & Other Mixed Apps",
                    systemImage: "bubble.left.and.exclamationmark.bubble.right.fill",
                    help: PolicyHelpContent(
                        title: "Mixed Apps & Social Services",
                        summary: "Platforms that mix everyday use with adult content. Each service has its own switch, OFF by default.",
                        howToUse: "Turn a service ON, then choose its scope: 'App + Web' terminates the installed app and blocks the website in every browser; 'App only' kills just the app; 'Web only' blocks just the website (hosts file, Chrome/Edge/Brave/Firefox policies, Safari URL guard).",
                        cooldownNote: "Turning a switch ON (or widening its scope) is immediate. Turning it OFF or narrowing its scope waits out Standard Delay."
                    )
                )
                Text("All switches start OFF. Each one can block the installed app, the web version, or both.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                ForEach(MixedService.allCases, id: \.self) { service in
                    serviceRow(service)
                    if service != MixedService.allCases.last {
                        Divider()
                    }
                }

                Text("Telegram's native apps connect directly to Telegram servers instead of using domain names, so the hosts file cannot see them. Telegram is therefore stopped by terminating the app itself. For keyword filtering, native macOS Telegram and Telegram Web (web.telegram.org) expose visible chat text, whereas Qt Telegram Desktop custom-paints messages — blocking the native app and using Telegram Web gives the most reliable keyword filtering.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func serviceRow(_ service: MixedService) -> some View {
        let currentScope = viewModel.configuration.webFilter.mixedServiceScope(for: service)
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 8) {
                Toggle(
                    isOn: Binding(
                        get: { currentScope != nil },
                        set: { enabled in
                            Task {
                                await viewModel.submit(
                                    .setMixedServiceBlock(service, scope: enabled ? .appAndWeb : nil)
                                )
                            }
                        }
                    )
                ) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(service.displayName)
                            .font(.subheadline.weight(.semibold))
                        Text(service.summary)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 8)
                PolicyHelpButton(
                    content: PolicyHelpContent(
                        title: "\(service.displayName) Switch",
                        summary: service.summary,
                        howToUse: "Blocks \(service.domains.count) web hostnames and terminates \(service.appTokens.count) known app names/bundle IDs, depending on the scope you pick.",
                        cooldownNote: "Enabling is immediate; disabling or narrowing the scope waits out Standard Delay."
                    )
                )
            }

            if let currentScope {
                Picker(
                    "Scope",
                    selection: Binding(
                        get: { currentScope },
                        set: { newScope in
                            Task { await viewModel.submit(.setMixedServiceBlock(service, scope: newScope)) }
                        }
                    )
                ) {
                    ForEach(MixedServiceScope.allCases, id: \.self) { scope in
                        Text(scope.displayName).tag(scope)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .padding(.leading, 20)
            }
        }
    }
}

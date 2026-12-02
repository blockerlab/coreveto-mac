import CorePolicy
import SwiftUI

struct UnifiedDNSView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var selectedPreset: DNSPreset = .cleanBrowsingFamily
    @State private var customName: String = "Custom DoH"
    @State private var customURL: String = "https://"
    @State private var customAddresses: String = ""
    @State private var newAllowedDomainOrIP: String = ""

    private enum DNSPreset: String, CaseIterable, Identifiable {
        case cleanBrowsingFamily = "CleanBrowsing Family"
        case cleanBrowsingAdult = "CleanBrowsing Adult"
        case cloudflareFamily = "Cloudflare Family"
        case adGuardFamily = "AdGuard Family"
        case controlDFamily = "Control D Family"
        case quad9 = "Quad9 Security"
        case custom = "Custom DoH"

        var id: String { rawValue }

        var summary: String {
            switch self {
            case .cleanBrowsingFamily:
                return "Blocks adult domains, mixed adult platforms, proxies/VPNs, and phishing."
            case .cleanBrowsingAdult:
                return "Blocks adult domains while permitting general community sites."
            case .cloudflareFamily:
                return "1.1.1.3 malware + adult content filtering over Cloudflare DoH."
            case .adGuardFamily:
                return "Blocks adult sites, ads, trackers, and enforces SafeSearch via AdGuard."
            case .controlDFamily:
                return "Blocks adult content, malware, ads, trackers, and drug domains via Control D."
            case .quad9:
                return "Threat, phishing, and malicious domain blocking (no adult filter)."
            case .custom:
                return "Custom HTTPS DoH endpoint and resolver IPs."
            }
        }

        var defaultProvider: DNSProvider? {
            switch self {
            case .cleanBrowsingFamily: return .cleanBrowsingFamily
            case .cleanBrowsingAdult: return .cleanBrowsingAdult
            case .cloudflareFamily: return .cloudflareFamily
            case .adGuardFamily: return .adGuardFamily
            case .controlDFamily: return .controlDFamily
            case .quad9: return .quad9
            case .custom: return nil
            }
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("DNS & Firewall")
                    .font(.title2.bold())

                if viewModel.captivePortalGraceActive {
                    GroupBox {
                        HStack(spacing: 12) {
                            Image(systemName: "wifi.exclamationmark")
                                .font(.title3)
                                .foregroundStyle(.blue)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Captive Portal Sign-In Window Active")
                                    .font(.subheadline.weight(.semibold))
                                if let remaining = viewModel.captivePortalGraceRemainingSeconds {
                                    Text("Public Wi-Fi portal detected — DNS filtering automatically re-locks in \(CoreGuardFormatters.formatCountdown(remaining)) or immediately once sign-in finishes.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                } else {
                                    Text("Public Wi-Fi portal detected — DNS filtering automatically re-locks once sign-in finishes (5m safety cap).")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                        }
                        .padding(.vertical, 4)
                    }
                }

                if viewModel.configuration.dns.enforcementEnabled
                    && !viewModel.configuration.shields.blockVPNAndProxyAppsWhenLocked
                {
                    GroupBox {
                        HStack(spacing: 12) {
                            Image(systemName: "exclamationmark.shield.fill")
                                .font(.title3)
                                .foregroundStyle(.orange)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("VPNs Bypass DNS Filtering")
                                    .font(.subheadline.weight(.semibold))
                                Text("Turning on a VPN routes traffic past your DNS filter—enable VPN blocking to keep DNS filtering airtight.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Enable VPN Blocking") {
                                Task { await viewModel.submit(.setBlockVPNAndProxyApps(true)) }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.orange)
                            .controlSize(.small)
                        }
                        .padding(.vertical, 4)
                    }
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        PolicySectionHeader(
                            "DNS Protection",
                            systemImage: "network.badge.shield.half.filled",
                            help: PolicyHelpContent(
                                title: "DNS Protection",
                                summary: "Locks macOS Wi-Fi and Ethernet DNS settings to your filtering resolver and stops apps from sneaking past your DNS filter.",
                                howToUse: "Keep Enforce Filtering DNS and the anti-bypass guards below ON so all apps and browsers stay protected. Normal websites continue working normally.",
                                cooldownNote: "Critical Shields — weakening these waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Enforce Filtering DNS",
                            subtitle: "Configures macOS Wi-Fi & Ethernet to use your selected DNS filter.",
                            isOn: Binding(
                                get: { viewModel.configuration.dns.enforcementEnabled },
                                set: { value in Task { await viewModel.submit(.setDNSEnforcement(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Enforce Filtering DNS",
                                summary: "Sets system network interfaces to your selected filtering resolver and prepares the encrypted DNS profile.",
                                howToUse: "Turn ON, choose a DNS preset below, and install the System DNS Profile from System Profiles for Safari and OS-wide encrypted DNS.",
                                cooldownNote: "Critical Shield — disabling requires Critical Cooldown."
                            )
                        )
                        PolicyToggleRow(
                            title: "Prevent Apps From Bypassing System DNS",
                            subtitle: "Blocks apps from ignoring macOS DNS settings and contacting unfiltered DNS servers directly. Does not block normal websites.",
                            isOn: Binding(
                                get: { viewModel.configuration.dns.pfPortBlockEnabled },
                                set: { value in Task { await viewModel.submit(.setPFPortBlock(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Prevent Direct DNS Bypasses",
                                summary: "Blocks direct DNS queries (ports 53 and 853) to any server other than your chosen filtering resolver.",
                                howToUse: "Keep ON so apps or manual Wi-Fi DNS changes cannot talk to unfiltered DNS servers.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Block Third-Party VPN & Proxy Apps While Shielded",
                            subtitle: "Closes unapproved VPN and tunnel apps while shields are active so traffic cannot tunnel around your DNS and Web filters.",
                            isOn: Binding(
                                get: { viewModel.configuration.shields.blockVPNAndProxyAppsWhenLocked },
                                set: { value in Task { await viewModel.submit(.setBlockVPNAndProxyApps(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Block Third-Party VPN & Proxy Apps",
                                summary: "Terminates known VPN and proxy tunnel clients whenever shields are active so DNS and domain filters remain enforced.",
                                howToUse: "Turn ON for airtight DNS filtering. Protect a trusted work VPN in App & Folder Protector first if you need one exempted.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Block Encrypted DNS Bypass Channels (Recommended)",
                            subtitle: "Prevents browsers from sneaking past DNS filtering over alternate encrypted transports. Browsers automatically fall back to standard HTTPS so websites work normally.",
                            isOn: Binding(
                                get: { viewModel.configuration.dns.blockQUICAndDoHBypassIPs },
                                set: { value in Task { await viewModel.submit(.setBlockQUICAndDoHBypassIPs(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Encrypted DNS Bypass Channels (HTTP/3 QUIC & Public DoH)",
                                summary: "Blocks HTTP/3 (QUIC) over UDP port 443 and known public unfiltered DNS-over-HTTPS resolver endpoints.",
                                howToUse: "Standard HTTPS websites automatically fall back to TCP port 443 with no noticeable impact.",
                                cooldownNote: "Critical Shield — turning OFF waits out Critical Minimum Delay."
                            )
                        )
                        PolicyToggleRow(
                            title: "Auto-Detect Hotel & Airport Wi-Fi Sign-In (Captive Portals)",
                            subtitle: "ON by default. Automatically detects public Wi-Fi login pages, pauses DNS locking for up to 5 minutes while you sign in, and immediately re-locks once internet access returns.",
                            isOn: Binding(
                                get: { viewModel.configuration.dns.captivePortalBypassAllowed },
                                set: { value in Task { await viewModel.submit(.setCaptivePortalBypassAllowed(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Captive Portal Auto-Detection (5m Cap)",
                                summary: "Temporarily pauses strict DNS/network locking only when macOS detects a hotel, airport, or campus sign-in page, automatically re-locking after 5 minutes even if a portal stays open.",
                                howToUse: "Recommended ON so public Wi-Fi sign-in pages work seamlessly without weakening permanent DNS enforcement.",
                                cooldownNote: "Critical Shield — enabling this exception waits out Critical Minimum Delay."
                            )
                        )
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        PolicySectionHeader(
                            "DNS Protection Level",
                            systemImage: "shield.checkered",
                            help: PolicyHelpContent(
                                title: "DNS Protection Level",
                                summary: "Controls how strictly CoreGuard seals encrypted DNS bypass channels. Normal websites remain accessible in both modes.",
                                howToUse: "Choose 'Strong Anti-Bypass (Recommended)' for everyday protection so apps and browsers always stay on your filtering DNS.",
                                cooldownNote: "Escalating applies immediately; stepping down waits out Critical Minimum Delay."
                            )
                        )
                        Text("Normal websites remain accessible in both modes. Escalating applies immediately; stepping down waits out the Critical Shield cooldown.")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 260), spacing: 10)], spacing: 10) {
                            firewallModeCard(.standard)
                            firewallModeCard(.strictAntiBypass)
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        PolicySectionHeader(
                            "Emergency Internet Lockdown",
                            systemImage: "flame.fill",
                            help: PolicyHelpContent(
                                title: "Emergency Internet Lockdown",
                                summary: "Strict lockdown modes that intentionally cut general web browsing system-wide.",
                                howToUse: "Use 'Allowlist Only' for deep study/work with only approved IPs/sites allowed, or 'Internet Blackout' to disconnect web traffic completely.",
                                cooldownNote: "Escalating applies immediately; stepping down waits out Critical Minimum Delay."
                            )
                        )
                        Text("Strict lockdown modes that intentionally block general web browsing.")
                            .font(.caption)
                            .foregroundStyle(.orange)

                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 260), spacing: 10)], spacing: 10) {
                            firewallModeCard(.allowlistOnly)
                            firewallModeCard(.internetBlackout)
                        }

                        Divider()
                        Text("Firewall Allowed Domains & Resolver IPs (\(viewModel.configuration.dns.allowedDomains.count))")
                            .font(.subheadline.weight(.semibold))
                        Text("Always visible so you can pre-populate approved sites or resolver IPs before enabling Allowlist-Only Mode (also allows images in Text-Only Browser Mode).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        HStack {
                            TextField("Add allowed IP or domain (e.g., 140.82.121.4 or github.com)", text: $newAllowedDomainOrIP)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(addAllowedEntry)
                            Button("Allow", action: addAllowedEntry)
                                .buttonStyle(.borderedProminent)
                                .disabled(newAllowedDomainOrIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                        ForEach(viewModel.configuration.dns.allowedDomains.sorted(), id: \.self) { entry in
                            HStack {
                                Text(entry)
                                    .font(.body.monospaced())
                                Spacer()
                                Button("Remove Immediately", role: .destructive) {
                                    Task { await viewModel.submit(.removeAllowedDomains([entry])) }
                                }
                                .buttonStyle(.borderless)
                            }
                        }

                        Divider()
                        HStack {
                            Image(systemName: "timer")
                                .foregroundStyle(.secondary)
                            Text("Want a recurring daily curfew or scheduled Internet Blackout?")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("Open Focus & Schedules →") {
                                viewModel.selectedTab = .focusSchedules
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        PolicySectionHeader(
                            "DNS Presets",
                            systemImage: "server.rack",
                            help: PolicyHelpContent(
                                title: "Filtering DNS Presets",
                                summary: "Selects which DNS-over-HTTPS filtering provider enforces SafeSearch and blocks adult, proxy, or malware domains.",
                                howToUse: "Click any preset card (e.g. CleanBrowsing Family or Cloudflare Family) or enter a Custom DoH URL + resolver IPs, then click 'Select DNS Preset' / 'Request DNS Provider Switch'.",
                                cooldownNote: "Switching providers while DNS Enforcement is already ON waits out Critical Minimum Delay."
                            )
                        )
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Active Provider: \(viewModel.configuration.dns.provider.displayName)")
                                    .font(.subheadline.weight(.semibold))
                                Text(viewModel.configuration.dns.provider.serverURL)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text("Resolvers: \(viewModel.configuration.dns.provider.serverAddresses.joined(separator: ", "))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if viewModel.configuration.dns.enforcementEnabled {
                                Text("Switching requires critical cooldown")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(Color.red.opacity(0.12))
                                    .foregroundStyle(.red)
                                    .clipShape(Capsule())
                            }
                        }

                        Divider()

                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 250), spacing: 10)], spacing: 10) {
                            ForEach(DNSPreset.allCases) { preset in
                                presetCard(preset)
                            }
                        }

                        if selectedPreset == .custom {
                            VStack(alignment: .leading, spacing: 8) {
                                TextField("Display Name", text: $customName)
                                    .textFieldStyle(.roundedBorder)
                                TextField("HTTPS DoH URL (https://...)", text: $customURL)
                                    .textFieldStyle(.roundedBorder)
                                TextField("IP Addresses (comma-separated)", text: $customAddresses)
                                    .textFieldStyle(.roundedBorder)
                            }
                            .padding(.top, 4)
                        }

                        HStack {
                            Spacer()
                            Button(viewModel.configuration.dns.enforcementEnabled ? "Request DNS Provider Switch" : "Select DNS Preset") {
                                Task { await viewModel.submit(.setDNSProvider(resolvedProvider())) }
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(resolvedProvider() == viewModel.configuration.dns.provider)
                        }
                    }
                    .padding(.vertical, 4)
                }

                SystemProfileStatusCard(
                    viewModel: viewModel,
                    kind: .dns,
                    title: "System & Safari Encrypted DoH Profile",
                    subtitle: "Locks macOS and Safari DNS-over-HTTPS directly in System Settings."
                )
            }
            .padding()
        }
        .onAppear(perform: syncFromProvider)
        .onChange(of: viewModel.configuration.dns.provider) { _, _ in
            syncFromProvider()
        }
    }

    @ViewBuilder
    private func firewallModeCard(_ mode: FirewallMode) -> some View {
        let isActive = viewModel.isConnectedToDaemon
            && viewModel.configuration.dns.enforcementEnabled
            && viewModel.configuration.dns.firewallMode == mode
        HStack(alignment: .top, spacing: 6) {
            Button {
                Task { await viewModel.submit(.setFirewallMode(mode)) }
            } label: {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(mode.displayName)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                        Spacer()
                        if isActive {
                            Text("Active")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.15))
                                .foregroundStyle(.green)
                                .clipShape(Capsule())
                        }
                    }
                    Text(mode.summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.leading)
                        .lineLimit(2)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.plain)

            PolicyHelpButton(content: firewallModeHelp(mode))
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(isActive ? Color.accentColor.opacity(0.12) : Color.secondary.opacity(0.06))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(isActive ? Color.accentColor : Color.secondary.opacity(0.2), lineWidth: isActive ? 1.5 : 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func firewallModeHelp(_ mode: FirewallMode) -> PolicyHelpContent {
        switch mode {
        case .standard:
            return PolicyHelpContent(
                title: "DNS Level: Standard DNS Lock",
                summary: "Enforces filtering DNS and blocks direct unencrypted DNS queries without restricting HTTP/3 QUIC or general websites.",
                howToUse: "Use only if a network specifically requires HTTP/3 QUIC. Normal websites always remain accessible.",
                cooldownNote: "Stepping down to Standard waits out Critical Minimum Delay."
            )
        case .strictAntiBypass:
            return PolicyHelpContent(
                title: "DNS Level: Strong Anti-Bypass (Recommended)",
                summary: "Recommended daily mode: enforces filtering DNS while also blocking encrypted DNS bypass channels (HTTP/3 QUIC and unfiltered public DoH endpoints). Normal websites continue working.",
                howToUse: "Leave active for everyday browsing so apps and browsers always stay on your filtering DNS.",
                cooldownNote: "Stepping down from Strong Anti-Bypass waits out Critical Minimum Delay."
            )
        case .allowlistOnly:
            return PolicyHelpContent(
                title: "Firewall Mode: Allowlist-Only",
                summary: "Blocks outbound TCP/UDP ports 80 and 443 except to your filtering DNS resolvers and any explicit allowlisted IP addresses.",
                howToUse: "Add numeric server IPs below under Allowed Domains / Resolver IPs. Domains added there also allow images in Text-Only Browser Mode.",
                cooldownNote: "Critical Shield — stepping down waits out Critical Minimum Delay."
            )
        case .internetBlackout:
            return PolicyHelpContent(
                title: "Firewall Mode: Internet Blackout",
                summary: "Locks down outbound ports 80 and 443 across the whole Mac while keeping local network/loopback operational.",
                howToUse: "Turn ON for offline deep focus sessions. Only your filtering DNS endpoint remains reachable until you wait out the Critical Cooldown.",
                cooldownNote: "Critical Shield — exiting Internet Blackout waits out Critical Minimum Delay."
            )
        }
    }

    @ViewBuilder
    private func presetCard(_ preset: DNSPreset) -> some View {
        let isSelected = selectedPreset == preset
        let isActive = viewModel.isConnectedToDaemon
            && viewModel.configuration.dns.enforcementEnabled
            && (preset.defaultProvider == viewModel.configuration.dns.provider
                || (preset == .custom && isCustomActive))

        Button {
            selectedPreset = preset
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(preset.rawValue)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Spacer()
                    if isActive {
                        Text("Active")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.15))
                            .foregroundStyle(.green)
                            .clipShape(Capsule())
                    }
                }
                Text(preset.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .lineLimit(2)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(isSelected ? Color.accentColor.opacity(0.12) : Color.secondary.opacity(0.06))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(isSelected ? Color.accentColor : Color.secondary.opacity(0.2), lineWidth: isSelected ? 1.5 : 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
    }

    private func addAllowedEntry() {
        let trimmed = newAllowedDomainOrIP.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        newAllowedDomainOrIP = ""
        Task { await viewModel.submit(.addAllowedDomains([trimmed])) }
    }

    private var isCustomActive: Bool {
        if case .customDoH = viewModel.configuration.dns.provider { return true }
        return false
    }

    private func resolvedProvider() -> DNSProvider {
        switch selectedPreset {
        case .cleanBrowsingFamily: return .cleanBrowsingFamily
        case .cleanBrowsingAdult: return .cleanBrowsingAdult
        case .cloudflareFamily: return .cloudflareFamily
        case .adGuardFamily: return .adGuardFamily
        case .controlDFamily: return .controlDFamily
        case .quad9: return .quad9
        case .custom:
            let ips = customAddresses
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            return .customDoH(displayName: customName, serverURL: customURL, serverAddresses: ips)
        }
    }

    private func syncFromProvider() {
        switch viewModel.configuration.dns.provider {
        case .cleanBrowsingFamily:
            selectedPreset = .cleanBrowsingFamily
        case .cleanBrowsingAdult:
            selectedPreset = .cleanBrowsingAdult
        case .cloudflareFamily:
            selectedPreset = .cloudflareFamily
        case .adGuardFamily:
            selectedPreset = .adGuardFamily
        case .controlDFamily:
            selectedPreset = .controlDFamily
        case .quad9:
            selectedPreset = .quad9
        case let .customDoH(displayName, serverURL, serverAddresses):
            selectedPreset = .custom
            customName = displayName
            customURL = serverURL
            customAddresses = serverAddresses.joined(separator: ", ")
        }
    }
}

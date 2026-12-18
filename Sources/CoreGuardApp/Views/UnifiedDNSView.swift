import CorePolicy
import SwiftUI

struct UnifiedDNSView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var selectedPreset: DNSPreset = .cleanBrowsingFamily
    @State private var pendingProviderSwitch: DNSPreset?
    @State private var nextDNSInput: String = ""
    @State private var customName: String = "Custom DoH"
    @State private var customURL: String = "https://"
    @State private var customAddresses: String = ""
    @State private var newAllowedDomainOrIP: String = ""

    @State private var showMorePresets: Bool = false
    @State private var showWhatItEnforces: Bool = false
    @State private var showAdvancedSection: Bool = false
    @State private var overrideTarget: PendingChange?
    @State private var overridePasscode: String = ""

    private enum DNSPreset: String, CaseIterable, Identifiable {
        case cleanBrowsingFamily = "CleanBrowsing Family"
        case cloudflareFamily = "Cloudflare Family"
        case nextDNS = "NextDNS"
        case custom = "Custom"
        case cleanBrowsingAdult = "CleanBrowsing Adult"
        case adGuardFamily = "AdGuard Family"
        case controlDFamily = "Control D Family"
        case quad9 = "Quad9 Security"

        var id: String { rawValue }

        static let primaryPresets: [DNSPreset] = [
            .cleanBrowsingFamily,
            .cloudflareFamily,
            .nextDNS,
            .custom,
        ]

        static let secondaryPresets: [DNSPreset] = [
            .cleanBrowsingAdult,
            .adGuardFamily,
            .controlDFamily,
            .quad9,
        ]

        var summary: String {
            switch self {
            case .cleanBrowsingFamily:
                return "Blocks adult sites, mixed adult platforms, proxies, and enforces SafeSearch."
            case .cloudflareFamily:
                return "Blocks malware and adult content (1.1.1.3) over Cloudflare DoH."
            case .nextDNS:
                return "Connect your own NextDNS profile and custom blocklists."
            case .custom:
                return "Use any custom HTTPS filtering DNS server and IP addresses."
            case .cleanBrowsingAdult:
                return "Blocks adult websites while permitting general community platforms."
            case .adGuardFamily:
                return "Blocks adult content, ads, trackers, and enforces SafeSearch."
            case .controlDFamily:
                return "Blocks adult content, malware, ads, trackers, and drug domains."
            case .quad9:
                return "Blocks malware, phishing, and malicious domains (no adult filter)."
            }
        }

        var defaultProvider: DNSProvider? {
            switch self {
            case .cleanBrowsingFamily: return .cleanBrowsingFamily
            case .cloudflareFamily: return .cloudflareFamily
            case .cleanBrowsingAdult: return .cleanBrowsingAdult
            case .adGuardFamily: return .adGuardFamily
            case .controlDFamily: return .controlDFamily
            case .quad9: return .quad9
            case .nextDNS, .custom: return nil
            }
        }

        var isBuiltInPreset: Bool {
            defaultProvider != nil
        }
    }

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("DNS & Firewall")
                        .font(.title2.bold())

                    if viewModel.captivePortalGraceActive {
                        captivePortalBanner
                    }

                    activeAdvancedChipsBar(proxy: proxy)

                    if !viewModel.pendingDNSChanges.isEmpty {
                        inlinePendingCooldownsCard
                    }

                    providerSelectionCard
                    dnsAndVPNProtectionCard(proxy: proxy)
                    advancedAndCompatibilityCard
                }
                .padding()
            }
        }
        .onAppear {
            syncFromProvider()
        }
        .onChange(of: viewModel.configuration.dns.provider) { _, _ in
            syncFromProvider()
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

    // MARK: - Top Banners & Zero-Silent-Locks Chips

    private var captivePortalBanner: some View {
        GroupBox {
            HStack(spacing: 12) {
                Image(systemName: "wifi.exclamationmark")
                    .font(.title3)
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Captive Portal Sign-In Window Active")
                        .font(.subheadline.weight(.semibold))
                    if let remaining = viewModel.captivePortalGraceRemainingSeconds {
                        Text("Hotel or public Wi-Fi portal detected — DNS filtering automatically re-locks in \(CoreGuardFormatters.formatCountdown(remaining)) or immediately once sign-in finishes.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Hotel or public Wi-Fi portal detected — DNS filtering automatically re-locks once sign-in finishes (5m safety cap).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func activeAdvancedChipsBar(proxy: ScrollViewProxy) -> some View {
        let dns = viewModel.configuration.dns
        let showChips = dns.isEmergencyLockdownActive
            || dns.allowQUICCompatibilityOptOut
            || viewModel.configuration.browserHardening.forceBrowserDoH
            || !dns.captivePortalBypassAllowed

        if showChips {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    if dns.isEmergencyLockdownActive {
                        advancedJumpChip(
                            title: "Emergency Lockdown: \(dns.firewallMode.displayName)",
                            systemImage: "flame.fill",
                            tint: .red
                        ) {
                            jumpToAdvanced(anchor: "emergency-lockdown-anchor", proxy: proxy)
                        }
                    }
                    if dns.allowQUICCompatibilityOptOut {
                        advancedJumpChip(
                            title: "QUIC / HTTP3 Allowed",
                            systemImage: "exclamationmark.triangle.fill",
                            tint: .orange
                        ) {
                            jumpToAdvanced(anchor: "advanced-compat-anchor", proxy: proxy)
                        }
                    }
                    if viewModel.configuration.browserHardening.forceBrowserDoH {
                        advancedJumpChip(
                            title: "Direct Browser DoH Active",
                            systemImage: "network",
                            tint: .blue
                        ) {
                            jumpToAdvanced(anchor: "advanced-compat-anchor", proxy: proxy)
                        }
                    }
                    if !dns.captivePortalBypassAllowed {
                        advancedJumpChip(
                            title: "Hotel Wi-Fi Auto-Detect Off",
                            systemImage: "wifi.slash",
                            tint: .secondary
                        ) {
                            jumpToAdvanced(anchor: "advanced-compat-anchor", proxy: proxy)
                        }
                    }
                }
            }
        }
    }

    private func advancedJumpChip(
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
            showAdvancedSection = true
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
            withAnimation(.easeInOut(duration: 0.25)) {
                proxy.scrollTo(anchor, anchor: .top)
            }
        }
    }

    // MARK: - Inline Pending DNS Cooldowns

    private var inlinePendingCooldownsCard: some View {
        GroupBox {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let now = max(context.date, viewModel.now)
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Label("Pending DNS & Firewall Changes", systemImage: "hourglass.circle.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Protection & Cooldown →") {
                            viewModel.selectedTab = .cooldownShield
                        }
                        .buttonStyle(.borderless)
                        .font(.caption)
                    }

                    ForEach(viewModel.pendingDNSChanges) { change in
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
    }

    // MARK: - Card 1: Filtering DNS Provider

    private var providerSelectionCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 8) {
                    PolicySectionHeader(
                        "Filtering DNS Provider",
                        systemImage: "server.rack",
                        help: PolicyHelpContent(
                            title: "Filtering DNS Provider",
                            summary: "Choose which encrypted DNS service filters websites, adult content, and malware across your entire Mac.",
                            howToUse: "Pick a provider before turning DNS Filtering on for 1-click setup. CleanBrowsing Family is recommended for most users.",
                            cooldownNote: "Switching DNS providers while DNS Filtering is already active requires a Critical cooldown."
                        )
                    )
                    Spacer()
                    Text(viewModel.configuration.dns.provider.displayName)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(
                            (viewModel.configuration.dns.enforcementEnabled ? Color.green : Color.secondary).opacity(0.14),
                            in: Capsule()
                        )
                        .foregroundStyle(viewModel.configuration.dns.enforcementEnabled ? .green : .secondary)
                }

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 250), spacing: 10)], spacing: 10) {
                    ForEach(DNSPreset.primaryPresets) { preset in
                        presetCard(preset)
                    }
                }

                if let pendingSwitch = pendingProviderSwitch,
                   let targetProvider = pendingSwitch.defaultProvider,
                   targetProvider != viewModel.configuration.dns.provider
                {
                    HStack(spacing: 10) {
                        Image(systemName: "clock.badge.exclamationmark")
                            .foregroundStyle(.orange)
                        Text("Switching from \(viewModel.configuration.dns.provider.displayName) to \(pendingSwitch.rawValue) requires a critical cooldown.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Cancel") {
                            pendingProviderSwitch = nil
                            syncFromProvider()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        Button("Request Switch") {
                            pendingProviderSwitch = nil
                            Task { await viewModel.submit(.setDNSProvider(targetProvider)) }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                }

                if selectedPreset == .nextDNS {
                    nextDNSEditor
                } else if selectedPreset == .custom {
                    customDoHEditor
                }

                DisclosureGroup("More Filtering Presets", isExpanded: $showMorePresets) {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 250), spacing: 10)], spacing: 10) {
                        ForEach(DNSPreset.secondaryPresets) { preset in
                            presetCard(preset)
                        }
                    }
                    .padding(.top, 8)
                }
                .font(.subheadline.weight(.medium))
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private var nextDNSEditor: some View {
        let normalizedID = DNSProvider.normalizeNextDNSProfileID(nextDNSInput)
        let candidateProvider = normalizedID.flatMap { DNSProvider.nextDNS(profileID: $0) }
        let isChanged = candidateProvider != nil && candidateProvider != viewModel.configuration.dns.provider
        let trimmedInput = nextDNSInput.trimmingCharacters(in: .whitespacesAndNewlines)

        VStack(alignment: .leading, spacing: 8) {
            Text("NextDNS Profile")
                .font(.caption.weight(.semibold))
            HStack(spacing: 8) {
                TextField("6-character ID or https://dns.nextdns.io/a1b2c3", text: $nextDNSInput)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit {
                        if let provider = candidateProvider, isChanged {
                            Task { await viewModel.submit(.setDNSProvider(provider)) }
                        }
                    }
                Button(viewModel.configuration.dns.enforcementEnabled ? "Request Switch" : "Save NextDNS") {
                    if let provider = candidateProvider {
                        Task { await viewModel.submit(.setDNSProvider(provider)) }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!isChanged)
            }
            if let id = normalizedID {
                Text("Validated: https://dns.nextdns.io/\(id) · Resolver IPs: \(DNSProvider.nextDNSServerAddresses.joined(separator: ", "))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else if !trimmedInput.isEmpty {
                Text("Enter a 6-character hex NextDNS Profile ID (e.g. a1b2c3) or paste your dns.nextdns.io URL.")
                    .font(.caption2)
                    .foregroundStyle(.red)
            } else {
                Text("Find your 6-character Profile ID in the NextDNS Setup tab.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(10)
        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
    }

    @ViewBuilder
    private var customDoHEditor: some View {
        let candidate = resolvedCustomProvider()
        let isValidCustom = (try? candidate.validate()) != nil
        let isChanged = isValidCustom && candidate != viewModel.configuration.dns.provider

        VStack(alignment: .leading, spacing: 8) {
            Text("Custom Encrypted DNS (DoH)")
                .font(.caption.weight(.semibold))
            TextField("Display name", text: $customName)
                .textFieldStyle(.roundedBorder)
            TextField("HTTPS DoH URL (e.g. https://dns.example/dns-query)", text: $customURL)
                .textFieldStyle(.roundedBorder)
            TextField("Resolver IP addresses (comma-separated)", text: $customAddresses)
                .textFieldStyle(.roundedBorder)
            HStack {
                Text("At least one IPv4/IPv6 resolver address is required so CoreGuard can connect without bypassing the firewall.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Button(viewModel.configuration.dns.enforcementEnabled ? "Request Switch" : "Save Custom DNS") {
                    Task { await viewModel.submit(.setDNSProvider(candidate)) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!isChanged)
            }
        }
        .padding(10)
        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Card 2: DNS & VPN Protection

    private func dnsAndVPNProtectionCard(proxy: ScrollViewProxy) -> some View {
        let dns = viewModel.configuration.dns

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                PolicySectionHeader(
                    "DNS & VPN Protection",
                    systemImage: "network.badge.shield.half.filled",
                    help: PolicyHelpContent(
                        title: "DNS & VPN Protection",
                        summary: "Routes all Mac DNS traffic through your chosen filtering DNS and automatically blocks common app, browser, and VPN bypass tricks.",
                        howToUse: "Turn on Enforce DNS Filtering and Block Third-Party VPN & Proxy Apps for complete protection.",
                        cooldownNote: "Turning protection off or loosening firewall shields requires a Critical cooldown."
                    )
                )

                PolicyToggleRow(
                    title: "Enforce DNS Filtering",
                    subtitle: "Routes all traffic through your filtering DNS and automatically blocks common bypass tricks.",
                    isOn: Binding(
                        get: { viewModel.configuration.dns.hasActiveRestrictions },
                        set: { value in
                            Task { await viewModel.submit(.setDNSProtectionBundle(value)) }
                        }
                    ),
                    help: PolicyHelpContent(
                        title: "Enforce DNS Filtering",
                        summary: "Single master switch that activates CoreGuard's encrypted DNS proxy plus full anti-bypass firewall and browser locks.",
                        howToUse: "Keep this ON. Turning it OFF queues a single Critical cooldown to disable DNS filtering and firewall locks.",
                        cooldownNote: "Turning OFF requires a Critical cooldown (including any active Emergency Lockdown)."
                    )
                )

                if dns.hasActiveRestrictions && !dns.isFullAntiBypassActive {
                    partialProtectionBanner(dns: dns, proxy: proxy)
                }

                DisclosureGroup("What this enforces", isExpanded: $showWhatItEnforces) {
                    VStack(alignment: .leading, spacing: 6) {
                        enforcementDetailRow(
                            title: "System-wide encrypted DNS",
                            detail: "Runs a local filtering DNS proxy on 127.0.0.1:53 and ::1:53 forwarding directly to your provider's DoH IPs over TLS."
                        )
                        enforcementDetailRow(
                            title: "Direct DNS port block",
                            detail: "pf firewall blocks outbound TCP/UDP port 53, DNS-over-TLS (853), and DNS-over-QUIC (784, 8853) to all other servers."
                        )
                        enforcementDetailRow(
                            title: "Encrypted DoH bypass block",
                            detail: "pf firewall blocks TCP/UDP port 443 to known unfiltered DoH resolver IPs (<coreguard_doh_bypass_ips>) and scopes active provider DoH to CoreGuard."
                        )
                        enforcementDetailRow(
                            title: "QUIC / HTTP3 & ECH block",
                            detail: "pf blocks UDP port 443, browsers enforce QuicAllowed=false / network.http.http3.enable=false & EncryptedClientHelloEnabled=false, and HTTPS/SVCB DNS records are stripped."
                        )
                        enforcementDetailRow(
                            title: "Managed browser DNS lock",
                            detail: "Sets Chromium BuiltInDnsClientEnabled=false and routes browsers through CoreGuard's local filtering proxy."
                        )
                    }
                    .padding(.top, 6)
                }
                .font(.caption.weight(.medium))
                .padding(.leading, 20)

                Divider()

                PolicyToggleRow(
                    title: "Block Third-Party VPN & Proxy Apps",
                    subtitle: "Stops third-party VPN apps and tunnel ports from bypassing your DNS filter.",
                    isOn: Binding(
                        get: { viewModel.configuration.shields.blockVPNAndProxyAppsWhenLocked },
                        set: { value in
                            Task { await viewModel.submit(.setBlockVPNAndProxyApps(value)) }
                        }
                    ),
                    help: PolicyHelpContent(
                        title: "Block Third-Party VPN & Proxy Apps",
                        summary: "Prevents VPN apps and proxy tunnels from routing around CoreGuard's DNS and domain filters.",
                        howToUse: "Recommended whenever DNS Filtering is ON.",
                        cooldownNote: "Terminates VPN/proxy apps, blocks pf ports 500/1194/1701/1723/4500/51820, and sets ProxyMode=direct in managed browsers. Disabling requires a Critical cooldown."
                    )
                )
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func partialProtectionBanner(dns: DNSPolicy, proxy: ScrollViewProxy) -> some View {
        let onlyQUICAllowed = dns.enforcementEnabled
            && dns.pfPortBlockEnabled
            && dns.blockQUICAndDoHBypassIPs
            && dns.firewallMode.strictnessRank >= FirewallMode.strictAntiBypass.strictnessRank
            && dns.allowQUICCompatibilityOptOut

        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            if onlyQUICAllowed {
                Text("QUIC / HTTP3 Allowed (Compatibility)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.orange)
                Spacer()
                Button("Re-Block QUIC") {
                    Task { await viewModel.submit(.setAllowQUICCompatibilityOptOut(false)) }
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .controlSize(.small)
            } else {
                Text("Partial Protection — some anti-bypass rules are off")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.orange)
                Spacer()
                Button("Restore Full Anti-Bypass") {
                    Task { await viewModel.submit(.setDNSProtectionBundle(true)) }
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .controlSize(.small)
            }
            Button("Inspect") {
                jumpToAdvanced(anchor: "advanced-compat-anchor", proxy: proxy)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(8)
        .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
        .padding(.leading, 20)
    }

    private func enforcementDetailRow(title: String, detail: String) -> some View {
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

    // MARK: - Card 3: Advanced & Compatibility

    private var advancedAndCompatibilityCard: some View {
        GroupBox {
            DisclosureGroup("Advanced & Compatibility", isExpanded: $showAdvancedSection) {
                VStack(alignment: .leading, spacing: 14) {
                    // 1. Compatibility
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Compatibility")
                            .font(.subheadline.weight(.semibold))
                            .id("advanced-compat-anchor")

                        PolicyToggleRow(
                            title: "Allow QUIC / HTTP3 (Compatibility Opt-Out)",
                            subtitle: "Only turn this on if video calls or specific sites break.",
                            isOn: Binding(
                                get: { viewModel.configuration.dns.allowQUICCompatibilityOptOut },
                                set: { value in
                                    Task { await viewModel.submit(.setAllowQUICCompatibilityOptOut(value)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "Allow QUIC / HTTP3",
                                summary: "Lifts the blanket pf UDP port 443 block and browser HTTP/3 lock while keeping DoH bypass IP blocking (TCP/UDP 443), Ports 53/853/784/8853, ECH disable, and HTTPS/SVCB DNS stripping active.",
                                howToUse: "Leave OFF unless a call app or website fails over TCP HTTPS. Ignored during Emergency Lockdown (Allowlist-Only / Blackout).",
                                cooldownNote: "Enabling this opt-out requires a Critical cooldown; re-blocking QUIC applies immediately."
                            )
                        )

                        PolicyToggleRow(
                            title: "Auto-Detect Hotel & Airport Wi-Fi Sign-In (Captive Portals)",
                            subtitle: "Automatically pauses DNS locks for up to 5 minutes when a public Wi-Fi login page is detected.",
                            isOn: Binding(
                                get: { viewModel.configuration.dns.captivePortalBypassAllowed },
                                set: { value in
                                    Task { await viewModel.submit(.setCaptivePortalBypassAllowed(value)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "Captive Portal Auto-Detection",
                                summary: "Probes http://captive.apple.com/hotspot-detect.html and opens a 5-minute sign-in window when a hotel or airport login page intercepts traffic.",
                                howToUse: "Keep ON if you connect to public Wi-Fi networks.",
                                cooldownNote: "Re-enabling captive portal detection requires a Critical cooldown."
                            )
                        )
                    }

                    Divider()

                    // 2. Individual Anti-Bypass Overrides
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Individual Anti-Bypass Overrides (Troubleshooting)")
                            .font(.subheadline.weight(.semibold))

                        PolicyToggleRow(
                            title: "Block Direct DNS Bypass (Ports 53 / 853 / DoQ)",
                            subtitle: "Prevents apps from querying external DNS servers directly via pf rules.",
                            isOn: Binding(
                                get: { viewModel.configuration.dns.pfPortBlockEnabled },
                                set: { value in
                                    Task { await viewModel.submit(.setPFPortBlock(value)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "PF Port 53/853/DoQ Lock",
                                summary: "Uses macOS pf to drop direct outbound TCP/UDP 53, DoT 853, and DoQ 784/8853 traffic except to your active filtering DNS.",
                                howToUse: "Controlled automatically by Enforce DNS Filtering; only toggle individually for diagnostics.",
                                cooldownNote: "Disabling requires a Critical cooldown."
                            )
                        )

                        PolicyToggleRow(
                            title: "Block Encrypted DoH Bypass IPs (Port 443)",
                            subtitle: "Blocks TCP/UDP 443 to known unfiltered DoH resolvers (<coreguard_doh_bypass_ips>).",
                            isOn: Binding(
                                get: { viewModel.configuration.dns.blockQUICAndDoHBypassIPs },
                                set: { value in
                                    Task { await viewModel.submit(.setBlockQUICAndDoHBypassIPs(value)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "DoH Bypass IP Blocking",
                                summary: "Blocks connections to known public DoH servers on port 443 and strips HTTPS/SVCB DNS records.",
                                howToUse: "Controlled automatically by Enforce DNS Filtering.",
                                cooldownNote: "Disabling requires a Critical cooldown."
                            )
                        )

                        PolicyToggleRow(
                            title: "Force Direct Browser DoH",
                            subtitle: "Off by default so browsers use CoreGuard's local 127.0.0.1:53 proxy (needed for custom blocks & Allowlist-Only).",
                            isOn: Binding(
                                get: { viewModel.configuration.browserHardening.forceBrowserDoH },
                                set: { value in
                                    Task { await viewModel.submit(.setForceBrowserDoH(value)) }
                                }
                            ),
                            help: PolicyHelpContent(
                                title: "Force Direct Browser DoH",
                                summary: "When OFF (default), managed browsers set DnsOverHttpsMode=off and send DNS through CoreGuard's local DoH proxy so custom blocked domains, SafeSearch rewrites, and Allowlist-Only dynamic IPs work.",
                                howToUse: "Only turn ON if you intentionally want browsers to speak DoH directly to your DNS provider instead of CoreGuard's local proxy.",
                                cooldownNote: "Disabling after enabling requires a Critical cooldown."
                            )
                        )
                    }

                    Divider()

                    // 3. Emergency Internet Lockdown
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Emergency Internet Lockdown",
                            systemImage: "flame.fill",
                            help: PolicyHelpContent(
                                title: "Emergency Internet Lockdown",
                                summary: "Restricts outbound internet beyond normal DNS filtering: Allowlist-Only blocks every website except your list, and Internet Blackout cuts all web traffic.",
                                howToUse: "Only enable when you intentionally want strict lock-down mode. Turning it off requires a Critical cooldown.",
                                cooldownNote: "Adding allowed domains while Allowlist-Only is active also requires a Critical cooldown."
                            )
                        )
                        .id("emergency-lockdown-anchor")

                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 230), spacing: 10)], spacing: 10) {
                            firewallModeCard(.strictAntiBypass, titleOverride: "Normal Anti-Bypass")
                            firewallModeCard(.allowlistOnly)
                            firewallModeCard(.internetBlackout)
                        }

                        VStack(alignment: .leading, spacing: 8) {
                            Text("Allowed Domains & Resolver IPs (\(viewModel.configuration.dns.allowedDomains.count))")
                                .font(.caption.weight(.semibold))
                            HStack {
                                TextField("Allowed domain or IP (e.g. canvas.instructure.com)", text: $newAllowedDomainOrIP)
                                    .textFieldStyle(.roundedBorder)
                                    .onSubmit(addAllowedEntry)
                                Button("Allow", action: addAllowedEntry)
                                    .buttonStyle(.borderedProminent)
                                    .disabled(newAllowedDomainOrIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            }
                            if viewModel.configuration.dns.allowedDomains.isEmpty {
                                Text("No allowlist entries yet. Add domains or IPs here before turning on Allowlist-Only.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            } else {
                                ForEach(viewModel.configuration.dns.allowedDomains.sorted(), id: \.self) { entry in
                                    HStack {
                                        Text(entry)
                                            .font(.system(.caption, design: .monospaced))
                                        Spacer()
                                        Button("Remove", role: .destructive) {
                                            Task { await viewModel.submit(.removeAllowedDomains([entry])) }
                                        }
                                        .buttonStyle(.borderless)
                                        .controlSize(.small)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }

                        HStack {
                            Text("Need scheduled daily Internet Blackout curfews?")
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

                    Divider()

                    // 4. Optional Safari / System DoH Profile
                    SystemProfileStatusCard(
                        viewModel: viewModel,
                        kind: .dns,
                        title: "System & Safari Encrypted DoH Profile",
                        subtitle: "Optional macOS .mobileconfig profile locking Safari native DoH in System Settings."
                    )
                }
                .padding(.top, 10)
            }
            .font(.subheadline.weight(.semibold))
            .padding(.vertical, 2)
        }
    }

    // MARK: - Subviews & Helpers

    private func presetCard(_ preset: DNSPreset) -> some View {
        let isActive = isPresetCurrentlySaved(preset)
        let isPendingSelection = pendingProviderSwitch == preset
        let isSelectedEditor = selectedPreset == preset && (preset == .nextDNS || preset == .custom)
        let highlighted = isActive || isPendingSelection || isSelectedEditor

        return Button {
            handlePresetTap(preset)
        } label: {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Image(systemName: isActive ? "checkmark.circle.fill" : (isSelectedEditor || isPendingSelection ? "largecircle.fill.circle" : "circle"))
                        .foregroundStyle(isActive ? .green : (highlighted ? Color.accentColor : .secondary))
                    Text(preset.rawValue)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Spacer()
                    if isActive {
                        Text("Active")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.16), in: Capsule())
                            .foregroundStyle(.green)
                    }
                }
                Text(preset.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
            .background(
                isActive
                    ? Color.green.opacity(0.08)
                    : (highlighted ? Color.accentColor.opacity(0.09) : Color.secondary.opacity(0.05)),
                in: RoundedRectangle(cornerRadius: 8)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(
                        isActive ? Color.green.opacity(0.45) : (highlighted ? Color.accentColor.opacity(0.55) : Color.clear),
                        lineWidth: 1.5
                    )
            )
        }
        .buttonStyle(.plain)
    }

    private func firewallModeCard(_ mode: FirewallMode, titleOverride: String? = nil) -> some View {
        let isActive = viewModel.configuration.dns.firewallMode == mode
            && (mode != .strictAntiBypass || viewModel.configuration.dns.hasActiveRestrictions)
        let isEmergency = mode == .allowlistOnly || mode == .internetBlackout

        return Button {
            activateFirewallMode(mode)
        } label: {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Image(systemName: isActive ? "largecircle.fill.circle" : "circle")
                        .foregroundStyle(isActive ? (isEmergency ? .red : .accentColor) : .secondary)
                    Text(titleOverride ?? mode.displayName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Spacer()
                    if isActive {
                        Text("Active")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background((isEmergency ? Color.red : Color.green).opacity(0.16), in: Capsule())
                            .foregroundStyle(isEmergency ? .red : .green)
                    }
                }
                Text(mode.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
            .background(
                isActive
                    ? (isEmergency ? Color.red : Color.accentColor).opacity(0.10)
                    : Color.secondary.opacity(0.05),
                in: RoundedRectangle(cornerRadius: 8)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(isActive ? (isEmergency ? Color.red.opacity(0.5) : Color.accentColor) : Color.clear, lineWidth: 1.5)
            )
        }
        .buttonStyle(.plain)
    }

    private func handlePresetTap(_ preset: DNSPreset) {
        selectedPreset = preset
        if let targetProvider = preset.defaultProvider {
            if targetProvider == viewModel.configuration.dns.provider {
                pendingProviderSwitch = nil
                return
            }
            if !viewModel.configuration.dns.enforcementEnabled {
                pendingProviderSwitch = nil
                Task { await viewModel.submit(.setDNSProvider(targetProvider)) }
            } else {
                pendingProviderSwitch = preset
            }
        } else {
            pendingProviderSwitch = nil
        }
    }

    private func activateFirewallMode(_ mode: FirewallMode) {
        Task {
            if (mode == .allowlistOnly || mode == .internetBlackout)
                && !viewModel.configuration.dns.enforcementEnabled
            {
                await viewModel.submit(.setDNSEnforcement(true))
                await viewModel.submit(.setPFPortBlock(true))
            }
            await viewModel.submit(.setFirewallMode(mode))
        }
    }

    private func submitOverride(for change: PendingChange) {
        let code = overridePasscode
        overridePasscode = ""
        overrideTarget = nil
        Task { await viewModel.overridePendingChange(change.id, passcode: code) }
    }

    private func addAllowedEntry() {
        let trimmed = newAllowedDomainOrIP.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        newAllowedDomainOrIP = ""
        Task { await viewModel.submit(.addAllowedDomains([trimmed])) }
    }

    private func isPresetCurrentlySaved(_ preset: DNSPreset) -> Bool {
        let current = viewModel.configuration.dns.provider
        if let defaultProvider = preset.defaultProvider {
            return current == defaultProvider
        }
        switch preset {
        case .nextDNS:
            return current.extractedNextDNSProfileID != nil
        case .custom:
            if case .customDoH = current {
                return current.extractedNextDNSProfileID == nil
            }
            return false
        default:
            return false
        }
    }

    private func resolvedCustomProvider() -> DNSProvider {
        let ips = customAddresses
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        return .customDoH(displayName: customName, serverURL: customURL, serverAddresses: ips)
    }

    private func syncFromProvider() {
        let provider = viewModel.configuration.dns.provider
        switch provider {
        case .cleanBrowsingFamily:
            selectedPreset = .cleanBrowsingFamily
        case .cloudflareFamily:
            selectedPreset = .cloudflareFamily
        case .cleanBrowsingAdult:
            selectedPreset = .cleanBrowsingAdult
            showMorePresets = true
        case .adGuardFamily:
            selectedPreset = .adGuardFamily
            showMorePresets = true
        case .controlDFamily:
            selectedPreset = .controlDFamily
            showMorePresets = true
        case .quad9:
            selectedPreset = .quad9
            showMorePresets = true
        case let .customDoH(displayName, serverURL, serverAddresses):
            if let nextDNSID = provider.extractedNextDNSProfileID {
                selectedPreset = .nextDNS
                nextDNSInput = nextDNSID
            } else {
                selectedPreset = .custom
                customName = displayName
                customURL = serverURL
                customAddresses = serverAddresses.joined(separator: ", ")
            }
        }
        pendingProviderSwitch = nil
    }
}

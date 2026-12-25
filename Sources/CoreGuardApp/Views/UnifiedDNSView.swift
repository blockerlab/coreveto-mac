import CorePolicy
import SwiftUI

struct UnifiedDNSView: View {
    @Bindable var viewModel: CoreGuardViewModel

    @State private var selectedPreset: DNSPreset = .cleanBrowsingFamily
    @State private var pendingProviderSwitch: DNSPreset?
    @State private var pendingTurnOff: Bool = false
    @State private var nextDNSInput: String = ""
    @State private var customName: String = "Custom DoH"
    @State private var customURL: String = "https://"
    @State private var customAddresses: String = ""

    @State private var showDNSPopover: Bool = false
    @State private var hoveredPreset: DNSPreset? = nil
    @State private var showWhatItEnforces: Bool = false
    @State private var showAdvancedSection: Bool = false
    @State private var overrideTarget: PendingChange?
    @State private var overridePasscode: String = ""

    private enum DNSGroup: String, CaseIterable, Identifiable {
        case off = "Unfiltered"
        case family = "Family & Adult Filters"
        case security = "Security Only"
        case custom = "Custom"
        var id: String { rawValue }
    }

    private enum DNSPreset: String, CaseIterable, Identifiable {
        case off = "Off (System Default)"
        case cleanBrowsingFamily = "CleanBrowsing Family"
        case cleanBrowsingAdult = "CleanBrowsing Adult"
        case cloudflareFamily = "Cloudflare Family"
        case adGuardFamily = "AdGuard Family"
        case controlDFamily = "Control D Family"
        case quad9 = "Quad9 Security"
        case nextDNS = "NextDNS"
        case custom = "Custom"

        var id: String { rawValue }

        var group: DNSGroup {
            switch self {
            case .off: return .off
            case .cleanBrowsingFamily, .cleanBrowsingAdult, .cloudflareFamily, .adGuardFamily, .controlDFamily:
                return .family
            case .quad9: return .security
            case .nextDNS, .custom: return .custom
            }
        }

        static func presets(in group: DNSGroup) -> [DNSPreset] {
            allCases.filter { $0.group == group }
        }

        var blocksAdult: Bool {
            switch self {
            case .cleanBrowsingFamily, .cleanBrowsingAdult, .cloudflareFamily, .adGuardFamily, .controlDFamily:
                return true
            case .off, .quad9, .nextDNS, .custom:
                return false
            }
        }

        var blocksMalware: Bool {
            switch self {
            case .cleanBrowsingFamily, .cloudflareFamily, .adGuardFamily, .controlDFamily, .quad9:
                return true
            case .off, .cleanBrowsingAdult, .nextDNS, .custom:
                return false
            }
        }

        var blocksAds: Bool {
            switch self {
            case .adGuardFamily, .controlDFamily:
                return true
            default:
                return false
            }
        }

        var enforcesSafeSearch: Bool {
            switch self {
            case .cleanBrowsingFamily, .cleanBrowsingAdult, .adGuardFamily, .controlDFamily:
                return true
            case .off, .cloudflareFamily, .quad9, .nextDNS, .custom:
                return false
            }
        }

        var upstreamYouTubeNote: String {
            switch self {
            case .cleanBrowsingFamily:
                return "Upstream enforces Strict YouTube. With Local Proxy, CoreVeto uses Split-DNS so Normal and Moderate modes still work."
            case .adGuardFamily, .controlDFamily:
                return "Upstream enforces YouTube Restricted Mode. With Local Proxy, CoreVeto uses Split-DNS so Normal and Moderate modes still work."
            case .cleanBrowsingAdult:
                return "No upstream YouTube lock — controlled entirely by CoreVeto's YouTube Filtering setting below."
            case .cloudflareFamily:
                return "No upstream YouTube lock — controlled entirely by CoreVeto's YouTube Filtering setting below."
            case .quad9:
                return "No upstream YouTube lock (malware/phishing filter only)."
            case .nextDNS:
                return "Depends on your NextDNS dashboard's SafeSearch / YouTube Restricted Mode setting."
            case .custom:
                return "Depends on your custom DNS provider's upstream YouTube policy."
            case .off:
                return "No DNS filtering active."
            }
        }

        var endpointSummary: String {
            switch self {
            case .off: return "System DHCP / router DNS"
            case .cleanBrowsingFamily: return "185.228.168.168 · doh.cleanbrowsing.org"
            case .cleanBrowsingAdult: return "185.228.168.10 · doh.cleanbrowsing.org"
            case .cloudflareFamily: return "1.1.1.3 · family.cloudflare-dns.com"
            case .adGuardFamily: return "94.140.14.15 · family.adguard-dns.com"
            case .controlDFamily: return "76.76.2.4 · freedns.controld.com"
            case .quad9: return "9.9.9.9 · dns.quad9.net"
            case .nextDNS: return "45.90.28.0 · dns.nextdns.io/<id>"
            case .custom: return "Custom HTTPS DoH endpoint"
            }
        }

        var summary: String {
            switch self {
            case .off:
                return "Uses your Mac's normal network DNS without CoreVeto filtering or firewall locks."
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
            case .off, .nextDNS, .custom: return nil
            }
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

                    if viewModel.configuration.dns.isEmergencyLockdownActive {
                        legacyEmergencyLockdownBanner
                    }

                    activeAdvancedChipsBar(proxy: proxy)

                    if !viewModel.pendingDNSChanges.isEmpty {
                        inlinePendingCooldownsCard
                    }

                    providerSelectionCard(proxy: proxy)
                    youtubeFilteringCard
                    browserDoHModeCard
                    vpnProtectionCard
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
        .onChange(of: viewModel.configuration.dns.enforcementEnabled) { _, _ in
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

    private var legacyEmergencyLockdownBanner: some View {
        let modeName = viewModel.configuration.dns.firewallMode.displayName
        return GroupBox {
            HStack(spacing: 12) {
                Image(systemName: "flame.fill")
                    .font(.title3)
                    .foregroundStyle(.red)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Legacy Emergency Lockdown Active (\(modeName))")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.red)
                    Text("This older lockdown mode blocks general internet traffic. Switch back to normal DNS filtering to restore normal browsing while staying protected.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Turn Off Lockdown") {
                    Task { await viewModel.submit(.setFirewallMode(.strictAntiBypass)) }
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .controlSize(.small)
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func activeAdvancedChipsBar(proxy: ScrollViewProxy) -> some View {
        let dns = viewModel.configuration.dns
        let showChips = dns.allowQUICCompatibilityOptOut
            || !dns.captivePortalBypassAllowed

        if showChips {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    if dns.allowQUICCompatibilityOptOut {
                        advancedJumpChip(
                            title: "QUIC / HTTP3 Allowed",
                            systemImage: "exclamationmark.triangle.fill",
                            tint: .orange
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

    // MARK: - Card 1: Filtering DNS Provider (One-Click Enforce)

    private func providerSelectionCard(proxy: ScrollViewProxy) -> some View {
        let dns = viewModel.configuration.dns
        let activeBadgeText = dns.enforcementEnabled ? dns.provider.displayName : "Off (System Default)"
        let activeBadgeColor: Color = dns.enforcementEnabled ? .green : .secondary

        return GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 8) {
                    PolicySectionHeader(
                        "Filtering DNS Provider",
                        systemImage: "server.rack",
                        help: PolicyHelpContent(
                            title: "Filtering DNS Provider",
                            summary: "Clicking any DNS provider immediately activates system-wide encrypted DNS filtering and all anti-bypass firewall locks in one step.",
                            howToUse: "Choose CleanBrowsing Family for balanced family filtering, Cloudflare Family for lighter adult/malware filtering, or pick Off (System Default) to disable DNS filtering.",
                            cooldownNote: "Switching DNS providers or turning DNS Filtering off while active requires a cooldown."
                        )
                    )
                    Spacer()
                    Text(activeBadgeText)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(activeBadgeColor.opacity(0.14), in: Capsule())
                        .foregroundStyle(activeBadgeColor)
                }

                Button {
                    hoveredPreset = selectedPreset
                    showDNSPopover.toggle()
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: dns.enforcementEnabled ? "checkmark.shield.fill" : "circle.dashed")
                            .foregroundStyle(activeBadgeColor)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(selectedPreset.rawValue)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                            Text(selectedPreset.endpointSummary)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(dns.enforcementEnabled ? "Active" : "Off")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(activeBadgeColor.opacity(0.14), in: Capsule())
                            .foregroundStyle(activeBadgeColor)
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(activeBadgeColor.opacity(dns.enforcementEnabled ? 0.40 : 0.20), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
                .popover(isPresented: $showDNSPopover, arrowEdge: .bottom) {
                    dnsProviderPopover
                }

                // Compact 2-line active summary strip
                VStack(alignment: .leading, spacing: 5) {
                    Text(selectedPreset.summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    capabilityPillsRow(for: selectedPreset)
                }
                .padding(.horizontal, 2)

                if pendingTurnOff && dns.hasActiveRestrictions {
                    HStack(spacing: 10) {
                        Image(systemName: "clock.badge.exclamationmark")
                            .foregroundStyle(.orange)
                        Text("Turning off DNS Filtering & Firewall requires a critical cooldown.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Cancel") {
                            pendingTurnOff = false
                            syncFromProvider()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        Button("Request Turn Off") {
                            pendingTurnOff = false
                            Task { await viewModel.submit(.setDNSProtectionBundle(false)) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                } else if let pendingSwitch = pendingProviderSwitch,
                          let targetProvider = pendingSwitch.defaultProvider,
                          targetProvider != dns.provider
                {
                    HStack(spacing: 10) {
                        Image(systemName: "clock.badge.exclamationmark")
                            .foregroundStyle(.orange)
                        Text("Switching from \(dns.provider.displayName) to \(pendingSwitch.rawValue) requires a critical cooldown.")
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

                if dns.hasActiveRestrictions && !dns.isFullAntiBypassActive {
                    partialProtectionBanner(dns: dns, proxy: proxy)
                }

                ClickableDisclosureGroup(isExpanded: $showWhatItEnforces) {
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
                            detail: "pf firewall blocks TCP/UDP port 443 to known unfiltered DoH resolver IPs (<coreguard_doh_bypass_ips>) and scopes active provider DoH to CoreVeto."
                        )
                        enforcementDetailRow(
                            title: "QUIC / HTTP3 & ECH block",
                            detail: "pf blocks UDP port 443, browsers enforce QuicAllowed=false / network.http.http3.enable=false & EncryptedClientHelloEnabled=false, and HTTPS/SVCB DNS records are stripped."
                        )
                        enforcementDetailRow(
                            title: "Managed browser DNS lock",
                            detail: "Sets Chromium BuiltInDnsClientEnabled=false and routes browsers through CoreVeto's local filtering proxy."
                        )
                    }
                } label: {
                    Text("What selecting a DNS provider enforces")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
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
                Button(viewModel.configuration.dns.enforcementEnabled ? "Request Switch" : "Save & Enforce NextDNS") {
                    if let provider = candidateProvider {
                        Task {
                            await viewModel.submit(.setDNSProvider(provider))
                            if !viewModel.configuration.dns.enforcementEnabled {
                                await viewModel.submit(.setDNSProtectionBundle(true))
                            }
                        }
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
                Text("At least one IPv4/IPv6 resolver address is required so CoreVeto can connect without bypassing the firewall.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Button(viewModel.configuration.dns.enforcementEnabled ? "Request Switch" : "Save & Enforce Custom DNS") {
                    Task {
                        await viewModel.submit(.setDNSProvider(candidate))
                        if !viewModel.configuration.dns.enforcementEnabled {
                            await viewModel.submit(.setDNSProtectionBundle(true))
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!isChanged)
            }
        }
        .padding(10)
        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Card 2: VPN & Proxy Blocking

    private var vpnProtectionCard: some View {
        GroupBox {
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
                    summary: "Prevents VPN apps and proxy tunnels from routing around CoreVeto's DNS and domain filters.",
                    howToUse: "Recommended whenever DNS Filtering is ON.",
                    cooldownNote: "Terminates VPN/proxy apps, blocks pf ports 500/1194/1701/1723/4500/51820, and sets ProxyMode=direct in managed browsers. Disabling requires a Critical cooldown."
                )
            )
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

    // MARK: - Card 4: Advanced & Compatibility

    private var advancedAndCompatibilityCard: some View {
        GroupBox {
            ClickableDisclosureGroup(isExpanded: $showAdvancedSection) {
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
                    }
                }
                .padding(.top, 4)
            } label: {
                Text("Advanced & Compatibility")
                    .font(.subheadline.weight(.semibold))
            }
            .padding(.vertical, 2)
        }
    }

    // MARK: - Card 2: Universal YouTube Filtering

    private var youtubeFilteringCard: some View {
        let dns = viewModel.configuration.dns
        let bh = viewModel.configuration.browserHardening
        let upstreamForcesYT = SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(dns.provider)
        let splitDNSActive = dns.enforcementEnabled
            && (bh.youtubeMode == .unrestricted || bh.youtubeMode == .moderate)
            && upstreamForcesYT
            && bh.browserDoHMode == .localProxy
        let dohConflict = dns.enforcementEnabled && bh.browserDoHMode != .localProxy

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    PolicySectionHeader(
                        "YouTube Filtering",
                        systemImage: "play.rectangle.on.rectangle",
                        help: PolicyHelpContent(
                            title: "Universal YouTube Filtering",
                            summary: "Sets YouTube Restricted Mode across Safari, Chrome, Edge, Brave, Firefox, and system apps via CoreVeto's local DNS proxy and managed browser policy.",
                            howToUse: "Choose Normal (comments & all videos), Moderate (hides comments & mature videos), or Strict (Kids).",
                            cooldownNote: "Lowering YouTube filtering strictness requires a Standard cooldown."
                        )
                    )
                    Spacer()
                    if splitDNSActive {
                        Label("Split-DNS Active", systemImage: "arrow.triangle.branch")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.green)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Color.green.opacity(0.14), in: Capsule())
                    }
                }

                Picker(
                    "YouTube Mode",
                    selection: Binding(
                        get: { bh.youtubeMode },
                        set: { mode in Task { await viewModel.submit(.setYouTubeMode(mode)) } }
                    )
                ) {
                    Text("Normal").tag(YouTubeRestrictionMode.unrestricted)
                    Text("Moderate").tag(YouTubeRestrictionMode.moderate)
                    Text("Strict (Kids)").tag(YouTubeRestrictionMode.strict)
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                Text("Enforced via CoreVeto's local DNS proxy + browser policy. Note: YouTube filtering can be overridden if an upstream Family DNS enforces Moderate/Strict YouTube while Direct Browser DoH is used, or if Browser Secure DNS is Unlocked and changed inside the browser.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                if dohConflict {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text(bh.browserDoHMode == .directProvider
                             ? "Direct Provider DoH bypasses CoreVeto's local YouTube DNS & Split-DNS inside browsers. Upstream DNS may override this setting."
                             : "Browser Secure DNS is Unlocked, so changing DoH inside a browser can override YouTube filtering.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Use Local Proxy") {
                            Task { await viewModel.submit(.setBrowserDoHMode(.localProxy)) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: - Card 3: Browser Secure DNS (DoH)

    private var browserDoHModeCard: some View {
        let dns = viewModel.configuration.dns
        let mode = viewModel.configuration.browserHardening.browserDoHMode

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    PolicySectionHeader(
                        "Browser Secure DNS (DoH)",
                        systemImage: "network.badge.shield.half.filled",
                        help: PolicyHelpContent(
                            title: "Browser Secure DNS (DoH)",
                            summary: "Controls how managed browsers (Chrome, Edge, Brave, Firefox) handle DNS-over-HTTPS when DNS Filtering is enabled.",
                            howToUse: "Local Proxy (Recommended) locks browser DoH off so CoreVeto's encrypted local DoH proxy handles all filtering, custom blocks, and YouTube Split-DNS. Direct Provider locks browser DoH directly to your DNS provider. Unlocked leaves Secure DNS editable inside the browser.",
                            cooldownNote: "Switching to Unlocked requires a Critical cooldown. Switching from Local Proxy to Direct Provider requires a Standard cooldown."
                        )
                    )
                    Spacer()
                    if dns.enforcementEnabled {
                        Text(mode == .unlocked ? "Anti-Bypass Weakened" : "Locked")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(mode == .unlocked ? .orange : .green)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background((mode == .unlocked ? Color.orange : Color.green).opacity(0.14), in: Capsule())
                    }
                }

                Picker(
                    "Browser Secure DNS Mode",
                    selection: Binding(
                        get: { mode },
                        set: { newMode in Task { await viewModel.submit(.setBrowserDoHMode(newMode)) } }
                    )
                ) {
                    ForEach(BrowserDoHPolicyMode.allCases) { option in
                        Text(option.displayName).tag(option)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .disabled(!dns.enforcementEnabled)

                if !dns.enforcementEnabled {
                    Text("Turn on a Filtering DNS Provider above to enforce Browser Secure DNS policy.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if mode == .unlocked {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text("Not recommended for anti-bypass: browser Secure DNS can be changed inside the browser to bypass filtering. Known public DoH bypass IPs remain blocked by the firewall when Strict Anti-Bypass is on. Downgrading from a locked mode to Unlocked requires a Critical cooldown.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                } else {
                    Text(mode.shortSummary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: - Subviews & Helpers

    private var dnsProviderPopover: some View {
        let inspected = hoveredPreset ?? selectedPreset
        return HStack(alignment: .top, spacing: 0) {
            // Left: compact grouped list
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(DNSGroup.allCases) { group in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(group.rawValue.uppercased())
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(.tertiary)
                                .padding(.horizontal, 8)
                                .padding(.bottom, 2)

                            ForEach(DNSPreset.presets(in: group)) { preset in
                                let isActive = isPresetCurrentlySaved(preset)
                                let isHovered = hoveredPreset == preset
                                Button {
                                    handlePresetTap(preset)
                                    showDNSPopover = false
                                } label: {
                                    HStack(spacing: 8) {
                                        Image(systemName: isActive ? "checkmark.circle.fill" : "circle")
                                            .font(.caption)
                                            .foregroundStyle(isActive ? (preset == .off ? Color.secondary : Color.green) : Color.secondary.opacity(0.5))
                                        Text(preset.rawValue)
                                            .font(.subheadline.weight(isActive ? .semibold : .regular))
                                            .foregroundStyle(.primary)
                                        Spacer()
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 5)
                                    .background(
                                        (isHovered ? Color.accentColor.opacity(0.14) : (isActive ? Color.green.opacity(0.08) : Color.clear)),
                                        in: RoundedRectangle(cornerRadius: 6)
                                    )
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .onHover { hovering in
                                    if hovering {
                                        hoveredPreset = preset
                                    }
                                }
                            }
                        }
                    }
                }
                .padding(10)
            }
            .frame(width: 235)

            Divider()

            // Right: live hover inspector
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 6) {
                    Text(inspected.rawValue)
                        .font(.headline)
                    if isPresetCurrentlySaved(inspected) {
                        Text("Active")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.16), in: Capsule())
                            .foregroundStyle(.green)
                    }
                }

                Text(inspected.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                capabilityPillsRow(for: inspected)

                Divider()

                VStack(alignment: .leading, spacing: 3) {
                    Label("YouTube Upstream", systemImage: "play.rectangle")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(inspected.upstreamYouTubeNote)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text("Endpoint")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(inspected.endpointSummary)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }

                Spacer(minLength: 0)
            }
            .padding(14)
            .frame(width: 280, alignment: .topLeading)
        }
        .frame(width: 516, height: 340)
    }

    @ViewBuilder
    private func capabilityPillsRow(for preset: DNSPreset) -> some View {
        if preset == .off {
            Text("No DNS blocking applied")
                .font(.caption2)
                .foregroundStyle(.tertiary)
        } else if preset == .nextDNS || preset == .custom {
            HStack(spacing: 5) {
                capabilityPill("Custom Rules", color: .blue)
                capabilityPill("Encrypted DoH", color: .green)
            }
        } else {
            HStack(spacing: 5) {
                if preset.blocksAdult { capabilityPill("Adult", color: .green) }
                if preset.blocksMalware { capabilityPill("Malware", color: .blue) }
                if preset.blocksAds { capabilityPill("Ads & Trackers", color: .purple) }
                if preset.enforcesSafeSearch { capabilityPill("SafeSearch", color: .teal) }
            }
        }
    }

    private func capabilityPill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
    }

    private func handlePresetTap(_ preset: DNSPreset) {
        selectedPreset = preset
        if preset == .off {
            pendingProviderSwitch = nil
            if viewModel.configuration.dns.hasActiveRestrictions {
                pendingTurnOff = true
            } else {
                pendingTurnOff = false
            }
            return
        }
        pendingTurnOff = false
        if let targetProvider = preset.defaultProvider {
            if !viewModel.configuration.dns.enforcementEnabled {
                pendingProviderSwitch = nil
                Task {
                    await viewModel.submit(.setDNSProvider(targetProvider))
                    await viewModel.submit(.setDNSProtectionBundle(true))
                }
            } else if targetProvider == viewModel.configuration.dns.provider {
                pendingProviderSwitch = nil
            } else {
                pendingProviderSwitch = preset
            }
        } else {
            pendingProviderSwitch = nil
        }
    }

    private func submitOverride(for change: PendingChange) {
        let code = overridePasscode
        overridePasscode = ""
        overrideTarget = nil
        Task { await viewModel.overridePendingChange(change.id, passcode: code) }
    }

    private func isPresetCurrentlySaved(_ preset: DNSPreset) -> Bool {
        let dns = viewModel.configuration.dns
        if preset == .off {
            return !dns.enforcementEnabled
        }
        guard dns.enforcementEnabled else { return false }
        let current = dns.provider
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
        if !viewModel.configuration.dns.enforcementEnabled {
            selectedPreset = .off
            pendingProviderSwitch = nil
            pendingTurnOff = false
            return
        }
        let provider = viewModel.configuration.dns.provider
        switch provider {
        case .cleanBrowsingFamily:
            selectedPreset = .cleanBrowsingFamily
        case .cloudflareFamily:
            selectedPreset = .cloudflareFamily
        case .cleanBrowsingAdult:
            selectedPreset = .cleanBrowsingAdult
        case .adGuardFamily:
            selectedPreset = .adGuardFamily
        case .controlDFamily:
            selectedPreset = .controlDFamily
        case .quad9:
            selectedPreset = .quad9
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
        pendingTurnOff = false
    }
}

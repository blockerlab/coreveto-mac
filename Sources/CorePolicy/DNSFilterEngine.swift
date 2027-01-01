import Foundation

/// SafeSearch CNAME targets and YouTube Restricted Mode DNS/DoH helpers.
public enum SafeSearchDNSCatalog {
    public static let googleTarget = "forcesafesearch.google.com"
    public static let bingTarget = "strict.bing.com"
    public static let duckDuckGoTarget = "safe.duckduckgo.com"
    public static let braveTarget = "forcesafe.search.brave.com"
    public static let yandexTarget = "familysearch.yandex.com"
    public static let pixabayTarget = "safesearch.pixabay.com"
    public static let youtubeStrictTarget = "restrict.youtube.com"
    public static let youtubeModerateTarget = "restrictmoderate.youtube.com"

    public static let youTubeDomains: Set<String> = [
        "youtube.com",
        "m.youtube.com",
        "www.youtube.com",
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
        "www.youtube-nocookie.com",
    ]

    public static func isYouTubeDomain(_ host: String) -> Bool {
        let normalized = DNSFilterEngine.normalizeHost(host)
        guard !normalized.isEmpty else { return false }
        return youTubeDomains.contains(where: {
            normalized == $0 || normalized.hasSuffix(".\($0)")
        })
    }

    public static func safeSearchTarget(
        forHost rawHost: String,
        safeSearchEnforced: Bool,
        youtubeMode: YouTubeRestrictionMode
    ) -> String? {
        let host = DNSFilterEngine.normalizeHost(rawHost)
        guard !host.isEmpty else { return nil }

        if isYouTubeDomain(host) {
            switch youtubeMode {
            case .strict:
                return youtubeStrictTarget
            case .moderate:
                return youtubeModerateTarget
            case .unrestricted:
                return nil
            }
        }

        guard safeSearchEnforced else { return nil }

        if host == "bing.com" || host.hasSuffix(".bing.com") {
            return bingTarget
        }
        if host == "duckduckgo.com" || host.hasSuffix(".duckduckgo.com") {
            return duckDuckGoTarget
        }
        if host == "search.brave.com" {
            return braveTarget
        }
        if host == "yandex.com" || host == "yandex.ru" || host == "ya.ru"
            || host.hasSuffix(".yandex.com") || host.hasSuffix(".yandex.ru")
        {
            return yandexTarget
        }
        if host == "pixabay.com" || host.hasSuffix(".pixabay.com") {
            return pixabayTarget
        }
        if isGoogleSearchHost(host) {
            return googleTarget
        }
        return nil
    }

    /// When YouTube is explicitly set to `.unrestricted`, family-filtering providers that force YouTube
    /// Restricted Mode upstream route YouTube queries to a non-YouTube-restricted family endpoint,
    /// while non-forcing providers (Cloudflare Family, CleanBrowsing Adult, Quad9, CustomDoH) are respected.
    public static func forcesUpstreamYouTubeRestriction(_ provider: DNSProvider) -> Bool {
        unrestrictedYouTubeUpstreamOverride(for: provider) != nil
    }

    /// CleanBrowsing Family blocks Reddit and other mixed platforms server-side;
    /// when Reddit is not blocked by CoreVeto policy, route Reddit domains (never `redgifs.com`)
    /// through CleanBrowsing Adult so safe Reddit stays usable while adult sites stay blocked.
    public static func forcesUpstreamMixedSiteBlocking(_ provider: DNSProvider) -> Bool {
        provider == .cleanBrowsingFamily
    }

    public static func allowedMixedSiteUpstreamOverride(
        for provider: DNSProvider
    ) -> (url: String, addresses: [String])? {
        guard forcesUpstreamMixedSiteBlocking(provider) else { return nil }
        let adult = DNSProvider.cleanBrowsingAdult
        return (adult.serverURL, adult.serverAddresses)
    }

    public static func isRedditDomain(_ rawHost: String) -> Bool {
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: ". \t\r\n")).lowercased()
        guard !host.isEmpty else { return false }
        if host == "redgifs.com" || host.hasSuffix(".redgifs.com") {
            return false
        }
        let suffixes = ["reddit.com", "redd.it", "redditstatic.com", "redditmedia.com"]
        return suffixes.contains(where: { host == $0 || host.hasSuffix(".\($0)") })
    }

    public static func unrestrictedYouTubeUpstreamOverride(
        for provider: DNSProvider
    ) -> (url: String, addresses: [String])? {
        switch provider {
        case .cleanBrowsingFamily:
            let adult = DNSProvider.cleanBrowsingAdult
            return (adult.serverURL, adult.serverAddresses)
        case .controlDFamily:
            return ("https://freedns.controld.com/p2", provider.serverAddresses)
        case .adGuardFamily:
            let cf = DNSProvider.cloudflareFamily
            return (cf.serverURL, cf.serverAddresses)
        case .cleanBrowsingAdult, .cloudflareFamily, .quad9, .customDoH:
            return nil
        }
    }

    private static func isGoogleSearchHost(_ host: String) -> Bool {
        if host == "google.com" || host == "www.google.com" || host == "encrypted.google.com" {
            return true
        }
        guard host.hasPrefix("google.") || host.hasPrefix("www.google.") else {
            return false
        }
        let parts = host.split(separator: ".")
        // Exclude api/ads/docs/mail subdomains; only country-code search apexes like google.co.uk / www.google.de
        return parts.count <= 4
    }
}

public enum DNSDecisionKind: Equatable, Sendable {
    case forwardUpstream
    case blockSinkhole
    case returnNodata
    case rewriteSafeSearchCname
}

public struct DNSDecision: Equatable, Sendable {
    public let kind: DNSDecisionKind
    public let reason: String?
    public let cnameTarget: String?

    public static let forwardUpstream = DNSDecision(kind: .forwardUpstream, reason: nil, cnameTarget: nil)

    public static func blockSinkhole(_ reason: String) -> DNSDecision {
        DNSDecision(kind: .blockSinkhole, reason: reason, cnameTarget: nil)
    }

    public static func returnNodata(_ reason: String) -> DNSDecision {
        DNSDecision(kind: .returnNodata, reason: reason, cnameTarget: nil)
    }

    public static func rewriteSafeSearchCname(_ target: String) -> DNSDecision {
        DNSDecision(kind: .rewriteSafeSearchCname, reason: "SafeSearch/YouTube", cnameTarget: target)
    }
}

/// Pure, thread-safe DNS query & CNAME policy evaluator backing CoreGuard's Track B local DoH proxy.
public struct DNSFilterEngine: Sendable {
    public static let canaryAndSharedDohHosts: Set<String> = [
        "use-application-dns.net",
        "_dns.resolver.arpa",
        "mask.icloud.com",
        "mask-h2.icloud.com",
        "doh.dns.apple.com",
        "cloudflare-dns.com",
        "dns.google",
        "dns.quad9.net",
        "dns9.quad9.net",
        "dns10.quad9.net",
        "dns11.quad9.net",
        "doh.cleanbrowsing.org",
        "dns.nextdns.io",
        "freedns.controld.com",
        "dns.controld.com",
        "dns.adguard-dns.com",
        "dns-unfiltered.adguard-dns.com",
        "doh.opendns.com",
        "doh.mullvad.net",
    ]

    public static let captiveProbeHosts: Set<String> = [
        "captive.apple.com",
        "www.apple.com",
        "gsp1.apple.com",
        "connectivitycheck.gstatic.com",
        "www.msftconnecttest.com",
        "msftconnecttest.com",
        "www.msftncsi.com",
    ]

    public let firewallMode: FirewallMode
    public let enforcementEnabled: Bool
    public let captivePortalGraceActive: Bool
    public let scheduleActiveBlackout: Bool
    public let stripHttpsSvcb: Bool
    public let safeSearchEnforced: Bool
    public let youtubeMode: YouTubeRestrictionMode
    public let allowedDomains: Set<String>
    public let sparedExceptionHosts: Set<String>
    public let blockedDomains: Set<String>

    public init(
        configuration: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        dynamicDoHBypassDomains: Set<String> = [],
        extraBlockedDomains: Set<String> = [],
        captivePortalGraceActive: Bool = false,
        scheduleActiveBlackout: Bool = false
    ) {
        self.firewallMode = configuration.dns.firewallMode
        self.enforcementEnabled = configuration.dns.enforcementEnabled
        self.captivePortalGraceActive = captivePortalGraceActive
        self.scheduleActiveBlackout = scheduleActiveBlackout
        self.stripHttpsSvcb = configuration.dns.blockQUICAndDoHBypassIPs
            || configuration.dns.firewallMode == .strictAntiBypass
            || configuration.dns.firewallMode == .allowlistOnly
        self.safeSearchEnforced = configuration.webFilter.safeSearchEnforced
            || configuration.browserHardening.lockSafeSearchURLParameters
        self.youtubeMode = configuration.browserHardening.youtubeMode

        var allowed = Set<String>()
        for raw in configuration.dns.allowedDomains {
            let norm = Self.normalizeHost(raw)
            if !norm.isEmpty && !Self.isWildcardAll(norm) {
                allowed.insert(norm)
            }
        }
        if case let .customDoH(_, serverURL, serverAddresses) = configuration.dns.provider,
           serverAddresses.isEmpty,
           let providerHost = URL(string: serverURL)?.host.map(Self.normalizeHost),
           !providerHost.isEmpty
        {
            allowed.insert(providerHost)
        }
        self.allowedDomains = allowed

        var spared = Set<String>()
        for rawPattern in configuration.webFilter.allowedWebPatterns {
            if let host = WebFilterPolicy.extractHost(from: rawPattern) {
                let norm = Self.normalizeHost(host)
                if !norm.isEmpty {
                    spared.insert(norm)
                }
            }
        }
        self.sparedExceptionHosts = spared

        var blocked = Set<String>()
        for raw in configuration.webFilter.effectiveBlockedDomains {
            let norm = Self.normalizeHost(raw)
            if !norm.isEmpty && norm != "*" {
                blocked.insert(norm)
            }
        }
        for raw in remoteBundle.highPriorityDomains + remoteBundle.domains + remoteBundle.communityDNSDomains + remoteBundle.customSubscriptionDomains {
            let norm = Self.normalizeHost(raw)
            if !norm.isEmpty && norm != "*" {
                blocked.insert(norm)
            }
        }
        for raw in extraBlockedDomains {
            let norm = Self.normalizeHost(raw)
            if !norm.isEmpty && norm != "*" && !allowed.contains(norm) && !spared.contains(norm) {
                blocked.insert(norm)
            }
        }
        if configuration.dns.enforcementEnabled {
            let antiBypassActive = configuration.dns.blockQUICAndDoHBypassIPs || configuration.dns.firewallMode != .standard
            let youtubeOverrideHost: String? = {
                guard configuration.browserHardening.youtubeMode == .unrestricted
                        || configuration.browserHardening.youtubeMode == .moderate,
                      let override = SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: configuration.dns.provider),
                      let host = URL(string: override.url)?.host.map(Self.normalizeHost),
                      !host.isEmpty
                else { return nil }
                return host
            }()
            let emptyCustomDoHHost: String? = {
                if case let .customDoH(_, serverURL, serverAddresses) = configuration.dns.provider,
                   serverAddresses.isEmpty,
                   let host = URL(string: serverURL)?.host.map(Self.normalizeHost),
                   !host.isEmpty
                {
                    return host
                }
                return nil
            }()

            if antiBypassActive && !dynamicDoHBypassDomains.isEmpty {
                for raw in dynamicDoHBypassDomains {
                    let norm = Self.normalizeHost(raw)
                    guard !norm.isEmpty, norm != "*" else { continue }
                    if allowed.contains(norm) || spared.contains(norm) { continue }
                    if let emptyCustomDoHHost, norm == emptyCustomDoHHost { continue }
                    if let youtubeOverrideHost, norm == youtubeOverrideHost { continue }
                    blocked.insert(norm)
                }
            }

            for canary in Self.canaryAndSharedDohHosts {
                if !allowed.contains(canary) && !spared.contains(canary) {
                    blocked.insert(canary)
                }
            }
            if let activeProviderHost = URL(string: configuration.dns.provider.serverURL)?.host.map(Self.normalizeHost),
               !activeProviderHost.isEmpty,
               !allowed.contains(activeProviderHost),
               !spared.contains(activeProviderHost)
            {
                if case .customDoH(_, _, let addrs) = configuration.dns.provider, addrs.isEmpty {
                    // Leave empty-address custom DoH bootstrap host unblocked.
                } else {
                    blocked.insert(activeProviderHost)
                }
            }
        }
        self.blockedDomains = blocked
    }

    public func evaluate(qname: String, qtype: UInt16) -> DNSDecision {
        let host = Self.normalizeHost(qname)
        guard !host.isEmpty else {
            return .forwardUpstream
        }

        if captivePortalGraceActive {
            if Self.matchesDomainSet(host, in: Self.captiveProbeHosts) {
                return .forwardUpstream
            }
        } else {
            if firewallMode == .internetBlackout || scheduleActiveBlackout {
                return .blockSinkhole("Blocked by Internet Blackout mode")
            }
            if firewallMode == .allowlistOnly {
                if !isExplicitlyAllowed(host) {
                    return .blockSinkhole("Blocked by Allowlist-Only firewall mode")
                }
            }
        }

        if !isExplicitlyAllowed(host), Self.matchesDomainSet(host, in: blockedDomains) {
            return .blockSinkhole("Blocked domain: \(host)")
        }

        if let safeTarget = SafeSearchDNSCatalog.safeSearchTarget(
            forHost: host,
            safeSearchEnforced: safeSearchEnforced,
            youtubeMode: youtubeMode
        ) {
            if qtype == DNSRecordType.https || qtype == DNSRecordType.svcb {
                return .returnNodata("Stripped HTTPS/SVCB for SafeSearch target")
            }
            // Preserve non-address records (TXT, MX, PTR, etc.) while rewriting A/AAAA/CNAME.
            if qtype != DNSRecordType.a && qtype != DNSRecordType.aaaa && qtype != DNSRecordType.cname {
                return .forwardUpstream
            }
            return .rewriteSafeSearchCname(safeTarget)
        }

        if stripHttpsSvcb && (qtype == DNSRecordType.https || qtype == DNSRecordType.svcb) {
            return .returnNodata("Stripped HTTPS/SVCB anti-bypass query")
        }

        return .forwardUpstream
    }

    public func evaluateCnameTarget(_ cname: String) -> DNSDecision {
        let host = Self.normalizeHost(cname)
        guard !host.isEmpty else {
            return .forwardUpstream
        }

        if !captivePortalGraceActive && (firewallMode == .internetBlackout || scheduleActiveBlackout) {
            return .blockSinkhole("CNAME blocked by Internet Blackout")
        }
        if isExplicitlyAllowed(host) {
            return .forwardUpstream
        }
        // Only check blockedDomains (never reject un-allowlisted CDN CNAMEs under allowlistOnly).
        if Self.matchesDomainSet(host, in: blockedDomains) {
            return .blockSinkhole("Blocked CNAME target: \(host)")
        }
        return .forwardUpstream
    }

    public func isExplicitlyAllowed(_ rawHost: String) -> Bool {
        let host = Self.normalizeHost(rawHost)
        guard !host.isEmpty else { return false }
        return Self.matchesDomainSet(host, in: allowedDomains)
            || Self.matchesDomainSet(host, in: sparedExceptionHosts)
    }

    public static func normalizeHost(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .lowercased()
    }

    public static func matchesDomainSet(_ host: String, in set: Set<String>) -> Bool {
        guard !host.isEmpty, !set.isEmpty else { return false }
        var candidate = host[...]
        while true {
            if set.contains(String(candidate)) {
                return true
            }
            guard let dot = candidate.firstIndex(of: ".") else {
                return false
            }
            let next = candidate.index(after: dot)
            guard next < candidate.endIndex else {
                return false
            }
            candidate = candidate[next...]
        }
    }

    private static func isWildcardAll(_ host: String) -> Bool {
        host == "*"
    }
}

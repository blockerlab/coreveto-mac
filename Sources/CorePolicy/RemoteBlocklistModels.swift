import CryptoKit
import Foundation

/// Plain-text remote blocklist & keyword feed files hosted in the shared `coredpc` repository.
public enum RemoteBlocklistFeed: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case searchEnginesDomains = "search_engines_domains.txt"
    case searchEnginesHighPriorityDomains = "search_engines_high_priority_domains.txt"
    case adultDomains = "adult_domains.txt"
    case adultKeywords = "adult_keywords.txt"
    case adultURLSubstrings = "adult_url_substrings.txt"
    case proxyDomains = "proxy_domains.txt"
    case proxyKeywords = "proxy_keywords.txt"
    case proxyURLSubstrings = "proxy_url_substrings.txt"
    case aiNSFWDomains = "ai_nsfw_domains.txt"
    case aiNSFWKeywords = "ai_nsfw_keywords.txt"
    case aiNSFWURLSubstrings = "ai_nsfw_url_substrings.txt"
    case anonViewerDomains = "anon_viewer_domains.txt"
    case anonViewerURLSubstrings = "anon_viewer_url_substrings.txt"
    case unmanagedProxyBrowsers = "unmanaged_proxy_browsers.txt"
    case hageziMultiPro = "community_hagezi_multi_pro.txt"
    case hageziGambling = "community_hagezi_gambling.txt"
    case hageziThreatIntel = "community_hagezi_threat_intel.txt"
    case oisdBig = "community_oisd_big.txt"

    public enum EntryKind: Equatable, Sendable {
        case domain
        case highPriorityDomain
        case communityDNSDomain
        case keyword
        case urlSubstring
        case browserIdentifier
    }

    public static let defaultBaseURL = "https://gitlab.com/blockerlab/coredpc/-/raw/main/lists"
    public static let defaultFallbackBaseURL = "https://raw.githubusercontent.com/blockerlab/coredpc/main/lists"
    public static let communityDNSFeeds: [RemoteBlocklistFeed] = [
        .hageziMultiPro,
        .hageziGambling,
        .hageziThreatIntel,
        .oisdBig,
    ]

    public var isCommunityDNSFeed: Bool {
        switch self {
        case .hageziMultiPro, .hageziGambling, .hageziThreatIntel, .oisdBig:
            return true
        default:
            return false
        }
    }

    public var communityDisplayName: String {
        switch self {
        case .hageziMultiPro: return "HaGeZi Multi PRO"
        case .hageziGambling: return "HaGeZi Gambling"
        case .hageziThreatIntel: return "HaGeZi Threat Intelligence"
        case .oisdBig: return "OISD Big"
        default: return rawValue
        }
    }

    public var communitySummary: String {
        switch self {
        case .hageziMultiPro: return "Ads, trackers, telemetry, phishing, and scams (runtime DNS list)"
        case .hageziGambling: return "Online casinos, sportsbooks, and betting sites (medium runtime DNS list)"
        case .hageziThreatIntel: return "Malware, phishing, scams, and C2 domains (medium runtime DNS list)"
        case .oisdBig: return "Broad low-false-positive ads, trackers, and malicious domains (runtime DNS list)"
        default: return ""
        }
    }

    public var fileName: String { rawValue }

    public var entryKind: EntryKind {
        switch self {
        case .searchEnginesHighPriorityDomains, .aiNSFWDomains, .anonViewerDomains:
            return .highPriorityDomain
        case .searchEnginesDomains, .adultDomains, .proxyDomains:
            return .domain
        case .hageziMultiPro, .hageziGambling, .hageziThreatIntel, .oisdBig:
            return .communityDNSDomain
        case .adultKeywords, .proxyKeywords, .aiNSFWKeywords:
            return .keyword
        case .adultURLSubstrings, .proxyURLSubstrings, .aiNSFWURLSubstrings, .anonViewerURLSubstrings:
            return .urlSubstring
        case .unmanagedProxyBrowsers:
            return .browserIdentifier
        }
    }

    /// Resolves candidate direct HTTPS URLs for fetching `self`, gracefully supporting
    /// both `.../raw/main/lists` and `.../raw/main` base URLs. Community DNS feeds always use
    /// their pinned upstream HTTPS URLs.
    public func candidateURLs(baseURL: String) -> [URL] {
        switch self {
        case .hageziMultiPro:
            return [
                URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt")!,
                URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt")!,
            ]
        case .hageziGambling:
            return [
                URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/gambling.medium-onlydomains.txt")!,
                URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.medium-onlydomains.txt")!,
            ]
        case .hageziThreatIntel:
            return [
                URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium-onlydomains.txt")!,
                URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt")!,
            ]
        case .oisdBig:
            return [
                URL(string: "https://big.oisd.nl/domainswild2")!,
            ]
        default:
            break
        }
        var trimmed = baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard let parsed = URL(string: trimmed),
              parsed.scheme?.lowercased() == "https",
              let host = parsed.host,
              !host.isEmpty
        else {
            return []
        }

        let direct = parsed.appendingPathComponent(fileName, isDirectory: false)
        var results: [URL]
        if parsed.lastPathComponent.lowercased() == "lists" {
            results = [direct]
        } else {
            let viaLists = parsed.appendingPathComponent("lists", isDirectory: true)
                .appendingPathComponent(fileName, isDirectory: false)
            results = trimmed.contains("/-/raw/") ? [viaLists, direct] : [direct, viaLists]
        }

        if trimmed.lowercased() == Self.defaultBaseURL.lowercased(),
           let fallbackBase = URL(string: Self.defaultFallbackBaseURL)
        {
            results.append(fallbackBase.appendingPathComponent(fileName, isDirectory: false))
        }
        return results
    }
}

/// Logical category toggles controlling which remote feed groups are active.
public enum RemoteFeedGroup: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case adult
    case proxies
    case aiNSFW
    case anonViewers
    case unmanagedBrowsers

    public var displayName: String {
        switch self {
        case .adult: return "Adult Domains, Keywords & URL Substrings"
        case .proxies: return "Web Proxies, Tunnel Domains & Bypass Keywords"
        case .aiNSFW: return "AI NSFW Generators (Domains, Keywords & URLs)"
        case .anonViewers: return "Anonymous Social Media Viewers"
        case .unmanagedBrowsers: return "Unmanaged & Proxy Browser Feeds"
        }
    }
}

/// Scope for syncing remote search engine domain lists.
public enum RemoteSearchEngineFeedMode: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case off
    case highPriorityOnly
    case allDomains

    public var displayName: String {
        switch self {
        case .off: return "Off"
        case .highPriorityOnly: return "High-Priority (97)"
        case .allDomains: return "Full Feed (733)"
        }
    }

    public var strictnessRank: Int {
        switch self {
        case .off: return 0
        case .highPriorityOnly: return 1
        case .allDomains: return 2
        }
    }
}

/// Configuration for automatic live syncing from shared GitLab plain-text filter feeds.
public struct RemoteBlocklistsPolicy: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var baseURL: String
    public var autoSyncEnabled: Bool
    public var autoSyncIntervalHours: Int
    public var syncAdultFeeds: Bool
    public var syncProxyFeeds: Bool
    public var syncAINSFWFeeds: Bool
    public var syncAnonViewerFeeds: Bool
    public var searchEngineFeedMode: RemoteSearchEngineFeedMode
    public var syncUnmanagedProxyBrowsers: Bool
    /// Opt-in runtime-fetched community DNS blocklists (enforced via local DNS proxy only).
    public var enabledCommunityFeeds: Set<RemoteBlocklistFeed>

    public init(
        enabled: Bool = false,
        baseURL: String = RemoteBlocklistFeed.defaultBaseURL,
        autoSyncEnabled: Bool = true,
        autoSyncIntervalHours: Int = 6,
        syncAdultFeeds: Bool = true,
        syncProxyFeeds: Bool = true,
        syncAINSFWFeeds: Bool = true,
        syncAnonViewerFeeds: Bool = true,
        searchEngineFeedMode: RemoteSearchEngineFeedMode = .highPriorityOnly,
        syncUnmanagedProxyBrowsers: Bool = true,
        enabledCommunityFeeds: Set<RemoteBlocklistFeed> = []
    ) {
        self.enabled = enabled
        self.baseURL = Self.sanitizeBaseURL(baseURL)
        self.autoSyncEnabled = autoSyncEnabled
        self.autoSyncIntervalHours = max(1, min(168, autoSyncIntervalHours))
        self.syncAdultFeeds = syncAdultFeeds
        self.syncProxyFeeds = syncProxyFeeds
        self.syncAINSFWFeeds = syncAINSFWFeeds
        self.syncAnonViewerFeeds = syncAnonViewerFeeds
        self.searchEngineFeedMode = searchEngineFeedMode
        self.syncUnmanagedProxyBrowsers = syncUnmanagedProxyBrowsers
        self.enabledCommunityFeeds = enabledCommunityFeeds.filter(\.isCommunityDNSFeed)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        let rawBase = try c.decodeIfPresent(String.self, forKey: .baseURL) ?? RemoteBlocklistFeed.defaultBaseURL
        self.baseURL = Self.sanitizeBaseURL(rawBase)
        self.autoSyncEnabled = try c.decodeIfPresent(Bool.self, forKey: .autoSyncEnabled) ?? true
        let hours = try c.decodeIfPresent(Int.self, forKey: .autoSyncIntervalHours) ?? 6
        self.autoSyncIntervalHours = max(1, min(168, hours))
        self.syncAdultFeeds = try c.decodeIfPresent(Bool.self, forKey: .syncAdultFeeds) ?? true
        self.syncProxyFeeds = try c.decodeIfPresent(Bool.self, forKey: .syncProxyFeeds) ?? true
        self.syncAINSFWFeeds = try c.decodeIfPresent(Bool.self, forKey: .syncAINSFWFeeds) ?? true
        self.syncAnonViewerFeeds = try c.decodeIfPresent(Bool.self, forKey: .syncAnonViewerFeeds) ?? true
        self.searchEngineFeedMode = try c.decodeIfPresent(RemoteSearchEngineFeedMode.self, forKey: .searchEngineFeedMode) ?? .highPriorityOnly
        self.syncUnmanagedProxyBrowsers = try c.decodeIfPresent(Bool.self, forKey: .syncUnmanagedProxyBrowsers) ?? true
        self.enabledCommunityFeeds = (try c.decodeIfPresent(Set<RemoteBlocklistFeed>.self, forKey: .enabledCommunityFeeds) ?? [])
            .filter(\.isCommunityDNSFeed)
    }

    public func isGroupEnabled(_ group: RemoteFeedGroup) -> Bool {
        switch group {
        case .adult: return syncAdultFeeds
        case .proxies: return syncProxyFeeds
        case .aiNSFW: return syncAINSFWFeeds
        case .anonViewers: return syncAnonViewerFeeds
        case .unmanagedBrowsers: return syncUnmanagedProxyBrowsers
        }
    }

    public mutating func setGroup(_ group: RemoteFeedGroup, enabled: Bool) {
        switch group {
        case .adult: syncAdultFeeds = enabled
        case .proxies: syncProxyFeeds = enabled
        case .aiNSFW: syncAINSFWFeeds = enabled
        case .anonViewers: syncAnonViewerFeeds = enabled
        case .unmanagedBrowsers: syncUnmanagedProxyBrowsers = enabled
        }
    }

    public var activeFeeds: [RemoteBlocklistFeed] {
        var feeds: [RemoteBlocklistFeed] = []
        if enabled {
            switch searchEngineFeedMode {
            case .off:
                break
            case .highPriorityOnly:
                feeds.append(.searchEnginesHighPriorityDomains)
            case .allDomains:
                feeds.append(contentsOf: [.searchEnginesHighPriorityDomains, .searchEnginesDomains])
            }
            if syncAdultFeeds {
                feeds.append(contentsOf: [.adultDomains, .adultKeywords, .adultURLSubstrings])
            }
            if syncProxyFeeds {
                feeds.append(contentsOf: [.proxyDomains, .proxyKeywords, .proxyURLSubstrings])
            }
            if syncAINSFWFeeds {
                feeds.append(contentsOf: [.aiNSFWDomains, .aiNSFWKeywords, .aiNSFWURLSubstrings])
            }
            if syncAnonViewerFeeds {
                feeds.append(contentsOf: [.anonViewerDomains, .anonViewerURLSubstrings])
            }
            if syncUnmanagedProxyBrowsers {
                feeds.append(.unmanagedProxyBrowsers)
            }
        }
        for community in RemoteBlocklistFeed.communityDNSFeeds where enabledCommunityFeeds.contains(community) {
            feeds.append(community)
        }
        return feeds
    }

    public var hasActiveRestrictions: Bool {
        !activeFeeds.isEmpty
    }

    public static func sanitizeBaseURL(_ raw: String) -> String {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        if trimmed.isEmpty {
            return RemoteBlocklistFeed.defaultBaseURL
        }
        if let components = URLComponents(string: trimmed),
           components.host?.lowercased() == "gitlab.com",
           components.path.lowercased().hasPrefix("/blockerguy/coredpc")
        {
            var migrated = components
            let suffix = components.path.dropFirst("/blockerguy/coredpc".count)
            migrated.path = "/blockerlab/coredpc" + suffix
            if let updated = migrated.string {
                trimmed = updated
            }
        }
        return trimmed
    }

    public static func validateHTTPSBaseURL(_ raw: String) throws -> String {
        let cleaned = sanitizeBaseURL(raw)
        guard let url = URL(string: cleaned),
              url.scheme?.lowercased() == "https",
              let host = url.host,
              !host.isEmpty
        else {
            throw PolicyError.invalidRemoteFeedURL("Remote blocklist base URL must use https:// with a valid host.")
        }
        return cleaned
    }
}

/// Lightweight remote sync telemetry included in `DaemonSnapshot` without large rule payloads.
public struct RemoteBlocklistStatus: Codable, Equatable, Sendable {
    public var revisionID: String
    public var lastAttemptAt: Date?
    public var lastSucceededAt: Date?
    public var lastError: String?
    public var isSyncing: Bool
    public var entryCountsByFeed: [String: Int]
    public var activeDomainCount: Int
    public var activeKeywordCount: Int
    public var activeURLSubstringCount: Int
    public var activeUnmanagedBrowserCount: Int

    public init(
        revisionID: String = "empty",
        lastAttemptAt: Date? = nil,
        lastSucceededAt: Date? = nil,
        lastError: String? = nil,
        isSyncing: Bool = false,
        entryCountsByFeed: [String: Int] = [:],
        activeDomainCount: Int = 0,
        activeKeywordCount: Int = 0,
        activeURLSubstringCount: Int = 0,
        activeUnmanagedBrowserCount: Int = 0
    ) {
        self.revisionID = revisionID
        self.lastAttemptAt = lastAttemptAt
        self.lastSucceededAt = lastSucceededAt
        self.lastError = lastError
        self.isSyncing = isSyncing
        self.entryCountsByFeed = entryCountsByFeed
        self.activeDomainCount = activeDomainCount
        self.activeKeywordCount = activeKeywordCount
        self.activeURLSubstringCount = activeURLSubstringCount
        self.activeUnmanagedBrowserCount = activeUnmanagedBrowserCount
    }

    public func count(for feed: RemoteBlocklistFeed) -> Int {
        entryCountsByFeed[feed.rawValue] ?? 0
    }
}

/// Resolved rule payload built from active cached GitLab lists and shared lazily over IPC when its `revisionID` changes.
public struct RemoteBlocklistBundle: Codable, Equatable, Sendable {
    public let revisionID: String
    public let highPriorityDomains: [String]
    public let domains: [String]
    public let communityDNSDomains: [String]
    public let keywords: [String]
    public let urlSubstrings: [String]
    public let unmanagedBrowserTokens: [String]

    public static let empty = RemoteBlocklistBundle(
        revisionID: "empty",
        highPriorityDomains: [],
        domains: [],
        communityDNSDomains: [],
        keywords: [],
        urlSubstrings: [],
        unmanagedBrowserTokens: []
    )

    public init(
        revisionID: String,
        highPriorityDomains: [String],
        domains: [String],
        communityDNSDomains: [String] = [],
        keywords: [String],
        urlSubstrings: [String],
        unmanagedBrowserTokens: [String]
    ) {
        self.revisionID = revisionID
        self.highPriorityDomains = highPriorityDomains
        self.domains = domains
        self.communityDNSDomains = communityDNSDomains
        self.keywords = keywords
        self.urlSubstrings = urlSubstrings
        self.unmanagedBrowserTokens = unmanagedBrowserTokens
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.revisionID = try c.decode(String.self, forKey: .revisionID)
        self.highPriorityDomains = try c.decode([String].self, forKey: .highPriorityDomains)
        self.domains = try c.decode([String].self, forKey: .domains)
        self.communityDNSDomains = try c.decodeIfPresent([String].self, forKey: .communityDNSDomains) ?? []
        self.keywords = try c.decode([String].self, forKey: .keywords)
        self.urlSubstrings = try c.decode([String].self, forKey: .urlSubstrings)
        self.unmanagedBrowserTokens = try c.decode([String].self, forKey: .unmanagedBrowserTokens)
    }

    public var isEmpty: Bool {
        highPriorityDomains.isEmpty
            && domains.isEmpty
            && communityDNSDomains.isEmpty
            && keywords.isEmpty
            && urlSubstrings.isEmpty
            && unmanagedBrowserTokens.isEmpty
    }

    /// Builds a deterministic bundle from per-feed raw entries filtered by `policy`.
    public static func build(
        policy: RemoteBlocklistsPolicy,
        entriesByFeed: [RemoteBlocklistFeed: [String]]
    ) -> RemoteBlocklistBundle {
        let active = policy.activeFeeds
        guard !active.isEmpty else {
            return .empty
        }

        var highPrioritySet = Set<String>()
        var domainSet = Set<String>()
        var communityDNSSet = Set<String>()
        var keywordSet = Set<String>()
        var substringSet = Set<String>()
        var browserRaw: [String] = []

        for feed in active {
            let entries = entriesByFeed[feed] ?? []
            switch feed.entryKind {
            case .highPriorityDomain:
                highPrioritySet.formUnion(entries)
                domainSet.formUnion(entries)
            case .domain:
                domainSet.formUnion(entries)
            case .communityDNSDomain:
                communityDNSSet.formUnion(entries)
            case .keyword:
                keywordSet.formUnion(entries)
            case .urlSubstring:
                substringSet.formUnion(entries)
            case .browserIdentifier:
                browserRaw.append(contentsOf: entries)
            }
        }

        let sortedHighPriority = highPrioritySet.sorted()
        let sortedDomains = domainSet.sorted()
        let sortedCommunityDNS = communityDNSSet.sorted()
        let sortedKeywords = keywordSet.sorted()
        let sortedSubstrings = substringSet.sorted()
        let browserTokens = UnmanagedBrowserPackageMapper.macOSTokens(from: browserRaw)

        var hasher = SHA256()
        for group in [sortedHighPriority, sortedDomains, sortedCommunityDNS, sortedKeywords, sortedSubstrings, browserTokens] {
            hasher.update(data: Data(group.joined(separator: "\n").utf8))
            hasher.update(data: Data([0x1E]))
        }
        let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        let revision = String(digest.prefix(16))

        return RemoteBlocklistBundle(
            revisionID: revision,
            highPriorityDomains: sortedHighPriority,
            domains: sortedDomains,
            communityDNSDomains: sortedCommunityDNS,
            keywords: sortedKeywords,
            urlSubstrings: sortedSubstrings,
            unmanagedBrowserTokens: browserTokens
        )
    }
}

/// Parses plain-text line-delimited filter lists fetched from GitLab raw feeds.
public enum RemoteBlocklistParser {
    /// Overbroad, ambiguous, or short brand/cartoon terms from community feeds that cause false positives
    /// (for example "la perla", "bikini bottom", or "mofo") without removing user-defined custom keywords.
    public static let noisyRemoteKeywordExclusions: Set<String> = [
        "mofo",
        "bikini bottom",
        "bikini",
        "la perla",
        "laperla",
        "perla",
    ]

    public static func parseEntries(from data: Data, feed: RemoteBlocklistFeed) -> [String] {
        let text = String(decoding: data, as: UTF8.self)
        var seen = Set<String>()
        var output: [String] = []

        for rawLine in text.split(whereSeparator: \.isNewline) {
            var line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            if line.hasPrefix("#") || line.hasPrefix("!") || line.hasPrefix("//") {
                continue
            }

            if feed.entryKind == .domain || feed.entryKind == .highPriorityDomain || feed.entryKind == .communityDNSDomain {
                // Support both pure domain lists and `0.0.0.0 domain` / `127.0.0.1 domain` lines.
                let parts = line.split(whereSeparator: \.isWhitespace)
                if parts.count >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::") {
                    line = String(parts[1])
                } else if parts.count > 1 {
                    continue
                }
                line = line.trimmingCharacters(in: CharacterSet(charactersIn: "."))
                    .lowercased()
                guard !line.isEmpty,
                      line.count <= 253,
                      line.contains("."),
                      !line.contains("/"),
                      !line.contains("*")
                else {
                    continue
                }
            } else if feed.entryKind == .urlSubstring {
                line = line.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
                guard !line.isEmpty, !line.contains(" ") else { continue }
            } else {
                line = line.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
                guard line.count >= 3, !noisyRemoteKeywordExclusions.contains(line) else { continue }
            }

            if seen.insert(line).inserted {
                output.append(line)
            }
        }
        return output
    }
}

/// Maps shared Android/cross-platform proxy browser package IDs into macOS bundle IDs & process names,
/// sparing CoreGuard's natively managed browsers (`Chrome`, `Edge`, `Brave`, `Firefox`) and `Safari`.
public enum UnmanagedBrowserPackageMapper {
    private static let protectedManagedIDs: Set<String> = Set(
        BrowserHardeningPolicy.managedBrowserBundleIdentifiers.map { $0.lowercased() }
    ).union(["com.apple.safari"])

    private static let crossPlatformDesktopMap: [String: [String]] = [
        "org.mozilla.firefox_beta": ["firefox beta", "org.mozilla.firefoxbeta"],
        "org.mozilla.fenix": ["firefox beta", "firefox nightly"],
        "org.mozilla.focus": ["firefox focus", "org.mozilla.focus"],
        "org.mozilla.klar": ["firefox klar"],
        "io.github.forkmaintainers.iceraven": ["iceraven"],
        "com.waterfox.waterfox": ["waterfox", "net.waterfox.waterfox"],
        "org.torproject.torbrowser": ["tor browser", "org.torproject.torbrowser", "tor.real"],
        "org.torproject.torbrowser_alpha": ["tor browser", "org.torproject.torbrowser", "tor.real"],
        "com.opera.browser": ["opera", "com.operasoftware.opera", "com.operasoftware.operabeta"],
        "com.opera.mini.native": ["opera mini"],
        "com.opera.mini.native.beta": ["opera mini"],
        "com.opera.touch": ["opera touch"],
        "com.opera.gx": ["opera gx", "com.operasoftware.operagx"],
        "com.vivaldi.browser": ["vivaldi", "com.vivaldi.vivaldi", "com.vivaldi.vivaldisnapshot"],
        "com.duckduckgo.mobile.android": ["duckduckgo", "com.duckduckgo.macos.browser"],
        "com.ucmobile.intl": ["uc browser", "ucbrowser"],
        "com.yandex.browser": ["yandex", "ru.yandex.desktop.yandex-browser"],
        "com.kiwibrowser.browser": ["kiwi browser"],
        "com.puffin.browser": ["puffin", "com.cloudmosa.puffin"],
        "com.cloudmosa.puffinfree": ["puffin", "com.cloudmosa.puffin"],
        "com.alohamobile.browser": ["aloha browser", "aloha"],
        "com.alohamobile.browser.lite": ["aloha browser", "aloha"],
        "com.cake.browser": ["cake browser"],
        "com.stoutner.privacybrowser.standard": ["privacy browser"],
    ]

    public static func macOSTokens(from rawEntries: [String]) -> [String] {
        var result = Set<String>()
        for raw in rawEntries {
            let token = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !token.isEmpty else { continue }
            guard !protectedManagedIDs.contains(token) else { continue }

            if let mapped = crossPlatformDesktopMap[token] {
                result.formUnion(mapped)
            } else {
                result.insert(token)
            }
        }
        return result.filter { !protectedManagedIDs.contains($0) }.sorted()
    }
}

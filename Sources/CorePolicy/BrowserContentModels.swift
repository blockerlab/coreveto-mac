import Foundation

/// 1-click distraction-removal presets. URL-path presets enforce immediately in
/// `URLBlocklist` / `WebsiteFilter` even without extensions; DOM presets are applied
/// by the Apache-2.0 CoreGuard Companion MV3 extension at `document_start`.
public enum DistractionRemovalPreset: String, CaseIterable, Identifiable, Codable, Hashable, Sendable {
    case youtubeShorts
    case youtubeHomeFeed
    case youtubeSidebarAndEndScreens
    case youtubeComments
    case instagramReelsAndExplore
    case facebookFeedAndReels
    case redditHomeFeed
    case xTwitterHomeFeed
    case linkedInFeed

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .youtubeShorts: return "YouTube Shorts"
        case .youtubeHomeFeed: return "YouTube Home Feed"
        case .youtubeSidebarAndEndScreens: return "YouTube Sidebar, End Screens & Autoplay"
        case .youtubeComments: return "YouTube Comments"
        case .instagramReelsAndExplore: return "Instagram Reels & Explore"
        case .facebookFeedAndReels: return "Facebook Feed, Watch & Reels"
        case .redditHomeFeed: return "Reddit Home & Popular Feeds"
        case .xTwitterHomeFeed: return "X (Twitter) Timeline & Explore"
        case .linkedInFeed: return "LinkedIn News Feed"
        }
    }

    public var subtitle: String {
        switch self {
        case .youtubeShorts:
            return "Blocks /shorts URLs immediately and hides Shorts shelves & nav items."
        case .youtubeHomeFeed:
            return "Hides home recommendation grid while keeping Search & Subscriptions usable."
        case .youtubeSidebarAndEndScreens:
            return "Hides Up-Next sidebar, end-screen cards, and autoplay distractions."
        case .youtubeComments:
            return "Hides YouTube comment sections beneath videos."
        case .instagramReelsAndExplore:
            return "Blocks /reels & /explore URLs while keeping DMs usable."
        case .facebookFeedAndReels:
            return "Blocks /reel, /reels & /watch URLs and hides News Feed; keeps Messenger & Search."
        case .redditHomeFeed:
            return "Hides Home/Popular algorithmic feeds while keeping Search, subreddits & DMs."
        case .xTwitterHomeFeed:
            return "Hides Home timeline & Explore trends while keeping Search & DMs usable."
        case .linkedInFeed:
            return "Hides LinkedIn algorithmic feed while keeping Jobs, Search & Messaging usable."
        }
    }

    public var groupLabel: String {
        switch self {
        case .youtubeShorts, .youtubeHomeFeed, .youtubeSidebarAndEndScreens, .youtubeComments:
            return "YouTube"
        case .instagramReelsAndExplore, .facebookFeedAndReels, .redditHomeFeed, .xTwitterHomeFeed, .linkedInFeed:
            return "Social Feeds"
        }
    }

    /// URL path patterns enforced immediately by `BrowserPolicyWriter` with zero extensions required.
    public var urlBlockPatterns: [String] {
        switch self {
        case .youtubeShorts:
            return ["youtube.com/shorts", "m.youtube.com/shorts"]
        case .instagramReelsAndExplore:
            return ["instagram.com/reels", "instagram.com/explore"]
        case .facebookFeedAndReels:
            return ["facebook.com/reel", "facebook.com/reels", "facebook.com/watch"]
        case .youtubeHomeFeed, .youtubeSidebarAndEndScreens, .youtubeComments,
             .redditHomeFeed, .xTwitterHomeFeed, .linkedInFeed:
            return []
        }
    }

    public var supportsZeroExtensionURLBlock: Bool {
        !urlBlockPatterns.isEmpty
    }
}

/// Per-site media & DOM element-hiding rule action.
public enum BrowserMediaAction: String, CaseIterable, Identifiable, Codable, Hashable, Sendable {
    case blockMedia
    case blockImagesOnly
    case blockVideoAndAudio
    case allowMedia
    case blotSelectors

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .blockMedia: return "Block Images, Video & Audio"
        case .blockImagesOnly: return "Block Images Only"
        case .blockVideoAndAudio: return "Block Video & Audio"
        case .allowMedia: return "Allow Media (Exception)"
        case .blotSelectors: return "Hide CSS Elements"
        }
    }

    public var isBlockingRule: Bool {
        self != .allowMedia
    }
}

/// Per-site (or global `"*"`) media blocking, exception, or CSS element-hiding rule with optional expiry.
public struct BrowserMediaRule: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: UUID
    public var hostPattern: String
    public var action: BrowserMediaAction
    public var cssSelectors: [String]
    public var expiresAt: Date?
    public var enabled: Bool

    public init(
        id: UUID = UUID(),
        hostPattern: String,
        action: BrowserMediaAction,
        cssSelectors: [String] = [],
        expiresAt: Date? = nil,
        enabled: Bool = true
    ) {
        self.id = id
        self.hostPattern = hostPattern
        self.action = action
        self.cssSelectors = cssSelectors
        self.expiresAt = expiresAt
        self.enabled = enabled
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        self.hostPattern = try c.decodeIfPresent(String.self, forKey: .hostPattern) ?? "*"
        self.action = try c.decodeIfPresent(BrowserMediaAction.self, forKey: .action) ?? .blockMedia
        self.cssSelectors = try c.decodeIfPresent([String].self, forKey: .cssSelectors) ?? []
        self.expiresAt = try c.decodeIfPresent(Date.self, forKey: .expiresAt)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
    }

    public func isActive(at now: Date) -> Bool {
        guard enabled else { return false }
        if let expiresAt, now >= expiresAt {
            return false
        }
        return true
    }

    public func normalized() -> BrowserMediaRule {
        let trimmedHost = hostPattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedHost: String
        if trimmedHost.isEmpty || trimmedHost == "*" {
            normalizedHost = "*"
        } else {
            let extracted = WebFilterPolicy.extractHost(from: trimmedHost) ?? trimmedHost
            let dnsNorm = DNSFilterEngine.normalizeHost(extracted)
            if dnsNorm.hasPrefix("www."), dnsNorm.dropFirst(4).contains(".") {
                normalizedHost = String(dnsNorm.dropFirst(4))
            } else {
                normalizedHost = dnsNorm
            }
        }
        let cleanedSelectors = cssSelectors
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        return BrowserMediaRule(
            id: id,
            hostPattern: normalizedHost.isEmpty ? "*" : normalizedHost,
            action: action,
            cssSelectors: cleanedSelectors,
            expiresAt: expiresAt,
            enabled: enabled
        )
    }

    /// Parses uBlock Origin cosmetic filter syntax (`domain##selector`, `a.com,b.com##selector`, or `##selector`)
    /// into grouped `.blotSelectors` rules. Ignores comments (`!`, `# `) and exception rules (`#@#`).
    public static func parseCosmeticFilters(_ raw: String, expiresAt: Date? = nil) -> [BrowserMediaRule] {
        var hostOrder: [String] = []
        var selectorsByHost: [String: [String]] = [:]

        for rawLine in raw.split(whereSeparator: \.isNewline) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            if line.hasPrefix("!") || line.hasPrefix("# ") || line.contains("#@#") || line.contains("#?#") {
                continue
            }
            guard let sepRange = line.range(of: "##") else { continue }
            let selector = String(line[sepRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !selector.isEmpty else { continue }

            let hostPart = String(line[..<sepRange.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
            let hosts: [String]
            if hostPart.isEmpty {
                hosts = ["*"]
            } else {
                let split = hostPart
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty && !$0.hasPrefix("~") }
                hosts = split.isEmpty ? [] : split
            }

            for rawHost in hosts {
                let normalizedHost: String
                if rawHost == "*" {
                    normalizedHost = "*"
                } else {
                    let extracted = WebFilterPolicy.extractHost(from: rawHost) ?? rawHost
                    let dnsNorm = DNSFilterEngine.normalizeHost(extracted)
                    if dnsNorm.hasPrefix("www."), dnsNorm.dropFirst(4).contains(".") {
                        normalizedHost = String(dnsNorm.dropFirst(4))
                    } else {
                        normalizedHost = dnsNorm
                    }
                }
                guard !normalizedHost.isEmpty else { continue }
                if selectorsByHost[normalizedHost] == nil {
                    hostOrder.append(normalizedHost)
                    selectorsByHost[normalizedHost] = []
                }
                if !(selectorsByHost[normalizedHost]!.contains(selector)) {
                    selectorsByHost[normalizedHost]!.append(selector)
                }
            }
        }

        return hostOrder.compactMap { host in
            guard let selectors = selectorsByHost[host], !selectors.isEmpty else { return nil }
            return BrowserMediaRule(
                hostPattern: host,
                action: .blotSelectors,
                cssSelectors: selectors,
                expiresAt: expiresAt,
                enabled: true
            )
        }
    }
}

/// Block page presentation style pushed to the CoreGuard Companion extension.
public enum BrowserBlockPageStyle: String, CaseIterable, Identifiable, Codable, Hashable, Sendable {
    case standard
    case simple
    case blank

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .standard: return "Standard"
        case .simple: return "Simple"
        case .blank: return "Blank"
        }
    }

    public var subtitle: String {
        switch self {
        case .standard: return "Shows the matched rule, URL, and CoreVeto shield notice."
        case .simple: return "Minimal single-line blocked notice."
        case .blank: return "Redirects blocked pages silently to about:blank."
        }
    }
}

/// Active tamper alert reported by `BrowserExtensionWatchdog` when a forced extension is disabled or removed.
public struct BrowserExtensionTamperAlert: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let browserKind: ManagedBrowserKind
    public let browserDisplayName: String
    public let profileName: String
    public let extensionID: String
    public let extensionDisplayName: String
    public let detail: String
    public let detectedAt: Date
    public let willCloseAt: Date

    public init(
        browserKind: ManagedBrowserKind,
        browserDisplayName: String,
        profileName: String,
        extensionID: String,
        extensionDisplayName: String,
        detail: String,
        detectedAt: Date,
        willCloseAt: Date
    ) {
        self.id = "\(browserKind.rawValue):\(profileName):\(extensionID)"
        self.browserKind = browserKind
        self.browserDisplayName = browserDisplayName
        self.profileName = profileName
        self.extensionID = extensionID
        self.extensionDisplayName = extensionDisplayName
        self.detail = detail
        self.detectedAt = detectedAt
        self.willCloseAt = willCloseAt
    }
}

import Foundation

/// Category pack flags inside a cross-platform `coreveto-web-rules` v1 JSON document.
public struct PortableWebRulesCategoryPacks: Codable, Equatable, Sendable {
    public var adult: Bool
    public var proxies: Bool
    public var aiNsfw: Bool
    public var anonViewers: Bool
    public var socialMedia: Bool
    public var videoStreaming: Bool
    public var gamingAndChat: Bool

    public init(
        adult: Bool = false,
        proxies: Bool = false,
        aiNsfw: Bool = false,
        anonViewers: Bool = false,
        socialMedia: Bool = false,
        videoStreaming: Bool = false,
        gamingAndChat: Bool = false
    ) {
        self.adult = adult
        self.proxies = proxies
        self.aiNsfw = aiNsfw
        self.anonViewers = anonViewers
        self.socialMedia = socialMedia
        self.videoStreaming = videoStreaming
        self.gamingAndChat = gamingAndChat
    }

    enum CodingKeys: String, CodingKey {
        case adult
        case proxies
        case aiNsfw
        case anonViewers
        case socialMedia
        case videoStreaming
        case gamingAndChat
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.adult = try c.decodeIfPresent(Bool.self, forKey: .adult) ?? false
        self.proxies = try c.decodeIfPresent(Bool.self, forKey: .proxies) ?? false
        self.aiNsfw = try c.decodeIfPresent(Bool.self, forKey: .aiNsfw) ?? false
        self.anonViewers = try c.decodeIfPresent(Bool.self, forKey: .anonViewers) ?? false
        self.socialMedia = try c.decodeIfPresent(Bool.self, forKey: .socialMedia) ?? false
        self.videoStreaming = try c.decodeIfPresent(Bool.self, forKey: .videoStreaming) ?? false
        self.gamingAndChat = try c.decodeIfPresent(Bool.self, forKey: .gamingAndChat) ?? false
    }
}

/// Errors thrown while decoding or validating a cross-platform `coreveto-web-rules` JSON file.
public enum PortableWebRulesError: Error, LocalizedError, Equatable, Sendable {
    case invalidFormat(String)
    case unsupportedSchemaVersion(Int)
    case invalidCustomDoHURL(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidFormat(found):
            return "Expected Portable Web Rules format 'coreveto-web-rules', got '\(found)'."
        case let .unsupportedSchemaVersion(ver):
            return "Unsupported Portable Web Rules schemaVersion \(ver) (expected 1)."
        case let .invalidCustomDoHURL(raw):
            return "customDohUrl must be a valid https:// URL when dnsPreset is 'custom_doh' (got '\(raw)')."
        }
    }
}

/// Canonical cross-platform web-rules document shared by CoreVeto macOS, CoreVeto Windows, and CoreDPC Android.
public struct PortableWebRulesPayload: Codable, Equatable, Sendable {
    public static let formatIdentifier = "coreveto-web-rules"
    public static let currentSchemaVersion = 1

    public var format: String
    public var schemaVersion: Int
    public var exportedAt: String
    public var sourcePlatform: String
    public var blockedSites: [String]
    /// Subset of `blockedSites` that also blocks any host page embedding, loading, or linking to them.
    /// `nil` in a legacy v1 file means "leave existing local cascade sites untouched". Never contains `"*"`.
    public var cascadeBlockedSites: [String]?
    public var allowedSites: [String]
    public var blockedKeywords: [String]
    public var ignoredKeywords: [String]
    public var allowlistExemptsKeywords: Bool
    public var contextBrainEnabled: Bool?
    public var brainStrictTopics: [String]?
    public var brainAllowedContextNotes: [String]?
    public var safeSearch: Bool
    public var youtubeMode: String
    public var dnsPreset: String
    public var customDohUrl: String?
    public var categoryPacks: PortableWebRulesCategoryPacks

    public init(
        format: String = Self.formatIdentifier,
        schemaVersion: Int = Self.currentSchemaVersion,
        exportedAt: String,
        sourcePlatform: String = "macos",
        blockedSites: [String] = [],
        cascadeBlockedSites: [String]? = nil,
        allowedSites: [String] = [],
        blockedKeywords: [String] = [],
        ignoredKeywords: [String] = [],
        allowlistExemptsKeywords: Bool = true,
        contextBrainEnabled: Bool? = nil,
        brainStrictTopics: [String]? = nil,
        brainAllowedContextNotes: [String]? = nil,
        safeSearch: Bool = false,
        youtubeMode: String = "unrestricted",
        dnsPreset: String = "none",
        customDohUrl: String? = nil,
        categoryPacks: PortableWebRulesCategoryPacks = .init()
    ) {
        self.format = format
        self.schemaVersion = schemaVersion
        self.exportedAt = exportedAt
        self.sourcePlatform = sourcePlatform
        self.blockedSites = blockedSites
        self.cascadeBlockedSites = cascadeBlockedSites.map(Self.canonicalCascadeList)
        self.allowedSites = allowedSites
        self.blockedKeywords = blockedKeywords
        self.ignoredKeywords = ignoredKeywords
        self.allowlistExemptsKeywords = allowlistExemptsKeywords
        self.contextBrainEnabled = contextBrainEnabled
        self.brainStrictTopics = brainStrictTopics
        self.brainAllowedContextNotes = brainAllowedContextNotes
        self.safeSearch = safeSearch
        self.youtubeMode = youtubeMode
        self.dnsPreset = dnsPreset
        self.customDohUrl = customDohUrl
        self.categoryPacks = categoryPacks
    }

    enum CodingKeys: String, CodingKey {
        case format
        case schemaVersion
        case exportedAt
        case sourcePlatform
        case blockedSites
        case cascadeBlockedSites
        case allowedSites
        case blockedKeywords
        case ignoredKeywords
        case allowlistExemptsKeywords
        case contextBrainEnabled
        case brainStrictTopics
        case brainAllowedContextNotes
        case safeSearch
        case youtubeMode
        case dnsPreset
        case customDohUrl
        case categoryPacks
    }

    private enum LegacyCascadeKeys: String, CodingKey {
        case fleeHosts
        case fleeDomains
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let legacy = try decoder.container(keyedBy: LegacyCascadeKeys.self)
        self.format = try c.decodeIfPresent(String.self, forKey: .format) ?? ""
        self.schemaVersion = try c.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 0
        self.exportedAt = try c.decodeIfPresent(String.self, forKey: .exportedAt) ?? ""
        self.sourcePlatform = try c.decodeIfPresent(String.self, forKey: .sourcePlatform) ?? "unknown"
        self.blockedSites = try c.decodeIfPresent([String].self, forKey: .blockedSites) ?? []
        if c.contains(.cascadeBlockedSites) {
            self.cascadeBlockedSites = Self.canonicalCascadeList(
                try c.decodeIfPresent([String].self, forKey: .cascadeBlockedSites) ?? []
            )
        } else if legacy.contains(.fleeHosts) || legacy.contains(.fleeDomains) {
            let fh = try legacy.decodeIfPresent([String].self, forKey: .fleeHosts) ?? []
            let fd = try legacy.decodeIfPresent([String].self, forKey: .fleeDomains) ?? []
            self.cascadeBlockedSites = Self.canonicalCascadeList(fh + fd)
        } else {
            self.cascadeBlockedSites = nil
        }
        self.allowedSites = try c.decodeIfPresent([String].self, forKey: .allowedSites) ?? []
        self.blockedKeywords = try c.decodeIfPresent([String].self, forKey: .blockedKeywords) ?? []
        self.ignoredKeywords = try c.decodeIfPresent([String].self, forKey: .ignoredKeywords) ?? []
        self.allowlistExemptsKeywords = try c.decodeIfPresent(Bool.self, forKey: .allowlistExemptsKeywords) ?? true
        self.contextBrainEnabled = try c.decodeIfPresent(Bool.self, forKey: .contextBrainEnabled)
        self.brainStrictTopics = try c.decodeIfPresent([String].self, forKey: .brainStrictTopics)
        self.brainAllowedContextNotes = try c.decodeIfPresent([String].self, forKey: .brainAllowedContextNotes)
        self.safeSearch = try c.decodeIfPresent(Bool.self, forKey: .safeSearch) ?? false
        self.youtubeMode = try c.decodeIfPresent(String.self, forKey: .youtubeMode) ?? "unrestricted"
        self.dnsPreset = try c.decodeIfPresent(String.self, forKey: .dnsPreset) ?? "none"
        self.customDohUrl = try c.decodeIfPresent(String.self, forKey: .customDohUrl)
        self.categoryPacks = try c.decodeIfPresent(PortableWebRulesCategoryPacks.self, forKey: .categoryPacks) ?? .init()
    }

    public static func isPortableWebRulesJSON(_ data: Data) -> Bool {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let fmt = obj["format"] as? String
        else {
            return false
        }
        return fmt == Self.formatIdentifier
    }

    public static func decode(_ data: Data) throws -> PortableWebRulesPayload {
        let payload = try JSONDecoder().decode(PortableWebRulesPayload.self, from: data)
        guard payload.format == Self.formatIdentifier else {
            throw PortableWebRulesError.invalidFormat(payload.format)
        }
        guard payload.schemaVersion == Self.currentSchemaVersion else {
            throw PortableWebRulesError.unsupportedSchemaVersion(payload.schemaVersion)
        }
        if payload.dnsPreset.lowercased() == "custom_doh" {
            let raw = payload.customDohUrl?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard let url = URL(string: raw),
                  url.scheme?.lowercased() == "https",
                  let host = url.host,
                  !host.isEmpty
            else {
                throw PortableWebRulesError.invalidCustomDoHURL(raw)
            }
        }
        return payload
    }

    public func encodedPrettyData() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }

    public static func export(from config: PolicyConfiguration, at now: Date = Date()) -> PortableWebRulesPayload {
        let (dnsPreset, customDohUrl): (String, String?) = {
            guard config.dns.enforcementEnabled else {
                return ("none", nil)
            }
            switch config.dns.provider {
            case .cleanBrowsingFamily:
                return ("cleanbrowsing_family", nil)
            case .cleanBrowsingAdult:
                return ("cleanbrowsing_adult", nil)
            case .cloudflareFamily:
                return ("cloudflare_family", nil)
            case .adGuardFamily:
                return ("adguard_family", nil)
            case .controlDFamily:
                return ("controld_family", nil)
            case .quad9:
                return ("quad9", nil)
            case let .customDoH(_, serverURL, _):
                return ("custom_doh", serverURL)
            }
        }()

        let ytMode: String = {
            switch config.browserHardening.youtubeMode {
            case .unrestricted: return "unrestricted"
            case .moderate: return "moderate"
            case .strict: return "strict"
            }
        }()

        let packs = config.webFilter.enabledCategoryPacks
        let remote = config.remoteLists
        let formatter = ISO8601DateFormatter()

        let cascade = Self.canonicalCascadeList(config.webFilter.cascadeBlockedSites)
        let unionBlocked = Self.canonicalList(config.webFilter.blockedDomains.union(cascade))

        return PortableWebRulesPayload(
            format: Self.formatIdentifier,
            schemaVersion: Self.currentSchemaVersion,
            exportedAt: formatter.string(from: now),
            sourcePlatform: "macos",
            blockedSites: unionBlocked,
            cascadeBlockedSites: cascade,
            allowedSites: Self.canonicalList(config.webFilter.allowedWebPatterns),
            blockedKeywords: Self.canonicalList(config.webFilter.blockedKeywords),
            ignoredKeywords: Self.canonicalList(config.webFilter.ignoredKeywords),
            allowlistExemptsKeywords: config.webFilter.allowlistExemptsKeywords,
            contextBrainEnabled: config.webFilter.contextBrainEnabled,
            brainStrictTopics: Self.canonicalList(config.webFilter.brainStrictTopics),
            brainAllowedContextNotes: Self.canonicalList(config.webFilter.brainAllowedContextNotes),
            safeSearch: config.webFilter.safeSearchEnforced,
            youtubeMode: ytMode,
            dnsPreset: dnsPreset,
            customDohUrl: customDohUrl,
            categoryPacks: PortableWebRulesCategoryPacks(
                adult: remote.enabled ? remote.syncAdultFeeds : packs.contains(.adultAndMixed),
                proxies: remote.enabled ? remote.syncProxyFeeds : packs.contains(.vpnAndProxies),
                aiNsfw: remote.enabled ? remote.syncAINSFWFeeds : packs.contains(.unmoderatedAITools),
                anonViewers: remote.enabled ? remote.syncAnonViewerFeeds : false,
                socialMedia: packs.contains(.socialMedia),
                videoStreaming: packs.contains(.videoStreaming),
                gamingAndChat: packs.contains(.gamingAndChat)
            )
        )
    }

    /// Overlays only universal web/DNS/category-pack settings onto `current`,
    /// preserving all macOS-specific app locks, shields, MDM, and accountability settings.
    public func applying(onto current: PolicyConfiguration) -> PolicyConfiguration {
        var next = current

        let canonicalBlocked = Set(Self.canonicalList(blockedSites))
        if let importedCascade = cascadeBlockedSites {
            let cleanCascade = Set(Self.canonicalCascadeList(importedCascade))
            next.webFilter.cascadeBlockedSites = cleanCascade
            next.webFilter.blockedDomains = canonicalBlocked.union(cleanCascade)
        } else {
            // Legacy v1 file with no cascade key: preserve existing local cascade sites untouched.
            next.webFilter.blockedDomains = canonicalBlocked
        }
        next.webFilter.allowedWebPatterns = Set(Self.canonicalList(allowedSites))
        next.webFilter.blockedKeywords = Set(Self.canonicalList(blockedKeywords))
        next.webFilter.ignoredKeywords = Set(Self.canonicalList(ignoredKeywords))
        next.webFilter.allowlistExemptsKeywords = allowlistExemptsKeywords
        if let brainEnabled = contextBrainEnabled {
            next.webFilter.contextBrainEnabled = brainEnabled
        }
        if let topics = brainStrictTopics {
            next.webFilter.brainStrictTopics = Set(Self.canonicalList(topics))
        }
        if let notes = brainAllowedContextNotes {
            next.webFilter.brainAllowedContextNotes = Set(Self.canonicalList(notes))
        }
        next.webFilter.safeSearchEnforced = safeSearch

        var nextPacks = Set<BlocklistCategoryPack>()
        if categoryPacks.adult { nextPacks.insert(.adultAndMixed) }
        if categoryPacks.proxies { nextPacks.insert(.vpnAndProxies) }
        if categoryPacks.aiNsfw { nextPacks.insert(.unmoderatedAITools) }
        if categoryPacks.socialMedia { nextPacks.insert(.socialMedia) }
        if categoryPacks.videoStreaming { nextPacks.insert(.videoStreaming) }
        if categoryPacks.gamingAndChat { nextPacks.insert(.gamingAndChat) }
        next.webFilter.enabledCategoryPacks = nextPacks

        next.remoteLists.syncAdultFeeds = categoryPacks.adult
        next.remoteLists.syncProxyFeeds = categoryPacks.proxies
        next.remoteLists.syncAINSFWFeeds = categoryPacks.aiNsfw
        next.remoteLists.syncAnonViewerFeeds = categoryPacks.anonViewers
        if categoryPacks.adult || categoryPacks.proxies || categoryPacks.aiNsfw || categoryPacks.anonViewers {
            next.remoteLists.enabled = true
        }

        switch youtubeMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "strict":
            next.browserHardening.youtubeMode = .strict
            next.browserHardening.strictYouTubeRestrict = true
        case "moderate":
            next.browserHardening.youtubeMode = .moderate
            next.browserHardening.strictYouTubeRestrict = false
        default:
            next.browserHardening.youtubeMode = .unrestricted
            next.browserHardening.strictYouTubeRestrict = false
        }

        switch dnsPreset.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "cleanbrowsing_family":
            next.dns.enforcementEnabled = true
            next.dns.provider = .cleanBrowsingFamily
        case "cleanbrowsing_adult":
            next.dns.enforcementEnabled = true
            next.dns.provider = .cleanBrowsingAdult
        case "cloudflare_family":
            next.dns.enforcementEnabled = true
            next.dns.provider = .cloudflareFamily
        case "adguard_family":
            next.dns.enforcementEnabled = true
            next.dns.provider = .adGuardFamily
        case "controld_family":
            next.dns.enforcementEnabled = true
            next.dns.provider = .controlDFamily
        case "quad9":
            next.dns.enforcementEnabled = true
            next.dns.provider = .quad9
        case "custom_doh":
            if let raw = customDohUrl?.trimmingCharacters(in: .whitespacesAndNewlines),
               let parsed = URL(string: raw),
               parsed.scheme?.lowercased() == "https",
               let host = parsed.host,
               !host.isEmpty
            {
                next.dns.enforcementEnabled = true
                next.dns.provider = .customDoH(displayName: host, serverURL: raw, serverAddresses: [])
            }
        case "none":
            next.dns.enforcementEnabled = false
        default:
            break
        }

        return next
    }

    private static func canonicalCascadeList(_ items: some Sequence<String>) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for raw in items {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !trimmed.isEmpty, trimmed != "*", !trimmed.contains(where: \.isWhitespace) else { continue }
            if seen.insert(trimmed).inserted {
                result.append(trimmed)
            }
        }
        return result.sorted()
    }

    private static func canonicalList(_ items: some Sequence<String>) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for raw in items {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let key = trimmed.lowercased()
            if seen.insert(key).inserted {
                result.append(trimmed)
            }
        }
        return result.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }
}

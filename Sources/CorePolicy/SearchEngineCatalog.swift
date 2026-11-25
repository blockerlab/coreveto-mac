import Foundation

/// Enforcement levels for search engines across browsers and host filtering.
public enum SearchEngineEnforcementMode: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case unrestricted
    case blockAlternativeEngines
    case strictAllowlist

    public var displayName: String {
        switch self {
        case .unrestricted:
            return "Unrestricted"
        case .blockAlternativeEngines:
            return "Block Alternative Engines"
        case .strictAllowlist:
            return "Only Checked Engines"
        }
    }

    public var summary: String {
        switch self {
        case .unrestricted:
            return "All search engines allowed (SafeSearch still enforced on major engines if enabled)."
        case .blockAlternativeEngines:
            return "Allows all major search engines while blocking 30+ lesser-known, unfiltered, and proxy search engines."
        case .strictAllowlist:
            return "Blocks every search engine—including unchecked major ones—except the specific engines you check below."
        }
    }

    public var strictnessRank: Int {
        switch self {
        case .unrestricted: return 0
        case .blockAlternativeEngines: return 1
        case .strictAllowlist: return 2
        }
    }
}

public struct ApprovedSearchEngine: Identifiable, Equatable, Hashable, Sendable {
    public let id: String
    public let displayName: String
    public let summary: String
    public let domains: [String]
    public let supportsSafeSearch: Bool
}

/// Curated catalog of major SafeSearch-capable engines, alternative/unfiltered engines,
/// and SafeSearch bypass URL patterns.
public enum SearchEngineCatalog {
    public static let defaultApprovedEngineIDs: Set<String> = [
        "google",
        "duckduckgo",
        "bing",
        "brave",
    ]

    public static let majorEngines: [ApprovedSearchEngine] = [
        ApprovedSearchEngine(
            id: "google",
            displayName: "Google Search",
            summary: "Enforced via ForceGoogleSafeSearch + safe=active",
            domains: [
                "google.com", "google.co.uk", "google.ca", "google.de", "google.fr",
                "google.it", "google.es", "google.nl", "google.com.au", "google.co.in",
                "google.co.jp", "google.com.br", "google.com.mx", "google.pl", "cse.google.com",
            ],
            supportsSafeSearch: true
        ),
        ApprovedSearchEngine(
            id: "duckduckgo",
            displayName: "DuckDuckGo",
            summary: "Strict SafeSearch locks kp=-1 / kp=-2 disable parameters",
            domains: [
                "duckduckgo.com", "duck.com", "start.duckduckgo.com",
                "html.duckduckgo.com", "lite.duckduckgo.com", "safe.duckduckgo.com",
            ],
            supportsSafeSearch: true
        ),
        ApprovedSearchEngine(
            id: "bing",
            displayName: "Microsoft Bing",
            summary: "Strict SafeSearch locks adlt=off / moderate overrides",
            domains: ["bing.com", "www.bing.com", "cn.bing.com"],
            supportsSafeSearch: true
        ),
        ApprovedSearchEngine(
            id: "brave",
            displayName: "Brave Search",
            summary: "Privacy-first index with safesearch enforcement",
            domains: ["search.brave.com"],
            supportsSafeSearch: true
        ),
        ApprovedSearchEngine(
            id: "ecosia",
            displayName: "Ecosia",
            summary: "Tree-planting search engine",
            domains: ["ecosia.org"],
            supportsSafeSearch: true
        ),
        ApprovedSearchEngine(
            id: "qwant",
            displayName: "Qwant",
            summary: "European search engine",
            domains: ["qwant.com", "lite.qwant.com"],
            supportsSafeSearch: true
        ),
        ApprovedSearchEngine(
            id: "yahoo",
            displayName: "Yahoo Search",
            summary: "Yahoo web search",
            domains: ["search.yahoo.com"],
            supportsSafeSearch: true
        ),
    ]

    /// Known alternative, unfiltered, or meta-search domains blocked outside Unrestricted mode.
    public static let alternativeSearchDomains: Set<String> = [
        "yandex.com", "yandex.ru", "ya.ru",
        "startpage.com", "eu.startpage.com", "us.startpage.com",
        "searx.org", "searx.be", "searx.space", "searxng.org",
        "metager.org", "mojeek.com", "swisscows.com",
        "gibiru.com", "presearch.com", "presearch.io",
        "ask.com", "search.aol.com", "dogpile.com",
        "webcrawler.com", "yippy.com", "peekier.com",
        "lukol.com", "petalsearch.com", "you.com",
        "phind.com", "perplexity.ai", "kagi.com",
        "baidu.com", "sogou.com", "so.com",
        "rambler.ru", "mail.ru",
    ]

    /// Apple's official iCloud Private Relay canary hostnames; blocking them instructs macOS/Safari
    /// to disable Private Relay tunneling gracefully while leaving all other iCloud services intact.
    public static let iCloudPrivateRelayCanaryDomains: [String] = [
        "mask.icloud.com",
        "mask-h2.icloud.com",
    ]

    private struct SafeSearchBypassSpec: Sendable {
        let pattern: String
        let matchesHost: @Sendable (String) -> Bool
        let paramName: String
        let paramValue: String
    }

    private static let safeSearchBypassSpecs: [SafeSearchBypassSpec] = [
        SafeSearchBypassSpec(
            pattern: "*://*.google.*/*safe=off*",
            matchesHost: { $0.hasPrefix("google.") || $0.contains(".google.") },
            paramName: "safe",
            paramValue: "off"
        ),
        SafeSearchBypassSpec(
            pattern: "*://*.google.*/*safe=images*",
            matchesHost: { $0.hasPrefix("google.") || $0.contains(".google.") },
            paramName: "safe",
            paramValue: "images"
        ),
        SafeSearchBypassSpec(
            pattern: "*://*.bing.com/*adlt=off*",
            matchesHost: { $0 == "bing.com" || $0.hasSuffix(".bing.com") },
            paramName: "adlt",
            paramValue: "off"
        ),
        SafeSearchBypassSpec(
            pattern: "*://*.bing.com/*adlt=demote*",
            matchesHost: { $0 == "bing.com" || $0.hasSuffix(".bing.com") },
            paramName: "adlt",
            paramValue: "demote"
        ),
        SafeSearchBypassSpec(
            pattern: "*://duckduckgo.com/*kp=-1*",
            matchesHost: { $0 == "duckduckgo.com" || $0.hasSuffix(".duckduckgo.com") },
            paramName: "kp",
            paramValue: "-1"
        ),
        SafeSearchBypassSpec(
            pattern: "*://duckduckgo.com/*kp=-2*",
            matchesHost: { $0 == "duckduckgo.com" || $0.hasSuffix(".duckduckgo.com") },
            paramName: "kp",
            paramValue: "-2"
        ),
        SafeSearchBypassSpec(
            pattern: "*://search.brave.com/*safesearch=off*",
            matchesHost: { $0 == "search.brave.com" },
            paramName: "safesearch",
            paramValue: "off"
        ),
        SafeSearchBypassSpec(
            pattern: "*://search.brave.com/*safesearch=moderate*",
            matchesHost: { $0 == "search.brave.com" },
            paramName: "safesearch",
            paramValue: "moderate"
        ),
        SafeSearchBypassSpec(
            pattern: "*://*.ecosia.org/*safesearch=0*",
            matchesHost: { $0 == "ecosia.org" || $0.hasSuffix(".ecosia.org") },
            paramName: "safesearch",
            paramValue: "0"
        ),
        SafeSearchBypassSpec(
            pattern: "*://*.qwant.com/*s=0*",
            matchesHost: { $0 == "qwant.com" || $0.hasSuffix(".qwant.com") },
            paramName: "s",
            paramValue: "0"
        ),
    ]

    /// URL blocklist patterns preventing SafeSearch opt-out parameters across major engines.
    public static var safeSearchBypassURLPatterns: [String] {
        safeSearchBypassSpecs.map(\.pattern)
    }

    /// Returns the matching SafeSearch opt-out pattern when `rawURL` disables SafeSearch on a supported engine.
    public static func matchedSafeSearchBypassPattern(for rawURL: String) -> String? {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let normalized = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let components = URLComponents(string: normalized),
              let host = components.host?.lowercased(),
              !host.isEmpty
        else {
            return nil
        }

        let queryItems = components.queryItems ?? []
        let fragmentLower = components.fragment?.lowercased() ?? ""
        for spec in safeSearchBypassSpecs where spec.matchesHost(host) {
            let matchesQuery = queryItems.contains { item in
                item.name.lowercased() == spec.paramName
                    && (item.value?.lowercased() ?? "") == spec.paramValue
            }
            let token = "\(spec.paramName)=\(spec.paramValue)"
            if matchesQuery || fragmentLower.contains(token) {
                return spec.pattern
            }
        }
        return nil
    }

    public static func blockedSearchDomains(
        mode: SearchEngineEnforcementMode,
        approvedIDs: Set<String>
    ) -> Set<String> {
        switch mode {
        case .unrestricted:
            return []
        case .blockAlternativeEngines:
            return alternativeSearchDomains
        case .strictAllowlist:
            var blocked = alternativeSearchDomains
            for engine in majorEngines where !approvedIDs.contains(engine.id) {
                blocked.formUnion(engine.domains)
            }
            return blocked
        }
    }
}

import Foundation

/// A validated rule or cooldown-gated exception request sent from the CoreVeto browser extension via `coreveto://`.
public enum ExtensionDeepLinkRequest: Equatable, Hashable, Sendable {
    case cosmeticRule(host: String, selector: String)
    case mediaRule(host: String, action: BrowserMediaAction)
    case blockSite(host: String)
    case cascadeBlockSite(host: String)
    case requestAllowSite(host: String)
    case requestAllowMedia(host: String)
    case blockSubpath(pattern: String)
    case blockKeyword(keyword: String)
    case requestAllowSubpath(pattern: String)
    case requestAllowKeyword(keyword: String)

    public var isLooseningRequest: Bool {
        switch self {
        case .requestAllowSite, .requestAllowMedia, .requestAllowSubpath, .requestAllowKeyword:
            return true
        case .cosmeticRule, .mediaRule, .blockSite, .cascadeBlockSite, .blockSubpath, .blockKeyword:
            return false
        }
    }

    /// Masks an explicit keyword for on-screen display (keeps first/last character only).
    public static func maskedKeyword(_ keyword: String) -> String {
        let chars = Array(keyword)
        guard chars.count > 2 else { return String(repeating: "•", count: chars.count) }
        return String(chars.first!) + String(repeating: "•", count: chars.count - 2) + String(chars.last!)
    }

    public var title: String {
        switch self {
        case .cosmeticRule:
            return "Lock Hidden Element Rule?"
        case .mediaRule:
            return "Lock Media Blocking Rule?"
        case .blockSite:
            return "Lock Website Block?"
        case .cascadeBlockSite:
            return "Lock Cascade Block?"
        case .requestAllowSite:
            return "Request Website Exception?"
        case .requestAllowMedia:
            return "Request Media Exception?"
        case .blockSubpath:
            return "Lock Section Block?"
        case .blockKeyword:
            return "Lock Blocked Keyword?"
        case .requestAllowSubpath:
            return "Request Section Exception?"
        case .requestAllowKeyword:
            return "Request Keyword Exception?"
        }
    }

    public var detailSummary: String {
        switch self {
        case let .cosmeticRule(host, selector):
            return "Hide CSS element '\(selector)' on \(host)."
        case let .mediaRule(host, action):
            return "\(action.displayName) on \(host)."
        case let .blockSite(host):
            return "Block \(host) system-wide and in managed browsers."
        case let .cascadeBlockSite(host):
            return "Block \(host) and any website that embeds, loads, or links to it."
        case let .requestAllowSite(host):
            return "Add \(host) to Allowed Websites & Subpages."
        case let .requestAllowMedia(host):
            return "Allow images, video, and audio on \(host)."
        case let .blockSubpath(pattern):
            return "Block the section \(pattern) system-wide and in managed browsers."
        case let .blockKeyword(keyword):
            return "Block the keyword \(Self.maskedKeyword(keyword)) everywhere CoreVeto scans."
        case let .requestAllowSubpath(pattern):
            return "Add \(pattern) to Allowed Websites & Subpages."
        case let .requestAllowKeyword(keyword):
            return "Ignore the keyword \(Self.maskedKeyword(keyword)) (stop it from blocking pages)."
        }
    }

    public var rawRulePreview: String {
        switch self {
        case let .cosmeticRule(host, selector):
            return "\(host)##\(selector)"
        case let .mediaRule(host, action):
            return "\(host) [\(action.rawValue)]"
        case let .blockSite(host):
            return host
        case let .cascadeBlockSite(host):
            return "cascade: \(host)"
        case let .requestAllowSite(host):
            return "allow: \(host)"
        case let .requestAllowMedia(host):
            return "allowMedia: \(host)"
        case let .blockSubpath(pattern):
            return pattern
        case let .blockKeyword(keyword):
            return "keyword: \(Self.maskedKeyword(keyword))"
        case let .requestAllowSubpath(pattern):
            return "allow: \(pattern)"
        case let .requestAllowKeyword(keyword):
            return "ignore keyword: \(Self.maskedKeyword(keyword))"
        }
    }
}

/// Strictly validates incoming `coreveto://add-rule` and `coreveto://request-allow` URLs from the companion extension.
/// `add-rule` accepts strictly tightening (blocking/hiding) rules; `request-allow` routes strictly through Cooldown Delay.
public enum ExtensionDeepLinkParser {
    public static let urlScheme = "coreveto"
    public static let addRuleHost = "add-rule"
    public static let requestAllowHost = "request-allow"

    private static let maxSelectorLength = 500
    private static let forbiddenSelectors: Set<String> = [
        "*", "html", "body", "head", ":root",
    ]

    public static func parse(_ url: URL) -> ExtensionDeepLinkRequest? {
        guard url.scheme?.lowercased() == urlScheme,
              let route = url.host?.lowercased(),
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        else {
            return nil
        }

        let items = Dictionary(
            (components.queryItems ?? []).compactMap { item -> (String, String)? in
                guard let value = item.value else { return nil }
                return (item.name.lowercased(), value)
            },
            uniquingKeysWith: { first, _ in first }
        )

        guard let kind = items["kind"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return nil
        }

        // Keyword / sub-path kinds carry their own payload parameter instead of `host`.
        if kind == "keyword" {
            guard let keyword = validateKeyword(items["keyword"]) else { return nil }
            if route == requestAllowHost { return .requestAllowKeyword(keyword: keyword) }
            if route == addRuleHost { return .blockKeyword(keyword: keyword) }
            return nil
        }
        if kind == "subpath" {
            guard let pattern = validateSubpath(items["pattern"]) else { return nil }
            if route == requestAllowHost { return .requestAllowSubpath(pattern: pattern) }
            if route == addRuleHost { return .blockSubpath(pattern: pattern) }
            return nil
        }

        guard let rawHost = items["host"],
              let host = normalizeConcreteHost(rawHost)
        else {
            return nil
        }

        if route == requestAllowHost {
            switch kind {
            case "site":
                return .requestAllowSite(host: host)
            case "media":
                return .requestAllowMedia(host: host)
            default:
                return nil
            }
        }

        guard route == addRuleHost else {
            return nil
        }

        switch kind {
        case "cosmetic":
            guard let rawSelector = items["selector"],
                  let selector = validateSelector(rawSelector)
            else {
                return nil
            }
            return .cosmeticRule(host: host, selector: selector)

        case "media":
            guard let rawAction = items["action"]?.trimmingCharacters(in: .whitespacesAndNewlines) else {
                return nil
            }
            let action: BrowserMediaAction
            switch rawAction {
            case BrowserMediaAction.blockMedia.rawValue:
                action = .blockMedia
            case BrowserMediaAction.blockImagesOnly.rawValue:
                action = .blockImagesOnly
            case BrowserMediaAction.blockVideoAndAudio.rawValue:
                action = .blockVideoAndAudio
            default:
                // Never accept allowMedia or arbitrary actions via add-rule.
                return nil
            }
            return .mediaRule(host: host, action: action)

        case "block-site":
            let cascadeRaw = items["cascade"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if cascadeRaw == "1" || cascadeRaw == "true" {
                return .cascadeBlockSite(host: host)
            }
            return .blockSite(host: host)

        default:
            return nil
        }
    }

    /// Appends `selector` to an existing enabled permanent `.blotSelectors` rule for `host`,
    /// or creates a new normalized rule when none exists.
    public static func mergedCosmeticRule(
        host: String,
        selector: String,
        existingRules: [BrowserMediaRule]
    ) -> BrowserMediaRule {
        let normHost = normalizeConcreteHost(host) ?? host.lowercased()
        let cleanedSelector = selector.trimmingCharacters(in: .whitespacesAndNewlines)
        if let existing = existingRules.first(where: { rule in
            rule.enabled
                && rule.expiresAt == nil
                && rule.action == .blotSelectors
                && rule.normalized().hostPattern == normHost
        }) {
            var selectors = existing.cssSelectors
            if !selectors.contains(cleanedSelector) {
                selectors.append(cleanedSelector)
            }
            return BrowserMediaRule(
                id: existing.id,
                hostPattern: normHost,
                action: .blotSelectors,
                cssSelectors: selectors,
                expiresAt: nil,
                enabled: true
            ).normalized()
        }
        return BrowserMediaRule(
            hostPattern: normHost,
            action: .blotSelectors,
            cssSelectors: [cleanedSelector],
            expiresAt: nil,
            enabled: true
        ).normalized()
    }

    private static func validateKeyword(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard trimmed.count >= 2, trimmed.count <= 120,
              trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
        else {
            return nil
        }
        return trimmed
    }

    /// Validates `host/path` (optionally prefixed with a scheme and/or suffixed with `/*`) and returns `host/path`.
    private static func validateSubpath(_ raw: String?) -> String? {
        guard var s = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !s.isEmpty, s.count <= 500,
              !s.contains(where: \.isWhitespace)
        else {
            return nil
        }
        for prefix in ["https://", "http://"] where s.hasPrefix(prefix) { s.removeFirst(prefix.count) }
        if let q = s.firstIndex(where: { $0 == "?" || $0 == "#" }) { s = String(s[s.startIndex..<q]) }
        while s.hasSuffix("*") || s.hasSuffix("/") { s.removeLast() }
        guard let slash = s.firstIndex(of: "/"),
              let host = normalizeConcreteHost(String(s[s.startIndex..<slash]))
        else {
            return nil
        }
        let path = String(s[slash...])
        guard path.count > 1, !path.contains("*"),
              !path.contains("{"), !path.contains("}"), !path.contains(";"), !path.contains("<"), !path.contains(">")
        else {
            return nil
        }
        return host + path
    }

    private static func normalizeConcreteHost(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty,
              trimmed != "*",
              !trimmed.contains("*"),
              !trimmed.contains(where: \.isWhitespace)
        else {
            return nil
        }
        let extracted = WebFilterPolicy.extractHost(from: trimmed) ?? trimmed
        var norm = DNSFilterEngine.normalizeHost(extracted)
        if norm.hasPrefix("www."), norm.dropFirst(4).contains(".") {
            norm = String(norm.dropFirst(4))
        }
        guard !norm.isEmpty,
              norm.count <= 253,
              norm.contains("."),
              !norm.contains("/"),
              !norm.contains("?"),
              !norm.contains("#"),
              !norm.contains(" ")
        else {
            return nil
        }
        return norm
    }

    private static func validateSelector(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= maxSelectorLength else {
            return nil
        }
        guard !trimmed.contains("{"),
              !trimmed.contains("}"),
              !trimmed.contains(";"),
              trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
        else {
            return nil
        }
        if forbiddenSelectors.contains(trimmed.lowercased()) {
            return nil
        }
        return trimmed
    }
}

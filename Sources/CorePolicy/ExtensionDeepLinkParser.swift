import Foundation

/// A validated rule or cooldown-gated exception request sent from the CoreVeto browser extension via `coreveto://`.
public enum ExtensionDeepLinkRequest: Equatable, Hashable, Sendable {
    case cosmeticRule(host: String, selector: String)
    case mediaRule(host: String, action: BrowserMediaAction)
    case blockSite(host: String)
    case requestAllowSite(host: String)
    case requestAllowMedia(host: String)

    public var isLooseningRequest: Bool {
        switch self {
        case .requestAllowSite, .requestAllowMedia:
            return true
        case .cosmeticRule, .mediaRule, .blockSite:
            return false
        }
    }

    public var title: String {
        switch self {
        case .cosmeticRule:
            return "Lock Hidden Element Rule?"
        case .mediaRule:
            return "Lock Media Blocking Rule?"
        case .blockSite:
            return "Lock Website Block?"
        case .requestAllowSite:
            return "Request Website Exception?"
        case .requestAllowMedia:
            return "Request Media Exception?"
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
        case let .requestAllowSite(host):
            return "Add \(host) to Allowed Websites & Subpages."
        case let .requestAllowMedia(host):
            return "Allow images, video, and audio on \(host)."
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
        case let .requestAllowSite(host):
            return "allow: \(host)"
        case let .requestAllowMedia(host):
            return "allowMedia: \(host)"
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

        guard let kind = items["kind"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              let rawHost = items["host"],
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

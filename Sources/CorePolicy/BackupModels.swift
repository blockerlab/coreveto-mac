import Foundation

/// Daily usage allowance configuration for explicitly budgeted apps or domains.
public struct DailyAllowanceConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var dailyBudgetMinutes: Int
    public var eligibleAppIdentifiers: Set<String>

    public init(
        enabled: Bool = false,
        dailyBudgetMinutes: Int = 15,
        eligibleAppIdentifiers: Set<String> = []
    ) {
        self.enabled = enabled
        self.dailyBudgetMinutes = max(0, min(240, dailyBudgetMinutes))
        self.eligibleAppIdentifiers = eligibleAppIdentifiers
    }
}

/// Active temporary allowance session and accumulated daily usage counter.
public struct TemporaryAllowanceLease: Codable, Equatable, Sendable {
    public var dayKey: String
    public var secondsUsedToday: Int
    public var activeUntil: Date?

    public init(dayKey: String = "", secondsUsedToday: Int = 0, activeUntil: Date? = nil) {
        self.dayKey = dayKey
        self.secondsUsedToday = max(0, secondsUsedToday)
        self.activeUntil = activeUntil
    }

    public func isActive(at now: Date) -> Bool {
        guard let activeUntil else { return false }
        return now < activeUntil
    }

    public static func dayKey(for date: Date, calendar: Calendar = .current) -> String {
        let comps = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", comps.year ?? 2026, comps.month ?? 1, comps.day ?? 1)
    }
}

/// Individual runtime block verdict recorded for the Blocked Events inspector and 1-click exemption.
public struct BlockedEventRecord: Codable, Equatable, Identifiable, Sendable {
    public enum Kind: String, Codable, Equatable, Sendable {
        case processTerminated
        case keywordMatch
        case tamperAttempt
    }

    public let id: UUID
    public let timestamp: Date
    public let kind: Kind
    public let target: String
    public let reason: String
    public let bundleIdentifier: String?
    public let displayName: String?
    public let executablePath: String?
    public let isBrowserOrWebEngine: Bool?
    public let canApproveFromQuarantine: Bool?
    public let ancestryChain: String?
    /// Canonical blocker layer identifier (e.g. `"keyword_hard"`, `"smart_shield_cvml"`, `"visual_blur"`).
    public let blockerLayer: String?
    /// Optional Context Brain / CVML probability score (0.0...1.0) when applicable.
    public let mlProbability: Double?

    public init(
        id: UUID = UUID(),
        timestamp: Date,
        kind: Kind,
        target: String,
        reason: String,
        bundleIdentifier: String? = nil,
        displayName: String? = nil,
        executablePath: String? = nil,
        isBrowserOrWebEngine: Bool? = nil,
        canApproveFromQuarantine: Bool? = nil,
        ancestryChain: String? = nil,
        blockerLayer: String? = nil,
        mlProbability: Double? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.kind = kind
        self.target = target
        self.reason = reason
        self.bundleIdentifier = bundleIdentifier
        self.displayName = displayName
        self.executablePath = executablePath
        self.isBrowserOrWebEngine = isBrowserOrWebEngine
        self.canApproveFromQuarantine = canApproveFromQuarantine
        self.ancestryChain = ancestryChain
        let cleanLayer = blockerLayer?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.blockerLayer = (cleanLayer?.isEmpty == false) ? cleanLayer : nil
        self.mlProbability = mlProbability
    }

    public static func humanizeBlockerLayer(_ raw: String) -> String {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "keyword_hard": return "Hard Keyword"
        case "keyword_soft": return "Soft Keyword"
        case "context_brain", "smart_shield_context": return "Smart Shield (Context)"
        case "smart_shield_cvml", "smart_shield_proactive", "smart_shield": return "Smart Shield (Context)"
        case "visual_blur": return "Visual Blur"
        case "visual_block": return "Visual Block"
        case "outbound_funnel", "adult_media_cdn", "adult_feed_embed": return "Cascade / Media Shield"
        case "safari_url_guard", "domain_block", "url_block": return "Site / URL Filter"
        case "process_keyword": return "App Keyword Filter"
        case "app_block": return "App Blocker"
        case "focus_block": return "Focus Block"
        case "new_app_guard": return "New-App Guard"
        case "browser_hardening": return "Browser Hardening"
        case "settings_lock": return "Settings Lock"
        case "tamper_defense": return "Tamper Defense"
        default:
            return raw.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }

    /// Crisp human-readable badge identifying exactly which CoreVeto blocker caused this event.
    public var blockerSourceLabel: String {
        if let blockerLayer, !blockerLayer.isEmpty {
            return Self.humanizeBlockerLayer(blockerLayer)
        }
        let lowerTarget = target.lowercased()
        let lowerReason = reason.lowercased()
        if lowerReason.contains("visual-blur") || lowerReason.contains("visual blur") || lowerReason.contains("visual-blurred") {
            return "Visual Blur"
        }
        if lowerReason.contains("visual-block") || lowerReason.contains("visual block") || lowerReason.contains("visual-blocked") {
            return "Visual Block"
        }
        if lowerTarget.hasPrefix("smart shield") || lowerReason.contains("smart_shield") || lowerReason.contains("smart shield") {
            return "Smart Shield (Context)"
        }
        if lowerReason.contains("context_brain") || lowerReason.contains("context brain") || lowerReason.contains("borderline-pause") {
            return "Smart Shield (Context)"
        }
        if lowerReason.contains("outbound_funnel") || lowerReason.contains("adult_media_cdn") || lowerReason.contains("adult_feed_embed") {
            return "Cascade / Media Shield"
        }
        if lowerReason.contains("keyword_soft") || lowerReason.contains("soft keyword") {
            return "Soft Keyword"
        }
        if lowerReason.contains("keyword_hard") || lowerReason.contains("hard keyword") {
            return "Hard Keyword"
        }
        if lowerReason.contains("safari") && (lowerTarget.hasPrefix("http://") || lowerTarget.hasPrefix("https://")) {
            return "Site / URL Filter"
        }
        if lowerReason.contains("new-app guard") { return "New-App Guard" }
        if lowerReason.contains("focus app block") { return "Focus Block" }
        if lowerReason.contains("24/7 app block") { return "App Blocker" }
        if lowerReason.contains("process keyword filter") { return "App Keyword Filter" }
        if lowerReason.contains("settings extension") || lowerReason.contains("settings pane") { return "Settings Lock" }
        if lowerReason.contains("managed browser") || lowerReason.contains("extension tamper") { return "Browser Hardening" }
        switch kind {
        case .tamperAttempt: return "Tamper Defense"
        case .keywordMatch:
            return (lowerTarget.hasPrefix("http://") || lowerTarget.hasPrefix("https://")) ? "Site / URL Filter" : "Keyword Filter"
        case .processTerminated: return "App Blocker"
        }
    }

    /// True only when `target` is genuinely a matched keyword (not a URL, Smart Shield context rule, or visual event).
    public var isActualKeywordEvent: Bool {
        guard kind == .keywordMatch else { return false }
        let lowerTarget = target.lowercased()
        if lowerTarget.hasPrefix("http://") || lowerTarget.hasPrefix("https://") || lowerTarget.hasPrefix("smart shield") || lowerTarget.hasPrefix("smart-shield:") {
            return false
        }
        if let blockerLayer {
            let l = blockerLayer.lowercased()
            return l == "keyword_hard" || l == "keyword_soft" || l == "process_keyword"
        }
        let label = blockerSourceLabel
        return label == "Hard Keyword" || label == "Soft Keyword" || label == "Keyword Filter" || label == "App Keyword Filter"
    }
}

/// Cumulative runtime enforcement statistics surfaced on the Dashboard.
public struct EnforcementStats: Codable, Equatable, Sendable {
    public var totalProcessBlocks: Int
    public var totalKeywordBlocks: Int
    public var totalTamperBlocks: Int
    public var recentBlockedEvents: [BlockedEventRecord]

    public init(
        totalProcessBlocks: Int = 0,
        totalKeywordBlocks: Int = 0,
        totalTamperBlocks: Int = 0,
        recentBlockedEvents: [BlockedEventRecord] = []
    ) {
        self.totalProcessBlocks = totalProcessBlocks
        self.totalKeywordBlocks = totalKeywordBlocks
        self.totalTamperBlocks = totalTamperBlocks
        self.recentBlockedEvents = recentBlockedEvents
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.totalProcessBlocks = try c.decodeIfPresent(Int.self, forKey: .totalProcessBlocks) ?? 0
        self.totalKeywordBlocks = try c.decodeIfPresent(Int.self, forKey: .totalKeywordBlocks) ?? 0
        self.totalTamperBlocks = try c.decodeIfPresent(Int.self, forKey: .totalTamperBlocks) ?? 0
        self.recentBlockedEvents = try c.decodeIfPresent([BlockedEventRecord].self, forKey: .recentBlockedEvents) ?? []
    }

    public mutating func record(_ event: BlockedEventRecord) {
        switch event.kind {
        case .processTerminated:
            totalProcessBlocks += 1
        case .keywordMatch:
            totalKeywordBlocks += 1
        case .tamperAttempt:
            totalTamperBlocks += 1
        }
        recentBlockedEvents.append(event)
        if recentBlockedEvents.count > 500 {
            recentBlockedEvents.removeFirst(recentBlockedEvents.count - 500)
        }
    }
}

/// Secret-free portable configuration backup JSON schema (omits passcodes and removal passwords).
public struct CoreGuardBackupPayload: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let exportedAt: Date
    public let configuration: PolicyConfiguration
    public let cooldown: CooldownSettings

    public init(
        schemaVersion: Int = 1,
        exportedAt: Date = Date(),
        configuration: PolicyConfiguration,
        cooldown: CooldownSettings
    ) {
        self.schemaVersion = schemaVersion
        self.exportedAt = exportedAt
        self.configuration = configuration
        self.cooldown = cooldown
    }
}

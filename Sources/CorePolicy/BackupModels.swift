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
        ancestryChain: String? = nil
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

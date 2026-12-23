import Foundation

/// Allowance budget mode attached to an `IndependentBlockSet`.
public enum BlockSetBudget: Codable, Equatable, Hashable, Sendable {
    /// Block targets continuously whenever the set is enabled and its schedule is active.
    case alwaysBlock
    /// Allow up to `minutes` per calendar day (`1...240`).
    case daily(minutes: Int)
    /// Rolling allowance: allow up to `allowedMinutes` per every `windowMinutes` (`1 <= allowed < window <= 1440`).
    case rolling(allowedMinutes: Int, windowMinutes: Int)

    public var isRolling: Bool {
        if case .rolling = self { return true }
        return false
    }

    public var budgetSeconds: Int? {
        switch self {
        case .alwaysBlock:
            return nil
        case let .daily(minutes):
            return max(1, min(240, minutes)) * 60
        case let .rolling(allowedMinutes, _):
            return max(1, min(1439, allowedMinutes)) * 60
        }
    }

    public var windowSeconds: Int? {
        switch self {
        case let .rolling(_, windowMinutes):
            return max(2, min(1440, windowMinutes)) * 60
        case .alwaysBlock, .daily:
            return nil
        }
    }

    public var normalized: BlockSetBudget {
        switch self {
        case .alwaysBlock:
            return .alwaysBlock
        case let .daily(minutes):
            return .daily(minutes: max(1, min(240, minutes)))
        case let .rolling(allowedMinutes, windowMinutes):
            let clampedWindow = max(2, min(1440, windowMinutes))
            let clampedAllowed = max(1, min(clampedWindow - 1, allowedMinutes))
            return .rolling(allowedMinutes: clampedAllowed, windowMinutes: clampedWindow)
        }
    }

    public var displaySummary: String {
        switch normalized {
        case .alwaysBlock:
            return "Always block"
        case let .daily(minutes):
            return "\(minutes)m / day"
        case let .rolling(allowed, window):
            if window == 60 {
                return "\(allowed)m / hour"
            }
            if window % 60 == 0 {
                return "\(allowed)m / \(window / 60)h"
            }
            return "\(allowed)m / \(window)m"
        }
    }

    /// Returns `true` if `self` is at least as strict as `other` (never grants more access than `other`).
    public func isStricterOrEqual(than other: BlockSetBudget) -> Bool {
        switch (self.normalized, other.normalized) {
        case (.alwaysBlock, _):
            return true
        case (_, .alwaysBlock):
            return false
        case let (.daily(lhs), .daily(rhs)):
            return lhs <= rhs
        case let (.rolling(la, lw), .rolling(ra, rw)):
            return la <= ra && lw >= rw
        default:
            // Switching between daily and rolling is conservatively treated as loosening so cooldown applies.
            return false
        }
    }
}

/// LeechBlock-style independent block set with its own targets, schedule, budget, and cooldown tier.
public struct IndependentBlockSet: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: UUID
    public var name: String
    public var enabled: Bool
    public var blockedDomains: Set<String>
    public var blockedApps: Set<String>
    public var categoryPacks: Set<BlocklistCategoryPack>
    /// Optional recurring schedule window (`nil` or disabled = active 24/7 whenever `enabled == true`).
    public var schedule: DailyScheduleWindow?
    public var budget: BlockSetBudget
    public var cooldownTier: DelayTier

    public init(
        id: UUID = UUID(),
        name: String,
        enabled: Bool = true,
        blockedDomains: Set<String> = [],
        blockedApps: Set<String> = [],
        categoryPacks: Set<BlocklistCategoryPack> = [],
        schedule: DailyScheduleWindow? = nil,
        budget: BlockSetBudget = .alwaysBlock,
        cooldownTier: DelayTier = .standard
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.blockedDomains = blockedDomains
        self.blockedApps = blockedApps
        self.categoryPacks = categoryPacks
        self.schedule = schedule
        self.budget = budget.normalized
        self.cooldownTier = cooldownTier
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Block Set"
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.blockedDomains = try c.decodeIfPresent(Set<String>.self, forKey: .blockedDomains) ?? []
        self.blockedApps = try c.decodeIfPresent(Set<String>.self, forKey: .blockedApps) ?? []
        self.categoryPacks = try c.decodeIfPresent(Set<BlocklistCategoryPack>.self, forKey: .categoryPacks) ?? []
        self.schedule = try c.decodeIfPresent(DailyScheduleWindow.self, forKey: .schedule)
        self.budget = (try c.decodeIfPresent(BlockSetBudget.self, forKey: .budget) ?? .alwaysBlock).normalized
        self.cooldownTier = try c.decodeIfPresent(DelayTier.self, forKey: .cooldownTier) ?? .standard
    }

    public var effectiveDomains: Set<String> {
        var result = blockedDomains
        for pack in categoryPacks {
            result.formUnion(pack.domains)
        }
        return result
    }

    public var effectiveApps: Set<String> {
        var result = blockedApps
        for pack in categoryPacks {
            result.formUnion(pack.defaultAppNames)
        }
        return result
    }

    public func isScheduleActive(at date: Date, calendar: Calendar = .current) -> Bool {
        guard enabled else { return false }
        guard let schedule, schedule.enabled else { return true }
        return schedule.isActive(at: date, calendar: calendar)
    }

    public func normalized() -> IndependentBlockSet {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let normDomains = Set(blockedDomains.map(DNSFilterEngine.normalizeHost).filter { !$0.isEmpty && $0 != "*" })
        let normApps = Set(blockedApps.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
        return IndependentBlockSet(
            id: id,
            name: trimmedName.isEmpty ? "Block Set" : trimmedName,
            enabled: enabled,
            blockedDomains: normDomains,
            blockedApps: normApps,
            categoryPacks: categoryPacks,
            schedule: schedule,
            budget: budget.normalized,
            cooldownTier: cooldownTier
        )
    }

    public func hasTighterOrEqualRules(than previous: IndependentBlockSet) -> Bool {
        if previous.enabled && !self.enabled { return false }
        if !previous.blockedDomains.isSubset(of: self.blockedDomains) { return false }
        if !previous.blockedApps.isSubset(of: self.blockedApps) { return false }
        if !previous.categoryPacks.isSubset(of: self.categoryPacks) { return false }
        if previous.cooldownTier == .critical && self.cooldownTier == .standard { return false }
        if !self.budget.isStricterOrEqual(than: previous.budget) { return false }

        // Schedule check: removing a schedule (24/7) is strictly tighter; disabling/shrinking weekdays or flags loosens.
        if let prevSched = previous.schedule, prevSched.enabled {
            if let nextSched = self.schedule, nextSched.enabled {
                if !prevSched.activeWeekdays.isSubset(of: nextSched.activeWeekdays) { return false }
                if prevSched.startHour != nextSched.startHour
                    || prevSched.startMinute != nextSched.startMinute
                    || prevSched.endHour != nextSched.endHour
                    || prevSched.endMinute != nextSched.endMinute
                {
                    return false
                }
            }
            // nextSched == nil or !enabled means 24/7 enforcement (tighter).
        }
        return true
    }
}

/// Persisted monotonic usage buckets for rolling and daily Block Set budgets (immune to wall-clock jumps).
public struct BlockSetRollingUsageState: Codable, Equatable, Sendable {
    /// Key = monotonic minute index `Int64(floor(cursorSeconds / 60))`; value = active seconds consumed in that minute.
    public var minuteBuckets: [Int64: Int]
    public var dailyDayKey: String
    public var dailySecondsUsed: Int

    public init(
        minuteBuckets: [Int64: Int] = [:],
        dailyDayKey: String = "",
        dailySecondsUsed: Int = 0
    ) {
        self.minuteBuckets = minuteBuckets
        self.dailyDayKey = dailyDayKey
        self.dailySecondsUsed = dailySecondsUsed
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.minuteBuckets = try c.decodeIfPresent([Int64: Int].self, forKey: .minuteBuckets) ?? [:]
        self.dailyDayKey = try c.decodeIfPresent(String.self, forKey: .dailyDayKey) ?? ""
        self.dailySecondsUsed = try c.decodeIfPresent(Int.self, forKey: .dailySecondsUsed) ?? 0
    }

    public mutating func recordActiveSeconds(
        _ seconds: Int,
        atMonotonicSeconds cursor: TimeInterval,
        dayKey: String,
        maxRetentionMinutes: Int = 1500
    ) {
        guard seconds > 0 else { return }
        let clampedSeconds = min(seconds, 60)
        let bucket = Int64(floor(max(0, cursor) / 60.0))
        minuteBuckets[bucket] = min(60, (minuteBuckets[bucket] ?? 0) + clampedSeconds)

        if dailyDayKey != dayKey {
            dailyDayKey = dayKey
            dailySecondsUsed = 0
        }
        dailySecondsUsed += clampedSeconds

        let minRetained = bucket - Int64(max(60, maxRetentionMinutes))
        if minuteBuckets.count > 64 {
            minuteBuckets = minuteBuckets.filter { $0.key >= minRetained }
        }
    }

    public func rollingUsedSeconds(windowMinutes: Int, atMonotonicSeconds cursor: TimeInterval) -> Int {
        let clampedWindow = max(1, min(1440, windowMinutes))
        let currentBucket = Int64(floor(max(0, cursor) / 60.0))
        let cutoffBucket = currentBucket - Int64(clampedWindow - 1)
        var total = 0
        for (bucket, secs) in minuteBuckets where bucket >= cutoffBucket && bucket <= currentBucket {
            total += secs
        }
        return total
    }

    public func dailyUsedSeconds(forDayKey dayKey: String) -> Int {
        dailyDayKey == dayKey ? dailySecondsUsed : 0
    }

    /// Returns seconds until enough oldest minute-buckets expire out of `windowMinutes` to reopen the budget.
    public func nextAllowanceAvailableInSeconds(
        allowedMinutes: Int,
        windowMinutes: Int,
        atMonotonicSeconds cursor: TimeInterval
    ) -> Int? {
        let allowedSeconds = max(1, allowedMinutes) * 60
        let clampedWindow = max(1, min(1440, windowMinutes))
        let currentBucket = Int64(floor(max(0, cursor) / 60.0))
        let cutoffBucket = currentBucket - Int64(clampedWindow - 1)
        let contributing = minuteBuckets
            .filter { $0.key >= cutoffBucket && $0.key <= currentBucket && $0.value > 0 }
            .sorted { $0.key < $1.key }

        var remaining = contributing.reduce(0) { $0 + $1.value }
        guard remaining >= allowedSeconds else { return 0 }

        for (bucket, secs) in contributing {
            remaining -= secs
            if remaining < allowedSeconds {
                let expiryMonotonicSeconds = Double(bucket + Int64(clampedWindow)) * 60.0
                return max(1, Int(ceil(expiryMonotonicSeconds - max(0, cursor))))
            }
        }
        return 60
    }
}

/// Live computed budget & enforcement status for an `IndependentBlockSet`, exposed on `DaemonSnapshot`.
public struct BlockSetRuntimeStatus: Codable, Equatable, Sendable {
    public let blockSetID: UUID
    public let isScheduleActive: Bool
    public let isCurrentlyEnforcing: Bool
    public let isBudgetExhausted: Bool
    public let usedSecondsInWindow: Int
    public let budgetSeconds: Int?
    public let nextAllowanceAvailableInSeconds: Int?

    public init(
        blockSetID: UUID,
        isScheduleActive: Bool,
        isCurrentlyEnforcing: Bool,
        isBudgetExhausted: Bool,
        usedSecondsInWindow: Int,
        budgetSeconds: Int?,
        nextAllowanceAvailableInSeconds: Int?
    ) {
        self.blockSetID = blockSetID
        self.isScheduleActive = isScheduleActive
        self.isCurrentlyEnforcing = isCurrentlyEnforcing
        self.isBudgetExhausted = isBudgetExhausted
        self.usedSecondsInWindow = usedSecondsInWindow
        self.budgetSeconds = budgetSeconds
        self.nextAllowanceAvailableInSeconds = nextAllowanceAvailableInSeconds
    }
}

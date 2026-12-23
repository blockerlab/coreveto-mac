import Foundation

/// Coalesced enforcement episode (bursts for the same target within 5 minutes collapse into 1 episode).
public struct HabitEpisode: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let kind: BlockedEventRecord.Kind
    public let normalizedTarget: String
    public let displayTarget: String
    public let categoryLabel: String
    public let eventCount: Int
    public let ancestryChain: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date,
        kind: BlockedEventRecord.Kind,
        normalizedTarget: String,
        displayTarget: String,
        categoryLabel: String,
        eventCount: Int,
        ancestryChain: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.kind = kind
        self.normalizedTarget = normalizedTarget
        self.displayTarget = displayTarget
        self.categoryLabel = categoryLabel
        self.eventCount = eventCount
        self.ancestryChain = ancestryChain
    }
}

public struct HabitHeatmapCell: Equatable, Sendable {
    /// Calendar weekday: 1 = Sunday ... 7 = Saturday.
    public let weekday: Int
    /// Hour of day: 0 ... 23.
    public let hour: Int
    public let episodeCount: Int

    public init(weekday: Int, hour: Int, episodeCount: Int) {
        self.weekday = weekday
        self.hour = hour
        self.episodeCount = episodeCount
    }
}

public struct HabitPeakWindow: Equatable, Sendable {
    public let startHour: Int
    public let endHour: Int
    public let episodeCount: Int
    public let shareOfTotal: Double
    public let suggestedLockStartHour: Int
    public let suggestedLockStartMinute: Int
    public let suggestedLockEndHour: Int
    public let suggestedLockEndMinute: Int

    public var formattedWindow: String {
        String(format: "%02d:00–%02d:00", startHour, endHour)
    }

    public var formattedSuggestedLock: String {
        String(
            format: "%02d:%02d–%02d:%02d",
            suggestedLockStartHour,
            suggestedLockStartMinute,
            suggestedLockEndHour,
            suggestedLockEndMinute
        )
    }

    public init(
        startHour: Int,
        endHour: Int,
        episodeCount: Int,
        shareOfTotal: Double,
        suggestedLockStartHour: Int,
        suggestedLockStartMinute: Int,
        suggestedLockEndHour: Int,
        suggestedLockEndMinute: Int
    ) {
        self.startHour = startHour
        self.endHour = endHour
        self.episodeCount = episodeCount
        self.shareOfTotal = shareOfTotal
        self.suggestedLockStartHour = suggestedLockStartHour
        self.suggestedLockStartMinute = suggestedLockStartMinute
        self.suggestedLockEndHour = suggestedLockEndHour
        self.suggestedLockEndMinute = suggestedLockEndMinute
    }
}

public enum HabitCoachingAction: Equatable, Sendable {
    case scheduleBedtimeOrPeakLock(
        startHour: Int,
        startMinute: Int,
        endHour: Int,
        endMinute: Int,
        weekdays: Set<Int>
    )
    case raiseTamperProtection(TamperProtectionTier)
    case addAlwaysBlockedApp(String)
}

public struct HabitCoachingSuggestion: Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let detail: String
    public let actionLabel: String?
    public let action: HabitCoachingAction?

    public init(
        id: String,
        title: String,
        detail: String,
        actionLabel: String? = nil,
        action: HabitCoachingAction? = nil
    ) {
        self.id = id
        self.title = title
        self.detail = detail
        self.actionLabel = actionLabel
        self.action = action
    }
}

public struct HabitTriggerStat: Identifiable, Equatable, Sendable {
    public let id: String
    public let target: String
    public let categoryLabel: String
    public let episodeCount: Int
    public let kind: BlockedEventRecord.Kind

    public init(
        id: String,
        target: String,
        categoryLabel: String,
        episodeCount: Int,
        kind: BlockedEventRecord.Kind
    ) {
        self.id = id
        self.target = target
        self.categoryLabel = categoryLabel
        self.episodeCount = episodeCount
        self.kind = kind
    }
}

public struct HabitInsightsReport: Equatable, Sendable {
    public let totalRawEvents: Int
    public let totalEpisodes: Int
    public let cooldownSavesCount: Int
    public let tamperAttemptsCount: Int
    public let heatmap: [HabitHeatmapCell]
    public let maxCellCount: Int
    public let peakWindow: HabitPeakWindow?
    public let topTriggers: [HabitTriggerStat]
    public let suggestions: [HabitCoachingSuggestion]

    public func cellCount(weekday: Int, hour: Int) -> Int {
        guard (1...7).contains(weekday), (0...23).contains(hour) else { return 0 }
        return heatmap[(weekday - 1) * 24 + hour].episodeCount
    }

    public init(
        totalRawEvents: Int,
        totalEpisodes: Int,
        cooldownSavesCount: Int,
        tamperAttemptsCount: Int,
        heatmap: [HabitHeatmapCell],
        maxCellCount: Int,
        peakWindow: HabitPeakWindow?,
        topTriggers: [HabitTriggerStat],
        suggestions: [HabitCoachingSuggestion]
    ) {
        self.totalRawEvents = totalRawEvents
        self.totalEpisodes = totalEpisodes
        self.cooldownSavesCount = cooldownSavesCount
        self.tamperAttemptsCount = tamperAttemptsCount
        self.heatmap = heatmap
        self.maxCellCount = maxCellCount
        self.peakWindow = peakWindow
        self.topTriggers = topTriggers
        self.suggestions = suggestions
    }
}

/// 100% offline, deterministic habit-insight and vulnerability-heatmap analyzer.
public enum HabitInsightsEngine {
    public static let defaultDedupWindowSeconds: TimeInterval = 300

    public static func analyze(
        blockedEvents: [BlockedEventRecord],
        auditLog: [AuditEntry],
        configuration: PolicyConfiguration,
        calendar: Calendar = .current,
        dedupWindowSeconds: TimeInterval = defaultDedupWindowSeconds
    ) -> HabitInsightsReport {
        let sorted = blockedEvents.sorted { $0.timestamp < $1.timestamp }
        var episodes: [HabitEpisode] = []
        episodes.reserveCapacity(sorted.count)

        struct EpisodeKey: Hashable {
            let kind: BlockedEventRecord.Kind
            let normalizedTarget: String
        }
        var lastEpisodeIndexByKey: [EpisodeKey: Int] = [:]
        var lastTimestampByKey: [EpisodeKey: Date] = [:]

        for event in sorted {
            let displayTarget = cleanedDisplayTarget(for: event)
            let normalizedTarget = displayTarget.lowercased()
            let key = EpisodeKey(kind: event.kind, normalizedTarget: normalizedTarget)
            let category = categoryLabel(for: event.kind)

            if let prevIdx = lastEpisodeIndexByKey[key],
               let prevTime = lastTimestampByKey[key],
               event.timestamp.timeIntervalSince(prevTime) <= dedupWindowSeconds
            {
                let prev = episodes[prevIdx]
                episodes[prevIdx] = HabitEpisode(
                    id: prev.id,
                    timestamp: prev.timestamp,
                    kind: prev.kind,
                    normalizedTarget: prev.normalizedTarget,
                    displayTarget: prev.displayTarget,
                    categoryLabel: prev.categoryLabel,
                    eventCount: prev.eventCount + 1,
                    ancestryChain: prev.ancestryChain ?? event.ancestryChain
                )
                lastTimestampByKey[key] = event.timestamp
            } else {
                let idx = episodes.count
                episodes.append(
                    HabitEpisode(
                        timestamp: event.timestamp,
                        kind: event.kind,
                        normalizedTarget: normalizedTarget,
                        displayTarget: displayTarget,
                        categoryLabel: category,
                        eventCount: 1,
                        ancestryChain: event.ancestryChain
                    )
                )
                lastEpisodeIndexByKey[key] = idx
                lastTimestampByKey[key] = event.timestamp
            }
        }

        var gridCounts = Array(repeating: 0, count: 7 * 24)
        var hourTotals = Array(repeating: 0, count: 24)
        var tamperCount = 0

        struct TriggerBucket {
            let target: String
            let categoryLabel: String
            let kind: BlockedEventRecord.Kind
            var count: Int
        }
        var triggersByKey: [EpisodeKey: TriggerBucket] = [:]

        for ep in episodes {
            let weekday = calendar.component(.weekday, from: ep.timestamp)
            let hour = calendar.component(.hour, from: ep.timestamp)
            if (1...7).contains(weekday), (0...23).contains(hour) {
                gridCounts[(weekday - 1) * 24 + hour] += 1
                hourTotals[hour] += 1
            }
            if ep.kind == .tamperAttempt {
                tamperCount += 1
            }
            let key = EpisodeKey(kind: ep.kind, normalizedTarget: ep.normalizedTarget)
            if var existing = triggersByKey[key] {
                existing.count += 1
                triggersByKey[key] = existing
            } else {
                triggersByKey[key] = TriggerBucket(
                    target: ep.displayTarget,
                    categoryLabel: ep.categoryLabel,
                    kind: ep.kind,
                    count: 1
                )
            }
        }

        var heatmap: [HabitHeatmapCell] = []
        heatmap.reserveCapacity(7 * 24)
        var maxCell = 0
        for weekday in 1...7 {
            for hour in 0...23 {
                let count = gridCounts[(weekday - 1) * 24 + hour]
                if count > maxCell { maxCell = count }
                heatmap.append(HabitHeatmapCell(weekday: weekday, hour: hour, episodeCount: count))
            }
        }

        let peakWindow = detectPeakWindow(hourTotals: hourTotals, totalEpisodes: episodes.count)
        let cooldownSaves = auditLog.reduce(into: 0) { acc, entry in
            if entry.kind == .cancelledPending || entry.kind == .expiredPending {
                acc += 1
            }
        }

        let topTriggers = triggersByKey
            .map { key, value in
                HabitTriggerStat(
                    id: "\(key.kind.rawValue):\(key.normalizedTarget)",
                    target: value.target,
                    categoryLabel: value.categoryLabel,
                    episodeCount: value.count,
                    kind: value.kind
                )
            }
            .sorted {
                if $0.episodeCount != $1.episodeCount { return $0.episodeCount > $1.episodeCount }
                return $0.target.localizedCaseInsensitiveCompare($1.target) == .orderedAscending
            }
            .prefix(5)
            .map { $0 }

        var suggestions: [HabitCoachingSuggestion] = []
        if let peak = peakWindow {
            let pct = Int((peak.shareOfTotal * 100).rounded())
            let covered = scheduleCoversWindow(
                configuration.appBlocker.dailySchedule,
                startHour: peak.startHour,
                endHour: peak.endHour
            )
            if !covered {
                suggestions.append(
                    HabitCoachingSuggestion(
                        id: "peak-window-\(peak.startHour)",
                        title: "\(pct)% of blocked attempts happen between \(peak.formattedWindow)",
                        detail: "Schedule an automatic lock starting 30 minutes earlier (\(peak.formattedSuggestedLock)) to stop late impulses before they start.",
                        actionLabel: "Schedule \(peak.formattedSuggestedLock)",
                        action: .scheduleBedtimeOrPeakLock(
                            startHour: peak.suggestedLockStartHour,
                            startMinute: peak.suggestedLockStartMinute,
                            endHour: peak.suggestedLockEndHour,
                            endMinute: peak.suggestedLockEndMinute,
                            weekdays: Set(1...7)
                        )
                    )
                )
            }
        }

        if tamperCount >= 2 && configuration.shields.effectiveTamperProtectionTier != .strict {
            suggestions.append(
                HabitCoachingSuggestion(
                    id: "raise-tamper-strict",
                    title: "\(tamperCount) tamper defense episode(s) detected",
                    detail: "Raising Tamper Protection to Strict locks Terminal/Activity Monitor and tightens CLI protections while active.",
                    actionLabel: "Raise to Strict",
                    action: .raiseTamperProtection(.strict)
                )
            )
        }

        if let topApp = topTriggers.first(where: { $0.kind == .processTerminated && $0.episodeCount >= 3 }) {
            let lower = topApp.target.lowercased()
            let alreadyAlways = configuration.appBlocker.alwaysBlockedAppIdentifiers.contains {
                $0.lowercased() == lower
            }
            if !alreadyAlways {
                suggestions.append(
                    HabitCoachingSuggestion(
                        id: "always-block-\(lower)",
                        title: "Recurring trigger app (\(topApp.episodeCount) episodes)",
                        detail: "Adding this app to your 24/7 Always Blocked list stops it outside Focus hours too.",
                        actionLabel: "Block 24/7",
                        action: .addAlwaysBlockedApp(topApp.target)
                    )
                )
            }
        }

        return HabitInsightsReport(
            totalRawEvents: sorted.count,
            totalEpisodes: episodes.count,
            cooldownSavesCount: cooldownSaves,
            tamperAttemptsCount: tamperCount,
            heatmap: heatmap,
            maxCellCount: maxCell,
            peakWindow: peakWindow,
            topTriggers: topTriggers,
            suggestions: suggestions
        )
    }

    private static func detectPeakWindow(hourTotals: [Int], totalEpisodes: Int) -> HabitPeakWindow? {
        guard totalEpisodes >= 3 else { return nil }
        var bestStart = 0
        var bestCount = 0
        for startHour in 0...23 {
            let count = hourTotals[startHour] + hourTotals[(startHour + 1) % 24]
            if count > bestCount {
                bestCount = count
                bestStart = startHour
            }
        }
        let share = Double(bestCount) / Double(totalEpisodes)
        guard bestCount >= 3, share >= 0.35 else { return nil }
        let endHour = (bestStart + 2) % 24
        let suggestedStartHour = (bestStart + 23) % 24
        return HabitPeakWindow(
            startHour: bestStart,
            endHour: endHour,
            episodeCount: bestCount,
            shareOfTotal: share,
            suggestedLockStartHour: suggestedStartHour,
            suggestedLockStartMinute: 30,
            suggestedLockEndHour: endHour,
            suggestedLockEndMinute: 0
        )
    }

    private static func scheduleCoversWindow(
        _ schedule: DailyScheduleWindow,
        startHour: Int,
        endHour: Int
    ) -> Bool {
        guard schedule.enabled, schedule.enforcesFocusAppsAndWeb else { return false }
        let schedStart = schedule.startHour * 60 + schedule.startMinute
        let schedEnd = schedule.endHour * 60 + schedule.endMinute
        let winMid = ((startHour * 60) + 60) % (24 * 60)
        if schedStart == schedEnd { return true }
        if schedStart < schedEnd {
            return winMid >= schedStart && winMid < schedEnd
        }
        return winMid >= schedStart || winMid < schedEnd
    }

    private static func cleanedDisplayTarget(for event: BlockedEventRecord) -> String {
        if let name = event.displayName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            return name
        }
        let trimmed = event.target.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? categoryLabel(for: event.kind) : trimmed
    }

    public static func categoryLabel(for kind: BlockedEventRecord.Kind) -> String {
        switch kind {
        case .keywordMatch: return "Blocked Keyword"
        case .processTerminated: return "Blocked App"
        case .tamperAttempt: return "Tamper Attempt"
        }
    }
}

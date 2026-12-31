import CoreGraphics
import CorePolicy
import Darwin
import Foundation

/// Monitors critical macOS desktop/session processes (`WindowServer`, `loginwindow`,
/// `Finder`, `Dock`, `SystemUIServer`) and daemon boot loops to prevent accidental
/// soft-bricking from heuristic / Tier-6 enforcement rules.
///
/// Mirrors the Windows `BootHealthCircuitBreaker` fail-safe design:
/// - Only verified Apple platform binaries at canonical OS locations trigger crash-loop protection.
/// - Tracks unlocked desktop active time via `CGSessionCopyCurrentDictionary()` rather than
///   counting lockscreen/sleep wall time toward post-boot stability.
/// - Tripping ONLY demotes Tier-6 / heuristic blocks (`New-App Guard`, `Embedded Web Engine`,
///   `Heuristic Browser`) to audit-only; Commitment Lock, Cooldowns, explicit app/browser blocks,
///   anti-tamper shields, and DNS/PF enforcement remain 100% active.
public actor BootHealthCircuitBreaker {
    public static let bootGraceDurationSeconds: TimeInterval = 90.0
    public static let crashLoopWindowSeconds: TimeInterval = 180.0
    public static let crashLoopTripThreshold: Int = 3
    public static let daemonBootTripThreshold: Int = 3

    private static let criticalDesktopSigningOrProcessTokens: Set<String> = [
        "com.apple.windowserver",
        "windowserver",
        "com.apple.loginwindow",
        "loginwindow",
        "com.apple.finder",
        "finder",
        "com.apple.dock",
        "dock",
        "com.apple.systemuiserver",
        "systemuiserver",
    ]

    public struct EvaluationResult: Equatable, Sendable {
        public let inBootGraceWindow: Bool
        public let consoleSessionUnlocked: Bool
        public let unlockedDesktopActiveSeconds: TimeInterval
        public let healthyBootConfirmed: Bool
        public let demoteTier6ToAudit: Bool
        public let newlyTrippedReason: String?
    }

    private let daemonStartedAt: Date
    private let systemBootTimestampProvider: @Sendable () -> Date?
    private let consoleUnlockedProvider: @Sendable () -> Bool
    private var lastObservedRunningByRole: [String: Set<pid_t>] = [:]
    private var roleDisappearRestartTimestamps: [String: [Date]] = [:]
    private var lastSampleAt: Date?
    private var unlockedDesktopSeconds: TimeInterval = 0
    private var wasConsoleUnlocked: Bool = false
    private var consoleSessionUnlockedAt: Date?

    public init(
        daemonStartedAt: Date = Date(),
        systemBootTimestampProvider: @escaping @Sendable () -> Date? = { BootHealthCircuitBreaker.readSystemBootTimestamp() },
        consoleUnlockedProvider: @escaping @Sendable () -> Bool = { BootHealthCircuitBreaker.isConsoleSessionUnlocked() }
    ) {
        self.daemonStartedAt = daemonStartedAt
        self.systemBootTimestampProvider = systemBootTimestampProvider
        self.consoleUnlockedProvider = consoleUnlockedProvider
    }

    /// Returns `true` ONLY for verified Apple platform critical desktop/session processes
    /// located at canonical OS paths (`/System/...`, `/sbin/...`, etc.). SSV system binaries
    /// may carry `hardlinkCount >= 1` (e.g. firmlinks/hardlinks on the Sealed System Volume).
    public nonisolated static func isProtectedCriticalDesktopProcess(_ proc: RunningProcessInfo) -> Bool {
        guard proc.trustOrigin == .applePlatform,
              proc.codeSignatureStatus == .validTrusted,
              proc.hardlinkCount >= 1,
              criticalRoleKey(for: proc) != nil
        else {
            return false
        }
        return AppBundleInspector.isSystemLocation(proc.executablePath)
    }

    public nonisolated static func criticalRoleKey(for proc: RunningProcessInfo) -> String? {
        if let sid = proc.signingIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           criticalDesktopSigningOrProcessTokens.contains(sid)
        {
            return sid
        }
        let procLower = proc.processName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if criticalDesktopSigningOrProcessTokens.contains(procLower) {
            return procLower
        }
        let path = proc.executablePath
        let exeBase: String
        if let slashIdx = path.lastIndex(of: "/") {
            exeBase = String(path[path.index(after: slashIdx)...]).lowercased()
        } else {
            exeBase = path.lowercased()
        }
        if criticalDesktopSigningOrProcessTokens.contains(exeBase) {
            return exeBase
        }
        return nil
    }

    /// Evaluates whether the console desktop session is currently active and unlocked.
    public nonisolated static func isConsoleSessionUnlocked() -> Bool {
        guard let sessionDict = CGSessionCopyCurrentDictionary() as? [String: Any] else {
            return false
        }
        let onConsole = (sessionDict["kCGSessionOnConsoleKey"] as? Bool) ?? false
        let screenLocked = (sessionDict["CGSSessionScreenIsLocked"] as? Bool) ?? false
        return onConsole && !screenLocked
    }

    public nonisolated static func readSystemBootTimestamp() -> Date? {
        var tv = timeval()
        var size = MemoryLayout<timeval>.stride
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        let rc = sysctl(&mib, UInt32(mib.count), &tv, &size, nil, 0)
        guard rc == 0, tv.tv_sec > 0 else {
            return nil
        }
        return Date(timeIntervalSince1970: TimeInterval(tv.tv_sec) + TimeInterval(tv.tv_usec) / 1_000_000.0)
    }

    public func bootGraceRemainingSeconds(at now: Date) -> TimeInterval {
        var maxRemaining: TimeInterval = 0
        if let bootAt = systemBootTimestampProvider() {
            let elapsed = now.timeIntervalSince(bootAt)
            if elapsed >= 0 && elapsed < Self.bootGraceDurationSeconds {
                maxRemaining = max(maxRemaining, Self.bootGraceDurationSeconds - elapsed)
            }
        }
        if let sessionAt = consoleSessionUnlockedAt {
            let elapsed = now.timeIntervalSince(sessionAt)
            if elapsed >= 0 && elapsed < Self.bootGraceDurationSeconds {
                maxRemaining = max(maxRemaining, Self.bootGraceDurationSeconds - elapsed)
            }
        }
        let sinceDaemonStart = now.timeIntervalSince(daemonStartedAt)
        if sinceDaemonStart >= 0 && sinceDaemonStart < Self.bootGraceDurationSeconds {
            maxRemaining = max(maxRemaining, Self.bootGraceDurationSeconds - sinceDaemonStart)
        }
        return maxRemaining
    }

    public func isInBootGraceWindow(at now: Date) -> Bool {
        bootGraceRemainingSeconds(at: now) > 0
    }

    /// Records a daemon startup against persistent state and returns a trip reason if
    /// the daemon restarted >= `daemonBootTripThreshold` times within 10 minutes.
    public func checkDaemonBootLoop(state: BootHealthCircuitBreakerState) -> String? {
        guard !state.isTripped else { return nil }
        if state.recentDaemonBootTimestamps.count >= Self.daemonBootTripThreshold {
            return "Detected \(state.recentDaemonBootTimestamps.count) daemon restarts within 10 minutes"
        }
        return nil
    }

    /// Advances unlocked-desktop stability tracking, inspects running critical OS processes
    /// and Tier-6 termination outcomes, and decides whether Tier-6 should be demoted to audit-only.
    public func evaluate(
        runningProcesses: [RunningProcessInfo],
        processOutcome: ProcessEnforcementOutcome? = nil,
        persistedState: BootHealthCircuitBreakerState,
        at now: Date = Date()
    ) -> EvaluationResult {
        let unlocked = consoleUnlockedProvider()
        if unlocked && !wasConsoleUnlocked {
            consoleSessionUnlockedAt = now
        }
        if let previous = lastSampleAt, unlocked, wasConsoleUnlocked {
            let delta = max(0, min(60, now.timeIntervalSince(previous)))
            unlockedDesktopSeconds += delta
        }
        wasConsoleUnlocked = unlocked
        lastSampleAt = now

        let inGrace = isInBootGraceWindow(at: now)
        let healthyBoot = !persistedState.isTripped && unlockedDesktopSeconds >= Self.bootGraceDurationSeconds

        if persistedState.isTripped {
            return EvaluationResult(
                inBootGraceWindow: inGrace,
                consoleSessionUnlocked: unlocked,
                unlockedDesktopActiveSeconds: unlockedDesktopSeconds,
                healthyBootConfirmed: false,
                demoteTier6ToAudit: true,
                newlyTrippedReason: nil
            )
        }

        // 1. Check if a non-tamper Tier-6 enforcement event ever terminated a verified critical desktop process.
        if let processOutcome {
            for event in processOutcome.terminatedEvents where !event.wasDryRunAudit {
                let isTier6Reason = event.reasonTag == "New-App Guard"
                    || event.reasonTag == "Unapproved Embedded Web Engine"
                    || event.reasonTag == "Unmanaged Browser Watchdog"
                if isTier6Reason,
                   let match = runningProcesses.first(where: { $0.pid == event.pid && $0.executablePath == event.executablePath }),
                   Self.isProtectedCriticalDesktopProcess(match)
                {
                    let reason = "Tier-6 policy attempted termination of verified critical macOS process '\(event.displayName)'"
                    return EvaluationResult(
                        inBootGraceWindow: inGrace,
                        consoleSessionUnlocked: unlocked,
                        unlockedDesktopActiveSeconds: unlockedDesktopSeconds,
                        healthyBootConfirmed: false,
                        demoteTier6ToAudit: true,
                        newlyTrippedReason: reason
                    )
                }
            }
        }

        // 2. Observe PID churn (crash-loops) of verified critical desktop processes while unlocked.
        var currentByRole: [String: Set<pid_t>] = [:]
        for proc in runningProcesses where Self.isProtectedCriticalDesktopProcess(proc) {
            guard let role = Self.criticalRoleKey(for: proc) else { continue }
            currentByRole[role, default: []].insert(proc.pid)
        }

        let cutoff = now.addingTimeInterval(-Self.crashLoopWindowSeconds)
        var newlyTrippedReason: String?
        if unlocked {
            for (role, previousPIDs) in lastObservedRunningByRole where !previousPIDs.isEmpty {
                let currentPIDs = currentByRole[role] ?? []
                let missing = previousPIDs.subtracting(currentPIDs)
                let spawned = currentPIDs.subtracting(previousPIDs)
                if !missing.isEmpty && !spawned.isEmpty {
                    var history = (roleDisappearRestartTimestamps[role] ?? []).filter { $0 >= cutoff }
                    history.append(now)
                    roleDisappearRestartTimestamps[role] = history
                    if history.count >= Self.crashLoopTripThreshold, newlyTrippedReason == nil {
                        newlyTrippedReason = "Critical macOS desktop process '\(role)' crash-looped \(history.count) times within 3 minutes"
                    }
                }
            }
        }
        lastObservedRunningByRole = currentByRole

        // 3. Check persistent daemon boot loop count.
        if newlyTrippedReason == nil {
            newlyTrippedReason = checkDaemonBootLoop(state: persistedState)
        }

        return EvaluationResult(
            inBootGraceWindow: inGrace,
            consoleSessionUnlocked: unlocked,
            unlockedDesktopActiveSeconds: unlockedDesktopSeconds,
            healthyBootConfirmed: healthyBoot && newlyTrippedReason == nil,
            demoteTier6ToAudit: newlyTrippedReason != nil,
            newlyTrippedReason: newlyTrippedReason
        )
    }

    public func resetTracking() {
        lastObservedRunningByRole.removeAll()
        roleDisappearRestartTimestamps.removeAll()
    }
}

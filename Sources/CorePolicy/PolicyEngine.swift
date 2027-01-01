import Foundation

public struct MonotonicClockAnchor: Codable, Equatable, Sendable {
    public var wallClockAtAnchor: Date
    public var continuousSecondsAtAnchor: TimeInterval
    public var bootSessionID: String
    public var highestObservedUtc: Date
    public var unverifiedCrossRebootForwardDrift: TimeInterval
    public var pendingOnlineClockVerification: Bool
    public var tentativeLockedUntilShift: TimeInterval

    public init(
        wallClockAtAnchor: Date,
        continuousSecondsAtAnchor: TimeInterval,
        bootSessionID: String,
        highestObservedUtc: Date? = nil,
        unverifiedCrossRebootForwardDrift: TimeInterval = 0,
        pendingOnlineClockVerification: Bool = false,
        tentativeLockedUntilShift: TimeInterval = 0
    ) {
        self.wallClockAtAnchor = wallClockAtAnchor
        self.continuousSecondsAtAnchor = continuousSecondsAtAnchor
        self.bootSessionID = bootSessionID
        self.highestObservedUtc = highestObservedUtc ?? wallClockAtAnchor
        self.unverifiedCrossRebootForwardDrift = max(0, unverifiedCrossRebootForwardDrift)
        self.pendingOnlineClockVerification = pendingOnlineClockVerification
        self.tentativeLockedUntilShift = tentativeLockedUntilShift
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let wall = try c.decode(Date.self, forKey: .wallClockAtAnchor)
        self.wallClockAtAnchor = wall
        self.continuousSecondsAtAnchor = try c.decode(TimeInterval.self, forKey: .continuousSecondsAtAnchor)
        self.bootSessionID = try c.decode(String.self, forKey: .bootSessionID)
        self.highestObservedUtc = try c.decodeIfPresent(Date.self, forKey: .highestObservedUtc) ?? wall
        self.unverifiedCrossRebootForwardDrift = max(0, try c.decodeIfPresent(TimeInterval.self, forKey: .unverifiedCrossRebootForwardDrift) ?? 0)
        self.pendingOnlineClockVerification = try c.decodeIfPresent(Bool.self, forKey: .pendingOnlineClockVerification) ?? false
        self.tentativeLockedUntilShift = try c.decodeIfPresent(TimeInterval.self, forKey: .tentativeLockedUntilShift) ?? 0
    }
}

/// Stateful Asymmetric Cooldown Delay engine enforcing tightening/loosening asymmetry,
/// two-tier minimum delays, Timed Commitment Locks, 30-minute confirmation windows,
/// and SHA-256 override passcodes.
public struct PolicyEngine: Codable, Equatable, Sendable {
    public static let maxAuditEntries = 1_000

    public private(set) var configuration: PolicyConfiguration
    public private(set) var cooldown: CooldownSettings
    public private(set) var passcodeDigest: PasscodeDigest?
    public private(set) var pendingChanges: [PendingChange]
    public private(set) var uninstallAuthorizedAt: Date?
    public private(set) var profileRemovalAuthorizedUntil: Date?
    public private(set) var monotonicClockAnchor: MonotonicClockAnchor?
    public private(set) var stats: EnforcementStats
    public private(set) var demotedAdminUsers: Set<String>
    public private(set) var protectedResourceOwnerships: [String: ProtectedResourceOwnership]
    public private(set) var auditLog: [AuditEntry]
    public private(set) var appInbox: [BlockedOrQuarantinedAppEntry]
    public private(set) var recentlyDismissedInboxApps: [BlockedOrQuarantinedAppEntry]
    public private(set) var bootCircuitBreaker: BootHealthCircuitBreakerState
    public var lastBootedDaemonVersion: String?
    public private(set) var blockSetUsageLedger: [UUID: BlockSetRollingUsageState]
    public private(set) var monotonicUsageCursorSeconds: TimeInterval
    public private(set) var localSelfMDM: LocalSelfMDMState
    public private(set) var recoveryLockDisarmAuthorizedAt: Date?
    private var lastUsageContinuousSeconds: TimeInterval?
    private var lastUsageBootSessionID: String?

    public var isUninstallAuthorized: Bool {
        uninstallAuthorizedAt != nil
    }

    public func effectiveVerificationNow(from now: Date) -> Date {
        guard let anchor = monotonicClockAnchor,
              anchor.pendingOnlineClockVerification
        else {
            return now
        }
        return min(now, anchor.highestObservedUtc)
    }

    public func isProfileRemovalAuthorized(at now: Date = Date()) -> Bool {
        if isUninstallAuthorized || !configuration.hasActiveRestrictions {
            return true
        }
        if monotonicClockAnchor?.pendingOnlineClockVerification == true {
            return false
        }
        guard let profileRemovalAuthorizedUntil else {
            return false
        }
        return now <= profileRemovalAuthorizedUntil
    }

    public init(
        configuration: PolicyConfiguration = .default,
        cooldown: CooldownSettings = try! CooldownSettings(),
        passcodeDigest: PasscodeDigest? = nil,
        pendingChanges: [PendingChange] = [],
        uninstallAuthorizedAt: Date? = nil,
        profileRemovalAuthorizedUntil: Date? = nil,
        monotonicClockAnchor: MonotonicClockAnchor? = nil,
        stats: EnforcementStats = EnforcementStats(),
        demotedAdminUsers: Set<String> = [],
        protectedResourceOwnerships: [String: ProtectedResourceOwnership] = [:],
        auditLog: [AuditEntry] = [],
        appInbox: [BlockedOrQuarantinedAppEntry] = [],
        recentlyDismissedInboxApps: [BlockedOrQuarantinedAppEntry] = [],
        bootCircuitBreaker: BootHealthCircuitBreakerState = BootHealthCircuitBreakerState(),
        lastBootedDaemonVersion: String? = nil,
        blockSetUsageLedger: [UUID: BlockSetRollingUsageState] = [:],
        monotonicUsageCursorSeconds: TimeInterval = 0,
        localSelfMDM: LocalSelfMDMState = LocalSelfMDMState(),
        recoveryLockDisarmAuthorizedAt: Date? = nil
    ) {
        self.configuration = configuration
        self.cooldown = cooldown
        self.passcodeDigest = passcodeDigest
        self.pendingChanges = pendingChanges
        self.uninstallAuthorizedAt = uninstallAuthorizedAt
        self.profileRemovalAuthorizedUntil = profileRemovalAuthorizedUntil
        self.monotonicClockAnchor = monotonicClockAnchor
        self.stats = stats
        self.demotedAdminUsers = demotedAdminUsers
        self.protectedResourceOwnerships = protectedResourceOwnerships
        self.auditLog = auditLog
        self.appInbox = appInbox
        self.recentlyDismissedInboxApps = recentlyDismissedInboxApps
        self.bootCircuitBreaker = bootCircuitBreaker
        self.lastBootedDaemonVersion = lastBootedDaemonVersion
        self.blockSetUsageLedger = blockSetUsageLedger
        self.monotonicUsageCursorSeconds = max(0, monotonicUsageCursorSeconds)
        self.localSelfMDM = localSelfMDM
        self.recoveryLockDisarmAuthorizedAt = recoveryLockDisarmAuthorizedAt
        self.lastUsageContinuousSeconds = nil
        self.lastUsageBootSessionID = nil
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.configuration = try c.decode(PolicyConfiguration.self, forKey: .configuration)
        self.cooldown = try c.decode(CooldownSettings.self, forKey: .cooldown)
        self.passcodeDigest = try c.decodeIfPresent(PasscodeDigest.self, forKey: .passcodeDigest)
        self.pendingChanges = try c.decode([PendingChange].self, forKey: .pendingChanges)
        self.uninstallAuthorizedAt = try c.decodeIfPresent(Date.self, forKey: .uninstallAuthorizedAt)
        self.profileRemovalAuthorizedUntil = try c.decodeIfPresent(Date.self, forKey: .profileRemovalAuthorizedUntil)
        self.monotonicClockAnchor = try c.decodeIfPresent(MonotonicClockAnchor.self, forKey: .monotonicClockAnchor)
        self.stats = try c.decodeIfPresent(EnforcementStats.self, forKey: .stats) ?? EnforcementStats()
        self.demotedAdminUsers = try c.decodeIfPresent(Set<String>.self, forKey: .demotedAdminUsers) ?? []
        self.protectedResourceOwnerships = try c.decodeIfPresent([String: ProtectedResourceOwnership].self, forKey: .protectedResourceOwnerships) ?? [:]
        self.auditLog = try c.decode([AuditEntry].self, forKey: .auditLog)
        self.appInbox = try c.decodeIfPresent([BlockedOrQuarantinedAppEntry].self, forKey: .appInbox) ?? []
        self.recentlyDismissedInboxApps = try c.decodeIfPresent([BlockedOrQuarantinedAppEntry].self, forKey: .recentlyDismissedInboxApps) ?? []
        self.bootCircuitBreaker = try c.decodeIfPresent(BootHealthCircuitBreakerState.self, forKey: .bootCircuitBreaker)
            ?? BootHealthCircuitBreakerState()
        self.lastBootedDaemonVersion = try c.decodeIfPresent(String.self, forKey: .lastBootedDaemonVersion)
        self.blockSetUsageLedger = try c.decodeIfPresent([UUID: BlockSetRollingUsageState].self, forKey: .blockSetUsageLedger) ?? [:]
        self.monotonicUsageCursorSeconds = max(0, try c.decodeIfPresent(TimeInterval.self, forKey: .monotonicUsageCursorSeconds) ?? 0)
        self.localSelfMDM = try c.decodeIfPresent(LocalSelfMDMState.self, forKey: .localSelfMDM) ?? LocalSelfMDMState()
        self.recoveryLockDisarmAuthorizedAt = try c.decodeIfPresent(Date.self, forKey: .recoveryLockDisarmAuthorizedAt)
        self.lastUsageContinuousSeconds = nil
        self.lastUsageBootSessionID = nil
    }

    /// Convenience initializer accepting an optional plaintext override passcode during setup.
    public init(
        configuration: PolicyConfiguration = .default,
        cooldown: CooldownSettings = try! CooldownSettings(),
        passcode: String?
    ) throws {
        let digest = try passcode.map { try PasscodeDigest.create(passcode: $0) }
        self.init(
            configuration: configuration,
            cooldown: cooldown,
            passcodeDigest: digest
        )
    }

    /// Verifies a candidate passcode against the stored SHA-256 digest.
    public func verifyPasscode(_ passcode: String) -> Bool {
        guard let passcodeDigest else {
            return false
        }
        return passcodeDigest.verify(passcode: passcode)
    }

    /// Evaluates `action` under Asymmetric Cooldown rules at `now`.
    ///
    /// Tightening actions apply immediately; loosening actions and uninstall requests
    /// create a `PendingChange` with either the `.standard` or `.critical` delay tier.
    @discardableResult
    public mutating func submit(_ action: PolicyAction, at now: Date = Date()) throws -> ActionOutcome {
        _ = pruneExpiredPendingChanges(at: now)

        var evaluated = try evaluateAction(action, at: now)
        if case let .immediate(summary, _) = evaluated,
           !cooldown.permitDirectTightening,
           action.canDeferWhenDirectTighteningDisabled
        {
            evaluated = .loosening(
                tier: action.tighteningDeferredTier,
                mutation: .deferredTighten(
                    action: PolicyActionDTO(action),
                    summary: summary,
                    dedupeKey: "tighten.\(summary)"
                )
            )
        }

        switch evaluated {
        case .noOp:
            return .noOp

        case let .immediate(summary, apply):
            apply(&self)
            let entry = recordAudit(kind: .appliedImmediately, tier: nil, summary: summary, at: now)
            return .appliedImmediately(entry)

        case let .loosening(tier, mutation, minimumDelay, exactDelayOverride):
            if let existing = pendingChanges.first(where: { $0.mutation.deduplicationKey == mutation.deduplicationKey }) {
                throw PolicyError.duplicatePendingChange(existingID: existing.id)
            }
            let lockRemaining = max(0, (configuration.appBlocker.lockedUntil ?? now).timeIntervalSince(now))
            let baseDelay: TimeInterval
            if let exactDelayOverride {
                baseDelay = min(CooldownConstants.maximumDelay, max(0, exactDelayOverride))
            } else {
                baseDelay = min(CooldownConstants.maximumDelay, max(cooldown.effectiveDelay(for: tier), minimumDelay ?? 0))
            }
            let delay = max(baseDelay, lockRemaining)
            let change = PendingChange(
                tier: tier,
                mutation: mutation,
                requestedAt: now,
                delay: delay
            )
            pendingChanges.append(change)
            recordAudit(
                kind: .queuedPending,
                tier: tier,
                summary: "Queued (\(tier.displayName), \(QueuedPolicyMutation.formatDuration(delay))): \(mutation.summary)",
                at: now
            )
            return .queuedPending(change)
        }
    }

    public mutating func applyAdminPrivilegeSync(demoted: [String], restored: [String], at now: Date = Date()) {
        for username in demoted where demotedAdminUsers.insert(username).inserted {
            recordEnforcementEvent(
                summary: "Temporarily moved '\(username)' from Admin to Standard while shields are locked",
                at: now
            )
        }
        for username in restored where demotedAdminUsers.remove(username) != nil {
            recordEnforcementEvent(
                summary: "Restored Admin group privileges for '\(username)'",
                at: now
            )
        }
    }

    public mutating func updateProtectedResourceOwnerships(
        added: [String: ProtectedResourceOwnership],
        removedPaths: [String]
    ) {
        for (path, ownership) in added where protectedResourceOwnerships[path] == nil {
            protectedResourceOwnerships[path] = ownership
        }
        for path in removedPaths {
            protectedResourceOwnerships.removeValue(forKey: path)
        }
    }

    /// Updates pinned developer Team ID, update window expiration, or tamper verification warning
    /// on a protected app entry without going through loosening cooldown queues.
    @discardableResult
    public mutating func recordProtectedAppSignatureState(
        id: String,
        pinnedTeamID: String?,
        clearExpiredUpdateWindow: Bool,
        verificationWarning: String?,
        shouldUpdateWarning: Bool
    ) -> Bool {
        let normalizedID = id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let idx = configuration.resourceProtection.protectedApps.firstIndex(where: { $0.id == normalizedID }) else {
            return false
        }
        var changed = false
        let trimmedTeam = pinnedTeamID?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let trimmedTeam, !trimmedTeam.isEmpty,
           configuration.resourceProtection.protectedApps[idx].pinnedTeamID != trimmedTeam
        {
            configuration.resourceProtection.protectedApps[idx].pinnedTeamID = trimmedTeam
            changed = true
        }
        if clearExpiredUpdateWindow, configuration.resourceProtection.protectedApps[idx].updateWindowUntil != nil {
            configuration.resourceProtection.protectedApps[idx].updateWindowUntil = nil
            changed = true
        }
        if shouldUpdateWarning {
            let trimmedWarning = verificationWarning?.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalizedWarning = (trimmedWarning?.isEmpty == false) ? trimmedWarning : nil
            if configuration.resourceProtection.protectedApps[idx].lastUpdateVerificationWarning != normalizedWarning {
                configuration.resourceProtection.protectedApps[idx].lastUpdateVerificationWarning = normalizedWarning
                changed = true
            }
        }
        return changed
    }

    /// Appends a runtime enforcement event (such as an active keyword content match or process block) to the audit log.
    @discardableResult
    public mutating func recordEnforcementEvent(
        summary: String,
        kind: AuditEventKind = .appliedImmediately,
        at now: Date = Date()
    ) -> AuditEntry {
        recordAudit(kind: kind, tier: nil, summary: summary, at: now)
    }

    public mutating func recordBlockedEvent(_ event: BlockedEventRecord) {
        stats.record(event)
    }

    /// Deduplicates and records a runtime block or `Audit Learning` dry-run event into the Unified App Inbox
    /// without resetting an active entry's `readyToAllowAt` cooldown on repeat background retries.
    public mutating func recordInboxEntry(_ incoming: BlockedOrQuarantinedAppEntry, at now: Date = Date()) {
        let allowZeroDelay = incoming.wasDryRunAudit
            && configuration.appBlocker.newAppGuardMode == .auditLearning
            && incoming.isReversibleViaAllow
        let tier: DelayTier = incoming.isBrowserOrWebEngine ? .critical : .standard
        let tierDelay = cooldown.effectiveDelay(for: tier)
        let lockRemaining = configuration.appBlocker.lockedUntil.map { max(0, $0.timeIntervalSince(now)) } ?? 0
        let candidateReadyAt = now.addingTimeInterval(max(tierDelay, lockRemaining))

        let normalizedKey = incoming.groupKey.lowercased()
        let normalizedSample = AppGroupKeyBuilder.normalizeLexicalPath(incoming.sampleExecutablePath)
        recentlyDismissedInboxApps.removeAll { $0.groupKey.lowercased() == normalizedKey }

        if let idx = appInbox.firstIndex(where: { $0.groupKey.lowercased() == normalizedKey }) {
            var existing = appInbox[idx]
            existing.hitCount += max(1, incoming.hitCount)
            existing.lastSeenAt = max(existing.lastSeenAt, now)
            if incoming.firstSeenAt < existing.firstSeenAt {
                existing.firstSeenAt = incoming.firstSeenAt
            }

            // Aggregate primary + helper paths up to 16 unique entries (excluding existing sample path).
            var seenLower = Set(existing.helperExecutablePaths.map { AppGroupKeyBuilder.normalizeLexicalPath($0).lowercased() })
            let existingSampleLower = AppGroupKeyBuilder.normalizeLexicalPath(existing.sampleExecutablePath).lowercased()
            seenLower.insert(existingSampleLower)
            for candidatePath in [normalizedSample] + incoming.helperExecutablePaths {
                guard existing.helperExecutablePaths.count < BlockedOrQuarantinedAppEntry.maxHelperPaths else { break }
                let clean = AppGroupKeyBuilder.normalizeLexicalPath(candidatePath)
                let cleanLower = clean.lowercased()
                guard !clean.isEmpty, seenLower.insert(cleanLower).inserted else { continue }
                existing.helperExecutablePaths.append(clean)
            }

            // Never reset readyToAllowAt on repeat hits; only initialize cooldown when promoted from zero-delay learning.
            if existing.wasDryRunAudit && existing.readyToAllowAt <= existing.firstSeenAt && !allowZeroDelay {
                existing.readyToAllowAt = candidateReadyAt
            } else if !allowZeroDelay, let lockUntil = configuration.appBlocker.lockedUntil, lockUntil > existing.readyToAllowAt {
                existing.readyToAllowAt = lockUntil
            }

            existing.wasDryRunAudit = existing.wasDryRunAudit && allowZeroDelay
            existing.isReversibleViaAllow = incoming.isReversibleViaAllow
            existing.isBrowserOrWebEngine = existing.isBrowserOrWebEngine || incoming.isBrowserOrWebEngine
            existing.reasonTag = incoming.reasonTag
            existing.ruleBadge = incoming.ruleBadge
            existing.ruleExplanation = incoming.ruleExplanation
            existing.deepLinkTab = incoming.deepLinkTab
            if let parentName = incoming.parentDisplayName, !parentName.isEmpty {
                existing.parentDisplayName = parentName
                existing.parentAppGroupKey = incoming.parentAppGroupKey
            }
            if incoming.isValidCodeSignature && (!existing.isValidCodeSignature || (incoming.isTrustedSigningAuthority && !existing.isTrustedSigningAuthority)) {
                existing.bundleIdentifier = incoming.bundleIdentifier ?? existing.bundleIdentifier
                existing.signingIdentifier = incoming.signingIdentifier ?? existing.signingIdentifier
                existing.teamIdentifier = incoming.teamIdentifier ?? existing.teamIdentifier
                existing.cdHashHex = incoming.cdHashHex ?? existing.cdHashHex
                existing.isValidCodeSignature = incoming.isValidCodeSignature
                existing.isTrustedSigningAuthority = incoming.isTrustedSigningAuthority
                existing.isAdHocSignature = incoming.isAdHocSignature
                existing.requiresMegaPublisherWarning = incoming.requiresMegaPublisherWarning
            }
            existing.canTrustInstallFolder = existing.canTrustInstallFolder || incoming.canTrustInstallFolder
            existing.installFolderRoot = existing.installFolderRoot ?? incoming.installFolderRoot
            existing.shadowedByExplicitRuleWarning = detectExplicitRuleShadowingWarning(for: existing, at: now)
            appInbox[idx] = existing
        } else {
            var entry = incoming
            entry.sampleExecutablePath = normalizedSample
            var dedupedHelpers: [String] = []
            var seenLower: Set<String> = [normalizedSample.lowercased()]
            for helper in incoming.helperExecutablePaths {
                guard dedupedHelpers.count < BlockedOrQuarantinedAppEntry.maxHelperPaths else { break }
                let clean = AppGroupKeyBuilder.normalizeLexicalPath(helper)
                if !clean.isEmpty, seenLower.insert(clean.lowercased()).inserted {
                    dedupedHelpers.append(clean)
                }
            }
            entry.helperExecutablePaths = dedupedHelpers
            entry.readyToAllowAt = allowZeroDelay ? now : candidateReadyAt
            entry.wasDryRunAudit = allowZeroDelay
            entry.shadowedByExplicitRuleWarning = detectExplicitRuleShadowingWarning(for: entry, at: now)
            appInbox.append(entry)
        }

        appInbox.sort { $0.lastSeenAt > $1.lastSeenAt }
        if appInbox.count > 128 {
            appInbox.removeLast(appInbox.count - 128)
        }
    }

    private func detectExplicitRuleShadowingWarning(for entry: BlockedOrQuarantinedAppEntry, at now: Date) -> String? {
        guard entry.isReversibleViaAllow else { return nil }
        var explicitTargets = Set(configuration.appBlocker.alwaysBlockedAppIdentifiers.map { $0.lowercased() })
        let focusActive = configuration.appBlocker.focusModeEnabled
            || configuration.appBlocker.isLocked(at: now)
            || (configuration.appBlocker.dailySchedule.isActive(at: now) && configuration.appBlocker.dailySchedule.enforcesFocusAppsAndWeb)
        if focusActive {
            explicitTargets.formUnion(configuration.appBlocker.blockedAppIdentifiers.map { $0.lowercased() })
        }
        if configuration.browserHardening.blockUnmanagedBrowsers {
            explicitTargets.formUnion(configuration.browserHardening.blockedBrowserNames.map { $0.lowercased() })
        }
        let candidates = [entry.displayName, entry.bundleIdentifier, entry.signingIdentifier]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        if candidates.contains(where: { explicitTargets.contains($0) }) {
            return "An explicit block rule also targets '\(entry.displayName)'. Allowing here will not override 24/7, Focus, or Browser rules."
        }
        return nil
    }

    private mutating func rebaseInboxEntriesOnEnforcePromotion(at now: Date) {
        let lockUntil = configuration.appBlocker.lockedUntil ?? now
        for idx in appInbox.indices where appInbox[idx].wasDryRunAudit && appInbox[idx].isReversibleViaAllow {
            appInbox[idx].wasDryRunAudit = false
            appInbox[idx].ruleBadge = "Quarantined"
            appInbox[idx].ruleExplanation = "Blocked by New-App Guard after Audit Learning promotion."
            let tier: DelayTier = appInbox[idx].isBrowserOrWebEngine ? .critical : .standard
            let delay = cooldown.effectiveDelay(for: tier)
            appInbox[idx].readyToAllowAt = max(
                appInbox[idx].readyToAllowAt,
                max(now.addingTimeInterval(delay), lockUntil)
            )
        }
    }

    /// Prunes persisted stale false-positive Apple SIP / Command Line Tools entries from `appInbox`
    /// left over from earlier daemon builds. Returns the number of entries removed.
    @discardableResult
    public mutating func pruneObsoleteSystemInboxEntries() -> Int {
        let before = appInbox.count
        appInbox.removeAll { entry in
            let lower = entry.sampleExecutablePath.lowercased()
            return lower.hasPrefix("/system/library/coreservices/liquiddetectiond.app/")
                || lower.hasPrefix("/system/library/privateframeworks/")
                || lower.hasPrefix("/usr/sbin/")
                || lower.hasPrefix("/library/developer/commandlinetools/")
                || lower.contains("/safari.app/contents/plugins/cachedeleteextension.appex/")
        }
        return before - appInbox.count
    }

    private mutating func upsertAppTrustRule(_ rule: AppTrustRule) {
        let key = rule.canonicalKey
        configuration.appBlocker.appTrustRules.removeAll { $0.canonicalKey == key }
        configuration.appBlocker.appTrustRules.append(rule)
    }

    /// Detects abnormal wall-clock jumps within the same macOS boot session using continuous monotonic time
    /// AND tracks cross-reboot monotonic high-water marks (`highestObservedUtc`) so offline forward/backward
    /// BIOS/system-clock tampering across reboots cannot silently expire cooldowns or Commitment Locks.
    @discardableResult
    public mutating func defendClockTamper(
        wallNow: Date,
        continuousSeconds: TimeInterval,
        bootSessionID: String,
        tolerance: TimeInterval = 120
    ) -> TimeInterval? {
        guard continuousSeconds.isFinite, continuousSeconds >= 0, !bootSessionID.isEmpty else {
            return nil
        }
        guard let anchor = monotonicClockAnchor else {
            monotonicClockAnchor = MonotonicClockAnchor(
                wallClockAtAnchor: wallNow,
                continuousSecondsAtAnchor: continuousSeconds,
                bootSessionID: bootSessionID,
                highestObservedUtc: wallNow
            )
            return nil
        }

        let pendingOnline = anchor.pendingOnlineClockVerification
        let candidateHighest = pendingOnline
            ? anchor.highestObservedUtc
            : max(anchor.highestObservedUtc, wallNow)

        // Reboot or monotonic counter reset across sessions: evaluate against persisted high-water mark.
        if anchor.bootSessionID != bootSessionID || continuousSeconds < anchor.continuousSecondsAtAnchor {
            let suspiciousBackward = wallNow < anchor.highestObservedUtc.addingTimeInterval(-tolerance)
            let crossRebootJump = max(0, wallNow.timeIntervalSince(anchor.highestObservedUtc))
            let cumulativeCrossRebootForward = anchor.unverifiedCrossRebootForwardDrift + crossRebootJump
            let suspiciousLargeForward = crossRebootJump > 300 || cumulativeCrossRebootForward > 300
            let nextPendingOnline = pendingOnline || suspiciousBackward || suspiciousLargeForward
            let preservedHighWater = nextPendingOnline ? anchor.highestObservedUtc : candidateHighest

            // If wall clock rolled backward across a reboot, prevent active allowance leases from stretching.
            if suspiciousBackward,
               let activeUntil = configuration.appBlocker.activeAllowanceLease.activeUntil,
               activeUntil > wallNow
            {
                let backDelta = wallNow.timeIntervalSince(anchor.highestObservedUtc)
                configuration.appBlocker.activeAllowanceLease.activeUntil = activeUntil.addingTimeInterval(backDelta)
            }

            monotonicClockAnchor = MonotonicClockAnchor(
                wallClockAtAnchor: wallNow,
                continuousSecondsAtAnchor: continuousSeconds,
                bootSessionID: bootSessionID,
                highestObservedUtc: preservedHighWater,
                unverifiedCrossRebootForwardDrift: cumulativeCrossRebootForward,
                pendingOnlineClockVerification: nextPendingOnline,
                tentativeLockedUntilShift: anchor.tentativeLockedUntilShift
            )

            if suspiciousBackward {
                let backSeconds = Int(abs(wallNow.timeIntervalSince(anchor.highestObservedUtc)).rounded())
                if configuration.hasActiveRestrictions || !pendingChanges.isEmpty {
                    recordAudit(
                        kind: .tamperDefended,
                        tier: .critical,
                        summary: "Cross-reboot backward clock jump detected (\(backSeconds)s below high-water mark); queued online clock verification",
                        at: wallNow
                    )
                    recordBlockedEvent(
                        BlockedEventRecord(
                            timestamp: wallNow,
                            kind: .tamperAttempt,
                            target: "System Clock",
                            reason: "Cross-reboot backward clock jump (\(backSeconds)s below high-water mark)"
                        )
                    )
                }
                return wallNow.timeIntervalSince(anchor.highestObservedUtc)
            }

            return nil
        }

        let continuousDelta = continuousSeconds - anchor.continuousSecondsAtAnchor
        let wallDelta = wallNow.timeIntervalSince(anchor.wallClockAtAnchor)
        let skew = wallDelta - continuousDelta

        guard abs(skew) > tolerance else {
            monotonicClockAnchor = MonotonicClockAnchor(
                wallClockAtAnchor: wallNow,
                continuousSecondsAtAnchor: continuousSeconds,
                bootSessionID: bootSessionID,
                highestObservedUtc: candidateHighest,
                unverifiedCrossRebootForwardDrift: anchor.unverifiedCrossRebootForwardDrift,
                pendingOnlineClockVerification: pendingOnline,
                tentativeLockedUntilShift: anchor.tentativeLockedUntilShift
            )
            return nil
        }

        let shifted = shiftTimers(by: skew)
        // Within-boot jumps are already defended monotonically by mach_continuous_time();
        // preserve any pre-existing cross-reboot pendingOnlineClockVerification without double-triggering.
        monotonicClockAnchor = MonotonicClockAnchor(
            wallClockAtAnchor: wallNow,
            continuousSecondsAtAnchor: continuousSeconds,
            bootSessionID: bootSessionID,
            highestObservedUtc: anchor.highestObservedUtc,
            unverifiedCrossRebootForwardDrift: anchor.unverifiedCrossRebootForwardDrift,
            pendingOnlineClockVerification: pendingOnline,
            tentativeLockedUntilShift: anchor.tentativeLockedUntilShift
        )

        if shifted || configuration.hasActiveRestrictions {
            let direction = skew > 0 ? "forward" : "backward"
            let absSeconds = Int(abs(skew).rounded())
            recordAudit(
                kind: .tamperDefended,
                tier: .critical,
                summary: shifted
                    ? "Defended system clock jump (\(direction) by \(absSeconds)s): preserved remaining cooldown/lock durations"
                    : "Detected abnormal system clock jump (\(direction) by \(absSeconds)s)",
                at: wallNow
            )
            recordBlockedEvent(
                BlockedEventRecord(
                    timestamp: wallNow,
                    kind: .tamperAttempt,
                    target: "System Clock",
                    reason: "Wall clock jumped \(direction) by \(absSeconds)s vs monotonic uptime"
                )
            )
        }

        return skew
    }

    /// Reconciles cross-reboot clock state against an independent multi-source HTTPS / SNTP time consensus.
    @discardableResult
    public mutating func applyOnlineClockVerification(
        consensusUtc: Date,
        localWallNow: Date,
        tolerance: TimeInterval = 120
    ) -> TimeInterval? {
        let skew = localWallNow.timeIntervalSince(consensusUtc)
        let currentAnchor = monotonicClockAnchor
        let updatedHighWater = max(currentAnchor?.highestObservedUtc ?? consensusUtc, consensusUtc)

        guard abs(skew) > tolerance else {
            if let currentAnchor {
                monotonicClockAnchor = MonotonicClockAnchor(
                    wallClockAtAnchor: localWallNow,
                    continuousSecondsAtAnchor: currentAnchor.continuousSecondsAtAnchor,
                    bootSessionID: currentAnchor.bootSessionID,
                    highestObservedUtc: updatedHighWater,
                    unverifiedCrossRebootForwardDrift: 0,
                    pendingOnlineClockVerification: false,
                    tentativeLockedUntilShift: 0
                )
            }
            return nil
        }

        let shifted = shiftTimers(by: skew)
        if let currentAnchor {
            monotonicClockAnchor = MonotonicClockAnchor(
                wallClockAtAnchor: localWallNow,
                continuousSecondsAtAnchor: currentAnchor.continuousSecondsAtAnchor,
                bootSessionID: currentAnchor.bootSessionID,
                highestObservedUtc: updatedHighWater,
                unverifiedCrossRebootForwardDrift: 0,
                pendingOnlineClockVerification: false,
                tentativeLockedUntilShift: 0
            )
        }

        if shifted || configuration.hasActiveRestrictions {
            let direction = skew > 0 ? "forward" : "backward"
            let absSeconds = Int(abs(skew).rounded())
            recordAudit(
                kind: .tamperDefended,
                tier: .critical,
                summary: "Online clock consensus corrected cross-reboot \(direction) skew (\(absSeconds)s)",
                at: consensusUtc
            )
            recordBlockedEvent(
                BlockedEventRecord(
                    timestamp: consensusUtc,
                    kind: .tamperAttempt,
                    target: "System Clock",
                    reason: "Online clock verification detected \(direction) skew of \(absSeconds)s"
                )
            )
        }
        return skew
    }

    private mutating func shiftTimers(by skew: TimeInterval) -> Bool {
        let hasActiveTimers = !pendingChanges.isEmpty
            || configuration.appBlocker.lockedUntil != nil
            || configuration.appBlocker.frozenScreenLockedUntil != nil
            || configuration.appBlocker.frozenScreenScheduleOverrideUntil != nil
            || configuration.appBlocker.auditLearningEndsAt != nil
            || appInbox.contains(where: { !$0.wasDryRunAudit && $0.isReversibleViaAllow })
            || profileRemovalAuthorizedUntil != nil
            || (skew < 0 && configuration.appBlocker.activeAllowanceLease.activeUntil != nil)

        if hasActiveTimers {
            pendingChanges = pendingChanges.map { $0.shifted(by: skew) }
            if let lockedUntil = configuration.appBlocker.lockedUntil {
                configuration.appBlocker.lockedUntil = lockedUntil.addingTimeInterval(skew)
            }
            if let frozenUntil = configuration.appBlocker.frozenScreenLockedUntil {
                configuration.appBlocker.frozenScreenLockedUntil = frozenUntil.addingTimeInterval(skew)
            }
            if let frozenOverride = configuration.appBlocker.frozenScreenScheduleOverrideUntil {
                configuration.appBlocker.frozenScreenScheduleOverrideUntil = frozenOverride.addingTimeInterval(skew)
            }
            if let learningEndsAt = configuration.appBlocker.auditLearningEndsAt {
                configuration.appBlocker.auditLearningEndsAt = learningEndsAt.addingTimeInterval(skew)
            }
            for idx in appInbox.indices where !appInbox[idx].wasDryRunAudit && appInbox[idx].isReversibleViaAllow {
                appInbox[idx].readyToAllowAt = appInbox[idx].readyToAllowAt.addingTimeInterval(skew)
            }
            if let removalUntil = profileRemovalAuthorizedUntil {
                profileRemovalAuthorizedUntil = removalUntil.addingTimeInterval(skew)
            }
            if skew < 0, let activeUntil = configuration.appBlocker.activeAllowanceLease.activeUntil {
                configuration.appBlocker.activeAllowanceLease.activeUntil = activeUntil.addingTimeInterval(skew)
            }
        }
        return hasActiveTimers
    }

    /// Exports a secret-free portable JSON backup of rules and cooldown settings.
    public func exportBackup(at now: Date = Date()) -> CoreGuardBackupPayload {
        CoreGuardBackupPayload(exportedAt: now, configuration: configuration, cooldown: cooldown)
    }

    /// Imports a portable backup through CoreDPC Cooldown rules: tightening settings apply immediately,
    /// while any loosening settings are automatically queued into `pendingChanges`.
    public mutating func importBackup(
        _ backup: CoreGuardBackupPayload,
        baselineApps: Set<String> = [],
        at now: Date = Date()
    ) -> (appliedCount: Int, queuedCount: Int) {
        let target = backup.configuration
        var candidateActions: [PolicyAction] = [
            .setStandardDelay(backup.cooldown.standardDelay),
            .setCriticalMinimumDelay(backup.cooldown.criticalMinimumDelay),
            .setPermitDirectTightening(backup.cooldown.permitDirectTightening),
            .setDNSProvider(target.dns.provider),
            .setDNSEnforcement(target.dns.enforcementEnabled),
            .setPFPortBlock(target.dns.pfPortBlockEnabled),
            .setCaptivePortalBypassAllowed(target.dns.captivePortalBypassAllowed),
            .setBlockQUICAndDoHBypassIPs(target.dns.blockQUICAndDoHBypassIPs),
            .setBlockVPNDatacenterIPRanges(target.dns.blockVPNDatacenterIPRanges),
            .setAllowQUICCompatibilityOptOut(target.dns.allowQUICCompatibilityOptOut),
            .setFirewallMode(target.dns.firewallMode),
            .addAllowedDomains(Array(target.dns.allowedDomains.subtracting(configuration.dns.allowedDomains))),
            .removeAllowedDomains(Array(configuration.dns.allowedDomains.subtracting(target.dns.allowedDomains))),
            .addBlockedDomains(Array(target.webFilter.blockedDomains.subtracting(configuration.webFilter.blockedDomains))),
            .removeBlockedDomains(Array(configuration.webFilter.blockedDomains.subtracting(target.webFilter.blockedDomains))),
            .addCascadeBlockedSites(Array(target.webFilter.cascadeBlockedSites.subtracting(configuration.webFilter.cascadeBlockedSites))),
            .removeCascadeBlockedSites(Array(configuration.webFilter.cascadeBlockedSites.subtracting(target.webFilter.cascadeBlockedSites))),
            .addAllowedWebPatterns(Array(target.webFilter.allowedWebPatterns.subtracting(configuration.webFilter.allowedWebPatterns))),
            .removeAllowedWebPatterns(Array(configuration.webFilter.allowedWebPatterns.subtracting(target.webFilter.allowedWebPatterns))),
            .addBlockedKeywords(Array(target.webFilter.blockedKeywords.subtracting(configuration.webFilter.blockedKeywords))),
            .removeBlockedKeywords(Array(configuration.webFilter.blockedKeywords.subtracting(target.webFilter.blockedKeywords))),
            .addIgnoredKeywords(Array(target.webFilter.ignoredKeywords.subtracting(configuration.webFilter.ignoredKeywords))),
            .removeIgnoredKeywords(Array(configuration.webFilter.ignoredKeywords.subtracting(target.webFilter.ignoredKeywords))),
            .setContextBrainEnabled(target.webFilter.contextBrainEnabled),
            .addBrainStrictTopics(Array(target.webFilter.brainStrictTopics.subtracting(configuration.webFilter.brainStrictTopics))),
            .removeBrainStrictTopics(Array(configuration.webFilter.brainStrictTopics.subtracting(target.webFilter.brainStrictTopics))),
            .addBrainAllowedContextNotes(Array(target.webFilter.brainAllowedContextNotes.subtracting(configuration.webFilter.brainAllowedContextNotes))),
            .removeBrainAllowedContextNotes(Array(configuration.webFilter.brainAllowedContextNotes.subtracting(target.webFilter.brainAllowedContextNotes))),
            .setAllowlistExemptsKeywords(target.webFilter.allowlistExemptsKeywords),
            .setAutoTrustSafeAppleApps(target.webFilter.autoTrustSafeAppleApps),
            .addTrustedScannerApps(Array(target.webFilter.trustedScannerAppBundleIdentifiers.subtracting(configuration.webFilter.trustedScannerAppBundleIdentifiers))),
            .removeTrustedScannerApps(Array(configuration.webFilter.trustedScannerAppBundleIdentifiers.subtracting(target.webFilter.trustedScannerAppBundleIdentifiers))),
            .addExtraScannedApps(Array(target.webFilter.extraScannedAppIdentifiers.subtracting(configuration.webFilter.extraScannedAppIdentifiers))),
            .removeExtraScannedApps(Array(configuration.webFilter.extraScannedAppIdentifiers.subtracting(target.webFilter.extraScannedAppIdentifiers))),
            .addTrustedScannerBinaries(Array(target.webFilter.trustedScannerBinaryRules.subtracting(configuration.webFilter.trustedScannerBinaryRules))),
            .removeTrustedScannerBinaries(Array(configuration.webFilter.trustedScannerBinaryRules.subtracting(target.webFilter.trustedScannerBinaryRules).map(\.canonicalPath))),
            .setSafeSearchEnforced(target.webFilter.safeSearchEnforced),
            .setHostsProtectionEnabled(target.webFilter.hostsProtectionEnabled),
            .setKeywordScope(target.webFilter.keywordScope),
            .setScanTypedTextFields(target.webFilter.scanTypedTextFields),
            .setNonBrowserKeywordAction(target.webFilter.nonBrowserKeywordAction),
            .setSearchEngineMode(target.webFilter.searchEngineMode),
            .setApprovedSearchEngines(target.webFilter.approvedSearchEngineIDs),
            .setRemoteListsBaseURL(target.remoteLists.baseURL),
            .setRemoteListsEnabled(target.remoteLists.enabled),
            .setRemoteAutoSync(enabled: target.remoteLists.autoSyncEnabled, intervalHours: target.remoteLists.autoSyncIntervalHours),
            .setRemoteSearchEngineFeedMode(target.remoteLists.searchEngineFeedMode),
            .setManagedBrowsersEnabled(target.browserHardening.managedBrowsersEnabled),
            .setDisableIncognito(target.browserHardening.disableIncognito),
            .setDisableHistoryDeletion(target.browserHardening.disableHistoryDeletion),
            .setDisableGuestAndProfileCreation(target.browserHardening.disableGuestAndProfileCreation),
            .setDisableDeveloperTools(target.browserHardening.disableDeveloperTools),
            .setTextOnlyNoImagesMode(target.browserHardening.textOnlyNoImagesMode),
            .addForcedExtensions(Array(target.browserHardening.forceExtensions.subtracting(configuration.browserHardening.forceExtensions))),
            .removeForcedExtensions(Array(configuration.browserHardening.forceExtensions.subtracting(target.browserHardening.forceExtensions))),
            .setBrowserDoHMode(target.browserHardening.browserDoHMode),
            .setBlockUnmanagedBrowsers(target.browserHardening.blockUnmanagedBrowsers),
            .setAutoDetectHeuristicBrowsers(target.browserHardening.autoDetectHeuristicBrowsers),
            .setAllowSafari(target.browserHardening.allowSafari),
            .setBlockEmbeddedWebViewApps(target.browserHardening.blockEmbeddedWebViewApps),
            .addBlockedBrowserNames(Array(target.browserHardening.blockedBrowserNames.subtracting(configuration.browserHardening.blockedBrowserNames))),
            .removeBlockedBrowserNames(Array(configuration.browserHardening.blockedBrowserNames.subtracting(target.browserHardening.blockedBrowserNames))),
            .setBlockInternalBrowserEscapeRoutes(target.browserHardening.blockInternalBrowserEscapeRoutes),
            .setBlockInstallerDownloads(target.browserHardening.blockInstallerDownloads),
            .setYouTubeMode(target.browserHardening.youtubeMode),
            .setLockSafeSearchURLParameters(target.browserHardening.lockSafeSearchURLParameters),
            .setBlockICloudPrivateRelay(target.browserHardening.blockICloudPrivateRelay),
            .setAllowedManagedBrowsers(target.browserHardening.allowedManagedBrowsers),
            .setBrowserBlockPageStyle(target.browserHardening.blockPageStyle),
            .setExtensionTamperWatchdogEnabled(target.browserHardening.extensionTamperWatchdogEnabled),
            .setCompanionExtensionID(target.browserHardening.companionExtensionID),
            .setExtensionVisualShieldEnabled(target.browserHardening.extensionVisualShieldEnabled),
            .setExtensionVisualShieldMode(target.browserHardening.extensionVisualShieldMode),
            .setExtensionVisualShieldSensitivity(target.browserHardening.extensionVisualShieldSensitivity),
            .setBlockUnapprovedExtensions(target.browserHardening.blockUnapprovedExtensions),
            .setProtectForcedExtensionSettingsOnDisk(target.browserHardening.protectForcedExtensionSettingsOnDisk),
            .setLockBrowserProxyDirect(target.browserHardening.lockBrowserProxyDirect),
            .setFocusModeEnabled(target.appBlocker.focusModeEnabled),
            .addAlwaysBlockedApps(Array(target.appBlocker.alwaysBlockedAppIdentifiers.subtracting(configuration.appBlocker.alwaysBlockedAppIdentifiers))),
            .removeAlwaysBlockedApps(Array(configuration.appBlocker.alwaysBlockedAppIdentifiers.subtracting(target.appBlocker.alwaysBlockedAppIdentifiers))),
            .addBlockedApps(Array(target.appBlocker.blockedAppIdentifiers.subtracting(configuration.appBlocker.blockedAppIdentifiers))),
            .removeBlockedApps(Array(configuration.appBlocker.blockedAppIdentifiers.subtracting(target.appBlocker.blockedAppIdentifiers))),
            .setDailySchedule(target.appBlocker.dailySchedule),
            .setDailyAllowance(target.appBlocker.dailyAllowance),
        ]

        let targetBlockSetIDs = Set(target.appBlocker.blockSets.map(\.id))
        for set in target.appBlocker.blockSets {
            candidateActions.append(.upsertBlockSet(set))
        }
        for existing in configuration.appBlocker.blockSets where !targetBlockSetIDs.contains(existing.id) {
            candidateActions.append(.removeBlockSet(id: existing.id))
        }
        for preset in DistractionRemovalPreset.allCases {
            candidateActions.append(.setDistractionRemovalPreset(preset, enabled: target.browserHardening.distractionRemovalPresets.contains(preset)))
        }
        let targetMediaRuleIDs = Set(target.browserHardening.mediaRules.map(\.id))
        for rule in target.browserHardening.mediaRules {
            candidateActions.append(.upsertBrowserMediaRule(rule))
        }
        for existing in configuration.browserHardening.mediaRules where !targetMediaRuleIDs.contains(existing.id) {
            candidateActions.append(.removeBrowserMediaRule(id: existing.id))
        }

        var allActions = candidateActions
        for bid in target.webFilter.excludedAutoTrustedAppleBundleIDs.subtracting(configuration.webFilter.excludedAutoTrustedAppleBundleIDs).sorted() {
            allActions.append(.setAutoTrustedAppleAppExcluded(bundleID: bid, excluded: true))
        }
        for bid in configuration.webFilter.excludedAutoTrustedAppleBundleIDs.subtracting(target.webFilter.excludedAutoTrustedAppleBundleIDs).sorted() {
            allActions.append(.setAutoTrustedAppleAppExcluded(bundleID: bid, excluded: false))
        }
        // Apply trust rules BEFORE protectionMode/newAppGuardMode so backups with .lockCompletely / .strictLockdown do not drop trust rules.
        for rule in target.appBlocker.appTrustRules {
            allActions.append(.addAppTrustRule(rule))
        }
        for ws in target.appBlocker.developerWorkspaces {
            allActions.append(.addDeveloperWorkspace(folderPath: ws.folderPath, displayName: ws.displayName))
        }
        allActions.append(.setSmartQuarantineScope(target.appBlocker.smartQuarantineScope))
        if let targetProtectionMode = target.appBlocker.protectionMode {
            allActions.append(.setAppProtectionMode(targetProtectionMode, baselineApprovedApps: baselineApps))
        } else {
            allActions.append(.setNewAppGuardMode(target.appBlocker.newAppGuardMode, baselineApprovedApps: baselineApps))
        }
        allActions.append(.setAuditLearningWindowPreset(target.appBlocker.auditLearningWindowPreset))
        allActions.append(contentsOf: [
            .setDaemonProtectionEnabled(target.shields.daemonProtectionEnabled),
            .setSystemTimeAndAuthProtectionEnabled(target.shields.systemTimeAndAuthProtectionEnabled),
            .setCLISelfProtectionLevel(target.shields.cliSelfProtectionLevel),
            .setBlockTerminalAndActivityMonitor(target.shields.blockTerminalAndActivityMonitorWhenLocked),
            .setLockEnforcementFilesImmutable(target.shields.lockEnforcementFilesImmutable),
            .setBlockVPNAndProxyApps(target.shields.blockVPNAndProxyAppsWhenLocked),
            .setBlockIPhoneMirroring(target.shields.blockIPhoneMirroringWhenLocked),
            .setBlockVMsAndRemoteDesktop(target.shields.blockVMsAndRemoteDesktopWhenLocked),
            .setBlockSSHTunnels(target.shields.blockSSHTunnelsWhenLocked),
            .setProtectSensitiveSettingsPanes(target.shields.protectSensitiveSettingsPanesWhenLocked),
            .addBlockedSettingsItems(Array(target.shields.blockedSettingsItems.subtracting(configuration.shields.blockedSettingsItems))),
            .removeBlockedSettingsItems(Array(configuration.shields.blockedSettingsItems.subtracting(target.shields.blockedSettingsItems))),
            .setDemoteAdminWhileLocked(target.shields.demoteAdminWhileLocked),
            .setAdminPrivilegeCustomDelay(target.shields.adminPrivilegeCustomDelay),
        ])
        for pack in BlocklistCategoryPack.allCases {
            allActions.append(.setCategoryPack(pack, enabled: target.webFilter.enabledCategoryPacks.contains(pack)))
        }
        for service in MixedService.allCases {
            allActions.append(.setMixedServiceBlock(service, scope: target.webFilter.mixedServiceScope(for: service)))
        }
        for group in RemoteFeedGroup.allCases {
            allActions.append(.setRemoteFeedGroup(group, enabled: target.remoteLists.isGroupEnabled(group)))
        }
        for feed in RemoteBlocklistFeed.communityDNSFeeds {
            allActions.append(.setCommunityBlocklistFeed(feed, enabled: target.remoteLists.enabledCommunityFeeds.contains(feed)))
        }
        for sub in target.remoteLists.customSubscriptions {
            if let existing = configuration.remoteLists.customSubscriptions.first(where: {
                $0.id == sub.id || $0.url.caseInsensitiveCompare(sub.url) == .orderedSame
            }) {
                if existing.enabled != sub.enabled {
                    allActions.append(.setCustomBlocklistSubscriptionEnabled(id: existing.id, enabled: sub.enabled))
                }
            } else {
                allActions.append(.addCustomBlocklistSubscription(sub))
            }
        }
        for var appEntry in target.resourceProtection.protectedApps {
            appEntry.updateWindowUntil = nil
            allActions.append(.protectApp(appEntry))
        }
        for folderEntry in target.resourceProtection.protectedFolders {
            allActions.append(.protectFolder(folderEntry))
        }
        for (rule, delay) in target.shields.settingsRuleCustomDelays {
            allActions.append(.setSettingsRuleCustomDelay(rule: rule, delaySeconds: delay))
        }
        for rule in configuration.shields.settingsRuleCustomDelays.keys where target.shields.settingsRuleCustomDelays[rule] == nil {
            allActions.append(.setSettingsRuleCustomDelay(rule: rule, delaySeconds: nil))
        }
        allActions.append(contentsOf: [
            .setCustodianPublicKey(
                publicKeyBase64: target.accountability.custodianPublicKeyBase64,
                label: target.accountability.custodianLabel
            ),
            .setWitnessWebhook(
                url: target.accountability.witnessWebhookURL,
                notifyOnTamper: target.accountability.witnessNotifyOnTamper,
                notifyOnCooldown: target.accountability.witnessNotifyOnCooldown,
                notifyOnOverride: target.accountability.witnessNotifyOnOverride,
                notifyOnUninstall: target.accountability.witnessNotifyOnUninstall
            ),
            .setCommitmentNote(target.accountability.commitmentNote),
            .setCooldownReflectionSeconds(target.accountability.cooldownReflectionSeconds),
            .setCooldownReflectionCriticalOnly(target.accountability.cooldownReflectionCriticalOnly),
        ])

        var applied = 0
        var queued = 0
        for action in allActions {
            if let outcome = try? submit(action, at: now) {
                switch outcome {
                case .appliedImmediately:
                    applied += 1
                case .queuedPending:
                    queued += 1
                case .noOp:
                    break
                }
            }
        }
        return (applied, queued)
    }

    public mutating func updateLocalSelfMDMState(_ mutate: (inout LocalSelfMDMState) -> Void) {
        mutate(&localSelfMDM)
    }

    public mutating func clearRecoveryLockDisarmAuthorization() {
        recoveryLockDisarmAuthorizedAt = nil
    }

    /// Queries the status of a pending change at `now` without mutating state.
    public func pendingStatus(for id: UUID, at now: Date = Date()) -> PendingChangeStatus? {
        pendingChanges.first(where: { $0.id == id })?.status(at: now)
    }

    /// Confirms a pending change after its cooldown has elapsed, any Timed Commitment Lock has expired,
    /// and before the 30-minute confirmation window expires.
    @discardableResult
    public mutating func confirmPendingChange(id: UUID, at now: Date = Date()) throws -> AuditEntry {
        guard let index = pendingChanges.firstIndex(where: { $0.id == id }) else {
            throw PolicyError.pendingChangeNotFound(id)
        }
        let change = pendingChanges[index]
        let evalNow = effectiveVerificationNow(from: now)

        if let lockedUntil = configuration.appBlocker.lockedUntil, evalNow < lockedUntil {
            throw PolicyError.focusSessionLocked(until: lockedUntil)
        }

        switch change.status(at: evalNow) {
        case let .coolingDown(remaining):
            throw PolicyError.cooldownNotElapsed(remaining: remaining)

        case .readyToConfirm:
            pendingChanges.remove(at: index)
            applyQueuedMutation(change.mutation, at: now)
            let kind: AuditEventKind = change.mutation == .authorizeUninstall ? .uninstallAuthorized : .confirmedPending
            return recordAudit(
                kind: kind,
                tier: change.tier,
                summary: "Confirmed after cooldown: \(change.mutation.summary)",
                at: now
            )
        }
    }

    /// Immediately approves a non-expired pending change using the SHA-256 emergency override passcode.
    @discardableResult
    public mutating func overridePendingChange(
        id: UUID,
        passcode: String,
        at now: Date = Date()
    ) throws -> AuditEntry {
        guard let index = pendingChanges.firstIndex(where: { $0.id == id }) else {
            throw PolicyError.pendingChangeNotFound(id)
        }
        let change = pendingChanges[index]

        guard let digest = passcodeDigest else {
            throw PolicyError.noPasscodeConfigured
        }

        guard digest.verify(passcode: passcode) else {
            recordAudit(
                kind: .overrideFailedInvalidPasscode,
                tier: change.tier,
                summary: "Rejected invalid override passcode for: \(change.mutation.summary)",
                at: now
            )
            throw PolicyError.invalidPasscode
        }

        pendingChanges.remove(at: index)
        applyQueuedMutation(change.mutation, at: now)
        let kind: AuditEventKind = change.mutation == .authorizeUninstall ? .uninstallAuthorized : .overriddenWithPasscode
        return recordAudit(
            kind: kind,
            tier: change.tier,
            summary: "Overridden with passcode: \(change.mutation.summary)",
            at: now
        )
    }

    /// Immediately approves a non-expired pending change using a one-time P-256 custodian unlock token.
    @discardableResult
    public mutating func overridePendingChangeWithCustodianToken(
        id: UUID,
        token: String,
        at now: Date = Date()
    ) throws -> AuditEntry {
        guard let index = pendingChanges.firstIndex(where: { $0.id == id }) else {
            throw PolicyError.pendingChangeNotFound(id)
        }
        let change = pendingChanges[index]

        guard let pubKey = configuration.accountability.custodianPublicKeyBase64,
              CustodianCrypto.validatePublicKeyBase64(pubKey) != nil
        else {
            throw PolicyError.noCustodianConfigured
        }

        let effectiveNow = effectiveVerificationNow(from: now)
        guard CustodianCrypto.verifyUnlockToken(
            token,
            forChangeID: id,
            publicKeyBase64: pubKey,
            at: effectiveNow
        ) else {
            recordAudit(
                kind: .overrideFailedInvalidPasscode,
                tier: change.tier,
                summary: "Rejected invalid custodian unlock token for: \(change.mutation.summary)",
                at: now
            )
            throw PolicyError.invalidCustodianToken
        }

        pendingChanges.remove(at: index)
        applyQueuedMutation(change.mutation, at: now)
        let kind: AuditEventKind = change.mutation == .authorizeUninstall ? .uninstallAuthorized : .overriddenWithPasscode
        return recordAudit(
            kind: kind,
            tier: change.tier,
            summary: "Custodian token unlocked: \(change.mutation.summary)",
            at: now
        )
    }

    /// Records a local-only reflection note entered before loosening a rule (never transmitted off-device).
    @discardableResult
    public mutating func recordLocalReflectionNote(
        changeSummary: String,
        note: String,
        at now: Date = Date()
    ) -> AuditEntry? {
        let trimmed = note
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let safeNote = String(trimmed.prefix(200))
        let safeSummary = String(changeSummary.trimmingCharacters(in: .whitespacesAndNewlines).prefix(100))
        return recordAudit(
            kind: .appliedImmediately,
            tier: nil,
            summary: "Reflection before '\(safeSummary)': \(safeNote)",
            at: now
        )
    }

    /// Cancels an active pending change before it is applied.
    @discardableResult
    public mutating func cancelPendingChange(id: UUID, at now: Date = Date()) throws -> AuditEntry {
        guard let index = pendingChanges.firstIndex(where: { $0.id == id }) else {
            throw PolicyError.pendingChangeNotFound(id)
        }
        let change = pendingChanges.remove(at: index)
        return recordAudit(
            kind: .cancelledPending,
            tier: change.tier,
            summary: "Cancelled pending change: \(change.mutation.summary)",
            at: now
        )
    }

    /// Pending changes never expire automatically; retained as a no-op for API compatibility.
    @discardableResult
    public mutating func pruneExpiredPendingChanges(at now: Date = Date()) -> [PendingChange] {
        []
    }

    // MARK: - Classification & Application Helpers

    private enum EvaluatedAction {
        case noOp
        case immediate(summary: String, apply: (inout PolicyEngine) -> Void)
        case loosening(
            tier: DelayTier,
            mutation: QueuedPolicyMutation,
            minimumDelay: TimeInterval? = nil,
            exactDelayOverride: TimeInterval? = nil
        )
    }

    private mutating func evaluateAction(_ action: PolicyAction, at now: Date) throws -> EvaluatedAction {
        switch action {
        case let .setStandardDelay(newDelay):
            try CooldownConstants.validateDelay(newDelay)
            if newDelay == cooldown.standardDelay {
                return .noOp
            }
            if newDelay > cooldown.standardDelay || !configuration.hasActiveRestrictions {
                let verb = newDelay > cooldown.standardDelay ? "Increased" : "Configured"
                return .immediate(summary: "\(verb) standard cooldown delay to \(QueuedPolicyMutation.formatDuration(newDelay))") {
                    try? $0.cooldown.setStandardDelay(newDelay)
                    $0.cancelPendingChanges(matchingKey: "cooldown.standardDelay", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setStandardDelay(newDelay))

        case let .setCriticalMinimumDelay(newDelay):
            try CooldownConstants.validateDelay(newDelay)
            if newDelay == cooldown.criticalMinimumDelay {
                return .noOp
            }
            if newDelay > cooldown.criticalMinimumDelay || !configuration.hasActiveRestrictions {
                let verb = newDelay > cooldown.criticalMinimumDelay ? "Increased" : "Configured"
                return .immediate(summary: "\(verb) critical minimum delay to \(QueuedPolicyMutation.formatDuration(newDelay))") {
                    try? $0.cooldown.setCriticalMinimumDelay(newDelay)
                    $0.cancelPendingChanges(matchingKey: "cooldown.criticalMinimumDelay", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .setCriticalMinimumDelay(newDelay))

        case let .setUnifiedCooldownDelay(newDelay):
            try CooldownConstants.validateDelay(newDelay)
            if newDelay == cooldown.standardDelay && newDelay == cooldown.criticalMinimumDelay {
                return .noOp
            }
            if !configuration.hasActiveRestrictions
                || (newDelay >= cooldown.standardDelay && newDelay >= cooldown.criticalMinimumDelay)
            {
                let increased = newDelay > cooldown.standardDelay || newDelay > cooldown.criticalMinimumDelay
                let verb = increased ? "Increased" : "Configured"
                return .immediate(summary: "\(verb) cooldown delay to \(QueuedPolicyMutation.formatDuration(newDelay))") {
                    try? $0.cooldown.setStandardDelay(newDelay)
                    try? $0.cooldown.setCriticalMinimumDelay(newDelay)
                    $0.cancelPendingChanges(matchingKey: "cooldown.standardDelay", at: now)
                    $0.cancelPendingChanges(matchingKey: "cooldown.criticalMinimumDelay", at: now)
                    $0.cancelPendingChanges(matchingKey: "cooldown.unifiedDelay", at: now)
                }
            }
            let tier: DelayTier = newDelay < cooldown.criticalMinimumDelay ? .critical : .standard
            return .loosening(tier: tier, mutation: .setUnifiedCooldownDelay(newDelay))

        case let .setPermitDirectTightening(allow):
            if allow == cooldown.permitDirectTightening {
                return .noOp
            }
            if !allow || !configuration.hasActiveRestrictions {
                let summary = allow
                    ? "Permitted immediate tightening changes without cooldown"
                    : "Enabled strict mode: all tightening changes require Cooldown"
                return .immediate(summary: summary) {
                    $0.cooldown.setPermitDirectTightening(allow)
                    $0.cancelPendingChanges(matchingKey: "cooldown.permitDirectTightening", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .setPermitDirectTightening(true))

        case let .setPasscode(newPasscode, currentPasscode):
            let newDigest = try PasscodeDigest.create(passcode: newPasscode)
            if let existingDigest = passcodeDigest {
                if let currentPasscode {
                    guard existingDigest.verify(passcode: currentPasscode) else {
                        recordAudit(
                            kind: .overrideFailedInvalidPasscode,
                            tier: .critical,
                            summary: "Rejected invalid passcode during passcode update",
                            at: now
                        )
                        throw PolicyError.invalidPasscode
                    }
                    return .immediate(summary: "Updated SHA-256 emergency override passcode") {
                        $0.passcodeDigest = newDigest
                        $0.cancelPendingChanges(matchingKey: "passcode.set", at: now)
                        $0.cancelPendingChanges(matchingKey: "passcode.clear", at: now)
                    }
                }
                return .loosening(tier: .critical, mutation: .setPasscodeDigest(newDigest))
            } else {
                if !configuration.hasActiveRestrictions {
                    return .immediate(summary: "Configured SHA-256 emergency override passcode") {
                        $0.passcodeDigest = newDigest
                    }
                }
                return .loosening(tier: .critical, mutation: .setPasscodeDigest(newDigest))
            }

        case let .clearPasscode(currentPasscode):
            guard let existingDigest = passcodeDigest else {
                return .noOp
            }
            if let currentPasscode {
                guard existingDigest.verify(passcode: currentPasscode) else {
                    recordAudit(
                        kind: .overrideFailedInvalidPasscode,
                        tier: .critical,
                        summary: "Rejected invalid passcode during passcode removal",
                        at: now
                    )
                    throw PolicyError.invalidPasscode
                }
                return .immediate(summary: "Removed SHA-256 emergency override passcode") {
                    $0.passcodeDigest = nil
                    $0.cancelPendingChanges(matchingKey: "passcode.set", at: now)
                    $0.cancelPendingChanges(matchingKey: "passcode.clear", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .clearPasscodeDigest)

        case let .setDNSProtectionBundle(enabled):
            if enabled {
                let previousMode = configuration.dns.firewallMode
                let targetMode: FirewallMode = previousMode.strictnessRank >= FirewallMode.strictAntiBypass.strictnessRank
                    ? previousMode
                    : .strictAntiBypass
                let alreadyFull = configuration.dns.enforcementEnabled
                    && configuration.dns.pfPortBlockEnabled
                    && configuration.dns.blockQUICAndDoHBypassIPs
                    && configuration.dns.firewallMode == targetMode
                    && !configuration.dns.allowQUICCompatibilityOptOut
                if alreadyFull {
                    return .noOp
                }
                let summary: String
                if configuration.dns.enforcementEnabled
                    && configuration.dns.pfPortBlockEnabled
                    && configuration.dns.blockQUICAndDoHBypassIPs
                    && configuration.dns.firewallMode == targetMode
                    && configuration.dns.allowQUICCompatibilityOptOut
                {
                    summary = "Restored full DNS anti-bypass (re-blocked QUIC / HTTP3)"
                } else {
                    summary = "Enabled DNS filtering and full anti-bypass"
                }
                return .immediate(summary: summary) {
                    $0.configuration.dns.enforcementEnabled = true
                    $0.configuration.dns.pfPortBlockEnabled = true
                    $0.configuration.dns.blockQUICAndDoHBypassIPs = true
                    $0.configuration.dns.firewallMode = targetMode
                    $0.configuration.dns.allowQUICCompatibilityOptOut = false
                    $0.cancelPendingChanges(matchingKey: "dns.bundle", at: now)
                    $0.cancelPendingChanges(matchingKey: "dns.enforcement", at: now)
                    $0.cancelPendingChanges(matchingKey: "dns.pfPortBlock", at: now)
                    $0.cancelPendingChanges(matchingKey: "dns.blockQUICAndDoH", at: now)
                    $0.cancelPendingChanges(matchingKey: "dns.allowQUICOptOut", at: now)
                    if previousMode == .standard {
                        $0.cancelPendingChanges(matchingKey: "dns.firewallMode", at: now)
                    }
                }
            }

            let alreadyOff = !configuration.dns.enforcementEnabled
                && !configuration.dns.pfPortBlockEnabled
                && !configuration.dns.blockQUICAndDoHBypassIPs
                && configuration.dns.firewallMode == .standard
                && !configuration.dns.allowQUICCompatibilityOptOut
            if alreadyOff {
                return .noOp
            }
            let includesEmergencyLockdown = configuration.dns.isEmergencyLockdownActive
            return .loosening(
                tier: .critical,
                mutation: .setDNSProtectionBundle(
                    enabled: false,
                    includesEmergencyLockdown: includesEmergencyLockdown
                )
            )

        case let .setDNSEnforcement(enabled):
            return evaluateBooleanShield(
                current: configuration.dns.enforcementEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled DNS enforcement",
                mutation: .setDNSEnforcement(enabled)
            ) {
                $0.configuration.dns.enforcementEnabled = enabled
                $0.cancelPendingChanges(matchingKey: "dns.enforcement", at: now)
            }

        case let .setDNSProvider(provider):
            try provider.validate()
            if configuration.dns.provider == provider {
                return .noOp
            }
            if !configuration.dns.enforcementEnabled {
                return .immediate(summary: "Selected DNS provider \(provider.displayName)") {
                    $0.configuration.dns.provider = provider
                }
            }
            return .loosening(tier: .critical, mutation: .setDNSProvider(provider))

        case let .setPFPortBlock(enabled):
            return evaluateBooleanShield(
                current: configuration.dns.pfPortBlockEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled port 53/853 block",
                mutation: .setPFPortBlock(enabled)
            ) { $0.configuration.dns.pfPortBlockEnabled = enabled }

        case let .setCaptivePortalBypassAllowed(allowed):
            return evaluateBooleanShield(
                current: configuration.dns.captivePortalBypassAllowed,
                target: allowed,
                tightenIsTrue: false,
                tier: .critical,
                immediateSummary: "Disallowed captive portal bypass",
                mutation: .setCaptivePortalBypassAllowed(allowed)
            ) { $0.configuration.dns.captivePortalBypassAllowed = allowed }

        case let .setFirewallMode(mode):
            let current = configuration.dns.firewallMode
            if current == mode {
                return .noOp
            }
            if mode.strictnessRank > current.strictnessRank {
                return .immediate(summary: "Tightened firewall mode to \(mode.displayName)") {
                    $0.configuration.dns.firewallMode = mode
                    $0.cancelPendingChanges(matchingKey: "dns.firewallMode", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .setFirewallMode(mode))

        case let .setBlockQUICAndDoHBypassIPs(enabled):
            return evaluateBooleanShield(
                current: configuration.dns.blockQUICAndDoHBypassIPs,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled QUIC & rogue DoH IP blocking",
                mutation: .setBlockQUICAndDoHBypassIPs(enabled)
            ) {
                $0.configuration.dns.blockQUICAndDoHBypassIPs = enabled
                $0.cancelPendingChanges(matchingKey: "dns.blockQUICAndDoH", at: now)
            }

        case let .setBlockVPNDatacenterIPRanges(enabled):
            return evaluateBooleanShield(
                current: configuration.dns.blockVPNDatacenterIPRanges,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled commercial VPN & datacenter IP-range blocking (PF)",
                mutation: .setBlockVPNDatacenterIPRanges(enabled)
            ) {
                $0.configuration.dns.blockVPNDatacenterIPRanges = enabled
                $0.cancelPendingChanges(matchingKey: "dns.blockVPNDatacenterIPRanges", at: now)
            }

        case let .setAllowQUICCompatibilityOptOut(allowed):
            return evaluateBooleanShield(
                current: configuration.dns.allowQUICCompatibilityOptOut,
                target: allowed,
                tightenIsTrue: false,
                tier: .critical,
                immediateSummary: "Blocked QUIC / HTTP3 bypasses",
                mutation: .setAllowQUICCompatibilityOptOut(allowed)
            ) {
                $0.configuration.dns.allowQUICCompatibilityOptOut = allowed
                $0.cancelPendingChanges(matchingKey: "dns.allowQUICOptOut", at: now)
            }

        case let .addAllowedDomains(rawDomains):
            let tokens = Self.normalizeLowercaseDomains(rawDomains)
            let additions = tokens.subtracting(configuration.dns.allowedDomains).sorted()
            guard !additions.isEmpty else { return .noOp }
            if configuration.dns.firewallMode == .allowlistOnly || configuration.browserHardening.textOnlyNoImagesMode {
                return .loosening(tier: .critical, mutation: .addAllowedDomains(additions))
            }
            return .immediate(summary: "Added allowed domains: \(additions.joined(separator: ", "))") {
                $0.configuration.dns.allowedDomains.formUnion(additions)
            }

        case let .removeAllowedDomains(rawDomains):
            let tokens = Self.normalizeLowercaseDomains(rawDomains)
            let removals = tokens.intersection(configuration.dns.allowedDomains)
            guard !removals.isEmpty else { return .noOp }
            return .immediate(summary: "Removed allowed domains: \(removals.sorted().joined(separator: ", "))") {
                $0.configuration.dns.allowedDomains.subtract(removals)
            }

        case let .addBlockedDomains(rawDomains):
            let tokens = Self.normalizeLowercaseDomains(rawDomains)
            let additions = tokens.subtracting(configuration.webFilter.blockedDomains)
            guard !additions.isEmpty else { return .noOp }
            return .immediate(summary: "Blocked domains: \(additions.sorted().joined(separator: ", "))") {
                $0.configuration.webFilter.blockedDomains.formUnion(additions)
                $0.configuration.browserHardening.managedBrowsersEnabled = true
            }

        case let .removeBlockedDomains(rawDomains):
            let tokens = Self.normalizeLowercaseDomains(rawDomains)
            let existing = configuration.webFilter.blockedDomains.union(configuration.webFilter.cascadeBlockedSites)
            let removals = tokens.intersection(existing).sorted()
            guard !removals.isEmpty else { return .noOp }
            return .loosening(tier: .standard, mutation: .removeBlockedDomains(removals))

        case let .addCascadeBlockedSites(rawDomains):
            let tokens = Self.normalizeLowercaseDomains(rawDomains).filter { $0 != "*" && !$0.contains(where: \.isWhitespace) }
            let additions = tokens.subtracting(configuration.webFilter.cascadeBlockedSites)
            let directAdditions = tokens.subtracting(configuration.webFilter.blockedDomains)
            guard !additions.isEmpty || !directAdditions.isEmpty else { return .noOp }
            return .immediate(summary: "Cascade-blocked domains: \(tokens.sorted().joined(separator: ", "))") {
                $0.configuration.webFilter.cascadeBlockedSites.formUnion(tokens)
                $0.configuration.webFilter.blockedDomains.formUnion(tokens)
                $0.configuration.browserHardening.managedBrowsersEnabled = true
            }

        case let .removeCascadeBlockedSites(rawDomains):
            let tokens = Self.normalizeLowercaseDomains(rawDomains).filter { $0 != "*" }
            let removals = tokens.intersection(configuration.webFilter.cascadeBlockedSites).sorted()
            guard !removals.isEmpty else { return .noOp }
            return .loosening(tier: .standard, mutation: .removeCascadeBlockedSites(removals))

        case let .addAllowedWebPatterns(rawPatterns):
            let tokens = Self.normalizeWebPatterns(rawPatterns)
            let additions = tokens.subtracting(configuration.webFilter.allowedWebPatterns).sorted()
            guard !additions.isEmpty else { return .noOp }
            if configuration.webFilter.hasActiveRestrictions {
                return .loosening(tier: .standard, mutation: .addAllowedWebPatterns(additions))
            }
            return .immediate(summary: "Added website/path exceptions: \(additions.joined(separator: ", "))") {
                $0.configuration.webFilter.allowedWebPatterns.formUnion(additions)
                $0.configuration.browserHardening.managedBrowsersEnabled = true
            }

        case let .removeAllowedWebPatterns(rawPatterns):
            let tokens = Self.normalizeWebPatterns(rawPatterns)
            let removals = tokens.intersection(configuration.webFilter.allowedWebPatterns)
            guard !removals.isEmpty else { return .noOp }
            return .immediate(summary: "Removed website/path exceptions: \(removals.sorted().joined(separator: ", "))") {
                $0.configuration.webFilter.allowedWebPatterns.subtract(removals)
                $0.configuration.webFilter.keywordScannedAllowedPatterns.subtract(removals)
            }

        case let .addBlockedKeywords(rawKeywords):
            let tokens = Self.normalizeLowercaseTokens(rawKeywords).filter { $0.count >= 3 }
            let additions = tokens.subtracting(configuration.webFilter.blockedKeywords)
            guard !additions.isEmpty else { return .noOp }
            return .immediate(summary: "Blocked keywords: \(additions.sorted().joined(separator: ", "))") {
                $0.configuration.webFilter.blockedKeywords.formUnion(additions)
            }

        case let .removeBlockedKeywords(rawKeywords):
            let tokens = Self.normalizeLowercaseTokens(rawKeywords)
            let removals = tokens.intersection(configuration.webFilter.blockedKeywords).sorted()
            guard !removals.isEmpty else { return .noOp }
            return .loosening(tier: .standard, mutation: .removeBlockedKeywords(removals))

        case let .addIgnoredKeywords(rawKeywords):
            let tokens = Self.normalizeLowercaseTokens(rawKeywords)
            let additions = tokens.subtracting(configuration.webFilter.ignoredKeywords).sorted()
            guard !additions.isEmpty else { return .noOp }
            if !configuration.webFilter.blockedKeywords.isEmpty || configuration.remoteLists.hasActiveRestrictions {
                return .loosening(tier: .standard, mutation: .addIgnoredKeywords(additions))
            }
            return .immediate(summary: "Ignored keywords: \(additions.joined(separator: ", "))") {
                $0.configuration.webFilter.ignoredKeywords.formUnion(additions)
            }

        case let .removeIgnoredKeywords(rawKeywords):
            let tokens = Self.normalizeLowercaseTokens(rawKeywords)
            let removals = tokens.intersection(configuration.webFilter.ignoredKeywords)
            guard !removals.isEmpty else { return .noOp }
            return .immediate(summary: "Removed ignored keywords: \(removals.sorted().joined(separator: ", "))") {
                $0.configuration.webFilter.ignoredKeywords.subtract(removals)
            }

        case let .setContextBrainEnabled(enabled):
            return evaluateBooleanShield(
                current: configuration.webFilter.contextBrainEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Enabled local Context Brain",
                mutation: .setContextBrainEnabled(enabled)
            ) { $0.configuration.webFilter.contextBrainEnabled = enabled }

        case let .addBrainStrictTopics(rawTopics):
            let cleaned = Self.normalizeBrainEntries(rawTopics, maxLen: 80, maxCount: 30)
            let additions = cleaned.subtracting(configuration.webFilter.brainStrictTopics).sorted()
            guard !additions.isEmpty else { return .noOp }
            return .immediate(summary: "Added strict brain topic(s): \(additions.joined(separator: ", "))") {
                let merged = Self.normalizeBrainEntries(
                    Array($0.configuration.webFilter.brainStrictTopics) + additions,
                    maxLen: 80,
                    maxCount: 30
                )
                $0.configuration.webFilter.brainStrictTopics = merged
            }

        case let .removeBrainStrictTopics(rawTopics):
            let cleaned = Self.normalizeBrainEntries(rawTopics, maxLen: 80, maxCount: 30)
            let removals = cleaned.intersection(configuration.webFilter.brainStrictTopics).sorted()
            guard !removals.isEmpty else { return .noOp }
            return .loosening(tier: .standard, mutation: .removeBrainStrictTopics(removals))

        case let .addBrainAllowedContextNotes(rawNotes):
            let cleaned = Self.normalizeBrainEntries(rawNotes, maxLen: 100, maxCount: 20)
            let additions = cleaned.subtracting(configuration.webFilter.brainAllowedContextNotes).sorted()
            guard !additions.isEmpty else { return .noOp }
            if !configuration.webFilter.blockedKeywords.isEmpty || configuration.remoteLists.hasActiveRestrictions {
                return .loosening(tier: .standard, mutation: .addBrainAllowedContextNotes(additions))
            }
            return .immediate(summary: "Added brain context note(s): \(additions.joined(separator: ", "))") {
                let merged = Self.normalizeBrainEntries(
                    Array($0.configuration.webFilter.brainAllowedContextNotes) + additions,
                    maxLen: 100,
                    maxCount: 20
                )
                $0.configuration.webFilter.brainAllowedContextNotes = merged
            }

        case let .removeBrainAllowedContextNotes(rawNotes):
            let cleaned = Self.normalizeBrainEntries(rawNotes, maxLen: 100, maxCount: 20)
            let removals = cleaned.intersection(configuration.webFilter.brainAllowedContextNotes).sorted()
            guard !removals.isEmpty else { return .noOp }
            return .immediate(summary: "Removed brain context note(s): \(removals.joined(separator: ", "))") {
                $0.configuration.webFilter.brainAllowedContextNotes.subtract(removals)
            }

        case let .setAllowlistExemptsKeywords(exempts):
            return evaluateBooleanShield(
                current: configuration.webFilter.allowlistExemptsKeywords,
                target: exempts,
                tightenIsTrue: false,
                tier: .standard,
                immediateSummary: "Required keyword checks even on allowed pages",
                mutation: .setAllowlistExemptsKeywords(exempts)
            ) { $0.configuration.webFilter.allowlistExemptsKeywords = exempts }

        case let .setAutoTrustSafeAppleApps(enabled):
            guard configuration.webFilter.autoTrustSafeAppleApps != enabled else { return .noOp }
            if !enabled {
                return .immediate(summary: "Disabled auto-trust for safe Apple apps in keyword scanning") {
                    $0.configuration.webFilter.autoTrustSafeAppleApps = false
                }
            }
            if !configuration.webFilter.blockedKeywords.isEmpty
                || configuration.remoteLists.hasActiveRestrictions
                || configuration.webFilter.contextBrainEnabled
            {
                return .loosening(tier: .standard, mutation: .setAutoTrustSafeAppleApps(true))
            }
            return .immediate(summary: "Auto-trusted verified safe Apple apps for keyword scanning") {
                $0.configuration.webFilter.autoTrustSafeAppleApps = true
            }

        case let .setAutoTrustedAppleAppExcluded(bundleID, excluded):
            let lower = bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers.contains(lower) else { return .noOp }
            let alreadyExcluded = configuration.webFilter.excludedAutoTrustedAppleBundleIDs.contains { $0.lowercased() == lower }
            guard alreadyExcluded != excluded else { return .noOp }
            let name = WebFilterPolicy.autoTrustedSafeAppleAppCatalog.first(where: { $0.bundleIdentifier.lowercased() == lower })?.displayName ?? lower
            if excluded {
                return .immediate(summary: "Enabled keyword scanning for Apple app '\(name)'") {
                    $0.configuration.webFilter.excludedAutoTrustedAppleBundleIDs.insert(lower)
                    $0.cancelPendingChanges(matchingKey: "webFilter.appleAppExcluded:\(lower)", at: now)
                }
            }
            if configuration.webFilter.autoTrustSafeAppleApps
                && (!configuration.webFilter.blockedKeywords.isEmpty
                    || configuration.remoteLists.hasActiveRestrictions
                    || configuration.webFilter.contextBrainEnabled)
            {
                return .loosening(tier: .standard, mutation: .setAutoTrustedAppleAppExcluded(bundleID: lower, excluded: false))
            }
            return .immediate(summary: "Exempted Apple app '\(name)' from keyword scanning") {
                $0.configuration.webFilter.excludedAutoTrustedAppleBundleIDs.remove(lower)
            }

        case let .addTrustedScannerApps(rawApps):
            let tokens = Self.normalizeTrimmedTokens(rawApps)
            let filtered = Set(tokens.filter { !WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier($0) })
            let additions = filtered.subtracting(configuration.webFilter.trustedScannerAppBundleIdentifiers).sorted()
            guard !additions.isEmpty else { return .noOp }
            if !configuration.webFilter.blockedKeywords.isEmpty
                || configuration.remoteLists.hasActiveRestrictions
                || configuration.webFilter.contextBrainEnabled
            {
                return .loosening(tier: .standard, mutation: .addTrustedScannerApps(additions))
            }
            return .immediate(summary: "Trusted scanner apps: \(additions.joined(separator: ", "))") {
                $0.configuration.webFilter.trustedScannerAppBundleIdentifiers.formUnion(additions)
            }

        case let .removeTrustedScannerApps(rawApps):
            let tokens = Self.normalizeTrimmedTokens(rawApps)
            let removals = tokens.intersection(configuration.webFilter.trustedScannerAppBundleIdentifiers)
            guard !removals.isEmpty else { return .noOp }
            return .immediate(summary: "Removed scanner trust for: \(removals.sorted().joined(separator: ", "))") {
                $0.configuration.webFilter.trustedScannerAppBundleIdentifiers.subtract(removals)
            }

        case let .addExtraScannedApps(rawApps):
            let tokens = Self.normalizeTrimmedTokens(rawApps)
            let additions = tokens.subtracting(configuration.webFilter.extraScannedAppIdentifiers).sorted()
            guard !additions.isEmpty else { return .noOp }
            return .immediate(summary: "Added extra apps to keyword scanning: \(additions.joined(separator: ", "))") {
                $0.configuration.webFilter.extraScannedAppIdentifiers.formUnion(additions)
                $0.cancelPendingChanges(matchingKey: "web.removeExtraScanned:\(additions.joined(separator: ","))", at: now)
            }

        case let .removeExtraScannedApps(rawApps):
            let tokens = Self.normalizeTrimmedTokens(rawApps)
            let removals = tokens.intersection(configuration.webFilter.extraScannedAppIdentifiers).sorted()
            guard !removals.isEmpty else { return .noOp }
            if !configuration.webFilter.blockedKeywords.isEmpty
                || configuration.remoteLists.hasActiveRestrictions
                || configuration.webFilter.contextBrainEnabled
            {
                return .loosening(tier: .standard, mutation: .removeExtraScannedApps(removals))
            }
            return .immediate(summary: "Removed extra keyword scanning for: \(removals.joined(separator: ", "))") {
                $0.configuration.webFilter.extraScannedAppIdentifiers.subtract(removals)
            }

        case let .addTrustedScannerBinaries(rawRules):
            let validRules = rawRules.filter { rule in
                guard rule.canonicalPath.hasPrefix("/"),
                      !rule.isUnsafeUnsignedTempPath,
                      !WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier(rule.displayName),
                      !WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier(URL(fileURLWithPath: rule.canonicalPath).lastPathComponent)
                else { return false }
                return true
            }
            let existingPaths = Set(configuration.webFilter.trustedScannerBinaryRules.map(\.canonicalPath))
            let additions = validRules.filter { !existingPaths.contains($0.canonicalPath) }
                .sorted { $0.canonicalPath < $1.canonicalPath }
            guard !additions.isEmpty else { return .noOp }
            if !configuration.webFilter.blockedKeywords.isEmpty
                || configuration.remoteLists.hasActiveRestrictions
                || configuration.webFilter.contextBrainEnabled
            {
                return .loosening(tier: .standard, mutation: .addTrustedScannerBinaries(additions))
            }
            return .immediate(summary: "Exempted verified binaries: \(additions.map(\.displayName).joined(separator: ", "))") {
                $0.configuration.webFilter.trustedScannerBinaryRules.formUnion(additions)
            }

        case let .removeTrustedScannerBinaries(rawPaths):
            let normalizedPaths = Set(rawPaths.map { URL(fileURLWithPath: $0).standardizedFileURL.path })
            let kept = configuration.webFilter.trustedScannerBinaryRules.filter { !normalizedPaths.contains($0.canonicalPath) }
            guard kept.count != configuration.webFilter.trustedScannerBinaryRules.count else { return .noOp }
            return .immediate(summary: "Removed scanner trust for \(configuration.webFilter.trustedScannerBinaryRules.count - kept.count) binary rule(s)") {
                $0.configuration.webFilter.trustedScannerBinaryRules = kept
            }

        case let .setSafeSearchEnforced(enabled):
            return evaluateBooleanShield(
                current: configuration.webFilter.safeSearchEnforced,
                target: enabled,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Enabled SafeSearch enforcement",
                mutation: .setSafeSearchEnforced(enabled)
            ) {
                $0.configuration.webFilter.safeSearchEnforced = enabled
                if enabled {
                    $0.configuration.browserHardening.managedBrowsersEnabled = true
                }
            }

        case let .setHostsProtectionEnabled(enabled):
            return evaluateBooleanShield(
                current: configuration.webFilter.hostsProtectionEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled system-wide domain blocking",
                mutation: .setHostsProtectionEnabled(enabled)
            ) { $0.configuration.webFilter.hostsProtectionEnabled = enabled }

        case let .setCategoryPack(pack, enabled):
            let currentlyEnabled = configuration.webFilter.enabledCategoryPacks.contains(pack)
            if currentlyEnabled == enabled {
                return .noOp
            }
            if enabled {
                return .immediate(summary: "Enabled \(pack.displayName) blocklist pack") {
                    $0.configuration.webFilter.enabledCategoryPacks.insert(pack)
                    $0.cancelPendingChanges(matchingKey: "web.categoryPack:\(pack.rawValue)", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setCategoryPack(pack, enabled: false))

        case let .setMixedServiceBlock(service, scope):
            let current = configuration.webFilter.mixedServiceScope(for: service)
            if current == scope {
                return .noOp
            }
            let isTightening: Bool
            switch (current, scope) {
            case (.none, .some):
                isTightening = true
            case (.some, .none):
                isTightening = false
            case let (.some(old), .some(new)):
                isTightening = new.covers(old)
            case (.none, .none):
                return .noOp
            }
            if isTightening, let scope {
                return .immediate(summary: "Blocked \(service.displayName) (\(scope.displayName))") {
                    $0.configuration.webFilter.setMixedServiceScope(scope, for: service)
                    $0.cancelPendingChanges(matchingKey: "web.mixedService:\(service.rawValue)", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setMixedServiceBlock(service, scope: scope))

        case let .setServiceBlock(serviceID, scope):
            let normalizedID = serviceID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard let item = ServiceCatalog.service(id: normalizedID) else {
                return .noOp
            }
            let effectiveScope = scope.map { requested in
                item.supportsAppScope ? requested : .webOnly
            }
            let current = configuration.webFilter.effectiveServiceScope(for: item)
            if current == effectiveScope {
                return .noOp
            }
            let isTightening: Bool
            switch (current, effectiveScope) {
            case (.none, .some):
                isTightening = true
            case (.some, .none):
                isTightening = false
            case let (.some(old), .some(new)):
                isTightening = new.covers(old)
            case (.none, .none):
                return .noOp
            }
            if isTightening, let effectiveScope {
                return .immediate(summary: "Blocked \(item.name) (\(effectiveScope.displayName))") {
                    $0.configuration.webFilter.serviceBlocks[item.id] = effectiveScope
                    if let legacyMixed = item.legacyMixedService {
                        $0.configuration.webFilter.setMixedServiceScope(effectiveScope, for: legacyMixed)
                    }
                    $0.cancelPendingChanges(matchingKey: "web.service:\(item.id)", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setServiceBlock(serviceID: item.id, scope: effectiveScope))

        case let .setServiceCategory(category, enabled):
            let items = ServiceCatalog.services(in: category)
            guard !items.isEmpty else { return .noOp }
            if enabled {
                let needsChange = items.contains { item in
                    let desired: MixedServiceScope = item.supportsAppScope ? .appAndWeb : .webOnly
                    guard let current = configuration.webFilter.effectiveServiceScope(for: item) else { return true }
                    return current != desired && desired.covers(current)
                }
                guard needsChange else { return .noOp }
                return .immediate(summary: "Blocked all \(category.displayName) services") {
                    for item in items {
                        let desired: MixedServiceScope = item.supportsAppScope ? .appAndWeb : .webOnly
                        let existing = $0.configuration.webFilter.effectiveServiceScope(for: item)
                        if let existing, existing.covers(desired) {
                            $0.configuration.webFilter.serviceBlocks[item.id] = existing
                        } else {
                            $0.configuration.webFilter.serviceBlocks[item.id] = desired
                            if let legacyMixed = item.legacyMixedService {
                                $0.configuration.webFilter.setMixedServiceScope(desired, for: legacyMixed)
                            }
                        }
                    }
                    $0.cancelPendingChanges(matchingKey: "web.serviceCategory:\(category.rawValue)", at: now)
                }
            }
            let hasActive = items.contains { configuration.webFilter.effectiveServiceScope(for: $0) != nil }
                || category.legacyPacks.contains { configuration.webFilter.enabledCategoryPacks.contains($0) }
            guard hasActive else { return .noOp }
            return .loosening(tier: .standard, mutation: .setServiceCategory(category: category, enabled: false))

        case let .setBlockAlternativeMirrors(enabled):
            return evaluateBooleanShield(
                current: configuration.webFilter.blockAlternativeMirrors,
                target: enabled,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Enabled alternative front-end mirror blocking",
                mutation: .setBlockAlternativeMirrors(enabled)
            ) { $0.configuration.webFilter.blockAlternativeMirrors = enabled }

        case let .setAllowedPatternKeywordScan(pattern, scanKeywords):
            let norm = KeywordMatcher.normalizeWebPattern(pattern)
            guard !norm.isEmpty else { return .noOp }
            let currentlyScanned = configuration.webFilter.isAllowedPatternKeywordScanned(norm)
            if currentlyScanned == scanKeywords {
                return .noOp
            }
            if scanKeywords {
                return .immediate(summary: "Kept keyword scanning active on allowed site '\(norm)'") {
                    $0.configuration.webFilter.keywordScannedAllowedPatterns.insert(norm)
                    $0.cancelPendingChanges(matchingKey: "web.allowedKeywordScan:\(norm)", at: now)
                }
            }
            if configuration.webFilter.allowlistExemptsKeywords
                && (!configuration.webFilter.blockedKeywords.isEmpty
                    || configuration.remoteLists.hasActiveRestrictions
                    || configuration.webFilter.contextBrainEnabled)
            {
                return .loosening(tier: .standard, mutation: .setAllowedPatternKeywordScan(pattern: norm, scanKeywords: false))
            }
            return .immediate(summary: "Skipped keyword scanning on allowed site '\(norm)'") {
                $0.configuration.webFilter.keywordScannedAllowedPatterns.remove(norm)
            }

        case let .setKeywordScope(scope):
            let current = configuration.webFilter.keywordScope
            if current == scope {
                return .noOp
            }
            if scope.strictnessRank > current.strictnessRank {
                return .immediate(summary: "Expanded keyword blocking scope to \(scope.displayName)") {
                    $0.configuration.webFilter.keywordScope = scope
                    $0.cancelPendingChanges(matchingKey: "web.keywordScope", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setKeywordScope(scope))

        case let .setScanTypedTextFields(enabled):
            return evaluateBooleanShield(
                current: configuration.webFilter.scanTypedTextFields,
                target: enabled,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Enabled live text-field keyword scanning while typing",
                mutation: .setScanTypedTextFields(enabled)
            ) { $0.configuration.webFilter.scanTypedTextFields = enabled }

        case let .setNonBrowserKeywordAction(action):
            let current = configuration.webFilter.nonBrowserKeywordAction
            if current == action {
                return .noOp
            }
            if action.strictnessRank > current.strictnessRank {
                return .immediate(summary: "Tightened non-browser keyword action to \(action.displayName)") {
                    $0.configuration.webFilter.nonBrowserKeywordAction = action
                    $0.cancelPendingChanges(matchingKey: "web.nonBrowserKeywordAction", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setNonBrowserKeywordAction(action))

        case let .setSearchEngineMode(mode):
            let current = configuration.webFilter.searchEngineMode
            if current == mode {
                return .noOp
            }
            if mode.strictnessRank > current.strictnessRank {
                return .immediate(summary: "Tightened Search Engine control to \(mode.displayName)") {
                    $0.configuration.webFilter.searchEngineMode = mode
                    if mode != .unrestricted {
                        $0.configuration.browserHardening.managedBrowsersEnabled = true
                    }
                    $0.cancelPendingChanges(matchingKey: "web.searchEngineMode", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setSearchEngineMode(mode))

        case let .setApprovedSearchEngines(rawIDs):
            let cleaned = Self.normalizeLowercaseTokens(Array(rawIDs))
            let current = configuration.webFilter.approvedSearchEngineIDs
            if cleaned == current {
                return .noOp
            }
            let added = !cleaned.subtracting(current).isEmpty
            if added && configuration.webFilter.searchEngineMode == .strictAllowlist {
                return .loosening(tier: .standard, mutation: .setApprovedSearchEngines(cleaned))
            }
            return .immediate(summary: "Restricted approved search engines to \(cleaned.sorted().joined(separator: ", "))") {
                $0.configuration.webFilter.approvedSearchEngineIDs = cleaned
                $0.cancelPendingChanges(matchingKey: "web.approvedSearchEngines", at: now)
            }

        case let .setRemoteListsEnabled(enabled):
            return evaluateBooleanShield(
                current: configuration.remoteLists.enabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled GitLab remote blocklist auto-sync",
                mutation: .setRemoteListsEnabled(enabled)
            ) { $0.configuration.remoteLists.enabled = enabled }

        case let .setRemoteListsBaseURL(rawURL):
            let validated = try RemoteBlocklistsPolicy.validateHTTPSBaseURL(rawURL)
            if validated == configuration.remoteLists.baseURL {
                return .noOp
            }
            if configuration.remoteLists.enabled {
                return .loosening(tier: .critical, mutation: .setRemoteListsBaseURL(validated))
            }
            return .immediate(summary: "Updated remote blocklist base URL to \(validated)") {
                $0.configuration.remoteLists.baseURL = validated
                $0.cancelPendingChanges(matchingKey: "remoteLists.baseURL", at: now)
            }

        case let .setRemoteAutoSync(enabled, intervalHours):
            let clamped = max(1, min(168, intervalHours))
            let currentEnabled = configuration.remoteLists.autoSyncEnabled
            let currentHours = configuration.remoteLists.autoSyncIntervalHours
            if currentEnabled == enabled && currentHours == clamped {
                return .noOp
            }
            let loosening = configuration.remoteLists.enabled && (!enabled || (currentEnabled && clamped > currentHours))
            if loosening {
                return .loosening(tier: .critical, mutation: .setRemoteAutoSync(enabled: enabled, intervalHours: clamped))
            }
            return .immediate(summary: enabled ? "Enabled remote feed auto-refresh every \(clamped)h" : "Updated remote feed auto-sync") {
                $0.configuration.remoteLists.autoSyncEnabled = enabled
                $0.configuration.remoteLists.autoSyncIntervalHours = clamped
                $0.cancelPendingChanges(matchingKey: "remoteLists.autoSync", at: now)
            }

        case let .setRemoteFeedGroup(group, enabled):
            let currentlyEnabled = configuration.remoteLists.isGroupEnabled(group)
            if currentlyEnabled == enabled {
                return .noOp
            }
            if enabled || !configuration.remoteLists.enabled {
                return .immediate(summary: enabled ? "Enabled remote feed: \(group.displayName)" : "Configured remote feed: \(group.displayName) off") {
                    $0.configuration.remoteLists.setGroup(group, enabled: enabled)
                    $0.cancelPendingChanges(matchingKey: "remoteLists.group:\(group.rawValue)", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .setRemoteFeedGroup(group, enabled: false))

        case let .setRemoteSearchEngineFeedMode(mode):
            let current = configuration.remoteLists.searchEngineFeedMode
            if current == mode {
                return .noOp
            }
            if mode.strictnessRank > current.strictnessRank || !configuration.remoteLists.enabled {
                return .immediate(summary: "Updated remote search-engine feed to \(mode.displayName)") {
                    $0.configuration.remoteLists.searchEngineFeedMode = mode
                    $0.cancelPendingChanges(matchingKey: "remoteLists.searchEngineMode", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .setRemoteSearchEngineFeedMode(mode))

        case let .setCommunityBlocklistFeed(feed, enabled):
            guard feed.isCommunityDNSFeed else { return .noOp }
            let currentlyEnabled = configuration.remoteLists.enabledCommunityFeeds.contains(feed)
            if currentlyEnabled == enabled {
                return .noOp
            }
            if enabled {
                return .immediate(summary: "Enabled community DNS list: \(feed.communityDisplayName)") {
                    $0.configuration.remoteLists.enabledCommunityFeeds.insert(feed)
                    $0.cancelPendingChanges(matchingKey: "remoteLists.community:\(feed.rawValue)", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setCommunityBlocklistFeed(feed, enabled: false))

        case let .addCustomBlocklistSubscription(sub):
            let validatedURL = try RemoteBlocklistsPolicy.validateCustomSubscriptionURL(sub.url)
            let trimmedName = String(sub.name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(80))
            guard !trimmedName.isEmpty else {
                throw PolicyError.invalidRemoteFeedURL("Custom blocklist subscription requires a non-empty name.")
            }
            if let existingIndex = configuration.remoteLists.customSubscriptions.firstIndex(where: {
                $0.url.caseInsensitiveCompare(validatedURL) == .orderedSame
            }) {
                let existing = configuration.remoteLists.customSubscriptions[existingIndex]
                if !existing.enabled && sub.enabled {
                    return .immediate(summary: "Enabled custom blocklist: \(existing.name)") {
                        if let idx = $0.configuration.remoteLists.customSubscriptions.firstIndex(where: { $0.id == existing.id }) {
                            $0.configuration.remoteLists.customSubscriptions[idx].enabled = true
                        }
                        $0.cancelPendingChanges(matchingKey: "remoteLists.custom.enabled:\(existing.id)", at: now)
                        $0.cancelPendingChanges(matchingKey: "remoteLists.custom.remove:\(existing.id)", at: now)
                    }
                }
                return .noOp
            }
            guard configuration.remoteLists.customSubscriptions.count < RemoteBlocklistsPolicy.maxCustomSubscriptions else {
                throw PolicyError.invalidRemoteFeedURL("Maximum of \(RemoteBlocklistsPolicy.maxCustomSubscriptions) custom blocklist subscriptions reached.")
            }
            let sanitized = CustomBlocklistSubscription(
                id: sub.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? UUID().uuidString.lowercased() : sub.id,
                name: trimmedName,
                url: validatedURL,
                kind: sub.kind,
                enabled: sub.enabled,
                addedAt: sub.addedAt
            )
            return .immediate(summary: "Added custom blocklist: \(sanitized.name)") {
                $0.configuration.remoteLists.customSubscriptions.append(sanitized)
                $0.cancelPendingChanges(matchingKey: "remoteLists.custom.enabled:\(sanitized.id)", at: now)
                $0.cancelPendingChanges(matchingKey: "remoteLists.custom.remove:\(sanitized.id)", at: now)
            }

        case let .setCustomBlocklistSubscriptionEnabled(id, enabled):
            guard let sub = configuration.remoteLists.customSubscriptions.first(where: { $0.id == id }) else {
                return .noOp
            }
            if sub.enabled == enabled {
                return .noOp
            }
            if enabled {
                return .immediate(summary: "Enabled custom blocklist: \(sub.name)") {
                    if let idx = $0.configuration.remoteLists.customSubscriptions.firstIndex(where: { $0.id == id }) {
                        $0.configuration.remoteLists.customSubscriptions[idx].enabled = true
                    }
                    $0.cancelPendingChanges(matchingKey: "remoteLists.custom.enabled:\(id)", at: now)
                    $0.cancelPendingChanges(matchingKey: "remoteLists.custom.remove:\(id)", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .setCustomBlocklistSubscriptionEnabled(id: id, enabled: false))

        case let .removeCustomBlocklistSubscription(id):
            guard let sub = configuration.remoteLists.customSubscriptions.first(where: { $0.id == id }) else {
                return .noOp
            }
            if !sub.enabled {
                return .immediate(summary: "Removed disabled custom blocklist: \(sub.name)") {
                    $0.configuration.remoteLists.customSubscriptions.removeAll { $0.id == id }
                    $0.cancelPendingChanges(matchingKey: "remoteLists.custom.enabled:\(id)", at: now)
                    $0.cancelPendingChanges(matchingKey: "remoteLists.custom.remove:\(id)", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .removeCustomBlocklistSubscription(id: id))

        case let .setBrowserProtectionLevel(level):
            let bh = configuration.browserHardening
            switch level {
            case .strict:
                if bh.isFullStrictProtectionActive {
                    return .noOp
                }
                return .immediate(summary: "Enabled Strict browser protection") {
                    $0.applyBrowserProtectionLevel(.strict, at: now)
                }

            case .standard:
                let hasStrictExtras = bh.disableHistoryDeletion || bh.disableDeveloperTools || bh.blockInstallerDownloads
                if !hasStrictExtras {
                    if bh.isFullStandardProtectionActive {
                        return .noOp
                    }
                    return .immediate(summary: "Enabled Standard browser protection") {
                        $0.applyBrowserProtectionLevel(.standard, at: now)
                    }
                }
                let tier: DelayTier = bh.blockInstallerDownloads ? .critical : .standard
                return .loosening(
                    tier: tier,
                    mutation: .setBrowserProtectionLevel(.standard, includesTextOnly: false)
                )

            case .off:
                if !bh.hasAnyHardeningLockActive {
                    return .noOp
                }
                let tier: DelayTier = bh.hasCriticalHardeningLockActive ? .critical : .standard
                return .loosening(
                    tier: tier,
                    mutation: .setBrowserProtectionLevel(.off, includesTextOnly: bh.textOnlyNoImagesMode)
                )
            }

        case let .setBlockUnmanagedBrowsersBundle(blocked):
            if blocked {
                if configuration.browserHardening.isFullUnmanagedBrowserBlockActive {
                    return .noOp
                }
                return .immediate(summary: "Blocked unmanaged & unknown browsers") {
                    $0.configuration.browserHardening.blockUnmanagedBrowsers = true
                    $0.configuration.browserHardening.autoDetectHeuristicBrowsers = true
                    $0.cancelPendingChanges(matchingKey: "browser.unmanagedBundle", at: now)
                    $0.cancelPendingChanges(matchingKey: "browser.blockUnmanaged", at: now)
                    $0.cancelPendingChanges(matchingKey: "browser.heuristicDetection", at: now)
                }
            }
            if !configuration.browserHardening.hasAnyUnmanagedBrowserBlockActive {
                return .noOp
            }
            return .loosening(tier: .critical, mutation: .setBlockUnmanagedBrowsersBundle(false))

        case let .setManagedBrowsersEnabled(enabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.managedBrowsersEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled managed browser enterprise policies",
                mutation: .setManagedBrowsersEnabled(enabled)
            ) { $0.configuration.browserHardening.managedBrowsersEnabled = enabled }

        case let .setDisableIncognito(disabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.disableIncognito,
                target: disabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Disabled browser Incognito mode",
                mutation: .setDisableIncognito(disabled)
            ) {
                $0.configuration.browserHardening.disableIncognito = disabled
                if disabled { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .setDisableHistoryDeletion(disabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.disableHistoryDeletion,
                target: disabled,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Disabled browser history deletion",
                mutation: .setDisableHistoryDeletion(disabled)
            ) {
                $0.configuration.browserHardening.disableHistoryDeletion = disabled
                if disabled { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .setDisableGuestAndProfileCreation(disabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.disableGuestAndProfileCreation,
                target: disabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Disabled Guest mode & new browser profile creation",
                mutation: .setDisableGuestAndProfileCreation(disabled)
            ) {
                $0.configuration.browserHardening.disableGuestAndProfileCreation = disabled
                if disabled { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .setDisableDeveloperTools(disabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.disableDeveloperTools,
                target: disabled,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Disabled browser Developer Tools",
                mutation: .setDisableDeveloperTools(disabled)
            ) {
                $0.configuration.browserHardening.disableDeveloperTools = disabled
                if disabled { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .setTextOnlyNoImagesMode(enabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.textOnlyNoImagesMode,
                target: enabled,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Enabled Text-Only / No-Images mode",
                mutation: .setTextOnlyNoImagesMode(enabled)
            ) {
                $0.configuration.browserHardening.textOnlyNoImagesMode = enabled
                if enabled { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .addForcedExtensions(rawExtensions):
            let tokens = Self.normalizeTrimmedTokens(rawExtensions)
            let additions = tokens.subtracting(configuration.browserHardening.forceExtensions)
            guard !additions.isEmpty else { return .noOp }
            return .immediate(summary: "Forced browser extensions: \(additions.sorted().joined(separator: ", "))") {
                $0.configuration.browserHardening.forceExtensions.formUnion(additions)
                for token in additions {
                    $0.configuration.browserHardening.forcedExtensionAddedAt[token] = now
                }
                $0.configuration.browserHardening.managedBrowsersEnabled = true
            }

        case let .removeForcedExtensions(rawExtensions):
            let tokens = Self.normalizeTrimmedTokens(rawExtensions)
            let removals = tokens.intersection(configuration.browserHardening.forceExtensions).sorted()
            guard !removals.isEmpty else { return .noOp }
            return .loosening(tier: .standard, mutation: .removeForcedExtensions(removals))

        case let .setForceBrowserDoH(forced):
            return try evaluateAction(.setBrowserDoHMode(forced ? .directProvider : .localProxy), at: now)

        case let .setBrowserDoHMode(targetMode):
            let currentMode = configuration.browserHardening.browserDoHMode
            if currentMode == targetMode {
                return .noOp
            }
            switch (currentMode, targetMode) {
            case (.unlocked, .localProxy), (.directProvider, .localProxy):
                return .immediate(summary: "Routed browser DNS through CoreVeto local proxy") {
                    $0.configuration.browserHardening.browserDoHMode = .localProxy
                    $0.configuration.browserHardening.forceBrowserDoH = false
                    $0.configuration.browserHardening.managedBrowsersEnabled = true
                    $0.cancelPendingChanges(matchingKey: "browser.doh", at: now)
                }
            case (.unlocked, .directProvider):
                return .immediate(summary: "Locked browser DoH directly to DNS provider") {
                    $0.configuration.browserHardening.browserDoHMode = .directProvider
                    $0.configuration.browserHardening.forceBrowserDoH = true
                    $0.configuration.browserHardening.managedBrowsersEnabled = true
                    $0.cancelPendingChanges(matchingKey: "browser.doh", at: now)
                }
            case (.localProxy, .directProvider):
                return .loosening(tier: .standard, mutation: .setBrowserDoHMode(.directProvider))
            case (.localProxy, .unlocked), (.directProvider, .unlocked):
                return .loosening(tier: .critical, mutation: .setBrowserDoHMode(.unlocked))
            case (.localProxy, .localProxy), (.directProvider, .directProvider), (.unlocked, .unlocked):
                return .noOp
            }

        case let .setBlockUnmanagedBrowsers(blocked):
            return evaluateBooleanShield(
                current: configuration.browserHardening.blockUnmanagedBrowsers,
                target: blocked,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled unmanaged browser blocking",
                mutation: .setBlockUnmanagedBrowsers(blocked)
            ) { $0.configuration.browserHardening.blockUnmanagedBrowsers = blocked }

        case let .setAutoDetectHeuristicBrowsers(enabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.autoDetectHeuristicBrowsers,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled automatic browser detection",
                mutation: .setAutoDetectHeuristicBrowsers(enabled)
            ) { $0.configuration.browserHardening.autoDetectHeuristicBrowsers = enabled }

        case let .setAllowSafari(allowed):
            // Blocking Safari is tightening; allowing Safari is critical loosening.
            return evaluateBooleanShield(
                current: configuration.browserHardening.allowSafari,
                target: allowed,
                tightenIsTrue: false,
                tier: .critical,
                immediateSummary: "Blocked Safari (forcing managed browsers only)",
                mutation: .setAllowSafari(allowed)
            ) { $0.configuration.browserHardening.allowSafari = allowed }

        case let .setBlockEmbeddedWebViewApps(blocked):
            return evaluateBooleanShield(
                current: configuration.browserHardening.blockEmbeddedWebViewApps,
                target: blocked,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Blocked unapproved embedded web-engine apps",
                mutation: .setBlockEmbeddedWebViewApps(blocked)
            ) { $0.configuration.browserHardening.blockEmbeddedWebViewApps = blocked }

        case let .addBlockedBrowserNames(rawNames):
            let tokens = Self.normalizeTrimmedTokens(rawNames)
            let additions = tokens.subtracting(configuration.browserHardening.blockedBrowserNames)
            guard !additions.isEmpty else { return .noOp }
            return .immediate(summary: "Added blocked unmanaged browsers: \(additions.sorted().joined(separator: ", "))") {
                $0.configuration.browserHardening.blockedBrowserNames.formUnion(additions)
            }

        case let .removeBlockedBrowserNames(rawNames):
            let tokens = Self.normalizeTrimmedTokens(rawNames)
            let removals = tokens.intersection(configuration.browserHardening.blockedBrowserNames).sorted()
            guard !removals.isEmpty else { return .noOp }
            return .loosening(tier: .critical, mutation: .removeBlockedBrowserNames(removals))

        case let .setBlockInternalBrowserEscapeRoutes(blocked):
            return evaluateBooleanShield(
                current: configuration.browserHardening.blockInternalBrowserEscapeRoutes,
                target: blocked,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Blocked browser extensions/flags/settings escape URLs",
                mutation: .setBlockInternalBrowserEscapeRoutes(blocked)
            ) {
                $0.configuration.browserHardening.blockInternalBrowserEscapeRoutes = blocked
                if blocked { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .setBlockInstallerDownloads(blocked):
            return evaluateBooleanShield(
                current: configuration.browserHardening.blockInstallerDownloads,
                target: blocked,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Blocked .dmg/.pkg installer downloads in managed browsers",
                mutation: .setBlockInstallerDownloads(blocked)
            ) {
                $0.configuration.browserHardening.blockInstallerDownloads = blocked
                if blocked { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .setStrictYouTubeRestrict(strict):
            return evaluateBooleanShield(
                current: configuration.browserHardening.strictYouTubeRestrict,
                target: strict,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Enabled Strict YouTube Restricted Mode",
                mutation: .setStrictYouTubeRestrict(strict)
            ) {
                $0.configuration.browserHardening.strictYouTubeRestrict = strict
                $0.configuration.browserHardening.youtubeMode = strict ? .strict : .moderate
                if strict {
                    $0.configuration.browserHardening.managedBrowsersEnabled = true
                }
            }

        case let .setYouTubeMode(mode):
            let current = configuration.browserHardening.youtubeMode
            if current == mode {
                return .noOp
            }
            if mode.strictnessRank > current.strictnessRank {
                return .immediate(summary: "Set YouTube Restriction Mode to \(mode.displayName)") {
                    $0.configuration.browserHardening.youtubeMode = mode
                    $0.configuration.browserHardening.strictYouTubeRestrict = (mode == .strict)
                    $0.configuration.browserHardening.managedBrowsersEnabled = true
                    $0.cancelPendingChanges(matchingKey: "browser.youtubeMode", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setYouTubeMode(mode))

        case let .setLockSafeSearchURLParameters(locked):
            return evaluateBooleanShield(
                current: configuration.browserHardening.lockSafeSearchURLParameters,
                target: locked,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Locked SafeSearch opt-out URL parameters",
                mutation: .setLockSafeSearchURLParameters(locked)
            ) {
                $0.configuration.browserHardening.lockSafeSearchURLParameters = locked
                if locked { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .setBlockICloudPrivateRelay(blocked):
            return evaluateBooleanShield(
                current: configuration.browserHardening.blockICloudPrivateRelay,
                target: blocked,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Blocked iCloud Private Relay canary domains",
                mutation: .setBlockICloudPrivateRelay(blocked)
            ) { $0.configuration.browserHardening.blockICloudPrivateRelay = blocked }

        case let .setAllowedManagedBrowsers(proposed):
            let current = configuration.browserHardening.allowedManagedBrowsers
            guard proposed != current else { return .noOp }
            let names = proposed.map(\.displayName).sorted().joined(separator: ", ")
            if proposed.isSubset(of: current) {
                let summary = proposed.isEmpty
                    ? "Blocked all managed browsers"
                    : "Restricted managed browsers to: \(names)"
                return .immediate(summary: summary) {
                    $0.configuration.browserHardening.allowedManagedBrowsers = proposed
                }
            }
            if configuration.hasActiveRestrictions {
                return .loosening(tier: .critical, mutation: .setAllowedManagedBrowsers(proposed))
            }
            return .immediate(summary: "Allowed managed browsers: \(names)") {
                $0.configuration.browserHardening.allowedManagedBrowsers = proposed
            }

        case let .setBlockUnapprovedExtensions(blocked):
            return evaluateBooleanShield(
                current: configuration.browserHardening.blockUnapprovedExtensions,
                target: blocked,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Blocked unapproved browser extensions",
                mutation: .setBlockUnapprovedExtensions(blocked)
            ) {
                $0.configuration.browserHardening.blockUnapprovedExtensions = blocked
                if blocked { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .setProtectForcedExtensionSettingsOnDisk(enabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.protectForcedExtensionSettingsOnDisk,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Protected forced browser extension settings on disk",
                mutation: .setProtectForcedExtensionSettingsOnDisk(enabled)
            ) {
                $0.configuration.browserHardening.protectForcedExtensionSettingsOnDisk = enabled
            }

        case let .setLockBrowserProxyDirect(locked):
            return evaluateBooleanShield(
                current: configuration.browserHardening.lockBrowserProxyDirect,
                target: locked,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Locked browser proxy mode to direct (blocks proxy extensions)",
                mutation: .setLockBrowserProxyDirect(locked)
            ) {
                $0.configuration.browserHardening.lockBrowserProxyDirect = locked
                if locked { $0.configuration.browserHardening.managedBrowsersEnabled = true }
            }

        case let .setDistractionRemovalPreset(preset, enabled):
            let current = configuration.browserHardening.distractionRemovalPresets.contains(preset)
            if current == enabled { return .noOp }
            if enabled {
                return .immediate(summary: "Enabled distraction filter: \(preset.displayName)") {
                    $0.configuration.browserHardening.distractionRemovalPresets.insert(preset)
                    $0.configuration.browserHardening.managedBrowsersEnabled = true
                    $0.cancelPendingChanges(matchingKey: "browser.distractionPreset:\(preset.rawValue)", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setDistractionRemovalPreset(preset, enabled: false))

        case let .upsertBrowserMediaRule(rawRule):
            let rule = rawRule.normalized()
            if let existing = configuration.browserHardening.mediaRules.first(where: { $0.id == rule.id }) {
                if existing == rule { return .noOp }
                let tightens: Bool = {
                    if existing.action == .allowMedia {
                        if rule.action != .allowMedia {
                            return rule.enabled
                        }
                        if existing.enabled && !rule.enabled {
                            return true
                        }
                        if rule.hostPattern == existing.hostPattern && rule.enabled && existing.enabled {
                            if existing.expiresAt == nil && rule.expiresAt != nil {
                                return true
                            }
                            if let prevExp = existing.expiresAt, let nextExp = rule.expiresAt, nextExp < prevExp {
                                return true
                            }
                        }
                        return false
                    }

                    if rule.action == .allowMedia { return false }
                    if existing.enabled && !rule.enabled { return false }
                    if rule.hostPattern != existing.hostPattern && rule.hostPattern != "*" { return false }

                    let actionAllowed: Bool
                    if rule.action == existing.action {
                        if rule.action == .blotSelectors {
                            actionAllowed = Set(existing.cssSelectors).isSubset(of: Set(rule.cssSelectors))
                        } else {
                            actionAllowed = true
                        }
                    } else if rule.action == .blockMedia
                        && (existing.action == .blockImagesOnly || existing.action == .blockVideoAndAudio)
                    {
                        actionAllowed = true
                    } else {
                        actionAllowed = false
                    }
                    guard actionAllowed else { return false }

                    if let prevExp = existing.expiresAt {
                        if let nextExp = rule.expiresAt, nextExp < prevExp { return false }
                    } else if rule.expiresAt != nil {
                        return false
                    }
                    return true
                }()
                if tightens {
                    return .immediate(summary: "Updated media/element rule for '\(rule.hostPattern)'") {
                        if let idx = $0.configuration.browserHardening.mediaRules.firstIndex(where: { $0.id == rule.id }) {
                            $0.configuration.browserHardening.mediaRules[idx] = rule
                        }
                        if rule.action != .allowMedia && rule.enabled {
                            $0.configuration.browserHardening.managedBrowsersEnabled = true
                        }
                        $0.cancelPendingChanges(matchingKey: "browser.mediaRule:\(rule.id.uuidString.lowercased())", at: now)
                    }
                }
                return .loosening(tier: .standard, mutation: .upsertBrowserMediaRule(rule))
            } else {
                if rule.action == .allowMedia && rule.enabled {
                    return .loosening(tier: .standard, mutation: .upsertBrowserMediaRule(rule))
                }
                return .immediate(summary: "Added media/element rule for '\(rule.hostPattern)' (\(rule.action.displayName))") {
                    $0.configuration.browserHardening.mediaRules.append(rule)
                    if rule.action != .allowMedia && rule.enabled {
                        $0.configuration.browserHardening.managedBrowsersEnabled = true
                    }
                }
            }

        case let .removeBrowserMediaRule(id):
            guard let existing = configuration.browserHardening.mediaRules.first(where: { $0.id == id }) else {
                return .noOp
            }
            if !existing.isActive(at: now) || existing.action == .allowMedia {
                return .immediate(summary: "Removed media/element rule for '\(existing.hostPattern)'") {
                    $0.configuration.browserHardening.mediaRules.removeAll { $0.id == id }
                }
            }
            return .loosening(tier: .standard, mutation: .removeBrowserMediaRule(id: id))

        case let .setBrowserBlockPageStyle(style):
            if configuration.browserHardening.blockPageStyle == style { return .noOp }
            return .immediate(summary: "Set browser block page style to \(style.displayName)") {
                $0.configuration.browserHardening.blockPageStyle = style
            }

        case let .setExtensionTamperWatchdogEnabled(enabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.extensionTamperWatchdogEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled browser extension tamper watchdog",
                mutation: .setExtensionTamperWatchdogEnabled(enabled)
            ) {
                $0.configuration.browserHardening.extensionTamperWatchdogEnabled = enabled
            }

        case let .setCompanionExtensionID(rawID):
            let trimmed = rawID.trimmingCharacters(in: .whitespacesAndNewlines)
            if configuration.browserHardening.companionExtensionID == trimmed { return .noOp }
            if !configuration.browserHardening.companionExtensionID.isEmpty && configuration.hasActiveRestrictions {
                return .loosening(tier: .standard, mutation: .setCompanionExtensionID(trimmed))
            }
            return .immediate(summary: trimmed.isEmpty ? "Cleared Companion Extension ID" : "Configured CoreVeto Extension ID") {
                $0.configuration.browserHardening.companionExtensionID = trimmed
                if !trimmed.isEmpty {
                    $0.configuration.browserHardening.managedBrowsersEnabled = true
                }
                $0.cancelPendingChanges(matchingKey: "browser.companionExtensionID", at: now)
            }

        case let .setExtensionVisualShieldEnabled(enabled):
            return evaluateBooleanShield(
                current: configuration.browserHardening.extensionVisualShieldEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Enabled extension on-device image & video blur",
                mutation: .setExtensionVisualShieldEnabled(enabled)
            ) {
                $0.configuration.browserHardening.extensionVisualShieldEnabled = enabled
            }

        case let .setExtensionVisualShieldMode(rawMode):
            let normalized = rawMode == "strict" ? "strict" : "blur"
            let current = configuration.browserHardening.extensionVisualShieldMode
            if current == normalized { return .noOp }
            if current == "strict" && normalized != "strict" && configuration.browserHardening.extensionVisualShieldEnabled {
                return .loosening(tier: .standard, mutation: .setExtensionVisualShieldMode(normalized))
            }
            return .immediate(summary: normalized == "strict" ? "Set extension image/video blur to Strict pre-blur" : "Set extension image/video blur to Fast blur") {
                $0.configuration.browserHardening.extensionVisualShieldMode = normalized
                $0.cancelPendingChanges(matchingKey: "browser.extensionVisualShieldMode", at: now)
            }

        case let .setExtensionVisualShieldSensitivity(rawSens):
            let normalized = rawSens == "strict" ? "strict" : "standard"
            let current = configuration.browserHardening.extensionVisualShieldSensitivity
            if current == normalized { return .noOp }
            if current == "strict" && normalized != "strict" && configuration.browserHardening.extensionVisualShieldEnabled {
                return .loosening(tier: .standard, mutation: .setExtensionVisualShieldSensitivity(normalized))
            }
            return .immediate(summary: normalized == "strict" ? "Set extension image/video sensitivity to Strict" : "Set extension image/video sensitivity to Standard") {
                $0.configuration.browserHardening.extensionVisualShieldSensitivity = normalized
                $0.cancelPendingChanges(matchingKey: "browser.extensionVisualShieldSensitivity", at: now)
            }

        case let .setFocusModeEnabled(enabled):
            return evaluateBooleanShield(
                current: configuration.appBlocker.focusModeEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .standard,
                immediateSummary: "Enabled Focus Mode",
                mutation: .setFocusModeEnabled(enabled)
            ) { $0.configuration.appBlocker.focusModeEnabled = enabled }

        case let .addAlwaysBlockedApps(rawApps):
            let tokens = Self.normalizeTrimmedTokens(rawApps)
            for token in tokens.sorted() where configuration.isProtectedFromBlocking(token) {
                throw PolicyError.protectedTargetCannotBeBlocked(token)
            }
            let additions = tokens.subtracting(configuration.appBlocker.alwaysBlockedAppIdentifiers)
            guard !additions.isEmpty else { return .noOp }
            return .immediate(summary: "Blocked 24/7 apps: \(additions.sorted().joined(separator: ", "))") {
                $0.configuration.appBlocker.alwaysBlockedAppIdentifiers.formUnion(additions)
                $0.configuration.appBlocker.approvedAppIdentifiers.subtract(additions)
            }

        case let .removeAlwaysBlockedApps(rawApps):
            let tokens = Self.normalizeTrimmedTokens(rawApps)
            let removals = tokens.intersection(configuration.appBlocker.alwaysBlockedAppIdentifiers).sorted()
            guard !removals.isEmpty else { return .noOp }
            return .loosening(tier: .standard, mutation: .removeAlwaysBlockedApps(removals))

        case let .addBlockedApps(rawApps):
            let tokens = Self.normalizeTrimmedTokens(rawApps)
            for token in tokens.sorted() where configuration.isProtectedFromBlocking(token) {
                throw PolicyError.protectedTargetCannotBeBlocked(token)
            }
            let additions = tokens.subtracting(configuration.appBlocker.blockedAppIdentifiers)
            guard !additions.isEmpty else { return .noOp }
            return .immediate(summary: "Blocked Focus apps: \(additions.sorted().joined(separator: ", "))") {
                $0.configuration.appBlocker.blockedAppIdentifiers.formUnion(additions)
                $0.configuration.appBlocker.approvedAppIdentifiers.subtract(additions)
            }

        case let .removeBlockedApps(rawApps):
            let tokens = Self.normalizeTrimmedTokens(rawApps)
            let removals = tokens.intersection(configuration.appBlocker.blockedAppIdentifiers).sorted()
            guard !removals.isEmpty else { return .noOp }
            return .loosening(tier: .standard, mutation: .removeBlockedApps(removals))

        case let .lockFocusSession(until):
            let currentLock = configuration.appBlocker.lockedUntil ?? now
            guard until > currentLock else { return .noOp }
            return .immediate(summary: "Locked Focus Session until \(until.formatted(date: .abbreviated, time: .shortened))") {
                $0.configuration.appBlocker.lockedUntil = until
                $0.configuration.appBlocker.focusModeEnabled = true
                $0.pendingChanges = $0.pendingChanges.map { existing in
                    guard existing.readyAt < until else { return existing }
                    return PendingChange(
                        id: existing.id,
                        tier: existing.tier,
                        mutation: existing.mutation,
                        requestedAt: existing.requestedAt,
                        delay: until.timeIntervalSince(existing.requestedAt)
                    )
                }
            }

        case let .lockFrozenScreen(until):
            let clamped = min(until, now.addingTimeInterval(24 * 60 * 60))
            let currentLock = configuration.appBlocker.frozenScreenLockedUntil ?? now
            guard clamped > currentLock else { return .noOp }
            return .immediate(summary: "Locked Frozen Screen until \(clamped.formatted(date: .abbreviated, time: .shortened))") {
                $0.configuration.appBlocker.frozenScreenLockedUntil = clamped
                $0.configuration.appBlocker.frozenScreenScheduleOverrideUntil = nil
            }

        case let .upsertBlockSet(rawSet):
            let normalized = rawSet.normalized()
            guard !normalized.effectiveDomains.isEmpty || !normalized.effectiveApps.isEmpty || !normalized.enabled else {
                // Allow saving empty disabled draft; disallow empty enabled set from throwing unexpectedly? Keep idempotent.
                if let idx = configuration.appBlocker.blockSets.firstIndex(where: { $0.id == normalized.id }) {
                    let existing = configuration.appBlocker.blockSets[idx]
                    if existing == normalized { return .noOp }
                    if existing.enabled && !normalized.enabled {
                        return .loosening(tier: existing.cooldownTier, mutation: .upsertBlockSet(normalized))
                    }
                }
                return .immediate(summary: "Saved Block Set '\(normalized.name)'") {
                    if let idx = $0.configuration.appBlocker.blockSets.firstIndex(where: { $0.id == normalized.id }) {
                        $0.configuration.appBlocker.blockSets[idx] = normalized
                    } else {
                        $0.configuration.appBlocker.blockSets.append(normalized)
                    }
                }
            }
            if let existing = configuration.appBlocker.blockSets.first(where: { $0.id == normalized.id }) {
                if existing == normalized { return .noOp }
                if normalized.hasTighterOrEqualRules(than: existing) {
                    return .immediate(summary: "Updated Block Set '\(normalized.name)'") {
                        if let idx = $0.configuration.appBlocker.blockSets.firstIndex(where: { $0.id == normalized.id }) {
                            $0.configuration.appBlocker.blockSets[idx] = normalized
                        }
                        $0.cancelPendingChanges(matchingKey: "app.blockSet:\(normalized.id.uuidString.lowercased())", at: now)
                    }
                }
                let tier: DelayTier = (existing.cooldownTier == .critical || normalized.cooldownTier == .critical) ? .critical : .standard
                return .loosening(tier: tier, mutation: .upsertBlockSet(normalized))
            } else {
                return .immediate(summary: "Added Block Set '\(normalized.name)' (\(normalized.budget.displaySummary))") {
                    $0.configuration.appBlocker.blockSets.append(normalized)
                }
            }

        case let .removeBlockSet(id):
            guard let existing = configuration.appBlocker.blockSets.first(where: { $0.id == id }) else {
                return .noOp
            }
            if !existing.enabled {
                return .immediate(summary: "Removed disabled Block Set '\(existing.name)'") {
                    $0.configuration.appBlocker.blockSets.removeAll { $0.id == id }
                    $0.blockSetUsageLedger.removeValue(forKey: id)
                }
            }
            return .loosening(tier: existing.cooldownTier, mutation: .removeBlockSet(id: id))

        case let .setDailySchedule(schedule):
            let current = configuration.appBlocker.dailySchedule
            if current == schedule {
                return .noOp
            }
            let loosensFlags = (current.enabled && !schedule.enabled)
                || (current.enforcesInternetBlackout && !schedule.enforcesInternetBlackout)
                || (current.enforcesFocusAppsAndWeb && !schedule.enforcesFocusAppsAndWeb)
                || (current.enforcesScreenLock && !schedule.enforcesScreenLock)
                || (current.enforcesFrozenScreenOverlay && !schedule.enforcesFrozenScreenOverlay)
                || (current.enabled && !current.activeWeekdays.subtracting(schedule.activeWeekdays).isEmpty)
            if schedule.enabled && !loosensFlags {
                return .immediate(summary: "Updated daily schedule (\(schedule.formattedRange))") {
                    $0.configuration.appBlocker.dailySchedule = schedule
                    $0.cancelPendingChanges(matchingKey: "app.dailySchedule", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setDailySchedule(schedule))

        case let .setDailyAllowance(rawAllowance):
            var normalized = rawAllowance
            normalized.eligibleAppIdentifiers = Self.normalizeTrimmedTokens(Array(rawAllowance.eligibleAppIdentifiers))
            normalized.dailyBudgetMinutes = max(0, min(240, rawAllowance.dailyBudgetMinutes))
            let current = configuration.appBlocker.dailyAllowance
            if current == normalized {
                return .noOp
            }
            let loosens = (!current.enabled && normalized.enabled)
                || (normalized.enabled && normalized.dailyBudgetMinutes > current.dailyBudgetMinutes)
                || (normalized.enabled && !normalized.eligibleAppIdentifiers.subtracting(current.eligibleAppIdentifiers).isEmpty)
            if loosens {
                return .loosening(tier: .standard, mutation: .setDailyAllowance(normalized))
            }
            return .immediate(summary: normalized.enabled ? "Tightened daily break allowance to \(normalized.dailyBudgetMinutes)m/day" : "Disabled daily break allowances") {
                $0.configuration.appBlocker.dailyAllowance = normalized
                if !normalized.enabled {
                    $0.configuration.appBlocker.activeAllowanceLease.activeUntil = nil
                }
                $0.cancelPendingChanges(matchingKey: "app.dailyAllowance", at: now)
            }

        case let .startAllowanceBreak(minutes):
            if let lockedUntil = configuration.appBlocker.lockedUntil, now < lockedUntil {
                throw PolicyError.focusSessionLocked(until: lockedUntil)
            }
            let allowance = configuration.appBlocker.dailyAllowance
            guard allowance.enabled, !allowance.eligibleAppIdentifiers.isEmpty, allowance.dailyBudgetMinutes > 0 else {
                throw PolicyError.dailyAllowanceUnavailable("Enable Daily Break Allowance and mark at least one eligible app first.")
            }
            let todayKey = TemporaryAllowanceLease.dayKey(for: now)
            var lease = configuration.appBlocker.activeAllowanceLease
            if lease.dayKey != todayKey {
                lease.dayKey = todayKey
                lease.secondsUsedToday = 0
                lease.activeUntil = nil
            }
            let budgetSeconds = allowance.dailyBudgetMinutes * 60
            let remaining = max(0, budgetSeconds - lease.secondsUsedToday)
            guard remaining > 0 else {
                throw PolicyError.dailyAllowanceUnavailable("Today's daily allowance budget (\(allowance.dailyBudgetMinutes)m) is exhausted.")
            }
            let grantSeconds = min(max(60, minutes * 60), remaining)
            let expiresAt = now.addingTimeInterval(TimeInterval(grantSeconds))
            lease.secondsUsedToday += grantSeconds
            lease.activeUntil = expiresAt
            return .immediate(summary: "Started \(grantSeconds / 60)m allowance break (remaining today: \((remaining - grantSeconds) / 60)m)") {
                $0.configuration.appBlocker.activeAllowanceLease = lease
            }

        case .endAllowanceBreakEarly:
            guard configuration.appBlocker.activeAllowanceLease.isActive(at: now) else {
                return .noOp
            }
            return .immediate(summary: "Ended daily allowance break early and re-locked apps") {
                $0.configuration.appBlocker.activeAllowanceLease.activeUntil = nil
            }

        case let .setNewAppGuardMode(mode, baselineApprovedApps):
            let current = configuration.appBlocker.newAppGuardMode
            if current == mode && configuration.appBlocker.protectionMode == nil {
                return .noOp
            }
            if mode.strictnessRank > current.strictnessRank {
                let normalizedBaseline = Self.normalizeTrimmedTokens(Array(baselineApprovedApps))
                return .immediate(summary: "Tightened New-App Guard to \(mode.displayName)") {
                    if current == .off {
                        let filtered = normalizedBaseline
                            .subtracting($0.configuration.appBlocker.blockedAppIdentifiers)
                            .subtracting($0.configuration.appBlocker.alwaysBlockedAppIdentifiers)
                        $0.configuration.appBlocker.approvedAppIdentifiers.formUnion(filtered)
                    }
                    $0.configuration.appBlocker.protectionMode = nil
                    $0.configuration.appBlocker.newAppGuardMode = mode
                    if mode == .auditLearning {
                        $0.configuration.appBlocker.auditLearningEndsAt = $0.configuration.appBlocker.auditLearningWindowPreset.durationSeconds.map {
                            now.addingTimeInterval($0)
                        }
                    } else {
                        $0.configuration.appBlocker.auditLearningEndsAt = nil
                        if current == .auditLearning {
                            $0.rebaseInboxEntriesOnEnforcePromotion(at: now)
                        }
                    }
                    $0.cancelPendingChanges(matchingKey: "app.newAppGuard", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .setNewAppGuardMode(mode))

        case let .setAppProtectionMode(mode, baselineApprovedApps):
            let current = configuration.appBlocker.effectiveProtectionMode
            if current == mode && configuration.appBlocker.protectionMode == mode {
                return .noOp
            }
            if mode.strictnessRank > current.strictnessRank {
                let normalizedBaseline = Self.normalizeTrimmedTokens(Array(baselineApprovedApps))
                return .immediate(summary: "Switched App Protection Mode to \(mode.displayTitle)") {
                    if current == .off {
                        let filtered = normalizedBaseline
                            .subtracting($0.configuration.appBlocker.blockedAppIdentifiers)
                            .subtracting($0.configuration.appBlocker.alwaysBlockedAppIdentifiers)
                        $0.configuration.appBlocker.approvedAppIdentifiers.formUnion(filtered)
                    }
                    $0.applyProtectionModeImmediate(mode, at: now)
                }
            }
            if configuration.appBlocker.isLocked(at: now), let lockedUntil = configuration.appBlocker.lockedUntil {
                throw PolicyError.focusSessionLocked(until: lockedUntil)
            }
            return .loosening(tier: .critical, mutation: .setAppProtectionMode(mode))

        case let .setSmartQuarantineScope(scope):
            let current = configuration.appBlocker.smartQuarantineScope
            if current == scope { return .noOp }
            if configuration.appBlocker.newAppGuardMode == .off || scope.strictnessRank > current.strictnessRank {
                return .immediate(summary: "Set Smart Protection scope to \(scope.displayTitle)") {
                    $0.configuration.appBlocker.smartQuarantineScope = scope
                    $0.cancelPendingChanges(matchingKey: "app.smartQuarantineScope", at: now)
                }
            }
            return .loosening(tier: .standard, mutation: .setSmartQuarantineScope(scope))

        case let .requestInstallWindow(durationMinutes, baselineBundleIDs):
            if configuration.appBlocker.isLocked(at: now), let lockedUntil = configuration.appBlocker.lockedUntil {
                throw PolicyError.installWindowBlockedByCommitmentLock(until: lockedUntil)
            }
            let clamped = durationMinutes <= 15 ? 15 : (durationMinutes <= 30 ? 30 : 60)
            let normalizedBaseline = Self.normalizeTrimmedTokens(Array(baselineBundleIDs))
            if cooldown.effectiveDelay(for: .critical) == 0 || !configuration.hasActiveRestrictions {
                return .immediate(summary: "Opened \(clamped)-minute Install New App Window") {
                    $0.configuration.appBlocker.activeInstallWindow = InstallWindowState(
                        startedAt: now,
                        activeUntil: now.addingTimeInterval(TimeInterval(clamped * 60)),
                        durationMinutes: clamped,
                        baselineBundleIDsAtStart: normalizedBaseline
                    )
                    $0.cancelPendingChanges(matchingKey: "app.installWindow", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .requestInstallWindow(durationMinutes: clamped, baselineBundleIDs: normalizedBaseline))

        case .endInstallWindowEarly:
            guard configuration.appBlocker.activeInstallWindow.isActive(at: now)
                || configuration.appBlocker.activeInstallWindow.isExpiredPendingClosure(at: now)
                || pendingChanges.contains(where: { $0.mutation.deduplicationKey == "app.installWindow" })
            else {
                return .noOp
            }
            return .immediate(summary: "Closed Install New App Window and restored full app protection") {
                $0.configuration.appBlocker.activeInstallWindow = InstallWindowState()
                $0.cancelPendingChanges(matchingKey: "app.installWindow", at: now)
            }

        case let .addDeveloperWorkspace(folderPath, displayName):
            let entry = DeveloperWorkspaceEntry(folderPath: folderPath, displayName: displayName, addedAt: now)
            guard AppGroupKeyBuilder.isSafeDeveloperWorkspacePath(entry.folderPath) else {
                throw PolicyError.unsafeDeveloperWorkspacePath(folderPath)
            }
            if configuration.appBlocker.developerWorkspaces.contains(where: { $0.folderPath.lowercased() == entry.folderPath.lowercased() }) {
                return .noOp
            }
            if configuration.appBlocker.isLocked(at: now), let lockedUntil = configuration.appBlocker.lockedUntil {
                throw PolicyError.focusSessionLocked(until: lockedUntil)
            }
            if configuration.appBlocker.effectiveProtectionMode == .off && !configuration.hasActiveRestrictions {
                return .immediate(summary: "Added Developer Workspace '\(entry.displayName)'") {
                    $0.configuration.appBlocker.developerWorkspaces.append(entry)
                }
            }
            return .loosening(tier: .critical, mutation: .addDeveloperWorkspace(entry))

        case let .removeDeveloperWorkspace(id):
            guard let idx = configuration.appBlocker.developerWorkspaces.firstIndex(where: { $0.id == id }) else {
                return .noOp
            }
            let removed = configuration.appBlocker.developerWorkspaces[idx]
            return .immediate(summary: "Removed Developer Workspace '\(removed.displayName)'") {
                $0.configuration.appBlocker.developerWorkspaces.removeAll { $0.id == id }
            }

        case let .setAuditLearningWindowPreset(preset):
            if configuration.appBlocker.auditLearningWindowPreset == preset {
                return .noOp
            }
            return .immediate(summary: "Updated Audit Learning window to \(preset.displayName)") {
                $0.configuration.appBlocker.auditLearningWindowPreset = preset
                if $0.configuration.appBlocker.newAppGuardMode == .auditLearning {
                    $0.configuration.appBlocker.auditLearningEndsAt = preset.durationSeconds.map {
                        now.addingTimeInterval($0)
                    }
                }
            }

        case let .approveNewApp(identifier, isBrowserOrWebEngine):
            let cleaned = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleaned.isEmpty else { return .noOp }
            if configuration.appBlocker.approvedAppIdentifiers.contains(cleaned) {
                return .noOp
            }
            if configuration.appBlocker.newAppGuardMode == .lockCompletely {
                throw PolicyError.newAppsLockedCompletely
            }
            let blocksEmbeddedWeb = configuration.browserHardening.blockEmbeddedWebViewApps
            if (configuration.appBlocker.newAppGuardMode == .off || configuration.appBlocker.newAppGuardMode == .auditLearning)
                && !isBrowserOrWebEngine
                && !blocksEmbeddedWeb
            {
                return .immediate(summary: "Approved app \(cleaned)") {
                    $0.configuration.appBlocker.approvedAppIdentifiers.insert(cleaned)
                }
            }
            let tier: DelayTier = (isBrowserOrWebEngine || blocksEmbeddedWeb) ? .critical : .standard
            return .loosening(tier: tier, mutation: .approveNewApp(identifier: cleaned))

        case let .approveInboxApp(groupKey, scope, confirmedMegaPublisher):
            let normalizedGroupKey = groupKey.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let foundEntry = appInbox.first(where: { $0.groupKey.lowercased() == normalizedGroupKey })
                ?? recentlyDismissedInboxApps.first(where: { $0.groupKey.lowercased() == normalizedGroupKey })
            guard let entry = foundEntry else {
                throw PolicyError.inboxEntryNotFound(groupKey)
            }
            guard entry.isReversibleViaAllow else {
                throw PolicyError.inboxEntryNotReversible(entry.ruleExplanation)
            }
            if configuration.appBlocker.newAppGuardMode == .lockCompletely {
                throw PolicyError.newAppsLockedCompletely
            }

            let ruleValue: String
            switch scope {
            case .bundleOrSigningID:
                guard entry.isValidCodeSignature && entry.isTrustedSigningAuthority,
                      let sid = (entry.signingIdentifier ?? entry.bundleIdentifier)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !sid.isEmpty
                else {
                    throw PolicyError.invalidTrustScope("A valid trusted code signature is required to trust by Signed App / Bundle ID.")
                }
                guard AppGroupKeyBuilder.isSafeBundleOrSigningIdentifier(sid) else {
                    throw PolicyError.invalidTrustScope("Generic or non-reverse-DNS signing identifier '\(sid)' cannot be trusted as a Signed App rule; use Exact Binary or Trust Folder instead.")
                }
                ruleValue = sid
            case .installFolder:
                guard entry.canTrustInstallFolder,
                      let root = entry.installFolderRoot,
                      AppGroupKeyBuilder.isSafeInstallFolderRuleValue(root)
                else {
                    throw PolicyError.unsafeInstallFolder(entry.installFolderRoot ?? entry.sampleExecutablePath)
                }
                ruleValue = root
            case .developerTeamID:
                guard entry.isValidCodeSignature && entry.isTrustedSigningAuthority,
                      let team = entry.teamIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !team.isEmpty
                else {
                    throw PolicyError.invalidTrustScope("A valid Developer Team ID is required to trust by Publisher.")
                }
                if (entry.requiresMegaPublisherWarning
                    || AppGroupKeyBuilder.isMegaPublisher(teamIdentifier: team, signingIdentifier: entry.signingIdentifier))
                    && !confirmedMegaPublisher
                {
                    throw PolicyError.megaPublisherConfirmationRequired(team)
                }
                ruleValue = team.uppercased()
            case .exactBinary:
                if entry.isValidCodeSignature,
                   let cdHash = entry.cdHashHex?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !cdHash.isEmpty
                {
                    ruleValue = "cdhash:\(cdHash.lowercased())"
                } else {
                    let normalizedPath = AppGroupKeyBuilder.normalizeLexicalPath(entry.sampleExecutablePath)
                    guard !normalizedPath.isEmpty else {
                        throw PolicyError.invalidTrustScope("Executable path is missing for Exact Binary rule.")
                    }
                    ruleValue = normalizedPath
                }
            }

            let blocksEmbeddedWeb = configuration.browserHardening.blockEmbeddedWebViewApps
            let isMegaPublisher = scope == .developerTeamID
                && (entry.requiresMegaPublisherWarning
                    || AppGroupKeyBuilder.isMegaPublisher(teamIdentifier: ruleValue, signingIdentifier: entry.signingIdentifier))
            let isZeroCooldownLearning = entry.wasDryRunAudit
                && configuration.appBlocker.newAppGuardMode == .auditLearning
                && !entry.isBrowserOrWebEngine
                && !isMegaPublisher
            // Never allow zero-cooldown or .off mode to override blockEmbeddedWebViewApps.
            let overridesWebView = isZeroCooldownLearning
                ? !blocksEmbeddedWeb
                : (entry.isBrowserOrWebEngine || !blocksEmbeddedWeb)
            let rule = AppTrustRule(
                scope: scope,
                value: ruleValue,
                displayName: entry.displayName,
                approvedAt: now,
                overridesEmbeddedWebEngine: overridesWebView,
                overridesNewAppGuard: true
            )

            let evalNow = effectiveVerificationNow(from: now)
            let requiresCriticalWebViewGate = blocksEmbeddedWeb && overridesWebView
            let tier: DelayTier = (entry.isBrowserOrWebEngine || requiresCriticalWebViewGate || isMegaPublisher)
                ? .critical
                : .standard
            let activeDelay = cooldown.effectiveDelay(for: tier)
            let isCommittedLock = configuration.appBlocker.isLocked(at: evalNow)
            let canApplyImmediately = isZeroCooldownLearning
                || (configuration.appBlocker.newAppGuardMode == .off && !requiresCriticalWebViewGate && !entry.isBrowserOrWebEngine && !isMegaPublisher)
                || (activeDelay == 0 && !isCommittedLock && !(requiresCriticalWebViewGate && !entry.isBrowserOrWebEngine))

            if canApplyImmediately {
                return .immediate(summary: "Approved '\(entry.displayName)' (\(scope.displayName)) from App Inbox") {
                    $0.upsertAppTrustRule(rule)
                    $0.appInbox.removeAll { $0.groupKey.lowercased() == normalizedGroupKey }
                    $0.recentlyDismissedInboxApps.removeAll { $0.groupKey.lowercased() == normalizedGroupKey }
                    $0.cancelPendingChanges(matchingKey: "app.trustRule:\(rule.canonicalKey)", at: now)
                }
            }

            return .loosening(tier: tier, mutation: .addAppTrustRule(rule))

        case let .dismissInboxApp(groupKey):
            let normalizedGroupKey = groupKey.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard let entry = appInbox.first(where: { $0.groupKey.lowercased() == normalizedGroupKey }) else {
                return .noOp
            }
            return .immediate(summary: "Dismissed '\(entry.displayName)' from App Inbox") {
                $0.appInbox.removeAll { $0.groupKey.lowercased() == normalizedGroupKey }
                $0.recentlyDismissedInboxApps.removeAll { $0.groupKey.lowercased() == normalizedGroupKey }
                $0.recentlyDismissedInboxApps.insert(entry, at: 0)
                if $0.recentlyDismissedInboxApps.count > 50 {
                    $0.recentlyDismissedInboxApps.removeLast($0.recentlyDismissedInboxApps.count - 50)
                }
            }

        case let .applyLearningInboxBatch(groupKeys, promoteToMode):
            let requestedKeys = Set(groupKeys.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
            let current = configuration.appBlocker.newAppGuardMode
            let blocksEmbeddedWeb = configuration.browserHardening.blockEmbeddedWebViewApps
            let evalNow = effectiveVerificationNow(from: now)
            let eligible = appInbox.filter { entry in
                guard entry.isReversibleViaAllow else { return false }
                if !requestedKeys.isEmpty && !requestedKeys.contains(entry.groupKey.lowercased()) {
                    return false
                }
                if entry.wasDryRunAudit && current == .auditLearning && !(blocksEmbeddedWeb && entry.isBrowserOrWebEngine) {
                    return true
                }
                return current == .off
                    && !entry.isBrowserOrWebEngine
                    && !blocksEmbeddedWeb
                    && !configuration.appBlocker.isLocked(at: evalNow)
            }
            let shouldPromote = promoteToMode.map { $0.strictnessRank > current.strictnessRank } ?? false
            guard !eligible.isEmpty || shouldPromote else {
                return .noOp
            }

            return .immediate(
                summary: shouldPromote
                    ? "Approved \(eligible.count) learning app(s) and switched to \(promoteToMode!.displayName)"
                    : "Approved \(eligible.count) learning app(s) from Inbox"
            ) {
                let approvedKeys = Set(eligible.map { $0.groupKey.lowercased() })
                for entry in eligible {
                    let scope = entry.recommendedAllowScope
                    let value: String
                    if scope == .bundleOrSigningID,
                       let sid = (entry.signingIdentifier ?? entry.bundleIdentifier)?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !sid.isEmpty
                    {
                        value = sid
                    } else if entry.isValidCodeSignature,
                              let cdHash = entry.cdHashHex?.trimmingCharacters(in: .whitespacesAndNewlines),
                              !cdHash.isEmpty
                    {
                        value = "cdhash:\(cdHash.lowercased())"
                    } else {
                        value = AppGroupKeyBuilder.normalizeLexicalPath(entry.sampleExecutablePath)
                    }
                    let isLearning = entry.wasDryRunAudit && current == .auditLearning
                    let localBlocksEmbeddedWeb = $0.configuration.browserHardening.blockEmbeddedWebViewApps
                    let rule = AppTrustRule(
                        scope: scope,
                        value: value,
                        displayName: entry.displayName,
                        approvedAt: now,
                        overridesEmbeddedWebEngine: isLearning ? !localBlocksEmbeddedWeb : (entry.isBrowserOrWebEngine || !localBlocksEmbeddedWeb),
                        overridesNewAppGuard: true
                    )
                    $0.upsertAppTrustRule(rule)
                }
                $0.appInbox.removeAll { approvedKeys.contains($0.groupKey.lowercased()) }
                if let promoteToMode, promoteToMode.strictnessRank > current.strictnessRank {
                    $0.configuration.appBlocker.newAppGuardMode = promoteToMode
                    $0.configuration.appBlocker.auditLearningEndsAt = nil
                    if current == .auditLearning {
                        $0.rebaseInboxEntriesOnEnforcePromotion(at: now)
                    }
                    $0.cancelPendingChanges(matchingKey: "app.newAppGuard", at: now)
                }
            }

        case let .addAppTrustRule(rule):
            if rule.scope == .installFolder && !AppGroupKeyBuilder.isSafeInstallFolderRuleValue(rule.value) {
                throw PolicyError.unsafeInstallFolder(rule.value)
            }
            if rule.scope == .bundleOrSigningID && !AppGroupKeyBuilder.isSafeBundleOrSigningIdentifier(rule.value) {
                throw PolicyError.invalidTrustScope("Generic or non-reverse-DNS signing identifier '\(rule.value)' cannot be trusted as a Signed App rule; use Exact Binary or Trust Folder instead.")
            }
            if configuration.appBlocker.appTrustRules.contains(where: { $0.canonicalKey == rule.canonicalKey }) {
                return .noOp
            }
            if configuration.appBlocker.newAppGuardMode == .lockCompletely {
                throw PolicyError.newAppsLockedCompletely
            }
            let overridesWebViewUnderLock = rule.overridesEmbeddedWebEngine && configuration.browserHardening.blockEmbeddedWebViewApps
            let isMegaPublisher = rule.scope == .developerTeamID
                && AppGroupKeyBuilder.isMegaPublisher(teamIdentifier: rule.value, signingIdentifier: nil)
            if (configuration.appBlocker.newAppGuardMode == .off || configuration.appBlocker.newAppGuardMode == .auditLearning)
                && !overridesWebViewUnderLock
                && !isMegaPublisher
            {
                return .immediate(summary: "Added trust rule for '\(rule.displayName)' (\(rule.scope.displayName))") {
                    $0.upsertAppTrustRule(rule)
                }
            }
            let tier: DelayTier = (overridesWebViewUnderLock || isMegaPublisher) ? .critical : .standard
            return .loosening(tier: tier, mutation: .addAppTrustRule(rule))

        case let .removeAppTrustRule(id):
            guard let existing = configuration.appBlocker.appTrustRules.first(where: { $0.id == id }) else {
                return .noOp
            }
            if configuration.isProtectedFromBlocking(existing.value) {
                throw PolicyError.protectedTargetCannotBeBlocked(existing.displayName)
            }
            return .immediate(summary: "Revoked trust rule for '\(existing.displayName)' (\(existing.scope.displayName))") {
                $0.configuration.appBlocker.appTrustRules.removeAll { $0.id == id }
            }

        case let .revokeApprovedApp(identifier):
            let cleaned = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
            if configuration.isProtectedFromBlocking(cleaned) {
                throw PolicyError.protectedTargetCannotBeBlocked(cleaned)
            }
            guard configuration.appBlocker.approvedAppIdentifiers.contains(cleaned) else {
                return .noOp
            }
            return .immediate(summary: "Revoked approval for \(cleaned)") {
                $0.configuration.appBlocker.approvedAppIdentifiers.remove(cleaned)
            }

        case let .protectApp(entry):
            guard AppGroupKeyBuilder.isSafeProtectedAppBundlePath(entry.bundlePath) else {
                throw PolicyError.unsafeProtectedFolderPath(entry.bundlePath)
            }
            let candidateKeys = Set([
                entry.bundleIdentifier,
                entry.displayName,
                URL(fileURLWithPath: entry.bundlePath).deletingPathExtension().lastPathComponent,
            ].map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
            let activeBlocked = Set(
                configuration.appBlocker.blockedAppIdentifiers
                    .union(configuration.appBlocker.alwaysBlockedAppIdentifiers)
                    .union(configuration.browserHardening.blockedBrowserNames)
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            )
            if candidateKeys.contains(where: { activeBlocked.contains($0) }) {
                throw PolicyError.protectedTargetCannotBeBlocked("\(entry.displayName) is currently blocked and cannot be moved to Protected Apps while blocked")
            }

            if let existing = configuration.resourceProtection.protectedApps.first(where: { $0.id == entry.id }) {
                let userFieldsMatch = existing.bundleIdentifier == entry.bundleIdentifier
                    && existing.displayName == entry.displayName
                    && existing.bundlePath == entry.bundlePath
                    && existing.protectBundleImmutable == entry.protectBundleImmutable
                if userFieldsMatch {
                    return .noOp
                }
                if existing.protectBundleImmutable && !entry.protectBundleImmutable {
                    return .loosening(
                        tier: .critical,
                        mutation: .setProtectedAppImmutable(id: existing.id, immutable: false)
                    )
                }
            }
            var normalizedEntry = entry
            normalizedEntry.bundlePath = AppGroupKeyBuilder.normalizeLexicalPath(entry.bundlePath)
            return .immediate(summary: "Protected application: \(normalizedEntry.displayName)") {
                let existing = $0.configuration.resourceProtection.protectedApps.first(where: { $0.id == normalizedEntry.id })
                var updated = normalizedEntry
                if updated.pinnedTeamID == nil {
                    updated.pinnedTeamID = existing?.pinnedTeamID
                }
                if let existing, !existing.protectBundleImmutable && updated.protectBundleImmutable {
                    updated.updateWindowUntil = nil
                } else if updated.updateWindowUntil == nil {
                    updated.updateWindowUntil = existing?.updateWindowUntil
                }
                if updated.lastUpdateVerificationWarning == nil {
                    updated.lastUpdateVerificationWarning = existing?.lastUpdateVerificationWarning
                }
                $0.configuration.resourceProtection.protectedApps.removeAll { $0.id == normalizedEntry.id }
                $0.configuration.resourceProtection.protectedApps.append(updated)
                $0.cancelPendingChanges(matchingKey: "protector.unprotectApp:\(normalizedEntry.id)", at: now)
                if let existing, existing.protectBundleImmutable != updated.protectBundleImmutable {
                    $0.cancelPendingChanges(matchingKey: "protector.appImmutable:\(normalizedEntry.id):false", at: now)
                }
            }

        case let .unprotectApp(id):
            let normalizedID = id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard let existing = configuration.resourceProtection.protectedApps.first(where: { $0.id == normalizedID }) else {
                return .noOp
            }
            return .loosening(tier: .critical, mutation: .unprotectApp(id: existing.id))

        case let .requestProtectedAppUpdateWindow(id, durationMinutes):
            let normalizedID = id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let clampedMinutes = min(max(durationMinutes, 5), 60)
            guard let existing = configuration.resourceProtection.protectedApps.first(where: { $0.id == normalizedID }),
                  existing.protectBundleImmutable
            else {
                return .noOp
            }
            let targetUntil = now.addingTimeInterval(Double(clampedMinutes) * 60)
            if existing.isUpdateWindowActive(at: now),
               let currentUntil = existing.updateWindowUntil,
               currentUntil >= targetUntil
            {
                return .noOp
            }
            return .loosening(
                tier: .standard,
                mutation: .openProtectedAppUpdateWindow(id: existing.id, durationMinutes: clampedMinutes)
            )

        case let .endProtectedAppUpdateWindow(id):
            let normalizedID = id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard let existing = configuration.resourceProtection.protectedApps.first(where: { $0.id == normalizedID }) else {
                return .noOp
            }
            let pendingKey = "protector.appUpdateWindow:\(existing.id)"
            let hasPending = pendingChanges.contains { $0.mutation.deduplicationKey == pendingKey }
            guard existing.updateWindowUntil != nil || hasPending else {
                return .noOp
            }
            return .immediate(summary: "Re-locked protected application: \(existing.displayName)") {
                if let idx = $0.configuration.resourceProtection.protectedApps.firstIndex(where: { $0.id == existing.id }) {
                    $0.configuration.resourceProtection.protectedApps[idx].updateWindowUntil = nil
                }
                $0.cancelPendingChanges(matchingKey: pendingKey, at: now)
            }

        case let .protectFolder(entry):
            guard ProtectedFolderEntry.isSafeProtectableFolderPath(entry.path) else {
                throw PolicyError.unsafeProtectedFolderPath(entry.path)
            }
            if let existing = configuration.resourceProtection.protectedFolders.first(where: { $0.id == entry.id }) {
                if existing == entry {
                    return .noOp
                }
                if entry.mode.strictnessRank < existing.mode.strictnessRank {
                    return .loosening(
                        tier: .critical,
                        mutation: .setProtectedFolderMode(id: existing.id, mode: entry.mode)
                    )
                }
            }
            return .immediate(summary: "Protected folder (\(entry.mode.displayName)): \(entry.displayName)") {
                $0.configuration.resourceProtection.protectedFolders.removeAll { $0.id == entry.id }
                $0.configuration.resourceProtection.protectedFolders.append(entry)
                $0.cancelPendingChanges(matchingKey: "protector.unprotectFolder:\(entry.id)", at: now)
            }

        case let .unprotectFolder(id):
            let cleanID = URL(fileURLWithPath: id).standardizedFileURL.path
            guard let existing = configuration.resourceProtection.protectedFolders.first(where: { $0.id == cleanID || $0.id.lowercased() == id.lowercased() }) else {
                return .noOp
            }
            return .loosening(tier: .critical, mutation: .unprotectFolder(id: existing.id))

        case let .setTamperProtectionTier(tier):
            let s = configuration.shields
            switch tier {
            case .strict:
                if s.isFullStrictTamperActive {
                    return .noOp
                }
                return .immediate(summary: "Enabled Strict tamper protection") {
                    $0.applyTamperProtectionTier(.strict, at: now)
                }

            case .standard:
                let hasStrictExtras = s.blockTerminalAndActivityMonitorWhenLocked || s.cliSelfProtectionLevel == .strict
                if !hasStrictExtras {
                    if s.isFullStandardTamperActive {
                        return .noOp
                    }
                    return .immediate(summary: "Enabled Standard tamper protection") {
                        $0.applyTamperProtectionTier(.standard, at: now)
                    }
                }
                return .loosening(
                    tier: .critical,
                    mutation: .setTamperProtectionTier(.standard, includesStandardUserLock: false)
                )

            case .off:
                if !s.hasAnyTamperShieldActive {
                    return .noOp
                }
                return .loosening(
                    tier: .critical,
                    mutation: .setTamperProtectionTier(.off, includesStandardUserLock: s.demoteAdminWhileLocked)
                )
            }

        case let .setDaemonProtectionEnabled(enabled):
            return evaluateBooleanShield(
                current: configuration.shields.daemonProtectionEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled daemon tamper protection",
                mutation: .setDaemonProtectionEnabled(enabled)
            ) { $0.configuration.shields.daemonProtectionEnabled = enabled }

        case let .setAutoInstallVerifiedUpdates(enabled):
            if configuration.shields.autoInstallVerifiedUpdates == enabled {
                return .noOp
            }
            return .immediate(
                summary: enabled
                    ? "Enabled automatic installation of verified CoreVeto updates"
                    : "Disabled automatic installation of CoreVeto updates"
            ) {
                $0.configuration.shields.autoInstallVerifiedUpdates = enabled
            }

        case let .setSystemTimeAndAuthProtectionEnabled(enabled):
            return evaluateBooleanShield(
                current: configuration.shields.systemTimeAndAuthProtectionEnabled,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled system time & auth protection",
                mutation: .setSystemTimeAndAuthProtectionEnabled(enabled)
            ) { $0.configuration.shields.systemTimeAndAuthProtectionEnabled = enabled }

        case let .setCLISelfProtectionLevel(level):
            if configuration.shields.cliSelfProtectionLevel == level {
                return .noOp
            }
            if level.strictnessRank > configuration.shields.cliSelfProtectionLevel.strictnessRank {
                return .immediate(summary: "Raised command-line tamper shield to \(level.displayName)") {
                    $0.configuration.shields.cliSelfProtectionLevel = level
                    $0.cancelPendingChanges(matchingKey: "shield.cliProtectionLevel", at: now)
                }
            }
            return .loosening(tier: .critical, mutation: .setCLISelfProtectionLevel(level))

        case let .setBlockTerminalAndActivityMonitor(enabled):
            return evaluateBooleanShield(
                current: configuration.shields.blockTerminalAndActivityMonitorWhenLocked,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled Terminal & Activity Monitor block",
                mutation: .setBlockTerminalAndActivityMonitor(enabled)
            ) { $0.configuration.shields.blockTerminalAndActivityMonitorWhenLocked = enabled }

        case let .setLockEnforcementFilesImmutable(enabled):
            return evaluateBooleanShield(
                current: configuration.shields.lockEnforcementFilesImmutable,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Locked enforcement files immutable (chflags schg)",
                mutation: .setLockEnforcementFilesImmutable(enabled)
            ) { $0.configuration.shields.lockEnforcementFilesImmutable = enabled }

        case let .setBlockVPNAndProxyApps(enabled):
            return evaluateBooleanShield(
                current: configuration.shields.blockVPNAndProxyAppsWhenLocked,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled VPN & proxy bypass app shield",
                mutation: .setBlockVPNAndProxyApps(enabled)
            ) { $0.configuration.shields.blockVPNAndProxyAppsWhenLocked = enabled }

        case let .setBlockIPhoneMirroring(enabled):
            return evaluateBooleanShield(
                current: configuration.shields.blockIPhoneMirroringWhenLocked,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled iPhone Mirroring block",
                mutation: .setBlockIPhoneMirroring(enabled)
            ) { $0.configuration.shields.blockIPhoneMirroringWhenLocked = enabled }

        case let .setBlockVMsAndRemoteDesktop(enabled):
            return evaluateBooleanShield(
                current: configuration.shields.blockVMsAndRemoteDesktopWhenLocked,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled VM & remote desktop client block",
                mutation: .setBlockVMsAndRemoteDesktop(enabled)
            ) { $0.configuration.shields.blockVMsAndRemoteDesktopWhenLocked = enabled }

        case let .setBlockSSHTunnels(enabled):
            return evaluateBooleanShield(
                current: configuration.shields.blockSSHTunnelsWhenLocked,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled SSH proxy & port-forward tunnel guard",
                mutation: .setBlockSSHTunnels(enabled)
            ) { $0.configuration.shields.blockSSHTunnelsWhenLocked = enabled }

        case let .setProtectSensitiveSettingsPanes(enabled):
            if !enabled,
               configuration.shields.protectSensitiveSettingsPanesWhenLocked,
               configuration.hasActiveRestrictions
            {
                let customFloor = configuration.shields.maximumActiveSettingsRuleCustomDelay
                if customFloor > cooldown.effectiveDelay(for: .critical) {
                    return .loosening(
                        tier: .critical,
                        mutation: .setProtectSensitiveSettingsPanes(false),
                        minimumDelay: customFloor
                    )
                }
            }
            return evaluateBooleanShield(
                current: configuration.shields.protectSensitiveSettingsPanesWhenLocked,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled System Settings pane tamper guard",
                mutation: .setProtectSensitiveSettingsPanes(enabled)
            ) { $0.configuration.shields.protectSensitiveSettingsPanesWhenLocked = enabled }

        case let .addBlockedSettingsItems(rawItems):
            let normalized = Set(rawItems.map(ShieldProtectionPolicy.normalizeSettingsItem).filter { !$0.isEmpty })
            let additions = normalized.subtracting(configuration.shields.blockedSettingsItems)
            let pendingKeys = normalized.map { "shields.removeBlockedSettingsItems.\($0)" }
            let hasMatchingPending = pendingChanges.contains { pendingKeys.contains($0.mutation.deduplicationKey) }
            guard !additions.isEmpty || hasMatchingPending else { return .noOp }
            let summaryItems = (additions.isEmpty ? normalized : additions).sorted().joined(separator: ", ")
            let summaryPrefix = additions.isEmpty ? "Re-locked System Settings item(s)" : "Blocked System Settings item(s)"
            return .immediate(
                summary: "\(summaryPrefix): \(summaryItems)"
            ) {
                $0.configuration.shields.blockedSettingsItems.formUnion(additions)
                for key in pendingKeys {
                    $0.cancelPendingChanges(matchingKey: key, at: now)
                }
            }

        case let .removeBlockedSettingsItems(rawItems):
            let normalized = Set(rawItems.map(ShieldProtectionPolicy.normalizeSettingsItem).filter { !$0.isEmpty })
            let removals = normalized.intersection(configuration.shields.blockedSettingsItems).sorted()
            guard !removals.isEmpty else { return .noOp }
            if !configuration.hasActiveRestrictions {
                return .immediate(
                    summary: "Unblocked System Settings item(s): \(removals.joined(separator: ", "))"
                ) {
                    $0.configuration.shields.blockedSettingsItems.subtract(removals)
                }
            }
            let baseCritical = cooldown.effectiveDelay(for: .critical)
            let requiredDelay = removals.map {
                configuration.shields.effectiveMinimumDelay(
                    forRemovingEncodedRule: $0,
                    baseCriticalDelay: baseCritical
                )
            }.max() ?? baseCritical
            return .loosening(
                tier: .critical,
                mutation: .removeBlockedSettingsItems(removals),
                minimumDelay: requiredDelay
            )

        case let .setSettingsRuleCustomDelay(rule: rawRule, delaySeconds: rawDelay):
            let ruleKey = ShieldProtectionPolicy.normalizeSettingsItem(rawRule)
            guard !ruleKey.isEmpty else { return .noOp }
            if let rawDelay {
                try CooldownConstants.validateDelay(rawDelay)
            }
            let targetCustom = (rawDelay ?? 0) > 0 ? rawDelay! : 0
            let currentCustom = configuration.shields.settingsRuleCustomDelays[ruleKey] ?? 0
            let pendingKey = "shields.settingsRuleCustomDelay.\(ruleKey)"
            let hasMatchingPending = pendingChanges.contains { $0.mutation.deduplicationKey == pendingKey }
            if targetCustom == currentCustom {
                guard hasMatchingPending else { return .noOp }
                return .immediate(summary: "Maintained unlock delay for '\(ruleKey)'") {
                    $0.cancelPendingChanges(matchingKey: pendingKey, at: now)
                }
            }
            if targetCustom > currentCustom {
                return .immediate(
                    summary: "Increased unlock delay for '\(ruleKey)' to \(QueuedPolicyMutation.formatDuration(targetCustom))"
                ) {
                    $0.configuration.shields.settingsRuleCustomDelays[ruleKey] = targetCustom
                    $0.cancelPendingChanges(matchingKey: pendingKey, at: now)
                }
            }
            if !configuration.hasActiveRestrictions || !configuration.shields.blockedSettingsItems.contains(ruleKey) {
                let summaryText = targetCustom > 0
                    ? "Configured unlock delay for '\(ruleKey)' to \(QueuedPolicyMutation.formatDuration(targetCustom))"
                    : "Reset unlock delay for '\(ruleKey)' to Critical Default"
                return .immediate(summary: summaryText) {
                    if targetCustom > 0 {
                        $0.configuration.shields.settingsRuleCustomDelays[ruleKey] = targetCustom
                    } else {
                        $0.configuration.shields.settingsRuleCustomDelays.removeValue(forKey: ruleKey)
                    }
                    $0.cancelPendingChanges(matchingKey: pendingKey, at: now)
                }
            }
            let effectiveFloor = configuration.shields.effectiveMinimumDelay(
                forRemovingEncodedRule: ruleKey,
                baseCriticalDelay: cooldown.effectiveDelay(for: .critical)
            )
            return .loosening(
                tier: .critical,
                mutation: .setSettingsRuleCustomDelay(
                    rule: ruleKey,
                    delaySeconds: targetCustom > 0 ? targetCustom : nil
                ),
                minimumDelay: effectiveFloor
            )

        case let .setDemoteAdminWhileLocked(enabled):
            return evaluateBooleanShield(
                current: configuration.shields.demoteAdminWhileLocked,
                target: enabled,
                tightenIsTrue: true,
                tier: .critical,
                immediateSummary: "Enabled temporary Standard-user lock while shielded",
                mutation: .setDemoteAdminWhileLocked(enabled)
            ) { $0.configuration.shields.demoteAdminWhileLocked = enabled }

        case let .setAdminPrivilegeCustomDelay(delaySeconds):
            let target = delaySeconds.map {
                min(CooldownConstants.maximumDelay, max(CooldownConstants.minimumDelay, $0))
            } ?? 0
            let current = configuration.shields.adminPrivilegeCustomDelay ?? 0
            let pendingKey = "shields.adminPrivilegeCustomDelay"
            let hasPending = pendingChanges.contains { $0.mutation.deduplicationKey == pendingKey }
            if target == current {
                guard hasPending else { return .noOp }
                return .immediate(summary: "Maintained temporary Admin switch delay") {
                    $0.cancelPendingChanges(matchingKey: pendingKey, at: now)
                }
            }
            if target > current || !configuration.shields.demoteAdminWhileLocked {
                let summaryText = target > 0
                    ? "Updated temporary Admin switch delay to \(QueuedPolicyMutation.formatDuration(target))"
                    : "Reset temporary Admin switch delay to Critical Default"
                return .immediate(summary: summaryText) {
                    $0.configuration.shields.adminPrivilegeCustomDelay = target > 0 ? target : nil
                    $0.cancelPendingChanges(matchingKey: pendingKey, at: now)
                }
            }
            let effectiveFloor = max(cooldown.effectiveDelay(for: .critical), current)
            return .loosening(
                tier: .critical,
                mutation: .setAdminPrivilegeCustomDelay(target > 0 ? target : nil),
                minimumDelay: effectiveFloor
            )

        case let .requestTemporaryAdminWindow(durationMinutes):
            guard configuration.shields.demoteAdminWhileLocked else {
                return .noOp
            }
            let clamped = min(max(durationMinutes, 5), 120)
            let targetUntil = now.addingTimeInterval(Double(clamped) * 60)
            if configuration.shields.isTemporaryAdminWindowActive(at: now),
               let until = configuration.shields.temporaryAdminWindowUntil,
               until >= targetUntil
            {
                return .noOp
            }
            let floor = max(
                cooldown.effectiveDelay(for: .critical),
                configuration.shields.adminPrivilegeCustomDelay ?? 0
            )
            return .loosening(
                tier: .critical,
                mutation: .openTemporaryAdminWindow(durationMinutes: clamped),
                minimumDelay: floor
            )

        case .endTemporaryAdminWindow:
            let pendingKey = "shields.tempAdminWindow"
            let hasPending = pendingChanges.contains { $0.mutation.deduplicationKey == pendingKey }
            guard configuration.shields.temporaryAdminWindowUntil != nil || hasPending else {
                return .noOp
            }
            return .immediate(summary: "Re-locked Standard-User mode and ended temporary Admin window") {
                $0.configuration.shields.temporaryAdminWindowUntil = nil
                $0.cancelPendingChanges(matchingKey: pendingKey, at: now)
            }

        case .requestProfileRemovalPasscode:
            if let existingUntil = profileRemovalAuthorizedUntil, now <= existingUntil {
                return .noOp
            }
            if !configuration.hasActiveRestrictions {
                return .immediate(summary: "Authorized .mobileconfig removal passwords (15m window)") {
                    $0.profileRemovalAuthorizedUntil = now.addingTimeInterval(15 * 60)
                }
            }
            return .loosening(tier: .critical, mutation: .authorizeProfileRemoval)

        case .requestUninstall:
            if isUninstallAuthorized {
                return .noOp
            }
            return .loosening(tier: .critical, mutation: .authorizeUninstall)

        case let .setCustodianPublicKey(rawKey, rawLabel):
            let normalizedKey = AccountabilitySettings.normalizeOptional(rawKey, maxLength: 256)
            let normalizedLabel = AccountabilitySettings.normalizeOptional(rawLabel, maxLength: AccountabilitySettings.maxLabelLength)
            if let normalizedKey, CustodianCrypto.validatePublicKeyBase64(normalizedKey) == nil {
                throw PolicyError.invalidCustodianPublicKey
            }
            let currentKey = configuration.accountability.custodianPublicKeyBase64
            let currentLabel = configuration.accountability.custodianLabel
            if normalizedKey == currentKey && normalizedLabel == currentLabel {
                return .noOp
            }
            if currentKey == nil, normalizedKey != nil {
                return .immediate(summary: "Configured offline custodian key") { engine in
                    engine.configuration.accountability.custodianPublicKeyBase64 = normalizedKey
                    engine.configuration.accountability.custodianLabel = normalizedLabel
                }
            }
            return .loosening(
                tier: .critical,
                mutation: .setCustodianPublicKey(publicKeyBase64: normalizedKey, label: normalizedLabel)
            )

        case let .setWitnessWebhook(rawURL, tamper, cooldownFlag, overrideFlag, uninstallFlag):
            let normalizedURL: String?
            if let rawURL, !rawURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                guard let valid = WitnessWebhookValidator.validateHTTPSURL(rawURL) else {
                    throw PolicyError.invalidWitnessWebhookURL
                }
                normalizedURL = valid
            } else {
                normalizedURL = nil
            }
            let cur = configuration.accountability
            if cur.witnessWebhookURL == normalizedURL
                && cur.witnessNotifyOnTamper == tamper
                && cur.witnessNotifyOnCooldown == cooldownFlag
                && cur.witnessNotifyOnOverride == overrideFlag
                && cur.witnessNotifyOnUninstall == uninstallFlag
            {
                return .noOp
            }
            let isLoosening: Bool = {
                guard let existingURL = cur.witnessWebhookURL else { return false }
                if normalizedURL == nil || normalizedURL != existingURL {
                    return true
                }
                if (cur.witnessNotifyOnTamper && !tamper)
                    || (cur.witnessNotifyOnCooldown && !cooldownFlag)
                    || (cur.witnessNotifyOnOverride && !overrideFlag)
                    || (cur.witnessNotifyOnUninstall && !uninstallFlag)
                {
                    return true
                }
                return false
            }()
            if isLoosening {
                return .loosening(
                    tier: .critical,
                    mutation: .setWitnessWebhook(
                        url: normalizedURL,
                        notifyOnTamper: tamper,
                        notifyOnCooldown: cooldownFlag,
                        notifyOnOverride: overrideFlag,
                        notifyOnUninstall: uninstallFlag
                    )
                )
            }
            return .immediate(summary: normalizedURL == nil ? "Updated Witness settings" : "Configured Witness webhook") { engine in
                engine.configuration.accountability.witnessWebhookURL = normalizedURL
                engine.configuration.accountability.witnessNotifyOnTamper = tamper
                engine.configuration.accountability.witnessNotifyOnCooldown = cooldownFlag
                engine.configuration.accountability.witnessNotifyOnOverride = overrideFlag
                engine.configuration.accountability.witnessNotifyOnUninstall = uninstallFlag
            }

        case let .setCommitmentNote(rawNote):
            let normalized = AccountabilitySettings.normalizeCommitmentNote(rawNote)
            if normalized == configuration.accountability.commitmentNote {
                return .noOp
            }
            if normalized.isEmpty,
               !configuration.accountability.commitmentNote.isEmpty,
               configuration.hasActiveRestrictions
            {
                return .loosening(tier: .standard, mutation: .setCommitmentNote(""))
            }
            return .immediate(summary: normalized.isEmpty ? "Cleared commitment note" : "Saved commitment note") { engine in
                engine.configuration.accountability.commitmentNote = normalized
            }

        case let .setCooldownReflectionSeconds(rawSeconds):
            let normalized = AccountabilitySettings.normalizeReflectionSeconds(rawSeconds)
            let current = configuration.accountability.cooldownReflectionSeconds
            if normalized == current {
                return .noOp
            }
            if normalized < current && configuration.hasActiveRestrictions {
                return .loosening(tier: .standard, mutation: .setCooldownReflectionSeconds(normalized))
            }
            return .immediate(summary: normalized == 0 ? "Disabled reflection pause" : "Set reflection pause to \(normalized)s") { engine in
                engine.configuration.accountability.cooldownReflectionSeconds = normalized
            }

        case let .setCooldownReflectionCriticalOnly(criticalOnly):
            let current = configuration.accountability.cooldownReflectionCriticalOnly
            if criticalOnly == current {
                return .noOp
            }
            if criticalOnly && configuration.accountability.cooldownReflectionSeconds > 0 && configuration.hasActiveRestrictions {
                return .loosening(tier: .standard, mutation: .setCooldownReflectionCriticalOnly(true))
            }
            return .immediate(
                summary: criticalOnly
                    ? "Apply unlock pause to Critical shields & uninstall only"
                    : "Apply unlock pause to all pending unlocks"
            ) { engine in
                engine.configuration.accountability.cooldownReflectionCriticalOnly = criticalOnly
            }

        case let .setHardwareBootLockMode(mode):
            let current = configuration.accountability.hardwareBootLockMode
            if mode == current {
                return .noOp
            }
            if mode.strictnessRank > current.strictnessRank {
                return .immediate(summary: "Set hardware boot lock mode to \(mode.displayTitle)") { engine in
                    engine.configuration.accountability.hardwareBootLockMode = mode
                }
            }
            return .loosening(tier: .critical, mutation: .setHardwareBootLockMode(mode))

        case .requestDisarmHardwareRecoveryLock:
            if recoveryLockDisarmAuthorizedAt != nil {
                return .noOp
            }
            return .loosening(tier: .critical, mutation: .disarmHardwareRecoveryLock)
        }
    }

    private func evaluateBooleanShield(
        current: Bool,
        target: Bool,
        tightenIsTrue: Bool,
        tier: DelayTier,
        immediateSummary: String,
        mutation: QueuedPolicyMutation,
        applyImmediate: @escaping (inout PolicyEngine) -> Void
    ) -> EvaluatedAction {
        if current == target {
            return .noOp
        }
        if target == tightenIsTrue {
            return .immediate(summary: immediateSummary, apply: applyImmediate)
        }
        return .loosening(tier: tier, mutation: mutation)
    }

    private mutating func applyQueuedMutation(_ mutation: QueuedPolicyMutation, at now: Date) {
        switch mutation {
        case let .setStandardDelay(seconds):
            try? cooldown.setStandardDelay(seconds)
        case let .setCriticalMinimumDelay(seconds):
            try? cooldown.setCriticalMinimumDelay(seconds)
        case let .setUnifiedCooldownDelay(seconds):
            try? cooldown.setStandardDelay(seconds)
            try? cooldown.setCriticalMinimumDelay(seconds)
            cancelPendingChanges(matchingKey: "cooldown.standardDelay", at: now)
            cancelPendingChanges(matchingKey: "cooldown.criticalMinimumDelay", at: now)
        case let .setPermitDirectTightening(allow):
            cooldown.setPermitDirectTightening(allow)
        case let .setPasscodeDigest(digest):
            passcodeDigest = digest
        case .clearPasscodeDigest:
            passcodeDigest = nil
        case let .setDNSProtectionBundle(enabled, _):
            if enabled {
                configuration.dns.enforcementEnabled = true
                configuration.dns.pfPortBlockEnabled = true
                configuration.dns.blockQUICAndDoHBypassIPs = true
                if configuration.dns.firewallMode.strictnessRank < FirewallMode.strictAntiBypass.strictnessRank {
                    configuration.dns.firewallMode = .strictAntiBypass
                }
                configuration.dns.allowQUICCompatibilityOptOut = false
            } else {
                configuration.dns.enforcementEnabled = false
                configuration.dns.pfPortBlockEnabled = false
                configuration.dns.blockQUICAndDoHBypassIPs = false
                configuration.dns.firewallMode = .standard
                configuration.dns.allowQUICCompatibilityOptOut = false
                let supersededKeys: Set<String> = [
                    "dns.enforcement",
                    "dns.pfPortBlock",
                    "dns.blockQUICAndDoH",
                    "dns.allowQUICOptOut",
                    "dns.firewallMode",
                ]
                for key in supersededKeys {
                    cancelPendingChanges(matchingKey: key, at: now)
                }
            }
        case let .setDNSEnforcement(enabled):
            configuration.dns.enforcementEnabled = enabled
        case let .setDNSProvider(provider):
            configuration.dns.provider = provider
        case let .setPFPortBlock(enabled):
            configuration.dns.pfPortBlockEnabled = enabled
        case let .setCaptivePortalBypassAllowed(allowed):
            configuration.dns.captivePortalBypassAllowed = allowed
        case let .setFirewallMode(mode):
            configuration.dns.firewallMode = mode
        case let .setBlockQUICAndDoHBypassIPs(enabled):
            configuration.dns.blockQUICAndDoHBypassIPs = enabled
        case let .setBlockVPNDatacenterIPRanges(enabled):
            configuration.dns.blockVPNDatacenterIPRanges = enabled
        case let .setAllowQUICCompatibilityOptOut(allowed):
            configuration.dns.allowQUICCompatibilityOptOut = allowed
        case let .addAllowedDomains(domains):
            configuration.dns.allowedDomains.formUnion(domains)
        case let .removeBlockedDomains(domains):
            configuration.webFilter.blockedDomains.subtract(domains)
            configuration.webFilter.cascadeBlockedSites.subtract(domains)
        case let .removeCascadeBlockedSites(domains):
            // Downgrades Cascade -> Direct while keeping direct blocking active.
            configuration.webFilter.cascadeBlockedSites.subtract(domains)
        case let .addAllowedWebPatterns(patterns):
            configuration.webFilter.allowedWebPatterns.formUnion(patterns)
        case let .removeBlockedKeywords(keywords):
            configuration.webFilter.blockedKeywords.subtract(keywords)
        case let .addIgnoredKeywords(keywords):
            configuration.webFilter.ignoredKeywords.formUnion(keywords)
        case let .setContextBrainEnabled(enabled):
            configuration.webFilter.contextBrainEnabled = enabled
        case let .removeBrainStrictTopics(topics):
            configuration.webFilter.brainStrictTopics.subtract(topics)
        case let .addBrainAllowedContextNotes(notes):
            configuration.webFilter.brainAllowedContextNotes = Self.normalizeBrainEntries(
                Array(configuration.webFilter.brainAllowedContextNotes) + notes,
                maxLen: 100,
                maxCount: 20
            )
        case let .setAllowlistExemptsKeywords(exempts):
            configuration.webFilter.allowlistExemptsKeywords = exempts
        case let .setAutoTrustSafeAppleApps(enabled):
            configuration.webFilter.autoTrustSafeAppleApps = enabled
        case let .setAutoTrustedAppleAppExcluded(bundleID, excluded):
            let lower = bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if excluded {
                configuration.webFilter.excludedAutoTrustedAppleBundleIDs.insert(lower)
            } else {
                configuration.webFilter.excludedAutoTrustedAppleBundleIDs.remove(lower)
            }
        case let .addTrustedScannerApps(apps):
            configuration.webFilter.trustedScannerAppBundleIdentifiers.formUnion(apps)
        case let .removeExtraScannedApps(apps):
            configuration.webFilter.extraScannedAppIdentifiers.subtract(apps)
        case let .addTrustedScannerBinaries(rules):
            configuration.webFilter.trustedScannerBinaryRules.formUnion(rules)
        case let .setSafeSearchEnforced(enabled):
            configuration.webFilter.safeSearchEnforced = enabled
        case let .setHostsProtectionEnabled(enabled):
            configuration.webFilter.hostsProtectionEnabled = enabled
        case let .setCategoryPack(pack, enabled):
            if enabled {
                configuration.webFilter.enabledCategoryPacks.insert(pack)
            } else {
                configuration.webFilter.enabledCategoryPacks.remove(pack)
            }
        case let .setMixedServiceBlock(service, scope):
            configuration.webFilter.setMixedServiceScope(scope, for: service)
        case let .setServiceBlock(serviceID, scope):
            applyServiceBlockMutation(serviceID: serviceID, scope: scope)
        case let .setServiceCategory(category, enabled):
            applyServiceCategoryMutation(category: category, enabled: enabled)
        case let .setBlockAlternativeMirrors(enabled):
            configuration.webFilter.blockAlternativeMirrors = enabled
        case let .setAllowedPatternKeywordScan(pattern, scanKeywords):
            let norm = KeywordMatcher.normalizeWebPattern(pattern)
            if scanKeywords {
                configuration.webFilter.keywordScannedAllowedPatterns.insert(norm)
            } else {
                configuration.webFilter.keywordScannedAllowedPatterns.remove(norm)
            }
        case let .setKeywordScope(scope):
            configuration.webFilter.keywordScope = scope
        case let .setScanTypedTextFields(enabled):
            configuration.webFilter.scanTypedTextFields = enabled
        case let .setNonBrowserKeywordAction(action):
            configuration.webFilter.nonBrowserKeywordAction = action
        case let .setSearchEngineMode(mode):
            configuration.webFilter.searchEngineMode = mode
        case let .setApprovedSearchEngines(ids):
            configuration.webFilter.approvedSearchEngineIDs = ids
        case let .setRemoteListsEnabled(enabled):
            configuration.remoteLists.enabled = enabled
        case let .setRemoteListsBaseURL(url):
            configuration.remoteLists.baseURL = RemoteBlocklistsPolicy.sanitizeBaseURL(url)
        case let .setRemoteAutoSync(enabled, intervalHours):
            configuration.remoteLists.autoSyncEnabled = enabled
            configuration.remoteLists.autoSyncIntervalHours = max(1, min(168, intervalHours))
        case let .setRemoteFeedGroup(group, enabled):
            configuration.remoteLists.setGroup(group, enabled: enabled)
        case let .setRemoteSearchEngineFeedMode(mode):
            configuration.remoteLists.searchEngineFeedMode = mode
        case let .setCommunityBlocklistFeed(feed, enabled):
            guard feed.isCommunityDNSFeed else { return }
            if enabled {
                configuration.remoteLists.enabledCommunityFeeds.insert(feed)
            } else {
                configuration.remoteLists.enabledCommunityFeeds.remove(feed)
            }
        case let .addCustomBlocklistSubscription(sub):
            if !configuration.remoteLists.customSubscriptions.contains(where: { $0.id == sub.id || $0.url.caseInsensitiveCompare(sub.url) == .orderedSame }) {
                configuration.remoteLists.customSubscriptions.append(sub)
            }
        case let .setCustomBlocklistSubscriptionEnabled(id, enabled):
            if let idx = configuration.remoteLists.customSubscriptions.firstIndex(where: { $0.id == id }) {
                configuration.remoteLists.customSubscriptions[idx].enabled = enabled
            }
        case let .removeCustomBlocklistSubscription(id):
            configuration.remoteLists.customSubscriptions.removeAll { $0.id == id }
        case let .setBrowserProtectionLevel(level, _):
            applyBrowserProtectionLevel(level, at: now)
        case let .setBlockUnmanagedBrowsersBundle(blocked):
            configuration.browserHardening.blockUnmanagedBrowsers = blocked
            configuration.browserHardening.autoDetectHeuristicBrowsers = blocked
            if !blocked {
                cancelPendingChanges(matchingKey: "browser.blockUnmanaged", at: now)
                cancelPendingChanges(matchingKey: "browser.heuristicDetection", at: now)
            }
        case let .setManagedBrowsersEnabled(enabled):
            configuration.browserHardening.managedBrowsersEnabled = enabled
        case let .setDisableIncognito(disabled):
            configuration.browserHardening.disableIncognito = disabled
        case let .setDisableHistoryDeletion(disabled):
            configuration.browserHardening.disableHistoryDeletion = disabled
        case let .setDisableGuestAndProfileCreation(disabled):
            configuration.browserHardening.disableGuestAndProfileCreation = disabled
        case let .setDisableDeveloperTools(disabled):
            configuration.browserHardening.disableDeveloperTools = disabled
        case let .setTextOnlyNoImagesMode(enabled):
            configuration.browserHardening.textOnlyNoImagesMode = enabled
        case let .removeForcedExtensions(extensions):
            configuration.browserHardening.forceExtensions.subtract(extensions)
            for ext in extensions {
                configuration.browserHardening.forcedExtensionAddedAt.removeValue(forKey: ext)
            }
        case let .setForceBrowserDoH(forced):
            let mode: BrowserDoHPolicyMode = forced ? .directProvider : .localProxy
            configuration.browserHardening.browserDoHMode = mode
            configuration.browserHardening.forceBrowserDoH = forced
            if forced { configuration.browserHardening.managedBrowsersEnabled = true }
        case let .setBrowserDoHMode(mode):
            configuration.browserHardening.browserDoHMode = mode
            configuration.browserHardening.forceBrowserDoH = (mode == .directProvider)
            if mode != .unlocked {
                configuration.browserHardening.managedBrowsersEnabled = true
            }
        case let .setBlockUnmanagedBrowsers(blocked):
            configuration.browserHardening.blockUnmanagedBrowsers = blocked
        case let .setAutoDetectHeuristicBrowsers(enabled):
            configuration.browserHardening.autoDetectHeuristicBrowsers = enabled
        case let .setAllowSafari(allowed):
            configuration.browserHardening.allowSafari = allowed
        case let .setBlockEmbeddedWebViewApps(blocked):
            configuration.browserHardening.blockEmbeddedWebViewApps = blocked
        case let .removeBlockedBrowserNames(names):
            configuration.browserHardening.blockedBrowserNames.subtract(names)
        case let .setBlockInternalBrowserEscapeRoutes(blocked):
            configuration.browserHardening.blockInternalBrowserEscapeRoutes = blocked
        case let .setBlockInstallerDownloads(blocked):
            configuration.browserHardening.blockInstallerDownloads = blocked
        case let .setStrictYouTubeRestrict(strict):
            configuration.browserHardening.strictYouTubeRestrict = strict
            configuration.browserHardening.youtubeMode = strict ? .strict : .moderate
            if strict {
                configuration.browserHardening.managedBrowsersEnabled = true
            }
        case let .setYouTubeMode(mode):
            configuration.browserHardening.youtubeMode = mode
            configuration.browserHardening.strictYouTubeRestrict = (mode == .strict)
            if mode != .unrestricted {
                configuration.browserHardening.managedBrowsersEnabled = true
            }
        case let .setLockSafeSearchURLParameters(locked):
            configuration.browserHardening.lockSafeSearchURLParameters = locked
            if locked { configuration.browserHardening.managedBrowsersEnabled = true }
        case let .setBlockICloudPrivateRelay(blocked):
            configuration.browserHardening.blockICloudPrivateRelay = blocked
        case let .setAllowedManagedBrowsers(browsers):
            configuration.browserHardening.allowedManagedBrowsers = browsers
        case let .setBlockUnapprovedExtensions(blocked):
            configuration.browserHardening.blockUnapprovedExtensions = blocked
            if blocked { configuration.browserHardening.managedBrowsersEnabled = true }
        case let .setProtectForcedExtensionSettingsOnDisk(enabled):
            configuration.browserHardening.protectForcedExtensionSettingsOnDisk = enabled
        case let .setLockBrowserProxyDirect(locked):
            configuration.browserHardening.lockBrowserProxyDirect = locked
            if locked { configuration.browserHardening.managedBrowsersEnabled = true }
        case let .setDistractionRemovalPreset(preset, enabled):
            if enabled {
                configuration.browserHardening.distractionRemovalPresets.insert(preset)
            } else {
                configuration.browserHardening.distractionRemovalPresets.remove(preset)
            }
        case let .upsertBrowserMediaRule(rawRule):
            let rule = rawRule.normalized()
            if let idx = configuration.browserHardening.mediaRules.firstIndex(where: { $0.id == rule.id }) {
                configuration.browserHardening.mediaRules[idx] = rule
            } else {
                configuration.browserHardening.mediaRules.append(rule)
            }
        case let .removeBrowserMediaRule(id):
            configuration.browserHardening.mediaRules.removeAll { $0.id == id }
        case let .setBrowserBlockPageStyle(style):
            configuration.browserHardening.blockPageStyle = style
        case let .setExtensionTamperWatchdogEnabled(enabled):
            configuration.browserHardening.extensionTamperWatchdogEnabled = enabled
        case let .setCompanionExtensionID(rawID):
            configuration.browserHardening.companionExtensionID = rawID.trimmingCharacters(in: .whitespacesAndNewlines)
        case let .setExtensionVisualShieldEnabled(enabled):
            configuration.browserHardening.extensionVisualShieldEnabled = enabled
        case let .setExtensionVisualShieldMode(mode):
            configuration.browserHardening.extensionVisualShieldMode = mode == "strict" ? "strict" : "blur"
        case let .setExtensionVisualShieldSensitivity(sens):
            configuration.browserHardening.extensionVisualShieldSensitivity = sens == "strict" ? "strict" : "standard"
        case let .setFocusModeEnabled(enabled):
            configuration.appBlocker.focusModeEnabled = enabled
        case let .removeAlwaysBlockedApps(apps):
            configuration.appBlocker.alwaysBlockedAppIdentifiers.subtract(apps)
        case let .removeBlockedApps(apps):
            configuration.appBlocker.blockedAppIdentifiers.subtract(apps)
        case let .setDailySchedule(schedule):
            configuration.appBlocker.dailySchedule = schedule
        case let .setDailyAllowance(allowance):
            configuration.appBlocker.dailyAllowance = allowance
        case let .upsertBlockSet(rawSet):
            let normalized = rawSet.normalized()
            if let idx = configuration.appBlocker.blockSets.firstIndex(where: { $0.id == normalized.id }) {
                configuration.appBlocker.blockSets[idx] = normalized
            } else {
                configuration.appBlocker.blockSets.append(normalized)
            }
        case let .removeBlockSet(id):
            configuration.appBlocker.blockSets.removeAll { $0.id == id }
            blockSetUsageLedger.removeValue(forKey: id)
        case let .setNewAppGuardMode(mode):
            configuration.appBlocker.protectionMode = nil
            configuration.appBlocker.newAppGuardMode = mode
            if mode == .auditLearning {
                configuration.appBlocker.auditLearningEndsAt = configuration.appBlocker.auditLearningWindowPreset.durationSeconds.map {
                    now.addingTimeInterval($0)
                }
            } else {
                configuration.appBlocker.auditLearningEndsAt = nil
            }
        case let .setAppProtectionMode(mode):
            applyProtectionModeImmediate(mode, at: now)
        case let .setSmartQuarantineScope(scope):
            configuration.appBlocker.smartQuarantineScope = scope
        case let .requestInstallWindow(durationMinutes, baselineBundleIDs):
            configuration.appBlocker.activeInstallWindow = InstallWindowState(
                startedAt: now,
                activeUntil: now.addingTimeInterval(TimeInterval(durationMinutes * 60)),
                durationMinutes: durationMinutes,
                baselineBundleIDsAtStart: baselineBundleIDs
            )
        case let .addDeveloperWorkspace(entry):
            if AppGroupKeyBuilder.isSafeDeveloperWorkspacePath(entry.folderPath),
               !configuration.appBlocker.developerWorkspaces.contains(where: { $0.folderPath.lowercased() == entry.folderPath.lowercased() })
            {
                configuration.appBlocker.developerWorkspaces.append(entry)
            }
        case let .approveNewApp(identifier):
            configuration.appBlocker.approvedAppIdentifiers.insert(identifier)
            let lower = identifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            appInbox.removeAll { entry in
                entry.bundleIdentifier?.lowercased() == lower
                    || entry.signingIdentifier?.lowercased() == lower
                    || AppGroupKeyBuilder.normalizeLexicalPath(entry.sampleExecutablePath).lowercased() == lower
            }
            recentlyDismissedInboxApps.removeAll { entry in
                entry.bundleIdentifier?.lowercased() == lower
                    || entry.signingIdentifier?.lowercased() == lower
                    || AppGroupKeyBuilder.normalizeLexicalPath(entry.sampleExecutablePath).lowercased() == lower
            }
        case let .addAppTrustRule(rule):
            upsertAppTrustRule(rule)
            let ruleCanonical = rule.canonicalKey
            let matchesRule: (BlockedOrQuarantinedAppEntry) -> Bool = { entry in
                let candidateKey = AppGroupKeyBuilder.computeGroupKey(
                    executablePath: entry.sampleExecutablePath,
                    signingIdentifier: entry.signingIdentifier,
                    bundleIdentifier: entry.bundleIdentifier,
                    isValidCodeSignature: entry.isValidCodeSignature,
                    isTrustedSigningAuthority: entry.isTrustedSigningAuthority
                )
                if candidateKey == ruleCanonical || entry.groupKey.lowercased() == ruleCanonical {
                    return true
                }
                if rule.scope == .installFolder, let root = entry.installFolderRoot?.lowercased() {
                    return root == AppGroupKeyBuilder.normalizeLexicalPath(rule.value).lowercased()
                }
                if rule.scope == .developerTeamID, let team = entry.teamIdentifier?.uppercased() {
                    return entry.isTrustedSigningAuthority && team == rule.value.uppercased()
                }
                return false
            }
            appInbox.removeAll(where: matchesRule)
            recentlyDismissedInboxApps.removeAll(where: matchesRule)
        case let .setProtectedAppImmutable(id, immutable):
            if let idx = configuration.resourceProtection.protectedApps.firstIndex(where: { $0.id == id }) {
                configuration.resourceProtection.protectedApps[idx].protectBundleImmutable = immutable
                if !immutable {
                    configuration.resourceProtection.protectedApps[idx].updateWindowUntil = nil
                    cancelPendingChanges(matchingKey: "protector.appUpdateWindow:\(id)", at: now)
                }
            }
        case let .openProtectedAppUpdateWindow(id, durationMinutes):
            if let idx = configuration.resourceProtection.protectedApps.firstIndex(where: { $0.id == id }),
               configuration.resourceProtection.protectedApps[idx].protectBundleImmutable
            {
                let clampedMinutes = min(max(durationMinutes, 5), 60)
                configuration.resourceProtection.protectedApps[idx].updateWindowUntil = now.addingTimeInterval(Double(clampedMinutes) * 60)
                configuration.resourceProtection.protectedApps[idx].lastUpdateVerificationWarning = nil
            }
        case let .unprotectApp(id):
            configuration.resourceProtection.protectedApps.removeAll { $0.id == id }
            cancelPendingChanges(matchingKey: "protector.appUpdateWindow:\(id)", at: now)
        case let .setProtectedFolderMode(id, mode):
            if let idx = configuration.resourceProtection.protectedFolders.firstIndex(where: { $0.id == id }) {
                configuration.resourceProtection.protectedFolders[idx].mode = mode
            }
        case let .unprotectFolder(id):
            configuration.resourceProtection.protectedFolders.removeAll { $0.id == id }
        case let .deferredTighten(dto, _, _):
            if case let .immediate(_, apply) = try? evaluateAction(dto.policyAction, at: now) {
                apply(&self)
            }
        case let .setTamperProtectionTier(tier, _):
            applyTamperProtectionTier(tier, at: now)
        case let .setDaemonProtectionEnabled(enabled):
            configuration.shields.daemonProtectionEnabled = enabled
        case let .setSystemTimeAndAuthProtectionEnabled(enabled):
            configuration.shields.systemTimeAndAuthProtectionEnabled = enabled
        case let .setCLISelfProtectionLevel(level):
            configuration.shields.cliSelfProtectionLevel = level
        case let .setBlockTerminalAndActivityMonitor(enabled):
            configuration.shields.blockTerminalAndActivityMonitorWhenLocked = enabled
        case let .setLockEnforcementFilesImmutable(enabled):
            configuration.shields.lockEnforcementFilesImmutable = enabled
        case let .setBlockVPNAndProxyApps(enabled):
            configuration.shields.blockVPNAndProxyAppsWhenLocked = enabled
        case let .setBlockIPhoneMirroring(enabled):
            configuration.shields.blockIPhoneMirroringWhenLocked = enabled
        case let .setBlockVMsAndRemoteDesktop(enabled):
            configuration.shields.blockVMsAndRemoteDesktopWhenLocked = enabled
        case let .setBlockSSHTunnels(enabled):
            configuration.shields.blockSSHTunnelsWhenLocked = enabled
        case let .setProtectSensitiveSettingsPanes(enabled):
            configuration.shields.protectSensitiveSettingsPanesWhenLocked = enabled
        case let .removeBlockedSettingsItems(items):
            configuration.shields.blockedSettingsItems.subtract(items)
        case let .setSettingsRuleCustomDelay(rule, delaySeconds):
            let key = ShieldProtectionPolicy.normalizeSettingsItem(rule)
            if let delaySeconds, delaySeconds > 0 {
                configuration.shields.settingsRuleCustomDelays[key] = min(CooldownConstants.maximumDelay, delaySeconds)
            } else {
                configuration.shields.settingsRuleCustomDelays.removeValue(forKey: key)
            }
        case let .setDemoteAdminWhileLocked(enabled):
            configuration.shields.demoteAdminWhileLocked = enabled
            if !enabled {
                configuration.shields.temporaryAdminWindowUntil = nil
                cancelPendingChanges(matchingKey: "shields.tempAdminWindow", at: now)
            }
        case let .setAdminPrivilegeCustomDelay(delaySeconds):
            if let delaySeconds, delaySeconds > 0 {
                configuration.shields.adminPrivilegeCustomDelay = min(
                    CooldownConstants.maximumDelay,
                    max(CooldownConstants.minimumDelay, delaySeconds)
                )
            } else {
                configuration.shields.adminPrivilegeCustomDelay = nil
            }
        case let .openTemporaryAdminWindow(durationMinutes):
            if configuration.shields.demoteAdminWhileLocked {
                let clamped = min(max(durationMinutes, 5), 120)
                configuration.shields.temporaryAdminWindowUntil = now.addingTimeInterval(Double(clamped) * 60)
            }
        case .authorizeProfileRemoval:
            profileRemovalAuthorizedUntil = now.addingTimeInterval(15 * 60)
        case .authorizeUninstall:
            uninstallAuthorizedAt = now
        case let .setCustodianPublicKey(pubKey, label):
            configuration.accountability.custodianPublicKeyBase64 = pubKey
            configuration.accountability.custodianLabel = label
        case let .setWitnessWebhook(url, tamper, cooldownFlag, overrideFlag, uninstallFlag):
            configuration.accountability.witnessWebhookURL = url
            configuration.accountability.witnessNotifyOnTamper = tamper
            configuration.accountability.witnessNotifyOnCooldown = cooldownFlag
            configuration.accountability.witnessNotifyOnOverride = overrideFlag
            configuration.accountability.witnessNotifyOnUninstall = uninstallFlag
        case let .setCommitmentNote(note):
            configuration.accountability.commitmentNote = note
        case let .setCooldownReflectionSeconds(seconds):
            configuration.accountability.cooldownReflectionSeconds = AccountabilitySettings.normalizeReflectionSeconds(seconds)
        case let .setCooldownReflectionCriticalOnly(criticalOnly):
            configuration.accountability.cooldownReflectionCriticalOnly = criticalOnly
        case let .setHardwareBootLockMode(mode):
            configuration.accountability.hardwareBootLockMode = mode
        case .disarmHardwareRecoveryLock:
            recoveryLockDisarmAuthorizedAt = now
        }
    }

    /// Authorizes revealing `.mobileconfig` removal passwords via either active cooldown approval
    /// or direct SHA-256 emergency override passcode verification.
    @discardableResult
    public mutating func authorizeProfileRemovalAccess(
        overridePasscode: String? = nil,
        at now: Date = Date()
    ) throws -> Date {
        if isProfileRemovalAuthorized(at: now) {
            let until = max(profileRemovalAuthorizedUntil ?? now.addingTimeInterval(15 * 60), now.addingTimeInterval(15 * 60))
            profileRemovalAuthorizedUntil = until
            return until
        }

        if let overridePasscode, !overridePasscode.isEmpty {
            guard let digest = passcodeDigest else {
                throw PolicyError.noPasscodeConfigured
            }
            guard digest.verify(passcode: overridePasscode) else {
                recordAudit(
                    kind: .overrideFailedInvalidPasscode,
                    tier: .critical,
                    summary: "Rejected invalid override passcode for unlocking .mobileconfig removal passwords",
                    at: now
                )
                throw PolicyError.invalidPasscode
            }
            let until = now.addingTimeInterval(15 * 60)
            profileRemovalAuthorizedUntil = until
            pendingChanges.removeAll { $0.mutation == .authorizeProfileRemoval }
            recordAudit(
                kind: .overriddenWithPasscode,
                tier: .critical,
                summary: "Overridden with passcode: Unlock .mobileconfig removal passwords (15m window)",
                at: now
            )
            return until
        }

        throw PolicyError.profileRemovalPasscodeLocked
    }

    private var shouldKeepManagedBrowsersEnabledWithoutHardening: Bool {
        !configuration.webFilter.blockedDomains.isEmpty
            || !configuration.webFilter.allowedWebPatterns.isEmpty
            || configuration.webFilter.safeSearchEnforced
            || configuration.webFilter.searchEngineMode != .unrestricted
            || configuration.browserHardening.youtubeMode != .unrestricted
            || !configuration.browserHardening.forceExtensions.isEmpty
            || configuration.browserHardening.browserDoHMode == .directProvider
            || configuration.browserHardening.forceBrowserDoH
            || configuration.dns.enforcementEnabled
    }

    private mutating func applyBrowserProtectionLevel(_ level: BrowserProtectionLevel, at now: Date) {
        let standardKeys = [
            "browser.protectionLevel",
            "browser.managed",
            "browser.incognito",
            "browser.guestAndProfile",
            "browser.blockUnapprovedExtensions",
            "browser.protectExtensionSettingsOnDisk",
            "browser.blockInternalEscapes",
            "browser.lockSafeSearchParams",
            "browser.blockICloudPrivateRelay",
        ]
        let strictKeys = [
            "browser.historyDeletion",
            "browser.devTools",
            "browser.blockInstallers",
        ]

        switch level {
        case .strict:
            configuration.browserHardening.managedBrowsersEnabled = true
            configuration.browserHardening.disableIncognito = true
            configuration.browserHardening.disableGuestAndProfileCreation = true
            configuration.browserHardening.blockUnapprovedExtensions = true
            configuration.browserHardening.protectForcedExtensionSettingsOnDisk = true
            configuration.browserHardening.blockInternalBrowserEscapeRoutes = true
            configuration.browserHardening.lockSafeSearchURLParameters = true
            configuration.browserHardening.blockICloudPrivateRelay = true
            configuration.browserHardening.disableHistoryDeletion = true
            configuration.browserHardening.disableDeveloperTools = true
            configuration.browserHardening.blockInstallerDownloads = true
            for key in standardKeys + strictKeys {
                cancelPendingChanges(matchingKey: key, at: now)
            }

        case .standard:
            configuration.browserHardening.managedBrowsersEnabled = true
            configuration.browserHardening.disableIncognito = true
            configuration.browserHardening.disableGuestAndProfileCreation = true
            configuration.browserHardening.blockUnapprovedExtensions = true
            configuration.browserHardening.protectForcedExtensionSettingsOnDisk = true
            configuration.browserHardening.blockInternalBrowserEscapeRoutes = true
            configuration.browserHardening.lockSafeSearchURLParameters = true
            configuration.browserHardening.blockICloudPrivateRelay = true
            configuration.browserHardening.disableHistoryDeletion = false
            configuration.browserHardening.disableDeveloperTools = false
            configuration.browserHardening.blockInstallerDownloads = false
            for key in standardKeys + strictKeys {
                cancelPendingChanges(matchingKey: key, at: now)
            }

        case .off:
            configuration.browserHardening.disableIncognito = false
            configuration.browserHardening.disableGuestAndProfileCreation = false
            configuration.browserHardening.blockUnapprovedExtensions = false
            configuration.browserHardening.protectForcedExtensionSettingsOnDisk = false
            configuration.browserHardening.blockInternalBrowserEscapeRoutes = false
            configuration.browserHardening.lockSafeSearchURLParameters = false
            configuration.browserHardening.blockICloudPrivateRelay = false
            configuration.browserHardening.disableHistoryDeletion = false
            configuration.browserHardening.disableDeveloperTools = false
            configuration.browserHardening.blockInstallerDownloads = false
            configuration.browserHardening.textOnlyNoImagesMode = false
            configuration.browserHardening.lockBrowserProxyDirect = false
            if !shouldKeepManagedBrowsersEnabledWithoutHardening {
                configuration.browserHardening.managedBrowsersEnabled = false
            }
            for key in standardKeys + strictKeys + ["browser.noImages", "browser.lockProxyDirect"] {
                cancelPendingChanges(matchingKey: key, at: now)
            }
        }
    }

    private mutating func applyTamperProtectionTier(_ tier: TamperProtectionTier, at now: Date) {
        let standardKeys = [
            "shields.tamperTier",
            "shields.daemonProtection",
            "shields.systemTimeAuth",
            "shields.lockEnforcementFilesImmutable",
        ]
        let strictKeys = [
            "shields.terminalAndActivityMonitor",
            "shield.cliProtectionLevel",
        ]

        switch tier {
        case .strict:
            configuration.shields.daemonProtectionEnabled = true
            configuration.shields.systemTimeAndAuthProtectionEnabled = true
            configuration.shields.lockEnforcementFilesImmutable = true
            configuration.shields.cliSelfProtectionLevel = .strict
            configuration.shields.blockTerminalAndActivityMonitorWhenLocked = true
            for key in standardKeys + strictKeys {
                cancelPendingChanges(matchingKey: key, at: now)
            }

        case .standard:
            configuration.shields.daemonProtectionEnabled = true
            configuration.shields.systemTimeAndAuthProtectionEnabled = true
            configuration.shields.lockEnforcementFilesImmutable = true
            configuration.shields.cliSelfProtectionLevel = .balanced
            configuration.shields.blockTerminalAndActivityMonitorWhenLocked = false
            for key in standardKeys + strictKeys {
                cancelPendingChanges(matchingKey: key, at: now)
            }

        case .off:
            configuration.shields.daemonProtectionEnabled = false
            configuration.shields.systemTimeAndAuthProtectionEnabled = false
            configuration.shields.lockEnforcementFilesImmutable = false
            configuration.shields.cliSelfProtectionLevel = .balanced
            configuration.shields.blockTerminalAndActivityMonitorWhenLocked = false
            configuration.shields.demoteAdminWhileLocked = false
            configuration.shields.temporaryAdminWindowUntil = nil
            for key in standardKeys + strictKeys + ["shields.demoteAdminWhileLocked", "shields.tempAdminWindow"] {
                cancelPendingChanges(matchingKey: key, at: now)
            }
        }
    }

    private mutating func cancelPendingChanges(matchingKey key: String, at timestamp: Date) {
        var cancelled: [PendingChange] = []
        pendingChanges.removeAll { change in
            if change.mutation.deduplicationKey == key {
                cancelled.append(change)
                return true
            }
            return false
        }
        for change in cancelled {
            recordAudit(
                kind: .cancelledPending,
                tier: change.tier,
                summary: "Superseded pending change: \(change.mutation.summary)",
                at: timestamp
            )
        }
    }

    public mutating func recordDaemonBootStart(
        at timestamp: Date = Date(),
        windowSeconds: TimeInterval = 600
    ) {
        let cutoff = timestamp.addingTimeInterval(-windowSeconds)
        var recent = bootCircuitBreaker.recentDaemonBootTimestamps.filter { $0 >= cutoff && $0 <= timestamp.addingTimeInterval(60) }
        recent.append(timestamp)
        if recent.count > 16 {
            recent.removeFirst(recent.count - 16)
        }
        bootCircuitBreaker.recentDaemonBootTimestamps = recent
    }

    public mutating func tripBootCircuitBreaker(reason: String, at timestamp: Date = Date()) {
        if !bootCircuitBreaker.isTripped {
            bootCircuitBreaker.isTripped = true
            bootCircuitBreaker.trippedAt = timestamp
            bootCircuitBreaker.tripReason = reason
            recordAudit(
                kind: .tamperDefended,
                tier: nil,
                summary: "BootHealthCircuitBreaker tripped: \(reason)",
                at: timestamp
            )
        }
    }

    private mutating func applyProtectionModeImmediate(_ mode: AppProtectionMode, at now: Date) {
        configuration.appBlocker.protectionMode = mode
        configuration.appBlocker.auditLearningEndsAt = nil
        switch mode {
        case .off:
            configuration.appBlocker.newAppGuardMode = .off
            configuration.appBlocker.activeInstallWindow = InstallWindowState()
        case .smartProtection:
            if configuration.appBlocker.newAppGuardMode == .auditLearning {
                rebaseInboxEntriesOnEnforcePromotion(at: now)
            }
            configuration.appBlocker.newAppGuardMode = .delayBeforeLaunch
        case .strictLockdown:
            if configuration.appBlocker.newAppGuardMode != .lockCompletely {
                rebaseInboxEntriesOnEnforcePromotion(at: now)
            }
            configuration.appBlocker.newAppGuardMode = .lockCompletely
        }
        cancelPendingChanges(matchingKey: "app.protectionMode", at: now)
        cancelPendingChanges(matchingKey: "app.newAppGuard", at: now)
    }

    @discardableResult
    public mutating func completeInstallWindow(
        newlyInstalledApps: [InstallWindowDiscoveredApp],
        at now: Date = Date()
    ) -> Int {
        guard configuration.appBlocker.activeInstallWindow.activeUntil != nil else {
            return 0
        }
        configuration.appBlocker.activeInstallWindow = InstallWindowState()
        cancelPendingChanges(matchingKey: "app.installWindow", at: now)

        var addedCount = 0
        for app in newlyInstalledApps {
            let trimmedID = app.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedID.isEmpty else { continue }
            if configuration.appBlocker.blockedAppIdentifiers.contains(where: { $0.caseInsensitiveCompare(trimmedID) == .orderedSame })
                || configuration.appBlocker.alwaysBlockedAppIdentifiers.contains(where: { $0.caseInsensitiveCompare(trimmedID) == .orderedSame })
            {
                continue
            }
            let rule = AppTrustRule(
                scope: .bundleOrSigningID,
                value: trimmedID,
                displayName: app.displayName,
                approvedAt: now,
                overridesEmbeddedWebEngine: false,
                overridesNewAppGuard: true
            )
            if !configuration.appBlocker.appTrustRules.contains(where: { $0.canonicalKey == rule.canonicalKey }) {
                upsertAppTrustRule(rule)
                addedCount += 1
            }
        }

        recordAudit(
            kind: .appliedImmediately,
            tier: nil,
            summary: "Closed Install New App Window; registered \(addedCount) newly installed signed app(s).",
            at: now
        )
        return addedCount
    }

    public mutating func rearmBootCircuitBreaker(at timestamp: Date = Date()) {
        let wasTripped = bootCircuitBreaker.isTripped
        bootCircuitBreaker = BootHealthCircuitBreakerState()
        if wasTripped {
            recordAudit(
                kind: .appliedImmediately,
                tier: nil,
                summary: "BootHealthCircuitBreaker re-armed manually",
                at: timestamp
            )
        }
    }

    @discardableResult
    public mutating func confirmHealthyBoot() -> Bool {
        guard !bootCircuitBreaker.isTripped,
              !bootCircuitBreaker.recentDaemonBootTimestamps.isEmpty
        else {
            return false
        }
        bootCircuitBreaker.recentDaemonBootTimestamps.removeAll()
        return true
    }

    @discardableResult
    private mutating func recordAudit(
        kind: AuditEventKind,
        tier: DelayTier?,
        summary: String,
        at timestamp: Date
    ) -> AuditEntry {
        let entry = AuditEntry(timestamp: timestamp, kind: kind, tier: tier, summary: summary)
        auditLog.append(entry)
        if auditLog.count > Self.maxAuditEntries {
            auditLog.removeFirst(auditLog.count - Self.maxAuditEntries)
        }
        return entry
    }

    public mutating func markIntentionalRestart(at now: Date) {
        bootCircuitBreaker.lastIntentionalRestartAt = now
    }

    public mutating func consumeIntentionalRestartIfRecent(at now: Date, windowSeconds: TimeInterval = 90) -> Bool {
        guard let markedAt = bootCircuitBreaker.lastIntentionalRestartAt,
              now.timeIntervalSince(markedAt) >= 0,
              now.timeIntervalSince(markedAt) <= windowSeconds
        else {
            return false
        }
        bootCircuitBreaker.lastIntentionalRestartAt = nil
        return true
    }

    // MARK: - Block Sets & Rolling Budgets (v1.6)

    public mutating func advanceMonotonicUsageCursor(
        continuousSeconds: TimeInterval,
        bootSessionID: String,
        verifiedWallDelta: TimeInterval = 0
    ) {
        let clampedContinuous = max(0, continuousSeconds)
        if let lastBoot = lastUsageBootSessionID,
           let lastCont = lastUsageContinuousSeconds,
           lastBoot == bootSessionID
        {
            let delta = clampedContinuous - lastCont
            if delta > 0 {
                monotonicUsageCursorSeconds += min(delta, 60.0)
            }
        } else if lastUsageBootSessionID != nil && verifiedWallDelta > 0 {
            monotonicUsageCursorSeconds += min(verifiedWallDelta, 24 * 3600)
        }
        lastUsageBootSessionID = bootSessionID
        lastUsageContinuousSeconds = clampedContinuous
    }

    public mutating func setMonotonicUsageCursorForTesting(_ seconds: TimeInterval) {
        monotonicUsageCursorSeconds = max(monotonicUsageCursorSeconds, seconds)
    }

    /// Charges active usage seconds against all schedule-active rolling/daily Block Sets whose app or domain matches.
    /// Returns `true` if any set's `isBudgetExhausted` state transitioned.
    @discardableResult
    public mutating func recordBlockSetUsage(
        bundleIdentifier: String?,
        processName: String?,
        activeBrowserHost: String?,
        runningAppTokens: Set<String>? = nil,
        isUserActive: Bool,
        deltaSeconds: Int,
        at now: Date,
        calendar: Calendar = .current
    ) -> Bool {
        guard deltaSeconds > 0, !configuration.appBlocker.blockSets.isEmpty else { return false }
        let dayKey = TemporaryAllowanceLease.dayKey(for: now, calendar: calendar)
        let normBundle = bundleIdentifier.map(PolicyConfiguration.canonicalAppToken)
        let normProc = processName.map(PolicyConfiguration.canonicalAppToken)
        let normHost = activeBrowserHost.map(DNSFilterEngine.normalizeHost)
        let prevStatuses = computeBlockSetStatuses(at: now, calendar: calendar)

        var chargedAny = false
        for set in configuration.appBlocker.blockSets where set.isScheduleActive(at: now, calendar: calendar) {
            switch set.budget {
            case .alwaysBlock:
                continue
            case .daily, .rolling:
                break
            }

            let appTokens = Set(set.effectiveApps.map(PolicyConfiguration.canonicalAppToken).filter { !$0.isEmpty })
            let domainSet = Set(set.effectiveDomains.map(DNSFilterEngine.normalizeHost).filter { !$0.isEmpty })

            var matched = false
            if isUserActive {
                if !appTokens.isEmpty {
                    if let normBundle, !normBundle.isEmpty, appTokens.contains(normBundle) { matched = true }
                    if !matched, let normProc, !normProc.isEmpty, appTokens.contains(normProc) { matched = true }
                }
                if !matched, let normHost, !normHost.isEmpty, !domainSet.isEmpty {
                    if DNSFilterEngine.matchesDomainSet(normHost, in: domainSet) {
                        matched = true
                    }
                }
            }
            if !matched, let runningAppTokens, !appTokens.isEmpty {
                if !runningAppTokens.isDisjoint(with: appTokens) {
                    matched = true
                }
            }

            if matched {
                var state = blockSetUsageLedger[set.id] ?? BlockSetRollingUsageState()
                state.recordActiveSeconds(deltaSeconds, atMonotonicSeconds: monotonicUsageCursorSeconds, dayKey: dayKey)
                blockSetUsageLedger[set.id] = state
                chargedAny = true
            }
        }

        guard chargedAny else { return false }
        let nextStatuses = computeBlockSetStatuses(at: now, calendar: calendar)
        for set in configuration.appBlocker.blockSets {
            if prevStatuses[set.id]?.isBudgetExhausted != nextStatuses[set.id]?.isBudgetExhausted {
                return true
            }
        }
        return false
    }

    public func computeBlockSetStatuses(
        at now: Date,
        calendar: Calendar = .current
    ) -> [UUID: BlockSetRuntimeStatus] {
        guard !configuration.appBlocker.blockSets.isEmpty else { return [:] }
        let dayKey = TemporaryAllowanceLease.dayKey(for: now, calendar: calendar)
        var result: [UUID: BlockSetRuntimeStatus] = [:]
        result.reserveCapacity(configuration.appBlocker.blockSets.count)

        for set in configuration.appBlocker.blockSets {
            let schedActive = set.isScheduleActive(at: now, calendar: calendar)
            let usage = blockSetUsageLedger[set.id] ?? BlockSetRollingUsageState()
            switch set.budget.normalized {
            case .alwaysBlock:
                result[set.id] = BlockSetRuntimeStatus(
                    blockSetID: set.id,
                    isScheduleActive: schedActive,
                    isCurrentlyEnforcing: schedActive,
                    isBudgetExhausted: schedActive,
                    usedSecondsInWindow: 0,
                    budgetSeconds: nil,
                    nextAllowanceAvailableInSeconds: nil
                )
            case let .daily(minutes):
                let budgetSec = minutes * 60
                let used = usage.dailyUsedSeconds(forDayKey: dayKey)
                let exhausted = used >= budgetSec
                result[set.id] = BlockSetRuntimeStatus(
                    blockSetID: set.id,
                    isScheduleActive: schedActive,
                    isCurrentlyEnforcing: schedActive && exhausted,
                    isBudgetExhausted: exhausted,
                    usedSecondsInWindow: used,
                    budgetSeconds: budgetSec,
                    nextAllowanceAvailableInSeconds: nil
                )
            case let .rolling(allowedMinutes, windowMinutes):
                let budgetSec = allowedMinutes * 60
                let used = usage.rollingUsedSeconds(
                    windowMinutes: windowMinutes,
                    atMonotonicSeconds: monotonicUsageCursorSeconds
                )
                let exhausted = used >= budgetSec
                let nextIn = exhausted
                    ? usage.nextAllowanceAvailableInSeconds(
                        allowedMinutes: allowedMinutes,
                        windowMinutes: windowMinutes,
                        atMonotonicSeconds: monotonicUsageCursorSeconds
                    )
                    : 0
                result[set.id] = BlockSetRuntimeStatus(
                    blockSetID: set.id,
                    isScheduleActive: schedActive,
                    isCurrentlyEnforcing: schedActive && exhausted,
                    isBudgetExhausted: exhausted,
                    usedSecondsInWindow: used,
                    budgetSeconds: budgetSec,
                    nextAllowanceAvailableInSeconds: nextIn
                )
            }
        }
        return result
    }

    public func activeEnforcingBlockSetDomains(at now: Date, calendar: Calendar = .current) -> Set<String> {
        let statuses = computeBlockSetStatuses(at: now, calendar: calendar)
        var domains = Set<String>()
        for set in configuration.appBlocker.blockSets where statuses[set.id]?.isCurrentlyEnforcing == true {
            domains.formUnion(set.effectiveDomains)
        }
        return domains
    }

    public func exhaustedRollingBlockSetDomains(at now: Date, calendar: Calendar = .current) -> Set<String> {
        let statuses = computeBlockSetStatuses(at: now, calendar: calendar)
        var domains = Set<String>()
        for set in configuration.appBlocker.blockSets
        where set.budget.isRolling && statuses[set.id]?.isCurrentlyEnforcing == true {
            domains.formUnion(set.effectiveDomains)
        }
        return domains
    }

    public func activeEnforcingBlockSetApps(at now: Date, calendar: Calendar = .current) -> (apps: Set<String>, reasons: [String: String]) {
        let statuses = computeBlockSetStatuses(at: now, calendar: calendar)
        var apps = Set<String>()
        var reasons: [String: String] = [:]
        for set in configuration.appBlocker.blockSets where statuses[set.id]?.isCurrentlyEnforcing == true {
            let label: String
            if set.budget == .alwaysBlock {
                label = "Block Set '\(set.name)'"
            } else {
                label = "Budget Exhausted (\(set.budget.displaySummary)): '\(set.name)'"
            }
            for rawApp in set.effectiveApps {
                apps.insert(rawApp)
                reasons[PolicyConfiguration.canonicalAppToken(rawApp)] = label
            }
        }
        return (apps, reasons)
    }

    // MARK: - Frozen Screen Lock (v1.6)

    public func rawFrozenScreenDemand(
        at now: Date,
        calendar: Calendar = .current
    ) -> (active: Bool, reason: String?, until: Date?) {
        let evalNow = effectiveVerificationNow(from: now)
        if let lockedUntil = configuration.appBlocker.frozenScreenLockedUntil, evalNow < lockedUntil {
            return (true, "Frozen Screen Lock active", lockedUntil)
        }
        let schedule = configuration.appBlocker.dailySchedule
        if schedule.enabled && schedule.enforcesFrozenScreenOverlay && schedule.isActive(at: evalNow, calendar: calendar) {
            if let overrideUntil = configuration.appBlocker.frozenScreenScheduleOverrideUntil, evalNow < overrideUntil {
                return (false, nil, nil)
            }
            return (true, "Scheduled Frozen Lock (\(schedule.formattedRange))", nil)
        }
        return (false, nil, nil)
    }

    public mutating func unlockFrozenScreen(
        passcode: String,
        at now: Date,
        calendar: Calendar = .current
    ) throws {
        guard let digest = passcodeDigest, digest.verify(passcode: passcode) else {
            recordAudit(
                kind: .overrideFailedInvalidPasscode,
                tier: .critical,
                summary: "Rejected invalid passcode attempt to unlock Frozen Screen.",
                at: now
            )
            throw PolicyError.invalidPasscode
        }
        configuration.appBlocker.frozenScreenLockedUntil = nil
        let schedule = configuration.appBlocker.dailySchedule
        if schedule.enabled && schedule.enforcesFrozenScreenOverlay && schedule.isActive(at: now, calendar: calendar) {
            // Compute end of the current active schedule window so it doesn't immediately re-lock.
            let comps = calendar.dateComponents([.year, .month, .day, .hour, .minute], from: now)
            let curTotal = (comps.hour ?? 0) * 60 + (comps.minute ?? 0)
            let endTotal = schedule.endHour * 60 + schedule.endMinute
            var endComps = DateComponents()
            endComps.year = comps.year
            endComps.month = comps.month
            endComps.day = (comps.day ?? 1) + (endTotal <= curTotal ? 1 : 0)
            endComps.hour = schedule.endHour
            endComps.minute = schedule.endMinute
            configuration.appBlocker.frozenScreenScheduleOverrideUntil = calendar.date(from: endComps)
                ?? now.addingTimeInterval(8 * 3600)
        }
        recordAudit(
            kind: .overriddenWithPasscode,
            tier: .critical,
            summary: "Unlocked Frozen Screen via emergency override passcode.",
            at: now
        )
    }

    private static func normalizeLowercaseDomains(_ raw: [String]) -> Set<String> {
        Set(raw.compactMap { item in
            let cleaned = item
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .trimmingCharacters(in: CharacterSet(charactersIn: "."))
                .lowercased()
            return cleaned.isEmpty ? nil : cleaned
        })
    }

    private static func normalizeBrainEntries(_ raw: [String], maxLen: Int, maxCount: Int) -> Set<String> {
        var cleaned: [String] = []
        var seen = Set<String>()
        for entry in raw {
            let norm = String(
                entry
                    .components(separatedBy: .controlCharacters)
                    .joined(separator: " ")
                    .split(whereSeparator: { $0.isWhitespace })
                    .joined(separator: " ")
                    .lowercased()
                    .prefix(maxLen)
            ).trimmingCharacters(in: .whitespacesAndNewlines)
            guard norm.count >= 2, !seen.contains(norm) else { continue }
            seen.insert(norm)
            cleaned.append(norm)
        }
        cleaned.sort()
        return Set(cleaned.prefix(maxCount))
    }

    private static func normalizeLowercaseTokens(_ raw: [String]) -> Set<String> {
        Set(raw.compactMap { item in
            let cleaned = item.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return cleaned.isEmpty ? nil : cleaned
        })
    }

    private static func normalizeTrimmedTokens(_ raw: [String]) -> Set<String> {
        Set(raw.compactMap { item in
            let cleaned = item.trimmingCharacters(in: .whitespacesAndNewlines)
            return cleaned.isEmpty ? nil : cleaned
        })
    }

    private static func normalizeWebPatterns(_ raw: [String]) -> Set<String> {
        Set(raw.compactMap { item in
            let cleaned = KeywordMatcher.normalizeWebPattern(item)
            return cleaned.isEmpty ? nil : cleaned
        })
    }

    private mutating func applyServiceBlockMutation(serviceID: String, scope: MixedServiceScope?) {
        let normalizedID = serviceID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let item = ServiceCatalog.service(id: normalizedID) else { return }
        let effectiveScope = scope.map { item.supportsAppScope ? $0 : .webOnly }

        // If loosening/narrowing a service that is currently covered by a legacy pack,
        // expand the legacy pack into explicit per-service entries so remaining services stay blocked.
        if let legacyPack = item.legacyPack,
           configuration.webFilter.enabledCategoryPacks.contains(legacyPack)
        {
            let shouldExpand: Bool
            if let effectiveScope {
                let packScope: MixedServiceScope = item.supportsAppScope ? .appAndWeb : .webOnly
                shouldExpand = !effectiveScope.covers(packScope)
            } else {
                shouldExpand = true
            }
            if shouldExpand {
                configuration.webFilter.enabledCategoryPacks.remove(legacyPack)
                for sibling in ServiceCatalog.services(forLegacyPack: legacyPack) where sibling.id != item.id {
                    let siblingScope: MixedServiceScope = sibling.supportsAppScope ? .appAndWeb : .webOnly
                    if configuration.webFilter.serviceBlocks[sibling.id] == nil {
                        configuration.webFilter.serviceBlocks[sibling.id] = siblingScope
                    }
                    if let legacyMixed = sibling.legacyMixedService,
                       configuration.webFilter.mixedServiceScope(for: legacyMixed) == nil
                    {
                        configuration.webFilter.setMixedServiceScope(siblingScope, for: legacyMixed)
                    }
                }
            }
        }

        if let effectiveScope {
            configuration.webFilter.serviceBlocks[item.id] = effectiveScope
            if let legacyMixed = item.legacyMixedService {
                configuration.webFilter.setMixedServiceScope(effectiveScope, for: legacyMixed)
            }
        } else {
            configuration.webFilter.serviceBlocks.removeValue(forKey: item.id)
            if let legacyMixed = item.legacyMixedService {
                configuration.webFilter.setMixedServiceScope(nil, for: legacyMixed)
            }
        }
    }

    private mutating func applyServiceCategoryMutation(category: ServiceCategory, enabled: Bool) {
        let items = ServiceCatalog.services(in: category)
        if enabled {
            for item in items {
                let desired: MixedServiceScope = item.supportsAppScope ? .appAndWeb : .webOnly
                configuration.webFilter.serviceBlocks[item.id] = desired
                if let legacyMixed = item.legacyMixedService {
                    configuration.webFilter.setMixedServiceScope(desired, for: legacyMixed)
                }
            }
            return
        }

        let itemIDs = Set(items.map(\.id))
        for pack in category.legacyPacks where configuration.webFilter.enabledCategoryPacks.contains(pack) {
            configuration.webFilter.enabledCategoryPacks.remove(pack)
            // Preserve siblings from other categories if a legacy pack spanned multiple categories (e.g. Discord in Gaming & Chat).
            for sibling in ServiceCatalog.services(forLegacyPack: pack) where !itemIDs.contains(sibling.id) {
                let siblingScope: MixedServiceScope = sibling.supportsAppScope ? .appAndWeb : .webOnly
                if configuration.webFilter.serviceBlocks[sibling.id] == nil {
                    configuration.webFilter.serviceBlocks[sibling.id] = siblingScope
                }
                if let legacyMixed = sibling.legacyMixedService,
                   configuration.webFilter.mixedServiceScope(for: legacyMixed) == nil
                {
                    configuration.webFilter.setMixedServiceScope(siblingScope, for: legacyMixed)
                }
            }
        }
        for item in items {
            configuration.webFilter.serviceBlocks.removeValue(forKey: item.id)
            if let legacyMixed = item.legacyMixedService {
                configuration.webFilter.setMixedServiceScope(nil, for: legacyMixed)
            }
        }
    }
}

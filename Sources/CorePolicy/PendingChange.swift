import Foundation

/// Lifecycle status of a pending loosening or uninstall change evaluated at a point in time.
public enum PendingChangeStatus: Equatable, Sendable {
    case coolingDown(remaining: TimeInterval)
    case readyToConfirm(expiresIn: TimeInterval)
    case expired
}

/// A queued loosening change or uninstall request awaiting its cooldown and 30-minute confirmation window.
public struct PendingChange: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let tier: DelayTier
    public let mutation: QueuedPolicyMutation
    public let requestedAt: Date
    public let readyAt: Date
    public let expiresAt: Date

    public init(
        id: UUID = UUID(),
        tier: DelayTier,
        mutation: QueuedPolicyMutation,
        requestedAt: Date,
        delay: TimeInterval,
        confirmationWindow: TimeInterval = CooldownConstants.confirmationWindow
    ) {
        self.id = id
        self.tier = tier
        self.mutation = mutation
        self.requestedAt = requestedAt
        self.readyAt = requestedAt.addingTimeInterval(delay)
        self.expiresAt = self.readyAt.addingTimeInterval(confirmationWindow)
    }

    private init(
        id: UUID,
        tier: DelayTier,
        mutation: QueuedPolicyMutation,
        requestedAt: Date,
        readyAt: Date,
        expiresAt: Date
    ) {
        self.id = id
        self.tier = tier
        self.mutation = mutation
        self.requestedAt = requestedAt
        self.readyAt = readyAt
        self.expiresAt = expiresAt
    }

    /// Returns a copy with `requestedAt`, `readyAt`, and `expiresAt` shifted uniformly (used by monotonic clock-tamper defense).
    public func shifted(by delta: TimeInterval) -> PendingChange {
        PendingChange(
            id: id,
            tier: tier,
            mutation: mutation,
            requestedAt: requestedAt.addingTimeInterval(delta),
            readyAt: readyAt.addingTimeInterval(delta),
            expiresAt: expiresAt.addingTimeInterval(delta)
        )
    }

    /// Evaluates the current lifecycle status at `now`.
    public func status(at now: Date) -> PendingChangeStatus {
        if now < readyAt {
            return .coolingDown(remaining: readyAt.timeIntervalSince(now))
        }
        if now <= expiresAt {
            return .readyToConfirm(expiresIn: expiresAt.timeIntervalSince(now))
        }
        return .expired
    }
}

/// Kind of event recorded in the CoreGuard audit log.
public enum AuditEventKind: String, Codable, Equatable, Sendable {
    case appliedImmediately
    case queuedPending
    case confirmedPending
    case overriddenWithPasscode
    case overrideFailedInvalidPasscode
    case cancelledPending
    case expiredPending
    case tamperDefended
    case uninstallAuthorized

    public var displayTitle: String {
        switch self {
        case .appliedImmediately: return "Applied"
        case .queuedPending: return "Queued"
        case .confirmedPending: return "Confirmed"
        case .overriddenWithPasscode: return "Passcode Override"
        case .overrideFailedInvalidPasscode: return "Invalid Passcode"
        case .cancelledPending: return "Cancelled"
        case .expiredPending: return "Expired"
        case .tamperDefended: return "Tamper Defended"
        case .uninstallAuthorized: return "Uninstall Authorized"
        }
    }
}

/// Immutable audit log entry describing a policy transition or authorization event.
public struct AuditEntry: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let kind: AuditEventKind
    public let tier: DelayTier?
    public let summary: String

    public init(
        id: UUID = UUID(),
        timestamp: Date,
        kind: AuditEventKind,
        tier: DelayTier? = nil,
        summary: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.kind = kind
        self.tier = tier
        self.summary = summary
    }
}

/// Result returned by `PolicyEngine.submit(_:at:)`.
public enum ActionOutcome: Equatable, Sendable {
    case appliedImmediately(AuditEntry)
    case queuedPending(PendingChange)
    case noOp
}

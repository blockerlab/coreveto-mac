import Foundation

/// Fixed bounds and defaults for the Asymmetric Cooldown Delay engine.
public enum CooldownConstants {
    /// Minimum allowed cooldown delay: 0 seconds (instant confirmation mode for testing/no-delay setups).
    public static let minimumDelay: TimeInterval = 0

    /// Maximum allowed cooldown delay: 48 hours (172,800 seconds).
    public static let maximumDelay: TimeInterval = 48 * 60 * 60

    /// Confirmation window duration after a cooldown elapses: 30 minutes (1,800 seconds).
    public static let confirmationWindow: TimeInterval = 30 * 60

    /// Default cooldown delay: 15 minutes (900 seconds). Unified single delay by default.
    public static let defaultStandardDelay: TimeInterval = 15 * 60

    /// Default critical minimum delay matches standard delay (single unified Cooldown Delay).
    public static let defaultCriticalMinimumDelay: TimeInterval = 15 * 60

    /// Validates that a delay falls within the supported 5m–48h bounds.
    public static func validateDelay(_ delay: TimeInterval) throws {
        guard delay.isFinite, delay >= minimumDelay, delay <= maximumDelay else {
            throw PolicyError.delayOutOfBounds(
                min: minimumDelay,
                max: maximumDelay,
                actual: delay
            )
        }
    }
}

/// Security tier determining which delay floor applies to a loosening mutation.
public enum DelayTier: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    /// Applies to standard policy relaxations (e.g., removing a blocked domain or focus app).
    case standard

    /// Applies to critical shields (DNS/pf enforcement, unmanaged browser blocking, daemon protection, uninstall).
    case critical

    public var displayName: String {
        switch self {
        case .standard:
            return "Standard"
        case .critical:
            return "Critical Shield"
        }
    }
}

/// Two-tier cooldown duration configuration.
public struct CooldownSettings: Codable, Equatable, Sendable {
    /// Delay applied to standard loosening actions (`5m`–`48h`).
    public private(set) var standardDelay: TimeInterval

    /// Minimum delay floor enforced for critical shield loosening and uninstall (`5m`–`48h`).
    public private(set) var criticalMinimumDelay: TimeInterval

    /// When true (default), tightening protections apply immediately; when false, even tightening waits out Cooldown.
    public private(set) var permitDirectTightening: Bool

    public init(
        standardDelay: TimeInterval = CooldownConstants.defaultStandardDelay,
        criticalMinimumDelay: TimeInterval = CooldownConstants.defaultCriticalMinimumDelay,
        permitDirectTightening: Bool = true
    ) throws {
        try CooldownConstants.validateDelay(standardDelay)
        try CooldownConstants.validateDelay(criticalMinimumDelay)
        self.standardDelay = standardDelay
        self.criticalMinimumDelay = criticalMinimumDelay
        self.permitDirectTightening = permitDirectTightening
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.standardDelay = try c.decode(TimeInterval.self, forKey: .standardDelay)
        self.criticalMinimumDelay = try c.decode(TimeInterval.self, forKey: .criticalMinimumDelay)
        self.permitDirectTightening = try c.decodeIfPresent(Bool.self, forKey: .permitDirectTightening) ?? true
    }

    /// Returns the effective cooldown duration for the given security tier.
    ///
    /// Critical shields use `max(standardDelay, criticalMinimumDelay)` so raising
    /// the standard delay automatically raises the critical delay floor as well.
    public func effectiveDelay(for tier: DelayTier) -> TimeInterval {
        switch tier {
        case .standard:
            return standardDelay
        case .critical:
            return max(standardDelay, criticalMinimumDelay)
        }
    }

    mutating func setStandardDelay(_ newDelay: TimeInterval) throws {
        try CooldownConstants.validateDelay(newDelay)
        standardDelay = newDelay
    }

    mutating func setCriticalMinimumDelay(_ newDelay: TimeInterval) throws {
        try CooldownConstants.validateDelay(newDelay)
        criticalMinimumDelay = newDelay
    }

    mutating func setPermitDirectTightening(_ allow: Bool) {
        permitDirectTightening = allow
    }
}

/// Domain errors produced by the CorePolicy engine.
public enum PolicyError: Error, Equatable, Sendable, LocalizedError {
    case delayOutOfBounds(min: TimeInterval, max: TimeInterval, actual: TimeInterval)
    case emptyPasscode
    case invalidPasscodeDigestFormat
    case noPasscodeConfigured
    case invalidPasscode
    case pendingChangeNotFound(UUID)
    case duplicatePendingChange(existingID: UUID)
    case cooldownNotElapsed(remaining: TimeInterval)
    case focusSessionLocked(until: Date)
    case newAppsLockedCompletely
    case confirmationWindowExpired
    case invalidDNSProviderConfiguration(String)
    case profileRemovalPasscodeLocked
    case profileAlreadyInstalledNeedsUnlock(String)
    case dailyAllowanceUnavailable(String)
    case invalidRemoteFeedURL(String)
    case protectedTargetCannotBeBlocked(String)
    case unsafeProtectedFolderPath(String)
    case inboxEntryNotFound(String)
    case inboxEntryNotReversible(String)
    case unsafeInstallFolder(String)
    case megaPublisherConfirmationRequired(String)
    case invalidTrustScope(String)
    case unsafeDeveloperWorkspacePath(String)
    case installWindowBlockedByCommitmentLock(until: Date)
    case noCustodianConfigured
    case invalidCustodianPublicKey
    case invalidCustodianToken
    case invalidWitnessWebhookURL

    public var errorDescription: String? {
        switch self {
        case let .delayOutOfBounds(min, max, actual):
            return "Cooldown delay \(Int(actual))s must be between \(Int(min))s (0m) and \(Int(max))s (48h)."
        case .emptyPasscode:
            return "Override passcode cannot be empty."
        case .invalidPasscodeDigestFormat:
            return "Stored SHA-256 passcode digest has an invalid format."
        case .noPasscodeConfigured:
            return "No SHA-256 emergency override passcode is configured."
        case .invalidPasscode:
            return "The supplied override passcode is incorrect."
        case let .pendingChangeNotFound(id):
            return "Pending change \(id.uuidString) was not found."
        case let .duplicatePendingChange(existingID):
            return "An identical pending change (\(existingID.uuidString)) is already active."
        case let .cooldownNotElapsed(remaining):
            return "Cooldown has not elapsed; \(Int(ceil(remaining)))s remaining."
        case let .focusSessionLocked(until):
            return "A timed Focus Commitment Lock is active until \(until.formatted(date: .abbreviated, time: .shortened)); loosening changes cannot be confirmed yet."
        case .newAppsLockedCompletely:
            return "New App Lock is active; new applications cannot be approved until New App Guard is stepped down via cooldown."
        case .confirmationWindowExpired:
            return "The 30-minute confirmation window has expired; submit a new request."
        case let .invalidDNSProviderConfiguration(reason):
            return "Invalid DNS provider configuration: \(reason)"
        case .profileRemovalPasscodeLocked:
            return "Profile removal passwords are locked while shields are active. Wait out a Critical Cooldown or enter your SHA-256 override passcode."
        case let .profileAlreadyInstalledNeedsUnlock(name):
            return "'\(name)' is already installed with a removal password. Unlock Profile Removal Passwords via Critical Cooldown or SHA-256 override before replacing it."
        case let .dailyAllowanceUnavailable(reason):
            return reason
        case let .invalidRemoteFeedURL(reason):
            return reason
        case let .protectedTargetCannotBeBlocked(target):
            return "'\(target)' is protected by CoreVeto or macOS (App Protector / core system service) and cannot be added to app blocklists."
        case let .unsafeProtectedFolderPath(path):
            return "'\(path)' cannot be locked directly because protecting system roots or an entire user home directory would break macOS. Choose a specific subfolder or .app bundle instead."
        case let .inboxEntryNotFound(groupKey):
            return "App Inbox entry '\(groupKey)' was not found."
        case let .inboxEntryNotReversible(reason):
            return "This block cannot be approved from the App Inbox: \(reason)"
        case let .unsafeInstallFolder(path):
            return "'\(path)' is a broad or shared location and cannot be trusted as an Install Folder rule."
        case let .megaPublisherConfirmationRequired(publisher):
            return "Confirm mega-publisher trust for '\(publisher)' before allowing all apps signed by this Team ID."
        case let .invalidTrustScope(reason):
            return reason
        case let .unsafeDeveloperWorkspacePath(path):
            return "'\(path)' is a broad user directory or system folder and cannot be added as a Developer Workspace. Choose a dedicated subfolder such as ~/Projects/my-app."
        case let .installWindowBlockedByCommitmentLock(until):
            return "Install New App window is disabled while Commitment Lock is active until \(until.formatted(date: .abbreviated, time: .shortened))."
        case .noCustodianConfigured:
            return "No offline custodian public key is configured."
        case .invalidCustodianPublicKey:
            return "The supplied custodian public key is invalid (expected P-256 X9.63 base64)."
        case .invalidCustodianToken:
            return "The supplied custodian unlock token is invalid, expired, or does not match this pending change."
        case .invalidWitnessWebhookURL:
            return "Witness webhook URL must be a valid https://... address."
        }
    }
}

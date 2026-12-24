import CryptoKit
import Foundation
import Security

/// Progressive hardware boot / Recovery Mode lock mode.
public enum HardwareBootLockMode: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case off
    case partnerMDM
    case localSelfMDM

    public var displayTitle: String {
        switch self {
        case .off: return "Off"
        case .partnerMDM: return "Partner MDM (Recommended)"
        case .localSelfMDM: return "Local Self-MDM (Experimental)"
        }
    }

    public var strictnessRank: Int {
        switch self {
        case .off: return 0
        case .partnerMDM: return 1
        case .localSelfMDM: return 2
        }
    }
}

public enum MacHardwareArchitecture: String, Codable, Equatable, Sendable {
    case appleSilicon
    case intel
    case unknown
}

/// Live OS-reported MDM, Supervision, Bootstrap Token, FileVault Volume Owner, and Intel EFI password status.
public struct HardwareBootStatus: Codable, Equatable, Sendable {
    public static let unknown = HardwareBootStatus()

    public var architecture: MacHardwareArchitecture
    public var macOSVersion: String
    public var isAppleSiliconRecoveryLockSupported: Bool
    public var isMDMEnrolled: Bool
    public var isUserApprovedMDM: Bool
    public var isSupervised: Bool
    public var mdmServerURL: String?
    public var bootstrapTokenSupported: Bool
    public var bootstrapTokenEscrowed: Bool
    public var hasFileVaultVolumeOwner: Bool
    public var intelFirmwarePasswordEnabled: Bool?
    public var checkedAt: Date

    public init(
        architecture: MacHardwareArchitecture = .unknown,
        macOSVersion: String = "",
        isAppleSiliconRecoveryLockSupported: Bool = false,
        isMDMEnrolled: Bool = false,
        isUserApprovedMDM: Bool = false,
        isSupervised: Bool = false,
        mdmServerURL: String? = nil,
        bootstrapTokenSupported: Bool = false,
        bootstrapTokenEscrowed: Bool = false,
        hasFileVaultVolumeOwner: Bool = false,
        intelFirmwarePasswordEnabled: Bool? = nil,
        checkedAt: Date = Date(timeIntervalSince1970: 0)
    ) {
        self.architecture = architecture
        self.macOSVersion = macOSVersion
        self.isAppleSiliconRecoveryLockSupported = isAppleSiliconRecoveryLockSupported
        self.isMDMEnrolled = isMDMEnrolled
        self.isUserApprovedMDM = isUserApprovedMDM
        self.isSupervised = isSupervised
        self.mdmServerURL = mdmServerURL
        self.bootstrapTokenSupported = bootstrapTokenSupported
        self.bootstrapTokenEscrowed = bootstrapTokenEscrowed
        self.hasFileVaultVolumeOwner = hasFileVaultVolumeOwner
        self.intelFirmwarePasswordEnabled = intelFirmwarePasswordEnabled
        self.checkedAt = checkedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.architecture = try c.decodeIfPresent(MacHardwareArchitecture.self, forKey: .architecture) ?? .unknown
        self.macOSVersion = try c.decodeIfPresent(String.self, forKey: .macOSVersion) ?? ""
        self.isAppleSiliconRecoveryLockSupported = try c.decodeIfPresent(Bool.self, forKey: .isAppleSiliconRecoveryLockSupported) ?? false
        self.isMDMEnrolled = try c.decodeIfPresent(Bool.self, forKey: .isMDMEnrolled) ?? false
        self.isUserApprovedMDM = try c.decodeIfPresent(Bool.self, forKey: .isUserApprovedMDM) ?? false
        self.isSupervised = try c.decodeIfPresent(Bool.self, forKey: .isSupervised) ?? false
        self.mdmServerURL = try c.decodeIfPresent(String.self, forKey: .mdmServerURL)
        self.bootstrapTokenSupported = try c.decodeIfPresent(Bool.self, forKey: .bootstrapTokenSupported) ?? false
        self.bootstrapTokenEscrowed = try c.decodeIfPresent(Bool.self, forKey: .bootstrapTokenEscrowed) ?? false
        self.hasFileVaultVolumeOwner = try c.decodeIfPresent(Bool.self, forKey: .hasFileVaultVolumeOwner) ?? false
        self.intelFirmwarePasswordEnabled = try c.decodeIfPresent(Bool.self, forKey: .intelFirmwarePasswordEnabled)
        self.checkedAt = try c.decodeIfPresent(Date.self, forKey: .checkedAt) ?? Date(timeIntervalSince1970: 0)
    }
}

/// Secret-free state persisted in `PolicyEngine` for Local Loopback Self-MDM (Way 2).
/// Never stores plaintext Recovery Lock passwords, push tokens, or private keys.
public struct LocalSelfMDMState: Codable, Equatable, Sendable {
    public static let defaultPort: UInt16 = 54443
    public static let apnsWarningThresholdDays = 30
    public static let apnsAutoDisarmThresholdDays = 7
    public static let liveCheckInMaxAgeSeconds: TimeInterval = 15 * 60

    public var port: UInt16
    public var apnsTopic: String?
    public var apnsCertExpiresAt: Date?
    public var enrolledDeviceUDID: String?
    public var hasPushToken: Bool
    public var bootstrapTokenEscrowedLocally: Bool
    public var lastSecurityInfoAt: Date?
    public var recoveryLockVerifiedActive: Bool?
    public var recoveryCardVerifiedAt: Date?
    public var recoveryCardCheckTag: String?
    public var recoveryLockArmedAt: Date?
    public var autoDisarmTriggeredAt: Date?
    public var lastMDMError: String?

    public init(
        port: UInt16 = LocalSelfMDMState.defaultPort,
        apnsTopic: String? = nil,
        apnsCertExpiresAt: Date? = nil,
        enrolledDeviceUDID: String? = nil,
        hasPushToken: Bool = false,
        bootstrapTokenEscrowedLocally: Bool = false,
        lastSecurityInfoAt: Date? = nil,
        recoveryLockVerifiedActive: Bool? = nil,
        recoveryCardVerifiedAt: Date? = nil,
        recoveryCardCheckTag: String? = nil,
        recoveryLockArmedAt: Date? = nil,
        autoDisarmTriggeredAt: Date? = nil,
        lastMDMError: String? = nil
    ) {
        self.port = port
        self.apnsTopic = apnsTopic
        self.apnsCertExpiresAt = apnsCertExpiresAt
        self.enrolledDeviceUDID = enrolledDeviceUDID
        self.hasPushToken = hasPushToken
        self.bootstrapTokenEscrowedLocally = bootstrapTokenEscrowedLocally
        self.lastSecurityInfoAt = lastSecurityInfoAt
        self.recoveryLockVerifiedActive = recoveryLockVerifiedActive
        self.recoveryCardVerifiedAt = recoveryCardVerifiedAt
        self.recoveryCardCheckTag = recoveryCardCheckTag
        self.recoveryLockArmedAt = recoveryLockArmedAt
        self.autoDisarmTriggeredAt = autoDisarmTriggeredAt
        self.lastMDMError = lastMDMError
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.port = try c.decodeIfPresent(UInt16.self, forKey: .port) ?? Self.defaultPort
        self.apnsTopic = try c.decodeIfPresent(String.self, forKey: .apnsTopic)
        self.apnsCertExpiresAt = try c.decodeIfPresent(Date.self, forKey: .apnsCertExpiresAt)
        self.enrolledDeviceUDID = try c.decodeIfPresent(String.self, forKey: .enrolledDeviceUDID)
        self.hasPushToken = try c.decodeIfPresent(Bool.self, forKey: .hasPushToken) ?? false
        self.bootstrapTokenEscrowedLocally = try c.decodeIfPresent(Bool.self, forKey: .bootstrapTokenEscrowedLocally) ?? false
        self.lastSecurityInfoAt = try c.decodeIfPresent(Date.self, forKey: .lastSecurityInfoAt)
        self.recoveryLockVerifiedActive = try c.decodeIfPresent(Bool.self, forKey: .recoveryLockVerifiedActive)
        self.recoveryCardVerifiedAt = try c.decodeIfPresent(Date.self, forKey: .recoveryCardVerifiedAt)
        self.recoveryCardCheckTag = try c.decodeIfPresent(String.self, forKey: .recoveryCardCheckTag)
        self.recoveryLockArmedAt = try c.decodeIfPresent(Date.self, forKey: .recoveryLockArmedAt)
        self.autoDisarmTriggeredAt = try c.decodeIfPresent(Date.self, forKey: .autoDisarmTriggeredAt)
        self.lastMDMError = try c.decodeIfPresent(String.self, forKey: .lastMDMError)
    }

    public func apnsDaysRemaining(at now: Date = Date()) -> Int? {
        guard let expires = apnsCertExpiresAt else { return nil }
        return Int(floor(expires.timeIntervalSince(now) / 86_400.0))
    }

    public func isAPNSExpiringSoon(at now: Date = Date()) -> Bool {
        guard let days = apnsDaysRemaining(at: now) else { return false }
        return days <= Self.apnsWarningThresholdDays
    }

    /// Safety Interlock 3: dead-man's switch triggers automatic Recovery Lock disarm at <= 7 days left.
    public func requiresAutoDisarmForAPNSExpiry(at now: Date = Date()) -> Bool {
        guard recoveryLockVerifiedActive == true,
              let days = apnsDaysRemaining(at: now)
        else {
            return false
        }
        return days <= Self.apnsAutoDisarmThresholdDays
    }
}

/// 6-gate safety pre-flight verifier (Interlocks 1 & 2) before `coreguardd` may ever arm `SetRecoveryLock`.
public struct LocalMDMPreFlightReport: Codable, Equatable, Sendable {
    public let appleSiliconAndOSReady: Bool
    public let supervisedMDMReady: Bool
    public let bootstrapTokenReady: Bool
    public let volumeOwnerReady: Bool
    public let apnsAndLiveCheckInReady: Bool
    public let recoveryCardVerified: Bool
    public let blockingReasons: [String]
    public let canArmRecoveryLock: Bool

    public static func evaluate(
        bootStatus: HardwareBootStatus,
        localState: LocalSelfMDMState,
        at now: Date = Date()
    ) -> LocalMDMPreFlightReport {
        var reasons: [String] = []

        let archReady = bootStatus.isAppleSiliconRecoveryLockSupported
        if !archReady {
            reasons.append("Requires an Apple Silicon Mac running macOS 11.5 or later.")
        }

        let supervisedReady = bootStatus.isSupervised && localState.hasPushToken
        if !supervisedReady {
            reasons.append("Mac must be Supervised and enrolled in CoreVeto Local Self-MDM with an active push token.")
        }

        let bootstrapReady = bootStatus.bootstrapTokenEscrowed || localState.bootstrapTokenEscrowedLocally
        if !bootstrapReady {
            reasons.append("Bootstrap Token must be escrowed (sudo profiles install -type bootstraptoken).")
        }

        let ownerReady = bootStatus.hasFileVaultVolumeOwner
        if !ownerReady {
            reasons.append("At least one valid FileVault Volume Owner is required.")
        }

        let hasFreshCheckIn = localState.lastSecurityInfoAt.map {
            abs(now.timeIntervalSince($0)) <= LocalSelfMDMState.liveCheckInMaxAgeSeconds
        } ?? false
        let apnsDaysOK = (localState.apnsDaysRemaining(at: now) ?? 0) > LocalSelfMDMState.apnsWarningThresholdDays
        let apnsReady = localState.apnsTopic != nil && apnsDaysOK && hasFreshCheckIn
        if !apnsReady {
            if localState.apnsTopic == nil {
                reasons.append("Import a valid APNs MDM push certificate (.p12) first.")
            } else if !apnsDaysOK {
                reasons.append("APNs push certificate must have more than 30 days remaining before arming Recovery Lock.")
            } else {
                reasons.append("Run a live SecurityInfo check-in within the last 15 minutes before arming.")
            }
        }

        let cardReady = localState.recoveryCardVerifiedAt != nil && localState.recoveryCardCheckTag != nil
        if !cardReady {
            reasons.append("Export and re-verify your encrypted Recovery Lock Card off-Mac before arming.")
        }

        return LocalMDMPreFlightReport(
            appleSiliconAndOSReady: archReady,
            supervisedMDMReady: supervisedReady,
            bootstrapTokenReady: bootstrapReady,
            volumeOwnerReady: ownerReady,
            apnsAndLiveCheckInReady: apnsReady,
            recoveryCardVerified: cardReady,
            blockingReasons: reasons,
            canArmRecoveryLock: reasons.isEmpty
        )
    }
}

public struct RecoveryLockCardPayload: Codable, Equatable, Sendable {
    public let createdAt: Date
    public let deviceUDID: String?
    public let recoveryLockPassword: String
    public let passwordCheckTag: String

    public init(
        createdAt: Date = Date(),
        deviceUDID: String? = nil,
        recoveryLockPassword: String,
        passwordCheckTag: String? = nil
    ) {
        self.createdAt = createdAt
        self.deviceUDID = deviceUDID
        self.recoveryLockPassword = recoveryLockPassword
        self.passwordCheckTag = passwordCheckTag ?? RecoveryLockCardCrypto.passwordCheckTag(for: recoveryLockPassword)
    }
}

/// Generates and seals Apple Silicon Recovery Lock passwords using AES-GCM + 100k-round SHA-256 KDF
/// matching `EncryptedProfileRecoveryCard`.
public enum RecoveryLockCardCrypto {
    private static let passwordAlphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")

    public static func generateRecoveryLockPassword() -> String {
        var bytes = [UInt8](repeating: 0, count: 20)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        if status != errSecSuccess {
            let fallback = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
            bytes = Array(fallback.prefix(20))
        }
        var groups: [String] = ["CVRL"]
        for g in 0 ..< 5 {
            var chars: [Character] = []
            for j in 0 ..< 4 {
                let idx = Int(bytes[g * 4 + j]) % passwordAlphabet.count
                chars.append(passwordAlphabet[idx])
            }
            groups.append(String(chars))
        }
        return groups.joined(separator: "-")
    }

    public static func passwordCheckTag(for password: String) -> String {
        let digest = SHA256.hash(data: Data(password.utf8))
        return digest.prefix(4).map { String(format: "%02X", $0) }.joined()
    }

    public static func seal(
        payload: RecoveryLockCardPayload,
        passphrase: String
    ) throws -> EncryptedProfileRecoveryCard {
        let cleaned = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            throw ProfileRecoveryCardError.emptyPassphrase
        }

        var salt = Data(count: 16)
        let status = salt.withUnsafeMutableBytes { buf -> OSStatus in
            guard let base = buf.baseAddress else { return errSecAllocate }
            return SecRandomCopyBytes(kSecRandomDefault, 16, base)
        }
        if status != errSecSuccess {
            salt = Data(SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) })
        }

        let key = deriveKey(
            passphraseData: Data(cleaned.utf8),
            salt: salt,
            iterations: ProfileRecoveryCardCrypto.defaultIterations
        )

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let plaintext = try encoder.encode(payload)
        let sealedBox = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealedBox.combined else {
            throw ProfileRecoveryCardError.invalidFormat
        }

        return EncryptedProfileRecoveryCard(
            schemaVersion: 1,
            createdAt: payload.createdAt,
            saltBase64: salt.base64EncodedString(),
            iterations: ProfileRecoveryCardCrypto.defaultIterations,
            ciphertextBase64: combined.base64EncodedString()
        )
    }

    public static func open(
        _ card: EncryptedProfileRecoveryCard,
        passphrase: String
    ) throws -> RecoveryLockCardPayload {
        let cleaned = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            throw ProfileRecoveryCardError.emptyPassphrase
        }
        guard card.schemaVersion == 1,
              card.iterations >= 10_000,
              card.iterations <= 2_000_000,
              let saltData = Data(base64Encoded: card.saltBase64),
              saltData.count >= 8,
              let combinedData = Data(base64Encoded: card.ciphertextBase64)
        else {
            throw ProfileRecoveryCardError.invalidFormat
        }

        let key = deriveKey(
            passphraseData: Data(cleaned.utf8),
            salt: saltData,
            iterations: card.iterations
        )

        let plaintext: Data
        do {
            let sealedBox = try AES.GCM.SealedBox(combined: combinedData)
            plaintext = try AES.GCM.open(sealedBox, using: key)
        } catch {
            throw ProfileRecoveryCardError.decryptionFailed
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let payload = try? decoder.decode(RecoveryLockCardPayload.self, from: plaintext) else {
            throw ProfileRecoveryCardError.invalidFormat
        }
        return payload
    }

    private static func deriveKey(
        passphraseData: Data,
        salt: Data,
        iterations: Int
    ) -> SymmetricKey {
        var initial = Data(capacity: salt.count + passphraseData.count)
        initial.append(salt)
        initial.append(passphraseData)
        var digest = Data(SHA256.hash(data: initial))

        if iterations > 1 {
            for _ in 1 ..< iterations {
                var roundInput = Data(capacity: digest.count + salt.count)
                roundInput.append(digest)
                roundInput.append(salt)
                digest = Data(SHA256.hash(data: roundInput))
            }
        }
        return SymmetricKey(data: digest)
    }
}

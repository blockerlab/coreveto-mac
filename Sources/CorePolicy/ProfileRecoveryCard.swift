import CryptoKit
import Foundation
import Security

/// Decrypted contents of an offline encrypted `.mobileconfig` recovery card.
public struct ProfileRecoveryCardPayload: Codable, Equatable, Sendable {
    public let createdAt: Date
    public let dnsRemovalPasscode: String?
    public let browserRemovalPasscode: String?

    public init(
        createdAt: Date = Date(),
        dnsRemovalPasscode: String?,
        browserRemovalPasscode: String?
    ) {
        self.createdAt = createdAt
        self.dnsRemovalPasscode = dnsRemovalPasscode
        self.browserRemovalPasscode = browserRemovalPasscode
    }
}

/// Password-protected, offline-safe JSON envelope containing `.mobileconfig` removal passwords.
public struct EncryptedProfileRecoveryCard: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let createdAt: Date
    public let saltBase64: String
    public let iterations: Int
    public let ciphertextBase64: String

    public init(
        schemaVersion: Int = 1,
        createdAt: Date,
        saltBase64: String,
        iterations: Int,
        ciphertextBase64: String
    ) {
        self.schemaVersion = schemaVersion
        self.createdAt = createdAt
        self.saltBase64 = saltBase64
        self.iterations = iterations
        self.ciphertextBase64 = ciphertextBase64
    }
}

public enum ProfileRecoveryCardError: Error, LocalizedError, Equatable, Sendable {
    case emptyPassphrase
    case invalidFormat
    case decryptionFailed

    public var errorDescription: String? {
        switch self {
        case .emptyPassphrase:
            return "Recovery passphrase cannot be empty."
        case .invalidFormat:
            return "The selected recovery card file is corrupted or unsupported."
        case .decryptionFailed:
            return "Incorrect recovery passphrase or tampered recovery card."
        }
    }
}

/// Encrypts and decrypts offline `.mobileconfig` removal password recovery cards using AES-GCM
/// with iterated salted SHA-256 key derivation.
public enum ProfileRecoveryCardCrypto {
    public static let defaultIterations = 100_000

    public static func seal(
        payload: ProfileRecoveryCardPayload,
        passphrase: String
    ) throws -> EncryptedProfileRecoveryCard {
        let trimmedPassphrase = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPassphrase.isEmpty else {
            throw ProfileRecoveryCardError.emptyPassphrase
        }

        var saltBytes = [UInt8](repeating: 0, count: 16)
        let status = SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes)
        let saltData: Data
        if status == errSecSuccess {
            saltData = Data(saltBytes)
        } else {
            saltData = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
        }

        let key = deriveKey(
            passphraseData: Data(trimmedPassphrase.utf8),
            salt: saltData,
            iterations: defaultIterations
        )

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let plaintext = try encoder.encode(payload)
        let sealedBox = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealedBox.combined else {
            throw ProfileRecoveryCardError.invalidFormat
        }

        return EncryptedProfileRecoveryCard(
            schemaVersion: 1,
            createdAt: payload.createdAt,
            saltBase64: saltData.base64EncodedString(),
            iterations: defaultIterations,
            ciphertextBase64: combined.base64EncodedString()
        )
    }

    public static func open(
        _ card: EncryptedProfileRecoveryCard,
        passphrase: String
    ) throws -> ProfileRecoveryCardPayload {
        let trimmedPassphrase = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPassphrase.isEmpty else {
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
            passphraseData: Data(trimmedPassphrase.utf8),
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
        guard let payload = try? decoder.decode(ProfileRecoveryCardPayload.self, from: plaintext) else {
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

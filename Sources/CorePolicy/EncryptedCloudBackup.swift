import CommonCrypto
import CryptoKit
import Foundation
import Security

/// Errors raised when encrypting or decrypting CoreGuard cloud policy backups.
public enum CloudBackupCryptoError: Error, LocalizedError, Equatable, Sendable {
    case passphraseTooShort
    case invalidEnvelope(String)
    case keyDerivationFailed
    case decryptionFailed

    public var errorDescription: String? {
        switch self {
        case .passphraseTooShort:
            return "Backup passphrase must be at least \(CloudBackupCrypto.minimumPassphraseLength) characters."
        case let .invalidEnvelope(reason):
            return "Encrypted backup envelope is invalid: \(reason)"
        case .keyDerivationFailed:
            return "Could not derive encryption key from passphrase."
        case .decryptionFailed:
            return "Incorrect passphrase or corrupted encrypted backup."
        }
    }
}

/// Cross-platform encrypted iCloud / cloud-drive policy backup envelope matching
/// Windows `EncryptedCloudBackupEnvelope` (PBKDF2-HMAC-SHA256 + AES-256-GCM + AAD).
public struct EncryptedCloudBackupEnvelope: Codable, Equatable, Sendable {
    public let version: Int
    public let algorithm: String
    public let kdf: String
    public let iterations: Int
    public let createdAt: Date
    public let machineName: String
    public let saltBase64: String
    public let nonceBase64: String
    public let tagBase64: String
    public let ciphertextBase64: String

    public init(
        version: Int = 2,
        algorithm: String = "AES-256-GCM",
        kdf: String = "PBKDF2-HMAC-SHA256",
        iterations: Int = CloudBackupCrypto.defaultIterations,
        createdAt: Date = Date(),
        machineName: String = Host.current().localizedName ?? "Mac",
        saltBase64: String,
        nonceBase64: String,
        tagBase64: String,
        ciphertextBase64: String
    ) {
        self.version = version
        self.algorithm = algorithm
        self.kdf = kdf
        self.iterations = iterations
        self.createdAt = createdAt
        self.machineName = machineName
        self.saltBase64 = saltBase64
        self.nonceBase64 = nonceBase64
        self.tagBase64 = tagBase64
        self.ciphertextBase64 = ciphertextBase64
    }
}

/// PBKDF2-HMAC-SHA256 + AES-256-GCM cloud backup cipher (`coreguard-policy-backup.cgenc.json`).
public enum CloudBackupCrypto {
    public static let defaultIterations = 210_000
    public static let minIterations = 10_000
    public static let maxIterations = 2_000_000
    public static let minimumPassphraseLength = 6
    public static let aadPrefix = "CoreGuardCloudBackup|v"
    public static let encryptedBackupFileName = "coreguard-policy-backup.cgenc.json"

    public static func isEncryptedEnvelopeData(_ data: Data) -> Bool {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return false
        }
        return obj["algorithm"] is String
            && obj["kdf"] is String
            && obj["ciphertextBase64"] is String
    }

    public static func encrypt(
        _ payload: CoreGuardBackupPayload,
        passphrase: String,
        machineName: String = Host.current().localizedName ?? "Mac",
        now: Date = Date(),
        iterations: Int = defaultIterations
    ) throws -> EncryptedCloudBackupEnvelope {
        guard passphrase.count >= minimumPassphraseLength else {
            throw CloudBackupCryptoError.passphraseTooShort
        }
        guard (minIterations ... maxIterations).contains(iterations) else {
            throw CloudBackupCryptoError.invalidEnvelope("PBKDF2 iteration count out of bounds.")
        }

        var saltBytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes) == errSecSuccess else {
            throw CloudBackupCryptoError.keyDerivationFailed
        }
        let saltData = Data(saltBytes)
        let key = try deriveKey(passphrase: passphrase, salt: saltData, iterations: iterations)
        let plaintext = try CoreGuardCodec.makeEncoder().encode(payload)
        let version = 2
        let aad = Data("\(aadPrefix)\(version)".utf8)
        let nonce = AES.GCM.Nonce()
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)

        return EncryptedCloudBackupEnvelope(
            version: version,
            algorithm: "AES-256-GCM",
            kdf: "PBKDF2-HMAC-SHA256",
            iterations: iterations,
            createdAt: now,
            machineName: machineName,
            saltBase64: saltData.base64EncodedString(),
            nonceBase64: Data(nonce).base64EncodedString(),
            tagBase64: sealed.tag.base64EncodedString(),
            ciphertextBase64: sealed.ciphertext.base64EncodedString()
        )
    }

    public static func decrypt(
        _ envelope: EncryptedCloudBackupEnvelope,
        passphrase: String
    ) throws -> CoreGuardBackupPayload {
        guard passphrase.count >= minimumPassphraseLength else {
            throw CloudBackupCryptoError.passphraseTooShort
        }
        guard (1 ... 2).contains(envelope.version) else {
            throw CloudBackupCryptoError.invalidEnvelope("Unsupported envelope version \(envelope.version).")
        }
        guard envelope.algorithm == "AES-256-GCM",
              envelope.kdf == "PBKDF2-HMAC-SHA256"
        else {
            throw CloudBackupCryptoError.invalidEnvelope("Unsupported algorithm or KDF.")
        }
        guard (minIterations ... maxIterations).contains(envelope.iterations) else {
            throw CloudBackupCryptoError.invalidEnvelope("PBKDF2 iteration count out of bounds.")
        }
        guard let salt = Data(base64Encoded: envelope.saltBase64), salt.count >= 16,
              let nonceData = Data(base64Encoded: envelope.nonceBase64), nonceData.count == 12,
              let tagData = Data(base64Encoded: envelope.tagBase64), tagData.count == 16,
              let ciphertext = Data(base64Encoded: envelope.ciphertextBase64), !ciphertext.isEmpty
        else {
            throw CloudBackupCryptoError.invalidEnvelope("Malformed salt, nonce, tag, or ciphertext.")
        }

        let key = try deriveKey(passphrase: passphrase, salt: salt, iterations: envelope.iterations)
        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tagData)
            let plaintext: Data
            if envelope.version >= 2 {
                let aad = Data("\(aadPrefix)\(envelope.version)".utf8)
                plaintext = try AES.GCM.open(sealedBox, using: key, authenticating: aad)
            } else {
                plaintext = try AES.GCM.open(sealedBox, using: key)
            }
            return try CoreGuardCodec.makeDecoder().decode(CoreGuardBackupPayload.self, from: plaintext)
        } catch {
            throw CloudBackupCryptoError.decryptionFailed
        }
    }

    private static func deriveKey(passphrase: String, salt: Data, iterations: Int) throws -> SymmetricKey {
        let passwordData = Array(passphrase.utf8)
        let saltBytes = [UInt8](salt)
        var derivedBytes = [UInt8](repeating: 0, count: 32)
        let status = passwordData.withUnsafeBufferPointer { passPtr in
            saltBytes.withUnsafeBufferPointer { saltPtr in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    UnsafePointer<CChar>(OpaquePointer(passPtr.baseAddress!)),
                    passPtr.count,
                    saltPtr.baseAddress,
                    saltPtr.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    &derivedBytes,
                    derivedBytes.count
                )
            }
        }
        guard status == kCCSuccess else {
            throw CloudBackupCryptoError.keyDerivationFailed
        }
        return SymmetricKey(data: derivedBytes)
    }
}

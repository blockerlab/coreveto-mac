import CryptoKit
import Foundation

/// Salted SHA-256 digest representing an optional emergency override passcode.
///
/// Plaintext passcodes are never retained or serialized by `CorePolicy`.
public struct PasscodeDigest: Codable, Equatable, Hashable, Sendable {
    /// Expected byte length for both the random salt and SHA-256 digest.
    public static let digestByteCount = 32

    /// Lowercase hexadecimal encoding of the 32-byte random salt.
    public let saltHex: String

    /// Lowercase hexadecimal encoding of `SHA256(salt || UTF8(passcode))`.
    public let hashHex: String

    public init(saltHex: String, hashHex: String) throws {
        guard Self.decodeHex(saltHex, expectedByteCount: Self.digestByteCount) != nil,
              Self.decodeHex(hashHex, expectedByteCount: Self.digestByteCount) != nil
        else {
            throw PolicyError.invalidPasscodeDigestFormat
        }
        self.saltHex = saltHex.lowercased()
        self.hashHex = hashHex.lowercased()
    }

    /// Creates a new salted SHA-256 digest for `passcode`.
    ///
    /// When `salt` is `nil`, a fresh 256-bit cryptographic random salt is generated.
    public static func create(passcode: String, salt: Data? = nil) throws -> PasscodeDigest {
        guard !passcode.isEmpty else {
            throw PolicyError.emptyPasscode
        }

        let resolvedSalt: Data
        if let salt {
            guard salt.count == digestByteCount else {
                throw PolicyError.invalidPasscodeDigestFormat
            }
            resolvedSalt = salt
        } else {
            let key = SymmetricKey(size: .bits256)
            resolvedSalt = key.withUnsafeBytes { Data($0) }
        }

        let digest = computeDigest(passcode: passcode, salt: resolvedSalt)
        return try PasscodeDigest(
            saltHex: encodeHex(resolvedSalt),
            hashHex: encodeHex(digest)
        )
    }

    /// Verifies `passcode` against the stored salted SHA-256 digest in constant time.
    public func verify(passcode: String) -> Bool {
        guard !passcode.isEmpty,
              let saltData = Self.decodeHex(saltHex, expectedByteCount: Self.digestByteCount),
              let expectedDigest = Self.decodeHex(hashHex, expectedByteCount: Self.digestByteCount)
        else {
            return false
        }

        let candidateDigest = Self.computeDigest(passcode: passcode, salt: saltData)
        return Self.constantTimeEqual(candidateDigest, expectedDigest)
    }

    private static func computeDigest(passcode: String, salt: Data) -> Data {
        var hasher = SHA256()
        hasher.update(data: salt)
        hasher.update(data: Data(passcode.utf8))
        return Data(hasher.finalize())
    }

    private static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else {
            return false
        }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= (a ^ b)
        }
        return diff == 0
    }

    private static func encodeHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private static func decodeHex(_ hex: String, expectedByteCount: Int) -> Data? {
        let chars = Array(hex)
        guard chars.count == expectedByteCount * 2 else {
            return nil
        }

        var bytes = Data(capacity: expectedByteCount)
        var index = 0
        while index < chars.count {
            let pair = String(chars[index ... index + 1])
            guard let byte = UInt8(pair, radix: 16) else {
                return nil
            }
            bytes.append(byte)
            index += 2
        }
        return bytes
    }
}

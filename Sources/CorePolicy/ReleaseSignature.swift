import CryptoKit
import Darwin
import Foundation

/// Parsed semantic version (`major.minor.patch`) used for monotonic anti-downgrade upgrade checks.
public struct SemanticVersion: Comparable, Equatable, Hashable, Sendable, CustomStringConvertible {
    public let major: Int
    public let minor: Int
    public let patch: Int

    public init(major: Int, minor: Int = 0, patch: Int = 0) {
        self.major = max(0, major)
        self.minor = max(0, minor)
        self.patch = max(0, patch)
    }

    public init?(_ raw: String) {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("v") || trimmed.hasPrefix("V") {
            trimmed.removeFirst()
        }
        if let suffixIdx = trimmed.firstIndex(where: { $0 == "-" || $0 == "+" }) {
            trimmed = String(trimmed[..<suffixIdx])
        }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 2 || parts.count == 3 else {
            return nil
        }
        var numbers: [Int] = []
        numbers.reserveCapacity(3)
        for part in parts {
            guard !part.isEmpty, let value = Int(part), value >= 0 else {
                return nil
            }
            numbers.append(value)
        }
        self.major = numbers[0]
        self.minor = numbers[1]
        self.patch = numbers.count == 3 ? numbers[2] : 0
    }

    public var description: String {
        "\(major).\(minor).\(patch)"
    }

    public static func < (lhs: SemanticVersion, rhs: SemanticVersion) -> Bool {
        if lhs.major != rhs.major { return lhs.major < rhs.major }
        if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
        return lhs.patch < rhs.patch
    }
}

/// Canonical release metadata covered by CoreGuard's Ed25519 release signature.
public struct ReleaseManifest: Codable, Equatable, Sendable {
    public let version: String
    public let buildNumber: Int
    public let appBinarySHA256: String
    public let daemonBinarySHA256: String
    public let publishedAtISO8601: String
    public let gitlabProject: String
    public let bundleFileHashes: [String: String]?

    public init(
        version: String,
        buildNumber: Int,
        appBinarySHA256: String,
        daemonBinarySHA256: String,
        publishedAtISO8601: String,
        gitlabProject: String,
        bundleFileHashes: [String: String]? = nil
    ) {
        self.version = version
        self.buildNumber = buildNumber
        self.appBinarySHA256 = appBinarySHA256
        self.daemonBinarySHA256 = daemonBinarySHA256
        self.publishedAtISO8601 = publishedAtISO8601
        self.gitlabProject = gitlabProject
        self.bundleFileHashes = bundleFileHashes
    }
}

/// Signed envelope distributed alongside official CoreGuard releases (`ReleaseSignature.json`).
public struct SignedReleaseEnvelope: Codable, Equatable, Sendable {
    public let keyID: String
    public let manifestJSONBase64: String
    public let signatureBase64: String

    public init(keyID: String, manifestJSONBase64: String, signatureBase64: String) {
        self.keyID = keyID
        self.manifestJSONBase64 = manifestJSONBase64
        self.signatureBase64 = signatureBase64
    }
}

/// Validation errors emitted when verifying an offline Ed25519-signed CoreGuard release bundle.
public enum ReleaseSignatureError: Error, LocalizedError, Equatable, Sendable {
    case missingSignatureFile(String)
    case malformedEnvelope
    case invalidPublicKey
    case invalidSignature
    case binaryHashMismatch(component: String)
    case invalidVersion(String)
    case downgradeRejected(incoming: String, current: String)

    public var errorDescription: String? {
        switch self {
        case let .missingSignatureFile(path):
            return "Missing release signature file at \(path)."
        case .malformedEnvelope:
            return "Malformed release signature envelope."
        case .invalidPublicKey:
            return "Invalid Ed25519 release public key."
        case .invalidSignature:
            return "Release bundle failed Ed25519 signature verification."
        case let .binaryHashMismatch(component):
            return "Signed binary hash mismatch for \(component)."
        case let .invalidVersion(raw):
            return "Invalid semantic version '\(raw)'."
        case let .downgradeRejected(incoming, current):
            return "Refused version downgrade from v\(current) to v\(incoming)."
        }
    }
}

/// Cryptographic Ed25519 verifier allowing verified upgrades while CoreGuard shields remain locked.
public enum ReleaseSignatureVerifier {
    /// Kept as `"blockerguy-release-2026-v1"` for signed manifests so existing `v1.0.1` installs can verify
    /// upgrades seamlessly; `"blockerlab-release-2026-v1"` is also accepted for future key rotation.
    public static let officialKeyID = "blockerguy-release-2026-v1"
    public static let acceptedOfficialKeyIDs: Set<String> = [
        "blockerguy-release-2026-v1",
        "blockerlab-release-2026-v1",
    ]
    public static let officialPublicKeyBase64 = "WsTJQlC4j1Hb8j+stvGFooK0AB3jOqNTgkAfV7LXxx0="
    public static let gitlabProject = "blockerlab/coreguard-mac"
    public static let acceptedGitLabProjects: Set<String> = [
        "blockerlab/coreguard-mac",
        "blockerlab/coreveto-mac",
        "blockerguy/coreguard-mac",
    ]

    /// Computes lowercase SHA-256 hex digest using streaming 64 KB reads.
    public static func sha256Hex(ofFileAt url: URL) throws -> String {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw ReleaseSignatureError.binaryHashMismatch(component: url.lastPathComponent)
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 65_536)
            guard let chunk, !chunk.isEmpty else { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Encodes a canonical manifest and signs its exact UTF-8 bytes with an Ed25519 private key.
    public static func signManifest(
        _ manifest: ReleaseManifest,
        privateKeyRawBase64: String,
        keyID: String = officialKeyID
    ) throws -> SignedReleaseEnvelope {
        guard let rawKey = Data(base64Encoded: privateKeyRawBase64.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw ReleaseSignatureError.invalidPublicKey
        }
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: rawKey)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let manifestData = try encoder.encode(manifest)
        let signature = try privateKey.signature(for: manifestData)
        return SignedReleaseEnvelope(
            keyID: keyID,
            manifestJSONBase64: manifestData.base64EncodedString(),
            signatureBase64: signature.base64EncodedString()
        )
    }

    /// Verifies `ReleaseSignature.json` bytes and enforces optional monotonic version checks.
    public static func verifyEnvelopeData(
        _ envelopeData: Data,
        minimumVersion: String? = nil,
        publicKeyBase64: String = officialPublicKeyBase64
    ) throws -> ReleaseManifest {
        guard let pubData = Data(base64Encoded: publicKeyBase64.trimmingCharacters(in: .whitespacesAndNewlines)),
              let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: pubData)
        else {
            throw ReleaseSignatureError.invalidPublicKey
        }
        guard let envelope = try? JSONDecoder().decode(SignedReleaseEnvelope.self, from: envelopeData),
              !envelope.keyID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let manifestData = Data(base64Encoded: envelope.manifestJSONBase64),
              let sigData = Data(base64Encoded: envelope.signatureBase64)
        else {
            throw ReleaseSignatureError.malformedEnvelope
        }
        if publicKeyBase64 == officialPublicKeyBase64, !acceptedOfficialKeyIDs.contains(envelope.keyID) {
            throw ReleaseSignatureError.malformedEnvelope
        }
        guard publicKey.isValidSignature(sigData, for: manifestData) else {
            throw ReleaseSignatureError.invalidSignature
        }
        guard let manifest = try? JSONDecoder().decode(ReleaseManifest.self, from: manifestData) else {
            throw ReleaseSignatureError.malformedEnvelope
        }
        guard acceptedGitLabProjects.contains(manifest.gitlabProject) else {
            throw ReleaseSignatureError.malformedEnvelope
        }
        guard let incomingVersion = SemanticVersion(manifest.version) else {
            throw ReleaseSignatureError.invalidVersion(manifest.version)
        }
        if let minimumVersion {
            guard let currentVersion = SemanticVersion(minimumVersion) else {
                throw ReleaseSignatureError.invalidVersion(minimumVersion)
            }
            guard incomingVersion >= currentVersion else {
                throw ReleaseSignatureError.downgradeRejected(incoming: manifest.version, current: minimumVersion)
            }
        }
        return manifest
    }

    /// Verifies both the Ed25519 release signature and the SHA-256 digests of `CoreGuardApp` and `coreguardd`.
    public static func verifyBundle(
        at appBundleURL: URL,
        signatureFileURL: URL,
        minimumVersion: String? = nil,
        publicKeyBase64: String = officialPublicKeyBase64
    ) throws -> ReleaseManifest {
        guard FileManager.default.fileExists(atPath: signatureFileURL.path) else {
            throw ReleaseSignatureError.missingSignatureFile(signatureFileURL.path)
        }
        let envelopeData = try Data(contentsOf: signatureFileURL)
        let manifest = try verifyEnvelopeData(
            envelopeData,
            minimumVersion: minimumVersion,
            publicKeyBase64: publicKeyBase64
        )

        let legacyAppBinaryURL = appBundleURL.appendingPathComponent("Contents/MacOS/CoreGuardApp", isDirectory: false)
        let renamedAppBinaryURL = appBundleURL.appendingPathComponent("Contents/MacOS/CoreVeto", isDirectory: false)
        let appBinaryURL: URL
        let appBinaryComponent: String
        if FileManager.default.fileExists(atPath: legacyAppBinaryURL.path) {
            appBinaryURL = legacyAppBinaryURL
            appBinaryComponent = "CoreGuardApp"
        } else if FileManager.default.fileExists(atPath: renamedAppBinaryURL.path) {
            appBinaryURL = renamedAppBinaryURL
            appBinaryComponent = "CoreVeto"
        } else {
            appBinaryURL = legacyAppBinaryURL
            appBinaryComponent = "CoreGuardApp"
        }
        let daemonBinaryURL = appBundleURL.appendingPathComponent("Contents/Helpers/coreguardd", isDirectory: false)
        let infoPlistURL = appBundleURL.appendingPathComponent("Contents/Info.plist", isDirectory: false)

        try ensureRegularNonSymlinkFile(at: appBinaryURL, component: appBinaryComponent)
        try ensureRegularNonSymlinkFile(at: daemonBinaryURL, component: "coreguardd")
        if FileManager.default.fileExists(atPath: infoPlistURL.path) {
            try ensureRegularNonSymlinkFile(at: infoPlistURL, component: "Contents/Info.plist")
        }

        let actualAppHex = try sha256Hex(ofFileAt: appBinaryURL)
        guard actualAppHex.lowercased() == manifest.appBinarySHA256.lowercased() else {
            throw ReleaseSignatureError.binaryHashMismatch(component: appBinaryComponent)
        }

        let actualDaemonHex = try sha256Hex(ofFileAt: daemonBinaryURL)
        guard actualDaemonHex.lowercased() == manifest.daemonBinarySHA256.lowercased() else {
            throw ReleaseSignatureError.binaryHashMismatch(component: "coreguardd")
        }

        if let extraHashes = manifest.bundleFileHashes {
            for (relPath, expectedHex) in extraHashes {
                guard !relPath.isEmpty,
                      !relPath.hasPrefix("/"),
                      !relPath.split(separator: "/").contains("..")
                else {
                    throw ReleaseSignatureError.binaryHashMismatch(component: relPath)
                }
                let fileURL = appBundleURL.appendingPathComponent(relPath, isDirectory: false)
                try ensureRegularNonSymlinkFile(at: fileURL, component: relPath)
                let actualHex = try sha256Hex(ofFileAt: fileURL)
                guard actualHex.lowercased() == expectedHex.lowercased() else {
                    throw ReleaseSignatureError.binaryHashMismatch(component: relPath)
                }
            }
        }

        return manifest
    }

    private static func ensureRegularNonSymlinkFile(at url: URL, component: String) throws {
        var st = Darwin.stat()
        guard Darwin.lstat(url.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw ReleaseSignatureError.binaryHashMismatch(component: component)
        }
    }
}

import CryptoKit
import Foundation

/// Configuration profile bundles generated and managed by CoreGuard.
public enum MobileConfigProfileKind: String, Codable, CaseIterable, Identifiable, Equatable, Sendable {
    case dns
    case browsers

    public var id: String { rawValue }

    public var fileName: String {
        switch self {
        case .dns: return "coreguard-dns.mobileconfig"
        case .browsers: return "coreguard-browsers.mobileconfig"
        }
    }

    public var profileIdentifier: String {
        switch self {
        case .dns: return "com.blockerlab.coreguard.dns"
        case .browsers: return "com.blockerlab.coreguard.browsers"
        }
    }

    public var displayName: String {
        switch self {
        case .dns: return "System & Safari Encrypted DoH Profile"
        case .browsers: return "Managed Browsers Enterprise Lock Profile"
        }
    }
}

/// Installation state reported by macOS `/usr/bin/profiles`.
public enum MobileConfigInstallStatus: String, Codable, Equatable, Sendable {
    case notInstalled
    case installed

    public var displayName: String {
        switch self {
        case .notInstalled: return "Not Installed"
        case .installed: return "Installed & Locked"
        }
    }
}

/// Wire-safe metadata exported to `CoreGuardApp` for User-Approved profile installation in System Settings.
public struct MobileConfigExportPayload: Codable, Equatable, Sendable {
    public let kind: MobileConfigProfileKind
    public let fileName: String
    public let profileData: Data
    public let hasRemovalPasscode: Bool
    public let note: String

    public init(
        kind: MobileConfigProfileKind,
        fileName: String,
        profileData: Data,
        hasRemovalPasscode: Bool,
        note: String
    ) {
        self.kind = kind
        self.fileName = fileName
        self.profileData = profileData
        self.hasRemovalPasscode = hasRemovalPasscode
        self.note = note
    }
}

/// Cooldown- or SHA-256-gated response containing generated `.mobileconfig` removal passwords.
public struct RevealedProfilePasscodes: Codable, Equatable, Identifiable, Sendable {
    public var id: Date { authorizedUntil }
    public let dnsRemovalPasscode: String?
    public let browserRemovalPasscode: String?
    public let authorizedUntil: Date

    public init(
        dnsRemovalPasscode: String?,
        browserRemovalPasscode: String?,
        authorizedUntil: Date
    ) {
        self.dnsRemovalPasscode = dnsRemovalPasscode
        self.browserRemovalPasscode = browserRemovalPasscode
        self.authorizedUntil = authorizedUntil
    }
}

/// Generates high-entropy, copy-paste-friendly random removal passwords without hardcoded secrets.
public enum ProfilePasscodeGenerator {
    // 32 unambiguous characters cleanly divide 256 (8x) for zero modulo bias.
    private static let safeAlphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")

    public static func generate() -> String {
        let key = SymmetricKey(size: .bits128)
        let chars: [Character] = key.withUnsafeBytes { bytes in
            bytes.prefix(16).map { byte in
                safeAlphabet[Int(byte) & 31]
            }
        }
        return [
            "CG",
            String(chars[0..<4]),
            String(chars[4..<8]),
            String(chars[8..<12]),
            String(chars[12..<16]),
        ].joined(separator: "-")
    }
}

import CorePolicy
import Darwin
import Foundation

/// Root-only storage (`0o600`) for generated `.mobileconfig` removal passwords.
///
/// Kept outside `PolicyEngine` so `state.json` never embeds plaintext passwords and so
/// password retrieval can remain gated behind CoreDPC cooldown or SHA-256 override.
public struct ProfileLockboxStore: Sendable {
    private let fileURL: URL
    private var passcodesByKind: [String: String] = [:]

    public init(stateDirectoryURL: URL) throws {
        self.fileURL = stateDirectoryURL.appendingPathComponent("profile-lockbox.json", isDirectory: false)
        if FileManager.default.fileExists(atPath: fileURL.path) {
            let data = try Data(contentsOf: fileURL)
            self.passcodesByKind = try JSONDecoder().decode([String: String].self, from: data)
        }
    }

    public func passcode(for kind: MobileConfigProfileKind) -> String? {
        passcodesByKind[kind.rawValue]
    }

    @discardableResult
    public mutating func ensurePasscode(
        for kind: MobileConfigProfileKind,
        generator: () -> String = { ProfilePasscodeGenerator.generate() }
    ) throws -> String {
        if let existing = passcodesByKind[kind.rawValue], !existing.isEmpty {
            return existing
        }
        let fresh = generator()
        passcodesByKind[kind.rawValue] = fresh
        try persist()
        return fresh
    }

    public mutating func clearAll() throws {
        passcodesByKind.removeAll()
        if FileManager.default.fileExists(atPath: fileURL.path) {
            try FileManager.default.removeItem(at: fileURL)
        }
    }

    private func persist() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(passcodesByKind)
        try data.write(to: fileURL, options: [.atomic])
        _ = Darwin.chmod(fileURL.path, 0o600)
    }
}

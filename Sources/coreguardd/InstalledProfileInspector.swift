import Foundation

/// Queries macOS device-level installed configuration profiles (`_computerlevel`).
public protocol InstalledProfileChecking: Sendable {
    func installedProfileIdentifiers() -> Set<String>
    func tryInstalledProfileIdentifiers() -> Set<String>?
}

extension InstalledProfileChecking {
    public func tryInstalledProfileIdentifiers() -> Set<String>? {
        installedProfileIdentifiers()
    }
}

/// Inspects installed macOS system configuration profiles via `/usr/bin/profiles -C -o stdout-xml`.
public struct SystemProfileInspector: InstalledProfileChecking {
    private static let profilesExecutable = "/usr/bin/profiles"

    private let runner: any CommandExecuting

    public init(runner: any CommandExecuting = ProcessCommandRunner()) {
        self.runner = runner
    }

    public func tryInstalledProfileIdentifiers() -> Set<String>? {
        guard let result = try? runner.run(
            executable: Self.profilesExecutable,
            arguments: ["-C", "-o", "stdout-xml"]
        ),
            result.exitCode == 0,
            !result.stdout.isEmpty,
            let data = result.stdout.data(using: .utf8),
            let root = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else {
            return nil
        }

        return Self.parseIdentifiers(from: root)
    }

    public func installedProfileIdentifiers() -> Set<String> {
        tryInstalledProfileIdentifiers() ?? []
    }

    static func parseIdentifiers(from plist: [String: Any]) -> Set<String> {
        var ids = Set<String>()
        for (_, value) in plist {
            guard let profiles = value as? [[String: Any]] else { continue }
            for profile in profiles {
                if let identifier = profile["ProfileIdentifier"] as? String, !identifier.isEmpty {
                    ids.insert(identifier)
                }
            }
        }
        return ids
    }
}

import CorePolicy
import Foundation

/// Manages the CoreGuard-owned section inside `/etc/hosts` and flushes mDNSResponder when modified.
public struct HostsFileManager: Sendable {
    private static let beginMarker = "# BEGIN COREGUARD HOSTS"
    private static let endMarker = "# END COREGUARD HOSTS"
    private let runner: any CommandExecuting
    private let fileFlags: any FileFlagControlling

    public init(
        runner: any CommandExecuting = ProcessCommandRunner(),
        fileFlags: any FileFlagControlling = DarwinFileFlagController()
    ) {
        self.runner = runner
        self.fileFlags = fileFlags
    }

    public func sync(
        enabled: Bool,
        blockedDomains: Set<String>,
        lockImmutable: Bool = false,
        in env: EnforcementEnvironment
    ) throws {
        let body: String?
        if enabled && !blockedDomains.isEmpty {
            let validDomains = blockedDomains
                .map { $0.lowercased().trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter(Self.isValidHostname)
                .sorted()

            if validDomains.isEmpty {
                body = nil
            } else {
                var lines: [String] = []
                for domain in validDomains {
                    lines.append("0.0.0.0 \(domain)")
                    lines.append(":: \(domain)")
                    if !domain.hasPrefix("www.") {
                        lines.append("0.0.0.0 www.\(domain)")
                        lines.append(":: www.\(domain)")
                    }
                }
                body = lines.joined(separator: "\n")
            }
        } else {
            body = nil
        }

        let changed = try ManagedMarkerFile.upsert(
            in: env.hostsURL,
            beginMarker: Self.beginMarker,
            endMarker: Self.endMarker,
            body: body,
            permissions: 0o644,
            beforeWrite: {
                try? fileFlags.setSystemImmutable(false, at: env.hostsURL)
            }
        )
        if lockImmutable && body != nil {
            try? fileFlags.setSystemImmutable(true, at: env.hostsURL)
        } else if !lockImmutable || body == nil {
            try? fileFlags.setSystemImmutable(false, at: env.hostsURL)
        }

        if changed {
            _ = try? runner.run(executable: "/usr/bin/dscacheutil", arguments: ["-flushcache"])
            _ = try? runner.run(executable: "/usr/bin/killall", arguments: ["-HUP", "mDNSResponder"])
        }
    }

    public func teardown(in env: EnforcementEnvironment) throws {
        try sync(enabled: false, blockedDomains: [], lockImmutable: false, in: env)
    }

    private static func isValidHostname(_ domain: String) -> Bool {
        guard !domain.isEmpty, domain.count <= 253 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-")
        return domain.unicodeScalars.allSatisfy { allowed.contains($0) }
    }
}

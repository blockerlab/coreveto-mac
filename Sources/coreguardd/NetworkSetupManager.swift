import CorePolicy
import Foundation

/// Applies and restores DNS server settings on enabled macOS network services via `networksetup`.
public struct NetworkSetupManager: Sendable {
    private static let networksetupExecutable = "/usr/sbin/networksetup"
    private let runner: any CommandExecuting

    public init(runner: any CommandExecuting = ProcessCommandRunner()) {
        self.runner = runner
    }

    /// Parses active network service names from `networksetup -listallnetworkservices` output.
    public static func parseNetworkServices(from output: String) -> [String] {
        output
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { line in
                !line.isEmpty
                    && !line.hasPrefix("An asterisk (*)")
                    && !line.hasPrefix("*")
            }
    }

    /// Sets filtering DNS addresses (or local proxy loopback addresses) on all enabled services, or restores DHCP (`Empty`).
    public func sync(
        enforcing: Bool,
        provider: DNSProvider,
        previouslyManaged: Bool,
        overrideServerAddresses: [String]? = nil
    ) throws -> Bool {
        guard enforcing || previouslyManaged else {
            return false
        }

        let listResult = try runner.run(
            executable: Self.networksetupExecutable,
            arguments: ["-listallnetworkservices"]
        )
        guard listResult.exitCode == 0 else {
            throw EnforcementError.commandFailed(
                executable: Self.networksetupExecutable,
                exitCode: listResult.exitCode,
                stderr: listResult.stderr
            )
        }

        let services = Self.parseNetworkServices(from: listResult.stdout)
        let configuredAddrs = (overrideServerAddresses?.isEmpty == false)
            ? overrideServerAddresses!
            : provider.serverAddresses
        let targetArgs = enforcing ? configuredAddrs : ["Empty"]
        var succeededCount = 0
        var lastFailure: EnforcementError?

        for service in services {
            let result = try runner.run(
                executable: Self.networksetupExecutable,
                arguments: ["-setdnsservers", service] + targetArgs
            )
            if result.exitCode == 0 {
                succeededCount += 1
            } else {
                lastFailure = EnforcementError.commandFailed(
                    executable: Self.networksetupExecutable,
                    exitCode: result.exitCode,
                    stderr: result.stderr
                )
            }
        }
        if succeededCount == 0, let lastFailure {
            throw lastFailure
        }

        return enforcing
    }
}

import CorePolicy
import Foundation

public enum InstallerError: Error, Equatable, Sendable, LocalizedError {
    case bundledDaemonNotFound
    case authenticationCancelled
    case privilegedExecutionFailed(String)
    case daemonDidNotStartInTime

    public var errorDescription: String? {
        switch self {
        case .bundledDaemonNotFound:
            return "Could not locate bundled coreguardd executable inside CoreGuardApp.app."
        case .authenticationCancelled:
            return "Administrator authentication (Password / Touch ID) was cancelled."
        case let .privilegedExecutionFailed(details):
            return "Privileged OS protection installation failed: \(details)"
        case .daemonDidNotStartInTime:
            return "coreguardd was installed, but did not respond on \(CoreGuardPaths.socketPath) within the timeout."
        }
    }
}

public protocol PrivilegedInstalling: Sendable {
    func locateBundledDaemon() -> URL?
    func isOSProtectionInstalled() -> Bool
    func runPrivilegedInstall(daemonExecutableURL: URL) async throws
}

/// Locates `coreguardd` bundled inside `CoreGuardApp.app` and triggers the native macOS
/// Admin Password / Touch ID prompt to run `coreguardd --install`.
public struct AppleScriptPrivilegeInstaller: PrivilegedInstalling {
    public init() {}

    public func locateBundledDaemon() -> URL? {
        Self.locateDaemon(
            bundleURL: Bundle.main.bundleURL,
            executableURL: Bundle.main.executableURL
        )
    }

    public static func locateDaemon(
        bundleURL: URL,
        executableURL: URL?,
        fileManager: FileManager = .default
    ) -> URL? {
        var candidates: [URL] = [
            bundleURL.appendingPathComponent("Contents/Helpers/coreguardd", isDirectory: false),
            bundleURL.appendingPathComponent("Contents/Library/LaunchServices/coreguardd", isDirectory: false),
            bundleURL.appendingPathComponent("Contents/MacOS/coreguardd", isDirectory: false),
        ]
        if let executableURL {
            candidates.append(
                executableURL.deletingLastPathComponent().appendingPathComponent("coreguardd", isDirectory: false)
            )
        }

        return candidates.first { fileManager.isExecutableFile(atPath: $0.path) }
    }

    public func isOSProtectionInstalled() -> Bool {
        FileManager.default.fileExists(atPath: CoreGuardPaths.launchDaemonPlistPath)
            && FileManager.default.isExecutableFile(atPath: CoreGuardPaths.daemonBinaryPath)
    }

    public func runPrivilegedInstall(daemonExecutableURL: URL) async throws {
        let scriptSource = Self.buildInstallAppleScript(daemonPath: daemonExecutableURL.path)

        try await Task.detached(priority: .userInitiated) {
            var errorInfo: NSDictionary?
            guard let script = NSAppleScript(source: scriptSource) else {
                throw InstallerError.privilegedExecutionFailed("Unable to initialize NSAppleScript.")
            }

            _ = script.executeAndReturnError(&errorInfo)
            if let errorInfo {
                let code = errorInfo[NSAppleScript.errorNumber] as? Int ?? -1
                if code == -128 {
                    throw InstallerError.authenticationCancelled
                }
                let message = (errorInfo[NSAppleScript.errorMessage] as? String)
                    ?? (errorInfo[NSAppleScript.errorBriefMessage] as? String)
                    ?? "Error code \(code)"
                throw InstallerError.privilegedExecutionFailed(message)
            }
        }.value
    }

    /// Generates an AppleScript invoking ONLY the single bundled `coreguardd --install` binary.
    public static func buildInstallAppleScript(daemonPath: String) -> String {
        let quotedPath = shellSingleQuote(daemonPath)
        let shellCommand = "\(quotedPath) --install --source \(quotedPath)"
        let escapedCommand = shellCommand
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "do shell script \"\(escapedCommand)\" with administrator privileges"
    }

    public static func shellSingleQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}

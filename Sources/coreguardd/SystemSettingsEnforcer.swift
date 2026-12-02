import CorePolicy
import Foundation
import OSLog

/// Reads live OS state and directly applies/enforces supported macOS System Settings
/// (`Set Time and Date Automatically`, `Firewall`, `Remote Login`, `Screen Sharing`, `File Sharing`)
/// using Apple's native administrative tools without UI automation.
public struct SystemSettingsEnforcer: Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "native-settings")

    private static let systemSetupExecutable = "/usr/sbin/systemsetup"
    private static let socketFilterExecutable = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    private static let launchctlExecutable = "/bin/launchctl"

    private static let screenSharingLabel = "com.apple.screensharing"
    private static let screenSharingPlist = "/System/Library/LaunchDaemons/com.apple.screensharing.plist"
    private static let fileSharingLabel = "com.apple.smbd"
    private static let fileSharingPlist = "/System/Library/LaunchDaemons/com.apple.smbd.plist"
    private static let remoteLoginLabel = "com.openssh.sshd"
    private static let remoteLoginPlist = "/System/Library/LaunchDaemons/ssh.plist"

    private static let orderedTargets: [String] = [
        "set time and date automatically",
        "firewall",
        "remote login",
        "screen sharing",
        "file sharing",
    ]

    private let runner: any CommandExecuting

    public init(runner: any CommandExecuting = ProcessCommandRunner()) {
        self.runner = runner
    }

    /// Reconciles all daemon-enforced macOS System Settings against active `lock_on:` / `lock_off:` rules
    /// and returns live status for every supported target.
    public func sync(config: PolicyConfiguration) -> [String: NativeSystemSettingStatus] {
        let enforceActive = config.shields.protectSensitiveSettingsPanesWhenLocked
        var desiredByTarget: [String: Bool] = [:]

        if enforceActive {
            for rule in config.shields.parsedSettingsRules {
                guard ShieldProtectionPolicy.daemonEnforcedSwitchTargets.contains(rule.target) else {
                    continue
                }
                switch rule.mode {
                case .lockOn:
                    desiredByTarget[rule.target] = true
                case .lockOff:
                    desiredByTarget[rule.target] = false
                case .block, .lockValue, .trapClose:
                    break
                }
            }
        }

        var results: [String: NativeSystemSettingStatus] = [:]
        for target in Self.orderedTargets {
            let desiredOn = desiredByTarget[target]
            var currentOn = readState(for: target)
            var lastError: String?

            if let desiredOn, currentOn != desiredOn {
                if let error = applyState(desiredOn, for: target) {
                    lastError = error
                    Self.logger.error(
                        "Failed to apply native setting '\(target, privacy: .public)' -> \(desiredOn ? "ON" : "OFF", privacy: .public): \(error, privacy: .public)"
                    )
                } else {
                    let reRead = readState(for: target)
                    currentOn = reRead ?? desiredOn
                    if let reRead, reRead != desiredOn {
                        lastError = "macOS reported \(reRead ? "ON" : "OFF") after attempting to set \(desiredOn ? "ON" : "OFF")."
                    } else {
                        Self.logger.notice(
                            "Applied native macOS setting '\(target, privacy: .public)' -> \(desiredOn ? "ON" : "OFF", privacy: .public)."
                        )
                    }
                }
            }

            let isEnforced: Bool
            if let desiredOn {
                isEnforced = (lastError == nil) && (currentOn == desiredOn)
            } else {
                isEnforced = false
            }

            results[target] = NativeSystemSettingStatus(
                target: target,
                isCurrentlyOn: currentOn,
                desiredOn: desiredOn,
                isEnforced: isEnforced,
                lastError: lastError
            )
        }
        return results
    }

    // MARK: - Native OS Readers

    public func readState(for target: String) -> Bool? {
        switch target {
        case "set time and date automatically":
            return readNetworkTimeState()
        case "firewall":
            return readFirewallState()
        case "remote login":
            return readRemoteLoginState()
        case "screen sharing":
            return readLaunchDaemonLoaded(label: Self.screenSharingLabel)
        case "file sharing":
            return readLaunchDaemonLoaded(label: Self.fileSharingLabel)
        default:
            return nil
        }
    }

    private func readNetworkTimeState() -> Bool? {
        guard let result = try? runner.run(
            executable: Self.systemSetupExecutable,
            arguments: ["-getusingnetworktime"]
        ), result.exitCode == 0 else {
            return nil
        }
        return Self.parseOnOffOutput(result.stdout)
    }

    private func readFirewallState() -> Bool? {
        guard let result = try? runner.run(
            executable: Self.socketFilterExecutable,
            arguments: ["--getglobalstate"]
        ), result.exitCode == 0 else {
            return nil
        }
        let lower = result.stdout.lowercased()
        if lower.contains("state = 1") || lower.contains("state = 2") || lower.contains("enabled") {
            return true
        }
        if lower.contains("state = 0") || lower.contains("disabled") {
            return false
        }
        return nil
    }

    private func readRemoteLoginState() -> Bool? {
        if let result = try? runner.run(
            executable: Self.systemSetupExecutable,
            arguments: ["-getremotelogin"]
        ), result.exitCode == 0,
           let parsed = Self.parseOnOffOutput(result.stdout)
        {
            return parsed
        }
        // Fallback when macOS gates systemsetup -getremotelogin behind Full Disk Access.
        return readLaunchDaemonLoaded(label: Self.remoteLoginLabel)
    }

    private func readLaunchDaemonLoaded(label: String) -> Bool? {
        guard let result = try? runner.run(
            executable: Self.launchctlExecutable,
            arguments: ["print", "system/\(label)"]
        ) else {
            return nil
        }
        if result.exitCode == 0 {
            let trimmed = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            // Treat real launchctl print output as loaded; empty mock stdout stays indeterminate.
            return trimmed.isEmpty ? nil : true
        }
        return false
    }

    // MARK: - Native OS Writers

    private func applyState(_ desiredOn: Bool, for target: String) -> String? {
        switch target {
        case "set time and date automatically":
            return runOrError(
                executable: Self.systemSetupExecutable,
                arguments: ["-setusingnetworktime", desiredOn ? "on" : "off"]
            )
        case "firewall":
            return runOrError(
                executable: Self.socketFilterExecutable,
                arguments: ["--setglobalstate", desiredOn ? "on" : "off"]
            )
        case "remote login":
            return applyRemoteLogin(desiredOn)
        case "screen sharing":
            return applyLaunchDaemonService(
                desiredOn: desiredOn,
                label: Self.screenSharingLabel,
                plistPath: Self.screenSharingPlist
            )
        case "file sharing":
            return applyLaunchDaemonService(
                desiredOn: desiredOn,
                label: Self.fileSharingLabel,
                plistPath: Self.fileSharingPlist
            )
        default:
            return "Unsupported native system setting target: \(target)"
        }
    }

    private func applyRemoteLogin(_ desiredOn: Bool) -> String? {
        let args = desiredOn
            ? ["-setremotelogin", "on"]
            : ["-f", "-setremotelogin", "off"]
        if let result = try? runner.run(executable: Self.systemSetupExecutable, arguments: args),
           result.exitCode == 0
        {
            let combined = (result.stdout + "\n" + result.stderr).lowercased()
            if !combined.contains("full disk access") && !combined.contains("error") {
                return nil
            }
        }
        // Fallback to launchd service control if systemsetup is gated by Full Disk Access.
        return applyLaunchDaemonService(
            desiredOn: desiredOn,
            label: Self.remoteLoginLabel,
            plistPath: Self.remoteLoginPlist
        )
    }

    private func applyLaunchDaemonService(
        desiredOn: Bool,
        label: String,
        plistPath: String
    ) -> String? {
        let serviceTarget = "system/\(label)"
        if desiredOn {
            if let enableErr = runOrError(executable: Self.launchctlExecutable, arguments: ["enable", serviceTarget]) {
                return enableErr
            }
            if let bootResult = try? runner.run(
                executable: Self.launchctlExecutable,
                arguments: ["bootstrap", "system", plistPath]
            ), bootResult.exitCode != 0 {
                // Exit 37 / "already bootstrapped" is fine; verify service is actually loaded.
                let alreadyLoaded = readLaunchDaemonLoaded(label: label) == true
                if !alreadyLoaded {
                    let detail = bootResult.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    return detail.isEmpty ? "launchctl bootstrap failed (exit \(bootResult.exitCode))" : detail
                }
            }
            return nil
        } else {
            if let disableErr = runOrError(executable: Self.launchctlExecutable, arguments: ["disable", serviceTarget]) {
                return disableErr
            }
            // Best-effort bootout (ignore non-zero if service is already unloaded).
            _ = try? runner.run(executable: Self.launchctlExecutable, arguments: ["bootout", serviceTarget])
            return nil
        }
    }

    private func runOrError(executable: String, arguments: [String]) -> String? {
        do {
            let result = try runner.run(executable: executable, arguments: arguments)
            guard result.exitCode == 0 else {
                let msg = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                let out = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                let detail = !msg.isEmpty ? msg : out
                return detail.isEmpty ? "\(executable) exited with code \(result.exitCode)" : detail
            }
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    private static func parseOnOffOutput(_ output: String) -> Bool? {
        let lower = output.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return nil }
        if lower.hasSuffix(": on") || lower.contains(": on\n") || lower == "on" {
            return true
        }
        if lower.hasSuffix(": off") || lower.contains(": off\n") || lower == "off" {
            return false
        }
        return nil
    }
}

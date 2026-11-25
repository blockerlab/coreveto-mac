import CorePolicy
import Darwin
import Foundation
import OSLog

/// Summary of `dseditgroup` standard-user lock transitions performed during a reconciliation pass.
public struct AdminPrivilegeSyncResult: Equatable, Sendable {
    public let demotedUsers: [String]
    public let restoredUsers: [String]

    public init(demotedUsers: [String] = [], restoredUsers: [String] = []) {
        self.demotedUsers = demotedUsers
        self.restoredUsers = restoredUsers
    }

    public static let empty = AdminPrivilegeSyncResult()
}

/// Manages `/etc/sudoers.d/coreguard` validated via `visudo -cf` without ever editing `/etc/sudoers`.
public struct SystemHardeningManager: Sendable {
    private static let visudoExecutable = "/usr/sbin/visudo"
    private let runner: any CommandExecuting
    private let fileFlags: any FileFlagControlling

    public init(
        runner: any CommandExecuting = ProcessCommandRunner(),
        fileFlags: any FileFlagControlling = DarwinFileFlagController()
    ) {
        self.runner = runner
        self.fileFlags = fileFlags
    }

    public func generateSudoersRules(
        protectedApps: [ProtectedAppEntry] = [],
        protectedFolders: [ProtectedFolderEntry] = [],
        cliProtectionLevel: CLISelfProtectionLevel = .strict
    ) -> String {
        var protectedCommands = [
            // Daemon & LaunchAgent service controls
            "/bin/launchctl bootout system/\(CoreGuardPaths.launchDaemonLabel)*",
            "/bin/launchctl disable system/\(CoreGuardPaths.launchDaemonLabel)*",
            "/bin/launchctl kill * system/\(CoreGuardPaths.launchDaemonLabel)*",
            "/bin/launchctl remove \(CoreGuardPaths.launchDaemonLabel)*",
            "/bin/launchctl bootout gui/*/\(CoreGuardPaths.launchAgentLabel)*",
            "/bin/launchctl disable gui/*/\(CoreGuardPaths.launchAgentLabel)*",
            "/bin/launchctl kill * gui/*/\(CoreGuardPaths.launchAgentLabel)*",
            "/bin/launchctl remove \(CoreGuardPaths.launchAgentLabel)*",
            "/bin/launchctl bootout *coreguard*",
            "/bin/launchctl bootout *CoreGuard*",
            "/bin/launchctl disable *coreguard*",
            "/bin/launchctl remove *coreguard*",
            "/bin/launchctl kill *coreguard*",
            "/bin/launchctl kickstart *coreguard*",
            "/bin/launchctl unload *coreguard*",
            "/usr/bin/killall *coreguard*",
            "/usr/bin/killall *CoreGuard*",
            "/usr/bin/pkill *coreguard*",
            "/usr/bin/pkill *CoreGuard*",
            // TCC & background items protection
            "/usr/bin/tccutil",
            "/usr/bin/sfltool",
            // CoreGuard & OS security database / preference protection (scoped in Balanced mode)
            "/usr/bin/sqlite3 *TCC.db*",
            "/usr/bin/sqlite3 *ScreenTime*",
            "/usr/bin/sqlite3 *RMAdminStore*",
            "/usr/bin/defaults *coreguard*",
            "/usr/bin/defaults *CoreGuard*",
            "/usr/bin/defaults *Managed*Preferences*",
            "/usr/bin/plutil *coreguard*",
            "/usr/bin/plutil *CoreGuard*",
            "/usr/bin/plutil *Managed*Preferences*",
            // Time, network, profiles, PF firewall & file flags
            "/bin/date *",
            "/usr/sbin/sntp *",
            "/usr/sbin/systemsetup -setdate*",
            "/usr/sbin/systemsetup -setnetworktimeserver*",
            "/usr/sbin/systemsetup -setusingnetworktime*",
            "/usr/sbin/networksetup -setdnsservers *",
            "/usr/sbin/networksetup -setnetworkserviceenabled *",
            "/usr/sbin/networksetup -setwebproxy *",
            "/usr/sbin/networksetup -setsecurewebproxy *",
            "/usr/sbin/networksetup -setsocksfirewallproxy *",
            "/usr/sbin/networksetup -setautoproxyurl *",
            "/usr/sbin/networksetup -switchtolocation *",
            "/usr/sbin/networksetup -createlocation *",
            "/usr/sbin/scutil",
            "/usr/bin/profiles -R*",
            "/usr/bin/profiles -D*",
            "/usr/bin/profiles remove*",
            "/usr/bin/profiles delete*",
            "/usr/bin/chflags *coreguard*",
            "/usr/bin/chflags *CoreGuard*",
            "/usr/bin/chflags *Managed*Preferences*",
            "/usr/bin/chflags */etc/hosts*",
            "/usr/bin/chflags */etc/pf*",
            "/usr/bin/chflags */etc/sudoers*",
            "/sbin/pfctl",
            "/sbin/pfctl -d*",
            "/sbin/pfctl -F*",
            "/sbin/pfctl -f *",
            "/sbin/pfctl -a coreguard*",
            // Sudoers & directory admin tamper vectors
            "/usr/bin/sudoedit",
            "/usr/sbin/visudo",
            "/usr/sbin/dseditgroup",
            "/usr/bin/dscl",
            "/usr/sbin/sysadminctl",
            "/usr/sbin/createhomedir",
            // Path-scoped tamper file guards
            "/usr/bin/tee */etc/hosts*",
            "/usr/bin/tee */etc/pf*",
            "/usr/bin/tee */etc/sudoers*",
            "/usr/bin/tee *coreguard*",
            "/usr/bin/tee *CoreGuard*",
            "/usr/bin/tee *ScreenTime*",
            "/usr/bin/tee *RMAdminStore*",
            "/bin/rm */etc/hosts*",
            "/bin/rm */etc/pf*",
            "/bin/rm */etc/sudoers*",
            "/bin/rm *com.blockerlab.coreguard*",
            "/bin/rm *coreguard*",
            "/bin/rm *CoreGuard*",
            "/bin/rm *Managed*Preferences*",
            "/bin/rm *Firefox*policies.json*",
            "/bin/rm *TCC.db*",
            "/bin/rm *ScreenTime*",
            "/bin/rm *RMAdminStore*",
            "/bin/rm *remotemanagementd*",
            "/bin/rm *com.apple.dmd*",
            "/bin/rm *FamilyControls*",
            "/bin/rmdir *coreguard*",
            "/bin/rmdir *CoreGuard*",
            "/bin/rmdir *ScreenTime*",
            "/bin/rmdir *RMAdminStore*",
            "/bin/unlink *coreguard*",
            "/bin/unlink *CoreGuard*",
            "/bin/unlink *ScreenTime*",
            "/bin/unlink *RMAdminStore*",
            "/bin/unlink */etc/hosts*",
            "/bin/unlink */etc/pf*",
            "/bin/unlink */etc/sudoers*",
            "/bin/chmod *com.blockerlab.coreguard*",
            "/bin/chmod *coreguard*",
            "/bin/chmod *CoreGuard*",
            "/bin/chmod */etc/hosts*",
            "/bin/chmod */etc/pf*",
            "/bin/chmod */etc/sudoers*",
            "/bin/chmod *Managed*Preferences*",
            "/bin/chmod *ScreenTime*",
            "/bin/chmod *RMAdminStore*",
            "/usr/bin/chflags *ScreenTime*",
            "/usr/bin/chflags *RMAdminStore*",
            "/usr/sbin/chown *com.blockerlab.coreguard*",
            "/usr/sbin/chown *coreguard*",
            "/usr/sbin/chown *CoreGuard*",
            "/usr/sbin/chown */etc/hosts*",
            "/usr/sbin/chown */etc/pf*",
            "/usr/sbin/chown */etc/sudoers*",
            "/usr/sbin/chown *Managed*Preferences*",
            "/usr/sbin/chown *ScreenTime*",
            "/usr/sbin/chown *RMAdminStore*",
            "/usr/bin/vi */etc/hosts*",
            "/usr/bin/vi */etc/pf*",
            "/usr/bin/vi */etc/sudoers*",
            "/usr/bin/vim */etc/hosts*",
            "/usr/bin/vim */etc/pf*",
            "/usr/bin/vim */etc/sudoers*",
            "/usr/bin/nano */etc/hosts*",
            "/usr/bin/nano */etc/pf*",
            "/usr/bin/nano */etc/sudoers*",
        ]

        if cliProtectionLevel == .strict {
            protectedCommands.append(contentsOf: [
                // Broad shell, interpreter, copy, file-editor & administrative escape vectors
                "/bin/kill",
                "/usr/bin/sqlite3",
                "/usr/bin/security",
                "/usr/sbin/spctl",
                "/usr/bin/chflags",
                "/usr/bin/su",
                "/bin/sh",
                "/bin/zsh",
                "/bin/bash",
                "/bin/dash",
                "/bin/csh",
                "/bin/tcsh",
                "/bin/ksh",
                "/usr/bin/env",
                "/usr/bin/script",
                "/usr/bin/sudo",
                "/usr/bin/python*",
                "/usr/bin/perl*",
                "/usr/bin/ruby",
                "/usr/bin/swift",
                "/usr/bin/osascript",
                "/usr/bin/tclsh*",
                "/opt/homebrew/bin/python*",
                "/opt/homebrew/bin/bash",
                "/opt/homebrew/bin/zsh",
                "/opt/homebrew/bin/fish",
                "/usr/local/bin/python*",
                "/usr/local/bin/bash",
                "/usr/local/bin/zsh",
                "/usr/local/bin/fish",
                "/bin/cp",
                "/bin/mv",
                "/usr/bin/install",
                "/usr/bin/ditto",
                "/usr/bin/rsync",
                "/usr/bin/tar",
                "/usr/bin/find",
                "/usr/bin/xargs",
                "/usr/bin/nohup",
                "/usr/bin/nice",
                "/usr/bin/open",
                "/usr/bin/crontab",
                "/usr/bin/at",
                "/usr/bin/defaults",
                "/usr/bin/plutil",
                "/usr/libexec/PlistBuddy",
                "/usr/bin/xattr",
                "/usr/bin/sed",
                "/usr/bin/awk",
                "/bin/dd",
                "/usr/bin/truncate",
                "/usr/bin/vi */etc/*",
                "/usr/bin/vim */etc/*",
                "/usr/bin/nano */etc/*",
            ])
        }

        for app in protectedApps {
            if let procToken = Self.safeSudoersWildcardToken(app.displayName) {
                protectedCommands.append("/usr/bin/killall *\(procToken)*")
                protectedCommands.append("/usr/bin/pkill *\(procToken)*")
            }
            if let bundleID = Self.safeSudoersWildcardToken(app.bundleIdentifier) {
                protectedCommands.append("/bin/launchctl bootout *\(bundleID)*")
                protectedCommands.append("/bin/launchctl unload *\(bundleID)*")
                protectedCommands.append("/bin/launchctl disable *\(bundleID)*")
                protectedCommands.append("/bin/launchctl remove *\(bundleID)*")
            }
            if let escapedPath = Self.safeEscapedSudoersPath(app.bundlePath) {
                protectedCommands.append("/bin/rm -rf \(escapedPath)*")
                protectedCommands.append("/bin/rm -r \(escapedPath)*")
                protectedCommands.append("/bin/chmod *\(escapedPath)*")
                protectedCommands.append("/usr/bin/chflags *\(escapedPath)*")
                protectedCommands.append("/usr/sbin/chown *\(escapedPath)*")
            }
        }

        for folder in protectedFolders {
            if let escapedPath = Self.safeEscapedSudoersPath(folder.path) {
                protectedCommands.append("/bin/rm -rf \(escapedPath)*")
                protectedCommands.append("/bin/rm -r \(escapedPath)*")
                protectedCommands.append("/bin/chmod *\(escapedPath)*")
                protectedCommands.append("/usr/bin/chflags *\(escapedPath)*")
                protectedCommands.append("/usr/sbin/chown *\(escapedPath)*")
            }
        }

        return """
        # CoreGuard tamper-protection drop-in — never modify /etc/sudoers directly
        Cmnd_Alias COREGUARD_PROTECTED_CMDS = \(protectedCommands.joined(separator: ", "))
        %admin ALL = (ALL) ALL, !COREGUARD_PROTECTED_CMDS
        """
    }

    private static func safeSudoersWildcardToken(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 128 else { return nil }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-"))
        guard trimmed.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            return nil
        }
        return trimmed
    }

    private static func safeEscapedSudoersPath(_ rawPath: String) -> String? {
        let clean = URL(fileURLWithPath: rawPath).standardizedFileURL.path
        guard clean.hasPrefix("/"), clean.count > 1, clean.count <= 256 else { return nil }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "/._- "))
        guard clean.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            return nil
        }
        return clean.replacingOccurrences(of: " ", with: "\\ ")
    }

    public func sync(
        enabled: Bool,
        protectedApps: [ProtectedAppEntry] = [],
        protectedFolders: [ProtectedFolderEntry] = [],
        cliProtectionLevel: CLISelfProtectionLevel = .balanced,
        in env: EnforcementEnvironment
    ) throws {
        if !enabled {
            if FileManager.default.fileExists(atPath: env.sudoersDropInURL.path) {
                try? fileFlags.setSystemImmutable(false, at: env.sudoersDropInURL)
                try FileManager.default.removeItem(at: env.sudoersDropInURL)
            }
            return
        }

        let rules = generateSudoersRules(
            protectedApps: protectedApps,
            protectedFolders: protectedFolders,
            cliProtectionLevel: cliProtectionLevel
        ) + "\n"
        if let existing = try? String(contentsOf: env.sudoersDropInURL, encoding: .utf8), existing == rules {
            return
        }

        let parentDir = env.sudoersDropInURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)

        let stagedURL = parentDir.appendingPathComponent(".coreguard.sudoers.tmp.\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: stagedURL) }

        try Data(rules.utf8).write(to: stagedURL, options: [.atomic])
        _ = Darwin.chmod(stagedURL.path, 0o440)
        if Darwin.geteuid() == 0 {
            _ = Darwin.chown(stagedURL.path, 0, 0)
        }

        let validation = try runner.run(
            executable: Self.visudoExecutable,
            arguments: ["-cf", stagedURL.path]
        )
        guard validation.exitCode == 0 else {
            throw EnforcementError.validationFailed("visudo -cf failed: \(validation.stderr)")
        }

        try? fileFlags.setSystemImmutable(false, at: env.sudoersDropInURL)
        guard Darwin.rename(stagedURL.path, env.sudoersDropInURL.path) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        _ = Darwin.chmod(env.sudoersDropInURL.path, 0o440)
        if Darwin.geteuid() == 0 {
            _ = Darwin.chown(env.sudoersDropInURL.path, 0, 0)
        }
    }

    public func teardown(in env: EnforcementEnvironment) throws {
        try sync(enabled: false, in: env)
    }
}

/// Temporarily demotes the active GUI console admin to a Standard user while locked and reliably
/// restores admin group membership via `coreguardd` (`root`) upon unlock, passcode override, or uninstall.
public struct AdminPrivilegeManager: Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "admin-lock")
    private static let dseditgroupExecutable = "/usr/sbin/dseditgroup"
    private static let reservedAccounts: Set<String> = [
        "root", "daemon", "nobody", "loginwindow",
    ]

    private let runner: any CommandExecuting

    public init(runner: any CommandExecuting = ProcessCommandRunner()) {
        self.runner = runner
    }

    public static func isValidTargetUsername(_ username: String) -> Bool {
        guard !username.isEmpty,
              !username.hasPrefix("_"),
              !reservedAccounts.contains(username.lowercased())
        else {
            return false
        }
        return username.unicodeScalars.allSatisfy { scalar in
            CharacterSet.alphanumerics.contains(scalar) || scalar == "." || scalar == "_" || scalar == "-"
        }
    }

    public func sync(
        demoteActiveConsoleUser: Bool,
        consoleUser: ConsoleUserSession?,
        trackedDemotedUsers: Set<String>
    ) -> AdminPrivilegeSyncResult {
        if !demoteActiveConsoleUser {
            return restoreUsers(trackedDemotedUsers)
        }

        guard let consoleUser, Self.isValidTargetUsername(consoleUser.username) else {
            return .empty
        }
        let username = consoleUser.username
        guard !trackedDemotedUsers.contains(username) else {
            return .empty
        }

        // Only demote users who currently belong to `admin` so Standard accounts are never auto-promoted on unlock.
        let membership = try? runner.run(
            executable: Self.dseditgroupExecutable,
            arguments: ["-o", "checkmember", "-m", username, "admin"]
        )
        guard membership?.exitCode == 0 else {
            return .empty
        }

        let demote = try? runner.run(
            executable: Self.dseditgroupExecutable,
            arguments: ["-o", "edit", "-d", username, "-t", "user", "admin"]
        )
        guard demote?.exitCode == 0 else {
            Self.logger.error("Failed demoting console user '\(username, privacy: .public)' to Standard")
            return .empty
        }

        Self.logger.notice("Temporarily demoted '\(username, privacy: .public)' from admin while shields are locked")
        return AdminPrivilegeSyncResult(demotedUsers: [username], restoredUsers: [])
    }

    public func restoreUsers(_ usernames: Set<String>) -> AdminPrivilegeSyncResult {
        guard !usernames.isEmpty else {
            return .empty
        }

        var restored: [String] = []
        for username in usernames.sorted() where Self.isValidTargetUsername(username) {
            let addResult = try? runner.run(
                executable: Self.dseditgroupExecutable,
                arguments: ["-o", "edit", "-a", username, "-t", "user", "admin"]
            )
            if addResult?.exitCode == 0 {
                restored.append(username)
                Self.logger.notice("Restored admin privileges for '\(username, privacy: .public)'")
                continue
            }

            let verifyResult = try? runner.run(
                executable: Self.dseditgroupExecutable,
                arguments: ["-o", "checkmember", "-m", username, "admin"]
            )
            if verifyResult?.exitCode == 0 {
                restored.append(username)
            } else {
                Self.logger.error("Failed restoring admin privileges for '\(username, privacy: .public)'")
            }
        }
        return AdminPrivilegeSyncResult(demotedUsers: [], restoredUsers: restored)
    }
}

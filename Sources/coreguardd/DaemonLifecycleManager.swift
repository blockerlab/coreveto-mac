import CorePolicy
import Darwin
import Foundation
import OSLog

public enum DaemonLifecycleError: Error, LocalizedError, Equatable, Sendable {
    case tccResetRequiredForAutoUpdate

    public var errorDescription: String? {
        switch self {
        case .tccResetRequiredForAutoUpdate:
            return "Update requires manual approval because macOS Accessibility permission will need to be re-confirmed after replacing the app bundle."
        }
    }
}

public protocol FileFlagControlling: Sendable {
    func setSystemImmutable(_ immutable: Bool, at url: URL) throws
    func isSystemImmutable(at url: URL) -> Bool
}

/// Manages macOS `SF_IMMUTABLE` (`chflags schg` / `noschg`) using `lstat(2)` and `chflags(2)`.
public struct DarwinFileFlagController: FileFlagControlling {
    private let requiresRoot: Bool

    public init(requiresRoot: Bool = true) {
        self.requiresRoot = requiresRoot
    }

    public func isSystemImmutable(at url: URL) -> Bool {
        var fileStat = stat()
        guard lstat(url.path, &fileStat) == 0 else {
            return false
        }
        return (fileStat.st_flags & UInt32(SF_IMMUTABLE)) != 0
    }

    public func setSystemImmutable(_ immutable: Bool, at url: URL) throws {
        guard !requiresRoot || Darwin.geteuid() == 0 else {
            return
        }
        do {
            try SafeFileOps.setSystemImmutableNoFollow(
                immutable,
                at: url,
                useSystemFlag: requiresRoot && Darwin.geteuid() == 0
            )
        } catch let safeErr as SafeFileOps.SafeFileError {
            switch safeErr {
            case .symlinkDetected:
                throw EnforcementError.validationFailed(safeErr.localizedDescription)
            case let .posixError(_, _, code):
                if !immutable && code == ENOENT {
                    return
                }
                throw SocketTransportError.syscallFailed("fchflags(\(url.path))", errno: code)
            case .invalidPath:
                throw EnforcementError.validationFailed(safeErr.localizedDescription)
            }
        }
    }
}

/// Active macOS GUI console user owning `/dev/console`.
public struct ConsoleUserSession: Equatable, Sendable {
    public let uid: uid_t
    public let username: String

    public init(uid: uid_t, username: String) {
        self.uid = uid
        self.username = username
    }
}

/// Queries the currently logged-in GUI console user (`stat("/dev/console")`).
public enum ConsoleSessionInspector {
    public static func activeConsoleUser() -> ConsoleUserSession? {
        var fileStat = stat()
        guard stat("/dev/console", &fileStat) == 0, fileStat.st_uid > 0 else {
            return nil
        }
        guard let pw = getpwuid(fileStat.st_uid), let namePtr = pw.pointee.pw_name else {
            return nil
        }
        return ConsoleUserSession(uid: fileStat.st_uid, username: String(cString: namePtr))
    }
}

/// Filesystem targets for installing and removing the `coreguardd` root LaunchDaemon and companion LaunchAgent.
public struct InstallEnvironment: Sendable {
    public let daemonLabel: String
    public let agentLabel: String
    public let daemonBinaryURL: URL
    public let launchDaemonPlistURL: URL
    public let launchAgentPlistURL: URL
    public let stateDirectoryURL: URL
    public let installedAppRecordURL: URL
    public let localSignerKeychainURL: URL
    public let localSignerPasswordURL: URL
    public let logsDirectoryURL: URL
    public let socketURL: URL
    public let enforcementEnvironment: EnforcementEnvironment
    public let requiresRootForOwnershipAndFlags: Bool

    public init(
        daemonLabel: String,
        agentLabel: String = CoreGuardPaths.launchAgentLabel,
        daemonBinaryURL: URL,
        launchDaemonPlistURL: URL,
        launchAgentPlistURL: URL,
        stateDirectoryURL: URL,
        installedAppRecordURL: URL? = nil,
        localSignerKeychainURL: URL? = nil,
        localSignerPasswordURL: URL? = nil,
        logsDirectoryURL: URL,
        socketURL: URL,
        enforcementEnvironment: EnforcementEnvironment,
        requiresRootForOwnershipAndFlags: Bool
    ) {
        self.daemonLabel = daemonLabel
        self.agentLabel = agentLabel
        self.daemonBinaryURL = daemonBinaryURL
        self.launchDaemonPlistURL = launchDaemonPlistURL
        self.launchAgentPlistURL = launchAgentPlistURL
        self.stateDirectoryURL = stateDirectoryURL
        self.installedAppRecordURL = installedAppRecordURL
            ?? stateDirectoryURL.appendingPathComponent("installed-app-path.txt", isDirectory: false)
        self.localSignerKeychainURL = localSignerKeychainURL
            ?? stateDirectoryURL.appendingPathComponent("local-signer.keychain-db", isDirectory: false)
        self.localSignerPasswordURL = localSignerPasswordURL
            ?? stateDirectoryURL.appendingPathComponent("local-signer.keychain-pass", isDirectory: false)
        self.logsDirectoryURL = logsDirectoryURL
        self.socketURL = socketURL
        self.enforcementEnvironment = enforcementEnvironment
        self.requiresRootForOwnershipAndFlags = requiresRootForOwnershipAndFlags
    }

    public static let production: InstallEnvironment = {
        let stateDir = URL(fileURLWithPath: CoreGuardPaths.stateDirectoryPath, isDirectory: true)
        return InstallEnvironment(
            daemonLabel: CoreGuardPaths.launchDaemonLabel,
            agentLabel: CoreGuardPaths.launchAgentLabel,
            daemonBinaryURL: URL(fileURLWithPath: CoreGuardPaths.daemonBinaryPath),
            launchDaemonPlistURL: URL(fileURLWithPath: CoreGuardPaths.launchDaemonPlistPath),
            launchAgentPlistURL: URL(fileURLWithPath: CoreGuardPaths.launchAgentPlistPath),
            stateDirectoryURL: stateDir,
            installedAppRecordURL: URL(fileURLWithPath: CoreGuardPaths.installedAppExecutableRecordPath),
            localSignerKeychainURL: URL(fileURLWithPath: CoreGuardPaths.localSignerKeychainPath),
            localSignerPasswordURL: URL(fileURLWithPath: CoreGuardPaths.localSignerPasswordPath),
            logsDirectoryURL: URL(fileURLWithPath: CoreGuardPaths.logsDirectoryPath, isDirectory: true),
            socketURL: URL(fileURLWithPath: CoreGuardPaths.socketPath),
            enforcementEnvironment: .production(stateDirectoryURL: stateDir),
            requiresRootForOwnershipAndFlags: true
        )
    }()

    public static func testing(rootURL: URL) -> InstallEnvironment {
        let stateDir = rootURL.appendingPathComponent("Library/Application Support/CoreGuard", isDirectory: true)
        return InstallEnvironment(
            daemonLabel: CoreGuardPaths.launchDaemonLabel,
            agentLabel: CoreGuardPaths.launchAgentLabel,
            daemonBinaryURL: rootURL.appendingPathComponent("Library/PrivilegedHelperTools/coreguardd"),
            launchDaemonPlistURL: rootURL.appendingPathComponent("Library/LaunchDaemons/com.blockerlab.coreguard.plist"),
            launchAgentPlistURL: rootURL.appendingPathComponent("Library/LaunchAgents/com.blockerlab.coreguard.agent.plist"),
            stateDirectoryURL: stateDir,
            installedAppRecordURL: stateDir.appendingPathComponent("installed-app-path.txt"),
            localSignerKeychainURL: stateDir.appendingPathComponent("local-signer.keychain-db"),
            localSignerPasswordURL: stateDir.appendingPathComponent("local-signer.keychain-pass"),
            logsDirectoryURL: rootURL.appendingPathComponent("Library/Logs/CoreGuard", isDirectory: true),
            socketURL: rootURL.appendingPathComponent("var/run/coreguard.sock"),
            enforcementEnvironment: .testing(rootURL: rootURL),
            requiresRootForOwnershipAndFlags: false
        )
    }
}

/// Pure-Swift LaunchDaemon installer and cooldown-enforced self-uninstaller (zero `.sh` scripts).
public struct DaemonLifecycleManager: Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "lifecycle")
    private static let launchctlExecutable = "/bin/launchctl"
    private static let tccutilExecutable = "/usr/bin/tccutil"

    private let environment: InstallEnvironment
    private let runner: any CommandExecuting
    private let fileFlags: any FileFlagControlling
    private let processController: any ProcessControlling
    private let bootstrapRetryDelayMicroseconds: useconds_t

    public init(
        environment: InstallEnvironment = .production,
        runner: any CommandExecuting = ProcessCommandRunner(),
        fileFlags: (any FileFlagControlling)? = nil,
        processController: any ProcessControlling = DarwinProcessController(),
        bootstrapRetryDelayMicroseconds: useconds_t = 250_000
    ) {
        self.environment = environment
        self.runner = runner
        self.fileFlags = fileFlags ?? DarwinFileFlagController(
            requiresRoot: environment.requiresRootForOwnershipAndFlags
        )
        self.processController = processController
        self.bootstrapRetryDelayMicroseconds = bootstrapRetryDelayMicroseconds
    }

    /// Generates `/Library/LaunchDaemons/com.blockerlab.coreguard.plist` XML data.
    public func generateLaunchDaemonPlist() throws -> Data {
        let logOut = environment.logsDirectoryURL.appendingPathComponent("coreguardd.out.log").path
        let logErr = environment.logsDirectoryURL.appendingPathComponent("coreguardd.err.log").path

        let plist: [String: Any] = [
            "Label": environment.daemonLabel,
            "ProgramArguments": [environment.daemonBinaryURL.path],
            "AssociatedBundleIdentifiers": ["com.blockerlab.coreguard.app"],
            "RunAtLoad": true,
            "KeepAlive": true,
            "StandardOutPath": logOut,
            "StandardErrorPath": logErr,
            "ProcessType": "Adaptive",
        ]

        return try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    }

    /// Generates `/Library/LaunchAgents/com.blockerlab.coreguard.agent.plist` XML data
    /// keeping `CoreGuardApp` running as a background GUI agent for Accessibility scanning.
    public func generateLaunchAgentPlist(appExecutableURL: URL) throws -> Data {
        // Non-root Aqua session users cannot open log files under root-owned /Library/Logs/CoreGuard
        // (which causes launchd 78: EX_CONFIG failures), so omit StandardOutPath/StandardErrorPath and
        // let CoreGuardApp log via unified os.Logger. KeepAlive only restarts non-zero exits so a clean
        // exit(0) when handing off to an already-running foreground GUI instance does not spin-loop.
        let plist: [String: Any] = [
            "Label": environment.agentLabel,
            "ProgramArguments": [appExecutableURL.path, "--background-agent"],
            "RunAtLoad": true,
            "KeepAlive": ["SuccessfulExit": false],
            "ThrottleInterval": 3,
            "LimitLoadToSessionType": "Aqua",
        ]

        return try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    }

    /// Resolves `CoreGuardApp.app/Contents/MacOS/CoreGuardApp` from the bundled `coreguardd` path.
    public static func resolveAppExecutableURL(fromDaemonSource sourceExecutableURL: URL) -> URL? {
        let candidate = sourceExecutableURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("MacOS/CoreGuardApp", isDirectory: false)
        if FileManager.default.isExecutableFile(atPath: candidate.path) {
            return candidate
        }
        let standardApp = URL(fileURLWithPath: "/Applications/CoreGuardApp.app/Contents/MacOS/CoreGuardApp", isDirectory: false)
        if FileManager.default.isExecutableFile(atPath: standardApp.path) {
            return standardApp
        }
        return nil
    }

    /// Resolves `/Applications/.../CoreGuardApp.app` from `installed-app-path.txt`, returning `nil`
    /// for paths outside `/Applications/` so local dev/test builds remain unlocked.
    public static func resolveInstalledAppBundleURL(fromRecordURL recordURL: URL) -> URL? {
        guard let raw = try? String(contentsOf: recordURL, encoding: .utf8) else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return nil
        }
        let recordedURL = URL(fileURLWithPath: trimmed)
        let bundleURL: URL = if recordedURL.pathExtension == "app" {
            recordedURL.standardizedFileURL
        } else {
            recordedURL
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .standardizedFileURL
        }
        guard bundleURL.path.hasPrefix("/Applications/"),
              bundleURL.pathExtension == "app"
        else {
            return nil
        }
        return bundleURL
    }

    /// Applies or clears `chflags schg` across an `/Applications/*.app` CoreGuard bundle using
    /// bottom-up locking and top-down unlocking so parent directory flags never block child updates.
    public static func setCoreGuardAppBundleImmutable(
        _ immutable: Bool,
        at appBundleURL: URL,
        using fileFlags: any FileFlagControlling
    ) {
        let cleanBundle = appBundleURL.standardizedFileURL
        guard cleanBundle.path.hasPrefix("/Applications/"),
              cleanBundle.pathExtension == "app"
        else {
            return
        }
        let targetsTopDown: [URL] = [
            cleanBundle,
            cleanBundle.appendingPathComponent("Contents", isDirectory: true),
            cleanBundle.appendingPathComponent("Contents/MacOS", isDirectory: true),
            cleanBundle.appendingPathComponent("Contents/Helpers", isDirectory: true),
            cleanBundle.appendingPathComponent("Contents/Info.plist", isDirectory: false),
            cleanBundle.appendingPathComponent("Contents/MacOS/CoreGuardApp", isDirectory: false),
            cleanBundle.appendingPathComponent("Contents/Helpers/coreguardd", isDirectory: false),
            cleanBundle.appendingPathComponent("Contents/Helpers/coreguard-native-host", isDirectory: false),
        ]
        let ordered = immutable ? Array(targetsTopDown.reversed()) : targetsTopDown
        for target in ordered where FileManager.default.fileExists(atPath: target.path) {
            try? fileFlags.setSystemImmutable(immutable, at: target)
        }
    }

    /// Builds a `LocalMachineSigner` wired to this lifecycle manager's environment and command runner.
    public func makeLocalMachineSigner(systemKeychainPath: String = "/Library/Keychains/System.keychain") -> LocalMachineSigner {
        LocalMachineSigner(
            keychainURL: environment.localSignerKeychainURL,
            passwordFileURL: environment.localSignerPasswordURL,
            systemKeychainPath: systemKeychainPath,
            runner: runner,
            fileFlags: fileFlags,
            requiresRoot: environment.requiresRootForOwnershipAndFlags
        )
    }

    /// Resolves `CoreGuardApp.app` from `Contents/Helpers/coreguardd`.
    public static func resolveAppBundleURL(fromDaemonSource sourceExecutableURL: URL) -> URL? {
        let candidate = sourceExecutableURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        guard candidate.pathExtension == "app", FileManager.default.fileExists(atPath: candidate.path) else {
            return nil
        }
        return candidate
    }

    /// Installs `coreguardd`, LaunchDaemon plist, LaunchAgent plist (when app bundle exists),
    /// `visudo -cf` sudoers drop-in, `chflags schg`, and bootstraps services via `launchctl bootstrap`.
    public func install(
        from sourceExecutableURL: URL,
        verifiedReleaseManifest: ReleaseManifest? = nil,
        expectedDaemonBinarySHA256: String? = nil,
        skipSelfBootout: Bool = false
    ) throws {
        guard FileManager.default.isExecutableFile(atPath: sourceExecutableURL.path) else {
            throw EnforcementError.validationFailed("Bundled daemon binary is missing or not executable at \(sourceExecutableURL.path)")
        }

        try verifyUpgradeAllowedIfLocked(
            sourceExecutableURL: sourceExecutableURL,
            verifiedReleaseManifest: verifiedReleaseManifest,
            expectedDaemonBinarySHA256: expectedDaemonBinarySHA256
        )

        if !skipSelfBootout && environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 {
            _ = try? runner.run(
                executable: Self.launchctlExecutable,
                arguments: ["bootout", "system/\(environment.daemonLabel)"]
            )
        }

        // Pre-generate plist/record payloads so unchanged LaunchDaemon/LaunchAgent plists keep their
        // exact inode and SF_IMMUTABLE flag during in-app updates (avoiding macOS BTM UUID churn / LWCR exit 78).
        let plistData = try generateLaunchDaemonPlist()
        let appExecutableURL = Self.resolveAppExecutableURL(fromDaemonSource: sourceExecutableURL)
        let agentData = try appExecutableURL.map { try generateLaunchAgentPlist(appExecutableURL: $0) }
        let recordData = appExecutableURL.map { Data(($0.path + "\n").utf8) }
        let launchDaemonPlistUnchanged = fileMatchesExpectedContentAndMetadata(
            at: environment.launchDaemonPlistURL,
            expectedData: plistData,
            expectedPermissions: 0o644
        )
        let launchAgentPlistUnchanged = agentData.map {
            fileMatchesExpectedContentAndMetadata(
                at: environment.launchAgentPlistURL,
                expectedData: $0,
                expectedPermissions: 0o644
            )
        } ?? false
        let installedAppRecordUnchanged = recordData.map {
            fileMatchesExpectedContentAndMetadata(
                at: environment.installedAppRecordURL,
                expectedData: $0,
                expectedPermissions: 0o600
            )
        } ?? false

        // Unprotect existing files during upgrade before replacing.
        try? fileFlags.setSystemImmutable(false, at: environment.daemonBinaryURL)
        if !launchDaemonPlistUnchanged {
            try? fileFlags.setSystemImmutable(false, at: environment.launchDaemonPlistURL)
        }
        if appExecutableURL != nil && !launchAgentPlistUnchanged {
            try? fileFlags.setSystemImmutable(false, at: environment.launchAgentPlistURL)
        }
        try? fileFlags.setSystemImmutable(false, at: environment.enforcementEnvironment.sudoersDropInURL)
        // Signal any currently running daemon before modifying protected files or re-signing in-place.
        writeIntentionalRestartMarker()

        if appExecutableURL != nil && !installedAppRecordUnchanged {
            try? fileFlags.setSystemImmutable(false, at: environment.installedAppRecordURL)
        }
        try? fileFlags.setSystemImmutable(false, at: environment.localSignerKeychainURL)
        try? fileFlags.setSystemImmutable(false, at: environment.localSignerPasswordURL)
        if let existingAppURL = Self.resolveInstalledAppBundleURL(fromRecordURL: environment.installedAppRecordURL) {
            Self.setCoreGuardAppBundleImmutable(false, at: existingAppURL, using: fileFlags)
        }
        if let sourceAppBundleURL = Self.resolveAppBundleURL(fromDaemonSource: sourceExecutableURL) {
            Self.setCoreGuardAppBundleImmutable(false, at: sourceAppBundleURL, using: fileFlags)
            if environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 {
                // Boot out the AX LaunchAgent before re-signing its on-disk bundle so ProcessEnforcer
                // never sees errSecCSStaticCodeChanged on the running CoreGuardApp --background-agent process.
                if appExecutableURL != nil, let consoleUser = ConsoleSessionInspector.activeConsoleUser() {
                    let guiDomain = "gui/\(consoleUser.uid)"
                    _ = try? runner.run(
                        executable: Self.launchctlExecutable,
                        arguments: ["bootout", "\(guiDomain)/\(environment.agentLabel)"]
                    )
                }
                _ = try? makeLocalMachineSigner().signAppBundleIfAdHoc(at: sourceAppBundleURL)
            }
        }

        let fm = FileManager.default
        try fm.createDirectory(at: environment.daemonBinaryURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.createDirectory(at: environment.launchDaemonPlistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.createDirectory(at: environment.stateDirectoryURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.createDirectory(at: environment.logsDirectoryURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])

        setRootOwnershipIfApplicable(at: environment.stateDirectoryURL)
        setRootOwnershipIfApplicable(at: environment.logsDirectoryURL)

        // Atomically install daemon binary
        let stagedBinary = environment.daemonBinaryURL
            .deletingLastPathComponent()
            .appendingPathComponent(".coreguardd.tmp.\(UUID().uuidString)")
        defer { try? fm.removeItem(at: stagedBinary) }
        try fm.copyItem(at: sourceExecutableURL, to: stagedBinary)
        _ = Darwin.chmod(stagedBinary.path, 0o755)
        setRootOwnershipIfApplicable(at: stagedBinary)
        _ = try fm.replaceItemAt(environment.daemonBinaryURL, withItemAt: stagedBinary)
        _ = Darwin.chmod(environment.daemonBinaryURL.path, 0o755)
        setRootOwnershipIfApplicable(at: environment.daemonBinaryURL)

        // Write LaunchDaemon plist (0o644 root:wheel required by launchd) only when changed
        if !launchDaemonPlistUnchanged {
            try plistData.write(to: environment.launchDaemonPlistURL, options: [.atomic])
            _ = Darwin.chmod(environment.launchDaemonPlistURL.path, 0o644)
            setRootOwnershipIfApplicable(at: environment.launchDaemonPlistURL)
        }

        // Write LaunchAgent plist + installed app path record only when changed
        if appExecutableURL != nil, let agentData, let recordData {
            if !launchAgentPlistUnchanged {
                try fm.createDirectory(at: environment.launchAgentPlistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                try agentData.write(to: environment.launchAgentPlistURL, options: [.atomic])
                _ = Darwin.chmod(environment.launchAgentPlistURL.path, 0o644)
                setRootOwnershipIfApplicable(at: environment.launchAgentPlistURL)
            }

            if !installedAppRecordUnchanged {
                try recordData.write(to: environment.installedAppRecordURL, options: [.atomic])
                _ = Darwin.chmod(environment.installedAppRecordURL.path, 0o600)
                setRootOwnershipIfApplicable(at: environment.installedAppRecordURL)
            }
        }

        // Install /etc/sudoers.d/coreguard validated with visudo -cf, preserving existing policy rules on upgrade.
        let hardening = SystemHardeningManager(runner: runner, fileFlags: fileFlags)
        let existingEngine: PolicyEngine? = {
            let decoder = CoreGuardCodec.makeDecoder()
            for candidate in [
                environment.stateDirectoryURL.appendingPathComponent("state.json", isDirectory: false),
                environment.stateDirectoryURL.appendingPathComponent("state.json.bak", isDirectory: false),
            ] {
                if let data = try? Data(contentsOf: candidate),
                   let decoded = try? decoder.decode(PolicyEngine.self, from: data)
                {
                    return decoded
                }
            }
            return nil
        }()
        if let existingEngine {
            try hardening.sync(
                enabled: existingEngine.configuration.shields.systemTimeAndAuthProtectionEnabled,
                protectedApps: existingEngine.configuration.resourceProtection.protectedApps,
                protectedFolders: existingEngine.configuration.resourceProtection.protectedFolders,
                cliProtectionLevel: existingEngine.configuration.shields.cliSelfProtectionLevel,
                in: environment.enforcementEnvironment
            )
        } else {
            try hardening.sync(enabled: true, in: environment.enforcementEnvironment)
        }
        setRootOwnershipIfApplicable(at: environment.enforcementEnvironment.sudoersDropInURL)

        // Apply system immutable flag (chflags schg)
        try fileFlags.setSystemImmutable(true, at: environment.daemonBinaryURL)
        if !launchDaemonPlistUnchanged || !fileFlags.isSystemImmutable(at: environment.launchDaemonPlistURL) {
            try fileFlags.setSystemImmutable(true, at: environment.launchDaemonPlistURL)
        }
        if appExecutableURL != nil {
            if !launchAgentPlistUnchanged || !fileFlags.isSystemImmutable(at: environment.launchAgentPlistURL) {
                try fileFlags.setSystemImmutable(true, at: environment.launchAgentPlistURL)
            }
            if !installedAppRecordUnchanged || !fileFlags.isSystemImmutable(at: environment.installedAppRecordURL) {
                try fileFlags.setSystemImmutable(true, at: environment.installedAppRecordURL)
            }
        }
        if FileManager.default.fileExists(atPath: environment.localSignerKeychainURL.path) {
            try? fileFlags.setSystemImmutable(true, at: environment.localSignerKeychainURL)
        }
        if FileManager.default.fileExists(atPath: environment.localSignerPasswordURL.path) {
            try? fileFlags.setSystemImmutable(true, at: environment.localSignerPasswordURL)
        }
        if environment.requiresRootForOwnershipAndFlags,
           Darwin.geteuid() == 0,
           let installedAppBundle = Self.resolveAppBundleURL(fromDaemonSource: sourceExecutableURL)
        {
            setRootOwnershipRecursivelyIfApplicable(at: installedAppBundle)
            Self.setCoreGuardAppBundleImmutable(true, at: installedAppBundle, using: fileFlags)
        }
        try fileFlags.setSystemImmutable(true, at: environment.enforcementEnvironment.sudoersDropInURL)

        // Replace any existing launchd registration using modern bootstrap/bootout (never launchctl load -w)
        if !skipSelfBootout {
            writeIntentionalRestartMarker()
            _ = try? runner.run(
                executable: Self.launchctlExecutable,
                arguments: ["bootout", "system/\(environment.daemonLabel)"]
            )

            try bootstrapLaunchdService(
                serviceTarget: "system/\(environment.daemonLabel)",
                domainTarget: "system",
                plistPath: environment.launchDaemonPlistURL.path,
                maxAttempts: 24,
                throwOnFailure: true
            )

            _ = try? runner.run(
                executable: Self.launchctlExecutable,
                arguments: ["kickstart", "-k", "system/\(environment.daemonLabel)"]
            )
        }

        if appExecutableURL != nil, let consoleUser = ConsoleSessionInspector.activeConsoleUser() {
            let guiDomain = "gui/\(consoleUser.uid)"
            _ = try? runner.run(
                executable: Self.launchctlExecutable,
                arguments: ["bootout", "\(guiDomain)/\(environment.agentLabel)"]
            )
            try? bootstrapLaunchdService(
                serviceTarget: "\(guiDomain)/\(environment.agentLabel)",
                domainTarget: guiDomain,
                plistPath: environment.launchAgentPlistURL.path,
                maxAttempts: 3,
                throwOnFailure: false
            )
        }

        // Terminate any stale/retired native-host helpers so browsers immediately respawn the active binary.
        if environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 {
            let retiredPrefix = environment.stateDirectoryURL.appendingPathComponent("retired-apps").path
            let expectedNativeHostPath = Self.resolveAppBundleURL(fromDaemonSource: sourceExecutableURL)?
                .appendingPathComponent("Contents/Helpers/coreguard-native-host", isDirectory: false).path ?? ""
            terminateRetiredNativeHostProcesses(
                expectedActiveHelperPath: expectedNativeHostPath,
                retiredDirectoryPrefix: retiredPrefix
            )
        }
    }

    /// Terminates running `coreguard-native-host` helper processes whose executable path points into
    /// `retired-apps/`, `.CoreGuardApp.app.previous.*`, or differs from the active installed helper path.
    @discardableResult
    public func terminateRetiredNativeHostProcesses(
        expectedActiveHelperPath: String,
        retiredDirectoryPrefix: String? = nil,
        gracePeriodMicroseconds: useconds_t = 200_000
    ) -> [pid_t] {
        let helperSuffix = "/Contents/Helpers/coreguard-native-host"
        let normalizedExpected = expectedActiveHelperPath.isEmpty
            ? ""
            : URL(fileURLWithPath: expectedActiveHelperPath).standardizedFileURL.path
        let normalizedRetiredPrefix = retiredDirectoryPrefix.map {
            URL(fileURLWithPath: $0).standardizedFileURL.path
        }

        func isRetiredOrStale(_ proc: RunningProcessInfo) -> Bool {
            let path = URL(fileURLWithPath: proc.executablePath).standardizedFileURL.path
            guard path.hasSuffix(helperSuffix) else { return false }
            if path.contains("/retired-apps/") || path.contains(".CoreGuardApp.app.previous.") {
                return true
            }
            if let normalizedRetiredPrefix, !normalizedRetiredPrefix.isEmpty,
               path.hasPrefix(normalizedRetiredPrefix + "/")
            {
                return true
            }
            if !normalizedExpected.isEmpty && path != normalizedExpected {
                return true
            }
            return false
        }

        let matched = processController.listRunningProcesses().filter(isRetiredOrStale)
        guard !matched.isEmpty else { return [] }

        var signalled: [RunningProcessInfo] = []
        for proc in matched {
            if processController.sendSignal(
                SIGTERM,
                to: proc.pid,
                expectedStartSec: proc.startSec,
                expectedStartUsec: proc.startUsec
            ) {
                signalled.append(proc)
            }
        }

        if !signalled.isEmpty && gracePeriodMicroseconds > 0 {
            Darwin.usleep(gracePeriodMicroseconds)
            let surviving = processController.listRunningProcesses()
            let survivingKeys = Set(surviving.map { "\($0.pid):\($0.startSec):\($0.startUsec)" })
            for proc in signalled where survivingKeys.contains("\(proc.pid):\(proc.startSec):\(proc.startUsec)") {
                _ = processController.sendSignal(
                    SIGKILL,
                    to: proc.pid,
                    expectedStartSec: proc.startSec,
                    expectedStartUsec: proc.startUsec
                )
            }
        }

        if !signalled.isEmpty {
            Self.logger.notice("Terminated \(signalled.count, privacy: .public) retired/stale coreguard-native-host helper(s).")
        }
        return signalled.map(\.pid)
    }

    private func bootstrapLaunchdService(
        serviceTarget: String,
        domainTarget: String,
        plistPath: String,
        maxAttempts: Int,
        throwOnFailure: Bool
    ) throws {
        // Clear any disabled override before bootstrapping after bootout.
        _ = try? runner.run(
            executable: Self.launchctlExecutable,
            arguments: ["enable", serviceTarget]
        )

        var lastResult: CommandResult?
        for attempt in 0..<maxAttempts {
            let result: CommandResult?
            if throwOnFailure {
                result = try runner.run(
                    executable: Self.launchctlExecutable,
                    arguments: ["bootstrap", domainTarget, plistPath]
                )
            } else {
                result = try? runner.run(
                    executable: Self.launchctlExecutable,
                    arguments: ["bootstrap", domainTarget, plistPath]
                )
            }

            if let result {
                let loweredStderr = result.stderr.lowercased()
                if result.exitCode == 0
                    || loweredStderr.contains("already loaded")
                    || loweredStderr.contains("already bootstrapped")
                {
                    return
                }
                lastResult = result
            }

            if attempt + 1 < maxAttempts, bootstrapRetryDelayMicroseconds > 0 {
                Darwin.usleep(bootstrapRetryDelayMicroseconds)
            }
        }

        if throwOnFailure, let lastResult {
            throw EnforcementError.commandFailed(
                executable: Self.launchctlExecutable,
                exitCode: lastResult.exitCode,
                stderr: lastResult.stderr
            )
        }
    }

    /// Clears `chflags schg`, unregisters companion LaunchAgent, and removes all CoreGuard files/binaries/plists.
    /// When `preserveProfileLockbox` is `true`, keeps `profile-lockbox.json` inside `stateDirectoryURL`
    /// so installed configuration profiles can never become permanently orphaned without their removal passwords.
    public func cleanupInstalledFilesAndState(preserveProfileLockbox: Bool = false) throws {
        let hardening = SystemHardeningManager(runner: runner, fileFlags: fileFlags)
        try? hardening.teardown(in: environment.enforcementEnvironment)

        let env = environment.enforcementEnvironment
        try? fileFlags.setSystemImmutable(false, at: env.pfAnchorURL)
        try? fileFlags.setSystemImmutable(false, at: env.pfConfURL)
        try? fileFlags.setSystemImmutable(false, at: env.hostsURL)
        try? fileFlags.setSystemImmutable(false, at: env.firefoxPoliciesURL)
        if let managedFiles = try? FileManager.default.contentsOfDirectory(
            at: env.managedPreferencesDirectory,
            includingPropertiesForKeys: nil
        ) {
            for plist in managedFiles where plist.pathExtension == "plist" {
                try? fileFlags.setSystemImmutable(false, at: plist)
            }
        }

        let fm = FileManager.default
        if let installedAppURL = Self.resolveInstalledAppBundleURL(fromRecordURL: environment.installedAppRecordURL) {
            Self.setCoreGuardAppBundleImmutable(false, at: installedAppURL, using: fileFlags)
        }
        try? fileFlags.setSystemImmutable(false, at: environment.launchAgentPlistURL)
        try? fileFlags.setSystemImmutable(false, at: environment.launchDaemonPlistURL)
        try? fileFlags.setSystemImmutable(false, at: environment.daemonBinaryURL)
        try? fileFlags.setSystemImmutable(false, at: env.sudoersDropInURL)
        try? fileFlags.setSystemImmutable(false, at: environment.installedAppRecordURL)
        makeLocalMachineSigner().removeAllLocalSignerArtifacts()
        try? fileFlags.setSystemImmutable(false, at: environment.stateDirectoryURL)
        try? fileFlags.setSystemImmutable(
            false,
            at: environment.stateDirectoryURL.appendingPathComponent("state.json", isDirectory: false)
        )
        try? fileFlags.setSystemImmutable(
            false,
            at: environment.stateDirectoryURL.appendingPathComponent("state.json.bak", isDirectory: false)
        )
        if let stateEntries = try? fm.contentsOfDirectory(
            at: environment.stateDirectoryURL,
            includingPropertiesForKeys: nil
        ) {
            for entry in stateEntries {
                try? fileFlags.setSystemImmutable(false, at: entry)
            }
        }

        if let consoleUser = ConsoleSessionInspector.activeConsoleUser(),
           fm.fileExists(atPath: environment.launchAgentPlistURL.path)
        {
            _ = try? runner.run(
                executable: Self.launchctlExecutable,
                arguments: ["bootout", "gui/\(consoleUser.uid)/\(environment.agentLabel)"]
            )
        }

        for target in [
            environment.enforcementEnvironment.sudoersDropInURL,
            environment.launchAgentPlistURL,
            environment.launchDaemonPlistURL,
            environment.daemonBinaryURL,
            environment.socketURL,
            environment.installedAppRecordURL,
            environment.logsDirectoryURL,
        ] {
            if fm.fileExists(atPath: target.path) {
                try fm.removeItem(at: target)
            }
        }

        if preserveProfileLockbox {
            if let stateEntries = try? fm.contentsOfDirectory(
                at: environment.stateDirectoryURL,
                includingPropertiesForKeys: nil
            ) {
                for entry in stateEntries where entry.lastPathComponent != "profile-lockbox.json" {
                    if fm.fileExists(atPath: entry.path) {
                        try fm.removeItem(at: entry)
                    }
                }
            }
        } else if fm.fileExists(atPath: environment.stateDirectoryURL.path) {
            try fm.removeItem(at: environment.stateDirectoryURL)
        }
    }

    /// Unregisters the LaunchDaemon from `launchd` (`launchctl bootout system/...`).
    /// Note: calling this while running inside the LaunchDaemon itself causes launchd to terminate the process.
    public func bootoutLaunchDaemon() throws {
        let result = try runner.run(
            executable: Self.launchctlExecutable,
            arguments: ["bootout", "system/\(environment.daemonLabel)"]
        )
        if result.exitCode != 0 {
            throw EnforcementError.commandFailed(
                executable: Self.launchctlExecutable,
                exitCode: result.exitCode,
                stderr: result.stderr
            )
        }
    }

    private func fileMatchesExpectedContentAndMetadata(
        at url: URL,
        expectedData: Data,
        expectedPermissions: mode_t
    ) -> Bool {
        var st = Darwin.stat()
        guard Darwin.lstat(url.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              (st.st_mode & 0o777) == expectedPermissions
        else {
            return false
        }
        if environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 {
            guard st.st_uid == 0 && st.st_gid == 0 else {
                return false
            }
        }
        guard let existing = try? Data(contentsOf: url) else {
            return false
        }
        return existing == expectedData
    }

    private func setRootOwnershipIfApplicable(at url: URL) {
        guard !environment.requiresRootForOwnershipAndFlags || Darwin.geteuid() == 0 else {
            return
        }
        if Darwin.geteuid() == 0 {
            _ = Darwin.chown(url.path, 0, 0)
        }
    }

    /// Recursively sets `root:wheel` ownership across an installed `.app` bundle (including
    /// `Contents/MacOS/CoreGuardApp`, `Contents/Helpers/coreguardd`, and `coreguard-native-host`).
    private func setRootOwnershipRecursivelyIfApplicable(at rootURL: URL) {
        guard environment.requiresRootForOwnershipAndFlags, Darwin.geteuid() == 0 else {
            return
        }
        _ = Darwin.chown(rootURL.path, 0, 0)
        let fm = FileManager.default
        if let enumerator = fm.enumerator(
            at: rootURL,
            includingPropertiesForKeys: [.isSymbolicLinkKey],
            options: [],
            errorHandler: nil
        ) {
            for case let itemURL as URL in enumerator {
                _ = Darwin.lchown(itemURL.path, 0, 0)
            }
        }
    }

    /// Verifies an offline Ed25519-signed release bundle (`stagedAppBundleURL` + `ReleaseSignature.json`),
    /// re-signs ad-hoc builds with the per-machine TCC signer, atomically swaps `targetAppBundleURL`,
    /// and updates the installed root LaunchDaemon/LaunchAgent even while shields are locked.
    @discardableResult
    public func upgradeFromVerifiedBundle(
        stagedAppBundleURL: URL,
        signatureFileURL: URL,
        targetAppBundleURL: URL = URL(fileURLWithPath: "/Applications/CoreGuardApp.app"),
        currentVersion: String = CoreGuardPaths.daemonVersion,
        publicKeyBase64: String = ReleaseSignatureVerifier.officialPublicKeyBase64,
        skipSelfBootout: Bool = false,
        abortIfTCCResetRequired: Bool = false
    ) throws -> ReleaseManifest {
        let fm = FileManager.default
        cleanupRetiredApps(olderThan: 60)
        try fm.createDirectory(
            at: environment.stateDirectoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        _ = Darwin.chmod(environment.stateDirectoryURL.path, 0o700)
        setRootOwnershipIfApplicable(at: environment.stateDirectoryURL)

        // Copy incoming bundle & signature into a root-owned 0o700 staging directory under stateDirectoryURL
        // BEFORE running Ed25519 + SHA-256 verification or local re-signing (eliminates /Applications & TOCTOU races).
        let privateStageRoot = environment.stateDirectoryURL
            .appendingPathComponent("update-staging-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: privateStageRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        _ = Darwin.chmod(privateStageRoot.path, 0o700)
        setRootOwnershipIfApplicable(at: privateStageRoot)
        defer { try? fm.removeItem(at: privateStageRoot) }

        let privateStagedApp = privateStageRoot.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
        let privateStagedSig = privateStageRoot.appendingPathComponent("ReleaseSignature.json", isDirectory: false)
        try fm.copyItem(at: stagedAppBundleURL, to: privateStagedApp)
        try fm.copyItem(at: signatureFileURL, to: privateStagedSig)

        try Self.validateBundleHasNoEscapingSymlinks(at: privateStagedApp)
        let manifest = try ReleaseSignatureVerifier.verifyBundle(
            at: privateStagedApp,
            signatureFileURL: privateStagedSig,
            minimumVersion: currentVersion,
            publicKeyBase64: publicKeyBase64
        )

        let hadExistingTarget = fm.fileExists(atPath: targetAppBundleURL.path)
        let previousAppSignature: AppBundleInspector.CodeSignatureDetails? = hadExistingTarget
            ? AppBundleInspector.inspectCodeSignatureDetails(at: targetAppBundleURL)
            : nil

        if environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 {
            // Sign inside private 0o700 root staging where non-root processes cannot race bundle contents.
            _ = try? makeLocalMachineSigner().signAppBundleIfAdHoc(at: privateStagedApp)
        }
        let newAppSignature = AppBundleInspector.inspectCodeSignatureDetails(at: privateStagedApp)
        let stagedDaemonURL = privateStagedApp.appendingPathComponent("Contents/Helpers/coreguardd", isDirectory: false)
        let postSignDaemonSHA256 = try ReleaseSignatureVerifier.sha256Hex(ofFileAt: stagedDaemonURL)

        if abortIfTCCResetRequired,
           let previousAppSignature,
           previousAppSignature.requiresTCCResetOnUpgrade(to: newAppSignature)
        {
            throw DaemonLifecycleError.tccResetRequiredForAutoUpdate
        }

        if !skipSelfBootout && environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 {
            // Stop the active LaunchDaemon before unprotecting files so FileTamperWatcher doesn't re-lock schg mid-swap.
            writeIntentionalRestartMarker()
            _ = try? runner.run(
                executable: Self.launchctlExecutable,
                arguments: ["bootout", "system/\(environment.daemonLabel)"]
            )
        }

        Self.setCoreGuardAppBundleImmutable(false, at: targetAppBundleURL, using: fileFlags)
        if let existingAppURL = Self.resolveInstalledAppBundleURL(fromRecordURL: environment.installedAppRecordURL),
           existingAppURL.standardizedFileURL != targetAppBundleURL.standardizedFileURL
        {
            Self.setCoreGuardAppBundleImmutable(false, at: existingAppURL, using: fileFlags)
        }
        try? fileFlags.setSystemImmutable(false, at: environment.daemonBinaryURL)
        try? fileFlags.setSystemImmutable(false, at: environment.localSignerKeychainURL)
        try? fileFlags.setSystemImmutable(false, at: environment.localSignerPasswordURL)

        let targetParent = targetAppBundleURL.deletingLastPathComponent()
        try fm.createDirectory(at: targetParent, withIntermediateDirectories: true)
        let previousURL = targetParent.appendingPathComponent(".\(targetAppBundleURL.lastPathComponent).previous.\(UUID().uuidString)", isDirectory: true)

        if hadExistingTarget {
            try fm.moveItem(at: targetAppBundleURL, to: previousURL)
        }
        do {
            try fm.moveItem(at: privateStagedApp, to: targetAppBundleURL)
            if hadExistingTarget, fm.fileExists(atPath: previousURL.path) {
                if environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 {
                    let retiredDir = environment.stateDirectoryURL.appendingPathComponent("retired-apps", isDirectory: true)
                    let retiredTarget = retiredDir.appendingPathComponent("\(UUID().uuidString)-CoreGuardApp.app", isDirectory: true)
                    do {
                        try fm.createDirectory(at: retiredDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                        _ = Darwin.chmod(retiredDir.path, 0o700)
                        setRootOwnershipIfApplicable(at: retiredDir)
                        try fm.moveItem(at: previousURL, to: retiredTarget)
                    } catch {
                        try? fm.removeItem(at: previousURL)
                    }
                } else {
                    try? fm.removeItem(at: previousURL)
                }
            }
        } catch {
            if hadExistingTarget, fm.fileExists(atPath: previousURL.path), !fm.fileExists(atPath: targetAppBundleURL.path) {
                try? fm.moveItem(at: previousURL, to: targetAppBundleURL)
            }
            throw error
        }

        // Immediately terminate any native-host helpers running out of the retired/previous bundle
        // so browsers disconnect cleanly and respawn the newly installed helper binary.
        if environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 {
            let activeHelperPath = targetAppBundleURL
                .appendingPathComponent("Contents/Helpers/coreguard-native-host", isDirectory: false)
                .path
            let retiredDirPath = environment.stateDirectoryURL.appendingPathComponent("retired-apps", isDirectory: true).path
            terminateRetiredNativeHostProcesses(
                expectedActiveHelperPath: activeHelperPath,
                retiredDirectoryPrefix: retiredDirPath
            )
        }

        if environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 {
            setRootOwnershipRecursivelyIfApplicable(at: targetAppBundleURL)
            if let previousAppSignature, previousAppSignature.requiresTCCResetOnUpgrade(to: newAppSignature) {
                _ = try? runner.run(
                    executable: Self.tccutilExecutable,
                    arguments: ["reset", "Accessibility", "com.blockerlab.coreguard.app"]
                )
                Self.logger.notice("Reset stale Accessibility TCC entry because CoreGuard signing identity changed during upgrade.")
            }
        }

        let updatedDaemonURL = targetAppBundleURL.appendingPathComponent("Contents/Helpers/coreguardd", isDirectory: false)
        try install(
            from: updatedDaemonURL,
            verifiedReleaseManifest: manifest,
            expectedDaemonBinarySHA256: postSignDaemonSHA256,
            skipSelfBootout: skipSelfBootout
        )
        return manifest
    }

    public static let intentionalRestartMarkerFilename = "intentional-restart.marker"

    public static func writeIntentionalRestartMarker(in stateDirectoryURL: URL, at now: Date = Date()) {
        let fm = FileManager.default
        let markerURL = stateDirectoryURL.appendingPathComponent(intentionalRestartMarkerFilename, isDirectory: false)
        try? fm.createDirectory(at: stateDirectoryURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let payload = "\(now.timeIntervalSince1970)\n"
        guard let data = payload.data(using: .utf8) else { return }
        try? data.write(to: markerURL, options: [.atomic])
        _ = Darwin.chmod(markerURL.path, 0o600)
        if Darwin.geteuid() == 0 {
            _ = Darwin.chown(markerURL.path, 0, 0)
        }
    }

    private func writeIntentionalRestartMarker(at now: Date = Date()) {
        guard environment.requiresRootForOwnershipAndFlags && Darwin.geteuid() == 0 else { return }
        Self.writeIntentionalRestartMarker(in: environment.stateDirectoryURL, at: now)
    }

    private func cleanupRetiredApps(olderThan maxAgeSeconds: TimeInterval = 60) {
        let fm = FileManager.default
        let retiredDir = environment.stateDirectoryURL.appendingPathComponent("retired-apps", isDirectory: true)
        guard let entries = try? fm.contentsOfDirectory(
            at: retiredDir,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: []
        ) else {
            return
        }
        let cutoff = Date().addingTimeInterval(-maxAgeSeconds)
        for entry in entries {
            let modified = (try? entry.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            if modified < cutoff {
                try? fm.removeItem(at: entry)
            }
        }
    }

    private static func validateBundleHasNoEscapingSymlinks(at bundleRoot: URL) throws {
        let resolvedRoot = bundleRoot.resolvingSymlinksInPath().path
        let fm = FileManager.default
        guard let enumerator = fm.enumerator(
            at: bundleRoot,
            includingPropertiesForKeys: [.isSymbolicLinkKey],
            options: []
        ) else {
            return
        }
        for case let itemURL as URL in enumerator {
            let values = try? itemURL.resourceValues(forKeys: [.isSymbolicLinkKey])
            if values?.isSymbolicLink == true {
                let targetPath = itemURL.resolvingSymlinksInPath().path
                if targetPath != resolvedRoot && !targetPath.hasPrefix(resolvedRoot + "/") {
                    throw EnforcementError.validationFailed("Refused update bundle with escaping symlink at \(itemURL.path)")
                }
            }
        }
    }

    /// Blocks overwriting an actively locked `coreguardd` installation with an unsigned, ad-hoc-modified,
    /// or differently-signed fork binary unless Uninstall has been authorized via Cooldown/Passcode
    /// or the incoming bundle carries a valid monotonic Ed25519 official release signature.
    private func verifyUpgradeAllowedIfLocked(
        sourceExecutableURL: URL,
        verifiedReleaseManifest: ReleaseManifest? = nil,
        expectedDaemonBinarySHA256: String? = nil
    ) throws {
        if let manifest = verifiedReleaseManifest {
            let expectedHex = (expectedDaemonBinarySHA256 ?? manifest.daemonBinarySHA256).lowercased()
            let actualHex = try ReleaseSignatureVerifier.sha256Hex(ofFileAt: sourceExecutableURL).lowercased()
            guard actualHex == expectedHex else {
                throw EnforcementError.validationFailed(
                    "Refused verified upgrade: installed daemon binary digest mismatch."
                )
            }
            return
        }
        let fm = FileManager.default
        guard fm.fileExists(atPath: environment.daemonBinaryURL.path) else {
            return
        }
        let stateFileURL = environment.stateDirectoryURL.appendingPathComponent("state.json", isDirectory: false)
        guard fm.fileExists(atPath: stateFileURL.path) else {
            return
        }
        let stateData: Data
        let engine: PolicyEngine
        do {
            stateData = try Data(contentsOf: stateFileURL)
            engine = try CoreGuardCodec.makeDecoder().decode(PolicyEngine.self, from: stateData)
        } catch {
            // Fail closed when state.json exists but cannot be read/decoded.
            throw EnforcementError.validationFailed(
                "Refused daemon overwrite: existing CoreVeto state.json could not be verified (\(error.localizedDescription))."
            )
        }
        guard engine.configuration.shields.daemonProtectionEnabled,
              engine.configuration.hasActiveRestrictions,
              !engine.isUninstallAuthorized
        else {
            return
        }

        let installedSig = AppBundleInspector.inspectCodeSignatureDetails(at: environment.daemonBinaryURL)
        guard installedSig.isCryptographicallyIntact else {
            throw EnforcementError.validationFailed(
                "Refused daemon overwrite while CoreVeto shields are locked: active daemon signature could not be verified."
            )
        }

        let incomingSig = AppBundleInspector.inspectCodeSignatureDetails(at: sourceExecutableURL)
        guard incomingSig.isCryptographicallyIntact else {
            throw EnforcementError.validationFailed(
                "Refused daemon overwrite while CoreVeto shields are locked: incoming binary lacks a valid code signature."
            )
        }
        if let expectedID = installedSig.signingIdentifier, incomingSig.signingIdentifier != expectedID {
            throw EnforcementError.validationFailed(
                "Refused daemon overwrite while CoreVeto shields are locked: signing identifier mismatch."
            )
        }
        if let expectedTeam = installedSig.teamIdentifier, incomingSig.teamIdentifier != expectedTeam {
            throw EnforcementError.validationFailed(
                "Refused daemon overwrite while CoreVeto shields are locked: Apple Team ID mismatch."
            )
        }
        if let expectedLeaf = installedSig.leafCertificateSHA256Hex {
            guard incomingSig.leafCertificateSHA256Hex == expectedLeaf else {
                throw EnforcementError.validationFailed(
                    "Refused daemon overwrite while CoreVeto shields are locked: incoming binary is signed by a different certificate than the active installation. Unlock Uninstall via Cooldown first."
                )
            }
        } else {
            guard incomingSig.cdHashHex != nil, incomingSig.cdHashHex == installedSig.cdHashHex else {
                throw EnforcementError.validationFailed(
                    "Refused daemon overwrite while CoreVeto shields are locked: ad-hoc installation cannot be replaced by a modified binary until unlocked via Cooldown."
                )
            }
        }
    }
}

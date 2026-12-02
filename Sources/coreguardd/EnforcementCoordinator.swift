import CorePolicy
import Darwin
import Foundation
import OSLog

/// Summary of the most recent OS-level reconciliation pass.
public struct EnforcementReport: Equatable, Sendable {
    public let mobileConfigPath: URL?
    public let captivePortalStatus: CaptivePortalStatus
    public let inCaptiveGrace: Bool
    public let captiveGraceRemainingSeconds: TimeInterval?
    public let pfLockActive: Bool
    public let pfDriftSelfHealed: Bool
    public let dnsManagedActive: Bool
    public let browserPoliciesWritten: Bool
    public let hostsProtectionActive: Bool
    public let sudoersHardeningActive: Bool
    public let adminPrivilegeSync: AdminPrivilegeSyncResult
    public let resourceProtectorSync: ResourceProtectorSyncResult
    public let nativeSystemSettingsStatus: [String: NativeSystemSettingStatus]
    public let processOutcome: ProcessEnforcementOutcome
    public let skippedPrivilegedEnforcement: Bool

    public init(
        mobileConfigPath: URL?,
        captivePortalStatus: CaptivePortalStatus,
        inCaptiveGrace: Bool,
        captiveGraceRemainingSeconds: TimeInterval? = nil,
        pfLockActive: Bool,
        pfDriftSelfHealed: Bool = false,
        dnsManagedActive: Bool,
        browserPoliciesWritten: Bool,
        hostsProtectionActive: Bool,
        sudoersHardeningActive: Bool,
        adminPrivilegeSync: AdminPrivilegeSyncResult = .empty,
        resourceProtectorSync: ResourceProtectorSyncResult = .empty,
        nativeSystemSettingsStatus: [String: NativeSystemSettingStatus] = [:],
        processOutcome: ProcessEnforcementOutcome,
        skippedPrivilegedEnforcement: Bool
    ) {
        self.mobileConfigPath = mobileConfigPath
        self.captivePortalStatus = captivePortalStatus
        self.inCaptiveGrace = inCaptiveGrace
        self.captiveGraceRemainingSeconds = captiveGraceRemainingSeconds
        self.pfLockActive = pfLockActive
        self.pfDriftSelfHealed = pfDriftSelfHealed
        self.dnsManagedActive = dnsManagedActive
        self.browserPoliciesWritten = browserPoliciesWritten
        self.hostsProtectionActive = hostsProtectionActive
        self.sudoersHardeningActive = sudoersHardeningActive
        self.adminPrivilegeSync = adminPrivilegeSync
        self.resourceProtectorSync = resourceProtectorSync
        self.nativeSystemSettingsStatus = nativeSystemSettingsStatus
        self.processOutcome = processOutcome
        self.skippedPrivilegedEnforcement = skippedPrivilegedEnforcement
    }
}

/// Coordinates host-level macOS enforcement subsystems driven by `PolicyConfiguration`.
public actor EnforcementCoordinator {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "enforcement")

    private let environment: EnforcementEnvironment
    private let mobileConfig: MobileConfigGenerator
    private let pfAnchor: PFAnchorManager
    private let networkSetup: NetworkSetupManager
    private let browserWriter: BrowserPolicyWriter
    private let hostsManager: HostsFileManager
    private let systemHardening: SystemHardeningManager
    private let systemSettingsEnforcer: SystemSettingsEnforcer
    private let adminPrivilegeManager: AdminPrivilegeManager
    private let resourceProtector: ResourceProtectorManager
    private let fileFlags: any FileFlagControlling
    private let captivePortalChecker: any CaptivePortalChecking
    private let profileInspector: any InstalledProfileChecking
    private let processEnforcer: ProcessEnforcer
    private let commandRunner: any CommandExecuting
    private let writeFirefoxIfMissingBundle: Bool
    private let effectiveUIDProvider: @Sendable () -> uid_t
    private let consoleUserProvider: @Sendable () -> ConsoleUserSession?

    private var dnsPreviouslyManaged = false
    private var loggedNonRootNotice = false
    private var lastScreenLockAttemptAt: Date?
    private var captiveGraceTracker = CaptivePortalGraceTracker()
    private var cachedNativeSettingsStatus: [String: NativeSystemSettingStatus] = [:]
    private var lastNativeSettingsSyncKey: String?
    private var lastNativeSettingsSyncAt: Date?

    public init(
        environment: EnforcementEnvironment,
        runner: any CommandExecuting = ProcessCommandRunner(),
        captivePortalChecker: any CaptivePortalChecking = CaptivePortalDetector(),
        profileInspector: (any InstalledProfileChecking)? = nil,
        processController: any ProcessControlling = DarwinProcessController(),
        fileFlags: (any FileFlagControlling)? = nil,
        ownershipController: (any POSIXOwnershipControlling)? = nil,
        signatureInspector: (any AppBundleSignatureInspecting)? = nil,
        selfPID: pid_t = getpid(),
        processGracePeriod: TimeInterval = 2.0,
        writeFirefoxIfMissingBundle: Bool = false,
        effectiveUIDProvider: @escaping @Sendable () -> uid_t = { Darwin.geteuid() },
        consoleUserProvider: @escaping @Sendable () -> ConsoleUserSession? = { ConsoleSessionInspector.activeConsoleUser() }
    ) {
        self.environment = environment
        self.commandRunner = runner
        self.mobileConfig = MobileConfigGenerator()
        let flags = fileFlags ?? DarwinFileFlagController(requiresRoot: environment.requiresRootForSystemPaths)
        self.fileFlags = flags
        let ownership = ownershipController ?? DarwinPOSIXOwnershipController(requiresRoot: environment.requiresRootForSystemPaths)
        self.pfAnchor = PFAnchorManager(runner: runner, fileFlags: flags)
        self.networkSetup = NetworkSetupManager(runner: runner)
        self.browserWriter = BrowserPolicyWriter(runner: runner, fileFlags: flags)
        self.hostsManager = HostsFileManager(runner: runner, fileFlags: flags)
        self.systemHardening = SystemHardeningManager(runner: runner, fileFlags: flags)
        self.systemSettingsEnforcer = SystemSettingsEnforcer(runner: runner)
        self.adminPrivilegeManager = AdminPrivilegeManager(runner: runner)
        self.resourceProtector = ResourceProtectorManager(
            runner: runner,
            fileFlags: flags,
            ownership: ownership,
            signatureInspector: signatureInspector ?? SystemAppBundleSignatureInspector()
        )
        self.captivePortalChecker = captivePortalChecker
        self.profileInspector = profileInspector ?? SystemProfileInspector(runner: runner)
        self.processEnforcer = ProcessEnforcer(
            controller: processController,
            selfPID: selfPID,
            gracePeriod: processGracePeriod
        )
        self.writeFirefoxIfMissingBundle = writeFirefoxIfMissingBundle
        self.effectiveUIDProvider = effectiveUIDProvider
        self.consoleUserProvider = consoleUserProvider
    }

    @discardableResult
    public func reconcile(
        with config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        dynamicDoHBypassIPs: [String] = [],
        uninstallAuthorized: Bool,
        dnsRemovalPasscode: String? = nil,
        browserRemovalPasscode: String? = nil,
        trackedDemotedUsers: Set<String> = [],
        trackedResourceOwnerships: [String: ProtectedResourceOwnership] = [:],
        settingsGuardContext: SettingsExtensionGuardContext = SettingsExtensionGuardContext(),
        forceProtectorReapply: Bool = false,
        at now: Date = Date()
    ) async -> EnforcementReport {
        let hasPrivileges = !environment.requiresRootForSystemPaths || effectiveUIDProvider() == 0

        if uninstallAuthorized {
            return await performTeardown(
                hasPrivileges: hasPrivileges,
                trackedDemotedUsers: trackedDemotedUsers,
                trackedResourceOwnerships: trackedResourceOwnerships
            )
        }

        // Keep root-owned UUIDv4 .mobileconfig artifacts synchronized inside stateDirectory/profiles.
        let profileURL: URL?
        do {
            profileURL = try mobileConfig.syncProfile(
                enabled: config.dns.enforcementEnabled,
                provider: config.dns.provider,
                removalPasscode: dnsRemovalPasscode,
                in: environment.mobileConfigDirectory
            )
        } catch {
            Self.logger.error("Failed syncing .mobileconfig DoH profile: \(error.localizedDescription, privacy: .public)")
            profileURL = nil
        }

        do {
            _ = try mobileConfig.syncBrowserProfile(
                enabled: config.browserHardening.managedBrowsersEnabled,
                config: config,
                remoteBundle: remoteBundle,
                removalPasscode: browserRemovalPasscode,
                in: environment.mobileConfigDirectory
            )
        } catch {
            Self.logger.error("Failed syncing .mobileconfig browser policy profile: \(error.localizedDescription, privacy: .public)")
        }

        guard hasPrivileges else {
            if !loggedNonRootNotice {
                loggedNonRootNotice = true
                Self.logger.notice("Running without root privileges; skipping /etc, pfctl, networksetup, and cross-user process enforcement.")
            }
            return EnforcementReport(
                mobileConfigPath: profileURL,
                captivePortalStatus: .clear,
                inCaptiveGrace: false,
                pfLockActive: false,
                dnsManagedActive: false,
                browserPoliciesWritten: false,
                hostsProtectionActive: false,
                sudoersHardeningActive: false,
                processOutcome: ProcessEnforcementOutcome(sentSIGTERM: [], sentSIGKILL: []),
                skippedPrivilegedEnforcement: true
            )
        }

        let portalCheckEnabled = config.dns.captivePortalBypassAllowed
            && (config.dns.enforcementEnabled || config.dns.pfPortBlockEnabled)
        var portalStatus: CaptivePortalStatus = .clear
        if portalCheckEnabled {
            portalStatus = await captivePortalChecker.checkStatus()
        }
        let (inCaptiveGrace, captiveGraceRemaining) = captiveGraceTracker.evaluate(
            bypassAllowed: portalCheckEnabled,
            portalStatus: portalStatus,
            at: now
        )

        let lockImmutableFiles = config.shields.lockEnforcementFilesImmutable && config.hasActiveRestrictions
        let scheduleBlackout = config.appBlocker.dailySchedule.isActive(at: now)
            && config.appBlocker.dailySchedule.enforcesInternetBlackout
        let pfShouldEnforce = (config.dns.pfPortBlockEnabled || config.dns.firewallMode != .standard || scheduleBlackout)
            && !inCaptiveGrace
        var pfDriftSelfHealed = false
        do {
            pfDriftSelfHealed = try pfAnchor.sync(
                active: pfShouldEnforce,
                dnsPolicy: config.dns,
                scheduleActiveBlackout: scheduleBlackout,
                dynamicDoHBypassIPs: dynamicDoHBypassIPs,
                lockImmutable: lockImmutableFiles,
                scopeActiveDoHToSystemResolver: config.dns.enforcementEnabled && !config.browserHardening.forceBrowserDoH,
                in: environment
            )
        } catch {
            Self.logger.error("PF anchor enforcement failed: \(error.localizedDescription, privacy: .public)")
        }

        let dnsActive = config.dns.enforcementEnabled && !inCaptiveGrace
        do {
            dnsPreviouslyManaged = try networkSetup.sync(
                enforcing: dnsActive,
                provider: config.dns.provider,
                previouslyManaged: dnsPreviouslyManaged
            )
        } catch {
            Self.logger.error("networksetup DNS sync failed: \(error.localizedDescription, privacy: .public)")
        }

        let installedProfiles = profileInspector.installedProfileIdentifiers()
        let browserMCXInstalled = installedProfiles.contains(MobileConfigProfileKind.browsers.profileIdentifier)
        let chromiumScope: BrowserPolicyWriter.ChromiumPolicyScope = browserMCXInstalled ? .dynamicLiveRules : .all

        do {
            try browserWriter.sync(
                config: config,
                in: environment,
                remoteBundle: remoteBundle,
                writeFirefoxIfMissingBundle: writeFirefoxIfMissingBundle,
                chromiumScope: chromiumScope,
                lockImmutable: lockImmutableFiles
            )
        } catch {
            Self.logger.error("Browser policy write failed: \(error.localizedDescription, privacy: .public)")
        }

        let exceptionHosts = Set(config.webFilter.allowedWebPatterns.compactMap { WebFilterPolicy.extractHost(from: $0) })
        var effectiveDomains = config.webFilter.hostsProtectionEnabled ? config.webFilter.effectiveHostBlockedDomains : []
        if config.webFilter.hostsProtectionEnabled && !remoteBundle.domains.isEmpty {
            for rawHost in remoteBundle.domains {
                if !exceptionHosts.contains(rawHost),
                   !exceptionHosts.contains(where: { $0.hasSuffix(".\(rawHost)") || rawHost.hasSuffix(".\($0)") })
                {
                    effectiveDomains.insert(rawHost)
                }
            }
        }
        let blockPrivateRelayCanaries = config.browserHardening.allowSafari
            && config.browserHardening.blockICloudPrivateRelay
            && config.hasActiveRestrictions
        if blockPrivateRelayCanaries {
            effectiveDomains.formUnion(SearchEngineCatalog.iCloudPrivateRelayCanaryDomains)
        }
        // Web-scope Telegram/Reddit/Discord/etc. switches always reach /etc/hosts, even when the
        // general "system-wide domain blocking" shield is off.
        let mixedServiceHosts = config.webFilter.mixedServiceHostDomains
        effectiveDomains.formUnion(mixedServiceHosts)
        let hostsSyncEnabled = (config.webFilter.hostsProtectionEnabled || blockPrivateRelayCanaries || !mixedServiceHosts.isEmpty)
            && !effectiveDomains.isEmpty
        do {
            try hostsManager.sync(
                enabled: hostsSyncEnabled,
                blockedDomains: effectiveDomains,
                lockImmutable: lockImmutableFiles,
                in: environment
            )
        } catch {
            Self.logger.error("Hosts file sync failed: \(error.localizedDescription, privacy: .public)")
        }

        do {
            try systemHardening.sync(
                enabled: config.shields.systemTimeAndAuthProtectionEnabled,
                protectedApps: config.resourceProtection.protectedApps,
                protectedFolders: config.resourceProtection.protectedFolders,
                cliProtectionLevel: config.shields.cliSelfProtectionLevel,
                in: environment
            )
            if config.shields.systemTimeAndAuthProtectionEnabled {
                try? fileFlags.setSystemImmutable(true, at: environment.sudoersDropInURL)
            }
        } catch {
            Self.logger.error("Sudoers drop-in sync failed: \(error.localizedDescription, privacy: .public)")
        }

        let nativeSettingsKey = "\(config.shields.protectSensitiveSettingsPanesWhenLocked)|"
            + config.shields.parsedSettingsRules
                .filter { ShieldProtectionPolicy.daemonEnforcedSwitchTargets.contains($0.target) }
                .map(\.rawEntry)
                .sorted()
                .joined(separator: ",")
        let nativeSettingsDue = (nativeSettingsKey != lastNativeSettingsSyncKey)
            || lastNativeSettingsSyncAt.map { now.timeIntervalSince($0) >= 30 } ?? true
        if nativeSettingsDue {
            cachedNativeSettingsStatus = systemSettingsEnforcer.sync(config: config)
            lastNativeSettingsSyncKey = nativeSettingsKey
            lastNativeSettingsSyncAt = now
        }

        let consoleSession = consoleUserProvider()
        let consoleHomeURL = environment.requiresRootForSystemPaths
            ? consoleSession.map { URL(fileURLWithPath: "/Users/\($0.username)", isDirectory: true) }
            : nil
        let resourceProtectorSync = await resourceProtector.sync(
            config: config,
            uninstallAuthorized: false,
            trackedOwnerships: trackedResourceOwnerships,
            forceReapply: forceProtectorReapply,
            consoleHomeURL: consoleHomeURL,
            now: now
        )

        if environment.requiresRootForSystemPaths {
            let appRecordURL = URL(fileURLWithPath: CoreGuardPaths.installedAppExecutableRecordPath)
            let signerKeychainURL = URL(fileURLWithPath: CoreGuardPaths.localSignerKeychainPath)
            let signerPasswordURL = URL(fileURLWithPath: CoreGuardPaths.localSignerPasswordPath)
            let installedAppURL = DaemonLifecycleManager.resolveInstalledAppBundleURL(fromRecordURL: appRecordURL)
            if config.shields.daemonProtectionEnabled {
                try? fileFlags.setSystemImmutable(true, at: URL(fileURLWithPath: CoreGuardPaths.daemonBinaryPath))
                try? fileFlags.setSystemImmutable(true, at: URL(fileURLWithPath: CoreGuardPaths.launchDaemonPlistPath))
                try? fileFlags.setSystemImmutable(true, at: URL(fileURLWithPath: CoreGuardPaths.launchAgentPlistPath))
                try? fileFlags.setSystemImmutable(true, at: appRecordURL)
                if FileManager.default.fileExists(atPath: signerKeychainURL.path) {
                    try? fileFlags.setSystemImmutable(true, at: signerKeychainURL)
                }
                if FileManager.default.fileExists(atPath: signerPasswordURL.path) {
                    try? fileFlags.setSystemImmutable(true, at: signerPasswordURL)
                }
                if let installedAppURL, FileManager.default.fileExists(atPath: installedAppURL.path) {
                    DaemonLifecycleManager.setCoreGuardAppBundleImmutable(
                        config.hasActiveRestrictions,
                        at: installedAppURL,
                        using: fileFlags
                    )
                }
            } else {
                try? fileFlags.setSystemImmutable(false, at: signerKeychainURL)
                try? fileFlags.setSystemImmutable(false, at: signerPasswordURL)
                if let installedAppURL {
                    DaemonLifecycleManager.setCoreGuardAppBundleImmutable(false, at: installedAppURL, using: fileFlags)
                }
            }
        }

        if config.appBlocker.dailySchedule.isActive(at: now) && config.appBlocker.dailySchedule.enforcesScreenLock {
            let canSleep = lastScreenLockAttemptAt.map { now.timeIntervalSince($0) >= 20 } ?? true
            if canSleep {
                lastScreenLockAttemptAt = now
                _ = try? commandRunner.run(executable: "/usr/bin/pmset", arguments: ["displaysleepnow"])
            }
        }

        let shouldDemoteConsoleUser = config.shields.effectiveDemoteAdmin(at: now) && config.hasActiveRestrictions
        let adminPrivilegeSync = adminPrivilegeManager.sync(
            demoteActiveConsoleUser: shouldDemoteConsoleUser,
            consoleUser: consoleUserProvider(),
            trackedDemotedUsers: trackedDemotedUsers
        )

        let processOutcome = processEnforcer.enforce(
            with: config,
            remoteBundle: remoteBundle,
            settingsGuardContext: settingsGuardContext,
            at: now
        )

        return EnforcementReport(
            mobileConfigPath: profileURL,
            captivePortalStatus: portalStatus,
            inCaptiveGrace: inCaptiveGrace,
            captiveGraceRemainingSeconds: captiveGraceRemaining,
            pfLockActive: pfShouldEnforce,
            pfDriftSelfHealed: pfDriftSelfHealed,
            dnsManagedActive: dnsActive,
            browserPoliciesWritten: config.browserHardening.managedBrowsersEnabled,
            hostsProtectionActive: hostsSyncEnabled,
            sudoersHardeningActive: config.shields.systemTimeAndAuthProtectionEnabled,
            adminPrivilegeSync: adminPrivilegeSync,
            resourceProtectorSync: resourceProtectorSync,
            nativeSystemSettingsStatus: cachedNativeSettingsStatus,
            processOutcome: processOutcome,
            skippedPrivilegedEnforcement: false
        )
    }

    public func watchedSystemFileURLs(for config: PolicyConfiguration, at now: Date = Date()) -> [URL] {
        var urls: [URL] = []
        if config.dns.pfPortBlockEnabled || config.dns.firewallMode != .standard || config.appBlocker.dailySchedule.enforcesInternetBlackout {
            urls.append(environment.pfAnchorURL)
            urls.append(environment.pfConfURL)
            if FileManager.default.fileExists(atPath: environment.dohBypassTableFileURL.path) {
                urls.append(environment.dohBypassTableFileURL)
            }
        }
        if config.webFilter.hostsProtectionEnabled
            || !config.webFilter.mixedServiceHostDomains.isEmpty
            || (config.browserHardening.allowSafari && config.browserHardening.blockICloudPrivateRelay && config.hasActiveRestrictions)
        {
            urls.append(environment.hostsURL)
        }
        if config.shields.systemTimeAndAuthProtectionEnabled {
            urls.append(environment.sudoersDropInURL)
        }
        if config.shields.daemonProtectionEnabled && environment.requiresRootForSystemPaths {
            urls.append(URL(fileURLWithPath: CoreGuardPaths.daemonBinaryPath))
            urls.append(URL(fileURLWithPath: CoreGuardPaths.launchDaemonPlistPath))
            urls.append(URL(fileURLWithPath: CoreGuardPaths.launchAgentPlistPath))
            let appRecordURL = URL(fileURLWithPath: CoreGuardPaths.installedAppExecutableRecordPath)
            if FileManager.default.fileExists(atPath: appRecordURL.path) {
                urls.append(appRecordURL)
            }
            if let installedAppURL = DaemonLifecycleManager.resolveInstalledAppBundleURL(fromRecordURL: appRecordURL),
               FileManager.default.fileExists(atPath: installedAppURL.path)
            {
                urls.append(installedAppURL)
                for sub in ["Contents", "Contents/Info.plist", "Contents/MacOS"] {
                    let subURL = installedAppURL.appendingPathComponent(sub)
                    if FileManager.default.fileExists(atPath: subURL.path) {
                        urls.append(subURL)
                    }
                }
            }
        }
        for app in config.resourceProtection.protectedApps where app.protectBundleImmutable && !app.isUpdateWindowActive(at: now) {
            let appURL = URL(fileURLWithPath: app.bundlePath, isDirectory: true)
            if FileManager.default.fileExists(atPath: appURL.path) {
                urls.append(appURL)
                for sub in ["Contents", "Contents/Info.plist", "Contents/MacOS", "Contents/Resources", "Contents/Frameworks"] {
                    let subURL = appURL.appendingPathComponent(sub)
                    if FileManager.default.fileExists(atPath: subURL.path) {
                        urls.append(subURL)
                    }
                }
            }
        }
        for folder in config.resourceProtection.protectedFolders where ProtectedFolderEntry.isSafeProtectableFolderPath(folder.path) {
            if FileManager.default.fileExists(atPath: folder.path) {
                urls.append(URL(fileURLWithPath: folder.path, isDirectory: true))
            }
        }
        return urls
    }

    @discardableResult
    public func syncResourceProtectionNow(
        with config: PolicyConfiguration,
        uninstallAuthorized: Bool,
        trackedResourceOwnerships: [String: ProtectedResourceOwnership] = [:],
        forceReapply: Bool = false,
        at now: Date = Date()
    ) async -> ResourceProtectorSyncResult {
        let hasPrivileges = !environment.requiresRootForSystemPaths || effectiveUIDProvider() == 0
        guard hasPrivileges else {
            return .empty
        }
        let consoleHomeURL = environment.requiresRootForSystemPaths
            ? consoleUserProvider().map { URL(fileURLWithPath: "/Users/\($0.username)", isDirectory: true) }
            : nil
        return await resourceProtector.sync(
            config: config,
            uninstallAuthorized: uninstallAuthorized,
            trackedOwnerships: trackedResourceOwnerships,
            forceReapply: forceReapply,
            consoleHomeURL: consoleHomeURL,
            now: now
        )
    }

    @discardableResult
    public func enforceProcesses(
        with config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        uninstallAuthorized: Bool,
        settingsGuardContext: SettingsExtensionGuardContext = SettingsExtensionGuardContext(),
        at now: Date = Date()
    ) -> ProcessEnforcementOutcome {
        guard !uninstallAuthorized else {
            return ProcessEnforcementOutcome(sentSIGTERM: [], sentSIGKILL: [])
        }
        let hasPrivileges = !environment.requiresRootForSystemPaths || effectiveUIDProvider() == 0
        guard hasPrivileges else {
            return ProcessEnforcementOutcome(sentSIGTERM: [], sentSIGKILL: [])
        }
        return processEnforcer.enforce(
            with: config,
            remoteBundle: remoteBundle,
            settingsGuardContext: settingsGuardContext,
            at: now
        )
    }

    private func performTeardown(
        hasPrivileges: Bool,
        trackedDemotedUsers: Set<String>,
        trackedResourceOwnerships: [String: ProtectedResourceOwnership]
    ) async -> EnforcementReport {
        _ = try? mobileConfig.syncProfile(
            enabled: false,
            provider: .cleanBrowsingFamily,
            in: environment.mobileConfigDirectory
        )
        _ = try? mobileConfig.syncBrowserProfile(
            enabled: false,
            config: .default,
            in: environment.mobileConfigDirectory
        )

        var adminPrivilegeSync = AdminPrivilegeSyncResult.empty
        var resourceProtectorSync = ResourceProtectorSyncResult.empty
        if hasPrivileges {
            adminPrivilegeSync = adminPrivilegeManager.restoreUsers(trackedDemotedUsers)
            let restored = await resourceProtector.teardownAll(trackedOwnerships: trackedResourceOwnerships)
            resourceProtectorSync = ResourceProtectorSyncResult(restoredPaths: restored)
            try? pfAnchor.teardown(in: environment)
            dnsPreviouslyManaged = (try? networkSetup.sync(
                enforcing: false,
                provider: .cleanBrowsingFamily,
                previouslyManaged: dnsPreviouslyManaged
            )) ?? false
            try? browserWriter.teardown(in: environment)
            try? hostsManager.teardown(in: environment)
            try? systemHardening.teardown(in: environment)
            if environment.requiresRootForSystemPaths {
                let appRecordURL = URL(fileURLWithPath: CoreGuardPaths.installedAppExecutableRecordPath)
                if let installedAppURL = DaemonLifecycleManager.resolveInstalledAppBundleURL(fromRecordURL: appRecordURL) {
                    DaemonLifecycleManager.setCoreGuardAppBundleImmutable(false, at: installedAppURL, using: fileFlags)
                }
                try? fileFlags.setSystemImmutable(false, at: URL(fileURLWithPath: CoreGuardPaths.daemonBinaryPath))
                try? fileFlags.setSystemImmutable(false, at: URL(fileURLWithPath: CoreGuardPaths.launchDaemonPlistPath))
                try? fileFlags.setSystemImmutable(false, at: URL(fileURLWithPath: CoreGuardPaths.launchAgentPlistPath))
                try? fileFlags.setSystemImmutable(false, at: appRecordURL)
                try? fileFlags.setSystemImmutable(
                    false,
                    at: URL(fileURLWithPath: CoreGuardPaths.stateDirectoryPath, isDirectory: true)
                        .appendingPathComponent("state.json", isDirectory: false)
                )
            }
        }

        return EnforcementReport(
            mobileConfigPath: nil,
            captivePortalStatus: .clear,
            inCaptiveGrace: false,
            pfLockActive: false,
            dnsManagedActive: false,
            browserPoliciesWritten: false,
            hostsProtectionActive: false,
            sudoersHardeningActive: false,
            adminPrivilegeSync: adminPrivilegeSync,
            resourceProtectorSync: resourceProtectorSync,
            processOutcome: ProcessEnforcementOutcome(sentSIGTERM: [], sentSIGKILL: []),
            skippedPrivilegedEnforcement: !hasPrivileges
        )
    }
}

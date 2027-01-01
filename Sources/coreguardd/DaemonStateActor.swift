import CorePolicy
import Darwin
import Foundation
import OSLog

public struct SystemBootClockReading: Sendable {
    public let wallNow: Date
    public let continuousSeconds: TimeInterval
    public let bootSessionID: String

    public init(wallNow: Date, continuousSeconds: TimeInterval, bootSessionID: String) {
        self.wallNow = wallNow
        self.continuousSeconds = continuousSeconds
        self.bootSessionID = bootSessionID
    }

    private static let cachedTimebaseNumer: UInt64 = {
        var info = mach_timebase_info_data_t()
        mach_timebase_info(&info)
        return UInt64(info.numer)
    }()

    private static let cachedTimebaseDenom: UInt64 = {
        var info = mach_timebase_info_data_t()
        mach_timebase_info(&info)
        return max(UInt64(info.denom), 1)
    }()

    private static let cachedBootSessionID: String = {
        var size: Int = 0
        sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0)
        guard size > 0 else { return "unknown" }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 else {
            return "unknown"
        }
        let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }()

    public static func current() -> SystemBootClockReading {
        let nanos = (Double(mach_continuous_time()) * Double(cachedTimebaseNumer)) / Double(cachedTimebaseDenom)
        let continuousSeconds = nanos / 1_000_000_000.0
        return SystemBootClockReading(
            wallNow: Date(),
            continuousSeconds: continuousSeconds,
            bootSessionID: cachedBootSessionID
        )
    }
}

/// Actor owning persistent policy state and serializing all mutations in `coreguardd`.
public actor DaemonStateActor {
    public static let version = CoreGuardPaths.daemonVersion
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "state")

    private var engine: PolicyEngine
    private var lockbox: ProfileLockboxStore
    private let remoteSyncManager: RemoteBlocklistSyncManager
    private let dohBypassSyncManager: DoHBypassIPSyncManager
    private let mobileConfigGenerator = MobileConfigGenerator()
    private let profileInspector: any InstalledProfileChecking
    private let stateDirectoryURL: URL
    private let stateFileURL: URL
    private let stateBackupFileURL: URL
    private let coordinator: EnforcementCoordinator
    private let clockReader: @Sendable () -> SystemBootClockReading
    private let consoleUserProvider: @Sendable () -> ConsoleUserSession?
    private let agentRunner: any CommandExecuting
    private let fullDiskAccessProbe: any FullDiskAccessProbing
    private let fileFlags: any FileFlagControlling
    private let launchAgentPlistURL: URL
    private let enableAgentWatchdog: Bool
    private let enableDoHBypassAutoSync: Bool
    private nonisolated let fileTamperWatcher: FileTamperWatcher?
    private var lastAXHeartbeatAt: Date?
    private var lastExtensionHeartbeatByID: [String: Date] = [:]
    private var lastExtensionHeartbeatMetaByID: [String: (version: String, dnrRuleCount: Int, incognitoAllowed: Bool, digest: String)] = [:]
    private var policyRevision: Int = 1
    private var lastPersistedConfig: PolicyConfiguration?
    private var lastConsoleUserIdleSeconds: Double?
    private var lastPeriodicUpdateCheckAt: Date?
    private var lastAutoInstallAttemptVersion: String?
    private var lastAutoInstallAttemptAt: Date?
    private var latestAppUpdateStatus: AppUpdateStatus?
    private var lastAgentKickstartAt: Date?
    private var lastServiceEnableAt: Date?
    private var lastScreenTimeAgentCheckAt: Date?
    private var latestResourceProtectorErrors: [String: String] = [:]
    private var cachedFullDiskAccessGranted: Bool = false
    private var previousFullDiskAccessGranted: Bool?
    private var previousAccessibilityGranted: Bool?
    private var latestAccessibilityGranted: Bool = false
    private var lastFullDiskAccessCheckAt: Date?
    private var lastFullDiskAccessCheckUptime: TimeInterval?
    private static let installedProfilesCacheTTLSeconds: TimeInterval = 15.0

    private let daemonStartedUptime: TimeInterval = ProcessInfo.processInfo.systemUptime
    private var lastKnownInstalledProfiles: Set<String> = []
    private var lastInstalledProfilesCheckUptime: TimeInterval?
    private var lastOnlineClockProbeUptime: TimeInterval?
    private var onlineClockProbeTask: Task<Void, Never>?
    private var recentKeywordTermPIDs: [pid_t: Date] = [:]
    private var latestCaptiveGraceActive: Bool = false
    private var latestCaptiveGraceRemainingSeconds: TimeInterval? = nil
    private var latestNativeSystemSettingsStatus: [String: NativeSystemSettingStatus] = [:]
    private struct ForegroundActivityState: Sendable {
        let bundleIdentifier: String?
        let processName: String?
        let pid: Int32?
        let activeBrowserHost: String?
        let isUserActive: Bool
        let observedAt: Date
    }

    private let updateManager: AppUpdateManager
    private let installedAppScanner: @Sendable () -> Set<String>
    private let updateInstallHandler: (@Sendable (_ abortIfTCCResetRequired: Bool) async throws -> ReleaseManifest)?
    private let uninstallHandler: (@Sendable () async -> Void)?
    private let restartDaemonHandler: (@Sendable () -> Void)?
    private let bootCircuitBreaker: BootHealthCircuitBreaker
    private let bootStatusInspector: any HardwareBootStatusChecking
    private let recoveryLockVault: RecoveryLockVault
    private var localMDMHandler: LocalMDMProtocolHandler
    private var localMDMServer: LocalMDMServer?
    private var latestHardwareBootStatus: HardwareBootStatus = .unknown
    private let isProductionRoot: Bool
    private let runningExecutableCDHashHex: String?
    private var lastAutoRepairCheckAt: Date?
    private var lastRestartRequestedDiskCDHash: String?
    private var lastTamperHandledAtByPath: [String: Date] = [:]
    private var lastProtectorForceReapplyAt: Date?
    private var needsPostUpgradeForceReapply: Bool = false
    private var latestForegroundActivity: ForegroundActivityState?
    private var lastUsageTickAt: Date?
    private var lastPushedDynamicBlockedDomains: Set<String> = []
    private var recentFrozenScreenKickstarts: [Date] = []
    private var extensionBorderlineAllows: [String: Date] = [:]
    private var recentExtensionBlockEventKeys: [String: Date] = [:]

    private static func normalizeBorderlineAllowURL(_ rawURL: String) -> String? {
        guard var comps = URLComponents(string: rawURL.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = comps.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"),
              let host = comps.host?.lowercased(), !host.isEmpty
        else { return nil }
        comps.scheme = scheme
        comps.host = host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
        comps.fragment = nil
        if let items = comps.queryItems, !items.isEmpty {
            comps.queryItems = items.sorted { $0.name < $1.name }
        }
        return comps.string
    }

    private func prunedExtensionBorderlineAllows(at now: Date) -> [String: Date] {
        extensionBorderlineAllows = extensionBorderlineAllows.filter { $0.value > now }
        if extensionBorderlineAllows.count > 100 {
            let kept = extensionBorderlineAllows.sorted { $0.value > $1.value }.prefix(100)
            extensionBorderlineAllows = Dictionary(uniqueKeysWithValues: kept.map { ($0.key, $0.value) })
        }
        return extensionBorderlineAllows
    }
    private var frozenScreenCrashLoopPausedForBoot: Bool = false
    private var lastKnownFrozenScreenActive: Bool = false
    private let extensionWatchdog = BrowserExtensionWatchdog()
    private var latestExtensionTamperAlerts: [BrowserExtensionTamperAlert] = []
    private var latestForcedExtensionStatuses: [ForcedExtensionBrowserStatus] = []
    private var lastForcedExtensionStatusCheckAt: Date?
    private var lastExtensionWatchdogAt: Date?

    public init(
        stateDirectoryPath: String,
        coordinator: EnforcementCoordinator? = nil,
        profileInspector: any InstalledProfileChecking = SystemProfileInspector(),
        remoteURLFetcher: any RemoteURLFetching = URLSessionRemoteFetcher(),
        clockReader: @escaping @Sendable () -> SystemBootClockReading = { .current() },
        consoleUserProvider: @escaping @Sendable () -> ConsoleUserSession? = { ConsoleSessionInspector.activeConsoleUser() },
        agentRunner: any CommandExecuting = ProcessCommandRunner(),
        fullDiskAccessProbe: any FullDiskAccessProbing = DarwinFullDiskAccessProbe(),
        fileFlags: (any FileFlagControlling)? = nil,
        launchAgentPlistURL: URL = URL(fileURLWithPath: CoreGuardPaths.launchAgentPlistPath),
        enableAgentWatchdog: Bool? = nil,
        enableDoHBypassAutoSync: Bool? = nil,
        enableFileTamperWatcher: Bool = true,
        updateManager: AppUpdateManager? = nil,
        updateInstallHandler: (@Sendable (_ abortIfTCCResetRequired: Bool) async throws -> ReleaseManifest)? = nil,
        uninstallHandler: (@Sendable () async -> Void)? = nil,
        restartDaemonHandler: (@Sendable () -> Void)? = nil,
        bootCircuitBreaker: BootHealthCircuitBreaker? = nil,
        bootStatusInspector: any HardwareBootStatusChecking = MDMBootStatusInspector(),
        installedAppScanner: @escaping @Sendable () -> Set<String> = { AppBundleInspector.scanInstalledAppIdentifiers() }
    ) throws {
        let stateDirURL = URL(fileURLWithPath: stateDirectoryPath, isDirectory: true)
        let localStateFileURL = stateDirURL.appendingPathComponent("state.json", isDirectory: false)
        let localStateBackupFileURL = stateDirURL.appendingPathComponent("state.json.bak", isDirectory: false)
        self.stateDirectoryURL = stateDirURL
        self.stateFileURL = localStateFileURL
        self.stateBackupFileURL = localStateBackupFileURL
        self.profileInspector = profileInspector
        let resolvedCustomFetcher: any RemoteURLFetching = (remoteURLFetcher is URLSessionRemoteFetcher)
            ? URLSessionRemoteFetcher(blockPrivateHosts: true)
            : remoteURLFetcher
        self.remoteSyncManager = RemoteBlocklistSyncManager(
            stateDirectoryURL: stateDirURL,
            fetcher: remoteURLFetcher,
            customFetcher: resolvedCustomFetcher
        )
        self.dohBypassSyncManager = DoHBypassIPSyncManager(
            stateDirectoryURL: stateDirURL,
            fetcher: remoteURLFetcher
        )
        let isProductionRoot = stateDirectoryPath == CoreGuardPaths.stateDirectoryPath && geteuid() == 0
        self.isProductionRoot = isProductionRoot
        let selfExeURL = URL(fileURLWithPath: ProcessInfo.processInfo.arguments.first ?? CoreGuardPaths.daemonBinaryPath)
        self.runningExecutableCDHashHex = AppBundleInspector.inspectCodeSignature(at: selfExeURL).cdHashHex
        self.coordinator = coordinator ?? EnforcementCoordinator(
            environment: .production(stateDirectoryURL: stateDirURL),
            profileInspector: profileInspector,
            localDNSProxy: isProductionRoot ? LocalDNSProxyServer() : nil,
            consoleUserProvider: consoleUserProvider
        )
        self.clockReader = clockReader
        self.consoleUserProvider = consoleUserProvider
        self.agentRunner = agentRunner
        self.fullDiskAccessProbe = fullDiskAccessProbe
        self.launchAgentPlistURL = launchAgentPlistURL
        let resolvedFileFlags = fileFlags ?? DarwinFileFlagController(requiresRoot: isProductionRoot)
        self.fileFlags = resolvedFileFlags
        self.enableAgentWatchdog = enableAgentWatchdog ?? isProductionRoot
        self.enableDoHBypassAutoSync = enableDoHBypassAutoSync ?? isProductionRoot
        self.updateManager = updateManager ?? AppUpdateManager(fetcher: remoteURLFetcher)
        self.updateInstallHandler = updateInstallHandler
        self.uninstallHandler = uninstallHandler
        self.restartDaemonHandler = restartDaemonHandler
        self.bootCircuitBreaker = bootCircuitBreaker ?? BootHealthCircuitBreaker()
        self.bootStatusInspector = bootStatusInspector
        self.installedAppScanner = installedAppScanner
        self.recoveryLockVault = RecoveryLockVault(stateDirectoryURL: stateDirURL, fileFlags: resolvedFileFlags)
        self.localMDMHandler = LocalMDMProtocolHandler()

        try FileManager.default.createDirectory(
            at: stateDirURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        self.lockbox = try ProfileLockboxStore(stateDirectoryURL: stateDirURL)

        let loadedStatePath = localStateFileURL.path
        let loadedBackupPath = localStateBackupFileURL.path
        let fm = FileManager.default
        let decoder = CoreGuardCodec.makeDecoder()
        var loadedEngine: PolicyEngine
        if fm.fileExists(atPath: loadedStatePath) {
            do {
                let data = try Data(contentsOf: localStateFileURL)
                loadedEngine = try decoder.decode(PolicyEngine.self, from: data)
                Self.logger.info("Loaded CoreGuard state from \(loadedStatePath, privacy: .public)")
            } catch {
                if fm.fileExists(atPath: loadedBackupPath),
                   let backupData = try? Data(contentsOf: localStateBackupFileURL),
                   let recoveredEngine = try? decoder.decode(PolicyEngine.self, from: backupData)
                {
                    loadedEngine = recoveredEngine
                    loadedEngine.recordEnforcementEvent(
                        summary: "Recovered CoreVeto state from state.json.bak after primary state.json read failure.",
                        kind: .tamperDefended,
                        at: Date()
                    )
                    Self.logger.error("Primary state.json failed to load (\(error.localizedDescription, privacy: .public)); recovered from state.json.bak.")
                    try? Self.persist(
                        engine: loadedEngine,
                        to: localStateFileURL,
                        backupURL: localStateBackupFileURL,
                        fileFlags: resolvedFileFlags,
                        lockImmutable: loadedEngine.configuration.shields.daemonProtectionEnabled && !loadedEngine.isUninstallAuthorized
                    )
                } else {
                    throw error
                }
            }
        } else if fm.fileExists(atPath: loadedBackupPath),
                  let backupData = try? Data(contentsOf: localStateBackupFileURL),
                  let recoveredEngine = try? decoder.decode(PolicyEngine.self, from: backupData)
        {
            loadedEngine = recoveredEngine
            loadedEngine.recordEnforcementEvent(
                summary: "Recovered CoreVeto state from state.json.bak because primary state.json was missing.",
                kind: .tamperDefended,
                at: Date()
            )
            Self.logger.error("Primary state.json was missing; recovered from state.json.bak.")
            try Self.persist(
                engine: loadedEngine,
                to: localStateFileURL,
                backupURL: localStateBackupFileURL,
                fileFlags: resolvedFileFlags,
                lockImmutable: loadedEngine.configuration.shields.daemonProtectionEnabled && !loadedEngine.isUninstallAuthorized
            )
        } else {
            loadedEngine = PolicyEngine()
            try Self.persist(
                engine: loadedEngine,
                to: localStateFileURL,
                backupURL: localStateBackupFileURL,
                fileFlags: resolvedFileFlags,
                lockImmutable: false
            )
            Self.logger.info("Initialized fresh CoreGuard state at \(loadedStatePath, privacy: .public)")
        }

        let prunedInbox = loadedEngine.pruneObsoleteSystemInboxEntries()
        if prunedInbox > 0 {
            Self.logger.info("Pruned \(prunedInbox, privacy: .public) obsolete system false-positive entries from App Inbox.")
            try? Self.persist(
                engine: loadedEngine,
                to: localStateFileURL,
                backupURL: localStateBackupFileURL,
                fileFlags: resolvedFileFlags,
                lockImmutable: loadedEngine.configuration.shields.daemonProtectionEnabled && !loadedEngine.isUninstallAuthorized
            )
        }

        if !loadedEngine.isUninstallAuthorized && isProductionRoot {
            let startupNow = Date()
            let markerConsumed = Self.consumeIntentionalRestartMarker(in: stateDirURL, at: startupNow)
            let isIntentionalRestart = loadedEngine.consumeIntentionalRestartIfRecent(at: startupNow) || markerConsumed
            if !isIntentionalRestart {
                loadedEngine.recordDaemonBootStart(at: startupNow)
                if !loadedEngine.bootCircuitBreaker.isTripped,
                   loadedEngine.bootCircuitBreaker.recentDaemonBootTimestamps.count >= BootHealthCircuitBreaker.daemonBootTripThreshold
                {
                    loadedEngine.tripBootCircuitBreaker(
                        reason: "Detected \(loadedEngine.bootCircuitBreaker.recentDaemonBootTimestamps.count) daemon restarts within 10 minutes",
                        at: startupNow
                    )
                }
            }
            if let priorVersion = loadedEngine.lastBootedDaemonVersion, priorVersion != Self.version {
                if loadedEngine.bootCircuitBreaker.isTripped,
                   (loadedEngine.bootCircuitBreaker.tripReason ?? "").localizedCaseInsensitiveContains("daemon restarts")
                {
                    loadedEngine.rearmBootCircuitBreaker(at: startupNow)
                    loadedEngine.recordEnforcementEvent(
                        summary: "Cleared prior Safe Mode boot-loop trip after upgrading daemon from v\(priorVersion) to v\(Self.version).",
                        at: startupNow
                    )
                } else {
                    loadedEngine.confirmHealthyBoot()
                }
                loadedEngine.lastBootedDaemonVersion = Self.version
                self.needsPostUpgradeForceReapply = true
            } else if loadedEngine.lastBootedDaemonVersion != Self.version {
                loadedEngine.lastBootedDaemonVersion = Self.version
                self.needsPostUpgradeForceReapply = true
            }
            if loadedEngine.configuration.hasActiveRestrictions,
               loadedEngine.configuration.shields.lockEnforcementFilesImmutable || loadedEngine.configuration.shields.daemonProtectionEnabled
            {
                let tripwireURLs: [URL] = [
                    localStateFileURL,
                    URL(fileURLWithPath: CoreGuardPaths.launchDaemonPlistPath),
                    URL(fileURLWithPath: "/etc/sudoers.d/coreguard"),
                ]
                let stripped = Self.detectOfflineImmutableTamper(in: tripwireURLs, fileFlags: resolvedFileFlags)
                if !stripped.isEmpty {
                    let names = stripped.joined(separator: ", ")
                    let reason = "Offline tamper tripwire: immutable lock stripped while CoreVeto was offline (possible Safe Mode or Recovery edit): \(names)"
                    loadedEngine.recordEnforcementEvent(summary: reason, at: startupNow)
                    loadedEngine.recordBlockedEvent(
                        BlockedEventRecord(
                            timestamp: startupNow,
                            kind: .tamperAttempt,
                            target: "Offline Integrity Tripwire",
                            reason: reason
                        )
                    )
                    let acc = loadedEngine.configuration.accountability
                    if WitnessNotifier.shouldSend(.tamperDetected, settings: acc),
                       let url = acc.witnessWebhookURL
                    {
                        Task.detached(priority: .utility) {
                            _ = await WitnessNotifier.send(
                                urlString: url,
                                kind: .tamperDetected,
                                summary: "Offline immutable flag stripped (\(names))",
                                at: startupNow
                            )
                        }
                    }
                }
            }
            let lockImmutable = loadedEngine.configuration.shields.daemonProtectionEnabled
            do {
                try Self.persist(
                    engine: loadedEngine,
                    to: localStateFileURL,
                    backupURL: localStateBackupFileURL,
                    fileFlags: resolvedFileFlags,
                    lockImmutable: lockImmutable
                )
            } catch {
                Self.logger.error("Startup state persist failed: \(error.localizedDescription, privacy: .public); retrying once.")
                do {
                    try Self.persist(
                        engine: loadedEngine,
                        to: localStateFileURL,
                        backupURL: localStateBackupFileURL,
                        fileFlags: resolvedFileFlags,
                        lockImmutable: lockImmutable
                    )
                } catch {
                    Self.logger.fault("Startup state persist retry FAILED: \(error.localizedDescription, privacy: .public)")
                }
            }
        }
        self.engine = loadedEngine
        self.remoteSyncManager.ensureCustomCachesLoaded(for: loadedEngine.configuration.remoteLists)
        let loadedVault = self.recoveryLockVault.load()
        self.localMDMHandler = LocalMDMProtocolHandler(state: loadedEngine.localSelfMDM, vaultData: loadedVault)
        if isProductionRoot {
            self.latestHardwareBootStatus = bootStatusInspector.inspect(at: Date())
        }

        if enableFileTamperWatcher {
            final class ActorRefBox: @unchecked Sendable {
                private let lock = NSLock()
                private weak var _actor: DaemonStateActor?
                var actor: DaemonStateActor? {
                    get { lock.withLock { _actor } }
                    set { lock.withLock { _actor = newValue } }
                }
            }
            let box = ActorRefBox()
            let watcher = FileTamperWatcher { path in
                guard let actor = box.actor else { return }
                Task {
                    await actor.handleExternalFileTamper(path: path)
                }
            }
            self.fileTamperWatcher = watcher
            box.actor = self
        } else {
            self.fileTamperWatcher = nil
        }
    }

    deinit {
        fileTamperWatcher?.stopAll()
        localMDMServer?.stop()
    }

    public func stopWatchers() {
        fileTamperWatcher?.stopAll()
        localMDMServer?.stop()
    }

    public func reconcileNow(forceProtectorReapply: Bool = false) async {
        let now = checkClockTamperAndPrune()
        _ = refreshFullDiskAccessStatus(at: now, force: true)
        if engine.configuration.dns.enforcementEnabled {
            let (cachedBundle, _) = remoteSyncManager.currentBundleAndStatus(for: engine.configuration.remoteLists)
            let cachedDoHDomains = dohBypassSyncManager.currentBypassDomains()
            await coordinator.ensureLocalDNSProxyStartedIfNeeded(
                for: engine.configuration,
                remoteBundle: cachedBundle,
                dynamicDoHBypassDomains: cachedDoHDomains,
                at: now
            )
        }
        if remoteSyncManager.isAutoSyncDue(for: engine.configuration.remoteLists, at: now) {
            _ = await remoteSyncManager.syncNow(for: engine.configuration.remoteLists, at: now)
        }
        let needsDoHBypassList = engine.configuration.dns.blockQUICAndDoHBypassIPs || engine.configuration.dns.firewallMode != .standard
        let needsVPNIPRanges = engine.configuration.dns.blockVPNDatacenterIPRanges
        if enableDoHBypassAutoSync && (needsDoHBypassList || needsVPNIPRanges) && dohBypassSyncManager.isSyncDue(at: now) {
            _ = await dohBypassSyncManager.syncNow(includeVPNIPRanges: needsVPNIPRanges, at: now)
        }
        let dynamicDoHIPs = needsDoHBypassList ? dohBypassSyncManager.currentIPs() : []
        let dynamicDoHDomains = needsDoHBypassList ? dohBypassSyncManager.currentBypassDomains() : []
        let (remoteBundle, _) = remoteSyncManager.currentBundleAndStatus(for: engine.configuration.remoteLists)
        let combinedVPNIPRanges = Array(
            Set((needsVPNIPRanges ? dohBypassSyncManager.currentVPNIPRanges() : []) + remoteBundle.customBlockedIPRanges)
        ).sorted()
        fileTamperWatcher?.beginInternalWrite()
        let installedProfiles = currentInstalledProfilesFailClosed(force: true)
        let guardContext = settingsGuardContext(at: now, installedProfiles: installedProfiles)
        if engine.configuration.appBlocker.activeInstallWindow.isExpiredPendingClosure(at: now) {
            let baseline = engine.configuration.appBlocker.activeInstallWindow.baselineBundleIDsAtStart
            let newlyInstalled = AppBundleInspector.scanInstalledSignedAppsInApplications()
                .filter { !baseline.contains($0.identifier) }
            engine.completeInstallWindow(newlyInstalledApps: newlyInstalled, at: now)
            try? persistCurrentState()
        }
        let runningSnapshot = await coordinator.currentRunningProcesses()
        let preBreaker = await bootCircuitBreaker.evaluate(
            runningProcesses: runningSnapshot,
            processOutcome: nil,
            persistedState: engine.bootCircuitBreaker,
            at: now
        )
        if let reason = preBreaker.newlyTrippedReason {
            engine.tripBootCircuitBreaker(reason: reason, at: now)
            persistCircuitBreakerTransition(context: "reconcileNow.preBreaker")
        } else if preBreaker.healthyBootConfirmed && engine.confirmHealthyBoot() {
            persistCircuitBreakerTransition(context: "reconcileNow.confirmHealthyBoot")
        }
        let shouldForceProtector = forceProtectorReapply || needsPostUpgradeForceReapply
        if needsPostUpgradeForceReapply {
            needsPostUpgradeForceReapply = false
        }
        let report = await coordinator.reconcile(
            with: engine.configuration,
            remoteBundle: remoteBundle,
            dynamicDoHBypassIPs: dynamicDoHIPs,
            dynamicDoHBypassDomains: dynamicDoHDomains,
            dynamicVPNIPRanges: combinedVPNIPRanges,
            uninstallAuthorized: engine.isUninstallAuthorized,
            dnsRemovalPasscode: lockbox.passcode(for: .dns),
            browserRemovalPasscode: lockbox.passcode(for: .browsers),
            trackedDemotedUsers: engine.demotedAdminUsers,
            trackedResourceOwnerships: engine.protectedResourceOwnerships,
            settingsGuardContext: guardContext,
            installedProfilesOverride: installedProfiles,
            forceProtectorReapply: shouldForceProtector,
            demoteTier6ToAudit: preBreaker.demoteTier6ToAudit || engine.bootCircuitBreaker.isTripped,
            runningProcesses: runningSnapshot,
            at: now
        )
        let activeBlockSetDomains = engine.activeEnforcingBlockSetDomains(at: now)
        if activeBlockSetDomains != lastPushedDynamicBlockedDomains {
            lastPushedDynamicBlockedDomains = activeBlockSetDomains
            await coordinator.updateLocalDNSDynamicBlockedDomains(activeBlockSetDomains)
        }
        if isProductionRoot && (lastAutoRepairCheckAt.map { now.timeIntervalSince($0) >= 60 } ?? true) {
            _ = await checkAndAutoRepairDaemonIfNeeded(at: now, forceCheck: false)
        }
        if !report.processOutcome.terminatedEvents.isEmpty {
            let postBreaker = await bootCircuitBreaker.evaluate(
                runningProcesses: runningSnapshot,
                processOutcome: report.processOutcome,
                persistedState: engine.bootCircuitBreaker,
                at: now
            )
            if let reason = postBreaker.newlyTrippedReason {
                engine.tripBootCircuitBreaker(reason: reason, at: now)
                persistCircuitBreakerTransition(context: "reconcileNow.postBreaker")
            }
        }
        applyAdminPrivilegeSyncReport(report.adminPrivilegeSync, at: now)
        applyResourceProtectorSyncReport(report.resourceProtectorSync, at: now)
        applyCaptivePortalReport(report)
        recordProcessEnforcementOutcome(report.processOutcome, at: now)
        if !engine.isUninstallAuthorized {
            let watchedURLs = await coordinator.watchedSystemFileURLs(for: engine.configuration, at: now)
            fileTamperWatcher?.updateWatchedPaths(watchedURLs)
        } else {
            fileTamperWatcher?.stopAll()
        }
        fileTamperWatcher?.endInternalWrite()

        if report.pfDriftSelfHealed {
            engine.recordEnforcementEvent(
                summary: "Self-healed PF firewall anchor after external disable detection",
                at: now
            )
            engine.recordBlockedEvent(
                BlockedEventRecord(
                    timestamp: now,
                    kind: .tamperAttempt,
                    target: "Packet Filter (pfctl)",
                    reason: "External PF disable detected; CoreVeto restored DNS/firewall anchor"
                )
            )
            try? persistCurrentState()
            dispatchWitnessEvent(.tamperDetected, summary: "Firewall anchor drift repaired automatically", at: now)
        }

        checkLaunchAgentWatchdogIfNeeded(at: now)
        ensureBackgroundServicesEnabledIfNeeded(at: now)
        ensureScreenTimeAgentRunningIfNeeded(at: now)
        await syncLocalMDMAndExpiryInterlock(at: now)
    }

    /// Safety Interlock 3: Dead-man's switch automatically disarms Apple Silicon Recovery Lock
    /// when the APNs push certificate has <= 7 days remaining so a Mac cannot be stranded by expiry.
    private func syncLocalMDMAndExpiryInterlock(at now: Date) async {
        guard !engine.isUninstallAuthorized else {
            localMDMServer?.stop()
            localMDMServer = nil
            return
        }

        if engine.configuration.accountability.hardwareBootLockMode == .localSelfMDM
            && isProductionRoot
            && engine.localSelfMDM.apnsTopic != nil
            && localMDMServer == nil
        {
            await startLocalMDMServerIfReady()
        }

        if engine.localSelfMDM.requiresAutoDisarmForAPNSExpiry(at: now),
           engine.localSelfMDM.autoDisarmTriggeredAt == nil
        {
            let vault = recoveryLockVault.load()
            let currentPass = vault.armedPassword ?? vault.pendingPassword
            if let currentPass, !currentPass.isEmpty {
                localMDMHandler.enqueue(LocalMDMQueuedCommand(kind: .clearRecoveryLock, currentPassword: currentPass))
                localMDMHandler.enqueue(LocalMDMQueuedCommand(kind: .securityInfo))
            }
            engine.updateLocalSelfMDMState { $0.autoDisarmTriggeredAt = now }
            let msg = "Safety auto-disarm: queued Apple Silicon Recovery Lock clear because APNs push certificate expires within 7 days."
            engine.recordEnforcementEvent(summary: msg, at: now)
            try? persistCurrentState()
            dispatchWitnessEvent(.tamperDetected, summary: msg, at: now)
            await dispatchAPNSWakeupIfReady(vault: vault)
        }
    }

    private func startLocalMDMServerIfReady() async {
        guard localMDMServer == nil else { return }
        let certManager = LocalMDMCertificateManager(runner: agentRunner)
        guard let identity = try? certManager.ensureLoopbackIdentity(in: recoveryLockVault) else {
            engine.updateLocalSelfMDMState { $0.lastMDMError = "Could not prepare local loopback MDM TLS certificate." }
            return
        }
        final class ActorBox: @unchecked Sendable {
            private let lock = NSLock()
            private weak var _actor: DaemonStateActor?
            var actor: DaemonStateActor? {
                get { lock.withLock { _actor } }
                set { lock.withLock { _actor = newValue } }
            }
        }
        let box = ActorBox()
        let server = LocalMDMServer(port: engine.localSelfMDM.port, handler: localMDMHandler) { state, vault, checkoutTamper in
            guard let actor = box.actor else { return }
            Task {
                await actor.handleLocalMDMCallback(state: state, vault: vault, checkoutTamper: checkoutTamper)
            }
        }
        box.actor = self
        do {
            try server.start(serverP12Data: identity.serverP12, passphrase: identity.serverPassphrase)
            self.localMDMServer = server
        } catch {
            engine.updateLocalSelfMDMState { $0.lastMDMError = "Loopback MDM listener failed to start: \(error.localizedDescription)" }
        }
    }

    private func handleLocalMDMCallback(state: LocalSelfMDMState, vault: RecoveryLockVaultData, checkoutTamper: Bool) {
        let now = Date()
        let prevArmed = engine.localSelfMDM.recoveryLockVerifiedActive
        engine.updateLocalSelfMDMState { current in
            current.enrolledDeviceUDID = state.enrolledDeviceUDID
            current.hasPushToken = state.hasPushToken
            current.bootstrapTokenEscrowedLocally = state.bootstrapTokenEscrowedLocally
            current.lastSecurityInfoAt = state.lastSecurityInfoAt
            current.recoveryLockVerifiedActive = state.recoveryLockVerifiedActive
            current.recoveryLockArmedAt = state.recoveryLockArmedAt
            current.autoDisarmTriggeredAt = state.autoDisarmTriggeredAt
            current.lastMDMError = state.lastMDMError
        }
        var updatedVault = vault
        if state.recoveryLockVerifiedActive == true, updatedVault.armedPassword == nil {
            updatedVault.armedPassword = updatedVault.pendingPassword
            updatedVault.armedCheckTag = updatedVault.pendingCheckTag
        } else if state.recoveryLockVerifiedActive == false {
            updatedVault.armedPassword = nil
            updatedVault.armedCheckTag = nil
        }
        let shouldLock = state.recoveryLockVerifiedActive == true && !engine.isUninstallAuthorized
        try? recoveryLockVault.save(updatedVault, lockImmutable: shouldLock)

        if checkoutTamper {
            let reason = "Local Self-MDM CheckOut detected while Recovery Lock was armed!"
            engine.recordEnforcementEvent(summary: reason, at: now)
            engine.recordBlockedEvent(BlockedEventRecord(timestamp: now, kind: .tamperAttempt, target: "Local Self-MDM", reason: reason))
            dispatchWitnessEvent(.tamperDetected, summary: reason, at: now)
        } else if prevArmed == true && state.recoveryLockVerifiedActive == false {
            engine.clearRecoveryLockDisarmAuthorization()
            engine.recordEnforcementEvent(summary: "Verified Apple Silicon Recovery Lock is now disarmed (RecoveryLock = false).", at: now)
        }
        try? persistCurrentState()
    }

    private func dispatchAPNSWakeupIfReady(vault: RecoveryLockVaultData) async {
        guard let topic = engine.localSelfMDM.apnsTopic,
              let tokenB64 = vault.devicePushTokenBase64,
              let pushMagic = vault.pushMagic,
              let p12Pass = vault.apnsPassphrase
        else {
            return
        }
        let res = await APNSWakeupClient.sendWakeup(
            p12URL: recoveryLockVault.apnsP12URL,
            p12Passphrase: p12Pass,
            apnsTopic: topic,
            deviceTokenBase64: tokenB64,
            pushMagic: pushMagic
        )
        if !res.success {
            engine.updateLocalSelfMDMState { $0.lastMDMError = res.message }
            try? persistCurrentState()
        }
    }

    /// Re-asserts `launchctl enable` for CoreGuard's LaunchDaemon and LaunchAgent on non-MDM Macs
    /// once per hour so flipping a background-item entry in `disabled.plist` is healed without spamming launchd.
    public func ensureBackgroundServicesEnabledIfNeeded(at now: Date = Date()) {
        guard enableAgentWatchdog,
              !engine.isUninstallAuthorized,
              engine.configuration.shields.daemonProtectionEnabled
        else {
            return
        }
        let throttleOK = lastServiceEnableAt.map { now.timeIntervalSince($0) >= 3_600 } ?? true
        guard throttleOK else {
            return
        }
        lastServiceEnableAt = now

        _ = try? agentRunner.run(
            executable: "/bin/launchctl",
            arguments: ["enable", "system/\(CoreGuardPaths.launchDaemonLabel)"]
        )
        if let consoleUser = consoleUserProvider() {
            _ = try? agentRunner.run(
                executable: "/bin/launchctl",
                arguments: ["enable", "gui/\(consoleUser.uid)/\(CoreGuardPaths.launchAgentLabel)"]
            )
            if engine.configuration.shields.hasActiveScreenTimeLocks {
                _ = try? agentRunner.run(
                    executable: "/bin/launchctl",
                    arguments: ["enable", "gui/\(consoleUser.uid)/com.apple.ScreenTimeAgent"]
                )
            }
        }
    }

    /// Re-starts `com.apple.ScreenTimeAgent` if stopped/killed when Screen Time Guard locks are active.
    /// Never passes `-k` so a healthy running ScreenTimeAgent is never interrupted.
    public func ensureScreenTimeAgentRunningIfNeeded(at now: Date = Date()) {
        guard enableAgentWatchdog,
              !engine.isUninstallAuthorized,
              engine.configuration.hasActiveRestrictions,
              engine.configuration.shields.hasActiveScreenTimeLocks,
              let consoleUser = consoleUserProvider()
        else {
            return
        }
        let throttleOK = lastScreenTimeAgentCheckAt.map { now.timeIntervalSince($0) >= 30 } ?? true
        guard throttleOK else {
            return
        }
        lastScreenTimeAgentCheckAt = now

        _ = try? agentRunner.run(
            executable: "/bin/launchctl",
            arguments: ["kickstart", "gui/\(consoleUser.uid)/com.apple.ScreenTimeAgent"]
        )
    }

    /// Detects existing protected files whose `SF_IMMUTABLE` (`schg`) flag was cleared while CoreVeto was offline.
    public static func detectOfflineImmutableTamper(
        in urls: [URL],
        fileFlags: FileFlagControlling
    ) -> [String] {
        var stripped: [String] = []
        for url in urls {
            guard FileManager.default.fileExists(atPath: url.path) else { continue }
            if !fileFlags.isSystemImmutable(at: url) {
                stripped.append(url.lastPathComponent)
            }
        }
        return stripped
    }

    private func dispatchWitnessEvent(_ kind: WitnessEventKind, summary: String, at now: Date = Date()) {
        let settings = engine.configuration.accountability
        guard WitnessNotifier.shouldSend(kind, settings: settings),
              let url = settings.witnessWebhookURL
        else {
            return
        }
        Task.detached(priority: .utility) {
            _ = await WitnessNotifier.send(urlString: url, kind: kind, summary: summary, at: now)
        }
    }

    private func isRecentAuthorizedInstallRestart(at now: Date, maxAgeSeconds: TimeInterval = 15.0) -> Bool {
        let markerURL = stateDirectoryURL.appendingPathComponent(DaemonLifecycleManager.intentionalRestartMarkerFilename, isDirectory: false)
        guard FileManager.default.fileExists(atPath: markerURL.path) else {
            return false
        }
        if Darwin.geteuid() == 0,
           let attrs = try? FileManager.default.attributesOfItem(atPath: markerURL.path),
           (attrs[.ownerAccountID] as? NSNumber)?.intValue != 0
        {
            return false
        }
        guard let text = try? String(contentsOf: markerURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
              let ts = Double(text)
        else {
            return false
        }
        let age = now.timeIntervalSince1970 - ts
        return age >= -5.0 && age <= maxAgeSeconds
    }

    private func handleExternalFileTamper(path: String) async {
        guard !engine.isUninstallAuthorized, engine.configuration.hasActiveRestrictions else {
            return
        }
        let now = Date()
        if isRecentAuthorizedInstallRestart(at: now) {
            return
        }
        if let prev = lastTamperHandledAtByPath[path], now.timeIntervalSince(prev) < 3.0 {
            return
        }
        if lastTamperHandledAtByPath.count > 64 {
            lastTamperHandledAtByPath = lastTamperHandledAtByPath.filter { now.timeIntervalSince($0.value) < 60.0 }
        }
        lastTamperHandledAtByPath[path] = now
        let fileName = URL(fileURLWithPath: path).lastPathComponent
        engine.recordEnforcementEvent(
            summary: "kqueue restored protected file after external modification (\(fileName))",
            at: now
        )
        engine.recordBlockedEvent(
            BlockedEventRecord(
                timestamp: now,
                kind: .tamperAttempt,
                target: fileName,
                reason: "External modification detected by kqueue on \(path)",
                blockerLayer: "tamper_defense"
            )
        )
        try? persistCurrentState()
        dispatchWitnessEvent(.tamperDetected, summary: "Protected file modified externally (\(fileName))", at: now)
        let isProtectedResourcePath = engine.configuration.resourceProtection.protectedApps.contains {
            path == $0.bundlePath || path.hasPrefix($0.bundlePath + "/")
        } || engine.configuration.resourceProtection.protectedFolders.contains {
            path == $0.path || path.hasPrefix($0.path + "/")
        }
        let shouldForceProtector = isProtectedResourcePath
            && (lastProtectorForceReapplyAt.map { now.timeIntervalSince($0) >= 15.0 } ?? true)
        if shouldForceProtector {
            lastProtectorForceReapplyAt = now
        }
        await reconcileNow(forceProtectorReapply: shouldForceProtector)
    }

    public func checkLaunchAgentWatchdogIfNeeded(at now: Date = Date()) {
        guard enableAgentWatchdog, !engine.isUninstallAuthorized else {
            return
        }
        let needsAXContinuity = lastKnownFrozenScreenActive
            || (engine.configuration.hasActiveRestrictions
                && (!engine.configuration.webFilter.blockedKeywords.isEmpty
                    || engine.configuration.remoteLists.hasActiveRestrictions
                    || engine.configuration.webFilter.contextBrainEnabled
                    || engine.configuration.shields.protectSensitiveSettingsPanesWhenLocked
                    || engine.configuration.shields.hasActiveScreenTimeLocks
                    || engine.configuration.appBlocker.blockSets.contains(where: { $0.enabled && $0.budget != .alwaysBlock })
                    || (engine.configuration.browserHardening.allowSafari
                        && (engine.configuration.webFilter.hasActiveRestrictions || engine.configuration.remoteLists.hasActiveRestrictions))))
        guard needsAXContinuity,
              let consoleUser = consoleUserProvider(),
              FileManager.default.fileExists(atPath: launchAgentPlistURL.path)
        else {
            return
        }

        let isBootWarmup = (ProcessInfo.processInfo.systemUptime - daemonStartedUptime) < 10.0
        if lastAXHeartbeatAt == nil && isBootWarmup {
            return
        }
        let heartbeatMissingOrStale = lastAXHeartbeatAt.map { now.timeIntervalSince($0) > 6 } ?? true
        let throttleOK = lastAgentKickstartAt.map { now.timeIntervalSince($0) >= 6 } ?? true
        guard heartbeatMissingOrStale && throttleOK else {
            return
        }

        lastAgentKickstartAt = now
        let guiDomain = "gui/\(consoleUser.uid)"
        _ = try? agentRunner.run(
            executable: "/bin/launchctl",
            arguments: ["enable", "\(guiDomain)/\(CoreGuardPaths.launchAgentLabel)"]
        )
        // Do not pass -k so an already-running CoreGuardApp GUI instance is never killed.
        let kickstart = try? agentRunner.run(
            executable: "/bin/launchctl",
            arguments: ["kickstart", "\(guiDomain)/\(CoreGuardPaths.launchAgentLabel)"]
        )
        if kickstart == nil || kickstart?.exitCode != 0 {
            _ = try? agentRunner.run(
                executable: "/bin/launchctl",
                arguments: ["bootstrap", guiDomain, launchAgentPlistURL.path]
            )
        }

        engine.recordEnforcementEvent(
            summary: "Restarted CoreVeto GUI AX scanner agent for user '\(consoleUser.username)' after missed heartbeat",
            at: now
        )
        if lastKnownFrozenScreenActive {
            recentFrozenScreenKickstarts.append(now)
            recentFrozenScreenKickstarts = recentFrozenScreenKickstarts.filter { now.timeIntervalSince($0) <= 120 }
            if recentFrozenScreenKickstarts.count >= 3 {
                frozenScreenCrashLoopPausedForBoot = true
                lastKnownFrozenScreenActive = false
                engine.recordEnforcementEvent(
                    summary: "Anti-brick guard paused Frozen Screen overlay for this boot after 3 rapid GUI restarts.",
                    kind: .tamperDefended,
                    at: now
                )
            }
        }
        try? persistCurrentState()
    }

    public func syncRemoteBlocklistsNow() async -> (bundle: RemoteBlocklistBundle, status: RemoteBlocklistStatus) {
        let now = checkClockTamperAndPrune()
        let result = await remoteSyncManager.syncNow(for: engine.configuration.remoteLists, at: now)
        let needsDoHBypassList = engine.configuration.dns.blockQUICAndDoHBypassIPs || engine.configuration.dns.firewallMode != .standard
        let needsVPNIPRanges = engine.configuration.dns.blockVPNDatacenterIPRanges
        if enableDoHBypassAutoSync && (needsDoHBypassList || needsVPNIPRanges) {
            _ = await dohBypassSyncManager.syncNow(includeVPNIPRanges: needsVPNIPRanges, at: now)
        }
        let dynamicDoHIPs = needsDoHBypassList ? dohBypassSyncManager.currentIPs() : []
        let dynamicDoHDomains = needsDoHBypassList ? dohBypassSyncManager.currentBypassDomains() : []
        let combinedVPNIPRanges = Array(
            Set((needsVPNIPRanges ? dohBypassSyncManager.currentVPNIPRanges() : []) + result.bundle.customBlockedIPRanges)
        ).sorted()
        let guardContext = settingsGuardContext(at: now)
        let report = await coordinator.reconcile(
            with: engine.configuration,
            remoteBundle: result.bundle,
            dynamicDoHBypassIPs: dynamicDoHIPs,
            dynamicDoHBypassDomains: dynamicDoHDomains,
            dynamicVPNIPRanges: combinedVPNIPRanges,
            uninstallAuthorized: engine.isUninstallAuthorized,
            dnsRemovalPasscode: lockbox.passcode(for: .dns),
            browserRemovalPasscode: lockbox.passcode(for: .browsers),
            trackedDemotedUsers: engine.demotedAdminUsers,
            trackedResourceOwnerships: engine.protectedResourceOwnerships,
            settingsGuardContext: guardContext,
            at: now
        )
        applyAdminPrivilegeSyncReport(report.adminPrivilegeSync, at: now)
        applyResourceProtectorSyncReport(report.resourceProtectorSync, at: now)
        applyCaptivePortalReport(report)
        recordProcessEnforcementOutcome(report.processOutcome, at: now)
        return result
    }

    private func currentInstalledProfilesFailClosed(force: Bool = false) -> Set<String> {
        let uptimeNow = ProcessInfo.processInfo.systemUptime
        if !force,
           let lastCheck = lastInstalledProfilesCheckUptime,
           (uptimeNow - lastCheck) < Self.installedProfilesCacheTTLSeconds
        {
            return lastKnownInstalledProfiles
        }
        if let probed = profileInspector.tryInstalledProfileIdentifiers() {
            lastKnownInstalledProfiles = probed
            lastInstalledProfilesCheckUptime = uptimeNow
            return probed
        }
        lastInstalledProfilesCheckUptime = uptimeNow
        return lastKnownInstalledProfiles
    }

    private func settingsGuardContext(
        at now: Date,
        installedProfiles: Set<String>? = nil
    ) -> SettingsExtensionGuardContext {
        let allowProfiles = engine.isProfileRemovalAuthorized(at: now)
            || (installedProfiles ?? currentInstalledProfilesFailClosed(force: false)).isEmpty
        let hasPermissionDenialError = latestResourceProtectorErrors.values.contains { msg in
            let lower = msg.lowercased()
            return lower.contains("operation not permitted")
                || lower.contains("full disk access")
                || lower.contains("app management")
        }
        let allowPrivacy = !latestAccessibilityGranted
            || !cachedFullDiskAccessGranted
            || hasPermissionDenialError
        return SettingsExtensionGuardContext(
            allowPrivacySecurityExtension: allowPrivacy,
            allowProfilesExtension: allowProfiles
        )
    }

    public func enforceProcessesNow() async {
        let now = checkClockTamperAndPrune()
        _ = refreshFullDiskAccessStatus(at: now)
        let (remoteBundle, _) = remoteSyncManager.currentBundleAndStatus(for: engine.configuration.remoteLists)
        if engine.configuration.appBlocker.activeInstallWindow.isExpiredPendingClosure(at: now) {
            let baseline = engine.configuration.appBlocker.activeInstallWindow.baselineBundleIDsAtStart
            let newlyInstalled = AppBundleInspector.scanInstalledSignedAppsInApplications()
                .filter { !baseline.contains($0.identifier) }
            engine.completeInstallWindow(newlyInstalledApps: newlyInstalled, at: now)
            try? persistCurrentState()
        }
        let runningSnapshot = await coordinator.currentRunningProcesses()
        let clockReading = clockReader()
        let elapsedTickSeconds: Int = {
            guard let prev = lastUsageTickAt else {
                lastUsageTickAt = now
                return 0
            }
            lastUsageTickAt = now
            return max(0, min(5, Int(now.timeIntervalSince(prev).rounded())))
        }()
        engine.advanceMonotonicUsageCursor(
            continuousSeconds: clockReading.continuousSeconds,
            bootSessionID: clockReading.bootSessionID,
            verifiedWallDelta: TimeInterval(elapsedTickSeconds)
        )
        if elapsedTickSeconds > 0 && engine.configuration.appBlocker.blockSets.contains(where: { $0.enabled && $0.budget != .alwaysBlock }) {
            let fgFresh = latestForegroundActivity.flatMap { now.timeIntervalSince($0.observedAt) <= 4 ? $0 : nil }
            let runningTokens: Set<String>? = fgFresh == nil
                ? Set(runningSnapshot.flatMap {
                    [$0.bundleIdentifier, $0.signingIdentifier, $0.processName].compactMap { $0 }.map(PolicyConfiguration.canonicalAppToken)
                })
                : nil
            let transitioned = engine.recordBlockSetUsage(
                bundleIdentifier: fgFresh?.bundleIdentifier,
                processName: fgFresh?.processName,
                activeBrowserHost: fgFresh?.activeBrowserHost,
                runningAppTokens: runningTokens,
                isUserActive: fgFresh?.isUserActive ?? false,
                deltaSeconds: elapsedTickSeconds,
                at: now
            )
            if transitioned {
                try? persistCurrentState()
            }
        }
        let activeBlockSetDomains = engine.activeEnforcingBlockSetDomains(at: now)
        if activeBlockSetDomains != lastPushedDynamicBlockedDomains {
            lastPushedDynamicBlockedDomains = activeBlockSetDomains
            await coordinator.updateLocalDNSDynamicBlockedDomains(activeBlockSetDomains)
        }
        let blockSetApps = engine.activeEnforcingBlockSetApps(at: now)
        let frozenSnap = await computeFrozenScreenSnapshot(at: now)
        lastKnownFrozenScreenActive = frozenSnap.isActive

        let preBreaker = await bootCircuitBreaker.evaluate(
            runningProcesses: runningSnapshot,
            processOutcome: nil,
            persistedState: engine.bootCircuitBreaker,
            at: now
        )
        if let reason = preBreaker.newlyTrippedReason {
            engine.tripBootCircuitBreaker(reason: reason, at: now)
            persistCircuitBreakerTransition(context: "enforceProcessesNow.preBreaker")
        } else if preBreaker.healthyBootConfirmed && engine.confirmHealthyBoot() {
            persistCircuitBreakerTransition(context: "enforceProcessesNow.confirmHealthyBoot")
        }
        let outcome = await coordinator.enforceProcesses(
            with: engine.configuration,
            remoteBundle: remoteBundle,
            uninstallAuthorized: engine.isUninstallAuthorized,
            settingsGuardContext: settingsGuardContext(at: now),
            demoteTier6ToAudit: preBreaker.demoteTier6ToAudit || engine.bootCircuitBreaker.isTripped,
            extraBlockedApps: blockSetApps.apps,
            extraBlockedAppReasons: blockSetApps.reasons,
            runningProcesses: runningSnapshot,
            at: now
        )
        if !outcome.terminatedEvents.isEmpty {
            let postBreaker = await bootCircuitBreaker.evaluate(
                runningProcesses: runningSnapshot,
                processOutcome: outcome,
                persistedState: engine.bootCircuitBreaker,
                at: now
            )
            if let reason = postBreaker.newlyTrippedReason {
                engine.tripBootCircuitBreaker(reason: reason, at: now)
                persistCircuitBreakerTransition(context: "enforceProcessesNow.postBreaker")
            }
        }
        recordProcessEnforcementOutcome(outcome, at: now)
        await evaluateExtensionTamperWatchdogIfNeeded(runningSnapshot: runningSnapshot, at: now)
        refreshForcedExtensionStatusesIfNeeded(runningSnapshot: runningSnapshot, at: now)
        checkLaunchAgentWatchdogIfNeeded(at: now)
        ensureBackgroundServicesEnabledIfNeeded(at: now)
    }

    private func refreshForcedExtensionStatusesIfNeeded(
        runningSnapshot: [RunningProcessInfo],
        at now: Date,
        force: Bool = false
    ) {
        guard !engine.configuration.browserHardening.forceExtensions.isEmpty else {
            latestForcedExtensionStatuses = []
            lastForcedExtensionStatusCheckAt = nil
            return
        }
        if !force, let last = lastForcedExtensionStatusCheckAt, now.timeIntervalSince(last) < 5.0 {
            return
        }
        guard let consoleUser = consoleUserProvider() else {
            return
        }
        lastForcedExtensionStatusCheckAt = now
        let consoleHomeURL = URL(fileURLWithPath: "/Users/\(consoleUser.username)", isDirectory: true)
        latestForcedExtensionStatuses = extensionWatchdog.inspectStatuses(
            config: engine.configuration,
            runningProcesses: runningSnapshot,
            consoleUserHomeURL: consoleHomeURL,
            now: now
        )
    }

    /// Periodically checks for signed CoreVeto updates (at most every 24h) and optionally starts
    /// an idle-only, TCC-safe verified auto-install when opted in.
    public func runPeriodicAppUpdateCheckIfDue(now: Date = Date()) async {
        if let last = lastPeriodicUpdateCheckAt, now.timeIntervalSince(last) < 86_400 {
            return
        }
        lastPeriodicUpdateCheckAt = now
        let status = await updateManager.checkForUpdates(currentVersion: Self.version, at: now)
        latestAppUpdateStatus = status

        guard engine.configuration.shields.autoInstallVerifiedUpdates,
              status.updateAvailable,
              !status.isBusy,
              !engine.isUninstallAuthorized
        else {
            return
        }
        let targetVersion = status.latestVersion ?? ""
        if lastAutoInstallAttemptVersion == targetVersion,
           let lastAttempt = lastAutoInstallAttemptAt,
           now.timeIntervalSince(lastAttempt) < 86_400
        {
            return
        }
        let heartbeatIsStaleOrMissing = lastAXHeartbeatAt.map { now.timeIntervalSince($0) >= 600 } ?? true
        let userIsIdle = (lastConsoleUserIdleSeconds ?? 0) >= 600 || heartbeatIsStaleOrMissing
        guard userIsIdle else {
            engine.recordEnforcementEvent(
                summary: "Verified CoreVeto update v\(targetVersion) is ready; deferring auto-install until Mac is idle.",
                at: now
            )
            try? persistCurrentState()
            return
        }

        lastAutoInstallAttemptVersion = targetVersion
        lastAutoInstallAttemptAt = now
        engine.recordEnforcementEvent(
            summary: "Starting idle auto-install of verified CoreVeto update v\(targetVersion).",
            at: now
        )
        try? persistCurrentState()

        let manager = DaemonLifecycleManager(environment: .production)
        let overrideHandler: (@Sendable () async throws -> ReleaseManifest)?
        if let handler = updateInstallHandler {
            overrideHandler = { try await handler(true) }
        } else {
            overrideHandler = nil
        }
        let watcher = fileTamperWatcher
        let started = updateManager.startAsyncVerifiedUpdateInstall(
            lifecycle: manager,
            currentVersion: Self.version,
            abortIfTCCResetRequired: true,
            overrideHandler: overrideHandler,
            onInstallLifecycle: { active in
                if active {
                    watcher?.beginInternalWrite()
                } else {
                    watcher?.endInternalWrite(coolOffSeconds: 2.0)
                }
            },
            onInstalled: { manifest in
                await self.recordVerifiedUpdateInstalled(version: manifest.version)
            }
        )
        latestAppUpdateStatus = started
    }

    private func evaluateExtensionTamperWatchdogIfNeeded(
        runningSnapshot: [RunningProcessInfo],
        at now: Date
    ) async {
        guard engine.configuration.browserHardening.extensionTamperWatchdogEnabled,
              !engine.configuration.browserHardening.forceExtensions.isEmpty,
              !engine.isUninstallAuthorized
        else {
            latestExtensionTamperAlerts = []
            lastExtensionWatchdogAt = nil
            return
        }
        if let last = lastExtensionWatchdogAt, now.timeIntervalSince(last) < 2.0 {
            return
        }
        guard let consoleUser = consoleUserProvider() else {
            return
        }
        lastExtensionWatchdogAt = now
        let consoleHomeURL = URL(fileURLWithPath: "/Users/\(consoleUser.username)", isDirectory: true)
        let watchdogOutcome = extensionWatchdog.evaluate(
            runningProcesses: runningSnapshot,
            config: engine.configuration,
            consoleHomeURL: consoleHomeURL,
            at: now
        )
        latestExtensionTamperAlerts = watchdogOutcome.activeAlerts

        if !watchdogOutcome.browsersToTerminate.isEmpty {
            var terminatedAny = false
            for entry in watchdogOutcome.browsersToTerminate {
                var closedAnyPID = false
                for pid in entry.pids {
                    let closed = await coordinator.terminateImmediatelyIfPermitted(
                        pid: pid,
                        config: engine.configuration,
                        forceKill: false
                    )
                    if closed {
                        closedAnyPID = true
                    }
                }
                if closedAnyPID {
                    terminatedAny = true
                    let message = "Closed \(entry.alert.browserDisplayName): forced extension '\(entry.alert.extensionDisplayName)' was disabled or removed in profile '\(entry.alert.profileName)'"
                    engine.recordBlockedEvent(
                        BlockedEventRecord(
                            timestamp: now,
                            kind: .tamperAttempt,
                            target: "\(entry.alert.browserDisplayName) (Extension Tamper Watchdog)",
                            reason: message,
                            bundleIdentifier: nil,
                            displayName: entry.alert.browserDisplayName,
                            isBrowserOrWebEngine: true,
                            canApproveFromQuarantine: false
                        )
                    )
                    engine.recordEnforcementEvent(
                        summary: message,
                        kind: .tamperDefended,
                        at: now
                    )
                }
            }
            if terminatedAny {
                try? persistCurrentState()
            }
        }
    }

    private func recordProcessEnforcementOutcome(_ outcome: ProcessEnforcementOutcome, at now: Date) {
        if !outcome.terminatedEvents.isEmpty || !outcome.dryRunAuditEvents.isEmpty {
            for ev in outcome.terminatedEvents {
                let layer: String = {
                    if ev.isTamperEvent { return "tamper_defense" }
                    switch ev.reasonTag {
                    case "New-App Guard": return "new_app_guard"
                    case "Unapproved Embedded Web Engine": return "new_app_guard"
                    case "24/7 App Block": return "app_block"
                    case "Focus App Block": return "focus_block"
                    case "Process Keyword Filter": return "process_keyword"
                    default:
                        if ev.reasonTag.contains("Settings Extension") { return "settings_lock" }
                        if ev.reasonTag.contains("Browser") { return "browser_hardening" }
                        return "app_block"
                    }
                }()
                let reasonText: String
                if ev.isTamperEvent {
                    reasonText = "\(ev.reasonTag) — not individually approvable from App Inbox."
                } else if ev.reasonTag == "New-App Guard" {
                    reasonText = "Unapproved app closed — open App Blocker to allow it."
                } else if ev.reasonTag == "Unapproved Embedded Web Engine" {
                    reasonText = "Unapproved embedded web-engine app closed — open App Blocker to allow it."
                } else {
                    reasonText = "Closed by \(ev.reasonTag)."
                }
                engine.recordBlockedEvent(
                    BlockedEventRecord(
                        timestamp: now,
                        kind: ev.isTamperEvent ? .tamperAttempt : .processTerminated,
                        target: ev.displayName,
                        reason: reasonText,
                        bundleIdentifier: ev.verifiedIdentifier,
                        displayName: ev.displayName,
                        executablePath: ev.executablePath,
                        isBrowserOrWebEngine: ev.isBrowserOrWebEngine,
                        canApproveFromQuarantine: ev.canApproveFromQuarantine,
                        ancestryChain: ev.ancestryChain,
                        blockerLayer: layer
                    )
                )
                engine.recordInboxEntry(buildInboxEntry(from: ev, reasonText: reasonText, at: now), at: now)
                let chainSuffix = ev.ancestryChain.map { " via \($0)" } ?? ""
                engine.recordEnforcementEvent(
                    summary: "Blocked '\(ev.displayName)' (\(ev.reasonTag))\(chainSuffix)",
                    kind: ev.isTamperEvent ? .tamperDefended : .appliedImmediately,
                    at: now
                )
            }
            for ev in outcome.dryRunAuditEvents {
                let reasonText = "Would block '\(ev.displayName)' under Smart Quarantine (currently in Audit Learning)."
                engine.recordInboxEntry(buildInboxEntry(from: ev, reasonText: reasonText, at: now), at: now)
                engine.recordEnforcementEvent(
                    summary: "Audit Learning observed '\(ev.displayName)' (not blocked — open App Blocker to allow)",
                    kind: .appliedImmediately,
                    at: now
                )
            }
            try? persistCurrentState()
        } else if !outcome.terminatedDescriptions.isEmpty {
            for desc in outcome.terminatedDescriptions {
                let isTamperEvent = desc.contains("(Anti-Tamper Shield)")
                    || desc.contains("(VPN & Proxy Bypass Shield)")
                    || desc.contains("(Locked Settings Extension:")
                engine.recordBlockedEvent(
                    BlockedEventRecord(
                        timestamp: now,
                        kind: isTamperEvent ? .tamperAttempt : .processTerminated,
                        target: desc,
                        reason: isTamperEvent
                            ? "Anti-tamper shield terminated bypass or tamper tool"
                            : "Process enforcement terminated matching target"
                    )
                )
                engine.recordEnforcementEvent(
                    summary: "Blocked \(desc)",
                    kind: isTamperEvent ? .tamperDefended : .appliedImmediately,
                    at: now
                )
            }
            try? persistCurrentState()
        }
    }

    private func checkClockTamperAndPrune() -> Date {
        let reading = clockReader()
        let previousBootID = engine.monotonicClockAnchor?.bootSessionID
        let skew = engine.defendClockTamper(
            wallNow: reading.wallNow,
            continuousSeconds: reading.continuousSeconds,
            bootSessionID: reading.bootSessionID
        )
        let expired = engine.pruneExpiredPendingChanges(at: reading.wallNow)
        if previousBootID != reading.bootSessionID || skew != nil || !expired.isEmpty {
            try? persistCurrentState()
        }
        if engine.monotonicClockAnchor?.pendingOnlineClockVerification == true {
            scheduleOnlineClockVerificationIfNeeded()
        }
        return reading.wallNow
    }

    private func scheduleOnlineClockVerificationIfNeeded() {
        let uptime = ProcessInfo.processInfo.systemUptime
        if let last = lastOnlineClockProbeUptime, (uptime - last) < 60 {
            return
        }
        guard onlineClockProbeTask == nil else { return }
        lastOnlineClockProbeUptime = uptime
        let wallAtDispatch = clockReader().wallNow
        onlineClockProbeTask = Task { [weak self] in
            let result = await OnlineClockVerifier.probe(localWallNow: wallAtDispatch)
            await self?.handleOnlineClockVerificationResult(result)
        }
    }

    private func handleOnlineClockVerificationResult(_ result: OnlineClockVerificationResult) {
        onlineClockProbeTask = nil
        guard result.verified, let consensusUtc = result.consensusUtc else { return }
        let now = clockReader().wallNow
        _ = engine.applyOnlineClockVerification(consensusUtc: consensusUtc, localWallNow: now)
        try? persistCurrentState()
    }

    public func handle(_ request: DaemonRequest) async -> DaemonResponse {
        if case .ping = request {
            return .pong(version: Self.version)
        }
        let now = checkClockTamperAndPrune()

        switch request {
        case .ping:
            return .pong(version: Self.version)

        case .getSnapshot:
            return .snapshot(await makeSnapshotAsync(at: now, installedProfiles: currentInstalledProfilesFailClosed(force: true)))

        case let .submitAction(dto):
            do {
                var action = dto.policyAction
                if case let .setNewAppGuardMode(mode, _) = action,
                   mode != .off,
                   engine.configuration.appBlocker.newAppGuardMode == .off
                {
                    let scanned = installedAppScanner()
                    action = .setNewAppGuardMode(mode, baselineApprovedApps: scanned)
                } else if case let .setAppProtectionMode(mode, _) = action,
                          mode != .off,
                          engine.configuration.appBlocker.effectiveProtectionMode == .off
                {
                    let scanned = installedAppScanner()
                    action = .setAppProtectionMode(mode, baselineApprovedApps: scanned)
                } else if case let .requestInstallWindow(durationMinutes, _) = action {
                    let scanned = installedAppScanner()
                    action = .requestInstallWindow(durationMinutes: durationMinutes, baselineBundleIDs: scanned)
                } else if case .endInstallWindowEarly = action,
                          engine.configuration.appBlocker.activeInstallWindow.activeUntil != nil
                {
                    let baseline = engine.configuration.appBlocker.activeInstallWindow.baselineBundleIDsAtStart
                    let newlyInstalled = AppBundleInspector.scanInstalledSignedAppsInApplications()
                        .filter { !baseline.contains($0.identifier) }
                    let added = engine.completeInstallWindow(newlyInstalledApps: newlyInstalled, at: now)
                    try persistCurrentState()
                    scheduleAsyncReconcile()
                    return .actionApplied(
                        message: "Closed Install New App Window; registered \(added) newly installed signed app(s).",
                        snapshot: makeSnapshot(at: now)
                    )
                }

                let outcome = try engine.submit(action, at: now)
                lastInstalledProfilesCheckUptime = nil
                lastForcedExtensionStatusCheckAt = nil
                try persistCurrentState()
                let needsImmediateRemoteSync: Bool
                switch (outcome, action) {
                case (.appliedImmediately, .setRemoteListsBaseURL),
                     (.appliedImmediately, .addCustomBlocklistSubscription),
                     (.appliedImmediately, .setCustomBlocklistSubscriptionEnabled(_, enabled: true)),
                     (.appliedImmediately, .setCommunityBlocklistFeed(_, enabled: true)),
                     (.appliedImmediately, .setBlockVPNDatacenterIPRanges(true)):
                    needsImmediateRemoteSync = true
                default:
                    needsImmediateRemoteSync = false
                }
                let isImmediateResourceAction: Bool
                switch (outcome, action) {
                case (.appliedImmediately, .protectApp),
                     (.appliedImmediately, .unprotectApp),
                     (.appliedImmediately, .requestProtectedAppUpdateWindow),
                     (.appliedImmediately, .endProtectedAppUpdateWindow),
                     (.appliedImmediately, .protectFolder),
                     (.appliedImmediately, .unprotectFolder):
                    isImmediateResourceAction = true
                default:
                    isImmediateResourceAction = false
                }
                if isImmediateResourceAction {
                    await syncResourceProtectorImmediately(forceReapply: true, at: now)
                }
                scheduleAsyncReconcile(forceRemoteSync: needsImmediateRemoteSync)

                switch outcome {
                case let .appliedImmediately(entry):
                    return .actionApplied(message: entry.summary, snapshot: makeSnapshot(at: now))
                case let .queuedPending(change):
                    if change.mutation == .authorizeUninstall {
                        dispatchWitnessEvent(.uninstallRequested, summary: change.mutation.summary, at: now)
                    } else {
                        dispatchWitnessEvent(.cooldownRequested, summary: change.mutation.summary, at: now)
                    }
                    return .actionQueued(change, snapshot: makeSnapshot(at: now))
                case .noOp:
                    return .noOp(snapshot: makeSnapshot(at: now))
                }
            } catch {
                try? persistCurrentState()
                return .error(message: error.localizedDescription)
            }

        case let .confirmPendingChange(id):
            do {
                let entry = try engine.confirmPendingChange(id: id, at: now)
                try persistCurrentState()
                await syncResourceProtectorImmediately(forceReapply: false, at: now)
                scheduleAsyncReconcile()
                return .actionApplied(message: entry.summary, snapshot: makeSnapshot(at: now))
            } catch {
                try? persistCurrentState()
                return .error(message: error.localizedDescription)
            }

        case let .overridePendingChange(id, passcode):
            do {
                let entry = try engine.overridePendingChange(id: id, passcode: passcode, at: now)
                try persistCurrentState()
                dispatchWitnessEvent(.overrideUsed, summary: entry.summary, at: now)
                await syncResourceProtectorImmediately(forceReapply: false, at: now)
                scheduleAsyncReconcile()
                return .actionApplied(message: entry.summary, snapshot: makeSnapshot(at: now))
            } catch {
                try? persistCurrentState()
                return .error(message: error.localizedDescription)
            }

        case let .overridePendingChangeWithCustodianToken(id, token):
            do {
                let entry = try engine.overridePendingChangeWithCustodianToken(id: id, token: token, at: now)
                try persistCurrentState()
                dispatchWitnessEvent(.overrideUsed, summary: entry.summary, at: now)
                await syncResourceProtectorImmediately(forceReapply: false, at: now)
                scheduleAsyncReconcile()
                return .actionApplied(message: entry.summary, snapshot: makeSnapshot(at: now))
            } catch {
                try? persistCurrentState()
                return .error(message: error.localizedDescription)
            }

        case let .recordLocalReflectionNote(changeSummary, note):
            _ = engine.recordLocalReflectionNote(changeSummary: changeSummary, note: note, at: now)
            try? persistCurrentState()
            return .snapshot(makeSnapshot(at: now))

        case .sendWitnessTestPing:
            guard let url = engine.configuration.accountability.witnessWebhookURL,
                  WitnessWebhookValidator.validateHTTPSURL(url) != nil
            else {
                return .witnessTestResult(success: false, message: "Save a valid HTTPS Witness webhook URL first.")
            }
            let result = await WitnessNotifier.send(
                urlString: url,
                kind: .testPing,
                summary: "Test alert from CoreVeto (zero browsing history included).",
                at: now
            )
            return .witnessTestResult(success: result.success, message: result.message)

        case .refreshHardwareBootStatus:
            latestHardwareBootStatus = bootStatusInspector.inspect(at: now)
            return .snapshot(await makeSnapshotAsync(at: now))

        case let .exportMDMRestrictionsProfile(blockErase):
            do {
                let data = try MobileConfigGenerator.generateMDMRestrictionsProfileData(
                    blockEraseAllContentAndSettings: blockErase,
                    disallowRemoval: true
                )
                return .mobileConfigExported(
                    MobileConfigExportPayload(
                        kind: .browsers,
                        fileName: "coreveto-erase-lock-mdm.mobileconfig",
                        profileData: data,
                        hasRemovalPasscode: false,
                        note: "Upload this profile to your Partner MDM to disable Erase All Content and Settings on supervised Macs."
                    ),
                    snapshot: makeSnapshot(at: now)
                )
            } catch {
                return .error(message: error.localizedDescription)
            }

        case let .importLocalMDMAPNSCert(p12DataBase64, passphrase):
            guard let p12Data = Data(base64Encoded: p12DataBase64), !p12Data.isEmpty else {
                return .error(message: "Invalid APNs .p12 certificate data.")
            }
            do {
                let info = try APNSIdentityParser.inspect(p12Data: p12Data, passphrase: passphrase, runner: agentRunner)
                try recoveryLockVault.saveAPNSP12(p12Data)
                var vault = recoveryLockVault.load()
                vault.apnsPassphrase = passphrase
                try recoveryLockVault.save(vault, lockImmutable: engine.localSelfMDM.recoveryLockVerifiedActive == true)
                engine.updateLocalSelfMDMState {
                    $0.apnsTopic = info.topic
                    $0.apnsCertExpiresAt = info.expiresAt
                    $0.lastMDMError = nil
                }
                try persistCurrentState()
                await startLocalMDMServerIfReady()
                return .actionApplied(
                    message: "Imported APNs MDM certificate (\(info.topic)).",
                    snapshot: makeSnapshot(at: now)
                )
            } catch {
                return .error(message: error.localizedDescription)
            }

        case .exportLocalSelfMDMEnrollmentProfile:
            guard let topic = engine.localSelfMDM.apnsTopic, !topic.isEmpty else {
                return .error(message: "Import your APNs MDM push certificate (.p12) first.")
            }
            do {
                let certManager = LocalMDMCertificateManager(runner: agentRunner)
                let identity = try certManager.ensureLoopbackIdentity(in: recoveryLockVault)
                await startLocalMDMServerIfReady()
                let data = try MobileConfigGenerator.generateLocalSelfMDMEnrollmentProfileData(
                    port: engine.localSelfMDM.port,
                    apnsTopic: topic,
                    caCertificateDER: identity.caDER
                )
                return .mobileConfigExported(
                    MobileConfigExportPayload(
                        kind: .dns,
                        fileName: "coreveto-local-self-mdm.mobileconfig",
                        profileData: data,
                        hasRemovalPasscode: false,
                        note: "Install and approve as Admin in System Settings → Device Management to enroll this Mac into CoreVeto's loopback-only MDM."
                    ),
                    snapshot: makeSnapshot(at: now)
                )
            } catch {
                return .error(message: error.localizedDescription)
            }

        case .triggerLocalMDMSecurityInfoCheck:
            localMDMHandler.enqueue(LocalMDMQueuedCommand(kind: .securityInfo))
            let vault = recoveryLockVault.load()
            await dispatchAPNSWakeupIfReady(vault: vault)
            return .actionApplied(
                message: "Queued SecurityInfo check-in and sent APNs wake-up.",
                snapshot: makeSnapshot(at: now)
            )

        case let .prepareRecoveryLockCard(passphrase):
            do {
                let password = RecoveryLockCardCrypto.generateRecoveryLockPassword()
                let checkTag = RecoveryLockCardCrypto.passwordCheckTag(for: password)
                let payload = RecoveryLockCardPayload(
                    createdAt: now,
                    deviceUDID: engine.localSelfMDM.enrolledDeviceUDID,
                    recoveryLockPassword: password,
                    passwordCheckTag: checkTag
                )
                let card = try RecoveryLockCardCrypto.seal(payload: payload, passphrase: passphrase)
                let cardData = try CoreGuardCodec.makePrettyEncoder().encode(card)
                var vault = recoveryLockVault.load()
                vault.pendingPassword = password
                vault.pendingCheckTag = checkTag
                try recoveryLockVault.save(vault, lockImmutable: engine.localSelfMDM.recoveryLockVerifiedActive == true)
                engine.updateLocalSelfMDMState {
                    $0.recoveryCardVerifiedAt = nil
                    $0.recoveryCardCheckTag = nil
                }
                try persistCurrentState()
                return .recoveryLockCardPrepared(
                    cardJSON: String(decoding: cardData, as: UTF8.self),
                    checkTag: checkTag,
                    snapshot: makeSnapshot(at: now)
                )
            } catch {
                return .error(message: error.localizedDescription)
            }

        case let .verifyRecoveryLockCard(cardJSON, passphrase):
            do {
                let card = try CoreGuardCodec.makeDecoder().decode(EncryptedProfileRecoveryCard.self, from: Data(cardJSON.utf8))
                let payload = try RecoveryLockCardCrypto.open(card, passphrase: passphrase)
                let vault = recoveryLockVault.load()
                guard let expectedTag = vault.pendingCheckTag ?? vault.armedCheckTag,
                      payload.passwordCheckTag == expectedTag
                else {
                    return .error(message: "That Recovery Lock Card does not match the currently generated password.")
                }
                engine.updateLocalSelfMDMState {
                    $0.recoveryCardVerifiedAt = now
                    $0.recoveryCardCheckTag = expectedTag
                }
                try persistCurrentState()
                return .actionApplied(
                    message: "Recovery Lock Card verified (tag \(expectedTag)).",
                    snapshot: makeSnapshot(at: now)
                )
            } catch {
                return .error(message: error.localizedDescription)
            }

        case .armLocalMDMRecoveryLock:
            latestHardwareBootStatus = bootStatusInspector.inspect(at: now)
            let preFlight = LocalMDMPreFlightReport.evaluate(
                bootStatus: latestHardwareBootStatus,
                localState: engine.localSelfMDM,
                at: now
            )
            guard preFlight.canArmRecoveryLock else {
                return .error(message: "Pre-flight safety check blocked Recovery Lock arming: \(preFlight.blockingReasons.joined(separator: " "))")
            }
            var vault = recoveryLockVault.load()
            guard let password = vault.pendingPassword ?? vault.armedPassword else {
                return .error(message: "No pending Recovery Lock password found in vault. Export and verify a Recovery Lock Card first.")
            }
            vault.armedPassword = password
            vault.armedCheckTag = RecoveryLockCardCrypto.passwordCheckTag(for: password)
            try? recoveryLockVault.save(vault, lockImmutable: true)
            localMDMHandler.enqueue(LocalMDMQueuedCommand(kind: .setRecoveryLock, newPassword: password, currentPassword: nil))
            localMDMHandler.enqueue(LocalMDMQueuedCommand(kind: .securityInfo))
            await dispatchAPNSWakeupIfReady(vault: vault)
            engine.recordEnforcementEvent(summary: "Queued Apple Silicon SetRecoveryLock (all 6 safety gates passed).", at: now)
            try? persistCurrentState()
            return .actionApplied(
                message: "Queued SetRecoveryLock via Local Self-MDM (all 6 safety checks passed).",
                snapshot: makeSnapshot(at: now)
            )

        case .executeAuthorizedRecoveryLockDisarm:
            guard engine.recoveryLockDisarmAuthorizedAt != nil else {
                return .error(message: "Recovery Lock disarm is not authorized yet. Request disarm and wait out Critical cooldown (or use Custodian/Passcode override).")
            }
            let vault = recoveryLockVault.load()
            guard let currentPassword = vault.armedPassword ?? vault.pendingPassword else {
                return .error(message: "No armed Recovery Lock password found in local vault. Use your saved Recovery Lock Card.")
            }
            localMDMHandler.enqueue(LocalMDMQueuedCommand(kind: .clearRecoveryLock, currentPassword: currentPassword))
            localMDMHandler.enqueue(LocalMDMQueuedCommand(kind: .securityInfo))
            await dispatchAPNSWakeupIfReady(vault: vault)
            engine.recordEnforcementEvent(summary: "Queued authorized Apple Silicon Recovery Lock disarm.", at: now)
            try? persistCurrentState()
            return .actionApplied(
                message: "Queued Recovery Lock disarm. Waiting for SecurityInfo confirmation (RecoveryLock = false).",
                snapshot: makeSnapshot(at: now)
            )

        case let .cancelPendingChange(id):
            do {
                let entry = try engine.cancelPendingChange(id: id, at: now)
                try persistCurrentState()
                return .actionApplied(message: entry.summary, snapshot: makeSnapshot(at: now))
            } catch {
                try? persistCurrentState()
                return .error(message: error.localizedDescription)
            }

        case let .reportKeywordViolation(pid, processName, keyword, bundleIdentifier, isBrowserOrWebEngine, layer, mlProbability):
            guard let resolved = validateReportedKeyword(keyword) else {
                return .error(message: "Reported keyword is not in the active blocklist.")
            }
            recentKeywordTermPIDs = recentKeywordTermPIDs.filter { now.timeIntervalSince($0.value) <= 15 }
            let shouldForceKill = recentKeywordTermPIDs[pid].map { now.timeIntervalSince($0) <= 10 } ?? false
            let terminated = await coordinator.terminateImmediatelyIfPermitted(
                pid: pid,
                config: engine.configuration,
                forceKill: shouldForceKill
            )
            if shouldForceKill {
                recentKeywordTermPIDs.removeValue(forKey: pid)
            } else {
                recentKeywordTermPIDs[pid] = now
            }
            let effectiveLayer = (layer?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
                ? layer!
                : (keyword.lowercased().hasPrefix("smart-shield:") ? "smart_shield_proactive" : "keyword_hard")
            let probSuffix = mlProbability.map { " · Context \(Int(round(max(0, min(1, $0)) * 100)))%" } ?? ""
            let verb = terminated ? "Closed" : "Detected in"
            let summary = "\(verb) '\(processName)' — \(resolved.displayRule)\(probSuffix)"
            let normalizedBundleID = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            engine.recordEnforcementEvent(summary: summary, at: now)
            engine.recordBlockedEvent(
                BlockedEventRecord(
                    timestamp: now,
                    kind: .keywordMatch,
                    target: resolved.target,
                    reason: "\(verb) '\(processName)'\(probSuffix)",
                    bundleIdentifier: (normalizedBundleID?.isEmpty == false ? normalizedBundleID : nil),
                    displayName: processName,
                    isBrowserOrWebEngine: isBrowserOrWebEngine,
                    blockerLayer: effectiveLayer,
                    mlProbability: mlProbability
                )
            )
            try? persistCurrentState()
            return .actionApplied(message: summary, snapshot: makeSnapshot(at: now))

        case let .reportBrowserKeywordRedirected(pid, processName, keyword, actionDescription, bundleIdentifier, isBrowserOrWebEngine, layer, mlProbability):
            guard let resolved = validateReportedKeyword(keyword) else {
                return .error(message: "Reported keyword is not in the active blocklist.")
            }
            let rawAction = actionDescription.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanAction = rawAction.isEmpty ? "Redirected tab to about:blank" : rawAction
            let effectiveLayer = (layer?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
                ? layer!
                : (keyword.lowercased().hasPrefix("smart-shield:") ? "smart_shield_proactive" : "keyword_hard")
            let probSuffix = mlProbability.map { " · Context \(Int(round(max(0, min(1, $0)) * 100)))%" } ?? ""
            let summary = "\(cleanAction) in '\(processName)' (PID \(pid)) — \(resolved.displayRule)\(probSuffix)"
            let normalizedBundleID = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            engine.recordEnforcementEvent(summary: summary, at: now)
            engine.recordBlockedEvent(
                BlockedEventRecord(
                    timestamp: now,
                    kind: .keywordMatch,
                    target: resolved.target,
                    reason: "\(processName): \(cleanAction)\(probSuffix)",
                    bundleIdentifier: (normalizedBundleID?.isEmpty == false ? normalizedBundleID : nil),
                    displayName: processName,
                    isBrowserOrWebEngine: isBrowserOrWebEngine,
                    blockerLayer: effectiveLayer,
                    mlProbability: mlProbability
                )
            )
            try? persistCurrentState()
            return .actionApplied(message: summary, snapshot: makeSnapshot(at: now))

        case let .reportSettingsTamperViolation(pid, paneName):
            let cleanPane = paneName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleanPane.isEmpty else {
                return .noOp(snapshot: makeSnapshot(at: now))
            }
            let lowerPane = cleanPane.lowercased()
            let isTerminalTamper = lowerPane.contains("terminal tamper")
            guard engine.configuration.hasActiveRestrictions,
                  engine.configuration.shields.protectSensitiveSettingsPanesWhenLocked
                    || (isTerminalTamper && engine.configuration.shields.daemonProtectionEnabled)
            else {
                return .error(message: "System Settings pane tamper protection is disabled.")
            }
            let isProfilePane = lowerPane.contains("profile") || lowerPane.contains("device management")
            if isProfilePane && (engine.isProfileRemovalAuthorized(at: now) || currentInstalledProfilesFailClosed(force: true).isEmpty) {
                return .noOp(snapshot: makeSnapshot(at: now))
            }
            let hasFDA = refreshFullDiskAccessStatus(at: now, force: true)
            let isAccessibilityPane = lowerPane.contains("accessibility")
            let isRecoverablePrivacyPane = !isAccessibilityPane && (
                lowerPane.contains("full disk access")
                    || lowerPane.contains("app management")
                    || lowerPane.contains("privacy & security")
            )
            if isRecoverablePrivacyPane && (!hasFDA || !latestResourceProtectorErrors.isEmpty) {
                return .noOp(snapshot: makeSnapshot(at: now))
            }
            let terminated = await coordinator.terminateImmediatelyIfPermitted(pid: pid, config: engine.configuration)
            let summary = terminated
                ? "Closed System Settings (PID \(pid)) to protect locked '\(cleanPane)' pane"
                : "Detected access attempt to locked System Settings pane '\(cleanPane)' (PID \(pid))"
            engine.recordEnforcementEvent(summary: summary, at: now)
            engine.recordBlockedEvent(
                BlockedEventRecord(
                    timestamp: now,
                    kind: .tamperAttempt,
                    target: cleanPane,
                    reason: "Protected System Settings pane blocked (PID \(pid))"
                )
            )
            try? persistCurrentState()
            return .actionApplied(message: summary, snapshot: makeSnapshot(at: now))

        case let .reportSafariURLViolation(_, urlString, reason):
            guard engine.configuration.hasActiveRestrictions,
                  engine.configuration.browserHardening.allowSafari
            else {
                return .error(message: "Safari URL guard is inactive.")
            }
            let (remoteBundle, _) = remoteSyncManager.currentBundleAndStatus(for: engine.configuration.remoteLists)
            let evaluation = RuleEvaluator.evaluateSafariURL(
                urlString,
                configuration: engine.configuration,
                remoteBundle: remoteBundle,
                at: now
            )
            guard evaluation.isBlocked else {
                return .error(message: "Reported Safari URL does not match any active filter rule.")
            }
            let lowerEval = evaluation.summary.lowercased()
            let safariLayer: String
            if lowerEval.contains("keyword") {
                safariLayer = "keyword_hard"
            } else if lowerEval.contains("smart shield") || lowerEval.contains("context") {
                safariLayer = "smart_shield_proactive"
            } else {
                safariLayer = "safari_url_guard"
            }
            let summary = "Blocked Safari navigation (\(evaluation.summary))"
            engine.recordEnforcementEvent(summary: summary, at: now)
            engine.recordBlockedEvent(
                BlockedEventRecord(
                    timestamp: now,
                    kind: .keywordMatch,
                    target: urlString,
                    reason: reason.isEmpty ? "Safari: \(evaluation.summary)" : reason,
                    displayName: "Safari",
                    isBrowserOrWebEngine: true,
                    blockerLayer: safariLayer
                )
            )
            try? persistCurrentState()
            return .actionApplied(message: summary, snapshot: makeSnapshot(at: now))

        case let .reportAXHeartbeat(accessibilityGranted, userIdleSeconds):
            lastAXHeartbeatAt = now
            if let userIdleSeconds, userIdleSeconds.isFinite, userIdleSeconds >= 0 {
                lastConsoleUserIdleSeconds = userIdleSeconds
            }
            let previousAX = previousAccessibilityGranted
            previousAccessibilityGranted = accessibilityGranted
            latestAccessibilityGranted = accessibilityGranted
            if previousAX == true && !accessibilityGranted && engine.configuration.hasActiveRestrictions && !engine.isUninstallAuthorized {
                engine.recordEnforcementEvent(
                    summary: "External Accessibility permission revocation detected",
                    at: now
                )
                engine.recordBlockedEvent(
                    BlockedEventRecord(
                        timestamp: now,
                        kind: .tamperAttempt,
                        target: "Accessibility",
                        reason: "macOS Accessibility permission for CoreVeto was revoked while shields were active"
                    )
                )
                try? persistCurrentState()
            }
            return .noOp(snapshot: makeSnapshot(at: now))

        case let .reportExtensionHeartbeat(extensionID, extensionVersion, dnrRuleCount, incognitoAllowed, policyDigest):
            let cleanID = extensionID.trimmingCharacters(in: .whitespacesAndNewlines)
            if !cleanID.isEmpty {
                lastExtensionHeartbeatByID[cleanID] = now
                lastExtensionHeartbeatMetaByID[cleanID] = (
                    version: extensionVersion,
                    dnrRuleCount: dnrRuleCount,
                    incognitoAllowed: incognitoAllowed,
                    digest: policyDigest
                )
            }
            return .extensionHeartbeatAck(version: CoreGuardPaths.daemonVersion, policyRevision: policyRevision)

        case let .recordExtensionBorderlineAllow(url, _, ttlSeconds):
            if let key = Self.normalizeBorderlineAllowURL(url) {
                let clamped = max(30, min(600, ttlSeconds))
                extensionBorderlineAllows[key] = now.addingTimeInterval(TimeInterval(clamped))
                _ = prunedExtensionBorderlineAllows(at: now)
            }
            return .pong(version: CoreGuardPaths.daemonVersion)

        case let .reportExtensionBlockEvent(action, reason, url, layer, matched, mlProbability, signals):
            recentExtensionBlockEventKeys = recentExtensionBlockEventKeys.filter { now.timeIntervalSince($0.value) <= 5.0 }
            let dedupeKey = "\(url)|\(reason)"
            if recentExtensionBlockEventKeys[dedupeKey] != nil {
                return .pong(version: CoreGuardPaths.daemonVersion)
            }
            if recentExtensionBlockEventKeys.count >= 64 {
                recentExtensionBlockEventKeys.removeAll(keepingCapacity: true)
            }
            recentExtensionBlockEventKeys[dedupeKey] = now

            let targetValue: String
            if let matched, !matched.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                targetValue = matched.trimmingCharacters(in: .whitespacesAndNewlines)
            } else if !url.isEmpty {
                targetValue = url
            } else {
                targetValue = reason
            }
            let normalizedLayer: String = {
                if let layer, !layer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    return layer.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                }
                if action == "visual-blurred" { return "visual_blur" }
                if action == "visual-blocked" { return "visual_block" }
                if action == "borderline-pause" { return "context_brain" }
                return "keyword_hard"
            }()
            let humanLayer = BlockedEventRecord.humanizeBlockerLayer(normalizedLayer)
            var detailParts: [String] = []
            if let mlProbability {
                detailParts.append("Context \(Int(round(max(0, min(1, mlProbability)) * 100)))%")
            }
            let filteredSignals = signals.filter { !$0.hasPrefix("ml_p=") }.prefix(2)
            detailParts.append(contentsOf: filteredSignals)
            let detailSuffix = detailParts.isEmpty ? "" : " · \(detailParts.joined(separator: " · "))"
            let cleanReason = "Browser Extension (\(humanLayer)): \(reason)\(detailSuffix)"
            let summary = "Browser Extension blocked '\(targetValue)' (\(humanLayer)\(detailSuffix))"
            engine.recordEnforcementEvent(summary: summary, at: now)
            engine.recordBlockedEvent(
                BlockedEventRecord(
                    timestamp: now,
                    kind: .keywordMatch,
                    target: targetValue,
                    reason: cleanReason,
                    displayName: "Browser Extension",
                    isBrowserOrWebEngine: true,
                    blockerLayer: normalizedLayer,
                    mlProbability: mlProbability
                )
            )
            try? persistCurrentState()
            return .pong(version: CoreGuardPaths.daemonVersion)

        case let .addExtensionCosmeticSelector(host, selector):
            let cleanHost = DNSFilterEngine.normalizeHost(host)
            let cleanSelector = selector.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleanHost.isEmpty, cleanHost != "*", !cleanHost.contains("*"), cleanHost.contains(".") else {
                return .error(message: "Invalid concrete host for cosmetic selector: \(host)")
            }
            let lowerSel = cleanSelector.lowercased()
            guard !cleanSelector.isEmpty,
                  cleanSelector.count <= 500,
                  !cleanSelector.contains("{"),
                  !cleanSelector.contains("}"),
                  !cleanSelector.contains(";"),
                  !["*", "html", "body", "head", ":root"].contains(lowerSel)
            else {
                return .error(message: "Invalid CSS selector rejected by CoreGuard.")
            }
            let existingRule = engine.configuration.browserHardening.mediaRules.first {
                $0.action == .blotSelectors && DNSFilterEngine.normalizeHost($0.hostPattern) == cleanHost
            }
            var selectors = existingRule?.cssSelectors ?? []
            if !selectors.contains(cleanSelector) {
                selectors.append(cleanSelector)
            }
            let updatedRule = BrowserMediaRule(
                id: existingRule?.id ?? UUID(),
                hostPattern: cleanHost,
                action: .blotSelectors,
                cssSelectors: selectors,
                expiresAt: existingRule?.expiresAt
            )
            let action: PolicyAction = .upsertBrowserMediaRule(updatedRule)
            do {
                let outcome = try engine.submit(action, at: now)
                switch outcome {
                case let .appliedImmediately(entry):
                    try? persistCurrentState()
                    scheduleAsyncReconcile()
                    return .actionApplied(message: entry.summary, snapshot: makeSnapshot(at: now))
                case let .queuedPending(pending):
                    try? persistCurrentState()
                    return .actionQueued(pending, snapshot: makeSnapshot(at: now))
                case .noOp:
                    return .noOp(snapshot: makeSnapshot(at: now))
                }
            } catch {
                return .error(message: error.localizedDescription)
            }

        case .reportProcessLaunchCheck:
            await enforceProcessesNow()
            return .noOp(snapshot: makeSnapshot(at: now))

        case .syncRemoteBlocklistsNow:
            guard engine.configuration.remoteLists.hasActiveRestrictions else {
                return .error(message: "Enable GitLab Remote Blocklists or a Community DNS List first before syncing.")
            }
            scheduleAsyncReconcile(forceRemoteSync: true)
            return .actionApplied(
                message: "Syncing active remote filter & community DNS lists...",
                snapshot: makeSnapshot(at: now)
            )

        case .getRemoteBlocklistBundle:
            let (bundle, status) = remoteSyncManager.currentBundleAndStatus(for: engine.configuration.remoteLists)
            return .remoteBlocklistBundle(bundle, snapshot: makeSnapshot(at: now, remoteStatus: status))

        case let .exportMobileConfig(kind):
            do {
                let installed = currentInstalledProfilesFailClosed(force: true)
                if installed.contains(kind.profileIdentifier) && !engine.isProfileRemovalAuthorized(at: now) {
                    throw PolicyError.profileAlreadyInstalledNeedsUnlock(kind.displayName)
                }
                let removalPasscode = try lockbox.ensurePasscode(for: kind)
                let data: Data
                let note: String
                switch kind {
                case .dns:
                    let cfg = engine.configuration
                    let redditBlocked = cfg.webFilter.blockedDomains.contains(where: { SafeSearchDNSCatalog.isRedditDomain($0) })
                        || cfg.webFilter.mixedServiceBlocks.contains(where: { $0.service == .reddit && $0.scope != .appOnly })
                        || (cfg.webFilter.serviceBlocks["reddit"].map { $0 != .appOnly } ?? false)
                        || cfg.webFilter.enabledCategoryPacks.contains(.socialMedia)
                    data = try mobileConfigGenerator.generateProfileData(
                        for: cfg.dns.provider,
                        youtubeMode: cfg.browserHardening.youtubeMode,
                        allowRedditSplitDNS: !redditBlocked,
                        removalPasscode: removalPasscode
                    )
                    note = "macOS will prompt for your Mac login/Touch ID to install, and will lock removal behind CoreVeto's random removal password."
                case .browsers:
                    let (remoteBundle, _) = remoteSyncManager.currentBundleAndStatus(for: engine.configuration.remoteLists)
                    data = try mobileConfigGenerator.generateBrowserProfileData(
                        for: engine.configuration,
                        remoteBundle: remoteBundle,
                        removalPasscode: removalPasscode
                    )
                    note = "Enforces Chrome, Edge, and Brave managed policies via macOS Configuration Profiles locked with a CoreVeto removal password."
                }
                let payload = MobileConfigExportPayload(
                    kind: kind,
                    fileName: kind.fileName,
                    profileData: data,
                    hasRemovalPasscode: true,
                    note: note
                )
                return .mobileConfigExported(payload, snapshot: makeSnapshot(at: now, installedProfiles: installed))
            } catch {
                return .error(message: error.localizedDescription)
            }

        case let .revealProfileRemovalPasscodes(overridePasscode):
            do {
                let authorizedUntil = try engine.authorizeProfileRemovalAccess(
                    overridePasscode: overridePasscode,
                    at: now
                )
                lastInstalledProfilesCheckUptime = nil
                try persistCurrentState()
                let revealed = RevealedProfilePasscodes(
                    dnsRemovalPasscode: lockbox.passcode(for: .dns),
                    browserRemovalPasscode: lockbox.passcode(for: .browsers),
                    authorizedUntil: authorizedUntil
                )
                return .profilePasscodesRevealed(revealed, snapshot: makeSnapshot(at: now))
            } catch {
                try? persistCurrentState()
                return .error(message: error.localizedDescription)
            }

        case let .importBackup(backup):
            let scanned = installedAppScanner()
            let (applied, queued) = engine.importBackup(backup, baselineApps: scanned, at: now)
            try? persistCurrentState()
            scheduleAsyncReconcile()
            let message = "Backup imported: \(applied) rule(s) applied immediately, \(queued) loosening change(s) queued under Cooldown."
            return .actionApplied(message: message, snapshot: makeSnapshot(at: now))

        case .reapplyResourceProtector:
            _ = refreshFullDiskAccessStatus(at: now, force: true)
            await syncResourceProtectorImmediately(forceReapply: true, at: now)
            scheduleAsyncReconcile()
            let errCount = latestResourceProtectorErrors.count
            let message = errCount == 0
                ? "Verified and locked all protected apps & folders."
                : "Protection re-checked with \(errCount) macOS permission error(s) — grant Full Disk Access / App Management below."
            return .actionApplied(message: message, snapshot: makeSnapshot(at: now))

        case .checkForAppUpdates:
            let status = await updateManager.checkForUpdates(currentVersion: Self.version, at: now)
            latestAppUpdateStatus = status
            return .appUpdateStatus(status)

        case .getAppUpdateStatus:
            let status = updateManager.currentStatus(currentVersion: Self.version)
            latestAppUpdateStatus = status
            return .appUpdateStatus(status)

        case .installVerifiedAppUpdate:
            let manager = DaemonLifecycleManager(environment: .production)
            let overrideHandler: (@Sendable () async throws -> ReleaseManifest)?
            if let handler = updateInstallHandler {
                overrideHandler = { try await handler(false) }
            } else {
                overrideHandler = nil
            }
            let watcher = fileTamperWatcher
            let status = updateManager.startAsyncVerifiedUpdateInstall(
                lifecycle: manager,
                currentVersion: Self.version,
                overrideHandler: overrideHandler,
                onInstallLifecycle: { active in
                    if active {
                        watcher?.beginInternalWrite()
                    } else {
                        watcher?.endInternalWrite(coolOffSeconds: 2.0)
                    }
                },
                onInstalled: { manifest in
                    await self.recordVerifiedUpdateInstalled(version: manifest.version)
                }
            )
            latestAppUpdateStatus = status
            return .appUpdateStatus(status)

        case .rearmBootCircuitBreaker:
            engine.rearmBootCircuitBreaker(at: now)
            await bootCircuitBreaker.resetTracking()
            try? persistCurrentState()
            scheduleAsyncReconcile()
            return .actionApplied(
                message: "Boot Health Circuit Breaker re-armed. Tier-6 enforcement restored.",
                snapshot: await makeSnapshotAsync(at: now)
            )

        case .requestDaemonSelfRepair:
            let result = await checkAndAutoRepairDaemonIfNeeded(at: now, forceCheck: true)
            return .actionApplied(
                message: result.message,
                snapshot: await makeSnapshotAsync(at: now)
            )

        case let .reportForegroundActivity(bundleIdentifier, processName, pid, activeBrowserURL, isUserActive):
            let host = activeBrowserURL.flatMap { WebFilterPolicy.extractHost(from: $0) }
            latestForegroundActivity = ForegroundActivityState(
                bundleIdentifier: bundleIdentifier,
                processName: processName,
                pid: pid,
                activeBrowserHost: host,
                isUserActive: isUserActive,
                observedAt: now
            )
            return .ok

        case let .unlockFrozenScreenWithPasscode(passcode):
            do {
                try engine.unlockFrozenScreen(passcode: passcode, at: now)
                lastKnownFrozenScreenActive = false
                try? persistCurrentState()
                return .actionApplied(
                    message: "Frozen Screen unlocked.",
                    snapshot: await makeSnapshotAsync(at: now)
                )
            } catch {
                try? persistCurrentState()
                return .error(message: error.localizedDescription)
            }

        case let .requestSystemPowerAction(action):
            let frozenSnap = await computeFrozenScreenSnapshot(at: now)
            guard frozenSnap.isActive || engine.rawFrozenScreenDemand(at: now).active else {
                return .error(message: "Power action is only available during an active Frozen Screen lock.")
            }
            if isProductionRoot {
                switch action {
                case .sleep:
                    _ = try? agentRunner.run(executable: "/usr/bin/pmset", arguments: ["sleepnow"])
                case .restart:
                    _ = try? agentRunner.run(executable: "/sbin/shutdown", arguments: ["-r", "now"])
                }
            }
            return .ok

        case .executeUninstall:
            guard engine.isUninstallAuthorized else {
                return .error(message: "Uninstall is not authorized. Wait out the Cooldown Delay or verify your SHA-256 override passcode first.")
            }

            // Safety Interlock 4: Atomic pre-uninstall disarm — refuse uninstall while Recovery Lock is armed.
            if engine.localSelfMDM.recoveryLockVerifiedActive == true {
                let vault = recoveryLockVault.load()
                if let currentPass = vault.armedPassword ?? vault.pendingPassword, !currentPass.isEmpty {
                    localMDMHandler.enqueue(LocalMDMQueuedCommand(kind: .clearRecoveryLock, currentPassword: currentPass))
                    localMDMHandler.enqueue(LocalMDMQueuedCommand(kind: .securityInfo))
                    await dispatchAPNSWakeupIfReady(vault: vault)
                }
                return .error(message: "Apple Silicon Recovery Lock is still active. CoreVeto queued a clear command — wait for verified unlock (RecoveryLock = false) before uninstalling so your Mac is never stranded.")
            }

            let config = engine.configuration
            let coordinator = self.coordinator
            let uninstallHandler = self.uninstallHandler
            let trackedDemotedUsers = engine.demotedAdminUsers
            let trackedResourceOwnerships = engine.protectedResourceOwnerships
            let installedIDs = currentInstalledProfilesFailClosed(force: true)
            let hasRemainingProfiles = MobileConfigProfileKind.allCases.contains {
                installedIDs.contains($0.profileIdentifier)
            }
            fileTamperWatcher?.stopAll()
            try? fileFlags.setSystemImmutable(false, at: stateFileURL)
            try? fileFlags.setSystemImmutable(false, at: stateBackupFileURL)
            if hasRemainingProfiles {
                engine.recordEnforcementEvent(
                    summary: "Preserved profile lockbox during uninstall because installed CoreVeto configuration profiles remain on disk.",
                    at: now
                )
            } else {
                try? lockbox.clearAll()
            }
            let snapshot = makeSnapshot(at: now, installedProfiles: installedIDs)
            dispatchWitnessEvent(.uninstallRequested, summary: "CoreVeto uninstall execution started", at: now)
            Task {
                // Allow socket server to flush the final response frame before removing socket & booting out.
                try? await Task.sleep(for: .milliseconds(150))
                let uninstallFinishedAt = Date()
                let report = await coordinator.reconcile(
                    with: config,
                    uninstallAuthorized: true,
                    trackedDemotedUsers: trackedDemotedUsers,
                    trackedResourceOwnerships: trackedResourceOwnerships,
                    at: uninstallFinishedAt
                )
                self.applyAdminPrivilegeSyncReport(report.adminPrivilegeSync, at: uninstallFinishedAt)
                self.applyResourceProtectorSyncReport(report.resourceProtectorSync, at: uninstallFinishedAt)
                if let uninstallHandler {
                    await uninstallHandler()
                }
            }
            return .actionApplied(message: "Uninstall authorized; removing CoreVeto protection and daemon.", snapshot: snapshot)
        }
    }

    private func applyAdminPrivilegeSyncReport(_ syncResult: AdminPrivilegeSyncResult, at now: Date) {
        guard !syncResult.demotedUsers.isEmpty || !syncResult.restoredUsers.isEmpty else {
            return
        }
        engine.applyAdminPrivilegeSync(
            demoted: syncResult.demotedUsers,
            restored: syncResult.restoredUsers,
            at: now
        )
        try? persistCurrentState()
    }

    private func syncResourceProtectorImmediately(forceReapply: Bool, at now: Date = Date()) async {
        fileTamperWatcher?.beginInternalWrite()
        let result = await coordinator.syncResourceProtectionNow(
            with: engine.configuration,
            uninstallAuthorized: engine.isUninstallAuthorized,
            trackedResourceOwnerships: engine.protectedResourceOwnerships,
            forceReapply: forceReapply,
            at: now
        )
        applyResourceProtectorSyncReport(result, at: now)
        if !engine.isUninstallAuthorized {
            let watchedURLs = await coordinator.watchedSystemFileURLs(for: engine.configuration, at: now)
            fileTamperWatcher?.updateWatchedPaths(watchedURLs)
        }
        fileTamperWatcher?.endInternalWrite()
    }

    private func applyCaptivePortalReport(_ report: EnforcementReport) {
        latestCaptiveGraceActive = report.inCaptiveGrace
        latestCaptiveGraceRemainingSeconds = report.captiveGraceRemainingSeconds
        if !report.skippedPrivilegedEnforcement || !report.nativeSystemSettingsStatus.isEmpty {
            latestNativeSystemSettingsStatus = report.nativeSystemSettingsStatus
        }
    }

    private func applyResourceProtectorSyncReport(_ syncResult: ResourceProtectorSyncResult, at now: Date = Date()) {
        latestResourceProtectorErrors = syncResult.lockErrorsByPath
        let ownershipsChanged = !syncResult.addedOwnerships.isEmpty || !syncResult.restoredPaths.isEmpty
        if ownershipsChanged {
            engine.updateProtectedResourceOwnerships(
                added: syncResult.addedOwnerships,
                removedPaths: syncResult.restoredPaths
            )
        }

        var signatureChanged = false
        for event in syncResult.appSignatureEvents {
            if engine.recordProtectedAppSignatureState(
                id: event.appID,
                pinnedTeamID: event.pinnedTeamID,
                clearExpiredUpdateWindow: event.clearExpiredUpdateWindow,
                verificationWarning: event.verificationWarning,
                shouldUpdateWarning: event.shouldUpdateWarning
            ) {
                signatureChanged = true
            }
            if event.isTamperAlert {
                let detail = event.verificationWarning ?? "Protected app signature mismatch"
                engine.recordEnforcementEvent(summary: detail, at: now)
                engine.recordBlockedEvent(
                    BlockedEventRecord(
                        timestamp: now,
                        kind: .tamperAttempt,
                        target: event.displayName,
                        reason: detail
                    )
                )
                signatureChanged = true
            } else if event.clearExpiredUpdateWindow {
                engine.recordEnforcementEvent(
                    summary: "Verified signature and re-locked protected app after update window: \(event.displayName)",
                    at: now
                )
                signatureChanged = true
            }
        }

        if ownershipsChanged || signatureChanged {
            try? persistCurrentState()
        }
    }

    private func scheduleAsyncReconcile(forceRemoteSync: Bool = false) {
        let config = engine.configuration
        let uninstallAuthorized = engine.isUninstallAuthorized
        let dnsPasscode = lockbox.passcode(for: .dns)
        let browserPasscode = lockbox.passcode(for: .browsers)
        let trackedDemotedUsers = engine.demotedAdminUsers
        let trackedResourceOwnerships = engine.protectedResourceOwnerships
        let coordinator = self.coordinator
        let remoteSyncManager = self.remoteSyncManager
        let dohBypassSyncManager = self.dohBypassSyncManager
        let enableDoHBypassAutoSync = self.enableDoHBypassAutoSync
        let watcher = self.fileTamperWatcher
        let guardContext = settingsGuardContext(at: Date())
        Task {
            if config.remoteLists.hasActiveRestrictions {
                let (_, status) = remoteSyncManager.currentBundleAndStatus(for: config.remoteLists)
                let hasMissingFeed = config.remoteLists.activeFeeds.contains { status.count(for: $0) == 0 }
                if forceRemoteSync || (hasMissingFeed && !remoteSyncManager.isRetryBackoffActive(at: Date())) {
                    _ = await remoteSyncManager.syncNow(for: config.remoteLists, at: Date())
                }
            }
            let needsDoHBypassList = config.dns.blockQUICAndDoHBypassIPs || config.dns.firewallMode != .standard
            let needsVPNIPRanges = config.dns.blockVPNDatacenterIPRanges
            if enableDoHBypassAutoSync && (needsDoHBypassList || needsVPNIPRanges) && (forceRemoteSync || dohBypassSyncManager.isSyncDue(at: Date())) {
                _ = await dohBypassSyncManager.syncNow(includeVPNIPRanges: needsVPNIPRanges, at: Date())
            }
            let dynamicDoHIPs = needsDoHBypassList ? dohBypassSyncManager.currentIPs() : []
            let dynamicDoHDomains = needsDoHBypassList ? dohBypassSyncManager.currentBypassDomains() : []
            let (remoteBundle, _) = remoteSyncManager.currentBundleAndStatus(for: config.remoteLists)
            let combinedVPNIPRanges = Array(
                Set((needsVPNIPRanges ? dohBypassSyncManager.currentVPNIPRanges() : []) + remoteBundle.customBlockedIPRanges)
            ).sorted()
            watcher?.beginInternalWrite()
            let reconcileAt = Date()
            let report = await coordinator.reconcile(
                with: config,
                remoteBundle: remoteBundle,
                dynamicDoHBypassIPs: dynamicDoHIPs,
                dynamicDoHBypassDomains: dynamicDoHDomains,
                dynamicVPNIPRanges: combinedVPNIPRanges,
                uninstallAuthorized: uninstallAuthorized,
                dnsRemovalPasscode: dnsPasscode,
                browserRemovalPasscode: browserPasscode,
                trackedDemotedUsers: trackedDemotedUsers,
                trackedResourceOwnerships: trackedResourceOwnerships,
                settingsGuardContext: guardContext,
                at: reconcileAt
            )
            self.applyAdminPrivilegeSyncReport(report.adminPrivilegeSync, at: reconcileAt)
            self.applyResourceProtectorSyncReport(report.resourceProtectorSync, at: reconcileAt)
            self.applyCaptivePortalReport(report)
            self.recordProcessEnforcementOutcome(report.processOutcome, at: reconcileAt)
            if !uninstallAuthorized {
                let watchedURLs = await coordinator.watchedSystemFileURLs(for: config, at: reconcileAt)
                watcher?.updateWatchedPaths(watchedURLs)
            } else {
                watcher?.stopAll()
            }
            watcher?.endInternalWrite()
        }
    }

    private func refreshFullDiskAccessStatus(at now: Date, force: Bool = false) -> Bool {
        let uptimeNow = ProcessInfo.processInfo.systemUptime
        let minCacheSeconds = cachedFullDiskAccessGranted ? 10.0 : 5.0
        if !force,
           let lastUptime = lastFullDiskAccessCheckUptime,
           (uptimeNow - lastUptime) < minCacheSeconds
        {
            return cachedFullDiskAccessGranted
        }
        let previous = previousFullDiskAccessGranted
        let granted = fullDiskAccessProbe.hasFullDiskAccess()
        cachedFullDiskAccessGranted = granted
        previousFullDiskAccessGranted = granted
        lastFullDiskAccessCheckAt = now
        lastFullDiskAccessCheckUptime = uptimeNow
        if previous != true && granted && !latestResourceProtectorErrors.isEmpty {
            Task {
                await self.reconcileNow(forceProtectorReapply: true)
            }
        }
        if previous == true && !granted && engine.configuration.hasActiveRestrictions && !engine.isUninstallAuthorized {
            engine.recordEnforcementEvent(
                summary: "External Full Disk Access permission revocation detected",
                at: now
            )
            engine.recordBlockedEvent(
                BlockedEventRecord(
                    timestamp: now,
                    kind: .tamperAttempt,
                    target: "Full Disk Access",
                    reason: "macOS Full Disk Access for coreguardd was revoked while shields were active"
                )
            )
            try? persistCurrentState()
        }
        return granted
    }

    private func buildInboxEntry(
        from ev: TerminatedProcessEvent,
        reasonText: String,
        at now: Date
    ) -> BlockedOrQuarantinedAppEntry {
        var effectiveSigningID = ev.verifiedIdentifier
        var effectiveTeamID = ev.teamIdentifier
        var effectiveCDHash = ev.cdHashHex
        var effectiveValidSig = ev.isValidCodeSignature
        var effectiveTrustedSig = ev.isTrustedSigningAuthority
        var effectiveAdHoc = ev.isAdHocSignature

        let resolvedPath: String
        if FileManager.default.fileExists(atPath: ev.executablePath) {
            let resolved = URL(fileURLWithPath: ev.executablePath, isDirectory: false).resolvingSymlinksInPath().path
            resolvedPath = resolved.isEmpty ? ev.executablePath : resolved
            if !ev.executablePath.contains(".app/") && !effectiveValidSig {
                let details = AppBundleInspector.inspectCodeSignatureDetails(at: URL(fileURLWithPath: resolvedPath, isDirectory: false))
                if details.isValid {
                    effectiveValidSig = true
                    effectiveTrustedSig = !details.isAdHocSignature
                    effectiveAdHoc = details.isAdHocSignature
                    effectiveSigningID = details.signingIdentifier ?? effectiveSigningID
                    effectiveTeamID = details.teamIdentifier ?? effectiveTeamID
                    effectiveCDHash = details.cdHashHex ?? effectiveCDHash
                }
            }
        } else {
            resolvedPath = ev.executablePath
        }

        let installFolderRoot = AppGroupKeyBuilder.tryGetDedicatedInstallFolderRoot(for: resolvedPath)
        let canTrustFolder = installFolderRoot != nil
        let groupKey = AppGroupKeyBuilder.computeGroupKey(
            executablePath: resolvedPath,
            signingIdentifier: effectiveSigningID,
            bundleIdentifier: ev.verifiedIdentifier,
            isValidCodeSignature: effectiveValidSig,
            isTrustedSigningAuthority: effectiveTrustedSig
        )
        let requiresMegaWarning = AppGroupKeyBuilder.isMegaPublisher(
            teamIdentifier: effectiveTeamID,
            signingIdentifier: effectiveSigningID
        )
        let badge: String
        if ev.wasDryRunAudit {
            badge = "Would Block · Learning"
        } else if ev.canApproveFromQuarantine {
            badge = "Quarantined"
        } else if ev.isTamperEvent {
            badge = "Anti-Tamper Block"
        } else {
            badge = ev.reasonTag
        }

        return BlockedOrQuarantinedAppEntry(
            groupKey: groupKey,
            displayName: ev.displayName,
            reasonTag: ev.reasonTag,
            ruleBadge: badge,
            ruleExplanation: reasonText,
            wasDryRunAudit: ev.wasDryRunAudit,
            isReversibleViaAllow: ev.canApproveFromQuarantine,
            isBrowserOrWebEngine: ev.isBrowserOrWebEngine,
            deepLinkTab: ev.deepLinkTab,
            sampleExecutablePath: resolvedPath,
            helperExecutablePaths: resolvedPath != ev.executablePath ? [ev.executablePath] : [],
            parentAppGroupKey: ev.parentAppGroupKey,
            parentDisplayName: ev.parentDisplayName,
            bundleIdentifier: ev.verifiedIdentifier,
            signingIdentifier: effectiveSigningID,
            teamIdentifier: effectiveTeamID,
            cdHashHex: effectiveCDHash,
            isValidCodeSignature: effectiveValidSig,
            isTrustedSigningAuthority: effectiveTrustedSig,
            isAdHocSignature: effectiveAdHoc,
            hitCount: 1,
            firstSeenAt: now,
            lastSeenAt: now,
            readyToAllowAt: now,
            canTrustInstallFolder: canTrustFolder,
            installFolderRoot: installFolderRoot,
            requiresMegaPublisherWarning: requiresMegaWarning
        )
    }

    private func recordVerifiedUpdateInstalled(version: String) {
        let now = checkClockTamperAndPrune()
        engine.recordEnforcementEvent(
            summary: "Installed verified CoreVeto update v\(version) cleanly (TCC permissions preserved).",
            at: now
        )
        try? persistCurrentState()
    }

    private func computeFrozenScreenSnapshot(at now: Date) async -> FrozenScreenSnapshot {
        let demand = engine.rawFrozenScreenDemand(at: now)
        guard demand.active else { return .inactive }
        if engine.bootCircuitBreaker.isTripped || frozenScreenCrashLoopPausedForBoot {
            return .inactive
        }
        let grace = await bootCircuitBreaker.bootGraceRemainingSeconds(at: now)
        if grace > 0 {
            return FrozenScreenSnapshot(
                isActive: false,
                reasonText: demand.reason,
                lockedUntil: demand.until,
                canEmergencyUnlockWithPasscode: engine.passcodeDigest != nil,
                bootGraceRemainingSeconds: grace
            )
        }
        return FrozenScreenSnapshot(
            isActive: true,
            reasonText: demand.reason,
            lockedUntil: demand.until,
            canEmergencyUnlockWithPasscode: engine.passcodeDigest != nil,
            bootGraceRemainingSeconds: nil
        )
    }

    /// Returns `true` only when the bundled daemon differs from the installed binary AND has a strictly newer semantic version.
    /// Prevents infinite self-repair restart loops when `Info.plist` and compiled `CoreGuardPaths.daemonVersion` ever drift apart.
    public static func shouldAutoRepairDaemonBinary(
        installedSHA256: String?,
        bundledSHA256: String?,
        currentVersion: String,
        bundledVersion: String?
    ) -> Bool {
        if let inst = installedSHA256?.lowercased(), !inst.isEmpty,
           let bund = bundledSHA256?.lowercased(), !bund.isEmpty,
           inst == bund
        {
            return false
        }
        guard let targetVerStr = bundledVersion,
              let targetVer = SemanticVersion(targetVerStr),
              let currentVer = SemanticVersion(currentVersion)
        else {
            return false
        }
        return targetVer > currentVer
    }

    private static func readExecutableCompiledVersion(at binaryURL: URL) -> String? {
        let proc = Process()
        proc.executableURL = binaryURL
        proc.arguments = ["--version"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        let done = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in done.signal() }
        do {
            try proc.run()
        } catch {
            return nil
        }
        if done.wait(timeout: .now() + 2.0) == .timedOut {
            proc.terminate()
            return nil
        }
        guard proc.terminationStatus == 0 else { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let raw = String(data: data, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              SemanticVersion(raw) != nil
        else {
            return nil
        }
        return raw
    }

    /// Root-daemon self-healing for upgrades: restarts cleanly when the on-disk binary changed,
    /// or syncs a verified newer bundled `coreguardd` from `/Applications/CoreGuardApp.app` without Touch ID.
    /// Strictly refuses unverified/ad-hoc overwrites while anti-tamper shields are locked.
    public func checkAndAutoRepairDaemonIfNeeded(
        at now: Date = Date(),
        forceCheck: Bool = false
    ) async -> (repaired: Bool, message: String) {
        if !forceCheck, let last = lastAutoRepairCheckAt, now.timeIntervalSince(last) < 60 {
            return (false, "Auto-repair check skipped (recently checked).")
        }
        lastAutoRepairCheckAt = now

        guard isProductionRoot else {
            return (false, "Auto-repair is active only when running as root system daemon.")
        }

        let installedDaemonURL = URL(fileURLWithPath: CoreGuardPaths.daemonBinaryPath)
        let onDiskDetails = AppBundleInspector.inspectCodeSignatureDetails(at: installedDaemonURL)
        let onDiskSummary = AppBundleInspector.readSigningIdentitySummary(at: installedDaemonURL)
        if let runningCD = runningExecutableCDHashHex,
           let diskCD = onDiskDetails.cdHashHex,
           runningCD != diskCD,
           !onDiskDetails.isAdHocSignature
        {
            guard lastRestartRequestedDiskCDHash != diskCD else {
                return (false, "Restart already queued for upgraded background service binary.")
            }
            lastRestartRequestedDiskCDHash = diskCD
            fileTamperWatcher?.stopAll()
            markIntentionalRestartAndTrigger(
                summary: "Auto-repaired background service: restarting to load upgraded daemon binary.",
                at: now
            )
            return (true, "Restarting background service to load the upgraded binary.")
        }

        let appURL = URL(fileURLWithPath: CoreGuardPaths.installedAppPath)
        let bundledDaemonURL = appURL.appendingPathComponent("Contents/Helpers/coreguardd", isDirectory: false)
        let fm = FileManager.default
        guard fm.isExecutableFile(atPath: bundledDaemonURL.path) else {
            return (false, "Background service is up to date.")
        }

        let infoPlistURL = appURL.appendingPathComponent("Contents/Info.plist", isDirectory: false)
        let plistVersion: String? = {
            guard let data = try? Data(contentsOf: infoPlistURL),
                  let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
            else { return nil }
            return dict["CFBundleShortVersionString"] as? String
        }()
        // Prefer the helper binary's own compiled --version so Info.plist drift can never trigger a restart loop.
        let compiledBinaryVersion = Self.readExecutableCompiledVersion(at: bundledDaemonURL)
        let bundledVersion = compiledBinaryVersion ?? plistVersion

        let installedSHA = try? ReleaseSignatureVerifier.sha256Hex(ofFileAt: installedDaemonURL)
        let bundledSHA = try? ReleaseSignatureVerifier.sha256Hex(ofFileAt: bundledDaemonURL)
        guard let targetVerStr = bundledVersion,
              Self.shouldAutoRepairDaemonBinary(
                  installedSHA256: installedSHA,
                  bundledSHA256: bundledSHA,
                  currentVersion: Self.version,
                  bundledVersion: targetVerStr
              )
        else {
            return (false, "Background service (\(Self.version)) is already up to date.")
        }

        let isLocked = engine.configuration.shields.daemonProtectionEnabled
            && engine.configuration.hasActiveRestrictions
            && !engine.isUninstallAuthorized
        if isLocked {
            let bundledSig = AppBundleInspector.readSigningIdentitySummary(at: bundledDaemonURL)
            let matchesTeam = onDiskSummary.teamIdentifier != nil && onDiskSummary.teamIdentifier == bundledSig.teamIdentifier
            let matchesLeaf = onDiskSummary.leafCertificateSHA256Hex != nil && onDiskSummary.leafCertificateSHA256Hex == bundledSig.leafCertificateSHA256Hex
            guard matchesTeam || matchesLeaf else {
                return (
                    false,
                    "Refused automatic upgrade while CoreVeto shields are locked: incoming CoreGuardApp (\(targetVerStr)) signing identity does not match installed daemon."
                )
            }
        }

        do {
            let manager = DaemonLifecycleManager(environment: .production)
            fileTamperWatcher?.beginInternalWrite()
            defer { fileTamperWatcher?.endInternalWrite(coolOffSeconds: 2.0) }
            try manager.install(from: bundledDaemonURL, skipSelfBootout: true)
            fileTamperWatcher?.stopAll()
            markIntentionalRestartAndTrigger(
                summary: "Auto-repaired background service to v\(targetVerStr) matching CoreGuardApp.",
                at: now
            )
            return (true, "Upgraded background service to v\(targetVerStr) automatically; restarting.")
        } catch {
            return (false, "Automatic service repair declined: \(error.localizedDescription)")
        }
    }

    private func markIntentionalRestartAndTrigger(summary: String, at now: Date) {
        if isProductionRoot {
            DaemonLifecycleManager.writeIntentionalRestartMarker(in: stateDirectoryURL, at: now)
        }
        engine.markIntentionalRestart(at: now)
        engine.recordEnforcementEvent(summary: summary, at: now)
        try? persistCurrentState()
        restartDaemonHandler?()
    }

    private func validateReportedKeyword(_ rawKeyword: String) -> (target: String, displayRule: String)? {
        let normalizedKeyword = rawKeyword.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let (remoteBundle, _) = remoteSyncManager.currentBundleAndStatus(for: engine.configuration.remoteLists)
        let matchesLocal = engine.configuration.webFilter.blockedKeywords.contains(normalizedKeyword)
        let matchesRemote = remoteBundle.keywords.contains(normalizedKeyword)
        let matchesStrictTopic = engine.configuration.webFilter.contextBrainEnabled
            && engine.configuration.webFilter.brainStrictTopics.contains(normalizedKeyword)
        let matchesSmartShield = engine.configuration.webFilter.contextBrainEnabled
            && (normalizedKeyword == "smart-shield:explicit-content"
                || normalizedKeyword == "smart-shield:sensitive-search"
                || normalizedKeyword == "smart-shield:strict-topic"
                || normalizedKeyword == "smart-shield:unsafe-content")
        guard matchesLocal || matchesRemote || matchesStrictTopic || matchesSmartShield else {
            return nil
        }
        let displayRule = matchesSmartShield
            ? normalizedKeyword.replacingOccurrences(of: "smart-shield:", with: "Smart Shield (").replacingOccurrences(of: "-", with: " ") + ")"
            : "matched keyword '\(normalizedKeyword)'"
        return (target: matchesSmartShield ? displayRule : normalizedKeyword, displayRule: displayRule)
    }

    private func makeSnapshotAsync(
        at now: Date,
        installedProfiles: Set<String>? = nil,
        remoteStatus: RemoteBlocklistStatus? = nil
    ) async -> DaemonSnapshot {
        let frozenSnap = await computeFrozenScreenSnapshot(at: now)
        let installed = installedProfiles ?? currentInstalledProfilesFailClosed()
        let resolvedRemoteStatus = remoteStatus ?? remoteSyncManager.currentBundleAndStatus(for: engine.configuration.remoteLists).status
        let hasFDA = refreshFullDiskAccessStatus(at: now)
        let liveAppUpdate = latestAppUpdateStatus != nil ? updateManager.currentStatus(currentVersion: Self.version) : nil
        return DaemonSnapshot(
            daemonVersion: Self.version,
            pid: getpid(),
            isRunningAsRoot: geteuid() == 0,
            serverTimestamp: now,
            engine: engine,
            installedProfileIdentifiers: installed,
            dnsProfileRemovalPasscodeConfigured: lockbox.passcode(for: .dns) != nil,
            browserProfileRemovalPasscodeConfigured: lockbox.passcode(for: .browsers) != nil,
            remoteListsStatus: resolvedRemoteStatus,
            resourceProtectorErrors: latestResourceProtectorErrors,
            daemonHasFullDiskAccess: hasFDA,
            captivePortalGraceActive: latestCaptiveGraceActive,
            captivePortalGraceRemainingSeconds: latestCaptiveGraceRemainingSeconds,
            nativeSystemSettingsStatus: latestNativeSystemSettingsStatus,
            frozenScreen: frozenSnap,
            extensionTamperAlerts: latestExtensionTamperAlerts,
            hardwareBootStatus: latestHardwareBootStatus,
            availableAppUpdate: liveAppUpdate,
            forcedExtensionStatuses: latestForcedExtensionStatuses,
            recentlyDismissedInboxApps: engine.recentlyDismissedInboxApps,
            extensionBorderlineAllows: prunedExtensionBorderlineAllows(at: now)
        )
    }

    private func makeSnapshot(
        at now: Date,
        installedProfiles: Set<String>? = nil,
        remoteStatus: RemoteBlocklistStatus? = nil
    ) -> DaemonSnapshot {
        let installed = installedProfiles ?? currentInstalledProfilesFailClosed()
        let resolvedRemoteStatus = remoteStatus ?? remoteSyncManager.currentBundleAndStatus(for: engine.configuration.remoteLists).status
        let hasFDA = refreshFullDiskAccessStatus(at: now)
        let demand = engine.rawFrozenScreenDemand(at: now)
        let syncFrozen = FrozenScreenSnapshot(
            isActive: demand.active && !engine.bootCircuitBreaker.isTripped && !frozenScreenCrashLoopPausedForBoot && lastKnownFrozenScreenActive,
            reasonText: demand.reason,
            lockedUntil: demand.until,
            canEmergencyUnlockWithPasscode: engine.passcodeDigest != nil,
            bootGraceRemainingSeconds: nil
        )
        let liveAppUpdate = latestAppUpdateStatus != nil ? updateManager.currentStatus(currentVersion: Self.version) : nil
        return DaemonSnapshot(
            daemonVersion: Self.version,
            pid: getpid(),
            isRunningAsRoot: geteuid() == 0,
            serverTimestamp: now,
            engine: engine,
            installedProfileIdentifiers: installed,
            dnsProfileRemovalPasscodeConfigured: lockbox.passcode(for: .dns) != nil,
            browserProfileRemovalPasscodeConfigured: lockbox.passcode(for: .browsers) != nil,
            remoteListsStatus: resolvedRemoteStatus,
            resourceProtectorErrors: latestResourceProtectorErrors,
            daemonHasFullDiskAccess: hasFDA,
            captivePortalGraceActive: latestCaptiveGraceActive,
            captivePortalGraceRemainingSeconds: latestCaptiveGraceRemainingSeconds,
            nativeSystemSettingsStatus: latestNativeSystemSettingsStatus,
            frozenScreen: syncFrozen,
            extensionTamperAlerts: latestExtensionTamperAlerts,
            hardwareBootStatus: latestHardwareBootStatus,
            availableAppUpdate: liveAppUpdate,
            forcedExtensionStatuses: latestForcedExtensionStatuses,
            recentlyDismissedInboxApps: engine.recentlyDismissedInboxApps,
            extensionBorderlineAllows: prunedExtensionBorderlineAllows(at: now)
        )
    }

    /// Reads and immediately deletes the root-owned intentional-restart marker written by `DaemonLifecycleManager`.
    /// Returns `true` when the marker timestamp is within `windowSeconds` of `now`.
    public static func consumeIntentionalRestartMarker(
        in stateDirURL: URL,
        at now: Date = Date(),
        windowSeconds: TimeInterval = 90
    ) -> Bool {
        let markerURL = stateDirURL.appendingPathComponent(DaemonLifecycleManager.intentionalRestartMarkerFilename, isDirectory: false)
        let fm = FileManager.default
        guard fm.fileExists(atPath: markerURL.path) else { return false }
        let raw = try? String(contentsOf: markerURL, encoding: .utf8)
        try? fm.removeItem(at: markerURL)
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              let ts = TimeInterval(trimmed)
        else {
            return false
        }
        let delta = now.timeIntervalSince1970 - ts
        return delta >= -5 && delta <= windowSeconds
    }

    private func persistCircuitBreakerTransition(context: String) {
        do {
            try persistCurrentState()
        } catch {
            Self.logger.error("Circuit breaker persist failed (\(context, privacy: .public)): \(error.localizedDescription, privacy: .public); retrying once.")
            do {
                try persistCurrentState()
            } catch {
                Self.logger.fault("Circuit breaker persist retry FAILED (\(context, privacy: .public)): \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    private func persistCurrentState() throws {
        fileTamperWatcher?.beginInternalWrite()
        defer { fileTamperWatcher?.endInternalWrite() }
        if let prev = lastPersistedConfig, prev != engine.configuration {
            policyRevision += 1
        }
        lastPersistedConfig = engine.configuration
        let lockImmutable = engine.configuration.shields.daemonProtectionEnabled && !engine.isUninstallAuthorized
        try Self.persist(
            engine: engine,
            to: stateFileURL,
            backupURL: stateBackupFileURL,
            fileFlags: fileFlags,
            lockImmutable: lockImmutable
        )
    }

    private static func persist(
        engine: PolicyEngine,
        to fileURL: URL,
        backupURL: URL,
        fileFlags: any FileFlagControlling,
        lockImmutable: Bool
    ) throws {
        let fm = FileManager.default
        let newData = try CoreGuardCodec.makePrettyEncoder().encode(engine)

        if fm.fileExists(atPath: fileURL.path),
           let existingData = try? Data(contentsOf: fileURL),
           !existingData.isEmpty
        {
            try? fileFlags.setSystemImmutable(false, at: backupURL)
            try existingData.write(to: backupURL, options: [.atomic])
            _ = chmod(backupURL.path, 0o600)
        }

        try? fileFlags.setSystemImmutable(false, at: fileURL)
        try newData.write(to: fileURL, options: [.atomic])
        _ = chmod(fileURL.path, 0o600)

        if !fm.fileExists(atPath: backupURL.path) {
            try? fileFlags.setSystemImmutable(false, at: backupURL)
            try newData.write(to: backupURL, options: [.atomic])
            _ = chmod(backupURL.path, 0o600)
        }

        if lockImmutable {
            try? fileFlags.setSystemImmutable(true, at: fileURL)
            try? fileFlags.setSystemImmutable(true, at: backupURL)
        }
    }
}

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
    private let processController: any ProcessControlling
    private let processEnforcer: ProcessEnforcer
    private let commandRunner: any CommandExecuting
    private let writeFirefoxIfMissingBundle: Bool
    private let effectiveUIDProvider: @Sendable () -> uid_t
    private let consoleUserProvider: @Sendable () -> ConsoleUserSession?
    private let localDNSProxy: LocalDNSProxyServer?

    private struct FileStatStamp: Equatable {
        let dev: Int32
        let ino: UInt64
        let mtimeSec: Int
        let mtimeNSec: Int
        let size: Int64
        let flags: UInt32
    }

    private struct DNSProfileCacheKey: Equatable {
        let enabled: Bool
        let provider: DNSProvider
        let youtubeMode: YouTubeRestrictionMode
        let allowRedditSplitDNS: Bool
        let removalPasscode: String?
        let directoryPath: String
        let fileStamp: FileStatStamp?
    }

    private struct BrowserProfileCacheKey: Equatable {
        let enabled: Bool
        let browserHardening: BrowserHardeningPolicy
        let dns: DNSPolicy
        let removalPasscode: String?
        let directoryPath: String
        let fileStamp: FileStatStamp?
    }

    private struct PFCacheKey: Equatable {
        let active: Bool
        let dnsPolicy: DNSPolicy
        let scheduleActiveBlackout: Bool
        let dynamicDoHBypassIPs: [String]
        let dynamicVPNIPRanges: [String]
        let lockImmutable: Bool
        let scopeActiveDoHToSystemResolver: Bool
        let blockVPNTunnelPorts: Bool
        let youtubeOverrideDNSIPs: [String]
        let allowRootAPNSForLocalMDM: Bool
    }

    private struct NetworkSetupCacheKey: Equatable {
        let enforcing: Bool
        let serverAddresses: [String]
    }

    private struct BrowserSyncCacheKey: Equatable {
        let browserHardening: BrowserHardeningPolicy
        let webFilter: WebFilterPolicy
        let dns: DNSPolicy
        let blockSets: [IndependentBlockSet]
        let commitmentNote: String
        let remoteBundle: RemoteBlocklistBundle
        let writeFirefoxIfMissingBundle: Bool
        let chromiumScope: BrowserPolicyWriter.ChromiumPolicyScope
        let lockImmutable: Bool
        let firefoxBundleStamp: FileStatStamp?
        let outputStamps: [FileStatStamp?]
    }

    private struct HostsSyncCacheKey: Equatable {
        let webFilter: WebFilterPolicy
        let remoteBundle: RemoteBlocklistBundle
        let blockPrivateRelayCanaries: Bool
        let lockImmutable: Bool
        let hostsStamp: FileStatStamp?
    }

    private var dnsPreviouslyManaged = false
    private var loggedNonRootNotice = false
    private var lastScreenLockAttemptAt: Date?
    private var captiveGraceTracker = CaptivePortalGraceTracker()
    private var cachedNativeSettingsStatus: [String: NativeSystemSettingStatus] = [:]
    private var lastNativeSettingsSyncKey: String?
    private var lastNativeSettingsSyncUptime: TimeInterval?
    private var lastSudoersCacheKey: String?
    private var lastSudoersSyncUptime: TimeInterval?
    private var lastDaemonImmutableKey: String?
    private var lastDaemonImmutableUptime: TimeInterval?

    private var lastDNSProfileCacheKey: DNSProfileCacheKey?
    private var cachedDNSProfileURL: URL?
    private var lastBrowserProfileCacheKey: BrowserProfileCacheKey?

    private var lastPFCacheKey: PFCacheKey?
    private var lastPFWasActive: Bool?
    private var lastPFVerifiedUptime: TimeInterval?
    private var lastPFAnchorStamp: FileStatStamp?
    private var lastPFConfStamp: FileStatStamp?
    private var lastDoHTableStamp: FileStatStamp?
    private var lastVPNTableStamp: FileStatStamp?

    private var lastNetworkSetupCacheKey: NetworkSetupCacheKey?
    private var lastNetworkSetupSyncUptime: TimeInterval?
    private var lastNetworkInterfaceFingerprint: String?

    private var lastBrowserSyncCacheKey: BrowserSyncCacheKey?
    private var lastHostsSyncCacheKey: HostsSyncCacheKey?
    private var lastHostsProtectionActive: Bool = false

    private static func fileStatStamp(at url: URL) -> FileStatStamp? {
        var st = Darwin.stat()
        guard Darwin.lstat(url.path, &st) == 0 else {
            return nil
        }
        return FileStatStamp(
            dev: st.st_dev,
            ino: UInt64(st.st_ino),
            mtimeSec: Int(st.st_mtimespec.tv_sec),
            mtimeNSec: Int(st.st_mtimespec.tv_nsec),
            size: Int64(st.st_size),
            flags: st.st_flags
        )
    }

    private func clearSyncCaches() {
        lastNativeSettingsSyncKey = nil
        lastNativeSettingsSyncUptime = nil
        lastDNSProfileCacheKey = nil
        cachedDNSProfileURL = nil
        lastBrowserProfileCacheKey = nil
        lastPFCacheKey = nil
        lastPFWasActive = nil
        lastPFVerifiedUptime = nil
        lastPFAnchorStamp = nil
        lastPFConfStamp = nil
        lastDoHTableStamp = nil
        lastVPNTableStamp = nil
        lastNetworkSetupCacheKey = nil
        lastNetworkSetupSyncUptime = nil
        lastNetworkInterfaceFingerprint = nil
        lastBrowserSyncCacheKey = nil
        lastHostsSyncCacheKey = nil
        lastHostsProtectionActive = false
    }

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
        localDNSProxy: LocalDNSProxyServer? = nil,
        effectiveUIDProvider: @escaping @Sendable () -> uid_t = { Darwin.geteuid() },
        consoleUserProvider: @escaping @Sendable () -> ConsoleUserSession? = { ConsoleSessionInspector.activeConsoleUser() }
    ) {
        self.environment = environment
        self.commandRunner = runner
        self.mobileConfig = MobileConfigGenerator()
        self.localDNSProxy = localDNSProxy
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
        self.processController = processController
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
        dynamicDoHBypassDomains: Set<String> = [],
        dynamicVPNIPRanges: [String] = [],
        uninstallAuthorized: Bool,
        dnsRemovalPasscode: String? = nil,
        browserRemovalPasscode: String? = nil,
        trackedDemotedUsers: Set<String> = [],
        trackedResourceOwnerships: [String: ProtectedResourceOwnership] = [:],
        settingsGuardContext: SettingsExtensionGuardContext = SettingsExtensionGuardContext(),
        installedProfilesOverride: Set<String>? = nil,
        forceProtectorReapply: Bool = false,
        demoteTier6ToAudit: Bool = false,
        runningProcesses: [RunningProcessInfo]? = nil,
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

        let uptimeNow = ProcessInfo.processInfo.systemUptime

        // Keep root-owned UUIDv4 .mobileconfig artifacts synchronized inside stateDirectory/profiles.
        let dnsProfileURL = environment.mobileConfigDirectory.appendingPathComponent(MobileConfigGenerator.fileName, isDirectory: false)
        let redditBlocked = config.webFilter.blockedDomains.contains(where: { SafeSearchDNSCatalog.isRedditDomain($0) })
            || config.webFilter.mixedServiceBlocks.contains(where: { $0.service == .reddit && $0.scope != .appOnly })
            || (config.webFilter.serviceBlocks["reddit"].map { $0 != .appOnly } ?? false)
            || config.webFilter.enabledCategoryPacks.contains(.socialMedia)
        let allowRedditSplitDNS = !redditBlocked
        let dnsProfileKey = DNSProfileCacheKey(
            enabled: config.dns.enforcementEnabled,
            provider: config.dns.provider,
            youtubeMode: config.browserHardening.youtubeMode,
            allowRedditSplitDNS: allowRedditSplitDNS,
            removalPasscode: dnsRemovalPasscode,
            directoryPath: environment.mobileConfigDirectory.path,
            fileStamp: Self.fileStatStamp(at: dnsProfileURL)
        )
        let profileURL: URL?
        if !forceProtectorReapply, lastDNSProfileCacheKey == dnsProfileKey {
            profileURL = cachedDNSProfileURL
        } else {
            do {
                let syncedURL = try mobileConfig.syncProfile(
                    enabled: config.dns.enforcementEnabled,
                    provider: config.dns.provider,
                    youtubeMode: config.browserHardening.youtubeMode,
                    allowRedditSplitDNS: allowRedditSplitDNS,
                    removalPasscode: dnsRemovalPasscode,
                    in: environment.mobileConfigDirectory
                )
                profileURL = syncedURL
                cachedDNSProfileURL = syncedURL
                lastDNSProfileCacheKey = DNSProfileCacheKey(
                    enabled: config.dns.enforcementEnabled,
                    provider: config.dns.provider,
                    youtubeMode: config.browserHardening.youtubeMode,
                    allowRedditSplitDNS: allowRedditSplitDNS,
                    removalPasscode: dnsRemovalPasscode,
                    directoryPath: environment.mobileConfigDirectory.path,
                    fileStamp: Self.fileStatStamp(at: dnsProfileURL)
                )
            } catch {
                lastDNSProfileCacheKey = nil
                cachedDNSProfileURL = nil
                Self.logger.error("Failed syncing .mobileconfig DoH profile: \(error.localizedDescription, privacy: .public)")
                profileURL = nil
            }
        }

        let browserProfileURL = environment.mobileConfigDirectory.appendingPathComponent(MobileConfigGenerator.browserFileName, isDirectory: false)
        let browserProfileKey = BrowserProfileCacheKey(
            enabled: config.browserHardening.managedBrowsersEnabled,
            browserHardening: config.browserHardening,
            dns: config.dns,
            removalPasscode: browserRemovalPasscode,
            directoryPath: environment.mobileConfigDirectory.path,
            fileStamp: Self.fileStatStamp(at: browserProfileURL)
        )
        if forceProtectorReapply || lastBrowserProfileCacheKey != browserProfileKey {
            do {
                _ = try mobileConfig.syncBrowserProfile(
                    enabled: config.browserHardening.managedBrowsersEnabled,
                    config: config,
                    remoteBundle: remoteBundle,
                    removalPasscode: browserRemovalPasscode,
                    in: environment.mobileConfigDirectory
                )
                lastBrowserProfileCacheKey = BrowserProfileCacheKey(
                    enabled: config.browserHardening.managedBrowsersEnabled,
                    browserHardening: config.browserHardening,
                    dns: config.dns,
                    removalPasscode: browserRemovalPasscode,
                    directoryPath: environment.mobileConfigDirectory.path,
                    fileStamp: Self.fileStatStamp(at: browserProfileURL)
                )
            } catch {
                lastBrowserProfileCacheKey = nil
                Self.logger.error("Failed syncing .mobileconfig browser policy profile: \(error.localizedDescription, privacy: .public)")
            }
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
        let pfShouldEnforce = (
            config.dns.pfPortBlockEnabled
            || config.dns.firewallMode != .standard
            || config.dns.blockVPNDatacenterIPRanges
            || !dynamicVPNIPRanges.isEmpty
            || scheduleBlackout
        ) && !inCaptiveGrace
        let scopeActiveDoH = config.dns.enforcementEnabled && config.browserHardening.browserDoHMode == .localProxy
        let blockVPNPorts = config.shields.blockVPNAndProxyAppsWhenLocked && config.hasActiveRestrictions
        let youtubeOverrideDNSIPs: [String]
        if config.dns.enforcementEnabled,
           let ytResolver = MobileConfigGenerator.youTubeSupplementalResolver(
               for: config.dns.provider,
               youtubeMode: config.browserHardening.youtubeMode
           )
        {
            youtubeOverrideDNSIPs = ytResolver.serverAddresses
        } else {
            youtubeOverrideDNSIPs = []
        }
        let pfKey = PFCacheKey(
            active: pfShouldEnforce,
            dnsPolicy: config.dns,
            scheduleActiveBlackout: scheduleBlackout,
            dynamicDoHBypassIPs: dynamicDoHBypassIPs,
            dynamicVPNIPRanges: dynamicVPNIPRanges,
            lockImmutable: lockImmutableFiles,
            scopeActiveDoHToSystemResolver: scopeActiveDoH,
            blockVPNTunnelPorts: blockVPNPorts,
            youtubeOverrideDNSIPs: youtubeOverrideDNSIPs,
            allowRootAPNSForLocalMDM: config.accountability.hardwareBootLockMode == .localSelfMDM
        )
        let currentPFAnchorStamp = Self.fileStatStamp(at: environment.pfAnchorURL)
        let currentPFConfStamp = Self.fileStatStamp(at: environment.pfConfURL)
        let currentDoHTableStamp = Self.fileStatStamp(at: environment.dohBypassTableFileURL)
        let currentVPNTableStamp = Self.fileStatStamp(at: environment.vpnIPRangesTableFileURL)
        let pfStampsMatch = currentPFAnchorStamp == lastPFAnchorStamp
            && currentPFConfStamp == lastPFConfStamp
            && currentDoHTableStamp == lastDoHTableStamp
            && currentVPNTableStamp == lastVPNTableStamp

        var pfDriftSelfHealed = false
        let canSkipInactivePF = !pfShouldEnforce
            && lastPFWasActive == false
            && lastPFCacheKey == pfKey
            && !forceProtectorReapply
        if !canSkipInactivePF {
            let skipReloadIfUnchangedAndEnabled = pfShouldEnforce
                && lastPFWasActive == true
                && lastPFCacheKey == pfKey
                && !forceProtectorReapply
                && pfStampsMatch
                && lastPFVerifiedUptime.map { (uptimeNow - $0) < 60.0 } == true
            do {
                pfDriftSelfHealed = try pfAnchor.sync(
                    active: pfShouldEnforce,
                    dnsPolicy: config.dns,
                    scheduleActiveBlackout: scheduleBlackout,
                    dynamicDoHBypassIPs: dynamicDoHBypassIPs,
                    dynamicVPNIPRanges: dynamicVPNIPRanges,
                    lockImmutable: lockImmutableFiles,
                    scopeActiveDoHToSystemResolver: scopeActiveDoH,
                    blockVPNTunnelPorts: blockVPNPorts,
                    youtubeOverrideDNSIPs: youtubeOverrideDNSIPs,
                    allowRootAPNSForLocalMDM: config.accountability.hardwareBootLockMode == .localSelfMDM,
                    skipReloadIfUnchangedAndEnabled: skipReloadIfUnchangedAndEnabled,
                    in: environment
                )
                lastPFCacheKey = pfKey
                lastPFWasActive = pfShouldEnforce
                lastPFAnchorStamp = Self.fileStatStamp(at: environment.pfAnchorURL)
                lastPFConfStamp = Self.fileStatStamp(at: environment.pfConfURL)
                lastDoHTableStamp = Self.fileStatStamp(at: environment.dohBypassTableFileURL)
                lastVPNTableStamp = Self.fileStatStamp(at: environment.vpnIPRangesTableFileURL)
                if pfDriftSelfHealed {
                    lastPFVerifiedUptime = nil
                } else if !skipReloadIfUnchangedAndEnabled {
                    lastPFVerifiedUptime = uptimeNow
                }
            } catch {
                lastPFCacheKey = nil
                lastPFVerifiedUptime = nil
                Self.logger.error("PF anchor enforcement failed: \(error.localizedDescription, privacy: .public)")
            }
        }

        let dnsActive = config.dns.enforcementEnabled && !inCaptiveGrace
        var effectiveDNSAddresses = config.dns.provider.serverAddresses
        if let localDNSProxy {
            if dnsActive {
                let pf = pfAnchor
                let envCopy = environment
                localDNSProxy.updatePolicy(
                    configuration: config,
                    remoteBundle: remoteBundle,
                    dynamicDoHBypassDomains: dynamicDoHBypassDomains,
                    extraBlockedDomains: nil,
                    captivePortalGraceActive: inCaptiveGrace,
                    scheduleActiveBlackout: scheduleBlackout,
                    onAllowlistIPsResolved: { ips in
                        pf.addAllowlistIPs(ips, in: envCopy)
                    }
                )
                if !localDNSProxy.isRunning {
                    do {
                        try localDNSProxy.start()
                    } catch {
                        Self.logger.warning("Local DoH proxy failed to bind loopback port 53; falling back to direct provider IPs: \(error.localizedDescription, privacy: .public)")
                    }
                }
                if localDNSProxy.isRunning && localDNSProxy.boundPort == 53 {
                    effectiveDNSAddresses = localDNSProxy.hasIPv6Listener ? ["127.0.0.1", "::1"] : ["127.0.0.1"]
                }
            } else if localDNSProxy.isRunning {
                localDNSProxy.stop()
            }
        }

        let nsKey = NetworkSetupCacheKey(
            enforcing: dnsActive,
            serverAddresses: effectiveDNSAddresses
        )
        let currentIfFingerprint = (dnsActive && environment.requiresRootForSystemPaths)
            ? NetworkStateProbe.currentInterfaceFingerprint()
            : ""
        let canSkipNetworkSetup = dnsActive
            && !forceProtectorReapply
            && dnsPreviouslyManaged
            && lastNetworkSetupCacheKey == nsKey
            && lastNetworkInterfaceFingerprint == currentIfFingerprint
            && lastNetworkSetupSyncUptime.map { (uptimeNow - $0) < 120.0 } == true
            && environment.requiresRootForSystemPaths
            && NetworkStateProbe.currentGlobalDNSServers() == effectiveDNSAddresses
        if !canSkipNetworkSetup {
            do {
                dnsPreviouslyManaged = try networkSetup.sync(
                    enforcing: dnsActive,
                    provider: config.dns.provider,
                    previouslyManaged: dnsPreviouslyManaged,
                    overrideServerAddresses: effectiveDNSAddresses
                )
                if dnsActive {
                    lastNetworkSetupCacheKey = nsKey
                    lastNetworkInterfaceFingerprint = currentIfFingerprint
                    lastNetworkSetupSyncUptime = uptimeNow
                } else {
                    lastNetworkSetupCacheKey = nil
                    lastNetworkInterfaceFingerprint = nil
                    lastNetworkSetupSyncUptime = nil
                }
            } catch {
                lastNetworkSetupCacheKey = nil
                lastNetworkSetupSyncUptime = nil
                Self.logger.error("networksetup DNS sync failed: \(error.localizedDescription, privacy: .public)")
            }
        }

        let installedProfiles = installedProfilesOverride ?? profileInspector.installedProfileIdentifiers()
        let browserMCXInstalled = installedProfiles.contains(MobileConfigProfileKind.browsers.profileIdentifier)
        let chromiumScope: BrowserPolicyWriter.ChromiumPolicyScope = browserMCXInstalled ? .dynamicLiveRules : .all

        let browserOutputURLs = BrowserPolicyWriter.managedOutputFileURLs(in: environment)
        let browserSyncKey = BrowserSyncCacheKey(
            browserHardening: config.browserHardening,
            webFilter: config.webFilter,
            dns: config.dns,
            blockSets: config.appBlocker.blockSets,
            commitmentNote: config.accountability.commitmentNote,
            remoteBundle: remoteBundle,
            writeFirefoxIfMissingBundle: writeFirefoxIfMissingBundle,
            chromiumScope: chromiumScope,
            lockImmutable: lockImmutableFiles,
            firefoxBundleStamp: Self.fileStatStamp(at: environment.firefoxAppBundleURL),
            outputStamps: browserOutputURLs.map(Self.fileStatStamp(at:))
        )
        if forceProtectorReapply || lastBrowserSyncCacheKey != browserSyncKey {
            do {
                try browserWriter.sync(
                    config: config,
                    in: environment,
                    remoteBundle: remoteBundle,
                    writeFirefoxIfMissingBundle: writeFirefoxIfMissingBundle,
                    chromiumScope: chromiumScope,
                    lockImmutable: lockImmutableFiles
                )
                lastBrowserSyncCacheKey = BrowserSyncCacheKey(
                    browserHardening: config.browserHardening,
                    webFilter: config.webFilter,
                    dns: config.dns,
                    blockSets: config.appBlocker.blockSets,
                    commitmentNote: config.accountability.commitmentNote,
                    remoteBundle: remoteBundle,
                    writeFirefoxIfMissingBundle: writeFirefoxIfMissingBundle,
                    chromiumScope: chromiumScope,
                    lockImmutable: lockImmutableFiles,
                    firefoxBundleStamp: Self.fileStatStamp(at: environment.firefoxAppBundleURL),
                    outputStamps: browserOutputURLs.map(Self.fileStatStamp(at:))
                )
            } catch {
                lastBrowserSyncCacheKey = nil
                Self.logger.error("Browser policy write failed: \(error.localizedDescription, privacy: .public)")
            }
        }

        let blockPrivateRelayCanaries = config.browserHardening.allowSafari
            && config.browserHardening.blockICloudPrivateRelay
            && config.hasActiveRestrictions
        let hostsCacheKey = HostsSyncCacheKey(
            webFilter: config.webFilter,
            remoteBundle: remoteBundle,
            blockPrivateRelayCanaries: blockPrivateRelayCanaries,
            lockImmutable: lockImmutableFiles,
            hostsStamp: Self.fileStatStamp(at: environment.hostsURL)
        )
        let hostsSyncEnabled: Bool
        if !forceProtectorReapply, lastHostsSyncCacheKey == hostsCacheKey {
            hostsSyncEnabled = lastHostsProtectionActive
        } else {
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
            if blockPrivateRelayCanaries {
                effectiveDomains.formUnion(SearchEngineCatalog.iCloudPrivateRelayCanaryDomains)
            }
            // Web-scope Telegram/Reddit/Discord/etc. switches always reach /etc/hosts, even when the
            // general "system-wide domain blocking" shield is off.
            let mixedServiceHosts = config.webFilter.mixedServiceHostDomains
            effectiveDomains.formUnion(mixedServiceHosts)
            let computedEnabled = (config.webFilter.hostsProtectionEnabled || blockPrivateRelayCanaries || !mixedServiceHosts.isEmpty)
                && !effectiveDomains.isEmpty
            hostsSyncEnabled = computedEnabled
            do {
                try hostsManager.sync(
                    enabled: computedEnabled,
                    blockedDomains: effectiveDomains,
                    lockImmutable: lockImmutableFiles,
                    in: environment
                )
                lastHostsProtectionActive = computedEnabled
                lastHostsSyncCacheKey = HostsSyncCacheKey(
                    webFilter: config.webFilter,
                    remoteBundle: remoteBundle,
                    blockPrivateRelayCanaries: blockPrivateRelayCanaries,
                    lockImmutable: lockImmutableFiles,
                    hostsStamp: Self.fileStatStamp(at: environment.hostsURL)
                )
            } catch {
                lastHostsSyncCacheKey = nil
                Self.logger.error("Hosts file sync failed: \(error.localizedDescription, privacy: .public)")
            }
        }

        let sudoersCacheKey = "\(config.shields.systemTimeAndAuthProtectionEnabled)|\(config.shields.cliSelfProtectionLevel.rawValue)|"
            + config.resourceProtection.protectedApps.map(\.bundleIdentifier).sorted().joined(separator: ",")
            + "|" + config.resourceProtection.protectedFolders.map(\.path).sorted().joined(separator: ",")
        let sudoersDue = forceProtectorReapply
            || sudoersCacheKey != lastSudoersCacheKey
            || lastSudoersSyncUptime.map { (uptimeNow - $0) >= 300 } ?? true
        if sudoersDue {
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
                lastSudoersCacheKey = sudoersCacheKey
                lastSudoersSyncUptime = uptimeNow
            } catch {
                Self.logger.error("Sudoers drop-in sync failed: \(error.localizedDescription, privacy: .public)")
            }
        }

        let enforcedNativeRules = config.shields.parsedSettingsRules
            .filter { ShieldProtectionPolicy.daemonEnforcedSwitchTargets.contains($0.target) }
        let hasActiveNativeSettingsRules = config.shields.protectSensitiveSettingsPanesWhenLocked && !enforcedNativeRules.isEmpty
        let nativeSettingsInterval: TimeInterval = hasActiveNativeSettingsRules ? 30 : 300
        let nativeSettingsKey = "\(config.shields.protectSensitiveSettingsPanesWhenLocked)|"
            + enforcedNativeRules
                .map(\.rawEntry)
                .sorted()
                .joined(separator: ",")
        let nativeSettingsDue = forceProtectorReapply
            || (nativeSettingsKey != lastNativeSettingsSyncKey)
            || lastNativeSettingsSyncUptime.map { (uptimeNow - $0) >= nativeSettingsInterval } ?? true
        if nativeSettingsDue {
            cachedNativeSettingsStatus = systemSettingsEnforcer.sync(config: config)
            lastNativeSettingsSyncKey = nativeSettingsKey
            lastNativeSettingsSyncUptime = uptimeNow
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
            let immutableKey = "\(config.shields.daemonProtectionEnabled)|\(config.hasActiveRestrictions)"
            let immutableDue = forceProtectorReapply
                || immutableKey != lastDaemonImmutableKey
                || lastDaemonImmutableUptime.map { (uptimeNow - $0) >= 300 } ?? true
            if immutableDue {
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
                lastDaemonImmutableKey = immutableKey
                lastDaemonImmutableUptime = uptimeNow
            }
        }

        if config.appBlocker.dailySchedule.isActive(at: now)
            && config.appBlocker.dailySchedule.enforcesScreenLock
            && !config.appBlocker.dailySchedule.enforcesFrozenScreenOverlay
        {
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
            demoteTier6ToAudit: demoteTier6ToAudit,
            runningProcesses: runningProcesses,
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
        if config.dns.pfPortBlockEnabled
            || config.dns.firewallMode != .standard
            || config.dns.blockVPNDatacenterIPRanges
            || config.appBlocker.dailySchedule.enforcesInternetBlackout
        {
            urls.append(environment.pfAnchorURL)
            urls.append(environment.pfConfURL)
            if FileManager.default.fileExists(atPath: environment.dohBypassTableFileURL.path) {
                urls.append(environment.dohBypassTableFileURL)
            }
            if FileManager.default.fileExists(atPath: environment.vpnIPRangesTableFileURL.path) {
                urls.append(environment.vpnIPRangesTableFileURL)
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

    public func currentRunningProcesses() -> [RunningProcessInfo] {
        processController.listRunningProcesses()
    }

    @discardableResult
    public func enforceProcesses(
        with config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        uninstallAuthorized: Bool,
        settingsGuardContext: SettingsExtensionGuardContext = SettingsExtensionGuardContext(),
        demoteTier6ToAudit: Bool = false,
        extraBlockedApps: Set<String> = [],
        extraBlockedAppReasons: [String: String] = [:],
        runningProcesses: [RunningProcessInfo]? = nil,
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
            demoteTier6ToAudit: demoteTier6ToAudit,
            extraBlockedApps: extraBlockedApps,
            extraBlockedAppReasons: extraBlockedAppReasons,
            runningProcesses: runningProcesses,
            at: now
        )
    }

    public func updateLocalDNSDynamicBlockedDomains(_ domains: Set<String>) {
        localDNSProxy?.updateDynamicBlockedDomains(domains)
    }

    @discardableResult
    public func terminateImmediatelyIfPermitted(
        pid: pid_t,
        config: PolicyConfiguration? = nil,
        forceKill: Bool = false
    ) -> Bool {
        processEnforcer.terminateImmediatelyIfPermitted(pid: pid, config: config, forceKill: forceKill)
    }

    private func performTeardown(
        hasPrivileges: Bool,
        trackedDemotedUsers: Set<String>,
        trackedResourceOwnerships: [String: ProtectedResourceOwnership]
    ) async -> EnforcementReport {
        clearSyncCaches()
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
            localDNSProxy?.stop()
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
                try? fileFlags.setSystemImmutable(
                    false,
                    at: URL(fileURLWithPath: CoreGuardPaths.stateDirectoryPath, isDirectory: true)
                        .appendingPathComponent("state.json.bak", isDirectory: false)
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

    /// Binds `LocalDNSProxyServer` immediately at startup using persisted policy & cached blocklists
    /// before running remote HTTPS syncs, preventing DNS stalls while `networksetup` points to loopback.
    public func ensureLocalDNSProxyStartedIfNeeded(
        for config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle,
        dynamicDoHBypassDomains: Set<String>,
        at now: Date = Date()
    ) {
        guard config.dns.enforcementEnabled,
              let localDNSProxy,
              !localDNSProxy.isRunning
        else {
            return
        }
        let pf = pfAnchor
        let envCopy = environment
        let scheduleBlackout = config.appBlocker.dailySchedule.isActive(at: now)
            && config.appBlocker.dailySchedule.enforcesInternetBlackout
        localDNSProxy.updatePolicy(
            configuration: config,
            remoteBundle: remoteBundle,
            dynamicDoHBypassDomains: dynamicDoHBypassDomains,
            extraBlockedDomains: nil,
            captivePortalGraceActive: false,
            scheduleActiveBlackout: scheduleBlackout,
            onAllowlistIPsResolved: { ips in
                pf.addAllowlistIPs(ips, in: envCopy)
            }
        )
        do {
            try localDNSProxy.start()
        } catch {
            Self.logger.warning("Early LocalDNSProxyServer startup bind failed: \(error.localizedDescription, privacy: .public)")
        }
    }
}

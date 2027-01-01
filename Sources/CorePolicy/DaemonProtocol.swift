import Foundation

/// Wire snapshot returned by `coreguardd` over the Unix domain socket.
/// Live OS state and native enforcement status for a macOS System Setting managed directly by `coreguardd`.
public struct NativeSystemSettingStatus: Codable, Equatable, Sendable {
    public let target: String
    public let isCurrentlyOn: Bool?
    public let desiredOn: Bool?
    public let isEnforced: Bool
    public let lastError: String?

    public init(
        target: String,
        isCurrentlyOn: Bool?,
        desiredOn: Bool? = nil,
        isEnforced: Bool,
        lastError: String? = nil
    ) {
        self.target = target
        self.isCurrentlyOn = isCurrentlyOn
        self.desiredOn = desiredOn
        self.isEnforced = isEnforced
        self.lastError = lastError
    }
}

public enum ForcedExtensionInstallState: String, Codable, Equatable, Sendable {
    case installed
    case restartRequired
    case installing
    case notInstalled

    public var displayLabel: String {
        switch self {
        case .installed: return "Installed"
        case .restartRequired: return "Restart Browser"
        case .installing: return "Installing…"
        case .notInstalled: return "Not Installed"
        }
    }
}

public struct ForcedExtensionBrowserStatus: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let browser: ManagedBrowserKind
    public let extensionName: String
    public let state: ForcedExtensionInstallState
    public let detail: String

    public init(
        id: String,
        browser: ManagedBrowserKind,
        extensionName: String,
        state: ForcedExtensionInstallState,
        detail: String
    ) {
        self.id = id
        self.browser = browser
        self.extensionName = extensionName
        self.state = state
        self.detail = detail
    }
}

public struct DaemonSnapshot: Codable, Equatable, Sendable {
    public let daemonVersion: String
    public let pid: Int32
    public let isRunningAsRoot: Bool
    public let serverTimestamp: Date
    public let hasPasscodeConfigured: Bool
    public let configuration: PolicyConfiguration
    public let cooldown: CooldownSettings
    public let pendingChanges: [PendingChange]
    public let uninstallAuthorizedAt: Date?
    public let profileRemovalAuthorizedUntil: Date?
    public let installedProfileIdentifiers: Set<String>
    public let dnsProfileRemovalPasscodeConfigured: Bool
    public let browserProfileRemovalPasscodeConfigured: Bool
    public let remoteListsStatus: RemoteBlocklistStatus
    public let demotedAdminUsers: Set<String>
    public let resourceProtectorErrors: [String: String]
    public let daemonHasFullDiskAccess: Bool
    public let captivePortalGraceActive: Bool
    public let captivePortalGraceRemainingSeconds: TimeInterval?
    public let nativeSystemSettingsStatus: [String: NativeSystemSettingStatus]
    public let stats: EnforcementStats
    public let auditLog: [AuditEntry]
    public let appInbox: [BlockedOrQuarantinedAppEntry]
    public let bootCircuitBreakerTripped: Bool
    public let bootCircuitBreakerReason: String?
    public let blockSetStatuses: [UUID: BlockSetRuntimeStatus]
    public let exhaustedRollingBlockedDomains: Set<String>
    public let frozenScreen: FrozenScreenSnapshot
    public let extensionTamperAlerts: [BrowserExtensionTamperAlert]
    public let hardwareBootStatus: HardwareBootStatus
    public let localSelfMDM: LocalSelfMDMState
    public let recoveryLockDisarmAuthorizedAt: Date?
    public let availableAppUpdate: AppUpdateStatus?
    public let forcedExtensionStatuses: [ForcedExtensionBrowserStatus]
    public let recentlyDismissedInboxApps: [BlockedOrQuarantinedAppEntry]
    public let extensionBorderlineAllows: [String: Date]

    public init(
        daemonVersion: String,
        pid: Int32,
        isRunningAsRoot: Bool,
        serverTimestamp: Date,
        engine: PolicyEngine,
        installedProfileIdentifiers: Set<String> = [],
        dnsProfileRemovalPasscodeConfigured: Bool = false,
        browserProfileRemovalPasscodeConfigured: Bool = false,
        remoteListsStatus: RemoteBlocklistStatus = RemoteBlocklistStatus(),
        resourceProtectorErrors: [String: String] = [:],
        daemonHasFullDiskAccess: Bool = false,
        captivePortalGraceActive: Bool = false,
        captivePortalGraceRemainingSeconds: TimeInterval? = nil,
        nativeSystemSettingsStatus: [String: NativeSystemSettingStatus] = [:],
        appInbox: [BlockedOrQuarantinedAppEntry]? = nil,
        bootCircuitBreakerTripped: Bool? = nil,
        bootCircuitBreakerReason: String? = nil,
        blockSetStatuses: [UUID: BlockSetRuntimeStatus]? = nil,
        exhaustedRollingBlockedDomains: Set<String>? = nil,
        frozenScreen: FrozenScreenSnapshot = .inactive,
        extensionTamperAlerts: [BrowserExtensionTamperAlert] = [],
        hardwareBootStatus: HardwareBootStatus = .unknown,
        localSelfMDM: LocalSelfMDMState? = nil,
        recoveryLockDisarmAuthorizedAt: Date? = nil,
        availableAppUpdate: AppUpdateStatus? = nil,
        forcedExtensionStatuses: [ForcedExtensionBrowserStatus] = [],
        recentlyDismissedInboxApps: [BlockedOrQuarantinedAppEntry]? = nil,
        extensionBorderlineAllows: [String: Date] = [:]
    ) {
        self.daemonVersion = daemonVersion
        self.pid = pid
        self.isRunningAsRoot = isRunningAsRoot
        self.serverTimestamp = serverTimestamp
        self.hasPasscodeConfigured = engine.passcodeDigest != nil
        self.configuration = engine.configuration
        self.cooldown = engine.cooldown
        self.pendingChanges = engine.pendingChanges
        self.uninstallAuthorizedAt = engine.uninstallAuthorizedAt
        self.profileRemovalAuthorizedUntil = engine.profileRemovalAuthorizedUntil
        self.installedProfileIdentifiers = installedProfileIdentifiers
        self.dnsProfileRemovalPasscodeConfigured = dnsProfileRemovalPasscodeConfigured
        self.browserProfileRemovalPasscodeConfigured = browserProfileRemovalPasscodeConfigured
        self.remoteListsStatus = remoteListsStatus
        self.demotedAdminUsers = engine.demotedAdminUsers
        self.resourceProtectorErrors = resourceProtectorErrors
        self.daemonHasFullDiskAccess = daemonHasFullDiskAccess
        self.captivePortalGraceActive = captivePortalGraceActive
        self.captivePortalGraceRemainingSeconds = captivePortalGraceRemainingSeconds
        self.nativeSystemSettingsStatus = nativeSystemSettingsStatus
        self.stats = engine.stats
        self.auditLog = engine.auditLog
        self.appInbox = appInbox ?? engine.appInbox
        self.bootCircuitBreakerTripped = bootCircuitBreakerTripped ?? engine.bootCircuitBreaker.isTripped
        self.bootCircuitBreakerReason = bootCircuitBreakerReason ?? engine.bootCircuitBreaker.tripReason
        self.blockSetStatuses = blockSetStatuses ?? engine.computeBlockSetStatuses(at: serverTimestamp)
        self.exhaustedRollingBlockedDomains = exhaustedRollingBlockedDomains ?? engine.exhaustedRollingBlockSetDomains(at: serverTimestamp)
        self.frozenScreen = frozenScreen
        self.extensionTamperAlerts = extensionTamperAlerts
        self.hardwareBootStatus = hardwareBootStatus
        self.localSelfMDM = localSelfMDM ?? engine.localSelfMDM
        self.recoveryLockDisarmAuthorizedAt = recoveryLockDisarmAuthorizedAt ?? engine.recoveryLockDisarmAuthorizedAt
        self.availableAppUpdate = availableAppUpdate
        self.forcedExtensionStatuses = forcedExtensionStatuses
        self.recentlyDismissedInboxApps = recentlyDismissedInboxApps ?? engine.recentlyDismissedInboxApps
        self.extensionBorderlineAllows = extensionBorderlineAllows
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.daemonVersion = try container.decode(String.self, forKey: .daemonVersion)
        self.pid = try container.decode(Int32.self, forKey: .pid)
        self.isRunningAsRoot = try container.decode(Bool.self, forKey: .isRunningAsRoot)
        self.serverTimestamp = try container.decode(Date.self, forKey: .serverTimestamp)
        self.hasPasscodeConfigured = try container.decode(Bool.self, forKey: .hasPasscodeConfigured)
        self.configuration = try container.decode(PolicyConfiguration.self, forKey: .configuration)
        self.cooldown = try container.decode(CooldownSettings.self, forKey: .cooldown)
        self.pendingChanges = try container.decode([PendingChange].self, forKey: .pendingChanges)
        self.uninstallAuthorizedAt = try container.decodeIfPresent(Date.self, forKey: .uninstallAuthorizedAt)
        self.profileRemovalAuthorizedUntil = try container.decodeIfPresent(Date.self, forKey: .profileRemovalAuthorizedUntil)
        self.installedProfileIdentifiers = try container.decodeIfPresent(Set<String>.self, forKey: .installedProfileIdentifiers) ?? []
        self.dnsProfileRemovalPasscodeConfigured = try container.decodeIfPresent(Bool.self, forKey: .dnsProfileRemovalPasscodeConfigured) ?? false
        self.browserProfileRemovalPasscodeConfigured = try container.decodeIfPresent(Bool.self, forKey: .browserProfileRemovalPasscodeConfigured) ?? false
        self.remoteListsStatus = try container.decodeIfPresent(RemoteBlocklistStatus.self, forKey: .remoteListsStatus) ?? RemoteBlocklistStatus()
        self.demotedAdminUsers = try container.decodeIfPresent(Set<String>.self, forKey: .demotedAdminUsers) ?? []
        self.resourceProtectorErrors = try container.decodeIfPresent([String: String].self, forKey: .resourceProtectorErrors) ?? [:]
        self.daemonHasFullDiskAccess = try container.decodeIfPresent(Bool.self, forKey: .daemonHasFullDiskAccess) ?? false
        self.captivePortalGraceActive = try container.decodeIfPresent(Bool.self, forKey: .captivePortalGraceActive) ?? false
        self.captivePortalGraceRemainingSeconds = try container.decodeIfPresent(TimeInterval.self, forKey: .captivePortalGraceRemainingSeconds)
        self.nativeSystemSettingsStatus = try container.decodeIfPresent([String: NativeSystemSettingStatus].self, forKey: .nativeSystemSettingsStatus) ?? [:]
        self.stats = try container.decodeIfPresent(EnforcementStats.self, forKey: .stats) ?? EnforcementStats()
        self.auditLog = try container.decode([AuditEntry].self, forKey: .auditLog)
        self.appInbox = try container.decodeIfPresent([BlockedOrQuarantinedAppEntry].self, forKey: .appInbox) ?? []
        self.bootCircuitBreakerTripped = try container.decodeIfPresent(Bool.self, forKey: .bootCircuitBreakerTripped) ?? false
        self.bootCircuitBreakerReason = try container.decodeIfPresent(String.self, forKey: .bootCircuitBreakerReason)
        self.blockSetStatuses = try container.decodeIfPresent([UUID: BlockSetRuntimeStatus].self, forKey: .blockSetStatuses) ?? [:]
        self.exhaustedRollingBlockedDomains = try container.decodeIfPresent(Set<String>.self, forKey: .exhaustedRollingBlockedDomains) ?? []
        self.frozenScreen = try container.decodeIfPresent(FrozenScreenSnapshot.self, forKey: .frozenScreen) ?? .inactive
        self.extensionTamperAlerts = try container.decodeIfPresent([BrowserExtensionTamperAlert].self, forKey: .extensionTamperAlerts) ?? []
        self.hardwareBootStatus = try container.decodeIfPresent(HardwareBootStatus.self, forKey: .hardwareBootStatus) ?? .unknown
        self.localSelfMDM = try container.decodeIfPresent(LocalSelfMDMState.self, forKey: .localSelfMDM) ?? LocalSelfMDMState()
        self.recoveryLockDisarmAuthorizedAt = try container.decodeIfPresent(Date.self, forKey: .recoveryLockDisarmAuthorizedAt)
        self.availableAppUpdate = try container.decodeIfPresent(AppUpdateStatus.self, forKey: .availableAppUpdate)
        self.forcedExtensionStatuses = try container.decodeIfPresent([ForcedExtensionBrowserStatus].self, forKey: .forcedExtensionStatuses) ?? []
        self.recentlyDismissedInboxApps = try container.decodeIfPresent([BlockedOrQuarantinedAppEntry].self, forKey: .recentlyDismissedInboxApps) ?? []
        self.extensionBorderlineAllows = try container.decodeIfPresent([String: Date].self, forKey: .extensionBorderlineAllows) ?? [:]
    }
}

public enum SystemPowerAction: String, Codable, Equatable, Sendable {
    case sleep
    case restart
}

public struct FrozenScreenSnapshot: Codable, Equatable, Sendable {
    public static let inactive = FrozenScreenSnapshot(
        isActive: false,
        reasonText: nil,
        lockedUntil: nil,
        canEmergencyUnlockWithPasscode: false,
        bootGraceRemainingSeconds: nil
    )

    public let isActive: Bool
    public let reasonText: String?
    public let lockedUntil: Date?
    public let canEmergencyUnlockWithPasscode: Bool
    public let bootGraceRemainingSeconds: TimeInterval?

    public init(
        isActive: Bool,
        reasonText: String? = nil,
        lockedUntil: Date? = nil,
        canEmergencyUnlockWithPasscode: Bool = false,
        bootGraceRemainingSeconds: TimeInterval? = nil
    ) {
        self.isActive = isActive
        self.reasonText = reasonText
        self.lockedUntil = lockedUntil
        self.canEmergencyUnlockWithPasscode = canEmergencyUnlockWithPasscode
        self.bootGraceRemainingSeconds = bootGraceRemainingSeconds
    }
}

/// Typed IPC requests sent from `CoreGuardApp` to `coreguardd` over `/var/run/coreguard.sock`.
public enum DaemonRequest: Codable, Equatable, Sendable {
    case ping
    case getSnapshot
    case submitAction(PolicyActionDTO)
    case confirmPendingChange(id: UUID)
    case overridePendingChange(id: UUID, passcode: String)
    case overridePendingChangeWithCustodianToken(id: UUID, token: String)
    case recordLocalReflectionNote(changeSummary: String, note: String)
    case sendWitnessTestPing
    case refreshHardwareBootStatus
    case exportMDMRestrictionsProfile(blockEraseAllContentAndSettings: Bool)
    case importLocalMDMAPNSCert(p12DataBase64: String, passphrase: String)
    case exportLocalSelfMDMEnrollmentProfile
    case triggerLocalMDMSecurityInfoCheck
    case prepareRecoveryLockCard(passphrase: String)
    case verifyRecoveryLockCard(cardJSON: String, passphrase: String)
    case armLocalMDMRecoveryLock
    case executeAuthorizedRecoveryLockDisarm
    case cancelPendingChange(id: UUID)
    case reportKeywordViolation(
        pid: Int32,
        processName: String,
        keyword: String,
        bundleIdentifier: String? = nil,
        isBrowserOrWebEngine: Bool? = nil,
        layer: String? = nil,
        mlProbability: Double? = nil
    )
    case reportBrowserKeywordRedirected(
        pid: Int32,
        processName: String,
        keyword: String,
        actionDescription: String,
        bundleIdentifier: String? = nil,
        isBrowserOrWebEngine: Bool? = nil,
        layer: String? = nil,
        mlProbability: Double? = nil
    )
    case reportSettingsTamperViolation(pid: Int32, paneName: String)
    case reportSafariURLViolation(pid: Int32, urlString: String, reason: String)
    case reportAXHeartbeat(accessibilityGranted: Bool, userIdleSeconds: Double? = nil)
    case reportExtensionHeartbeat(
        extensionID: String,
        extensionVersion: String,
        dnrRuleCount: Int,
        incognitoAllowed: Bool,
        policyDigest: String
    )
    case recordExtensionBorderlineAllow(
        url: String,
        source: String,
        ttlSeconds: Int
    )
    case reportExtensionBlockEvent(
        action: String,
        reason: String,
        url: String,
        layer: String?,
        matched: String?,
        mlProbability: Double?,
        signals: [String]
    )
    case addExtensionCosmeticSelector(host: String, selector: String)
    case reportProcessLaunchCheck(pid: Int32)
    case syncRemoteBlocklistsNow
    case getRemoteBlocklistBundle
    case exportMobileConfig(kind: MobileConfigProfileKind)
    case revealProfileRemovalPasscodes(overridePasscode: String?)
    case importBackup(CoreGuardBackupPayload)
    case reapplyResourceProtector
    case checkForAppUpdates
    case getAppUpdateStatus
    case installVerifiedAppUpdate
    case rearmBootCircuitBreaker
    case requestDaemonSelfRepair
    case reportForegroundActivity(
        bundleIdentifier: String?,
        processName: String?,
        pid: Int32?,
        activeBrowserURL: String?,
        isUserActive: Bool
    )
    case unlockFrozenScreenWithPasscode(String)
    case requestSystemPowerAction(SystemPowerAction)
    case executeUninstall
}

/// Verified update check metadata and async install progress returned by `coreguardd`.
public struct AppUpdateStatus: Codable, Equatable, Sendable {
    public let currentVersion: String
    public let latestVersion: String?
    public let updateAvailable: Bool
    public let publishedAtISO8601: String?
    public let releasePageURL: String?
    public let checkedAt: Date
    public let errorMessage: String?
    public let isBusy: Bool
    public let state: String
    public let statusMessage: String?
    public let downloadedBytes: Int64?
    public let totalBytes: Int64?

    public init(
        currentVersion: String,
        latestVersion: String?,
        updateAvailable: Bool,
        publishedAtISO8601: String? = nil,
        releasePageURL: String? = nil,
        checkedAt: Date = Date(),
        errorMessage: String? = nil,
        isBusy: Bool = false,
        state: String = "Idle",
        statusMessage: String? = nil,
        downloadedBytes: Int64? = nil,
        totalBytes: Int64? = nil
    ) {
        self.currentVersion = currentVersion
        self.latestVersion = latestVersion
        self.updateAvailable = updateAvailable
        self.publishedAtISO8601 = publishedAtISO8601
        self.releasePageURL = releasePageURL
        self.checkedAt = checkedAt
        self.errorMessage = errorMessage
        self.isBusy = isBusy
        self.state = state
        self.statusMessage = statusMessage
        self.downloadedBytes = downloadedBytes
        self.totalBytes = totalBytes
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.currentVersion = try c.decode(String.self, forKey: .currentVersion)
        self.latestVersion = try c.decodeIfPresent(String.self, forKey: .latestVersion)
        self.updateAvailable = try c.decode(Bool.self, forKey: .updateAvailable)
        self.publishedAtISO8601 = try c.decodeIfPresent(String.self, forKey: .publishedAtISO8601)
        self.releasePageURL = try c.decodeIfPresent(String.self, forKey: .releasePageURL)
        self.checkedAt = try c.decode(Date.self, forKey: .checkedAt)
        self.errorMessage = try c.decodeIfPresent(String.self, forKey: .errorMessage)
        self.isBusy = try c.decodeIfPresent(Bool.self, forKey: .isBusy) ?? false
        self.state = try c.decodeIfPresent(String.self, forKey: .state) ?? "Idle"
        self.statusMessage = try c.decodeIfPresent(String.self, forKey: .statusMessage)
        self.downloadedBytes = try c.decodeIfPresent(Int64.self, forKey: .downloadedBytes)
        self.totalBytes = try c.decodeIfPresent(Int64.self, forKey: .totalBytes)
    }
}

/// Codable transport DTO mirroring `PolicyAction` across the Unix socket boundary.
public enum PolicyActionDTO: Codable, Equatable, Sendable {
    case setStandardDelay(TimeInterval)
    case setCriticalMinimumDelay(TimeInterval)
    case setUnifiedCooldownDelay(TimeInterval)
    case setPermitDirectTightening(Bool)
    case setPasscode(newPasscode: String, currentPasscode: String?)
    case clearPasscode(currentPasscode: String?)
    case setDNSProtectionBundle(Bool)
    case setDNSEnforcement(Bool)
    case setDNSProvider(DNSProvider)
    case setPFPortBlock(Bool)
    case setCaptivePortalBypassAllowed(Bool)
    case setFirewallMode(FirewallMode)
    case setBlockQUICAndDoHBypassIPs(Bool)
    case setBlockVPNDatacenterIPRanges(Bool)
    case setAllowQUICCompatibilityOptOut(Bool)
    case addAllowedDomains([String])
    case removeAllowedDomains([String])
    case addBlockedDomains([String])
    case removeBlockedDomains([String])
    case addCascadeBlockedSites([String])
    case removeCascadeBlockedSites([String])
    case addAllowedWebPatterns([String])
    case removeAllowedWebPatterns([String])
    case addBlockedKeywords([String])
    case removeBlockedKeywords([String])
    case addIgnoredKeywords([String])
    case removeIgnoredKeywords([String])
    case setContextBrainEnabled(Bool)
    case addBrainStrictTopics([String])
    case removeBrainStrictTopics([String])
    case addBrainAllowedContextNotes([String])
    case removeBrainAllowedContextNotes([String])
    case setAllowlistExemptsKeywords(Bool)
    case setAutoTrustSafeAppleApps(Bool)
    case setAutoTrustedAppleAppExcluded(bundleID: String, excluded: Bool)
    case addTrustedScannerApps([String])
    case removeTrustedScannerApps([String])
    case addExtraScannedApps([String])
    case removeExtraScannedApps([String])
    case addTrustedScannerBinaries([WebFilterPolicy.TrustedScannerBinaryRule])
    case removeTrustedScannerBinaries([String])
    case setSafeSearchEnforced(Bool)
    case setHostsProtectionEnabled(Bool)
    case setCategoryPack(BlocklistCategoryPack, enabled: Bool)
    case setMixedServiceBlock(MixedService, scope: MixedServiceScope?)
    case setServiceBlock(serviceID: String, scope: MixedServiceScope?)
    case setServiceCategory(category: ServiceCategory, enabled: Bool)
    case setBlockAlternativeMirrors(Bool)
    case setAllowedPatternKeywordScan(pattern: String, scanKeywords: Bool)
    case setKeywordScope(KeywordBlockingScope)
    case setScanTypedTextFields(Bool)
    case setNonBrowserKeywordAction(NonBrowserKeywordAction)
    case setSearchEngineMode(SearchEngineEnforcementMode)
    case setApprovedSearchEngines(Set<String>)
    case setRemoteListsEnabled(Bool)
    case setRemoteListsBaseURL(String)
    case setRemoteAutoSync(enabled: Bool, intervalHours: Int)
    case setRemoteFeedGroup(RemoteFeedGroup, enabled: Bool)
    case setRemoteSearchEngineFeedMode(RemoteSearchEngineFeedMode)
    case setCommunityBlocklistFeed(RemoteBlocklistFeed, enabled: Bool)
    case addCustomBlocklistSubscription(CustomBlocklistSubscription)
    case setCustomBlocklistSubscriptionEnabled(id: String, enabled: Bool)
    case removeCustomBlocklistSubscription(id: String)
    case setBrowserProtectionLevel(BrowserProtectionLevel)
    case setBlockUnmanagedBrowsersBundle(Bool)
    case setManagedBrowsersEnabled(Bool)
    case setDisableIncognito(Bool)
    case setDisableHistoryDeletion(Bool)
    case setDisableGuestAndProfileCreation(Bool)
    case setDisableDeveloperTools(Bool)
    case setTextOnlyNoImagesMode(Bool)
    case addForcedExtensions([String])
    case removeForcedExtensions([String])
    case setForceBrowserDoH(Bool)
    case setBrowserDoHMode(BrowserDoHPolicyMode)
    case setBlockUnmanagedBrowsers(Bool)
    case setAutoDetectHeuristicBrowsers(Bool)
    case setAllowSafari(Bool)
    case setBlockEmbeddedWebViewApps(Bool)
    case addBlockedBrowserNames([String])
    case removeBlockedBrowserNames([String])
    case setBlockInternalBrowserEscapeRoutes(Bool)
    case setBlockInstallerDownloads(Bool)
    case setStrictYouTubeRestrict(Bool)
    case setYouTubeMode(YouTubeRestrictionMode)
    case setLockSafeSearchURLParameters(Bool)
    case setBlockICloudPrivateRelay(Bool)
    case setAllowedManagedBrowsers(Set<ManagedBrowserKind>)
    case setBlockUnapprovedExtensions(Bool)
    case setProtectForcedExtensionSettingsOnDisk(Bool)
    case setLockBrowserProxyDirect(Bool)
    case setDistractionRemovalPreset(DistractionRemovalPreset, enabled: Bool)
    case upsertBrowserMediaRule(BrowserMediaRule)
    case removeBrowserMediaRule(id: UUID)
    case setBrowserBlockPageStyle(BrowserBlockPageStyle)
    case setExtensionTamperWatchdogEnabled(Bool)
    case setCompanionExtensionID(String)
    case setExtensionVisualShieldEnabled(Bool)
    case setExtensionVisualShieldMode(String)
    case setExtensionVisualShieldSensitivity(String)
    case setFocusModeEnabled(Bool)
    case addAlwaysBlockedApps([String])
    case removeAlwaysBlockedApps([String])
    case addBlockedApps([String])
    case removeBlockedApps([String])
    case lockFocusSession(until: Date)
    case lockFrozenScreen(until: Date)
    case setDailySchedule(DailyScheduleWindow)
    case setDailyAllowance(DailyAllowanceConfig)
    case startAllowanceBreak(minutes: Int)
    case endAllowanceBreakEarly
    case upsertBlockSet(IndependentBlockSet)
    case removeBlockSet(id: UUID)
    case setNewAppGuardMode(NewAppGuardMode, baselineApprovedApps: Set<String>)
    case setAppProtectionMode(AppProtectionMode, baselineApprovedApps: Set<String>)
    case setSmartQuarantineScope(SmartQuarantineScope)
    case requestInstallWindow(durationMinutes: Int, baselineBundleIDs: Set<String>)
    case endInstallWindowEarly
    case addDeveloperWorkspace(folderPath: String, displayName: String?)
    case removeDeveloperWorkspace(id: UUID)
    case setAuditLearningWindowPreset(AuditLearningWindowPreset)
    case approveNewApp(identifier: String, isBrowserOrWebEngine: Bool)
    case approveInboxApp(groupKey: String, scope: AppTrustScope, confirmedMegaPublisher: Bool)
    case dismissInboxApp(groupKey: String)
    case applyLearningInboxBatch(groupKeys: [String], promoteToMode: NewAppGuardMode?)
    case addAppTrustRule(AppTrustRule)
    case removeAppTrustRule(id: UUID)
    case revokeApprovedApp(identifier: String)
    case protectApp(ProtectedAppEntry)
    case unprotectApp(id: String)
    case requestProtectedAppUpdateWindow(id: String, durationMinutes: Int)
    case endProtectedAppUpdateWindow(id: String)
    case protectFolder(ProtectedFolderEntry)
    case unprotectFolder(id: String)
    case setTamperProtectionTier(TamperProtectionTier)
    case setDaemonProtectionEnabled(Bool)
    case setSystemTimeAndAuthProtectionEnabled(Bool)
    case setCLISelfProtectionLevel(CLISelfProtectionLevel)
    case setBlockTerminalAndActivityMonitor(Bool)
    case setLockEnforcementFilesImmutable(Bool)
    case setBlockVPNAndProxyApps(Bool)
    case setBlockIPhoneMirroring(Bool)
    case setBlockVMsAndRemoteDesktop(Bool)
    case setBlockSSHTunnels(Bool)
    case setProtectSensitiveSettingsPanes(Bool)
    case setAutoInstallVerifiedUpdates(Bool)
    case addBlockedSettingsItems([String])
    case removeBlockedSettingsItems([String])
    case setSettingsRuleCustomDelay(rule: String, delaySeconds: TimeInterval?)
    case setDemoteAdminWhileLocked(Bool)
    case setAdminPrivilegeCustomDelay(TimeInterval?)
    case requestTemporaryAdminWindow(durationMinutes: Int)
    case endTemporaryAdminWindow
    case requestProfileRemovalPasscode
    case requestUninstall
    case setCustodianPublicKey(publicKeyBase64: String?, label: String?)
    case setWitnessWebhook(
        url: String?,
        notifyOnTamper: Bool,
        notifyOnCooldown: Bool,
        notifyOnOverride: Bool,
        notifyOnUninstall: Bool
    )
    case setCommitmentNote(String)
    case setCooldownReflectionSeconds(Int)
    case setCooldownReflectionCriticalOnly(Bool)
    case setHardwareBootLockMode(HardwareBootLockMode)
    case requestDisarmHardwareRecoveryLock

    public init(_ action: PolicyAction) {
        switch action {
        case let .setStandardDelay(value): self = .setStandardDelay(value)
        case let .setCriticalMinimumDelay(value): self = .setCriticalMinimumDelay(value)
        case let .setUnifiedCooldownDelay(value): self = .setUnifiedCooldownDelay(value)
        case let .setPermitDirectTightening(value): self = .setPermitDirectTightening(value)
        case let .setPasscode(newPasscode, currentPasscode):
            self = .setPasscode(newPasscode: newPasscode, currentPasscode: currentPasscode)
        case let .clearPasscode(currentPasscode):
            self = .clearPasscode(currentPasscode: currentPasscode)
        case let .setDNSProtectionBundle(value): self = .setDNSProtectionBundle(value)
        case let .setDNSEnforcement(value): self = .setDNSEnforcement(value)
        case let .setDNSProvider(value): self = .setDNSProvider(value)
        case let .setPFPortBlock(value): self = .setPFPortBlock(value)
        case let .setCaptivePortalBypassAllowed(value): self = .setCaptivePortalBypassAllowed(value)
        case let .setFirewallMode(value): self = .setFirewallMode(value)
        case let .setBlockQUICAndDoHBypassIPs(value): self = .setBlockQUICAndDoHBypassIPs(value)
        case let .setBlockVPNDatacenterIPRanges(value): self = .setBlockVPNDatacenterIPRanges(value)
        case let .setAllowQUICCompatibilityOptOut(value): self = .setAllowQUICCompatibilityOptOut(value)
        case let .addAllowedDomains(value): self = .addAllowedDomains(value)
        case let .removeAllowedDomains(value): self = .removeAllowedDomains(value)
        case let .addBlockedDomains(value): self = .addBlockedDomains(value)
        case let .removeBlockedDomains(value): self = .removeBlockedDomains(value)
        case let .addCascadeBlockedSites(value): self = .addCascadeBlockedSites(value)
        case let .removeCascadeBlockedSites(value): self = .removeCascadeBlockedSites(value)
        case let .addAllowedWebPatterns(value): self = .addAllowedWebPatterns(value)
        case let .removeAllowedWebPatterns(value): self = .removeAllowedWebPatterns(value)
        case let .addBlockedKeywords(value): self = .addBlockedKeywords(value)
        case let .removeBlockedKeywords(value): self = .removeBlockedKeywords(value)
        case let .addIgnoredKeywords(value): self = .addIgnoredKeywords(value)
        case let .removeIgnoredKeywords(value): self = .removeIgnoredKeywords(value)
        case let .setContextBrainEnabled(value): self = .setContextBrainEnabled(value)
        case let .addBrainStrictTopics(value): self = .addBrainStrictTopics(value)
        case let .removeBrainStrictTopics(value): self = .removeBrainStrictTopics(value)
        case let .addBrainAllowedContextNotes(value): self = .addBrainAllowedContextNotes(value)
        case let .removeBrainAllowedContextNotes(value): self = .removeBrainAllowedContextNotes(value)
        case let .setAllowlistExemptsKeywords(value): self = .setAllowlistExemptsKeywords(value)
        case let .setAutoTrustSafeAppleApps(value): self = .setAutoTrustSafeAppleApps(value)
        case let .setAutoTrustedAppleAppExcluded(bundleID, excluded): self = .setAutoTrustedAppleAppExcluded(bundleID: bundleID, excluded: excluded)
        case let .addTrustedScannerApps(value): self = .addTrustedScannerApps(value)
        case let .removeTrustedScannerApps(value): self = .removeTrustedScannerApps(value)
        case let .addExtraScannedApps(value): self = .addExtraScannedApps(value)
        case let .removeExtraScannedApps(value): self = .removeExtraScannedApps(value)
        case let .addTrustedScannerBinaries(value): self = .addTrustedScannerBinaries(value)
        case let .removeTrustedScannerBinaries(value): self = .removeTrustedScannerBinaries(value)
        case let .setSafeSearchEnforced(value): self = .setSafeSearchEnforced(value)
        case let .setHostsProtectionEnabled(value): self = .setHostsProtectionEnabled(value)
        case let .setCategoryPack(pack, enabled): self = .setCategoryPack(pack, enabled: enabled)
        case let .setMixedServiceBlock(service, scope): self = .setMixedServiceBlock(service, scope: scope)
        case let .setServiceBlock(serviceID, scope): self = .setServiceBlock(serviceID: serviceID, scope: scope)
        case let .setServiceCategory(category, enabled): self = .setServiceCategory(category: category, enabled: enabled)
        case let .setBlockAlternativeMirrors(value): self = .setBlockAlternativeMirrors(value)
        case let .setAllowedPatternKeywordScan(pattern, scanKeywords): self = .setAllowedPatternKeywordScan(pattern: pattern, scanKeywords: scanKeywords)
        case let .setKeywordScope(value): self = .setKeywordScope(value)
        case let .setScanTypedTextFields(value): self = .setScanTypedTextFields(value)
        case let .setNonBrowserKeywordAction(value): self = .setNonBrowserKeywordAction(value)
        case let .setSearchEngineMode(value): self = .setSearchEngineMode(value)
        case let .setApprovedSearchEngines(value): self = .setApprovedSearchEngines(value)
        case let .setRemoteListsEnabled(value): self = .setRemoteListsEnabled(value)
        case let .setRemoteListsBaseURL(value): self = .setRemoteListsBaseURL(value)
        case let .setRemoteAutoSync(enabled, interval): self = .setRemoteAutoSync(enabled: enabled, intervalHours: interval)
        case let .setRemoteFeedGroup(group, enabled): self = .setRemoteFeedGroup(group, enabled: enabled)
        case let .setRemoteSearchEngineFeedMode(value): self = .setRemoteSearchEngineFeedMode(value)
        case let .setCommunityBlocklistFeed(feed, enabled): self = .setCommunityBlocklistFeed(feed, enabled: enabled)
        case let .addCustomBlocklistSubscription(sub): self = .addCustomBlocklistSubscription(sub)
        case let .setCustomBlocklistSubscriptionEnabled(id, enabled): self = .setCustomBlocklistSubscriptionEnabled(id: id, enabled: enabled)
        case let .removeCustomBlocklistSubscription(id): self = .removeCustomBlocklistSubscription(id: id)
        case let .setBrowserProtectionLevel(value): self = .setBrowserProtectionLevel(value)
        case let .setBlockUnmanagedBrowsersBundle(value): self = .setBlockUnmanagedBrowsersBundle(value)
        case let .setManagedBrowsersEnabled(value): self = .setManagedBrowsersEnabled(value)
        case let .setDisableIncognito(value): self = .setDisableIncognito(value)
        case let .setDisableHistoryDeletion(value): self = .setDisableHistoryDeletion(value)
        case let .setDisableGuestAndProfileCreation(value): self = .setDisableGuestAndProfileCreation(value)
        case let .setDisableDeveloperTools(value): self = .setDisableDeveloperTools(value)
        case let .setTextOnlyNoImagesMode(value): self = .setTextOnlyNoImagesMode(value)
        case let .addForcedExtensions(value): self = .addForcedExtensions(value)
        case let .removeForcedExtensions(value): self = .removeForcedExtensions(value)
        case let .setForceBrowserDoH(value): self = .setForceBrowserDoH(value)
        case let .setBrowserDoHMode(value): self = .setBrowserDoHMode(value)
        case let .setBlockUnmanagedBrowsers(value): self = .setBlockUnmanagedBrowsers(value)
        case let .setAutoDetectHeuristicBrowsers(value): self = .setAutoDetectHeuristicBrowsers(value)
        case let .setAllowSafari(value): self = .setAllowSafari(value)
        case let .setBlockEmbeddedWebViewApps(value): self = .setBlockEmbeddedWebViewApps(value)
        case let .addBlockedBrowserNames(value): self = .addBlockedBrowserNames(value)
        case let .removeBlockedBrowserNames(value): self = .removeBlockedBrowserNames(value)
        case let .setBlockInternalBrowserEscapeRoutes(value): self = .setBlockInternalBrowserEscapeRoutes(value)
        case let .setBlockInstallerDownloads(value): self = .setBlockInstallerDownloads(value)
        case let .setStrictYouTubeRestrict(value): self = .setStrictYouTubeRestrict(value)
        case let .setYouTubeMode(value): self = .setYouTubeMode(value)
        case let .setLockSafeSearchURLParameters(value): self = .setLockSafeSearchURLParameters(value)
        case let .setBlockICloudPrivateRelay(value): self = .setBlockICloudPrivateRelay(value)
        case let .setAllowedManagedBrowsers(value): self = .setAllowedManagedBrowsers(value)
        case let .setBlockUnapprovedExtensions(value): self = .setBlockUnapprovedExtensions(value)
        case let .setProtectForcedExtensionSettingsOnDisk(value): self = .setProtectForcedExtensionSettingsOnDisk(value)
        case let .setLockBrowserProxyDirect(value): self = .setLockBrowserProxyDirect(value)
        case let .setDistractionRemovalPreset(preset, enabled): self = .setDistractionRemovalPreset(preset, enabled: enabled)
        case let .upsertBrowserMediaRule(rule): self = .upsertBrowserMediaRule(rule)
        case let .removeBrowserMediaRule(id): self = .removeBrowserMediaRule(id: id)
        case let .setBrowserBlockPageStyle(style): self = .setBrowserBlockPageStyle(style)
        case let .setExtensionTamperWatchdogEnabled(value): self = .setExtensionTamperWatchdogEnabled(value)
        case let .setCompanionExtensionID(value): self = .setCompanionExtensionID(value)
        case let .setExtensionVisualShieldEnabled(value): self = .setExtensionVisualShieldEnabled(value)
        case let .setExtensionVisualShieldMode(value): self = .setExtensionVisualShieldMode(value)
        case let .setExtensionVisualShieldSensitivity(value): self = .setExtensionVisualShieldSensitivity(value)
        case let .setFocusModeEnabled(value): self = .setFocusModeEnabled(value)
        case let .addAlwaysBlockedApps(value): self = .addAlwaysBlockedApps(value)
        case let .removeAlwaysBlockedApps(value): self = .removeAlwaysBlockedApps(value)
        case let .addBlockedApps(value): self = .addBlockedApps(value)
        case let .removeBlockedApps(value): self = .removeBlockedApps(value)
        case let .lockFocusSession(until): self = .lockFocusSession(until: until)
        case let .lockFrozenScreen(until): self = .lockFrozenScreen(until: until)
        case let .setDailySchedule(schedule): self = .setDailySchedule(schedule)
        case let .setDailyAllowance(allowance): self = .setDailyAllowance(allowance)
        case let .startAllowanceBreak(minutes): self = .startAllowanceBreak(minutes: minutes)
        case .endAllowanceBreakEarly: self = .endAllowanceBreakEarly
        case let .upsertBlockSet(set): self = .upsertBlockSet(set)
        case let .removeBlockSet(id): self = .removeBlockSet(id: id)
        case let .setNewAppGuardMode(mode, baseline):
            self = .setNewAppGuardMode(mode, baselineApprovedApps: baseline)
        case let .setAppProtectionMode(mode, baseline):
            self = .setAppProtectionMode(mode, baselineApprovedApps: baseline)
        case let .setSmartQuarantineScope(scope):
            self = .setSmartQuarantineScope(scope)
        case let .requestInstallWindow(minutes, baseline):
            self = .requestInstallWindow(durationMinutes: minutes, baselineBundleIDs: baseline)
        case .endInstallWindowEarly:
            self = .endInstallWindowEarly
        case let .addDeveloperWorkspace(folderPath, displayName):
            self = .addDeveloperWorkspace(folderPath: folderPath, displayName: displayName)
        case let .removeDeveloperWorkspace(id):
            self = .removeDeveloperWorkspace(id: id)
        case let .setAuditLearningWindowPreset(preset):
            self = .setAuditLearningWindowPreset(preset)
        case let .approveNewApp(identifier, isBrowser):
            self = .approveNewApp(identifier: identifier, isBrowserOrWebEngine: isBrowser)
        case let .approveInboxApp(groupKey, scope, confirmed):
            self = .approveInboxApp(groupKey: groupKey, scope: scope, confirmedMegaPublisher: confirmed)
        case let .dismissInboxApp(groupKey):
            self = .dismissInboxApp(groupKey: groupKey)
        case let .applyLearningInboxBatch(groupKeys, promoteToMode):
            self = .applyLearningInboxBatch(groupKeys: groupKeys, promoteToMode: promoteToMode)
        case let .addAppTrustRule(rule):
            self = .addAppTrustRule(rule)
        case let .removeAppTrustRule(id):
            self = .removeAppTrustRule(id: id)
        case let .revokeApprovedApp(identifier):
            self = .revokeApprovedApp(identifier: identifier)
        case let .protectApp(entry): self = .protectApp(entry)
        case let .unprotectApp(id): self = .unprotectApp(id: id)
        case let .requestProtectedAppUpdateWindow(id, durationMinutes):
            self = .requestProtectedAppUpdateWindow(id: id, durationMinutes: durationMinutes)
        case let .endProtectedAppUpdateWindow(id):
            self = .endProtectedAppUpdateWindow(id: id)
        case let .protectFolder(entry): self = .protectFolder(entry)
        case let .unprotectFolder(id): self = .unprotectFolder(id: id)
        case let .setTamperProtectionTier(tier): self = .setTamperProtectionTier(tier)
        case let .setDaemonProtectionEnabled(value): self = .setDaemonProtectionEnabled(value)
        case let .setSystemTimeAndAuthProtectionEnabled(value):
            self = .setSystemTimeAndAuthProtectionEnabled(value)
        case let .setCLISelfProtectionLevel(level):
            self = .setCLISelfProtectionLevel(level)
        case let .setBlockTerminalAndActivityMonitor(value):
            self = .setBlockTerminalAndActivityMonitor(value)
        case let .setLockEnforcementFilesImmutable(value):
            self = .setLockEnforcementFilesImmutable(value)
        case let .setBlockVPNAndProxyApps(value):
            self = .setBlockVPNAndProxyApps(value)
        case let .setBlockIPhoneMirroring(value):
            self = .setBlockIPhoneMirroring(value)
        case let .setBlockVMsAndRemoteDesktop(value):
            self = .setBlockVMsAndRemoteDesktop(value)
        case let .setBlockSSHTunnels(value):
            self = .setBlockSSHTunnels(value)
        case let .setProtectSensitiveSettingsPanes(value):
            self = .setProtectSensitiveSettingsPanes(value)
        case let .setAutoInstallVerifiedUpdates(value):
            self = .setAutoInstallVerifiedUpdates(value)
        case let .addBlockedSettingsItems(items):
            self = .addBlockedSettingsItems(items)
        case let .removeBlockedSettingsItems(items):
            self = .removeBlockedSettingsItems(items)
        case let .setSettingsRuleCustomDelay(rule, delaySeconds):
            self = .setSettingsRuleCustomDelay(rule: rule, delaySeconds: delaySeconds)
        case let .setDemoteAdminWhileLocked(value):
            self = .setDemoteAdminWhileLocked(value)
        case let .setAdminPrivilegeCustomDelay(delaySeconds):
            self = .setAdminPrivilegeCustomDelay(delaySeconds)
        case let .requestTemporaryAdminWindow(durationMinutes):
            self = .requestTemporaryAdminWindow(durationMinutes: durationMinutes)
        case .endTemporaryAdminWindow:
            self = .endTemporaryAdminWindow
        case .requestProfileRemovalPasscode: self = .requestProfileRemovalPasscode
        case .requestUninstall: self = .requestUninstall
        case let .setCustodianPublicKey(pubKey, label):
            self = .setCustodianPublicKey(publicKeyBase64: pubKey, label: label)
        case let .setWitnessWebhook(url, tamper, cooldown, override, uninstall):
            self = .setWitnessWebhook(
                url: url,
                notifyOnTamper: tamper,
                notifyOnCooldown: cooldown,
                notifyOnOverride: override,
                notifyOnUninstall: uninstall
            )
        case let .setCommitmentNote(note):
            self = .setCommitmentNote(note)
        case let .setCooldownReflectionSeconds(seconds):
            self = .setCooldownReflectionSeconds(seconds)
        case let .setCooldownReflectionCriticalOnly(criticalOnly):
            self = .setCooldownReflectionCriticalOnly(criticalOnly)
        case let .setHardwareBootLockMode(mode):
            self = .setHardwareBootLockMode(mode)
        case .requestDisarmHardwareRecoveryLock:
            self = .requestDisarmHardwareRecoveryLock
        }
    }

    public var policyAction: PolicyAction {
        switch self {
        case let .setStandardDelay(value): return .setStandardDelay(value)
        case let .setCriticalMinimumDelay(value): return .setCriticalMinimumDelay(value)
        case let .setUnifiedCooldownDelay(value): return .setUnifiedCooldownDelay(value)
        case let .setPermitDirectTightening(value): return .setPermitDirectTightening(value)
        case let .setPasscode(newPasscode, currentPasscode):
            return .setPasscode(newPasscode: newPasscode, currentPasscode: currentPasscode)
        case let .clearPasscode(currentPasscode):
            return .clearPasscode(currentPasscode: currentPasscode)
        case let .setDNSProtectionBundle(value): return .setDNSProtectionBundle(value)
        case let .setDNSEnforcement(value): return .setDNSEnforcement(value)
        case let .setDNSProvider(value): return .setDNSProvider(value)
        case let .setPFPortBlock(value): return .setPFPortBlock(value)
        case let .setCaptivePortalBypassAllowed(value): return .setCaptivePortalBypassAllowed(value)
        case let .setFirewallMode(value): return .setFirewallMode(value)
        case let .setBlockQUICAndDoHBypassIPs(value): return .setBlockQUICAndDoHBypassIPs(value)
        case let .setBlockVPNDatacenterIPRanges(value): return .setBlockVPNDatacenterIPRanges(value)
        case let .setAllowQUICCompatibilityOptOut(value): return .setAllowQUICCompatibilityOptOut(value)
        case let .addAllowedDomains(value): return .addAllowedDomains(value)
        case let .removeAllowedDomains(value): return .removeAllowedDomains(value)
        case let .addBlockedDomains(value): return .addBlockedDomains(value)
        case let .removeBlockedDomains(value): return .removeBlockedDomains(value)
        case let .addCascadeBlockedSites(value): return .addCascadeBlockedSites(value)
        case let .removeCascadeBlockedSites(value): return .removeCascadeBlockedSites(value)
        case let .addAllowedWebPatterns(value): return .addAllowedWebPatterns(value)
        case let .removeAllowedWebPatterns(value): return .removeAllowedWebPatterns(value)
        case let .addBlockedKeywords(value): return .addBlockedKeywords(value)
        case let .removeBlockedKeywords(value): return .removeBlockedKeywords(value)
        case let .addIgnoredKeywords(value): return .addIgnoredKeywords(value)
        case let .removeIgnoredKeywords(value): return .removeIgnoredKeywords(value)
        case let .setContextBrainEnabled(value): return .setContextBrainEnabled(value)
        case let .addBrainStrictTopics(value): return .addBrainStrictTopics(value)
        case let .removeBrainStrictTopics(value): return .removeBrainStrictTopics(value)
        case let .addBrainAllowedContextNotes(value): return .addBrainAllowedContextNotes(value)
        case let .removeBrainAllowedContextNotes(value): return .removeBrainAllowedContextNotes(value)
        case let .setAllowlistExemptsKeywords(value): return .setAllowlistExemptsKeywords(value)
        case let .setAutoTrustSafeAppleApps(value): return .setAutoTrustSafeAppleApps(value)
        case let .setAutoTrustedAppleAppExcluded(bundleID, excluded): return .setAutoTrustedAppleAppExcluded(bundleID: bundleID, excluded: excluded)
        case let .addTrustedScannerApps(value): return .addTrustedScannerApps(value)
        case let .removeTrustedScannerApps(value): return .removeTrustedScannerApps(value)
        case let .addExtraScannedApps(value): return .addExtraScannedApps(value)
        case let .removeExtraScannedApps(value): return .removeExtraScannedApps(value)
        case let .addTrustedScannerBinaries(value): return .addTrustedScannerBinaries(value)
        case let .removeTrustedScannerBinaries(value): return .removeTrustedScannerBinaries(value)
        case let .setSafeSearchEnforced(value): return .setSafeSearchEnforced(value)
        case let .setHostsProtectionEnabled(value): return .setHostsProtectionEnabled(value)
        case let .setCategoryPack(pack, enabled): return .setCategoryPack(pack, enabled: enabled)
        case let .setMixedServiceBlock(service, scope): return .setMixedServiceBlock(service, scope: scope)
        case let .setServiceBlock(serviceID, scope): return .setServiceBlock(serviceID: serviceID, scope: scope)
        case let .setServiceCategory(category, enabled): return .setServiceCategory(category: category, enabled: enabled)
        case let .setBlockAlternativeMirrors(value): return .setBlockAlternativeMirrors(value)
        case let .setAllowedPatternKeywordScan(pattern, scanKeywords): return .setAllowedPatternKeywordScan(pattern: pattern, scanKeywords: scanKeywords)
        case let .setKeywordScope(value): return .setKeywordScope(value)
        case let .setScanTypedTextFields(value): return .setScanTypedTextFields(value)
        case let .setNonBrowserKeywordAction(value): return .setNonBrowserKeywordAction(value)
        case let .setSearchEngineMode(value): return .setSearchEngineMode(value)
        case let .setApprovedSearchEngines(value): return .setApprovedSearchEngines(value)
        case let .setRemoteListsEnabled(value): return .setRemoteListsEnabled(value)
        case let .setRemoteListsBaseURL(value): return .setRemoteListsBaseURL(value)
        case let .setRemoteAutoSync(enabled, interval): return .setRemoteAutoSync(enabled: enabled, intervalHours: interval)
        case let .setRemoteFeedGroup(group, enabled): return .setRemoteFeedGroup(group, enabled: enabled)
        case let .setRemoteSearchEngineFeedMode(value): return .setRemoteSearchEngineFeedMode(value)
        case let .setCommunityBlocklistFeed(feed, enabled): return .setCommunityBlocklistFeed(feed, enabled: enabled)
        case let .addCustomBlocklistSubscription(sub): return .addCustomBlocklistSubscription(sub)
        case let .setCustomBlocklistSubscriptionEnabled(id, enabled): return .setCustomBlocklistSubscriptionEnabled(id: id, enabled: enabled)
        case let .removeCustomBlocklistSubscription(id): return .removeCustomBlocklistSubscription(id: id)
        case let .setBrowserProtectionLevel(value): return .setBrowserProtectionLevel(value)
        case let .setBlockUnmanagedBrowsersBundle(value): return .setBlockUnmanagedBrowsersBundle(value)
        case let .setManagedBrowsersEnabled(value): return .setManagedBrowsersEnabled(value)
        case let .setDisableIncognito(value): return .setDisableIncognito(value)
        case let .setDisableHistoryDeletion(value): return .setDisableHistoryDeletion(value)
        case let .setDisableGuestAndProfileCreation(value): return .setDisableGuestAndProfileCreation(value)
        case let .setDisableDeveloperTools(value): return .setDisableDeveloperTools(value)
        case let .setTextOnlyNoImagesMode(value): return .setTextOnlyNoImagesMode(value)
        case let .addForcedExtensions(value): return .addForcedExtensions(value)
        case let .removeForcedExtensions(value): return .removeForcedExtensions(value)
        case let .setForceBrowserDoH(value): return .setForceBrowserDoH(value)
        case let .setBrowserDoHMode(value): return .setBrowserDoHMode(value)
        case let .setBlockUnmanagedBrowsers(value): return .setBlockUnmanagedBrowsers(value)
        case let .setAutoDetectHeuristicBrowsers(value): return .setAutoDetectHeuristicBrowsers(value)
        case let .setAllowSafari(value): return .setAllowSafari(value)
        case let .setBlockEmbeddedWebViewApps(value): return .setBlockEmbeddedWebViewApps(value)
        case let .addBlockedBrowserNames(value): return .addBlockedBrowserNames(value)
        case let .removeBlockedBrowserNames(value): return .removeBlockedBrowserNames(value)
        case let .setBlockInternalBrowserEscapeRoutes(value): return .setBlockInternalBrowserEscapeRoutes(value)
        case let .setBlockInstallerDownloads(value): return .setBlockInstallerDownloads(value)
        case let .setStrictYouTubeRestrict(value): return .setStrictYouTubeRestrict(value)
        case let .setYouTubeMode(value): return .setYouTubeMode(value)
        case let .setLockSafeSearchURLParameters(value): return .setLockSafeSearchURLParameters(value)
        case let .setBlockICloudPrivateRelay(value): return .setBlockICloudPrivateRelay(value)
        case let .setAllowedManagedBrowsers(value): return .setAllowedManagedBrowsers(value)
        case let .setBlockUnapprovedExtensions(value): return .setBlockUnapprovedExtensions(value)
        case let .setProtectForcedExtensionSettingsOnDisk(value): return .setProtectForcedExtensionSettingsOnDisk(value)
        case let .setLockBrowserProxyDirect(value): return .setLockBrowserProxyDirect(value)
        case let .setDistractionRemovalPreset(preset, enabled): return .setDistractionRemovalPreset(preset, enabled: enabled)
        case let .upsertBrowserMediaRule(rule): return .upsertBrowserMediaRule(rule)
        case let .removeBrowserMediaRule(id): return .removeBrowserMediaRule(id: id)
        case let .setBrowserBlockPageStyle(style): return .setBrowserBlockPageStyle(style)
        case let .setExtensionTamperWatchdogEnabled(value): return .setExtensionTamperWatchdogEnabled(value)
        case let .setCompanionExtensionID(value): return .setCompanionExtensionID(value)
        case let .setExtensionVisualShieldEnabled(value): return .setExtensionVisualShieldEnabled(value)
        case let .setExtensionVisualShieldMode(value): return .setExtensionVisualShieldMode(value)
        case let .setExtensionVisualShieldSensitivity(value): return .setExtensionVisualShieldSensitivity(value)
        case let .setFocusModeEnabled(value): return .setFocusModeEnabled(value)
        case let .addAlwaysBlockedApps(value): return .addAlwaysBlockedApps(value)
        case let .removeAlwaysBlockedApps(value): return .removeAlwaysBlockedApps(value)
        case let .addBlockedApps(value): return .addBlockedApps(value)
        case let .removeBlockedApps(value): return .removeBlockedApps(value)
        case let .lockFocusSession(until): return .lockFocusSession(until: until)
        case let .lockFrozenScreen(until): return .lockFrozenScreen(until: until)
        case let .setDailySchedule(schedule): return .setDailySchedule(schedule)
        case let .setDailyAllowance(allowance): return .setDailyAllowance(allowance)
        case let .startAllowanceBreak(minutes): return .startAllowanceBreak(minutes: minutes)
        case .endAllowanceBreakEarly: return .endAllowanceBreakEarly
        case let .upsertBlockSet(set): return .upsertBlockSet(set)
        case let .removeBlockSet(id): return .removeBlockSet(id: id)
        case let .setNewAppGuardMode(mode, baseline):
            return .setNewAppGuardMode(mode, baselineApprovedApps: baseline)
        case let .setAppProtectionMode(mode, baseline):
            return .setAppProtectionMode(mode, baselineApprovedApps: baseline)
        case let .setSmartQuarantineScope(scope):
            return .setSmartQuarantineScope(scope)
        case let .requestInstallWindow(minutes, baseline):
            return .requestInstallWindow(durationMinutes: minutes, baselineBundleIDs: baseline)
        case .endInstallWindowEarly:
            return .endInstallWindowEarly
        case let .addDeveloperWorkspace(folderPath, displayName):
            return .addDeveloperWorkspace(folderPath: folderPath, displayName: displayName)
        case let .removeDeveloperWorkspace(id):
            return .removeDeveloperWorkspace(id: id)
        case let .setAuditLearningWindowPreset(preset):
            return .setAuditLearningWindowPreset(preset)
        case let .approveNewApp(identifier, isBrowser):
            return .approveNewApp(identifier: identifier, isBrowserOrWebEngine: isBrowser)
        case let .approveInboxApp(groupKey, scope, confirmed):
            return .approveInboxApp(groupKey: groupKey, scope: scope, confirmedMegaPublisher: confirmed)
        case let .dismissInboxApp(groupKey):
            return .dismissInboxApp(groupKey: groupKey)
        case let .applyLearningInboxBatch(groupKeys, promoteToMode):
            return .applyLearningInboxBatch(groupKeys: groupKeys, promoteToMode: promoteToMode)
        case let .addAppTrustRule(rule):
            return .addAppTrustRule(rule)
        case let .removeAppTrustRule(id):
            return .removeAppTrustRule(id: id)
        case let .revokeApprovedApp(identifier):
            return .revokeApprovedApp(identifier: identifier)
        case let .protectApp(entry): return .protectApp(entry)
        case let .unprotectApp(id): return .unprotectApp(id: id)
        case let .requestProtectedAppUpdateWindow(id, durationMinutes):
            return .requestProtectedAppUpdateWindow(id: id, durationMinutes: durationMinutes)
        case let .endProtectedAppUpdateWindow(id):
            return .endProtectedAppUpdateWindow(id: id)
        case let .protectFolder(entry): return .protectFolder(entry)
        case let .unprotectFolder(id): return .unprotectFolder(id: id)
        case let .setTamperProtectionTier(tier): return .setTamperProtectionTier(tier)
        case let .setDaemonProtectionEnabled(value): return .setDaemonProtectionEnabled(value)
        case let .setSystemTimeAndAuthProtectionEnabled(value):
            return .setSystemTimeAndAuthProtectionEnabled(value)
        case let .setCLISelfProtectionLevel(level):
            return .setCLISelfProtectionLevel(level)
        case let .setBlockTerminalAndActivityMonitor(value):
            return .setBlockTerminalAndActivityMonitor(value)
        case let .setLockEnforcementFilesImmutable(value):
            return .setLockEnforcementFilesImmutable(value)
        case let .setBlockVPNAndProxyApps(value):
            return .setBlockVPNAndProxyApps(value)
        case let .setBlockIPhoneMirroring(value):
            return .setBlockIPhoneMirroring(value)
        case let .setBlockVMsAndRemoteDesktop(value):
            return .setBlockVMsAndRemoteDesktop(value)
        case let .setBlockSSHTunnels(value):
            return .setBlockSSHTunnels(value)
        case let .setProtectSensitiveSettingsPanes(value):
            return .setProtectSensitiveSettingsPanes(value)
        case let .setAutoInstallVerifiedUpdates(value):
            return .setAutoInstallVerifiedUpdates(value)
        case let .addBlockedSettingsItems(items):
            return .addBlockedSettingsItems(items)
        case let .removeBlockedSettingsItems(items):
            return .removeBlockedSettingsItems(items)
        case let .setSettingsRuleCustomDelay(rule, delaySeconds):
            return .setSettingsRuleCustomDelay(rule: rule, delaySeconds: delaySeconds)
        case let .setDemoteAdminWhileLocked(value):
            return .setDemoteAdminWhileLocked(value)
        case let .setAdminPrivilegeCustomDelay(delaySeconds):
            return .setAdminPrivilegeCustomDelay(delaySeconds)
        case let .requestTemporaryAdminWindow(durationMinutes):
            return .requestTemporaryAdminWindow(durationMinutes: durationMinutes)
        case .endTemporaryAdminWindow:
            return .endTemporaryAdminWindow
        case .requestProfileRemovalPasscode: return .requestProfileRemovalPasscode
        case .requestUninstall: return .requestUninstall
        case let .setCustodianPublicKey(pubKey, label):
            return .setCustodianPublicKey(publicKeyBase64: pubKey, label: label)
        case let .setWitnessWebhook(url, tamper, cooldown, override, uninstall):
            return .setWitnessWebhook(
                url: url,
                notifyOnTamper: tamper,
                notifyOnCooldown: cooldown,
                notifyOnOverride: override,
                notifyOnUninstall: uninstall
            )
        case let .setCommitmentNote(note):
            return .setCommitmentNote(note)
        case let .setCooldownReflectionSeconds(seconds):
            return .setCooldownReflectionSeconds(seconds)
        case let .setCooldownReflectionCriticalOnly(criticalOnly):
            return .setCooldownReflectionCriticalOnly(criticalOnly)
        case let .setHardwareBootLockMode(mode):
            return .setHardwareBootLockMode(mode)
        case .requestDisarmHardwareRecoveryLock:
            return .requestDisarmHardwareRecoveryLock
        }
    }
}

/// Typed IPC responses returned by `coreguardd`.
public enum DaemonResponse: Codable, Equatable, Sendable {
    case pong(version: String)
    case extensionHeartbeatAck(version: String, policyRevision: Int)
    case ok
    case snapshot(DaemonSnapshot)
    case actionApplied(message: String, snapshot: DaemonSnapshot)
    case actionQueued(PendingChange, snapshot: DaemonSnapshot)
    case mobileConfigExported(MobileConfigExportPayload, snapshot: DaemonSnapshot)
    case profilePasscodesRevealed(RevealedProfilePasscodes, snapshot: DaemonSnapshot)
    case remoteBlocklistBundle(RemoteBlocklistBundle, snapshot: DaemonSnapshot)
    case appUpdateStatus(AppUpdateStatus)
    case appUpdateInstalled(newVersion: String, message: String)
    case witnessTestResult(success: Bool, message: String)
    case recoveryLockCardPrepared(cardJSON: String, checkTag: String, snapshot: DaemonSnapshot)
    case noOp(snapshot: DaemonSnapshot)
    case error(message: String)
}

/// Helper JSON codec configured consistently for IPC and state persistence.
public enum CoreGuardCodec {
    public static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    public static func makePrettyEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return encoder
    }

    public static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}

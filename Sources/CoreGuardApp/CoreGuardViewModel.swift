import AppKit
import CorePolicy
import Darwin
import Foundation
import Observation
import Security
import UniformTypeIdentifiers
import UserNotifications
import os

public enum SidebarTab: String, CaseIterable, Identifiable, Sendable {
    case dashboard = "Dashboard"
    case cooldownShield = "Cooldown & Anti-Tampering"
    case screenTimeLocks = "Screen Time & Settings"
    case elementPicker = "Element Picker"
    case systemProfiles = "System Profiles"
    case dnsPresets = "DNS & Firewall"
    case webFilter = "Web & Keyword Filter"
    case browserHardening = "Browser Hardening"
    case appBlocker = "App Blocker"
    case focusSchedules = "Focus & Schedules"
    case protector = "App & Folder Protector"
    case auditLog = "Audit Log"

    public var id: SidebarTab { self }

    public var displayTitle: String {
        switch self {
        case .dashboard: return "Dashboard"
        case .dnsPresets: return "DNS & Firewall"
        case .webFilter: return "Web & Keywords"
        case .browserHardening: return "Browsers"
        case .appBlocker: return "Apps"
        case .focusSchedules: return "Focus & Schedules"
        case .cooldownShield: return "Protection & Cooldown"
        case .auditLog: return "Activity Log"
        case .screenTimeLocks: return "Screen Time & Settings"
        case .elementPicker: return "Settings Locks"
        case .systemProfiles: return "System Profiles"
        case .protector: return "App & Folder Protector"
        }
    }

    public static let primaryTabs: [SidebarTab] = [
        .dashboard,
        .dnsPresets,
        .webFilter,
        .browserHardening,
        .appBlocker,
        .focusSchedules,
        .elementPicker,
        .cooldownShield,
    ]

    public static let advancedTabs: [SidebarTab] = [
        .protector,
    ]

    public var isAdvancedTool: Bool {
        Self.advancedTabs.contains(self)
    }

    public var systemImage: String {
        switch self {
        case .dashboard: return "shield.lefthalf.filled"
        case .cooldownShield: return "hourglass.circle"
        case .screenTimeLocks: return "switch.2"
        case .elementPicker: return "scope"
        case .systemProfiles: return "doc.badge.gearshape"
        case .dnsPresets: return "network.badge.shield.half.filled"
        case .webFilter: return "globe.badge.chevron.backward"
        case .browserHardening: return "safari"
        case .appBlocker: return "app.badge.checkmark"
        case .focusSchedules: return "timer"
        case .protector: return "lock.doc.fill"
        case .auditLog: return "list.bullet.clipboard"
        }
    }
}

public enum SettingsLockerSubTab: String, CaseIterable, Identifiable, Sendable {
    case presets = "1-Click Presets"
    case elementPicker = "Element Picker"

    public var id: SettingsLockerSubTab { self }
}

public struct InstalledApplicationInfo: Identifiable, Hashable, Sendable {
    public let name: String
    public let bundleIdentifier: String
    public let bundlePath: String
    public let hasEmbeddedWebEngine: Bool
    public let usesWebKit: Bool
    public let categoryUTI: String?
    public let declaresHTTPHandler: Bool

    public var id: String { bundleIdentifier }

    public init(
        name: String,
        bundleIdentifier: String,
        bundlePath: String,
        hasEmbeddedWebEngine: Bool = false,
        usesWebKit: Bool = false,
        categoryUTI: String? = nil,
        declaresHTTPHandler: Bool = false
    ) {
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.bundlePath = bundlePath
        self.hasEmbeddedWebEngine = hasEmbeddedWebEngine
        self.usesWebKit = usesWebKit
        let trimmedCat = categoryUTI?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.categoryUTI = (trimmedCat?.isEmpty == false) ? trimmedCat : nil
        self.declaresHTTPHandler = declaresHTTPHandler
    }

    public var isSocialOrChatApp: Bool {
        let lowerID = bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lowerName = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return WebFilterPolicy.keywordExemptionBlockedBrowserAndSocialTokens.contains {
            lowerID.contains($0) || lowerName.contains($0)
        }
    }

    public var isDevIDEWithEmbeddedBrowser: Bool {
        ContentKeywordScanner.developerIDEsWithEmbeddedBrowserBundleIDs.contains(
            bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        )
    }

    public var isBrowserLike: Bool {
        if declaresHTTPHandler || WebFilterPolicy.isManagedBrowserBundleIdentifier(bundleIdentifier) {
            return true
        }
        let canon = PolicyConfiguration.canonicalAppToken(name)
        return !canon.isEmpty && BrowserHardeningPolicy.defaultUnmanagedBrowsers.contains {
            PolicyConfiguration.canonicalAppToken($0) == canon
        }
    }
}

/// Newly downloaded or unapproved app surfaced in the App Blocker Quarantine Inbox for 1-click manual approval.
public struct QuarantinedAppItem: Identifiable, Equatable, Sendable {
    public var id: String { bundleIdentifier.lowercased() }
    public let bundleIdentifier: String
    public let displayName: String
    public let bundlePath: String?
    public let isBrowserOrWebEngine: Bool
    public let blockedAt: Date?
    public let blockReason: String?
    public let isPendingApproval: Bool

    public init(
        bundleIdentifier: String,
        displayName: String,
        bundlePath: String?,
        isBrowserOrWebEngine: Bool,
        blockedAt: Date?,
        blockReason: String?,
        isPendingApproval: Bool
    ) {
        self.bundleIdentifier = bundleIdentifier
        self.displayName = displayName
        self.bundlePath = bundlePath
        self.isBrowserOrWebEngine = isBrowserOrWebEngine
        self.blockedAt = blockedAt
        self.blockReason = blockReason
        self.isPendingApproval = isPendingApproval
    }
}

/// Effective policy status for an installed application shown in App Blocker search results.
public enum InstalledAppEffectiveStatus: Equatable, Sendable {
    case protected
    case alwaysBlocked(matchedIdentifier: String)
    case browserBlocked(reason: String)
    case quarantinedPendingApproval(isBrowserOrWebEngine: Bool, reason: String)
    case quarantined(blockedAt: Date?, isBrowserOrWebEngine: Bool, reason: String)
    case focusOrScheduleBlocked(isFocusActiveNow: Bool)
    case allowedBrowser
    case systemApp
    case approved
    case allowed

    public var badgeLabel: String {
        switch self {
        case .protected:
            return "Protected"
        case .alwaysBlocked:
            return "Blocked 24/7"
        case .browserBlocked:
            return "Browser Blocked"
        case .quarantinedPendingApproval:
            return "Pending Approval"
        case let .quarantined(blockedAt, _, _):
            return blockedAt != nil ? "Blocked by Guard" : "Quarantined"
        case let .focusOrScheduleBlocked(isFocusActiveNow):
            return isFocusActiveNow ? "Blocked in Focus" : "Focus / Schedule"
        case .allowedBrowser:
            return "Allowed Browser"
        case .systemApp:
            return "System App"
        case .approved:
            return "Approved"
        case .allowed:
            return "Allowed"
        }
    }

    public var detailText: String? {
        switch self {
        case let .browserBlocked(reason):
            return reason
        case let .quarantinedPendingApproval(_, reason):
            return reason
        case let .quarantined(_, _, reason):
            return reason
        default:
            return nil
        }
    }
}

extension InstalledApplicationInfo {

    public var isSuggestedSafeForKeywordExemption: Bool {
        let lowerID = bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lowerName = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lowerID.isEmpty,
              !isBrowserLike,
              !hasEmbeddedWebEngine,
              !usesWebKit,
              !isDevIDEWithEmbeddedBrowser,
              !PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains(lowerID),
              !WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers.contains(lowerID),
              !WebFilterPolicy.isVMRemoteOrAIAgentToken(bundleIdentifier: lowerID, name: lowerName),
              !WebFilterPolicy.keywordExemptionBlockedBrowserAndSocialTokens.contains(where: {
                  lowerID.contains($0) || lowerName.contains($0)
              }),
              let cat = categoryUTI?.lowercased(),
              WebFilterPolicy.safeKeywordExemptionCategoryUTIs.contains(cat)
        else {
            return false
        }
        return true
    }
}

public enum ConnectionMode: Equatable, Sendable {
    case connected(version: String, pid: Int32, isRoot: Bool)
    case disconnected(reason: String)
    case localSandbox
}

@Observable
@MainActor
public final class CoreGuardViewModel {
    public var selectedTab: SidebarTab = .dashboard
    public var settingsLockerSubTab: SettingsLockerSubTab = .presets
    public private(set) var connectionMode: ConnectionMode = .disconnected(reason: "Connecting...")
    public private(set) var hasLoadedDaemonSnapshot: Bool = false
    public private(set) var configuration: PolicyConfiguration = .default

    public var isAwaitingInitialDaemonSnapshot: Bool {
        if case .localSandbox = connectionMode { return false }
        return isOSProtectionInstalled && !isConnectedToDaemon && !hasLoadedDaemonSnapshot
    }
    public private(set) var cooldown: CooldownSettings = try! CooldownSettings()
    public private(set) var hasPasscodeConfigured: Bool = false
    public private(set) var pendingChanges: [PendingChange] = []
    public private(set) var uninstallAuthorizedAt: Date?
    public private(set) var profileRemovalAuthorizedUntil: Date?
    public private(set) var installedProfileIdentifiers: Set<String> = []
    public private(set) var dnsProfileRemovalPasscodeConfigured: Bool = false
    public private(set) var browserProfileRemovalPasscodeConfigured: Bool = false
    public private(set) var remoteListsStatus: RemoteBlocklistStatus = RemoteBlocklistStatus()
    public private(set) var cachedRemoteBundle: RemoteBlocklistBundle = .empty
    public private(set) var demotedAdminUsers: Set<String> = []
    public private(set) var resourceProtectorErrors: [String: String] = [:]
    public private(set) var daemonHasFullDiskAccess: Bool = false
    public private(set) var captivePortalGraceActive: Bool = false
    public private(set) var captivePortalGraceRemainingSeconds: TimeInterval? = nil
    public private(set) var nativeSystemSettingsStatus: [String: NativeSystemSettingStatus] = [:]
    public private(set) var discoveredScreenTimeControls: [DiscoveredScreenTimeControl] = []
    public private(set) var screenTimeVerificationByTarget: [String: ScreenTimeControlVerificationState] = [:]
    public private(set) var lastScreenTimeApplySummary: String? = nil
    public private(set) var lastScreenTimeVerifiedAt: Date? = nil
    public private(set) var accessibilityGranted: Bool = ContentKeywordScanner.isAccessibilityGranted()
    public private(set) var isInstantClickGuardActive: Bool = false
    public private(set) var isApplyingScreenTimeSettings: Bool = false
    public private(set) var stats: EnforcementStats = EnforcementStats()
    public private(set) var appInbox: [BlockedOrQuarantinedAppEntry] = []
    public private(set) var recentlyDismissedInboxApps: [BlockedOrQuarantinedAppEntry] = []
    public private(set) var forcedExtensionStatuses: [ForcedExtensionBrowserStatus] = []
    public var highlightedInboxGroupKey: String? = nil
    public var revealedProfilePasscodes: RevealedProfilePasscodes?
    public var pendingExtensionDeepLink: ExtensionDeepLinkRequest? = nil
    /// Set by `coreveto://open-settings?tab=...`; `WebFilterView` consumes it to select a sub-tab ("sites" | "keywords").
    public var requestedWebFilterSubTab: String? = nil
    public var showUninstallProfileHandoff: Bool = false
    public private(set) var auditLog: [AuditEntry] = []
    public private(set) var now: Date = Date()
    public private(set) var isBusy: Bool = false

    public private(set) var isOSProtectionInstalled: Bool
    public private(set) var hasBypassedOnboarding: Bool = false
    public var explicitOnboardingRequested: Bool = false
    public var isCompletingOnboardingPermissions: Bool = false
    public var showQuickSetupSheet: Bool = false
    public var autoSyncICloudBackupEnabled: Bool {
        didSet {
            UserDefaults.standard.set(autoSyncICloudBackupEnabled, forKey: Self.autoSyncICloudDefaultsKey)
            if autoSyncICloudBackupEnabled {
                autoSyncICloudBackupIfEnabled()
            }
        }
    }
    public private(set) var lastICloudAutoBackupAt: Date?
    public var iCloudBackupDirectoryOverride: URL?
    public var latestTriggeredBlockNotification: BlockedEventRecord?
    public private(set) var isInstallingOSProtection: Bool = false
    public private(set) var isExecutingUninstall: Bool = false
    public private(set) var appUpdateStatus: AppUpdateStatus?
    public private(set) var isCheckingForUpdates: Bool = false
    public private(set) var isInstallingAppUpdate: Bool = false
    public private(set) var appUpdateMessage: String?
    public private(set) var pendingAppRelaunchVersion: String?
    public private(set) var bootCircuitBreakerTripped: Bool = false
    public private(set) var bootCircuitBreakerReason: String?
    public private(set) var isRearmingBootCircuitBreaker: Bool = false
    public private(set) var lastEncryptedICloudBackupAt: Date?
    public private(set) var blockSetStatuses: [UUID: BlockSetRuntimeStatus] = [:]
    public private(set) var exhaustedRollingBlockedDomains: Set<String> = []
    public private(set) var frozenScreen: FrozenScreenSnapshot = .inactive
    public private(set) var hardwareBootStatus: HardwareBootStatus = .unknown
    public private(set) var localSelfMDM: LocalSelfMDMState = LocalSelfMDMState()
    public private(set) var recoveryLockDisarmAuthorizedAt: Date?
    public private(set) var lastPreparedRecoveryCardJSON: String?
    public private(set) var lastPreparedRecoveryCardCheckTag: String?
    private var hasAttemptedAutoSelfRepair: Bool = false

    public var statusBannerMessage: String?
    public var errorBannerMessage: String?

    private static let autoSyncICloudDefaultsKey = "CoreGuard.autoSyncICloudBackup"
    private let client: any DaemonServicing
    private let installer: any PrivilegedInstalling
    private let urlOpener: @MainActor (URL) -> Bool
    private let accessibilityPromptRequester: @MainActor () -> Void
    private var sandboxEngine = PolicyEngine()
    private var sandboxLockbox: [MobileConfigProfileKind: String] = [:]
    private var temporaryExportURLs: [MobileConfigProfileKind: URL] = [:]
    private var cachedWindowMatcherSignature: String = ""
    private var cachedWindowHardMatcher: CompiledKeywordMatcher?
    private var cachedWindowSoftMatcher: CompiledKeywordMatcher?
    public private(set) var extensionBorderlineAllows: [String: Date] = [:]
    private var isFetchingRemoteBundle = false
    private var launchObserverToken: (any NSObjectProtocol)?
    private var clockTask: Task<Void, Never>?
    private var safariGuardTask: Task<Void, Never>?
    private let fastKeywordGuardTaskBox = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)
    private var recentSafariViolationAt: [String: Date] = [:]
    private var browserMitigationState: [String: (lastAttemptAt: Date, attempts: Int)] = [:]
    private var nonBrowserMitigator = NonBrowserKeywordMitigator()
    public private(set) var activeNonBrowserKeywordWarning: NonBrowserKeywordWarningState? = nil
    public private(set) var extensionTamperAlerts: [BrowserExtensionTamperAlert] = []
    private var showingExtensionTamperHUD: Bool = false
    private var pauseSettingsPaneGuardUntil: Date?
    private var lastSettingsTamperReportAt: Date?
    private var lastReportedAXGranted: Bool?
    private var tickCounter: Int = 0
    private let startBackgroundSyncEnabled: Bool
    private let launchExecutableInode: ino_t?
    private let inputInterceptor = SettingsInputInterceptor()
    private var hasAutoTriggeredHelperUpdate = false
    private var isRelaunchingUpdatedApp = false

    var shouldBlockUserQuit: Bool {
        QuitProtectionPolicy.shouldBlockUserQuit(
            hasActiveRestrictions: configuration.hasActiveRestrictions,
            isConnectedToDaemon: isConnectedToDaemon,
            isUninstallAuthorized: uninstallAuthorizedAt != nil,
            isExecutingUninstall: isExecutingUninstall,
            isRelaunchingUpdatedApp: isRelaunchingUpdatedApp
        )
    }
    private var lastSeenBlockedEventID: UUID?
    private var hasInitializedBlockedEventBaseline = false
    private var lastSystemBannerPostedAt: Date?
    private var lastProcessBannerPostedAt: [String: Date] = [:]
    private var toastDismissTask: Task<Void, Never>?

    public init(
        client: any DaemonServicing = DaemonClient(),
        installer: any PrivilegedInstalling = AppleScriptPrivilegeInstaller(),
        startBackgroundSync: Bool = true,
        urlOpener: (@MainActor (URL) -> Bool)? = nil,
        accessibilityPromptRequester: (@MainActor () -> Void)? = nil
    ) {
        self.client = client
        self.installer = installer
        self.urlOpener = urlOpener ?? { NSWorkspace.shared.open($0) }
        self.accessibilityPromptRequester = accessibilityPromptRequester ?? { ContentKeywordScanner.promptAccessibilityRegistration() }
        self.startBackgroundSyncEnabled = startBackgroundSync
        if UserDefaults.standard.object(forKey: Self.autoSyncICloudDefaultsKey) != nil {
            self.autoSyncICloudBackupEnabled = UserDefaults.standard.bool(forKey: Self.autoSyncICloudDefaultsKey)
        } else {
            self.autoSyncICloudBackupEnabled = true
        }
        if startBackgroundSync,
           Bundle.main.bundleURL.pathExtension == "app",
           let execURL = Bundle.main.executableURL
        {
            self.launchExecutableInode = Self.executableInode(at: execURL)
        } else {
            self.launchExecutableInode = nil
        }
        self.isOSProtectionInstalled = installer.isOSProtectionInstalled()
        if startBackgroundSync {
            startClock()
            startFastKeywordGuardLoop()
            startSafariURLGuardLoop()
            registerLaunchNotificationWatchdog()
            syncInputInterceptorState()
        }
    }

    deinit {
        fastKeywordGuardTaskBox.withLock { $0 }?.cancel()
    }

    public var socketPath: String {
        client.socketPath
    }

    public var isConnectedToDaemon: Bool {
        if case .connected = connectionMode { return true }
        return false
    }

    public var isConnectedAsRootDaemon: Bool {
        if case let .connected(_, _, isRoot) = connectionMode { return isRoot }
        return false
    }

    public var shouldShowOnboarding: Bool {
        if isCompletingOnboardingPermissions { return true }
        if explicitOnboardingRequested { return true }
        if isConnectedToDaemon { return false }
        if case .localSandbox = connectionMode { return false }
        return !isOSProtectionInstalled && !hasBypassedOnboarding
    }

    public var readyToConfirmCount: Int {
        pendingChanges.filter {
            if case .readyToConfirm = $0.status(at: now) { return true }
            return false
        }.count
    }

    public var coolingDownCount: Int {
        pendingChanges.filter {
            if case .coolingDown = $0.status(at: now) { return true }
            return false
        }.count
    }

    public var earliestPendingReadyDate: Date? {
        pendingChanges
            .filter {
                if case .coolingDown = $0.status(at: now) { return true }
                return false
            }
            .map(\.readyAt)
            .min()
    }

    public var activeShieldStates: [Bool] {
        [
            configuration.dns.enforcementEnabled,
            configuration.dns.pfPortBlockEnabled,
            configuration.webFilter.safeSearchEnforced,
            configuration.webFilter.hostsProtectionEnabled,
            configuration.browserHardening.managedBrowsersEnabled,
            configuration.browserHardening.disableIncognito,
            configuration.dns.enforcementEnabled && configuration.browserHardening.browserDoHMode != .unlocked,
            configuration.browserHardening.blockUnmanagedBrowsers || configuration.browserHardening.autoDetectHeuristicBrowsers,
            configuration.shields.daemonProtectionEnabled,
            configuration.shields.systemTimeAndAuthProtectionEnabled,
            configuration.shields.lockEnforcementFilesImmutable,
            configuration.shields.protectSensitiveSettingsPanesWhenLocked,
        ]
    }

    public var activeShieldCount: Int {
        activeShieldStates.filter { $0 }.count
    }

    public var pendingDNSChanges: [PendingChange] {
        pendingChanges.filter { $0.mutation.isDNSOrFirewallRelated }
    }

    public var pendingBrowserChanges: [PendingChange] {
        pendingChanges.filter { $0.mutation.isBrowserHardeningRelated }
    }

    public var pendingWebFilterChanges: [PendingChange] {
        pendingChanges.filter { $0.mutation.isWebFilterRelated }
    }

    public var shouldExpandProfilesDisclosure: Bool = false

    public var activeAdvancedToolsCount: Int {
        var count = 0
        if !configuration.resourceProtection.protectedApps.isEmpty
            || !configuration.resourceProtection.protectedFolders.isEmpty
        {
            count += 1
        }
        return count
    }

    public var totalShieldCount: Int {
        activeShieldStates.count
    }

    public func refresh() async {
        now = Date()
        isOSProtectionInstalled = installer.isOSProtectionInstalled()

        if case .localSandbox = connectionMode {
            _ = sandboxEngine.pruneExpiredPendingChanges(at: now)
            syncFromSandbox()
            return
        }

        do {
            let response = try await client.send(.getSnapshot)
            if case let .error(message) = response, message.contains("on disk was updated while PID") {
                // Retry bundle signature validity briefly to bridge atomic moveItem swap — never force Touch ID prompt.
                for _ in 0..<5 {
                    checkAndAutoRelaunchIfBinaryUpdatedOnDisk(force: true)
                    if isRelaunchingUpdatedApp { return }
                    try? await Task.sleep(for: .milliseconds(400))
                }
                connectionMode = .disconnected(reason: message)
                return
            }
            if case let .error(message) = response {
                connectionMode = .disconnected(reason: message)
                errorBannerMessage = message
                return
            }
            applyResponse(response)
            let axNow = ContentKeywordScanner.isAccessibilityGranted()
            if isConnectedToDaemon, lastReportedAXGranted != axNow {
                lastReportedAXGranted = axNow
                let idleNow = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: ~0)!)
                _ = try? await client.send(.reportAXHeartbeat(accessibilityGranted: axNow, userIdleSeconds: idleNow))
            }
            if isConnectedToDaemon,
               isDaemonUpdateAvailable,
               startBackgroundSyncEnabled,
               !hasAttemptedAutoSelfRepair,
               !isInstallingOSProtection,
               !isCompletingOnboardingPermissions,
               !isExecutingUninstall
            {
                // Ask the root daemon to self-repair silently BEFORE ever showing a Repair/Touch ID prompt.
                hasAttemptedAutoSelfRepair = true
                if let repairResp = try? await client.send(.requestDaemonSelfRepair) {
                    applyResponse(repairResp)
                }
                for _ in 0..<6 {
                    try? await Task.sleep(for: .milliseconds(450))
                    if let poll = try? await client.send(.getSnapshot), case .snapshot = poll {
                        applyResponse(poll)
                        if !isDaemonUpdateAvailable { break }
                    }
                }
            }
        } catch {
            // Generous grace retries while launchd restarts an upgraded coreguardd so fake .default rules never flash.
            if isOSProtectionInstalled && startBackgroundSyncEnabled {
                connectionMode = .disconnected(reason: "Reconnecting to CoreVeto service...")
                for _ in 0..<16 {
                    try? await Task.sleep(for: .milliseconds(500))
                    if let retryResp = try? await client.send(.getSnapshot) {
                        if case let .error(message) = retryResp {
                            connectionMode = .disconnected(reason: message)
                        }
                        applyResponse(retryResp)
                        return
                    }
                }
            }
            connectionMode = .disconnected(reason: error.localizedDescription)
        }
    }

    public func skipOnboardingToLocalSandbox() {
        hasBypassedOnboarding = true
        explicitOnboardingRequested = false
        enableLocalSandbox()
    }

    public func enableLocalSandbox() {
        hasBypassedOnboarding = true
        explicitOnboardingRequested = false
        connectionMode = .localSandbox
        errorBannerMessage = nil
        statusBannerMessage = "Running in local policy sandbox (no root daemon enforcement)."
        syncFromSandbox()
    }

    public func retryDaemonConnection() async {
        connectionMode = .disconnected(reason: "Reconnecting...")
        await refresh()
    }

    public func enableOSProtection(
        standardDelay: TimeInterval,
        criticalMinimumDelay: TimeInterval,
        passcode: String?,
        applyHardening: Bool,
        enterPermissionsStepIfNeeded: Bool = false,
        starterProfile: StarterProfilePreset? = nil
    ) async {
        do {
            guard try await performPrivilegedDaemonInstall() else { return }

            // Apply delays and optional SHA-256 passcode BEFORE enabling shields while restrictions are off.
            if abs(standardDelay - cooldown.standardDelay) >= 1 {
                await submit(.setStandardDelay(standardDelay))
            }
            if abs(criticalMinimumDelay - cooldown.criticalMinimumDelay) >= 1 {
                await submit(.setCriticalMinimumDelay(criticalMinimumDelay))
            }
            if let passcode, !passcode.isEmpty {
                await submit(.setPasscode(newPasscode: passcode, currentPasscode: nil))
            }
            if let starterProfile {
                await applyStarterProfile(
                    starterProfile,
                    standardDelayOverride: standardDelay,
                    criticalDelayOverride: criticalMinimumDelay
                )
            } else if applyHardening {
                await applyRecommendedHardening()
            }

            isOSProtectionInstalled = installer.isOSProtectionInstalled()
            hasBypassedOnboarding = false
            explicitOnboardingRequested = false
            accessibilityGranted = ContentKeywordScanner.isAccessibilityGranted()
            if enterPermissionsStepIfNeeded && (!daemonHasFullDiskAccess || !accessibilityGranted) {
                isCompletingOnboardingPermissions = true
            } else {
                isCompletingOnboardingPermissions = false
            }
            statusBannerMessage = "OS Protection enabled and background guard service is running."
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func finishOnboardingPermissionsStep() {
        isCompletingOnboardingPermissions = false
        explicitOnboardingRequested = false
        hasBypassedOnboarding = false
        syncInputInterceptorState()
        if isConnectedToDaemon && daemonHasFullDiskAccess && !resourceProtectorErrors.isEmpty {
            Task { [weak self] in
                await self?.reapplyResourceProtector()
            }
        }
    }

    public var isDaemonUpdateAvailable: Bool {
        if case let .connected(version, _, _) = connectionMode {
            return version != CoreGuardPaths.daemonVersion
        }
        return false
    }

    /// Reinstalls the bundled background service while preserving existing policies and cooldown locks.
    public func updateHelperDaemon() async {
        do {
            guard try await performPrivilegedDaemonInstall() else { return }
            isOSProtectionInstalled = installer.isOSProtectionInstalled()
            statusBannerMessage = "Updated CoreVeto background protection service to \(CoreGuardPaths.daemonVersion) while preserving existing policies."
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    @discardableResult
    private func performPrivilegedDaemonInstall() async throws -> Bool {
        guard !isInstallingOSProtection else { return false }
        errorBannerMessage = nil
        isInstallingOSProtection = true
        defer { isInstallingOSProtection = false }

        guard let daemonURL = installer.locateBundledDaemon() else {
            errorBannerMessage = InstallerError.bundledDaemonNotFound.localizedDescription
            return false
        }

        try await installer.runPrivilegedInstall(daemonExecutableURL: daemonURL)

        var connected = false
        for _ in 0 ..< 40 {
            if case .pong = try? await client.send(.ping) {
                connected = true
                break
            }
            try? await Task.sleep(for: .milliseconds(150))
        }

        guard connected else {
            errorBannerMessage = InstallerError.daemonDidNotStartInTime.localizedDescription
            return false
        }

        connectionMode = .disconnected(reason: "Syncing...")
        await refresh()
        return true
    }

    public func applyRecommendedHardening() async {
        let actions: [PolicyAction] = [
            .setDNSEnforcement(true),
            .setPFPortBlock(true),
            .setBlockQUICAndDoHBypassIPs(true),
            .setFirewallMode(.strictAntiBypass),
            .setSafeSearchEnforced(true),
            .setHostsProtectionEnabled(true),
            .setManagedBrowsersEnabled(true),
            .setDisableIncognito(true),
            .setDisableHistoryDeletion(true),
            .setDisableGuestAndProfileCreation(true),
            .setDisableDeveloperTools(true),
            .addForcedExtensions(["uBlock Origin", "uBlock Origin Lite"]),
            .setBrowserDoHMode(.localProxy),
            .setBlockUnmanagedBrowsers(true),
            .setAutoDetectHeuristicBrowsers(true),
            .setDaemonProtectionEnabled(true),
            .setSystemTimeAndAuthProtectionEnabled(true),
            .setLockEnforcementFilesImmutable(true),
            .setProtectSensitiveSettingsPanes(true),
        ]
        isBusy = true
        defer { isBusy = false }
        for action in actions {
            await submit(action)
        }
        statusBannerMessage = "Recommended hardening applied immediately."
    }

    public func applyGuidedQuickSetup(
        standardDelayMinutes: Int = 15,
        criticalDelayMinutes: Int = 240,
        enableBalancedCLI: Bool = true,
        cliLevel: CLISelfProtectionLevel? = nil,
        enableStandardUserLock: Bool = false,
        enableDNSEnforcement: Bool = true,
        blockVPNApps: Bool = false,
        preferredSingleBrowser: ManagedBrowserKind? = nil,
        forcedExtensions: [String] = ["uBlock Origin", "uBlock Origin Lite"],
        youtubeMode: YouTubeRestrictionMode = .moderate,
        lockAutomaticDateTimeAndRecommendedScreenTime: Bool = true
    ) async {
        isBusy = true
        defer { isBusy = false }

        let targetCLILevel = cliLevel ?? (enableBalancedCLI ? .balanced : .strict)
        var actions: [PolicyAction] = [
            .setStandardDelay(TimeInterval(standardDelayMinutes * 60)),
            .setCriticalMinimumDelay(TimeInterval(criticalDelayMinutes * 60)),
            .setDaemonProtectionEnabled(true),
            .setSystemTimeAndAuthProtectionEnabled(true),
            .setCLISelfProtectionLevel(targetCLILevel),
            .setLockEnforcementFilesImmutable(true),
            .setProtectSensitiveSettingsPanes(true),
        ]
        if enableStandardUserLock {
            actions.append(.setDemoteAdminWhileLocked(true))
        }
        if enableDNSEnforcement {
            actions.append(.setDNSEnforcement(true))
            actions.append(.setPFPortBlock(true))
            actions.append(.setCaptivePortalBypassAllowed(true))
            actions.append(.setBlockQUICAndDoHBypassIPs(true))
            actions.append(.setFirewallMode(.strictAntiBypass))
        }
        if blockVPNApps {
            actions.append(.setBlockVPNAndProxyApps(true))
        }
        if let preferredSingleBrowser {
            actions.append(.setAllowedManagedBrowsers([preferredSingleBrowser]))
            actions.append(.setAllowSafari(false))
        }
        actions.append(contentsOf: [
            .setBlockUnmanagedBrowsers(true),
            .setAutoDetectHeuristicBrowsers(true),
            .setDisableIncognito(true),
            .setDisableHistoryDeletion(true),
            .setDisableGuestAndProfileCreation(true),
            .setDisableDeveloperTools(true),
            .setBrowserDoHMode(.localProxy),
            .setSafeSearchEnforced(true),
            .setHostsProtectionEnabled(true),
            .setYouTubeMode(youtubeMode),
        ])
        if !forcedExtensions.isEmpty {
            actions.append(.addForcedExtensions(forcedExtensions))
        }
        if lockAutomaticDateTimeAndRecommendedScreenTime {
            let recommendedScreenTime = ShieldProtectionPolicy.screenTimePresetItems
                .filter { $0.id != "apple account sign out" && $0.id != "store, web, siri & game center content" }
                .map(\.encodedRule)
            actions.append(.addBlockedSettingsItems(["lock_on:set time and date automatically"] + recommendedScreenTime))
        }
        for action in actions {
            await submit(action)
        }
        statusBannerMessage = "Recommended Quick Setup applied."
    }

    public func submit(_ action: PolicyAction) async {
        errorBannerMessage = nil
        now = Date()

        if case .localSandbox = connectionMode {
            do {
                let outcome = try sandboxEngine.submit(action, at: now)
                syncFromSandbox()
                switch outcome {
                case let .appliedImmediately(entry):
                    statusBannerMessage = entry.summary
                    if iCloudBackupDirectoryOverride != nil {
                        autoSyncICloudBackupIfEnabled()
                    }
                case let .queuedPending(change):
                    statusBannerMessage = "Queued (\(change.tier.displayName)): \(change.mutation.summary)"
                    if iCloudBackupDirectoryOverride != nil {
                        autoSyncICloudBackupIfEnabled()
                    }
                case .noOp:
                    statusBannerMessage = "No policy changes required."
                }
            } catch {
                syncFromSandbox()
                errorBannerMessage = error.localizedDescription
            }
            return
        }

        do {
            let response = try await client.send(.submitAction(PolicyActionDTO(action)))
            if case let .error(message) = response,
               message.lowercased().contains("correct format") || message.lowercased().contains("invalid request")
            {
                statusBannerMessage = "Updating CoreVeto protection service to \(CoreGuardPaths.daemonVersion)..."
                if (try? await performPrivilegedDaemonInstall()) == true {
                    let retried = try await client.send(.submitAction(PolicyActionDTO(action)))
                    applyResponse(retried)
                    return
                }
            }
            applyResponse(response)
        } catch {
            if error.localizedDescription.lowercased().contains("correct format"),
               (try? await performPrivilegedDaemonInstall()) == true,
               let retried = try? await client.send(.submitAction(PolicyActionDTO(action)))
            {
                applyResponse(retried)
                return
            }
            try? await Task.sleep(for: .milliseconds(150))
            if let retried = try? await client.send(.submitAction(PolicyActionDTO(action))) {
                applyResponse(retried)
                return
            }
            connectionMode = .disconnected(reason: error.localizedDescription)
            errorBannerMessage = error.localizedDescription
        }
    }

    public func confirmPendingChange(_ id: UUID) async {
        errorBannerMessage = nil
        now = Date()

        if case .localSandbox = connectionMode {
            do {
                let wasProfileUnlock = sandboxEngine.pendingChanges.first(where: { $0.id == id })?.mutation == .authorizeProfileRemoval
                let entry = try sandboxEngine.confirmPendingChange(id: id, at: now)
                syncFromSandbox()
                statusBannerMessage = entry.summary
                autoSyncICloudBackupIfEnabled()
                if wasProfileUnlock {
                    await revealProfileRemovalPasscodes()
                }
            } catch {
                syncFromSandbox()
                errorBannerMessage = error.localizedDescription
            }
            return
        }

        do {
            let response = try await client.send(.confirmPendingChange(id: id))
            let wasProfileUnlock = pendingChanges.first(where: { $0.id == id })?.mutation == .authorizeProfileRemoval
            applyResponse(response)
            if wasProfileUnlock {
                await revealProfileRemovalPasscodes()
            } else if uninstallAuthorizedAt != nil, isConnectedToDaemon {
                await completeAuthorizedUninstall()
            }
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public var hasCustodianConfigured: Bool {
        configuration.accountability.hasCustodianConfigured
    }

    public var custodianFingerprint: String? {
        configuration.accountability.custodianFingerprint
    }

    public func overridePendingChange(_ id: UUID, passcode: String) async {
        errorBannerMessage = nil
        now = Date()

        if case .localSandbox = connectionMode {
            do {
                let wasProfileUnlock = sandboxEngine.pendingChanges.first(where: { $0.id == id })?.mutation == .authorizeProfileRemoval
                let entry = try sandboxEngine.overridePendingChange(id: id, passcode: passcode, at: now)
                syncFromSandbox()
                statusBannerMessage = entry.summary
                autoSyncICloudBackupIfEnabled()
                if wasProfileUnlock {
                    await revealProfileRemovalPasscodes()
                }
            } catch {
                syncFromSandbox()
                errorBannerMessage = error.localizedDescription
            }
            return
        }

        do {
            let wasProfileUnlock = pendingChanges.first(where: { $0.id == id })?.mutation == .authorizeProfileRemoval
            let response = try await client.send(.overridePendingChange(id: id, passcode: passcode))
            applyResponse(response)
            if wasProfileUnlock {
                await revealProfileRemovalPasscodes()
            } else if uninstallAuthorizedAt != nil, isConnectedToDaemon {
                await completeAuthorizedUninstall()
            }
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func overridePendingChangeWithCustodianToken(_ id: UUID, token: String) async {
        errorBannerMessage = nil
        now = Date()

        if case .localSandbox = connectionMode {
            do {
                let wasProfileUnlock = sandboxEngine.pendingChanges.first(where: { $0.id == id })?.mutation == .authorizeProfileRemoval
                let entry = try sandboxEngine.overridePendingChangeWithCustodianToken(id: id, token: token, at: now)
                syncFromSandbox()
                statusBannerMessage = entry.summary
                autoSyncICloudBackupIfEnabled()
                if wasProfileUnlock {
                    await revealProfileRemovalPasscodes()
                }
            } catch {
                syncFromSandbox()
                errorBannerMessage = error.localizedDescription
            }
            return
        }

        do {
            let wasProfileUnlock = pendingChanges.first(where: { $0.id == id })?.mutation == .authorizeProfileRemoval
            let response = try await client.send(.overridePendingChangeWithCustodianToken(id: id, token: token))
            applyResponse(response)
            if wasProfileUnlock {
                await revealProfileRemovalPasscodes()
            } else if uninstallAuthorizedAt != nil, isConnectedToDaemon {
                await completeAuthorizedUninstall()
            }
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func recordLocalReflectionNote(changeSummary: String, note: String) async {
        let trimmed = note.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        now = Date()

        if case .localSandbox = connectionMode {
            _ = sandboxEngine.recordLocalReflectionNote(changeSummary: changeSummary, note: trimmed, at: now)
            syncFromSandbox()
            return
        }

        if let response = try? await client.send(.recordLocalReflectionNote(changeSummary: changeSummary, note: trimmed)) {
            applyResponse(response)
        }
    }

    public func sendWitnessTestPing() async {
        errorBannerMessage = nil
        statusBannerMessage = nil
        if case .localSandbox = connectionMode {
            statusBannerMessage = "Sandbox mode does not send external webhooks. Connect the background service to test Witness delivery."
            return
        }
        do {
            let response = try await client.send(.sendWitnessTestPing)
            applyResponse(response)
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func refreshHardwareBootStatus() async {
        errorBannerMessage = nil
        guard isConnectedToDaemon else { return }
        do {
            applyResponse(try await client.send(.refreshHardwareBootStatus))
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func exportMDMRestrictionsProfile(blockErase: Bool = true) async -> MobileConfigExportPayload? {
        errorBannerMessage = nil
        guard isConnectedToDaemon else {
            errorBannerMessage = "Connect the background service to export MDM profiles."
            return nil
        }
        do {
            let response = try await client.send(.exportMDMRestrictionsProfile(blockEraseAllContentAndSettings: blockErase))
            applyResponse(response)
            if case let .mobileConfigExported(payload, _) = response {
                return payload
            }
            return nil
        } catch {
            errorBannerMessage = error.localizedDescription
            return nil
        }
    }

    public func importLocalMDMAPNSCert(data: Data, passphrase: String) async {
        errorBannerMessage = nil
        guard isConnectedToDaemon else {
            errorBannerMessage = "Connect the background service to import the APNs certificate."
            return
        }
        do {
            applyResponse(try await client.send(.importLocalMDMAPNSCert(p12DataBase64: data.base64EncodedString(), passphrase: passphrase)))
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func exportLocalSelfMDMEnrollmentProfile() async -> MobileConfigExportPayload? {
        errorBannerMessage = nil
        guard isConnectedToDaemon else {
            errorBannerMessage = "Connect the background service to export the enrollment profile."
            return nil
        }
        do {
            let response = try await client.send(.exportLocalSelfMDMEnrollmentProfile)
            applyResponse(response)
            if case let .mobileConfigExported(payload, _) = response {
                return payload
            }
            return nil
        } catch {
            errorBannerMessage = error.localizedDescription
            return nil
        }
    }

    public func triggerLocalMDMSecurityInfoCheck() async {
        errorBannerMessage = nil
        guard isConnectedToDaemon else { return }
        do {
            applyResponse(try await client.send(.triggerLocalMDMSecurityInfoCheck))
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func prepareRecoveryLockCard(passphrase: String) async -> String? {
        errorBannerMessage = nil
        guard isConnectedToDaemon else {
            errorBannerMessage = "Connect the background service to generate a Recovery Lock Card."
            return nil
        }
        do {
            let response = try await client.send(.prepareRecoveryLockCard(passphrase: passphrase))
            applyResponse(response)
            if case let .recoveryLockCardPrepared(cardJSON, _, _) = response {
                return cardJSON
            }
            return nil
        } catch {
            errorBannerMessage = error.localizedDescription
            return nil
        }
    }

    public func verifyRecoveryLockCard(cardJSON: String, passphrase: String) async {
        errorBannerMessage = nil
        guard isConnectedToDaemon else { return }
        do {
            applyResponse(try await client.send(.verifyRecoveryLockCard(cardJSON: cardJSON, passphrase: passphrase)))
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func armLocalMDMRecoveryLock() async {
        errorBannerMessage = nil
        guard isConnectedToDaemon else { return }
        do {
            applyResponse(try await client.send(.armLocalMDMRecoveryLock))
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func executeAuthorizedRecoveryLockDisarm() async {
        errorBannerMessage = nil
        guard isConnectedToDaemon else { return }
        do {
            applyResponse(try await client.send(.executeAuthorizedRecoveryLockDisarm))
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func cancelPendingChange(_ id: UUID) async {
        errorBannerMessage = nil
        now = Date()

        if case .localSandbox = connectionMode {
            do {
                let entry = try sandboxEngine.cancelPendingChange(id: id, at: now)
                syncFromSandbox()
                statusBannerMessage = entry.summary
            } catch {
                syncFromSandbox()
                errorBannerMessage = error.localizedDescription
            }
            return
        }

        do {
            let response = try await client.send(.cancelPendingChange(id: id))
            applyResponse(response)
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public var isProfileRemovalAuthorizedNow: Bool {
        if uninstallAuthorizedAt != nil || !configuration.hasActiveRestrictions {
            return true
        }
        guard let profileRemovalAuthorizedUntil else {
            return false
        }
        return now <= profileRemovalAuthorizedUntil
    }

    public var hasInstalledCoreGuardProfiles: Bool {
        MobileConfigProfileKind.allCases.contains { installedProfileIdentifiers.contains($0.profileIdentifier) }
    }

    public func isProfileInstalled(_ kind: MobileConfigProfileKind) -> Bool {
        installedProfileIdentifiers.contains(kind.profileIdentifier)
    }

    public func hasRemovalPasscodeConfigured(for kind: MobileConfigProfileKind) -> Bool {
        switch kind {
        case .dns: return dnsProfileRemovalPasscodeConfigured
        case .browsers: return browserProfileRemovalPasscodeConfigured
        }
    }

    public func installMobileConfig(_ kind: MobileConfigProfileKind) async {
        errorBannerMessage = nil
        now = Date()

        if case .localSandbox = connectionMode {
            errorBannerMessage = "Enable Protection first so CoreVeto can securely lock your profile removal password."
            return
        }

        do {
            let response = try await client.send(.exportMobileConfig(kind: kind))
            applyResponse(response)
            if case let .mobileConfigExported(payload, _) = response {
                let tempURL = FileManager.default.temporaryDirectory
                    .appendingPathComponent("coreguard-\(UUID().uuidString.prefix(8))-\(payload.fileName)", isDirectory: false)
                try payload.profileData.write(to: tempURL, options: [.atomic])
                _ = Darwin.chmod(tempURL.path, 0o600)
                if let previous = temporaryExportURLs[kind] {
                    try? FileManager.default.removeItem(at: previous)
                }
                temporaryExportURLs[kind] = tempURL
                _ = urlOpener(tempURL)
                openProfilesSettings()
                statusBannerMessage = "Opened \(payload.fileName) — review & click Install in System Settings -> Device Management / Profiles."
                Task { [weak self] in
                    try? await Task.sleep(for: .seconds(90))
                    await MainActor.run {
                        guard let self, self.temporaryExportURLs[kind] == tempURL else { return }
                        try? FileManager.default.removeItem(at: tempURL)
                        self.temporaryExportURLs.removeValue(forKey: kind)
                    }
                }
            }
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func revealProfileRemovalPasscodes(overridePasscode: String? = nil) async {
        errorBannerMessage = nil
        now = Date()

        if case .localSandbox = connectionMode {
            do {
                let until = try sandboxEngine.authorizeProfileRemovalAccess(overridePasscode: overridePasscode, at: now)
                syncFromSandbox()
                revealedProfilePasscodes = RevealedProfilePasscodes(
                    dnsRemovalPasscode: sandboxLockbox[.dns],
                    browserRemovalPasscode: sandboxLockbox[.browsers],
                    authorizedUntil: until
                )
            } catch {
                syncFromSandbox()
                errorBannerMessage = error.localizedDescription
            }
            return
        }

        do {
            let response = try await client.send(.revealProfileRemovalPasscodes(overridePasscode: overridePasscode))
            applyResponse(response)
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func removeMobileConfig(_ kind: MobileConfigProfileKind, overridePasscode: String? = nil) async {
        await revealProfileRemovalPasscodes(overridePasscode: overridePasscode)
        guard let passcodes = revealedProfilePasscodes else { return }
        let code: String? = switch kind {
        case .dns: passcodes.dnsRemovalPasscode
        case .browsers: passcodes.browserRemovalPasscode
        }
        if let code, !code.isEmpty {
            copyToPasteboard(code)
            statusBannerMessage = "Copied \(kind.displayName) removal password to clipboard and opened System Settings -> Profiles. Select the profile, click '−', and press Cmd+V."
        } else {
            statusBannerMessage = "Opened System Settings -> Profiles to remove \(kind.displayName)."
        }
        openProfilesSettings()
    }

    public func copyToPasteboard(_ value: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
    }

    public func exportBackupData() throws -> Data {
        let payload = CoreGuardBackupPayload(
            exportedAt: now,
            configuration: configuration,
            cooldown: cooldown
        )
        return try CoreGuardCodec.makePrettyEncoder().encode(payload)
    }

    public func exportPortableWebRulesData() throws -> Data {
        let payload = PortableWebRulesPayload.export(from: configuration, at: now)
        return try payload.encodedPrettyData()
    }

    public func exportStarterProfileJSON(_ preset: StarterProfilePreset) throws -> Data {
        let payload = preset.makeBackupPayload(at: now)
        return try CoreGuardCodec.makePrettyEncoder().encode(payload)
    }

    public func applyStarterProfile(
        _ preset: StarterProfilePreset,
        standardDelayOverride: TimeInterval? = nil,
        criticalDelayOverride: TimeInterval? = nil
    ) async {
        let baseCooldown = preset.makeCooldownSettings()
        let resolvedCooldown = (try? CooldownSettings(
            standardDelay: standardDelayOverride ?? baseCooldown.standardDelay,
            criticalMinimumDelay: criticalDelayOverride ?? baseCooldown.criticalMinimumDelay,
            permitDirectTightening: baseCooldown.permitDirectTightening
        )) ?? baseCooldown
        let payload = CoreGuardBackupPayload(
            exportedAt: Date(),
            configuration: preset.makeConfiguration(),
            cooldown: resolvedCooldown
        )
        await importBackupPayload(payload, contextLabel: "Starter profile '\(preset.displayName)'")
    }

    public func importBackupPayload(
        _ backup: CoreGuardBackupPayload,
        contextLabel: String = "Backup"
    ) async {
        errorBannerMessage = nil
        now = Date()
        if case .localSandbox = connectionMode {
            let (applied, queued) = sandboxEngine.importBackup(backup, at: now)
            syncFromSandbox()
            statusBannerMessage = "\(contextLabel) imported: \(applied) rule(s) applied immediately, \(queued) loosening change(s) queued under Cooldown."
            autoSyncICloudBackupIfEnabled()
            return
        }
        do {
            let response = try await client.send(.importBackup(backup))
            applyResponse(response)
            if errorBannerMessage == nil, contextLabel != "Backup" {
                statusBannerMessage = "\(contextLabel) applied."
            }
        } catch {
            errorBannerMessage = "Failed to import \(contextLabel.lowercased()) JSON: \(error.localizedDescription)"
        }
    }

    public func importBackupData(_ data: Data) async {
        errorBannerMessage = nil
        now = Date()
        do {
            if PortableWebRulesPayload.isPortableWebRulesJSON(data) {
                let webRules = try PortableWebRulesPayload.decode(data)
                let mergedConfig = webRules.applying(onto: configuration)
                let backup = CoreGuardBackupPayload(
                    exportedAt: now,
                    configuration: mergedConfig,
                    cooldown: cooldown
                )
                await importBackupPayload(backup, contextLabel: "Portable Web Rules")
                return
            }
            let backup = try CoreGuardCodec.makeDecoder().decode(CoreGuardBackupPayload.self, from: data)
            await importBackupPayload(backup, contextLabel: "Backup")
        } catch {
            errorBannerMessage = "Failed to import JSON: \(error.localizedDescription)"
        }
    }

    public static var iCloudDriveRootURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Mobile Documents/com~apple~CloudDocs", isDirectory: true)
    }

    public var isICloudDriveAvailable: Bool {
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: Self.iCloudDriveRootURL.path, isDirectory: &isDir) && isDir.boolValue
    }

    public func autoSyncICloudBackupIfEnabled() {
        guard autoSyncICloudBackupEnabled else { return }
        let targetDir: URL
        if let override = iCloudBackupDirectoryOverride {
            targetDir = override
        } else if isConnectedToDaemon, Bundle.main.bundleURL.pathExtension == "app", isICloudDriveAvailable {
            targetDir = Self.iCloudDriveRootURL.appendingPathComponent("CoreGuard", isDirectory: true)
        } else {
            return
        }
        guard let data = try? exportBackupData() else { return }
        try? FileManager.default.createDirectory(at: targetDir, withIntermediateDirectories: true)
        let targetFile = targetDir.appendingPathComponent("CoreGuard-AutoBackup.json")
        do {
            try data.write(to: targetFile, options: [.atomic])
            lastICloudAutoBackupAt = Date()
        } catch {
            // Best-effort silent background sync; explicit manual export surfaces errors directly.
        }
    }

    public var effectiveAppProtectionMode: AppProtectionMode {
        configuration.appBlocker.effectiveProtectionMode
    }

    public var isInstallWindowActive: Bool {
        configuration.appBlocker.activeInstallWindow.isActive(at: now)
            && !configuration.appBlocker.isLocked(at: now)
    }

    public var canStartInstallWindow: Bool {
        !configuration.appBlocker.isLocked(at: now) && !isInstallWindowActive
    }

    public var installWindowRemainingText: String? {
        guard isInstallWindowActive, let until = configuration.appBlocker.activeInstallWindow.activeUntil else {
            return nil
        }
        let secs = max(60, Int(ceil(until.timeIntervalSince(now))))
        let mins = secs / 60
        return "Install Window active (\(mins) min remaining) — newly installed signed apps register automatically when closed."
    }

    public var developerWorkspaces: [DeveloperWorkspaceEntry] {
        configuration.appBlocker.developerWorkspaces
    }

    public var smartQuarantineScope: SmartQuarantineScope {
        configuration.appBlocker.smartQuarantineScope
    }

    public func setAppProtectionMode(_ mode: AppProtectionMode, baselineApprovedApps: Set<String>) async {
        await submit(.setAppProtectionMode(mode, baselineApprovedApps: baselineApprovedApps))
    }

    public func setSmartQuarantineScope(_ scope: SmartQuarantineScope) async {
        await submit(.setSmartQuarantineScope(scope))
    }

    public func requestInstallWindow(minutes: Int, baselineBundleIDs: Set<String>) async {
        await submit(.requestInstallWindow(durationMinutes: minutes, baselineBundleIDs: baselineBundleIDs))
    }

    public func endInstallWindowEarly() async {
        await submit(.endInstallWindowEarly)
    }

    public func addDeveloperWorkspace(folderPath: String, displayName: String? = nil) async {
        await submit(.addDeveloperWorkspace(folderPath: folderPath, displayName: displayName))
    }

    public func removeDeveloperWorkspace(id: UUID) async {
        await submit(.removeDeveloperWorkspace(id: id))
    }

    public func rearmBootCircuitBreaker() async {
        errorBannerMessage = nil
        if case .localSandbox = connectionMode {
            sandboxEngine.rearmBootCircuitBreaker(at: now)
            syncFromSandbox()
            bootCircuitBreakerTripped = false
            bootCircuitBreakerReason = nil
            statusBannerMessage = "Boot Health Circuit Breaker re-armed."
            return
        }
        isRearmingBootCircuitBreaker = true
        defer { isRearmingBootCircuitBreaker = false }
        do {
            let response = try await client.send(.rearmBootCircuitBreaker)
            applyResponse(response)
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    @discardableResult
    public func exportEncryptedICloudBackup(passphrase: String) -> Bool {
        errorBannerMessage = nil
        let targetDir: URL
        if let override = iCloudBackupDirectoryOverride {
            targetDir = override
        } else if isICloudDriveAvailable {
            targetDir = Self.iCloudDriveRootURL.appendingPathComponent("CoreGuard", isDirectory: true)
        } else {
            errorBannerMessage = "iCloud Drive is unavailable or signed out on this Mac."
            return false
        }

        do {
            let payload = CoreGuardBackupPayload(exportedAt: Date(), configuration: configuration, cooldown: cooldown)
            let envelope = try CloudBackupCrypto.encrypt(payload, passphrase: passphrase)
            try FileManager.default.createDirectory(at: targetDir, withIntermediateDirectories: true)
            let fileURL = targetDir.appendingPathComponent(CloudBackupCrypto.encryptedBackupFileName)
            let encoded = try CoreGuardCodec.makePrettyEncoder().encode(envelope)
            try encoded.write(to: fileURL, options: [.atomic])
            _ = chmod(fileURL.path, 0o600)
            lastEncryptedICloudBackupAt = Date()
            statusBannerMessage = "Saved AES-256-GCM encrypted backup to \(fileURL.lastPathComponent)."
            return true
        } catch {
            errorBannerMessage = error.localizedDescription
            return false
        }
    }

    @discardableResult
    public func restoreEncryptedICloudBackup(passphrase: String) async -> Bool {
        errorBannerMessage = nil
        let targetDir: URL
        if let override = iCloudBackupDirectoryOverride {
            targetDir = override
        } else if isICloudDriveAvailable {
            targetDir = Self.iCloudDriveRootURL.appendingPathComponent("CoreGuard", isDirectory: true)
        } else {
            errorBannerMessage = "iCloud Drive is unavailable or signed out on this Mac."
            return false
        }

        let fileURL = targetDir.appendingPathComponent(CloudBackupCrypto.encryptedBackupFileName)
        do {
            let data = try Data(contentsOf: fileURL)
            let envelope = try CoreGuardCodec.makeDecoder().decode(EncryptedCloudBackupEnvelope.self, from: data)
            let payload = try CloudBackupCrypto.decrypt(envelope, passphrase: passphrase)
            let plainData = try CoreGuardCodec.makeEncoder().encode(payload)
            await importBackupData(plainData)
            return errorBannerMessage == nil
        } catch {
            errorBannerMessage = "Encrypted restore failed: \(error.localizedDescription)"
            return false
        }
    }

    public func dismissTriggeredBlockNotification() {
        toastDismissTask?.cancel()
        toastDismissTask = nil
        latestTriggeredBlockNotification = nil
    }

    public static func systemNotificationPayload(
        for event: BlockedEventRecord
    ) -> (title: String, body: String, deepLinkTab: String, playSound: Bool) {
        if event.kind == .processTerminated {
            let appName: String
            if let display = event.displayName, !display.isEmpty {
                appName = display
            } else {
                appName = event.target
            }
            if event.reason.localizedCaseInsensitiveContains("New-App Guard") {
                let riskSuffix: String?
                if let range = event.reason.range(of: " · ") {
                    let suffix = String(event.reason[range.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                    riskSuffix = suffix.isEmpty ? nil : suffix
                } else {
                    riskSuffix = nil
                }
                return (
                    title: riskSuffix.map { "New App Quarantined — \($0)" } ?? "New App Quarantined",
                    body: "\(appName) was quarantined (\(event.reason)). Click to approve or dismiss in App Inbox.",
                    deepLinkTab: "appBlocker",
                    playSound: true
                )
            }
            if event.reason.localizedCaseInsensitiveContains("Embedded Web Engine") {
                return (
                    title: "App Closed — Embedded Web-Engine Rule",
                    body: "\(appName) was closed by Embedded App Containment. Click to approve it in CoreVeto.",
                    deepLinkTab: "browserHardening",
                    playSound: true
                )
            }
            if event.reason.localizedCaseInsensitiveContains("Browser")
                || event.reason.localizedCaseInsensitiveContains("Safari")
            {
                return (
                    title: "Browser Closed by CoreVeto",
                    body: "\(appName) — \(event.reason). Click to manage allowed browsers.",
                    deepLinkTab: "browserHardening",
                    playSound: true
                )
            }
            return (
                title: "App Closed by CoreVeto",
                body: "\(appName) — \(event.reason). Click to inspect or approve.",
                deepLinkTab: "appBlocker",
                playSound: true
            )
        }
        return (
            title: "CoreVeto Blocked Content",
            body: "\(event.target) — \(event.reason)",
            deepLinkTab: "activity",
            playSound: false
        )
    }

    private func handleBlockedEventNotifications(events: [BlockedEventRecord]) {
        let latest = events.last
        guard hasInitializedBlockedEventBaseline else {
            hasInitializedBlockedEventBaseline = true
            lastSeenBlockedEventID = latest?.id
            return
        }
        guard let latest, latest.id != lastSeenBlockedEventID else { return }
        lastSeenBlockedEventID = latest.id
        latestTriggeredBlockNotification = latest

        toastDismissTask?.cancel()
        toastDismissTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(8))
            guard !Task.isCancelled else { return }
            self?.latestTriggeredBlockNotification = nil
        }

        guard Bundle.main.bundleURL.pathExtension == "app",
              Bundle.main.bundleIdentifier != nil
        else {
            return
        }
        let currentNow = Date()
        if latest.kind == .processTerminated {
            let key = "\(latest.target.lowercased())|\(latest.reason.lowercased())"
            if let lastPosted = lastProcessBannerPostedAt[key],
               currentNow.timeIntervalSince(lastPosted) < 3.0
            {
                return
            }
            lastProcessBannerPostedAt[key] = currentNow
            if lastProcessBannerPostedAt.count > 64 {
                lastProcessBannerPostedAt = lastProcessBannerPostedAt.filter {
                    currentNow.timeIntervalSince($0.value) < 30.0
                }
            }
        } else {
            if let lastPosted = lastSystemBannerPostedAt,
               currentNow.timeIntervalSince(lastPosted) < 5.0
            {
                return
            }
            lastSystemBannerPostedAt = currentNow
        }

        let payload = Self.systemNotificationPayload(for: latest)
        Task { @MainActor in
            let center = UNUserNotificationCenter.current()
            _ = try? await center.requestAuthorization(options: [.alert, .sound])
            let content = UNMutableNotificationContent()
            content.title = payload.title
            content.body = payload.body
            content.sound = payload.playSound ? .default : nil
            content.userInfo = ["deepLinkTab": payload.deepLinkTab]
            let request = UNNotificationRequest(
                identifier: "coreguard.block.\(latest.id.uuidString)",
                content: content,
                trigger: nil
            )
            try? await center.add(request)
        }
    }

    public func presentBackupExportPanel(preferredDirectory: URL? = nil) {
        guard let data = try? exportBackupData() else {
            errorBannerMessage = "Unable to encode configuration backup."
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "coreguard-backup.json"
        panel.title = "Export CoreVeto Configuration Backup"
        if let preferredDirectory {
            panel.directoryURL = preferredDirectory
        }
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try data.write(to: url, options: [.atomic])
                statusBannerMessage = "Exported backup to \(url.lastPathComponent)."
            } catch {
                errorBannerMessage = error.localizedDescription
            }
        }
    }

    public func presentPortableWebRulesExportPanel(preferredDirectory: URL? = nil) {
        guard let data = try? exportPortableWebRulesData() else {
            errorBannerMessage = "Unable to encode Portable Web Rules."
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "coreveto-web-rules.json"
        panel.title = "Export Portable Web Rules (Mac / Windows / Android)"
        if let preferredDirectory {
            panel.directoryURL = preferredDirectory
        }
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try data.write(to: url, options: [.atomic])
                statusBannerMessage = "Exported Portable Web Rules to \(url.lastPathComponent)."
            } catch {
                errorBannerMessage = error.localizedDescription
            }
        }
    }

    public func presentBackupImportPanel(preferredDirectory: URL? = nil) {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.title = "Import CoreVeto Configuration Backup"
        if let preferredDirectory {
            panel.directoryURL = preferredDirectory
        }
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                if let data = try? Data(contentsOf: url) {
                    await importBackupData(data)
                } else {
                    errorBannerMessage = "Could not read selected backup file."
                }
            }
        }
    }

    public func presentICloudBackupSavePanel() {
        guard isICloudDriveAvailable else {
            errorBannerMessage = "iCloud Drive is not set up on this Mac."
            return
        }
        let coreGuardFolder = Self.iCloudDriveRootURL.appendingPathComponent("CoreGuard", isDirectory: true)
        try? FileManager.default.createDirectory(at: coreGuardFolder, withIntermediateDirectories: true)
        var isDir: ObjCBool = false
        let targetDir = (FileManager.default.fileExists(atPath: coreGuardFolder.path, isDirectory: &isDir) && isDir.boolValue)
            ? coreGuardFolder
            : Self.iCloudDriveRootURL
        presentBackupExportPanel(preferredDirectory: targetDir)
    }

    public func presentICloudBackupRestorePanel() {
        guard isICloudDriveAvailable else {
            errorBannerMessage = "iCloud Drive is not set up on this Mac."
            return
        }
        let coreGuardFolder = Self.iCloudDriveRootURL.appendingPathComponent("CoreGuard", isDirectory: true)
        var isDir: ObjCBool = false
        let targetDir = (FileManager.default.fileExists(atPath: coreGuardFolder.path, isDirectory: &isDir) && isDir.boolValue)
            ? coreGuardFolder
            : Self.iCloudDriveRootURL
        presentBackupImportPanel(preferredDirectory: targetDir)
    }

    public func presentExportRecoveryCardPanel(
        passcodes: RevealedProfilePasscodes,
        passphrase: String
    ) {
        errorBannerMessage = nil
        do {
            let payload = ProfileRecoveryCardPayload(
                createdAt: now,
                dnsRemovalPasscode: passcodes.dnsRemovalPasscode,
                browserRemovalPasscode: passcodes.browserRemovalPasscode
            )
            let sealed = try ProfileRecoveryCardCrypto.seal(payload: payload, passphrase: passphrase)
            let data = try CoreGuardCodec.makePrettyEncoder().encode(sealed)

            let panel = NSSavePanel()
            panel.allowedContentTypes = [.json]
            panel.nameFieldStringValue = "coreguard-profile-recovery.json"
            panel.title = "Save Encrypted Profile Recovery Card"
            if isICloudDriveAvailable {
                let folder = Self.iCloudDriveRootURL.appendingPathComponent("CoreGuard", isDirectory: true)
                try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
                panel.directoryURL = folder
            }
            if panel.runModal() == .OK, let url = panel.url {
                try data.write(to: url, options: [.atomic])
                statusBannerMessage = "Saved encrypted recovery card to \(url.lastPathComponent)."
            }
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func decryptRecoveryCard(from data: Data, passphrase: String) throws -> ProfileRecoveryCardPayload {
        let card = try CoreGuardCodec.makeDecoder().decode(EncryptedProfileRecoveryCard.self, from: data)
        return try ProfileRecoveryCardCrypto.open(card, passphrase: passphrase)
    }

    public func scanOpenScreenTimeTree() {
        let found = ContentKeywordScanner.scanOpenScreenTimeControls()
        discoveredScreenTimeControls = found
        updateScreenTimeVerificationFromDiscoveredControls(found)
        if found.isEmpty {
            statusBannerMessage = "Open System Settings -> Screen Time (with Accessibility permission granted), then click Scan Live Tree."
        } else {
            statusBannerMessage = "Discovered \(found.count) live control(s) from open System Settings."
        }
    }

    /// Updates per-target Screen Time verification badges from live discovered controls in System Settings.
    public func updateScreenTimeVerificationFromDiscoveredControls(
        _ controls: [DiscoveredScreenTimeControl],
        at now: Date = Date()
    ) {
        let activeRules = configuration.shields.parsedSettingsRules.filter {
            ($0.mode == .lockOn || $0.mode == .lockOff || $0.mode == .lockValue)
                && ShieldProtectionPolicy.screenTimePresetTargets.contains($0.target)
        }
        guard !activeRules.isEmpty else { return }

        var matchedAny = false
        for rule in activeRules {
            let targetTerms = ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
            guard let control = controls.first(where: { candidate in
                let normTitle = ShieldProtectionPolicy.normalizeMatchText(candidate.title)
                let normTarget = ShieldProtectionPolicy.normalizeMatchText(
                    ShieldProtectionPolicy.normalizeSettingsTarget(candidate.encodedRule)
                )
                return targetTerms.contains(where: { term in
                    normTitle == term || normTarget == term || normTitle.contains(term)
                })
            }) else {
                continue
            }

            matchedAny = true
            switch rule.mode {
            case .lockOn:
                if let isOn = control.isSwitchOn {
                    screenTimeVerificationByTarget[rule.target] = isOn ? .verified : .needsApply
                }
            case .lockOff:
                if let isOn = control.isSwitchOn {
                    screenTimeVerificationByTarget[rule.target] = !isOn ? .verified : .needsApply
                }
            case .lockValue:
                if let lockedVal = rule.lockedValue, let observed = control.currentValue {
                    let normObserved = ShieldProtectionPolicy.normalizeMatchText(observed)
                    let valueTerms = ScreenTimeLocalizationCatalog.normalizedValueTerms(forValue: lockedVal)
                    let matches = valueTerms.contains { term in
                        normObserved == term || normObserved.contains(term)
                    }
                    screenTimeVerificationByTarget[rule.target] = matches ? .verified : .needsApply
                }
            case .block, .trapClose:
                break
            }
        }
        if matchedAny {
            lastScreenTimeVerifiedAt = now
        }
    }

    public func clearDiscoveredScreenTimeControls() {
        discoveredScreenTimeControls = []
    }

    public func remainingDailyAllowanceSeconds(at date: Date = Date()) -> Int {
        let budget = configuration.appBlocker.dailyAllowance.dailyBudgetMinutes * 60
        guard configuration.appBlocker.dailyAllowance.enabled, budget > 0 else { return 0 }
        let today = TemporaryAllowanceLease.dayKey(for: date)
        let used = configuration.appBlocker.activeAllowanceLease.dayKey == today
            ? configuration.appBlocker.activeAllowanceLease.secondsUsedToday
            : 0
        return max(0, budget - used)
    }

    public func openProfilesSettings() {
        if isProfileRemovalAuthorizedNow || !hasInstalledCoreGuardProfiles || !configuration.hasActiveRestrictions {
            pauseSettingsPaneGuardUntil = Date().addingTimeInterval(30)
        }
        syncInputInterceptorState()
        if let url = URL(string: "x-apple.systempreferences:com.apple.Profiles-Settings.extension") {
            _ = urlOpener(url)
        }
    }

    public func resourceProtectorError(forPath rawPath: String) -> String? {
        let clean = URL(fileURLWithPath: rawPath).standardizedFileURL.path
        return resourceProtectorErrors[clean] ?? resourceProtectorErrors[rawPath]
    }

    public func openAccessibilitySettings() {
        if !accessibilityGranted || isCompletingOnboardingPermissions || !configuration.hasActiveRestrictions {
            pauseSettingsPaneGuardUntil = Date().addingTimeInterval(20)
        }
        syncInputInterceptorState()
        accessibilityPromptRequester()
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            _ = urlOpener(url)
        }
    }

    public func openFullDiskAccessSettings() {
        if !configuration.hasActiveRestrictions {
            pauseSettingsPaneGuardUntil = Date().addingTimeInterval(20)
        }
        syncInputInterceptorState()
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            _ = urlOpener(url)
        }
    }

    public func openAppManagementSettings() {
        if !configuration.hasActiveRestrictions {
            pauseSettingsPaneGuardUntil = Date().addingTimeInterval(20)
        }
        syncInputInterceptorState()
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles") {
            _ = urlOpener(url)
        }
    }

    public func openScreenTimeSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Screen-Time-Settings.extension") {
            _ = urlOpener(url)
        }
    }

    public func applyLockedScreenTimeSettingsNow() async {
        guard !isApplyingScreenTimeSettings else { return }
        accessibilityGranted = ContentKeywordScanner.isAccessibilityGranted()
        guard accessibilityGranted else {
            let msg = "Grant Accessibility permission so CoreVeto can set and verify your Screen Time options."
            statusBannerMessage = msg
            lastScreenTimeApplySummary = msg
            openAccessibilitySettings()
            return
        }
        isApplyingScreenTimeSettings = true
        defer { isApplyingScreenTimeSettings = false }

        let result = await ContentKeywordScanner.applyLockedScreenTimeSettingsInSystemSettings(
            blockedSettingsItems: configuration.shields.blockedSettingsItems,
            openScreenTimeURL: { self.openScreenTimeSettings() }
        )
        for (target, state) in result.verifiedTargets {
            screenTimeVerificationByTarget[target] = state
        }
        lastScreenTimeApplySummary = result.summary
        lastScreenTimeVerifiedAt = result.verifiedAt
        statusBannerMessage = result.summary
    }

    /// Locks a Screen Time preset rule (along with its parent master toggles) and optionally runs the
    /// Accessibility applier immediately so macOS actually enables and verifies the setting in one click.
    public func setAndLockScreenTimeRule(_ encodedRule: String, autoApply: Bool = true) async {
        if !configuration.shields.protectSensitiveSettingsPanesWhenLocked {
            await submit(.setProtectSensitiveSettingsPanes(true))
        }
        let itemsToAdd = [encodedRule] + ShieldProtectionPolicy.requiredParentRules(forEncodedRule: encodedRule)
        await submit(.addBlockedSettingsItems(itemsToAdd))

        let hasApplicableState = itemsToAdd.contains { raw in
            guard let parsed = ShieldProtectionPolicy.parseSettingsRule(raw) else { return false }
            return (parsed.mode == .lockOn || parsed.mode == .lockOff || parsed.mode == .lockValue)
                && ShieldProtectionPolicy.screenTimePresetTargets.contains(parsed.target)
        }
        if autoApply && hasApplicableState {
            accessibilityGranted = ContentKeywordScanner.isAccessibilityGranted()
            if accessibilityGranted {
                await applyLockedScreenTimeSettingsNow()
            } else {
                lastScreenTimeApplySummary = "Rule locked. Grant Accessibility permission and click Apply & Verify Now to turn it on in macOS Screen Time automatically."
            }
        }
    }

    /// Selects a macOS Screen Time Web Content option (e.g. `limit adult websites` or `allowed websites only`),
    /// locks it along with Content & Privacy + App & Website Activity, and applies it automatically when possible.
    public func setAndLockWebContentOption(_ optionValue: String, autoApply: Bool = true) async {
        let encoded = ShieldProtectionPolicy.encodeSettingsRule(
            target: "web content",
            mode: .lockValue,
            lockedValue: optionValue
        )
        guard !encoded.isEmpty else { return }

        let existingOtherWebRules = configuration.shields.parsedSettingsRules
            .filter { $0.target == "web content" && $0.mode == .lockValue && $0.rawEntry != encoded }
            .map(\.rawEntry)

        await setAndLockScreenTimeRule(encoded, autoApply: autoApply)
        if !existingOtherWebRules.isEmpty {
            await submit(.removeBlockedSettingsItems(existingOtherWebRules))
        }
    }

    /// Returns the active Screen Time Web Content `lock_value` rule, if any.
    public func activeWebContentLockRule() -> ShieldProtectionPolicy.ParsedSettingsRule? {
        configuration.shields.parsedSettingsRules.first {
            $0.target == "web content" && $0.mode == .lockValue
        }
    }

    public func detectOpenSettingsItemName() -> String? {
        ContentKeywordScanner.detectCurrentSettingsItemName()
    }

    public func detectHoveredOrFocusedSettingsElement() -> DetectedSettingsElement? {
        ContentKeywordScanner.detectHoveredOrFocusedSettingsElement()
    }

    public func reapplyResourceProtector() async {
        errorBannerMessage = nil
        if case .localSandbox = connectionMode {
            errorBannerMessage = "Enable Protection first before locking apps or folders."
            return
        }
        guard isConnectedToDaemon else {
            errorBannerMessage = "Background protection service is not connected."
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await client.send(.reapplyResourceProtector)
            applyResponse(response)
            if !resourceProtectorErrors.isEmpty {
                errorBannerMessage = resourceProtectorErrors.values.first
            }
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func syncRemoteBlocklistsNow() async {
        errorBannerMessage = nil
        if case .localSandbox = connectionMode {
            errorBannerMessage = "Enable Protection first to sync remote filter lists."
            return
        }
        guard isConnectedToDaemon else {
            errorBannerMessage = "Background protection service is not connected."
            return
        }
        do {
            let response = try await client.send(.syncRemoteBlocklistsNow)
            applyResponse(response)
            // Poll briefly after triggering remote download so updated counts appear automatically.
            Task { [weak self] in
                for delayMs in [800, 1500, 2500] {
                    try? await Task.sleep(for: .milliseconds(delayMs))
                    guard let self, self.isConnectedToDaemon else { return }
                    await self.refresh()
                    if !self.remoteListsStatus.isSyncing && self.remoteListsStatus.revisionID == self.cachedRemoteBundle.revisionID {
                        return
                    }
                }
            }
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func fetchRemoteBlocklistBundleIfNeeded() async {
        guard isConnectedToDaemon, !isFetchingRemoteBundle else { return }
        guard configuration.remoteLists.hasActiveRestrictions else {
            cachedRemoteBundle = .empty
            return
        }
        if remoteListsStatus.revisionID == cachedRemoteBundle.revisionID {
            return
        }
        isFetchingRemoteBundle = true
        defer { isFetchingRemoteBundle = false }
        if let response = try? await client.send(.getRemoteBlocklistBundle) {
            applyResponse(response)
        }
    }

    public func completeAuthorizedUninstall() async {
        guard isConnectedToDaemon else { return }
        if hasInstalledCoreGuardProfiles {
            showUninstallProfileHandoff = true
            await revealProfileRemovalPasscodes()
            return
        }
        await forceExecuteUninstall()
    }

    public func forceExecuteUninstall() async {
        guard isConnectedToDaemon else { return }
        errorBannerMessage = nil
        isExecutingUninstall = true
        defer { isExecutingUninstall = false }

        do {
            let response = try await client.send(.executeUninstall)
            switch response {
            case let .actionApplied(message, _):
                showUninstallProfileHandoff = false
                revealedProfilePasscodes = nil
                configuration = .default
                pendingChanges = []
                uninstallAuthorizedAt = nil
                profileRemovalAuthorizedUntil = nil
                installedProfileIdentifiers = []
                dnsProfileRemovalPasscodeConfigured = false
                browserProfileRemovalPasscodeConfigured = false
                hasPasscodeConfigured = false
                demotedAdminUsers = []
                isOSProtectionInstalled = false
                hasBypassedOnboarding = false
                cleanupAllTemporaryExports()
                connectionMode = .disconnected(reason: "CoreVeto uninstalled.")
                statusBannerMessage = message
            case let .error(message):
                errorBannerMessage = message
            default:
                applyResponse(response)
            }
        } catch {
            errorBannerMessage = error.localizedDescription
        }
    }

    public func restartBrowsersForPolicyReload(_ kinds: [ManagedBrowserKind]) async {
        let uniqueKinds = Array(Set(kinds)).sorted { $0.rawValue < $1.rawValue }
        guard !uniqueKinds.isEmpty else { return }
        var terminatingEntries: [(kind: ManagedBrowserKind, app: NSRunningApplication, url: URL)] = []

        for kind in uniqueKinds {
            let ids = Set(kind.bundleIdentifiers.map { $0.lowercased() })
            let matching = NSWorkspace.shared.runningApplications.filter { app in
                guard let bid = app.bundleIdentifier?.lowercased() else { return false }
                return ids.contains(bid)
            }
            for app in matching {
                if let url = app.bundleURL {
                    _ = app.terminate()
                    terminatingEntries.append((kind, app, url))
                }
            }
        }

        // Give browsers up to 7 seconds to flush tabs/session state cleanly before relaunching.
        let deadline = Date().addingTimeInterval(7.0)
        while Date() < deadline && terminatingEntries.contains(where: { !$0.app.isTerminated }) {
            try? await Task.sleep(for: .milliseconds(150))
        }

        var relaunchedURLs: [URL] = []
        var stubbornNames = Set<String>()
        for entry in terminatingEntries {
            if entry.app.isTerminated {
                if !relaunchedURLs.contains(entry.url) {
                    relaunchedURLs.append(entry.url)
                }
            } else {
                stubbornNames.insert(entry.kind.displayName)
            }
        }

        let openConfig = NSWorkspace.OpenConfiguration()
        openConfig.activates = false
        for url in relaunchedURLs {
            _ = try? await NSWorkspace.shared.openApplication(at: url, configuration: openConfig)
        }

        if terminatingEntries.isEmpty {
            statusBannerMessage = "No running browsers needed restarting."
        } else if !stubbornNames.isEmpty {
            let names = stubbornNames.sorted().joined(separator: ", ")
            statusBannerMessage = "Restarted \(relaunchedURLs.count) browser(s). Please quit (⌘Q) and reopen \(names) manually (it may have an open confirmation dialog)."
        } else {
            statusBannerMessage = "Restarted \(relaunchedURLs.count) browser(s) cleanly to load forced extension policy. Allow 15–60s for installation."
        }
    }

    public func dismissAppUpdateMessage() {
        appUpdateMessage = nil
    }

    public func checkForUpdates() async {
        guard isConnectedToDaemon else {
            errorBannerMessage = "Enable or start CoreVeto OS Protection first so coreguardd can verify releases securely."
            return
        }
        isCheckingForUpdates = true
        errorBannerMessage = nil
        defer { isCheckingForUpdates = false }

        do {
            let response = try await client.send(.checkForAppUpdates)
            applyResponse(response)
        } catch {
            appUpdateMessage = "Update check failed: \(error.localizedDescription)"
        }
    }

    public func installVerifiedUpdate() async {
        guard isConnectedToDaemon else {
            errorBannerMessage = "Enable or start CoreVeto OS Protection first to install verified updates."
            return
        }
        isInstallingAppUpdate = true
        errorBannerMessage = nil
        appUpdateMessage = nil
        defer { isInstallingAppUpdate = false }

        do {
            let initialResponse = try await client.send(.installVerifiedAppUpdate)
            applyResponse(initialResponse)

            if case let .appUpdateStatus(initialStatus) = initialResponse, initialStatus.isBusy {
                let deadline = Date().addingTimeInterval(22 * 60)
                while Date() < deadline && !Task.isCancelled {
                    try? await Task.sleep(for: .milliseconds(500))
                    guard !Task.isCancelled else { break }
                    let pollResponse = try await client.send(.getAppUpdateStatus)
                    applyResponse(pollResponse)
                    if case let .appUpdateStatus(pollStatus) = pollResponse {
                        if !pollStatus.isBusy {
                            break
                        }
                    } else {
                        break
                    }
                }
            }
        } catch {
            errorBannerMessage = error.localizedDescription
            appUpdateMessage = error.localizedDescription
        }
    }

    public func handleIncomingDeepLink(_ url: URL) {
        if url.scheme?.lowercased() == "coreveto",
           url.host?.lowercased() == "open-settings" {
            let tab = URLComponents(url: url, resolvingAgainstBaseURL: false)?
                .queryItems?.first(where: { $0.name.lowercased() == "tab" })?
                .value?.lowercased() ?? ""
            switch tab {
            case "browsers", "browserhardening":
                selectedTab = .browserHardening
            case "keywords", "smartshields":
                selectedTab = .webFilter
                requestedWebFilterSubTab = "keywords"
            default:
                selectedTab = .webFilter
                requestedWebFilterSubTab = "sites"
            }
            return
        }
        guard let request = ExtensionDeepLinkParser.parse(url) else {
            return
        }
        selectedTab = .webFilter
        pendingExtensionDeepLink = request
    }

    public func confirmPendingExtensionDeepLink() async {
        guard let request = pendingExtensionDeepLink else { return }
        pendingExtensionDeepLink = nil
        switch request {
        case let .cosmeticRule(host, selector):
            let rule = ExtensionDeepLinkParser.mergedCosmeticRule(
                host: host,
                selector: selector,
                existingRules: configuration.browserHardening.mediaRules
            )
            await submit(.upsertBrowserMediaRule(rule))
        case let .mediaRule(host, action):
            let rule = BrowserMediaRule(hostPattern: host, action: action).normalized()
            await submit(.upsertBrowserMediaRule(rule))
        case let .blockSite(host):
            await submit(.addBlockedDomains([host]))
        case let .cascadeBlockSite(host):
            await submit(.addCascadeBlockedSites([host]))
        case let .requestAllowSite(host):
            await submit(.addAllowedWebPatterns([host]))
        case let .requestAllowMedia(host):
            let rule = BrowserMediaRule(hostPattern: host, action: .allowMedia).normalized()
            await submit(.upsertBrowserMediaRule(rule))
        case let .blockSubpath(pattern):
            await submit(.addBlockedDomains([pattern]))
        case let .blockKeyword(keyword):
            await submit(.addBlockedKeywords([keyword]))
        case let .requestAllowSubpath(pattern):
            await submit(.addAllowedWebPatterns([pattern]))
        case let .requestAllowKeyword(keyword):
            await submit(.addIgnoredKeywords([keyword]))
        }
    }

    /// True when the one-click recommended CoreVeto protection bundle (recommended services + lists + /etc/hosts) is fully active.
    public var isRecommendedBlocklistActive: Bool {
        let rl = configuration.remoteLists
        let wf = configuration.webFilter
        let allRecommendedServicesOn = ServiceCatalog.recommendedServiceIDs.allSatisfy { sid in
            guard let item = ServiceCatalog.service(id: sid) else { return true }
            return wf.effectiveServiceScope(for: item) != nil
        }
        return rl.enabled
            && rl.autoSyncEnabled
            && rl.syncAdultFeeds
            && rl.syncAINSFWFeeds
            && rl.syncProxyFeeds
            && rl.syncAnonViewerFeeds
            && rl.syncUnmanagedProxyBrowsers
            && rl.searchEngineFeedMode != .off
            && wf.hostsProtectionEnabled
            && allRecommendedServicesOn
            && Self.recommendedCommunityFeeds.isSubset(of: rl.enabledCommunityFeeds)
    }

    public static let recommendedCommunityFeeds: Set<RemoteBlocklistFeed> = [
        .ut1ExplicitAdult,
        .compiledAIImageCompanion,
        .hageziDoHVPNProxyBypass,
        .compiledUnapprovedSearch,
    ]

    /// One-click "Apply Recommended": only ever tightens protection, so it is never cooldown-gated.
    public func applyRecommendedBlocklists() async {
        let rl = configuration.remoteLists
        if !configuration.webFilter.hostsProtectionEnabled {
            await submit(.setHostsProtectionEnabled(true))
        }
        if !rl.enabled { await submit(.setRemoteListsEnabled(true)) }
        if !rl.autoSyncEnabled || rl.autoSyncIntervalHours < 24 {
            await submit(.setRemoteAutoSync(enabled: true, intervalHours: 24))
        }
        let groups: [(RemoteFeedGroup, Bool)] = [
            (.adult, rl.syncAdultFeeds),
            (.aiNSFW, rl.syncAINSFWFeeds),
            (.proxies, rl.syncProxyFeeds),
            (.anonViewers, rl.syncAnonViewerFeeds),
            (.unmanagedBrowsers, rl.syncUnmanagedProxyBrowsers),
        ]
        for (group, isOn) in groups where !isOn {
            await submit(.setRemoteFeedGroup(group, enabled: true))
        }
        if rl.searchEngineFeedMode == .off {
            await submit(.setRemoteSearchEngineFeedMode(.highPriorityOnly))
        }
        for feed in Self.recommendedCommunityFeeds.sorted(by: { $0.rawValue < $1.rawValue })
        where !rl.enabledCommunityFeeds.contains(feed) {
            await submit(.setCommunityBlocklistFeed(feed, enabled: true))
        }
        for sid in ServiceCatalog.recommendedServiceIDs {
            if let item = ServiceCatalog.service(id: sid), configuration.webFilter.effectiveServiceScope(for: item) == nil {
                await submit(.setServiceBlock(serviceID: sid, scope: item.supportsAppScope ? .appAndWeb : .webOnly))
            }
        }
        await syncRemoteBlocklistsNow()
    }

    /// Toggles Recommended protection: turning ON applies immediately; turning OFF queues standard/critical cooldowns cleanly.
    public func toggleRecommendedProtection() async {
        if !isRecommendedBlocklistActive {
            await applyRecommendedBlocklists()
            return
        }
        for sid in ServiceCatalog.recommendedServiceIDs {
            if let item = ServiceCatalog.service(id: sid), configuration.webFilter.effectiveServiceScope(for: item) != nil {
                await submit(.setServiceBlock(serviceID: sid, scope: nil))
            }
        }
        for feed in Self.recommendedCommunityFeeds.sorted(by: { $0.rawValue < $1.rawValue })
        where configuration.remoteLists.enabledCommunityFeeds.contains(feed) {
            await submit(.setCommunityBlocklistFeed(feed, enabled: false))
        }
        await submit(.setRemoteFeedGroup(.adult, enabled: false))
        await submit(.setRemoteFeedGroup(.aiNSFW, enabled: false))
        await submit(.setRemoteFeedGroup(.proxies, enabled: false))
        await submit(.setRemoteFeedGroup(.anonViewers, enabled: false))
        await submit(.setRemoteFeedGroup(.unmanagedBrowsers, enabled: false))
        await submit(.setRemoteSearchEngineFeedMode(.off))
        await submit(.setRemoteListsEnabled(false))
    }

    public func relaunchInstalledApp() {
        checkAndAutoRelaunchIfBinaryUpdatedOnDisk(force: true)
    }

    public var appTrustRules: [AppTrustRule] {
        configuration.appBlocker.appTrustRules
    }

    public func openDeepLinkTab(_ key: String?) {
        switch key {
        case "cooldownShield": selectedTab = .cooldownShield
        case "screenTimeLocks": selectedTab = .screenTimeLocks
        case "elementPicker": selectedTab = .elementPicker
        case "systemProfiles": selectedTab = .systemProfiles
        case "dnsPresets": selectedTab = .dnsPresets
        case "webFilter": selectedTab = .webFilter
        case "browserHardening": selectedTab = .browserHardening
        case "appBlocker": selectedTab = .appBlocker
        case "focusSchedules": selectedTab = .focusSchedules
        case "protector": selectedTab = .protector
        case "auditLog": selectedTab = .auditLog
        default: selectedTab = .appBlocker
        }
    }

    public func inspectBlockedEventInInbox(_ event: BlockedEventRecord) {
        let lowerPath = event.executablePath.map { AppGroupKeyBuilder.normalizeLexicalPath($0).lowercased() }
        let lowerID = event.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let matched = appInbox.first(where: { entry in
            if let lowerPath, !lowerPath.isEmpty {
                let sampleLower = AppGroupKeyBuilder.normalizeLexicalPath(entry.sampleExecutablePath).lowercased()
                if sampleLower == lowerPath
                    || entry.helperExecutablePaths.contains(where: { AppGroupKeyBuilder.normalizeLexicalPath($0).lowercased() == lowerPath })
                {
                    return true
                }
            }
            if let lowerID, !lowerID.isEmpty {
                if entry.signingIdentifier?.lowercased() == lowerID || entry.bundleIdentifier?.lowercased() == lowerID {
                    return true
                }
            }
            if let dname = event.displayName?.lowercased(), !dname.isEmpty {
                return entry.displayName.lowercased() == dname
            }
            return false
        }) {
            highlightedInboxGroupKey = matched.groupKey
        } else {
            highlightedInboxGroupKey = nil
        }
        selectedTab = .appBlocker
    }

    public func approveInboxApp(
        _ entry: BlockedOrQuarantinedAppEntry,
        scope: AppTrustScope,
        confirmedMegaPublisher: Bool = false
    ) async {
        await submit(.approveInboxApp(
            groupKey: entry.groupKey,
            scope: scope,
            confirmedMegaPublisher: confirmedMegaPublisher
        ))
    }

    public func dismissInboxApp(_ entry: BlockedOrQuarantinedAppEntry) async {
        await submit(.dismissInboxApp(groupKey: entry.groupKey))
    }

    public func applyLearningInboxBatch(
        groupKeys: [String],
        promoteToMode: NewAppGuardMode? = nil
    ) async {
        await submit(.applyLearningInboxBatch(groupKeys: groupKeys, promoteToMode: promoteToMode))
    }

    public func removeAppTrustRule(id: UUID) async {
        await submit(.removeAppTrustRule(id: id))
    }

    public func setAuditLearningWindowPreset(_ preset: AuditLearningWindowPreset) async {
        await submit(.setAuditLearningWindowPreset(preset))
    }

    public func auditLearningStatusText(at currentDate: Date? = nil) -> String? {
        guard configuration.appBlocker.newAppGuardMode == .auditLearning else {
            return nil
        }
        let ref = currentDate ?? now
        if let endsAt = configuration.appBlocker.auditLearningEndsAt {
            let remaining = endsAt.timeIntervalSince(ref)
            if remaining <= 0 {
                return "Learning window complete — review Inbox and switch to Smart Quarantine when ready."
            }
            let hours = Int(remaining) / 3_600
            let mins = (Int(remaining) % 3_600) / 60
            return "Audit Learning active: \(hours)h \(mins)m remaining in discovery window."
        }
        return "Audit Learning active (Manual window — switch to Smart Quarantine when ready)."
    }

    public func isAppCoveredByTrustRules(
        bundleID: String,
        bundlePath: String?,
        teamID: String? = nil
    ) -> Bool {
        let lowerID = bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lowerPath = bundlePath.map { AppGroupKeyBuilder.normalizeLexicalPath($0).lowercased() }
        let upperTeam = teamID?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return configuration.appBlocker.appTrustRules.contains { rule in
            switch rule.scope {
            case .bundleOrSigningID:
                return !lowerID.isEmpty && rule.value.lowercased() == lowerID
            case .installFolder:
                guard let lowerPath, !lowerPath.isEmpty else { return false }
                let folderLower = AppGroupKeyBuilder.normalizeLexicalPath(rule.value).lowercased()
                return lowerPath == folderLower || lowerPath.hasPrefix(folderLower + "/")
            case .developerTeamID:
                return upperTeam != nil && upperTeam == rule.value.uppercased()
            case .exactBinary:
                guard let lowerPath, !lowerPath.isEmpty else { return false }
                let binLower = AppGroupKeyBuilder.normalizeLexicalPath(rule.value).lowercased()
                return lowerPath == binLower || lowerPath.hasPrefix(binLower + "/")
            }
        }
    }

    public func isInboxEntryPendingApproval(_ entry: BlockedOrQuarantinedAppEntry) -> Bool {
        let entryGroupLower = entry.groupKey.lowercased()
        let entrySampleLower = AppGroupKeyBuilder.normalizeLexicalPath(entry.sampleExecutablePath).lowercased()
        let entryIDLower = (entry.signingIdentifier ?? entry.bundleIdentifier)?.lowercased()
        let entryFolderLower = entry.installFolderRoot.map { AppGroupKeyBuilder.normalizeLexicalPath($0).lowercased() }
        let entryTeamUpper = entry.teamIdentifier?.uppercased()

        return pendingChanges.contains { change in
            switch change.mutation {
            case let .addAppTrustRule(rule):
                if rule.canonicalKey == entryGroupLower { return true }
                switch rule.scope {
                case .bundleOrSigningID:
                    return entryIDLower == rule.value.lowercased()
                case .installFolder:
                    return entryFolderLower == AppGroupKeyBuilder.normalizeLexicalPath(rule.value).lowercased()
                case .developerTeamID:
                    return entryTeamUpper == rule.value.uppercased()
                case .exactBinary:
                    return entrySampleLower == AppGroupKeyBuilder.normalizeLexicalPath(rule.value).lowercased()
                }
            case let .approveNewApp(identifier):
                let lower = identifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                return lower == entryIDLower || lower == entrySampleLower
            default:
                return false
            }
        }
    }

    public func isAppApproved(_ bundleIdentifier: String) -> Bool {
        let lower = bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        if configuration.appBlocker.approvedAppIdentifiers.contains(where: { $0.lowercased() == lower }) {
            return true
        }
        return isAppCoveredByTrustRules(bundleID: lower, bundlePath: nil)
    }

    public func isAppPendingApproval(_ bundleIdentifier: String) -> Bool {
        let lower = bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        return pendingChanges.contains { change in
            switch change.mutation {
            case let .approveNewApp(identifier):
                return identifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == lower
            case let .addAppTrustRule(rule):
                return rule.scope == .bundleOrSigningID && rule.value.lowercased() == lower
            default:
                return false
            }
        }
    }

    /// Returns the identifier used for 1-click Quarantine approval (verified bundle/signing ID,
    /// or exact executable path for standalone CLI binaries outside AppTranslocation).
    public static func quarantineApprovalIdentifier(for event: BlockedEventRecord) -> String? {
        if let bundleID = event.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
           !bundleID.isEmpty
        {
            return bundleID
        }
        if let execPath = event.executablePath?.trimmingCharacters(in: .whitespacesAndNewlines),
           !execPath.isEmpty,
           !execPath.localizedCaseInsensitiveContains("/AppTranslocation/")
        {
            return execPath
        }
        return nil
    }

    /// Combines recently terminated quarantined apps from `stats.recentBlockedEvents` and unapproved newly
    /// installed apps discovered on disk so users can immediately see and allow new apps with 1 click.
    public func quarantinedApps(from discoveredApps: [InstalledApplicationInfo]) -> [QuarantinedAppItem] {
        let newAppGuardActive = configuration.appBlocker.newAppGuardMode != .off
        let embeddedWebGuardActive = configuration.browserHardening.blockEmbeddedWebViewApps
        guard newAppGuardActive || embeddedWebGuardActive else {
            return []
        }

        let approvedLower = Set(configuration.appBlocker.approvedAppIdentifiers.map { $0.lowercased() })
        let alwaysBlockedLower = Set(configuration.appBlocker.alwaysBlockedAppIdentifiers.map { $0.lowercased() })
        let allowedBrowsersLower = Set(configuration.browserHardening.allowedManagedBrowserBundleIdentifiers.map { $0.lowercased() })
        let safariLower = "com.apple.safari"

        var discoveredByLowerID: [String: InstalledApplicationInfo] = [:]
        for app in discoveredApps {
            let key = app.bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !key.isEmpty {
                discoveredByLowerID[key] = app
            }
        }

        var itemsByLowerID: [String: QuarantinedAppItem] = [:]

        // 1. Actively terminated apps reported by coreguardd (newest first)
        for event in stats.recentBlockedEvents.reversed() {
            guard event.canApproveFromQuarantine == true,
                  let rawID = Self.quarantineApprovalIdentifier(for: event)
            else {
                continue
            }
            let lower = rawID.lowercased()
            let matchedInstalled = discoveredByLowerID[lower]
            let resolvedBundlePath = matchedInstalled?.bundlePath ?? Self.appBundlePath(fromExecutablePath: event.executablePath)
            guard itemsByLowerID[lower] == nil,
                  !approvedLower.contains(lower),
                  !isAppCoveredByTrustRules(bundleID: rawID, bundlePath: resolvedBundlePath ?? event.executablePath),
                  !alwaysBlockedLower.contains(lower),
                  !allowedBrowsersLower.contains(lower),
                  lower != safariLower,
                  !configuration.isProtectedFromBlocking(rawID)
            else {
                continue
            }

            let displayName = matchedInstalled?.name
                ?? event.displayName
                ?? event.target
            let isBrowserOrWeb = (event.isBrowserOrWebEngine == true)
                || (matchedInstalled?.declaresHTTPHandler == true)
                || (matchedInstalled?.hasEmbeddedWebEngine == true)
                || (matchedInstalled?.isBrowserLike == true)
            let reasonLabel: String
            if event.target.contains("(Unapproved Embedded Web Engine)") {
                reasonLabel = "Unapproved Embedded Web Engine"
            } else {
                reasonLabel = "New-App Guard"
            }

            itemsByLowerID[lower] = QuarantinedAppItem(
                bundleIdentifier: matchedInstalled?.bundleIdentifier ?? rawID,
                displayName: displayName,
                bundlePath: resolvedBundlePath,
                isBrowserOrWebEngine: isBrowserOrWeb,
                blockedAt: event.timestamp,
                blockReason: reasonLabel,
                isPendingApproval: isAppPendingApproval(rawID)
            )
        }

        // 2. Unapproved apps installed on disk (e.g., /Applications/CrystalFetch.app before or after launch)
        for app in discoveredApps {
            let cleanID = app.bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
            let lower = cleanID.lowercased()
            guard !lower.isEmpty,
                  itemsByLowerID[lower] == nil,
                  !app.bundlePath.hasPrefix("/System/"),
                  !approvedLower.contains(lower),
                  !isAppCoveredByTrustRules(bundleID: cleanID, bundlePath: app.bundlePath),
                  !alwaysBlockedLower.contains(lower),
                  !allowedBrowsersLower.contains(lower),
                  lower != safariLower,
                  !configuration.isProtectedFromBlocking(cleanID)
            else {
                continue
            }
            if !newAppGuardActive && !app.hasEmbeddedWebEngine {
                continue
            }

            let isBrowserOrWeb = app.declaresHTTPHandler || app.hasEmbeddedWebEngine || app.isBrowserLike
            let reasonLabel = app.hasEmbeddedWebEngine && !newAppGuardActive
                ? "Unapproved Embedded Web Engine"
                : "Not in approved baseline — auto-blocked on launch"

            itemsByLowerID[lower] = QuarantinedAppItem(
                bundleIdentifier: cleanID,
                displayName: app.name,
                bundlePath: app.bundlePath,
                isBrowserOrWebEngine: isBrowserOrWeb,
                blockedAt: nil,
                blockReason: reasonLabel,
                isPendingApproval: isAppPendingApproval(cleanID)
            )
        }

        return itemsByLowerID.values.sorted { lhs, rhs in
            switch (lhs.blockedAt, rhs.blockedAt) {
            case let (lDate?, rDate?):
                if lDate != rDate { return lDate > rDate }
            case (.some, .none):
                return true
            case (.none, .some):
                return false
            case (.none, .none):
                break
            }
            return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
        }
    }

    /// Computes the true current enforcement status for an installed application so the App Blocker search list
    /// clearly surfaces Quarantined, Pending Approval, Blocked 24/7, Browser Guard, Focus, and Approved states.
    public func installedAppStatus(
        for app: InstalledApplicationInfo,
        quarantinedByLowerID: [String: QuarantinedAppItem]? = nil
    ) -> InstalledAppEffectiveStatus {
        let cleanID = app.bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = cleanID.lowercased()

        if configuration.isProtectedFromBlocking(cleanID) {
            return .protected
        }

        if let matchedAlways = matchingAppIdentifier(
            in: configuration.appBlocker.alwaysBlockedAppIdentifiers,
            for: app
        ) {
            return .alwaysBlocked(matchedIdentifier: matchedAlways)
        }

        let allowedBrowsersLower = Set(
            configuration.browserHardening.allowedManagedBrowserBundleIdentifiers.map { $0.lowercased() }
        )
        let isSafari = lower == "com.apple.safari"
        let isAllowedBrowser = (isSafari && configuration.browserHardening.allowSafari)
            || (!lower.isEmpty && allowedBrowsersLower.contains(lower))

        if isSafari && !configuration.browserHardening.allowSafari {
            return .browserBlocked(reason: "Safari blocked in Browser Hardening")
        }

        if !isAllowedBrowser {
            if configuration.browserHardening.blockUnmanagedBrowsers && app.isBrowserLike {
                return .browserBlocked(reason: "Blocked by Browser Hardening (unmanaged/disallowed browser)")
            }
            if matchingAppIdentifier(in: configuration.browserHardening.blockedBrowserNames, for: app) != nil {
                return .browserBlocked(reason: "Blocked by Browser Hardening list")
            }
        }

        let quarantinedItem: QuarantinedAppItem?
        if let lookup = quarantinedByLowerID {
            quarantinedItem = lookup[lower]
        } else {
            quarantinedItem = quarantinedApps(from: [app]).first { $0.bundleIdentifier.lowercased() == lower }
        }

        if let item = quarantinedItem {
            let reason = item.blockReason ?? "Not in approved baseline — auto-blocked on launch"
            if item.isPendingApproval {
                return .quarantinedPendingApproval(
                    isBrowserOrWebEngine: item.isBrowserOrWebEngine,
                    reason: reason
                )
            }
            return .quarantined(
                blockedAt: item.blockedAt,
                isBrowserOrWebEngine: item.isBrowserOrWebEngine,
                reason: reason
            )
        }

        if matchingAppIdentifier(in: configuration.appBlocker.blockedAppIdentifiers, for: app) != nil {
            return .focusOrScheduleBlocked(isFocusActiveNow: configuration.appBlocker.focusModeEnabled)
        }

        if isAllowedBrowser {
            return .allowedBrowser
        }

        if app.bundlePath.hasPrefix("/System/") {
            return .systemApp
        }

        if isAppApproved(cleanID) || isAppCoveredByTrustRules(bundleID: cleanID, bundlePath: app.bundlePath) {
            return .approved
        }

        return .allowed
    }

    private func matchingAppIdentifier(in identifiers: Set<String>, for app: InstalledApplicationInfo) -> String? {
        let lowerID = app.bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !lowerID.isEmpty,
           let exactBundle = identifiers.first(where: {
               $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == lowerID
           })
        {
            return exactBundle
        }
        let lowerName = app.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !lowerName.isEmpty,
           let exactName = identifiers.first(where: {
               $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == lowerName
           })
        {
            return exactName
        }
        let canonName = PolicyConfiguration.canonicalAppToken(app.name)
        if !canonName.isEmpty,
           let canonMatch = identifiers.first(where: {
               PolicyConfiguration.canonicalAppToken($0) == canonName
           })
        {
            return canonMatch
        }
        return nil
    }

    private static func appBundlePath(fromExecutablePath path: String?) -> String? {
        guard let path, !path.isEmpty else { return nil }
        if path.hasSuffix(".app") { return path }
        guard let range = path.range(of: ".app/") else { return nil }
        return String(path[..<range.lowerBound]) + ".app"
    }

    private func cleanupAllTemporaryExports() {
        for (_, url) in temporaryExportURLs {
            try? FileManager.default.removeItem(at: url)
        }
        temporaryExportURLs.removeAll()
    }

    private func applyResponse(_ response: DaemonResponse) {
        switch response {
        case let .pong(version):
            statusBannerMessage = "Daemon \(version) reachable."
        case let .extensionHeartbeatAck(version, _):
            statusBannerMessage = "Daemon \(version) reachable."
        case let .snapshot(snapshot):
            applySnapshot(snapshot)
        case let .actionApplied(message, snapshot):
            applySnapshot(snapshot)
            statusBannerMessage = message
            autoSyncICloudBackupIfEnabled()
        case let .actionQueued(change, snapshot):
            applySnapshot(snapshot)
            statusBannerMessage = "Queued (\(change.tier.displayName)): \(change.mutation.summary)"
            autoSyncICloudBackupIfEnabled()
        case let .mobileConfigExported(payload, snapshot):
            applySnapshot(snapshot)
            statusBannerMessage = "Prepared \(payload.fileName): \(payload.note)"
        case let .profilePasscodesRevealed(revealed, snapshot):
            applySnapshot(snapshot)
            revealedProfilePasscodes = revealed
            statusBannerMessage = "Unlocked .mobileconfig removal passwords until \(revealed.authorizedUntil.formatted(date: .omitted, time: .shortened))."
        case let .remoteBlocklistBundle(bundle, snapshot):
            cachedRemoteBundle = bundle
            applySnapshot(snapshot)
        case let .appUpdateStatus(status):
            appUpdateStatus = status
            if let errorMsg = status.errorMessage {
                appUpdateMessage = errorMsg
                if status.state == "Failed" {
                    errorBannerMessage = errorMsg
                }
            } else if status.state == "RestartingRequired", let latest = status.latestVersion {
                pendingAppRelaunchVersion = latest
                let msg = status.statusMessage ?? "Verified CoreVeto v\(latest) installed. Relaunch CoreVeto to finish switching the UI."
                appUpdateMessage = msg
                statusBannerMessage = msg
            } else if status.isBusy {
                if let downloaded = status.downloadedBytes, downloaded > 0 {
                    let downloadedStr = ByteCountFormatter.string(fromByteCount: downloaded, countStyle: .file)
                    if let total = status.totalBytes, total > 0 {
                        let totalStr = ByteCountFormatter.string(fromByteCount: total, countStyle: .file)
                        let pct = min(100, Int((Double(downloaded) / Double(total)) * 100.0))
                        appUpdateMessage = "\(status.statusMessage ?? "Downloading update...") (\(downloadedStr) / \(totalStr), \(pct)%)"
                    } else {
                        appUpdateMessage = "\(status.statusMessage ?? "Downloading update...") (\(downloadedStr))"
                    }
                } else {
                    appUpdateMessage = status.statusMessage ?? "Installing verified CoreVeto update..."
                }
            } else if status.updateAvailable, let latest = status.latestVersion {
                appUpdateMessage = "Verified CoreVeto v\(latest) is available (Ed25519 signed; keeps permissions & locks)."
            } else if let latest = status.latestVersion {
                appUpdateMessage = "You are on the latest verified version (v\(latest))."
            }
        case let .appUpdateInstalled(newVersion, message):
            pendingAppRelaunchVersion = newVersion
            appUpdateStatus = AppUpdateStatus(
                currentVersion: newVersion,
                latestVersion: newVersion,
                updateAvailable: false
            )
            appUpdateMessage = message
            statusBannerMessage = message
        case let .witnessTestResult(success, message):
            if success {
                statusBannerMessage = message
            } else {
                errorBannerMessage = message
            }
        case let .recoveryLockCardPrepared(cardJSON, checkTag, snapshot):
            applySnapshot(snapshot)
            lastPreparedRecoveryCardJSON = cardJSON
            lastPreparedRecoveryCardCheckTag = checkTag
            statusBannerMessage = "Prepared Recovery Lock Card (tag \(checkTag)). Save it off-Mac and verify it before arming."
        case let .noOp(snapshot):
            applySnapshot(snapshot)
            statusBannerMessage = "No policy changes required."
        case let .error(message):
            if message.contains("on disk was updated while PID") {
                checkAndAutoRelaunchIfBinaryUpdatedOnDisk(force: true)
                return
            }
            errorBannerMessage = message
        case .ok:
            break
        }
    }

    private static func isBundleSignatureValidOnDisk(_ bundleURL: URL) -> Bool {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(bundleURL as CFURL, [], &staticCode) == errSecSuccess,
              let staticCode
        else {
            return false
        }
        return SecStaticCodeCheckValidity(staticCode, [], nil) == errSecSuccess
    }

    private static func executableInode(at url: URL) -> ino_t? {
        let resolvedPath = url.resolvingSymlinksInPath().path
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: resolvedPath),
              let number = attributes[.systemFileNumber] as? NSNumber
        else {
            return nil
        }
        return ino_t(number.uint64Value)
    }

    private func checkAndAutoRelaunchIfBinaryUpdatedOnDisk(force: Bool = false) {
        guard !isRelaunchingUpdatedApp,
              !isInstallingOSProtection,
              Bundle.main.bundleURL.pathExtension == "app",
              let execURL = Bundle.main.executableURL
        else {
            return
        }
        if !force {
            guard let expectedInode = launchExecutableInode,
                  let currentInode = Self.executableInode(at: execURL),
                  currentInode != expectedInode
            else {
                return
            }
        }
        guard Self.isBundleSignatureValidOnDisk(Bundle.main.bundleURL) else {
            return
        }
        isRelaunchingUpdatedApp = true
        let hasVisibleMain = NSApplication.shared.windows.contains { $0.canBecomeMain && $0.isVisible }
        let launcher = Process()
        launcher.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        var args = [
            "-n",
            Bundle.main.bundleURL.path,
            "--args",
            "--relaunch-from-pid",
            "\(ProcessInfo.processInfo.processIdentifier)",
        ]
        if !hasVisibleMain {
            args.append("--background-agent")
        }
        launcher.arguments = args
        do {
            try launcher.run()
            NSApplication.shared.terminate(nil)
        } catch {
            isRelaunchingUpdatedApp = false
        }
    }

    private func applySnapshot(_ snapshot: DaemonSnapshot) {
        let prevFDA = daemonHasFullDiskAccess
        let prevAX = accessibilityGranted
        hasLoadedDaemonSnapshot = true
        connectionMode = .connected(
            version: snapshot.daemonVersion,
            pid: snapshot.pid,
            isRoot: snapshot.isRunningAsRoot
        )
        errorBannerMessage = nil
        configuration = snapshot.configuration
        cooldown = snapshot.cooldown
        hasPasscodeConfigured = snapshot.hasPasscodeConfigured
        pendingChanges = snapshot.pendingChanges
        uninstallAuthorizedAt = snapshot.uninstallAuthorizedAt
        profileRemovalAuthorizedUntil = snapshot.profileRemovalAuthorizedUntil
        installedProfileIdentifiers = snapshot.installedProfileIdentifiers
        dnsProfileRemovalPasscodeConfigured = snapshot.dnsProfileRemovalPasscodeConfigured
        browserProfileRemovalPasscodeConfigured = snapshot.browserProfileRemovalPasscodeConfigured
        remoteListsStatus = snapshot.remoteListsStatus
        demotedAdminUsers = snapshot.demotedAdminUsers
        resourceProtectorErrors = snapshot.resourceProtectorErrors
        daemonHasFullDiskAccess = snapshot.daemonHasFullDiskAccess
        captivePortalGraceActive = snapshot.captivePortalGraceActive
        captivePortalGraceRemainingSeconds = snapshot.captivePortalGraceRemainingSeconds
        nativeSystemSettingsStatus = snapshot.nativeSystemSettingsStatus
        accessibilityGranted = ContentKeywordScanner.isAccessibilityGranted()
        if (!prevFDA && daemonHasFullDiskAccess) || (!prevAX && accessibilityGranted) {
            pauseSettingsPaneGuardUntil = nil
        }
        stats = snapshot.stats
        appInbox = snapshot.appInbox
        recentlyDismissedInboxApps = snapshot.recentlyDismissedInboxApps
        forcedExtensionStatuses = snapshot.forcedExtensionStatuses
        extensionBorderlineAllows = snapshot.extensionBorderlineAllows
        auditLog = snapshot.auditLog
        if !isInstallingAppUpdate, let snapshotUpdate = snapshot.availableAppUpdate {
            if let existing = appUpdateStatus {
                if snapshotUpdate.checkedAt >= existing.checkedAt || (snapshotUpdate.updateAvailable && !existing.updateAvailable) {
                    appUpdateStatus = snapshotUpdate
                    if snapshotUpdate.state == "ManualApprovalRequired" {
                        appUpdateMessage = snapshotUpdate.statusMessage
                    }
                }
            } else {
                appUpdateStatus = snapshotUpdate
                if snapshotUpdate.state == "ManualApprovalRequired" {
                    appUpdateMessage = snapshotUpdate.statusMessage
                } else if snapshotUpdate.updateAvailable, let latest = snapshotUpdate.latestVersion {
                    appUpdateMessage = "Verified CoreVeto v\(latest) is available (Ed25519 signed; keeps permissions & locks)."
                }
            }
        }
        bootCircuitBreakerTripped = snapshot.bootCircuitBreakerTripped
        bootCircuitBreakerReason = snapshot.bootCircuitBreakerReason
        blockSetStatuses = snapshot.blockSetStatuses
        exhaustedRollingBlockedDomains = snapshot.exhaustedRollingBlockedDomains
        frozenScreen = snapshot.frozenScreen
        extensionTamperAlerts = snapshot.extensionTamperAlerts
        hardwareBootStatus = snapshot.hardwareBootStatus
        localSelfMDM = snapshot.localSelfMDM
        recoveryLockDisarmAuthorizedAt = snapshot.recoveryLockDisarmAuthorizedAt
        syncFrozenScreenOverlay()
        syncExtensionTamperHUD(serverTimestamp: snapshot.serverTimestamp)
        handleBlockedEventNotifications(events: snapshot.stats.recentBlockedEvents)

        if !configuration.remoteLists.hasActiveRestrictions || remoteListsStatus.revisionID == "empty" {
            cachedRemoteBundle = .empty
        } else if remoteListsStatus.revisionID != cachedRemoteBundle.revisionID {
            Task { [weak self] in
                await self?.fetchRemoteBlocklistBundleIfNeeded()
            }
        }

        for kind in MobileConfigProfileKind.allCases where installedProfileIdentifiers.contains(kind.profileIdentifier) {
            if let tempURL = temporaryExportURLs.removeValue(forKey: kind) {
                try? FileManager.default.removeItem(at: tempURL)
            }
        }
        syncInputInterceptorState()
    }

    private func syncExtensionTamperHUD(serverTimestamp: Date) {
        if let alert = extensionTamperAlerts.first, activeNonBrowserKeywordWarning == nil {
            let remaining = max(0, Int(ceil(alert.willCloseAt.timeIntervalSince(serverTimestamp))))
            let total = max(1.0, alert.willCloseAt.timeIntervalSince(alert.detectedAt))
            let fraction = max(0.0, min(1.0, alert.willCloseAt.timeIntervalSince(serverTimestamp) / total))
            KeywordWarningHUDController.shared.update(
                warning: NonBrowserKeywordWarningState(
                    pid: 0,
                    processName: "\(alert.browserDisplayName) — Extension Tamper: \(alert.extensionDisplayName)",
                    action: .gracePeriodThenClose,
                    remainingSeconds: remaining,
                    totalGraceSeconds: total,
                    fractionRemaining: fraction
                )
            )
            showingExtensionTamperHUD = true
        } else if showingExtensionTamperHUD && activeNonBrowserKeywordWarning == nil {
            showingExtensionTamperHUD = false
            KeywordWarningHUDController.shared.update(warning: nil)
        }
    }

    private func syncFromSandbox() {
        configuration = sandboxEngine.configuration
        cooldown = sandboxEngine.cooldown
        hasPasscodeConfigured = sandboxEngine.passcodeDigest != nil
        pendingChanges = sandboxEngine.pendingChanges
        uninstallAuthorizedAt = sandboxEngine.uninstallAuthorizedAt
        profileRemovalAuthorizedUntil = sandboxEngine.profileRemovalAuthorizedUntil
        dnsProfileRemovalPasscodeConfigured = sandboxLockbox[.dns] != nil
        browserProfileRemovalPasscodeConfigured = sandboxLockbox[.browsers] != nil
        remoteListsStatus = RemoteBlocklistStatus()
        cachedRemoteBundle = .empty
        demotedAdminUsers = []
        resourceProtectorErrors = [:]
        daemonHasFullDiskAccess = false
        accessibilityGranted = ContentKeywordScanner.isAccessibilityGranted()
        stats = sandboxEngine.stats
        appInbox = sandboxEngine.appInbox
        recentlyDismissedInboxApps = sandboxEngine.recentlyDismissedInboxApps
        forcedExtensionStatuses = []
        extensionBorderlineAllows = [:]
        auditLog = sandboxEngine.auditLog
        blockSetStatuses = sandboxEngine.computeBlockSetStatuses(at: now)
        exhaustedRollingBlockedDomains = sandboxEngine.exhaustedRollingBlockSetDomains(at: now)
        let demand = sandboxEngine.rawFrozenScreenDemand(at: now)
        frozenScreen = FrozenScreenSnapshot(
            isActive: demand.active,
            reasonText: demand.reason,
            lockedUntil: demand.until,
            canEmergencyUnlockWithPasscode: sandboxEngine.passcodeDigest != nil,
            bootGraceRemainingSeconds: nil
        )
        syncFrozenScreenOverlay()
        handleBlockedEventNotifications(events: sandboxEngine.stats.recentBlockedEvents)
        syncInputInterceptorState()
    }

    public func unlockFrozenScreen(passcode: String) async -> String? {
        if case .localSandbox = connectionMode {
            do {
                try sandboxEngine.unlockFrozenScreen(passcode: passcode, at: Date())
                syncFromSandbox()
                return nil
            } catch {
                return error.localizedDescription
            }
        }
        do {
            let response = try await client.send(.unlockFrozenScreenWithPasscode(passcode))
            if case let .error(message) = response {
                return message
            }
            applyResponse(response)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    public func requestFrozenScreenPowerAction(_ action: SystemPowerAction) async {
        _ = try? await client.send(.requestSystemPowerAction(action))
    }

    private func syncFrozenScreenOverlay() {
        FrozenScreenOverlayController.shared.update(
            snapshot: frozenScreen,
            onUnlockPasscode: { [weak self] code in
                guard let self else { return "Unavailable" }
                return await self.unlockFrozenScreen(passcode: code)
            },
            onPowerAction: { [weak self] action in
                await self?.requestFrozenScreenPowerAction(action)
            }
        )
    }

    private func syncInputInterceptorState() {
        guard startBackgroundSyncEnabled else { return }
        let now = Date()
        let onboardingPaused = isCompletingOnboardingPermissions && !(accessibilityGranted && configuration.hasActiveRestrictions)
        let paused = onboardingPaused
            || (pauseSettingsPaneGuardUntil.map { now < $0 } ?? false)
        let shouldEnable = !paused
            && accessibilityGranted
            && configuration.hasActiveRestrictions
            && configuration.shields.protectSensitiveSettingsPanesWhenLocked

        let hasCustomNonSettingsRules = configuration.shields.parsedSettingsRules.contains { rule in
            rule.target.count >= 3 && !ShieldProtectionPolicy.systemSettingsOnlyTargets.contains(rule.target)
        }

        inputInterceptor.updateState(
            SettingsInputInterceptor.GuardState(
                isEnabled: shouldEnable,
                blockedSettingsItems: configuration.shields.blockedSettingsItems,
                hasCustomNonSettingsRules: hasCustomNonSettingsRules
            )
        )
        if shouldEnable {
            inputInterceptor.startIfNeeded()
        } else {
            inputInterceptor.stop()
        }
        isInstantClickGuardActive = inputInterceptor.isTapActive
    }

    private func activeWindowKeywordMatchers() -> (hard: CompiledKeywordMatcher, soft: CompiledKeywordMatcher) {
        let exemptAllowed = configuration.webFilter.effectiveKeywordExemptAllowedPatterns
        let localKey = configuration.webFilter.blockedKeywords.sorted().joined(separator: "\u{1F}")
        let ignoredKey = configuration.webFilter.ignoredKeywords.sorted().joined(separator: "\u{1F}")
        let allowedKey = exemptAllowed.sorted().joined(separator: "\u{1F}")
        let sig = "\(cachedRemoteBundle.revisionID)|\(configuration.webFilter.allowlistExemptsKeywords)|\(localKey)|\(ignoredKey)|\(allowedKey)"
        if sig == cachedWindowMatcherSignature,
           let cachedWindowHardMatcher,
           let cachedWindowSoftMatcher
        {
            return (cachedWindowHardMatcher, cachedWindowSoftMatcher)
        }
        let remoteSet = Set(cachedRemoteBundle.keywords)
        let hardRemote = remoteSet.filter { ContextBrain.hardExplicitKeywords.contains($0) }
        var hardSet = configuration.webFilter.blockedKeywords
        hardSet.formUnion(hardRemote)
        let softSet = remoteSet.subtracting(hardSet)
        let builtHard = CompiledKeywordMatcher(
            blockedKeywords: hardSet,
            ignoredKeywords: configuration.webFilter.ignoredKeywords,
            allowedWebPatterns: exemptAllowed,
            allowlistExemptsKeywords: configuration.webFilter.allowlistExemptsKeywords
        )
        let builtSoft = CompiledKeywordMatcher(
            blockedKeywords: softSet,
            ignoredKeywords: configuration.webFilter.ignoredKeywords,
            allowedWebPatterns: exemptAllowed,
            allowlistExemptsKeywords: configuration.webFilter.allowlistExemptsKeywords
        )
        cachedWindowMatcherSignature = sig
        cachedWindowHardMatcher = builtHard
        cachedWindowSoftMatcher = builtSoft
        return (builtHard, builtSoft)
    }

    private static func normalizeBorderlineAllowURL(_ rawURL: String?) -> String? {
        guard let rawURL,
              var comps = URLComponents(string: rawURL.trimmingCharacters(in: .whitespacesAndNewlines)),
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

    private static func attributionSuffix(for hit: KeywordWindowMatch) -> String {
        var parts: [String] = []
        if let layer = hit.layer, !layer.isEmpty {
            switch layer {
            case "keyword_hard": parts.append("Hard Keyword")
            case "smart_shield_cvml": parts.append("Smart Shield")
            case "smart_shield_proactive": parts.append("Smart Shield")
            case "context_brain": parts.append(hit.isSoftKeyword ? "Keyword Soft" : "Context Brain")
            default: parts.append(layer)
            }
        } else if hit.isSoftKeyword {
            parts.append("Keyword Soft")
        }
        if let p = hit.mlProbability {
            parts.append(String(format: "CVML %.2f", p))
        }
        let conciseSignals = hit.brainSignals
            .filter { !$0.hasPrefix("ml_p=") && !$0.hasPrefix("ml_high:") && !$0.hasPrefix("ml_mid:") && !$0.hasPrefix("ml_safe:") }
            .prefix(2)
        parts.append(contentsOf: conciseSignals)
        return parts.isEmpty ? "" : " [\(parts.joined(separator: " · "))]"
    }

    private func registerLaunchNotificationWatchdog() {
        if let launchObserverToken {
            NSWorkspace.shared.notificationCenter.removeObserver(launchObserverToken)
            self.launchObserverToken = nil
        }
        let selfPID = ProcessInfo.processInfo.processIdentifier
        launchObserverToken = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didLaunchApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
            let launchedPID = app?.processIdentifier ?? -1
            guard launchedPID > 1, launchedPID != selfPID else { return }
            Task { @MainActor [weak self] in
                guard let self, self.isConnectedToDaemon else { return }
                _ = try? await self.client.send(.reportProcessLaunchCheck(pid: launchedPID))
            }
        }
    }

    private func startClock() {
        clockTask?.cancel()
        clockTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self else { return }
                let current = Date()
                self.now = current
                self.tickCounter += 1
                self.accessibilityGranted = ContentKeywordScanner.isAccessibilityGranted()
                self.syncInputInterceptorState()

                let crossedBoundary = self.pendingChanges.contains { change in
                    current >= change.readyAt && current.timeIntervalSince(change.readyAt) < 1.5
                }

                if case .localSandbox = self.connectionMode {
                    if crossedBoundary {
                        self.syncFromSandbox()
                    }
                } else if self.isCompletingOnboardingPermissions
                    || self.remoteListsStatus.isSyncing
                    || self.frozenScreen.isActive
                    || self.frozenScreen.bootGraceRemainingSeconds != nil
                    || crossedBoundary
                    || (!self.isConnectedToDaemon && self.tickCounter % 2 == 0)
                    || self.tickCounter % 5 == 0
                {
                    await self.refresh()
                }

                if self.tickCounter % 2 == 0 {
                    self.checkAndAutoRelaunchIfBinaryUpdatedOnDisk()
                }

                if self.tickCounter % 2 == 0 && self.isConnectedToDaemon {
                    let axGrantedNow = ContentKeywordScanner.isAccessibilityGranted()
                    self.lastReportedAXGranted = axGrantedNow
                    let idleNow = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: ~0)!)
                    _ = try? await self.client.send(
                        .reportAXHeartbeat(accessibilityGranted: axGrantedNow, userIdleSeconds: idleNow)
                    )
                }
            }
        }
    }

    private func startFastKeywordGuardLoop() {
        let task = Task { [weak self] in
            var fastTick = 0
            while !Task.isCancelled {
                guard let self else { return }
                let preSleepFrontID = NSWorkspace.shared.frontmostApplication?.bundleIdentifier?.lowercased() ?? ""
                let sleepMs = (preSleepFrontID == "com.apple.systempreferences" || preSleepFrontID == "com.apple.securityagent") ? 250 : 500
                try? await Task.sleep(for: .milliseconds(sleepMs))
                fastTick &+= 1
                guard self.accessibilityGranted else {
                    continue
                }

                let current = Date()
                if self.isConnectedToDaemon,
                   fastTick % 2 == 0,
                   self.configuration.appBlocker.blockSets.contains(where: \.enabled)
                {
                    let fg = ContentKeywordScanner.captureForegroundActivity()
                    _ = try? await self.client.send(
                        .reportForegroundActivity(
                            bundleIdentifier: fg.bundleIdentifier,
                            processName: fg.processName,
                            pid: fg.pid,
                            activeBrowserURL: fg.activeBrowserURL,
                            isUserActive: fg.isUserActive
                        )
                    )
                    if !self.exhaustedRollingBlockedDomains.isEmpty,
                       let pid = fg.pid,
                       let urlStr = fg.activeBrowserURL,
                       let host = WebFilterPolicy.extractHost(from: urlStr).map(DNSFilterEngine.normalizeHost),
                       DNSFilterEngine.matchesDomainSet(host, in: self.exhaustedRollingBlockedDomains)
                    {
                        await ContentKeywordScanner.redirectBrowserToBlank(pid: pid)
                    }
                }

                let hasAnyKeywords = !self.configuration.webFilter.blockedKeywords.isEmpty
                    || !self.cachedRemoteBundle.keywords.isEmpty
                let proactiveBrainActive = self.configuration.webFilter.contextBrainEnabled
                if self.isConnectedToDaemon,
                   (hasAnyKeywords || proactiveBrainActive)
                {
                    let matchers = self.activeWindowKeywordMatchers()
                    let protectedAndTrusted = self.configuration.webFilter.trustedScannerAppBundleIdentifiers
                        .union(self.configuration.resourceProtection.protectedApps.map(\.bundleIdentifier))
                    let hits = ContentKeywordScanner.scanActiveApplications(
                        matcher: matchers.hard,
                        softMatcher: matchers.soft,
                        trustedBundleIdentifiers: protectedAndTrusted,
                        autoTrustSafeAppleApps: self.configuration.webFilter.autoTrustSafeAppleApps,
                        excludedAutoTrustedAppleBundleIDs: self.configuration.webFilter.excludedAutoTrustedAppleBundleIDs,
                        trustedScannerBinaryRules: self.configuration.webFilter.trustedScannerBinaryRules,
                        extraScannedAppIdentifiers: self.configuration.webFilter.extraScannedAppIdentifiers,
                        keywordScope: self.configuration.webFilter.keywordScope,
                        onlyFrontmostAndManagedBrowsers: true,
                        maxNodesPerWindow: 48,
                        maxDepthPerWindow: 8,
                        scanActiveBrowserWebContent: (fastTick % 2 == 0),
                        scanTypedTextFields: false,
                        enableContextBrain: proactiveBrainActive,
                        strictTopics: Array(self.configuration.webFilter.brainStrictTopics),
                        allowedContextNotes: Array(self.configuration.webFilter.brainAllowedContextNotes),
                        allowedDomains: self.configuration.dns.allowedDomains,
                        allowedWebPatterns: self.configuration.webFilter.allowedWebPatterns
                    )
                    await self.handleKeywordMatches(hits)
                } else if self.activeNonBrowserKeywordWarning != nil {
                    self.activeNonBrowserKeywordWarning = nil
                    KeywordWarningHUDController.shared.update(warning: nil)
                }

                let frontmostBundleID = NSWorkspace.shared.frontmostApplication?.bundleIdentifier?.lowercased() ?? ""
                let isSettingsOrAuthFrontmost = frontmostBundleID == "com.apple.systempreferences"
                    || frontmostBundleID == "com.apple.securityagent"
                let onboardingSettingsPaused = self.isCompletingOnboardingPermissions && !(self.accessibilityGranted && self.configuration.hasActiveRestrictions)
                let settingsGuardPaused = onboardingSettingsPaused
                    || self.isApplyingScreenTimeSettings
                    || (self.pauseSettingsPaneGuardUntil.map { current < $0 } ?? false)
                let debouncePassed = self.lastSettingsTamperReportAt.map {
                    current.timeIntervalSince($0) >= 0.75
                } ?? true
                if !settingsGuardPaused,
                   self.configuration.hasActiveRestrictions,
                   self.configuration.shields.protectSensitiveSettingsPanesWhenLocked
                {
                    if isSettingsOrAuthFrontmost {
                        let allowProfilesPane = self.isProfileRemovalAuthorizedNow || !self.hasInstalledCoreGuardProfiles
                        let allowAuthPopups = self.isInstallingOSProtection
                            || self.isExecutingUninstall
                            || self.isCompletingOnboardingPermissions
                            || allowProfilesPane

                        var cachedSettingsHeaders: [String]? = nil
                        _ = ContentKeywordScanner.cancelTamperSecurityAgentPopupIfNeeded(
                            allowAuthPopups: allowAuthPopups,
                            allowProfilesPane: allowProfilesPane,
                            blockedSettingsItems: self.configuration.shields.blockedSettingsItems,
                            outHeaderCandidates: &cachedSettingsHeaders
                        )
                        let allowPrivacyPermissionsPanes = !self.daemonHasFullDiskAccess || !self.resourceProtectorErrors.isEmpty
                        let allowAccessibilityPane = !self.accessibilityGranted
                        if let hit = ContentKeywordScanner.scanSensitiveSettingsPanes(
                            allowProfilesPane: allowProfilesPane,
                            allowPrivacyPermissionsPanes: allowPrivacyPermissionsPanes,
                            allowAccessibilityPane: allowAccessibilityPane,
                            blockedSettingsItems: self.configuration.shields.blockedSettingsItems,
                            allowAuthPopups: allowAuthPopups,
                            preloadedHeaderCandidates: cachedSettingsHeaders
                        ), debouncePassed {
                            self.lastSettingsTamperReportAt = current
                            NSRunningApplication(processIdentifier: hit.pid)?.terminate()
                            _ = Darwin.kill(hit.pid, SIGTERM)
                            if self.isConnectedToDaemon {
                                _ = try? await self.client.send(
                                    .reportSettingsTamperViolation(pid: hit.pid, paneName: hit.paneName)
                                )
                            }
                        }
                    } else if !isSettingsOrAuthFrontmost,
                              self.configuration.shields.parsedSettingsRules.contains(where: {
                                  $0.target.count >= 3 && !ShieldProtectionPolicy.systemSettingsOnlyTargets.contains($0.target)
                              })
                    {
                        ContentKeywordScanner.scanFrontmostAppCustomElements(
                            blockedSettingsItems: self.configuration.shields.blockedSettingsItems
                        )
                    }
                }
            }
        }
        let previous = fastKeywordGuardTaskBox.withLock { slot -> Task<Void, Never>? in
            let prev = slot
            slot = task
            return prev
        }
        previous?.cancel()
    }

    public enum BrowserKeywordMitigationStep: Equatable, Sendable {
        case redirectToBlankOnly
        case redirectToBlankThenCloseTab
        case closeTabThenCloseWindow
        case closeWindowThenRedirect
        case terminateProcessFallback
    }

    /// Pure, deterministic state machine governing non-browser keyword enforcement across all 4 user-selectable modes.
    public struct NonBrowserKeywordMitigator: Sendable {
        public enum Directive: Equatable, Sendable {
            case terminate(pid: pid_t, processName: String, keyword: String)
            case hideApp(pid: pid_t, processName: String, keyword: String, shouldLog: Bool)
            case warnCountdown(NonBrowserKeywordWarningState)
            case warnOnly(warning: NonBrowserKeywordWarningState, pid: pid_t, processName: String, keyword: String, shouldLog: Bool)
        }

        private struct GraceEntry {
            let firstDetectedAt: Date
            var lastSeenAt: Date
            var cleanSince: Date?
            var effectiveGraceSeconds: TimeInterval
            var isRelaunchRecovery: Bool
        }

        public let graceDurationSeconds: TimeInterval
        public let cleanResetSeconds: TimeInterval
        public let hideThrottleSeconds: TimeInterval
        public let warnLogThrottleSeconds: TimeInterval
        public let relaunchRecoveryGraceSeconds: TimeInterval
        public let relaunchRecoveryWindowSeconds: TimeInterval

        private var graceByPID: [pid_t: GraceEntry] = [:]
        private var lastHideAtByPID: [pid_t: Date] = [:]
        private var lastWarnLogAtByPID: [pid_t: Date] = [:]
        private var lastTerminatedAtByAppKey: [String: Date] = [:]
        private var appKeyByPID: [pid_t: String] = [:]

        public init(
            graceDurationSeconds: TimeInterval = 5.0,
            cleanResetSeconds: TimeInterval = 1.5,
            hideThrottleSeconds: TimeInterval = 3.0,
            warnLogThrottleSeconds: TimeInterval = 10.0,
            relaunchRecoveryGraceSeconds: TimeInterval = 15.0,
            relaunchRecoveryWindowSeconds: TimeInterval = 90.0
        ) {
            self.graceDurationSeconds = graceDurationSeconds
            self.cleanResetSeconds = cleanResetSeconds
            self.hideThrottleSeconds = hideThrottleSeconds
            self.warnLogThrottleSeconds = warnLogThrottleSeconds
            self.relaunchRecoveryGraceSeconds = relaunchRecoveryGraceSeconds
            self.relaunchRecoveryWindowSeconds = relaunchRecoveryWindowSeconds
        }

        private static func appKey(for hit: KeywordWindowMatch) -> String {
            let bid = (hit.bundleIdentifier ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return bid.isEmpty ? hit.processName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() : bid
        }

        public mutating func evaluate(
            nonBrowserHits: [KeywordWindowMatch],
            action: NonBrowserKeywordAction,
            at now: Date
        ) -> (directives: [Directive], activeWarning: NonBrowserKeywordWarningState?) {
            // Deduplicate per PID so multiple text elements in one window share one grace timer.
            var firstHitByPID: [pid_t: KeywordWindowMatch] = [:]
            var orderedHits: [KeywordWindowMatch] = []
            for hit in nonBrowserHits where firstHitByPID[hit.pid] == nil {
                firstHitByPID[hit.pid] = hit
                orderedHits.append(hit)
            }
            let activePIDs = Set(firstHitByPID.keys)

            // Update/expire grace timers for PIDs where the keyword is no longer present.
            for (pid, var entry) in graceByPID where !activePIDs.contains(pid) {
                if let cleanSince = entry.cleanSince {
                    if now.timeIntervalSince(cleanSince) >= cleanResetSeconds {
                        graceByPID.removeValue(forKey: pid)
                        if let key = appKeyByPID.removeValue(forKey: pid) {
                            lastTerminatedAtByAppKey.removeValue(forKey: key)
                        }
                    }
                } else {
                    entry.cleanSince = now
                    graceByPID[pid] = entry
                }
            }

            // Prune stale throttle stamps and expired relaunch recovery windows.
            lastHideAtByPID = lastHideAtByPID.filter { now.timeIntervalSince($0.value) <= 60 }
            lastWarnLogAtByPID = lastWarnLogAtByPID.filter { now.timeIntervalSince($0.value) <= 60 }
            lastTerminatedAtByAppKey = lastTerminatedAtByAppKey.filter {
                now.timeIntervalSince($0.value) <= relaunchRecoveryWindowSeconds
            }

            guard !orderedHits.isEmpty else {
                return ([], nil)
            }

            var directives: [Directive] = []
            var displayedWarning: NonBrowserKeywordWarningState?

            for hit in orderedHits {
                let key = Self.appKey(for: hit)
                appKeyByPID[hit.pid] = key
                let inRelaunchRecoveryWindow = lastTerminatedAtByAppKey[key].map {
                    now.timeIntervalSince($0) <= relaunchRecoveryWindowSeconds
                } ?? false

                switch action {
                case .closeImmediately:
                    if inRelaunchRecoveryWindow && graceByPID[hit.pid] == nil {
                        // One-shot recovery grace so a synced Telegram search doesn't cause an infinite relaunch kill loop.
                        let entry = GraceEntry(
                            firstDetectedAt: now,
                            lastSeenAt: now,
                            cleanSince: nil,
                            effectiveGraceSeconds: relaunchRecoveryGraceSeconds,
                            isRelaunchRecovery: true
                        )
                        graceByPID[hit.pid] = entry
                        lastTerminatedAtByAppKey.removeValue(forKey: key)
                        let warning = NonBrowserKeywordWarningState(
                            pid: hit.pid,
                            processName: hit.processName,
                            action: .gracePeriodThenClose,
                            remainingSeconds: max(1, Int(ceil(relaunchRecoveryGraceSeconds))),
                            totalGraceSeconds: relaunchRecoveryGraceSeconds,
                            fractionRemaining: 1.0,
                            isRelaunchRecovery: true
                        )
                        displayedWarning = displayedWarning ?? warning
                        directives.append(.warnCountdown(warning))
                    } else if var entry = graceByPID[hit.pid], entry.isRelaunchRecovery {
                        entry.lastSeenAt = now
                        entry.cleanSince = nil
                        let elapsed = now.timeIntervalSince(entry.firstDetectedAt)
                        if elapsed >= entry.effectiveGraceSeconds {
                            graceByPID.removeValue(forKey: hit.pid)
                            lastTerminatedAtByAppKey[key] = now
                            directives.append(.terminate(pid: hit.pid, processName: hit.processName, keyword: hit.keyword))
                        } else {
                            graceByPID[hit.pid] = entry
                            let remainingExact = max(0, entry.effectiveGraceSeconds - elapsed)
                            let warning = NonBrowserKeywordWarningState(
                                pid: hit.pid,
                                processName: hit.processName,
                                action: .gracePeriodThenClose,
                                remainingSeconds: max(1, Int(ceil(remainingExact))),
                                totalGraceSeconds: entry.effectiveGraceSeconds,
                                fractionRemaining: remainingExact / max(0.1, entry.effectiveGraceSeconds),
                                isRelaunchRecovery: true
                            )
                            displayedWarning = displayedWarning ?? warning
                            directives.append(.warnCountdown(warning))
                        }
                    } else {
                        graceByPID.removeValue(forKey: hit.pid)
                        lastTerminatedAtByAppKey[key] = now
                        directives.append(.terminate(pid: hit.pid, processName: hit.processName, keyword: hit.keyword))
                    }

                case .gracePeriodThenClose:
                    var entry: GraceEntry
                    if let existing = graceByPID[hit.pid] {
                        entry = existing
                    } else {
                        let useRecovery = inRelaunchRecoveryWindow
                        if useRecovery {
                            lastTerminatedAtByAppKey.removeValue(forKey: key)
                        }
                        entry = GraceEntry(
                            firstDetectedAt: now,
                            lastSeenAt: now,
                            cleanSince: nil,
                            effectiveGraceSeconds: useRecovery ? relaunchRecoveryGraceSeconds : graceDurationSeconds,
                            isRelaunchRecovery: useRecovery
                        )
                    }
                    entry.lastSeenAt = now
                    entry.cleanSince = nil
                    let elapsed = now.timeIntervalSince(entry.firstDetectedAt)
                    if elapsed >= entry.effectiveGraceSeconds {
                        graceByPID.removeValue(forKey: hit.pid)
                        lastTerminatedAtByAppKey[key] = now
                        directives.append(.terminate(pid: hit.pid, processName: hit.processName, keyword: hit.keyword))
                    } else {
                        graceByPID[hit.pid] = entry
                        let remainingExact = max(0, entry.effectiveGraceSeconds - elapsed)
                        let warning = NonBrowserKeywordWarningState(
                            pid: hit.pid,
                            processName: hit.processName,
                            action: .gracePeriodThenClose,
                            remainingSeconds: max(1, Int(ceil(remainingExact))),
                            totalGraceSeconds: entry.effectiveGraceSeconds,
                            fractionRemaining: remainingExact / max(0.1, entry.effectiveGraceSeconds),
                            isRelaunchRecovery: entry.isRelaunchRecovery
                        )
                        displayedWarning = displayedWarning ?? warning
                        directives.append(.warnCountdown(warning))
                    }

                case .hideApp:
                    graceByPID.removeValue(forKey: hit.pid)
                    let shouldAct = lastHideAtByPID[hit.pid].map { now.timeIntervalSince($0) >= hideThrottleSeconds } ?? true
                    if shouldAct {
                        lastHideAtByPID[hit.pid] = now
                        let warning = NonBrowserKeywordWarningState(
                            pid: hit.pid,
                            processName: hit.processName,
                            action: .hideApp,
                            remainingSeconds: nil
                        )
                        displayedWarning = displayedWarning ?? warning
                        directives.append(.hideApp(pid: hit.pid, processName: hit.processName, keyword: hit.keyword, shouldLog: true))
                    }

                case .warnOnly:
                    graceByPID.removeValue(forKey: hit.pid)
                    let shouldLog = lastWarnLogAtByPID[hit.pid].map { now.timeIntervalSince($0) >= warnLogThrottleSeconds } ?? true
                    if shouldLog {
                        lastWarnLogAtByPID[hit.pid] = now
                    }
                    let warning = NonBrowserKeywordWarningState(
                        pid: hit.pid,
                        processName: hit.processName,
                        action: .warnOnly,
                        remainingSeconds: nil
                    )
                    displayedWarning = displayedWarning ?? warning
                    directives.append(.warnOnly(warning: warning, pid: hit.pid, processName: hit.processName, keyword: hit.keyword, shouldLog: shouldLog))
                }
            }

            return (directives, displayedWarning)
        }
    }

    public nonisolated static func browserMitigationStep(
        attempt: Int,
        isFrontmost: Bool
    ) -> BrowserKeywordMitigationStep {
        guard isFrontmost else {
            return .redirectToBlankOnly
        }
        switch attempt {
        case ...1:
            return .redirectToBlankThenCloseTab
        case 2:
            return .closeTabThenCloseWindow
        case 3, 4:
            return .closeWindowThenRedirect
        default:
            return .terminateProcessFallback
        }
    }

    private func hasActiveCompanionExtension(for bundleIdentifier: String?) -> Bool {
        if !configuration.browserHardening.companionExtensionID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        let triggers: Set<String> = [
            "coreveto",
            "coreveto companion",
            BrowserExtensionParser.coreVetoChromeExtensionID,
            BrowserExtensionParser.coreVetoEdgeExtensionID,
            BrowserExtensionParser.coreVetoFirefoxExtensionID,
        ]
        if configuration.browserHardening.forceExtensions.contains(where: {
            triggers.contains($0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
        }) {
            return true
        }
        guard let bid = bundleIdentifier?.lowercased(),
              let kind = ManagedBrowserKind.allCases.first(where: { $0.bundleIdentifiers.map({ $0.lowercased() }).contains(bid) })
        else { return false }
        return forcedExtensionStatuses.contains {
            $0.browser == kind
                && $0.state == .installed
                && $0.extensionName.localizedCaseInsensitiveContains("coreveto")
        }
    }

    private func handleKeywordMatches(_ hits: [KeywordWindowMatch]) async {
        let now = Date()
        browserMitigationState = browserMitigationState.filter { now.timeIntervalSince($0.value.lastAttemptAt) <= 12.0 }

        var effectiveHits: [KeywordWindowMatch] = []
        for hit in hits {
            // Respect narrow URL-scoped borderline allows synced from the companion extension
            // (Tier 2 Browser AI or completed 15s Speed Bump), NEVER overriding hard-explicit hits.
            if (hit.tier1Verdict == .borderline || hit.isProactive || hit.isSoftKeyword),
               let normURL = Self.normalizeBorderlineAllowURL(hit.contextURL),
               let expiry = extensionBorderlineAllows[normURL],
               expiry > now
            {
                continue
            }
            if hit.tier1Verdict == .borderline && !hit.isTypedOrSearchInput {
                let tier2 = await NativeBrainTier2.shared.classifyBorderline(
                    appName: hit.processName,
                    url: hit.contextURL,
                    title: hit.contextTitle,
                    snippet: hit.contextSnippet,
                    matchedKeyword: hit.keyword,
                    strictTopics: Array(configuration.webFilter.brainStrictTopics),
                    allowedContextNotes: Array(configuration.webFilter.brainAllowedContextNotes)
                )
                if hit.isProactive {
                    // Proactive borderline hits NEVER force-close without explicit Tier 2 block confirmation.
                    if tier2 != .block {
                        continue
                    }
                } else if tier2 == .allow {
                    continue
                }
            }
            effectiveHits.append(hit)
        }

        var nonBrowserHits: [KeywordWindowMatch] = []

        for hit in effectiveHits {
            if ContentKeywordScanner.isManagedBrowserBundleID(hit.bundleIdentifier) {
                let key = "\(hit.pid)|\(hit.keyword)"
                if let existing = browserMitigationState[key],
                   now.timeIntervalSince(existing.lastAttemptAt) < 1.5
                {
                    continue
                }
                if browserMitigationState[key] == nil,
                   hit.isFrontmost,
                   hasActiveCompanionExtension(for: hit.bundleIdentifier)
                {
                    // Give CoreVeto's browser extension 1.5s to redirect to `blocked.html` and log Activity
                    // before macOS Accessibility falls back to `about:blank` (fail-closed if still visible).
                    browserMitigationState[key] = (now, 0)
                    continue
                }
                let attempt = (browserMitigationState[key]?.attempts ?? 0) + 1
                let step = Self.browserMitigationStep(attempt: attempt, isFrontmost: hit.isFrontmost)

                switch step {
                case .redirectToBlankOnly:
                    // Never kill or close tabs in a background browser; only redirect silently to about:blank.
                    browserMitigationState[key] = (now, 1)
                    if await ContentKeywordScanner.redirectBrowserToBlank(pid: hit.pid) {
                        _ = try? await client.send(
                            .reportBrowserKeywordRedirected(
                                pid: hit.pid,
                                processName: hit.processName,
                                keyword: hit.keyword,
                                actionDescription: "Redirected tab to about:blank",
                                bundleIdentifier: hit.bundleIdentifier,
                                isBrowserOrWebEngine: true,
                                layer: hit.layer ?? (hit.isProactive ? "smart_shield_proactive" : (hit.isSoftKeyword ? "keyword_soft" : "keyword_hard")),
                                mlProbability: hit.mlProbability
                            )
                        )
                    }

                case .redirectToBlankThenCloseTab:
                    if await ContentKeywordScanner.redirectBrowserToBlank(pid: hit.pid) {
                        browserMitigationState[key] = (now, 1)
                        _ = try? await client.send(
                            .reportBrowserKeywordRedirected(
                                pid: hit.pid,
                                processName: hit.processName,
                                keyword: hit.keyword,
                                actionDescription: "Redirected tab to about:blank",
                                bundleIdentifier: hit.bundleIdentifier,
                                isBrowserOrWebEngine: true,
                                layer: hit.layer ?? (hit.isProactive ? "smart_shield_proactive" : (hit.isSoftKeyword ? "keyword_soft" : "keyword_hard")),
                                mlProbability: hit.mlProbability
                            )
                        )
                    } else if await ContentKeywordScanner.closeBrowserActiveTab(pid: hit.pid) {
                        browserMitigationState[key] = (now, 1)
                        _ = try? await client.send(
                            .reportBrowserKeywordRedirected(
                                pid: hit.pid,
                                processName: hit.processName,
                                keyword: hit.keyword,
                                actionDescription: "Closed blocked tab",
                                bundleIdentifier: hit.bundleIdentifier,
                                isBrowserOrWebEngine: true,
                                layer: hit.layer ?? (hit.isProactive ? "smart_shield_proactive" : (hit.isSoftKeyword ? "keyword_soft" : "keyword_hard")),
                                mlProbability: hit.mlProbability
                            )
                        )
                    } else {
                        _ = await ContentKeywordScanner.closeBrowserFrontWindow(pid: hit.pid)
                        browserMitigationState[key] = (now, 1)
                    }

                case .closeTabThenCloseWindow:
                    if await ContentKeywordScanner.closeBrowserActiveTab(pid: hit.pid) {
                        browserMitigationState[key] = (now, 1)
                        _ = try? await client.send(
                            .reportBrowserKeywordRedirected(
                                pid: hit.pid,
                                processName: hit.processName,
                                keyword: hit.keyword,
                                actionDescription: "Closed blocked tab",
                                bundleIdentifier: hit.bundleIdentifier,
                                isBrowserOrWebEngine: true,
                                layer: hit.layer ?? (hit.isProactive ? "smart_shield_proactive" : (hit.isSoftKeyword ? "keyword_soft" : "keyword_hard")),
                                mlProbability: hit.mlProbability
                            )
                        )
                    } else if await ContentKeywordScanner.closeBrowserFrontWindow(pid: hit.pid) {
                        browserMitigationState[key] = (now, 2)
                        _ = try? await client.send(
                            .reportBrowserKeywordRedirected(
                                pid: hit.pid,
                                processName: hit.processName,
                                keyword: hit.keyword,
                                actionDescription: "Closed browser window",
                                bundleIdentifier: hit.bundleIdentifier,
                                isBrowserOrWebEngine: true,
                                layer: hit.layer ?? (hit.isProactive ? "smart_shield_proactive" : (hit.isSoftKeyword ? "keyword_soft" : "keyword_hard")),
                                mlProbability: hit.mlProbability
                            )
                        )
                    } else {
                        browserMitigationState[key] = (now, 2)
                    }

                case .closeWindowThenRedirect:
                    if await ContentKeywordScanner.closeBrowserFrontWindow(pid: hit.pid) {
                        browserMitigationState[key] = (now, attempt)
                        _ = try? await client.send(
                            .reportBrowserKeywordRedirected(
                                pid: hit.pid,
                                processName: hit.processName,
                                keyword: hit.keyword,
                                actionDescription: "Closed browser window",
                                bundleIdentifier: hit.bundleIdentifier,
                                isBrowserOrWebEngine: true,
                                layer: hit.layer ?? (hit.isProactive ? "smart_shield_proactive" : (hit.isSoftKeyword ? "keyword_soft" : "keyword_hard")),
                                mlProbability: hit.mlProbability
                            )
                        )
                    } else if await ContentKeywordScanner.closeBrowserActiveTab(pid: hit.pid) {
                        browserMitigationState[key] = (now, attempt)
                        _ = try? await client.send(
                            .reportBrowserKeywordRedirected(
                                pid: hit.pid,
                                processName: hit.processName,
                                keyword: hit.keyword,
                                actionDescription: "Closed blocked tab",
                                bundleIdentifier: hit.bundleIdentifier,
                                isBrowserOrWebEngine: true,
                                layer: hit.layer ?? (hit.isProactive ? "smart_shield_proactive" : (hit.isSoftKeyword ? "keyword_soft" : "keyword_hard")),
                                mlProbability: hit.mlProbability
                            )
                        )
                    } else if await ContentKeywordScanner.redirectBrowserToBlank(pid: hit.pid) {
                        browserMitigationState[key] = (now, attempt)
                        _ = try? await client.send(
                            .reportBrowserKeywordRedirected(
                                pid: hit.pid,
                                processName: hit.processName,
                                keyword: hit.keyword,
                                actionDescription: "Redirected tab to about:blank",
                                bundleIdentifier: hit.bundleIdentifier,
                                isBrowserOrWebEngine: true,
                                layer: hit.layer ?? (hit.isProactive ? "smart_shield_proactive" : (hit.isSoftKeyword ? "keyword_soft" : "keyword_hard")),
                                mlProbability: hit.mlProbability
                            )
                        )
                    } else {
                        browserMitigationState[key] = (now, attempt)
                    }

                case .terminateProcessFallback:
                    guard hit.isFrontmost else {
                        browserMitigationState[key] = (now, 1)
                        continue
                    }
                    browserMitigationState.removeValue(forKey: key)
                    _ = try? await client.send(
                        .reportKeywordViolation(
                            pid: hit.pid,
                            processName: hit.processName,
                            keyword: hit.keyword,
                            bundleIdentifier: hit.bundleIdentifier,
                            isBrowserOrWebEngine: true,
                            layer: hit.layer ?? (hit.isProactive ? "smart_shield_proactive" : (hit.isSoftKeyword ? "keyword_soft" : "keyword_hard")),
                            mlProbability: hit.mlProbability
                        )
                    )
                }
            } else {
                nonBrowserHits.append(hit)
            }
        }

        let hitByPID = Dictionary(nonBrowserHits.map { ($0.pid, $0) }, uniquingKeysWith: { first, _ in first })
        let action = configuration.webFilter.nonBrowserKeywordAction
        let outcome = nonBrowserMitigator.evaluate(nonBrowserHits: nonBrowserHits, action: action, at: now)
        activeNonBrowserKeywordWarning = outcome.activeWarning

        if let warning = outcome.activeWarning {
            let autoDismiss: TimeInterval? = (warning.action == .hideApp || warning.action == .warnOnly) ? 3.5 : nil
            KeywordWarningHUDController.shared.update(warning: warning, autoDismissAfter: autoDismiss)
        } else if nonBrowserHits.isEmpty {
            KeywordWarningHUDController.shared.update(warning: nil)
        }

        for directive in outcome.directives {
            switch directive {
            case let .terminate(pid, processName, keyword):
                let matchedHit = hitByPID[pid]
                let runningApp = NSRunningApplication(processIdentifier: pid)
                let bundleID = matchedHit?.bundleIdentifier ?? runningApp?.bundleIdentifier
                let isEmbeddedWeb = runningApp.map { ContentKeywordScanner.isEmbeddedWebEngineApp($0) } ?? false
                KeywordWarningHUDController.shared.update(warning: nil)
                _ = try? await client.send(
                    .reportKeywordViolation(
                        pid: pid,
                        processName: processName,
                        keyword: keyword,
                        bundleIdentifier: bundleID,
                        isBrowserOrWebEngine: isEmbeddedWeb,
                        layer: matchedHit.map { $0.layer ?? ($0.isProactive ? "smart_shield_proactive" : ($0.isSoftKeyword ? "keyword_soft" : "keyword_hard")) },
                        mlProbability: matchedHit?.mlProbability
                    )
                )

            case let .hideApp(pid, processName, keyword, shouldLog):
                let matchedHit = hitByPID[pid]
                let runningApp = NSRunningApplication(processIdentifier: pid)
                let bundleID = matchedHit?.bundleIdentifier ?? runningApp?.bundleIdentifier
                let isEmbeddedWeb = runningApp.map { ContentKeywordScanner.isEmbeddedWebEngineApp($0) } ?? false
                _ = runningApp?.hide()
                if shouldLog {
                    _ = try? await client.send(
                        .reportBrowserKeywordRedirected(
                            pid: pid,
                            processName: processName,
                            keyword: keyword,
                            actionDescription: "Hid app",
                            bundleIdentifier: bundleID,
                            isBrowserOrWebEngine: isEmbeddedWeb,
                            layer: matchedHit.map { $0.layer ?? ($0.isProactive ? "smart_shield_proactive" : ($0.isSoftKeyword ? "keyword_soft" : "keyword_hard")) },
                            mlProbability: matchedHit?.mlProbability
                        )
                    )
                }

            case .warnCountdown:
                break

            case let .warnOnly(_, pid, processName, keyword, shouldLog):
                if shouldLog {
                    let matchedHit = hitByPID[pid]
                    let runningApp = NSRunningApplication(processIdentifier: pid)
                    let bundleID = matchedHit?.bundleIdentifier ?? runningApp?.bundleIdentifier
                    let isEmbeddedWeb = runningApp.map { ContentKeywordScanner.isEmbeddedWebEngineApp($0) } ?? false
                    _ = try? await client.send(
                        .reportBrowserKeywordRedirected(
                            pid: pid,
                            processName: processName,
                            keyword: keyword,
                            actionDescription: "Warned only",
                            bundleIdentifier: bundleID,
                            isBrowserOrWebEngine: isEmbeddedWeb,
                            layer: matchedHit.map { $0.layer ?? ($0.isProactive ? "smart_shield_proactive" : ($0.isSoftKeyword ? "keyword_soft" : "keyword_hard")) },
                            mlProbability: matchedHit?.mlProbability
                        )
                    )
                }
            }
        }
    }

    private func startSafariURLGuardLoop() {
        safariGuardTask?.cancel()
        safariGuardTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(500))
                guard let self else { return }
                guard self.isConnectedToDaemon,
                      self.configuration.hasActiveRestrictions,
                      self.configuration.browserHardening.allowSafari
                else {
                    continue
                }
                let hits = await ContentKeywordScanner.enforceSafariActiveURLs(
                    configuration: self.configuration,
                    remoteBundle: self.cachedRemoteBundle
                )
                let current = Date()
                for hit in hits {
                    let dedupeKey = "\(hit.pid)|\(hit.urlString)"
                    if let lastReport = self.recentSafariViolationAt[dedupeKey],
                       current.timeIntervalSince(lastReport) < 1.5
                    {
                        continue
                    }
                    self.recentSafariViolationAt[dedupeKey] = current
                    _ = try? await self.client.send(
                        .reportSafariURLViolation(pid: hit.pid, urlString: hit.urlString, reason: hit.reason)
                    )
                }
            }
        }
    }

    public func protectAppBundle(at url: URL, protectBundleImmutable: Bool = true) async {
        let cleanURL = url.standardizedFileURL
        guard cleanURL.pathExtension.lowercased() == "app" else {
            errorBannerMessage = "Please choose a valid macOS application (.app bundle)."
            return
        }
        guard let bundle = Bundle(url: cleanURL),
              let bundleID = bundle.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
              !bundleID.isEmpty
        else {
            errorBannerMessage = "Could not read CFBundleIdentifier from \(cleanURL.lastPathComponent)."
            return
        }
        let displayName = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? cleanURL.deletingPathExtension().lastPathComponent
        let entry = ProtectedAppEntry(
            bundleIdentifier: bundleID,
            displayName: displayName,
            bundlePath: cleanURL.path,
            protectBundleImmutable: protectBundleImmutable
        )
        await submit(.protectApp(entry))
    }

    public func protectFolder(at url: URL, mode: FolderProtectionMode) async {
        let cleanURL = url.standardizedFileURL
        let entry = ProtectedFolderEntry(
            path: cleanURL.path,
            displayName: cleanURL.lastPathComponent,
            mode: mode
        )
        await submit(.protectFolder(entry))
    }

    public func setCLISelfProtectionLevel(_ level: CLISelfProtectionLevel) async {
        await submit(.setCLISelfProtectionLevel(level))
    }

    public func requestProtectedAppUpdateWindow(id: String, durationMinutes: Int = 15) async {
        await submit(.requestProtectedAppUpdateWindow(id: id, durationMinutes: durationMinutes))
    }

    public func endProtectedAppUpdateWindow(id: String) async {
        await submit(.endProtectedAppUpdateWindow(id: id))
    }

    public nonisolated static func scanInstalledApplications(
        includeSystemApplications: Bool = false
    ) -> [InstalledApplicationInfo] {
        var searchRoots = [
            URL(fileURLWithPath: "/Applications", isDirectory: true),
            FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications", isDirectory: true),
        ]
        if includeSystemApplications {
            searchRoots.append(URL(fileURLWithPath: "/System/Applications", isDirectory: true))
            searchRoots.append(URL(fileURLWithPath: "/System/Applications/Utilities", isDirectory: true))
        }
        var seenIDs = Set<String>()
        var results: [InstalledApplicationInfo] = []
        let managedIDsLower = Set(BrowserHardeningPolicy.managedBrowserBundleIdentifiers.map { $0.lowercased() })
        let fm = FileManager.default

        for root in searchRoots {
            guard let items = try? fm.contentsOfDirectory(
                at: root,
                includingPropertiesForKeys: nil,
                options: [.skipsHiddenFiles]
            ) else {
                continue
            }

            for item in items where item.pathExtension == "app" {
                guard let bundle = Bundle(url: item),
                      let bundleID = bundle.bundleIdentifier,
                      seenIDs.insert(bundleID).inserted
                else {
                    continue
                }
                let displayName = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                    ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
                    ?? item.deletingPathExtension().lastPathComponent
                let categoryUTI = bundle.object(forInfoDictionaryKey: "LSApplicationCategoryType") as? String
                let urlTypes = bundle.object(forInfoDictionaryKey: "CFBundleURLTypes") as? [[String: Any]] ?? []
                let declaresHTTP = urlTypes.contains { entry in
                    let schemes = (entry["CFBundleURLSchemes"] as? [String] ?? []).map { $0.lowercased() }
                    return schemes.contains("http") || schemes.contains("https")
                }
                let isOfficialManaged = managedIDsLower.contains(bundleID.lowercased())
                var hasEmbeddedWebEngine = false
                if !isOfficialManaged {
                    let checkDirs = [
                        item.appendingPathComponent("Contents/Frameworks", isDirectory: true),
                        item.appendingPathComponent("Contents/MacOS", isDirectory: true),
                    ]
                    for dir in checkDirs {
                        if let dirItems = try? fm.contentsOfDirectory(atPath: dir.path),
                           dirItems.contains(where: { BrowserHardeningPolicy.embeddedWebEngineFrameworkNames.contains($0) })
                        {
                            hasEmbeddedWebEngine = true
                            break
                        }
                    }
                }
                let usesWebKit = !isOfficialManaged && !hasEmbeddedWebEngine
                    && ContentKeywordScanner.hasLinkedWebKitFramework(bundleURL: item)
                results.append(
                    InstalledApplicationInfo(
                        name: displayName,
                        bundleIdentifier: bundleID,
                        bundlePath: item.standardizedFileURL.path,
                        hasEmbeddedWebEngine: hasEmbeddedWebEngine,
                        usesWebKit: usesWebKit,
                        categoryUTI: categoryUTI,
                        declaresHTTPHandler: declaresHTTP
                    )
                )
            }
        }

        return results.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}

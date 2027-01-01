import Foundation

/// User or UI request submitted to `PolicyEngine`.
///
/// Tightening mutations execute immediately; loosening mutations and uninstall requests
/// are converted to a `QueuedPolicyMutation` that never stores plaintext passcodes.
public enum PolicyAction: Equatable, Sendable {
    // Cooldown configuration
    case setStandardDelay(TimeInterval)
    case setCriticalMinimumDelay(TimeInterval)
    case setUnifiedCooldownDelay(TimeInterval)
    case setPermitDirectTightening(Bool)

    // Emergency SHA-256 passcode management
    case setPasscode(newPasscode: String, currentPasscode: String?)
    case clearPasscode(currentPasscode: String?)

    // Unified DNS & Network Firewall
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

    // Web & Keyword Filter + Curated Category Packs + Search Engine & Scanner Controls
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

    // Remote GitLab Plain-Text Feeds
    case setRemoteListsEnabled(Bool)
    case setRemoteListsBaseURL(String)
    case setRemoteAutoSync(enabled: Bool, intervalHours: Int)
    case setRemoteFeedGroup(RemoteFeedGroup, enabled: Bool)
    case setRemoteSearchEngineFeedMode(RemoteSearchEngineFeedMode)
    case setCommunityBlocklistFeed(RemoteBlocklistFeed, enabled: Bool)
    case addCustomBlocklistSubscription(CustomBlocklistSubscription)
    case setCustomBlocklistSubscriptionEnabled(id: String, enabled: Bool)
    case removeCustomBlocklistSubscription(id: String)

    // Browser Hardening, Heuristic Detection & Media Controls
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

    // App Blocker, Timed Lock, New-App Guard, Daily Schedule & Daily Allowances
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

    // App & Folder Protector
    case protectApp(ProtectedAppEntry)
    case unprotectApp(id: String)
    case requestProtectedAppUpdateWindow(id: String, durationMinutes: Int)
    case endProtectedAppUpdateWindow(id: String)
    case protectFolder(ProtectedFolderEntry)
    case unprotectFolder(id: String)

    // Self-protection & Uninstall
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

    // Accountability & unlock safeguards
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
}

/// Serializable, secret-free mutation stored inside a `PendingChange`.
public enum QueuedPolicyMutation: Codable, Equatable, Sendable {
    case setStandardDelay(TimeInterval)
    case setCriticalMinimumDelay(TimeInterval)
    case setUnifiedCooldownDelay(TimeInterval)
    case setPermitDirectTightening(Bool)
    case setPasscodeDigest(PasscodeDigest)
    case clearPasscodeDigest

    case setDNSProtectionBundle(enabled: Bool, includesEmergencyLockdown: Bool)
    case setDNSEnforcement(Bool)
    case setDNSProvider(DNSProvider)
    case setPFPortBlock(Bool)
    case setCaptivePortalBypassAllowed(Bool)
    case setFirewallMode(FirewallMode)
    case setBlockQUICAndDoHBypassIPs(Bool)
    case setBlockVPNDatacenterIPRanges(Bool)
    case setAllowQUICCompatibilityOptOut(Bool)
    case addAllowedDomains([String])

    case removeBlockedDomains([String])
    case removeCascadeBlockedSites([String])
    case addAllowedWebPatterns([String])
    case removeBlockedKeywords([String])
    case addIgnoredKeywords([String])
    case setContextBrainEnabled(Bool)
    case removeBrainStrictTopics([String])
    case addBrainAllowedContextNotes([String])
    case setAllowlistExemptsKeywords(Bool)
    case setAutoTrustSafeAppleApps(Bool)
    case setAutoTrustedAppleAppExcluded(bundleID: String, excluded: Bool)
    case addTrustedScannerApps([String])
    case removeExtraScannedApps([String])
    case addTrustedScannerBinaries([WebFilterPolicy.TrustedScannerBinaryRule])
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

    // Remote GitLab Plain-Text Feeds
    case setRemoteListsEnabled(Bool)
    case setRemoteListsBaseURL(String)
    case setRemoteAutoSync(enabled: Bool, intervalHours: Int)
    case setRemoteFeedGroup(RemoteFeedGroup, enabled: Bool)
    case setRemoteSearchEngineFeedMode(RemoteSearchEngineFeedMode)
    case setCommunityBlocklistFeed(RemoteBlocklistFeed, enabled: Bool)
    case addCustomBlocklistSubscription(CustomBlocklistSubscription)
    case setCustomBlocklistSubscriptionEnabled(id: String, enabled: Bool)
    case removeCustomBlocklistSubscription(id: String)

    case setBrowserProtectionLevel(BrowserProtectionLevel, includesTextOnly: Bool)
    case setBlockUnmanagedBrowsersBundle(Bool)
    case setManagedBrowsersEnabled(Bool)
    case setDisableIncognito(Bool)
    case setDisableHistoryDeletion(Bool)
    case setDisableGuestAndProfileCreation(Bool)
    case setDisableDeveloperTools(Bool)
    case setTextOnlyNoImagesMode(Bool)
    case removeForcedExtensions([String])
    case setForceBrowserDoH(Bool)
    case setBrowserDoHMode(BrowserDoHPolicyMode)
    case setBlockUnmanagedBrowsers(Bool)
    case setAutoDetectHeuristicBrowsers(Bool)
    case setAllowSafari(Bool)
    case setBlockEmbeddedWebViewApps(Bool)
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
    case removeAlwaysBlockedApps([String])
    case removeBlockedApps([String])
    case setDailySchedule(DailyScheduleWindow)
    case setDailyAllowance(DailyAllowanceConfig)
    case upsertBlockSet(IndependentBlockSet)
    case removeBlockSet(id: UUID)
    case setNewAppGuardMode(NewAppGuardMode)
    case setAppProtectionMode(AppProtectionMode)
    case setSmartQuarantineScope(SmartQuarantineScope)
    case requestInstallWindow(durationMinutes: Int, baselineBundleIDs: Set<String>)
    case addDeveloperWorkspace(DeveloperWorkspaceEntry)
    case approveNewApp(identifier: String)
    case addAppTrustRule(AppTrustRule)
    case setProtectedAppImmutable(id: String, immutable: Bool)
    case openProtectedAppUpdateWindow(id: String, durationMinutes: Int)
    case unprotectApp(id: String)
    case setProtectedFolderMode(id: String, mode: FolderProtectionMode)
    case unprotectFolder(id: String)
    case deferredTighten(action: PolicyActionDTO, summary: String, dedupeKey: String)

    case setTamperProtectionTier(TamperProtectionTier, includesStandardUserLock: Bool)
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
    case removeBlockedSettingsItems([String])
    case setSettingsRuleCustomDelay(rule: String, delaySeconds: TimeInterval?)
    case setDemoteAdminWhileLocked(Bool)
    case setAdminPrivilegeCustomDelay(TimeInterval?)
    case openTemporaryAdminWindow(durationMinutes: Int)
    case authorizeProfileRemoval
    case authorizeUninstall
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
    case disarmHardwareRecoveryLock

    /// Stable deduplication key so identical loosening requests cannot stack confirmation windows.
    public var deduplicationKey: String {
        switch self {
        case .setStandardDelay:
            return "cooldown.standardDelay"
        case .setCriticalMinimumDelay:
            return "cooldown.criticalMinimumDelay"
        case .setUnifiedCooldownDelay:
            return "cooldown.unifiedDelay"
        case .setPermitDirectTightening:
            return "cooldown.permitDirectTightening"
        case .setPasscodeDigest:
            return "passcode.set"
        case .clearPasscodeDigest:
            return "passcode.clear"
        case .setDNSProtectionBundle:
            return "dns.bundle"
        case .setDNSEnforcement:
            return "dns.enforcement"
        case .setDNSProvider:
            return "dns.provider"
        case .setPFPortBlock:
            return "dns.pfPortBlock"
        case .setCaptivePortalBypassAllowed:
            return "dns.captivePortalBypass"
        case .setFirewallMode:
            return "dns.firewallMode"
        case .setBlockQUICAndDoHBypassIPs:
            return "dns.blockQUICAndDoH"
        case .setBlockVPNDatacenterIPRanges:
            return "dns.blockVPNDatacenterIPRanges"
        case .setAllowQUICCompatibilityOptOut:
            return "dns.allowQUICOptOut"
        case let .addAllowedDomains(domains):
            return "dns.addAllowedDomains:\(domains.sorted().joined(separator: ","))"
        case let .removeBlockedDomains(domains):
            return "web.removeDomains:\(domains.sorted().joined(separator: ","))"
        case let .removeCascadeBlockedSites(domains):
            return "web.removeCascadeSites:\(domains.sorted().joined(separator: ","))"
        case let .addAllowedWebPatterns(patterns):
            return "web.addAllowedPatterns:\(patterns.sorted().joined(separator: ","))"
        case let .removeBlockedKeywords(keywords):
            return "web.removeKeywords:\(keywords.sorted().joined(separator: ","))"
        case let .addIgnoredKeywords(keywords):
            return "web.addIgnoredKeywords:\(keywords.sorted().joined(separator: ","))"
        case .setContextBrainEnabled:
            return "web.contextBrainEnabled"
        case let .removeBrainStrictTopics(topics):
            return "web.removeBrainStrictTopics:\(topics.sorted().joined(separator: ","))"
        case let .addBrainAllowedContextNotes(notes):
            return "web.addBrainAllowedContextNotes:\(notes.sorted().joined(separator: ","))"
        case .setAllowlistExemptsKeywords:
            return "web.allowlistExemptsKeywords"
        case .setAutoTrustSafeAppleApps:
            return "webFilter.autoTrustSafeAppleApps"
        case let .setAutoTrustedAppleAppExcluded(bundleID, _):
            return "webFilter.appleAppExcluded:\(bundleID.lowercased())"
        case let .addTrustedScannerApps(apps):
            return "web.addTrustedApps:\(apps.sorted().joined(separator: ","))"
        case let .removeExtraScannedApps(apps):
            return "web.removeExtraScanned:\(apps.sorted().joined(separator: ","))"
        case let .addTrustedScannerBinaries(rules):
            return "web.addTrustedBinaries:\(rules.map(\.canonicalPath).sorted().joined(separator: ","))"
        case .setSafeSearchEnforced:
            return "web.safeSearch"
        case .setHostsProtectionEnabled:
            return "web.hostsProtection"
        case let .setCategoryPack(pack, _):
            return "web.categoryPack:\(pack.rawValue)"
        case let .setMixedServiceBlock(service, _):
            return "web.mixedService:\(service.rawValue)"
        case let .setServiceBlock(serviceID, _):
            return "web.service:\(serviceID.lowercased())"
        case let .setServiceCategory(category, _):
            return "web.serviceCategory:\(category.rawValue)"
        case .setBlockAlternativeMirrors:
            return "web.blockAlternativeMirrors"
        case let .setAllowedPatternKeywordScan(pattern, _):
            return "web.allowedKeywordScan:\(KeywordMatcher.normalizeWebPattern(pattern))"
        case .setKeywordScope:
            return "web.keywordScope"
        case .setScanTypedTextFields:
            return "web.scanTypedTextFields"
        case .setNonBrowserKeywordAction:
            return "web.nonBrowserKeywordAction"
        case .setSearchEngineMode:
            return "web.searchEngineMode"
        case .setApprovedSearchEngines:
            return "web.approvedSearchEngines"
        case .setRemoteListsEnabled:
            return "remoteLists.enabled"
        case .setRemoteListsBaseURL:
            return "remoteLists.baseURL"
        case .setRemoteAutoSync:
            return "remoteLists.autoSync"
        case let .setRemoteFeedGroup(group, _):
            return "remoteLists.group:\(group.rawValue)"
        case .setRemoteSearchEngineFeedMode:
            return "remoteLists.searchEngineMode"
        case let .setCommunityBlocklistFeed(feed, _):
            return "remoteLists.community:\(feed.rawValue)"
        case let .addCustomBlocklistSubscription(sub):
            return "remoteLists.custom.add:\(sub.id)"
        case let .setCustomBlocklistSubscriptionEnabled(id, _):
            return "remoteLists.custom.enabled:\(id)"
        case let .removeCustomBlocklistSubscription(id):
            return "remoteLists.custom.remove:\(id)"
        case .setBrowserProtectionLevel:
            return "browser.protectionLevel"
        case .setBlockUnmanagedBrowsersBundle:
            return "browser.unmanagedBundle"
        case .setManagedBrowsersEnabled:
            return "browser.managed"
        case .setDisableIncognito:
            return "browser.incognito"
        case .setDisableHistoryDeletion:
            return "browser.historyDeletion"
        case .setDisableGuestAndProfileCreation:
            return "browser.guestAndProfile"
        case .setDisableDeveloperTools:
            return "browser.devTools"
        case .setTextOnlyNoImagesMode:
            return "browser.noImages"
        case let .removeForcedExtensions(extensions):
            return "browser.removeExtensions:\(extensions.sorted().joined(separator: ","))"
        case .setForceBrowserDoH, .setBrowserDoHMode:
            return "browser.doh"
        case .setBlockUnmanagedBrowsers:
            return "browser.blockUnmanaged"
        case .setAutoDetectHeuristicBrowsers:
            return "browser.heuristicDetection"
        case .setAllowSafari:
            return "browser.allowSafari"
        case .setBlockEmbeddedWebViewApps:
            return "browser.blockEmbeddedWebView"
        case let .removeBlockedBrowserNames(names):
            return "browser.removeUnmanaged:\(names.sorted().joined(separator: ","))"
        case .setBlockInternalBrowserEscapeRoutes:
            return "browser.blockInternalEscapes"
        case .setBlockInstallerDownloads:
            return "browser.blockInstallers"
        case .setStrictYouTubeRestrict:
            return "browser.strictYouTube"
        case .setYouTubeMode:
            return "browser.youtubeMode"
        case .setLockSafeSearchURLParameters:
            return "browser.lockSafeSearchParams"
        case .setBlockICloudPrivateRelay:
            return "browser.blockICloudPrivateRelay"
        case .setAllowedManagedBrowsers:
            return "browser.allowedManagedBrowsers"
        case .setBlockUnapprovedExtensions:
            return "browser.blockUnapprovedExtensions"
        case .setProtectForcedExtensionSettingsOnDisk:
            return "browser.protectExtensionSettingsOnDisk"
        case .setLockBrowserProxyDirect:
            return "browser.lockProxyDirect"
        case let .setDistractionRemovalPreset(preset, _):
            return "browser.distractionPreset:\(preset.rawValue)"
        case let .upsertBrowserMediaRule(rule):
            return "browser.mediaRule:\(rule.id.uuidString.lowercased())"
        case let .removeBrowserMediaRule(id):
            return "browser.mediaRule:\(id.uuidString.lowercased())"
        case .setBrowserBlockPageStyle:
            return "browser.blockPageStyle"
        case .setExtensionTamperWatchdogEnabled:
            return "browser.extensionTamperWatchdog"
        case .setCompanionExtensionID:
            return "browser.companionExtensionID"
        case .setExtensionVisualShieldEnabled:
            return "browser.extensionVisualShieldEnabled"
        case .setExtensionVisualShieldMode:
            return "browser.extensionVisualShieldMode"
        case .setExtensionVisualShieldSensitivity:
            return "browser.extensionVisualShieldSensitivity"
        case .setFocusModeEnabled:
            return "app.focusMode"
        case let .removeAlwaysBlockedApps(apps):
            return "app.removeAlwaysApps:\(apps.sorted().joined(separator: ","))"
        case let .removeBlockedApps(apps):
            return "app.removeApps:\(apps.sorted().joined(separator: ","))"
        case .setDailySchedule:
            return "app.dailySchedule"
        case .setDailyAllowance:
            return "app.dailyAllowance"
        case let .upsertBlockSet(set):
            return "app.blockSet:\(set.id.uuidString.lowercased())"
        case let .removeBlockSet(id):
            return "app.blockSet:\(id.uuidString.lowercased())"
        case .setNewAppGuardMode:
            return "app.newAppGuard"
        case .setAppProtectionMode:
            return "app.protectionMode"
        case .setSmartQuarantineScope:
            return "app.smartQuarantineScope"
        case .requestInstallWindow:
            return "app.installWindow"
        case let .addDeveloperWorkspace(entry):
            return "app.devWorkspace:\(entry.folderPath.lowercased())"
        case let .approveNewApp(identifier):
            return "app.approveNew:\(identifier.lowercased())"
        case let .addAppTrustRule(rule):
            return "app.trustRule:\(rule.canonicalKey)"
        case let .setProtectedAppImmutable(id, immutable):
            return "protector.appImmutable:\(id):\(immutable)"
        case let .openProtectedAppUpdateWindow(id, _):
            return "protector.appUpdateWindow:\(id)"
        case let .unprotectApp(id):
            return "protector.unprotectApp:\(id)"
        case let .setProtectedFolderMode(id, mode):
            return "protector.folderMode:\(id):\(mode.rawValue)"
        case let .unprotectFolder(id):
            return "protector.unprotectFolder:\(id)"
        case let .deferredTighten(_, _, dedupeKey):
            return dedupeKey
        case .setTamperProtectionTier:
            return "shields.tamperTier"
        case .setDaemonProtectionEnabled:
            return "shields.daemonProtection"
        case .setSystemTimeAndAuthProtectionEnabled:
            return "shields.systemTimeAuth"
        case .setCLISelfProtectionLevel:
            return "shield.cliProtectionLevel"
        case .setBlockTerminalAndActivityMonitor:
            return "shields.terminalAndActivityMonitor"
        case .setLockEnforcementFilesImmutable:
            return "shields.lockEnforcementFilesImmutable"
        case .setBlockVPNAndProxyApps:
            return "shields.blockVPNAndProxyApps"
        case .setBlockIPhoneMirroring:
            return "shields.blockIPhoneMirroring"
        case .setBlockVMsAndRemoteDesktop:
            return "shields.blockVMsAndRemoteDesktop"
        case .setBlockSSHTunnels:
            return "shields.blockSSHTunnels"
        case .setProtectSensitiveSettingsPanes:
            return "shields.protectSensitiveSettingsPanes"
        case let .removeBlockedSettingsItems(items):
            return "shields.removeBlockedSettingsItems.\(items.sorted().joined(separator: ","))"
        case let .setSettingsRuleCustomDelay(rule, _):
            return "shields.settingsRuleCustomDelay.\(ShieldProtectionPolicy.normalizeSettingsItem(rule))"
        case .setDemoteAdminWhileLocked:
            return "shields.demoteAdminWhileLocked"
        case .setAdminPrivilegeCustomDelay:
            return "shields.adminPrivilegeCustomDelay"
        case .openTemporaryAdminWindow:
            return "shields.tempAdminWindow"
        case .authorizeProfileRemoval:
            return "profiles.authorizeRemoval"
        case .authorizeUninstall:
            return "uninstall"
        case .setCustodianPublicKey:
            return "accountability.custodian"
        case .setWitnessWebhook:
            return "accountability.witnessWebhook"
        case .setCommitmentNote:
            return "accountability.commitmentNote"
        case .setCooldownReflectionSeconds:
            return "accountability.reflectionSeconds"
        case .setCooldownReflectionCriticalOnly:
            return "accountability.reflectionCriticalOnly"
        case .setHardwareBootLockMode:
            return "hardwareBootLock.mode"
        case .disarmHardwareRecoveryLock:
            return "hardwareBootLock.disarmRecoveryLock"
        }
    }

    /// Human-readable description for UI pending queues and audit entries.
    public var summary: String {
        switch self {
        case let .setStandardDelay(seconds):
            return "Lower standard cooldown delay to \(Self.formatDuration(seconds))"
        case let .setCriticalMinimumDelay(seconds):
            return "Lower critical shield minimum delay to \(Self.formatDuration(seconds))"
        case let .setUnifiedCooldownDelay(seconds):
            return "Lower cooldown delay to \(Self.formatDuration(seconds))"
        case let .setPermitDirectTightening(allow):
            return allow ? "Permit immediate tightening changes without cooldown" : "Require cooldown before tightening protections"
        case .setPasscodeDigest:
            return "Configure SHA-256 emergency override passcode"
        case .clearPasscodeDigest:
            return "Remove SHA-256 emergency override passcode"
        case let .setDNSProtectionBundle(enabled, includesEmergencyLockdown):
            if enabled {
                return "Enable DNS Filtering & Full Anti-Bypass"
            }
            return includesEmergencyLockdown
                ? "Disable DNS Filtering, Firewall & Emergency Lockdown"
                : "Disable DNS Filtering & Firewall"
        case let .setDNSEnforcement(enabled):
            return enabled ? "Enable DNS enforcement" : "Disable DNS enforcement"
        case let .setDNSProvider(provider):
            return "Change DNS provider to \(provider.displayName)"
        case let .setPFPortBlock(enabled):
            return enabled ? "Enable port 53/853 block" : "Disable port 53/853 block"
        case let .setCaptivePortalBypassAllowed(allowed):
            return allowed ? "Allow captive portal bypass" : "Disallow captive portal bypass"
        case let .setFirewallMode(mode):
            return "Change firewall mode to \(mode.displayName)"
        case let .setBlockQUICAndDoHBypassIPs(enabled):
            return enabled ? "Block QUIC & rogue DoH IPs" : "Allow QUIC & external DoH IPs"
        case let .setBlockVPNDatacenterIPRanges(enabled):
            return enabled ? "Block VPN & datacenter IP ranges (PF)" : "Allow VPN & datacenter IP ranges (PF)"
        case let .setAllowQUICCompatibilityOptOut(allowed):
            return allowed ? "Allow QUIC / HTTP3 (Compatibility Opt-Out)" : "Block QUIC / HTTP3 bypasses"
        case let .addAllowedDomains(domains):
            return "Allow domains in Allowlist firewall: \(domains.joined(separator: ", "))"
        case let .removeBlockedDomains(domains):
            return "Unblock domains: \(domains.joined(separator: ", "))"
        case let .removeCascadeBlockedSites(domains):
            return "Switch to direct-only (remove Cascade Block): \(domains.joined(separator: ", "))"
        case let .addAllowedWebPatterns(patterns):
            return "Allow website/path exceptions: \(patterns.joined(separator: ", "))"
        case let .removeBlockedKeywords(keywords):
            return "Remove blocked keywords: \(keywords.joined(separator: ", "))"
        case let .addIgnoredKeywords(keywords):
            return "Ignore false-positive keywords: \(keywords.joined(separator: ", "))"
        case let .setContextBrainEnabled(enabled):
            return enabled ? "Enable local Context Brain" : "Disable local Context Brain"
        case let .removeBrainStrictTopics(topics):
            return "Remove strict brain topics: \(topics.joined(separator: ", "))"
        case let .addBrainAllowedContextNotes(notes):
            return "Add brain context notes: \(notes.joined(separator: ", "))"
        case let .setAllowlistExemptsKeywords(exempts):
            return exempts ? "Skip keyword scanning on allowed pages" : "Enforce keyword scanning on allowed pages"
        case let .setAutoTrustSafeAppleApps(enabled):
            return enabled ? "Auto-trust verified safe Apple apps for keyword scanning" : "Scan verified safe Apple apps for keywords"
        case let .setAutoTrustedAppleAppExcluded(bundleID, excluded):
            let name = WebFilterPolicy.autoTrustedSafeAppleAppCatalog.first(where: { $0.bundleIdentifier.lowercased() == bundleID.lowercased() })?.displayName ?? bundleID
            return excluded ? "Scan Apple app '\(name)' for keywords" : "Exempt Apple app '\(name)' from keyword scanning"
        case let .addTrustedScannerApps(apps):
            return "Exempt trusted apps from text scanner: \(apps.joined(separator: ", "))"
        case let .removeExtraScannedApps(apps):
            return "Stop extra keyword scanning for: \(apps.joined(separator: ", "))"
        case let .addTrustedScannerBinaries(rules):
            return "Exempt verified binaries from text scanner: \(rules.map(\.displayName).joined(separator: ", "))"
        case let .setSafeSearchEnforced(enabled):
            return enabled ? "Enable SafeSearch" : "Disable SafeSearch"
        case let .setHostsProtectionEnabled(enabled):
            return enabled ? "Enable system domain blocking" : "Disable system domain blocking"
        case let .setCategoryPack(pack, enabled):
            return enabled ? "Enable \(pack.displayName) pack" : "Disable \(pack.displayName) pack"
        case let .setMixedServiceBlock(service, scope):
            if let scope {
                return "Block \(service.displayName) (\(scope.displayName))"
            }
            return "Unblock \(service.displayName)"
        case let .setServiceBlock(serviceID, scope):
            let name = ServiceCatalog.service(id: serviceID)?.name ?? serviceID
            if let scope {
                return "Block \(name) (\(scope.displayName))"
            }
            return "Unblock \(name)"
        case let .setServiceCategory(category, enabled):
            return enabled ? "Block all \(category.displayName) services" : "Unblock all \(category.displayName) services"
        case let .setBlockAlternativeMirrors(enabled):
            return enabled ? "Block alternative front-end mirrors" : "Stop blocking alternative front-end mirrors"
        case let .setAllowedPatternKeywordScan(pattern, scanKeywords):
            return scanKeywords
                ? "Keep keyword scanning on allowed site '\(pattern)'"
                : "Skip keyword scanning on allowed site '\(pattern)'"
        case let .setKeywordScope(scope):
            return "Set keyword scope to \(scope.displayName)"
        case let .setScanTypedTextFields(enabled):
            return enabled ? "Enable live text-field scanning while typing" : "Disable live text-field scanning while typing"
        case let .setNonBrowserKeywordAction(action):
            return "Set non-browser keyword action to \(action.displayName)"
        case let .setSearchEngineMode(mode):
            return "Set Search Engine policy to \(mode.displayName)"
        case let .setApprovedSearchEngines(ids):
            return "Update approved search engines (\(ids.sorted().joined(separator: ", ")))"
        case let .setRemoteListsEnabled(enabled):
            return enabled ? "Enable GitLab remote blocklist auto-sync" : "Disable GitLab remote blocklist auto-sync"
        case let .setRemoteListsBaseURL(url):
            return "Set remote blocklist base URL to \(url)"
        case let .setRemoteAutoSync(enabled, intervalHours):
            return enabled ? "Enable remote list auto-refresh every \(intervalHours)h" : "Disable automatic remote list refresh"
        case let .setRemoteFeedGroup(group, enabled):
            return enabled ? "Enable remote feed: \(group.displayName)" : "Disable remote feed: \(group.displayName)"
        case let .setRemoteSearchEngineFeedMode(mode):
            return "Set remote search-engine feed to \(mode.displayName)"
        case let .setCommunityBlocklistFeed(feed, enabled):
            return enabled ? "Enable community DNS list: \(feed.communityDisplayName)" : "Disable community DNS list: \(feed.communityDisplayName)"
        case let .addCustomBlocklistSubscription(sub):
            return "Add custom blocklist: \(sub.name)"
        case let .setCustomBlocklistSubscriptionEnabled(_, enabled):
            return enabled ? "Enable custom blocklist subscription" : "Disable custom blocklist subscription"
        case .removeCustomBlocklistSubscription:
            return "Remove custom blocklist subscription"
        case let .setBrowserProtectionLevel(level, includesTextOnly):
            switch level {
            case .strict:
                return "Set Browser Protection Level to Strict"
            case .standard:
                return "Lower Browser Protection Level to Standard"
            case .off:
                return includesTextOnly
                    ? "Turn Off Browser Hardening & Text-Only Mode"
                    : "Turn Off Browser Hardening Protections"
            }
        case let .setBlockUnmanagedBrowsersBundle(blocked):
            return blocked ? "Block Unmanaged & Unknown Browsers" : "Allow Unmanaged & Unknown Browsers"
        case let .setManagedBrowsersEnabled(enabled):
            return enabled ? "Enable managed browser policies" : "Disable managed browser policies"
        case let .setDisableIncognito(disabled):
            return disabled ? "Disable browser Incognito mode" : "Allow browser Incognito mode"
        case let .setDisableHistoryDeletion(disabled):
            return disabled ? "Prevent browser history deletion" : "Allow browser history deletion"
        case let .setDisableGuestAndProfileCreation(disabled):
            return disabled ? "Disable Guest mode & profile creation" : "Allow Guest mode & profile creation"
        case let .setDisableDeveloperTools(disabled):
            return disabled ? "Disable browser Developer Tools" : "Allow browser Developer Tools"
        case let .setTextOnlyNoImagesMode(enabled):
            return enabled ? "Enable Text-Only / No-Images mode" : "Disable Text-Only / No-Images mode"
        case let .removeForcedExtensions(extensions):
            return "Remove forced extensions: \(extensions.joined(separator: ", "))"
        case let .setForceBrowserDoH(forced):
            return forced ? "Force browser DoH" : "Disable forced browser DoH"
        case let .setBrowserDoHMode(mode):
            switch mode {
            case .localProxy: return "Route browser DNS via CoreVeto local proxy"
            case .directProvider: return "Lock browser DoH directly to DNS provider"
            case .unlocked: return "Unlock browser Secure DNS (DoH) settings"
            }
        case let .setBlockUnmanagedBrowsers(blocked):
            return blocked ? "Block unmanaged browsers" : "Allow unmanaged browsers"
        case let .setAutoDetectHeuristicBrowsers(enabled):
            return enabled ? "Enable auto-detection of new/unknown browsers" : "Disable auto-detection of new/unknown browsers"
        case let .setAllowSafari(allowed):
            return allowed ? "Allow Safari" : "Block Safari"
        case let .setBlockEmbeddedWebViewApps(blocked):
            return blocked ? "Block embedded web-engine apps" : "Allow embedded web-engine apps"
        case let .removeBlockedBrowserNames(names):
            return "Allow unmanaged browsers: \(names.joined(separator: ", "))"
        case let .setBlockInternalBrowserEscapeRoutes(blocked):
            return blocked ? "Block internal browser extension/flags pages" : "Allow internal browser extension/flags pages"
        case let .setBlockInstallerDownloads(blocked):
            return blocked ? "Block .dmg and .pkg downloads in browsers" : "Allow .dmg and .pkg downloads in browsers"
        case let .setStrictYouTubeRestrict(strict):
            return strict ? "Set YouTube Restricted Mode to Strict" : "Set YouTube Restricted Mode to Moderate"
        case let .setYouTubeMode(mode):
            return "Set YouTube Restriction Mode to \(mode.displayName)"
        case let .setLockSafeSearchURLParameters(locked):
            return locked ? "Lock SafeSearch URL bypass parameters" : "Allow SafeSearch opt-out URL parameters"
        case let .setBlockICloudPrivateRelay(blocked):
            return blocked ? "Block iCloud Private Relay canary domains" : "Allow iCloud Private Relay canary domains"
        case let .setAllowedManagedBrowsers(browsers):
            if browsers.isEmpty {
                return "Block all managed browsers"
            }
            let names = browsers.map(\.displayName).sorted().joined(separator: ", ")
            return "Allow managed browsers: \(names)"
        case let .setBlockUnapprovedExtensions(blocked):
            return blocked ? "Block unapproved browser extensions" : "Allow non-forced browser extensions"
        case let .setProtectForcedExtensionSettingsOnDisk(enabled):
            return enabled ? "Protect forced browser extension settings on disk" : "Unlock forced browser extension settings on disk"
        case let .setLockBrowserProxyDirect(locked):
            return locked ? "Lock browser proxy mode to direct (block proxy extensions)" : "Allow custom browser proxy settings"
        case let .setDistractionRemovalPreset(preset, enabled):
            return enabled ? "Enable distraction filter: \(preset.displayName)" : "Disable distraction filter: \(preset.displayName)"
        case let .upsertBrowserMediaRule(rule):
            return "Update media/blot rule for '\(rule.hostPattern)' (\(rule.action.displayName))"
        case let .removeBrowserMediaRule(id):
            return "Remove browser media/blot rule (\(id.uuidString.prefix(8)))"
        case let .setBrowserBlockPageStyle(style):
            return "Set browser block page style to \(style.displayName)"
        case let .setExtensionTamperWatchdogEnabled(enabled):
            return enabled ? "Enable browser extension tamper watchdog" : "Disable browser extension tamper watchdog"
        case let .setCompanionExtensionID(extID):
            return extID.isEmpty ? "Clear CoreVeto Extension ID Override" : "Set CoreVeto Extension ID Override"
        case let .setExtensionVisualShieldEnabled(enabled):
            return enabled ? "Enable on-device image & video blur" : "Disable on-device image & video blur"
        case let .setExtensionVisualShieldMode(mode):
            return mode == "strict" ? "Set image/video blur to Strict pre-blur" : "Set image/video blur to Fast blur"
        case let .setExtensionVisualShieldSensitivity(sens):
            return sens == "strict" ? "Set image/video sensitivity to Strict" : "Set image/video sensitivity to Standard"
        case let .setFocusModeEnabled(enabled):
            return enabled ? "Enable Focus Mode" : "Disable Focus Mode"
        case let .removeAlwaysBlockedApps(apps):
            return "Remove 24/7 blocked apps: \(apps.joined(separator: ", "))"
        case let .removeBlockedApps(apps):
            return "Unblock Focus apps: \(apps.joined(separator: ", "))"
        case .setDailySchedule:
            return "Update or disable recurring daily schedule"
        case .setDailyAllowance:
            return "Enable or expand daily break allowance"
        case let .upsertBlockSet(set):
            return "Loosen Block Set '\(set.name)'"
        case let .removeBlockSet(id):
            return "Remove Block Set (\(id.uuidString.prefix(8)))"
        case let .setNewAppGuardMode(mode):
            return "Change New-App Guard mode to \(mode.displayName)"
        case let .setAppProtectionMode(mode):
            return "Switch App Protection Mode to \(mode.displayTitle)"
        case let .setSmartQuarantineScope(scope):
            return "Set Smart Protection scope to \(scope.displayTitle)"
        case let .requestInstallWindow(durationMinutes, _):
            return "Open \(durationMinutes)-minute Install New App Window"
        case let .addDeveloperWorkspace(entry):
            return "Add Developer Workspace '\(entry.displayName)' (\(entry.folderPath))"
        case let .approveNewApp(identifier):
            return "Approve quarantined app: \(identifier)"
        case let .addAppTrustRule(rule):
            return "Trust \(rule.scope.displayName): \(rule.displayName)"
        case let .setProtectedAppImmutable(id, immutable):
            return immutable ? "Lock app bundle immutable: \(id)" : "Allow app bundle updates for: \(id)"
        case let .openProtectedAppUpdateWindow(id, durationMinutes):
            return "Allow temporary \(durationMinutes)-minute update window for protected app (\(id))"
        case let .unprotectApp(id):
            return "Remove App Protector lock: \(id)"
        case let .setProtectedFolderMode(id, mode):
            return "Change Folder Protector mode (\(mode.displayName)): \(id)"
        case let .unprotectFolder(id):
            return "Remove Folder Protector lock: \(id)"
        case let .deferredTighten(_, summary, _):
            return summary
        case let .setTamperProtectionTier(tier, includesStandardUserLock):
            switch tier {
            case .strict:
                return "Set Tamper Protection Tier to Strict"
            case .standard:
                return "Lower Tamper Protection Tier to Standard"
            case .off:
                return includesStandardUserLock
                    ? "Turn Off Tamper Protection & Standard-User Lock"
                    : "Turn Off Tamper Protection"
            }
        case let .setDaemonProtectionEnabled(enabled):
            return enabled ? "Enable daemon protection" : "Disable daemon protection"
        case let .setSystemTimeAndAuthProtectionEnabled(enabled):
            return enabled ? "Enable time & auth protection" : "Disable time & auth protection"
        case let .setCLISelfProtectionLevel(level):
            return "Set command-line tamper shield mode to \(level.displayName)"
        case let .setBlockTerminalAndActivityMonitor(enabled):
            return enabled ? "Block Terminal & Activity Monitor" : "Allow Terminal & Activity Monitor"
        case let .setLockEnforcementFilesImmutable(enabled):
            return enabled ? "Lock enforcement files immutable (chflags schg)" : "Unlock enforcement file immutability"
        case let .setBlockVPNAndProxyApps(enabled):
            return enabled ? "Block VPN & proxy bypass apps" : "Allow VPN & proxy apps"
        case let .setBlockIPhoneMirroring(enabled):
            return enabled ? "Block iPhone Mirroring" : "Allow iPhone Mirroring"
        case let .setBlockVMsAndRemoteDesktop(enabled):
            return enabled ? "Block VMs & remote desktop clients" : "Allow VMs & remote desktop clients"
        case let .setBlockSSHTunnels(enabled):
            return enabled ? "Block SSH proxy & port-forward tunnels" : "Allow SSH proxy & port-forward tunnels"
        case let .setProtectSensitiveSettingsPanes(enabled):
            return enabled ? "Protect sensitive System Settings panes" : "Allow unrestricted System Settings panes"
        case let .removeBlockedSettingsItems(items):
            return "Unblock System Settings item(s): \(items.sorted().joined(separator: ", "))"
        case let .setSettingsRuleCustomDelay(rule, delaySeconds):
            if let delaySeconds, delaySeconds > 0 {
                return "Lower unlock delay for '\(rule)' to \(Self.formatDuration(delaySeconds))"
            }
            return "Use default critical delay for '\(rule)'"
        case let .setDemoteAdminWhileLocked(enabled):
            return enabled
                ? "Enable temporary Standard-user lock while shielded"
                : "Disable temporary Standard-user lock (restore Admin)"
        case let .setAdminPrivilegeCustomDelay(delaySeconds):
            if let delaySeconds, delaySeconds > 0 {
                return "Lower temporary Admin switch delay to \(Self.formatDuration(delaySeconds))"
            }
            return "Use default critical delay for temporary Admin switch"
        case let .openTemporaryAdminWindow(durationMinutes):
            return "Open temporary \(durationMinutes)-minute Admin privilege window"
        case .authorizeProfileRemoval:
            return "Unlock .mobileconfig removal passwords (15m window)"
        case .authorizeUninstall:
            return "Authorize CoreVeto uninstall"
        case let .setCustodianPublicKey(pubKey, _):
            return pubKey == nil ? "Remove offline custodian key" : "Update offline custodian key"
        case let .setWitnessWebhook(url, _, _, _, _):
            return url == nil ? "Remove Witness webhook" : "Update Witness webhook settings"
        case let .setCommitmentNote(note):
            return note.isEmpty ? "Clear commitment note" : "Update commitment note"
        case let .setCooldownReflectionSeconds(seconds):
            return seconds == 0 ? "Disable reflection pause before unlock" : "Set reflection pause to \(seconds)s"
        case let .setCooldownReflectionCriticalOnly(criticalOnly):
            return criticalOnly
                ? "Apply unlock pause to Critical shields & uninstall only"
                : "Apply unlock pause to all pending unlocks"
        case let .setHardwareBootLockMode(mode):
            return "Set hardware boot lock mode to \(mode.displayTitle)"
        case .disarmHardwareRecoveryLock:
            return "Authorize Apple Silicon Recovery Lock disarm"
        }
    }

    /// Whether this pending mutation belongs to DNS, Firewall, VPN blocking, or Browser DoH.
    public var isDNSOrFirewallRelated: Bool {
        switch self {
        case .setDNSProtectionBundle,
             .setDNSEnforcement,
             .setDNSProvider,
             .setPFPortBlock,
             .setCaptivePortalBypassAllowed,
             .setFirewallMode,
             .setBlockQUICAndDoHBypassIPs,
             .setBlockVPNDatacenterIPRanges,
             .setAllowQUICCompatibilityOptOut,
             .addAllowedDomains,
             .setBlockVPNAndProxyApps,
             .setForceBrowserDoH,
             .setBrowserDoHMode,
             .setYouTubeMode,
             .setStrictYouTubeRestrict:
            return true
        case let .deferredTighten(actionDTO, _, _):
            switch actionDTO.policyAction {
            case .setDNSProtectionBundle,
                 .setDNSEnforcement,
                 .setDNSProvider,
                 .setPFPortBlock,
                 .setCaptivePortalBypassAllowed,
                 .setFirewallMode,
                 .setBlockQUICAndDoHBypassIPs,
                 .setBlockVPNDatacenterIPRanges,
                 .setAllowQUICCompatibilityOptOut,
                 .addAllowedDomains,
                 .removeAllowedDomains,
                 .setBlockVPNAndProxyApps,
                 .setForceBrowserDoH,
                 .setBrowserDoHMode,
                 .setYouTubeMode,
                 .setStrictYouTubeRestrict:
                return true
            default:
                return false
            }
        default:
            return false
        }
    }

    /// Whether this pending mutation belongs to Browser Hardening.
    public var isBrowserHardeningRelated: Bool {
        switch self {
        case .setBrowserProtectionLevel,
             .setBlockUnmanagedBrowsersBundle,
             .setManagedBrowsersEnabled,
             .setDisableIncognito,
             .setDisableHistoryDeletion,
             .setDisableGuestAndProfileCreation,
             .setDisableDeveloperTools,
             .setTextOnlyNoImagesMode,
             .removeForcedExtensions,
             .setForceBrowserDoH,
             .setBrowserDoHMode,
             .setBlockUnmanagedBrowsers,
             .setAutoDetectHeuristicBrowsers,
             .setAllowSafari,
             .setBlockEmbeddedWebViewApps,
             .removeBlockedBrowserNames,
             .setBlockInternalBrowserEscapeRoutes,
             .setBlockInstallerDownloads,
             .setStrictYouTubeRestrict,
             .setYouTubeMode,
             .setLockSafeSearchURLParameters,
             .setBlockICloudPrivateRelay,
             .setAllowedManagedBrowsers,
             .setBlockUnapprovedExtensions,
             .setProtectForcedExtensionSettingsOnDisk,
             .setLockBrowserProxyDirect,
             .setDistractionRemovalPreset,
             .upsertBrowserMediaRule,
             .removeBrowserMediaRule,
             .setBrowserBlockPageStyle,
             .setExtensionTamperWatchdogEnabled,
             .setCompanionExtensionID,
             .setExtensionVisualShieldEnabled,
             .setExtensionVisualShieldMode,
             .setExtensionVisualShieldSensitivity:
            return true
        case let .deferredTighten(actionDTO, _, _):
            switch actionDTO.policyAction {
            case .setBrowserProtectionLevel,
                 .setBlockUnmanagedBrowsersBundle,
                 .setManagedBrowsersEnabled,
                 .setDisableIncognito,
                 .setDisableHistoryDeletion,
                 .setDisableGuestAndProfileCreation,
                 .setDisableDeveloperTools,
                 .setTextOnlyNoImagesMode,
                 .addForcedExtensions,
                 .removeForcedExtensions,
                 .setForceBrowserDoH,
                 .setBrowserDoHMode,
                 .setBlockUnmanagedBrowsers,
                 .setAutoDetectHeuristicBrowsers,
                 .setAllowSafari,
                 .setBlockEmbeddedWebViewApps,
                 .addBlockedBrowserNames,
                 .removeBlockedBrowserNames,
                 .setBlockInternalBrowserEscapeRoutes,
                 .setBlockInstallerDownloads,
                 .setStrictYouTubeRestrict,
                 .setYouTubeMode,
                 .setLockSafeSearchURLParameters,
                 .setBlockICloudPrivateRelay,
                 .setAllowedManagedBrowsers,
                 .setBlockUnapprovedExtensions,
                 .setProtectForcedExtensionSettingsOnDisk,
                 .setLockBrowserProxyDirect:
                return true
            default:
                return false
            }
        default:
            return false
        }
    }

    /// Whether this pending mutation belongs to Web & Keyword Filtering or Remote Blocklists.
    public var isWebFilterRelated: Bool {
        switch self {
        case .removeBlockedDomains,
             .removeCascadeBlockedSites,
             .addAllowedWebPatterns,
             .removeBlockedKeywords,
             .addIgnoredKeywords,
             .setContextBrainEnabled,
             .removeBrainStrictTopics,
             .addBrainAllowedContextNotes,
             .setAllowlistExemptsKeywords,
             .setAutoTrustSafeAppleApps,
             .setAutoTrustedAppleAppExcluded,
             .addTrustedScannerApps,
             .removeExtraScannedApps,
             .addTrustedScannerBinaries,
             .setSafeSearchEnforced,
             .setHostsProtectionEnabled,
             .setCategoryPack,
             .setMixedServiceBlock,
             .setServiceBlock,
             .setServiceCategory,
             .setBlockAlternativeMirrors,
             .setAllowedPatternKeywordScan,
             .setKeywordScope,
             .setScanTypedTextFields,
             .setNonBrowserKeywordAction,
             .setSearchEngineMode,
             .setApprovedSearchEngines,
             .setRemoteListsEnabled,
             .setRemoteListsBaseURL,
             .setRemoteAutoSync,
             .setRemoteFeedGroup,
             .setRemoteSearchEngineFeedMode,
             .setCommunityBlocklistFeed,
             .addCustomBlocklistSubscription,
             .setCustomBlocklistSubscriptionEnabled,
             .removeCustomBlocklistSubscription,
             .setYouTubeMode:
            return true
        case let .deferredTighten(actionDTO, _, _):
            switch actionDTO.policyAction {
            case .addBlockedDomains,
                 .removeBlockedDomains,
                 .addCascadeBlockedSites,
                 .removeCascadeBlockedSites,
                 .addAllowedWebPatterns,
                 .removeAllowedWebPatterns,
                 .addBlockedKeywords,
                 .removeBlockedKeywords,
                 .addIgnoredKeywords,
                 .removeIgnoredKeywords,
                 .setContextBrainEnabled,
                 .addBrainStrictTopics,
                 .removeBrainStrictTopics,
                 .addBrainAllowedContextNotes,
                 .removeBrainAllowedContextNotes,
                 .setAllowlistExemptsKeywords,
                 .setAutoTrustSafeAppleApps,
                 .setAutoTrustedAppleAppExcluded,
                 .addTrustedScannerApps,
                 .removeTrustedScannerApps,
                 .addExtraScannedApps,
                 .removeExtraScannedApps,
                 .addTrustedScannerBinaries,
                 .removeTrustedScannerBinaries,
                 .setSafeSearchEnforced,
                 .setHostsProtectionEnabled,
                 .setCategoryPack,
                 .setMixedServiceBlock,
                 .setServiceBlock,
                 .setServiceCategory,
                 .setBlockAlternativeMirrors,
                 .setAllowedPatternKeywordScan,
                 .setKeywordScope,
                 .setScanTypedTextFields,
                 .setNonBrowserKeywordAction,
                 .setSearchEngineMode,
                 .setApprovedSearchEngines,
                 .setRemoteListsEnabled,
                 .setRemoteListsBaseURL,
                 .setRemoteAutoSync,
                 .setRemoteFeedGroup,
                 .setRemoteSearchEngineFeedMode,
                 .setCommunityBlocklistFeed,
                 .addCustomBlocklistSubscription,
                 .setCustomBlocklistSubscriptionEnabled,
                 .removeCustomBlocklistSubscription,
                 .setYouTubeMode,
                 .setDistractionRemovalPreset,
                 .upsertBrowserMediaRule,
                 .removeBrowserMediaRule,
                 .setBrowserBlockPageStyle,
                 .setCompanionExtensionID,
                 .setExtensionVisualShieldEnabled,
                 .setExtensionVisualShieldMode,
                 .setExtensionVisualShieldSensitivity:
                return true
            default:
                return false
            }
        default:
            return false
        }
    }

    static func formatDuration(_ seconds: TimeInterval) -> String {
        let totalMinutes = Int(round(seconds / 60))
        if totalMinutes % 60 == 0, totalMinutes >= 60 {
            return "\(totalMinutes / 60)h"
        }
        return "\(totalMinutes)m"
    }
}

public extension PolicyAction {
    /// Whether this tightening action is queued behind Cooldown when `permitDirectTightening == false`.
    /// Delay-raising, disabling direct tightening, passcode configuration, and allowance breaks remain immediate.
    var canDeferWhenDirectTighteningDisabled: Bool {
        switch self {
        case .setStandardDelay, .setCriticalMinimumDelay, .setUnifiedCooldownDelay, .setPermitDirectTightening,
             .setPasscode, .clearPasscode,
             .startAllowanceBreak, .endAllowanceBreakEarly,
             .requestProfileRemovalPasscode, .requestUninstall,
             .approveInboxApp, .dismissInboxApp, .applyLearningInboxBatch,
             .setAuditLearningWindowPreset, .addAppTrustRule,
             .setAutoInstallVerifiedUpdates:
            return false
        default:
            return true
        }
    }

    var tighteningDeferredTier: DelayTier {
        switch self {
        case .setDNSProtectionBundle,
             .setDNSEnforcement, .setDNSProvider, .setPFPortBlock, .setCaptivePortalBypassAllowed,
             .setFirewallMode, .setBlockQUICAndDoHBypassIPs, .setBlockVPNDatacenterIPRanges, .setAllowQUICCompatibilityOptOut,
             .setRemoteListsEnabled, .setRemoteListsBaseURL, .setRemoteAutoSync,
             .setRemoteFeedGroup, .setRemoteSearchEngineFeedMode, .setCommunityBlocklistFeed,
             .addCustomBlocklistSubscription, .setCustomBlocklistSubscriptionEnabled, .removeCustomBlocklistSubscription,
             .setBrowserProtectionLevel, .setBlockUnmanagedBrowsersBundle,
             .setManagedBrowsersEnabled, .setDisableIncognito, .setDisableGuestAndProfileCreation,
             .setForceBrowserDoH, .setBrowserDoHMode, .setBlockUnmanagedBrowsers, .setAutoDetectHeuristicBrowsers,
             .setAllowSafari, .setBlockEmbeddedWebViewApps, .setBlockICloudPrivateRelay,
             .setAllowedManagedBrowsers, .setBlockUnapprovedExtensions,
             .setProtectForcedExtensionSettingsOnDisk,
             .setLockBrowserProxyDirect,
             .setTamperProtectionTier,
             .setDaemonProtectionEnabled, .setSystemTimeAndAuthProtectionEnabled,
             .setCLISelfProtectionLevel,
             .setBlockTerminalAndActivityMonitor, .setLockEnforcementFilesImmutable,
             .setBlockVPNAndProxyApps, .setBlockIPhoneMirroring, .setBlockVMsAndRemoteDesktop, .setBlockSSHTunnels,
             .setProtectSensitiveSettingsPanes, .addBlockedSettingsItems,
             .setSettingsRuleCustomDelay, .setDemoteAdminWhileLocked,
             .setAdminPrivilegeCustomDelay, .requestTemporaryAdminWindow, .endTemporaryAdminWindow,
             .protectApp, .endProtectedAppUpdateWindow, .protectFolder,
             .setCustodianPublicKey, .setWitnessWebhook,
             .setHardwareBootLockMode, .requestDisarmHardwareRecoveryLock:
            return .critical
        default:
            return .standard
        }
    }
}

import Foundation

/// Curated 1-click starter policy profiles exported/imported as portable CoreGuard JSON backups.
public enum StarterProfilePreset: String, CaseIterable, Identifiable, Codable, Sendable {
    case focusAndStudy
    case digitalMinimalist
    case familyCleanDevice
    case strictUnbypassable

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .focusAndStudy: return "Focus & Study"
        case .digitalMinimalist: return "Digital Minimalist"
        case .familyCleanDevice: return "Family / Kids Clean Device"
        case .strictUnbypassable: return "Strict Unbypassable"
        }
    }

    public var shortTagline: String {
        switch self {
        case .focusAndStudy:
            return "Blocks distractions, keeps Safari & dev tools smooth."
        case .digitalMinimalist:
            return "Cuts social/video feeds with strict YouTube & 4h floor."
        case .familyCleanDevice:
            return "Full adult, AI, VPN & Screen Time protection for family Macs."
        case .strictUnbypassable:
            return "Max anti-bypass lockdown with 24h critical cooldown."
        }
    }

    public var systemImage: String {
        switch self {
        case .focusAndStudy: return "book.closed.fill"
        case .digitalMinimalist: return "leaf.fill"
        case .familyCleanDevice: return "figure.2.and.child.holdinghands"
        case .strictUnbypassable: return "lock.shield.fill"
        }
    }

    public var suggestedStandardDelayMinutes: Int {
        switch self {
        case .focusAndStudy: return 15
        case .digitalMinimalist: return 30
        case .familyCleanDevice: return 60
        case .strictUnbypassable: return 60
        }
    }

    public var suggestedCriticalDelayMinutes: Int {
        switch self {
        case .focusAndStudy: return 60
        case .digitalMinimalist: return 240
        case .familyCleanDevice: return 240
        case .strictUnbypassable: return 1440
        }
    }

    public var highlights: [String] {
        switch self {
        case .focusAndStudy:
            return [
                "CleanBrowsing Family DNS with Strict Anti-Bypass & Captive Portal assist",
                "Standard Browser Protection, YouTube Moderate, SafeSearch & uBlock Origin",
                "Social Media + Gaming & Chat category packs blocked",
                "Standard Tamper Shield (Balanced CLI — brew, git, Xcode stay smooth)",
                "Smart New-App Protection with 15m standard / 1h critical cooldown",
            ]
        case .digitalMinimalist:
            return [
                "AdGuard Family DNS with Strict Anti-Bypass & Captive Portal assist",
                "Strict Browser Protection, YouTube Strict & SafeSearch enforced",
                "Social Media, Video Streaming & Adult packs + 6 social apps/sites blocked",
                "Standard Tamper Shield (Balanced CLI) & Smart New-App Protection",
                "30m standard / 4h critical cooldown floor against impulse unlocks",
            ]
        case .familyCleanDevice:
            return [
                "CleanBrowsing Family DNS, Strict Anti-Bypass & VPN app blocking",
                "Strict Browser Protection, YouTube Strict, SafeSearch URL lock & installer block",
                "Adult, VPN/Proxy & Unmoderated AI packs + 14 auto-syncing blocklists",
                "Recommended Screen Time & Automatic Date/Time locks enabled",
                "Safari allowed with filtering; 1h standard / 4h critical cooldown",
            ]
        case .strictUnbypassable:
            return [
                "CleanBrowsing Family DNS, pf port lock, QUIC/DoH IP & VPN blocking",
                "Strict Browser Protection, proxy direct lock, Safari & embedded webviews blocked",
                "Adult, VPN/Proxy & Unmoderated AI packs + auto-syncing blocklists",
                "Strict Tamper Shield (strict CLI + Terminal/Activity Monitor locked)",
                "Strict New-App Lockdown with 1h standard / 24h critical cooldown",
            ]
        }
    }

    public func makeConfiguration() -> PolicyConfiguration {
        let baseExtensions: Set<String> = ["uBlock Origin", "uBlock Origin Lite"]
        let recommendedSettingsLocks = ShieldProtectionPolicy.defaultBlockedSettingsItems.union(
            ShieldProtectionPolicy.screenTimePresetItems
                .filter { $0.id != "apple account sign out" && $0.id != "store, web, siri & game center content" }
                .map(\.encodedRule)
        )

        switch self {
        case .focusAndStudy:
            return PolicyConfiguration(
                dns: DNSPolicy(
                    enforcementEnabled: true,
                    provider: .cleanBrowsingFamily,
                    pfPortBlockEnabled: true,
                    captivePortalBypassAllowed: true,
                    firewallMode: .strictAntiBypass,
                    blockQUICAndDoHBypassIPs: true
                ),
                webFilter: WebFilterPolicy(
                    safeSearchEnforced: true,
                    hostsProtectionEnabled: true,
                    enabledCategoryPacks: [.socialMedia, .gamingAndChat]
                ),
                remoteLists: RemoteBlocklistsPolicy(enabled: false),
                browserHardening: BrowserHardeningPolicy(
                    managedBrowsersEnabled: true,
                    disableIncognito: true,
                    disableGuestAndProfileCreation: true,
                    forceExtensions: baseExtensions,
                    forceBrowserDoH: false,
                    browserDoHMode: .localProxy,
                    blockUnmanagedBrowsers: true,
                    autoDetectHeuristicBrowsers: true,
                    allowSafari: true,
                    blockInternalBrowserEscapeRoutes: true,
                    youtubeMode: .moderate,
                    lockSafeSearchURLParameters: true,
                    blockICloudPrivateRelay: true,
                    blockUnapprovedExtensions: true,
                    protectForcedExtensionSettingsOnDisk: true
                ),
                appBlocker: AppBlockerPolicy(
                    dailySchedule: DailyScheduleWindow(),
                    newAppGuardMode: .delayBeforeLaunch,
                    protectionMode: .smartProtection,
                    dailyAllowance: DailyAllowanceConfig()
                ),
                shields: ShieldProtectionPolicy(
                    daemonProtectionEnabled: true,
                    systemTimeAndAuthProtectionEnabled: true,
                    cliSelfProtectionLevel: .balanced,
                    blockTerminalAndActivityMonitorWhenLocked: false,
                    lockEnforcementFilesImmutable: true,
                    protectSensitiveSettingsPanesWhenLocked: true
                )
            )

        case .digitalMinimalist:
            let minimalistMixed: [MixedServiceBlock] = [
                MixedServiceBlock(service: .reddit, scope: .appAndWeb),
                MixedServiceBlock(service: .xTwitter, scope: .appAndWeb),
                MixedServiceBlock(service: .instagram, scope: .appAndWeb),
                MixedServiceBlock(service: .tiktok, scope: .appAndWeb),
                MixedServiceBlock(service: .snapchat, scope: .appAndWeb),
                MixedServiceBlock(service: .tumblr, scope: .appAndWeb),
            ].sorted { $0.service.rawValue < $1.service.rawValue }

            return PolicyConfiguration(
                dns: DNSPolicy(
                    enforcementEnabled: true,
                    provider: .adGuardFamily,
                    pfPortBlockEnabled: true,
                    captivePortalBypassAllowed: true,
                    firewallMode: .strictAntiBypass,
                    blockQUICAndDoHBypassIPs: true
                ),
                webFilter: WebFilterPolicy(
                    safeSearchEnforced: true,
                    hostsProtectionEnabled: true,
                    enabledCategoryPacks: [.socialMedia, .videoStreaming, .adultAndMixed],
                    mixedServiceBlocks: minimalistMixed
                ),
                remoteLists: RemoteBlocklistsPolicy(enabled: false),
                browserHardening: BrowserHardeningPolicy(
                    managedBrowsersEnabled: true,
                    disableIncognito: true,
                    disableHistoryDeletion: true,
                    disableGuestAndProfileCreation: true,
                    disableDeveloperTools: true,
                    forceExtensions: baseExtensions,
                    forceBrowserDoH: false,
                    browserDoHMode: .localProxy,
                    blockUnmanagedBrowsers: true,
                    autoDetectHeuristicBrowsers: true,
                    allowSafari: true,
                    blockInternalBrowserEscapeRoutes: true,
                    blockInstallerDownloads: true,
                    youtubeMode: .strict,
                    lockSafeSearchURLParameters: true,
                    blockICloudPrivateRelay: true,
                    blockUnapprovedExtensions: true,
                    protectForcedExtensionSettingsOnDisk: true
                ),
                appBlocker: AppBlockerPolicy(
                    dailySchedule: DailyScheduleWindow(),
                    newAppGuardMode: .delayBeforeLaunch,
                    protectionMode: .smartProtection,
                    dailyAllowance: DailyAllowanceConfig()
                ),
                shields: ShieldProtectionPolicy(
                    daemonProtectionEnabled: true,
                    systemTimeAndAuthProtectionEnabled: true,
                    cliSelfProtectionLevel: .balanced,
                    blockTerminalAndActivityMonitorWhenLocked: false,
                    lockEnforcementFilesImmutable: true,
                    protectSensitiveSettingsPanesWhenLocked: true
                )
            )

        case .familyCleanDevice:
            return PolicyConfiguration(
                dns: DNSPolicy(
                    enforcementEnabled: true,
                    provider: .cleanBrowsingFamily,
                    pfPortBlockEnabled: true,
                    captivePortalBypassAllowed: true,
                    firewallMode: .strictAntiBypass,
                    blockQUICAndDoHBypassIPs: true
                ),
                webFilter: WebFilterPolicy(
                    safeSearchEnforced: true,
                    hostsProtectionEnabled: true,
                    enabledCategoryPacks: [.adultAndMixed, .vpnAndProxies, .unmoderatedAITools]
                ),
                remoteLists: RemoteBlocklistsPolicy(
                    enabled: true,
                    syncAdultFeeds: true,
                    syncProxyFeeds: true,
                    syncAINSFWFeeds: true,
                    syncAnonViewerFeeds: true,
                    searchEngineFeedMode: .highPriorityOnly,
                    syncUnmanagedProxyBrowsers: true
                ),
                browserHardening: BrowserHardeningPolicy(
                    managedBrowsersEnabled: true,
                    disableIncognito: true,
                    disableHistoryDeletion: true,
                    disableGuestAndProfileCreation: true,
                    disableDeveloperTools: true,
                    forceExtensions: baseExtensions,
                    forceBrowserDoH: false,
                    browserDoHMode: .localProxy,
                    blockUnmanagedBrowsers: true,
                    autoDetectHeuristicBrowsers: true,
                    allowSafari: true,
                    blockInternalBrowserEscapeRoutes: true,
                    blockInstallerDownloads: true,
                    youtubeMode: .strict,
                    lockSafeSearchURLParameters: true,
                    blockICloudPrivateRelay: true,
                    blockUnapprovedExtensions: true,
                    protectForcedExtensionSettingsOnDisk: true
                ),
                appBlocker: AppBlockerPolicy(
                    dailySchedule: DailyScheduleWindow(),
                    newAppGuardMode: .delayBeforeLaunch,
                    protectionMode: .smartProtection,
                    dailyAllowance: DailyAllowanceConfig()
                ),
                shields: ShieldProtectionPolicy(
                    daemonProtectionEnabled: true,
                    systemTimeAndAuthProtectionEnabled: true,
                    cliSelfProtectionLevel: .balanced,
                    blockTerminalAndActivityMonitorWhenLocked: false,
                    lockEnforcementFilesImmutable: true,
                    blockVPNAndProxyAppsWhenLocked: true,
                    protectSensitiveSettingsPanesWhenLocked: true,
                    blockedSettingsItems: recommendedSettingsLocks
                )
            )

        case .strictUnbypassable:
            return PolicyConfiguration(
                dns: DNSPolicy(
                    enforcementEnabled: true,
                    provider: .cleanBrowsingFamily,
                    pfPortBlockEnabled: true,
                    captivePortalBypassAllowed: true,
                    firewallMode: .strictAntiBypass,
                    blockQUICAndDoHBypassIPs: true
                ),
                webFilter: WebFilterPolicy(
                    safeSearchEnforced: true,
                    hostsProtectionEnabled: true,
                    enabledCategoryPacks: [.adultAndMixed, .vpnAndProxies, .unmoderatedAITools]
                ),
                remoteLists: RemoteBlocklistsPolicy(
                    enabled: true,
                    syncAdultFeeds: true,
                    syncProxyFeeds: true,
                    syncAINSFWFeeds: true,
                    syncAnonViewerFeeds: true,
                    searchEngineFeedMode: .highPriorityOnly,
                    syncUnmanagedProxyBrowsers: true
                ),
                browserHardening: BrowserHardeningPolicy(
                    managedBrowsersEnabled: true,
                    disableIncognito: true,
                    disableHistoryDeletion: true,
                    disableGuestAndProfileCreation: true,
                    disableDeveloperTools: true,
                    forceExtensions: baseExtensions,
                    forceBrowserDoH: false,
                    browserDoHMode: .localProxy,
                    blockUnmanagedBrowsers: true,
                    autoDetectHeuristicBrowsers: true,
                    allowSafari: false,
                    blockEmbeddedWebViewApps: true,
                    blockInternalBrowserEscapeRoutes: true,
                    blockInstallerDownloads: true,
                    youtubeMode: .strict,
                    lockSafeSearchURLParameters: true,
                    blockICloudPrivateRelay: true,
                    blockUnapprovedExtensions: true,
                    protectForcedExtensionSettingsOnDisk: true,
                    lockBrowserProxyDirect: true
                ),
                appBlocker: AppBlockerPolicy(
                    dailySchedule: DailyScheduleWindow(),
                    newAppGuardMode: .lockCompletely,
                    protectionMode: .strictLockdown,
                    dailyAllowance: DailyAllowanceConfig()
                ),
                shields: ShieldProtectionPolicy(
                    daemonProtectionEnabled: true,
                    systemTimeAndAuthProtectionEnabled: true,
                    cliSelfProtectionLevel: .strict,
                    blockTerminalAndActivityMonitorWhenLocked: true,
                    lockEnforcementFilesImmutable: true,
                    blockVPNAndProxyAppsWhenLocked: true,
                    protectSensitiveSettingsPanesWhenLocked: true,
                    blockedSettingsItems: recommendedSettingsLocks
                )
            )
        }
    }

    public func makeCooldownSettings() -> CooldownSettings {
        do {
            return try CooldownSettings(
                standardDelay: TimeInterval(suggestedStandardDelayMinutes * 60),
                criticalMinimumDelay: TimeInterval(suggestedCriticalDelayMinutes * 60),
                permitDirectTightening: true
            )
        } catch {
            return try! CooldownSettings()
        }
    }

    public func makeBackupPayload(at now: Date = Date()) -> CoreGuardBackupPayload {
        CoreGuardBackupPayload(
            exportedAt: now,
            configuration: makeConfiguration(),
            cooldown: makeCooldownSettings()
        )
    }
}

public struct StarterProfileDiffPreview: Equatable, Sendable {
    public let preset: StarterProfilePreset
    public let highlights: [String]
    public let cooldownSummary: String
    public let warningMessage: String?

    public init(
        preset: StarterProfilePreset,
        highlights: [String],
        cooldownSummary: String,
        warningMessage: String?
    ) {
        self.preset = preset
        self.highlights = highlights
        self.cooldownSummary = cooldownSummary
        self.warningMessage = warningMessage
    }
}

public enum StarterProfileCatalog {
    public static let allPresets: [StarterProfilePreset] = StarterProfilePreset.allCases

    public static func formatDelayMinutes(_ minutes: Int) -> String {
        if minutes == 0 { return "0m" }
        if minutes % 60 == 0 { return "\(minutes / 60)h" }
        return "\(minutes)m"
    }

    public static func previewDiff(
        preset: StarterProfilePreset,
        against currentConfig: PolicyConfiguration,
        currentCooldown: CooldownSettings
    ) -> StarterProfileDiffPreview {
        let stdLabel = formatDelayMinutes(preset.suggestedStandardDelayMinutes)
        let critLabel = formatDelayMinutes(preset.suggestedCriticalDelayMinutes)
        let cooldownSummary = "Standard \(stdLabel) · Critical \(critLabel)"

        var warnings: [String] = []
        if preset == .strictUnbypassable {
            warnings.append(
                "24h critical cooldown: Terminal, Activity Monitor, Safari, and unapproved new apps will be locked immediately."
            )
        }
        if currentConfig.hasActiveRestrictions {
            let targetCooldown = preset.makeCooldownSettings()
            let loosensCooldown = targetCooldown.standardDelay < currentCooldown.standardDelay
                || targetCooldown.criticalMinimumDelay < currentCooldown.criticalMinimumDelay
            if loosensCooldown {
                warnings.append(
                    "Active shields detected: tighter rules apply immediately, while looser settings and shorter cooldowns will queue under your current cooldown."
                )
            } else {
                warnings.append(
                    "Active shields detected: tighter rules apply immediately, while any looser settings will wait out your current cooldown."
                )
            }
        }

        return StarterProfileDiffPreview(
            preset: preset,
            highlights: preset.highlights,
            cooldownSummary: cooldownSummary,
            warningMessage: warnings.isEmpty ? nil : warnings.joined(separator: " ")
        )
    }
}

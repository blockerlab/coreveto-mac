import AppKit
import ApplicationServices
import CorePolicy
import Darwin
import Foundation
import Security
import os

public struct KeywordWindowMatch: Equatable, Sendable {
    public let pid: pid_t
    public let processName: String
    public let keyword: String
    public let bundleIdentifier: String?
    public let isFrontmost: Bool
    public let contextURL: String?
    public let contextTitle: String
    public let contextSnippet: String
    public let isTypedOrSearchInput: Bool
    public let tier1Verdict: ContextBrainVerdict
    public let isProactive: Bool
    public let isSoftKeyword: Bool
    public let layer: String?
    public let mlProbability: Double?
    public let brainSignals: [String]

    public init(
        pid: pid_t,
        processName: String,
        keyword: String,
        bundleIdentifier: String? = nil,
        isFrontmost: Bool = true,
        contextURL: String? = nil,
        contextTitle: String = "",
        contextSnippet: String = "",
        isTypedOrSearchInput: Bool = false,
        tier1Verdict: ContextBrainVerdict = .block,
        isProactive: Bool = false,
        isSoftKeyword: Bool = false,
        layer: String? = nil,
        mlProbability: Double? = nil,
        brainSignals: [String] = []
    ) {
        self.pid = pid
        self.processName = processName
        self.keyword = keyword
        self.bundleIdentifier = bundleIdentifier
        self.isFrontmost = isFrontmost
        self.contextURL = contextURL
        self.contextTitle = contextTitle
        self.contextSnippet = contextSnippet
        self.isTypedOrSearchInput = isTypedOrSearchInput
        self.tier1Verdict = tier1Verdict
        self.isProactive = isProactive
        self.isSoftKeyword = isSoftKeyword
        self.layer = layer
        self.mlProbability = mlProbability
        self.brainSignals = brainSignals
    }
}

public struct SettingsPaneTamperMatch: Equatable, Sendable {
    public let pid: pid_t
    public let paneName: String
}

public struct SafariURLViolationMatch: Equatable, Sendable {
    public let pid: pid_t
    public let urlString: String
    public let reason: String
    public let redirectedViaAX: Bool
}

/// Optional Accessibility (`AXUIElement`) scanner inspecting active app window titles,
/// browser URLs, and shallow visible text elements for blocked keywords using word boundaries.
public struct InputInterceptionDecision: Equatable, Sendable {
    public let shouldBlock: Bool
    public let reason: String?

    public init(shouldBlock: Bool, reason: String? = nil) {
        self.shouldBlock = shouldBlock
        self.reason = reason
    }
}

public enum ScreenTimeControlVerificationState: String, Codable, Equatable, Sendable {
    case verified
    case needsApply
    case passcodeOrManual
}

public struct ScreenTimeApplyResult: Equatable, Sendable {
    public let appliedItems: [String]
    public let summary: String
    public let verifiedTargets: [String: ScreenTimeControlVerificationState]
    public let verifiedAt: Date

    public init(
        appliedItems: [String],
        summary: String,
        verifiedTargets: [String: ScreenTimeControlVerificationState] = [:],
        verifiedAt: Date = Date()
    ) {
        self.appliedItems = appliedItems
        self.summary = summary
        self.verifiedTargets = verifiedTargets
        self.verifiedAt = verifiedAt
    }
}

public struct DetectedElementCandidate: Equatable, Identifiable, Sendable {
    public let name: String
    public let roleDescription: String
    public let isSwitch: Bool
    public let isSwitchOn: Bool?
    public let suggestedMode: SettingsControlLockMode
    public let currentValue: String?

    public var id: String { "\(roleDescription)|\(name.lowercased())|\((currentValue ?? "").lowercased())" }

    public init(
        name: String,
        roleDescription: String,
        isSwitch: Bool,
        isSwitchOn: Bool?,
        suggestedMode: SettingsControlLockMode,
        currentValue: String? = nil
    ) {
        self.name = name
        self.roleDescription = roleDescription
        self.isSwitch = isSwitch
        self.isSwitchOn = isSwitchOn
        self.suggestedMode = suggestedMode
        self.currentValue = currentValue
    }
}

public struct DetectedSettingsElement: Equatable, Sendable {
    public let name: String
    public let roleDescription: String
    public let isSwitch: Bool
    public let isSwitchOn: Bool?
    public let suggestedMode: SettingsControlLockMode
    public let currentValue: String?
    public let appName: String
    public let alternativeCandidates: [DetectedElementCandidate]

    public init(
        name: String,
        roleDescription: String,
        isSwitch: Bool,
        isSwitchOn: Bool?,
        suggestedMode: SettingsControlLockMode,
        currentValue: String? = nil,
        appName: String = "System Settings",
        alternativeCandidates: [DetectedElementCandidate] = []
    ) {
        self.name = name
        self.roleDescription = roleDescription
        self.isSwitch = isSwitch
        self.isSwitchOn = isSwitchOn
        self.suggestedMode = suggestedMode
        self.currentValue = currentValue
        self.appName = appName
        self.alternativeCandidates = alternativeCandidates
    }
}

public struct DiscoveredScreenTimeControl: Identifiable, Equatable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let roleDescription: String
    public let isSwitch: Bool
    public let isSwitchOn: Bool?
    public let currentValue: String?
    public let suggestedMode: SettingsControlLockMode
    public let suggestedLockedValue: String?
    public let isRecommended: Bool
    public let recommendationReason: String?
    public let encodedRule: String

    public init(
        id: String,
        title: String,
        roleDescription: String,
        isSwitch: Bool,
        isSwitchOn: Bool?,
        currentValue: String?,
        suggestedMode: SettingsControlLockMode,
        suggestedLockedValue: String?,
        isRecommended: Bool,
        recommendationReason: String?,
        encodedRule: String
    ) {
        self.id = id
        self.title = title
        self.roleDescription = roleDescription
        self.isSwitch = isSwitch
        self.isSwitchOn = isSwitchOn
        self.currentValue = currentValue
        self.suggestedMode = suggestedMode
        self.suggestedLockedValue = suggestedLockedValue
        self.isRecommended = isRecommended
        self.recommendationReason = recommendationReason
        self.encodedRule = encodedRule
    }
}

public enum ContentKeywordScanner {
    @MainActor private static var lastTamperControlTrigger: (timestamp: Date, reason: String)?
    @MainActor private static var lastLegitimatePermissionInteraction: (timestamp: Date, headerSignature: String)?
    @MainActor private static var cachedSettingsAppexPIDs: (timestamp: Date, pids: [pid_t])?
    @MainActor private static var lastControlEnforcePressAt: [String: Date] = [:]
    private static let exemptBundleIDs: Set<String> = [
        "com.apple.finder",
        "com.apple.systempreferences",
        "com.blockerlab.coreguard",
        "com.blockerlab.coreguard.app",
    ]

    /// Developer editors and terminals exempted by default from window-text keyword kills
    /// so inspecting logs, diffs, or blocklists never terminates an IDE/terminal.
    private static let defaultDeveloperToolExemptBundleIDs: Set<String> = [
        "com.apple.dt.xcode",
        "com.apple.terminal",
        "com.googlecode.iterm2",
        "dev.warp.warp-stable",
        "com.mitchellh.ghostty",
        "org.alacritty",
        "net.kovidgoyal.kitty",
        "dev.zed.zed",
        "com.jetbrains.intellij",
        "com.jetbrains.pycharm",
        "com.jetbrains.webstorm",
        "com.jetbrains.goland",
        "com.jetbrains.clion",
    ]

    /// Developer IDEs that bundle an embedded Chromium browser: code editor / terminal text stays
    /// exempt from keyword kills, while public HTTP(S) `AXWebArea` browser views are still scanned.
    internal static let developerIDEsWithEmbeddedBrowserBundleIDs: Set<String> = [
        "com.google.antigravity",
        "com.microsoft.vscode",
        "com.microsoft.vscodeinsiders",
        "com.todesktop.230313mzl4w4u92",
    ]

    internal static func shouldScanEmbeddedBrowserWebArea(
        bundleIdentifier: String?,
        webAreaURL: String?
    ) -> Bool {
        guard let bid = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              developerIDEsWithEmbeddedBrowserBundleIDs.contains(bid)
        else {
            return false
        }
        guard let raw = webAreaURL?.trimmingCharacters(in: .whitespacesAndNewlines),
              let comps = URLComponents(string: raw),
              let scheme = comps.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = comps.host?.lowercased(),
              !host.isEmpty
        else {
            return false
        }
        if host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]" || host.hasSuffix(".local") {
            return false
        }
        return true
    }

    /// Returns true for CoreVeto's own extension UI pages (`blocked.html`, `options.html`, `popup.html`)
    /// and safe browser extension/settings management pages so the AX scanner never self-flees or kills
    /// the browser over its own block screen or keyword chips. Never exempts escape routes like `flags`/`inspect`.
    public static func isCoreVetoOrSafeBrowserUIURL(_ rawURL: String?) -> Bool {
        guard let lower = rawURL?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !lower.isEmpty
        else { return false }

        if lower.hasPrefix("chrome-extension://")
            || lower.hasPrefix("moz-extension://")
            || lower.hasPrefix("extension://")
        {
            let rest = lower.split(separator: ":", maxSplits: 1).dropFirst().first.map(String.init) ?? ""
            let withoutSlashes = rest.hasPrefix("//") ? String(rest.dropFirst(2)) : rest
            let host = withoutSlashes.split(separator: "/", maxSplits: 1).first.map(String.init) ?? ""
            let knownIDs: Set<String> = [
                BrowserExtensionParser.coreVetoChromeExtensionID.lowercased(),
                BrowserExtensionParser.coreVetoEdgeExtensionID.lowercased(),
                BrowserExtensionParser.coreVetoFirefoxExtensionID.lowercased(),
            ]
            if knownIDs.contains(host) {
                return true
            }
            let pathAndQuery = withoutSlashes.split(separator: "/", maxSplits: 1).dropFirst().first.map(String.init) ?? ""
            let pathOnly = pathAndQuery.split(separator: "?", maxSplits: 1).first.map(String.init) ?? pathAndQuery
            if pathOnly == "blocked.html" || pathOnly == "options.html" || pathOnly == "popup.html" {
                return true
            }
            return false
        }

        let safePrefixes = [
            "edge://extensions",
            "chrome://extensions",
            "brave://extensions",
            "edge://settings",
            "chrome://settings",
            "brave://settings",
            "about:addons",
            "about:preferences",
        ]
        return safePrefixes.contains { prefix in
            lower == prefix
                || lower.hasPrefix(prefix + "/")
                || lower.hasPrefix(prefix + "?")
                || lower.hasPrefix(prefix + "#")
        }
    }

    private static var isRunningUnderUnitTests: Bool {
        guard Bundle.main.bundleURL.pathExtension != "app" else { return false }
        let env = ProcessInfo.processInfo.environment
        let procName = ProcessInfo.processInfo.processName
        return env["XCTestConfigurationFilePath"] != nil
            || procName == "swiftpm-testing-helper"
            || procName == "xctest"
    }

    public static func isAccessibilityGranted() -> Bool {
        if isRunningUnderUnitTests {
            return false
        }
        return AXIsProcessTrusted()
    }

    /// Prompts macOS to register `CoreGuard` in System Settings -> Privacy & Security -> Accessibility
    /// (without blocking) and opens the Accessibility pane directly.
    @MainActor
    public static func promptAccessibilityRegistration() {
        if isRunningUnderUnitTests {
            return
        }
        let options = ["AXTrustedCheckOptionPrompt": true] as CFDictionary
        _ = AXIsProcessTrustedWithOptions(options)
    }

    @MainActor
    public static func openAccessibilitySettings() {
        promptAccessibilityRegistration()
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(url)
        }
    }

    public static func findMatchingKeyword(
        in texts: [String],
        keywords: Set<String>,
        ignoredKeywords: Set<String> = [],
        allowedWebPatterns: Set<String> = [],
        allowlistExemptsKeywords: Bool = true
    ) -> String? {
        KeywordMatcher.findMatch(
            in: texts,
            blockedKeywords: keywords,
            ignoredKeywords: ignoredKeywords,
            allowedWebPatterns: allowedWebPatterns,
            allowlistExemptsKeywords: allowlistExemptsKeywords
        )
    }

    public static func matchingSensitiveSettingsPane(
        inWindowTitle title: String,
        axIdentifier: String? = nil,
        axDocument: String? = nil,
        allowProfilesPane: Bool,
        allowPrivacyPermissionsPanes: Bool = false,
        allowAccessibilityPane: Bool = false,
        blockedSettingsItems: Set<String> = ShieldProtectionPolicy.defaultBlockedSettingsItems
    ) -> String? {
        let lowerTitle = title.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lowerID = (axIdentifier ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lowerDoc = (axDocument ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let blocked = Set(
            blockedSettingsItems
                .compactMap(ShieldProtectionPolicy.parseSettingsRule)
                .filter { $0.mode == .block }
                .map(\.target)
        )

        let blockAXWholePane = blocked.contains("accessibility") || blocked.contains("privacy & security")
        if lowerID.contains("privacy_accessibility")
            || lowerDoc.contains("privacy_accessibility")
            || lowerTitle == "accessibility"
            || lowerTitle.contains("accessibility")
        {
            return (blockAXWholePane && !allowAccessibilityPane) ? "Privacy & Security (Accessibility)" : nil
        }

        let blockPrivacyWholePane = blocked.contains("privacy & security")
            || blocked.contains("full disk access")
            || blocked.contains("app management")
        if lowerID.contains("privacy_allfiles")
            || lowerDoc.contains("privacy_allfiles")
            || lowerTitle == "full disk access"
            || lowerTitle.contains("full disk access")
        {
            return (blockPrivacyWholePane && !allowPrivacyPermissionsPanes) ? "Privacy & Security (Full Disk Access)" : nil
        }
        if lowerID.contains("privacy_appbundles")
            || lowerDoc.contains("privacy_appbundles")
            || lowerTitle == "app management"
            || lowerTitle.contains("app management")
        {
            return (blockPrivacyWholePane && !allowPrivacyPermissionsPanes) ? "Privacy & Security (App Management)" : nil
        }
        if lowerID.contains("privacy_automation")
            || lowerDoc.contains("privacy_automation")
            || lowerTitle == "automation"
            || lowerID.contains("privacy_devtools")
            || lowerDoc.contains("privacy_devtools")
            || lowerTitle == "developer tools"
        {
            return (blockPrivacyWholePane && !allowPrivacyPermissionsPanes) ? "Privacy & Security (Automation / Developer Tools)" : nil
        }
        if lowerID.contains("privacysecurity")
            || lowerID.contains("com.apple.preference.security")
            || lowerDoc.contains("privacysecurity")
            || lowerDoc.contains("com.apple.preference.security")
            || lowerTitle == "privacy & security"
            || lowerTitle.contains("privacy & security")
        {
            return (blockPrivacyWholePane && !allowPrivacyPermissionsPanes) ? "Privacy & Security" : nil
        }

        if blocked.contains("date & time"),
           lowerID.contains("com.apple.date-time-settings.extension")
            || lowerDoc.contains("com.apple.date-time-settings.extension")
            || lowerTitle == "date & time" || lowerTitle.contains("date & time")
        {
            return "Date & Time"
        }
        if blocked.contains("users & groups"),
           lowerID.contains("com.apple.users-groups-settings.extension")
            || lowerDoc.contains("com.apple.users-groups-settings.extension")
            || lowerTitle == "users & groups" || lowerTitle.contains("users & groups")
        {
            return "Users & Groups"
        }
        if blocked.contains("login items & extensions") || blocked.contains("login items"),
           lowerID.contains("com.apple.loginitems-settings.extension")
            || lowerID.contains("com.apple.login-items-settings")
            || lowerDoc.contains("com.apple.loginitems-settings.extension")
            || lowerDoc.contains("com.apple.login-items-settings")
            || lowerTitle == "login items"
            || lowerTitle.contains("login items")
            || lowerTitle.contains("background items")
        {
            return "Login Items & Extensions"
        }
        if blocked.contains("startup disk"),
           lowerID.contains("com.apple.startup-disk-settings.extension")
            || lowerDoc.contains("com.apple.startup-disk-settings.extension")
            || lowerTitle == "startup disk" || lowerTitle.contains("startup disk")
        {
            return "Startup Disk"
        }
        if blocked.contains("vpn"),
           lowerID.contains("com.apple.vpn-settings.extension")
            || lowerID.contains("com.apple.networkextensionsettingsui.nesettingsuiextension")
            || lowerDoc.contains("com.apple.vpn-settings.extension")
            || lowerDoc.contains("com.apple.networkextensionsettingsui.nesettingsuiextension")
            || lowerTitle == "vpn"
        {
            return "VPN"
        }
        if blocked.contains("sharing"),
           lowerID.contains("com.apple.sharing-settings.extension")
            || lowerDoc.contains("com.apple.sharing-settings.extension")
            || lowerTitle == "sharing"
        {
            return "Sharing"
        }
        if !allowProfilesPane,
           blocked.contains("device management / profiles")
            || blocked.contains("profiles")
            || blocked.contains("device management"),
           lowerID.contains("com.apple.profiles-settings.extension")
            || lowerDoc.contains("com.apple.profiles-settings.extension")
            || lowerTitle == "profiles" || lowerTitle == "device management"
            || lowerTitle.hasPrefix("device management") || lowerTitle.hasPrefix("profiles")
        {
            return "Device Management / Profiles"
        }

        if blocked.contains("touch id & password"),
           lowerID.contains("touch-id") || lowerTitle == "touch id & password" || lowerTitle.contains("touch id & password")
        {
            return "Touch ID & Password"
        }
        if blocked.contains("screen time"),
           lowerID.contains("screen-time") || lowerID.contains("screentime") || lowerTitle == "screen time" || lowerTitle.contains("screen time")
        {
            return "Screen Time"
        }
        if blocked.contains("firewall"),
           lowerID.contains("firewall") || lowerTitle == "firewall"
        {
            return "Firewall"
        }

        let standardPaneKeys: Set<String> = [
            "accessibility",
            "privacy & security",
            "full disk access",
            "app management",
            "date & time",
            "users & groups",
            "login items & extensions",
            "login items",
            "startup disk",
            "vpn",
            "sharing",
            "device management / profiles",
            "profiles",
            "device management",
            "touch id & password",
            "screen time",
            "firewall",
        ]
        for customItem in blocked.sorted() where !standardPaneKeys.contains(customItem) && customItem.count >= 3 {
            if customItem == "apple account sign out" {
                continue
            }
            if let parsed = ShieldProtectionPolicy.parseSettingsRule(customItem), parsed.mode != .block {
                continue
            }
            let terms = ShieldProtectionPolicy.settingsRuleMatchTerms(forTarget: customItem)
                .map(ShieldProtectionPolicy.normalizeMatchText)
                .filter { !$0.isEmpty }
            let normTitle = ShieldProtectionPolicy.normalizeMatchText(lowerTitle)
            let normID = ShieldProtectionPolicy.normalizeMatchText(lowerID)
            let normDoc = ShieldProtectionPolicy.normalizeMatchText(lowerDoc)
            if terms.contains(where: { term in
                normTitle == term
                    || normTitle.contains(term)
                    || normID.contains(term)
                    || normDoc.contains(term)
            }) {
                return customItem
            }
        }
        return nil
    }

    @MainActor
    public static func scanSensitiveSettingsPanes(
        allowProfilesPane: Bool,
        allowPrivacyPermissionsPanes: Bool = false,
        allowAccessibilityPane: Bool = false,
        blockedSettingsItems: Set<String> = ShieldProtectionPolicy.defaultBlockedSettingsItems,
        allowAuthPopups: Bool = false,
        preloadedHeaderCandidates: [String]? = nil
    ) -> SettingsPaneTamperMatch? {
        guard isAccessibilityGranted(),
              let settingsApp = runningSystemSettingsApp()
        else {
            return nil
        }

        let pid = settingsApp.processIdentifier
        let axApp = AXUIElementCreateApplication(pid)
        let windowsToCheck = allSettingsWindows(for: axApp)
        let normalizedBlocked = Set(blockedSettingsItems.map(ShieldProtectionPolicy.normalizeSettingsItem).filter { !$0.isEmpty })

        for window in windowsToCheck {
            var titleRef: CFTypeRef?
            var idRef: CFTypeRef?
            var docRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(window, kAXTitleAttribute as CFString, &titleRef)
            _ = AXUIElementCopyAttributeValue(window, kAXIdentifierAttribute as CFString, &idRef)
            _ = AXUIElementCopyAttributeValue(window, kAXDocumentAttribute as CFString, &docRef)

            let title = titleRef as? String ?? ""
            let axID = idRef as? String
            let axDoc = docRef as? String
            if let matchedPane = matchingSensitiveSettingsPane(
                inWindowTitle: title,
                axIdentifier: axID,
                axDocument: axDoc,
                allowProfilesPane: allowProfilesPane,
                allowPrivacyPermissionsPanes: allowPrivacyPermissionsPanes,
                allowAccessibilityPane: allowAccessibilityPane,
                blockedSettingsItems: blockedSettingsItems
            ) {
                return SettingsPaneTamperMatch(pid: pid, paneName: matchedPane)
            }

            let headerCandidates = (window == windowsToCheck.first ? preloadedHeaderCandidates : nil)
                ?? collectSettingsWindowHeaderCandidates(from: window)
            let (detailSampleRoots, appexRoots) = collectExtensionAndDetailRoots(for: window)
            let combinedExtensionRoots = detailSampleRoots + appexRoots
            let normalizedParsedRules = normalizedBlocked.compactMap(ShieldProtectionPolicy.parseSettingsRule)

            _ = detectSettingsAdminSheetTamper(
                in: window,
                axApp: axApp,
                additionalRoots: appexRoots + detailSampleRoots,
                headerCandidates: headerCandidates,
                blockedItems: normalizedBlocked,
                allowProfilesPane: allowProfilesPane,
                allowAuthPopups: allowAuthPopups
            )

            let winFrame = windowFrame(of: window)

            enforceVisibleLockedSwitches(
                roots: [window] + combinedExtensionRoots,
                windowFrame: winFrame,
                parsedRules: normalizedParsedRules
            )

            enforceVisibleLockedValues(
                roots: [window] + combinedExtensionRoots,
                windowFrame: winFrame,
                parsedRules: normalizedParsedRules
            )

            if let subPaneHit = detectOpenBlockedScreenTimeSubPane(
                roots: combinedExtensionRoots,
                headerCandidates: headerCandidates,
                mainWindow: window,
                appexWindows: appexRoots,
                blockedRules: normalizedParsedRules.filter { $0.mode == .block }
            ) {
                return SettingsPaneTamperMatch(pid: pid, paneName: subPaneHit)
            }

            if let surgicalHit = detectSurgicalControlTamper(
                in: window,
                axApp: axApp,
                pid: pid,
                blockedItems: normalizedBlocked,
                headerCandidates: headerCandidates,
                isSystemSettings: true,
                allowAccessibilityPane: allowAccessibilityPane
            ) {
                return SettingsPaneTamperMatch(pid: pid, paneName: surgicalHit)
            }

            for (index, header) in headerCandidates.enumerated() {
                if let matchedPane = matchingSensitiveSettingsPane(
                    inWindowTitle: header,
                    allowProfilesPane: allowProfilesPane,
                    allowPrivacyPermissionsPanes: allowPrivacyPermissionsPanes,
                    allowAccessibilityPane: allowAccessibilityPane,
                    blockedSettingsItems: blockedSettingsItems
                ) {
                    // If the match is a sub-page / sheet (more specific than the left-sidebar parent pane)
                    // and a Back / Done / Cancel button exists, press it first to exit the sub-page cleanly.
                    if index == 0 && headerCandidates.count > 1 {
                        if pressBackOrDismissButton(inWindow: window) {
                            return nil
                        }
                    }
                    return SettingsPaneTamperMatch(pid: pid, paneName: matchedPane)
                }
            }
        }
        return nil
    }

    /// Enforces custom switch locks (`lock_on:` / `lock_off:`) and custom blocked buttons/rows/sub-pages
    /// in whatever non-CoreGuard application is currently frontmost.
    public static func shouldExemptFromCustomElementGuard(bundleIdentifier: String?) -> Bool {
        let bid = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        return bid == "com.apple.systempreferences"
            || bid == "com.blockerlab.coreguard"
            || bid == "com.blockerlab.coreguard.app"
    }

    public static func shouldExemptFromCustomElementGuard(app: NSRunningApplication) -> Bool {
        if AppProcessTrustInspector.isVerifiedSelfOrCompanionApp(app) {
            return true
        }
        return AppProcessTrustInspector.isVerifiedAppleSystemApp(
            app,
            expectedSigningIdentifier: "com.apple.systempreferences"
        )
    }

    private static let ignoredLiveDiscoveryTitles: Set<String> = [
        "done", "cancel", "ok", "close", "help", "?",
        "customize", "customize...", "customize…",
        "back", "next", "continue", "skip", "edit",
        "options", "options...", "options…",
    ]

    private static let recommendedScreenTimeKeywords: [(tokens: [String], reason: String)] = [
        (["app & website activity", "app and website activity"], "Core master switch governing Screen Time tracking & limits."),
        (["content & privacy", "content and privacy"], "Master switch required for adult web filtering and preference locks."),
        (["web content", "limit adult"], "Restricts adult websites in Safari and WebKit browsers."),
        (["downtime"], "Prevents disabling or modifying Screen Time Downtime schedules."),
        (["app limits"], "Prevents removing per-app daily time limits."),
        (["always allowed"], "Prevents adding restricted apps to Always Allowed."),
        (["communication safety"], "Keeps Apple Communication Safety filtering turned ON."),
        (["communication limits"], "Locks allowed communication contacts during limits."),
        (["screen distance"], "Locks screen-distance health reminders ON."),
    ]

    public static func classifyDiscoveredScreenTimeControl(
        title rawTitle: String,
        role: String,
        subrole: String,
        isSwitchOn: Bool? = nil,
        currentValue: String? = nil
    ) -> DiscoveredScreenTimeControl? {
        let trimmed = rawTitle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2 else { return nil }
        let normalized = ShieldProtectionPolicy.normalizeSettingsTarget(trimmed)
        guard !normalized.isEmpty, !ignoredLiveDiscoveryTitles.contains(normalized) else {
            return nil
        }

        let roleDescription: String
        let isSwitch: Bool
        let suggestedMode: SettingsControlLockMode
        let suggestedLockedValue: String?

        if role == "AXCheckBox" || subrole == "AXSwitch" {
            roleDescription = "Switch"
            isSwitch = true
            suggestedMode = .lockOn
            suggestedLockedValue = nil
        } else if role == "AXPopUpButton" || role == "AXMenuButton" || role == "AXRadioButton" {
            roleDescription = "Option"
            isSwitch = false
            if normalized.contains("web content") || normalized.contains("adult") {
                suggestedMode = .lockValue
                suggestedLockedValue = "limit adult websites"
            } else if let cleanValue = currentValue?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !cleanValue.isEmpty
            {
                suggestedMode = .lockValue
                suggestedLockedValue = cleanValue.lowercased()
            } else {
                suggestedMode = .block
                suggestedLockedValue = nil
            }
        } else if role == "AXButton" || role == "AXDisclosureTriangle" {
            roleDescription = "Control / Sub-Pane"
            isSwitch = false
            suggestedMode = .block
            suggestedLockedValue = nil
        } else {
            return nil
        }

        let encoded = ShieldProtectionPolicy.encodeSettingsRule(
            target: normalized,
            mode: suggestedMode,
            lockedValue: suggestedLockedValue
        )
        guard !encoded.isEmpty else { return nil }

        let matchedRec = recommendedScreenTimeKeywords.first { entry in
            entry.tokens.contains { normalized.contains($0) }
        }

        return DiscoveredScreenTimeControl(
            id: encoded,
            title: trimmed,
            roleDescription: roleDescription,
            isSwitch: isSwitch,
            isSwitchOn: isSwitch ? isSwitchOn : nil,
            currentValue: currentValue,
            suggestedMode: suggestedMode,
            suggestedLockedValue: suggestedLockedValue,
            isRecommended: matchedRec != nil,
            recommendationReason: matchedRec?.reason,
            encodedRule: encoded
        )
    }

    @MainActor
    public static func scanOpenScreenTimeControls() -> [DiscoveredScreenTimeControl] {
        guard isAccessibilityGranted(),
              let settingsApp = runningSystemSettingsApp()
        else {
            return []
        }

        let axApp = AXUIElementCreateApplication(settingsApp.processIdentifier)
        let windows = allSettingsWindows(for: axApp)
        guard !windows.isEmpty else { return [] }

        var discoveredByID: [String: DiscoveredScreenTimeControl] = [:]
        var seenTargets = Set<String>()

        for window in windows {
            let frame = windowFrame(of: window)
            let (detailSampleRoots, appexRoots) = collectExtensionAndDetailRoots(for: window)
            let roots = appexRoots.isEmpty
                ? (detailSampleRoots + [window])
                : (appexRoots + detailSampleRoots + [window])

            var queue: [(element: AXUIElement, depth: Int)] = roots.map { ($0, 0) }
            var visited: [AXUIElement] = []
            var visitedCount = 0

            while !queue.isEmpty && visitedCount < 450 {
                let (elem, depth) = queue.removeFirst()
                if visited.contains(where: { CFEqual($0, elem) }) {
                    continue
                }
                visited.append(elem)
                visitedCount += 1

                let (role, subrole) = axRoleAndSubrole(of: elem)
                let isInteractiveControl = role == "AXCheckBox"
                    || subrole == "AXSwitch"
                    || role == "AXPopUpButton"
                    || role == "AXMenuButton"
                    || role == "AXRadioButton"
                    || role == "AXButton"
                    || role == "AXDisclosureTriangle"

                if isInteractiveControl,
                   isAXElementEnabled(elem),
                   isAXElementVisible(elem, within: frame)
                {
                    let labels = collectControlAndRowLabels(for: elem, maxHops: 4)
                    if let bestLabel = labels.first(where: { label in
                        isMeaningfulControlLabel(label)
                            && label.caseInsensitiveCompare("Screen Time") != .orderedSame
                            && !ignoredLiveDiscoveryTitles.contains(ShieldProtectionPolicy.normalizeSettingsTarget(label))
                    }) {
                        let toggleState: Bool? = (role == "AXCheckBox" || subrole == "AXSwitch")
                            ? isAXToggleOn(elem)
                            : nil
                        let rawVal = readAXControlValue(of: elem)
                        if let control = classifyDiscoveredScreenTimeControl(
                            title: bestLabel,
                            role: role,
                            subrole: subrole,
                            isSwitchOn: toggleState,
                            currentValue: rawVal
                        ) {
                            let targetKey = ShieldProtectionPolicy.normalizeSettingsTarget(control.title)
                            if seenTargets.insert(targetKey).inserted {
                                discoveredByID[control.id] = control
                            }
                        }
                    }
                }

                if depth < 10 {
                    for child in axVisibleOrDirectChildren(of: elem, maxCount: 40) {
                        queue.append((child, depth + 1))
                    }
                }
            }
        }

        return discoveredByID.values.sorted { lhs, rhs in
            if lhs.isRecommended != rhs.isRecommended {
                return lhs.isRecommended && !rhs.isRecommended
            }
            return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
        }
    }

    /// Scans UI elements of non-System-Settings frontmost apps so custom `.block`, `.lockOn`, and `.lockOff`
    /// Element Picker rules enforce reliably inside any app window, not just System Settings.
    @MainActor
    public static func scanFrontmostAppCustomElements(
        blockedSettingsItems: Set<String>
    ) {
        let hasCustomNonSettingsRule = blockedSettingsItems.contains { raw in
            guard let parsed = ShieldProtectionPolicy.parseSettingsRule(raw) else { return false }
            return parsed.target.count >= 3 && !ShieldProtectionPolicy.systemSettingsOnlyTargets.contains(parsed.target)
        }
        guard hasCustomNonSettingsRule,
              isAccessibilityGranted(),
              let frontApp = NSWorkspace.shared.frontmostApplication
        else {
            return
        }
        let selfPID = ProcessInfo.processInfo.processIdentifier
        let pid = frontApp.processIdentifier
        guard pid > 1, pid != selfPID else { return }
        if shouldExemptFromCustomElementGuard(app: frontApp) {
            return
        }

        let normalizedBlocked = Set(blockedSettingsItems.map(ShieldProtectionPolicy.normalizeSettingsItem).filter { !$0.isEmpty })
        let axApp = AXUIElementCreateApplication(pid)
        let firstWindow = allSettingsWindows(for: axApp).first
        _ = detectSurgicalControlTamper(
            in: firstWindow,
            axApp: axApp,
            pid: pid,
            blockedItems: normalizedBlocked,
            headerCandidates: [],
            isSystemSettings: false
        )
    }

    @MainActor
    public static func detectCurrentSettingsItemName() -> String? {
        if let elem = detectHoveredOrFocusedSettingsElement() {
            return elem.name
        }
        guard isAccessibilityGranted(),
              let settingsApp = runningSystemSettingsApp()
        else {
            return nil
        }

        let axApp = AXUIElementCreateApplication(settingsApp.processIdentifier)
        let windows = allSettingsWindows(for: axApp)
        if let firstWin = windows.first {
            let headers = collectSettingsWindowHeaderCandidates(from: firstWin)
            if let meaningful = headers.first(where: {
                let lower = $0.lowercased()
                return lower != "system settings" && lower != "system preferences"
            }) {
                return meaningful
            }
            var titleRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(firstWin, kAXTitleAttribute as CFString, &titleRef) == .success,
               let t = (titleRef as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
               !t.isEmpty
            {
                return t
            }
        }
        return nil
    }

    /// Inspects the element currently hovered by the mouse cursor (or focused/active sub-pane) across
    /// System Settings (including out-of-process ExtensionKit `.appex` sub-panes like Screen Time -> Communication Limits)
    /// and any frontmost macOS app, returning the most specific element plus all candidate hierarchy layers.
    @MainActor
    public static func detectHoveredOrFocusedSettingsElement() -> DetectedSettingsElement? {
        guard isAccessibilityGranted() else {
            return nil
        }

        var candidates: [DetectedElementCandidate] = []
        var seenCandidateIDs = Set<String>()
        func addCandidate(
            name: String,
            roleDescription: String,
            isSwitch: Bool,
            isSwitchOn: Bool?,
            suggestedMode: SettingsControlLockMode,
            currentValue: String? = nil
        ) {
            let cleaned = name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard isMeaningfulControlLabel(cleaned) else { return }
            let cleanedVal = currentValue?.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalizedVal = (cleanedVal?.isEmpty == false && isMeaningfulControlLabel(cleanedVal!)) ? cleanedVal : nil
            let candidate = DetectedElementCandidate(
                name: cleaned,
                roleDescription: roleDescription,
                isSwitch: isSwitch,
                isSwitchOn: isSwitchOn,
                suggestedMode: suggestedMode,
                currentValue: normalizedVal
            )
            if seenCandidateIDs.insert(candidate.id).inserted {
                candidates.append(candidate)
            }
        }

        var resolvedAppName = "System Settings"
        var inspectSeeds: [AXUIElement] = []

        if let hovered = hoveredSystemWideAXElement() {
            inspectSeeds.append(hovered.element)
            resolvedAppName = appDisplayName(forPID: hovered.pid)
        }

        let systemWide = AXUIElementCreateSystemWide()
        var sysFocusedRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(systemWide, kAXFocusedUIElementAttribute as CFString, &sysFocusedRef) == .success,
           let sysFocused = sysFocusedRef
        {
            let focusedAX = (sysFocused as! AXUIElement)
            var focusedPID: pid_t = 0
            if AXUIElementGetPid(focusedAX, &focusedPID) == .success,
               focusedPID != ProcessInfo.processInfo.processIdentifier
            {
                if !inspectSeeds.contains(where: { CFEqual($0, focusedAX) }) {
                    inspectSeeds.append(focusedAX)
                }
            }
        }

        if let settingsApp = runningSystemSettingsApp() {
            let axSettings = AXUIElementCreateApplication(settingsApp.processIdentifier)
            var focusedRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(axSettings, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
               let focused = focusedRef
            {
                let focusedAX = (focused as! AXUIElement)
                if !inspectSeeds.contains(where: { CFEqual($0, focusedAX) }) {
                    inspectSeeds.append(focusedAX)
                }
            }
        }

        for seed in inspectSeeds {
            let chain = ancestorChain(from: seed, maxHops: 9)
            let directSeedTexts = extractCleanLabels(from: seed, maxNodes: 6, maxDepth: 2)
            var rowTexts: [String] = []
            var rowContainer: AXUIElement?
            for ancestor in chain {
                let (role, _) = axRoleAndSubrole(of: ancestor)
                if (role == "AXRow" || role == "AXCell" || role == "AXGroup"),
                   isRowOrControlSized(ancestor)
                {
                    if rowContainer == nil {
                        rowContainer = ancestor
                    }
                    let texts = extractCleanLabels(from: ancestor, maxNodes: 14, maxDepth: 3)
                    for t in texts where !rowTexts.contains(t) {
                        rowTexts.append(t)
                    }
                    if !rowTexts.isEmpty {
                        break
                    }
                }
            }

            // 1. Check if the hovered element or its row-sized container has a toggle switch
            let switchElem = chain.first(where: {
                let (role, subrole) = axRoleAndSubrole(of: $0)
                return role == "AXCheckBox" || subrole == "AXSwitch"
            }) ?? rowContainer.flatMap { findSwitchInSubtree(of: $0) }

            if let switchElem {
                let isOn = isAXToggleOn(switchElem)
                let combinedLabels = collectControlAndRowLabels(for: switchElem)
                    + directSeedTexts
                    + rowTexts
                if let label = combinedLabels.first {
                    addCandidate(
                        name: label,
                        roleDescription: isOn ? "Switch (Currently ON)" : "Switch (Currently OFF)",
                        isSwitch: true,
                        isSwitchOn: isOn,
                        suggestedMode: isOn ? .lockOn : .lockOff
                    )
                }
            }

            // 2. Check for pop-up menu, radio button, button, tab, menu item, or link
            if let btnElem = chain.first(where: {
                let role = axRoleAndSubrole(of: $0).role
                return role == "AXPopUpButton"
                    || role == "AXMenuButton"
                    || role == "AXRadioButton"
                    || role == "AXButton"
                    || role == "AXTab"
                    || role == "AXMenuItem"
                    || role == "AXLink"
                    || role == "AXDisclosureTriangle"
            }) {
                let role = axRoleAndSubrole(of: btnElem).role
                if role == "AXPopUpButton" || role == "AXMenuButton" {
                    let currentVal = readAXControlValue(of: btnElem)
                    let rowLabels = (collectControlAndRowLabels(for: btnElem) + rowTexts).filter {
                        guard let currentVal else { return true }
                        return $0.lowercased() != currentVal.lowercased()
                    }
                    if let settingName = rowLabels.first ?? directSeedTexts.first {
                        addCandidate(
                            name: settingName,
                            roleDescription: currentVal.map { "Option Picker (Value: \($0))" } ?? "Option Picker",
                            isSwitch: false,
                            isSwitchOn: nil,
                            suggestedMode: currentVal != nil ? .lockValue : .block,
                            currentValue: currentVal
                        )
                    }
                } else if role == "AXRadioButton" {
                    let optionLabel = directAXStrings(from: btnElem).first
                    let settingLabels = (collectControlAndRowLabels(for: btnElem) + rowTexts).filter {
                        guard let optionLabel else { return true }
                        return $0.lowercased() != optionLabel.lowercased()
                    }
                    if let optionLabel, let settingName = settingLabels.first {
                        addCandidate(
                            name: settingName,
                            roleDescription: "Radio Option (Value: \(optionLabel))",
                            isSwitch: false,
                            isSwitchOn: nil,
                            suggestedMode: .lockValue,
                            currentValue: optionLabel
                        )
                    }
                }

                let btnLabels = (extractCleanLabels(from: btnElem, maxNodes: 8, maxDepth: 2) + directSeedTexts + rowTexts)
                if let label = btnLabels.first {
                    addCandidate(
                        name: label,
                        roleDescription: "Button / Control",
                        isSwitch: false,
                        isSwitchOn: nil,
                        suggestedMode: .block
                    )
                }
            }

            // 3. Direct hovered text or navigation row
            if let primaryLabel = (directSeedTexts + rowTexts).first {
                addCandidate(
                    name: primaryLabel,
                    roleDescription: "Row / Sub-Pane Item",
                    isSwitch: false,
                    isSwitchOn: nil,
                    suggestedMode: .block
                )
            }
        }

        // 4. Also collect active sub-pane headings & parent pane headers from System Settings (including .appex sub-panes)
        if let settingsApp = runningSystemSettingsApp() {
            let axSettings = AXUIElementCreateApplication(settingsApp.processIdentifier)
            var collectedHeaders: [String] = []
            if let firstWin = allSettingsWindows(for: axSettings).first {
                collectedHeaders.append(contentsOf: collectSettingsWindowHeaderCandidates(from: firstWin))
            }
            for appex in runningSettingsExtensionAXApps() {
                for appexWin in allSettingsWindows(for: appex.element) {
                    for h in collectSettingsWindowHeaderCandidates(from: appexWin) where !collectedHeaders.contains(h) {
                        collectedHeaders.append(h)
                    }
                }
            }
            let headers = collectedHeaders.filter {
                let lower = $0.lowercased()
                return lower != "system settings" && lower != "system preferences"
            }
            for (idx, header) in headers.enumerated() {
                addCandidate(
                    name: header,
                    roleDescription: (idx == 0 && headers.count > 1) ? "Active Sub-Pane / Page" : "Settings Pane",
                    isSwitch: false,
                    isSwitchOn: nil,
                    suggestedMode: .block
                )
            }
        }

        guard let primary = candidates.first else {
            return nil
        }
        return DetectedSettingsElement(
            name: primary.name,
            roleDescription: primary.roleDescription,
            isSwitch: primary.isSwitch,
            isSwitchOn: primary.isSwitchOn,
            suggestedMode: primary.suggestedMode,
            currentValue: primary.currentValue,
            appName: resolvedAppName,
            alternativeCandidates: candidates
        )
    }

    @MainActor
    public static func cancelTamperSecurityAgentPopupIfNeeded(
        allowAuthPopups: Bool,
        allowProfilesPane: Bool = true,
        blockedSettingsItems: Set<String> = ShieldProtectionPolicy.defaultBlockedSettingsItems,
        outHeaderCandidates: inout [String]?
    ) -> String? {
        guard !allowAuthPopups, isAccessibilityGranted() else {
            return nil
        }
        guard let agentApp = NSWorkspace.shared.runningApplications.first(where: {
            $0.bundleIdentifier?.lowercased() == "com.apple.securityagent"
                || $0.localizedName?.lowercased() == "securityagent"
        }),
            agentApp.processIdentifier > 1
        else {
            return nil
        }

        let settingsApp = runningSystemSettingsApp()
        let axSettings = settingsApp.map { AXUIElementCreateApplication($0.processIdentifier) }
        var settingsHeaders: [String] = []
        if let axSettings, let firstWin = allSettingsWindows(for: axSettings).first {
            settingsHeaders = collectSettingsWindowHeaderCandidates(from: firstWin)
            outHeaderCandidates = settingsHeaders
        }
        let normalizedBlocked = Set(blockedSettingsItems.map(ShieldProtectionPolicy.normalizeSettingsItem).filter { !$0.isEmpty })

        guard isTamperAuthPopupTriggered(
            axSettingsApp: axSettings,
            headerCandidates: settingsHeaders,
            blockedItems: normalizedBlocked,
            allowProfilesPane: allowProfilesPane
        ) else {
            return nil
        }

        let axAgent = AXUIElementCreateApplication(agentApp.processIdentifier)
        for window in allSettingsWindows(for: axAgent) {
            if pressCancelButton(in: window) {
                lastTamperControlTrigger = nil
                return "SecurityAgent Admin Popup"
            }
        }
        return nil
    }

    @MainActor
    private static func runningSystemSettingsApp() -> NSRunningApplication? {
        NSWorkspace.shared.runningApplications.first {
            $0.processIdentifier > 1
                && AppProcessTrustInspector.isVerifiedAppleSystemApp(
                    $0,
                    expectedSigningIdentifier: "com.apple.systempreferences"
                )
        }
    }

    private static func allSettingsWindows(for axApp: AXUIElement) -> [AXUIElement] {
        var result: [AXUIElement] = []
        var focusedRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(axApp, kAXFocusedWindowAttribute as CFString, &focusedRef) == .success,
           let focused = focusedRef
        {
            result.append(focused as! AXUIElement)
        }
        var mainRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(axApp, kAXMainWindowAttribute as CFString, &mainRef) == .success,
           let main = mainRef
        {
            let mainAX = main as! AXUIElement
            if !result.contains(where: { CFEqual($0, mainAX) }) {
                result.append(mainAX)
            }
        }
        var windowsRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(axApp, kAXWindowsAttribute as CFString, &windowsRef) == .success,
           let windows = windowsRef as? [AXUIElement]
        {
            for win in windows.prefix(8) {
                if !result.contains(where: { CFEqual($0, win) }) {
                    result.append(win)
                }
            }
        }
        return result
    }

    @MainActor
    private static func hoveredSystemWideAXElement() -> (element: AXUIElement, pid: pid_t)? {
        let cgMainHeight = CGDisplayBounds(CGMainDisplayID()).height
        let primaryHeight = cgMainHeight > 0 ? cgMainHeight : (NSScreen.screens.first?.frame.height ?? 0)
        guard primaryHeight > 0 else {
            return nil
        }
        let mouse = NSEvent.mouseLocation
        let systemWide = AXUIElementCreateSystemWide()
        var elementRef: AXUIElement?
        guard AXUIElementCopyElementAtPosition(
            systemWide,
            Float(mouse.x),
            Float(primaryHeight - mouse.y),
            &elementRef
        ) == .success,
            let element = elementRef
        else {
            return nil
        }
        var elementPID: pid_t = 0
        guard AXUIElementGetPid(element, &elementPID) == .success,
              elementPID > 1,
              elementPID != ProcessInfo.processInfo.processIdentifier
        else {
            return nil
        }
        return (element, elementPID)
    }

    @MainActor
    private static func appDisplayName(forPID pid: pid_t) -> String {
        if let app = NSRunningApplication(processIdentifier: pid),
           let name = app.localizedName,
           !name.isEmpty
        {
            if app.bundleURL?.pathExtension.lowercased() == "appex",
               NSWorkspace.shared.frontmostApplication?.bundleIdentifier?.lowercased() == "com.apple.systempreferences"
            {
                return "System Settings"
            }
            return name
        }
        if NSWorkspace.shared.frontmostApplication?.bundleIdentifier?.lowercased() == "com.apple.systempreferences" {
            return "System Settings"
        }
        return NSWorkspace.shared.frontmostApplication?.localizedName ?? "System Settings"
    }

    private static func elementPosition(of element: AXUIElement) -> CGPoint? {
        var posRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, kAXPositionAttribute as CFString, &posRef) == .success,
              let val = posRef,
              CFGetTypeID(val) == AXValueGetTypeID()
        else {
            return nil
        }
        var pt = CGPoint.zero
        guard AXValueGetValue(val as! AXValue, .cgPoint, &pt) else {
            return nil
        }
        return pt
    }

    private static func elementSize(of element: AXUIElement) -> CGSize? {
        var sizeRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, kAXSizeAttribute as CFString, &sizeRef) == .success,
              let val = sizeRef,
              CFGetTypeID(val) == AXValueGetTypeID()
        else {
            return nil
        }
        var sz = CGSize.zero
        guard AXValueGetValue(val as! AXValue, .cgSize, &sz) else {
            return nil
        }
        return sz
    }

    private static func isRowOrControlSized(_ element: AXUIElement) -> Bool {
        let role = axRoleAndSubrole(of: element).role
        if role == "AXWindow"
            || role == "AXSheet"
            || role == "AXScrollArea"
            || role == "AXSplitGroup"
            || role == "AXOutline"
            || role == "AXTable"
            || role == "AXApplication"
        {
            return false
        }
        guard let sz = elementSize(of: element) else {
            return role == "AXRow" || role == "AXCell" || role == "AXGroup"
        }
        return sz.height > 2 && sz.height <= 160 && sz.width <= 1600
    }

    private static func matchesNormalizedTerms(
        _ rawCandidates: [String],
        terms normalizedTerms: [String]
    ) -> Bool {
        let candidates = rawCandidates
            .map(ShieldProtectionPolicy.normalizeMatchText)
            .filter { !$0.isEmpty }
        guard !candidates.isEmpty else { return false }
        return normalizedTerms.contains { term in
            guard term.count >= 3 else { return false }
            return candidates.contains { candidate in
                candidate == term || candidate.contains(term)
            }
        }
    }

    private static func readAXControlValue(of element: AXUIElement) -> String? {
        for attr in [kAXValueAttribute, kAXTitleAttribute] {
            var ref: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, attr as CFString, &ref) == .success,
               let raw = (ref as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
               !raw.isEmpty
            {
                return raw
            }
        }
        return nil
    }

    private static func windowFrame(of window: AXUIElement) -> CGRect? {
        guard let origin = elementPosition(of: window),
              let size = elementSize(of: window),
              size.width > 10,
              size.height > 10
        else {
            return nil
        }
        return CGRect(origin: origin, size: size)
    }

    private static func isAXElementEnabled(_ element: AXUIElement) -> Bool {
        var enabledRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, kAXEnabledAttribute as CFString, &enabledRef) == .success,
              let num = enabledRef as? NSNumber
        else {
            return true
        }
        return num.boolValue
    }

    private static func isAXElementVisible(_ element: AXUIElement, within frame: CGRect?) -> Bool {
        guard let pos = elementPosition(of: element),
              let sz = elementSize(of: element),
              sz.width > 1,
              sz.height > 1
        else {
            return false
        }
        guard let frame else {
            return true
        }
        let elemRect = CGRect(origin: pos, size: sz)
        return elemRect.intersects(frame.insetBy(dx: 0, dy: 4))
    }

    private static func axVisibleOrDirectChildren(of element: AXUIElement, maxCount: Int) -> [AXUIElement] {
        let role = axRoleAndSubrole(of: element).role
        if role == "AXOutline" || role == "AXTable" {
            var rowsRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, kAXVisibleRowsAttribute as CFString, &rowsRef) == .success,
               let rows = rowsRef as? [AXUIElement],
               !rows.isEmpty
            {
                return Array(rows.prefix(maxCount))
            }
        } else if role == "AXScrollArea" || role == "AXList" {
            var visRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, "AXVisibleChildren" as CFString, &visRef) == .success,
               let visible = visRef as? [AXUIElement],
               !visible.isEmpty
            {
                return Array(visible.prefix(maxCount))
            }
        }
        var childrenRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &childrenRef) == .success,
           let children = childrenRef as? [AXUIElement]
        {
            return Array(children.prefix(maxCount))
        }
        return []
    }

    private static func countInteractivePeerControls(
        in container: AXUIElement,
        maxNodes: Int = 20,
        maxDepth: Int = 3
    ) -> Int {
        var queue: [(element: AXUIElement, depth: Int)] = [(container, 0)]
        var visited = 0
        var count = 0
        while !queue.isEmpty && visited < maxNodes {
            let (elem, depth) = queue.removeFirst()
            visited += 1
            let (role, subrole) = axRoleAndSubrole(of: elem)
            if role == "AXCheckBox"
                || subrole == "AXSwitch"
                || role == "AXPopUpButton"
                || role == "AXMenuButton"
            {
                count += 1
                if count >= 2 {
                    return count
                }
            }
            guard depth < maxDepth else { continue }
            for child in axVisibleOrDirectChildren(of: elem, maxCount: 12) {
                queue.append((child, depth + 1))
            }
        }
        return count
    }

    private static func collectControlAndRowLabels(
        for element: AXUIElement,
        maxHops: Int = 4
    ) -> [String] {
        var labels = directAXStrings(from: element)
        var seen = Set(labels.map { $0.lowercased() })
        func appendUnique(_ texts: [String]) {
            for text in texts {
                let key = text.lowercased()
                if seen.insert(key).inserted {
                    labels.append(text)
                }
            }
        }

        var current = element
        for hop in 0 ..< maxHops {
            var parentRef: CFTypeRef?
            guard AXUIElementCopyAttributeValue(current, kAXParentAttribute as CFString, &parentRef) == .success,
                  let parentObj = parentRef
            else {
                break
            }
            let parentAX = parentObj as! AXUIElement
            if CFEqual(parentAX, current) {
                break
            }
            let role = axRoleAndSubrole(of: parentAX).role
            if role == "AXWindow" || role == "AXScrollArea" || role == "AXApplication" {
                break
            }
            if countInteractivePeerControls(in: parentAX) >= 2 {
                break
            }
            if isRowOrControlSized(parentAX) {
                appendUnique(extractCleanLabels(from: parentAX, maxNodes: 14, maxDepth: 3))
            } else if hop == 0 {
                // Capture adjacent static text labels in SwiftUI horizontal/vertical toggle stacks.
                var childrenRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(parentAX, kAXChildrenAttribute as CFString, &childrenRef) == .success,
                   let siblings = childrenRef as? [AXUIElement]
                {
                    for sibling in siblings.prefix(8) where axRoleAndSubrole(of: sibling).role == "AXStaticText" {
                        appendUnique(directAXStrings(from: sibling))
                    }
                }
            }
            current = parentAX
        }
        return labels
    }

    @MainActor
    private static func shouldPerformDebouncedControlAction(
        key: String,
        cooldown: TimeInterval
    ) -> Bool {
        let now = Date()
        if lastControlEnforcePressAt.count > 64 {
            lastControlEnforcePressAt = lastControlEnforcePressAt.filter { now.timeIntervalSince($0.value) <= 30 }
        }
        if let last = lastControlEnforcePressAt[key], now.timeIntervalSince(last) < cooldown {
            return false
        }
        lastControlEnforcePressAt[key] = now
        return true
    }

    private static func isMeaningfulControlLabel(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count >= 2 && s.count <= 90 else { return false }
        if s == "0" || s == "1" || s == "true" || s == "false" {
            return false
        }
        let lower = s.lowercased()
        if lower.hasPrefix("_ns:")
            || lower.hasPrefix("com.apple.")
            || lower.hasPrefix("ax")
            || lower == "system settings"
            || lower == "system preferences"
            || lower == "window"
            || lower == "group"
            || lower == "scroll area"
        {
            return false
        }
        return true
    }

    private static func extractCleanLabels(
        from root: AXUIElement,
        maxNodes: Int = 10,
        maxDepth: Int = 2
    ) -> [String] {
        var labels: [String] = []
        var seen = Set<String>()
        var queue: [(element: AXUIElement, depth: Int)] = [(root, 0)]
        var visited = 0

        while !queue.isEmpty && visited < maxNodes {
            let (elem, depth) = queue.removeFirst()
            visited += 1

            for attr in [kAXTitleAttribute, kAXValueAttribute, kAXDescriptionAttribute, kAXHelpAttribute] {
                var ref: CFTypeRef?
                if AXUIElementCopyAttributeValue(elem, attr as CFString, &ref) == .success,
                   let raw = (ref as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   isMeaningfulControlLabel(raw)
                {
                    let key = raw.lowercased()
                    if seen.insert(key).inserted {
                        labels.append(raw)
                    }
                }
            }

            guard depth < maxDepth else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(10) {
                    queue.append((child, depth + 1))
                }
            }
        }
        return labels
    }

    private static func findSwitchInSubtree(
        of container: AXUIElement,
        maxNodes: Int = 24,
        maxDepth: Int = 4
    ) -> AXUIElement? {
        var queue: [(element: AXUIElement, depth: Int)] = [(container, 0)]
        var visited = 0
        while !queue.isEmpty && visited < maxNodes {
            let (elem, depth) = queue.removeFirst()
            visited += 1
            let (role, subrole) = axRoleAndSubrole(of: elem)
            if role == "AXCheckBox" || subrole == "AXSwitch" {
                return elem
            }
            guard depth < maxDepth else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(10) {
                    queue.append((child, depth + 1))
                }
            }
        }
        return nil
    }

    /// Probes the right-hand detail area of a System Settings window via `AXUIElementCopyElementAtPosition`
    /// so out-of-process ExtensionKit `.appex` sub-panes (e.g. `ScreenTimePreferencesExtension.appex` showing
    /// "Communication Limits") are reachable even when not directly bridged via `kAXChildrenAttribute`.
    private static func detailPaneSampleRoots(forWindow window: AXUIElement) -> [AXUIElement] {
        guard let pos = elementPosition(of: window),
              let sz = elementSize(of: window),
              sz.width > 320,
              sz.height > 200
        else {
            return []
        }

        let systemWide = AXUIElementCreateSystemWide()
        let selfPID = ProcessInfo.processInfo.processIdentifier
        let probeOffsets: [CGFloat] = [56, 130, 220, 320, 440].filter { $0 < sz.height - 20 }
        let probePoints: [CGPoint] = probeOffsets.map { yOff in
            CGPoint(x: pos.x + sz.width * 0.65, y: pos.y + yOff)
        }

        var roots: [AXUIElement] = []
        for pt in probePoints {
            var hitRef: AXUIElement?
            guard AXUIElementCopyElementAtPosition(
                systemWide,
                Float(pt.x),
                Float(pt.y),
                &hitRef
            ) == .success,
                let hit = hitRef
            else {
                continue
            }
            var hitPID: pid_t = 0
            guard AXUIElementGetPid(hit, &hitPID) == .success,
                  hitPID > 1,
                  hitPID != selfPID
            else {
                continue
            }
            let chain = ancestorChain(from: hit, maxHops: 14)
            let nonAppChain = chain.filter {
                var p: pid_t = 0
                let samePID = AXUIElementGetPid($0, &p) == .success && p == hitPID
                return samePID && axRoleAndSubrole(of: $0).role != "AXApplication"
            }
            if let topContainer = nonAppChain.last ?? chain.last,
               !roots.contains(where: { CFEqual($0, topContainer) })
            {
                roots.append(topContainer)
            }
            if let sheetContainer = chain.first(where: { axRoleAndSubrole(of: $0).role == "AXSheet" }),
               !roots.contains(where: { CFEqual($0, sheetContainer) })
            {
                roots.insert(sheetContainer, at: 0)
            }
        }
        return roots
    }

    private static func pressBackOrDismissButton(inWindow window: AXUIElement) -> Bool {
        let searchRoots = detailPaneSampleRoots(forWindow: window) + [window]
        let dismissTitles: Set<String> = ["done", "cancel", "back", "close"]
        for root in searchRoots {
            var queue: [(element: AXUIElement, depth: Int)] = [(root, 0)]
            var visited = 0
            while !queue.isEmpty && visited < 45 {
                let (elem, depth) = queue.removeFirst()
                visited += 1
                if axRoleAndSubrole(of: elem).role == "AXButton" {
                    let strings = directAXStrings(from: elem).map {
                        $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    }
                    if strings.contains(where: { dismissTitles.contains($0) || $0 == "back" }) {
                        if AXUIElementPerformAction(elem, kAXPressAction as CFString) == .success {
                            return true
                        }
                    }
                }
                guard depth < 5 else { continue }
                var childrenRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
                   let children = childrenRef as? [AXUIElement]
                {
                    for child in children.prefix(16) {
                        queue.append((child, depth + 1))
                    }
                }
            }
        }
        return false
    }

    private static func directAXStrings(from element: AXUIElement) -> [String] {
        var strings: [String] = []
        for attr in [kAXTitleAttribute, kAXValueAttribute, kAXDescriptionAttribute, kAXHelpAttribute, kAXIdentifierAttribute] {
            var ref: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, attr as CFString, &ref) == .success,
               let raw = (ref as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
               !raw.isEmpty
            {
                strings.append(raw)
            }
        }
        var titleUIRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXTitleUIElementAttribute as CFString, &titleUIRef) == .success,
           let titleUI = titleUIRef,
           CFGetTypeID(titleUI) == AXUIElementGetTypeID()
        {
            let titleAX = (titleUI as! AXUIElement)
            for attr in [kAXTitleAttribute, kAXValueAttribute, kAXDescriptionAttribute] {
                var ref: CFTypeRef?
                if AXUIElementCopyAttributeValue(titleAX, attr as CFString, &ref) == .success,
                   let raw = (ref as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !raw.isEmpty,
                   !strings.contains(raw)
                {
                    strings.append(raw)
                }
            }
        }
        return strings
    }

    private static func axRoleAndSubrole(of element: AXUIElement) -> (role: String, subrole: String) {
        var roleRef: CFTypeRef?
        var subRef: CFTypeRef?
        let role = (AXUIElementCopyAttributeValue(element, kAXRoleAttribute as CFString, &roleRef) == .success)
            ? (roleRef as? String ?? "")
            : ""
        let subrole = (AXUIElementCopyAttributeValue(element, kAXSubroleAttribute as CFString, &subRef) == .success)
            ? (subRef as? String ?? "")
            : ""
        return (role, subrole)
    }

    private static func isAXToggleOn(_ element: AXUIElement) -> Bool {
        var valRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, kAXValueAttribute as CFString, &valRef) == .success,
              let val = valRef
        else {
            return false
        }
        if let num = val as? NSNumber {
            return num.intValue != 0
        }
        if let str = val as? String {
            let lower = str.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return lower == "1" || lower == "true" || lower == "on" || lower == "yes"
        }
        return false
    }

    private static func isCoreGuardMentioned(in strings: [String]) -> Bool {
        strings.contains { raw in
            let lower = raw.lowercased()
            return lower.contains("coreveto")
                || lower.contains("coreguard")
                || lower.contains("com.blockerlab.coreguard")
                || lower.contains("blockerlab")
        }
    }

    private static func collectRowAncestorInfo(
        from chain: [AXUIElement],
        directSeedTexts: [String] = []
    ) -> (rowContainer: AXUIElement?, texts: [String]) {
        var texts = directSeedTexts
        var rowContainer: AXUIElement?
        for ancestor in chain {
            let role = axRoleAndSubrole(of: ancestor).role
            if (role == "AXRow" || role == "AXCell" || role == "AXGroup"),
               isRowOrControlSized(ancestor)
            {
                if rowContainer == nil || role == "AXRow" {
                    rowContainer = ancestor
                }
                let extracted = extractCleanLabels(from: ancestor, maxNodes: 40, maxDepth: 6)
                for t in extracted where !texts.contains(t) {
                    texts.append(t)
                }
                if isCoreGuardMentioned(in: texts) || role == "AXRow" {
                    break
                }
            }
        }
        return (rowContainer, texts)
    }

    private static func ancestorChain(from element: AXUIElement, maxHops: Int = 6) -> [AXUIElement] {
        var chain: [AXUIElement] = [element]
        var current = element
        for _ in 0 ..< maxHops {
            var parentRef: CFTypeRef?
            guard AXUIElementCopyAttributeValue(current, kAXParentAttribute as CFString, &parentRef) == .success,
                  let parent = parentRef
            else {
                break
            }
            let parentAX = (parent as! AXUIElement)
            if CFEqual(parentAX, current) {
                break
            }
            chain.append(parentAX)
            current = parentAX
        }
        return chain
    }

    private static func hasSelectedCoreGuardRow(in roots: [AXUIElement]) -> Bool {
        var queue: [(element: AXUIElement, depth: Int)] = roots.map { ($0, 0) }
        var visited = 0
        while !queue.isEmpty && visited < 320 {
            let (elem, depth) = queue.removeFirst()
            visited += 1
            let (role, _) = axRoleAndSubrole(of: elem)
            if role == "AXOutline" || role == "AXTable" {
                var selectedRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(elem, kAXSelectedRowsAttribute as CFString, &selectedRef) == .success,
                   let rows = selectedRef as? [AXUIElement]
                {
                    for row in rows.prefix(6) {
                        var texts: [String] = []
                        collectTexts(from: row, into: &texts, maxNodes: 20, maxDepth: 4)
                        if isCoreGuardMentioned(in: texts) {
                            return true
                        }
                    }
                }
                continue
            }
            if role == "AXRow" {
                var selRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(elem, kAXSelectedAttribute as CFString, &selRef) == .success,
                   let selected = (selRef as? NSNumber)?.boolValue,
                   selected
                {
                    var texts: [String] = []
                    collectTexts(from: elem, into: &texts, maxNodes: 20, maxDepth: 4)
                    if isCoreGuardMentioned(in: texts) {
                        return true
                    }
                }
            }
            guard depth < 12 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(24) {
                    queue.append((child, depth + 1))
                }
            }
        }
        return false
    }

    private static let monitoredSettingsExtensionNames: [String] = [
        "ScreenTimePreferencesExtension.appex",
        "SecurityPrivacyExtension.appex",
        "AccessibilitySettingsExtension.appex",
        "GeneralSettings.appex",
        "LoginItems.appex",
        "DateAndTime Extension.appex",
        "Sharing.appex",
        "UsersGroups.appex",
        "ProfilesSettingsExt.appex",
    ]

    @MainActor
    private static func runningSettingsExtensionAXApps() -> [(pid: pid_t, element: AXUIElement)] {
        let now = Date()
        if let cached = cachedSettingsAppexPIDs, now.timeIntervalSince(cached.timestamp) <= 1.5 {
            return cached.pids.map { ($0, AXUIElementCreateApplication($0)) }
        }

        let estimatedBytes = proc_listallpids(nil, 0)
        let capacity = max(256, Int(estimatedBytes) / MemoryLayout<pid_t>.stride + 64)
        var buffer = [pid_t](repeating: 0, count: capacity)
        let byteCount = proc_listallpids(&buffer, Int32(capacity * MemoryLayout<pid_t>.stride))
        let count = max(0, min(capacity, Int(byteCount) / MemoryLayout<pid_t>.stride))

        var foundPIDs: [pid_t] = []
        var pathBuffer = [CChar](repeating: 0, count: 4096)
        for idx in 0 ..< count {
            let pid = buffer[idx]
            guard pid > 1 else { continue }
            let len = proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count))
            guard len > 0 else { continue }
            let path = String(decoding: pathBuffer.prefix(Int(len)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            guard path.contains(".appex/Contents/MacOS/"),
                  monitoredSettingsExtensionNames.contains(where: { path.contains("/\($0)/") }),
                  AppProcessTrustInspector.isVerifiedAppleSystemExecutable(pid: pid, executablePath: path)
            else {
                continue
            }
            foundPIDs.append(pid)
        }

        cachedSettingsAppexPIDs = (now, foundPIDs)
        return foundPIDs.map { ($0, AXUIElementCreateApplication($0)) }
    }

    private static func collectAXSheets(from root: AXUIElement) -> [AXUIElement] {
        var sheets: [AXUIElement] = []
        var sheetsRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(root, "AXSheets" as CFString, &sheetsRef) == .success,
           let found = sheetsRef as? [AXUIElement]
        {
            for sheet in found where !sheets.contains(where: { CFEqual($0, sheet) }) {
                sheets.append(sheet)
            }
        }
        var childrenRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(root, kAXChildrenAttribute as CFString, &childrenRef) == .success,
           let children = childrenRef as? [AXUIElement]
        {
            for child in children.prefix(12) where axRoleAndSubrole(of: child).role == "AXSheet" {
                if !sheets.contains(where: { CFEqual($0, child) }) {
                    sheets.append(child)
                }
            }
        }
        return sheets
    }

    @MainActor
    private static func collectExtensionAndDetailRoots(for window: AXUIElement) -> (
        detailSampleRoots: [AXUIElement],
        appexRoots: [AXUIElement]
    ) {
        let appexEntries = runningSettingsExtensionAXApps()
        var appexRoots: [AXUIElement] = appexEntries.flatMap { allSettingsWindows(for: $0.element) }
        for entry in appexEntries {
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(entry.element, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(8) where !appexRoots.contains(where: { CFEqual($0, child) }) {
                    appexRoots.append(child)
                }
            }
        }
        let detailSampleRoots = detailPaneSampleRoots(forWindow: window)
        return (detailSampleRoots, appexRoots)
    }

    @MainActor
    private static func enforceVisibleLockedSwitches(
        roots: [AXUIElement],
        windowFrame: CGRect? = nil,
        parsedRules: [ShieldProtectionPolicy.ParsedSettingsRule],
        forceImmediate: Bool = false
    ) {
        let switchRules = parsedRules.filter { $0.mode == .lockOn || $0.mode == .lockOff }
        guard !switchRules.isEmpty else { return }

        var queue: [(element: AXUIElement, depth: Int)] = roots.map { ($0, 0) }
        var visitedElements: [AXUIElement] = []
        var visitedCount = 0

        while !queue.isEmpty && visitedCount < 450 {
            let (elem, depth) = queue.removeFirst()
            if visitedElements.contains(where: { CFEqual($0, elem) }) {
                continue
            }
            visitedElements.append(elem)
            visitedCount += 1

            let (role, subrole) = axRoleAndSubrole(of: elem)
            if role == "AXCheckBox" || subrole == "AXSwitch" {
                let labels = collectControlAndRowLabels(for: elem, maxHops: 4)
                if let matchedRule = switchRules.first(where: { rule in
                    matchesNormalizedTerms(
                        labels,
                        terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
                    )
                }),
                   isAXElementEnabled(elem),
                   isAXElementVisible(elem, within: windowFrame)
                {
                    let switchOn = isAXToggleOn(elem)
                    switch matchedRule.mode {
                    case .lockOn:
                        if !switchOn,
                           forceImmediate || shouldPerformDebouncedControlAction(key: "switch:\(matchedRule.rawEntry)", cooldown: 4.0)
                        {
                            _ = AXUIElementPerformAction(elem, kAXPressAction as CFString)
                        }
                    case .lockOff:
                        if switchOn,
                           forceImmediate || shouldPerformDebouncedControlAction(key: "switch:\(matchedRule.rawEntry)", cooldown: 4.0)
                        {
                            _ = AXUIElementPerformAction(elem, kAXPressAction as CFString)
                        }
                    case .block, .lockValue, .trapClose:
                        break
                    }
                }
            }

            guard depth < 18 else { continue }
            for child in axVisibleOrDirectChildren(of: elem, maxCount: 40) {
                queue.append((child, depth + 1))
            }
        }
    }

    @MainActor
    private static func enforceVisibleLockedValues(
        roots: [AXUIElement],
        windowFrame: CGRect? = nil,
        parsedRules: [ShieldProtectionPolicy.ParsedSettingsRule],
        forceImmediate: Bool = false
    ) {
        _ = inspectVisibleValueControls(
            roots: roots,
            windowFrame: windowFrame,
            parsedRules: parsedRules,
            applyFix: true,
            forceImmediate: forceImmediate
        )
    }

    @MainActor
    private static func hasViolatedLockedValue(
        in roots: [AXUIElement],
        windowFrame: CGRect? = nil,
        parsedRules: [ShieldProtectionPolicy.ParsedSettingsRule]
    ) -> Bool {
        inspectVisibleValueControls(
            roots: roots,
            windowFrame: windowFrame,
            parsedRules: parsedRules,
            applyFix: false,
            forceImmediate: false
        )
    }

    @MainActor
    private static func inspectVisibleValueControls(
        roots: [AXUIElement],
        windowFrame: CGRect? = nil,
        parsedRules: [ShieldProtectionPolicy.ParsedSettingsRule],
        applyFix: Bool,
        forceImmediate: Bool = false
    ) -> Bool {
        let valueRules = parsedRules.filter { rule in
            rule.mode == .lockValue && !(rule.lockedValue?.isEmpty ?? true)
        }
        guard !valueRules.isEmpty else { return false }

        let aliases = ScreenTimeLocalizationCatalog.valueAliasesDictionary()
        let unrestrictedTerms = ScreenTimeLocalizationCatalog.normalizedValueTerms(forValue: "unrestricted")

        var foundViolation = false
        var queue: [(element: AXUIElement, depth: Int)] = roots.map { ($0, 0) }
        var visitedElements: [AXUIElement] = []
        var visitedCount = 0

        while !queue.isEmpty && visitedCount < 450 {
            let (elem, depth) = queue.removeFirst()
            if visitedElements.contains(where: { CFEqual($0, elem) }) {
                continue
            }
            visitedElements.append(elem)
            visitedCount += 1

            let role = axRoleAndSubrole(of: elem).role

            if role == "AXPopUpButton" || role == "AXMenuButton" {
                let labels = collectControlAndRowLabels(for: elem, maxHops: 4)
                if let matchedRule = valueRules.first(where: { rule in
                    matchesNormalizedTerms(
                        labels,
                        terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
                    )
                }),
                    let lockedValue = matchedRule.lockedValue,
                    let currentValue = readAXControlValue(of: elem),
                    !ShieldProtectionPolicy.isLockedValueSatisfied(
                        currentValue: currentValue,
                        lockedValue: lockedValue,
                        additionalAliases: aliases
                    )
                {
                    foundViolation = true
                    if !applyFix {
                        return true
                    }
                    if isAXElementEnabled(elem),
                       isAXElementVisible(elem, within: windowFrame),
                       forceImmediate || shouldPerformDebouncedControlAction(key: "value:\(matchedRule.rawEntry)", cooldown: 4.0)
                    {
                        selectLockedMenuItem(onPopUpButton: elem, lockedValue: lockedValue, aliases: aliases)
                    }
                }
            } else if role == "AXRadioGroup" || role == "AXGroup" {
                var childrenRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
                   let directChildren = childrenRef as? [AXUIElement]
                {
                    let radios = directChildren.filter { axRoleAndSubrole(of: $0).role == "AXRadioButton" }
                    if radios.count >= 2 {
                        let contextLabels = collectControlAndRowLabels(for: elem, maxHops: 4)
                        let radioLabelsList = radios.map { directAXStrings(from: $0) }
                        let allRadioLabels = radioLabelsList.flatMap { $0 }

                        if let matchedRule = valueRules.first(where: { rule in
                            guard let lockedValue = rule.lockedValue else { return false }
                            let targetMatches = matchesNormalizedTerms(
                                contextLabels,
                                terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
                            )
                            let hasLockedOption = radioLabelsList.contains {
                                $0.contains {
                                    ShieldProtectionPolicy.isLockedValueSatisfied(
                                        currentValue: $0,
                                        lockedValue: lockedValue,
                                        additionalAliases: aliases
                                    )
                                }
                            }
                            let hasUnrestrictedOption = matchesNormalizedTerms(allRadioLabels, terms: unrestrictedTerms)
                            return targetMatches || (hasLockedOption && hasUnrestrictedOption)
                        }),
                            let lockedValue = matchedRule.lockedValue
                        {
                            let currentlySelectedSatisfied = radios.contains { radio in
                                guard isAXToggleOn(radio) else { return false }
                                return directAXStrings(from: radio).contains {
                                    ShieldProtectionPolicy.isLockedValueSatisfied(
                                        currentValue: $0,
                                        lockedValue: lockedValue,
                                        additionalAliases: aliases
                                    )
                                }
                            }
                            if !currentlySelectedSatisfied {
                                foundViolation = true
                                if !applyFix {
                                    return true
                                }
                                if let targetRadio = preferredMatchingOption(
                                    in: radios,
                                    lockedValue: lockedValue,
                                    aliases: aliases
                                ),
                                   isAXElementEnabled(targetRadio),
                                   isAXElementVisible(targetRadio, within: windowFrame),
                                   forceImmediate || shouldPerformDebouncedControlAction(key: "value:\(matchedRule.rawEntry)", cooldown: 4.0)
                                {
                                    _ = AXUIElementPerformAction(targetRadio, kAXPressAction as CFString)
                                }
                            }
                        }
                    }
                }
            }

            guard depth < 18 else { continue }
            for child in axVisibleOrDirectChildren(of: elem, maxCount: 40) {
                queue.append((child, depth + 1))
            }
        }
        return foundViolation
    }

    private static func selectLockedMenuItem(
        onPopUpButton popUp: AXUIElement,
        lockedValue: String,
        aliases: [String: [String]]
    ) {
        guard AXUIElementPerformAction(popUp, kAXPressAction as CFString) == .success else {
            return
        }
        var menuItems: [AXUIElement] = []
        var menuElements: [AXUIElement] = []
        var q: [(element: AXUIElement, depth: Int)] = [(popUp, 0)]
        var visited = 0
        while !q.isEmpty && visited < 48 {
            let (el, d) = q.removeFirst()
            visited += 1
            let r = axRoleAndSubrole(of: el).role
            if r == "AXMenu" {
                menuElements.append(el)
            } else if r == "AXMenuItem" {
                menuItems.append(el)
            }
            guard d < 3 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(el, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(24) {
                    q.append((child, d + 1))
                }
            }
        }

        if let targetItem = preferredMatchingOption(in: menuItems, lockedValue: lockedValue, aliases: aliases) {
            _ = AXUIElementPerformAction(targetItem, kAXPressAction as CFString)
        } else {
            for menu in menuElements {
                _ = AXUIElementPerformAction(menu, kAXCancelAction as CFString)
            }
            _ = AXUIElementPerformAction(popUp, kAXCancelAction as CFString)
        }
    }

    private static func preferredMatchingOption(
        in elements: [AXUIElement],
        lockedValue: String,
        aliases: [String: [String]]
    ) -> AXUIElement? {
        let exactTerms = ScreenTimeLocalizationCatalog.normalizedValueTerms(forValue: lockedValue)
        if let exact = elements.first(where: { el in
            matchesNormalizedTerms(directAXStrings(from: el), terms: exactTerms)
        }) {
            return exact
        }
        return elements.first { el in
            directAXStrings(from: el).contains {
                ShieldProtectionPolicy.isLockedValueSatisfied(
                    currentValue: $0,
                    lockedValue: lockedValue,
                    additionalAliases: aliases
                )
            }
        }
    }

    public static func matchedBlockedScreenTimeSubPane(
        headingTexts: [String],
        visibleTexts: [String],
        hasOpenSheet: Bool,
        blockedRules: [ShieldProtectionPolicy.ParsedSettingsRule]
    ) -> String? {
        let relevantRules = blockedRules.filter { $0.mode == .block && $0.target != "apple account sign out" }
        guard !relevantRules.isEmpty else { return nil }

        let headingNormalized = headingTexts
            .map(ShieldProtectionPolicy.normalizeMatchText)
            .filter { !$0.isEmpty }
        let visibleNormalized = visibleTexts
            .map(ShieldProtectionPolicy.normalizeMatchText)
            .filter { !$0.isEmpty }

        let overviewMarkers = [
            "downtime",
            "app limits",
            "always allowed",
            "screen distance",
            "communication limits",
            "communication safety",
        ]
        let overviewCount = overviewMarkers.filter { marker in
            visibleNormalized.contains { $0 == marker || $0.contains(marker) }
        }.count

        // When browsing the main Screen Time overview (and no sheet is open), never trigger a sub-pane lock.
        guard overviewCount < 3 || hasOpenSheet else {
            return nil
        }

        // When browsing the Content & Privacy hub (listing child rows/sections without entering a leaf pane), never trigger a sub-pane lock.
        let contentPrivacyHubMarkers = [
            "store web siri and game center content",
            "app store media web and games",
            "app and feature restrictions",
            "preference restrictions",
            "intelligence and siri",
            "content restrictions",
            "store restrictions",
        ]
        let contentPrivacyHubCount = contentPrivacyHubMarkers.filter { marker in
            visibleNormalized.contains { $0 == marker || $0.contains(marker) }
        }.count
        guard contentPrivacyHubCount < 2 || hasOpenSheet else {
            return nil
        }

        let subPaneUniqueMarkers: [String: [String]] = [
            "downtime": ["block at downtime", "every day", "scheduled downtime"],
            "app limits": ["add limit", "block at end of limit"],
            "always allowed": ["choose apps to allow at all times", "allowed apps"],
            "communication limits": ["during screen time", "during allowed screen time", "manage contacts"],
            "store, web, siri & game center content": [
                "allow app installations",
                "limit adult websites",
                "allowed websites",
                "music podcasts news",
            ],
            "preference restrictions": [
                "allow passcode changes",
                "allow account changes",
                "passcode and face id",
                "allow background activity",
            ],
        ]

        for rule in relevantRules {
            let terms = ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
            let matchesHeading = matchesNormalizedTerms(headingNormalized, terms: terms)
            let uniqueMarkers = subPaneUniqueMarkers[rule.target] ?? []
            let matchesUniqueBody = !uniqueMarkers.isEmpty && matchesNormalizedTerms(visibleNormalized, terms: uniqueMarkers)
            if matchesHeading || matchesUniqueBody {
                return rule.target
            }
        }

        return nil
    }

    @MainActor
    private static func detectOpenBlockedScreenTimeSubPane(
        roots: [AXUIElement],
        headerCandidates: [String],
        mainWindow: AXUIElement,
        appexWindows: [AXUIElement],
        blockedRules: [ShieldProtectionPolicy.ParsedSettingsRule]
    ) -> String? {
        let relevantRules = blockedRules.filter { $0.mode == .block && $0.target != "apple account sign out" }
        guard !relevantRules.isEmpty else { return nil }

        let winFrame = windowFrame(of: mainWindow)
        var visibleTexts: [String] = []
        var headingTexts: [String] = headerCandidates
        var seenText = Set<String>()
        var queue: [(element: AXUIElement, depth: Int)] = roots.map { ($0, 0) }
        var visitedElements: [AXUIElement] = []
        var visitedCount = 0

        while !queue.isEmpty && visitedCount < 350 {
            let (elem, depth) = queue.removeFirst()
            if visitedElements.contains(where: { CFEqual($0, elem) }) {
                continue
            }
            visitedElements.append(elem)
            visitedCount += 1

            let role = axRoleAndSubrole(of: elem).role
            let isInTopHeaderBand: Bool = if role == "AXSheet" {
                true
            } else if role == "AXHeading" {
                winFrame.map { frame in
                    (elementPosition(of: elem)?.y ?? .greatestFiniteMagnitude) <= frame.minY + 115
                } ?? true
            } else {
                false
            }

            for str in directAXStrings(from: elem) {
                let norm = ShieldProtectionPolicy.normalizeMatchText(str)
                guard !norm.isEmpty else { continue }
                if seenText.insert(norm).inserted {
                    visibleTexts.append(str)
                }
                if isInTopHeaderBand && !headingTexts.contains(where: { $0.caseInsensitiveCompare(str) == .orderedSame }) {
                    headingTexts.append(str)
                }
            }

            guard depth < 16 else { continue }
            for child in axVisibleOrDirectChildren(of: elem, maxCount: 32) {
                queue.append((child, depth + 1))
            }
        }

        let hasOpenSheet = !collectAXSheets(from: mainWindow).isEmpty
            || appexWindows.contains { !collectAXSheets(from: $0).isEmpty }

        guard let matchedTarget = matchedBlockedScreenTimeSubPane(
            headingTexts: headingTexts,
            visibleTexts: visibleTexts,
            hasOpenSheet: hasOpenSheet,
            blockedRules: relevantRules
        ) else {
            return nil
        }

        var dismissed = pressBackOrDismissButton(inWindow: mainWindow)
        for appexWin in appexWindows {
            if pressBackOrDismissButton(inWindow: appexWin) {
                dismissed = true
            }
        }
        return dismissed ? nil : matchedTarget
    }

    @MainActor
    private static func unfocusElement(_ element: AXUIElement) {
        _ = AXUIElementSetAttributeValue(element, kAXFocusedAttribute as CFString, kCFBooleanFalse)
    }

    private static func ruleMatchesControl(
        _ rule: ShieldProtectionPolicy.ParsedSettingsRule,
        controlStrings: [String],
        headerCandidates: [String]
    ) -> Bool {
        if rule.target == "apple account sign out" {
            let inAppleAccountPane = headerCandidates.contains { raw in
                let h = raw.lowercased()
                return h.contains("apple account") || h.contains("apple id")
            }
            guard inAppleAccountPane else { return false }
            return controlStrings.contains { $0 == "sign out" || $0.hasPrefix("sign out") }
        }
        let terms = ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
        return matchesNormalizedTerms(controlStrings, terms: terms)
    }

    @MainActor
    private static func enforceSurgicalValueSelectionBlockIfNeeded(
        chain: [AXUIElement],
        isActivelyInteracting: Bool,
        parsedRules: [ShieldProtectionPolicy.ParsedSettingsRule]
    ) -> Bool {
        guard isActivelyInteracting else { return false }
        let valueRules = parsedRules.filter { $0.mode == .lockValue && !($0.lockedValue?.isEmpty ?? true) }
        guard !valueRules.isEmpty else { return false }

        let aliases = ScreenTimeLocalizationCatalog.valueAliasesDictionary()

        if let menuItem = chain.first(where: { axRoleAndSubrole(of: $0).role == "AXMenuItem" }) {
            let itemLabels = directAXStrings(from: menuItem)
            guard !itemLabels.isEmpty else { return false }

            var menuElem: AXUIElement?
            var siblingItemLabels: [String] = []
            if let menu = chain.first(where: { axRoleAndSubrole(of: $0).role == "AXMenu" }) {
                menuElem = menu
                var childrenRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(menu, kAXChildrenAttribute as CFString, &childrenRef) == .success,
                   let children = childrenRef as? [AXUIElement]
                {
                    for child in children.prefix(24) where axRoleAndSubrole(of: child).role == "AXMenuItem" {
                        siblingItemLabels.append(contentsOf: directAXStrings(from: child))
                    }
                }
            }
            let parentControlLabels: [String] = chain
                .first(where: {
                    let role = axRoleAndSubrole(of: $0).role
                    return role == "AXPopUpButton" || role == "AXMenuButton"
                })
                .map { collectControlAndRowLabels(for: $0, maxHops: 4) } ?? []

            for rule in valueRules {
                guard let lockedValue = rule.lockedValue else { continue }
                let targetMatches = matchesNormalizedTerms(
                    parentControlLabels,
                    terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
                )
                let menuHasLockedOption = siblingItemLabels.contains {
                    ShieldProtectionPolicy.isLockedValueSatisfied(
                        currentValue: $0,
                        lockedValue: lockedValue,
                        additionalAliases: aliases
                    )
                }
                guard targetMatches || menuHasLockedOption else { continue }
                let itemSatisfied = itemLabels.contains {
                    ShieldProtectionPolicy.isLockedValueSatisfied(
                        currentValue: $0,
                        lockedValue: lockedValue,
                        additionalAliases: aliases
                    )
                }
                if !itemSatisfied {
                    unfocusElement(menuItem)
                    if let menuElem {
                        _ = AXUIElementPerformAction(menuElem, kAXCancelAction as CFString)
                    }
                    lastTamperControlTrigger = (Date(), "Locked Option Value (\(rule.target))")
                    return true
                }
            }
        }

        if let radioElem = chain.first(where: { axRoleAndSubrole(of: $0).role == "AXRadioButton" }) {
            let radioLabels = directAXStrings(from: radioElem)
            guard !radioLabels.isEmpty else { return false }
            let rowLabels = collectControlAndRowLabels(for: radioElem, maxHops: 4)
            var siblingRadioLabels: [String] = []
            if let group = chain.first(where: {
                let role = axRoleAndSubrole(of: $0).role
                return role == "AXRadioGroup" || role == "AXGroup"
            }) {
                var childrenRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(group, kAXChildrenAttribute as CFString, &childrenRef) == .success,
                   let children = childrenRef as? [AXUIElement]
                {
                    for child in children.prefix(16) where axRoleAndSubrole(of: child).role == "AXRadioButton" {
                        siblingRadioLabels.append(contentsOf: directAXStrings(from: child))
                    }
                }
            }

            for rule in valueRules {
                guard let lockedValue = rule.lockedValue else { continue }
                let targetMatches = matchesNormalizedTerms(
                    rowLabels,
                    terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
                )
                let groupHasLockedOption = siblingRadioLabels.contains {
                    ShieldProtectionPolicy.isLockedValueSatisfied(
                        currentValue: $0,
                        lockedValue: lockedValue,
                        additionalAliases: aliases
                    )
                }
                guard targetMatches || groupHasLockedOption else { continue }
                let optionSatisfied = radioLabels.contains {
                    ShieldProtectionPolicy.isLockedValueSatisfied(
                        currentValue: $0,
                        lockedValue: lockedValue,
                        additionalAliases: aliases
                    )
                }
                if !optionSatisfied {
                    unfocusElement(radioElem)
                    lastTamperControlTrigger = (Date(), "Locked Option Value (\(rule.target))")
                    return true
                }
            }
        }

        return false
    }

    @MainActor
    private static func detectSurgicalControlTamper(
        in window: AXUIElement?,
        axApp: AXUIElement,
        pid: pid_t,
        blockedItems: Set<String>,
        headerCandidates: [String] = [],
        isSystemSettings: Bool = true,
        allowAccessibilityPane: Bool = false
    ) -> String? {
        var inspectSeeds: [(element: AXUIElement, isFocused: Bool)] = []
        if let hovered = hoveredSystemWideAXElement() {
            inspectSeeds.append((hovered.element, false))
        }
        var focusedRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(axApp, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
           let focused = focusedRef
        {
            let focusedAX = (focused as! AXUIElement)
            if !inspectSeeds.contains(where: { CFEqual($0.element, focusedAX) }) {
                inspectSeeds.append((focusedAX, true))
            } else {
                inspectSeeds = inspectSeeds.map { CFEqual($0.element, focusedAX) ? ($0.element, true) : $0 }
            }
        }
        if isSystemSettings {
            let systemWide = AXUIElementCreateSystemWide()
            var sysFocusedRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(systemWide, kAXFocusedUIElementAttribute as CFString, &sysFocusedRef) == .success,
               let sysFocused = sysFocusedRef
            {
                let focusedAX = (sysFocused as! AXUIElement)
                var focusedPID: pid_t = 0
                if AXUIElementGetPid(focusedAX, &focusedPID) == .success,
                   focusedPID != ProcessInfo.processInfo.processIdentifier
                {
                    if !inspectSeeds.contains(where: { CFEqual($0.element, focusedAX) }) {
                        inspectSeeds.append((focusedAX, true))
                    } else {
                        inspectSeeds = inspectSeeds.map { CFEqual($0.element, focusedAX) ? ($0.element, true) : $0 }
                    }
                }
            }
        }

        let mousePressed = NSEvent.pressedMouseButtons != 0

        let wholePaneOnlyKeys: Set<String> = [
            "privacy & security",
            "accessibility",
            "full disk access",
            "app management",
            "login items & extensions",
            "login items",
            "date & time",
            "users & groups",
            "startup disk",
            "sharing",
            "device management / profiles",
            "profiles",
            "device management",
        ]
        let parsedRules = blockedItems.compactMap(ShieldProtectionPolicy.parseSettingsRule).filter { rule in
            guard rule.target.count >= 3 else { return false }
            if rule.mode == .block && wholePaneOnlyKeys.contains(rule.target) {
                return false
            }
            if !isSystemSettings && ShieldProtectionPolicy.systemSettingsOnlyTargets.contains(rule.target) {
                return false
            }
            return true
        }

        let now = Date()

        for (seed, isFocused) in inspectSeeds {
            let isActivelyInteracting = isFocused || mousePressed
            let chain = ancestorChain(from: seed, maxHops: 10)
            let directSeedTexts = extractCleanLabels(from: seed, maxNodes: 6, maxDepth: 2)
            let (rowContainer, containerTexts) = collectRowAncestorInfo(
                from: chain,
                directSeedTexts: directSeedTexts
            )

            let switchElem = chain.first(where: {
                let (role, subrole) = axRoleAndSubrole(of: $0)
                return role == "AXCheckBox" || subrole == "AXSwitch"
            }) ?? rowContainer.flatMap { findSwitchInSubtree(of: $0) }

            if enforceSurgicalValueSelectionBlockIfNeeded(
                chain: chain,
                isActivelyInteracting: isActivelyInteracting,
                parsedRules: parsedRules
            ) {
                continue
            }

            if let switchElem {
                let switchOn = isAXToggleOn(switchElem)
                let switchStrings = directAXStrings(from: switchElem)
                let headerSig = headerCandidates.joined(separator: "|").lowercased()
                let isInAccessibilityHeader = headerSig.contains("accessibility")
                if isCoreGuardMentioned(in: switchStrings) || isCoreGuardMentioned(in: containerTexts) {
                    if switchOn {
                        lastTamperControlTrigger = (now, "CoreVeto Permission Switch (Locked ON)")
                        if isActivelyInteracting {
                            unfocusElement(switchElem)
                            return "CoreVeto Permission Switch"
                        }
                    } else if allowAccessibilityPane || !isInAccessibilityHeader {
                        // Switch is currently OFF while permission grant is needed -> allow and permit password popup.
                        lastLegitimatePermissionInteraction = (now, headerSig)
                        return nil
                    } else {
                        lastTamperControlTrigger = (now, "CoreVeto Accessibility Switch Disabled")
                        return nil
                    }
                }

                let controlStrings = switchStrings + containerTexts
                if let matchedRule = parsedRules.first(where: { rule in
                    ruleMatchesControl(rule, controlStrings: controlStrings, headerCandidates: headerCandidates)
                }) {
                    switch matchedRule.mode {
                    case .block:
                        lastTamperControlTrigger = (now, "Blocked Switch (\(matchedRule.target))")
                        if isActivelyInteracting {
                            unfocusElement(switchElem)
                            return "Blocked Settings Switch (\(matchedRule.target))"
                        }
                    case .lockOn:
                        if switchOn {
                            lastTamperControlTrigger = (now, "Locked-ON Switch (\(matchedRule.target))")
                            // Flip-back is handled seamlessly by enforceVisibleLockedSwitches without closing System Settings.
                            return nil
                        } else {
                            lastLegitimatePermissionInteraction = (now, headerSig)
                            return nil
                        }
                    case .lockOff:
                        if !switchOn {
                            lastTamperControlTrigger = (now, "Locked-OFF Switch (\(matchedRule.target))")
                            return nil
                        } else {
                            lastLegitimatePermissionInteraction = (now, headerSig)
                            return nil
                        }
                    case .trapClose:
                        lastTamperControlTrigger = (now, "Trap Mode Control Clicked (\(matchedRule.target))")
                        if isActivelyInteracting {
                            unfocusElement(switchElem)
                            NSRunningApplication(processIdentifier: pid)?.terminate()
                            return "Trap Mode Control Clicked (\(matchedRule.target))"
                        }
                    case .lockValue:
                        return nil
                    }
                }

                // Another app's switch (not CoreGuard and not locked): record legitimate interaction so its auth popup works.
                lastLegitimatePermissionInteraction = (now, headerSig)
            }

            if let btnElem = chain.first(where: { axRoleAndSubrole(of: $0).role == "AXButton" }) {
                let btnStrings = directAXStrings(from: btnElem)
                let looksLikeRemoveButton = btnStrings.contains { s in
                    let lower = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    return lower == "-" || lower.contains("remove") || lower.contains("delete")
                }
                if looksLikeRemoveButton {
                    let removeCheckRoots: [AXUIElement] = if let window {
                        [window] + detailPaneSampleRoots(forWindow: window)
                    } else {
                        chain.last.map { [$0] } ?? []
                    }
                    if hasSelectedCoreGuardRow(in: removeCheckRoots) {
                        lastTamperControlTrigger = (now, "CoreVeto Permission Removal")
                        if isActivelyInteracting {
                            unfocusElement(btnElem)
                            return "CoreVeto Permission Removal"
                        }
                    } else {
                        lastLegitimatePermissionInteraction = (now, headerCandidates.joined(separator: "|").lowercased())
                    }
                }
            }

            // Block any matching button, pop-up, menu item, tab, link, or row-sized navigation item when clicked/focused
            if !parsedRules.isEmpty {
                let targetElem = chain.first(where: {
                    let role = axRoleAndSubrole(of: $0).role
                    return role == "AXButton"
                        || role == "AXPopUpButton"
                        || role == "AXMenuItem"
                        || role == "AXTab"
                        || role == "AXRadioButton"
                        || role == "AXLink"
                }) ?? rowContainer ?? (isRowOrControlSized(seed) ? seed : nil)

                if let targetElem {
                    let controlStrings = directAXStrings(from: targetElem) + containerTexts
                    if let matchedRule = parsedRules.first(where: { rule in
                        (rule.mode == .block || rule.mode == .trapClose)
                            && ruleMatchesControl(rule, controlStrings: controlStrings, headerCandidates: headerCandidates)
                    }) {
                        if matchedRule.mode == .trapClose {
                            lastTamperControlTrigger = (now, "Trap Mode Control Clicked (\(matchedRule.target))")
                            if isActivelyInteracting {
                                unfocusElement(targetElem)
                                NSRunningApplication(processIdentifier: pid)?.terminate()
                                return "Trap Mode Control Clicked (\(matchedRule.target))"
                            }
                        } else {
                            lastTamperControlTrigger = (now, "Blocked Control (\(matchedRule.target))")
                            if isActivelyInteracting {
                                unfocusElement(targetElem)
                                return "Blocked Settings Control (\(matchedRule.target))"
                            }
                        }
                    }

                    if isSystemSettings,
                       axRoleAndSubrole(of: targetElem).role == "AXButton",
                       parsedRules.contains(where: { $0.mode == .lockOn && $0.target == "app & website activity" }),
                       matchesNormalizedTerms(
                           controlStrings,
                           terms: ["turn off app and website activity", "turn off screen time"]
                       )
                    {
                        lastTamperControlTrigger = (now, "Blocked Control (turn off app & website activity)")
                        if isActivelyInteracting {
                            unfocusElement(targetElem)
                            return "Blocked Settings Control (turn off app & website activity)"
                        }
                    }
                }
            }
        }
        return nil
    }

    public static func isInterceptedKeyCode(_ keyCode: Int64) -> Bool {
        switch keyCode {
        case 36, 49, 51, 76, 117, 123, 124, 125, 126:
            return true
        default:
            return false
        }
    }

    @MainActor
    public static func isQuartzLocationInsideSystemSettings(_ location: CGPoint) -> Bool {
        guard isAccessibilityGranted() else { return false }
        let systemWide = AXUIElementCreateSystemWide()
        _ = AXUIElementSetMessagingTimeout(systemWide, 0.04)
        var hitRef: AXUIElement?
        var hitPID: pid_t = 0
        guard AXUIElementCopyElementAtPosition(systemWide, Float(location.x), Float(location.y), &hitRef) == .success,
              let hit = hitRef,
              AXUIElementGetPid(hit, &hitPID) == .success,
              hitPID > 1,
              let app = NSRunningApplication(processIdentifier: hitPID)
        else {
            return false
        }
        return AppProcessTrustInspector.isVerifiedAppleSystemApp(
            app,
            expectedSigningIdentifier: "com.apple.systempreferences"
        )
    }

    /// Synchronously evaluates whether a discrete mouse click (at Quartz coordinates) or activation/arrow key
    /// should be swallowed by `CGEventTap` before the target window receives it.
    @MainActor
    public static func evaluateInputEventBlock(
        atQuartzLocation location: CGPoint?,
        keyCode: Int64?,
        isSystemSettings: Bool,
        blockedSettingsItems: Set<String>
    ) -> InputInterceptionDecision {
        guard isAccessibilityGranted() else {
            return InputInterceptionDecision(shouldBlock: false)
        }
        if let keyCode, !isInterceptedKeyCode(keyCode) {
            return InputInterceptionDecision(shouldBlock: false)
        }

        let isArrowKey = keyCode.map { $0 >= 123 && $0 <= 126 } ?? false
        let isDeleteKey = keyCode.map { $0 == 51 || $0 == 117 } ?? false
        let isActivationKey = keyCode.map { $0 == 49 || $0 == 36 || $0 == 76 } ?? false
        let isClick = (location != nil)

        let systemWide = AXUIElementCreateSystemWide()
        _ = AXUIElementSetMessagingTimeout(systemWide, 0.04)
        let selfPID = ProcessInfo.processInfo.processIdentifier

        var seedElement: AXUIElement?
        var seedPID: pid_t = 0

        if let location {
            var hitRef: AXUIElement?
            if AXUIElementCopyElementAtPosition(systemWide, Float(location.x), Float(location.y), &hitRef) == .success,
               let hit = hitRef,
               AXUIElementGetPid(hit, &seedPID) == .success,
               seedPID > 1,
               seedPID != selfPID
            {
                seedElement = hit
            }
        } else {
            var focusedRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(systemWide, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
               let focused = focusedRef
            {
                let focusedAX = (focused as! AXUIElement)
                if AXUIElementGetPid(focusedAX, &seedPID) == .success,
                   seedPID > 1,
                   seedPID != selfPID
                {
                    seedElement = focusedAX
                }
            }
            if seedElement == nil, let frontApp = NSWorkspace.shared.frontmostApplication,
               frontApp.processIdentifier > 1,
               frontApp.processIdentifier != selfPID
            {
                let axFront = AXUIElementCreateApplication(frontApp.processIdentifier)
                _ = AXUIElementSetMessagingTimeout(axFront, 0.04)
                var appFocusedRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(axFront, kAXFocusedUIElementAttribute as CFString, &appFocusedRef) == .success,
                   let appFocused = appFocusedRef
                {
                    seedElement = (appFocused as! AXUIElement)
                    seedPID = frontApp.processIdentifier
                }
            }
        }

        guard let seed = seedElement else {
            return InputInterceptionDecision(shouldBlock: false)
        }
        _ = AXUIElementSetMessagingTimeout(seed, 0.08)
        let axSeedApp = AXUIElementCreateApplication(seedPID)
        _ = AXUIElementSetMessagingTimeout(axSeedApp, 0.08)

        let wholePaneOnlyKeys: Set<String> = [
            "privacy & security",
            "accessibility",
            "full disk access",
            "app management",
            "login items & extensions",
            "login items",
            "date & time",
            "users & groups",
            "startup disk",
            "sharing",
            "device management / profiles",
            "profiles",
            "device management",
        ]
        let parsedRules = blockedSettingsItems.compactMap(ShieldProtectionPolicy.parseSettingsRule).filter { rule in
            guard rule.target.count >= 3 else { return false }
            if rule.mode == .block && wholePaneOnlyKeys.contains(rule.target) {
                return false
            }
            if !isSystemSettings && ShieldProtectionPolicy.systemSettingsOnlyTargets.contains(rule.target) {
                return false
            }
            return true
        }

        let chain = ancestorChain(from: seed, maxHops: 14)
        let directSeedTexts = extractCleanLabels(from: seed, maxNodes: 6, maxDepth: 2)
        let (rowContainer, containerTexts) = collectRowAncestorInfo(
            from: chain,
            directSeedTexts: directSeedTexts
        )

        let samePIDChain = chain.filter {
            var p: pid_t = 0
            return AXUIElementGetPid($0, &p) == .success && p == seedPID && axRoleAndSubrole(of: $0).role != "AXApplication"
        }
        let scopeRoot = samePIDChain.first(where: {
            let r = axRoleAndSubrole(of: $0).role
            return r == "AXSheet" || r == "AXWindow"
        }) ?? samePIDChain.last

        var scopeRoots: [AXUIElement] = scopeRoot.map { [$0] } ?? []
        if isSystemSettings, let settingsApp = runningSystemSettingsApp(),
           let firstWin = allSettingsWindows(for: AXUIElementCreateApplication(settingsApp.processIdentifier)).first
        {
            if !scopeRoots.contains(where: { CFEqual($0, firstWin) }) {
                scopeRoots.append(firstWin)
            }
        }

        let switchElem = chain.first(where: {
            let (role, subrole) = axRoleAndSubrole(of: $0)
            return role == "AXCheckBox" || subrole == "AXSwitch"
        }) ?? rowContainer.flatMap { findSwitchInSubtree(of: $0) }

        let now = Date()
        let currentHeaderSignature = isSystemSettings ? {
            guard let settingsApp = runningSystemSettingsApp(),
                  let win = allSettingsWindows(for: AXUIElementCreateApplication(settingsApp.processIdentifier)).first
            else { return "" }
            return collectSettingsWindowHeaderCandidates(from: win, maxNodes: 30, maxDepth: 5).joined(separator: "|").lowercased()
        }() : ""

        // 1. CoreGuard self-protection in System Settings (Accessibility, FDA, App Management, Login Items)
        if isSystemSettings {
            if let switchElem {
                let switchOn = isAXToggleOn(switchElem)
                let switchStrings = directAXStrings(from: switchElem)
                if isCoreGuardMentioned(in: switchStrings) || isCoreGuardMentioned(in: containerTexts) {
                    if switchOn {
                        if isClick || isActivationKey || isDeleteKey {
                            lastTamperControlTrigger = (now, "CoreVeto Permission Switch (Locked ON)")
                            return InputInterceptionDecision(shouldBlock: true, reason: "CoreVeto Permission Switch")
                        }
                        return InputInterceptionDecision(shouldBlock: false)
                    } else {
                        lastLegitimatePermissionInteraction = (now, currentHeaderSignature)
                        return InputInterceptionDecision(shouldBlock: false)
                    }
                }
            }

            if isDeleteKey && hasSelectedCoreGuardRow(in: scopeRoots) {
                lastTamperControlTrigger = (now, "CoreVeto Permission Removal")
                return InputInterceptionDecision(shouldBlock: true, reason: "CoreVeto Permission Removal")
            }

            if (isClick || isActivationKey),
               let btnElem = chain.first(where: { axRoleAndSubrole(of: $0).role == "AXButton" })
            {
                let btnStrings = directAXStrings(from: btnElem)
                let looksLikeRemoveButton = btnStrings.contains { s in
                    let lower = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    return lower == "-" || lower.contains("remove") || lower.contains("delete")
                }
                if looksLikeRemoveButton {
                    if hasSelectedCoreGuardRow(in: scopeRoots) {
                        lastTamperControlTrigger = (now, "CoreVeto Permission Removal")
                        return InputInterceptionDecision(shouldBlock: true, reason: "CoreVeto Permission Removal")
                    } else {
                        lastLegitimatePermissionInteraction = (now, currentHeaderSignature)
                    }
                }
            }
        }

        // 2. Locked-Value rules (.lockValue, e.g. Web Content -> Limit Adult Websites)
        if enforceSurgicalValueSelectionBlockIfNeeded(
            chain: chain,
            isActivelyInteracting: isClick || isActivationKey || isArrowKey,
            parsedRules: parsedRules
        ) {
            return InputInterceptionDecision(shouldBlock: true, reason: "Locked Option Value")
        }

        let valueRules = parsedRules.filter { $0.mode == .lockValue && !($0.lockedValue?.isEmpty ?? true) }
        if !valueRules.isEmpty {
            // Block Web Content "Customize..." button (Always Allow / Never Allow site whitelisting) at 0ms.
            if isSystemSettings, (isClick || isActivationKey),
               let btnElem = chain.first(where: {
                   let r = axRoleAndSubrole(of: $0).role
                   return r == "AXButton" || r == "AXLink"
               })
            {
                let btnLabels = directAXStrings(from: btnElem)
                var contextTexts = containerTexts
                if let scopeRoot {
                    collectTexts(from: scopeRoot, into: &contextTexts, maxNodes: 60, maxDepth: 6)
                }
                if shouldBlockWebContentCustomizeAction(
                    buttonLabels: btnLabels,
                    contextTexts: contextTexts,
                    parsedRules: valueRules
                ) {
                    lastTamperControlTrigger = (now, "Web Content Customize Locked")
                    return InputInterceptionDecision(shouldBlock: true, reason: "Web Content Customize Locked")
                }
            }

            if (isArrowKey || isActivationKey),
               let popUp = chain.first(where: {
                   let r = axRoleAndSubrole(of: $0).role
                   return r == "AXPopUpButton" || r == "AXMenuButton"
               })
            {
                let labels = collectControlAndRowLabels(for: popUp, maxHops: 4)
                if let matched = valueRules.first(where: { rule in
                    matchesNormalizedTerms(labels, terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target))
                }),
                   let lockedValue = matched.lockedValue,
                   let currentValue = readAXControlValue(of: popUp),
                   ShieldProtectionPolicy.isLockedValueSatisfied(
                       currentValue: currentValue,
                       lockedValue: lockedValue,
                       additionalAliases: ScreenTimeLocalizationCatalog.valueAliasesDictionary()
                   )
                {
                    return InputInterceptionDecision(shouldBlock: true, reason: "Locked Option Value (\(matched.target))")
                }
            }

            // Prevent clicking Done/OK (or pressing Return/Enter) while a locked value control is in an unsatisfied state
            if isSystemSettings, let scopeRoot {
                let isDoneOrOKClick: Bool = if isClick || isActivationKey,
                   let btnElem = chain.first(where: { axRoleAndSubrole(of: $0).role == "AXButton" })
                {
                    directAXStrings(from: btnElem).contains {
                        let lower = $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                        return lower == "done" || lower == "ok"
                    }
                } else {
                    false
                }
                let isConfirmKeyInSheet = (keyCode == 36 || keyCode == 76)
                    && axRoleAndSubrole(of: scopeRoot).role == "AXSheet"
                if (isDoneOrOKClick || isConfirmKeyInSheet),
                   hasViolatedLockedValue(in: [scopeRoot], windowFrame: windowFrame(of: scopeRoot), parsedRules: valueRules)
                {
                    enforceVisibleLockedValues(roots: [scopeRoot], windowFrame: windowFrame(of: scopeRoot), parsedRules: valueRules)
                    return InputInterceptionDecision(shouldBlock: true, reason: "Locked Option Value Verification")
                }
            }
        }

        // 3. Locked Switches (.lockOn / .lockOff)
        if let switchElem, !parsedRules.isEmpty {
            let switchOn = isAXToggleOn(switchElem)
            let switchStrings = directAXStrings(from: switchElem)
            let controlStrings = switchStrings + containerTexts
            if let matchedRule = parsedRules.first(where: { rule in
                ruleMatchesControl(rule, controlStrings: controlStrings, headerCandidates: [])
            }) {
                switch matchedRule.mode {
                case .block:
                    if isClick || isActivationKey {
                        lastTamperControlTrigger = (now, "Blocked Switch (\(matchedRule.target))")
                        return InputInterceptionDecision(shouldBlock: true, reason: "Blocked Switch (\(matchedRule.target))")
                    }
                case .lockOn:
                    if switchOn {
                        if isClick || isActivationKey {
                            lastTamperControlTrigger = (now, "Locked-ON Switch (\(matchedRule.target))")
                            return InputInterceptionDecision(shouldBlock: true, reason: "Locked-ON Switch (\(matchedRule.target))")
                        }
                    } else {
                        lastLegitimatePermissionInteraction = (now, currentHeaderSignature)
                        return InputInterceptionDecision(shouldBlock: false)
                    }
                case .lockOff:
                    if !switchOn {
                        if isClick || isActivationKey {
                            lastTamperControlTrigger = (now, "Locked-OFF Switch (\(matchedRule.target))")
                            return InputInterceptionDecision(shouldBlock: true, reason: "Locked-OFF Switch (\(matchedRule.target))")
                        }
                    } else {
                        lastLegitimatePermissionInteraction = (now, currentHeaderSignature)
                        return InputInterceptionDecision(shouldBlock: false)
                    }
                case .trapClose:
                    if isClick || isActivationKey {
                        lastTamperControlTrigger = (now, "Trap Mode Control Clicked (\(matchedRule.target))")
                        NSRunningApplication(processIdentifier: seedPID)?.terminate()
                        return InputInterceptionDecision(
                            shouldBlock: true,
                            reason: "Trap Mode Control Clicked (\(matchedRule.target))"
                        )
                    }
                case .lockValue:
                    break
                }
            } else if isSystemSettings {
                lastLegitimatePermissionInteraction = (now, currentHeaderSignature)
            }
        }

        // 4. Screen Time turn-off button & explicit .block controls / rows
        if isClick || isActivationKey, !parsedRules.isEmpty {
            let targetElem = chain.first(where: {
                let role = axRoleAndSubrole(of: $0).role
                return role == "AXButton"
                    || role == "AXPopUpButton"
                    || role == "AXMenuButton"
                    || role == "AXMenuItem"
                    || role == "AXTab"
                    || role == "AXRadioButton"
                    || role == "AXLink"
            }) ?? rowContainer ?? (isRowOrControlSized(seed) ? seed : nil)

            if let targetElem {
                let controlStrings = directAXStrings(from: targetElem) + containerTexts
                if isSystemSettings,
                   axRoleAndSubrole(of: targetElem).role == "AXButton",
                   parsedRules.contains(where: { $0.mode == .lockOn && $0.target == "app & website activity" }),
                   matchesNormalizedTerms(
                       controlStrings,
                       terms: ["turn off app and website activity", "turn off screen time"]
                   )
                {
                    lastTamperControlTrigger = (now, "Blocked Control (turn off app & website activity)")
                    return InputInterceptionDecision(shouldBlock: true, reason: "Turn Off App & Website Activity")
                }

                var headerCandidates: [String] = []
                if isSystemSettings,
                   let scopeRoot,
                   parsedRules.contains(where: { $0.mode == .block && $0.target == "apple account sign out" })
                {
                    headerCandidates = collectSettingsWindowHeaderCandidates(from: scopeRoot, maxNodes: 30, maxDepth: 5)
                }

                if let matchedRule = parsedRules.first(where: { rule in
                    (rule.mode == .block || rule.mode == .trapClose)
                        && ruleMatchesControl(rule, controlStrings: controlStrings, headerCandidates: headerCandidates)
                }) {
                    if matchedRule.mode == .trapClose {
                        lastTamperControlTrigger = (now, "Trap Mode Control Clicked (\(matchedRule.target))")
                        NSRunningApplication(processIdentifier: seedPID)?.terminate()
                        return InputInterceptionDecision(
                            shouldBlock: true,
                            reason: "Trap Mode Control Clicked (\(matchedRule.target))"
                        )
                    }
                    lastTamperControlTrigger = (now, "Blocked Control (\(matchedRule.target))")
                    return InputInterceptionDecision(shouldBlock: true, reason: "Blocked Control (\(matchedRule.target))")
                }
            }
        }

        return InputInterceptionDecision(shouldBlock: false)
    }

    public static func shouldBlockWebContentCustomizeAction(
        buttonLabels: [String],
        contextTexts: [String],
        parsedRules: [ShieldProtectionPolicy.ParsedSettingsRule]
    ) -> Bool {
        guard parsedRules.contains(where: { $0.mode == .lockValue && $0.target == "web content" }) else {
            return false
        }
        let normalizedButtons = buttonLabels
            .map(ShieldProtectionPolicy.normalizeMatchText)
            .filter { !$0.isEmpty }
        let isCustomizeButton = normalizedButtons.contains { label in
            label == "customize"
                || label == "customize websites"
                || label == "customize web content"
                || label.hasPrefix("customize ")
        }
        guard isCustomizeButton else { return false }

        var webContextTerms = ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: "web content")
        for valueKey in ["limit adult websites", "allowed websites", "unrestricted"] {
            webContextTerms.append(contentsOf: ScreenTimeLocalizationCatalog.normalizedValueTerms(forValue: valueKey))
        }
        return matchesNormalizedTerms(contextTexts, terms: webContextTerms)
    }

    @MainActor
    public static func applyLockedScreenTimeSettingsInSystemSettings(
        blockedSettingsItems: Set<String>,
        openScreenTimeURL: @MainActor () -> Void
    ) async -> ScreenTimeApplyResult {
        guard isAccessibilityGranted() else {
            return ScreenTimeApplyResult(
                appliedItems: [],
                summary: "Accessibility permission is required to apply Screen Time locks automatically."
            )
        }
        let parsedRules = blockedSettingsItems.compactMap(ShieldProtectionPolicy.parseSettingsRule)
        let activeRules = parsedRules.filter {
            ($0.mode == .lockOn || $0.mode == .lockOff || $0.mode == .lockValue)
                && ShieldProtectionPolicy.screenTimePresetTargets.contains($0.target)
        }
        guard !activeRules.isEmpty else {
            return ScreenTimeApplyResult(
                appliedItems: [],
                summary: "Lock at least one Screen Time switch or option before applying."
            )
        }

        let valueRules = activeRules.filter { $0.mode == .lockValue && $0.target == "web content" }
        var appliedItems: [String] = []
        var verifiedTargets: [String: ScreenTimeControlVerificationState] = [:]

        @MainActor
        func currentSettingsSnapshot(invalidateAppexCache: Bool) -> (
            window: AXUIElement,
            roots: [AXUIElement],
            frame: CGRect?
        )? {
            if invalidateAppexCache {
                cachedSettingsAppexPIDs = nil
            }
            guard let settingsApp = runningSystemSettingsApp(),
                  let win = allSettingsWindows(for: AXUIElementCreateApplication(settingsApp.processIdentifier)).first
            else {
                return nil
            }
            let (detailRoots, appexRoots) = collectExtensionAndDetailRoots(for: win)
            let roots = [win] + detailRoots + appexRoots
            return (win, roots, windowFrame(of: win))
        }

        cachedSettingsAppexPIDs = nil
        openScreenTimeURL()

        var snapshot: (window: AXUIElement, roots: [AXUIElement], frame: CGRect?)?
        for _ in 0 ..< 10 {
            try? await Task.sleep(for: .milliseconds(250))
            if let s = currentSettingsSnapshot(invalidateAppexCache: true), s.roots.count > 1 {
                snapshot = s
                break
            }
        }
        if snapshot == nil {
            snapshot = currentSettingsSnapshot(invalidateAppexCache: true)
        }
        guard let initial = snapshot else {
            for rule in activeRules {
                verifiedTargets[rule.target] = .needsApply
            }
            return ScreenTimeApplyResult(
                appliedItems: [],
                summary: "Opened Screen Time settings; wait for the window to finish loading, then retry.",
                verifiedTargets: verifiedTargets
            )
        }

        // Pass 1: Enforce visible overview switches (App & Website Activity, Screen Distance, Communication Safety)
        enforceVisibleLockedSwitches(
            roots: initial.roots,
            windowFrame: nil,
            parsedRules: activeRules,
            forceImmediate: true
        )
        appliedItems.append("Visible Screen Time switches")
        try? await Task.sleep(for: .milliseconds(350))

        let postOverviewSnap = currentSettingsSnapshot(invalidateAppexCache: true) ?? initial
        for rule in activeRules where (rule.mode == .lockOn || rule.mode == .lockOff) && rule.target != "content & privacy" {
            let desiredOn = (rule.mode == .lockOn)
            let terms = ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
            if let observed = matchingSwitchState(in: postOverviewSnap.roots, terms: terms) {
                verifiedTargets[rule.target] = (observed == desiredOn) ? .verified : .passcodeOrManual
            } else {
                verifiedTargets[rule.target] = .needsApply
            }
        }

        let needsContentPrivacyOrWeb = activeRules.contains {
            $0.target == "content & privacy" || $0.target == "web content"
        }
        if needsContentPrivacyOrWeb, var snap = currentSettingsSnapshot(invalidateAppexCache: true) {
            let cpTerms = ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: "content & privacy")
            if !hasMatchingSwitch(in: snap.roots, terms: cpTerms),
               pressMatchingNavigationControl(in: snap.roots, terms: cpTerms)
            {
                try? await Task.sleep(for: .milliseconds(650))
                if let refreshed = currentSettingsSnapshot(invalidateAppexCache: true) {
                    snap = refreshed
                }
            }
            enforceVisibleLockedSwitches(
                roots: snap.roots,
                windowFrame: nil,
                parsedRules: activeRules,
                forceImmediate: true
            )
            try? await Task.sleep(for: .milliseconds(350))
            let postCPSnap = currentSettingsSnapshot(invalidateAppexCache: true) ?? snap
            if let cpRule = activeRules.first(where: { $0.target == "content & privacy" && ($0.mode == .lockOn || $0.mode == .lockOff) }) {
                let desiredOn = (cpRule.mode == .lockOn)
                if let observed = matchingSwitchState(in: postCPSnap.roots, terms: cpTerms) {
                    if observed == desiredOn {
                        verifiedTargets["content & privacy"] = .verified
                        appliedItems.append("Content & Privacy")
                    } else {
                        verifiedTargets["content & privacy"] = .passcodeOrManual
                    }
                } else {
                    verifiedTargets["content & privacy"] = .needsApply
                }
            } else if hasMatchingSwitch(in: postCPSnap.roots, terms: cpTerms) {
                appliedItems.append("Content & Privacy")
            }
        }

        let desiredWebLabel = valueRules.first?.lockedValue?.capitalized ?? "Limit Adult Websites"
        var webContentVerified = valueRules.isEmpty
        if !valueRules.isEmpty, var snap = currentSettingsSnapshot(invalidateAppexCache: true) {
            let contentSubPaneTerms = ScreenTimeLocalizationCatalog.normalizedTerms(
                forTarget: "store, web, siri & game center content"
            )
            let webContentTerms = ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: "web content")

            if !hasMatchingValueControl(in: snap.roots, rules: valueRules),
               pressMatchingNavigationControl(in: snap.roots, terms: contentSubPaneTerms)
            {
                try? await Task.sleep(for: .milliseconds(750))
                if let refreshed = currentSettingsSnapshot(invalidateAppexCache: true) {
                    snap = refreshed
                }
            }

            if !hasMatchingValueControl(in: snap.roots, rules: valueRules),
               pressMatchingNavigationControl(in: snap.roots, terms: webContentTerms)
            {
                try? await Task.sleep(for: .milliseconds(550))
                if let refreshed = currentSettingsSnapshot(invalidateAppexCache: true) {
                    snap = refreshed
                }
            }

            if hasMatchingValueControl(in: snap.roots, rules: valueRules) {
                if hasViolatedLockedValue(in: snap.roots, windowFrame: nil, parsedRules: valueRules) {
                    enforceVisibleLockedValues(
                        roots: snap.roots,
                        windowFrame: nil,
                        parsedRules: valueRules,
                        forceImmediate: true
                    )
                    try? await Task.sleep(for: .milliseconds(350))
                    if let refreshed = currentSettingsSnapshot(invalidateAppexCache: true) {
                        snap = refreshed
                    }
                }

                webContentVerified = !hasViolatedLockedValue(
                    in: snap.roots,
                    windowFrame: nil,
                    parsedRules: valueRules
                )
                if webContentVerified {
                    verifiedTargets["web content"] = .verified
                    appliedItems.append("Web Content (\(desiredWebLabel))")
                    for sheet in ([snap.window] + snap.roots).flatMap(collectAXSheets(from:)) {
                        _ = pressButton(matchingTitles: ["done", "ok"], in: sheet)
                    }
                } else {
                    verifiedTargets["web content"] = .passcodeOrManual
                }
            } else {
                verifiedTargets["web content"] = .passcodeOrManual
            }
        }

        let unverifiedCount = verifiedTargets.values.filter { $0 != .verified }.count
        if webContentVerified && !valueRules.isEmpty {
            let summary = unverifiedCount == 0
                ? "Applied and verified Screen Time switches and Web Content (\(desiredWebLabel)) in System Settings."
                : "Verified Web Content (\(desiredWebLabel)); \(unverifiedCount) other Screen Time switch(es) may need your Screen Time passcode or manual confirmation."
            return ScreenTimeApplyResult(
                appliedItems: appliedItems,
                summary: summary,
                verifiedTargets: verifiedTargets
            )
        } else if !valueRules.isEmpty {
            return ScreenTimeApplyResult(
                appliedItems: appliedItems,
                summary: "Enforced visible switches. Open Store, Web, Siri & Game Center Content -> Web Content (or enter your Screen Time passcode if prompted) so \(desiredWebLabel) can be confirmed.",
                verifiedTargets: verifiedTargets
            )
        }
        let summary = unverifiedCount == 0
            ? "Applied and verified active Screen Time switch locks in System Settings."
            : "Applied visible Screen Time switches; \(unverifiedCount) item(s) still need manual confirmation or your Screen Time passcode."
        return ScreenTimeApplyResult(
            appliedItems: appliedItems,
            summary: summary,
            verifiedTargets: verifiedTargets
        )
    }

    private static func matchingSwitchState(in roots: [AXUIElement], terms: [String]) -> Bool? {
        var queue: [(element: AXUIElement, depth: Int)] = roots.map { ($0, 0) }
        var visited = 0
        while !queue.isEmpty && visited < 350 {
            let (elem, depth) = queue.removeFirst()
            visited += 1
            let (role, subrole) = axRoleAndSubrole(of: elem)
            if role == "AXCheckBox" || subrole == "AXSwitch" {
                if matchesNormalizedTerms(collectControlAndRowLabels(for: elem, maxHops: 4), terms: terms) {
                    var valueRef: CFTypeRef?
                    if AXUIElementCopyAttributeValue(elem, kAXValueAttribute as CFString, &valueRef) == .success {
                        if let number = valueRef as? NSNumber {
                            return number.intValue != 0
                        }
                        if let boolVal = valueRef as? Bool {
                            return boolVal
                        }
                    }
                    return nil
                }
            }
            guard depth < 16 else { continue }
            for child in axVisibleOrDirectChildren(of: elem, maxCount: 32) {
                queue.append((child, depth + 1))
            }
        }
        return nil
    }

    private static func hasMatchingSwitch(in roots: [AXUIElement], terms: [String]) -> Bool {
        var queue: [(element: AXUIElement, depth: Int)] = roots.map { ($0, 0) }
        var visited = 0
        while !queue.isEmpty && visited < 350 {
            let (elem, depth) = queue.removeFirst()
            visited += 1
            let (role, subrole) = axRoleAndSubrole(of: elem)
            if role == "AXCheckBox" || subrole == "AXSwitch" {
                if matchesNormalizedTerms(collectControlAndRowLabels(for: elem, maxHops: 4), terms: terms) {
                    return true
                }
            }
            guard depth < 16 else { continue }
            for child in axVisibleOrDirectChildren(of: elem, maxCount: 32) {
                queue.append((child, depth + 1))
            }
        }
        return false
    }

    @MainActor
    private static func hasMatchingValueControl(
        in roots: [AXUIElement],
        rules: [ShieldProtectionPolicy.ParsedSettingsRule]
    ) -> Bool {
        let aliases = ScreenTimeLocalizationCatalog.valueAliasesDictionary()
        let unrestrictedTerms = ScreenTimeLocalizationCatalog.normalizedValueTerms(forValue: "unrestricted")
        var queue: [(element: AXUIElement, depth: Int)] = roots.map { ($0, 0) }
        var visited = 0
        while !queue.isEmpty && visited < 350 {
            let (elem, depth) = queue.removeFirst()
            visited += 1
            let role = axRoleAndSubrole(of: elem).role
            if role == "AXPopUpButton" || role == "AXMenuButton" {
                let labels = collectControlAndRowLabels(for: elem, maxHops: 4)
                if rules.contains(where: {
                    matchesNormalizedTerms(labels, terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: $0.target))
                }) {
                    return true
                }
            } else if role == "AXRadioGroup" || role == "AXGroup" {
                let children = axVisibleOrDirectChildren(of: elem, maxCount: 24)
                let radios = children.filter { axRoleAndSubrole(of: $0).role == "AXRadioButton" }
                if radios.count >= 2 {
                    let allLabels = radios.flatMap { directAXStrings(from: $0) }
                    let contextLabels = collectControlAndRowLabels(for: elem, maxHops: 4)
                    let matches = rules.contains { rule in
                        guard let lockedValue = rule.lockedValue else { return false }
                        let targetOk = matchesNormalizedTerms(
                            contextLabels,
                            terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
                        )
                        let hasLocked = allLabels.contains {
                            ShieldProtectionPolicy.isLockedValueSatisfied(
                                currentValue: $0,
                                lockedValue: lockedValue,
                                additionalAliases: aliases
                            )
                        }
                        let hasUnrestricted = matchesNormalizedTerms(allLabels, terms: unrestrictedTerms)
                        return targetOk || (hasLocked && hasUnrestricted)
                    }
                    if matches {
                        return true
                    }
                }
            }
            guard depth < 16 else { continue }
            for child in axVisibleOrDirectChildren(of: elem, maxCount: 32) {
                queue.append((child, depth + 1))
            }
        }
        return false
    }

    private static func pressMatchingNavigationControl(
        in roots: [AXUIElement],
        terms: [String]
    ) -> Bool {
        var queue: [(element: AXUIElement, depth: Int)] = roots.map { ($0, 0) }
        var visited = 0
        var fallbackRow: AXUIElement?
        while !queue.isEmpty && visited < 400 {
            let (elem, depth) = queue.removeFirst()
            visited += 1
            let (role, subrole) = axRoleAndSubrole(of: elem)
            if role != "AXCheckBox", subrole != "AXSwitch" {
                if role == "AXButton" || role == "AXLink" || role == "AXDisclosureTriangle" {
                    let labels = directAXStrings(from: elem)
                    if matchesNormalizedTerms(labels, terms: terms),
                       AXUIElementPerformAction(elem, kAXPressAction as CFString) == .success
                    {
                        return true
                    }
                } else if (role == "AXRow" || role == "AXCell" || role == "AXGroup"),
                          isRowOrControlSized(elem),
                          countInteractivePeerControls(in: elem) < 2
                {
                    let labels = extractCleanLabels(from: elem, maxNodes: 8, maxDepth: 2)
                    if matchesNormalizedTerms(labels, terms: terms), fallbackRow == nil {
                        fallbackRow = elem
                    }
                }
            }
            guard depth < 16 else { continue }
            for child in axVisibleOrDirectChildren(of: elem, maxCount: 32) {
                queue.append((child, depth + 1))
            }
        }
        if let fallbackRow {
            return AXUIElementPerformAction(fallbackRow, kAXPressAction as CFString) == .success
        }
        return false
    }

    private static func pressCancelButton(in container: AXUIElement) -> Bool {
        var cancelRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(container, kAXCancelButtonAttribute as CFString, &cancelRef) == .success,
           let cancelBtn = cancelRef
        {
            if AXUIElementPerformAction(cancelBtn as! AXUIElement, kAXPressAction as CFString) == .success {
                return true
            }
        }
        return pressButton(matchingTitles: ["cancel"], in: container)
    }

    private static func pressButton(matchingTitles titles: Set<String>, in container: AXUIElement) -> Bool {
        var queue: [(element: AXUIElement, depth: Int)] = [(container, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 40 {
            let (elem, depth) = queue.removeFirst()
            visited += 1
            if axRoleAndSubrole(of: elem).role == "AXButton" {
                let strings = directAXStrings(from: elem).map {
                    $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                }
                if strings.contains(where: { titles.contains($0) }) {
                    if AXUIElementPerformAction(elem, kAXPressAction as CFString) == .success {
                        return true
                    }
                }
            }
            guard depth < 5 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(16) {
                    queue.append((child, depth + 1))
                }
            }
        }
        return false
    }

    @MainActor
    private static func isTamperAuthPopupTriggered(
        axSettingsApp: AXUIElement?,
        headerCandidates: [String],
        blockedItems: Set<String>,
        allowProfilesPane: Bool
    ) -> Bool {
        let now = Date()
        let lowerHeaders = headerCandidates.map { $0.lowercased() }
        if !allowProfilesPane,
           lowerHeaders.contains(where: { $0.contains("profiles") || $0.contains("device management") })
        {
            return true
        }

        let currentHeaderSignature = headerCandidates.joined(separator: "|").lowercased()
        if let trigger = lastTamperControlTrigger,
           now.timeIntervalSince(trigger.timestamp) <= 5.0
        {
            if let legit = lastLegitimatePermissionInteraction,
               legit.timestamp > trigger.timestamp,
               legit.headerSignature == currentHeaderSignature
            {
                return false
            }
            return true
        }

        if let legit = lastLegitimatePermissionInteraction,
           now.timeIntervalSince(legit.timestamp) <= 4.0,
           legit.headerSignature == currentHeaderSignature
        {
            return false
        }

        guard let axSettingsApp else {
            return false
        }

        var focusedRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(axSettingsApp, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
              let focused = focusedRef
        else {
            return false
        }

        let chain = ancestorChain(from: focused as! AXUIElement, maxHops: 10)
        let (_, containerTexts) = collectRowAncestorInfo(from: chain)

        if let switchElem = chain.first(where: {
            let (role, subrole) = axRoleAndSubrole(of: $0)
            return role == "AXCheckBox" || subrole == "AXSwitch"
        }) {
            let switchOn = isAXToggleOn(switchElem)
            let switchStrings = directAXStrings(from: switchElem)
            if (isCoreGuardMentioned(in: switchStrings) || isCoreGuardMentioned(in: containerTexts)) && switchOn {
                return true
            }
            let parsedRules = blockedItems.compactMap(ShieldProtectionPolicy.parseSettingsRule)
            let controlStrings = switchStrings + containerTexts
            if let matchedRule = parsedRules.first(where: { rule in
                matchesNormalizedTerms(
                    controlStrings,
                    terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
                )
            }) {
                switch matchedRule.mode {
                case .block, .trapClose: return true
                case .lockOn: return switchOn
                case .lockOff: return !switchOn
                case .lockValue: return false
                }
            }
        }

        return false
    }

    @MainActor
    private static func detectSettingsAdminSheetTamper(
        in window: AXUIElement,
        axApp: AXUIElement,
        additionalRoots: [AXUIElement] = [],
        headerCandidates: [String],
        blockedItems: Set<String>,
        allowProfilesPane: Bool,
        allowAuthPopups: Bool
    ) -> String? {
        var sheets = collectAXSheets(from: window)
        for root in additionalRoots {
            for sheet in collectAXSheets(from: root) where !sheets.contains(where: { CFEqual($0, sheet) }) {
                sheets.append(sheet)
            }
        }
        guard !sheets.isEmpty else {
            return nil
        }

        let parsedRules = blockedItems.compactMap(ShieldProtectionPolicy.parseSettingsRule)
        var cancelledProtectedSheet = false

        let hasWebContentValueRule = parsedRules.contains { $0.mode == .lockValue && $0.target == "web content" }
        let limitAdultTerms = ScreenTimeLocalizationCatalog.normalizedValueTerms(forValue: "limit adult websites")

        // First cancel any confirmation sheet belonging to an active locked rule (e.g. "Turn Off App & Website Activity...")
        // or the Web Content "Customize Websites" (Always Allow / Never Allow) sub-sheet.
        for sheet in sheets {
            var sheetTexts: [String] = []
            collectTexts(from: sheet, into: &sheetTexts, maxNodes: 30, maxDepth: 4)
            let matchesRule = parsedRules.contains { rule in
                matchesNormalizedTerms(
                    sheetTexts,
                    terms: ScreenTimeLocalizationCatalog.normalizedTerms(forTarget: rule.target)
                )
            }
            let isCustomizeWebsiteSheet = hasWebContentValueRule
                && matchesNormalizedTerms(sheetTexts, terms: ["add website", "always allow", "never allow"])
                && !matchesNormalizedTerms(sheetTexts, terms: limitAdultTerms)
            if (matchesRule || isCustomizeWebsiteSheet), pressCancelButton(in: sheet) {
                lastTamperControlTrigger = nil
                cancelledProtectedSheet = true
            }
        }
        if cancelledProtectedSheet {
            return "System Settings Protected Confirmation Sheet"
        }

        guard !allowAuthPopups else {
            return nil
        }

        guard isTamperAuthPopupTriggered(
            axSettingsApp: axApp,
            headerCandidates: headerCandidates,
            blockedItems: blockedItems,
            allowProfilesPane: allowProfilesPane
        ) else {
            return nil
        }

        for sheet in sheets {
            if pressCancelButton(in: sheet) {
                lastTamperControlTrigger = nil
                return "System Settings Admin Unlock Popup"
            }
        }
        return nil
    }

    private static func collectSettingsWindowHeaderCandidates(
        from window: AXUIElement,
        maxNodes: Int = 75,
        maxDepth: Int = 7
    ) -> [String] {
        var detailCandidates: [String] = []
        var sidebarCandidates: [String] = []
        var seen = Set<String>()

        func appendText(from element: AXUIElement, toSidebar: Bool) {
            for attr in [kAXTitleAttribute, kAXValueAttribute, kAXDescriptionAttribute] {
                var ref: CFTypeRef?
                if AXUIElementCopyAttributeValue(element, attr as CFString, &ref) == .success,
                   let raw = (ref as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   isMeaningfulControlLabel(raw),
                   seen.insert(raw.lowercased()).inserted
                {
                    if toSidebar {
                        sidebarCandidates.append(raw)
                    } else {
                        detailCandidates.append(raw)
                    }
                }
            }
        }

        func collectSelectedRowTexts(from row: AXUIElement) {
            var q: [(element: AXUIElement, depth: Int)] = [(row, 0)]
            var rowVisited = 0
            while !q.isEmpty && rowVisited < 12 {
                let (el, d) = q.removeFirst()
                rowVisited += 1
                var roleRef: CFTypeRef?
                let r = (AXUIElementCopyAttributeValue(el, kAXRoleAttribute as CFString, &roleRef) == .success)
                    ? (roleRef as? String ?? "")
                    : ""
                if r == "AXStaticText" || r == "AXHeading" || r == "AXRow" {
                    appendText(from: el, toSidebar: true)
                }
                guard d < 3 else { continue }
                var childrenRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(el, kAXChildrenAttribute as CFString, &childrenRef) == .success,
                   let children = childrenRef as? [AXUIElement]
                {
                    for child in children.prefix(8) {
                        q.append((child, d + 1))
                    }
                }
            }
        }

        // 1. Inspect right-hand ExtensionKit .appex detail pane roots & open sheets first so sub-panes
        // like "Communication Limits" (under "Screen Time") appear before the left-sidebar parent category.
        // Only treat headings in the top navigation band as page headers so mid-page section/row labels don't masquerade as active sub-panes.
        let winFrame = windowFrame(of: window)
        for detailRoot in detailPaneSampleRoots(forWindow: window) {
            var dq: [(element: AXUIElement, depth: Int)] = [(detailRoot, 0)]
            var dVisited = 0
            while !dq.isEmpty && dVisited < 120 {
                let (el, d) = dq.removeFirst()
                dVisited += 1
                let (role, _) = axRoleAndSubrole(of: el)
                if role == "AXSheet" {
                    appendText(from: el, toSidebar: false)
                } else if role == "AXHeading" {
                    let inTopBand = winFrame.map { frame in
                        (elementPosition(of: el)?.y ?? .greatestFiniteMagnitude) <= frame.minY + 115
                    } ?? true
                    if inTopBand {
                        appendText(from: el, toSidebar: false)
                    }
                }
                guard d < 10 else { continue }
                for child in axVisibleOrDirectChildren(of: el, maxCount: 20) {
                    dq.append((child, d + 1))
                }
            }
        }

        // 2. Walk the window tree, putting toolbar/heading sub-pane titles into detailCandidates
        // and left-sidebar AXOutline selections into sidebarCandidates.
        var queue: [(element: AXUIElement, depth: Int, insideToolbar: Bool)] = [(window, 0, false)]
        var visited = 0
        while !queue.isEmpty && visited < maxNodes {
            let (element, depth, insideToolbar) = queue.removeFirst()
            visited += 1

            var roleRef: CFTypeRef?
            let role = (AXUIElementCopyAttributeValue(element, kAXRoleAttribute as CFString, &roleRef) == .success)
                ? (roleRef as? String ?? "")
                : ""

            if role == "AXOutline" {
                var selectedRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(element, kAXSelectedRowsAttribute as CFString, &selectedRef) == .success,
                   let selectedRows = selectedRef as? [AXUIElement]
                {
                    for row in selectedRows.prefix(4) {
                        collectSelectedRowTexts(from: row)
                    }
                }
                continue
            }

            let isHeaderRole = role == "AXHeading"
                || (insideToolbar && (role == "AXStaticText" || role == "AXHeading"))
            if isHeaderRole {
                appendText(from: element, toSidebar: false)
            }

            guard depth < maxDepth else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                let childInsideToolbar = insideToolbar || role == "AXToolbar"
                for child in children.prefix(20) {
                    queue.append((child, depth + 1, childInsideToolbar))
                }
            }
        }
        return detailCandidates + sidebarCandidates
    }

    private static let managedBrowserBundleIDsLower: Set<String> = Set(
        BrowserHardeningPolicy.managedBrowserBundleIdentifiers.map { $0.lowercased() }
    ).union(["com.apple.safari"])

    private static let chromiumBrowserBundleIDsLower: Set<String> = [
        "com.microsoft.edgemac",
        "com.microsoft.edgemac.beta",
        "com.microsoft.edgemac.dev",
        "com.microsoft.edgemac.canary",
        "com.google.chrome",
        "com.google.chrome.beta",
        "com.google.chrome.dev",
        "com.google.chrome.canary",
        "com.brave.browser",
        "com.brave.browser.beta",
        "com.brave.browser.nightly",
    ]

    private static let chromiumAppShimPrefixesLower: [String] = [
        "com.microsoft.edgemac.app.",
        "com.google.chrome.app.",
        "com.brave.browser.app.",
    ]

    private static let nonWebAreaChromeContainerRoles: Set<String> = [
        "AXToolbar",
        "AXMenuBar",
        "AXMenu",
        "AXButton",
        "AXPopUpButton",
        "AXTextField",
        "AXComboBox",
        "AXCheckBox",
        "AXRadioButton",
        "AXImage",
        "AXStaticText",
        "AXLink",
        "AXHeading",
        "AXScrollBar",
        "AXList",
        "AXTable",
        "AXOutline",
    ]

    @MainActor
    private static var manualAXEnabledPIDs: Set<pid_t> = []

    @MainActor
    private static var lastCleanWebContentScanByPID: [pid_t: (url: String, textFingerprint: UInt64, matcherFingerprint: UInt64)] = [:]

    @MainActor
    private static var lastCleanNativeContentScanByPID: [pid_t: (title: String, textFingerprint: UInt64, matcherFingerprint: UInt64)] = [:]

    @MainActor
    private static var embeddedWebEngineByBundleID: [String: Bool] = [:]

    internal static func selectPreferredNativeChildren<T>(
        visibleRows: [T]?,
        visibleChildren: [T]?,
        rows: [T]?,
        children: [T]?
    ) -> [T] {
        if let visibleRows, !visibleRows.isEmpty {
            return visibleRows
        }
        if let visibleChildren, !visibleChildren.isEmpty {
            return visibleChildren
        }
        if let rows, !rows.isEmpty {
            return rows
        }
        if let children, !children.isEmpty {
            return children
        }
        return []
    }

    internal static func activeContentPaneProbePoints(for windowRect: CGRect) -> [CGPoint] {
        guard windowRect.width > 320, windowRect.height > 200 else {
            return []
        }
        return [
            CGPoint(x: windowRect.minX + windowRect.width * 0.65, y: windowRect.minY + windowRect.height * 0.30),
            CGPoint(x: windowRect.minX + windowRect.width * 0.65, y: windowRect.minY + windowRect.height * 0.58),
            CGPoint(x: windowRect.minX + windowRect.width * 0.65, y: windowRect.minY + windowRect.height * 0.80),
            CGPoint(x: windowRect.minX + windowRect.width * 0.22, y: windowRect.minY + windowRect.height * 0.35),
        ]
    }

    internal static func shouldCollectNodeValue(role: String?, includeTextInputValues: Bool) -> Bool {
        if includeTextInputValues {
            return true
        }
        guard let role else {
            return true
        }
        return role != (kAXTextFieldRole as String)
            && role != (kAXComboBoxRole as String)
            && role != (kAXTextAreaRole as String)
    }

    private static let linkedWebKitCache = OSAllocatedUnfairLock<[String: Bool]>(initialState: [:])

    internal static func hasEmbeddedWebEngineFramework(bundleURL: URL?) -> Bool {
        guard let bundleURL else { return false }
        let frameworksURL = bundleURL
            .appendingPathComponent("Contents", isDirectory: true)
            .appendingPathComponent("Frameworks", isDirectory: true)
        guard let items = try? FileManager.default.contentsOfDirectory(atPath: frameworksURL.path) else {
            return false
        }
        return items.contains { BrowserHardeningPolicy.embeddedWebEngineFrameworkNames.contains($0) }
    }

    /// Lightweight cached check for embedded `WebKit.framework` / `WKWebView` usage inside an app bundle.
    public static func hasLinkedWebKitFramework(bundleURL: URL?) -> Bool {
        guard let bundleURL else { return false }
        let path = bundleURL.standardizedFileURL.path
        if let cached = linkedWebKitCache.withLock({ $0[path] }) {
            return cached
        }
        var found = false
        let bundle = Bundle(url: bundleURL)
        let executableURL = bundle?.executableURL
        if let executableURL,
           let attrs = try? FileManager.default.attributesOfItem(atPath: executableURL.path),
           let size = attrs[.size] as? Int,
           size > 0, size <= 80 * 1024 * 1024,
           let data = try? Data(contentsOf: executableURL, options: [.mappedIfSafe])
        {
            let needle = Data("/System/Library/Frameworks/WebKit.framework".utf8)
            found = data.range(of: needle) != nil
        }
        if !found {
            let frameworksURL = bundleURL.appendingPathComponent("Contents/Frameworks", isDirectory: true)
            if let items = try? FileManager.default.contentsOfDirectory(atPath: frameworksURL.path) {
                found = items.contains { $0.localizedCaseInsensitiveContains("WebKit") }
            }
        }
        let resolved = found
        linkedWebKitCache.withLock { $0[path] = resolved }
        return resolved
    }

    /// Reads canonical path + optional code-signing identifier & CDHash for a standalone executable binary.
    public static func inspectExecutableSignature(at url: URL) -> (canonicalPath: String, signingIdentifier: String?, cdHash: String?) {
        let canonical = url.resolvingSymlinksInPath().standardizedFileURL.path
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: canonical) as CFURL, SecCSFlags(), &staticCode) == errSecSuccess,
              let staticCode
        else {
            return (canonical, nil, nil)
        }
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any]
        else {
            return (canonical, nil, nil)
        }
        let sigID = (info[kSecCodeInfoIdentifier as String] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cdHashData = info[kSecCodeInfoUnique as String] as? Data
        let cdHash = cdHashData?.map { String(format: "%02x", $0) }.joined()
        return (canonical, (sigID?.isEmpty == false ? sigID : nil), cdHash)
    }

    private static func matchesTrustedScannerBinaryRule(
        _ app: NSRunningApplication,
        rules: Set<WebFilterPolicy.TrustedScannerBinaryRule>
    ) -> Bool {
        guard !rules.isEmpty, let execURL = app.executableURL else { return false }
        let canonical = execURL.resolvingSymlinksInPath().standardizedFileURL.path
        guard let matchingRule = rules.first(where: { $0.canonicalPath == canonical }) else {
            return false
        }
        if matchingRule.isUnsafeUnsignedTempPath { return false }
        if matchingRule.signingIdentifier != nil || matchingRule.cdHash != nil {
            let info = inspectExecutableSignature(at: URL(fileURLWithPath: canonical))
            if let expectedSig = matchingRule.signingIdentifier,
               info.signingIdentifier?.lowercased() != expectedSig.lowercased()
            {
                return false
            }
            if let expectedCD = matchingRule.cdHash,
               info.cdHash?.lowercased() != expectedCD.lowercased()
            {
                return false
            }
        }
        return true
    }

    @MainActor
    internal static func isEmbeddedWebEngineApp(_ app: NSRunningApplication) -> Bool {
        guard let bid = app.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !bid.isEmpty
        else {
            return hasEmbeddedWebEngineFramework(bundleURL: app.bundleURL)
        }
        if let cached = embeddedWebEngineByBundleID[bid] {
            return cached
        }
        let detected = hasEmbeddedWebEngineFramework(bundleURL: app.bundleURL)
        embeddedWebEngineByBundleID[bid] = detected
        return detected
    }

    public static func isManagedBrowserBundleID(_ bundleIdentifier: String?) -> Bool {
        guard let raw = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !raw.isEmpty
        else {
            return false
        }
        return managedBrowserBundleIDsLower.contains(raw)
    }

    internal static func isChromiumBrowserOrShimBundleID(_ bundleIdentifier: String?) -> Bool {
        guard let raw = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !raw.isEmpty
        else {
            return false
        }
        if chromiumBrowserBundleIDsLower.contains(raw)
            || raw == "com.google.chrome.for.testing"
            || raw == "org.chromium.chromium"
        {
            return true
        }
        return chromiumAppShimPrefixesLower.contains { raw.hasPrefix($0) }
    }

    private static func canScanWebAreaContent(bundleIdentifier: String?) -> Bool {
        if isManagedBrowserBundleID(bundleIdentifier) || isChromiumBrowserOrShimBundleID(bundleIdentifier) {
            return true
        }
        guard let raw = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return false
        }
        return raw.hasPrefix("com.apple.safari.webapp.")
    }

    internal struct WebAreaCandidate<Element> {
        let element: Element
        let url: String?
        let area: Double
        let containsFocus: Bool
    }

    private static func isWebHTTPURL(_ rawURL: String?) -> Bool {
        guard let lower = rawURL?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !lower.isEmpty
        else {
            return false
        }
        return lower.hasPrefix("https://") || lower.hasPrefix("http://")
    }

    private static func isInternalBrowserUIURL(_ rawURL: String?) -> Bool {
        guard let lower = rawURL?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !lower.isEmpty
        else {
            return false
        }
        return lower.hasPrefix("edge://")
            || lower.hasPrefix("chrome://")
            || lower.hasPrefix("brave://")
            || lower.hasPrefix("about:")
            || lower.hasPrefix("devtools://")
            || lower.hasPrefix("chrome-extension://")
            || lower.hasPrefix("extension://")
    }

    internal static func selectPrimaryWebAreas<Element>(
        _ candidates: [WebAreaCandidate<Element>],
        maxCount: Int = 2
    ) -> [Element] {
        guard !candidates.isEmpty, maxCount > 0 else { return [] }
        let nonTiny = candidates.filter { candidate in
            candidate.containsFocus || candidate.area <= 0 || candidate.area >= 15_000
        }
        let pool = nonTiny.isEmpty ? candidates : nonTiny
        let sorted = pool.sorted { lhs, rhs in
            if lhs.containsFocus != rhs.containsFocus {
                return lhs.containsFocus && !rhs.containsFocus
            }
            let lhsWeb = isWebHTTPURL(lhs.url)
            let rhsWeb = isWebHTTPURL(rhs.url)
            if lhsWeb != rhsWeb {
                return lhsWeb && !rhsWeb
            }
            let lhsInternal = isInternalBrowserUIURL(lhs.url)
            let rhsInternal = isInternalBrowserUIURL(rhs.url)
            if lhsInternal != rhsInternal {
                return !lhsInternal && rhsInternal
            }
            return lhs.area > rhs.area
        }
        var selected: [Element] = [sorted[0].element]
        if maxCount > 1, sorted.count > 1 {
            for candidate in sorted.dropFirst() {
                if selected.count >= maxCount { break }
                if candidate.containsFocus || (isWebHTTPURL(candidate.url) && (candidate.area <= 0 || candidate.area >= 15_000)) {
                    selected.append(candidate.element)
                }
            }
        }
        return selected
    }

    internal static func selectBalancedChildIndices(
        count: Int,
        maxTotal: Int = 80,
        tailBias: Int = 50
    ) -> [Int] {
        guard count > 0, maxTotal > 0 else { return [] }
        if count <= maxTotal {
            return Array(0 ..< count)
        }
        let clampedTail = min(max(0, tailBias), maxTotal)
        let tailStart = max(0, count - clampedTail)
        let headCount = min(tailStart, maxTotal - (count - tailStart))
        var result: [Int] = []
        result.reserveCapacity(min(count, maxTotal))
        // Visit newest bottom children first (reverse chronological), then top header children.
        for idx in stride(from: count - 1, through: tailStart, by: -1) {
            result.append(idx)
        }
        if headCount > 0 {
            result.append(contentsOf: 0 ..< headCount)
        }
        return result
    }

    internal static func sampleLongWebText(
        _ rawText: String,
        maxChars: Int = 32_768,
        chunkSize: Int = 8_192
    ) -> [String] {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, maxChars > 0, chunkSize > 0 else { return [] }

        func splitIntoChunks(_ slice: Substring) -> [String] {
            guard !slice.isEmpty else { return [] }
            var chunks: [String] = []
            var cursor = slice.startIndex
            while cursor < slice.endIndex {
                let next = slice.index(cursor, offsetBy: chunkSize, limitedBy: slice.endIndex) ?? slice.endIndex
                let piece = slice[cursor ..< next].trimmingCharacters(in: .whitespacesAndNewlines)
                if !piece.isEmpty {
                    chunks.append(piece)
                }
                cursor = next
            }
            return chunks
        }

        let totalCount = trimmed.count
        if totalCount <= maxChars {
            return splitIntoChunks(trimmed[...])
        }

        let tailBudget = max(1, maxChars / 2)
        let middleBudget = max(0, maxChars / 4)
        let headBudget = max(0, maxChars - tailBudget - middleBudget)

        let tailStart = trimmed.index(trimmed.endIndex, offsetBy: -tailBudget, limitedBy: trimmed.startIndex) ?? trimmed.startIndex
        let tailSlice = trimmed[tailStart ..< trimmed.endIndex]

        var result = splitIntoChunks(tailSlice)

        if middleBudget > 0 {
            let middleOffset = max(0, (totalCount - middleBudget) / 2)
            let midStart = trimmed.index(trimmed.startIndex, offsetBy: middleOffset, limitedBy: trimmed.endIndex) ?? trimmed.startIndex
            let midEnd = trimmed.index(midStart, offsetBy: middleBudget, limitedBy: tailStart) ?? tailStart
            if midStart < midEnd {
                result.append(contentsOf: splitIntoChunks(trimmed[midStart ..< midEnd]))
            }
        }

        if headBudget > 0 {
            let headEnd = trimmed.index(trimmed.startIndex, offsetBy: headBudget, limitedBy: tailStart) ?? tailStart
            if trimmed.startIndex < headEnd {
                result.append(contentsOf: splitIntoChunks(trimmed[trimmed.startIndex ..< headEnd]))
            }
        }

        return result
    }

    internal static func intersectsViewport(
        elementFrame: CGRect,
        viewport: CGRect,
        margin: CGFloat = 80
    ) -> Bool {
        guard viewport.width > 0, viewport.height > 0,
              elementFrame.width > 0, elementFrame.height > 0
        else {
            return true
        }
        return elementFrame.intersects(viewport.insetBy(dx: -margin, dy: -margin))
    }

    internal static func isHighRiskSocialOrChatApp(
        bundleIdentifier: String?,
        processName: String?
    ) -> Bool {
        let lowerID = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        let lowerName = processName?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        guard !lowerID.isEmpty || !lowerName.isEmpty else { return false }
        return WebFilterPolicy.keywordExemptionBlockedBrowserAndSocialTokens.contains { token in
            (!lowerID.isEmpty && lowerID.contains(token))
                || (!lowerName.isEmpty && lowerName.contains(token))
        }
    }

    internal static func shouldUseWholeDocumentTextMarker(
        isRealBrowserWebContent: Bool,
        isEmbeddedWebApp: Bool,
        webAreaURL: String? = nil,
        bundleIdentifier: String? = nil,
        processName: String? = nil
    ) -> Bool {
        if isRealBrowserWebContent {
            return true
        }
        if isWebHTTPURL(webAreaURL) {
            return true
        }
        if isEmbeddedWebApp && isHighRiskSocialOrChatApp(bundleIdentifier: bundleIdentifier, processName: processName) {
            return true
        }
        return false
    }

    internal static func shouldSkipZeroSizeTextExtraction(size: CGSize?) -> Bool {
        guard let sz = size else { return false }
        return sz.width < 1 || sz.height < 1
    }

    private static let zeroSizePrunableLeafRoles: Set<String> = [
        "AXStaticText",
        "AXTextField",
        "AXTextArea",
        "AXComboBox",
        "AXLink",
        "AXButton",
        "AXImage",
        "AXCheckBox",
        "AXRadioButton",
        "AXMenuItem",
    ]

    private static let zeroSizePrunableContainerRoles: Set<String> = [
        "AXScrollArea",
        "AXWebArea",
        "AXSplitGroup",
        "AXTabGroup",
    ]

    internal static func shouldPruneZeroSizeSubtree(
        role: String?,
        size: CGSize?,
        strictVisibleOnly: Bool
    ) -> Bool {
        guard let sz = size, (sz.width < 1 || sz.height < 1), let role else {
            return false
        }
        if zeroSizePrunableLeafRoles.contains(role) {
            return true
        }
        if strictVisibleOnly && zeroSizePrunableContainerRoles.contains(role) {
            return true
        }
        return false
    }

    internal static func clippedViewport(
        parentViewport: CGRect,
        containerRole: String?,
        containerFrame: CGRect?
    ) -> CGRect {
        guard containerRole == "AXScrollArea"
            || containerRole == "AXWebArea"
            || containerRole == "AXSplitGroup",
            let frame = containerFrame,
            frame.width >= 40,
            frame.height >= 40
        else {
            return parentViewport
        }
        if parentViewport.width > 0 && parentViewport.height > 0 {
            let inter = parentViewport.intersection(frame)
            return (inter.isNull || inter.width < 1 || inter.height < 1) ? CGRect.null : inter
        }
        return frame
    }

    private static func isElementHidden(_ element: AXUIElement) -> Bool {
        var hiddenRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, "AXHidden" as CFString, &hiddenRef) == .success,
              let val = hiddenRef
        else {
            return false
        }
        return (val as? Bool) ?? (val as? NSNumber)?.boolValue ?? false
    }

    private static func extractVisibleCharacterRangeValue(
        from element: AXUIElement,
        maxLength: Int
    ) -> (supported: Bool, text: String?) {
        var rangeRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, "AXVisibleCharacterRange" as CFString, &rangeRef) == .success,
              let rawRange = rangeRef,
              CFGetTypeID(rawRange) == AXValueGetTypeID()
        else {
            return (false, nil)
        }
        let axRange = rawRange as! AXValue
        guard AXValueGetType(axRange) == .cfRange else {
            return (false, nil)
        }
        var cfRange = CFRange(location: 0, length: 0)
        guard AXValueGetValue(axRange, .cfRange, &cfRange) else {
            return (false, nil)
        }
        if cfRange.length <= 0 {
            return (true, nil)
        }
        cfRange.length = min(cfRange.length, maxLength)
        guard let clampedRange = AXValueCreate(.cfRange, &cfRange) else {
            return (false, nil)
        }
        var textRef: CFTypeRef?
        guard AXUIElementCopyParameterizedAttributeValue(
            element,
            "AXStringForRange" as CFString,
            clampedRange,
            &textRef
        ) == .success else {
            return (false, nil)
        }
        return (true, textRef as? String)
    }

    internal static func webContentTextFingerprint(url: String?, texts: [String]) -> UInt64 {
        var hash: UInt64 = 14_695_981_039_346_656_037
        let fnvPrime: UInt64 = 1_099_511_628_211
        @inline(__always)
        func mix(_ str: String) {
            for byte in str.utf8 {
                hash ^= UInt64(byte)
                hash &*= fnvPrime
            }
            hash ^= 0x1F
            hash &*= fnvPrime
        }
        mix(url ?? "")
        for item in texts {
            mix(item)
        }
        return hash
    }

    private static let appleSignatureCache = OSAllocatedUnfairLock(initialState: [String: Bool]())

    public static func isVerifiedAppleSignedBundle(
        at bundleURL: URL?,
        expectedBundleIdentifier: String
    ) -> Bool {
        guard let bundleURL else { return false }
        let normalizedExpected = expectedBundleIdentifier
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        guard !normalizedExpected.isEmpty else { return false }

        let cacheKey = "\(bundleURL.path)|\(normalizedExpected)"
        if let cached = appleSignatureCache.withLock({ $0[cacheKey] }) {
            return cached
        }

        var result = false
        var staticCode: SecStaticCode?
        if SecStaticCodeCreateWithPath(bundleURL as CFURL, [], &staticCode) == errSecSuccess,
           let code = staticCode
        {
            var appleReq: SecRequirement?
            let passesAnchorApple: Bool
            if SecRequirementCreateWithString("anchor apple" as CFString, [], &appleReq) == errSecSuccess,
               let req = appleReq
            {
                passesAnchorApple = (SecStaticCodeCheckValidity(code, [], req) == errSecSuccess)
            } else {
                passesAnchorApple = false
            }

            var passesAppleStore = false
            if !passesAnchorApple,
               normalizedExpected.hasPrefix("com.apple."),
               WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers.contains(normalizedExpected)
            {
                var storeReq: SecRequirement?
                if SecRequirementCreateWithString(
                    "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9]" as CFString,
                    [],
                    &storeReq
                ) == errSecSuccess,
                   let req = storeReq,
                   SecStaticCodeCheckValidity(code, [], req) == errSecSuccess
                {
                    passesAppleStore = true
                }
            }

            if passesAnchorApple || passesAppleStore {
                var infoCF: CFDictionary?
                if SecCodeCopySigningInformation(code, [], &infoCF) == errSecSuccess,
                   let info = infoCF as? [String: Any],
                   let signingID = (info[kSecCodeInfoIdentifier as String] as? String)?.lowercased()
                {
                    result = (signingID == normalizedExpected)
                }
            }
        }

        let verifiedResult = result
        appleSignatureCache.withLock { $0[cacheKey] = verifiedResult }
        return verifiedResult
    }

    public static func isSafeAppleAppExempt(
        bundleIdentifier: String,
        isVerifiedAppleSigned: Bool,
        autoTrustSafeAppleApps: Bool,
        excludedBundleIdentifiers: Set<String> = []
    ) -> Bool {
        guard autoTrustSafeAppleApps, isVerifiedAppleSigned else { return false }
        let lower = bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers.contains(lower) else { return false }
        return !excludedBundleIdentifiers.contains { $0.lowercased() == lower }
    }

    @MainActor
    public static func scanActiveApplications(
        keywords: Set<String>,
        ignoredKeywords: Set<String> = [],
        allowedWebPatterns: Set<String> = [],
        allowlistExemptsKeywords: Bool = true,
        trustedBundleIdentifiers: Set<String> = [],
        autoTrustSafeAppleApps: Bool = true,
        selfPID: pid_t = ProcessInfo.processInfo.processIdentifier,
        onlyFrontmostAndManagedBrowsers: Bool = false,
        maxNodesPerWindow: Int = 60,
        maxDepthPerWindow: Int = 4,
        scanActiveBrowserWebContent: Bool = false,
        scanTypedTextFields: Bool = true,
        enableContextBrain: Bool = true,
        strictTopics: [String] = [],
        allowedContextNotes: [String] = []
    ) -> [KeywordWindowMatch] {
        guard !keywords.isEmpty || enableContextBrain else { return [] }
        let matcher = CompiledKeywordMatcher(
            blockedKeywords: keywords,
            ignoredKeywords: ignoredKeywords,
            allowedWebPatterns: allowedWebPatterns,
            allowlistExemptsKeywords: allowlistExemptsKeywords
        )
        return scanActiveApplications(
            matcher: matcher,
            trustedBundleIdentifiers: trustedBundleIdentifiers,
            autoTrustSafeAppleApps: autoTrustSafeAppleApps,
            selfPID: selfPID,
            onlyFrontmostAndManagedBrowsers: onlyFrontmostAndManagedBrowsers,
            maxNodesPerWindow: maxNodesPerWindow,
            maxDepthPerWindow: maxDepthPerWindow,
            scanActiveBrowserWebContent: scanActiveBrowserWebContent,
            scanTypedTextFields: scanTypedTextFields,
            enableContextBrain: enableContextBrain,
            strictTopics: strictTopics,
            allowedContextNotes: allowedContextNotes,
            allowedWebPatterns: allowedWebPatterns
        )
    }

    private static func evaluateMatchWithContextBrain(
        matchedKeyword: String,
        isSoftKeyword: Bool = false,
        appName: String,
        bundleIdentifier: String?,
        windowTitle: String,
        url: String?,
        texts: [String],
        isTypedInput: Bool,
        enableContextBrain: Bool,
        strictTopics: [String],
        allowedContextNotes: [String]
    ) -> ContextBrainEvaluation {
        if !enableContextBrain {
            return ContextBrainEvaluation(
                verdict: .block,
                score: 10,
                confidence: 1.0,
                reason: "brain_disabled",
                layer: isSoftKeyword ? "keyword_soft" : "keyword_hard"
            )
        }
        let joinedText = String(texts.joined(separator: "\n").prefix(4000))
        return ContextBrain.evaluateNativeAppContext(
            appName: appName,
            bundleIdentifier: bundleIdentifier,
            windowTitle: windowTitle,
            url: url,
            text: joinedText,
            matchedKeywords: isSoftKeyword ? [] : [matchedKeyword],
            softKeywords: isSoftKeyword ? [matchedKeyword] : [],
            isTypedInput: isTypedInput,
            strictTopics: strictTopics,
            allowedContextNotes: allowedContextNotes
        )
    }

    @MainActor
    private static var lastProactiveScanByPID: [pid_t: (signature: String, checkedAt: Date)] = [:]

    private static let proactiveSkipBundleIDs: Set<String> = [
        "com.apple.finder", "com.apple.dock", "com.apple.systempreferences",
        "com.apple.loginwindow", "com.apple.controlcenter", "com.apple.windowserver",
        "com.apple.systemuiserver", "com.apple.spotlight"
    ]

    @MainActor
    private static func isURLAllowedForProactive(
        url: String?,
        allowedDomains: Set<String>,
        allowedWebPatterns: Set<String>
    ) -> Bool {
        guard let url, !url.isEmpty,
              let comps = URLComponents(string: url),
              let host = comps.host?.lowercased(), !host.isEmpty else {
            return false
        }
        let cleanHost = host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
        for domain in allowedDomains {
            let d = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let cleanD = d.hasPrefix("www.") ? String(d.dropFirst(4)) : d
            if !cleanD.isEmpty && (cleanHost == cleanD || cleanHost.hasSuffix("." + cleanD)) {
                return true
            }
        }
        let reqPath = comps.path.isEmpty ? "/" : comps.path.lowercased()
        for rawPattern in allowedWebPatterns {
            let norm = KeywordMatcher.normalizeWebPattern(rawPattern)
            guard !norm.isEmpty else { continue }
            if let slashIdx = norm.firstIndex(of: "/") {
                let patHostRaw = String(norm[..<slashIdx])
                let patHost = patHostRaw.hasPrefix("www.") ? String(patHostRaw.dropFirst(4)) : patHostRaw
                let patPath = String(norm[slashIdx...])
                guard cleanHost == patHost || cleanHost.hasSuffix("." + patHost) else { continue }
                if reqPath == patPath || reqPath.hasPrefix(patPath.hasSuffix("/") ? patPath : patPath + "/") {
                    return true
                }
            } else {
                let patHost = norm.hasPrefix("www.") ? String(norm.dropFirst(4)) : norm
                if cleanHost == patHost || cleanHost.hasSuffix("." + patHost) {
                    return true
                }
            }
        }
        return false
    }

    private static func canonicalSmartShieldRule(for reason: String) -> String {
        switch reason {
        case "user_strict_topic", "telegram_user_strict_topic":
            return "smart-shield:strict-topic"
        case "proactive_search_intent", "search_query_strict", "typed_input_strict":
            return "smart-shield:sensitive-search"
        case "ml_proactive_high_risk", "proactive_high_risk":
            return "smart-shield:explicit-content"
        default:
            return "smart-shield:unsafe-content"
        }
    }

    @MainActor
    private static func evaluateProactiveWindowIfNeeded(
        pid: pid_t,
        appName: String,
        bundleIdentifier: String?,
        windowTitle: String,
        url: String?,
        texts: [String],
        isFrontmost: Bool,
        isTypedInput: Bool,
        enableContextBrain: Bool,
        strictTopics: [String],
        allowedContextNotes: [String],
        allowedDomains: Set<String>,
        allowedWebPatterns: Set<String>
    ) -> KeywordWindowMatch? {
        guard enableContextBrain else { return nil }
        let lowerBID = (bundleIdentifier ?? "").lowercased()
        if lowerBID.hasPrefix("com.blockerlab.") || proactiveSkipBundleIDs.contains(lowerBID) {
            return nil
        }
        if isURLAllowedForProactive(url: url, allowedDomains: allowedDomains, allowedWebPatterns: allowedWebPatterns) {
            return nil
        }
        let joinedText = String(texts.joined(separator: " ").prefix(1500))
        guard !joinedText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !windowTitle.isEmpty else {
            return nil
        }
        let sig = "\(isTypedInput ? "typed" : "view")|\(windowTitle)|\(url ?? "")|\(joinedText.hashValue)"
        let now = Date()
        if let prev = lastProactiveScanByPID[pid],
           prev.signature == sig,
           now.timeIntervalSince(prev.checkedAt) < 15.0
        {
            return nil
        }
        if lastProactiveScanByPID.count > 128 {
            lastProactiveScanByPID = lastProactiveScanByPID.filter { now.timeIntervalSince($0.value.checkedAt) < 60.0 }
        }
        lastProactiveScanByPID[pid] = (sig, now)

        let eval = ContextBrain.evaluateProactiveContext(
            appName: appName,
            bundleIdentifier: bundleIdentifier,
            windowTitle: windowTitle,
            url: url,
            text: joinedText,
            isSearchPage: ContextBrain.isSearchQueryURL(url),
            isTypedInput: isTypedInput,
            strictTopics: strictTopics,
            allowedContextNotes: allowedContextNotes
        )
        // Only enforce high-confidence .block hits; Session Risk Memory escalates repeated borderline hits.
        guard eval.verdict == .block else { return nil }
        return KeywordWindowMatch(
            pid: pid,
            processName: appName,
            keyword: canonicalSmartShieldRule(for: eval.reason),
            bundleIdentifier: bundleIdentifier,
            isFrontmost: isFrontmost,
            contextURL: url,
            contextTitle: windowTitle,
            contextSnippet: String(joinedText.prefix(800)),
            isTypedOrSearchInput: isTypedInput,
            tier1Verdict: eval.verdict,
            isProactive: true,
            isSoftKeyword: false,
            layer: eval.layer ?? "smart_shield_proactive",
            mlProbability: eval.mlProbability,
            brainSignals: eval.signals
        )
    }

    @MainActor
    public static func scanActiveApplications(
        matcher: CompiledKeywordMatcher,
        softMatcher: CompiledKeywordMatcher? = nil,
        trustedBundleIdentifiers: Set<String> = [],
        autoTrustSafeAppleApps: Bool = true,
        excludedAutoTrustedAppleBundleIDs: Set<String> = [],
        trustedScannerBinaryRules: Set<WebFilterPolicy.TrustedScannerBinaryRule> = [],
        extraScannedAppIdentifiers: Set<String> = [],
        keywordScope: KeywordBlockingScope = .allApps,
        selfPID: pid_t = ProcessInfo.processInfo.processIdentifier,
        onlyFrontmostAndManagedBrowsers: Bool = false,
        maxNodesPerWindow: Int = 60,
        maxDepthPerWindow: Int = 4,
        scanActiveBrowserWebContent: Bool = false,
        scanTypedTextFields: Bool = false,
        enableContextBrain: Bool = true,
        strictTopics: [String] = [],
        allowedContextNotes: [String] = [],
        allowedDomains: Set<String> = [],
        allowedWebPatterns: Set<String> = []
    ) -> [KeywordWindowMatch] {
        guard isAccessibilityGranted(), (!matcher.isEmpty || !(softMatcher?.isEmpty ?? true) || enableContextBrain) else {
            return []
        }

        let runningApps = NSWorkspace.shared.runningApplications
        var candidateApps: [NSRunningApplication] = []
        candidateApps.reserveCapacity(8)
        for app in runningApps {
            guard app.activationPolicy == .regular else { continue }
            if onlyFrontmostAndManagedBrowsers && !app.isActive && !isManagedBrowserBundleID(app.bundleIdentifier) {
                continue
            }
            candidateApps.append(app)
        }
        // Only resolve PIDs for regular candidate apps unless we're doing a full scan (avoids synchronous
        // `_LSCopyApplicationInformation` XPC on 200+ idle background agents every 500ms).
        let activeCachePIDs: Set<pid_t>? = onlyFrontmostAndManagedBrowsers
            ? nil
            : Set(runningApps.map(\.processIdentifier))
        if let activeCachePIDs {
            manualAXEnabledPIDs.formIntersection(activeCachePIDs)
            lastCleanWebContentScanByPID = lastCleanWebContentScanByPID.filter { activeCachePIDs.contains($0.key) }
            lastCleanNativeContentScanByPID = lastCleanNativeContentScanByPID.filter { activeCachePIDs.contains($0.key) }
        } else if manualAXEnabledPIDs.count > 64 || lastCleanWebContentScanByPID.count > 128 || lastCleanNativeContentScanByPID.count > 128 {
            let livePIDs = Set(runningApps.map(\.processIdentifier))
            manualAXEnabledPIDs.formIntersection(livePIDs)
            lastCleanWebContentScanByPID = lastCleanWebContentScanByPID.filter { livePIDs.contains($0.key) }
            lastCleanNativeContentScanByPID = lastCleanNativeContentScanByPID.filter { livePIDs.contains($0.key) }
        }

        let normalizedTrusted = Set(trustedBundleIdentifiers.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
        let normalizedExtraScanned = Set(extraScannedAppIdentifiers.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
        let normalizedExcludedApple = Set(excludedAutoTrustedAppleBundleIDs.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
        var matches: [KeywordWindowMatch] = []
        for app in candidateApps {
            let pid = app.processIdentifier
            guard pid > 1, pid != selfPID else {
                continue
            }
            if matchesTrustedScannerBinaryRule(app, rules: trustedScannerBinaryRules) {
                continue
            }
            if let bid = app.bundleIdentifier?.lowercased() {
                if normalizedTrusted.contains(bid),
                   AppProcessTrustInspector.isTrustedSignedApp(app, expectedBundleIdentifier: bid)
                {
                    continue
                }
                if exemptBundleIDs.contains(bid) {
                    let isVerifiedSystemTarget = (bid == "com.apple.finder" || bid == "com.apple.systempreferences")
                        && AppProcessTrustInspector.isVerifiedAppleSystemApp(app, expectedSigningIdentifier: bid)
                    let isVerifiedSelf = (bid == "com.blockerlab.coreguard" || bid == "com.blockerlab.coreguard.app")
                        && AppProcessTrustInspector.isVerifiedSelfOrCompanionApp(app)
                    if isVerifiedSystemTarget || isVerifiedSelf {
                        continue
                    }
                }
                if defaultDeveloperToolExemptBundleIDs.contains(bid),
                   AppProcessTrustInspector.isTrustedSignedApp(app, expectedBundleIdentifier: bid)
                {
                    continue
                }
                if autoTrustSafeAppleApps
                    && WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers.contains(bid)
                    && !normalizedExcludedApple.contains(bid)
                    && isSafeAppleAppExempt(
                        bundleIdentifier: bid,
                        isVerifiedAppleSigned: isVerifiedAppleSignedBundle(at: app.bundleURL, expectedBundleIdentifier: bid),
                        autoTrustSafeAppleApps: autoTrustSafeAppleApps,
                        excludedBundleIdentifiers: normalizedExcludedApple
                    )
                {
                    continue
                }
            }

            let appName = app.localizedName ?? "PID \(pid)"
            let isManagedBrowser = isManagedBrowserBundleID(app.bundleIdentifier)
            let canScanWebContent = canScanWebAreaContent(bundleIdentifier: app.bundleIdentifier)
            let isDevIDEWithEmbeddedBrowser = app.bundleIdentifier.map {
                developerIDEsWithEmbeddedBrowserBundleIDs.contains($0.lowercased())
            } ?? false
            let isEmbeddedWebApp = !isManagedBrowser && !canScanWebContent && !isDevIDEWithEmbeddedBrowser
                && (isEmbeddedWebEngineApp(app) || hasLinkedWebKitFramework(bundleURL: app.bundleURL))
            let isSocialChatApp = isHighRiskSocialOrChatApp(bundleIdentifier: app.bundleIdentifier, processName: appName)
            let isExtraScannedApp: Bool = {
                if let bid = app.bundleIdentifier?.lowercased(), normalizedExtraScanned.contains(bid) {
                    return true
                }
                if let execPath = app.executableURL?.resolvingSymlinksInPath().standardizedFileURL.path.lowercased(),
                   normalizedExtraScanned.contains(execPath)
                {
                    return true
                }
                return normalizedExtraScanned.contains(appName.lowercased())
            }()
            // In Browsers & In-App Web Apps mode, only scan full windows for browsers, embedded web-engine/WKWebView apps,
            // social/chat apps, and user-added extra apps. Other active native apps are probed dynamically for AXWebArea only.
            let webAreaOnlyDynamicProbe = (keywordScope == .browsersAndWebApps)
                && !isManagedBrowser
                && !canScanWebContent
                && !isDevIDEWithEmbeddedBrowser
                && !isEmbeddedWebApp
                && !isSocialChatApp
                && !isExtraScannedApp
            if webAreaOnlyDynamicProbe && !scanActiveBrowserWebContent {
                continue
            }
            let isAXManualBrowser = isChromiumBrowserOrShimBundleID(app.bundleIdentifier)
                || app.bundleIdentifier?.lowercased() == "org.mozilla.firefox"
            let axApp = AXUIElementCreateApplication(pid)

            if scanActiveBrowserWebContent && app.isActive && ((canScanWebContent && isAXManualBrowser) || isEmbeddedWebApp || isDevIDEWithEmbeddedBrowser) && !manualAXEnabledPIDs.contains(pid) {
                _ = AXUIElementSetAttributeValue(axApp, "AXManualAccessibility" as CFString, kCFBooleanTrue)
            }

            var windowsToScan: [AXUIElement] = []
            var focusedWindowRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(axApp, kAXFocusedWindowAttribute as CFString, &focusedWindowRef) == .success,
               let focusedWin = focusedWindowRef
            {
                windowsToScan.append(focusedWin as! AXUIElement)
            }
            var mainWindowRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(axApp, kAXMainWindowAttribute as CFString, &mainWindowRef) == .success,
               let mainWin = mainWindowRef
            {
                let mainAX = mainWin as! AXUIElement
                if !windowsToScan.contains(where: { CFEqual($0, mainAX) }) {
                    windowsToScan.append(mainAX)
                }
            }
            if !isManagedBrowser || app.isActive {
                var windowsRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(axApp, kAXWindowsAttribute as CFString, &windowsRef) == .success,
                   let windows = windowsRef as? [AXUIElement]
                {
                    for window in windows.prefix(isManagedBrowser ? 4 : 8) {
                        if !windowsToScan.contains(where: { CFEqual($0, window) }) {
                            windowsToScan.append(window)
                        }
                    }
                }
            } else if windowsToScan.count > 1 {
                windowsToScan = Array(windowsToScan.prefix(1))
            }

            var focusedElem: AXUIElement?
            if (!isManagedBrowser || app.isActive) && (scanTypedTextFields || (scanActiveBrowserWebContent && (canScanWebContent || app.isActive))) {
                var focusedElemRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(axApp, kAXFocusedUIElementAttribute as CFString, &focusedElemRef) == .success,
                   let rawFocused = focusedElemRef
                {
                    focusedElem = (rawFocused as! AXUIElement)
                }
            }

            let activeWebAreas: [AXUIElement] = (canScanWebContent && app.isActive)
                ? (windowsToScan.first.map { findWebAreas(in: $0, axApp: axApp, focusedElement: focusedElem) } ?? [])
                : []
            let activeWebArea = activeWebAreas.first
            let activeTabURL: String? = canScanWebContent
                ? windowsToScan.first.flatMap { extractActiveBrowserTabURL(from: $0, webArea: activeWebArea) }
                : nil

            if !isDevIDEWithEmbeddedBrowser && (!isManagedBrowser || app.isActive) {
                if isCoreVetoOrSafeBrowserUIURL(activeTabURL) {
                    // Never self-flee or kill the browser on CoreVeto's own UI or safe browser settings pages.
                    continue
                }
                var focusedTexts: [String] = []
                if let activeTabURL {
                    focusedTexts.append(activeTabURL)
                }
                if !isManagedBrowser, let name = app.localizedName {
                    focusedTexts.append(name)
                }
                if scanTypedTextFields,
                   let focusedElem,
                   !isElementHidden(focusedElem),
                   !shouldSkipZeroSizeTextExtraction(size: elementSize(of: focusedElem))
                {
                    collectElementStrings(from: focusedElem, into: &focusedTexts)
                }
                if let matchedKeyword = matcher.findMatch(
                    in: focusedTexts,
                    browserTabURL: activeTabURL,
                    restrictAllowlistToBrowserURL: true
                ) {
                    let evaluation = evaluateMatchWithContextBrain(
                        matchedKeyword: matchedKeyword,
                        isSoftKeyword: false,
                        appName: appName,
                        bundleIdentifier: app.bundleIdentifier,
                        windowTitle: "",
                        url: activeTabURL,
                        texts: focusedTexts,
                        isTypedInput: true,
                        enableContextBrain: enableContextBrain,
                        strictTopics: strictTopics,
                        allowedContextNotes: allowedContextNotes
                    )
                    if evaluation.verdict == .allow {
                        continue
                    }
                    lastCleanWebContentScanByPID.removeValue(forKey: pid)
                    matches.append(
                        KeywordWindowMatch(
                            pid: pid,
                            processName: appName,
                            keyword: matchedKeyword,
                            bundleIdentifier: app.bundleIdentifier,
                            isFrontmost: app.isActive,
                            contextURL: activeTabURL,
                            contextSnippet: String(focusedTexts.joined(separator: " ").prefix(400)),
                            isTypedOrSearchInput: true,
                            tier1Verdict: evaluation.verdict,
                            isSoftKeyword: false,
                            layer: evaluation.layer ?? "keyword_hard",
                            mlProbability: evaluation.mlProbability,
                            brainSignals: evaluation.signals
                        )
                    )
                    continue
                } else if let softMatch = softMatcher?.findMatch(
                    in: focusedTexts,
                    browserTabURL: activeTabURL,
                    restrictAllowlistToBrowserURL: true
                ) {
                    let evaluation = evaluateMatchWithContextBrain(
                        matchedKeyword: softMatch,
                        isSoftKeyword: true,
                        appName: appName,
                        bundleIdentifier: app.bundleIdentifier,
                        windowTitle: "",
                        url: activeTabURL,
                        texts: focusedTexts,
                        isTypedInput: true,
                        enableContextBrain: enableContextBrain,
                        strictTopics: strictTopics,
                        allowedContextNotes: allowedContextNotes
                    )
                    if evaluation.verdict != .allow {
                        lastCleanWebContentScanByPID.removeValue(forKey: pid)
                        matches.append(
                            KeywordWindowMatch(
                                pid: pid,
                                processName: appName,
                                keyword: softMatch,
                                bundleIdentifier: app.bundleIdentifier,
                                isFrontmost: app.isActive,
                                contextURL: activeTabURL,
                                contextSnippet: String(focusedTexts.joined(separator: " ").prefix(400)),
                                isTypedOrSearchInput: true,
                                tier1Verdict: evaluation.verdict,
                                isSoftKeyword: true,
                                layer: evaluation.layer ?? "context_brain",
                                mlProbability: evaluation.mlProbability,
                                brainSignals: evaluation.signals
                            )
                        )
                        continue
                    }
                } else if enableContextBrain && !focusedTexts.isEmpty {
                    if let proactiveTyped = evaluateProactiveWindowIfNeeded(
                        pid: pid,
                        appName: appName,
                        bundleIdentifier: app.bundleIdentifier,
                        windowTitle: "",
                        url: activeTabURL,
                        texts: focusedTexts,
                        isFrontmost: app.isActive,
                        isTypedInput: true,
                        enableContextBrain: enableContextBrain,
                        strictTopics: strictTopics,
                        allowedContextNotes: allowedContextNotes,
                        allowedDomains: allowedDomains,
                        allowedWebPatterns: allowedWebPatterns
                    ) {
                        lastCleanWebContentScanByPID.removeValue(forKey: pid)
                        matches.append(proactiveTyped)
                        continue
                    }
                }
            }

            var matchedWindow = false
            var nativeDiscoveredWebAreas: [AXUIElement] = []
            for (idx, window) in windowsToScan.enumerated() {
                if isDevIDEWithEmbeddedBrowser || webAreaOnlyDynamicProbe {
                    // Never scan code editors, diffs, or unrelated native app text;
                    // only embedded browser AXWebAreas are scanned below.
                    break
                }
                var windowTexts: [String] = []
                let windowTabURL: String?
                if isManagedBrowser {
                    if idx > 0 && app.isActive {
                        // Never escalate kills on the active tab due to an unfocused background window.
                        continue
                    }
                    windowTabURL = (idx == 0)
                        ? activeTabURL
                        : extractActiveBrowserTabURL(from: window, webArea: nil)
                    if isCoreVetoOrSafeBrowserUIURL(windowTabURL) {
                        continue
                    }
                    collectManagedBrowserWindowTexts(from: window, activeTabURL: windowTabURL, into: &windowTexts)
                } else if idx == 0 && app.isActive && scanActiveBrowserWebContent {
                    windowTabURL = activeTabURL
                    let scanResult = collectActiveNativeWindowTexts(
                        from: window,
                        axApp: axApp,
                        pid: pid,
                        focusedElement: focusedElem,
                        includeTextInputValues: scanTypedTextFields,
                        strictVisibleOnly: isEmbeddedWebApp
                    )
                    windowTexts = scanResult.texts
                    nativeDiscoveredWebAreas = scanResult.discoveredWebAreas

                    var titleRef: CFTypeRef?
                    _ = AXUIElementCopyAttributeValue(window, kAXTitleAttribute as CFString, &titleRef)
                    let windowTitle = (titleRef as? String) ?? ""
                    let fingerprint = webContentTextFingerprint(url: windowTitle, texts: windowTexts)
                    if nativeDiscoveredWebAreas.isEmpty,
                       let cached = lastCleanNativeContentScanByPID[pid],
                       cached.title == windowTitle,
                       cached.textFingerprint == fingerprint,
                       cached.matcherFingerprint == matcher.contentFingerprint
                    {
                        continue
                    }
                    if let matchedKeyword = matcher.findMatch(
                        in: windowTexts,
                        browserTabURL: windowTabURL,
                        restrictAllowlistToBrowserURL: true
                    ) {
                        let evaluation = evaluateMatchWithContextBrain(
                            matchedKeyword: matchedKeyword,
                            isSoftKeyword: false,
                            appName: appName,
                            bundleIdentifier: app.bundleIdentifier,
                            windowTitle: windowTitle,
                            url: windowTabURL,
                            texts: windowTexts,
                            isTypedInput: false,
                            enableContextBrain: enableContextBrain,
                            strictTopics: strictTopics,
                            allowedContextNotes: allowedContextNotes
                        )
                        if evaluation.verdict == .allow {
                            if nativeDiscoveredWebAreas.isEmpty && !isEmbeddedWebApp {
                                lastCleanNativeContentScanByPID[pid] = (
                                    windowTitle,
                                    fingerprint,
                                    matcher.contentFingerprint
                                )
                            }
                            continue
                        }
                        lastCleanNativeContentScanByPID.removeValue(forKey: pid)
                        lastCleanWebContentScanByPID.removeValue(forKey: pid)
                        let snippet = String(windowTexts.joined(separator: " ").prefix(800))
                        matches.append(
                            KeywordWindowMatch(
                                pid: pid,
                                processName: appName,
                                keyword: matchedKeyword,
                                bundleIdentifier: app.bundleIdentifier,
                                isFrontmost: app.isActive,
                                contextURL: windowTabURL,
                                contextTitle: windowTitle,
                                contextSnippet: snippet,
                                isTypedOrSearchInput: false,
                                tier1Verdict: evaluation.verdict,
                                isSoftKeyword: false,
                                layer: evaluation.layer ?? "keyword_hard",
                                mlProbability: evaluation.mlProbability,
                                brainSignals: evaluation.signals
                            )
                        )
                        matchedWindow = true
                        break
                    } else if let softMatch = softMatcher?.findMatch(
                        in: windowTexts,
                        browserTabURL: windowTabURL,
                        restrictAllowlistToBrowserURL: true
                    ) {
                        let evaluation = evaluateMatchWithContextBrain(
                            matchedKeyword: softMatch,
                            isSoftKeyword: true,
                            appName: appName,
                            bundleIdentifier: app.bundleIdentifier,
                            windowTitle: windowTitle,
                            url: windowTabURL,
                            texts: windowTexts,
                            isTypedInput: false,
                            enableContextBrain: enableContextBrain,
                            strictTopics: strictTopics,
                            allowedContextNotes: allowedContextNotes
                        )
                        if evaluation.verdict != .allow {
                            lastCleanNativeContentScanByPID.removeValue(forKey: pid)
                            lastCleanWebContentScanByPID.removeValue(forKey: pid)
                            let snippet = String(windowTexts.joined(separator: " ").prefix(800))
                            matches.append(
                                KeywordWindowMatch(
                                    pid: pid,
                                    processName: appName,
                                    keyword: softMatch,
                                    bundleIdentifier: app.bundleIdentifier,
                                    isFrontmost: app.isActive,
                                    contextURL: windowTabURL,
                                    contextTitle: windowTitle,
                                    contextSnippet: snippet,
                                    isTypedOrSearchInput: false,
                                    tier1Verdict: evaluation.verdict,
                                    isSoftKeyword: true,
                                    layer: evaluation.layer ?? "context_brain",
                                    mlProbability: evaluation.mlProbability,
                                    brainSignals: evaluation.signals
                                )
                            )
                            matchedWindow = true
                            break
                        }
                        if nativeDiscoveredWebAreas.isEmpty && !isEmbeddedWebApp {
                            lastCleanNativeContentScanByPID[pid] = (
                                windowTitle,
                                fingerprint,
                                matcher.contentFingerprint
                            )
                        }
                        continue
                    } else if nativeDiscoveredWebAreas.isEmpty && !isEmbeddedWebApp {
                        if let proactiveHit = evaluateProactiveWindowIfNeeded(
                            pid: pid,
                            appName: appName,
                            bundleIdentifier: app.bundleIdentifier,
                            windowTitle: windowTitle,
                            url: windowTabURL,
                            texts: windowTexts,
                            isFrontmost: app.isActive,
                            isTypedInput: false,
                            enableContextBrain: enableContextBrain,
                            strictTopics: strictTopics,
                            allowedContextNotes: allowedContextNotes,
                            allowedDomains: allowedDomains,
                            allowedWebPatterns: allowedWebPatterns
                        ) {
                            matches.append(proactiveHit)
                            matchedWindow = true
                            break
                        }
                        lastCleanNativeContentScanByPID[pid] = (
                            windowTitle,
                            fingerprint,
                            matcher.contentFingerprint
                        )
                    }
                    continue
                } else {
                    windowTabURL = (idx == 0) ? activeTabURL : nil
                    collectTexts(
                        from: window,
                        into: &windowTexts,
                        maxNodes: maxNodesPerWindow,
                        maxDepth: maxDepthPerWindow,
                        includeTextInputValues: scanTypedTextFields
                    )
                }
                if let matchedKeyword = matcher.findMatch(
                    in: windowTexts,
                    browserTabURL: windowTabURL,
                    restrictAllowlistToBrowserURL: true
                ) {
                    var titleRef: CFTypeRef?
                    _ = AXUIElementCopyAttributeValue(window, kAXTitleAttribute as CFString, &titleRef)
                    let windowTitle = (titleRef as? String) ?? ""
                    let evaluation = evaluateMatchWithContextBrain(
                        matchedKeyword: matchedKeyword,
                        isSoftKeyword: false,
                        appName: appName,
                        bundleIdentifier: app.bundleIdentifier,
                        windowTitle: windowTitle,
                        url: windowTabURL,
                        texts: windowTexts,
                        isTypedInput: false,
                        enableContextBrain: enableContextBrain,
                        strictTopics: strictTopics,
                        allowedContextNotes: allowedContextNotes
                    )
                    if evaluation.verdict == .allow {
                        continue
                    }
                    lastCleanWebContentScanByPID.removeValue(forKey: pid)
                    lastCleanNativeContentScanByPID.removeValue(forKey: pid)
                    let snippet = String(windowTexts.joined(separator: " ").prefix(800))
                    matches.append(
                        KeywordWindowMatch(
                            pid: pid,
                            processName: appName,
                            keyword: matchedKeyword,
                            bundleIdentifier: app.bundleIdentifier,
                            isFrontmost: app.isActive,
                            contextURL: windowTabURL,
                            contextTitle: windowTitle,
                            contextSnippet: snippet,
                            isTypedOrSearchInput: false,
                            tier1Verdict: evaluation.verdict,
                            isSoftKeyword: false,
                            layer: evaluation.layer ?? "keyword_hard",
                            mlProbability: evaluation.mlProbability,
                            brainSignals: evaluation.signals
                        )
                    )
                    matchedWindow = true
                    break
                } else if let softMatch = softMatcher?.findMatch(
                    in: windowTexts,
                    browserTabURL: windowTabURL,
                    restrictAllowlistToBrowserURL: true
                ) {
                    var titleRef: CFTypeRef?
                    _ = AXUIElementCopyAttributeValue(window, kAXTitleAttribute as CFString, &titleRef)
                    let windowTitle = (titleRef as? String) ?? ""
                    let evaluation = evaluateMatchWithContextBrain(
                        matchedKeyword: softMatch,
                        isSoftKeyword: true,
                        appName: appName,
                        bundleIdentifier: app.bundleIdentifier,
                        windowTitle: windowTitle,
                        url: windowTabURL,
                        texts: windowTexts,
                        isTypedInput: false,
                        enableContextBrain: enableContextBrain,
                        strictTopics: strictTopics,
                        allowedContextNotes: allowedContextNotes
                    )
                    if evaluation.verdict != .allow {
                        lastCleanWebContentScanByPID.removeValue(forKey: pid)
                        lastCleanNativeContentScanByPID.removeValue(forKey: pid)
                        let snippet = String(windowTexts.joined(separator: " ").prefix(800))
                        matches.append(
                            KeywordWindowMatch(
                                pid: pid,
                                processName: appName,
                                keyword: softMatch,
                                bundleIdentifier: app.bundleIdentifier,
                                isFrontmost: app.isActive,
                                contextURL: windowTabURL,
                                contextTitle: windowTitle,
                                contextSnippet: snippet,
                                isTypedOrSearchInput: false,
                                tier1Verdict: evaluation.verdict,
                                isSoftKeyword: true,
                                layer: evaluation.layer ?? "context_brain",
                                mlProbability: evaluation.mlProbability,
                                brainSignals: evaluation.signals
                            )
                        )
                        matchedWindow = true
                        break
                    }
                } else {
                    var titleRef: CFTypeRef?
                    _ = AXUIElementCopyAttributeValue(window, kAXTitleAttribute as CFString, &titleRef)
                    let windowTitle = (titleRef as? String) ?? ""
                    if let proactiveHit = evaluateProactiveWindowIfNeeded(
                        pid: pid,
                        appName: appName,
                        bundleIdentifier: app.bundleIdentifier,
                        windowTitle: windowTitle,
                        url: windowTabURL,
                        texts: windowTexts,
                        isFrontmost: app.isActive,
                        isTypedInput: false,
                        enableContextBrain: enableContextBrain,
                        strictTopics: strictTopics,
                        allowedContextNotes: allowedContextNotes,
                        allowedDomains: allowedDomains,
                        allowedWebPatterns: allowedWebPatterns
                    ) {
                        matches.append(proactiveHit)
                        matchedWindow = true
                        break
                    }
                }
            }
            guard !matchedWindow else { continue }

            if scanActiveBrowserWebContent,
               app.isActive,
               (canScanWebContent || !nativeDiscoveredWebAreas.isEmpty || isEmbeddedWebApp || isDevIDEWithEmbeddedBrowser || webAreaOnlyDynamicProbe),
               let firstWindow = windowsToScan.first
            {
                let webAreas: [AXUIElement]
                if !nativeDiscoveredWebAreas.isEmpty {
                    webAreas = nativeDiscoveredWebAreas
                } else if !activeWebAreas.isEmpty {
                    webAreas = activeWebAreas
                } else {
                    webAreas = findWebAreas(in: firstWindow, axApp: axApp, focusedElement: focusedElem)
                }
                var extractedAnyWebText = false
                var foundWebMatch = false
                var primaryCleanCandidate: (url: String, fingerprint: UInt64)?

                for (waIndex, webArea) in webAreas.enumerated() {
                    let resolvedURL = extractActiveBrowserTabURL(from: firstWindow, webArea: webArea) ?? activeTabURL
                    if isDevIDEWithEmbeddedBrowser
                        && !shouldScanEmbeddedBrowserWebArea(bundleIdentifier: app.bundleIdentifier, webAreaURL: resolvedURL)
                    {
                        continue
                    }
                    if isCoreVetoOrSafeBrowserUIURL(resolvedURL) {
                        continue
                    }
                    let useWholeDocMarkerBase = shouldUseWholeDocumentTextMarker(
                        isRealBrowserWebContent: canScanWebContent,
                        isEmbeddedWebApp: isEmbeddedWebApp,
                        webAreaURL: resolvedURL,
                        bundleIdentifier: app.bundleIdentifier,
                        processName: appName
                    )
                    // Avoid dumping Shadow-DOM recent-search dropdowns when focused on an empty search box
                    // on a clean page; structured BFS still scans visible page content and typing triggers immediately.
                    let focusedIsEmptySearch: Bool = {
                        guard let focusedElem, !ContextBrain.isSearchQueryURL(resolvedURL) else { return false }
                        let snap = readWebNodeSnapshot(of: focusedElem)
                        return isEmptySearchInputElement(
                            role: snap.role,
                            subrole: snap.subrole,
                            value: snap.value,
                            title: snap.title,
                            description: snap.description
                        )
                    }()
                    let useWholeDocMarker = useWholeDocMarkerBase && !focusedIsEmptySearch
                    let extractedTexts = collectWebAreaTexts(
                        from: webArea,
                        focusedElement: focusedElem,
                        includeTextInputValues: scanTypedTextFields,
                        allowWholeDocumentTextMarker: useWholeDocMarker,
                        strictVisibleOnly: !useWholeDocMarkerBase
                    )
                    if !extractedTexts.isEmpty {
                        extractedAnyWebText = true
                    }
                    let fingerprint = webContentTextFingerprint(url: resolvedURL, texts: extractedTexts)
                    if waIndex == 0 {
                        if let cached = lastCleanWebContentScanByPID[pid],
                           cached.url == (resolvedURL ?? ""),
                           cached.textFingerprint == fingerprint,
                           cached.matcherFingerprint == matcher.contentFingerprint
                        {
                            continue
                        }
                        primaryCleanCandidate = (resolvedURL ?? "", fingerprint)
                    }

                    var webAreaTexts: [String] = []
                    if let resolvedURL {
                        webAreaTexts.append(resolvedURL)
                    }
                    webAreaTexts.append(contentsOf: extractedTexts)
                    if let matchedKeyword = matcher.findMatch(
                        in: webAreaTexts,
                        browserTabURL: resolvedURL,
                        restrictAllowlistToBrowserURL: true
                    ) {
                        var titleRef: CFTypeRef?
                        _ = AXUIElementCopyAttributeValue(firstWindow, kAXTitleAttribute as CFString, &titleRef)
                        let windowTitle = (titleRef as? String) ?? ""
                        let evaluation = evaluateMatchWithContextBrain(
                            matchedKeyword: matchedKeyword,
                            isSoftKeyword: false,
                            appName: appName,
                            bundleIdentifier: app.bundleIdentifier,
                            windowTitle: windowTitle,
                            url: resolvedURL,
                            texts: webAreaTexts,
                            isTypedInput: false,
                            enableContextBrain: enableContextBrain,
                            strictTopics: strictTopics,
                            allowedContextNotes: allowedContextNotes
                        )
                        if evaluation.verdict == .allow {
                            continue
                        }
                        lastCleanWebContentScanByPID.removeValue(forKey: pid)
                        lastCleanNativeContentScanByPID.removeValue(forKey: pid)
                        let snippet = String(webAreaTexts.joined(separator: " ").prefix(800))
                        matches.append(
                            KeywordWindowMatch(
                                pid: pid,
                                processName: appName,
                                keyword: matchedKeyword,
                                bundleIdentifier: app.bundleIdentifier,
                                isFrontmost: app.isActive,
                                contextURL: resolvedURL,
                                contextTitle: windowTitle,
                                contextSnippet: snippet,
                                isTypedOrSearchInput: false,
                                tier1Verdict: evaluation.verdict,
                                isSoftKeyword: false,
                                layer: evaluation.layer ?? "keyword_hard",
                                mlProbability: evaluation.mlProbability,
                                brainSignals: evaluation.signals
                            )
                        )
                        foundWebMatch = true
                        break
                    } else if let softMatch = softMatcher?.findMatch(
                        in: webAreaTexts,
                        browserTabURL: resolvedURL,
                        restrictAllowlistToBrowserURL: true
                    ) {
                        var titleRef: CFTypeRef?
                        _ = AXUIElementCopyAttributeValue(firstWindow, kAXTitleAttribute as CFString, &titleRef)
                        let windowTitle = (titleRef as? String) ?? ""
                        let evaluation = evaluateMatchWithContextBrain(
                            matchedKeyword: softMatch,
                            isSoftKeyword: true,
                            appName: appName,
                            bundleIdentifier: app.bundleIdentifier,
                            windowTitle: windowTitle,
                            url: resolvedURL,
                            texts: webAreaTexts,
                            isTypedInput: false,
                            enableContextBrain: enableContextBrain,
                            strictTopics: strictTopics,
                            allowedContextNotes: allowedContextNotes
                        )
                        if evaluation.verdict != .allow {
                            lastCleanWebContentScanByPID.removeValue(forKey: pid)
                            lastCleanNativeContentScanByPID.removeValue(forKey: pid)
                            let snippet = String(webAreaTexts.joined(separator: " ").prefix(800))
                            matches.append(
                                KeywordWindowMatch(
                                    pid: pid,
                                    processName: appName,
                                    keyword: softMatch,
                                    bundleIdentifier: app.bundleIdentifier,
                                    isFrontmost: app.isActive,
                                    contextURL: resolvedURL,
                                    contextTitle: windowTitle,
                                    contextSnippet: snippet,
                                    isTypedOrSearchInput: false,
                                    tier1Verdict: evaluation.verdict,
                                    isSoftKeyword: true,
                                    layer: evaluation.layer ?? "context_brain",
                                    mlProbability: evaluation.mlProbability,
                                    brainSignals: evaluation.signals
                                )
                            )
                            foundWebMatch = true
                            break
                        }
                    } else if let proactiveHit = evaluateProactiveWindowIfNeeded(
                        pid: pid,
                        appName: appName,
                        bundleIdentifier: app.bundleIdentifier,
                        windowTitle: {
                            var titleRef: CFTypeRef?
                            _ = AXUIElementCopyAttributeValue(firstWindow, kAXTitleAttribute as CFString, &titleRef)
                            return (titleRef as? String) ?? ""
                        }(),
                        url: resolvedURL,
                        texts: webAreaTexts,
                        isFrontmost: app.isActive,
                        isTypedInput: false,
                        enableContextBrain: enableContextBrain,
                        strictTopics: strictTopics,
                        allowedContextNotes: allowedContextNotes,
                        allowedDomains: allowedDomains,
                        allowedWebPatterns: allowedWebPatterns
                    ) {
                        matches.append(proactiveHit)
                        foundWebMatch = true
                        break
                    }
                }

                if extractedAnyWebText {
                    if isAXManualBrowser || isEmbeddedWebApp {
                        manualAXEnabledPIDs.insert(pid)
                    }
                    if !foundWebMatch, let primaryCleanCandidate {
                        lastCleanWebContentScanByPID[pid] = (
                            primaryCleanCandidate.url,
                            primaryCleanCandidate.fingerprint,
                            matcher.contentFingerprint
                        )
                    }
                } else {
                    manualAXEnabledPIDs.remove(pid)
                    lastCleanWebContentScanByPID.removeValue(forKey: pid)
                }
            }
        }

        return matches
    }

    private static func readRawAXURLString(from element: AXUIElement) -> String? {
        var urlRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXURLAttribute as CFString, &urlRef) == .success {
            if let url = urlRef as? URL {
                return url.absoluteString
            }
            if let str = urlRef as? String, !str.isEmpty {
                return str
            }
        }
        return readAXURL(from: element)
    }

    private static func findWebAreas(
        in window: AXUIElement,
        axApp: AXUIElement? = nil,
        focusedElement: AXUIElement? = nil
    ) -> [AXUIElement] {
        var candidates: [WebAreaCandidate<AXUIElement>] = []
        var focusedWebArea: AXUIElement?

        var focusedToWalk = focusedElement
        if focusedToWalk == nil, let axApp {
            var focusedRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(axApp, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
               let rawFocused = focusedRef
            {
                focusedToWalk = (rawFocused as! AXUIElement)
            }
        }
        if let startFocused = focusedToWalk {
            var current = startFocused
            for _ in 0 ..< 60 {
                var roleRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(current, kAXRoleAttribute as CFString, &roleRef) == .success,
                   let role = roleRef as? String,
                   role == "AXWebArea"
                {
                    let sz = elementSize(of: current)
                    if !isElementHidden(current) && !shouldSkipZeroSizeTextExtraction(size: sz) {
                        focusedWebArea = current
                        let resolvedSize = sz ?? .zero
                        candidates.append(
                            WebAreaCandidate(
                                element: current,
                                url: readRawAXURLString(from: current),
                                area: Double(max(0, resolvedSize.width) * max(0, resolvedSize.height)),
                                containsFocus: true
                            )
                        )
                    }
                    break
                }
                var parentRef: CFTypeRef?
                guard AXUIElementCopyAttributeValue(current, kAXParentAttribute as CFString, &parentRef) == .success,
                      let parent = parentRef
                else {
                    break
                }
                let parentElem = (parent as! AXUIElement)
                if CFEqual(parentElem, current) {
                    break
                }
                current = parentElem
            }
        }

        var queue: [(element: AXUIElement, depth: Int)] = [(window, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 400 {
            let (elem, depth) = queue.removeFirst()
            visited += 1

            var roleRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(elem, kAXRoleAttribute as CFString, &roleRef)
            if let role = roleRef as? String {
                if role == "AXWebArea" {
                    let isFocusedMatch = focusedWebArea.map { CFEqual($0, elem) } ?? false
                    let sz = elementSize(of: elem)
                    let isHidden = isElementHidden(elem)
                    if !isFocusedMatch,
                       !isHidden,
                       !shouldSkipZeroSizeTextExtraction(size: sz),
                       !candidates.contains(where: { CFEqual($0.element, elem) })
                    {
                        let resolvedSize = sz ?? .zero
                        candidates.append(
                            WebAreaCandidate(
                                element: elem,
                                url: readRawAXURLString(from: elem),
                                area: Double(max(0, resolvedSize.width) * max(0, resolvedSize.height)),
                                containsFocus: false
                            )
                        )
                    }
                    continue
                }
                if nonWebAreaChromeContainerRoles.contains(role) {
                    continue
                }
            }
            if depth > 0 && isElementHidden(elem) {
                continue
            }

            guard depth < 20 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(60) {
                    queue.append((child, depth + 1))
                }
            }
        }

        return selectPrimaryWebAreas(candidates, maxCount: 2)
    }

    private struct WebNodeSnapshot {
        var role: String?
        var subrole: String?
        var title: String?
        var value: String?
        var description: String?
        var position: CGPoint?
        var size: CGSize?
        var visibleChildren: [AXUIElement]?
        var children: [AXUIElement]?
        var isHidden: Bool?
    }

    private static let webNodeAttributeNames: [String] = [
        kAXRoleAttribute,
        kAXSubroleAttribute,
        kAXTitleAttribute,
        kAXValueAttribute,
        kAXDescriptionAttribute,
        kAXPositionAttribute,
        kAXSizeAttribute,
        "AXVisibleChildren",
        kAXChildrenAttribute,
        "AXHidden",
    ]

    private static func readWebNodeSnapshot(of elem: AXUIElement) -> WebNodeSnapshot {
        var valuesRef: CFArray?
        let status = AXUIElementCopyMultipleAttributeValues(
            elem,
            webNodeAttributeNames as CFArray,
            AXCopyMultipleAttributeOptions(rawValue: 0),
            &valuesRef
        )
        var snapshot = WebNodeSnapshot()
        guard status == .success, let values = valuesRef else {
            return snapshot
        }
        let count = CFArrayGetCount(values)
        func slot(_ idx: Int) -> AnyObject? {
            guard idx < count, let ptr = CFArrayGetValueAtIndex(values, idx) else {
                return nil
            }
            return Unmanaged<AnyObject>.fromOpaque(ptr).takeUnretainedValue()
        }

        snapshot.role = slot(0) as? String
        snapshot.subrole = slot(1) as? String
        snapshot.title = slot(2) as? String
        snapshot.value = slot(3) as? String
        snapshot.description = slot(4) as? String

        if let posObj = slot(5), CFGetTypeID(posObj) == AXValueGetTypeID() {
            let axVal = posObj as! AXValue
            if AXValueGetType(axVal) == .cgPoint {
                var pt = CGPoint.zero
                if AXValueGetValue(axVal, .cgPoint, &pt) {
                    snapshot.position = pt
                }
            }
        }
        if let sizeObj = slot(6), CFGetTypeID(sizeObj) == AXValueGetTypeID() {
            let axVal = sizeObj as! AXValue
            if AXValueGetType(axVal) == .cgSize {
                var sz = CGSize.zero
                if AXValueGetValue(axVal, .cgSize, &sz) {
                    snapshot.size = sz
                }
            }
        }
        snapshot.visibleChildren = slot(7) as? [AXUIElement]
        snapshot.children = slot(8) as? [AXUIElement]
        if let hiddenObj = slot(9) {
            snapshot.isHidden = (hiddenObj as? Bool) ?? (hiddenObj as? NSNumber)?.boolValue
        }
        return snapshot
    }

    private static func extractTextMarkerString(from webArea: AXUIElement, targetElement: AXUIElement?) -> String? {
        var rangeRef: CFTypeRef?
        if let targetElement {
            guard AXUIElementCopyParameterizedAttributeValue(
                webArea,
                "AXTextMarkerRangeForUIElement" as CFString,
                targetElement,
                &rangeRef
            ) == .success else {
                return nil
            }
        } else {
            var startRef: CFTypeRef?
            var endRef: CFTypeRef?
            guard AXUIElementCopyAttributeValue(webArea, "AXStartTextMarker" as CFString, &startRef) == .success,
                  AXUIElementCopyAttributeValue(webArea, "AXEndTextMarker" as CFString, &endRef) == .success,
                  let startMarker = startRef,
                  let endMarker = endRef
            else {
                return nil
            }
            let pair: CFArray = [startMarker, endMarker] as CFArray
            guard AXUIElementCopyParameterizedAttributeValue(
                webArea,
                "AXTextMarkerRangeForUnorderedTextMarkers" as CFString,
                pair,
                &rangeRef
            ) == .success else {
                return nil
            }
        }
        guard let markerRange = rangeRef else {
            return nil
        }
        var textRef: CFTypeRef?
        guard AXUIElementCopyParameterizedAttributeValue(
            webArea,
            "AXStringForTextMarkerRange" as CFString,
            markerRange,
            &textRef
        ) == .success,
              let text = textRef as? String,
              !text.isEmpty
        else {
            return nil
        }
        return text
    }

    private static func findEnclosingWebPane(
        from focusedElement: AXUIElement?,
        inside webArea: AXUIElement,
        webAreaSize: CGSize
    ) -> AXUIElement? {
        guard let start = focusedElement else { return nil }
        var chain: [AXUIElement] = []
        var current = start
        var reachedWebArea = false
        for _ in 0 ..< 40 {
            if CFEqual(current, webArea) {
                reachedWebArea = true
                break
            }
            chain.append(current)
            var parentRef: CFTypeRef?
            guard AXUIElementCopyAttributeValue(current, kAXParentAttribute as CFString, &parentRef) == .success,
                  let rawParent = parentRef
            else {
                break
            }
            let parent = rawParent as! AXUIElement
            if CFEqual(parent, current) {
                break
            }
            current = parent
        }
        guard reachedWebArea, !chain.isEmpty else { return nil }

        let minW = max(200, webAreaSize.width * 0.25)
        let minH = max(200, webAreaSize.height * 0.35)
        var bestContainer: AXUIElement?

        for elem in chain {
            var roleRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(elem, kAXRoleAttribute as CFString, &roleRef)
            let role = roleRef as? String

            var subroleRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(elem, kAXSubroleAttribute as CFString, &subroleRef)
            let subrole = subroleRef as? String

            if subrole == "AXLandmarkMain" || role == "AXScrollArea" || subrole == "AXLandmarkRegion" {
                let sz = elementSize(of: elem) ?? .zero
                if sz.width == 0 || sz.height == 0 || (sz.width >= minW && sz.height >= minH) {
                    return elem
                }
            }
            if bestContainer == nil && role == "AXGroup", let sz = elementSize(of: elem), sz.width >= minW && sz.height >= minH {
                bestContainer = elem
            }
        }
        return bestContainer
    }

    internal static func isSearchSuggestionOrRecentSearchContainer(
        role: String?,
        subrole: String?,
        title: String?,
        description: String?
    ) -> Bool {
        if subrole == "AXListBox" || role == "AXMenu" || role == "AXMenuBar" {
            return true
        }
        guard let role,
              role == "AXList"
                || role == "AXOutline"
                || role == "AXGroup"
                || role == "AXPopUpButton"
                || role == "AXComboBox"
                || role == "AXScrollArea"
        else {
            return false
        }
        let combined = "\(title ?? "") \(description ?? "")".lowercased()
        let markers = [
            "recent search",
            "recent searches",
            "search suggestion",
            "search suggestions",
            "search history",
            "autocomplete",
            "typeahead",
        ]
        return markers.contains { combined.contains($0) }
    }

    internal static func isEmptySearchInputElement(
        role: String?,
        subrole: String?,
        value: String?,
        title: String?,
        description: String?
    ) -> Bool {
        guard let role,
              role == "AXSearchField" || role == "AXTextField" || role == "AXComboBox"
        else {
            return false
        }
        guard (value ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return false
        }
        if role == "AXSearchField" || subrole == "AXSearchField" {
            return true
        }
        let combined = "\(title ?? "") \(description ?? "")".lowercased()
        guard combined.contains("search") else { return false }
        return !combined.contains("search results")
    }

    private static func collectWebAreaTexts(
        from webArea: AXUIElement,
        focusedElement: AXUIElement? = nil,
        includeTextInputValues: Bool = true,
        allowWholeDocumentTextMarker: Bool = true,
        strictVisibleOnly: Bool = false
    ) -> [String] {
        if isElementHidden(webArea) {
            return []
        }
        let webAreaSizeRaw = elementSize(of: webArea)
        if strictVisibleOnly && shouldSkipZeroSizeTextExtraction(size: webAreaSizeRaw) {
            return []
        }

        var texts: [String] = []
        collectElementStrings(from: webArea, into: &texts, maxLength: 1_024, includeTextInputValues: includeTextInputValues)

        let webAreaPos = elementPosition(of: webArea)
        let webAreaSize = webAreaSizeRaw ?? .zero
        let webAreaViewport: CGRect = (webAreaPos != nil && webAreaSize.width > 0 && webAreaSize.height > 0)
            ? CGRect(origin: webAreaPos!, size: webAreaSize)
            : .zero

        let focusedPane = findEnclosingWebPane(from: focusedElement, inside: webArea, webAreaSize: webAreaSize)

        var markerCharCount = 0
        if includeTextInputValues && allowWholeDocumentTextMarker {
            if let focusedPane,
               let paneText = extractTextMarkerString(from: webArea, targetElement: focusedPane)
            {
                let sampled = sampleLongWebText(paneText, maxChars: 16_384, chunkSize: 8_192)
                for chunk in sampled {
                    markerCharCount += chunk.count
                    texts.append(chunk)
                }
            }
            if let wholeText = extractTextMarkerString(from: webArea, targetElement: nil) {
                let sampled = sampleLongWebText(wholeText, maxChars: 32_768, chunkSize: 8_192)
                for chunk in sampled {
                    markerCharCount += chunk.count
                    texts.append(chunk)
                }
            }
            if markerCharCount >= 128 {
                return texts
            }
        }

        var priorityQueue: [(element: AXUIElement, depth: Int, clipRect: CGRect)] = []
        if let focusedPane {
            priorityQueue.append((focusedPane, 1, webAreaViewport))
        }
        var regularQueue: [(element: AXUIElement, depth: Int, clipRect: CGRect)] = [(webArea, 0, webAreaViewport)]
        var visited = 0
        let deadline = ProcessInfo.processInfo.systemUptime + 0.045
        let viewportMargin: CGFloat = strictVisibleOnly ? 8 : 80
        let maxDepth = strictVisibleOnly ? 48 : 36

        while visited < 900 && (!priorityQueue.isEmpty || !regularQueue.isEmpty) {
            if visited > 0 && (visited % 32 == 0) && ProcessInfo.processInfo.systemUptime >= deadline {
                break
            }
            let fromPriority = !priorityQueue.isEmpty
            let (elem, depth, clipRect) = fromPriority ? priorityQueue.removeFirst() : regularQueue.removeFirst()
            if !fromPriority, let focusedPane, CFEqual(elem, focusedPane) {
                continue
            }
            visited += 1

            let snapshot = readWebNodeSnapshot(of: elem)
            if snapshot.isHidden == true {
                continue
            }
            let role = snapshot.role
            if let role, role == "AXScrollBar" {
                continue
            }
            if isSearchSuggestionOrRecentSearchContainer(
                role: role,
                subrole: snapshot.subrole,
                title: snapshot.title,
                description: snapshot.description
            ) {
                continue
            }
            let subrole = snapshot.subrole
            if let subrole, subrole == "AXLandmarkNavigation" || subrole == "AXLandmarkContentInfo" {
                continue
            }

            let elemFrame: CGRect? = {
                guard let pos = snapshot.position, let sz = snapshot.size else { return nil }
                return CGRect(origin: pos, size: sz)
            }()

            if visited > 1 && !(fromPriority && depth == 1) {
                if let frame = elemFrame,
                   frame.width > 0 && frame.height > 0,
                   clipRect.width > 0 && clipRect.height > 0,
                   !intersectsViewport(elementFrame: frame, viewport: clipRect, margin: viewportMargin)
                {
                    continue
                }
            }

            if visited > 1 && !shouldSkipZeroSizeTextExtraction(size: snapshot.size) {
                let isTextInput = role == (kAXTextFieldRole as String)
                    || role == (kAXComboBoxRole as String)
                    || role == (kAXTextAreaRole as String)
                for candidate in [snapshot.title, snapshot.description] {
                    if let s = candidate, !s.isEmpty {
                        texts.append(s.count > 1_024 ? String(s.prefix(1_024)) : s)
                    }
                }
                if includeTextInputValues || !isTextInput {
                    if strictVisibleOnly && role == (kAXTextAreaRole as String) {
                        let visible = extractVisibleCharacterRangeValue(from: elem, maxLength: 1_024)
                        if visible.supported {
                            if let visText = visible.text, !visText.isEmpty {
                                texts.append(visText)
                            }
                        } else if let val = snapshot.value, !val.isEmpty {
                            texts.append(val.count > 1_024 ? String(val.prefix(1_024)) : val)
                        }
                    } else if let val = snapshot.value, !val.isEmpty {
                        texts.append(val.count > 1_024 ? String(val.prefix(1_024)) : val)
                    }
                }
            }

            if visited > 1 && shouldPruneZeroSizeSubtree(role: role, size: snapshot.size, strictVisibleOnly: strictVisibleOnly) {
                continue
            }

            let nextClip = strictVisibleOnly
                ? clippedViewport(parentViewport: clipRect, containerRole: role, containerFrame: elemFrame)
                : clipRect
            if nextClip.isNull {
                continue
            }

            guard depth < maxDepth else { continue }
            let rawChildren: [AXUIElement]? = (snapshot.visibleChildren?.isEmpty == false)
                ? snapshot.visibleChildren
                : snapshot.children
            guard let children = rawChildren, !children.isEmpty else { continue }

            let isPriorityBranch = fromPriority
                || subrole == "AXLandmarkMain"
                || role == "AXScrollArea"
                || subrole == "AXLandmarkRegion"
            let indices = selectBalancedChildIndices(count: children.count, maxTotal: 80, tailBias: 50)
            for idx in indices {
                let child = children[idx]
                if isPriorityBranch {
                    priorityQueue.append((child, depth + 1, nextClip))
                } else {
                    regularQueue.append((child, depth + 1, nextClip))
                }
            }
        }
        return texts
    }

    private static func collectElementStrings(
        from element: AXUIElement,
        into output: inout [String],
        maxLength: Int = 2_048,
        includeTextInputValues: Bool = true
    ) {
        var role: String?
        var roleRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXRoleAttribute as CFString, &roleRef) == .success {
            role = roleRef as? String
        }
        let isTextInput = role == (kAXTextFieldRole as String)
            || role == (kAXComboBoxRole as String)
            || role == (kAXTextAreaRole as String)
        let skipValueAttr = !includeTextInputValues && isTextInput
        var handledTextAreaValue = false
        if includeTextInputValues && role == (kAXTextAreaRole as String) {
            let visible = extractVisibleCharacterRangeValue(from: element, maxLength: maxLength)
            if visible.supported {
                handledTextAreaValue = true
                if let visText = visible.text, !visText.isEmpty {
                    output.append(visText)
                }
            }
        }
        let attrs: [String] = (skipValueAttr || handledTextAreaValue)
            ? [kAXTitleAttribute, kAXDocumentAttribute, kAXDescriptionAttribute, kAXHelpAttribute]
            : [kAXTitleAttribute, kAXDocumentAttribute, kAXValueAttribute, kAXDescriptionAttribute, kAXHelpAttribute]
        for attr in attrs {
            var valueRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, attr as CFString, &valueRef) == .success,
               let str = valueRef as? String,
               !str.isEmpty
            {
                output.append(str.count > maxLength ? String(str.prefix(maxLength)) : str)
            }
        }
        var urlRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXURLAttribute as CFString, &urlRef) == .success,
           let httpURL = normalizedHTTPURLString(from: urlRef)
        {
            output.append(httpURL.count > maxLength ? String(httpURL.prefix(maxLength)) : httpURL)
        }
    }

    private struct NativeNodeSnapshot {
        var role: String?
        var subrole: String?
        var title: String?
        var value: String?
        var description: String?
        var help: String?
        var position: CGPoint?
        var size: CGSize?
        var visibleChildren: [AXUIElement]?
        var visibleRows: [AXUIElement]?
        var rows: [AXUIElement]?
        var children: [AXUIElement]?
        var isHidden: Bool?
    }

    private static let nativeNodeAttributeNames: [String] = [
        kAXRoleAttribute,
        kAXSubroleAttribute,
        kAXTitleAttribute,
        kAXValueAttribute,
        kAXDescriptionAttribute,
        kAXHelpAttribute,
        kAXPositionAttribute,
        kAXSizeAttribute,
        "AXVisibleChildren",
        kAXVisibleRowsAttribute,
        kAXRowsAttribute,
        kAXChildrenAttribute,
        "AXHidden",
    ]

    private static func readNativeNodeSnapshot(of elem: AXUIElement) -> NativeNodeSnapshot {
        var valuesRef: CFArray?
        let status = AXUIElementCopyMultipleAttributeValues(
            elem,
            nativeNodeAttributeNames as CFArray,
            AXCopyMultipleAttributeOptions(rawValue: 0),
            &valuesRef
        )
        var snapshot = NativeNodeSnapshot()
        guard status == .success, let values = valuesRef else {
            return snapshot
        }
        let count = CFArrayGetCount(values)
        func slot(_ idx: Int) -> AnyObject? {
            guard idx < count, let ptr = CFArrayGetValueAtIndex(values, idx) else {
                return nil
            }
            return Unmanaged<AnyObject>.fromOpaque(ptr).takeUnretainedValue()
        }

        snapshot.role = slot(0) as? String
        snapshot.subrole = slot(1) as? String
        snapshot.title = slot(2) as? String
        snapshot.value = slot(3) as? String
        snapshot.description = slot(4) as? String
        snapshot.help = slot(5) as? String

        if let posObj = slot(6), CFGetTypeID(posObj) == AXValueGetTypeID() {
            let axVal = posObj as! AXValue
            if AXValueGetType(axVal) == .cgPoint {
                var pt = CGPoint.zero
                if AXValueGetValue(axVal, .cgPoint, &pt) {
                    snapshot.position = pt
                }
            }
        }
        if let sizeObj = slot(7), CFGetTypeID(sizeObj) == AXValueGetTypeID() {
            let axVal = sizeObj as! AXValue
            if AXValueGetType(axVal) == .cgSize {
                var sz = CGSize.zero
                if AXValueGetValue(axVal, .cgSize, &sz) {
                    snapshot.size = sz
                }
            }
        }
        snapshot.visibleChildren = slot(8) as? [AXUIElement]
        snapshot.visibleRows = slot(9) as? [AXUIElement]
        snapshot.rows = slot(10) as? [AXUIElement]
        snapshot.children = slot(11) as? [AXUIElement]
        if let hiddenObj = slot(12) {
            snapshot.isHidden = (hiddenObj as? Bool) ?? (hiddenObj as? NSNumber)?.boolValue
        }
        return snapshot
    }

    private static func findEnclosingNativeContentPane(
        from start: AXUIElement,
        expectedPID: pid_t,
        windowRect: CGRect
    ) -> AXUIElement? {
        var current = start
        var bestGroup: AXUIElement?
        for _ in 0 ..< 20 {
            var curPID: pid_t = 0
            guard AXUIElementGetPid(current, &curPID) == .success, curPID == expectedPID else {
                break
            }
            let role = axRoleAndSubrole(of: current).role
            if role == "AXWindow" || role == "AXApplication" {
                break
            }
            if role == "AXScrollArea"
                || role == "AXTable"
                || role == "AXList"
                || role == "AXOutline"
                || role == "AXWebArea"
            {
                return current
            }
            if bestGroup == nil, role == "AXGroup", let sz = elementSize(of: current), sz.width >= 200, sz.height >= 160 {
                if windowRect.width == 0 || sz.width <= windowRect.width {
                    bestGroup = current
                }
            }
            var parentRef: CFTypeRef?
            guard AXUIElementCopyAttributeValue(current, kAXParentAttribute as CFString, &parentRef) == .success,
                  let rawParent = parentRef
            else {
                break
            }
            let parent = rawParent as! AXUIElement
            if CFEqual(parent, current) {
                break
            }
            current = parent
        }
        return bestGroup
    }

    private static func probeNativeContentContainers(
        in window: AXUIElement,
        axApp: AXUIElement,
        expectedPID: pid_t,
        windowRect: CGRect
    ) -> [AXUIElement] {
        let points = activeContentPaneProbePoints(for: windowRect)
        guard !points.isEmpty else { return [] }
        var containers: [AXUIElement] = []
        for pt in points {
            var hitRef: AXUIElement?
            guard AXUIElementCopyElementAtPosition(
                axApp,
                Float(pt.x),
                Float(pt.y),
                &hitRef
            ) == .success,
                let hit = hitRef
            else {
                continue
            }
            var hitPID: pid_t = 0
            guard AXUIElementGetPid(hit, &hitPID) == .success, hitPID == expectedPID else {
                continue
            }
            if let pane = findEnclosingNativeContentPane(from: hit, expectedPID: expectedPID, windowRect: windowRect),
               !CFEqual(pane, window),
               !containers.contains(where: { CFEqual($0, pane) })
            {
                containers.append(pane)
            }
        }
        return containers
    }

    private static func collectActiveNativeWindowTexts(
        from window: AXUIElement,
        axApp: AXUIElement,
        pid: pid_t,
        focusedElement: AXUIElement?,
        includeTextInputValues: Bool,
        strictVisibleOnly: Bool = false
    ) -> (texts: [String], discoveredWebAreas: [AXUIElement]) {
        var texts: [String] = []
        var discoveredWebAreas: [AXUIElement] = []

        collectElementStrings(from: window, into: &texts, maxLength: 1_024, includeTextInputValues: includeTextInputValues)

        let windowPos = elementPosition(of: window)
        let windowSize = elementSize(of: window) ?? .zero
        let windowRect: CGRect = (windowPos != nil && windowSize.width > 0 && windowSize.height > 0)
            ? CGRect(origin: windowPos!, size: windowSize)
            : .zero

        var priorityQueue: [(element: AXUIElement, depth: Int, clipRect: CGRect)] = []
        var seededContainers: [AXUIElement] = []
        if let focusedElement,
           let focusedPane = findEnclosingNativeContentPane(from: focusedElement, expectedPID: pid, windowRect: windowRect),
           !CFEqual(focusedPane, window)
        {
            seededContainers.append(focusedPane)
            priorityQueue.append((focusedPane, 1, windowRect))
        }
        for container in probeNativeContentContainers(in: window, axApp: axApp, expectedPID: pid, windowRect: windowRect) {
            if !seededContainers.contains(where: { CFEqual($0, container) }) {
                seededContainers.append(container)
                priorityQueue.append((container, 1, windowRect))
            }
        }

        var regularQueue: [(element: AXUIElement, depth: Int, clipRect: CGRect)] = [(window, 0, windowRect)]
        var visited = 0
        let maxNodes = 320
        let maxDepth = 22
        let deadline = ProcessInfo.processInfo.systemUptime + 0.035
        let viewportMargin: CGFloat = strictVisibleOnly ? 8 : 120

        while visited < maxNodes && (!priorityQueue.isEmpty || !regularQueue.isEmpty) {
            if visited > 0 && (visited % 24 == 0) && ProcessInfo.processInfo.systemUptime >= deadline {
                break
            }
            let fromPriority = !priorityQueue.isEmpty
            let (elem, depth, clipRect) = fromPriority ? priorityQueue.removeFirst() : regularQueue.removeFirst()
            if !fromPriority, depth > 0, seededContainers.contains(where: { CFEqual($0, elem) }) {
                continue
            }
            visited += 1

            let snapshot = readNativeNodeSnapshot(of: elem)
            if snapshot.isHidden == true {
                continue
            }
            let role = snapshot.role
            if let role, role == "AXScrollBar" {
                continue
            }
            if isSearchSuggestionOrRecentSearchContainer(
                role: role,
                subrole: snapshot.subrole,
                title: snapshot.title,
                description: snapshot.description
            ) {
                continue
            }

            let elemFrame: CGRect? = {
                guard let pos = snapshot.position, let sz = snapshot.size else { return nil }
                return CGRect(origin: pos, size: sz)
            }()

            if visited > 1 && !(fromPriority && depth == 1) && clipRect != .zero {
                if let frame = elemFrame,
                   frame.width > 0 && frame.height > 0,
                   !intersectsViewport(elementFrame: frame, viewport: clipRect, margin: viewportMargin)
                {
                    continue
                }
            }

            if role == "AXWebArea", !shouldSkipZeroSizeTextExtraction(size: snapshot.size) {
                if discoveredWebAreas.count < 2 && !discoveredWebAreas.contains(where: { CFEqual($0, elem) }) {
                    discoveredWebAreas.append(elem)
                }
            }

            if visited > 1 && !shouldSkipZeroSizeTextExtraction(size: snapshot.size) {
                for candidate in [snapshot.title, snapshot.description, snapshot.help] {
                    if let s = candidate, !s.isEmpty {
                        texts.append(s.count > 1_024 ? String(s.prefix(1_024)) : s)
                    }
                }
                if shouldCollectNodeValue(role: role, includeTextInputValues: includeTextInputValues) {
                    if strictVisibleOnly && role == (kAXTextAreaRole as String) {
                        let visible = extractVisibleCharacterRangeValue(from: elem, maxLength: 1_024)
                        if visible.supported {
                            if let visText = visible.text, !visText.isEmpty {
                                texts.append(visText)
                            }
                        } else if let val = snapshot.value, !val.isEmpty {
                            texts.append(val.count > 1_024 ? String(val.prefix(1_024)) : val)
                        }
                    } else if let val = snapshot.value, !val.isEmpty {
                        texts.append(val.count > 1_024 ? String(val.prefix(1_024)) : val)
                    }
                }
            }

            if visited > 1 && shouldPruneZeroSizeSubtree(role: role, size: snapshot.size, strictVisibleOnly: strictVisibleOnly) {
                continue
            }

            let childClipRect = strictVisibleOnly
                ? clippedViewport(parentViewport: clipRect, containerRole: role, containerFrame: elemFrame)
                : clipRect
            if childClipRect.isNull {
                continue
            }

            guard depth < maxDepth else { continue }
            let children = selectPreferredNativeChildren(
                visibleRows: snapshot.visibleRows,
                visibleChildren: snapshot.visibleChildren,
                rows: snapshot.rows,
                children: snapshot.children
            )
            guard !children.isEmpty else { continue }

            let isPriorityBranch = fromPriority
                || role == "AXScrollArea"
                || role == "AXTable"
                || role == "AXList"
                || role == "AXOutline"
                || role == "AXSplitGroup"
                || snapshot.subrole == "AXLandmarkMain"
            let indices = selectBalancedChildIndices(count: children.count, maxTotal: 80, tailBias: 55)
            for idx in indices {
                let child = children[idx]
                if isPriorityBranch {
                    priorityQueue.append((child, depth + 1, childClipRect))
                } else {
                    regularQueue.append((child, depth + 1, childClipRect))
                }
            }
        }
        return (texts, discoveredWebAreas)
    }

    private static func collectTexts(
        from root: AXUIElement,
        into output: inout [String],
        maxNodes: Int,
        maxDepth: Int,
        includeTextInputValues: Bool = true
    ) {
        let rootPos = elementPosition(of: root)
        let rootSize = elementSize(of: root) ?? .zero
        let windowRect: CGRect = (rootPos != nil && rootSize.width > 0 && rootSize.height > 0)
            ? CGRect(origin: rootPos!, size: rootSize)
            : .zero

        var queue: [(element: AXUIElement, depth: Int)] = [(root, 0)]
        var visited = 0

        while !queue.isEmpty && visited < maxNodes {
            let (element, depth) = queue.removeFirst()
            visited += 1

            var elemSize: CGSize?
            if depth > 0 {
                if isElementHidden(element) {
                    continue
                }
                elemSize = elementSize(of: element)
                if let pos = elementPosition(of: element),
                   let sz = elemSize,
                   sz.width > 0 && sz.height > 0,
                   windowRect.width > 0 && windowRect.height > 0,
                   !intersectsViewport(elementFrame: CGRect(origin: pos, size: sz), viewport: windowRect, margin: 16)
                {
                    continue
                }
            }

            if depth == 0 || !shouldSkipZeroSizeTextExtraction(size: elemSize) {
                collectElementStrings(from: element, into: &output, includeTextInputValues: includeTextInputValues)
            }

            if depth > 0 && shouldPruneZeroSizeSubtree(role: axRoleAndSubrole(of: element).role, size: elemSize, strictVisibleOnly: true) {
                continue
            }

            guard depth < maxDepth else { continue }
            var visibleChildrenRef: CFTypeRef?
            let children: [AXUIElement]?
            if AXUIElementCopyAttributeValue(element, "AXVisibleChildren" as CFString, &visibleChildrenRef) == .success,
               let visible = visibleChildrenRef as? [AXUIElement],
               !visible.isEmpty
            {
                children = visible
            } else {
                var childrenRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &childrenRef) == .success {
                    children = childrenRef as? [AXUIElement]
                } else {
                    children = nil
                }
            }
            if let children {
                for child in children.prefix(20) {
                    queue.append((child, depth + 1))
                }
            }
        }
    }

    /// Extracts an HTTP/HTTPS URL candidate from a raw AX attribute value (`CFURL`, `URL`, or `String`).
    public static func normalizedHTTPURLString(from rawValue: CFTypeRef?) -> String? {
        let candidate: String?
        if let url = rawValue as? URL {
            candidate = url.absoluteString
        } else if let str = rawValue as? String {
            candidate = str.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            return nil
        }

        guard let cleaned = candidate, !cleaned.isEmpty else { return nil }
        let lower = cleaned.lowercased()
        if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            return cleaned
        }
        return nil
    }

    /// Inspects running Safari windows every 500ms via pure macOS Accessibility (`kAXURLAttribute`) and
    /// redirects any blocked URL/SafeSearch-bypass tab cleanly to `about:blank` without AppleScript prompts.
    @MainActor
    public static func enforceSafariActiveURLs(
        configuration: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty
    ) async -> [SafariURLViolationMatch] {
        guard isAccessibilityGranted(),
              configuration.hasActiveRestrictions,
              configuration.browserHardening.allowSafari
        else {
            return []
        }

        var violations: [SafariURLViolationMatch] = []
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.Safari") {
            guard app.processIdentifier > 1,
                  AppProcessTrustInspector.isVerifiedAppleSignedApp(app, expectedSigningIdentifier: "com.apple.Safari")
            else {
                continue
            }

            let pid = app.processIdentifier
            let axApp = AXUIElementCreateApplication(pid)

            var focusedElemRef: CFTypeRef?
            var focusedWindowRef: CFTypeRef?
            var windowsRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(axApp, kAXFocusedUIElementAttribute as CFString, &focusedElemRef)
            _ = AXUIElementCopyAttributeValue(axApp, kAXFocusedWindowAttribute as CFString, &focusedWindowRef)
            _ = AXUIElementCopyAttributeValue(axApp, kAXWindowsAttribute as CFString, &windowsRef)

            var windows: [AXUIElement] = []
            if let focusedWin = focusedWindowRef {
                windows.append(focusedWin as! AXUIElement)
            }
            if let list = windowsRef as? [AXUIElement] {
                for w in list.prefix(3) where !windows.contains(where: { CFEqual($0, w) }) {
                    windows.append(w)
                }
            }

            var checkedURLs = Set<String>()
            if let focusedElem = focusedElemRef,
               let urlStr = readAXURL(from: focusedElem as! AXUIElement),
               checkedURLs.insert(urlStr).inserted
            {
                let eval = RuleEvaluator.evaluateSafariURL(urlStr, configuration: configuration, remoteBundle: remoteBundle)
                if eval.isBlocked {
                    let isFrontmost = NSRunningApplication(processIdentifier: pid)?.isActive == true
                    let redirected = await redirectSafariWindow(windows.first, pid: pid, isFrontmost: isFrontmost)
                    violations.append(
                        SafariURLViolationMatch(
                            pid: pid,
                            urlString: urlStr,
                            reason: eval.summary,
                            redirectedViaAX: redirected
                        )
                    )
                    continue
                }
            }

            for window in windows {
                let candidateURLs = collectSafariWindowURLs(from: window)
                for urlStr in candidateURLs where checkedURLs.insert(urlStr).inserted {
                    let eval = RuleEvaluator.evaluateSafariURL(urlStr, configuration: configuration, remoteBundle: remoteBundle)
                    if eval.isBlocked {
                        let isFrontmost = NSRunningApplication(processIdentifier: pid)?.isActive == true
                        let redirected = await redirectSafariWindow(window, pid: pid, isFrontmost: isFrontmost)
                        violations.append(
                            SafariURLViolationMatch(
                                pid: pid,
                                urlString: urlStr,
                                reason: eval.summary,
                                redirectedViaAX: redirected
                            )
                        )
                        break
                    }
                }
            }
        }

        return violations
    }

    private static func readAXURL(from element: AXUIElement) -> String? {
        var urlRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXURLAttribute as CFString, &urlRef) == .success,
           let parsed = normalizedHTTPURLString(from: urlRef)
        {
            return parsed
        }
        var docRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXDocumentAttribute as CFString, &docRef) == .success,
           let parsed = normalizedHTTPURLString(from: docRef)
        {
            return parsed
        }
        return nil
    }

    private static func collectSafariWindowURLs(from window: AXUIElement) -> [String] {
        var urls: [String] = []
        if let direct = readAXURL(from: window) {
            urls.append(direct)
        }

        var queue: [(element: AXUIElement, depth: Int)] = [(window, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 150 {
            let (elem, depth) = queue.removeFirst()
            visited += 1

            var roleRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(elem, kAXRoleAttribute as CFString, &roleRef)
            let role = roleRef as? String

            if role == "AXWebArea" || role == kAXTextFieldRole {
                if let urlStr = readAXURL(from: elem) {
                    urls.append(urlStr)
                } else if role == kAXTextFieldRole {
                    var valRef: CFTypeRef?
                    if AXUIElementCopyAttributeValue(elem, kAXValueAttribute as CFString, &valRef) == .success,
                       let str = normalizedHTTPURLString(from: valRef)
                    {
                        urls.append(str)
                    }
                }
            }

            guard depth < 10 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(25) {
                    queue.append((child, depth + 1))
                }
            }
        }
        return urls
    }

    /// Reads ONLY the currently loaded document URL (`AXWebArea` `kAXURLAttribute`,
    /// falling back to window `kAXURLAttribute` / `kAXDocumentAttribute`) — never the editable address bar text.
    private static func readBrowserDocumentURL(in window: AXUIElement) -> String? {
        var queue: [(element: AXUIElement, depth: Int)] = [(window, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 120 {
            let (elem, depth) = queue.removeFirst()
            visited += 1

            var roleRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(elem, kAXRoleAttribute as CFString, &roleRef)
            let role = roleRef as? String
            if role == "AXWebArea" {
                var urlRef: CFTypeRef?
                if AXUIElementCopyAttributeValue(elem, kAXURLAttribute as CFString, &urlRef) == .success {
                    if let url = urlRef as? URL {
                        let str = url.absoluteString.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !str.isEmpty { return str }
                    } else if let str = (urlRef as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !str.isEmpty {
                        return str
                    }
                }
            }

            guard depth < 8 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(20) {
                    queue.append((child, depth + 1))
                }
            }
        }
        return readAXURL(from: window)
    }

    internal static func didNavigateAway(beforeURL: String?, afterURL: String?) -> Bool {
        func normalize(_ raw: String?) -> String? {
            guard let raw else { return nil }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return trimmed.isEmpty ? nil : trimmed
        }
        let before = normalize(beforeURL)
        guard let after = normalize(afterURL) else {
            return false
        }
        let blankPrefixes = [
            "about:blank",
            "about:newtab",
            "chrome://newtab",
            "edge://newtab",
            "brave://newtab",
        ]
        if blankPrefixes.contains(where: { after.hasPrefix($0) }) {
            return true
        }
        if let before, before != after {
            return true
        }
        return false
    }

    @MainActor
    @discardableResult
    private static func redirectSafariWindow(_ window: AXUIElement?, pid: pid_t = 0, isFrontmost: Bool = false) async -> Bool {
        guard let window else { return false }
        let beforeURL = readBrowserDocumentURL(in: window)

        if let addressField = findSafariAddressField(in: window) {
            if await submitURL("about:blank", in: addressField, pid: pid, window: window, isFrontmost: isFrontmost) {
                return true
            }
        }

        if pid > 1 {
            let axApp = AXUIElementCreateApplication(pid)
            raiseBrowserWindow(window)
            if let openLocationItem = findMenuItem(in: axApp, cmdChar: "L", cmdModifiers: 0),
               AXUIElementPerformAction(openLocationItem, kAXPressAction as CFString) == .success
            {
                try? await Task.sleep(for: .milliseconds(70))
                if let focusedElem = copyFocusedTextInputElement(in: axApp),
                   await submitURL("about:blank", in: focusedElem, pid: pid, window: window, isFrontmost: isFrontmost)
                {
                    return true
                }
            }
        }

        let afterAttemptsURL = readBrowserDocumentURL(in: window)
        if didNavigateAway(beforeURL: beforeURL, afterURL: afterAttemptsURL) {
            return true
        }

        var closeRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(window, kAXCloseButtonAttribute as CFString, &closeRef) == .success,
           let closeButton = closeRef
        {
            return AXUIElementPerformAction(closeButton as! AXUIElement, kAXPressAction as CFString) == .success
        }
        return false
    }

    private static func findSafariAddressField(in window: AXUIElement) -> AXUIElement? {
        var queue: [(element: AXUIElement, depth: Int)] = [(window, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 150 {
            let (elem, depth) = queue.removeFirst()
            visited += 1

            var roleRef: CFTypeRef?
            var idRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(elem, kAXRoleAttribute as CFString, &roleRef)
            _ = AXUIElementCopyAttributeValue(elem, kAXIdentifierAttribute as CFString, &idRef)
            let role = roleRef as? String
            let axID = idRef as? String

            if axID == "WEB_BROWSER_ADDRESS_AND_SEARCH_FIELD" {
                return elem
            }
            if role == kAXTextFieldRole {
                var subroleRef: CFTypeRef?
                _ = AXUIElementCopyAttributeValue(elem, kAXSubroleAttribute as CFString, &subroleRef)
                if (subroleRef as? String) == kAXSearchFieldSubrole as String || axID?.contains("ADDRESS") == true {
                    return elem
                }
            }

            guard depth < 10 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(25) {
                    queue.append((child, depth + 1))
                }
            }
        }
        return nil
    }

    // MARK: - In-Browser Graceful Tab Redirect / Close Helpers

    /// Navigates the active tab of the browser owning `pid` to `about:blank` via its AX address bar
    /// (Attempt A: direct address bar element; Attempt B: `Cmd+L` menu item + settle wait;
    /// Attempt C: `Cmd+L` keyboard event when frontmost), avoiding browser-wide `SIGTERM` kills.
    @MainActor
    @discardableResult
    public static func redirectBrowserToBlank(pid: pid_t) async -> Bool {
        guard isAccessibilityGranted(), pid > 1 else {
            return false
        }
        let isFrontmost = NSRunningApplication(processIdentifier: pid)?.isActive == true
        let axApp = AXUIElementCreateApplication(pid)
        let targetWindow = resolveTargetBrowserWindow(for: axApp)

        if let targetWindow,
           let addressField = findBrowserAddressField(in: targetWindow),
           await submitURL("about:blank", in: addressField, pid: pid, window: targetWindow, isFrontmost: isFrontmost)
        {
            return true
        }

        raiseBrowserWindow(targetWindow)
        if let openLocationItem = findMenuItem(in: axApp, cmdChar: "L", cmdModifiers: 0),
           AXUIElementPerformAction(openLocationItem, kAXPressAction as CFString) == .success
        {
            try? await Task.sleep(for: .milliseconds(70))
            if let focusedElem = copyFocusedTextInputElement(in: axApp),
               await submitURL("about:blank", in: focusedElem, pid: pid, window: targetWindow, isFrontmost: isFrontmost)
            {
                return true
            }
        }

        if isFrontmost {
            postKeyCombo(virtualKey: 37, flags: .maskCommand)
            try? await Task.sleep(for: .milliseconds(70))
            if let focusedElem = copyFocusedTextInputElement(in: axApp),
               await submitURL("about:blank", in: focusedElem, pid: pid, window: targetWindow, isFrontmost: true)
            {
                return true
            }
        }

        return false
    }

    /// Closes only the active browser tab using the File -> Close Tab menu item, `Cmd+W` menu item,
    /// or `Cmd+W` keystroke when frontmost.
    @MainActor
    @discardableResult
    public static func closeBrowserActiveTab(pid: pid_t) async -> Bool {
        guard isAccessibilityGranted(), pid > 1 else {
            return false
        }
        let isFrontmost = NSRunningApplication(processIdentifier: pid)?.isActive == true
        let axApp = AXUIElementCreateApplication(pid)
        let targetWindow = resolveTargetBrowserWindow(for: axApp)
        raiseBrowserWindow(targetWindow)

        if let closeTabByTitle = findMenuItem(in: axApp, titled: "close tab"),
           AXUIElementPerformAction(closeTabByTitle, kAXPressAction as CFString) == .success
        {
            return true
        }

        if let closeTabItem = findMenuItem(in: axApp, cmdChar: "W", cmdModifiers: 0),
           AXUIElementPerformAction(closeTabItem, kAXPressAction as CFString) == .success
        {
            return true
        }

        if isFrontmost {
            postKeyCombo(virtualKey: 13, flags: .maskCommand)
            return true
        }

        return false
    }

    /// Closes only the frontmost browser window via its AX close button after dismissing blocking sheets if needed.
    @MainActor
    @discardableResult
    public static func closeBrowserFrontWindow(pid: pid_t) async -> Bool {
        guard isAccessibilityGranted(), pid > 1 else {
            return false
        }
        let isFrontmost = NSRunningApplication(processIdentifier: pid)?.isActive == true
        let axApp = AXUIElementCreateApplication(pid)
        guard let targetWindow = resolveTargetBrowserWindow(for: axApp) else {
            return false
        }
        raiseBrowserWindow(targetWindow)
        if isFrontmost {
            postKeyCombo(virtualKey: 53, flags: [])
            try? await Task.sleep(for: .milliseconds(40))
        }
        var closeRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(targetWindow, kAXCloseButtonAttribute as CFString, &closeRef) == .success,
              let closeButton = closeRef
        else {
            return false
        }
        return AXUIElementPerformAction(closeButton as! AXUIElement, kAXPressAction as CFString) == .success
    }

    private static func copyFocusedTextInputElement(in axApp: AXUIElement) -> AXUIElement? {
        var focusedRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(axApp, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
              let focused = focusedRef
        else {
            return nil
        }
        let focusedElem = focused as! AXUIElement
        var roleRef: CFTypeRef?
        _ = AXUIElementCopyAttributeValue(focusedElem, kAXRoleAttribute as CFString, &roleRef)
        let role = roleRef as? String
        if role == (kAXTextFieldRole as String)
            || role == (kAXComboBoxRole as String)
            || role == (kAXTextAreaRole as String)
        {
            return focusedElem
        }
        return nil
    }

    private static func postKeyCombo(virtualKey: CGKeyCode, flags: CGEventFlags, targetPID: pid_t? = nil) {
        guard let down = CGEvent(keyboardEventSource: nil, virtualKey: virtualKey, keyDown: true),
              let up = CGEvent(keyboardEventSource: nil, virtualKey: virtualKey, keyDown: false)
        else {
            return
        }
        if !flags.isEmpty {
            down.flags = flags
            up.flags = flags
        }
        if let targetPID, targetPID > 1 {
            down.postToPid(targetPID)
            up.postToPid(targetPID)
        } else {
            down.post(tap: .cgSessionEventTap)
            up.post(tap: .cgSessionEventTap)
        }
    }

    private static func collectManagedBrowserWindowTexts(
        from window: AXUIElement,
        activeTabURL: String?,
        into output: inout [String]
    ) {
        if let activeTabURL, !activeTabURL.isEmpty {
            output.append(activeTabURL)
        }
        var titleRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(window, kAXTitleAttribute as CFString, &titleRef) == .success,
           let title = titleRef as? String,
           !title.isEmpty
        {
            output.append(title)
        }
    }

    public struct ForegroundActivitySnapshot: Sendable {
        public let bundleIdentifier: String?
        public let processName: String?
        public let pid: pid_t?
        public let activeBrowserURL: String?
        public let isUserActive: Bool

        public init(
            bundleIdentifier: String?,
            processName: String?,
            pid: pid_t?,
            activeBrowserURL: String?,
            isUserActive: Bool
        ) {
            self.bundleIdentifier = bundleIdentifier
            self.processName = processName
            self.pid = pid
            self.activeBrowserURL = activeBrowserURL
            self.isUserActive = isUserActive
        }
    }

    /// Lightweight frontmost app + active browser tab URL probe for rolling Block Set budgets.
    @MainActor
    public static func captureForegroundActivity() -> ForegroundActivitySnapshot {
        let idleSeconds = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: ~0)!)
        let isUserActive = idleSeconds < 120.0
        guard let app = NSWorkspace.shared.frontmostApplication, app.processIdentifier > 1 else {
            return ForegroundActivitySnapshot(bundleIdentifier: nil, processName: nil, pid: nil, activeBrowserURL: nil, isUserActive: isUserActive)
        }
        let pid = app.processIdentifier
        let bundleID = app.bundleIdentifier
        let lowerID = bundleID?.lowercased() ?? ""
        var activeURL: String?
        if isAccessibilityGranted() && (isManagedBrowserBundleID(lowerID) || lowerID == "com.apple.safari" || isEmbeddedWebEngineApp(app)) {
            let axApp = AXUIElementCreateApplication(pid)
            if let window = resolveTargetBrowserWindow(for: axApp) {
                activeURL = extractActiveBrowserTabURL(from: window, webArea: nil)
            }
        }
        return ForegroundActivitySnapshot(
            bundleIdentifier: bundleID,
            processName: app.localizedName,
            pid: pid,
            activeBrowserURL: activeURL,
            isUserActive: isUserActive
        )
    }

    private static func extractActiveBrowserTabURL(
        from window: AXUIElement,
        webArea: AXUIElement?
    ) -> String? {
        if let webArea, let webURL = readAXURL(from: webArea) {
            return webURL
        }
        if let direct = readAXURL(from: window) {
            return direct
        }
        if let addressField = findBrowserAddressField(in: window) {
            var valRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(addressField, kAXValueAttribute as CFString, &valRef) == .success {
                if let httpURL = normalizedHTTPURLString(from: valRef) {
                    return httpURL
                }
                if let raw = (valRef as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !raw.isEmpty,
                   !raw.contains(" "),
                   raw.contains(".")
                {
                    return raw
                }
            }
        }
        return nil
    }

    private static func resolveTargetBrowserWindow(for axApp: AXUIElement) -> AXUIElement? {
        var focusedWinRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(axApp, kAXFocusedWindowAttribute as CFString, &focusedWinRef) == .success,
           let focusedWin = focusedWinRef
        {
            return (focusedWin as! AXUIElement)
        }
        var mainWinRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(axApp, kAXMainWindowAttribute as CFString, &mainWinRef) == .success,
           let mainWin = mainWinRef
        {
            return (mainWin as! AXUIElement)
        }
        var windowsRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(axApp, kAXWindowsAttribute as CFString, &windowsRef) == .success,
           let windows = windowsRef as? [AXUIElement]
        {
            return windows.first
        }
        return nil
    }

    private static func raiseBrowserWindow(_ window: AXUIElement?) {
        guard let window else { return }
        _ = AXUIElementSetAttributeValue(window, kAXMainAttribute as CFString, kCFBooleanTrue)
        _ = AXUIElementPerformAction(window, kAXRaiseAction as CFString)
    }

    @MainActor
    private static func submitURL(
        _ urlString: String,
        in field: AXUIElement,
        pid: pid_t,
        window: AXUIElement?,
        isFrontmost: Bool
    ) async -> Bool {
        let beforeURL = window.flatMap { readBrowserDocumentURL(in: $0) }
        _ = AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        let setRes = AXUIElementSetAttributeValue(field, kAXValueAttribute as CFString, urlString as CFString)
        guard setRes == .success else {
            return false
        }
        try? await Task.sleep(for: .milliseconds(35))
        let confirmRes = AXUIElementPerformAction(field, kAXConfirmAction as CFString)
        try? await Task.sleep(for: .milliseconds(120))

        let afterConfirmURL = window.flatMap { readBrowserDocumentURL(in: $0) }
        if didNavigateAway(beforeURL: beforeURL, afterURL: afterConfirmURL) {
            return true
        }

        // Chromium/Firefox omniboxes often return `.success` from `kAXConfirmAction` as a silent no-op
        // without committing navigation; always follow up with Return when the document URL has not changed.
        postKeyCombo(virtualKey: 36, flags: [], targetPID: isFrontmost ? nil : pid)
        try? await Task.sleep(for: .milliseconds(150))

        let afterReturnURL = window.flatMap { readBrowserDocumentURL(in: $0) }
        if didNavigateAway(beforeURL: beforeURL, afterURL: afterReturnURL) {
            return true
        }
        if beforeURL == nil && afterReturnURL == nil {
            return confirmRes == .success || isFrontmost
        }
        return false
    }

    private static func findBrowserAddressField(in root: AXUIElement) -> AXUIElement? {
        var queue: [(element: AXUIElement, depth: Int)] = [(root, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 350 {
            let (elem, depth) = queue.removeFirst()
            visited += 1

            var roleRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(elem, kAXRoleAttribute as CFString, &roleRef)
            let role = roleRef as? String

            if role == "AXWebArea"
                || role == "AXTabGroup"
                || role == (kAXScrollAreaRole as String)
                || role == (kAXMenuBarRole as String)
                || role == (kAXMenuRole as String)
            {
                continue
            }

            if role == (kAXTextFieldRole as String)
                || role == (kAXComboBoxRole as String)
                || role == (kAXTextAreaRole as String)
            {
                var idRef: CFTypeRef?
                var subroleRef: CFTypeRef?
                var titleRef: CFTypeRef?
                var descRef: CFTypeRef?
                var placeholderRef: CFTypeRef?
                var helpRef: CFTypeRef?
                var valueRef: CFTypeRef?
                _ = AXUIElementCopyAttributeValue(elem, kAXIdentifierAttribute as CFString, &idRef)
                _ = AXUIElementCopyAttributeValue(elem, kAXSubroleAttribute as CFString, &subroleRef)
                _ = AXUIElementCopyAttributeValue(elem, kAXTitleAttribute as CFString, &titleRef)
                _ = AXUIElementCopyAttributeValue(elem, kAXDescriptionAttribute as CFString, &descRef)
                _ = AXUIElementCopyAttributeValue(elem, "AXPlaceholderValue" as CFString, &placeholderRef)
                _ = AXUIElementCopyAttributeValue(elem, kAXHelpAttribute as CFString, &helpRef)
                _ = AXUIElementCopyAttributeValue(elem, kAXValueAttribute as CFString, &valueRef)

                let axID = idRef as? String ?? ""
                let lowerID = axID.lowercased()
                let subrole = subroleRef as? String
                let lowerTitle = (titleRef as? String ?? "").lowercased()
                let lowerDesc = (descRef as? String ?? "").lowercased()
                let lowerPlaceholder = (placeholderRef as? String ?? "").lowercased()
                let lowerHelp = (helpRef as? String ?? "").lowercased()
                let lowerVal = (valueRef as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

                let matchesLabel = [lowerTitle, lowerDesc, lowerPlaceholder, lowerHelp].contains { text in
                    text.contains("address")
                        || text.contains("url")
                        || text.contains("location")
                        || text.contains("search or enter")
                        || text.contains("search with")
                }
                let matchesValue = lowerVal.hasPrefix("http://") || lowerVal.hasPrefix("https://") || lowerVal.hasPrefix("www.")
                let matchesID = axID == "WEB_BROWSER_ADDRESS_AND_SEARCH_FIELD"
                    || lowerID.contains("address")
                    || lowerID.contains("omnibox")
                    || lowerID.contains("url")
                    || lowerID.contains("location")

                if matchesID || subrole == (kAXSearchFieldSubrole as String) || matchesLabel || matchesValue {
                    return elem
                }
            }

            guard depth < 12 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children.prefix(40) {
                    queue.append((child, depth + 1))
                }
            }
        }
        return nil
    }

    private static func findMenuItem(
        in axApp: AXUIElement,
        titled targetTitleLower: String
    ) -> AXUIElement? {
        var menuBarRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(axApp, kAXMenuBarAttribute as CFString, &menuBarRef) == .success,
              let menuBar = menuBarRef
        else {
            return nil
        }

        let needle = targetTitleLower.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var queue: [(element: AXUIElement, depth: Int)] = [(menuBar as! AXUIElement, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 400 {
            let (elem, depth) = queue.removeFirst()
            visited += 1

            var roleRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(elem, kAXRoleAttribute as CFString, &roleRef)
            if (roleRef as? String) == (kAXMenuItemRole as String) {
                var titleRef: CFTypeRef?
                _ = AXUIElementCopyAttributeValue(elem, kAXTitleAttribute as CFString, &titleRef)
                if let title = (titleRef as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                   title == needle
                {
                    var enabledRef: CFTypeRef?
                    _ = AXUIElementCopyAttributeValue(elem, kAXEnabledAttribute as CFString, &enabledRef)
                    let enabled = (enabledRef as? NSNumber)?.boolValue ?? true
                    if enabled {
                        return elem
                    }
                }
            }

            guard depth < 4 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children {
                    queue.append((child, depth + 1))
                }
            }
        }
        return nil
    }

    private static func findMenuItem(
        in axApp: AXUIElement,
        cmdChar: String,
        cmdModifiers: Int
    ) -> AXUIElement? {
        var menuBarRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(axApp, kAXMenuBarAttribute as CFString, &menuBarRef) == .success,
              let menuBar = menuBarRef
        else {
            return nil
        }

        let targetChar = cmdChar.uppercased()
        var queue: [(element: AXUIElement, depth: Int)] = [(menuBar as! AXUIElement, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 400 {
            let (elem, depth) = queue.removeFirst()
            visited += 1

            var roleRef: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(elem, kAXRoleAttribute as CFString, &roleRef)
            let role = roleRef as? String

            if role == (kAXMenuItemRole as String) {
                var charRef: CFTypeRef?
                _ = AXUIElementCopyAttributeValue(elem, kAXMenuItemCmdCharAttribute as CFString, &charRef)
                if let ch = (charRef as? String)?.uppercased(), ch == targetChar {
                    var modRef: CFTypeRef?
                    _ = AXUIElementCopyAttributeValue(elem, kAXMenuItemCmdModifiersAttribute as CFString, &modRef)
                    let mods = (modRef as? NSNumber)?.intValue ?? 0
                    var enabledRef: CFTypeRef?
                    _ = AXUIElementCopyAttributeValue(elem, kAXEnabledAttribute as CFString, &enabledRef)
                    let enabled = (enabledRef as? NSNumber)?.boolValue ?? true
                    if mods == cmdModifiers && enabled {
                        return elem
                    }
                }
            }

            guard depth < 4 else { continue }
            var childrenRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &childrenRef) == .success,
               let children = childrenRef as? [AXUIElement]
            {
                for child in children {
                    queue.append((child, depth + 1))
                }
            }
        }
        return nil
    }
}

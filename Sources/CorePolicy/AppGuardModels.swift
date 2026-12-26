import Foundation

/// Duration preset for New-App Guard's dry-run `Audit Learning` mode.
public enum AuditLearningWindowPreset: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case hours24
    case hours72
    case manual

    public var displayName: String {
        switch self {
        case .hours24:
            return "24 Hours"
        case .hours72:
            return "72 Hours (Recommended)"
        case .manual:
            return "Manual (No Timer)"
        }
    }

    public var durationSeconds: TimeInterval? {
        switch self {
        case .hours24:
            return 24 * 3_600
        case .hours72:
            return 72 * 3_600
        case .manual:
            return nil
        }
    }
}

/// Scope at which a Unified App Inbox entry can be trusted once approved.
public enum AppTrustScope: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case bundleOrSigningID
    case installFolder
    case developerTeamID
    case exactBinary

    public var precedenceRank: Int {
        switch self {
        case .bundleOrSigningID: return 0
        case .installFolder: return 1
        case .developerTeamID: return 2
        case .exactBinary: return 3
        }
    }

    public var displayName: String {
        switch self {
        case .bundleOrSigningID:
            return "Signed App / Bundle ID"
        case .installFolder:
            return "Install / Tool Folder"
        case .developerTeamID:
            return "Publisher (Team ID)"
        case .exactBinary:
            return "Exact Binary"
        }
    }

    public var canonicalPrefix: String {
        switch self {
        case .bundleOrSigningID: return "bundle:"
        case .installFolder: return "folder:"
        case .developerTeamID: return "team:"
        case .exactBinary: return "binary:"
        }
    }
}

/// Structured Tier 5 trust rule created via the Unified App Inbox or manual curation.
public struct AppTrustRule: Codable, Equatable, Hashable, Sendable, Identifiable {
    public let id: UUID
    public let scope: AppTrustScope
    public let value: String
    public let displayName: String
    public let approvedAt: Date
    public let overridesEmbeddedWebEngine: Bool
    public let overridesNewAppGuard: Bool

    public var canonicalKey: String {
        switch scope {
        case .bundleOrSigningID:
            return "bundle:\(value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())"
        case .installFolder:
            return "folder:\(AppGroupKeyBuilder.normalizeLexicalPath(value).lowercased())"
        case .developerTeamID:
            return "team:\(value.trimmingCharacters(in: .whitespacesAndNewlines).uppercased())"
        case .exactBinary:
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().hasPrefix("cdhash:") {
                return "binary:\(trimmed.lowercased())"
            }
            return "binary:\(AppGroupKeyBuilder.normalizeLexicalPath(trimmed).lowercased())"
        }
    }

    public init(
        id: UUID = UUID(),
        scope: AppTrustScope,
        value: String,
        displayName: String,
        approvedAt: Date = Date(),
        overridesEmbeddedWebEngine: Bool = true,
        overridesNewAppGuard: Bool = true
    ) {
        self.id = id
        self.scope = scope
        switch scope {
        case .bundleOrSigningID:
            self.value = value.trimmingCharacters(in: .whitespacesAndNewlines)
        case .installFolder:
            self.value = AppGroupKeyBuilder.normalizeLexicalPath(value.trimmingCharacters(in: .whitespacesAndNewlines))
        case .developerTeamID:
            self.value = value.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        case .exactBinary:
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            self.value = trimmed.lowercased().hasPrefix("cdhash:")
                ? trimmed.lowercased()
                : AppGroupKeyBuilder.normalizeLexicalPath(trimmed)
        }
        self.displayName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        self.approvedAt = approvedAt
        self.overridesEmbeddedWebEngine = overridesEmbeddedWebEngine
        self.overridesNewAppGuard = overridesNewAppGuard
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        self.scope = try c.decode(AppTrustScope.self, forKey: .scope)
        self.value = try c.decode(String.self, forKey: .value)
        self.displayName = try c.decode(String.self, forKey: .displayName)
        self.approvedAt = try c.decodeIfPresent(Date.self, forKey: .approvedAt) ?? Date()
        self.overridesEmbeddedWebEngine = try c.decodeIfPresent(Bool.self, forKey: .overridesEmbeddedWebEngine) ?? true
        self.overridesNewAppGuard = try c.decodeIfPresent(Bool.self, forKey: .overridesNewAppGuard) ?? true
    }
}

/// Deduplicated entry in CoreGuard's Unified App Inbox covering both active blocks and `Audit Learning` dry-run hits.
public struct BlockedOrQuarantinedAppEntry: Codable, Equatable, Hashable, Sendable, Identifiable {
    public static let maxHelperPaths = 16

    public var id: String { groupKey }

    public let groupKey: String
    public var displayName: String
    public var reasonTag: String
    public var ruleBadge: String
    public var ruleExplanation: String
    public var wasDryRunAudit: Bool
    public var isReversibleViaAllow: Bool
    public var isBrowserOrWebEngine: Bool
    public var deepLinkTab: String?
    public var sampleExecutablePath: String
    public var helperExecutablePaths: [String]
    public var parentAppGroupKey: String?
    public var parentDisplayName: String?
    public var bundleIdentifier: String?
    public var signingIdentifier: String?
    public var teamIdentifier: String?
    public var cdHashHex: String?
    public var isValidCodeSignature: Bool
    public var isTrustedSigningAuthority: Bool
    public var isAdHocSignature: Bool
    public var hitCount: Int
    public var firstSeenAt: Date
    public var lastSeenAt: Date
    public var readyToAllowAt: Date
    public var canTrustInstallFolder: Bool
    public var installFolderRoot: String?
    public var requiresMegaPublisherWarning: Bool
    public var shadowedByExplicitRuleWarning: String?

    public var recommendedAllowScope: AppTrustScope {
        if isValidCodeSignature && isTrustedSigningAuthority,
           let sid = (signingIdentifier ?? bundleIdentifier)?.trimmingCharacters(in: .whitespacesAndNewlines),
           AppGroupKeyBuilder.isSafeBundleOrSigningIdentifier(sid)
        {
            return .bundleOrSigningID
        }
        return .exactBinary
    }

    public init(
        groupKey: String,
        displayName: String,
        reasonTag: String,
        ruleBadge: String,
        ruleExplanation: String,
        wasDryRunAudit: Bool,
        isReversibleViaAllow: Bool,
        isBrowserOrWebEngine: Bool = false,
        deepLinkTab: String? = nil,
        sampleExecutablePath: String,
        helperExecutablePaths: [String] = [],
        parentAppGroupKey: String? = nil,
        parentDisplayName: String? = nil,
        bundleIdentifier: String? = nil,
        signingIdentifier: String? = nil,
        teamIdentifier: String? = nil,
        cdHashHex: String? = nil,
        isValidCodeSignature: Bool = false,
        isTrustedSigningAuthority: Bool = false,
        isAdHocSignature: Bool = false,
        hitCount: Int = 1,
        firstSeenAt: Date,
        lastSeenAt: Date,
        readyToAllowAt: Date,
        canTrustInstallFolder: Bool = false,
        installFolderRoot: String? = nil,
        requiresMegaPublisherWarning: Bool = false,
        shadowedByExplicitRuleWarning: String? = nil
    ) {
        self.groupKey = groupKey
        self.displayName = displayName
        self.reasonTag = reasonTag
        self.ruleBadge = ruleBadge
        self.ruleExplanation = ruleExplanation
        self.wasDryRunAudit = wasDryRunAudit
        self.isReversibleViaAllow = isReversibleViaAllow
        self.isBrowserOrWebEngine = isBrowserOrWebEngine
        self.deepLinkTab = deepLinkTab
        self.sampleExecutablePath = sampleExecutablePath
        self.helperExecutablePaths = Array(helperExecutablePaths.prefix(Self.maxHelperPaths))
        self.parentAppGroupKey = parentAppGroupKey
        self.parentDisplayName = parentDisplayName
        self.bundleIdentifier = bundleIdentifier
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.cdHashHex = cdHashHex
        self.isValidCodeSignature = isValidCodeSignature
        self.isTrustedSigningAuthority = isTrustedSigningAuthority
        self.isAdHocSignature = isAdHocSignature
        self.hitCount = max(1, hitCount)
        self.firstSeenAt = firstSeenAt
        self.lastSeenAt = lastSeenAt
        self.readyToAllowAt = readyToAllowAt
        self.canTrustInstallFolder = canTrustInstallFolder
        self.installFolderRoot = installFolderRoot
        self.requiresMegaPublisherWarning = requiresMegaPublisherWarning
        self.shadowedByExplicitRuleWarning = shadowedByExplicitRuleWarning
    }
}

/// Pure-string grouping, install-folder safety validation, and publisher checks for Unified App Inbox.
public enum AppGroupKeyBuilder {
    /// Well-known mega-publishers whose Team ID covers huge suites (browsers, IDEs, updaters, etc.).
    public static let megaPublisherTeamIDs: Set<String> = [
        "EQHXZ8M8AW", // Google
        "UBF8T346G9", // Microsoft
        "JQ525L2MZD", // Adobe
        "V9WTTPBFK9", // Meta
        "43AQ936H96", // Mozilla
        "KL8N8XSYF4", // Brave
        "2ZEFAR8TH3", // JetBrains
        "MXGJJ98X76", // Valve
        "94KV3E626L", // Amazon
        "VB5E2TV963", // Oracle
        "VEKTX9H2N7", // Electron / GitHub
        "A2P9LX4JPJ", // Opera
        "4XF3XNRN6Y", // Vivaldi
        "S6N382Y83G", // The Browser Company
    ]

    private static let safeDotToolchainRoots: Set<String> = [
        ".cargo",
        ".rustup",
        ".nvm",
        ".pyenv",
        ".asdf",
        ".mise",
        ".rbenv",
        ".sdkman",
        ".volta",
        ".bun",
        ".deno",
        ".nix-profile",
        ".bazelisk",
        "android-tools",
        "go",
    ]

    private static let blockedUserRootSubdirs: Set<String> = [
        "applications",
        "downloads",
        "desktop",
        "documents",
        "library",
        "movies",
        "music",
        "pictures",
        "public",
        "tmp",
        "temp",
    ]

    /// Normalizes `.` and `..` segments and redundant slashes lexically without calling `stat(2)`.
    public static func normalizeLexicalPath(_ path: String) -> String {
        guard !path.isEmpty else { return "" }
        let isAbsolute = path.hasPrefix("/")
        var segments: [Substring] = []
        for segment in path.split(separator: "/", omittingEmptySubsequences: true) {
            if segment == "." {
                continue
            }
            if segment == ".." {
                if !segments.isEmpty && (isAbsolute || segments.last != "..") {
                    segments.removeLast()
                } else if !isAbsolute {
                    segments.append(segment)
                }
                continue
            }
            segments.append(segment)
        }
        if isAbsolute {
            return "/" + segments.joined(separator: "/")
        }
        return segments.isEmpty ? "." : segments.joined(separator: "/")
    }

    public static func isMegaPublisher(teamIdentifier: String?, signingIdentifier: String?) -> Bool {
        if let team = teamIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
           !team.isEmpty,
           megaPublisherTeamIDs.contains(team)
        {
            return true
        }
        if let sid = signingIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           sid.hasPrefix("com.apple.")
        {
            return true
        }
        return false
    }

    /// Returns a dedicated, bounded install or developer-toolchain root folder when safe to trust as `.installFolder`,
    /// or `nil` for shared drop zones (`Downloads`, `Desktop`, `/tmp`, `/Volumes`, `/Applications` itself, `/usr/local/bin`, etc.).
    public static func tryGetDedicatedInstallFolderRoot(for executablePath: String) -> String? {
        let normalized = normalizeLexicalPath(executablePath)
        guard normalized.hasPrefix("/") else { return nil }
        let lower = normalized.lowercased()

        // Reject transient/shared drop zones and removable mounts unconditionally.
        if lower.contains("/apptranslocation/")
            || lower.contains("/volumes/")
            || lower == "/tmp" || lower.hasPrefix("/tmp/")
            || lower == "/private/tmp" || lower.hasPrefix("/private/tmp/")
            || lower == "/var/tmp" || lower.hasPrefix("/var/tmp/")
            || lower == "/private/var/tmp" || lower.hasPrefix("/private/var/tmp/")
            || lower == "/system" || lower.hasPrefix("/system/")
            || lower == "/usr" || lower.hasPrefix("/usr/bin") || lower.hasPrefix("/usr/sbin")
        {
            return nil
        }

        let rawParts = normalized.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        let lowerParts = rawParts.map { $0.lowercased() }
        guard !lowerParts.isEmpty else { return nil }

        // Reject user drop-zone folders (/Users/<u >/Downloads, Desktop, Documents, etc.).
        if lowerParts.count >= 3 && lowerParts[0] == "users" {
            let third = lowerParts[2]
            if third == "downloads" || third == "desktop" || third == "documents" || third == "public" || third == "temp" || third == "tmp" {
                return nil
            }
        }
        if lowerParts[0] == "downloads" {
            return nil
        }

        // 1. Dedicated .app bundle under /Applications/... or /Users/<u>/Applications/...
        if let appIndex = lowerParts.firstIndex(where: { $0.hasSuffix(".app") }) {
            let validTopPrefix = (lowerParts[0] == "applications" && appIndex >= 1)
                || (lowerParts.count >= 4 && lowerParts[0] == "users" && lowerParts[2] == "applications" && appIndex >= 3)
            if validTopPrefix {
                let candidate = "/" + rawParts[0 ... appIndex].joined(separator: "/")
                // Reject /Applications itself or a generic Utilities directory without an .app name
                if !candidate.lowercased().hasSuffix("/utilities") {
                    return candidate
                }
            }
        }

        // 2. Homebrew Cellar / Caskroom package roots: /opt/homebrew/Cellar/<formula> or /usr/local/Cellar/<formula>
        if lowerParts.count >= 4 && lowerParts[0] == "opt" && lowerParts[1] == "homebrew"
            && (lowerParts[2] == "cellar" || lowerParts[2] == "caskroom")
        {
            return "/" + rawParts[0 ... 3].joined(separator: "/")
        }
        if lowerParts.count >= 4 && lowerParts[0] == "usr" && lowerParts[1] == "local"
            && (lowerParts[2] == "cellar" || lowerParts[2] == "caskroom")
        {
            return "/" + rawParts[0 ... 3].joined(separator: "/")
        }

        // 3. Dedicated /opt/<vendor> (not /opt/homebrew shared root)
        if lowerParts.count >= 2 && lowerParts[0] == "opt" && lowerParts[1] != "homebrew" && lowerParts[1] != "local" {
            return "/" + rawParts[0 ... 1].joined(separator: "/")
        }

        // 4. Dedicated /Library/Developer/<tool>, /Library/Java/JavaVirtualMachines/<jdk>,
        //    /Library/Application Support/<vendor>, or /Library/Google/<product>
        if lowerParts.count >= 3 && lowerParts[0] == "library" && lowerParts[1] == "developer" {
            return "/" + rawParts[0 ... 2].joined(separator: "/")
        }
        if lowerParts.count >= 4 && lowerParts[0] == "library" && lowerParts[1] == "java" && lowerParts[2] == "javavirtualmachines" {
            return "/" + rawParts[0 ... 3].joined(separator: "/")
        }
        if lowerParts.count >= 3 && lowerParts[0] == "library" && lowerParts[1] == "application support" {
            let vendor = lowerParts[2]
            if !vendor.isEmpty && vendor != "apple" && !vendor.hasPrefix("com.apple.") {
                return "/" + rawParts[0 ... 2].joined(separator: "/")
            }
        }
        if lowerParts.count >= 3 && lowerParts[0] == "library" && lowerParts[1] == "google" {
            let product = lowerParts[2]
            if !product.isEmpty {
                return "/" + rawParts[0 ... 2].joined(separator: "/")
            }
        }

        // 5. User-scoped developer toolchains & caches (/Users/<u>/...)
        if lowerParts.count >= 3 && lowerParts[0] == "users" {
            let third = lowerParts[2]
            if third == "library" {
                // /Users/<u>/Library/Caches/<tool>
                if lowerParts.count >= 5 && lowerParts[3] == "caches" {
                    let tool = lowerParts[4]
                    if !tool.isEmpty && !tool.hasPrefix("com.apple.") {
                        return "/" + rawParts[0 ... 4].joined(separator: "/")
                    }
                }
                // /Users/<u>/Library/Application Support/<vendor>
                if lowerParts.count >= 5 && lowerParts[3] == "application support" {
                    let vendor = lowerParts[4]
                    if !vendor.isEmpty && vendor != "apple" && !vendor.hasPrefix("com.apple.") {
                        return "/" + rawParts[0 ... 4].joined(separator: "/")
                    }
                }
                // /Users/<u>/Library/Google/<product>
                if lowerParts.count >= 5 && lowerParts[3] == "google" {
                    let product = lowerParts[4]
                    if !product.isEmpty {
                        return "/" + rawParts[0 ... 4].joined(separator: "/")
                    }
                }
                // /Users/<u>/Library/Developer/<tool>
                if lowerParts.count >= 5 && lowerParts[3] == "developer" {
                    return "/" + rawParts[0 ... 4].joined(separator: "/")
                }
                // /Users/<u>/Library/Android/<subdir> (e.g. ~/Library/Android/sdk)
                if lowerParts.count >= 5 && lowerParts[3] == "android" {
                    let subdir = lowerParts[4]
                    if !subdir.isEmpty {
                        return "/" + rawParts[0 ... 4].joined(separator: "/")
                    }
                }
                return nil
            }
            // /Users/<u>/.local/share/<tool> or /Users/<u>/.local/bin/<tool>
            if lowerParts.count >= 5 && third == ".local" && (lowerParts[3] == "share" || lowerParts[3] == "pipx" || lowerParts[3] == "state") {
                return "/" + rawParts[0 ... 4].joined(separator: "/")
            }
            // /Users/<u>/.cargo, .rustup, .nvm, .pyenv, go, etc.
            if safeDotToolchainRoots.contains(third) && !blockedUserRootSubdirs.contains(third) {
                return "/" + rawParts[0 ... 2].joined(separator: "/")
            }
        }

        return nil
    }

    public static func isSafeInstallFolderRuleValue(_ rawPath: String) -> Bool {
        let normalized = normalizeLexicalPath(rawPath.trimmingCharacters(in: .whitespacesAndNewlines))
        guard !normalized.isEmpty,
              let resolved = tryGetDedicatedInstallFolderRoot(for: normalized)
        else {
            return false
        }
        return resolved.lowercased() == normalized.lowercased()
    }

    /// Validates that a protected-application bundle path points directly to an `.app` bundle
    /// rather than a bare root or shared directory (such as `/Applications`, `/Users/...`, `/tmp`, or `/Volumes`).
    public static func isSafeProtectedAppBundlePath(_ rawPath: String) -> Bool {
        let normalized = normalizeLexicalPath(rawPath.trimmingCharacters(in: .whitespacesAndNewlines))
        guard normalized.hasPrefix("/"),
              normalized.lowercased().hasSuffix(".app")
        else {
            return false
        }
        let lower = normalized.lowercased()
        if lower.contains("/apptranslocation/")
            || lower.contains("/volumes/")
            || lower.hasPrefix("/tmp/")
            || lower.hasPrefix("/private/tmp/")
            || lower.hasPrefix("/var/tmp/")
            || lower.hasPrefix("/private/var/tmp/")
        {
            return false
        }
        let parts = lower.split(separator: "/", omittingEmptySubsequences: true)
        guard parts.count >= 2 else { return false }
        if parts[0] == "users", parts.count >= 3 {
            let third = parts[2]
            if third == "downloads" || third == "desktop" || third == "documents" || third == "public" || third == "tmp" || third == "temp" {
                return false
            }
        }
        return true
    }

    private static let genericUnsafeSigningIdentifiers: Set<String> = [
        "a.out", "a.out.exe", "main", "app", "helper", "tool", "test", "cli", "binary",
    ]

    private static let genericUnsafeSigningSuffixes: [String] = [
        ".out", ".bin", ".exe", ".dylib", ".so", ".o",
    ]

    /// Returns true only for reverse-DNS style bundle/signing IDs (at least two non-empty dot-separated segments)
    /// that are not generic linker placeholders such as `a.out` or single-word CLI names like `adb`.
    public static func isSafeBundleOrSigningIdentifier(_ rawID: String) -> Bool {
        let trimmed = rawID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty,
              !genericUnsafeSigningIdentifiers.contains(trimmed),
              !genericUnsafeSigningSuffixes.contains(where: { trimmed.hasSuffix($0) })
        else {
            return false
        }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2, parts.allSatisfy({ !$0.isEmpty }) else {
            return false
        }
        return true
    }

    public static func computeGroupKey(
        executablePath: String,
        signingIdentifier: String?,
        bundleIdentifier: String?,
        isValidCodeSignature: Bool,
        isTrustedSigningAuthority: Bool
    ) -> String {
        if isValidCodeSignature && isTrustedSigningAuthority,
           let id = (signingIdentifier ?? bundleIdentifier)?.trimmingCharacters(in: .whitespacesAndNewlines),
           isSafeBundleOrSigningIdentifier(id)
        {
            return "bundle:\(id.lowercased())"
        }
        if let root = tryGetDedicatedInstallFolderRoot(for: executablePath) {
            return "folder:\(root.lowercased())"
        }
        return "binary:\(normalizeLexicalPath(executablePath).lowercased())"
    }

    public static func isSafeDeveloperWorkspacePath(_ rawPath: String) -> Bool {
        let normalized = normalizeLexicalPath(rawPath)
        guard normalized.hasPrefix("/"), !normalized.contains("..") else {
            return false
        }
        let lower = normalized.lowercased()
        let forbiddenPrefixes = [
            "/system",
            "/library",
            "/applications",
            "/volumes",
            "/tmp",
            "/private",
            "/var",
            "/usr",
            "/bin",
            "/sbin",
            "/opt",
            "/etc",
            "/users/shared",
        ]
        if forbiddenPrefixes.contains(where: { lower == $0 || lower.hasPrefix($0 + "/") }) {
            return false
        }
        let parts = lower.split(separator: "/", omittingEmptySubsequences: true)
        guard parts.count >= 3, parts[0] == "users" else {
            return false
        }
        let homeSub = String(parts[2])
        let unsafeHomeTopLevel: Set<String> = [
            "downloads", "desktop", "documents", "library",
            "public", "movies", "music", "pictures", "applications", "tmp", "temp",
        ]
        if unsafeHomeTopLevel.contains(homeSub) {
            return false
        }
        return true
    }
}

/// Plain-English 3-mode App & Binary Protection selector (`UX-01`).
public enum AppProtectionMode: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case off
    case smartProtection
    case strictLockdown

    public var strictnessRank: Int {
        switch self {
        case .off: return 0
        case .smartProtection: return 1
        case .strictLockdown: return 2
        }
    }

    public var displayTitle: String {
        switch self {
        case .off:
            return "Off"
        case .smartProtection:
            return "Smart Protection (Recommended)"
        case .strictLockdown:
            return "Strict Lockdown"
        }
    }

    public var shortDescription: String {
        switch self {
        case .off:
            return "Only blocks apps you explicitly list, tampered signatures, and active shields."
        case .smartProtection:
            return "Works on day 1. Existing apps and SafeSelfUpdate updates keep running; newly downloaded unknown apps stay queued in the App Inbox."
        case .strictLockdown:
            return "Enforces Smart Protection immediately and locks down unknown apps strictly to your approved allowlist and Trust Rules."
        }
    }
}

/// Risk-targeted quarantine scope used when Smart Protection (`newAppGuardMode != .off`) is active.
public enum SmartQuarantineScope: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case webAndDownloaderApps
    case allNewApps

    public var strictnessRank: Int {
        switch self {
        case .webAndDownloaderApps: return 0
        case .allNewApps: return 1
        }
    }

    public var displayTitle: String {
        switch self {
        case .webAndDownloaderApps:
            return "Web, In-App Browser & Downloaders"
        case .allNewApps:
            return "All New Apps"
        }
    }

    public var shortDescription: String {
        switch self {
        case .webAndDownloaderApps:
            return "Lets harmless new utilities run freely; quarantines newly installed browsers, WebKit/Electron/CEF/Qt in-app browsers, iOS apps, and video/torrent downloaders."
        case .allNewApps:
            return "Quarantines every newly downloaded or installed app until approved in the App Inbox."
        }
    }
}

/// Timed window for installing new signed applications cleanly without disabling core shields.
public struct InstallWindowState: Codable, Equatable, Hashable, Sendable {
    public var startedAt: Date?
    public var activeUntil: Date?
    public var durationMinutes: Int
    public var baselineBundleIDsAtStart: Set<String>

    public init(
        startedAt: Date? = nil,
        activeUntil: Date? = nil,
        durationMinutes: Int = 0,
        baselineBundleIDsAtStart: Set<String> = []
    ) {
        self.startedAt = startedAt
        self.activeUntil = activeUntil
        self.durationMinutes = durationMinutes
        self.baselineBundleIDsAtStart = baselineBundleIDsAtStart
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.startedAt = try c.decodeIfPresent(Date.self, forKey: .startedAt)
        self.activeUntil = try c.decodeIfPresent(Date.self, forKey: .activeUntil)
        self.durationMinutes = try c.decodeIfPresent(Int.self, forKey: .durationMinutes) ?? 0
        self.baselineBundleIDsAtStart = try c.decodeIfPresent(Set<String>.self, forKey: .baselineBundleIDsAtStart) ?? []
    }

    public func isActive(at now: Date) -> Bool {
        guard let activeUntil else { return false }
        return now < activeUntil
    }

    public func isExpiredPendingClosure(at now: Date) -> Bool {
        guard let activeUntil else { return false }
        return now >= activeUntil
    }
}

/// Opt-in developer build workspace folder exempt from Tier-6 New-App Guard
/// ONLY when the binary is non-quarantined (`com.apple.quarantine` absent), hardlinkCount == 1,
/// and outside transient download drop zones.
public struct DeveloperWorkspaceEntry: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: UUID
    public let folderPath: String
    public let displayName: String
    public let addedAt: Date

    public init(
        id: UUID = UUID(),
        folderPath: String,
        displayName: String? = nil,
        addedAt: Date = Date()
    ) {
        let normalized = AppGroupKeyBuilder.normalizeLexicalPath(folderPath)
        self.id = id
        self.folderPath = normalized
        if let displayName, !displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            self.displayName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            self.displayName = URL(fileURLWithPath: normalized).lastPathComponent
        }
        self.addedAt = addedAt
    }
}

/// Discovered signed app metadata registered when closing an Install Window.
public struct InstallWindowDiscoveredApp: Codable, Equatable, Hashable, Sendable {
    public let identifier: String
    public let displayName: String
    public let bundlePath: String

    public init(identifier: String, displayName: String, bundlePath: String) {
        self.identifier = identifier
        self.displayName = displayName
        self.bundlePath = bundlePath
    }
}

/// Persistent state for `BootHealthCircuitBreaker` tracking unexpected daemon restarts
/// and whether Tier 6 / heuristic blocks have been temporarily demoted to audit-only.
public struct BootHealthCircuitBreakerState: Codable, Equatable, Sendable {
    public var recentDaemonBootTimestamps: [Date]
    public var isTripped: Bool
    public var trippedAt: Date?
    public var tripReason: String?
    public var lastIntentionalRestartAt: Date?

    public init(
        recentDaemonBootTimestamps: [Date] = [],
        isTripped: Bool = false,
        trippedAt: Date? = nil,
        tripReason: String? = nil,
        lastIntentionalRestartAt: Date? = nil
    ) {
        self.recentDaemonBootTimestamps = recentDaemonBootTimestamps
        self.isTripped = isTripped
        self.trippedAt = trippedAt
        self.tripReason = tripReason
        self.lastIntentionalRestartAt = lastIntentionalRestartAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.recentDaemonBootTimestamps = try c.decodeIfPresent([Date].self, forKey: .recentDaemonBootTimestamps) ?? []
        self.isTripped = try c.decodeIfPresent(Bool.self, forKey: .isTripped) ?? false
        self.trippedAt = try c.decodeIfPresent(Date.self, forKey: .trippedAt)
        self.tripReason = try c.decodeIfPresent(String.self, forKey: .tripReason)
        self.lastIntentionalRestartAt = try c.decodeIfPresent(Date.self, forKey: .lastIntentionalRestartAt)
    }
}

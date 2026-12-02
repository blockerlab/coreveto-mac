import CorePolicy
import Darwin
import Foundation

public struct RunningProcessInfo: Equatable, Sendable {
    public let pid: pid_t
    public let executablePath: String
    public let processName: String
    public let bundleName: String?
    public let bundleDisplayName: String?
    public let bundleIdentifier: String?
    public let signingIdentifier: String?
    public let hasValidCodeSignature: Bool
    public let hasTrustedSigningAuthority: Bool?
    public let declaresHTTPHandler: Bool
    public let hasEmbeddedWebEngine: Bool
    public let isIOSAppWrapper: Bool

    public var hasTrustedSigningAuthorityEffective: Bool {
        hasTrustedSigningAuthority ?? hasValidCodeSignature
    }

    public init(
        pid: pid_t,
        executablePath: String,
        processName: String? = nil,
        bundleName: String? = nil,
        bundleDisplayName: String? = nil,
        bundleIdentifier: String? = nil,
        signingIdentifier: String? = nil,
        hasValidCodeSignature: Bool = true,
        hasTrustedSigningAuthority: Bool? = nil,
        declaresHTTPHandler: Bool = false,
        hasEmbeddedWebEngine: Bool = false,
        isIOSAppWrapper: Bool = false
    ) {
        self.pid = pid
        self.executablePath = executablePath
        self.processName = processName ?? URL(fileURLWithPath: executablePath).lastPathComponent
        self.bundleName = bundleName
        self.bundleDisplayName = bundleDisplayName
        self.bundleIdentifier = bundleIdentifier
        self.signingIdentifier = signingIdentifier
        self.hasValidCodeSignature = hasValidCodeSignature
        self.hasTrustedSigningAuthority = hasTrustedSigningAuthority
        self.declaresHTTPHandler = declaresHTTPHandler
        self.hasEmbeddedWebEngine = hasEmbeddedWebEngine
        self.isIOSAppWrapper = isIOSAppWrapper
    }

    public var isInsideAppBundle: Bool {
        executablePath.contains(".app/Contents/")
            || executablePath.contains(".app/Wrapper/")
            || executablePath.contains(".app/WrappedBundle/")
            || isIOSAppWrapper
    }
}

public protocol ProcessControlling: Sendable {
    func listRunningProcesses() -> [RunningProcessInfo]
    @discardableResult
    func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool
}

/// Enumerates and signals macOS processes via Darwin `libproc` and `kill(2)`.
/// Caches `SecStaticCode` & bundle inspections per `(pid, startTime)` so signatures
/// are verified once per process lifetime rather than on every watchdog poll.
public final class DarwinProcessController: ProcessControlling, @unchecked Sendable {
    private struct ProcessLifetimeKey: Hashable {
        let pid: pid_t
        let startSec: UInt64
        let startUsec: UInt64
        let path: String
    }

    private struct BundleStampKey: Hashable {
        let bundlePath: String
        let bundleMTimeSec: Int
        let bundleMTimeNSec: Int
        let plistMTimeSec: Int
        let plistMTimeNSec: Int
        let sigMTimeSec: Int
        let sigMTimeNSec: Int
    }

    private let lock = NSLock()
    private var processInspectionCache: [ProcessLifetimeKey: AppBundleInspector.BundleInspection?] = [:]
    private var bundleStampCache: [BundleStampKey: AppBundleInspector.BundleInspection?] = [:]

    public init() {}

    public func listRunningProcesses() -> [RunningProcessInfo] {
        let estimatedCount = Int(proc_listallpids(nil, 0))
        var capacity = max(1024, estimatedCount > 0 ? estimatedCount + 128 : 1024)
        var pids = [pid_t](repeating: 0, count: capacity)
        var pidCount = Int(proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.size)))

        while pidCount >= capacity && capacity < 65_536 {
            capacity *= 2
            pids = [pid_t](repeating: 0, count: capacity)
            pidCount = Int(proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.size)))
        }

        let count = max(0, min(pidCount, pids.count))
        var results: [RunningProcessInfo] = []
        results.reserveCapacity(count)
        var liveKeys = Set<ProcessLifetimeKey>()
        var passBundleCache: [String: AppBundleInspector.BundleInspection?] = [:]
        var activeBundleStamps = Set<BundleStampKey>()

        var pathBuffer = [CChar](repeating: 0, count: 4096)
        for pid in pids.prefix(count) where pid > 1 {
            var bsdInfo = proc_bsdinfo()
            let bsdLen = proc_pidinfo(
                pid,
                PROC_PIDTBSDINFO,
                0,
                &bsdInfo,
                Int32(MemoryLayout<proc_bsdinfo>.size)
            )
            let startSec = bsdLen > 0 ? bsdInfo.pbi_start_tvsec : 0
            let startUsec = bsdLen > 0 ? bsdInfo.pbi_start_tvusec : 0

            pathBuffer.withUnsafeMutableBufferPointer { buf in
                guard let base = buf.baseAddress else { return }
                let len = proc_pidpath(pid, base, UInt32(buf.count))
                guard len > 0 else { return }
                let bytes = buf.prefix(Int(len)).map { UInt8(bitPattern: $0) }
                let path = String(decoding: bytes, as: UTF8.self)
                let cacheKey = ProcessLifetimeKey(
                    pid: pid,
                    startSec: startSec,
                    startUsec: startUsec,
                    path: path
                )
                liveKeys.insert(cacheKey)
                let inspection = resolveInspection(
                    forExecutablePath: path,
                    cacheKey: cacheKey,
                    passBundleCache: &passBundleCache,
                    activeBundleStamps: &activeBundleStamps
                )
                results.append(
                    RunningProcessInfo(
                        pid: pid,
                        executablePath: path,
                        bundleName: inspection?.bundleName,
                        bundleDisplayName: inspection?.bundleDisplayName,
                        bundleIdentifier: inspection?.bundleIdentifier,
                        signingIdentifier: inspection?.signingIdentifier,
                        hasValidCodeSignature: inspection?.hasValidCodeSignature ?? false,
                        hasTrustedSigningAuthority: inspection?.hasTrustedSigningAuthority ?? false,
                        declaresHTTPHandler: inspection?.declaresHTTPHandler ?? false,
                        hasEmbeddedWebEngine: inspection?.hasEmbeddedWebEngine ?? false,
                        isIOSAppWrapper: inspection?.isIOSAppWrapper ?? false
                    )
                )
            }
        }

        lock.lock()
        if processInspectionCache.count > liveKeys.count * 2 {
            processInspectionCache = processInspectionCache.filter { liveKeys.contains($0.key) }
        }
        if bundleStampCache.count > max(activeBundleStamps.count * 2, 256) {
            bundleStampCache = bundleStampCache.filter { activeBundleStamps.contains($0.key) }
        }
        lock.unlock()

        return results
    }

    @discardableResult
    public func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool {
        Darwin.kill(pid, signal) == 0
    }

    private func resolveInspection(
        forExecutablePath path: String,
        cacheKey: ProcessLifetimeKey,
        passBundleCache: inout [String: AppBundleInspector.BundleInspection?],
        activeBundleStamps: inout Set<BundleStampKey>
    ) -> AppBundleInspector.BundleInspection? {
        let appBundlePath: String
        if let range = path.range(of: ".app/Contents/") {
            appBundlePath = String(path[..<range.lowerBound]) + ".app"
        } else if let range = path.range(of: ".app/") {
            appBundlePath = String(path[..<range.lowerBound]) + ".app"
        } else {
            return nil
        }

        lock.lock()
        if let cached = processInspectionCache[cacheKey] {
            lock.unlock()
            return cached
        }
        lock.unlock()
        let inspection: AppBundleInspector.BundleInspection?
        if let passCached = passBundleCache[appBundlePath] {
            inspection = passCached
        } else if let stampKey = makeBundleStampKey(bundlePath: appBundlePath) {
            activeBundleStamps.insert(stampKey)
            lock.lock()
            let stampCached = bundleStampCache[stampKey]
            lock.unlock()
            if let stampCached {
                inspection = stampCached
            } else {
                let inspected = AppBundleInspector.inspectAppBundle(
                    at: URL(fileURLWithPath: appBundlePath, isDirectory: true)
                )
                lock.lock()
                bundleStampCache[stampKey] = inspected
                lock.unlock()
                inspection = inspected
            }
            passBundleCache[appBundlePath] = inspection
        } else {
            let inspected = AppBundleInspector.inspectAppBundle(
                at: URL(fileURLWithPath: appBundlePath, isDirectory: true)
            )
            passBundleCache[appBundlePath] = inspected
            inspection = inspected
        }

        lock.lock()
        processInspectionCache[cacheKey] = inspection
        lock.unlock()
        return inspection
    }

    private func makeBundleStampKey(bundlePath: String) -> BundleStampKey? {
        func mtime(at path: String) -> (Int, Int) {
            var st = stat()
            guard Darwin.lstat(path, &st) == 0 else { return (-1, -1) }
            return (Int(st.st_mtimespec.tv_sec), Int(st.st_mtimespec.tv_nsec))
        }

        let (bSec, bNSec) = mtime(at: bundlePath)
        guard bSec >= 0 else { return nil }
        let (pSec, pNSec) = mtime(at: bundlePath + "/Contents/Info.plist")
        let (sSec, sNSec) = mtime(at: bundlePath + "/Contents/_CodeSignature/CodeResources")
        return BundleStampKey(
            bundlePath: bundlePath,
            bundleMTimeSec: bSec,
            bundleMTimeNSec: bNSec,
            plistMTimeSec: pSec,
            plistMTimeNSec: pNSec,
            sigMTimeSec: sSec,
            sigMTimeNSec: sNSec
        )
    }
}

public struct TerminatedProcessEvent: Equatable, Sendable {
    public let pid: pid_t
    public let displayName: String
    public let verifiedIdentifier: String?
    public let executablePath: String
    public let reasonTag: String
    public let isTamperEvent: Bool
    public let isBrowserOrWebEngine: Bool
    public let canApproveFromQuarantine: Bool

    public init(
        pid: pid_t,
        displayName: String,
        verifiedIdentifier: String?,
        executablePath: String,
        reasonTag: String,
        isTamperEvent: Bool,
        isBrowserOrWebEngine: Bool,
        canApproveFromQuarantine: Bool
    ) {
        self.pid = pid
        self.displayName = displayName
        self.verifiedIdentifier = verifiedIdentifier
        self.executablePath = executablePath
        self.reasonTag = reasonTag
        self.isTamperEvent = isTamperEvent
        self.isBrowserOrWebEngine = isBrowserOrWebEngine
        self.canApproveFromQuarantine = canApproveFromQuarantine
    }
}

public struct ProcessEnforcementOutcome: Equatable, Sendable {
    public let sentSIGTERM: [pid_t]
    public let sentSIGKILL: [pid_t]
    public let terminatedDescriptions: [String]
    public let terminatedEvents: [TerminatedProcessEvent]

    public init(
        sentSIGTERM: [pid_t],
        sentSIGKILL: [pid_t],
        terminatedDescriptions: [String] = [],
        terminatedEvents: [TerminatedProcessEvent] = []
    ) {
        self.sentSIGTERM = sentSIGTERM
        self.sentSIGKILL = sentSIGKILL
        self.terminatedDescriptions = terminatedDescriptions
        self.terminatedEvents = terminatedEvents
    }
}

/// Dynamic exemptions passed to `ProcessEnforcer` so macOS Settings extensions for Privacy & Security
/// or Device Management stay accessible during onboarding, FDA recovery, or authorized profile unlock.
public struct SettingsExtensionGuardContext: Equatable, Sendable {
    public let allowPrivacySecurityExtension: Bool
    public let allowProfilesExtension: Bool

    public init(
        allowPrivacySecurityExtension: Bool = true,
        allowProfilesExtension: Bool = true
    ) {
        self.allowPrivacySecurityExtension = allowPrivacySecurityExtension
        self.allowProfilesExtension = allowProfilesExtension
    }
}

/// Performs clean termination (`SIGTERM`, escalating to `SIGKILL` after grace period)
/// for unmanaged browsers, heuristic browsers, unapproved embedded web-engine apps,
/// quarantined new apps, and Focus-Mode-blocked applications.
///
/// Uses cryptographic code-signing identifiers when verifying approved/protected apps so
/// editing `Info.plist` or renaming `.app` bundles cannot spoof trusted identities.
public final class ProcessEnforcer: @unchecked Sendable {
    private static let antiTamperAppTargets: Set<String> = [
        "activity monitor",
        "com.apple.activitymonitor",
        "terminal",
        "com.apple.terminal",
        "iterm",
        "iterm2",
        "com.googlecode.iterm2",
        "warp",
        "dev.warp.warp-stable",
        "console",
        "com.apple.console",
        "script editor",
        "com.apple.scripteditor2",
        "automator",
        "com.apple.automator",
        "shortcuts",
        "com.apple.shortcuts",
        "apple configurator",
        "com.apple.configurator.ui",
        "directory utility",
        "com.apple.directoryutility",
        "disk utility",
        "com.apple.diskutility",
        "tccutil",
        "sfltool",
        "alacritty",
        "org.alacritty",
        "kitty",
        "net.kovidgoyal.kitty",
        "wezterm",
        "com.github.wez.wezterm",
        "ghostty",
        "com.mitchellh.ghostty",
        "hyper",
        "co.zeit.hyper",
        "tabby",
        "org.tabby",
        "rio",
        "com.raphaelamorim.rio",
        "wave",
        "waveterm",
        "dev.commandline.waveterm",
        "termius",
        "com.termius-dmg.mac",
        "charles",
        "com.xk72.charles",
        "proxyman",
        "com.proxyman.nsproxy",
        "wireshark",
        "org.wireshark.wireshark",
    ]

    private static let vpnAndProxyAppTargets: Set<String> = [
        "nordvpn",
        "com.nordvpn.macos",
        "com.nordvpn.osx",
        "expressvpn",
        "com.expressvpn.expressvpn",
        "protonvpn",
        "proton vpn",
        "ch.protonvpn.mac",
        "mullvad vpn",
        "net.mullvad.vpn",
        "surfshark",
        "com.surfshark.vpnclient.macos",
        "private internet access",
        "com.privateinternetaccess.vpn",
        "cyberghost",
        "com.cyberghostsrl.cyberghostmac",
        "windscribe",
        "com.windscribe.gui.macos",
        "tunnelblick",
        "net.tunnelblick.tunnelblick",
        "wireguard",
        "com.wireguard.macos",
        "cloudflare warp",
        "com.cloudflare.1dot1dot1dot1.macos",
        "psiphon",
        "orbot",
        "tor browser",
        "org.torproject.torbrowser",
        "lantern",
    ]

    private static let safariBundleID = "com.apple.Safari"

    private struct CompiledTargetSet: Sendable {
        let lowerTargets: Set<String>
        let canonicalTargets: Set<String>

        init(targets: Set<String>) {
            var lowered = Set<String>()
            var canonical = Set<String>()
            lowered.reserveCapacity(targets.count)
            canonical.reserveCapacity(targets.count)
            for target in targets {
                let low = target.lowercased()
                lowered.insert(low)
                let canon = PolicyConfiguration.canonicalAppToken(low)
                if canon.count >= 4 {
                    canonical.insert(canon)
                }
            }
            self.lowerTargets = lowered
            self.canonicalTargets = canonical
        }
    }

    private struct CompiledProtectionSet: Sendable {
        let exactLowerTokens: Set<String>
        let customCanonicalTokens: Set<String>
        let protectedBundlePaths: [String]

        init(config: PolicyConfiguration?) {
            var exact = PolicyConfiguration.coreProtectedSystemAndSelfTokens
            var canonical = Set<String>()
            var paths: [String] = []
            if let apps = config?.resourceProtection.protectedApps {
                paths.reserveCapacity(apps.count)
                for entry in apps {
                    paths.append(entry.bundlePath)
                    let bid = entry.bundleIdentifier.lowercased()
                    let dname = entry.displayName.lowercased()
                    let appName = URL(fileURLWithPath: entry.bundlePath).deletingPathExtension().lastPathComponent.lowercased()
                    let entryPath = entry.bundlePath.lowercased()
                    if !bid.isEmpty { exact.insert(bid) }
                    if !dname.isEmpty { exact.insert(dname) }
                    if !appName.isEmpty { exact.insert(appName) }
                    if !entryPath.isEmpty { exact.insert(entryPath) }
                    let canonDisplay = PolicyConfiguration.canonicalAppToken(dname)
                    if canonDisplay.count >= 4 { canonical.insert(canonDisplay) }
                    let canonApp = PolicyConfiguration.canonicalAppToken(appName)
                    if canonApp.count >= 4 { canonical.insert(canonApp) }
                }
            }
            self.exactLowerTokens = exact
            self.customCanonicalTokens = canonical
            self.protectedBundlePaths = paths
        }
    }

    private static let compiledAntiTamperTargets = CompiledTargetSet(targets: antiTamperAppTargets)
    private static let compiledVPNAndProxyTargets = CompiledTargetSet(targets: vpnAndProxyAppTargets)

    private struct MatcherCacheKey: Equatable {
        let remoteRevisionID: String
        let localKeywords: Set<String>
        let ignoredKeywords: Set<String>
    }

    private let controller: any ProcessControlling
    private let selfPID: pid_t
    private let gracePeriod: TimeInterval
    private let tamperGracePeriod: TimeInterval
    private let lock = NSLock()
    private var pendingGraceSince: [pid_t: Date] = [:]
    private var cachedKeywordMatcherKey: MatcherCacheKey?
    private var cachedKeywordMatcher: CompiledKeywordMatcher?

    public init(
        controller: any ProcessControlling = DarwinProcessController(),
        selfPID: pid_t = getpid(),
        gracePeriod: TimeInterval = 2.0,
        tamperGracePeriod: TimeInterval = 0.0
    ) {
        self.controller = controller
        self.selfPID = selfPID
        self.gracePeriod = gracePeriod
        self.tamperGracePeriod = max(0, tamperGracePeriod)
    }

    public func terminateImmediatelyIfPermitted(
        pid: pid_t,
        config: PolicyConfiguration? = nil,
        forceKill: Bool = false
    ) -> Bool {
        guard pid > 1, pid != selfPID else {
            return false
        }
        if let proc = controller.listRunningProcesses().first(where: { $0.pid == pid }) {
            let compiledProtection = CompiledProtectionSet(config: config)
            guard !Self.isProtected(proc, compiledProtection: compiledProtection, selfPID: selfPID) else {
                return false
            }
        }
        return controller.sendSignal(forceKill ? SIGKILL : SIGTERM, to: pid)
    }

    public func enforce(
        with config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        settingsGuardContext: SettingsExtensionGuardContext = SettingsExtensionGuardContext(),
        at now: Date = Date()
    ) -> ProcessEnforcementOutcome {
        let combinedBrowserTargets = config.browserHardening.blockedBrowserNames.union(remoteBundle.unmanagedBrowserTokens)
        let blockBrowsers = config.browserHardening.blockUnmanagedBrowsers && !combinedBrowserTargets.isEmpty
        let blockDisallowedManagedBrowsers = config.browserHardening.allowedManagedBrowsers.count < ManagedBrowserKind.allCases.count
        let heuristicBrowsers = config.browserHardening.autoDetectHeuristicBrowsers
        let blockSafari = !config.browserHardening.allowSafari
        let blockEmbeddedWeb = config.browserHardening.blockEmbeddedWebViewApps
        let newAppGuard = config.appBlocker.newAppGuardMode != .off

        let alwaysApps = config.appBlocker.alwaysBlockedAppIdentifiers
            .union(config.webFilter.mixedServiceBlockedAppTokens)
        let blockAlwaysApps = !alwaysApps.isEmpty

        let focusActive = config.appBlocker.focusModeEnabled
            || config.appBlocker.isLocked(at: now)
            || (config.appBlocker.dailySchedule.isActive(at: now) && config.appBlocker.dailySchedule.enforcesFocusAppsAndWeb)

        var effectiveApps = config.appBlocker.blockedAppIdentifiers
        if focusActive {
            for pack in config.webFilter.enabledCategoryPacks {
                effectiveApps.formUnion(pack.defaultAppNames)
            }
        }
        let blockFocusApps = focusActive && !effectiveApps.isEmpty
        let blockAntiTamperTools = config.shields.blockTerminalAndActivityMonitorWhenLocked && config.hasActiveRestrictions
        let blockVPNAndProxyApps = config.shields.blockVPNAndProxyAppsWhenLocked && config.hasActiveRestrictions
        let blockSettingsExtensions = config.shields.protectSensitiveSettingsPanesWhenLocked && config.hasActiveRestrictions
        let hasAnyKeywords = !config.webFilter.blockedKeywords.isEmpty || !remoteBundle.keywords.isEmpty
        let blockKeywordsAcrossApps = config.webFilter.keywordScope.strictnessRank >= KeywordBlockingScope.browsersAndApps.strictnessRank
            && hasAnyKeywords

        guard blockBrowsers
            || blockDisallowedManagedBrowsers
            || heuristicBrowsers
            || blockSafari
            || blockEmbeddedWeb
            || newAppGuard
            || blockAlwaysApps
            || blockFocusApps
            || blockAntiTamperTools
            || blockVPNAndProxyApps
            || blockSettingsExtensions
            || blockKeywordsAcrossApps
        else {
            lock.lock()
            pendingGraceSince.removeAll()
            lock.unlock()
            return ProcessEnforcementOutcome(sentSIGTERM: [], sentSIGKILL: [])
        }

        let running = controller.listRunningProcesses()
        let compiledProtection = CompiledProtectionSet(config: config)
        let compiledBrowsers = blockBrowsers ? CompiledTargetSet(targets: Set(combinedBrowserTargets)) : CompiledTargetSet(targets: [])
        let compiledAlwaysApps = blockAlwaysApps ? CompiledTargetSet(targets: alwaysApps) : CompiledTargetSet(targets: [])
        let compiledApps = blockFocusApps ? CompiledTargetSet(targets: effectiveApps) : CompiledTargetSet(targets: [])
        let normalizedApproved = Set(config.appBlocker.approvedAppIdentifiers.map { $0.lowercased() })
        let normalizedTrustedScannerApps = Set(config.webFilter.trustedScannerAppBundleIdentifiers.map { $0.lowercased() })
        let safeAppleAppIDs = WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers
        let allManagedBrowserIDs = Set(BrowserHardeningPolicy.managedBrowserBundleIdentifiers.map { $0.lowercased() })
        let allowedManagedBrowserIDs = Set(config.browserHardening.allowedManagedBrowserBundleIdentifiers.map { $0.lowercased() })

        let compiledKeywordMatcher: CompiledKeywordMatcher?
        if blockKeywordsAcrossApps {
            let key = MatcherCacheKey(
                remoteRevisionID: remoteBundle.revisionID,
                localKeywords: config.webFilter.blockedKeywords,
                ignoredKeywords: config.webFilter.ignoredKeywords
            )
            lock.lock()
            if cachedKeywordMatcherKey == key, let existing = cachedKeywordMatcher {
                compiledKeywordMatcher = existing
                lock.unlock()
            } else {
                lock.unlock()
                var allKeywords = config.webFilter.blockedKeywords
                allKeywords.formUnion(remoteBundle.keywords)
                let built = CompiledKeywordMatcher(
                    blockedKeywords: allKeywords,
                    ignoredKeywords: config.webFilter.ignoredKeywords,
                    allowlistExemptsKeywords: false
                )
                lock.lock()
                cachedKeywordMatcherKey = key
                cachedKeywordMatcher = built
                lock.unlock()
                compiledKeywordMatcher = built
            }
        } else {
            compiledKeywordMatcher = nil
        }

        var matchedPIDs = Set<pid_t>()
        var sentSIGTERM: [pid_t] = []
        var sentSIGKILL: [pid_t] = []
        var terminatedDescriptions: [String] = []
        var terminatedEvents: [TerminatedProcessEvent] = []

        for proc in running {
            guard !Self.isProtected(proc, compiledProtection: compiledProtection, selfPID: selfPID) else {
                continue
            }

            // Use cryptographically verified signingIdentifier when backed by a trusted signing authority
            // (Apple-signed, Developer ID Team ID, or CoreGuard Local Machine Signer) to block ad-hoc spoofing.
            let hasTrustedSig = proc.hasTrustedSigningAuthorityEffective
            let verifiedIDLower = (proc.hasValidCodeSignature && hasTrustedSig)
                ? (proc.signingIdentifier ?? proc.bundleIdentifier)?.lowercased()
                : nil
            let isKnownManagedBrowser = verifiedIDLower.map { allManagedBrowserIDs.contains($0) } ?? false
            let isAllowedManagedBrowser = verifiedIDLower.map { allowedManagedBrowserIDs.contains($0) } ?? false
            let hitDisallowedManagedBrowser = blockDisallowedManagedBrowsers && isKnownManagedBrowser && !isAllowedManagedBrowser
            let isSafari = verifiedIDLower == Self.safariBundleID.lowercased()
                || (proc.bundleIdentifier?.lowercased() == Self.safariBundleID.lowercased() && AppBundleInspector.isSystemLocation(proc.executablePath))
            let normalizedExecutablePath = URL(fileURLWithPath: proc.executablePath).standardizedFileURL.path.lowercased()
            let isApprovedStandaloneBinary = !proc.declaresHTTPHandler
                && !proc.hasEmbeddedWebEngine
                && !normalizedExecutablePath.isEmpty
                && normalizedApproved.contains(normalizedExecutablePath)
            let isApprovedApp = (proc.hasValidCodeSignature && hasTrustedSig && Self.matchesVerifiedIdentity(process: proc, targets: normalizedApproved))
                || isApprovedStandaloneBinary
            let isTrustedScannerApp = proc.hasValidCodeSignature && hasTrustedSig && Self.matchesVerifiedIdentity(process: proc, targets: normalizedTrustedScannerApps)
            let isSafeAppleApp = config.webFilter.autoTrustSafeAppleApps
                && proc.hasValidCodeSignature
                && hasTrustedSig
                && AppBundleInspector.isSystemLocation(proc.executablePath)
                && (verifiedIDLower.map { safeAppleAppIDs.contains($0) } ?? false)
            let isAppleDeveloperTool = proc.hasValidCodeSignature
                && hasTrustedSig
                && ((proc.signingIdentifier?.hasPrefix("com.apple.dt.") == true
                        && (AppBundleInspector.isSystemLocation(proc.executablePath) || proc.executablePath.hasPrefix("/Applications/Xcode.app/")))
                    || (proc.executablePath.hasPrefix("/Applications/Xcode.app/Contents/Developer/")
                        && proc.signingIdentifier?.hasPrefix("com.apple.") == true))
            let isSystemLocation = AppBundleInspector.isSystemLocation(proc.executablePath) || isAppleDeveloperTool
            let isTransientLocation = AppBundleInspector.isTransientDownloadLocation(proc.executablePath)

            let processCandidates = [
                proc.signingIdentifier,
                proc.bundleIdentifier,
                proc.processName,
                proc.bundleName,
                proc.bundleDisplayName,
            ].compactMap { $0 }
            let underAllowanceBreak = config.appBlocker.isAllowanceTemporarilyActive(forCandidates: processCandidates, at: now)

            let hitUnmanagedList = blockBrowsers && !isAllowedManagedBrowser && Self.matches(process: proc, compiled: compiledBrowsers)
            let hitSafariBlock = blockSafari && isSafari
            let hitHeuristicBrowser = heuristicBrowsers
                && proc.declaresHTTPHandler
                && !isAllowedManagedBrowser
                && (!isSafari || blockSafari)
            let hitEmbeddedWeb = blockEmbeddedWeb
                && proc.hasEmbeddedWebEngine
                && !isAllowedManagedBrowser
                && !isSystemLocation
                && !isApprovedApp
                && !underAllowanceBreak
            let hitNewAppGuard = newAppGuard
                && (proc.isInsideAppBundle || isTransientLocation)
                && !isSystemLocation
                && !isAllowedManagedBrowser
                && !isSafari
                && !isApprovedApp
            let hitAlwaysApp = blockAlwaysApps && !underAllowanceBreak && Self.matches(process: proc, compiled: compiledAlwaysApps)
            let hitFocusApp = blockFocusApps && !underAllowanceBreak && Self.matches(process: proc, compiled: compiledApps)
            let hitTamperTool = blockAntiTamperTools && Self.matches(process: proc, compiled: Self.compiledAntiTamperTargets)
            let hitVPNOrProxy = blockVPNAndProxyApps && Self.matches(process: proc, compiled: Self.compiledVPNAndProxyTargets)
            let hitSettingsExtensionPane = blockSettingsExtensions
                ? Self.matchingProtectedSettingsExtension(for: proc, config: config, context: settingsGuardContext)
                : nil
            let hitKeyword = compiledKeywordMatcher.map { matcher in
                !isTrustedScannerApp && !isSafeAppleApp && !isSystemLocation && Self.matchesCompiledKeyword(matcher, process: proc)
            } ?? false

            guard hitUnmanagedList
                || hitDisallowedManagedBrowser
                || hitSafariBlock
                || hitHeuristicBrowser
                || hitEmbeddedWeb
                || hitNewAppGuard
                || hitAlwaysApp
                || hitFocusApp
                || hitTamperTool
                || hitVPNOrProxy
                || hitSettingsExtensionPane != nil
                || hitKeyword
            else {
                continue
            }

            matchedPIDs.insert(proc.pid)

            let reasonTag: String
            if let lockedPane = hitSettingsExtensionPane {
                reasonTag = "Locked Settings Extension: \(lockedPane)"
            } else if hitDisallowedManagedBrowser {
                reasonTag = "Disallowed Managed Browser (Single-Browser / Allowed Browsers policy)"
            } else if hitUnmanagedList || hitHeuristicBrowser || hitSafariBlock {
                reasonTag = "Unmanaged Browser Watchdog"
            } else if hitTamperTool {
                reasonTag = "Anti-Tamper Shield"
            } else if hitVPNOrProxy {
                reasonTag = "VPN & Proxy Bypass Shield"
            } else if hitAlwaysApp {
                reasonTag = "24/7 App Block"
            } else if hitFocusApp {
                reasonTag = "Focus App Block"
            } else if hitEmbeddedWeb {
                reasonTag = "Unapproved Embedded Web Engine"
            } else if hitNewAppGuard {
                reasonTag = "New-App Guard"
            } else {
                reasonTag = "Process Keyword Filter"
            }
            let displayName = proc.bundleDisplayName ?? proc.processName
            let verifiedIdentifier = proc.hasValidCodeSignature
                ? (proc.signingIdentifier ?? proc.bundleIdentifier)
                : proc.bundleIdentifier
            let isTamperEvent = hitSettingsExtensionPane != nil || hitTamperTool || hitVPNOrProxy
            let isBrowserOrWebEngine = proc.declaresHTTPHandler || proc.hasEmbeddedWebEngine
            let canApproveFromQuarantine = (hitNewAppGuard || hitEmbeddedWeb)
                && !isTamperEvent
                && !hitAlwaysApp
                && !hitFocusApp
                && !hitDisallowedManagedBrowser
                && !hitSafariBlock
                && !hitUnmanagedList
                && !hitHeuristicBrowser
            let effectiveGrace = isTamperEvent
                ? tamperGracePeriod
                : gracePeriod

            let makeEvent = {
                TerminatedProcessEvent(
                    pid: proc.pid,
                    displayName: displayName,
                    verifiedIdentifier: verifiedIdentifier,
                    executablePath: proc.executablePath,
                    reasonTag: reasonTag,
                    isTamperEvent: isTamperEvent,
                    isBrowserOrWebEngine: isBrowserOrWebEngine,
                    canApproveFromQuarantine: canApproveFromQuarantine
                )
            }

            if effectiveGrace <= 0 {
                lock.lock()
                pendingGraceSince.removeValue(forKey: proc.pid)
                lock.unlock()
                let termOK = controller.sendSignal(SIGTERM, to: proc.pid)
                let killOK = controller.sendSignal(SIGKILL, to: proc.pid)
                if termOK {
                    sentSIGTERM.append(proc.pid)
                }
                if killOK {
                    sentSIGKILL.append(proc.pid)
                }
                if termOK || killOK {
                    terminatedDescriptions.append("\(displayName) (\(reasonTag))")
                    terminatedEvents.append(makeEvent())
                }
                continue
            }

            lock.lock()
            let firstTermAt = pendingGraceSince[proc.pid]
            if let firstTermAt {
                if now.timeIntervalSince(firstTermAt) >= effectiveGrace {
                    pendingGraceSince.removeValue(forKey: proc.pid)
                    lock.unlock()
                    if controller.sendSignal(SIGKILL, to: proc.pid) {
                        sentSIGKILL.append(proc.pid)
                    }
                } else {
                    lock.unlock()
                }
            } else {
                pendingGraceSince[proc.pid] = now
                lock.unlock()
                if controller.sendSignal(SIGTERM, to: proc.pid) {
                    sentSIGTERM.append(proc.pid)
                    terminatedDescriptions.append("\(displayName) (\(reasonTag))")
                    terminatedEvents.append(makeEvent())
                }
            }
        }

        lock.lock()
        pendingGraceSince = pendingGraceSince.filter { matchedPIDs.contains($0.key) }
        lock.unlock()

        return ProcessEnforcementOutcome(
            sentSIGTERM: sentSIGTERM,
            sentSIGKILL: sentSIGKILL,
            terminatedDescriptions: terminatedDescriptions,
            terminatedEvents: terminatedEvents
        )
    }

    private static func matchingProtectedSettingsExtension(
        for proc: RunningProcessInfo,
        config: PolicyConfiguration,
        context: SettingsExtensionGuardContext
    ) -> String? {
        guard config.shields.protectSensitiveSettingsPanesWhenLocked && config.hasActiveRestrictions else {
            return nil
        }

        let lowerPath = proc.executablePath.lowercased()
        let lowerSigning = proc.hasValidCodeSignature ? proc.signingIdentifier?.lowercased() : nil
        let lowerBundle = proc.bundleIdentifier?.lowercased()

        func matches(bundleID: String, extensionDirectoryName: String) -> Bool {
            if lowerSigning == bundleID || lowerBundle == bundleID {
                return true
            }
            return lowerPath.contains("/system/library/extensionkit/extensions/\(extensionDirectoryName.lowercased())/")
        }

        let blocked = Set(config.shields.blockedSettingsItems.map(ShieldProtectionPolicy.normalizeSettingsItem))

        if blocked.contains("privacy & security"),
           !context.allowPrivacySecurityExtension,
           matches(
               bundleID: "com.apple.settings.privacysecurity.extension",
               extensionDirectoryName: "SecurityPrivacyExtension.appex"
           )
        {
            return "Privacy & Security"
        }
        if (blocked.contains("privacy & security") || blocked.contains("accessibility")),
           !context.allowPrivacySecurityExtension,
           matches(
               bundleID: "com.apple.accessibility-settings.extension",
               extensionDirectoryName: "AccessibilitySettingsExtension.appex"
           )
        {
            return "Privacy & Security (Accessibility)"
        }
        if blocked.contains("device management / profiles"),
           !context.allowProfilesExtension,
           matches(
               bundleID: "com.apple.profiles-settings.extension",
               extensionDirectoryName: "ProfilesSettingsExt.appex"
           )
        {
            return "Device Management / Profiles"
        }
        if blocked.contains("login items & extensions"),
           matches(
               bundleID: "com.apple.loginitems-settings.extension",
               extensionDirectoryName: "LoginItems.appex"
           )
        {
            return "Login Items & Extensions"
        }
        if (blocked.contains("vpn") || config.shields.blockVPNAndProxyAppsWhenLocked),
           matches(
               bundleID: "com.apple.networkextensionsettingsui.nesettingsuiextension",
               extensionDirectoryName: "VPN.appex"
           )
        {
            return "VPN"
        }

        let configurableExtensions: [(key: String, bundleID: String, dir: String, pane: String)] = [
            ("date & time", "com.apple.date-time-settings.extension", "DateAndTime Extension.appex", "Date & Time"),
            ("users & groups", "com.apple.users-groups-settings.extension", "UsersGroups.appex", "Users & Groups"),
            ("startup disk", "com.apple.startup-disk-settings.extension", "StartupDisk.appex", "Startup Disk"),
            ("sharing", "com.apple.sharing-settings.extension", "Sharing.appex", "Sharing"),
            ("screen time", "com.apple.screen-time-settings.extension", "ScreenTimePreferencesExtension.appex", "Screen Time"),
        ]
        for entry in configurableExtensions where blocked.contains(entry.key) {
            if matches(bundleID: entry.bundleID, extensionDirectoryName: entry.dir) {
                return entry.pane
            }
        }
        return nil
    }

    private static func isProtected(
        _ proc: RunningProcessInfo,
        compiledProtection: CompiledProtectionSet,
        selfPID: pid_t
    ) -> Bool {
        if proc.pid <= 1 || proc.pid == selfPID {
            return true
        }
        if proc.executablePath == "/sbin/launchd" || proc.executablePath == CoreGuardPaths.daemonBinaryPath {
            return true
        }
        if proc.hasValidCodeSignature,
           proc.hasTrustedSigningAuthorityEffective,
           let sid = (proc.signingIdentifier ?? proc.bundleIdentifier),
           sid == "com.blockerlab.coreguard" || sid == "com.blockerlab.coreguard.app"
        {
            return true
        }
        if (proc.executablePath == "/Applications/CoreGuardApp.app/Contents/MacOS/CoreGuardApp"
            || proc.executablePath.hasPrefix("/Users/") && proc.executablePath.hasSuffix("/CoreGuardApp.app/Contents/MacOS/CoreGuardApp"))
            && proc.hasValidCodeSignature
        {
            return true
        }

        // Only trust bundle/signing/display identities backed by a non-ad-hoc trusted signature.
        if proc.hasValidCodeSignature && proc.hasTrustedSigningAuthorityEffective {
            for bundlePath in compiledProtection.protectedBundlePaths {
                if proc.executablePath == bundlePath || proc.executablePath.hasPrefix(bundlePath + "/") {
                    return true
                }
            }
            let verifiedCandidates = [
                proc.signingIdentifier,
                proc.bundleIdentifier,
                proc.processName,
                proc.bundleName,
                proc.bundleDisplayName,
            ].compactMap { $0 }
            for candidate in verifiedCandidates {
                let lower = candidate.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard !lower.isEmpty else { continue }
                if compiledProtection.exactLowerTokens.contains(lower) {
                    return true
                }
                let canon = PolicyConfiguration.canonicalAppToken(lower)
                if PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains(canon)
                    || (canon.count >= 4 && compiledProtection.customCanonicalTokens.contains(canon))
                {
                    return true
                }
            }
        }
        return false
    }

    private static func matchesVerifiedIdentity(process: RunningProcessInfo, targets: Set<String>) -> Bool {
        if let signingID = process.signingIdentifier?.lowercased(), targets.contains(signingID) {
            return true
        }
        if let bundleID = process.bundleIdentifier?.lowercased(), targets.contains(bundleID) {
            return true
        }
        return false
    }

    static func matches(process: RunningProcessInfo, targets: Set<String>) -> Bool {
        matches(process: process, compiled: CompiledTargetSet(targets: targets))
    }

    private static func matches(process: RunningProcessInfo, compiled: CompiledTargetSet) -> Bool {
        let targets = compiled.lowerTargets
        if let signingID = process.signingIdentifier?.lowercased(), targets.contains(signingID) {
            return true
        }
        if let bundleID = process.bundleIdentifier?.lowercased(), targets.contains(bundleID) {
            return true
        }
        if targets.contains(process.processName.lowercased()) {
            return true
        }
        if let bundleName = process.bundleName?.lowercased(), targets.contains(bundleName) {
            return true
        }
        if let displayName = process.bundleDisplayName?.lowercased(), targets.contains(displayName) {
            return true
        }
        let appComponent = process.executablePath
            .split(separator: "/")
            .first(where: { $0.hasSuffix(".app") })
            .map { String($0.dropLast(4)).lowercased() }
        if let appComponent, targets.contains(appComponent) {
            return true
        }

        // Space/punctuation-collapsed fallback (e.g., user typed "hand brake" -> "handbrake" matches "HandBrake").
        let canonicalTargets = compiled.canonicalTargets
        if !canonicalTargets.isEmpty {
            let nameCandidates = [process.processName, process.bundleName, process.bundleDisplayName, appComponent].compactMap { $0 }
            for candidate in nameCandidates {
                let canon = PolicyConfiguration.canonicalAppToken(candidate)
                if canon.count >= 4 && canonicalTargets.contains(canon) {
                    return true
                }
            }
        }
        return false
    }

    static func matchesCompiledKeyword(
        _ matcher: CompiledKeywordMatcher,
        process: RunningProcessInfo
    ) -> Bool {
        let candidates = [
            process.processName,
            process.bundleName,
            process.bundleDisplayName,
        ].compactMap { $0 }
        return matcher.findMatch(in: candidates) != nil
    }

    static func matchesKeywordWordBoundary(
        process: RunningProcessInfo,
        keywords: Set<String>,
        ignoredKeywords: Set<String> = []
    ) -> Bool {
        let candidates = [
            process.processName,
            process.bundleName,
            process.bundleDisplayName,
        ].compactMap { $0 }

        return KeywordMatcher.findMatch(
            in: candidates,
            blockedKeywords: keywords,
            ignoredKeywords: ignoredKeywords,
            allowlistExemptsKeywords: false
        ) != nil
    }
}

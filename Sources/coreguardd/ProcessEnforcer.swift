import CorePolicy
import Darwin
import Foundation

public struct RunningProcessInfo: Equatable, Sendable {
    public let pid: pid_t
    public let ppid: pid_t
    public let executablePath: String
    public let normalizedExecutablePathLower: String
    public let processName: String
    public let bundleName: String?
    public let bundleDisplayName: String?
    public let bundleIdentifier: String?
    public let signingIdentifier: String?
    public let teamIdentifier: String?
    public let cdHashHex: String?
    public let hasValidCodeSignature: Bool
    public let hasTrustedSigningAuthority: Bool?
    public let isAdHocSignature: Bool
    public let declaresHTTPHandler: Bool
    public let hasEmbeddedWebEngine: Bool
    public let isIOSAppWrapper: Bool

    public var hasTrustedSigningAuthorityEffective: Bool {
        hasTrustedSigningAuthority ?? hasValidCodeSignature
    }

    public init(
        pid: pid_t,
        ppid: pid_t = 0,
        executablePath: String,
        processName: String? = nil,
        bundleName: String? = nil,
        bundleDisplayName: String? = nil,
        bundleIdentifier: String? = nil,
        signingIdentifier: String? = nil,
        teamIdentifier: String? = nil,
        cdHashHex: String? = nil,
        hasValidCodeSignature: Bool = true,
        hasTrustedSigningAuthority: Bool? = nil,
        isAdHocSignature: Bool = false,
        declaresHTTPHandler: Bool = false,
        hasEmbeddedWebEngine: Bool = false,
        isIOSAppWrapper: Bool = false
    ) {
        self.pid = pid
        self.ppid = ppid
        self.executablePath = executablePath
        self.normalizedExecutablePathLower = AppBundleInspector.normalizeLexicalPath(executablePath).lowercased()
        self.processName = processName ?? (executablePath.split(separator: "/").last.map(String.init) ?? executablePath)
        self.bundleName = bundleName
        self.bundleDisplayName = bundleDisplayName
        self.bundleIdentifier = bundleIdentifier
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.cdHashHex = cdHashHex
        self.hasValidCodeSignature = hasValidCodeSignature
        self.hasTrustedSigningAuthority = hasTrustedSigningAuthority
        self.isAdHocSignature = isAdHocSignature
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

/// Enumerates and signals macOS processes via Darwin `sysctl(KERN_PROC_ALL)`, `libproc`, and `kill(2)`.
/// Caches process metadata by `(pid, startTime, comm, P_EXEC)` and `SecStaticCode` & bundle inspections
/// per `(pid, startTime)` so steady-state watchdog polls require zero per-PID syscalls or Mach IPC.
public final class DarwinProcessController: ProcessControlling, @unchecked Sendable {
    private struct KernelProcessKey: Hashable {
        let pid: pid_t
        let ppid: pid_t
        let startSec: UInt64
        let startUsec: UInt64
        let comm: String
        let hasExecFlag: Bool
    }

    private struct CachedProcessEntry {
        let info: RunningProcessInfo
        var lastPathVerifiedUptime: TimeInterval
    }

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

    private static let staggeredReverifyIntervalSeconds: TimeInterval = 60.0
    private static let maxStaggeredReverificationsPerScan = 8

    private let lock = NSLock()
    private var cachedProcesses: [KernelProcessKey: CachedProcessEntry] = [:]
    private var processInspectionCache: [ProcessLifetimeKey: AppBundleInspector.BundleInspection?] = [:]
    private var bundleStampCache: [BundleStampKey: AppBundleInspector.BundleInspection?] = [:]

    public init() {}

    public func listRunningProcesses() -> [RunningProcessInfo] {
        guard let kernelProcs = Self.enumerateKernelProcesses() else {
            return listRunningProcessesViaLibprocFallback()
        }

        let uptimeNow = ProcessInfo.processInfo.systemUptime
        var results: [RunningProcessInfo] = []
        results.reserveCapacity(kernelProcs.count)
        var liveKernelKeys = Set<KernelProcessKey>()
        liveKernelKeys.reserveCapacity(kernelProcs.count)
        var liveLifetimeKeys = Set<ProcessLifetimeKey>()
        var passBundleCache: [String: AppBundleInspector.BundleInspection?] = [:]
        var activeBundleStamps = Set<BundleStampKey>()
        var pathBuffer = [CChar](repeating: 0, count: 4096)
        var reverifiesRemaining = Self.maxStaggeredReverificationsPerScan

        for kernelKey in kernelProcs {
            liveKernelKeys.insert(kernelKey)

            lock.lock()
            let existingEntry = cachedProcesses[kernelKey]
            lock.unlock()

            if var entry = existingEntry {
                let dueForReverify = (uptimeNow - entry.lastPathVerifiedUptime) >= Self.staggeredReverifyIntervalSeconds
                    && reverifiesRemaining > 0
                if !dueForReverify {
                    results.append(entry.info)
                    continue
                }
                reverifiesRemaining -= 1
                if let currentPath = Self.readProcessPath(pid: kernelKey.pid, buffer: &pathBuffer) {
                    if currentPath == entry.info.executablePath {
                        entry.lastPathVerifiedUptime = uptimeNow
                        lock.lock()
                        cachedProcesses[kernelKey] = entry
                        lock.unlock()
                        results.append(entry.info)
                        continue
                    }
                    // Path changed under the same PID/startTime/comm (edge case): re-inspect.
                    let lifetimeKey = ProcessLifetimeKey(
                        pid: kernelKey.pid,
                        startSec: kernelKey.startSec,
                        startUsec: kernelKey.startUsec,
                        path: currentPath
                    )
                    liveLifetimeKeys.insert(lifetimeKey)
                    let inspection = resolveInspection(
                        forExecutablePath: currentPath,
                        cacheKey: lifetimeKey,
                        passBundleCache: &passBundleCache,
                        activeBundleStamps: &activeBundleStamps
                    )
                    let updatedInfo = Self.makeProcessInfo(
                        pid: kernelKey.pid,
                        ppid: kernelKey.ppid,
                        path: currentPath,
                        inspection: inspection
                    )
                    lock.lock()
                    cachedProcesses[kernelKey] = CachedProcessEntry(info: updatedInfo, lastPathVerifiedUptime: uptimeNow)
                    lock.unlock()
                    results.append(updatedInfo)
                    continue
                }
                // Process disappeared right as we tried proc_pidpath.
                continue
            }

            guard let path = Self.readProcessPath(pid: kernelKey.pid, buffer: &pathBuffer) else {
                continue
            }
            let lifetimeKey = ProcessLifetimeKey(
                pid: kernelKey.pid,
                startSec: kernelKey.startSec,
                startUsec: kernelKey.startUsec,
                path: path
            )
            liveLifetimeKeys.insert(lifetimeKey)
            let inspection = resolveInspection(
                forExecutablePath: path,
                cacheKey: lifetimeKey,
                passBundleCache: &passBundleCache,
                activeBundleStamps: &activeBundleStamps
            )
            let info = Self.makeProcessInfo(
                pid: kernelKey.pid,
                ppid: kernelKey.ppid,
                path: path,
                inspection: inspection
            )
            lock.lock()
            cachedProcesses[kernelKey] = CachedProcessEntry(info: info, lastPathVerifiedUptime: uptimeNow)
            lock.unlock()
            results.append(info)
        }

        lock.lock()
        if cachedProcesses.count > liveKernelKeys.count + 64 {
            cachedProcesses = cachedProcesses.filter { liveKernelKeys.contains($0.key) }
        }
        if processInspectionCache.count > max(liveKernelKeys.count * 2, 512) && !liveLifetimeKeys.isEmpty {
            let livePIDs = Set(liveKernelKeys.map(\.pid))
            processInspectionCache = processInspectionCache.filter { livePIDs.contains($0.key.pid) }
        }
        if bundleStampCache.count > 512 {
            let liveBundlePrefixes = Set(cachedProcesses.values.compactMap { entry -> String? in
                let path = entry.info.executablePath
                if let range = path.range(of: ".app/Contents/") {
                    return String(path[..<range.lowerBound]) + ".app"
                }
                if let range = path.range(of: ".app/") {
                    return String(path[..<range.lowerBound]) + ".app"
                }
                return nil
            })
            bundleStampCache = bundleStampCache.filter {
                activeBundleStamps.contains($0.key) || liveBundlePrefixes.contains($0.key.bundlePath)
            }
        }
        lock.unlock()

        return results
    }

    private static func enumerateKernelProcesses() -> [KernelProcessKey]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        for _ in 0..<3 {
            var byteSize = 0
            guard Darwin.sysctl(&mib, 3, nil, &byteSize, nil, 0) == 0, byteSize > 0 else {
                return nil
            }
            let stride = MemoryLayout<kinfo_proc>.stride
            let capacity = (byteSize / stride) + 64
            var buffer = [kinfo_proc](repeating: kinfo_proc(), count: capacity)
            var actualSize = capacity * stride
            if Darwin.sysctl(&mib, 3, &buffer, &actualSize, nil, 0) == 0 {
                let count = max(0, min(actualSize / stride, buffer.count))
                var keys: [KernelProcessKey] = []
                keys.reserveCapacity(count)
                for index in 0..<count {
                    let kp = buffer[index]
                    let pid = kp.kp_proc.p_pid
                    guard pid > 1 else { continue }
                    let comm: String = withUnsafeBytes(of: kp.kp_proc.p_comm) { raw in
                        let bytes = raw.prefix { $0 != 0 }
                        return String(decoding: bytes, as: UTF8.self)
                    }
                    keys.append(
                        KernelProcessKey(
                            pid: pid,
                            ppid: kp.kp_eproc.e_ppid,
                            startSec: UInt64(kp.kp_proc.p_starttime.tv_sec),
                            startUsec: UInt64(kp.kp_proc.p_starttime.tv_usec),
                            comm: comm,
                            hasExecFlag: (kp.kp_proc.p_flag & P_EXEC) != 0
                        )
                    )
                }
                return keys
            }
            if errno != ENOMEM {
                return nil
            }
        }
        return nil
    }

    private static func readProcessPath(pid: pid_t, buffer: inout [CChar]) -> String? {
        buffer.withUnsafeMutableBufferPointer { buf in
            guard let base = buf.baseAddress else { return nil }
            let len = proc_pidpath(pid, base, UInt32(buf.count))
            guard len > 0 else { return nil }
            let bytes = buf.prefix(Int(len)).map { UInt8(bitPattern: $0) }
            return String(decoding: bytes, as: UTF8.self)
        }
    }

    private static func makeProcessInfo(
        pid: pid_t,
        ppid: pid_t = 0,
        path: String,
        inspection: AppBundleInspector.BundleInspection?
    ) -> RunningProcessInfo {
        RunningProcessInfo(
            pid: pid,
            ppid: ppid,
            executablePath: path,
            bundleName: inspection?.bundleName,
            bundleDisplayName: inspection?.bundleDisplayName,
            bundleIdentifier: inspection?.bundleIdentifier,
            signingIdentifier: inspection?.signingIdentifier,
            teamIdentifier: inspection?.teamIdentifier,
            cdHashHex: inspection?.cdHashHex,
            hasValidCodeSignature: inspection?.hasValidCodeSignature ?? false,
            hasTrustedSigningAuthority: inspection?.hasTrustedSigningAuthority ?? false,
            isAdHocSignature: inspection?.isAdHocSignature ?? false,
            declaresHTTPHandler: inspection?.declaresHTTPHandler ?? false,
            hasEmbeddedWebEngine: inspection?.hasEmbeddedWebEngine ?? false,
            isIOSAppWrapper: inspection?.isIOSAppWrapper ?? false
        )
    }

    private func listRunningProcessesViaLibprocFallback() -> [RunningProcessInfo] {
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
            let ppid = bsdLen > 0 ? pid_t(bsdInfo.pbi_ppid) : 0

            guard let path = Self.readProcessPath(pid: pid, buffer: &pathBuffer) else { continue }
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
            results.append(Self.makeProcessInfo(pid: pid, ppid: ppid, path: path, inspection: inspection))
        }

        lock.lock()
        if processInspectionCache.count > liveKeys.count * 2 {
            processInspectionCache = processInspectionCache.filter { liveKeys.contains($0.key) }
        }
        if bundleStampCache.count > 512 {
            let liveBundlePrefixes = Set(cachedProcesses.values.compactMap { entry -> String? in
                let path = entry.info.executablePath
                if let range = path.range(of: ".app/Contents/") {
                    return String(path[..<range.lowerBound]) + ".app"
                }
                if let range = path.range(of: ".app/") {
                    return String(path[..<range.lowerBound]) + ".app"
                }
                return nil
            })
            bundleStampCache = bundleStampCache.filter {
                activeBundleStamps.contains($0.key) || liveBundlePrefixes.contains($0.key.bundlePath)
            }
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
    public let wasDryRunAudit: Bool
    public let teamIdentifier: String?
    public let cdHashHex: String?
    public let isValidCodeSignature: Bool
    public let isTrustedSigningAuthority: Bool
    public let isAdHocSignature: Bool
    public let parentDisplayName: String?
    public let parentAppGroupKey: String?
    public let deepLinkTab: String?

    public init(
        pid: pid_t,
        displayName: String,
        verifiedIdentifier: String?,
        executablePath: String,
        reasonTag: String,
        isTamperEvent: Bool,
        isBrowserOrWebEngine: Bool,
        canApproveFromQuarantine: Bool,
        wasDryRunAudit: Bool = false,
        teamIdentifier: String? = nil,
        cdHashHex: String? = nil,
        isValidCodeSignature: Bool = false,
        isTrustedSigningAuthority: Bool = false,
        isAdHocSignature: Bool = false,
        parentDisplayName: String? = nil,
        parentAppGroupKey: String? = nil,
        deepLinkTab: String? = nil
    ) {
        self.pid = pid
        self.displayName = displayName
        self.verifiedIdentifier = verifiedIdentifier
        self.executablePath = executablePath
        self.reasonTag = reasonTag
        self.isTamperEvent = isTamperEvent
        self.isBrowserOrWebEngine = isBrowserOrWebEngine
        self.canApproveFromQuarantine = canApproveFromQuarantine
        self.wasDryRunAudit = wasDryRunAudit
        self.teamIdentifier = teamIdentifier
        self.cdHashHex = cdHashHex
        self.isValidCodeSignature = isValidCodeSignature
        self.isTrustedSigningAuthority = isTrustedSigningAuthority
        self.isAdHocSignature = isAdHocSignature
        self.parentDisplayName = parentDisplayName
        self.parentAppGroupKey = parentAppGroupKey
        self.deepLinkTab = deepLinkTab
    }
}

public struct ProcessEnforcementOutcome: Equatable, Sendable {
    public let sentSIGTERM: [pid_t]
    public let sentSIGKILL: [pid_t]
    public let terminatedDescriptions: [String]
    public let terminatedEvents: [TerminatedProcessEvent]
    public let dryRunAuditEvents: [TerminatedProcessEvent]

    public init(
        sentSIGTERM: [pid_t],
        sentSIGKILL: [pid_t],
        terminatedDescriptions: [String] = [],
        terminatedEvents: [TerminatedProcessEvent] = [],
        dryRunAuditEvents: [TerminatedProcessEvent] = []
    ) {
        self.sentSIGTERM = sentSIGTERM
        self.sentSIGKILL = sentSIGKILL
        self.terminatedDescriptions = terminatedDescriptions
        self.terminatedEvents = terminatedEvents
        self.dryRunAuditEvents = dryRunAuditEvents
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

    private struct CompiledTrustRule: Sendable {
        let scope: AppTrustScope
        let valueLower: String
        let valueUpper: String
        let isSafeInstallFolder: Bool
        let overridesEmbeddedWebEngine: Bool
        let overridesNewAppGuard: Bool
    }

    private struct CompiledRuleCacheKey: Equatable {
        let remoteRevisionID: String
        let blockedBrowserNames: Set<String>
        let blockUnmanagedBrowsers: Bool
        let allowedManagedBrowsers: Set<ManagedBrowserKind>
        let autoDetectHeuristicBrowsers: Bool
        let allowSafari: Bool
        let blockEmbeddedWebViewApps: Bool
        let newAppGuardMode: NewAppGuardMode
        let approvedAppIdentifiers: Set<String>
        let appTrustRules: [AppTrustRule]
        let alwaysBlockedAppIdentifiers: Set<String>
        let mixedServiceBlockedAppTokens: Set<String>
        let focusActive: Bool
        let blockedAppIdentifiers: Set<String>
        let enabledCategoryPacks: Set<BlocklistCategoryPack>
        let blockTerminalAndActivityMonitorWhenLocked: Bool
        let blockVPNAndProxyAppsWhenLocked: Bool
        let protectSensitiveSettingsPanesWhenLocked: Bool
        let hasActiveRestrictions: Bool
        let blockedSettingsItems: Set<String>
        let protectedApps: [ProtectedAppEntry]
        let trustedScannerAppBundleIdentifiers: Set<String>
        let autoTrustSafeAppleApps: Bool
        let keywordScope: KeywordBlockingScope
        let localKeywords: Set<String>
        let ignoredKeywords: Set<String>
    }

    private struct CompiledRuleSet: Sendable {
        let protection: CompiledProtectionSet
        let browsers: CompiledTargetSet
        let alwaysApps: CompiledTargetSet
        let focusApps: CompiledTargetSet
        let normalizedApproved: Set<String>
        let trustRules: [CompiledTrustRule]
        let normalizedTrustedScannerApps: Set<String>
        let allowedManagedBrowserIDs: Set<String>
        let normalizedBlockedSettingsItems: Set<String>
        let keywordMatcher: CompiledKeywordMatcher?
    }

    private struct DryRunProcessKey: Hashable {
        let pid: pid_t
        let executablePath: String
    }

    private struct EvaluationContextKey: Equatable {
        let ruleKey: CompiledRuleCacheKey
        let settingsGuardContext: SettingsExtensionGuardContext
        let allowanceActive: Bool
        let allowanceEligibleApps: Set<String>
    }

    private struct CleanProcessKey: Hashable {
        let pid: pid_t
        let executablePath: String
        let processName: String
        let bundleName: String?
        let bundleDisplayName: String?
        let bundleIdentifier: String?
        let signingIdentifier: String?
        let teamIdentifier: String?
        let cdHashHex: String?
        let hasValidCodeSignature: Bool
        let hasTrustedSigningAuthorityEffective: Bool
        let declaresHTTPHandler: Bool
        let hasEmbeddedWebEngine: Bool
        let isIOSAppWrapper: Bool

        init(_ proc: RunningProcessInfo) {
            self.pid = proc.pid
            self.executablePath = proc.executablePath
            self.processName = proc.processName
            self.bundleName = proc.bundleName
            self.bundleDisplayName = proc.bundleDisplayName
            self.bundleIdentifier = proc.bundleIdentifier
            self.signingIdentifier = proc.signingIdentifier
            self.teamIdentifier = proc.teamIdentifier
            self.cdHashHex = proc.cdHashHex
            self.hasValidCodeSignature = proc.hasValidCodeSignature
            self.hasTrustedSigningAuthorityEffective = proc.hasTrustedSigningAuthorityEffective
            self.declaresHTTPHandler = proc.declaresHTTPHandler
            self.hasEmbeddedWebEngine = proc.hasEmbeddedWebEngine
            self.isIOSAppWrapper = proc.isIOSAppWrapper
        }
    }

    private let controller: any ProcessControlling
    private let selfPID: pid_t
    private let gracePeriod: TimeInterval
    private let tamperGracePeriod: TimeInterval
    private let lock = NSLock()
    private var pendingGraceSince: [pid_t: Date] = [:]
    private var auditedDryRunKeys: Set<DryRunProcessKey> = []
    private var cachedCompiledRuleKey: CompiledRuleCacheKey?
    private var cachedCompiledRuleSet: CompiledRuleSet?
    private var cachedEvalContextKey: EvaluationContextKey?
    private var cleanProcessCache: Set<CleanProcessKey> = []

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
            auditedDryRunKeys.removeAll()
            cachedEvalContextKey = nil
            cleanProcessCache.removeAll()
            lock.unlock()
            return ProcessEnforcementOutcome(sentSIGTERM: [], sentSIGKILL: [])
        }

        let running = controller.listRunningProcesses()

        let ruleKey = CompiledRuleCacheKey(
            remoteRevisionID: remoteBundle.revisionID,
            blockedBrowserNames: config.browserHardening.blockedBrowserNames,
            blockUnmanagedBrowsers: config.browserHardening.blockUnmanagedBrowsers,
            allowedManagedBrowsers: config.browserHardening.allowedManagedBrowsers,
            autoDetectHeuristicBrowsers: config.browserHardening.autoDetectHeuristicBrowsers,
            allowSafari: config.browserHardening.allowSafari,
            blockEmbeddedWebViewApps: config.browserHardening.blockEmbeddedWebViewApps,
            newAppGuardMode: config.appBlocker.newAppGuardMode,
            approvedAppIdentifiers: config.appBlocker.approvedAppIdentifiers,
            appTrustRules: config.appBlocker.appTrustRules,
            alwaysBlockedAppIdentifiers: config.appBlocker.alwaysBlockedAppIdentifiers,
            mixedServiceBlockedAppTokens: config.webFilter.mixedServiceBlockedAppTokens,
            focusActive: focusActive,
            blockedAppIdentifiers: config.appBlocker.blockedAppIdentifiers,
            enabledCategoryPacks: config.webFilter.enabledCategoryPacks,
            blockTerminalAndActivityMonitorWhenLocked: config.shields.blockTerminalAndActivityMonitorWhenLocked,
            blockVPNAndProxyAppsWhenLocked: config.shields.blockVPNAndProxyAppsWhenLocked,
            protectSensitiveSettingsPanesWhenLocked: config.shields.protectSensitiveSettingsPanesWhenLocked,
            hasActiveRestrictions: config.hasActiveRestrictions,
            blockedSettingsItems: config.shields.blockedSettingsItems,
            protectedApps: config.resourceProtection.protectedApps,
            trustedScannerAppBundleIdentifiers: config.webFilter.trustedScannerAppBundleIdentifiers,
            autoTrustSafeAppleApps: config.webFilter.autoTrustSafeAppleApps,
            keywordScope: config.webFilter.keywordScope,
            localKeywords: config.webFilter.blockedKeywords,
            ignoredKeywords: config.webFilter.ignoredKeywords
        )

        let allowanceActive = config.appBlocker.dailyAllowance.enabled
            && config.appBlocker.activeAllowanceLease.isActive(at: now)
            && !config.appBlocker.isLocked(at: now)
        let evalContextKey = EvaluationContextKey(
            ruleKey: ruleKey,
            settingsGuardContext: settingsGuardContext,
            allowanceActive: allowanceActive,
            allowanceEligibleApps: allowanceActive ? config.appBlocker.dailyAllowance.eligibleAppIdentifiers : []
        )

        let compiledRules: CompiledRuleSet
        var localCleanCache: Set<CleanProcessKey>
        var localDryRunKeys: Set<DryRunProcessKey>
        let pendingGracePIDs: Set<pid_t>
        lock.lock()
        let existingCompiled = (cachedCompiledRuleKey == ruleKey) ? cachedCompiledRuleSet : nil
        if cachedEvalContextKey == evalContextKey {
            localCleanCache = cleanProcessCache
        } else {
            localCleanCache = []
        }
        if config.appBlocker.newAppGuardMode == .auditLearning && existingCompiled != nil {
            localDryRunKeys = auditedDryRunKeys
        } else {
            localDryRunKeys = []
        }
        pendingGracePIDs = Set(pendingGraceSince.keys)
        lock.unlock()

        if let existingCompiled {
            compiledRules = existingCompiled
        } else {
            let keywordMatcher: CompiledKeywordMatcher?
            if blockKeywordsAcrossApps {
                var allKeywords = config.webFilter.blockedKeywords
                allKeywords.formUnion(remoteBundle.keywords)
                keywordMatcher = CompiledKeywordMatcher(
                    blockedKeywords: allKeywords,
                    ignoredKeywords: config.webFilter.ignoredKeywords,
                    allowlistExemptsKeywords: false
                )
            } else {
                keywordMatcher = nil
            }
            let sortedTrustRules: [CompiledTrustRule] = config.appBlocker.appTrustRules
                .sorted { $0.scope.precedenceRank < $1.scope.precedenceRank }
                .map { rule in
                    let normalized = rule.scope == .installFolder || rule.scope == .exactBinary
                        ? AppGroupKeyBuilder.normalizeLexicalPath(rule.value)
                        : rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
                    return CompiledTrustRule(
                        scope: rule.scope,
                        valueLower: normalized.lowercased(),
                        valueUpper: normalized.uppercased(),
                        isSafeInstallFolder: rule.scope == .installFolder && AppGroupKeyBuilder.isSafeInstallFolderRuleValue(normalized),
                        overridesEmbeddedWebEngine: rule.overridesEmbeddedWebEngine,
                        overridesNewAppGuard: rule.overridesNewAppGuard
                    )
                }
            compiledRules = CompiledRuleSet(
                protection: CompiledProtectionSet(config: config),
                browsers: blockBrowsers ? CompiledTargetSet(targets: Set(combinedBrowserTargets)) : CompiledTargetSet(targets: []),
                alwaysApps: blockAlwaysApps ? CompiledTargetSet(targets: alwaysApps) : CompiledTargetSet(targets: []),
                focusApps: blockFocusApps ? CompiledTargetSet(targets: effectiveApps) : CompiledTargetSet(targets: []),
                normalizedApproved: Set(config.appBlocker.approvedAppIdentifiers.map { $0.lowercased() }),
                trustRules: sortedTrustRules,
                normalizedTrustedScannerApps: Set(config.webFilter.trustedScannerAppBundleIdentifiers.map { $0.lowercased() }),
                allowedManagedBrowserIDs: Set(config.browserHardening.allowedManagedBrowserBundleIdentifiers.map { $0.lowercased() }),
                normalizedBlockedSettingsItems: Set(config.shields.blockedSettingsItems.map(ShieldProtectionPolicy.normalizeSettingsItem)),
                keywordMatcher: keywordMatcher
            )
            lock.lock()
            cachedCompiledRuleKey = ruleKey
            cachedCompiledRuleSet = compiledRules
            lock.unlock()
        }

        let compiledProtection = compiledRules.protection
        let compiledBrowsers = compiledRules.browsers
        let compiledAlwaysApps = compiledRules.alwaysApps
        let compiledApps = compiledRules.focusApps
        let normalizedApproved = compiledRules.normalizedApproved
        let compiledTrustRules = compiledRules.trustRules
        let normalizedTrustedScannerApps = compiledRules.normalizedTrustedScannerApps
        let safeAppleAppIDs = WebFilterPolicy.autoTrustedSafeAppleBundleIdentifiers
        let allManagedBrowserIDs = Self.allManagedBrowserIDsLower
        let allowedManagedBrowserIDs = compiledRules.allowedManagedBrowserIDs
        let normalizedBlockedSettingsItems = compiledRules.normalizedBlockedSettingsItems
        let compiledKeywordMatcher = compiledRules.keywordMatcher
        let isAuditLearningMode = config.appBlocker.newAppGuardMode == .auditLearning

        var matchedPIDs = Set<pid_t>()
        var activeCleanKeys = Set<CleanProcessKey>()
        var activeDryRunKeys = Set<DryRunProcessKey>()
        activeCleanKeys.reserveCapacity(running.count)
        var sentSIGTERM: [pid_t] = []
        var sentSIGKILL: [pid_t] = []
        var terminatedDescriptions: [String] = []
        var terminatedEvents: [TerminatedProcessEvent] = []
        var dryRunAuditEvents: [TerminatedProcessEvent] = []
        var lazyProcByPID: [pid_t: RunningProcessInfo]?

        for proc in running {
            let cleanKey = CleanProcessKey(proc)
            let hasPendingGrace = pendingGracePIDs.contains(proc.pid)
            if !hasPendingGrace && localCleanCache.contains(cleanKey) {
                activeCleanKeys.insert(cleanKey)
                if isAuditLearningMode {
                    let dryKey = DryRunProcessKey(pid: proc.pid, executablePath: proc.executablePath)
                    if localDryRunKeys.contains(dryKey) {
                        activeDryRunKeys.insert(dryKey)
                    }
                }
                continue
            }

            guard !Self.isProtected(proc, compiledProtection: compiledProtection, selfPID: selfPID) else {
                if !hasPendingGrace {
                    localCleanCache.insert(cleanKey)
                    activeCleanKeys.insert(cleanKey)
                }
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
            let normalizedExecutablePath = proc.normalizedExecutablePathLower
            let isApprovedStandaloneBinary = !proc.declaresHTTPHandler
                && !proc.hasEmbeddedWebEngine
                && !normalizedExecutablePath.isEmpty
                && normalizedApproved.contains(normalizedExecutablePath)
            let isApprovedLegacyApp = (proc.hasValidCodeSignature && hasTrustedSig && Self.matchesVerifiedIdentity(process: proc, targets: normalizedApproved))
                || isApprovedStandaloneBinary
            let trustEval = Self.evaluateTrustRules(
                for: proc,
                rules: compiledTrustRules,
                hasTrustedSig: hasTrustedSig,
                legacyApproved: isApprovedLegacyApp
            )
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

            let underAllowanceBreak: Bool
            if allowanceActive {
                let processCandidates = [
                    proc.signingIdentifier,
                    proc.bundleIdentifier,
                    proc.processName,
                    proc.bundleName,
                    proc.bundleDisplayName,
                ].compactMap { $0 }
                underAllowanceBreak = config.appBlocker.isAllowanceTemporarilyActive(forCandidates: processCandidates, at: now)
            } else {
                underAllowanceBreak = false
            }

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
                && !trustEval.allowsEmbeddedWebEngine
                && !underAllowanceBreak
            let hitNewAppGuard = newAppGuard
                && (proc.isInsideAppBundle || isTransientLocation)
                && !isSystemLocation
                && !isAllowedManagedBrowser
                && !isSafari
                && !trustEval.allowsNewAppGuard
            let hitAlwaysApp = blockAlwaysApps && !underAllowanceBreak && Self.matches(process: proc, compiled: compiledAlwaysApps)
            let hitFocusApp = blockFocusApps && !underAllowanceBreak && Self.matches(process: proc, compiled: compiledApps)
            let hitTamperTool = blockAntiTamperTools && Self.matches(process: proc, compiled: Self.compiledAntiTamperTargets)
            let hitVPNOrProxy = blockVPNAndProxyApps && Self.matches(process: proc, compiled: Self.compiledVPNAndProxyTargets)
            let hitSettingsExtensionPane = blockSettingsExtensions
                ? Self.matchingProtectedSettingsExtension(
                    for: proc,
                    config: config,
                    normalizedBlockedSettingsItems: normalizedBlockedSettingsItems,
                    context: settingsGuardContext
                )
                : nil
            let hitKeyword = compiledKeywordMatcher.map { matcher in
                !isTrustedScannerApp && !isSafeAppleApp && !isSystemLocation && Self.matchesCompiledKeyword(matcher, process: proc)
            } ?? false

            let anyHardOrEnforcedBlock = hitUnmanagedList
                || hitDisallowedManagedBrowser
                || hitSafariBlock
                || hitHeuristicBrowser
                || hitEmbeddedWeb
                || hitAlwaysApp
                || hitFocusApp
                || hitTamperTool
                || hitVPNOrProxy
                || hitSettingsExtensionPane != nil
                || hitKeyword
            let isPureLearningAuditHit = isAuditLearningMode && hitNewAppGuard && !anyHardOrEnforcedBlock

            guard anyHardOrEnforcedBlock || hitNewAppGuard else {
                if !hasPendingGrace {
                    localCleanCache.insert(cleanKey)
                    activeCleanKeys.insert(cleanKey)
                }
                continue
            }

            let reasonTag: String
            let deepLinkTab: String
            if let lockedPane = hitSettingsExtensionPane {
                reasonTag = "Locked Settings Extension: \(lockedPane)"
                deepLinkTab = "screenTimeLocks"
            } else if hitDisallowedManagedBrowser {
                reasonTag = "Disallowed Managed Browser (Single-Browser / Allowed Browsers policy)"
                deepLinkTab = "browserHardening"
            } else if hitUnmanagedList || hitHeuristicBrowser || hitSafariBlock {
                reasonTag = "Unmanaged Browser Watchdog"
                deepLinkTab = "browserHardening"
            } else if hitTamperTool {
                reasonTag = "Anti-Tamper Shield"
                deepLinkTab = "cooldownShield"
            } else if hitVPNOrProxy {
                reasonTag = "VPN & Proxy Bypass Shield"
                deepLinkTab = "cooldownShield"
            } else if hitAlwaysApp {
                reasonTag = "24/7 App Block"
                deepLinkTab = "appBlocker"
            } else if hitFocusApp {
                reasonTag = "Focus App Block"
                deepLinkTab = "focusSchedules"
            } else if hitEmbeddedWeb {
                reasonTag = "Unapproved Embedded Web Engine"
                deepLinkTab = "browserHardening"
            } else if hitNewAppGuard {
                reasonTag = isPureLearningAuditHit ? "New-App Guard (Learning)" : "New-App Guard"
                deepLinkTab = "appBlocker"
            } else {
                reasonTag = "Process Keyword Filter"
                deepLinkTab = "webFilter"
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

            let makeEvent: () -> TerminatedProcessEvent = {
                if lazyProcByPID == nil {
                    var map: [pid_t: RunningProcessInfo] = [:]
                    map.reserveCapacity(running.count)
                    for item in running {
                        map[item.pid] = item
                    }
                    lazyProcByPID = map
                }
                let parent = Self.resolveParentAttribution(for: proc, procByPID: lazyProcByPID ?? [:])
                return TerminatedProcessEvent(
                    pid: proc.pid,
                    displayName: displayName,
                    verifiedIdentifier: verifiedIdentifier,
                    executablePath: proc.executablePath,
                    reasonTag: reasonTag,
                    isTamperEvent: isTamperEvent,
                    isBrowserOrWebEngine: isBrowserOrWebEngine,
                    canApproveFromQuarantine: canApproveFromQuarantine,
                    wasDryRunAudit: isPureLearningAuditHit,
                    teamIdentifier: proc.teamIdentifier,
                    cdHashHex: proc.cdHashHex,
                    isValidCodeSignature: proc.hasValidCodeSignature,
                    isTrustedSigningAuthority: hasTrustedSig,
                    isAdHocSignature: proc.isAdHocSignature,
                    parentDisplayName: parent.name,
                    parentAppGroupKey: parent.groupKey,
                    deepLinkTab: deepLinkTab
                )
            }

            if isPureLearningAuditHit {
                let dryKey = DryRunProcessKey(pid: proc.pid, executablePath: proc.executablePath)
                activeDryRunKeys.insert(dryKey)
                if !localDryRunKeys.contains(dryKey) {
                    localDryRunKeys.insert(dryKey)
                    dryRunAuditEvents.append(makeEvent())
                }
                localCleanCache.insert(cleanKey)
                activeCleanKeys.insert(cleanKey)
                continue
            }

            matchedPIDs.insert(proc.pid)
            let effectiveGrace = isTamperEvent
                ? tamperGracePeriod
                : gracePeriod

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
        auditedDryRunKeys = isAuditLearningMode ? activeDryRunKeys : []
        cachedEvalContextKey = evalContextKey
        if localCleanCache.count > running.count * 2 + 64 {
            cleanProcessCache = activeCleanKeys
        } else {
            cleanProcessCache = localCleanCache
        }
        lock.unlock()

        return ProcessEnforcementOutcome(
            sentSIGTERM: sentSIGTERM,
            sentSIGKILL: sentSIGKILL,
            terminatedDescriptions: terminatedDescriptions,
            terminatedEvents: terminatedEvents,
            dryRunAuditEvents: dryRunAuditEvents
        )
    }

    private static let shellProcessNamesLower: Set<String> = [
        "zsh", "bash", "sh", "dash", "fish", "tcsh", "csh", "env", "sudo",
    ]

    private static func resolveParentAttribution(
        for proc: RunningProcessInfo,
        procByPID: [pid_t: RunningProcessInfo]
    ) -> (name: String?, groupKey: String?) {
        guard proc.ppid > 1, let directParent = procByPID[proc.ppid] else {
            return (nil, nil)
        }
        var chosen = directParent
        if shellProcessNamesLower.contains(directParent.processName.lowercased()),
           directParent.ppid > 1,
           let grandParent = procByPID[directParent.ppid],
           grandParent.pid != proc.pid
        {
            chosen = grandParent
        }
        let name = chosen.bundleDisplayName ?? chosen.bundleName ?? chosen.processName
        let groupKey = AppGroupKeyBuilder.computeGroupKey(
            executablePath: chosen.executablePath,
            signingIdentifier: chosen.signingIdentifier,
            bundleIdentifier: chosen.bundleIdentifier,
            isValidCodeSignature: chosen.hasValidCodeSignature,
            isTrustedSigningAuthority: chosen.hasTrustedSigningAuthorityEffective
        )
        return (name, groupKey)
    }

    private static func evaluateTrustRules(
        for proc: RunningProcessInfo,
        rules: [CompiledTrustRule],
        hasTrustedSig: Bool,
        legacyApproved: Bool
    ) -> (allowsNewAppGuard: Bool, allowsEmbeddedWebEngine: Bool) {
        var allowsNewApp = legacyApproved
        var allowsEmbeddedWeb = legacyApproved
        for rule in rules {
            let matched: Bool
            switch rule.scope {
            case .bundleOrSigningID:
                guard proc.hasValidCodeSignature && hasTrustedSig else { continue }
                let sidMatch = proc.signingIdentifier?.lowercased() == rule.valueLower
                let bidMatch = proc.bundleIdentifier?.lowercased() == rule.valueLower
                matched = sidMatch || bidMatch
            case .installFolder:
                guard rule.isSafeInstallFolder else { continue }
                matched = proc.normalizedExecutablePathLower == rule.valueLower
                    || proc.normalizedExecutablePathLower.hasPrefix(rule.valueLower + "/")
            case .developerTeamID:
                guard proc.hasValidCodeSignature && hasTrustedSig else { continue }
                matched = proc.teamIdentifier?.uppercased() == rule.valueUpper
            case .exactBinary:
                if rule.valueLower.hasPrefix("cdhash:") {
                    let expectedHash = String(rule.valueLower.dropFirst(7))
                    matched = proc.hasValidCodeSignature && proc.cdHashHex?.lowercased() == expectedHash
                } else {
                    matched = proc.normalizedExecutablePathLower == rule.valueLower
                }
            }
            if matched {
                if rule.overridesNewAppGuard { allowsNewApp = true }
                if rule.overridesEmbeddedWebEngine { allowsEmbeddedWeb = true }
            }
        }
        return (allowsNewApp, allowsEmbeddedWeb)
    }

    private static let allManagedBrowserIDsLower = Set(
        BrowserHardeningPolicy.managedBrowserBundleIdentifiers.map { $0.lowercased() }
    )

    private static func matchingProtectedSettingsExtension(
        for proc: RunningProcessInfo,
        config: PolicyConfiguration,
        normalizedBlockedSettingsItems blocked: Set<String>,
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

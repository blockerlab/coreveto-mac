import CorePolicy
import Darwin
import Foundation

public struct RunningProcessInfo: Equatable, Sendable {
    public let pid: pid_t
    public let ppid: pid_t
    public let startSec: UInt64
    public let startUsec: UInt64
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
    public let codeSignatureStatus: CodeSignatureStatus
    public let trustOrigin: CodeSignatureTrustOrigin
    public let declaresHTTPHandler: Bool
    public let hasEmbeddedWebEngine: Bool
    public let isIOSAppWrapper: Bool
    public let linksWebKitFramework: Bool
    public let hasMediaDownloaderOrP2P: Bool
    public let mediaDownloaderSignal: String?
    public let commandLineArgs: [String]
    public let suspiciousDyldReason: String?
    public let dynamicCSFlags: UInt32?
    public let hardlinkCount: UInt32
    public let hasQuarantineXattr: Bool

    public var hasTrustedSigningAuthorityEffective: Bool {
        codeSignatureStatus == .validTrusted && (hasTrustedSigningAuthority ?? hasValidCodeSignature)
    }

    public init(
        pid: pid_t,
        ppid: pid_t = 0,
        startSec: UInt64 = 0,
        startUsec: UInt64 = 0,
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
        codeSignatureStatus: CodeSignatureStatus? = nil,
        trustOrigin: CodeSignatureTrustOrigin? = nil,
        declaresHTTPHandler: Bool = false,
        hasEmbeddedWebEngine: Bool = false,
        isIOSAppWrapper: Bool = false,
        linksWebKitFramework: Bool = false,
        hasMediaDownloaderOrP2P: Bool = false,
        mediaDownloaderSignal: String? = nil,
        commandLineArgs: [String] = [],
        suspiciousDyldReason: String? = nil,
        dynamicCSFlags: UInt32? = nil,
        hardlinkCount: UInt32 = 1,
        hasQuarantineXattr: Bool = false
    ) {
        self.pid = pid
        self.ppid = ppid
        self.startSec = startSec
        self.startUsec = startUsec
        self.executablePath = executablePath
        self.normalizedExecutablePathLower = AppBundleInspector.normalizeLexicalPath(executablePath).lowercased()
        self.processName = processName ?? (executablePath.split(separator: "/").last.map(String.init) ?? executablePath)
        self.bundleName = bundleName
        self.bundleDisplayName = bundleDisplayName
        self.bundleIdentifier = bundleIdentifier
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.cdHashHex = cdHashHex

        let inferredTrusted = (hasTrustedSigningAuthority ?? hasValidCodeSignature) && hasValidCodeSignature && !isAdHocSignature
        let resolvedStatus = codeSignatureStatus ?? (inferredTrusted ? .validTrusted : .unsignedOrUntrusted)
        self.codeSignatureStatus = resolvedStatus
        self.hasValidCodeSignature = resolvedStatus == .validTrusted
        self.hasTrustedSigningAuthority = hasTrustedSigningAuthority
        self.isAdHocSignature = isAdHocSignature

        if let trustOrigin {
            self.trustOrigin = trustOrigin
        } else if resolvedStatus == .validTrusted {
            if let teamIdentifier, !teamIdentifier.isEmpty {
                self.trustOrigin = .developerID(teamID: teamIdentifier)
            } else if let id = (signingIdentifier ?? bundleIdentifier),
                      let expectedTeam = AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: id)
            {
                self.trustOrigin = .developerID(teamID: expectedTeam)
            } else if (signingIdentifier ?? bundleIdentifier)?.lowercased().hasPrefix("com.apple.") == true
                || AppBundleInspector.isSystemLocation(executablePath)
            {
                self.trustOrigin = .applePlatform
            } else {
                self.trustOrigin = .developerID(teamID: "TESTLEGACY")
            }
        } else {
            self.trustOrigin = .untrusted
        }

        self.declaresHTTPHandler = declaresHTTPHandler
        self.hasEmbeddedWebEngine = hasEmbeddedWebEngine
        self.isIOSAppWrapper = isIOSAppWrapper
        self.linksWebKitFramework = linksWebKitFramework
        self.hasMediaDownloaderOrP2P = hasMediaDownloaderOrP2P
        self.mediaDownloaderSignal = mediaDownloaderSignal
        self.commandLineArgs = commandLineArgs
        self.suspiciousDyldReason = suspiciousDyldReason
        self.dynamicCSFlags = dynamicCSFlags
        self.hardlinkCount = hardlinkCount
        self.hasQuarantineXattr = hasQuarantineXattr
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
    @discardableResult
    func sendSignal(_ signal: Int32, to pid: pid_t, expectedStartSec: UInt64?, expectedStartUsec: UInt64?) -> Bool
}

public extension ProcessControlling {
    @discardableResult
    func sendSignal(_ signal: Int32, to pid: pid_t, expectedStartSec: UInt64?, expectedStartUsec: UInt64?) -> Bool {
        sendSignal(signal, to: pid)
    }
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
        let plistCTimeSec: Int
        let plistCTimeNSec: Int
        let sigMTimeSec: Int
        let sigMTimeNSec: Int
        let frameworksMTimeSec: Int
        let frameworksMTimeNSec: Int
        let execDev: Int32
        let execIno: UInt64
        let execMTimeSec: Int
        let execMTimeNSec: Int
        let execCTimeSec: Int
        let execCTimeNSec: Int
        let execSize: Int64
        let execNLink: UInt32
    }

    private struct StandaloneStampKey: Hashable {
        let executablePath: String
        let dev: Int32
        let ino: UInt64
        let mtimeSec: Int
        let mtimeNSec: Int
        let ctimeSec: Int
        let ctimeNSec: Int
        let size: Int64
        let nlink: UInt32
    }

    private struct StandaloneStampEntry {
        let inspection: AppBundleInspector.BundleInspection?
        var lastAccessSeq: UInt64
    }

    private static let staggeredReverifyIntervalSeconds: TimeInterval = 60.0
    private static let maxStaggeredReverificationsPerScan = 8
    private static let maxStandaloneStampEntries = 2_048

    private let pinnedLocalCertSHA256: String?
    private let lock = NSLock()
    private var cachedProcesses: [KernelProcessKey: CachedProcessEntry] = [:]
    private var processInspectionCache: [ProcessLifetimeKey: AppBundleInspector.BundleInspection?] = [:]
    private var bundleStampCache: [BundleStampKey: AppBundleInspector.BundleInspection?] = [:]
    private var standaloneStampCache: [StandaloneStampKey: StandaloneStampEntry] = [:]
    private var standaloneStampSeq: UInt64 = 0

    public init(pinnedLocalCertSHA256: String? = nil) {
        if let pinnedLocalCertSHA256 {
            self.pinnedLocalCertSHA256 = pinnedLocalCertSHA256
        } else {
            let selfURL = Bundle.main.executableURL ?? URL(fileURLWithPath: ProcessInfo.processInfo.arguments.first ?? CoreGuardPaths.daemonBinaryPath)
            self.pinnedLocalCertSHA256 = AppBundleInspector.readSigningIdentitySummary(at: selfURL).leafCertificateSHA256Hex
        }
    }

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
        lock.lock()
        let cachedSnapshot = cachedProcesses
        lock.unlock()
        var updatedCacheEntries: [KernelProcessKey: CachedProcessEntry] = [:]

        for kernelKey in kernelProcs {
            liveKernelKeys.insert(kernelKey)

            if var entry = cachedSnapshot[kernelKey] {
                let dueForReverify = (uptimeNow - entry.lastPathVerifiedUptime) >= Self.staggeredReverifyIntervalSeconds
                    && reverifiesRemaining > 0
                if !dueForReverify {
                    results.append(entry.info)
                    continue
                }
                reverifiesRemaining -= 1
                if let currentPath = Self.readProcessPath(pid: kernelKey.pid, buffer: &pathBuffer) {
                    var csFlagsStable = true
                    if currentPath == entry.info.executablePath,
                       let previousFlags = entry.info.dynamicCSFlags,
                       let liveFlags = ProcessArgsInspector.readDynamicCSFlags(pid: kernelKey.pid)
                    {
                        let hadValid = (previousFlags & ProcessArgsInspector.csValid) != 0
                        let hasValid = (liveFlags & ProcessArgsInspector.csValid) != 0
                        let wasDebugged = (previousFlags & ProcessArgsInspector.csDebugged) != 0
                        let isDebugged = (liveFlags & ProcessArgsInspector.csDebugged) != 0
                        if (hadValid && !hasValid) || (!wasDebugged && isDebugged) {
                            csFlagsStable = false
                        }
                    }
                    if currentPath == entry.info.executablePath && csFlagsStable {
                        entry.lastPathVerifiedUptime = uptimeNow
                        updatedCacheEntries[kernelKey] = entry
                        results.append(entry.info)
                        continue
                    }
                    // Path or dynamic CS_VALID/CS_DEBUGGED flags changed under the same PID/startTime/comm: re-inspect.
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
                        startSec: kernelKey.startSec,
                        startUsec: kernelKey.startUsec,
                        path: currentPath,
                        inspection: inspection
                    )
                    updatedCacheEntries[kernelKey] = CachedProcessEntry(info: updatedInfo, lastPathVerifiedUptime: uptimeNow)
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
                startSec: kernelKey.startSec,
                startUsec: kernelKey.startUsec,
                path: path,
                inspection: inspection
            )
            updatedCacheEntries[kernelKey] = CachedProcessEntry(info: info, lastPathVerifiedUptime: uptimeNow)
            results.append(info)
        }

        lock.lock()
        for (k, v) in updatedCacheEntries {
            cachedProcesses[k] = v
        }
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
        startSec: UInt64 = 0,
        startUsec: UInt64 = 0,
        path: String,
        inspection: AppBundleInspector.BundleInspection?
    ) -> RunningProcessInfo {
        let hardlinkCount = AppBundleInspector.fileHardlinkCount(atPath: path)
        let isApplePlatform = inspection?.status == .validTrusted && inspection?.trustOrigin == .applePlatform
        let isAppleSystemDaemon = isApplePlatform && AppBundleInspector.isSystemLocation(path)
        let resolvedPath = AppBundleInspector.canonicalResolvedPath(path)
        let isAppleDeveloperCLI = isApplePlatform
            && !AppBundleInspector.isTransientDownloadLocation(resolvedPath)
            && ProcessEnforcer.isAppleDeveloperToolchainPath(resolvedPath)
            && (inspection?.signingIdentifier?.hasPrefix("com.apple.") == true)
        let quarantined = isAppleSystemDaemon ? false : AppBundleInspector.hasQuarantineAttribute(at: path)

        var args: [String] = []
        var suspiciousDyld: String? = nil
        var csFlags: UInt32? = nil

        let isSSHBinary = SSHTunnelFlagGuard.isSSHExecutable(path)
        let isPythonBinary = AppBundleInspector.isPythonExecutable(path)
        if (isSSHBinary || isPythonBinary), let parsed = ProcessArgsInspector.readProcessArgsAndEnv(pid: pid) {
            args = parsed.args
        } else if !isAppleSystemDaemon && !isAppleDeveloperCLI {
            let sidLower = (inspection?.signingIdentifier ?? inspection?.bundleIdentifier)?.lowercased() ?? ""
            let isManagedBrowser = AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: sidLower) != nil
                || sidLower == "com.apple.safari"
                || (inspection?.declaresHTTPHandler ?? false)
            let isHighRiskTarget = isManagedBrowser
                || (inspection?.hasEmbeddedWebEngine ?? false)
                || sidLower == "com.blockerlab.coreguard"
                || sidLower == "com.blockerlab.coreguard.app"
            let hadValidStaticSig = inspection?.status == .validTrusted
            let isNonHardenedOrGuarded = !(inspection?.hasValidCodeSignature ?? false) || isManagedBrowser || !(inspection?.isIOSAppWrapper ?? false)
            if isManagedBrowser || isNonHardenedOrGuarded {
                csFlags = ProcessArgsInspector.readDynamicCSFlags(pid: pid)
                if isManagedBrowser || csFlags == nil || ((csFlags ?? 0) & ProcessArgsInspector.csRuntime) == 0 || ((csFlags ?? 0) & ProcessArgsInspector.csValid) == 0 {
                    if let parsed = ProcessArgsInspector.readProcessArgsAndEnv(pid: pid) {
                        args = parsed.args
                        suspiciousDyld = ProcessArgsInspector.detectSuspiciousDyldEnv(
                            env: parsed.env,
                            dynamicCSFlags: csFlags,
                            isHighRiskTarget: isHighRiskTarget,
                            hadValidStaticSignature: hadValidStaticSig
                        )
                    } else if (isHighRiskTarget || hadValidStaticSig), let csFlags, (csFlags & ProcessArgsInspector.csValid) == 0 {
                        suspiciousDyld = "Blocked process with invalidated kernel CS_VALID flag"
                    }
                }
            }
        }

        let procName = path.split(separator: "/").last.map(String.init) ?? path
        let standaloneDownloaderSignal = inspection == nil
            ? AppBundleInspector.detectStandaloneMediaDownloaderSignal(
                executablePath: path,
                processName: procName,
                commandLineArgs: args
            )
            : nil

        return RunningProcessInfo(
            pid: pid,
            ppid: ppid,
            startSec: startSec,
            startUsec: startUsec,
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
            codeSignatureStatus: inspection?.status ?? .unsignedOrUntrusted,
            trustOrigin: inspection?.trustOrigin ?? .untrusted,
            declaresHTTPHandler: inspection?.declaresHTTPHandler ?? false,
            hasEmbeddedWebEngine: inspection?.hasEmbeddedWebEngine ?? false,
            isIOSAppWrapper: inspection?.isIOSAppWrapper ?? false,
            linksWebKitFramework: inspection?.linksWebKitFramework ?? false,
            hasMediaDownloaderOrP2P: (inspection?.hasMediaDownloaderOrP2P ?? false) || standaloneDownloaderSignal != nil,
            mediaDownloaderSignal: inspection?.mediaDownloaderSignal ?? standaloneDownloaderSignal,
            commandLineArgs: args,
            suspiciousDyldReason: suspiciousDyld,
            dynamicCSFlags: csFlags,
            hardlinkCount: hardlinkCount,
            hasQuarantineXattr: quarantined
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
            results.append(
                Self.makeProcessInfo(
                    pid: pid,
                    ppid: ppid,
                    startSec: UInt64(startSec),
                    startUsec: UInt64(startUsec),
                    path: path,
                    inspection: inspection
                )
            )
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

    @discardableResult
    public func sendSignal(_ signal: Int32, to pid: pid_t, expectedStartSec: UInt64?, expectedStartUsec: UInt64?) -> Bool {
        if let expectedStartSec, let expectedStartUsec, expectedStartSec > 0 {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
                  UInt64(info.pbi_start_tvsec) == expectedStartSec,
                  UInt64(info.pbi_start_tvusec) == expectedStartUsec
            else {
                return false
            }
        }
        return Darwin.kill(pid, signal) == 0
    }

    private func resolveInspection(
        forExecutablePath path: String,
        cacheKey: ProcessLifetimeKey,
        passBundleCache: inout [String: AppBundleInspector.BundleInspection?],
        activeBundleStamps: inout Set<BundleStampKey>
    ) -> AppBundleInspector.BundleInspection? {
        let appBundlePath: String
        let isAppExtensionBundle: Bool
        if let range = path.range(of: ".appex/Contents/") {
            appBundlePath = String(path[..<range.lowerBound]) + ".appex"
            isAppExtensionBundle = true
        } else if let range = path.range(of: ".app/Contents/") {
            appBundlePath = String(path[..<range.lowerBound]) + ".app"
            isAppExtensionBundle = false
        } else if let range = path.range(of: ".app/") {
            appBundlePath = String(path[..<range.lowerBound]) + ".app"
            isAppExtensionBundle = false
        } else {
            return resolveStandaloneInspection(forExecutablePath: path, cacheKey: cacheKey)
        }

        func inspectBundleOrSystemExecutable(at bundlePath: String) -> AppBundleInspector.BundleInspection? {
            let inspected = AppBundleInspector.inspectAppBundle(
                at: URL(fileURLWithPath: bundlePath, isDirectory: true),
                pinnedLocalCertSHA256: pinnedLocalCertSHA256
            )
            // Flat CoreServices .app bundles (e.g. /System/Library/CoreServices/liquiddetectiond.app/liquiddetectiond)
            // may fail bundle-level resource verification with errSecCSResourcesNotFound (-67056) even though their
            // signed Apple platform Mach-O executable verifies cleanly under strict `anchor apple` checks.
            if !isAppExtensionBundle,
               let inspected,
               inspected.status == .tampered,
               AppBundleInspector.isSystemLocation(path)
            {
                let exeSig = AppBundleInspector.inspectCodeSignatureDetails(
                    at: URL(fileURLWithPath: path, isDirectory: false),
                    pinnedLocalCertSHA256: pinnedLocalCertSHA256
                )
                if exeSig.status == .validTrusted && exeSig.trustOrigin == .applePlatform {
                    return AppBundleInspector.BundleInspection(
                        bundleName: inspected.bundleName,
                        bundleDisplayName: inspected.bundleDisplayName,
                        bundleIdentifier: inspected.bundleIdentifier,
                        signingIdentifier: exeSig.signingIdentifier ?? inspected.signingIdentifier,
                        teamIdentifier: exeSig.teamIdentifier ?? inspected.teamIdentifier,
                        hasValidCodeSignature: true,
                        hasTrustedSigningAuthority: true,
                        isAdHocSignature: false,
                        status: .validTrusted,
                        trustOrigin: .applePlatform,
                        cdHashHex: exeSig.cdHashHex ?? inspected.cdHashHex,
                        declaresHTTPHandler: inspected.declaresHTTPHandler,
                        hasEmbeddedWebEngine: inspected.hasEmbeddedWebEngine,
                        isIOSAppWrapper: inspected.isIOSAppWrapper
                    )
                }
            }
            return inspected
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
        } else if let stampKey = makeBundleStampKey(bundlePath: appBundlePath, executablePath: path) {
            activeBundleStamps.insert(stampKey)
            lock.lock()
            let stampCached = bundleStampCache[stampKey]
            lock.unlock()
            if let stampCached {
                inspection = stampCached
            } else {
                let inspected = inspectBundleOrSystemExecutable(at: appBundlePath)
                lock.lock()
                bundleStampCache[stampKey] = inspected
                lock.unlock()
                inspection = inspected
            }
            passBundleCache[appBundlePath] = inspection
        } else {
            let inspected = inspectBundleOrSystemExecutable(at: appBundlePath)
            passBundleCache[appBundlePath] = inspected
            inspection = inspected
        }

        lock.lock()
        processInspectionCache[cacheKey] = inspection
        lock.unlock()
        return inspection
    }

    private func resolveStandaloneInspection(
        forExecutablePath path: String,
        cacheKey: ProcessLifetimeKey
    ) -> AppBundleInspector.BundleInspection? {
        lock.lock()
        if let cached = processInspectionCache[cacheKey] {
            lock.unlock()
            return cached
        }
        lock.unlock()

        let inspection: AppBundleInspector.BundleInspection?
        if let stamp = makeStandaloneStampKey(executablePath: path) {
            lock.lock()
            let cachedByStamp: AppBundleInspector.BundleInspection??
            if var entry = standaloneStampCache[stamp] {
                standaloneStampSeq &+= 1
                entry.lastAccessSeq = standaloneStampSeq
                standaloneStampCache[stamp] = entry
                cachedByStamp = entry.inspection
            } else {
                cachedByStamp = nil
            }
            lock.unlock()
            if let cachedByStamp {
                inspection = cachedByStamp
            } else {
                let sig = AppBundleInspector.inspectStandaloneExecutable(
                    at: URL(fileURLWithPath: path),
                    pinnedLocalCertSHA256: pinnedLocalCertSHA256
                )
                let built = AppBundleInspector.BundleInspection(
                    bundleName: nil,
                    bundleDisplayName: nil,
                    bundleIdentifier: nil,
                    signingIdentifier: sig.signingIdentifier,
                    teamIdentifier: sig.teamIdentifier,
                    hasValidCodeSignature: sig.isValid,
                    hasTrustedSigningAuthority: sig.status == .validTrusted,
                    isAdHocSignature: sig.isAdHocSignature,
                    status: sig.status,
                    trustOrigin: sig.trustOrigin,
                    cdHashHex: sig.cdHashHex,
                    declaresHTTPHandler: false,
                    hasEmbeddedWebEngine: false,
                    isIOSAppWrapper: false
                )
                lock.lock()
                if standaloneStampCache.count >= Self.maxStandaloneStampEntries {
                    let dropCount = max(1, standaloneStampCache.count / 4)
                    let oldestKeys = standaloneStampCache
                        .sorted { $0.value.lastAccessSeq < $1.value.lastAccessSeq }
                        .prefix(dropCount)
                        .map(\.key)
                    for oldKey in oldestKeys {
                        standaloneStampCache.removeValue(forKey: oldKey)
                    }
                }
                standaloneStampSeq &+= 1
                standaloneStampCache[stamp] = StandaloneStampEntry(
                    inspection: built,
                    lastAccessSeq: standaloneStampSeq
                )
                lock.unlock()
                inspection = built
            }
        } else {
            inspection = nil
        }

        lock.lock()
        processInspectionCache[cacheKey] = inspection
        lock.unlock()
        return inspection
    }

    private func makeStandaloneStampKey(executablePath: String) -> StandaloneStampKey? {
        var st = stat()
        guard Darwin.lstat(executablePath, &st) == 0 else { return nil }
        return StandaloneStampKey(
            executablePath: executablePath,
            dev: Int32(st.st_dev),
            ino: UInt64(st.st_ino),
            mtimeSec: Int(st.st_mtimespec.tv_sec),
            mtimeNSec: Int(st.st_mtimespec.tv_nsec),
            ctimeSec: Int(st.st_ctimespec.tv_sec),
            ctimeNSec: Int(st.st_ctimespec.tv_nsec),
            size: Int64(st.st_size),
            nlink: UInt32(st.st_nlink)
        )
    }

    private func makeBundleStampKey(bundlePath: String, executablePath: String) -> BundleStampKey? {
        func mtime(at path: String) -> (Int, Int) {
            var st = stat()
            guard Darwin.lstat(path, &st) == 0 else { return (-1, -1) }
            return (Int(st.st_mtimespec.tv_sec), Int(st.st_mtimespec.tv_nsec))
        }
        func mtimeAndCtime(at path: String) -> (Int, Int, Int, Int) {
            var st = stat()
            guard Darwin.lstat(path, &st) == 0 else { return (-1, -1, -1, -1) }
            return (
                Int(st.st_mtimespec.tv_sec), Int(st.st_mtimespec.tv_nsec),
                Int(st.st_ctimespec.tv_sec), Int(st.st_ctimespec.tv_nsec)
            )
        }

        let (bSec, bNSec) = mtime(at: bundlePath)
        guard bSec >= 0 else { return nil }
        let (pSec, pNSec, pCSec, pCNSec) = mtimeAndCtime(at: bundlePath + "/Contents/Info.plist")
        let (sSec, sNSec) = mtime(at: bundlePath + "/Contents/_CodeSignature/CodeResources")
        let (fSec, fNSec) = mtime(at: bundlePath + "/Contents/Frameworks")
        var execSt = stat()
        let hasExecStat = Darwin.lstat(executablePath, &execSt) == 0
        return BundleStampKey(
            bundlePath: bundlePath,
            bundleMTimeSec: bSec,
            bundleMTimeNSec: bNSec,
            plistMTimeSec: pSec,
            plistMTimeNSec: pNSec,
            plistCTimeSec: pCSec,
            plistCTimeNSec: pCNSec,
            sigMTimeSec: sSec,
            sigMTimeNSec: sNSec,
            frameworksMTimeSec: fSec,
            frameworksMTimeNSec: fNSec,
            execDev: hasExecStat ? Int32(execSt.st_dev) : -1,
            execIno: hasExecStat ? UInt64(execSt.st_ino) : 0,
            execMTimeSec: hasExecStat ? Int(execSt.st_mtimespec.tv_sec) : -1,
            execMTimeNSec: hasExecStat ? Int(execSt.st_mtimespec.tv_nsec) : -1,
            execCTimeSec: hasExecStat ? Int(execSt.st_ctimespec.tv_sec) : -1,
            execCTimeNSec: hasExecStat ? Int(execSt.st_ctimespec.tv_nsec) : -1,
            execSize: hasExecStat ? Int64(execSt.st_size) : -1,
            execNLink: hasExecStat ? UInt32(execSt.st_nlink) : 0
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
    public let ancestryChain: String?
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
        ancestryChain: String? = nil,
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
        self.ancestryChain = ancestryChain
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

    private static let iPhoneMirroringAppTargets: Set<String> = [
        "com.apple.screencontinuity",
        "com.apple.screencontinuityshell",
        "iphone mirroring",
        "screencontinuity",
    ]

    private static let vmAndRemoteDesktopAppTargets: Set<String> = [
        // Desktop VMs
        "utm",
        "com.utmapp.utm",
        "com.utmapp.qemuhelper",
        "qemu-system-aarch64",
        "qemu-system-x86_64",
        "parallels desktop",
        "com.parallels.desktop.console",
        "prl_client_app",
        "vmware fusion",
        "com.vmware.fusion",
        "vmware-vmx",
        "virtualbox",
        "virtualboxvm",
        "org.virtualbox.app.virtualbox",
        "org.virtualbox.app.virtualboxvm",
        // Remote Desktop clients
        "anydesk",
        "com.philandro.anydesk",
        "teamviewer",
        "com.teamviewer.teamviewer",
        "rustdesk",
        "com.carriez.rustdesk",
        "parsec",
        "tv.parsec.www",
        "jump desktop",
        "com.p5sys.jump.mac.viewer",
        "com.p5sys.jump.mac.viewer.web",
        "microsoft remote desktop",
        "windows app",
        "com.microsoft.rdc.macos",
        "chrome remote desktop",
        "com.google.chromeremotedesktop",
        "vnc viewer",
        "com.realvnc.vncviewer",
        "tigervnc",
        "splashtop",
        "nomachine",
        "moonlight",
        "com.moonlight-stream.moonlight",
        "screen sharing",
        "com.apple.screensharing",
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

    private struct ProtectedAppRule: Equatable, Sendable {
        let bundleIDLower: String
        let normalizedBundlePathLower: String
        let pinnedTeamIDUpper: String?
    }

    private struct CompiledProtectionSet: Sendable {
        let exactAppleLowerTokens: Set<String>
        let protectedAppRules: [ProtectedAppRule]

        init(config: PolicyConfiguration?) {
            self.exactAppleLowerTokens = PolicyConfiguration.coreProtectedSystemAndSelfTokens
            var rules: [ProtectedAppRule] = []
            if let apps = config?.resourceProtection.protectedApps {
                rules.reserveCapacity(apps.count)
                for entry in apps {
                    let normalizedPath = AppBundleInspector.normalizeLexicalPath(entry.bundlePath).lowercased()
                    guard normalizedPath.hasSuffix(".app") else { continue }
                    let bid = entry.bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !bid.isEmpty else { continue }
                    let pinnedTeam = entry.pinnedTeamID?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
                    rules.append(
                        ProtectedAppRule(
                            bundleIDLower: bid,
                            normalizedBundlePathLower: normalizedPath,
                            pinnedTeamIDUpper: (pinnedTeam?.isEmpty == false) ? pinnedTeam : nil
                        )
                    )
                }
            }
            self.protectedAppRules = rules
        }
    }

    private static let compiledAntiTamperTargets = CompiledTargetSet(targets: antiTamperAppTargets)
    private static let compiledVPNAndProxyTargets = CompiledTargetSet(targets: vpnAndProxyAppTargets)
    private static let compiledIPhoneMirroringTargets = CompiledTargetSet(targets: iPhoneMirroringAppTargets)
    private static let compiledVMAndRemoteDesktopTargets = CompiledTargetSet(targets: vmAndRemoteDesktopAppTargets)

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
        let effectiveProtectionMode: AppProtectionMode
        let approvedAppIdentifiers: Set<String>
        let appTrustRules: [AppTrustRule]
        let alwaysBlockedAppIdentifiers: Set<String>
        let mixedServiceBlockedAppTokens: Set<String>
        let focusActive: Bool
        let blockedAppIdentifiers: Set<String>
        let enabledCategoryPacks: Set<BlocklistCategoryPack>
        let blockTerminalAndActivityMonitorWhenLocked: Bool
        let blockVPNAndProxyAppsWhenLocked: Bool
        let blockIPhoneMirroringWhenLocked: Bool
        let blockVMsAndRemoteDesktopWhenLocked: Bool
        let blockSSHTunnelsWhenLocked: Bool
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
        let demoteTier6ToAudit: Bool
        let installWindowActive: Bool
        let developerWorkspaces: [DeveloperWorkspaceEntry]
        let smartQuarantineScope: SmartQuarantineScope
        let effectiveProtectionMode: AppProtectionMode
    }

    private struct CleanProcessKey: Hashable {
        let pid: pid_t
        let ppid: pid_t
        let startSec: UInt64
        let startUsec: UInt64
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
        let codeSignatureStatus: CodeSignatureStatus
        let trustOrigin: CodeSignatureTrustOrigin
        let declaresHTTPHandler: Bool
        let hasEmbeddedWebEngine: Bool
        let isIOSAppWrapper: Bool
        let commandLineArgs: [String]
        let suspiciousDyldReason: String?
        let hardlinkCount: UInt32
        let dynamicCSFlags: UInt32?
        let hasQuarantineXattr: Bool

        init(_ proc: RunningProcessInfo) {
            self.pid = proc.pid
            self.ppid = proc.ppid
            self.startSec = proc.startSec
            self.startUsec = proc.startUsec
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
            self.codeSignatureStatus = proc.codeSignatureStatus
            self.trustOrigin = proc.trustOrigin
            self.declaresHTTPHandler = proc.declaresHTTPHandler
            self.hasEmbeddedWebEngine = proc.hasEmbeddedWebEngine
            self.isIOSAppWrapper = proc.isIOSAppWrapper
            self.commandLineArgs = proc.commandLineArgs
            self.suspiciousDyldReason = proc.suspiciousDyldReason
            self.hardlinkCount = proc.hardlinkCount
            self.dynamicCSFlags = proc.dynamicCSFlags
            self.hasQuarantineXattr = proc.hasQuarantineXattr
        }
    }

    public struct ProcessInstanceKey: Hashable, Sendable {
        public let pid: pid_t
        public let startSec: UInt64
        public let startUsec: UInt64

        public init(pid: pid_t, startSec: UInt64 = 0, startUsec: UInt64 = 0) {
            self.pid = pid
            self.startSec = startSec
            self.startUsec = startUsec
        }

        public init(_ proc: RunningProcessInfo) {
            self.pid = proc.pid
            self.startSec = proc.startSec
            self.startUsec = proc.startUsec
        }
    }

    private let controller: any ProcessControlling
    private let selfPID: pid_t
    private let selfTeamID: String?
    private let selfPinnedLeafCertSHA256: String?
    private let selfCDHashHex: String?
    private final class VerifiedReleaseCache: @unchecked Sendable {
        private let lock = NSLock()
        private var entries: [String: Bool] = [:]

        func get(_ key: String) -> Bool? {
            lock.lock()
            defer { lock.unlock() }
            return entries[key]
        }

        func set(_ value: Bool, forKey key: String) {
            lock.lock()
            defer { lock.unlock() }
            if entries.count > 32 {
                entries.removeAll()
            }
            entries[key] = value
        }
    }

    private static let verifiedReleaseBundleCache = VerifiedReleaseCache()
    private let gracePeriod: TimeInterval
    private let tamperGracePeriod: TimeInterval
    private let lock = NSLock()
    private var pendingGraceSince: [ProcessInstanceKey: Date] = [:]
    private var auditedDryRunKeys: Set<DryRunProcessKey> = []
    private var cachedCompiledRuleKey: CompiledRuleCacheKey?
    private var cachedCompiledRuleSet: CompiledRuleSet?
    private var cachedEvalContextKey: EvaluationContextKey?
    private var cleanProcessCache: Set<CleanProcessKey> = []

    public init(
        controller: any ProcessControlling = DarwinProcessController(),
        selfPID: pid_t = getpid(),
        gracePeriod: TimeInterval = 2.0,
        tamperGracePeriod: TimeInterval = 0.0,
        selfTeamID: String? = nil,
        selfPinnedLeafCertSHA256: String? = nil,
        selfCDHashHex: String? = nil
    ) {
        self.controller = controller
        self.selfPID = selfPID
        let selfURL = Bundle.main.executableURL ?? URL(fileURLWithPath: ProcessInfo.processInfo.arguments.first ?? CoreGuardPaths.daemonBinaryPath)
        if selfTeamID != nil || selfPinnedLeafCertSHA256 != nil {
            self.selfTeamID = selfTeamID
            self.selfPinnedLeafCertSHA256 = selfPinnedLeafCertSHA256
        } else {
            let summary = AppBundleInspector.readSigningIdentitySummary(at: selfURL)
            self.selfTeamID = summary.teamIdentifier
            self.selfPinnedLeafCertSHA256 = summary.leafCertificateSHA256Hex
        }
        if let selfCDHashHex {
            self.selfCDHashHex = selfCDHashHex.lowercased()
        } else {
            self.selfCDHashHex = AppBundleInspector.inspectCodeSignatureDetails(at: selfURL).cdHashHex?.lowercased()
        }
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
        var expectedStartSec: UInt64? = nil
        var expectedStartUsec: UInt64? = nil
        if let proc = controller.listRunningProcesses().first(where: { $0.pid == pid }) {
            let compiledProtection = CompiledProtectionSet(config: config)
            guard !Self.isProtected(
                proc,
                compiledProtection: compiledProtection,
                selfPID: selfPID,
                selfTeamID: selfTeamID,
                selfPinnedLeafCertSHA256: selfPinnedLeafCertSHA256,
                selfCDHashHex: selfCDHashHex
            ) else {
                return false
            }
            if proc.startSec > 0 {
                expectedStartSec = proc.startSec
                expectedStartUsec = proc.startUsec
            }
        }
        return controller.sendSignal(
            forceKill ? SIGKILL : SIGTERM,
            to: pid,
            expectedStartSec: expectedStartSec,
            expectedStartUsec: expectedStartUsec
        )
    }

    public func enforce(
        with config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        settingsGuardContext: SettingsExtensionGuardContext = SettingsExtensionGuardContext(),
        demoteTier6ToAudit: Bool = false,
        extraBlockedApps: Set<String> = [],
        extraBlockedAppReasons: [String: String] = [:],
        runningProcesses: [RunningProcessInfo]? = nil,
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
            .union(extraBlockedApps)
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
        let blockIPhoneMirroring = config.shields.blockIPhoneMirroringWhenLocked
        let blockVMsAndRemoteDesktop = config.shields.blockVMsAndRemoteDesktopWhenLocked
        let sshTunnelGuardActive = SSHTunnelFlagGuard.isGuardActive(config)
        let blockSettingsExtensions = config.shields.protectSensitiveSettingsPanesWhenLocked && config.hasActiveRestrictions
        let hasAnyKeywords = !config.webFilter.blockedKeywords.isEmpty || !remoteBundle.keywords.isEmpty
        let blockKeywordsAcrossApps = hasAnyKeywords
            && (config.webFilter.keywordScope == .allApps
                || config.webFilter.keywordScope == .browsersAndWebApps)
        let launchFlagGuardActive = BrowserLaunchFlagGuard.isGuardActive(config)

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
            || blockIPhoneMirroring
            || blockVMsAndRemoteDesktop
            || sshTunnelGuardActive
            || blockSettingsExtensions
            || blockKeywordsAcrossApps
            || launchFlagGuardActive
        else {
            lock.lock()
            pendingGraceSince.removeAll()
            auditedDryRunKeys.removeAll()
            cachedEvalContextKey = nil
            cleanProcessCache.removeAll()
            lock.unlock()
            return ProcessEnforcementOutcome(sentSIGTERM: [], sentSIGKILL: [])
        }

        let running = runningProcesses ?? controller.listRunningProcesses()

        let ruleKey = CompiledRuleCacheKey(
            remoteRevisionID: remoteBundle.revisionID,
            blockedBrowserNames: config.browserHardening.blockedBrowserNames,
            blockUnmanagedBrowsers: config.browserHardening.blockUnmanagedBrowsers,
            allowedManagedBrowsers: config.browserHardening.allowedManagedBrowsers,
            autoDetectHeuristicBrowsers: config.browserHardening.autoDetectHeuristicBrowsers,
            allowSafari: config.browserHardening.allowSafari,
            blockEmbeddedWebViewApps: config.browserHardening.blockEmbeddedWebViewApps,
            newAppGuardMode: config.appBlocker.newAppGuardMode,
            effectiveProtectionMode: config.appBlocker.effectiveProtectionMode,
            approvedAppIdentifiers: config.appBlocker.approvedAppIdentifiers,
            appTrustRules: config.appBlocker.appTrustRules,
            alwaysBlockedAppIdentifiers: alwaysApps,
            mixedServiceBlockedAppTokens: config.webFilter.mixedServiceBlockedAppTokens,
            focusActive: focusActive,
            blockedAppIdentifiers: config.appBlocker.blockedAppIdentifiers,
            enabledCategoryPacks: config.webFilter.enabledCategoryPacks,
            blockTerminalAndActivityMonitorWhenLocked: config.shields.blockTerminalAndActivityMonitorWhenLocked,
            blockVPNAndProxyAppsWhenLocked: config.shields.blockVPNAndProxyAppsWhenLocked,
            blockIPhoneMirroringWhenLocked: config.shields.blockIPhoneMirroringWhenLocked,
            blockVMsAndRemoteDesktopWhenLocked: config.shields.blockVMsAndRemoteDesktopWhenLocked,
            blockSSHTunnelsWhenLocked: config.shields.blockSSHTunnelsWhenLocked,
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
        let installWindowActive = config.appBlocker.activeInstallWindow.isActive(at: now)
            && !config.appBlocker.isLocked(at: now)
        let safeWorkspaces = config.appBlocker.developerWorkspaces.filter {
            AppGroupKeyBuilder.isSafeDeveloperWorkspacePath($0.folderPath)
        }
        // Built lazily on the first cache miss so steady-state ticks never call realpath/makeNode
        // for ~470 already-verified processes sitting in `localCleanCache`.
        var lazyAncestryTable: [pid_t: ProcessAncestryNode]?
        var lazyProcByPID: [pid_t: RunningProcessInfo]?
        func resolveAncestryTable() -> [pid_t: ProcessAncestryNode] {
            if let existing = lazyAncestryTable { return existing }
            var table: [pid_t: ProcessAncestryNode] = [:]
            table.reserveCapacity(running.count)
            for item in running {
                let itemHasTrustedSig = item.codeSignatureStatus == .validTrusted && item.hasTrustedSigningAuthorityEffective
                let itemVerifiedID = itemHasTrustedSig
                    ? (item.signingIdentifier ?? item.bundleIdentifier)?.lowercased()
                    : nil
                let itemManagedBrowser = itemVerifiedID.flatMap { ManagedBrowserKind.matchingKind(forBundleOrSigningID: $0) }
                let itemAllowedManaged = itemManagedBrowser.map { config.browserHardening.allowedManagedBrowsers.contains($0) } ?? false
                let itemIsAppleSystem = itemHasTrustedSig
                    && item.trustOrigin == .applePlatform
                    && AppBundleInspector.isSystemLocation(item.executablePath)
                let itemBlockedUnmanaged = (item.declaresHTTPHandler && !itemAllowedManaged && !itemIsAppleSystem)
                    || (itemManagedBrowser != nil && !itemAllowedManaged)
                table[item.pid] = ProcessAncestryResolver.makeNode(
                    from: item,
                    isBlockedOrUnmanagedBrowser: itemBlockedUnmanaged,
                    isAllowedManagedBrowser: itemAllowedManaged,
                    isVerifiedAppleSystem: itemIsAppleSystem
                )
            }
            lazyAncestryTable = table
            return table
        }
        func resolveProcByPID() -> [pid_t: RunningProcessInfo] {
            if let existing = lazyProcByPID { return existing }
            var map: [pid_t: RunningProcessInfo] = [:]
            map.reserveCapacity(running.count)
            for item in running { map[item.pid] = item }
            lazyProcByPID = map
            return map
        }
        let evalContextKey = EvaluationContextKey(
            ruleKey: ruleKey,
            settingsGuardContext: settingsGuardContext,
            allowanceActive: allowanceActive,
            allowanceEligibleApps: allowanceActive ? config.appBlocker.dailyAllowance.eligibleAppIdentifiers : [],
            demoteTier6ToAudit: demoteTier6ToAudit,
            installWindowActive: installWindowActive,
            developerWorkspaces: safeWorkspaces,
            smartQuarantineScope: config.appBlocker.smartQuarantineScope,
            effectiveProtectionMode: config.appBlocker.effectiveProtectionMode
        )

        let compiledRules: CompiledRuleSet
        var localCleanCache: Set<CleanProcessKey>
        var localDryRunKeys: Set<DryRunProcessKey>
        let pendingGraceKeys: Set<ProcessInstanceKey>
        lock.lock()
        let existingCompiled = (cachedCompiledRuleKey == ruleKey) ? cachedCompiledRuleSet : nil
        if cachedEvalContextKey == evalContextKey {
            localCleanCache = cleanProcessCache
        } else {
            localCleanCache = []
        }
        if (config.appBlocker.newAppGuardMode == .auditLearning || demoteTier6ToAudit) && existingCompiled != nil {
            localDryRunKeys = auditedDryRunKeys
        } else {
            localDryRunKeys = []
        }
        pendingGraceKeys = Set(pendingGraceSince.keys)
        lock.unlock()

        if let existingCompiled {
            compiledRules = existingCompiled
        } else {
            let keywordMatcher: CompiledKeywordMatcher?
            if blockKeywordsAcrossApps {
                var allKeywords = config.webFilter.blockedKeywords
                let safeRemoteProcessKeywords = remoteBundle.keywords.filter { raw in
                    let kw = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !kw.isEmpty,
                          !ContextBrain.ambiguousKeywords.contains(kw),
                          !RemoteBlocklistParser.noisyRemoteKeywordExclusions.contains(kw)
                    else { return false }
                    return ContextBrain.hardExplicitKeywords.contains(kw) || (!kw.contains(" ") && kw.count >= 6)
                }
                allKeywords.formUnion(safeRemoteProcessKeywords)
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
        let allManagedBrowserIDs = Self.allManagedBrowserIDsLower
        let allowedManagedBrowserIDs = compiledRules.allowedManagedBrowserIDs
        let normalizedBlockedSettingsItems = compiledRules.normalizedBlockedSettingsItems
        let compiledKeywordMatcher = compiledRules.keywordMatcher
        let isAuditLearningMode = config.appBlocker.newAppGuardMode == .auditLearning

        var matchedInstanceKeys = Set<ProcessInstanceKey>()
        var activeCleanKeys = Set<CleanProcessKey>()
        var activeDryRunKeys = Set<DryRunProcessKey>()
        activeCleanKeys.reserveCapacity(running.count)
        var sentSIGTERM: [pid_t] = []
        var sentSIGKILL: [pid_t] = []
        var terminatedDescriptions: [String] = []
        var terminatedEvents: [TerminatedProcessEvent] = []
        var dryRunAuditEvents: [TerminatedProcessEvent] = []

        for proc in running {
            // Transient I/O inspection error must never cause a false-positive kill.
            if proc.codeSignatureStatus == .indeterminateIoError {
                continue
            }

            let instanceKey = ProcessInstanceKey(proc)
            let cleanKey = CleanProcessKey(proc)
            let hasPendingGrace = pendingGraceKeys.contains(instanceKey)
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

            guard !Self.isProtected(
                proc,
                compiledProtection: compiledProtection,
                selfPID: selfPID,
                selfTeamID: selfTeamID,
                selfPinnedLeafCertSHA256: selfPinnedLeafCertSHA256,
                selfCDHashHex: selfCDHashHex
            ) else {
                if !hasPendingGrace {
                    localCleanCache.insert(cleanKey)
                    activeCleanKeys.insert(cleanKey)
                }
                continue
            }

            // Use cryptographically verified signingIdentifier when backed by a trusted authority
            // (Apple, MAS, Developer ID, or pinned local signer) to block ad-hoc/self-signed spoofing.
            let hasTrustedSig = proc.codeSignatureStatus == .validTrusted && proc.hasTrustedSigningAuthorityEffective
            let verifiedIDLower = hasTrustedSig
                ? (proc.signingIdentifier ?? proc.bundleIdentifier)?.lowercased()
                : nil
            let isAppleSigned = hasTrustedSig && proc.trustOrigin == .applePlatform

            let matchedManagedBrowserKind = verifiedIDLower.flatMap {
                ManagedBrowserKind.matchingKind(forBundleOrSigningID: $0)
            }
            let isAuthenticManagedBrowserIdentity: Bool = {
                guard hasTrustedSig, let sidLower = verifiedIDLower else {
                    return false
                }
                guard matchedManagedBrowserKind != nil || allManagedBrowserIDs.contains(sidLower) else {
                    return false
                }
                if let expectedTeam = AppBundleInspector.expectedManagedBrowserTeamID(forSigningIdentifier: sidLower) {
                    guard case let .developerID(actualTeam) = proc.trustOrigin,
                          actualTeam == expectedTeam,
                          AppBundleInspector.isCanonicalManagedBrowserLocation(proc.executablePath, forSigningIdentifier: sidLower)
                    else {
                        return false
                    }
                }
                return true
            }()

            let isKnownManagedBrowser = isAuthenticManagedBrowserIdentity
            let isAllowedManagedBrowser = isAuthenticManagedBrowserIdentity
                && ((matchedManagedBrowserKind.map { config.browserHardening.allowedManagedBrowsers.contains($0) } ?? false)
                    || (verifiedIDLower.map { allowedManagedBrowserIDs.contains($0) } ?? false))
            let hitDisallowedManagedBrowser = blockDisallowedManagedBrowsers && isKnownManagedBrowser && !isAllowedManagedBrowser
            let isSafari = isAppleSigned && verifiedIDLower == Self.safariBundleID.lowercased()
            let isAppleSystemAppExtension = isAppleSigned
                && AppBundleInspector.isSystemLocation(proc.executablePath)
                && proc.executablePath.lowercased().contains(".appex/")
                && !proc.declaresHTTPHandler
                && !proc.hasEmbeddedWebEngine
            let normalizedExecutablePath = proc.normalizedExecutablePathLower
            let isApprovedStandaloneBinary = proc.codeSignatureStatus != .tampered
                && !proc.declaresHTTPHandler
                && !proc.hasEmbeddedWebEngine
                && !normalizedExecutablePath.isEmpty
                && normalizedApproved.contains(normalizedExecutablePath)
            let isApprovedLegacyApp = (hasTrustedSig && Self.matchesVerifiedIdentity(process: proc, targets: normalizedApproved))
                || isApprovedStandaloneBinary
            let trustEval = Self.evaluateTrustRules(
                for: proc,
                rules: compiledTrustRules,
                hasTrustedSig: hasTrustedSig,
                legacyApproved: isApprovedLegacyApp
            )
            let isTrustedScannerBinary = config.webFilter.trustedScannerBinaryRules.contains { rule in
                guard !normalizedExecutablePath.isEmpty,
                      AppBundleInspector.canonicalResolvedPath(proc.executablePath) == rule.canonicalPath
                else { return false }
                if let expectedSig = rule.signingIdentifier, !expectedSig.isEmpty {
                    guard hasTrustedSig, proc.signingIdentifier?.lowercased() == expectedSig.lowercased() else { return false }
                }
                if let expectedCD = rule.cdHash, !expectedCD.isEmpty {
                    guard proc.cdHashHex?.lowercased() == expectedCD.lowercased() else { return false }
                }
                return true
            }
            let isTrustedScannerApp = (hasTrustedSig && Self.matchesVerifiedIdentity(process: proc, targets: normalizedTrustedScannerApps))
                || isTrustedScannerBinary
            let isSafeAppleApp = isAppleSigned
                && AppBundleInspector.isSystemLocation(proc.executablePath)
                && (verifiedIDLower.map { config.webFilter.isEffectivelyAutoTrustedAppleApp($0) } ?? false)
            let resolvedExecPath = AppBundleInspector.canonicalResolvedPath(proc.executablePath)
            let isAppleDeveloperTool = isAppleSigned
                && !AppBundleInspector.isTransientDownloadLocation(resolvedExecPath)
                && ((proc.signingIdentifier?.hasPrefix("com.apple.dt.") == true
                        && (AppBundleInspector.isSystemLocation(resolvedExecPath) || Self.isAppleDeveloperToolchainPath(resolvedExecPath)))
                    || (Self.isAppleDeveloperToolchainPath(resolvedExecPath)
                        && proc.signingIdentifier?.hasPrefix("com.apple.") == true))
            let isVerifiedAppleSystemLocation = (isAppleSigned && AppBundleInspector.isSystemLocation(proc.executablePath))
                || isAppleDeveloperTool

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

            let ancestryChain = ProcessAncestryResolver.resolve(for: proc.pid, in: resolveAncestryTable())
            let hasTaintedDropAncestor = ancestryChain.hasQuarantinedOrTransientAncestor
                || ancestryChain.hasUnmanagedBrowserAncestor

            let isDevWorkspaceExempt: Bool = {
                guard !safeWorkspaces.isEmpty,
                      !proc.hasQuarantineXattr,
                      !hasTaintedDropAncestor,
                      proc.hardlinkCount == 1,
                      !AppBundleInspector.isTransientDownloadLocation(proc.executablePath)
                else {
                    return false
                }
                let resolvedLower = AppBundleInspector.canonicalResolvedPath(proc.executablePath).lowercased()
                return safeWorkspaces.contains { ws in
                    let wsLower = ws.folderPath.lowercased()
                    return resolvedLower == wsLower || resolvedLower.hasPrefix(wsLower + "/")
                }
            }()
            let isHighRiskProcess = isKnownManagedBrowser
                || isSafari
                || proc.declaresHTTPHandler
                || proc.hasEmbeddedWebEngine
            let hitTamperedSignature = proc.codeSignatureStatus == .tampered
            let hitDyldTamper = proc.suspiciousDyldReason != nil
                && config.hasActiveRestrictions
                && !isVerifiedAppleSystemLocation
                && !(isDevWorkspaceExempt && !isHighRiskProcess)
            let launchFlagViolation: String? = {
                guard launchFlagGuardActive, !proc.commandLineArgs.isEmpty else { return nil }
                let procMap = resolveProcByPID()
                let parentExec = ancestryChain.nearestNonWrapperParent?.executablePath
                    ?? procMap[proc.ppid]?.executablePath
                return BrowserLaunchFlagGuard.evaluate(
                    executablePath: proc.executablePath,
                    bundleIdentifier: proc.bundleIdentifier,
                    signingIdentifier: proc.signingIdentifier,
                    args: proc.commandLineArgs,
                    parentExecutablePath: parentExec,
                    config: config
                )
            }()

            let hitUnmanagedList = blockBrowsers
                && !isAllowedManagedBrowser
                && !isAppleSystemAppExtension
                && Self.matches(process: proc, compiled: compiledBrowsers)
            let hitSafariBlock = blockSafari && isSafari
            let hitHeuristicBrowser = heuristicBrowsers
                && proc.declaresHTTPHandler
                && !isAllowedManagedBrowser
                && (!isSafari || blockSafari)
            let hitEmbeddedWeb = blockEmbeddedWeb
                && proc.hasEmbeddedWebEngine
                && !isAllowedManagedBrowser
                && !isVerifiedAppleSystemLocation
                && !trustEval.allowsEmbeddedWebEngine
                && !underAllowanceBreak
            let selfUpdateParent: RunningProcessInfo? = {
                guard newAppGuard else { return nil }
                let procMap = resolveProcByPID()
                if let direct = proc.ppid > 1 ? procMap[proc.ppid] : nil {
                    if !ProcessAncestryChain.wrapperProcessNamesLower.contains(direct.processName.lowercased()) {
                        return direct
                    }
                }
                if let unwrapped = ancestryChain.nearestNonWrapperParent {
                    return procMap[unwrapped.pid]
                }
                return nil
            }()
            let isSafeSelfUpdate: Bool = newAppGuard
                && !installWindowActive
                && !isDevWorkspaceExempt
                && !isVerifiedAppleSystemLocation
                && !isAllowedManagedBrowser
                && !isSafari
                && !trustEval.allowsNewAppGuard
                && SafeSelfUpdateEvaluator.matchChannel(
                    for: proc,
                    parent: selfUpdateParent,
                    config: config
                ) != nil
            let isTransientLocation = AppBundleInspector.isTransientDownloadLocation(proc.executablePath)
            let isStrictLockdownMode = config.appBlocker.effectiveProtectionMode == .strictLockdown
            let isWebAndDownloaderScope = !isStrictLockdownMode && config.appBlocker.smartQuarantineScope == .webAndDownloaderApps
            let smartRiskLabel = Self.smartQuarantineRiskLabel(for: proc)
            let isNewAppGuardTarget: Bool
            if isStrictLockdownMode {
                isNewAppGuardTarget = true
            } else if isWebAndDownloaderScope {
                isNewAppGuardTarget = smartRiskLabel != nil
            } else {
                isNewAppGuardTarget = proc.isInsideAppBundle
                    || isTransientLocation
                    || proc.hasQuarantineXattr
                    || hasTaintedDropAncestor
                    || proc.declaresHTTPHandler
                    || proc.hasEmbeddedWebEngine
                    || smartRiskLabel != nil
            }
            let hitNewAppGuard = newAppGuard
                && isNewAppGuardTarget
                && !installWindowActive
                && !isDevWorkspaceExempt
                && !isSafeSelfUpdate
                && !isVerifiedAppleSystemLocation
                && !isAllowedManagedBrowser
                && !isSafari
                && !trustEval.allowsNewAppGuard
            let hitAlwaysApp = blockAlwaysApps && !underAllowanceBreak && Self.matches(process: proc, compiled: compiledAlwaysApps)
            let hitFocusApp = blockFocusApps && !underAllowanceBreak && Self.matches(process: proc, compiled: compiledApps)
            let hitTamperTool = hitTamperedSignature
                || hitDyldTamper
                || launchFlagViolation != nil
                || (blockAntiTamperTools && Self.matches(process: proc, compiled: Self.compiledAntiTamperTargets))
            let hitVPNOrProxy = blockVPNAndProxyApps && Self.matches(process: proc, compiled: Self.compiledVPNAndProxyTargets)
            let hitIPhoneMirroring = blockIPhoneMirroring && Self.matches(process: proc, compiled: Self.compiledIPhoneMirroringTargets)
            let hitVMOrRemoteDesktop = blockVMsAndRemoteDesktop && Self.matches(process: proc, compiled: Self.compiledVMAndRemoteDesktopTargets)
            let sshTunnelViolation: String? = sshTunnelGuardActive
                ? SSHTunnelFlagGuard.evaluate(
                    executablePath: proc.executablePath,
                    args: proc.commandLineArgs,
                    config: config
                )
                : nil
            let hitSSHTunnel = sshTunnelViolation != nil
            let hitSettingsExtensionPane = blockSettingsExtensions
                ? Self.matchingProtectedSettingsExtension(
                    for: proc,
                    config: config,
                    normalizedBlockedSettingsItems: normalizedBlockedSettingsItems,
                    context: settingsGuardContext
                )
                : nil
            let keywordScopeMatchesProcess: Bool = {
                if config.webFilter.keywordScope == .allApps { return true }
                if proc.declaresHTTPHandler || proc.hasEmbeddedWebEngine { return true }
                let idLower = (proc.bundleIdentifier ?? proc.signingIdentifier ?? "").lowercased()
                let nameLower = proc.processName.lowercased()
                if WebFilterPolicy.keywordExemptionBlockedBrowserAndSocialTokens.contains(where: { idLower.contains($0) || nameLower.contains($0) }) {
                    return true
                }
                let execPathLower = normalizedExecutablePath.lowercased()
                return config.webFilter.extraScannedAppIdentifiers.contains { raw in
                    let tok = raw.lowercased()
                    return (!idLower.isEmpty && idLower == tok) || (!execPathLower.isEmpty && execPathLower == tok) || nameLower == tok
                }
            }()
            let hitKeyword = compiledKeywordMatcher.map { matcher in
                keywordScopeMatchesProcess && !isTrustedScannerApp && !isSafeAppleApp && !isVerifiedAppleSystemLocation && Self.matchesCompiledKeyword(matcher, process: proc)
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
                || hitIPhoneMirroring
                || hitVMOrRemoteDesktop
                || hitSSHTunnel
                || hitSettingsExtensionPane != nil
                || hitKeyword
            let anyNonTier6Block = hitUnmanagedList
                || hitDisallowedManagedBrowser
                || hitSafariBlock
                || hitAlwaysApp
                || hitFocusApp
                || hitTamperTool
                || hitVPNOrProxy
                || hitIPhoneMirroring
                || hitVMOrRemoteDesktop
                || hitSSHTunnel
                || hitSettingsExtensionPane != nil
                || hitKeyword
            let isCircuitBreakerTier6Audit = demoteTier6ToAudit
                && !anyNonTier6Block
                && (hitNewAppGuard || hitHeuristicBrowser || hitEmbeddedWeb)
            let isPureLearningAuditHit = (isAuditLearningMode && hitNewAppGuard && !anyHardOrEnforcedBlock)
                || isCircuitBreakerTier6Audit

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
            } else if let launchFlagViolation {
                reasonTag = "Anti-Tamper Shield (\(launchFlagViolation))"
                deepLinkTab = "browserHardening"
            } else if let dyldReason = proc.suspiciousDyldReason, hitDyldTamper {
                reasonTag = "Anti-Tamper Shield (\(dyldReason))"
                deepLinkTab = "cooldownShield"
            } else if hitTamperedSignature {
                reasonTag = "Anti-Tamper Shield (Tampered Binary)"
                deepLinkTab = "cooldownShield"
            } else if hitUnmanagedList || hitHeuristicBrowser || hitSafariBlock {
                reasonTag = isCircuitBreakerTier6Audit
                    ? "Unmanaged Browser Watchdog (Circuit Breaker Safe Mode)"
                    : "Unmanaged Browser Watchdog"
                deepLinkTab = "browserHardening"
            } else if hitTamperTool {
                reasonTag = "Anti-Tamper Shield"
                deepLinkTab = "cooldownShield"
            } else if hitVPNOrProxy {
                reasonTag = "VPN & Proxy Bypass Shield"
                deepLinkTab = "cooldownShield"
            } else if hitIPhoneMirroring {
                reasonTag = "Escape-Hatch Shield (iPhone Mirroring)"
                deepLinkTab = "cooldownShield"
            } else if hitVMOrRemoteDesktop {
                reasonTag = "Escape-Hatch Shield (VM / Remote Desktop)"
                deepLinkTab = "cooldownShield"
            } else if let sshTunnelViolation {
                reasonTag = "Escape-Hatch Shield (\(sshTunnelViolation))"
                deepLinkTab = "cooldownShield"
            } else if hitAlwaysApp {
                let candidateKeys = [
                    proc.bundleIdentifier,
                    proc.signingIdentifier,
                    proc.processName,
                    proc.bundleName,
                    proc.bundleDisplayName,
                ].compactMap { $0 }.map(PolicyConfiguration.canonicalAppToken)
                if let customReason = candidateKeys.compactMap({ extraBlockedAppReasons[$0] }).first {
                    reasonTag = customReason
                    deepLinkTab = "focusSchedules"
                } else {
                    reasonTag = "24/7 App Block"
                    deepLinkTab = "appBlocker"
                }
            } else if hitFocusApp {
                reasonTag = "Focus App Block"
                deepLinkTab = "focusSchedules"
            } else if hitEmbeddedWeb {
                reasonTag = isCircuitBreakerTier6Audit
                    ? "Unapproved Embedded Web Engine (Circuit Breaker Safe Mode)"
                    : "Unapproved Embedded Web Engine"
                deepLinkTab = "browserHardening"
            } else if hitNewAppGuard {
                if isCircuitBreakerTier6Audit {
                    reasonTag = "New-App Guard (Circuit Breaker Safe Mode)"
                } else if isPureLearningAuditHit {
                    reasonTag = smartRiskLabel.map { "New-App Guard (Learning · \($0))" } ?? "New-App Guard (Learning)"
                } else {
                    reasonTag = smartRiskLabel.map { "New-App Guard · \($0)" } ?? "New-App Guard"
                }
                deepLinkTab = "appBlocker"
            } else {
                reasonTag = "Process Keyword Filter"
                deepLinkTab = "webFilter"
            }
            let displayName = proc.bundleDisplayName ?? proc.processName
            let verifiedIdentifier = proc.hasValidCodeSignature
                ? (proc.signingIdentifier ?? proc.bundleIdentifier)
                : proc.bundleIdentifier
            let isTamperEvent = hitSettingsExtensionPane != nil
                || hitTamperTool
                || hitVPNOrProxy
                || hitIPhoneMirroring
                || hitVMOrRemoteDesktop
                || hitSSHTunnel
            let isBrowserOrWebEngine = proc.declaresHTTPHandler
                || proc.hasEmbeddedWebEngine
                || proc.linksWebKitFramework
                || proc.isIOSAppWrapper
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
                let chosenParent = ancestryChain.nearestNonWrapperParent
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
                    parentDisplayName: chosenParent?.displayName,
                    parentAppGroupKey: chosenParent?.appGroupKey,
                    ancestryChain: ancestryChain.displayChain,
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

            matchedInstanceKeys.insert(instanceKey)
            let effectiveGrace = isTamperEvent
                ? tamperGracePeriod
                : gracePeriod
            let expectedSec: UInt64? = proc.startSec > 0 ? proc.startSec : nil
            let expectedUsec: UInt64? = proc.startSec > 0 ? proc.startUsec : nil

            if effectiveGrace <= 0 {
                lock.lock()
                pendingGraceSince.removeValue(forKey: instanceKey)
                lock.unlock()
                let termOK = controller.sendSignal(SIGTERM, to: proc.pid, expectedStartSec: expectedSec, expectedStartUsec: expectedUsec)
                let killOK = controller.sendSignal(SIGKILL, to: proc.pid, expectedStartSec: expectedSec, expectedStartUsec: expectedUsec)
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
            let firstTermAt = pendingGraceSince[instanceKey]
            if let firstTermAt {
                if now.timeIntervalSince(firstTermAt) >= effectiveGrace {
                    pendingGraceSince.removeValue(forKey: instanceKey)
                    lock.unlock()
                    if controller.sendSignal(SIGKILL, to: proc.pid, expectedStartSec: expectedSec, expectedStartUsec: expectedUsec) {
                        sentSIGKILL.append(proc.pid)
                    }
                } else {
                    lock.unlock()
                }
            } else {
                pendingGraceSince[instanceKey] = now
                lock.unlock()
                if controller.sendSignal(SIGTERM, to: proc.pid, expectedStartSec: expectedSec, expectedStartUsec: expectedUsec) {
                    sentSIGTERM.append(proc.pid)
                    terminatedDescriptions.append("\(displayName) (\(reasonTag))")
                    terminatedEvents.append(makeEvent())
                }
            }
        }

        lock.lock()
        pendingGraceSince = pendingGraceSince.filter { matchedInstanceKeys.contains($0.key) }
        auditedDryRunKeys = (isAuditLearningMode || demoteTier6ToAudit) ? activeDryRunKeys : []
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

    public static func smartQuarantineRiskLabel(for proc: RunningProcessInfo) -> String? {
        if proc.declaresHTTPHandler {
            return "Browser"
        }
        if proc.hasEmbeddedWebEngine {
            return "Embedded Browser (Electron/CEF)"
        }
        if proc.isIOSAppWrapper {
            return "iOS App"
        }
        if proc.hasMediaDownloaderOrP2P {
            return proc.mediaDownloaderSignal ?? "Media Downloader"
        }
        if let standalone = AppBundleInspector.detectStandaloneMediaDownloaderSignal(
            executablePath: proc.executablePath,
            processName: proc.processName,
            commandLineArgs: proc.commandLineArgs
        ) {
            return standalone
        }
        if proc.linksWebKitFramework {
            return "In-App Browser (WebKit)"
        }
        return nil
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
                    matched = proc.codeSignatureStatus != .tampered
                        && proc.cdHashHex?.lowercased() == expectedHash
                } else {
                    matched = proc.codeSignatureStatus != .tampered
                        && proc.normalizedExecutablePathLower == rule.valueLower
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

    private static let officialSelfIdentifiers: Set<String> = [
        "com.blockerlab.coreguard",
        "com.blockerlab.coreguard.app",
        "com.blockerlab.coreguard.agent",
        "com.blockerlab.coreguard.native-host",
        "coreguardd",
    ]

    private static func isEd25519VerifiedCoreVetoBundle(forExecutablePath path: String, cdHashHex: String?) -> Bool {
        let lower = path.lowercased()
        guard let range = lower.range(of: "/coreguardapp.app/contents/") else {
            return false
        }
        let bundlePathEnd = path.index(path.startIndex, offsetBy: lower.distance(from: lower.startIndex, to: range.lowerBound) + "/coreguardapp.app".count)
        let bundlePath = String(path[..<bundlePathEnd])
        let bundleURL = URL(fileURLWithPath: bundlePath, isDirectory: true)
        let sigURL = bundleURL.deletingLastPathComponent().appendingPathComponent("ReleaseSignature.json", isDirectory: false)
        guard FileManager.default.fileExists(atPath: sigURL.path) else {
            return false
        }
        let cacheKey = "\(bundlePath)|\(cdHashHex?.lowercased() ?? "")"
        if let cached = verifiedReleaseBundleCache.get(cacheKey) {
            return cached
        }

        let verified: Bool
        do {
            _ = try ReleaseSignatureVerifier.verifyBundle(
                at: bundleURL,
                signatureFileURL: sigURL,
                minimumVersion: nil,
                publicKeyBase64: ReleaseSignatureVerifier.officialPublicKeyBase64
            )
            verified = true
        } catch {
            verified = false
        }
        verifiedReleaseBundleCache.set(verified, forKey: cacheKey)
        return verified
    }

    private static func isProtected(
        _ proc: RunningProcessInfo,
        compiledProtection: CompiledProtectionSet,
        selfPID: pid_t,
        selfTeamID: String?,
        selfPinnedLeafCertSHA256: String?,
        selfCDHashHex: String?
    ) -> Bool {
        if proc.pid <= 1 || proc.pid == selfPID {
            return true
        }
        if proc.executablePath == "/sbin/launchd" || proc.executablePath == CoreGuardPaths.daemonBinaryPath {
            return true
        }

        if proc.codeSignatureStatus != .tampered {
            if let selfCD = selfCDHashHex, !selfCD.isEmpty,
               let procCD = proc.cdHashHex, selfCD.caseInsensitiveCompare(procCD) == .orderedSame
            {
                return true
            }

            if let sid = (proc.signingIdentifier ?? proc.bundleIdentifier)?.lowercased(),
               officialSelfIdentifiers.contains(sid)
            {
                if proc.normalizedExecutablePathLower.hasPrefix("/applications/coreguardapp.app/contents/") {
                    if let attrs = try? FileManager.default.attributesOfItem(atPath: proc.executablePath),
                       (attrs[.ownerAccountID] as? NSNumber)?.intValue == 0
                    {
                        return true
                    }
                }
                if isEd25519VerifiedCoreVetoBundle(forExecutablePath: proc.executablePath, cdHashHex: proc.cdHashHex) {
                    return true
                }
            }
            if proc.normalizedExecutablePathLower == "/applications/coreguardapp.app/contents/macos/coreguardapp"
                || proc.normalizedExecutablePathLower == "/applications/coreguardapp.app/contents/helpers/coreguardd"
                || proc.normalizedExecutablePathLower == "/applications/coreguardapp.app/contents/helpers/coreguard-native-host"
            {
                if let attrs = try? FileManager.default.attributesOfItem(atPath: proc.executablePath),
                   (attrs[.ownerAccountID] as? NSNumber)?.intValue == 0
                {
                    return true
                }
            }
        }

        guard proc.codeSignatureStatus == .validTrusted, proc.hasTrustedSigningAuthorityEffective else {
            return false
        }

        if let sid = (proc.signingIdentifier ?? proc.bundleIdentifier)?.lowercased(),
           officialSelfIdentifiers.contains(sid)
        {
            switch proc.trustOrigin {
            case .applePlatform:
                return true
            case let .developerID(teamID):
                return selfTeamID == nil || selfTeamID == teamID
            case let .pinnedLocalMachineSigner(leafSHA256):
                return selfPinnedLeafCertSHA256 == nil || selfPinnedLeafCertSHA256?.lowercased() == leafSHA256.lowercased()
            case .macAppStore, .untrusted:
                return false
            }
        }

        // Only exempt user-configured App Protector companion apps when their canonical .app bundle path,
        // signing/bundle identifier, and pinned Team ID (if recorded) all match a trusted signature.
        for rule in compiledProtection.protectedAppRules {
            let insideBundle = proc.normalizedExecutablePathLower == rule.normalizedBundlePathLower
                || proc.normalizedExecutablePathLower.hasPrefix(rule.normalizedBundlePathLower + "/contents/")
            guard insideBundle else { continue }
            let idMatches = proc.signingIdentifier?.lowercased() == rule.bundleIDLower
                || proc.bundleIdentifier?.lowercased() == rule.bundleIDLower
            guard idMatches else { continue }
            if let expectedTeam = rule.pinnedTeamIDUpper {
                guard proc.teamIdentifier?.uppercased() == expectedTeam else { continue }
            }
            return true
        }

        // Essential macOS system daemons & UI components (Finder, Dock, mDNSResponder, etc.)
        // MUST carry an Apple platform anchor (`anchor apple`), never third-party or self-signed certs.
        if proc.trustOrigin == .applePlatform {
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
                if compiledProtection.exactAppleLowerTokens.contains(lower) {
                    return true
                }
                let canon = PolicyConfiguration.canonicalAppToken(lower)
                if PolicyConfiguration.coreProtectedSystemAndSelfTokens.contains(canon) {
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

    /// Matches canonical Apple developer toolchain paths (Command Line Tools, Toolchains,
    /// Xcode.app, and versioned Xcode-*.app installs).
    public static func isAppleDeveloperToolchainPath(_ resolvedPath: String) -> Bool {
        resolvedPath.hasPrefix("/Library/Developer/CommandLineTools/")
            || resolvedPath.hasPrefix("/Library/Developer/Toolchains/")
            || resolvedPath.hasPrefix("/Applications/Xcode.app/")
            || resolvedPath.hasPrefix("/Applications/Xcode-")
    }
}

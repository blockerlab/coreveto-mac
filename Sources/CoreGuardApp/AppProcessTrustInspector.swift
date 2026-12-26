import AppKit
import Darwin
import Foundation
@preconcurrency import Security

@_silgen_name("csops")
private func appTrustCSOps(
    _ pid: pid_t,
    _ ops: UInt32,
    _ useraddr: UnsafeMutableRawPointer?,
    _ usersize: Int
) -> Int32

/// Cryptographic code-signing trust verifier for running macOS UI applications and extensions
/// inspected by `ContentKeywordScanner` and `SettingsInputInterceptor` (`SEC-11`).
///
/// Uses a 2-tier Santa-inspired cache:
/// - **L1 (Live Process):** keyed by `(pid, startSec, startUsec, canonicalPath)` + fast `csops(CS_OPS_STATUS)` check.
/// - **L2 (Vnode LRU):** keyed by `(canonicalPath, dev, ino, mtime, ctime, size)` with bounded LRU eviction.
public enum AppProcessTrustInspector {
    private static let csOpsStatus: UInt32 = 0
    private static let csValid: UInt32 = 0x0000_0001
    private static let csDebugged: UInt32 = 0x1000_0000

    public struct TrustProfile: Equatable, Sendable {
        public let canonicalPath: String
        public let isValidSignature: Bool
        public let signingIdentifier: String?
        public let teamIdentifier: String?
        public let cdHashHex: String?
        public let isApplePlatform: Bool
        public let isMacAppStore: Bool
        public let isDeveloperID: Bool
        public let isSelfMatching: Bool

        public var isTrustedSigningAuthority: Bool {
            isValidSignature && (isApplePlatform || isMacAppStore || isDeveloperID || isSelfMatching)
        }
    }

    private struct LiveProcessKey: Hashable {
        let pid: pid_t
        let startSec: UInt64
        let startUsec: UInt64
        let canonicalPath: String
    }

    private struct VnodeKey: Hashable {
        let canonicalPath: String
        let dev: Int32
        let ino: UInt64
        let mtimeSec: Int
        let mtimeNSec: Int
        let ctimeSec: Int
        let ctimeNSec: Int
        let size: Int64
    }

    private struct L1Entry {
        let profile: TrustProfile
        let hadValidCSFlag: Bool
        let wasDebugged: Bool
        var lastAccessSeq: UInt64
    }

    private struct L2Entry {
        let profile: TrustProfile
        let expiresAt: Date
        var lastAccessSeq: UInt64
    }

    private final class CacheBox: @unchecked Sendable {
        private let lock = NSLock()
        private var l1Entries: [LiveProcessKey: L1Entry] = [:]
        private var l2Entries: [VnodeKey: L2Entry] = [:]
        private var accessSeq: UInt64 = 0

        func lookupL1(key: LiveProcessKey, currentCSFlags: UInt32?) -> TrustProfile? {
            lock.withLock {
                guard var entry = l1Entries[key] else { return nil }
                if let flags = currentCSFlags {
                    let isValid = (flags & AppProcessTrustInspector.csValid) != 0
                    let isDebugged = (flags & AppProcessTrustInspector.csDebugged) != 0
                    if (entry.hadValidCSFlag && !isValid) || (!entry.wasDebugged && isDebugged) {
                        l1Entries.removeValue(forKey: key)
                        return nil
                    }
                }
                accessSeq &+= 1
                entry.lastAccessSeq = accessSeq
                l1Entries[key] = entry
                return entry.profile
            }
        }

        func lookupL2(key: VnodeKey, now: Date) -> TrustProfile? {
            lock.withLock {
                guard var entry = l2Entries[key] else { return nil }
                if now >= entry.expiresAt {
                    l2Entries.removeValue(forKey: key)
                    return nil
                }
                accessSeq &+= 1
                entry.lastAccessSeq = accessSeq
                l2Entries[key] = entry
                return entry.profile
            }
        }

        func storeL1(key: LiveProcessKey, profile: TrustProfile, currentCSFlags: UInt32?, maxEntries: Int) {
            lock.withLock {
                if l1Entries.count >= maxEntries {
                    let dropCount = max(1, l1Entries.count / 4)
                    let oldest = l1Entries
                        .sorted { $0.value.lastAccessSeq < $1.value.lastAccessSeq }
                        .prefix(dropCount)
                        .map(\.key)
                    for k in oldest { l1Entries.removeValue(forKey: k) }
                }
                accessSeq &+= 1
                let hadValid: Bool
                let wasDebugged: Bool
                if let flags = currentCSFlags {
                    hadValid = (flags & AppProcessTrustInspector.csValid) != 0
                    wasDebugged = (flags & AppProcessTrustInspector.csDebugged) != 0
                } else {
                    hadValid = profile.isValidSignature
                    wasDebugged = false
                }
                l1Entries[key] = L1Entry(
                    profile: profile,
                    hadValidCSFlag: hadValid,
                    wasDebugged: wasDebugged,
                    lastAccessSeq: accessSeq
                )
            }
        }

        func storeL2(key: VnodeKey, profile: TrustProfile, now: Date, ttl: TimeInterval, maxEntries: Int) {
            lock.withLock {
                if l2Entries.count >= maxEntries {
                    l2Entries = l2Entries.filter { now < $0.value.expiresAt }
                    if l2Entries.count >= maxEntries {
                        let dropCount = max(1, l2Entries.count / 4)
                        let oldest = l2Entries
                            .sorted { $0.value.lastAccessSeq < $1.value.lastAccessSeq }
                            .prefix(dropCount)
                            .map(\.key)
                        for k in oldest { l2Entries.removeValue(forKey: k) }
                    }
                }
                accessSeq &+= 1
                l2Entries[key] = L2Entry(
                    profile: profile,
                    expiresAt: now.addingTimeInterval(ttl),
                    lastAccessSeq: accessSeq
                )
            }
        }

        func clear() {
            lock.withLock {
                l1Entries.removeAll()
                l2Entries.removeAll()
            }
        }
    }

    private final class RequirementsBox: @unchecked Sendable {
        let applePlatform: SecRequirement?
        let macAppStore: SecRequirement?
        let developerID: SecRequirement?

        init() {
            self.applePlatform = AppProcessTrustInspector.createRequirement("anchor apple")
            self.macAppStore = AppProcessTrustInspector.createRequirement(
                "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9]"
            )
            self.developerID = AppProcessTrustInspector.createRequirement(
                "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13]"
            )
        }
    }

    private static let l2CacheTTLSeconds: TimeInterval = 300.0
    private static let maxL1Entries = 512
    private static let maxL2Entries = 1_024
    private static let cache = CacheBox()
    private static let requirements = RequirementsBox()

    private static func readStartTime(pid: pid_t) -> (UInt64, UInt64)? {
        guard pid > 1 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let rc = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard rc == size else { return nil }
        return (UInt64(info.pbi_start_tvsec), UInt64(info.pbi_start_tvusec))
    }

    private static func readCSFlags(pid: pid_t) -> UInt32? {
        guard pid > 1 else { return nil }
        var flags: UInt32 = 0
        let rc = withUnsafeMutablePointer(to: &flags) { ptr in
            appTrustCSOps(pid, csOpsStatus, ptr, MemoryLayout<UInt32>.size)
        }
        return rc == 0 ? flags : nil
    }

    private static let selfSigningInfo: (signingID: String?, teamID: String?, cdHashHex: String?, bundlePath: String?) = {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(Bundle.main.bundleURL as CFURL, [], &staticCode) == errSecSuccess,
              let code = staticCode,
              SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess
        else {
            return (Bundle.main.bundleIdentifier?.lowercased(), nil, nil, canonicalPath(Bundle.main.bundleURL.path))
        }
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any]
        else {
            return (Bundle.main.bundleIdentifier?.lowercased(), nil, nil, canonicalPath(Bundle.main.bundleURL.path))
        }
        let sid = (info[kSecCodeInfoIdentifier as String] as? String)?.lowercased()
        let tid = info[kSecCodeInfoTeamIdentifier as String] as? String
        let cdHash = (info[kSecCodeInfoUnique as String] as? Data)?.map { String(format: "%02x", $0) }.joined()
        return (sid, tid, cdHash, canonicalPath(Bundle.main.bundleURL.path))
    }()

    private static func createRequirement(_ text: String) -> SecRequirement? {
        var req: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess else {
            return nil
        }
        return req
    }

    public static func canonicalPath(_ rawPath: String) -> String {
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
        if realpath(rawPath, &buf) != nil {
            let utf8Bytes = buf.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }
            let resolved = String(decoding: utf8Bytes, as: UTF8.self)
            if !resolved.isEmpty {
                return resolved
            }
        }
        return URL(fileURLWithPath: rawPath).standardizedFileURL.path
    }

    public static func executablePath(forPID pid: pid_t) -> String? {
        guard pid > 1 else { return nil }
        var buf = [CChar](repeating: 0, count: 4096)
        let len = proc_pidpath(pid, &buf, UInt32(buf.count))
        guard len > 0 else { return nil }
        let bytes = buf.prefix(Int(len)).map { UInt8(bitPattern: $0) }
        let raw = String(decoding: bytes, as: UTF8.self)
        return raw.isEmpty ? nil : raw
    }

    /// Evaluates code-signing trust for a running `NSRunningApplication`, with 60s caching.
    public static func trustProfile(for app: NSRunningApplication) -> TrustProfile? {
        let pid = app.processIdentifier
        guard pid > 1 else { return nil }
        if let path = executablePath(forPID: pid) ?? app.executableURL?.path ?? app.bundleURL?.path {
            return trustProfile(pid: pid, path: path)
        }
        return nil
    }

    /// Evaluates code-signing trust for an arbitrary path/PID (testing & helper API).
    public static func trustProfile(pid: pid_t, path rawPath: String, now: Date = Date()) -> TrustProfile {
        let resolved = canonicalPath(rawPath)
        let isSystemSIPPath = resolved.hasPrefix("/System/")
            || resolved.hasPrefix("/usr/bin/")
            || resolved.hasPrefix("/usr/sbin/")
            || resolved.hasPrefix("/usr/libexec/")
            || resolved.hasPrefix("/usr/lib/")
            || resolved.hasPrefix("/bin/")
            || resolved.hasPrefix("/sbin/")
            || resolved.hasPrefix("/Library/Apple/")
        var st = stat()
        let statOK = stat(resolved, &st) == 0 && (isSystemSIPPath ? st.st_nlink >= 1 : st.st_nlink == 1)
        let startTime = readStartTime(pid: pid)
        let liveFlags = startTime != nil ? readCSFlags(pid: pid) : nil

        let l1Key: LiveProcessKey? = startTime.map {
            LiveProcessKey(pid: pid, startSec: $0.0, startUsec: $0.1, canonicalPath: resolved)
        }
        if let l1Key, let hit = cache.lookupL1(key: l1Key, currentCSFlags: liveFlags) {
            return hit
        }

        let l2Key: VnodeKey? = statOK
            ? VnodeKey(
                canonicalPath: resolved,
                dev: st.st_dev,
                ino: UInt64(st.st_ino),
                mtimeSec: Int(st.st_mtimespec.tv_sec),
                mtimeNSec: Int(st.st_mtimespec.tv_nsec),
                ctimeSec: Int(st.st_ctimespec.tv_sec),
                ctimeNSec: Int(st.st_ctimespec.tv_nsec),
                size: Int64(st.st_size)
            )
            : nil
        if let l2Key, let hit = cache.lookupL2(key: l2Key, now: now) {
            if let l1Key {
                cache.storeL1(key: l1Key, profile: hit, currentCSFlags: liveFlags, maxEntries: maxL1Entries)
            }
            return hit
        }

        let evaluated = evaluateTrust(pid: pid, canonicalPath: resolved, hardlinkSingle: statOK)
        if let l2Key {
            cache.storeL2(key: l2Key, profile: evaluated, now: now, ttl: l2CacheTTLSeconds, maxEntries: maxL2Entries)
        }
        if let l1Key {
            cache.storeL1(key: l1Key, profile: evaluated, currentCSFlags: liveFlags, maxEntries: maxL1Entries)
        }
        return evaluated
    }

    public static func clearCache() {
        cache.clear()
    }

    private static func evaluateTrust(pid: pid_t, canonicalPath: String, hardlinkSingle: Bool) -> TrustProfile {
        let selfPID = ProcessInfo.processInfo.processIdentifier
        guard hardlinkSingle || canonicalPath.hasPrefix("/System/") else {
            return TrustProfile(
                canonicalPath: canonicalPath,
                isValidSignature: false,
                signingIdentifier: nil,
                teamIdentifier: nil,
                cdHashHex: nil,
                isApplePlatform: false,
                isMacAppStore: false,
                isDeveloperID: false,
                isSelfMatching: pid == selfPID
            )
        }

        var staticCode: SecStaticCode?
        var dynamicCode: SecCode?
        if pid > 1 {
            let attrs = [kSecGuestAttributePid as String: pid] as CFDictionary
            if SecCodeCopyGuestWithAttributes(nil, attrs, [], &dynamicCode) == errSecSuccess,
               let dyn = dynamicCode
            {
                _ = SecCodeCopyStaticCode(dyn, [], &staticCode)
            }
        }
        if staticCode == nil {
            let url = URL(fileURLWithPath: canonicalPath)
            _ = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        }

        guard let code = staticCode else {
            return TrustProfile(
                canonicalPath: canonicalPath,
                isValidSignature: false,
                signingIdentifier: nil,
                teamIdentifier: nil,
                cdHashHex: nil,
                isApplePlatform: false,
                isMacAppStore: false,
                isDeveloperID: false,
                isSelfMatching: pid == selfPID
            )
        }

        var isValid = SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess
        if isValid, let dyn = dynamicCode {
            isValid = SecCodeCheckValidity(dyn, [], nil) == errSecSuccess
        }
        guard isValid else {
            return TrustProfile(
                canonicalPath: canonicalPath,
                isValidSignature: false,
                signingIdentifier: nil,
                teamIdentifier: nil,
                cdHashHex: nil,
                isApplePlatform: false,
                isMacAppStore: false,
                isDeveloperID: false,
                isSelfMatching: false
            )
        }

        var infoRef: CFDictionary?
        let infoDict: [String: Any]
        if SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
           let parsed = infoRef as? [String: Any]
        {
            infoDict = parsed
        } else {
            infoDict = [:]
        }

        let signingID = (infoDict[kSecCodeInfoIdentifier as String] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let teamID = infoDict[kSecCodeInfoTeamIdentifier as String] as? String
        let cdHashHex = (infoDict[kSecCodeInfoUnique as String] as? Data)?
            .map { String(format: "%02x", $0) }
            .joined()

        let isApple = requirements.applePlatform.map { SecStaticCodeCheckValidity(code, [], $0) == errSecSuccess } ?? false
        let isMAS = !isApple && (requirements.macAppStore.map { SecStaticCodeCheckValidity(code, [], $0) == errSecSuccess } ?? false)
        let isDevID = !isApple && !isMAS && (requirements.developerID.map { SecStaticCodeCheckValidity(code, [], $0) == errSecSuccess } ?? false)

        var isSelf = (pid > 1 && pid == selfPID)
        if !isSelf {
            if let selfHash = selfSigningInfo.cdHashHex, let cdHashHex, !selfHash.isEmpty, cdHashHex == selfHash {
                isSelf = true
            } else if let selfBundle = selfSigningInfo.bundlePath,
                      let sid = signingID,
                      sid == "com.blockerlab.coreguard.app" || sid == "com.blockerlab.coreguard",
                      canonicalPath.hasPrefix(selfBundle + "/"),
                      let selfTeam = selfSigningInfo.teamID,
                      teamID == selfTeam
            {
                isSelf = true
            }
        }

        return TrustProfile(
            canonicalPath: canonicalPath,
            isValidSignature: true,
            signingIdentifier: signingID,
            teamIdentifier: teamID,
            cdHashHex: cdHashHex,
            isApplePlatform: isApple,
            isMacAppStore: isMAS,
            isDeveloperID: isDevID,
            isSelfMatching: isSelf
        )
    }

    public static func isVerifiedAppleSystemApp(
        _ app: NSRunningApplication,
        expectedSigningIdentifier: String
    ) -> Bool {
        guard let profile = trustProfile(for: app) else { return false }
        return profile.isValidSignature
            && profile.isApplePlatform
            && profile.canonicalPath.hasPrefix("/System/")
            && profile.signingIdentifier == expectedSigningIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    public static func isVerifiedAppleSignedApp(
        _ app: NSRunningApplication,
        expectedSigningIdentifier: String
    ) -> Bool {
        guard let profile = trustProfile(for: app) else { return false }
        let expected = expectedSigningIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let allowedLocation = profile.canonicalPath.hasPrefix("/System/")
            || profile.canonicalPath.hasPrefix("/Applications/")
        return profile.isValidSignature
            && profile.isApplePlatform
            && allowedLocation
            && profile.signingIdentifier == expected
    }

    public static func isVerifiedAppleSystemExecutable(pid: pid_t, executablePath: String) -> Bool {
        let profile = trustProfile(pid: pid, path: executablePath)
        return profile.isValidSignature
            && profile.isApplePlatform
            && profile.canonicalPath.hasPrefix("/System/")
    }

    public static func isVerifiedSelfOrCompanionApp(_ app: NSRunningApplication) -> Bool {
        if app.processIdentifier == ProcessInfo.processInfo.processIdentifier {
            return true
        }
        guard let profile = trustProfile(for: app) else { return false }
        return profile.isSelfMatching
    }

    public static func isTrustedSignedApp(
        _ app: NSRunningApplication,
        expectedBundleIdentifier: String
    ) -> Bool {
        guard let profile = trustProfile(for: app) else { return false }
        let expected = expectedBundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !expected.isEmpty, profile.isTrustedSigningAuthority else { return false }
        if let sid = profile.signingIdentifier, sid == expected {
            return true
        }
        return false
    }
}

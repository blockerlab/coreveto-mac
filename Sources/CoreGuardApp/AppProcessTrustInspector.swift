import AppKit
import Darwin
import Foundation
@preconcurrency import Security

/// Cryptographic code-signing trust verifier for running macOS UI applications and extensions
/// inspected by `ContentKeywordScanner` and `SettingsInputInterceptor` (`SEC-11`).
///
/// Replaces plain bundle-ID / path string checks with verified `SecCode` / `SecStaticCode`
/// trust evaluation cached for 60 seconds per `(pid, canonicalPath, dev, ino, mtime)`.
public enum AppProcessTrustInspector {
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

    private struct CacheKey: Hashable {
        let pid: pid_t
        let canonicalPath: String
        let dev: Int32
        let ino: UInt64
        let mtimeSec: Int
        let mtimeNSec: Int
    }

    private struct CacheEntry {
        let profile: TrustProfile
        let expiresAt: Date
    }

    private final class CacheBox: @unchecked Sendable {
        private let lock = NSLock()
        private var entries: [CacheKey: CacheEntry] = [:]

        func lookup(key: CacheKey, now: Date) -> TrustProfile? {
            lock.withLock {
                if let entry = entries[key], now < entry.expiresAt {
                    return entry.profile
                }
                return nil
            }
        }

        func store(key: CacheKey, profile: TrustProfile, now: Date, ttl: TimeInterval, maxEntries: Int) {
            lock.withLock {
                if entries.count >= maxEntries {
                    entries = entries.filter { $0.value.expiresAt > now }
                    if entries.count >= maxEntries {
                        entries.removeAll(keepingCapacity: true)
                    }
                }
                entries[key] = CacheEntry(profile: profile, expiresAt: now.addingTimeInterval(ttl))
            }
        }

        func clear() {
            lock.withLock {
                entries.removeAll()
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

    private static let cacheTTLSeconds: TimeInterval = 60.0
    private static let maxCacheEntries = 512
    private static let cache = CacheBox()
    private static let requirements = RequirementsBox()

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
        let key = CacheKey(
            pid: pid,
            canonicalPath: resolved,
            dev: statOK ? st.st_dev : 0,
            ino: statOK ? UInt64(st.st_ino) : 0,
            mtimeSec: statOK ? Int(st.st_mtimespec.tv_sec) : 0,
            mtimeNSec: statOK ? Int(st.st_mtimespec.tv_nsec) : 0
        )

        if let hit = cache.lookup(key: key, now: now) {
            return hit
        }

        let evaluated = evaluateTrust(pid: pid, canonicalPath: resolved, hardlinkSingle: statOK)
        cache.store(key: key, profile: evaluated, now: now, ttl: cacheTTLSeconds, maxEntries: maxCacheEntries)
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

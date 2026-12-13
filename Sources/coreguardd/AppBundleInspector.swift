import CorePolicy
import CryptoKit
import Foundation
import Security

/// Inspects macOS `.app` bundles on disk for cryptographic code-signing identity,
/// heuristic browser signatures, embedded web engines, transient paths, and baseline inventory.
public enum AppBundleInspector {
    private static let browserInternalSignatures: Set<String> = [
        "Google Chrome Framework.framework",
        "Microsoft Edge Framework.framework",
        "Brave Browser Framework.framework",
        "Opera Framework.framework",
        "Vivaldi Framework.framework",
        "Arc Framework.framework",
        "XUL",
        "libnss3.dylib",
        "tor.real",
    ]

    private static let systemPathPrefixes: [String] = [
        "/System/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/Library/Apple/",
        "/Library/Developer/CommandLineTools/",
        "/Library/PrivilegedHelperTools/",
    ]

    public struct BundleInspection: Equatable, Sendable {
        public let bundleName: String?
        public let bundleDisplayName: String?
        public let bundleIdentifier: String?
        public let signingIdentifier: String?
        public let hasValidCodeSignature: Bool
        public let hasTrustedSigningAuthority: Bool
        public let cdHashHex: String?
        public let declaresHTTPHandler: Bool
        public let hasEmbeddedWebEngine: Bool
        public let isIOSAppWrapper: Bool

        public init(
            bundleName: String?,
            bundleDisplayName: String?,
            bundleIdentifier: String?,
            signingIdentifier: String?,
            hasValidCodeSignature: Bool,
            hasTrustedSigningAuthority: Bool? = nil,
            cdHashHex: String?,
            declaresHTTPHandler: Bool,
            hasEmbeddedWebEngine: Bool,
            isIOSAppWrapper: Bool = false
        ) {
            self.bundleName = bundleName
            self.bundleDisplayName = bundleDisplayName
            self.bundleIdentifier = bundleIdentifier
            self.signingIdentifier = signingIdentifier
            self.hasValidCodeSignature = hasValidCodeSignature
            self.hasTrustedSigningAuthority = hasTrustedSigningAuthority ?? hasValidCodeSignature
            self.cdHashHex = cdHashHex
            self.declaresHTTPHandler = declaresHTTPHandler
            self.hasEmbeddedWebEngine = hasEmbeddedWebEngine
            self.isIOSAppWrapper = isIOSAppWrapper
        }
    }

    private static let managedBrowserBundleIDsLower: Set<String> = Set(
        BrowserHardeningPolicy.managedBrowserBundleIdentifiers.map { $0.lowercased() }
    )

    private static let managedBrowserEngineSubpaths: [String: String] = [
        "UBF8T346G9": "Contents/Frameworks/Microsoft Edge Framework.framework",
        "EQHXZ8M8AW": "Contents/Frameworks/Google Chrome Framework.framework",
        "KL8N8XSYF4": "Contents/Frameworks/Brave Browser Framework.framework",
        "43AQ936H96": "Contents/MacOS/XUL",
    ]

    public static func inspectAppBundle(at appURL: URL) -> BundleInspection? {
        guard let bundle = Bundle(url: appURL) else {
            return nil
        }

        let fm = FileManager.default
        var wrappedBundleURL: URL? = nil
        let wrappedSymlink = appURL.appendingPathComponent("WrappedBundle", isDirectory: true)
        var isWrappedDir: ObjCBool = false
        if fm.fileExists(atPath: wrappedSymlink.path, isDirectory: &isWrappedDir), isWrappedDir.boolValue {
            wrappedBundleURL = wrappedSymlink.resolvingSymlinksInPath()
        } else {
            let wrapperDir = appURL.appendingPathComponent("Wrapper", isDirectory: true)
            if let wrapperItems = try? fm.contentsOfDirectory(
                at: wrapperDir,
                includingPropertiesForKeys: nil,
                options: [.skipsHiddenFiles]
            ),
               let innerApp = wrapperItems.first(where: { $0.pathExtension == "app" })
            {
                wrappedBundleURL = innerApp
            }
        }

        var loadedInfoDictionaries: [[String: Any]] = []
        if let outerInfo = bundle.infoDictionary {
            loadedInfoDictionaries.append(outerInfo)
        }
        var wrappedInfo: [String: Any]? = nil
        if let wrappedBundleURL {
            let wrappedPlistURL = wrappedBundleURL.appendingPathComponent("Info.plist")
            if let dict = NSDictionary(contentsOf: wrappedPlistURL) as? [String: Any] {
                wrappedInfo = dict
                loadedInfoDictionaries.append(dict)
            } else if let innerInfo = Bundle(url: wrappedBundleURL)?.infoDictionary {
                wrappedInfo = innerInfo
                loadedInfoDictionaries.append(innerInfo)
            }
        }

        let isIOSAppWrapper = wrappedBundleURL != nil
            || loadedInfoDictionaries.contains { dict in
                (dict["DTPlatformName"] as? String)?.lowercased() == "iphoneos"
                    || (dict["LSRequiresIPhoneOS"] as? Bool) == true
            }

        let name = (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? (wrappedInfo?["CFBundleName"] as? String)
            ?? appURL.deletingPathExtension().lastPathComponent
        let displayName = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (wrappedInfo?["CFBundleDisplayName"] as? String)
        let bundleID = bundle.bundleIdentifier
            ?? (wrappedInfo?["CFBundleIdentifier"] as? String)

        var schemes = Set<String>()
        for dict in loadedInfoDictionaries {
            let urlTypes = dict["CFBundleURLTypes"] as? [[String: Any]] ?? []
            for entry in urlTypes {
                if let list = entry["CFBundleURLSchemes"] as? [String] {
                    for scheme in list {
                        schemes.insert(scheme.lowercased())
                    }
                }
            }
        }
        var declaresHTTP = schemes.contains("http") && schemes.contains("https")

        let frameworksDir = appURL.appendingPathComponent("Contents/Frameworks", isDirectory: true)
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let wrappedFrameworksDir = wrappedBundleURL?.appendingPathComponent("Frameworks", isDirectory: true)
        var hasEmbeddedEngine = false

        for dir in [frameworksDir, macOSDir, wrappedFrameworksDir].compactMap({ $0 }) {
            if let items = try? fm.contentsOfDirectory(atPath: dir.path) {
                if items.contains(where: { BrowserHardeningPolicy.embeddedWebEngineFrameworkNames.contains($0) }) {
                    hasEmbeddedEngine = true
                }
                if items.contains(where: { browserInternalSignatures.contains($0) }) {
                    declaresHTTP = true
                }
            }
        }

        let signatureInfo = inspectCodeSignatureDetails(at: appURL, allowManagedBrowserResourceFallback: true)

        return BundleInspection(
            bundleName: name,
            bundleDisplayName: displayName,
            bundleIdentifier: bundleID,
            signingIdentifier: signatureInfo.signingIdentifier,
            hasValidCodeSignature: signatureInfo.isValid,
            hasTrustedSigningAuthority: signatureInfo.isValid && !signatureInfo.isAdHocSignature,
            cdHashHex: signatureInfo.cdHashHex,
            declaresHTTPHandler: declaresHTTP,
            hasEmbeddedWebEngine: hasEmbeddedEngine,
            isIOSAppWrapper: isIOSAppWrapper
        )
    }

    public static func expectedManagedBrowserTeamID(forSigningIdentifier rawID: String) -> String? {
        let normalized = rawID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard managedBrowserBundleIDsLower.contains(normalized) else {
            return nil
        }
        if normalized == "com.google.chrome" || normalized.hasPrefix("com.google.chrome.") {
            return "EQHXZ8M8AW"
        }
        if normalized == "com.microsoft.edgemac"
            || normalized.hasPrefix("com.microsoft.edgemac.")
            || normalized == "com.microsoft.edgespotlight"
            || normalized == "com.microsoft.edgeupdater"
            || normalized == "com.microsoft.edge"
        {
            return "UBF8T346G9"
        }
        if normalized == "com.brave.browser"
            || normalized.hasPrefix("com.brave.browser.")
            || normalized == "com.brave.braveupdater"
        {
            return "KL8N8XSYF4"
        }
        if normalized == "org.mozilla.firefox"
            || normalized == "org.mozilla.plugincontainer"
            || normalized == "org.mozilla.updater"
            || normalized == "org.mozilla.crashreporter"
        {
            return "43AQ936H96"
        }
        return nil
    }

    public static func isManagedBrowserResourceFallbackEligible(
        validityStatus: OSStatus,
        signingIdentifier: String?,
        teamIdentifier: String?,
        bundlePath: String
    ) -> String? {
        guard validityStatus == errSecCSBadResource || validityStatus == errSecCSBadNestedCode else {
            return nil
        }
        guard !isTransientDownloadLocation(bundlePath) else {
            return nil
        }
        guard let signingIdentifier,
              let expectedTeam = expectedManagedBrowserTeamID(forSigningIdentifier: signingIdentifier)
        else {
            return nil
        }
        guard let teamIdentifier = teamIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
              !teamIdentifier.isEmpty,
              teamIdentifier == expectedTeam
        else {
            return nil
        }
        return expectedTeam
    }

    private static func verifyDeveloperIDStaticCode(
        _ staticCode: SecStaticCode,
        expectedTeamID: String,
        flags: SecCSFlags
    ) -> Bool {
        let requirementString = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"\(expectedTeamID)\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(requirementString as CFString, [], &requirement) == errSecSuccess,
              let requirement
        else {
            return false
        }
        return SecStaticCodeCheckValidity(staticCode, flags, requirement) == errSecSuccess
    }

    private static func verifyDeveloperIDCodeSignature(
        at url: URL,
        expectedTeamID: String,
        flags: SecCSFlags
    ) -> Bool {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
              let staticCode
        else {
            return false
        }
        return verifyDeveloperIDStaticCode(staticCode, expectedTeamID: expectedTeamID, flags: flags)
    }

    private static func verifyManagedBrowserEngineIfPresent(in appURL: URL, expectedTeamID: String) -> Bool {
        guard let subpath = managedBrowserEngineSubpaths[expectedTeamID] else {
            return false
        }
        let engineURL = appURL.appendingPathComponent(subpath)
        guard FileManager.default.fileExists(atPath: engineURL.path) else {
            return true
        }
        return verifyDeveloperIDCodeSignature(
            at: engineURL,
            expectedTeamID: expectedTeamID,
            flags: SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        )
    }

    public struct CodeSignatureDetails: Equatable, Sendable {
        public let isValid: Bool
        public let signingIdentifier: String?
        public let teamIdentifier: String?
        public let cdHashHex: String?
        public let leafCertificateSHA256Hex: String?
        public let isAdHocSignature: Bool

        public init(
            isValid: Bool,
            signingIdentifier: String?,
            teamIdentifier: String?,
            cdHashHex: String?,
            leafCertificateSHA256Hex: String? = nil,
            isAdHocSignature: Bool = false
        ) {
            self.isValid = isValid
            self.signingIdentifier = signingIdentifier
            self.teamIdentifier = teamIdentifier
            self.cdHashHex = cdHashHex
            self.leafCertificateSHA256Hex = leafCertificateSHA256Hex
            self.isAdHocSignature = isAdHocSignature
        }

        /// Returns `true` when upgrading from `self` to `newDetails` crosses a code-signing
        /// identity boundary (for example, dev/ad-hoc cert -> local machine signer, or cert rotation),
        /// which causes macOS TCC to reject existing Accessibility rows until the stale entry is removed.
        /// Returns `false` when both bundles share the same non-ad-hoc signing certificate/team so
        /// normal upgrades preserve TCC permissions untouched.
        public func requiresTCCResetOnUpgrade(to newDetails: CodeSignatureDetails) -> Bool {
            guard self.isValid, newDetails.isValid else {
                return false
            }
            if self.isAdHocSignature != newDetails.isAdHocSignature {
                return true
            }
            if self.isAdHocSignature && newDetails.isAdHocSignature {
                return self.cdHashHex != newDetails.cdHashHex
            }
            return self.leafCertificateSHA256Hex != newDetails.leafCertificateSHA256Hex
                || self.teamIdentifier != newDetails.teamIdentifier
        }
    }

    public static func inspectCodeSignature(
        at url: URL,
        allowManagedBrowserResourceFallback: Bool = false
    ) -> (isValid: Bool, signingIdentifier: String?, cdHashHex: String?) {
        let details = inspectCodeSignatureDetails(
            at: url,
            allowManagedBrowserResourceFallback: allowManagedBrowserResourceFallback
        )
        return (details.isValid, details.signingIdentifier, details.cdHashHex)
    }

    public static func inspectCodeSignatureDetails(
        at url: URL,
        allowManagedBrowserResourceFallback: Bool = false
    ) -> CodeSignatureDetails {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
              let staticCode
        else {
            return CodeSignatureDetails(isValid: false, signingIdentifier: nil, teamIdentifier: nil, cdHashHex: nil)
        }

        let validityStatus = SecStaticCodeCheckValidity(staticCode, [], nil)
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let dict = (infoCF as NSDictionary?) as? [String: Any]
        else {
            return CodeSignatureDetails(
                isValid: validityStatus == errSecSuccess,
                signingIdentifier: nil,
                teamIdentifier: nil,
                cdHashHex: nil
            )
        }

        let signingID = dict[kSecCodeInfoIdentifier as String] as? String
        let teamID = (dict[kSecCodeInfoTeamIdentifier as String] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedTeamID = (teamID?.isEmpty == false) ? teamID : nil
        let cdHashData = dict[kSecCodeInfoUnique as String] as? Data
        let cdHashHex = cdHashData?.map { String(format: "%02x", $0) }.joined()
        let leafCertHex: String? = {
            guard let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate],
                  let leaf = certs.first
            else {
                return nil
            }
            let derData = SecCertificateCopyData(leaf) as Data
            return SHA256.hash(data: derData).map { String(format: "%02x", $0) }.joined()
        }()
        let rawFlags = (dict[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let adHocFlagSet = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
        let isAdHocSignature = adHocFlagSet || (normalizedTeamID == nil && leafCertHex == nil)

        var isValid = (validityStatus == errSecSuccess)
        if !isValid && allowManagedBrowserResourceFallback {
            let resolvedURL = url.resolvingSymlinksInPath()
            if !isTransientDownloadLocation(url.path),
               !isTransientDownloadLocation(resolvedURL.path),
               let expectedTeam = isManagedBrowserResourceFallbackEligible(
                   validityStatus: validityStatus,
                   signingIdentifier: signingID,
                   teamIdentifier: normalizedTeamID,
                   bundlePath: resolvedURL.path
               ),
               verifyDeveloperIDStaticCode(
                   staticCode,
                   expectedTeamID: expectedTeam,
                   flags: SecCSFlags(rawValue: kSecCSDoNotValidateResources)
               ),
               verifyManagedBrowserEngineIfPresent(in: resolvedURL, expectedTeamID: expectedTeam)
            {
                isValid = true
            }
        }

        return CodeSignatureDetails(
            isValid: isValid,
            signingIdentifier: signingID,
            teamIdentifier: normalizedTeamID,
            cdHashHex: cdHashHex,
            leafCertificateSHA256Hex: leafCertHex,
            isAdHocSignature: isAdHocSignature
        )
    }

    public static func isSystemLocation(_ executablePath: String) -> Bool {
        systemPathPrefixes.contains { executablePath.hasPrefix($0) }
    }

    /// Normalizes `.` and `..` segments and redundant slashes lexically without touching the filesystem (`stat`).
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

    public static func isTransientDownloadLocation(_ executablePath: String) -> Bool {
        let lower = normalizeLexicalPath(executablePath.lowercased())
        // Exempt Bazel's per-user build cache (`/private/var/tmp/_bazel_<user>/...`) just like `$TMPDIR` compiler helpers.
        if lower.contains("/var/tmp/_bazel_") {
            return false
        }
        if lower.contains("/apptranslocation/")
            || lower.contains("/volumes/")
            || lower.hasPrefix("/tmp/")
            || lower.hasPrefix("/private/tmp/")
            || lower.hasPrefix("/var/tmp/")
            || lower.hasPrefix("/private/var/tmp/")
        {
            return true
        }
        // Only treat real user Downloads directories (`/Users/<user>/Downloads/...` or top-level `/Downloads/...`)
        // as transient downloads—never developer package caches like `~/Library/Caches/bazelisk/downloads/...`.
        let parts = lower.split(separator: "/")
        if parts.count >= 3 && parts[0] == "users" && parts[2] == "downloads" {
            return true
        }
        if parts.count >= 1 && parts[0] == "downloads" {
            return true
        }
        return false
    }

    public static func defaultApplicationSearchRoots() -> [URL] {
        var roots: [URL] = [
            URL(fileURLWithPath: "/Applications", isDirectory: true),
            FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications", isDirectory: true),
        ]
        if let userDirs = try? FileManager.default.contentsOfDirectory(
            at: URL(fileURLWithPath: "/Users", isDirectory: true),
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) {
            for userDir in userDirs {
                let userApps = userDir.appendingPathComponent("Applications", isDirectory: true)
                if !roots.contains(userApps) {
                    roots.append(userApps)
                }
            }
        }
        return roots
    }

    /// Scans `/Applications` and user `~/Applications` directories to build the initial trusted baseline when enabling New-App Guard.
    public static func scanInstalledAppIdentifiers(
        searchRoots: [URL] = AppBundleInspector.defaultApplicationSearchRoots()
    ) -> Set<String> {
        var identifiers = Set<String>()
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
                let sig = inspectCodeSignature(at: item, allowManagedBrowserResourceFallback: true)
                if sig.isValid, let signingID = sig.signingIdentifier {
                    identifiers.insert(signingID)
                } else if let bundle = Bundle(url: item), let id = bundle.bundleIdentifier {
                    identifiers.insert(id)
                }
            }
        }
        return identifiers
    }
}

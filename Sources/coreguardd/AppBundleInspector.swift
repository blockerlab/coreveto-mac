import CorePolicy
import CryptoKit
import Darwin
import Foundation
import os
import Security

public enum CodeSignatureStatus: String, Codable, Equatable, Hashable, Sendable {
    case validTrusted
    case unsignedOrUntrusted
    case tampered
    case indeterminateIoError
}

public enum CodeSignatureTrustOrigin: Equatable, Hashable, Sendable {
    case applePlatform
    case macAppStore
    case developerID(teamID: String)
    case pinnedLocalMachineSigner(leafSHA256: String)
    case untrusted
}

/// Inspects macOS `.app` bundles and standalone Mach-O executables for 4-state cryptographic
/// code-signing identity, trust anchors, cache-only revocation, heuristic browser signatures,
/// embedded web engines, transient paths, and baseline inventory.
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

    // Strictly excludes user-writable `/usr/local/`, `/Library/Developer/CommandLineTools/`, and `/Library/PrivilegedHelperTools/`.
    public static let systemPathPrefixes: [String] = [
        "/System/",
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/libexec/",
        "/usr/lib/",
        "/bin/",
        "/sbin/",
        "/Library/Apple/",
    ]

    private static let transientErrorCodes: Set<OSStatus> = [
        OSStatus(ENOENT),
        OSStatus(EIO),
        OSStatus(EAGAIN),
        OSStatus(ESTALE),
        -67067, // errSecCSObjectNotFound (missing / vanished file during inspection)
    ]

    private static let tamperedSignatureStatuses: Set<OSStatus> = [
        errSecCSSignatureFailed,
        errSecCSBadResource,
        errSecCSStaticCodeChanged,
        errSecCSBadObjectFormat,
        errSecCSBadNestedCode,
        errSecCSResourceDirectoryFailed,
        errSecCSBadDictionaryFormat,
        errSecCSInfoPlistFailed,
        errSecCSResourcesInvalid,
        errSecCSResourcesNotFound,
        errSecCSResourceRulesInvalid,
        errSecCSRegularFile,
    ]

    private struct RevocationCacheEntry: Sendable {
        let isRevoked: Bool
        let expiresAt: Date
    }

    private struct RequirementBox: @unchecked Sendable {
        let requirement: SecRequirement
    }

    private static let revocationCache = OSAllocatedUnfairLock<[String: RevocationCacheEntry]>(initialState: [:])
    private static let requirementCache = OSAllocatedUnfairLock<[String: RequirementBox]>(initialState: [:])
    private static let revocationCacheTTLSeconds: TimeInterval = 300

    private static func cachedRequirement(for requirementString: String) -> SecRequirement? {
        if let cached = requirementCache.withLock({ $0[requirementString] }) {
            return cached.requirement
        }
        var req: SecRequirement?
        guard SecRequirementCreateWithString(requirementString as CFString, [], &req) == errSecSuccess,
              let req
        else {
            return nil
        }
        let box = RequirementBox(requirement: req)
        requirementCache.withLock { $0[requirementString] = box }
        return req
    }

    private static let applePlatformRequirementString = "anchor apple"
    private static let macAppStoreRequirementString =
        "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */"
    private static let developerIDRequirementString =
        "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */"

    public struct BundleInspection: Equatable, Sendable {
        public let bundleName: String?
        public let bundleDisplayName: String?
        public let bundleIdentifier: String?
        public let signingIdentifier: String?
        public let teamIdentifier: String?
        public let hasValidCodeSignature: Bool
        public let hasTrustedSigningAuthority: Bool
        public let isAdHocSignature: Bool
        public let status: CodeSignatureStatus
        public let trustOrigin: CodeSignatureTrustOrigin
        public let cdHashHex: String?
        public let declaresHTTPHandler: Bool
        public let hasEmbeddedWebEngine: Bool
        public let isIOSAppWrapper: Bool
        public let linksWebKitFramework: Bool
        public let hasMediaDownloaderOrP2P: Bool
        public let mediaDownloaderSignal: String?

        public init(
            bundleName: String?,
            bundleDisplayName: String?,
            bundleIdentifier: String?,
            signingIdentifier: String?,
            teamIdentifier: String? = nil,
            hasValidCodeSignature: Bool,
            hasTrustedSigningAuthority: Bool? = nil,
            isAdHocSignature: Bool = false,
            status: CodeSignatureStatus? = nil,
            trustOrigin: CodeSignatureTrustOrigin? = nil,
            cdHashHex: String?,
            declaresHTTPHandler: Bool,
            hasEmbeddedWebEngine: Bool,
            isIOSAppWrapper: Bool = false,
            linksWebKitFramework: Bool = false,
            hasMediaDownloaderOrP2P: Bool = false,
            mediaDownloaderSignal: String? = nil
        ) {
            self.bundleName = bundleName
            self.bundleDisplayName = bundleDisplayName
            self.bundleIdentifier = bundleIdentifier
            self.signingIdentifier = signingIdentifier
            self.teamIdentifier = teamIdentifier
            let resolvedTrusted = hasTrustedSigningAuthority ?? (hasValidCodeSignature && !isAdHocSignature)
            let resolvedStatus = status ?? ((hasValidCodeSignature && resolvedTrusted && !isAdHocSignature) ? .validTrusted : .unsignedOrUntrusted)
            self.status = resolvedStatus
            self.hasValidCodeSignature = resolvedStatus == .validTrusted
            self.hasTrustedSigningAuthority = resolvedStatus == .validTrusted && resolvedTrusted
            self.isAdHocSignature = isAdHocSignature
            if let trustOrigin {
                self.trustOrigin = trustOrigin
            } else if resolvedStatus == .validTrusted {
                if let teamIdentifier, !teamIdentifier.isEmpty {
                    self.trustOrigin = .developerID(teamID: teamIdentifier)
                } else {
                    self.trustOrigin = .applePlatform
                }
            } else {
                self.trustOrigin = .untrusted
            }
            self.cdHashHex = cdHashHex
            self.declaresHTTPHandler = declaresHTTPHandler
            self.hasEmbeddedWebEngine = hasEmbeddedWebEngine
            self.isIOSAppWrapper = isIOSAppWrapper
            self.linksWebKitFramework = linksWebKitFramework
            self.hasMediaDownloaderOrP2P = hasMediaDownloaderOrP2P
            self.mediaDownloaderSignal = mediaDownloaderSignal
        }
    }

    public struct MachOLinkedSignals: Equatable, Sendable {
        public let linksWebKitFramework: Bool
        public let linksLibTorrent: Bool

        public init(linksWebKitFramework: Bool = false, linksLibTorrent: Bool = false) {
            self.linksWebKitFramework = linksWebKitFramework
            self.linksLibTorrent = linksLibTorrent
        }
    }

    public static let mediaDownloaderURLSchemes: Set<String> = [
        "magnet", "bittorrent", "ed2k", "thunder", "rtmp", "rtmps",
    ]
    public static let mediaDownloaderDocumentExtensions: Set<String> = ["torrent"]
    public static let bundledMediaDownloaderExecutables: Set<String> = [
        "yt-dlp", "yt-dlp_macos", "youtube-dl", "gallery-dl", "aria2c",
        "streamlink", "lux", "annie", "you-get",
    ]
    public static let bundledP2POrProxyCores: Set<String> = [
        "libtorrent", "transmission-daemon", "tor", "tor.real",
        "sing-box", "xray", "v2ray", "clash", "mihomo",
    ]
    public static let knownMediaDownloaderBundleIDPrefixes: [String] = [
        "com.charliemonroe.downie",
        "com.openmedia.4kvideodownloader",
        "com.openmedia.4kstogram",
        "com.openmedia.4ktokkit",
        "com.mymixapps.pulltube",
        "com.stacher.stacher",
        "org.qbittorrent.qbittorrent",
        "org.m0k.transmission",
        "com.bittorrent.utorrent",
        "com.utorrent.utorrentweb",
        "com.eltima.folx",
        "com.folx.folx",
        "org.jdownloader",
        "com.clipgrab.clipgrab",
        "com.allavsoft",
        "io.github.aandrew-me.ytdn",
        "org.nickvision.tubeconverter",
    ]
    public static let standaloneMediaDownloaderCLINames: Set<String> = [
        "yt-dlp", "yt-dlp_macos", "youtube-dl", "gallery-dl",
        "aria2c", "streamlink", "lux", "you-get",
    ]
    public static let pythonMediaDownloaderModules: Set<String> = [
        "yt_dlp", "yt-dlp", "youtube_dl", "youtube-dl",
        "gallery_dl", "gallery-dl", "streamlink", "you_get", "you-get",
    ]

    public static func isPythonExecutable(_ executablePath: String) -> Bool {
        let base = URL(fileURLWithPath: executablePath).lastPathComponent.lowercased()
        return base == "python" || base == "python3" || base.hasPrefix("python3.") || base == "pypy3"
    }

    public static func detectStandaloneMediaDownloaderSignal(
        executablePath: String,
        processName: String,
        commandLineArgs: [String]
    ) -> String? {
        let base = URL(fileURLWithPath: executablePath).lastPathComponent.lowercased()
        let procLower = processName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if standaloneMediaDownloaderCLINames.contains(base)
            || standaloneMediaDownloaderCLINames.contains(procLower)
        {
            return "Media Downloader"
        }

        if isPythonExecutable(executablePath), commandLineArgs.count > 1 {
            let args = Array(commandLineArgs.dropFirst())
            var i = 0
            while i < args.count {
                let arg = args[i]
                if arg == "-m", i + 1 < args.count {
                    let mod = args[i + 1].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if pythonMediaDownloaderModules.contains(mod) {
                        return "Media Downloader"
                    }
                    return nil
                }
                if arg.hasPrefix("-m"), arg.count > 2 {
                    let mod = String(arg.dropFirst(2)).lowercased()
                    if pythonMediaDownloaderModules.contains(mod) {
                        return "Media Downloader"
                    }
                    return nil
                }
                if arg.hasPrefix("-") {
                    i += 1
                    continue
                }
                var scriptName = URL(fileURLWithPath: arg).lastPathComponent.lowercased()
                if scriptName.hasSuffix(".py") {
                    scriptName.removeLast(3)
                }
                if standaloneMediaDownloaderCLINames.contains(scriptName)
                    || pythonMediaDownloaderModules.contains(scriptName)
                {
                    return "Media Downloader"
                }
                return nil
            }
        }
        return nil
    }

    public static func inspectMachOLinkedSignals(at executableURL: URL) -> MachOLinkedSignals {
        guard let handle = try? FileHandle(forReadingFrom: executableURL) else {
            return MachOLinkedSignals()
        }
        defer { try? handle.close() }

        guard let headerPrefix = try? handle.read(upToCount: 4096), headerPrefix.count >= 8 else {
            return MachOLinkedSignals()
        }

        let bytes = [UInt8](headerPrefix)
        let magicBE = readUInt32BE(bytes, at: 0)
        if magicBE == 0xcafe_babe || magicBE == 0xcafe_babf {
            let isFat64 = magicBE == 0xcafe_babf
            let nfat = min(Int(readUInt32BE(bytes, at: 4)), 8)
            let entrySize = isFat64 ? 32 : 20
            var slicesParsed = 0
            var foundWebKit = false
            var foundLibTorrent = false

            for idx in 0..<nfat where slicesParsed < 4 {
                let base = 8 + idx * entrySize
                guard base + entrySize <= bytes.count else { break }
                let sliceOffset: UInt64
                let sliceSize: UInt64
                if isFat64 {
                    sliceOffset = readUInt64BE(bytes, at: base + 8)
                    sliceSize = readUInt64BE(bytes, at: base + 16)
                } else {
                    sliceOffset = UInt64(readUInt32BE(bytes, at: base + 8))
                    sliceSize = UInt64(readUInt32BE(bytes, at: base + 12))
                }
                guard sliceSize >= 28 else { continue }
                let readCap = Int(min(sliceSize, 65_536))
                do {
                    try handle.seek(toOffset: sliceOffset)
                    if let sliceData = try handle.read(upToCount: readCap) {
                        let sig = inspectThinMachOLinkedSignals(from: [UInt8](sliceData))
                        foundWebKit = foundWebKit || sig.linksWebKitFramework
                        foundLibTorrent = foundLibTorrent || sig.linksLibTorrent
                        slicesParsed += 1
                        if foundWebKit && foundLibTorrent {
                            return MachOLinkedSignals(linksWebKitFramework: true, linksLibTorrent: true)
                        }
                    }
                } catch {
                    continue
                }
            }
            return MachOLinkedSignals(linksWebKitFramework: foundWebKit, linksLibTorrent: foundLibTorrent)
        }

        let magicLE = readUInt32LE(bytes, at: 0)
        if magicLE == 0xfeed_facf || magicLE == 0xfeed_face {
            let headerSize = magicLE == 0xfeed_facf ? 32 : 28
            guard bytes.count >= headerSize else { return MachOLinkedSignals() }
            let sizeOfCmds = Int(readUInt32LE(bytes, at: 20))
            let targetBytes = min(headerSize + max(0, sizeOfCmds), 262_144)
            if targetBytes <= bytes.count {
                return inspectThinMachOLinkedSignals(from: bytes)
            }
            let remaining = targetBytes - bytes.count
            if let extra = try? handle.read(upToCount: remaining) {
                var full = bytes
                full.append(contentsOf: extra)
                return inspectThinMachOLinkedSignals(from: full)
            }
            return inspectThinMachOLinkedSignals(from: bytes)
        }

        return MachOLinkedSignals()
    }

    public static func inspectMachOLinkedSignals(from data: Data) -> MachOLinkedSignals {
        let bytes = [UInt8](data)
        guard bytes.count >= 8 else { return MachOLinkedSignals() }
        let magicBE = readUInt32BE(bytes, at: 0)
        if magicBE == 0xcafe_babe || magicBE == 0xcafe_babf {
            let isFat64 = magicBE == 0xcafe_babf
            let nfat = min(Int(readUInt32BE(bytes, at: 4)), 8)
            let entrySize = isFat64 ? 32 : 20
            var slicesParsed = 0
            var foundWebKit = false
            var foundLibTorrent = false
            for idx in 0..<nfat where slicesParsed < 4 {
                let base = 8 + idx * entrySize
                guard base + entrySize <= bytes.count else { break }
                let offsetU64 = isFat64 ? readUInt64BE(bytes, at: base + 8) : UInt64(readUInt32BE(bytes, at: base + 8))
                let sizeU64 = isFat64 ? readUInt64BE(bytes, at: base + 16) : UInt64(readUInt32BE(bytes, at: base + 12))
                guard offsetU64 < UInt64(bytes.count), sizeU64 >= 28 else { continue }
                let start = Int(offsetU64)
                let end = min(bytes.count, start + Int(min(sizeU64, 262_144)))
                guard end > start else { continue }
                let sig = inspectThinMachOLinkedSignals(from: Array(bytes[start..<end]))
                foundWebKit = foundWebKit || sig.linksWebKitFramework
                foundLibTorrent = foundLibTorrent || sig.linksLibTorrent
                slicesParsed += 1
                if foundWebKit && foundLibTorrent {
                    return MachOLinkedSignals(linksWebKitFramework: true, linksLibTorrent: true)
                }
            }
            return MachOLinkedSignals(linksWebKitFramework: foundWebKit, linksLibTorrent: foundLibTorrent)
        }
        return inspectThinMachOLinkedSignals(from: bytes)
    }

    private static func inspectThinMachOLinkedSignals(from bytes: [UInt8]) -> MachOLinkedSignals {
        guard bytes.count >= 28 else { return MachOLinkedSignals() }
        let magicLE = readUInt32LE(bytes, at: 0)
        let headerSize: Int
        if magicLE == 0xfeed_facf {
            headerSize = 32
        } else if magicLE == 0xfeed_face {
            headerSize = 28
        } else {
            return MachOLinkedSignals()
        }
        guard bytes.count >= headerSize else { return MachOLinkedSignals() }
        let ncmds = min(Int(readUInt32LE(bytes, at: 16)), 4096)
        let sizeofcmds = Int(readUInt32LE(bytes, at: 20))
        let cmdsEnd = min(bytes.count, headerSize + max(0, sizeofcmds))

        var offset = headerSize
        var foundWebKit = false
        var foundLibTorrent = false

        for _ in 0..<ncmds {
            guard offset + 8 <= cmdsEnd else { break }
            let cmd = readUInt32LE(bytes, at: offset)
            let cmdsize = Int(readUInt32LE(bytes, at: offset + 4))
            guard cmdsize >= 8, offset + cmdsize <= cmdsEnd else { break }

            // LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB
            if cmd == 0x0c || cmd == 0x8000_0018 || cmd == 0x8000_001f || cmd == 0x20 {
                if cmdsize >= 24 {
                    let strOffset = Int(readUInt32LE(bytes, at: offset + 8))
                    if strOffset >= 24 && strOffset < cmdsize {
                        let strStart = offset + strOffset
                        let strLimit = offset + cmdsize
                        var strEnd = strStart
                        while strEnd < strLimit && bytes[strEnd] != 0 {
                            strEnd += 1
                        }
                        if strEnd > strStart,
                           let path = String(bytes: bytes[strStart..<strEnd], encoding: .utf8)
                        {
                            let lower = path.lowercased()
                            if lower.contains("/webkit.framework/")
                                || lower.contains("/webkitlegacy.framework/")
                                || lower.contains("/safariservices.framework/")
                            {
                                foundWebKit = true
                            }
                            if lower.contains("libtorrent") {
                                foundLibTorrent = true
                            }
                            if foundWebKit && foundLibTorrent {
                                return MachOLinkedSignals(linksWebKitFramework: true, linksLibTorrent: true)
                            }
                        }
                    }
                }
            }
            offset += cmdsize
        }

        return MachOLinkedSignals(linksWebKitFramework: foundWebKit, linksLibTorrent: foundLibTorrent)
    }

    private static func readUInt32LE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    private static func readUInt32BE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    private static func readUInt64BE(_ bytes: [UInt8], at offset: Int) -> UInt64 {
        (UInt64(readUInt32BE(bytes, at: offset)) << 32)
            | UInt64(readUInt32BE(bytes, at: offset + 4))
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

    public static func inspectAppBundle(
        at appURL: URL,
        pinnedLocalCertSHA256: String? = nil
    ) -> BundleInspection? {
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
        var docExtensions = Set<String>()
        for dict in loadedInfoDictionaries {
            let urlTypes = dict["CFBundleURLTypes"] as? [[String: Any]] ?? []
            for entry in urlTypes {
                if let list = entry["CFBundleURLSchemes"] as? [String] {
                    for scheme in list {
                        schemes.insert(scheme.lowercased())
                    }
                }
            }
            let docTypes = dict["CFBundleDocumentTypes"] as? [[String: Any]] ?? []
            for entry in docTypes {
                if let exts = entry["CFBundleTypeExtensions"] as? [String] {
                    for ext in exts {
                        docExtensions.insert(ext.lowercased())
                    }
                }
            }
        }
        var declaresHTTP = schemes.contains("http") && schemes.contains("https")
        var mediaDownloaderSignal: String? = nil
        if schemes.contains("magnet")
            || schemes.contains("bittorrent")
            || schemes.contains("ed2k")
            || schemes.contains("thunder")
            || docExtensions.contains("torrent")
        {
            mediaDownloaderSignal = "Torrent / P2P"
        } else if schemes.contains("rtmp") || schemes.contains("rtmps") {
            mediaDownloaderSignal = "Streaming Protocol"
        }

        let frameworksDir = appURL.appendingPathComponent("Contents/Frameworks", isDirectory: true)
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let helpersDir = appURL.appendingPathComponent("Contents/Helpers", isDirectory: true)
        let resourcesDir = appURL.appendingPathComponent("Contents/Resources", isDirectory: true)
        let resourcesBinDir = resourcesDir.appendingPathComponent("bin", isDirectory: true)
        let wrappedFrameworksDir = wrappedBundleURL?.appendingPathComponent("Frameworks", isDirectory: true)
        var hasEmbeddedEngine = false
        var linksWebKit = false

        for dir in [frameworksDir, macOSDir, helpersDir, resourcesDir, resourcesBinDir, wrappedFrameworksDir].compactMap({ $0 }) {
            if let items = try? fm.contentsOfDirectory(atPath: dir.path) {
                for item in items {
                    if BrowserHardeningPolicy.embeddedWebEngineFrameworkNames.contains(item) {
                        hasEmbeddedEngine = true
                    }
                    if browserInternalSignatures.contains(item) {
                        declaresHTTP = true
                    }
                    let lower = item.lowercased()
                    if lower == "webkit.framework" {
                        linksWebKit = true
                    }
                    if mediaDownloaderSignal == nil {
                        if bundledMediaDownloaderExecutables.contains(lower) {
                            mediaDownloaderSignal = "Media Downloader"
                        } else if bundledP2POrProxyCores.contains(lower) || lower.hasPrefix("libtorrent") {
                            mediaDownloaderSignal = "Torrent / Proxy Core"
                        }
                    }
                }
            }
        }

        let signatureInfo = inspectCodeSignatureDetails(
            at: appURL,
            allowManagedBrowserResourceFallback: true,
            pinnedLocalCertSHA256: pinnedLocalCertSHA256
        )

        if mediaDownloaderSignal == nil {
            let idsToCheck = [bundleID, signatureInfo.signingIdentifier]
                .compactMap { $0?.lowercased() }
            for candidateID in idsToCheck {
                if let matched = knownMediaDownloaderBundleIDPrefixes.first(where: { candidateID.hasPrefix($0) }) {
                    if matched.contains("torrent") || matched.contains("transmission") {
                        mediaDownloaderSignal = "Torrent / P2P"
                    } else {
                        mediaDownloaderSignal = "Media Downloader"
                    }
                    break
                }
            }
        }

        // Inspect main executable(s) for Mach-O linked WebKit/SafariServices or libtorrent dylibs.
        var candidateExecutables: [URL] = []
        if let outerExec = bundle.executableURL {
            candidateExecutables.append(outerExec)
        }
        if let wrappedBundleURL,
           let innerExecName = wrappedInfo?["CFBundleExecutable"] as? String,
           !innerExecName.isEmpty
        {
            candidateExecutables.append(wrappedBundleURL.appendingPathComponent(innerExecName))
        }
        for execURL in candidateExecutables where fm.fileExists(atPath: execURL.path) {
            let signals = inspectMachOLinkedSignals(at: execURL)
            if signals.linksWebKitFramework {
                linksWebKit = true
            }
            if signals.linksLibTorrent && mediaDownloaderSignal == nil {
                mediaDownloaderSignal = "Torrent / P2P"
            }
        }

        return BundleInspection(
            bundleName: name,
            bundleDisplayName: displayName,
            bundleIdentifier: bundleID,
            signingIdentifier: signatureInfo.signingIdentifier,
            teamIdentifier: signatureInfo.teamIdentifier,
            hasValidCodeSignature: signatureInfo.isValid,
            hasTrustedSigningAuthority: signatureInfo.status == .validTrusted,
            isAdHocSignature: signatureInfo.isAdHocSignature,
            status: signatureInfo.status,
            trustOrigin: signatureInfo.trustOrigin,
            cdHashHex: signatureInfo.cdHashHex,
            declaresHTTPHandler: declaresHTTP,
            hasEmbeddedWebEngine: hasEmbeddedEngine,
            isIOSAppWrapper: isIOSAppWrapper,
            linksWebKitFramework: linksWebKit,
            hasMediaDownloaderOrP2P: mediaDownloaderSignal != nil,
            mediaDownloaderSignal: mediaDownloaderSignal
        )
    }

    public static func isManagedBrowserUpdaterSigningID(_ rawID: String) -> Bool {
        let normalized = rawID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return normalized == "com.microsoft.edgeupdater"
            || normalized.hasPrefix("com.microsoft.edgeupdater.")
            || normalized == "com.google.googleupdater"
            || normalized.hasPrefix("com.google.googleupdater.")
            || normalized == "com.google.keystone"
            || normalized.hasPrefix("com.google.keystone.")
            || normalized == "com.brave.braveupdater"
            || normalized.hasPrefix("com.brave.braveupdater.")
            || normalized == "org.mozilla.updater"
    }

    public static func expectedManagedBrowserTeamID(forSigningIdentifier rawID: String) -> String? {
        let normalized = rawID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard managedBrowserBundleIDsLower.contains(normalized)
            || isManagedBrowserUpdaterSigningID(normalized)
        else {
            return nil
        }
        if normalized == "com.google.chrome"
            || normalized.hasPrefix("com.google.chrome.")
            || normalized == "com.google.googleupdater"
            || normalized.hasPrefix("com.google.googleupdater.")
            || normalized == "com.google.keystone"
            || normalized.hasPrefix("com.google.keystone.")
        {
            return "EQHXZ8M8AW"
        }
        if normalized == "com.microsoft.edgemac"
            || normalized.hasPrefix("com.microsoft.edgemac.")
            || normalized == "com.microsoft.edgespotlight"
            || normalized == "com.microsoft.edgeupdater"
            || normalized.hasPrefix("com.microsoft.edgeupdater.")
            || normalized == "com.microsoft.edge"
        {
            return "UBF8T346G9"
        }
        if normalized == "com.brave.browser"
            || normalized.hasPrefix("com.brave.browser.")
            || normalized == "com.brave.braveupdater"
            || normalized.hasPrefix("com.brave.braveupdater.")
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

    public static func isCanonicalManagedBrowserInstallPath(_ rawPath: String) -> Bool {
        let resolved = canonicalResolvedPath(rawPath)
        guard !isTransientDownloadLocation(resolved) else { return false }
        let lower = resolved.lowercased()
        if lower.hasPrefix("/applications/") {
            return true
        }
        let parts = lower.split(separator: "/", omittingEmptySubsequences: true)
        if parts.count >= 4 && parts[0] == "users" && parts[2] == "applications" {
            return true
        }
        return false
    }

    public static func isCanonicalManagedBrowserUpdaterPath(_ rawPath: String, forSigningIdentifier rawID: String) -> Bool {
        let resolved = canonicalResolvedPath(rawPath)
        guard !isTransientDownloadLocation(resolved) else { return false }
        if isCanonicalManagedBrowserInstallPath(resolved) {
            return true
        }
        let sid = rawID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lower = resolved.lowercased()
        let parts = lower.split(separator: "/", omittingEmptySubsequences: true)

        func matchesLibraryPrefix(_ expectedTail: [String]) -> Bool {
            if parts.count >= expectedTail.count + 1 && parts[0] == "library" {
                let tailSlice = Array(parts[1 ..< (1 + expectedTail.count)]).map(String.init)
                if tailSlice == expectedTail {
                    return true
                }
            }
            if parts.count >= expectedTail.count + 3 && parts[0] == "users" && parts[2] == "library" {
                let tailSlice = Array(parts[3 ..< (3 + expectedTail.count)]).map(String.init)
                if tailSlice == expectedTail {
                    return true
                }
            }
            return false
        }

        if sid == "com.microsoft.edgeupdater" || sid.hasPrefix("com.microsoft.edgeupdater.") {
            return matchesLibraryPrefix(["application support", "microsoft", "edgeupdater"])
        }
        if sid == "com.google.googleupdater"
            || sid.hasPrefix("com.google.googleupdater.")
            || sid == "com.google.keystone"
            || sid.hasPrefix("com.google.keystone.")
        {
            return matchesLibraryPrefix(["application support", "google", "googleupdater"])
                || matchesLibraryPrefix(["google", "googlesoftwareupdate"])
        }
        if sid == "com.brave.braveupdater" || sid.hasPrefix("com.brave.braveupdater.") {
            return matchesLibraryPrefix(["application support", "bravesoftware", "braveupdater"])
                || matchesLibraryPrefix(["bravesoftware", "braveupdater"])
        }
        if sid == "org.mozilla.updater" {
            if parts.count >= 6
                && parts[0] == "users"
                && parts[2] == "library"
                && parts[3] == "caches"
                && parts[4] == "mozilla"
                && parts[5] == "updates"
            {
                return true
            }
            return matchesLibraryPrefix(["application support", "mozilla"])
        }
        return false
    }

    public static func isCanonicalManagedBrowserLocation(_ rawPath: String, forSigningIdentifier rawID: String) -> Bool {
        if isManagedBrowserUpdaterSigningID(rawID) {
            return isCanonicalManagedBrowserUpdaterPath(rawPath, forSigningIdentifier: rawID)
        }
        return isCanonicalManagedBrowserInstallPath(rawPath)
    }

    public static func isCanonicalSafariInstallPath(_ rawPath: String) -> Bool {
        let lower = canonicalResolvedPath(rawPath).lowercased()
        return lower == "/system/volumes/preboot/cryptexes/app/system/applications/safari.app"
            || lower.hasPrefix("/system/volumes/preboot/cryptexes/app/system/applications/safari.app/")
            || lower == "/applications/safari.app"
            || lower.hasPrefix("/applications/safari.app/")
            || lower == "/system/applications/safari.app"
            || lower.hasPrefix("/system/applications/safari.app/")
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
              isCanonicalManagedBrowserLocation(bundlePath, forSigningIdentifier: signingIdentifier),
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
        public let isCryptographicallyIntact: Bool
        public let status: CodeSignatureStatus
        public let trustOrigin: CodeSignatureTrustOrigin
        public let signingIdentifier: String?
        public let teamIdentifier: String?
        public let cdHashHex: String?
        public let leafCertificateSHA256Hex: String?
        public let isAdHocSignature: Bool

        public init(
            isValid: Bool,
            isCryptographicallyIntact: Bool? = nil,
            status: CodeSignatureStatus? = nil,
            trustOrigin: CodeSignatureTrustOrigin? = nil,
            signingIdentifier: String?,
            teamIdentifier: String?,
            cdHashHex: String?,
            leafCertificateSHA256Hex: String? = nil,
            isAdHocSignature: Bool = false
        ) {
            let intact = isCryptographicallyIntact ?? isValid
            let resolvedStatus: CodeSignatureStatus
            if let status {
                resolvedStatus = status
            } else if isValid && !isAdHocSignature {
                resolvedStatus = .validTrusted
            } else {
                resolvedStatus = .unsignedOrUntrusted
            }

            self.status = resolvedStatus
            self.isCryptographicallyIntact = intact
            self.isValid = resolvedStatus == .validTrusted
            if let trustOrigin {
                self.trustOrigin = trustOrigin
            } else if resolvedStatus == .validTrusted {
                if let teamIdentifier, !teamIdentifier.isEmpty {
                    self.trustOrigin = .developerID(teamID: teamIdentifier)
                } else if let leafCertificateSHA256Hex, !leafCertificateSHA256Hex.isEmpty {
                    self.trustOrigin = .pinnedLocalMachineSigner(leafSHA256: leafCertificateSHA256Hex)
                } else {
                    self.trustOrigin = .applePlatform
                }
            } else {
                self.trustOrigin = .untrusted
            }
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
            guard self.isCryptographicallyIntact, newDetails.isCryptographicallyIntact else {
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
        allowManagedBrowserResourceFallback: Bool = false,
        pinnedLocalCertSHA256: String? = nil
    ) -> (isValid: Bool, signingIdentifier: String?, cdHashHex: String?) {
        let details = inspectCodeSignatureDetails(
            at: url,
            allowManagedBrowserResourceFallback: allowManagedBrowserResourceFallback,
            pinnedLocalCertSHA256: pinnedLocalCertSHA256
        )
        return (details.isValid, details.signingIdentifier, details.cdHashHex)
    }

    public static func inspectStandaloneExecutable(
        at executableURL: URL,
        pinnedLocalCertSHA256: String? = nil
    ) -> CodeSignatureDetails {
        inspectCodeSignatureDetails(
            at: executableURL,
            allowManagedBrowserResourceFallback: false,
            pinnedLocalCertSHA256: pinnedLocalCertSHA256
        )
    }

    /// Reads the running executable's own Team ID or leaf certificate SHA-256 (for pinning locally signed builds).
    public static func readSigningIdentitySummary(at url: URL) -> (teamIdentifier: String?, leafCertificateSHA256Hex: String?) {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
              let staticCode
        else {
            return (nil, nil)
        }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let dict = (infoCF as NSDictionary?) as? [String: Any]
        else {
            return (nil, nil)
        }
        let team = (dict[kSecCodeInfoTeamIdentifier as String] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedTeam = (team?.isEmpty == false) ? team : nil
        let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? []
        let leafHex = certs.first.map { leaf in
            let der = SecCertificateCopyData(leaf) as Data
            return SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        }
        return (normalizedTeam, leafHex)
    }

    public static func inspectCodeSignatureDetails(
        at url: URL,
        allowManagedBrowserResourceFallback: Bool = false,
        pinnedLocalCertSHA256: String? = nil
    ) -> CodeSignatureDetails {
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let staticCode else {
            let status: CodeSignatureStatus = (transientErrorCodes.contains(createStatus) || !FileManager.default.fileExists(atPath: url.path))
                ? .indeterminateIoError
                : .unsignedOrUntrusted
            return CodeSignatureDetails(
                isValid: false,
                isCryptographicallyIntact: false,
                status: status,
                trustOrigin: .untrusted,
                signingIdentifier: nil,
                teamIdentifier: nil,
                cdHashHex: nil
            )
        }

        let checkFlags: SecCSFlags = []
        let validityStatus = SecStaticCodeCheckValidity(staticCode, checkFlags, nil)
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let dict = (infoCF as NSDictionary?) as? [String: Any]
        else {
            let status = mapFailureStatus(validityStatus)
            return CodeSignatureDetails(
                isValid: false,
                isCryptographicallyIntact: validityStatus == errSecSuccess,
                status: status,
                trustOrigin: .untrusted,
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
        let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? []
        let leafCertHex: String? = certs.first.map { leaf in
            let derData = SecCertificateCopyData(leaf) as Data
            return SHA256.hash(data: derData).map { String(format: "%02x", $0) }.joined()
        }
        let rawFlags = (dict[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let adHocFlagSet = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
        let isAdHocSignature = adHocFlagSet || (normalizedTeamID == nil && leafCertHex == nil)

        var intact = (validityStatus == errSecSuccess)
        var resolvedStatus: CodeSignatureStatus = .unsignedOrUntrusted
        var resolvedOrigin: CodeSignatureTrustOrigin = .untrusted

        if intact {
            if isAdHocSignature {
                resolvedStatus = .unsignedOrUntrusted
                resolvedOrigin = .untrusted
            } else {
                resolvedOrigin = evaluateTrustOrigin(
                    staticCode: staticCode,
                    flags: checkFlags,
                    teamID: normalizedTeamID,
                    leafCertHex: leafCertHex,
                    pinnedLocalCertSHA256: pinnedLocalCertSHA256
                )
                if resolvedOrigin == .untrusted {
                    resolvedStatus = .unsignedOrUntrusted
                } else if !certs.isEmpty,
                          case .developerID = resolvedOrigin,
                          isCertificateRevokedCacheOnly(certs: certs, leafHex: leafCertHex)
                {
                    resolvedStatus = .tampered
                    resolvedOrigin = .untrusted
                } else if !certs.isEmpty,
                          case .macAppStore = resolvedOrigin,
                          isCertificateRevokedCacheOnly(certs: certs, leafHex: leafCertHex)
                {
                    resolvedStatus = .tampered
                    resolvedOrigin = .untrusted
                } else {
                    resolvedStatus = .validTrusted
                }
            }
        } else {
            resolvedStatus = mapFailureStatus(validityStatus)
            // Flat SIP-protected Apple CoreServices bundles (e.g. liquiddetectiond.app/liquiddetectiond)
            // declare `Sealed Resources=none` yet fail resource-level verification with
            // errSecCSResourcesNotFound (-67056). Verify strictly against `anchor apple` without resources.
            if validityStatus == errSecCSResourcesNotFound,
               Self.isSystemLocation(url.path)
            {
                var appleReq: SecRequirement?
                if SecRequirementCreateWithString("anchor apple" as CFString, SecCSFlags(), &appleReq) == errSecSuccess,
                   let appleReq,
                   SecStaticCodeCheckValidity(
                       staticCode,
                       SecCSFlags(rawValue: kSecCSDoNotValidateResources),
                       appleReq
                   ) == errSecSuccess
                {
                    intact = true
                    resolvedStatus = .validTrusted
                    resolvedOrigin = .applePlatform
                }
            }
            if resolvedStatus != .validTrusted, allowManagedBrowserResourceFallback {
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
                    if !certs.isEmpty, isCertificateRevokedCacheOnly(certs: certs, leafHex: leafCertHex) {
                        intact = false
                        resolvedStatus = .tampered
                        resolvedOrigin = .untrusted
                    } else {
                        intact = true
                        resolvedStatus = .validTrusted
                        resolvedOrigin = .developerID(teamID: expectedTeam)
                    }
                }
            }
        }

        // Enforce managed browser Team ID + canonical install path on ALL valid paths (never trust
        // third-party Developer ID or self-signed certs claiming Chrome/Edge/Brave/Firefox/Safari).
        if resolvedStatus == .validTrusted, let signingID {
            let lowerSID = signingID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if let expectedTeam = expectedManagedBrowserTeamID(forSigningIdentifier: lowerSID) {
                let matchesExpectedTeam: Bool
                if case let .developerID(actualTeam) = resolvedOrigin {
                    matchesExpectedTeam = (actualTeam == expectedTeam)
                } else {
                    matchesExpectedTeam = false
                }
                if !matchesExpectedTeam || !isCanonicalManagedBrowserLocation(url.path, forSigningIdentifier: lowerSID) {
                    resolvedStatus = .unsignedOrUntrusted
                    resolvedOrigin = .untrusted
                }
            } else if lowerSID == "com.apple.safari" {
                if resolvedOrigin != .applePlatform || !isCanonicalSafariInstallPath(url.path) {
                    resolvedStatus = .unsignedOrUntrusted
                    resolvedOrigin = .untrusted
                }
            }
        }

        return CodeSignatureDetails(
            isValid: resolvedStatus == .validTrusted,
            isCryptographicallyIntact: intact,
            status: resolvedStatus,
            trustOrigin: resolvedOrigin,
            signingIdentifier: signingID,
            teamIdentifier: normalizedTeamID,
            cdHashHex: cdHashHex,
            leafCertificateSHA256Hex: leafCertHex,
            isAdHocSignature: isAdHocSignature
        )
    }

    private static func mapFailureStatus(_ osStatus: OSStatus) -> CodeSignatureStatus {
        if transientErrorCodes.contains(osStatus) {
            return .indeterminateIoError
        }
        if tamperedSignatureStatuses.contains(osStatus) {
            return .tampered
        }
        if osStatus == errSecCSUnsigned {
            return .unsignedOrUntrusted
        }
        return .unsignedOrUntrusted
    }

    private static func evaluateTrustOrigin(
        staticCode: SecStaticCode,
        flags: SecCSFlags,
        teamID: String?,
        leafCertHex: String?,
        pinnedLocalCertSHA256: String?
    ) -> CodeSignatureTrustOrigin {
        if let req = cachedRequirement(for: applePlatformRequirementString),
           SecStaticCodeCheckValidity(staticCode, flags, req) == errSecSuccess
        {
            return .applePlatform
        }
        if let req = cachedRequirement(for: macAppStoreRequirementString),
           SecStaticCodeCheckValidity(staticCode, flags, req) == errSecSuccess
        {
            return .macAppStore
        }
        if let teamID,
           !teamID.isEmpty,
           let req = cachedRequirement(for: developerIDRequirementString),
           SecStaticCodeCheckValidity(staticCode, flags, req) == errSecSuccess
        {
            return .developerID(teamID: teamID)
        }
        if let pinned = pinnedLocalCertSHA256?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !pinned.isEmpty,
           let leafHex = leafCertHex?.lowercased(),
           leafHex == pinned
        {
            return .pinnedLocalMachineSigner(leafSHA256: leafHex)
        }
        return .untrusted
    }

    private static func isCertificateRevokedCacheOnly(certs: [SecCertificate], leafHex: String?) -> Bool {
        let now = Date()
        if let leafHex {
            let cached = revocationCache.withLock { cache -> Bool? in
                guard let entry = cache[leafHex] else { return nil }
                if entry.expiresAt > now {
                    return entry.isRevoked
                }
                cache.removeValue(forKey: leafHex)
                return nil
            }
            if let cached {
                return cached
            }
        }

        let policies: [SecPolicy] = [
            SecPolicyCreateBasicX509(),
            SecPolicyCreateRevocation(CFOptionFlags(kSecRevocationUseAnyAvailableMethod))!,
        ]
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(certs as CFArray, policies as CFArray, &trust) == errSecSuccess,
              let trust
        else {
            return false
        }
        // Strictly cache-only: never stall daemon scans on OCSP/CRL network requests.
        SecTrustSetNetworkFetchAllowed(trust, false)
        var cfError: CFError?
        let ok = SecTrustEvaluateWithError(trust, &cfError)
        var revoked = false
        if !ok, let err = cfError {
            let nsErr = err as Error as NSError
            if nsErr.code == Int(errSecCertificateRevoked) {
                revoked = true
            }
        }
        let finalRevoked = revoked
        if let leafHex {
            revocationCache.withLock { cache in
                if cache.count >= 512 {
                    cache = cache.filter { $0.value.expiresAt > now }
                }
                cache[leafHex] = RevocationCacheEntry(
                    isRevoked: finalRevoked,
                    expiresAt: now.addingTimeInterval(revocationCacheTTLSeconds)
                )
            }
        }
        return finalRevoked
    }

    private struct CanonicalPathCacheEntry: Sendable {
        let resolved: String
        let expiresAt: TimeInterval
    }

    private static let canonicalPathCache = OSAllocatedUnfairLock<[String: CanonicalPathCacheEntry]>(initialState: [:])
    private static let canonicalPathCacheTTLSeconds: TimeInterval = 30.0
    private static let canonicalPathCacheMaxEntries: Int = 1024

    /// Resolves symlinks via Darwin `realpath(3)` when the target exists on disk, falling back to lexical normalization.
    /// Uses a short-TTL bounded cache to avoid thousands of redundant `realpath` syscalls per second during steady-state monitoring.
    public static func canonicalResolvedPath(_ path: String) -> String {
        guard !path.isEmpty else { return "" }
        let uptimeNow = ProcessInfo.processInfo.systemUptime
        if let cached = canonicalPathCache.withLock({ cache -> String? in
            guard let entry = cache[path], entry.expiresAt > uptimeNow else { return nil }
            return entry.resolved
        }) {
            return cached
        }
        let resolved: String
        if let cResolved = Darwin.realpath(path, nil) {
            defer { Darwin.free(cResolved) }
            resolved = String(cString: cResolved)
        } else {
            resolved = normalizeLexicalPath(path)
        }
        canonicalPathCache.withLock { cache in
            if cache.count >= canonicalPathCacheMaxEntries {
                cache = cache.filter { $0.value.expiresAt > uptimeNow }
                if cache.count >= canonicalPathCacheMaxEntries {
                    cache.removeAll(keepingCapacity: true)
                }
            }
            cache[path] = CanonicalPathCacheEntry(
                resolved: resolved,
                expiresAt: uptimeNow + canonicalPathCacheTTLSeconds
            )
        }
        return resolved
    }

    public static func fileHardlinkCount(atPath path: String) -> UInt32 {
        var st = Darwin.stat()
        guard Darwin.lstat(path, &st) == 0 else {
            return 1
        }
        return UInt32(st.st_nlink)
    }

    public static func isSystemLocation(_ executablePath: String) -> Bool {
        let resolved = canonicalResolvedPath(executablePath)
        return systemPathPrefixes.contains { resolved.hasPrefix($0) }
    }

    /// Normalizes `.` and `..` segments and redundant slashes lexically without touching the filesystem (`stat`).
    public static func normalizeLexicalPath(_ path: String) -> String {
        AppGroupKeyBuilder.normalizeLexicalPath(path)
    }

    private static func isTransientLowercasePath(_ lower: String) -> Bool {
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

    public static func isTransientDownloadLocation(_ executablePath: String) -> Bool {
        let lexicalLower = normalizeLexicalPath(executablePath.lowercased())
        if isTransientLowercasePath(lexicalLower) {
            return true
        }
        let resolvedLower = canonicalResolvedPath(executablePath).lowercased()
        if resolvedLower == lexicalLower {
            return false
        }
        return isTransientLowercasePath(resolvedLower)
    }

    /// Checks whether the binary or its enclosing `.app` bundle carries macOS Gatekeeper's
    /// `com.apple.quarantine` extended attribute (`XATTR_NOFOLLOW`).
    public static func hasQuarantineAttribute(at executablePath: String) -> Bool {
        let resolved = canonicalResolvedPath(executablePath)
        if getxattr(resolved, "com.apple.quarantine", nil, 0, 0, XATTR_NOFOLLOW) > 0 {
            return true
        }
        if let appRange = resolved.range(of: ".app/", options: .caseInsensitive) {
            let bundlePath = String(resolved[..<appRange.lowerBound]) + ".app"
            if getxattr(bundlePath, "com.apple.quarantine", nil, 0, 0, XATTR_NOFOLLOW) > 0 {
                return true
            }
        }
        return false
    }

    /// Scans `/Applications` and user `Applications` for valid trusted `.app` bundles to register after closing an Install Window.
    public static func scanInstalledSignedAppsInApplications(
        searchRoots: [URL] = AppBundleInspector.defaultApplicationSearchRoots()
    ) -> [InstallWindowDiscoveredApp] {
        var results: [InstallWindowDiscoveredApp] = []
        var seenIDs = Set<String>()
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
                let sig = inspectCodeSignatureDetails(at: item, allowManagedBrowserResourceFallback: true)
                guard sig.status == .validTrusted else {
                    continue
                }
                let identifier = (sig.signingIdentifier ?? Bundle(url: item)?.bundleIdentifier ?? "")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                guard !identifier.isEmpty else { continue }
                let lower = identifier.lowercased()
                guard seenIDs.insert(lower).inserted else { continue }
                let displayName = item.deletingPathExtension().lastPathComponent
                results.append(InstallWindowDiscoveredApp(
                    identifier: identifier,
                    displayName: displayName,
                    bundlePath: item.path
                ))
            }
        }
        return results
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
    /// Excludes unsigned, ad-hoc, tampered, or untrusted self-signed bundles.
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
                let sig = inspectCodeSignatureDetails(at: item, allowManagedBrowserResourceFallback: true)
                guard sig.status == .validTrusted else {
                    continue
                }
                if let signingID = sig.signingIdentifier, !signingID.isEmpty {
                    identifiers.insert(signingID)
                } else if let bundle = Bundle(url: item), let id = bundle.bundleIdentifier, !id.isEmpty {
                    identifiers.insert(id)
                }
            }
        }
        return identifiers
    }
}

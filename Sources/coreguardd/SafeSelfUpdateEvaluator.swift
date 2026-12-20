import CorePolicy
import Foundation

public enum SafeSelfUpdateChannel: String, Equatable, Sendable {
    case applePlatformOrAppStore
    case inPlaceTrustedBundleOrFolder
    case trustedParentSameTeamUpdater
    case verifiedVendorBackgroundUpdater
    case approvedOuterAppNestedUpdater
}

/// Native macOS `SafeSelfUpdate` evaluator (`UX-01`):
/// Allows legitimate signed app self-updaters (Sparkle / Squirrel / in-place vendor updaters /
/// Apple App Store updates / pinned vendor background updaters) to run under `Smart Protection`
/// & `Strict Lockdown` without opening Quarantine loopholes or weakening explicit blocks / tamper shields.
public enum SafeSelfUpdateEvaluator {
    public struct OuterAppInfo: Equatable, Sendable {
        public let identifier: String
        public let teamID: String?
        public let isValidTrusted: Bool

        public init(identifier: String, teamID: String?, isValidTrusted: Bool) {
            self.identifier = identifier
            self.teamID = teamID
            self.isValidTrusted = isValidTrusted
        }
    }

    private struct PinnedVendorUpdater {
        let signingIDPrefixes: [String]
        let expectedTeamID: String
        let canonicalPathTails: [[String]]
        let vendorBundlePrefix: String
        let linkedManagedBrowser: ManagedBrowserKind?
        let allowApplicationsRoot: Bool
    }

    private static let pinnedVendorUpdaters: [PinnedVendorUpdater] = [
        PinnedVendorUpdater(
            signingIDPrefixes: ["com.microsoft.autoupdate", "com.microsoft.update.agent", "com.microsoft.errorreporting"],
            expectedTeamID: "UBF8T346G9",
            canonicalPathTails: [["application support", "microsoft", "mau2.0"]],
            vendorBundlePrefix: "com.microsoft.",
            linkedManagedBrowser: .edge,
            allowApplicationsRoot: false
        ),
        PinnedVendorUpdater(
            signingIDPrefixes: ["com.adobe.acc.", "com.adobe.armdc.", "com.adobe.updater"],
            expectedTeamID: "JQ525L2MZD",
            canonicalPathTails: [["application support", "adobe"]],
            vendorBundlePrefix: "com.adobe.",
            linkedManagedBrowser: nil,
            allowApplicationsRoot: false
        ),
        PinnedVendorUpdater(
            signingIDPrefixes: ["com.jetbrains.toolbox"],
            expectedTeamID: "2ZEFAR8TH3",
            canonicalPathTails: [["application support", "jetbrains"]],
            vendorBundlePrefix: "com.jetbrains.",
            linkedManagedBrowser: nil,
            allowApplicationsRoot: false
        ),
        PinnedVendorUpdater(
            signingIDPrefixes: ["us.zoom.zoomautoupdater", "us.zoom.updater"],
            expectedTeamID: "BJ4HAAB9B3",
            canonicalPathTails: [["application support", "zoom.us"]],
            vendorBundlePrefix: "us.zoom.",
            linkedManagedBrowser: nil,
            allowApplicationsRoot: true
        ),
    ]

    private static let genericLauncherNames: Set<String> = [
        "sh", "bash", "zsh", "dash", "fish", "csh", "tcsh",
        "osascript", "python", "python3", "perl", "ruby", "php",
        "node", "bun", "deno", "curl", "wget", "open", "env",
        "sudo", "su", "launchctl", "installer",
        "safari", "google chrome", "microsoft edge", "brave browser", "firefox", "arc",
    ]

    private static let knownNestedUpdaterPrefixes: [String] = [
        "org.sparkle-project.sparkle.",
        "com.github.squirrel.shipit",
    ]

    public static func matchChannel(
        for proc: RunningProcessInfo,
        parent: RunningProcessInfo?,
        config: PolicyConfiguration,
        outerAppInspector: ((URL) -> OuterAppInfo?)? = nil
    ) -> SafeSelfUpdateChannel? {
        guard proc.codeSignatureStatus == .validTrusted,
              !proc.hasQuarantineXattr
        else {
            return nil
        }

        let signingIDLower = proc.signingIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let bundleIDLower = proc.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveID = signingIDLower ?? bundleIDLower
        let pathLower = proc.normalizedExecutablePathLower

        // Channel 1: Apple Platform or Mac App Store binary matching an approved app or bundle rule.
        if (proc.trustOrigin == .applePlatform || proc.trustOrigin == .macAppStore),
           (pathLower.hasPrefix("/applications/") || AppBundleInspector.isSystemLocation(proc.executablePath)),
           let effectiveID,
           isIDExplicitlyApprovedOrRuleTrusted(effectiveID, config: config)
        {
            return .applePlatformOrAppStore
        }

        // Channel 2: In-place trusted bundle / InstallFolder update (never from transient drop zones).
        if !AppBundleInspector.isTransientDownloadLocation(proc.executablePath) {
            if let effectiveID, isIDExplicitlyApprovedOrRuleTrusted(effectiveID, config: config) {
                return .inPlaceTrustedBundleOrFolder
            }
            for rule in config.appBlocker.appTrustRules where rule.scope == .installFolder && rule.overridesNewAppGuard {
                guard proc.hardlinkCount == 1 else { continue }
                let rootLower = AppGroupKeyBuilder.normalizeLexicalPath(rule.value).lowercased()
                if AppGroupKeyBuilder.isSafeInstallFolderRuleValue(rootLower),
                   pathLower.hasPrefix(rootLower + "/")
                {
                    return .inPlaceTrustedBundleOrFolder
                }
            }
        }

        // Channel 3: Trusted signed parent spawns same-Team helper/updater (e.g. Sparkle Autoupdate.app),
        // rejecting generic shells/browsers, transient drop zones, and cross-product mega-publisher swaps.
        if let parent,
           parent.codeSignatureStatus == .validTrusted,
           !parent.hasQuarantineXattr,
           !isGenericLauncher(parent),
           !isGenericLauncher(proc),
           !AppBundleInspector.isTransientDownloadLocation(proc.executablePath),
           let childTeam = proc.teamIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
           !childTeam.isEmpty,
           let parentTeam = parent.teamIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
           !parentTeam.isEmpty,
           childTeam.caseInsensitiveCompare(parentTeam) == .orderedSame
        {
            if AppGroupKeyBuilder.isMegaPublisher(teamIdentifier: childTeam, signingIdentifier: effectiveID) {
                guard let childID = effectiveID,
                      let parentID = (parent.signingIdentifier ?? parent.bundleIdentifier)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                      hasMatchingVendorBundlePrefix(childID, parentID)
                else {
                    return nil
                }
            }
            return .trustedParentSameTeamUpdater
        }

        // Channel 4: Pinned vendor background updater launched by launchd (ppid == 1) in its canonical location,
        // allowed only when the user already trusts at least one app from that vendor.
        if !AppBundleInspector.isTransientDownloadLocation(proc.executablePath),
           !isGenericLauncher(proc),
           !proc.declaresHTTPHandler,
           !proc.hasEmbeddedWebEngine,
           proc.hardlinkCount == 1,
           let effectiveID,
           case let .developerID(actualTeam) = proc.trustOrigin
        {
            let resolvedPath = AppBundleInspector.canonicalResolvedPath(proc.executablePath)
            let resolvedLower = resolvedPath.lowercased()
            let parts = resolvedLower.split(separator: "/", omittingEmptySubsequences: true)

            for vendor in pinnedVendorUpdaters {
                guard actualTeam.caseInsensitiveCompare(vendor.expectedTeamID) == .orderedSame else { continue }
                guard vendor.signingIDPrefixes.contains(where: { effectiveID == $0 || effectiveID.hasPrefix($0) }) else {
                    continue
                }
                guard matchesCanonicalVendorUpdaterPath(parts: parts, resolvedLower: resolvedLower, vendor: vendor) else {
                    continue
                }
                if isVendorTrusted(vendor, config: config) {
                    return .verifiedVendorBackgroundUpdater
                }
            }
        }

        // Channel 5: Detached/XPC/launchd-spawned nested updater helper (e.g. Sparkle Autoupdate.app, Squirrel ShipIt)
        // sealed inside an approved outer /Applications/<App>.app or ~/Applications/<App>.app bundle.
        if !AppBundleInspector.isTransientDownloadLocation(proc.executablePath),
           !isGenericLauncher(proc),
           !proc.declaresHTTPHandler,
           !proc.hasEmbeddedWebEngine,
           let outerAppURL = extractCanonicalOuterAppURL(from: proc.executablePath)
        {
            let inspector = outerAppInspector ?? Self.defaultInspectOuterApp
            if let outer = inspector(outerAppURL),
               outer.isValidTrusted,
               isIDExplicitlyApprovedOrRuleTrusted(outer.identifier.lowercased(), config: config)
            {
                let sameTeam: Bool = {
                    guard let childTeam = proc.teamIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
                          !childTeam.isEmpty,
                          let parentTeam = outer.teamID?.trimmingCharacters(in: .whitespacesAndNewlines),
                          !parentTeam.isEmpty
                    else {
                        return false
                    }
                    return childTeam.caseInsensitiveCompare(parentTeam) == .orderedSame
                }()
                let isKnownUpdaterFramework = effectiveID.map { id in
                    knownNestedUpdaterPrefixes.contains(where: { id == $0 || id.hasPrefix($0) })
                } ?? false
                if sameTeam || isKnownUpdaterFramework {
                    return .approvedOuterAppNestedUpdater
                }
            }
        }

        return nil
    }

    private static func matchesCanonicalVendorUpdaterPath(
        parts: [Substring],
        resolvedLower: String,
        vendor: PinnedVendorUpdater
    ) -> Bool {
        if vendor.allowApplicationsRoot && resolvedLower.hasPrefix("/applications/zoom.us.app/") {
            return true
        }
        for tail in vendor.canonicalPathTails {
            if parts.count >= tail.count + 1 && parts[0] == "library" {
                let slice = Array(parts[1 ..< (1 + tail.count)]).map(String.init)
                if slice == tail {
                    return true
                }
            }
            if parts.count >= tail.count + 3 && parts[0] == "users" && parts[2] == "library" {
                let slice = Array(parts[3 ..< (3 + tail.count)]).map(String.init)
                if slice == tail {
                    return true
                }
            }
        }
        return false
    }

    private static func isVendorTrusted(_ vendor: PinnedVendorUpdater, config: PolicyConfiguration) -> Bool {
        if let linkedBrowser = vendor.linkedManagedBrowser,
           config.browserHardening.allowedManagedBrowsers.contains(linkedBrowser)
        {
            return true
        }
        let prefixLower = vendor.vendorBundlePrefix.lowercased()
        if config.appBlocker.approvedAppIdentifiers.contains(where: { $0.lowercased().hasPrefix(prefixLower) }) {
            return true
        }
        return config.appBlocker.appTrustRules.contains { rule in
            switch rule.scope {
            case .bundleOrSigningID:
                return rule.overridesNewAppGuard && rule.value.lowercased().hasPrefix(prefixLower)
            case .developerTeamID:
                return rule.overridesNewAppGuard && rule.value.caseInsensitiveCompare(vendor.expectedTeamID) == .orderedSame
            case .installFolder, .exactBinary:
                return false
            }
        }
    }

    private static func extractCanonicalOuterAppURL(from rawPath: String) -> URL? {
        let resolved = AppBundleInspector.canonicalResolvedPath(rawPath)
        guard !AppBundleInspector.isTransientDownloadLocation(resolved) else { return nil }
        let parts = resolved.split(separator: "/", omittingEmptySubsequences: true)
        guard !parts.isEmpty else { return nil }
        let lowerParts = parts.map { $0.lowercased() }

        let outerAppIndex: Int
        if lowerParts.count >= 4 && lowerParts[0] == "applications" && lowerParts[1].hasSuffix(".app") && lowerParts[2] == "contents" {
            outerAppIndex = 1
        } else if lowerParts.count >= 6 && lowerParts[0] == "users" && lowerParts[2] == "applications" && lowerParts[3].hasSuffix(".app") && lowerParts[4] == "contents" {
            outerAppIndex = 3
        } else {
            return nil
        }

        // Only consider helpers nested inside a sub-bundle or Contents/Frameworks|Library|Helpers
        // (not the outer app's own main executable under Contents/MacOS/<Main>).
        guard lowerParts.count > outerAppIndex + 2 else { return nil }
        let subDir = lowerParts[outerAppIndex + 2]
        let isNestedHelperDir = subDir == "frameworks" || subDir == "library" || subDir == "helpers" || subDir == "xpcservices"
        guard isNestedHelperDir else { return nil }

        let outerPath = "/" + parts[0 ... outerAppIndex].joined(separator: "/")
        return URL(fileURLWithPath: outerPath, isDirectory: true)
    }

    private static func defaultInspectOuterApp(_ outerURL: URL) -> OuterAppInfo? {
        let sig = AppBundleInspector.inspectCodeSignatureDetails(
            at: outerURL,
            allowManagedBrowserResourceFallback: true
        )
        guard sig.status == .validTrusted else {
            return nil
        }
        let id = sig.signingIdentifier ?? Bundle(url: outerURL)?.bundleIdentifier
        guard let id, !id.isEmpty else {
            return nil
        }
        return OuterAppInfo(identifier: id, teamID: sig.teamIdentifier, isValidTrusted: true)
    }

    private static func isIDExplicitlyApprovedOrRuleTrusted(_ idLower: String, config: PolicyConfiguration) -> Bool {
        if config.appBlocker.approvedAppIdentifiers.contains(where: { $0.lowercased() == idLower }) {
            return true
        }
        return config.appBlocker.appTrustRules.contains { rule in
            rule.scope == .bundleOrSigningID
                && rule.overridesNewAppGuard
                && rule.value.lowercased() == idLower
        }
    }

    private static func isGenericLauncher(_ proc: RunningProcessInfo) -> Bool {
        let nameLower = proc.processName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if genericLauncherNames.contains(nameLower) {
            return true
        }
        let exeBase = URL(fileURLWithPath: proc.executablePath).lastPathComponent.lowercased()
        return genericLauncherNames.contains(exeBase)
    }

    private static func hasMatchingVendorBundlePrefix(_ a: String, _ b: String) -> Bool {
        let aParts = a.split(separator: ".", omittingEmptySubsequences: true)
        let bParts = b.split(separator: ".", omittingEmptySubsequences: true)
        guard aParts.count >= 2, bParts.count >= 2 else { return false }
        return aParts[0] == bParts[0] && aParts[1] == bParts[1]
    }
}

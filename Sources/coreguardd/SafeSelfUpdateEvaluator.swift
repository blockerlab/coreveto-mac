import CorePolicy
import Foundation

public enum SafeSelfUpdateChannel: String, Equatable, Sendable {
    case applePlatformOrAppStore
    case inPlaceTrustedBundleOrFolder
    case trustedParentSameTeamUpdater
}

/// Native macOS `SafeSelfUpdate` evaluator (`UX-01`):
/// Allows legitimate signed app self-updaters (Sparkle / Squirrel / in-place vendor updaters /
/// Apple App Store updates) to run under `Smart Protection` & `Strict Lockdown` without opening
/// Quarantine loopholes or weakening explicit blocks / tamper shields.
public enum SafeSelfUpdateEvaluator {
    private static let genericLauncherNames: Set<String> = [
        "sh", "bash", "zsh", "dash", "fish", "csh", "tcsh",
        "osascript", "python", "python3", "perl", "ruby", "php",
        "node", "bun", "deno", "curl", "wget", "open", "env",
        "sudo", "su", "launchctl", "installer",
        "safari", "google chrome", "microsoft edge", "brave browser", "firefox", "arc",
    ]

    public static func matchChannel(
        for proc: RunningProcessInfo,
        parent: RunningProcessInfo?,
        config: PolicyConfiguration
    ) -> SafeSelfUpdateChannel? {
        guard proc.codeSignatureStatus == .validTrusted,
              proc.hardlinkCount == 1,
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
           parent.hardlinkCount == 1,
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

        return nil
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

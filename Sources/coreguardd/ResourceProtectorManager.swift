import CorePolicy
import Darwin
import Foundation
import OSLog

/// Abstracts `lstat`/`lchown` so `ResourceProtectorManager` can safely run in both root production
/// and hermetic non-root unit tests.
public protocol POSIXOwnershipControlling: Sendable {
    func statUIDGID(at url: URL) -> ProtectedResourceOwnership?
    @discardableResult
    func setOwner(uid: uid_t, gid: gid_t, at url: URL) -> Bool
}

public struct DarwinPOSIXOwnershipController: POSIXOwnershipControlling {
    private let requiresRoot: Bool

    public init(requiresRoot: Bool = true) {
        self.requiresRoot = requiresRoot
    }

    public func statUIDGID(at url: URL) -> ProtectedResourceOwnership? {
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else {
            return nil
        }
        return ProtectedResourceOwnership(uid: st.st_uid, gid: st.st_gid)
    }

    @discardableResult
    public func setOwner(uid: uid_t, gid: gid_t, at url: URL) -> Bool {
        guard !requiresRoot || Darwin.geteuid() == 0 else {
            return false
        }
        do {
            try SafeFileOps.chownNoFollow(uid: uid, gid: gid, at: url)
            return true
        } catch {
            return false
        }
    }
}

/// Read-only probe checking whether `coreguardd` holds macOS Full Disk Access (`kTCCServiceSystemPolicyAllFiles`).
/// Calling `opendir` on macOS's TCC directory and closing immediately never reads or writes any file while
/// letting macOS automatically list `/Library/PrivilegedHelperTools/coreguardd` under Full Disk Access.
public protocol FullDiskAccessProbing: Sendable {
    func hasFullDiskAccess() -> Bool
}

public struct DarwinFullDiskAccessProbe: FullDiskAccessProbing {
    private let requiresRoot: Bool
    private let probeDirectoryPath: String

    public init(
        requiresRoot: Bool = true,
        probeDirectoryPath: String = "/Library/Application Support/com.apple.TCC"
    ) {
        self.requiresRoot = requiresRoot
        self.probeDirectoryPath = probeDirectoryPath
    }

    public func hasFullDiskAccess() -> Bool {
        guard !requiresRoot || Darwin.geteuid() == 0 else {
            return false
        }
        guard let dir = Darwin.opendir(probeDirectoryPath) else {
            return false
        }
        Darwin.closedir(dir)
        return true
    }
}

public struct AppSignatureSnapshot: Equatable, Sendable {
    public let isValid: Bool
    public let teamIdentifier: String?
    public let signingIdentifier: String?

    public init(
        isValid: Bool,
        teamIdentifier: String? = nil,
        signingIdentifier: String? = nil
    ) {
        self.isValid = isValid
        let trimmedTeam = teamIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.teamIdentifier = (trimmedTeam?.isEmpty == false) ? trimmedTeam : nil
        self.signingIdentifier = signingIdentifier
    }
}

public protocol AppBundleSignatureInspecting: Sendable {
    func inspectSignature(at bundleURL: URL) -> AppSignatureSnapshot
}

public struct SystemAppBundleSignatureInspector: AppBundleSignatureInspecting {
    public init() {}

    public func inspectSignature(at bundleURL: URL) -> AppSignatureSnapshot {
        let details = AppBundleInspector.inspectCodeSignatureDetails(
            at: bundleURL,
            allowManagedBrowserResourceFallback: true
        )
        return AppSignatureSnapshot(
            isValid: details.isValid,
            teamIdentifier: details.teamIdentifier,
            signingIdentifier: details.signingIdentifier
        )
    }
}

public struct AppSignatureUpdateEvent: Equatable, Sendable {
    public let appID: String
    public let displayName: String
    public let bundlePath: String
    public let pinnedTeamID: String?
    public let clearExpiredUpdateWindow: Bool
    public let verificationWarning: String?
    public let shouldUpdateWarning: Bool
    public let isTamperAlert: Bool

    public init(
        appID: String,
        displayName: String,
        bundlePath: String,
        pinnedTeamID: String? = nil,
        clearExpiredUpdateWindow: Bool = false,
        verificationWarning: String? = nil,
        shouldUpdateWarning: Bool = false,
        isTamperAlert: Bool = false
    ) {
        self.appID = appID
        self.displayName = displayName
        self.bundlePath = bundlePath
        self.pinnedTeamID = pinnedTeamID
        self.clearExpiredUpdateWindow = clearExpiredUpdateWindow
        self.verificationWarning = verificationWarning
        self.shouldUpdateWarning = shouldUpdateWarning
        self.isTamperAlert = isTamperAlert
    }
}

public struct ResourceProtectorSyncResult: Equatable, Sendable {
    public let addedOwnerships: [String: ProtectedResourceOwnership]
    public let restoredPaths: [String]
    public let watchedURLs: [URL]
    public let lockErrorsByPath: [String: String]
    public let appSignatureEvents: [AppSignatureUpdateEvent]

    public init(
        addedOwnerships: [String: ProtectedResourceOwnership] = [:],
        restoredPaths: [String] = [],
        watchedURLs: [URL] = [],
        lockErrorsByPath: [String: String] = [:],
        appSignatureEvents: [AppSignatureUpdateEvent] = []
    ) {
        self.addedOwnerships = addedOwnerships
        self.restoredPaths = restoredPaths
        self.watchedURLs = watchedURLs
        self.lockErrorsByPath = lockErrorsByPath
        self.appSignatureEvents = appSignatureEvents
    }

    public static let empty = ResourceProtectorSyncResult()
}

/// Applies non-destructive macOS APFS ACLs, root container ownership, and optional `chflags schg` locks
/// to user-protected `.app` bundles and folders while guaranteeing exact restoration on unprotect/uninstall.
public actor ResourceProtectorManager {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "protector")
    private static let chmodExecutable = "/bin/chmod"
    private static let chmodBatchSize = 200
    private static let errorRetryBackoffSeconds: TimeInterval = 60

    private struct TreeItem: Sendable {
        let url: URL
        let isDirectory: Bool
        let isPackage: Bool
        let depth: Int
    }

    private let runner: any CommandExecuting
    private let fileFlags: any FileFlagControlling
    private let ownership: any POSIXOwnershipControlling
    private let signatureInspector: any AppBundleSignatureInspecting
    private let maxFolderEntries: Int
    private let maxAppBundleEntries: Int
    private let maxAppACLTargets: Int

    private var lastAppliedSignatures: [String: String] = [:]
    private var lockErrorsByPath: [String: String] = [:]
    private var lastFailedAttemptAt: [String: Date] = [:]
    private var activeUpdateWindowAppIDs: Set<String> = []
    private var pinnedTeamIDByAppID: [String: String] = [:]

    public init(
        runner: any CommandExecuting = ProcessCommandRunner(),
        fileFlags: any FileFlagControlling = DarwinFileFlagController(),
        ownership: any POSIXOwnershipControlling = DarwinPOSIXOwnershipController(),
        signatureInspector: any AppBundleSignatureInspecting = SystemAppBundleSignatureInspector(),
        maxFolderEntries: Int = 2_500,
        maxAppBundleEntries: Int = 25_000,
        maxAppACLTargets: Int = 1_500
    ) {
        self.runner = runner
        self.fileFlags = fileFlags
        self.ownership = ownership
        self.signatureInspector = signatureInspector
        self.maxFolderEntries = max(1, maxFolderEntries)
        self.maxAppBundleEntries = max(1, maxAppBundleEntries)
        self.maxAppACLTargets = max(1, maxAppACLTargets)
    }

    public func currentLockErrors() -> [String: String] {
        lockErrorsByPath
    }

    public func sync(
        config: PolicyConfiguration,
        uninstallAuthorized: Bool,
        trackedOwnerships: [String: ProtectedResourceOwnership],
        forceReapply: Bool = false,
        consoleHomeURL: URL? = nil,
        now: Date = Date()
    ) -> ResourceProtectorSyncResult {
        if uninstallAuthorized {
            let restored = teardownAll(trackedOwnerships: trackedOwnerships)
            return ResourceProtectorSyncResult(
                addedOwnerships: [:],
                restoredPaths: restored,
                watchedURLs: [],
                lockErrorsByPath: [:],
                appSignatureEvents: []
            )
        }

        var addedOwnerships: [String: ProtectedResourceOwnership] = [:]
        var restoredPaths: [String] = []
        var watchedURLs: [URL] = []
        var desiredSignatures: [String: String] = [:]
        var configuredPaths = Set<String>()
        var appSignatureEvents: [AppSignatureUpdateEvent] = []
        var activeImmutableAppIDs: Set<String> = []

        for appEntry in config.resourceProtection.protectedApps where appEntry.protectBundleImmutable {
            activeImmutableAppIDs.insert(appEntry.id)
            if let existingTeam = appEntry.pinnedTeamID, !existingTeam.isEmpty {
                pinnedTeamIDByAppID[appEntry.id] = existingTeam
            }

            let cleanPath = URL(fileURLWithPath: appEntry.bundlePath).standardizedFileURL.path
            guard cleanPath.hasSuffix(".app") else {
                continue
            }
            let rootURL = URL(fileURLWithPath: cleanPath, isDirectory: true)
            let bundleExists = FileManager.default.fileExists(atPath: cleanPath)

            if appEntry.isUpdateWindowActive(at: now) {
                if pinnedTeamIDByAppID[appEntry.id] == nil && bundleExists {
                    let sig = signatureInspector.inspectSignature(at: rootURL)
                    if sig.isValid, let teamID = sig.teamIdentifier, !teamID.isEmpty {
                        pinnedTeamIDByAppID[appEntry.id] = teamID
                        appSignatureEvents.append(
                            AppSignatureUpdateEvent(
                                appID: appEntry.id,
                                displayName: appEntry.displayName,
                                bundlePath: cleanPath,
                                pinnedTeamID: teamID
                            )
                        )
                    }
                }
                activeUpdateWindowAppIDs.insert(appEntry.id)
                continue
            }

            configuredPaths.insert(cleanPath)

            guard bundleExists else {
                lockErrorsByPath[cleanPath] = "Application bundle was not found at \(cleanPath)."
                continue
            }

            var forceApplyForCompletedUpdate = false
            let windowExpired = appEntry.updateWindowUntil.map { $0 <= now } ?? false
            let justEndedManually = activeUpdateWindowAppIDs.contains(appEntry.id)
            if windowExpired || justEndedManually {
                activeUpdateWindowAppIDs.remove(appEntry.id)
                forceApplyForCompletedUpdate = true

                let sig = signatureInspector.inspectSignature(at: rootURL)
                let expectedTeam = appEntry.pinnedTeamID ?? pinnedTeamIDByAppID[appEntry.id]
                if let expectedTeam, !expectedTeam.isEmpty {
                    if !sig.isValid {
                        appSignatureEvents.append(
                            AppSignatureUpdateEvent(
                                appID: appEntry.id,
                                displayName: appEntry.displayName,
                                bundlePath: cleanPath,
                                pinnedTeamID: expectedTeam,
                                clearExpiredUpdateWindow: true,
                                verificationWarning: "Signature invalid after update window for \(appEntry.displayName) (expected Team ID \(expectedTeam)). Bundle re-locked — verify this app before launching.",
                                shouldUpdateWarning: true,
                                isTamperAlert: true
                            )
                        )
                    } else if sig.teamIdentifier != expectedTeam {
                        appSignatureEvents.append(
                            AppSignatureUpdateEvent(
                                appID: appEntry.id,
                                displayName: appEntry.displayName,
                                bundlePath: cleanPath,
                                pinnedTeamID: expectedTeam,
                                clearExpiredUpdateWindow: true,
                                verificationWarning: "Developer Team ID changed during update window for \(appEntry.displayName) (expected \(expectedTeam), found \(sig.teamIdentifier ?? "none")). Bundle re-locked — verify this app before launching.",
                                shouldUpdateWarning: true,
                                isTamperAlert: true
                            )
                        )
                    } else {
                        appSignatureEvents.append(
                            AppSignatureUpdateEvent(
                                appID: appEntry.id,
                                displayName: appEntry.displayName,
                                bundlePath: cleanPath,
                                pinnedTeamID: expectedTeam,
                                clearExpiredUpdateWindow: true,
                                verificationWarning: nil,
                                shouldUpdateWarning: true,
                                isTamperAlert: false
                            )
                        )
                    }
                } else {
                    let discoveredTeam = sig.isValid ? sig.teamIdentifier : nil
                    if let discoveredTeam, !discoveredTeam.isEmpty {
                        pinnedTeamIDByAppID[appEntry.id] = discoveredTeam
                    }
                    appSignatureEvents.append(
                        AppSignatureUpdateEvent(
                            appID: appEntry.id,
                            displayName: appEntry.displayName,
                            bundlePath: cleanPath,
                            pinnedTeamID: discoveredTeam,
                            clearExpiredUpdateWindow: true,
                            verificationWarning: nil,
                            shouldUpdateWarning: true,
                            isTamperAlert: false
                        )
                    )
                }
            } else if pinnedTeamIDByAppID[appEntry.id] == nil {
                let sig = signatureInspector.inspectSignature(at: rootURL)
                if sig.isValid, let teamID = sig.teamIdentifier, !teamID.isEmpty {
                    pinnedTeamIDByAppID[appEntry.id] = teamID
                    appSignatureEvents.append(
                        AppSignatureUpdateEvent(
                            appID: appEntry.id,
                            displayName: appEntry.displayName,
                            bundlePath: cleanPath,
                            pinnedTeamID: teamID
                        )
                    )
                }
            }

            let signature = "app:immutable:v3"
            desiredSignatures[cleanPath] = signature
            watchedURLs.append(rootURL)
            let contentsURL = rootURL.appendingPathComponent("Contents", isDirectory: true)
            if FileManager.default.fileExists(atPath: contentsURL.path) {
                watchedURLs.append(contentsURL)
            }

            let ownerRecord = trackedOwnerships[cleanPath] ?? addedOwnerships[cleanPath] ?? ownership.statUIDGID(at: rootURL)
            if trackedOwnerships[cleanPath] == nil, let ownerRecord {
                addedOwnerships[cleanPath] = ownerRecord
            }

            let currentRootOwner = ownership.statUIDGID(at: rootURL)
            let currentContentsOwner = FileManager.default.fileExists(atPath: contentsURL.path)
                ? ownership.statUIDGID(at: contentsURL)
                : nil

            let hasActiveError = lockErrorsByPath[cleanPath] != nil
            let backoffElapsed = lastFailedAttemptAt[cleanPath].map { now.timeIntervalSince($0) >= Self.errorRetryBackoffSeconds } ?? true
            let driftDetected = (currentRootOwner?.uid != 0 && trackedOwnerships[cleanPath] != nil)
                || (currentContentsOwner != nil && currentContentsOwner?.uid != 0 && trackedOwnerships[cleanPath] != nil)
                || !fileFlags.isSystemImmutable(at: rootURL)

            let needsApply: Bool
            if forceReapply || forceApplyForCompletedUpdate || lastAppliedSignatures[cleanPath] != signature {
                needsApply = true
            } else if hasActiveError {
                needsApply = backoffElapsed
            } else {
                needsApply = driftDetected
            }

            if needsApply {
                if let failureMessage = applyAppBundleLock(at: rootURL, originalOwner: ownerRecord) {
                    lockErrorsByPath[cleanPath] = failureMessage
                    lastFailedAttemptAt[cleanPath] = now
                } else {
                    lockErrorsByPath.removeValue(forKey: cleanPath)
                    lastFailedAttemptAt.removeValue(forKey: cleanPath)
                    lastAppliedSignatures[cleanPath] = signature
                }
            }
        }

        // Prune update window & Team ID tracking for removed or downgraded apps.
        let trackedConfiguredAppIDs = Set(config.resourceProtection.protectedApps.map(\.id))
        activeUpdateWindowAppIDs.formIntersection(activeImmutableAppIDs)
        for existingPinnedID in Array(pinnedTeamIDByAppID.keys) where !trackedConfiguredAppIDs.contains(existingPinnedID) {
            pinnedTeamIDByAppID.removeValue(forKey: existingPinnedID)
        }

        var effectiveProtectedFolders = config.resourceProtection.protectedFolders
        if config.browserHardening.protectForcedExtensionSettingsOnDisk,
           !config.browserHardening.forceExtensions.isEmpty,
           let consoleHomeURL
        {
            let extIDs = Set(
                config.browserHardening.forceExtensions.flatMap {
                    BrowserExtensionParser.knownExtensionIDs(for: $0)
                }
            )
            if !extIDs.isEmpty {
                let existingPaths = Set(
                    effectiveProtectedFolders.map { URL(fileURLWithPath: $0.path).standardizedFileURL.path }
                )
                let browserBaseRoots = [
                    consoleHomeURL.appendingPathComponent("Library/Application Support/Google/Chrome", isDirectory: true),
                    consoleHomeURL.appendingPathComponent("Library/Application Support/Microsoft Edge", isDirectory: true),
                    consoleHomeURL.appendingPathComponent("Library/Application Support/BraveSoftware/Brave-Browser", isDirectory: true),
                ]
                var browserProfileRoots: [URL] = []
                let fm = FileManager.default
                for baseRoot in browserBaseRoots {
                    let defaultURL = baseRoot.appendingPathComponent("Default", isDirectory: true)
                    if fm.fileExists(atPath: defaultURL.path) {
                        browserProfileRoots.append(defaultURL)
                    }
                    if let entries = try? fm.contentsOfDirectory(
                        at: baseRoot,
                        includingPropertiesForKeys: [.isDirectoryKey],
                        options: [.skipsHiddenFiles]
                    ) {
                        let extraProfiles = entries
                            .filter { $0.lastPathComponent.hasPrefix("Profile ") }
                            .sorted { $0.lastPathComponent < $1.lastPathComponent }
                            .prefix(15)
                        browserProfileRoots.append(contentsOf: extraProfiles)
                    }
                }
                for profileRoot in browserProfileRoots {
                    for subDirName in ["Local Extension Settings", "Sync Extension Settings"] {
                        let settingsParent = profileRoot.appendingPathComponent(subDirName, isDirectory: true)
                        for extID in extIDs.sorted() {
                            let candidateURL = settingsParent.appendingPathComponent(extID, isDirectory: true)
                            let cleanPath = candidateURL.standardizedFileURL.path
                            guard !existingPaths.contains(cleanPath),
                                  FileManager.default.fileExists(atPath: cleanPath),
                                  ProtectedFolderEntry.isSafeProtectableFolderPath(cleanPath)
                            else {
                                continue
                            }
                            effectiveProtectedFolders.append(
                                ProtectedFolderEntry(
                                    path: cleanPath,
                                    displayName: "Extension Settings (\(extID))",
                                    mode: .preserveContentsAppendFriendly
                                )
                            )
                        }
                    }
                }
            }
        }

        for folderEntry in effectiveProtectedFolders {
            let cleanPath = URL(fileURLWithPath: folderEntry.path).standardizedFileURL.path
            guard ProtectedFolderEntry.isSafeProtectableFolderPath(cleanPath) else {
                continue
            }
            configuredPaths.insert(cleanPath)
            guard FileManager.default.fileExists(atPath: cleanPath) else {
                lockErrorsByPath[cleanPath] = "Protected folder was not found at \(cleanPath)."
                continue
            }

            let signature = "folder:\(folderEntry.mode.rawValue)"
            desiredSignatures[cleanPath] = signature
            let folderURL = URL(fileURLWithPath: cleanPath, isDirectory: true)
            watchedURLs.append(folderURL)

            let ownerRecord = trackedOwnerships[cleanPath] ?? addedOwnerships[cleanPath] ?? ownership.statUIDGID(at: folderURL)
            if trackedOwnerships[cleanPath] == nil, let ownerRecord {
                addedOwnerships[cleanPath] = ownerRecord
            }

            let currentRootOwner = ownership.statUIDGID(at: folderURL)
            let missingStrictImmutable = folderEntry.mode == .strictImmutableVault && !fileFlags.isSystemImmutable(at: folderURL)
            let hasActiveError = lockErrorsByPath[cleanPath] != nil
            let backoffElapsed = lastFailedAttemptAt[cleanPath].map { now.timeIntervalSince($0) >= Self.errorRetryBackoffSeconds } ?? true
            let driftDetected = (currentRootOwner?.uid != 0 && trackedOwnerships[cleanPath] != nil) || missingStrictImmutable

            let needsApply: Bool
            if forceReapply || lastAppliedSignatures[cleanPath] != signature {
                needsApply = true
            } else if hasActiveError {
                needsApply = backoffElapsed
            } else {
                needsApply = driftDetected
            }

            if needsApply {
                if let failureMessage = applyFolderProtection(entry: folderEntry, at: folderURL, originalOwner: ownerRecord) {
                    lockErrorsByPath[cleanPath] = failureMessage
                    lastFailedAttemptAt[cleanPath] = now
                } else {
                    lockErrorsByPath.removeValue(forKey: cleanPath)
                    lastFailedAttemptAt.removeValue(forKey: cleanPath)
                    lastAppliedSignatures[cleanPath] = signature
                }
            }
        }

        // Prune errors for resources removed or downgraded to Anti-Kill-only.
        for existingErrorPath in Array(lockErrorsByPath.keys) where !configuredPaths.contains(existingErrorPath) {
            lockErrorsByPath.removeValue(forKey: existingErrorPath)
            lastFailedAttemptAt.removeValue(forKey: existingErrorPath)
        }

        // Restore anything previously locked that is no longer active (or app protectBundleImmutable flipped to false).
        let staleTrackedPaths = Set(trackedOwnerships.keys).union(lastAppliedSignatures.keys)
            .subtracting(configuredPaths)
        for stalePath in staleTrackedPaths.sorted() {
            restoreResource(atPath: stalePath, originalOwner: trackedOwnerships[stalePath])
            lastAppliedSignatures.removeValue(forKey: stalePath)
            lockErrorsByPath.removeValue(forKey: stalePath)
            lastFailedAttemptAt.removeValue(forKey: stalePath)
            restoredPaths.append(stalePath)
        }

        return ResourceProtectorSyncResult(
            addedOwnerships: addedOwnerships,
            restoredPaths: restoredPaths,
            watchedURLs: watchedURLs,
            lockErrorsByPath: lockErrorsByPath,
            appSignatureEvents: appSignatureEvents
        )
    }

    public func teardownAll(trackedOwnerships: [String: ProtectedResourceOwnership]) -> [String] {
        let allPaths = Set(trackedOwnerships.keys).union(lastAppliedSignatures.keys)
        var restored: [String] = []
        for path in allPaths.sorted() {
            if restoreResource(atPath: path, originalOwner: trackedOwnerships[path]) {
                restored.append(path)
            }
            lastAppliedSignatures.removeValue(forKey: path)
            lockErrorsByPath.removeValue(forKey: path)
            lastFailedAttemptAt.removeValue(forKey: path)
        }
        activeUpdateWindowAppIDs.removeAll()
        pinnedTeamIDByAppID.removeAll()
        return restored
    }

    private func applyAppBundleLock(at appURL: URL, originalOwner: ProtectedResourceOwnership?) -> String? {
        do {
            try SafeFileOps.validateNoSymlinks(atPath: appURL.path)
        } catch {
            return formatLockFailureMessage(targetName: appURL.lastPathComponent, detail: error.localizedDescription)
        }
        let treeItems = boundedTreeItemsBFS(under: appURL, includePackageContents: true)
        clearImmutableFlags(in: treeItems)

        let aclTargetPaths = selectAppACLTargetPaths(from: treeItems)
        _ = removeACLsInBatches(paths: aclTargetPaths)

        // Lock the bundle breadth-first (.app, Contents/, Info.plist, PkgInfo, MacOS/, Frameworks/, Resources/)
        // with anti-delete ACLs on critical bundle structure + root ownership & SF_IMMUTABLE bottom-up across the tree.
        let denyRule = "everyone deny delete,delete_child,writesecurity,chown"
        let aclError = applyACLInBatches(rule: denyRule, paths: aclTargetPaths)

        let gid = originalOwner?.gid ?? 0
        var firstSystemError: String?
        for item in treeItems.reversed() {
            if !ownership.setOwner(uid: 0, gid: gid, at: item.url), firstSystemError == nil {
                firstSystemError = "chown failed on \(item.url.lastPathComponent)"
            }
            do {
                try fileFlags.setSystemImmutable(true, at: item.url)
            } catch {
                if firstSystemError == nil {
                    firstSystemError = error.localizedDescription
                }
            }
        }

        if let verificationFailure = verifyAppBundleLocked(
            appURL: appURL,
            aclError: aclError,
            systemError: firstSystemError
        ) {
            Self.logger.error("App Protector lock blocked on \(appURL.path, privacy: .public): \(verificationFailure, privacy: .public)")
            return verificationFailure
        }

        Self.logger.info("Applied deep App Protector lock across \(treeItems.count, privacy: .public) BFS items (\(aclTargetPaths.count, privacy: .public) ACL targets) in \(appURL.path, privacy: .public)")
        return nil
    }

    private func verifyAppBundleLocked(
        appURL: URL,
        aclError: String?,
        systemError: String?
    ) -> String? {
        let contentsURL = appURL.appendingPathComponent("Contents", isDirectory: true)
        let infoPlistURL = contentsURL.appendingPathComponent("Info.plist", isDirectory: false)
        var anchors = [appURL]
        if FileManager.default.fileExists(atPath: contentsURL.path) {
            anchors.append(contentsURL)
        }
        if FileManager.default.fileExists(atPath: infoPlistURL.path) {
            anchors.append(infoPlistURL)
        }

        var missingAnchors: [String] = []
        for anchor in anchors {
            let isRootOwned = ownership.statUIDGID(at: anchor)?.uid == 0
            let isImmutable = fileFlags.isSystemImmutable(at: anchor)
            if !isRootOwned || !isImmutable {
                missingAnchors.append(anchor.lastPathComponent)
            }
        }

        guard missingAnchors.isEmpty && aclError == nil else {
            let reasonDetail = aclError ?? systemError ?? "missing root/schg lock on \(missingAnchors.joined(separator: ", "))"
            return formatLockFailureMessage(targetName: appURL.lastPathComponent, detail: reasonDetail)
        }
        return nil
    }

    private func applyFolderProtection(
        entry: ProtectedFolderEntry,
        at folderURL: URL,
        originalOwner: ProtectedResourceOwnership?
    ) -> String? {
        do {
            try SafeFileOps.validateNoSymlinks(atPath: folderURL.path)
        } catch {
            return formatLockFailureMessage(targetName: folderURL.lastPathComponent, detail: error.localizedDescription)
        }
        let targets = boundedTreeItemsBFS(under: folderURL, includePackageContents: false)
        clearImmutableFlags(in: targets)
        _ = try? runner.run(executable: Self.chmodExecutable, arguments: ["-h", "-RN", folderURL.path])

        let originalUserRule = resolvedUserAllowRule(originalOwner: originalOwner)
        let originalGID = originalOwner?.gid ?? 0
        var firstError: String?

        switch entry.mode {
        case .preventFolderDeleteAllowAppWrites:
            if let allowRule = originalUserRule,
               let err = runChmodChecked(arguments: ["-h", "+a", "\(allowRule) allow list,search,readattr,readextattr,readsecurity,add_file,add_subdirectory,write,append,writeattr,writeextattr", folderURL.path])
            {
                firstError = firstError ?? err
            }
            if let err = runChmodChecked(arguments: ["-h", "+a", "everyone deny delete,writesecurity,chown", folderURL.path]) {
                firstError = firstError ?? err
            }
            if !ownership.setOwner(uid: 0, gid: originalGID, at: folderURL) {
                firstError = firstError ?? "chown root failed on \(folderURL.lastPathComponent)"
            }

        case .preserveContentsAppendFriendly:
            for item in targets {
                if item.isDirectory {
                    if let allowRule = originalUserRule,
                       let err = runChmodChecked(arguments: ["-h", "+a", "\(allowRule) allow list,search,readattr,readextattr,readsecurity,add_file,add_subdirectory,write,append,writeattr,writeextattr,file_inherit,directory_inherit", item.url.path])
                    {
                        firstError = firstError ?? err
                    }
                    if let err = runChmodChecked(arguments: ["-h", "+a", "everyone deny delete,writesecurity,chown,file_inherit,directory_inherit", item.url.path]) {
                        firstError = firstError ?? err
                    }
                    if let err = runChmodChecked(arguments: ["-h", "+a", "everyone deny delete_child,directory_inherit", item.url.path]) {
                        firstError = firstError ?? err
                    }
                } else {
                    if let allowRule = originalUserRule,
                       let err = runChmodChecked(arguments: ["-h", "+a", "\(allowRule) allow read,write,append,readattr,writeattr,readextattr,writeextattr,readsecurity", item.url.path])
                    {
                        firstError = firstError ?? err
                    }
                    if let err = runChmodChecked(arguments: ["-h", "+a", "everyone deny delete,writesecurity,chown", item.url.path]) {
                        firstError = firstError ?? err
                    }
                }
                if !ownership.setOwner(uid: 0, gid: originalGID, at: item.url) {
                    firstError = firstError ?? "chown root failed on \(item.url.lastPathComponent)"
                }
            }

        case .strictImmutableVault:
            for item in targets.reversed() {
                if let err = runChmodChecked(arguments: ["-h", "+a", "everyone deny delete,writesecurity,chown", item.url.path]) {
                    firstError = firstError ?? err
                }
                if !ownership.setOwner(uid: 0, gid: originalGID, at: item.url) {
                    firstError = firstError ?? "chown root failed on \(item.url.lastPathComponent)"
                }
                do {
                    try fileFlags.setSystemImmutable(true, at: item.url)
                } catch {
                    firstError = firstError ?? error.localizedDescription
                }
            }
        }

        let rootIsOwnedByRoot = ownership.statUIDGID(at: folderURL)?.uid == 0
        let rootStrictOK = entry.mode != .strictImmutableVault || fileFlags.isSystemImmutable(at: folderURL)
        if let firstError, !rootIsOwnedByRoot || !rootStrictOK || firstError.localizedCaseInsensitiveContains("operation not permitted") {
            let formatted = formatLockFailureMessage(targetName: folderURL.lastPathComponent, detail: firstError)
            Self.logger.error("Folder Protector blocked on \(folderURL.path, privacy: .public): \(formatted, privacy: .public)")
            return formatted
        }
        if !rootIsOwnedByRoot || !rootStrictOK {
            let formatted = formatLockFailureMessage(targetName: folderURL.lastPathComponent, detail: "macOS refused root/immutable lock")
            Self.logger.error("Folder Protector verification failed on \(folderURL.path, privacy: .public)")
            return formatted
        }

        Self.logger.info("Applied Folder Protector (\(entry.mode.rawValue, privacy: .public)) on \(folderURL.path, privacy: .public)")
        return nil
    }

    @discardableResult
    private func restoreResource(atPath path: String, originalOwner: ProtectedResourceOwnership?) -> Bool {
        let rootURL = URL(fileURLWithPath: path)
        guard FileManager.default.fileExists(atPath: path) else { return false }
        do {
            try SafeFileOps.validateNoSymlinks(atPath: path)
        } catch {
            Self.logger.error("Refused Resource Protector restore on symlinked path \(path, privacy: .public): \(error.localizedDescription, privacy: .public)")
            return false
        }

        let includePackages = rootURL.pathExtension.lowercased() == "app"
        let items = boundedTreeItemsBFS(under: rootURL, includePackageContents: includePackages)
        clearImmutableFlags(in: items)
        _ = removeACLsInBatches(paths: items.map { $0.url.path })

        if let originalOwner {
            for item in items {
                if ownership.statUIDGID(at: item.url)?.uid == 0 || item.url == rootURL {
                    _ = ownership.setOwner(uid: originalOwner.uid, gid: originalOwner.gid, at: item.url)
                }
            }
        }
        Self.logger.info("Restored unprotected ownership and cleared locks on \(path, privacy: .public)")
        return true
    }

    private func clearImmutableFlags(in items: [TreeItem]) {
        // Top-down BFS order clears parent directory SF_IMMUTABLE before nested items.
        for item in items where fileFlags.isSystemImmutable(at: item.url) {
            try? fileFlags.setSystemImmutable(false, at: item.url)
        }
    }

    private func boundedTreeItemsBFS(under rootURL: URL, includePackageContents: Bool) -> [TreeItem] {
        let maxEntries = includePackageContents ? maxAppBundleEntries : maxFolderEntries
        guard let rootValues = try? rootURL.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isPackageKey]),
              rootValues.isSymbolicLink != true
        else {
            return []
        }

        var items: [TreeItem] = [
            TreeItem(
                url: rootURL,
                isDirectory: rootValues.isDirectory == true,
                isPackage: rootValues.isPackage == true,
                depth: 0
            )
        ]

        var head = 0
        let resourceKeys: [URLResourceKey] = [.isSymbolicLinkKey, .isDirectoryKey, .isPackageKey]
        while head < items.count && items.count < maxEntries {
            let current = items[head]
            head += 1

            guard current.isDirectory else { continue }
            if !includePackageContents && current.depth > 0 && current.isPackage {
                continue
            }

            guard let children = try? FileManager.default.contentsOfDirectory(
                at: current.url,
                includingPropertiesForKeys: resourceKeys,
                options: []
            ) else {
                continue
            }

            let sortedChildren = children.sorted {
                $0.lastPathComponent.localizedStandardCompare($1.lastPathComponent) == .orderedAscending
            }
            for child in sortedChildren {
                guard let values = try? child.resourceValues(forKeys: Set(resourceKeys)),
                      values.isSymbolicLink != true
                else {
                    continue
                }
                let isDir = values.isDirectory == true
                let childURL = current.url.appendingPathComponent(child.lastPathComponent, isDirectory: isDir)
                items.append(
                    TreeItem(
                        url: childURL,
                        isDirectory: isDir,
                        isPackage: values.isPackage == true,
                        depth: current.depth + 1
                    )
                )
                if items.count >= maxEntries {
                    break
                }
            }
        }
        return items
    }

    private func selectAppACLTargetPaths(from items: [TreeItem]) -> [String] {
        var selected: [String] = []
        var seen = Set<String>()

        // Pass 1: every top-level / Contents / Info.plist / PkgInfo / MacOS / Frameworks / Resources shallow item (depth <= 3)
        for item in items where item.depth <= 3 {
            let path = item.url.path
            if seen.insert(path).inserted {
                selected.append(path)
                if selected.count >= maxAppACLTargets {
                    return selected
                }
            }
        }

        // Pass 2: remaining directories in BFS order so delete_child stays locked deep inside the bundle
        for item in items where item.isDirectory {
            let path = item.url.path
            if seen.insert(path).inserted {
                selected.append(path)
                if selected.count >= maxAppACLTargets {
                    return selected
                }
            }
        }
        return selected
    }

    private func runChmodChecked(arguments: [String]) -> String? {
        do {
            let result = try runner.run(executable: Self.chmodExecutable, arguments: arguments)
            if result.exitCode != 0 {
                let stderrText = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                return stderrText.isEmpty ? "chmod exited with status \(result.exitCode)" : stderrText
            }
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    private func applyACLInBatches(rule: String, paths: [String]) -> String? {
        guard !paths.isEmpty else { return nil }
        var index = 0
        var firstError: String?
        while index < paths.count {
            let end = min(index + Self.chmodBatchSize, paths.count)
            let batch = Array(paths[index ..< end])
            if let err = runChmodChecked(arguments: ["-h", "+a", rule] + batch), firstError == nil {
                firstError = err
            }
            index = end
        }
        return firstError
    }

    private func removeACLsInBatches(paths: [String]) -> String? {
        guard !paths.isEmpty else { return nil }
        var index = 0
        var firstError: String?
        while index < paths.count {
            let end = min(index + Self.chmodBatchSize, paths.count)
            let batch = Array(paths[index ..< end])
            if let err = runChmodChecked(arguments: ["-h", "-N"] + batch), firstError == nil {
                firstError = err
            }
            index = end
        }
        return firstError
    }

    private func formatLockFailureMessage(targetName: String, detail: String) -> String {
        let lower = detail.lowercased()
        if lower.contains("operation not permitted") || lower.contains("eperm") || lower.contains("errno: 1") {
            return "macOS blocked locking \(targetName) (Operation not permitted). Enable Full Disk Access (and App Management) for CoreGuard Helper (/Library/PrivilegedHelperTools/coreguardd) in System Settings > Privacy & Security, then click Retry Lock Now."
        }
        return "Failed locking \(targetName): \(detail)"
    }

    private func resolvedUserAllowRule(originalOwner: ProtectedResourceOwnership?) -> String? {
        guard let uid = originalOwner?.uid, uid > 0 else { return nil }
        guard let pw = getpwuid(uid), let cName = pw.pointee.pw_name else { return nil }
        let username = String(cString: cName)
        guard AdminPrivilegeManager.isValidTargetUsername(username) else { return nil }
        return "user:\(username)"
    }
}

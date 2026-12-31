import CorePolicy
import Foundation
import os

public struct BrowserExtensionWatchdogOutcome: Equatable, Sendable {
    public let activeAlerts: [BrowserExtensionTamperAlert]
    public let browsersToTerminate: [(kind: ManagedBrowserKind, pids: [pid_t], alert: BrowserExtensionTamperAlert)]

    public static func == (lhs: BrowserExtensionWatchdogOutcome, rhs: BrowserExtensionWatchdogOutcome) -> Bool {
        lhs.activeAlerts == rhs.activeAlerts
            && lhs.browsersToTerminate.count == rhs.browsersToTerminate.count
            && zip(lhs.browsersToTerminate, rhs.browsersToTerminate).allSatisfy {
                $0.kind == $1.kind && $0.pids == $1.pids && $0.alert == $1.alert
            }
    }
}

/// Cold-Turkey-style watchdog that inspects Chrome/Edge/Brave multi-profile
/// `Preferences` / `Secure Preferences` + `Extensions/<id>/*/manifest.json`
/// and Firefox `extensions.json` to ensure forced extensions stay enabled and intact.
/// Includes a configurable launch grace window (60s default) so fresh profiles finish
/// downloading forced extensions, plus a 10s HUD warning countdown before closing.
public final class BrowserExtensionWatchdog: @unchecked Sendable {
    private struct ExpectedExtension: Equatable {
        let rawToken: String
        let displayName: String
        let candidateIDs: Set<String>
    }

    private let launchGraceSeconds: TimeInterval
    private let extensionInstallGraceSeconds: TimeInterval
    private let terminationGraceSeconds: TimeInterval
    private let lock = NSLock()
    private var firstDetectedAtByAlertID: [String: Date] = [:]

    public init(
        launchGraceSeconds: TimeInterval = 60,
        extensionInstallGraceSeconds: TimeInterval = 300,
        terminationGraceSeconds: TimeInterval = 10
    ) {
        self.launchGraceSeconds = max(0, launchGraceSeconds)
        self.extensionInstallGraceSeconds = max(0, extensionInstallGraceSeconds)
        self.terminationGraceSeconds = max(0, terminationGraceSeconds)
    }

    public func evaluate(
        runningProcesses: [RunningProcessInfo],
        config: PolicyConfiguration,
        consoleHomeURL: URL,
        at now: Date = Date()
    ) -> BrowserExtensionWatchdogOutcome {
        guard config.browserHardening.extensionTamperWatchdogEnabled,
              !config.browserHardening.forceExtensions.isEmpty
        else {
            lock.withLock { firstDetectedAtByAlertID.removeAll() }
            return BrowserExtensionWatchdogOutcome(activeAlerts: [], browsersToTerminate: [])
        }

        // Group running managed browser PIDs and earliest start time per browser kind.
        var pidsByKind: [ManagedBrowserKind: [pid_t]] = [:]
        var earliestStartByKind: [ManagedBrowserKind: Date] = [:]

        for proc in runningProcesses {
            let idCandidate = (proc.signingIdentifier ?? proc.bundleIdentifier)?.lowercased() ?? ""
            guard let kind = ManagedBrowserKind.matchingKind(forBundleOrSigningID: idCandidate),
                  config.browserHardening.allowedManagedBrowsers.contains(kind)
            else {
                continue
            }
            pidsByKind[kind, default: []].append(proc.pid)
            if proc.startSec > 0 {
                let startDate = Date(timeIntervalSince1970: TimeInterval(proc.startSec) + TimeInterval(proc.startUsec) / 1_000_000.0)
                if let existing = earliestStartByKind[kind] {
                    earliestStartByKind[kind] = min(existing, startDate)
                } else {
                    earliestStartByKind[kind] = startDate
                }
            }
        }

        var foundAlerts: [BrowserExtensionTamperAlert] = []
        var terminateList: [(kind: ManagedBrowserKind, pids: [pid_t], alert: BrowserExtensionTamperAlert)] = []
        var activeIDs = Set<String>()

        for (kind, pids) in pidsByKind.sorted(by: { $0.key.rawValue < $1.key.rawValue }) {
            // Respect launch grace window so fresh profiles can download forced extensions.
            if let startedAt = earliestStartByKind[kind], now.timeIntervalSince(startedAt) < launchGraceSeconds {
                continue
            }

            let allExpected = Self.resolveExpectedExtensions(
                from: config.browserHardening.forceExtensions,
                for: kind
            )
            // Respect per-extension install grace window so adding a new forced extension
            // to an already-running browser never triggers a false tamper kill.
            let expected = allExpected.filter { ext in
                guard let addedAt = config.browserHardening.forcedExtensionAddedAt[ext.rawToken] else {
                    return true
                }
                return now.timeIntervalSince(addedAt) >= extensionInstallGraceSeconds
            }
            guard !expected.isEmpty else { continue }

            let findings: [(profile: String, ext: ExpectedExtension, detail: String)]
            switch kind {
            case .chrome, .edge, .brave:
                let baseDir = Self.chromiumBaseDirectory(for: kind, homeURL: consoleHomeURL)
                let profiles = Self.discoverChromiumProfileDirectories(in: baseDir)
                findings = profiles.flatMap { profileURL in
                    Self.inspectChromiumProfile(at: profileURL, expected: expected)
                        .map { (profileURL.lastPathComponent, $0.ext, $0.detail) }
                }
            case .firefox:
                let profiles = Self.discoverFirefoxProfileDirectories(homeURL: consoleHomeURL)
                findings = profiles.flatMap { profileURL in
                    Self.inspectFirefoxProfile(at: profileURL, expected: expected)
                        .map { (profileURL.lastPathComponent, $0.ext, $0.detail) }
                }
            }

            guard let first = findings.first else { continue }
            let primaryExtID = first.ext.candidateIDs.sorted().first ?? first.ext.displayName.lowercased()
            let alertID = "\(kind.rawValue):\(first.profile):\(primaryExtID)"
            activeIDs.insert(alertID)

            let detectedAt = lock.withLock { () -> Date in
                if let existing = firstDetectedAtByAlertID[alertID] {
                    return existing
                }
                firstDetectedAtByAlertID[alertID] = now
                return now
            }
            let willCloseAt = detectedAt.addingTimeInterval(terminationGraceSeconds)
            let alert = BrowserExtensionTamperAlert(
                browserKind: kind,
                browserDisplayName: kind.displayName,
                profileName: first.profile,
                extensionID: primaryExtID,
                extensionDisplayName: first.ext.displayName,
                detail: first.detail,
                detectedAt: detectedAt,
                willCloseAt: willCloseAt
            )
            foundAlerts.append(alert)
            if now >= willCloseAt {
                terminateList.append((kind: kind, pids: pids, alert: alert))
            }
        }

        lock.withLock {
            firstDetectedAtByAlertID = firstDetectedAtByAlertID.filter { activeIDs.contains($0.key) }
        }
        return BrowserExtensionWatchdogOutcome(activeAlerts: foundAlerts, browsersToTerminate: terminateList)
    }

    /// Inspects installed browser profiles for forced extension readiness without triggering tamper kills.
    public func inspectStatuses(
        config: PolicyConfiguration,
        runningProcesses: [RunningProcessInfo],
        consoleUserHomeURL: URL,
        now: Date = Date()
    ) -> [ForcedExtensionBrowserStatus] {
        guard !config.browserHardening.forceExtensions.isEmpty else {
            return []
        }

        var earliestStartByKind: [ManagedBrowserKind: Date] = [:]
        for proc in runningProcesses {
            let idCandidate = (proc.signingIdentifier ?? proc.bundleIdentifier)?.lowercased() ?? ""
            guard let kind = ManagedBrowserKind.matchingKind(forBundleOrSigningID: idCandidate),
                  config.browserHardening.allowedManagedBrowsers.contains(kind)
            else {
                continue
            }
            if proc.startSec > 0 {
                let startDate = Date(timeIntervalSince1970: TimeInterval(proc.startSec) + TimeInterval(proc.startUsec) / 1_000_000.0)
                if let existing = earliestStartByKind[kind] {
                    earliestStartByKind[kind] = min(existing, startDate)
                } else {
                    earliestStartByKind[kind] = startDate
                }
            } else if earliestStartByKind[kind] == nil {
                earliestStartByKind[kind] = .distantPast
            }
        }

        let fm = FileManager.default
        var results: [ForcedExtensionBrowserStatus] = []

        for kind in ManagedBrowserKind.allCases where config.browserHardening.allowedManagedBrowsers.contains(kind) {
            let expected = Self.resolveExpectedExtensions(
                from: config.browserHardening.forceExtensions,
                for: kind
            )
            guard !expected.isEmpty else { continue }

            let appExists: Bool
            let profileURLs: [URL]
            switch kind {
            case .chrome:
                appExists = fm.fileExists(atPath: "/Applications/Google Chrome.app")
                let baseDir = Self.chromiumBaseDirectory(for: .chrome, homeURL: consoleUserHomeURL)
                profileURLs = Self.discoverChromiumProfileDirectories(in: baseDir)
            case .edge:
                appExists = fm.fileExists(atPath: "/Applications/Microsoft Edge.app")
                let baseDir = Self.chromiumBaseDirectory(for: .edge, homeURL: consoleUserHomeURL)
                profileURLs = Self.discoverChromiumProfileDirectories(in: baseDir)
            case .brave:
                appExists = fm.fileExists(atPath: "/Applications/Brave Browser.app")
                let baseDir = Self.chromiumBaseDirectory(for: .brave, homeURL: consoleUserHomeURL)
                profileURLs = Self.discoverChromiumProfileDirectories(in: baseDir)
            case .firefox:
                appExists = fm.fileExists(atPath: "/Applications/Firefox.app")
                profileURLs = Self.discoverFirefoxProfileDirectories(homeURL: consoleUserHomeURL)
            }

            let runningStartedAt = earliestStartByKind[kind]
            guard appExists || !profileURLs.isEmpty || runningStartedAt != nil else {
                continue
            }

            if profileURLs.isEmpty {
                for ext in expected {
                    let idKey = "\(kind.rawValue):\(ext.rawToken.lowercased())"
                    let state: ForcedExtensionInstallState = (runningStartedAt != nil) ? .restartRequired : .notInstalled
                    let detail = (runningStartedAt != nil)
                        ? "Open or restart \(kind.displayName) to apply forced extension policy."
                        : "Launch \(kind.displayName) once to install this forced extension."
                    results.append(ForcedExtensionBrowserStatus(
                        id: idKey,
                        browser: kind,
                        extensionName: ext.displayName,
                        state: state,
                        detail: detail
                    ))
                }
                continue
            }

            // Inspect each profile ONCE for all expected extensions (instead of expected.count × profileURLs.count parses).
            var missingIssuesByToken: [String: [String]] = [:]
            for profileURL in profileURLs {
                let issues: [(ext: ExpectedExtension, detail: String)]
                switch kind {
                case .chrome, .edge, .brave:
                    issues = Self.inspectChromiumProfile(at: profileURL, expected: expected)
                case .firefox:
                    issues = Self.inspectFirefoxProfile(at: profileURL, expected: expected)
                }
                for (ext, detail) in issues {
                    missingIssuesByToken[ext.rawToken.lowercased(), default: []].append(detail)
                }
            }

            for ext in expected {
                let tokenKey = ext.rawToken.lowercased()
                let idKey = "\(kind.rawValue):\(tokenKey)"
                let addedAt = config.browserHardening.forcedExtensionAddedAt[ext.rawToken]
                let withinInstallGrace = addedAt.map { now.timeIntervalSince($0) < extensionInstallGraceSeconds } ?? false
                let browserJustStarted = runningStartedAt.map { now.timeIntervalSince($0) < launchGraceSeconds } ?? false
                let missingIssues = missingIssuesByToken[tokenKey] ?? []

                if missingIssues.isEmpty {
                    results.append(ForcedExtensionBrowserStatus(
                        id: idKey,
                        browser: kind,
                        extensionName: ext.displayName,
                        state: .installed,
                        detail: "Active across \(profileURLs.count) \(kind.displayName) profile(s)."
                    ))
                } else if let startedAt = runningStartedAt {
                    let startedBeforeAdded = addedAt.map { startedAt < $0 } ?? false
                    if kind == .firefox && startedBeforeAdded {
                        results.append(ForcedExtensionBrowserStatus(
                            id: idKey,
                            browser: kind,
                            extensionName: ext.displayName,
                            state: .restartRequired,
                            detail: "Firefox reads policies.json only on full restart (⌘Q and reopen)."
                        ))
                    } else if startedBeforeAdded {
                        results.append(ForcedExtensionBrowserStatus(
                            id: idKey,
                            browser: kind,
                            extensionName: ext.displayName,
                            state: .restartRequired,
                            detail: "Quit (⌘Q) and reopen \(kind.displayName) to pick up the new policy."
                        ))
                    } else if withinInstallGrace || browserJustStarted {
                        results.append(ForcedExtensionBrowserStatus(
                            id: idKey,
                            browser: kind,
                            extensionName: ext.displayName,
                            state: .installing,
                            detail: "Waiting for \(kind.displayName) to download and activate extension (typically 15–60s)."
                        ))
                    } else {
                        results.append(ForcedExtensionBrowserStatus(
                            id: idKey,
                            browser: kind,
                            extensionName: ext.displayName,
                            state: .notInstalled,
                            detail: missingIssues.first ?? "Missing in \(kind.displayName)."
                        ))
                    }
                } else {
                    results.append(ForcedExtensionBrowserStatus(
                        id: idKey,
                        browser: kind,
                        extensionName: ext.displayName,
                        state: .notInstalled,
                        detail: "Launch \(kind.displayName) to download and activate this forced extension."
                    ))
                }
            }
        }

        return results
    }

    public static func chromiumBaseDirectory(for kind: ManagedBrowserKind, homeURL: URL) -> URL {
        switch kind {
        case .chrome:
            return homeURL.appendingPathComponent("Library/Application Support/Google/Chrome", isDirectory: true)
        case .edge:
            return homeURL.appendingPathComponent("Library/Application Support/Microsoft Edge", isDirectory: true)
        case .brave:
            return homeURL.appendingPathComponent("Library/Application Support/BraveSoftware/Brave-Browser", isDirectory: true)
        case .firefox:
            return homeURL.appendingPathComponent("Library/Application Support/Firefox/Profiles", isDirectory: true)
        }
    }

    public static func discoverChromiumProfileDirectories(in baseDir: URL) -> [URL] {
        let fm = FileManager.default
        guard fm.fileExists(atPath: baseDir.path) else { return [] }
        var names = Set<String>()

        let localStateURL = baseDir.appendingPathComponent("Local State", isDirectory: false)
        if let data = try? Data(contentsOf: localStateURL),
           let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let profile = root["profile"] as? [String: Any],
           let infoCache = profile["info_cache"] as? [String: Any]
        {
            names.formUnion(infoCache.keys)
        }

        if let entries = try? fm.contentsOfDirectory(at: baseDir, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) {
            for entry in entries {
                let name = entry.lastPathComponent
                if name == "Default" || name.hasPrefix("Profile ") {
                    names.insert(name)
                }
            }
        }

        return names.sorted().prefix(16).compactMap { name in
            let dir = baseDir.appendingPathComponent(name, isDirectory: true)
            let hasPrefs = fm.fileExists(atPath: dir.appendingPathComponent("Preferences").path)
            let hasSecure = fm.fileExists(atPath: dir.appendingPathComponent("Secure Preferences").path)
            return (hasPrefs || hasSecure) ? dir : nil
        }
    }

    public static func discoverFirefoxProfileDirectories(homeURL: URL) -> [URL] {
        let fm = FileManager.default
        let profilesRoot = homeURL.appendingPathComponent("Library/Application Support/Firefox/Profiles", isDirectory: true)
        guard let entries = try? fm.contentsOfDirectory(at: profilesRoot, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) else {
            return []
        }
        return entries
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .prefix(16)
            .filter { fm.fileExists(atPath: $0.appendingPathComponent("extensions.json").path) }
    }

    private static func resolveExpectedExtensions(
        from forceExtensions: Set<String>,
        for kind: ManagedBrowserKind
    ) -> [ExpectedExtension] {
        var result: [ExpectedExtension] = []
        for raw in forceExtensions.sorted() {
            let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if kind == .firefox {
                if let geckoID = BrowserExtensionParser.knownFirefoxExtensionID(for: raw) {
                    result.append(ExpectedExtension(rawToken: raw, displayName: raw, candidateIDs: [geckoID]))
                } else if let parsed = BrowserExtensionParser.parse(raw),
                          parsed.store == .firefoxAddons,
                          let id = parsed.extensionID
                {
                    let label = BrowserExtensionParser.displayLabel(for: raw)
                    result.append(ExpectedExtension(rawToken: raw, displayName: label, candidateIDs: [id]))
                }
            } else {
                // Plucky Lite and Edge Add-ons URLs are Edge-only on Chromium browsers.
                if (lower == "plucky lite" || lower == "plucky") && kind != .edge {
                    continue
                }
                if kind != .edge, BrowserExtensionParser.parse(raw)?.store == .edgeAddons {
                    continue
                }
                let ids = BrowserExtensionParser.knownExtensionIDs(for: raw)
                if !ids.isEmpty {
                    result.append(ExpectedExtension(rawToken: raw, displayName: raw, candidateIDs: ids))
                }
            }
        }
        return result
    }

    private static func inspectChromiumProfile(
        at profileURL: URL,
        expected: [ExpectedExtension]
    ) -> [(ext: ExpectedExtension, detail: String)] {
        let mergedSettings = loadMergedChromiumExtensionSettings(at: profileURL)
        let extensionsDir = profileURL.appendingPathComponent("Extensions", isDirectory: true)
        let fm = FileManager.default
        var issues: [(ExpectedExtension, String)] = []

        for ext in expected {
            let matchedID = ext.candidateIDs.sorted().first { mergedSettings[$0] != nil }
            guard let id = matchedID, let entry = mergedSettings[id] else {
                issues.append((ext, "Missing from profile '\(profileURL.lastPathComponent)'."))
                continue
            }
            let state = (entry["state"] as? Int) ?? ((entry["state"] as? NSNumber)?.intValue)
            if state != 1 {
                issues.append((ext, "Disabled in profile '\(profileURL.lastPathComponent)'."))
                continue
            }
            if let disableReasons = entry["disable_reasons"] as? [Any], !disableReasons.isEmpty {
                issues.append((ext, "Extension has active disable reasons in profile '\(profileURL.lastPathComponent)'."))
                continue
            }
            let extFolder = extensionsDir.appendingPathComponent(id, isDirectory: true)
            let versionDirs = (try? fm.contentsOfDirectory(at: extFolder, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles])) ?? []
            let hasValidManifest = versionDirs.contains { verURL in
                let manifestURL = verURL.appendingPathComponent("manifest.json", isDirectory: false)
                guard let data = try? Data(contentsOf: manifestURL),
                      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
                else {
                    return false
                }
                return obj["manifest_version"] != nil
            }
            if !hasValidManifest {
                issues.append((ext, "Extension files or manifest.json missing on disk in profile '\(profileURL.lastPathComponent)'."))
            }
        }
        return issues
    }

    private final class SendableSettingsBox: @unchecked Sendable {
        let settings: [String: [String: Any]]
        init(_ settings: [String: [String: Any]]) {
            self.settings = settings
        }
    }

    private struct CachedJSONSettingsEntry: Sendable {
        let mtimeSeconds: TimeInterval
        let fileSize: UInt64
        let box: SendableSettingsBox
    }

    private static let jsonSettingsCache = OSAllocatedUnfairLock<[String: CachedJSONSettingsEntry]>(initialState: [:])
    private static let jsonSettingsCacheMaxEntries = 64

    private static func fileStamp(for url: URL) -> (mtime: TimeInterval, size: UInt64)? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        let mtime = (attrs[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
        let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        return (mtime, size)
    }

    private static func cachedChromiumSettingsFile(at url: URL) -> [String: [String: Any]]? {
        guard let stamp = fileStamp(for: url) else { return nil }
        let pathKey = "chr:\(url.path)"
        if let hit = jsonSettingsCache.withLock({ cache -> SendableSettingsBox? in
            guard let entry = cache[pathKey], entry.mtimeSeconds == stamp.mtime, entry.fileSize == stamp.size else {
                return nil
            }
            return entry.box
        }) {
            return hit.settings
        }
        guard let data = try? Data(contentsOf: url),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let extensions = root["extensions"] as? [String: Any],
              let settings = extensions["settings"] as? [String: Any]
        else {
            return nil
        }
        var lowercased: [String: [String: Any]] = [:]
        lowercased.reserveCapacity(settings.count)
        for (extID, rawEntry) in settings {
            if let entryDict = rawEntry as? [String: Any] {
                lowercased[extID.lowercased()] = entryDict
            }
        }
        let box = SendableSettingsBox(lowercased)
        jsonSettingsCache.withLock { cache in
            if cache.count >= jsonSettingsCacheMaxEntries {
                cache.removeAll(keepingCapacity: true)
            }
            cache[pathKey] = CachedJSONSettingsEntry(mtimeSeconds: stamp.mtime, fileSize: stamp.size, box: box)
        }
        return box.settings
    }

    private static func loadMergedChromiumExtensionSettings(at profileURL: URL) -> [String: [String: Any]] {
        var merged: [String: [String: Any]] = [:]
        for filename in ["Preferences", "Secure Preferences"] {
            let url = profileURL.appendingPathComponent(filename, isDirectory: false)
            guard let settings = cachedChromiumSettingsFile(at: url) else { continue }
            for (extID, entryDict) in settings {
                merged[extID] = entryDict
            }
        }
        return merged
    }

    private static func cachedFirefoxAddonsByID(at extensionsJSONURL: URL) -> [String: [String: Any]]? {
        guard let stamp = fileStamp(for: extensionsJSONURL) else { return nil }
        let pathKey = "ff:\(extensionsJSONURL.path)"
        if let hit = jsonSettingsCache.withLock({ cache -> SendableSettingsBox? in
            guard let entry = cache[pathKey], entry.mtimeSeconds == stamp.mtime, entry.fileSize == stamp.size else {
                return nil
            }
            return entry.box
        }) {
            return hit.settings
        }
        guard let data = try? Data(contentsOf: extensionsJSONURL),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let addons = root["addons"] as? [[String: Any]]
        else {
            return nil
        }
        let addonsByID = Dictionary(
            addons.compactMap { addon -> (String, [String: Any])? in
                guard let id = addon["id"] as? String else { return nil }
                return (id.lowercased(), addon)
            },
            uniquingKeysWith: { first, _ in first }
        )
        let box = SendableSettingsBox(addonsByID)
        jsonSettingsCache.withLock { cache in
            if cache.count >= jsonSettingsCacheMaxEntries {
                cache.removeAll(keepingCapacity: true)
            }
            cache[pathKey] = CachedJSONSettingsEntry(mtimeSeconds: stamp.mtime, fileSize: stamp.size, box: box)
        }
        return box.settings
    }

    private static func inspectFirefoxProfile(
        at profileURL: URL,
        expected: [ExpectedExtension]
    ) -> [(ext: ExpectedExtension, detail: String)] {
        let extensionsJSONURL = profileURL.appendingPathComponent("extensions.json", isDirectory: false)
        guard let addonsByID = cachedFirefoxAddonsByID(at: extensionsJSONURL) else {
            return expected.map { ($0, "Could not verify Firefox extensions.json in '\(profileURL.lastPathComponent)'.") }
        }
        let addons = Array(addonsByID.values)
        var issues: [(ExpectedExtension, String)] = []
        for ext in expected {
            let match: [String: Any]? = ext.candidateIDs.compactMap { candidate -> [String: Any]? in
                let lowerCandidate = candidate.lowercased()
                if let byID = addonsByID[lowerCandidate] {
                    return byID
                }
                if !lowerCandidate.contains("@") {
                    let normalizedWords = lowerCandidate.replacingOccurrences(of: "-", with: " ")
                    return addons.first { addon in
                        if let sourceURI = (addon["sourceURI"] as? String)?.lowercased(),
                           sourceURI.contains("/\(lowerCandidate)/")
                        {
                            return true
                        }
                        if let locale = addon["defaultLocale"] as? [String: Any],
                           let name = (locale["name"] as? String)?.lowercased(),
                           name == normalizedWords || name.contains(normalizedWords)
                        {
                            return true
                        }
                        return false
                    }
                }
                return nil
            }.first
            guard let addon = match else {
                issues.append((ext, "Missing from Firefox profile '\(profileURL.lastPathComponent)'."))
                continue
            }
            let active = (addon["active"] as? Bool) ?? false
            let userDisabled = (addon["userDisabled"] as? Bool) ?? false
            let appDisabled = (addon["appDisabled"] as? Bool) ?? false
            if !active || userDisabled || appDisabled {
                issues.append((ext, "Disabled in Firefox profile '\(profileURL.lastPathComponent)'."))
            }
        }
        return issues
    }
}

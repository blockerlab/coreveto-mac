import CorePolicy
import Foundation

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
        let displayName: String
        let candidateIDs: Set<String>
    }

    private let launchGraceSeconds: TimeInterval
    private let terminationGraceSeconds: TimeInterval
    private let lock = NSLock()
    private var firstDetectedAtByAlertID: [String: Date] = [:]

    public init(
        launchGraceSeconds: TimeInterval = 60,
        terminationGraceSeconds: TimeInterval = 10
    ) {
        self.launchGraceSeconds = max(0, launchGraceSeconds)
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

            let expected = Self.resolveExpectedExtensions(
                from: config.browserHardening.forceExtensions,
                for: kind
            )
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
                // CoreVeto is not published on Mozilla AMO yet; only watch if explicitly entered as a Gecko ID.
                if lower == "coreveto" || lower == "coreveto companion" {
                    continue
                }
                if let geckoID = BrowserExtensionParser.knownFirefoxExtensionID(for: raw) {
                    result.append(ExpectedExtension(displayName: raw, candidateIDs: [geckoID]))
                }
            } else {
                // Plucky Lite and CoreVeto are Edge-only on Chromium browsers until Chrome Web Store approval.
                if (lower == "plucky lite" || lower == "plucky" || lower == "coreveto" || lower == "coreveto companion") && kind != .edge {
                    continue
                }
                let ids = BrowserExtensionParser.knownExtensionIDs(for: raw)
                if !ids.isEmpty {
                    result.append(ExpectedExtension(displayName: raw, candidateIDs: ids))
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

    private static func loadMergedChromiumExtensionSettings(at profileURL: URL) -> [String: [String: Any]] {
        var merged: [String: [String: Any]] = [:]
        for filename in ["Preferences", "Secure Preferences"] {
            let url = profileURL.appendingPathComponent(filename, isDirectory: false)
            guard let data = try? Data(contentsOf: url),
                  let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let extensions = root["extensions"] as? [String: Any],
                  let settings = extensions["settings"] as? [String: Any]
            else {
                continue
            }
            for (extID, rawEntry) in settings {
                if let entryDict = rawEntry as? [String: Any] {
                    merged[extID.lowercased()] = entryDict
                }
            }
        }
        return merged
    }

    private static func inspectFirefoxProfile(
        at profileURL: URL,
        expected: [ExpectedExtension]
    ) -> [(ext: ExpectedExtension, detail: String)] {
        let extensionsJSONURL = profileURL.appendingPathComponent("extensions.json", isDirectory: false)
        guard let data = try? Data(contentsOf: extensionsJSONURL),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let addons = root["addons"] as? [[String: Any]]
        else {
            return expected.map { ($0, "Could not verify Firefox extensions.json in '\(profileURL.lastPathComponent)'.") }
        }
        let addonsByID = Dictionary(
            addons.compactMap { addon -> (String, [String: Any])? in
                guard let id = addon["id"] as? String else { return nil }
                return (id.lowercased(), addon)
            },
            uniquingKeysWith: { first, _ in first }
        )
        var issues: [(ExpectedExtension, String)] = []
        for ext in expected {
            let match = ext.candidateIDs.compactMap { addonsByID[$0.lowercased()] }.first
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

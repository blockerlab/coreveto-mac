import CorePolicy
import Foundation
import Testing
@testable import coreguardd

@Suite("v1.6 Browser Daemon: Policy Writer 3rdparty, Distraction URLs & Extension Watchdog")
struct BatchV16BrowserDaemonTests {
    private func makeTempDir(_ prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func writeJSON(_ object: Any, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let data = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted])
        try data.write(to: url)
    }

    @Test("BrowserPolicyWriter writes distraction URL blocks, allowMedia merge, and Chromium/Firefox 3rdparty storage")
    func policyWriterCompanionAndDistractionRules() throws {
        let root = try makeTempDir("cg-v16-bpw")
        defer { try? FileManager.default.removeItem(at: root) }
        let env = EnforcementEnvironment.testing(rootURL: root)
        let now = Date(timeIntervalSince1970: 1_760_000_000)

        let chromeCompanionID = String(repeating: "c", count: 32)
        var config = PolicyConfiguration.default
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.textOnlyNoImagesMode = true
        config.browserHardening.blockUnapprovedExtensions = true
        config.browserHardening.distractionRemovalPresets = [
            .youtubeShorts,
            .instagramReelsAndExplore,
            .facebookFeedAndReels,
        ]
        config.browserHardening.mediaRules = [
            BrowserMediaRule(hostPattern: "docs.swift.org", action: .allowMedia),
            BrowserMediaRule(hostPattern: "expired-allow.example", action: .allowMedia, expiresAt: now.addingTimeInterval(-60)),
            BrowserMediaRule(hostPattern: "expired.example", action: .blockMedia, expiresAt: now.addingTimeInterval(-60)),
            BrowserMediaRule(hostPattern: "reddit.com", action: .blockMedia),
        ]
        config.browserHardening.blockPageStyle = .simple
        config.browserHardening.companionExtensionID = chromeCompanionID

        let companionDict = BrowserPolicyWriter.buildCompanionManagedPolicy(for: config, at: now)
        #expect(companionDict["blockPageStyle"] as? String == "simple")
        let pushedRules = companionDict["mediaRules"] as? [[String: Any]] ?? []
        #expect(pushedRules.count == 2) // expired rule omitted
        #expect(pushedRules.contains { ($0["hostPattern"] as? String) == "reddit.com" })

        let writer = BrowserPolicyWriter()
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let chromePlist = env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist")
        let plistData = try Data(contentsOf: chromePlist)
        let chromeDict = try #require(try PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any])

        let urlBlocks = chromeDict["URLBlocklist"] as? [String] ?? []
        #expect(urlBlocks.contains("youtube.com/shorts"))
        #expect(urlBlocks.contains("instagram.com/reels"))
        #expect(urlBlocks.contains("facebook.com/watch"))

        let allowedImages = chromeDict["ImagesAllowedForUrls"] as? [String] ?? []
        #expect(allowedImages.contains("https://docs.swift.org"))
        #expect(!allowedImages.contains("https://expired-allow.example"))

        let chromeAllowlist = chromeDict["ExtensionInstallAllowlist"] as? [String] ?? []
        #expect(chromeAllowlist.contains(chromeCompanionID))

        let thirdParty = chromeDict["3rdparty"] as? [String: Any]
        let extensionsMap = thirdParty?["extensions"] as? [String: Any]
        let companionPayload = extensionsMap?[chromeCompanionID] as? [String: Any]
        #expect(companionPayload?["blockPageStyle"] as? String == "simple")

        // macOS per-extension preference domains (`<bundleID>.extensions.<extID>.plist`, flat root dict)
        let chromeExtPlistURL = env.managedPreferencesDirectory
            .appendingPathComponent("com.google.Chrome.extensions.\(chromeCompanionID).plist")
        let edgeExtPlistURL = env.managedPreferencesDirectory
            .appendingPathComponent("com.microsoft.Edge.extensions.\(chromeCompanionID).plist")
        let chromeExtDict = try #require(
            try PropertyListSerialization.propertyList(from: Data(contentsOf: chromeExtPlistURL), format: nil) as? [String: Any]
        )
        let edgeExtDict = try #require(
            try PropertyListSerialization.propertyList(from: Data(contentsOf: edgeExtPlistURL), format: nil) as? [String: Any]
        )
        #expect(chromeExtDict["blockPageStyle"] as? String == "simple")
        #expect(edgeExtDict["blockPageStyle"] as? String == "simple")
        #expect((edgeExtDict["mediaRules"] as? [[String: Any]])?.count == 2)
        #expect(edgeExtDict["blockedDomains"] as? [String] != nil)
        #expect(edgeExtDict["fleeKeywords"] as? [String] != nil)
        #expect(edgeExtDict["safeSearch"] as? Bool != nil)

        // Switching companionExtensionID cleans up stale Chromium extension domain plists
        // and updates Firefox 3rdparty + WebsiteFilter.Block + ExtensionSettings allowlist
        config.browserHardening.companionExtensionID = "coreguard-companion@blockerlab.org"
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)
        #expect(!FileManager.default.fileExists(atPath: chromeExtPlistURL.path))
        #expect(!FileManager.default.fileExists(atPath: edgeExtPlistURL.path))
        let ffData = try Data(contentsOf: env.firefoxPoliciesURL)
        let ffRoot = try #require(try JSONSerialization.jsonObject(with: ffData) as? [String: Any])
        let ffPolicies = ffRoot["policies"] as? [String: Any]
        let ffWebsiteBlock = (ffPolicies?["WebsiteFilter"] as? [String: Any])?["Block"] as? [String] ?? []
        #expect(ffWebsiteBlock.contains("*://youtube.com/shorts*"))
        #expect(ffWebsiteBlock.contains("*://instagram.com/explore*"))
        let ffExtSettings = ffPolicies?["ExtensionSettings"] as? [String: Any]
        let ffCompanionSetting = ffExtSettings?["coreguard-companion@blockerlab.org"] as? [String: Any]
        #expect(ffCompanionSetting?["installation_mode"] as? String == "allowed")
        let ff3rd = (ffPolicies?["3rdparty"] as? [String: Any])?["Extensions"] as? [String: Any]
        #expect(ff3rd?["coreguard-companion@blockerlab.org"] != nil)
    }

    @Test("buildCompanionManagedPolicy syncs blockedDomains, remote lists, keywords, safeSearch & youtubeRestrictedMode")
    func companionManagedPolicySyncsCoreVetoLists() {
        var config = PolicyConfiguration.default
        config.webFilter.blockedDomains = ["bad-site.example", "allowed-override.example"]
        config.webFilter.blockedKeywords = ["localbadword"]
        config.webFilter.ignoredKeywords = ["safeword"]
        config.webFilter.safeSearchEnforced = true
        config.dns.allowedDomains = ["allowed-override.example"]
        config.browserHardening.youtubeMode = .strict
        config.appBlocker.blockSets = [
            IndependentBlockSet(
                name: "Focus Sites",
                enabled: true,
                blockedDomains: ["blockset-site.example"],
                budget: .alwaysBlock
            ),
        ]

        let bundle = RemoteBlocklistBundle(
            revisionID: "test-rev",
            highPriorityDomains: ["remote-bad.example"],
            domains: [],
            communityDNSDomains: [],
            customSubscriptionDomains: [],
            customBlockedIPRanges: [],
            keywords: ["remotebadword"],
            urlSubstrings: ["bad-path/segment"],
            unmanagedBrowserTokens: []
        )

        let payload = BrowserPolicyWriter.buildCompanionManagedPolicy(for: config, remoteBundle: bundle)
        let blocked = Set(payload["blockedDomains"] as? [String] ?? [])
        #expect(blocked.contains("bad-site.example"))
        #expect(blocked.contains("blockset-site.example"))
        #expect(blocked.contains("remote-bad.example"))
        #expect(!blocked.contains("allowed-override.example"))

        let keywords = Set(payload["fleeKeywords"] as? [String] ?? [])
        let softKeywords = Set(payload["softKeywords"] as? [String] ?? [])
        #expect(keywords.contains("localbadword"))
        #expect(softKeywords.contains("remotebadword"))
        #expect(keywords.union(softKeywords).contains("remotebadword"))

        let urlPatterns = Set(payload["blockedUrlPatterns"] as? [String] ?? [])
        #expect(urlPatterns.contains("bad-path/segment"))

        #expect(payload["safeSearch"] as? Bool == true)
        #expect(payload["youtubeRestrictedMode"] as? String == "strict")
    }

    @Test("CompanionManagedPolicyBuilder preserves user & p-z core keywords and urlBlocklistSafeKeywords filters short words")
    func keywordPrioritizationAndSafeURLBlocklist() {
        var remoteKeywords = Set<String>()
        for i in 0 ..< 2000 {
            remoteKeywords.insert(String(format: "aaaa performer %04d", i))
        }
        remoteKeywords.formUnion(["porn", "proxy", "vpn", "xxx", "sex", "hentai"])

        let prioritized = CompanionManagedPolicyBuilder.prioritizeKeywords(
            userKeywords: ["zebra-custom", "myterm"],
            remoteKeywords: remoteKeywords,
            ignoredKeywords: ["ignoredterm"],
            limit: 1500
        )
        #expect(prioritized.count == 1500)
        // Tier 1: user keywords always come first
        #expect(prioritized.prefix(2) == ["myterm", "zebra-custom"])
        // Tier 2: high-signal single-word remote terms across a-z are never truncated by a-d phrases
        let kwSet = Set(prioritized)
        #expect(kwSet.contains("porn"))
        #expect(kwSet.contains("proxy"))
        #expect(kwSet.contains("vpn"))
        #expect(kwSet.contains("xxx"))
        #expect(kwSet.contains("sex"))
        #expect(kwSet.contains("hentai"))

        var wf = WebFilterPolicy()
        wf.blockedKeywords = ["ass", "sex", "vpn", "nsfwterm", "multi word phrase", "ignoredkw"]
        wf.ignoredKeywords = ["ignoredkw"]
        let safe = BrowserPolicyWriter.urlBlocklistSafeKeywords(for: wf)
        #expect(safe == ["nsfwterm"])
    }

    @Test("BrowserExtensionWatchdog passes healthy Default profile and catches disabled/missing manifest in Profile 1")
    func watchdogMultiProfileChromiumDetection() throws {
        let home = try makeTempDir("cg-v16-wd")
        defer { try? FileManager.default.removeItem(at: home) }

        let ubolChromeID = "ddkjiahejlhfcafbddmgiahcphecmpfh"
        let chromeBase = home.appendingPathComponent("Library/Application Support/Google/Chrome", isDirectory: true)
        let defaultProfile = chromeBase.appendingPathComponent("Default", isDirectory: true)
        let profile1 = chromeBase.appendingPathComponent("Profile 1", isDirectory: true)

        try writeJSON([
            "profile": ["info_cache": ["Default": [:], "Profile 1": [:]]],
        ], to: chromeBase.appendingPathComponent("Local State"))

        // Healthy Default profile
        try writeJSON([
            "extensions": ["settings": [ubolChromeID: ["state": 1, "disable_reasons": []]]],
        ], to: defaultProfile.appendingPathComponent("Preferences"))
        try writeJSON(["manifest_version": 3], to: defaultProfile.appendingPathComponent("Extensions/\(ubolChromeID)/1.0_0/manifest.json"))

        // Healthy Profile 1 initially
        try writeJSON([
            "extensions": ["settings": [ubolChromeID: ["state": 1, "disable_reasons": []]]],
        ], to: profile1.appendingPathComponent("Preferences"))
        let p1Manifest = profile1.appendingPathComponent("Extensions/\(ubolChromeID)/1.0_0/manifest.json")
        try writeJSON(["manifest_version": 3], to: p1Manifest)

        var config = PolicyConfiguration.default
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.allowedManagedBrowsers = [.chrome]
        config.browserHardening.forceExtensions = ["uBlock Origin Lite"]
        config.browserHardening.extensionTamperWatchdogEnabled = true

        let startAt = Date(timeIntervalSince1970: 1_760_000_000)
        let chromeProc = RunningProcessInfo(
            pid: 4242, ppid: 1,
            startSec: UInt64(startAt.timeIntervalSince1970), startUsec: 0,
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            processName: "Google Chrome",
            bundleIdentifier: "com.google.Chrome",
            hasValidCodeSignature: true, hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted
        )

        let watchdog = BrowserExtensionWatchdog(launchGraceSeconds: 60, terminationGraceSeconds: 10)

        // All healthy after launch grace
        let healthy = watchdog.evaluate(runningProcesses: [chromeProc], config: config, consoleHomeURL: home, at: startAt.addingTimeInterval(90))
        #expect(healthy.activeAlerts.isEmpty)
        #expect(healthy.browsersToTerminate.isEmpty)

        // Delete manifest in Profile 1 -> launch grace suppresses at +30s
        try FileManager.default.removeItem(at: p1Manifest)
        let inLaunchGrace = watchdog.evaluate(runningProcesses: [chromeProc], config: config, consoleHomeURL: home, at: startAt.addingTimeInterval(30))
        #expect(inLaunchGrace.activeAlerts.isEmpty)

        // After launch grace (+90s): alert active, not yet terminated
        let t0 = startAt.addingTimeInterval(90)
        let detected = watchdog.evaluate(runningProcesses: [chromeProc], config: config, consoleHomeURL: home, at: t0)
        #expect(detected.activeAlerts.count == 1)
        #expect(detected.activeAlerts.first?.profileName == "Profile 1")
        #expect(detected.browsersToTerminate.isEmpty)

        // Still inside 10s HUD countdown (+5s)
        let midCountdown = watchdog.evaluate(runningProcesses: [chromeProc], config: config, consoleHomeURL: home, at: t0.addingTimeInterval(5))
        #expect(midCountdown.activeAlerts.count == 1)
        #expect(midCountdown.browsersToTerminate.isEmpty)

        // At +10s: terminate Chrome PID
        let expired = watchdog.evaluate(runningProcesses: [chromeProc], config: config, consoleHomeURL: home, at: t0.addingTimeInterval(10))
        #expect(expired.browsersToTerminate.count == 1)
        #expect(expired.browsersToTerminate.first?.kind == .chrome)
        #expect(expired.browsersToTerminate.first?.pids == [4242])
    }

    @Test("BrowserExtensionWatchdog detects disabled extension in Firefox extensions.json")
    func watchdogFirefoxDetection() throws {
        let home = try makeTempDir("cg-v16-wd-ff")
        defer { try? FileManager.default.removeItem(at: home) }

        let ffProfile = home.appendingPathComponent("Library/Application Support/Firefox/Profiles/abcd1234.default-release", isDirectory: true)
        try writeJSON([
            "addons": [
                [
                    "id": "uBlock0@raymondhill.net",
                    "active": false,
                    "userDisabled": true,
                    "appDisabled": false,
                ],
            ],
        ], to: ffProfile.appendingPathComponent("extensions.json"))

        var config = PolicyConfiguration.default
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.allowedManagedBrowsers = [.firefox]
        config.browserHardening.forceExtensions = ["uBlock Origin"]
        config.browserHardening.extensionTamperWatchdogEnabled = true

        let startAt = Date(timeIntervalSince1970: 1_760_000_000)
        let ffProc = RunningProcessInfo(
            pid: 5151, ppid: 1,
            startSec: UInt64(startAt.timeIntervalSince1970), startUsec: 0,
            executablePath: "/Applications/Firefox.app/Contents/MacOS/firefox",
            processName: "firefox",
            bundleIdentifier: "org.mozilla.firefox",
            hasValidCodeSignature: true, hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted
        )

        let watchdog = BrowserExtensionWatchdog(launchGraceSeconds: 60, terminationGraceSeconds: 10)
        let t0 = startAt.addingTimeInterval(75)
        let detected = watchdog.evaluate(runningProcesses: [ffProc], config: config, consoleHomeURL: home, at: t0)
        #expect(detected.activeAlerts.count == 1)
        #expect(detected.activeAlerts.first?.browserKind == .firefox)
        #expect(detected.browsersToTerminate.isEmpty)

        let terminated = watchdog.evaluate(runningProcesses: [ffProc], config: config, consoleHomeURL: home, at: t0.addingTimeInterval(11))
        #expect(terminated.browsersToTerminate.count == 1)
        #expect(terminated.browsersToTerminate.first?.pids == [5151])
    }

    @Test("CoreVeto preset force-installs on Edge, Chrome, and Firefox, auto-provisions 3rdparty policy, and watches all 3 browsers")
    func coreVetoBuiltInForceInstallAndWatchdog() throws {
        let root = try makeTempDir("cg-v16-cv")
        defer { try? FileManager.default.removeItem(at: root) }
        let env = EnforcementEnvironment.testing(rootURL: root)

        var config = PolicyConfiguration.default
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.forceExtensions = ["CoreVeto"]
        config.browserHardening.companionExtensionID = ""
        config.browserHardening.blockUnapprovedExtensions = true
        config.browserHardening.extensionTamperWatchdogEnabled = true

        let writer = BrowserPolicyWriter()
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        // Edge: force-installed, allowlisted, and 3rdparty policy written automatically
        let edgePlistURL = env.managedPreferencesDirectory.appendingPathComponent("com.microsoft.Edge.plist")
        let edgeDict = try #require(try PropertyListSerialization.propertyList(from: Data(contentsOf: edgePlistURL), format: nil) as? [String: Any])
        let edgeForce = edgeDict["ExtensionInstallForcelist"] as? [String] ?? []
        #expect(edgeForce.contains("ojggippnioiklpoieenpbgkndnnmobel;https://edge.microsoft.com/extensionwebstorebase/v1/crx"))
        let edgeAllow = edgeDict["ExtensionInstallAllowlist"] as? [String] ?? []
        #expect(edgeAllow.contains("ojggippnioiklpoieenpbgkndnnmobel"))
        let edge3rd = (edgeDict["3rdparty"] as? [String: Any])?["extensions"] as? [String: Any]
        #expect(edge3rd?["ojggippnioiklpoieenpbgkndnnmobel"] != nil)

        // Chrome: force-installed, allowlisted, and 3rdparty policy written automatically
        let chromePlistURL = env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist")
        let chromeDict = try #require(try PropertyListSerialization.propertyList(from: Data(contentsOf: chromePlistURL), format: nil) as? [String: Any])
        let chromeForce = chromeDict["ExtensionInstallForcelist"] as? [String] ?? []
        #expect(chromeForce.contains("iaklhmkmdacfefcfnndhpjegcanbjnag;https://clients2.google.com/service/update2/crx"))
        let chromeAllow = chromeDict["ExtensionInstallAllowlist"] as? [String] ?? []
        #expect(chromeAllow.contains("iaklhmkmdacfefcfnndhpjegcanbjnag"))
        let chrome3rd = (chromeDict["3rdparty"] as? [String: Any])?["extensions"] as? [String: Any]
        #expect(chrome3rd?["iaklhmkmdacfefcfnndhpjegcanbjnag"] != nil)

        // Firefox: force_installed from AMO + auto-provisions 3rdparty policy for coreveto@blockerlab.com
        let ffRoot = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: env.firefoxPoliciesURL)) as? [String: Any])
        let ffPolicies = ffRoot["policies"] as? [String: Any]
        let ffExtSettings = ffPolicies?["ExtensionSettings"] as? [String: Any]
        let ffCoreVeto = ffExtSettings?["coreveto@blockerlab.com"] as? [String: Any]
        #expect(ffCoreVeto?["installation_mode"] as? String == "force_installed")
        #expect(ffCoreVeto?["install_url"] as? String == "https://addons.mozilla.org/firefox/downloads/latest/coreveto/latest.xpi")
        let ff3rd = (ffPolicies?["3rdparty"] as? [String: Any])?["Extensions"] as? [String: Any]
        #expect(ff3rd?["coreveto@blockerlab.com"] != nil)

        // Watchdog: watches Edge, Chrome, and Firefox for missing CoreVeto
        let home = try makeTempDir("cg-v16-cv-home")
        defer { try? FileManager.default.removeItem(at: home) }
        try writeJSON(["extensions": ["settings": [:]]], to: home.appendingPathComponent("Library/Application Support/Microsoft Edge/Default/Preferences"))
        try writeJSON(["extensions": ["settings": [:]]], to: home.appendingPathComponent("Library/Application Support/Google/Chrome/Default/Preferences"))
        try writeJSON(["addons": []], to: home.appendingPathComponent("Library/Application Support/Firefox/Profiles/test.default/extensions.json"))

        let startAt = Date(timeIntervalSince1970: 1_760_000_000)
        let edgeProc = RunningProcessInfo(
            pid: 6101, ppid: 1, startSec: UInt64(startAt.timeIntervalSince1970), startUsec: 0,
            executablePath: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            processName: "Microsoft Edge", bundleIdentifier: "com.microsoft.edgemac",
            hasValidCodeSignature: true, hasTrustedSigningAuthority: true, codeSignatureStatus: .validTrusted
        )
        let chromeProc = RunningProcessInfo(
            pid: 6102, ppid: 1, startSec: UInt64(startAt.timeIntervalSince1970), startUsec: 0,
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            processName: "Google Chrome", bundleIdentifier: "com.google.Chrome",
            hasValidCodeSignature: true, hasTrustedSigningAuthority: true, codeSignatureStatus: .validTrusted
        )
        let ffProc = RunningProcessInfo(
            pid: 6103, ppid: 1, startSec: UInt64(startAt.timeIntervalSince1970), startUsec: 0,
            executablePath: "/Applications/Firefox.app/Contents/MacOS/firefox",
            processName: "firefox", bundleIdentifier: "org.mozilla.firefox",
            hasValidCodeSignature: true, hasTrustedSigningAuthority: true, codeSignatureStatus: .validTrusted
        )

        let watchdog = BrowserExtensionWatchdog(launchGraceSeconds: 60, terminationGraceSeconds: 10)
        let outcome = watchdog.evaluate(runningProcesses: [edgeProc, chromeProc, ffProc], config: config, consoleHomeURL: home, at: startAt.addingTimeInterval(90))
        let alertedKinds = Set(outcome.activeAlerts.map(\.browserKind))
        #expect(alertedKinds == [.edge, .chrome, .firefox])
    }

    @Test("BrowserExtensionWatchdog honors per-extension install grace window and inspectStatuses distinguishes restartRequired vs installing vs installed")
    func extensionInstallGraceAndLiveStatusInspector() throws {
        let home = try makeTempDir("cg-v16-grace-home")
        defer { try? FileManager.default.removeItem(at: home) }
        try writeJSON(["extensions": ["settings": [:]]], to: home.appendingPathComponent("Library/Application Support/Google/Chrome/Default/Preferences"))
        try writeJSON(["addons": []], to: home.appendingPathComponent("Library/Application Support/Firefox/Profiles/test.default/extensions.json"))

        let browserStartedAt = Date(timeIntervalSince1970: 1_760_100_000)
        let extAddedAt = browserStartedAt.addingTimeInterval(120) // Chrome already running > 60s
        let checkNow = extAddedAt.addingTimeInterval(20) // Within 300s install grace

        var config = PolicyConfiguration.default
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.extensionTamperWatchdogEnabled = true
        config.browserHardening.forceExtensions = ["uBlock Origin Lite"]
        config.browserHardening.forcedExtensionAddedAt = ["uBlock Origin Lite": extAddedAt]

        let chromeProc = RunningProcessInfo(
            pid: 7101, ppid: 1, startSec: UInt64(browserStartedAt.timeIntervalSince1970), startUsec: 0,
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            processName: "Google Chrome", bundleIdentifier: "com.google.Chrome",
            hasValidCodeSignature: true, hasTrustedSigningAuthority: true, codeSignatureStatus: .validTrusted
        )

        let watchdog = BrowserExtensionWatchdog(launchGraceSeconds: 60, extensionInstallGraceSeconds: 300, terminationGraceSeconds: 10)
        let duringGrace = watchdog.evaluate(runningProcesses: [chromeProc], config: config, consoleHomeURL: home, at: checkNow)
        #expect(duringGrace.activeAlerts.isEmpty)
        #expect(duringGrace.browsersToTerminate.isEmpty)

        // Status inspector reports restartRequired when browser started before extension was added
        let statuses = watchdog.inspectStatuses(config: config, runningProcesses: [chromeProc], consoleUserHomeURL: home, now: checkNow)
        let chromeStatus = try #require(statuses.first { $0.browser == .chrome })
        #expect(chromeStatus.state == .restartRequired)

        // Browser launched after extension was added reports installing during grace window
        let freshChromeProc = RunningProcessInfo(
            pid: 7102, ppid: 1, startSec: UInt64(extAddedAt.addingTimeInterval(5).timeIntervalSince1970), startUsec: 0,
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            processName: "Google Chrome", bundleIdentifier: "com.google.Chrome",
            hasValidCodeSignature: true, hasTrustedSigningAuthority: true, codeSignatureStatus: .validTrusted
        )
        let installingStatuses = watchdog.inspectStatuses(config: config, runningProcesses: [freshChromeProc], consoleUserHomeURL: home, now: checkNow)
        let installingChrome = try #require(installingStatuses.first { $0.browser == .chrome })
        #expect(installingChrome.state == .installing)

        // After install grace expires, watchdog resumes alerting missing extensions
        let afterGrace = watchdog.evaluate(runningProcesses: [chromeProc], config: config, consoleHomeURL: home, at: extAddedAt.addingTimeInterval(310))
        #expect(afterGrace.activeAlerts.count == 1)

        // Edge Add-ons custom URLs are skipped on Chrome/Brave while checked on Edge.
        let edgeOnlyURL = "https://microsoftedge.microsoft.com/addons/detail/edge-only-ext/ffffffffffffffffffffffffffffffff"
        var edgeOnlyConfig = PolicyConfiguration.default
        edgeOnlyConfig.browserHardening.managedBrowsersEnabled = true
        edgeOnlyConfig.browserHardening.forceExtensions = [edgeOnlyURL]
        let edgeOnlyStatuses = watchdog.inspectStatuses(config: edgeOnlyConfig, runningProcesses: [chromeProc], consoleUserHomeURL: home, now: checkNow)
        #expect(edgeOnlyStatuses.allSatisfy { $0.browser != .chrome && $0.browser != .brave })
        #expect(edgeOnlyStatuses.contains { $0.browser == .edge })
    }
}

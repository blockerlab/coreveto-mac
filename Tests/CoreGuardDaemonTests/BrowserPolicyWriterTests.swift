import CorePolicy
import Foundation
import Testing
@testable import coreguardd

@Suite("Browser Policy Writers & System Hardening")
struct BrowserPolicyWriterTests {
    @Test("Writes native Chrome, Edge, Brave plists and Firefox policies.json, then removes on disable")
    func writesAndTearsDownBrowserPolicies() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-br-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        var config = PolicyConfiguration.recommendedHardened
        config.webFilter.hostsProtectionEnabled = false
        config.webFilter.blockedDomains = ["distraction.example"]
        config.webFilter.blockedKeywords = ["nsfwterm"]
        config.browserHardening.textOnlyNoImagesMode = true
        config.dns.allowedDomains = ["docs.swift.org"]

        let writer = BrowserPolicyWriter()
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        // Chrome
        let chromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let chromePlist = try #require(PropertyListSerialization.propertyList(from: chromeData, format: nil) as? [String: Any])
        #expect(chromePlist["IncognitoModeAvailability"] as? Int == 1)
        #expect(chromePlist["AllowDeletingBrowserHistory"] as? Bool == false)
        #expect(chromePlist["BrowserGuestModeEnabled"] as? Bool == false)
        #expect(chromePlist["BrowserAddPersonEnabled"] as? Bool == false)
        #expect(chromePlist["DeveloperToolsAvailability"] as? Int == 2)
        #expect(chromePlist["DefaultImagesSetting"] as? Int == 2)
        #expect(chromePlist["ImagesAllowedForUrls"] as? [String] == ["https://docs.swift.org"])
        #expect(chromePlist["ForceGoogleSafeSearch"] as? Bool == true)
        #expect(chromePlist["ForceBingSafeSearch"] == nil)
        #expect(chromePlist["DnsOverHttpsMode"] as? String == "off")
        #expect(chromePlist["DnsOverHttpsTemplates"] == nil)
        let chromeBlocks = try #require(chromePlist["URLBlocklist"] as? [String])
        #expect(chromeBlocks.contains("distraction.example"))
        #expect(chromeBlocks.contains("*://*/*nsfwterm*"))
        #expect(chromeBlocks.contains("doh.cleanbrowsing.org"))
        #expect(chromeBlocks.contains("freedns.controld.com"))
        #expect(chromeBlocks.contains("dns.nextdns.io"))
        let chromeExts = try #require(chromePlist["ExtensionInstallForcelist"] as? [String])
        #expect(chromeExts.contains { $0.hasPrefix("cjpalhdlnbpafiamejdnhcphjbkeiagm;") })

        // Edge uses InPrivateModeAvailability, strict ForceBingSafeSearch, and Edge extension IDs
        let edgeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.microsoft.Edge.plist"))
        let edgePlist = try #require(PropertyListSerialization.propertyList(from: edgeData, format: nil) as? [String: Any])
        #expect(edgePlist["InPrivateModeAvailability"] as? Int == 1)
        #expect(edgePlist["ForceBingSafeSearch"] as? Int == 2)
        let edgeExts = try #require(edgePlist["ExtensionInstallForcelist"] as? [String])
        #expect(edgeExts.contains { $0.hasPrefix("odfafepnkmbhccpbejgmiehpchacaeak;") })
        #expect(edgeExts.contains { $0.hasPrefix("cimighlppcgcoapaliogpjjdehbnofhn;") })

        // Brave
        #expect(FileManager.default.fileExists(atPath: env.managedPreferencesDirectory.appendingPathComponent("com.brave.Browser.plist").path))

        // Firefox policies.json
        let ffData = try Data(contentsOf: env.firefoxPoliciesURL)
        let ffJSON = try #require(JSONSerialization.jsonObject(with: ffData) as? [String: Any])
        let policies = try #require(ffJSON["policies"] as? [String: Any])
        #expect(policies["DisablePrivateBrowsing"] as? Bool == true)
        #expect(policies["DisableForgetButton"] as? Bool == true)
        let doh = try #require(policies["DNSOverHTTPS"] as? [String: Any])
        #expect(doh["Enabled"] as? Bool == false)
        #expect(doh["Locked"] as? Bool == true)
        #expect(doh["ProviderURL"] == nil)
        let websiteFilter = try #require(policies["WebsiteFilter"] as? [String: Any])
        let ffBlocks = try #require(websiteFilter["Block"] as? [String])
        #expect(ffBlocks.contains("*://distraction.example/*"))
        #expect(ffBlocks.contains("*://*/*nsfwterm*"))
        #expect(ffBlocks.contains("*://doh.cleanbrowsing.org/*"))
        #expect(ffBlocks.contains("*://freedns.controld.com/*"))
        #expect(ffBlocks.contains("*://dns.nextdns.io/*"))

        // Disabling managedBrowsersEnabled alone still preserves structural DNS/QUIC/ECH/Proxy keys while DNS/QUIC shields are active,
        // and strips optional UX hardening keys (Incognito/DevTools/URLBlocklist).
        config.browserHardening.managedBrowsersEnabled = false
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)
        let structuralChromePlist = try #require(
            NSDictionary(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist")) as? [String: Any]
        )
        #expect(structuralChromePlist["QuicAllowed"] as? Bool == false)
        #expect(structuralChromePlist["ProxyMode"] as? String == "system")
        #expect(structuralChromePlist["IncognitoModeAvailability"] == nil)
        #expect(FileManager.default.fileExists(atPath: env.firefoxPoliciesURL.path))

        // Disabling DNS/QUIC/VPN as well removes all written policy files
        config.dns.enforcementEnabled = false
        config.dns.blockQUICAndDoHBypassIPs = false
        config.shields.blockVPNAndProxyAppsWhenLocked = false
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)
        #expect(!FileManager.default.fileExists(atPath: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist").path))
        #expect(!FileManager.default.fileExists(atPath: env.firefoxPoliciesURL.path))
    }

    @Test("HostsFileManager preserves existing hosts entries and SystemHardeningManager validates sudoers via visudo -cf")
    func hostsAndSudoersHardening() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-sys-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        try FileManager.default.createDirectory(at: env.hostsURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("127.0.0.1 localhost\n".utf8).write(to: env.hostsURL)

        let runner = MockCommandRunner()
        let hosts = HostsFileManager(runner: runner)
        try hosts.sync(enabled: true, blockedDomains: ["example.com"], in: env)

        let hostsText = try String(contentsOf: env.hostsURL, encoding: .utf8)
        #expect(hostsText.contains("127.0.0.1 localhost"))
        #expect(hostsText.contains("0.0.0.0 example.com"))
        #expect(hostsText.contains(":: www.example.com"))
        #expect(runner.recordedInvocations.contains { $0.executable == "/usr/bin/dscacheutil" })

        // visudo validation failure must block installing sudoers drop-in
        let failingRunner = MockCommandRunner()
        failingRunner.stubbedHandler = { _, _ in
            CommandResult(exitCode: 1, stderr: "syntax error")
        }
        let failingHardening = SystemHardeningManager(runner: failingRunner)
        #expect(throws: EnforcementError.self) {
            try failingHardening.sync(enabled: true, in: env)
        }
        #expect(!FileManager.default.fileExists(atPath: env.sudoersDropInURL.path))

        // Passing visudo installs /etc/sudoers.d/coreguard safely
        let passingHardening = SystemHardeningManager(runner: MockCommandRunner())
        try passingHardening.sync(enabled: true, in: env)
        #expect(FileManager.default.fileExists(atPath: env.sudoersDropInURL.path))
    }

    @Test("BrowserPolicyWriter writes URLAllowlist exceptions, escape route blocks, dmg/pkg blocks, and strict SafeSearch controls")
    func writesAllowlistsEscapeRoutesAndSearchControl() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-bex-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        var config = PolicyConfiguration.recommendedHardened
        config.webFilter.hostsProtectionEnabled = false
        config.webFilter.blockedDomains = ["*"]
        config.webFilter.allowedWebPatterns = ["reddit.com/r/swift", "wikipedia.org"]
        config.webFilter.searchEngineMode = .strictAllowlist
        config.webFilter.approvedSearchEngineIDs = ["google"]
        config.browserHardening.blockInternalBrowserEscapeRoutes = true
        config.browserHardening.blockInstallerDownloads = true
        config.browserHardening.strictYouTubeRestrict = true
        config.browserHardening.lockSafeSearchURLParameters = true

        try BrowserPolicyWriter().sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let chromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let chromePlist = try #require(PropertyListSerialization.propertyList(from: chromeData, format: nil) as? [String: Any])
        #expect(chromePlist["ForceYouTubeRestrict"] as? Int == 2)
        #expect(chromePlist["URLAllowlist"] as? [String] == ["reddit.com/r/swift", "wikipedia.org"])

        let chromeBlocks = try #require(chromePlist["URLBlocklist"] as? [String])
        #expect(chromeBlocks.contains("*"))
        #expect(chromeBlocks.contains("chrome://extensions"))
        #expect(chromeBlocks.contains("edge://extensions"))
        #expect(chromeBlocks.contains("*://*/*.dmg*"))
        #expect(chromeBlocks.contains("*://*/*.pkg*"))
        #expect(chromeBlocks.contains("*://*.google.*/*safe=off*"))
        #expect(chromeBlocks.contains("yandex.com"))
        #expect(chromeBlocks.contains("duckduckgo.com")) // Not in approvedSearchEngineIDs

        // Firefox translates "*" into "<all_urls>" and populates WebsiteFilter.Exceptions
        let ffData = try Data(contentsOf: env.firefoxPoliciesURL)
        let ffJSON = try #require(JSONSerialization.jsonObject(with: ffData) as? [String: Any])
        let policies = try #require(ffJSON["policies"] as? [String: Any])
        let wf = try #require(policies["WebsiteFilter"] as? [String: Any])
        let ffBlocks = try #require(wf["Block"] as? [String])
        let ffExceptions = try #require(wf["Exceptions"] as? [String])
        #expect(ffBlocks.contains("<all_urls>"))
        #expect(!ffBlocks.contains("about:config"))
        #expect(policies["BlockAboutConfig"] as? Bool == true)
        #expect(policies["BlockAboutAddons"] as? Bool == true)
        #expect(policies["DisableSafeMode"] as? Bool == true)
        #expect(ffExceptions.contains("*://reddit.com/r/swift*"))
        #expect(ffExceptions.contains("*://wikipedia.org/*"))
    }

    @Test("BrowserPolicyWriter reclaims Chromium/Firefox URLBlocklist slots for pure hosts-covered domains when browser-internal DoH is off, while keeping sub-path exceptions")
    func reclaimsURLBlocklistSlotsWhenHostsHandlesPureDomains() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-reclaim-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        var config = PolicyConfiguration.recommendedHardened
        config.browserHardening.forceBrowserDoH = false // Browser uses system DNS + /etc/hosts
        config.webFilter.hostsProtectionEnabled = true
        config.webFilter.blockedDomains = ["pure-blocked.example", "reddit.com", "social.example/reels"]
        config.webFilter.allowedWebPatterns = ["reddit.com/r/swift"]
        config.webFilter.blockedKeywords = ["badword"]

        let remoteBundle = RemoteBlocklistBundle(
            revisionID: "rev-reclaim",
            highPriorityDomains: ["perplexity.ai"],
            domains: (0 ..< 1_200).map { String(format: "bulk-%04d.example", $0) },
            keywords: [],
            urlSubstrings: ["croxyproxy", "nsfw-sub"],
            unmanagedBrowserTokens: []
        )

        try BrowserPolicyWriter().sync(config: config, in: env, remoteBundle: remoteBundle, writeFirefoxIfMissingBundle: true)

        let chromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let chromePlist = try #require(PropertyListSerialization.propertyList(from: chromeData, format: nil) as? [String: Any])
        let chromeBlocks = try #require(chromePlist["URLBlocklist"] as? [String])

        // Pure hosts-covered domains are excluded so they don't consume the 1,000-slot cap!
        #expect(!chromeBlocks.contains("pure-blocked.example"))
        #expect(!chromeBlocks.contains("bulk-0001.example"))
        #expect(!chromeBlocks.contains("perplexity.ai"))

        // Domains with sub-path exceptions, path rules, keywords, and URL substrings stay in URLBlocklist
        #expect(chromeBlocks.contains("reddit.com"))
        #expect(chromeBlocks.contains("social.example/reels"))
        #expect(chromeBlocks.contains("*://*/*badword*"))
        #expect(chromeBlocks.contains("*://*/*croxyproxy*"))
        #expect(chromeBlocks.count < 50)

        // When forceBrowserDoH is ON, Chromium bypasses /etc/hosts so pure domains MUST stay in URLBlocklist
        config.browserHardening.forceBrowserDoH = true
        try BrowserPolicyWriter().sync(config: config, in: env, remoteBundle: remoteBundle, writeFirefoxIfMissingBundle: true)
        let dohChromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let dohChromePlist = try #require(PropertyListSerialization.propertyList(from: dohChromeData, format: nil) as? [String: Any])
        let dohChromeBlocks = try #require(dohChromePlist["URLBlocklist"] as? [String])
        #expect(dohChromeBlocks.contains("pure-blocked.example"))
        #expect(dohChromeBlocks.contains("perplexity.ai"))
    }

    @Test("Mixed-app web switches reach /etc/hosts and Chromium/Firefox policies only when the scope includes the web version")
    func mixedServiceWebScopeReachesHostsAndBrowserPolicies() async throws {
        struct EmptyInspector: InstalledProfileChecking {
            func installedProfileIdentifiers() -> Set<String> { [] }
        }

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-mixed-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let coordinator = EnforcementCoordinator(
            environment: env,
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: EmptyInspector(),
            processController: MockProcessController(),
            writeFirefoxIfMissingBundle: true
        )

        var config = PolicyConfiguration.recommendedHardened
        config.webFilter.hostsProtectionEnabled = false
        config.webFilter.blockedDomains = []
        config.webFilter.blockedKeywords = []
        config.browserHardening.forceBrowserDoH = false

        func chromeBlocks() throws -> [String] {
            let data = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
            let raw = try PropertyListSerialization.propertyList(from: data, format: nil)
            return (raw as? [String: Any])?["URLBlocklist"] as? [String] ?? []
        }
        func firefoxBlocks() throws -> [String] {
            let data = try Data(contentsOf: env.firefoxPoliciesURL)
            let raw = try JSONSerialization.jsonObject(with: data)
            let policies = (raw as? [String: Any])?["policies"] as? [String: Any]
            let filter = policies?["WebsiteFilter"] as? [String: Any]
            return filter?["Block"] as? [String] ?? []
        }
        func hostsText() -> String {
            (try? String(contentsOf: env.hostsURL, encoding: .utf8)) ?? ""
        }

        // App-only: the web version is NOT touched anywhere
        config.webFilter.setMixedServiceScope(.appOnly, for: .telegram)
        _ = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(!hostsText().contains("web.telegram.org"))
        #expect(!(try chromeBlocks()).contains("telegram.org"))
        #expect(!(try firefoxBlocks()).contains("*://*.telegram.org/*"))

        // App + Web: hosts (even with the global hosts shield off), Chromium and Firefox all block the web version
        config.webFilter.setMixedServiceScope(.appAndWeb, for: .telegram)
        let report = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(report.hostsProtectionActive == true)
        let hosts = hostsText()
        #expect(hosts.contains("0.0.0.0 web.telegram.org"))
        #expect(hosts.contains("0.0.0.0 t.me"))
        #expect(try chromeBlocks().contains("telegram.org"))
        #expect(try chromeBlocks().contains("t.me"))
        #expect(try firefoxBlocks().contains("*://*.telegram.org/*"))
        let watched = await coordinator.watchedSystemFileURLs(for: config)
        #expect(watched.contains(env.hostsURL))

        // A sub-path allowlist exception keeps reddit.com out of /etc/hosts but still in the browser policies
        config.webFilter.setMixedServiceScope(.webOnly, for: .reddit)
        config.webFilter.allowedWebPatterns = ["reddit.com/r/swift"]
        _ = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(!hostsText().contains("0.0.0.0 reddit.com"))
        #expect(try chromeBlocks().contains("reddit.com"))

        // Turning every switch off removes the entries again
        config.webFilter.setMixedServiceScope(nil, for: .telegram)
        config.webFilter.setMixedServiceScope(nil, for: .reddit)
        _ = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(!hostsText().contains("web.telegram.org"))
        #expect(!(try chromeBlocks()).contains("telegram.org"))
    }

    @Test("BrowserPolicyWriter writes ExtensionInstallBlocklist/Allowlist and resolves pasted Chrome & Edge Web Store URLs")
    func blockUnapprovedExtensionsAndWebStoreURLResolution() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("coreguard-ext-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let writer = BrowserPolicyWriter()

        let chromeStoreID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let edgeStoreID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        let chromeStoreURL = "https://chromewebstore.google.com/detail/sample-ext/\(chromeStoreID)"
        let edgeStoreURL = "https://microsoftedge.microsoft.com/addons/detail/edge-ext/\(edgeStoreID)"

        var config = PolicyConfiguration.default
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.blockUnapprovedExtensions = true
        config.browserHardening.forceExtensions = [
            chromeStoreURL,
            edgeStoreURL,
            "uBlock0@raymondhill.net",
        ]

        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let chromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let chromePlist = try #require(PropertyListSerialization.propertyList(from: chromeData, format: nil) as? [String: Any])
        let edgeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.microsoft.Edge.plist"))
        let edgePlist = try #require(PropertyListSerialization.propertyList(from: edgeData, format: nil) as? [String: Any])

        let chromeForce = try #require(chromePlist["ExtensionInstallForcelist"] as? [String])
        let edgeForce = try #require(edgePlist["ExtensionInstallForcelist"] as? [String])
        #expect(chromeForce.contains("\(chromeStoreID);\(BrowserExtensionParser.chromeUpdateURL)"))
        // Edge Add-ons URLs must never leak into Chrome or Brave.
        #expect(!chromeForce.contains("\(edgeStoreID);\(BrowserExtensionParser.edgeUpdateURL)"))
        #expect(edgeForce.contains("\(chromeStoreID);\(BrowserExtensionParser.chromeUpdateURL)"))
        #expect(edgeForce.contains("\(edgeStoreID);\(BrowserExtensionParser.edgeUpdateURL)"))

        #expect((chromePlist["ExtensionInstallBlocklist"] as? [String]) == ["*"])
        #expect((chromePlist["ExtensionInstallAllowlist"] as? [String]) == [chromeStoreID])
        #expect((edgePlist["ExtensionInstallBlocklist"] as? [String]) == ["*"])
        #expect((edgePlist["ExtensionInstallAllowlist"] as? [String]) == [chromeStoreID, edgeStoreID])

        let fxData = try Data(contentsOf: env.firefoxPoliciesURL)
        let fxJSON = try #require(JSONSerialization.jsonObject(with: fxData) as? [String: Any])
        let fxPolicies = try #require(fxJSON["policies"] as? [String: Any])
        let fxExt = try #require(fxPolicies["ExtensionSettings"] as? [String: [String: Any]])
        #expect(fxExt["*"]?["installation_mode"] as? String == "blocked")
        #expect(fxExt["uBlock0@raymondhill.net"]?["installation_mode"] as? String == "force_installed")

        // Turning blockUnapprovedExtensions OFF drops the wildcard blocklist while keeping forced extensions
        config.browserHardening.blockUnapprovedExtensions = false
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let chromeAfterData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let chromeAfter = try #require(PropertyListSerialization.propertyList(from: chromeAfterData, format: nil) as? [String: Any])
        #expect(chromeAfter["ExtensionInstallBlocklist"] == nil)
        #expect(chromeAfter["ExtensionInstallAllowlist"] == nil)
        #expect((chromeAfter["ExtensionInstallForcelist"] as? [String])?.isEmpty == false)

        let fxAfterData = try Data(contentsOf: env.firefoxPoliciesURL)
        let fxAfterJSON = try #require(JSONSerialization.jsonObject(with: fxAfterData) as? [String: Any])
        let fxAfterPolicies = try #require(fxAfterJSON["policies"] as? [String: Any])
        let fxAfterExt = try #require(fxAfterPolicies["ExtensionSettings"] as? [String: [String: Any]])
        #expect(fxAfterExt["*"] == nil)
    }

    @Test("BrowserPolicyWriter maps AdGuard, BlockSite/Blocksi, bare Chromium IDs, and uBOL Firefox cross-store correctly")
    func crossStoreExtensionMappings() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-cross-ext-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let writer = BrowserPolicyWriter()
        let bareID = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

        var config = PolicyConfiguration.default
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.forceExtensions = [
            "AdGuard AdBlocker",
            "BlockSite",
            "Blocksi",
            "uBlock Origin Lite",
            bareID,
        ]
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let chromePlist = try #require(PropertyListSerialization.propertyList(
            from: Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist")),
            format: nil
        ) as? [String: Any])
        let edgePlist = try #require(PropertyListSerialization.propertyList(
            from: Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.microsoft.Edge.plist")),
            format: nil
        ) as? [String: Any])

        let chromeForce = try #require(chromePlist["ExtensionInstallForcelist"] as? [String])
        let edgeForce = try #require(edgePlist["ExtensionInstallForcelist"] as? [String])

        #expect(chromeForce.contains("bgnkhhnnamicmpeenaelnjfhikgbkllg;\(BrowserExtensionParser.chromeUpdateURL)"))
        #expect(edgeForce.contains("pdffkfellgipmhklpdmokmckkkfcopbh;\(BrowserExtensionParser.edgeUpdateURL)"))

        #expect(edgeForce.contains("eiimnmioipafcokbfikbljfdeojpcgbh;\(BrowserExtensionParser.chromeUpdateURL)"))
        #expect(edgeForce.contains("celjchjgliegnlalhjegfcaacphgdkij;\(BrowserExtensionParser.chromeUpdateURL)"))

        #expect(chromeForce.contains("\(bareID);\(BrowserExtensionParser.chromeUpdateURL)"))
        #expect(edgeForce.contains("\(bareID);\(BrowserExtensionParser.chromeUpdateURL)"))

        let fxJSON = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: env.firefoxPoliciesURL)) as? [String: Any])
        let fxPolicies = try #require(fxJSON["policies"] as? [String: Any])
        let fxExt = try #require(fxPolicies["ExtensionSettings"] as? [String: [String: Any]])
        #expect(fxExt["uBlock0@raymondhill.net"]?["install_url"] as? String == "https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi")
    }

    @Test("BrowserPolicyWriter writes Plucky Lite for Edge only and handles 3-way YouTubeRestrictionMode")
    func writesPluckyLiteForEdgeAndThreeWayYouTubeRestrict() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-yt-plucky-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let writer = BrowserPolicyWriter()

        var config = PolicyConfiguration.default
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.forceExtensions = ["Plucky Lite"]
        config.browserHardening.youtubeMode = .unrestricted
        config.webFilter.safeSearchEnforced = true
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let edgeUnrestricted = try PropertyListSerialization.propertyList(
            from: Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.microsoft.Edge.plist")),
            format: nil
        ) as? [String: Any]
        #expect(edgeUnrestricted?["ForceYouTubeRestrict"] == nil)
        let edgeForceList = edgeUnrestricted?["ExtensionInstallForcelist"] as? [String] ?? []
        #expect(edgeForceList.contains("mbiehjpcjnckjbpegnahbjgeddpmeigj;\(BrowserExtensionParser.edgeUpdateURL)"))

        let chromeUnrestricted = try PropertyListSerialization.propertyList(
            from: Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist")),
            format: nil
        ) as? [String: Any]
        #expect((chromeUnrestricted?["ExtensionInstallForcelist"] as? [String]) == nil)

        config.browserHardening.youtubeMode = .moderate
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)
        let chromeModerate = try PropertyListSerialization.propertyList(
            from: Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist")),
            format: nil
        ) as? [String: Any]
        #expect(chromeModerate?["ForceYouTubeRestrict"] as? Int == 1)

        config.browserHardening.youtubeMode = .strict
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)
        let chromeStrict = try PropertyListSerialization.propertyList(
            from: Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist")),
            format: nil
        ) as? [String: Any]
        #expect(chromeStrict?["ForceYouTubeRestrict"] as? Int == 2)
    }

    @Test("SystemSettingsEnforcer reads live OS states, applies drifted locked settings natively, and skips setters when unlocked or already compliant")
    func systemSettingsEnforcerAppliesAndTracksNativeMacOSSettings() {
        final class NativeSettingsMockRunner: CommandExecuting, @unchecked Sendable {
            var networkTimeOn = false
            var firewallOn = false
            var remoteLoginOn = true
            var screenSharingOn = true
            var fileSharingOn = false
            var recordedCommands: [String] = []

            func run(executable: String, arguments: [String]) throws -> CommandResult {
                let cmd = ([executable] + arguments).joined(separator: " ")
                recordedCommands.append(cmd)

                if executable == "/usr/sbin/systemsetup" {
                    if arguments == ["-getusingnetworktime"] {
                        return CommandResult(exitCode: 0, stdout: "Network Time: \(networkTimeOn ? "On" : "Off")\n", stderr: "")
                    }
                    if arguments == ["-setusingnetworktime", "on"] {
                        networkTimeOn = true
                        return CommandResult(exitCode: 0, stdout: "setUsingNetworkTime: on\n", stderr: "")
                    }
                    if arguments == ["-getremotelogin"] {
                        return CommandResult(exitCode: 0, stdout: "Remote Login: \(remoteLoginOn ? "On" : "Off")\n", stderr: "")
                    }
                    if arguments == ["-f", "-setremotelogin", "off"] {
                        remoteLoginOn = false
                        return CommandResult(exitCode: 0, stdout: "", stderr: "")
                    }
                } else if executable == "/usr/libexec/ApplicationFirewall/socketfilterfw" {
                    if arguments == ["--getglobalstate"] {
                        return CommandResult(
                            exitCode: 0,
                            stdout: firewallOn ? "Firewall is enabled. (State = 1)\n" : "Firewall is disabled. (State = 0)\n",
                            stderr: ""
                        )
                    }
                    if arguments == ["--setglobalstate", "on"] {
                        firewallOn = true
                        return CommandResult(exitCode: 0, stdout: "Firewall is enabled. (State = 1)\n", stderr: "")
                    }
                } else if executable == "/bin/launchctl" {
                    if arguments == ["print", "system/com.apple.screensharing"] {
                        return screenSharingOn
                            ? CommandResult(exitCode: 0, stdout: "system/com.apple.screensharing = { state = running }\n", stderr: "")
                            : CommandResult(exitCode: 113, stdout: "", stderr: "Could not find service")
                    }
                    if arguments == ["disable", "system/com.apple.screensharing"] {
                        return CommandResult(exitCode: 0, stdout: "", stderr: "")
                    }
                    if arguments == ["bootout", "system/com.apple.screensharing"] {
                        screenSharingOn = false
                        return CommandResult(exitCode: 0, stdout: "", stderr: "")
                    }
                    if arguments == ["print", "system/com.apple.smbd"] {
                        return fileSharingOn
                            ? CommandResult(exitCode: 0, stdout: "system/com.apple.smbd = { state = running }\n", stderr: "")
                            : CommandResult(exitCode: 113, stdout: "", stderr: "Could not find service")
                    }
                }
                return CommandResult(exitCode: 0, stdout: "", stderr: "")
            }
        }

        let runner = NativeSettingsMockRunner()
        let enforcer = SystemSettingsEnforcer(runner: runner)

        // When master settings guard is OFF, read live OS state without mutating anything.
        var config = PolicyConfiguration.default
        config.shields.protectSensitiveSettingsPanesWhenLocked = false
        config.shields.blockedSettingsItems = [
            "lock_on:set time and date automatically",
            "lock_on:firewall",
            "lock_off:remote login",
            "lock_off:screen sharing",
            "lock_off:file sharing",
        ]
        let readOnlyReport = enforcer.sync(config: config)
        #expect(readOnlyReport["firewall"]?.isCurrentlyOn == false)
        #expect(readOnlyReport["firewall"]?.isEnforced == false)
        #expect(runner.firewallOn == false)
        #expect(runner.remoteLoginOn == true)

        // Enable master settings guard: drifted settings are natively applied; already-OFF file sharing is not re-written.
        runner.recordedCommands.removeAll()
        config.shields.protectSensitiveSettingsPanesWhenLocked = true
        let enforcedReport = enforcer.sync(config: config)

        #expect(runner.networkTimeOn == true)
        #expect(runner.firewallOn == true)
        #expect(runner.remoteLoginOn == false)
        #expect(runner.screenSharingOn == false)
        #expect(runner.fileSharingOn == false)

        #expect(enforcedReport["set time and date automatically"]?.isEnforced == true)
        #expect(enforcedReport["set time and date automatically"]?.isCurrentlyOn == true)
        #expect(enforcedReport["firewall"]?.isEnforced == true)
        #expect(enforcedReport["firewall"]?.isCurrentlyOn == true)
        #expect(enforcedReport["remote login"]?.isEnforced == true)
        #expect(enforcedReport["remote login"]?.isCurrentlyOn == false)
        #expect(enforcedReport["screen sharing"]?.isEnforced == true)
        #expect(enforcedReport["screen sharing"]?.isCurrentlyOn == false)
        #expect(enforcedReport["file sharing"]?.isEnforced == true)
        #expect(enforcedReport["file sharing"]?.isCurrentlyOn == false)

        // File sharing was already OFF so disable/bootout should not have been called.
        #expect(!runner.recordedCommands.contains { $0.contains("disable system/com.apple.smbd") })
        // Remote login off must always pass -f so systemsetup never blocks on stdin.
        #expect(runner.recordedCommands.contains("/usr/sbin/systemsetup -f -setremotelogin off"))
    }

    @Test("BrowserPolicyWriter disables browser DoH when forceBrowserDoH is off and blocks looser CleanBrowsing/DoH endpoints")
    func locksDownBrowserDohAndBlocksSharedHostPaths() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-doh-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        var config = PolicyConfiguration.recommendedHardened
        config.dns.enforcementEnabled = true
        config.dns.provider = .cleanBrowsingFamily
        config.browserHardening.forceBrowserDoH = false

        try BrowserPolicyWriter().sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let chromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let chromePlist = try #require(PropertyListSerialization.propertyList(from: chromeData, format: nil) as? [String: Any])
        #expect(chromePlist["DnsOverHttpsMode"] as? String == "off")
        let chromeBlocks = try #require(chromePlist["URLBlocklist"] as? [String])
        #expect(chromeBlocks.contains("doh.cleanbrowsing.org"))
        #expect(chromeBlocks.contains("dns.google"))

        let ffData = try Data(contentsOf: env.firefoxPoliciesURL)
        let ffJSON = try #require(JSONSerialization.jsonObject(with: ffData) as? [String: Any])
        let policies = try #require(ffJSON["policies"] as? [String: Any])
        let doh = try #require(policies["DNSOverHTTPS"] as? [String: Any])
        #expect(doh["Enabled"] as? Bool == false)
        #expect(doh["Locked"] as? Bool == true)
        let websiteFilter = try #require(policies["WebsiteFilter"] as? [String: Any])
        let ffBlocks = try #require(websiteFilter["Block"] as? [String])
        #expect(ffBlocks.contains("*://doh.cleanbrowsing.org/*"))

        // Even when forceBrowserDoH is true (including custom CleanBrowsing profile URLs), the entire
        // shared DoH host is blocked in URLBlocklist so custom profile IDs cannot be abused in tabs.
        config.browserHardening.forceBrowserDoH = true
        config.dns.provider = .customDoH(
            displayName: "CleanBrowsing Custom",
            serverURL: "https://doh.cleanbrowsing.org/doh/my-custom-profile/",
            serverAddresses: ["185.228.168.168", "185.228.169.168"]
        )
        try BrowserPolicyWriter().sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let customChromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let customChromePlist = try #require(PropertyListSerialization.propertyList(from: customChromeData, format: nil) as? [String: Any])
        #expect(customChromePlist["DnsOverHttpsMode"] as? String == "secure")
        #expect(customChromePlist["DnsOverHttpsTemplates"] as? String == "https://doh.cleanbrowsing.org/doh/my-custom-profile/")
        let customChromeBlocks = try #require(customChromePlist["URLBlocklist"] as? [String])
        #expect(customChromeBlocks.contains("doh.cleanbrowsing.org"))
        #expect(customChromeBlocks.contains("dns.nextdns.io"))
        #expect(customChromeBlocks.contains("freedns.controld.com"))

        // Unlocked mode omits browser DoH lock keys in both Chromium and Firefox and prevents pure-hosts reclamation.
        config.browserHardening.browserDoHMode = .unlocked
        #expect(BrowserPolicyWriter.canReclaimPureHostsDomains(for: config) == false)
        try BrowserPolicyWriter().sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let unlockedChromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let unlockedChromePlist = try #require(PropertyListSerialization.propertyList(from: unlockedChromeData, format: nil) as? [String: Any])
        #expect(unlockedChromePlist["DnsOverHttpsMode"] == nil)
        #expect(unlockedChromePlist["DnsOverHttpsTemplates"] == nil)
        #expect(unlockedChromePlist["BuiltInDnsClientEnabled"] == nil)

        let unlockedFFData = try Data(contentsOf: env.firefoxPoliciesURL)
        let unlockedFFJSON = try #require(JSONSerialization.jsonObject(with: unlockedFFData) as? [String: Any])
        let unlockedPolicies = try #require(unlockedFFJSON["policies"] as? [String: Any])
        #expect(unlockedPolicies["DNSOverHTTPS"] == nil)
    }

    @Test("QUIC compatibility opt-out unlocks browser HTTP/3 and CLI QUIC flag only outside Emergency Lockdown while keeping ECH locked")
    func quicCompatibilityOptOutPreservesECHAndEmergencyLockdown() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-quic-optout-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        var config = PolicyConfiguration.recommendedHardened
        config.dns.allowQUICCompatibilityOptOut = true
        config.dns.firewallMode = .strictAntiBypass

        try BrowserPolicyWriter().sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let chromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let chromePlist = try #require(PropertyListSerialization.propertyList(from: chromeData, format: nil) as? [String: Any])
        #expect(chromePlist["QuicAllowed"] == nil)
        #expect(chromePlist["EncryptedClientHelloEnabled"] as? Bool == false)

        let ffData = try Data(contentsOf: env.firefoxPoliciesURL)
        let ffJSON = try #require(JSONSerialization.jsonObject(with: ffData) as? [String: Any])
        let policies = try #require(ffJSON["policies"] as? [String: Any])
        let prefs = try #require(policies["Preferences"] as? [String: Any])
        #expect(prefs["network.http.http3.enable"] == nil)
        #expect(prefs["network.dns.echconfig.enabled"] != nil)

        // BrowserLaunchFlagGuard allows --enable-quic when opt-out is active, but still blocks DoH/ECH feature overrides
        let quicArgCheck = BrowserLaunchFlagGuard.evaluate(
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            bundleIdentifier: "com.google.Chrome",
            signingIdentifier: "com.google.Chrome",
            args: ["Google Chrome", "--enable-quic"],
            parentExecutablePath: "/sbin/launchd",
            config: config
        )
        #expect(quicArgCheck == nil)

        let dohArgCheck = BrowserLaunchFlagGuard.evaluate(
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            bundleIdentifier: "com.google.Chrome",
            signingIdentifier: "com.google.Chrome",
            args: ["Google Chrome", "--enable-features=DnsOverHttps"],
            parentExecutablePath: "/sbin/launchd",
            config: config
        )
        #expect(dohArgCheck != nil)

        // Under Allowlist-Only Emergency Lockdown, QUIC/HTTP3 locks re-engage automatically
        config.dns.firewallMode = .allowlistOnly
        try BrowserPolicyWriter().sync(config: config, in: env, writeFirefoxIfMissingBundle: true)
        let lockedChromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let lockedChromePlist = try #require(PropertyListSerialization.propertyList(from: lockedChromeData, format: nil) as? [String: Any])
        #expect(lockedChromePlist["QuicAllowed"] as? Bool == false)

        let lockedQuicArgCheck = BrowserLaunchFlagGuard.evaluate(
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            bundleIdentifier: "com.google.Chrome",
            signingIdentifier: "com.google.Chrome",
            args: ["Google Chrome", "--enable-quic"],
            parentExecutablePath: "/sbin/launchd",
            config: config
        )
        #expect(lockedQuicArgCheck != nil)
    }

    @Test("BrowserPolicyWriter locks Chromium ProxyMode=direct and Firefox Proxy.Mode=none when lockBrowserProxyDirect is enabled alone")
    func lockBrowserProxyDirectWritesBrowserPolicies() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-proxy-direct-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        var config = PolicyConfiguration.default
        config.shields.blockVPNAndProxyAppsWhenLocked = false
        config.browserHardening.lockBrowserProxyDirect = true

        try BrowserPolicyWriter().sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let chromeData = try Data(contentsOf: env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist"))
        let chromePlist = try #require(PropertyListSerialization.propertyList(from: chromeData, format: nil) as? [String: Any])
        #expect(chromePlist["ProxyMode"] as? String == "direct")

        let ffData = try Data(contentsOf: env.firefoxPoliciesURL)
        let ffJSON = try #require(JSONSerialization.jsonObject(with: ffData) as? [String: Any])
        let policies = try #require(ffJSON["policies"] as? [String: Any])
        let proxyDict = try #require(policies["Proxy"] as? [String: Any])
        #expect(proxyDict["Mode"] as? String == "none")
        #expect(proxyDict["Locked"] as? Bool == true)
    }

    @Test("BrowserPolicyWriter emits Firefox Extensions.Install for firefox-amo slugs and ExtensionSettings for Gecko IDs")
    func firefoxAMOInstallURLsWrittenToPoliciesJSON() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-ff-amo-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        var config = PolicyConfiguration.default
        config.browserHardening.managedBrowsersEnabled = true
        config.browserHardening.forceExtensions = [
            "firefox-amo:privacy-badger17",
            "custom-addon@example.org",
        ]

        try BrowserPolicyWriter().sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        let ffData = try Data(contentsOf: env.firefoxPoliciesURL)
        let ffJSON = try #require(JSONSerialization.jsonObject(with: ffData) as? [String: Any])
        let policies = try #require(ffJSON["policies"] as? [String: Any])
        let extensionsDict = try #require(policies["Extensions"] as? [String: Any])
        let installList = try #require(extensionsDict["Install"] as? [String])
        #expect(installList.contains("https://addons.mozilla.org/firefox/downloads/latest/privacy-badger17/latest.xpi"))

        let settingsDict = try #require(policies["ExtensionSettings"] as? [String: Any])
        #expect(settingsDict["custom-addon@example.org"] != nil)
    }
}

import CorePolicy
import Foundation
import Testing
@testable import coreguardd

@Suite("MobileConfig DoH Generator")
struct MobileConfigGeneratorTests {
    @Test("Generates clean UUIDv4 XML .mobileconfig without personal hostnames or hardcoded passwords")
    func generatesCleanDoHMobileConfig() throws {
        let generator = MobileConfigGenerator()
        let profileUUID = UUID()
        let settingsUUID = UUID()

        let data = try generator.generateProfileData(
            for: .cleanBrowsingFamily,
            profileUUID: profileUUID,
            settingsUUID: settingsUUID
        )

        let plist = try #require(
            PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )

        #expect(plist["PayloadType"] as? String == "Configuration")
        #expect(plist["PayloadIdentifier"] as? String == "com.blockerlab.coreguard.dns")
        #expect(plist["PayloadOrganization"] as? String == "CoreVeto")
        #expect(plist["PayloadUUID"] as? String == profileUUID.uuidString)
        #expect(plist["PayloadRemovalDisallowed"] as? Bool == true)
        #expect(plist["HasRemovalPasscode"] == nil)

        let content = try #require(plist["PayloadContent"] as? [[String: Any]])
        #expect(content.count == 2)

        let dnsPayload = content[0]
        #expect(dnsPayload["PayloadType"] as? String == "com.apple.dnsSettings.managed")
        #expect(dnsPayload["PayloadUUID"] as? String == settingsUUID.uuidString)
        #expect(dnsPayload["ProhibitDisablement"] as? Bool == true)

        let dnsSettings = try #require(dnsPayload["DNSSettings"] as? [String: Any])
        #expect(dnsSettings["DNSProtocol"] as? String == "HTTPS")
        #expect(dnsSettings["ServerURL"] as? String == DNSProvider.cleanBrowsingFamily.serverURL)
        #expect(dnsSettings["ServerAddresses"] as? [String] == DNSProvider.cleanBrowsingFamily.serverAddresses)

        let ytPayload = content[1]
        #expect(ytPayload["PayloadIdentifier"] as? String == MobileConfigGenerator.youtubeSettingsIdentifier)
        let ytSettings = try #require(ytPayload["DNSSettings"] as? [String: Any])
        #expect(ytSettings["ServerURL"] as? String == DNSProvider.cleanBrowsingAdult.serverURL)
        #expect(ytSettings["SupplementalMatchDomains"] as? [String] == MobileConfigGenerator.youTubeSupplementalMatchDomains)
    }

    @Test("Dual-payload DNS .mobileconfig adapts SupplementalMatchDomains for YouTube Normal, Moderate, and Strict modes")
    func dualPayloadYouTubeModesAndUUIDStability() throws {
        let generator = MobileConfigGenerator()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-mc-yt-\(UUID().uuidString.prefix(8))", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Cloudflare Family + Normal -> 1 payload (no redundant override)
        let cfNormalData = try generator.generateProfileData(for: .cloudflareFamily, youtubeMode: .unrestricted)
        let cfNormalPlist = try #require(PropertyListSerialization.propertyList(from: cfNormalData, format: nil) as? [String: Any])
        let cfNormalPayloads = try #require(cfNormalPlist["PayloadContent"] as? [[String: Any]])
        #expect(cfNormalPayloads.count == 1)

        // Cloudflare Family + Strict -> 2 payloads (CleanBrowsing Family for YouTube)
        let cfStrictData = try generator.generateProfileData(for: .cloudflareFamily, youtubeMode: .strict)
        let cfStrictPlist = try #require(PropertyListSerialization.propertyList(from: cfStrictData, format: nil) as? [String: Any])
        let cfStrictPayloads = try #require(cfStrictPlist["PayloadContent"] as? [[String: Any]])
        #expect(cfStrictPayloads.count == 2)
        let cfStrictYT = try #require(cfStrictPayloads[1]["DNSSettings"] as? [String: Any])
        #expect(cfStrictYT["ServerURL"] as? String == DNSProvider.cleanBrowsingFamily.serverURL)
        #expect(cfStrictYT["SupplementalMatchDomains"] as? [String] == MobileConfigGenerator.youTubeSupplementalMatchDomains)

        // CleanBrowsing Family + Moderate -> 2 payloads (Adult override prevents Strict lock)
        let cbModData = try generator.generateProfileData(for: .cleanBrowsingFamily, youtubeMode: .moderate)
        let cbModPlist = try #require(PropertyListSerialization.propertyList(from: cbModData, format: nil) as? [String: Any])
        let cbModPayloads = try #require(cbModPlist["PayloadContent"] as? [[String: Any]])
        #expect(cbModPayloads.count == 2)

        // CleanBrowsing Family + Strict -> 1 payload (already Strict upstream)
        let cbStrictData = try generator.generateProfileData(for: .cleanBrowsingFamily, youtubeMode: .strict)
        let cbStrictPlist = try #require(PropertyListSerialization.propertyList(from: cbStrictData, format: nil) as? [String: Any])
        let cbStrictPayloads = try #require(cbStrictPlist["PayloadContent"] as? [[String: Any]])
        #expect(cbStrictPayloads.count == 1)

        // CleanBrowsing Family + allowRedditSplitDNS adds EvaluateConnection/NeverConnect in Payload 1 and Reddit domains (NEVER redgifs.com) in Payload 2
        let cbRedditData = try generator.generateProfileData(for: .cleanBrowsingFamily, youtubeMode: .unrestricted, allowRedditSplitDNS: true)
        let cbRedditPlist = try #require(PropertyListSerialization.propertyList(from: cbRedditData, format: nil) as? [String: Any])
        let cbRedditPayloads = try #require(cbRedditPlist["PayloadContent"] as? [[String: Any]])
        #expect(cbRedditPayloads.count == 2)
        let onDemand = try #require(cbRedditPayloads[0]["OnDemandRules"] as? [[String: Any]])
        #expect(onDemand.first?["Action"] as? String == "EvaluateConnection")
        let splitSettings = try #require(cbRedditPayloads[1]["DNSSettings"] as? [String: Any])
        let splitDomains = try #require(splitSettings["SupplementalMatchDomains"] as? [String])
        #expect(splitDomains.contains("reddit.com"))
        #expect(splitDomains.contains("youtube.com"))
        #expect(!splitDomains.contains("redgifs.com"))

        // syncProfile preserves UUIDs for identical provider + youtubeMode, and regenerates when youtubeMode changes
        let u1 = try #require(try generator.syncProfile(enabled: true, provider: .cleanBrowsingFamily, youtubeMode: .unrestricted, in: tempDir))
        let d1 = try Data(contentsOf: u1)
        let u2 = try #require(try generator.syncProfile(enabled: true, provider: .cleanBrowsingFamily, youtubeMode: .unrestricted, in: tempDir))
        let d2 = try Data(contentsOf: u2)
        #expect(d1 == d2)

        let u3 = try #require(try generator.syncProfile(enabled: true, provider: .cleanBrowsingFamily, youtubeMode: .strict, in: tempDir))
        let d3 = try Data(contentsOf: u3)
        #expect(d3 != d1)
    }

    @Test("syncProfile preserves UUIDs for identical provider and removes file when disabled")
    func syncProfileLifecycle() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-mc-\(UUID().uuidString.prefix(8))", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let generator = MobileConfigGenerator()
        let url1 = try #require(
            try generator.syncProfile(enabled: true, provider: .cloudflareFamily, in: tempDir)
        )
        let data1 = try Data(contentsOf: url1)

        let url2 = try #require(
            try generator.syncProfile(enabled: true, provider: .cloudflareFamily, in: tempDir)
        )
        let data2 = try Data(contentsOf: url2)
        #expect(data1 == data2)

        let removed = try generator.syncProfile(enabled: false, provider: .cloudflareFamily, in: tempDir)
        #expect(removed == nil)
        #expect(!FileManager.default.fileExists(atPath: url1.path))
    }

    @Test("Embeds com.apple.profileRemovalPassword when removalPasscode is supplied and builds Browser MCX .mobileconfig")
    func passwordProtectedAndBrowserProfiles() throws {
        let generator = MobileConfigGenerator()
        let removalCode = ProfilePasscodeGenerator.generate()
        #expect(removalCode.hasPrefix("CG-"))
        #expect(removalCode.count == 22)

        // DNS profile with removal password
        let dnsData = try generator.generateProfileData(
            for: .cleanBrowsingFamily,
            removalPasscode: removalCode
        )
        let dnsPlist = try #require(
            PropertyListSerialization.propertyList(from: dnsData, format: nil) as? [String: Any]
        )
        #expect(dnsPlist["HasRemovalPasscode"] as? Bool == true)
        #expect(dnsPlist["PayloadRemovalDisallowed"] as? Bool == true)
        let dnsPayloads = try #require(dnsPlist["PayloadContent"] as? [[String: Any]])
        #expect(dnsPayloads.count == 3)
        let removalPayload = try #require(dnsPayloads.first { ($0["PayloadType"] as? String) == "com.apple.profileRemovalPassword" })
        #expect(removalPayload["RemovalPassword"] as? String == removalCode)

        // Browser MCX profile for Chrome, Edge, and Brave with removal password
        var config = PolicyConfiguration.recommendedHardened
        config.webFilter.blockedDomains = ["example.org"]
        let browserData = try generator.generateBrowserProfileData(
            for: config,
            removalPasscode: removalCode
        )
        let browserPlist = try #require(
            PropertyListSerialization.propertyList(from: browserData, format: nil) as? [String: Any]
        )
        #expect(browserPlist["PayloadIdentifier"] as? String == MobileConfigProfileKind.browsers.profileIdentifier)
        #expect(browserPlist["HasRemovalPasscode"] as? Bool == true)

        let browserPayloads = try #require(browserPlist["PayloadContent"] as? [[String: Any]])
        let mcxPayload = try #require(browserPayloads.first { ($0["PayloadType"] as? String) == "com.apple.ManagedClient.preferences" })
        let mcxContent = try #require(mcxPayload["PayloadContent"] as? [String: Any])
        #expect(mcxContent["com.google.Chrome"] != nil)
        #expect(mcxContent["com.microsoft.Edge"] != nil)
        #expect(mcxContent["com.brave.Browser"] != nil)

        // Hybrid Split Pattern: static structural locks live in .mobileconfig while dynamic arrays stay out to avoid cfprefsd conflicts.
        let chromeMCXDict = try #require(mcxContent["com.google.Chrome"] as? [String: Any])
        let chromeForced = try #require(chromeMCXDict["Forced"] as? [[String: Any]])
        let chromeSettings = try #require(chromeForced.first?["mcx_preference_settings"] as? [String: Any])
        #expect(chromeSettings["IncognitoModeAvailability"] as? Int == 1)
        #expect(chromeSettings["DeveloperToolsAvailability"] as? Int == 2)
        #expect(chromeSettings["ForceGoogleSafeSearch"] as? Bool == true)
        #expect(chromeSettings["URLBlocklist"] == nil)
        #expect(chromeSettings["URLAllowlist"] == nil)
        #expect(chromeSettings["ExtensionInstallForcelist"] == nil)

        let browserRemoval = try #require(browserPayloads.first { ($0["PayloadType"] as? String) == "com.apple.profileRemovalPassword" })
        #expect(browserRemoval["RemovalPassword"] as? String == removalCode)
    }

    @Test("SystemProfileInspector parses _computerlevel ProfileIdentifier array and Hybrid Split writes dynamic Chromium plists cleanly alongside MCX profile")
    func installedProfileInspectionAndCoordinatorCoordination() async throws {
        let samplePlist: [String: Any] = [
            "_computerlevel": [
                ["ProfileIdentifier": MobileConfigProfileKind.dns.profileIdentifier],
                ["ProfileIdentifier": MobileConfigProfileKind.browsers.profileIdentifier],
            ],
        ]
        let parsed = SystemProfileInspector.parseIdentifiers(from: samplePlist)
        #expect(parsed == [
            MobileConfigProfileKind.dns.profileIdentifier,
            MobileConfigProfileKind.browsers.profileIdentifier,
        ])

        struct StubInspector: InstalledProfileChecking {
            let ids: Set<String>
            func installedProfileIdentifiers() -> Set<String> { ids }
        }

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-mc-coord-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let runner = MockCommandRunner()
        runner.stubbedHandler = { _, args in
            if args == ["-listallnetworkservices"] {
                return CommandResult(exitCode: 0, stdout: "Wi-Fi\n")
            }
            return CommandResult(exitCode: 0)
        }

        let coordinator = EnforcementCoordinator(
            environment: env,
            runner: runner,
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: StubInspector(ids: [MobileConfigProfileKind.browsers.profileIdentifier]),
            processController: MockProcessController(),
            writeFirefoxIfMissingBundle: true
        )

        var config = PolicyConfiguration.recommendedHardened
        config.webFilter.hostsProtectionEnabled = false
        config.webFilter.blockedDomains = ["live-blocked.example"]
        config.webFilter.allowedWebPatterns = ["docs.swift.org"]
        _ = await coordinator.reconcile(with: config, uninstallAuthorized: false)

        // With browser MCX profile installed, dynamic rules write directly into Managed Preferences without colliding keys,
        // and cfprefsd receives -HUP so live updates apply without regenerating the .mobileconfig.
        let edgePlistURL = env.managedPreferencesDirectory.appendingPathComponent("com.microsoft.Edge.plist")
        #expect(FileManager.default.fileExists(atPath: edgePlistURL.path))
        let edgePlistData = try Data(contentsOf: edgePlistURL)
        let edgePlist = try #require(PropertyListSerialization.propertyList(from: edgePlistData, format: nil) as? [String: Any])
        #expect((edgePlist["URLBlocklist"] as? [String])?.contains("live-blocked.example") == true)
        #expect((edgePlist["URLAllowlist"] as? [String]) == ["docs.swift.org"])
        #expect(edgePlist["ExtensionInstallForcelist"] != nil)
        #expect(edgePlist["InPrivateModeAvailability"] == nil)
        #expect(edgePlist["DeveloperToolsAvailability"] == nil)
        #expect(edgePlist["ForceGoogleSafeSearch"] == nil)
        #expect(runner.recordedInvocations.contains { $0.executable == "/usr/bin/killall" && $0.arguments == ["-HUP", "cfprefsd"] } == env.requiresRootForSystemPaths)

        #expect(FileManager.default.fileExists(atPath: env.firefoxPoliciesURL.path))
        #expect(FileManager.default.fileExists(atPath: env.mobileConfigDirectory.appendingPathComponent(MobileConfigGenerator.browserFileName).path))
    }

    @Test("Blocking iCloud Private Relay canaries writes mask.icloud.com and mask-h2.icloud.com to hosts when Safari is allowed")
    func privateRelayCanaryBlockingInHosts() async throws {
        struct EmptyInspector: InstalledProfileChecking {
            func installedProfileIdentifiers() -> Set<String> { [] }
        }

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-relay-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let coordinator = EnforcementCoordinator(
            environment: env,
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: EmptyInspector(),
            processController: MockProcessController()
        )

        var config = PolicyConfiguration.default
        config.browserHardening.allowSafari = true
        config.browserHardening.blockICloudPrivateRelay = true
        let report = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(report.hostsProtectionActive == true)

        let hostsText = try String(contentsOf: env.hostsURL, encoding: .utf8)
        #expect(hostsText.contains("0.0.0.0 mask.icloud.com"))
        #expect(hostsText.contains(":: mask-h2.icloud.com"))

        // Disabling removes the canary entries cleanly
        config.browserHardening.blockICloudPrivateRelay = false
        let clearedReport = await coordinator.reconcile(with: config, uninstallAuthorized: false)
        #expect(clearedReport.hostsProtectionActive == false)
        let clearedHosts = try String(contentsOf: env.hostsURL, encoding: .utf8)
        #expect(!clearedHosts.contains("mask.icloud.com"))
    }

    @Test("Service Management MDM profile generates valid com.apple.servicemanagement rules while keeping manual DNS profile unsupervised-compatible")
    func serviceManagementMDMProfileSeparation() throws {
        let generator = MobileConfigGenerator()

        // Manual DNS profile must NOT embed MDM-only com.apple.servicemanagement (which macOS rejects on manual installs)
        let dnsData = try generator.generateProfileData(for: .cleanBrowsingFamily)
        let dnsPlist = try #require(PropertyListSerialization.propertyList(from: dnsData, format: nil) as? [String: Any])
        let dnsPayloads = try #require(dnsPlist["PayloadContent"] as? [[String: Any]])
        #expect(!dnsPayloads.contains { ($0["PayloadType"] as? String) == "com.apple.servicemanagement" })

        // Separate MDM profile contains BundleIdentifierPrefix + LabelPrefix rules locking Login Items & Extensions
        let mdmData = try generator.generateServiceManagementMDMProfileData(removalPasscode: "CG-MDM-9999")
        let mdmPlist = try #require(PropertyListSerialization.propertyList(from: mdmData, format: nil) as? [String: Any])
        #expect(mdmPlist["PayloadIdentifier"] as? String == MobileConfigGenerator.serviceManagementRootIdentifier)
        #expect(mdmPlist["HasRemovalPasscode"] as? Bool == true)
        let mdmPayloads = try #require(mdmPlist["PayloadContent"] as? [[String: Any]])
        let smPayload = try #require(mdmPayloads.first { ($0["PayloadType"] as? String) == "com.apple.servicemanagement" })
        let rules = try #require(smPayload["Rules"] as? [[String: Any]])
        #expect(rules.contains { ($0["RuleType"] as? String) == "BundleIdentifierPrefix" && ($0["RuleValue"] as? String) == "com.blockerlab.coreguard" })
        #expect(rules.contains { ($0["RuleType"] as? String) == "LabelPrefix" && ($0["RuleValue"] as? String) == "com.blockerlab.coreguard" })
    }
}

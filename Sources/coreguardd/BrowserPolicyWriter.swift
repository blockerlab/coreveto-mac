import CorePolicy
import Darwin
import Foundation

/// Writes native enterprise browser policy files for Chrome, Edge, Brave, and Firefox.
public struct BrowserPolicyWriter: Sendable {
    public struct ChromiumBrowserTarget: Sendable {
        public let domainIdentifier: String
        public let plistFileName: String
        public let incognitoPolicyKey: String
        public let isEdge: Bool
        public var isBrave: Bool { domainIdentifier == "com.brave.Browser" }
    }

    private struct ExtensionMapping: Sendable {
        let chromiumID: String?
        let edgeID: String?
        let edgeUsesChromeStore: Bool
        let firefoxID: String?
        let firefoxInstallURL: String?

        init(
            chromiumID: String?,
            edgeID: String?,
            edgeUsesChromeStore: Bool = false,
            firefoxID: String?,
            firefoxInstallURL: String?
        ) {
            self.chromiumID = chromiumID
            self.edgeID = edgeID
            self.edgeUsesChromeStore = edgeUsesChromeStore
            self.firefoxID = firefoxID
            self.firefoxInstallURL = firefoxInstallURL
        }
    }

    public static let chromiumTargets: [ChromiumBrowserTarget] = [
        ChromiumBrowserTarget(
            domainIdentifier: "com.google.Chrome",
            plistFileName: "com.google.Chrome.plist",
            incognitoPolicyKey: "IncognitoModeAvailability",
            isEdge: false
        ),
        ChromiumBrowserTarget(
            domainIdentifier: "com.microsoft.Edge",
            plistFileName: "com.microsoft.Edge.plist",
            incognitoPolicyKey: "InPrivateModeAvailability",
            isEdge: true
        ),
        ChromiumBrowserTarget(
            domainIdentifier: "com.brave.Browser",
            plistFileName: "com.brave.Browser.plist",
            incognitoPolicyKey: "IncognitoModeAvailability",
            isEdge: false
        ),
    ]

    private static let knownExtensions: [String: ExtensionMapping] = [
        "coreveto": ExtensionMapping(
            chromiumID: BrowserExtensionParser.coreVetoChromeExtensionID,
            edgeID: BrowserExtensionParser.coreVetoEdgeExtensionID,
            firefoxID: BrowserExtensionParser.coreVetoFirefoxExtensionID,
            firefoxInstallURL: "https://addons.mozilla.org/firefox/downloads/latest/coreveto/latest.xpi"
        ),
        "coreveto companion": ExtensionMapping(
            chromiumID: BrowserExtensionParser.coreVetoChromeExtensionID,
            edgeID: BrowserExtensionParser.coreVetoEdgeExtensionID,
            firefoxID: BrowserExtensionParser.coreVetoFirefoxExtensionID,
            firefoxInstallURL: "https://addons.mozilla.org/firefox/downloads/latest/coreveto/latest.xpi"
        ),
        "ublock origin": ExtensionMapping(
            chromiumID: "cjpalhdlnbpafiamejdnhcphjbkeiagm",
            edgeID: "odfafepnkmbhccpbejgmiehpchacaeak",
            firefoxID: "uBlock0@raymondhill.net",
            firefoxInstallURL: "https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi"
        ),
        "ublock origin lite": ExtensionMapping(
            chromiumID: "ddkjiahejlhfcafbddmgiahcphecmpfh",
            edgeID: "cimighlppcgcoapaliogpjjdehbnofhn",
            // uBlock Origin Lite was withdrawn from Mozilla AMO; Firefox runs full uBlock Origin.
            firefoxID: "uBlock0@raymondhill.net",
            firefoxInstallURL: "https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi"
        ),
        "plucky lite": ExtensionMapping(
            chromiumID: nil,
            edgeID: "mbiehjpcjnckjbpegnahbjgeddpmeigj",
            firefoxID: nil,
            firefoxInstallURL: nil
        ),
        "plucky": ExtensionMapping(
            chromiumID: nil,
            edgeID: "mbiehjpcjnckjbpegnahbjgeddpmeigj",
            firefoxID: nil,
            firefoxInstallURL: nil
        ),
        "adguard adblocker": ExtensionMapping(
            chromiumID: "bgnkhhnnamicmpeenaelnjfhikgbkllg",
            edgeID: "pdffkfellgipmhklpdmokmckkkfcopbh",
            firefoxID: "adguardadblocker@adguard.com",
            firefoxInstallURL: "https://addons.mozilla.org/firefox/downloads/latest/adguard-adblocker/latest.xpi"
        ),
        "adguard": ExtensionMapping(
            chromiumID: "bgnkhhnnamicmpeenaelnjfhikgbkllg",
            edgeID: "pdffkfellgipmhklpdmokmckkkfcopbh",
            firefoxID: "adguardadblocker@adguard.com",
            firefoxInstallURL: "https://addons.mozilla.org/firefox/downloads/latest/adguard-adblocker/latest.xpi"
        ),
        "blocksite": ExtensionMapping(
            chromiumID: "eiimnmioipafcokbfikbljfdeojpcgbh",
            edgeID: "eiimnmioipafcokbfikbljfdeojpcgbh",
            edgeUsesChromeStore: true,
            firefoxID: nil,
            firefoxInstallURL: nil
        ),
        "blocksi": ExtensionMapping(
            chromiumID: "celjchjgliegnlalhjegfcaacphgdkij",
            edgeID: "celjchjgliegnlalhjegfcaacphgdkij",
            edgeUsesChromeStore: true,
            firefoxID: nil,
            firefoxInstallURL: nil
        ),
        "blocksi ai web filter": ExtensionMapping(
            chromiumID: "celjchjgliegnlalhjegfcaacphgdkij",
            edgeID: "celjchjgliegnlalhjegfcaacphgdkij",
            edgeUsesChromeStore: true,
            firefoxID: nil,
            firefoxInstallURL: nil
        ),
    ]

    /// Separates static structural locks (placed in `.mobileconfig` when installed) from live dynamic rules
    /// (written to `/Library/Managed Preferences/` so `cfprefsd` merges both without key conflict).
    public enum ChromiumPolicyScope: Equatable, Sendable {
        case staticStructuralLocks
        case dynamicLiveRules
        case all
    }

    public static func managedOutputFileURLs(in env: EnforcementEnvironment) -> [URL] {
        chromiumTargets.map {
            env.managedPreferencesDirectory.appendingPathComponent($0.plistFileName, isDirectory: false)
        } + [env.firefoxPoliciesURL]
    }

    private let runner: any CommandExecuting
    private let fileFlags: any FileFlagControlling
    private let notifyPreferencesDaemon: Bool

    public init(
        runner: any CommandExecuting = ProcessCommandRunner(),
        fileFlags: any FileFlagControlling = DarwinFileFlagController(),
        notifyPreferencesDaemon: Bool = false
    ) {
        self.runner = runner
        self.fileFlags = fileFlags
        self.notifyPreferencesDaemon = notifyPreferencesDaemon
    }

    /// Returns domain-keyed enterprise policy dictionaries shared across Managed Preferences plists
    /// and `.mobileconfig` `com.apple.ManagedClient.preferences` payloads.
    public func chromiumPolicyPayloads(
        for config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        scope: ChromiumPolicyScope = .all
    ) -> [(domain: String, settings: [String: Any])] {
        Self.chromiumTargets.map { target in
            (
                target.domainIdentifier,
                buildChromiumPolicyDictionary(
                    target: target,
                    config: config,
                    remoteBundle: remoteBundle,
                    scope: scope
                )
            )
        }
    }

    /// Synchronizes managed policies for Chrome, Edge, Brave, and Firefox from `config`.
    /// When `coreguard-browsers.mobileconfig` is installed, pass `chromiumScope: .dynamicLiveRules`
    /// so static structural keys stay locked by `.mobileconfig` while live blocklists/allowlists
    /// hot-reload in `/Library/Managed Preferences/` via `cfprefsd` without key overlap.
    public func sync(
        config: PolicyConfiguration,
        in env: EnforcementEnvironment,
        remoteBundle: RemoteBlocklistBundle = .empty,
        writeFirefoxIfMissingBundle: Bool = false,
        chromiumScope: ChromiumPolicyScope = .all,
        lockImmutable: Bool = false
    ) throws {
        let managed = config.browserHardening.managedBrowsersEnabled
        let lockProxyDirect = config.shields.blockVPNAndProxyAppsWhenLocked || config.browserHardening.lockBrowserProxyDirect
        let structuralDNSOrProxyActive = config.dns.enforcementEnabled
            || config.dns.blockQUICAndDoHBypassIPs
            || lockProxyDirect
        let shouldEnforceChromium = managed || structuralDNSOrProxyActive
        let shouldEnforceFirefox = managed || structuralDNSOrProxyActive

        try SafeFileOps.ensureDirectoryNoFollow(path: env.managedPreferencesDirectory.path, mode: 0o755)

        let activeCompanionIDs = Self.companionExtensionIDs(for: config)
        let writePerExtensionDomains = shouldEnforceChromium && (chromiumScope == .all || chromiumScope == .dynamicLiveRules)
        let sharedCompanionPayload: [String: Any]? = (writePerExtensionDomains && !activeCompanionIDs.isEmpty)
            ? Self.buildCompanionManagedPolicy(for: config, remoteBundle: remoteBundle)
            : nil
        let sharedCompanionData: Data? = try sharedCompanionPayload.map {
            try PropertyListSerialization.data(fromPropertyList: $0, format: .xml, options: 0)
        }

        var anyChromiumChanged = false
        for target in Self.chromiumTargets {
            let plistURL = env.managedPreferencesDirectory.appendingPathComponent(target.plistFileName, isDirectory: false)
            if shouldEnforceChromium {
                let dict = buildChromiumPolicyDictionary(
                    target: target,
                    config: config,
                    remoteBundle: remoteBundle,
                    scope: chromiumScope,
                    precomputedCompanionPayload: sharedCompanionPayload
                )
                if dict.isEmpty {
                    if FileManager.default.fileExists(atPath: plistURL.path) {
                        try? fileFlags.setSystemImmutable(false, at: plistURL)
                        if try removeIfExists(plistURL) {
                            anyChromiumChanged = true
                        }
                    }
                } else {
                    let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
                    if try writeIfChanged(data: data, to: plistURL, permissions: 0o644, unlockImmutable: true) {
                        anyChromiumChanged = true
                    }
                    if lockImmutable {
                        try? fileFlags.setSystemImmutable(true, at: plistURL)
                    } else {
                        try? fileFlags.setSystemImmutable(false, at: plistURL)
                    }
                }
            } else {
                if FileManager.default.fileExists(atPath: plistURL.path) {
                    try? fileFlags.setSystemImmutable(false, at: plistURL)
                    if try removeIfExists(plistURL) {
                        anyChromiumChanged = true
                    }
                }
            }

            // macOS Chromium/Edge/Brave read `chrome.storage.managed` from dedicated
            // `<bundleID>.extensions.<extensionID>.plist` domains with flat root keys.
            let extDomainPrefix = "\(target.domainIdentifier).extensions."
            let keepIDs = (writePerExtensionDomains && sharedCompanionData != nil) ? Set(activeCompanionIDs) : []
            if let data = sharedCompanionData {
                for extID in activeCompanionIDs {
                    let extPlistURL = env.managedPreferencesDirectory
                        .appendingPathComponent("\(extDomainPrefix)\(extID).plist", isDirectory: false)
                    if try writeIfChanged(data: data, to: extPlistURL, permissions: 0o644, unlockImmutable: true) {
                        anyChromiumChanged = true
                    }
                    if lockImmutable {
                        try? fileFlags.setSystemImmutable(true, at: extPlistURL)
                    } else {
                        try? fileFlags.setSystemImmutable(false, at: extPlistURL)
                    }
                }
            }
            if let entries = try? FileManager.default.contentsOfDirectory(atPath: env.managedPreferencesDirectory.path) {
                for name in entries where name.hasPrefix(extDomainPrefix) && name.hasSuffix(".plist") {
                    let start = name.index(name.startIndex, offsetBy: extDomainPrefix.count)
                    let end = name.index(name.endIndex, offsetBy: -".plist".count)
                    let foundID = String(name[start..<end])
                    guard !keepIDs.contains(foundID) else { continue }
                    let staleURL = env.managedPreferencesDirectory.appendingPathComponent(name, isDirectory: false)
                    try? fileFlags.setSystemImmutable(false, at: staleURL)
                    if (try? removeIfExists(staleURL)) == true {
                        anyChromiumChanged = true
                    }
                }
            }
        }
        if anyChromiumChanged && (notifyPreferencesDaemon || env.requiresRootForSystemPaths) {
            _ = try? runner.run(executable: "/usr/bin/killall", arguments: ["-HUP", "cfprefsd"])
        }

        let distributionDir = env.firefoxPoliciesURL.deletingLastPathComponent()
        let firefoxBundleExists = FileManager.default.fileExists(atPath: env.firefoxAppBundleURL.path)
        if shouldEnforceFirefox && (firefoxBundleExists || writeFirefoxIfMissingBundle) {
            let policiesObject = buildFirefoxPoliciesJSON(config: config, remoteBundle: remoteBundle)
            let policiesMap = (policiesObject["policies"] as? [String: Any]) ?? [:]
            if policiesMap.isEmpty {
                try? fileFlags.setSystemImmutable(false, at: distributionDir)
                try? fileFlags.setSystemImmutable(false, at: env.firefoxPoliciesURL)
                _ = try? removeIfExists(env.firefoxPoliciesURL)
            } else {
                let data = try JSONSerialization.data(
                    withJSONObject: policiesObject,
                    options: [.prettyPrinted, .sortedKeys]
                )
                try? fileFlags.setSystemImmutable(false, at: distributionDir)
                try SafeFileOps.ensureDirectoryNoFollow(path: distributionDir.path, mode: 0o755)
                try writeIfChanged(data: data, to: env.firefoxPoliciesURL, permissions: 0o644, unlockImmutable: true)
                if lockImmutable {
                    try? fileFlags.setSystemImmutable(true, at: env.firefoxPoliciesURL)
                    try? fileFlags.setSystemImmutable(true, at: distributionDir)
                } else {
                    try? fileFlags.setSystemImmutable(false, at: env.firefoxPoliciesURL)
                    try? fileFlags.setSystemImmutable(false, at: distributionDir)
                }
            }
        } else {
            try? fileFlags.setSystemImmutable(false, at: distributionDir)
            try? fileFlags.setSystemImmutable(false, at: env.firefoxPoliciesURL)
            if FileManager.default.fileExists(atPath: env.firefoxPoliciesURL.path) {
                try removeIfExists(env.firefoxPoliciesURL)
            }
        }

        // Write WebExtensions Native Messaging host manifests (`com.blockerlab.coreguard.json`)
        let shouldWriteNativeHosts = Self.shouldProvisionBuiltInCoreVetoPolicy(for: config)
            || !config.browserHardening.companionExtensionID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        for target in env.nativeMessagingManifestTargets {
            let dir = target.url.deletingLastPathComponent()
            if shouldWriteNativeHosts {
                let manifestObj = Self.buildNativeMessagingManifestJSON(
                    isFirefox: target.isFirefox,
                    hostBinaryPath: CoreGuardPaths.nativeHostBinaryPath,
                    config: config
                )
                let data = try JSONSerialization.data(
                    withJSONObject: manifestObj,
                    options: [.prettyPrinted, .sortedKeys]
                )
                try SafeFileOps.ensureDirectoryNoFollow(path: dir.path, mode: 0o755)
                try writeIfChanged(data: data, to: target.url, permissions: 0o644, unlockImmutable: true)
            } else if FileManager.default.fileExists(atPath: target.url.path) {
                _ = try? removeIfExists(target.url)
            }
        }
    }

    /// Builds a Chromium or Firefox Native Messaging host manifest pinning CoreVeto extension IDs.
    public static func buildNativeMessagingManifestJSON(
        isFirefox: Bool,
        hostBinaryPath: String,
        config: PolicyConfiguration
    ) -> [String: Any] {
        var obj: [String: Any] = [
            "name": CoreGuardPaths.nativeHostName,
            "description": "CoreVeto / CoreGuard Native Messaging Host",
            "path": hostBinaryPath,
            "type": "stdio",
        ]
        let customID = config.browserHardening.companionExtensionID.trimmingCharacters(in: .whitespacesAndNewlines)
        if isFirefox {
            var allowed = Set<String>([BrowserExtensionParser.coreVetoFirefoxExtensionID])
            if !customID.isEmpty && customID.contains("@") {
                allowed.insert(customID)
            }
            obj["allowed_extensions"] = allowed.sorted()
        } else {
            var origins = Set<String>([
                "chrome-extension://\(BrowserExtensionParser.coreVetoChromeExtensionID)/",
                "chrome-extension://\(BrowserExtensionParser.coreVetoEdgeExtensionID)/",
            ])
            if BrowserExtensionParser.isValidChromiumExtensionID(customID.lowercased()) {
                origins.insert("chrome-extension://\(customID.lowercased())/")
            }
            obj["allowed_origins"] = origins.sorted()
        }
        return obj
    }

    /// Removes all browser policy files managed by CoreGuard.
    public func teardown(in env: EnforcementEnvironment) throws {
        var anyChromiumRemoved = false
        for target in Self.chromiumTargets {
            let plistURL = env.managedPreferencesDirectory.appendingPathComponent(target.plistFileName, isDirectory: false)
            try? fileFlags.setSystemImmutable(false, at: plistURL)
            if try removeIfExists(plistURL) {
                anyChromiumRemoved = true
            }
            let extDomainPrefix = "\(target.domainIdentifier).extensions."
            if let entries = try? FileManager.default.contentsOfDirectory(atPath: env.managedPreferencesDirectory.path) {
                for name in entries where name.hasPrefix(extDomainPrefix) && name.hasSuffix(".plist") {
                    let extPlistURL = env.managedPreferencesDirectory.appendingPathComponent(name, isDirectory: false)
                    try? fileFlags.setSystemImmutable(false, at: extPlistURL)
                    if try removeIfExists(extPlistURL) {
                        anyChromiumRemoved = true
                    }
                }
            }
        }
        if anyChromiumRemoved && (notifyPreferencesDaemon || env.requiresRootForSystemPaths) {
            _ = try? runner.run(executable: "/usr/bin/killall", arguments: ["-HUP", "cfprefsd"])
        }
        let distributionDir = env.firefoxPoliciesURL.deletingLastPathComponent()
        try? fileFlags.setSystemImmutable(false, at: distributionDir)
        try? fileFlags.setSystemImmutable(false, at: env.firefoxPoliciesURL)
        try removeIfExists(env.firefoxPoliciesURL)
        for target in env.nativeMessagingManifestTargets {
            try? fileFlags.setSystemImmutable(false, at: target.url)
            _ = try? removeIfExists(target.url)
        }
    }

    private func buildChromiumPolicyDictionary(
        target: ChromiumBrowserTarget,
        config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        scope: ChromiumPolicyScope = .all,
        precomputedCompanionPayload: [String: Any]? = nil
    ) -> [String: Any] {
        var policy: [String: Any] = [:]
        let managed = config.browserHardening.managedBrowsersEnabled

        if scope == .staticStructuralLocks || scope == .all {
            if config.dns.blockQUICAndDoHBypassIPs || config.dns.enforcementEnabled {
                let quicOptOutEffective = config.dns.allowQUICCompatibilityOptOut && !config.dns.isEmergencyLockdownActive
                if !quicOptOutEffective {
                    policy["QuicAllowed"] = false
                }
                policy["EncryptedClientHelloEnabled"] = false
            }
            if config.dns.enforcementEnabled && config.browserHardening.browserDoHMode != .unlocked {
                policy["BuiltInDnsClientEnabled"] = false
            }
            let lockProxyDirect = config.shields.blockVPNAndProxyAppsWhenLocked || config.browserHardening.lockBrowserProxyDirect
            if managed || config.dns.enforcementEnabled || lockProxyDirect {
                policy["ProxyMode"] = lockProxyDirect ? "direct" : "system"
            }
            if config.dns.enforcementEnabled {
                switch config.browserHardening.browserDoHMode {
                case .localProxy:
                    policy["DnsOverHttpsMode"] = "off"
                case .directProvider:
                    policy["DnsOverHttpsMode"] = "secure"
                    policy["DnsOverHttpsTemplates"] = config.dns.provider.serverURL
                case .unlocked:
                    break
                }
            }
            if target.isBrave && (managed || config.shields.blockVPNAndProxyAppsWhenLocked) {
                policy["TorDisabled"] = true
                policy["BraveVPNDisabled"] = 1
                policy["BraveAIChatEnabled"] = false
            }

            if managed {
                if config.browserHardening.disableIncognito {
                    policy[target.incognitoPolicyKey] = 1
                }
                if config.browserHardening.disableHistoryDeletion {
                    policy["AllowDeletingBrowserHistory"] = false
                }
                if config.browserHardening.disableGuestAndProfileCreation {
                    policy["BrowserGuestModeEnabled"] = false
                    policy["BrowserAddPersonEnabled"] = false
                }
                if config.browserHardening.disableDeveloperTools {
                    policy["DeveloperToolsAvailability"] = 2
                }
                if config.browserHardening.disableDeveloperTools || config.browserHardening.blockInternalBrowserEscapeRoutes {
                    policy["RemoteDebuggingAllowed"] = false
                }
                if config.browserHardening.textOnlyNoImagesMode {
                    policy["DefaultImagesSetting"] = 2
                }
                if config.browserHardening.blockUnapprovedExtensions {
                    policy["ExtensionDeveloperModeSettings"] = 1
                    policy["BlockExternalExtensions"] = true
                }
                if config.browserHardening.blockInstallerDownloads {
                    policy["DownloadRestrictions"] = 1
                }
                if target.isEdge && config.browserHardening.blockInternalBrowserEscapeRoutes {
                    policy["HubsSidebarEnabled"] = false
                }
                if config.webFilter.safeSearchEnforced {
                    policy["ForceGoogleSafeSearch"] = true
                    if target.isEdge {
                        policy["ForceBingSafeSearch"] = 2
                    }
                }
                if config.browserHardening.youtubeMode == .strict || config.browserHardening.strictYouTubeRestrict {
                    policy["ForceYouTubeRestrict"] = 2
                } else if config.browserHardening.youtubeMode == .moderate {
                    policy["ForceYouTubeRestrict"] = 1
                }
            }
        }

        if managed && (scope == .dynamicLiveRules || scope == .all) {
            if config.browserHardening.textOnlyNoImagesMode {
                let allowMediaHosts = config.browserHardening.mediaRules
                    .filter { $0.isActive(at: Date()) && $0.action == .allowMedia && $0.hostPattern != "*" }
                    .map(\.hostPattern)
                let combinedAllowedHosts = config.dns.allowedDomains.union(allowMediaHosts)
                if !combinedAllowedHosts.isEmpty {
                    policy["ImagesAllowedForUrls"] = combinedAllowedHosts.sorted().map { "https://\($0)" }
                }
            }

            let forceList = resolveChromiumForceList(
                extensions: config.browserHardening.forceExtensions,
                target: target
            )
            if !forceList.isEmpty {
                policy["ExtensionInstallForcelist"] = forceList
            }

            let companionIDs = Self.companionExtensionIDs(for: config)
            if !companionIDs.isEmpty {
                let companionPayload = precomputedCompanionPayload
                    ?? Self.buildCompanionManagedPolicy(for: config, remoteBundle: remoteBundle)
                let extensionsMap = Dictionary(uniqueKeysWithValues: companionIDs.map { ($0, companionPayload) })
                policy["3rdparty"] = [
                    "extensions": extensionsMap,
                ]
            }

            if config.browserHardening.blockUnapprovedExtensions {
                policy["ExtensionInstallBlocklist"] = ["*"]
                var allowedIDs = forceList.compactMap { entry -> String? in
                    let id = entry.split(separator: ";", maxSplits: 1).first.map(String.init) ?? ""
                    return BrowserExtensionParser.isValidChromiumExtensionID(id) ? id : nil
                }
                allowedIDs.append(contentsOf: companionIDs)
                if !allowedIDs.isEmpty {
                    policy["ExtensionInstallAllowlist"] = Array(Set(allowedIDs)).sorted()
                }
            }

            let urlBlocks = buildChromiumURLBlocklist(config: config, remoteBundle: remoteBundle)
            if !urlBlocks.isEmpty {
                policy["URLBlocklist"] = Array(urlBlocks.prefix(1_000))
            }

            let urlAllows = config.webFilter.allowedWebPatterns.sorted()
            if !urlAllows.isEmpty {
                policy["URLAllowlist"] = Array(urlAllows.prefix(1_000))
            }
        }

        return policy
    }

    private func appendUnique(_ items: [String], into result: inout [String], seen: inout Set<String>, limit: Int = 1_000) {
        for item in items {
            guard result.count < limit else { break }
            if seen.insert(item).inserted {
                result.append(item)
            }
        }
    }

    /// Blocks known shared-host and third-party public DoH endpoints in browser `URLBlocklist` / `WebsiteFilter.Block`
    /// whenever DNS enforcement is active. Chromium `DnsOverHttpsTemplates` and Firefox `DNSOverHTTPS` run in the
    /// native DNS resolver below tab/navigation URL filters, and user dashboards live on separate domains
    /// (`my.cleanbrowsing.org`, `my.nextdns.io`, `controld.com`), so blocking whole shared DoH hosts prevents custom or
    /// paid profile-ID path bypasses (`doh.cleanbrowsing.org/doh/<custom-id>/`) without breaking DNS resolution or dashboards.
    public static func sharedHostDoHBypassURLPatterns(for config: PolicyConfiguration) -> [String] {
        guard config.dns.enforcementEnabled else {
            return []
        }

        return [
            "cloudflare-dns.com",
            "dns-unfiltered.adguard-dns.com",
            "dns.adguard.com",
            "dns.google",
            "dns.nextdns.io",
            "dns.quad9.net",
            "doh.cleanbrowsing.org",
            "freedns.controld.com",
        ]
    }

    static func canReclaimPureHostsDomains(for config: PolicyConfiguration) -> Bool {
        let browserInternalDoHBypassesHosts = config.dns.enforcementEnabled && config.browserHardening.browserDoHMode != .localProxy
        return config.webFilter.hostsProtectionEnabled && !browserInternalDoHBypassesHosts
    }

    private static func isPureHostCoveredByHosts(
        _ entry: String,
        exceptionHosts: Set<String>
    ) -> Bool {
        let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty,
              !trimmed.contains("*"),
              !trimmed.contains("/"),
              !trimmed.contains(":"),
              !trimmed.contains("?"),
              trimmed.contains(".")
        else {
            return false
        }
        if exceptionHosts.contains(trimmed) {
            return false
        }
        if exceptionHosts.contains(where: { $0.hasSuffix(".\(trimmed)") || trimmed.hasSuffix(".\($0)") }) {
            return false
        }
        return true
    }

    private static func shouldProvisionBuiltInCoreVetoPolicy(for config: PolicyConfiguration) -> Bool {
        if !config.browserHardening.distractionRemovalPresets.isEmpty
            || !config.browserHardening.mediaRules.isEmpty
            || !config.accountability.commitmentNote.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        {
            return true
        }
        let triggers: Set<String> = [
            "coreveto",
            "coreveto companion",
            BrowserExtensionParser.coreVetoChromeExtensionID,
            BrowserExtensionParser.coreVetoEdgeExtensionID,
            BrowserExtensionParser.coreVetoFirefoxExtensionID,
        ]
        return config.browserHardening.forceExtensions.contains {
            triggers.contains($0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
        }
    }

    /// Returns sorted valid Chromium extension IDs receiving managed `chrome.storage.managed` policy.
    public static func companionExtensionIDs(for config: PolicyConfiguration) -> [String] {
        var companionIDs = Set<String>()
        let companionID = config.browserHardening.companionExtensionID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if BrowserExtensionParser.isValidChromiumExtensionID(companionID) {
            companionIDs.insert(companionID)
        }
        if Self.shouldProvisionBuiltInCoreVetoPolicy(for: config) {
            companionIDs.insert(BrowserExtensionParser.coreVetoChromeExtensionID)
            companionIDs.insert(BrowserExtensionParser.coreVetoEdgeExtensionID)
        }
        return companionIDs.sorted()
    }

    /// Builds the plist- and JSON-serializable managed storage dictionary pushed to the
    /// Apache-2.0 CoreVeto MV3 extension via Chromium/Firefox `3rdparty` policy and macOS extension domains.
    public static func buildCompanionManagedPolicy(
        for config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        at now: Date = Date()
    ) -> [String: Any] {
        CompanionManagedPolicyBuilder.build(
            for: config,
            remoteBundle: remoteBundle,
            at: now
        )
    }

    /// Returns single-token keywords safe for Chromium `URLBlocklist` / Firefox `WebsiteFilter.Block`
    /// (`*://*/*<kw>*`). Filters out short `< 6`-char words (e.g. `ass`, `sex`, `vpn`), multi-word phrases,
    /// and anything matching `ignoredKeywords` so benign URLs (`assets`, `passkey`, `openvpn.net`) aren't broken.
    public static func urlBlocklistSafeKeywords(for webFilter: WebFilterPolicy) -> [String] {
        let ignored = webFilter.ignoredKeywords
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        return webFilter.blockedKeywords
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { kw in
                guard kw.count >= 6, !kw.contains(" ") else { return false }
                guard !ContextBrain.ambiguousKeywords.contains(kw) else { return false }
                if ignored.contains(where: { $0 == kw || $0.contains(kw) || kw.contains($0) }) {
                    return false
                }
                return true
            }
            .sorted()
    }

    private func buildChromiumURLBlocklist(
        config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty
    ) -> [String] {
        var blocks: [String] = []
        var seen = Set<String>()
        let reclaimHostsDomains = Self.canReclaimPureHostsDomains(for: config)
        let exceptionHosts = Set(config.webFilter.allowedWebPatterns.compactMap { WebFilterPolicy.extractHost(from: $0) })

        if config.browserHardening.blockInternalBrowserEscapeRoutes {
            appendUnique([
                "brave://extensions",
                "brave://flags",
                "brave://settings/security",
                "chrome://extensions",
                "chrome://flags",
                "chrome://policy",
                "chrome://settings/privacy",
                "chrome://settings/security",
                "edge://extensions",
                "edge://flags",
                "edge://settings/privacy",
                "edge://settings/profiles",
            ], into: &blocks, seen: &seen)
        }
        if config.browserHardening.blockInstallerDownloads {
            appendUnique(["*://*/*.dmg*", "*://*/*.pkg*"], into: &blocks, seen: &seen)
        }
        let distractionURLs = config.browserHardening.distractionRemovalPresets
            .flatMap(\.urlBlockPatterns)
            .sorted()
        if !distractionURLs.isEmpty {
            appendUnique(distractionURLs, into: &blocks, seen: &seen)
        }
        if config.webFilter.safeSearchEnforced && config.browserHardening.lockSafeSearchURLParameters {
            appendUnique(SearchEngineCatalog.safeSearchBypassURLPatterns, into: &blocks, seen: &seen)
        }
        appendUnique(Self.sharedHostDoHBypassURLPatterns(for: config), into: &blocks, seen: &seen)
        // Telegram/Reddit/Discord/etc. & catalog service web switches stay in the browser policy even when
        // /etc/hosts also blocks them: browser host rules cover every subdomain while hosts cannot.
        appendUnique(config.webFilter.mixedServiceBlockedDomains.union(config.webFilter.serviceBlockedDomains).union(config.webFilter.effectiveMirrorBlockedDomains).sorted(), into: &blocks, seen: &seen)

        let userDomainsToInclude = reclaimHostsDomains
            ? config.webFilter.blockedDomains.sorted().filter { !Self.isPureHostCoveredByHosts($0, exceptionHosts: exceptionHosts) }
            : config.webFilter.blockedDomains.sorted()
        appendUnique(userDomainsToInclude, into: &blocks, seen: &seen)
        appendUnique(Self.urlBlocklistSafeKeywords(for: config.webFilter).map { "*://*/*\($0)*" }, into: &blocks, seen: &seen)
        let safeSubstrings = remoteBundle.urlSubstrings.filter {
            !ContextBrain.ambiguousKeywords.contains($0) && !RemoteBlocklistParser.noisyRemoteKeywordExclusions.contains($0)
        }
        appendUnique(safeSubstrings.map { "*://*/*\($0)*" }, into: &blocks, seen: &seen)

        var packDomains = Set<String>()
        for pack in config.webFilter.enabledCategoryPacks {
            packDomains.formUnion(pack.domains)
        }
        packDomains.formUnion(
            SearchEngineCatalog.blockedSearchDomains(
                mode: config.webFilter.searchEngineMode,
                approvedIDs: config.webFilter.approvedSearchEngineIDs
            )
        )
        let packToInclude = reclaimHostsDomains
            ? packDomains.sorted().filter { !Self.isPureHostCoveredByHosts($0, exceptionHosts: exceptionHosts) }
            : packDomains.sorted()
        appendUnique(packToInclude, into: &blocks, seen: &seen)

        if !reclaimHostsDomains {
            appendUnique(remoteBundle.highPriorityDomains, into: &blocks, seen: &seen)
            appendUnique(remoteBundle.domains, into: &blocks, seen: &seen)
        } else {
            let highPriorityExceptions = remoteBundle.highPriorityDomains.filter {
                !Self.isPureHostCoveredByHosts($0, exceptionHosts: exceptionHosts)
            }
            let remoteExceptions = remoteBundle.domains.filter {
                !Self.isPureHostCoveredByHosts($0, exceptionHosts: exceptionHosts)
            }
            appendUnique(highPriorityExceptions, into: &blocks, seen: &seen)
            appendUnique(remoteExceptions, into: &blocks, seen: &seen)
        }
        return blocks
    }

    private func buildFirefoxPoliciesJSON(
        config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty
    ) -> [String: Any] {
        var policies: [String: Any] = [:]
        var preferences: [String: Any] = [:]
        let managed = config.browserHardening.managedBrowsersEnabled
        let lockProxyDirect = config.shields.blockVPNAndProxyAppsWhenLocked || config.browserHardening.lockBrowserProxyDirect

        if managed || config.dns.enforcementEnabled || lockProxyDirect {
            policies["Proxy"] = [
                "Mode": lockProxyDirect ? "none" : "system",
                "Locked": true,
            ]
        }
        if config.dns.blockQUICAndDoHBypassIPs || config.dns.enforcementEnabled {
            let quicOptOutEffective = config.dns.allowQUICCompatibilityOptOut && !config.dns.isEmergencyLockdownActive
            if !quicOptOutEffective {
                preferences["network.http.http3.enable"] = [
                    "Value": false,
                    "Status": "locked",
                ]
            }
            preferences["network.dns.echconfig.enabled"] = [
                "Value": false,
                "Status": "locked",
            ]
        }
        if config.dns.enforcementEnabled {
            switch config.browserHardening.browserDoHMode {
            case .localProxy:
                policies["DNSOverHTTPS"] = [
                    "Enabled": false,
                    "Fallback": false,
                    "Locked": true,
                ]
            case .directProvider:
                policies["DNSOverHTTPS"] = [
                    "Enabled": true,
                    "ProviderURL": config.dns.provider.serverURL,
                    "Fallback": false,
                    "Locked": true,
                ]
            case .unlocked:
                break
            }
        }

        if managed {
            if config.browserHardening.disableIncognito {
                policies["DisablePrivateBrowsing"] = true
            }
            if config.browserHardening.disableHistoryDeletion {
                policies["DisableForgetButton"] = true
                preferences["privacy.sanitize.sanitizeOnShutdown"] = [
                    "Value": false,
                    "Status": "locked",
                ]
                preferences["places.history.enabled"] = [
                    "Value": true,
                    "Status": "locked",
                ]
            }
            if config.browserHardening.disableGuestAndProfileCreation {
                policies["DisableProfileImport"] = true
                policies["DisableFirefoxAccounts"] = true
            }
            if config.browserHardening.disableDeveloperTools {
                policies["DisableDeveloperTools"] = true
            }
            if config.browserHardening.blockInternalBrowserEscapeRoutes {
                policies["DisableSafeMode"] = true
                policies["DisableProfileRefresh"] = true
                policies["BlockAboutConfig"] = true
                policies["BlockAboutProfiles"] = true
                policies["BlockAboutSupport"] = true
                policies["BlockAboutAddons"] = true
            } else if config.browserHardening.blockUnapprovedExtensions {
                policies["BlockAboutAddons"] = true
            }
            if config.browserHardening.textOnlyNoImagesMode {
                preferences["permissions.default.image"] = [
                    "Value": 2,
                    "Status": "locked",
                ]
            }

            var companionGeckoIDs = Set<String>()
            let companionID = config.browserHardening.companionExtensionID.trimmingCharacters(in: .whitespacesAndNewlines)
            if let geckoID = BrowserExtensionParser.knownFirefoxExtensionID(for: companionID) {
                companionGeckoIDs.insert(geckoID)
            }
            if Self.shouldProvisionBuiltInCoreVetoPolicy(for: config) {
                companionGeckoIDs.insert(BrowserExtensionParser.coreVetoFirefoxExtensionID)
            }

            var extensionSettings = resolveFirefoxExtensionSettings(extensions: config.browserHardening.forceExtensions)
            let amoInstallURLs = resolveFirefoxAMOInstallURLs(extensions: config.browserHardening.forceExtensions)
            if config.browserHardening.blockUnapprovedExtensions {
                extensionSettings["*"] = ["installation_mode": "blocked"]
                for geckoID in companionGeckoIDs.sorted() where extensionSettings[geckoID] == nil {
                    extensionSettings[geckoID] = ["installation_mode": "allowed"]
                }
            }
            if !extensionSettings.isEmpty {
                policies["ExtensionSettings"] = extensionSettings
            }
            if !amoInstallURLs.isEmpty {
                policies["Extensions"] = ["Install": amoInstallURLs]
            }
            if !companionGeckoIDs.isEmpty {
                let companionPayload = Self.buildCompanionManagedPolicy(for: config, remoteBundle: remoteBundle)
                let extensionsMap = Dictionary(uniqueKeysWithValues: companionGeckoIDs.sorted().map { ($0, companionPayload) })
                policies["3rdparty"] = [
                    "Extensions": extensionsMap,
                ]
            }
        }

        if !preferences.isEmpty {
            policies["Preferences"] = preferences
        }

        guard managed else {
            return ["policies": policies]
        }

        let toFirefoxPattern: (String) -> String = { raw in
            if raw == "*" { return "<all_urls>" }
            return raw.contains("/") ? "*://\(raw)*" : "*://\(raw)/*"
        }

        var patterns: [String] = []
        var seen = Set<String>()
        let reclaimHostsDomains = Self.canReclaimPureHostsDomains(for: config)
        let exceptionHosts = Set(config.webFilter.allowedWebPatterns.compactMap { WebFilterPolicy.extractHost(from: $0) })

        let appendFirefoxDomains: ([String]) -> Void = { items in
            for raw in items {
                guard patterns.count < 1_000 else { break }
                let primary = toFirefoxPattern(raw)
                if seen.insert(primary).inserted {
                    patterns.append(primary)
                }
                if raw != "*", !raw.contains("/"), !raw.contains("*"), raw.contains("."), patterns.count < 1_000 {
                    let subPattern = "*://*.\(raw)/*"
                    if seen.insert(subPattern).inserted {
                        patterns.append(subPattern)
                    }
                }
            }
        }

        if config.browserHardening.blockInstallerDownloads {
            appendUnique(["*://*/*.dmg*", "*://*/*.pkg*"], into: &patterns, seen: &seen)
        }
        let distractionURLs = config.browserHardening.distractionRemovalPresets
            .flatMap(\.urlBlockPatterns)
            .sorted()
            .map(toFirefoxPattern)
        if !distractionURLs.isEmpty {
            appendUnique(distractionURLs, into: &patterns, seen: &seen)
        }
        if config.webFilter.safeSearchEnforced && config.browserHardening.lockSafeSearchURLParameters {
            appendUnique(SearchEngineCatalog.safeSearchBypassURLPatterns, into: &patterns, seen: &seen)
        }
        appendUnique(
            Self.sharedHostDoHBypassURLPatterns(for: config).map(toFirefoxPattern),
            into: &patterns,
            seen: &seen
        )
        // `*.domain` match patterns cover the domain itself plus every subdomain in Firefox.
        appendUnique(
            config.webFilter.mixedServiceBlockedDomains.union(config.webFilter.serviceBlockedDomains).union(config.webFilter.effectiveMirrorBlockedDomains).sorted().map { "*://*.\($0)/*" },
            into: &patterns,
            seen: &seen
        )
        let userDomainsToInclude = reclaimHostsDomains
            ? config.webFilter.blockedDomains.sorted().filter { !Self.isPureHostCoveredByHosts($0, exceptionHosts: exceptionHosts) }
            : config.webFilter.blockedDomains.sorted()
        appendFirefoxDomains(userDomainsToInclude)
        appendUnique(Self.urlBlocklistSafeKeywords(for: config.webFilter).map { "*://*/*\($0)*" }, into: &patterns, seen: &seen)
        let safeFirefoxSubstrings = remoteBundle.urlSubstrings.filter {
            !ContextBrain.ambiguousKeywords.contains($0) && !RemoteBlocklistParser.noisyRemoteKeywordExclusions.contains($0)
        }
        appendUnique(safeFirefoxSubstrings.map { "*://*/*\($0)*" }, into: &patterns, seen: &seen)

        var packDomains = Set<String>()
        for pack in config.webFilter.enabledCategoryPacks {
            packDomains.formUnion(pack.domains)
        }
        packDomains.formUnion(
            SearchEngineCatalog.blockedSearchDomains(
                mode: config.webFilter.searchEngineMode,
                approvedIDs: config.webFilter.approvedSearchEngineIDs
            )
        )
        let packToInclude = reclaimHostsDomains
            ? packDomains.sorted().filter { !Self.isPureHostCoveredByHosts($0, exceptionHosts: exceptionHosts) }
            : packDomains.sorted()
        appendUnique(packToInclude.map(toFirefoxPattern), into: &patterns, seen: &seen)

        if !reclaimHostsDomains {
            appendUnique(remoteBundle.highPriorityDomains.map(toFirefoxPattern), into: &patterns, seen: &seen)
            appendUnique(remoteBundle.domains.map(toFirefoxPattern), into: &patterns, seen: &seen)
        } else {
            let highPriorityExceptions = remoteBundle.highPriorityDomains.filter {
                !Self.isPureHostCoveredByHosts($0, exceptionHosts: exceptionHosts)
            }
            let remoteExceptions = remoteBundle.domains.filter {
                !Self.isPureHostCoveredByHosts($0, exceptionHosts: exceptionHosts)
            }
            appendUnique(highPriorityExceptions.map(toFirefoxPattern), into: &patterns, seen: &seen)
            appendUnique(remoteExceptions.map(toFirefoxPattern), into: &patterns, seen: &seen)
        }

        let exceptions = config.webFilter.allowedWebPatterns.sorted().map { raw in
            raw.contains("/") ? "*://\(raw)*" : "*://\(raw)/*"
        }
        if !patterns.isEmpty || !exceptions.isEmpty {
            var filter: [String: Any] = [
                "Block": Array(patterns.prefix(1_000)),
            ]
            if !exceptions.isEmpty {
                filter["Exceptions"] = Array(exceptions.prefix(1_000))
            }
            policies["WebsiteFilter"] = filter
        }

        return ["policies": policies]
    }

    private func resolveChromiumForceList(
        extensions: Set<String>,
        target: ChromiumBrowserTarget
    ) -> [String] {
        var results: [String] = []
        var seen = Set<String>()
        for raw in extensions.sorted() {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let resolved: String?
            if let mapped = Self.knownExtensions[trimmed.lowercased()] {
                if target.isEdge {
                    if let id = mapped.edgeID {
                        let updateURL = mapped.edgeUsesChromeStore
                            ? BrowserExtensionParser.chromeUpdateURL
                            : BrowserExtensionParser.edgeUpdateURL
                        resolved = "\(id);\(updateURL)"
                    } else {
                        resolved = nil
                    }
                } else if let id = mapped.chromiumID {
                    resolved = "\(id);\(BrowserExtensionParser.chromeUpdateURL)"
                } else {
                    resolved = nil
                }
            } else if let parsed = BrowserExtensionParser.parse(trimmed) {
                if parsed.store == .builtInPreset,
                   let mapped = Self.knownExtensions[parsed.normalizedRule.lowercased()]
                {
                    if target.isEdge {
                        if let id = mapped.edgeID {
                            let updateURL = mapped.edgeUsesChromeStore
                                ? BrowserExtensionParser.chromeUpdateURL
                                : BrowserExtensionParser.edgeUpdateURL
                            resolved = "\(id);\(updateURL)"
                        } else {
                            resolved = nil
                        }
                    } else if let id = mapped.chromiumID {
                        resolved = "\(id);\(BrowserExtensionParser.chromeUpdateURL)"
                    } else {
                        resolved = nil
                    }
                } else if parsed.store == .edgeAddons && !target.isEdge {
                    // Never emit Microsoft Edge Add-ons URLs into Chrome or Brave.
                    resolved = nil
                } else if let id = parsed.extensionID {
                    if let explicitUpdateURL = parsed.updateURL, parsed.store != .firefoxAddons {
                        resolved = "\(id);\(explicitUpdateURL)"
                    } else if BrowserExtensionParser.isValidChromiumExtensionID(id) {
                        // Bare 32-char Chromium IDs use Chrome Web Store across Chrome, Brave, and Edge.
                        resolved = "\(id);\(BrowserExtensionParser.chromeUpdateURL)"
                    } else {
                        resolved = nil
                    }
                } else {
                    resolved = nil
                }
            } else {
                resolved = nil
            }
            if let resolved, seen.insert(resolved).inserted {
                results.append(resolved)
            }
        }
        return results
    }

    private func resolveFirefoxExtensionSettings(extensions: Set<String>) -> [String: Any] {
        var settings: [String: Any] = [:]
        for raw in extensions.sorted() {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if let mapped = Self.knownExtensions[trimmed.lowercased()],
               let firefoxID = mapped.firefoxID,
               let firefoxInstallURL = mapped.firefoxInstallURL
            {
                settings[firefoxID] = [
                    "installation_mode": "force_installed",
                    "install_url": firefoxInstallURL,
                ]
            } else if let parsed = BrowserExtensionParser.parse(trimmed),
                      parsed.store == .firefoxAddons,
                      let geckoID = parsed.extensionID
            {
                if geckoID.contains("@") {
                    var entry: [String: Any] = ["installation_mode": "force_installed"]
                    if let installURL = parsed.updateURL, installURL.lowercased().hasPrefix("https://") {
                        entry["install_url"] = installURL
                    }
                    settings[geckoID] = entry
                }
            } else if trimmed.contains("@"), !trimmed.contains("://") {
                settings[trimmed] = [
                    "installation_mode": "force_installed",
                ]
            }
        }
        return settings
    }

    /// Returns deduplicated `https://addons.mozilla.org/firefox/downloads/latest/<slug>/latest.xpi` URLs
    /// for pasted AMO addon URLs that do not specify an explicit Gecko ID (`id@domain`).
    private func resolveFirefoxAMOInstallURLs(extensions: Set<String>) -> [String] {
        var urls: [String] = []
        var seen = Set<String>()
        for raw in extensions.sorted() {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if Self.knownExtensions[trimmed.lowercased()] != nil { continue }
            guard let parsed = BrowserExtensionParser.parse(trimmed),
                  parsed.store == .firefoxAddons,
                  let id = parsed.extensionID,
                  !id.contains("@"),
                  let installURL = parsed.updateURL,
                  installURL.lowercased().hasPrefix("https://")
            else { continue }
            if seen.insert(installURL).inserted {
                urls.append(installURL)
            }
        }
        return urls
    }

    @discardableResult
    private func writeIfChanged(data: Data, to url: URL, permissions: mode_t, unlockImmutable: Bool = false) throws -> Bool {
        if FileManager.default.fileExists(atPath: url.path) {
            try SafeFileOps.validateNoSymlinks(atPath: url.path)
            if let existing = try? Data(contentsOf: url), existing == data {
                return false
            }
        }
        if unlockImmutable {
            try? fileFlags.setSystemImmutable(false, at: url)
        }
        try SafeFileOps.writeFileAtomicNoFollow(data: data, to: url, mode: permissions)
        return true
    }

    @discardableResult
    private func removeIfExists(_ url: URL) throws -> Bool {
        if FileManager.default.fileExists(atPath: url.path) {
            return try SafeFileOps.removeFileNoFollow(at: url)
        }
        return false
    }
}

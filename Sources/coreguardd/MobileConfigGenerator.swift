import CorePolicy
import Darwin
import Foundation

/// Generates clean UUIDv4 `.mobileconfig` profiles for System/Safari DoH and Managed Browser MCX policies,
/// optionally sealed with a dynamically generated `com.apple.profileRemovalPassword`.
public struct MobileConfigGenerator: Sendable {
    public static let fileName = MobileConfigProfileKind.dns.fileName
    public static let rootIdentifier = MobileConfigProfileKind.dns.profileIdentifier
    public static let settingsIdentifier = "com.blockerlab.coreguard.dns.settings"
    public static let youtubeSettingsIdentifier = "\(MobileConfigProfileKind.dns.profileIdentifier).youtube"
    public static let youTubeSupplementalMatchDomains: [String] = [
        "youtube.com",
        "*.youtube.com",
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
        "youtube-nocookie.com",
        "*.youtube-nocookie.com",
    ]
    /// Reddit domains for CleanBrowsing Family Split-DNS (routes allowed Reddit through CleanBrowsing Adult
    /// while NEVER including `redgifs.com` or adult CDN hosts).
    public static let redditSupplementalMatchDomains: [String] = [
        "reddit.com",
        "www.reddit.com",
        "old.reddit.com",
        "new.reddit.com",
        "sh.reddit.com",
        "redd.it",
        "i.redd.it",
        "v.redd.it",
        "preview.redd.it",
        "redditstatic.com",
        "www.redditstatic.com",
        "redditmedia.com",
        "styles.redditmedia.com",
    ]

    public static func splitDNSResolver(
        for provider: DNSProvider,
        youtubeMode: YouTubeRestrictionMode,
        allowRedditSplitDNS: Bool = false
    ) -> (displayName: String, serverURL: String, serverAddresses: [String], matchDomains: [String])? {
        var matchDomains: [String] = []
        var serverURL: String?
        var serverAddresses: [String]?
        var labels: [String] = []

        if let yt = youTubeSupplementalResolver(for: provider, youtubeMode: youtubeMode) {
            serverURL = yt.serverURL
            serverAddresses = yt.serverAddresses
            matchDomains.append(contentsOf: youTubeSupplementalMatchDomains)
            labels.append(youtubeMode == .strict ? "YouTube Strict" : "YouTube")
        }

        if allowRedditSplitDNS && youtubeMode != .strict,
           let mixedOverride = SafeSearchDNSCatalog.allowedMixedSiteUpstreamOverride(for: provider)
        {
            if serverURL == nil {
                serverURL = mixedOverride.url
                serverAddresses = mixedOverride.addresses
            }
            matchDomains.append(contentsOf: redditSupplementalMatchDomains)
            labels.append("Reddit")
        }

        guard let finalURL = serverURL, let finalAddresses = serverAddresses, !matchDomains.isEmpty else {
            return nil
        }
        let suffix = youtubeMode == .strict && labels == ["YouTube Strict"]
            ? "YouTube Strict Restricted DNS"
            : "\(provider.displayName) \(labels.joined(separator: " + ")) Split-DNS"
        return (suffix, finalURL, finalAddresses, matchDomains)
    }

    public static func youTubeSupplementalResolver(
        for provider: DNSProvider,
        youtubeMode: YouTubeRestrictionMode
    ) -> (displayName: String, serverURL: String, serverAddresses: [String])? {
        switch youtubeMode {
        case .unrestricted, .moderate:
            guard let override = SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: provider) else {
                return nil
            }
            return (
                displayName: "\(provider.displayName) YouTube Split-DNS",
                serverURL: override.url,
                serverAddresses: override.addresses
            )
        case .strict:
            guard !SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(provider) else {
                return nil
            }
            return (
                displayName: "YouTube Strict Restricted DNS",
                serverURL: DNSProvider.cleanBrowsingFamily.serverURL,
                serverAddresses: DNSProvider.cleanBrowsingFamily.serverAddresses
            )
        }
    }

    public static let browserFileName = MobileConfigProfileKind.browsers.fileName
    public static let browserRootIdentifier = MobileConfigProfileKind.browsers.profileIdentifier
    public static let browserMCXIdentifier = "com.blockerlab.coreguard.browsers.mcx"

    public static let serviceManagementFileName = "coreguard-mdm-servicemanagement.mobileconfig"
    public static let serviceManagementRootIdentifier = "com.blockerlab.coreguard.mdm.servicemanagement"
    public static let serviceManagementPayloadIdentifier = "com.blockerlab.coreguard.mdm.servicemanagement.rules"

    public init() {}

    /// Builds an XML `.mobileconfig` configuration profile enforcing `provider` over HTTPS (DoH).
    public func generateProfileData(
        for provider: DNSProvider,
        youtubeMode: YouTubeRestrictionMode = .unrestricted,
        allowRedditSplitDNS: Bool = false,
        profileUUID: UUID = UUID(),
        settingsUUID: UUID = UUID(),
        youtubeSettingsUUID: UUID = UUID(),
        removalPasswordUUID: UUID = UUID(),
        prohibitDisablement: Bool = true,
        disallowRemoval: Bool = true,
        removalPasscode: String? = nil
    ) throws -> Data {
        try provider.validate()

        let splitResolver = Self.splitDNSResolver(
            for: provider,
            youtubeMode: youtubeMode,
            allowRedditSplitDNS: allowRedditSplitDNS
        )

        var globalOnDemandRules: [[String: Any]] = []
        if let splitResolver {
            let neverConnectDomains = splitResolver.matchDomains.map { domain -> String in
                domain.hasPrefix("*.") ? String(domain.dropFirst(2)) : domain
            }
            var seen = Set<String>()
            let uniqueDomains = neverConnectDomains.filter { seen.insert($0).inserted }
            if !uniqueDomains.isEmpty {
                globalOnDemandRules.append([
                    "Action": "EvaluateConnection",
                    "ActionParameters": [
                        [
                            "Domains": uniqueDomains,
                            "DomainAction": "NeverConnect",
                        ] as [String: Any],
                    ],
                ])
            }
        }
        globalOnDemandRules.append(["Action": "Connect"])

        let dnsSettingsPayload: [String: Any] = [
            "PayloadType": "com.apple.dnsSettings.managed",
            "PayloadVersion": 1,
            "PayloadIdentifier": Self.settingsIdentifier,
            "PayloadUUID": settingsUUID.uuidString,
            "PayloadDisplayName": "\(provider.displayName) DoH",
            "ProhibitDisablement": prohibitDisablement,
            "DNSSettings": [
                "DNSProtocol": "HTTPS",
                "ServerURL": provider.serverURL,
                "ServerAddresses": provider.serverAddresses,
            ],
            "OnDemandRules": globalOnDemandRules,
        ]

        var payloads: [[String: Any]] = [dnsSettingsPayload]
        if let splitResolver {
            payloads.append([
                "PayloadType": "com.apple.dnsSettings.managed",
                "PayloadVersion": 1,
                "PayloadIdentifier": Self.youtubeSettingsIdentifier,
                "PayloadUUID": youtubeSettingsUUID.uuidString,
                "PayloadDisplayName": splitResolver.displayName,
                "ProhibitDisablement": prohibitDisablement,
                "DNSSettings": [
                    "DNSProtocol": "HTTPS",
                    "ServerURL": splitResolver.serverURL,
                    "ServerAddresses": splitResolver.serverAddresses,
                    "SupplementalMatchDomains": splitResolver.matchDomains,
                ],
                "OnDemandRules": [
                    [
                        "Action": "Connect",
                    ] as [String: Any],
                ],
            ])
        }
        let hasPasscode = Self.appendRemovalPasswordIfPresent(
            removalPasscode,
            rootIdentifier: Self.rootIdentifier,
            payloadUUID: removalPasswordUUID,
            to: &payloads
        )

        var rootProfile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": Self.rootIdentifier,
            "PayloadUUID": profileUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Filtering DNS (\(provider.displayName))",
            "PayloadDescription": "Enforces \(provider.displayName) DNS-over-HTTPS (DoH) on macOS.",
            "PayloadOrganization": "CoreVeto",
            "PayloadScope": "System",
            "PayloadRemovalDisallowed": disallowRemoval,
            "PayloadContent": payloads,
        ]
        if hasPasscode {
            rootProfile["HasRemovalPasscode"] = true
        }

        return try PropertyListSerialization.data(
            fromPropertyList: rootProfile,
            format: .xml,
            options: 0
        )
    }

    /// Builds a password-locked MCX `.mobileconfig` enforcing **static structural browser locks**
    /// (Incognito, Guest mode, History deletion, DevTools, SafeSearch, DoH) for Chrome, Edge, and Brave,
    /// leaving dynamic arrays (`URLBlocklist`, `URLAllowlist`, `ExtensionInstallForcelist`, `ImagesAllowedForUrls`)
    /// to `/Library/Managed Preferences/` so `cfprefsd` merges live updates cleanly without key conflicts.
    public func generateBrowserProfileData(
        for config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        profileUUID: UUID = UUID(),
        mcxUUID: UUID = UUID(),
        removalPasswordUUID: UUID = UUID(),
        disallowRemoval: Bool = true,
        removalPasscode: String? = nil
    ) throws -> Data {
        let browserPayloads = BrowserPolicyWriter().chromiumPolicyPayloads(
            for: config,
            remoteBundle: remoteBundle,
            scope: .staticStructuralLocks
        )
        var managedDomains: [String: Any] = [:]
        for entry in browserPayloads where !entry.settings.isEmpty {
            managedDomains[entry.domain] = [
                "Forced": [
                    ["mcx_preference_settings": entry.settings],
                ],
            ]
        }

        let mcxPayload: [String: Any] = [
            "PayloadType": "com.apple.ManagedClient.preferences",
            "PayloadVersion": 1,
            "PayloadIdentifier": Self.browserMCXIdentifier,
            "PayloadUUID": mcxUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Browser Policies",
            "PayloadEnabled": true,
            "PayloadContent": managedDomains,
        ]

        var payloads: [[String: Any]] = [mcxPayload]
        let hasPasscode = Self.appendRemovalPasswordIfPresent(
            removalPasscode,
            rootIdentifier: Self.browserRootIdentifier,
            payloadUUID: removalPasswordUUID,
            to: &payloads
        )

        var rootProfile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": Self.browserRootIdentifier,
            "PayloadUUID": profileUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Managed Browser Policies",
            "PayloadDescription": "Locks browser structural protections (SafeSearch, DoH, Incognito, DevTools, Guest mode) across Chrome, Edge, and Brave while live blocklists update via Managed Preferences.",
            "PayloadOrganization": "CoreVeto",
            "PayloadScope": "System",
            "PayloadRemovalDisallowed": disallowRemoval,
            "PayloadContent": payloads,
        ]
        if hasPasscode {
            rootProfile["HasRemovalPasscode"] = true
        }

        return try PropertyListSerialization.data(
            fromPropertyList: rootProfile,
            format: .xml,
            options: 0
        )
    }

    /// Builds a Local Loopback Self-MDM enrollment `.mobileconfig` pointing exclusively to `127.0.0.1:<port>`.
    /// Manual installation + Admin approval on macOS 11+ marks the Mac as `Supervised = YES`.
    public static func generateLocalSelfMDMEnrollmentProfileData(
        port: UInt16 = LocalSelfMDMState.defaultPort,
        apnsTopic: String,
        caCertificateDER: Data,
        profileUUID: UUID = UUID(),
        caPayloadUUID: UUID = UUID(),
        mdmPayloadUUID: UUID = UUID()
    ) throws -> Data {
        var serverComponents = URLComponents()
        serverComponents.scheme = "https"
        serverComponents.host = "127.0.0.1"
        serverComponents.port = Int(port)
        serverComponents.path = "/mdm"

        var checkInComponents = URLComponents()
        checkInComponents.scheme = "https"
        checkInComponents.host = "127.0.0.1"
        checkInComponents.port = Int(port)
        checkInComponents.path = "/checkin"

        guard let serverURL = serverComponents.string,
              let checkInURL = checkInComponents.string
        else {
            throw EnforcementError.validationFailed("Could not construct loopback MDM URLs.")
        }

        let rootIdentifier = "com.blockerlab.coreguard.localmdm"
        let caPayload: [String: Any] = [
            "PayloadType": "com.apple.security.root",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(rootIdentifier).ca",
            "PayloadUUID": caPayloadUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Local Loopback MDM CA",
            "PayloadContent": caCertificateDER,
        ]
        let mdmPayload: [String: Any] = [
            "PayloadType": "com.apple.mdm",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(rootIdentifier).mdm",
            "PayloadUUID": mdmPayloadUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Local Self-MDM Enrollment",
            "IdentityCertificateUUID": caPayloadUUID.uuidString,
            "Topic": apnsTopic,
            "ServerURL": serverURL,
            "CheckInURL": checkInURL,
            "AccessRights": 8191,
            "CheckOutWhenRemoved": true,
            "ServerCapabilities": ["com.apple.mdm.bootstraptoken"],
        ]

        let rootProfile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": rootIdentifier,
            "PayloadUUID": profileUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Local Self-MDM (Experimental)",
            "PayloadDescription": "Enrolls this Mac into CoreVeto's loopback-only MDM server on 127.0.0.1 to manage Apple Silicon Recovery Lock safely.",
            "PayloadOrganization": "CoreVeto",
            "PayloadScope": "System",
            "PayloadContent": [caPayload, mdmPayload],
        ]

        return try PropertyListSerialization.data(
            fromPropertyList: rootProfile,
            format: .xml,
            options: 0
        )
    }

    /// Builds a separate MDM-only `com.apple.applicationaccess` `.mobileconfig` profile disabling
    /// macOS "Erase All Content and Settings" on supervised Apple Silicon Macs.
    /// Kept separate from unsupervised DNS and Browser profiles.
    public static func generateMDMRestrictionsProfileData(
        profileUUID: UUID = UUID(),
        restrictionsUUID: UUID = UUID(),
        removalPasswordUUID: UUID = UUID(),
        blockEraseAllContentAndSettings: Bool = true,
        disallowRemoval: Bool = true,
        removalPasscode: String? = nil
    ) throws -> Data {
        let rootIdentifier = "com.blockerlab.coreguard.mdm.restrictions"
        let restrictionsPayload: [String: Any] = [
            "PayloadType": "com.apple.applicationaccess",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(rootIdentifier).applicationaccess",
            "PayloadUUID": restrictionsUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Supervised Erase Lock",
            "allowEraseContentAndSettings": !blockEraseAllContentAndSettings,
        ]

        var payloads: [[String: Any]] = [restrictionsPayload]
        let hasPasscode = Self.appendRemovalPasswordIfPresent(
            removalPasscode,
            rootIdentifier: rootIdentifier,
            payloadUUID: removalPasswordUUID,
            to: &payloads
        )

        var rootProfile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": rootIdentifier,
            "PayloadUUID": profileUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Erase Lock (Supervised MDM)",
            "PayloadDescription": "Blocks Erase All Content and Settings on supervised Apple Silicon Macs.",
            "PayloadOrganization": "CoreVeto",
            "PayloadScope": "System",
            "PayloadRemovalDisallowed": disallowRemoval,
            "PayloadContent": payloads,
        ]
        if hasPasscode {
            rootProfile["HasRemovalPasscode"] = true
        }

        return try PropertyListSerialization.data(
            fromPropertyList: rootProfile,
            format: .xml,
            options: 0
        )
    }

    /// Builds a separate MDM-only `com.apple.servicemanagement` `.mobileconfig` profile locking the
    /// macOS 13+/14+ System Settings -> Login Items & Extensions toggle for CoreGuard's daemon and agent.
    ///
    /// Kept separate from `coreguard-dns.mobileconfig` because Apple rejects `com.apple.servicemanagement`
    /// during manual (non-MDM) profile installations on unsupervised Macs.
    public func generateServiceManagementMDMProfileData(
        profileUUID: UUID = UUID(),
        serviceManagementUUID: UUID = UUID(),
        removalPasswordUUID: UUID = UUID(),
        disallowRemoval: Bool = true,
        removalPasscode: String? = nil
    ) throws -> Data {
        let rules: [[String: Any]] = [
            [
                "RuleType": "BundleIdentifierPrefix",
                "RuleValue": "com.blockerlab.coreguard",
                "Comment": "Keep CoreVeto background protection enabled in Login Items & Extensions",
            ],
            [
                "RuleType": "LabelPrefix",
                "RuleValue": "com.blockerlab.coreguard",
                "Comment": "Keep CoreVeto LaunchDaemon and LaunchAgent locked enabled",
            ],
        ]

        let servicePayload: [String: Any] = [
            "PayloadType": "com.apple.servicemanagement",
            "PayloadVersion": 1,
            "PayloadIdentifier": Self.serviceManagementPayloadIdentifier,
            "PayloadUUID": serviceManagementUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Managed Login Items Lock",
            "Rules": rules,
        ]

        var payloads: [[String: Any]] = [servicePayload]
        let hasPasscode = Self.appendRemovalPasswordIfPresent(
            removalPasscode,
            rootIdentifier: Self.serviceManagementRootIdentifier,
            payloadUUID: removalPasswordUUID,
            to: &payloads
        )

        var rootProfile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": Self.serviceManagementRootIdentifier,
            "PayloadUUID": profileUUID.uuidString,
            "PayloadDisplayName": "CoreVeto Service Management Lock (MDM)",
            "PayloadDescription": "Locks CoreVeto LaunchDaemon and LaunchAgent toggles in System Settings (requires MDM enrollment).",
            "PayloadOrganization": "CoreVeto",
            "PayloadScope": "System",
            "PayloadRemovalDisallowed": disallowRemoval,
            "PayloadContent": payloads,
        ]
        if hasPasscode {
            rootProfile["HasRemovalPasscode"] = true
        }

        return try PropertyListSerialization.data(
            fromPropertyList: rootProfile,
            format: .xml,
            options: 0
        )
    }

    /// Writes or removes `coreguard-dns.mobileconfig` inside `directory`.
    public func syncProfile(
        enabled: Bool,
        provider: DNSProvider,
        youtubeMode: YouTubeRestrictionMode = .unrestricted,
        allowRedditSplitDNS: Bool = false,
        removalPasscode: String? = nil,
        in directory: URL
    ) throws -> URL? {
        let profileURL = directory.appendingPathComponent(Self.fileName, isDirectory: false)
        guard enabled else {
            if FileManager.default.fileExists(atPath: profileURL.path) {
                try FileManager.default.removeItem(at: profileURL)
            }
            return nil
        }

        let (profileUUID, settingsUUID, youtubeUUID, removalUUID) = existingDNSUUIDs(
            at: profileURL,
            matching: provider,
            youtubeMode: youtubeMode,
            allowRedditSplitDNS: allowRedditSplitDNS,
            removalPasscode: removalPasscode
        ) ?? (UUID(), UUID(), UUID(), UUID())

        let data = try generateProfileData(
            for: provider,
            youtubeMode: youtubeMode,
            allowRedditSplitDNS: allowRedditSplitDNS,
            profileUUID: profileUUID,
            settingsUUID: settingsUUID,
            youtubeSettingsUUID: youtubeUUID,
            removalPasswordUUID: removalUUID,
            removalPasscode: removalPasscode
        )
        return try writeProfileIfChanged(data: data, to: profileURL, directory: directory)
    }

    /// Writes or removes `coreguard-browsers.mobileconfig` inside `directory`.
    public func syncBrowserProfile(
        enabled: Bool,
        config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        removalPasscode: String? = nil,
        in directory: URL
    ) throws -> URL? {
        let profileURL = directory.appendingPathComponent(Self.browserFileName, isDirectory: false)
        guard enabled else {
            if FileManager.default.fileExists(atPath: profileURL.path) {
                try FileManager.default.removeItem(at: profileURL)
            }
            return nil
        }

        let (profileUUID, mcxUUID, removalUUID) = existingBrowserUUIDs(
            at: profileURL,
            for: config,
            remoteBundle: remoteBundle,
            removalPasscode: removalPasscode
        ) ?? (UUID(), UUID(), UUID())

        let data = try generateBrowserProfileData(
            for: config,
            remoteBundle: remoteBundle,
            profileUUID: profileUUID,
            mcxUUID: mcxUUID,
            removalPasswordUUID: removalUUID,
            removalPasscode: removalPasscode
        )
        return try writeProfileIfChanged(data: data, to: profileURL, directory: directory)
    }

    private func existingBrowserUUIDs(
        at profileURL: URL,
        for config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle,
        removalPasscode: String?
    ) -> (UUID, UUID, UUID)? {
        guard let existingData = try? Data(contentsOf: profileURL),
              let existingPlist = try? PropertyListSerialization.propertyList(from: existingData, format: nil) as? [String: Any],
              let rootStr = existingPlist["PayloadUUID"] as? String,
              let rootUUID = UUID(uuidString: rootStr),
              let payloads = existingPlist["PayloadContent"] as? [[String: Any]],
              let mcxPayload = payloads.first(where: { ($0["PayloadType"] as? String) == "com.apple.ManagedClient.preferences" }),
              let mcxStr = mcxPayload["PayloadUUID"] as? String,
              let mcxUUID = UUID(uuidString: mcxStr)
        else {
            return nil
        }
        let removalUUID: UUID
        if let remPayload = payloads.first(where: { ($0["PayloadType"] as? String) == "com.apple.profileRemovalPassword" }) {
            guard let remStr = remPayload["PayloadUUID"] as? String, let parsed = UUID(uuidString: remStr) else {
                return nil
            }
            removalUUID = parsed
        } else {
            removalUUID = UUID()
        }
        guard let regenerated = try? generateBrowserProfileData(
            for: config,
            remoteBundle: remoteBundle,
            profileUUID: rootUUID,
            mcxUUID: mcxUUID,
            removalPasswordUUID: removalUUID,
            removalPasscode: removalPasscode
        ),
              regenerated == existingData
        else {
            return nil
        }
        return (rootUUID, mcxUUID, removalUUID)
    }

    private func writeProfileIfChanged(data: Data, to profileURL: URL, directory: URL) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        if let existingData = try? Data(contentsOf: profileURL), existingData == data {
            return profileURL
        }
        try data.write(to: profileURL, options: [.atomic])
        _ = Darwin.chmod(profileURL.path, 0o600)
        return profileURL
    }

    @discardableResult
    private static func appendRemovalPasswordIfPresent(
        _ removalPasscode: String?,
        rootIdentifier: String,
        payloadUUID: UUID,
        to payloads: inout [[String: Any]]
    ) -> Bool {
        let cleaned = removalPasscode?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !cleaned.isEmpty else { return false }
        payloads.append([
            "PayloadType": "com.apple.profileRemovalPassword",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(rootIdentifier).removal",
            "PayloadUUID": payloadUUID.uuidString,
            "PayloadDisplayName": "Profile Removal Lock",
            "PayloadDescription": "Requires a CoreVeto removal password to remove this profile.",
            "RemovalPassword": cleaned,
        ])
        return true
    }

    private func existingDNSUUIDs(
        at url: URL,
        matching provider: DNSProvider,
        youtubeMode: YouTubeRestrictionMode,
        allowRedditSplitDNS: Bool,
        removalPasscode: String?
    ) -> (UUID, UUID, UUID, UUID)? {
        guard let data = try? Data(contentsOf: url),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let rootUUIDStr = plist["PayloadUUID"] as? String,
              let rootUUID = UUID(uuidString: rootUUIDStr),
              let content = plist["PayloadContent"] as? [[String: Any]],
              let dnsPayload = content.first(where: { ($0["PayloadIdentifier"] as? String) == Self.settingsIdentifier }),
              let settingsUUIDStr = dnsPayload["PayloadUUID"] as? String,
              let settingsUUID = UUID(uuidString: settingsUUIDStr),
              let dnsSettings = dnsPayload["DNSSettings"] as? [String: Any],
              let serverURL = dnsSettings["ServerURL"] as? String,
              let addresses = dnsSettings["ServerAddresses"] as? [String],
              serverURL == provider.serverURL,
              addresses == provider.serverAddresses
        else {
            return nil
        }

        let expectedSplit = Self.splitDNSResolver(
            for: provider,
            youtubeMode: youtubeMode,
            allowRedditSplitDNS: allowRedditSplitDNS
        )
        let existingYTPayload = content.first(where: { ($0["PayloadIdentifier"] as? String) == Self.youtubeSettingsIdentifier })
        let youtubeUUID: UUID
        if let expectedSplit {
            guard let existingYTPayload,
                  let ytUUIDStr = existingYTPayload["PayloadUUID"] as? String,
                  let parsedYTUUID = UUID(uuidString: ytUUIDStr),
                  let ytSettings = existingYTPayload["DNSSettings"] as? [String: Any],
                  (ytSettings["ServerURL"] as? String) == expectedSplit.serverURL,
                  (ytSettings["ServerAddresses"] as? [String]) == expectedSplit.serverAddresses,
                  (ytSettings["SupplementalMatchDomains"] as? [String]) == expectedSplit.matchDomains
            else {
                return nil
            }
            youtubeUUID = parsedYTUUID
        } else {
            guard existingYTPayload == nil else {
                return nil
            }
            youtubeUUID = UUID()
        }

        let removalPayload = content.first(where: { ($0["PayloadType"] as? String) == "com.apple.profileRemovalPassword" })
        let existingRemovalPassword = removalPayload?["RemovalPassword"] as? String
        let expectedRemoval = removalPasscode?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedExpected = (expectedRemoval?.isEmpty == true) ? nil : expectedRemoval
        guard existingRemovalPassword == normalizedExpected else {
            return nil
        }

        let removalUUID = (removalPayload?["PayloadUUID"] as? String).flatMap(UUID.init(uuidString:)) ?? UUID()
        return (rootUUID, settingsUUID, youtubeUUID, removalUUID)
    }
}

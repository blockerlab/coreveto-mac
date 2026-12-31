@testable import CorePolicy
import Foundation
import Testing

@Suite("Open-Source Blocklists, IPCIDRValidator & Custom Subscriptions")
struct OpenSourceBlocklistsTests {
    @Test("IPCIDRValidator canonicalizes valid IPv4/IPv6 CIDRs and rejects unsafe or Apple APNs ranges")
    func validatorChecks() {
        #expect(IPCIDRValidator.canonicalIP("1.1.1.1") == "1.1.1.1")
        #expect(IPCIDRValidator.canonicalIP("2001:0db8::0001") == "2001:db8::1")
        #expect(IPCIDRValidator.canonicalIP("185.107.47.0/24") == nil)

        #expect(IPCIDRValidator.canonicalIPOrCIDR("185.107.47.9/24") == "185.107.47.0/24")
        #expect(IPCIDRValidator.canonicalIPOrCIDR("198.51.100.7/32") == "198.51.100.7")
        #expect(IPCIDRValidator.canonicalIPOrCIDR("2001:0db8:0000:0001::5/48") == "2001:db8::/48")
        #expect(IPCIDRValidator.canonicalIPOrCIDR("2001:0db8::1/128") == "2001:db8::1")
        #expect(IPCIDRValidator.canonicalIPOrCIDR("1.2.3.4/33") == nil)
        #expect(IPCIDRValidator.canonicalIPOrCIDR("not-an-ip") == nil)

        // Safe public VPN ranges pass
        #expect(IPCIDRValidator.canonicalSafeBlockableEntry("185.107.47.0/24") == "185.107.47.0/24")
        #expect(IPCIDRValidator.canonicalSafeBlockableEntry("198.51.100.42") == "198.51.100.42")
        #expect(IPCIDRValidator.canonicalSafeBlockableEntry("2001:db8::/32") == "2001:db8::/32")

        // Overly broad, private, loopback, link-local, CGNAT, multicast, and Apple 17.0.0.0/8 are rejected
        for unsafe in [
            "0.0.0.0/0", "1.0.0.0/7", "10.0.0.0/8", "10.1.2.3",
            "17.0.0.0/8", "17.5.10.0/24", "17.253.144.10",
            "100.64.0.0/10", "127.0.0.0/8", "127.0.0.1",
            "169.254.1.1", "172.16.0.0/12", "192.168.1.0/24",
            "224.0.0.0/4", "240.0.0.0/4",
            "::/0", "::/128", "::1", "2000::/8", "fe80::/10", "fc00::/7", "ff00::/8",
            "::ffff:10.0.0.1/128", "::ffff:17.1.1.1/128",
        ] {
            #expect(IPCIDRValidator.canonicalSafeBlockableEntry(unsafe) == nil, "Expected \(unsafe) to be rejected")
        }

        // SSRF host detection
        #expect(IPCIDRValidator.isPrivateOrReservedHost("localhost"))
        #expect(IPCIDRValidator.isPrivateOrReservedHost("router.local"))
        #expect(IPCIDRValidator.isPrivateOrReservedHost("api.internal"))
        #expect(IPCIDRValidator.isPrivateOrReservedHost("127.0.0.1"))
        #expect(IPCIDRValidator.isPrivateOrReservedHost("192.168.1.10"))
        #expect(IPCIDRValidator.isPrivateOrReservedHost("[::1]"))
        #expect(!IPCIDRValidator.isPrivateOrReservedHost("raw.githubusercontent.com"))
    }

    @Test("Community & compiled feeds prefer first-party blockerlab/lists mirrors and merge offline baselines")
    func compiledFeedsMirrorOrderAndBaseline() {
        for feed in RemoteBlocklistFeed.communityDNSFeeds {
            let candidates = feed.candidateURLs(baseURL: RemoteBlocklistFeed.defaultBaseURL)
            #expect(candidates.count >= 2, "Feed \(feed.rawValue) must include primary + fallback mirror")
            #expect(candidates[0].absoluteString == "\(RemoteBlocklistFeed.defaultCompiledListsBaseURL)/\(feed.fileName)")
            #expect(candidates[1].absoluteString == "\(RemoteBlocklistFeed.defaultCompiledListsFallbackBaseURL)/\(feed.fileName)")
        }

        // New UT1 & compiled switch feeds must use strictly first-party mirrors (zero third-party URLs)
        for feed: RemoteBlocklistFeed in [
            .compiledShortFormVideo,
            .compiledAIImageCompanion,
            .compiledUnapprovedSearch,
            .ut1ExplicitAdult,
            .ut1SocialNetworks,
            .ut1VideoStreaming,
        ] {
            let candidates = feed.candidateURLs(baseURL: RemoteBlocklistFeed.defaultBaseURL)
            #expect(candidates.count == 2)
            #expect(candidates.allSatisfy { $0.host == "raw.githubusercontent.com" || $0.host == "gitlab.com" })
        }

        let policy = RemoteBlocklistsPolicy(
            enabledCommunityFeeds: [.compiledShortFormVideo, .compiledAIImageCompanion]
        )
        let bundle = RemoteBlocklistBundle.build(policy: policy, entriesByFeed: [:])
        #expect(bundle.communityDNSDomains.contains("tiktok.com"))
        #expect(bundle.communityDNSDomains.contains("character.ai"))
    }

    @Test("CustomBlocklistSubscription enforces HTTPS/SSRF rules, max-20 limit, asymmetric critical cooldown, and DNSFilterEngine matching")
    func customSubscriptionsPolicyAndCooldown() throws {
        // Invalid URLs rejected
        for badURL in [
            "http://example.org/list.txt",
            "https://localhost/list.txt",
            "https://127.0.0.1/list.txt",
            "https://192.168.1.5/list.txt",
            "https://printer.local/list.txt",
            "https://user:pass@example.org/list.txt",
        ] {
            #expect(throws: PolicyError.self) {
                try RemoteBlocklistsPolicy.validateCustomSubscriptionURL(badURL)
            }
        }

        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(cooldown: try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 3600))
        let sub = CustomBlocklistSubscription(
            id: "sub-1",
            name: "My Custom List",
            url: "https://example.org/custom-domains.txt",
            kind: .domains,
            enabled: true,
            addedAt: now
        )

        // Adding is immediate
        guard case .appliedImmediately = try engine.submit(.addCustomBlocklistSubscription(sub), at: now) else {
            Issue.record("Expected immediate add")
            return
        }
        #expect(engine.configuration.remoteLists.customSubscriptions.count == 1)
        #expect(engine.configuration.remoteLists.hasActiveRestrictions)

        // Disabling an enabled custom subscription requires critical cooldown
        guard case let .queuedPending(disableChange) = try engine.submit(.setCustomBlocklistSubscriptionEnabled(id: "sub-1", enabled: false), at: now) else {
            Issue.record("Expected queued critical cooldown on disable")
            return
        }
        #expect(disableChange.tier == .critical)

        // Removing an enabled custom subscription requires critical cooldown
        guard case let .queuedPending(removeChange) = try engine.submit(.removeCustomBlocklistSubscription(id: "sub-1"), at: now) else {
            Issue.record("Expected queued critical cooldown on remove")
            return
        }
        #expect(removeChange.tier == .critical)

        // Confirming disable after cooldown allows immediate removal while disabled
        let afterCooldown = now.addingTimeInterval(3601)
        try engine.confirmPendingChange(id: disableChange.id, at: afterCooldown)
        #expect(engine.configuration.remoteLists.customSubscriptions.first?.enabled == false)

        guard case .appliedImmediately = try engine.submit(.removeCustomBlocklistSubscription(id: "sub-1"), at: afterCooldown) else {
            Issue.record("Expected immediate removal of disabled subscription")
            return
        }
        #expect(engine.configuration.remoteLists.customSubscriptions.isEmpty)

        // Enforce max 20 subscriptions
        for i in 0..<RemoteBlocklistsPolicy.maxCustomSubscriptions {
            let item = CustomBlocklistSubscription(
                id: "cap-\(i)",
                name: "List \(i)",
                url: "https://lists\(i).example.org/block.txt",
                kind: .domains,
                enabled: true,
                addedAt: now
            )
            _ = try engine.submit(.addCustomBlocklistSubscription(item), at: now)
        }
        #expect(throws: PolicyError.self) {
            try engine.submit(
                .addCustomBlocklistSubscription(
                    CustomBlocklistSubscription(name: "Overflow", url: "https://overflow.example.org/block.txt")
                ),
                at: now
            )
        }

        // DNSFilterEngine blocks customSubscriptionDomains while honoring allowedDomains exceptions
        var cfg = PolicyConfiguration.default
        cfg.dns.enforcementEnabled = true
        cfg.dns.allowedDomains = ["safe.custom.example"]
        let bundle = RemoteBlocklistBundle(
            revisionID: "rev1",
            highPriorityDomains: [],
            domains: [],
            communityDNSDomains: [],
            customSubscriptionDomains: ["blocked.custom.example", "safe.custom.example"],
            customBlockedIPRanges: ["185.107.47.0/24"],
            keywords: [],
            urlSubstrings: [],
            unmanagedBrowserTokens: []
        )
        let filter = DNSFilterEngine(configuration: cfg, remoteBundle: bundle)
        #expect(filter.evaluate(qname: "blocked.custom.example", qtype: DNSRecordType.a).kind == .blockSinkhole)
        #expect(filter.evaluate(qname: "sub.blocked.custom.example", qtype: DNSRecordType.a).kind == .blockSinkhole)
        #expect(filter.evaluate(qname: "safe.custom.example", qtype: DNSRecordType.a).kind == .forwardUpstream)
    }

    @Test("setBlockVPNDatacenterIPRanges tightens immediately, loosens with critical cooldown, and decodes old JSON")
    func vpnIPRangesPolicyAndBackwardsCompat() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(cooldown: try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 3600))
        #expect(!engine.configuration.dns.hasActiveRestrictions)

        guard case .appliedImmediately = try engine.submit(.setBlockVPNDatacenterIPRanges(true), at: now) else {
            Issue.record("Expected immediate enable")
            return
        }
        #expect(engine.configuration.dns.blockVPNDatacenterIPRanges)
        #expect(engine.configuration.dns.hasActiveRestrictions)

        guard case let .queuedPending(change) = try engine.submit(.setBlockVPNDatacenterIPRanges(false), at: now) else {
            Issue.record("Expected critical cooldown on disable")
            return
        }
        #expect(change.tier == .critical)

        // Old DNSPolicy JSON without blockVPNDatacenterIPRanges decodes cleanly
        let oldDNSJSON = #"{"enforcementEnabled":false,"provider":{"cleanBrowsingFamily":{}},"pfPortBlockEnabled":false}"#
        let decodedDNS = try JSONDecoder().decode(DNSPolicy.self, from: Data(oldDNSJSON.utf8))
        #expect(decodedDNS.blockVPNDatacenterIPRanges == false)

        // Old RemoteBlocklistsPolicy JSON without customSubscriptions decodes cleanly
        let oldRemoteJSON = #"{"enabled":true}"#
        let decodedRemote = try JSONDecoder().decode(RemoteBlocklistsPolicy.self, from: Data(oldRemoteJSON.utf8))
        #expect(decodedRemote.customSubscriptions.isEmpty)

        // Old RemoteBlocklistBundle JSON without customSubscriptionDomains/customBlockedIPRanges decodes cleanly
        let oldBundleJSON = #"{"revisionID":"abc","highPriorityDomains":[],"domains":[],"keywords":[],"urlSubstrings":[],"unmanagedBrowserTokens":[]}"#
        let decodedBundle = try JSONDecoder().decode(RemoteBlocklistBundle.self, from: Data(oldBundleJSON.utf8))
        #expect(decodedBundle.customSubscriptionDomains.isEmpty)
        #expect(decodedBundle.customBlockedIPRanges.isEmpty)
    }
}

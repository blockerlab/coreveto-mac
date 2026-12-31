@testable import coreguardd
import CorePolicy
import CryptoKit
import Foundation
import os
import Testing

private final class CustomSyncMockFetcher: RemoteURLFetching, @unchecked Sendable {
    private let lock = NSLock()
    private var responses: [String: (URL, String?, String?) -> ConditionalFetchResponse] = [:]
    var requestedURLs: [String] = []

    func register(_ urlString: String, handler: @escaping (URL, String?, String?) -> ConditionalFetchResponse) {
        lock.withLock { responses[urlString] = handler }
    }

    func fetch(url: URL) async throws -> (data: Data, statusCode: Int) {
        let res = try await fetchConditional(url: url, etag: nil, lastModified: nil)
        return (res.data, res.statusCode)
    }

    func fetchConditional(url: URL, etag: String?, lastModified: String?) async throws -> ConditionalFetchResponse {
        let handler = lock.withLock { () -> ((URL, String?, String?) -> ConditionalFetchResponse)? in
            requestedURLs.append(url.absoluteString)
            return responses[url.absoluteString]
        }
        if let handler {
            return handler(url, etag, lastModified)
        }
        return ConditionalFetchResponse(data: Data(), statusCode: 404)
    }
}

private final class VPNPFMockRunner: CommandExecuting, @unchecked Sendable {
    private let lock = NSLock()
    private var _commands: [[String]] = []
    var commands: [[String]] { lock.withLock { _commands } }

    func run(executable: String, arguments: [String]) throws -> CommandResult {
        lock.withLock { _commands.append([executable] + arguments) }
        if arguments == ["-s", "info"] {
            return CommandResult(exitCode: 0, stdout: "Status: Enabled\n", stderr: "")
        }
        if arguments == ["-s", "rules"] {
            return CommandResult(exitCode: 0, stdout: "anchor \"coreguard\"\n", stderr: "")
        }
        return CommandResult(exitCode: 0, stdout: "", stderr: "")
    }
}

@Suite("VPN IP Ranges, PF CIDR Tables & Custom External List Subscriptions")
struct VPNIPAndCustomSubscriptionsTests {
    @Test("RemoteBlocklistSyncManager syncs custom domain and IP/CIDR subscriptions, caches on disk, handles HTTP 304, and prunes orphans")
    func customSubscriptionSyncCacheAndPrune() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-custom-sync-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let domainsURL = "https://lists.example.org/domains.txt"
        let ipsURL = "https://lists.example.org/vpn-cidrs.txt"
        let phase = OSAllocatedUnfairLock(initialState: 1)

        let fetcher = CustomSyncMockFetcher()
        fetcher.register(domainsURL) { _, etag, _ in
            if phase.withLock({ $0 }) == 1 {
                return ConditionalFetchResponse(
                    data: Data("0.0.0.0 bad-custom.example\n||adguard-custom.org^\n".utf8),
                    statusCode: 200,
                    etag: "\"dom-v1\""
                )
            }
            #expect(etag == "\"dom-v1\"")
            return ConditionalFetchResponse(data: Data(), statusCode: 304)
        }
        fetcher.register(ipsURL) { _, _, _ in
            ConditionalFetchResponse(
                data: Data("# VPN CIDRs\n185.107.47.0/24\n10.0.0.0/8\n17.0.0.0/8\n0.0.0.0/0\n".utf8),
                statusCode: 200,
                etag: "\"ip-v1\""
            )
        }

        let subDomains = CustomBlocklistSubscription(id: "dom-1", name: "Domains", url: domainsURL, kind: .domains, enabled: true)
        let subIPs = CustomBlocklistSubscription(id: "ip-1", name: "VPN IPs", url: ipsURL, kind: .ipRanges, enabled: true)
        var policy = RemoteBlocklistsPolicy(customSubscriptions: [subDomains, subIPs])

        let manager = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        let res1 = await manager.syncNow(for: policy, at: Date(timeIntervalSince1970: 1_760_000_000))
        #expect(res1.bundle.customSubscriptionDomains == ["adguard-custom.org", "bad-custom.example"])
        #expect(res1.bundle.customBlockedIPRanges == ["185.107.47.0/24"])
        #expect(res1.status.entryCountsByCustomID["dom-1"] == 2)
        #expect(res1.status.entryCountsByCustomID["ip-1"] == 1)

        // HTTP 304 preserves cached entries
        phase.withLock { $0 = 2 }
        let res2 = await manager.syncNow(for: policy, at: Date(timeIntervalSince1970: 1_760_005_000))
        #expect(res2.bundle.customSubscriptionDomains == ["adguard-custom.org", "bad-custom.example"])

        // Fresh manager reloads custom caches from disk
        let reloaded = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        reloaded.ensureCustomCachesLoaded(for: policy)
        let reloadedStatus = reloaded.currentBundleAndStatus(for: policy)
        #expect(reloadedStatus.bundle.customSubscriptionDomains == ["adguard-custom.org", "bad-custom.example"])
        #expect(reloadedStatus.bundle.customBlockedIPRanges == ["185.107.47.0/24"])

        // Removing a subscription prunes its orphan cache file on next sync
        let orphanFile = root
            .appendingPathComponent("remote-lists", isDirectory: true)
            .appendingPathComponent(RemoteBlocklistSyncManager.customCacheFileName(forID: "ip-1"))
        #expect(FileManager.default.fileExists(atPath: orphanFile.path))

        policy.customSubscriptions = [subDomains]
        _ = await manager.syncNow(for: policy, at: Date(timeIntervalSince1970: 1_760_010_000))
        #expect(!FileManager.default.fileExists(atPath: orphanFile.path))
    }

    @Test("RemoteBlocklistSyncManager verifies manifest.json SHA-256 and refuses sudden drops without manifest attestation")
    func manifestVerificationAndSuddenDropGuard() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-manifest-guard-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let feed = RemoteBlocklistFeed.compiledShortFormVideo
        let primaryFeedURL = "\(RemoteBlocklistFeed.defaultCompiledListsBaseURL)/\(feed.fileName)"
        let fallbackFeedURL = "\(RemoteBlocklistFeed.defaultCompiledListsFallbackBaseURL)/\(feed.fileName)"
        let manifestURL = "\(RemoteBlocklistFeed.defaultCompiledListsBaseURL)/manifest.json"

        let goodPayload = Data((0..<600).map { "d\($0).short.example" }.joined(separator: "\n").utf8)
        let goodSHA = SHA256.hash(data: goodPayload).map { String(format: "%02x", $0) }.joined()
        let tamperedPayload = Data("evil.example\n".utf8)
        let smallPayload = Data("only-one.example\n".utf8)

        let fetcher = CustomSyncMockFetcher()
        let manifestJSON = """
        {"schemaVersion":1,"generatedAt":"2026-12-30T00:00:00Z","feeds":{"\(feed.fileName)":{"sha256":"\(goodSHA)","lineCount":600,"license":"Apache-2.0"}}}
        """
        fetcher.register(manifestURL) { _, _, _ in ConditionalFetchResponse(data: Data(manifestJSON.utf8), statusCode: 200) }
        // Primary serves tampered payload (fails SHA-256), fallback serves verified payload (passes)
        fetcher.register(primaryFeedURL) { _, _, _ in ConditionalFetchResponse(data: tamperedPayload, statusCode: 200) }
        fetcher.register(fallbackFeedURL) { _, _, _ in ConditionalFetchResponse(data: goodPayload, statusCode: 200) }

        let policy = RemoteBlocklistsPolicy(enabledCommunityFeeds: [feed])
        let manager = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        let res1 = await manager.syncNow(for: policy, at: Date(timeIntervalSince1970: 1_760_000_000))
        #expect(res1.status.count(for: feed) == 600)

        // Now manifest is unavailable and upstream suddenly drops from 600 -> 1 entry -> rejected, keeping 600
        let dropFetcher = CustomSyncMockFetcher()
        dropFetcher.register(primaryFeedURL) { _, _, _ in ConditionalFetchResponse(data: smallPayload, statusCode: 200) }
        dropFetcher.register(fallbackFeedURL) { _, _, _ in ConditionalFetchResponse(data: smallPayload, statusCode: 200) }
        let reloaded = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: dropFetcher)
        let res2 = await reloaded.syncNow(for: policy, at: Date(timeIntervalSince1970: 1_760_010_000))
        #expect(res2.status.count(for: feed) == 600)
        #expect(res2.status.lastError?.contains("sudden drop") == true)
    }

    @Test("DoHBypassIPSyncManager syncs VPN IP/CIDR ranges while stripping private/APNs ranges and persists cache")
    func dohSyncVPNIPRanges() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-vpn-sync-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let ipURL = "https://example.org/doh_ips.txt"
        let vpnURL = "https://example.org/vpn_ranges.txt"
        let fetcher = CustomSyncMockFetcher()
        fetcher.register(ipURL) { _, _, _ in ConditionalFetchResponse(data: Data("8.8.8.8\n".utf8), statusCode: 200) }
        fetcher.register(vpnURL) { _, _, _ in
            ConditionalFetchResponse(
                data: Data("# X4BNet\n185.107.47.0/24\n10.0.0.0/8\n17.0.0.0/8\n0.0.0.0/0\n2001:db8::/32\n".utf8),
                statusCode: 200
            )
        }

        let manager = DoHBypassIPSyncManager(
            stateDirectoryURL: root,
            feedURL: URL(string: ipURL)!,
            vpnIPRangesFeedURLs: [URL(string: vpnURL)!],
            fetcher: fetcher
        )
        _ = await manager.syncNow(includeVPNIPRanges: true, at: Date(timeIntervalSince1970: 1_760_000_000))
        #expect(manager.currentVPNIPRanges() == ["185.107.47.0/24", "2001:db8::/32"])

        let reloaded = DoHBypassIPSyncManager(
            stateDirectoryURL: root,
            feedURL: URL(string: ipURL)!,
            vpnIPRangesFeedURLs: [URL(string: vpnURL)!],
            fetcher: fetcher
        )
        #expect(reloaded.currentVPNIPRanges() == ["185.107.47.0/24", "2001:db8::/32"])
    }

    @Test("PFAnchorManager writes <coreguard_vpn_ip_ranges> table, excludes active DNS, flushes states on change, and tears down cleanly")
    func pfVPNIPRangesTableLifecycle() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-pf-vpn-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let runner = VPNPFMockRunner()
        let pf = PFAnchorManager(runner: runner)
        let dns = DNSPolicy(enforcementEnabled: true, provider: .cleanBrowsingFamily, pfPortBlockEnabled: true, blockVPNDatacenterIPRanges: true)

        _ = try pf.sync(
            active: true,
            dnsPolicy: dns,
            dynamicVPNIPRanges: ["185.107.47.0/24", "185.228.168.168", "10.0.0.0/8", "17.0.0.0/8"],
            in: env
        )

        let anchorText = try String(contentsOf: env.pfAnchorURL, encoding: .utf8)
        let tableText = try String(contentsOf: env.vpnIPRangesTableFileURL, encoding: .utf8)
        #expect(anchorText.contains("table <coreguard_vpn_ip_ranges> persist file \"\(env.vpnIPRangesTableFileURL.path)\""))
        #expect(anchorText.contains("block return out quick proto { tcp, udp } from any to <coreguard_vpn_ip_ranges>"))
        // Rule must appear after loopback & allowed DNS pass rules
        let allowedIdx = try #require(anchorText.range(of: "pass out quick proto { tcp, udp } from any to <coreguard_allowed_dns>")?.lowerBound)
        let vpnIdx = try #require(anchorText.range(of: "<coreguard_vpn_ip_ranges>")?.lowerBound)
        #expect(vpnIdx > allowedIdx)
        // Table excludes active DNS IP (185.228.168.168), RFC1918, and Apple APNs
        #expect(tableText.contains("185.107.47.0/24"))
        #expect(!tableText.contains("185.228.168.168"))
        #expect(!tableText.contains("10.0.0.0/8"))
        #expect(!tableText.contains("17.0.0.0/8"))
        #expect(runner.commands.contains { $0.contains("-F") && $0.contains("states") })

        try pf.teardown(in: env)
        #expect(!FileManager.default.fileExists(atPath: env.vpnIPRangesTableFileURL.path))
    }
}

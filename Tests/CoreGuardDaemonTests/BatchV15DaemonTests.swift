import CorePolicy
import Foundation
import OSLog
import Testing
@testable import coreguardd

private final class V15ClockBox: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date
    init(_ start: Date) { self.current = start }
    func now() -> Date { lock.withLock { current } }
    func advance(by seconds: TimeInterval) { lock.withLock { current = current.addingTimeInterval(seconds) } }
}

private final class V15MockDoHTransport: UpstreamDoHTransport, @unchecked Sendable {
    private let lock = NSLock()
    private let handler: @Sendable (DNSQueryInfo, Int) -> Data?
    private(set) var callCount: Int = 0

    init(handler: @escaping @Sendable (DNSQueryInfo, Int) -> Data?) {
        self.handler = handler
    }

    func query(wireQuery: Data, providerURL: String, serverAddresses: [String]) async -> Data? {
        guard let q = DNSWireCodec.parseQuery(wireQuery) else { return nil }
        let idx = lock.withLock { () -> Int in
            callCount += 1
            return callCount
        }
        return handler(q, idx)
    }
}

private final class V15MockRemoteFetcher: RemoteURLFetching, @unchecked Sendable {
    private let lock = NSLock()
    private var responses: [String: (Data, Int)] = [:]
    private(set) var requestedURLs: [String] = []

    func set(_ url: URL, data: Data, status: Int) {
        lock.withLock { responses[url.absoluteString] = (data, status) }
    }

    func fetch(url: URL) async throws -> (data: Data, statusCode: Int) {
        lock.withLock {
            requestedURLs.append(url.absoluteString)
            return responses[url.absoluteString] ?? (Data(), 404)
        }
    }
}

private final class V15MockProcessController: ProcessControlling, @unchecked Sendable {
    var processes: [RunningProcessInfo]
    var killedPIDs: [pid_t] = []

    init(processes: [RunningProcessInfo]) {
        self.processes = processes
    }

    func listRunningProcesses() -> [RunningProcessInfo] { processes }

    func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool {
        killedPIDs.append(pid)
        return true
    }

    func sendSignal(_ signal: Int32, to pid: pid_t, expectedStartSec: UInt64?, expectedStartUsec: UInt64?) -> Bool {
        killedPIDs.append(pid)
        return true
    }
}

private final class V15MockCommandRunner: CommandExecuting, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var invocations: [[String]] = []

    func run(executable: String, arguments: [String]) throws -> CommandResult {
        lock.withLock { invocations.append([executable] + arguments) }
        if arguments == ["-s", "info"] {
            return CommandResult(exitCode: 0, stdout: "Status: Enabled\n", stderr: "")
        }
        if arguments == ["-s", "rules"] {
            return CommandResult(exitCode: 0, stdout: "anchor \"com.blockerlab.coreguard\"\n", stderr: "")
        }
        return CommandResult(exitCode: 0, stdout: "", stderr: "")
    }
}

private func makeV15Query(qname: String, qtype: UInt16 = DNSRecordType.a, txID: UInt16 = 0x1001) -> Data {
    var pkt = Data([
        UInt8((txID >> 8) & 0xFF), UInt8(txID & 0xFF),
        0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ])
    for label in qname.split(separator: ".") {
        pkt.append(UInt8(label.utf8.count))
        pkt.append(contentsOf: label.utf8)
    }
    pkt.append(0)
    pkt.append(UInt8((qtype >> 8) & 0xFF))
    pkt.append(UInt8(qtype & 0xFF))
    pkt.append(contentsOf: [0x00, 0x01])
    return pkt
}

@Suite("v1.5 Daemon Hardening: Serve-Stale DNS, HaGeZi Bypass Domains, PF Gap Fixes & Process Ancestry")
struct BatchV15DaemonTests {
    @Test("LocalDNSProxyServer serves decremented TTLs, RFC 8767 serve-stale with TTL=30 on outage, and deduplicates allowlist PF callbacks")
    func dnsServeStaleAndAllowlistDedup() async throws {
        let clock = V15ClockBox(Date(timeIntervalSince1970: 1_760_000_000))
        let allowUpstream = OSAllocatedUnfairLock(initialState: true)
        let callbackCalls = OSAllocatedUnfairLock(initialState: [[String]]())

        let transport = V15MockDoHTransport { query, _ in
            guard allowUpstream.withLock({ $0 }) else { return nil }
            return DNSWireCodec.buildAddressResponse(for: query, ipv4s: ["93.184.216.34"], ipv6s: [], ttl: 60)
        }

        let proxy = LocalDNSProxyServer(
            port: 0,
            transport: transport,
            staleGraceSeconds: 3600,
            staleResponseTTL: 30,
            staleUpstreamTimeoutSeconds: 0.2,
            optimisticRefreshFraction: 0.0,
            nowProvider: { clock.now() }
        )
        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.dns.provider = .cleanBrowsingFamily
        config.dns.firewallMode = .allowlistOnly
        config.dns.allowedDomains = ["allowed.example"]

        proxy.updatePolicy(
            configuration: config,
            onAllowlistIPsResolved: { ips in
                callbackCalls.withLock { $0.append(ips) }
            }
        )

        // 1. Cold miss fetches upstream and fires PF allowlist callback once.
        let r1 = try #require(await proxy.handleWireQuery(makeV15Query(qname: "allowed.example", txID: 0x0101), isUDP: true))
        #expect(DNSWireCodec.extractMinimumAnswerTTL(r1) == 60)
        #expect(transport.callCount == 1)
        #expect(callbackCalls.withLock { $0.count } == 1)

        // 2. Advance 25s -> fresh cache hit returns decremented TTL (35s), zero upstream calls, zero duplicate PF callback.
        clock.advance(by: 25)
        let r2 = try #require(await proxy.handleWireQuery(makeV15Query(qname: "allowed.example", txID: 0x0102), isUDP: true))
        #expect(DNSWireCodec.extractMinimumAnswerTTL(r2) == 35)
        #expect(transport.callCount == 1)
        #expect(callbackCalls.withLock { $0.count } == 1)

        // 3. Advance past 60s TTL while upstream is down -> RFC 8767 serve-stale returns cached IP with TTL=30!
        allowUpstream.withLock { $0 = false }
        clock.advance(by: 60)
        let r3 = try #require(await proxy.handleWireQuery(makeV15Query(qname: "allowed.example", txID: 0x0103), isUDP: true))
        #expect((r3[3] & 0x0F) == DNSResponseCode.noError)
        #expect(DNSWireCodec.extractAnswerIPAddresses(r3).ipv4s == ["93.184.216.34"])
        #expect(DNSWireCodec.extractMinimumAnswerTTL(r3) == 30)

        // 4. Upstream recovers -> stale hit refreshes synchronously with TTL=60.
        allowUpstream.withLock { $0 = true }
        let r4 = try #require(await proxy.handleWireQuery(makeV15Query(qname: "allowed.example", txID: 0x0104), isUDP: true))
        #expect(DNSWireCodec.extractMinimumAnswerTTL(r4) == 60)
    }

    @Test("DoHBypassIPSyncManager parses wildcard bypass domains, falls back to raw mirror on HTTP 500, and aborts on HTTP 429")
    func dohBypassSyncDomainsAndFallback() async throws {
        let parsed = DoHBypassIPSyncManager.parseBypassDomains(from: """
        # Comment
        *.dns.example.org
        ||sneaky-vpn.net^
        not a domain
        1.2.3.4
        dns.example.org
        clean-proxy.xyz
        """)
        #expect(parsed == ["clean-proxy.xyz", "dns.example.org", "sneaky-vpn.net"])

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-v15-doh-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fetcher = V15MockRemoteFetcher()
        fetcher.set(DoHBypassIPSyncManager.defaultFeedURL, data: Data("err".utf8), status: 500)
        fetcher.set(DoHBypassIPSyncManager.fallbackIPFeedURL, data: Data("45.90.28.0\n".utf8), status: 200)
        fetcher.set(DoHBypassIPSyncManager.defaultDomainFeedURL, data: Data("doh.bad.example\n".utf8), status: 200)

        let manager = DoHBypassIPSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        let ips = await manager.syncNow()
        #expect(ips == ["45.90.28.0"])
        #expect(manager.currentBypassDomains() == ["doh.bad.example"])

        // Reload from disk preserves both IPs and domains
        let reloaded = DoHBypassIPSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        #expect(reloaded.currentIPs() == ["45.90.28.0"])
        #expect(reloaded.currentBypassDomains() == ["doh.bad.example"])

        // HTTP 429 on primary IP feed falls back to a distinct mirror host, while aborting if all hosts return 429
        let rateFetcher = V15MockRemoteFetcher()
        rateFetcher.set(DoHBypassIPSyncManager.defaultFeedURL, data: Data(), status: 429)
        rateFetcher.set(DoHBypassIPSyncManager.fallbackIPFeedURL, data: Data("8.8.4.4\n".utf8), status: 200)
        let rateManager = DoHBypassIPSyncManager(stateDirectoryURL: root, fetcher: rateFetcher)
        let fallbackIPs = await rateManager.syncNow(at: Date().addingTimeInterval(90_000))
        #expect(fallbackIPs == ["8.8.4.4"])
        #expect(rateFetcher.requestedURLs.contains(DoHBypassIPSyncManager.fallbackIPFeedURL.absoluteString))

        let allRateFetcher = V15MockRemoteFetcher()
        allRateFetcher.set(DoHBypassIPSyncManager.defaultFeedURL, data: Data(), status: 429)
        allRateFetcher.set(DoHBypassIPSyncManager.fallbackIPFeedURL, data: Data(), status: 429)
        allRateFetcher.set(DoHBypassIPSyncManager.legacyHaGeZiIPFeedURL, data: Data(), status: 429)
        allRateFetcher.set(DoHBypassIPSyncManager.legacyHaGeZiFallbackIPFeedURL, data: Data(), status: 429)
        let allRateManager = DoHBypassIPSyncManager(
            stateDirectoryURL: root.appendingPathComponent("all429", isDirectory: true),
            fetcher: allRateFetcher
        )
        let tAll = Date().addingTimeInterval(180_000)
        _ = await allRateManager.syncNow(at: tAll)
        #expect(allRateManager.isSyncDue(at: tAll.addingTimeInterval(30 * 60)) == false)
    }

    @Test("PFAnchorManager excludes YouTube override IPs from bypass table and flushes states on dohTableChanged")
    func pfExcludesYouTubeOverrideAndFlushesOnTableChange() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-v15-pf-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let runner = V15MockCommandRunner()
        let pf = PFAnchorManager(runner: runner)
        let dnsPolicy = DNSPolicy(
            enforcementEnabled: true,
            provider: .cleanBrowsingFamily,
            pfPortBlockEnabled: true,
            firewallMode: .strictAntiBypass,
            blockQUICAndDoHBypassIPs: true
        )

        // First sync populates anchor + table with 1.1.1.3 (YT override IP) in dynamic list
        _ = try pf.sync(
            active: true,
            dnsPolicy: dnsPolicy,
            dynamicDoHBypassIPs: ["45.90.28.0", "1.1.1.3"],
            youtubeOverrideDNSIPs: ["1.1.1.3"],
            in: env
        )
        let table1 = try String(contentsOf: env.dohBypassTableFileURL, encoding: .utf8)
        #expect(table1.contains("45.90.28.0"))
        #expect(!table1.contains("1.1.1.3"))

        // Second sync changes ONLY dynamicDoHBypassIPs (rules/pf.conf unchanged) -> must still flush states!
        let beforeCount = runner.invocations.count
        _ = try pf.sync(
            active: true,
            dnsPolicy: dnsPolicy,
            dynamicDoHBypassIPs: ["45.90.28.0", "203.0.113.53"],
            youtubeOverrideDNSIPs: ["1.1.1.3"],
            in: env
        )
        let newCalls = runner.invocations.dropFirst(beforeCount)
        #expect(newCalls.contains { $0.suffix(2) == ["-F", "states"] })
    }

    @Test("ProcessAncestryResolver builds chains, unwraps wrappers, stops cycles, and rejects PID reuse by startTime")
    func processAncestryResolverGuards() {
        let table: [pid_t: ProcessAncestryNode] = [
            10: ProcessAncestryNode(pid: 10, ppid: 1, startSec: 100, processName: "Terminal", displayName: "Terminal", executablePath: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
            20: ProcessAncestryNode(pid: 20, ppid: 10, startSec: 110, processName: "zsh", displayName: "zsh", executablePath: "/bin/zsh"),
            30: ProcessAncestryNode(pid: 30, ppid: 20, startSec: 120, processName: "python3", displayName: "python3", executablePath: "/usr/bin/python3"),
            40: ProcessAncestryNode(pid: 40, ppid: 30, startSec: 130, processName: "Chromium", displayName: "Chromium", executablePath: "/tmp/Chromium"),
            // PID reuse: parent 50 started AFTER child 60 -> must stop walk!
            50: ProcessAncestryNode(pid: 50, ppid: 1, startSec: 500, processName: "FakeParent", displayName: "FakeParent", executablePath: "/tmp/Fake"),
            60: ProcessAncestryNode(pid: 60, ppid: 50, startSec: 200, processName: "Child", displayName: "Child", executablePath: "/tmp/Child"),
            // Cycle: 70 <-> 80
            70: ProcessAncestryNode(pid: 70, ppid: 80, startSec: 10, processName: "A", displayName: "A", executablePath: "/tmp/a"),
            80: ProcessAncestryNode(pid: 80, ppid: 70, startSec: 10, processName: "B", displayName: "B", executablePath: "/tmp/b"),
        ]

        let chain = ProcessAncestryResolver.resolve(for: 40, in: table)
        #expect(chain.displayChain == "Terminal → zsh → python3")
        #expect(chain.nearestNonWrapperParent?.displayName == "Terminal")

        let reusedChain = ProcessAncestryResolver.resolve(for: 60, in: table)
        #expect(reusedChain.ancestors.isEmpty)

        let cycleChain = ProcessAncestryResolver.resolve(for: 70, in: table)
        #expect(cycleChain.ancestors.count == 1)
    }

    @Test("Drop-and-exec quarantine taint blocks DeveloperWorkspace bypass while clean IDE builds stay exempt")
    func ancestryTaintBlocksWorkspaceEscape() {
        let workspacePath = "/Users/dev/Projects"
        var config = PolicyConfiguration.default
        config.appBlocker.protectionMode = .smartProtection
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch
        config.appBlocker.developerWorkspaces = [DeveloperWorkspaceEntry(folderPath: workspacePath)]

        let cleanIDE = RunningProcessInfo(
            pid: 200, ppid: 1, startSec: 100, startUsec: 0,
            executablePath: "/Applications/Xcode.app/Contents/MacOS/Xcode",
            processName: "Xcode", bundleIdentifier: "com.apple.dt.Xcode",
            hasValidCodeSignature: true, hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted, trustOrigin: .developerID(teamID: "59GAB85EFG")
        )
        let cleanTool = RunningProcessInfo(
            pid: 201, ppid: 200, startSec: 110, startUsec: 0,
            executablePath: "\(workspacePath)/mytool",
            processName: "mytool",
            hasValidCodeSignature: false, hasTrustedSigningAuthority: false,
            codeSignatureStatus: .unsignedOrUntrusted, hardlinkCount: 1, hasQuarantineXattr: false
        )
        let quarantinedDropper = RunningProcessInfo(
            pid: 300, ppid: 1, startSec: 100, startUsec: 0,
            executablePath: "/Users/dev/Downloads/Dropper.app/Contents/MacOS/Dropper",
            processName: "Dropper", bundleIdentifier: "com.evil.dropper",
            hasValidCodeSignature: false, hasTrustedSigningAuthority: false,
            codeSignatureStatus: .unsignedOrUntrusted, hasQuarantineXattr: true
        )
        let taintedTool = RunningProcessInfo(
            pid: 301, ppid: 300, startSec: 110, startUsec: 0,
            executablePath: "\(workspacePath)/payload",
            processName: "payload",
            hasValidCodeSignature: false, hasTrustedSigningAuthority: false,
            codeSignatureStatus: .unsignedOrUntrusted, hardlinkCount: 1, hasQuarantineXattr: false
        )

        let controller = V15MockProcessController(processes: [cleanIDE, cleanTool, quarantinedDropper, taintedTool])
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 9999, gracePeriod: 0)
        let outcome = enforcer.enforce(with: config)

        #expect(!controller.killedPIDs.contains(201)) // clean workspace build exempt
        #expect(controller.killedPIDs.contains(301))  // tainted child caught!
        #expect(outcome.terminatedEvents.first { $0.pid == 301 }?.ancestryChain == "Dropper")
    }

    @Test("Circuit-breaker demoteTier6ToAudit preserves auditedDryRunKeys across scans without duplicate spam")
    func demoteTier6AuditDoesNotSpamDuplicates() {
        var config = PolicyConfiguration.default
        config.appBlocker.protectionMode = .smartProtection
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch

        let unknownApp = RunningProcessInfo(
            pid: 450, ppid: 1, startSec: 100, startUsec: 0,
            executablePath: "/Applications/UnknownTool.app/Contents/MacOS/UnknownTool",
            processName: "UnknownTool", bundleIdentifier: "com.example.unknowntool",
            hasValidCodeSignature: false, hasTrustedSigningAuthority: false,
            codeSignatureStatus: .unsignedOrUntrusted
        )
        let controller = V15MockProcessController(processes: [unknownApp])
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 9999, gracePeriod: 0)

        let first = enforcer.enforce(with: config, demoteTier6ToAudit: true)
        let second = enforcer.enforce(with: config, demoteTier6ToAudit: true)
        #expect(first.dryRunAuditEvents.count == 1)
        #expect(second.dryRunAuditEvents.isEmpty)
        #expect(controller.killedPIDs.isEmpty)
    }
}

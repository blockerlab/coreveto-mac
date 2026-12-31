import CorePolicy
import CryptoKit
import Darwin
import Foundation
import os
import Testing
@testable import coreguardd

private func makeM2WireQuery(qname: String, qtype: UInt16, txID: UInt16 = 0x2233) -> Data {
    var data = Data()
    data.append(UInt8(txID >> 8))
    data.append(UInt8(txID & 0xFF))
    data.append(0x01)
    data.append(0x00)
    data.append(0x00); data.append(0x01)
    data.append(0x00); data.append(0x00)
    data.append(0x00); data.append(0x00)
    data.append(0x00); data.append(0x00)
    for label in qname.split(separator: ".") {
        let utf8 = Array(label.utf8)
        data.append(UInt8(utf8.count))
        data.append(contentsOf: utf8)
    }
    data.append(0x00)
    data.append(UInt8(qtype >> 8))
    data.append(UInt8(qtype & 0xFF))
    data.append(0x00); data.append(0x01)
    return data
}

private final class MockDoHTransport: UpstreamDoHTransport, @unchecked Sendable {
    private let lock = NSLock()
    var recordedQueries: [(qname: String, qtype: UInt16, providerURL: String)] = []
    var responder: @Sendable (DNSQueryInfo, String) -> Data?

    init(responder: @escaping @Sendable (DNSQueryInfo, String) -> Data?) {
        self.responder = responder
    }

    func query(wireQuery: Data, providerURL: String, serverAddresses: [String]) async -> Data? {
        guard let parsed = DNSWireCodec.parseQuery(wireQuery) else { return nil }
        lock.withLock {
            recordedQueries.append((parsed.qname, parsed.qtype, providerURL))
        }
        return responder(parsed, providerURL)
    }
}

private final class M2MockProcessController: ProcessControlling, @unchecked Sendable {
    private let lock = NSLock()
    var processes: [RunningProcessInfo] = []
    var signals: [(signal: Int32, pid: pid_t)] = []

    func listRunningProcesses() -> [RunningProcessInfo] {
        lock.withLock { processes }
    }

    @discardableResult
    func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool {
        lock.withLock {
            signals.append((signal, pid))
        }
        return true
    }

    @discardableResult
    func sendSignal(_ signal: Int32, to pid: pid_t, expectedStartSec: UInt64?, expectedStartUsec: UInt64?) -> Bool {
        sendSignal(signal, to: pid)
    }
}

private final class M2ConditionalMockFetcher: RemoteURLFetching, @unchecked Sendable {
    private let lock = NSLock()
    var recordedIfNoneMatch: [String?] = []
    var recordedIfModifiedSince: [String?] = []
    var conditionalResponder: @Sendable (URL, String?, String?) async throws -> ConditionalFetchResponse = { _, _, _ in
        ConditionalFetchResponse(data: Data(), statusCode: 404)
    }
    var downloadAttempts: Int = 0
    var downloadHandler: (@Sendable (Int, URL, URL) async throws -> Int)?

    func fetch(url: URL) async throws -> (data: Data, statusCode: Int) {
        let resp = try await conditionalResponder(url, nil, nil)
        return (resp.data, resp.statusCode)
    }

    func fetchConditional(url: URL, etag: String?, lastModified: String?) async throws -> ConditionalFetchResponse {
        lock.withLock {
            recordedIfNoneMatch.append(etag)
            recordedIfModifiedSince.append(lastModified)
        }
        return try await conditionalResponder(url, etag, lastModified)
    }

    func downloadFile(
        url: URL,
        destinationURL: URL,
        inactivityTimeoutSeconds: TimeInterval,
        totalTimeoutSeconds: TimeInterval,
        maxBytes: Int64,
        onProgress: (@Sendable (_ downloadedBytes: Int64, _ totalBytes: Int64?) -> Void)?
    ) async throws -> Int {
        let attempt = lock.withLock { () -> Int in
            downloadAttempts += 1
            return downloadAttempts
        }
        if let handler = downloadHandler {
            let status = try await handler(attempt, url, destinationURL)
            if (200 ... 299).contains(status),
               let size = (try? FileManager.default.attributesOfItem(atPath: destinationURL.path)[.size] as? NSNumber)?.int64Value
            {
                onProgress?(size, size)
            }
            return status
        }
        return 404
    }
}

private func sendLoopbackUDPQuery(_ query: Data, port: UInt16) throws -> Data {
    let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
    guard fd >= 0 else { throw POSIXError(.EIO) }
    defer { Darwin.close(fd) }

    var timeout = timeval(tv_sec: 2, tv_usec: 0)
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.stride))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.stride)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")

    let sent = query.withUnsafeBytes { raw in
        withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.sendto(fd, raw.baseAddress, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.stride))
            }
        }
    }
    guard sent == query.count else { throw POSIXError(.EIO) }

    var buf = [UInt8](repeating: 0, count: 4096)
    let recvLen = Darwin.recvfrom(fd, &buf, buf.count, 0, nil, nil)
    guard recvLen > 0 else { throw POSIXError(.ETIMEDOUT) }
    return Data(buf.prefix(recvLen))
}

@Suite("Batch M2: Local DoH Proxy, Hardened PF, BootHealthCircuitBreaker, Async Updater & ETag Sync")
struct BatchM2DaemonHardeningTests {
    @Test("LocalDNSProxyServer handles loopback UDP queries, strips HTTPS, chases CNAMEs in AllowlistOnly, and respects Unrestricted YouTube")
    func localDNSProxyLoopbackAndCnameChasing() async throws {
        let transport = MockDoHTransport { query, _ in
            if query.qname == "allowed.example" {
                return DNSWireCodec.buildCnameAndAddressResponse(
                    for: query,
                    cnameTarget: "sub.allowed.example",
                    ipv4s: ["93.184.216.34"],
                    ipv6s: [],
                    ttl: 120
                )
            }
            if query.qname == "cloaked.allowed.example" {
                return DNSWireCodec.buildCnameAndAddressResponse(
                    for: query,
                    cnameTarget: "evil-tracker.net",
                    ipv4s: ["198.51.100.9"],
                    ipv6s: [],
                    ttl: 120
                )
            }
            if query.qname == "www.youtube.com" {
                return DNSWireCodec.buildAddressResponse(
                    for: query,
                    ipv4s: ["142.250.1.1"],
                    ipv6s: [],
                    ttl: 60
                )
            }
            return DNSWireCodec.buildEmptyResponse(for: query, rcode: DNSResponseCode.noError)
        }

        let proxy = LocalDNSProxyServer(port: 0, transport: transport)
        let callbackIPsLock = OSAllocatedUnfairLock(initialState: [String]())

        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.dns.provider = .cleanBrowsingFamily
        config.dns.firewallMode = .allowlistOnly
        config.dns.allowedDomains = ["allowed.example", "www.youtube.com"]
        config.webFilter.allowedWebPatterns = ["allowed.example", "www.youtube.com"]
        config.webFilter.blockedDomains = ["evil-tracker.net"]
        config.browserHardening.youtubeMode = .unrestricted

        proxy.updatePolicy(
            configuration: config,
            remoteBundle: .empty,
            onAllowlistIPsResolved: { ips in
                callbackIPsLock.withLock { list in
                    list.append(contentsOf: ips)
                }
            }
        )
        try proxy.start()
        defer { proxy.stop() }
        let port = proxy.boundPort
        #expect(port > 0)

        // 1. HTTPS (type 65) stripped locally without hitting upstream.
        let httpsResp = try sendLoopbackUDPQuery(makeM2WireQuery(qname: "allowed.example", qtype: DNSRecordType.https, txID: 0x0101), port: port)
        #expect(httpsResp.count >= 12)
        #expect((httpsResp[3] & 0x0F) == DNSResponseCode.noError)
        #expect(httpsResp[7] == 0)

        // 2. Allowed CNAME chain succeeds and fires PF allowlist IP callback.
        let allowedResp = try sendLoopbackUDPQuery(makeM2WireQuery(qname: "allowed.example", qtype: DNSRecordType.a, txID: 0x0102), port: port)
        #expect((allowedResp[3] & 0x0F) == DNSResponseCode.noError)
        #expect(DNSWireCodec.extractAnswerIPAddresses(allowedResp).ipv4s == ["93.184.216.34"])
        #expect(callbackIPsLock.withLock { $0.contains("93.184.216.34") })

        // 3. Disallowed CNAME target under AllowlistOnly is blocked with NXDOMAIN.
        let cloakedResp = try sendLoopbackUDPQuery(makeM2WireQuery(qname: "cloaked.allowed.example", qtype: DNSRecordType.a, txID: 0x0103), port: port)
        #expect((cloakedResp[3] & 0x0F) == DNSResponseCode.nxDomain)

        // 4. YouTube unrestricted override routes CleanBrowsing Family -> adult-filter DoH URL.
        _ = try sendLoopbackUDPQuery(makeM2WireQuery(qname: "www.youtube.com", qtype: DNSRecordType.a, txID: 0x0104), port: port)
        let ytUpstream = transport.recordedQueries.last { $0.qname == "www.youtube.com" }?.providerURL
        #expect(ytUpstream?.contains("adult-filter") == true)
    }

    @Test("PFAnchorManager hardens DoQ (784, 8853), VPN tunnel ports, ICMPv6 NDP/DHCPv6, and dynamic allowlist table")
    func hardenedPFAnchorRulesAndAllowlistIPs() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-pf-m2-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let runner = MockCommandRunner()
        let manager = PFAnchorManager(runner: runner)

        let policy = DNSPolicy(
            enforcementEnabled: true,
            provider: .cleanBrowsingFamily,
            pfPortBlockEnabled: true,
            firewallMode: .allowlistOnly,
            blockQUICAndDoHBypassIPs: true
        )
        let rules = try manager.generateAnchorRules(
            dnsPolicy: policy,
            scheduleActiveBlackout: false,
            blockVPNTunnelPorts: true
        )
        #expect(rules.contains("block return out quick proto { tcp, udp } from any to any port { 53, 853 }"))
        #expect(rules.contains("block return out quick proto { tcp, udp } from any to any port { 784, 8853 }"))
        #expect(rules.contains("block return out quick proto { tcp, udp } from any to any port { 500, 1194, 1701, 1723, 4500, 51820 }"))
        #expect(rules.contains("icmp6-type { routersol, routeradv, neighbrsol, neighbradv }"))
        #expect(rules.contains("546, 547"))

        manager.addAllowlistIPs(["93.184.216.34", "invalid;drop"], in: env)
        let pfctlCalls = runner.recordedInvocations.filter { $0.executable == "/sbin/pfctl" }
        #expect(pfctlCalls.count == 1)
        #expect(pfctlCalls[0].arguments.contains("93.184.216.34"))
        #expect(!pfctlCalls[0].arguments.contains("invalid;drop"))
    }

    @Test("BootHealthCircuitBreaker ignores lockscreen time & untrusted spoofers, trips on verified Apple desktop crash loops, and demotes Tier-6 only")
    func bootCircuitBreakerLockscreenGatingAndTier6Demotion() async {
        let unlockedLock = OSAllocatedUnfairLock(initialState: false)
        let breaker = BootHealthCircuitBreaker(
            daemonStartedAt: Date(timeIntervalSince1970: 1_000),
            systemBootTimestampProvider: { Date(timeIntervalSince1970: 1_000) },
            consoleUnlockedProvider: { unlockedLock.withLock { $0 } }
        )

        let fakeFinder = RunningProcessInfo(
            pid: 500,
            executablePath: "/tmp/FakeFinder.app/Contents/MacOS/Finder",
            processName: "Finder",
            signingIdentifier: "com.apple.finder",
            hasValidCodeSignature: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            hardlinkCount: 1
        )
        #expect(BootHealthCircuitBreaker.isProtectedCriticalDesktopProcess(fakeFinder) == false)

        let verifiedFinderPID1 = RunningProcessInfo(
            pid: 601,
            executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            processName: "Finder",
            signingIdentifier: "com.apple.finder",
            hasValidCodeSignature: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .applePlatform,
            hardlinkCount: 1
        )
        #expect(BootHealthCircuitBreaker.isProtectedCriticalDesktopProcess(verifiedFinderPID1) == true)

        // Lockscreen time (>90s wall time while unlocked == false) must NEVER confirm healthy boot.
        let t0 = Date(timeIntervalSince1970: 1_200)
        let rLocked1 = await breaker.evaluate(runningProcesses: [verifiedFinderPID1], persistedState: BootHealthCircuitBreakerState(), at: t0)
        let rLocked2 = await breaker.evaluate(runningProcesses: [verifiedFinderPID1], persistedState: BootHealthCircuitBreakerState(), at: t0.addingTimeInterval(60))
        let rLocked3 = await breaker.evaluate(runningProcesses: [verifiedFinderPID1], persistedState: BootHealthCircuitBreakerState(), at: t0.addingTimeInterval(120))
        #expect(rLocked1.unlockedDesktopActiveSeconds == 0)
        #expect(rLocked2.unlockedDesktopActiveSeconds == 0)
        #expect(rLocked3.healthyBootConfirmed == false)

        // Unlock desktop, verify healthy-boot accumulates unlocked time, then simulate 3 crash-loops.
        unlockedLock.withLock { $0 = true }
        let tUnlock0 = t0.addingTimeInterval(130)
        _ = await breaker.evaluate(runningProcesses: [verifiedFinderPID1], persistedState: BootHealthCircuitBreakerState(), at: tUnlock0)
        _ = await breaker.evaluate(runningProcesses: [verifiedFinderPID1], persistedState: BootHealthCircuitBreakerState(), at: tUnlock0.addingTimeInterval(50))
        let rHealthy = await breaker.evaluate(runningProcesses: [verifiedFinderPID1], persistedState: BootHealthCircuitBreakerState(), at: tUnlock0.addingTimeInterval(100))
        #expect(rHealthy.unlockedDesktopActiveSeconds >= 90)
        #expect(rHealthy.healthyBootConfirmed == true)

        // 3 consecutive Finder PID changes within 180s -> trips circuit breaker.
        var lastResult = rHealthy
        for idx in 1 ... 3 {
            let nextFinder = RunningProcessInfo(
                pid: pid_t(700 + idx),
                executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                processName: "Finder",
                signingIdentifier: "com.apple.finder",
                hasValidCodeSignature: true,
                codeSignatureStatus: .validTrusted,
                trustOrigin: .applePlatform,
                hardlinkCount: 1
            )
            lastResult = await breaker.evaluate(
                runningProcesses: [nextFinder],
                persistedState: BootHealthCircuitBreakerState(),
                at: tUnlock0.addingTimeInterval(100 + TimeInterval(idx * 5))
            )
        }
        #expect(lastResult.demoteTier6ToAudit == true)
        #expect(lastResult.newlyTrippedReason != nil)

        // Verify ProcessEnforcer with demoteTier6ToAudit = true spares Tier-6 New-App Guard (audit only)
        // while STILL terminating explicit AlwaysBlocked + Anti-Tamper WireGuard!
        let controller = M2MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 810,
                executablePath: "/Applications/UnknownTool.app/Contents/MacOS/UnknownTool",
                processName: "UnknownTool",
                bundleIdentifier: "com.example.unknowntool",
                hasValidCodeSignature: false,
                codeSignatureStatus: .unsignedOrUntrusted,
                trustOrigin: .untrusted
            ),
            RunningProcessInfo(
                pid: 811,
                executablePath: "/Applications/ExplicitBlocked.app/Contents/MacOS/ExplicitBlocked",
                processName: "ExplicitBlocked",
                bundleIdentifier: "com.example.explicitblocked",
                hasValidCodeSignature: false,
                codeSignatureStatus: .unsignedOrUntrusted,
                trustOrigin: .untrusted
            ),
        ]
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 99999, gracePeriod: 0, tamperGracePeriod: 0)
        var config = PolicyConfiguration.default
        config.appBlocker.newAppGuardMode = .lockCompletely
        config.appBlocker.alwaysBlockedAppIdentifiers = ["com.example.explicitblocked"]

        let outcome = enforcer.enforce(with: config, remoteBundle: .empty, demoteTier6ToAudit: true, at: Date())
        #expect(!outcome.sentSIGKILL.contains(810))
        #expect(outcome.dryRunAuditEvents.contains(where: { $0.pid == 810 }))
        #expect(outcome.sentSIGKILL.contains(811))
    }

    @Test("AppUpdateManager supports non-blocking async install status and retries once after download inactivity timeout")
    func asyncUpdaterAndTimeoutRetry() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-upd-m2-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let baseURL = URL(string: "https://gitlab.com/blockerlab/coreguard-mac/-/releases/v9.9.9/downloads")!

        // 1. Async non-blocking start returns immediately with isBusy == true and reaches RestartingRequired.
        let asyncFetcher = M2ConditionalMockFetcher()
        let asyncUpdater = AppUpdateManager(fetcher: asyncFetcher, baseDownloadsURL: baseURL)
        let lifecycle = DaemonLifecycleManager(environment: .testing(rootURL: root))

        let initialStatus = asyncUpdater.startAsyncVerifiedUpdateInstall(
            lifecycle: lifecycle,
            currentVersion: "1.2.0",
            overrideHandler: {
                try? await Task.sleep(for: .milliseconds(120))
                return ReleaseManifest(
                    version: "9.9.9",
                    buildNumber: 99,
                    appBinarySHA256: String(repeating: "a", count: 64),
                    daemonBinarySHA256: String(repeating: "b", count: 64),
                    publishedAtISO8601: "2026-12-01T00:00:00Z",
                    gitlabProject: ReleaseSignatureVerifier.gitlabProject
                )
            }
        )
        #expect(initialStatus.isBusy == true)
        #expect(initialStatus.state == "Downloading")

        var finalStatus = asyncUpdater.currentStatus(currentVersion: "1.2.0")
        for _ in 0 ..< 40 where finalStatus.isBusy {
            try? await Task.sleep(for: .milliseconds(25))
            finalStatus = asyncUpdater.currentStatus(currentVersion: "1.2.0")
        }
        #expect(finalStatus.isBusy == false)
        #expect(finalStatus.state == "RestartingRequired")
        #expect(finalStatus.latestVersion == "9.9.9")

        // 2. Simulated URLError(.timedOut) on attempt 1 retries once (downloadAttempts == 2).
        let retryFetcher = M2ConditionalMockFetcher()
        let dummyZipData = Data("dummy-zip-bytes".utf8)
        let zipSHA = SHA256.hash(data: dummyZipData).map { String(format: "%02x", $0) }.joined()
        retryFetcher.conditionalResponder = { url, _, _ in
            if url.lastPathComponent == "SHA256SUMS.txt" {
                return ConditionalFetchResponse(data: Data("\(zipSHA)  CoreGuard-macOS.zip\n".utf8), statusCode: 200)
            }
            return ConditionalFetchResponse(data: Data(), statusCode: 404)
        }
        retryFetcher.downloadHandler = { attempt, _, destURL in
            if attempt == 1 {
                throw URLError(.timedOut)
            }
            // Write corrupted/non-ditto bytes on attempt 2 so checksum mismatches after confirming retry ran!
            try Data("corrupted-attempt-2".utf8).write(to: destURL)
            return 200
        }
        let retryUpdater = AppUpdateManager(fetcher: retryFetcher, baseDownloadsURL: baseURL)
        await #expect(throws: Error.self) {
            _ = try await retryUpdater.downloadAndInstallVerifiedUpdate(
                lifecycle: lifecycle,
                currentVersion: "1.2.0",
                targetAppBundleURL: root.appendingPathComponent("CoreGuardApp.app", isDirectory: true),
                inactivityTimeoutSeconds: 1
            )
        }
        #expect(retryFetcher.downloadAttempts == 2)
    }

    @Test("RemoteBlocklistSyncManager and DoHBypassIPSyncManager send ETag/Last-Modified and preserve cache on HTTP 304")
    func etagConditionalSyncPreservesCacheOn304() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-etag-m2-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fetcher = M2ConditionalMockFetcher()
        let phaseLock = OSAllocatedUnfairLock(initialState: 1)
        fetcher.conditionalResponder = { url, _, _ in
            let phase = phaseLock.withLock { $0 }
            if phase == 1 {
                if url.lastPathComponent == "adult_domains.txt" {
                    return ConditionalFetchResponse(
                        data: Data("blocked-adult.example\n".utf8),
                        statusCode: 200,
                        etag: "\"etag-adult-v1\"",
                        lastModified: "Wed, 01 Dec 2026 00:00:00 GMT"
                    )
                }
                return ConditionalFetchResponse(
                    data: Data("8.8.8.8\n1.1.1.1\n".utf8),
                    statusCode: 200,
                    etag: "\"etag-doh-v1\"",
                    lastModified: "Wed, 01 Dec 2026 01:00:00 GMT"
                )
            } else {
                return ConditionalFetchResponse(data: Data(), statusCode: 304)
            }
        }

        let remoteSync = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        let dohSync = DoHBypassIPSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        let policy = RemoteBlocklistsPolicy(
            enabled: true,
            syncAdultFeeds: true,
            syncProxyFeeds: false,
            syncAINSFWFeeds: false,
            syncAnonViewerFeeds: false,
            searchEngineFeedMode: .off,
            syncUnmanagedProxyBrowsers: false
        )

        let res1 = await remoteSync.syncNow(for: policy, at: Date(timeIntervalSince1970: 1_750_000_000))
        #expect(res1.bundle.domains == ["blocked-adult.example"])
        let doh1 = await dohSync.syncNow(at: Date(timeIntervalSince1970: 1_750_000_000))
        #expect(doh1 == ["1.1.1.1", "8.8.8.8"])

        phaseLock.withLock { $0 = 2 }

        let res2 = await remoteSync.syncNow(for: policy, at: Date(timeIntervalSince1970: 1_750_010_000))
        #expect(res2.bundle.domains == ["blocked-adult.example"])
        #expect(res2.status.lastError == nil)

        let doh2 = await dohSync.syncNow(at: Date(timeIntervalSince1970: 1_750_010_000))
        #expect(doh2 == ["1.1.1.1", "8.8.8.8"])

        #expect(fetcher.recordedIfNoneMatch.contains("\"etag-adult-v1\""))
        #expect(fetcher.recordedIfNoneMatch.contains("\"etag-doh-v1\""))
        #expect(fetcher.recordedIfModifiedSince.contains("Wed, 01 Dec 2026 00:00:00 GMT"))
    }

    @Test("shouldAutoRepairDaemonBinary skips identical SHA-256 and equal versions")
    func autoRepairDaemonBinarySkipsIdenticalHash() {
        let sameHash = String(repeating: "a", count: 64)
        let otherHash = String(repeating: "b", count: 64)
        // Identical binary must NEVER trigger a self-repair restart loop even if Info.plist > daemonVersion.
        #expect(!DaemonStateActor.shouldAutoRepairDaemonBinary(
            installedSHA256: sameHash,
            bundledSHA256: sameHash.uppercased(),
            currentVersion: "1.11.0",
            bundledVersion: "1.12.0"
        ))
        // Equal versions must not repair even with different hashes.
        #expect(!DaemonStateActor.shouldAutoRepairDaemonBinary(
            installedSHA256: sameHash,
            bundledSHA256: otherHash,
            currentVersion: "1.13.0",
            bundledVersion: "1.13.0"
        ))
        // Downgrades must not repair.
        #expect(!DaemonStateActor.shouldAutoRepairDaemonBinary(
            installedSHA256: sameHash,
            bundledSHA256: otherHash,
            currentVersion: "1.13.0",
            bundledVersion: "1.12.0"
        ))
        // Different binary AND strictly newer version SHOULD repair.
        #expect(DaemonStateActor.shouldAutoRepairDaemonBinary(
            installedSHA256: sameHash,
            bundledSHA256: otherHash,
            currentVersion: "1.12.0",
            bundledVersion: "1.13.0"
        ))
    }

    @Test("AppUpdateManager refuses same-version reinstall and settles async install to Idle")
    func appUpdateSkipsSameVersionReinstall() async throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory
            .appendingPathComponent("cg-same-ver-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        let targetApp = root.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
        let targetAppBin = targetApp.appendingPathComponent("Contents/MacOS/CoreGuardApp")
        try fm.createDirectory(at: targetAppBin.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("existing-installed-app".utf8).write(to: targetAppBin)

        // Build minimal signed release zip with version == currentVersion ("1.13.0").
        let stageDir = root.appendingPathComponent("stage", isDirectory: true)
        let stagedApp = stageDir.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
        let stagedAppBin = stagedApp.appendingPathComponent("Contents/MacOS/CoreGuardApp")
        let stagedDaemonBin = stagedApp.appendingPathComponent("Contents/Helpers/coreguardd")
        try fm.createDirectory(at: stagedAppBin.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.createDirectory(at: stagedDaemonBin.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("incoming-same-version-app".utf8).write(to: stagedAppBin)
        try Data("incoming-same-version-daemon".utf8).write(to: stagedDaemonBin)

        let priv = Curve25519.Signing.PrivateKey()
        let pubB64 = priv.publicKey.rawRepresentation.base64EncodedString()
        let privB64 = priv.rawRepresentation.base64EncodedString()
        let appSHA = try ReleaseSignatureVerifier.sha256Hex(ofFileAt: stagedAppBin)
        let daemonSHA = try ReleaseSignatureVerifier.sha256Hex(ofFileAt: stagedDaemonBin)
        let manifest = ReleaseManifest(
            version: "1.13.0",
            buildNumber: 54,
            appBinarySHA256: appSHA,
            daemonBinarySHA256: daemonSHA,
            publishedAtISO8601: "2026-12-29T00:00:00Z",
            gitlabProject: ReleaseSignatureVerifier.gitlabProject
        )
        let envelope = try ReleaseSignatureVerifier.signManifest(manifest, privateKeyRawBase64: privB64)
        let envelopeData = try JSONEncoder().encode(envelope)
        let stagedSigURL = stageDir.appendingPathComponent("ReleaseSignature.json")
        try envelopeData.write(to: stagedSigURL)

        let zipURL = root.appendingPathComponent("CoreGuard-macOS.zip")
        let dittoProc = Process()
        dittoProc.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        dittoProc.arguments = ["-c", "-k", stageDir.path, zipURL.path]
        try dittoProc.run()
        dittoProc.waitUntilExit()
        #expect(dittoProc.terminationStatus == 0)

        let zipData = try Data(contentsOf: zipURL)
        let zipSHA = SHA256.hash(data: zipData).map { String(format: "%02x", $0) }.joined()
        let fetcher = M2ConditionalMockFetcher()
        fetcher.conditionalResponder = { url, _, _ in
            if url.lastPathComponent == "SHA256SUMS.txt" {
                return ConditionalFetchResponse(data: Data("\(zipSHA)  CoreGuard-macOS.zip\n".utf8), statusCode: 200)
            }
            if url.lastPathComponent == "ReleaseSignature.json" {
                return ConditionalFetchResponse(data: envelopeData, statusCode: 200)
            }
            return ConditionalFetchResponse(data: Data(), statusCode: 404)
        }
        fetcher.downloadHandler = { _, _, destURL in
            try zipData.write(to: destURL)
            return 200
        }

        let lifecycle = DaemonLifecycleManager(environment: .testing(rootURL: root))
        let baseURL = URL(string: "https://gitlab.example/releases/v1.13.0/downloads")!
        let updater = AppUpdateManager(fetcher: fetcher, baseDownloadsURL: baseURL, fallbackBaseDownloadsURL: nil)

        await #expect(throws: AppUpdateError.alreadyUpToDate(version: "1.13.0")) {
            _ = try await updater.downloadAndInstallVerifiedUpdate(
                lifecycle: lifecycle,
                currentVersion: "1.13.0",
                targetAppBundleURL: targetApp,
                publicKeyBase64: pubB64,
                inactivityTimeoutSeconds: 1
            )
        }
        #expect((try? String(contentsOf: targetAppBin, encoding: .utf8)) == "existing-installed-app")

        _ = updater.startAsyncVerifiedUpdateInstall(
            lifecycle: lifecycle,
            currentVersion: "1.13.0",
            targetAppBundleURL: targetApp,
            publicKeyBase64: pubB64,
            inactivityTimeoutSeconds: 1
        )
        var status = updater.currentStatus(currentVersion: "1.13.0")
        for _ in 0 ..< 80 where status.isBusy {
            try? await Task.sleep(for: .milliseconds(25))
            status = updater.currentStatus(currentVersion: "1.13.0")
        }
        #expect(status.state == "UpToDate")
        #expect(status.updateAvailable == false)
        #expect(status.errorMessage == nil)
    }
}

import CorePolicy
import Foundation
import Testing
@testable import coreguardd

private struct V16CommandRunner: CommandExecuting {
    func run(executable: String, arguments: [String]) throws -> CommandResult {
        CommandResult(exitCode: 0)
    }
}

private struct V16PortalChecker: CaptivePortalChecking {
    func checkStatus() async -> CaptivePortalStatus { .clear }
}

private struct V16ProfileInspector: InstalledProfileChecking {
    func installedProfileIdentifiers() -> Set<String> { [] }
}

private final class V16ProcessController: ProcessControlling, @unchecked Sendable {
    var processes: [RunningProcessInfo]
    var killedPIDs: [pid_t] = []

    init(processes: [RunningProcessInfo] = []) {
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

@Suite("v1.6 Daemon: Boot Grace, Auto-Repair Safety, Block Set Enforcement & Frozen Screen")
struct BatchV16DaemonTests {
    @Test("BootHealthCircuitBreaker reports grace remaining seconds during 90s startup window")
    func bootGraceRemainingSeconds() async {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let breaker = BootHealthCircuitBreaker(
            daemonStartedAt: now,
            systemBootTimestampProvider: { now.addingTimeInterval(-300) },
            consoleUnlockedProvider: { true }
        )
        let graceAtStart = await breaker.bootGraceRemainingSeconds(at: now.addingTimeInterval(10))
        #expect(graceAtStart > 70 && graceAtStart <= 80)

        let graceAfter90 = await breaker.bootGraceRemainingSeconds(at: now.addingTimeInterval(100))
        #expect(graceAfter90 == 0)
    }

    @Test("DaemonStateActor enforces Block Set dynamic apps and unlocks Frozen Screen via passcode IPC")
    func blockSetAndFrozenScreenDaemonRoundTrip() async throws {
        let tempRoot = URL(fileURLWithPath: "/tmp/cg-v16-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let targetApp = RunningProcessInfo(
            pid: 777, ppid: 1, startSec: 100, startUsec: 0,
            executablePath: "/Applications/GameApp.app/Contents/MacOS/GameApp",
            processName: "GameApp", bundleIdentifier: "com.example.gameapp",
            hasValidCodeSignature: false, hasTrustedSigningAuthority: false,
            codeSignatureStatus: .unsignedOrUntrusted
        )
        let procController = V16ProcessController(processes: [targetApp])
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: tempRoot),
            runner: V16CommandRunner(),
            captivePortalChecker: V16PortalChecker(),
            profileInspector: V16ProfileInspector(),
            processController: procController
        )
        let stateActor = try DaemonStateActor(
            stateDirectoryPath: tempRoot.appendingPathComponent("state", isDirectory: true).path,
            coordinator: coordinator,
            profileInspector: V16ProfileInspector(),
            enableFileTamperWatcher: false
        )

        // Configure passcode BEFORE enabling restrictions (CoreGuard anti-tamper invariant).
        _ = await stateActor.handle(.submitAction(PolicyActionDTO(.setPasscode(newPasscode: "Pass123456!", currentPasscode: nil))))

        // Add always-block Block Set targeting GameApp
        let set = IndependentBlockSet(
            name: "No Games",
            enabled: true,
            blockedApps: ["com.example.gameapp"],
            budget: .alwaysBlock
        )
        _ = await stateActor.handle(.submitAction(PolicyActionDTO(.upsertBlockSet(set))))
        await stateActor.enforceProcessesNow()
        #expect(procController.killedPIDs.contains(777))

        // Lock Frozen Screen, test wrong vs valid passcode
        _ = await stateActor.handle(.submitAction(PolicyActionDTO(.lockFrozenScreen(until: Date().addingTimeInterval(600)))))

        let badResp = await stateActor.handle(.unlockFrozenScreenWithPasscode("nope"))
        if case .error = badResp { } else { Issue.record("Expected invalid passcode error") }

        let goodResp = await stateActor.handle(.unlockFrozenScreenWithPasscode("Pass123456!"))
        if case let .actionApplied(_, snap) = goodResp {
            #expect(snap.frozenScreen.isActive == false)
        } else {
            Issue.record("Expected Frozen Screen unlock success")
        }

        // requestDaemonSelfRepair in non-root test mode returns graceful message (no crash)
        let repairResp = await stateActor.handle(.requestDaemonSelfRepair)
        if case .actionApplied = repairResp { } else { Issue.record("Expected actionApplied from self-repair") }
    }

    @Test("Intentional restart exemption prevents circuit breaker trip across 3 upgrade restarts")
    func intentionalRestartExemption() {
        let base = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(configuration: .default, cooldown: try! CooldownSettings())
        for i in 0..<3 {
            let t = base.addingTimeInterval(Double(i * 20))
            engine.markIntentionalRestart(at: t)
            let consumed = engine.consumeIntentionalRestartIfRecent(at: t.addingTimeInterval(5))
            #expect(consumed == true)
            #expect(engine.bootCircuitBreaker.recentDaemonBootTimestamps.isEmpty)
            #expect(engine.bootCircuitBreaker.isTripped == false)
        }
        // Stale mark (>90s) is not consumed
        engine.markIntentionalRestart(at: base)
        #expect(engine.consumeIntentionalRestartIfRecent(at: base.addingTimeInterval(120)) == false)
    }

    @Test("LocalDNSProxyServer.updateDynamicBlockedDomains blocks and clears rolling-budget domains immediately")
    func localDNSDynamicBlockedDomains() async throws {
        struct StubTransport: UpstreamDoHTransport {
            func query(wireQuery: Data, providerURL: String, serverAddresses: [String]) async -> Data? {
                guard let q = DNSWireCodec.parseQuery(wireQuery) else { return nil }
                return DNSWireCodec.buildAddressResponse(for: q, ipv4s: ["93.184.216.34"], ipv6s: [], ttl: 60)
            }
        }
        let proxy = LocalDNSProxyServer(port: 0, transport: StubTransport())
        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.dns.provider = .cleanBrowsingFamily
        proxy.updatePolicy(configuration: config)

        func makeQuery(_ host: String) -> Data {
            var pkt = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            for label in host.split(separator: ".") {
                pkt.append(UInt8(label.utf8.count))
                pkt.append(contentsOf: label.utf8)
            }
            pkt.append(contentsOf: [0x00, 0x00, 0x01, 0x00, 0x01])
            return pkt
        }

        proxy.updateDynamicBlockedDomains(["example-rolling.test"])
        let blocked = try #require(await proxy.handleWireQuery(makeQuery("sub.example-rolling.test"), isUDP: true))
        #expect((blocked[3] & 0x0F) == DNSResponseCode.nxDomain)

        proxy.updateDynamicBlockedDomains([])
        let cleared = try #require(await proxy.handleWireQuery(makeQuery("sub.example-rolling.test"), isUDP: true))
        #expect((cleared[3] & 0x0F) == DNSResponseCode.noError)
        #expect(DNSWireCodec.extractAnswerIPAddresses(cleared).ipv4s == ["93.184.216.34"])
    }
}

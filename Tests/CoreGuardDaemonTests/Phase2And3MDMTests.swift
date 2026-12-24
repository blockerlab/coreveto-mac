import Foundation
import Testing
@testable import CorePolicy
@testable import coreguardd

@Suite("Phase 2 & 3 Daemon: MDM Inspector, APNs Parser, Loopback MDM Protocol, Vault & PF Exemption")
struct Phase2And3MDMTests {
    private final class StubFileFlags: FileFlagControlling, @unchecked Sendable {
        var immutablePaths: Set<String> = []
        func setSystemImmutable(_ immutable: Bool, at url: URL) throws {
            if immutable { immutablePaths.insert(url.path) } else { immutablePaths.remove(url.path) }
        }
        func isSystemImmutable(at url: URL) -> Bool {
            immutablePaths.contains(url.path)
        }
    }

    private final class StubRunner: CommandExecuting, @unchecked Sendable {
        var responses: [String: CommandResult] = [:]
        func run(executable: String, arguments: [String]) throws -> CommandResult {
            let key = ([executable] + arguments).joined(separator: " ")
            return responses[key] ?? CommandResult(exitCode: 0, stdout: "", stderr: "")
        }
    }

    @Test("MDMBootStatusInspector parses Apple Silicon Supervised MDM, Bootstrap Token, Volume Owner, and Intel EFI password")
    func mdmBootStatusParsers() {
        let enrollment = MDMBootStatusInspector.parseEnrollmentStatus("""
        Enrolled via DEP: No
        MDM enrollment: Yes (User Approved)
        MDM server: https://127.0.0.1:54443/mdm
        """)
        #expect(enrollment.enrolled == true)
        #expect(enrollment.userApproved == true)
        #expect(enrollment.supervised == true)
        #expect(enrollment.serverURL == "https://127.0.0.1:54443/mdm")

        let unsupervised = MDMBootStatusInspector.parseEnrollmentStatus("""
        Enrolled via DEP: No
        MDM enrollment: No
        """)
        #expect(!unsupervised.enrolled)
        #expect(!unsupervised.supervised)

        let token = MDMBootStatusInspector.parseBootstrapTokenStatus("""
        profiles: Bootstrap Token supported on server: YES
        profiles: Bootstrap Token escrowed to server: YES
        """)
        #expect(token.supported == true)
        #expect(token.escrowed == true)

        #expect(MDMBootStatusInspector.parseFileVaultVolumeOwners("ESCROW\nuser1, Volume Owner, UUID-123\n") == true)
        #expect(MDMBootStatusInspector.parseFileVaultVolumeOwners("") == false)

        #expect(MDMBootStatusInspector.parseIntelFirmwarePasswordCheck("Password Enabled: Yes\n") == true)
        #expect(MDMBootStatusInspector.parseIntelFirmwarePasswordCheck("Password Enabled: No\n") == false)
    }

    @Test("APNSIdentityParser extracts MDM Push Topic and expiration date")
    func apnsIdentityParser() throws {
        let subject = "subject=UID = com.apple.mgmt.External.1234abcd-5678, CN = APSP:1234abcd, C = US\n"
        #expect(APNSIdentityParser.parseAPNSTopic(fromSubject: subject) == "com.apple.mgmt.External.1234abcd-5678")

        let endDate = try #require(APNSIdentityParser.parseOpenSSLEndDate("notAfter=Dec 24 21:00:00 2027 GMT\n"))
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!
        #expect(cal.component(.year, from: endDate) == 2027)
        #expect(cal.component(.month, from: endDate) == 12)
    }

    @Test("LocalMDMProtocolHandler executes full Authenticate -> TokenUpdate -> BootstrapToken -> SecurityInfo -> Arm -> Clear -> CheckOut flow")
    func localMDMProtocolRoundTrip() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let handler = LocalMDMProtocolHandler()

        func encode(_ dict: [String: Any]) throws -> Data {
            try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        }
        func decode(_ data: Data) throws -> [String: Any] {
            try #require(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        }

        // Authenticate
        _ = handler.handleCheckIn(plistData: try encode([
            "MessageType": "Authenticate",
            "UDID": "MAC-UDID-1",
            "Topic": "com.apple.mgmt.External.xyz",
        ]), at: now)
        #expect(handler.state.enrolledDeviceUDID == "MAC-UDID-1")

        // TokenUpdate
        _ = handler.handleCheckIn(plistData: try encode([
            "MessageType": "TokenUpdate",
            "UDID": "MAC-UDID-1",
            "Token": Data([0x01, 0x02, 0x03, 0x04]),
            "PushMagic": "MAGIC-XYZ",
        ]), at: now)
        #expect(handler.state.hasPushToken)
        #expect(handler.vaultData.pushMagic == "MAGIC-XYZ")

        // SetBootstrapToken
        _ = handler.handleCheckIn(plistData: try encode([
            "MessageType": "SetBootstrapToken",
            "BootstrapToken": Data([0xAA, 0xBB]),
        ]), at: now)
        #expect(handler.state.bootstrapTokenEscrowedLocally)

        // Enqueue SetRecoveryLock + SecurityInfo
        handler.enqueue(LocalMDMQueuedCommand(uuid: "CMD-ARM", kind: .setRecoveryLock, newPassword: "CVRL-AAAA-BBBB-CCCC-DDDD-EEEE"))
        let armReq = handler.handleConnect(plistData: try encode(["Status": "Idle"]), at: now)
        let armPlist = try decode(armReq.responseData)
        #expect(armPlist["CommandUUID"] as? String == "CMD-ARM")
        let armCmd = try #require(armPlist["Command"] as? [String: Any])
        #expect(armCmd["RequestType"] as? String == "SetRecoveryLock")

        // Acknowledge Arm -> auto-queues SecurityInfo
        let armAck = handler.handleConnect(plistData: try encode(["Status": "Acknowledged", "CommandUUID": "CMD-ARM"]), at: now)
        #expect(handler.state.recoveryLockVerifiedActive == true)
        let verifyPlist = try decode(armAck.responseData)
        let verifyUUID = try #require(verifyPlist["CommandUUID"] as? String)
        let verifyCmd = try #require(verifyPlist["Command"] as? [String: Any])
        #expect(verifyCmd["RequestType"] as? String == "SecurityInfo")

        // Acknowledge SecurityInfo (RecoveryLock = true)
        _ = handler.handleConnect(plistData: try encode([
            "Status": "Acknowledged",
            "CommandUUID": verifyUUID,
            "SecurityInfo": ["RecoveryLock": true],
        ]), at: now)
        #expect(handler.state.lastSecurityInfoAt == now)
        #expect(handler.state.recoveryLockVerifiedActive == true)

        // CheckOut while armed raises tamper flag!
        let checkout = handler.handleCheckIn(plistData: try encode(["MessageType": "CheckOut"]), at: now)
        #expect(checkout.checkoutTamperDetected == true)
    }

    @Test("RecoveryLockVault falls back to backup copy when primary is missing or corrupt and locks SF_IMMUTABLE")
    func dualSealedRecoveryLockVault() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("coreveto-vault-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }

        let flags = StubFileFlags()
        let vault = RecoveryLockVault(stateDirectoryURL: dir, fileFlags: flags)
        let saved = RecoveryLockVaultData(
            pendingPassword: "CVRL-1111-2222-3333-4444-5555",
            pendingCheckTag: "ABCD1234",
            armedPassword: "CVRL-1111-2222-3333-4444-5555",
            armedCheckTag: "ABCD1234"
        )
        try vault.save(saved, lockImmutable: true)
        #expect(flags.immutablePaths.contains(vault.primaryURL.path))
        #expect(flags.immutablePaths.contains(vault.backupURL.path))

        // Delete primary -> backup rescues the armed password
        try FileManager.default.removeItem(at: vault.primaryURL)
        let recovered = vault.load()
        #expect(recovered.armedPassword == saved.armedPassword)
    }

    @Test("Local Self-MDM enrollment .mobileconfig and PFAnchorManager APNs blackout exemption")
    func enrollmentProfileAndPFAPNSExemption() throws {
        let mdmData = try MobileConfigGenerator.generateLocalSelfMDMEnrollmentProfileData(
            port: 54443,
            apnsTopic: "com.apple.mgmt.External.sample",
            caCertificateDER: Data([0x30, 0x82, 0x01, 0x00])
        )
        let plist = try #require(try PropertyListSerialization.propertyList(from: mdmData, format: nil) as? [String: Any])
        let payloads = try #require(plist["PayloadContent"] as? [[String: Any]])
        let mdmPayload = try #require(payloads.first { ($0["PayloadType"] as? String) == "com.apple.mdm" })
        #expect(mdmPayload["ServerURL"] as? String == "https://127.0.0.1:54443/mdm")
        #expect(mdmPayload["CheckInURL"] as? String == "https://127.0.0.1:54443/checkin")
        #expect((mdmPayload["ServerCapabilities"] as? [String])?.contains("com.apple.mdm.bootstraptoken") == true)

        let pf = PFAnchorManager()
        var dns = DNSPolicy()
        dns.enforcementEnabled = true
        dns.firewallMode = .internetBlackout

        let withoutAPNS = try pf.generateAnchorRules(dnsPolicy: dns, allowRootAPNSForLocalMDM: false)
        #expect(!withoutAPNS.contains("coreguard_apns"))

        let withAPNS = try pf.generateAnchorRules(dnsPolicy: dns, allowRootAPNSForLocalMDM: true)
        #expect(withAPNS.contains("table <coreguard_apns> persist { 17.0.0.0/8 }"))
        let apnsIdx = try #require(withAPNS.range(of: "coreguard_apns")?.lowerBound)
        let blockIdx = try #require(withAPNS.range(of: "block return out quick proto { tcp, udp } from any to any port { 80, 443 }")?.lowerBound)
        #expect(apnsIdx < blockIdx)
    }

    @Test("Safety Interlock 4: DaemonStateActor refuses executeUninstall while Recovery Lock is verified active")
    func atomicPreUninstallDisarmInterlock() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("coreveto-interlock4-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        var engine = PolicyEngine()
        engine.updateLocalSelfMDMState {
            $0.recoveryLockVerifiedActive = true
            $0.apnsTopic = "com.apple.mgmt.External.test"
        }
        let now = Date()
        let req = try engine.submit(.requestUninstall, at: now)
        if case let .queuedPending(change) = req {
            _ = try engine.confirmPendingChange(id: change.id, at: change.readyAt.addingTimeInterval(5))
        }
        let stateURL = dir.appendingPathComponent("state.json")
        try CoreGuardCodec.makePrettyEncoder().encode(engine).write(to: stateURL)

        let actor = try DaemonStateActor(
            stateDirectoryPath: dir.path,
            enableAgentWatchdog: false,
            enableDoHBypassAutoSync: false,
            enableFileTamperWatcher: false
        )
        let resp = await actor.handle(.executeUninstall)
        guard case let .error(message) = resp else {
            Issue.record("Expected executeUninstall to refuse while Recovery Lock is armed")
            return
        }
        #expect(message.contains("Recovery Lock is still active"))
    }
}

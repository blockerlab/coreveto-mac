import Foundation
import Testing
@testable import CorePolicy

@Suite("Phase 2 & 3 Policy: Hardware Boot Lock, Recovery Card Crypto, Pre-Flight Interlocks & APNs Expiry")
struct HardwareBootLockTests {
    @Test("RecoveryLockCardCrypto generates CVRL password, seals/opens round-trip, and rejects wrong passphrase")
    func recoveryLockCardCryptoRoundTrip() throws {
        let password = RecoveryLockCardCrypto.generateRecoveryLockPassword()
        #expect(password.hasPrefix("CVRL-"))
        #expect(password.split(separator: "-").count == 6)

        let tag = RecoveryLockCardCrypto.passwordCheckTag(for: password)
        #expect(tag.count == 8)

        let payload = RecoveryLockCardPayload(
            createdAt: Date(timeIntervalSince1970: 1_760_000_000),
            deviceUDID: "TEST-UDID-1234",
            recoveryLockPassword: password,
            passwordCheckTag: tag
        )
        let card = try RecoveryLockCardCrypto.seal(payload: payload, passphrase: "correct horse battery staple")
        let opened = try RecoveryLockCardCrypto.open(card, passphrase: "correct horse battery staple")
        #expect(opened.recoveryLockPassword == password)
        #expect(opened.passwordCheckTag == tag)
        #expect(opened.deviceUDID == "TEST-UDID-1234")

        #expect(throws: ProfileRecoveryCardError.decryptionFailed) {
            _ = try RecoveryLockCardCrypto.open(card, passphrase: "wrong passphrase")
        }
    }

    @Test("LocalMDMPreFlightReport enforces all 6 safety interlocks independently")
    func preFlightAllSixGates() {
        let now = Date(timeIntervalSince1970: 1_760_000_000)

        let readyBoot = HardwareBootStatus(
            architecture: .appleSilicon,
            macOSVersion: "15.2.0",
            isAppleSiliconRecoveryLockSupported: true,
            isMDMEnrolled: true,
            isUserApprovedMDM: true,
            isSupervised: true,
            bootstrapTokenSupported: true,
            bootstrapTokenEscrowed: true,
            hasFileVaultVolumeOwner: true,
            checkedAt: now
        )
        let readyMDM = LocalSelfMDMState(
            apnsTopic: "com.apple.mgmt.External.abc123",
            apnsCertExpiresAt: now.addingTimeInterval(200 * 86_400),
            enrolledDeviceUDID: "UDID-1",
            hasPushToken: true,
            bootstrapTokenEscrowedLocally: true,
            lastSecurityInfoAt: now.addingTimeInterval(-60),
            recoveryCardVerifiedAt: now.addingTimeInterval(-120),
            recoveryCardCheckTag: "ABCD1234"
        )

        let pass = LocalMDMPreFlightReport.evaluate(bootStatus: readyBoot, localState: readyMDM, at: now)
        #expect(pass.canArmRecoveryLock)
        #expect(pass.blockingReasons.isEmpty)

        // Gate 1: Architecture / OS
        var b1 = readyBoot; b1.isAppleSiliconRecoveryLockSupported = false
        #expect(!LocalMDMPreFlightReport.evaluate(bootStatus: b1, localState: readyMDM, at: now).canArmRecoveryLock)

        // Gate 2: Supervised + push token
        var b2 = readyBoot; b2.isSupervised = false
        #expect(!LocalMDMPreFlightReport.evaluate(bootStatus: b2, localState: readyMDM, at: now).canArmRecoveryLock)

        var m2 = readyMDM; m2.hasPushToken = false
        #expect(!LocalMDMPreFlightReport.evaluate(bootStatus: readyBoot, localState: m2, at: now).canArmRecoveryLock)

        // Gate 3: Bootstrap Token
        var b3 = readyBoot; b3.bootstrapTokenEscrowed = false
        var m3 = readyMDM; m3.bootstrapTokenEscrowedLocally = false
        #expect(!LocalMDMPreFlightReport.evaluate(bootStatus: b3, localState: m3, at: now).canArmRecoveryLock)

        // Gate 4: Volume Owner
        var b4 = readyBoot; b4.hasFileVaultVolumeOwner = false
        #expect(!LocalMDMPreFlightReport.evaluate(bootStatus: b4, localState: readyMDM, at: now).canArmRecoveryLock)

        // Gate 5: APNs cert > 30d & fresh SecurityInfo check-in
        var m5a = readyMDM; m5a.apnsCertExpiresAt = now.addingTimeInterval(20 * 86_400)
        #expect(!LocalMDMPreFlightReport.evaluate(bootStatus: readyBoot, localState: m5a, at: now).canArmRecoveryLock)

        var m5b = readyMDM; m5b.lastSecurityInfoAt = now.addingTimeInterval(-3600)
        #expect(!LocalMDMPreFlightReport.evaluate(bootStatus: readyBoot, localState: m5b, at: now).canArmRecoveryLock)

        // Gate 6: Recovery Lock Card verified
        var m6 = readyMDM; m6.recoveryCardVerifiedAt = nil
        #expect(!LocalMDMPreFlightReport.evaluate(bootStatus: readyBoot, localState: m6, at: now).canArmRecoveryLock)
    }

    @Test("LocalSelfMDMState enforces 30-day warning and 7-day auto-disarm dead-man thresholds")
    func apnsExpiryThresholds() {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var mdm = LocalSelfMDMState(
            apnsTopic: "com.apple.mgmt.External.test",
            apnsCertExpiresAt: now.addingTimeInterval(45 * 86_400),
            recoveryLockVerifiedActive: true
        )
        #expect(!mdm.isAPNSExpiringSoon(at: now))
        #expect(!mdm.requiresAutoDisarmForAPNSExpiry(at: now))

        mdm.apnsCertExpiresAt = now.addingTimeInterval(20 * 86_400)
        #expect(mdm.isAPNSExpiringSoon(at: now))
        #expect(!mdm.requiresAutoDisarmForAPNSExpiry(at: now))

        mdm.apnsCertExpiresAt = now.addingTimeInterval(6 * 86_400)
        #expect(mdm.isAPNSExpiringSoon(at: now))
        #expect(mdm.requiresAutoDisarmForAPNSExpiry(at: now))

        mdm.recoveryLockVerifiedActive = false
        #expect(!mdm.requiresAutoDisarmForAPNSExpiry(at: now))
    }

    @Test("PolicyEngine tightens hardware boot lock mode immediately and requires Critical cooldown to lower or disarm")
    func policyEngineHardwareBootLockCooldowns() throws {
        let base = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine()
        _ = try engine.submit(.setCriticalMinimumDelay(4 * 3600), at: base)

        let toPartner = try engine.submit(.setHardwareBootLockMode(.partnerMDM), at: base)
        guard case .appliedImmediately = toPartner else {
            Issue.record("Expected tightening to partnerMDM to apply immediately")
            return
        }
        let toLocal = try engine.submit(.setHardwareBootLockMode(.localSelfMDM), at: base.addingTimeInterval(2))
        guard case .appliedImmediately = toLocal else {
            Issue.record("Expected tightening to localSelfMDM to apply immediately")
            return
        }

        let downgrade = try engine.submit(.setHardwareBootLockMode(.off), at: base.addingTimeInterval(4))
        guard case let .queuedPending(downgradeChange) = downgrade else {
            Issue.record("Expected lowering hardware boot lock mode to queue critical cooldown")
            return
        }
        #expect(downgradeChange.tier == .critical)

        let disarm = try engine.submit(.requestDisarmHardwareRecoveryLock, at: base.addingTimeInterval(6))
        guard case let .queuedPending(disarmChange) = disarm else {
            Issue.record("Expected disarm request to queue critical cooldown")
            return
        }
        #expect(disarmChange.tier == .critical)
        #expect(engine.recoveryLockDisarmAuthorizedAt == nil)

        _ = try engine.confirmPendingChange(id: disarmChange.id, at: base.addingTimeInterval(6 + 4 * 3600 + 5))
        #expect(engine.recoveryLockDisarmAuthorizedAt != nil)
    }
}

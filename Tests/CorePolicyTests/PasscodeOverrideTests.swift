import CryptoKit
import Foundation
import Testing
@testable import CorePolicy

@Suite("SHA-256 Emergency Override Passcode")
struct PasscodeOverrideTests {
    private let baseTime = Date(timeIntervalSince1970: 1_700_000_000)

    @Test("Computes salted SHA-256 digest and verifies in constant time")
    func saltedSHA256Verification() throws {
        let salt = Data(repeating: 0xAB, count: 32)
        let digest = try PasscodeDigest.create(passcode: "correct-horse-battery", salt: salt)

        var expectedInput = salt
        expectedInput.append(Data("correct-horse-battery".utf8))
        let expectedHex = SHA256.hash(data: expectedInput).map { String(format: "%02x", $0) }.joined()

        #expect(digest.hashHex == expectedHex)
        #expect(digest.verify(passcode: "correct-horse-battery") == true)
        #expect(digest.verify(passcode: "wrong-passcode") == false)
        #expect(digest.verify(passcode: "") == false)

        // Random salts produce distinct hashes for identical inputs
        let digestA = try PasscodeDigest.create(passcode: "same-secret")
        let digestB = try PasscodeDigest.create(passcode: "same-secret")
        #expect(digestA.saltHex != digestB.saltHex)
        #expect(digestA.hashHex != digestB.hashHex)

        #expect(throws: PolicyError.emptyPasscode) {
            _ = try PasscodeDigest.create(passcode: "")
        }
    }

    @Test("Valid passcode overrides pending critical change before cooldown elapses")
    func validPasscodeOverridesImmediately() throws {
        let cooldown = try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 28_800)
        var engine = try PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: cooldown,
            passcode: "emergency-99"
        )

        guard case let .queuedPending(change) = try engine.submit(.setDNSEnforcement(false), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        let entry = try engine.overridePendingChange(
            id: change.id,
            passcode: "emergency-99",
            at: baseTime.addingTimeInterval(5)
        )
        #expect(entry.kind == .overriddenWithPasscode)
        #expect(engine.configuration.dns.enforcementEnabled == false)
        #expect(engine.pendingChanges.isEmpty)
    }

    @Test("Invalid passcode keeps pending change active and logs failed attempt")
    func invalidPasscodeRejectedAndAudited() throws {
        var engine = try PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 14_400),
            passcode: "real-secret"
        )

        guard case let .queuedPending(change) = try engine.submit(.requestUninstall, at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        #expect(throws: PolicyError.invalidPasscode) {
            _ = try engine.overridePendingChange(id: change.id, passcode: "guess-1", at: baseTime.addingTimeInterval(10))
        }

        #expect(engine.isUninstallAuthorized == false)
        #expect(engine.pendingChanges.count == 1)
        #expect(engine.auditLog.last?.kind == .overrideFailedInvalidPasscode)

        // Valid passcode still succeeds afterwards
        let entry = try engine.overridePendingChange(
            id: change.id,
            passcode: "real-secret",
            at: baseTime.addingTimeInterval(20)
        )
        #expect(entry.kind == .uninstallAuthorized)
        #expect(engine.isUninstallAuthorized == true)
    }

    @Test("Rejects passcode override when no passcode is configured or when request is expired")
    func missingPasscodeOrExpiredRequest() throws {
        var noPasscodeEngine = PolicyEngine(configuration: .recommendedHardened)
        guard case let .queuedPending(change1) = try noPasscodeEngine.submit(.setDNSEnforcement(false), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        #expect(throws: PolicyError.noPasscodeConfigured) {
            _ = try noPasscodeEngine.overridePendingChange(id: change1.id, passcode: "anything", at: baseTime)
        }

        var engine = try PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 300),
            passcode: "secret"
        )
        guard case let .queuedPending(change2) = try engine.submit(.setDNSEnforcement(false), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        let pastExpiration = baseTime.addingTimeInterval(300 + 1_801)
        #expect(throws: PolicyError.confirmationWindowExpired) {
            _ = try engine.overridePendingChange(id: change2.id, passcode: "secret", at: pastExpiration)
        }
        #expect(engine.configuration.dns.enforcementEnabled == true)
    }

    @Test("Adding an override passcode while shields are already active requires critical cooldown")
    func preventsInstantPasscodeMintingWhileLocked() throws {
        let cooldown = try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        let outcome = try engine.submit(
            .setPasscode(newPasscode: "bypass-attempt", currentPasscode: nil),
            at: baseTime
        )
        guard case let .queuedPending(change) = outcome else {
            Issue.record("Expected queuedPending when setting a new passcode while restrictions are active")
            return
        }

        #expect(change.tier == .critical)
        #expect(change.readyAt == baseTime.addingTimeInterval(14_400))
        #expect(engine.passcodeDigest == nil)

        try engine.confirmPendingChange(id: change.id, at: baseTime.addingTimeInterval(14_400))
        #expect(engine.verifyPasscode("bypass-attempt") == true)
    }

    @Test("Changing or clearing passcode succeeds immediately with current passcode, or queues critical cooldown without it")
    func changingAndClearingPasscode() throws {
        var engine = PolicyEngine()
        // Immediate setup when no restrictions are active yet
        let setupOutcome = try engine.submit(.setPasscode(newPasscode: "alpha", currentPasscode: nil), at: baseTime)
        if case .appliedImmediately = setupOutcome {} else {
            Issue.record("Expected immediate passcode setup on clean baseline")
        }

        _ = try engine.submit(.setDNSEnforcement(true), at: baseTime)

        #expect(throws: PolicyError.invalidPasscode) {
            _ = try engine.submit(.setPasscode(newPasscode: "beta", currentPasscode: "wrong"), at: baseTime)
        }
        #expect(engine.auditLog.last?.kind == .overrideFailedInvalidPasscode)

        let updateOutcome = try engine.submit(.setPasscode(newPasscode: "beta", currentPasscode: "alpha"), at: baseTime)
        if case .appliedImmediately = updateOutcome {} else {
            Issue.record("Expected immediate update when current passcode matches")
        }
        #expect(engine.verifyPasscode("beta") == true)
        #expect(engine.verifyPasscode("alpha") == false)

        let clearQueued = try engine.submit(.clearPasscode(currentPasscode: nil), at: baseTime)
        guard case let .queuedPending(clearChange) = clearQueued else {
            Issue.record("Expected critical cooldown when clearing passcode without supplying it")
            return
        }
        #expect(clearChange.tier == .critical)
    }
}

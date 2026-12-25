import Foundation
import Testing
@testable import CorePolicy

@Suite("Phase 1 Accountability: Custodian Crypto, Witness Validation & Policy Engine")
struct AccountabilityTests {
    @Test("CustodianCrypto generates keypair, signs/verifies one-time token, rejects tamper/wrongID/expiry, and emits zero-URL offline HTML")
    func custodianCryptoRoundTrip() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let changeID = UUID()
        let otherID = UUID()

        let pair = CustodianCrypto.generateKeypair()
        #expect(CustodianCrypto.validatePublicKeyBase64(pair.publicKeyBase64) != nil)
        #expect(CustodianCrypto.keyFingerprint(forPublicKeyBase64: pair.publicKeyBase64) == pair.fingerprint)
        #expect(pair.fingerprint.count == 8)

        let challenge = try #require(
            CustodianCrypto.buildChallenge(changeID: changeID, publicKeyBase64: pair.publicKeyBase64, validForMinutes: 30, at: now)
        )
        #expect(challenge.hasPrefix("CV1:\(pair.fingerprint):\(changeID.uuidString.uppercased()):"))

        let token = try CustodianCrypto.signChallenge(challenge, privateKeyRawBase64: pair.privateKeyRawBase64)
        #expect(token.hasPrefix("CVTOK1."))

        // Valid
        #expect(CustodianCrypto.verifyUnlockToken(token, forChangeID: changeID, publicKeyBase64: pair.publicKeyBase64, at: now))

        // Wrong change ID rejected
        #expect(!CustodianCrypto.verifyUnlockToken(token, forChangeID: otherID, publicKeyBase64: pair.publicKeyBase64, at: now))

        // Expired token rejected
        #expect(!CustodianCrypto.verifyUnlockToken(token, forChangeID: changeID, publicKeyBase64: pair.publicKeyBase64, at: now.addingTimeInterval(3600)))

        // Tampered token rejected
        let tampered = token.dropLast(2) + (token.hasSuffix("AA") ? "BB" : "AA")
        #expect(!CustodianCrypto.verifyUnlockToken(String(tampered), forChangeID: changeID, publicKeyBase64: pair.publicKeyBase64, at: now))

        // Wrong key rejected
        let otherPair = CustodianCrypto.generateKeypair()
        #expect(!CustodianCrypto.verifyUnlockToken(token, forChangeID: changeID, publicKeyBase64: otherPair.publicKeyBase64, at: now))

        // Offline HTML is self-contained with zero external URLs
        let html = CustodianCrypto.generateOfflineCustodianHTML(
            privateKeyJWKJSON: pair.privateKeyJWKJSON,
            fingerprint: pair.fingerprint,
            label: "Alex <Partner>"
        )
        #expect(html.contains("crypto.subtle.sign"))
        #expect(html.contains("P-256"))
        #expect(html.contains(pair.fingerprint))
        #expect(html.contains("Alex &lt;Partner&gt;"))
        #expect(!html.contains("http://"))
        #expect(!html.contains("https://"))
    }

    @Test("WitnessWebhookValidator accepts HTTPS URLs and rejects HTTP, empty, malformed, and oversized URLs")
    func witnessWebhookValidation() {
        #expect(WitnessWebhookValidator.validateHTTPSURL("https://ntfy.example/topic123") == "https://ntfy.example/topic123")
        #expect(WitnessWebhookValidator.validateHTTPSURL("  https://hooks.example.org/cv  ") == "https://hooks.example.org/cv")
        #expect(WitnessWebhookValidator.validateHTTPSURL("http://ntfy.example/topic123") == nil)
        #expect(WitnessWebhookValidator.validateHTTPSURL("") == nil)
        #expect(WitnessWebhookValidator.validateHTTPSURL("not-a-url") == nil)
        #expect(WitnessWebhookValidator.validateHTTPSURL("https://example.org/\(String(repeating: "a", count: 520))") == nil)
        #expect(WitnessWebhookValidator.validateHTTPSURL("https://example.org/bad\nline") == nil)
    }

    @Test("PolicyConfiguration legacy decode defaults accountability cleanly and PolicyEngine enforces asymmetric cooldowns & custodian override")
    func policyEngineAccountabilityAndOverride() throws {
        // Legacy AccountabilitySettings partial JSON defaults cleanly
        let decoded = try JSONDecoder().decode(AccountabilitySettings.self, from: Data("{}".utf8))
        #expect(decoded.custodianPublicKeyBase64 == nil)
        #expect(decoded.witnessWebhookURL == nil)
        #expect(decoded.witnessNotifyOnTamper == true)
        #expect(decoded.commitmentNote.isEmpty)
        #expect(decoded.cooldownReflectionSeconds == 0)

        let baseTime = Date(timeIntervalSince1970: 1_760_500_000)
        var engine = PolicyEngine()
        _ = try engine.submit(.setDNSEnforcement(true), at: baseTime)
        _ = try engine.submit(.setStandardDelay(900), at: baseTime)
        _ = try engine.submit(.setCriticalMinimumDelay(4 * 3600), at: baseTime)

        let pair = CustodianCrypto.generateKeypair()
        // Setting custodian for the first time applies immediately
        let addCustodian = try engine.submit(.setCustodianPublicKey(publicKeyBase64: pair.publicKeyBase64, label: "Sam"), at: baseTime)
        guard case .appliedImmediately = addCustodian else {
            Issue.record("Expected initial custodian setup to apply immediately")
            return
        }
        #expect(engine.configuration.accountability.hasCustodianConfigured)

        // Removing custodian queues Critical cooldown
        let removeCustodian = try engine.submit(.setCustodianPublicKey(publicKeyBase64: nil, label: nil), at: baseTime.addingTimeInterval(5))
        guard case let .queuedPending(custodianChange) = removeCustodian else {
            Issue.record("Expected removing custodian to queue critical cooldown")
            return
        }
        #expect(custodianChange.tier == .critical)

        // Setting webhook applies immediately; turning off tamper flag queues Critical cooldown
        let setHook = try engine.submit(
            .setWitnessWebhook(
                url: "https://ntfy.example/coreveto-test",
                notifyOnTamper: true,
                notifyOnCooldown: true,
                notifyOnOverride: true,
                notifyOnUninstall: true
            ),
            at: baseTime.addingTimeInterval(10)
        )
        guard case .appliedImmediately = setHook else {
            Issue.record("Expected initial webhook setup to apply immediately")
            return
        }
        let loosenHook = try engine.submit(
            .setWitnessWebhook(
                url: "https://ntfy.example/coreveto-test",
                notifyOnTamper: false,
                notifyOnCooldown: true,
                notifyOnOverride: true,
                notifyOnUninstall: true
            ),
            at: baseTime.addingTimeInterval(15)
        )
        guard case let .queuedPending(hookChange) = loosenHook else {
            Issue.record("Expected disabling tamper notification to queue critical cooldown")
            return
        }
        #expect(hookChange.tier == .critical)

        // Commitment note & reflection pause tighten immediately, loosen via standard cooldown
        _ = try engine.submit(.setCommitmentNote("Stay focused on deep work"), at: baseTime.addingTimeInterval(20))
        _ = try engine.submit(.setCooldownReflectionSeconds(60), at: baseTime.addingTimeInterval(20))
        #expect(engine.configuration.accountability.commitmentNote == "Stay focused on deep work")
        #expect(engine.configuration.accountability.cooldownReflectionSeconds == 60)

        let clearNote = try engine.submit(.setCommitmentNote(""), at: baseTime.addingTimeInterval(25))
        let lowerPause = try engine.submit(.setCooldownReflectionSeconds(30), at: baseTime.addingTimeInterval(25))
        guard case let .queuedPending(noteChange) = clearNote,
              case let .queuedPending(pauseChange) = lowerPause
        else {
            Issue.record("Expected clearing note / lowering pause to queue standard cooldown")
            return
        }
        #expect(noteChange.tier == .standard)
        #expect(pauseChange.tier == .standard)

        // Invalid custodian token is rejected and audited
        #expect(throws: PolicyError.invalidCustodianToken) {
            _ = try engine.overridePendingChangeWithCustodianToken(
                id: custodianChange.id,
                token: "CVTOK1.12345.bad",
                at: baseTime.addingTimeInterval(30)
            )
        }
        #expect(engine.auditLog.contains { $0.kind == .overrideFailedInvalidPasscode })

        // Valid custodian token overrides the pending change immediately
        let challenge = try #require(
            CustodianCrypto.buildChallenge(changeID: custodianChange.id, publicKeyBase64: pair.publicKeyBase64, at: baseTime.addingTimeInterval(30))
        )
        let validToken = try CustodianCrypto.signChallenge(challenge, privateKeyRawBase64: pair.privateKeyRawBase64)
        let entry = try engine.overridePendingChangeWithCustodianToken(
            id: custodianChange.id,
            token: validToken,
            at: baseTime.addingTimeInterval(30)
        )
        #expect(entry.kind == .overriddenWithPasscode)
        #expect(entry.summary.contains("Custodian token unlocked"))
        #expect(!engine.configuration.accountability.hasCustodianConfigured)

        // Local reflection note records cleanly
        let noteEntry = engine.recordLocalReflectionNote(changeSummary: "Clear commitment note", note: "Testing reflection audit", at: baseTime.addingTimeInterval(40))
        #expect(noteEntry?.summary.contains("Testing reflection audit") == true)
    }

    @Test("Unlock pause supports 5-second slider stepping, defaults to Critical-only, and obeys asymmetric cooldown")
    func unlockPauseSliderAndCriticalOnlyDefaults() throws {
        #expect(AccountabilitySettings.normalizeReflectionSeconds(-10) == 0)
        #expect(AccountabilitySettings.normalizeReflectionSeconds(0) == 0)
        #expect(AccountabilitySettings.normalizeReflectionSeconds(4) == 5)
        #expect(AccountabilitySettings.normalizeReflectionSeconds(10) == 10)
        #expect(AccountabilitySettings.normalizeReflectionSeconds(15) == 15)
        #expect(AccountabilitySettings.normalizeReflectionSeconds(30) == 30)
        #expect(AccountabilitySettings.normalizeReflectionSeconds(60) == 60)
        #expect(AccountabilitySettings.normalizeReflectionSeconds(120) == 60)

        // Legacy JSON missing cooldownReflectionCriticalOnly defaults to true
        let legacyJSON = Data(#"{"commitmentNote":"","cooldownReflectionSeconds":15}"#.utf8)
        let decoded = try CoreGuardCodec.makeDecoder().decode(AccountabilitySettings.self, from: legacyJSON)
        #expect(decoded.cooldownReflectionSeconds == 15)
        #expect(decoded.cooldownReflectionCriticalOnly == true)

        var engine = PolicyEngine(configuration: .recommendedHardened)
        let t0 = Date(timeIntervalSince1970: 1_760_700_000)
        _ = try engine.submit(.setCooldownReflectionSeconds(15), at: t0)
        #expect(engine.configuration.accountability.cooldownReflectionSeconds == 15)

        // Widening scope to all pending unlocks applies immediately
        let widen = try engine.submit(.setCooldownReflectionCriticalOnly(false), at: t0.addingTimeInterval(1))
        guard case .appliedImmediately = widen else {
            Issue.record("Expected immediate apply when widening unlock pause to all unlocks")
            return
        }
        #expect(engine.configuration.accountability.cooldownReflectionCriticalOnly == false)

        // Narrowing back to Critical-only while pause > 0 and restricted requires Standard cooldown
        let narrow = try engine.submit(.setCooldownReflectionCriticalOnly(true), at: t0.addingTimeInterval(2))
        guard case let .queuedPending(narrowChange) = narrow else {
            Issue.record("Expected Standard cooldown when narrowing unlock pause to Critical-only")
            return
        }
        #expect(narrowChange.tier == .standard)
        try engine.confirmPendingChange(id: narrowChange.id, at: narrowChange.readyAt)
        #expect(engine.configuration.accountability.cooldownReflectionCriticalOnly == true)
    }
}

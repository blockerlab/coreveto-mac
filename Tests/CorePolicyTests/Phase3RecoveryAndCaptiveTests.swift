import CorePolicy
import Foundation
import Testing

@Suite("Phase 3: Profile Recovery Card & Captive Portal Defaults")
struct Phase3RecoveryAndCaptiveTests {
    @Test("ProfileRecoveryCardCrypto seals and opens removal passcodes and rejects wrong passphrases or tampering")
    func recoveryCardRoundTripAndSecurity() throws {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let payload = ProfileRecoveryCardPayload(
            createdAt: now,
            dnsRemovalPasscode: "CG-DNS-1234-ABCD",
            browserRemovalPasscode: "CG-BRW-9876-WXYZ"
        )

        #expect(throws: ProfileRecoveryCardError.emptyPassphrase) {
            _ = try ProfileRecoveryCardCrypto.seal(payload: payload, passphrase: "   ")
        }

        let card = try ProfileRecoveryCardCrypto.seal(payload: payload, passphrase: "my-offline-recovery-key")
        let opened = try ProfileRecoveryCardCrypto.open(card, passphrase: "my-offline-recovery-key")
        #expect(opened.dnsRemovalPasscode == "CG-DNS-1234-ABCD")
        #expect(opened.browserRemovalPasscode == "CG-BRW-9876-WXYZ")
        #expect(abs(opened.createdAt.timeIntervalSince(now)) < 1.0)

        #expect(throws: ProfileRecoveryCardError.decryptionFailed) {
            _ = try ProfileRecoveryCardCrypto.open(card, passphrase: "wrong-passphrase")
        }

        // Tampering with ciphertext bytes fails AES-GCM tag authentication.
        var cipherBytes = try #require(Data(base64Encoded: card.ciphertextBase64))
        cipherBytes[cipherBytes.count / 2] ^= 0xFF
        let tampered = EncryptedProfileRecoveryCard(
            schemaVersion: card.schemaVersion,
            createdAt: card.createdAt,
            saltBase64: card.saltBase64,
            iterations: card.iterations,
            ciphertextBase64: cipherBytes.base64EncodedString()
        )
        #expect(throws: ProfileRecoveryCardError.decryptionFailed) {
            _ = try ProfileRecoveryCardCrypto.open(tampered, passphrase: "my-offline-recovery-key")
        }
    }

    @Test("DNSPolicy defaults captivePortalBypassAllowed to true while decoding legacy JSON cleanly")
    func dnsPolicyCaptivePortalDefaultsAndDecoding() throws {
        let fresh = DNSPolicy()
        #expect(fresh.captivePortalBypassAllowed == true)
        #expect(PolicyConfiguration.recommendedHardened.dns.captivePortalBypassAllowed == true)

        // Legacy JSON missing captivePortalBypassAllowed, firewallMode, blockQUICAndDoHBypassIPs, allowedDomains
        let legacyJSON = """
        {
            "enforcementEnabled": true,
            "provider": { "cleanBrowsingFamily": {} },
            "pfPortBlockEnabled": true
        }
        """
        let decodedLegacy = try JSONDecoder().decode(DNSPolicy.self, from: Data(legacyJSON.utf8))
        #expect(decodedLegacy.captivePortalBypassAllowed == true)
        #expect(decodedLegacy.enforcementEnabled == true)

        // Explicit false value is preserved across encode/decode
        let strictOff = DNSPolicy(enforcementEnabled: true, pfPortBlockEnabled: true, captivePortalBypassAllowed: false)
        let data = try JSONEncoder().encode(strictOff)
        let decodedExplicit = try JSONDecoder().decode(DNSPolicy.self, from: data)
        #expect(decodedExplicit.captivePortalBypassAllowed == false)
    }
}

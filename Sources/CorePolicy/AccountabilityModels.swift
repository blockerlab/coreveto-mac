import CryptoKit
import Foundation

/// Privacy-safe accountability and unlock safeguard settings.
/// Only public keys and optional user-supplied webhook URLs are stored locally.
public struct AccountabilitySettings: Codable, Equatable, Sendable {
    public static let maxLabelLength = 40
    public static let maxWebhookURLLength = 512
    public static let maxCommitmentNoteLength = 280

    public var custodianPublicKeyBase64: String?
    public var custodianLabel: String?
    public var witnessWebhookURL: String?
    public var witnessNotifyOnTamper: Bool
    public var witnessNotifyOnCooldown: Bool
    public var witnessNotifyOnOverride: Bool
    public var witnessNotifyOnUninstall: Bool
    public var commitmentNote: String
    public var cooldownReflectionSeconds: Int
    public var cooldownReflectionCriticalOnly: Bool
    public var hardwareBootLockMode: HardwareBootLockMode

    public init(
        custodianPublicKeyBase64: String? = nil,
        custodianLabel: String? = nil,
        witnessWebhookURL: String? = nil,
        witnessNotifyOnTamper: Bool = true,
        witnessNotifyOnCooldown: Bool = true,
        witnessNotifyOnOverride: Bool = true,
        witnessNotifyOnUninstall: Bool = true,
        commitmentNote: String = "",
        cooldownReflectionSeconds: Int = 0,
        cooldownReflectionCriticalOnly: Bool = true,
        hardwareBootLockMode: HardwareBootLockMode = .off
    ) {
        self.custodianPublicKeyBase64 = Self.normalizeOptional(custodianPublicKeyBase64, maxLength: 256)
        self.custodianLabel = Self.normalizeOptional(custodianLabel, maxLength: Self.maxLabelLength)
        self.witnessWebhookURL = Self.normalizeOptional(witnessWebhookURL, maxLength: Self.maxWebhookURLLength)
        self.witnessNotifyOnTamper = witnessNotifyOnTamper
        self.witnessNotifyOnCooldown = witnessNotifyOnCooldown
        self.witnessNotifyOnOverride = witnessNotifyOnOverride
        self.witnessNotifyOnUninstall = witnessNotifyOnUninstall
        self.commitmentNote = Self.normalizeCommitmentNote(commitmentNote)
        self.cooldownReflectionSeconds = Self.normalizeReflectionSeconds(cooldownReflectionSeconds)
        self.cooldownReflectionCriticalOnly = cooldownReflectionCriticalOnly
        self.hardwareBootLockMode = hardwareBootLockMode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.custodianPublicKeyBase64 = Self.normalizeOptional(
            try c.decodeIfPresent(String.self, forKey: .custodianPublicKeyBase64),
            maxLength: 256
        )
        self.custodianLabel = Self.normalizeOptional(
            try c.decodeIfPresent(String.self, forKey: .custodianLabel),
            maxLength: Self.maxLabelLength
        )
        self.witnessWebhookURL = Self.normalizeOptional(
            try c.decodeIfPresent(String.self, forKey: .witnessWebhookURL),
            maxLength: Self.maxWebhookURLLength
        )
        self.witnessNotifyOnTamper = try c.decodeIfPresent(Bool.self, forKey: .witnessNotifyOnTamper) ?? true
        self.witnessNotifyOnCooldown = try c.decodeIfPresent(Bool.self, forKey: .witnessNotifyOnCooldown) ?? true
        self.witnessNotifyOnOverride = try c.decodeIfPresent(Bool.self, forKey: .witnessNotifyOnOverride) ?? true
        self.witnessNotifyOnUninstall = try c.decodeIfPresent(Bool.self, forKey: .witnessNotifyOnUninstall) ?? true
        self.commitmentNote = Self.normalizeCommitmentNote(
            try c.decodeIfPresent(String.self, forKey: .commitmentNote) ?? ""
        )
        self.cooldownReflectionSeconds = Self.normalizeReflectionSeconds(
            try c.decodeIfPresent(Int.self, forKey: .cooldownReflectionSeconds) ?? 0
        )
        self.cooldownReflectionCriticalOnly = try c.decodeIfPresent(Bool.self, forKey: .cooldownReflectionCriticalOnly) ?? true
        self.hardwareBootLockMode = try c.decodeIfPresent(HardwareBootLockMode.self, forKey: .hardwareBootLockMode) ?? .off
    }

    public var hasCustodianConfigured: Bool {
        guard let key = custodianPublicKeyBase64 else { return false }
        return CustodianCrypto.validatePublicKeyBase64(key) != nil
    }

    public var hasWitnessWebhookConfigured: Bool {
        guard let url = witnessWebhookURL else { return false }
        return WitnessWebhookValidator.validateHTTPSURL(url) != nil
    }

    public var custodianFingerprint: String? {
        guard let key = custodianPublicKeyBase64 else { return nil }
        return CustodianCrypto.keyFingerprint(forPublicKeyBase64: key)
    }

    public var hasAnyAccountabilityFeatureActive: Bool {
        hasCustodianConfigured
            || hasWitnessWebhookConfigured
            || !commitmentNote.isEmpty
            || cooldownReflectionSeconds > 0
            || hardwareBootLockMode != .off
    }

    public static func normalizeOptional(_ raw: String?, maxLength: Int) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return String(trimmed.prefix(maxLength))
    }

    public static func normalizeCommitmentNote(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return String(trimmed.prefix(maxCommitmentNoteLength))
    }

    public static func normalizeReflectionSeconds(_ raw: Int) -> Int {
        let clamped = min(60, max(0, raw))
        return ((clamped + 2) / 5) * 5
    }
}

/// Strict validator for user-supplied Witness webhook URLs (HTTPS only, no control chars).
public enum WitnessWebhookValidator {
    public static func validateHTTPSURL(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed.count <= AccountabilitySettings.maxWebhookURLLength,
              !trimmed.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
              let url = URL(string: trimmed),
              url.scheme?.lowercased() == "https",
              let host = url.host,
              !host.isEmpty
        else {
            return nil
        }
        return trimmed
    }
}

/// Offline P-256 ECDSA challenge-response custodian crypto (zero server, zero private key stored on Mac).
public enum CustodianCrypto {
    public struct GeneratedKeypair: Sendable {
        public let publicKeyBase64: String
        public let privateKeyRawBase64: String
        public let privateKeyJWKJSON: String
        public let fingerprint: String
    }

    public enum CustodianError: Error, LocalizedError, Sendable {
        case invalidChallengeFormat
        case invalidPrivateKey

        public var errorDescription: String? {
            switch self {
            case .invalidChallengeFormat:
                return "Invalid custodian challenge format."
            case .invalidPrivateKey:
                return "Invalid P-256 custodian private key."
            }
        }
    }

    public static func generateKeypair() -> GeneratedKeypair {
        let privateKey = P256.Signing.PrivateKey()
        let pubX963 = privateKey.publicKey.x963Representation
        let pubRaw = privateKey.publicKey.rawRepresentation
        let privRaw = privateKey.rawRepresentation

        let publicKeyBase64 = pubX963.base64EncodedString()
        let privateKeyRawBase64 = privRaw.base64EncodedString()
        let fingerprint = computeFingerprintHex(fromX963: pubX963)

        let x = base64URLEncode(pubRaw.prefix(32))
        let y = base64URLEncode(pubRaw.suffix(32))
        let d = base64URLEncode(privRaw)

        let jwkDict: [String: String] = [
            "kty": "EC",
            "crv": "P-256",
            "x": x,
            "y": y,
            "d": d,
        ]
        let jwkData = (try? JSONSerialization.data(withJSONObject: jwkDict, options: [.sortedKeys])) ?? Data("{}".utf8)
        let jwkJSON = String(decoding: jwkData, as: UTF8.self)

        return GeneratedKeypair(
            publicKeyBase64: publicKeyBase64,
            privateKeyRawBase64: privateKeyRawBase64,
            privateKeyJWKJSON: jwkJSON,
            fingerprint: fingerprint
        )
    }

    public static func validatePublicKeyBase64(_ raw: String) -> P256.Signing.PublicKey? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let data = Data(base64Encoded: trimmed),
              data.count == 65,
              let pubKey = try? P256.Signing.PublicKey(x963Representation: data)
        else {
            return nil
        }
        return pubKey
    }

    public static func keyFingerprint(forPublicKeyBase64 raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(base64Encoded: trimmed),
              data.count == 65,
              (try? P256.Signing.PublicKey(x963Representation: data)) != nil
        else {
            return nil
        }
        return computeFingerprintHex(fromX963: data)
    }

    public static func buildChallenge(
        changeID: UUID,
        publicKeyBase64: String,
        validForMinutes: Int = 60,
        at now: Date = Date()
    ) -> String? {
        guard let fp = keyFingerprint(forPublicKeyBase64: publicKeyBase64) else {
            return nil
        }
        let minutes = max(5, min(1_440, validForMinutes))
        let expiryMinute = Int64(ceil((now.timeIntervalSince1970 + Double(minutes * 60)) / 60.0))
        return "CV1:\(fp):\(changeID.uuidString.uppercased()):\(expiryMinute)"
    }

    public static func signChallenge(
        _ challenge: String,
        privateKeyRawBase64: String
    ) throws -> String {
        let trimmedChallenge = challenge.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmedChallenge.split(separator: ":")
        guard parts.count == 4,
              parts[0] == "CV1",
              parts[1].count == 8,
              UUID(uuidString: String(parts[2])) != nil,
              let expiryMinute = Int64(parts[3])
        else {
            throw CustodianError.invalidChallengeFormat
        }
        guard let keyData = Data(base64Encoded: privateKeyRawBase64.trimmingCharacters(in: .whitespacesAndNewlines)),
              let privateKey = try? P256.Signing.PrivateKey(rawRepresentation: keyData)
        else {
            throw CustodianError.invalidPrivateKey
        }
        let signature = try privateKey.signature(for: Data(trimmedChallenge.utf8))
        return "CVTOK1.\(expiryMinute).\(base64URLEncode(signature.rawRepresentation))"
    }

    public static func verifyUnlockToken(
        _ rawToken: String,
        forChangeID changeID: UUID,
        publicKeyBase64: String,
        at now: Date = Date()
    ) -> Bool {
        guard let pubKey = validatePublicKeyBase64(publicKeyBase64),
              let fp = keyFingerprint(forPublicKeyBase64: publicKeyBase64)
        else {
            return false
        }

        let trimmed = rawToken.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              parts[0] == "CVTOK1",
              let expiryMinute = Int64(parts[1]),
              let sigData = base64URLDecode(String(parts[2])),
              sigData.count == 64,
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: sigData)
        else {
            return false
        }

        let expiresAt = Date(timeIntervalSince1970: Double(expiryMinute * 60))
        guard expiresAt >= now, expiresAt <= now.addingTimeInterval(24 * 3_600 + 120) else {
            return false
        }

        let canonical = "CV1:\(fp):\(changeID.uuidString.uppercased()):\(expiryMinute)"
        return pubKey.isValidSignature(signature, for: Data(canonical.utf8))
    }

    /// Generates a self-contained offline HTML signer using WebCrypto ECDSA P-256 / SHA-256.
    /// Contains zero external URLs or network calls.
    public static func generateOfflineCustodianHTML(
        privateKeyJWKJSON: String,
        fingerprint: String,
        label: String?
    ) -> String {
        let safeLabel = escapeHTML(AccountabilitySettings.normalizeOptional(label, maxLength: AccountabilitySettings.maxLabelLength) ?? "Trusted Custodian")
        let safeFP = escapeHTML(fingerprint.uppercased())
        return """
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
          <title>CoreVeto Offline Custodian Signer</title>
          <style>
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f3f4f6; color: #111827; display: flex; justify-content: center; padding: 36px 16px; margin: 0; }
            .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 24px 28px; max-width: 520px; width: 100%; box-shadow: 0 4px 16px rgba(0,0,0,0.06); }
            h1 { font-size: 20px; margin: 0 0 6px; }
            .meta { font-size: 13px; color: #4b5563; margin: 0 0 18px; }
            code { background: #f3f4f6; padding: 2px 6px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
            label { display: block; font-size: 13px; font-weight: 600; margin: 14px 0 6px; }
            textarea { width: 100%; box-sizing: border-box; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; padding: 10px; border: 1px solid #d1d5db; border-radius: 8px; }
            button { margin-top: 12px; background: #2563eb; color: #fff; border: none; border-radius: 8px; padding: 9px 14px; font-size: 13px; font-weight: 600; cursor: pointer; }
            button.secondary { background: #e5e7eb; color: #111827; margin-left: 8px; }
            #status { margin-top: 10px; font-size: 13px; min-height: 18px; }
            .err { color: #b91c1c; }
            .ok { color: #047857; }
          </style>
        </head>
        <body>
          <main class="card">
            <h1>CoreVeto Custodian Signer</h1>
            <p class="meta">Custodian: <strong>\(safeLabel)</strong> &middot; Key Fingerprint: <code>CV1:\(safeFP)</code><br/>100% offline. Keep this file private — it holds the unlock signing key.</p>
            <label for="challenge">Paste Challenge Code (CV1:...)</label>
            <textarea id="challenge" rows="2" placeholder="CV1:\(safeFP):XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX:00000000"></textarea>
            <div>
              <button id="signBtn" type="button">Generate One-Time Unlock Token</button>
              <button id="copyBtn" type="button" class="secondary">Copy Token</button>
            </div>
            <label for="token">Unlock Token (CVTOK1...)</label>
            <textarea id="token" rows="3" readonly></textarea>
            <div id="status"></div>
          </main>
          <script>
          (function () {
            "use strict";
            const KEY_JWK = \(privateKeyJWKJSON);
            const EXPECTED_FP = "\(safeFP)";

            function b64urlEncode(bytes) {
              let bin = "";
              for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
              return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
            }

            const statusEl = document.getElementById("status");
            const tokenEl = document.getElementById("token");

            function setStatus(msg, isErr) {
              statusEl.textContent = msg;
              statusEl.className = isErr ? "err" : "ok";
            }

            document.getElementById("signBtn").addEventListener("click", async () => {
              try {
                const raw = document.getElementById("challenge").value.trim();
                const parts = raw.split(":");
                if (parts.length !== 4 || parts[0] !== "CV1" || parts[1].toUpperCase() !== EXPECTED_FP) {
                  setStatus("Challenge does not match this custodian key fingerprint (" + EXPECTED_FP + ").", true);
                  return;
                }
                const expiry = Number(parts[3]);
                if (!Number.isInteger(expiry) || expiry <= 0) {
                  setStatus("Invalid challenge expiry timestamp.", true);
                  return;
                }
                const cryptoKey = await crypto.subtle.importKey(
                  "jwk",
                  KEY_JWK,
                  { name: "ECDSA", namedCurve: "P-256" },
                  false,
                  ["sign"]
                );
                const encoded = new TextEncoder().encode(raw);
                const sigBuf = await crypto.subtle.sign(
                  { name: "ECDSA", hash: "SHA-256" },
                  cryptoKey,
                  encoded
                );
                tokenEl.value = "CVTOK1." + parts[3] + "." + b64urlEncode(new Uint8Array(sigBuf));
                setStatus("One-time unlock token generated offline.", false);
              } catch (e) {
                setStatus("Failed to sign challenge: " + (e && e.message ? e.message : String(e)), true);
              }
            });

            document.getElementById("copyBtn").addEventListener("click", async () => {
              if (!tokenEl.value) return;
              try {
                await navigator.clipboard.writeText(tokenEl.value);
                setStatus("Copied token to clipboard.", false);
              } catch (_err) {
                tokenEl.select();
                setStatus("Select and copy the token above.", false);
              }
            });
          })();
          </script>
        </body>
        </html>
        """
    }

    private static func computeFingerprintHex(fromX963 data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.prefix(4).map { String(format: "%02X", $0) }.joined()
    }

    private static func base64URLEncode<S: DataProtocol>(_ bytes: S) -> String {
        Data(bytes)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func base64URLDecode(_ raw: String) -> Data? {
        var str = raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = str.count % 4
        if rem != 0 {
            str += String(repeating: "=", count: 4 - rem)
        }
        return Data(base64Encoded: str)
    }

    private static func escapeHTML(_ raw: String) -> String {
        raw
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }
}

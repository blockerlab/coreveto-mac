import CorePolicy
import CryptoKit
import Foundation
import Testing

@Suite("Ed25519 Release Signature & Semantic Version Verification")
struct ReleaseSignatureTests {
    @Test("SemanticVersion parses 2/3-part strings, strips v-prefix, and orders monotonically")
    func semanticVersionParsingAndOrdering() {
        #expect(SemanticVersion("1.0") == SemanticVersion(major: 1, minor: 0, patch: 0))
        #expect(SemanticVersion("v1.0.1") == SemanticVersion(major: 1, minor: 0, patch: 1))
        #expect(SemanticVersion("1.0.1-beta.1") == SemanticVersion(major: 1, minor: 0, patch: 1))
        #expect(SemanticVersion("abc") == nil)
        #expect(SemanticVersion("1") == nil)

        #expect(SemanticVersion("1.0.0")! < SemanticVersion("1.0.1")!)
        #expect(SemanticVersion("1.0.9")! < SemanticVersion("1.1.0")!)
        #expect(SemanticVersion("1.9.9")! < SemanticVersion("2.0.0")!)
    }

    @Test("ReleaseSignatureVerifier validates signed bundles and rejects tampering, wrong keys, and downgrades")
    func signVerifyTamperAndDowngradeProtection() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-relsig-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let appURL = root.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let helpersDir = appURL.appendingPathComponent("Contents/Helpers", isDirectory: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: helpersDir, withIntermediateDirectories: true)

        let appBinaryURL = macOSDir.appendingPathComponent("CoreGuardApp", isDirectory: false)
        let daemonBinaryURL = helpersDir.appendingPathComponent("coreguardd", isDirectory: false)
        try Data("official-app-macho-v102".utf8).write(to: appBinaryURL)
        try Data("official-daemon-macho-v102".utf8).write(to: daemonBinaryURL)

        let signingKey = Curve25519.Signing.PrivateKey()
        let publicKeyBase64 = signingKey.publicKey.rawRepresentation.base64EncodedString()
        let privateKeyBase64 = signingKey.rawRepresentation.base64EncodedString()

        let manifest = ReleaseManifest(
            version: "1.0.2",
            buildNumber: 19,
            appBinarySHA256: try ReleaseSignatureVerifier.sha256Hex(ofFileAt: appBinaryURL),
            daemonBinarySHA256: try ReleaseSignatureVerifier.sha256Hex(ofFileAt: daemonBinaryURL),
            publishedAtISO8601: "2026-11-25T22:00:00Z",
            gitlabProject: ReleaseSignatureVerifier.gitlabProject
        )
        let envelope = try ReleaseSignatureVerifier.signManifest(manifest, privateKeyRawBase64: privateKeyBase64)
        let sigURL = root.appendingPathComponent("ReleaseSignature.json", isDirectory: false)
        try JSONEncoder().encode(envelope).write(to: sigURL)

        let verified = try ReleaseSignatureVerifier.verifyBundle(
            at: appURL,
            signatureFileURL: sigURL,
            minimumVersion: "1.0.1",
            publicKeyBase64: publicKeyBase64
        )
        #expect(verified == manifest)

        // Downgrade below minimumVersion must fail
        #expect(throws: ReleaseSignatureError.downgradeRejected(incoming: "1.0.2", current: "1.0.5")) {
            try ReleaseSignatureVerifier.verifyBundle(
                at: appURL,
                signatureFileURL: sigURL,
                minimumVersion: "1.0.5",
                publicKeyBase64: publicKeyBase64
            )
        }

        // Wrong public key must fail
        let wrongPub = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString()
        #expect(throws: ReleaseSignatureError.invalidSignature) {
            try ReleaseSignatureVerifier.verifyBundle(
                at: appURL,
                signatureFileURL: sigURL,
                minimumVersion: "1.0.1",
                publicKeyBase64: wrongPub
            )
        }

        // Tampering with either binary must fail
        try Data("tampered-daemon-binary".utf8).write(to: daemonBinaryURL)
        #expect(throws: ReleaseSignatureError.binaryHashMismatch(component: "coreguardd")) {
            try ReleaseSignatureVerifier.verifyBundle(
                at: appURL,
                signatureFileURL: sigURL,
                minimumVersion: "1.0.1",
                publicKeyBase64: publicKeyBase64
            )
        }

        try Data("tampered-app-binary".utf8).write(to: appBinaryURL)
        #expect(throws: ReleaseSignatureError.binaryHashMismatch(component: "CoreGuardApp")) {
            try ReleaseSignatureVerifier.verifyBundle(
                at: appURL,
                signatureFileURL: sigURL,
                minimumVersion: "1.0.1",
                publicKeyBase64: publicKeyBase64
            )
        }
    }

    @Test("ReleaseSignatureVerifier accepts both coreguard-mac and coreveto-mac GitLab projects for Stage 1 upgrade bridge")
    func acceptsRenamedGitLabProjectManifest() throws {
        let signingKey = Curve25519.Signing.PrivateKey()
        let publicKeyBase64 = signingKey.publicKey.rawRepresentation.base64EncodedString()
        let privateKeyBase64 = signingKey.rawRepresentation.base64EncodedString()

        let manifest = ReleaseManifest(
            version: "1.7.0",
            buildNumber: 43,
            appBinarySHA256: String(repeating: "a", count: 64),
            daemonBinarySHA256: String(repeating: "b", count: 64),
            publishedAtISO8601: "2026-12-23T22:00:00Z",
            gitlabProject: "blockerlab/coreveto-mac"
        )
        let envelope = try ReleaseSignatureVerifier.signManifest(manifest, privateKeyRawBase64: privateKeyBase64)
        let data = try JSONEncoder().encode(envelope)
        let verified = try ReleaseSignatureVerifier.verifyEnvelopeData(
            data,
            minimumVersion: "1.6.1",
            publicKeyBase64: publicKeyBase64
        )
        #expect(verified.gitlabProject == "blockerlab/coreveto-mac")
    }
}

import Foundation
import Testing
@testable import CorePolicy
@testable import coreguardd

@Suite("Phase 1 Daemon: Witness Notifier, Offline Tripwire, Commitment Note & MDM Restrictions")
struct Phase1AccountabilityDaemonTests {
    private final class StubFileFlags: FileFlagControlling, @unchecked Sendable {
        var immutablePaths: Set<String> = []
        func setSystemImmutable(_ immutable: Bool, at url: URL) throws {
            if immutable { immutablePaths.insert(url.path) } else { immutablePaths.remove(url.path) }
        }
        func isSystemImmutable(at url: URL) -> Bool {
            immutablePaths.contains(url.path)
        }
    }

    @Test("detectOfflineImmutableTamper reports only existing files missing SF_IMMUTABLE")
    func offlineImmutableTripwire() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("coreveto-tripwire-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let lockedFile = dir.appendingPathComponent("locked.json")
        let strippedFile = dir.appendingPathComponent("stripped.plist")
        let missingFile = dir.appendingPathComponent("missing.conf")
        try Data("ok".utf8).write(to: lockedFile)
        try Data("tampered".utf8).write(to: strippedFile)

        let flags = StubFileFlags()
        flags.immutablePaths.insert(lockedFile.path)

        let detected = DaemonStateActor.detectOfflineImmutableTamper(
            in: [lockedFile, strippedFile, missingFile],
            fileFlags: flags
        )
        #expect(detected == ["stripped.plist"])
    }

    @Test("WitnessNotifier builds ntfy plain-text and generic JSON webhook requests and rejects HTTP")
    func witnessNotifierRequestBuilder() throws {
        let now = Date(timeIntervalSince1970: 1_760_600_000)

        #expect(WitnessNotifier.buildRequest(urlString: "http://ntfy.example/topic", kind: .tamperDetected, summary: "x", at: now) == nil)

        let ntfyReq = try #require(
            WitnessNotifier.buildRequest(
                urlString: "https://ntfy.example/coreveto-room",
                kind: .tamperDetected,
                summary: "Line1\nLine2",
                at: now
            )
        )
        #expect(ntfyReq.httpMethod == "POST")
        #expect(ntfyReq.value(forHTTPHeaderField: "Content-Type")?.contains("text/plain") == true)
        #expect(ntfyReq.value(forHTTPHeaderField: "Title") == "CoreVeto: Tamper Detected")
        let ntfyBody = String(decoding: try #require(ntfyReq.httpBody), as: UTF8.self)
        #expect(ntfyBody.contains("Line1 Line2"))
        #expect(!ntfyBody.contains("\n"))

        let jsonReq = try #require(
            WitnessNotifier.buildRequest(
                urlString: "https://hooks.example.org/witness",
                kind: .overrideUsed,
                summary: "Custodian override",
                at: now
            )
        )
        #expect(jsonReq.value(forHTTPHeaderField: "Content-Type")?.contains("application/json") == true)
        let decoded = try JSONDecoder().decode(WitnessPayload.self, from: try #require(jsonReq.httpBody))
        #expect(decoded.app == "CoreVeto")
        #expect(decoded.event == "override_used")
        #expect(decoded.summary == "Custodian override")
        #expect(decoded.text.contains("Custodian override"))
        #expect(decoded.content.contains("Custodian override"))
    }

    @Test("BrowserPolicyWriter includes commitmentNote and MDM restrictions profile disables Erase All Content and Settings")
    func commitmentNoteAndMDMRestrictions() throws {
        var config = PolicyConfiguration.default
        config.accountability.commitmentNote = "Remember why you started."
        let managed = BrowserPolicyWriter.buildCompanionManagedPolicy(for: config)
        #expect(managed["commitmentNote"] as? String == "Remember why you started.")

        let mdmData = try MobileConfigGenerator.generateMDMRestrictionsProfileData(
            blockEraseAllContentAndSettings: true,
            disallowRemoval: true,
            removalPasscode: "secret123"
        )
        let plist = try #require(try PropertyListSerialization.propertyList(from: mdmData, format: nil) as? [String: Any])
        #expect(plist["PayloadIdentifier"] as? String == "com.blockerlab.coreguard.mdm.restrictions")
        #expect(plist["HasRemovalPasscode"] as? Bool == true)
        let payloads = try #require(plist["PayloadContent"] as? [[String: Any]])
        let restrictions = try #require(payloads.first { ($0["PayloadType"] as? String) == "com.apple.applicationaccess" })
        #expect(restrictions["allowEraseContentAndSettings"] as? Bool == false)

        // Ensure unsupervised DNS profile remains untouched (no applicationaccess payload)
        let dnsGenerator = MobileConfigGenerator()
        let dnsData = try dnsGenerator.generateProfileData(for: .cleanBrowsingFamily)
        let dnsPlist = try #require(try PropertyListSerialization.propertyList(from: dnsData, format: nil) as? [String: Any])
        let dnsPayloads = try #require(dnsPlist["PayloadContent"] as? [[String: Any]])
        #expect(!dnsPayloads.contains { ($0["PayloadType"] as? String) == "com.apple.applicationaccess" })
    }
}

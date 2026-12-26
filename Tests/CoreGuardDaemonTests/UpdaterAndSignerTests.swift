import CorePolicy
import CryptoKit
import Foundation
import os
import Testing
@testable import coreguardd

private final class UpdaterMockCommandRunner: CommandExecuting, @unchecked Sendable {
    private let lock = NSLock()
    var recorded: [(executable: String, arguments: [String], standardInput: String?)] = []

    func run(executable: String, arguments: [String]) throws -> CommandResult {
        try run(executable: executable, arguments: arguments, standardInput: nil)
    }

    func run(executable: String, arguments: [String], standardInput: Data?) throws -> CommandResult {
        let stdinText = standardInput.map { String(decoding: $0, as: UTF8.self) }
        lock.withLock {
            recorded.append((executable, arguments, stdinText))
        }
        return CommandResult(exitCode: 0)
    }
}

private final class UpdaterMockFileFlags: FileFlagControlling, @unchecked Sendable {
    func setSystemImmutable(_ immutable: Bool, at url: URL) throws {}
    func isSystemImmutable(at url: URL) -> Bool { false }
}

private final class UpdaterMockFetcher: RemoteURLFetching, @unchecked Sendable {
    private let lock = NSLock()
    var responsesByFileName: [String: (Data, Int)] = [:]

    func fetch(url: URL) async throws -> (data: Data, statusCode: Int) {
        let hit = lock.withLock { responsesByFileName[url.lastPathComponent] }
        return hit ?? (Data(), 404)
    }
}

@Suite("Zero-Cost Signing, Blocklist Caching, Locked Upgrades & App Updater")
struct UpdaterAndSignerTests {
    @Test("RemoteBlocklistSyncManager caches computed bundles until sync changes generation")
    func remoteBlocklistSyncManagerCachesResults() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-cache-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fetcher = UpdaterMockFetcher()
        fetcher.responsesByFileName["adult_domains.txt"] = (Data("example-adult.com\n".utf8), 200)
        let manager = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: fetcher)

        let policy = RemoteBlocklistsPolicy(
            enabled: true,
            syncAdultFeeds: true,
            syncProxyFeeds: false,
            syncAINSFWFeeds: false,
            syncAnonViewerFeeds: false,
            searchEngineFeedMode: .off,
            syncUnmanagedProxyBrowsers: false
        )

        let initial = manager.currentBundleAndStatus(for: policy)
        #expect(initial.bundle.domains.isEmpty)

        _ = await manager.syncNow(for: policy, at: Date())
        let afterSync1 = manager.currentBundleAndStatus(for: policy)
        let afterSync2 = manager.currentBundleAndStatus(for: policy)
        #expect(afterSync1.bundle.domains == ["example-adult.com"])
        #expect(afterSync1.bundle == afterSync2.bundle)
        #expect(afterSync1.status.revisionID == afterSync2.status.revisionID)

        fetcher.responsesByFileName["adult_domains.txt"] = (Data("example-adult.com\nsecond-adult.org\n".utf8), 200)
        _ = await manager.syncNow(for: policy, at: Date().addingTimeInterval(60))
        let afterSecondSync = manager.currentBundleAndStatus(for: policy)
        #expect(afterSecondSync.bundle.domains == ["example-adult.com", "second-adult.org"])
        #expect(afterSecondSync.bundle.revisionID != afterSync1.bundle.revisionID)
    }

    @Test("LocalMachineSigner skips Developer ID / cert-signed apps and provisions isolated keychain for ad-hoc bundles")
    func localMachineSignerDecisionAndProvisioning() throws {
        #expect(
            LocalMachineSigner.shouldLocallySignBundle(
                signatureDetails: .init(
                    isValid: true,
                    signingIdentifier: "com.blockerlab.coreguard.app",
                    teamIdentifier: "TEAM123456",
                    cdHashHex: "abc",
                    leafCertificateSHA256Hex: "def"
                )
            ) == false
        )
        #expect(
            LocalMachineSigner.shouldLocallySignBundle(
                signatureDetails: .init(
                    isValid: true,
                    signingIdentifier: "com.blockerlab.coreguard.app",
                    teamIdentifier: nil,
                    cdHashHex: "abc",
                    leafCertificateSHA256Hex: "localdevcert"
                )
            ) == false
        )
        #expect(
            LocalMachineSigner.shouldLocallySignBundle(
                signatureDetails: .init(
                    isValid: true,
                    signingIdentifier: "com.blockerlab.coreguard.app",
                    teamIdentifier: nil,
                    cdHashHex: "abc",
                    leafCertificateSHA256Hex: nil
                )
            ) == true
        )

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-signer-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let appURL = root.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let helpersDir = appURL.appendingPathComponent("Contents/Helpers", isDirectory: true)
        let infoPlistURL = appURL.appendingPathComponent("Contents/Info.plist", isDirectory: false)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: helpersDir, withIntermediateDirectories: true)
        try Data("""
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
        <key>CFBundleIdentifier</key><string>com.blockerlab.coreguard.app</string>
        <key>CFBundleExecutable</key><string>CoreGuardApp</string>
        </dict></plist>
        """.utf8).write(to: infoPlistURL)

        let sampleExec = URL(fileURLWithPath: "/usr/bin/true")
        let appExec = macOSDir.appendingPathComponent("CoreGuardApp", isDirectory: false)
        let daemonExec = helpersDir.appendingPathComponent("coreguardd", isDirectory: false)
        try FileManager.default.copyItem(at: sampleExec, to: appExec)
        try FileManager.default.copyItem(at: sampleExec, to: daemonExec)

        // Ad-hoc sign the scratch bundle using real codesign so AppBundleInspector reports isValid == true & ad-hoc.
        let realRunner = ProcessCommandRunner()
        #expect((try realRunner.run(executable: "/usr/bin/codesign", arguments: ["--force", "--sign", "-", daemonExec.path])).exitCode == 0)
        #expect((try realRunner.run(executable: "/usr/bin/codesign", arguments: ["--force", "--sign", "-", appURL.path])).exitCode == 0)

        let mockRunner = UpdaterMockCommandRunner()
        let signer = LocalMachineSigner(
            keychainURL: root.appendingPathComponent("local-signer.keychain-db"),
            passwordFileURL: root.appendingPathComponent("local-signer.keychain-pass"),
            systemKeychainPath: root.appendingPathComponent("System.keychain").path,
            runner: mockRunner,
            fileFlags: UpdaterMockFileFlags(),
            requiresRoot: false
        )

        let signed = try signer.signAppBundleIfAdHoc(at: appURL)
        #expect(signed == true)
        #expect(FileManager.default.fileExists(atPath: signer.passwordFileURL.path))

        let cmds = mockRunner.recorded
        #expect(cmds.contains { $0.executable == "/usr/bin/openssl" && $0.arguments.contains("req") && $0.arguments.contains("-config") })
        #expect(cmds.contains { $0.executable == "/usr/bin/openssl" && $0.arguments.contains("pkcs12") })
        #expect(cmds.contains {
            $0.executable == "/usr/bin/security"
                && $0.arguments == ["-i"]
                && ($0.standardInput?.contains("create-keychain") == true)
        })
        #expect(!cmds.contains {
            guard $0.executable == "/usr/bin/security" else { return false }
            let sub = $0.arguments.first
            return sub == "create-keychain" || sub == "unlock-keychain"
                || sub == "import" || sub == "set-key-partition-list"
                || $0.arguments.contains("-P")
        })
        #expect(cmds.contains { $0.executable == "/usr/bin/security" && $0.arguments.first == "add-trusted-cert" })
        #expect(cmds.contains { $0.executable == "/usr/bin/codesign" && $0.arguments.contains("--verify") })
        #expect(cmds.contains { $0.executable == "/usr/bin/security" && $0.arguments.first == "lock-keychain" })

        signer.removeAllLocalSignerArtifacts()
        #expect(!FileManager.default.fileExists(atPath: signer.passwordFileURL.path))
        #expect(mockRunner.recorded.contains { $0.executable == "/usr/bin/security" && $0.arguments.first == "delete-certificate" })

        // Verify SHA-1 fingerprint parser for security find-identity output
        let sampleFindOut = """
          1) 0C958C30B7A6D7C06AFA5951058E7FBF025FC7D4 "CoreGuard Local Machine Signer"
             1 valid identities found
        """
        #expect(
            LocalMachineSigner.parseIdentitySHA1(from: sampleFindOut, matching: "CoreGuard Local Machine Signer")
                == "0C958C30B7A6D7C06AFA5951058E7FBF025FC7D4"
        )
        #expect(
            LocalMachineSigner.parseIdentitySHA1(from: "0 valid identities found", matching: "CoreGuard Local Machine Signer")
                == nil
        )
    }

    @Test("DaemonLifecycleManager allows Ed25519-verified upgrade while shields are locked and rejects unverified bundles")
    func lockedUpgradeVerification() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-locked-up-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = InstallEnvironment.testing(rootURL: root)
        let manager = DaemonLifecycleManager(
            environment: env,
            runner: UpdaterMockCommandRunner(),
            fileFlags: UpdaterMockFileFlags()
        )

        try FileManager.default.createDirectory(at: env.daemonBinaryURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("old-daemon".utf8).write(to: env.daemonBinaryURL)
        try FileManager.default.createDirectory(at: env.stateDirectoryURL, withIntermediateDirectories: true)

        var lockedConfig = PolicyConfiguration.default
        lockedConfig.shields.daemonProtectionEnabled = true
        lockedConfig.dns.enforcementEnabled = true
        let engine = PolicyEngine(configuration: lockedConfig)
        let stateData = try CoreGuardCodec.makeEncoder().encode(engine)
        try stateData.write(to: env.stateDirectoryURL.appendingPathComponent("state.json"))

        let targetApp = root.appendingPathComponent("Applications/CoreGuardApp.app", isDirectory: true)
        try FileManager.default.createDirectory(at: targetApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try Data("old-app".utf8).write(to: targetApp.appendingPathComponent("Contents/MacOS/CoreGuardApp"))

        let stagedApp = root.appendingPathComponent("Staged/CoreGuardApp.app", isDirectory: true)
        let stagedMac = stagedApp.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let stagedHelpers = stagedApp.appendingPathComponent("Contents/Helpers", isDirectory: true)
        try FileManager.default.createDirectory(at: stagedMac, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stagedHelpers, withIntermediateDirectories: true)
        let stagedExec = stagedMac.appendingPathComponent("CoreGuardApp")
        let stagedDaemon = stagedHelpers.appendingPathComponent("coreguardd")
        try Data("#!/bin/sh\necho new-app\n".utf8).write(to: stagedExec)
        try Data("#!/bin/sh\necho new-daemon\n".utf8).write(to: stagedDaemon)
        _ = Darwin.chmod(stagedExec.path, 0o755)
        _ = Darwin.chmod(stagedDaemon.path, 0o755)

        let signingKey = Curve25519.Signing.PrivateKey()
        let pubB64 = signingKey.publicKey.rawRepresentation.base64EncodedString()
        let privB64 = signingKey.rawRepresentation.base64EncodedString()
        let wrongPubB64 = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString()

        let manifest = ReleaseManifest(
            version: "1.0.2",
            buildNumber: 19,
            appBinarySHA256: try ReleaseSignatureVerifier.sha256Hex(ofFileAt: stagedExec),
            daemonBinarySHA256: try ReleaseSignatureVerifier.sha256Hex(ofFileAt: stagedDaemon),
            publishedAtISO8601: "2026-11-25T22:00:00Z",
            gitlabProject: ReleaseSignatureVerifier.gitlabProject
        )
        let envelope = try ReleaseSignatureVerifier.signManifest(manifest, privateKeyRawBase64: privB64)
        let sigURL = root.appendingPathComponent("Staged/ReleaseSignature.json")
        try JSONEncoder().encode(envelope).write(to: sigURL)

        // Wrong public key is rejected before touching target bundle
        #expect(throws: ReleaseSignatureError.invalidSignature) {
            try manager.upgradeFromVerifiedBundle(
                stagedAppBundleURL: stagedApp,
                signatureFileURL: sigURL,
                targetAppBundleURL: targetApp,
                currentVersion: "1.0.1",
                publicKeyBase64: wrongPubB64
            )
        }
        #expect((try? String(contentsOf: targetApp.appendingPathComponent("Contents/MacOS/CoreGuardApp"), encoding: .utf8)) == "old-app")

        // Valid Ed25519 signature upgrades locked install seamlessly
        let upgraded = try manager.upgradeFromVerifiedBundle(
            stagedAppBundleURL: stagedApp,
            signatureFileURL: sigURL,
            targetAppBundleURL: targetApp,
            currentVersion: "1.0.1",
            publicKeyBase64: pubB64
        )
        #expect(upgraded.version == "1.0.2")
        #expect((try String(contentsOf: targetApp.appendingPathComponent("Contents/MacOS/CoreGuardApp"), encoding: .utf8)).contains("new-app"))
        #expect((try String(contentsOf: env.daemonBinaryURL, encoding: .utf8)).contains("new-daemon"))
    }

    @Test("AppUpdateManager verifies ReleaseSignature.json and reports newer/current/tampered update status")
    func appUpdateManagerCheckFlow() async throws {
        let signingKey = Curve25519.Signing.PrivateKey()
        let pubB64 = signingKey.publicKey.rawRepresentation.base64EncodedString()
        let privB64 = signingKey.rawRepresentation.base64EncodedString()

        let manifest = ReleaseManifest(
            version: "1.2.0",
            buildNumber: 25,
            appBinarySHA256: String(repeating: "a", count: 64),
            daemonBinarySHA256: String(repeating: "b", count: 64),
            publishedAtISO8601: "2026-12-01T10:00:00Z",
            gitlabProject: ReleaseSignatureVerifier.gitlabProject
        )
        let envelope = try ReleaseSignatureVerifier.signManifest(manifest, privateKeyRawBase64: privB64)
        let envelopeData = try JSONEncoder().encode(envelope)

        let fetcher = UpdaterMockFetcher()
        fetcher.responsesByFileName["ReleaseSignature.json"] = (envelopeData, 200)
        let updater = AppUpdateManager(fetcher: fetcher, runner: UpdaterMockCommandRunner())

        let newerStatus = await updater.checkForUpdates(currentVersion: "1.0.1", publicKeyBase64: pubB64)
        #expect(newerStatus.updateAvailable == true)
        #expect(newerStatus.latestVersion == "1.2.0")
        #expect(newerStatus.errorMessage == nil)

        let upToDate = await updater.checkForUpdates(currentVersion: "1.2.0", publicKeyBase64: pubB64)
        #expect(upToDate.updateAvailable == false)
        #expect(upToDate.latestVersion == "1.2.0")

        let forgedStatus = await updater.checkForUpdates(
            currentVersion: "1.0.1",
            publicKeyBase64: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString()
        )
        #expect(forgedStatus.updateAvailable == false)
        #expect(forgedStatus.errorMessage != nil)

        let sumsText = """
        \(String(repeating: "f", count: 64))  CoreGuard-macOS.zip
        \(String(repeating: "e", count: 64))  CoreGuard-macOS.dmg
        """
        #expect(AppUpdateManager.parseSHA256(forFileName: "CoreGuard-macOS.zip", in: sumsText) == String(repeating: "f", count: 64))
        #expect(AppUpdateManager.parseSHA256(forFileName: "missing.zip", in: sumsText) == nil)
    }

    @Test("AppUpdateManager falls back from HTTP 429 primary to mirror and still rejects forged signatures")
    func appUpdateManagerFallsBackToMirror() async throws {
        struct HostSwitchFetcher: RemoteURLFetching {
            let primaryStatus: Int
            let fallbackData: Data
            let fallbackStatus: Int

            func fetch(url: URL) async throws -> (data: Data, statusCode: Int) {
                if url.host == "primary.example" {
                    return (Data(), primaryStatus)
                }
                return (fallbackData, fallbackStatus)
            }

            func fetchConditional(url: URL, etag: String?, lastModified: String?) async throws -> ConditionalFetchResponse {
                let (data, code) = try await fetch(url: url)
                return ConditionalFetchResponse(data: data, statusCode: code, etag: nil, lastModified: nil)
            }

            func downloadFile(
                url: URL,
                destinationURL: URL,
                inactivityTimeoutSeconds: TimeInterval,
                totalTimeoutSeconds: TimeInterval,
                maxBytes: Int64,
                onProgress: @escaping @Sendable (Int64, Int64?) -> Void
            ) async throws -> Int {
                500
            }
        }

        let signingKey = Curve25519.Signing.PrivateKey()
        let pubB64 = signingKey.publicKey.rawRepresentation.base64EncodedString()
        let privB64 = signingKey.rawRepresentation.base64EncodedString()
        let manifest = ReleaseManifest(
            version: "1.99.0",
            buildNumber: 99,
            appBinarySHA256: String(repeating: "a", count: 64),
            daemonBinarySHA256: String(repeating: "b", count: 64),
            publishedAtISO8601: "2026-12-26T22:00:00Z",
            gitlabProject: ReleaseSignatureVerifier.gitlabProject
        )
        let envelope = try ReleaseSignatureVerifier.signManifest(manifest, privateKeyRawBase64: privB64)
        let envelopeData = try JSONEncoder().encode(envelope)

        let updater = AppUpdateManager(
            fetcher: HostSwitchFetcher(primaryStatus: 429, fallbackData: envelopeData, fallbackStatus: 200),
            runner: UpdaterMockCommandRunner(),
            baseDownloadsURL: URL(string: "https://primary.example/downloads")!,
            fallbackBaseDownloadsURL: URL(string: "https://fallback.example/downloads")!
        )

        let status = await updater.checkForUpdates(currentVersion: "1.0.0", publicKeyBase64: pubB64)
        #expect(status.updateAvailable == true)
        #expect(status.latestVersion == "1.99.0")
        #expect(status.errorMessage == nil)

        // Forged key on fallback must still be rejected.
        let forgedUpdater = AppUpdateManager(
            fetcher: HostSwitchFetcher(primaryStatus: 503, fallbackData: envelopeData, fallbackStatus: 200),
            runner: UpdaterMockCommandRunner(),
            baseDownloadsURL: URL(string: "https://primary.example/downloads")!,
            fallbackBaseDownloadsURL: URL(string: "https://fallback.example/downloads")!
        )
        let badPub = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString()
        let forged = await forgedUpdater.checkForUpdates(currentVersion: "1.0.0", publicKeyBase64: badPub)
        #expect(forged.updateAvailable == false)
        #expect(forged.errorMessage != nil)
    }

    @Test("CodeSignatureDetails.requiresTCCResetOnUpgrade only triggers when signing identity changes")
    func codeSignatureTCCResetOnUpgrade() {
        let localDev = AppBundleInspector.CodeSignatureDetails(
            isValid: true,
            signingIdentifier: "com.blockerlab.coreguard.app",
            teamIdentifier: nil,
            cdHashHex: "1111",
            leafCertificateSHA256Hex: "0c958c30b7a6d7c06afa5951058e7fbf025fc7d4",
            isAdHocSignature: false
        )
        let machineSigner = AppBundleInspector.CodeSignatureDetails(
            isValid: true,
            signingIdentifier: "com.blockerlab.coreguard.app",
            teamIdentifier: nil,
            cdHashHex: "2222",
            leafCertificateSHA256Hex: "836a98e6ec454c92313e45e93e979667cfca830b",
            isAdHocSignature: false
        )
        let machineSignerNextVersion = AppBundleInspector.CodeSignatureDetails(
            isValid: true,
            signingIdentifier: "com.blockerlab.coreguard.app",
            teamIdentifier: nil,
            cdHashHex: "3333",
            leafCertificateSHA256Hex: "836a98e6ec454c92313e45e93e979667cfca830b",
            isAdHocSignature: false
        )
        let adHocOld = AppBundleInspector.CodeSignatureDetails(
            isValid: true,
            signingIdentifier: "com.blockerlab.coreguard.app",
            teamIdentifier: nil,
            cdHashHex: "aaaa",
            leafCertificateSHA256Hex: nil,
            isAdHocSignature: true
        )
        let adHocNew = AppBundleInspector.CodeSignatureDetails(
            isValid: true,
            signingIdentifier: "com.blockerlab.coreguard.app",
            teamIdentifier: nil,
            cdHashHex: "bbbb",
            leafCertificateSHA256Hex: nil,
            isAdHocSignature: true
        )
        let invalidSig = AppBundleInspector.CodeSignatureDetails(
            isValid: false,
            signingIdentifier: nil,
            teamIdentifier: nil,
            cdHashHex: nil,
            leafCertificateSHA256Hex: nil,
            isAdHocSignature: false
        )

        // Normal upgrade with same Local Machine Signer cert preserves TCC permissions
        #expect(machineSigner.requiresTCCResetOnUpgrade(to: machineSignerNextVersion) == false)
        // Cross-certificate upgrade (e.g. Local Dev -> Local Machine Signer) resets stale TCC entry
        #expect(localDev.requiresTCCResetOnUpgrade(to: machineSigner) == true)
        // Ad-hoc <-> cert-signed transition resets stale TCC entry
        #expect(adHocOld.requiresTCCResetOnUpgrade(to: machineSigner) == true)
        #expect(machineSigner.requiresTCCResetOnUpgrade(to: adHocOld) == true)
        // Ad-hoc -> ad-hoc resets only if cdHash changed
        #expect(adHocOld.requiresTCCResetOnUpgrade(to: adHocNew) == true)
        #expect(adHocOld.requiresTCCResetOnUpgrade(to: adHocOld) == false)
        // Invalid signatures never trigger reset
        #expect(invalidSig.requiresTCCResetOnUpgrade(to: machineSigner) == false)
        #expect(machineSigner.requiresTCCResetOnUpgrade(to: invalidSig) == false)
    }
}

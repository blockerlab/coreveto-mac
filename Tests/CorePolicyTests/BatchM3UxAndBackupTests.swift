import CorePolicy
import Foundation
import Testing

@Suite("Batch M3: 3-Mode UI Policy, Install Window, Developer Workspaces & Encrypted Cloud Backup")
struct BatchM3UxAndBackupTests {
    @Test("AppProtectionMode enforces tightening/loosening cooldown asymmetry and Commitment Lock")
    func protectionModeAsymmetryAndCommitmentLock() throws {
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3600, permitDirectTightening: true)
        )
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)

        // Tightening: Off -> Smart Protection -> Strict Lockdown applies immediately
        let o1 = try engine.submit(.setAppProtectionMode(.smartProtection, baselineApprovedApps: ["com.example.existing"]), at: t0)
        if case .appliedImmediately = o1 {
            #expect(engine.configuration.appBlocker.effectiveProtectionMode == .smartProtection)
            #expect(engine.configuration.appBlocker.newAppGuardMode == .delayBeforeLaunch)
            #expect(engine.configuration.appBlocker.approvedAppIdentifiers.contains("com.example.existing"))
        } else {
            Issue.record("Expected immediate tightening to Smart Protection")
        }

        let o2 = try engine.submit(.setAppProtectionMode(.strictLockdown, baselineApprovedApps: []), at: t0.addingTimeInterval(10))
        if case .appliedImmediately = o2 {
            #expect(engine.configuration.appBlocker.effectiveProtectionMode == .strictLockdown)
            #expect(engine.configuration.appBlocker.newAppGuardMode == .lockCompletely)
        } else {
            Issue.record("Expected immediate tightening to Strict Lockdown")
        }

        // Loosening: Strict Lockdown -> Smart Protection queues Critical Cooldown
        let o3 = try engine.submit(.setAppProtectionMode(.smartProtection, baselineApprovedApps: []), at: t0.addingTimeInterval(20))
        if case let .queuedPending(change) = o3 {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected loosening to Smart Protection to queue behind Critical Cooldown")
        }

        // Refused under Commitment Lock
        _ = try engine.submit(.lockFocusSession(until: t0.addingTimeInterval(7200)), at: t0.addingTimeInterval(30))
        #expect(throws: PolicyError.focusSessionLocked(until: t0.addingTimeInterval(7200))) {
            _ = try engine.submit(.setAppProtectionMode(.off, baselineApprovedApps: []), at: t0.addingTimeInterval(40))
        }
    }

    @Test("InstallWindowState obeys Commitment Lock, Cooldown, registers new signed apps, and is stripped on backup import")
    func installWindowLifecycleAndSecurityInvariants() throws {
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)

        // Zero cooldown -> opens immediately and closes with scoped .bundleOrSigningID registration
        var engine = PolicyEngine(
            configuration: PolicyConfiguration(
                appBlocker: AppBlockerPolicy(
                    alwaysBlockedAppIdentifiers: ["com.blocked.app"],
                    newAppGuardMode: .delayBeforeLaunch,
                    protectionMode: .smartProtection
                )
            ),
            cooldown: try CooldownSettings(standardDelay: 0, criticalMinimumDelay: 0, permitDirectTightening: true)
        )
        let reqOutcome = try engine.submit(.requestInstallWindow(durationMinutes: 15, baselineBundleIDs: ["com.existing.app"]), at: t0)
        if case .appliedImmediately = reqOutcome {
            #expect(engine.configuration.appBlocker.activeInstallWindow.isActive(at: t0.addingTimeInterval(60)) == true)
            #expect(engine.configuration.appBlocker.activeInstallWindow.isExpiredPendingClosure(at: t0.addingTimeInterval(15 * 60 + 1)) == true)
        } else {
            Issue.record("Expected immediate Install Window with zero critical cooldown")
        }

        let added = engine.completeInstallWindow(
            newlyInstalledApps: [
                InstallWindowDiscoveredApp(identifier: "com.new.signedapp", displayName: "New Signed App", bundlePath: "/Applications/NewSignedApp.app"),
                InstallWindowDiscoveredApp(identifier: "com.blocked.app", displayName: "Blocked App", bundlePath: "/Applications/BlockedApp.app"),
            ],
            at: t0.addingTimeInterval(300)
        )
        #expect(added == 1)
        #expect(engine.configuration.appBlocker.activeInstallWindow.activeUntil == nil)
        #expect(engine.configuration.appBlocker.appTrustRules.contains { $0.value == "com.new.signedapp" && $0.scope == .bundleOrSigningID })
        #expect(!engine.configuration.appBlocker.appTrustRules.contains { $0.value == "com.blocked.app" })

        // Critical cooldown queues requestInstallWindow; Commitment Lock refuses it
        var delayedEngine = PolicyEngine(
            configuration: PolicyConfiguration(appBlocker: AppBlockerPolicy(newAppGuardMode: .delayBeforeLaunch, protectionMode: .smartProtection)),
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3600, permitDirectTightening: true)
        )
        let queuedOutcome = try delayedEngine.submit(.requestInstallWindow(durationMinutes: 30, baselineBundleIDs: []), at: t0)
        if case let .queuedPending(change) = queuedOutcome {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected Critical Cooldown queue for Install Window")
        }

        _ = try delayedEngine.submit(.lockFocusSession(until: t0.addingTimeInterval(7200)), at: t0.addingTimeInterval(10))
        #expect(throws: PolicyError.installWindowBlockedByCommitmentLock(until: t0.addingTimeInterval(7200))) {
            _ = try delayedEngine.submit(.requestInstallWindow(durationMinutes: 15, baselineBundleIDs: []), at: t0.addingTimeInterval(20))
        }

        // importBackup must NEVER activate an Install Window from backup payload
        var maliciousBackupConfig = PolicyConfiguration.default
        maliciousBackupConfig.appBlocker.activeInstallWindow = InstallWindowState(
            startedAt: t0,
            activeUntil: t0.addingTimeInterval(3600),
            durationMinutes: 60,
            baselineBundleIDsAtStart: []
        )
        let backup = CoreGuardBackupPayload(exportedAt: t0, configuration: maliciousBackupConfig, cooldown: try CooldownSettings())
        var fresh = PolicyEngine()
        _ = fresh.importBackup(backup, baselineApps: [], at: t0)
        #expect(fresh.configuration.appBlocker.activeInstallWindow.activeUntil == nil)
    }

    @Test("DeveloperWorkspaceEntry validates safe project subfolders and rejects broad/drop-zone directories")
    func developerWorkspaceValidationAndCooldown() throws {
        #expect(AppGroupKeyBuilder.isSafeDeveloperWorkspacePath("/Users/alice/Projects/coreguard") == true)
        #expect(AppGroupKeyBuilder.isSafeDeveloperWorkspacePath("/Users/alice/dev/my-app/DerivedData") == true)
        #expect(AppGroupKeyBuilder.isSafeDeveloperWorkspacePath("/Users/alice") == false)
        #expect(AppGroupKeyBuilder.isSafeDeveloperWorkspacePath("/Users/alice/Downloads") == false)
        #expect(AppGroupKeyBuilder.isSafeDeveloperWorkspacePath("/Users/alice/Desktop/drop") == false)
        #expect(AppGroupKeyBuilder.isSafeDeveloperWorkspacePath("/Users/alice/Documents/stash") == false)
        #expect(AppGroupKeyBuilder.isSafeDeveloperWorkspacePath("/Applications") == false)
        #expect(AppGroupKeyBuilder.isSafeDeveloperWorkspacePath("/tmp/builds") == false)
        #expect(AppGroupKeyBuilder.isSafeDeveloperWorkspacePath("/System/Library") == false)

        var engine = PolicyEngine(
            configuration: PolicyConfiguration(appBlocker: AppBlockerPolicy(newAppGuardMode: .delayBeforeLaunch, protectionMode: .smartProtection)),
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3600, permitDirectTightening: true)
        )
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)

        #expect(throws: PolicyError.unsafeDeveloperWorkspacePath("/Users/alice/Downloads")) {
            _ = try engine.submit(.addDeveloperWorkspace(folderPath: "/Users/alice/Downloads", displayName: "Downloads"), at: t0)
        }

        let wsOutcome = try engine.submit(.addDeveloperWorkspace(folderPath: "/Users/alice/Projects/myapp", displayName: "myapp"), at: t0)
        if case let .queuedPending(change) = wsOutcome {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected Critical Cooldown queue when adding Developer Workspace under active protection")
        }
    }

    @Test("CloudBackupCrypto encrypts and decrypts with PBKDF2-HMAC-SHA256 + AES-256-GCM + AAD and rejects tampering")
    func encryptedCloudBackupRoundTrip() throws {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        var config = PolicyConfiguration.default
        config.webFilter.blockedDomains = ["distraction.example"]
        config.appBlocker.protectionMode = .smartProtection
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch

        let payload = CoreGuardBackupPayload(exportedAt: now, configuration: config, cooldown: try CooldownSettings())

        #expect(throws: CloudBackupCryptoError.passphraseTooShort) {
            _ = try CloudBackupCrypto.encrypt(payload, passphrase: "12345", now: now)
        }

        let envelope = try CloudBackupCrypto.encrypt(payload, passphrase: "correct horse battery", now: now, iterations: 10_000)
        #expect(envelope.version == 2)
        #expect(envelope.algorithm == "AES-256-GCM")
        #expect(envelope.kdf == "PBKDF2-HMAC-SHA256")

        let encoded = try CoreGuardCodec.makePrettyEncoder().encode(envelope)
        #expect(CloudBackupCrypto.isEncryptedEnvelopeData(encoded) == true)

        let decrypted = try CloudBackupCrypto.decrypt(envelope, passphrase: "correct horse battery")
        #expect(decrypted.configuration.webFilter.blockedDomains == ["distraction.example"])
        #expect(decrypted.configuration.appBlocker.effectiveProtectionMode == .smartProtection)

        // Wrong passphrase fails
        #expect(throws: CloudBackupCryptoError.decryptionFailed) {
            _ = try CloudBackupCrypto.decrypt(envelope, passphrase: "wrong passphrase")
        }

        // Tampered version (AAD mismatch) fails
        let tamperedVersion = EncryptedCloudBackupEnvelope(
            version: 1,
            algorithm: envelope.algorithm,
            kdf: envelope.kdf,
            iterations: envelope.iterations,
            createdAt: envelope.createdAt,
            machineName: envelope.machineName,
            saltBase64: envelope.saltBase64,
            nonceBase64: envelope.nonceBase64,
            tagBase64: envelope.tagBase64,
            ciphertextBase64: envelope.ciphertextBase64
        )
        #expect(throws: CloudBackupCryptoError.decryptionFailed) {
            _ = try CloudBackupCrypto.decrypt(tamperedVersion, passphrase: "correct horse battery")
        }
    }

    @Test("SmartQuarantineScope decodes legacy JSON, enforces cooldown asymmetry, and round-trips DTO/backup")
    func smartQuarantineScopeLifecycle() throws {
        // Legacy JSON missing smartQuarantineScope decodes to .allNewApps
        let baseline = AppBlockerPolicy()
        var obj = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(baseline)) as? [String: Any])
        obj.removeValue(forKey: "smartQuarantineScope")
        let decoded = try JSONDecoder().decode(AppBlockerPolicy.self, from: JSONSerialization.data(withJSONObject: obj))
        #expect(decoded.smartQuarantineScope == .allNewApps)

        let t0 = Date(timeIntervalSince1970: 1_750_100_000)
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3600, permitDirectTightening: true)
        )

        // While New-App Guard is OFF, choosing .webAndDownloaderApps applies immediately
        let pickOff = try engine.submit(.setSmartQuarantineScope(.webAndDownloaderApps), at: t0)
        guard case .appliedImmediately = pickOff else {
            Issue.record("Expected immediate scope selection while guard is off")
            return
        }
        #expect(engine.configuration.appBlocker.smartQuarantineScope == .webAndDownloaderApps)

        // Enable Smart Protection
        _ = try engine.submit(.setAppProtectionMode(.smartProtection, baselineApprovedApps: []), at: t0.addingTimeInterval(5))

        // Tightening .webAndDownloaderApps -> .allNewApps applies immediately
        let tighten = try engine.submit(.setSmartQuarantineScope(.allNewApps), at: t0.addingTimeInterval(10))
        guard case .appliedImmediately = tighten else {
            Issue.record("Expected immediate tightening to All New Apps")
            return
        }
        #expect(engine.configuration.appBlocker.smartQuarantineScope == .allNewApps)

        // Loosening .allNewApps -> .webAndDownloaderApps while active queues .standard cooldown
        let loosen = try engine.submit(.setSmartQuarantineScope(.webAndDownloaderApps), at: t0.addingTimeInterval(20))
        guard case let .queuedPending(change) = loosen else {
            Issue.record("Expected standard cooldown when loosening Smart Quarantine Scope")
            return
        }
        #expect(change.tier == .standard)
        try engine.confirmPendingChange(id: change.id, at: change.readyAt)
        #expect(engine.configuration.appBlocker.smartQuarantineScope == .webAndDownloaderApps)

        // DTO round-trip
        let dto = PolicyActionDTO(.setSmartQuarantineScope(.webAndDownloaderApps))
        #expect(dto.policyAction == .setSmartQuarantineScope(.webAndDownloaderApps))

        // Backup round-trip onto fresh .off engine applies .webAndDownloaderApps + .smartProtection with zero queued changes
        let payload = engine.exportBackup(at: change.readyAt.addingTimeInterval(10))
        var fresh = PolicyEngine(configuration: .default, cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 3600))
        let summary = fresh.importBackup(payload, baselineApps: [], at: change.readyAt.addingTimeInterval(10))
        #expect(summary.queuedCount == 0)
        #expect(fresh.configuration.appBlocker.effectiveProtectionMode == .smartProtection)
        #expect(fresh.configuration.appBlocker.smartQuarantineScope == .webAndDownloaderApps)
    }
}

import CorePolicy
import Darwin
import Foundation
import Network
import Security
import os

// MARK: - Safety Interlock 5: Dual-Sealed Local Recovery Lock Vault

public struct RecoveryLockVaultData: Codable, Equatable, Sendable {
    public var pendingPassword: String?
    public var pendingCheckTag: String?
    public var armedPassword: String?
    public var armedCheckTag: String?
    public var devicePushTokenBase64: String?
    public var pushMagic: String?
    public var bootstrapTokenBase64: String?
    public var apnsPassphrase: String?

    public init(
        pendingPassword: String? = nil,
        pendingCheckTag: String? = nil,
        armedPassword: String? = nil,
        armedCheckTag: String? = nil,
        devicePushTokenBase64: String? = nil,
        pushMagic: String? = nil,
        bootstrapTokenBase64: String? = nil,
        apnsPassphrase: String? = nil
    ) {
        self.pendingPassword = pendingPassword
        self.pendingCheckTag = pendingCheckTag
        self.armedPassword = armedPassword
        self.armedCheckTag = armedCheckTag
        self.devicePushTokenBase64 = devicePushTokenBase64
        self.pushMagic = pushMagic
        self.bootstrapTokenBase64 = bootstrapTokenBase64
        self.apnsPassphrase = apnsPassphrase
    }
}

/// Dual-sealed primary + backup root vault so a corrupted or replaced `state.json`
/// never strands an armed Apple Silicon `SetRecoveryLock` password.
public final class RecoveryLockVault: @unchecked Sendable {
    public let directoryURL: URL
    public let primaryURL: URL
    public let backupURL: URL
    public let apnsP12URL: URL
    public let caCertDERURL: URL
    public let serverP12URL: URL
    private let fileFlags: any FileFlagControlling
    private let lock = NSLock()

    public init(
        stateDirectoryURL: URL,
        fileFlags: any FileFlagControlling = DarwinFileFlagController()
    ) {
        self.directoryURL = stateDirectoryURL.appendingPathComponent("local-mdm", isDirectory: true)
        self.primaryURL = directoryURL.appendingPathComponent("recovery_lock_vault.json")
        self.backupURL = directoryURL.appendingPathComponent("recovery_lock_vault.bak.json")
        self.apnsP12URL = directoryURL.appendingPathComponent("apns_push.p12")
        self.caCertDERURL = directoryURL.appendingPathComponent("local_mdm_ca.der")
        self.serverP12URL = directoryURL.appendingPathComponent("local_mdm_server.p12")
        self.fileFlags = fileFlags
    }

    public func load() -> RecoveryLockVaultData {
        lock.withLock {
            let decoder = JSONDecoder()
            if let data = try? Data(contentsOf: primaryURL),
               let decoded = try? decoder.decode(RecoveryLockVaultData.self, from: data)
            {
                return decoded
            }
            if let data = try? Data(contentsOf: backupURL),
               let decoded = try? decoder.decode(RecoveryLockVaultData.self, from: data)
            {
                return decoded
            }
            return RecoveryLockVaultData()
        }
    }

    public func save(_ vault: RecoveryLockVaultData, lockImmutable: Bool) throws {
        try lock.withLock {
            try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)
            _ = Darwin.chmod(directoryURL.path, 0o700)
            let data = try JSONEncoder().encode(vault)

            try? fileFlags.setSystemImmutable(false, at: primaryURL)
            try? fileFlags.setSystemImmutable(false, at: backupURL)

            try SafeFileOps.writeFileAtomicNoFollow(data: data, to: primaryURL, mode: 0o600)
            try SafeFileOps.writeFileAtomicNoFollow(data: data, to: backupURL, mode: 0o600)

            if lockImmutable {
                try? fileFlags.setSystemImmutable(true, at: primaryURL)
                try? fileFlags.setSystemImmutable(true, at: backupURL)
            }
        }
    }

    public func saveAPNSP12(_ data: Data) throws {
        try lock.withLock {
            try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)
            _ = Darwin.chmod(directoryURL.path, 0o700)
            try? fileFlags.setSystemImmutable(false, at: apnsP12URL)
            try SafeFileOps.writeFileAtomicNoFollow(data: data, to: apnsP12URL, mode: 0o600)
        }
    }
}

// MARK: - APNs Certificate Metadata Parser

public struct APNSIdentityInfo: Equatable, Sendable {
    public let topic: String
    public let expiresAt: Date
}

public enum APNSIdentityParser {
    public enum ParseError: Error, LocalizedError, Sendable {
        case invalidPKCS12(String)
        case missingTopic
        case missingExpirationDate

        public var errorDescription: String? {
            switch self {
            case let .invalidPKCS12(msg): return "Could not read APNs .p12 certificate: \(msg)"
            case .missingTopic: return "APNs certificate subject does not contain a valid MDM Push Topic (UID)."
            case .missingExpirationDate: return "Could not parse APNs certificate expiration date."
            }
        }
    }

    public static func inspect(
        p12Data: Data,
        passphrase: String,
        runner: any CommandExecuting = ProcessCommandRunner()
    ) throws -> APNSIdentityInfo {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("coreveto-apns-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        _ = Darwin.chmod(tmpDir.path, 0o700)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let p12URL = tmpDir.appendingPathComponent("push.p12")
        let passURL = tmpDir.appendingPathComponent("pass.txt")
        let certURL = tmpDir.appendingPathComponent("cert.pem")
        try SafeFileOps.writeFileAtomicNoFollow(data: p12Data, to: p12URL, mode: 0o600)
        try SafeFileOps.writeFileAtomicNoFollow(data: Data(passphrase.utf8), to: passURL, mode: 0o600)

        let extract = try runner.run(
            executable: "/usr/bin/openssl",
            arguments: [
                "pkcs12", "-in", p12URL.path, "-clcerts", "-nokeys",
                "-passin", "file:\(passURL.path)", "-out", certURL.path,
            ]
        )
        guard extract.exitCode == 0 else {
            throw ParseError.invalidPKCS12(extract.stderr.isEmpty ? "Wrong passphrase or corrupt file." : extract.stderr)
        }

        let x509 = try runner.run(
            executable: "/usr/bin/openssl",
            arguments: ["x509", "-in", certURL.path, "-noout", "-subject", "-enddate"]
        )
        guard x509.exitCode == 0 else {
            throw ParseError.invalidPKCS12(x509.stderr)
        }

        guard let topic = parseAPNSTopic(fromSubject: x509.stdout) else {
            throw ParseError.missingTopic
        }
        guard let expiresAt = parseOpenSSLEndDate(x509.stdout) else {
            throw ParseError.missingExpirationDate
        }
        return APNSIdentityInfo(topic: topic, expiresAt: expiresAt)
    }

    /// Parses `UID = com.apple.mgmt.External.<uuid>` or `UID=com.apple.mgmt...` from `openssl x509 -subject`.
    public static func parseAPNSTopic(fromSubject output: String) -> String? {
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard line.lowercased().hasPrefix("subject") else { continue }
            if let range = line.range(of: #"(?:UID|userId)\s*=\s*([^,/]+)"#, options: [.regularExpression, .caseInsensitive]) {
                let match = String(line[range])
                if let eq = match.firstIndex(of: "=") {
                    let topic = match[match.index(after: eq)...].trimmingCharacters(in: .whitespacesAndNewlines)
                    if !topic.isEmpty {
                        return topic
                    }
                }
            }
        }
        return nil
    }

    /// Parses `notAfter=Dec 24 21:00:00 2027 GMT` from `openssl x509 -enddate`.
    public static func parseOpenSSLEndDate(_ output: String) -> Date? {
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard line.lowercased().hasPrefix("notafter=") else { continue }
            let rawDate = String(line.dropFirst("notAfter=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            for format in ["MMM d HH:mm:ss yyyy zzz", "MMM  d HH:mm:ss yyyy zzz"] {
                formatter.dateFormat = format
                if let date = formatter.date(from: rawDate) {
                    return date
                }
            }
        }
        return nil
    }
}

// MARK: - Local Loopback CA & Leaf Certificate Manager

public struct LocalMDMCertificateManager: Sendable {
    private let runner: any CommandExecuting

    public init(runner: any CommandExecuting = ProcessCommandRunner()) {
        self.runner = runner
    }

    public func ensureLoopbackIdentity(in vault: RecoveryLockVault) throws -> (caDER: Data, serverP12: Data, serverPassphrase: String) {
        try FileManager.default.createDirectory(at: vault.directoryURL, withIntermediateDirectories: true)
        _ = Darwin.chmod(vault.directoryURL.path, 0o700)

        let passURL = vault.directoryURL.appendingPathComponent("local_mdm_server.pass")
        if let caDER = try? Data(contentsOf: vault.caCertDERURL),
           let serverP12 = try? Data(contentsOf: vault.serverP12URL),
           let pass = try? String(contentsOf: passURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
           !caDER.isEmpty, !serverP12.isEmpty, !pass.isEmpty
        {
            return (caDER, serverP12, pass)
        }

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("coreveto-mdm-ca-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        _ = Darwin.chmod(tmpDir.path, 0o700)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        var rndBytes = [UInt8](repeating: 0, count: 24)
        _ = SecRandomCopyBytes(kSecRandomDefault, rndBytes.count, &rndBytes)
        let passphrase = rndBytes.map { String(format: "%02x", $0) }.joined()
        let tmpPassURL = tmpDir.appendingPathComponent("pass.txt")
        try SafeFileOps.writeFileAtomicNoFollow(data: Data(passphrase.utf8), to: tmpPassURL, mode: 0o600)

        let caKey = tmpDir.appendingPathComponent("ca.key")
        let caCert = tmpDir.appendingPathComponent("ca.pem")
        let caDERURL = tmpDir.appendingPathComponent("ca.der")
        let leafKey = tmpDir.appendingPathComponent("leaf.key")
        let leafCSR = tmpDir.appendingPathComponent("leaf.csr")
        let leafCert = tmpDir.appendingPathComponent("leaf.pem")
        let extFile = tmpDir.appendingPathComponent("leaf_ext.cnf")
        let outP12 = tmpDir.appendingPathComponent("server.p12")

        _ = try runChecked("/usr/bin/openssl", [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650",
            "-subj", "/CN=CoreVeto Local Loopback MDM CA/O=CoreVeto",
            "-keyout", caKey.path, "-out", caCert.path,
        ])
        _ = try runChecked("/usr/bin/openssl", [
            "x509", "-in", caCert.path, "-outform", "DER", "-out", caDERURL.path,
        ])
        _ = try runChecked("/usr/bin/openssl", [
            "req", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-subj", "/CN=127.0.0.1/O=CoreVeto",
            "-keyout", leafKey.path, "-out", leafCSR.path,
        ])
        let extContent = """
        basicConstraints = critical,CA:FALSE
        keyUsage = critical,digitalSignature,keyEncipherment
        extendedKeyUsage = serverAuth
        subjectAltName = IP:127.0.0.1,DNS:localhost
        """
        try Data(extContent.utf8).write(to: extFile, options: [.atomic])
        _ = try runChecked("/usr/bin/openssl", [
            "x509", "-req", "-in", leafCSR.path, "-CA", caCert.path, "-CAkey", caKey.path,
            "-CAcreateserial", "-out", leafCert.path, "-days", "3650", "-sha256", "-extfile", extFile.path,
        ])
        _ = try runChecked("/usr/bin/openssl", [
            "pkcs12", "-export", "-inkey", leafKey.path, "-in", leafCert.path, "-certfile", caCert.path,
            "-out", outP12.path, "-passout", "file:\(tmpPassURL.path)",
        ])

        let caDER = try Data(contentsOf: caDERURL)
        let serverP12 = try Data(contentsOf: outP12)
        try SafeFileOps.writeFileAtomicNoFollow(data: caDER, to: vault.caCertDERURL, mode: 0o644)
        try SafeFileOps.writeFileAtomicNoFollow(data: serverP12, to: vault.serverP12URL, mode: 0o600)
        try SafeFileOps.writeFileAtomicNoFollow(data: Data(passphrase.utf8), to: passURL, mode: 0o600)
        return (caDER, serverP12, passphrase)
    }

    private func runChecked(_ executable: String, _ args: [String]) throws -> CommandResult {
        let res = try runner.run(executable: executable, arguments: args)
        guard res.exitCode == 0 else {
            throw EnforcementError.commandFailed(executable: executable, exitCode: res.exitCode, stderr: res.stderr)
        }
        return res
    }
}

// MARK: - Pure Apple MDM XML Protocol Engine (100% Unit-Testable)

public enum LocalMDMCommandKind: String, Codable, Equatable, Sendable {
    case securityInfo
    case setRecoveryLock
    case clearRecoveryLock
    case installRestrictionsProfile
}

public struct LocalMDMQueuedCommand: Codable, Equatable, Sendable {
    public let uuid: String
    public let kind: LocalMDMCommandKind
    public let newPassword: String?
    public let currentPassword: String?
    public let profileDataBase64: String?

    public init(
        uuid: String = UUID().uuidString,
        kind: LocalMDMCommandKind,
        newPassword: String? = nil,
        currentPassword: String? = nil,
        profileDataBase64: String? = nil
    ) {
        self.uuid = uuid
        self.kind = kind
        self.newPassword = newPassword
        self.currentPassword = currentPassword
        self.profileDataBase64 = profileDataBase64
    }
}

public final class LocalMDMProtocolHandler: @unchecked Sendable {
    public struct CheckInOutcome: Equatable, Sendable {
        public let responseData: Data
        public let stateChanged: Bool
        public let checkoutTamperDetected: Bool
    }

    public struct ConnectOutcome: Equatable, Sendable {
        public let responseData: Data
        public let stateChanged: Bool
        public let recoveryLockStateChanged: Bool?
        public let lastError: String?
    }

    private let lock = NSLock()
    public private(set) var state: LocalSelfMDMState
    public private(set) var vaultData: RecoveryLockVaultData
    private var commandQueue: [LocalMDMQueuedCommand] = []
    private var inFlightCommands: [String: LocalMDMCommandKind] = [:]

    public init(state: LocalSelfMDMState = LocalSelfMDMState(), vaultData: RecoveryLockVaultData = RecoveryLockVaultData()) {
        self.state = state
        self.vaultData = vaultData
    }

    public func enqueue(_ command: LocalMDMQueuedCommand) {
        lock.withLock {
            commandQueue.append(command)
        }
    }

    public func pendingQueueCount() -> Int {
        lock.withLock { commandQueue.count }
    }

    public func handleCheckIn(plistData: Data, at now: Date = Date()) -> CheckInOutcome {
        guard let dict = (try? PropertyListSerialization.propertyList(from: plistData, format: nil)) as? [String: Any],
              let messageType = dict["MessageType"] as? String
        else {
            return CheckInOutcome(responseData: Data(), stateChanged: false, checkoutTamperDetected: false)
        }

        return lock.withLock {
            switch messageType {
            case "Authenticate":
                if let udid = dict["UDID"] as? String, !udid.isEmpty {
                    state.enrolledDeviceUDID = udid
                }
                if let topic = dict["Topic"] as? String, !topic.isEmpty, state.apnsTopic == nil {
                    state.apnsTopic = topic
                }
                return CheckInOutcome(responseData: emptyPlist(), stateChanged: true, checkoutTamperDetected: false)

            case "TokenUpdate":
                if let udid = dict["UDID"] as? String, !udid.isEmpty {
                    state.enrolledDeviceUDID = udid
                }
                if let tokenData = dict["Token"] as? Data, !tokenData.isEmpty {
                    vaultData.devicePushTokenBase64 = tokenData.base64EncodedString()
                    state.hasPushToken = true
                }
                if let magic = dict["PushMagic"] as? String, !magic.isEmpty {
                    vaultData.pushMagic = magic
                }
                return CheckInOutcome(responseData: emptyPlist(), stateChanged: true, checkoutTamperDetected: false)

            case "SetBootstrapToken":
                if let tokenData = dict["BootstrapToken"] as? Data, !tokenData.isEmpty {
                    vaultData.bootstrapTokenBase64 = tokenData.base64EncodedString()
                    state.bootstrapTokenEscrowedLocally = true
                }
                return CheckInOutcome(responseData: emptyPlist(), stateChanged: true, checkoutTamperDetected: false)

            case "GetBootstrapToken":
                var resp: [String: Any] = [:]
                if let b64 = vaultData.bootstrapTokenBase64, let data = Data(base64Encoded: b64) {
                    resp["BootstrapToken"] = data
                }
                return CheckInOutcome(responseData: encodePlist(resp), stateChanged: false, checkoutTamperDetected: false)

            case "CheckOut":
                let wasArmed = state.recoveryLockVerifiedActive == true
                state.hasPushToken = false
                vaultData.devicePushTokenBase64 = nil
                vaultData.pushMagic = nil
                return CheckInOutcome(responseData: emptyPlist(), stateChanged: true, checkoutTamperDetected: wasArmed)

            default:
                return CheckInOutcome(responseData: emptyPlist(), stateChanged: false, checkoutTamperDetected: false)
            }
        }
    }

    public func handleConnect(plistData: Data, at now: Date = Date()) -> ConnectOutcome {
        guard let dict = (try? PropertyListSerialization.propertyList(from: plistData, format: nil)) as? [String: Any] else {
            return ConnectOutcome(responseData: emptyPlist(), stateChanged: false, recoveryLockStateChanged: nil, lastError: "Malformed MDM Connect plist")
        }

        return lock.withLock {
            var stateChanged = false
            var recoveryLockChanged: Bool? = nil
            var recordedError: String? = nil

            let status = (dict["Status"] as? String) ?? "Idle"
            let commandUUID = dict["CommandUUID"] as? String

            if status == "Acknowledged", let commandUUID, let kind = inFlightCommands.removeValue(forKey: commandUUID) {
                stateChanged = true
                switch kind {
                case .securityInfo:
                    state.lastSecurityInfoAt = now
                    state.lastMDMError = nil
                    if let secInfo = dict["SecurityInfo"] as? [String: Any] {
                        let isLocked = (secInfo["RecoveryLock"] as? Bool)
                            ?? (secInfo["IsRecoveryLockEnabled"] as? Bool)
                        if let isLocked {
                            let previous = state.recoveryLockVerifiedActive
                            state.recoveryLockVerifiedActive = isLocked
                            if previous != isLocked {
                                recoveryLockChanged = isLocked
                            }
                            if isLocked {
                                if state.recoveryLockArmedAt == nil {
                                    state.recoveryLockArmedAt = now
                                }
                            } else {
                                state.recoveryLockArmedAt = nil
                                state.autoDisarmTriggeredAt = nil
                            }
                        }
                    }

                case .setRecoveryLock:
                    state.recoveryLockArmedAt = now
                    state.recoveryLockVerifiedActive = true
                    state.lastMDMError = nil
                    recoveryLockChanged = true
                    // Auto-queue live SecurityInfo verification.
                    commandQueue.insert(LocalMDMQueuedCommand(kind: .securityInfo), at: 0)

                case .clearRecoveryLock:
                    state.recoveryLockArmedAt = nil
                    state.recoveryLockVerifiedActive = false
                    state.autoDisarmTriggeredAt = nil
                    state.lastMDMError = nil
                    recoveryLockChanged = false
                    // Auto-queue live SecurityInfo verification.
                    commandQueue.insert(LocalMDMQueuedCommand(kind: .securityInfo), at: 0)

                case .installRestrictionsProfile:
                    state.lastMDMError = nil
                }
            } else if status == "Error" || status == "CommandFormatError" {
                if let commandUUID {
                    inFlightCommands.removeValue(forKey: commandUUID)
                }
                let chain = (dict["ErrorChain"] as? [[String: Any]])?.first
                let msg = (chain?["LocalizedDescription"] as? String)
                    ?? (chain?["ErrorCode"].map { "MDM error code \($0)" })
                    ?? "MDM command failed (\(status))."
                state.lastMDMError = msg
                recordedError = msg
                stateChanged = true
            }

            if !commandQueue.isEmpty {
                let next = commandQueue.removeFirst()
                inFlightCommands[next.uuid] = next.kind
                return ConnectOutcome(
                    responseData: encodeCommandPlist(next),
                    stateChanged: stateChanged,
                    recoveryLockStateChanged: recoveryLockChanged,
                    lastError: recordedError
                )
            }

            return ConnectOutcome(
                responseData: emptyPlist(),
                stateChanged: stateChanged,
                recoveryLockStateChanged: recoveryLockChanged,
                lastError: recordedError
            )
        }
    }

    private func encodeCommandPlist(_ cmd: LocalMDMQueuedCommand) -> Data {
        var commandDict: [String: Any] = [:]
        switch cmd.kind {
        case .securityInfo:
            commandDict["RequestType"] = "SecurityInfo"
            commandDict["Queries"] = [
                "RecoveryLock",
                "IsRecoveryLockEnabled",
                "BootstrapTokenAllowedForAuthentication",
                "FDE_Enabled",
                "HardwareEncryptionCaps",
            ]
        case .setRecoveryLock:
            commandDict["RequestType"] = "SetRecoveryLock"
            if let current = cmd.currentPassword, !current.isEmpty {
                commandDict["CurrentPassword"] = current
            }
            commandDict["NewPassword"] = cmd.newPassword ?? ""
        case .clearRecoveryLock:
            commandDict["RequestType"] = "SetRecoveryLock"
            commandDict["CurrentPassword"] = cmd.currentPassword ?? ""
            commandDict["NewPassword"] = ""
        case .installRestrictionsProfile:
            commandDict["RequestType"] = "InstallProfile"
            if let b64 = cmd.profileDataBase64, let data = Data(base64Encoded: b64) {
                commandDict["Payload"] = data
            }
        }
        let envelope: [String: Any] = [
            "CommandUUID": cmd.uuid,
            "Command": commandDict,
        ]
        return encodePlist(envelope)
    }

    private func encodePlist(_ dict: [String: Any]) -> Data {
        (try? PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)) ?? Data()
    }

    private func emptyPlist() -> Data {
        encodePlist([:])
    }
}

// MARK: - APNs Wake-Up Client (Official Apple Push Gateway Only)

public enum APNSWakeupClient {
    /// Transparent official Apple Push Notification gateway endpoint (no third-party servers).
    public static let apnsGatewayBaseURL = "https://api.push.apple.com"

    public static func buildWakeupURL(deviceTokenData: Data) -> URL? {
        guard !deviceTokenData.isEmpty else { return nil }
        let hex = deviceTokenData.map { String(format: "%02x", $0) }.joined()
        var components = URLComponents()
        components.scheme = "https"
        components.host = "api.push.apple.com"
        components.path = "/3/device/\(hex)"
        return components.url
    }

    public static func sendWakeup(
        p12URL: URL,
        p12Passphrase: String,
        apnsTopic: String,
        deviceTokenBase64: String,
        pushMagic: String
    ) async -> (success: Bool, message: String) {
        guard let tokenData = Data(base64Encoded: deviceTokenBase64),
              let url = buildWakeupURL(deviceTokenData: tokenData)
        else {
            return (false, "Missing valid device push token for APNs wake-up.")
        }
        guard let p12Data = try? Data(contentsOf: p12URL),
              let identity = loadIdentity(fromPKCS12: p12Data, passphrase: p12Passphrase)
        else {
            return (false, "Could not load APNs push client certificate identity.")
        }

        var request = URLRequest(url: url, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue(apnsTopic, forHTTPHeaderField: "apns-topic")
        request.setValue("mdm", forHTTPHeaderField: "apns-push-type")
        request.setValue("10", forHTTPHeaderField: "apns-priority")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try? JSONSerialization.data(withJSONObject: ["mdm": pushMagic])

        let delegate = ClientCertSessionDelegate(identity: identity)
        let config = URLSessionConfiguration.ephemeral
        config.waitsForConnectivity = false
        config.httpCookieStorage = nil
        config.urlCache = nil
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        do {
            let (_, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return (false, "No HTTP response from APNs gateway.")
            }
            if (200...299).contains(http.statusCode) {
                return (true, "APNs MDM wake-up sent (HTTP \(http.statusCode)).")
            }
            return (false, "APNs wake-up returned HTTP \(http.statusCode).")
        } catch {
            return (false, "APNs wake-up failed: \(error.localizedDescription)")
        }
    }

    static func loadIdentity(fromPKCS12 data: Data, passphrase: String) -> SecIdentity? {
        var items: CFArray?
        let options: NSDictionary = [kSecImportExportPassphrase as String: passphrase]
        let status = SecPKCS12Import(data as CFData, options, &items)
        guard status == errSecSuccess,
              let list = items as? [[String: Any]],
              let first = list.first,
              let rawIdentity = first[kSecImportItemIdentity as String]
        else {
            return nil
        }
        return (rawIdentity as! SecIdentity)
    }

    private final class ClientCertSessionDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
        private let identity: SecIdentity
        init(identity: SecIdentity) { self.identity = identity }

        func urlSession(
            _ session: URLSession,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodClientCertificate {
                let credential = URLCredential(identity: identity, certificates: nil, persistence: .forSession)
                completionHandler(.useCredential, credential)
            } else {
                completionHandler(.performDefaultHandling, nil)
            }
        }
    }
}

// MARK: - Loopback-Only TLS MDM HTTPS Listener (127.0.0.1:<port>)

public final class LocalMDMServer: @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "local-mdm")
    private let queue = DispatchQueue(label: "com.blockerlab.coreguard.localmdm")
    private var listener: NWListener?
    private let port: UInt16
    private let handler: LocalMDMProtocolHandler
    private let onStateUpdate: @Sendable (LocalSelfMDMState, RecoveryLockVaultData, Bool) -> Void

    public init(
        port: UInt16 = LocalSelfMDMState.defaultPort,
        handler: LocalMDMProtocolHandler,
        onStateUpdate: @escaping @Sendable (LocalSelfMDMState, RecoveryLockVaultData, Bool) -> Void
    ) {
        self.port = port
        self.handler = handler
        self.onStateUpdate = onStateUpdate
    }

    public var isRunning: Bool {
        listener != nil
    }

    public func start(serverP12Data: Data, passphrase: String) throws {
        stop()
        guard let identity = APNSWakeupClient.loadIdentity(fromPKCS12: serverP12Data, passphrase: passphrase),
              let secIdentity = sec_identity_create(identity),
              let nwPort = NWEndpoint.Port(rawValue: port)
        else {
            throw EnforcementError.validationFailed("Invalid local MDM TLS identity or port.")
        }

        let tlsOptions = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tlsOptions.securityProtocolOptions, secIdentity)
        let tcpOptions = NWProtocolTCP.Options()
        let params = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: nwPort)

        let nwListener = try NWListener(using: params)
        nwListener.newConnectionHandler = { [weak self] conn in
            self?.handleConnection(conn)
        }
        nwListener.start(queue: queue)
        self.listener = nwListener
        Self.logger.info("Local loopback MDM server listening on 127.0.0.1:\(self.port)")
    }

    public func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handleConnection(_ conn: NWConnection) {
        conn.start(queue: queue)
        receiveHTTPRequest(on: conn, buffer: Data())
    }

    private func receiveHTTPRequest(on conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] chunk, _, isComplete, error in
            guard let self else {
                conn.cancel()
                return
            }
            var acc = buffer
            if let chunk { acc.append(chunk) }

            let separator = Data("\r\n\r\n".utf8)
            if let headerRange = acc.range(of: separator) {
                let headerStr = String(decoding: acc[..<headerRange.lowerBound], as: UTF8.self)
                let lines = headerStr.split(separator: "\r\n")
                let path = lines.first.flatMap { $0.split(separator: " ").dropFirst().first }.map(String.init) ?? "/"
                let contentLength = lines.compactMap { line -> Int? in
                    guard line.lowercased().hasPrefix("content-length:") else { return nil }
                    return Int(line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces))
                }.first ?? 0
                let bodyStart = headerRange.upperBound
                if acc.count - bodyStart >= contentLength {
                    let body = acc.subdata(in: bodyStart ..< (bodyStart + contentLength))
                    self.respond(on: conn, path: path, body: body)
                    return
                }
            }

            if isComplete || error != nil || acc.count > 1_048_576 {
                conn.cancel()
                return
            }
            self.receiveHTTPRequest(on: conn, buffer: acc)
        }
    }

    private func respond(on conn: NWConnection, path: String, body: Data) {
        let now = Date()
        let respData: Data
        if path.hasPrefix("/checkin") {
            let outcome = handler.handleCheckIn(plistData: body, at: now)
            respData = outcome.responseData
            if outcome.stateChanged || outcome.checkoutTamperDetected {
                onStateUpdate(handler.state, handler.vaultData, outcome.checkoutTamperDetected)
            }
        } else if path.hasPrefix("/mdm") {
            let outcome = handler.handleConnect(plistData: body, at: now)
            respData = outcome.responseData
            if outcome.stateChanged {
                onStateUpdate(handler.state, handler.vaultData, false)
            }
        } else {
            let notFound = Data("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
            conn.send(content: notFound, completion: .contentProcessed { _ in conn.cancel() })
            return
        }

        let headers = "HTTP/1.1 200 OK\r\nContent-Type: application/x-apple-aspen-mdm\r\nContent-Length: \(respData.count)\r\nConnection: close\r\n\r\n"
        var payload = Data(headers.utf8)
        payload.append(respData)
        conn.send(content: payload, completion: .contentProcessed { _ in conn.cancel() })
    }
}

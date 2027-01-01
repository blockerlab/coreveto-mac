import CorePolicy
import Darwin
import Foundation
import OSLog
import Security

/// Manages a root-owned per-machine Keychain signing identity (`CoreGuard Local Machine Signer`)
/// so free/ad-hoc Ed25519-verified CoreGuard releases preserve macOS TCC permissions
/// (Accessibility, Full Disk Access, App Management) across future updates without needing a paid
/// Apple Developer ID certificate.
public struct LocalMachineSigner: Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "local-signer")
    private static let opensslExecutable = "/usr/bin/openssl"
    private static let securityExecutable = "/usr/bin/security"
    private static let codesignExecutable = "/usr/bin/codesign"

    public let keychainURL: URL
    public let passwordFileURL: URL
    public let systemKeychainPath: String
    public let identityName: String
    public let runner: any CommandExecuting
    public let fileFlags: any FileFlagControlling
    public let requiresRoot: Bool

    public init(
        keychainURL: URL = URL(fileURLWithPath: CoreGuardPaths.localSignerKeychainPath),
        passwordFileURL: URL = URL(fileURLWithPath: CoreGuardPaths.localSignerPasswordPath),
        systemKeychainPath: String = "/Library/Keychains/System.keychain",
        identityName: String = CoreGuardPaths.localSignerIdentityName,
        runner: any CommandExecuting = ProcessCommandRunner(),
        fileFlags: (any FileFlagControlling)? = nil,
        requiresRoot: Bool = true
    ) {
        self.keychainURL = keychainURL
        self.passwordFileURL = passwordFileURL
        self.systemKeychainPath = systemKeychainPath
        self.identityName = identityName
        self.runner = runner
        self.fileFlags = fileFlags ?? DarwinFileFlagController(requiresRoot: requiresRoot)
        self.requiresRoot = requiresRoot
    }

    /// Returns `true` only for cryptographically intact ad-hoc bundles (`TeamIdentifier == nil` and `leafCertificate == nil`).
    /// Paid Apple Developer ID bundles and already cert-signed bundles are left untouched.
    public static func shouldLocallySignBundle(
        signatureDetails: AppBundleInspector.CodeSignatureDetails
    ) -> Bool {
        signatureDetails.isCryptographicallyIntact
            && signatureDetails.teamIdentifier == nil
            && signatureDetails.leafCertificateSHA256Hex == nil
    }

    /// Formats a command line for `/usr/bin/security -i` while rejecting control characters and quoting every token.
    public static func formatInteractiveSecurityCommand(_ tokens: [String]) throws -> String {
        var encodedTokens: [String] = []
        encodedTokens.reserveCapacity(tokens.count)
        for token in tokens {
            if token.contains("\n") || token.contains("\r") || token.contains("\0") {
                throw EnforcementError.validationFailed("Interactive security token contains invalid control characters.")
            }
            let escaped = token
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            encodedTokens.append("\"\(escaped)\"")
        }
        return encodedTokens.joined(separator: " ")
    }

    /// Ensures the per-machine keychain & code-signing certificate exist and returns the keychain password.
    @discardableResult
    public func ensureIdentityExists() throws -> String {
        let fm = FileManager.default
        try? fileFlags.setSystemImmutable(false, at: keychainURL)
        try? fileFlags.setSystemImmutable(false, at: passwordFileURL)

        if fm.fileExists(atPath: keychainURL.path),
           fm.fileExists(atPath: passwordFileURL.path),
           let existingPass = try? String(contentsOf: passwordFileURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !existingPass.isEmpty
        {
            _ = try? runSecurityInteractiveBestEffort(
                commands: [["unlock-keychain", "-p", existingPass, keychainURL.path]]
            )
            let verifiedCheck = try? runner.run(
                executable: Self.securityExecutable,
                arguments: ["find-identity", "-v", "-p", "codesigning", keychainURL.path]
            )
            if verifiedCheck?.exitCode == 0, verifiedCheck?.stdout.contains(identityName) == true {
                return existingPass
            }
            // If identity exists in the keychain without trust cache, re-trust existing cert instead of rotating keys.
            let rawCheck = try? runner.run(
                executable: Self.securityExecutable,
                arguments: ["find-identity", "-p", "codesigning", keychainURL.path]
            )
            if rawCheck?.exitCode == 0,
               rawCheck?.stdout.contains(identityName) == true,
               let pemResult = try? runner.run(
                   executable: Self.securityExecutable,
                   arguments: ["find-certificate", "-c", identityName, "-p", keychainURL.path]
               ),
               pemResult.exitCode == 0,
               pemResult.stdout.contains("BEGIN CERTIFICATE")
            {
                let certTmp = keychainURL.deletingLastPathComponent()
                    .appendingPathComponent(".cg-retrust-\(UUID().uuidString).cer", isDirectory: false)
                defer { try? fm.removeItem(at: certTmp) }
                if (try? SafeFileOps.writeFileAtomicNoFollow(
                    data: Data(pemResult.stdout.utf8),
                    to: certTmp,
                    mode: 0o600
                )) != nil {
                    _ = try? runner.run(
                        executable: Self.securityExecutable,
                        arguments: ["delete-certificate", "-c", identityName, systemKeychainPath]
                    )
                    let trustRes = try? runner.run(
                        executable: Self.securityExecutable,
                        arguments: [
                            "add-trusted-cert", "-d", "-r", "trustAsRoot", "-p", "codeSign",
                            "-k", systemKeychainPath, certTmp.path,
                        ]
                    )
                    if trustRes?.exitCode == 0 {
                        return existingPass
                    }
                }
            }
        }

        let parentDir = keychainURL.deletingLastPathComponent()
        try fm.createDirectory(at: parentDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        setRootOwnershipIfApplicable(at: parentDir)

        let keychainPassword = try generateRandomHex(byteCount: 32)
        try writeSecretFile(keychainPassword + "\n", to: passwordFileURL)

        let workDir = parentDir.appendingPathComponent(".cg-local-signer-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: workDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        _ = Darwin.chmod(workDir.path, 0o700)
        setRootOwnershipIfApplicable(at: workDir)
        defer { try? fm.removeItem(at: workDir) }

        let configURL = workDir.appendingPathComponent("openssl.cnf")
        let keyURL = workDir.appendingPathComponent("signer.key.pem")
        let certURL = workDir.appendingPathComponent("signer.cert.pem")
        let p12URL = workDir.appendingPathComponent("signer.p12")
        let p12PassURL = workDir.appendingPathComponent("p12.pass")

        let opensslConfig = """
        [req]
        distinguished_name = req_distinguished_name
        x509_extensions = codesign_ext
        prompt = no

        [req_distinguished_name]
        CN = \(identityName)
        O = CoreGuard Local

        [codesign_ext]
        basicConstraints = critical,CA:FALSE
        keyUsage = critical,digitalSignature
        extendedKeyUsage = critical,codeSigning
        subjectKeyIdentifier = hash
        """
        try Data(opensslConfig.utf8).write(to: configURL, options: [.atomic])

        try runChecked(
            executable: Self.opensslExecutable,
            arguments: [
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                "-days", "7300", "-config", configURL.path,
                "-keyout", keyURL.path, "-out", certURL.path,
            ]
        )

        let p12Password = try generateRandomHex(byteCount: 24)
        try writeSecretFile(p12Password, to: p12PassURL)

        try runChecked(
            executable: Self.opensslExecutable,
            arguments: [
                "pkcs12", "-export", "-inkey", keyURL.path, "-in", certURL.path,
                "-out", p12URL.path, "-passout", "file:\(p12PassURL.path)",
            ]
        )

        if fm.fileExists(atPath: keychainURL.path) {
            try? fm.removeItem(at: keychainURL)
        }

        try runSecurityInteractive(
            commands: [["create-keychain", "-p", keychainPassword, keychainURL.path]]
        )
        try runChecked(
            executable: Self.securityExecutable,
            arguments: ["set-keychain-settings", keychainURL.path]
        )
        try runSecurityInteractive(
            commands: [["unlock-keychain", "-p", keychainPassword, keychainURL.path]]
        )
        try runSecurityInteractive(
            commands: [[
                "import", p12URL.path, "-k", keychainURL.path, "-f", "pkcs12",
                "-P", p12Password, "-T", Self.codesignExecutable,
            ]]
        )
        try runSecurityInteractive(
            commands: [[
                "set-key-partition-list", "-S", "apple-tool:,apple:,codesign:",
                "-s", "-k", keychainPassword, keychainURL.path,
            ]]
        )
        _ = try? runner.run(
            executable: Self.securityExecutable,
            arguments: ["delete-certificate", "-c", identityName, systemKeychainPath]
        )
        try runChecked(
            executable: Self.securityExecutable,
            arguments: [
                "add-trusted-cert", "-d", "-r", "trustAsRoot", "-p", "codeSign",
                "-k", systemKeychainPath, certURL.path,
            ]
        )

        _ = Darwin.chmod(keychainURL.path, 0o600)
        setRootOwnershipIfApplicable(at: keychainURL)
        _ = Darwin.chmod(passwordFileURL.path, 0o600)
        setRootOwnershipIfApplicable(at: passwordFileURL)

        Self.logger.notice("Provisioned per-machine CoreGuard local signing identity at \(keychainURL.path, privacy: .public)")
        return keychainPassword
    }

    /// Extracts the 40-character uppercase hex SHA-1 fingerprint for `name` from `security find-identity` output.
    public static func parseIdentitySHA1(from findIdentityOutput: String, matching name: String) -> String? {
        for rawLine in findIdentityOutput.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard line.contains("\"\(name)\"") else { continue }
            for token in line.split(whereSeparator: \.isWhitespace) {
                let s = String(token)
                if s.count == 40, s.allSatisfy(\.isHexDigit) {
                    return s.uppercased()
                }
            }
        }
        return nil
    }

    private static func parseKeychainSearchList(from output: String) -> [String] {
        var paths: [String] = []
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("\""), trimmed.hasSuffix("\""), trimmed.count >= 2 {
                let path = String(trimmed.dropFirst().dropLast())
                if !path.isEmpty {
                    paths.append(path)
                }
            }
        }
        return paths
    }

    /// Re-signs an ad-hoc `CoreGuardApp.app` bundle (and its embedded `coreguardd`) with the per-machine
    /// trusted local certificate so TCC permissions survive upgrades. Returns `false` if skipped.
    @discardableResult
    public func signAppBundleIfAdHoc(at appBundleURL: URL, lockKeychainAfter: Bool = true) throws -> Bool {
        let details = AppBundleInspector.inspectCodeSignatureDetails(at: appBundleURL)
        guard Self.shouldLocallySignBundle(signatureDetails: details) else {
            return false
        }

        let password = try ensureIdentityExists()
        try runSecurityInteractive(
            commands: [["unlock-keychain", "-p", password, keychainURL.path]]
        )

        let originalKeychains: [String]
        if let listOut = try? runner.run(executable: Self.securityExecutable, arguments: ["list-keychains"]) {
            originalKeychains = Self.parseKeychainSearchList(from: listOut.stdout)
        } else {
            originalKeychains = []
        }

        var updatedSearchList = [keychainURL.path] + originalKeychains.filter { $0 != keychainURL.path }
        if !updatedSearchList.contains(systemKeychainPath) {
            updatedSearchList.append(systemKeychainPath)
        }
        _ = try? runner.run(
            executable: Self.securityExecutable,
            arguments: ["list-keychains", "-s"] + updatedSearchList
        )

        defer {
            if !originalKeychains.isEmpty {
                _ = try? runner.run(
                    executable: Self.securityExecutable,
                    arguments: ["list-keychains", "-s"] + originalKeychains
                )
            }
            if lockKeychainAfter {
                _ = try? runner.run(
                    executable: Self.securityExecutable,
                    arguments: ["lock-keychain", keychainURL.path]
                )
            }
        }

        let resolvedSignTarget: String
        if let findOut = try? runner.run(
            executable: Self.securityExecutable,
            arguments: ["find-identity", "-v", "-p", "codesigning", keychainURL.path]
        ),
           let sha1 = Self.parseIdentitySHA1(from: findOut.stdout, matching: identityName)
        {
            resolvedSignTarget = sha1
        } else {
            resolvedSignTarget = identityName
        }

        let daemonBinaryURL = appBundleURL.appendingPathComponent("Contents/Helpers/coreguardd", isDirectory: false)
        if FileManager.default.isExecutableFile(atPath: daemonBinaryURL.path) {
            try runChecked(
                executable: Self.codesignExecutable,
                arguments: [
                    "--force", "--options", "runtime",
                    "--identifier", "com.blockerlab.coreguard",
                    "--keychain", keychainURL.path,
                    "--sign", resolvedSignTarget,
                    daemonBinaryURL.path,
                ]
            )
        }

        let nativeHostBinaryURL = appBundleURL.appendingPathComponent("Contents/Helpers/coreguard-native-host", isDirectory: false)
        if FileManager.default.isExecutableFile(atPath: nativeHostBinaryURL.path) {
            try runChecked(
                executable: Self.codesignExecutable,
                arguments: [
                    "--force", "--options", "runtime",
                    "--identifier", "com.blockerlab.coreguard.native-host",
                    "--keychain", keychainURL.path,
                    "--sign", resolvedSignTarget,
                    nativeHostBinaryURL.path,
                ]
            )
        }

        try runChecked(
            executable: Self.codesignExecutable,
            arguments: [
                "--force", "--options", "runtime",
                "--keychain", keychainURL.path,
                "--sign", resolvedSignTarget,
                appBundleURL.path,
            ]
        )
        try runChecked(
            executable: Self.codesignExecutable,
            arguments: ["--verify", "--deep", "--strict", appBundleURL.path]
        )

        Self.logger.notice("Locally re-signed ad-hoc bundle at \(appBundleURL.path, privacy: .public) for TCC continuity")
        return true
    }

    /// Removes the per-machine signer keychain, password file, and trusted System.keychain certificate.
    public func removeAllLocalSignerArtifacts() {
        try? fileFlags.setSystemImmutable(false, at: keychainURL)
        try? fileFlags.setSystemImmutable(false, at: passwordFileURL)
        let fm = FileManager.default
        if fm.fileExists(atPath: keychainURL.path) {
            try? fm.removeItem(at: keychainURL)
        }
        if fm.fileExists(atPath: passwordFileURL.path) {
            try? fm.removeItem(at: passwordFileURL)
        }
        _ = try? runner.run(
            executable: Self.securityExecutable,
            arguments: ["delete-certificate", "-c", identityName, systemKeychainPath]
        )
    }

    private func runSecurityInteractive(commands: [[String]]) throws {
        let script = try commands.map { try Self.formatInteractiveSecurityCommand($0) }.joined(separator: "\n") + "\n"
        let result = try runner.run(
            executable: Self.securityExecutable,
            arguments: ["-i"],
            standardInput: Data(script.utf8)
        )
        if result.exitCode != 0 {
            throw EnforcementError.commandFailed(
                executable: Self.securityExecutable,
                exitCode: result.exitCode,
                stderr: result.stderr
            )
        }
    }

    private func runSecurityInteractiveBestEffort(commands: [[String]]) throws -> CommandResult {
        let script = try commands.map { try Self.formatInteractiveSecurityCommand($0) }.joined(separator: "\n") + "\n"
        return try runner.run(
            executable: Self.securityExecutable,
            arguments: ["-i"],
            standardInput: Data(script.utf8)
        )
    }

    private func runChecked(executable: String, arguments: [String]) throws {
        let result = try runner.run(executable: executable, arguments: arguments)
        if result.exitCode != 0 {
            throw EnforcementError.commandFailed(
                executable: executable,
                exitCode: result.exitCode,
                stderr: result.stderr
            )
        }
    }

    private func writeSecretFile(_ content: String, to url: URL) throws {
        try SafeFileOps.writeFileAtomicNoFollow(data: Data(content.utf8), to: url, mode: 0o600)
        setRootOwnershipIfApplicable(at: url)
    }

    private func setRootOwnershipIfApplicable(at url: URL) {
        guard !requiresRoot || Darwin.geteuid() == 0 else {
            return
        }
        if Darwin.geteuid() == 0 {
            try? SafeFileOps.chownNoFollow(uid: 0, gid: 0, at: url)
        }
    }

    private func generateRandomHex(byteCount: Int) throws -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        guard status == errSecSuccess else {
            throw EnforcementError.validationFailed("SecRandomCopyBytes failed with status \(status).")
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}

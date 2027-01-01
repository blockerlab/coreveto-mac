import Foundation
import PackagePlugin

@main
struct PackageAppPlugin: CommandPlugin {
    func performCommand(context: PluginContext, arguments: [String]) async throws {
        var config: PackageManager.BuildConfiguration = .debug
        if arguments.contains("--release") {
            config = .release
        }

        let params = PackageManager.BuildParameters(configuration: config)
        let result = try packageManager.build(.all(includingTests: false), parameters: params)
        guard result.succeeded else {
            Diagnostics.error("SwiftPM build failed:\n\(result.logText)")
            return
        }

        let appBinary = result.builtArtifacts.first(where: { $0.url.lastPathComponent == "CoreGuardApp" })
        let daemonBinary = result.builtArtifacts.first(where: { $0.url.lastPathComponent == "coreguardd" })
        let nativeHostBinary = result.builtArtifacts.first(where: { $0.url.lastPathComponent == "coreguard-native-host" })
        guard let appBinary, let daemonBinary else {
            Diagnostics.error("Expected CoreGuardApp and coreguardd artifacts from SwiftPM build.")
            return
        }

        let fm = FileManager.default
        let packageDir = context.package.directoryURL
        let distDir = packageDir.appendingPathComponent("dist", isDirectory: true)
        let appBundle = distDir.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
        let contentsDir = appBundle.appendingPathComponent("Contents", isDirectory: true)
        let macOSDir = contentsDir.appendingPathComponent("MacOS", isDirectory: true)
        let helpersDir = contentsDir.appendingPathComponent("Helpers", isDirectory: true)
        let resourcesDir = contentsDir.appendingPathComponent("Resources", isDirectory: true)

        if fm.fileExists(atPath: appBundle.path) {
            try fm.removeItem(at: appBundle)
        }
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: helpersDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: resourcesDir, withIntermediateDirectories: true)

        let appDest = macOSDir.appendingPathComponent("CoreGuardApp", isDirectory: false)
        let daemonDest = helpersDir.appendingPathComponent("coreguardd", isDirectory: false)
        let nativeHostDest = helpersDir.appendingPathComponent("coreguard-native-host", isDirectory: false)
        let infoPlistSrc = packageDir.appendingPathComponent("Packaging/CoreGuardApp-Info.plist", isDirectory: false)
        let infoPlistDest = contentsDir.appendingPathComponent("Info.plist", isDirectory: false)
        let iconSrc = packageDir.appendingPathComponent("Packaging/AppIcon.icns", isDirectory: false)
        let iconDest = resourcesDir.appendingPathComponent("AppIcon.icns", isDirectory: false)

        try fm.copyItem(at: appBinary.url, to: appDest)
        try fm.copyItem(at: daemonBinary.url, to: daemonDest)
        if let nativeHostBinary {
            try fm.copyItem(at: nativeHostBinary.url, to: nativeHostDest)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: nativeHostDest.path)
        }
        try fm.copyItem(at: infoPlistSrc, to: infoPlistDest)

        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: appDest.path)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: daemonDest.path)
        try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: infoPlistDest.path)

        if fm.fileExists(atPath: iconSrc.path) {
            try fm.copyItem(at: iconSrc, to: iconDest)
            try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: iconDest.path)
        }

        let companionSrc = packageDir.appendingPathComponent("Extensions/coreguard-companion", isDirectory: true)
        let companionDest = resourcesDir.appendingPathComponent("coreguard-companion", isDirectory: true)
        if fm.fileExists(atPath: companionSrc.path) {
            try fm.copyItem(at: companionSrc, to: companionDest)
        }

        let (signArg, displayName, isExplicit) = resolveSigningIdentity(from: arguments)
        let isDeveloperID = displayName.hasPrefix("Developer ID Application:")

        // Sign inside-out with Hardened Runtime (--options runtime) to block DYLD injection:
        // nested helper binary first, then outer .app bundle.
        guard try runCodesign(
            targetPath: daemonDest.path,
            identity: signArg,
            includeSecureTimestamp: isDeveloperID
        ) == 0 else {
            Diagnostics.error("codesign failed on bundled coreguardd with identity '\(displayName)'.")
            return
        }

        if nativeHostBinary != nil {
            guard try runCodesign(
                targetPath: nativeHostDest.path,
                identity: signArg,
                includeSecureTimestamp: isDeveloperID,
                identifier: "com.blockerlab.coreguard.native-host"
            ) == 0 else {
                Diagnostics.error("codesign failed on bundled coreguard-native-host with identity '\(displayName)'.")
                return
            }
        }

        guard try runCodesign(
            targetPath: appBundle.path,
            identity: signArg,
            includeSecureTimestamp: isDeveloperID
        ) == 0 else {
            Diagnostics.error("codesign failed on CoreGuardApp.app with identity '\(displayName)'.")
            return
        }

        guard try verifyCodesign(appBundlePath: appBundle.path) == 0 else {
            Diagnostics.error("codesign --verify --deep --strict failed on \(appBundle.path)")
            return
        }

        let signingSummary: String
        if isDeveloperID {
            signingSummary = "Developer ID hardened runtime + timestamp ('\(displayName)')"
        } else if signArg != "-" {
            let sourceNote = isExplicit ? "explicit" : "auto-detected"
            signingSummary = "hardened runtime + certificate identity '\(displayName)' (\(sourceNote))"
        } else {
            signingSummary = "hardened runtime + ad-hoc ('-') — open-source builds work without a cert; run with '--disable-sandbox' (or pass --sign / COREGUARD_SIGN_IDENTITY) when using a Keychain certificate such as 'CoreGuard Local Dev' to preserve Accessibility across rebuilds"
        }

        print("Packaged CoreGuardApp.app at \(appBundle.path) with bundled coreguardd at \(daemonDest.path) [signed: \(signingSummary)]")
        relaunchIfPreviouslyRunning(appBundle: appBundle, appExecutable: appDest)
    }

    private func relaunchIfPreviouslyRunning(appBundle: URL, appExecutable: URL) {
        let ps = Process()
        ps.executableURL = URL(fileURLWithPath: "/bin/ps")
        ps.arguments = ["-axo", "pid=,comm="]
        let pipe = Pipe()
        ps.standardOutput = pipe
        ps.standardError = Pipe()
        guard (try? ps.run()) != nil else { return }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        ps.waitUntilExit()
        guard ps.terminationStatus == 0,
              let output = String(data: data, encoding: .utf8)
        else {
            return
        }

        var oldPIDs: [Int32] = []
        let targetPath = appExecutable.path
        for rawLine in output.split(separator: "\n") {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard let spaceIdx = trimmed.firstIndex(where: \.isWhitespace) else { continue }
            let pidStr = String(trimmed[..<spaceIdx])
            let comm = String(trimmed[spaceIdx...]).trimmingCharacters(in: .whitespaces)
            if comm == targetPath, let pid = Int32(pidStr), pid > 1 {
                oldPIDs.append(pid)
            }
        }

        guard !oldPIDs.isEmpty else { return }

        for pid in oldPIDs {
            let killProc = Process()
            killProc.executableURL = URL(fileURLWithPath: "/bin/kill")
            killProc.arguments = ["-TERM", "\(pid)"]
            try? killProc.run()
            killProc.waitUntilExit()
        }
        Thread.sleep(forTimeInterval: 0.4)

        let openProc = Process()
        openProc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        openProc.arguments = ["-n", appBundle.path]
        try? openProc.run()
        openProc.waitUntilExit()
    }

    private struct DiscoveredIdentity {
        let hash: String
        let displayName: String
    }

    private func resolveSigningIdentity(from arguments: [String]) -> (signArg: String, displayName: String, isExplicit: Bool) {
        for (index, arg) in arguments.enumerated() {
            if arg.hasPrefix("--sign=") {
                let value = String(arg.dropFirst("--sign=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !value.isEmpty {
                    return (value, value, true)
                }
            } else if arg == "--sign", index + 1 < arguments.count {
                let value = arguments[index + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                if !value.isEmpty {
                    return (value, value, true)
                }
            }
        }

        if let envValue = ProcessInfo.processInfo.environment["COREGUARD_SIGN_IDENTITY"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !envValue.isEmpty
        {
            return (envValue, envValue, true)
        }

        let identities = discoverValidCodesigningIdentities()
        if let devID = identities.first(where: { $0.displayName.hasPrefix("Developer ID Application:") }) {
            return (devID.hash, devID.displayName, false)
        }
        if let appleDev = identities.first(where: { $0.displayName.hasPrefix("Apple Development:") }) {
            return (appleDev.hash, appleDev.displayName, false)
        }
        if let localDev = identities.first(where: { $0.displayName == "CoreGuard Local Dev" }) {
            return (localDev.hash, localDev.displayName, false)
        }
        return ("-", "-", false)
    }

    private func discoverValidCodesigningIdentities() -> [DiscoveredIdentity] {
        do {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
            process.arguments = ["find-identity", "-v", "-p", "codesigning"]
            let stdoutPipe = Pipe()
            process.standardOutput = stdoutPipe
            process.standardError = Pipe()
            try process.run()
            let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard process.terminationStatus == 0,
                  let text = String(data: data, encoding: .utf8)
            else {
                return []
            }

            var results: [DiscoveredIdentity] = []
            var seenHashes = Set<String>()
            for rawLine in text.split(separator: "\n") {
                let line = String(rawLine)
                guard let firstQuote = line.firstIndex(of: "\""),
                      let lastQuote = line.lastIndex(of: "\""),
                      firstQuote < lastQuote
                else {
                    continue
                }
                let prefixTokens = line[..<firstQuote].split(whereSeparator: \.isWhitespace)
                guard let rawHash = prefixTokens.last else { continue }
                let hash = String(rawHash).uppercased()
                guard hash.count == 40,
                      hash.unicodeScalars.allSatisfy({
                          ("0"..."9").contains($0) || ("A"..."F").contains($0)
                      })
                else {
                    continue
                }

                let nameStart = line.index(after: firstQuote)
                let name = String(line[nameStart ..< lastQuote]).trimmingCharacters(in: .whitespacesAndNewlines)
                if !name.isEmpty, seenHashes.insert(hash).inserted {
                    results.append(DiscoveredIdentity(hash: hash, displayName: name))
                }
            }
            return results
        } catch {
            return []
        }
    }

    private func runCodesign(
        targetPath: String,
        identity: String,
        includeSecureTimestamp: Bool,
        identifier: String? = nil
    ) throws -> Int32 {
        var args = ["--force", "--options", "runtime", "--sign", identity]
        if let identifier {
            args.append(contentsOf: ["--identifier", identifier])
        }
        if includeSecureTimestamp {
            args.append("--timestamp")
        }
        args.append(targetPath)

        let codesign = Process()
        codesign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        codesign.arguments = args
        try codesign.run()
        codesign.waitUntilExit()
        return codesign.terminationStatus
    }

    private func verifyCodesign(appBundlePath: String) throws -> Int32 {
        let verify = Process()
        verify.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        verify.arguments = ["--verify", "--deep", "--strict", appBundlePath]
        try verify.run()
        verify.waitUntilExit()
        return verify.terminationStatus
    }
}

#!/usr/bin/env swift
import CryptoKit
import Darwin
import Foundation

private struct Manifest: Codable {
    let appBinarySHA256: String
    let buildNumber: Int
    let classicZipSHA256: String?
    let daemonBinarySHA256: String
    let gitlabProject: String
    let publishedAtISO8601: String
    let version: String
}

private struct Envelope: Codable {
    let keyID: String
    let manifestJSONBase64: String
    let signatureBase64: String
}

private enum SignCLIError: Error, CustomStringConvertible {
    case usage(String)
    case fileMissing(String)
    case invalidKey(String)
    case verificationFailed(String)

    var description: String {
        switch self {
        case let .usage(msg),
             let .fileMissing(msg),
             let .invalidKey(msg),
             let .verificationFailed(msg):
            return msg
        }
    }
}

private func sha256Hex(ofFileAt url: URL) throws -> String {
    guard FileManager.default.fileExists(atPath: url.path) else {
        throw SignCLIError.fileMissing("Missing binary at \(url.path)")
    }
    let handle = try FileHandle(forReadingFrom: url)
    defer { try? handle.close() }
    var hasher = SHA256()
    while true {
        let chunk = try handle.read(upToCount: 65_536)
        guard let chunk, !chunk.isEmpty else { break }
        hasher.update(data: chunk)
    }
    return hasher.finalize().map { String(format: "%02x", $0) }.joined()
}

private func value(after flag: String, in args: [String]) -> String? {
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else {
        return nil
    }
    return args[idx + 1]
}

private func loadOrGenerateKey(at path: String) throws -> Curve25519.Signing.PrivateKey {
    let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
    let dir = url.deletingLastPathComponent()
    try FileManager.default.createDirectory(
        at: dir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
    )
    _ = Darwin.chmod(dir.path, 0o700)

    if FileManager.default.fileExists(atPath: url.path) {
        let rawText = try String(contentsOf: url, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard let rawData = Data(base64Encoded: rawText) else {
            throw SignCLIError.invalidKey("Existing key file at \(url.path) is not valid base64.")
        }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: rawData)
    }

    let key = Curve25519.Signing.PrivateKey()
    let encoded = key.rawRepresentation.base64EncodedString() + "\n"
    try Data(encoded.utf8).write(to: url, options: [.atomic])
    _ = Darwin.chmod(url.path, 0o600)
    return key
}

private func run() throws {
    let args = Array(CommandLine.arguments.dropFirst())
    if let keyPath = value(after: "--generate-key", in: args) {
        let key = try loadOrGenerateKey(at: keyPath)
        print("KEY_FILE=\((keyPath as NSString).expandingTildeInPath)")
        print("PUBLIC_KEY_BASE64=\(key.publicKey.rawRepresentation.base64EncodedString())")
        return
    }

    if let appPath = value(after: "--sign-bundle", in: args) {
        guard let outPath = value(after: "--out", in: args),
              let keyPath = value(after: "--key-file", in: args),
              let version = value(after: "--version", in: args),
              let buildStr = value(after: "--build", in: args),
              let buildNum = Int(buildStr)
        else {
            throw SignCLIError.usage(
                "Usage: sign-release.swift --sign-bundle <app> --out <sig.json> --key-file <key> --version <ver> --build <num> [--project owner/repo]"
            )
        }
        let project = value(after: "--project", in: args) ?? "blockerlab/coreguard-mac"
        let key = try loadOrGenerateKey(at: keyPath)

        let appURL = URL(fileURLWithPath: appPath)
        let appBinaryURL = appURL.appendingPathComponent("Contents/MacOS/CoreGuardApp", isDirectory: false)
        let daemonBinaryURL = appURL.appendingPathComponent("Contents/Helpers/coreguardd", isDirectory: false)

        let appHash = try sha256Hex(ofFileAt: appBinaryURL)
        let daemonHash = try sha256Hex(ofFileAt: daemonBinaryURL)
        var classicHash: String?
        if let classicZipPath = value(after: "--classic-zip", in: args),
           FileManager.default.fileExists(atPath: classicZipPath) {
            classicHash = try sha256Hex(ofFileAt: URL(fileURLWithPath: classicZipPath))
        }

        let isoFormatter = ISO8601DateFormatter()
        isoFormatter.formatOptions = [.withInternetDateTime]

        let manifest = Manifest(
            appBinarySHA256: appHash,
            buildNumber: buildNum,
            classicZipSHA256: classicHash,
            daemonBinarySHA256: daemonHash,
            gitlabProject: project,
            publishedAtISO8601: isoFormatter.string(from: Date()),
            version: version
        )

        let canonicalEncoder = JSONEncoder()
        canonicalEncoder.outputFormatting = [.sortedKeys]
        let manifestData = try canonicalEncoder.encode(manifest)
        let signature = try key.signature(for: manifestData)

        let envelope = Envelope(
            // Preserved as blockerguy-release-2026-v1 so v1.0.1 installs can verify upgrades cleanly.
            keyID: "blockerguy-release-2026-v1",
            manifestJSONBase64: manifestData.base64EncodedString(),
            signatureBase64: signature.base64EncodedString()
        )
        let outEncoder = JSONEncoder()
        outEncoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        var outData = try outEncoder.encode(envelope)
        outData.append(0x0A)
        try outData.write(to: URL(fileURLWithPath: outPath), options: [.atomic])
        print("Signed CoreGuard v\(version) (build \(buildNum)) -> \(outPath)")
        return
    }

    if let appPath = value(after: "--verify-bundle", in: args) {
        guard let sigPath = value(after: "--signature", in: args),
              let pubBase64 = value(after: "--public-key", in: args),
              let pubData = Data(base64Encoded: pubBase64)
        else {
            throw SignCLIError.usage(
                "Usage: sign-release.swift --verify-bundle <app> --signature <sig.json> --public-key <base64>"
            )
        }
        let pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubData)
        let envelopeData = try Data(contentsOf: URL(fileURLWithPath: sigPath))
        let envelope = try JSONDecoder().decode(Envelope.self, from: envelopeData)
        guard let manifestData = Data(base64Encoded: envelope.manifestJSONBase64),
              let sigData = Data(base64Encoded: envelope.signatureBase64)
        else {
            throw SignCLIError.verificationFailed("Malformed envelope base64 payload.")
        }
        guard pubKey.isValidSignature(sigData, for: manifestData) else {
            throw SignCLIError.verificationFailed("Ed25519 signature verification failed.")
        }
        let manifest = try JSONDecoder().decode(Manifest.self, from: manifestData)
        let appURL = URL(fileURLWithPath: appPath)
        let actualApp = try sha256Hex(ofFileAt: appURL.appendingPathComponent("Contents/MacOS/CoreGuardApp"))
        let actualDaemon = try sha256Hex(ofFileAt: appURL.appendingPathComponent("Contents/Helpers/coreguardd"))
        guard actualApp.lowercased() == manifest.appBinarySHA256.lowercased() else {
            throw SignCLIError.verificationFailed("CoreGuardApp binary SHA-256 mismatch.")
        }
        guard actualDaemon.lowercased() == manifest.daemonBinarySHA256.lowercased() else {
            throw SignCLIError.verificationFailed("coreguardd binary SHA-256 mismatch.")
        }
        print("Verified CoreGuard v\(manifest.version) (build \(manifest.buildNumber)) cleanly.")
        return
    }

    throw SignCLIError.usage(
        "Specify --generate-key <path>, --sign-bundle <app> ..., or --verify-bundle <app> ..."
    )
}

do {
    try run()
} catch {
    fputs("sign-release error: \(error)\n", stderr)
    Darwin.exit(1)
}

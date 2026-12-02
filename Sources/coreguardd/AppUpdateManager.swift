import CorePolicy
import Foundation
import OSLog

/// Errors raised while fetching and verifying an official CoreGuard update bundle.
public enum AppUpdateError: Error, LocalizedError, Equatable, Sendable {
    case downloadFailed(statusCode: Int, resource: String)
    case missingChecksum(String)
    case checksumMismatch(expected: String, actual: String)
    case extractionFailed(String)
    case missingExtractedArtifact(String)

    public var errorDescription: String? {
        switch self {
        case let .downloadFailed(statusCode, resource):
            if statusCode == 429 {
                return "GitLab temporarily rate-limited downloads from this IP (HTTP 429). Please retry later."
            }
            return "Failed downloading \(resource) (HTTP \(statusCode))."
        case let .missingChecksum(fileName):
            return "Missing SHA-256 checksum entry for \(fileName) in SHA256SUMS.txt."
        case let .checksumMismatch(expected, actual):
            return "Downloaded archive SHA-256 mismatch (expected \(expected), got \(actual))."
        case let .extractionFailed(reason):
            return "Could not extract verified release archive: \(reason)"
        case let .missingExtractedArtifact(name):
            return "Release archive is missing required \(name)."
        }
    }
}

/// Checks GitLab permalink releases for newer Ed25519-signed CoreGuard builds and installs verified upgrades.
public struct AppUpdateManager: Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "app-updater")
    public static let defaultBaseDownloadsURL = URL(
        string: "https://gitlab.com/blockerlab/coreguard-mac/-/releases/permalink/latest/downloads"
    )!

    private final class CacheState: @unchecked Sendable {
        private let lock = NSLock()
        private var cachedEnvelope: (data: Data, fetchedAt: Date)?
        private var rateLimitedUntil: Date?

        func snapshotEnvelope(now: Date, maxAge: TimeInterval = 300) -> Data? {
            lock.withLock {
                guard let entry = cachedEnvelope, now.timeIntervalSince(entry.fetchedAt) < maxAge else {
                    return nil
                }
                return entry.data
            }
        }

        func storeEnvelope(_ data: Data, at now: Date) {
            lock.withLock {
                cachedEnvelope = (data, now)
                rateLimitedUntil = nil
            }
        }

        func activeRateLimitUntil(now: Date) -> Date? {
            lock.withLock {
                guard let until = rateLimitedUntil, now < until else { return nil }
                return until
            }
        }

        func recordRateLimit(until: Date) {
            lock.withLock {
                rateLimitedUntil = until
            }
        }
    }

    private let fetcher: any RemoteURLFetching
    private let runner: any CommandExecuting
    private let baseDownloadsURL: URL
    private let cacheState = CacheState()

    public init(
        fetcher: any RemoteURLFetching = URLSessionRemoteFetcher(timeoutSeconds: 30),
        runner: any CommandExecuting = ProcessCommandRunner(),
        baseDownloadsURL: URL = AppUpdateManager.defaultBaseDownloadsURL
    ) {
        self.fetcher = fetcher
        self.runner = runner
        self.baseDownloadsURL = baseDownloadsURL
    }

    public static func parseSHA256(forFileName fileName: String, in checksumsText: String) -> String? {
        for rawLine in checksumsText.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            let parts = line.split(whereSeparator: \.isWhitespace)
            guard parts.count >= 2 else { continue }
            let hash = String(parts[0]).lowercased()
            let target = String(parts[1]).trimmingCharacters(in: CharacterSet(charactersIn: "*./"))
            let lastName = (target as NSString).lastPathComponent
            if lastName == fileName, hash.count == 64, hash.allSatisfy(\.isHexDigit) {
                return hash
            }
        }
        return nil
    }

    /// Fetches and cryptographically verifies `ReleaseSignature.json` from the official GitLab release permalink.
    public func checkForUpdates(
        currentVersion: String = CoreGuardPaths.daemonVersion,
        publicKeyBase64: String = ReleaseSignatureVerifier.officialPublicKeyBase64,
        at now: Date = Date()
    ) async -> AppUpdateStatus {
        let signatureURL = baseDownloadsURL.appendingPathComponent("ReleaseSignature.json")
        do {
            let envelopeData: Data
            if let cached = cacheState.snapshotEnvelope(now: now) {
                envelopeData = cached
            } else if let blockedUntil = cacheState.activeRateLimitUntil(now: now) {
                let mins = max(1, Int(ceil(blockedUntil.timeIntervalSince(now) / 60)))
                return AppUpdateStatus(
                    currentVersion: currentVersion,
                    latestVersion: nil,
                    updateAvailable: false,
                    checkedAt: now,
                    errorMessage: "GitLab rate-limited update checks (HTTP 429). Next retry allowed in ~\(mins) min."
                )
            } else {
                let (data, statusCode) = try await fetcher.fetch(url: signatureURL)
                guard (200 ... 299).contains(statusCode) else {
                    if statusCode == 429 {
                        cacheState.recordRateLimit(until: now.addingTimeInterval(30 * 60))
                    }
                    let message = statusCode == 429
                        ? "GitLab temporarily rate-limited update checks from this IP (HTTP 429). Please retry later, or install an offline verified release bundle."
                        : "Update check failed: ReleaseSignature.json returned HTTP \(statusCode)."
                    return AppUpdateStatus(
                        currentVersion: currentVersion,
                        latestVersion: nil,
                        updateAvailable: false,
                        checkedAt: now,
                        errorMessage: message
                    )
                }
                cacheState.storeEnvelope(data, at: now)
                envelopeData = data
            }

            let manifest = try ReleaseSignatureVerifier.verifyEnvelopeData(
                envelopeData,
                minimumVersion: nil,
                publicKeyBase64: publicKeyBase64
            )
            let isNewer: Bool
            if let currentSemver = SemanticVersion(currentVersion),
               let latestSemver = SemanticVersion(manifest.version)
            {
                isNewer = latestSemver > currentSemver
            } else {
                isNewer = false
            }

            return AppUpdateStatus(
                currentVersion: currentVersion,
                latestVersion: manifest.version,
                updateAvailable: isNewer,
                publishedAtISO8601: manifest.publishedAtISO8601,
                releasePageURL: "https://gitlab.com/blockerlab/coreguard-mac/-/releases/v" + manifest.version,
                checkedAt: now,
                errorMessage: nil
            )
        } catch {
            return AppUpdateStatus(
                currentVersion: currentVersion,
                latestVersion: nil,
                updateAvailable: false,
                checkedAt: now,
                errorMessage: error.localizedDescription
            )
        }
    }

    /// Downloads `SHA256SUMS.txt` and `CoreGuard-macOS.zip`, verifies SHA-256 + Ed25519 + monotonic version,
    /// re-signs for local TCC continuity if ad-hoc, and installs cleanly via `DaemonLifecycleManager`.
    @discardableResult
    public func downloadAndInstallVerifiedUpdate(
        lifecycle: DaemonLifecycleManager,
        currentVersion: String = CoreGuardPaths.daemonVersion,
        targetAppBundleURL: URL = URL(fileURLWithPath: "/Applications/CoreGuardApp.app"),
        publicKeyBase64: String = ReleaseSignatureVerifier.officialPublicKeyBase64
    ) async throws -> ReleaseManifest {
        // Resolve the target release version first so SHA256SUMS.txt + CoreGuard-macOS.zip are pinned
        // to the exact version tag when using the official GitLab downloads endpoint (avoids permalink race).
        var downloadRootURL = baseDownloadsURL
        if baseDownloadsURL == Self.defaultBaseDownloadsURL {
            let sigURL = baseDownloadsURL.appendingPathComponent("ReleaseSignature.json")
            let (sigData, sigStatus) = try await fetcher.fetch(url: sigURL)
            guard (200 ... 299).contains(sigStatus) else {
                throw AppUpdateError.downloadFailed(statusCode: sigStatus, resource: "ReleaseSignature.json")
            }
            let previewManifest = try ReleaseSignatureVerifier.verifyEnvelopeData(
                sigData,
                minimumVersion: currentVersion,
                publicKeyBase64: publicKeyBase64
            )
            if let pinned = URL(string: "https://gitlab.com/blockerlab/coreguard-mac/-/releases/v" + previewManifest.version + "/downloads") {
                downloadRootURL = pinned
            }
        }

        let checksumsURL = downloadRootURL.appendingPathComponent("SHA256SUMS.txt")
        let (sumsData, sumsStatus) = try await fetcher.fetch(url: checksumsURL)
        guard (200 ... 299).contains(sumsStatus) else {
            throw AppUpdateError.downloadFailed(statusCode: sumsStatus, resource: "SHA256SUMS.txt")
        }
        let sumsText = String(decoding: sumsData, as: UTF8.self)
        guard let expectedZipSHA = Self.parseSHA256(forFileName: "CoreGuard-macOS.zip", in: sumsText) else {
            throw AppUpdateError.missingChecksum("CoreGuard-macOS.zip")
        }

        let zipURL = downloadRootURL.appendingPathComponent("CoreGuard-macOS.zip")
        let (zipData, zipStatus) = try await fetcher.fetch(url: zipURL)
        guard (200 ... 299).contains(zipStatus) else {
            throw AppUpdateError.downloadFailed(statusCode: zipStatus, resource: "CoreGuard-macOS.zip")
        }

        let fm = FileManager.default
        let workDir = fm.temporaryDirectory.appendingPathComponent("cg-app-update-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: workDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: workDir) }

        let localZipURL = workDir.appendingPathComponent("CoreGuard-macOS.zip", isDirectory: false)
        try zipData.write(to: localZipURL, options: [.atomic])

        let actualZipSHA = try ReleaseSignatureVerifier.sha256Hex(ofFileAt: localZipURL).lowercased()
        guard actualZipSHA == expectedZipSHA else {
            throw AppUpdateError.checksumMismatch(expected: expectedZipSHA, actual: actualZipSHA)
        }

        let extractedDir = workDir.appendingPathComponent("extracted", isDirectory: true)
        try fm.createDirectory(at: extractedDir, withIntermediateDirectories: true)
        let dittoResult = try runner.run(
            executable: "/usr/bin/ditto",
            arguments: ["-x", "-k", localZipURL.path, extractedDir.path]
        )
        guard dittoResult.exitCode == 0 else {
            throw AppUpdateError.extractionFailed(dittoResult.stderr)
        }

        let extractedAppURL = extractedDir.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
        guard fm.fileExists(atPath: extractedAppURL.path) else {
            throw AppUpdateError.missingExtractedArtifact("CoreGuardApp.app")
        }

        let extractedSigURL = extractedDir.appendingPathComponent("ReleaseSignature.json", isDirectory: false)
        guard fm.fileExists(atPath: extractedSigURL.path) else {
            throw AppUpdateError.missingExtractedArtifact("ReleaseSignature.json")
        }

        let manifest = try lifecycle.upgradeFromVerifiedBundle(
            stagedAppBundleURL: extractedAppURL,
            signatureFileURL: extractedSigURL,
            targetAppBundleURL: targetAppBundleURL,
            currentVersion: currentVersion,
            publicKeyBase64: publicKeyBase64,
            skipSelfBootout: true
        )
        Self.logger.notice("Installed verified CoreGuard update v\(manifest.version, privacy: .public)")
        return manifest
    }
}

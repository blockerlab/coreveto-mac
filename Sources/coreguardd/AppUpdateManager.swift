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
    case alreadyUpToDate(version: String)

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
        case let .alreadyUpToDate(version):
            return "CoreVeto v\(version) is already installed and up to date."
        }
    }
}

/// Checks GitLab permalink releases for newer Ed25519-signed CoreGuard builds and installs verified upgrades.
public struct AppUpdateManager: Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "app-updater")
    public static let defaultBaseDownloadsURL = URL(
        string: "https://gitlab.com/blockerlab/coreguard-mac/-/releases/permalink/latest/downloads"
    )!
    public static let defaultFallbackBaseDownloadsURL = URL(
        string: "https://github.com/blockerlab/coreveto-mac/releases/latest/download"
    )!
    private static let defaultGitLabTagReleasePrefixURL = URL(
        string: "https://gitlab.com/blockerlab/coreguard-mac/-/releases"
    )!
    private static let defaultFallbackTagDownloadPrefixURL = URL(
        string: "https://github.com/blockerlab/coreveto-mac/releases/download"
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

    private final class InstallProgressBox: @unchecked Sendable {
        private let lock = NSLock()
        private var isBusy = false
        private var state = "Idle"
        private var statusMessage: String?
        private var downloadedBytes: Int64?
        private var totalBytes: Int64?
        private var latestVersion: String?
        private var updateAvailable = false
        private var publishedAtISO8601: String?
        private var releasePageURL: String?
        private var checkedAt: Date?
        private var errorMessage: String?

        func snapshot(currentVersion: String) -> AppUpdateStatus {
            lock.withLock {
                AppUpdateStatus(
                    currentVersion: currentVersion,
                    latestVersion: latestVersion,
                    updateAvailable: updateAvailable,
                    publishedAtISO8601: publishedAtISO8601,
                    releasePageURL: releasePageURL,
                    checkedAt: checkedAt ?? Date(),
                    errorMessage: errorMessage,
                    isBusy: isBusy,
                    state: state,
                    statusMessage: statusMessage,
                    downloadedBytes: downloadedBytes,
                    totalBytes: totalBytes
                )
            }
        }

        func recordCheckResult(_ status: AppUpdateStatus) {
            lock.withLock {
                latestVersion = status.latestVersion ?? latestVersion
                updateAvailable = status.updateAvailable
                publishedAtISO8601 = status.publishedAtISO8601 ?? publishedAtISO8601
                releasePageURL = status.releasePageURL ?? releasePageURL
                checkedAt = status.checkedAt
                if !isBusy {
                    errorMessage = status.errorMessage
                    if status.errorMessage != nil {
                        state = "Failed"
                        statusMessage = status.errorMessage
                    } else if status.updateAvailable {
                        state = "UpdateAvailable"
                        statusMessage = status.latestVersion.map { "Verified CoreVeto v\($0) available." }
                    } else {
                        state = "UpToDate"
                        statusMessage = status.latestVersion.map { "Up to date (v\($0))." }
                    }
                }
            }
        }

        func completeUpToDate(version: String) {
            lock.withLock {
                isBusy = false
                latestVersion = version
                updateAvailable = false
                errorMessage = nil
                downloadedBytes = nil
                totalBytes = nil
                checkedAt = Date()
                state = "UpToDate"
                statusMessage = "CoreVeto v\(version) is already up to date."
            }
        }

        func tryBeginInstall() -> Bool {
            lock.withLock {
                guard !isBusy else { return false }
                isBusy = true
                state = "Downloading"
                statusMessage = "Starting verified CoreVeto update download..."
                downloadedBytes = 0
                totalBytes = nil
                errorMessage = nil
                checkedAt = Date()
                return true
            }
        }

        func markActiveIfIdle() {
            lock.withLock {
                if !isBusy {
                    isBusy = true
                    state = "Downloading"
                    statusMessage = "Downloading verified CoreVeto update..."
                    downloadedBytes = 0
                    totalBytes = nil
                    errorMessage = nil
                    checkedAt = Date()
                }
            }
        }

        func updateProgress(state newState: String, message: String?, downloaded: Int64?, total: Int64?) {
            lock.withLock {
                state = newState
                if let message {
                    statusMessage = message
                }
                if let downloaded {
                    downloadedBytes = downloaded
                }
                if let total {
                    totalBytes = total
                }
            }
        }

        func completeSuccess(manifest: ReleaseManifest) {
            lock.withLock {
                isBusy = false
                state = "RestartingRequired"
                latestVersion = manifest.version
                updateAvailable = false
                publishedAtISO8601 = manifest.publishedAtISO8601
                errorMessage = nil
                statusMessage = "Verified CoreVeto v\(manifest.version) installed. Relaunch CoreVeto to finish switching the UI."
                checkedAt = Date()
            }
        }

        func completeManualApprovalRequired(version: String?) {
            lock.withLock {
                isBusy = false
                state = "ManualApprovalRequired"
                if let version {
                    latestVersion = version
                }
                updateAvailable = true
                errorMessage = nil
                let label = version.map { "CoreVeto v\($0)" } ?? "This update"
                statusMessage = "\(label) is ready, but needs manual install because macOS Accessibility permission will need to be re-confirmed."
                checkedAt = Date()
            }
        }

        func completeFailure(error: String) {
            lock.withLock {
                isBusy = false
                state = "Failed"
                errorMessage = error
                statusMessage = "Update installation failed: \(error)"
                checkedAt = Date()
            }
        }
    }

    private let fetcher: any RemoteURLFetching
    private let runner: any CommandExecuting
    private let baseDownloadsURL: URL
    private let fallbackBaseDownloadsURL: URL?
    private let cacheState = CacheState()
    private let installProgress = InstallProgressBox()

    public init(
        fetcher: any RemoteURLFetching = URLSessionRemoteFetcher(timeoutSeconds: 30),
        runner: any CommandExecuting = ProcessCommandRunner(),
        baseDownloadsURL: URL = AppUpdateManager.defaultBaseDownloadsURL,
        fallbackBaseDownloadsURL: URL? = nil
    ) {
        self.fetcher = fetcher
        self.runner = runner
        self.baseDownloadsURL = baseDownloadsURL
        if let explicitFallback = fallbackBaseDownloadsURL {
            self.fallbackBaseDownloadsURL = explicitFallback
        } else if baseDownloadsURL == Self.defaultBaseDownloadsURL {
            self.fallbackBaseDownloadsURL = Self.defaultFallbackBaseDownloadsURL
        } else {
            self.fallbackBaseDownloadsURL = nil
        }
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
        var candidateSignatureURLs: [URL] = [baseDownloadsURL.appendingPathComponent("ReleaseSignature.json")]
        if let fallback = fallbackBaseDownloadsURL {
            candidateSignatureURLs.append(fallback.appendingPathComponent("ReleaseSignature.json"))
        }
        do {
            let envelopeData: Data
            if let cached = cacheState.snapshotEnvelope(now: now) {
                envelopeData = cached
            } else if let blockedUntil = cacheState.activeRateLimitUntil(now: now) {
                let mins = max(1, Int(ceil(blockedUntil.timeIntervalSince(now) / 60)))
                let status = AppUpdateStatus(
                    currentVersion: currentVersion,
                    latestVersion: nil,
                    updateAvailable: false,
                    checkedAt: now,
                    errorMessage: "Update servers temporarily rate-limited checks (HTTP 429). Next retry allowed in ~\(mins) min.",
                    state: "Failed"
                )
                installProgress.recordCheckResult(status)
                return status
            } else {
                var fetchedData: Data?
                var lastStatusCode = 0
                var lastError: Error?
                var allRateLimited = true

                for (idx, sigURL) in candidateSignatureURLs.enumerated() {
                    do {
                        let (data, statusCode) = try await fetcher.fetch(url: sigURL)
                        if (200 ... 299).contains(statusCode) {
                            fetchedData = data
                            break
                        }
                        lastStatusCode = statusCode
                        if statusCode != 429 {
                            allRateLimited = false
                        }
                        if idx + 1 < candidateSignatureURLs.count {
                            Self.logger.warning("Update check on \(sigURL.host ?? "primary", privacy: .public) returned HTTP \(statusCode); trying fallback mirror")
                        }
                    } catch {
                        allRateLimited = false
                        lastError = error
                        if idx + 1 < candidateSignatureURLs.count {
                            Self.logger.warning("Update check on \(sigURL.host ?? "primary", privacy: .public) failed (\(error.localizedDescription, privacy: .public)); trying fallback mirror")
                        }
                    }
                }

                guard let data = fetchedData else {
                    let message: String
                    if allRateLimited && lastStatusCode == 429 {
                        cacheState.recordRateLimit(until: now.addingTimeInterval(30 * 60))
                        message = "Update servers temporarily rate-limited checks from this IP (HTTP 429). Please retry later, or install an offline verified release bundle."
                    } else if lastStatusCode > 0 {
                        message = "Update check failed: ReleaseSignature.json returned HTTP \(lastStatusCode)."
                    } else {
                        message = lastError?.localizedDescription ?? "Update check failed."
                    }
                    let status = AppUpdateStatus(
                        currentVersion: currentVersion,
                        latestVersion: nil,
                        updateAvailable: false,
                        checkedAt: now,
                        errorMessage: message,
                        state: "Failed"
                    )
                    installProgress.recordCheckResult(status)
                    return status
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

            let status = AppUpdateStatus(
                currentVersion: currentVersion,
                latestVersion: manifest.version,
                updateAvailable: isNewer,
                publishedAtISO8601: manifest.publishedAtISO8601,
                releasePageURL: "https://gitlab.com/blockerlab/coreguard-mac/-/releases/v" + manifest.version,
                checkedAt: now,
                errorMessage: nil,
                state: isNewer ? "UpdateAvailable" : "UpToDate"
            )
            installProgress.recordCheckResult(status)
            return status
        } catch {
            let status = AppUpdateStatus(
                currentVersion: currentVersion,
                latestVersion: nil,
                updateAvailable: false,
                checkedAt: now,
                errorMessage: error.localizedDescription,
                state: "Failed"
            )
            installProgress.recordCheckResult(status)
            return status
        }
    }

    public func currentStatus(currentVersion: String = CoreGuardPaths.daemonVersion) -> AppUpdateStatus {
        installProgress.snapshot(currentVersion: currentVersion)
    }

    private func fetchFirstSuccess(urls: [URL], resourceName: String) async throws -> Data {
        var lastError: Error?
        for (idx, url) in urls.enumerated() {
            do {
                let (data, statusCode) = try await fetcher.fetch(url: url)
                if (200 ... 299).contains(statusCode) {
                    return data
                }
                lastError = AppUpdateError.downloadFailed(statusCode: statusCode, resource: resourceName)
                if idx + 1 < urls.count {
                    Self.logger.warning("\(resourceName, privacy: .public) from \(url.host ?? "primary", privacy: .public) returned HTTP \(statusCode); trying fallback mirror")
                }
            } catch {
                lastError = error
                if idx + 1 < urls.count {
                    Self.logger.warning("\(resourceName, privacy: .public) from \(url.host ?? "primary", privacy: .public) failed (\(error.localizedDescription, privacy: .public)); trying fallback mirror")
                }
            }
        }
        throw lastError ?? AppUpdateError.downloadFailed(statusCode: 0, resource: resourceName)
    }

    private static func isTransientDownloadError(_ error: Error) -> Bool {
        if error is URLError {
            return true
        }
        if case let AppUpdateError.downloadFailed(statusCode, _) = error {
            return statusCode >= 500 || statusCode == 0
        }
        let nsError = error as NSError
        return nsError.domain == NSURLErrorDomain
    }

    /// Starts verified update download & installation in the background and returns live status immediately
    /// so Unix-socket IPC never times out during large release downloads.
    public func startAsyncVerifiedUpdateInstall(
        lifecycle: DaemonLifecycleManager,
        currentVersion: String = CoreGuardPaths.daemonVersion,
        targetAppBundleURL: URL = URL(fileURLWithPath: "/Applications/CoreGuardApp.app"),
        publicKeyBase64: String = ReleaseSignatureVerifier.officialPublicKeyBase64,
        inactivityTimeoutSeconds: TimeInterval = 30,
        abortIfTCCResetRequired: Bool = false,
        overrideHandler: (@Sendable () async throws -> ReleaseManifest)? = nil,
        onInstallLifecycle: (@Sendable (Bool) -> Void)? = nil,
        onInstalled: (@Sendable (ReleaseManifest) async -> Void)? = nil
    ) -> AppUpdateStatus {
        guard installProgress.tryBeginInstall() else {
            return installProgress.snapshot(currentVersion: currentVersion)
        }
        Task {
            onInstallLifecycle?(true)
            defer { onInstallLifecycle?(false) }
            do {
                let manifest: ReleaseManifest
                if let overrideHandler {
                    manifest = try await overrideHandler()
                    self.installProgress.completeSuccess(manifest: manifest)
                } else {
                    manifest = try await self.downloadAndInstallVerifiedUpdate(
                        lifecycle: lifecycle,
                        currentVersion: currentVersion,
                        targetAppBundleURL: targetAppBundleURL,
                        publicKeyBase64: publicKeyBase64,
                        inactivityTimeoutSeconds: inactivityTimeoutSeconds,
                        abortIfTCCResetRequired: abortIfTCCResetRequired
                    )
                }
                if let onInstalled {
                    await onInstalled(manifest)
                }
            } catch let AppUpdateError.alreadyUpToDate(version) {
                self.installProgress.completeUpToDate(version: version)
            } catch DaemonLifecycleError.tccResetRequiredForAutoUpdate {
                // downloadAndInstallVerifiedUpdate already sets ManualApprovalRequired when caught there,
                // keep this fallback for override handlers or unexpected propagation.
                self.installProgress.completeManualApprovalRequired(version: self.installProgress.snapshot(currentVersion: currentVersion).latestVersion)
            } catch {
                self.installProgress.completeFailure(error: error.localizedDescription)
            }
        }
        return installProgress.snapshot(currentVersion: currentVersion)
    }

    /// Downloads `SHA256SUMS.txt` and `CoreGuard-macOS.zip` via streaming with read-inactivity watchdog,
    /// verifies SHA-256 + Ed25519 + monotonic version, re-signs for local TCC continuity if ad-hoc,
    /// and installs cleanly via `DaemonLifecycleManager`.
    @discardableResult
    public func downloadAndInstallVerifiedUpdate(
        lifecycle: DaemonLifecycleManager,
        currentVersion: String = CoreGuardPaths.daemonVersion,
        targetAppBundleURL: URL = URL(fileURLWithPath: "/Applications/CoreGuardApp.app"),
        publicKeyBase64: String = ReleaseSignatureVerifier.officialPublicKeyBase64,
        inactivityTimeoutSeconds: TimeInterval = 30,
        abortIfTCCResetRequired: Bool = false,
        allowReinstallSameVersion: Bool = false
    ) async throws -> ReleaseManifest {
        installProgress.markActiveIfIdle()
        do {
            // Resolve the target release version first so SHA256SUMS.txt + CoreGuard-macOS.zip are pinned
            // to the exact version tag when using the official downloads endpoint (avoids permalink race),
            // and automatically fall back to the GitHub release mirror on 429/5xx/network errors.
            var candidateDownloadRoots: [URL] = [baseDownloadsURL]
            if let fallback = fallbackBaseDownloadsURL {
                candidateDownloadRoots.append(fallback)
            }
            if baseDownloadsURL == Self.defaultBaseDownloadsURL {
                installProgress.updateProgress(
                    state: "Downloading",
                    message: "Fetching verified release manifest...",
                    downloaded: nil,
                    total: nil
                )
                let sigData = try await fetchFirstSuccess(
                    urls: candidateDownloadRoots.map { $0.appendingPathComponent("ReleaseSignature.json") },
                    resourceName: "ReleaseSignature.json"
                )
                let previewManifest = try ReleaseSignatureVerifier.verifyEnvelopeData(
                    sigData,
                    minimumVersion: currentVersion,
                    publicKeyBase64: publicKeyBase64
                )
                if !allowReinstallSameVersion,
                   let cur = SemanticVersion(currentVersion),
                   let inc = SemanticVersion(previewManifest.version),
                   inc <= cur
                {
                    throw AppUpdateError.alreadyUpToDate(version: previewManifest.version)
                }
                let tagName = "v" + previewManifest.version
                let pinnedGitLab = Self.defaultGitLabTagReleasePrefixURL
                    .appendingPathComponent(tagName)
                    .appendingPathComponent("downloads")
                var pinnedRoots = [pinnedGitLab]
                if fallbackBaseDownloadsURL != nil {
                    pinnedRoots.append(
                        Self.defaultFallbackTagDownloadPrefixURL.appendingPathComponent(tagName)
                    )
                }
                candidateDownloadRoots = pinnedRoots
            }

            let sumsData = try await fetchFirstSuccess(
                urls: candidateDownloadRoots.map { $0.appendingPathComponent("SHA256SUMS.txt") },
                resourceName: "SHA256SUMS.txt"
            )
            let sumsText = String(decoding: sumsData, as: UTF8.self)
            let archiveFileName: String
            let expectedZipSHA: String
            if let legacySHA = Self.parseSHA256(forFileName: "CoreGuard-macOS.zip", in: sumsText) {
                archiveFileName = "CoreGuard-macOS.zip"
                expectedZipSHA = legacySHA
            } else if let renamedSHA = Self.parseSHA256(forFileName: "CoreVeto-macOS.zip", in: sumsText) {
                archiveFileName = "CoreVeto-macOS.zip"
                expectedZipSHA = renamedSHA
            } else {
                throw AppUpdateError.missingChecksum("CoreGuard-macOS.zip")
            }

            let fm = FileManager.default
            let workDir = fm.temporaryDirectory.appendingPathComponent("cg-app-update-\(UUID().uuidString)", isDirectory: true)
            try fm.createDirectory(at: workDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            defer { try? fm.removeItem(at: workDir) }

            let localZipURL = workDir.appendingPathComponent(archiveFileName, isDirectory: false)
            let progressBox = installProgress
            let maxAttemptsPerRoot = 2
            var lastDownloadError: Error?
            var zipDownloaded = false

            rootLoop: for (rootIdx, rootURL) in candidateDownloadRoots.enumerated() {
                let zipURL = rootURL.appendingPathComponent(archiveFileName)
                let attempts = (rootIdx == 0) ? maxAttemptsPerRoot : 1
                for attempt in 1 ... attempts {
                    try? fm.removeItem(at: localZipURL)
                    progressBox.updateProgress(
                        state: "Downloading",
                        message: rootIdx > 0
                            ? "Downloading verified CoreVeto archive from GitHub mirror..."
                            : (attempt == 1
                                ? "Downloading verified CoreVeto archive..."
                                : "Retrying CoreVeto archive download (attempt \(attempt)/\(attempts))..."),
                        downloaded: 0,
                        total: nil
                    )
                    do {
                        let zipStatus = try await fetcher.downloadFile(
                            url: zipURL,
                            destinationURL: localZipURL,
                            inactivityTimeoutSeconds: inactivityTimeoutSeconds,
                            totalTimeoutSeconds: 20 * 60,
                            maxBytes: 350 * 1024 * 1024
                        ) { downloaded, total in
                            progressBox.updateProgress(
                                state: "Downloading",
                                message: rootIdx > 0
                                    ? "Downloading verified CoreVeto archive from GitHub mirror..."
                                    : "Downloading verified CoreVeto archive...",
                                downloaded: downloaded,
                                total: total
                            )
                        }
                        guard (200 ... 299).contains(zipStatus) else {
                            throw AppUpdateError.downloadFailed(statusCode: zipStatus, resource: archiveFileName)
                        }
                        zipDownloaded = true
                        break rootLoop
                    } catch {
                        lastDownloadError = error
                        if attempt < attempts && Self.isTransientDownloadError(error) {
                            Self.logger.warning("CoreVeto archive download hit transient error on attempt \(attempt): \(error.localizedDescription, privacy: .public); retrying once")
                            continue
                        }
                        if rootIdx + 1 < candidateDownloadRoots.count {
                            Self.logger.warning("CoreVeto archive download from \(rootURL.host ?? "primary", privacy: .public) failed (\(error.localizedDescription, privacy: .public)); trying fallback mirror")
                        }
                        break
                    }
                }
            }
            if !zipDownloaded {
                throw lastDownloadError ?? AppUpdateError.downloadFailed(statusCode: 0, resource: archiveFileName)
            }

            installProgress.updateProgress(
                state: "Verifying",
                message: "Verifying SHA-256 checksum & Ed25519 signature...",
                downloaded: nil,
                total: nil
            )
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

            let legacyExtractedAppURL = extractedDir.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
            let renamedExtractedAppURL = extractedDir.appendingPathComponent("CoreVeto.app", isDirectory: true)
            let extractedAppURL: URL
            if fm.fileExists(atPath: legacyExtractedAppURL.path) {
                extractedAppURL = legacyExtractedAppURL
            } else if fm.fileExists(atPath: renamedExtractedAppURL.path) {
                extractedAppURL = renamedExtractedAppURL
            } else {
                throw AppUpdateError.missingExtractedArtifact("CoreGuardApp.app")
            }

            let extractedSigURL = extractedDir.appendingPathComponent("ReleaseSignature.json", isDirectory: false)
            guard fm.fileExists(atPath: extractedSigURL.path) else {
                throw AppUpdateError.missingExtractedArtifact("ReleaseSignature.json")
            }

            if !allowReinstallSameVersion,
               let sigBytes = try? Data(contentsOf: extractedSigURL)
            {
                let extractedManifest = try ReleaseSignatureVerifier.verifyEnvelopeData(
                    sigBytes,
                    minimumVersion: currentVersion,
                    publicKeyBase64: publicKeyBase64
                )
                if let cur = SemanticVersion(currentVersion),
                   let inc = SemanticVersion(extractedManifest.version),
                   inc <= cur
                {
                    throw AppUpdateError.alreadyUpToDate(version: extractedManifest.version)
                }
            }

            installProgress.updateProgress(
                state: "Installing",
                message: "Installing verified CoreVeto bundle...",
                downloaded: nil,
                total: nil
            )
            let manifest = try lifecycle.upgradeFromVerifiedBundle(
                stagedAppBundleURL: extractedAppURL,
                signatureFileURL: extractedSigURL,
                targetAppBundleURL: targetAppBundleURL,
                currentVersion: currentVersion,
                publicKeyBase64: publicKeyBase64,
                skipSelfBootout: true,
                abortIfTCCResetRequired: abortIfTCCResetRequired
            )
            installProgress.completeSuccess(manifest: manifest)
            Self.logger.notice("Installed verified CoreGuard update v\(manifest.version, privacy: .public)")
            return manifest
        } catch let AppUpdateError.alreadyUpToDate(version) {
            installProgress.completeUpToDate(version: version)
            throw AppUpdateError.alreadyUpToDate(version: version)
        } catch DaemonLifecycleError.tccResetRequiredForAutoUpdate {
            installProgress.completeManualApprovalRequired(version: installProgress.snapshot(currentVersion: currentVersion).latestVersion)
            throw DaemonLifecycleError.tccResetRequiredForAutoUpdate
        } catch {
            installProgress.completeFailure(error: error.localizedDescription)
            throw error
        }
    }
}

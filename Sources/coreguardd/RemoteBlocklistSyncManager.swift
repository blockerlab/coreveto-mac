import CorePolicy
import Darwin
import Foundation
import OSLog

/// HTTP response including optional cache validators returned by `RemoteURLFetching.fetchConditional`.
public struct ConditionalFetchResponse: Equatable, Sendable {
    public let data: Data
    public let statusCode: Int
    public let etag: String?
    public let lastModified: String?

    public init(
        data: Data,
        statusCode: Int,
        etag: String? = nil,
        lastModified: String? = nil
    ) {
        self.data = data
        self.statusCode = statusCode
        self.etag = etag
        self.lastModified = lastModified
    }
}

/// Abstraction over HTTPS plain-text list fetching and verified binary streaming for unit-test hermeticity.
public protocol RemoteURLFetching: Sendable {
    func fetch(url: URL) async throws -> (data: Data, statusCode: Int)
    func fetchConditional(url: URL, etag: String?, lastModified: String?) async throws -> ConditionalFetchResponse
    func downloadFile(
        url: URL,
        destinationURL: URL,
        inactivityTimeoutSeconds: TimeInterval,
        totalTimeoutSeconds: TimeInterval,
        maxBytes: Int64,
        onProgress: (@Sendable (_ downloadedBytes: Int64, _ totalBytes: Int64?) -> Void)?
    ) async throws -> Int
}

public extension RemoteURLFetching {
    func fetchConditional(url: URL, etag: String?, lastModified: String?) async throws -> ConditionalFetchResponse {
        let (data, statusCode) = try await fetch(url: url)
        return ConditionalFetchResponse(data: data, statusCode: statusCode, etag: nil, lastModified: nil)
    }

    func downloadFile(
        url: URL,
        destinationURL: URL,
        inactivityTimeoutSeconds: TimeInterval,
        totalTimeoutSeconds: TimeInterval,
        maxBytes: Int64,
        onProgress: (@Sendable (_ downloadedBytes: Int64, _ totalBytes: Int64?) -> Void)?
    ) async throws -> Int {
        let (data, statusCode) = try await fetch(url: url)
        guard (200 ... 299).contains(statusCode) else {
            return statusCode
        }
        guard Int64(data.count) <= maxBytes else {
            throw PolicyError.invalidRemoteFeedURL("Download exceeds maximum allowed size (\(maxBytes) bytes).")
        }
        try data.write(to: destinationURL, options: [.atomic])
        let total = Int64(data.count)
        onProgress?(total, total)
        return statusCode
    }
}

private final class HTTPSOnlyRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? {
        guard request.url?.scheme?.lowercased() == "https" else {
            return nil
        }
        return request
    }
}

private final class DownloadWatchdogBox: @unchecked Sendable {
    private let lock = NSLock()
    private var lastActivityAt: Date
    private var timedOutReason: String?

    init(now: Date = Date()) {
        self.lastActivityAt = now
    }

    func touch(_ now: Date = Date()) {
        lock.withLock {
            lastActivityAt = now
        }
    }

    func lastActivity() -> Date {
        lock.withLock { lastActivityAt }
    }

    func markTimedOut(_ reason: String) {
        lock.withLock {
            if timedOutReason == nil {
                timedOutReason = reason
            }
        }
    }

    func failureReason() -> String? {
        lock.withLock { timedOutReason }
    }
}

/// Default ephemeral `URLSession` fetcher requiring valid HTTPS responses.
public struct URLSessionRemoteFetcher: RemoteURLFetching {
    private let session: URLSession
    private let redirectDelegate = HTTPSOnlyRedirectDelegate()

    public init(timeoutSeconds: TimeInterval = 20) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeoutSeconds
        config.timeoutIntervalForResource = max(30, timeoutSeconds * 2)
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        self.session = URLSession(configuration: config, delegate: redirectDelegate, delegateQueue: nil)
    }

    public func fetch(url: URL) async throws -> (data: Data, statusCode: Int) {
        let response = try await fetchConditional(url: url, etag: nil, lastModified: nil)
        return (response.data, response.statusCode)
    }

    public func fetchConditional(url: URL, etag: String?, lastModified: String?) async throws -> ConditionalFetchResponse {
        guard url.scheme?.lowercased() == "https" else {
            throw PolicyError.invalidRemoteFeedURL("Refusing non-HTTPS feed URL: \(url.absoluteString)")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("CoreGuard/\(CoreGuardPaths.daemonVersion)", forHTTPHeaderField: "User-Agent")
        if let etag, !etag.isEmpty {
            request.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }
        if let lastModified, !lastModified.isEmpty {
            request.setValue(lastModified, forHTTPHeaderField: "If-Modified-Since")
        }
        let (data, response) = try await session.data(for: request)
        let http = response as? HTTPURLResponse
        let code = http?.statusCode ?? 0
        return ConditionalFetchResponse(
            data: data,
            statusCode: code,
            etag: http?.value(forHTTPHeaderField: "ETag"),
            lastModified: http?.value(forHTTPHeaderField: "Last-Modified")
        )
    }

    public func downloadFile(
        url: URL,
        destinationURL: URL,
        inactivityTimeoutSeconds: TimeInterval,
        totalTimeoutSeconds: TimeInterval,
        maxBytes: Int64,
        onProgress: (@Sendable (_ downloadedBytes: Int64, _ totalBytes: Int64?) -> Void)?
    ) async throws -> Int {
        guard url.scheme?.lowercased() == "https" else {
            throw PolicyError.invalidRemoteFeedURL("Refusing non-HTTPS download URL: \(url.absoluteString)")
        }
        let streamConfig = URLSessionConfiguration.ephemeral
        streamConfig.timeoutIntervalForRequest = max(1, inactivityTimeoutSeconds)
        streamConfig.timeoutIntervalForResource = max(10, totalTimeoutSeconds)
        streamConfig.requestCachePolicy = .reloadIgnoringLocalCacheData
        let streamSession = URLSession(configuration: streamConfig, delegate: redirectDelegate, delegateQueue: nil)
        defer { streamSession.finishTasksAndInvalidate() }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = max(1, inactivityTimeoutSeconds)
        request.setValue("CoreGuard/\(CoreGuardPaths.daemonVersion)", forHTTPHeaderField: "User-Agent")

        let (asyncBytes, response) = try await streamSession.bytes(for: request, delegate: redirectDelegate)
        let http = response as? HTTPURLResponse
        let statusCode = http?.statusCode ?? 0
        guard (200 ... 299).contains(statusCode) else {
            return statusCode
        }
        let expectedTotal: Int64? = response.expectedContentLength > 0 ? response.expectedContentLength : nil
        if let expectedTotal, expectedTotal > maxBytes {
            throw PolicyError.invalidRemoteFeedURL("Download Content-Length (\(expectedTotal)) exceeds max limit (\(maxBytes)).")
        }

        let fm = FileManager.default
        let tempURL = destinationURL.deletingLastPathComponent()
            .appendingPathComponent(".part-\(UUID().uuidString)-\(destinationURL.lastPathComponent)", isDirectory: false)
        _ = fm.createFile(atPath: tempURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
        defer { try? fm.removeItem(at: tempURL) }

        let handle = try FileHandle(forWritingTo: tempURL)
        defer { try? handle.close() }

        let startedAt = Date()
        let watchdogBox = DownloadWatchdogBox(now: startedAt)
        let streamTask = Task<Void, Error> {
            let bufferCapacity = 65_536
            var chunk = Data()
            chunk.reserveCapacity(bufferCapacity)
            var totalDownloaded: Int64 = 0

            for try await byte in asyncBytes {
                if Task.isCancelled {
                    throw CancellationError()
                }
                chunk.append(byte)
                if chunk.count >= bufferCapacity {
                    try handle.write(contentsOf: chunk)
                    totalDownloaded += Int64(chunk.count)
                    if totalDownloaded > maxBytes {
                        throw PolicyError.invalidRemoteFeedURL("Download exceeded max limit (\(maxBytes) bytes).")
                    }
                    chunk.removeAll(keepingCapacity: true)
                    watchdogBox.touch()
                    onProgress?(totalDownloaded, expectedTotal)
                }
            }
            if !chunk.isEmpty {
                try handle.write(contentsOf: chunk)
                totalDownloaded += Int64(chunk.count)
                if totalDownloaded > maxBytes {
                    throw PolicyError.invalidRemoteFeedURL("Download exceeded max limit (\(maxBytes) bytes).")
                }
                watchdogBox.touch()
                onProgress?(totalDownloaded, expectedTotal)
            }
        }

        let watchdogTask = Task<Void, Never> {
            let pollInterval = Duration.milliseconds(250)
            while !Task.isCancelled && !streamTask.isCancelled {
                try? await Task.sleep(for: pollInterval)
                if Task.isCancelled || streamTask.isCancelled { break }
                let now = Date()
                if now.timeIntervalSince(startedAt) >= totalTimeoutSeconds {
                    watchdogBox.markTimedOut("total download timeout")
                    streamTask.cancel()
                    break
                }
                if now.timeIntervalSince(watchdogBox.lastActivity()) >= inactivityTimeoutSeconds {
                    watchdogBox.markTimedOut("read-inactivity timeout")
                    streamTask.cancel()
                    break
                }
            }
        }
        defer { watchdogTask.cancel() }

        do {
            try await streamTask.value
        } catch {
            if watchdogBox.failureReason() != nil {
                throw URLError(.timedOut)
            }
            throw error
        }

        try handle.close()
        if fm.fileExists(atPath: destinationURL.path) {
            try fm.removeItem(at: destinationURL)
        }
        try fm.moveItem(at: tempURL, to: destinationURL)
        _ = Darwin.chmod(destinationURL.path, 0o600)
        return statusCode
    }
}

/// Root-owned disk cache, parser, and GitLab live downloader for shared plain-text filter feeds.
public final class RemoteBlocklistSyncManager: @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "remote-lists")

    private struct Manifest: Codable {
        var lastAttemptAt: Date?
        var lastSucceededAt: Date?
        var lastError: String?
        var consecutiveFailures: Int?
        var nextRetryAfter: Date?
        var etagByFeed: [String: String]?
        var lastModifiedByFeed: [String: String]?
    }

    private enum FeedFetchOutcome {
        case updated(entries: [String], etag: String?, lastModified: String?)
        case notModified(etag: String?, lastModified: String?)
    }

    private struct RateLimitedError: LocalizedError {
        let fileName: String

        var errorDescription: String? {
            "HTTP 429 for \(fileName)"
        }
    }

    private let listsDirectoryURL: URL
    private let manifestURL: URL
    private let fetcher: any RemoteURLFetching
    private let lock = NSLock()

    private var entriesByFeed: [RemoteBlocklistFeed: [String]] = [:]
    private var manifest = Manifest()
    private var isSyncing = false
    private var cacheGeneration: UInt64 = 0
    private var cachedPolicy: RemoteBlocklistsPolicy?
    private var cachedGeneration: UInt64 = .max
    private var cachedBundleResult: (bundle: RemoteBlocklistBundle, status: RemoteBlocklistStatus)?

    public init(
        stateDirectoryURL: URL,
        fetcher: any RemoteURLFetching = URLSessionRemoteFetcher()
    ) {
        self.listsDirectoryURL = stateDirectoryURL.appendingPathComponent("remote-lists", isDirectory: true)
        self.manifestURL = listsDirectoryURL.appendingPathComponent("manifest.json", isDirectory: false)
        self.fetcher = fetcher

        try? FileManager.default.createDirectory(
            at: listsDirectoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        loadCachedFeedsFromDisk()
    }

    public func currentBundleAndStatus(for policy: RemoteBlocklistsPolicy) -> (bundle: RemoteBlocklistBundle, status: RemoteBlocklistStatus) {
        lock.lock()
        if let hit = cachedBundleResult,
           cachedGeneration == cacheGeneration,
           cachedPolicy == policy
        {
            lock.unlock()
            return hit
        }
        let snapshotEntries = entriesByFeed
        let currentManifest = manifest
        let syncing = isSyncing
        let generation = cacheGeneration
        lock.unlock()

        let computed = Self.computeBundleAndStatus(
            policy: policy,
            entriesByFeed: snapshotEntries,
            manifest: currentManifest,
            isSyncing: syncing
        )

        lock.lock()
        if cacheGeneration == generation {
            cachedPolicy = policy
            cachedGeneration = generation
            cachedBundleResult = computed
        }
        lock.unlock()

        return computed
    }

    public func isRetryBackoffActive(at now: Date = Date()) -> Bool {
        lock.withLock {
            manifest.nextRetryAfter.map { now < $0 } ?? false
        }
    }

    public func isAutoSyncDue(for policy: RemoteBlocklistsPolicy, at now: Date = Date()) -> Bool {
        guard policy.hasActiveRestrictions, policy.autoSyncEnabled else {
            return false
        }
        lock.lock()
        let lastAttempt = manifest.lastAttemptAt
        let lastSuccess = manifest.lastSucceededAt
        let nextRetryAfter = manifest.nextRetryAfter
        let syncing = isSyncing
        lock.unlock()

        guard !syncing else { return false }
        if let nextRetryAfter, now < nextRetryAfter {
            return false
        }
        if let lastAttempt,
           lastSuccess == nil || lastAttempt > lastSuccess!,
           now.timeIntervalSince(lastAttempt) < 10 * 60
        {
            return false
        }
        guard let lastSuccess else {
            return true
        }
        let intervalSeconds = TimeInterval(max(1, policy.autoSyncIntervalHours) * 3600)
        return now.timeIntervalSince(lastSuccess) >= intervalSeconds
    }

    /// Downloads all active feeds from `policy.baseURL`, validates non-empty/non-HTML payloads,
    /// writes each updated feed atomically into root-owned `remote-lists/`, and returns the rebuilt bundle & status.
    @discardableResult
    public func syncNow(
        for policy: RemoteBlocklistsPolicy,
        at now: Date = Date()
    ) async -> (bundle: RemoteBlocklistBundle, status: RemoteBlocklistStatus) {
        let feedsToFetch = policy.activeFeeds
        guard policy.hasActiveRestrictions, !feedsToFetch.isEmpty else {
            return currentBundleAndStatus(for: policy)
        }

        if let alreadySyncing = tryBeginSync(for: policy, at: now) {
            return alreadySyncing
        }

        let baseURL = policy.baseURL
        let conditionalHeadersByFeed: [RemoteBlocklistFeed: (etag: String?, lastModified: String?)] = lock.withLock {
            var map: [RemoteBlocklistFeed: (String?, String?)] = [:]
            for feed in feedsToFetch {
                let hasCachedEntries = !(entriesByFeed[feed]?.isEmpty ?? true)
                if hasCachedEntries {
                    map[feed] = (
                        manifest.etagByFeed?[feed.fileName],
                        manifest.lastModifiedByFeed?[feed.fileName]
                    )
                }
            }
            return map
        }
        var fetchedResults: [RemoteBlocklistFeed: Result<FeedFetchOutcome, Error>] = [:]
        var hitRateLimit = false

        for feed in feedsToFetch {
            do {
                let conditional = conditionalHeadersByFeed[feed]
                let outcome = try await self.fetchFeedEntries(
                    feed,
                    baseURL: baseURL,
                    etag: conditional?.etag,
                    lastModified: conditional?.lastModified
                )
                fetchedResults[feed] = .success(outcome)
            } catch let rateLimit as RateLimitedError {
                fetchedResults[feed] = .failure(rateLimit)
                hitRateLimit = true
                break
            } catch {
                fetchedResults[feed] = .failure(error)
            }
        }

        try? FileManager.default.createDirectory(
            at: listsDirectoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        return finishSync(
            policy: policy,
            feedsToFetch: feedsToFetch,
            fetchedResults: fetchedResults,
            hitRateLimit: hitRateLimit,
            baseURL: baseURL,
            at: now
        )
    }

    private func tryBeginSync(
        for policy: RemoteBlocklistsPolicy,
        at now: Date
    ) -> (bundle: RemoteBlocklistBundle, status: RemoteBlocklistStatus)? {
        lock.withLock {
            if isSyncing {
                return Self.computeBundleAndStatus(policy: policy, entriesByFeed: entriesByFeed, manifest: manifest, isSyncing: true)
            }
            isSyncing = true
            manifest.lastAttemptAt = now
            cacheGeneration &+= 1
            return nil
        }
    }

    private func applySyncResultsLocked(
        feedsToFetch: [RemoteBlocklistFeed],
        fetchedResults: [RemoteBlocklistFeed: Result<FeedFetchOutcome, Error>],
        hitRateLimit: Bool,
        at now: Date
    ) -> (entries: [RemoteBlocklistFeed: [String]], manifest: Manifest, generation: UInt64, errors: [String], succeededCount: Int) {
        var errors: [String] = []
        var succeededCount = 0

        for feed in feedsToFetch {
            switch fetchedResults[feed] {
            case let .success(outcome):
                succeededCount += 1
                switch outcome {
                case let .updated(entries, etag, lastModified):
                    entriesByFeed[feed] = entries
                    let fileURL = listsDirectoryURL.appendingPathComponent(feed.fileName, isDirectory: false)
                    let joined = entries.joined(separator: "\n") + "\n"
                    if (try? String(contentsOf: fileURL, encoding: .utf8)) != joined {
                        try? Data(joined.utf8).write(to: fileURL, options: [.atomic])
                        _ = Darwin.chmod(fileURL.path, 0o600)
                    }
                    if let etag, !etag.isEmpty {
                        var map = manifest.etagByFeed ?? [:]
                        map[feed.fileName] = etag
                        manifest.etagByFeed = map
                    }
                    if let lastModified, !lastModified.isEmpty {
                        var map = manifest.lastModifiedByFeed ?? [:]
                        map[feed.fileName] = lastModified
                        manifest.lastModifiedByFeed = map
                    }
                case let .notModified(etag, lastModified):
                    if let etag, !etag.isEmpty {
                        var map = manifest.etagByFeed ?? [:]
                        map[feed.fileName] = etag
                        manifest.etagByFeed = map
                    }
                    if let lastModified, !lastModified.isEmpty {
                        var map = manifest.lastModifiedByFeed ?? [:]
                        map[feed.fileName] = lastModified
                        manifest.lastModifiedByFeed = map
                    }
                }
            case let .failure(error):
                errors.append("\(feed.fileName): \(error.localizedDescription)")
            case .none:
                break
            }
        }

        if errors.isEmpty {
            manifest.lastSucceededAt = now
            manifest.lastError = nil
            manifest.consecutiveFailures = nil
            manifest.nextRetryAfter = nil
        } else if hitRateLimit {
            let failures = (manifest.consecutiveFailures ?? 0) + 1
            manifest.consecutiveFailures = failures
            let backoffSeconds = TimeInterval(min(6 * 3600, 3600 * (1 << min(failures - 1, 2))))
            manifest.nextRetryAfter = now.addingTimeInterval(backoffSeconds)
            if succeededCount > 0 {
                manifest.lastSucceededAt = now
            }
            manifest.lastError = "GitLab rate-limited sync (HTTP 429); using cached lists and retrying in \(Int(backoffSeconds / 60)) min."
        } else if succeededCount > 0 {
            manifest.lastSucceededAt = now
            manifest.lastError = "Partial sync (\(errors.count) feed error(s)): \(errors.first ?? "")"
            manifest.consecutiveFailures = nil
            manifest.nextRetryAfter = nil
        } else {
            let failures = (manifest.consecutiveFailures ?? 0) + 1
            manifest.consecutiveFailures = failures
            let backoffSeconds = TimeInterval(min(6 * 3600, 10 * 60 * (1 << min(failures - 1, 5))))
            manifest.nextRetryAfter = now.addingTimeInterval(backoffSeconds)
            manifest.lastError = errors.first ?? "Remote feed download failed."
        }
        isSyncing = false
        cacheGeneration &+= 1
        let finishedGeneration = cacheGeneration

        if let encodedManifest = try? CoreGuardCodec.makePrettyEncoder().encode(manifest) {
            try? encodedManifest.write(to: manifestURL, options: [.atomic])
            _ = Darwin.chmod(manifestURL.path, 0o600)
        }
        return (entriesByFeed, manifest, finishedGeneration, errors, succeededCount)
    }

    private func finishSync(
        policy: RemoteBlocklistsPolicy,
        feedsToFetch: [RemoteBlocklistFeed],
        fetchedResults: [RemoteBlocklistFeed: Result<FeedFetchOutcome, Error>],
        hitRateLimit: Bool,
        baseURL: String,
        at now: Date
    ) -> (bundle: RemoteBlocklistBundle, status: RemoteBlocklistStatus) {
        let locked = lock.withLock {
            applySyncResultsLocked(
                feedsToFetch: feedsToFetch,
                fetchedResults: fetchedResults,
                hitRateLimit: hitRateLimit,
                at: now
            )
        }
        let finalEntries = locked.entries
        let finalManifest = locked.manifest
        let finishedGeneration = locked.generation
        let errors = locked.errors
        let succeededCount = locked.succeededCount

        if hitRateLimit {
            let retryMins = Int((finalManifest.nextRetryAfter?.timeIntervalSince(now) ?? 3600) / 60)
            Self.logger.warning("Remote list sync rate-limited (HTTP 429); preserving cached lists and backing off for \(retryMins) min")
        } else if !errors.isEmpty {
            Self.logger.error("Remote list sync completed with warnings: \(errors.joined(separator: "; "), privacy: .public)")
        } else {
            Self.logger.info("Synced \(succeededCount) remote feed(s) from \(baseURL, privacy: .public)")
        }

        let computed = Self.computeBundleAndStatus(
            policy: policy,
            entriesByFeed: finalEntries,
            manifest: finalManifest,
            isSyncing: false
        )
        lock.withLock {
            if cacheGeneration == finishedGeneration {
                cachedPolicy = policy
                cachedGeneration = finishedGeneration
                cachedBundleResult = computed
            }
        }
        return computed
    }

    private func fetchFeedEntries(
        _ feed: RemoteBlocklistFeed,
        baseURL: String,
        etag: String?,
        lastModified: String?
    ) async throws -> FeedFetchOutcome {
        let candidates = feed.candidateURLs(baseURL: baseURL)
        guard !candidates.isEmpty else {
            throw PolicyError.invalidRemoteFeedURL("Invalid HTTPS base URL: \(baseURL)")
        }

        var lastFailure: Error = PolicyError.invalidRemoteFeedURL("No valid URL for \(feed.fileName)")
        var sawRateLimit = false
        for (idx, url) in candidates.enumerated() {
            let isFallbackCandidate = idx > 0
            do {
                let response = try await fetcher.fetchConditional(
                    url: url,
                    etag: isFallbackCandidate ? nil : etag,
                    lastModified: isFallbackCandidate ? nil : lastModified
                )
                let statusCode = response.statusCode
                if statusCode == 429 {
                    sawRateLimit = true
                    let hasFallbackHost = candidates.dropFirst(idx + 1).contains { $0.host?.lowercased() != url.host?.lowercased() }
                    if hasFallbackHost {
                        Self.logger.warning("Remote list \(feed.fileName, privacy: .public) rate-limited on \(url.host ?? "primary", privacy: .public) (HTTP 429); trying fallback mirror")
                        lastFailure = RateLimitedError(fileName: feed.fileName)
                        continue
                    }
                    throw RateLimitedError(fileName: feed.fileName)
                }
                if statusCode == 304 {
                    return .notModified(etag: response.etag, lastModified: response.lastModified)
                }
                guard (200 ... 299).contains(statusCode) else {
                    lastFailure = PolicyError.invalidRemoteFeedURL("HTTP \(statusCode) for \(feed.fileName)")
                    continue
                }
                let data = response.data
                let headPrefix = String(decoding: data.prefix(256), as: UTF8.self).lowercased()
                guard !headPrefix.contains("<!doctype html"), !headPrefix.contains("<html") else {
                    lastFailure = PolicyError.invalidRemoteFeedURL("Received HTML page instead of plain-text list for \(feed.fileName)")
                    continue
                }
                let entries = RemoteBlocklistParser.parseEntries(from: data, feed: feed)
                guard !entries.isEmpty else {
                    lastFailure = PolicyError.invalidRemoteFeedURL("Empty feed payload rejected for \(feed.fileName)")
                    continue
                }
                return .updated(entries: entries, etag: response.etag, lastModified: response.lastModified)
            } catch let rateLimit as RateLimitedError {
                throw rateLimit
            } catch {
                lastFailure = error
            }
        }
        if sawRateLimit, let rl = lastFailure as? RateLimitedError {
            throw rl
        }
        throw lastFailure
    }

    private func loadCachedFeedsFromDisk() {
        lock.lock()
        defer { lock.unlock() }

        if let manifestData = try? Data(contentsOf: manifestURL),
           let decoded = try? CoreGuardCodec.makeDecoder().decode(Manifest.self, from: manifestData)
        {
            manifest = decoded
        }

        for feed in RemoteBlocklistFeed.allCases {
            let fileURL = listsDirectoryURL.appendingPathComponent(feed.fileName, isDirectory: false)
            if let data = try? Data(contentsOf: fileURL) {
                let parsed = RemoteBlocklistParser.parseEntries(from: data, feed: feed)
                if !parsed.isEmpty {
                    entriesByFeed[feed] = parsed
                }
            }
        }
        cacheGeneration &+= 1
    }

    private static func computeBundleAndStatus(
        policy: RemoteBlocklistsPolicy,
        entriesByFeed: [RemoteBlocklistFeed: [String]],
        manifest: Manifest,
        isSyncing: Bool
    ) -> (bundle: RemoteBlocklistBundle, status: RemoteBlocklistStatus) {
        let bundle = RemoteBlocklistBundle.build(policy: policy, entriesByFeed: entriesByFeed)
        var counts: [String: Int] = [:]
        for feed in RemoteBlocklistFeed.allCases {
            if let count = entriesByFeed[feed]?.count, count > 0 {
                counts[feed.rawValue] = count
            }
        }

        let status = RemoteBlocklistStatus(
            revisionID: bundle.revisionID,
            lastAttemptAt: manifest.lastAttemptAt,
            lastSucceededAt: manifest.lastSucceededAt,
            lastError: manifest.lastError,
            isSyncing: isSyncing,
            entryCountsByFeed: counts,
            activeDomainCount: bundle.domains.count + bundle.communityDNSDomains.count,
            activeKeywordCount: bundle.keywords.count,
            activeURLSubstringCount: bundle.urlSubstrings.count,
            activeUnmanagedBrowserCount: bundle.unmanagedBrowserTokens.count
        )
        return (bundle, status)
    }
}

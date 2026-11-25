import CorePolicy
import Darwin
import Foundation
import OSLog

/// Abstraction over HTTPS plain-text list fetching for unit-test hermeticity.
public protocol RemoteURLFetching: Sendable {
    func fetch(url: URL) async throws -> (data: Data, statusCode: Int)
}

/// Default ephemeral `URLSession` fetcher requiring valid HTTPS responses.
public struct URLSessionRemoteFetcher: RemoteURLFetching {
    private let session: URLSession

    public init(timeoutSeconds: TimeInterval = 20) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeoutSeconds
        config.timeoutIntervalForResource = max(30, timeoutSeconds * 2)
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        self.session = URLSession(configuration: config)
    }

    public func fetch(url: URL) async throws -> (data: Data, statusCode: Int) {
        guard url.scheme?.lowercased() == "https" else {
            throw PolicyError.invalidRemoteFeedURL("Refusing non-HTTPS feed URL: \(url.absoluteString)")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("CoreGuard/\(CoreGuardPaths.daemonVersion)", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await session.data(for: request)
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        return (data, code)
    }
}

/// Root-owned disk cache, parser, and GitLab live downloader for shared plain-text filter feeds.
public final class RemoteBlocklistSyncManager: @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "remote-lists")

    private struct Manifest: Codable {
        var lastAttemptAt: Date?
        var lastSucceededAt: Date?
        var lastError: String?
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

    public func isAutoSyncDue(for policy: RemoteBlocklistsPolicy, at now: Date = Date()) -> Bool {
        guard policy.enabled, policy.autoSyncEnabled, !policy.activeFeeds.isEmpty else {
            return false
        }
        lock.lock()
        let lastAttempt = manifest.lastAttemptAt
        let lastSuccess = manifest.lastSucceededAt
        let syncing = isSyncing
        lock.unlock()

        guard !syncing else { return false }
        guard let lastSuccess else {
            // If never succeeded, retry with at least a 10-minute backoff after failures.
            if let lastAttempt, now.timeIntervalSince(lastAttempt) < 10 * 60 {
                return false
            }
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
        guard policy.enabled, !feedsToFetch.isEmpty else {
            return currentBundleAndStatus(for: policy)
        }

        if let alreadySyncing = tryBeginSync(for: policy, at: now) {
            return alreadySyncing
        }

        let baseURL = policy.baseURL
        var fetchedResults: [RemoteBlocklistFeed: Result<[String], Error>] = [:]

        await withTaskGroup(of: (RemoteBlocklistFeed, Result<[String], Error>).self) { group in
            for feed in feedsToFetch {
                group.addTask {
                    do {
                        let entries = try await self.fetchFeedEntries(feed, baseURL: baseURL)
                        return (feed, .success(entries))
                    } catch {
                        return (feed, .failure(error))
                    }
                }
            }
            for await (feed, result) in group {
                fetchedResults[feed] = result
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

    private func finishSync(
        policy: RemoteBlocklistsPolicy,
        feedsToFetch: [RemoteBlocklistFeed],
        fetchedResults: [RemoteBlocklistFeed: Result<[String], Error>],
        baseURL: String,
        at now: Date
    ) -> (bundle: RemoteBlocklistBundle, status: RemoteBlocklistStatus) {
        var errors: [String] = []
        var succeededCount = 0

        let (finalEntries, finalManifest, finishedGeneration) = lock.withLock { () -> ([RemoteBlocklistFeed: [String]], Manifest, UInt64) in
            for feed in feedsToFetch {
                switch fetchedResults[feed] {
                case let .success(entries):
                    succeededCount += 1
                    entriesByFeed[feed] = entries
                    let fileURL = listsDirectoryURL.appendingPathComponent(feed.fileName, isDirectory: false)
                    let joined = entries.joined(separator: "\n") + "\n"
                    if (try? String(contentsOf: fileURL, encoding: .utf8)) != joined {
                        try? Data(joined.utf8).write(to: fileURL, options: [.atomic])
                        _ = Darwin.chmod(fileURL.path, 0o600)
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
            } else if succeededCount > 0 {
                manifest.lastSucceededAt = now
                manifest.lastError = "Partial sync (\(errors.count) feed error(s)): \(errors.first ?? "")"
            } else {
                manifest.lastError = errors.first ?? "Remote feed download failed."
            }
            isSyncing = false
            cacheGeneration &+= 1
            let finishedGeneration = cacheGeneration

            if let encodedManifest = try? CoreGuardCodec.makePrettyEncoder().encode(manifest) {
                try? encodedManifest.write(to: manifestURL, options: [.atomic])
                _ = Darwin.chmod(manifestURL.path, 0o600)
            }
            return (entriesByFeed, manifest, finishedGeneration)
        }

        if !errors.isEmpty {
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

    private func fetchFeedEntries(_ feed: RemoteBlocklistFeed, baseURL: String) async throws -> [String] {
        let candidates = feed.candidateURLs(baseURL: baseURL)
        guard !candidates.isEmpty else {
            throw PolicyError.invalidRemoteFeedURL("Invalid HTTPS base URL: \(baseURL)")
        }

        var lastFailure: Error = PolicyError.invalidRemoteFeedURL("No valid URL for \(feed.fileName)")
        for url in candidates {
            do {
                let (data, statusCode) = try await fetcher.fetch(url: url)
                guard (200 ... 299).contains(statusCode) else {
                    lastFailure = PolicyError.invalidRemoteFeedURL("HTTP \(statusCode) for \(feed.fileName)")
                    continue
                }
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
                return entries
            } catch {
                lastFailure = error
            }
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
            activeDomainCount: bundle.domains.count,
            activeKeywordCount: bundle.keywords.count,
            activeURLSubstringCount: bundle.urlSubstrings.count,
            activeUnmanagedBrowserCount: bundle.unmanagedBrowserTokens.count
        )
        return (bundle, status)
    }
}

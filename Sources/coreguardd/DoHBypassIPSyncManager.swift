import CorePolicy
import Darwin
import Foundation
import OSLog

/// Downloads, validates, and caches the public encrypted-DNS (DoH/DoT) bypass IP feed
/// (e.g. HaGeZi's `doh.txt`, ~1,500 IPs) so `PFAnchorManager` can load a kernel radix
/// `<coreguard_doh_bypass_ips>` persist-file table without slowing down packet inspection.
public final class DoHBypassIPSyncManager: @unchecked Sendable {
    public static let defaultFeedURL = URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt")!
    public static let cacheFileName = "doh_bypass_ips.txt"
    private static let maxEntries = 20_000
    private static let maxResponseBytes = 4 * 1024 * 1024
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "doh-bypass-sync")

    private struct Manifest: Codable {
        var lastAttemptAt: Date?
        var lastSuccessAt: Date?
        var feedURL: String?
        var consecutiveFailures: Int?
        var nextRetryAfter: Date?
        var etag: String?
        var lastModified: String?
    }

    private struct RateLimitedError: LocalizedError {
        var errorDescription: String? {
            "HTTP 429 from DoH bypass IP feed"
        }
    }

    private let listsDirectoryURL: URL
    private let cacheFileURL: URL
    private let manifestURL: URL
    private let feedURL: URL
    private let syncIntervalSeconds: TimeInterval
    private let fetcher: any RemoteURLFetching
    private let lock = NSLock()

    private var cachedIPs: [String] = []
    private var manifest = Manifest()
    private var isSyncing = false

    public init(
        stateDirectoryURL: URL,
        feedURL: URL = DoHBypassIPSyncManager.defaultFeedURL,
        syncIntervalSeconds: TimeInterval = 24 * 60 * 60,
        fetcher: any RemoteURLFetching = URLSessionRemoteFetcher()
    ) {
        self.listsDirectoryURL = stateDirectoryURL.appendingPathComponent("remote-lists", isDirectory: true)
        self.cacheFileURL = listsDirectoryURL.appendingPathComponent(Self.cacheFileName, isDirectory: false)
        self.manifestURL = listsDirectoryURL.appendingPathComponent("doh-bypass-manifest.json", isDirectory: false)
        self.feedURL = feedURL
        self.syncIntervalSeconds = max(60, syncIntervalSeconds)
        self.fetcher = fetcher
        loadFromDisk()
    }

    public func currentIPs() -> [String] {
        lock.withLock { cachedIPs }
    }

    public func isSyncDue(at now: Date = Date()) -> Bool {
        lock.withLock {
            if isSyncing { return false }
            if let retryAfter = manifest.nextRetryAfter {
                return now >= retryAfter
            }
            if let lastSuccess = manifest.lastSuccessAt {
                return now.timeIntervalSince(lastSuccess) >= syncIntervalSeconds
            }
            if let lastAttempt = manifest.lastAttemptAt {
                return now.timeIntervalSince(lastAttempt) >= min(syncIntervalSeconds, 15 * 60)
            }
            return true
        }
    }

    /// Fetches and validates the latest public DoH IP list, preserving the existing disk cache on error.
    @discardableResult
    public func syncNow(at now: Date = Date()) async -> [String] {
        let shouldProceed = lock.withLock { () -> Bool in
            if isSyncing { return false }
            isSyncing = true
            manifest.lastAttemptAt = now
            return true
        }
        guard shouldProceed else {
            return currentIPs()
        }

        do {
            let conditional = lock.withLock { () -> (String?, String?) in
                cachedIPs.isEmpty ? (nil, nil) : (manifest.etag, manifest.lastModified)
            }
            let response = try await fetcher.fetchConditional(
                url: feedURL,
                etag: conditional.0,
                lastModified: conditional.1
            )
            let statusCode = response.statusCode
            if statusCode == 429 {
                throw RateLimitedError()
            }
            if statusCode == 304 {
                let preserved = lock.withLock { () -> ([String], Manifest) in
                    manifest.lastSuccessAt = now
                    manifest.feedURL = feedURL.absoluteString
                    manifest.consecutiveFailures = nil
                    manifest.nextRetryAfter = nil
                    if let newEtag = response.etag, !newEtag.isEmpty {
                        manifest.etag = newEtag
                    }
                    if let newLastMod = response.lastModified, !newLastMod.isEmpty {
                        manifest.lastModified = newLastMod
                    }
                    isSyncing = false
                    return (cachedIPs, manifest)
                }
                persistManifest(preserved.1)
                Self.logger.info("DoH bypass IP feed unchanged (HTTP 304); preserved \(preserved.0.count, privacy: .public) cached IPs")
                return preserved.0
            }
            let data = response.data
            guard (200 ... 299).contains(statusCode) else {
                throw EnforcementError.validationFailed("HTTP \(statusCode) from \(feedURL.absoluteString)")
            }
            guard !data.isEmpty, data.count <= Self.maxResponseBytes else {
                throw EnforcementError.validationFailed("Empty or oversized DoH bypass IP feed")
            }
            let text = String(decoding: data, as: UTF8.self)
            let trimmedHead = text.prefix(256).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if trimmedHead.hasPrefix("<!doctype") || trimmedHead.hasPrefix("<html") || trimmedHead.hasPrefix("<?xml") {
                throw EnforcementError.validationFailed("Unexpected HTML/XML response for DoH bypass IP feed")
            }

            let parsed = Self.parseIPAddresses(from: text)
            guard !parsed.isEmpty else {
                throw EnforcementError.validationFailed("No valid IP addresses found in DoH bypass feed")
            }

            try FileManager.default.createDirectory(
                at: listsDirectoryURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let serialized = parsed.joined(separator: "\n") + "\n"
            try Data(serialized.utf8).write(to: cacheFileURL, options: [.atomic])
            _ = Darwin.chmod(cacheFileURL.path, 0o600)

            let updatedManifest: Manifest = lock.withLock {
                cachedIPs = parsed
                manifest.lastSuccessAt = now
                manifest.feedURL = feedURL.absoluteString
                manifest.consecutiveFailures = nil
                manifest.nextRetryAfter = nil
                if let newEtag = response.etag, !newEtag.isEmpty {
                    manifest.etag = newEtag
                }
                if let newLastMod = response.lastModified, !newLastMod.isEmpty {
                    manifest.lastModified = newLastMod
                }
                isSyncing = false
                return manifest
            }
            persistManifest(updatedManifest)
            Self.logger.info("Synced \(parsed.count, privacy: .public) DoH bypass IPs from \(self.feedURL.absoluteString, privacy: .public)")
            return parsed
        } catch {
            Self.logger.warning("DoH bypass IP sync failed (preserving cached list): \(error.localizedDescription, privacy: .public)")
            let isRateLimited = error is RateLimitedError
            let fallback: ([String], Manifest) = lock.withLock {
                let failures = (manifest.consecutiveFailures ?? 0) + 1
                manifest.consecutiveFailures = failures
                let baseSeconds: TimeInterval = isRateLimited ? 3600 : min(syncIntervalSeconds, 15 * 60)
                let backoff = min(6 * 3600, baseSeconds * TimeInterval(1 << min(failures - 1, 4)))
                manifest.nextRetryAfter = now.addingTimeInterval(backoff)
                isSyncing = false
                return (cachedIPs, manifest)
            }
            persistManifest(fallback.1)
            return fallback.0
        }
    }

    public static func parseIPAddresses(from text: String) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        result.reserveCapacity(1_600)

        for rawLine in text.split(whereSeparator: \.isNewline) {
            let withoutComment = rawLine.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
            let candidate = withoutComment.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !candidate.isEmpty else { continue }
            guard PFAnchorManager.isValidIPAddress(candidate) else { continue }
            if seen.insert(candidate).inserted {
                result.append(candidate)
                if result.count >= maxEntries {
                    break
                }
            }
        }
        return result.sorted()
    }

    private func loadFromDisk() {
        let fm = FileManager.default
        if fm.fileExists(atPath: manifestURL.path),
           let data = try? Data(contentsOf: manifestURL),
           let decoded = try? CoreGuardCodec.makeDecoder().decode(Manifest.self, from: data)
        {
            manifest = decoded
        }
        if fm.fileExists(atPath: cacheFileURL.path),
           let text = try? String(contentsOf: cacheFileURL, encoding: .utf8)
        {
            cachedIPs = Self.parseIPAddresses(from: text)
        }
    }

    private func persistManifest(_ value: Manifest) {
        do {
            try FileManager.default.createDirectory(
                at: listsDirectoryURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let data = try CoreGuardCodec.makePrettyEncoder().encode(value)
            try data.write(to: manifestURL, options: [.atomic])
            _ = Darwin.chmod(manifestURL.path, 0o600)
        } catch {
            Self.logger.error("Failed persisting DoH bypass manifest: \(error.localizedDescription, privacy: .public)")
        }
    }
}

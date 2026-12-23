import CorePolicy
import Darwin
import Foundation
import OSLog

/// Downloads, validates, and caches the public encrypted-DNS / VPN / Tor / Proxy bypass feeds:
/// - HaGeZi `ips/doh.txt` (~1,500 IPs) for `PFAnchorManager`'s `<coreguard_doh_bypass_ips>` radix table.
/// - HaGeZi `wildcard/doh-vpn-proxy-bypass-onlydomains.txt` (~15,000 domains) for `DNSFilterEngine`'s in-memory block set.
public final class DoHBypassIPSyncManager: @unchecked Sendable {
    public static let defaultFeedURL = URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt")!
    public static let fallbackIPFeedURL = URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt")!
    public static let defaultDomainFeedURL = URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-vpn-proxy-bypass-onlydomains.txt")!
    public static let fallbackDomainFeedURL = URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt")!

    public static let cacheFileName = "doh_bypass_ips.txt"
    public static let domainCacheFileName = "doh_vpn_bypass_domains.txt"

    private static let maxEntries = 20_000
    private static let maxDomainEntries = 50_000
    private static let maxResponseBytes = 4 * 1024 * 1024
    private static let maxDomainResponseBytes = 8 * 1024 * 1024
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "doh-bypass-sync")

    private struct Manifest: Codable {
        var lastAttemptAt: Date?
        var lastSuccessAt: Date?
        var feedURL: String?
        var consecutiveFailures: Int?
        var nextRetryAfter: Date?
        var etag: String?
        var lastModified: String?
        var domainETag: String?
        var domainLastModified: String?
        var lastDomainSuccessAt: Date?
    }

    private struct RateLimitedError: LocalizedError {
        let feedLabel: String
        var errorDescription: String? {
            "HTTP 429 from \(feedLabel)"
        }
    }

    private let listsDirectoryURL: URL
    private let cacheFileURL: URL
    private let domainCacheFileURL: URL
    private let manifestURL: URL
    private let feedURL: URL
    private let fallbackFeedURL: URL?
    private let domainFeedURL: URL?
    private let fallbackDomainFeedURL: URL?
    private let syncIntervalSeconds: TimeInterval
    private let fetcher: any RemoteURLFetching
    private let lock = NSLock()

    private var cachedIPs: [String] = []
    private var cachedDomains: Set<String> = []
    private var manifest = Manifest()
    private var isSyncing = false

    public init(
        stateDirectoryURL: URL,
        feedURL: URL = DoHBypassIPSyncManager.defaultFeedURL,
        fallbackFeedURL: URL? = nil,
        domainFeedURL: URL? = nil,
        fallbackDomainFeedURL: URL? = nil,
        syncIntervalSeconds: TimeInterval = 24 * 60 * 60,
        fetcher: any RemoteURLFetching = URLSessionRemoteFetcher()
    ) {
        self.listsDirectoryURL = stateDirectoryURL.appendingPathComponent("remote-lists", isDirectory: true)
        self.cacheFileURL = listsDirectoryURL.appendingPathComponent(Self.cacheFileName, isDirectory: false)
        self.domainCacheFileURL = listsDirectoryURL.appendingPathComponent(Self.domainCacheFileName, isDirectory: false)
        self.manifestURL = listsDirectoryURL.appendingPathComponent("doh-bypass-manifest.json", isDirectory: false)
        self.feedURL = feedURL
        let usingDefaultIPFeed = (feedURL == Self.defaultFeedURL)
        self.fallbackFeedURL = fallbackFeedURL ?? (usingDefaultIPFeed ? Self.fallbackIPFeedURL : nil)
        self.domainFeedURL = domainFeedURL ?? (usingDefaultIPFeed ? Self.defaultDomainFeedURL : nil)
        if let fallbackDomainFeedURL {
            self.fallbackDomainFeedURL = fallbackDomainFeedURL
        } else if (domainFeedURL ?? (usingDefaultIPFeed ? Self.defaultDomainFeedURL : nil)) == Self.defaultDomainFeedURL {
            self.fallbackDomainFeedURL = Self.fallbackDomainFeedURL
        } else {
            self.fallbackDomainFeedURL = nil
        }
        self.syncIntervalSeconds = max(60, syncIntervalSeconds)
        self.fetcher = fetcher
        loadFromDisk()
    }

    public func currentIPs() -> [String] {
        lock.withLock { cachedIPs }
    }

    public func currentBypassDomains() -> Set<String> {
        lock.withLock { cachedDomains }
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

    /// Fetches and validates the latest public DoH IP list (plus the optional DoH/VPN/Proxy bypass domain list),
    /// preserving existing disk caches on error. Aborts immediately on HTTP 429 without hammering mirrors.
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
            let ipURLs = [feedURL] + (fallbackFeedURL.map { [$0] } ?? [])
            let (ipResponse, usedIPURL) = try await fetchWithFallback(
                urls: ipURLs,
                etag: conditional.0,
                lastModified: conditional.1,
                feedLabel: "DoH bypass IP feed"
            )

            let resolvedIPs: [String]
            if ipResponse.statusCode == 304 {
                resolvedIPs = lock.withLock { () -> [String] in
                    manifest.lastSuccessAt = now
                    manifest.feedURL = usedIPURL.absoluteString
                    manifest.consecutiveFailures = nil
                    manifest.nextRetryAfter = nil
                    if let newEtag = ipResponse.etag, !newEtag.isEmpty {
                        manifest.etag = newEtag
                    }
                    if let newLastMod = ipResponse.lastModified, !newLastMod.isEmpty {
                        manifest.lastModified = newLastMod
                    }
                    return cachedIPs
                }
                Self.logger.info("DoH bypass IP feed unchanged (HTTP 304); preserved \(resolvedIPs.count, privacy: .public) cached IPs")
            } else {
                let data = ipResponse.data
                guard !data.isEmpty, data.count <= Self.maxResponseBytes else {
                    throw EnforcementError.validationFailed("Empty or oversized DoH bypass IP feed")
                }
                let text = String(decoding: data, as: UTF8.self)
                try Self.rejectHTMLOrXML(text, label: "DoH bypass IP feed")

                let parsed = Self.parseIPAddresses(from: text)
                guard !parsed.isEmpty else {
                    throw EnforcementError.validationFailed("No valid IP addresses found in DoH bypass feed")
                }

                try writeCacheAtomically(parsed.joined(separator: "\n") + "\n", to: cacheFileURL)
                lock.withLock {
                    cachedIPs = parsed
                    manifest.lastSuccessAt = now
                    manifest.feedURL = usedIPURL.absoluteString
                    manifest.consecutiveFailures = nil
                    manifest.nextRetryAfter = nil
                    if let newEtag = ipResponse.etag, !newEtag.isEmpty {
                        manifest.etag = newEtag
                    }
                    if let newLastMod = ipResponse.lastModified, !newLastMod.isEmpty {
                        manifest.lastModified = newLastMod
                    }
                }
                resolvedIPs = parsed
                Self.logger.info("Synced \(parsed.count, privacy: .public) DoH bypass IPs from \(usedIPURL.absoluteString, privacy: .public)")
            }

            if let primaryDomainURL = domainFeedURL {
                let domainURLs = [primaryDomainURL] + (fallbackDomainFeedURL.map { [$0] } ?? [])
                do {
                    try await syncBypassDomains(urls: domainURLs, at: now)
                } catch is RateLimitedError {
                    throw RateLimitedError(feedLabel: "DoH/VPN/Proxy bypass domain feed")
                } catch {
                    Self.logger.warning("DoH/VPN/Proxy bypass domain sync failed (preserving cached list): \(error.localizedDescription, privacy: .public)")
                }
            }

            let finalizedManifest = lock.withLock { () -> Manifest in
                isSyncing = false
                return manifest
            }
            persistManifest(finalizedManifest)
            return resolvedIPs
        } catch {
            Self.logger.warning("DoH bypass sync failed (preserving cached list): \(error.localizedDescription, privacy: .public)")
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

    private func syncBypassDomains(urls: [URL], at now: Date) async throws {
        let conditional = lock.withLock { () -> (String?, String?) in
            cachedDomains.isEmpty ? (nil, nil) : (manifest.domainETag, manifest.domainLastModified)
        }
        let (response, usedURL) = try await fetchWithFallback(
            urls: urls,
            etag: conditional.0,
            lastModified: conditional.1,
            feedLabel: "DoH/VPN/Proxy bypass domain feed"
        )
        if response.statusCode == 304 {
            let count = lock.withLock { () -> Int in
                manifest.lastDomainSuccessAt = now
                if let newEtag = response.etag, !newEtag.isEmpty {
                    manifest.domainETag = newEtag
                }
                if let newLastMod = response.lastModified, !newLastMod.isEmpty {
                    manifest.domainLastModified = newLastMod
                }
                return cachedDomains.count
            }
            Self.logger.info("DoH/VPN/Proxy bypass domain feed unchanged (HTTP 304); preserved \(count, privacy: .public) cached domains")
            return
        }

        let data = response.data
        guard !data.isEmpty, data.count <= Self.maxDomainResponseBytes else {
            throw EnforcementError.validationFailed("Empty or oversized DoH/VPN/Proxy bypass domain feed")
        }
        let text = String(decoding: data, as: UTF8.self)
        try Self.rejectHTMLOrXML(text, label: "DoH/VPN/Proxy bypass domain feed")

        let parsed = Self.parseBypassDomains(from: text)
        guard !parsed.isEmpty else {
            throw EnforcementError.validationFailed("No valid domains found in DoH/VPN/Proxy bypass feed")
        }

        try writeCacheAtomically(parsed.joined(separator: "\n") + "\n", to: domainCacheFileURL)
        lock.withLock {
            cachedDomains = Set(parsed)
            manifest.lastDomainSuccessAt = now
            if let newEtag = response.etag, !newEtag.isEmpty {
                manifest.domainETag = newEtag
            }
            if let newLastMod = response.lastModified, !newLastMod.isEmpty {
                manifest.domainLastModified = newLastMod
            }
        }
        Self.logger.info("Synced \(parsed.count, privacy: .public) DoH/VPN/Proxy bypass domains from \(usedURL.absoluteString, privacy: .public)")
    }

    private func fetchWithFallback(
        urls: [URL],
        etag: String?,
        lastModified: String?,
        feedLabel: String
    ) async throws -> (ConditionalFetchResponse, URL) {
        var lastError: Error = EnforcementError.validationFailed("No URL configured for \(feedLabel)")
        for (index, url) in urls.enumerated() {
            let useETag = index == 0 ? etag : nil
            let useLastMod = index == 0 ? lastModified : nil
            do {
                let response = try await fetcher.fetchConditional(
                    url: url,
                    etag: useETag,
                    lastModified: useLastMod
                )
                if response.statusCode == 429 {
                    throw RateLimitedError(feedLabel: feedLabel)
                }
                if response.statusCode == 304 || (200 ... 299).contains(response.statusCode) {
                    return (response, url)
                }
                lastError = EnforcementError.validationFailed("HTTP \(response.statusCode) from \(url.absoluteString)")
            } catch is RateLimitedError {
                throw RateLimitedError(feedLabel: feedLabel)
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    private static func rejectHTMLOrXML(_ text: String, label: String) throws {
        let trimmedHead = text.prefix(256).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmedHead.hasPrefix("<!doctype") || trimmedHead.hasPrefix("<html") || trimmedHead.hasPrefix("<?xml") {
            throw EnforcementError.validationFailed("Unexpected HTML/XML response for \(label)")
        }
    }

    private func writeCacheAtomically(_ content: String, to url: URL) throws {
        try FileManager.default.createDirectory(
            at: listsDirectoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try Data(content.utf8).write(to: url, options: [.atomic])
        _ = Darwin.chmod(url.path, 0o600)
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

    public static func parseBypassDomains(from text: String) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        result.reserveCapacity(16_000)

        for rawLine in text.split(whereSeparator: \.isNewline) {
            let withoutComment = rawLine.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
            var candidate = withoutComment.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !candidate.isEmpty, !candidate.hasPrefix("!") else { continue }
            if candidate.hasPrefix("*.") {
                candidate = String(candidate.dropFirst(2))
            } else if candidate.hasPrefix("||") {
                candidate = String(candidate.dropFirst(2))
                if let caret = candidate.firstIndex(of: "^") {
                    candidate = String(candidate[..<caret])
                }
            }
            let normalized = DNSFilterEngine.normalizeHost(candidate)
            guard !normalized.isEmpty,
                  normalized.contains("."),
                  normalized.count <= 253,
                  !normalized.contains("/"),
                  !normalized.contains("*"),
                  !normalized.contains(" "),
                  !PFAnchorManager.isValidIPAddress(normalized),
                  isValidDomainSyntax(normalized)
            else {
                continue
            }
            if seen.insert(normalized).inserted {
                result.append(normalized)
                if result.count >= maxDomainEntries {
                    break
                }
            }
        }
        return result.sorted()
    }

    private static func isValidDomainSyntax(_ host: String) -> Bool {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return false }
            guard label.first != "-", label.last != "-" else { return false }
            for scalar in label.unicodeScalars {
                let isLower = scalar.value >= 97 && scalar.value <= 122
                let isDigit = scalar.value >= 48 && scalar.value <= 57
                let isHyphen = scalar.value == 45
                if !isLower && !isDigit && !isHyphen {
                    return false
                }
            }
        }
        return true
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
        if fm.fileExists(atPath: domainCacheFileURL.path),
           let text = try? String(contentsOf: domainCacheFileURL, encoding: .utf8)
        {
            cachedDomains = Set(Self.parseBypassDomains(from: text))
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

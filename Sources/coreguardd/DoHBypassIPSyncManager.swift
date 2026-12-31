import CorePolicy
import Darwin
import Foundation
import OSLog

/// Downloads, validates, and caches encrypted-DNS, VPN, Tor, and proxy bypass feeds:
/// - First-party compiled `blockerlab/lists` feeds tried first, with upstream HaGeZi fallbacks.
/// - `doh_bypass_ips.txt` for `PFAnchorManager`'s `<coreguard_doh_bypass_ips>` radix table.
/// - `doh_vpn_proxy_bypass_domains.txt` for `DNSFilterEngine`'s in-memory block set.
/// - `vpn_ip_ranges.txt` (first-party only) for `PFAnchorManager`'s `<coreguard_vpn_ip_ranges>` CIDR table.
public final class DoHBypassIPSyncManager: @unchecked Sendable {
    public static let defaultFeedURL = URL(string: "https://raw.githubusercontent.com/blockerlab/lists/main/feeds/doh_bypass_ips.txt")!
    public static let fallbackIPFeedURL = URL(string: "https://gitlab.com/blockerlab/lists/-/raw/main/feeds/doh_bypass_ips.txt")!
    public static let legacyHaGeZiIPFeedURL = URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt")!
    public static let legacyHaGeZiFallbackIPFeedURL = URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt")!
    public static let defaultIPFeedURLs: [URL] = [
        defaultFeedURL,
        fallbackIPFeedURL,
        legacyHaGeZiIPFeedURL,
        legacyHaGeZiFallbackIPFeedURL,
    ]

    public static let defaultDomainFeedURL = URL(string: "https://raw.githubusercontent.com/blockerlab/lists/main/feeds/doh_vpn_proxy_bypass_domains.txt")!
    public static let fallbackDomainFeedURL = URL(string: "https://gitlab.com/blockerlab/lists/-/raw/main/feeds/doh_vpn_proxy_bypass_domains.txt")!
    public static let legacyHaGeZiDomainFeedURL = URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-vpn-proxy-bypass-onlydomains.txt")!
    public static let legacyHaGeZiFallbackDomainFeedURL = URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt")!
    public static let defaultDomainFeedURLs: [URL] = [
        defaultDomainFeedURL,
        fallbackDomainFeedURL,
        legacyHaGeZiDomainFeedURL,
        legacyHaGeZiFallbackDomainFeedURL,
    ]

    public static let defaultVPNIPRangesFeedURLs: [URL] = [
        URL(string: "https://raw.githubusercontent.com/blockerlab/lists/main/feeds/vpn_ip_ranges.txt")!,
        URL(string: "https://gitlab.com/blockerlab/lists/-/raw/main/feeds/vpn_ip_ranges.txt")!,
    ]

    public static let cacheFileName = "doh_bypass_ips.txt"
    public static let domainCacheFileName = "doh_vpn_bypass_domains.txt"
    public static let vpnIPRangesCacheFileName = "vpn_ip_ranges.txt"

    private static let maxEntries = 20_000
    private static let maxDomainEntries = 50_000
    private static let maxVPNIPRangeEntries = 50_000
    private static let maxResponseBytes = 4 * 1024 * 1024
    private static let maxDomainResponseBytes = 8 * 1024 * 1024
    private static let maxVPNIPRangeResponseBytes = 8 * 1024 * 1024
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
        var vpnIPRangesETag: String?
        var vpnIPRangesLastModified: String?
        var vpnIPRangesLastSuccessAt: Date?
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
    private let vpnIPRangesCacheFileURL: URL
    private let manifestURL: URL
    private let ipFeedURLs: [URL]
    private let domainFeedURLs: [URL]
    private let vpnIPRangesFeedURLs: [URL]
    private let syncIntervalSeconds: TimeInterval
    private let fetcher: any RemoteURLFetching
    private let lock = NSLock()

    private var cachedIPs: [String] = []
    private var cachedDomains: Set<String> = []
    private var cachedVPNIPRanges: [String] = []
    private var manifest = Manifest()
    private var isSyncing = false

    public init(
        stateDirectoryURL: URL,
        feedURL: URL = DoHBypassIPSyncManager.defaultFeedURL,
        fallbackFeedURL: URL? = nil,
        domainFeedURL: URL? = nil,
        fallbackDomainFeedURL: URL? = nil,
        vpnIPRangesFeedURLs: [URL]? = nil,
        syncIntervalSeconds: TimeInterval = 24 * 60 * 60,
        fetcher: any RemoteURLFetching = URLSessionRemoteFetcher()
    ) {
        self.listsDirectoryURL = stateDirectoryURL.appendingPathComponent("remote-lists", isDirectory: true)
        self.cacheFileURL = listsDirectoryURL.appendingPathComponent(Self.cacheFileName, isDirectory: false)
        self.domainCacheFileURL = listsDirectoryURL.appendingPathComponent(Self.domainCacheFileName, isDirectory: false)
        self.vpnIPRangesCacheFileURL = listsDirectoryURL.appendingPathComponent(Self.vpnIPRangesCacheFileName, isDirectory: false)
        self.manifestURL = listsDirectoryURL.appendingPathComponent("doh-bypass-manifest.json", isDirectory: false)
        let usingDefaultIPFeed = (feedURL == Self.defaultFeedURL && fallbackFeedURL == nil)
        if usingDefaultIPFeed {
            self.ipFeedURLs = Self.defaultIPFeedURLs
        } else {
            self.ipFeedURLs = [feedURL] + (fallbackFeedURL.map { [$0] } ?? [])
        }
        if let domainFeedURL {
            self.domainFeedURLs = [domainFeedURL] + (fallbackDomainFeedURL.map { [$0] } ?? [])
        } else if usingDefaultIPFeed || feedURL == Self.defaultFeedURL {
            self.domainFeedURLs = Self.defaultDomainFeedURLs
        } else {
            self.domainFeedURLs = []
        }
        self.vpnIPRangesFeedURLs = vpnIPRangesFeedURLs ?? (usingDefaultIPFeed || feedURL == Self.defaultFeedURL ? Self.defaultVPNIPRangesFeedURLs : [])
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

    public func currentVPNIPRanges() -> [String] {
        lock.withLock { cachedVPNIPRanges }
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

    /// Fetches and validates the latest public DoH IP list, optional bypass domain list,
    /// and (when `includeVPNIPRanges` is true) the first-party VPN/datacenter CIDR range list.
    /// Falls back across distinct mirror hosts on HTTP 429 and preserves disk caches on failure.
    @discardableResult
    public func syncNow(includeVPNIPRanges: Bool = false, at now: Date = Date()) async -> [String] {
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
            let (ipResponse, usedIPURL) = try await fetchWithFallback(
                urls: ipFeedURLs,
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

            if !domainFeedURLs.isEmpty {
                do {
                    try await syncBypassDomains(urls: domainFeedURLs, at: now)
                } catch is RateLimitedError {
                    throw RateLimitedError(feedLabel: "DoH/VPN/Proxy bypass domain feed")
                } catch {
                    Self.logger.warning("DoH/VPN/Proxy bypass domain sync failed (preserving cached list): \(error.localizedDescription, privacy: .public)")
                }
            }

            if includeVPNIPRanges, !vpnIPRangesFeedURLs.isEmpty {
                do {
                    try await syncVPNIPRanges(urls: vpnIPRangesFeedURLs, at: now)
                } catch {
                    Self.logger.warning("VPN/datacenter IP ranges sync failed (preserving cached list): \(error.localizedDescription, privacy: .public)")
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

    private func syncVPNIPRanges(urls: [URL], at now: Date) async throws {
        let conditional = lock.withLock { () -> (String?, String?) in
            cachedVPNIPRanges.isEmpty ? (nil, nil) : (manifest.vpnIPRangesETag, manifest.vpnIPRangesLastModified)
        }
        let (response, usedURL) = try await fetchWithFallback(
            urls: urls,
            etag: conditional.0,
            lastModified: conditional.1,
            feedLabel: "VPN/datacenter IP ranges feed"
        )
        if response.statusCode == 304 {
            let count = lock.withLock { () -> Int in
                manifest.vpnIPRangesLastSuccessAt = now
                if let newEtag = response.etag, !newEtag.isEmpty {
                    manifest.vpnIPRangesETag = newEtag
                }
                if let newLastMod = response.lastModified, !newLastMod.isEmpty {
                    manifest.vpnIPRangesLastModified = newLastMod
                }
                return cachedVPNIPRanges.count
            }
            Self.logger.info("VPN/datacenter IP ranges feed unchanged (HTTP 304); preserved \(count, privacy: .public) cached entries")
            return
        }

        let data = response.data
        guard !data.isEmpty, data.count <= Self.maxVPNIPRangeResponseBytes else {
            throw EnforcementError.validationFailed("Empty or oversized VPN/datacenter IP ranges feed")
        }
        let text = String(decoding: data, as: UTF8.self)
        try Self.rejectHTMLOrXML(text, label: "VPN/datacenter IP ranges feed")

        let parsed = Self.parseVPNIPRanges(from: text)
        guard !parsed.isEmpty else {
            throw EnforcementError.validationFailed("No valid safe IP/CIDR entries found in VPN/datacenter IP ranges feed")
        }

        try writeCacheAtomically(parsed.joined(separator: "\n") + "\n", to: vpnIPRangesCacheFileURL)
        lock.withLock {
            cachedVPNIPRanges = parsed
            manifest.vpnIPRangesLastSuccessAt = now
            if let newEtag = response.etag, !newEtag.isEmpty {
                manifest.vpnIPRangesETag = newEtag
            }
            if let newLastMod = response.lastModified, !newLastMod.isEmpty {
                manifest.vpnIPRangesLastModified = newLastMod
            }
        }
        Self.logger.info("Synced \(parsed.count, privacy: .public) VPN/datacenter IP/CIDR entries from \(usedURL.absoluteString, privacy: .public)")
    }

    private func fetchWithFallback(
        urls: [URL],
        etag: String?,
        lastModified: String?,
        feedLabel: String
    ) async throws -> (ConditionalFetchResponse, URL) {
        var lastError: Error = EnforcementError.validationFailed("No URL configured for \(feedLabel)")
        var sawRateLimit = false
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
                    sawRateLimit = true
                    let hasFallbackHost = urls.dropFirst(index + 1).contains { $0.host?.lowercased() != url.host?.lowercased() }
                    if hasFallbackHost {
                        Self.logger.warning("\(feedLabel, privacy: .public) rate-limited on \(url.host ?? "primary", privacy: .public) (HTTP 429); trying fallback mirror")
                        lastError = RateLimitedError(feedLabel: feedLabel)
                        continue
                    }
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
        if sawRateLimit, let rl = lastError as? RateLimitedError {
            throw rl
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

    public static func parseVPNIPRanges(from text: String) -> [String] {
        RemoteBlocklistParser.parseSafeIPOrCIDREntries(from: Data(text.utf8), maxEntries: maxVPNIPRangeEntries)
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
        if fm.fileExists(atPath: vpnIPRangesCacheFileURL.path),
           let text = try? String(contentsOf: vpnIPRangesCacheFileURL, encoding: .utf8)
        {
            cachedVPNIPRanges = Self.parseVPNIPRanges(from: text)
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

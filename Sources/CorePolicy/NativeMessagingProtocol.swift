// SPDX-License-Identifier: Apache-2.0
import Foundation

/// Standard WebExtensions Native Messaging stdio framing (4-byte native-endian UInt32 length + UTF-8 JSON).
/// Caps single frames at 256 KB (safely under Chromium's 1 MB host-to-extension ceiling).
public enum NativeMessagingFraming {
    public static let maxFrameBytes: Int = 262_144

    public enum FramingError: Error, LocalizedError, Equatable, Sendable {
        case invalidLength(Int)
        case frameTooLarge(Int)
        case truncatedFrame

        public var errorDescription: String? {
            switch self {
            case let .invalidLength(len):
                return "Invalid native messaging frame length: \(len)"
            case let .frameTooLarge(len):
                return "Native messaging frame exceeds \(NativeMessagingFraming.maxFrameBytes) bytes: \(len)"
            case .truncatedFrame:
                return "Truncated native messaging frame on input stream"
            }
        }
    }

    public static func encodeFrame(_ payload: Data) throws -> Data {
        guard payload.count <= maxFrameBytes else {
            throw FramingError.frameTooLarge(payload.count)
        }
        var length = UInt32(payload.count).littleEndian
        var frame = Data(capacity: 4 + payload.count)
        withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
        frame.append(payload)
        return frame
    }

    /// Pure decoder used by unit tests and buffered readers.
    public static func decodeFrame(from buffer: Data) throws -> (payload: Data, consumed: Int)? {
        guard buffer.count >= 4 else { return nil }
        let length = buffer.withUnsafeBytes { ptr -> UInt32 in
            var value: UInt32 = 0
            memcpy(&value, ptr.baseAddress!, 4)
            return UInt32(littleEndian: value)
        }
        let byteLen = Int(length)
        guard byteLen >= 0 else { throw FramingError.invalidLength(byteLen) }
        guard byteLen <= maxFrameBytes else { throw FramingError.frameTooLarge(byteLen) }
        guard buffer.count >= 4 + byteLen else { return nil }
        let start = buffer.index(buffer.startIndex, offsetBy: 4)
        let end = buffer.index(start, offsetBy: byteLen)
        return (Data(buffer[start..<end]), 4 + byteLen)
    }

    /// Reads one length-prefixed frame from a blocking `FileHandle` (returns `nil` cleanly on EOF).
    public static func readFrame(from handle: FileHandle) throws -> Data? {
        guard let header = try readExact(count: 4, from: handle) else {
            return nil
        }
        let length = header.withUnsafeBytes { ptr -> UInt32 in
            var value: UInt32 = 0
            memcpy(&value, ptr.baseAddress!, 4)
            return UInt32(littleEndian: value)
        }
        let byteLen = Int(length)
        guard byteLen > 0 else { throw FramingError.invalidLength(byteLen) }
        guard byteLen <= maxFrameBytes else { throw FramingError.frameTooLarge(byteLen) }
        guard let payload = try readExact(count: byteLen, from: handle) else {
            throw FramingError.truncatedFrame
        }
        return payload
    }

    private static func readExact(count: Int, from handle: FileHandle) throws -> Data? {
        var result = Data(capacity: count)
        while result.count < count {
            let chunk = try handle.read(upToCount: count - result.count) ?? Data()
            if chunk.isEmpty {
                return result.isEmpty ? nil : nil
            }
            result.append(chunk)
        }
        return result
    }
}

/// JSON RPC envelope sent by `Extensions/coreguard-companion/src/native-bridge.js`.
public struct NativeMessagingRequest: Equatable, Sendable {
    public let version: Int
    public let id: String
    public let op: String
    public let ts: Int64
    public let payload: [String: AnySendableValue]

    public init(version: Int = 1, id: String, op: String, ts: Int64 = 0, payload: [String: AnySendableValue] = [:]) {
        self.version = version
        self.id = id
        self.op = op
        self.ts = ts
        self.payload = payload
    }

    public static func parse(from data: Data) throws -> NativeMessagingRequest {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NativeMessagingFraming.FramingError.invalidLength(0)
        }
        let version = (obj["v"] as? Int) ?? 1
        let id = (obj["id"] as? String) ?? ""
        let op = (obj["op"] as? String) ?? ""
        let ts = (obj["ts"] as? NSNumber)?.int64Value ?? Int64(Date().timeIntervalSince1970 * 1000)
        let rawPayload = (obj["payload"] as? [String: Any]) ?? [:]
        return NativeMessagingRequest(
            version: version,
            id: id,
            op: op,
            ts: ts,
            payload: rawPayload.mapValues(AnySendableValue.from)
        )
    }
}

/// Minimal `Sendable` JSON value box for Native Messaging payloads.
public enum AnySendableValue: Equatable, Sendable {
    case string(String)
    case int(Int)
    case double(Double)
    case bool(Bool)
    case array([AnySendableValue])
    case object([String: AnySendableValue])
    case null

    public static func from(_ raw: Any) -> AnySendableValue {
        switch raw {
        case let s as String:
            return .string(s)
        case let b as Bool:
            return .bool(b)
        case let i as Int:
            return .int(i)
        case let n as NSNumber:
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                return .bool(n.boolValue)
            }
            let d = n.doubleValue
            if d.rounded() == d && d >= Double(Int.min) && d <= Double(Int.max) {
                return .int(n.intValue)
            }
            return .double(d)
        case let arr as [Any]:
            return .array(arr.map(from))
        case let dict as [String: Any]:
            return .object(dict.mapValues(from))
        default:
            return .null
        }
    }

    public var stringValue: String? {
        if case let .string(s) = self { return s }
        return nil
    }

    public var intValue: Int? {
        if case let .int(i) = self { return i }
        if case let .double(d) = self { return Int(d) }
        return nil
    }

    public var boolValue: Bool? {
        if case let .bool(b) = self { return b }
        return nil
    }
}

/// Shared builder for the CoreVeto MV3 companion managed policy dictionary used by both
/// macOS `<browser>.extensions.<id>.plist` / `3rdparty` policy writers and Native Messaging `rules.pull`.
public enum CompanionManagedPolicyBuilder {
    /// Priority-orders keywords so user-defined terms are NEVER truncated, high-signal single-word
    /// remote terms (`porn`, `proxy`, `vpn`, `xxx`, etc.) come next across all letters `a`–`z`,
    /// and multi-word remote phrases are distributed round-robin by first character so later letters
    /// (`e`–`z`) are never starved by `0`–`9` / `a`–`d` entries.
    public static func prioritizeKeywords(
        userKeywords: Set<String>,
        remoteKeywords: Set<String>,
        ignoredKeywords: Set<String> = [],
        limit: Int = 4000
    ) -> [String] {
        guard limit > 0 else { return [] }
        let normalizedIgnored = Set(
            ignoredKeywords
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty }
        )

        var ordered: [String] = []
        var seen = Set<String>()
        func appendIfEligible(_ raw: String) -> Bool {
            guard ordered.count < limit else { return false }
            let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard clean.count >= 2, !normalizedIgnored.contains(clean) else { return false }
            if seen.insert(clean).inserted {
                ordered.append(clean)
            }
            return true
        }

        // Tier 1: All user-defined blocked keywords (always first, never dropped by remote feeds).
        for kw in userKeywords.sorted() {
            if ordered.count >= limit { return ordered }
            _ = appendIfEligible(kw)
        }

        // Partition remote keywords into single-word high-signal terms vs. multi-word phrases.
        var singleWords: [String] = []
        var phrasesByInitial: [Character: [String]] = [:]
        for raw in remoteKeywords {
            let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard clean.count >= 2, !normalizedIgnored.contains(clean), !seen.contains(clean) else { continue }
            if !clean.contains(" ") {
                singleWords.append(clean)
            } else if let first = clean.first {
                phrasesByInitial[first, default: []].append(clean)
            }
        }

        // Tier 2: Single-word remote terms ordered shortest-first (core terms across a-z first).
        singleWords.sort { lhs, rhs in
            if lhs.count != rhs.count { return lhs.count < rhs.count }
            return lhs < rhs
        }
        for kw in singleWords {
            if ordered.count >= limit { return ordered }
            _ = appendIfEligible(kw)
        }

        // Tier 3: Multi-word remote phrases distributed round-robin by initial character.
        let sortedBuckets = phrasesByInitial.keys.sorted()
        for key in sortedBuckets {
            phrasesByInitial[key]?.sort()
        }
        var indices = [Character: Int]()
        while ordered.count < limit {
            var addedAny = false
            for key in sortedBuckets {
                guard let bucket = phrasesByInitial[key] else { continue }
                let idx = indices[key, default: 0]
                guard idx < bucket.count else { continue }
                indices[key] = idx + 1
                _ = appendIfEligible(bucket[idx])
                addedAny = true
                if ordered.count >= limit { break }
            }
            if !addedAny { break }
        }
        return ordered
    }

    /// Splits keywords into 2 non-overlapping tiers for the Single-Judge Context Brain:
    /// - `hardKeywords`: user-defined `blockedKeywords` + audited `ContextBrain.hardExplicitKeywords`
    ///   present in the remote feed (always hard-blocked).
    /// - `softKeywords`: remaining remote feed terms (routed through Context Brain + CVML).
    public static func partitionKeywords(
        userKeywords: Set<String>,
        remoteKeywords: Set<String>,
        ignoredKeywords: Set<String> = [],
        maxHard: Int = 2000,
        maxSoft: Int = 3500
    ) -> (hardKeywords: [String], softKeywords: [String]) {
        let normalizedIgnored = Set(
            ignoredKeywords
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty }
        )
        let normUser = Set(
            userKeywords
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { $0.count >= 2 && !normalizedIgnored.contains($0) }
        )
        let normRemote = Set(
            remoteKeywords
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { $0.count >= 2 && !normalizedIgnored.contains($0) }
        )
        let hardRemote = normRemote.filter { ContextBrain.hardExplicitKeywords.contains($0) }
        let hard = prioritizeKeywords(
            userKeywords: normUser,
            remoteKeywords: hardRemote,
            ignoredKeywords: normalizedIgnored,
            limit: maxHard
        )
        let hardSet = Set(hard)
        let softRemote = normRemote.subtracting(hardSet).subtracting(normUser)
        let soft = prioritizeKeywords(
            userKeywords: [],
            remoteKeywords: softRemote,
            ignoredKeywords: normalizedIgnored,
            limit: maxSoft
        )
        return (hard, soft)
    }

    /// Normalizes an allowed sub-path exception (e.g. a scheme-prefixed `www.` host with path `/r/swift/`) to
    /// `host/path` (lowercased, scheme/`www.` stripped, trailing `/` removed unless a `*` suffix is used).
    static func normalizedAllowedSubpath(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        for prefix in ["https://", "http://"] where s.hasPrefix(prefix) { s.removeFirst(prefix.count) }
        if s.hasPrefix("www.") { s.removeFirst(4) }
        guard let slash = s.firstIndex(of: "/") else { return nil }
        let host = String(s[s.startIndex..<slash])
        var path = String(s[slash...])
        if let q = path.firstIndex(where: { $0 == "?" || $0 == "#" }) { path = String(path[path.startIndex..<q]) }
        while path.count > 1, path.hasSuffix("/") { path.removeLast() }
        guard host.contains("."), !host.contains("*"), path != "/", path.count <= 500,
              !path.contains(where: { $0.isWhitespace }) else { return nil }
        return host + path
    }

    public static func build(
        for config: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        at now: Date = Date(),
        maxBlockedDomains: Int = 4000,
        maxKeywords: Int = 4000
    ) -> [String: Any] {
        let activeMediaRules: [[String: Any]] = config.browserHardening.mediaRules
            .filter { $0.isActive(at: now) }
            .filter { DNSFilterEngine.normalizeHost($0.hostPattern) != "*" }
            .map { rule in
                let norm = rule.normalized()
                var dict: [String: Any] = [
                    "id": norm.id.uuidString,
                    "hostPattern": norm.hostPattern,
                    "action": norm.action.rawValue,
                    "cssSelectors": norm.cssSelectors,
                ]
                if let expiresAt = norm.expiresAt {
                    dict["expiresAtEpochMs"] = Int64(expiresAt.timeIntervalSince1970 * 1000.0)
                }
                return dict
            }

        var companionAllowedDomains = config.dns.allowedDomains
        var companionAllowedUrlPatterns = Set<String>()
        let exemptAllowedSet = Set(config.webFilter.effectiveKeywordExemptAllowedPatterns.map(KeywordMatcher.normalizeWebPattern))
        var keywordScannedDomains = Set<String>()
        var keywordScannedUrlPatterns = Set<String>()
        for pattern in config.webFilter.allowedWebPatterns {
            let norm = KeywordMatcher.normalizeWebPattern(pattern)
            guard !norm.isEmpty else { continue }
            let keepsKeywordScan = !exemptAllowedSet.contains(norm)
            if !norm.contains("/") {
                if let host = WebFilterPolicy.extractHost(from: norm) {
                    companionAllowedDomains.insert(host)
                    if keepsKeywordScan {
                        keywordScannedDomains.insert(DNSFilterEngine.normalizeHost(host))
                    }
                }
            } else if let sub = Self.normalizedAllowedSubpath(norm) {
                companionAllowedUrlPatterns.insert(sub)
                if keepsKeywordScan {
                    keywordScannedUrlPatterns.insert(sub)
                }
            }
        }
        let normalizedAllowed = Set(companionAllowedDomains.map(DNSFilterEngine.normalizeHost).filter { !$0.isEmpty && $0 != "*" })
        let normalizedKeywordScannedDomains = Set(keywordScannedDomains.filter { !$0.isEmpty && $0 != "*" })
        var visualTrustedDomainSet = config.dns.allowedDomains
        for pattern in config.webFilter.effectiveKeywordExemptAllowedPatterns {
            let norm = KeywordMatcher.normalizeWebPattern(pattern)
            if !norm.isEmpty && !norm.contains("/"), let host = WebFilterPolicy.extractHost(from: norm) {
                visualTrustedDomainSet.insert(host)
            }
        }
        let normalizedVisualTrusted = Set(visualTrustedDomainSet.map(DNSFilterEngine.normalizeHost).filter { !$0.isEmpty && $0 != "*" })

        // Prioritize explicit/service/blockset domains ahead of remote feeds.
        var orderedBlockedHosts: [String] = []
        var seenBlockedHosts = Set<String>()
        func appendHost(_ raw: String) {
            guard orderedBlockedHosts.count < maxBlockedDomains else { return }
            let h = DNSFilterEngine.normalizeHost(raw)
            guard !h.isEmpty, h != "*", !h.contains("*"), h.contains("."), !normalizedAllowed.contains(h) else { return }
            if seenBlockedHosts.insert(h).inserted {
                orderedBlockedHosts.append(h)
            }
        }

        for host in config.webFilter.effectiveHostBlockedDomains.sorted() {
            appendHost(host)
        }
        for set in config.appBlocker.blockSets where set.enabled && set.budget == .alwaysBlock && set.isScheduleActive(at: now) {
            for host in set.effectiveDomains.sorted() {
                appendHost(host)
            }
        }
        for host in remoteBundle.highPriorityDomains.sorted() { appendHost(host) }
        for host in remoteBundle.customSubscriptionDomains.sorted() { appendHost(host) }
        for host in remoteBundle.domains.sorted() { appendHost(host) }

        // User Cascade Block sites (never "*", minus allowed hosts) lead so they are never dropped by the cap.
        var userCascadeHosts: [String] = []
        var seenUserCascade = Set<String>()
        for raw in config.webFilter.cascadeBlockedSites.sorted() {
            let h = DNSFilterEngine.normalizeHost(raw)
            guard !h.isEmpty, h != "*", !h.contains("*"), h.contains("."), !normalizedAllowed.contains(h) else { continue }
            if seenUserCascade.insert(h).inserted { userCascadeHosts.append(h) }
        }

        // Flee hosts: user Cascade Block sites + strictly adult + AI-NSFW feeds (never proxies/search/social/ads),
        // minus user-allowed hosts.
        var fleeAdultHosts: [String] = []
        var seenFleeHosts = Set<String>()
        let fleeCap = min(maxBlockedDomains, 4000)
        for h in userCascadeHosts where fleeAdultHosts.count < fleeCap {
            if seenFleeHosts.insert(h).inserted { fleeAdultHosts.append(h) }
        }
        for raw in remoteBundle.fleeAdultDomains {
            guard fleeAdultHosts.count < fleeCap else { break }
            let h = DNSFilterEngine.normalizeHost(raw)
            guard !h.isEmpty, h != "*", !h.contains("*"), h.contains("."), !normalizedAllowed.contains(h) else { continue }
            if seenFleeHosts.insert(h).inserted { fleeAdultHosts.append(h) }
        }

        var urlPatterns = Set<String>()
        for entry in config.webFilter.effectiveBlockedDomains where entry.contains("/") {
            let norm = KeywordMatcher.normalizeWebPattern(entry)
            if !norm.isEmpty { urlPatterns.insert(norm) }
        }
        for sub in remoteBundle.urlSubstrings {
            let trimmed = sub.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !trimmed.isEmpty { urlPatterns.insert(trimmed) }
        }

        let hardCap = max(250, min(maxKeywords, 2000))
        let softCap = max(0, maxKeywords - min(hardCap, maxKeywords / 2))
        let partitioned = partitionKeywords(
            userKeywords: config.webFilter.blockedKeywords,
            remoteKeywords: Set(remoteBundle.keywords),
            ignoredKeywords: config.webFilter.ignoredKeywords,
            maxHard: hardCap,
            maxSoft: max(500, softCap)
        )
        let ytMode: String
        switch config.browserHardening.youtubeMode {
        case .strict: ytMode = "strict"
        case .moderate: ytMode = "moderate"
        case .unrestricted: ytMode = "off"
        }

        var payload: [String: Any] = [
            "schemaVersion": 1,
            "blockPageStyle": config.browserHardening.blockPageStyle.rawValue,
            "distractionPresets": config.browserHardening.distractionRemovalPresets.map(\.rawValue).sorted(),
            "mediaRules": activeMediaRules,
            "blockedDomains": orderedBlockedHosts,
            "blockedUrlPatterns": Array(urlPatterns.sorted().prefix(250)),
            "fleeKeywords": partitioned.hardKeywords,
            "softKeywords": partitioned.softKeywords,
            "ignoredKeywords": Array(config.webFilter.ignoredKeywords.sorted().prefix(500)),
            "allowedDomains": Array(normalizedAllowed.sorted().prefix(500)),
            "allowedUrlPatterns": Array(companionAllowedUrlPatterns.sorted().prefix(500)),
            "keywordScannedDomains": Array(normalizedKeywordScannedDomains.sorted().prefix(500)),
            "keywordScannedUrlPatterns": Array(keywordScannedUrlPatterns.sorted().prefix(500)),
            "cascadeBlockedSites": userCascadeHosts,
            "fleeAdultDomains": fleeAdultHosts,
            "safeSearch": config.webFilter.safeSearchEnforced || config.browserHardening.lockSafeSearchURLParameters,
            "youtubeRestrictedMode": ytMode,
            "visualShield": [
                "enabled": config.browserHardening.extensionVisualShieldEnabled,
                "mode": config.browserHardening.extensionVisualShieldMode == "strict" ? "strict" : "blur",
                "sensitivity": config.browserHardening.extensionVisualShieldSensitivity == "strict" ? "strict" : "standard",
                "trustedDomains": Array(normalizedVisualTrusted.sorted().prefix(200)),
            ] as [String: Any],
            "mixedSiteNsfw": [
                "enabled": true,
                "contextBrainEnabled": config.webFilter.contextBrainEnabled,
                "strictTopics": Array(config.webFilter.brainStrictTopics.sorted().prefix(30)),
                "allowedContextNotes": Array(config.webFilter.brainAllowedContextNotes.sorted().prefix(20)),
            ] as [String: Any],
            "requireIncognitoNotice": !config.browserHardening.disableIncognito,
            "commitmentNote": config.accountability.commitmentNote,
        ]
        if config.webFilter.mixedServiceBlocks.first(where: { $0.service == .telegram })?.scope == .appOnly {
            payload["telegramGuard"] = [
                "enabled": true,
                "blockUnofficialViewers": true,
            ] as [String: Any]
        }
        return payload
    }
}

/// Translates `com.blockerlab.coreguard` WebExtension Native Messaging RPC calls into `DaemonRequest`s.
public struct NativeMessagingDispatcher: Sendable {
    public typealias DaemonCall = @Sendable (DaemonRequest) async throws -> DaemonResponse

    private let callDaemon: DaemonCall

    public init(callDaemon: @escaping DaemonCall) {
        self.callDaemon = callDaemon
    }

    public static func isRetiredExecutablePath(_ path: String) -> Bool {
        let lower = path.lowercased()
        return lower.contains("/retired-apps/") || lower.contains(".coreguardapp.app.previous.")
    }

    public static func isRetiredOrUnauthorizedDaemonError(_ message: String) -> Bool {
        let lower = message.lowercased()
        guard lower.contains("unauthorized ipc client") else { return false }
        return lower.contains("does not match installed coreguard binary")
            || lower.contains("retired-apps")
            || lower.contains(".previous.")
    }

    public func handle(_ req: NativeMessagingRequest) async -> Data {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)

        guard req.version == 1 else {
            return Self.errorJSON(
                id: req.id,
                ts: nowMs,
                errorCode: "ERR_UNSUPPORTED_VERSION",
                error: "Unsupported protocol version \(req.version)"
            )
        }

        do {
            switch req.op {
            case "hello":
                let resp = try await callDaemon(.ping)
                if case let .error(msg) = resp, msg.localizedCaseInsensitiveContains("unauthorized ipc client") {
                    return Self.errorJSON(id: req.id, ts: nowMs, errorCode: "ERR_UNAUTHORIZED_HOST", error: msg)
                }
                let hostVersion: String
                if case let .pong(v) = resp { hostVersion = v } else { hostVersion = CoreGuardPaths.daemonVersion }
                return Self.okJSON(
                    id: req.id,
                    op: "hello.ack",
                    ts: nowMs,
                    result: [
                        "hostVersion": hostVersion,
                        "protocolVersion": 1,
                        "tamperStatus": "ok",
                    ]
                )

            case "heartbeat.ping":
                let extID = req.payload["extensionId"]?.stringValue ?? "unknown"
                let extVer = req.payload["extensionVersion"]?.stringValue ?? "unknown"
                let dnrCount = req.payload["dnrRuleCount"]?.intValue ?? 0
                let incognitoAllowed = req.payload["incognitoAllowed"]?.boolValue ?? false
                let digest = req.payload["policyDigest"]?.stringValue ?? ""
                let hbResp = try await callDaemon(
                    .reportExtensionHeartbeat(
                        extensionID: extID,
                        extensionVersion: extVer,
                        dnrRuleCount: dnrCount,
                        incognitoAllowed: incognitoAllowed,
                        policyDigest: digest
                    )
                )
                if case let .error(msg) = hbResp, msg.localizedCaseInsensitiveContains("unauthorized ipc client") {
                    return Self.errorJSON(id: req.id, ts: nowMs, errorCode: "ERR_UNAUTHORIZED_HOST", error: msg)
                }
                let rev: Int
                if case let .extensionHeartbeatAck(_, policyRevision) = hbResp {
                    rev = policyRevision
                } else {
                    rev = 1
                }
                return Self.okJSON(
                    id: req.id,
                    op: "heartbeat.ack",
                    ts: nowMs,
                    result: [
                        "heartbeatAck": true,
                        "tamperStatus": "ok",
                        "policyRevision": rev,
                    ]
                )

            case "selectors.add":
                let host = req.payload["host"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let selector = req.payload["selector"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                guard !host.isEmpty, !selector.isEmpty else {
                    return Self.errorJSON(
                        id: req.id,
                        ts: nowMs,
                        errorCode: "ERR_INVALID_PAYLOAD",
                        error: "selectors.add requires non-empty host and selector."
                    )
                }
                let resp = try await callDaemon(.addExtensionCosmeticSelector(host: host, selector: selector))
                if case let .error(msg) = resp {
                    return Self.errorJSON(id: req.id, ts: nowMs, errorCode: "ERR_INVALID_PAYLOAD", error: msg)
                }
                return Self.okJSON(
                    id: req.id,
                    op: "selectors.added",
                    ts: nowMs,
                    result: ["saved": true, "host": host, "selector": selector]
                )

            case "rules.sync":
                return Self.okJSON(
                    id: req.id,
                    op: "rules.synced",
                    ts: nowMs,
                    result: ["accepted": true]
                )

            case "brain.borderline_allow":
                let rawURL = req.payload["url"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let source = req.payload["source"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "speed_bump"
                let rawTTL = req.payload["ttlSec"]?.intValue ?? 600
                guard let comps = URLComponents(string: rawURL),
                      let scheme = comps.scheme?.lowercased(),
                      (scheme == "http" || scheme == "https"),
                      let host = comps.host, !host.isEmpty
                else {
                    return Self.errorJSON(
                        id: req.id,
                        ts: nowMs,
                        errorCode: "ERR_INVALID_PAYLOAD",
                        error: "brain.borderline_allow requires a valid http/https URL."
                    )
                }
                let allowedSource = (source == "tier2_ai" || source == "speed_bump") ? source : "speed_bump"
                let clampedTTL = max(30, min(600, rawTTL))
                _ = try await callDaemon(
                    .recordExtensionBorderlineAllow(
                        url: rawURL,
                        source: allowedSource,
                        ttlSeconds: clampedTTL
                    )
                )
                return Self.okJSON(
                    id: req.id,
                    op: "brain.borderline_allow.ack",
                    ts: nowMs,
                    result: ["accepted": true]
                )

            case "events.report":
                let rawReason = req.payload["reason"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                guard !rawReason.isEmpty else {
                    return Self.errorJSON(
                        id: req.id,
                        ts: nowMs,
                        errorCode: "ERR_INVALID_PAYLOAD",
                        error: "events.report requires a non-empty reason."
                    )
                }
                let reason = String(rawReason.prefix(240))
                let rawAction = req.payload["action"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "keyword-redirect"
                let action = String((rawAction.isEmpty ? "keyword-redirect" : rawAction).prefix(64))
                let rawURL = req.payload["url"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let safeURL: String
                if rawURL.isEmpty {
                    safeURL = ""
                } else if let comps = URLComponents(string: rawURL),
                          let scheme = comps.scheme?.lowercased(),
                          (scheme == "http" || scheme == "https")
                {
                    safeURL = String(rawURL.prefix(512))
                } else {
                    safeURL = ""
                }
                let layer = req.payload["layer"]?.stringValue.map { String($0.prefix(64)) }
                let matched = req.payload["matched"]?.stringValue.map { String($0.prefix(120)) }
                let mlProb: Double?
                if case let .double(d) = req.payload["mlProbability"], d.isFinite {
                    mlProb = max(0.0, min(1.0, d))
                } else if case let .int(i) = req.payload["mlProbability"] {
                    mlProb = max(0.0, min(1.0, Double(i)))
                } else {
                    mlProb = nil
                }
                let signals: [String]
                if case let .array(items) = req.payload["signals"] {
                    signals = items.compactMap(\.stringValue).prefix(6).map { String($0.prefix(80)) }
                } else {
                    signals = []
                }
                _ = try await callDaemon(
                    .reportExtensionBlockEvent(
                        action: action,
                        reason: reason,
                        url: safeURL,
                        layer: layer,
                        matched: matched,
                        mlProbability: mlProb,
                        signals: signals
                    )
                )
                return Self.okJSON(
                    id: req.id,
                    op: "events.reported",
                    ts: nowMs,
                    result: ["recorded": true]
                )

            case "rules.pull":
                let resolved: (RemoteBlocklistBundle, DaemonSnapshot)?
                if case let .remoteBlocklistBundle(bundle, snap) = try await callDaemon(.getRemoteBlocklistBundle) {
                    resolved = (bundle, snap)
                } else if case let .snapshot(snap) = try await callDaemon(.getSnapshot) {
                    resolved = (.empty, snap)
                } else {
                    resolved = nil
                }
                if let (bundle, snap) = resolved {
                    let frameBudget = NativeMessagingFraming.maxFrameBytes - 4096
                    let caps: [(domains: Int, keywords: Int)] = [
                        (4000, 4000),
                        (2500, 2500),
                        (1500, 1500),
                        (800, 1000),
                    ]
                    var bestData: Data?
                    for cap in caps {
                        let policy = CompanionManagedPolicyBuilder.build(
                            for: snap.configuration,
                            remoteBundle: bundle,
                            maxBlockedDomains: cap.domains,
                            maxKeywords: cap.keywords
                        )
                        let blockedCount = (policy["blockedDomains"] as? [String])?.count ?? 0
                        let keywordCount = (policy["fleeKeywords"] as? [String])?.count ?? 0
                        let encoded = Self.okJSON(
                            id: req.id,
                            op: "rules.pulled",
                            ts: nowMs,
                            result: [
                                "hostVersion": snap.daemonVersion,
                                "blockedDomainCount": blockedCount,
                                "blockedKeywordCount": keywordCount,
                                "policy": policy,
                            ]
                        )
                        bestData = encoded
                        if encoded.count <= frameBudget {
                            break
                        }
                    }
                    return bestData ?? Self.errorJSON(id: req.id, ts: nowMs, errorCode: "ERR_INTERNAL", error: "Failed to encode policy.")
                }
                return Self.errorJSON(id: req.id, ts: nowMs, errorCode: "ERR_INTERNAL", error: "Failed to read daemon snapshot.")

            default:
                return Self.errorJSON(
                    id: req.id,
                    ts: nowMs,
                    errorCode: "ERR_UNKNOWN_OP",
                    error: "Unknown native messaging op: \(req.op)"
                )
            }
        } catch {
            return Self.errorJSON(
                id: req.id,
                ts: nowMs,
                errorCode: "ERR_INTERNAL",
                error: error.localizedDescription
            )
        }
    }

    private static func okJSON(id: String, op: String, ts: Int64, result: [String: Any]) -> Data {
        let dict: [String: Any] = [
            "v": 1,
            "id": id,
            "op": op,
            "ok": true,
            "ts": ts,
            "result": result,
        ]
        return (try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys])) ?? Data("{}".utf8)
    }

    private static func errorJSON(id: String, ts: Int64, errorCode: String, error: String) -> Data {
        let dict: [String: Any] = [
            "v": 1,
            "id": id,
            "ok": false,
            "ts": ts,
            "errorCode": errorCode,
            "error": error,
        ]
        return (try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys])) ?? Data("{}".utf8)
    }
}

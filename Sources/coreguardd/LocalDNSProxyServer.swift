import CorePolicy
import Darwin
import Foundation
import Network
import OSLog
import os

public protocol UpstreamDoHTransport: Sendable {
    func query(wireQuery: Data, providerURL: String, serverAddresses: [String]) async -> Data?
}

/// Direct-IP TLS DoH transport over Apple `Network.framework` (`NWConnection`) that connects
/// directly to pinned `serverAddresses` (IPv4 first, then IPv6) with TLS SNI set to `providerURL.host`,
/// eliminating recursive OS DNS bootstrap loops when OS DNS points at `127.0.0.1`.
public final class DirectIPDoHTransport: UpstreamDoHTransport, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "doh-transport")
    private let preferredIPBox = OSAllocatedUnfairLock<[String: String]>(initialState: [:])
    private let connectQueue = DispatchQueue(label: "com.blockerlab.coreguard.doh.connect", qos: .userInitiated, attributes: .concurrent)

    public init() {}

    public func query(wireQuery: Data, providerURL: String, serverAddresses: [String]) async -> Data? {
        guard let url = URL(string: providerURL),
              url.scheme?.lowercased() == "https",
              let host = url.host,
              !host.isEmpty
        else {
            return nil
        }

        let portNum = UInt16(url.port ?? 443)
        let pathAndQuery: String = {
            let p = url.path.isEmpty ? "/dns-query" : url.path
            if let q = url.query, !q.isEmpty {
                return "\(p)?\(q)"
            }
            return p
        }()

        let cleanedIPs = serverAddresses
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !cleanedIPs.isEmpty else { return nil }

        let v4 = cleanedIPs.filter { !$0.contains(":") }
        let v6 = cleanedIPs.filter { $0.contains(":") }
        var candidates = v4 + v6
        if let preferred = preferredIPBox.withLock({ $0[providerURL] }),
           let idx = candidates.firstIndex(of: preferred), idx > 0
        {
            candidates.swapAt(0, idx)
        }

        let httpRequest = buildHttpPostRequest(host: host, path: pathAndQuery, wireQuery: wireQuery)
        for candidateIP in candidates {
            if let response = await sendSingleDirectRequest(
                ip: candidateIP,
                port: portNum,
                tlsServerName: host,
                httpRequestData: httpRequest
            ) {
                preferredIPBox.withLock { $0[providerURL] = candidateIP }
                return response
            }
        }
        return nil
    }

    private func buildHttpPostRequest(host: String, path: String, wireQuery: Data) -> Data {
        let header = "POST \(path) HTTP/1.1\r\n"
            + "Host: \(host)\r\n"
            + "User-Agent: CoreGuard-macOS/1.2\r\n"
            + "Accept: application/dns-message\r\n"
            + "Content-Type: application/dns-message\r\n"
            + "Content-Length: \(wireQuery.count)\r\n"
            + "Connection: close\r\n\r\n"
        var payload = Data(header.utf8)
        payload.append(wireQuery)
        return payload
    }

    private func sendSingleDirectRequest(
        ip: String,
        port: UInt16,
        tlsServerName: String,
        httpRequestData: Data
    ) async -> Data? {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(ip), port: nwPort)

        let tlsOptions = NWProtocolTLS.Options()
        tlsServerName.withCString { cstr in
            sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, cstr)
        }
        let params = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
        let connection = NWConnection(to: endpoint, using: params)

        return await withTaskGroup(of: Data?.self) { group in
            group.addTask {
                await withCheckedContinuation { continuation in
                    let finished = OSAllocatedUnfairLock(initialState: false)
                    @Sendable func finish(_ result: Data?) {
                        let shouldResume = finished.withLock { already -> Bool in
                            if already { return false }
                            already = true
                            return true
                        }
                        if shouldResume {
                            connection.cancel()
                            continuation.resume(returning: result)
                        }
                    }

                    let responseBufferLock = OSAllocatedUnfairLock(initialState: Data())
                    @Sendable func readNextChunk() {
                        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_535) { data, _, isComplete, error in
                            let snapshot: (tooLarge: Bool, body: Data?) = responseBufferLock.withLock { buf in
                                if let data, !data.isEmpty {
                                    buf.append(data)
                                }
                                if buf.count > 131_072 {
                                    return (true, nil)
                                }
                                return (false, Self.tryExtractCompleteHttpDnsBody(buf, streamEnded: isComplete || error != nil))
                            }
                            if snapshot.tooLarge {
                                finish(nil)
                                return
                            }
                            if let body = snapshot.body {
                                finish(body)
                                return
                            }
                            if isComplete || error != nil {
                                finish(nil)
                                return
                            }
                            readNextChunk()
                        }
                    }

                    connection.stateUpdateHandler = { state in
                        switch state {
                        case .ready:
                            connection.send(content: httpRequestData, completion: .contentProcessed { sendErr in
                                if sendErr != nil {
                                    finish(nil)
                                } else {
                                    readNextChunk()
                                }
                            })
                        case .failed, .cancelled:
                            finish(nil)
                        default:
                            break
                        }
                    }
                    connection.start(queue: self.connectQueue)
                }
            }

            group.addTask {
                try? await Task.sleep(for: .seconds(5))
                connection.cancel()
                return nil
            }

            let first = await group.next() ?? nil
            group.cancelAll()
            return first
        }
    }

    static func tryExtractCompleteHttpDnsBody(_ raw: Data, streamEnded: Bool) -> Data? {
        guard let sepRange = raw.range(of: Data("\r\n\r\n".utf8)) else {
            return nil
        }
        let headerData = raw[..<sepRange.lowerBound]
        guard let headerText = String(data: headerData, encoding: .utf8) ?? String(data: headerData, encoding: .ascii) else {
            return nil
        }
        let lines = headerText.components(separatedBy: "\r\n")
        guard let statusLine = lines.first,
              statusLine.contains(" 200 ") || statusLine.hasSuffix(" 200")
        else {
            return nil
        }

        var contentLength: Int?
        var isChunked = false
        for line in lines.dropFirst() {
            let lower = line.lowercased()
            if lower.hasPrefix("content-length:"),
               let num = Int(line.split(separator: ":", maxSplits: 1).last?.trimmingCharacters(in: .whitespaces) ?? "")
            {
                contentLength = num
            } else if lower.hasPrefix("transfer-encoding:") && lower.contains("chunked") {
                isChunked = true
            }
        }

        let bodyStart = sepRange.upperBound
        let bodySlice = raw[bodyStart...]
        if isChunked {
            return decodeChunkedBody(Data(bodySlice))
        }
        if let contentLength {
            guard contentLength > 0, contentLength <= 65_535 else { return nil }
            guard bodySlice.count >= contentLength else { return nil }
            return Data(bodySlice.prefix(contentLength))
        }
        if streamEnded && !bodySlice.isEmpty && bodySlice.count <= 65_535 {
            return Data(bodySlice)
        }
        return nil
    }

    private static func decodeChunkedBody(_ data: Data) -> Data? {
        var result = Data()
        var cursor = data.startIndex
        let crlf = Data("\r\n".utf8)
        while cursor < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: cursor..<data.endIndex) else {
                return nil
            }
            guard let sizeLine = String(data: data[cursor..<lineEnd.lowerBound], encoding: .ascii)?
                .split(separator: ";").first?.trimmingCharacters(in: .whitespaces),
                let chunkSize = Int(sizeLine, radix: 16)
            else {
                return nil
            }
            if chunkSize == 0 {
                return result.isEmpty ? nil : result
            }
            let chunkStart = lineEnd.upperBound
            let chunkEnd = chunkStart + chunkSize
            guard chunkEnd + 2 <= data.endIndex, result.count + chunkSize <= 65_535 else {
                return nil
            }
            result.append(data[chunkStart..<chunkEnd])
            cursor = chunkEnd + 2
        }
        return nil
    }
}

/// Track B pure-SwiftPM local filtering DNS/DoH proxy (`127.0.0.1:53` & `[::1]:53` UDP + TCP).
/// Enforces blocklists, `AllowlistOnly` domain matching + CNAME chasing, `HTTPS`/`SVCB` stripping,
/// SafeSearch/YouTube CNAME rewriting, canary DoH blocking, and dynamic PF allowlist IP updates.
public final class LocalDNSProxyServer: @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "local-dns")
    private static let maxCachedResponses = 4096
    private static let maxDispatchedAllowlistIPs = 4096
    private static let safeSearchCacheTTL: TimeInterval = 300

    private struct CacheKey: Hashable, Sendable {
        let qname: String
        let qtype: UInt16
        let qclass: UInt16
        let providerURL: String
    }

    private struct CachedDNSResponse {
        let wirePacket: Data
        let storedAt: Date
        let expiresAt: Date
        let staleUntil: Date
        let originalTTL: UInt32
        var lastAccessSeq: UInt64
    }

    private struct SafeSearchIPCacheEntry {
        let ipv4s: [String]
        let ipv6s: [String]
        let expiresAt: Date
    }

    private struct ActiveState {
        var filterEngine: DNSFilterEngine
        var lastConfiguration: PolicyConfiguration = .default
        var lastRemoteBundle: RemoteBlocklistBundle = .empty
        var lastDynamicDoHBypassDomains: Set<String> = []
        var lastExtraBlockedDomains: Set<String> = []
        var lastCaptiveGrace: Bool = false
        var lastScheduleBlackout: Bool = false
        var providerURL: String
        var providerAddresses: [String]
        var youtubeMode: YouTubeRestrictionMode
        var provider: DNSProvider
        var onAllowlistIPsResolved: (@Sendable ([String]) -> Void)?
        var responseCache: [CacheKey: CachedDNSResponse] = [:]
        var safeSearchIPCache: [String: SafeSearchIPCacheEntry] = [:]
        var dispatchedAllowlistIPs: Set<String> = []
        var inFlightRefreshes: Set<CacheKey> = []
        var cacheAccessSeq: UInt64 = 0
        var policyGeneration: Int = 0
    }

    private let requestedPort: UInt16
    private let transport: any UpstreamDoHTransport
    private let staleGraceSeconds: TimeInterval
    private let staleResponseTTL: UInt32
    private let staleUpstreamTimeoutSeconds: TimeInterval
    private let optimisticRefreshFraction: Double
    private let nowProvider: @Sendable () -> Date
    private let stateLock = OSAllocatedUnfairLock<ActiveState>(
        initialState: ActiveState(
            filterEngine: DNSFilterEngine(configuration: .default),
            providerURL: DNSProvider.cleanBrowsingFamily.serverURL,
            providerAddresses: DNSProvider.cleanBrowsingFamily.serverAddresses,
            youtubeMode: .moderate,
            provider: .cleanBrowsingFamily
        )
    )
    private let socketLock = NSLock()
    private var udpV4FD: Int32 = -1
    private var tcpV4FD: Int32 = -1
    private var udpV6FD: Int32 = -1
    private var tcpV6FD: Int32 = -1
    private var running = false
    private var actualBoundPort: UInt16 = 0
    private var actualBoundV6 = false
    private let acceptQueue = DispatchQueue(label: "com.blockerlab.coreguard.dns.accept", qos: .userInitiated, attributes: .concurrent)

    public init(
        port: UInt16 = 53,
        transport: any UpstreamDoHTransport = DirectIPDoHTransport(),
        staleGraceSeconds: TimeInterval = 24 * 3600,
        staleResponseTTL: UInt32 = 30,
        staleUpstreamTimeoutSeconds: TimeInterval = 1.5,
        optimisticRefreshFraction: Double = 0.15,
        nowProvider: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.requestedPort = port
        self.transport = transport
        self.staleGraceSeconds = max(0, staleGraceSeconds)
        self.staleResponseTTL = max(1, staleResponseTTL)
        self.staleUpstreamTimeoutSeconds = max(0.05, staleUpstreamTimeoutSeconds)
        self.optimisticRefreshFraction = min(0.5, max(0.0, optimisticRefreshFraction))
        self.nowProvider = nowProvider
    }

    public var isRunning: Bool {
        socketLock.lock()
        defer { socketLock.unlock() }
        return running
    }

    public var boundPort: UInt16 {
        socketLock.lock()
        defer { socketLock.unlock() }
        return actualBoundPort
    }

    public var hasIPv6Listener: Bool {
        socketLock.lock()
        defer { socketLock.unlock() }
        return actualBoundV6
    }

    public func updatePolicy(
        configuration: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        dynamicDoHBypassDomains: Set<String> = [],
        extraBlockedDomains: Set<String>? = nil,
        captivePortalGraceActive: Bool = false,
        scheduleActiveBlackout: Bool = false,
        onAllowlistIPsResolved: (@Sendable ([String]) -> Void)? = nil
    ) {
        let resolvedExtraBlocked: Set<String> = extraBlockedDomains.map {
            Set($0.map(DNSFilterEngine.normalizeHost).filter { !$0.isEmpty && $0 != "*" })
        } ?? stateLock.withLock { $0.lastExtraBlockedDomains }

        let unchanged = stateLock.withLock { st -> Bool in
            guard st.policyGeneration > 0,
                  st.lastConfiguration == configuration,
                  st.lastRemoteBundle == remoteBundle,
                  st.lastDynamicDoHBypassDomains == dynamicDoHBypassDomains,
                  st.lastExtraBlockedDomains == resolvedExtraBlocked,
                  st.lastCaptiveGrace == captivePortalGraceActive,
                  st.lastScheduleBlackout == scheduleActiveBlackout
            else {
                return false
            }
            if let cb = onAllowlistIPsResolved {
                st.onAllowlistIPsResolved = cb
            }
            return true
        }
        if unchanged {
            return
        }

        let engine = DNSFilterEngine(
            configuration: configuration,
            remoteBundle: remoteBundle,
            dynamicDoHBypassDomains: dynamicDoHBypassDomains,
            extraBlockedDomains: resolvedExtraBlocked,
            captivePortalGraceActive: captivePortalGraceActive,
            scheduleActiveBlackout: scheduleActiveBlackout
        )
        stateLock.withLock { st in
            st.filterEngine = engine
            st.lastConfiguration = configuration
            st.lastRemoteBundle = remoteBundle
            st.lastDynamicDoHBypassDomains = dynamicDoHBypassDomains
            st.lastExtraBlockedDomains = resolvedExtraBlocked
            st.lastCaptiveGrace = captivePortalGraceActive
            st.lastScheduleBlackout = scheduleActiveBlackout
            st.provider = configuration.dns.provider
            st.providerURL = configuration.dns.provider.serverURL
            st.providerAddresses = configuration.dns.provider.serverAddresses
            st.youtubeMode = configuration.browserHardening.youtubeMode
            st.onAllowlistIPsResolved = onAllowlistIPsResolved
            st.responseCache.removeAll()
            st.dispatchedAllowlistIPs.removeAll()
            st.inFlightRefreshes.removeAll()
            st.policyGeneration += 1
        }
    }

    /// Fast in-memory update for dynamically exhausted rolling-budget Block Set domains.
    public func updateDynamicBlockedDomains(_ domains: Set<String>) {
        let normalized = Set(domains.map(DNSFilterEngine.normalizeHost).filter { !$0.isEmpty && $0 != "*" })
        stateLock.withLock { st in
            guard st.lastExtraBlockedDomains != normalized else { return }
            st.lastExtraBlockedDomains = normalized
            st.filterEngine = DNSFilterEngine(
                configuration: st.lastConfiguration,
                remoteBundle: st.lastRemoteBundle,
                dynamicDoHBypassDomains: st.lastDynamicDoHBypassDomains,
                extraBlockedDomains: normalized,
                captivePortalGraceActive: st.lastCaptiveGrace,
                scheduleActiveBlackout: st.lastScheduleBlackout
            )
            st.responseCache.removeAll()
            st.inFlightRefreshes.removeAll()
            st.policyGeneration += 1
        }
    }

    public func start() throws {
        socketLock.lock()
        defer { socketLock.unlock() }
        if running { return }

        let (u4, port4) = try bindLoopbackIPv4UDP(port: requestedPort)
        let t4: Int32
        do {
            t4 = try bindLoopbackIPv4TCP(port: port4)
        } catch {
            Darwin.close(u4)
            throw error
        }

        // Best-effort IPv6 loopback listener (gracefully tolerated if host disables ::1 or ephemeral port collision occurs).
        let u6 = try? bindLoopbackIPv6UDP(port: port4)
        let t6 = try? bindLoopbackIPv6TCP(port: port4)

        udpV4FD = u4
        tcpV4FD = t4
        udpV6FD = u6 ?? -1
        tcpV6FD = t6 ?? -1
        actualBoundPort = port4
        actualBoundV6 = (u6 != nil)
        running = true

        acceptQueue.async { [weak self] in self?.runUDPLoop(fd: u4, isIPv6: false) }
        acceptQueue.async { [weak self] in self?.runTCPLoop(fd: t4) }
        if let u6 {
            acceptQueue.async { [weak self] in self?.runUDPLoop(fd: u6, isIPv6: true) }
        }
        if let t6 {
            acceptQueue.async { [weak self] in self?.runTCPLoop(fd: t6) }
        }
    }

    public func stop() {
        socketLock.lock()
        let wasRunning = running
        running = false
        let fds = [udpV4FD, tcpV4FD, udpV6FD, tcpV6FD].filter { $0 >= 0 }
        udpV4FD = -1
        tcpV4FD = -1
        udpV6FD = -1
        tcpV6FD = -1
        actualBoundPort = 0
        actualBoundV6 = false
        socketLock.unlock()

        if wasRunning {
            for fd in fds {
                _ = Darwin.shutdown(fd, SHUT_RDWR)
                Darwin.close(fd)
            }
        }
    }

    /// Evaluates and synthesizes a complete DNS response for `rawQuery` (used by UDP/TCP listeners and unit tests).
    public func handleWireQuery(_ rawQuery: Data, isUDP: Bool) async -> Data? {
        guard let query = DNSWireCodec.parseQuery(rawQuery) else {
            return DNSWireCodec.buildFormErrResponse(from: rawQuery)
        }

        let snapshot = stateLock.withLock { st in
            (
                engine: st.filterEngine,
                provider: st.provider,
                providerURL: st.providerURL,
                providerAddresses: st.providerAddresses,
                youtubeMode: st.youtubeMode,
                onAllowlistIPsResolved: st.onAllowlistIPsResolved,
                generation: st.policyGeneration
            )
        }

        let decision = snapshot.engine.evaluate(qname: query.qname, qtype: query.qtype)
        let response: Data
        switch decision.kind {
        case .blockSinkhole:
            response = DNSWireCodec.buildBlockedResponse(for: query, useNXDomain: true)

        case .returnNodata:
            response = DNSWireCodec.buildEmptyResponse(for: query, rcode: DNSResponseCode.noError)

        case .rewriteSafeSearchCname:
            let target = decision.cnameTarget ?? SafeSearchDNSCatalog.googleTarget
            let useModerateOverride = target == SafeSearchDNSCatalog.youtubeModerateTarget
                ? SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: snapshot.provider)
                : nil
            response = await resolveAndSynthesizeSafeSearch(
                query: query,
                cnameTarget: target,
                providerURL: useModerateOverride?.url ?? snapshot.providerURL,
                providerAddresses: useModerateOverride?.addresses ?? snapshot.providerAddresses
            )

        case .forwardUpstream:
            let (upstreamURL, upstreamAddresses) = resolveUpstreamRoute(
                qname: query.qname,
                provider: snapshot.provider,
                defaultURL: snapshot.providerURL,
                defaultAddresses: snapshot.providerAddresses,
                youtubeMode: snapshot.youtubeMode
            )
            if let forwarded = await forwardWithCache(
                rawQuery: rawQuery,
                query: query,
                upstreamURL: upstreamURL,
                upstreamAddresses: upstreamAddresses,
                policyGeneration: snapshot.generation
            ) {
                let cnames = DNSWireCodec.extractCnameTargets(forwarded)
                var cnameBlocked = false
                for cname in cnames {
                    if snapshot.engine.evaluateCnameTarget(cname).kind == .blockSinkhole {
                        cnameBlocked = true
                        break
                    }
                }
                if cnameBlocked {
                    response = DNSWireCodec.buildBlockedResponse(for: query, useNXDomain: true)
                    let cacheKey = CacheKey(
                        qname: query.qname,
                        qtype: query.qtype,
                        qclass: query.qclass,
                        providerURL: upstreamURL
                    )
                    storeCachedResponse(response, key: cacheKey, policyGeneration: snapshot.generation, now: nowProvider(), allowBlockedNXDomain: true)
                } else {
                    if snapshot.engine.firewallMode == .allowlistOnly && snapshot.engine.isExplicitlyAllowed(query.qname) {
                        let ips = DNSWireCodec.extractAnswerIPAddresses(forwarded)
                        let allResolved = ips.ipv4s + ips.ipv6s
                        if !allResolved.isEmpty {
                            let newlyObserved = stateLock.withLock { st -> [String] in
                                guard st.policyGeneration == snapshot.generation else { return [] }
                                if st.dispatchedAllowlistIPs.count >= Self.maxDispatchedAllowlistIPs {
                                    st.dispatchedAllowlistIPs.removeAll()
                                }
                                var fresh: [String] = []
                                for ip in allResolved where st.dispatchedAllowlistIPs.insert(ip).inserted {
                                    fresh.append(ip)
                                }
                                return fresh
                            }
                            if !newlyObserved.isEmpty {
                                snapshot.onAllowlistIPsResolved?(newlyObserved)
                            }
                        }
                    }
                    response = forwarded
                }
            } else {
                response = DNSWireCodec.buildEmptyResponse(for: query, rcode: DNSResponseCode.servFail)
            }
        }

        if isUDP && response.count > Int(query.ednsMaxUdpPayload) {
            return DNSWireCodec.buildTruncatedResponse(for: query)
        }
        return response
    }

    private func resolveUpstreamRoute(
        qname: String,
        provider: DNSProvider,
        defaultURL: String,
        defaultAddresses: [String],
        youtubeMode: YouTubeRestrictionMode
    ) -> (url: String, addresses: [String]) {
        if youtubeMode == .unrestricted && SafeSearchDNSCatalog.isYouTubeDomain(qname),
           let override = SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: provider)
        {
            return override
        }
        if SafeSearchDNSCatalog.isRedditDomain(qname),
           let override = SafeSearchDNSCatalog.allowedMixedSiteUpstreamOverride(for: provider)
        {
            return override
        }
        return (defaultURL, defaultAddresses)
    }

    private func resolveAndSynthesizeSafeSearch(
        query: DNSQueryInfo,
        cnameTarget: String,
        providerURL: String,
        providerAddresses: [String]
    ) async -> Data {
        let now = Date()
        let cachedTarget = stateLock.withLock { st -> (ipv4s: [String], ipv6s: [String])? in
            guard let entry = st.safeSearchIPCache[cnameTarget], entry.expiresAt > now else {
                st.safeSearchIPCache.removeValue(forKey: cnameTarget)
                return nil
            }
            return (entry.ipv4s, entry.ipv6s)
        }

        let resolved: (ipv4s: [String], ipv6s: [String])
        if let cachedTarget {
            resolved = cachedTarget
        } else {
            var ipv4s: [String] = []
            var ipv6s: [String] = []
            if let q4 = buildSyntheticQuery(qname: cnameTarget, qtype: DNSRecordType.a),
               let r4 = await transport.query(wireQuery: q4, providerURL: providerURL, serverAddresses: providerAddresses)
            {
                ipv4s = DNSWireCodec.extractAnswerIPAddresses(r4).ipv4s
            }
            if let q6 = buildSyntheticQuery(qname: cnameTarget, qtype: DNSRecordType.aaaa),
               let r6 = await transport.query(wireQuery: q6, providerURL: providerURL, serverAddresses: providerAddresses)
            {
                ipv6s = DNSWireCodec.extractAnswerIPAddresses(r6).ipv6s
            }
            let cachedIPv4s = ipv4s
            let cachedIPv6s = ipv6s
            if !cachedIPv4s.isEmpty || !cachedIPv6s.isEmpty {
                stateLock.withLock { st in
                    st.safeSearchIPCache[cnameTarget] = SafeSearchIPCacheEntry(
                        ipv4s: cachedIPv4s,
                        ipv6s: cachedIPv6s,
                        expiresAt: now.addingTimeInterval(Self.safeSearchCacheTTL)
                    )
                }
            }
            resolved = (cachedIPv4s, cachedIPv6s)
        }

        if query.qtype == DNSRecordType.aaaa && resolved.ipv6s.isEmpty {
            return DNSWireCodec.buildEmptyResponse(for: query, rcode: DNSResponseCode.noError)
        }
        return DNSWireCodec.buildCnameAndAddressResponse(
            for: query,
            cnameTarget: cnameTarget,
            ipv4s: resolved.ipv4s,
            ipv6s: resolved.ipv6s,
            ttl: 300
        )
    }

    private func buildSyntheticQuery(qname: String, qtype: UInt16) -> Data? {
        var packet = Data([
            0x00, 0x01, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ])
        for label in qname.split(separator: ".", omittingEmptySubsequences: true) {
            let utf8 = Array(label.utf8)
            guard !utf8.isEmpty, utf8.count <= 63 else { return nil }
            packet.append(UInt8(utf8.count))
            packet.append(contentsOf: utf8)
        }
        packet.append(0)
        packet.append(UInt8((qtype >> 8) & 0xFF))
        packet.append(UInt8(qtype & 0xFF))
        packet.append(0x00)
        packet.append(0x01)
        return packet
    }

    private func storeCachedResponse(
        _ normalizedResp: Data,
        key: CacheKey,
        policyGeneration: Int,
        now: Date,
        allowBlockedNXDomain: Bool = false
    ) {
        let bytes = [UInt8](normalizedResp)
        guard bytes.count >= DNSWireCodec.headerSize else { return }
        let tc = (bytes[2] & 0x02) != 0
        let rcode = bytes[3] & 0x0F
        let isAllowedBlockedNXDomain = allowBlockedNXDomain && rcode == DNSResponseCode.nxDomain
        guard !tc && (rcode == DNSResponseCode.noError || isAllowedBlockedNXDomain) else { return }

        let ttl: UInt32 = isAllowedBlockedNXDomain ? 60 : DNSWireCodec.extractMinimumAnswerTTL(normalizedResp)
        let expiresAt = now.addingTimeInterval(TimeInterval(ttl))
        let staleUntil = expiresAt.addingTimeInterval(staleGraceSeconds)
        stateLock.withLock { st in
            guard st.policyGeneration == policyGeneration else { return }
            if st.responseCache.count >= Self.maxCachedResponses {
                st.responseCache = st.responseCache.filter { now < $0.value.staleUntil }
                if st.responseCache.count >= Self.maxCachedResponses {
                    let dropCount = max(1, st.responseCache.count / 10)
                    let oldestKeys = st.responseCache
                        .sorted { $0.value.lastAccessSeq < $1.value.lastAccessSeq }
                        .prefix(dropCount)
                        .map(\.key)
                    for oldKey in oldestKeys {
                        st.responseCache.removeValue(forKey: oldKey)
                    }
                }
            }
            st.cacheAccessSeq &+= 1
            st.responseCache[key] = CachedDNSResponse(
                wirePacket: normalizedResp,
                storedAt: now,
                expiresAt: expiresAt,
                staleUntil: staleUntil,
                originalTTL: ttl,
                lastAccessSeq: st.cacheAccessSeq
            )
        }
    }

    private func scheduleBackgroundRefresh(
        rawQuery: Data,
        txID: UInt16,
        key: CacheKey,
        upstreamURL: String,
        upstreamAddresses: [String],
        policyGeneration: Int
    ) {
        let shouldLaunch = stateLock.withLock { st -> Bool in
            guard st.policyGeneration == policyGeneration else { return false }
            return st.inFlightRefreshes.insert(key).inserted
        }
        guard shouldLaunch else { return }

        let transport = self.transport
        let nowProvider = self.nowProvider
        Task.detached(priority: .utility) { [weak self] in
            defer {
                _ = self?.stateLock.withLock { st in
                    st.inFlightRefreshes.remove(key)
                }
            }
            guard let upstreamResp = await transport.query(
                wireQuery: rawQuery,
                providerURL: upstreamURL,
                serverAddresses: upstreamAddresses
            ) else {
                return
            }
            let normalized = DNSWireCodec.rewriteTransactionID(upstreamResp, to: txID)
            self?.storeCachedResponse(
                normalized,
                key: key,
                policyGeneration: policyGeneration,
                now: nowProvider()
            )
        }
    }

    private func queryUpstreamWithTimeout(
        rawQuery: Data,
        upstreamURL: String,
        upstreamAddresses: [String],
        timeoutSeconds: TimeInterval
    ) async -> Data? {
        let transport = self.transport
        let timeoutNanos = UInt64(max(0.05, timeoutSeconds) * 1_000_000_000)
        return await withTaskGroup(of: Data?.self) { group in
            group.addTask {
                await transport.query(
                    wireQuery: rawQuery,
                    providerURL: upstreamURL,
                    serverAddresses: upstreamAddresses
                )
            }
            group.addTask {
                try? await Task.sleep(nanoseconds: timeoutNanos)
                return nil
            }
            let first = await group.next() ?? nil
            group.cancelAll()
            return first
        }
    }

    private func forwardWithCache(
        rawQuery: Data,
        query: DNSQueryInfo,
        upstreamURL: String,
        upstreamAddresses: [String],
        policyGeneration: Int
    ) async -> Data? {
        let now = nowProvider()
        let key = CacheKey(
            qname: DNSFilterEngine.normalizeHost(query.qname),
            qtype: query.qtype,
            qclass: query.qclass,
            providerURL: upstreamURL
        )

        enum CacheLookup {
            case fresh(CachedDNSResponse, needsRefresh: Bool)
            case stale(CachedDNSResponse)
            case miss
        }

        let lookup = stateLock.withLock { st -> CacheLookup in
            guard st.policyGeneration == policyGeneration,
                  var entry = st.responseCache[key]
            else {
                return .miss
            }
            if now < entry.expiresAt {
                st.cacheAccessSeq &+= 1
                entry.lastAccessSeq = st.cacheAccessSeq
                st.responseCache[key] = entry
                let remaining = entry.expiresAt.timeIntervalSince(now)
                let threshold = max(5.0, Double(entry.originalTTL) * optimisticRefreshFraction)
                return .fresh(entry, needsRefresh: remaining <= threshold)
            }
            if now < entry.staleUntil {
                st.cacheAccessSeq &+= 1
                entry.lastAccessSeq = st.cacheAccessSeq
                st.responseCache[key] = entry
                return .stale(entry)
            }
            st.responseCache.removeValue(forKey: key)
            return .miss
        }

        switch lookup {
        case let .fresh(entry, needsRefresh):
            if needsRefresh {
                scheduleBackgroundRefresh(
                    rawQuery: rawQuery,
                    txID: query.transactionID,
                    key: key,
                    upstreamURL: upstreamURL,
                    upstreamAddresses: upstreamAddresses,
                    policyGeneration: policyGeneration
                )
            }
            let elapsed = UInt32(max(0, floor(now.timeIntervalSince(entry.storedAt))))
            return DNSWireCodec.rewriteTransactionIDAndTTLs(
                entry.wirePacket,
                transactionID: query.transactionID,
                ttlDecrement: elapsed
            )

        case let .stale(entry):
            if let upstreamResp = await queryUpstreamWithTimeout(
                rawQuery: rawQuery,
                upstreamURL: upstreamURL,
                upstreamAddresses: upstreamAddresses,
                timeoutSeconds: staleUpstreamTimeoutSeconds
            ) {
                let normalizedResp = DNSWireCodec.rewriteTransactionID(upstreamResp, to: query.transactionID)
                storeCachedResponse(normalizedResp, key: key, policyGeneration: policyGeneration, now: nowProvider())
                return normalizedResp
            }
            scheduleBackgroundRefresh(
                rawQuery: rawQuery,
                txID: query.transactionID,
                key: key,
                upstreamURL: upstreamURL,
                upstreamAddresses: upstreamAddresses,
                policyGeneration: policyGeneration
            )
            return DNSWireCodec.rewriteTransactionIDAndTTLs(
                entry.wirePacket,
                transactionID: query.transactionID,
                fixedTTL: staleResponseTTL
            )

        case .miss:
            guard let upstreamResp = await transport.query(
                wireQuery: rawQuery,
                providerURL: upstreamURL,
                serverAddresses: upstreamAddresses
            ) else {
                return nil
            }
            let normalizedResp = DNSWireCodec.rewriteTransactionID(upstreamResp, to: query.transactionID)
            storeCachedResponse(normalizedResp, key: key, policyGeneration: policyGeneration, now: nowProvider())
            return normalizedResp
        }
    }

    private func runUDPLoop(fd: Int32, isIPv6: Bool) {
        var buffer = [UInt8](repeating: 0, count: 4096)
        while isRunning {
            var peerStorage = sockaddr_storage()
            var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let received = withUnsafeMutablePointer(to: &peerStorage) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.recvfrom(fd, &buffer, buffer.count, 0, saPtr, &peerLen)
                }
            }
            if received < 0 {
                let err = errno
                if err == EINTR || err == EAGAIN { continue }
                break
            }
            guard received > 0 else { continue }
            let queryData = Data(buffer.prefix(received))
            let addrCopy = peerStorage
            let addrLen = peerLen
            Task.detached(priority: .userInitiated) { [weak self] in
                guard let self, let resp = await self.handleWireQuery(queryData, isUDP: true) else { return }
                var dest = addrCopy
                _ = resp.withUnsafeBytes { rawBuf in
                    withUnsafePointer(to: &dest) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                            Darwin.sendto(fd, rawBuf.baseAddress, rawBuf.count, 0, saPtr, addrLen)
                        }
                    }
                }
            }
        }
        _ = isIPv6
    }

    private func runTCPLoop(fd: Int32) {
        while isRunning {
            let clientFD = Darwin.accept(fd, nil, nil)
            if clientFD < 0 {
                let err = errno
                if err == EINTR || err == EAGAIN { continue }
                break
            }
            var tv = timeval(tv_sec: 5, tv_usec: 0)
            _ = Darwin.setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            _ = Darwin.setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            var noSigPipe: Int32 = 1
            _ = Darwin.setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            Task.detached(priority: .userInitiated) { [weak self] in
                defer { Darwin.close(clientFD) }
                guard let self else { return }
                var lenBuf = [UInt8](repeating: 0, count: 2)
                guard Self.readExact(fd: clientFD, into: &lenBuf, count: 2) else { return }
                let msgLen = Int((UInt16(lenBuf[0]) << 8) | UInt16(lenBuf[1]))
                guard msgLen >= DNSWireCodec.headerSize, msgLen <= 65_535 else { return }
                var queryBuf = [UInt8](repeating: 0, count: msgLen)
                guard Self.readExact(fd: clientFD, into: &queryBuf, count: msgLen) else { return }

                guard let resp = await self.handleWireQuery(Data(queryBuf), isUDP: false) else { return }
                let respLen = UInt16(min(65_535, resp.count))
                var out = Data([UInt8((respLen >> 8) & 0xFF), UInt8(respLen & 0xFF)])
                out.append(resp.prefix(Int(respLen)))
                _ = out.withUnsafeBytes { rawBuf in
                    Darwin.send(clientFD, rawBuf.baseAddress, rawBuf.count, 0)
                }
            }
        }
    }

    private static func readExact(fd: Int32, into buf: inout [UInt8], count: Int) -> Bool {
        var total = 0
        while total < count {
            let n = buf.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress!.advanced(by: total), count - total, 0)
            }
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return false
            }
            total += n
        }
        return true
    }

    private func bindLoopbackIPv4UDP(port: UInt16) throws -> (Int32, UInt16) {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else {
            throw EnforcementError.validationFailed("Failed to create UDP IPv4 socket for local DNS proxy (errno \(errno)).")
        }
        var reuse: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw EnforcementError.validationFailed("Failed to bind local DNS UDP proxy on 127.0.0.1:\(port) (errno \(err)).")
        }
        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &boundLen)
            }
        }
        return (fd, UInt16(bigEndian: boundAddr.sin_port))
    }

    private func bindLoopbackIPv4TCP(port: UInt16) throws -> Int32 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw EnforcementError.validationFailed("Failed to create TCP IPv4 socket for local DNS proxy.")
        }
        var reuse: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0, Darwin.listen(fd, 64) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw EnforcementError.validationFailed("Failed to bind local DNS TCP proxy on 127.0.0.1:\(port) (errno \(err)).")
        }
        return fd
    }

    private func bindLoopbackIPv6UDP(port: UInt16) throws -> Int32 {
        let fd = Darwin.socket(AF_INET6, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw EnforcementError.validationFailed("IPv6 UDP unavailable") }
        var v6Only: Int32 = 1
        _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only, socklen_t(MemoryLayout<Int32>.size))
        var reuse: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        addr.sin6_addr = in6addr_loopback
        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard bindRes == 0 else {
            Darwin.close(fd)
            throw EnforcementError.validationFailed("Failed to bind ::1 UDP \(port)")
        }
        return fd
    }

    private func bindLoopbackIPv6TCP(port: UInt16) throws -> Int32 {
        let fd = Darwin.socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { throw EnforcementError.validationFailed("IPv6 TCP unavailable") }
        var v6Only: Int32 = 1
        _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only, socklen_t(MemoryLayout<Int32>.size))
        var reuse: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        addr.sin6_addr = in6addr_loopback
        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard bindRes == 0, Darwin.listen(fd, 64) == 0 else {
            Darwin.close(fd)
            throw EnforcementError.validationFailed("Failed to bind ::1 TCP \(port)")
        }
        return fd
    }
}

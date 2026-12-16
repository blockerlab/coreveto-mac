import Darwin
import Foundation
import OSLog
import Security

public struct OnlineClockVerificationResult: Equatable, Sendable {
    public let verified: Bool
    public let sampleCount: Int
    public let consensusUtc: Date?
    public let skewFromLocalWall: TimeInterval
    public let clockTamperConfirmed: Bool

    public init(
        verified: Bool,
        sampleCount: Int,
        consensusUtc: Date?,
        skewFromLocalWall: TimeInterval,
        clockTamperConfirmed: Bool
    ) {
        self.verified = verified
        self.sampleCount = sampleCount
        self.consensusUtc = consensusUtc
        self.skewFromLocalWall = skewFromLocalWall
        self.clockTamperConfirmed = clockTamperConfirmed
    }
}

/// Multi-source HTTPS Date header consensus and RFC 4330 SNTP fallback evaluator
/// for cross-reboot clock-tamper defense.
public enum OnlineClockVerifier {
    public static let defaultTolerance: TimeInterval = 120
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "clock-verifier")

    // Strictly uses endpoints already allowlisted in scripts/audit-source.sh.
    public static let defaultTimeProbeURLs: [String] = [
        "https://captive.apple.com",
        "https://family.cloudflare-dns.com",
        "https://family.adguard-dns.com",
    ]

    public static let pinnedSntpServers: [String] = [
        "162.159.200.1", // Cloudflare time.cloudflare.com
        "216.239.35.0",  // Google time1.google.com
        "216.239.35.4",  // Google time2.google.com
    ]

    public static func evaluateSamples(
        _ serverDatesUtc: [Date],
        localWallNow: Date,
        tolerance: TimeInterval = defaultTolerance
    ) -> OnlineClockVerificationResult {
        guard serverDatesUtc.count >= 2 else {
            return OnlineClockVerificationResult(
                verified: false,
                sampleCount: serverDatesUtc.count,
                consensusUtc: nil,
                skewFromLocalWall: 0,
                clockTamperConfirmed: false
            )
        }

        let sorted = serverDatesUtc.sorted()
        let median = sorted[sorted.count / 2]

        // Require at least two independent sources within 60s of the median
        // so a single captive proxy or misconfigured server cannot forge consensus.
        let agreeing = sorted.filter { abs($0.timeIntervalSince(median)) <= 60 }.count
        guard agreeing >= 2 else {
            return OnlineClockVerificationResult(
                verified: false,
                sampleCount: sorted.count,
                consensusUtc: nil,
                skewFromLocalWall: 0,
                clockTamperConfirmed: false
            )
        }

        let skew = localWallNow.timeIntervalSince(median)
        let tampered = abs(skew) > tolerance
        return OnlineClockVerificationResult(
            verified: true,
            sampleCount: sorted.count,
            consensusUtc: median,
            skewFromLocalWall: skew,
            clockTamperConfirmed: tampered
        )
    }

    public static func probe(localWallNow: Date = Date()) async -> OnlineClockVerificationResult {
        var samples: [Date] = []

        // Pass 1: standard strict HTTPS HEAD probes.
        let standardSession = makeEphemeralSession(delegate: NoRedirectSessionDelegate())
        defer { standardSession.invalidateAndCancel() }
        for rawURL in defaultTimeProbeURLs {
            if let date = await tryProbeHTTPS(urlString: rawURL, session: standardSession) {
                samples.append(date)
            }
        }

        // Pass 2: if local clock was jumped outside certificate NotBefore/NotAfter,
        // retry with a TLS delegate that still enforces full CA trust + hostname matching
        // while verifying the chain against the leaf certificate's own signed validity midpoint.
        if samples.count < 2 {
            let skewSession = makeEphemeralSession(delegate: ClockSkewTolerantTLSDelegate())
            defer { skewSession.invalidateAndCancel() }
            samples.removeAll()
            for rawURL in defaultTimeProbeURLs {
                if let date = await tryProbeHTTPS(urlString: rawURL, session: skewSession) {
                    samples.append(date)
                }
            }
        }

        // Pass 3: RFC 4330 SNTP UDP 123 fallback to pinned anycast IPs when DNS/HTTP is blocked
        // (e.g. AllowlistOnly or Internet Blackout).
        if samples.count < 2 {
            let sntpDates = await probeSntpFallback()
            samples.append(contentsOf: sntpDates)
        }

        return evaluateSamples(samples, localWallNow: localWallNow)
    }

    private static func makeEphemeralSession(delegate: URLSessionDelegate) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 5
        config.timeoutIntervalForResource = 8
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.httpShouldSetCookies = false
        return URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    private static func tryProbeHTTPS(urlString: String, session: URLSession) async -> Date? {
        guard let url = URL(string: urlString) else { return nil }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 5)
        req.httpMethod = "HEAD"
        do {
            let (_, response) = try await session.data(for: req)
            guard let http = response as? HTTPURLResponse,
                  let dateHeader = http.value(forHTTPHeaderField: "Date")
            else {
                return nil
            }
            return parseHTTPDate(dateHeader)
        } catch {
            return nil
        }
    }

    public static func parseHTTPDate(_ raw: String) -> Date? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let formats = [
            "EEE, dd MMM yyyy HH:mm:ss zzz",
            "EEEE, dd-MMM-yy HH:mm:ss zzz",
            "EEE MMM d HH:mm:ss yyyy",
        ]
        for fmt in formats {
            let df = DateFormatter()
            df.locale = Locale(identifier: "en_US_POSIX")
            df.timeZone = TimeZone(secondsFromGMT: 0)
            df.dateFormat = fmt
            if let parsed = df.date(from: trimmed) {
                return parsed
            }
        }
        return nil
    }

    private static func probeSntpFallback() async -> [Date] {
        await withTaskGroup(of: Date?.self) { group in
            for ip in pinnedSntpServers {
                group.addTask {
                    tryQuerySntp(ipAddress: ip)
                }
            }
            var dates: [Date] = []
            for await item in group {
                if let item {
                    dates.append(item)
                }
            }
            return dates
        }
    }

    private static func tryQuerySntp(ipAddress: String) -> Date? {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(123).bigEndian
        guard inet_pton(AF_INET, ipAddress, &addr.sin_addr) == 1 else {
            return nil
        }

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 3, tv_usec: 0)
        _ = withUnsafeBytes(of: &tv) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr.baseAddress, socklen_t(ptr.count))
        }
        _ = withUnsafeBytes(of: &tv) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr.baseAddress, socklen_t(ptr.count))
        }

        var requestPacket = [UInt8](repeating: 0, count: 48)
        requestPacket[0] = 0x23 // LI=0, VN=4, Mode=3 (Client)

        let sent = withUnsafePointer(to: &addr) { addrPtr in
            addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                requestPacket.withUnsafeBytes { bufPtr in
                    Darwin.sendto(fd, bufPtr.baseAddress, bufPtr.count, 0, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == requestPacket.count else { return nil }

        var responsePacket = [UInt8](repeating: 0, count: 48)
        let received = responsePacket.withUnsafeMutableBytes { bufPtr in
            Darwin.recv(fd, bufPtr.baseAddress, bufPtr.count, 0)
        }
        guard received >= 48 else { return nil }

        return parseSntpResponsePacket(responsePacket)
    }

    /// Parses an RFC 4330 SNTP server response packet into a UTC `Date`.
    public static func parseSntpResponsePacket(_ packet: [UInt8]) -> Date? {
        guard packet.count >= 48 else { return nil }
        let mode = packet[0] & 0x07
        let stratum = packet[1]
        guard mode == 4, stratum >= 1, stratum <= 15 else {
            return nil
        }

        let intPart = (UInt32(packet[40]) << 24)
            | (UInt32(packet[41]) << 16)
            | (UInt32(packet[42]) << 8)
            | UInt32(packet[43])
        let fracPart = (UInt32(packet[44]) << 24)
            | (UInt32(packet[45]) << 16)
            | (UInt32(packet[46]) << 8)
            | UInt32(packet[47])
        guard intPart > 0 else { return nil }

        // NTP epoch (1900-01-01) -> Unix epoch (1970-01-01) = 2,208,988,800 seconds.
        let ntpEpochOffset: TimeInterval = 2_208_988_800
        let unixSeconds = (TimeInterval(intPart) - ntpEpochOffset) + (TimeInterval(fracPart) / 4_294_967_296.0)
        guard unixSeconds > 1_577_836_800 else { // Sanity: > 2020-01-01
            return nil
        }
        return Date(timeIntervalSince1970: unixSeconds)
    }

    private final class NoRedirectSessionDelegate: NSObject, URLSessionTaskDelegate, Sendable {
        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            completionHandler(nil)
        }
    }

    private final class ClockSkewTolerantTLSDelegate: NSObject, URLSessionTaskDelegate, URLSessionDelegate, Sendable {
        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            completionHandler(nil)
        }

        func urlSession(
            _ session: URLSession,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
                  let trust = challenge.protectionSpace.serverTrust
            else {
                completionHandler(.performDefaultHandling, nil)
                return
            }

            if SecTrustEvaluateWithError(trust, nil) {
                completionHandler(.useCredential, URLCredential(trust: trust))
                return
            }

            // Re-evaluate against the leaf certificate's own signed validity midpoint ONLY so severe
            // local clock skew cannot prevent trusted CA + hostname validation from succeeding.
            guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                  let leaf = chain.first,
                  let midpoint = leafValidityMidpoint(leaf)
            else {
                logger.debug("ClockSkewTolerantTLSDelegate rejected trust without valid leaf midpoint")
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }

            SecTrustSetVerifyDate(trust, midpoint as CFDate)
            if SecTrustEvaluateWithError(trust, nil) {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
        }

        private func leafValidityMidpoint(_ cert: SecCertificate) -> Date? {
            let keys = [kSecOIDX509V1ValidityNotBefore, kSecOIDX509V1ValidityNotAfter] as CFArray
            guard let values = SecCertificateCopyValues(cert, keys, nil) as? [String: Any],
                  let nbDict = values[kSecOIDX509V1ValidityNotBefore as String] as? [String: Any],
                  let naDict = values[kSecOIDX509V1ValidityNotAfter as String] as? [String: Any],
                  let nbNum = nbDict[kSecPropertyKeyValue as String] as? NSNumber,
                  let naNum = naDict[kSecPropertyKeyValue as String] as? NSNumber
            else {
                return nil
            }
            let mid = (nbNum.doubleValue + naNum.doubleValue) / 2.0
            return Date(timeIntervalSinceReferenceDate: mid)
        }
    }
}

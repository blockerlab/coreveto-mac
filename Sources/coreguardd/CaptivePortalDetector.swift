import Foundation

public enum CaptivePortalStatus: Equatable, Sendable {
    case clear
    case captivePortalDetected
    case offlineOrUnreachable
}

/// Tracks continuous captive-portal grace periods and enforces a hard upper time cap
/// so strict DNS and firewall protections automatically re-engage if a portal persists.
public struct CaptivePortalGraceTracker: Equatable, Sendable {
    public static let defaultMaxGraceDuration: TimeInterval = 300 // 5 minutes

    public let maxGraceDuration: TimeInterval
    public private(set) var graceStartedAt: Date?
    public private(set) var graceExhaustedUntilClear: Bool = false

    public init(maxGraceDuration: TimeInterval = CaptivePortalGraceTracker.defaultMaxGraceDuration) {
        self.maxGraceDuration = maxGraceDuration
    }

    public mutating func evaluate(
        bypassAllowed: Bool,
        portalStatus: CaptivePortalStatus,
        at now: Date
    ) -> (inGrace: Bool, remainingSeconds: TimeInterval?) {
        guard bypassAllowed else {
            graceStartedAt = nil
            graceExhaustedUntilClear = false
            return (false, nil)
        }

        switch portalStatus {
        case .clear, .offlineOrUnreachable:
            graceStartedAt = nil
            graceExhaustedUntilClear = false
            return (false, nil)

        case .captivePortalDetected:
            if graceExhaustedUntilClear {
                return (false, nil)
            }
            let start = graceStartedAt ?? now
            graceStartedAt = start
            let elapsed = max(0, now.timeIntervalSince(start))
            if elapsed < maxGraceDuration {
                return (true, maxGraceDuration - elapsed)
            }
            graceExhaustedUntilClear = true
            return (false, nil)
        }
    }
}

public protocol CaptivePortalChecking: Sendable {
    func checkStatus() async -> CaptivePortalStatus
}

/// Probes Apple's captive-portal detection endpoint without following redirects.
/// Caches `.clear` status briefly while the active network interface fingerprint is unchanged.
public struct CaptivePortalDetector: CaptivePortalChecking {
    private static let probeURL = URL(string: "http://captive.apple.com/hotspot-detect.html")!
    public static let defaultClearCacheTTLSeconds: TimeInterval = 180

    private final class CacheBox: @unchecked Sendable {
        struct Entry {
            let status: CaptivePortalStatus
            let fingerprint: String
            let uptime: TimeInterval
        }

        private let lock = NSLock()
        private var lastClearEntry: Entry?

        func cachedClearIfValid(
            fingerprint: String,
            uptime: TimeInterval,
            ttl: TimeInterval
        ) -> CaptivePortalStatus? {
            lock.lock()
            defer { lock.unlock() }
            guard let entry = lastClearEntry,
                  entry.status == .clear,
                  entry.fingerprint == fingerprint,
                  (uptime - entry.uptime) < ttl
            else {
                return nil
            }
            return .clear
        }

        func record(status: CaptivePortalStatus, fingerprint: String, uptime: TimeInterval) {
            lock.lock()
            defer { lock.unlock() }
            if status == .clear {
                lastClearEntry = Entry(status: .clear, fingerprint: fingerprint, uptime: uptime)
            } else {
                lastClearEntry = nil
            }
        }
    }

    private let cache = CacheBox()
    private let clearCacheTTLSeconds: TimeInterval
    private let interfaceFingerprintProvider: @Sendable () -> String
    private let uptimeProvider: @Sendable () -> TimeInterval
    private let probeTransport: @Sendable () async -> CaptivePortalStatus

    public init() {
        self.clearCacheTTLSeconds = Self.defaultClearCacheTTLSeconds
        self.interfaceFingerprintProvider = NetworkStateProbe.currentInterfaceFingerprint
        self.uptimeProvider = { ProcessInfo.processInfo.systemUptime }
        self.probeTransport = { await Self.performNetworkProbe() }
    }

    init(
        clearCacheTTLSeconds: TimeInterval = CaptivePortalDetector.defaultClearCacheTTLSeconds,
        interfaceFingerprintProvider: @escaping @Sendable () -> String = NetworkStateProbe.currentInterfaceFingerprint,
        uptimeProvider: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
        probeTransport: @escaping @Sendable () async -> CaptivePortalStatus
    ) {
        self.clearCacheTTLSeconds = clearCacheTTLSeconds
        self.interfaceFingerprintProvider = interfaceFingerprintProvider
        self.uptimeProvider = uptimeProvider
        self.probeTransport = probeTransport
    }

    public func checkStatus() async -> CaptivePortalStatus {
        let fingerprint = interfaceFingerprintProvider()
        let nowUptime = uptimeProvider()
        if let cached = cache.cachedClearIfValid(
            fingerprint: fingerprint,
            uptime: nowUptime,
            ttl: clearCacheTTLSeconds
        ) {
            return cached
        }

        let status = await probeTransport()
        cache.record(status: status, fingerprint: fingerprint, uptime: uptimeProvider())
        return status
    }

    private static func performNetworkProbe() async -> CaptivePortalStatus {
        let delegate = NoRedirectDelegate()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 2.0
        config.timeoutIntervalForResource = 2.5
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData

        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        var request = URLRequest(url: Self.probeURL)
        request.httpMethod = "GET"

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return .offlineOrUnreachable
            }
            if (300 ... 399).contains(http.statusCode) || http.statusCode == 511 {
                return .captivePortalDetected
            }
            if http.statusCode == 200 {
                let body = String(decoding: data, as: UTF8.self)
                if body.localizedCaseInsensitiveContains("<TITLE>Success</TITLE>")
                    || body.trimmingCharacters(in: .whitespacesAndNewlines) == "Success"
                {
                    return .clear
                }
                return .captivePortalDetected
            }
            return .offlineOrUnreachable
        } catch {
            return .offlineOrUnreachable
        }
    }
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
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

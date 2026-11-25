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
public struct CaptivePortalDetector: CaptivePortalChecking {
    private static let probeURL = URL(string: "http://captive.apple.com/hotspot-detect.html")!

    public init() {}

    public func checkStatus() async -> CaptivePortalStatus {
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

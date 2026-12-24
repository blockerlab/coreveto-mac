import CorePolicy
import Foundation

public enum WitnessEventKind: String, Sendable {
    case tamperDetected = "tamper_detected"
    case cooldownRequested = "cooldown_requested"
    case overrideUsed = "override_used"
    case uninstallRequested = "uninstall_requested"
    case testPing = "test_ping"

    public var displayTitle: String {
        switch self {
        case .tamperDetected: return "Tamper Detected"
        case .cooldownRequested: return "Cooldown Requested"
        case .overrideUsed: return "Override Used"
        case .uninstallRequested: return "Uninstall Requested"
        case .testPing: return "Test Ping"
        }
    }
}

public struct WitnessPayload: Codable, Equatable, Sendable {
    public let app: String
    public let event: String
    public let summary: String
    public let text: String
    public let content: String
    public let timestamp: String
}

/// Opt-in, zero-telemetry Witness webhook sender.
/// Sends only privacy-safe policy metadata (never URLs, domains, keywords, or browsing history)
/// strictly to a user-supplied HTTPS webhook endpoint.
public enum WitnessNotifier {
    public static func shouldSend(_ kind: WitnessEventKind, settings: AccountabilitySettings) -> Bool {
        guard settings.hasWitnessWebhookConfigured else { return false }
        switch kind {
        case .tamperDetected: return settings.witnessNotifyOnTamper
        case .cooldownRequested: return settings.witnessNotifyOnCooldown
        case .overrideUsed: return settings.witnessNotifyOnOverride
        case .uninstallRequested: return settings.witnessNotifyOnUninstall
        case .testPing: return true
        }
    }

    public static func buildRequest(
        urlString: String,
        kind: WitnessEventKind,
        summary: String,
        at now: Date = Date()
    ) -> URLRequest? {
        guard let validURLString = WitnessWebhookValidator.validateHTTPSURL(urlString),
              let url = URL(string: validURLString)
        else {
            return nil
        }

        let sanitized = summary
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let clipped = String(sanitized.prefix(160))
        let messageLine = "[CoreVeto] \(kind.displayTitle): \(clipped)"

        var request = URLRequest(url: url, timeoutInterval: 10)
        request.httpMethod = "POST"

        if let host = url.host?.lowercased(), host.contains("ntfy") {
            request.setValue("text/plain; charset=utf-8", forHTTPHeaderField: "Content-Type")
            request.setValue("CoreVeto: \(kind.displayTitle)", forHTTPHeaderField: "Title")
            request.httpBody = Data(messageLine.utf8)
            return request
        }

        let formatter = ISO8601DateFormatter()
        let payload = WitnessPayload(
            app: "CoreVeto",
            event: kind.rawValue,
            summary: clipped,
            text: messageLine,
            content: messageLine,
            timestamp: formatter.string(from: now)
        )
        request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.httpBody = try? JSONEncoder().encode(payload)
        return request
    }

    public static func send(
        urlString: String,
        kind: WitnessEventKind,
        summary: String,
        at now: Date = Date()
    ) async -> (success: Bool, message: String) {
        guard let request = buildRequest(urlString: urlString, kind: kind, summary: summary, at: now) else {
            return (false, "Invalid Witness webhook URL (HTTPS required).")
        }

        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.waitsForConnectivity = false
        sessionConfig.httpCookieStorage = nil
        sessionConfig.urlCache = nil
        sessionConfig.timeoutIntervalForRequest = 10
        sessionConfig.timeoutIntervalForResource = 12
        let session = URLSession(configuration: sessionConfig)
        defer { session.finishTasksAndInvalidate() }

        do {
            let (_, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return (false, "No HTTP response from Witness webhook.")
            }
            if (200...299).contains(http.statusCode) {
                return (true, "Witness webhook delivered (HTTP \(http.statusCode)).")
            }
            return (false, "Witness webhook returned HTTP \(http.statusCode).")
        } catch {
            return (false, "Witness webhook failed: \(error.localizedDescription)")
        }
    }
}

import CorePolicy
import Darwin
import Foundation

/// Transport abstraction allowing `CoreGuardViewModel` to communicate with `coreguardd`
/// or a mock service during tests.
public protocol DaemonServicing: Sendable {
    var socketPath: String { get }
    func send(_ request: DaemonRequest) async throws -> DaemonResponse
}

/// POSIX Unix domain socket client communicating with `coreguardd`.
public struct DaemonClient: DaemonServicing, Sendable {
    public let socketPath: String

    public init(socketPath: String = ProcessInfo.processInfo.environment["COREGUARD_SOCKET"] ?? CoreGuardPaths.socketPath) {
        self.socketPath = socketPath
    }

    public func send(_ request: DaemonRequest) async throws -> DaemonResponse {
        let targetSocketPath = socketPath
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    continuation.resume(returning: try Self.sendSync(request, socketPath: targetSocketPath))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func sendSync(_ request: DaemonRequest, socketPath: String) throws -> DaemonResponse {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SocketTransportError.syscallFailed("socket", errno: errno)
        }
        defer { Darwin.close(fd) }

        UnixSocketFraming.disableSigPipe(on: fd)
        UnixSocketFraming.setTimeouts(on: fd, seconds: 10)

        var (addr, addrLen) = try UnixSocketFraming.makeUnixAddress(path: socketPath)
        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                Darwin.connect(fd, sockaddrPtr, addrLen)
            }
        }
        guard connectResult == 0 else {
            throw SocketTransportError.syscallFailed("connect", errno: errno)
        }

        let payload = try CoreGuardCodec.makeEncoder().encode(request)
        try UnixSocketFraming.writeFrame(payload, to: fd)

        let responseData = try UnixSocketFraming.readFrame(from: fd)
        return try CoreGuardCodec.makeDecoder().decode(DaemonResponse.self, from: responseData)
    }
}

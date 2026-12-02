import Darwin
import Foundation

/// Errors raised during Unix domain socket setup or newline-delimited JSON framing.
public enum SocketTransportError: Error, Sendable, LocalizedError {
    case socketPathTooLong(String)
    case syscallFailed(String, errno: Int32)
    case frameTooLarge(Int)
    case unexpectedEOF

    public var errorDescription: String? {
        switch self {
        case let .socketPathTooLong(path):
            return "Unix socket path exceeds maximum length: \(path)"
        case let .syscallFailed(op, err):
            let message = String(cString: strerror(err))
            return "\(op) failed (\(err)): \(message)"
        case let .frameTooLarge(limit):
            return "IPC frame exceeded maximum size of \(limit) bytes."
        case .unexpectedEOF:
            return "Connection closed before receiving a complete IPC message."
        }
    }
}

/// Shared POSIX Unix domain socket helpers used by both `coreguardd` and `CoreGuardApp`.
public enum UnixSocketFraming {
    public static let maxFrameBytes = 16 * 1024 * 1024

    /// Builds a `sockaddr_un` structure for the given filesystem socket path.
    public static func makeUnixAddress(path: String) throws -> (addr: sockaddr_un, length: socklen_t) {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < maxLen else {
            throw SocketTransportError.socketPathTooLong(path)
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuffer in
            _ = rawBuffer.initializeMemory(as: CChar.self, repeating: 0)
            for (index, byte) in pathBytes.enumerated() {
                rawBuffer[index] = byte
            }
        }

        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        return (addr, socklen_t(MemoryLayout<sockaddr_un>.size))
    }

    /// Configures `SO_NOSIGPIPE` on a macOS socket descriptor.
    public static func disableSigPipe(on fd: Int32) {
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
    }

    /// Configures read and write socket timeouts (`SO_RCVTIMEO` / `SO_SNDTIMEO`).
    public static func setTimeouts(on fd: Int32, seconds: Int = 5) {
        var timeout = timeval(tv_sec: seconds, tv_usec: 0)
        let size = socklen_t(MemoryLayout<timeval>.size)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, size)
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, size)
    }

    /// Writes `payload` terminated by a single `\n` delimiter.
    public static func writeFrame(_ payload: Data, to fd: Int32) throws {
        var framed = payload
        framed.append(0x0A) // '\n'

        try framed.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var totalSent = 0
            while totalSent < framed.count {
                let sent = Darwin.write(fd, base.advanced(by: totalSent), framed.count - totalSent)
                if sent < 0 {
                    if errno == EINTR {
                        continue
                    }
                    throw SocketTransportError.syscallFailed("write", errno: errno)
                }
                totalSent += sent
            }
        }
    }

    /// Reads a single `\n`-delimited frame from `fd` without including the trailing newline.
    public static func readFrame(from fd: Int32, maxBytes: Int = maxFrameBytes) throws -> Data {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)

        while true {
            let bytesRead = chunk.withUnsafeMutableBytes { rawBuffer in
                Darwin.read(fd, rawBuffer.baseAddress, rawBuffer.count)
            }
            if bytesRead < 0 {
                if errno == EINTR {
                    continue
                }
                throw SocketTransportError.syscallFailed("read", errno: errno)
            }
            if bytesRead == 0 {
                throw SocketTransportError.unexpectedEOF
            }

            let slice = chunk[0 ..< bytesRead]
            if let newlineIndex = slice.firstIndex(of: 0x0A) {
                buffer.append(contentsOf: chunk[0 ..< newlineIndex])
                if buffer.count > maxBytes {
                    throw SocketTransportError.frameTooLarge(maxBytes)
                }
                return buffer
            }

            buffer.append(contentsOf: slice)
            if buffer.count > maxBytes {
                throw SocketTransportError.frameTooLarge(maxBytes)
            }
        }
    }
}

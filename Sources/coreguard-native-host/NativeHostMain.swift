// SPDX-License-Identifier: Apache-2.0
// Compiled Swift stdio helper bridging WebExtensions Native Messaging (`com.blockerlab.coreguard`)
// to `coreguardd`'s Unix domain socket (`/var/run/coreguard.sock`).

import CorePolicy
import Darwin
import Foundation

private enum NativeHostSocketClient {
    static func send(_ request: DaemonRequest, socketPath: String) throws -> DaemonResponse {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { Darwin.close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            throw NSError(domain: "CoreGuardNativeHost", code: 1, userInfo: [NSLocalizedDescriptionKey: "Socket path too long"])
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in bytes.enumerated() {
                raw[i] = b
            }
            raw[bytes.count] = 0
        }

        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let connectRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, addrLen)
            }
        }
        guard connectRC == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        let encoder = CoreGuardCodec.makeEncoder()
        let payload = try encoder.encode(request)
        try UnixSocketFraming.writeFrame(payload, to: fd)

        let respData = try UnixSocketFraming.readFrame(from: fd)
        guard !respData.isEmpty else {
            throw NSError(domain: "CoreGuardNativeHost", code: 2, userInfo: [NSLocalizedDescriptionKey: "Empty response from coreguardd"])
        }
        let decoder = CoreGuardCodec.makeDecoder()
        return try decoder.decode(DaemonResponse.self, from: respData)
    }
}

private enum NativeHostFatalError: Error {
    case retiredOrUnauthorized(String)
}

private final class FatalRejectionState: @unchecked Sendable {
    private let lock = NSLock()
    private var reason: String?

    func record(_ message: String) {
        lock.lock()
        defer { lock.unlock() }
        reason = message
    }

    func currentReason() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return reason
    }
}

private func currentLiveExecutablePath() -> String? {
    var buffer = [CChar](repeating: 0, count: 4096)
    let len = Darwin.proc_pidpath(Darwin.getpid(), &buffer, UInt32(buffer.count))
    guard len > 0 else { return nil }
    return String(decoding: buffer.prefix(Int(len)).map(UInt8.init(bitPattern:)), as: UTF8.self)
}

@main
struct CoreGuardNativeHostMain {
    static func main() async {
        Darwin.signal(SIGPIPE, SIG_IGN)
        if let livePath = currentLiveExecutablePath(),
           NativeMessagingDispatcher.isRetiredExecutablePath(livePath)
        {
            fputs("coreguard-native-host exiting: running from retired bundle path (\(livePath))\n", stderr)
            return
        }

        let socketPath = ProcessInfo.processInfo.environment["COREGUARD_SOCKET"] ?? CoreGuardPaths.socketPath
        let fatalState = FatalRejectionState()
        let dispatcher = NativeMessagingDispatcher { req in
            let resp = try NativeHostSocketClient.send(req, socketPath: socketPath)
            if case let .error(msg) = resp,
               NativeMessagingDispatcher.isRetiredOrUnauthorizedDaemonError(msg)
            {
                fatalState.record(msg)
                throw NativeHostFatalError.retiredOrUnauthorized(msg)
            }
            return resp
        }

        let stdinHandle = FileHandle.standardInput
        let stdoutHandle = FileHandle.standardOutput

        while true {
            if let livePath = currentLiveExecutablePath(),
               NativeMessagingDispatcher.isRetiredExecutablePath(livePath)
            {
                fputs("coreguard-native-host exiting: bundle was retired (\(livePath))\n", stderr)
                break
            }

            let payload: Data?
            do {
                payload = try NativeMessagingFraming.readFrame(from: stdinHandle)
            } catch {
                fputs("coreguard-native-host read error: \(error.localizedDescription)\n", stderr)
                break
            }
            guard let payload else { break }

            let responseData: Data
            do {
                let req = try NativeMessagingRequest.parse(from: payload)
                responseData = await dispatcher.handle(req)
            } catch {
                let errDict: [String: Any] = [
                    "v": 1,
                    "ok": false,
                    "errorCode": "ERR_INVALID_PAYLOAD",
                    "error": error.localizedDescription,
                ]
                responseData = (try? JSONSerialization.data(withJSONObject: errDict)) ?? Data("{}".utf8)
            }

            if let reason = fatalState.currentReason() {
                fputs("coreguard-native-host exiting after unauthorized IPC rejection: \(reason)\n", stderr)
                break
            }

            do {
                let frame = try NativeMessagingFraming.encodeFrame(responseData)
                try stdoutHandle.write(contentsOf: frame)
            } catch {
                fputs("coreguard-native-host write error: \(error.localizedDescription)\n", stderr)
                break
            }
        }
    }
}

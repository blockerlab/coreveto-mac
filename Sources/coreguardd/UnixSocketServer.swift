import CorePolicy
import CryptoKit
import Darwin
import Foundation
import os
import OSLog
import Security

public enum SocketClientAuthResult: Equatable, Sendable {
    case authorized(pid_t)
    case denied(String)
}

/// Verifies connecting local Unix domain socket clients before dispatching `DaemonRequest`s.
public protocol SocketClientAuthorizing: Sendable {
    func authorizeClient(fileDescriptor fd: Int32) -> SocketClientAuthResult
}

/// Authenticates connecting processes via `LOCAL_PEERTOKEN` (`audit_token_t`) and `SecCodeCopyGuestWithAttributes`
/// so arbitrary scripts (`nc`, Python, unsigned helpers, PID-reuse races) cannot spoof IPC requests on `/var/run/coreguard.sock`.
public struct DarwinSocketClientAuthorizer: SocketClientAuthorizing {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "ipc-auth")
    private static let allowedSigningIdentifiers: Set<String> = [
        "com.blockerlab.coreguard",
        "com.blockerlab.coreguard.app",
        "com.blockerlab.coreguard.native-host",
    ]

    private struct AuthCacheKey: Hashable, Sendable {
        let pid: pid_t
        let startSec: UInt64
        let startUsec: UInt64
        let path: String
    }

    private struct AuthCacheEntry: Sendable {
        let expiresAt: Date
        let fileInode: UInt64
        let fileMtime: TimeInterval
        let recordMtime: TimeInterval
    }

    private static let authCacheTTLSeconds: TimeInterval = 300

    private let selfPID: pid_t
    private let installedAppRecordURL: URL?
    private let daemonTeamID: String?
    private let daemonLeafCertSHA256: String?
    private let authorizedPeerCache = OSAllocatedUnfairLock<[AuthCacheKey: AuthCacheEntry]>(initialState: [:])

    public init(
        selfPID: pid_t = getpid(),
        installedAppRecordURL: URL? = URL(fileURLWithPath: CoreGuardPaths.installedAppExecutableRecordPath),
        daemonTeamID: String? = nil,
        daemonLeafCertSHA256: String? = nil
    ) {
        self.selfPID = selfPID
        self.installedAppRecordURL = installedAppRecordURL
        if daemonTeamID == nil && daemonLeafCertSHA256 == nil {
            let sig = Self.inspectRunningPIDCodeSignature(pid: selfPID)
            self.daemonTeamID = sig?.teamIdentifier
            self.daemonLeafCertSHA256 = sig?.leafCertificateSHA256Hex
        } else {
            self.daemonTeamID = daemonTeamID
            self.daemonLeafCertSHA256 = daemonLeafCertSHA256
        }
    }

    private static func processStartTime(pid: pid_t) -> (UInt64, UInt64)? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else {
            return nil
        }
        return (UInt64(info.pbi_start_tvsec), UInt64(info.pbi_start_tvusec))
    }

    private static func fileStamp(atPath path: String) -> (inode: UInt64, mtime: TimeInterval)? {
        var st = Darwin.stat()
        guard Darwin.lstat(path, &st) == 0 else {
            return nil
        }
        let mtime = TimeInterval(st.st_mtimespec.tv_sec) + (TimeInterval(st.st_mtimespec.tv_nsec) / 1_000_000_000.0)
        return (UInt64(st.st_ino), mtime)
    }

    private func recordMtime() -> TimeInterval {
        guard let recordURL = installedAppRecordURL,
              let stamp = Self.fileStamp(atPath: recordURL.path)
        else {
            return -1
        }
        return stamp.mtime
    }

    public static func isTeamIdentifierAuthorized(daemonTeamID: String?, clientTeamID: String?) -> Bool {
        guard let daemonTeam = daemonTeamID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !daemonTeam.isEmpty
        else {
            return true
        }
        guard let clientTeam = clientTeamID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !clientTeam.isEmpty
        else {
            return false
        }
        return daemonTeam == clientTeam
    }

    /// Fails closed when the daemon lacks a Team ID unless both binaries share the exact same leaf signing certificate SHA-256.
    public static func isClientAuthorityAuthorized(
        daemonTeamID: String?,
        daemonLeafCertSHA256: String?,
        clientTeamID: String?,
        clientLeafCertSHA256: String?
    ) -> Bool {
        let normalizedDaemonTeam = daemonTeamID?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let normalizedDaemonTeam, !normalizedDaemonTeam.isEmpty {
            return isTeamIdentifierAuthorized(daemonTeamID: normalizedDaemonTeam, clientTeamID: clientTeamID)
        }
        guard let daemonLeaf = daemonLeafCertSHA256?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !daemonLeaf.isEmpty,
              let clientLeaf = clientLeafCertSHA256?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !clientLeaf.isEmpty
        else {
            return false
        }
        return daemonLeaf == clientLeaf
    }

    public func authorizeClient(fileDescriptor fd: Int32) -> SocketClientAuthResult {
        var peerToken = audit_token_t()
        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &peerToken, &tokenLen) == 0,
              tokenLen == socklen_t(MemoryLayout<audit_token_t>.size)
        else {
            return .denied("Could not verify connecting audit token (LOCAL_PEERTOKEN).")
        }
        let peerPID = pid_t(bitPattern: peerToken.val.5)
        guard peerPID > 0 else {
            return .denied("Invalid connecting PID in audit token.")
        }

        if peerPID == selfPID {
            return .authorized(peerPID)
        }

        var pathBuffer = [CChar](repeating: 0, count: 4096)
        let pathLen = proc_pidpath(peerPID, &pathBuffer, UInt32(pathBuffer.count))
        guard pathLen > 0 else {
            return .denied("Unable to resolve executable path for PID \(peerPID).")
        }
        let peerPathBytes = pathBuffer.prefix(Int(pathLen)).map { UInt8(bitPattern: $0) }
        let peerPath = String(decoding: peerPathBytes, as: UTF8.self)

        guard !AppBundleInspector.isTransientDownloadLocation(peerPath) else {
            return .denied("Refusing IPC connection from transient location: \(peerPath)")
        }

        let startTime = Self.processStartTime(pid: peerPID)
        let binaryStamp = Self.fileStamp(atPath: peerPath)
        let currentRecordMtime = recordMtime()
        let cacheKey = startTime.map { AuthCacheKey(pid: peerPID, startSec: $0.0, startUsec: $0.1, path: peerPath) }
        let now = Date()

        if let cacheKey, let binaryStamp {
            let cachedHit = authorizedPeerCache.withLock { cache -> Bool in
                guard let entry = cache[cacheKey] else { return false }
                if entry.expiresAt > now,
                   entry.fileInode == binaryStamp.inode,
                   entry.fileMtime == binaryStamp.mtime,
                   entry.recordMtime == currentRecordMtime
                {
                    return true
                }
                cache.removeValue(forKey: cacheKey)
                return false
            }
            if cachedHit {
                return .authorized(peerPID)
            }
        }

        guard let sigInfo = Self.inspectRunningAuditTokenCodeSignature(auditToken: peerToken) else {
            return .denied("IPC client PID \(peerPID) lacks a valid code signature.")
        }

        guard sigInfo.isValid else {
            if sigInfo.validityStatus == errSecCSStaticCodeChanged {
                return .denied(
                    "CoreGuardApp on disk was updated while PID \(peerPID) was already running. Quit (Cmd+Q) and reopen CoreGuardApp."
                )
            }
            if sigInfo.validityStatus == errSecCSSignatureFailed || sigInfo.validityStatus == -2_147_409_622 {
                return .denied(
                    "IPC client PID \(peerPID) signature is untrusted by the system (\(sigInfo.validityStatus)). If using a self-signed certificate, trust it in the System keychain for Code Signing."
                )
            }
            return .denied("IPC client PID \(peerPID) lacks a valid code signature (\(sigInfo.validityStatus)).")
        }

        let effectiveSigningID = sigInfo.signingIdentifier
        let effectiveTeamID = sigInfo.teamIdentifier
        let effectiveCDHashHex = sigInfo.cdHashHex
        let effectiveLeafCertSHA256 = sigInfo.leafCertificateSHA256Hex

        guard let signingID = effectiveSigningID, Self.allowedSigningIdentifiers.contains(signingID) else {
            return .denied("Unexpected signing identifier '\(effectiveSigningID ?? "<none>")' for PID \(peerPID).")
        }

        guard Self.isClientAuthorityAuthorized(
            daemonTeamID: daemonTeamID,
            daemonLeafCertSHA256: daemonLeafCertSHA256,
            clientTeamID: effectiveTeamID,
            clientLeafCertSHA256: effectiveLeafCertSHA256
        ) else {
            return .denied("IPC client signing authority does not match installed coreguardd signature.")
        }

        if let recordURL = installedAppRecordURL,
           let rawRecorded = try? String(contentsOf: recordURL, encoding: .utf8)
        {
            let recordedPath = rawRecorded.trimmingCharacters(in: .whitespacesAndNewlines)
            if !recordedPath.isEmpty {
                let isNativeHost = signingID == "com.blockerlab.coreguard.native-host"
                let expectedNativeHostPath = recordedPath.hasSuffix("/Contents/MacOS/CoreGuardApp")
                    ? String(recordedPath.dropLast("/Contents/MacOS/CoreGuardApp".count)) + "/Contents/Helpers/coreguard-native-host"
                    : CoreGuardPaths.nativeHostBinaryPath
                let expectedPath = isNativeHost ? expectedNativeHostPath : recordedPath
                let pathMatches = peerPath == expectedPath
                if FileManager.default.isExecutableFile(atPath: expectedPath) {
                    let recordedSig = AppBundleInspector.inspectCodeSignature(
                        at: URL(fileURLWithPath: expectedPath),
                        pinnedLocalCertSHA256: daemonLeafCertSHA256
                    )
                    let cdHashMatches = recordedSig.isValid
                        && recordedSig.cdHashHex != nil
                        && recordedSig.cdHashHex == effectiveCDHashHex
                    guard pathMatches && cdHashMatches else {
                        return .denied("Client executable '\(peerPath)' does not match installed CoreGuard binary.")
                    }
                } else if !pathMatches {
                    return .denied("Installed CoreGuard binary missing at '\(expectedPath)'; refusing alternate executable '\(peerPath)'.")
                }
            } else {
                guard peerPath.hasSuffix("/CoreGuardApp.app/Contents/MacOS/CoreGuardApp")
                    || peerPath.hasSuffix("/CoreGuardApp.app/Contents/Helpers/coreguard-native-host")
                else {
                    return .denied("Client path '\(peerPath)' is not CoreGuardApp.app.")
                }
            }
        } else {
            guard peerPath.hasSuffix("/CoreGuardApp.app/Contents/MacOS/CoreGuardApp")
                || peerPath.hasSuffix("/CoreGuardApp.app/Contents/Helpers/coreguard-native-host")
            else {
                return .denied("Client path '\(peerPath)' is not CoreGuardApp.app.")
            }
        }

        if let cacheKey, let binaryStamp {
            let entry = AuthCacheEntry(
                expiresAt: now.addingTimeInterval(Self.authCacheTTLSeconds),
                fileInode: binaryStamp.inode,
                fileMtime: binaryStamp.mtime,
                recordMtime: currentRecordMtime
            )
            authorizedPeerCache.withLock { cache in
                if cache.count >= 32 {
                    cache = cache.filter { $0.value.expiresAt > now }
                }
                cache[cacheKey] = entry
            }
        }

        return .authorized(peerPID)
    }

    private typealias RunningSignatureInfo = (
        isValid: Bool,
        validityStatus: OSStatus,
        signingIdentifier: String?,
        teamIdentifier: String?,
        cdHashHex: String?,
        leafCertificateSHA256Hex: String?
    )

    private static func inspectRunningAuditTokenCodeSignature(auditToken: audit_token_t) -> RunningSignatureInfo? {
        var tokenCopy = auditToken
        let tokenData = Data(bytes: &tokenCopy, count: MemoryLayout<audit_token_t>.size)
        let attributes: [String: Any] = [
            kSecGuestAttributeAudit as String: tokenData,
        ]
        return inspectGuestCodeSignature(attributes: attributes)
    }

    private static func inspectRunningPIDCodeSignature(pid: pid_t) -> RunningSignatureInfo? {
        let attributes: [String: Any] = [
            kSecGuestAttributePid as String: NSNumber(value: pid),
        ]
        return inspectGuestCodeSignature(attributes: attributes)
    }

    private static func inspectGuestCodeSignature(attributes: [String: Any]) -> RunningSignatureInfo? {
        var guestCode: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &guestCode) == errSecSuccess,
              let guestCode
        else {
            return nil
        }

        let validity = SecCodeCheckValidity(guestCode, [], nil)
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(guestCode, [], &staticCode) == errSecSuccess,
              let staticCode
        else {
            return (validity == errSecSuccess, validity, nil, nil, nil, nil)
        }

        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let dict = (infoCF as NSDictionary?) as? [String: Any]
        else {
            return (validity == errSecSuccess, validity, nil, nil, nil, nil)
        }

        let signingID = dict[kSecCodeInfoIdentifier as String] as? String
        let teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String
        let cdHashData = dict[kSecCodeInfoUnique as String] as? Data
        let cdHashHex = cdHashData?.map { String(format: "%02x", $0) }.joined()
        var leafCertSHA256: String?
        if let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate],
           let leafCert = certs.first
        {
            let certData = SecCertificateCopyData(leafCert) as Data
            leafCertSHA256 = SHA256.hash(data: certData).map { String(format: "%02x", $0) }.joined()
        }
        return (validity == errSecSuccess, validity, signingID, teamID, cdHashHex, leafCertSHA256)
    }
}

/// POSIX Unix domain socket server accepting newline-delimited JSON `DaemonRequest` frames.
public final class UnixSocketServer: @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "ipc")

    private let socketPath: String
    private let stateActor: DaemonStateActor
    private let clientAuthorizer: any SocketClientAuthorizing
    private let acceptQueue = DispatchQueue(label: "com.blockerlab.coreguard.ipc.accept", qos: .utility)
    private let clientIOQueue = DispatchQueue(
        label: "com.blockerlab.coreguard.ipc.io",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let activeClientSemaphore = DispatchSemaphore(value: 32)
    private let lock = NSLock()
    private var serverFD: Int32 = -1
    private var wakeReadFD: Int32 = -1
    private var wakeWriteFD: Int32 = -1
    private var isStopped = false

    public init(
        socketPath: String,
        stateActor: DaemonStateActor,
        clientAuthorizer: any SocketClientAuthorizing = DarwinSocketClientAuthorizer()
    ) {
        self.socketPath = socketPath
        self.stateActor = stateActor
        self.clientAuthorizer = clientAuthorizer
    }

    public func start() throws {
        let parentURL = URL(fileURLWithPath: socketPath).deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parentURL, withIntermediateDirectories: true)

        _ = Darwin.unlink(socketPath)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SocketTransportError.syscallFailed("socket", errno: errno)
        }
        UnixSocketFraming.disableSigPipe(on: fd)

        var (addr, addrLen) = try UnixSocketFraming.makeUnixAddress(path: socketPath)
        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                Darwin.bind(fd, sockaddrPtr, addrLen)
            }
        }
        guard bindResult == 0 else {
            let err = errno
            Darwin.close(fd)
            throw SocketTransportError.syscallFailed("bind", errno: err)
        }

        // Allow non-root GUI user to connect to /var/run/coreguard.sock while state stays 0600 root.
        _ = Darwin.chmod(socketPath, 0o666)

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw SocketTransportError.syscallFailed("listen", errno: err)
        }

        var pipeFDs: [Int32] = [-1, -1]
        guard Darwin.pipe(&pipeFDs) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw SocketTransportError.syscallFailed("pipe", errno: err)
        }
        _ = Darwin.fcntl(pipeFDs[0], F_SETFD, FD_CLOEXEC)
        _ = Darwin.fcntl(pipeFDs[1], F_SETFD, FD_CLOEXEC)
        _ = Darwin.fcntl(pipeFDs[1], F_SETFL, O_NONBLOCK)

        lock.lock()
        serverFD = fd
        wakeReadFD = pipeFDs[0]
        wakeWriteFD = pipeFDs[1]
        isStopped = false
        lock.unlock()

        Self.logger.info("Listening on Unix socket \(self.socketPath, privacy: .public)")

        let wakeRD = pipeFDs[0]
        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFD: fd, wakeFD: wakeRD)
        }
    }

    public func stop() {
        lock.lock()
        isStopped = true
        let fd = serverFD
        let wFD = wakeWriteFD
        serverFD = -1
        wakeWriteFD = -1
        lock.unlock()

        if wFD >= 0 {
            var byte: UInt8 = 1
            _ = Darwin.write(wFD, &byte, 1)
            Darwin.close(wFD)
        }
        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        _ = Darwin.unlink(socketPath)
    }

    private func acceptLoop(listenFD: Int32, wakeFD: Int32) {
        defer {
            lock.lock()
            if wakeReadFD == wakeFD {
                wakeReadFD = -1
            }
            lock.unlock()
            Darwin.close(wakeFD)
        }

        while true {
            lock.lock()
            let stopped = isStopped
            lock.unlock()
            if stopped { return }

            var pollFDs = [
                pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0),
                pollfd(fd: wakeFD, events: Int16(POLLIN), revents: 0),
            ]
            let pollRes = Darwin.poll(&pollFDs, nfds_t(pollFDs.count), -1)
            if pollRes < 0 {
                if errno == EINTR {
                    continue
                }
                lock.lock()
                let currentlyStopped = isStopped
                lock.unlock()
                if !currentlyStopped {
                    Self.logger.error("poll failed: \(errno, privacy: .public)")
                }
                return
            }

            if (pollFDs[1].revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                return
            }

            guard (pollFDs[0].revents & Int16(POLLIN)) != 0 else {
                if (pollFDs[0].revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
                    return
                }
                continue
            }

            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK {
                    continue
                }
                lock.lock()
                let currentlyStopped = isStopped
                lock.unlock()
                if currentlyStopped { return }
                Self.logger.error("accept failed: \(errno, privacy: .public)")
                return
            }

            if activeClientSemaphore.wait(timeout: .now() + .milliseconds(250)) != .success {
                Self.logger.warning("IPC concurrency limit (32) reached; dropping excess client connection.")
                Darwin.close(clientFD)
                continue
            }

            UnixSocketFraming.disableSigPipe(on: clientFD)
            UnixSocketFraming.setTimeouts(on: clientFD, seconds: 10)
            let actor = stateActor
            let authorizer = clientAuthorizer
            let ioQueue = clientIOQueue
            let semaphore = activeClientSemaphore
            ioQueue.async {
                Self.handleClientSyncIO(
                    fd: clientFD,
                    stateActor: actor,
                    authorizer: authorizer,
                    ioQueue: ioQueue,
                    semaphore: semaphore
                )
            }
        }
    }

    private static func handleClientSyncIO(
        fd: Int32,
        stateActor: DaemonStateActor,
        authorizer: any SocketClientAuthorizing,
        ioQueue: DispatchQueue,
        semaphore: DispatchSemaphore
    ) {
        if case let .denied(reason) = authorizer.authorizeClient(fileDescriptor: fd) {
            Self.logger.warning("Rejected unauthorized IPC connection: \(reason, privacy: .public)")
            // Drain the single client request frame before responding so the client receives the full JSON
            // denial explanation instead of hitting `EPIPE (32): Broken pipe` mid-write.
            UnixSocketFraming.setTimeouts(on: fd, seconds: 3)
            _ = try? UnixSocketFraming.readFrame(from: fd, maxBytes: 65_536)
            let errorResponse = DaemonResponse.error(message: "Unauthorized IPC client: \(reason)")
            if let encoded = try? CoreGuardCodec.makeEncoder().encode(errorResponse) {
                try? UnixSocketFraming.writeFrame(encoded, to: fd)
            }
            Darwin.shutdown(fd, SHUT_WR)
            Darwin.close(fd)
            semaphore.signal()
            return
        }

        let request: DaemonRequest
        do {
            let requestData = try UnixSocketFraming.readFrame(from: fd)
            request = try CoreGuardCodec.makeDecoder().decode(DaemonRequest.self, from: requestData)
        } catch {
            let errorResponse = DaemonResponse.error(message: error.localizedDescription)
            if let encoded = try? CoreGuardCodec.makeEncoder().encode(errorResponse) {
                try? UnixSocketFraming.writeFrame(encoded, to: fd)
            }
            Darwin.close(fd)
            semaphore.signal()
            return
        }

        Task(priority: .userInitiated) {
            let response = await stateActor.handle(request)
            ioQueue.async {
                defer {
                    Darwin.close(fd)
                    semaphore.signal()
                }
                do {
                    let responseData = try CoreGuardCodec.makeEncoder().encode(response)
                    try UnixSocketFraming.writeFrame(responseData, to: fd)
                } catch {
                    let errorResponse = DaemonResponse.error(message: error.localizedDescription)
                    if let encoded = try? CoreGuardCodec.makeEncoder().encode(errorResponse) {
                        try? UnixSocketFraming.writeFrame(encoded, to: fd)
                    }
                }
            }
        }
    }
}

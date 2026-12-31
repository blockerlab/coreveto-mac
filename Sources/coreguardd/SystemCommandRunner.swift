import CorePolicy
import Darwin
import Foundation

public struct CommandResult: Equatable, Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(exitCode: Int32, stdout: String = "", stderr: String = "") {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

public protocol CommandExecuting: Sendable {
    func run(executable: String, arguments: [String]) throws -> CommandResult
    func run(executable: String, arguments: [String], standardInput: Data?) throws -> CommandResult
}

public extension CommandExecuting {
    func run(executable: String, arguments: [String], standardInput: Data?) throws -> CommandResult {
        try run(executable: executable, arguments: arguments)
    }
}

public enum EnforcementError: Error, Equatable, Sendable, LocalizedError {
    case invalidIPAddress(String)
    case commandFailed(executable: String, exitCode: Int32, stderr: String)
    case validationFailed(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidIPAddress(ip):
            return "Invalid DNS resolver IP address for pf rule: \(ip)"
        case let .commandFailed(executable, exitCode, stderr):
            return "\(executable) exited with code \(exitCode): \(stderr)"
        case let .validationFailed(message):
            return "Validation failed: \(message)"
        }
    }
}

/// Executes system binaries directly without invoking a shell, bounded by a timeout so stuck tools never hang callers.
public struct ProcessCommandRunner: CommandExecuting {
    private static let spawnLock = NSLock()
    public let timeoutSeconds: TimeInterval

    public init(timeoutSeconds: TimeInterval = 15.0) {
        self.timeoutSeconds = timeoutSeconds
    }

    public func run(executable: String, arguments: [String]) throws -> CommandResult {
        try run(executable: executable, arguments: arguments, standardInput: nil)
    }

    public func run(executable: String, arguments: [String], standardInput: Data?) throws -> CommandResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments

        let outPipe = Pipe()
        let errPipe = Pipe()
        var fdsToProtect = [
            outPipe.fileHandleForReading.fileDescriptor,
            outPipe.fileHandleForWriting.fileDescriptor,
            errPipe.fileHandleForReading.fileDescriptor,
            errPipe.fileHandleForWriting.fileDescriptor,
        ]
        let inPipe: Pipe?
        if standardInput != nil {
            let pipe = Pipe()
            let readFD = pipe.fileHandleForReading.fileDescriptor
            let writeFD = pipe.fileHandleForWriting.fileDescriptor
            fdsToProtect.append(readFD)
            fdsToProtect.append(writeFD)
            if writeFD >= 0 {
                _ = Darwin.fcntl(writeFD, F_SETNOSIGPIPE, 1)
            }
            inPipe = pipe
        } else {
            inPipe = nil
        }

        for fd in fdsToProtect where fd >= 0 {
            let flags = Darwin.fcntl(fd, F_GETFD)
            if flags >= 0 {
                _ = Darwin.fcntl(fd, F_SETFD, flags | FD_CLOEXEC)
            }
        }
        process.standardOutput = outPipe
        process.standardError = errPipe
        if let inPipe {
            process.standardInput = inPipe
        }

        let exitSemaphore = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in
            exitSemaphore.signal()
        }

        try Self.spawnLock.withLock {
            try process.run()
        }

        // Drain stdout/stderr and feed stdin concurrently before exit sync to avoid pipe deadlocks.
        let group = DispatchGroup()
        let outBox = LockedDataBox()
        let errBox = LockedDataBox()

        if let inPipe, let inputData = standardInput {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer {
                    try? inPipe.fileHandleForWriting.close()
                    group.leave()
                }
                if !inputData.isEmpty {
                    try? inPipe.fileHandleForWriting.write(contentsOf: inputData)
                }
            }
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let data = outPipe.fileHandleForReading.readDataToEndOfFile()
            outBox.set(data)
            group.leave()
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let data = errPipe.fileHandleForReading.readDataToEndOfFile()
            errBox.set(data)
            group.leave()
        }

        if timeoutSeconds > 0 {
            if exitSemaphore.wait(timeout: .now() + timeoutSeconds) == .timedOut {
                process.terminate()
                if exitSemaphore.wait(timeout: .now() + 0.5) == .timedOut {
                    _ = Darwin.kill(process.processIdentifier, SIGKILL)
                    _ = exitSemaphore.wait(timeout: .now() + 0.5)
                }
                _ = group.wait(timeout: .now() + 0.5)
                throw EnforcementError.commandFailed(
                    executable: executable,
                    exitCode: -1,
                    stderr: "Timed out after \(Int(timeoutSeconds))s"
                )
            }
        } else {
            exitSemaphore.wait()
        }

        _ = group.wait(timeout: .now() + 5.0)

        return CommandResult(
            exitCode: process.terminationStatus,
            stdout: String(decoding: outBox.get(), as: UTF8.self),
            stderr: String(decoding: errBox.get(), as: UTF8.self)
        )
    }
}

private final class LockedDataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func set(_ newValue: Data) {
        lock.lock()
        data = newValue
        lock.unlock()
    }

    func get() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return data
    }
}

/// Paths targeted by root enforcement drivers; overridable in tests.
public struct EnforcementEnvironment: Sendable {
    public let pfAnchorName: String
    public let pfAnchorURL: URL
    public let pfConfURL: URL
    public let dohBypassTableFileURL: URL
    public let vpnIPRangesTableFileURL: URL
    public let hostsURL: URL
    public let sudoersDropInURL: URL
    public let managedPreferencesDirectory: URL
    public let firefoxAppBundleURL: URL
    public let firefoxPoliciesURL: URL
    public let nativeMessagingManifestTargets: [NativeMessagingManifestTarget]
    public let mobileConfigDirectory: URL
    public let requiresRootForSystemPaths: Bool

    public struct NativeMessagingManifestTarget: Equatable, Sendable {
        public let url: URL
        public let isFirefox: Bool
        public init(url: URL, isFirefox: Bool) {
            self.url = url
            self.isFirefox = isFirefox
        }
    }

    public init(
        pfAnchorName: String,
        pfAnchorURL: URL,
        pfConfURL: URL,
        dohBypassTableFileURL: URL? = nil,
        vpnIPRangesTableFileURL: URL? = nil,
        hostsURL: URL,
        sudoersDropInURL: URL,
        managedPreferencesDirectory: URL,
        firefoxAppBundleURL: URL,
        firefoxPoliciesURL: URL,
        nativeMessagingManifestTargets: [NativeMessagingManifestTarget] = [],
        mobileConfigDirectory: URL,
        requiresRootForSystemPaths: Bool
    ) {
        self.pfAnchorName = pfAnchorName
        self.pfAnchorURL = pfAnchorURL
        self.pfConfURL = pfConfURL
        let resolvedDoHTable = dohBypassTableFileURL
            ?? mobileConfigDirectory.deletingLastPathComponent().appendingPathComponent("doh_bypass_ips.pf.txt", isDirectory: false)
        self.dohBypassTableFileURL = resolvedDoHTable
        self.vpnIPRangesTableFileURL = vpnIPRangesTableFileURL
            ?? resolvedDoHTable.deletingLastPathComponent().appendingPathComponent("vpn_ip_ranges.pf.txt", isDirectory: false)
        self.hostsURL = hostsURL
        self.sudoersDropInURL = sudoersDropInURL
        self.managedPreferencesDirectory = managedPreferencesDirectory
        self.firefoxAppBundleURL = firefoxAppBundleURL
        self.firefoxPoliciesURL = firefoxPoliciesURL
        self.nativeMessagingManifestTargets = nativeMessagingManifestTargets
        self.mobileConfigDirectory = mobileConfigDirectory
        self.requiresRootForSystemPaths = requiresRootForSystemPaths
    }

    public static func production(stateDirectoryURL: URL) -> EnforcementEnvironment {
        EnforcementEnvironment(
            pfAnchorName: "coreguard",
            pfAnchorURL: URL(fileURLWithPath: "/etc/pf.anchors/coreguard"),
            pfConfURL: URL(fileURLWithPath: "/etc/pf.conf"),
            dohBypassTableFileURL: stateDirectoryURL.appendingPathComponent("doh_bypass_ips.pf.txt", isDirectory: false),
            vpnIPRangesTableFileURL: stateDirectoryURL.appendingPathComponent("vpn_ip_ranges.pf.txt", isDirectory: false),
            hostsURL: URL(fileURLWithPath: "/etc/hosts"),
            sudoersDropInURL: URL(fileURLWithPath: "/etc/sudoers.d/coreguard"),
            managedPreferencesDirectory: URL(fileURLWithPath: "/Library/Managed Preferences", isDirectory: true),
            firefoxAppBundleURL: URL(fileURLWithPath: "/Applications/Firefox.app", isDirectory: true),
            firefoxPoliciesURL: URL(fileURLWithPath: "/Applications/Firefox.app/Contents/Resources/distribution/policies.json"),
            nativeMessagingManifestTargets: [
                NativeMessagingManifestTarget(url: URL(fileURLWithPath: "/Library/Google/Chrome/NativeMessagingHosts/\(CoreGuardPaths.nativeHostName).json"), isFirefox: false),
                NativeMessagingManifestTarget(url: URL(fileURLWithPath: "/Library/Microsoft/Edge/NativeMessagingHosts/\(CoreGuardPaths.nativeHostName).json"), isFirefox: false),
                NativeMessagingManifestTarget(url: URL(fileURLWithPath: "/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/\(CoreGuardPaths.nativeHostName).json"), isFirefox: false),
                NativeMessagingManifestTarget(url: URL(fileURLWithPath: "/Library/Application Support/Mozilla/NativeMessagingHosts/\(CoreGuardPaths.nativeHostName).json"), isFirefox: true),
            ],
            mobileConfigDirectory: stateDirectoryURL.appendingPathComponent("profiles", isDirectory: true),
            requiresRootForSystemPaths: true
        )
    }

    public static func testing(rootURL: URL) -> EnforcementEnvironment {
        let firefoxBundle = rootURL.appendingPathComponent("Applications/Firefox.app", isDirectory: true)
        return EnforcementEnvironment(
            pfAnchorName: "coreguard",
            pfAnchorURL: rootURL.appendingPathComponent("etc/pf.anchors/coreguard"),
            pfConfURL: rootURL.appendingPathComponent("etc/pf.conf"),
            dohBypassTableFileURL: rootURL.appendingPathComponent("state/doh_bypass_ips.pf.txt", isDirectory: false),
            vpnIPRangesTableFileURL: rootURL.appendingPathComponent("state/vpn_ip_ranges.pf.txt", isDirectory: false),
            hostsURL: rootURL.appendingPathComponent("etc/hosts"),
            sudoersDropInURL: rootURL.appendingPathComponent("etc/sudoers.d/coreguard"),
            managedPreferencesDirectory: rootURL.appendingPathComponent("Library/Managed Preferences", isDirectory: true),
            firefoxAppBundleURL: firefoxBundle,
            firefoxPoliciesURL: firefoxBundle.appendingPathComponent("Contents/Resources/distribution/policies.json"),
            nativeMessagingManifestTargets: [
                NativeMessagingManifestTarget(url: rootURL.appendingPathComponent("Library/Google/Chrome/NativeMessagingHosts/\(CoreGuardPaths.nativeHostName).json"), isFirefox: false),
                NativeMessagingManifestTarget(url: rootURL.appendingPathComponent("Library/Microsoft/Edge/NativeMessagingHosts/\(CoreGuardPaths.nativeHostName).json"), isFirefox: false),
                NativeMessagingManifestTarget(url: rootURL.appendingPathComponent("Library/Application Support/Mozilla/NativeMessagingHosts/\(CoreGuardPaths.nativeHostName).json"), isFirefox: true),
            ],
            mobileConfigDirectory: rootURL.appendingPathComponent("state/profiles", isDirectory: true),
            requiresRootForSystemPaths: false
        )
    }
}

/// Shared helper to atomically insert, update, or remove bounded CoreGuard blocks inside system files.
enum ManagedMarkerFile {
    @discardableResult
    static func upsert(
        in fileURL: URL,
        beginMarker: String,
        endMarker: String,
        body: String?,
        permissions: Int = 0o644,
        beforeWrite: (() -> Void)? = nil
    ) throws -> Bool {
        let existing = (try? String(contentsOf: fileURL, encoding: .utf8)) ?? ""
        let stripped = stripSection(from: existing, beginMarker: beginMarker, endMarker: endMarker)

        let desired: String
        if let body, !body.isEmpty {
            let normalizedBase = stripped.isEmpty
                ? ""
                : (stripped.hasSuffix("\n") ? stripped : stripped + "\n")
            desired = normalizedBase + beginMarker + "\n" + body + (body.hasSuffix("\n") ? "" : "\n") + endMarker + "\n"
        } else {
            desired = stripped
        }

        guard desired != existing else {
            return false
        }

        beforeWrite?()
        let parent = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        try Data(desired.utf8).write(to: fileURL, options: [.atomic])
        _ = Darwin.chmod(fileURL.path, mode_t(permissions))
        return true
    }

    static func stripSection(from content: String, beginMarker: String, endMarker: String) -> String {
        var output: [String] = []
        var skipping = false
        for line in content.split(separator: "\n", omittingEmptySubsequences: false).map(String.init) {
            if line == beginMarker {
                skipping = true
                continue
            }
            if line == endMarker {
                skipping = false
                continue
            }
            if !skipping {
                output.append(line)
            }
        }

        while output.last == "" && output.count > 1 {
            output.removeLast()
        }
        return output.joined(separator: "\n")
    }
}

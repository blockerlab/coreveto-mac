import Darwin
import Foundation
import OSLog

/// Kernel `kqueue` (`DispatchSource.makeFileSystemObjectSource`) watcher monitoring
/// CoreGuard's critical system enforcement files for external writes, deletes, renames,
/// or `chflags` attribute tampering, triggering near-instant (<150ms) self-healing.
public final class FileTamperWatcher: @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "kqueue")

    private struct Entry {
        let fd: Int32
        let dev: dev_t
        let ino: ino_t
        let source: any DispatchSourceFileSystemObject
    }

    private let watcherQueue = DispatchQueue(label: "com.blockerlab.coreguard.kqueue", qos: .userInitiated)
    private let lock = NSLock()
    private var entriesByPath: [String: Entry] = [:]
    private var suppressionDepth = 0
    private var suppressUntil: Date = .distantPast
    private var debounceWorkItem: DispatchWorkItem?
    private let onTamperDetected: @Sendable (String) -> Void

    public init(onTamperDetected: @escaping @Sendable (String) -> Void) {
        self.onTamperDetected = onTamperDetected
    }

    deinit {
        stopAll()
    }

    public func beginInternalWrite() {
        lock.withLock {
            suppressionDepth += 1
            debounceWorkItem?.cancel()
            debounceWorkItem = nil
        }
    }

    public func endInternalWrite(coolOffSeconds: TimeInterval = 0.02) {
        lock.withLock {
            suppressionDepth = max(0, suppressionDepth - 1)
            if suppressionDepth == 0 {
                debounceWorkItem?.cancel()
                debounceWorkItem = nil
                suppressUntil = max(suppressUntil, Date().addingTimeInterval(coolOffSeconds))
            }
        }
    }

    public func updateWatchedPaths(_ urls: [URL]) {
        let targetPaths = Array(Set(urls.map(\.path))).sorted()

        lock.withLock {
            let existingPaths = Set(entriesByPath.keys)
            let desiredPaths = Set(targetPaths)

            for removed in existingPaths.subtracting(desiredPaths) {
                if let entry = entriesByPath.removeValue(forKey: removed) {
                    entry.source.cancel()
                }
            }

            // Keep existing descriptors when the inode has not changed; only re-arm new or replaced inodes.
            for path in targetPaths {
                var fileStat = stat()
                guard lstat(path, &fileStat) == 0 else {
                    if let old = entriesByPath.removeValue(forKey: path) {
                        old.source.cancel()
                    }
                    continue
                }
                if let existing = entriesByPath[path],
                   existing.dev == fileStat.st_dev,
                   existing.ino == fileStat.st_ino
                {
                    continue
                }
                if let old = entriesByPath.removeValue(forKey: path) {
                    old.source.cancel()
                }
                let fd = Darwin.open(path, O_EVTONLY)
                guard fd >= 0 else { continue }

                let source = DispatchSource.makeFileSystemObjectSource(
                    fileDescriptor: fd,
                    eventMask: [.write, .delete, .rename, .attrib, .revoke],
                    queue: watcherQueue
                )
                source.setCancelHandler {
                    Darwin.close(fd)
                }
                source.setEventHandler { [weak self] in
                    self?.handleKernelEvent(forPath: path)
                }
                source.resume()
                entriesByPath[path] = Entry(
                    fd: fd,
                    dev: fileStat.st_dev,
                    ino: fileStat.st_ino,
                    source: source
                )
            }
        }
    }

    public func stopAll() {
        lock.withLock {
            debounceWorkItem?.cancel()
            debounceWorkItem = nil
            for (_, entry) in entriesByPath {
                entry.source.cancel()
            }
            entriesByPath.removeAll()
        }
    }

    private func handleKernelEvent(forPath path: String) {
        let suppressed = lock.withLock { () -> Bool in
            suppressionDepth > 0 || Date() < suppressUntil
        }
        guard !suppressed else { return }

        Self.logger.notice("Detected kqueue tamper event on \(path, privacy: .public)")

        lock.withLock {
            debounceWorkItem?.cancel()
            let callback = self.onTamperDetected
            let item = DispatchWorkItem { [weak self] in
                guard let self else { return }
                let stillSuppressed = self.lock.withLock {
                    self.suppressionDepth > 0 || Date() < self.suppressUntil
                }
                guard !stillSuppressed else { return }
                callback(path)
            }
            debounceWorkItem = item
            watcherQueue.asyncAfter(deadline: .now() + .milliseconds(120), execute: item)
        }
    }
}

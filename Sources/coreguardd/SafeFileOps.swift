import CorePolicy
import Darwin
import Foundation

/// Symlink-proof POSIX file operations using component-by-component `openat(..., O_NOFOLLOW)`,
/// `renameat`, `fchmod`, `fchown`, and `fchflags` so privileged daemon file mutations cannot be
/// redirected via symlinks or TOCTOU swaps.
public enum SafeFileOps {
    public enum SafeFileError: Error, Equatable, Sendable, LocalizedError {
        case invalidPath(String)
        case symlinkDetected(String)
        case posixError(operation: String, path: String, errnoValue: Int32)

        public var errorDescription: String? {
            switch self {
            case let .invalidPath(path):
                return "Invalid filesystem path: \(path)"
            case let .symlinkDetected(path):
                return "Refused privileged filesystem operation on symlink: \(path)"
            case let .posixError(op, path, code):
                let msg = String(cString: Darwin.strerror(code))
                return "\(op) failed at '\(path)': \(msg) (errno \(code))"
            }
        }
    }

    /// Normalizes `.` / `..` segments and canonicalizes ONLY Apple's standard top-level root symlinks
    /// (`/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`).
    /// Symlinks anywhere else in the tree are deliberately NOT resolved so `openat(..., O_NOFOLLOW)` fails closed.
    public static func canonicalizeAppleRootAliases(_ rawPath: String) -> String {
        let normalized = AppGroupKeyBuilder.normalizeLexicalPath(rawPath)
        if normalized == "/var" || normalized.hasPrefix("/var/") {
            return "/private" + normalized
        }
        if normalized == "/tmp" || normalized.hasPrefix("/tmp/") {
            return "/private" + normalized
        }
        if normalized == "/etc" || normalized.hasPrefix("/etc/") {
            return "/private" + normalized
        }
        return normalized
    }

    /// Opens an existing directory by walking every component from `/` with `O_NOFOLLOW | O_DIRECTORY`.
    /// Caller owns the returned file descriptor and must `Darwin.close` it.
    public static func openDirectoryNoFollow(path rawPath: String) throws -> Int32 {
        let path = canonicalizeAppleRootAliases(rawPath)
        guard path.hasPrefix("/") else {
            throw SafeFileError.invalidPath(rawPath)
        }
        let components = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        var currentFD = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard currentFD >= 0 else {
            throw SafeFileError.posixError(operation: "open(/)", path: "/", errnoValue: Darwin.errno)
        }

        var traversed = ""
        for component in components {
            if component == "." || component == ".." {
                Darwin.close(currentFD)
                throw SafeFileError.invalidPath(rawPath)
            }
            traversed += "/\(component)"
            let nextFD = Darwin.openat(currentFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            Darwin.close(currentFD)
            if nextFD < 0 {
                let err = Darwin.errno
                if err == ELOOP || err == ENOTDIR {
                    // Check lstat to provide a clear symlink diagnostic when applicable.
                    var st = Darwin.stat()
                    if Darwin.lstat(traversed, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK {
                        throw SafeFileError.symlinkDetected(traversed)
                    }
                }
                throw SafeFileError.posixError(operation: "openat", path: traversed, errnoValue: err)
            }
            currentFD = nextFD
        }

        if path != "/" {
            var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
            if Darwin.fcntl(currentFD, F_GETPATH, &pathBuf) == 0 {
                let realFDPath = String(decoding: pathBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                if realFDPath != path {
                    Darwin.close(currentFD)
                    throw SafeFileError.symlinkDetected("\(path) -> \(realFDPath)")
                }
            }
        }

        return currentFD
    }

    public static func withOpenDirectoryNoFollow<T>(path: String, _ body: (Int32) throws -> T) throws -> T {
        let fd = try openDirectoryNoFollow(path: path)
        defer { Darwin.close(fd) }
        return try body(fd)
    }

    /// Validates that every existing path component from `/` down to `rawPath` is non-symlink,
    /// creating any missing subdirectories via `mkdirat` + `openat(..., O_NOFOLLOW)`.
    public static func ensureDirectoryNoFollow(path rawPath: String, mode: mode_t = 0o755) throws {
        let path = canonicalizeAppleRootAliases(rawPath)
        guard path.hasPrefix("/") else {
            throw SafeFileError.invalidPath(rawPath)
        }
        let components = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        var currentFD = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard currentFD >= 0 else {
            throw SafeFileError.posixError(operation: "open(/)", path: "/", errnoValue: Darwin.errno)
        }

        var traversed = ""
        for component in components {
            if component == "." || component == ".." {
                Darwin.close(currentFD)
                throw SafeFileError.invalidPath(rawPath)
            }
            traversed += "/\(component)"
            var nextFD = Darwin.openat(currentFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            if nextFD < 0 && Darwin.errno == ENOENT {
                let mkRC = Darwin.mkdirat(currentFD, component, mode)
                if mkRC != 0 && Darwin.errno != EEXIST {
                    let err = Darwin.errno
                    Darwin.close(currentFD)
                    throw SafeFileError.posixError(operation: "mkdirat", path: traversed, errnoValue: err)
                }
                nextFD = Darwin.openat(currentFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            }
            Darwin.close(currentFD)
            if nextFD < 0 {
                let err = Darwin.errno
                if err == ELOOP || err == ENOTDIR {
                    var st = Darwin.stat()
                    if Darwin.lstat(traversed, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK {
                        throw SafeFileError.symlinkDetected(traversed)
                    }
                }
                throw SafeFileError.posixError(operation: "openat", path: traversed, errnoValue: err)
            }
            currentFD = nextFD
        }
        Darwin.close(currentFD)
    }

    /// Validates that an existing path (directory or regular file) has no symlink ancestors and is not itself a symlink.
    public static func validateNoSymlinks(atPath rawPath: String) throws {
        let path = canonicalizeAppleRootAliases(rawPath)
        guard path.hasPrefix("/") else {
            throw SafeFileError.invalidPath(rawPath)
        }
        let url = URL(fileURLWithPath: path)
        let parentPath = url.deletingLastPathComponent().path
        let leafName = url.lastPathComponent
        guard !leafName.isEmpty, leafName != "/" else {
            _ = try withOpenDirectoryNoFollow(path: path) { _ in }
            return
        }
        try withOpenDirectoryNoFollow(path: parentPath) { dirFD in
            var st = Darwin.stat()
            if Darwin.fstatat(dirFD, leafName, &st, AT_SYMLINK_NOFOLLOW) != 0 {
                let err = Darwin.errno
                throw SafeFileError.posixError(operation: "fstatat", path: path, errnoValue: err)
            }
            if (st.st_mode & S_IFMT) == S_IFLNK {
                throw SafeFileError.symlinkDetected(path)
            }
        }
    }

    /// Atomically writes `data` to `url` with restrictive creation permissions and `O_NOFOLLOW` protection
    /// across all ancestor directories and the leaf file itself.
    public static func writeFileAtomicNoFollow(data: Data, to url: URL, mode: mode_t) throws {
        let canonicalFile = canonicalizeAppleRootAliases(url.path)
        let fileURL = URL(fileURLWithPath: canonicalFile, isDirectory: false)
        let parentPath = fileURL.deletingLastPathComponent().path
        let fileName = fileURL.lastPathComponent
        guard !fileName.isEmpty, fileName != ".", fileName != ".." else {
            throw SafeFileError.invalidPath(url.path)
        }

        try withOpenDirectoryNoFollow(path: parentPath) { dirFD in
            var existingStat = Darwin.stat()
            if Darwin.fstatat(dirFD, fileName, &existingStat, AT_SYMLINK_NOFOLLOW) == 0,
               (existingStat.st_mode & S_IFMT) == S_IFLNK
            {
                throw SafeFileError.symlinkDetected(canonicalFile)
            }

            let tempName = ".\(fileName).coreguard-tmp-\(UUID().uuidString)"
            let tmpFD = Darwin.openat(
                dirFD,
                tempName,
                O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
                mode
            )
            guard tmpFD >= 0 else {
                throw SafeFileError.posixError(operation: "openat(temp)", path: canonicalFile, errnoValue: Darwin.errno)
            }

            var cleanupTemp = true
            defer {
                Darwin.close(tmpFD)
                if cleanupTemp {
                    _ = Darwin.unlinkat(dirFD, tempName, 0)
                }
            }

            try data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var written = 0
                while written < rawBuf.count {
                    let n = Darwin.write(tmpFD, base.advanced(by: written), rawBuf.count - written)
                    if n <= 0 {
                        if n < 0 && Darwin.errno == EINTR { continue }
                        throw SafeFileError.posixError(operation: "write", path: canonicalFile, errnoValue: Darwin.errno)
                    }
                    written += n
                }
            }

            if Darwin.fchmod(tmpFD, mode) != 0 {
                throw SafeFileError.posixError(operation: "fchmod", path: canonicalFile, errnoValue: Darwin.errno)
            }
            _ = Darwin.fsync(tmpFD)

            if Darwin.renameat(dirFD, tempName, dirFD, fileName) != 0 {
                throw SafeFileError.posixError(operation: "renameat", path: canonicalFile, errnoValue: Darwin.errno)
            }
            cleanupTemp = false
        }
    }

    public static func removeFileNoFollow(at url: URL) throws -> Bool {
        let canonicalFile = canonicalizeAppleRootAliases(url.path)
        let fileURL = URL(fileURLWithPath: canonicalFile, isDirectory: false)
        let parentPath = fileURL.deletingLastPathComponent().path
        let fileName = fileURL.lastPathComponent
        guard !fileName.isEmpty else { return false }

        return try withOpenDirectoryNoFollow(path: parentPath) { dirFD in
            var st = Darwin.stat()
            if Darwin.fstatat(dirFD, fileName, &st, AT_SYMLINK_NOFOLLOW) != 0 {
                if Darwin.errno == ENOENT { return false }
                throw SafeFileError.posixError(operation: "fstatat", path: canonicalFile, errnoValue: Darwin.errno)
            }
            if (st.st_mode & S_IFMT) == S_IFLNK {
                throw SafeFileError.symlinkDetected(canonicalFile)
            }
            if Darwin.unlinkat(dirFD, fileName, 0) != 0 {
                if Darwin.errno == ENOENT { return false }
                throw SafeFileError.posixError(operation: "unlinkat", path: canonicalFile, errnoValue: Darwin.errno)
            }
            return true
        }
    }

    public static func setSystemImmutableNoFollow(_ enabled: Bool, at url: URL, useSystemFlag: Bool) throws {
        let canonicalPath = canonicalizeAppleRootAliases(url.path)
        let targetURL = URL(fileURLWithPath: canonicalPath)
        let parentPath = targetURL.deletingLastPathComponent().path
        let leafName = targetURL.lastPathComponent
        guard !leafName.isEmpty else {
            throw SafeFileError.invalidPath(url.path)
        }

        try withOpenDirectoryNoFollow(path: parentPath) { dirFD in
            let fd = Darwin.openat(dirFD, leafName, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            if fd < 0 {
                let err = Darwin.errno
                if err == ELOOP {
                    throw SafeFileError.symlinkDetected(canonicalPath)
                }
                if !enabled && err == ENOENT {
                    return
                }
                throw SafeFileError.posixError(operation: "openat(fchflags)", path: canonicalPath, errnoValue: err)
            }
            defer { Darwin.close(fd) }

            var st = Darwin.stat()
            guard Darwin.fstat(fd, &st) == 0 else {
                throw SafeFileError.posixError(operation: "fstat", path: canonicalPath, errnoValue: Darwin.errno)
            }
            let flagBit = UInt32(useSystemFlag ? SF_IMMUTABLE : UF_IMMUTABLE)
            let updatedFlags = enabled ? (st.st_flags | flagBit) : (st.st_flags & ~flagBit)
            if updatedFlags != st.st_flags {
                if Darwin.fchflags(fd, updatedFlags) != 0 {
                    throw SafeFileError.posixError(operation: "fchflags", path: canonicalPath, errnoValue: Darwin.errno)
                }
            }
        }
    }

    public static func chownNoFollow(uid: uid_t, gid: gid_t, at url: URL) throws {
        let canonicalPath = canonicalizeAppleRootAliases(url.path)
        let targetURL = URL(fileURLWithPath: canonicalPath)
        let parentPath = targetURL.deletingLastPathComponent().path
        let leafName = targetURL.lastPathComponent
        guard !leafName.isEmpty else {
            throw SafeFileError.invalidPath(url.path)
        }

        try withOpenDirectoryNoFollow(path: parentPath) { dirFD in
            let fd = Darwin.openat(dirFD, leafName, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            if fd < 0 {
                let err = Darwin.errno
                if err == ELOOP {
                    throw SafeFileError.symlinkDetected(canonicalPath)
                }
                throw SafeFileError.posixError(operation: "openat(fchown)", path: canonicalPath, errnoValue: err)
            }
            defer { Darwin.close(fd) }

            if Darwin.fchown(fd, uid, gid) != 0 {
                throw SafeFileError.posixError(operation: "fchown", path: canonicalPath, errnoValue: Darwin.errno)
            }
        }
    }
}

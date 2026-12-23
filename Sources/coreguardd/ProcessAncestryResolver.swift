import CorePolicy
import Foundation

/// Clean-room parent-child process ancestry resolver inspired by host-firewall process-tree inspection.
/// Uses `(pid, startSec, startUsec)` monotonicity guards to defeat PID-reuse cycles.
public struct ProcessAncestryNode: Equatable, Sendable {
    public let pid: pid_t
    public let ppid: pid_t
    public let startSec: UInt64
    public let startUsec: UInt64
    public let processName: String
    public let displayName: String
    public let executablePath: String
    public let bundleIdentifier: String?
    public let appGroupKey: String
    public let hasQuarantineXattr: Bool
    public let isTransientDownloadLocation: Bool
    public let isBlockedOrUnmanagedBrowser: Bool
    public let isAllowedManagedBrowser: Bool
    public let isVerifiedAppleSystem: Bool

    public init(
        pid: pid_t,
        ppid: pid_t,
        startSec: UInt64 = 0,
        startUsec: UInt64 = 0,
        processName: String,
        displayName: String,
        executablePath: String,
        bundleIdentifier: String? = nil,
        appGroupKey: String = "",
        hasQuarantineXattr: Bool = false,
        isTransientDownloadLocation: Bool = false,
        isBlockedOrUnmanagedBrowser: Bool = false,
        isAllowedManagedBrowser: Bool = false,
        isVerifiedAppleSystem: Bool = false
    ) {
        self.pid = pid
        self.ppid = ppid
        self.startSec = startSec
        self.startUsec = startUsec
        self.processName = processName
        self.displayName = displayName
        self.executablePath = executablePath
        self.bundleIdentifier = bundleIdentifier
        self.appGroupKey = appGroupKey
        self.hasQuarantineXattr = hasQuarantineXattr
        self.isTransientDownloadLocation = isTransientDownloadLocation
        self.isBlockedOrUnmanagedBrowser = isBlockedOrUnmanagedBrowser
        self.isAllowedManagedBrowser = isAllowedManagedBrowser
        self.isVerifiedAppleSystem = isVerifiedAppleSystem
    }
}

public struct ProcessAncestryChain: Equatable, Sendable {
    public static let empty = ProcessAncestryChain(ancestors: [])

    /// Ordered immediate-parent -> rootward (excluding `launchd` PID 1 and the child itself).
    public let ancestors: [ProcessAncestryNode]

    public init(ancestors: [ProcessAncestryNode]) {
        self.ancestors = ancestors
    }

    public static let wrapperProcessNamesLower: Set<String> = [
        "zsh", "bash", "sh", "dash", "fish", "tcsh", "csh",
        "env", "sudo", "nohup", "caffeinate", "open", "osascript",
        "python", "python3", "perl", "ruby", "node", "xargs",
    ]

    public var nearestNonWrapperParent: ProcessAncestryNode? {
        for node in ancestors {
            let lowered = node.processName.lowercased()
            if !Self.wrapperProcessNamesLower.contains(lowered) {
                return node
            }
        }
        return ancestors.first
    }

    public var hasQuarantinedOrTransientAncestor: Bool {
        ancestors.contains { $0.hasQuarantineXattr || $0.isTransientDownloadLocation }
    }

    public var hasUnmanagedBrowserAncestor: Bool {
        ancestors.contains { $0.isBlockedOrUnmanagedBrowser && !$0.isAllowedManagedBrowser }
    }

    public func isDescendantOfManagedBrowser(matchingExecutablePath path: String) -> Bool {
        let target = path.lowercased()
        return ancestors.contains { $0.isAllowedManagedBrowser && $0.executablePath.lowercased() == target }
    }

    /// Concise root-to-parent display string (e.g., `"Terminal → zsh → python3"`), collapsing consecutive duplicates.
    public var displayChain: String? {
        guard !ancestors.isEmpty else { return nil }
        var labels: [String] = []
        for node in ancestors.reversed() {
            let label = node.displayName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !label.isEmpty else { continue }
            if labels.last?.lowercased() != label.lowercased() {
                labels.append(label)
            }
        }
        guard !labels.isEmpty else { return nil }
        if labels.count > 5 {
            labels = Array(labels.suffix(5))
        }
        return labels.joined(separator: " → ")
    }
}

public enum ProcessAncestryResolver {
    public static func resolve(
        for pid: pid_t,
        in processTable: [pid_t: ProcessAncestryNode],
        maxDepth: Int = 16
    ) -> ProcessAncestryChain {
        guard maxDepth > 0, var current = processTable[pid] else {
            return .empty
        }
        var visited: Set<pid_t> = [current.pid]
        var ancestors: [ProcessAncestryNode] = []
        ancestors.reserveCapacity(min(maxDepth, 8))

        while ancestors.count < maxDepth {
            let parentPID = current.ppid
            guard parentPID > 1,
                  !visited.contains(parentPID),
                  let parent = processTable[parentPID]
            else {
                break
            }
            // Anti-PID-reuse monotonicity guard: parent cannot have started after child.
            if current.startSec > 0 && parent.startSec > 0 {
                if (parent.startSec, parent.startUsec) > (current.startSec, current.startUsec) {
                    break
                }
            }
            visited.insert(parent.pid)
            ancestors.append(parent)
            current = parent
        }

        return ProcessAncestryChain(ancestors: ancestors)
    }

    public static func makeNode(
        from proc: RunningProcessInfo,
        isBlockedOrUnmanagedBrowser: Bool = false,
        isAllowedManagedBrowser: Bool = false,
        isVerifiedAppleSystem: Bool = false
    ) -> ProcessAncestryNode {
        let display = proc.bundleDisplayName ?? proc.bundleName ?? proc.processName
        let groupKey = AppGroupKeyBuilder.computeGroupKey(
            executablePath: proc.executablePath,
            signingIdentifier: proc.signingIdentifier,
            bundleIdentifier: proc.bundleIdentifier,
            isValidCodeSignature: proc.hasValidCodeSignature,
            isTrustedSigningAuthority: proc.hasTrustedSigningAuthorityEffective
        )
        return ProcessAncestryNode(
            pid: proc.pid,
            ppid: proc.ppid,
            startSec: proc.startSec,
            startUsec: proc.startUsec,
            processName: proc.processName,
            displayName: display,
            executablePath: proc.executablePath,
            bundleIdentifier: proc.bundleIdentifier,
            appGroupKey: groupKey,
            hasQuarantineXattr: proc.hasQuarantineXattr,
            isTransientDownloadLocation: AppBundleInspector.isTransientDownloadLocation(proc.executablePath),
            isBlockedOrUnmanagedBrowser: isBlockedOrUnmanagedBrowser,
            isAllowedManagedBrowser: isAllowedManagedBrowser,
            isVerifiedAppleSystem: isVerifiedAppleSystem
        )
    }
}

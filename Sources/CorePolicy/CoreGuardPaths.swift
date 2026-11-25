import Foundation

/// Canonical filesystem and IPC paths defined by the CoreGuard architecture.
public enum CoreGuardPaths {
    public static let daemonVersion = "1.0.0"
    public static let socketPath = "/var/run/coreguard.sock"
    public static let launchDaemonLabel = "com.blockerlab.coreguard"
    public static let launchAgentLabel = "com.blockerlab.coreguard.agent"
    public static let daemonBinaryPath = "/Library/PrivilegedHelperTools/coreguardd"
    public static let launchDaemonPlistPath = "/Library/LaunchDaemons/com.blockerlab.coreguard.plist"
    public static let launchAgentPlistPath = "/Library/LaunchAgents/com.blockerlab.coreguard.agent.plist"
    public static let stateDirectoryPath = "/Library/Application Support/CoreGuard"
    public static let stateFilePath = "/Library/Application Support/CoreGuard/state.json"
    public static let installedAppExecutableRecordPath = "/Library/Application Support/CoreGuard/installed-app-path.txt"
    public static let logsDirectoryPath = "/Library/Logs/CoreGuard"
    public static let pfAnchorPath = "/etc/pf.anchors/coreguard"
    public static let sudoersDropInPath = "/etc/sudoers.d/coreguard"
}

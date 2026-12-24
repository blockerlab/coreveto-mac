import CorePolicy
import Darwin
import Foundation

@_silgen_name("csops")
private func darwinCSOps(
    _ pid: pid_t,
    _ ops: UInt32,
    _ useraddr: UnsafeMutableRawPointer?,
    _ usersize: Int
) -> Int32

/// Reads live process command-line arguments and `DYLD_*` environment variables via `KERN_PROCARGS2`,
/// queries kernel dynamic code-signing flags via `csops(CS_OPS_STATUS)`, and enforces `BrowserLaunchFlagGuard`.
public enum ProcessArgsInspector {
    public static let csOpsStatus: UInt32 = 0
    public static let csValid: UInt32 = 0x0000_0001
    public static let csAdHoc: UInt32 = 0x0000_0002
    public static let csHard: UInt32 = 0x0000_0100
    public static let csKill: UInt32 = 0x0000_0200
    public static let csRuntime: UInt32 = 0x0001_0000
    public static let csDebugged: UInt32 = 0x1000_0000

    public static func readDynamicCSFlags(pid: pid_t) -> UInt32? {
        guard pid > 1 else { return nil }
        var flags: UInt32 = 0
        let rc = withUnsafeMutablePointer(to: &flags) { ptr in
            darwinCSOps(pid, csOpsStatus, ptr, MemoryLayout<UInt32>.size)
        }
        return rc == 0 ? flags : nil
    }

    public static func readProcessArgsAndEnv(pid: pid_t) -> (args: [String], env: [String: String])? {
        guard pid > 1 else { return nil }
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard Darwin.sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return nil
        }
        // Cap allocation at 1 MiB to protect daemon memory on extreme argv/envp processes.
        let boundedSize = min(size + 64, 1_048_576)
        var buffer = [UInt8](repeating: 0, count: boundedSize)
        var actualSize = boundedSize
        guard Darwin.sysctl(&mib, 3, &buffer, &actualSize, nil, 0) == 0,
              actualSize > MemoryLayout<Int32>.size
        else {
            return nil
        }
        return parseProcArgs2Buffer(Array(buffer.prefix(actualSize)))
    }

    /// Parses a raw `KERN_PROCARGS2` buffer into `(args, env)`.
    public static func parseProcArgs2Buffer(_ data: [UInt8]) -> (args: [String], env: [String: String])? {
        guard data.count >= 4 else { return nil }
        let argc = Int(
            UInt32(data[0])
                | (UInt32(data[1]) << 8)
                | (UInt32(data[2]) << 16)
                | (UInt32(data[3]) << 24)
        )
        guard argc >= 0, argc <= 4096 else { return nil }

        var offset = 4
        // Skip exec_path C-string
        while offset < data.count && data[offset] != 0 {
            offset += 1
        }
        // Skip NUL padding between exec_path and argv[0]
        while offset < data.count && data[offset] == 0 {
            offset += 1
        }

        var args: [String] = []
        args.reserveCapacity(min(argc, 64))
        for _ in 0..<argc {
            guard offset < data.count else { break }
            let start = offset
            while offset < data.count && data[offset] != 0 {
                offset += 1
            }
            let str = String(decoding: data[start..<offset], as: UTF8.self)
            args.append(str)
            if offset < data.count {
                offset += 1
            }
        }

        var env: [String: String] = [:]
        while offset < data.count {
            if data[offset] == 0 {
                offset += 1
                continue
            }
            let start = offset
            while offset < data.count && data[offset] != 0 {
                offset += 1
            }
            let entry = String(decoding: data[start..<offset], as: UTF8.self)
            if let eq = entry.firstIndex(of: "=") {
                let key = String(entry[..<eq])
                let value = String(entry[entry.index(after: eq)...])
                env[key] = value
            }
            if offset < data.count {
                offset += 1
            }
        }

        return (args, env)
    }

    public static func detectSuspiciousDyldEnv(
        env: [String: String],
        dynamicCSFlags: UInt32?,
        isHighRiskTarget: Bool = true,
        hadValidStaticSignature: Bool = true
    ) -> String? {
        let alwaysSuspiciousVars = [
            "DYLD_INSERT_LIBRARIES",
            "DYLD_FORCE_FLAT_NAMESPACE",
        ]
        let highRiskOnlyVars = [
            "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH",
        ]
        let varsToCheck = isHighRiskTarget
            ? (alwaysSuspiciousVars + highRiskOnlyVars)
            : alwaysSuspiciousVars
        let presentVars = varsToCheck.filter {
            !(env[$0]?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        }
        if !presentVars.isEmpty {
            let hasHardenedRuntime = ((dynamicCSFlags ?? 0) & csRuntime) != 0
            // Hardened Runtime (without allow-dyld-environment-variables) strips DYLD_* in dyld,
            // while non-hardened binaries honor them directly.
            if !hasHardenedRuntime || ((dynamicCSFlags ?? 0) & csDebugged) != 0 {
                return "Blocked \(presentVars.joined(separator: ", ")) environment injection"
            }
        }
        if let flags = dynamicCSFlags {
            if (isHighRiskTarget || hadValidStaticSignature) && (flags & csValid) == 0 {
                return "Blocked process with invalidated dynamic kernel code signature (CS_VALID cleared)"
            }
            if isHighRiskTarget && (flags & csDebugged) != 0 {
                return "Blocked debugged/injected process (CS_DEBUGGED set)"
            }
        }
        return nil
    }
}

/// Deterministic launch-flag guard for managed Chromium/Edge/Brave and Firefox browsers.
/// Mirrors Windows `BrowserLaunchFlagGuard` while verifying child-process exemptions (`--type=*` / `-contentproc`)
/// against `parentExecutablePath` so shells cannot spoof `--type=renderer`.
public enum BrowserLaunchFlagGuard {
    private static let alwaysBlockedChromiumFlags: Set<String> = [
        "--proxy-server",
        "--proxy-pac-url",
        "--proxy-auto-detect",
        "--proxy-bypass-list",
        "--no-proxy-server",
        "--host-resolver-rules",
        "--host-rules",
        "--dns-over-https-templates",
        "--force-dns-over-https",
        "--disable-web-security",
        "--ignore-certificate-errors",
        "--ignore-ssl-errors",
        "--remote-debugging-port",
        "--remote-debugging-pipe",
        "--remote-allow-origins",
    ]

    private static let extensionBypassChromiumFlags: Set<String> = [
        "--load-extension",
        "--disable-extensions",
        "--disable-extensions-except",
    ]

    private static let quicBypassChromiumFlags: Set<String> = [
        "--enable-quic",
        "--origin-to-force-quic-on",
    ]

    private static let blockedDohOrEchFeatureMarkers: [String] = [
        "dnsoverhttps",
        "asyncdns",
        "encryptedclienthello",
        "usednshttpssvcb",
    ]

    public static func isGuardActive(_ config: PolicyConfiguration) -> Bool {
        let bh = config.browserHardening
        return bh.managedBrowsersEnabled
            || bh.blockInternalBrowserEscapeRoutes
            || bh.blockUnapprovedExtensions
            || bh.disableDeveloperTools
            || config.dns.enforcementEnabled
            || config.dns.blockQUICAndDoHBypassIPs
            || config.shields.blockVPNAndProxyAppsWhenLocked
    }

    public static func evaluate(
        executablePath: String,
        bundleIdentifier: String?,
        signingIdentifier: String?,
        args: [String],
        parentExecutablePath: String?,
        config: PolicyConfiguration
    ) -> String? {
        guard args.count > 1, isGuardActive(config) else {
            return nil
        }

        guard let browserKind = resolveBrowserKind(
            executablePath: executablePath,
            bundleIdentifier: bundleIdentifier,
            signingIdentifier: signingIdentifier
        ) else {
            return nil
        }

        if isVerifiedBrowserChildProcess(
            args: args,
            browserKind: browserKind,
            executablePath: executablePath,
            parentExecutablePath: parentExecutablePath
        ) {
            return nil
        }

        let bh = config.browserHardening
        let enforceExtensionFlags = bh.managedBrowsersEnabled
            && (bh.blockUnapprovedExtensions || !bh.forceExtensions.isEmpty || bh.blockInternalBrowserEscapeRoutes)
        let enforceQuicAndDohFlags = config.dns.enforcementEnabled
            || config.dns.blockQUICAndDoHBypassIPs
            || config.dns.firewallMode != .standard
            || bh.forceBrowserDoH
        let enforceQuicCLIBlock = enforceQuicAndDohFlags
            && !(config.dns.allowQUICCompatibilityOptOut && !config.dns.isEmergencyLockdownActive)
        let enforceDevToolsFlags = bh.managedBrowsersEnabled
            && (bh.disableDeveloperTools || bh.blockInternalBrowserEscapeRoutes)

        for rawArg in args.dropFirst() {
            let trimmed = rawArg.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let lower = trimmed.lowercased()

            if browserKind == .firefox {
                if bh.managedBrowsersEnabled || bh.blockInternalBrowserEscapeRoutes || bh.blockUnapprovedExtensions {
                    if lower == "-safe-mode" || lower == "--safe-mode" {
                        return "Firefox Safe Mode CLI launch blocked (-safe-mode)"
                    }
                    if lower == "-p" || lower.hasPrefix("-p=") || lower == "--profile" || lower.hasPrefix("--profile=") || lower == "-profilemanager" || lower == "-no-remote" {
                        return "Firefox profile-override CLI launch blocked (\(trimmed))"
                    }
                }
                if enforceDevToolsFlags && (lower == "-devtools" || lower == "-jsconsole" || lower == "-start-debugger-server" || lower.hasPrefix("--start-debugger-server")) {
                    return "Firefox debugger/devtools CLI flag blocked (\(trimmed))"
                }
                continue
            }

            // Chromium / Edge / Brave
            let flagName = lower.split(separator: "=", maxSplits: 1).first.map(String.init) ?? lower
            if alwaysBlockedChromiumFlags.contains(flagName) {
                return "Browser bypass CLI flag blocked (\(flagName))"
            }
            if enforceExtensionFlags && extensionBypassChromiumFlags.contains(flagName) {
                return "Browser extension-override CLI flag blocked (\(flagName))"
            }
            if enforceQuicCLIBlock && quicBypassChromiumFlags.contains(flagName) {
                return "Browser QUIC-override CLI flag blocked (\(flagName))"
            }
            if enforceQuicAndDohFlags && flagName == "--enable-features" {
                let featureValue = lower.split(separator: "=", maxSplits: 1).dropFirst().first.map(String.init) ?? ""
                if blockedDohOrEchFeatureMarkers.contains(where: { featureValue.contains($0) }) {
                    return "Browser DoH/ECH feature flag override blocked"
                }
            }
        }

        return nil
    }

    private enum BrowserFlagKind: Equatable {
        case chromium(bundleToken: String)
        case firefox
    }

    private static func resolveBrowserKind(
        executablePath: String,
        bundleIdentifier: String?,
        signingIdentifier: String?
    ) -> BrowserFlagKind? {
        let ids = [signingIdentifier, bundleIdentifier]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        for id in ids {
            if id == "org.mozilla.firefox" || id.hasPrefix("org.mozilla.firefox") {
                return .firefox
            }
            if id == "com.google.chrome" || id.hasPrefix("com.google.chrome.") {
                return .chromium(bundleToken: "/google chrome.app/")
            }
            if id == "com.microsoft.edgemac" || id.hasPrefix("com.microsoft.edgemac.") {
                return .chromium(bundleToken: "/microsoft edge.app/")
            }
            if id == "com.brave.browser" || id.hasPrefix("com.brave.browser.") {
                return .chromium(bundleToken: "/brave browser.app/")
            }
        }
        let lowerPath = executablePath.lowercased()
        if lowerPath.contains("/firefox.app/contents/macos/") {
            return .firefox
        }
        if lowerPath.contains("/google chrome.app/contents/") {
            return .chromium(bundleToken: "/google chrome.app/")
        }
        if lowerPath.contains("/microsoft edge.app/contents/") {
            return .chromium(bundleToken: "/microsoft edge.app/")
        }
        if lowerPath.contains("/brave browser.app/contents/") {
            return .chromium(bundleToken: "/brave browser.app/")
        }
        return nil
    }

    private static func isVerifiedBrowserChildProcess(
        args: [String],
        browserKind: BrowserFlagKind,
        executablePath: String,
        parentExecutablePath: String?
    ) -> Bool {
        guard let parentPath = parentExecutablePath?.lowercased(), !parentPath.isEmpty else {
            return false
        }
        let hasChildFlag: Bool
        switch browserKind {
        case .firefox:
            hasChildFlag = args.dropFirst().contains { $0.lowercased() == "-contentproc" }
            return hasChildFlag && parentPath.contains("/firefox.app/contents/")
        case let .chromium(bundleToken):
            hasChildFlag = args.dropFirst().contains { $0.lowercased().hasPrefix("--type=") }
            return hasChildFlag && (parentPath == executablePath.lowercased() || parentPath.contains(bundleToken))
        }
    }
}

/// Surgical SSH tunnel-flag guard inspecting `KERN_PROCARGS2` argv to block
/// dynamic SOCKS proxies (`-D`), local/remote port-forwards (`-L`/`-R`),
/// TUN/TAP VPN tunnels (`-w`), matching `-o` config directives, and `sshuttle`
/// without blocking normal `ssh` sessions, `ProxyJump` (`-J`/`-W`), or remote commands.
public enum SSHTunnelFlagGuard {
    private static let sshFlagsWithArgument: Set<Character> = [
        "B", "b", "c", "D", "E", "e", "F", "I", "i", "J",
        "L", "l", "M", "m", "O", "o", "P", "p", "Q", "R",
        "S", "W", "w",
    ]

    public static func isGuardActive(_ config: PolicyConfiguration) -> Bool {
        config.shields.blockSSHTunnelsWhenLocked
    }

    public static func isSSHExecutable(_ executablePath: String) -> Bool {
        let base = URL(fileURLWithPath: executablePath).lastPathComponent.lowercased()
        return base == "ssh" || base == "autossh" || base == "sshuttle"
    }

    public static func evaluate(
        executablePath: String,
        args: [String],
        config: PolicyConfiguration
    ) -> String? {
        guard isGuardActive(config), isSSHExecutable(executablePath) else {
            return nil
        }

        let base = URL(fileURLWithPath: executablePath).lastPathComponent.lowercased()
        if base == "sshuttle" {
            return "SSH VPN tunnel (sshuttle)"
        }

        guard args.count > 1 else {
            return nil
        }

        var i = 1
        while i < args.count {
            let arg = args[i]
            if arg == "--" || arg == "-" || !arg.hasPrefix("-") {
                // Destination host or end-of-options reached; remaining tokens are remote command args.
                break
            }

            let chars = Array(arg.dropFirst())
            var charIdx = 0
            while charIdx < chars.count {
                let ch = chars[charIdx]
                switch ch {
                case "D":
                    return "SSH dynamic SOCKS proxy (-D)"
                case "L":
                    return "SSH local port-forward tunnel (-L)"
                case "R":
                    return "SSH remote port-forward tunnel (-R)"
                case "w":
                    return "SSH TUN/TAP VPN tunnel (-w)"
                case "o":
                    let optionValue: String
                    if charIdx + 1 < chars.count {
                        optionValue = String(chars[(charIdx + 1)...])
                    } else if i + 1 < args.count {
                        i += 1
                        optionValue = args[i]
                    } else {
                        optionValue = ""
                    }
                    if let violation = evaluateSSHOption(optionValue) {
                        return violation
                    }
                    charIdx = chars.count
                default:
                    if sshFlagsWithArgument.contains(ch) {
                        if charIdx + 1 < chars.count {
                            // Attached argument value (e.g. -p2222, -i/Users/me/L_key); ignore remaining chars.
                            charIdx = chars.count
                        } else {
                            // Consume separate argument token.
                            i += 1
                            charIdx = chars.count
                        }
                    } else {
                        charIdx += 1
                    }
                }
            }

            i += 1
        }

        return nil
    }

    private static func evaluateSSHOption(_ rawOption: String) -> String? {
        let trimmed = rawOption.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let key: String
        let value: String
        if let eqIndex = trimmed.firstIndex(of: "=") {
            key = trimmed[..<eqIndex].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            value = trimmed[trimmed.index(after: eqIndex)...].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        } else if let wsIndex = trimmed.firstIndex(where: { $0.isWhitespace }) {
            key = trimmed[..<wsIndex].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            value = trimmed[wsIndex...].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        } else {
            return nil
        }

        switch key {
        case "dynamicforward":
            return (value != "none" && !value.isEmpty) ? "SSH dynamic SOCKS proxy (-o DynamicForward)" : nil
        case "localforward":
            return (value != "none" && !value.isEmpty) ? "SSH local port-forward tunnel (-o LocalForward)" : nil
        case "remoteforward":
            return (value != "none" && !value.isEmpty) ? "SSH remote port-forward tunnel (-o RemoteForward)" : nil
        case "tunnel":
            return (value != "no" && !value.isEmpty) ? "SSH TUN/TAP VPN tunnel (-o Tunnel)" : nil
        default:
            return nil
        }
    }
}

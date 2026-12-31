import CorePolicy
import Darwin
import Foundation

/// Manages `/etc/pf.anchors/coreguard` and `/etc/pf.conf` anchor wiring for DNS lock,
/// QUIC/DoH anti-bypass, Allowlist-Only mode, and Internet Blackout curfews.
public struct PFAnchorManager: Sendable {
    public static let knownUnfilteredDoHIPs: [String] = [
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.10",
        "149.112.112.10",
        "208.67.222.222",
        "208.67.220.220",
        "45.90.28.0",
        "45.90.30.0",
        "2a07:a8c0::",
        "2a07:a8c1::",
        "94.140.14.14",
        "94.140.15.15",
        "94.140.14.140",
        "94.140.14.141",
        "2a10:50c0::ad1:ff",
        "2a10:50c0::ad2:ff",
        "185.228.168.9",
        "185.228.169.9",
        "185.228.168.10",
        "185.228.169.10",
        "185.228.169.11",
        "185.228.168.168",
        "185.228.169.168",
        "2a0d:2a00:1::",
        "2a0d:2a00:2::",
        "2a0d:2a00:1::1",
        "2a0d:2a00:2::1",
        "2a0d:2a00:1::2",
        "2a0d:2a00:2::2",
        "76.76.2.0",
        "76.76.10.0",
        "76.76.2.1",
        "76.76.10.1",
        "76.76.2.2",
        "76.76.10.2",
        "76.76.2.3",
        "76.76.10.3",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2620:fe::fe",
        "2620:fe::9",
        "2620:fe::10",
        "2620:119:35::35",
        "2620:119:53::53",
    ]

    private static let beginMarker = "# BEGIN COREGUARD ANCHOR"
    private static let endMarker = "# END COREGUARD ANCHOR"
    private static let pfctlExecutable = "/sbin/pfctl"

    public static let pinnedSntpServerIPs: [String] = OnlineClockVerifier.pinnedSntpServers

    private let runner: any CommandExecuting
    private let fileFlags: any FileFlagControlling

    public init(
        runner: any CommandExecuting = ProcessCommandRunner(),
        fileFlags: any FileFlagControlling = DarwinFileFlagController()
    ) {
        self.runner = runner
        self.fileFlags = fileFlags
    }

    /// Validates that `address` is a well-formed IPv4 or IPv6 literal before embedding in a pf rule.
    public static func isValidIPAddress(_ address: String) -> Bool {
        canonicalIPAddress(address) != nil
    }

    /// Returns a canonical IPv4/IPv6 representation (`inet_pton` + `inet_ntop`) for exact comparison.
    public static func canonicalIPAddress(_ address: String) -> String? {
        IPCIDRValidator.canonicalIP(address)
    }

    /// Builds the baseline pf anchor ruleset allowing port 53/853 only to loopback and `allowedIPs`.
    public func generateAnchorRules(allowedIPs: [String]) throws -> String {
        let policy = DNSPolicy(
            enforcementEnabled: true,
            provider: .customDoH(displayName: "Custom", serverURL: "https://dns.example/dns-query", serverAddresses: allowedIPs),
            pfPortBlockEnabled: true,
            firewallMode: .standard,
            blockQUICAndDoHBypassIPs: false
        )
        return try generateAnchorRules(dnsPolicy: policy, scheduleActiveBlackout: false)
    }

    /// Builds the complete pf anchor ruleset including QUIC/DoH blocks, Allowlist-Only mode, or Blackout curfew.
    public func generateAnchorRules(
        dnsPolicy: DNSPolicy,
        scheduleActiveBlackout: Bool = false,
        dohBypassTableFilePath: String? = nil,
        vpnIPRangesTableFilePath: String? = nil,
        scopeActiveDoHToSystemResolver: Bool = false,
        blockVPNTunnelPorts: Bool = false,
        youtubeOverrideDNSIPs: [String] = [],
        allowRootAPNSForLocalMDM: Bool = false
    ) throws -> String {
        let cleaned = dnsPolicy.provider.serverAddresses.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard !cleaned.isEmpty else {
            throw EnforcementError.invalidIPAddress("<empty>")
        }
        for ip in cleaned where !Self.isValidIPAddress(ip) {
            throw EnforcementError.invalidIPAddress(ip)
        }

        let ipList = cleaned.joined(separator: ", ")
        var lines: [String] = [
            "# CoreGuard DNS & Firewall Anchor — managed by coreguardd",
            "pass quick on lo0 all",
            "table <coreguard_allowed_dns> persist { \(ipList) }",
            "pass out quick proto { tcp, udp } from any to <coreguard_allowed_dns> port { 53, 853 }",
            "block return out quick proto { tcp, udp } from any to any port { 53, 853 }",
            "block return out quick proto { tcp, udp } from any to any port { 784, 8853 }",
        ]
        if blockVPNTunnelPorts {
            lines.append("block return out quick proto { tcp, udp } from any to any port { 500, 1194, 1701, 1723, 4500, 51820 }")
        }
        if let vpnPath = vpnIPRangesTableFilePath,
           !vpnPath.isEmpty,
           !vpnPath.contains("\""),
           !vpnPath.contains("\n"),
           !vpnPath.contains("\r")
        {
            lines.append("table <coreguard_vpn_ip_ranges> persist file \"\(vpnPath)\"")
            lines.append("block return out quick proto { tcp, udp } from any to <coreguard_vpn_ip_ranges>")
        }

        let antiBypassActive = dnsPolicy.blockQUICAndDoHBypassIPs || dnsPolicy.firewallMode != .standard
        if antiBypassActive {
            let allowYouTubeOverride = !dnsPolicy.isEmergencyLockdownActive && !scheduleActiveBlackout
            if allowYouTubeOverride {
                let validOverrideIPs = Array(
                    Set(youtubeOverrideDNSIPs.compactMap { Self.canonicalIPAddress($0) })
                ).sorted()
                if !validOverrideIPs.isEmpty {
                    lines.append("table <coreguard_yt_override_dns> persist { \(validOverrideIPs.joined(separator: ", ")) }")
                    lines.append("pass out quick proto tcp from any to <coreguard_yt_override_dns> port 443 user root")
                    lines.append("pass out quick proto tcp from any to <coreguard_yt_override_dns> port 443 user _mdnsresponder")
                }
            }
            if !dnsPolicy.isEmergencyLockdownActive
                && !scheduleActiveBlackout
                && dnsPolicy.firewallMode != .internetBlackout
            {
                // Permit local macOS vmnet guest VMs (UTM / Virtualization.framework on bridge100..bridge103,
                // excluding Thunderbolt bridge0) to reach ONLY the configured filtered <coreguard_allowed_dns>
                // over DoH (TCP/443). Tagging inbound on the vmnet bridge survives NAT on en0 while keeping
                // host macOS user processes (UID 501) and all unfiltered DoH IPs strictly blocked.
                lines.append("pass in quick on { bridge100, bridge101, bridge102, bridge103 } proto tcp from any to <coreguard_allowed_dns> port 443 tag COREGUARD_VMNET")
                lines.append("pass out quick proto tcp from any to <coreguard_allowed_dns> port 443 tagged COREGUARD_VMNET")
            }
            let allowedCanonical = Set(
                (cleaned + youtubeOverrideDNSIPs).compactMap { Self.canonicalIPAddress($0) }
            )
            if let tablePath = dohBypassTableFilePath,
               !tablePath.isEmpty,
               !tablePath.contains("\""),
               !tablePath.contains("\n"),
               !tablePath.contains("\r")
            {
                lines.append("table <coreguard_doh_bypass_ips> persist file \"\(tablePath)\"")
                lines.append("block return out quick proto { tcp, udp } from any to <coreguard_doh_bypass_ips> port 443")
            } else {
                let rogueDoH = Self.knownUnfilteredDoHIPs.filter { ip in
                    guard let canonical = Self.canonicalIPAddress(ip) else { return false }
                    return !allowedCanonical.contains(canonical)
                }
                if !rogueDoH.isEmpty {
                    lines.append("table <coreguard_doh_bypass> persist { \(rogueDoH.joined(separator: ", ")) }")
                    lines.append("block return out quick proto { tcp, udp } from any to <coreguard_doh_bypass> port 443")
                }
            }
            let allowQUICOptOut = dnsPolicy.allowQUICCompatibilityOptOut
                && !dnsPolicy.isEmergencyLockdownActive
                && !scheduleActiveBlackout
            if !allowQUICOptOut {
                lines.append("block return out quick proto udp from any to any port 443")
            }

            if scopeActiveDoHToSystemResolver {
                lines.append("pass out quick proto tcp from any to <coreguard_allowed_dns> port 443 user root")
                lines.append("pass out quick proto tcp from any to <coreguard_allowed_dns> port 443 user _mdnsresponder")
                lines.append("block return out quick proto { tcp, udp } from any to <coreguard_allowed_dns> port 443")
            }
        }

        if dnsPolicy.firewallMode == .internetBlackout || scheduleActiveBlackout {
            if scopeActiveDoHToSystemResolver {
                lines.append("pass out quick proto tcp from any to <coreguard_allowed_dns> port 443 user root")
                lines.append("pass out quick proto tcp from any to <coreguard_allowed_dns> port 443 user _mdnsresponder")
            } else {
                lines.append("pass out quick proto tcp from any to <coreguard_allowed_dns> port 443")
            }
            lines.append("table <coreguard_sntp> persist { \(Self.pinnedSntpServerIPs.joined(separator: ", ")) }")
            lines.append("pass out quick proto udp from any to <coreguard_sntp> port 123 user root")
            if allowRootAPNSForLocalMDM {
                lines.append("table <coreguard_apns> persist { 17.0.0.0/8 }")
                lines.append("pass out quick proto tcp from any to <coreguard_apns> port { 443, 2197 } user root")
            }
            lines.append("block return out quick proto { tcp, udp } from any to any port { 80, 443 }")
            lines.append("pass quick proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv }")
            lines.append("pass out quick proto udp from any to any port { 67, 68, 546, 547 }")
            lines.append("block return out quick proto { tcp, udp } from any to any")
        } else if dnsPolicy.firewallMode == .allowlistOnly {
            let extraAllowedIPs = dnsPolicy.allowedDomains
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter(Self.isValidIPAddress)
                .sorted()
            let allowlistIPs = (cleaned + extraAllowedIPs).joined(separator: ", ")
            lines.append("table <coreguard_allowlist> persist { \(allowlistIPs) }")
            lines.append("table <coreguard_sntp> persist { \(Self.pinnedSntpServerIPs.joined(separator: ", ")) }")
            lines.append("pass out quick proto udp from any to <coreguard_sntp> port 123 user root")
            if allowRootAPNSForLocalMDM {
                lines.append("table <coreguard_apns> persist { 17.0.0.0/8 }")
                lines.append("pass out quick proto tcp from any to <coreguard_apns> port { 443, 2197 } user root")
            }
            lines.append("pass out quick proto tcp from any to <coreguard_allowlist> port { 80, 443 }")
            lines.append("block return out quick proto { tcp, udp } from any to any port { 80, 443 }")
            lines.append("pass quick proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv }")
            lines.append("pass out quick proto udp from any to any port { 67, 68, 546, 547 }")
            lines.append("block return out quick proto { tcp, udp } from any to any")
        }

        return lines.joined(separator: "\n")
    }

    public func sync(
        active: Bool,
        provider: DNSProvider,
        in env: EnforcementEnvironment
    ) throws {
        let policy = DNSPolicy(
            enforcementEnabled: active,
            provider: provider,
            pfPortBlockEnabled: active
        )
        try sync(active: active, dnsPolicy: policy, scheduleActiveBlackout: false, in: env)
    }

    /// Enables or flushes the pf firewall anchor according to `active` and `dnsPolicy`,
    /// returning `true` if external PF drift (`Status: Disabled`) was detected and self-healed.
    @discardableResult
    public func sync(
        active: Bool,
        dnsPolicy: DNSPolicy,
        scheduleActiveBlackout: Bool = false,
        dynamicDoHBypassIPs: [String] = [],
        dynamicVPNIPRanges: [String] = [],
        lockImmutable: Bool = false,
        scopeActiveDoHToSystemResolver: Bool = false,
        blockVPNTunnelPorts: Bool = false,
        youtubeOverrideDNSIPs: [String] = [],
        allowRootAPNSForLocalMDM: Bool = false,
        skipReloadIfUnchangedAndEnabled: Bool = false,
        in env: EnforcementEnvironment
    ) throws -> Bool {
        if active {
            var driftDetected = false
            let info = try? runner.run(executable: Self.pfctlExecutable, arguments: ["-s", "info"])
            if let info, info.stdout.localizedCaseInsensitiveContains("Status: Disabled") {
                driftDetected = true
            }

            let allowedCanonical = Set(
                (dnsPolicy.provider.serverAddresses + youtubeOverrideDNSIPs).compactMap { Self.canonicalIPAddress($0) }
            )
            let antiBypassActive = dnsPolicy.blockQUICAndDoHBypassIPs || dnsPolicy.firewallMode != .standard
            var resolvedTablePath: String?
            var dohTableChanged = false
            if antiBypassActive && !dynamicDoHBypassIPs.isEmpty {
                let mergedIPs = Array(
                    Set((Self.knownUnfilteredDoHIPs + dynamicDoHBypassIPs).compactMap { Self.canonicalIPAddress($0) })
                        .filter { !allowedCanonical.contains($0) }
                ).sorted()
                if !mergedIPs.isEmpty {
                    let tableDir = env.dohBypassTableFileURL.deletingLastPathComponent()
                    try FileManager.default.createDirectory(at: tableDir, withIntermediateDirectories: true)
                    let desiredTable = mergedIPs.joined(separator: "\n") + "\n"
                    let existingTable = try? String(contentsOf: env.dohBypassTableFileURL, encoding: .utf8)
                    if existingTable != desiredTable {
                        dohTableChanged = true
                        try? fileFlags.setSystemImmutable(false, at: env.dohBypassTableFileURL)
                        try Data(desiredTable.utf8).write(to: env.dohBypassTableFileURL, options: [.atomic])
                        _ = Darwin.chmod(env.dohBypassTableFileURL.path, 0o644)
                    }
                    resolvedTablePath = env.dohBypassTableFileURL.path
                }
            }

            var resolvedVPNTablePath: String?
            var vpnTableChanged = false
            let sanitizedVPNRanges = Array(
                Set(dynamicVPNIPRanges.compactMap { IPCIDRValidator.canonicalSafeBlockableEntry($0) })
                    .filter { !allowedCanonical.contains($0) }
            ).sorted()
            if !sanitizedVPNRanges.isEmpty {
                let tableDir = env.vpnIPRangesTableFileURL.deletingLastPathComponent()
                try FileManager.default.createDirectory(at: tableDir, withIntermediateDirectories: true)
                let desiredVPNTable = sanitizedVPNRanges.joined(separator: "\n") + "\n"
                let existingVPNTable = try? String(contentsOf: env.vpnIPRangesTableFileURL, encoding: .utf8)
                if existingVPNTable != desiredVPNTable {
                    vpnTableChanged = true
                    try? fileFlags.setSystemImmutable(false, at: env.vpnIPRangesTableFileURL)
                    try Data(desiredVPNTable.utf8).write(to: env.vpnIPRangesTableFileURL, options: [.atomic])
                    _ = Darwin.chmod(env.vpnIPRangesTableFileURL.path, 0o644)
                }
                resolvedVPNTablePath = env.vpnIPRangesTableFileURL.path
            } else if FileManager.default.fileExists(atPath: env.vpnIPRangesTableFileURL.path) {
                try? fileFlags.setSystemImmutable(false, at: env.vpnIPRangesTableFileURL)
                try? FileManager.default.removeItem(at: env.vpnIPRangesTableFileURL)
                vpnTableChanged = true
            }

            let rules = try generateAnchorRules(
                dnsPolicy: dnsPolicy,
                scheduleActiveBlackout: scheduleActiveBlackout,
                dohBypassTableFilePath: resolvedTablePath,
                vpnIPRangesTableFilePath: resolvedVPNTablePath,
                scopeActiveDoHToSystemResolver: scopeActiveDoHToSystemResolver,
                blockVPNTunnelPorts: blockVPNTunnelPorts,
                youtubeOverrideDNSIPs: youtubeOverrideDNSIPs,
                allowRootAPNSForLocalMDM: allowRootAPNSForLocalMDM
            )
            let anchorDir = env.pfAnchorURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: anchorDir, withIntermediateDirectories: true)

            let existingRules = try? String(contentsOf: env.pfAnchorURL, encoding: .utf8)
            let rulesChanged = existingRules != rules + "\n"
            if rulesChanged {
                try? fileFlags.setSystemImmutable(false, at: env.pfAnchorURL)
                try Data((rules + "\n").utf8).write(to: env.pfAnchorURL, options: [.atomic])
                _ = Darwin.chmod(env.pfAnchorURL.path, 0o644)
            }

            let anchorBlock = """
            anchor "\(env.pfAnchorName)"
            load anchor "\(env.pfAnchorName)" from "\(env.pfAnchorURL.path)"
            """
            let pfConfChanged = try ManagedMarkerFile.upsert(
                in: env.pfConfURL,
                beginMarker: Self.beginMarker,
                endMarker: Self.endMarker,
                body: anchorBlock,
                permissions: 0o644,
                beforeWrite: {
                    try? fileFlags.setSystemImmutable(false, at: env.pfConfURL)
                }
            )

            let pfInfoEnabled = info?.stdout.localizedCaseInsensitiveContains("Status: Enabled") == true
            if skipReloadIfUnchangedAndEnabled && pfInfoEnabled && !driftDetected && !rulesChanged && !pfConfChanged && !dohTableChanged && !vpnTableChanged {
                if lockImmutable {
                    try? fileFlags.setSystemImmutable(true, at: env.pfAnchorURL)
                    try? fileFlags.setSystemImmutable(true, at: env.pfConfURL)
                    if resolvedTablePath != nil {
                        try? fileFlags.setSystemImmutable(true, at: env.dohBypassTableFileURL)
                    }
                    if resolvedVPNTablePath != nil {
                        try? fileFlags.setSystemImmutable(true, at: env.vpnIPRangesTableFileURL)
                    }
                } else {
                    try? fileFlags.setSystemImmutable(false, at: env.pfAnchorURL)
                    try? fileFlags.setSystemImmutable(false, at: env.pfConfURL)
                    try? fileFlags.setSystemImmutable(false, at: env.dohBypassTableFileURL)
                    try? fileFlags.setSystemImmutable(false, at: env.vpnIPRangesTableFileURL)
                }
                return false
            }

            let checkResult = try runner.run(
                executable: Self.pfctlExecutable,
                arguments: ["-n", "-f", env.pfAnchorURL.path]
            )
            guard checkResult.exitCode == 0 else {
                throw EnforcementError.commandFailed(
                    executable: Self.pfctlExecutable,
                    exitCode: checkResult.exitCode,
                    stderr: checkResult.stderr
                )
            }

            let mainRules = try? runner.run(executable: Self.pfctlExecutable, arguments: ["-s", "rules"])
            let anchorMissingFromLiveRules = mainRules.map { !$0.stdout.contains("anchor \"\(env.pfAnchorName)\"") } ?? false
            if pfConfChanged || anchorMissingFromLiveRules {
                _ = try? runner.run(
                    executable: Self.pfctlExecutable,
                    arguments: ["-f", env.pfConfURL.path]
                )
            }

            let loadResult = try runner.run(
                executable: Self.pfctlExecutable,
                arguments: ["-a", env.pfAnchorName, "-f", env.pfAnchorURL.path]
            )
            guard loadResult.exitCode == 0 else {
                throw EnforcementError.commandFailed(
                    executable: Self.pfctlExecutable,
                    exitCode: loadResult.exitCode,
                    stderr: loadResult.stderr
                )
            }

            if rulesChanged || pfConfChanged || dohTableChanged || vpnTableChanged {
                _ = try? runner.run(executable: Self.pfctlExecutable, arguments: ["-F", "states"])
            }

            _ = try? runner.run(executable: Self.pfctlExecutable, arguments: ["-E"])

            if lockImmutable {
                try? fileFlags.setSystemImmutable(true, at: env.pfAnchorURL)
                try? fileFlags.setSystemImmutable(true, at: env.pfConfURL)
                if resolvedTablePath != nil {
                    try? fileFlags.setSystemImmutable(true, at: env.dohBypassTableFileURL)
                }
                if resolvedVPNTablePath != nil {
                    try? fileFlags.setSystemImmutable(true, at: env.vpnIPRangesTableFileURL)
                }
            } else {
                try? fileFlags.setSystemImmutable(false, at: env.pfAnchorURL)
                try? fileFlags.setSystemImmutable(false, at: env.pfConfURL)
                try? fileFlags.setSystemImmutable(false, at: env.dohBypassTableFileURL)
                try? fileFlags.setSystemImmutable(false, at: env.vpnIPRangesTableFileURL)
            }

            return driftDetected
        } else {
            try? fileFlags.setSystemImmutable(false, at: env.pfAnchorURL)
            try? fileFlags.setSystemImmutable(false, at: env.pfConfURL)
            try? fileFlags.setSystemImmutable(false, at: env.dohBypassTableFileURL)
            try? fileFlags.setSystemImmutable(false, at: env.vpnIPRangesTableFileURL)
            _ = try? runner.run(
                executable: Self.pfctlExecutable,
                arguments: ["-a", env.pfAnchorName, "-F", "all"]
            )
            return false
        }
    }

    /// Dynamically adds validated IPv4/IPv6 addresses for allowlisted domains into `<coreguard_allowlist>`.
    public func addAllowlistIPs(_ ips: [String], in env: EnforcementEnvironment) {
        let validIPs = Array(Set(ips.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter(Self.isValidIPAddress))).sorted()
        guard !validIPs.isEmpty else { return }
        _ = try? runner.run(
            executable: Self.pfctlExecutable,
            arguments: ["-a", env.pfAnchorName, "-t", "coreguard_allowlist", "-T", "add"] + validIPs
        )
    }

    /// Completely tears down the pf anchor and removes CoreGuard lines from `/etc/pf.conf`.
    public func teardown(in env: EnforcementEnvironment) throws {
        try? fileFlags.setSystemImmutable(false, at: env.pfAnchorURL)
        try? fileFlags.setSystemImmutable(false, at: env.pfConfURL)
        try? fileFlags.setSystemImmutable(false, at: env.dohBypassTableFileURL)
        try? fileFlags.setSystemImmutable(false, at: env.vpnIPRangesTableFileURL)
        _ = try? runner.run(
            executable: Self.pfctlExecutable,
            arguments: ["-a", env.pfAnchorName, "-F", "all"]
        )
        if FileManager.default.fileExists(atPath: env.pfAnchorURL.path) {
            try FileManager.default.removeItem(at: env.pfAnchorURL)
        }
        if FileManager.default.fileExists(atPath: env.dohBypassTableFileURL.path) {
            try FileManager.default.removeItem(at: env.dohBypassTableFileURL)
        }
        if FileManager.default.fileExists(atPath: env.vpnIPRangesTableFileURL.path) {
            try FileManager.default.removeItem(at: env.vpnIPRangesTableFileURL)
        }
        if FileManager.default.fileExists(atPath: env.pfConfURL.path) {
            _ = try ManagedMarkerFile.upsert(
                in: env.pfConfURL,
                beginMarker: Self.beginMarker,
                endMarker: Self.endMarker,
                body: nil,
                permissions: 0o644
            )
        }
    }
}

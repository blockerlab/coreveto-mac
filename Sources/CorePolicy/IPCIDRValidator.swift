import Darwin
import Foundation

/// Shared IPv4/IPv6 and CIDR canonicalization, SSRF host blocking, and PF safety validation.
public enum IPCIDRValidator: Sendable {
    private struct IPv4Range: Sendable {
        let network: UInt32
        let prefix: Int
    }

    private struct IPv6Range: Sendable {
        let bytes: [UInt8] // 16 bytes, big-endian
        let prefix: Int
    }

    private static let privateOrReservedIPv4: [IPv4Range] = [
        IPv4Range(network: 0x0000_0000, prefix: 8),   // 0.0.0.0/8 ("this" network)
        IPv4Range(network: 0x0A00_0000, prefix: 8),   // 10.0.0.0/8 (RFC1918)
        IPv4Range(network: 0x6440_0000, prefix: 10),  // 100.64.0.0/10 (CGNAT)
        IPv4Range(network: 0x7F00_0000, prefix: 8),   // 127.0.0.0/8 (loopback)
        IPv4Range(network: 0xA9FE_0000, prefix: 16),  // 169.254.0.0/16 (link-local)
        IPv4Range(network: 0xAC10_0000, prefix: 12),  // 172.16.0.0/12 (RFC1918)
        IPv4Range(network: 0xC0A8_0000, prefix: 16),  // 192.168.0.0/16 (RFC1918)
        IPv4Range(network: 0xE000_0000, prefix: 4),   // 224.0.0.0/4 (multicast)
        IPv4Range(network: 0xF000_0000, prefix: 4),   // 240.0.0.0/4 (reserved)
    ]

    private static let protectedPFIPv4: [IPv4Range] = privateOrReservedIPv4 + [
        IPv4Range(network: 0x1100_0000, prefix: 8),   // 17.0.0.0/8 (Apple APNs / system services)
    ]

    private static let privateOrReservedIPv6: [IPv6Range] = [
        IPv6Range(bytes: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], prefix: 128),      // ::/128
        IPv6Range(bytes: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], prefix: 128),      // ::1/128
        IPv6Range(bytes: [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], prefix: 10), // fe80::/10
        IPv6Range(bytes: [0xFC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], prefix: 7),     // fc00::/7
        IPv6Range(bytes: [0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], prefix: 8),     // ff00::/8
    ]

    /// Canonicalizes a single IPv4 or IPv6 literal address (rejects CIDRs and hostnames).
    public static func canonicalIP(_ address: String) -> String? {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("/") else { return nil }

        var addr4 = in_addr()
        if inet_pton(AF_INET, trimmed, &addr4) == 1 {
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &addr4, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { return nil }
            return String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }

        var addr6 = in6_addr()
        if inet_pton(AF_INET6, trimmed, &addr6) == 1 {
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
            return String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }

        return nil
    }

    /// Canonicalizes a single IPv4/IPv6 address or CIDR range, masking host bits to the network address.
    /// Single-host CIDRs (`/32` for IPv4, `/128` for IPv6) normalize to the bare canonical IP.
    public static func canonicalIPOrCIDR(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        if parts.count == 1 {
            return canonicalIP(String(parts[0]))
        }
        guard parts.count == 2 else { return nil }

        let ipPart = String(parts[0])
        let prefixPart = String(parts[1])
        guard !prefixPart.isEmpty, prefixPart.allSatisfy({ $0.isASCII && $0.isNumber }),
              let prefix = Int(prefixPart) else {
            return nil
        }

        if let v4 = parseIPv4(ipPart) {
            guard (0...32).contains(prefix) else { return nil }
            let masked = v4 & ipv4Mask(prefix: prefix)
            guard let canonical = formatIPv4(masked) else { return nil }
            return prefix == 32 ? canonical : "\(canonical)/\(prefix)"
        }

        if let v6 = parseIPv6(ipPart) {
            guard (0...128).contains(prefix) else { return nil }
            let masked = applyIPv6Mask(v6, prefix: prefix)
            guard let canonical = formatIPv6(masked) else { return nil }
            return prefix == 128 ? canonical : "\(canonical)/\(prefix)"
        }

        return nil
    }

    /// Returns true if a URL host is a loopback, link-local, RFC1918, CGNAT, multicast, reserved IP,
    /// or local hostname (`localhost`, `*.local`, `*.localhost`, `*.internal`, `*.home.arpa`).
    public static func isPrivateOrReservedHost(_ host: String) -> Bool {
        var cleaned = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if cleaned.hasPrefix("["), cleaned.hasSuffix("]"), cleaned.count >= 2 {
            cleaned.removeFirst()
            cleaned.removeLast()
        }
        if cleaned.hasSuffix(".") {
            cleaned.removeLast()
        }
        guard !cleaned.isEmpty else { return true }

        if cleaned == "localhost"
            || cleaned.hasSuffix(".local")
            || cleaned.hasSuffix(".localhost")
            || cleaned.hasSuffix(".internal")
            || cleaned.hasSuffix(".home.arpa")
        {
            return true
        }

        if let v4 = parseIPv4(cleaned) {
            return privateOrReservedIPv4.contains { ipv4Overlaps(v4, 32, $0.network, $0.prefix) }
        }

        if let v6 = parseIPv6(cleaned) {
            if let mappedV4 = extractIPv4MappedIPv6(v6) {
                return privateOrReservedIPv4.contains { ipv4Overlaps(mappedV4, 32, $0.network, $0.prefix) }
            }
            return privateOrReservedIPv6.contains { ipv6Overlaps(v6, 128, $0.bytes, $0.prefix) }
        }

        return false
    }

    /// Validates that an IP/CIDR entry is canonicalizable, not overly broad (IPv4 >= /8, IPv6 >= /16),
    /// and does not overlap any private/reserved range or Apple APNs (`17.0.0.0/8`).
    public static func isSafeBlockableIPOrCIDR(_ raw: String) -> Bool {
        canonicalSafeBlockableEntry(raw) != nil
    }

    /// Returns the canonical IP or CIDR string only if it passes all PF safety guardrails.
    public static func canonicalSafeBlockableEntry(_ raw: String) -> String? {
        guard let canonical = canonicalIPOrCIDR(raw) else { return nil }
        let parts = canonical.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let ipPart = String(parts[0])
        let explicitPrefix = parts.count == 2 ? Int(parts[1]) : nil

        if let v4 = parseIPv4(ipPart) {
            let prefix = explicitPrefix ?? 32
            guard prefix >= 8 else { return nil }
            let net = v4 & ipv4Mask(prefix: prefix)
            if protectedPFIPv4.contains(where: { ipv4Overlaps(net, prefix, $0.network, $0.prefix) }) {
                return nil
            }
            return canonical
        }

        if let v6 = parseIPv6(ipPart) {
            let prefix = explicitPrefix ?? 128
            guard prefix >= 16 else { return nil }
            let net = applyIPv6Mask(v6, prefix: prefix)
            if let mappedV4 = extractIPv4MappedIPv6(net) {
                let mappedPrefix = max(0, prefix - 96)
                guard mappedPrefix >= 8 else { return nil }
                if protectedPFIPv4.contains(where: { ipv4Overlaps(mappedV4, mappedPrefix, $0.network, $0.prefix) }) {
                    return nil
                }
            }
            if privateOrReservedIPv6.contains(where: { ipv6Overlaps(net, prefix, $0.bytes, $0.prefix) }) {
                return nil
            }
            return canonical
        }

        return nil
    }

    // MARK: - Low-Level Helpers

    private static func parseIPv4(_ str: String) -> UInt32? {
        var addr4 = in_addr()
        guard inet_pton(AF_INET, str, &addr4) == 1 else { return nil }
        return UInt32(bigEndian: addr4.s_addr)
    }

    private static func formatIPv4(_ hostOrder: UInt32) -> String? {
        var addr4 = in_addr(s_addr: hostOrder.bigEndian)
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr4, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { return nil }
        return String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func ipv4Mask(prefix: Int) -> UInt32 {
        if prefix <= 0 { return 0 }
        if prefix >= 32 { return 0xFFFF_FFFF }
        return 0xFFFF_FFFF << UInt32(32 - prefix)
    }

    private static func ipv4Overlaps(_ netA: UInt32, _ prefixA: Int, _ netB: UInt32, _ prefixB: Int) -> Bool {
        let minPrefix = min(prefixA, prefixB)
        let mask = ipv4Mask(prefix: minPrefix)
        return (netA & mask) == (netB & mask)
    }

    private static func parseIPv6(_ str: String) -> [UInt8]? {
        var addr6 = in6_addr()
        guard inet_pton(AF_INET6, str, &addr6) == 1 else { return nil }
        return withUnsafeBytes(of: &addr6) { Array($0) }
    }

    private static func formatIPv6(_ bytes: [UInt8]) -> String? {
        guard bytes.count == 16 else { return nil }
        var addr6 = in6_addr()
        withUnsafeMutableBytes(of: &addr6) { dest in
            dest.copyBytes(from: bytes)
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
        return String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func applyIPv6Mask(_ bytes: [UInt8], prefix: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        let clamped = max(0, min(128, prefix))
        let fullBytes = clamped / 8
        let remBits = clamped % 8
        for i in 0..<fullBytes {
            out[i] = bytes[i]
        }
        if remBits > 0, fullBytes < 16 {
            let mask = UInt8(0xFF) << UInt8(8 - remBits)
            out[fullBytes] = bytes[fullBytes] & mask
        }
        return out
    }

    private static func ipv6Overlaps(_ a: [UInt8], _ prefixA: Int, _ b: [UInt8], _ prefixB: Int) -> Bool {
        let minPrefix = min(prefixA, prefixB)
        return applyIPv6Mask(a, prefix: minPrefix) == applyIPv6Mask(b, prefix: minPrefix)
    }

    private static func extractIPv4MappedIPv6(_ bytes: [UInt8]) -> UInt32? {
        guard bytes.count == 16 else { return nil }
        let isMapped = bytes[0..<10].allSatisfy { $0 == 0 } && bytes[10] == 0xFF && bytes[11] == 0xFF
        guard isMapped else { return nil }
        return (UInt32(bytes[12]) << 24)
            | (UInt32(bytes[13]) << 16)
            | (UInt32(bytes[14]) << 8)
            | UInt32(bytes[15])
    }
}

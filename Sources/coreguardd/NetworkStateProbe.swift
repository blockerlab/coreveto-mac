import Darwin
import Foundation
import SystemConfiguration

/// Lightweight, zero-subprocess probes of active network interfaces and macOS global DNS state.
public enum NetworkStateProbe {
    /// Returns a deterministic fingerprint of all up, non-loopback IPv4/IPv6 interface addresses.
    public static func currentInterfaceFingerprint() -> String {
        var ifaddrsPtr: UnsafeMutablePointer<ifaddrs>?
        guard Darwin.getifaddrs(&ifaddrsPtr) == 0, let first = ifaddrsPtr else {
            return ""
        }
        defer { Darwin.freeifaddrs(ifaddrsPtr) }

        var entries: [String] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))

        while let ifa = cursor?.pointee {
            cursor = ifa.ifa_next
            let flags = ifa.ifa_flags
            guard (flags & UInt32(IFF_UP)) != 0,
                  (flags & UInt32(IFF_LOOPBACK)) == 0,
                  let addr = ifa.ifa_addr
            else {
                continue
            }
            let family = Int32(addr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else {
                continue
            }
            let sockLen: socklen_t = family == AF_INET
                ? socklen_t(MemoryLayout<sockaddr_in>.size)
                : socklen_t(MemoryLayout<sockaddr_in6>.size)
            let rc = hostBuffer.withUnsafeMutableBufferPointer { buf -> Int32 in
                guard let base = buf.baseAddress else { return -1 }
                return Darwin.getnameinfo(
                    addr,
                    sockLen,
                    base,
                    socklen_t(buf.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                )
            }
            guard rc == 0 else { continue }
            let ipString = hostBuffer.withUnsafeBufferPointer { buf -> String in
                let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                return String(decoding: bytes, as: UTF8.self)
            }
            let ifaceName = ifa.ifa_name.map { String(cString: $0) } ?? ""
            entries.append("\(ifaceName)=\(ipString)")
        }

        entries.sort()
        return entries.joined(separator: ";")
    }

    /// Reads the live system global DNS `ServerAddresses` from `SCDynamicStore` without spawning `networksetup`.
    public static func currentGlobalDNSServers() -> [String]? {
        guard let store = SCDynamicStoreCreate(nil, "com.blockerlab.coreguard.probe" as CFString, nil, nil),
              let dnsDict = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any],
              let servers = dnsDict["ServerAddresses"] as? [String]
        else {
            return nil
        }
        return servers
    }
}

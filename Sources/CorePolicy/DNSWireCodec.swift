import Darwin
import Foundation

public enum DNSRecordType {
    public static let a: UInt16 = 1
    public static let cname: UInt16 = 5
    public static let ptr: UInt16 = 12
    public static let mx: UInt16 = 15
    public static let txt: UInt16 = 16
    public static let aaaa: UInt16 = 28
    public static let opt: UInt16 = 41
    public static let svcb: UInt16 = 64
    public static let https: UInt16 = 65
    public static let any: UInt16 = 255
}

public enum DNSResponseCode {
    public static let noError: UInt8 = 0
    public static let formErr: UInt8 = 1
    public static let servFail: UInt8 = 2
    public static let nxDomain: UInt8 = 3
}

public struct DNSQueryInfo: Equatable, Sendable {
    public let transactionID: UInt16
    public let flags: UInt16
    public let qname: String
    public let qtype: UInt16
    public let qclass: UInt16
    public let questionEndOffset: Int
    public let ednsMaxUdpPayload: UInt16

    public init(
        transactionID: UInt16,
        flags: UInt16,
        qname: String,
        qtype: UInt16,
        qclass: UInt16,
        questionEndOffset: Int,
        ednsMaxUdpPayload: UInt16 = 512
    ) {
        self.transactionID = transactionID
        self.flags = flags
        self.qname = qname
        self.qtype = qtype
        self.qclass = qclass
        self.questionEndOffset = questionEndOffset
        self.ednsMaxUdpPayload = ednsMaxUdpPayload
    }
}

/// Pure RFC 1035 DNS wire-format parser and response synthesizer.
public enum DNSWireCodec {
    public static let headerSize = 12
    public static let minUdpPayload = 512

    public static func parseQuery(_ packet: Data) -> DNSQueryInfo? {
        let bytes = [UInt8](packet)
        guard bytes.count >= headerSize else { return nil }

        let txID = readUInt16(bytes, at: 0)
        let flags = readUInt16(bytes, at: 2)
        // Must be a standard query (QR == 0) with QDCOUNT >= 1.
        guard (flags & 0x8000) == 0 else { return nil }
        let qdCount = readUInt16(bytes, at: 4)
        guard qdCount >= 1 else { return nil }

        var offset = headerSize
        guard let qname = readDomainName(bytes, offset: &offset, maxAllowedPointer: bytes.count) else {
            return nil
        }
        guard offset + 4 <= bytes.count else { return nil }
        let qtype = readUInt16(bytes, at: offset)
        let qclass = readUInt16(bytes, at: offset + 2)
        let questionEndOffset = offset + 4

        let anCount = Int(readUInt16(bytes, at: 6))
        let nsCount = Int(readUInt16(bytes, at: 8))
        let arCount = Int(readUInt16(bytes, at: 10))
        let ednsMaxPayload = readEdnsMaxUdpPayload(
            bytes,
            qdCount: Int(qdCount),
            firstQuestionEndOffset: questionEndOffset,
            anCount: anCount,
            nsCount: nsCount,
            arCount: arCount
        )

        return DNSQueryInfo(
            transactionID: txID,
            flags: flags,
            qname: qname,
            qtype: qtype,
            qclass: qclass,
            questionEndOffset: questionEndOffset,
            ednsMaxUdpPayload: ednsMaxPayload
        )
    }

    public static func extractCnameTargets(_ response: Data) -> [String] {
        let bytes = [UInt8](response)
        guard bytes.count >= headerSize else { return [] }
        let qdCount = Int(readUInt16(bytes, at: 4))
        let anCount = Int(readUInt16(bytes, at: 6))
        guard anCount > 0 else { return [] }

        var offset = headerSize
        for _ in 0..<qdCount {
            guard skipDomainName(bytes, offset: &offset), offset + 4 <= bytes.count else {
                return []
            }
            offset += 4
        }

        var cnames: [String] = []
        for _ in 0..<anCount {
            guard skipDomainName(bytes, offset: &offset), offset + 10 <= bytes.count else {
                break
            }
            let rtype = readUInt16(bytes, at: offset)
            let rdlen = Int(readUInt16(bytes, at: offset + 8))
            offset += 10
            guard offset + rdlen <= bytes.count else { break }

            if rtype == DNSRecordType.cname {
                var rdataOffset = offset
                if let target = readDomainName(bytes, offset: &rdataOffset, maxAllowedPointer: offset + rdlen),
                   !target.isEmpty
                {
                    cnames.append(target)
                }
            }
            offset += rdlen
        }
        return cnames
    }

    public static func extractAnswerIPAddresses(_ response: Data) -> (ipv4s: [String], ipv6s: [String]) {
        let bytes = [UInt8](response)
        guard bytes.count >= headerSize else { return ([], []) }
        let qdCount = Int(readUInt16(bytes, at: 4))
        let anCount = Int(readUInt16(bytes, at: 6))
        guard anCount > 0 else { return ([], []) }

        var offset = headerSize
        for _ in 0..<qdCount {
            guard skipDomainName(bytes, offset: &offset), offset + 4 <= bytes.count else {
                return ([], [])
            }
            offset += 4
        }

        var ipv4s: [String] = []
        var ipv6s: [String] = []
        for _ in 0..<anCount {
            guard skipDomainName(bytes, offset: &offset), offset + 10 <= bytes.count else {
                break
            }
            let rtype = readUInt16(bytes, at: offset)
            let rdlen = Int(readUInt16(bytes, at: offset + 8))
            offset += 10
            guard offset + rdlen <= bytes.count else { break }

            if rtype == DNSRecordType.a && rdlen == 4 {
                ipv4s.append("\(bytes[offset]).\(bytes[offset + 1]).\(bytes[offset + 2]).\(bytes[offset + 3])")
            } else if rtype == DNSRecordType.aaaa && rdlen == 16 {
                var addr = in6_addr()
                _ = withUnsafeMutableBytes(of: &addr) { dst in
                    bytes[offset..<(offset + 16)].copyBytes(to: dst)
                }
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &addr, &buf, socklen_t(buf.count)) != nil {
                    let nul = buf.firstIndex(of: 0) ?? buf.count
                    let text = String(decoding: buf.prefix(nul).map { UInt8(bitPattern: $0) }, as: UTF8.self)
                    if !text.isEmpty {
                        ipv6s.append(text)
                    }
                }
            }
            offset += rdlen
        }
        return (ipv4s, ipv6s)
    }

    public static func extractMinimumAnswerTTL(_ response: Data) -> UInt32 {
        let bytes = [UInt8](response)
        guard bytes.count >= headerSize else { return 60 }
        let qdCount = Int(readUInt16(bytes, at: 4))
        let anCount = Int(readUInt16(bytes, at: 6))
        guard anCount > 0 else { return 30 }

        var offset = headerSize
        for _ in 0..<qdCount {
            guard skipDomainName(bytes, offset: &offset), offset + 4 <= bytes.count else {
                return 60
            }
            offset += 4
        }

        var minTTL = UInt32.max
        for _ in 0..<anCount {
            guard skipDomainName(bytes, offset: &offset), offset + 10 <= bytes.count else {
                break
            }
            let ttl = readUInt32(bytes, at: offset + 4)
            let rdlen = Int(readUInt16(bytes, at: offset + 8))
            offset += 10
            guard offset + rdlen <= bytes.count else { break }
            minTTL = min(minTTL, ttl)
            offset += rdlen
        }

        if minTTL == UInt32.max {
            return 60
        }
        return max(15, min(1800, minTTL))
    }

    public static func buildFormErrResponse(from packet: Data) -> Data? {
        guard packet.count >= headerSize else { return nil }
        var out = Data(repeating: 0, count: headerSize)
        out[0] = packet[0]
        out[1] = packet[1]
        out[2] = 0x80 | (packet[2] & 0x01)
        out[3] = DNSResponseCode.formErr
        return out
    }

    public static func buildEmptyResponse(for query: DNSQueryInfo, rcode: UInt8) -> Data {
        var out = Data(capacity: query.questionEndOffset)
        appendResponseHeader(
            to: &out,
            txID: query.transactionID,
            rdBit: (query.flags & 0x0100) != 0,
            tcBit: false,
            rcode: rcode,
            qdCount: 1,
            anCount: 0
        )
        appendQuestion(to: &out, query: query)
        return out
    }

    public static func buildBlockedResponse(for query: DNSQueryInfo, useNXDomain: Bool = true) -> Data {
        if useNXDomain {
            return buildEmptyResponse(for: query, rcode: DNSResponseCode.nxDomain)
        }
        if query.qtype == DNSRecordType.a {
            return buildAddressResponse(for: query, ipv4s: ["0.0.0.0"], ipv6s: [], ttl: 60)
        }
        if query.qtype == DNSRecordType.aaaa {
            return buildAddressResponse(for: query, ipv4s: [], ipv6s: ["::"], ttl: 60)
        }
        return buildEmptyResponse(for: query, rcode: DNSResponseCode.noError)
    }

    public static func buildAddressResponse(
        for query: DNSQueryInfo,
        ipv4s: [String],
        ipv6s: [String],
        ttl: UInt32 = 60
    ) -> Data {
        var v4Payloads: [[UInt8]] = []
        if query.qtype == DNSRecordType.a || query.qtype == DNSRecordType.any {
            v4Payloads = ipv4s.compactMap(encodeIPv4)
        }
        var v6Payloads: [[UInt8]] = []
        if query.qtype == DNSRecordType.aaaa || query.qtype == DNSRecordType.any {
            v6Payloads = ipv6s.compactMap(encodeIPv6)
        }

        let answerCount = UInt16(min(Int(UInt16.max), v4Payloads.count + v6Payloads.count))
        if answerCount == 0 {
            return buildEmptyResponse(for: query, rcode: DNSResponseCode.noError)
        }

        var out = Data(capacity: 256)
        appendResponseHeader(
            to: &out,
            txID: query.transactionID,
            rdBit: (query.flags & 0x0100) != 0,
            tcBit: false,
            rcode: DNSResponseCode.noError,
            qdCount: 1,
            anCount: answerCount
        )
        appendQuestion(to: &out, query: query)

        for v4 in v4Payloads {
            appendResourceRecord(to: &out, namePointer: 0xC00C, rtype: DNSRecordType.a, rclass: query.qclass, ttl: ttl, rdata: v4)
        }
        for v6 in v6Payloads {
            appendResourceRecord(to: &out, namePointer: 0xC00C, rtype: DNSRecordType.aaaa, rclass: query.qclass, ttl: ttl, rdata: v6)
        }
        return out
    }

    public static func buildCnameAndAddressResponse(
        for query: DNSQueryInfo,
        cnameTarget: String,
        ipv4s: [String],
        ipv6s: [String],
        ttl: UInt32 = 300
    ) -> Data {
        let encodedCname = encodeDomainName(cnameTarget)
        var v4Payloads: [[UInt8]] = []
        if query.qtype == DNSRecordType.a || query.qtype == DNSRecordType.any {
            v4Payloads = ipv4s.compactMap(encodeIPv4)
        }
        var v6Payloads: [[UInt8]] = []
        if query.qtype == DNSRecordType.aaaa || query.qtype == DNSRecordType.any {
            v6Payloads = ipv6s.compactMap(encodeIPv6)
        }

        let answerCount = UInt16(min(Int(UInt16.max), 1 + v4Payloads.count + v6Payloads.count))
        var out = Data(capacity: 256)
        appendResponseHeader(
            to: &out,
            txID: query.transactionID,
            rdBit: (query.flags & 0x0100) != 0,
            tcBit: false,
            rcode: DNSResponseCode.noError,
            qdCount: 1,
            anCount: answerCount
        )
        appendQuestion(to: &out, query: query)

        let cnameRrOffset = out.count
        let cnameRdataOffset = cnameRrOffset + 12 // 2B pointer + 2B type + 2B class + 4B ttl + 2B rdlen
        appendResourceRecord(
            to: &out,
            namePointer: 0xC00C,
            rtype: DNSRecordType.cname,
            rclass: query.qclass,
            ttl: ttl,
            rdata: encodedCname
        )

        if cnameRdataOffset <= 0x3FFF {
            let targetPtr = UInt16(0xC000 | cnameRdataOffset)
            for v4 in v4Payloads {
                appendResourceRecord(to: &out, namePointer: targetPtr, rtype: DNSRecordType.a, rclass: query.qclass, ttl: ttl, rdata: v4)
            }
            for v6 in v6Payloads {
                appendResourceRecord(to: &out, namePointer: targetPtr, rtype: DNSRecordType.aaaa, rclass: query.qclass, ttl: ttl, rdata: v6)
            }
        }
        return out
    }

    public static func buildTruncatedResponse(for query: DNSQueryInfo) -> Data {
        var out = Data(capacity: query.questionEndOffset)
        appendResponseHeader(
            to: &out,
            txID: query.transactionID,
            rdBit: (query.flags & 0x0100) != 0,
            tcBit: true,
            rcode: DNSResponseCode.noError,
            qdCount: 1,
            anCount: 0
        )
        appendQuestion(to: &out, query: query)
        return out
    }

    public static func rewriteTransactionID(_ packet: Data, to txID: UInt16) -> Data {
        guard packet.count >= 2 else { return packet }
        var copy = packet
        copy[0] = UInt8((txID >> 8) & 0xFF)
        copy[1] = UInt8(txID & 0xFF)
        return copy
    }

    /// Rewrites transaction ID and updates resource-record TTLs across Answer, Authority, and Additional sections.
    /// Never modifies EDNS0 `OPT` (type 41) pseudo-RR bytes, which encode extended RCODE/version/flags in the TTL slot.
    public static func rewriteTransactionIDAndTTLs(
        _ response: Data,
        transactionID: UInt16,
        ttlDecrement: UInt32? = nil,
        fixedTTL: UInt32? = nil
    ) -> Data {
        let base = rewriteTransactionID(response, to: transactionID)
        guard ttlDecrement != nil || fixedTTL != nil else { return base }
        var bytes = [UInt8](base)
        guard bytes.count >= headerSize else { return base }

        let qdCount = Int(readUInt16(bytes, at: 4))
        let anCount = Int(readUInt16(bytes, at: 6))
        let nsCount = Int(readUInt16(bytes, at: 8))
        let arCount = Int(readUInt16(bytes, at: 10))
        let totalRRs = anCount + nsCount + arCount
        guard totalRRs > 0 else { return base }

        var offset = headerSize
        for _ in 0..<qdCount {
            guard skipDomainName(bytes, offset: &offset), offset + 4 <= bytes.count else {
                return base
            }
            offset += 4
        }

        for _ in 0..<totalRRs {
            guard skipDomainName(bytes, offset: &offset), offset + 10 <= bytes.count else {
                return base
            }
            let rtype = readUInt16(bytes, at: offset)
            let ttlOffset = offset + 4
            let rdlen = Int(readUInt16(bytes, at: offset + 8))
            guard offset + 10 + rdlen <= bytes.count else {
                return base
            }

            if rtype != DNSRecordType.opt {
                let existingTTL = readUInt32(bytes, at: ttlOffset)
                let newTTL: UInt32
                if let fixedTTL {
                    let clampedFixed = max(1, fixedTTL)
                    newTTL = existingTTL == 0 ? clampedFixed : min(existingTTL, clampedFixed)
                } else if let ttlDecrement {
                    newTTL = existingTTL > ttlDecrement ? max(1, existingTTL - ttlDecrement) : 1
                } else {
                    newTTL = existingTTL
                }
                bytes[ttlOffset] = UInt8((newTTL >> 24) & 0xFF)
                bytes[ttlOffset + 1] = UInt8((newTTL >> 16) & 0xFF)
                bytes[ttlOffset + 2] = UInt8((newTTL >> 8) & 0xFF)
                bytes[ttlOffset + 3] = UInt8(newTTL & 0xFF)
            }

            offset += 10 + rdlen
        }

        return Data(bytes)
    }

    private static func readEdnsMaxUdpPayload(
        _ bytes: [UInt8],
        qdCount: Int,
        firstQuestionEndOffset: Int,
        anCount: Int,
        nsCount: Int,
        arCount: Int
    ) -> UInt16 {
        guard arCount > 0 else { return UInt16(minUdpPayload) }
        var offset = firstQuestionEndOffset
        for _ in 1..<qdCount {
            guard skipDomainName(bytes, offset: &offset), offset + 4 <= bytes.count else {
                return UInt16(minUdpPayload)
            }
            offset += 4
        }
        for _ in 0..<(anCount + nsCount) {
            guard skipDomainName(bytes, offset: &offset), offset + 10 <= bytes.count else {
                return UInt16(minUdpPayload)
            }
            let rdlen = Int(readUInt16(bytes, at: offset + 8))
            offset += 10 + rdlen
            guard offset <= bytes.count else { return UInt16(minUdpPayload) }
        }
        for _ in 0..<arCount {
            guard skipDomainName(bytes, offset: &offset), offset + 10 <= bytes.count else {
                return UInt16(minUdpPayload)
            }
            let rtype = readUInt16(bytes, at: offset)
            let rclass = readUInt16(bytes, at: offset + 2)
            let rdlen = Int(readUInt16(bytes, at: offset + 8))
            offset += 10 + rdlen
            guard offset <= bytes.count else { return UInt16(minUdpPayload) }
            if rtype == DNSRecordType.opt {
                return max(UInt16(minUdpPayload), rclass)
            }
        }
        return UInt16(minUdpPayload)
    }

    private static func readDomainName(_ bytes: [UInt8], offset: inout Int, maxAllowedPointer: Int) -> String? {
        var pos = offset
        var labels: [String] = []
        var jumps = 0
        var jumped = false
        var ceiling = maxAllowedPointer

        while pos < bytes.count {
            let len = bytes[pos]
            if len == 0 {
                pos += 1
                if !jumped {
                    offset = pos
                }
                return labels.joined(separator: ".")
            }

            if (len & 0xC0) == 0xC0 {
                guard pos + 1 < bytes.count else { return nil }
                let ptr = Int(((UInt16(len & 0x3F)) << 8) | UInt16(bytes[pos + 1]))
                // Strict backward pointer rule to defeat compression pointer loops.
                guard ptr >= headerSize, ptr < pos, ptr < ceiling else {
                    return nil
                }
                if !jumped {
                    offset = pos + 2
                    jumped = true
                }
                ceiling = ptr
                pos = ptr
                jumps += 1
                guard jumps <= 16 else { return nil }
                continue
            }

            guard (len & 0xC0) == 0, len <= 63 else {
                return nil
            }
            pos += 1
            let labelLen = Int(len)
            guard pos + labelLen <= bytes.count else { return nil }
            let label = String(decoding: bytes[pos..<(pos + labelLen)], as: UTF8.self)
            labels.append(label)
            pos += labelLen
            guard labels.count <= 127 else { return nil }
        }
        return nil
    }

    private static func skipDomainName(_ bytes: [UInt8], offset: inout Int) -> Bool {
        var pos = offset
        while pos < bytes.count {
            let len = bytes[pos]
            if len == 0 {
                offset = pos + 1
                return true
            }
            if (len & 0xC0) == 0xC0 {
                guard pos + 1 < bytes.count else { return false }
                offset = pos + 2
                return true
            }
            guard (len & 0xC0) == 0, len <= 63 else { return false }
            pos += 1 + Int(len)
        }
        return false
    }

    private static func encodeDomainName(_ name: String) -> [UInt8] {
        let cleaned = name.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .lowercased()
        guard !cleaned.isEmpty else { return [0] }
        var out: [UInt8] = []
        for label in cleaned.split(separator: ".", omittingEmptySubsequences: true) {
            let utf8 = Array(label.utf8)
            guard !utf8.isEmpty, utf8.count <= 63 else { continue }
            out.append(UInt8(utf8.count))
            out.append(contentsOf: utf8)
        }
        out.append(0)
        return out
    }

    private static func appendResponseHeader(
        to out: inout Data,
        txID: UInt16,
        rdBit: Bool,
        tcBit: Bool,
        rcode: UInt8,
        qdCount: UInt16,
        anCount: UInt16
    ) {
        appendUInt16(txID, to: &out)
        var b2: UInt8 = 0x80 // QR=1
        if rdBit { b2 |= 0x01 }
        if tcBit { b2 |= 0x02 }
        let b3: UInt8 = 0x80 | (rcode & 0x0F) // RA=1
        out.append(b2)
        out.append(b3)
        appendUInt16(qdCount, to: &out)
        appendUInt16(anCount, to: &out)
        appendUInt16(0, to: &out)
        appendUInt16(0, to: &out)
    }

    private static func appendQuestion(to out: inout Data, query: DNSQueryInfo) {
        out.append(contentsOf: encodeDomainName(query.qname))
        appendUInt16(query.qtype, to: &out)
        appendUInt16(query.qclass, to: &out)
    }

    private static func appendResourceRecord(
        to out: inout Data,
        namePointer: UInt16,
        rtype: UInt16,
        rclass: UInt16,
        ttl: UInt32,
        rdata: [UInt8]
    ) {
        appendUInt16(namePointer, to: &out)
        appendUInt16(rtype, to: &out)
        appendUInt16(rclass, to: &out)
        appendUInt32(ttl, to: &out)
        appendUInt16(UInt16(rdata.count), to: &out)
        out.append(contentsOf: rdata)
    }

    private static func encodeIPv4(_ address: String) -> [UInt8]? {
        var addr = in_addr()
        guard address.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else {
            return nil
        }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    private static func encodeIPv6(_ address: String) -> [UInt8]? {
        var addr = in6_addr()
        guard address.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else {
            return nil
        }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    private static func readUInt16(_ bytes: [UInt8], at offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    private static func readUInt32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    private static func appendUInt16(_ value: UInt16, to data: inout Data) {
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    private static func appendUInt32(_ value: UInt32, to data: inout Data) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }
}

import Foundation

/// Transport-Protokoll eines Pakets.
enum TransportProtocol: UInt8 {
    case icmp = 1
    case tcp = 6
    case udp = 17
}

/// Ein geparstes IP-Paket (IPv4 oder IPv6) aus dem TUN-Interface.
struct ParsedPacket {
    var isIPv6: Bool
    var srcIP: [UInt8]
    var dstIP: [UInt8]
    var transport: TransportProtocol
    /// Laenge des IP-Headers.
    var headerLength: Int
    /// Transport-Header + Nutzdaten.
    var transportData: Data
    /// Gesamtes Originalpaket.
    var data: Data

    var srcIPString: String { IPPacket.ipToString(srcIP) }
    var dstIPString: String { IPPacket.ipToString(dstIP) }
}

/// Parsen und Bauen von IPv4/IPv6-Paketen inkl. Pruefsummen.
enum IPPacket {

    static func parse(_ data: Data) -> ParsedPacket? {
        let bytes = [UInt8](data)
        guard bytes.count > 40 else { return nil }
        switch bytes[0] >> 4 {
        case 4:
            return parseIPv4(bytes, data)
        case 6:
            return parseIPv6(bytes, data)
        default:
            return nil
        }
    }

    private static func parseIPv4(_ bytes: [UInt8], _ data: Data) -> ParsedPacket? {
        guard bytes.count >= 20 else { return nil }
        let ihl = Int(bytes[0] & 0x0F) * 4
        guard ihl >= 20, bytes.count >= ihl else { return nil }

        // Keine fragmentierten Pakete unterstuetzen (Erstfragment reicht nicht
        // fuer Port-Filterung) - werden verworfen.
        let flagsFragment = (UInt16(bytes[6]) << 8) | UInt16(bytes[7])
        let fragmentOffset = flagsFragment & 0x1FFF
        let moreFragments = (flagsFragment & 0x2000) != 0
        if fragmentOffset != 0 || moreFragments { return nil }

        let proto = bytes[9]
        guard let transport = TransportProtocol(rawValue: proto), transport != .icmp else { return nil }
        let src = Array(bytes[12..<16])
        let dst = Array(bytes[16..<20])
        return ParsedPacket(
            isIPv6: false,
            srcIP: src,
            dstIP: dst,
            transport: transport,
            headerLength: ihl,
            transportData: data.subdata(in: ihl..<data.count),
            data: data
        )
    }

    private static func parseIPv6(_ bytes: [UInt8], _ data: Data) -> ParsedPacket? {
        guard bytes.count >= 40 else { return nil }
        var nextHeader = bytes[6]
        var offset = 40
        // Extension-Header ueberspringen (bis zu 8, dann verwerfen).
        var hops = 0
        while nextHeader != TransportProtocol.tcp.rawValue && nextHeader != TransportProtocol.udp.rawValue {
            guard hops < 8, bytes.count > offset + 1 else { return nil }
            switch nextHeader {
            case 0, 43, 60, 51: // Hop-by-Hop, Routing, Destination Options, AH
                let extLength = 8 + Int(bytes[offset + 1]) * 8
                guard bytes.count >= offset + extLength else { return nil }
                nextHeader = bytes[offset]
                offset += extLength
                hops += 1
            case 44: // Fragment
                return nil
            default:
                return nil
            }
        }
        guard let transport = TransportProtocol(rawValue: nextHeader) else { return nil }
        let src = Array(bytes[8..<24])
        let dst = Array(bytes[24..<40])
        return ParsedPacket(
            isIPv6: true,
            srcIP: src,
            dstIP: dst,
            transport: transport,
            headerLength: offset,
            transportData: data.subdata(in: offset..<data.count),
            data: data
        )
    }

    // MARK: - Paketbau (Richtung Client)

    /// Baut ein komplettes IP-Paket um ein Transport-Segment.
    static func buildPacket(srcIP: [UInt8], dstIP: [UInt8], isIPv6: Bool, transportSegment: Data) -> Data {
        return isIPv6
            ? buildIPv6(srcIP: srcIP, dstIP: dstIP, segment: transportSegment)
            : buildIPv4(srcIP: srcIP, dstIP: dstIP, segment: transportSegment)
    }

    private static func buildIPv4(srcIP: [UInt8], dstIP: [UInt8], segment: Data) -> Data {
        var packet = [UInt8]()
        packet.reserveCapacity(20 + segment.count)
        let totalLength = UInt16(20 + segment.count)
        packet.append(0x45)
        packet.append(0x00) // DSCP/ECN
        packet.append(UInt8(totalLength >> 8))
        packet.append(UInt8(totalLength & 0xFF))
        packet.append(0x00); packet.append(0x00) // Identification
        packet.append(0x40); packet.append(0x00) // DF-Flag, kein Offset
        packet.append(64)    // TTL
        packet.append(segment.first ?? 6) // Protokoll aus Segment (TCP/UDP)
        packet.append(0x00); packet.append(0x00) // Header-Checksum (später)
        packet.append(contentsOf: srcIP)
        packet.append(contentsOf: dstIP)

        let checksum = internetChecksum(packet)
        packet[10] = UInt8(checksum >> 8)
        packet[11] = UInt8(checksum & 0xFF)

        var data = Data(packet)
        data.append(segment)
        return data
    }

    private static func buildIPv6(srcIP: [UInt8], dstIP: [UInt8], segment: Data) -> Data {
        var packet = [UInt8]()
        packet.reserveCapacity(40 + segment.count)
        let payloadLength = UInt16(segment.count)
        packet.append(0x60)
        packet.append(0x00); packet.append(0x00); packet.append(0x00) // Traffic Class / Flow Label
        packet.append(UInt8(payloadLength >> 8))
        packet.append(UInt8(payloadLength & 0xFF))
        packet.append(segment.first ?? 6) // Next Header
        packet.append(64)    // Hop Limit
        packet.append(contentsOf: srcIP)
        packet.append(contentsOf: dstIP)

        var data = Data(packet)
        data.append(segment)
        return data
    }

    // MARK: - TCP/UDP-Segment-Bau

    /// Baut einen TCP-Header + Nutzdaten.
    static func buildTCPSegment(
        srcPort: UInt16, dstPort: UInt16,
        seq: UInt32, ack: UInt32,
        flags: UInt8, window: UInt16,
        payload: Data, includeMSS: Bool,
        srcIP: [UInt8], dstIP: [UInt8], isIPv6: Bool
    ) -> Data {
        var header = [UInt8]()
        header.append(UInt8(srcPort >> 8)); header.append(UInt8(srcPort & 0xFF))
        header.append(UInt8(dstPort >> 8)); header.append(UInt8(dstPort & 0xFF))
        header.append(UInt8((seq >> 24) & 0xFF)); header.append(UInt8((seq >> 16) & 0xFF))
        header.append(UInt8((seq >> 8) & 0xFF)); header.append(UInt8(seq & 0xFF))
        header.append(UInt8((ack >> 24) & 0xFF)); header.append(UInt8((ack >> 16) & 0xFF))
        header.append(UInt8((ack >> 8) & 0xFF)); header.append(UInt8(ack & 0xFF))

        let dataOffset = includeMSS ? 6 : 5
        header.append(UInt8((dataOffset << 4) | 0x0))
        header.append(flags)
        header.append(UInt8(window >> 8)); header.append(UInt8(window & 0xFF))
        header.append(0x00); header.append(0x00) // Checksum (spaeter)
        header.append(0x00); header.append(0x00) // Urgent Pointer

        if includeMSS {
            header.append(0x02); header.append(0x04) // MSS-Option
            let mss = UInt16(1400)
            header.append(UInt8(mss >> 8)); header.append(UInt8(mss & 0xFF))
            // Padding auf 4 Byte (DataOffset 6 => 24 Byte Header: 20 + 4 Option = ok)
        }

        var segment = Data(header)
        segment.append(payload)

        let checksum = transportChecksum(
            segment: segment, srcIP: srcIP, dstIP: dstIP,
            isIPv6: isIPv6, protocolNumber: TransportProtocol.tcp.rawValue
        )
        segment[16] = UInt8(checksum >> 8)
        segment[17] = UInt8(checksum & 0xFF)
        return segment
    }

    /// Baut einen UDP-Header + Nutzdaten. Checksumme: bei IPv4 darf 0 bleiben
    /// (optional), bei IPv6 ist sie Pflicht.
    static func buildUDPSegment(
        srcPort: UInt16, dstPort: UInt16,
        payload: Data,
        srcIP: [UInt8], dstIP: [UInt8], isIPv6: Bool
    ) -> Data {
        let length = UInt16(8 + payload.count)
        var header = [UInt8]()
        header.append(UInt8(srcPort >> 8)); header.append(UInt8(srcPort & 0xFF))
        header.append(UInt8(dstPort >> 8)); header.append(UInt8(dstPort & 0xFF))
        header.append(UInt8(length >> 8)); header.append(UInt8(length & 0xFF))
        header.append(0x00); header.append(0x00)

        var segment = Data(header)
        segment.append(payload)

        let checksum = transportChecksum(
            segment: segment, srcIP: srcIP, dstIP: dstIP,
            isIPv6: isIPv6, protocolNumber: TransportProtocol.udp.rawValue
        )
        segment[6] = UInt8(checksum >> 8)
        segment[7] = UInt8(checksum & 0xFF)
        return segment
    }

    // MARK: - Checksummen

    /// Einer-Komplement-Pruefsumme ueber 16-Bit-Woerter.
    static func internetChecksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index + 1 < bytes.count {
            sum += (UInt32(bytes[index]) << 8) | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count {
            sum += UInt32(bytes[index]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    /// TCP/UDP-Pruefsumme inkl. Pseudo-Header.
    private static func transportChecksum(
        segment: Data, srcIP: [UInt8], dstIP: [UInt8],
        isIPv6: Bool, protocolNumber: UInt8
    ) -> UInt16 {
        var bytes = [UInt8]()
        bytes.reserveCapacity(40 + segment.count)
        if isIPv6 {
            bytes.append(contentsOf: srcIP)
            bytes.append(contentsOf: dstIP)
            let length = UInt32(segment.count)
            bytes.append(UInt8((length >> 24) & 0xFF))
            bytes.append(UInt8((length >> 16) & 0xFF))
            bytes.append(UInt8((length >> 8) & 0xFF))
            bytes.append(UInt8(length & 0xFF))
            bytes.append(0); bytes.append(0); bytes.append(0)
            bytes.append(protocolNumber)
        } else {
            bytes.append(contentsOf: srcIP)
            bytes.append(contentsOf: dstIP)
            bytes.append(0)
            bytes.append(protocolNumber)
            let length = UInt16(segment.count)
            bytes.append(UInt8(length >> 8))
            bytes.append(UInt8(length & 0xFF))
        }
        bytes.append(contentsOf: [UInt8](segment))
        return internetChecksum(bytes)
    }

    // MARK: - Hilfen

    static func ipToString(_ ip: [UInt8]) -> String {
        if ip.count == 4 {
            return ip.map { String($0) }.joined(separator: ".")
        } else if ip.count == 16 {
            return ipv6ToString(ip)
        }
        return ""
    }

    private static func ipv6ToString(_ ip: [UInt8]) -> String {
        var groups: [String] = []
        for i in stride(from: 0, to: 16, by: 2) {
            let value = (UInt16(ip[i]) << 8) | UInt16(ip[i + 1])
            groups.append(String(value, radix: 16))
        }
        // Laengste Nullfolge komprimieren (RFC 5952)
        var bestStart = -1, bestLength = 0
        var currentStart = -1, currentLength = 0
        for (i, group) in groups.enumerated() {
            if group == "0" {
                if currentStart < 0 { currentStart = i; currentLength = 1 } else { currentLength += 1 }
                if currentLength > bestLength { bestStart = currentStart; bestLength = currentLength }
            } else {
                currentStart = -1; currentLength = 0
            }
        }
        guard bestLength >= 2 else { return groups.joined(separator: ":") }
        var parts = Array(groups[0..<bestStart])
        parts.append("")
        parts.append(contentsOf: groups[(bestStart + bestLength)...])
        if parts.first == "" { parts.insert("", at: 0) }
        if parts.last == "" { parts.append("") }
        return parts.joined(separator: ":")
    }

    /// Sequenz-Vergleich mit Wraparound (RFC 1982): true, wenn a >= b.
    static func seqGreaterOrEqual(_ a: UInt32, _ b: UInt32) -> Bool {
        return (a &- b) < 0x8000_0000
    }
}

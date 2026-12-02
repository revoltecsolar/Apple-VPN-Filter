import Foundation
import Network

/// Verwaltet alle aktiven Flows, schreibt Pakete zurueck ins TUN und
/// enthaelt den DNS-Handler (Interception + Domain-Filter + IP-Zuordnung).
final class FlowTable {
    let queue: DispatchQueue
    private weak var provider: PacketTunnelProvider?

    private var tcpFlows: [String: TCPFlow] = [:]
    private var udpFlows: [String: UDPFlow] = [:]
    private var timers: [String: DispatchSourceTimer] = [:]

    /// Zuordnung IP -> Domain aus DNS-Antworten (fuer Statistik + Blockierung).
    private(set) var ipToDomain: [String: String] = [:]

    /// Einstellungen (blockierte Suffixe etc.) - bei Aenderung neu geladen.
    private(set) var settings: FilterSettings
    private var blockedSuffixes: Set<String>
    private var allowedSuffixes: Set<String>

    private var blockedCount: Int = 0
    private var allowedCount: Int = 0
    private var lastStatsFlush = Date()

    init(provider: PacketTunnelProvider, queue: DispatchQueue) {
        self.provider = provider
        self.queue = queue
        self.settings = FilterSettings.load()
        self.blockedSuffixes = settings.blockedSuffixes()
        self.allowedSuffixes = settings.allowedSuffixes()

        // Gelegentlicher Housekeeping: verwaiste Flows und Statistik
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 30, repeating: 30)
        timer.setEventHandler { [weak self] in
            self?.sweepIdleFlows()
            self?.flushStats()
        }
        timer.resume()
        housekeepingTimer = timer
    }

    private var housekeepingTimer: DispatchSourceTimer?

    func updateSettings() {
        settings = FilterSettings.load()
        blockedSuffixes = settings.blockedSuffixes()
        allowedSuffixes = settings.allowedSuffixes()
    }

    // MARK: - Paket-Eingang

    func handlePacket(_ packet: ParsedPacket) {
        switch packet.transport {
        case .tcp:
            handleTCP(packet)
        case .udp:
            handleUDP(packet)
        case .icmp:
            break
        }
    }

    private func handleTCP(_ packet: ParsedPacket) {
        let transport = [UInt8](packet.transportData)
        guard transport.count >= 20 else { return }
        let srcPort = (UInt16(transport[0]) << 8) | UInt16(transport[1])
        let dstPort = (UInt16(transport[2]) << 8) | UInt16(transport[3])
        let seq = (UInt32(transport[4]) << 24) | (UInt32(transport[5]) << 16) | (UInt32(transport[6]) << 8) | UInt32(transport[7])
        let ack = (UInt32(transport[8]) << 24) | (UInt32(transport[9]) << 16) | (UInt32(transport[10]) << 8) | UInt32(transport[11])
        let dataOffset = Int(transport[12] >> 4) * 4
        let flags = transport[13]
        let window = (UInt16(transport[14]) << 8) | UInt16(transport[15])
        guard dataOffset >= 20, transport.count >= dataOffset else { return }
        let payload = packet.transportData.subdata(in: dataOffset..<packet.transportData.count)

        let key = Self.tcpKey(srcIP: packet.srcIP, srcPort: srcPort, dstIP: packet.dstIP, dstPort: dstPort)
        let isInitialSyn = flags & TCPFlags.SYN != 0 && flags & TCPFlags.ACK == 0

        if isInitialSyn, shouldBlockIP(packet.dstIPString) {
            // Ziel ist blockiert (IP-Regel): Verbindungsversuch zurueckweisen.
            incrementBlocked()
            sendRSTfor(packet: packet, srcPort: srcPort, dstPort: dstPort, seq: seq, ack: ack)
            return
        }
        if !isInitialSyn, let flow = tcpFlows[key] {
            flow.handleSegment(seq: seq, ack: ack, flags: flags, window: window, payload: payload)
            return
        }
        guard isInitialSyn else { return } // Kein Flow, kein SYN: ignorieren

        let flow = TCPFlow(
            key: key,
            srcIP: packet.srcIP, srcPort: srcPort,
            dstIP: packet.dstIP, dstPort: dstPort,
            isIPv6: packet.isIPv6,
            table: self, queue: queue
        )
        tcpFlows[key] = flow
        flow.handleSegment(seq: seq, ack: ack, flags: flags, window: window, payload: payload)
    }

    private func handleUDP(_ packet: ParsedPacket) {
        let transport = [UInt8](packet.transportData)
        guard transport.count >= 8 else { return }
        let srcPort = (UInt16(transport[0]) << 8) | UInt16(transport[1])
        let dstPort = (UInt16(transport[2]) << 8) | UInt16(transport[3])
        let length = Int((UInt16(transport[4]) << 8) | UInt16(transport[5]))
        guard transport.count >= length, length >= 8 else { return }
        let payload = packet.transportData.subdata(in: 8..<length)

        let dstString = packet.dstIPString

        // DoH-/Umgehungs-Blockierung
        if settings.blockKnownDoH && FilterSettings.knownDoHIPs.contains(dstString) {
            incrementBlocked()
            return
        }

        // DNS an beliebigen Resolver abfangen (Port 53), damit Apps den
        // Domain-Filter nicht umgehen koennen.
        if dstPort == 53 {
            handleDNSQuery(payload, packet: packet, srcPort: srcPort, dstPort: dstPort)
            return
        }

        let key = Self.udpKey(srcIP: packet.srcIP, srcPort: srcPort, dstIP: packet.dstIP, dstPort: dstPort)
        if shouldBlockIP(dstString) {
            incrementBlocked()
            return
        }

        if let flow = udpFlows[key] {
            flow.handleDatagram(payload)
        } else {
            let flow = UDPFlow(
                key: key,
                srcIP: packet.srcIP, srcPort: srcPort,
                dstIP: packet.dstIP, dstPort: dstPort,
                isIPv6: packet.isIPv6,
                table: self, queue: queue
            )
            udpFlows[key] = flow
            flow.handleDatagram(payload)
        }
        incrementAllowed()
    }

    // MARK: - DNS

    private func handleDNSQuery(_ payload: Data, packet: ParsedPacket, srcPort: UInt16, dstPort: UInt16) {
        guard let query = DNSProtocol.parseQuery(payload) else { return }

        if settings.isBlocked(domain: query.name, blocked: blockedSuffixes, allowed: allowedSuffixes) {
            incrementBlocked()
            let response = DNSProtocol.buildNXDOMAIN(query: payload)
            sendUDPBack(payload: response, packet: packet, srcPort: dstPort, dstPort: srcPort)
            return
        }
        incrementAllowed()

        // An echten Resolver weiterleiten (RFC-konformer Resolver, konfigurierbar)
        let resolver = "1.1.1.1"
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(resolver), port: 53)
        let connection = NWConnection(to: endpoint, using: .udp)
        connection.stateUpdateHandler = { [weak self] state in
            if case .failed = state {
                connection.cancel()
                _ = self
            }
        }
        connection.start(queue: queue)
        connection.send(content: payload, completion: .contentProcessed { error in
            if error != nil {
                connection.cancel()
            }
        })
        connection.receiveMessage { [weak self] data, _, _, error in
            defer { connection.cancel() }
            guard let self = self, let data = data, error == nil else { return }
            self.queue.async {
                // IP->Domain-Mapping aus A/AAAA-Antworten uebernehmen
                for answer in DNSProtocol.parseAnswers(data, queryName: query.name) {
                    if let v4 = answer.ipv4 {
                        self.ipToDomain[IPPacket.ipToString(v4)] = answer.name
                    }
                    if let v6 = answer.ipv6 {
                        self.ipToDomain[IPPacket.ipToString(v6)] = answer.name
                    }
                }
                self.sendUDPBack(payload: data, packet: packet, srcPort: dstPort, dstPort: srcPort)
            }
        }
    }

    private func sendUDPBack(payload: Data, packet: ParsedPacket, srcPort: UInt16, dstPort: UInt16) {
        let segment = IPPacket.buildUDPSegment(
            srcPort: srcPort, dstPort: dstPort,
            payload: payload,
            srcIP: packet.dstIP, dstIP: packet.srcIP, isIPv6: packet.isIPv6
        )
        let reply = IPPacket.buildPacket(srcIP: packet.dstIP, dstIP: packet.srcIP, isIPv6: packet.isIPv6, transportSegment: segment)
        writePacket(reply, isIPv6: packet.isIPv6)
    }

    private func sendRSTfor(packet: ParsedPacket, srcPort: UInt16, dstPort: UInt16, seq: UInt32, ack: UInt32) {
        let segment = IPPacket.buildTCPSegment(
            srcPort: dstPort, dstPort: srcPort,
            seq: ack, ack: seq &+ 1,
            flags: TCPFlags.RST | TCPFlags.ACK, window: 0,
            payload: Data(), includeMSS: false,
            srcIP: packet.dstIP, dstIP: packet.srcIP, isIPv6: packet.isIPv6
        )
        let reply = IPPacket.buildPacket(srcIP: packet.dstIP, dstIP: packet.srcIP, isIPv6: packet.isIPv6, transportSegment: segment)
        writePacket(reply, isIPv6: packet.isIPv6)
    }

    // MARK: - Blockierungs-Regeln

    private func shouldBlockIP(_ ip: String) -> Bool {
        if settings.blockKnownDoH && FilterSettings.knownDoHIPs.contains(ip) {
            return true
        }
        if settings.hardBlockIPRanges {
            // Apple besitzt den gesamten 17.0.0.0/8-Block
            if ip.hasPrefix("17.") { return true }
            if ip.hasPrefix("2620:149") { return true }
        }
        if let domain = ipToDomain[ip] {
            return settings.isBlocked(domain: domain, blocked: blockedSuffixes, allowed: allowedSuffixes)
        }
        return false
    }

    // MARK: - Ausgang

    func writePacket(_ data: Data, isIPv6: Bool) {
        provider?.writeToTunnel(data, isIPv6: isIPv6)
    }

    // MARK: - Verwaltung

    func registerTimer(_ timer: DispatchSourceTimer?, forKey key: String) {
        if let timer = timer {
            timers[key] = timer
        }
    }

    func removeFlow(forKey key: String) {
        tcpFlows.removeValue(forKey: key)
        udpFlows.removeValue(forKey: key)
        if let timer = timers.removeValue(forKey: key) {
            timer.cancel()
        }
    }

    func shutdown() {
        for flow in tcpFlows.values { flow.close(upstreamToo: true) }
        for flow in udpFlows.values { flow.close() }
        for timer in timers.values { timer.cancel() }
        tcpFlows.removeAll()
        udpFlows.removeAll()
        timers.removeAll()
        housekeepingTimer?.cancel()
        flushStats()
    }

    private func sweepIdleFlows() {
        for (key, flow) in tcpFlows where flow.isIdle {
            flow.close(upstreamToo: true)
            _ = key
        }
        for (_, flow) in udpFlows where flow.isIdle {
            flow.close()
        }
    }

    private func incrementBlocked() {
        blockedCount += 1
        flushStatsThrottled()
    }

    private func incrementAllowed() {
        allowedCount += 1
    }

    private func flushStatsThrottled() {
        if Date().timeIntervalSince(lastStatsFlush) > 2 {
            flushStats()
        }
    }

    private func flushStats() {
        lastStatsFlush = Date()
        guard let defaults = FilterSettings.sharedDefaults else { return }
        let existingBlocked = defaults.integer(forKey: FilterSettings.blockedCountKey)
        let existingAllowed = defaults.integer(forKey: FilterSettings.allowedCountKey)
        defaults.set(existingBlocked + blockedCount, forKey: FilterSettings.blockedCountKey)
        defaults.set(existingAllowed + allowedCount, forKey: FilterSettings.allowedCountKey)
        blockedCount = 0
        allowedCount = 0
    }

    // MARK: - Keys

    static func tcpKey(srcIP: [UInt8], srcPort: UInt16, dstIP: [UInt8], dstPort: UInt16) -> String {
        return "T|\(IPPacket.ipToString(srcIP))|\(srcPort)|\(IPPacket.ipToString(dstIP))|\(dstPort)"
    }

    static func udpKey(srcIP: [UInt8], srcPort: UInt16, dstIP: [UInt8], dstPort: UInt16) -> String {
        return "U|\(IPPacket.ipToString(srcIP))|\(srcPort)|\(IPPacket.ipToString(dstIP))|\(dstPort)"
    }
}

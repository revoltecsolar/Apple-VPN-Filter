import Foundation
import Network

/// TCP-Flags.
struct TCPFlags {
    static let FIN: UInt8 = 0x01
    static let SYN: UInt8 = 0x02
    static let RST: UInt8 = 0x04
    static let PSH: UInt8 = 0x08
    static let ACK: UInt8 = 0x10
}

/// Repräsentiert eine TCP-Verbindung vom Geraet (TUN-Seite) zum echten Ziel
/// (NWConnection). Implementiert einen minimalen Userspace-TCP-Stack:
/// Handshake, Daten-Relay in beide Richtungen, Flow Control, FIN/RST.
final class TCPFlow {
    enum State {
        case synReceived   // SYN-ACK gesendet, warten auf ACK des Clients
        case established
        case closing
        case closed
    }

    let key: String
    let srcIP: [UInt8]      // Geraet (Client)
    let srcPort: UInt16
    let dstIP: [UInt8]      // Echtes Ziel (Server)
    let dstPort: UInt16
    let isIPv6: Bool

    private(set) var state: State = .synReceived

    // Client-Seite (TUN)
    private var myIss: UInt32 = 0              // Unsere anfaengliche Sequenznummer
    private var clientSeqExpected: UInt32 = 0  // Naechste erwartete Sequenz vom Client
    private var clientAckHighest: UInt32 = 0   // Hoechste Bestaetigung des Clients
    private var clientWindow: UInt32 = 65535
    private var mss: Int = 1400

    // Datenfluss Server -> Client
    private var sentUnackedStart: UInt32 = 0   // Seq des ersten unbestaetigten Bytes
    private var outUnacked = Data()            // Auf Wire, noch nicht bestaetigt
    private var outPending = Data()            // Noch nicht auf Wire
    private var finSent: UInt32? = nil         // Seq des gesendeten FIN (falls gesendet)
    private var upstreamEOF = false
    private var clientFinReceived = false

    // Datenfluss Client -> Server
    private var upstreamBuffer = Data()
    private var upstreamReady = false
    private var upstreamEOFUp = false

    private var upstream: NWConnection?
    private var lastActivity = Date()

    private weak var table: FlowTable?
    private let queue: DispatchQueue

    init(key: String, srcIP: [UInt8], srcPort: UInt16, dstIP: [UInt8], dstPort: UInt16, isIPv6: Bool, table: FlowTable, queue: DispatchQueue) {
        self.key = key
        self.srcIP = srcIP
        self.srcPort = srcPort
        self.dstIP = dstIP
        self.dstPort = dstPort
        self.isIPv6 = isIPv6
        self.table = table
        self.queue = queue
    }

    // MARK: - Segmente vom Client

    func handleSegment(seq: UInt32, ack: UInt32, flags: UInt8, window: UInt16, payload: Data) {
        lastActivity = Date()

        if flags & TCPFlags.RST != 0 {
            close(upstreamToo: true)
            return
        }

        if flags & TCPFlags.SYN != 0 {
            handleSyn(seq: seq, window: window, flags: flags)
            return
        }

        if flags & TCPFlags.ACK != 0 {
            handleAck(ack: ack, window: window)
        }

        if state == .synReceived {
            // Noch kein gueltiger Handshake - Daten hier verwerfen.
            return
        }

        if !payload.isEmpty {
            handleClientData(seq: seq, payload: payload, flags: flags)
        }

        if flags & TCPFlags.FIN != 0 {
            handleClientFin(seq: seq, payloadLength: payload.count)
        }
    }

    private func handleSyn(seq: UInt32, window: UInt16, flags: UInt8) {
        guard state == .synReceived else { return }
        if flags & TCPFlags.ACK != 0 {
            // ACK unseres SYN-ACK (Handshake abgeschlossen oder Wiederholung)
            state = .established
            clientSeqExpected = seq
            clientAckHighest = ack
            clientWindow = UInt32(window)
            return
        }
        // Erstes SYN (oder Retransmit ohne ACK): SYN-ACK senden.
        clientSeqExpected = seq &+ 1
        myIss = UInt32.random(in: 0..<UInt32.max)
        sentUnackedStart = myIss &+ 1
        sendSegment(payload: Data(), flags: TCPFlags.SYN | TCPFlags.ACK, seq: myIss, ack: seq &+ 1, window: 65535, includeMSS: true)
        startRetransmitTimer()
    }

    private func handleAck(ack: UInt32, window: UInt16) {
        clientWindow = UInt32(window)
        if state == .synReceived && IPPacket.seqGreaterOrEqual(ack, myIss &+ 1) {
            state = .established
        }
        // Unbestaetigte Daten freigeben
        if IPPacket.seqGreaterOrEqual(ack, sentUnackedStart) {
            let acked = Int(ack &- sentUnackedStart)
            if acked >= outUnacked.count {
                outUnacked.removeAll()
            } else if acked > 0 {
                outUnacked.removeFirst(acked)
            }
            sentUnackedStart = ack
        }
        flushOut()
    }

    private func handleClientData(seq: UInt32, payload: Data, flags: UInt8) {
        let seqEnd = seq &+ UInt32(payload.count)
        guard seqEnd &- clientSeqExpected <= 0x8000_0000 else {
            // Alte/ueberlappende Daten - nur bestaetigen.
            return
        }
        if seq != clientSeqExpected {
            // Out-of-Order: verwerfen, Client wiederholt nach RTO.
            sendPureAck()
            return
        }
        clientSeqExpected = seqEnd
        queueUpstream(payload)
        if flags & TCPFlags.FIN == 0 {
            sendPureAck()
        }
    }

    private func handleClientFin(seq: UInt32, payloadLength: Int) {
        clientFinReceived = true
        clientSeqExpected = seq &+ UInt32(payloadLength) &+ 1
        if state == .established { state = .closing }
        if upstreamEOF && outPending.isEmpty && outUnacked.isEmpty {
            finishClose()
        } else {
            // FIN bestaetigen; Aufraeumen sobald alle Daten abgeflossen sind.
            sendPureAck()
        }
    }

    // MARK: - Richtung Client -> Server

    private func queueUpstream(_ payload: Data) {
        if upstreamReady, let upstream = upstream {
            upstream.send(content: payload, completion: .contentProcessed { [weak self] error in
                guard let self = self, error != nil else { return }
                self.table?.queue.async {
                    self.sendResetToClient()
                    self.close(upstreamToo: true)
                }
            })
        } else {
            upstreamBuffer.append(payload)
            if upstream == nil {
                openUpstream()
            }
        }
    }

    private func openUpstream() {
        guard upstream == nil else { return }
        let endpoint = Self.endpointFor(ip: dstIP, port: dstPort, isIPv6: isIPv6)
        let connection = NWConnection(to: endpoint, using: .tcp)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            self.queue.async {
                self.handleUpstreamState(state)
            }
        }
        upstream = connection
        connection.start(queue: queue)
    }

    private func handleUpstreamState(_ state: NWConnection.State) {
        switch state {
        case .ready:
            upstreamReady = true
            if !upstreamBuffer.isEmpty {
                let buffered = upstreamBuffer
                upstreamBuffer.removeAll()
                upstream?.send(content: buffered, completion: .contentProcessed { [weak self] error in
                    guard let self = self, error != nil else { return }
                    self.table?.queue.async {
                        self.sendResetToClient()
                        self.close(upstreamToo: true)
                    }
                })
            }
            receiveFromUpstream()
        case .failed, .cancelled:
            sendResetToClient()
            close(upstreamToo: false)
        default:
            break
        }
    }

    private func receiveFromUpstream() {
        guard let upstream = upstream, upstreamReady, !upstreamEOFUp else { return }
        upstream.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self else { return }
            self.queue.async {
                if let data = data, !data.isEmpty {
                    self.outPending.append(data)
                    self.lastActivity = Date()
                }
                if isComplete || error != nil {
                    self.upstreamEOF = true
                } else {
                    self.receiveFromUpstream()
                }
                self.flushOut()
                self.maybeFinishClose()
            }
        }
    }

    // MARK: - Richtung Server -> Client

    /// Sendet wartende Daten an den Client, soweit das Fenster es erlaubt.
    private func flushOut() {
        guard state == .established || state == .closing else { return }
        var inFlight = outUnacked.count
        let windowLimit = max(Int(clientWindow), Int(mss) * 2)
        while !outPending.isEmpty, inFlight < min(windowLimit, 262144) {
            let chunkSize = min(mss, outPending.count, min(windowLimit, 262144) - inFlight)
            let chunk = outPending.prefix(chunkSize)
            outPending.removeFirst(chunkSize)
            sendSegment(
                payload: Data(chunk),
                flags: TCPFlags.ACK | TCPFlags.PSH,
                seq: sentUnackedStart &+ UInt32(outUnacked.count),
                ack: clientSeqExpected,
                window: 65535,
                includeMSS: false
            )
            outUnacked.append(contentsOf: chunk)
            inFlight += chunkSize
        }
        if outPending.isEmpty && upstreamEOF && !clientFinReceived && finSent == nil {
            sendFin()
        }
        maybeFinishClose()
    }

    private func sendFin() {
        let seq = sentUnackedStart &+ UInt32(outUnacked.count)
        finSent = seq
        sendSegment(
            payload: Data(),
            flags: TCPFlags.FIN | TCPFlags.ACK,
            seq: seq,
            ack: clientSeqExpected,
            window: 65535,
            includeMSS: false
        )
    }

    private func sendPureAck() {
        guard state == .established || state == .closing else { return }
        sendSegment(
            payload: Data(),
            flags: TCPFlags.ACK,
            seq: sentUnackedStart &+ UInt32(outUnacked.count),
            ack: clientSeqExpected,
            window: 65535,
            includeMSS: false
        )
    }

    func sendResetToClient() {
        sendSegment(
            payload: Data(),
            flags: TCPFlags.RST | TCPFlags.ACK,
            seq: sentUnackedStart &+ UInt32(outUnacked.count),
            ack: clientSeqExpected,
            window: 0,
            includeMSS: false
        )
    }

    private func sendSegment(payload: Data, flags: UInt8, seq: UInt32, ack: UInt32, window: UInt16, includeMSS: Bool) {
        let segment = IPPacket.buildTCPSegment(
            srcPort: dstPort, dstPort: srcPort,
            seq: seq, ack: ack,
            flags: flags, window: window,
            payload: payload, includeMSS: includeMSS,
            srcIP: dstIP, dstIP: srcIP, isIPv6: isIPv6
        )
        let packet = IPPacket.buildPacket(srcIP: dstIP, dstIP: srcIP, isIPv6: isIPv6, transportSegment: segment)
        table?.writePacket(packet, isIPv6: isIPv6)
    }

    // MARK: - Wiederaufsetzen / Schliessen

    private func startRetransmitTimer() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1.0)
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            self.retransmitTick()
        }
        timer.resume()
        table?.registerTimer(timer, forKey: key)
    }

    private func retransmitTick() {
        lastActivity = Date()
        switch state {
        case .synReceived:
            // SYN-ACK erneut senden (bis der Handshake klappt oder der Flow verfaellt)
            sendSegment(
                payload: Data(),
                flags: TCPFlags.SYN | TCPFlags.ACK,
                seq: myIss,
                ack: clientSeqExpected,
                window: 65535,
                includeMSS: true
            )
        case .established, .closing:
            if !outUnacked.isEmpty {
                let chunk = outUnacked.prefix(mss)
                sendSegment(
                    payload: Data(chunk),
                    flags: TCPFlags.ACK | TCPFlags.PSH,
                    seq: sentUnackedStart,
                    ack: clientSeqExpected,
                    window: 65535,
                    includeMSS: false
                )
            } else if let finSeq = finSent, !clientFinReceived {
                sendSegment(
                    payload: Data(),
                    flags: TCPFlags.FIN | TCPFlags.ACK,
                    seq: finSeq,
                    ack: clientSeqExpected,
                    window: 65535,
                    includeMSS: false
                )
            } else {
                maybeFinishClose()
            }
        case .closed:
            break
        }
    }

    private func maybeFinishClose() {
        guard clientFinReceived || (upstreamEOF && finSent != nil) else { return }
        if outPending.isEmpty && outUnacked.isEmpty {
            finishClose()
        }
    }

    private func finishClose() {
        state = .closed
        if !clientFinReceived {
            sendFin()
        }
        close(upstreamToo: true)
    }

    func close(upstreamToo: Bool) {
        guard state != .closed else { return }
        state = .closed
        if upstreamToo {
            upstream?.cancel()
        }
        table?.removeFlow(forKey: key)
    }

    var isIdle: Bool {
        let idleFor = Date().timeIntervalSince(lastActivity)
        return state == .closed || idleFor > 300
    }

    static func endpointFor(ip: [UInt8], port: UInt16, isIPv6: Bool) -> NWEndpoint {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            return NWEndpoint.hostPort(host: "invalid", port: 1)
        }
        let data = Data(ip)
        let host: NWEndpoint.Host = isIPv6
            ? .ipv6(NWEndpoint.IPv6Address(data))
            : .ipv4(NWEndpoint.IPv4Address(data))
        return NWEndpoint.hostPort(host: host, port: nwPort)
    }
}

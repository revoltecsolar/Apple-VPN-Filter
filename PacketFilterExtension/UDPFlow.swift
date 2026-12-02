import Foundation
import Network

/// Relay fuer einen UDP-"Flow" (5-Tupel): jedes Datagramm vom Geraet wird an
/// das echte Ziel geschickt, Antworten laufen zurueck ins TUN. Fuer DNS-Anfragen
/// an den Tunnel-Resolver greift stattdessen der DNS-Handler.
final class UDPFlow {
    let key: String
    let srcIP: [UInt8]
    let srcPort: UInt16
    let dstIP: [UInt8]
    let dstPort: UInt16
    let isIPv6: Bool

    private var connection: NWConnection?
    private var lastActivity = Date()
    private weak var table: FlowTable?
    private let queue: DispatchQueue
    private var dead = false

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

    func handleDatagram(_ payload: Data) {
        lastActivity = Date()
        if connection == nil {
            openConnection()
        }
        connection?.send(content: payload, completion: .contentProcessed { [weak self] error in
            guard let self = self, error != nil else { return }
            self.queue.async { self.close() }
        })
    }

    private func openConnection() {
        let endpoint = TCPFlow.endpointFor(ip: dstIP, port: dstPort, isIPv6: isIPv6)
        let params = NWParameters.udp
        let connection = NWConnection(to: endpoint, using: params)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            self.queue.async {
                switch state {
                case .failed, .cancelled:
                    self.close()
                default:
                    break
                }
            }
        }
        connection.start(queue: queue)
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self = self else { return }
            self.queue.async {
                self.handleReceived(data: data, error: error)
            }
        }
    }

    private func handleReceived(data: Data?, error: NWError?) {
        guard !dead else { return }
        if let data = data, !data.isEmpty {
            // Rueckweg: src = echtes Ziel, dst = Geraet
            let segment = IPPacket.buildUDPSegment(
                srcPort: dstPort, dstPort: srcPort,
                payload: data,
                srcIP: dstIP, dstIP: srcIP, isIPv6: isIPv6
            )
            let packet = IPPacket.buildPacket(srcIP: dstIP, dstIP: srcIP, isIPv6: isIPv6, transportSegment: segment)
            table?.writePacket(packet, isIPv6: isIPv6)
        }
        guard error == nil, connection != nil else {
            close()
            return
        }
        connection?.receiveMessage { [weak self] data, _, _, error in
            guard let self = self else { return }
            self.queue.async {
                self.handleReceived(data: data, error: error)
            }
        }
    }

    func close() {
        guard !dead else { return }
        dead = true
        connection?.cancel()
        table?.removeFlow(forKey: key)
    }

    var isIdle: Bool {
        return dead || Date().timeIntervalSince(lastActivity) > 60
    }
}

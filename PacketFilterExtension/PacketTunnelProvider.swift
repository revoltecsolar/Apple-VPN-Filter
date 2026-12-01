import Foundation
import NetworkExtension

/// Lokaler VPN-Dienst: holt sich den gesamten Verkehr (Default-Routen),
/// faengt DNS ab und filtert blockierte Ziele. Einstellungen kommen aus der
/// App Group (siehe FilterSettings).
@objc(PacketTunnelProvider)
final class PacketTunnelProvider: NEPacketTunnelProvider {

    private let queue = DispatchQueue(label: "com.revoltecsolar.applevpnfilter.provider")
    private var flowTable: FlowTable?
    private var isRunning = false

    private static let tunnelIPv4 = "10.111.222.2"
    private static let tunnelIPv4Gateway = "10.111.222.1"
    private static let tunnelIPv6 = "fd6f:7265:766f:6c74:0000:0000:0000:0002"
    private static let tunnelIPv6Gateway = "fd6f:7265:766f:6c74:0000:0000:0000:0001"

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: Self.tunnelIPv4Gateway)
        settings.mtu = NSNumber(value: 1500)

        let ipv4 = NEIPv4Settings(addresses: [Self.tunnelIPv4], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: [Self.tunnelIPv6], networkPrefixLengths: [128])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6

        // Eigener DNS-Resolver im Tunnel: alle DNS-Anfragen landen im Provider
        // und werden dort gefiltert (NXDOMAIN fuer blockierte Domains).
        let dns = NEDNSSettings(servers: [Self.tunnelIPv4Gateway, Self.tunnelIPv6Gateway])
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { completionHandler(nil); return }
            if let error = error {
                completionHandler(error)
                return
            }
            self.queue.async {
                self.isRunning = true
                self.flowTable = FlowTable(provider: self, queue: self.queue)
                self.readPackets()
                completionHandler(nil)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { [weak self] in
            guard let self = self else { completionHandler(); return }
            self.isRunning = false
            self.flowTable?.shutdown()
            self.flowTable = nil
            completionHandler()
        }
    }

    /// IPC von der App: "reload" laedt die Filterregeln neu.
    override func handleAppMessage(_ messageData: Data, completionHandler: @escaping (Data?) -> Void) {
        if let message = String(data: messageData, encoding: .utf8), message == "reload" {
            queue.async { [weak self] in
                self?.flowTable?.updateSettings()
                completionHandler(nil)
            }
            return
        }
        completionHandler(nil)
    }

    // MARK: - Paketschleife

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, versions in
            guard let self = self else { return }
            self.queue.async {
                guard self.isRunning else { return }
                for (packet, version) in zip(packets, versions) {
                    self.handlePacketData(packet, version: version)
                }
                if self.isRunning {
                    self.readPackets()
                }
            }
        }
    }

    private func handlePacketData(_ data: Data, version: NSNumber) {
        guard let parsed = IPPacket.parse(data) else { return }
        flowTable?.handlePacket(parsed)
    }

    func writeToTunnel(_ data: Data, isIPv6: Bool) {
        packetFlow.writePackets([data], withVersions: [NSNumber(value: isIPv6 ? 6 : 4)])
    }
}

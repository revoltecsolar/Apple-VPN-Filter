import Foundation
import NetworkExtension

/// Verwaltet die VPN-Konfiguration (NETunnelProviderManager): anlegen,
/// starten, stoppen, Status beobachten, Einstellungen an die Extension
/// durchreichen.
final class VPNManager: ObservableObject {
    static let configurationName = "Apple VPN Filter"
    static let extensionBundleID = "com.revoltecsolar.applevpnfilter.PacketFilter"

    @Published var status: NEVPNStatus = .invalid
    @Published var lastError: String?

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    init() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            guard connection.localizedDescription == Self.configurationName || true else { return }
            self?.status = connection.status
        }
        reloadManager()
    }

    deinit {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    /// Lädt die gespeicherte Konfiguration oder legt sie neu an.
    func reloadManager(completion: ((NETunnelProviderManager?) -> Void)? = nil) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let error = error {
                    self.lastError = "Konfiguration konnte nicht geladen werden: \(error.localizedDescription)"
                }
                let existing = (managers ?? []).first { $0.localizedDescription == Self.configurationName }
                if let existing = existing {
                    self.manager = existing
                    self.status = existing.connection.status
                    completion?(existing)
                } else {
                    let newManager = NETunnelProviderManager()
                    newManager.localizedDescription = Self.configurationName
                    let protocol_ = NETunnelProviderProtocol()
                    protocol_.providerBundleIdentifier = Self.extensionBundleID
                    protocol_.serverAddress = "Lokaler Filter (kein externer Server)"
                    protocol_.providerConfiguration = ["version": 1]
                    newManager.protocolConfiguration = protocol_
                    newManager.isEnabled = true
                    newManager.saveToPreferences { [weak self] error in
                        DispatchQueue.main.async {
                            guard let self = self else { return }
                            if let error = error {
                                self.lastError = "Konfiguration konnte nicht gespeichert werden: \(error.localizedDescription)"
                                completion?(nil)
                                return
                            }
                            newManager.loadFromPreferences { [weak self] error in
                                DispatchQueue.main.async {
                                    guard let self = self else { return }
                                    if let error = error {
                                        self.lastError = error.localizedDescription
                                    } else {
                                        self.manager = newManager
                                        self.status = newManager.connection.status
                                    }
                                    completion?(self.manager)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    func startVPN() {
        lastError = nil
        ensureManager { [weak self] manager in
            guard let self = self, let manager = manager else { return }
            manager.isEnabled = true
            manager.saveToPreferences { [weak self] error in
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    if let error = error {
                        self.lastError = error.localizedDescription
                        return
                    }
                    do {
                        try manager.connection.startVPNTunnel()
                    } catch {
                        self.lastError = "VPN konnte nicht gestartet werden: \(error.localizedDescription)"
                    }
                }
            }
        }
    }

    func stopVPN() {
        manager?.connection.stopVPNTunnel()
    }

    /// Schickt die neuen Filterregeln an die laufende Extension.
    func pushSettingsToProvider() {
        guard status == .connected, let connection = manager?.connection else { return }
        let message = "reload".data(using: .utf8) ?? Data()
        try? connection.sendProviderMessage(message) { _ in }
    }

    private func ensureManager(completion: @escaping (NETunnelProviderManager?) -> Void) {
        if let manager = manager {
            completion(manager)
        } else {
            reloadManager(completion: completion)
        }
    }
}

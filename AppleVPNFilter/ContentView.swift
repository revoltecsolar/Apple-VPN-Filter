import SwiftUI
import NetworkExtension

struct ContentView: View {
    @StateObject private var vpn = VPNManager.shared
    @StateObject private var store = SettingsStore()

    var body: some View {
        NavigationView {
            List {
                vpnSection
                statsSection
                categoriesSection
                customDomainsSection
                allowListSection
                infoSection
            }
            .navigationTitle("Apple VPN Filter")
        }
    }

    // MARK: VPN-Steuerung

    private var vpnSection: some View {
        Section {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(statusText)
                        .font(.headline)
                    Text(statusDetail)
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button(action: toggleVPN) {
                    Text(isConnected ? "Stoppen" : "Starten")
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .background(isConnected ? Color.red : Color.green)
                        .foregroundColor(.white)
                        .cornerRadius(10)
                }
                .disabled(isStarting)
            }
            if let error = vpn.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundColor(.red)
            }
        } footer: {
            Text("Der lokale VPN läuft komplett auf dem iPhone – es geht kein Datenverkehr an einen externen VPN-Server.")
        }
    }

    private var isConnected: Bool {
        vpn.status == .connected
    }

    private var isStarting: Bool {
        vpn.status == .connecting || vpn.status == .reasserting
    }

    private var statusText: String {
        switch vpn.status {
        case .connected: return "Aktiv"
        case .connecting, .reasserting: return "Verbinde …"
        case .disconnecting: return "Trenne …"
        case .disconnected: return "Gestoppt"
        case .invalid: return "Nicht eingerichtet"
        default: return "Unbekannt"
        }
    }

    private var statusDetail: String {
        switch vpn.status {
        case .connected: return "Filter läuft – blockierte Domains liefern kein Ergebnis mehr."
        case .invalid: return "Beim ersten Start fragt iOS einmalig nach der Erlaubnis für ein VPN-Profil."
        default: return "Lokaler VPN (Network Extension)"
        }
    }

    private func toggleVPN() {
        if isConnected {
            vpn.stopVPN()
        } else {
            vpn.startVPN()
        }
    }

    // MARK: Statistik

    private var statsSection: some View {
        Section("Statistik") {
            HStack {
                Text("Blockiert")
                Spacer()
                Text("\(store.blockedCount)").foregroundColor(.red)
            }
            HStack {
                Text("Durchgelassen")
                Spacer()
                Text("\(store.allowedCount)").foregroundColor(.green)
            }
            Button("Statistik zurücksetzen") {
                store.resetStats()
            }
            .font(.caption)
        }
    }

    // MARK: Kategorien

    private var categoriesSection: some View {
        Section("Apple-Dienste blockieren") {
            ForEach(store.settings.categories) { category in
                VStack(alignment: .leading, spacing: 4) {
                    Toggle(category.name, isOn: Binding(
                        get: { category.enabled },
                        set: { enabled in store.toggle(category: category, enabled: enabled) }
                    ))
                    Text(category.description)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                .padding(.vertical, 2)
            }
            Toggle("Fremd-DNS/DoH blockieren (Umgehungsschutz)", isOn: Binding(
                get: { store.settings.blockKnownDoH },
                set: { enabled in store.settings.blockKnownDoH = enabled }
            ))
            Toggle("Apples IP-Bereiche hart blockieren (17.0.0.0/8)", isOn: Binding(
                get: { store.settings.hardBlockIPRanges },
                set: { enabled in store.settings.hardBlockIPRanges = enabled }
            ))
        }
    }

    // MARK: Eigene Listen

    private var customDomainsSection: some View {
        Section("Eigene blockierte Domains") {
            ForEach(store.settings.customBlocked, id: \.self) { domain in
                HStack {
                    Text(domain)
                    Spacer()
                    Button(action: { store.removeCustomDomain(domain) }) {
                        Image(systemName: "trash")
                            .foregroundColor(.red)
                    }
                }
            }
            DomainInputField(placeholder: "z. B. beispiel.com blockieren", buttonLabel: "Blockieren") {
                store.addCustomDomain($0)
            }
        }
    }

    private var allowListSection: some View {
        Section("Ausnahmen (immer erlauben)") {
            if store.settings.allowList.isEmpty {
                Text("Keine Ausnahmen. Ausnahmen haben Vorrang vor Blockierungen – z. B. „maps.apple.com“ erlauben, obwohl „Alles von Apple“ blockiert ist.")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            ForEach(store.settings.allowList, id: \.self) { domain in
                HStack {
                    Text(domain).foregroundColor(.green)
                    Spacer()
                    Button(action: { store.removeAllowDomain(domain) }) {
                        Image(systemName: "trash")
                            .foregroundColor(.red)
                    }
                }
            }
            DomainInputField(placeholder: "z. B. maps.apple.com erlauben", buttonLabel: "Erlauben") {
                store.addAllowDomain($0)
            }
        }
    }

    // MARK: Hinweise

    private var infoSection: some View {
        Section("Hinweise") {
            Text("iOS erlaubt kein Zuordnen von Datenverkehr zu einzelnen Apps. Der Filter arbeitet deshalb auf Domain-Ebene: Alle Dienste, die blockierte Domains nutzen, haben danach keinen Internetzugang mehr.")
                .font(.caption)
                .foregroundColor(.secondary)
            Text("Apps können den Filter über eigene DNS-Over-HTTPS-Verbindungen umgehen. Dagegen hilft der Schalter „Fremd-DNS/DoH blockieren“.")
                .font(.caption)
                .foregroundColor(.secondary)
            Text("Änderungen greifen sofort – auch bei laufendem VPN.")
                .font(.caption)
                .foregroundColor(.secondary)
        }
    }
}

/// Eingabefeld + Button für eine Domain.
struct DomainInputField: View {
    let placeholder: String
    let buttonLabel: String
    let onSubmit: (String) -> Void

    @State private var text: String = ""

    var body: some View {
        HStack {
            TextField(placeholder, text: $text)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
            Button(buttonLabel) {
                let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !value.isEmpty else { return }
                onSubmit(value)
                text = ""
            }
            .buttonStyle(.bordered)
        }
    }
}

# Apple-VPN-Filter

**Lokaler VPN-Paketfilter für das iPhone** – ein VPN, das komplett auf dem
Gerät läuft (kein externer Server), den Datenverkehr erkennt und
**Apple-Dienste wahlweise blockieren** kann.

## Was die App kann

- **Lokaler VPN-Dienst** (iOS Network Extension, `NEPacketTunnelProvider`):
  Der gesamte Datenverkehr läuft durch den Filter auf dem Gerät. Es geht
  nichts an einen VPN-Anbieter.
- **Apple-Dienste per Schalter blockieren:**
  - Alles von Apple (master)
  - iCloud
  - App Store & iTunes
  - Software-Updates
  - Telemetrie & Werbung
  - Siri & Diktat
  - Karten & Ortungsdienste
- **Eigene Block-Liste und Ausnahmen-Liste** (Ausnahmen haben Vorrang)
- **Umgehungsschutz:** Apps können den Filter über DNS-over-HTTPS umgehen –
  bekannte DoH-Resolver (Cloudflare, Google, Quad9, AdGuard, NextDNS) lassen
  sich blockieren. Zusätzlich kann Apples ganzer IP-Bereich (17.0.0.0/8)
  hart blockiert werden.
- **Statistik:** blockierte und durchgelassene Verbindungen, live in der App
- **Änderungen greifen sofort**, auch bei laufendem VPN

## Wie der Filter funktioniert (Architektur)

```
iPhone-Apps → iOS → [TUN-Interface] → PacketTunnelProvider
                                         ├─ DNS abfangen (Port 53)
                                         │    ├─ blockierte Domain → NXDOMAIN
                                         │    └─ sonst → weiterleiten + IP→Domain merken
                                         ├─ blockierte IPs → RST / verwerfen
                                         └─ erlaubte Verbindungen → TCP/UDP-Relay
```

- Der Provider legt ein TUN-Interface an (Default-Routen für IPv4+IPv6) und
  setzt einen eigenen DNS-Resolver im Tunnel. Dadurch sieht er alle
  DNS-Anfragen und kann blockierte Domains mit **NXDOMAIN** beantworten.
- Aus DNS-Antworten merkt sich der Filter, welche IP zu welcher Domain
  gehört, und blockiert Verbindungen zu blockierten Zielen (TCP-RST bzw.
  Verwerfen bei UDP).
- Erlaubter Verkehr wird über einen kleinen **Userspace-TCP-Stack** und
  UDP-Relays weitergeleitet (Handshake, Sequenznummern, Flow Control,
  FIN/RST – implementiert in `PacketFilterExtension/TCPFlow.swift`).

## Wichtige Grenze (iOS, ehrlich gesagt)

iOS erlaubt Apps **nicht**, Datenverkehr einzelnen Apps („Paketen“) zuzuordnen.
Deshalb funktioniert der Filter auf **Domain-/IP-Ebene**: Wer „iCloud“
blockiert, sperrt alle Apps vom iCloud-Dienst aus – aber der Filter kann
nicht sagen, *welche App* gerade telefoniert. Echtes Per-App-VPN gibt es auf
iOS nur per MDM (Managed App Distribution) oder mit Apples Content-Filter-
Entitlement, das Apple nur für freigegebene Apps (z. B. Jugendschutz)
verteilt. Die Domain-Ebene ist der praktikable Weg – z. B. alle iCloud-
Sync-Verbindungen abschalten, während alles andere normal bleibt.

## Voraussetzungen zum Bauen und Installieren

- **Mac mit Xcode 15+** (zum Kompilieren und Installieren auf das iPhone)
- **Apple Developer Program (99 $/Jahr):** Die Network-Extension-Entitlements
  (`packet-tunnel-provider`) gibt es **nicht für kostenlose Accounts**. Ohne
  bezahltes Programm lässt sich die App nicht aufs iPhone installieren.
- **XcodeGen** zum Erzeugen des Xcode-Projekts aus `project.yml`:
  `brew install xcodegen`

## Bauen & installieren

```bash
git clone https://github.com/revoltecsolar/Apple-VPN-Filter.git
cd Apple-VPN-Filter
xcodegen generate            # erzeugt AppleVPNFilter.xcodeproj
open AppleVPNFilter.xcodeproj
```

1. In Xcode beide Targets markieren (App + `PacketFilterExtension`) und unter
   „Signing & Capabilities“ dein **Team** auswählen (automatisches Signing).
2. iPhone per Kabel verbinden → App auswählen → **Run**.
3. Auf dem iPhone: Einstellungen → Allgemeine VPN- und Geräteverwaltung →
   App vertrauen (beiSideloading mit Entwickler-Zertifikat).
4. App starten → **Starten** → iOS fragt einmalig nach Erlaubnis für das
   VPN-Profil (Der VPN-Typ „IKEv2“-Hinweis ist normal – es ist ein
   Network-Extension-VPN).

## CI

Der Workflow „**Build iOS App**“ (`.github/workflows/build-ios.yml`) erzeugt
das Xcode-Projekt mit XcodeGen, kompiliert beider Targets für den iOS-
Simulator (ohne Signierung) und hängt das Ergebnis als Artefakt an. So sind
Kompilierfehler direkt im Repo sichtbar – Installieren auf ein Gerät geht
nur über einen Mac mit Zertifikaten.

## Projektstruktur

```
project.yml                      XcodeGen-Definition (App + Extension, App Group)
Shared/FilterModels.swift        Kategorien/Domain-Listen, FilterSettings (App Group)
AppleVPNFilter/                  SwiftUI-App: VPN-Steuerung, Schalter, Statistik
  ├─ AppleVPNFilterApp.swift
  ├─ ContentView.swift
  ├─ VPNManager.swift            NETunnelProviderManager-Verwaltung
  └─ SettingsStore.swift         Einstellungen + Statistik-Anzeige
PacketFilterExtension/           Die VPN-Extension (läuft als eigener Prozess)
  ├─ PacketTunnelProvider.swift  Einstiegspunkt: Tunnel aufbauen, Paketschleife
  ├─ FlowTable.swift             Flow-Verwaltung, DNS-Handler, Blockregeln
  ├─ TCPFlow.swift               Userspace-TCP-Stack (Relay)
  ├─ UDPFlow.swift               UDP-Relay
  ├─ DNSProtocol.swift           DNS parsen/bauen (inkl. Kompression)
  └─ IPPacket.swift              IPv4/IPv6 parsen/bauen, Prüfsummen
.github/workflows/build-ios.yml  CI-Build (macOS-Runner)
```

## Bekannte Einschränkungen

- **DoH/DoT:** Apps mit eigenen, unbekannten DoH-Endpunkten können den
  DNS-Filter umgehen ( verschlüsselt). Der Umgehungsschutz deckt die
  bekannten Resolver ab; Port 853 (DNS-over-TLS) blockiert der Tunnel-Design
  indirekt, da DNS grundsätzlich durch den Provider läuft.
- **Fragmentierte IP-Pakete** werden verworfen (praktisch selten).
- Große Downloads laufen durch den Userspace-TCP-Stack – in der Praxis
  schnell genug fürs Alltägliche, aber nicht auf Augenhöhe mit
  ausgereiften VPN-Apps.
- QUIC/HTTP3 (UDP 443) wird transparent weitergeleitet; blockierte Domains
  funktionieren trotzdem, weil die Namensauflösung immer durch den Filter
  geht.

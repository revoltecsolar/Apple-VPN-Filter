import Foundation

/// Eine filterbare Apple-Dienst-Kategorie mit zugehoerigen Domain-Suffixen.
struct ServiceCategory: Codable, Equatable, Identifiable {
    var id: String { key }
    let key: String
    let name: String
    let description: String
    let domains: [String]
    var enabled: Bool
}

/// Gesamte Filter-Konfiguration. Wird in der App Group gespeichert, damit die
/// VPN-Extension (Packet Tunnel Provider) sie auslesen kann.
struct FilterSettings: Codable {
    var categories: [ServiceCategory]
    var customBlocked: [String]
    var allowList: [String]
    var blockKnownDoH: Bool
    var hardBlockIPRanges: Bool

    static let appGroupId = "group.com.revoltecsolar.applevpnfilter"
    static let storageKey = "filterSettings.v1"
    static let blockedCountKey = "stats.blockedCount"
    static let allowedCountKey = "stats.allowedCount"

    /// Katalog der filterbaren Apple-Dienste.
    static func defaultSettings() -> FilterSettings {
        let categories: [ServiceCategory] = [
            ServiceCategory(
                key: "apple_all",
                name: "Alles von Apple",
                description: "Sperrt saemtliche Apple-Domains (apple.com, icloud.com, mzstatic.com, aaplimg.com, …) und optional Apples IP-Bereich 17.0.0.0/8.",
                domains: ["apple.com", "icloud.com", "icloud-content.com", "me.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com", "apple-dns.net", "apple-mapkit.com"],
                enabled: false
            ),
            ServiceCategory(
                key: "icloud",
                name: "iCloud",
                description: "iCloud-Sync, iCloud Drive, Fotos, Backups.",
                domains: ["icloud.com", "icloud-content.com", "icloud.apple.com", "me.com"],
                enabled: false
            ),
            ServiceCategory(
                key: "appstore",
                name: "App Store & iTunes",
                description: "App-Downloads, Updates via App Store, Kaufabwicklung.",
                domains: ["apps.apple.com", "itunes.apple.com", "mzstatic.com", "appattest.apple.com"],
                enabled: false
            ),
            ServiceCategory(
                key: "updates",
                name: "Software-Updates",
                description: "iOS/macOS-Updates und Update-Pruefung (swscan, swdist, mesu).",
                domains: ["swscan.apple.com", "swdist.apple.com", "swcdn.apple.com", "mesu.apple.com", "gg.apple.com"],
                enabled: false
            ),
            ServiceCategory(
                key: "telemetry",
                name: "Telemetrie & Werbung",
                description: "Analysedaten und Ad-SDK-Aufrufe von Apple-Diensten.",
                domains: ["xp.apple.com", "iadsdk.apple.com", "np-tr.itunes.apple.com", "ads.apple.com"],
                enabled: false
            ),
            ServiceCategory(
                key: "siri",
                name: "Siri & Diktat",
                description: "Spracherkennung und Siri-Anfragen.",
                domains: ["guzzoni.apple.com", "smoot.apple.com"],
                enabled: false
            ),
            ServiceCategory(
                key: "maps",
                name: "Karten & Ortungsdienste",
                description: "Apple-Karten, Kacheln und Positions-Dienste.",
                domains: ["maps.apple.com", "gs-loc.apple.com", "gsp-ssl.ls.apple.com"],
                enabled: false
            ),
        ]
        return FilterSettings(
            categories: categories,
            customBlocked: [],
            allowList: [],
            blockKnownDoH: false,
            hardBlockIPRanges: false
        )
    }

    /// Bekannte DoH-/Umgehungs-Resolver (falls aktiviert, werden Verbindungen
    /// zu diesen IPs blockiert, damit Apps den Domain-Filter nicht umgehen).
    static let knownDoHIPs: Set<String> = [
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
        "9.9.9.9", "149.112.112.112",
        "94.140.14.14", "94.140.15.15",
        "185.228.168.9", "185.228.169.9",
        "45.90.28.0", "45.90.30.0",
        "76.76.19.19",
        "2001:4860:4860::8888", "2001:4860:4860::8844",
        "2606:4700:4700::1111", "2606:4700:4700::1001",
    ]

    static var sharedDefaults: UserDefaults? {
        UserDefaults(suiteName: appGroupId)
    }

    static func load() -> FilterSettings {
        guard let defaults = sharedDefaults,
              let data = defaults.data(forKey: storageKey) else {
            return defaultSettings()
        }
        do {
            return try JSONDecoder().decode(FilterSettings.self, from: data)
        } catch {
            return defaultSettings()
        }
    }

    func save() {
        guard let defaults = sharedDefaults,
              let data = try? JSONEncoder().encode(self) else { return }
        defaults.set(data, forKey: storageKey)
    }

    /// Alle aktuell blockierten Domain-Suffixe (normalisiert, ohne fuehrenden Punkt).
    func blockedSuffixes() -> Set<String> {
        var suffixes = Set<String>()
        for category in categories where category.enabled {
            for domain in category.domains {
                suffixes.insert(DomainFilter.normalize(domain))
            }
        }
        for domain in customBlocked {
            let normalized = DomainFilter.normalize(domain)
            if !normalized.isEmpty { suffixes.insert(normalized) }
        }
        return suffixes
    }

    /// Erlaubte Domains haben Vorrang vor Block-Eintraegen (z. B. "maps.apple.com"
    /// erlauben, obwohl "Alles von Apple" blockiert ist).
    func allowedSuffixes() -> Set<String> {
        Set(allowList.map { DomainFilter.normalize($0) }.filter { !$0.isEmpty })
    }

    func isBlocked(domain: String, blocked: Set<String>, allowed: Set<String>) -> Bool {
        let normalized = DomainFilter.normalize(domain)
        guard !normalized.isEmpty else { return false }
        for suffix in allowed where DomainFilter.matches(domain: normalized, suffix: suffix) {
            return false
        }
        for suffix in blocked where DomainFilter.matches(domain: normalized, suffix: suffix) {
            return true
        }
        return false
    }
}

/// Normalisierung und Suffix-Matching fuer Domainnamen.
enum DomainFilter {
    static func normalize(_ domain: String) -> String {
        var value = domain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        while value.hasSuffix(".") { value.removeLast() }
        if value.hasPrefix("*.") { value.removeFirst(2) }
        return value
    }

    /// true, wenn `domain` dem Suffix entspricht (exakt oder als Subdomain).
    static func matches(domain: String, suffix: String) -> Bool {
        if suffix.isEmpty { return false }
        if domain == suffix { return true }
        return domain.hasSuffix("." + suffix)
    }
}

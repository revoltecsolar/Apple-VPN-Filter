import Foundation
import Combine

/// App-seitige Verwaltung der Filtereinstellungen (Persistenz in der App Group).
@MainActor
final class SettingsStore: ObservableObject {
    @Published var settings: FilterSettings {
        didSet {
            settings.save()
            VPNManager.shared.pushSettingsToProvider()
        }
    }

    @Published var blockedCount: Int = 0
    @Published var allowedCount: Int = 0

    private var statsTimer: Timer?

    init() {
        settings = FilterSettings.load()
        refreshStats()
        statsTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.refreshStats()
            }
        }
    }

    deinit {
        statsTimer?.invalidate()
    }

    func refreshStats() {
        guard let defaults = FilterSettings.sharedDefaults else { return }
        blockedCount = defaults.integer(forKey: FilterSettings.blockedCountKey)
        allowedCount = defaults.integer(forKey: FilterSettings.allowedCountKey)
    }

    func toggle(category: ServiceCategory, enabled: Bool) {
        if let index = settings.categories.firstIndex(where: { $0.key == category.key }) {
            settings.categories[index].enabled = enabled
        }
    }

    func addCustomDomain(_ domain: String) {
        let normalized = DomainFilter.normalize(domain)
        guard !normalized.isEmpty else { return }
        if !settings.customBlocked.contains(normalized) {
            settings.customBlocked.append(normalized)
        }
    }

    func removeCustomDomain(_ domain: String) {
        settings.customBlocked.removeAll { $0 == domain }
    }

    func addAllowDomain(_ domain: String) {
        let normalized = DomainFilter.normalize(domain)
        guard !normalized.isEmpty else { return }
        if !settings.allowList.contains(normalized) {
            settings.allowList.append(normalized)
        }
    }

    func removeAllowDomain(_ domain: String) {
        settings.allowList.removeAll { $0 == domain }
    }

    func resetStats() {
        guard let defaults = FilterSettings.sharedDefaults else { return }
        defaults.set(0, forKey: FilterSettings.blockedCountKey)
        defaults.set(0, forKey: FilterSettings.allowedCountKey)
        refreshStats()
    }
}

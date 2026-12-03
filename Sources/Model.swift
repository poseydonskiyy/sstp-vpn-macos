import AppKit
import Foundation
import UniformTypeIdentifiers

enum AppTheme: String, CaseIterable, Identifiable {
    case system, light, dark

    var id: Self { self }

    var title: String {
        switch self {
        case .system: L("Системная")
        case .light: L("Светлая")
        case .dark: L("Тёмная")
        }
    }
}

@MainActor
final class VPNModel: ObservableObject {
    enum State: Equatable {
        case disconnected, connecting, connected(String), reconnecting, disconnecting

        var label: String {
            switch self {
            case .disconnected: L("Не подключено")
            case .connecting: L("Подключение…")
            case .connected: L("Подключено")
            case .reconnecting: L("Переподключение…")
            case .disconnecting: L("Отключение…")
            }
        }

        var symbol: String {
            switch self {
            case .disconnected: "shield"
            case .connecting, .reconnecting: "arrow.triangle.2.circlepath"
            case .connected: "checkmark.shield.fill"
            case .disconnecting: "shield.slash"
            }
        }
    }

    @Published private(set) var library: ProfileLibrary
    @Published var profile: Profile
    @Published var password = ""
    @Published private(set) var state: State = .disconnected
    @Published private(set) var engine: String?
    @Published private(set) var certificates: [CertificateInfo] = []
    @Published private(set) var customBundle = false
    @Published private(set) var logs: [String] = []
    @Published private(set) var supportReport: SupportReport?
    @Published var error: String?
    @Published var notice: String?
    @Published var theme = AppTheme(rawValue: UserDefaults.standard.string(forKey: "appTheme") ?? "") ?? .system {
        didSet { UserDefaults.standard.set(theme.rawValue, forKey: "appTheme") }
    }
    @Published var languageOverride: AppLanguage? = UserDefaults.standard.string(forKey: "appLanguage").flatMap(AppLanguage.init(rawValue:)) {
        didSet {
            L10n.use(languageOverride ?? L10n.systemLanguage)
            UserDefaults.standard.set(languageOverride?.rawValue, forKey: "appLanguage")
        }
    }
    @Published var reconnectAfterDrop = UserDefaults.standard.bool(forKey: "reconnectAfterDrop") {
        didSet { UserDefaults.standard.set(reconnectAfterDrop, forKey: "reconnectAfterDrop") }
    }
    @Published private(set) var serviceStatus = NetworkService.status()
    @Published private(set) var serviceChanging = false
    @Published private(set) var serviceNotice: String?
    private let session = PrivilegedSession()
    private var pendingQuit = false
    private var passwords: [String: String] = [:]
    @Published private var dnsServersOverride: String?

    var dnsServersInput: String {
        get {
            if let dnsServersOverride { return dnsServersOverride }
            guard let suffix = try? profile.validatedDNSSuffix() else { return "" }
            return profile.dnsRules?.first(where: { $0.suffix == suffix })?.servers.joined(separator: ", ") ?? ""
        }
        set { dnsServersOverride = newValue }
    }

    var busy: Bool { state != .disconnected }
    var canConnect: Bool { !busy && !serviceChanging && engine != nil && library.selected != nil }
    var awaitingConnection: Bool { state == .connecting || state == .reconnecting }

    init() {
        let library = Storage.load()
        self.library = library
        profile = library.selected?.settings ?? Profile()
        L10n.use(languageOverride ?? L10n.systemLanguage)
        if let selected = library.selected, profile.remember { password = Storage.readPassword(selected.id) }
        refreshEngine()
        refreshCustomCertificates()
    }

    func refreshEngine() { engine = Engine.executable }

    private func saveSettings(beforePersist: () throws -> Void = {}) throws {
        guard let selected = library.selected else { return }
        var updated = library
        try updated.update(profile, id: selected.id, dnsServers: dnsServersOverride)
        try beforePersist()
        try Storage.save(updated)
        library = updated
        profile = updated.selected?.settings ?? profile
        dnsServersOverride = nil
    }

    func saveProfile() {
        guard !busy, let selected = library.selected else { return }
        do {
            try saveSettings {
                if profile.remember {
                    try Storage.savePassword(password.isEmpty ? nil : password, for: selected.id)
                }
            }
            notice = L("Профиль сохранён.")
        } catch { self.error = error.localizedDescription }
    }

    func selectProfile(_ id: String) {
        guard !busy, let selected = library.selected, id != selected.id,
              library.profiles.contains(where: { $0.id == id }) else { return }
        var updated = library
        updated.selectedID = id
        do {
            try updated.update(profile, id: selected.id, dnsServers: dnsServersOverride)
            try activate(updated)
            notice = nil
        } catch { self.error = error.localizedDescription }
    }

    func createProfile() {
        guard !busy, library.profiles.isEmpty else { return }
        let starter = SavedProfile(id: UUID().uuidString, name: SavedProfile.defaultName,
                                   settings: Profile(), hasDefaultName: true)
        do {
            try activate(ProfileLibrary(profiles: [starter], selectedID: starter.id))
            notice = nil
        } catch { self.error = error.localizedDescription }
    }

    func deleteProfile(_ id: String) {
        guard !busy, library.selected?.id == id else { return }
        var updated = library
        updated.remove(id)
        do { try activate(updated) }
        catch {
            self.error = error.localizedDescription
            return
        }
        notice = L("Профиль удалён.")
        var cleanupErrors: [String] = []
        do { try Storage.savePassword(nil, for: id) }
        catch { cleanupErrors.append(L("Не удалось удалить его пароль. \(error.localizedDescription)")) }
        if id == ProfileLibrary.legacyID {
            do { try Storage.removeLegacySnapshot() }
            catch { cleanupErrors.append(L("Не удалось удалить прежнюю копию настроек. \(error.localizedDescription)")) }
        }
        if !cleanupErrors.isEmpty {
            self.error = L("Профиль удалён. ") + cleanupErrors.joined(separator: "\n")
        }
    }

    func openWindowsConfig() throws -> String? {
        let panel = NSOpenPanel()
        panel.title = L("Выберите скрипт настройки SSTP для Windows")
        panel.allowedContentTypes = [.plainText, UTType(filenameExtension: "ps1") ?? .data]
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return try WindowsConfig.decode(Data(contentsOf: url))
    }

    func importWindows(_ text: String) throws {
        guard !busy else { return }
        let imported = try WindowsConfig.parse(text)
        var updated = library
        if let selected = library.selected { try updated.update(profile, id: selected.id, dnsServers: dnsServersOverride) }
        try updated.addWindows(imported)
        try activate(updated)
        let routes = try VPNRoute.parse(profile.routes).count
        notice = L("Импортировано профилей: \(imported.count). Маршрутов в выбранном профиле: \(routes).")
    }

    private func activate(_ updated: ProfileLibrary) throws {
        try Storage.save(updated)
        if let previous = library.selected {
            passwords[previous.id] = updated.profiles.contains(where: { $0.id == previous.id }) ? password : nil
        }
        library = updated
        profile = updated.selected?.settings ?? Profile()
        dnsServersOverride = nil
        password = updated.selected.map { passwords[$0.id] ?? (profile.remember ? Storage.readPassword($0.id) : "") } ?? ""
        refreshCustomCertificates()
    }

    func setRemember(_ value: Bool) {
        guard let selected = library.selected else { return }
        let previous = profile.remember
        profile.remember = value
        do {
            try saveSettings {
                try Storage.savePassword(value && !password.isEmpty ? password : nil, for: selected.id)
            }
        } catch {
            profile.remember = previous
            self.error = error.localizedDescription
        }
    }

    func setTrustMode(_ mode: ServerTrustMode) {
        guard library.selected != nil else { return }
        let previous = profile.serverTrust
        profile.serverTrust = mode
        do { try saveSettings() }
        catch {
            profile.serverTrust = previous
            self.error = error.localizedDescription
            return
        }
        refreshCustomCertificates()
    }

    func setFullTunnel(_ enabled: Bool) {
        guard !busy, library.selected != nil else { return }
        let previous = profile.fullTunnel
        profile.fullTunnel = enabled
        do { try saveSettings() }
        catch {
            profile.fullTunnel = previous
            self.error = error.localizedDescription
        }
    }

    func connect() {
        guard !busy, !serviceChanging, let selected = library.selected else { return }
        do {
            refreshEngine()
            guard engine != nil else { throw Failure(L("В приложении отсутствует сетевой компонент sstpc.")) }
            var bundle = Data()
            if profile.trustMode == .custom {
                try loadCustomCertificates()
                guard customBundle else {
                    throw Failure(L("Импортируйте комплект CA в разделе «Сертификаты» или выберите системное доверие macOS."))
                }
                let usableCA = certificates.filter(\.current)
                guard !usableCA.isEmpty else {
                    throw Failure(L("Проверьте сроки действия сертификатов в разделе «Сертификаты»."))
                }
                bundle = Certificates.pem(usableCA)
            }
            let connectionProfile = try profile.withDNSSettings(serversInput: dnsServersOverride)
            let request = VPNRequest(profile: connectionProfile, password: password,
                                     certificates: bundle, language: L10n.language,
                                     reconnectAfterDrop: reconnectAfterDrop)
            _ = try request.validate()
            try saveSettings {
                if profile.remember { try Storage.savePassword(password, for: selected.id) }
            }
            supportReport = SupportReport(profile: request.profile, reconnect: reconnectAfterDrop)
            supportReport?.record(.started)
            state = .connecting
            notice = nil
            log(L("Запрошено подключение к \(profile.server):\(profile.port)."))
            session.start(request) { [weak self] event in
                DispatchQueue.main.async { self?.receive(event) }
            }
        } catch { self.error = error.localizedDescription }
    }

    func disconnect() {
        guard busy, state != .disconnecting else { return }
        state = .disconnecting
        session.stop()
    }

    func requestQuit() -> NSApplication.TerminateReply {
        guard busy || serviceChanging else { return .terminateNow }
        pendingQuit = true
        if busy { disconnect() }
        return .terminateLater
    }

    func changeService(_ action: ServiceMaintenance.Action) {
        guard !busy, !serviceChanging else { return }
        serviceChanging = true
        serviceNotice = nil
        session.changeService(action) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                self.serviceChanging = false
                self.serviceStatus = NetworkService.status()
                switch result {
                case .success(true):
                    self.serviceNotice = action == .install
                        ? L("Системная служба готова к подключениям.")
                        : L("Системная служба удалена.")
                case .success(false):
                    self.serviceNotice = L("Запрос разрешения администратора отменён.")
                case .failure(let error):
                    self.error = error.localizedDescription
                }
                if self.pendingQuit { NSApp.reply(toApplicationShouldTerminate: true) }
            }
        }
    }

    func importCertificates(append: Bool) {
        let panel = NSOpenPanel()
        panel.title = L("Выберите новую цепочку или отдельные сертификаты CA")
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }
        do {
            let imported = try panel.urls.flatMap { try Certificates.parse(Data(contentsOf: $0)) }
            guard imported.allSatisfy(\.current) else {
                throw Failure(L("В выбранном комплекте есть сертификаты вне срока действия."))
            }
            try saveCertificates((append ? certificates : []) + imported)
            notice = L("Общий комплект CA обновлён.")
        } catch { self.error = error.localizedDescription }
    }

    func removeCertificate(_ item: CertificateInfo) {
        guard certificates.count > 1 else { return }
        do {
            try saveCertificates(certificates.filter { $0.id != item.id })
            notice = L("Сертификат удалён из общего комплекта.")
        } catch { self.error = error.localizedDescription }
    }

    private func saveCertificates(_ group: [CertificateInfo]) throws {
        let parsed = try Certificates.parse(Certificates.pem(group))
        try Storage.prepare()
        try Certificates.pem(parsed).write(to: Storage.customCA, options: .atomic)
        certificates = parsed
        customBundle = true
    }

    func replaceRoutes(_ routes: [VPNRoute]) throws {
        guard let selected = library.selected else { return }
        var updated = library
        var settings = profile
        settings.routes = routes.map(\.description).joined(separator: "\n")
        try updated.update(settings, id: selected.id, dnsServers: dnsServersOverride)
        try Storage.save(updated)
        library = updated
        profile = updated.selected?.settings ?? settings
        dnsServersOverride = nil
    }

    func clearLog() {
        logs.removeAll()
        supportReport = nil
    }

    private func loadCustomCertificates() throws {
        customBundle = FileManager.default.fileExists(atPath: Storage.customCA.path)
        certificates = try customBundle
            ? Certificates.parse(Data(contentsOf: Storage.customCA))
            : []
    }

    private func refreshCustomCertificates() {
        guard profile.trustMode == .custom else { return }
        do { try loadCustomCertificates() }
        catch {
            certificates = []
            self.error = error.localizedDescription
        }
    }

    private func receive(_ event: VPNEvent) {
        switch event.type {
        case "diagnostic":
            if let observation = event.diagnostic { supportReport?.record(observation) }
        case "connected":
            supportReport?.record(.connected)
            if state != .disconnecting { state = .connected(event.message) }
            log(L("VPN подключён · \(event.message)."))
        case "reconnecting":
            supportReport?.record(.reconnecting)
            if state != .disconnecting { state = .reconnecting }
            log(event.message)
        case "log":
            log(event.message)
        case "cancelled":
            supportReport?.record(.cancelled)
            log(event.message)
        case "error":
            supportReport?.record(.failed)
            error = event.message
            log(event.message)
        case "closed":
            if state == .disconnecting { supportReport?.record(.disconnected) }
            state = .disconnected
            if pendingQuit { NSApp.reply(toApplicationShouldTerminate: true) }
        default:
            break
        }
    }

    private func log(_ message: String) {
        let time = Date().formatted(.dateTime.hour().minute().second())
        logs.append("[\(time)] \(message)")
        if logs.count > 500 { logs.removeFirst(logs.count - 500) }
    }
}

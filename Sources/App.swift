import AppKit
import SwiftUI

@MainActor
class AppDelegate: NSObject, NSApplicationDelegate {
    weak var model: VPNModel?

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        model?.requestQuit() ?? .terminateNow
    }
}

#if !SSTP_MONTEREY
@main
struct SSTPApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = VPNModel()

    var body: some Scene {
        Window("SSTP VPN", id: "main") {
            VPNWindow(model: model)
                .preferredColorScheme(model.theme.colorScheme)
                .onAppear { delegate.model = model }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                    model.refreshEngine()
                }
        }
        .defaultSize(width: 890, height: 680)
        .windowResizability(.contentMinSize)

        MenuBarExtra("SSTP VPN · \(model.state.label)", systemImage: model.state.symbol) {
            ModernTunnelMenu(model: model)
                .preferredColorScheme(model.theme.colorScheme)
                .onAppear { delegate.model = model }
        }
        .menuBarExtraStyle(.window)
    }
}

private extension AppTheme {
    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}

private struct ModernTunnelMenu: View {
    @Environment(\.openWindow) private var openWindow
    @ObservedObject var model: VPNModel

    var body: some View {
        TunnelMenu(model: model) {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}
#endif

private enum Page: CaseIterable, Identifiable {
    case connection, routes, certificates, journal, settings

    var title: String {
        switch self {
        case .connection: L("Подключение")
        case .routes: L("Маршруты")
        case .certificates: L("Сертификаты")
        case .journal: L("Журнал")
        case .settings: L("Настройки")
        }
    }

    var id: Self { self }
    var icon: String {
        switch self {
        case .connection: "shield.lefthalf.filled"
        case .routes: "point.topleft.down.to.point.bottomright.curvepath"
        case .certificates: "checkmark.seal"
        case .journal: "list.bullet.rectangle"
        case .settings: "gearshape"
        }
    }
}

private let accent = Color(red: 0.08, green: 0.48, blue: 0.45)

private struct ConnectionAction: View {
    @ObservedObject var model: VPNModel

    var body: some View {
        Button(model.busy ? (model.awaitingConnection ? L("Отменить") : L("Отключить")) : L("Подключить")) {
            if model.busy { model.disconnect() }
            else { model.connect() }
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.large)
        .disabled(model.state == .disconnecting || (!model.busy && !model.canConnect))
    }
}

private struct ConnectionStatus: View {
    @ObservedObject var model: VPNModel

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: model.state.symbol)
                .font(.system(size: 22, weight: .semibold))
                .foregroundStyle(accent)
                .frame(width: 44, height: 44)
                .background(accent.opacity(0.13), in: RoundedRectangle(cornerRadius: 12))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(model.state.label).font(.headline)
                if let profile = model.library.selected {
                    Text(profile.displayName).foregroundStyle(.secondary).font(.callout)
                        .lineLimit(1).truncationMode(.middle)
                }
            }
        }
    }
}

struct TunnelMenu: View {
    @ObservedObject var model: VPNModel
    let showWindow: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            ConnectionStatus(model: model)
            if let error = model.error {
                Text(error).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
            }
            ConnectionAction(model: model)
            Divider()
            Button(L("Открыть окно"), action: showWindow)
            Button(model.busy ? L("Отключить и выйти") : L("Выйти")) { NSApp.terminate(nil) }
        }
        .padding(16)
        .frame(width: 300, alignment: .leading)
        .tint(accent)
    }
}

struct VPNWindow: View {
    @ObservedObject var model: VPNModel
    @State private var page: Page = .connection
    @State private var windowsImport = false
    @State private var profileToDelete: SavedProfile?

    var body: some View {
        HStack(spacing: 0) {
            sidebar
            Divider()
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Text(page.title).font(.system(size: 28, weight: .semibold))
                    Spacer()
                    if page == .connection {
                        Button(L("Импорт PowerShell…")) { windowsImport = true }
                        .fixedSize()
                        .disabled(model.busy)
                    }
                }
                .padding(.horizontal, 28)
                .padding(.vertical, 22)
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        switch page {
                        case .connection: connection
                        case .routes:
                            if model.library.selected != nil { RoutePage(model: model) }
                            else { noProfiles }
                        case .certificates:
                            if let selected = model.library.selected { certificates(for: selected) }
                            else { noProfiles }
                        case .journal: journal
                        case .settings: settings
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 28)
                    .padding(.bottom, 20)
                }
                if page != .connection {
                    Divider()
                    footer
                }
            }
            .background(Color(nsColor: .windowBackgroundColor))
        }
        .frame(minWidth: 760, minHeight: 530)
        .tint(accent)
        .alert("SSTP VPN", isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } })) {
            Button("OK", role: .cancel) { model.error = nil }
        } message: {
            Text(model.error ?? "")
        }
        .sheet(isPresented: $windowsImport) {
            WindowsImportSheet(model: model)
        }
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 9) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .frame(width: 36, height: 36)
                    .accessibilityHidden(true)
                Text("SSTP VPN").font(.title3.weight(.semibold))
            }
            .padding(.horizontal, 10)
            .padding(.bottom, 20)
            ForEach(Page.allCases) { item in
                Button {
                    page = item
                    model.notice = nil
                } label: {
                    Label(item.title, systemImage: item.icon)
                        .font(.system(size: 13, weight: page == item ? .semibold : .regular))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(page == item ? accent.opacity(0.13) : .clear, in: RoundedRectangle(cornerRadius: 7))
                        .foregroundStyle(page == item ? accent : .primary)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(page == item ? .isSelected : [])
            }
            Spacer()
            HStack(spacing: 6) {
                Image(systemName: model.engine == nil ? "exclamationmark.circle" : "checkmark.circle")
                Text(model.engine == nil ? L("sstpc не найден") : L("sstpc доступен"))
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 10)
        }
        .padding(14)
        .frame(width: 190)
        .background(.regularMaterial)
    }

    private var connection: some View {
        Group {
            HStack(spacing: 16) {
                ConnectionStatus(model: model)
                Spacer(minLength: 16)
                if case .connected(let interface) = model.state {
                    Text(interface).font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                ConnectionAction(model: model)
            }
            .padding(16)
            .background(accent.opacity(0.09), in: RoundedRectangle(cornerRadius: 16))
            .overlay { RoundedRectangle(cornerRadius: 16).strokeBorder(accent.opacity(0.17)) }
            if model.engine == nil {
                Panel {
                    Label(L("Сетевой компонент недоступен"), systemImage: "exclamationmark.circle")
                        .font(.headline)
                    Text(L("Замените SSTP VPN.app копией из архива."))
                        .foregroundStyle(.secondary)
                }
            }
            if let selected = model.library.selected { profileEditor(for: selected) }
            else { noProfiles }
        }
    }

    private var settings: some View {
        VStack(alignment: .leading, spacing: 16) {
            Panel {
                Text(L("Внешний вид")).font(.headline)
                Picker(L("Тема"), selection: $model.theme) {
                    ForEach(AppTheme.allCases) { theme in Text(theme.title).tag(theme) }
                }
                .pickerStyle(.segmented)
                Picker(L("Язык приложения"), selection: $model.languageOverride) {
                    Text(L("Системный")).tag(nil as AppLanguage?)
                    ForEach(AppLanguage.allCases) { language in
                        Text(language.title).tag(Optional(language))
                    }
                }
            }
            Panel {
                Toggle(L("Переподключаться при сетевом сбое"), isOn: $model.reconnectAfterDrop)
                    .disabled(model.busy)
                Text(L("После разрыва сети приложение повторит подключение. Ошибка входа или сертификата остановит попытки."))
                    .font(.callout).foregroundStyle(.secondary)
            }
            Panel {
                Text(L("Разрешение macOS")).font(.headline)
                Text(L("Разрешение администратора действует, пока SSTP VPN открыт, в том числе в строке меню."))
                    .font(.callout).foregroundStyle(.secondary)
                Text(L("Установите службу, чтобы подключаться без запроса администратора после перезапуска приложения или Mac."))
                    .font(.callout).foregroundStyle(.secondary)
                if model.serviceStatus == .needsApproval {
                    Text(L("Подтвердите доступ к службе для этой сборки и пользователя."))
                        .font(.callout).foregroundStyle(.secondary)
                }
                HStack {
                    if model.serviceStatus == .installed {
                        Label(L("Системная служба установлена"), systemImage: "checkmark.circle")
                    } else {
                        Button(model.serviceStatus == .absent ? L("Установить службу…") : L("Обновить службу…")) {
                            model.changeService(.install)
                        }
                    }
                    if model.serviceStatus != .absent {
                        Button(L("Удалить службу…"), role: .destructive) { model.changeService(.remove) }
                    }
                    if model.serviceChanging { ProgressView().controlSize(.small) }
                }
                .disabled(model.busy || model.serviceChanging)
                if let notice = model.serviceNotice { Text(notice).font(.caption).foregroundStyle(.secondary) }
            }
        }
    }

    private var noProfiles: some View {
        Panel {
            Text(L("Нет профилей")).font(.headline)
            Button(L("Создать профиль")) {
                model.createProfile()
                page = .connection
            }
        }
    }

    private func profileEditor(for selected: SavedProfile) -> some View {
        Panel {
            VStack(alignment: .leading, spacing: 13) {
                Picker(L("Профиль"), selection: Binding(
                    get: { model.library.selected?.id ?? selected.id }, set: { model.selectProfile($0) }
                )) {
                    ForEach(model.library.profiles) { profile in
                        Text(profile.title).tag(profile.id)
                    }
                }
                HStack(alignment: .top, spacing: 12) {
                    Entry(L("Сервер")) {
                        TextField("vpn.example.com", text: $model.profile.server)
                            .accessibilityLabel(L("Сервер"))
                    }
                    Entry(L("Порт")) {
                        TextField("443", text: $model.profile.port)
                            .accessibilityLabel(L("Порт"))
                    }
                    .frame(width: 85)
                }
                if model.profile.fullTunnel != true {
                    DisclosureGroup(L("Маршрут до VPN-сервера")) {
                        Toggle(L("Использовать системный маршрут"), isOn: Binding(
                            get: { model.profile.useSystemRouteForServer == true },
                            set: { model.profile.useSystemRouteForServer = $0 }
                        ))
                        if model.profile.usesSystemRouteForServer {
                            Entry(L("IPv4 для подключения (необязательно)")) {
                                TextField(L("По DNS"), text: Binding(
                                    get: { model.profile.serverIPv4Override ?? "" },
                                    set: { model.profile.serverIPv4Override = $0 }
                                ))
                            }
                        }
                    }
                }
                Entry(L("Логин VPN")) {
                    TextField("user@example.com", text: $model.profile.login)
                        .accessibilityLabel(L("Логин VPN"))
                }
                Menu {
                    ForEach(PPPAuthentication.allCases) { method in
                        Toggle(method.title, isOn: Binding(
                            get: { model.profile.authentication.contains(method) },
                            set: { enabled in
                                var selected = Set(model.profile.authentication)
                                if enabled { selected.insert(method) } else { selected.remove(method) }
                                if !selected.isEmpty {
                                    model.profile.pppAuthentication = PPPAuthentication.allCases.filter { selected.contains($0) }
                                }
                            }
                        ))
                        .disabled(model.profile.authentication == [method])
                    }
                    Divider()
                    Picker(L("Шифрование внутри PPP"), selection: Binding(
                        get: { model.profile.pppEncryption ?? .optional },
                        set: { model.profile.pppEncryption = $0 }
                    )) {
                        ForEach(PPPEncryption.allCases) { level in
                            Text(level.title).tag(level)
                        }
                    }
                } label: {
                    Text(L("Метод PPP · \(model.profile.authentication.map(\.title).joined(separator: ", "))"))
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                HStack(alignment: .top, spacing: 12) {
                    Entry(L("DNS-суффикс")) {
                        TextField("corp.example.com", text: Binding(
                            get: { model.profile.dnsSuffix ?? "" },
                            set: { model.profile.dnsSuffix = $0.isEmpty ? nil : $0 }
                        ))
                        .accessibilityLabel(L("DNS-суффикс"))
                    }
                    Entry(L("DNS-серверы (необязательно)")) {
                        TextField("192.0.2.53, 192.0.2.54", text: $model.dnsServersInput)
                            .accessibilityLabel(L("DNS-серверы (необязательно)"))
                    }
                }
                let searchSuffix = try? model.profile.validatedDNSSuffix()
                ForEach((model.profile.dnsRules ?? []).filter { $0.suffix != searchSuffix }, id: \.suffix) { rule in
                    #if SSTP_MONTEREY
                    HStack {
                        Text(rule.suffix)
                        Spacer()
                        Text(rule.servers.joined(separator: ", ")).foregroundStyle(.secondary)
                    }
                    #else
                    LabeledContent(rule.suffix, value: rule.servers.joined(separator: ", "))
                    #endif
                }
                Entry(L("Пароль VPN")) {
                    SecureField(L("Введите пароль"), text: $model.password)
                        .accessibilityLabel(L("Пароль VPN"))
                }
                Toggle(L("Сохранять пароль в Связке ключей"), isOn: Binding(
                    get: { model.profile.remember }, set: { model.setRemember($0) }
                ))
            }
            .textFieldStyle(.roundedBorder)
            .disabled(model.busy)
            HStack {
                Button(L("Сохранить профиль")) { model.saveProfile() }
                .disabled(model.busy)
                if let notice = model.notice { Text(notice).font(.caption).foregroundStyle(.secondary) }
                Spacer()
                Button(L("Удалить профиль…"), role: .destructive) { profileToDelete = selected }
                    .disabled(model.busy)
                    .confirmationDialog(L("Удалить профиль?"), isPresented: Binding(
                        get: { profileToDelete != nil },
                        set: { if !$0 { profileToDelete = nil } }
                    ), titleVisibility: .visible, presenting: profileToDelete) { target in
                        Button(L("Удалить"), role: .destructive) { model.deleteProfile(target.id) }
                        Button(L("Отмена"), role: .cancel) {}
                    } message: { target in
                        Text(L("Профиль «\(target.displayName)», его маршруты и сохранённый пароль будут удалены."))
                    }
            }
        }
    }

    private func certificates(for selected: SavedProfile) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            Panel {
                Text(L("Проверка сервера · \(selected.displayName)")).font(.headline)
                Picker(L("Источник доверия"), selection: Binding(
                    get: { model.profile.trustMode }, set: { model.setTrustMode($0) }
                )) {
                    ForEach(ServerTrustMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .disabled(model.busy)
                Text(model.profile.trustMode == .system
                     ? L("macOS проверяет имя сервера и цепочку сертификатов при подключении.")
                     : L("Приложение проверяет имя сервера и использует корневые CA из общего комплекта."))
                    .foregroundStyle(.secondary)
            }
            if model.profile.trustMode == .custom { customCertificates }
        }
    }

    private var customCertificates: some View {
        Panel {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L("Общий комплект CA"))
                        .font(.headline)
                    Text(model.customBundle
                         ? L("Используется всеми профилями, в которых выбран этот источник доверия.")
                         : L("Добавьте корневой сертификат вашего центра сертификации."))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Menu(L("Обновить CA…")) {
                    Button(L("Добавить сертификаты…")) { model.importCertificates(append: true) }
                    Button(L("Заменить весь комплект…")) { model.importCertificates(append: false) }
                }
                .fixedSize()
                .disabled(model.busy)
            }
            if model.certificates.isEmpty {
                Text(L("Загрузите рабочий комплект сертификатов CA.")).foregroundStyle(.secondary)
            }
            ForEach(model.certificates) { item in
                Divider()
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: item.current && !item.expiring ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(item.current && !item.expiring ? Color.green : Color.orange)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(item.subject).fontWeight(.medium)
                        Text(item.starts.formatted(date: .abbreviated, time: .omitted) + " — " +
                             item.expires.formatted(date: .abbreviated, time: .omitted))
                        .font(.caption).foregroundStyle(.secondary)
                        if !item.current {
                            Text(L("Вне срока действия")).font(.caption).foregroundStyle(.red)
                        } else if item.expiring {
                            Text(L("Истекает в течение 30 дней")).font(.caption).foregroundStyle(.orange)
                        }
                    }
                    Spacer(minLength: 0)
                    Button(role: .destructive) { model.removeCertificate(item) } label: {
                        Image(systemName: "trash")
                    }
                    .help(L("Удалить из общего комплекта"))
                    .accessibilityLabel(L("Удалить \(item.subject)"))
                    .disabled(model.busy || model.certificates.count <= 1)
                }
            }
            if let notice = model.notice { Text(notice).font(.caption).foregroundStyle(.secondary) }
        }
    }

    private var journal: some View {
        Panel {
            HStack {
                Text(L("События подключения")).font(.headline)
                Spacer()
                Button(L("Скопировать")) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(model.logs.joined(separator: "\n"), forType: .string)
                }.disabled(model.logs.isEmpty)
                Button(L("Скопировать диагностику")) {
                    guard let report = model.supportReport else { return }
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(report.text, forType: .string)
                }
                .disabled(model.supportReport == nil)
                .help(L("Отчёт по последней попытке подключения. Использует метки вместо адресов и имён."))
                Button(L("Очистить")) { model.clearLog() }.disabled(model.logs.isEmpty)
            }
            if model.profile.fullTunnel == true && model.library.selected != nil {
                Toggle(L("Проверять интернет через Cloudflare после подключения"), isOn: Binding(
                    get: { model.profile.diagnoseInternet == true },
                    set: { model.profile.diagnoseInternet = $0 }
                ))
                .disabled(model.busy)
            }
            if model.logs.isEmpty {
                Text(L("Записей пока нет.")).foregroundStyle(.secondary).padding(.vertical, 20)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        Text(model.logs.joined(separator: "\n"))
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .id("log")
                    }
                    .frame(height: 280)
                    .onAppear { proxy.scrollTo("log", anchor: .bottom) }
                    #if SSTP_MONTEREY
                    .onChange(of: model.logs.last) { _ in proxy.scrollTo("log", anchor: .bottom) }
                    #else
                    .onChange(of: model.logs.last) { _, _ in proxy.scrollTo("log", anchor: .bottom) }
                    #endif
                }
            }
        }
    }

    private var footer: some View {
        HStack(spacing: 11) {
            if model.awaitingConnection || model.state == .disconnecting {
                ProgressView().controlSize(.small)
            } else {
                Circle().fill(model.busy ? Color.green : Color.secondary.opacity(0.5)).frame(width: 9, height: 9)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(model.state.label).font(.headline)
                if case .connected(let interface) = model.state {
                    Text(interface).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            ConnectionAction(model: model)
        }
        .padding(.horizontal, 28)
        .padding(.vertical, 14)
        .background(Color(nsColor: .controlBackgroundColor).opacity(0.65))
    }
}

private struct WindowsImportSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var model: VPNModel
    @State private var script = ""
    @State private var issue: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(L("Импорт из Windows")).font(.title2.bold())
            Text(L("Вставьте профиль SSTP, маршруты и DNS-правила PowerShell или откройте файл .ps1. Логин и пароль вводятся после импорта."))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $script)
                .font(.system(.body, design: .monospaced))
                .accessibilityLabel(L("Команды PowerShell"))
                .frame(minHeight: 195)
                .border(Color.secondary.opacity(0.3))
            if let issue {
                Text(issue).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button(L("Открыть файл…")) {
                    do {
                        if let text = try model.openWindowsConfig() {
                            script = text
                            issue = nil
                        }
                    } catch { issue = error.localizedDescription }
                }
                Spacer()
                Button(L("Отмена"), role: .cancel) { dismiss() }
                Button(L("Импортировать")) {
                    do {
                        try model.importWindows(script)
                        dismiss()
                    } catch { issue = error.localizedDescription }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(script.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(22)
        .frame(width: 620, height: 360)
    }
}

private struct Entry<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content
    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.callout.weight(.medium))
            content
        }
    }
}

private struct Panel<Content: View>: View {
    @ViewBuilder let content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 13) { content }
            .padding(17)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.1)))
    }
}

private struct RoutePage: View {
    @ObservedObject var model: VPNModel
    @State private var kind = "host"
    @State private var address = ""
    @State private var bulk = ""
    @State private var showBulk = false
    @State private var inputError: String?

    var body: some View {
        let routes = (try? VPNRoute.parse(model.profile.routes)) ?? []
        Panel {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L("Трафик через VPN")).font(.headline)
                    Text(L("IPv4-адреса и подсети для текущего профиля."))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button(L("Править списком…")) {
                    bulk = model.profile.routes
                    inputError = nil
                    showBulk = true
                }
                .disabled(model.busy)
            }
            Toggle(L("Весь интернет-трафик IPv4 через VPN"), isOn: Binding(
                get: { model.profile.fullTunnel == true }, set: { model.setFullTunnel($0) }
            ))
            .disabled(model.busy)
            if model.profile.fullTunnel == true {
                Text(L("На время подключения обычный выход по IPv6 блокируется. Для смены внешнего IP сервер должен выпускать трафик в интернет."))
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            HStack {
                Picker(L("Тип маршрута"), selection: $kind) {
                    Text(L("IP-адрес")).tag("host")
                    Text(L("Подсеть")).tag("net")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize(horizontal: true, vertical: false)
                TextField(kind == "host" ? "10.1.1.3" : "10.20.30.0/24", text: $address)
                    .accessibilityLabel(L("Адрес маршрута"))
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { add(routes) }
                Button(L("Добавить")) { add(routes) }.disabled(address.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            .disabled(model.busy)
            Divider()
            if routes.isEmpty {
                Text(L("Список маршрутов пуст.")).foregroundStyle(.secondary)
            }
            ForEach(routes, id: \.self) { route in
                HStack {
                    Image(systemName: route.kind == "host" ? "desktopcomputer" : "point.3.connected.trianglepath.dotted")
                        .frame(width: 22)
                        .foregroundStyle(.secondary)
                    Text(route.destination).font(.system(.body, design: .monospaced))
                    Text(route.kind == "host" ? L("IP-адрес") : L("Подсеть"))
                        .font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button(role: .destructive) {
                        save(routes.filter { $0 != route })
                    } label: {
                        Image(systemName: "trash")
                    }
                    .help(L("Удалить \(route.destination)"))
                    .accessibilityLabel(L("Удалить \(route.destination)"))
                    .disabled(model.busy)
                }
            }
        }
        .sheet(isPresented: $showBulk) {
            VStack(alignment: .leading, spacing: 12) {
                Text(L("Список маршрутов IPv4")).font(.title2.bold())
                Text(L("Один маршрут на строку. Форматы: host 10.1.1.3 и net 10.20.30.0/24."))
                    .foregroundStyle(.secondary)
                TextEditor(text: $bulk)
                    .font(.system(.body, design: .monospaced))
                    .accessibilityLabel(L("Список маршрутов"))
                    .frame(height: 190)
                    .border(Color.secondary.opacity(0.3))
                if let inputError { Text(inputError).font(.callout).foregroundStyle(.red) }
                HStack {
                    Spacer()
                    Button(L("Отмена"), role: .cancel) { showBulk = false }
                    Button(L("Сохранить")) {
                        do {
                            try model.replaceRoutes(VPNRoute.parse(bulk))
                            showBulk = false
                        } catch { inputError = error.localizedDescription }
                    }
                    .keyboardShortcut(.defaultAction)
                }
            }
            .padding(21)
            .frame(width: 540)
        }
    }

    private func add(_ routes: [VPNRoute]) {
        guard !model.busy else { return }
        do {
            let value = try VPNRoute.parse(kind + " " + address)
            guard value.count == 1 else { throw Failure(L("Укажите один адрес или одну подсеть.")) }
            let updated = try VPNRoute.parse((routes + value).map(\.description).joined(separator: "\n"))
            try model.replaceRoutes(updated)
            address = ""
        } catch { model.error = error.localizedDescription }
    }

    private func save(_ routes: [VPNRoute]) {
        do { try model.replaceRoutes(routes) }
        catch { model.error = error.localizedDescription }
    }
}

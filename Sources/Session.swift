import Darwin
import Foundation
import Security

private final class WorkerConnection {
    enum Mode { case temporary, service, maintenance }
    let mode: Mode
    let descriptor: Int32
    let reader: WorkerReader
    private let pipe: UnsafeMutablePointer<FILE>?

    init(descriptor: Int32, pipe: UnsafeMutablePointer<FILE>? = nil, mode: Mode) {
        self.descriptor = descriptor
        self.pipe = pipe
        self.mode = mode
        prepareWorkerDescriptor(descriptor)
        reader = WorkerReader(descriptor)
    }

    deinit {
        if let pipe { fclose(pipe) }
        else { close(descriptor) }
    }

    func expect(_ type: String) throws {
        let deadline = ProcessInfo.processInfo.systemUptime + 6
        guard let event = try reader.next(VPNEvent.self, until: { ProcessInfo.processInfo.systemUptime >= deadline }) else {
            throw Self.interrupted()
        }
        if event.type == "error" { throw Failure(event.message) }
        guard event.type == type else { throw Self.interrupted() }
    }

    func send<T: Encodable>(_ value: T) throws { try writeWorkerMessage(value, to: descriptor) }

    static func interrupted() -> Failure { Failure(L("Связь с сетевым компонентом прервалась.")) }

    static func authorized(mode: Mode) throws -> WorkerConnection? {
        guard let helper = Bundle.main.url(forAuxiliaryExecutable: "sstp-network") else {
            throw Failure(L("Установочный пакет повреждён: отсутствует сетевой компонент."))
        }
        var auth: AuthorizationRef?
        let created = AuthorizationCreate(nil, nil, [], &auth)
        guard created == errAuthorizationSuccess, let auth else {
            throw Failure(L("Не удалось запросить разрешение администратора (\(created))."))
        }
        defer { AuthorizationFree(auth, [.destroyRights]) }
        var pipe: UnsafeMutablePointer<FILE>?
        let status = helper.withUnsafeFileSystemRepresentation { path in
            SSTPStartAuthorized(auth, path!, mode == .maintenance, &pipe)
        }
        if status == errAuthorizationCanceled { return nil }
        guard status == errAuthorizationSuccess, let pipe else {
            throw Failure(L("macOS не запустила сетевой компонент (\(status))."))
        }
        let connection = WorkerConnection(descriptor: fileno(pipe), pipe: pipe, mode: mode)
        try connection.expect("ready")
        return connection
    }
}

final class PrivilegedSession {
    private let queue = DispatchQueue(label: "ru.sstpgui.mac.worker", qos: .userInitiated)
    private let lock = NSLock()
    // Used only on queue. `active` is published separately for Stop while the queue reads events.
    private var temporary: WorkerConnection?
    private var active: WorkerConnection?
    private var cancelled = false

    func start(_ request: VPNRequest, onEvent: @escaping (VPNEvent) -> Void) {
        lock.withLock { cancelled = false }
        queue.async {
            do { try self.run(request, onEvent: onEvent) }
            catch {
                self.temporary = nil
                onEvent(VPNEvent(type: "error", message: error.localizedDescription))
            }
            onEvent(VPNEvent(type: "closed", message: ""))
        }
    }

    func stop() {
        lock.withLock {
            cancelled = true
            _ = try? active?.send(WorkerCommand(action: .stop))
        }
    }

    func changeService(_ action: ServiceMaintenance.Action, completion: @escaping (Result<Bool, Error>) -> Void) {
        let language = L10n.language
        queue.async {
            completion(Result {
                let request = ServiceMaintenance(action: action, language: language,
                                                 client: action == .install ? try ServiceClientIdentity.current() : nil)
                guard let worker = try WorkerConnection.authorized(mode: .maintenance) else { return false }
                try worker.send(request)
                let deadline = ProcessInfo.processInfo.systemUptime + 60
                guard let event = try worker.reader.next(VPNEvent.self, until: { ProcessInfo.processInfo.systemUptime >= deadline }) else {
                    throw WorkerConnection.interrupted()
                }
                if event.type == "error" { throw Failure(event.message) }
                guard event.type == "finished" else { throw WorkerConnection.interrupted() }
                if action == .install {
                    guard let service = self.openService() else {
                        throw Failure(L("Служба установлена, но сетевой компонент не отвечает."))
                    }
                    withExtendedLifetime(service) { self.temporary = nil }
                }
                return true
            })
        }
    }

    private func openService() -> WorkerConnection? {
        guard let descriptor = NetworkService.connect() else { return nil }
        let connection = WorkerConnection(descriptor: descriptor, mode: .service)
        guard (try? connection.expect("ready")) != nil else { return nil }
        return connection
    }

    private func worker(onEvent: (VPNEvent) -> Void) throws -> WorkerConnection? {
        if let service = openService() { return service }
        if NetworkService.status() == .installed {
            onEvent(VPNEvent(type: "log", message: L("Системная служба недоступна. Используется разрешение на время работы приложения.")))
        }
        if let temporary {
            do {
                try temporary.send(WorkerCommand(action: .ping))
                try temporary.expect("ready")
                return temporary
            } catch { self.temporary = nil }
        }
        guard let worker = try WorkerConnection.authorized(mode: .temporary) else {
            onEvent(VPNEvent(type: "cancelled", message: L("Запрос разрешения администратора отменён.")))
            return nil
        }
        temporary = worker
        return worker
    }

    private func run(_ request: VPNRequest, onEvent: (VPNEvent) -> Void) throws {
        guard !lock.withLock({ cancelled }), let worker = try worker(onEvent: onEvent) else { return }
        defer { lock.withLock { active = nil } }
        // Publish the connection after sending Connect so Stop can never overtake it.
        guard !lock.withLock({ cancelled }) else { return }
        try worker.send(WorkerCommand(action: .connect, request: request))
        lock.withLock {
            active = worker
            if cancelled { _ = try? worker.send(WorkerCommand(action: .stop)) }
        }
        while let event = try worker.reader.next(VPNEvent.self) {
            if event.type == "finished" { return }
            onEvent(event)
        }
        throw WorkerConnection.interrupted()
    }
}

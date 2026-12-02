import Foundation

final class StopSignal {
    private let lock = NSLock()
    private var received = false
    var requested: Bool {
        lock.lock()
        defer { lock.unlock() }
        return received
    }

    func request() {
        lock.lock()
        received = true
        lock.unlock()
    }

    func check() throws {
        if requested { throw CancellationError() }
    }
}

final class Worker {
    private let run: (VPNRequest, StopSignal) throws -> Void
    private let emit: (String, String) -> Void
    private let lock = NSLock()
    private let operations = DispatchGroup()
    private var active: StopSignal?

    init(run: @escaping (VPNRequest, StopSignal) throws -> Void, emit: @escaping (String, String) -> Void) {
        self.run = run
        self.emit = emit
    }

    func serve(input: Int32, stopping: StopSignal) throws {
        defer {
            stop()
            operations.wait()
        }
        let reader = WorkerReader(input)
        while let command = try reader.next(WorkerCommand.self, until: { stopping.requested }) {
            switch command.action {
            case .connect:
                guard let request = command.request else {
                    throw Failure(L("Не удалось прочитать настройки VPN."))
                }
                try start(request)
            case .stop: stop()
            case .ping: emit("ready", "")
            }
        }
    }

    private func start(_ request: VPNRequest) throws {
        try lock.withLock {
            guard active == nil else { throw Failure(L("Клиент SSTP уже подключается или работает.")) }
            let stop = StopSignal()
            active = stop
            operations.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { self.operations.leave() }
                if let language = request.language { L10n.use(language) }
                do { try self.run(request, stop) }
                catch is CancellationError { self.emit("log", L("VPN отключён.")) }
                catch { self.emit("error", error.localizedDescription) }
                self.lock.withLock {
                    self.active = nil
                    self.emit("finished", "")
                }
            }
        }
    }

    private func stop() { lock.withLock { active?.request() } }
}

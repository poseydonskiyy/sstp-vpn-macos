import Darwin
import Foundation

struct WorkerCommand: Codable {
    enum Action: String, Codable { case connect, stop, ping }
    let action: Action
    var request: VPNRequest? = nil
}

// Both the authorization pipe and the launchd socket use bounded JSON lines.
final class WorkerReader {
    static let maximum = 512 * 1024
    private let descriptor: Int32
    private var pending = Data()
    private var scanned = 0

    init(_ descriptor: Int32) { self.descriptor = descriptor }

    func next<T: Decodable>(_ type: T.Type, until stopped: () -> Bool = { false }) throws -> T? {
        var buffer = [UInt8](repeating: 0, count: 8192)
        while !stopped() {
            if let end = pending.dropFirst(scanned).firstIndex(of: 10) {
                guard end - pending.startIndex <= Self.maximum else { throw Self.invalid() }
                let value = try JSONDecoder().decode(type, from: Data(pending[..<end]))
                pending.removeSubrange(...end)
                scanned = 0
                return value
            }
            guard pending.count <= Self.maximum else { throw Self.invalid() }
            scanned = pending.count
            var entry = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            let ready = poll(&entry, 1, 250)
            if ready == 0 || (ready < 0 && errno == EINTR) { continue }
            guard ready > 0 else { throw Self.invalid() }
            let count = read(descriptor, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else {
                if count == 0 && pending.isEmpty { return nil }
                throw Self.invalid()
            }
            pending.append(contentsOf: buffer.prefix(count))
        }
        return nil
    }

    private static func invalid() -> Failure {
        Failure(L("Не удалось прочитать данные сетевого компонента."))
    }
}

func prepareWorkerDescriptor(_ descriptor: Int32) {
    _ = fcntl(descriptor, F_SETNOSIGPIPE, 1)
    _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
}

func writeWorkerMessage<T: Encodable>(_ value: T, to descriptor: Int32) throws {
    var data = try JSONEncoder().encode(value)
    guard data.count <= WorkerReader.maximum else {
        throw Failure(L("Размер команды сетевого компонента превышает допустимый."))
    }
    data.append(10)
    try data.withUnsafeBytes { bytes in
        guard let start = bytes.baseAddress else { return }
        var sent = 0
        while sent < bytes.count {
            let count = write(descriptor, start.advanced(by: sent), bytes.count - sent)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw Failure(L("Не удалось передать данные сетевому компоненту.")) }
            sent += count
        }
    }
}

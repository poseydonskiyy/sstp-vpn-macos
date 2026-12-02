import Darwin
import Foundation

@main
struct WorkerIPC {
    static func main() throws {
        let arguments = CommandLine.arguments
        if arguments.count == 3, arguments[1] == "--peer" {
            let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
            guard descriptor >= 0 else { throw POSIXError(.EIO) }
            defer { close(descriptor) }
            guard withSocketAddress(arguments[2], { connect(descriptor, $0, $1) }) == 0 else {
                throw POSIXError(.EIO)
            }
            // Stay alive so the server can check the running code against the audit token.
            var byte: UInt8 = 0
            _ = read(descriptor, &byte, 1)
            return
        }
        precondition(arguments.count == 2)
        try checkFrames()
        try checkSessions()
        let identity = try ServiceClientIdentity.current()
        try checkPeer(executable: arguments[0], expected: identity, accepted: true)
        try checkPeer(executable: arguments[1], expected: identity, accepted: false)
        try checkPeer(executable: arguments[0], expected: .init(uid: 0, hash: identity.hash), accepted: false)
        print("Worker framing, reuse, cancellation and runtime peer authorization passed")
    }

    private static func checkFrames() throws {
        let pipe = Pipe()
        let writer = pipe.fileHandleForWriting
        let reader = WorkerReader(pipe.fileHandleForReading.fileDescriptor)
        try writer.write(contentsOf: Data("{\"action\":\"pi".utf8))
        try writer.write(contentsOf: Data("ng\"}\n".utf8))
        try writeWorkerMessage(WorkerCommand(action: .stop), to: writer.fileDescriptor)
        try writer.close()
        let first = try reader.next(WorkerCommand.self)
        let second = try reader.next(WorkerCommand.self)
        let end = try reader.next(WorkerCommand.self)
        precondition(first?.action == .ping && second?.action == .stop && end == nil)

        let large = Pipe()
        DispatchQueue.global().async {
            defer { try? large.fileHandleForWriting.close() }
            try? large.fileHandleForWriting.write(contentsOf: Data(repeating: 65, count: WorkerReader.maximum + 1))
        }
        do {
            _ = try WorkerReader(large.fileHandleForReading.fileDescriptor).next(WorkerCommand.self)
            preconditionFailure("oversized input was accepted")
        } catch is Failure {}
    }

    private static func checkSessions() throws {
        let input = Pipe()
        let output = Pipe()
        let cleanup = DispatchGroup()
        let worker = Worker(run: { _, stop in
            defer { try? writeWorkerMessage(VPNEvent(type: "cleaned", message: ""), to: output.fileHandleForWriting.fileDescriptor) }
            try writeWorkerMessage(VPNEvent(type: "connected", message: "mock"), to: output.fileHandleForWriting.fileDescriptor)
            while !stop.requested { usleep(1_000) }
            try stop.check()
        }, emit: { kind, message in
            try! writeWorkerMessage(VPNEvent(type: kind, message: message), to: output.fileHandleForWriting.fileDescriptor)
        })
        DispatchQueue.global().async(group: cleanup) {
            defer { try? output.fileHandleForWriting.close() }
            try! worker.serve(input: input.fileHandleForReading.fileDescriptor, stopping: StopSignal())
        }
        let reader = WorkerReader(output.fileHandleForReading.fileDescriptor)
        let writer = input.fileHandleForWriting
        func expect(_ kind: String) throws {
            let deadline = ProcessInfo.processInfo.systemUptime + 3
            guard let event = try reader.next(VPNEvent.self, until: { ProcessInfo.processInfo.systemUptime >= deadline }),
                  event.type == kind else { throw Failure("expected worker event: \(kind)") }
        }
        let request = VPNRequest(profile: Profile(), password: "fixture", certificates: Data())
        try writeWorkerMessage(WorkerCommand(action: .connect, request: request), to: writer.fileDescriptor)
        try expect("connected")
        try writeWorkerMessage(WorkerCommand(action: .stop), to: writer.fileDescriptor)
        try expect("cleaned")
        try expect("log")
        try expect("finished")
        try writeWorkerMessage(WorkerCommand(action: .ping), to: writer.fileDescriptor)
        try expect("ready")
        try writeWorkerMessage(WorkerCommand(action: .connect, request: request), to: writer.fileDescriptor)
        try expect("connected")
        try writer.close()
        try expect("cleaned")
        try expect("log")
        try expect("finished")
        precondition(cleanup.wait(timeout: .now() + 3) == .success)
    }

    private static func checkPeer(executable: String, expected: ServiceClientIdentity, accepted: Bool) throws {
        let address = "/tmp/sstpgui-\(UUID().uuidString).sock"
        let listener = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0 else { throw POSIXError(.EIO) }
        defer { close(listener); unlink(address) }
        prepareWorkerDescriptor(listener)
        guard withSocketAddress(address, { bind(listener, $0, $1) }) == 0,
              listen(listener, 1) == 0 else { throw POSIXError(.EIO) }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = ["--peer", address]
        try process.run()
        defer { if process.isRunning { process.terminate() }; process.waitUntilExit() }
        var entry = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
        guard poll(&entry, 1, 2000) == 1 else { throw POSIXError(.ETIMEDOUT) }
        let descriptor = accept(listener, nil, nil)
        guard descriptor >= 0 else { throw POSIXError(.EIO) }
        defer { close(descriptor) }
        precondition(expected.matchesPeer(descriptor) == accepted, "signature or UID check disagreed")
    }

    private static func withSocketAddress(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Int32 {
        var address = sockaddr_un()
        let length = MemoryLayout.size(ofValue: address)
        address.sun_len = UInt8(length)
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8CString.map(UInt8.init(bitPattern:))) }
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(length)) }
        }
    }
}

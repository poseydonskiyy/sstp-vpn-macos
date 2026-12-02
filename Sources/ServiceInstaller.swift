import Darwin
import Foundation
import Security

// This entry point is called only by a fresh administrator-authorized process.
// The socket protocol cannot invoke installation or removal.
enum ServiceInstaller {
    private static let fm = FileManager.default
    private static let service = NetworkService.self
    private static let target = "system/\(NetworkService.label)"

    static func apply(_ request: ServiceMaintenance) throws {
        let lock = try acquireVPNLock()
        defer { close(lock) }
        try securedDirectory(URL(fileURLWithPath: "/Library", isDirectory: true))
        try securedDirectory(service.launchPlist.deletingLastPathComponent())
        if request.action == .remove {
            try unload()
            try removeIfPresent(service.launchPlist)
            if fm.fileExists(atPath: service.directory.path) {
                try securedDirectory(service.parent)
                try securedDirectory(service.directory)
                try fm.removeItem(at: service.directory)
            }
            return
        }
        guard let client = request.client, client.uid != 0, client.hash.count == 20 else {
            throw service.invalidSignature()
        }
        try securedDirectory(service.parent, create: true)
        try securedDirectory(service.directory, create: true)
        let stage = service.directory.appendingPathComponent("install-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: stage, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: stage) }
        let stagedApp = stage.appendingPathComponent(service.appName, isDirectory: true)
        let source = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let bundleFD = open(source.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY)
        guard bundleFD >= 0 else { throw posixFailure() }
        defer { close(bundleFD) }
        try copyBundle(bundleFD, to: stagedApp)
        try verify(stagedApp, hash: client.hash)
        let identity = stage.appendingPathComponent(service.identityName)
        try PropertyListEncoder().encode(client).write(to: identity)
        guard chmod(identity.path, 0o644) == 0 else { throw posixFailure() }
        let stagedPlist = stage.appendingPathComponent("launch.plist")
        let app = service.directory.appendingPathComponent(service.appName, isDirectory: true)
        let executable = app.appendingPathComponent("Contents/MacOS/sstp-network").path
        let plist: [String: Any] = [
            "Label": service.label,
            "ProgramArguments": [executable, "--daemon"],
            "ExitTimeOut": 30,
            "Sockets": [service.socketName: ["SockPathName": service.socketPath, "SockPathOwner": client.uid,
                                              "SockPathMode": 0o600]],
        ]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: stagedPlist)
        guard chmod(stagedPlist.path, 0o644) == 0 else { throw posixFailure() }

        try unload()
        try removeIfPresent(URL(fileURLWithPath: service.socketPath))
        let files = [(stagedApp, app), (identity, service.identityFile), (stagedPlist, service.launchPlist)]
        var backups: [(URL, URL)] = []
        var installed: [URL] = []
        do {
            for (fresh, destination) in files {
                if fm.fileExists(atPath: destination.path) {
                    let backup = stage.appendingPathComponent("old-\(destination.lastPathComponent)")
                    try fm.moveItem(at: destination, to: backup)
                    backups.append((backup, destination))
                }
                try fm.moveItem(at: fresh, to: destination)
                installed.append(destination)
            }
            try launchctl(["bootstrap", "system", service.launchPlist.path])
        } catch {
            try? unload()
            for file in installed.reversed() { try? removeIfPresent(file) }
            for (backup, destination) in backups.reversed() { try? fm.moveItem(at: backup, to: destination) }
            if fm.fileExists(atPath: service.launchPlist.path) {
                _ = try? launchctl(["bootstrap", "system", service.launchPlist.path])
            }
            throw error
        }
    }

    private static func securedDirectory(_ path: URL, create: Bool = false) throws {
        if create, mkdir(path.path, 0o755) != 0, errno != EEXIST { throw posixFailure() }
        var info = stat()
        guard lstat(path.path, &info) == 0, info.st_uid == 0,
              info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o022 == 0 else {
            throw Failure(L("Небезопасный путь системной службы: \(path.path)."))
        }
    }

    private static func copyBundle(_ source: Int32, to destination: URL) throws {
        try fm.createDirectory(at: destination, withIntermediateDirectories: false,
                               attributes: [.posixPermissions: 0o755])
        let listingFD = fcntl(source, F_DUPFD_CLOEXEC, 0)
        guard listingFD >= 0 else { throw posixFailure() }
        guard let listing = fdopendir(listingFD) else {
            close(listingFD)
            throw posixFailure()
        }
        defer { closedir(listing) }
        while true {
            errno = 0
            guard let entry = readdir(listing) else {
                if errno != 0 { throw posixFailure() }
                return
            }
            let name = withUnsafeBytes(of: &entry.pointee.d_name) { bytes in
                String(decoding: bytes.prefix(Int(entry.pointee.d_namlen)), as: UTF8.self)
            }
            if name == "." || name == ".." { continue }
            // Anchor reads to directory descriptors and copy bytes without preserving ACLs or ownership.
            let fd = openat(source, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
            guard fd >= 0 else { throw posixFailure() }
            let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? file.close() }
            var info = stat()
            guard fstat(fd, &info) == 0 else { throw posixFailure() }
            let item = destination.appendingPathComponent(name)
            switch info.st_mode & S_IFMT {
            case S_IFDIR:
                try copyBundle(fd, to: item)
            case S_IFREG:
                guard info.st_size <= 64 * 1024 * 1024 else { throw service.invalidSignature() }
                let data = try file.read(upToCount: Int(info.st_size) + 1) ?? Data()
                guard data.count == info.st_size else { throw service.invalidSignature() }
                try data.write(to: item)
                guard chmod(item.path, info.st_mode & 0o111 != 0 ? 0o755 : 0o644) == 0 else { throw posixFailure() }
            default:
                throw service.invalidSignature()
            }
        }
    }

    static func verify(_ bundle: URL, hash: Data) throws {
        let flags = SecCSFlags(rawValue: UInt32(kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate))
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(bundle as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, flags, nil) == errSecSuccess else { throw service.invalidSignature() }
        for architecture in ["arm64", "x86_64"] {
            let attributes = [kSecCodeAttributeArchitecture as String: architecture]
            var slice: SecStaticCode?
            guard SecStaticCodeCreateWithPathAndAttributes(bundle as CFURL, [], attributes as CFDictionary,
                                                          &slice) == errSecSuccess, let slice,
                  ServiceClientIdentity.codeHash(slice) == hash else { continue }
            var details: CFDictionary?
            let signingFlags = SecCSFlags(rawValue: UInt32(kSecCSSigningInformation))
            guard SecCodeCopySigningInformation(slice, signingFlags, &details) == errSecSuccess,
                  let information = details as? [String: Any],
                  information[kSecCodeInfoIdentifier as String] as? String == "ru.sstpgui.mac",
                  let flags = information[kSecCodeInfoFlags as String] as? UInt32,
                  flags & SecCodeSignatureFlags.runtime.rawValue != 0,
                  (information[kSecCodeInfoEntitlementsDict as String] as? [String: Any])?.isEmpty != false else {
                throw service.invalidSignature()
            }
            return
        }
        throw service.invalidSignature()
    }

    private static func removeIfPresent(_ url: URL) throws {
        var info = stat()
        if lstat(url.path, &info) == 0 { try fm.removeItem(at: url) }
        else if errno != ENOENT { throw posixFailure() }
    }

    private static func unload() throws {
        let status = try launchctl(["print", target], required: false)
        if status == 0 { try launchctl(["bootout", target]) }
    }

    @discardableResult
    private static func launchctl(_ arguments: [String], required: Bool = true) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        process.standardInput = FileHandle.nullDevice
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        if required, process.terminationStatus != 0 {
            let message = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw Failure(L("launchd не выполнил операцию: \(message)."))
        }
        return process.terminationStatus
    }

    private static func posixFailure() -> POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
}

enum ServiceDaemon {
    static func run(client: ServiceClientIdentity, stopping: () -> Bool, serve: (Int32) throws -> Void) throws {
        var unused: Int32 = -1
        var count = 0
        let descriptors = try withUnsafeMutablePointer(to: &unused) { placeholder in
            var resultDescriptors = placeholder
            let result = launch_activate_socket(NetworkService.socketName, &resultDescriptors, &count)
            guard result == 0, resultDescriptors != placeholder else {
                throw POSIXError(POSIXErrorCode(rawValue: result) ?? .EIO)
            }
            return resultDescriptors
        }
        defer {
            for index in 0..<count { close(descriptors[index]) }
            free(descriptors)
        }
        guard count == 1 else { throw POSIXError(.EINVAL) }
        let listener = descriptors[0]
        prepareWorkerDescriptor(listener)
        let flags = fcntl(listener, F_GETFL)
        guard flags >= 0, fcntl(listener, F_SETFL, flags | O_NONBLOCK) == 0 else { throw POSIXError(.EIO) }
        var idleUntil = ProcessInfo.processInfo.systemUptime + 60
        while !stopping(), ProcessInfo.processInfo.systemUptime < idleUntil {
            var entry = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
            let ready = poll(&entry, 1, 250)
            if ready == 0 || (ready < 0 && errno == EINTR) { continue }
            guard ready > 0 else { throw POSIXError(.EIO) }
            let connection = accept(listener, nil, nil)
            if connection < 0 && [EINTR, EAGAIN, ECONNABORTED].contains(errno) { continue }
            guard connection >= 0 else { throw POSIXError(.EIO) }
            defer { close(connection) }
            prepareWorkerDescriptor(connection)
            guard client.matchesPeer(connection) else { continue }
            var timeout = timeval(tv_sec: 1, tv_usec: 0)
            guard setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                             socklen_t(MemoryLayout.size(ofValue: timeout))) == 0 else { continue }
            // Errors on one connection do not make launchd restart the service.
            try? serve(connection)
            idleUntil = ProcessInfo.processInfo.systemUptime + 60
        }
    }
}

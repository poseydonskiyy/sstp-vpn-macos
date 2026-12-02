import Darwin
import Foundation
import Security

struct ServiceMaintenance: Codable {
    enum Action: String, Codable { case install, remove }
    let action: Action
    let language: AppLanguage
    var client: ServiceClientIdentity? = nil
}

struct ServiceClientIdentity: Codable, Equatable {
    let uid: uid_t
    let hash: Data

    static func current() throws -> Self {
        var own: SecCode?
        var code: SecStaticCode?
        guard SecCodeCopySelf([], &own) == errSecSuccess, let own,
              SecCodeCopyStaticCode(own, [], &code) == errSecSuccess, let code,
              let hash = codeHash(code) else { throw NetworkService.invalidSignature() }
        return Self(uid: geteuid(), hash: hash)
    }

    func matchesPeer(_ descriptor: Int32) -> Bool {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard getpeereid(descriptor, &peerUID, &peerGID) == 0, peerUID == uid else { return false }
        var token = audit_token_t()
        var size = socklen_t(MemoryLayout.size(ofValue: token))
        guard getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0,
              size == MemoryLayout.size(ofValue: token) else { return false }
        let attributes = [kSecGuestAttributeAudit as String: withUnsafeBytes(of: token) { Data($0) }]
        var guest: SecCode?
        var requirement: SecRequirement?
        let hex = hash.map { String(format: "%02x", $0) }.joined()
        guard SecRequirementCreateWithString("cdhash H\"\(hex)\"" as CFString, [], &requirement) == errSecSuccess,
              let requirement,
              SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &guest) == errSecSuccess,
              let guest else { return false }
        return SecCodeCheckValidity(guest, [], requirement) == errSecSuccess
    }

    static func codeHash(_ code: SecStaticCode) -> Data? {
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, [], &information) == errSecSuccess else { return nil }
        return (information as? [String: Any])?[kSecCodeInfoUnique as String] as? Data
    }
}

enum NetworkService {
    static let label = "ru.sstpgui.mac.network"
    static let parent = URL(fileURLWithPath: "/Library/PrivilegedHelperTools", isDirectory: true)
    static let directory = parent.appendingPathComponent(label, isDirectory: true)
    static let socketPath = directory.appendingPathComponent("control.sock").path
    static let appName = "SSTP VPN.app"
    static let identityName = "client.plist"
    static let identityFile = directory.appendingPathComponent(identityName)
    static let launchPlist = URL(fileURLWithPath: "/Library/LaunchDaemons/\(label).plist")
    static let socketName = "Client"

    enum Status { case absent, installed, needsApproval }

    static func status() -> Status {
        guard FileManager.default.fileExists(atPath: launchPlist.path) else { return .absent }
        guard let approved = try? approvedClient(), (try? ServiceClientIdentity.current()) == approved else {
            return .needsApproval
        }
        return .installed
    }

    static func approvedClient() throws -> ServiceClientIdentity {
        try PropertyListDecoder().decode(ServiceClientIdentity.self, from: Data(contentsOf: identityFile))
    }

    static func connect() -> Int32? {
        guard status() == .installed else { return nil }
        var address = sockaddr_un()
        let path = socketPath.utf8CString
        guard path.count <= MemoryLayout.size(ofValue: address.sun_path) else { return nil }
        let length = MemoryLayout.size(ofValue: address)
        address.sun_len = UInt8(length)
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.map(UInt8.init(bitPattern:))) }
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { return nil }
        prepareWorkerDescriptor(descriptor)
        guard fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else {
            close(descriptor)
            return nil
        }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(descriptor, $0, socklen_t(length))
            }
        }
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard result == 0, fcntl(descriptor, F_SETFL, 0) == 0, getpeereid(descriptor, &uid, &gid) == 0, uid == 0 else {
            close(descriptor)
            return nil
        }
        return descriptor
    }

    static func invalidSignature() -> Failure {
        Failure(L("Не удалось подтвердить подпись этой копии SSTP VPN."))
    }
}

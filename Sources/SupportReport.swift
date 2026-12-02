import Foundation

// A support report is assembled from typed values. The journal and process output are never exported here.
struct SupportReport {
    enum Outcome: String { case started, connected, reconnecting, failed, cancelled, disconnected }

    private let settings: [String]
    private var timeline: [String] = []
    private var dropped = 0

    init(profile: Profile, reconnect: Bool) {
        var addresses: [String: String] = [:]
        var names: [String: String] = [:]
        func address(_ value: String) -> String {
            if let alias = addresses[value] { return alias }
            let family = value.contains(":") ? "IPv6" : "IPv4"
            let alias = "\(family)-\(addresses.count + 1)"
            addresses[value] = alias
            return alias
        }
        func name(_ value: String) -> String {
            let key = value.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
            if let alias = names[key] { return alias }
            let alias = "Name-\(names.count + 1)"
            names[key] = alias
            return alias
        }
        let server = VPNRoute.ipv4(profile.server) != nil || VPNRoute.isIPv6(profile.server)
            ? address(profile.server) : name(profile.server)
        let port = UInt16(profile.port).map(String.init) ?? "unknown"
        let routes = (try? VPNRoute.parse(profile.routes)) ?? []
        let rules = (try? profile.validatedDNSRules()) ?? []
        let auth = profile.authentication.map(\.rawValue).joined(separator: ", ")
        let mode = profile.fullTunnel == true ? "full IPv4" : "split"
        let transport = profile.usesSystemRouteForServer ? "system" : "physical interface preferred"
        var lines = ["Endpoint: \(server):\(port)", "Tunnel: \(mode)", "Server route: \(transport)",
                     "TLS trust: \(profile.trustMode.rawValue)", "PPP: \(auth)",
                     "PPP encryption: \(profile.pppEncryption?.rawValue ?? "default")",
                     "Reconnect: \(reconnect ? "on" : "off")",
                     "Internet check: \(profile.fullTunnel == true && profile.diagnoseInternet == true ? "on" : "off")"]
        if let override = profile.serverIPv4Override, VPNRoute.ipv4(override) != nil {
            lines.append("Server IPv4 override: \(address(override))")
        }
        lines.append("Configured routes: \(routes.count)")
        for route in routes {
            let prefix = route.destination.dropFirst(route.address.count)
            lines.append("  \(route.kind) \(address(route.address))\(prefix)")
        }
        if let suffix = profile.dnsSuffix, !suffix.isEmpty {
            lines.append("DNS suffix: \(name(suffix))")
        }
        lines.append("Configured DNS rules: \(rules.count)")
        for rule in rules {
            lines.append("  \(name(rule.suffix)) → \(rule.servers.map(address).joined(separator: ", "))")
        }
        settings = lines
    }

    mutating func record(_ outcome: Outcome) { append("Connection: \(outcome.rawValue)") }

    mutating func record(_ observation: VPNDiagnostic) {
        let detail = observation.phase.map { "Waiting for \($0.reportLabel)" } ?? observation.finding?.rawValue
        guard let detail else { return }
        let code = observation.code.map { " (code \($0))" } ?? ""
        append("+\(observation.elapsedMilliseconds) ms  \(detail)\(code)")
    }

    private mutating func append(_ line: String) {
        timeline.append(line)
        if timeline.count > 180 {
            timeline.removeFirst()
            dropped += 1
        }
    }

    var text: String {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "unknown"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "unknown"
        #if arch(arm64)
        let architecture = "arm64"
        #else
        let architecture = "x86_64"
        #endif
        let truncated = dropped == 0 ? [] : ["\(dropped) earlier events omitted"]
        return (["SSTP VPN support report", "App: \(version) (\(build)) · \(architecture)",
                 "macOS: \(os.majorVersion).\(os.minorVersion).\(os.patchVersion)", ""] + settings +
                ["", "Connection timeline"] + truncated + timeline).joined(separator: "\n")
    }
}

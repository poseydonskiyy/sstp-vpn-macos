import Foundation

final class ConnectionTrace {
    typealias Stage = VPNDiagnostic.Phase

    private static func label(_ stage: Stage) -> String {
            switch stage {
            case .preparation: L("подготовка")
            case .dns: L("L7 DNS сервера")
            case .route: L("L3 маршрут до сервера")
            case .tcp: L("L4 TCP до сервера")
            case .tls: "TLS"
            case .http: L("L7 HTTP для SSTP")
            case .sstp: L("L7 согласование SSTP")
            case .ppp: L("L2 согласование PPP")
            case .authentication: L("L2 ожидание результата аутентификации PPP")
            case .ipcp: L("L3 выдача IPv4 через IPCP")
            case .routing: L("L3 установка маршрутов и DNS")
            case .connected: L("передача трафика через VPN")
            }
    }

    private let start = DispatchTime.now().uptimeNanoseconds
    private let lock = NSLock()
    private let write: (String) -> Void
    private let observe: (VPNDiagnostic) -> Void
    private var pending = Stage.preparation
    private var failure: String?
    private var transportInterrupted = false
    private var endedIntentionally = false

    init(observe: @escaping (VPNDiagnostic) -> Void = { _ in }, write: @escaping (String) -> Void) {
        self.write = write
        self.observe = observe
        observe(VPNDiagnostic(elapsedMilliseconds: 0, phase: .preparation))
    }

    var pendingLabel: String {
        lock.lock()
        defer { lock.unlock() }
        return Self.label(pending)
    }

    func exitMessage(_ status: Int32) -> String {
        lock.lock()
        defer { lock.unlock() }
        return failure ?? L("sstpc завершился (код \(status)). Этап: \(Self.label(pending)).")
    }

    var isRetryableDrop: Bool {
        lock.withLock {
            failure == nil && transportInterrupted && !endedIntentionally && (pending == .tcp || pending == .connected)
        }
    }

    func event(_ layer: String, _ message: String, next: Stage? = nil) {
        lock.lock()
        defer { lock.unlock() }
        let milliseconds = elapsedMilliseconds
        if let next, next.rawValue > pending.rawValue {
            pending = next
            observe(VPNDiagnostic(elapsedMilliseconds: milliseconds, phase: next))
        }
        write(L("[+\(milliseconds) мс · \(layer)] \(message)"))
    }

    private var elapsedMilliseconds: UInt64 { (DispatchTime.now().uptimeNanoseconds - start) / 1_000_000 }

    func finding(_ finding: VPNDiagnostic.Finding, code: Int? = nil) {
        lock.withLock { observe(VPNDiagnostic(elapsedMilliseconds: elapsedMilliseconds, finding: finding, code: code)) }
    }

    func engine(_ message: String) {
        if message.contains("TCP connect failed") || message.contains("TCP connect timed out") ||
            message.contains("TLS read failed") || message.contains("TLS transport failed") {
            lock.withLock { transportInterrupted = true }
        }
        if message.contains("Sending Disconnect") || message.contains("due to lack of activity") ||
            message.contains("authentication failed") {
            lock.withLock { endedIntentionally = true }
        }
        if message.contains("Resolved ") {
            event("L7 DNS", message)
        } else if message.contains("Connected to ") {
            event("L4 TCP", message, next: .tls)
        } else if message.contains("TCP ") || message.contains("SSTP transport socket bound")
                    || message.contains("Connection failed (") || message.contains("Connect timed out") {
            event("L4 TCP", message)
        } else if message.contains("unexpected eof while reading") {
            lock.lock()
            if pending == .authentication, failure == nil {
                failure = L("Сервер закрыл соединение до результата аутентификации PPP. Причина отказа не получена.")
                observe(VPNDiagnostic(elapsedMilliseconds: elapsedMilliseconds, finding: .closedDuringPPP))
            }
            lock.unlock()
            event("TLS", message)
        } else if message.contains("TLS handshake established") {
            event("TLS", message, next: .http)
        } else if message.contains("TLS") {
            event("TLS", message)
        } else if message.contains("SSTP HTTP handshake accepted") {
            event("L7 HTTP", message, next: .sstp)
        } else if message.contains("HTTP handshake") {
            event("L7 HTTP", message)
        } else if message.contains("Sending Connect-Request Message") || message.contains("Sending Connected Message")
                    || message.contains("Connection Established") {
            event("L7 SSTP", message)
        } else if message.contains("Started PPP Link Negotiation") {
            event("L7 SSTP", L("Connect-ACK получен. Начинается PPP."), next: .ppp)
        } else if message.contains("CHAP Success") || message.contains("PAP Ack") {
            event(L("L2 Аутентификация PPP"), message, next: .ipcp)
        } else if message.contains("CHAP Response") || message.contains("PAP Request") {
            event(L("L2 Аутентификация PPP"), message, next: .authentication)
        } else if message.contains("CHAP Failure") || message.contains("PAP Nak") {
            lock.lock()
            failure = L("Сервер отклонил аутентификацию PPP. Проверьте способ входа, логин и пароль.")
            lock.unlock()
            finding(.pppRejected)
            event(L("L2 Аутентификация PPP"), message)
        } else if message.contains("CHAP") || message.contains("PAP") {
            event(L("L2 Аутентификация PPP"), message)
        } else if message.contains("IPCP") || message.contains(" IP address ") {
            event("L3 IPCP", message)
        } else if message.contains(" DNS address ") {
            event("L7 DNS", message)
        } else if message.contains("PPP") || message.contains("LCP") || message.contains("ppp") {
            event("L2 PPP", message)
        } else {
            event("VPN", message)
        }
    }
}

struct ReconnectPolicy {
    private var attempts = 0
    private let delays = [2, 5, 12]

    mutating func nextDelay(connectedFor seconds: TimeInterval?) -> Int? {
        guard seconds != nil || attempts > 0 else { return nil }
        if let seconds, seconds >= 60 { attempts = 0 }
        guard attempts < delays.count else { return nil }
        defer { attempts += 1 }
        return delays[attempts]
    }
}

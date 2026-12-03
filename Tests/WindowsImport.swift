import Foundation

@main
struct WindowsImportTests {
    static func main() throws {
        if CommandLine.arguments.contains("--check-extra-languages") {
            for (language, label) in [(AppLanguage.es, "Conexión"), (.de, "Verbindung"), (.fr, "Connexion"), (.ja, "接続"), (.zhHans, "连接")] {
                L10n.use(language)
                precondition(L("Подключение") == label, label)
                precondition(L("Ожидается конец команды.") == "Expected the end of a command.")
            }
            print("All five additional languages and English diagnostic fallback passed")
            return
        }
        if CommandLine.arguments.contains("--check-system-language") {
            precondition(L10n.language.rawValue == CommandLine.arguments.last, L10n.language.rawValue)
            print("Detected macOS language \(L10n.language.rawValue)")
            return
        }
        if CommandLine.arguments.contains("--check-support-report") {
            var profile = Profile()
            profile.server = "vpn.fixture.test"
            profile.login = "private-test-user@fixture.test"
            profile.routes = "# private route comment\nnet 192.0.2.0/24\nhost 192.0.2.53"
            profile.dnsSuffix = "corp.fixture.test"
            profile.dnsRules = [try DNSRule(suffix: "corp.fixture.test", servers: ["192.0.2.53"])]
            var report = SupportReport(profile: profile, reconnect: true)
            let trace = ConnectionTrace(observe: { report.record($0) }) { _ in }
            trace.engine("CHAP Response private-test-user@fixture.test")
            trace.engine("TLS read failed: unexpected eof while reading /Users/fixture/private.p12")
            report.record(.failed)
            let text = report.text
            for privateText in [profile.server, profile.login, "192.0.2", "fixture.test", "comment", "private.p12"] {
                precondition(!text.contains(privateText), privateText)
            }
            for entry in ["Endpoint: Name-1:443", "net IPv4-1/24", "host IPv4-2", "Name-2 → IPv4-2",
                          "PPP authentication result", "Connection: failed"] {
                precondition(text.contains(entry), entry)
            }
            print("Support report preserves diagnostic stages and masks endpoint, route and DNS details")
            return
        }
        if CommandLine.arguments.contains("--check-helper") {
            L10n.use(.en)
            precondition(L("Для VPN требуется разрешение администратора macOS.") ==
                         "macOS administrator authorization is required for the VPN.")
            print("The helper can load the app's English resources")
            return
        }
        if CommandLine.arguments.contains("--check-english") {
            precondition(L10n.language == .en)
            precondition(L("Нет профилей") == "No profiles")
            let suffix = "{2}"
            precondition(L("DNS-правило для \(suffix) уже задано.") == "A DNS rule for {2} already exists.")
            do {
                _ = try WindowsConfig.parse("Add-VpnConnection 'Office' -TunnelType SSTP")
                preconditionFailure("Accepted a profile without a server")
            } catch {
                precondition(error.localizedDescription.hasPrefix("Line 1:"), error.localizedDescription)
            }
            print("English language preference, interpolated strings, and import errors passed")
            return
        }
        precondition(L10n.language == .ru && L("Нет профилей") == "Нет профилей")
        let input = #"""
            <# DNS and routes for a multi-step setup #>
            $name = 'Office 1'
            $server = "vpn.example.com"
            $allowSplit = $true
            $servers = @(
                '192.0.2.53'
                '192.0.2.54'
            )
            $profile = @{
                Name = $name
                ServerAddress = $server
                TunnelType = 'SSTP'
                AuthenticationMethod = @('MSChapv2', 'Chap', 'Pap')
                EncryptionLevel = 'Optional'
                SplitTunneling = $allowSplit
                RememberCredential = $true
                DnsSuffix = 'corp.example.com.'
            }
            VPNClient\Add-VpnConnection @profile -ErrorAction Stop | Out-Null
            Add-VpnConnectionRoute $name '192.0.2.10/24' 20 –PassThru
            Add-VpnConnectionRoute -ConnectionName $name -DestinationPrefix '198.51.100.20/32'
            Remove-VpnConnectionRoute $name '192.0.2.0/24' -Confirm:$false
            Add-VpnConnectionRoute $name '203.0.113.0/24' -WhatIf
            Add-VpnConnectionTriggerDnsConfiguration $name 'corp.example.com' $servers
            Set-VpnConnectionTriggerDnsConfiguration $name 'corp.example.com' -DnsIPAddress 192.0.2.55, 192.0.2.56
            Add-VpnConnectionTriggerDnsConfiguration $name 'unused.example.com' '192.0.2.53'
            Remove-VpnConnectionTriggerDnsConfiguration $name 'unused.example.com'
            Set-VpnConnection -Name $name -ServerAddress:'vpn.example.com:4443' -SplitTunneling:$false -IdleDisconnectSeconds 120
            """#
        for data in [Data(input.utf8), input.replacingOccurrences(of: "\n", with: "\r\n").data(using: .utf16)!] {
            let parsed = try WindowsConfig.parse(WindowsConfig.decode(data))
            precondition(parsed.map(\.name) == ["Office 1"])
            let profile = parsed[0].settings
            precondition(profile.server == "vpn.example.com" && profile.port == "4443")
            precondition(profile.dnsSuffix == "corp.example.com")
            precondition(profile.dnsRules?.map(\.servers) == [["192.0.2.55", "192.0.2.56"]])
            precondition(profile.routes == "host 198.51.100.20")
            precondition(profile.fullTunnel == true && profile.remember)
            precondition(profile.idleDisconnectSeconds == 120)
            precondition(profile.authentication == [.mschapv2, .chap, .pap])
            precondition(profile.authenticationOptions == ["refuse-eap", "refuse-mschap"])
        }
        let old = try JSONDecoder().decode(Profile.self, from: Data(
            #"{"server":"vpn.example.com","port":"443","login":"","routes":"","remember":false}"#.utf8
        ))
        precondition(old.authentication == [.mschapv2])
        precondition(Set(old.authenticationOptions) == ["refuse-eap", "refuse-pap", "refuse-chap", "refuse-mschap"])
        let simple = try WindowsConfig.parse("""
            Add-VpnConnection 'Office' vpn.example.com SSTP -AuthenticationMethod Pap -EncryptionLevel NoEncryption
            """)
        precondition(simple[0].settings.authentication == [.pap])
        let importWithoutSuffix = "Add-VpnConnection Office -ServerAddress vpn.example.com -TunnelType SSTP -SplitTunneling"
        var library = ProfileLibrary(profiles: [], selectedID: nil)
        try library.addWindows(WindowsConfig.parse(importWithoutSuffix))
        let entry = library.selected!
        precondition(entry.settings.dnsSuffix == nil)
        var edited = entry.settings
        edited.login = "fixture"
        edited.dnsSuffix = " Corp.Example.COM. "
        try library.update(edited, id: entry.id, dnsServers: " 192.0.2.53, 192.0.2.54 ")
        try library.addWindows(WindowsConfig.parse(importWithoutSuffix))
        let restored = try JSONDecoder().decode(ProfileLibrary.self, from: JSONEncoder().encode(library))
        precondition(restored.selected?.settings.dnsSuffix == "corp.example.com")
        let vpn = VPNRequest(profile: restored.selected!.settings, password: "fixture", certificates: Data())
        let received = try JSONDecoder().decode(VPNRequest.self, from: JSONEncoder().encode(vpn))
        _ = try received.validate()
        let sentSuffix = try received.profile.validatedDNSSuffix()
        precondition(sentSuffix == "corp.example.com")
        let sentRules = try received.profile.validatedDNSRules()
        precondition(sentRules.map(\.suffix) == ["corp.example.com"])
        precondition(sentRules.first?.servers == ["192.0.2.53", "192.0.2.54"])
        edited.dnsSuffix = "https://bad.example.com"
        do {
            try library.update(edited, id: entry.id)
            preconditionFailure("Saved invalid DNS suffix")
        } catch { precondition(library.selected?.settings.dnsSuffix == "corp.example.com") }
        let dnsCommand = "\nAdd-VpnConnectionTriggerDnsConfiguration Office 'corp.example.com' '192.0.2.55'"
        try library.addWindows(WindowsConfig.parse(importWithoutSuffix + dnsCommand))
        precondition(library.selected?.settings.dnsRules?.first?.servers == ["192.0.2.55"])
        edited = library.selected!.settings
        do {
            try library.update(edited, id: entry.id, dnsServers: "invalid-dns")
            preconditionFailure("Saved invalid DNS server")
        } catch { precondition(library.selected?.settings.dnsRules?.first?.servers == ["192.0.2.55"]) }
        try library.update(edited, id: entry.id, dnsServers: "")
        precondition(library.selected?.settings.dnsSuffix == "corp.example.com")
        precondition(library.selected?.settings.dnsRules == nil)
        try library.addWindows(WindowsConfig.parse(importWithoutSuffix + "\nSet-VpnConnection Office -DnsSuffix 'new.example.com'"))
        precondition(library.selected?.settings.dnsSuffix == "new.example.com")
        try library.addWindows(WindowsConfig.parse(importWithoutSuffix + " -DnsSuffix ''"))
        precondition(library.selected?.settings.dnsSuffix == nil)
        edited.dnsSuffix = "  "
        do {
            try library.update(edited, id: entry.id, dnsServers: "192.0.2.53")
            preconditionFailure("Saved a DNS server without a suffix")
        } catch { precondition(library.selected?.settings.dnsRules == nil) }
        try library.update(edited, id: entry.id)
        precondition(library.selected?.settings.dnsSuffix == nil)

        var ipv6 = try WindowsConfig.parse("""
            Add-VpnConnection IPv6 -ServerAddress '[2001:db8::1]:4443' -TunnelType SSTP -SplitTunneling
            """)[0].settings
        precondition(ipv6.server == "2001:db8::1" && ipv6.port == "4443" && ipv6.usesSystemRouteForServer)
        ipv6.login = "fixture"
        _ = try VPNRequest(profile: ipv6, password: "fixture", certificates: Data()).validate()
        ipv6.fullTunnel = true
        do {
            _ = try VPNRequest(profile: ipv6, password: "fixture", certificates: Data()).validate()
            preconditionFailure("Accepted an IPv6 endpoint with IPv4-only full tunneling")
        } catch { precondition(error.localizedDescription.contains("раздельный режим")) }
        for expression in ["-ServerAddress (Read-Host)", "-ServerAddress $env:SSTP_HOST",
                           "-AuthenticationMethod Eap", "-L2tpPsk example", "| Invoke-Expression"] {
            let prep = expression.hasPrefix("-ServerAddress") ? "" : "-ServerAddress vpn.example.com"
            do {
                _ = try WindowsConfig.parse("Add-VpnConnection 'Office' -TunnelType SSTP \(prep) \(expression)")
                preconditionFailure("Accepted \(expression)")
            } catch {
                precondition(error.localizedDescription.hasPrefix("Строка 1"), error.localizedDescription)
            }
        }
        let duplicated = String(repeating: "$list = $list, $list\n", count: 12)
        do {
            _ = try WindowsConfig.parse("$list = 'fixture'\n" + duplicated + input)
            preconditionFailure("Expanded an oversized PowerShell array")
        } catch {
            precondition(error.localizedDescription.contains("128 элементов"), error.localizedDescription)
        }
        let noReply = ConnectionTrace { _ in }
        noReply.engine("PPP client -> server CHAP Response")
        noReply.engine("TLS read failed: unexpected eof while reading")
        precondition(noReply.exitMessage(255).contains("до результата аутентификации PPP"))
        let rejected = ConnectionTrace { _ in }
        rejected.engine("PPP client -> server PAP Request")
        rejected.engine("PPP server -> client PAP Nak")
        rejected.engine("TLS read failed: unexpected eof while reading")
        precondition(rejected.exitMessage(255).contains("Сервер отклонил аутентификацию PPP"))
        precondition(!rejected.isRetryableDrop && !noReply.isRetryableDrop)

        var retries = ReconnectPolicy()
        precondition(retries.nextDelay(connectedFor: nil) == nil)
        precondition(retries.nextDelay(connectedFor: 4) == 2)
        precondition(retries.nextDelay(connectedFor: nil) == 5)
        precondition(retries.nextDelay(connectedFor: 2) == 12)
        precondition(retries.nextDelay(connectedFor: nil) == nil)
        precondition(retries.nextDelay(connectedFor: 61) == 2)

        let transport = ConnectionTrace { _ in }
        transport.event("test", "TCP", next: .tcp)
        transport.engine("TCP connect timed out")
        precondition(transport.isRetryableDrop)
        transport.engine("Connected to vpn.example.com")
        transport.engine("macOS rejected the TLS certificate")
        precondition(!transport.isRetryableDrop)

        let connected = ConnectionTrace { _ in }
        connected.event("test", "connected", next: .connected)
        connected.engine("TLS read failed: unexpected eof while reading")
        precondition(connected.isRetryableDrop)
        connected.engine("Terminating connection due to lack of activity.")
        precondition(!connected.isRetryableDrop)
        print("PowerShell import, profile migration, authentication selection, and failure diagnostics passed")
    }
}

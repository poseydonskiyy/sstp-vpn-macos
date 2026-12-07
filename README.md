# SSTP VPN for macOS

[Читать по-русски](README.ru.md)

A free, open-source macOS client for SSTP VPNs. The standard Universal build targets macOS 15 or later. A separate Monterey build targets macOS 12 or later. Both build for Apple Silicon and Intel. It includes a modified build of the `sstpc` client and uses the system `pppd`.

![The SSTP VPN connection window in English](docs/screenshots/connection-en.png)

| Routes and DNS | PowerShell import |
| --- | --- |
| [![Routes and DNS](docs/screenshots/routes-en.png)](docs/screenshots/routes-en.png) | [![PowerShell import](docs/screenshots/import-en.png)](docs/screenshots/import-en.png) |

| macOS authorization and languages | Connection log and diagnostics |
| --- | --- |
| [![macOS authorization and languages](docs/screenshots/settings-en.png)](docs/screenshots/settings-en.png) | [![Connection log and diagnostics](docs/screenshots/journal-en.png)](docs/screenshots/journal-en.png) |

[Server trust and CA certificates](docs/screenshots/certificates-en.png)

The screenshots use a sample profile. Settings are also shown in [Japanese](docs/screenshots/settings-ja.png) and [Simplified Chinese](docs/screenshots/settings-zh-Hans.png).

## Install and connect

1. Download the [Monterey Universal DMG](https://github.com/poseydonskiyy/sstp-vpn-macos/releases/tag/v0.7.2-monterey) for macOS 12–14 or the [standard Universal DMG](https://github.com/poseydonskiyy/sstp-vpn-macos/releases/latest) for macOS 15 and later. Open the image and drag **SSTP VPN** to **Applications**.
2. Open the app, then enter your server and credentials or choose **Import PowerShell…** to import a Windows VPN profile.
3. Click **Connect** and approve the macOS administrator prompt for the network helper. SSTP VPN can reuse the same authorization until you quit the app.

The shield in the macOS menu bar shows the tunnel status and gives you access to connection controls. Closing the main window keeps the app and its current VPN session in the menu bar. **Disconnect and quit** ends the session and lets the helper restore routes and DNS before the app exits.

Open **Settings** inside the app to choose the system, light, or dark theme and switch among English, Russian, Spanish, German, French, Japanese, and Simplified Chinese. Some technical messages use English fallback. You can also enable automatic reconnect after a detected network drop. Retries are bounded and authentication or certificate errors stop them.

The GitHub build uses ad hoc signing. If macOS blocks the downloaded app, review the download and its checksum before following Apple’s instructions for opening an app from an unidentified developer. [Apple Support](https://support.apple.com/en-us/102445)

### Optional system network service

To keep administrator authorization across app and Mac restarts, open **Settings → macOS authorization → Install service…** and approve the macOS prompt. The system service starts on demand and accepts requests from the user and exact app build approved at installation. After an app update, choose **Update service…** to approve the new build. The tunnel ends when you quit the app. **Remove service…** removes the service and its installed files. Remove it here before moving the app to Trash.

Use the profile’s **Save password in Keychain** option to keep your VPN credentials across restarts. Installing the service only changes how the network helper receives macOS administrator authorization.

## Windows profile import

Paste PowerShell configuration commands or select a `.ps1` or `.txt` file. The importer reads named and positional arguments, literal variables, arrays, and parameter hashtables. A script can use `Set-VpnConnection` and add, change, or remove imported routes and DNS rules after defining the profile.

```powershell
Add-VpnConnection -Name Office -ServerAddress vpn.example.com -TunnelType SSTP -AuthenticationMethod MSCHAPv2 -EncryptionLevel Optional -SplitTunneling -RememberCredential -DnsSuffix corp.example.com
Add-VpnConnectionRoute -ConnectionName Office -DestinationPrefix "192.0.2.0/24"
Add-VpnConnectionTriggerDnsConfiguration -ConnectionName Office -DnsSuffix "corp.example.com" -DnsIPAddress "192.0.2.53"
```

Enter your username and password after import. The app can remember the password in the macOS Keychain. To update routes and DNS for an existing profile, import the same name and server again. To delete a profile, select it and choose **Delete profile…**.

Supported authentication choices are MS‑CHAPv2, CHAP (MD5) and PAP. You can specify several with `-AuthenticationMethod` or choose them from the PPP menu. MS‑CHAPv2 is the default. CHAP and PAP require `-EncryptionLevel Optional` or `NoEncryption` when used without MS‑CHAPv2. The SSTP transport uses TLS for each method. EAP profiles, PowerShell expressions and settings specific to other VPN protocols result in an import error with the line number.

## Routes and DNS

- **Split tunnel** sends the routes in the **Routes** tab through the VPN. Add individual IPv4 hosts or CIDR networks. For a Windows import, `-SplitTunneling` selects this mode.
- **Full tunnel** sends internet-bound IPv4 traffic through the VPN and temporarily blocks ordinary IPv6 internet routes. More specific routes still take precedence. Full tunnel requires an available system default route and VPN server internet forwarding to change your public IPv4. A tunnel route scoped to its own interface does not prevent connecting.
- Set **DNS suffix** and optional **DNS servers** in the connection profile. Enter IPv4 DNS servers separated by commas. An empty server field uses VPN-provided DNS for the suffix. PowerShell can import the search domain with `-DnsSuffix` and add domain-specific DNS servers with `Add-VpnConnectionTriggerDnsConfiguration`. A reimport keeps the saved suffix and its servers when the script leaves their settings unspecified. DNS settings are removed on disconnect. Imported Windows route metrics have no effect on macOS.
- **IPv6 server transport** is available in split mode with **Use system route** enabled. Enter an IPv6 server address directly or use a server name with an AAAA record. The current PPP tunnel and profile routes carry IPv4. See [protocol compatibility](docs/COMPATIBILITY.md).

## Server trust and diagnostics

The default **macOS system trust** mode validates the server name and TLS certificate chain using macOS trust settings. For a private certificate authority, select **Custom CA bundle** in **Certificates** and import its root and any required intermediates in PEM or DER format. This local bundle can be updated or replaced and is shared by profiles that select it.

**Log** shows connection progress through DNS, IPv4 routing, TCP, TLS, SSTP, PPP authentication, and IPCP. Full tunnel has an optional internet check that makes HTTPS requests to Cloudflare. `-IdleDisconnectSeconds` sets the PPP idle timeout for an imported connection.

Use **Copy diagnostics** after a connection attempt to copy a support report to the clipboard. It records stages and timings, tunnel mode, PPP options, routes, and DNS settings for the latest attempt. The report uses aliases for hostnames and IP addresses, preserves route prefixes, and excludes credentials and raw log lines. The app copies it locally. Use **Copy** in the log when you need the original detailed log.

## Build from source

Install Command Line Tools for Xcode with `xcode-select --install`, then run `./build.sh`. The output is `build/SSTP VPN.app`. Run `./build-dmg.sh` in a graphical macOS session to make the drag-to-install image. The first build compiles OpenSSL and libevent for both architectures from the checksum-verified source archives in `Engine/Vendor`. Set `SSTP_SIGN_IDENTITY` to choose a macOS code signing identity.

To build for Monterey, Ventura, and Sonoma, run `./build.sh --monterey` and then `./build-dmg.sh 'build/monterey/SSTP VPN.app'`. The Monterey build uses a native AppKit window and menu-bar host for the shared interface. Both builds use the same profile storage, so install one build at a time. If you switch builds, approve the new build in the network service settings.

The sstp-client changes are in `Engine/macos.patch` and `Engine/sstp-macos-trust.h`. The application bundle includes the dependencies’ license texts. [sstp-client](https://gitlab.com/sstp-project/sstp-client) · [OpenSSL](https://www.openssl-library.org/) · [libevent](https://libevent.org/)

## Compatibility checks

Run `Tests/check-import.sh` to check profile import, localization and diagnostic reports. Run `Tests/check-worker.sh` to check the helper protocol and local peer authorization. Run `Tests/check-bundle.sh` with an app path and the expected minimum macOS version to verify both architectures of the app, helper, and engine. Set `SSTP_TEST_OPENSSL` to the path to an OpenSSL 3 executable and run `python3 Tests/sstp_peer.py 'build/SSTP VPN.app/Contents/MacOS/sstpc'` to test macOS trust against a loopback TLS peer. With administrator privileges, `--ppp` also checks positive and negative password cases, SSTP Crypto Binding and IPv4 IPCP through the system `pppd`. The fixture uses test certificates, loopback TCP, and documentation IPv4 ranges for PPP.

## License

SSTP VPN for macOS is available under GPL‑3.0‑or‑later. The upstream sstp-client sources retain their GPL‑2.0‑or‑later notices. This distribution builds the modified engine under GPLv3 or later and links it with OpenSSL (Apache‑2.0) and libevent (BSD‑3‑Clause). See [LICENSE](LICENSE) and the notices in the dependency archives and application bundle.

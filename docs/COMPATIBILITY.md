# SSTP interoperability

| Capability | Status |
| --- | --- |
| PPP MS‑CHAPv2, CHAP (MD5), PAP | Supported. Loopback fixtures test authorization, rejection, SSTP Crypto Binding and IPv4 IPCP. |
| Server certificates | macOS trust and optional private CA bundle. Loopback fixtures verify wildcard names and reject a wrong name and an untrusted root. |
| IPv4 split and full tunnel | Supported, including IPv4 profile routes and domain-specific DNS. |
| SSTP transport over IPv6 | Supported with split tunneling and the system route. Tested on IPv6 loopback with an authenticated hostname. |
| IPv6 inside PPP | IPv6 route and DNS configuration pending. |
| EAP‑MSCHAPv2, EAP‑TLS, PEAP, EAP‑TTLS, TEAP | Engineering and interoperability testing pending. |
| Server-pushed routes | Pending interoperability testing. |
| macOS System Settings VPN control | Requires a separately provisioned Network Extension. |
| SoftEther transport, NAT traversal and UDP acceleration | Separate protocol from Microsoft SSTP. |

The EAP work needs a PPP peer or adapter that provides method-specific key material for the 32-byte SSTP HLAK. Candidate implementations must pass Crypto Binding against an independent server, verify the inner TLS identity for certificate-based methods, and keep client keys under their existing access controls. Add one method only after its successful and rejected test cases pass.

[MS‑SSTP Crypto Binding](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/89a68310-0b1e-451b-af9c-0c9ce500bb2e) · [SSTP Connect feature list](https://www.domosekai.com/sstp/) · [Apple deployment requirements](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)

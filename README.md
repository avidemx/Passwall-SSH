<div align="center">

# Passwall-SSH

**A multi-mode tunneling client for OpenWrt 24.10 and 25.12**

<p>
  <img src="https://img.shields.io/badge/OpenWrt-24.10.x%20%7C%2025.12.x-00A6A6?logo=openwrt&logoColor=white" alt="Supported OpenWrt versions">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License">
</p>

Passwall-SSH is a LuCI-based tunneling application for OpenWrt. It brings SSH HTTP/TLS tunneling, SlowDNS (DNSTT), and UDP-Custom into one interface, with integrated TUN routing, connection monitoring, and watchdog recovery.

</div>

![Passwall-SSH LuCI interface](main.JPG)

## Features

### Multiple tunnel modes

- **SSH HTTP / TLS**
  - HTTP Payload methods: GET, POST, and CONNECT.
  - HTTP proxy and custom payload support.
  - WebSocket upgrade support.
  - TLS tunneling with configurable SNI.
  - Optional SSH host-key fingerprint pinning.

- **SlowDNS (DNSTT)**
  - DNS-tunnel support through DNSTT.
  - DNS resolver transports include UDP, TCP, DNS-over-TLS (DoT), DNS-over-HTTPS (DoH), DNS-over-QUIC (DoQ), and HTTP/3 (DoH3).
  - Configurable DNS query types: AUTO, NS, TXT, MX, CNAME, NULL, and SRV.

- **UDP-Custom**
  - A separate UDP-Custom profile and bundled runtime.
  - Configurable server address, port range, SNI, username, and password.
  - Configurable send and receive rate limits.
  - QUIC stream and connection receive-window settings.
  - UDP idle timeout and Path MTU Discovery options.
  - Optional TLS/QUIC certificate-verification bypass for special server setups.
  - Optional detailed diagnostic logging in the LuCI Log tab.

### TUN routing and service monitoring

- Bundled `badvpn-tun2socks` for routing traffic through the local tunnel.
- Integrated DNS handling and TUN interface management.
- Watchdog checks for tunnel components and automatic recovery.
- Connection status, diagnostics, and real-time logs through LuCI.

### OpenWrt packages

- **OpenWrt 24.10.x:** IPK packages.
- **OpenWrt 25.12.x:** APK packages.
- Prebuilt runtime components are included for supported router architectures.

## Installation

1. Open the [**Releases**](https://github.com/avidemx/Passwall-SSH/releases) page.
2. Download the package matching your OpenWrt version and device architecture.
3. Copy the package to your router, then install it over SSH.

**OpenWrt 24.10.x (IPK):**

```sh
opkg update
opkg install /tmp/passwall-ssh_24_*.ipk
```

**OpenWrt 25.12.x (APK):**

```sh
apk update
apk add --allow-untrusted /tmp/passwall-ssh_25_*.apk
```

After installation, open **LuCI → Services → Passwall-SSH**. Create or edit a profile, choose its tunnel mode, select the profile on the main page, enable the service, and use **Save & Apply**.

> **Important:** The current implementation supports IPv4 only. Disable IPv6 on the relevant network paths before using the tunnel.

## License

Passwall-SSH is released under the [MIT License](LICENSE).

## Acknowledgements

- [BadVPN](https://github.com/ambrop72/badvpn) — `badvpn-tun2socks`.

# SoftEther modes — embedded transport branch

Follow the [native setup](../../src/EmbeddedAWG/README.md) first. The Windows panel uses Python 3.11+ with Tk and vpncmd to manage accounts. The VPN service handles AWG itself. Select SE-Standard or SE-Performance for direct accounts. Adaptive attempts SE-Obfuscated first and waits for its AWG status. Only a checked direct fallback box permits a switch to SE-Standard after timeout and disconnection. RPC errors abort selection. Protected mode never falls back.

## SSTP endpoint links

In panel.py select SSTP • Import / Export. Paste a link and click Import link to preview, or enter a Windows per-user profile name and click Read Windows profile. Export link generates text and Copy link writes it to the clipboard. Review the server before choosing Create Windows profile. This creates a split-tunnel Windows SSTP connection using MSCHAPv2 and required encryption on TCP 443. Configure destination routes and enter credentials in Windows. An existing name is not overwritten.

Example: `sstp://alex%40HUB@vpn.example.org:443#Office`. The user hint is optional. This fork-specific format supports UTF-8 percent encoding, DNS, IPv4 and bracketed IPv6. Custom ports round-trip in text only. Credentials, keys, certificate pins, routes and AWG profiles are excluded. Never put secrets in these links. Windows SSTP is a separate protocol and does not apply the protected SoftEther policy.

## Local TCP/UDP option for Zeptun

Leave Hub SOCKS5 IP blank, enter the SoftEther IPv4 address and its Windows interface index from Get-NetIPAddress, then specify a separate private destination CIDR. Keep the port field at its default. The bridge opens a temporary loopback listener for IPv4 TCP CONNECT and UDP ASSOCIATE, restricts targets to that prefix, and binds outgoing sockets to the selected source and interface. Local processes can access the listener while it runs. The monitor checks bind availability, not end-to-end forwarding. Fragmented SOCKS packets, DNS names and IPv6 are unsupported on this path. Verify routes and firewall rules before use.

## Stage 3 — experimental Windows panel and split TUN

From this directory launch `py -3.11 panel.py` with Tk installed. Connect VPN requests a saved account. Check authentication and assigned IP in Client Manager before starting Zeptun. Stop Zeptun first, then disconnect in Client Manager. Closing this panel does not disconnect SoftEther.

[Zeptun](https://github.com/Noisemux/zeptun) is optional. It uses Wintun on Windows. The SoftEther layer-2 adapter remains necessary. Choose the built-in loopback TCP/UDP bridge or a separate SOCKS5 server inside the VPN hub.

1. Use a trusted matching Windows [Zeptun release](https://github.com/Noisemux/zeptun/releases) and its bundled wintun.dll in a protected folder. Use a console with adapter and route privileges. Test on an isolated machine.
2. For the external option provide an internal no-auth SOCKS5 listener restricted by firewall to authorized VPN clients. For UDP it must support UDP ASSOCIATE. Example: SoftEther client 10.44.0.2, SOCKS5 10.44.0.1 port 1080, destination 172.20.0.0/16. Keep the AWG, physical server, proxy and local subnets outside this prefix.
3. Enter those values and the full executable path. Start Zeptun asks for automatic routing of the specified private subnet with MTU 1400. Check Get-NetRoute before and after starting and stopping. Confirm a connection to a controlled destination in the proxy logs. Verify DNS and IPv6 separately. No system-wide leak protection is provided.
4. In external mode the monitor checks the selected source IP and SOCKS5 greeting every three seconds, then requests process shutdown on failure. This does not bind every engine socket or verify end-to-end forwarding. Enforce egress rules independently. Forced termination can leave routes behind.

## Why evaluate Zeptun

[Upstream benchmark snapshot, 2026-12-27](https://github.com/Noisemux/zeptun/blob/ec93fcce9b5554bfc420f04fb22b5ed57cc1a41c/docs/bench/README.md). GitHub-hosted Ubuntu runner, four CPU cores, local namespaces, same SOCKS5 server, MTU 8500, four queues, two rounds of eight seconds per scenario. Ten TCP streams. CPU may exceed 100% across cores.

| Engine | Upload Gbit/s | Upload CPU % | Peak upload RSS MB | Download Gbit/s | Download CPU % | Peak download RSS MB |
|---|---:|---:|---:|---:|---:|---:|
| zeptun-userspace | 33.756 | 137 | 9.1 | 33.705 | 189 | 6.3 |
| hev | 30.159 | 168 | 10.8 | 36.653 | 209 | 9.5 |
| tun2socks | 12.496 | 261 | 37.2 | 10.193 | 258 | 143.8 |

Zeptun used less CPU and peak memory than both peers here. HEV led download throughput. These measurements exclude SoftEther, AWG, Windows and Android. They cannot predict internet speed. Compare the same destination with and without Zeptun at the actual MTU, recording throughput, latency, CPU, RSS and route cleanup.


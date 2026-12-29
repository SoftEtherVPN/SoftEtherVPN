# Embedded AmneziaWG 3.1 transport for Cedar

Experimental Cedar transport. The internal adapter links the [pinned AmneziaWG engine](https://github.com/amnezia-vpn/amneziawg-go/tree/1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11) into the SoftEther process. The library owns its UDP sockets, keys, timers and userspace network stack. No separate AWG application, kernel interface, external SOCKS endpoint or Python forwarding service is used for this transport.

Cedar uses NewTcpPair for local socket compatibility with its TLS code. Its stream runs through TCP in the in-memory AWG stack. The server accepts authenticated streams inside Cedar and dispatches them to TCPAccepted. TLS, client authentication and hub policies remain SoftEther operations. A 32 KiB upload and digest receipt precede TLS on each stream. Both peers need this branch. Standard AWG peers do not implement this preface. A receipt tests delivery to the peer only.

## Build targets

These are build and test paths. A workflow entry alone does not establish a
successful build or connectivity. Check the current commit's Actions logs.

| Target | Integration | Verification configured |
| --- | --- | --- |
| Linux amd64 / arm64 | libseawg.so | Go peers, Cedar smoke, isolated hub |
| macOS Intel / Apple Silicon | libseawg.dylib | Go peers and Cedar smoke |
| FreeBSD amd64 | libseawg.so | VM with Go 1.26, Go peers and Cedar smoke |
| Windows x64 / Win32 / ARM64 | seawg.dll and matching MSVC import library | Go peers and Cedar smoke |
| Android arm64-v8a / armeabi-v7a / x86_64 | JNI and native library | separate Android workflow |
| iOS / iPadOS arm64 | experimental app, packet tunnel and session owner sources | experimental XCFramework packaging and unsigned device/simulator builds |

The macOS build uses the existing Cedar targets. This does not add a Mac
virtual adapter, a macOS GUI or a Windows-style SSTP panel. Use a matching
architecture for Go, the C compiler, vcpkg and Cedar. On macOS set the
dylib install name to `@rpath/libseawg.dylib` as in the workflow. On
FreeBSD use amd64 and install the matching shared library in the Cedar
library directory. Windows x86 and ARM64 builds use LLVM-MinGW for cgo
and MSVC for the import library and Cedar. Ship the matching DLL beside
the executable. The optional Zeptun panel remains Windows-specific.

On Apple Silicon with Xcode, run
`bash src/EmbeddedAWG/build-ios.sh "$PWD/awg-src" "$PWD/SEAWG.xcframework"`
from the repository root with the pinned module checked out. This packages
the Go transport only. See the [app and extension setup](ios/README.md).
The provider supports split IPv4, optional IPv4 default routing with hub DNS,
and the negotiated IPv6 prefix. The experimental native build needs validation
on Apple SDKs, provisioning, signing and device tests.

Go 1.26 does not provide c-shared for Solaris or FreeBSD arm64. Leave
`SE_EMBEDDED_AWG` off there. No Windows Phone client is included.
Compatibility with standard SoftEther protocols does not imply support
for the embedded transport.

## Build

Android and desktop builds share the [engine checkout](../../.github/actions/checkout-awg/action.yml). When upgrading, update its full commit SHA and the engine link above together. CI checks the actual checkout against this link before compilation and records the revision in the job summary.

Use the [native workflow](../../.github/workflows/embedded-awg.yml) for the exact checkout, compiler flags and tests. Build the Go files as a package inside the pinned upstream module. Use the latest patched Go 1.26.x (at least 1.26.12), cgo and a C compiler. Windows uses an x64 MSVC import library generated from transport.def. Configure SoftEther with SE_EMBEDDED_AWG=ON and SE_AWG_DIR pointing to the compiled library directory. Install libseawg.so on the service library path or place seawg.dll next to the Windows executable. Protect those locations from unprivileged writes. If the build flag is off the reserved protected profile fails closed. Review the upstream licenses before distributing linked binaries.

## Profile

Configure absolute paths in the service environments: SE_AWG_SERVER for vpnserver, SE_AWG_CLIENT for vpnclient. On Linux use mode 0600. On Windows restrict the file ACL to the service identity and administrators. Restart services after changes. Clients select one server. Servers support either a legacy Peer and PeerKey pair or a Peers array. Never publish live profiles. These placeholders are intentionally invalid.

Server:

```json
{
 "Local":"10.77.0.1", "Peer":"10.77.0.2", "Port":443, "ListenPort":51820,
 "PrivateKey":"SERVER_PRIVATE_HEX", "PeerKey":"CLIENT_PUBLIC_HEX",
 "HeaderProtectionKey":"SHARED_HEADER_KEY_HEX",
 "Settings":{"s1":"16","s2":"16","s3":"16","s4":"16","random_trailers":"true"}
}
```

Client:

```json
{
 "Local":"10.77.0.2", "Peer":"10.77.0.1", "Port":443, "Endpoint":"192.0.2.1:51820",
 "PrivateKey":"CLIENT_PRIVATE_HEX", "PeerKey":"SERVER_PUBLIC_HEX",
 "HeaderProtectionKey":"SHARED_HEADER_KEY_HEX",
 "Settings":{"s1":"16","s2":"16","s3":"16","s4":"16","random_trailers":"true"}
}
```

Supply existing AWG key material encoded as 64 hex characters per key. Use separate private keys, the opposite public key and a distinct shared header key. Replace the documentation endpoint with the actual public UDP endpoint. Keep a physical route for that endpoint when the VPN modifies the default gateway. Allow only the intended traffic on the server firewall. Keep the 3.1 cookie protections enabled. Settings are strings accepted by the pinned UAPI. See engine.go for the whitelist. Peer prefix sizes, headers and random trailers must agree.

In the rebuilt VPN Client service create SE-Obfuscated with host 10.77.0.1, port 443, BindLocalIP 10.77.0.2, direct connection, no hints and a saved verified certificate. These addresses belong to the in-memory stack. Do not assign them to another adapter. Use one TCP connection initially to limit overhead. Check AccountStatusGet for the AmneziaWG 3.1 underlay. No silent downgrade occurs inside Cedar. Other ordinary SoftEther listeners remain independent. Missing or invalid server profiles leave the embedded listener unavailable.

## Multi-user servers

For two or more devices remove the top-level Peer and PeerKey keys from the server JSON and add the following property. Replace the placeholders with different public keys, and set each corresponding client Local address to its own Peer value.

```json
"Peers": [
  {"Peer":"10.77.0.2","PeerKey":"CLIENT_A_PUBLIC_HEX"},
  {"Peer":"10.77.0.3","PeerKey":"CLIENT_B_PUBLIC_HEX"}
]
```

Each key gets exactly one private IPv4 /32. Duplicate addresses or keys invalidate the whole listener. Configure the matching shared header key and compatible settings on every device. AWG peers authorize the outer transport only. Each person still needs a Virtual Hub account and appropriate hub permissions. Remove a peer and restart the service to revoke its transport access.

## Android

Use the Android workflow APK for the device ABI. The workflow builds libseawg.so with the NDK from the same pinned revision as the desktop targets and checks both APK variants. A local build must provide android-awg/<ABI>/libseawg.so before configuring CMake. Builds without the library cannot use the reserved protected account.

Import the standard SoftEther profile with AccountName SE-Obfuscated, the internal server Hostname, Port, BindLocalIP, CheckServerCert and a pinned ServerCert. In the app tap Import AWG 3.1 and select the client JSON. The app keeps one transport profile in private no-backup storage, separate from exported account CFGs. Disconnect before replacing or removing it. Remove AWG removes the local copy. Keep the original file secure. Inspired by [Lightway's network continuity](https://www.expressvpn.com/lightway), the app waits for a stable default network and asks the embedded AWG engine to rebind its outer UDP sockets after a switch or outage. It keeps the inner session if still alive. Normal reconnect logic handles expired sessions. No Lightway or NordWhisper protocol is included. Android uses its existing VpnService and excludes its own sockets from the VPN route.

## Field verification

Run against an authorized hub from the network under test. Record country, access type, APK or desktop revision and the test time without IP addresses, account identifiers or keys. Confirm the underlay and active hub session, then upload and download a test file within the hub and compare digests. Repeat after changing networks and after intentionally disconnecting the server. Verify that protected mode cannot fall back to the public endpoint. A CI loopback test does not measure internet performance in a particular country.

## Scope of verification

The Go tests create two in-process endpoints on loopback with ephemeral test keys. They exercise the upload check and stream data. Check CI results before deployment. The Linux integration job starts vpnserver and vpnclient inside an isolated network namespace, pins a temporary certificate and checks the underlay and the authenticated user in SessionList. Consult the corresponding job result. Android packaging does not establish device connectivity.

## Experimental single-peer loss recovery

Set top-level JSON `"AdaptiveFEC": true` **on both endpoints** before
connecting. The default is off. Mixed settings cannot carry the initial
upload. A server with multiple peers rejects this option. Use a matched
pair for testing. Revert both profiles to disable it.

This independent implementation takes inspiration from
[Tsubasa](https://github.com/AFK-in-RL/tsubasa)'s focus on lossy paths.
No Tsubasa source, library or handshake is used. AWG authenticates the
entire repair frame. Inside AWG, IPv4 protocol 253 carries a 28-byte
envelope and the intact IPv4 TCP data packet. ACK-only packets pass
unchanged. One XOR parity frame covers eight data packets, switching
to four for subsequent groups after a repeated TCP sequence/port tuple.
That hint can be wrong. Parity is as long as the largest group member;
12.5% and 25% are packet ratios, not bandwidth guarantees. A 16-group
receive window allows reordering without holding the original packets.
TCP handles additional losses and incomplete groups.

Optional top-level `"PathMTU": 1400` supplies an outer budget (1280–9000).
The stack subtracts fixed header allowances, S4 and alignment slack,
then reserves the repair envelope if enabled. This is a sizing estimate,
not path discovery. Variable padding and trailers can exceed the budget.

Run `go test -v -count=1 -timeout 120s ./seembedded` in the prepared AWG
module. Linux TestUploadLoopback logs 4 MiB upload throughput and combined
process CPU time. TestRepairEmbedded checks rebind continuity. TestRepairLoss
injects loss and reordering directly into the codec. Loopback measurements
cannot predict an improvement on a particular network.

Allocation and ARM portability ideas from Tsubasa PRs
[#67](https://github.com/AFK-in-RL/tsubasa/pull/67) and
[#68](https://github.com/AFK-in-RL/tsubasa/pull/68) are applied independently.
The single-reader encoder reuses two fixed frame buffers. Its output expires
on the next encode and is copied into the AWG read buffer before reuse.
Go's standard subtle.XORBytes handles vectorization and tails. This codec
only needs XOR, so no field multiplication or SHA-3-specific instructions
are required. Run `go test -bench Repair -benchmem ./seembedded` on each
target before drawing performance conclusions.


### Recovery memory and receive batching

Inspired by [Tsubasa 313.71 and 313.70](https://github.com/AFK-in-RL/tsubasa/blob/d835a17768cfd3083aebf4c33d3c21039649a762/CHANGELOG.md).
The shared client/server adapter keeps 16 group identities and allocates XOR
storage only for incomplete groups. One cleared buffer is cached per adapter.
Completed groups no longer each reserve 1280 payload bytes. This is a storage
bound, not a process memory measurement.

Each Write handles up to 16 inputs per chunk, with room for one recovered
packet per input. It never waits for more traffic. The pinned netTun advertises
a batch size of one, so ordinary single inputs remain single. This is not UDP
segmentation offload and upstream throughput figures do not apply.
The AWG wire format and profile settings are unchanged. Tsubasa mesh routing,
fake TCP, stream handshakes and finite-field kernels are separate protocols
or mechanisms and are not enabled by this adapter.

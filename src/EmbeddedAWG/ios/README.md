# iOS / iPadOS integration

Experimental source targets for iOS 15+ on arm64. The app imports a UTF-8
SoftEther CFG and AWG client JSON for each manual launch. It passes both
through the start options. They are not saved to VPN preferences. Starting
from Settings without these files fails. Use a pinned SE-Obfuscated account
with an explicit host, hub, port, direct connection and IPv4 DHCP. Only the
negotiated hub subnet is included. IPv6 and DNS keep existing routes.

## Native prerequisites

The XcodeGen project is not standalone. In this directory supply:

- Native/SEAWG.xcframework from the parent build-ios.sh script.
- Native/SECedar.xcframework containing static Cedar, Mayaqua and their
  dependencies for device and simulator. Compile VLanAndroid.c with
  SE_IOS_PACKET_FLOW and Cedar with SE_EMBEDDED_AWG. Exclude PacketChannel.c,
  CedarAdapter.c, SessionOwner.c and se_cfg.c from this archive since the
  extension compiles them. Put required dependency headers in Native/include.
  The cross-build for this archive is still outstanding.
- Native/hamcore.se2 from the corresponding SoftEther build.

Run `xcodegen generate`, open SoftEtherMobile.xcodeproj and choose your team
and a registered SE_APP_ID for both targets. Provision both identifiers for
Packet Tunnel. Test refusal of a missing pin, cancellation during DHCP,
address assignment, hub-only routes, traffic in both directions and repeated
disconnects on a signed device. No private signing assets belong here.

## Packet relay

This component supplies the packet path for PacketTunnelProvider.
It cannot establish or authenticate a VPN session by itself. It uses public
packet flow APIs and a nonblocking datagram socket pair. No private TUN
descriptor lookup is required.

1. Compile Cedar with SE_IOS_PACKET_FLOW enabled, including PacketChannel.c
   and CedarAdapter.c once. The existing IPC adapter is shared with Android.
   The flag does not enable Android JNI or Android platform code. Import
   PacketChannel.h in the extension's Swift bridging header.
2. The native session owner must wait for VLanAndroidIsConfigReady, then
   convert the negotiated routes, addresses and DNS to tunnel settings.
   Set an MTU no greater than 2048. Wait for setTunnelNetworkSettings to
   succeed before calling SEAttachPacketChannel once per fresh adapter.
3. On success retain the Cedar descriptor and transfer ownership of the
   other descriptor to PacketRelay.start(fd:). Retain one relay per provider.
   Pass a failure closure that cancels the tunnel via a weak provider reference.
   A stale outstanding read is discarded after stop or replacement.
4. Serialize stop with attachment. In the relay stop completion, tear down
   the session and join the adapter worker before closing the Cedar descriptor.
   Do not close the relay descriptor yourself. Dispatch closes it after the
   read source is cancelled. Report startup failure if attachment fails.

The channel preserves IPv4 and IPv6 datagram boundaries. Invalid packets
and packets encountering queue pressure are discarded. The POSIX test
exercises framing, truncation, nonblocking I/O and closure. Run it with
`cc -std=c11 PacketChannel.c channel_test.c -o channel_test && ./channel_test`.
This does not test a signed extension or an authenticated mobile session.

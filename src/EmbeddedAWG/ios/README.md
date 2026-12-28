# iOS packet relay

This component supplies the packet path for a future NEPacketTunnelProvider.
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

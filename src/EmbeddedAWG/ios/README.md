# iOS / iPadOS integration

Experimental source targets for iOS 15+ on arm64. The app imports a UTF-8
SoftEther CFG and AWG client JSON for each manual launch. It passes both
through the start options. They are not saved to VPN preferences. Starting
from Settings without these files fails. Use a pinned SE-Obfuscated account
with an explicit host, hub, port, direct connection and IPv4 DHCP or static IPv4.
The default is split routing. The IPv4 default-route toggle requires a gateway
and at least one hub DNS server. The first usable resolver is selected.
IPv6, when requested by the profile, requires an assigned address and routes
only the hub prefix. Other IPv6 traffic stays outside this tunnel. If the
negotiated routes change, reconnect to install the new settings.

## Experimental native build

Use an arm64 Mac with Xcode, XcodeGen, Ninja, CMake and initialized submodules.
The ios-archive job in the embedded workflow contains the full unsigned build.
From this directory create Native/ and supply:

- Native/SEAWG.xcframework from the parent build-ios.sh script.
- Native/hamcore.se2 from the corresponding host hamcore-archive-build target.
- Run `bash build-cedar.sh /absolute/path/to/prefix`. The prefix contains
  iphoneos and iphonesimulator directories with include/ and lib/ from
  vcpkg arm64-ios and arm64-ios-simulator respectively. Each must contain
  static OpenSSL and libsodium. The script packages Cedar, Mayaqua, hamcore,
  the native session owner and packet bridge in Native/SECedar.xcframework.
  Do not add these objects to the app a second time.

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

## Local development IPA

After successful device linking, install the signing identity and profiles for
the application and extension on the Mac. Set SE_TEAM_ID and SE_APP_ID and
run `bash archive-ios.sh /absolute/ExportOptions.plist /absolute/new-output`.
Use a development export plist. The script does not request provisioning
changes or upload builds. Keep the output and signing configuration outside
the checkout. CI builds unsigned targets only.

## Unsigned build checks

The iOS job checks both app bundles for matching versions, extension bundle
ID, provider registration, target platform, executables and hamcore. It
installs the simulator build on a temporary clone of an available iPhone,
checks that the launched process survives five seconds and removes the
clone. No account is imported and no tunnel starts during the smoke test.
A signed device is still required to establish an actual session.

For a manual run select the PR branch under Embedded AWG transport, choose
macos-15 or macos-26, and select the iOS-only option. Push and manual builds
retain the verified simulator app and SHA-256 checksum for seven days when
available. Unpack the artifact, run `shasum -a 256 -c SoftEtherMobile-simulator.sha256`
and extract the inner ZIP on an Apple Silicon Mac. This unsigned simulator
app cannot be installed on a physical iPhone or iPad. Check the separate
startup step before assuming that the app launches.

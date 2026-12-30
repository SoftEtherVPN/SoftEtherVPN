// Compile into the Cedar target with SE_IOS_PACKET_FLOW enabled.
#include "Cedar/VLanAndroid.h"
#include "CedarAdapter.h"
#include "PacketChannel.h"
#include <errno.h>

_Static_assert(ANDROID_TUN_READ_BUF >= SE_PACKET_LIMIT, "Cedar TUN buffer too small");

// Attach once, after configuration is ready and before forwarding any IP traffic.
// The session owner serializes attachment with teardown.
int SEAttachPacketChannel(VLAN_ANDROID *adapter, int *cedar, int *flow)
{
    if (!adapter || adapter->TunFd >= 0) return -EINVAL;
    int result = SEChannelOpen(cedar, flow);
    if (result == 0) VLanAndroidSetTunFd(adapter, *cedar);
    return result;
}

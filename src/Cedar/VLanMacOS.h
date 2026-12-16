// SoftEther VPN Source Code - Developer Edition Master Branch
// Cedar Communication Module

// VLanMacOS.h
// Packet adapter for the macOS /dev/utun (L3 TUN) virtual NIC

#ifndef	VLAN_MACOS_H
#define	VLAN_MACOS_H

#ifdef	UNIX_MACOS

#include "Cedar.h"
#include "Session.h"
#include "IPC.h"

#include "Mayaqua/Network.h"
#include "Mayaqua/TcpIp.h"

#define	MACOS_GETNEXT_TIMEOUT_MS		10
#define	MACOS_TUN_HEADER_SIZE			4
#define	MACOS_TUN_MAX_IP_SIZE			1500
#define	MACOS_TUN_MAX_FRAME_SIZE		(MACOS_TUN_HEADER_SIZE + MACOS_TUN_MAX_IP_SIZE)
#define	MACOS_TUN_READ_BUF				2048
#define	MACOS_TUN_DRAIN_PKTS			128
#define	MACOS_TUN_DRAIN_BYTES			(128 * 1024)

// IPv6 Router Solicitation pacing constants (client side; RA/NDT tracking is in IPC.c).
#define	MACOS_IPV6_RS_MAX				20
#define	MACOS_IPV6_RS_INTERVAL_MS		4000

// Lease-keep interval bounds for a reused DHCP lease (see VLanMacOS.c).
#define	MACOS_DHCP_RENEW_DEFAULT_SEC	(600 / 3)
#define	MACOS_DHCP_RENEW_MIN_SEC		60
#define	MACOS_DHCP_RENEW_MAX_SEC		3600

typedef struct VLAN_MACOS VLAN_MACOS;
typedef struct VLAN_MACOS_IP_INFO VLAN_MACOS_IP_INFO;

// Acquired L3 configuration snapshot populated by VLanMacOSWaitForConfig().
struct VLAN_MACOS_IP_INFO
{
	bool HasIpv4;
	IP Ip;
	IP Mask;
	IP Gateway;
	IP Dns1;
	IP Dns2;
	IP DhcpServer;
	UINT DhcpLeaseSec;
	DHCP_CLASSLESS_ROUTE_TABLE ClasslessRoute;

	bool HasIpv6;
	IP Ipv6Addr;
	IP Ipv6Prefix;
	IP Ipv6Mask;
	IP Ipv6Router;
	IP Ipv6Dns;
	UCHAR Ipv6PrefixFlags;
	UCHAR Ipv6RouterMac[6];

	UCHAR MacAddress[6];
};

// macOS /dev/utun virtual NIC state.
//
// Descriptor ownership: TunFd is strictly caller-owned; VLanMacOS never calls
// close(TunFd). To detach or swap a descriptor while the adapter is running,
// call VLanMacOSSetTunFd(v, -1) (or the new fd) before closing the old fd; the
// call synchronously waits until the pump thread releases TunLock.
struct VLAN_MACOS
{
	CEDAR *OwnedCedar;			// Internal CEDAR allocated when VLanMacOSNew() is called with no CEDAR
	IPC *Ipc;
	SOCK *Sock;
	TUBE *TubeToIpc;			// hub -> utun (written by PaPutPacket, popped by IPC)
	TUBE *TubeFromIpc;			// utun -> hub (pushed by IPCSendL2, popped by PaGetNextPacket)

	TUBE *DhcpHaltTube;			// polled by IPCDhcpAllocateIP; TubeDisconnect aborts the wait
	TUBE *DhcpHaltPeer;

	CANCEL *Cancel;				// signaled when outbound L2 frames are queued in TubeFromIpc
	LOCK *Lock;					// guards configuration, session pointer, and lifecycle state
	LOCK *TunLock;				// serializes TunFd poll/read/write against VLanMacOSSetTunFd()
	EVENT *ConfigEvent;			// signaled on ConfigOk, ErrorOccured, or Halt

	int WakePipe[2];			// internal self-pipe to wake poll() on TunFd swap or halt
	int DataPipe[2];			// internal self-pipe to wake poll() when PaPutPacket queues L2 frames

	int TunFd;					// caller-owned utun fd (-1 when detached)
	bool OwnedByPa;				// true when allocated lazily inside VLanMacOSPaInit()

	THREAD *Thread;
	volatile bool Halt;
	volatile bool ConfigOk;
	volatile bool ErrorOccured;
	char ErrorMsg[MAX_SIZE];

	bool StaticMode;
	IP StaticIp, StaticMask, StaticGw, StaticDns1, StaticDns2;

	bool Ipv4Enabled;
	bool Ipv6Enabled;

	bool Ipv6StaticMode;
	IP Ipv6StaticAddr, Ipv6StaticMask, Ipv6StaticGw, Ipv6StaticDns;

	volatile bool Ipv6Configuring;
	volatile bool Ipv6GateStop;
	THREAD *Ipv6GateThread;
	UINT Ipv6RsTries;
	UINT64 Ipv6RsNext;

	UCHAR MacAddress[6];
	IP ConfigIp, ConfigMask, ConfigGw, ConfigDns1, ConfigDns2;
	DHCP_CLASSLESS_ROUTE_TABLE ClasslessRoute;

	bool ConfigV6Valid;
	IP ConfigV6Addr, ConfigV6Prefix, ConfigV6Mask, ConfigV6Router, ConfigV6Dns;
	UCHAR ConfigV6RouterMac[6];
	UCHAR ConfigV6PrefixFlags;

	bool HasCachedIPv4;
	IP CachedIp, CachedMask, CachedGw, CachedDns1, CachedDns2, CachedDhcpServer;
	DHCP_CLASSLESS_ROUTE_TABLE CachedRoutes;
	UCHAR CachedMac[6];
	UINT CachedLeaseSec;

	bool HasCachedIPv6;
	IP CachedV6Prefix, CachedV6Mask, CachedV6Router, CachedV6Dns;
	UCHAR CachedV6Mac[6], CachedV6RouterMac[6];
	UCHAR CachedV6PrefixFlags;
	IPC_IPV6_ROUTER_ADVERTISEMENT *SeededRA;

	UINT DhcpLeaseSec;
	IP DhcpServer;
	UINT64 DhcpRenewNext;

	SESSION *Session;
	bool HasSessionRef;
};

// Allocate a PACKET_ADAPTER for macOS utun sessions.
// If caller leaves pa->Param == NULL before NewClientSessionEx(), VLanMacOSPaInit()
// lazily creates an adapter instance owned by the packet adapter and frees it in
// VLanMacOSPaFree(). If caller sets pa->Param to a pre-created VLAN_MACOS *
// (or uses VLanMacOSGetPacketAdapterFor()), VLanMacOSPaInit() binds the session
// and starts the pump thread automatically, and caller remains responsible for
// calling VLanMacOSFree().
PACKET_ADAPTER *VLanMacOSGetPacketAdapter(void);
PACKET_ADAPTER *VLanMacOSGetPacketAdapterFor(VLAN_MACOS *v);

VLAN_MACOS *VLanMacOSNew(void);
VLAN_MACOS *VLanMacOSNewEx(CEDAR *cedar, const UCHAR *mac_address);
void VLanMacOSFree(VLAN_MACOS *v);

// Caller-owned fd assignment (-1 detaches without closing).
void VLanMacOSSetTunFd(VLAN_MACOS *v, int fd);
void VLanMacOSBindSession(VLAN_MACOS *v, SESSION *s);
bool VLanMacOSStart(VLAN_MACOS *v);
bool VLanMacOSWaitForConfig(VLAN_MACOS *v, UINT timeout_ms, VLAN_MACOS_IP_INFO *out_info);
void VLanMacOSAbortDhcp(VLAN_MACOS *v);

void VLanMacOSSetStaticIPv4(VLAN_MACOS *v, IP *ip, IP *mask, IP *gw, IP *dns1, IP *dns2);
void VLanMacOSSetCachedIPv4(VLAN_MACOS *v, IP *ip, IP *mask, IP *gw, IP *dns1, IP *dns2,
	DHCP_CLASSLESS_ROUTE_TABLE *routes, IP *dhcp_server, UINT lease_sec, const UCHAR *mac_address);
void VLanMacOSSetCachedIPv6(VLAN_MACOS *v, IP *prefix, IP *mask, IP *router,
	const UCHAR *router_mac, IP *dns, UCHAR prefix_flags, const UCHAR *mac_address);
void VLanMacOSSetIPv4Enabled(VLAN_MACOS *v, bool enabled);
void VLanMacOSSetIPv6Enabled(VLAN_MACOS *v, bool enabled);
void VLanMacOSSetStaticIPv6(VLAN_MACOS *v, IP *addr, IP *mask, IP *gw, IP *dns);

bool VLanMacOSIsConfigReady(VLAN_MACOS *v);
bool VLanMacOSIsError(VLAN_MACOS *v);
const char *VLanMacOSGetErrorText(VLAN_MACOS *v);
bool VLanMacOSGetIPv4Config(VLAN_MACOS *v, IP *ip, IP *mask, IP *gw, IP *dns1, IP *dns2,
	UINT *lease_sec, IP *dhcp_server);
bool VLanMacOSGetIPv6Config(VLAN_MACOS *v, IP *addr, IP *prefix, IP *mask, IP *router,
	UCHAR *router_mac, IP *dns, UCHAR *prefix_flags);
const UCHAR *VLanMacOSGetMacAddress(VLAN_MACOS *v);

#endif	// UNIX_MACOS

#endif	// VLAN_MACOS_H

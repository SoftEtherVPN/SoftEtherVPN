// SoftEther VPN Source Code - Developer Edition Master Branch
// Cedar Communication Module

// VLanMacOS.c
// Packet adapter for the macOS /dev/utun (L3 TUN) virtual NIC.
// Bridges a caller-owned Darwin utun descriptor (4-byte htonl(AF_INET/AF_INET6)
// family header framing) over an in-process socket/tube pair to SoftEther's
// IPC (L2/L3) engine (ARP, DHCPv4, IPv6 SLAAC/ND/RA).

#ifdef	UNIX_MACOS
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#endif	// UNIX_MACOS

#include "VLanMacOS.h"

#include "Connection.h"

#include "Mayaqua/Mayaqua.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Object.h"
#include "Mayaqua/Str.h"
#include "Mayaqua/Kernel.h"
#include "Mayaqua/Encrypt.h"
#include "Mayaqua/Tick64.h"

#ifdef	UNIX_MACOS

// Prototypes
static void VLanMacOSSetError(VLAN_MACOS *v, const char *msg);
static VLAN_MACOS *VLanMacOSGetParam(SESSION *s);
static bool VLanMacOSShouldStop(VLAN_MACOS *v);
static void VLanMacOSThread(THREAD *thread, void *param);
static UINT VLanMacOSDhcpRenewIntervalSec(VLAN_MACOS *v);
static bool VLanMacOSIPv6CachedUsable(VLAN_MACOS *v);
static bool VLanMacOSIPv6HasAddressGrantingAnswer(VLAN_MACOS *v);
static bool VLanMacOSIPv6NeedsRouterSolicitation(VLAN_MACOS *v);
static void VLanMacOSIPv6InitClientEUI(VLAN_MACOS *v);
static void VLanMacOSIPv6SeedFromCache(VLAN_MACOS *v);
static void VLanMacOSIPv6ReconcileSeed(VLAN_MACOS *v);
static bool VLanMacOSIPv6AutonomousPrefix(const IPC_IPV6_ROUTER_ADVERTISEMENT *ra);
static IPC_IPV6_ROUTER_ADVERTISEMENT *VLanMacOSIPv6AddressEntry(VLAN_MACOS *v);
static void VLanMacOSIPv6SLAAC(VLAN_MACOS *v, IP *prefix, IP *addr);
static void VLanMacOSSnapshotIPv6Config(VLAN_MACOS *v);
static void VLanMacOSFillIpInfoLocked(VLAN_MACOS *v, VLAN_MACOS_IP_INFO *out_info);
static bool VLanMacOSCreatePipe(int fds[2]);
static void VLanMacOSClosePipe(int fds[2]);
static void VLanMacOSWakePipeSignal(int write_fd);
static void VLanMacOSDrainPipe(int read_fd);
static bool VLanMacOSValidateUtunFrame(const UCHAR *buf, UINT len, uint32_t *out_af,
	const UCHAR **out_payload, UINT *out_payload_len);
static bool VLanMacOSForwardUtunFrame(VLAN_MACOS *v, const UCHAR *buf, UINT len);
static int VLanMacOSWriteUtunFrame(int fd, BLOCK *b);

static bool VLanMacOSPaInit(SESSION *s);
static CANCEL *VLanMacOSPaGetCancel(SESSION *s);
static UINT VLanMacOSPaGetNextPacket(SESSION *s, void **data);
static bool VLanMacOSPaPutPacket(SESSION *s, void *data, UINT size);
static void VLanMacOSPaFree(SESSION *s);

static bool VLanMacOSCreatePipe(int fds[2])
{
	int i;

	fds[0] = -1;
	fds[1] = -1;

	if (pipe(fds) != 0)
	{
		fds[0] = -1;
		fds[1] = -1;
		return false;
	}

	for (i = 0; i < 2; i++)
	{
		int flags = fcntl(fds[i], F_GETFL, 0);
		if (flags >= 0)
		{
			fcntl(fds[i], F_SETFL, flags | O_NONBLOCK);
		}
		fcntl(fds[i], F_SETFD, FD_CLOEXEC);
	}

	return true;
}

static void VLanMacOSClosePipe(int fds[2])
{
	int i;

	for (i = 0; i < 2; i++)
	{
		if (fds[i] >= 0)
		{
			close(fds[i]);
			fds[i] = -1;
		}
	}
}

static void VLanMacOSWakePipeSignal(int write_fd)
{
	UCHAR b = 1;

	if (write_fd < 0)
	{
		return;
	}

	while (write(write_fd, &b, 1) < 0 && errno == EINTR)
	{
	}
}

static void VLanMacOSDrainPipe(int read_fd)
{
	UCHAR tmp[64];

	if (read_fd < 0)
	{
		return;
	}

	while (true)
	{
		ssize_t r = read(read_fd, tmp, sizeof(tmp));
		if (r > 0)
		{
			continue;
		}
		if (r < 0 && errno == EINTR)
		{
			continue;
		}
		break;
	}
}

static void VLanMacOSSetError(VLAN_MACOS *v, const char *msg)
{
	if (v == NULL)
	{
		return;
	}

	Lock(v->Lock);
	{
		if (msg != NULL)
		{
			StrCpy(v->ErrorMsg, sizeof(v->ErrorMsg), (char *)msg);
		}
		else
		{
			v->ErrorMsg[0] = '\0';
		}
		v->ErrorOccured = true;
	}
	Unlock(v->Lock);

	Set(v->ConfigEvent);
}

static bool VLanMacOSShouldStop(VLAN_MACOS *v)
{
	bool stop = false;

	if (v == NULL)
	{
		return true;
	}

	Lock(v->Lock);
	{
		if (v->Halt)
		{
			stop = true;
		}
		else if (v->Session != NULL &&
			(v->Session->Halt || v->Session->ForceStopFlag ||
			 v->Session->ClientStatus == CLIENT_STATUS_IDLE))
		{
			stop = true;
		}
	}
	Unlock(v->Lock);

	return stop;
}

static UINT VLanMacOSDhcpRenewIntervalSec(VLAN_MACOS *v)
{
	UINT sec = (v != NULL && v->DhcpLeaseSec > 0) ?
		(v->DhcpLeaseSec / 3) : MACOS_DHCP_RENEW_DEFAULT_SEC;

	return MAX(MACOS_DHCP_RENEW_MIN_SEC, MIN(MACOS_DHCP_RENEW_MAX_SEC, sec));
}

static bool VLanMacOSIPv6CachedUsable(VLAN_MACOS *v)
{
	return (v != NULL && v->HasCachedIPv6 &&
		Cmp(v->MacAddress, v->CachedV6Mac, 6) == 0);
}

static bool VLanMacOSIPv6AutonomousPrefix(const IPC_IPV6_ROUTER_ADVERTISEMENT *ra)
{
	return ra != NULL && (ra->PrefixFlags & ICMPV6_OPTION_PREFIX_FLAG_AUTO) != 0;
}

static bool VLanMacOSIPv6HasAddressGrantingAnswer(VLAN_MACOS *v)
{
	UINT i;

	if (v == NULL || v->Ipc == NULL || v->Ipc->IPv6RouterAdvs == NULL)
	{
		return false;
	}

	for (i = 0; i < LIST_NUM(v->Ipc->IPv6RouterAdvs); i++)
	{
		IPC_IPV6_ROUTER_ADVERTISEMENT *ra = LIST_DATA(v->Ipc->IPv6RouterAdvs, i);

		if (ra != NULL && ra != v->SeededRA && VLanMacOSIPv6AutonomousPrefix(ra))
		{
			return true;
		}
	}

	return false;
}

static bool VLanMacOSIPv6NeedsRouterSolicitation(VLAN_MACOS *v)
{
	if (VLanMacOSIPv6HasAddressGrantingAnswer(v))
	{
		return false;
	}

	if (v == NULL || v->Ipc == NULL)
	{
		return false;
	}

	if (LIST_NUM(v->Ipc->IPv6RouterAdvs) > 0)
	{
		return true;
	}

	return v->Ipv6RsTries < MACOS_IPV6_RS_MAX;
}

static void VLanMacOSIPv6InitClientEUI(VLAN_MACOS *v)
{
	UCHAR eui[8];
	IP link_local;
	char str[MAX_SIZE];

	if (v == NULL || v->Ipc == NULL)
	{
		return;
	}

	GenerateEui64Address6(eui, v->MacAddress);
	Copy(&v->Ipc->IPv6ClientEUI, eui, sizeof(UINT64));

	GenerateEui64LocalAddress(&link_local, v->MacAddress);

	str[0] = 0;
	IPToStr6(str, sizeof(str), &link_local);

	Debug("VLanMacOS: our IPv6 link-local address is %s\n", str);
}

static void VLanMacOSIPv6SLAAC(VLAN_MACOS *v, IP *prefix, IP *addr)
{
	if (v == NULL || prefix == NULL || addr == NULL)
	{
		return;
	}

	CopyIP(addr, prefix);

	addr->address[8] = v->MacAddress[0] ^ 0x02;
	addr->address[9] = v->MacAddress[1];
	addr->address[10] = v->MacAddress[2];
	addr->address[11] = 0xff;
	addr->address[12] = 0xfe;
	addr->address[13] = v->MacAddress[3];
	addr->address[14] = v->MacAddress[4];
	addr->address[15] = v->MacAddress[5];
}

static void VLanMacOSIPv6SeedFromCache(VLAN_MACOS *v)
{
	IPC_IPV6_ROUTER_ADVERTISEMENT *ra;

	if (v == NULL || v->Ipc == NULL || v->Ipc->IPv6RouterAdvs == NULL ||
		LIST_NUM(v->Ipc->IPv6RouterAdvs) > 0 || !VLanMacOSIPv6CachedUsable(v))
	{
		return;
	}

	ra = Malloc(sizeof(IPC_IPV6_ROUTER_ADVERTISEMENT));

	CopyIP(&ra->RoutedPrefix, &v->CachedV6Prefix);
	CopyIP(&ra->RoutedMask, &v->CachedV6Mask);
	CopyIP(&ra->RouterAddress, &v->CachedV6Router);
	Copy(ra->RouterMacAddress, v->CachedV6RouterMac, 6);
	Copy(ra->RouterLinkLayerAddress, v->CachedV6RouterMac, 6);
	ra->PrefixFlags = v->CachedV6PrefixFlags;

	Add(v->Ipc->IPv6RouterAdvs, ra);
	v->SeededRA = ra;
}

static void VLanMacOSIPv6ReconcileSeed(VLAN_MACOS *v)
{
	UINT i;

	if (v == NULL || v->SeededRA == NULL || v->Ipc == NULL || v->Ipc->IPv6RouterAdvs == NULL)
	{
		return;
	}

	for (i = 0; i < LIST_NUM(v->Ipc->IPv6RouterAdvs); i++)
	{
		IPC_IPV6_ROUTER_ADVERTISEMENT *ra = LIST_DATA(v->Ipc->IPv6RouterAdvs, i);

		if (ra != NULL && ra != v->SeededRA && VLanMacOSIPv6AutonomousPrefix(ra))
		{
			Delete(v->Ipc->IPv6RouterAdvs, v->SeededRA);
			Free(v->SeededRA);
			v->SeededRA = NULL;
			return;
		}
	}
}

static IPC_IPV6_ROUTER_ADVERTISEMENT *VLanMacOSIPv6AddressEntry(VLAN_MACOS *v)
{
	UINT i;

	if (v == NULL || v->Ipc == NULL || v->Ipc->IPv6RouterAdvs == NULL)
	{
		return NULL;
	}

	for (i = 0; i < LIST_NUM(v->Ipc->IPv6RouterAdvs); i++)
	{
		IPC_IPV6_ROUTER_ADVERTISEMENT *ra = LIST_DATA(v->Ipc->IPv6RouterAdvs, i);

		if (VLanMacOSIPv6AutonomousPrefix(ra))
		{
			return ra;
		}
	}

	return NULL;
}

// Snapshot the effective IPv6 configuration under v->Lock so caller threads can
// read it safely without racing the pump thread's IPv6RouterAdvs mutations.
static void VLanMacOSSnapshotIPv6Config(VLAN_MACOS *v)
{
	if (v == NULL)
	{
		return;
	}

	if (v->Ipv6Enabled == false)
	{
		Lock(v->Lock);
		v->ConfigV6Valid = false;
		Unlock(v->Lock);
		return;
	}

	if (v->Ipv6StaticMode)
	{
		IP np;
		int i;

		Zero(np.address, 16);
		for (i = 0; i < 16; i++)
		{
			np.address[i] = v->Ipv6StaticAddr.address[i] & v->Ipv6StaticMask.address[i];
		}

		Lock(v->Lock);
		{
			CopyIP(&v->ConfigV6Addr, &v->Ipv6StaticAddr);
			CopyIP(&v->ConfigV6Prefix, &np);
			CopyIP(&v->ConfigV6Mask, &v->Ipv6StaticMask);
			CopyIP(&v->ConfigV6Router, &v->Ipv6StaticGw);
			CopyIP(&v->ConfigV6Dns, &v->Ipv6StaticDns);
			Zero(v->ConfigV6RouterMac, 6);
			v->ConfigV6PrefixFlags = 0;
			v->ConfigV6Valid = true;
		}
		Unlock(v->Lock);
		return;
	}

	if (v->Ipc == NULL || v->Ipc->IPv6RouterAdvs == NULL || LIST_NUM(v->Ipc->IPv6RouterAdvs) == 0)
	{
		return;
	}

	{
		IPC_IPV6_ROUTER_ADVERTISEMENT *ra = LIST_DATA(v->Ipc->IPv6RouterAdvs, 0);
		IPC_IPV6_ROUTER_ADVERTISEMENT *rep = VLanMacOSIPv6AddressEntry(v);
		IP addr;

		if (ra == NULL)
		{
			return;
		}
		if (rep == NULL)
		{
			rep = ra;
		}

		Zero(&addr, sizeof(addr));
		if (VLanMacOSIPv6AutonomousPrefix(rep))
		{
			VLanMacOSIPv6SLAAC(v, &rep->RoutedPrefix, &addr);
		}

		Lock(v->Lock);
		{
			CopyIP(&v->ConfigV6Addr, &addr);
			CopyIP(&v->ConfigV6Prefix, &rep->RoutedPrefix);
			CopyIP(&v->ConfigV6Mask, &rep->RoutedMask);
			CopyIP(&v->ConfigV6Router, &rep->RouterAddress);
			Zero(&v->ConfigV6Dns, sizeof(v->ConfigV6Dns));
			v->ConfigV6PrefixFlags = rep->PrefixFlags;

			if (IsMacUnicast(rep->RouterMacAddress) || IsMacInvalid(rep->RouterLinkLayerAddress))
			{
				Copy(v->ConfigV6RouterMac, rep->RouterMacAddress, 6);
			}
			else
			{
				Copy(v->ConfigV6RouterMac, rep->RouterLinkLayerAddress, 6);
			}

			v->ConfigV6Valid = true;
		}
		Unlock(v->Lock);
	}
}

static VLAN_MACOS *VLanMacOSGetParam(SESSION *s)
{
	if (s == NULL || s->PacketAdapter == NULL)
	{
		return NULL;
	}

	return (VLAN_MACOS *)s->PacketAdapter->Param;
}

static bool VLanMacOSPaInit(SESSION *s)
{
	VLAN_MACOS *v;
	SESSION *old_s = NULL;
	bool old_has_ref = false;
	bool ok = true;

	if (s == NULL || s->PacketAdapter == NULL)
	{
		return false;
	}

	v = (VLAN_MACOS *)s->PacketAdapter->Param;
	if (v == NULL)
	{
		v = VLanMacOSNewEx(s->Cedar, NULL);
		if (v == NULL)
		{
			return false;
		}
		v->OwnedByPa = true;
		s->PacketAdapter->Param = v;
	}

	Lock(v->Lock);
	{
		if (v->Halt)
		{
			ok = false;
		}
		else
		{
			if (v->Session != s)
			{
				old_s = v->Session;
				old_has_ref = v->HasSessionRef;

				v->Session = s;
				if (s->ref != NULL)
				{
					AddRef(s->ref);
					v->HasSessionRef = true;
				}
				else
				{
					v->HasSessionRef = false;
				}
			}

			if (v->Thread == NULL)
			{
				v->Thread = NewThread(VLanMacOSThread, v);
			}
		}
	}
	Unlock(v->Lock);

	if (old_has_ref && old_s != NULL && old_s->ref != NULL)
	{
		ReleaseSession(old_s);
	}

	return ok;
}

static CANCEL *VLanMacOSPaGetCancel(SESSION *s)
{
	VLAN_MACOS *v = VLanMacOSGetParam(s);

	if (v != NULL && v->Cancel != NULL)
	{
		AddRef(v->Cancel->ref);
		return v->Cancel;
	}

	return NewCancel();
}

static UINT VLanMacOSPaGetNextPacket(SESSION *s, void **data)
{
	VLAN_MACOS *v;
	TUBEDATA *d;
	void *buf;
	UINT size;

	if (s == NULL || data == NULL)
	{
		return INFINITE;
	}

	v = VLanMacOSGetParam(s);
	if (v == NULL)
	{
		return INFINITE;
	}

	d = TubeRecvSync(v->TubeFromIpc, MACOS_GETNEXT_TIMEOUT_MS);
	if (d == NULL)
	{
		*data = NULL;
		return 0;
	}

	buf = Malloc(d->DataSize);
	Copy(buf, d->Data, d->DataSize);

	*data = buf;
	size = d->DataSize;

	FreeTubeData(d);

	return size;
}

static bool VLanMacOSPaPutPacket(SESSION *s, void *data, UINT size)
{
	VLAN_MACOS *v;

	if (s == NULL)
	{
		Free(data);
		return false;
	}

	v = VLanMacOSGetParam(s);
	if (v == NULL || data == NULL || size == 0)
	{
		Free(data);
		return true;
	}

	TubeSendEx(v->TubeToIpc, data, size, NULL, false);
	VLanMacOSWakePipeSignal(v->DataPipe[1]);

	Free(data);

	return true;
}

static void VLanMacOSPaFree(SESSION *s)
{
	VLAN_MACOS *v;
	bool owned_by_pa = false;
	SESSION *old_s = NULL;
	bool old_has_ref = false;

	if (s == NULL || s->PacketAdapter == NULL || s->PacketAdapter->Param == NULL)
	{
		return;
	}

	v = (VLAN_MACOS *)s->PacketAdapter->Param;

	Lock(v->Lock);
	{
		owned_by_pa = v->OwnedByPa;
		if (!owned_by_pa)
		{
			if (v->Session == s)
			{
				old_s = v->Session;
				old_has_ref = v->HasSessionRef;
				v->Session = NULL;
				v->HasSessionRef = false;
			}
			v->Halt = true;
		}
	}
	Unlock(v->Lock);

	if (owned_by_pa)
	{
		s->PacketAdapter->Param = NULL;
		VLanMacOSFree(v);
		return;
	}

	VLanMacOSWakePipeSignal(v->WakePipe[1]);
	VLanMacOSWakePipeSignal(v->DataPipe[1]);
	TubeDisconnect(v->DhcpHaltTube);
	TubeDisconnect(v->DhcpHaltPeer);
	Set(v->ConfigEvent);

	if (old_has_ref && old_s != NULL && old_s->ref != NULL)
	{
		ReleaseSession(old_s);
	}
}

// Validate a Darwin utun datagram read from TunFd:
// - Must be at least 5 bytes (4-byte htonl family header + >= 1 byte payload).
// - Must not exceed MACOS_TUN_MAX_FRAME_SIZE (4 + 1500).
// - 4-byte family header must be htonl(AF_INET) or htonl(AF_INET6).
// - IP version nibble must match the family header, and payload length must
//   cover the minimum IPv4 (plus valid IHL) or IPv6 header size.
static bool VLanMacOSValidateUtunFrame(const UCHAR *buf, UINT len, uint32_t *out_af,
	const UCHAR **out_payload, UINT *out_payload_len)
{
	uint32_t af_net = 0;
	uint32_t af;
	const UCHAR *payload;
	UINT payload_len;
	UCHAR ver;

	if (buf == NULL || len < (MACOS_TUN_HEADER_SIZE + 1) || len > MACOS_TUN_MAX_FRAME_SIZE)
	{
		return false;
	}

	memcpy(&af_net, buf, MACOS_TUN_HEADER_SIZE);
	af = ntohl(af_net);

	payload = buf + MACOS_TUN_HEADER_SIZE;
	payload_len = len - MACOS_TUN_HEADER_SIZE;
	ver = (payload[0] >> 4) & 0x0F;

	if (af == AF_INET)
	{
		UINT ihl;

		if (ver != 4 || payload_len < sizeof(IPV4_HEADER))
		{
			return false;
		}

		ihl = (UINT)(payload[0] & 0x0F) * 4;
		if (ihl < sizeof(IPV4_HEADER) || ihl > payload_len)
		{
			return false;
		}
	}
	else if (af == AF_INET6)
	{
		if (ver != 6 || payload_len < sizeof(IPV6_HEADER))
		{
			return false;
		}
	}
	else
	{
		return false;
	}

	if (out_af != NULL)
	{
		*out_af = af;
	}
	if (out_payload != NULL)
	{
		*out_payload = payload;
	}
	if (out_payload_len != NULL)
	{
		*out_payload_len = payload_len;
	}

	return true;
}

static bool VLanMacOSForwardUtunFrame(VLAN_MACOS *v, const UCHAR *buf, UINT len)
{
	uint32_t af = 0;
	const UCHAR *payload = NULL;
	UINT payload_len = 0;

	if (v == NULL || v->Ipc == NULL)
	{
		return false;
	}

	if (!VLanMacOSValidateUtunFrame(buf, len, &af, &payload, &payload_len))
	{
		return false;
	}

	if (af == AF_INET)
	{
		if (!v->Ipv4Enabled)
		{
			return false;
		}
		IPCSendIPv4(v->Ipc, (void *)payload, payload_len);
		return true;
	}

	if (af == AF_INET6)
	{
		if (!v->Ipv6Enabled)
		{
			return false;
		}
		IPCIPv6Send(v->Ipc, (void *)payload, payload_len);
		return true;
	}

	return false;
}

// Write a single L3 packet from IPC to TunFd with Darwin's 4-byte family header.
// Returns:
//   1  on successful write
//   0  if block is malformed or oversized (caller should drop & free it)
//  -2  if write() is temporarily backpressured (EAGAIN / EWOULDBLOCK / wr == 0)
//  -3  if interrupted by signal (EINTR)
//  -4  if datagram exceeded socket/interface MTU (EMSGSIZE; drop single block)
//  -5  if kernel/peer queue is saturated (ENOBUFS; poll() briefly without POLLOUT)
//  -1  if write() failed fatally (caller should detach TunFd)
static int VLanMacOSWriteUtunFrame(int fd, BLOCK *b)
{
	UCHAR frame[MACOS_TUN_MAX_FRAME_SIZE];
	UCHAR ver;
	uint32_t af_net;
	ssize_t wr;
	int err;

	if (fd < 0 || b == NULL || b->Buf == NULL || b->Size == 0 || b->Size > MACOS_TUN_MAX_IP_SIZE)
	{
		return 0;
	}

	ver = (((const UCHAR *)b->Buf)[0] >> 4) & 0x0F;
	if (ver == 4)
	{
		if (b->Size < sizeof(IPV4_HEADER))
		{
			return 0;
		}
		af_net = htonl(AF_INET);
	}
	else if (ver == 6)
	{
		if (b->Size < sizeof(IPV6_HEADER))
		{
			return 0;
		}
		af_net = htonl(AF_INET6);
	}
	else
	{
		return 0;
	}

	Copy(frame, &af_net, MACOS_TUN_HEADER_SIZE);
	Copy(frame + MACOS_TUN_HEADER_SIZE, b->Buf, b->Size);

	wr = write(fd, frame, MACOS_TUN_HEADER_SIZE + b->Size);
	if (wr > 0)
	{
		return 1;
	}
	if (wr == 0)
	{
		return -2;
	}

	err = errno;
	if (err == EAGAIN || err == EWOULDBLOCK)
	{
		return -2;
	}
	if (err == EINTR)
	{
		return -3;
	}
	if (err == EMSGSIZE)
	{
		return -4;
	}
	if (err == ENOBUFS)
	{
		return -5;
	}

	return -1;
}

static void VLanMacOSThread(THREAD *thread, void *param)
{
	VLAN_MACOS *v = (VLAN_MACOS *)param;
	bool has_session = false;
	DHCP_OPTION_LIST *opt;
	bool ret;

	if (v == NULL)
	{
		return;
	}

	Lock(v->Lock);
	has_session = (v->Session != NULL);
	Unlock(v->Lock);

	if (has_session)
	{
		while (true)
		{
			bool connected = false;
			bool stop = false;
			bool halted = false;

			Lock(v->Lock);
			{
				if (v->Halt)
				{
					halted = true;
				}
				else if (v->Session == NULL)
				{
					stop = true;
				}
				else if (v->Session->ConnectSucceed)
				{
					connected = true;
				}
				else if (v->Session->ForceStopFlag ||
					v->Session->ClientStatus == CLIENT_STATUS_IDLE ||
					(v->Session->Halt && !v->Session->RetryFlag))
				{
					stop = true;
				}
			}
			Unlock(v->Lock);

			if (halted)
			{
				VLanMacOSSetError(v, "The connection to the server was lost.");
				return;
			}
			if (stop)
			{
				Set(v->ConfigEvent);
				return;
			}
			if (connected)
			{
				break;
			}

			SleepThread(25);
		}
	}

	if (v->Ipv6Enabled)
	{
		VLanMacOSIPv6InitClientEUI(v);
		IPC_PROTO_SET_STATUS(v->Ipc, IPv6State, IPC_PROTO_STATUS_OPENED);
	}

	if (v->Ipv6Enabled && v->Ipv6StaticMode == false)
	{
		VLanMacOSIPv6SeedFromCache(v);

		Lock(v->Lock);
		if (!v->Halt)
		{
			v->Ipv6Configuring = true;
		}
		Unlock(v->Lock);

		/* Drive initial Router Solicitation strictly on VLanMacOSThread so v->Ipc and
		 * v->Ipc->FlushList are never mutated concurrently while IPCDhcpAllocateIP runs. */
		if (!VLanMacOSShouldStop(v) &&
			(v->Ipv6RsTries < MACOS_IPV6_RS_MAX || VLanMacOSIPv6CachedUsable(v)))
		{
			IPCSendIPv6RouterSoliciation(v->Ipc, false);
			IPCProcessInterrupts(v->Ipc);
			v->Ipv6RsTries++;
			v->Ipv6RsNext = Tick64() + MACOS_IPV6_RS_INTERVAL_MS;
			if (v->Cancel != NULL)
			{
				Cancel(v->Cancel);
			}
		}
	}

	if (v->Ipv4Enabled)
	{
		if (v->StaticMode)
		{
			IPCSetIPv4Parameters(v->Ipc, &v->StaticIp, &v->StaticMask,
				IsZeroIP(&v->StaticGw) ? NULL : &v->StaticGw, NULL);

			Lock(v->Lock);
			{
				Copy(v->ConfigIp.address, v->StaticIp.address, 16);
				Copy(v->ConfigMask.address, v->StaticMask.address, 16);
				Copy(v->ConfigGw.address, v->StaticGw.address, 16);
				Copy(v->ConfigDns1.address, v->StaticDns1.address, 16);
				Copy(v->ConfigDns2.address, v->StaticDns2.address, 16);
			}
			Unlock(v->Lock);

			ret = true;
		}
		else
		{
			opt = ZeroMalloc(sizeof(DHCP_OPTION_LIST));

			if (v->HasCachedIPv4 && Cmp(v->MacAddress, v->CachedMac, 6) == 0)
			{
				opt->ClientAddress = IPToUINT(&v->CachedIp);
				opt->SubnetMask = IPToUINT(&v->CachedMask);
				opt->Gateway = IPToUINT(&v->CachedGw);
				opt->DnsServer = IPToUINT(&v->CachedDns1);
				opt->DnsServer2 = IPToUINT(&v->CachedDns2);
				opt->ServerAddress = IPToUINT(&v->CachedDhcpServer);
				opt->LeaseTime = v->CachedLeaseSec;
				Copy(&opt->ClasslessRoute, &v->CachedRoutes, sizeof(DHCP_CLASSLESS_ROUTE_TABLE));

				ret = true;
			}
			else
			{
				ret = IPCDhcpAllocateIP(v->Ipc, opt, v->DhcpHaltTube);
			}

			if (ret)
			{
				IP ip, mask, gw;

				UINTToIP(&ip, opt->ClientAddress);
				UINTToIP(&mask, opt->SubnetMask);
				UINTToIP(&gw, opt->Gateway);

				IPCSetIPv4Parameters(v->Ipc, &ip, &mask,
					IsZeroIP(&gw) ? NULL : &gw,
					(opt->ClasslessRoute.NumExistingRoutes > 0) ? &opt->ClasslessRoute : NULL);

				Lock(v->Lock);
				{
					Copy(v->ConfigIp.address, ip.address, 16);
					Copy(v->ConfigMask.address, mask.address, 16);
					Copy(v->ConfigGw.address, gw.address, 16);

					if (opt->DnsServer != 0)
					{
						IP dns;
						UINTToIP(&dns, opt->DnsServer);
						Copy(v->ConfigDns1.address, dns.address, 16);
					}
					if (opt->DnsServer2 != 0)
					{
						IP dns;
						UINTToIP(&dns, opt->DnsServer2);
						Copy(v->ConfigDns2.address, dns.address, 16);
					}

					v->ClasslessRoute = opt->ClasslessRoute;
					v->DhcpLeaseSec = opt->LeaseTime;
					UINTToIP(&v->DhcpServer, opt->ServerAddress);
				}
				Unlock(v->Lock);

				v->DhcpRenewNext = IsZeroIP(&v->DhcpServer) ? 0 :
					Tick64() + (UINT64)VLanMacOSDhcpRenewIntervalSec(v) * 1000;
			}

			Free(opt);

			if (!ret)
			{
				if (IsTubeConnected(v->DhcpHaltTube) && !VLanMacOSShouldStop(v))
				{
					VLanMacOSSetError(v, "No DHCP server responded on this hub.");
				}
				else
				{
					Set(v->ConfigEvent);
				}

				return;
			}
		}

		IPC_PROTO_SET_STATUS(v->Ipc, IPv4State, IPC_PROTO_STATUS_OPENED);
	}

	if (v->Ipv6Enabled && v->Ipv6StaticMode == false)
	{
		while (LIST_NUM(v->Ipc->IPv6RouterAdvs) == 0 &&
			v->Ipv6RsTries < MACOS_IPV6_RS_MAX)
		{
			if (VLanMacOSShouldStop(v))
			{
				break;
			}

			IPCProcessL3EventsEx(v->Ipc, Tick64());

			if (LIST_NUM(v->Ipc->IPv6RouterAdvs) == 0 && Tick64() >= v->Ipv6RsNext)
			{
				IPCSendIPv6RouterSoliciation(v->Ipc, false);
				IPCProcessInterrupts(v->Ipc);

				v->Ipv6RsTries++;
				v->Ipv6RsNext = Tick64() + MACOS_IPV6_RS_INTERVAL_MS;

				if (v->Cancel != NULL)
				{
					Cancel(v->Cancel);
				}
			}

			if (LIST_NUM(v->Ipc->IPv6RouterAdvs) != 0)
			{
				break;
			}

			if (IsTubeConnected(v->TubeToIpc) && IsTubeConnected(v->DhcpHaltTube))
			{
				TUBE *wait_tubes[2];
				wait_tubes[0] = v->TubeToIpc;
				wait_tubes[1] = v->DhcpHaltTube;
				WaitForTubes(wait_tubes, 2, 100);
			}
			else
			{
				SleepThread(10);
			}
		}

		IPCProcessL3EventsEx(v->Ipc, Tick64());

		if (VLanMacOSShouldStop(v))
		{
			Lock(v->Lock);
			v->Ipv6Configuring = false;
			Unlock(v->Lock);
			VLanMacOSSetError(v, "The connection to the server was lost.");
			return;
		}

		if (LIST_NUM(v->Ipc->IPv6RouterAdvs) == 0)
		{
			Lock(v->Lock);
			v->Ipv6Configuring = false;
			Unlock(v->Lock);
			VLanMacOSSetError(v, "No IPv6 router advertisement received on this hub.");
			return;
		}
	}

	if (v->Ipv6Enabled)
	{
		VLanMacOSSnapshotIPv6Config(v);
		Lock(v->Lock);
		v->Ipv6Configuring = false;
		Unlock(v->Lock);
	}

	Lock(v->Lock);
	v->ConfigOk = true;
	Unlock(v->Lock);
	Set(v->ConfigEvent);

	// Main L2 <-> L3 utun pump loop
	{
		BLOCK *pending = NULL;
		bool write_blocked = false;
		bool write_wait_pollout = false;
		UINT64 write_retry_after = 0;
		int last_tun_fd = -1;
		UCHAR tun_buf[MACOS_TUN_READ_BUF];
		int tun_pkt = 0;
		int tun_dbytes = 0;

		while (true)
		{
			bool wake_session_tx = false;

			if (VLanMacOSShouldStop(v))
			{
				break;
			}

			VLanMacOSDrainPipe(v->DataPipe[0]);
			IPCProcessL3EventsEx(v->Ipc, Tick64());

			VLanMacOSIPv6ReconcileSeed(v);
			if (v->Ipv6Enabled && !v->Ipv6StaticMode)
			{
				VLanMacOSSnapshotIPv6Config(v);
			}

			if (v->Ipv6Enabled && v->Ipv6StaticMode == false &&
				VLanMacOSIPv6NeedsRouterSolicitation(v) && Tick64() >= v->Ipv6RsNext)
			{
				IPCSendIPv6RouterSoliciation(v->Ipc, false);
				IPCProcessInterrupts(v->Ipc);
				v->Ipv6RsTries++;
				v->Ipv6RsNext = Tick64() + MACOS_IPV6_RS_INTERVAL_MS;
				wake_session_tx = true;
			}

			if (v->DhcpRenewNext != 0 && Tick64() >= v->DhcpRenewNext)
			{
				UINT interval = VLanMacOSDhcpRenewIntervalSec(v);
				IPCDhcpRenewIP(v->Ipc, &v->DhcpServer);
				v->DhcpRenewNext = Tick64() + (UINT64)interval * 1000;
				wake_session_tx = true;
			}

			Lock(v->TunLock);
			{
				int fd = v->TunFd;

				if (fd != last_tun_fd)
				{
					last_tun_fd = fd;
					write_blocked = false;
					write_wait_pollout = false;
					write_retry_after = 0;
				}

				if (fd < 0)
				{
					write_blocked = false;
					write_wait_pollout = false;
					write_retry_after = 0;
					if (pending != NULL)
					{
						FreeBlock(pending);
						pending = NULL;
					}
					tun_pkt = 0;
					tun_dbytes = 0;
					Unlock(v->TunLock);

					if (wake_session_tx && v->Cancel != NULL)
					{
						Cancel(v->Cancel);
					}

					{
						struct pollfd pfds[2];
						pfds[0].fd = v->WakePipe[0];
						pfds[0].events = POLLIN;
						pfds[0].revents = 0;
						pfds[1].fd = v->DataPipe[0];
						pfds[1].events = POLLIN;
						pfds[1].revents = 0;
						poll(pfds, 2, MACOS_GETNEXT_TIMEOUT_MS);
						if (pfds[0].revents & POLLIN)
						{
							SleepThread(1);
						}
					}

					continue;
				}

				{
					UINT64 now = Tick64();
					bool tx_ready_now = !write_blocked ||
						(!write_wait_pollout && now >= write_retry_after);
					bool has_rx = tx_ready_now && ((pending != NULL) ||
						(v->Ipc->IPv4ReceivedQueue->num_item > 0) ||
						(v->Ipv6Enabled && v->Ipc->IPv6ReceivedQueue->num_item > 0));
					int poll_timeout = has_rx ? 0 : MACOS_GETNEXT_TIMEOUT_MS;
					struct pollfd pfds[3];
					int pr;

					if (write_blocked && !write_wait_pollout && write_retry_after > now)
					{
						UINT64 rem = write_retry_after - now;
						if (rem < (UINT64)poll_timeout)
						{
							poll_timeout = (int)rem;
						}
					}

					pfds[0].fd = fd;
					pfds[0].events = (write_blocked && write_wait_pollout) ? (POLLIN | POLLOUT) : POLLIN;
					pfds[0].revents = 0;
					pfds[1].fd = v->WakePipe[0];
					pfds[1].events = POLLIN;
					pfds[1].revents = 0;
					pfds[2].fd = v->DataPipe[0];
					pfds[2].events = POLLIN;
					pfds[2].revents = 0;

					pr = poll(pfds, 3, poll_timeout);
					if (pr > 0 && (pfds[1].revents & POLLIN))
					{
						Unlock(v->TunLock);
						SleepThread(1);
						continue;
					}

					if (pr > 0 && (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) &&
						!(pfds[0].revents & (POLLIN | POLLOUT)))
					{
						v->TunFd = -1;
						last_tun_fd = -1;
						write_blocked = false;
						write_wait_pollout = false;
						write_retry_after = 0;
						FreeBlock(pending);
						pending = NULL;
						Unlock(v->TunLock);
						continue;
					}

					{
						int batch_pkts = 0;
						int zero_reads = 0;

						while (batch_pkts < MACOS_TUN_DRAIN_PKTS)
						{
							ssize_t n = read(fd, tun_buf, sizeof(tun_buf));
							if (n > 0)
							{
								zero_reads = 0;
								if (VLanMacOSForwardUtunFrame(v, tun_buf, (UINT)n))
								{
									wake_session_tx = true;
								}
								batch_pkts++;
								tun_pkt++;
								tun_dbytes += (int)n;
								if (tun_dbytes >= MACOS_TUN_DRAIN_BYTES)
								{
									break;
								}
							}
							else if (n == 0)
							{
								if ((pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) || zero_reads >= 8)
								{
									v->TunFd = -1;
									FreeBlock(pending);
									pending = NULL;
									break;
								}
								zero_reads++;
								batch_pkts++;
							}
							else if (errno == EAGAIN || errno == EWOULDBLOCK)
							{
								break;
							}
							else if (errno == EINTR)
							{
								continue;
							}
							else
							{
								v->TunFd = -1;
								FreeBlock(pending);
								pending = NULL;
								break;
							}
						}

						if (v->TunFd < 0)
						{
							Unlock(v->TunLock);
							continue;
						}
					}

					{
						bool from_pollout = (write_blocked && write_wait_pollout &&
							pr > 0 && (pfds[0].revents & POLLOUT) != 0);
						bool can_write = !write_blocked || from_pollout ||
							(!write_wait_pollout && Tick64() >= write_retry_after);

						if (can_write)
						{
							bool was_write_blocked = write_blocked;
							int tx_batch = 0;

							while (tx_batch < MACOS_TUN_DRAIN_PKTS)
							{
								int wr;

								if (pending == NULL)
								{
									pending = IPCRecvIPv4(v->Ipc);
									if (pending == NULL && v->Ipv6Enabled)
									{
										pending = IPCIPv6Recv(v->Ipc);
									}
									if (pending == NULL)
									{
										write_blocked = false;
										write_wait_pollout = false;
										write_retry_after = 0;
										break;
									}
								}

								wr = VLanMacOSWriteUtunFrame(fd, pending);
								if (wr > 0)
								{
									FreeBlock(pending);
									pending = NULL;
									tx_batch++;
									write_blocked = false;
									write_wait_pollout = false;
									write_retry_after = 0;
								}
								else if (wr == 0 || wr == -4)
								{
									FreeBlock(pending);
									pending = NULL;
									write_blocked = false;
									write_wait_pollout = false;
									write_retry_after = 0;
								}
								else if (wr == -3)
								{
									continue;
								}
								else if (wr == -2 || wr == -5)
								{
									write_blocked = true;
									if (wr == -5 || (tx_batch == 0 && was_write_blocked && from_pollout))
									{
										/* ENOBUFS or level-ready POLLOUT that accepted zero bytes:
										 * yield in poll() without POLLOUT to avoid 100% CPU spinning. */
										write_wait_pollout = false;
										write_retry_after = Tick64() + MACOS_TUN_BACKPRESSURE_MS;
									}
									else
									{
										write_wait_pollout = true;
										write_retry_after = 0;
									}
									break;
								}
								else
								{
									v->TunFd = -1;
									last_tun_fd = -1;
									write_blocked = false;
									write_wait_pollout = false;
									write_retry_after = 0;
									FreeBlock(pending);
									pending = NULL;
									break;
								}
							}
						}
					}
				}
			}
			Unlock(v->TunLock);

			if (tun_pkt >= MACOS_TUN_DRAIN_PKTS || tun_dbytes >= MACOS_TUN_DRAIN_BYTES)
			{
				IPCProcessL3EventsEx(v->Ipc, Tick64());
				tun_pkt = 0;
				tun_dbytes = 0;
			}

			if (wake_session_tx && v->Cancel != NULL)
			{
				Cancel(v->Cancel);
			}

			SleepThread(0);
		}

		FreeBlock(pending);
	}
}

PACKET_ADAPTER *VLanMacOSGetPacketAdapter(void)
{
	return NewPacketAdapter(VLanMacOSPaInit, VLanMacOSPaGetCancel,
		VLanMacOSPaGetNextPacket, VLanMacOSPaPutPacket, VLanMacOSPaFree);
}

PACKET_ADAPTER *VLanMacOSGetPacketAdapterFor(VLAN_MACOS *v)
{
	PACKET_ADAPTER *pa = VLanMacOSGetPacketAdapter();

	if (pa != NULL)
	{
		pa->Param = v;
	}

	return pa;
}

VLAN_MACOS *VLanMacOSNew(void)
{
	return VLanMacOSNewEx(NULL, NULL);
}

VLAN_MACOS *VLanMacOSNewEx(CEDAR *cedar, const UCHAR *mac_address)
{
	VLAN_MACOS *v;
	CEDAR *effective_cedar = cedar;

	v = ZeroMalloc(sizeof(VLAN_MACOS));
	v->TunFd = -1;
	v->WakePipe[0] = v->WakePipe[1] = -1;
	v->DataPipe[0] = v->DataPipe[1] = -1;
	v->Ipv4Enabled = true;
	v->Ipv6Enabled = false;

	if (!VLanMacOSCreatePipe(v->WakePipe) || !VLanMacOSCreatePipe(v->DataPipe))
	{
		VLanMacOSClosePipe(v->WakePipe);
		VLanMacOSClosePipe(v->DataPipe);
		Free(v);
		return NULL;
	}

	if (effective_cedar == NULL)
	{
		v->OwnedCedar = NewCedar(NULL, NULL);
		if (v->OwnedCedar == NULL)
		{
			VLanMacOSClosePipe(v->WakePipe);
			VLanMacOSClosePipe(v->DataPipe);
			Free(v);
			return NULL;
		}
		effective_cedar = v->OwnedCedar;
	}

	v->Lock = NewLock();
	v->TunLock = NewLock();
	v->ConfigEvent = NewEvent();
	v->Cancel = NewCancel();

	if (mac_address != NULL)
	{
		memcpy(v->MacAddress, mac_address, 6);
		v->MacAddress[0] &= 0xFE;
	}
	else
	{
		Rand(v->MacAddress, 6);
		v->MacAddress[0] = (v->MacAddress[0] & 0xFE) | 0x02;
	}

	NewTubePair(&v->TubeFromIpc, &v->TubeToIpc, 0);
	v->Sock = NewInProcSocket(v->TubeFromIpc, v->TubeToIpc);
	v->Ipc = NewIPCBySock(effective_cedar, v->Sock, v->MacAddress);
	if (v->Ipc == NULL)
	{
		ReleaseSock(v->Sock);
		ReleaseTube(v->TubeToIpc);
		ReleaseTube(v->TubeFromIpc);
		ReleaseCancel(v->Cancel);
		ReleaseEvent(v->ConfigEvent);
		DeleteLock(v->TunLock);
		DeleteLock(v->Lock);
		ReleaseCedar(v->OwnedCedar);
		VLanMacOSClosePipe(v->WakePipe);
		VLanMacOSClosePipe(v->DataPipe);
		Free(v);
		return NULL;
	}

	StrCpy(v->Ipc->ClientHostname, sizeof(v->Ipc->ClientHostname), "macos");
	NewTubePair(&v->DhcpHaltTube, &v->DhcpHaltPeer, 0);

	return v;
}

void VLanMacOSAbortDhcp(VLAN_MACOS *v)
{
	if (v == NULL)
	{
		return;
	}

	TubeDisconnect(v->DhcpHaltTube);
	TubeDisconnect(v->DhcpHaltPeer);
	Set(v->ConfigEvent);
}

void VLanMacOSFree(VLAN_MACOS *v)
{
	THREAD *main_th = NULL;
	SESSION *old_s = NULL;
	bool old_has_ref = false;

	if (v == NULL)
	{
		return;
	}

	Lock(v->Lock);
	{
		v->Halt = true;
		main_th = v->Thread;
		v->Thread = NULL;
	}
	Unlock(v->Lock);

	VLanMacOSWakePipeSignal(v->WakePipe[1]);
	VLanMacOSWakePipeSignal(v->DataPipe[1]);
	TubeDisconnect(v->DhcpHaltTube);
	TubeDisconnect(v->DhcpHaltPeer);
	TubeDisconnect(v->TubeFromIpc);
	TubeDisconnect(v->TubeToIpc);
	Set(v->ConfigEvent);
	if (v->Cancel != NULL)
	{
		Cancel(v->Cancel);
	}

	if (main_th != NULL)
	{
		WaitThread(main_th, INFINITE);
		ReleaseThread(main_th);
	}

	Lock(v->Lock);
	{
		old_s = v->Session;
		old_has_ref = v->HasSessionRef;
		v->Session = NULL;
		v->HasSessionRef = false;
	}
	Unlock(v->Lock);

	if (old_has_ref && old_s != NULL && old_s->ref != NULL)
	{
		ReleaseSession(old_s);
	}

	FreeIPC(v->Ipc);
	ReleaseSock(v->Sock);

	ReleaseTube(v->TubeToIpc);
	ReleaseTube(v->TubeFromIpc);
	ReleaseTube(v->DhcpHaltTube);
	ReleaseTube(v->DhcpHaltPeer);

	if (v->OwnedCedar != NULL)
	{
		ReleaseCedar(v->OwnedCedar);
	}
	if (v->Cancel != NULL)
	{
		ReleaseCancel(v->Cancel);
	}

	// TunFd is caller-owned; never close v->TunFd here.
	VLanMacOSClosePipe(v->WakePipe);
	VLanMacOSClosePipe(v->DataPipe);
	ReleaseEvent(v->ConfigEvent);
	DeleteLock(v->TunLock);
	DeleteLock(v->Lock);

	Free(v);
}

void VLanMacOSSetTunFd(VLAN_MACOS *v, int fd)
{
	int normalized_fd = (fd >= 0) ? fd : -1;

	if (v == NULL)
	{
		return;
	}

	if (normalized_fd >= 0)
	{
		int flags = fcntl(normalized_fd, F_GETFL, 0);
		int one = 1;

		if (flags >= 0)
		{
			fcntl(normalized_fd, F_SETFL, flags | O_NONBLOCK);
		}
		setsockopt(normalized_fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
	}

	Lock(v->Lock);
	{
		VLanMacOSWakePipeSignal(v->WakePipe[1]);

		Lock(v->TunLock);
		{
			v->TunFd = normalized_fd;
			VLanMacOSDrainPipe(v->WakePipe[0]);
		}
		Unlock(v->TunLock);
	}
	Unlock(v->Lock);
}

void VLanMacOSBindSession(VLAN_MACOS *v, SESSION *s)
{
	SESSION *old_s = NULL;
	bool old_has_ref = false;

	if (v == NULL)
	{
		return;
	}

	Lock(v->Lock);
	{
		if (v->Session != s)
		{
			old_s = v->Session;
			old_has_ref = v->HasSessionRef;

			v->Session = s;
			if (s != NULL && s->ref != NULL)
			{
				AddRef(s->ref);
				v->HasSessionRef = true;
			}
			else
			{
				v->HasSessionRef = false;
			}
		}
	}
	Unlock(v->Lock);

	if (old_has_ref && old_s != NULL && old_s->ref != NULL)
	{
		ReleaseSession(old_s);
	}
}

bool VLanMacOSStart(VLAN_MACOS *v)
{
	bool started = false;

	if (v == NULL)
	{
		return false;
	}

	Lock(v->Lock);
	{
		if (!v->Halt)
		{
			if (v->Thread == NULL)
			{
				v->Thread = NewThread(VLanMacOSThread, v);
			}
			started = (v->Thread != NULL);
		}
	}
	Unlock(v->Lock);

	return started;
}

static void VLanMacOSFillIpInfoLocked(VLAN_MACOS *v, VLAN_MACOS_IP_INFO *out_info)
{
	if (v == NULL || out_info == NULL)
	{
		return;
	}

	Zero(out_info, sizeof(VLAN_MACOS_IP_INFO));
	Copy(out_info->MacAddress, v->MacAddress, 6);

	if (v->Ipv4Enabled && !IsZeroIP(&v->ConfigIp))
	{
		out_info->HasIpv4 = true;
		CopyIP(&out_info->Ip, &v->ConfigIp);
		CopyIP(&out_info->Mask, &v->ConfigMask);
		CopyIP(&out_info->Gateway, &v->ConfigGw);
		CopyIP(&out_info->Dns1, &v->ConfigDns1);
		CopyIP(&out_info->Dns2, &v->ConfigDns2);
		CopyIP(&out_info->DhcpServer, &v->DhcpServer);
		out_info->DhcpLeaseSec = v->DhcpLeaseSec;
		out_info->ClasslessRoute = v->ClasslessRoute;
	}

	if (v->Ipv6Enabled && v->ConfigV6Valid)
	{
		out_info->HasIpv6 = true;
		CopyIP(&out_info->Ipv6Addr, &v->ConfigV6Addr);
		CopyIP(&out_info->Ipv6Prefix, &v->ConfigV6Prefix);
		CopyIP(&out_info->Ipv6Mask, &v->ConfigV6Mask);
		CopyIP(&out_info->Ipv6Router, &v->ConfigV6Router);
		CopyIP(&out_info->Ipv6Dns, &v->ConfigV6Dns);
		out_info->Ipv6PrefixFlags = v->ConfigV6PrefixFlags;
		Copy(out_info->Ipv6RouterMac, v->ConfigV6RouterMac, 6);
	}
}

bool VLanMacOSWaitForConfig(VLAN_MACOS *v, UINT timeout_ms, VLAN_MACOS_IP_INFO *out_info)
{
	UINT64 deadline = 0;

	if (out_info != NULL)
	{
		Zero(out_info, sizeof(VLAN_MACOS_IP_INFO));
	}

	if (v == NULL)
	{
		return false;
	}

	// Auto-start standalone static/cached configurations if caller didn't call VLanMacOSStart().
	Lock(v->Lock);
	{
		if (v->Thread == NULL && !v->Halt && v->Session == NULL &&
			(v->StaticMode || v->HasCachedIPv4 || v->Ipv6StaticMode))
		{
			v->Thread = NewThread(VLanMacOSThread, v);
		}
	}
	Unlock(v->Lock);

	if (timeout_ms != INFINITE)
	{
		deadline = Tick64() + (UINT64)timeout_ms;
	}

	while (true)
	{
		bool ready = false;
		bool aborted = false;
		UINT slice_ms;

		Lock(v->Lock);
		{
			if (v->ConfigOk)
			{
				VLanMacOSFillIpInfoLocked(v, out_info);
				ready = true;
			}
			else if (v->Halt || v->ErrorOccured || !IsTubeConnected(v->DhcpHaltTube))
			{
				aborted = true;
			}
			else if (v->Session != NULL &&
				(v->Session->ForceStopFlag || v->Session->ClientStatus == CLIENT_STATUS_IDLE ||
				 (v->Session->Halt && !v->Session->RetryFlag)))
			{
				aborted = true;
			}
		}
		Unlock(v->Lock);

		if (ready)
		{
			Set(v->ConfigEvent);
			return true;
		}
		if (aborted)
		{
			Set(v->ConfigEvent);
			return false;
		}
		if (timeout_ms == 0)
		{
			return false;
		}

		if (timeout_ms != INFINITE)
		{
			UINT64 now = Tick64();
			if (now >= deadline)
			{
				return false;
			}
			slice_ms = (UINT)MIN((UINT64)50, deadline - now);
		}
		else
		{
			slice_ms = 50;
		}

		Wait(v->ConfigEvent, slice_ms);
	}
}

void VLanMacOSSetStaticIPv4(VLAN_MACOS *v, IP *ip, IP *mask, IP *gw, IP *dns1, IP *dns2)
{
	if (v == NULL || ip == NULL || mask == NULL)
	{
		return;
	}

	Lock(v->Lock);
	{
		v->StaticMode = true;
		Copy(v->StaticIp.address, ip->address, 16);
		Copy(v->StaticMask.address, mask->address, 16);

		if (gw != NULL)
		{
			Copy(v->StaticGw.address, gw->address, 16);
		}
		if (dns1 != NULL)
		{
			Copy(v->StaticDns1.address, dns1->address, 16);
		}
		if (dns2 != NULL)
		{
			Copy(v->StaticDns2.address, dns2->address, 16);
		}
	}
	Unlock(v->Lock);
}

void VLanMacOSSetCachedIPv4(VLAN_MACOS *v, IP *ip, IP *mask, IP *gw, IP *dns1, IP *dns2,
	DHCP_CLASSLESS_ROUTE_TABLE *routes, IP *dhcp_server, UINT lease_sec, const UCHAR *mac_address)
{
	IP empty;

	if (v == NULL || ip == NULL || mask == NULL || mac_address == NULL ||
		IsZeroIP(ip) || IsZeroIP(mask))
	{
		return;
	}

	Zero(&empty, sizeof(IP));

	Lock(v->Lock);
	{
		v->HasCachedIPv4 = true;
		Copy(v->CachedIp.address, ip->address, 16);
		Copy(v->CachedMask.address, mask->address, 16);
		Copy(v->CachedGw.address, (gw != NULL) ? gw->address : empty.address, 16);
		Copy(v->CachedDns1.address, (dns1 != NULL) ? dns1->address : empty.address, 16);
		Copy(v->CachedDns2.address, (dns2 != NULL) ? dns2->address : empty.address, 16);
		Copy(v->CachedDhcpServer.address,
			(dhcp_server != NULL) ? dhcp_server->address : empty.address, 16);

		if (routes != NULL)
		{
			v->CachedRoutes = *routes;
		}
		v->CachedLeaseSec = lease_sec;
		memcpy(v->CachedMac, mac_address, 6);
	}
	Unlock(v->Lock);
}

void VLanMacOSSetCachedIPv6(VLAN_MACOS *v, IP *prefix, IP *mask, IP *router,
	const UCHAR *router_mac, IP *dns, UCHAR prefix_flags, const UCHAR *mac_address)
{
	IP empty;
	UCHAR no_mac[6];

	if (v == NULL || prefix == NULL || mask == NULL || mac_address == NULL ||
		IsZeroIP(prefix) || IsZeroIP(mask))
	{
		return;
	}

	Zero(&empty, sizeof(IP));
	Zero(no_mac, sizeof(no_mac));

	Lock(v->Lock);
	{
		v->HasCachedIPv6 = true;
		Copy(v->CachedV6Prefix.address, prefix->address, 16);
		Copy(v->CachedV6Mask.address, mask->address, 16);
		Copy(v->CachedV6Router.address, (router != NULL) ? router->address : empty.address, 16);
		Copy(v->CachedV6Dns.address, (dns != NULL) ? dns->address : empty.address, 16);
		v->CachedV6PrefixFlags = prefix_flags;

		if (router_mac != NULL)
		{
			memcpy(v->CachedV6RouterMac, router_mac, 6);
		}
		else
		{
			Copy(v->CachedV6RouterMac, no_mac, 6);
		}

		memcpy(v->CachedV6Mac, mac_address, 6);
	}
	Unlock(v->Lock);
}

void VLanMacOSSetIPv4Enabled(VLAN_MACOS *v, bool enabled)
{
	if (v == NULL)
	{
		return;
	}

	Lock(v->Lock);
	v->Ipv4Enabled = enabled;
	Unlock(v->Lock);
}

void VLanMacOSSetIPv6Enabled(VLAN_MACOS *v, bool enabled)
{
	if (v == NULL)
	{
		return;
	}

	Lock(v->Lock);
	v->Ipv6Enabled = enabled;
	Unlock(v->Lock);
}

void VLanMacOSSetStaticIPv6(VLAN_MACOS *v, IP *addr, IP *mask, IP *gw, IP *dns)
{
	if (v == NULL || addr == NULL || mask == NULL)
	{
		return;
	}

	Lock(v->Lock);
	{
		v->Ipv6StaticMode = true;
		Copy(v->Ipv6StaticAddr.address, addr->address, 16);
		Copy(v->Ipv6StaticMask.address, mask->address, 16);

		if (gw != NULL)
		{
			Copy(v->Ipv6StaticGw.address, gw->address, 16);
		}
		if (dns != NULL)
		{
			Copy(v->Ipv6StaticDns.address, dns->address, 16);
		}
	}
	Unlock(v->Lock);
}

bool VLanMacOSIsConfigReady(VLAN_MACOS *v)
{
	bool ready = false;

	if (v == NULL)
	{
		return false;
	}

	Lock(v->Lock);
	ready = v->ConfigOk;
	Unlock(v->Lock);

	return ready;
}

bool VLanMacOSIsError(VLAN_MACOS *v)
{
	bool err = false;

	if (v == NULL)
	{
		return false;
	}

	Lock(v->Lock);
	err = v->ErrorOccured;
	Unlock(v->Lock);

	return err;
}

const char *VLanMacOSGetErrorText(VLAN_MACOS *v)
{
	const char *msg = NULL;

	if (v == NULL)
	{
		return NULL;
	}

	Lock(v->Lock);
	if (v->ErrorMsg[0] != '\0')
	{
		msg = v->ErrorMsg;
	}
	Unlock(v->Lock);

	return msg;
}

bool VLanMacOSGetIPv4Config(VLAN_MACOS *v, IP *ip, IP *mask, IP *gw, IP *dns1, IP *dns2,
	UINT *lease_sec, IP *dhcp_server)
{
	bool ok = false;

	if (v == NULL)
	{
		return false;
	}

	Lock(v->Lock);
	{
		if (v->Ipv4Enabled && !IsZeroIP(&v->ConfigIp))
		{
			if (ip != NULL)
			{
				Copy(ip->address, v->ConfigIp.address, 16);
			}
			if (mask != NULL)
			{
				Copy(mask->address, v->ConfigMask.address, 16);
			}
			if (gw != NULL)
			{
				Copy(gw->address, v->ConfigGw.address, 16);
			}
			if (dns1 != NULL)
			{
				Copy(dns1->address, v->ConfigDns1.address, 16);
			}
			if (dns2 != NULL)
			{
				Copy(dns2->address, v->ConfigDns2.address, 16);
			}
			if (lease_sec != NULL)
			{
				*lease_sec = v->DhcpLeaseSec;
			}
			if (dhcp_server != NULL)
			{
				Copy(dhcp_server->address, v->DhcpServer.address, 16);
			}
			ok = true;
		}
	}
	Unlock(v->Lock);

	return ok;
}

bool VLanMacOSGetIPv6Config(VLAN_MACOS *v, IP *addr, IP *prefix, IP *mask, IP *router,
	UCHAR *router_mac, IP *dns, UCHAR *prefix_flags)
{
	bool ok = false;

	if (v == NULL)
	{
		return false;
	}

	Lock(v->Lock);
	{
		if (v->Ipv6Enabled && v->ConfigV6Valid)
		{
			if (addr != NULL)
			{
				CopyIP(addr, &v->ConfigV6Addr);
			}
			if (prefix != NULL)
			{
				CopyIP(prefix, &v->ConfigV6Prefix);
			}
			if (mask != NULL)
			{
				CopyIP(mask, &v->ConfigV6Mask);
			}
			if (router != NULL)
			{
				CopyIP(router, &v->ConfigV6Router);
			}
			if (router_mac != NULL)
			{
				Copy(router_mac, v->ConfigV6RouterMac, 6);
			}
			if (dns != NULL)
			{
				CopyIP(dns, &v->ConfigV6Dns);
			}
			if (prefix_flags != NULL)
			{
				*prefix_flags = v->ConfigV6PrefixFlags;
			}
			ok = true;
		}
	}
	Unlock(v->Lock);

	return ok;
}

const UCHAR *VLanMacOSGetMacAddress(VLAN_MACOS *v)
{
	if (v == NULL)
	{
		return NULL;
	}

	return v->MacAddress;
}

#endif	// UNIX_MACOS

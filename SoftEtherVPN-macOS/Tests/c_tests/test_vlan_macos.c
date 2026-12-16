#include "Mayaqua/Mayaqua.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Object.h"
#include "Mayaqua/Str.h"
#include "Mayaqua/TcpIp.h"
#include "Mayaqua/Tick64.h"
#include "Cedar/Cedar.h"
#include "Cedar/VLanMacOS.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#define TEST_ASSERT(cond)                                                     \
	do {                                                                      \
		if (!(cond)) {                                                        \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
			abort();                                                          \
		}                                                                     \
	} while (0)

static void BuildIpv4UdpPacket(UCHAR *out, UINT out_cap, UINT *out_len,
	uint32_t src_ip_be, uint32_t dst_ip_be, USHORT src_port, USHORT dst_port,
	const void *payload, UINT payload_len)
{
	UINT udp_len = sizeof(UDP_HEADER) + payload_len;
	UINT total_len = sizeof(IPV4_HEADER) + udp_len;
	TEST_ASSERT(out_cap >= total_len);

	memset(out, 0, total_len);
	IPV4_HEADER *ip = (IPV4_HEADER *)out;
	IPV4_SET_VERSION(ip, 4);
	IPV4_SET_HEADER_LEN(ip, 5);
	ip->TotalLength = Endian16((USHORT)total_len);
	ip->Identification = Endian16(0x1234);
	ip->TimeToLive = 64;
	ip->Protocol = IP_PROTO_UDP;
	ip->SrcIP = src_ip_be;
	ip->DstIP = dst_ip_be;
	ip->Checksum = IpChecksum(ip, sizeof(IPV4_HEADER));

	UDP_HEADER *udp = (UDP_HEADER *)(out + sizeof(IPV4_HEADER));
	udp->SrcPort = Endian16(src_port);
	udp->DstPort = Endian16(dst_port);
	udp->PacketLength = Endian16((USHORT)udp_len);
	if (payload_len > 0 && payload != NULL)
	{
		memcpy(out + sizeof(IPV4_HEADER) + sizeof(UDP_HEADER), payload, payload_len);
	}
	udp->Checksum = CalcChecksumForIPv4(src_ip_be, dst_ip_be, IP_PROTO_UDP, udp, udp_len, 0);

	*out_len = total_len;
}

static void BuildIpv6UdpPacket(UCHAR *out, UINT out_cap, UINT *out_len,
	const IPV6_ADDR *src_addr, const IPV6_ADDR *dst_addr,
	USHORT src_port, USHORT dst_port, const void *payload, UINT payload_len)
{
	UINT udp_len = sizeof(UDP_HEADER) + payload_len;
	UINT total_len = sizeof(IPV6_HEADER) + udp_len;
	TEST_ASSERT(out_cap >= total_len);

	memset(out, 0, total_len);
	IPV6_HEADER *ip6 = (IPV6_HEADER *)out;
	IPV6_SET_VERSION(ip6, 6);
	ip6->PayloadLength = Endian16((USHORT)udp_len);
	ip6->NextHeader = IP_PROTO_UDP;
	ip6->HopLimit = 64;
	memcpy(&ip6->SrcAddress, src_addr, sizeof(IPV6_ADDR));
	memcpy(&ip6->DestAddress, dst_addr, sizeof(IPV6_ADDR));

	UDP_HEADER *udp = (UDP_HEADER *)(out + sizeof(IPV6_HEADER));
	udp->SrcPort = Endian16(src_port);
	udp->DstPort = Endian16(dst_port);
	udp->PacketLength = Endian16((USHORT)udp_len);
	if (payload_len > 0 && payload != NULL)
	{
		memcpy(out + sizeof(IPV6_HEADER) + sizeof(UDP_HEADER), payload, payload_len);
	}
	udp->Checksum = CalcChecksumForIPv6(
		(IPV6_ADDR *)src_addr, (IPV6_ADDR *)dst_addr, IP_PROTO_UDP, udp, udp_len, 0);

	*out_len = total_len;
}

static void WrapEthernetFrame(UCHAR *eth_out, UINT eth_cap, UINT *eth_len,
	const UCHAR *dst_mac, const UCHAR *src_mac, USHORT ethertype,
	const void *l3_payload, UINT l3_len)
{
	TEST_ASSERT(eth_cap >= 14 + l3_len);
	memcpy(eth_out + 0, dst_mac, 6);
	memcpy(eth_out + 6, src_mac, 6);
	WRITE_USHORT(eth_out + 12, ethertype);
	memcpy(eth_out + 14, l3_payload, l3_len);
	*eth_len = 14 + l3_len;
}

static bool WaitAndRecvDgram(int fd, void *buf, size_t cap, int timeout_ms, ssize_t *out_n)
{
	struct pollfd pfd;
	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;

	int pr = poll(&pfd, 1, timeout_ms);
	if (pr <= 0 || !(pfd.revents & POLLIN))
	{
		return false;
	}

	ssize_t n = recv(fd, buf, cap, 0);
	if (n < 0)
	{
		return false;
	}
	*out_n = n;
	return true;
}

static UINT WaitPaNextPacket(PACKET_ADAPTER *pa, SESSION *s, void **out_data, UINT timeout_ms)
{
	UINT64 deadline = Tick64() + timeout_ms;
	while (Tick64() < deadline)
	{
		void *pkt = NULL;
		UINT sz = pa->GetNextPacket(s, &pkt);
		if (sz == INFINITE)
		{
			return INFINITE;
		}
		if (sz > 0 && pkt != NULL)
		{
			*out_data = pkt;
			return sz;
		}
		SleepThread(5);
	}
	return 0;
}

static void TestNullSafetyAndLifecycle(void)
{
	VLanMacOSFree(NULL);
	VLanMacOSSetTunFd(NULL, -1);
	VLanMacOSAbortDhcp(NULL);
	TEST_ASSERT(VLanMacOSWaitForConfig(NULL, 0, NULL) == false);
	TEST_ASSERT(VLanMacOSIsConfigReady(NULL) == false);
	TEST_ASSERT(VLanMacOSIsError(NULL) == false);
	TEST_ASSERT(VLanMacOSGetErrorText(NULL) == NULL);
	TEST_ASSERT(VLanMacOSGetMacAddress(NULL) == NULL);

	VLAN_MACOS *v = VLanMacOSNew();
	TEST_ASSERT(v != NULL);

	const UCHAR *mac = VLanMacOSGetMacAddress(v);
	TEST_ASSERT(mac != NULL);
	TEST_ASSERT((mac[0] & 0x01) == 0);
	TEST_ASSERT((mac[0] & 0x02) != 0);

	VLanMacOSSetTunFd(v, -1);
	VLanMacOSFree(v);

	printf("TestNullSafetyAndLifecycle: PASS\n");
}

static void TestIpv4UtunFramingAndMalformedDrops(void)
{
	int sv[2] = {-1, -1};
	TEST_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);

	VLAN_MACOS *v = VLanMacOSNew();
	TEST_ASSERT(v != NULL);

	IP client_ip, mask, gw, dns1, dns2;
	SetIP(&client_ip, 10, 8, 0, 2);
	SetIP(&mask, 255, 255, 255, 0);
	SetIP(&gw, 10, 8, 0, 1);
	SetIP(&dns1, 1, 1, 1, 1);
	SetIP(&dns2, 8, 8, 8, 8);
	VLanMacOSSetStaticIPv4(v, &client_ip, &mask, &gw, &dns1, &dns2);
	VLanMacOSSetTunFd(v, sv[0]);

	PACKET_ADAPTER *pa = VLanMacOSGetPacketAdapter();
	TEST_ASSERT(pa != NULL);
	pa->Param = v;

	SESSION mock_session;
	Zero(&mock_session, sizeof(mock_session));
	mock_session.PacketAdapter = pa;
	mock_session.ConnectSucceed = true;

	TEST_ASSERT(pa->Init(&mock_session) == true);
	CANCEL *cancel = pa->GetCancel(&mock_session);
	TEST_ASSERT(cancel != NULL);
	ReleaseCancel(cancel);

	VLAN_MACOS_IP_INFO info;
	memset(&info, 0xAA, sizeof(info));
	TEST_ASSERT(VLanMacOSWaitForConfig(v, 3000, &info) == true);
	TEST_ASSERT(info.HasIpv4 == true);
	TEST_ASSERT(CmpIpAddr(&info.Ip, &client_ip) == 0);
	TEST_ASSERT(CmpIpAddr(&info.Mask, &mask) == 0);
	TEST_ASSERT(CmpIpAddr(&info.Gateway, &gw) == 0);
	TEST_ASSERT(CmpIpAddr(&info.Dns1, &dns1) == 0);
	TEST_ASSERT(CmpIpAddr(&info.Dns2, &dns2) == 0);

	const UCHAR *client_mac = VLanMacOSGetMacAddress(v);
	UCHAR gw_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01};

	/* 1. Hub (TubeToIpc via PaPutPacket) -> utun (sv[1]): prepends htonl(AF_INET) */
	UCHAR rx_ip[256];
	UINT rx_ip_len = 0;
	const char rx_msg[] = "hello-macos-rx";
	BuildIpv4UdpPacket(rx_ip, sizeof(rx_ip), &rx_ip_len,
		IPToUINT(&gw), IPToUINT(&client_ip), 5353, 5354, rx_msg, sizeof(rx_msg) - 1);

	UCHAR eth_in[512];
	UINT eth_in_len = 0;
	WrapEthernetFrame(eth_in, sizeof(eth_in), &eth_in_len,
		client_mac, gw_mac, MAC_PROTO_IPV4, rx_ip, rx_ip_len);

	TEST_ASSERT(pa->PutPacket(&mock_session, Clone(eth_in, eth_in_len), eth_in_len) == true);
	TEST_ASSERT(pa->PutPacket(&mock_session, NULL, 0) == true);

	UCHAR utun_rx[2048];
	ssize_t n_rx = 0;
	TEST_ASSERT(WaitAndRecvDgram(sv[1], utun_rx, sizeof(utun_rx), 2000, &n_rx) == true);
	TEST_ASSERT(n_rx == (ssize_t)(4 + rx_ip_len));

	uint32_t af_rx_net = 0;
	memcpy(&af_rx_net, utun_rx, 4);
	TEST_ASSERT(ntohl(af_rx_net) == AF_INET);
	TEST_ASSERT(memcmp(utun_rx + 4, rx_ip, rx_ip_len) == 0);

	/* 2. Malformed utun frames (< 5 bytes, header-only == 4, unknown family, nibble mismatch,
	 *    short IPv4, bad IHL, oversized > 1504) must be dropped without crashing or forwarding. */
	{
		UCHAR empty_pkt[1] = {0};
		TEST_ASSERT(send(sv[1], empty_pkt, 0, 0) == 0);

		UCHAR short_3[3] = {0x00, 0x00, 0x00};
		TEST_ASSERT(send(sv[1], short_3, sizeof(short_3), 0) == 3);

		uint32_t hdr_only = htonl(AF_INET);
		TEST_ASSERT(send(sv[1], &hdr_only, 4, 0) == 4);

		UCHAR bad_af[4 + 28];
		uint32_t unknown_af = htonl(0x7F7F0001U);
		memcpy(bad_af, &unknown_af, 4);
		memcpy(bad_af + 4, rx_ip, 28);
		TEST_ASSERT(send(sv[1], bad_af, sizeof(bad_af), 0) == (ssize_t)sizeof(bad_af));

		UCHAR mismatch_v4_hdr_v6_ver[4 + 40];
		memset(mismatch_v4_hdr_v6_ver, 0, sizeof(mismatch_v4_hdr_v6_ver));
		uint32_t af4 = htonl(AF_INET);
		memcpy(mismatch_v4_hdr_v6_ver, &af4, 4);
		mismatch_v4_hdr_v6_ver[4] = 0x60;
		TEST_ASSERT(send(sv[1], mismatch_v4_hdr_v6_ver, sizeof(mismatch_v4_hdr_v6_ver), 0) ==
			(ssize_t)sizeof(mismatch_v4_hdr_v6_ver));

		UCHAR mismatch_v6_hdr_v4_ver[4 + 40];
		memset(mismatch_v6_hdr_v4_ver, 0, sizeof(mismatch_v6_hdr_v4_ver));
		uint32_t af6 = htonl(AF_INET6);
		memcpy(mismatch_v6_hdr_v4_ver, &af6, 4);
		mismatch_v6_hdr_v4_ver[4] = 0x45;
		TEST_ASSERT(send(sv[1], mismatch_v6_hdr_v4_ver, sizeof(mismatch_v6_hdr_v4_ver), 0) ==
			(ssize_t)sizeof(mismatch_v6_hdr_v4_ver));

		UCHAR short_v4[4 + 19];
		memset(short_v4, 0, sizeof(short_v4));
		memcpy(short_v4, &af4, 4);
		short_v4[4] = 0x45;
		TEST_ASSERT(send(sv[1], short_v4, sizeof(short_v4), 0) == (ssize_t)sizeof(short_v4));

		UCHAR bad_ihl[4 + 24];
		memset(bad_ihl, 0, sizeof(bad_ihl));
		memcpy(bad_ihl, &af4, 4);
		bad_ihl[4] = 0x44; /* version=4, IHL=4 (<5) */
		TEST_ASSERT(send(sv[1], bad_ihl, sizeof(bad_ihl), 0) == (ssize_t)sizeof(bad_ihl));

		UCHAR oversized[4 + 1501];
		memset(oversized, 0, sizeof(oversized));
		memcpy(oversized, &af4, 4);
		oversized[4] = 0x45;
		TEST_ASSERT(send(sv[1], oversized, sizeof(oversized), 0) == (ssize_t)sizeof(oversized));

		UCHAR oversized_maxbuf[MACOS_TUN_READ_BUF];
		memset(oversized_maxbuf, 0, sizeof(oversized_maxbuf));
		memcpy(oversized_maxbuf, &af4, 4);
		oversized_maxbuf[4] = 0x45;
		TEST_ASSERT(send(sv[1], oversized_maxbuf, sizeof(oversized_maxbuf), 0) ==
			(ssize_t)sizeof(oversized_maxbuf));
	}

	/* 3. Valid utun (sv[1]) -> IPC (TubeFromIpc via PaGetNextPacket): strips 4-byte AF_INET */
	IP remote_ip;
	SetIP(&remote_ip, 93, 184, 216, 34);

	UCHAR tx_ip[256];
	UINT tx_ip_len = 0;
	const char tx_msg[] = "hello-macos-tx";
	BuildIpv4UdpPacket(tx_ip, sizeof(tx_ip), &tx_ip_len,
		IPToUINT(&client_ip), IPToUINT(&remote_ip), 40000, 443, tx_msg, sizeof(tx_msg) - 1);

	UCHAR utun_tx[512];
	uint32_t af4_net = htonl(AF_INET);
	memcpy(utun_tx, &af4_net, 4);
	memcpy(utun_tx + 4, tx_ip, tx_ip_len);
	TEST_ASSERT(send(sv[1], utun_tx, 4 + tx_ip_len, 0) == (ssize_t)(4 + tx_ip_len));

	void *pkt_out = NULL;
	UINT pkt_out_len = WaitPaNextPacket(pa, &mock_session, &pkt_out, 2000);
	TEST_ASSERT(pkt_out_len != INFINITE);
	TEST_ASSERT(pkt_out_len == 14 + tx_ip_len);
	TEST_ASSERT(memcmp((UCHAR *)pkt_out + 0, gw_mac, 6) == 0);
	TEST_ASSERT(memcmp((UCHAR *)pkt_out + 6, client_mac, 6) == 0);
	TEST_ASSERT(READ_USHORT((UCHAR *)pkt_out + 12) == MAC_PROTO_IPV4);
	TEST_ASSERT(memcmp((UCHAR *)pkt_out + 14, tx_ip, tx_ip_len) == 0);
	Free(pkt_out);

	/* Ensure no spurious frames followed from the malformed batch */
	SleepThread(40);
	void *extra = NULL;
	TEST_ASSERT(pa->GetNextPacket(&mock_session, &extra) == 0);

	mock_session.Halt = true;
	pa->Free(&mock_session);
	FreePacketAdapter(pa);

	VLanMacOSSetTunFd(v, -1);
	close(sv[0]);
	close(sv[1]);
	VLanMacOSFree(v);

	printf("TestIpv4UtunFramingAndMalformedDrops: PASS\n");
}

static void TestIpv6UtunFraming(void)
{
	int sv[2] = {-1, -1};
	TEST_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);

	VLAN_MACOS *v = VLanMacOSNew();
	TEST_ASSERT(v != NULL);

	IP v6_client, v6_mask, v6_gw;
	TEST_ASSERT(StrToIP6(&v6_client, "fd00::2"));
	TEST_ASSERT(StrToIP6(&v6_mask, "ffff:ffff:ffff:ffff::"));
	TEST_ASSERT(StrToIP6(&v6_gw, "fe80::1"));

	VLanMacOSSetIPv4Enabled(v, false);
	VLanMacOSSetIPv6Enabled(v, true);
	VLanMacOSSetStaticIPv6(v, &v6_client, &v6_mask, &v6_gw, NULL);
	VLanMacOSSetTunFd(v, sv[0]);
	TEST_ASSERT(VLanMacOSStart(v) == true);

	VLAN_MACOS_IP_INFO info;
	TEST_ASSERT(VLanMacOSWaitForConfig(v, 3000, &info) == true);
	TEST_ASSERT(info.HasIpv6 == true);
	TEST_ASSERT(CmpIpAddr(&info.Ipv6Addr, &v6_client) == 0);

	const UCHAR *client_mac = VLanMacOSGetMacAddress(v);
	UCHAR gw_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};

	/* Hub -> utun (IPv6): prepends htonl(AF_INET6) */
	IPV6_ADDR src6, dst6;
	IPToIPv6Addr(&src6, &v6_gw);
	IPToIPv6Addr(&dst6, &v6_client);

	UCHAR rx_ip6[256];
	UINT rx_ip6_len = 0;
	const char rx_msg[] = "v6-rx";
	BuildIpv6UdpPacket(rx_ip6, sizeof(rx_ip6), &rx_ip6_len,
		&src6, &dst6, 5000, 5001, rx_msg, sizeof(rx_msg) - 1);

	UCHAR eth_in[512];
	UINT eth_in_len = 0;
	WrapEthernetFrame(eth_in, sizeof(eth_in), &eth_in_len,
		client_mac, gw_mac, MAC_PROTO_IPV6, rx_ip6, rx_ip6_len);

	TEST_ASSERT(TubeSend(v->TubeToIpc, eth_in, eth_in_len, NULL) == true);

	UCHAR utun_rx[2048];
	ssize_t n_rx = 0;
	TEST_ASSERT(WaitAndRecvDgram(sv[1], utun_rx, sizeof(utun_rx), 2000, &n_rx) == true);
	TEST_ASSERT(n_rx == (ssize_t)(4 + rx_ip6_len));

	uint32_t af6_net = 0;
	memcpy(&af6_net, utun_rx, 4);
	TEST_ASSERT(ntohl(af6_net) == AF_INET6);
	TEST_ASSERT(memcmp(utun_rx + 4, rx_ip6, rx_ip6_len) == 0);

	/* Malformed < 40-byte IPv6 dropped safely */
	UCHAR short_v6[4 + 39];
	memset(short_v6, 0, sizeof(short_v6));
	uint32_t af6 = htonl(AF_INET6);
	memcpy(short_v6, &af6, 4);
	short_v6[4] = 0x60;
	TEST_ASSERT(send(sv[1], short_v6, sizeof(short_v6), 0) == (ssize_t)sizeof(short_v6));

	/* utun -> IPC (IPv6 multicast ff02::1): strips 4-byte AF_INET6 */
	IP mcast_ip;
	TEST_ASSERT(StrToIP6(&mcast_ip, "ff02::1"));
	IPV6_ADDR mcast6;
	IPToIPv6Addr(&mcast6, &mcast_ip);

	UCHAR tx_ip6[256];
	UINT tx_ip6_len = 0;
	const char tx_msg[] = "v6-tx";
	BuildIpv6UdpPacket(tx_ip6, sizeof(tx_ip6), &tx_ip6_len,
		&dst6, &mcast6, 6000, 6001, tx_msg, sizeof(tx_msg) - 1);

	UCHAR utun_tx[512];
	memcpy(utun_tx, &af6, 4);
	memcpy(utun_tx + 4, tx_ip6, tx_ip6_len);
	TEST_ASSERT(send(sv[1], utun_tx, 4 + tx_ip6_len, 0) == (ssize_t)(4 + tx_ip6_len));

	TUBEDATA *td = TubeRecvSync(v->TubeFromIpc, 2000);
	TEST_ASSERT(td != NULL);
	TEST_ASSERT(td->DataSize == 14 + tx_ip6_len);
	TEST_ASSERT(((UCHAR *)td->Data)[0] == 0x33 && ((UCHAR *)td->Data)[1] == 0x33);
	TEST_ASSERT(memcmp((UCHAR *)td->Data + 6, client_mac, 6) == 0);
	TEST_ASSERT(READ_USHORT((UCHAR *)td->Data + 12) == MAC_PROTO_IPV6);
	TEST_ASSERT(memcmp((UCHAR *)td->Data + 14, tx_ip6, tx_ip6_len) == 0);
	FreeTubeData(td);

	VLanMacOSFree(v);
	close(sv[0]);
	close(sv[1]);

	printf("TestIpv6UtunFraming: PASS\n");
}

typedef struct MOCK_DHCP_CTX
{
	VLAN_MACOS *v;
	volatile bool stop;
	UCHAR server_mac[6];
	IP offered_ip;
	IP subnet_mask;
	IP gateway_ip;
	IP dns1_ip;
	IP server_ip;
	bool answer_ipv6_ra;
	IPV6_ADDR ipv6_prefix;
	UCHAR ipv6_prefix_len;
	IPV6_ADDR ipv6_router_ll;
	volatile UINT dhcp_discover_count;
	volatile UINT dhcp_request_count;
	volatile UINT ipv6_rs_count;
} MOCK_DHCP_CTX;

static void SendMockRouterAdvertisement(MOCK_DHCP_CTX *ctx, const UCHAR *client_mac)
{
	ICMPV6_ROUTER_ADVERTISEMENT_HEADER ra_hdr;
	Zero(&ra_hdr, sizeof(ra_hdr));
	ra_hdr.CurHopLimit = 64;
	ra_hdr.Flags = 0;
	ra_hdr.Lifetime = Endian16(1800);

	ICMPV6_OPTION_LINK_LAYER link_opt;
	Zero(&link_opt, sizeof(link_opt));
	memcpy(link_opt.Address, ctx->server_mac, 6);

	ICMPV6_OPTION_PREFIX prefix_opt;
	Zero(&prefix_opt, sizeof(prefix_opt));
	prefix_opt.SubnetLength = (ctx->ipv6_prefix_len > 0) ? ctx->ipv6_prefix_len : 64;
	prefix_opt.Flags = ICMPV6_OPTION_PREFIX_FLAG_ONLINK | ICMPV6_OPTION_PREFIX_FLAG_AUTO;
	prefix_opt.ValidLifetime = Endian32(86400);
	prefix_opt.PreferredLifetime = Endian32(14400);
	memcpy(&prefix_opt.Prefix, &ctx->ipv6_prefix, sizeof(IPV6_ADDR));

	ICMPV6_OPTION_LIST opt_list;
	Zero(&opt_list, sizeof(opt_list));
	opt_list.SourceLinkLayer = &link_opt;
	opt_list.Prefix[0] = &prefix_opt;

	BUF *opt_buf = BuildICMPv6Options(&opt_list);
	TEST_ASSERT(opt_buf != NULL);

	BUF *ra_body = NewBuf();
	WriteBuf(ra_body, &ra_hdr, sizeof(ra_hdr));
	WriteBufBuf(ra_body, opt_buf);
	FreeBuf(opt_buf);

	IPV6_ADDR dst_all_nodes;
	Zero(&dst_all_nodes, sizeof(dst_all_nodes));
	dst_all_nodes.Value[0] = 0xff;
	dst_all_nodes.Value[1] = 0x02;
	dst_all_nodes.Value[15] = 0x01;

	BUF *ip6_pkt = BuildICMPv6(&ctx->ipv6_router_ll, &dst_all_nodes, 255,
		ICMPV6_TYPE_ROUTER_ADVERTISEMENT, 0, ra_body->Buf, ra_body->Size, 0);
	FreeBuf(ra_body);
	TEST_ASSERT(ip6_pkt != NULL);

	UINT eth_len = 14 + ip6_pkt->Size;
	UCHAR *eth = ZeroMalloc(eth_len);
	memcpy(eth + 0, client_mac, 6);
	memcpy(eth + 6, ctx->server_mac, 6);
	WRITE_USHORT(eth + 12, MAC_PROTO_IPV6);
	Copy(eth + 14, ip6_pkt->Buf, ip6_pkt->Size);

	TubeSendEx(ctx->v->TubeToIpc, eth, eth_len, NULL, false);

	Free(eth);
	FreeBuf(ip6_pkt);
}

static void SendMockDhcpReply(MOCK_DHCP_CTX *ctx, UINT tran_id, UCHAR opcode, const UCHAR *client_mac)
{
	LIST *opts = NewListFast(NULL);
	Add(opts, NewDhcpOption(DHCP_ID_MESSAGE_TYPE, &opcode, 1));

	UINT server_u = IPToUINT(&ctx->server_ip);
	UINT mask_u = IPToUINT(&ctx->subnet_mask);
	UINT gw_u = IPToUINT(&ctx->gateway_ip);
	UINT dns_u = IPToUINT(&ctx->dns1_ip);
	UINT lease_be = Endian32(3600);

	Add(opts, NewDhcpOption(DHCP_ID_SERVER_ADDRESS, &server_u, 4));
	Add(opts, NewDhcpOption(DHCP_ID_SUBNET_MASK, &mask_u, 4));
	Add(opts, NewDhcpOption(DHCP_ID_GATEWAY_ADDR, &gw_u, 4));
	Add(opts, NewDhcpOption(DHCP_ID_DNS_ADDR, &dns_u, 4));
	Add(opts, NewDhcpOption(DHCP_ID_LEASE_TIME, &lease_be, 4));

	BUF *opt_buf = BuildDhcpOptionsBuf(opts);
	FreeDhcpOptions(opts);

	DHCPV4_HEADER dhcp;
	Zero(&dhcp, sizeof(dhcp));
	dhcp.OpCode = 2;
	dhcp.HardwareType = ARP_HARDWARE_TYPE_ETHERNET;
	dhcp.HardwareAddressSize = 6;
	dhcp.TransactionId = Endian32(tran_id);
	dhcp.YourIP = IPToUINT(&ctx->offered_ip);
	dhcp.ServerIP = server_u;
	memcpy(dhcp.ClientMacAddress, client_mac, 6);

	UINT blank_size = 128 + 64;
	UINT magic = Endian32(DHCP_MAGIC_COOKIE);
	UINT dhcp_payload_len = sizeof(dhcp) + blank_size + sizeof(UINT) + opt_buf->Size;
	UINT udp_len = sizeof(UDP_HEADER) + dhcp_payload_len;
	UINT ph_size = sizeof(UDPV4_PSEUDO_HEADER) + dhcp_payload_len;

	UDPV4_PSEUDO_HEADER *ph = ZeroMalloc(ph_size);
	ph->SrcIP = server_u;
	ph->DstIP = Endian32(0xffffffffU);
	ph->Protocol = IP_PROTO_UDP;
	ph->PacketLength1 = Endian16((USHORT)udp_len);
	ph->SrcPort = Endian16(NAT_DHCP_SERVER_PORT);
	ph->DstPort = Endian16(NAT_DHCP_CLIENT_PORT);
	ph->PacketLength2 = Endian16((USHORT)udp_len);

	UCHAR *l7 = ((UCHAR *)ph) + sizeof(UDPV4_PSEUDO_HEADER);
	Copy(l7, &dhcp, sizeof(dhcp));
	Copy(l7 + sizeof(dhcp) + blank_size, &magic, sizeof(UINT));
	Copy(l7 + sizeof(dhcp) + blank_size + sizeof(UINT), opt_buf->Buf, opt_buf->Size);

	UDP_HEADER *udp = (UDP_HEADER *)(((UCHAR *)ph) + 12);
	USHORT csum = IpChecksum(ph, ph_size);
	udp->Checksum = (csum == 0) ? 0xffff : csum;

	IPV4_HEADER ip;
	Zero(&ip, sizeof(ip));
	IPV4_SET_VERSION(&ip, 4);
	IPV4_SET_HEADER_LEN(&ip, 5);
	ip.TotalLength = Endian16((USHORT)(sizeof(IPV4_HEADER) + udp_len));
	ip.Identification = Rand16();
	ip.TimeToLive = 64;
	ip.Protocol = IP_PROTO_UDP;
	ip.SrcIP = server_u;
	ip.DstIP = Endian32(0xffffffffU);
	ip.Checksum = IpChecksum(&ip, sizeof(IPV4_HEADER));

	UINT eth_len = 14 + sizeof(IPV4_HEADER) + udp_len;
	UCHAR *eth = ZeroMalloc(eth_len);
	memcpy(eth + 0, client_mac, 6);
	memcpy(eth + 6, ctx->server_mac, 6);
	WRITE_USHORT(eth + 12, MAC_PROTO_IPV4);
	Copy(eth + 14, &ip, sizeof(IPV4_HEADER));
	Copy(eth + 14 + sizeof(IPV4_HEADER), udp, udp_len);

	TubeSendEx(ctx->v->TubeToIpc, eth, eth_len, NULL, false);

	Free(eth);
	Free(ph);
	FreeBuf(opt_buf);
}

static void *MockDhcpResponderThread(void *arg)
{
	MOCK_DHCP_CTX *ctx = (MOCK_DHCP_CTX *)arg;
	while (!ctx->stop)
	{
		TUBEDATA *td = TubeRecvSync(ctx->v->TubeFromIpc, 25);
		if (td == NULL)
		{
			continue;
		}
		PKT *pkt = ParsePacket((UCHAR *)td->Data, td->DataSize);
		if (pkt != NULL)
		{
			DHCPV4_DATA *d = ParseDHCPv4Data(pkt);
			if (d != NULL)
			{
				UINT xid = Endian32(d->Header->TransactionId);
				if (d->OpCode == DHCP_DISCOVER)
				{
					__atomic_add_fetch(&ctx->dhcp_discover_count, 1, __ATOMIC_RELAXED);
					SendMockDhcpReply(ctx, xid, DHCP_OFFER, d->Header->ClientMacAddress);
				}
				else if (d->OpCode == DHCP_REQUEST)
				{
					__atomic_add_fetch(&ctx->dhcp_request_count, 1, __ATOMIC_RELAXED);
					SendMockDhcpReply(ctx, xid, DHCP_ACK, d->Header->ClientMacAddress);
				}
				FreeDHCPv4Data(d);
			}
			else if (ctx->answer_ipv6_ra &&
				pkt->TypeL3 == L3_IPV6 &&
				pkt->TypeL4 == L4_ICMPV6 &&
				pkt->ICMPv6HeaderPacketInfo.Type == ICMPV6_TYPE_ROUTER_SOLICIATION)
			{
				__atomic_add_fetch(&ctx->ipv6_rs_count, 1, __ATOMIC_RELAXED);
				SendMockRouterAdvertisement(ctx, pkt->MacAddressSrc);
			}
			FreePacket(pkt);
		}
		FreeTubeData(td);
	}
	return NULL;
}

static void TestDhcpWaitForConfigAndTimeoutAndTunSwap(void)
{
	/* 1. Timeout + AbortDhcp without hang */
	{
		VLAN_MACOS *v = VLanMacOSNew();
		TEST_ASSERT(v != NULL);
		TEST_ASSERT(VLanMacOSStart(v) == true);

		VLAN_MACOS_IP_INFO info;
		memset(&info, 0xFF, sizeof(info));
		TEST_ASSERT(VLanMacOSWaitForConfig(v, 80, &info) == false);
		TEST_ASSERT(info.HasIpv4 == false);

		VLanMacOSAbortDhcp(v);
		VLanMacOSFree(v);
	}

	/* 2. Full DHCP DISCOVER/OFFER/REQUEST/ACK -> WaitForConfig -> SetTunFd swap -> Free */
	{
		VLAN_MACOS *v = VLanMacOSNew();
		TEST_ASSERT(v != NULL);

		MOCK_DHCP_CTX ctx;
		Zero(&ctx, sizeof(ctx));
		ctx.v = v;
		ctx.server_mac[0] = 0x02;
		ctx.server_mac[1] = 0xDE;
		ctx.server_mac[2] = 0xAD;
		ctx.server_mac[3] = 0xBE;
		ctx.server_mac[4] = 0xEF;
		ctx.server_mac[5] = 0x01;
		SetIP(&ctx.offered_ip, 192, 168, 30, 10);
		SetIP(&ctx.subnet_mask, 255, 255, 255, 0);
		SetIP(&ctx.gateway_ip, 192, 168, 30, 1);
		SetIP(&ctx.dns1_ip, 192, 168, 30, 1);
		SetIP(&ctx.server_ip, 192, 168, 30, 1);

		pthread_t th;
		TEST_ASSERT(pthread_create(&th, NULL, MockDhcpResponderThread, &ctx) == 0);
		TEST_ASSERT(VLanMacOSStart(v) == true);

		VLAN_MACOS_IP_INFO info;
		Zero(&info, sizeof(info));
		TEST_ASSERT(VLanMacOSWaitForConfig(v, 5000, &info) == true);
		TEST_ASSERT(info.HasIpv4 == true);
		TEST_ASSERT(CmpIpAddr(&info.Ip, &ctx.offered_ip) == 0);
		TEST_ASSERT(CmpIpAddr(&info.Mask, &ctx.subnet_mask) == 0);
		TEST_ASSERT(CmpIpAddr(&info.Gateway, &ctx.gateway_ip) == 0);
		TEST_ASSERT(CmpIpAddr(&info.Dns1, &ctx.dns1_ip) == 0);
		TEST_ASSERT(info.DhcpLeaseSec == 3600);

		/* Attach utun socketpair after config, then cleanly detach (-1) and close caller fds */
		int sv[2] = {-1, -1};
		TEST_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
		VLanMacOSSetTunFd(v, sv[0]);
		SleepThread(20);
		VLanMacOSSetTunFd(v, -1);
		TEST_ASSERT(close(sv[0]) == 0);
		TEST_ASSERT(close(sv[1]) == 0);

		ctx.stop = true;
		pthread_join(th, NULL);
		VLanMacOSFree(v);
	}

	/* 3. PacketAdapter auto-creates OwnedByPa instance when pa->Param == NULL */
	{
		CEDAR *cedar = NewCedar(NULL, NULL);
		TEST_ASSERT(cedar != NULL);
		PACKET_ADAPTER *pa = VLanMacOSGetPacketAdapter();
		TEST_ASSERT(pa != NULL);
		TEST_ASSERT(pa->Param == NULL);

		SESSION s;
		Zero(&s, sizeof(s));
		s.Cedar = cedar;
		s.PacketAdapter = pa;
		s.ConnectSucceed = true;

		TEST_ASSERT(pa->Init(&s) == true);
		TEST_ASSERT(pa->Param != NULL);

		s.Halt = true;
		pa->Free(&s);
		TEST_ASSERT(pa->Param == NULL);
		FreePacketAdapter(pa);
		ReleaseCedar(cedar);
	}

	printf("TestDhcpWaitForConfigAndTimeoutAndTunSwap: PASS\n");
}

static void TestDualStackDhcpAndIpv6RaStartup(void)
{
	for (UINT iter = 0; iter < 3; iter++)
	{
		VLAN_MACOS *v = VLanMacOSNew();
		TEST_ASSERT(v != NULL);
		VLanMacOSSetIPv4Enabled(v, true);
		VLanMacOSSetIPv6Enabled(v, true);

		MOCK_DHCP_CTX ctx;
		Zero(&ctx, sizeof(ctx));
		ctx.v = v;
		ctx.server_mac[0] = 0x02;
		ctx.server_mac[1] = 0xDE;
		ctx.server_mac[2] = 0xAD;
		ctx.server_mac[3] = 0xBE;
		ctx.server_mac[4] = 0xEF;
		ctx.server_mac[5] = 0x02;
		SetIP(&ctx.offered_ip, 192, 168, 40, 20);
		SetIP(&ctx.subnet_mask, 255, 255, 255, 0);
		SetIP(&ctx.gateway_ip, 192, 168, 40, 1);
		SetIP(&ctx.dns1_ip, 192, 168, 40, 1);
		SetIP(&ctx.server_ip, 192, 168, 40, 1);

		ctx.answer_ipv6_ra = true;
		ctx.ipv6_prefix_len = 64;
		/* 2001:db8:1::/64 */
		ctx.ipv6_prefix.Value[0] = 0x20;
		ctx.ipv6_prefix.Value[1] = 0x01;
		ctx.ipv6_prefix.Value[2] = 0x0d;
		ctx.ipv6_prefix.Value[3] = 0xb8;
		ctx.ipv6_prefix.Value[4] = 0x00;
		ctx.ipv6_prefix.Value[5] = 0x01;
		/* fe80::1 */
		ctx.ipv6_router_ll.Value[0] = 0xfe;
		ctx.ipv6_router_ll.Value[1] = 0x80;
		ctx.ipv6_router_ll.Value[15] = 0x01;

		pthread_t th;
		TEST_ASSERT(pthread_create(&th, NULL, MockDhcpResponderThread, &ctx) == 0);
		TEST_ASSERT(VLanMacOSStart(v) == true);

		VLAN_MACOS_IP_INFO info;
		Zero(&info, sizeof(info));
		TEST_ASSERT(VLanMacOSWaitForConfig(v, 5000, &info) == true);

		TEST_ASSERT(info.HasIpv4 == true);
		TEST_ASSERT(CmpIpAddr(&info.Ip, &ctx.offered_ip) == 0);
		TEST_ASSERT(CmpIpAddr(&info.Mask, &ctx.subnet_mask) == 0);
		TEST_ASSERT(CmpIpAddr(&info.Gateway, &ctx.gateway_ip) == 0);
		TEST_ASSERT(CmpIpAddr(&info.Dns1, &ctx.dns1_ip) == 0);

		TEST_ASSERT(info.HasIpv6 == true);
		TEST_ASSERT(IsIP6(&info.Ipv6Addr));
		TEST_ASSERT(memcmp(info.Ipv6Addr.address, ctx.ipv6_prefix.Value, 8) == 0);
		const UCHAR *mac = VLanMacOSGetMacAddress(v);
		TEST_ASSERT(mac != NULL);
		TEST_ASSERT(info.Ipv6Addr.address[8] == (UCHAR)(mac[0] ^ 0x02));
		TEST_ASSERT(info.Ipv6Addr.address[9] == mac[1]);
		TEST_ASSERT(info.Ipv6Addr.address[10] == mac[2]);
		TEST_ASSERT(info.Ipv6Addr.address[11] == 0xff);
		TEST_ASSERT(info.Ipv6Addr.address[12] == 0xfe);
		TEST_ASSERT(info.Ipv6Addr.address[13] == mac[3]);
		TEST_ASSERT(info.Ipv6Addr.address[14] == mac[4]);
		TEST_ASSERT(info.Ipv6Addr.address[15] == mac[5]);

		IP expected_router;
		IPv6AddrToIP(&expected_router, &ctx.ipv6_router_ll);
		TEST_ASSERT(CmpIpAddr(&info.Ipv6Router, &expected_router) == 0);
		TEST_ASSERT(ctx.dhcp_discover_count >= 1);
		TEST_ASSERT(ctx.dhcp_request_count >= 1);
		TEST_ASSERT(ctx.ipv6_rs_count >= 1);

		ctx.stop = true;
		pthread_join(th, NULL);
		VLanMacOSFree(v);
	}

	printf("TestDualStackDhcpAndIpv6RaStartup: PASS\n");
}

static UINT64 RusageTotalCpuMicros(const struct rusage *ru)
{
	return ((UINT64)ru->ru_utime.tv_sec * 1000000ULL + (UINT64)ru->ru_utime.tv_usec) +
		((UINT64)ru->ru_stime.tv_sec * 1000000ULL + (UINT64)ru->ru_stime.tv_usec);
}

static void TestTunFdWriteBackpressureNonSpinning(void)
{
	VLAN_MACOS *v = VLanMacOSNew();
	TEST_ASSERT(v != NULL);

	IP ip, mask, gw, dns1;
	SetIP(&ip, 10, 77, 0, 2);
	SetIP(&mask, 255, 255, 255, 0);
	SetIP(&gw, 10, 77, 0, 1);
	SetIP(&dns1, 1, 1, 1, 1);
	VLanMacOSSetStaticIPv4(v, &ip, &mask, &gw, &dns1, NULL);

	VLAN_MACOS_IP_INFO info;
	TEST_ASSERT(VLanMacOSWaitForConfig(v, 3000, &info) == true);

	int sv[2] = {-1, -1};
	TEST_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);

	/* Constrain socket buffers so a burst triggers write backpressure quickly. */
	int small_buf = 4096;
	TEST_ASSERT(setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof(small_buf)) == 0);
	TEST_ASSERT(setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf)) == 0);

	VLanMacOSSetTunFd(v, sv[0]);

	const UINT total_pkts = 32;
	UCHAR src_mac[6] = {0x02, 0xCA, 0xFE, 0xBA, 0xBE, 0x77};
	const UCHAR *dst_mac = VLanMacOSGetMacAddress(v);
	TEST_ASSERT(dst_mac != NULL);

	UCHAR payload[1372];
	memset(payload, 0xA5, sizeof(payload));

	for (UINT i = 0; i < total_pkts; i++)
	{
		uint32_t seq_be = htonl((uint32_t)i);
		memcpy(payload, &seq_be, sizeof(seq_be));

		UCHAR l3_buf[1500];
		UINT l3_len = 0;
		BuildIpv4UdpPacket(l3_buf, sizeof(l3_buf), &l3_len,
			IPToUINT(&gw), IPToUINT(&ip), 5000, 6000, payload, sizeof(payload));
		TEST_ASSERT(l3_len == 1400);

		UCHAR eth_buf[1600];
		UINT eth_len = 0;
		WrapEthernetFrame(eth_buf, sizeof(eth_buf), &eth_len,
			dst_mac, src_mac, MAC_PROTO_IPV4, l3_buf, l3_len);

		TubeSendEx(v->TubeToIpc, eth_buf, eth_len, NULL, false);
	}
	/* Wake pump thread by writing 1 byte to DataPipe[1] (simulating PaPutPacket signal). */
	ssize_t sig_wr = write(v->DataPipe[1], "x", 1);
	TEST_ASSERT(sig_wr == 1 || (sig_wr < 0 && errno == EAGAIN));

	/* Allow initial packets to saturate sv[1]'s RCVBUF and hit TunFd backpressure. */
	SleepThread(40);

	struct pollfd check_peer = { .fd = sv[1], .events = POLLIN, .revents = 0 };
	TEST_ASSERT(poll(&check_peer, 1, 0) == 1 && (check_peer.revents & POLLIN));

	/* Measure CPU utilization over 250ms while backpressured: must yield in poll(), not spin. */
	struct rusage ru_before, ru_after;
	TEST_ASSERT(getrusage(RUSAGE_SELF, &ru_before) == 0);
	UINT64 wall_start = Tick64();
	SleepThread(250);
	UINT64 wall_elapsed = Tick64() - wall_start;
	TEST_ASSERT(getrusage(RUSAGE_SELF, &ru_after) == 0);

	UINT64 cpu_us = RusageTotalCpuMicros(&ru_after) - RusageTotalCpuMicros(&ru_before);
	TEST_ASSERT(wall_elapsed >= 200);
	TEST_ASSERT(cpu_us < 80000);

	/* Drain sv[1] and verify all 32 packets arrive in order with intact 4-byte utun headers. */
	UINT received = 0;
	UINT64 drain_deadline = Tick64() + 3000;
	while (received < total_pkts && Tick64() < drain_deadline)
	{
		struct pollfd pfd = { .fd = sv[1], .events = POLLIN, .revents = 0 };
		int pr = poll(&pfd, 1, 100);
		if (pr > 0 && (pfd.revents & POLLIN))
		{
			UCHAR rx[1600];
			ssize_t rn = recv(sv[1], rx, sizeof(rx), MSG_DONTWAIT);
			TEST_ASSERT(rn == (ssize_t)(4 + 1400));

			uint32_t af_hdr = 0;
			memcpy(&af_hdr, rx, 4);
			TEST_ASSERT(af_hdr == htonl(AF_INET));

			IPV4_HEADER *iph = (IPV4_HEADER *)(rx + 4);
			TEST_ASSERT(IPV4_GET_VERSION(iph) == 4);
			TEST_ASSERT(iph->Protocol == IP_PROTO_UDP);

			uint32_t seq_be = 0;
			memcpy(&seq_be, rx + 4 + sizeof(IPV4_HEADER) + sizeof(UDP_HEADER), sizeof(seq_be));
			TEST_ASSERT(ntohl(seq_be) == received);
			received++;
		}
	}
	TEST_ASSERT(received == total_pkts);

	VLanMacOSSetTunFd(v, -1);
	TEST_ASSERT(close(sv[0]) == 0);
	TEST_ASSERT(close(sv[1]) == 0);
	VLanMacOSFree(v);

	printf("TestTunFdWriteBackpressureNonSpinning: PASS (cpu_us=%llu over %llu ms)\n",
		(unsigned long long)cpu_us, (unsigned long long)wall_elapsed);
}

int main(int argc, char **argv)
{
	MayaquaMinimalMode();
	InitMayaqua(false, false, argc, argv);
	InitCedar();

	TestNullSafetyAndLifecycle();
	TestIpv4UtunFramingAndMalformedDrops();
	TestIpv6UtunFraming();
	TestDhcpWaitForConfigAndTimeoutAndTunSwap();
	TestDualStackDhcpAndIpv6RaStartup();
	TestTunFdWriteBackpressureNonSpinning();

	FreeCedar();
	FreeMayaqua();
	printf("test_vlan_macos: ALL PASSED\n");
	return 0;
}

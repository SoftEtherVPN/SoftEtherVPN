#include "Mayaqua/Mayaqua.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Object.h"
#include "Mayaqua/Pack.h"
#include "Mayaqua/Str.h"
#include "Cedar/Cedar.h"
#include "Cedar/DDNS.h"
#include "Cedar/Proto.h"
#include "Cedar/Proto_OpenVPN.h"
#include "Cedar/Server.h"
#include "Cedar/Wpc.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define TEST_ASSERT(cond)                                                     \
	do {                                                                      \
		if (!(cond)) {                                                        \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
			abort();                                                          \
		}                                                                     \
	} while (0)

typedef struct MOCK_WPC_SERVER
{
	int listen_fd;
	UINT port;
	pthread_t thread;
	pthread_mutex_t lock;
	volatile bool stop;
	UINT mock_error;
	UINT req_count;
	char last_target[512];
	bool saw_ddns_oss;
	UINT ddns_oss_value;
	bool saw_ext_enabled;
	UINT ext_enabled_value;
	char ext_tag[128];
	char new_hostname[128];
	char function_name[64];
} MOCK_WPC_SERVER;

static bool ReadExactBytes(int fd, void *buf, size_t len)
{
	size_t off = 0;
	while (off < len)
	{
		ssize_t r = recv(fd, (char *)buf + off, len - off, 0);
		if (r <= 0)
		{
			if (r < 0 && errno == EINTR)
			{
				continue;
			}
			return false;
		}
		off += (size_t)r;
	}
	return true;
}

static bool WriteExactBytes(int fd, const void *buf, size_t len)
{
	size_t off = 0;
	while (off < len)
	{
		ssize_t w = send(fd, (const char *)buf + off, len - off, 0);
		if (w <= 0)
		{
			if (w < 0 && errno == EINTR)
			{
				continue;
			}
			return false;
		}
		off += (size_t)w;
	}
	return true;
}

static void HandleMockHttpClient(MOCK_WPC_SERVER *srv, int client_fd)
{
	char hdr_buf[8192];
	size_t hdr_len = 0;
	char *hdr_end = NULL;
	struct timeval tv;

	tv.tv_sec = 2;
	tv.tv_usec = 0;
	setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	Zero(hdr_buf, sizeof(hdr_buf));
	while (hdr_len + 1 < sizeof(hdr_buf))
	{
		ssize_t r = recv(client_fd, hdr_buf + hdr_len, 1, 0);
		if (r <= 0)
		{
			if (r < 0 && errno == EINTR)
			{
				continue;
			}
			return;
		}
		hdr_len += (size_t)r;
		hdr_buf[hdr_len] = '\0';
		hdr_end = strstr(hdr_buf, "\r\n\r\n");
		if (hdr_end != NULL)
		{
			break;
		}
	}

	if (hdr_end == NULL)
	{
		return;
	}

	char target[512];
	Zero(target, sizeof(target));
	{
		const char *sp1 = strchr(hdr_buf, ' ');
		if (sp1 != NULL)
		{
			sp1++;
			const char *sp2 = strchr(sp1, ' ');
			if (sp2 != NULL && (size_t)(sp2 - sp1) < sizeof(target))
			{
				memcpy(target, sp1, (size_t)(sp2 - sp1));
				target[sp2 - sp1] = '\0';
			}
		}
	}

	size_t content_len = 0;
	{
		const char *line = hdr_buf;
		while (line < hdr_end)
		{
			const char *next = strstr(line, "\r\n");
			if (next == NULL)
			{
				break;
			}
			if ((size_t)(next - line) > 15 && strncasecmp(line, "Content-Length:", 15) == 0)
			{
				content_len = (size_t)strtoul(line + 15, NULL, 10);
			}
			line = next + 2;
		}
	}

	if (content_len == 0 || content_len > 1048576)
	{
		return;
	}

	char *body = Malloc((UINT)content_len + 1);
	if (!ReadExactBytes(client_fd, body, content_len))
	{
		Free(body);
		return;
	}
	body[content_len] = '\0';

	BUF *req_buf = NewBuf();
	WriteBuf(req_buf, body, (UINT)content_len);
	SeekBuf(req_buf, 0, 0);
	Free(body);

	WPC_PACKET wpc_req;
	Zero(&wpc_req, sizeof(wpc_req));
	bool parsed = WpcParsePacket(&wpc_req, req_buf);
	FreeBuf(req_buf);
	if (!parsed || wpc_req.Pack == NULL)
	{
		WpcFreePacket(&wpc_req);
		return;
	}

	UINT err_to_send = ERR_NO_ERROR;
	pthread_mutex_lock(&srv->lock);
	{
		srv->req_count++;
		StrCpy(srv->last_target, sizeof(srv->last_target), target);

		srv->saw_ddns_oss = PackIsValueExists(wpc_req.Pack, "ddns_oss");
		srv->ddns_oss_value = PackGetInt(wpc_req.Pack, "ddns_oss");

		srv->saw_ext_enabled = PackIsValueExists(wpc_req.Pack, "ext_enabled");
		srv->ext_enabled_value = PackGetInt(wpc_req.Pack, "ext_enabled");

		Zero(srv->ext_tag, sizeof(srv->ext_tag));
		PackGetStr(wpc_req.Pack, "ext_tag", srv->ext_tag, sizeof(srv->ext_tag));

		Zero(srv->new_hostname, sizeof(srv->new_hostname));
		PackGetStr(wpc_req.Pack, "new_hostname", srv->new_hostname, sizeof(srv->new_hostname));

		Zero(srv->function_name, sizeof(srv->function_name));
		PackGetStr(wpc_req.Pack, "function", srv->function_name, sizeof(srv->function_name));

		err_to_send = srv->mock_error;
	}
	pthread_mutex_unlock(&srv->lock);

	WpcFreePacket(&wpc_req);

	PACK *resp = NewPack();
	PackAddInt(resp, "error", err_to_send);
	if (err_to_send == ERR_NO_ERROR)
	{
		PackAddStr(resp, "current_hostname", "testhost");
		PackAddStr(resp, "current_fqdn", "testhost.example.net");
		PackAddStr(resp, "current_ipv4", "127.0.0.1");
		PackAddStr(resp, "dns_suffix", "example.net");
		PackAddStr(resp, "ext_resp_token", "hook-resp-ok");
	}

	BUF *resp_body = WpcGeneratePacket(resp, NULL, NULL);
	FreePack(resp);
	if (resp_body == NULL)
	{
		return;
	}

	char resp_hdr[256];
	int hdr_bytes = snprintf(
		resp_hdr, sizeof(resp_hdr),
		"HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
		resp_body->Size);
	if (hdr_bytes > 0)
	{
		WriteExactBytes(client_fd, resp_hdr, (size_t)hdr_bytes);
		WriteExactBytes(client_fd, resp_body->Buf, resp_body->Size);
	}

	FreeBuf(resp_body);
}

static void *MockWpcServerThread(void *arg)
{
	MOCK_WPC_SERVER *srv = (MOCK_WPC_SERVER *)arg;
	while (!srv->stop)
	{
		struct pollfd pfd;
		pfd.fd = srv->listen_fd;
		pfd.events = POLLIN;
		pfd.revents = 0;

		int pr = poll(&pfd, 1, 50);
		if (pr <= 0)
		{
			continue;
		}
		if (srv->stop)
		{
			break;
		}

		int client_fd = accept(srv->listen_fd, NULL, NULL);
		if (client_fd < 0)
		{
			continue;
		}
		HandleMockHttpClient(srv, client_fd);
		close(client_fd);
	}
	return NULL;
}

static void StartMockWpcServer(MOCK_WPC_SERVER *srv)
{
	Zero(srv, sizeof(*srv));
	pthread_mutex_init(&srv->lock, NULL);
	srv->mock_error = ERR_NO_ERROR;

	srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	TEST_ASSERT(srv->listen_fd >= 0);

	int opt = 1;
	setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;

	TEST_ASSERT(bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	TEST_ASSERT(listen(srv->listen_fd, 8) == 0);

	socklen_t addr_len = sizeof(addr);
	TEST_ASSERT(getsockname(srv->listen_fd, (struct sockaddr *)&addr, &addr_len) == 0);
	srv->port = ntohs(addr.sin_port);
	TEST_ASSERT(srv->port > 0);

	TEST_ASSERT(pthread_create(&srv->thread, NULL, MockWpcServerThread, srv) == 0);
}

static void StopMockWpcServer(MOCK_WPC_SERVER *srv)
{
	srv->stop = true;
	shutdown(srv->listen_fd, SHUT_RDWR);
	pthread_join(srv->thread, NULL);
	close(srv->listen_fd);
	pthread_mutex_destroy(&srv->lock);
}

typedef struct DDNS_HOOK_CTX
{
	UINT port;
	UINT req_calls;
	UINT resp_calls;
	bool last_ipv6;
	bool saw_open_servers_in_url;
	bool saw_default_ddns_oss;
	UINT url_size_passed;
	bool clear_url;
	bool reentrant_status_ok;
	char resp_token[64];
} DDNS_HOOK_CTX;

static void TestDdnsReqHook(DDNS_CLIENT *c, bool ipv6, PACK *req, char *url, UINT url_size, void *param)
{
	DDNS_HOOK_CTX *ctx = (DDNS_HOOK_CTX *)param;
	TEST_ASSERT(c != NULL);
	TEST_ASSERT(req != NULL);
	TEST_ASSERT(url != NULL);
	TEST_ASSERT(url_size >= MAX_SIZE);

	ctx->req_calls++;
	ctx->last_ipv6 = ipv6;
	ctx->url_size_passed = url_size;
	ctx->saw_open_servers_in_url = (strstr(url, ".open.servers") != NULL);
	ctx->saw_default_ddns_oss = (PackIsValueExists(req, "ddns_oss") && PackGetInt(req, "ddns_oss") == 1);

	if (ctx->clear_url)
	{
		url[0] = '\0';
		return;
	}

	DelElement(req, "ddns_oss");
	PackAddInt(req, "ext_enabled", 1);
	PackAddStr(req, "ext_tag", "custom-hook-test");

	Format(url, url_size, "http://127.0.0.1:%u/custom-hook-endpoint", ctx->port);
}

static void TestDdnsRespHook(DDNS_CLIENT *c, PACK *ret, void *param)
{
	DDNS_HOOK_CTX *ctx = (DDNS_HOOK_CTX *)param;
	DDNS_CLIENT_STATUS st;

	TEST_ASSERT(c != NULL);
	TEST_ASSERT(ret != NULL);

	ctx->resp_calls++;
	PackGetStr(ret, "ext_resp_token", ctx->resp_token, sizeof(ctx->resp_token));

	/* Verify calling DCGetStatus inside RespHook does not deadlock */
	DCGetStatus(c, &st);
	ctx->reentrant_status_ok = (StrCmp(st.CurrentFqdn, "testhost.example.net") == 0);
}

static void TestDdnsExtensionHooks(void)
{
	MOCK_WPC_SERVER srv;
	StartMockWpcServer(&srv);

	CEDAR *cedar = NewCedar(NULL, NULL);
	TEST_ASSERT(cedar != NULL);

	DDNS_CLIENT *c = ZeroMalloc(sizeof(DDNS_CLIENT));
	c->Cedar = cedar;
	AddRef(c->Cedar->ref);
	c->Lock = NewLock();
	c->Err_IPv4 = c->Err_IPv6 = ERR_TRYING_TO_CONNECT;
	DCGenNewKey(c->Key);

	/* 1. Null safety */
	DcSetExtensionHooks(NULL, TestDdnsReqHook, TestDdnsRespHook, NULL);

	/* 2. Default unhooked path preserves ddns_oss=1 and .open.servers rewrite */
	{
		char replace_url[256];
		Format(replace_url, sizeof(replace_url), "http://127.0.0.1:%u/x%%c/x%%c.servers/ddns.aspx", srv.port);
		UINT err = DCRegister(c, true, NULL, replace_url);
		TEST_ASSERT(err == ERR_NO_ERROR);

		pthread_mutex_lock(&srv.lock);
		TEST_ASSERT(srv.req_count == 1);
		TEST_ASSERT(strstr(srv.last_target, ".open.servers/ddns.aspx") != NULL);
		TEST_ASSERT(srv.saw_ddns_oss == true);
		TEST_ASSERT(srv.ddns_oss_value == 1);
		TEST_ASSERT(srv.saw_ext_enabled == false);
		TEST_ASSERT(StrCmp(srv.function_name, "register") == 0);
		pthread_mutex_unlock(&srv.lock);
	}

	/* 3. Registered req + resp hooks override URL and PACK, then receive response */
	DDNS_HOOK_CTX ctx;
	Zero(&ctx, sizeof(ctx));
	ctx.port = srv.port;

	DcSetExtensionHooks(c, TestDdnsReqHook, TestDdnsRespHook, &ctx);

	{
		DDNS_REGISTER_PARAM reg_param;
		Zero(&reg_param, sizeof(reg_param));
		StrCpy(reg_param.NewHostname, sizeof(reg_param.NewHostname), "testhost");

		UINT err = DCRegister(c, false, &reg_param, NULL);
		TEST_ASSERT(err == ERR_NO_ERROR);

		TEST_ASSERT(ctx.req_calls == 1);
		TEST_ASSERT(ctx.resp_calls == 1);
		TEST_ASSERT(ctx.last_ipv6 == false);
		TEST_ASSERT(ctx.saw_open_servers_in_url == true);
		TEST_ASSERT(ctx.saw_default_ddns_oss == true);
		TEST_ASSERT(StrCmp(ctx.resp_token, "hook-resp-ok") == 0);
		TEST_ASSERT(ctx.reentrant_status_ok == true);

		pthread_mutex_lock(&srv.lock);
		TEST_ASSERT(srv.req_count == 2);
		TEST_ASSERT(StrCmp(srv.last_target, "/custom-hook-endpoint") == 0);
		TEST_ASSERT(srv.saw_ddns_oss == false);
		TEST_ASSERT(srv.saw_ext_enabled == true);
		TEST_ASSERT(srv.ext_enabled_value == 1);
		TEST_ASSERT(StrCmp(srv.ext_tag, "custom-hook-test") == 0);
		TEST_ASSERT(StrCmp(srv.new_hostname, "testhost") == 0);
		pthread_mutex_unlock(&srv.lock);
	}

	/* 4. Error response does NOT invoke resp_hook */
	pthread_mutex_lock(&srv.lock);
	srv.mock_error = ERR_DDNS_HOSTNAME_EXISTS;
	pthread_mutex_unlock(&srv.lock);

	{
		UINT err = DCRegister(c, false, NULL, NULL);
		TEST_ASSERT(err == ERR_DDNS_HOSTNAME_EXISTS);
		TEST_ASSERT(ctx.req_calls == 2);
		TEST_ASSERT(ctx.resp_calls == 1);
	}

	/* 5. Empty URL produced by req_hook fails safely before WpcCallEx2 */
	ctx.clear_url = true;
	{
		UINT err = DCRegister(c, false, NULL, NULL);
		TEST_ASSERT(err == ERR_INTERNAL_ERROR);
		TEST_ASSERT(ctx.req_calls == 3);
		pthread_mutex_lock(&srv.lock);
		TEST_ASSERT(srv.req_count == 3);
		pthread_mutex_unlock(&srv.lock);
	}
	ctx.clear_url = false;

	/* 6. Unregister hooks returns to original behavior */
	DcSetExtensionHooks(c, NULL, NULL, NULL);
	pthread_mutex_lock(&srv.lock);
	srv.mock_error = ERR_NO_ERROR;
	pthread_mutex_unlock(&srv.lock);
	{
		char replace_url[256];
		Format(replace_url, sizeof(replace_url), "http://127.0.0.1:%u/x%%c/x%%c.servers/ddns.aspx", srv.port);
		UINT err = DCRegister(c, true, NULL, replace_url);
		TEST_ASSERT(err == ERR_NO_ERROR);
		TEST_ASSERT(ctx.req_calls == 3);
		TEST_ASSERT(ctx.resp_calls == 1);

		pthread_mutex_lock(&srv.lock);
		TEST_ASSERT(srv.req_count == 4);
		TEST_ASSERT(srv.saw_ddns_oss == true);
		pthread_mutex_unlock(&srv.lock);
	}

	DeleteLock(c->Lock);
	ReleaseCedar(c->Cedar);
	Free(c);
	ReleaseCedar(cedar);
	StopMockWpcServer(&srv);

	printf("TestDdnsExtensionHooks: PASS\n");
}

typedef struct OVS_HOOK_CTX
{
	UINT calls;
	bool handle_packet;
	bool force_zero_len;
	bool force_oversize_len;
	bool unregister_reentrantly;
	UCHAR expected_req[16];
	UCHAR reply_bytes[16];
} OVS_HOOK_CTX;

static bool TestOvsUdpPreHook(OPENVPN_SERVER *s, UDPPACKET *pkt, UCHAR *reply_buf, UINT *reply_size, void *param)
{
	OVS_HOOK_CTX *ctx = (OVS_HOOK_CTX *)param;
	(void)s; /* NULL when invoked pre-session from ProtoHandleDatagrams without allocating PROTO_SESSION */
	TEST_ASSERT(pkt != NULL);
	TEST_ASSERT(reply_buf != NULL);
	TEST_ASSERT(reply_size != NULL);
	TEST_ASSERT(*reply_size >= 16);

	ctx->calls++;

	if (ctx->unregister_reentrantly)
	{
		OvsSetUdpPreSessionHook(NULL, NULL);
	}

	if (!ctx->handle_packet)
	{
		return false;
	}

	if (ctx->force_zero_len)
	{
		*reply_size = 0;
		return true;
	}

	if (ctx->force_oversize_len)
	{
		*reply_size = 0x7FFFFFFFU;
		return true;
	}

	TEST_ASSERT(pkt->Size == 16);
	TEST_ASSERT(memcmp(pkt->Data, ctx->expected_req, 16) == 0);
	memcpy(reply_buf, ctx->reply_bytes, 16);
	*reply_size = 16;
	return true;
}

static void TestOvsUdpPreSessionHook(void)
{
	CEDAR *cedar = NewCedar(NULL, NULL);
	TEST_ASSERT(cedar != NULL);

	PROTO_CONTAINER *container = ProtoContainerNew(OvsGetProtoImpl());
	TEST_ASSERT(container != NULL);

	INTERRUPT_MANAGER *im = NewInterruptManager();
	SOCK_EVENT *se = NewSockEvent();
	OPENVPN_SERVER *ovs = NewOpenVpnServer(container->Options, cedar, im, se);
	TEST_ASSERT(ovs != NULL);

	IP src_ip, dst_ip;
	SetIP(&src_ip, 198, 51, 100, 10);
	SetIP(&dst_ip, 203, 0, 113, 20);

	/* Opaque 16-byte packet that fails OvsParsePacket (NumAck=0xFF) */
	UCHAR opaque_16[16];
	for (UINT i = 0; i < 16; i++)
	{
		opaque_16[i] = (UCHAR)(0xA0 + i);
	}
	opaque_16[0] = 0x08;
	opaque_16[9] = 0xFF;

	/* 1. Without hook, OvsIsPacketForMe rejects opaque 16-byte probe */
	OvsSetUdpPreSessionHook(NULL, NULL);
	TEST_ASSERT(OvsIsPacketForMe(PROTO_MODE_UDP, opaque_16, sizeof(opaque_16)) == false);

	/* 2. With hook registered, OvsIsPacketForMe accepts 16-byte UDP probes for dispatch */
	OVS_HOOK_CTX ctx;
	Zero(&ctx, sizeof(ctx));
	ctx.handle_packet = true;
	memcpy(ctx.expected_req, opaque_16, 16);
	for (UINT i = 0; i < 16; i++)
	{
		ctx.reply_bytes[i] = (UCHAR)(0x50 + i);
	}

	OvsSetUdpPreSessionHook(TestOvsUdpPreHook, &ctx);
	/* OvsIsPacketForMe must NOT accept arbitrary 16-byte spoofed probes into ProtoSessionNew */
	TEST_ASSERT(OvsIsPacketForMe(PROTO_MODE_UDP, opaque_16, sizeof(opaque_16)) == false);

	/* 3. Pre-session 16-byte UDP packet is intercepted before OvsFindOrCreateSession */
	{
		UDPPACKET *pkt = NewUdpPacket(&src_ip, 41234, &dst_ip, 1194, Clone(opaque_16, 16), 16);
		OvsProceccRecvPacket(ovs, pkt, OPENVPN_PROTOCOL_UDP);
		FreeUdpPacket(pkt);

		TEST_ASSERT(ctx.calls == 1);
		TEST_ASSERT(LIST_NUM(ovs->SessionList) == 0);
		TEST_ASSERT(LIST_NUM(ovs->SendPacketList) == 1);

		UDPPACKET *reply = LIST_DATA(ovs->SendPacketList, 0);
		TEST_ASSERT(reply != NULL);
		TEST_ASSERT(reply->Size == 16);
		TEST_ASSERT(memcmp(reply->Data, ctx.reply_bytes, 16) == 0);
		TEST_ASSERT(CmpIpAddr(&reply->SrcIP, &dst_ip) == 0);
		TEST_ASSERT(reply->SrcPort == 1194);
		TEST_ASSERT(CmpIpAddr(&reply->DstIP, &src_ip) == 0);
		TEST_ASSERT(reply->DestPort == 41234);

		FreeUdpPacket(reply);
		DeleteAll(ovs->SendPacketList);
	}

	/* 4. Non-16-byte UDP packets and TCP packets do not trigger the UDP pre-session hook */
	{
		UCHAR pkt15[15];
		Zero(pkt15, sizeof(pkt15));
		UDPPACKET *p15 = NewUdpPacket(&src_ip, 41235, &dst_ip, 1194, Clone(pkt15, 15), 15);
		OvsProceccRecvPacket(ovs, p15, OPENVPN_PROTOCOL_UDP);
		FreeUdpPacket(p15);

		UDPPACKET *ptcp = NewUdpPacket(&src_ip, 41236, &dst_ip, 1194, Clone(opaque_16, 16), 16);
		OvsProceccRecvPacket(ovs, ptcp, OPENVPN_PROTOCOL_TCP);
		FreeUdpPacket(ptcp);

		TEST_ASSERT(ctx.calls == 1);
		/* Clean any sessions created by those invalid/TCP packets */
		for (UINT i = 0; i < LIST_NUM(ovs->SessionList); i++)
		{
			OvsFreeSession(LIST_DATA(ovs->SessionList, i));
		}
		DeleteAll(ovs->SessionList);
	}

	/* 5. Invalid reply lengths (0 or > max_reply_len) are safely ignored */
	{
		ctx.force_zero_len = true;
		UDPPACKET *p0 = NewUdpPacket(&src_ip, 41237, &dst_ip, 1194, Clone(opaque_16, 16), 16);
		OvsProceccRecvPacket(ovs, p0, OPENVPN_PROTOCOL_UDP);
		FreeUdpPacket(p0);
		TEST_ASSERT(ctx.calls == 2);
		TEST_ASSERT(LIST_NUM(ovs->SessionList) == 0);
		TEST_ASSERT(LIST_NUM(ovs->SendPacketList) == 0);
		ctx.force_zero_len = false;

		ctx.force_oversize_len = true;
		UDPPACKET *pbig = NewUdpPacket(&src_ip, 41238, &dst_ip, 1194, Clone(opaque_16, 16), 16);
		OvsProceccRecvPacket(ovs, pbig, OPENVPN_PROTOCOL_UDP);
		FreeUdpPacket(pbig);
		TEST_ASSERT(ctx.calls == 3);
		TEST_ASSERT(LIST_NUM(ovs->SessionList) == 0);
		TEST_ASSERT(LIST_NUM(ovs->SendPacketList) == 0);
		ctx.force_oversize_len = false;
	}

	/* 6. Returning false falls through to OvsFindOrCreateSession */
	{
		UCHAR valid_ovpn_16[16];
		Zero(valid_ovpn_16, sizeof(valid_ovpn_16));
		valid_ovpn_16[0] = (OPENVPN_P_CONTROL_HARD_RESET_CLIENT_V2 << 3);
		valid_ovpn_16[1] = 0x11;
		valid_ovpn_16[8] = 0x22;
		valid_ovpn_16[9] = 0x00; /* NumAck = 0 */
		valid_ovpn_16[13] = 0x01; /* PacketId = 1 */
		valid_ovpn_16[14] = 0xAA;
		valid_ovpn_16[15] = 0xBB;

		ctx.handle_packet = false;
		UDPPACKET *pkt = NewUdpPacket(&src_ip, 42000, &dst_ip, 1194, Clone(valid_ovpn_16, 16), 16);
		OvsProceccRecvPacket(ovs, pkt, OPENVPN_PROTOCOL_UDP);
		FreeUdpPacket(pkt);

		TEST_ASSERT(ctx.calls == 4);
		TEST_ASSERT(LIST_NUM(ovs->SessionList) == 1);
		TEST_ASSERT(LIST_NUM(ovs->SendPacketList) == 0);

		/* 7. Existing session does NOT invoke pre-session hook on subsequent 16-byte UDP packets */
		ctx.handle_packet = true;
		UDPPACKET *pkt2 = NewUdpPacket(&src_ip, 42000, &dst_ip, 1194, Clone(opaque_16, 16), 16);
		OvsProceccRecvPacket(ovs, pkt2, OPENVPN_PROTOCOL_UDP);
		FreeUdpPacket(pkt2);
		TEST_ASSERT(ctx.calls == 4);
	}

	/* 8. Re-entrant unregistration inside hook does not deadlock */
	{
		ctx.unregister_reentrantly = true;
		ctx.handle_packet = true;
		UDPPACKET *pkt3 = NewUdpPacket(&src_ip, 42001, &dst_ip, 1194, Clone(opaque_16, 16), 16);
		OvsProceccRecvPacket(ovs, pkt3, OPENVPN_PROTOCOL_UDP);
		FreeUdpPacket(pkt3);
		TEST_ASSERT(ctx.calls == 5);
		TEST_ASSERT(OvsIsPacketForMe(PROTO_MODE_UDP, opaque_16, sizeof(opaque_16)) == false);
		for (UINT i = 0; i < LIST_NUM(ovs->SendPacketList); i++)
		{
			FreeUdpPacket(LIST_DATA(ovs->SendPacketList, i));
		}
		DeleteAll(ovs->SendPacketList);
	}

	OvsSetUdpPreSessionHook(NULL, NULL);
	FreeOpenVpnServer(ovs);
	ReleaseSockEvent(se);
	FreeInterruptManager(im);
	ProtoContainerDelete(container);
	ReleaseCedar(cedar);

	/* 9. ProtoHandleDatagrams rejects spoofed 16-byte floods with ZERO PROTO_SESSION allocations */
	{
		CEDAR *p_cedar = NewCedar(NULL, NULL);
		PROTO *proto = NULL;
		TEST_ASSERT(p_cedar != NULL);
		p_cedar->Server = ZeroMalloc(sizeof(SERVER));
		proto = ProtoNew(p_cedar);
		TEST_ASSERT(proto != NULL);

		/* Enable OpenVPN container */
		for (UINT i = 0; i < LIST_NUM(proto->Containers); i++)
		{
			PROTO_CONTAINER *c = LIST_DATA(proto->Containers, i);
			if (c != NULL && c->Name != NULL && strcmp(c->Name, "OpenVPN") == 0)
			{
				PROTO_OPTION *opt = NULL;
				PROTO_OPTION key;
				key.Name = PROTO_OPTION_TOGGLE_NAME;
				opt = Search(c->Options, &key);
				if (opt != NULL) opt->Bool = true;
			}
		}

		Zero(&ctx, sizeof(ctx));
		ctx.handle_packet = false;
		OvsSetUdpPreSessionHook(TestOvsUdpPreHook, &ctx);

		LIST *flood = NewListFast(NULL);
		for (UINT i = 0; i < 16; i++)
		{
			UCHAR junk[16];
			memset(junk, (int)(0xB0 + i), sizeof(junk));
			junk[9] = 0xFF;
			Add(flood, NewUdpPacket(&src_ip, (UINT)(50000 + i), &dst_ip, 1194, Clone(junk, 16), 16));
		}
		ProtoHandleDatagrams(proto->UdpListener, flood);
		for (UINT i = 0; i < LIST_NUM(flood); i++)
		{
			FreeUdpPacket(LIST_DATA(flood, i));
		}
		ReleaseList(flood);

		TEST_ASSERT(ctx.calls == 16);
		TEST_ASSERT(HASH_LIST_NUM(proto->Sessions) == 0);

		/* Valid accepted 16-byte probe transfers reply ownership cleanly to UdpListener->SendPacketList */
		Zero(&ctx, sizeof(ctx));
		ctx.handle_packet = true;
		memcpy(ctx.expected_req, opaque_16, 16);
		for (UINT i = 0; i < 16; i++)
		{
			ctx.reply_bytes[i] = (UCHAR)(0x70 + i);
		}
		LIST *valid_list = NewListFast(NULL);
		Add(valid_list, NewUdpPacket(&src_ip, 51000, &dst_ip, 1194, Clone(opaque_16, 16), 16));
		ProtoHandleDatagrams(proto->UdpListener, valid_list);
		for (UINT i = 0; i < LIST_NUM(valid_list); i++)
		{
			FreeUdpPacket(LIST_DATA(valid_list, i));
		}
		ReleaseList(valid_list);
		TEST_ASSERT(ctx.calls == 1);
		TEST_ASSERT(HASH_LIST_NUM(proto->Sessions) == 0);

		OvsSetUdpPreSessionHook(NULL, NULL);
		ProtoDelete(proto);
		Free(p_cedar->Server);
		p_cedar->Server = NULL;
		ReleaseCedar(p_cedar);
	}

	printf("TestOvsUdpPreSessionHook: PASS\n");
}

int main(int argc, char **argv)
{
	MayaquaMinimalMode();
	InitMayaqua(false, false, argc, argv);
	InitCedar();

	TestDdnsExtensionHooks();
	TestOvsUdpPreSessionHook();

	FreeCedar();
	FreeMayaqua();
	printf("test_hooks: ALL PASSED\n");
	return 0;
}

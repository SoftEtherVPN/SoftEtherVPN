#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "se_macos_helper.h"

#define TEST_ASSERT(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort(); \
		} \
	} while (0)

static void test_ifname_validation(void)
{
	TEST_ASSERT(SeHelperValidateIfName("utun0", true));
	TEST_ASSERT(SeHelperValidateIfName("utun123", true));
	TEST_ASSERT(SeHelperValidateIfName("en0", false));
	TEST_ASSERT(SeHelperValidateIfName("bridge0", false));

	TEST_ASSERT(!SeHelperValidateIfName(NULL, false));
	TEST_ASSERT(!SeHelperValidateIfName("", false));
	TEST_ASSERT(!SeHelperValidateIfName("en0", true));
	TEST_ASSERT(!SeHelperValidateIfName("utun0;rm -rf /", true));
	TEST_ASSERT(!SeHelperValidateIfName("utun0|cat", true));
	TEST_ASSERT(!SeHelperValidateIfName("utun0$(id)", true));
	TEST_ASSERT(!SeHelperValidateIfName("utun0`id`", true));
	TEST_ASSERT(!SeHelperValidateIfName("utun0\nen0", true));
	TEST_ASSERT(!SeHelperValidateIfName("utun0 ", true));
	TEST_ASSERT(!SeHelperValidateIfName("../utun0", false));
	TEST_ASSERT(!SeHelperValidateIfName("utun12345678901234", false));
}

static void test_route_validation(void)
{
	SeHelperRouteConfig cfg;

	memset(&cfg, 0, sizeof(cfg));
	snprintf(cfg.ifname, sizeof(cfg.ifname), "utun4");
	snprintf(cfg.local_ipv4, sizeof(cfg.local_ipv4), "10.211.1.2");
	snprintf(cfg.netmask_ipv4, sizeof(cfg.netmask_ipv4), "255.255.0.0");
	snprintf(cfg.gateway_ipv4, sizeof(cfg.gateway_ipv4), "10.211.254.254");
	snprintf(cfg.vpn_server_ipv4, sizeof(cfg.vpn_server_ipv4), "203.0.113.10");
	snprintf(cfg.dns1_ipv4, sizeof(cfg.dns1_ipv4), "10.211.254.254");
	snprintf(cfg.dns2_ipv4, sizeof(cfg.dns2_ipv4), "1.1.1.1");
	cfg.mtu = 1500;
	cfg.set_default_route = true;

	TEST_ASSERT(SeHelperValidateIpRoute(&cfg));

	/* Shell injection attempts must fail closed */
	{
		SeHelperRouteConfig bad = cfg;
		snprintf(bad.ifname, sizeof(bad.ifname), "utun4;id");
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
	}
	{
		SeHelperRouteConfig bad = cfg;
		snprintf(bad.local_ipv4, sizeof(bad.local_ipv4), "10.0.0.1|nc");
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
	}
	{
		SeHelperRouteConfig bad = cfg;
		snprintf(bad.gateway_ipv4, sizeof(bad.gateway_ipv4), "10.0.0.1$(x)");
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
	}
	{
		SeHelperRouteConfig bad = cfg;
		snprintf(bad.dns1_ipv4, sizeof(bad.dns1_ipv4), "1.1.1.1\nnameserver 8.8.8.8");
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
	}

	/* Non-contiguous netmask rejected */
	{
		SeHelperRouteConfig bad = cfg;
		snprintf(bad.netmask_ipv4, sizeof(bad.netmask_ipv4), "255.0.255.0");
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
	}

	/* Wildcard / loopback / multicast VPN server IP rejected */
	{
		SeHelperRouteConfig bad = cfg;
		snprintf(bad.vpn_server_ipv4, sizeof(bad.vpn_server_ipv4), "0.0.0.0");
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
	}
	{
		SeHelperRouteConfig bad = cfg;
		snprintf(bad.vpn_server_ipv4, sizeof(bad.vpn_server_ipv4), "127.0.0.1");
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
	}
	{
		SeHelperRouteConfig bad = cfg;
		snprintf(bad.vpn_server_ipv4, sizeof(bad.vpn_server_ipv4), "224.0.0.1");
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
	}

	/* Out-of-range MTU rejected */
	{
		SeHelperRouteConfig bad = cfg;
		bad.mtu = 100;
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
		bad.mtu = 20000;
		TEST_ASSERT(!SeHelperValidateIpRoute(&bad));
	}
}

static void test_port_forward_and_pf_rules(void)
{
	SeHelperPortForwardRequest req;
	char rules[1024];

	/* Valid TCP 443 -> 4443 + UDP 500 -> 10500 + UDP 4500 -> 14500 */
	memset(&req, 0, sizeof(req));
	snprintf(req.ext_ifname, sizeof(req.ext_ifname), "en0");
	req.enable_tcp_443 = true;
	req.local_tcp_port = 4443;
	req.enable_ipsec_udp = true;
	req.local_ike_port = 10500;
	req.local_natt_port = 14500;

	TEST_ASSERT(strncmp(SE_HELPER_PF_ANCHOR, "com.apple/", 10) == 0);
	TEST_ASSERT(SeHelperValidatePortForward(&req));
	TEST_ASSERT(SeHelperFormatPfAnchorRules(&req, rules, sizeof(rules)));
	TEST_ASSERT(strstr(rules, "rdr pass on en0 inet proto tcp from any to (en0) port 443 -> 127.0.0.1 port 4443\n") != NULL);
	TEST_ASSERT(strstr(rules, "rdr pass on en0 inet proto udp from any to (en0) port 500 -> 127.0.0.1 port 10500\n") != NULL);
	TEST_ASSERT(strstr(rules, "rdr pass on en0 inet proto udp from any to (en0) port 4500 -> 127.0.0.1 port 14500\n") != NULL);
	TEST_ASSERT(strchr(rules, ';') == NULL);
	TEST_ASSERT(strchr(rules, '|') == NULL);
	TEST_ASSERT(strchr(rules, '$') == NULL);

	/* Blank ext_ifname must be rejected so outbound host HTTPS traffic is never hijacked */
	{
		SeHelperPortForwardRequest no_if = req;
		no_if.ext_ifname[0] = '\0';
		TEST_ASSERT(!SeHelperValidatePortForward(&no_if));
		TEST_ASSERT(!SeHelperFormatPfAnchorRules(&no_if, rules, sizeof(rules)));
	}

	/* Standalone single-port validator rejects arbitrary privileged ports */
	TEST_ASSERT(SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_TCP, 443, 4443));
	TEST_ASSERT(SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_UDP, 500, 10500));
	TEST_ASSERT(SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_UDP, 4500, 14500));
	TEST_ASSERT(!SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_TCP, 22, 2222));
	TEST_ASSERT(!SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_TCP, 80, 8080));
	TEST_ASSERT(!SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_TCP, 25, 2525));
	TEST_ASSERT(!SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_UDP, 53, 5353));
	TEST_ASSERT(!SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_UDP, 443, 4443));
	TEST_ASSERT(!SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_TCP, 500, 10500));
	TEST_ASSERT(!SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_TCP, 443, 443));
	TEST_ASSERT(!SeHelperValidateSingleForwardRule("en0", SE_HELPER_PROTO_TCP, 443, 80));
	TEST_ASSERT(!SeHelperValidateSingleForwardRule("en0", 99, 443, 4443));

	/* Injection in ext_ifname rejected */
	{
		SeHelperPortForwardRequest bad = req;
		snprintf(bad.ext_ifname, sizeof(bad.ext_ifname), "en0;pfctl -d");
		TEST_ASSERT(!SeHelperValidatePortForward(&bad));
		TEST_ASSERT(!SeHelperFormatPfAnchorRules(&bad, rules, sizeof(rules)));
	}

	/* Local port < 1024 rejected */
	{
		SeHelperPortForwardRequest bad = req;
		bad.local_tcp_port = 443;
		TEST_ASSERT(!SeHelperValidatePortForward(&bad));
	}
	{
		SeHelperPortForwardRequest bad = req;
		bad.local_natt_port = 500;
		TEST_ASSERT(!SeHelperValidatePortForward(&bad));
	}

	/* Small output buffer fails closed */
	TEST_ASSERT(!SeHelperFormatPfAnchorRules(&req, rules, 16));
}

static void test_ipc_dispatch_and_uid_check(void)
{
	int sv[2] = {-1, -1};
	SeHelperMessageHeader req_hdr;
	SeHelperMessageHeader resp_hdr;
	uint8_t resp_payload[256];

	TEST_ASSERT(SeHelperIsPeerAuthorized(0, 501));
	TEST_ASSERT(SeHelperIsPeerAuthorized(501, 501));
	TEST_ASSERT(!SeHelperIsPeerAuthorized(502, 501));
	TEST_ASSERT(!SeHelperIsPeerAuthorized(65534, 501));

	TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	/* CMD_PING over IPC socket */
	memset(&req_hdr, 0, sizeof(req_hdr));
	req_hdr.magic = SE_HELPER_IPC_MAGIC;
	req_hdr.version = SE_HELPER_IPC_VERSION;
	req_hdr.cmd = SE_HELPER_CMD_PING;
	req_hdr.payload_len = 0;

	TEST_ASSERT(SeHelperWriteMessage(sv[0], &req_hdr, NULL, -1));
	TEST_ASSERT(SeHelperProcessOneClientRequest(sv[1], 501, true));

	memset(&resp_hdr, 0, sizeof(resp_hdr));
	memset(resp_payload, 0, sizeof(resp_payload));
	{
		int recvd_fd = -1;
		size_t out_len = sizeof(resp_payload);
		TEST_ASSERT(SeHelperReadMessage(sv[0], &resp_hdr, resp_payload, &out_len, &recvd_fd));
		TEST_ASSERT(resp_hdr.magic == SE_HELPER_IPC_MAGIC);
		TEST_ASSERT(resp_hdr.cmd == SE_HELPER_CMD_PING);
		TEST_ASSERT(resp_hdr.status == SE_HELPER_STATUS_OK);
		TEST_ASSERT(recvd_fd == -1);
	}

	/* Invalid route injection rejected fail-closed by dry-run server dispatcher */
	{
		SeHelperRouteConfig bad_route;
		int recvd_fd = -1;
		size_t out_len = sizeof(resp_payload);

		memset(&bad_route, 0, sizeof(bad_route));
		snprintf(bad_route.ifname, sizeof(bad_route.ifname), "en0;touch /tmp/pwn");
		snprintf(bad_route.local_ipv4, sizeof(bad_route.local_ipv4), "10.0.0.2");
		snprintf(bad_route.netmask_ipv4, sizeof(bad_route.netmask_ipv4), "255.255.255.0");
		snprintf(bad_route.gateway_ipv4, sizeof(bad_route.gateway_ipv4), "10.0.0.1");
		snprintf(bad_route.vpn_server_ipv4, sizeof(bad_route.vpn_server_ipv4), "203.0.113.10");
		bad_route.mtu = 1500;

		memset(&req_hdr, 0, sizeof(req_hdr));
		req_hdr.magic = SE_HELPER_IPC_MAGIC;
		req_hdr.version = SE_HELPER_IPC_VERSION;
		req_hdr.cmd = SE_HELPER_CMD_APPLY_ROUTES;
		req_hdr.payload_len = sizeof(bad_route);

		TEST_ASSERT(SeHelperWriteMessage(sv[0], &req_hdr, &bad_route, -1));
		TEST_ASSERT(SeHelperProcessOneClientRequest(sv[1], 501, true));
		TEST_ASSERT(SeHelperReadMessage(sv[0], &resp_hdr, resp_payload, &out_len, &recvd_fd));
		TEST_ASSERT(resp_hdr.status == SE_HELPER_STATUS_INVALID_ARG);
	}

	/* Invalid port forward rejected fail-closed by dry-run server dispatcher */
	{
		SeHelperPortForwardRequest bad_fwd;
		int recvd_fd = -1;
		size_t out_len = sizeof(resp_payload);

		memset(&bad_fwd, 0, sizeof(bad_fwd));
		snprintf(bad_fwd.ext_ifname, sizeof(bad_fwd.ext_ifname), "en0");
		bad_fwd.enable_tcp_443 = true;
		bad_fwd.local_tcp_port = 80; /* forbidden < 1024 */

		memset(&req_hdr, 0, sizeof(req_hdr));
		req_hdr.magic = SE_HELPER_IPC_MAGIC;
		req_hdr.version = SE_HELPER_IPC_VERSION;
		req_hdr.cmd = SE_HELPER_CMD_ENABLE_PORT_FWD;
		req_hdr.payload_len = sizeof(bad_fwd);

		TEST_ASSERT(SeHelperWriteMessage(sv[0], &req_hdr, &bad_fwd, -1));
		TEST_ASSERT(SeHelperProcessOneClientRequest(sv[1], 501, true));
		TEST_ASSERT(SeHelperReadMessage(sv[0], &resp_hdr, resp_payload, &out_len, &recvd_fd));
		TEST_ASSERT(resp_hdr.status == SE_HELPER_STATUS_INVALID_ARG);
	}

	close(sv[0]);
	close(sv[1]);
}

int main(void)
{
	test_ifname_validation();
	test_route_validation();
	test_port_forward_and_pf_rules();
	test_ipc_dispatch_and_uid_check();
	printf("test_helper_validation: ALL PASSED\n");
	return 0;
}

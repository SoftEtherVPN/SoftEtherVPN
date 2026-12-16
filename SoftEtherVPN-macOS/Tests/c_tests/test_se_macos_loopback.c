#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "se_macos.h"

#define TEST_ASSERT(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort(); \
		} \
	} while (0)

#define LOOPBACK_TEST_PORT 15555

static void set_nonblock_cloexec(int fd)
{
	int flags = fcntl(fd, F_GETFL, 0);
	TEST_ASSERT(flags >= 0);
	TEST_ASSERT(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
	TEST_ASSERT(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0);
}

static void remove_dir_recursive(const char *path)
{
	char cmd[1024];
	if (path == NULL || path[0] == '\0')
	{
		return;
	}
	/* Safe test cleanup for mkdtemp directory under /tmp */
	if (strncmp(path, "/tmp/se_macos_loopback_", 23) != 0)
	{
		return;
	}
	snprintf(cmd, sizeof(cmd), "rm -rf \"%s\"", path);
	(void)system(cmd);
}

static void test_pack_roundtrip(void)
{
	SeMacPack *p = SeMacPackNew();
	char buf[64];
	uint32_t u32 = 0;
	uint64_t u64 = 0;
	bool b = false;
	uint8_t raw_in[4] = {0xde, 0xad, 0xbe, 0xef};
	uint8_t raw_out[8] = {0};
	size_t raw_len = 0;

	TEST_ASSERT(p != NULL);
	TEST_ASSERT(SeMacPackAddStr(p, "host", "loopback.local"));
	TEST_ASSERT(SeMacPackAddInt(p, "port", LOOPBACK_TEST_PORT));
	TEST_ASSERT(SeMacPackAddInt64(p, "uptime", 1234567890123ULL));
	TEST_ASSERT(SeMacPackAddBool(p, "enabled", true));
	TEST_ASSERT(SeMacPackAddData(p, "token", raw_in, sizeof(raw_in)));

	TEST_ASSERT(SeMacPackGetStr(p, "host", buf, sizeof(buf)));
	TEST_ASSERT(strcmp(buf, "loopback.local") == 0);
	TEST_ASSERT(SeMacPackGetInt(p, "port", &u32));
	TEST_ASSERT(u32 == LOOPBACK_TEST_PORT);
	TEST_ASSERT(SeMacPackGetInt64(p, "uptime", &u64));
	TEST_ASSERT(u64 == 1234567890123ULL);
	TEST_ASSERT(SeMacPackGetBool(p, "enabled", &b));
	TEST_ASSERT(b == true);
	TEST_ASSERT(SeMacPackGetData(p, "token", raw_out, sizeof(raw_out), &raw_len));
	TEST_ASSERT(raw_len == sizeof(raw_in));
	TEST_ASSERT(memcmp(raw_in, raw_out, sizeof(raw_in)) == 0);

	SeMacPackFree(p);
}

static bool poll_client_until_terminal_or_config(SeMacClientStatus *out_status, uint32_t timeout_ms)
{
	uint32_t elapsed = 0;
	while (elapsed < timeout_ms)
	{
		TEST_ASSERT(SeMacClientGetStatus(out_status));
		if (out_status->state == SE_MAC_CLIENT_CONFIG_OK ||
			out_status->state == SE_MAC_CLIENT_ERROR)
		{
			return true;
		}
		usleep(25000);
		elapsed += 25;
	}
	return SeMacClientGetStatus(out_status);
}

int main(void)
{
	char tmp_template[] = "/tmp/se_macos_loopback_XXXXXX";
	char *cfg_dir = mkdtemp(tmp_template);
	TEST_ASSERT(cfg_dir != NULL);

	printf("[loopback] 1. SeMacInit...\n");
	TEST_ASSERT(!SeMacIsInitialized());
	TEST_ASSERT(!SeMacInit(NULL));
	TEST_ASSERT(!SeMacInit(""));
	TEST_ASSERT(SeMacInit(cfg_dir));
	TEST_ASSERT(SeMacIsInitialized());

	test_pack_roundtrip();

	printf("[loopback] 2. WPC fail-closed pre-checks...\n");
	{
		SeMacPack *req = SeMacPackNew();
		uint32_t wpc_err = 0;
		SeMacWpcCallOptions opts;
		memset(&opts, 0, sizeof(opts));
		TEST_ASSERT(req != NULL);
		TEST_ASSERT(SeMacPackAddStr(req, "ping", "1"));

		/* Must reject plain http:// fail-closed */
		TEST_ASSERT(SeMacWpcCall("http://127.0.0.1:15555/vpnsvc/connect.cgi", "ping", req, &opts, &wpc_err) == NULL);
		TEST_ASSERT(wpc_err != 0);

		/* Must reject max_recv_size exceeding DDNS_RPC_MAX_RECV_SIZE (38 MiB) */
		opts.max_recv_size = 64U * 1024U * 1024U;
		wpc_err = 0;
		TEST_ASSERT(SeMacWpcCall("https://127.0.0.1:15555/vpnsvc/connect.cgi", "ping", req, &opts, &wpc_err) == NULL);
		TEST_ASSERT(wpc_err != 0);

		SeMacPackFree(req);
	}

	printf("[loopback] 3. Start Server & provision Hub/User/SecureNAT/ACLs...\n");
	TEST_ASSERT(SeMacServerStart("127.0.0.1", true, false));
	TEST_ASSERT(SeMacServerSetDnsProxyVgsHostname("test-relay.example.invalid"));
	TEST_ASSERT(SeMacServerEnsureHub("TESTHUB", "AdminPass123!", 32, false, true));
	TEST_ASSERT(SeMacServerEnsureHub("TESTHUB", "AdminPass123!", 32, false, true));
	TEST_ASSERT(SeMacServerEnsureUser("TESTHUB", "testuser", "testpass"));
	TEST_ASSERT(SeMacServerEnsureUser("TESTHUB", "testuser", "testpass"));

	{
		SeMacSecureNatConfig snat;
		memset(&snat, 0, sizeof(snat));
		snat.enable = true;
		snprintf(snat.virtual_ip, sizeof(snat.virtual_ip), "192.168.30.1");
		snprintf(snat.virtual_mask, sizeof(snat.virtual_mask), "255.255.255.0");
		snat.use_nat = true;
		snat.mtu = 1500;
		snat.use_dhcp = true;
		snprintf(snat.dhcp_lease_start, sizeof(snat.dhcp_lease_start), "192.168.30.10");
		snprintf(snat.dhcp_lease_end, sizeof(snat.dhcp_lease_end), "192.168.30.200");
		snprintf(snat.dhcp_subnet_mask, sizeof(snat.dhcp_subnet_mask), "255.255.255.0");
		snat.dhcp_expire_sec = 7200;
		snprintf(snat.dhcp_gateway, sizeof(snat.dhcp_gateway), "192.168.30.1");
		snprintf(snat.dhcp_dns1, sizeof(snat.dhcp_dns1), "192.168.30.1");
		TEST_ASSERT(SeMacServerEnableSecureNat("TESTHUB", &snat));
	}

	/* Install initial baseline ACL */
	{
		SeMacAclRule base_rule;
		size_t acl_count = 0;
		memset(&base_rule, 0, sizeof(base_rule));
		base_rule.active = true;
		base_rule.priority = 100;
		base_rule.discard = true;
		snprintf(base_rule.src_cidr, sizeof(base_rule.src_cidr), "0.0.0.0/0");
		snprintf(base_rule.dst_cidr, sizeof(base_rule.dst_cidr), "10.0.0.0/8");
		snprintf(base_rule.note, sizeof(base_rule.note), "Block 10/8");
		TEST_ASSERT(SeMacServerReplaceAcls("TESTHUB", &base_rule, 1));
		TEST_ASSERT(SeMacServerGetAclCount("TESTHUB", &acl_count));
		TEST_ASSERT(acl_count == 1);
	}

	/* Fail-closed ACL replacement checks: invalid CIDR/netmask/ports must preserve baseline rule */
	{
		SeMacAclRule bad_cidr[2];
		SeMacAclRule bad_mask;
		SeMacAclRule bad_ports;
		size_t acl_count = 999;

		memset(bad_cidr, 0, sizeof(bad_cidr));
		bad_cidr[0].active = true;
		bad_cidr[0].priority = 50;
		bad_cidr[0].discard = true;
		snprintf(bad_cidr[0].dst_cidr, sizeof(bad_cidr[0].dst_cidr), "172.16.0.0/12");

		bad_cidr[1].active = true;
		bad_cidr[1].priority = 60;
		bad_cidr[1].discard = true;
		snprintf(bad_cidr[1].dst_cidr, sizeof(bad_cidr[1].dst_cidr), "192.168.0.0/33");

		TEST_ASSERT(!SeMacServerReplaceAcls("TESTHUB", bad_cidr, 2));
		TEST_ASSERT(SeMacServerGetAclCount("TESTHUB", &acl_count));
		TEST_ASSERT(acl_count == 1);

		memset(&bad_mask, 0, sizeof(bad_mask));
		bad_mask.active = true;
		bad_mask.priority = 60;
		bad_mask.discard = true;
		snprintf(bad_mask.dst_cidr, sizeof(bad_mask.dst_cidr), "192.168.0.0/255.0.255.0");
		TEST_ASSERT(!SeMacServerReplaceAcls("TESTHUB", &bad_mask, 1));
		TEST_ASSERT(SeMacServerGetAclCount("TESTHUB", &acl_count));
		TEST_ASSERT(acl_count == 1);

		memset(&bad_ports, 0, sizeof(bad_ports));
		bad_ports.active = true;
		bad_ports.priority = 60;
		bad_ports.discard = true;
		bad_ports.protocol = 6;
		bad_ports.dst_port_start = 443;
		bad_ports.dst_port_end = 80;
		TEST_ASSERT(!SeMacServerReplaceAcls("TESTHUB", &bad_ports, 1));
		TEST_ASSERT(SeMacServerGetAclCount("TESTHUB", &acl_count));
		TEST_ASSERT(acl_count == 1);
	}

	/* Install final ACLs: permit DHCP (67-68) at priority 10, block 192.168.0.0/16 at priority 100 */
	{
		SeMacAclRule rules[2];
		size_t acl_count = 0;
		memset(rules, 0, sizeof(rules));

		rules[0].active = true;
		rules[0].priority = 10;
		rules[0].discard = false;
		snprintf(rules[0].src_cidr, sizeof(rules[0].src_cidr), "0.0.0.0/0");
		snprintf(rules[0].dst_cidr, sizeof(rules[0].dst_cidr), "0.0.0.0/0");
		rules[0].protocol = 17; /* UDP */
		rules[0].src_port_start = 67;
		rules[0].src_port_end = 68;
		rules[0].dst_port_start = 67;
		rules[0].dst_port_end = 68;
		snprintf(rules[0].note, sizeof(rules[0].note), "Allow DHCP");

		rules[1].active = true;
		rules[1].priority = 100;
		rules[1].discard = true;
		snprintf(rules[1].src_cidr, sizeof(rules[1].src_cidr), "0.0.0.0/0");
		snprintf(rules[1].dst_cidr, sizeof(rules[1].dst_cidr), "192.168.0.0/16");
		snprintf(rules[1].note, sizeof(rules[1].note), "Block RFC1918 192.168/16");

		TEST_ASSERT(SeMacServerReplaceAcls("TESTHUB", rules, 2));
		TEST_ASSERT(SeMacServerGetAclCount("TESTHUB", &acl_count));
		TEST_ASSERT(acl_count == 2);
	}

	TEST_ASSERT(SeMacServerSetOpenVpn(false, false, NULL, 0));
	TEST_ASSERT(SeMacServerSetIpsec(false, false, false, "", ""));
	TEST_ASSERT(SeMacServerSetListener(LOOPBACK_TEST_PORT, true));

	/* Give listener socket a brief moment to bind cleanly */
	usleep(100000);

	printf("[loopback] 4. WPC call rejects untrusted self-signed server cert...\n");
	{
		SeMacPack *req = SeMacPackNew();
		SeMacWpcCallOptions opts;
		uint32_t wpc_err = 0;
		memset(&opts, 0, sizeof(opts));
		opts.timeout_connect_ms = 2000;
		opts.timeout_comm_ms = 2000;
		opts.max_recv_size = 4096;
		TEST_ASSERT(req != NULL);
		TEST_ASSERT(SeMacPackAddStr(req, "hello", "world"));
		TEST_ASSERT(SeMacWpcCall("https://127.0.0.1:15555/", "test", req, &opts, &wpc_err) == NULL);
		TEST_ASSERT(wpc_err != 0);
		SeMacPackFree(req);
	}

	printf("[loopback] 5. Client fail-closed TLS check & pinned loopback connect...\n");
	TEST_ASSERT(SeMacClientStart());

	{
		int tun_sv[2] = {-1, -1};
		SeMacClientConfig ccfg;
		SeMacClientStatus st;
		uint8_t server_sha1[20] = {0};
		char err_buf[256] = {0};

		TEST_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM, 0, tun_sv) == 0);
		set_nonblock_cloexec(tun_sv[0]);
		set_nonblock_cloexec(tun_sv[1]);

		/* 5a: Strict verify without pin or CA must reject self-signed server */
		memset(&ccfg, 0, sizeof(ccfg));
		snprintf(ccfg.host, sizeof(ccfg.host), "127.0.0.1");
		ccfg.port = LOOPBACK_TEST_PORT;
		snprintf(ccfg.hub, sizeof(ccfg.hub), "TESTHUB");
		snprintf(ccfg.username, sizeof(ccfg.username), "testuser");
		snprintf(ccfg.password, sizeof(ccfg.password), "testpass");
		ccfg.verify_server_cert = true;
		ccfg.allow_insecure_self_signed = false;
		ccfg.use_encrypt = true;
		ccfg.max_connections = 1;
		ccfg.disable_udp_accel = true;
		ccfg.tun_fd = tun_sv[0];
		ccfg.dhcp_timeout_ms = 5000;

		TEST_ASSERT(SeMacClientConnect(&ccfg, err_buf, sizeof(err_buf)));
		TEST_ASSERT(poll_client_until_terminal_or_config(&st, 8000));
		TEST_ASSERT(st.state == SE_MAC_CLIENT_ERROR);
		TEST_ASSERT(SeMacClientDisconnect());

		/* 5b: Wrong SHA-1 pin must also reject fail-closed */
		TEST_ASSERT(SeMacServerGetServerCertSha1(server_sha1));
		memcpy(ccfg.pinned_server_sha1, server_sha1, sizeof(server_sha1));
		ccfg.pinned_server_sha1[0] ^= 0xffU;
		ccfg.has_pinned_server_sha1 = true;

		TEST_ASSERT(SeMacClientConnect(&ccfg, err_buf, sizeof(err_buf)));
		TEST_ASSERT(poll_client_until_terminal_or_config(&st, 8000));
		TEST_ASSERT(st.state == SE_MAC_CLIENT_ERROR);
		TEST_ASSERT(SeMacClientDisconnect());

		/* 5c: Exact server cert SHA-1 pin succeeds and completes DHCP over SecureNAT */
		memcpy(ccfg.pinned_server_sha1, server_sha1, sizeof(server_sha1));
		ccfg.has_pinned_server_sha1 = true;
		ccfg.dhcp_timeout_ms = 15000;

		TEST_ASSERT(SeMacClientConnect(&ccfg, err_buf, sizeof(err_buf)));
		TEST_ASSERT(poll_client_until_terminal_or_config(&st, 15000));
		if (st.state != SE_MAC_CLIENT_CONFIG_OK)
		{
			fprintf(stderr, "Client failed to reach CONFIG_OK: state=%d err=%u msg=%s\n",
				(int)st.state, st.last_error, st.error_message);
		}
		TEST_ASSERT(st.state == SE_MAC_CLIENT_CONFIG_OK);
		TEST_ASSERT(st.ip_config.has_ipv4);
		printf("[loopback] Assigned DHCP IPv4: %s mask=%s gw=%s dns1=%s\n",
			st.ip_config.ipv4_addr, st.ip_config.ipv4_mask,
			st.ip_config.ipv4_gateway, st.ip_config.ipv4_dns1);
		TEST_ASSERT(strncmp(st.ip_config.ipv4_addr, "192.168.30.", 11) == 0);
		TEST_ASSERT(strcmp(st.ip_config.ipv4_mask, "255.255.255.0") == 0);
		TEST_ASSERT(strcmp(st.ip_config.ipv4_gateway, "192.168.30.1") == 0);

		printf("[loopback] 6. Verify server stats and session enumeration...\n");
		{
			SeMacServerStats stats;
			SeMacSessionInfo sessions[16];
			size_t sess_count = 0;
			bool found_testuser = false;
			size_t i;

			memset(&stats, 0, sizeof(stats));
			TEST_ASSERT(SeMacServerGetStats("TESTHUB", &stats));
			TEST_ASSERT(stats.running);
			TEST_ASSERT(stats.num_hubs >= 1);
			/* CurrentSessions counts the authenticated client (SecureNAT virtual session is only in Hub SessionList) */
			TEST_ASSERT(stats.num_sessions_total >= 1);
			TEST_ASSERT(stats.secure_nat_enabled);
			TEST_ASSERT(stats.acl_count == 2);

			memset(sessions, 0, sizeof(sessions));
			TEST_ASSERT(SeMacServerEnumSessions("TESTHUB", sessions, 16, &sess_count));
			TEST_ASSERT(sess_count >= 1);
			for (i = 0; i < sess_count; i++)
			{
				if (strcmp(sessions[i].username, "testuser") == 0)
				{
					found_testuser = true;
				}
			}
			TEST_ASSERT(found_testuser);
		}

		/* Disable/restore hub logging & IPsec custom UDP ports cleanly */
		TEST_ASSERT(SeMacServerSetHubLog("TESTHUB", false, false));
		TEST_ASSERT(SeMacServerSetHubLog("TESTHUB", true, true));
		TEST_ASSERT(SeMacServerSetHubLog("TESTHUB", false, false));
		TEST_ASSERT(SeMacServerSetIpsecPorts(10500, 14500));
		TEST_ASSERT(SeMacServerSetIpsec(false, true, false, "testpsk", "TESTHUB"));
		TEST_ASSERT(SeMacServerSetIpsec(false, false, false, "", "TESTHUB"));
		{
			uint8_t bad_key[10] = {0};
			TEST_ASSERT(!SeMacServerRestoreDdnsKey(bad_key, sizeof(bad_key)));
			TEST_ASSERT(!SeMacServerSetCertAndKey("NOT_PEM", "NOT_KEY"));
		}

		/* Detach TunFd before closing caller-owned socketpair */
		TEST_ASSERT(SeMacClientSetTunFd(-1));
		close(tun_sv[0]);
		close(tun_sv[1]);
		TEST_ASSERT(SeMacClientDisconnect());
	}

	printf("[loopback] 7. Clean shutdown...\n");
	SeMacClientStop();
	SeMacServerStop();
	SeMacFree();
	TEST_ASSERT(!SeMacIsInitialized());
	remove_dir_recursive(cfg_dir);

	printf("[loopback] PASS\n");
	return 0;
}

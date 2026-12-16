/*
 * Copyright (c) 2026 SoftEtherVPN Project.
 * Licensed under the Apache License, Version 2.0.
 */

#include "se_macos_helper.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/time.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct SeHelperActiveRouteState {
	bool active;
	bool has_host_route;
	bool has_default_routes;
	bool has_ipv6_default_routes;
	bool has_dns_override;
	char ifname[16];
	char vpn_server_ipv4[46];
	char orig_gateway_ipv4[46];
} SeHelperActiveRouteState;

static SeHelperActiveRouteState g_route_state = {0};
static bool g_pf_anchor_active = false;
static char g_pf_enable_token[64] = {0};
static pid_t g_route_owner_pid = -1;
static pid_t g_pf_owner_pid = -1;
static pid_t g_current_client_pid = -1;
static volatile sig_atomic_t g_stop_requested = 0;

static bool se_str_is_terminated(const char *s, size_t max_buf_len)
{
	if (s == NULL || max_buf_len == 0)
	{
		return false;
	}
	return memchr(s, '\0', max_buf_len) != NULL;
}

static bool se_parse_strict_ipv4(const char *str, uint32_t *out_host_order)
{
	struct in_addr addr;
	char canonical[INET_ADDRSTRLEN];
	size_t i, len;

	if (str == NULL)
	{
		return false;
	}
	len = strlen(str);
	if (len < 7 || len >= INET_ADDRSTRLEN)
	{
		return false;
	}
	for (i = 0; i < len; i++)
	{
		unsigned char c = (unsigned char)str[i];
		if (!isdigit(c) && c != '.')
		{
			return false;
		}
	}
	if (inet_pton(AF_INET, str, &addr) != 1)
	{
		return false;
	}
	if (inet_ntop(AF_INET, &addr, canonical, sizeof(canonical)) == NULL)
	{
		return false;
	}
	if (strcmp(canonical, str) != 0)
	{
		return false;
	}
	if (out_host_order != NULL)
	{
		*out_host_order = ntohl(addr.s_addr);
	}
	return true;
}

static bool se_is_contiguous_netmask(uint32_t mask_host_order)
{
	uint32_t inv;
	if (mask_host_order == 0 || mask_host_order == 0xFFFFFFFFU)
	{
		return false;
	}
	inv = ~mask_host_order;
	return (inv & (inv + 1U)) == 0U;
}

static bool se_is_valid_unicast_remote_ipv4(uint32_t ip_host_order)
{
	uint8_t first = (uint8_t)((ip_host_order >> 24) & 0xFFU);
	if (ip_host_order == 0U || ip_host_order == 0xFFFFFFFFU)
	{
		return false;
	}
	/* Reject 0/8, loopback 127/8, multicast >= 224/4 */
	if (first == 0U || first == 127U || first >= 224U)
	{
		return false;
	}
	return true;
}

static bool se_parse_strict_ipv6(const char *str)
{
	struct in6_addr addr6;
	size_t i, len;

	if (str == NULL)
	{
		return false;
	}
	len = strlen(str);
	if (len < 2 || len >= 64)
	{
		return false;
	}
	for (i = 0; i < len; i++)
	{
		unsigned char c = (unsigned char)str[i];
		if (!isxdigit(c) && c != ':' && c != '.')
		{
			return false;
		}
	}
	return inet_pton(AF_INET6, str, &addr6) == 1;
}

bool SeHelperValidateIfName(const char *ifname, bool require_utun)
{
	size_t len, i;

	if (ifname == NULL)
	{
		return false;
	}
	len = strlen(ifname);
	if (len == 0 || len >= IFNAMSIZ)
	{
		return false;
	}
	for (i = 0; i < len; i++)
	{
		unsigned char c = (unsigned char)ifname[i];
		if (!(islower(c) || isdigit(c)))
		{
			return false;
		}
	}

	if (require_utun)
	{
		if (strncmp(ifname, "utun", 4) != 0 || len < 5)
		{
			return false;
		}
		for (i = 4; i < len; i++)
		{
			if (!isdigit((unsigned char)ifname[i]))
			{
				return false;
			}
		}
		return true;
	}

	/* General Darwin interface name: lowercase prefix + trailing digits (e.g. en0, bridge0, utun4) */
	if (!isalpha((unsigned char)ifname[0]) || !isdigit((unsigned char)ifname[len - 1]))
	{
		return false;
	}
	return true;
}

bool SeHelperValidateIpRoute(const SeHelperRouteConfig *cfg)
{
	uint32_t ip_val = 0, mask_val = 0, gw_val = 0, srv_val = 0;

	if (cfg == NULL)
	{
		return false;
	}
	if (!se_str_is_terminated(cfg->ifname, sizeof(cfg->ifname)) ||
		!se_str_is_terminated(cfg->local_ipv4, sizeof(cfg->local_ipv4)) ||
		!se_str_is_terminated(cfg->netmask_ipv4, sizeof(cfg->netmask_ipv4)) ||
		!se_str_is_terminated(cfg->gateway_ipv4, sizeof(cfg->gateway_ipv4)) ||
		!se_str_is_terminated(cfg->vpn_server_ipv4, sizeof(cfg->vpn_server_ipv4)) ||
		!se_str_is_terminated(cfg->dns1_ipv4, sizeof(cfg->dns1_ipv4)) ||
		!se_str_is_terminated(cfg->dns2_ipv4, sizeof(cfg->dns2_ipv4)))
	{
		return false;
	}

	if (!SeHelperValidateIfName(cfg->ifname, true))
	{
		return false;
	}
	if (!se_parse_strict_ipv4(cfg->local_ipv4, &ip_val) ||
		!se_is_valid_unicast_remote_ipv4(ip_val))
	{
		return false;
	}
	if (!se_parse_strict_ipv4(cfg->netmask_ipv4, &mask_val) ||
		!se_is_contiguous_netmask(mask_val))
	{
		return false;
	}
	if (!se_parse_strict_ipv4(cfg->gateway_ipv4, &gw_val) ||
		!se_is_valid_unicast_remote_ipv4(gw_val))
	{
		return false;
	}
	if (!se_parse_strict_ipv4(cfg->vpn_server_ipv4, &srv_val) ||
		!se_is_valid_unicast_remote_ipv4(srv_val))
	{
		return false;
	}
	if (cfg->dns1_ipv4[0] != '\0')
	{
		uint32_t dns1 = 0;
		if (!se_parse_strict_ipv4(cfg->dns1_ipv4, &dns1) ||
			!se_is_valid_unicast_remote_ipv4(dns1))
		{
			return false;
		}
	}
	if (cfg->dns2_ipv4[0] != '\0')
	{
		uint32_t dns2 = 0;
		if (!se_parse_strict_ipv4(cfg->dns2_ipv4, &dns2) ||
			!se_is_valid_unicast_remote_ipv4(dns2))
		{
			return false;
		}
	}
	if (cfg->mtu < 576U || cfg->mtu > 9000U)
	{
		return false;
	}
	if (!se_str_is_terminated(cfg->local_ipv6, sizeof(cfg->local_ipv6)) ||
		!se_str_is_terminated(cfg->gateway_ipv6, sizeof(cfg->gateway_ipv6)) ||
		!se_str_is_terminated(cfg->dns_ipv6, sizeof(cfg->dns_ipv6)))
	{
		return false;
	}
	if (cfg->has_ipv6)
	{
		if (!se_parse_strict_ipv6(cfg->local_ipv6) ||
			cfg->ipv6_prefix_len == 0U || cfg->ipv6_prefix_len > 128U)
		{
			return false;
		}
		if (cfg->gateway_ipv6[0] != '\0' && !se_parse_strict_ipv6(cfg->gateway_ipv6))
		{
			return false;
		}
		if (cfg->dns_ipv6[0] != '\0' && !se_parse_strict_ipv6(cfg->dns_ipv6))
		{
			return false;
		}
	}
	return true;
}

bool SeHelperValidateSingleForwardRule(const char *ext_ifname, uint32_t proto, uint16_t ext_port, uint16_t local_port)
{
	if (ext_ifname == NULL || !SeHelperValidateIfName(ext_ifname, false))
	{
		return false;
	}
	if (local_port < 1024U)
	{
		return false;
	}
	if (proto == SE_HELPER_PROTO_TCP)
	{
		return ext_port == 443U;
	}
	if (proto == SE_HELPER_PROTO_UDP)
	{
		return (ext_port == 500U || ext_port == 4500U);
	}
	return false;
}

bool SeHelperValidatePortForward(const SeHelperPortForwardRequest *req)
{
	if (req == NULL)
	{
		return false;
	}
	if (!se_str_is_terminated(req->ext_ifname, sizeof(req->ext_ifname)))
	{
		return false;
	}
	if (!SeHelperValidateIfName(req->ext_ifname, false))
	{
		return false;
	}
	if (!req->enable_tcp_443 && !req->enable_ipsec_udp)
	{
		return false;
	}
	if (req->enable_tcp_443)
	{
		if (!SeHelperValidateSingleForwardRule(req->ext_ifname, SE_HELPER_PROTO_TCP, 443U, req->local_tcp_port))
		{
			return false;
		}
	}
	if (req->enable_ipsec_udp)
	{
		if (!SeHelperValidateSingleForwardRule(req->ext_ifname, SE_HELPER_PROTO_UDP, 500U, req->local_ike_port) ||
			!SeHelperValidateSingleForwardRule(req->ext_ifname, SE_HELPER_PROTO_UDP, 4500U, req->local_natt_port) ||
			req->local_ike_port == req->local_natt_port)
		{
			return false;
		}
	}
	return true;
}

bool SeHelperFormatPfAnchorRules(const SeHelperPortForwardRequest *req, char *out_buf, size_t out_buf_size)
{
	size_t used = 0;
	int n;

	if (!SeHelperValidatePortForward(req) || out_buf == NULL || out_buf_size == 0)
	{
		return false;
	}
	out_buf[0] = '\0';

	if (req->enable_tcp_443)
	{
		n = snprintf(out_buf + used, out_buf_size - used,
			"rdr pass on %s inet proto tcp from any to (%s) port 443 -> 127.0.0.1 port %u\n",
			req->ext_ifname, req->ext_ifname, (unsigned int)req->local_tcp_port);
		if (n <= 0 || (size_t)n >= out_buf_size - used)
		{
			out_buf[0] = '\0';
			return false;
		}
		used += (size_t)n;
	}

	if (req->enable_ipsec_udp)
	{
		n = snprintf(out_buf + used, out_buf_size - used,
			"rdr pass on %s inet proto udp from any to (%s) port 500 -> 127.0.0.1 port %u\n"
			"rdr pass on %s inet proto udp from any to (%s) port 4500 -> 127.0.0.1 port %u\n",
			req->ext_ifname, req->ext_ifname, (unsigned int)req->local_ike_port,
			req->ext_ifname, req->ext_ifname, (unsigned int)req->local_natt_port);
		if (n <= 0 || (size_t)n >= out_buf_size - used)
		{
			out_buf[0] = '\0';
			return false;
		}
		used += (size_t)n;
	}

	return used > 0;
}

bool SeHelperIsPeerAuthorized(uid_t peer_uid, uid_t allowed_uid)
{
	return (peer_uid == 0 || peer_uid == allowed_uid);
}

static bool se_write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0;

	while (off < len)
	{
		ssize_t w = write(fd, p + off, len - off);
		if (w < 0)
		{
			if (errno == EINTR)
			{
				continue;
			}
			return false;
		}
		off += (size_t)w;
	}
	return true;
}

static bool se_read_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t off = 0;

	while (off < len)
	{
		ssize_t r = read(fd, p + off, len - off);
		if (r < 0)
		{
			if (errno == EINTR)
			{
				continue;
			}
			return false;
		}
		if (r == 0)
		{
			return false;
		}
		off += (size_t)r;
	}
	return true;
}

bool SeHelperWriteMessage(int sock_fd, const SeHelperMessageHeader *hdr, const void *payload, int pass_fd)
{
	struct msghdr msg;
	struct iovec iov;
	uint8_t cbuf[CMSG_SPACE(sizeof(int))];
	SeHelperMessageHeader local_hdr;

	if (sock_fd < 0 || hdr == NULL || hdr->payload_len > SE_HELPER_MAX_PAYLOAD)
	{
		return false;
	}
	if (hdr->payload_len > 0 && payload == NULL)
	{
		return false;
	}

	local_hdr = *hdr;
	memset(&msg, 0, sizeof(msg));
	memset(cbuf, 0, sizeof(cbuf));
	iov.iov_base = &local_hdr;
	iov.iov_len = sizeof(local_hdr);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	if (pass_fd >= 0)
	{
		struct cmsghdr *cmsg;
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));
	}

	for (;;)
	{
		ssize_t s = sendmsg(sock_fd, &msg, 0);
		if (s < 0 && errno == EINTR)
		{
			continue;
		}
		if (s != (ssize_t)sizeof(local_hdr))
		{
			return false;
		}
		break;
	}

	if (local_hdr.payload_len > 0)
	{
		if (!se_write_all(sock_fd, payload, local_hdr.payload_len))
		{
			return false;
		}
	}
	return true;
}

bool SeHelperReadMessage(int sock_fd, SeHelperMessageHeader *out_hdr, void *out_payload, size_t *inout_payload_len, int *out_fd)
{
	struct msghdr msg;
	struct iovec iov;
	uint8_t cbuf[CMSG_SPACE(sizeof(int))];
	struct cmsghdr *cmsg;
	size_t cap;

	if (sock_fd < 0 || out_hdr == NULL || inout_payload_len == NULL)
	{
		return false;
	}
	if (out_fd != NULL)
	{
		*out_fd = -1;
	}

	memset(out_hdr, 0, sizeof(*out_hdr));
	memset(&msg, 0, sizeof(msg));
	memset(cbuf, 0, sizeof(cbuf));
	iov.iov_base = out_hdr;
	iov.iov_len = sizeof(*out_hdr);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);

	for (;;)
	{
		ssize_t r = recvmsg(sock_fd, &msg, MSG_WAITALL);
		if (r < 0 && errno == EINTR)
		{
			continue;
		}
		if (r != (ssize_t)sizeof(*out_hdr))
		{
			return false;
		}
		break;
	}

	for (cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg))
	{
		if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
			cmsg->cmsg_len >= CMSG_LEN(sizeof(int)))
		{
			int recvd = -1;
			memcpy(&recvd, CMSG_DATA(cmsg), sizeof(int));
			if (out_fd != NULL)
			{
				*out_fd = recvd;
			}
			else if (recvd >= 0)
			{
				close(recvd);
			}
			break;
		}
	}

	if (out_hdr->magic != SE_HELPER_IPC_MAGIC ||
		out_hdr->version != SE_HELPER_IPC_VERSION ||
		out_hdr->payload_len > SE_HELPER_MAX_PAYLOAD)
	{
		if (out_fd != NULL && *out_fd >= 0)
		{
			close(*out_fd);
			*out_fd = -1;
		}
		return false;
	}

	cap = *inout_payload_len;
	if (out_hdr->payload_len > cap || (out_hdr->payload_len > 0 && out_payload == NULL))
	{
		if (out_fd != NULL && *out_fd >= 0)
		{
			close(*out_fd);
			*out_fd = -1;
		}
		return false;
	}

	if (out_hdr->payload_len > 0)
	{
		if (!se_read_all(sock_fd, out_payload, out_hdr->payload_len))
		{
			if (out_fd != NULL && *out_fd >= 0)
			{
				close(*out_fd);
				*out_fd = -1;
			}
			return false;
		}
	}
	*inout_payload_len = out_hdr->payload_len;
	return true;
}

static bool se_spawn_tool(const char *abs_path, char *const argv[], const char *stdin_data,
	char *stdout_buf, size_t stdout_cap)
{
	int in_pipe[2] = {-1, -1};
	int out_pipe[2] = {-1, -1};
	posix_spawn_file_actions_t actions;
	pid_t pid = -1;
	int rc;
	int status = 0;
	char *const clean_env[] = {
		"PATH=/sbin:/usr/sbin:/bin:/usr/bin",
		NULL
	};

	if (abs_path == NULL || argv == NULL)
	{
		return false;
	}
	if (stdin_data != NULL && pipe(in_pipe) != 0)
	{
		return false;
	}
	if (stdout_buf != NULL && stdout_cap > 0)
	{
		stdout_buf[0] = '\0';
		if (pipe(out_pipe) != 0)
		{
			if (in_pipe[0] >= 0) { close(in_pipe[0]); close(in_pipe[1]); }
			return false;
		}
	}

	posix_spawn_file_actions_init(&actions);
	if (stdin_data != NULL)
	{
		posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO);
		posix_spawn_file_actions_addclose(&actions, in_pipe[0]);
		posix_spawn_file_actions_addclose(&actions, in_pipe[1]);
	}
	else
	{
		posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
	}
	if (stdout_buf != NULL && stdout_cap > 0)
	{
		posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
		posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDERR_FILENO);
		posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
		posix_spawn_file_actions_addclose(&actions, out_pipe[1]);
	}

	rc = posix_spawn(&pid, abs_path, &actions, NULL, argv, clean_env);
	posix_spawn_file_actions_destroy(&actions);

	if (in_pipe[0] >= 0) close(in_pipe[0]);
	if (out_pipe[1] >= 0) close(out_pipe[1]);

	if (rc != 0)
	{
		if (in_pipe[1] >= 0) close(in_pipe[1]);
		if (out_pipe[0] >= 0) close(out_pipe[0]);
		return false;
	}

	if (stdin_data != NULL)
	{
		(void)se_write_all(in_pipe[1], stdin_data, strlen(stdin_data));
		close(in_pipe[1]);
	}

	if (stdout_buf != NULL && stdout_cap > 0)
	{
		size_t used = 0;
		while (used + 1 < stdout_cap)
		{
			ssize_t r = read(out_pipe[0], stdout_buf + used, stdout_cap - 1 - used);
			if (r < 0 && errno == EINTR)
			{
				continue;
			}
			if (r <= 0)
			{
				break;
			}
			used += (size_t)r;
		}
		stdout_buf[used] = '\0';
		close(out_pipe[0]);
	}

	while (waitpid(pid, &status, 0) < 0)
	{
		if (errno != EINTR)
		{
			return false;
		}
	}
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool se_open_darwin_utun(int *out_fd, char out_ifname[16])
{
	int fd;
	struct ctl_info info;
	struct sockaddr_ctl sc;
	socklen_t ifname_len = 16;

	if (out_fd == NULL || out_ifname == NULL)
	{
		return false;
	}
	*out_fd = -1;
	memset(out_ifname, 0, 16);

	fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	if (fd < 0)
	{
		return false;
	}

	memset(&info, 0, sizeof(info));
	snprintf(info.ctl_name, sizeof(info.ctl_name), "%s", UTUN_CONTROL_NAME);
	if (ioctl(fd, CTLIOCGINFO, &info) != 0)
	{
		close(fd);
		return false;
	}

	memset(&sc, 0, sizeof(sc));
	sc.sc_len = sizeof(sc);
	sc.sc_family = AF_SYSTEM;
	sc.ss_sysaddr = AF_SYS_CONTROL;
	sc.sc_id = info.ctl_id;
	sc.sc_unit = 0; /* Auto-assign next free utunN */

	if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) != 0)
	{
		close(fd);
		return false;
	}

	if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, out_ifname, &ifname_len) != 0 ||
		!SeHelperValidateIfName(out_ifname, true))
	{
		close(fd);
		return false;
	}

	*out_fd = fd;
	return true;
}

static bool se_detect_default_gateway_ipv4(char out_gw[46])
{
	char buf[2048];
	char *line;
	char *saveptr = NULL;
	char *const argv[] = {"/sbin/route", "-n", "get", "default", NULL};

	if (out_gw == NULL)
	{
		return false;
	}
	out_gw[0] = '\0';

	if (!se_spawn_tool("/sbin/route", argv, NULL, buf, sizeof(buf)))
	{
		return false;
	}

	for (line = strtok_r(buf, "\n", &saveptr); line != NULL; line = strtok_r(NULL, "\n", &saveptr))
	{
		char *p = line;
		while (*p == ' ' || *p == '\t') p++;
		if (strncmp(p, "gateway:", 8) == 0)
		{
			char *val = p + 8;
			char *end;
			while (*val == ' ' || *val == '\t') val++;
			end = val + strlen(val);
			while (end > val && (end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t'))
			{
				*(--end) = '\0';
			}
			if (se_parse_strict_ipv4(val, NULL))
			{
				snprintf(out_gw, 46, "%s", val);
				return true;
			}
		}
	}
	return false;
}

static bool se_clear_routes_internal(bool dry_run)
{
	if (!dry_run && g_route_state.active)
	{
		if (g_route_state.has_default_routes)
		{
			char *const r1[] = {"/sbin/route", "-n", "delete", "-net", "0.0.0.0/1", NULL};
			char *const r2[] = {"/sbin/route", "-n", "delete", "-net", "128.0.0.0/1", NULL};
			(void)se_spawn_tool("/sbin/route", r1, NULL, NULL, 0);
			(void)se_spawn_tool("/sbin/route", r2, NULL, NULL, 0);
		}
		if (g_route_state.has_ipv6_default_routes)
		{
			char *const r6a[] = {"/sbin/route", "-n", "delete", "-inet6", "::/1", NULL};
			char *const r6b[] = {"/sbin/route", "-n", "delete", "-inet6", "8000::/1", NULL};
			(void)se_spawn_tool("/sbin/route", r6a, NULL, NULL, 0);
			(void)se_spawn_tool("/sbin/route", r6b, NULL, NULL, 0);
		}
		if (g_route_state.has_host_route && g_route_state.vpn_server_ipv4[0] != '\0')
		{
			char *const rh[] = {"/sbin/route", "-n", "delete", "-host", g_route_state.vpn_server_ipv4, NULL};
			(void)se_spawn_tool("/sbin/route", rh, NULL, NULL, 0);
		}
		if (g_route_state.has_dns_override)
		{
			char scutil_cmd[256];
			char *const sc_argv[] = {"/usr/sbin/scutil", NULL};
			snprintf(scutil_cmd, sizeof(scutil_cmd), "remove %s\nquit\n", SE_HELPER_DNS_SERVICE_KEY);
			(void)se_spawn_tool("/usr/sbin/scutil", sc_argv, scutil_cmd, NULL, 0);
		}
	}
	memset(&g_route_state, 0, sizeof(g_route_state));
	g_route_owner_pid = -1;
	return true;
}

static bool se_apply_routes_internal(const SeHelperRouteConfig *cfg, bool dry_run)
{
	char mtu_str[16];
	char orig_gw[46] = {0};

	if (!SeHelperValidateIpRoute(cfg))
	{
		return false;
	}
	if (dry_run)
	{
		return true;
	}

	(void)se_clear_routes_internal(false);

	snprintf(mtu_str, sizeof(mtu_str), "%u", (unsigned int)cfg->mtu);
	{
		char *const ifcfg_argv[] = {
			"/sbin/ifconfig",
			(char *)cfg->ifname,
			"inet",
			(char *)cfg->local_ipv4,
			(char *)cfg->gateway_ipv4,
			"netmask",
			(char *)cfg->netmask_ipv4,
			"mtu",
			mtu_str,
			"up",
			NULL
		};
		if (!se_spawn_tool("/sbin/ifconfig", ifcfg_argv, NULL, NULL, 0))
		{
			return false;
		}
	}

	memset(&g_route_state, 0, sizeof(g_route_state));
	g_route_state.active = true;
	g_route_owner_pid = g_current_client_pid;
	snprintf(g_route_state.ifname, sizeof(g_route_state.ifname), "%s", cfg->ifname);
	snprintf(g_route_state.vpn_server_ipv4, sizeof(g_route_state.vpn_server_ipv4), "%s", cfg->vpn_server_ipv4);

	if (cfg->has_ipv6 && cfg->local_ipv6[0] != '\0')
	{
		char prefix_str[16];
		snprintf(prefix_str, sizeof(prefix_str), "%u", (unsigned int)cfg->ipv6_prefix_len);
		char *const if6_argv[] = {
			"/sbin/ifconfig",
			(char *)cfg->ifname,
			"inet6",
			(char *)cfg->local_ipv6,
			"prefixlen",
			prefix_str,
			NULL
		};
		(void)se_spawn_tool("/sbin/ifconfig", if6_argv, NULL, NULL, 0);
	}

	if (cfg->set_default_route)
	{
		if (se_detect_default_gateway_ipv4(orig_gw))
		{
			char *const host_argv[] = {
				"/sbin/route", "-n", "add", "-host",
				(char *)cfg->vpn_server_ipv4, orig_gw, NULL
			};
			if (se_spawn_tool("/sbin/route", host_argv, NULL, NULL, 0))
			{
				g_route_state.has_host_route = true;
				snprintf(g_route_state.orig_gateway_ipv4, sizeof(g_route_state.orig_gateway_ipv4), "%s", orig_gw);
			}
		}

		{
			char *const r1[] = {"/sbin/route", "-n", "add", "-net", "0.0.0.0/1", "-interface", (char *)cfg->ifname, NULL};
			char *const r2[] = {"/sbin/route", "-n", "add", "-net", "128.0.0.0/1", "-interface", (char *)cfg->ifname, NULL};
			if (!se_spawn_tool("/sbin/route", r1, NULL, NULL, 0) ||
				!se_spawn_tool("/sbin/route", r2, NULL, NULL, 0))
			{
				(void)se_clear_routes_internal(false);
				return false;
			}
			g_route_state.has_default_routes = true;
		}

		if (cfg->has_ipv6 && cfg->local_ipv6[0] != '\0')
		{
			char *const r6a[] = {"/sbin/route", "-n", "add", "-inet6", "::/1", "-interface", (char *)cfg->ifname, NULL};
			char *const r6b[] = {"/sbin/route", "-n", "add", "-inet6", "8000::/1", "-interface", (char *)cfg->ifname, NULL};
			if (se_spawn_tool("/sbin/route", r6a, NULL, NULL, 0) &&
				se_spawn_tool("/sbin/route", r6b, NULL, NULL, 0))
			{
				g_route_state.has_ipv6_default_routes = true;
			}
		}
	}

	if (cfg->dns1_ipv4[0] != '\0' || (cfg->has_ipv6 && cfg->dns_ipv6[0] != '\0'))
	{
		char scutil_cmd[512];
		char *const sc_argv[] = {"/usr/sbin/scutil", NULL};
		char dns_list[256] = {0};
		size_t used = 0;

		if (cfg->dns1_ipv4[0] != '\0')
		{
			used += (size_t)snprintf(dns_list + used, sizeof(dns_list) - used, " %s", cfg->dns1_ipv4);
		}
		if (cfg->dns2_ipv4[0] != '\0' && used < sizeof(dns_list))
		{
			used += (size_t)snprintf(dns_list + used, sizeof(dns_list) - used, " %s", cfg->dns2_ipv4);
		}
		if (cfg->has_ipv6 && cfg->dns_ipv6[0] != '\0' && used < sizeof(dns_list))
		{
			used += (size_t)snprintf(dns_list + used, sizeof(dns_list) - used, " %s", cfg->dns_ipv6);
		}

		snprintf(scutil_cmd, sizeof(scutil_cmd),
			"d.init\n"
			"d.add ServerAddresses *%s\n"
			"d.add SupplementalMatchDomains * \"\"\n"
			"d.add SupplementalMatchOrders * 1\n"
			"set %s\n"
			"quit\n",
			dns_list, SE_HELPER_DNS_SERVICE_KEY);
		if (se_spawn_tool("/usr/sbin/scutil", sc_argv, scutil_cmd, NULL, 0))
		{
			g_route_state.has_dns_override = true;
		}
	}

	return true;
}

static bool se_disable_port_fwd_internal(bool dry_run)
{
	if (!dry_run && g_pf_anchor_active)
	{
		char *const pf_flush[] = {"/sbin/pfctl", "-a", SE_HELPER_PF_ANCHOR, "-F", "all", NULL};
		(void)se_spawn_tool("/sbin/pfctl", pf_flush, NULL, NULL, 0);
		if (g_pf_enable_token[0] != '\0')
		{
			char *const pf_release[] = {"/sbin/pfctl", "-X", g_pf_enable_token, NULL};
			(void)se_spawn_tool("/sbin/pfctl", pf_release, NULL, NULL, 0);
			g_pf_enable_token[0] = '\0';
		}
	}
	g_pf_anchor_active = false;
	g_pf_owner_pid = -1;
	return true;
}

static bool se_enable_port_fwd_internal(const SeHelperPortForwardRequest *req, bool dry_run)
{
	char rules[1024];

	if (!SeHelperFormatPfAnchorRules(req, rules, sizeof(rules)))
	{
		return false;
	}
	if (dry_run)
	{
		return true;
	}

	{
		char *const pf_load[] = {"/sbin/pfctl", "-a", SE_HELPER_PF_ANCHOR, "-f", "-", NULL};
		char *const pf_enable[] = {"/sbin/pfctl", "-E", NULL};
		char pf_out[512] = {0};

		if (!se_spawn_tool("/sbin/pfctl", pf_load, rules, NULL, 0))
		{
			return false;
		}
		if (g_pf_enable_token[0] == '\0' &&
			se_spawn_tool("/sbin/pfctl", pf_enable, NULL, pf_out, sizeof(pf_out)))
		{
			const char *tok = strstr(pf_out, "Token :");
			if (tok != NULL)
			{
				tok += 7;
				while (*tok == ' ' || *tok == '\t') tok++;
				size_t i = 0;
				while (isdigit((unsigned char)tok[i]) && i + 1 < sizeof(g_pf_enable_token))
				{
					g_pf_enable_token[i] = tok[i];
					i++;
				}
				g_pf_enable_token[i] = '\0';
			}
		}
		g_pf_anchor_active = true;
		g_pf_owner_pid = g_current_client_pid;
	}
	return true;
}

bool SeHelperProcessOneClientRequest(int client_fd, uid_t peer_uid, bool dry_run)
{
	SeHelperMessageHeader req_hdr;
	SeHelperMessageHeader resp_hdr;
	uint8_t req_buf[SE_HELPER_MAX_PAYLOAD];
	size_t req_len = sizeof(req_buf);
	int recvd_fd = -1;

	memset(req_buf, 0, sizeof(req_buf));
	if (!SeHelperReadMessage(client_fd, &req_hdr, req_buf, &req_len, &recvd_fd))
	{
		return false;
	}
	if (recvd_fd >= 0)
	{
		close(recvd_fd);
	}

	memset(&resp_hdr, 0, sizeof(resp_hdr));
	resp_hdr.magic = SE_HELPER_IPC_MAGIC;
	resp_hdr.version = SE_HELPER_IPC_VERSION;
	resp_hdr.cmd = req_hdr.cmd;
	resp_hdr.status = SE_HELPER_STATUS_OK;

	switch (req_hdr.cmd)
	{
	case SE_HELPER_CMD_PING:
	{
		SeHelperPingResponse pong;
		if (req_len != 0)
		{
			resp_hdr.status = SE_HELPER_STATUS_INVALID_ARG;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		memset(&pong, 0, sizeof(pong));
		pong.version = SE_HELPER_IPC_VERSION;
		pong.helper_pid = (uint32_t)getpid();
		pong.helper_euid = (uint32_t)geteuid();
		pong.peer_uid = (uint32_t)peer_uid;
		resp_hdr.payload_len = sizeof(pong);
		return SeHelperWriteMessage(client_fd, &resp_hdr, &pong, -1);
	}

	case SE_HELPER_CMD_OPEN_UTUN:
	{
		SeHelperOpenUtunResponse out;
		int utun_fd = -1;
		bool ok;

		if (req_len != 0)
		{
			resp_hdr.status = SE_HELPER_STATUS_INVALID_ARG;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		if (dry_run)
		{
			resp_hdr.status = SE_HELPER_STATUS_EXEC_FAILED;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		memset(&out, 0, sizeof(out));
		if (!se_open_darwin_utun(&utun_fd, out.ifname))
		{
			resp_hdr.status = SE_HELPER_STATUS_EXEC_FAILED;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		resp_hdr.payload_len = sizeof(out);
		ok = SeHelperWriteMessage(client_fd, &resp_hdr, &out, utun_fd);
		close(utun_fd);
		return ok;
	}

	case SE_HELPER_CMD_APPLY_ROUTES:
	{
		SeHelperRouteConfig cfg;
		if (req_len != sizeof(cfg))
		{
			resp_hdr.status = SE_HELPER_STATUS_INVALID_ARG;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		memcpy(&cfg, req_buf, sizeof(cfg));
		if (!SeHelperValidateIpRoute(&cfg))
		{
			resp_hdr.status = SE_HELPER_STATUS_INVALID_ARG;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		if (!se_apply_routes_internal(&cfg, dry_run))
		{
			resp_hdr.status = SE_HELPER_STATUS_EXEC_FAILED;
		}
		return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
	}

	case SE_HELPER_CMD_CLEAR_ROUTES:
	{
		if (req_len != 0)
		{
			resp_hdr.status = SE_HELPER_STATUS_INVALID_ARG;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		(void)se_clear_routes_internal(dry_run);
		return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
	}

	case SE_HELPER_CMD_ENABLE_PORT_FWD:
	{
		SeHelperPortForwardRequest fwd;
		if (req_len != sizeof(fwd))
		{
			resp_hdr.status = SE_HELPER_STATUS_INVALID_ARG;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		memcpy(&fwd, req_buf, sizeof(fwd));
		if (!SeHelperValidatePortForward(&fwd))
		{
			resp_hdr.status = SE_HELPER_STATUS_INVALID_ARG;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		if (!se_enable_port_fwd_internal(&fwd, dry_run))
		{
			resp_hdr.status = SE_HELPER_STATUS_EXEC_FAILED;
		}
		return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
	}

	case SE_HELPER_CMD_DISABLE_PORT_FWD:
	{
		if (req_len != 0)
		{
			resp_hdr.status = SE_HELPER_STATUS_INVALID_ARG;
			return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
		}
		(void)se_disable_port_fwd_internal(dry_run);
		return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
	}

	default:
		resp_hdr.status = SE_HELPER_STATUS_INVALID_ARG;
		return SeHelperWriteMessage(client_fd, &resp_hdr, NULL, -1);
	}
}

#ifndef SE_HELPER_NO_MAIN
static void se_handle_signal(int sig)
{
	(void)sig;
	g_stop_requested = 1;
}

static uid_t se_detect_console_uid(void)
{
	struct stat st;
	if (stat("/dev/console", &st) == 0)
	{
		return st.st_uid;
	}
	return getuid();
}

int main(int argc, char **argv)
{
	const char *socket_path = SE_HELPER_DEFAULT_SOCKET_PATH;
	uid_t allowed_uid = se_detect_console_uid();
	bool allowed_uid_explicit = false;
	struct sockaddr_un addr;
	int srv_fd = -1;
	int i;

	for (i = 1; i < argc; i++)
	{
		if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc)
		{
			socket_path = argv[++i];
		}
		else if (strcmp(argv[i], "--allowed-uid") == 0 && i + 1 < argc)
		{
			char *endptr = NULL;
			unsigned long parsed = strtoul(argv[++i], &endptr, 10);
			if (endptr == NULL || *endptr != '\0')
			{
				fprintf(stderr, "Invalid --allowed-uid value\n");
				return 2;
			}
			allowed_uid = (uid_t)parsed;
			allowed_uid_explicit = true;
		}
		else
		{
			fprintf(stderr, "Unknown argument: %s\n", argv[i]);
			return 2;
		}
	}

	if (strlen(socket_path) >= sizeof(addr.sun_path))
	{
		fprintf(stderr, "Socket path too long\n");
		return 2;
	}

	{
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = se_handle_signal;
		sigemptyset(&sa.sa_mask);
		sa.sa_flags = 0; /* Do not set SA_RESTART so accept() wakes immediately */
		(void)sigaction(SIGINT, &sa, NULL);
		(void)sigaction(SIGTERM, &sa, NULL);
	}
	signal(SIGPIPE, SIG_IGN);

	srv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (srv_fd < 0)
	{
		perror("socket");
		return 1;
	}

	(void)unlink(socket_path);
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

	if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0)
	{
		perror("bind");
		close(srv_fd);
		return 1;
	}

	if (allowed_uid_explicit)
	{
		if (chown(socket_path, allowed_uid, (gid_t)-1) == 0)
		{
			(void)chmod(socket_path, 0600);
		}
		else
		{
			(void)chmod(socket_path, 0600);
		}
	}
	else
	{
		/*
		 * LaunchDaemon starts before console login when /dev/console is still root (0).
		 * Allow filesystem connect and enforce live console UID via LOCAL_PEERCRED in accept().
		 */
		(void)chmod(socket_path, 0666);
	}

	if (listen(srv_fd, 8) != 0)
	{
		perror("listen");
		(void)unlink(socket_path);
		close(srv_fd);
		return 1;
	}

	while (!g_stop_requested)
	{
		struct pollfd pfd;
		int poll_rc;
		int timeout_ms = (g_route_state.active || g_pf_anchor_active) ? 1000 : -1;

		pfd.fd = srv_fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		poll_rc = poll(&pfd, 1, timeout_ms);
		if (poll_rc == 0)
		{
			if (g_route_state.active && g_route_owner_pid > 0 &&
				kill(g_route_owner_pid, 0) != 0 && errno == ESRCH)
			{
				(void)se_clear_routes_internal(false);
			}
			if (g_pf_anchor_active && g_pf_owner_pid > 0 &&
				kill(g_pf_owner_pid, 0) != 0 && errno == ESRCH)
			{
				(void)se_disable_port_fwd_internal(false);
			}
			continue;
		}
		if (poll_rc < 0)
		{
			if (errno == EINTR)
			{
				continue;
			}
			break;
		}

		int client_fd = accept(srv_fd, NULL, NULL);
		struct xucred peer;
		socklen_t peer_len = sizeof(peer);
		pid_t peer_pid = -1;
		socklen_t pid_len = sizeof(peer_pid);
		uid_t effective_allowed = allowed_uid_explicit ? allowed_uid : se_detect_console_uid();

		if (client_fd < 0)
		{
			if (errno == EINTR)
			{
				continue;
			}
			break;
		}

		memset(&peer, 0, sizeof(peer));
		if (getsockopt(client_fd, SOL_LOCAL, LOCAL_PEERCRED, &peer, &peer_len) != 0 ||
			peer.cr_version != XUCRED_VERSION ||
			!SeHelperIsPeerAuthorized(peer.cr_uid, effective_allowed))
		{
			close(client_fd);
			continue;
		}

		if (getsockopt(client_fd, SOL_LOCAL, LOCAL_PEERPID, &peer_pid, &pid_len) == 0 && peer_pid > 0)
		{
			g_current_client_pid = peer_pid;
		}
		else
		{
			g_current_client_pid = -1;
		}

		{
			struct timeval tv;
			tv.tv_sec = 5;
			tv.tv_usec = 0;
			(void)setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
			(void)setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
		}

		while (!g_stop_requested && SeHelperProcessOneClientRequest(client_fd, peer.cr_uid, false))
		{
		}
		g_current_client_pid = -1;
		close(client_fd);
	}

	(void)se_disable_port_fwd_internal(false);
	(void)se_clear_routes_internal(false);
	(void)unlink(socket_path);
	close(srv_fd);
	return 0;
}
#endif /* SE_HELPER_NO_MAIN */

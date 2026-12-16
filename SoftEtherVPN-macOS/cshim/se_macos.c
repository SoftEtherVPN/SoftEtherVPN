#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "se_macos.h"

#include "Mayaqua/Mayaqua.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Object.h"
#include "Mayaqua/Str.h"
#include "Mayaqua/Internat.h"
#include "Mayaqua/FileIO.h"
#include "Mayaqua/Encrypt.h"
#include "Mayaqua/Tick64.h"
#include "Mayaqua/Network.h"
#include "Mayaqua/HTTP.h"
#include "Mayaqua/Pack.h"
#include "Mayaqua/Table.h"

#include "Cedar/Cedar.h"
#include "Cedar/Account.h"
#include "Cedar/Admin.h"
#include "Cedar/Client.h"
#include "Cedar/Connection.h"
#include "Cedar/DDNS.h"
#include "Cedar/Hub.h"
#include "Cedar/Listener.h"
#include "Cedar/Logging.h"
#include "Cedar/Nat.h"
#include "Cedar/Proto.h"
#include "Cedar/Proto_IPsec.h"
#include "Cedar/Proto_OpenVPN.h"
#include "Cedar/Remote.h"
#include "Cedar/Server.h"
#include "Cedar/Session.h"
#include "Cedar/Virtual.h"
#include "Cedar/VLanMacOS.h"
#include "Cedar/Wpc.h"

/* =========================================================================
 * Internal State & Lock Hierarchy:
 *   g_api_lock -> g_client_tls_lock / g_hook_lock -> g_err_lock
 * Blocking operations (StopSession, VLanMacOSFree, SiReleaseServer) NEVER
 * run while holding g_api_lock, and callbacks only acquire leaf locks.
 * ========================================================================= */

static pthread_mutex_t g_api_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_client_tls_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_err_lock = PTHREAD_MUTEX_INITIALIZER;

static bool g_initialized = false;
static char g_config_dir[PATH_MAX];
static uint32_t g_last_error = 0;
static char g_last_error_msg[256];

struct SeMacPack {
	PACK *pack;
	bool borrowed;
};

typedef struct SeMacClientContext {
	bool started;
	CEDAR *cedar;
	SESSION *session;
	VLAN_MACOS *vlan;
	ACCOUNT *account;
	int32_t tun_fd;
	uint64_t connected_since_ms;
	uint32_t dhcp_timeout_ms;
	bool disconnecting;

	/* TLS policy protected by g_client_tls_lock during handshake */
	bool verify_server_cert;
	bool allow_insecure_self_signed;
	bool has_custom_ca;
	bool has_pinned_server_sha1;
	uint8_t pinned_server_sha1[SE_MAC_SHA1_SIZE];
	bool tls_rejected;
	uint32_t tls_reject_err;
	char tls_reject_msg[256];
} SeMacClientContext;

typedef struct SeMacServerContext {
	SERVER *server;
	ADMIN *admin;
	char listen_ip[64];
	uint64_t start_time_ms;
	bool ddns_enabled;
} SeMacServerContext;

typedef struct SeMacHookState {
	SeMacDdnsReqHook ddns_req_hook;
	SeMacDdnsRespHook ddns_resp_hook;
	void *ddns_user_data;

	SeMacOpenVpnPollHook ovpn_poll_hook;
	void *ovpn_user_data;
} SeMacHookState;

static SeMacClientContext g_client = {
	.started = false,
	.tun_fd = -1,
};

static SeMacServerContext g_server = {
	.server = NULL,
	.admin = NULL,
};

static SeMacHookState g_hooks = {0};

/* =========================================================================
 * Utility Helpers
 * ========================================================================= */

static void se_secure_zero(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	while (len-- > 0)
	{
		*p++ = 0;
	}
}

static void se_copy_str(char *dst, size_t dst_size, const char *src)
{
	if (dst == NULL || dst_size == 0)
	{
		return;
	}
	if (src == NULL)
	{
		dst[0] = '\0';
		return;
	}
	snprintf(dst, dst_size, "%s", src);
}

static bool se_consttime_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t diff = 0;
	size_t i;
	if (a == NULL || b == NULL)
	{
		return false;
	}
	for (i = 0; i < len; i++)
	{
		diff |= (uint8_t)(a[i] ^ b[i]);
	}
	return diff == 0;
}

static void se_set_error(uint32_t code, const char *msg, char *err_buf, size_t err_buf_size)
{
	pthread_mutex_lock(&g_err_lock);
	g_last_error = code;
	se_copy_str(g_last_error_msg, sizeof(g_last_error_msg), msg != NULL ? msg : "");
	pthread_mutex_unlock(&g_err_lock);

	if (err_buf != NULL && err_buf_size > 0)
	{
		se_copy_str(err_buf, err_buf_size, msg != NULL ? msg : "");
	}
}

static void se_clear_error(void)
{
	pthread_mutex_lock(&g_err_lock);
	g_last_error = 0;
	g_last_error_msg[0] = '\0';
	pthread_mutex_unlock(&g_err_lock);
}

static void se_set_cedar_error(uint32_t code, const char *prefix, char *err_buf, size_t err_buf_size)
{
	char err_str[192];
	char full_msg[256];
	wchar_t *werr = GetUniErrorStr(code);

	err_str[0] = '\0';
	if (werr != NULL)
	{
		UniToStr(err_str, sizeof(err_str), werr);
	}
	if (prefix != NULL && prefix[0] != '\0')
	{
		snprintf(full_msg, sizeof(full_msg), "%s (err=%u: %s)", prefix, code, err_str);
	}
	else
	{
		snprintf(full_msg, sizeof(full_msg), "Error %u: %s", code, err_str);
	}
	se_set_error(code, full_msg, err_buf, err_buf_size);
}

static bool se_valid_str_bounded(const char *s, size_t max_len, bool allow_empty)
{
	size_t len;
	if (s == NULL)
	{
		return false;
	}
	len = strnlen(s, max_len + 1);
	if (len > max_len)
	{
		return false;
	}
	if (!allow_empty && len == 0)
	{
		return false;
	}
	return true;
}

static bool se_mkdir_p(const char *path, mode_t mode)
{
	char tmp[PATH_MAX];
	size_t len;
	char *p;

	if (path == NULL || path[0] == '\0')
	{
		return false;
	}
	len = strnlen(path, sizeof(tmp));
	if (len == 0 || len >= sizeof(tmp))
	{
		return false;
	}

	memcpy(tmp, path, len + 1);
	while (len > 1 && tmp[len - 1] == '/')
	{
		tmp[--len] = '\0';
	}

	for (p = tmp + 1; *p != '\0'; p++)
	{
		if (*p == '/')
		{
			*p = '\0';
			if (mkdir(tmp, mode) != 0 && errno != EEXIST)
			{
				return false;
			}
			*p = '/';
		}
	}

	if (mkdir(tmp, mode) != 0 && errno != EEXIST)
	{
		return false;
	}

	struct stat st;
	if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode))
	{
		return false;
	}
	return true;
}

static void se_ip_to_str(const IP *ip, char *out_buf, size_t out_buf_size)
{
	if (out_buf == NULL || out_buf_size == 0)
	{
		return;
	}
	out_buf[0] = '\0';
	if (ip == NULL || IsZeroIP((IP *)ip))
	{
		return;
	}
	IPToStr(out_buf, (UINT)out_buf_size, (IP *)ip);
}

static bool se_parse_optional_ipv4(const char *str, IP *out_ip, bool *out_present)
{
	struct in_addr addr;
	if (out_present != NULL)
	{
		*out_present = false;
	}
	if (str == NULL || str[0] == '\0')
	{
		return true;
	}
	if (strnlen(str, 32) >= 16)
	{
		return false;
	}
	if (inet_pton(AF_INET, str, &addr) != 1)
	{
		return false;
	}
	Zero(out_ip, sizeof(IP));
	UINTToIP(out_ip, addr.s_addr);
	if (out_present != NULL)
	{
		*out_present = true;
	}
	return true;
}

static bool se_parse_ipv4_cidr_strict(const char *cidr, UINT *out_ip_net, UINT *out_mask_net)
{
	char ip_part[32];
	const char *slash;
	struct in_addr in_ip;

	if (out_ip_net == NULL || out_mask_net == NULL)
	{
		return false;
	}

	if (cidr == NULL || cidr[0] == '\0')
	{
		*out_ip_net = 0;
		*out_mask_net = 0;
		return true;
	}

	if (strnlen(cidr, 64) >= 64)
	{
		return false;
	}

	for (const char *c = cidr; *c != '\0'; c++)
	{
		if (isspace((unsigned char)*c))
		{
			return false;
		}
	}

	slash = strchr(cidr, '/');
	if (slash == NULL)
	{
		if (strlen(cidr) >= sizeof(ip_part))
		{
			return false;
		}
		se_copy_str(ip_part, sizeof(ip_part), cidr);
		if (inet_pton(AF_INET, ip_part, &in_ip) != 1)
		{
			return false;
		}
		*out_ip_net = in_ip.s_addr;
		*out_mask_net = (in_ip.s_addr == 0) ? 0U : 0xffffffffU;
		return true;
	}

	size_t ip_len = (size_t)(slash - cidr);
	const char *mask_part = slash + 1;
	if (ip_len == 0 || ip_len >= sizeof(ip_part) || mask_part[0] == '\0')
	{
		return false;
	}
	if (strchr(mask_part, '/') != NULL)
	{
		return false;
	}

	memcpy(ip_part, cidr, ip_len);
	ip_part[ip_len] = '\0';
	if (inet_pton(AF_INET, ip_part, &in_ip) != 1)
	{
		return false;
	}

	if (strchr(mask_part, '.') != NULL)
	{
		struct in_addr in_mask;
		uint32_t m_host;
		uint32_t inv;
		if (inet_pton(AF_INET, mask_part, &in_mask) != 1)
		{
			return false;
		}
		m_host = ntohl(in_mask.s_addr);
		inv = ~m_host;
		if ((inv & (inv + 1U)) != 0U)
		{
			return false;
		}
		if (m_host == 0U && in_ip.s_addr != 0U)
		{
			return false;
		}
		*out_ip_net = in_ip.s_addr;
		*out_mask_net = in_mask.s_addr;
		return true;
	}

	/* CIDR prefix length 0..32 */
	size_t mlen = strlen(mask_part);
	if (mlen == 0 || mlen > 2)
	{
		return false;
	}
	for (size_t i = 0; i < mlen; i++)
	{
		if (!isdigit((unsigned char)mask_part[i]))
		{
			return false;
		}
	}
	unsigned long prefix = strtoul(mask_part, NULL, 10);
	if (prefix > 32UL)
	{
		return false;
	}
	if (prefix == 0UL && in_ip.s_addr != 0U)
	{
		return false;
	}

	uint32_t m_host = (prefix == 0UL) ? 0U : (0xffffffffU << (32U - (uint32_t)prefix));
	*out_ip_net = in_ip.s_addr;
	*out_mask_net = htonl(m_host);
	return true;
}

static void se_fill_access_from_rule(const SeMacAclRule *rule, ACCESS *dst)
{
	UINT src_ip = 0, src_mask = 0;
	UINT dst_ip = 0, dst_mask = 0;

	Zero(dst, sizeof(ACCESS));
	(void)se_parse_ipv4_cidr_strict(rule->src_cidr, &src_ip, &src_mask);
	(void)se_parse_ipv4_cidr_strict(rule->dst_cidr, &dst_ip, &dst_mask);

	dst->Active = rule->active;
	dst->Priority = rule->priority;
	dst->Discard = rule->discard;
	dst->SrcIpAddress = src_ip;
	dst->SrcSubnetMask = src_mask;
	dst->DestIpAddress = dst_ip;
	dst->DestSubnetMask = dst_mask;
	dst->Protocol = rule->protocol;
	dst->SrcPortStart = rule->src_port_start;
	dst->SrcPortEnd = rule->src_port_end;
	dst->DestPortStart = rule->dst_port_start;
	dst->DestPortEnd = rule->dst_port_end;
	dst->CheckTcpState = rule->check_tcp_state;
	dst->Established = rule->established;
	dst->IsIPv6 = false;

	if (rule->src_username[0] != '\0')
	{
		StrCpy(dst->SrcUsername, sizeof(dst->SrcUsername), (char *)rule->src_username);
	}
	if (rule->dst_username[0] != '\0')
	{
		StrCpy(dst->DestUsername, sizeof(dst->DestUsername), (char *)rule->dst_username);
	}
	if (rule->note[0] != '\0')
	{
		Utf8ToUni(dst->Note, sizeof(dst->Note), (BYTE *)rule->note, (UINT)strlen(rule->note));
	}
}

static bool se_validate_acl_rule(const SeMacAclRule *rule, size_t idx)
{
	UINT ip_tmp = 0, mask_tmp = 0;
	char msg[160];

	if (rule == NULL)
	{
		se_set_error(ERR_INVALID_PARAMETER, "ACL rule pointer is NULL", NULL, 0);
		return false;
	}
	if (rule->priority == 0)
	{
		snprintf(msg, sizeof(msg), "ACL rule %zu has invalid priority 0", idx);
		se_set_error(ERR_INVALID_PARAMETER, msg, NULL, 0);
		return false;
	}
	if (!se_valid_str_bounded(rule->src_cidr, sizeof(rule->src_cidr) - 1, true) ||
		!se_parse_ipv4_cidr_strict(rule->src_cidr, &ip_tmp, &mask_tmp))
	{
		snprintf(msg, sizeof(msg), "ACL rule %zu has invalid src_cidr", idx);
		se_set_error(ERR_INVALID_PARAMETER, msg, NULL, 0);
		return false;
	}
	if (!se_valid_str_bounded(rule->dst_cidr, sizeof(rule->dst_cidr) - 1, true) ||
		!se_parse_ipv4_cidr_strict(rule->dst_cidr, &ip_tmp, &mask_tmp))
	{
		snprintf(msg, sizeof(msg), "ACL rule %zu has invalid dst_cidr", idx);
		se_set_error(ERR_INVALID_PARAMETER, msg, NULL, 0);
		return false;
	}
	if (rule->src_port_start == 0 && rule->src_port_end != 0)
	{
		snprintf(msg, sizeof(msg), "ACL rule %zu has invalid src port range", idx);
		se_set_error(ERR_INVALID_PARAMETER, msg, NULL, 0);
		return false;
	}
	if (rule->src_port_start != 0 && rule->src_port_end < rule->src_port_start)
	{
		snprintf(msg, sizeof(msg), "ACL rule %zu has src_port_end < src_port_start", idx);
		se_set_error(ERR_INVALID_PARAMETER, msg, NULL, 0);
		return false;
	}
	if (rule->dst_port_start == 0 && rule->dst_port_end != 0)
	{
		snprintf(msg, sizeof(msg), "ACL rule %zu has invalid dst port range", idx);
		se_set_error(ERR_INVALID_PARAMETER, msg, NULL, 0);
		return false;
	}
	if (rule->dst_port_start != 0 && rule->dst_port_end < rule->dst_port_start)
	{
		snprintf(msg, sizeof(msg), "ACL rule %zu has dst_port_end < dst_port_start", idx);
		se_set_error(ERR_INVALID_PARAMETER, msg, NULL, 0);
		return false;
	}
	if ((rule->src_port_start != 0 || rule->dst_port_start != 0) &&
		rule->protocol != 6 && rule->protocol != 17)
	{
		snprintf(msg, sizeof(msg), "ACL rule %zu specifies ports without TCP(6) or UDP(17)", idx);
		se_set_error(ERR_INVALID_PARAMETER, msg, NULL, 0);
		return false;
	}
	if (!se_valid_str_bounded(rule->src_username, sizeof(rule->src_username) - 1, true) ||
		!se_valid_str_bounded(rule->dst_username, sizeof(rule->dst_username) - 1, true) ||
		!se_valid_str_bounded(rule->note, sizeof(rule->note) - 1, true))
	{
		snprintf(msg, sizeof(msg), "ACL rule %zu has unterminated string field", idx);
		se_set_error(ERR_INVALID_PARAMETER, msg, NULL, 0);
		return false;
	}
	return true;
}

static ADMIN *se_new_local_admin(SERVER *s)
{
	ADMIN *a;
	RPC *r;

	if (s == NULL)
	{
		return NULL;
	}

	a = ZeroMalloc(sizeof(ADMIN));
	r = ZeroMalloc(sizeof(RPC));
	r->Lock = NewLock();
	r->Param = a;
	r->ServerMode = true;
	r->ServerAdminMode = true;
	r->IsVpnServer = true;
	StrCpy(r->Name, sizeof(r->Name), "MACOS_SHIM");

	a->Server = s;
	a->ServerAdmin = true;
	a->Rpc = r;
	a->LogFileList = NULL;
	return a;
}

static void se_free_local_admin(ADMIN *a)
{
	if (a == NULL)
	{
		return;
	}
	if (a->Rpc != NULL)
	{
		if (a->Rpc->Lock != NULL)
		{
			DeleteLock(a->Rpc->Lock);
		}
		Free(a->Rpc);
		a->Rpc = NULL;
	}
	Free(a);
}

static LIST *se_parse_pem_cert_list(const char *pem)
{
	BUF *b;
	LIST *list;
	if (pem == NULL || pem[0] == '\0')
	{
		return NULL;
	}
	b = NewBuf();
	WriteBuf(b, (void *)pem, (UINT)strlen(pem));
	SeekBuf(b, 0, 0);
	list = BufToXList(b, true);
	FreeBuf(b);
	if (list != NULL && LIST_NUM(list) == 0)
	{
		FreeXList(list);
		return NULL;
	}
	return list;
}

/* =========================================================================
 * Lifecycle
 * ========================================================================= */

bool SeMacInit(const char *config_dir)
{
	char resolved_dir[PATH_MAX];
	char anchor_path[PATH_MAX];
	char hamcore_path[PATH_MAX];
	const char *env_hamcore;
	struct stat st;
	int anchor_fd;
	char *argv_fake[1];

	pthread_mutex_lock(&g_api_lock);
	if (g_initialized)
	{
		se_set_error(ERR_INTERNAL_ERROR, "SeMacInit already initialized", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	if (!se_valid_str_bounded(config_dir, PATH_MAX - 64, false))
	{
		se_set_error(ERR_INVALID_PARAMETER, "config_dir must be a non-empty path", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	if (!se_mkdir_p(config_dir, 0700))
	{
		se_set_error(ERR_INTERNAL_ERROR, "Failed to create config_dir", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	if (realpath(config_dir, resolved_dir) == NULL ||
		strlen(resolved_dir) >= PATH_MAX - 64)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Failed to resolve config_dir", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	snprintf(anchor_path, sizeof(anchor_path), "%s/.se_macos_anchor", resolved_dir);
	anchor_fd = open(anchor_path, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
	if (anchor_fd < 0)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Failed to create anchor file in config_dir", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	close(anchor_fd);

	/* Resolve optional hamcore.se2 without writing outside config_dir */
	hamcore_path[0] = '\0';
	snprintf(hamcore_path, sizeof(hamcore_path), "%s/hamcore.se2", resolved_dir);
	if (stat(hamcore_path, &st) == 0 && S_ISREG(st.st_mode))
	{
		SetHamcorePath(hamcore_path);
	}
	else
	{
		env_hamcore = getenv("SE_HAMCORE_PATH");
		if (env_hamcore != NULL && env_hamcore[0] != '\0' &&
			strlen(env_hamcore) < sizeof(hamcore_path) &&
			stat(env_hamcore, &st) == 0 && S_ISREG(st.st_mode))
		{
			SetHamcorePath((char *)env_hamcore);
		}
		else
		{
			MayaquaMinimalMode();
		}
	}

	argv_fake[0] = anchor_path;
	InitMayaqua(false, false, 1, argv_fake);
	InitCedar();

	se_copy_str(g_config_dir, sizeof(g_config_dir), resolved_dir);
	g_initialized = true;
	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

void SeMacFree(void)
{
	SeMacClientStop();
	SeMacServerStop();

	pthread_mutex_lock(&g_api_lock);
	if (!g_initialized)
	{
		pthread_mutex_unlock(&g_api_lock);
		return;
	}

	pthread_mutex_lock(&g_hook_lock);
	g_hooks.ddns_req_hook = NULL;
	g_hooks.ddns_resp_hook = NULL;
	g_hooks.ddns_user_data = NULL;
	g_hooks.ovpn_poll_hook = NULL;
	g_hooks.ovpn_user_data = NULL;
	pthread_mutex_unlock(&g_hook_lock);

	OvsSetUdpPreSessionHook(NULL, NULL);
	SetDnsProxyVgsHostname("");

	FreeCedar();
	FreeMayaqua();

	g_config_dir[0] = '\0';
	g_initialized = false;
	pthread_mutex_unlock(&g_api_lock);
}

bool SeMacIsInitialized(void)
{
	bool init;
	pthread_mutex_lock(&g_api_lock);
	init = g_initialized;
	pthread_mutex_unlock(&g_api_lock);
	return init;
}

uint32_t SeMacGetLastError(char *err_buf, size_t err_buf_size)
{
	uint32_t code;
	pthread_mutex_lock(&g_err_lock);
	code = g_last_error;
	if (err_buf != NULL && err_buf_size > 0)
	{
		se_copy_str(err_buf, err_buf_size, g_last_error_msg);
	}
	pthread_mutex_unlock(&g_err_lock);
	return code;
}

/* =========================================================================
 * Client
 * ========================================================================= */

static bool se_client_check_cert_proc(SESSION *s, CONNECTION *c, X *server_x, bool *expired)
{
	UCHAR sha1[SHA1_SIZE];
	bool accepted = false;
	bool date_ok;
	bool has_pin;
	uint8_t pin[SE_MAC_SHA1_SIZE];
	bool verify_cert;
	bool allow_insecure;
	bool has_custom_ca;
	bool ca_trusted;
	(void)s;

	if (server_x == NULL)
	{
		return false;
	}

	ca_trusted = (c == NULL || c->Err == ERR_NO_ERROR);
	date_ok = CheckXDateNow(server_x);
	if (expired != NULL)
	{
		*expired = !date_ok;
	}
	if (!date_ok)
	{
		pthread_mutex_lock(&g_client_tls_lock);
		g_client.tls_rejected = true;
		g_client.tls_reject_err = ERR_SERVER_CERT_EXPIRES;
		se_copy_str(g_client.tls_reject_msg, sizeof(g_client.tls_reject_msg),
			"Server certificate is expired or not yet valid");
		pthread_mutex_unlock(&g_client_tls_lock);
		return false;
	}

	Zero(sha1, sizeof(sha1));
	GetXDigest(server_x, sha1, true);

	pthread_mutex_lock(&g_client_tls_lock);
	has_pin = g_client.has_pinned_server_sha1;
	memcpy(pin, g_client.pinned_server_sha1, sizeof(pin));
	verify_cert = g_client.verify_server_cert;
	allow_insecure = g_client.allow_insecure_self_signed;
	has_custom_ca = g_client.has_custom_ca;

	if (has_pin)
	{
		if (!se_consttime_equal(sha1, pin, SE_MAC_SHA1_SIZE))
		{
			accepted = false;
			g_client.tls_rejected = true;
			g_client.tls_reject_err = ERR_CERT_NOT_TRUSTED;
			se_copy_str(g_client.tls_reject_msg, sizeof(g_client.tls_reject_msg),
				"Server certificate SHA-1 pin mismatch");
		}
		else if (has_custom_ca && verify_cert && !allow_insecure && !ca_trusted)
		{
			accepted = false;
			g_client.tls_rejected = true;
			g_client.tls_reject_err = (c != NULL && c->Err != ERR_NO_ERROR) ? c->Err : ERR_CERT_NOT_TRUSTED;
			se_copy_str(g_client.tls_reject_msg, sizeof(g_client.tls_reject_msg),
				"Pinned certificate failed custom CA/hostname trust verification");
		}
		else
		{
			accepted = true;
		}
	}
	else if (ca_trusted || allow_insecure)
	{
		accepted = true;
	}
	else
	{
		accepted = false;
		g_client.tls_rejected = true;
		g_client.tls_reject_err = (c != NULL && c->Err != ERR_NO_ERROR) ? c->Err : ERR_CERT_NOT_TRUSTED;
		se_copy_str(g_client.tls_reject_msg, sizeof(g_client.tls_reject_msg),
			"Server certificate not trusted");
	}
	pthread_mutex_unlock(&g_client_tls_lock);

	if (accepted && c != NULL)
	{
		c->Err = ERR_NO_ERROR;
	}
	return accepted;
}

static bool se_verify_session_pin_if_established(SESSION *s)
{
	bool has_pin;
	uint8_t expected_pin[SE_MAC_SHA1_SIZE];
	bool match = true;

	pthread_mutex_lock(&g_client_tls_lock);
	has_pin = g_client.has_pinned_server_sha1;
	memcpy(expected_pin, g_client.pinned_server_sha1, sizeof(expected_pin));
	pthread_mutex_unlock(&g_client_tls_lock);

	if (!has_pin || s == NULL)
	{
		return true;
	}

	Lock(s->lock);
	{
		CONNECTION *conn = s->Connection;
		if (conn != NULL)
		{
			AddRef(conn->ref);
			Unlock(s->lock);

			Lock(conn->lock);
			{
				SOCK *sock = conn->FirstSock;
				if (sock != NULL && sock->RemoteX != NULL)
				{
					UCHAR actual_sha1[SHA1_SIZE];
					Zero(actual_sha1, sizeof(actual_sha1));
					GetXDigest(sock->RemoteX, actual_sha1, true);
					if (!CheckXDateNow(sock->RemoteX) ||
						!se_consttime_equal(actual_sha1, expected_pin, SE_MAC_SHA1_SIZE))
					{
						match = false;
					}
				}
			}
			Unlock(conn->lock);

			ReleaseConnection(conn);
			return match;
		}
	}
	Unlock(s->lock);

	return true;
}

bool SeMacClientStart(void)
{
	pthread_mutex_lock(&g_api_lock);
	if (!g_initialized)
	{
		se_set_error(ERR_INTERNAL_ERROR, "SeMacInit must be called first", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	g_client.started = true;
	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacClientConnect(const SeMacClientConfig *config, char *err_buf, size_t err_buf_size)
{
	CEDAR *cedar = NULL;
	VLAN_MACOS *vlan = NULL;
	PACKET_ADAPTER *pa = NULL;
	ACCOUNT *acc = NULL;
	SESSION *sess = NULL;
	CLIENT_OPTION opt;
	CLIENT_AUTH auth;
	X *client_x = NULL;
	K *client_k = NULL;

	if (config == NULL)
	{
		se_set_error(ERR_INVALID_PARAMETER, "Client config is NULL", err_buf, err_buf_size);
		return false;
	}
	if (!se_valid_str_bounded(config->host, sizeof(config->host) - 1, false) ||
		config->port == 0 ||
		!se_valid_str_bounded(config->hub, sizeof(config->hub) - 1, false) ||
		!se_valid_str_bounded(config->username, sizeof(config->username) - 1, false) ||
		!se_valid_str_bounded(config->password, sizeof(config->password) - 1, true))
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid host, port, hub, or credentials", err_buf, err_buf_size);
		return false;
	}

	if (!config->verify_server_cert && !config->has_pinned_server_sha1 && !config->allow_insecure_self_signed)
	{
		se_set_error(ERR_INVALID_PARAMETER,
			"TLS verification cannot be disabled without pin or explicit allow_insecure_self_signed",
			err_buf, err_buf_size);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (!g_initialized || !g_client.started)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Client engine is not started", err_buf, err_buf_size);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	if (g_client.session != NULL || g_client.vlan != NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Client session already active", err_buf, err_buf_size);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	cedar = NewCedar(NULL, NULL);
	if (cedar == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Failed to allocate CEDAR", err_buf, err_buf_size);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	if (config->server_ca_pem != NULL && config->server_ca_pem[0] != '\0')
	{
		LIST *ca_list = se_parse_pem_cert_list(config->server_ca_pem);
		if (ca_list == NULL)
		{
			ReleaseCedar(cedar);
			se_set_error(ERR_INVALID_PARAMETER, "Invalid server_ca_pem PEM certificate(s)", err_buf, err_buf_size);
			pthread_mutex_unlock(&g_api_lock);
			return false;
		}
		for (UINT i = 0; i < LIST_NUM(ca_list); i++)
		{
			X *ca = LIST_DATA(ca_list, i);
			AddCa(cedar, ca);
		}
		FreeXList(ca_list);
	}

	Zero(&opt, sizeof(opt));
	StrToUni(opt.AccountName, sizeof(opt.AccountName), "macOS");
	StrCpy(opt.Hostname, sizeof(opt.Hostname), (char *)config->host);
	opt.Port = config->port;
	opt.NumRetry = 0;
	opt.RetryInterval = 5;
	StrCpy(opt.HubName, sizeof(opt.HubName), (char *)config->hub);
	opt.MaxConnection = (config->max_connections == 0 || config->max_connections > 32) ? 1 : config->max_connections;
	opt.UseEncrypt = config->use_encrypt;
	opt.UseCompress = config->use_compress;
	opt.NoUdpAcceleration = config->disable_udp_accel;
	opt.DisableQoS = true;
	opt.HideStatusWindow = true;
	opt.HideNicInfoWindow = true;
	StrCpy(opt.DeviceName, sizeof(opt.DeviceName), "utun");

	Zero(&auth, sizeof(auth));
	StrCpy(auth.Username, sizeof(auth.Username), (char *)config->username);
	auth.CheckCertProc = se_client_check_cert_proc;

	if ((config->client_cert_pem != NULL && config->client_cert_pem[0] != '\0') ||
		(config->client_key_pem != NULL && config->client_key_pem[0] != '\0'))
	{
		BUF *xb = NewBuf();
		BUF *kb = NewBuf();
		if (config->client_cert_pem != NULL)
		{
			WriteBuf(xb, (void *)config->client_cert_pem, (UINT)strnlen(config->client_cert_pem, 131072U));
		}
		SeekBuf(xb, 0, 0);
		client_x = BufToX(xb, true);
		FreeBuf(xb);

		if (config->client_key_pem != NULL)
		{
			WriteBuf(kb, (void *)config->client_key_pem, (UINT)strnlen(config->client_key_pem, 131072U));
		}
		SeekBuf(kb, 0, 0);
		client_k = BufToK(kb, true, true, NULL);
		FreeBuf(kb);

		if (client_x == NULL || client_k == NULL || !CheckXandK(client_x, client_k))
		{
			if (client_x != NULL) FreeX(client_x);
			if (client_k != NULL) FreeK(client_k);
			ReleaseCedar(cedar);
			se_set_error(ERR_INVALID_PARAMETER, "Invalid client certificate or private key PEM", err_buf, err_buf_size);
			pthread_mutex_unlock(&g_api_lock);
			return false;
		}
		auth.AuthType = CLIENT_AUTHTYPE_CERT;
		auth.ClientX = client_x;
		auth.ClientK = client_k;
	}
	else
	{
		auth.AuthType = CLIENT_AUTHTYPE_PASSWORD;
		HashPassword(auth.HashedPassword, (char *)config->username, (char *)config->password);
	}

	vlan = VLanMacOSNewEx(cedar, NULL);
	if (vlan == NULL)
	{
		if (client_x != NULL) FreeX(client_x);
		if (client_k != NULL) FreeK(client_k);
		ReleaseCedar(cedar);
		se_set_error(ERR_INTERNAL_ERROR, "Failed to allocate VLanMacOS", err_buf, err_buf_size);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	VLanMacOSSetIPv4Enabled(vlan, true);
	VLanMacOSSetIPv6Enabled(vlan, config->enable_ipv6);
	if (config->tun_fd >= 0)
	{
		VLanMacOSSetTunFd(vlan, config->tun_fd);
	}

	pa = VLanMacOSGetPacketAdapterFor(vlan);
	if (pa == NULL)
	{
		VLanMacOSFree(vlan);
		if (client_x != NULL) FreeX(client_x);
		if (client_k != NULL) FreeK(client_k);
		ReleaseCedar(cedar);
		se_set_error(ERR_INTERNAL_ERROR, "Failed to allocate VLanMacOS packet adapter", err_buf, err_buf_size);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	acc = ZeroMalloc(sizeof(ACCOUNT));
	acc->lock = NewLock();
	acc->CheckServerCert = (config->verify_server_cert || config->has_pinned_server_sha1 || !config->allow_insecure_self_signed);
	acc->AddDefaultCA = true;
	acc->ClientOption = ZeroMalloc(sizeof(CLIENT_OPTION));
	Copy(acc->ClientOption, &opt, sizeof(CLIENT_OPTION));
	acc->ClientAuth = ZeroMalloc(sizeof(CLIENT_AUTH));
	Copy(acc->ClientAuth, &auth, sizeof(CLIENT_AUTH));
	acc->ClientAuth->ClientX = NULL;
	acc->ClientAuth->ClientK = NULL;

	pthread_mutex_lock(&g_client_tls_lock);
	g_client.verify_server_cert = config->verify_server_cert;
	g_client.allow_insecure_self_signed = config->allow_insecure_self_signed;
	g_client.has_custom_ca = (config->server_ca_pem != NULL && config->server_ca_pem[0] != '\0');
	g_client.has_pinned_server_sha1 = config->has_pinned_server_sha1;
	if (config->has_pinned_server_sha1)
	{
		memcpy(g_client.pinned_server_sha1, config->pinned_server_sha1, SE_MAC_SHA1_SIZE);
	}
	else
	{
		memset(g_client.pinned_server_sha1, 0, SE_MAC_SHA1_SIZE);
	}
	g_client.tls_rejected = false;
	g_client.tls_reject_err = 0;
	g_client.tls_reject_msg[0] = '\0';
	pthread_mutex_unlock(&g_client_tls_lock);

	sess = NewClientSessionEx(cedar, &opt, &auth, pa, acc);

	/* NewClientSessionEx cloned ClientX/ClientK; release our local handles & scrub auth */
	if (client_x != NULL) FreeX(client_x);
	if (client_k != NULL) FreeK(client_k);
	se_secure_zero(&auth, sizeof(auth));
	se_secure_zero(&opt, sizeof(opt));

	if (sess == NULL)
	{
		FreePacketAdapter(pa);
		VLanMacOSFree(vlan);
		Free(acc->ClientOption);
		Free(acc->ClientAuth);
		DeleteLock(acc->lock);
		Free(acc);
		ReleaseCedar(cedar);
		se_set_error(ERR_INTERNAL_ERROR, "NewClientSessionEx failed", err_buf, err_buf_size);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	/* Retain caller's session reference to balance ClientThread's s->Account release */
	AddRef(sess->ref);

	g_client.cedar = cedar;
	g_client.vlan = vlan;
	g_client.account = acc;
	g_client.session = sess;
	g_client.tun_fd = config->tun_fd;
	g_client.connected_since_ms = Tick64();
	g_client.dhcp_timeout_ms = (config->dhcp_timeout_ms == 0) ? 15000U : config->dhcp_timeout_ms;
	g_client.disconnecting = false;

	se_clear_error();
	if (err_buf != NULL && err_buf_size > 0)
	{
		err_buf[0] = '\0';
	}
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacClientSetTunFd(int32_t fd)
{
	VLAN_MACOS *vlan = NULL;
	bool ok = false;

	pthread_mutex_lock(&g_api_lock);
	if (!g_initialized)
	{
		se_set_error(ERR_INTERNAL_ERROR, "SeMacInit not called", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	g_client.tun_fd = fd;
	vlan = g_client.vlan;
	if (vlan != NULL)
	{
		VLanMacOSSetTunFd(vlan, fd);
		ok = true;
	}
	else
	{
		ok = true;
	}
	pthread_mutex_unlock(&g_api_lock);
	return ok;
}

bool SeMacClientGetStatus(SeMacClientStatus *out_status)
{
	SESSION *sess;
	VLAN_MACOS *vlan;
	bool pin_violation = false;
	bool tls_rejected = false;
	uint32_t tls_err = 0;
	char tls_msg[256] = {0};

	if (out_status == NULL)
	{
		return false;
	}
	memset(out_status, 0, sizeof(*out_status));

	pthread_mutex_lock(&g_api_lock);
	if (!g_initialized)
	{
		out_status->state = SE_MAC_CLIENT_IDLE;
		pthread_mutex_unlock(&g_api_lock);
		return true;
	}

	sess = g_client.session;
	vlan = g_client.vlan;
	if (sess == NULL || vlan == NULL)
	{
		out_status->state = g_client.disconnecting ? SE_MAC_CLIENT_DISCONNECTING : SE_MAC_CLIENT_IDLE;
		pthread_mutex_unlock(&g_api_lock);
		return true;
	}

	/* Keep session and check pin if CA passed without calling CheckCertProc */
	AddRef(sess->ref);
	if (g_client.disconnecting)
	{
		out_status->state = SE_MAC_CLIENT_DISCONNECTING;
		out_status->connected_since_ms = g_client.connected_since_ms;
		ReleaseSession(sess);
		pthread_mutex_unlock(&g_api_lock);
		return true;
	}

	if (!se_verify_session_pin_if_established(sess))
	{
		pin_violation = true;
	}

	if (!pin_violation && sess->Traffic != NULL)
	{
		Lock(sess->TrafficLock);
		out_status->bytes_sent = sess->Traffic->Send.BroadcastBytes + sess->Traffic->Send.UnicastBytes;
		out_status->bytes_recv = sess->Traffic->Recv.BroadcastBytes + sess->Traffic->Recv.UnicastBytes;
		Unlock(sess->TrafficLock);
	}
	out_status->connected_since_ms = g_client.connected_since_ms;

	UINT cstatus = sess->ClientStatus;
	UINT serr = sess->Err;
	bool shalt = sess->Halt;

	pthread_mutex_lock(&g_client_tls_lock);
	tls_rejected = g_client.tls_rejected;
	tls_err = g_client.tls_reject_err;
	se_copy_str(tls_msg, sizeof(tls_msg), g_client.tls_reject_msg);
	pthread_mutex_unlock(&g_client_tls_lock);

	if (pin_violation)
	{
		out_status->state = SE_MAC_CLIENT_ERROR;
		out_status->last_error = ERR_CERT_NOT_TRUSTED;
		se_copy_str(out_status->error_message, sizeof(out_status->error_message),
			"Pinned server certificate SHA-1 mismatch");
		/* Unlock outer API mutex before calling blocking StopSession */
		pthread_mutex_unlock(&g_api_lock);
		StopSession(sess);
		ReleaseSession(sess);
		return true;
	}

	if (VLanMacOSIsError(vlan))
	{
		const char *vmsg = VLanMacOSGetErrorText(vlan);
		out_status->state = SE_MAC_CLIENT_ERROR;
		out_status->last_error = (serr != ERR_NO_ERROR) ? serr : ERR_INTERNAL_ERROR;
		se_copy_str(out_status->error_message, sizeof(out_status->error_message),
			vmsg != NULL ? vmsg : "Virtual NIC error");
	}
	else if (cstatus == CLIENT_STATUS_IDLE && (shalt || serr != ERR_NO_ERROR || tls_rejected))
	{
		if (serr == ERR_USER_CANCEL && !tls_rejected)
		{
			out_status->state = SE_MAC_CLIENT_IDLE;
		}
		else
		{
			uint32_t eff_err = tls_rejected ? tls_err : ((serr != ERR_NO_ERROR) ? serr : ERR_DISCONNECTED);
			out_status->state = SE_MAC_CLIENT_ERROR;
			out_status->last_error = eff_err;
			if (tls_rejected && tls_msg[0] != '\0')
			{
				se_copy_str(out_status->error_message, sizeof(out_status->error_message), tls_msg);
			}
			else
			{
				wchar_t *werr = GetUniErrorStr(eff_err);
				if (werr != NULL)
				{
					UniToStr(out_status->error_message, sizeof(out_status->error_message), werr);
				}
			}
		}
	}
	else if (cstatus == CLIENT_STATUS_ESTABLISHED)
	{
		IP ip4, mask4, gw4, dns1, dns2, dhcp_srv;
		IP addr6, prefix6, mask6, router6, dns6;
		UCHAR rmac6[6], pflags6;
		UINT lease_sec = 0;

		Zero(&ip4, sizeof(ip4));
		Zero(&mask4, sizeof(mask4));
		Zero(&gw4, sizeof(gw4));
		Zero(&dns1, sizeof(dns1));
		Zero(&dns2, sizeof(dns2));
		Zero(&dhcp_srv, sizeof(dhcp_srv));

		if (VLanMacOSGetIPv4Config(vlan, &ip4, &mask4, &gw4, &dns1, &dns2, &lease_sec, &dhcp_srv))
		{
			out_status->ip_config.has_ipv4 = true;
			se_ip_to_str(&ip4, out_status->ip_config.ipv4_addr, sizeof(out_status->ip_config.ipv4_addr));
			se_ip_to_str(&mask4, out_status->ip_config.ipv4_mask, sizeof(out_status->ip_config.ipv4_mask));
			se_ip_to_str(&gw4, out_status->ip_config.ipv4_gateway, sizeof(out_status->ip_config.ipv4_gateway));
			se_ip_to_str(&dns1, out_status->ip_config.ipv4_dns1, sizeof(out_status->ip_config.ipv4_dns1));
			se_ip_to_str(&dns2, out_status->ip_config.ipv4_dns2, sizeof(out_status->ip_config.ipv4_dns2));
			out_status->ip_config.dhcp_lease_sec = lease_sec;
		}
		if (VLanMacOSGetIPv6Config(vlan, &addr6, &prefix6, &mask6, &router6, rmac6, &dns6, &pflags6))
		{
			out_status->ip_config.has_ipv6 = true;
			se_ip_to_str(&addr6, out_status->ip_config.ipv6_addr, sizeof(out_status->ip_config.ipv6_addr));
			se_ip_to_str(&mask6, out_status->ip_config.ipv6_mask, sizeof(out_status->ip_config.ipv6_mask));
			se_ip_to_str(&router6, out_status->ip_config.ipv6_gateway, sizeof(out_status->ip_config.ipv6_gateway));
			se_ip_to_str(&dns6, out_status->ip_config.ipv6_dns, sizeof(out_status->ip_config.ipv6_dns));
		}
		out_status->ip_config.mtu = MACOS_TUN_MAX_IP_SIZE;

		if (VLanMacOSIsConfigReady(vlan) &&
			(out_status->ip_config.has_ipv4 || out_status->ip_config.has_ipv6))
		{
			out_status->state = SE_MAC_CLIENT_CONFIG_OK;
		}
		else
		{
			out_status->state = SE_MAC_CLIENT_CONNECTED;
		}
	}
	else if (cstatus == CLIENT_STATUS_CONNECTING || cstatus == CLIENT_STATUS_RETRY)
	{
		out_status->state = SE_MAC_CLIENT_CONNECTING;
	}
	else
	{
		out_status->state = SE_MAC_CLIENT_IDLE;
	}

	ReleaseSession(sess);
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacClientDisconnect(void)
{
	SESSION *sess = NULL;
	VLAN_MACOS *vlan = NULL;
	ACCOUNT *acc = NULL;
	CEDAR *cedar = NULL;

	pthread_mutex_lock(&g_api_lock);
	if (g_client.session == NULL && g_client.vlan == NULL)
	{
		g_client.tun_fd = -1;
		pthread_mutex_unlock(&g_api_lock);
		return true;
	}

	g_client.disconnecting = true;
	sess = g_client.session;
	vlan = g_client.vlan;
	acc = g_client.account;
	cedar = g_client.cedar;

	g_client.session = NULL;
	g_client.vlan = NULL;
	g_client.account = NULL;
	g_client.cedar = NULL;
	g_client.tun_fd = -1;
	g_client.connected_since_ms = 0;
	pthread_mutex_unlock(&g_api_lock);

	/* Detach caller-owned fd synchronously before halting session/adapter */
	if (vlan != NULL)
	{
		VLanMacOSSetTunFd(vlan, -1);
		VLanMacOSAbortDhcp(vlan);
	}
	if (sess != NULL)
	{
		StopSession(sess);
		ReleaseSession(sess);
	}
	if (vlan != NULL)
	{
		VLanMacOSFree(vlan);
	}
	if (acc != NULL)
	{
		if (acc->ClientOption != NULL) Free(acc->ClientOption);
		if (acc->ClientAuth != NULL) Free(acc->ClientAuth);
		if (acc->ServerCert != NULL) FreeX(acc->ServerCert);
		if (acc->lock != NULL) DeleteLock(acc->lock);
		Free(acc);
	}
	if (cedar != NULL)
	{
		ReleaseCedar(cedar);
	}

	pthread_mutex_lock(&g_api_lock);
	g_client.disconnecting = false;
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

void SeMacClientStop(void)
{
	(void)SeMacClientDisconnect();

	pthread_mutex_lock(&g_api_lock);
	g_client.started = false;
	pthread_mutex_unlock(&g_api_lock);
}

/* =========================================================================
 * Server / Hub / User / ACL / SecureNAT / Listener / Protocols / Stats
 * ========================================================================= */

static void se_ddns_req_bridge(DDNS_CLIENT *c, bool ipv6, PACK *req, char *url, UINT url_buf_size, void *param)
{
	SeMacDdnsReqHook hook = NULL;
	void *user_data = NULL;
	struct SeMacPack wrapper;
	char hostname[DDNS_MAX_HOSTNAME + 1] = {0};
	char fqdn[MAX_SIZE] = {0};
	(void)param;

	pthread_mutex_lock(&g_hook_lock);
	hook = g_hooks.ddns_req_hook;
	user_data = g_hooks.ddns_user_data;
	pthread_mutex_unlock(&g_hook_lock);

	if (hook == NULL || req == NULL || url == NULL)
	{
		return;
	}

	if (c != NULL)
	{
		if (c->Lock != NULL) Lock(c->Lock);
		se_copy_str(hostname, sizeof(hostname), c->CurrentHostName);
		se_copy_str(fqdn, sizeof(fqdn), c->CurrentFqdn);
		if (c->Lock != NULL) Unlock(c->Lock);
	}

	wrapper.pack = req;
	wrapper.borrowed = true;
	hook(ipv6, hostname, fqdn, &wrapper, url, (size_t)url_buf_size, user_data);
}

static void se_ddns_resp_bridge(DDNS_CLIENT *c, PACK *ret, void *param)
{
	SeMacDdnsRespHook hook = NULL;
	void *user_data = NULL;
	struct SeMacPack wrapper;
	(void)c;
	(void)param;

	pthread_mutex_lock(&g_hook_lock);
	hook = g_hooks.ddns_resp_hook;
	user_data = g_hooks.ddns_user_data;
	pthread_mutex_unlock(&g_hook_lock);

	if (hook == NULL || ret == NULL)
	{
		return;
	}

	wrapper.pack = ret;
	wrapper.borrowed = true;
	hook(&wrapper, user_data);
}

static bool se_ovpn_poll_bridge(OPENVPN_SERVER *s, UDPPACKET *pkt, UCHAR *reply_buf, UINT *reply_size, void *param)
{
	SeMacOpenVpnPollHook hook = NULL;
	void *user_data = NULL;
	char src_ip[64] = {0};
	size_t out_size = 0;
	bool handled = false;
	(void)s;
	(void)param;

	if (pkt == NULL || pkt->Data == NULL || reply_buf == NULL || reply_size == NULL)
	{
		return false;
	}

	pthread_mutex_lock(&g_hook_lock);
	hook = g_hooks.ovpn_poll_hook;
	user_data = g_hooks.ovpn_user_data;
	pthread_mutex_unlock(&g_hook_lock);

	if (hook == NULL)
	{
		return false;
	}

	se_ip_to_str(&pkt->SrcIP, src_ip, sizeof(src_ip));
	handled = hook((const uint8_t *)pkt->Data, (size_t)pkt->Size, src_ip, (uint16_t)pkt->SrcPort,
		(uint8_t *)reply_buf, (size_t)(*reply_size), &out_size, user_data);
	if (!handled || out_size > (size_t)(*reply_size))
	{
		return false;
	}
	*reply_size = (UINT)out_size;
	return true;
}

bool SeMacServerStart(const char *listen_ip, bool disable_default_listeners, bool enable_ddns)
{
	SERVER *srv = NULL;
	ADMIN *adm = NULL;
	IP lip;

	pthread_mutex_lock(&g_api_lock);
	if (!g_initialized)
	{
		se_set_error(ERR_INTERNAL_ERROR, "SeMacInit must be called first", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	if (g_server.server != NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is already running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&lip, sizeof(lip));
	if (listen_ip != NULL && listen_ip[0] != '\0')
	{
		if (!se_valid_str_bounded(listen_ip, 63, false) || !StrToIP(&lip, (char *)listen_ip))
		{
			se_set_error(ERR_INVALID_PARAMETER, "Invalid listen_ip", NULL, 0);
			pthread_mutex_unlock(&g_api_lock);
			return false;
		}
	}

	StInit();
	srv = SiNewServer(false);
	if (srv == NULL)
	{
		StFree();
		se_set_error(ERR_INTERNAL_ERROR, "SiNewServer failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	adm = se_new_local_admin(srv);
	if (adm == NULL)
	{
		pthread_mutex_unlock(&g_api_lock);
		SiReleaseServer(srv);
		StFree();
		se_set_error(ERR_INTERNAL_ERROR, "Failed to allocate ADMIN context", NULL, 0);
		return false;
	}

	/* Apply ListenIP before adding listeners */
	Copy(&srv->ListenIP, &lip, sizeof(IP));
	if (srv->Proto != NULL)
	{
		ProtoSetListenIP(srv->Proto, &lip);
	}
	if (IsIP4(&lip) && !IsZeroIP(&lip) && srv->Cedar != NULL)
	{
		srv->Cedar->DisableIPv6Listener = true;
	}

	if (disable_default_listeners)
	{
		RPC_LISTENER_LIST ll;
		Zero(&ll, sizeof(ll));
		if (StEnumListener(adm, &ll) == ERR_NO_ERROR)
		{
			for (UINT i = 0; i < ll.NumPort; i++)
			{
				RPC_LISTENER rl;
				Zero(&rl, sizeof(rl));
				rl.Port = ll.Ports[i];
				(void)StDeleteListener(adm, &rl);
			}
			FreeRpcListenerList(&ll);
		}
	}

	if (!enable_ddns && srv->DDnsClient != NULL)
	{
		FreeDDNSClient(srv->DDnsClient);
		srv->DDnsClient = NULL;
	}
	else if (enable_ddns && srv->DDnsClient != NULL)
	{
		pthread_mutex_lock(&g_hook_lock);
		bool has_hooks = (g_hooks.ddns_req_hook != NULL || g_hooks.ddns_resp_hook != NULL);
		pthread_mutex_unlock(&g_hook_lock);
		if (has_hooks)
		{
			DcSetExtensionHooks(srv->DDnsClient, se_ddns_req_bridge, se_ddns_resp_bridge, NULL);
		}
	}

	g_server.server = srv;
	g_server.admin = adm;
	se_copy_str(g_server.listen_ip, sizeof(g_server.listen_ip),
		(listen_ip != NULL && listen_ip[0] != '\0') ? listen_ip : "0.0.0.0");
	g_server.start_time_ms = Tick64();
	g_server.ddns_enabled = (srv->DDnsClient != NULL);

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

void SeMacServerStop(void)
{
	SERVER *srv = NULL;
	ADMIN *adm = NULL;

	pthread_mutex_lock(&g_api_lock);
	srv = g_server.server;
	adm = g_server.admin;
	g_server.server = NULL;
	g_server.admin = NULL;
	g_server.listen_ip[0] = '\0';
	g_server.start_time_ms = 0;
	g_server.ddns_enabled = false;
	pthread_mutex_unlock(&g_api_lock);

	if (srv != NULL)
	{
		if (srv->DDnsClient != NULL)
		{
			DcSetExtensionHooks(srv->DDnsClient, NULL, NULL, NULL);
		}
		SiReleaseServer(srv);
		StFree();
	}
	if (adm != NULL)
	{
		se_free_local_admin(adm);
	}
}

bool SeMacServerSetDdnsEnabled(bool enable)
{
	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	SERVER *srv = g_server.server;
	if (enable && srv->DDnsClient == NULL)
	{
		srv->DDnsClient = NewDDNSClient(srv->Cedar, NULL, NULL);
		if (srv->DDnsClient != NULL)
		{
			pthread_mutex_lock(&g_hook_lock);
			bool has_hooks = (g_hooks.ddns_req_hook != NULL || g_hooks.ddns_resp_hook != NULL);
			pthread_mutex_unlock(&g_hook_lock);
			if (has_hooks)
			{
				DcSetExtensionHooks(srv->DDnsClient, se_ddns_req_bridge, se_ddns_resp_bridge, NULL);
			}
		}
		g_server.ddns_enabled = (srv->DDnsClient != NULL);
	}
	else if (!enable && srv->DDnsClient != NULL)
	{
		DDNS_CLIENT *c = srv->DDnsClient;
		srv->DDnsClient = NULL;
		g_server.ddns_enabled = false;
		pthread_mutex_unlock(&g_api_lock);
		FreeDDNSClient(c);
		return true;
	}
	pthread_mutex_unlock(&g_api_lock);
	return g_server.ddns_enabled == enable;
}

bool SeMacServerGetServerCertSha1(uint8_t out_sha1[SE_MAC_SHA1_SIZE])
{
	bool ok = false;
	if (out_sha1 == NULL)
	{
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server != NULL && g_server.server->Cedar != NULL &&
		g_server.server->Cedar->ServerX != NULL)
	{
		Zero(out_sha1, SE_MAC_SHA1_SIZE);
		GetXDigest(g_server.server->Cedar->ServerX, out_sha1, true);
		ok = true;
	}
	pthread_mutex_unlock(&g_api_lock);
	return ok;
}

bool SeMacServerEnsureHub(const char *hub_name, const char *admin_password, uint32_t max_sessions, bool no_enum, bool online)
{
	RPC_CREATE_HUB t;
	UINT err;

	if (!se_valid_str_bounded(hub_name, MAX_HUBNAME_LEN, false) ||
		!se_valid_str_bounded(admin_password, MAX_PASSWORD_LEN, true))
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid hub_name or admin_password", NULL, 0);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&t, sizeof(t));
	StrCpy(t.HubName, sizeof(t.HubName), (char *)hub_name);
	if (admin_password != NULL && admin_password[0] != '\0')
	{
		StrCpy(t.AdminPasswordPlainText, sizeof(t.AdminPasswordPlainText), (char *)admin_password);
		Sha0(t.HashedPassword, (char *)admin_password, (UINT)strlen(admin_password));
		HashPassword(t.SecurePassword, ADMINISTRATOR_USERNAME, (char *)admin_password);
	}
	t.Online = online;
	t.HubType = HUB_TYPE_STANDALONE;
	t.HubOption.MaxSession = max_sessions;
	t.HubOption.NoEnum = no_enum;

	err = StCreateHub(g_server.admin, &t);
	if (err == ERR_HUB_ALREADY_EXISTS)
	{
		err = StSetHub(g_server.admin, &t);
	}
	se_secure_zero(&t, sizeof(t));

	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "EnsureHub failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	RPC_SET_HUB_ONLINE on;
	Zero(&on, sizeof(on));
	StrCpy(on.HubName, sizeof(on.HubName), (char *)hub_name);
	on.Online = online;
	err = StSetHubOnline(g_server.admin, &on);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "SetHubOnline failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerSetHubOnline(const char *hub_name, bool online)
{
	RPC_SET_HUB_ONLINE on;
	UINT err;

	if (!se_valid_str_bounded(hub_name, MAX_HUBNAME_LEN, false))
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid hub_name", NULL, 0);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&on, sizeof(on));
	StrCpy(on.HubName, sizeof(on.HubName), (char *)hub_name);
	on.Online = online;
	err = StSetHubOnline(g_server.admin, &on);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "SetHubOnline failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerSetHubLog(const char *hub_name, bool save_security_log, bool save_packet_log)
{
	RPC_HUB_LOG t;
	UINT err;

	if (!se_valid_str_bounded(hub_name, MAX_HUBNAME_LEN, false))
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid hub_name", NULL, 0);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&t, sizeof(t));
	StrCpy(t.HubName, sizeof(t.HubName), (char *)hub_name);
	err = StGetHubLog(g_server.admin, &t);
	if (err == ERR_NO_ERROR)
	{
		t.LogSetting.SaveSecurityLog = save_security_log;
		t.LogSetting.SavePacketLog = save_packet_log;
		err = StSetHubLog(g_server.admin, &t);
	}
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "SetHubLog failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerEnsureUser(const char *hub_name, const char *username, const char *password)
{
	RPC_SET_USER t;
	UINT err;

	if (!se_valid_str_bounded(hub_name, MAX_HUBNAME_LEN, false) ||
		!se_valid_str_bounded(username, MAX_USERNAME_LEN, false) ||
		!se_valid_str_bounded(password, MAX_PASSWORD_LEN, true))
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid user parameters", NULL, 0);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&t, sizeof(t));
	StrCpy(t.HubName, sizeof(t.HubName), (char *)hub_name);
	StrCpy(t.Name, sizeof(t.Name), (char *)username);
	t.AuthType = AUTHTYPE_PASSWORD;
	t.AuthData = NewPasswordAuthData((char *)username, (char *)(password != NULL ? password : ""));
	if (t.AuthData == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "NewPasswordAuthData failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	err = StCreateUser(g_server.admin, &t);
	if (err == ERR_USER_ALREADY_EXISTS)
	{
		err = StSetUser(g_server.admin, &t);
	}
	FreeRpcSetUser(&t);

	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "EnsureUser failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

static void se_fail_closed_disable_hub_and_listeners(ADMIN *adm, const char *hub_name)
{
	RPC_SET_HUB_ONLINE on;
	RPC_LISTENER_LIST ll;

	Zero(&on, sizeof(on));
	StrCpy(on.HubName, sizeof(on.HubName), (char *)hub_name);
	on.Online = false;
	(void)StSetHubOnline(adm, &on);

	Zero(&ll, sizeof(ll));
	if (StEnumListener(adm, &ll) == ERR_NO_ERROR)
	{
		for (UINT i = 0; i < ll.NumPort; i++)
		{
			if (ll.Enables[i])
			{
				RPC_LISTENER rl;
				Zero(&rl, sizeof(rl));
				rl.Port = ll.Ports[i];
				rl.Enable = false;
				(void)StEnableListener(adm, &rl);
			}
		}
		FreeRpcListenerList(&ll);
	}
}

static bool se_delete_all_hub_acls(ADMIN *adm, const char *hub_name)
{
	RPC_ENUM_ACCESS_LIST cur;
	Zero(&cur, sizeof(cur));
	StrCpy(cur.HubName, sizeof(cur.HubName), (char *)hub_name);
	if (StEnumAccess(adm, &cur) != ERR_NO_ERROR)
	{
		return false;
	}

	/* Delete back-to-front so sequential 1..N IDs remain valid across deletions */
	for (UINT i = cur.NumAccess; i > 0; i--)
	{
		RPC_DELETE_ACCESS del;
		Zero(&del, sizeof(del));
		StrCpy(del.HubName, sizeof(del.HubName), (char *)hub_name);
		del.Id = cur.Accesses[i - 1].Id;
		if (StDeleteAccess(adm, &del) != ERR_NO_ERROR)
		{
			FreeRpcEnumAccessList(&cur);
			return false;
		}
	}
	FreeRpcEnumAccessList(&cur);

	/* Verify list is completely empty */
	Zero(&cur, sizeof(cur));
	StrCpy(cur.HubName, sizeof(cur.HubName), (char *)hub_name);
	if (StEnumAccess(adm, &cur) != ERR_NO_ERROR)
	{
		return false;
	}
	bool empty = (cur.NumAccess == 0);
	FreeRpcEnumAccessList(&cur);
	return empty;
}

bool SeMacServerReplaceAcls(const char *hub_name, const SeMacAclRule *rules, size_t count)
{
	RPC_ENUM_ACCESS_LIST backup;
	bool rollback_needed = false;
	bool ok = true;
	UINT err;

	if (!se_valid_str_bounded(hub_name, MAX_HUBNAME_LEN, false))
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid hub_name", NULL, 0);
		return false;
	}
	if (count > 0 && rules == NULL)
	{
		se_set_error(ERR_INVALID_PARAMETER, "ACL rules array is NULL", NULL, 0);
		return false;
	}
	if (count > MAX_ACCESSLISTS)
	{
		se_set_error(ERR_TOO_MANY_ACCESS_LIST, "ACL count exceeds MAX_ACCESSLISTS", NULL, 0);
		return false;
	}

	/* Phase 1: Validate every rule strictly BEFORE touching hub ACL state */
	for (size_t i = 0; i < count; i++)
	{
		if (!se_validate_acl_rule(&rules[i], i))
		{
			return false;
		}
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	/* Phase 2: Snapshot existing ACLs for fail-closed rollback */
	Zero(&backup, sizeof(backup));
	StrCpy(backup.HubName, sizeof(backup.HubName), (char *)hub_name);
	err = StEnumAccess(g_server.admin, &backup);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "StEnumAccess failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	/* Phase 3: Clear existing ACLs and install new validated ACLs one by one */
	if (!se_delete_all_hub_acls(g_server.admin, hub_name))
	{
		rollback_needed = true;
		ok = false;
		se_set_error(ERR_INTERNAL_ERROR, "Failed clearing existing hub ACLs", NULL, 0);
	}
	else
	{
		for (size_t i = 0; i < count; i++)
		{
			RPC_ADD_ACCESS add;
			Zero(&add, sizeof(add));
			StrCpy(add.HubName, sizeof(add.HubName), (char *)hub_name);
			se_fill_access_from_rule(&rules[i], &add.Access);

			err = StAddAccess(g_server.admin, &add);
			if (err != ERR_NO_ERROR)
			{
				rollback_needed = true;
				ok = false;
				se_set_cedar_error(err, "StAddAccess failed", NULL, 0);
				break;
			}
		}
	}

	/* Phase 4: Verify exact final rule count matches */
	if (ok)
	{
		RPC_ENUM_ACCESS_LIST verify;
		Zero(&verify, sizeof(verify));
		StrCpy(verify.HubName, sizeof(verify.HubName), (char *)hub_name);
		err = StEnumAccess(g_server.admin, &verify);
		if (err != ERR_NO_ERROR || verify.NumAccess != (UINT)count)
		{
			rollback_needed = true;
			ok = false;
			se_set_error(ERR_INTERNAL_ERROR, "ACL verification count mismatch", NULL, 0);
		}
		if (err == ERR_NO_ERROR)
		{
			FreeRpcEnumAccessList(&verify);
		}
	}

	/* Phase 5: Fail-closed rollback if any step failed */
	if (!ok && rollback_needed)
	{
		bool restored = se_delete_all_hub_acls(g_server.admin, hub_name);
		if (restored)
		{
			for (UINT i = 0; i < backup.NumAccess; i++)
			{
				RPC_ADD_ACCESS restore_add;
				Zero(&restore_add, sizeof(restore_add));
				StrCpy(restore_add.HubName, sizeof(restore_add.HubName), (char *)hub_name);
				Copy(&restore_add.Access, &backup.Accesses[i], sizeof(ACCESS));
				if (StAddAccess(g_server.admin, &restore_add) != ERR_NO_ERROR)
				{
					restored = false;
					break;
				}
			}
		}
		if (!restored)
		{
			/* Never leave a half-open hub or active listeners on unrecoverable ACL failure */
			se_fail_closed_disable_hub_and_listeners(g_server.admin, hub_name);
		}
	}

	FreeRpcEnumAccessList(&backup);
	if (ok)
	{
		se_clear_error();
	}
	pthread_mutex_unlock(&g_api_lock);
	return ok;
}

bool SeMacServerGetAclCount(const char *hub_name, size_t *out_count)
{
	RPC_ENUM_ACCESS_LIST list;
	UINT err;

	if (!se_valid_str_bounded(hub_name, MAX_HUBNAME_LEN, false) || out_count == NULL)
	{
		return false;
	}
	*out_count = 0;

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&list, sizeof(list));
	StrCpy(list.HubName, sizeof(list.HubName), (char *)hub_name);
	err = StEnumAccess(g_server.admin, &list);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "StEnumAccess failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	*out_count = (size_t)list.NumAccess;
	FreeRpcEnumAccessList(&list);
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerEnableSecureNat(const char *hub_name, const SeMacSecureNatConfig *config)
{
	RPC_HUB hub_rpc;
	VH_OPTION vh;
	UINT err;

	if (!se_valid_str_bounded(hub_name, MAX_HUBNAME_LEN, false) || config == NULL)
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid SecureNAT parameters", NULL, 0);
		return false;
	}

	Zero(&vh, sizeof(vh));
	NiSetDefaultVhOption(NULL, &vh);
	StrCpy(vh.HubName, sizeof(vh.HubName), (char *)hub_name);

	{
		bool p = false;
		if (!se_parse_optional_ipv4(config->virtual_ip, &vh.Ip, &p) ||
			!se_parse_optional_ipv4(config->virtual_mask, &vh.Mask, &p) ||
			!se_parse_optional_ipv4(config->dhcp_lease_start, &vh.DhcpLeaseIPStart, &p) ||
			!se_parse_optional_ipv4(config->dhcp_lease_end, &vh.DhcpLeaseIPEnd, &p) ||
			!se_parse_optional_ipv4(config->dhcp_subnet_mask, &vh.DhcpSubnetMask, &p) ||
			!se_parse_optional_ipv4(config->dhcp_gateway, &vh.DhcpGatewayAddress, &p) ||
			!se_parse_optional_ipv4(config->dhcp_dns1, &vh.DhcpDnsServerAddress, &p) ||
			!se_parse_optional_ipv4(config->dhcp_dns2, &vh.DhcpDnsServerAddress2, &p))
		{
			se_set_error(ERR_INVALID_PARAMETER, "Invalid IPv4 address in SecureNAT config", NULL, 0);
			return false;
		}
	}

	vh.UseNat = config->use_nat;
	if (config->mtu != 0) vh.Mtu = config->mtu;
	if (config->nat_tcp_timeout_sec != 0) vh.NatTcpTimeout = config->nat_tcp_timeout_sec;
	if (config->nat_udp_timeout_sec != 0) vh.NatUdpTimeout = config->nat_udp_timeout_sec;
	vh.UseDhcp = config->use_dhcp;
	if (config->dhcp_expire_sec != 0) vh.DhcpExpireTimeSpan = config->dhcp_expire_sec;
	if (config->dhcp_domain[0] != '\0')
	{
		if (!se_valid_str_bounded(config->dhcp_domain, MAX_HOST_NAME_LEN, true))
		{
			se_set_error(ERR_INVALID_PARAMETER, "Invalid dhcp_domain length", NULL, 0);
			return false;
		}
		StrCpy(vh.DhcpDomainName, sizeof(vh.DhcpDomainName), (char *)config->dhcp_domain);
	}
	vh.SaveLog = config->save_log;

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&hub_rpc, sizeof(hub_rpc));
	StrCpy(hub_rpc.HubName, sizeof(hub_rpc.HubName), (char *)hub_name);

	if (!config->enable)
	{
		err = StDisableSecureNAT(g_server.admin, &hub_rpc);
		if (err != ERR_NO_ERROR && err != ERR_SNAT_NOT_RUNNING)
		{
			se_set_cedar_error(err, "DisableSecureNAT failed", NULL, 0);
			pthread_mutex_unlock(&g_api_lock);
			return false;
		}
		se_clear_error();
		pthread_mutex_unlock(&g_api_lock);
		return true;
	}

	err = StSetSecureNATOption(g_server.admin, &vh);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "SetSecureNATOption failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	err = StEnableSecureNAT(g_server.admin, &hub_rpc);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "EnableSecureNAT failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerSetListener(uint16_t port, bool enabled)
{
	RPC_LISTENER rl;
	UINT err;

	if (port == 0)
	{
		se_set_error(ERR_INVALID_PARAMETER, "Listener port must be 1..65535", NULL, 0);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&rl, sizeof(rl));
	rl.Port = port;
	rl.Enable = enabled;

	if (enabled)
	{
		err = StCreateListener(g_server.admin, &rl);
		if (err == ERR_LISTENER_ALREADY_EXISTS)
		{
			err = StEnableListener(g_server.admin, &rl);
		}
		else if (err == ERR_NO_ERROR)
		{
			err = StEnableListener(g_server.admin, &rl);
		}
	}
	else
	{
		err = StEnableListener(g_server.admin, &rl);
		if (err == ERR_LISTENER_NOT_FOUND)
		{
			err = ERR_NO_ERROR;
		}
	}

	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "SetListener failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerSetOpenVpn(bool enable_openvpn, bool enable_sstp, const uint16_t *udp_ports, size_t udp_port_count)
{
	OPENVPN_SSTP_CONFIG cfg;
	RPC_PORTS ports;
	UINT port_buf[64];
	UINT err;

	if (udp_port_count > 0 && udp_ports == NULL)
	{
		se_set_error(ERR_INVALID_PARAMETER, "udp_ports is NULL", NULL, 0);
		return false;
	}
	if (udp_port_count > 64)
	{
		se_set_error(ERR_INVALID_PARAMETER, "Too many OpenVPN UDP ports (max 64)", NULL, 0);
		return false;
	}
	for (size_t i = 0; i < udp_port_count; i++)
	{
		if (udp_ports[i] == 0)
		{
			se_set_error(ERR_INVALID_PARAMETER, "OpenVPN UDP port cannot be 0", NULL, 0);
			return false;
		}
		port_buf[i] = udp_ports[i];
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&cfg, sizeof(cfg));
	cfg.EnableOpenVPN = enable_openvpn;
	cfg.EnableSSTP = enable_sstp;
	err = StSetOpenVpnSstpConfig(g_server.admin, &cfg);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "SetOpenVpnSstpConfig failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&ports, sizeof(ports));
	ports.Num = (UINT)udp_port_count;
	ports.Ports = (udp_port_count > 0) ? port_buf : NULL;
	err = StSetPortsUDP(g_server.admin, &ports);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "SetPortsUDP failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerSetIpsec(bool l2tp_raw, bool l2tp_ipsec, bool etherip_ipsec, const char *psk, const char *default_hub)
{
	IPSEC_SERVICES svc;
	UINT err;

	if (!se_valid_str_bounded(psk != NULL ? psk : "", MAX_SIZE - 1, true) ||
		!se_valid_str_bounded(default_hub != NULL ? default_hub : "", MAX_HUBNAME_LEN, true))
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid IPsec parameters", NULL, 0);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&svc, sizeof(svc));
	svc.L2TP_Raw = l2tp_raw;
	svc.L2TP_IPsec = l2tp_ipsec;
	svc.EtherIP_IPsec = etherip_ipsec;
	if (psk != NULL)
	{
		StrCpy(svc.IPsec_Secret, sizeof(svc.IPsec_Secret), (char *)psk);
	}
	if (default_hub != NULL)
	{
		StrCpy(svc.L2TP_DefaultHub, sizeof(svc.L2TP_DefaultHub), (char *)default_hub);
	}

	err = StSetIPsecServices(g_server.admin, &svc);
	se_secure_zero(&svc, sizeof(svc));
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "SetIPsecServices failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerSetIpsecPorts(uint16_t local_ike_port, uint16_t local_natt_port)
{
	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.server->IPsecServer == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server or IPsecServer is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	IPsecServerSetCustomUdpPorts(g_server.server->IPsecServer, (UINT)local_ike_port, (UINT)local_natt_port);
	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerRestoreDdnsKey(const uint8_t *key_data, size_t key_len)
{
	if (key_data == NULL || key_len != SHA1_SIZE)
	{
		se_set_error(ERR_INVALID_PARAMETER, "DDNS key must be 20 bytes", NULL, 0);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	if (g_server.server->DDnsClient != NULL)
	{
		DDNS_CLIENT *c = g_server.server->DDnsClient;
		Lock(c->Lock);
		memcpy(c->Key, key_data, SHA1_SIZE);
		Unlock(c->Lock);
	}
	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerSetCertAndKey(const char *cert_pem, const char *key_pem)
{
	X *cert = NULL;
	K *key = NULL;
	BUF *cbuf = NULL;
	BUF *kbuf = NULL;
	RPC_KEY_PAIR kp;
	UINT err;

	if (cert_pem == NULL || cert_pem[0] == '\0' || key_pem == NULL || key_pem[0] == '\0')
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid server certificate or key PEM", NULL, 0);
		return false;
	}

	cbuf = NewBuf();
	kbuf = NewBuf();
	WriteBuf(cbuf, (void *)cert_pem, (UINT)strnlen(cert_pem, 262144U));
	WriteBuf(kbuf, (void *)key_pem, (UINT)strnlen(key_pem, 262144U));
	SeekBuf(cbuf, 0, 0);
	SeekBuf(kbuf, 0, 0);
	cert = BufToX(cbuf, true);
	key = BufToK(kbuf, true, true, NULL);
	FreeBuf(cbuf);
	FreeBuf(kbuf);

	if (cert == NULL || key == NULL || !CheckXandK(cert, key))
	{
		if (cert != NULL) FreeX(cert);
		if (key != NULL) FreeK(key);
		se_set_error(ERR_INVALID_PARAMETER, "Server certificate/key mismatch or invalid PEM", NULL, 0);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		pthread_mutex_unlock(&g_api_lock);
		FreeX(cert);
		FreeK(key);
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		return false;
	}

	Zero(&kp, sizeof(kp));
	kp.Cert = cert;
	kp.Key = key;
	kp.Flag1 = 1;
	err = StSetServerCert(g_server.admin, &kp);
	FreeRpcKeyPair(&kp);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "SetServerCert failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	se_clear_error();
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerGetStats(const char *hub_name, SeMacServerStats *out_stats)
{
	RPC_SERVER_STATUS st;
	RPC_HUB_STATUS hst;
	UINT err;

	if (out_stats == NULL)
	{
		return false;
	}
	memset(out_stats, 0, sizeof(*out_stats));

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		out_stats->running = false;
		pthread_mutex_unlock(&g_api_lock);
		return true;
	}

	Zero(&st, sizeof(st));
	err = StGetServerStatus(g_server.admin, &st);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "GetServerStatus failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	out_stats->running = true;
	out_stats->num_hubs = st.NumHubTotal;
	out_stats->num_sessions_total = st.NumSessionsTotal;
	out_stats->num_users = st.NumUsers;
	out_stats->num_tcp_connections = st.NumTcpConnections;
	out_stats->bytes_sent = st.Traffic.Send.BroadcastBytes + st.Traffic.Send.UnicastBytes;
	out_stats->bytes_recv = st.Traffic.Recv.BroadcastBytes + st.Traffic.Recv.UnicastBytes;
	{
		uint64_t now = Tick64();
		out_stats->uptime_ms = (now >= g_server.start_time_ms) ? (now - g_server.start_time_ms) : 0;
	}
	se_copy_str(out_stats->listen_ip, sizeof(out_stats->listen_ip), g_server.listen_ip);

	if (g_server.server->DDnsClient != NULL)
	{
		DDNS_CLIENT_STATUS dst;
		Zero(&dst, sizeof(dst));
		DCGetStatus(g_server.server->DDnsClient, &dst);
		se_copy_str(out_stats->ddns_hostname, sizeof(out_stats->ddns_hostname), dst.CurrentHostName);
		se_copy_str(out_stats->ddns_fqdn, sizeof(out_stats->ddns_fqdn), dst.CurrentFqdn);
		se_copy_str(out_stats->ddns_ipv4, sizeof(out_stats->ddns_ipv4), dst.CurrentIPv4);
		se_copy_str(out_stats->ddns_ipv6, sizeof(out_stats->ddns_ipv6), dst.CurrentIPv6);
		out_stats->ddns_err_ipv4 = dst.Err_IPv4;
		out_stats->ddns_err_ipv6 = dst.Err_IPv6;
	}

	if (hub_name != NULL && hub_name[0] != '\0')
	{
		Zero(&hst, sizeof(hst));
		StrCpy(hst.HubName, sizeof(hst.HubName), (char *)hub_name);
		if (StGetHubStatus(g_server.admin, &hst) == ERR_NO_ERROR)
		{
			out_stats->num_sessions_client = hst.NumSessionsClient;
			out_stats->secure_nat_enabled = hst.SecureNATEnabled;
			out_stats->acl_count = hst.NumAccessLists;
		}
	}

	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerEnumSessions(const char *hub_name, SeMacSessionInfo *out_items, size_t capacity, size_t *out_count)
{
	RPC_ENUM_SESSION es;
	UINT err;

	if (!se_valid_str_bounded(hub_name, MAX_HUBNAME_LEN, false) || out_count == NULL)
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid EnumSessions arguments", NULL, 0);
		return false;
	}
	if (capacity > 0 && out_items == NULL)
	{
		se_set_error(ERR_INVALID_PARAMETER, "out_items is NULL", NULL, 0);
		return false;
	}
	*out_count = 0;

	pthread_mutex_lock(&g_api_lock);
	if (g_server.server == NULL || g_server.admin == NULL)
	{
		se_set_error(ERR_INTERNAL_ERROR, "Server is not running", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	Zero(&es, sizeof(es));
	StrCpy(es.HubName, sizeof(es.HubName), (char *)hub_name);
	err = StEnumSession(g_server.admin, &es);
	if (err != ERR_NO_ERROR)
	{
		se_set_cedar_error(err, "StEnumSession failed", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	size_t n = (size_t)es.NumSession;
	if (n > capacity)
	{
		n = capacity;
	}
	for (size_t i = 0; i < n; i++)
	{
		RPC_ENUM_SESSION_ITEM *src = &es.Sessions[i];
		SeMacSessionInfo *dst = &out_items[i];
		memset(dst, 0, sizeof(*dst));
		se_copy_str(dst->name, sizeof(dst->name), src->Name);
		se_copy_str(dst->username, sizeof(dst->username), src->Username);
		se_ip_to_str(&src->ClientIP, dst->client_ip, sizeof(dst->client_ip));
		se_copy_str(dst->hostname, sizeof(dst->hostname), src->Hostname);
		dst->current_num_tcp = src->CurrentNumTcp;
		dst->packet_bytes = src->PacketSize;
		dst->packet_count = src->PacketNum;
		dst->created_time_ms = src->CreatedTime;
		dst->last_comm_time_ms = src->LastCommTime;
		dst->is_secure_nat = src->SecureNATMode;
		dst->is_bridge = src->BridgeMode;
	}
	*out_count = (size_t)es.NumSession;

	FreeRpcEnumSession(&es);
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

bool SeMacServerSetDnsProxyVgsHostname(const char *hostname)
{
	if (!se_valid_str_bounded(hostname != NULL ? hostname : "", MAX_HOST_NAME_LEN, true))
	{
		se_set_error(ERR_INVALID_PARAMETER, "Invalid hostname", NULL, 0);
		return false;
	}

	pthread_mutex_lock(&g_api_lock);
	if (!g_initialized)
	{
		se_set_error(ERR_INTERNAL_ERROR, "SeMacInit must be called first", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}
	SetDnsProxyVgsHostname((char *)(hostname != NULL ? hostname : ""));
	pthread_mutex_unlock(&g_api_lock);
	return true;
}

/* =========================================================================
 * Opaque Pack API
 * ========================================================================= */

SeMacPack *SeMacPackNew(void)
{
	SeMacPack *w = (SeMacPack *)calloc(1, sizeof(SeMacPack));
	if (w == NULL)
	{
		return NULL;
	}
	w->pack = NewPack();
	if (w->pack == NULL)
	{
		free(w);
		return NULL;
	}
	w->borrowed = false;
	return w;
}

void SeMacPackFree(SeMacPack *pack)
{
	if (pack == NULL)
	{
		return;
	}
	if (!pack->borrowed && pack->pack != NULL)
	{
		FreePack(pack->pack);
	}
	pack->pack = NULL;
	free(pack);
}

bool SeMacPackAddStr(SeMacPack *pack, const char *name, const char *value)
{
	if (pack == NULL || pack->pack == NULL || name == NULL || value == NULL)
	{
		return false;
	}
	return PackAddStr(pack->pack, (char *)name, (char *)value) != NULL;
}

bool SeMacPackAddUniStr(SeMacPack *pack, const char *name, const char *utf8_value)
{
	UINT uni_bytes;
	wchar_t *uni_buf;
	bool ok;
	if (pack == NULL || pack->pack == NULL || name == NULL || utf8_value == NULL)
	{
		return false;
	}
	uni_bytes = CalcUtf8ToUni((BYTE *)utf8_value, (UINT)strlen(utf8_value));
	if (uni_bytes < sizeof(wchar_t))
	{
		uni_bytes = sizeof(wchar_t);
	}
	uni_buf = (wchar_t *)calloc(1, (size_t)uni_bytes + sizeof(wchar_t));
	if (uni_buf == NULL)
	{
		return false;
	}
	if (utf8_value[0] != '\0')
	{
		Utf8ToUni(uni_buf, uni_bytes, (BYTE *)utf8_value, (UINT)strlen(utf8_value));
	}
	ok = PackAddUniStr(pack->pack, (char *)name, uni_buf) != NULL;
	free(uni_buf);
	return ok;
}

bool SeMacPackAddInt(SeMacPack *pack, const char *name, uint32_t value)
{
	if (pack == NULL || pack->pack == NULL || name == NULL)
	{
		return false;
	}
	return PackAddInt(pack->pack, (char *)name, (UINT)value) != NULL;
}

bool SeMacPackAddInt64(SeMacPack *pack, const char *name, uint64_t value)
{
	if (pack == NULL || pack->pack == NULL || name == NULL)
	{
		return false;
	}
	return PackAddInt64(pack->pack, (char *)name, (UINT64)value) != NULL;
}

bool SeMacPackAddBool(SeMacPack *pack, const char *name, bool value)
{
	if (pack == NULL || pack->pack == NULL || name == NULL)
	{
		return false;
	}
	return PackAddBool(pack->pack, (char *)name, value) != NULL;
}

bool SeMacPackAddData(SeMacPack *pack, const char *name, const void *data, size_t size)
{
	if (pack == NULL || pack->pack == NULL || name == NULL || (size > 0 && data == NULL) || size > UINT32_MAX)
	{
		return false;
	}
	return PackAddData(pack->pack, (char *)name, (void *)data, (UINT)size) != NULL;
}

bool SeMacPackGetStr(const SeMacPack *pack, const char *name, char *out_buf, size_t out_buf_size)
{
	if (pack == NULL || pack->pack == NULL || name == NULL || out_buf == NULL || out_buf_size == 0)
	{
		return false;
	}
	return PackGetStr(pack->pack, (char *)name, out_buf, (UINT)out_buf_size);
}

bool SeMacPackGetStrEx(const SeMacPack *pack, const char *name, uint32_t index, char *out_buf, size_t out_buf_size)
{
	if (pack == NULL || pack->pack == NULL || name == NULL || out_buf == NULL || out_buf_size == 0)
	{
		return false;
	}
	return PackGetStrEx(pack->pack, (char *)name, out_buf, (UINT)out_buf_size, (UINT)index);
}

bool SeMacPackGetUniStr(const SeMacPack *pack, const char *name, char *out_utf8_buf, size_t out_utf8_buf_size)
{
	size_t wcap_chars = 8192;
	wchar_t *wbuf;
	bool ok;
	if (pack == NULL || pack->pack == NULL || name == NULL || out_utf8_buf == NULL || out_utf8_buf_size == 0)
	{
		return false;
	}
	wbuf = (wchar_t *)calloc(wcap_chars, sizeof(wchar_t));
	if (wbuf == NULL)
	{
		return false;
	}
	ok = PackGetUniStr(pack->pack, (char *)name, wbuf, (UINT)(wcap_chars * sizeof(wchar_t)));
	if (!ok)
	{
		free(wbuf);
		out_utf8_buf[0] = '\0';
		return false;
	}
	out_utf8_buf[0] = '\0';
	UniToUtf8((BYTE *)out_utf8_buf, (UINT)out_utf8_buf_size, wbuf);
	out_utf8_buf[out_utf8_buf_size - 1] = '\0';
	free(wbuf);
	return true;
}

bool SeMacPackGetInt(const SeMacPack *pack, const char *name, uint32_t *out_value)
{
	if (pack == NULL || pack->pack == NULL || name == NULL || out_value == NULL)
	{
		return false;
	}
	if (!PackIsValueExists(pack->pack, (char *)name))
	{
		return false;
	}
	*out_value = (uint32_t)PackGetInt(pack->pack, (char *)name);
	return true;
}

bool SeMacPackGetInt64(const SeMacPack *pack, const char *name, uint64_t *out_value)
{
	if (pack == NULL || pack->pack == NULL || name == NULL || out_value == NULL)
	{
		return false;
	}
	if (!PackIsValueExists(pack->pack, (char *)name))
	{
		return false;
	}
	*out_value = (uint64_t)PackGetInt64(pack->pack, (char *)name);
	return true;
}

bool SeMacPackGetBool(const SeMacPack *pack, const char *name, bool *out_value)
{
	if (pack == NULL || pack->pack == NULL || name == NULL || out_value == NULL)
	{
		return false;
	}
	if (!PackIsValueExists(pack->pack, (char *)name))
	{
		return false;
	}
	*out_value = PackGetBool(pack->pack, (char *)name);
	return true;
}

size_t SeMacPackGetDataSize(const SeMacPack *pack, const char *name)
{
	if (pack == NULL || pack->pack == NULL || name == NULL)
	{
		return 0;
	}
	return (size_t)PackGetDataSize(pack->pack, (char *)name);
}

bool SeMacPackGetData(const SeMacPack *pack, const char *name, void *out_buf, size_t out_buf_size, size_t *out_size)
{
	UINT sz;
	if (pack == NULL || pack->pack == NULL || name == NULL || out_size == NULL)
	{
		return false;
	}
	if (!PackIsValueExists(pack->pack, (char *)name))
	{
		return false;
	}
	sz = PackGetDataSize(pack->pack, (char *)name);
	*out_size = (size_t)sz;
	if (sz == 0)
	{
		return true;
	}
	if (out_buf == NULL || out_buf_size < (size_t)sz)
	{
		return false;
	}
	return PackGetData2(pack->pack, (char *)name, out_buf, sz);
}

uint32_t SeMacPackGetIndexCount(const SeMacPack *pack, const char *name)
{
	if (pack == NULL || pack->pack == NULL || name == NULL)
	{
		return 0;
	}
	return (uint32_t)PackGetIndexCount(pack->pack, (char *)name);
}

/* =========================================================================
 * Extension Hooks & Strict TLS-Verified WpcCall
 * ========================================================================= */

bool SeMacServerSetDdnsHooks(SeMacDdnsReqHook req_hook, SeMacDdnsRespHook resp_hook, void *user_data)
{
	pthread_mutex_lock(&g_api_lock);
	if (!g_initialized)
	{
		se_set_error(ERR_INTERNAL_ERROR, "SeMacInit must be called first", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	pthread_mutex_lock(&g_hook_lock);
	g_hooks.ddns_req_hook = req_hook;
	g_hooks.ddns_resp_hook = resp_hook;
	g_hooks.ddns_user_data = user_data;
	pthread_mutex_unlock(&g_hook_lock);

	if (g_server.server != NULL && g_server.server->DDnsClient != NULL)
	{
		if (req_hook != NULL || resp_hook != NULL)
		{
			DcSetExtensionHooks(g_server.server->DDnsClient, se_ddns_req_bridge, se_ddns_resp_bridge, NULL);
		}
		else
		{
			DcSetExtensionHooks(g_server.server->DDnsClient, NULL, NULL, NULL);
		}
	}

	pthread_mutex_unlock(&g_api_lock);
	return true;
}

void SeMacServerTriggerDdns(void)
{
	pthread_mutex_lock(&g_api_lock);
	if (g_server.server != NULL && g_server.server->DDnsClient != NULL)
	{
		DDNS_CLIENT *c = g_server.server->DDnsClient;
		c->NextRegisterTick_IPv4 = 0;
		c->NextRegisterTick_IPv6 = 0;
		Set(c->Event);
	}
	pthread_mutex_unlock(&g_api_lock);
}

bool SeMacSetOpenVpnPollHook(SeMacOpenVpnPollHook hook, void *user_data)
{
	pthread_mutex_lock(&g_api_lock);
	if (!g_initialized)
	{
		se_set_error(ERR_INTERNAL_ERROR, "SeMacInit must be called first", NULL, 0);
		pthread_mutex_unlock(&g_api_lock);
		return false;
	}

	pthread_mutex_lock(&g_hook_lock);
	g_hooks.ovpn_poll_hook = hook;
	g_hooks.ovpn_user_data = user_data;
	pthread_mutex_unlock(&g_hook_lock);

	if (hook != NULL)
	{
		OvsSetUdpPreSessionHook(se_ovpn_poll_bridge, NULL);
	}
	else
	{
		OvsSetUdpPreSessionHook(NULL, NULL);
	}

	pthread_mutex_unlock(&g_api_lock);
	return true;
}

static bool se_parse_strict_uint(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long long v;
	if (s == NULL || s[0] == '\0')
	{
		return false;
	}
	for (const char *p = s; *p != '\0'; p++)
	{
		if (!isdigit((unsigned char)*p))
		{
			return false;
		}
	}
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno != 0 || end == NULL || *end != '\0')
	{
		return false;
	}
	*out = (uint64_t)v;
	return true;
}

static bool se_recv_chunked_body(SOCK *s, BUF *dst, size_t max_recv_size, UINT *out_err)
{
	for (;;)
	{
		char *line = RecvLine(s, HTTP_HEADER_LINE_MAX_SIZE);
		char *semi;
		unsigned long long chunk_size;
		char *end = NULL;

		if (line == NULL)
		{
			*out_err = ERR_DISCONNECTED;
			return false;
		}
		semi = strchr(line, ';');
		if (semi != NULL)
		{
			*semi = '\0';
		}
		Trim(line);
		if (line[0] == '\0')
		{
			Free(line);
			*out_err = ERR_PROTOCOL_ERROR;
			return false;
		}
		errno = 0;
		chunk_size = strtoull(line, &end, 16);
		if (errno != 0 || end == NULL || *end != '\0')
		{
			Free(line);
			*out_err = ERR_PROTOCOL_ERROR;
			return false;
		}
		Free(line);

		if (chunk_size == 0ULL)
		{
			/* Consume trailing empty line / trailers cleanly */
			for (UINT trailers = 0; trailers < 64; trailers++)
			{
				char *tr = RecvLine(s, HTTP_HEADER_LINE_MAX_SIZE);
				if (tr == NULL)
				{
					break;
				}
				bool done = (tr[0] == '\0');
				Free(tr);
				if (done)
				{
					break;
				}
			}
			return true;
		}

		if (chunk_size > (unsigned long long)(max_recv_size - dst->Size))
		{
			*out_err = ERR_PROTOCOL_ERROR;
			return false;
		}

		size_t remaining = (size_t)chunk_size;
		uint8_t tmp[WPC_RECV_BUF_SIZE];
		while (remaining > 0)
		{
			UINT want = (UINT)(remaining < sizeof(tmp) ? remaining : sizeof(tmp));
			UINT got = Recv(s, tmp, want, s->SecureMode);
			if (got == 0)
			{
				*out_err = ERR_DISCONNECTED;
				return false;
			}
			WriteBuf(dst, tmp, got);
			remaining -= got;
		}

		/* Expect CRLF after chunk payload */
		char *crlf = RecvLine(s, 64);
		if (crlf == NULL || crlf[0] != '\0')
		{
			if (crlf != NULL) Free(crlf);
			*out_err = ERR_PROTOCOL_ERROR;
			return false;
		}
		Free(crlf);
	}
}

SeMacPack *SeMacWpcCall(
	const char *url,
	const char *function_name,
	const SeMacPack *req_pack,
	const SeMacWpcCallOptions *options,
	uint32_t *out_error_code)
{
	URL_DATA data;
	WPC_CONNECT con;
	SSL_VERIFY_OPTION verify_opt;
	LIST *ca_list = NULL;
	PACK *send_pack = NULL;
	BUF *wpc_buf = NULL;
	BUF *send_buf = NULL;
	BUF *recv_buf = NULL;
	HTTP_HEADER *req_hdr = NULL;
	HTTP_HEADER *resp_hdr = NULL;
	SOCK *s = NULL;
	WPC_PACKET wpc_resp;
	SeMacPack *result = NULL;
	uint32_t local_err = ERR_INTERNAL_ERROR;
	size_t max_recv_size = DDNS_RPC_MAX_RECV_SIZE;
	uint32_t timeout_connect = 15000U;
	uint32_t timeout_comm = 30000U;
	UINT sock_err = 0;
	UINT ssl_err = 0;

	if (out_error_code != NULL)
	{
		*out_error_code = ERR_INTERNAL_ERROR;
	}

	pthread_mutex_lock(&g_api_lock);
	bool init_ok = g_initialized;
	pthread_mutex_unlock(&g_api_lock);
	if (!init_ok)
	{
		se_set_error(ERR_INTERNAL_ERROR, "SeMacInit must be called first", NULL, 0);
		return NULL;
	}

	if (!se_valid_str_bounded(url, MAX_SIZE * 2, false) ||
		!se_valid_str_bounded(function_name, 128, false))
	{
		local_err = ERR_INVALID_PARAMETER;
		if (out_error_code != NULL) *out_error_code = local_err;
		se_set_error(local_err, "Invalid WPC URL or function_name", NULL, 0);
		return NULL;
	}

	if (options != NULL)
	{
		if (options->max_recv_size > (size_t)DDNS_RPC_MAX_RECV_SIZE)
		{
			local_err = ERR_INVALID_PARAMETER;
			if (out_error_code != NULL) *out_error_code = local_err;
			se_set_error(local_err, "max_recv_size exceeds DDNS_RPC_MAX_RECV_SIZE", NULL, 0);
			return NULL;
		}
		if (options->max_recv_size > 0)
		{
			max_recv_size = options->max_recv_size;
		}
		if (options->timeout_connect_ms > 0) timeout_connect = options->timeout_connect_ms;
		if (options->timeout_comm_ms > 0) timeout_comm = options->timeout_comm_ms;
		if (options->pinned_sha1_count > 0 && options->pinned_sha1_hashes == NULL)
		{
			local_err = ERR_INVALID_PARAMETER;
			if (out_error_code != NULL) *out_error_code = local_err;
			return NULL;
		}
	}

	Zero(&data, sizeof(data));
	if (!ParseUrl(&data, (char *)url, true, NULL) || !data.Secure ||
		data.HostName[0] == '\0' || data.Port == 0 || data.Port > 65535)
	{
		local_err = ERR_INVALID_PARAMETER;
		if (out_error_code != NULL) *out_error_code = local_err;
		se_set_error(local_err, "SeMacWpcCall requires a valid https:// URL", NULL, 0);
		return NULL;
	}

	if (options != NULL && options->sni_override != NULL && options->sni_override[0] != '\0')
	{
		StrCpy(data.SniString, sizeof(data.SniString), (char *)options->sni_override);
	}

	/* Deep-clone request PACK so caller's pack stays const */
	if (req_pack != NULL && req_pack->pack != NULL)
	{
		BUF *clone_buf = PackToBuf(req_pack->pack);
		if (clone_buf != NULL)
		{
			SeekBuf(clone_buf, 0, 0);
			send_pack = BufToPack(clone_buf);
			FreeBuf(clone_buf);
		}
	}
	else
	{
		send_pack = NewPack();
	}
	if (send_pack == NULL)
	{
		local_err = ERR_INTERNAL_ERROR;
		goto cleanup;
	}
	PackAddStr(send_pack, "function", (char *)function_name);

	wpc_buf = WpcGeneratePacket(send_pack, NULL, NULL);
	FreePack(send_pack);
	send_pack = NULL;
	if (wpc_buf == NULL)
	{
		local_err = ERR_INTERNAL_ERROR;
		goto cleanup;
	}
	SeekBuf(wpc_buf, wpc_buf->Size, 0);
	WriteBufInt(wpc_buf, 0);
	SeekBuf(wpc_buf, 0, 0);

	Zero(&con, sizeof(con));
	StrCpy(con.HostName, sizeof(con.HostName), data.HostName);
	con.Port = data.Port;
	con.ProxyType = PROXY_DIRECT;
	con.DontCheckCert = false;

	s = WpcSockConnectEx(&con, &sock_err, timeout_connect, NULL);
	if (s == NULL)
	{
		local_err = (sock_err != 0) ? sock_err : ERR_CONNECT_FAILED;
		goto cleanup;
	}

	Zero(&verify_opt, sizeof(verify_opt));
	verify_opt.VerifyPeer = true;
	verify_opt.AddDefaultCA = true;
	verify_opt.VerifyHostname = true;
	if (options != NULL && (options->pinned_sha1_count > 0 || options->verify_cb != NULL) &&
		(options->ca_cert_pem == NULL || options->ca_cert_pem[0] == '\0'))
	{
		/* Defer self-signed CA failures until leaf SHA-1 pin and/or verify_cb executes below */
		verify_opt.PromptOnVerifyFail = true;
	}
	if (options != NULL && options->ca_cert_pem != NULL && options->ca_cert_pem[0] != '\0')
	{
		ca_list = se_parse_pem_cert_list(options->ca_cert_pem);
		if (ca_list == NULL)
		{
			local_err = ERR_INVALID_PARAMETER;
			goto cleanup;
		}
		verify_opt.CaList = ca_list;
	}

	char *sni_host = !IsEmptyStr(data.SniString) ? data.SniString : data.HostName;
	if (!StartSSLEx3(s, NULL, NULL, NULL, 0, sni_host, &verify_opt, &ssl_err))
	{
		local_err = (ssl_err != 0) ? ssl_err : ERR_CERT_NOT_TRUSTED;
		goto cleanup;
	}

	if (s->RemoteX == NULL || !CheckXDateNow(s->RemoteX))
	{
		local_err = ERR_CERT_NOT_TRUSTED;
		goto cleanup;
	}

	/* Optional caller SHA-1 pin & custom verification callback */
	if (options != NULL && (options->pinned_sha1_count > 0 || options->verify_cb != NULL))
	{
		UCHAR cert_sha1[SHA1_SIZE];
		bool ca_verified = (ssl_err == 0);
		Zero(cert_sha1, sizeof(cert_sha1));
		GetXDigest(s->RemoteX, cert_sha1, true);

		if (options->pinned_sha1_count > 0)
		{
			bool pin_ok = false;
			for (size_t i = 0; i < options->pinned_sha1_count; i++)
			{
				const uint8_t *cand = options->pinned_sha1_hashes + (i * SE_MAC_SHA1_SIZE);
				if (se_consttime_equal(cert_sha1, cand, SE_MAC_SHA1_SIZE))
				{
					pin_ok = true;
					break;
				}
			}
			if (!pin_ok)
			{
				local_err = ERR_CERT_NOT_TRUSTED;
				goto cleanup;
			}
		}

		if (options->verify_cb != NULL)
		{
			BUF *der = XToBuf(s->RemoteX, false);
			bool cb_ok = false;
			if (der != NULL)
			{
				cb_ok = options->verify_cb((const uint8_t *)der->Buf, (size_t)der->Size,
					cert_sha1, sni_host, ca_verified, options->verify_user_data);
				FreeBuf(der);
			}
			if (!cb_ok)
			{
				local_err = ERR_CERT_NOT_TRUSTED;
				goto cleanup;
			}
		}
	}

	SetTimeout(s, timeout_comm);

	req_hdr = NewHttpHeader(WPC_HTTP_POST_NAME, data.Target, "HTTP/1.1");
	AddHttpValue(req_hdr, NewHttpValue("Connection", "close"));
	AddHttpValue(req_hdr, NewHttpValue("User-Agent", WPC_USER_AGENT));
	AddHttpValue(req_hdr, NewHttpValue("Pragma", "no-cache"));
	AddHttpValue(req_hdr, NewHttpValue("Cache-Control", "no-cache"));
	AddHttpValue(req_hdr, NewHttpValue("Host", data.HeaderHostName));
	AddHttpValue(req_hdr, NewHttpValue("Content-Type", "application/x-www-form-urlencoded"));
	{
		char len_str[32];
		ToStr(len_str, StrLen((char *)wpc_buf->Buf));
		AddHttpValue(req_hdr, NewHttpValue("Content-Length", len_str));
	}
	if (options != NULL &&
		options->additional_header_name != NULL && options->additional_header_name[0] != '\0' &&
		options->additional_header_value != NULL && options->additional_header_value[0] != '\0')
	{
		AddHttpValue(req_hdr, NewHttpValue(
			(char *)options->additional_header_name,
			(char *)options->additional_header_value));
	}

	{
		char *hdr_str = HttpHeaderToStr(req_hdr);
		FreeHttpHeader(req_hdr);
		req_hdr = NULL;
		if (hdr_str == NULL)
		{
			local_err = ERR_INTERNAL_ERROR;
			goto cleanup;
		}
		send_buf = NewBuf();
		WriteBuf(send_buf, hdr_str, StrLen(hdr_str));
		Free(hdr_str);
		WriteBuf(send_buf, wpc_buf->Buf, StrLen((char *)wpc_buf->Buf));
	}
	FreeBuf(wpc_buf);
	wpc_buf = NULL;

	if (!SendAll(s, send_buf->Buf, send_buf->Size, s->SecureMode))
	{
		local_err = ERR_DISCONNECTED;
		goto cleanup;
	}
	FreeBuf(send_buf);
	send_buf = NULL;

	UINT num_continue = 0;
	for (;;)
	{
		resp_hdr = RecvHttpHeader(s);
		if (resp_hdr == NULL)
		{
			local_err = ERR_DISCONNECTED;
			goto cleanup;
		}
		UINT status_code = 0;
		if (StrLen(resp_hdr->Method) == 8 && Cmp(resp_hdr->Method, "HTTP/1.", 7) == 0)
		{
			status_code = ToInt(resp_hdr->Target);
		}
		if (status_code == 100 && num_continue < 5)
		{
			num_continue++;
			FreeHttpHeader(resp_hdr);
			resp_hdr = NULL;
			continue;
		}
		if (status_code == 404)
		{
			local_err = ERR_OBJECT_NOT_FOUND;
			goto cleanup;
		}
		if (status_code == 401 || status_code == 407)
		{
			local_err = ERR_PROXY_AUTH_FAILED;
			goto cleanup;
		}
		if (status_code != 200)
		{
			local_err = ERR_PROTOCOL_ERROR;
			goto cleanup;
		}
		break;
	}

	recv_buf = NewBuf();
	HTTP_VALUE *te_val = GetHttpValue(resp_hdr, "Transfer-Encoding");
	HTTP_VALUE *cl_val = GetHttpValue(resp_hdr, "Content-Length");

	if (te_val != NULL && SearchStrEx(te_val->Data, "chunked", 0, false) != INFINITE)
	{
		FreeHttpHeader(resp_hdr);
		resp_hdr = NULL;
		UINT chunk_err = ERR_PROTOCOL_ERROR;
		if (!se_recv_chunked_body(s, recv_buf, max_recv_size, &chunk_err))
		{
			local_err = chunk_err;
			goto cleanup;
		}
	}
	else if (cl_val != NULL)
	{
		uint64_t content_len = 0;
		char cl_trimmed[64];
		se_copy_str(cl_trimmed, sizeof(cl_trimmed), cl_val->Data);
		Trim(cl_trimmed);
		if (!se_parse_strict_uint(cl_trimmed, &content_len) || content_len > (uint64_t)max_recv_size)
		{
			local_err = ERR_PROTOCOL_ERROR;
			goto cleanup;
		}
		FreeHttpHeader(resp_hdr);
		resp_hdr = NULL;

		uint8_t tmp[WPC_RECV_BUF_SIZE];
		uint64_t remaining = content_len;
		while (remaining > 0)
		{
			UINT want = (UINT)(remaining < sizeof(tmp) ? remaining : sizeof(tmp));
			UINT got = Recv(s, tmp, want, s->SecureMode);
			if (got == 0)
			{
				local_err = ERR_DISCONNECTED;
				goto cleanup;
			}
			WriteBuf(recv_buf, tmp, got);
			remaining -= got;
		}
	}
	else
	{
		FreeHttpHeader(resp_hdr);
		resp_hdr = NULL;

		uint8_t tmp[WPC_RECV_BUF_SIZE];
		for (;;)
		{
			UINT got = Recv(s, tmp, sizeof(tmp), s->SecureMode);
			if (got == 0)
			{
				break;
			}
			if ((size_t)recv_buf->Size + (size_t)got > max_recv_size)
			{
				local_err = ERR_PROTOCOL_ERROR;
				goto cleanup;
			}
			WriteBuf(recv_buf, tmp, got);
		}
	}

	SeekBuf(recv_buf, 0, 0);
	Zero(&wpc_resp, sizeof(wpc_resp));
	if (!WpcParsePacket(&wpc_resp, recv_buf))
	{
		local_err = ERR_PROTOCOL_ERROR;
		goto cleanup;
	}
	if (wpc_resp.Cert != NULL)
	{
		FreeX(wpc_resp.Cert);
		wpc_resp.Cert = NULL;
	}

	result = (SeMacPack *)calloc(1, sizeof(SeMacPack));
	if (result == NULL)
	{
		if (wpc_resp.Pack != NULL) FreePack(wpc_resp.Pack);
		local_err = ERR_INTERNAL_ERROR;
		goto cleanup;
	}
	result->pack = wpc_resp.Pack;
	result->borrowed = false;
	local_err = ERR_NO_ERROR;
	se_clear_error();

cleanup:
	if (resp_hdr != NULL) FreeHttpHeader(resp_hdr);
	if (req_hdr != NULL) FreeHttpHeader(req_hdr);
	if (ca_list != NULL) FreeXList(ca_list);
	if (send_pack != NULL) FreePack(send_pack);
	if (wpc_buf != NULL) FreeBuf(wpc_buf);
	if (send_buf != NULL) FreeBuf(send_buf);
	if (recv_buf != NULL) FreeBuf(recv_buf);
	if (s != NULL)
	{
		Disconnect(s);
		ReleaseSock(s);
	}
	if (result == NULL)
	{
		se_set_cedar_error(local_err, "SeMacWpcCall failed", NULL, 0);
	}
	if (out_error_code != NULL)
	{
		*out_error_code = local_err;
	}
	return result;
}

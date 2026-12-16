/*
 * Copyright (c) 2026 SoftEtherVPN Project.
 * Licensed under the Apache License, Version 2.0.
 */

#ifndef SE_MACOS_H
#define SE_MACOS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SE_MAC_SHA1_SIZE 20U
#define SE_MAC_MAX_RECV_SIZE 39845888U
#define SE_MAC_OPENVPN_POLL_MAX_REPLY 256U

/* =========================================================================
 * Lifecycle
 * ========================================================================= */

bool SeMacInit(const char *config_dir);
void SeMacFree(void);
bool SeMacIsInitialized(void);
uint32_t SeMacGetLastError(char *err_buf, size_t err_buf_size);

/* =========================================================================
 * Client
 * ========================================================================= */

typedef enum SeMacClientState {
	SE_MAC_CLIENT_IDLE = 0,
	SE_MAC_CLIENT_CONNECTING = 1,
	SE_MAC_CLIENT_CONNECTED = 2,
	SE_MAC_CLIENT_CONFIG_OK = 3,
	SE_MAC_CLIENT_DISCONNECTING = 4,
	SE_MAC_CLIENT_ERROR = 5
} SeMacClientState;

typedef struct SeMacClientConfig {
	char host[256];
	uint16_t port;
	char hub[256];
	char username[256];
	char password[256];
	const char *client_cert_pem;
	const char *client_key_pem;
	const char *server_ca_pem;
	bool verify_server_cert;
	bool allow_insecure_self_signed;
	uint8_t pinned_server_sha1[SE_MAC_SHA1_SIZE];
	bool has_pinned_server_sha1;
	bool use_encrypt;
	bool use_compress;
	uint32_t max_connections;
	bool disable_udp_accel;
	bool enable_ipv6;
	int32_t tun_fd;
	uint32_t dhcp_timeout_ms;
} SeMacClientConfig;

typedef struct SeMacClientIpConfig {
	bool has_ipv4;
	char ipv4_addr[16];
	char ipv4_mask[16];
	char ipv4_gateway[16];
	char ipv4_dns1[16];
	char ipv4_dns2[16];
	uint32_t dhcp_lease_sec;
	bool has_ipv6;
	char ipv6_addr[64];
	char ipv6_mask[64];
	char ipv6_gateway[64];
	char ipv6_dns[64];
	uint32_t mtu;
} SeMacClientIpConfig;

typedef struct SeMacClientStatus {
	SeMacClientState state;
	uint32_t last_error;
	char error_message[256];
	uint64_t bytes_sent;
	uint64_t bytes_recv;
	uint64_t connected_since_ms;
	SeMacClientIpConfig ip_config;
} SeMacClientStatus;

bool SeMacClientStart(void);
bool SeMacClientConnect(const SeMacClientConfig *config, char *err_buf, size_t err_buf_size);
bool SeMacClientDisconnect(void);
bool SeMacClientSetTunFd(int32_t fd);
bool SeMacClientGetStatus(SeMacClientStatus *out_status);
void SeMacClientStop(void);

/* =========================================================================
 * Server / Virtual Hub / User / ACL / SecureNAT / Listener / Protocols
 * ========================================================================= */

typedef struct SeMacAclRule {
	bool active;
	uint32_t priority;
	bool discard;
	char src_cidr[64];
	char dst_cidr[64];
	uint8_t protocol;
	uint16_t src_port_start;
	uint16_t src_port_end;
	uint16_t dst_port_start;
	uint16_t dst_port_end;
	bool check_tcp_state;
	bool established;
	char src_username[256];
	char dst_username[256];
	char note[256];
} SeMacAclRule;

typedef struct SeMacSecureNatConfig {
	bool enable;
	char virtual_ip[16];
	char virtual_mask[16];
	bool use_nat;
	uint32_t mtu;
	uint32_t nat_tcp_timeout_sec;
	uint32_t nat_udp_timeout_sec;
	bool use_dhcp;
	char dhcp_lease_start[16];
	char dhcp_lease_end[16];
	char dhcp_subnet_mask[16];
	uint32_t dhcp_expire_sec;
	char dhcp_gateway[16];
	char dhcp_dns1[16];
	char dhcp_dns2[16];
	char dhcp_domain[256];
	bool save_log;
} SeMacSecureNatConfig;

typedef struct SeMacServerStats {
	bool running;
	uint32_t num_hubs;
	uint32_t num_sessions_total;
	uint32_t num_sessions_client;
	uint32_t num_users;
	uint32_t num_tcp_connections;
	uint64_t bytes_sent;
	uint64_t bytes_recv;
	uint64_t uptime_ms;
	char listen_ip[64];
	char ddns_hostname[64];
	char ddns_fqdn[256];
	char ddns_ipv4[64];
	char ddns_ipv6[64];
	uint32_t ddns_err_ipv4;
	uint32_t ddns_err_ipv6;
	bool secure_nat_enabled;
	uint32_t acl_count;
} SeMacServerStats;

typedef struct SeMacSessionInfo {
	char name[256];
	char username[256];
	char client_ip[64];
	char hostname[256];
	uint32_t current_num_tcp;
	uint64_t packet_bytes;
	uint64_t packet_count;
	uint64_t created_time_ms;
	uint64_t last_comm_time_ms;
	bool is_secure_nat;
	bool is_bridge;
} SeMacSessionInfo;

bool SeMacServerStart(const char *listen_ip, bool disable_default_listeners, bool enable_ddns);
void SeMacServerStop(void);
bool SeMacServerSetDdnsEnabled(bool enable);
bool SeMacServerGetServerCertSha1(uint8_t out_sha1[SE_MAC_SHA1_SIZE]);
bool SeMacServerEnsureHub(const char *hub_name, const char *admin_password, uint32_t max_sessions, bool no_enum, bool online);
bool SeMacServerSetHubOnline(const char *hub_name, bool online);
bool SeMacServerSetHubLog(const char *hub_name, bool save_security_log, bool save_packet_log);
bool SeMacServerEnsureUser(const char *hub_name, const char *username, const char *password);
bool SeMacServerReplaceAcls(const char *hub_name, const SeMacAclRule *rules, size_t count);
bool SeMacServerGetAclCount(const char *hub_name, size_t *out_count);
bool SeMacServerEnableSecureNat(const char *hub_name, const SeMacSecureNatConfig *config);
bool SeMacServerSetListener(uint16_t port, bool enabled);
bool SeMacServerSetOpenVpn(bool enable_openvpn, bool enable_sstp, const uint16_t *udp_ports, size_t udp_port_count);
bool SeMacServerSetIpsec(bool l2tp_raw, bool l2tp_ipsec, bool etherip_ipsec, const char *psk, const char *default_hub);
bool SeMacServerSetIpsecPorts(uint16_t local_ike_port, uint16_t local_natt_port);
bool SeMacServerRestoreDdnsKey(const uint8_t *key_data, size_t key_len);
bool SeMacServerSetCertAndKey(const char *cert_pem, const char *key_pem);
bool SeMacServerGetStats(const char *hub_name, SeMacServerStats *out_stats);
bool SeMacServerEnumSessions(const char *hub_name, SeMacSessionInfo *out_items, size_t capacity, size_t *out_count);
bool SeMacServerSetDnsProxyVgsHostname(const char *hostname);

/* =========================================================================
 * Opaque Pack, Extension Hooks, and TLS-Verified WPC Call
 * ========================================================================= */

typedef struct SeMacPack SeMacPack;

SeMacPack *SeMacPackNew(void);
void SeMacPackFree(SeMacPack *pack);
bool SeMacPackAddStr(SeMacPack *pack, const char *name, const char *value);
bool SeMacPackAddUniStr(SeMacPack *pack, const char *name, const char *utf8_value);
bool SeMacPackAddInt(SeMacPack *pack, const char *name, uint32_t value);
bool SeMacPackAddInt64(SeMacPack *pack, const char *name, uint64_t value);
bool SeMacPackAddBool(SeMacPack *pack, const char *name, bool value);
bool SeMacPackAddData(SeMacPack *pack, const char *name, const void *data, size_t size);
bool SeMacPackGetStr(const SeMacPack *pack, const char *name, char *out_buf, size_t out_buf_size);
bool SeMacPackGetStrEx(const SeMacPack *pack, const char *name, uint32_t index, char *out_buf, size_t out_buf_size);
bool SeMacPackGetUniStr(const SeMacPack *pack, const char *name, char *out_utf8_buf, size_t out_buf_size);
bool SeMacPackGetInt(const SeMacPack *pack, const char *name, uint32_t *out_value);
bool SeMacPackGetInt64(const SeMacPack *pack, const char *name, uint64_t *out_value);
bool SeMacPackGetBool(const SeMacPack *pack, const char *name, bool *out_value);
size_t SeMacPackGetDataSize(const SeMacPack *pack, const char *name);
bool SeMacPackGetData(const SeMacPack *pack, const char *name, void *out_buf, size_t out_buf_size, size_t *out_size);
uint32_t SeMacPackGetIndexCount(const SeMacPack *pack, const char *name);

typedef void (*SeMacDdnsReqHook)(
	bool ipv6,
	const char *current_hostname,
	const char *current_fqdn,
	SeMacPack *req_pack,
	char *in_out_url,
	size_t url_buf_size,
	void *user_data);

typedef void (*SeMacDdnsRespHook)(
	const SeMacPack *resp_pack,
	void *user_data);

bool SeMacServerSetDdnsHooks(SeMacDdnsReqHook req_hook, SeMacDdnsRespHook resp_hook, void *user_data);
void SeMacServerTriggerDdns(void);

typedef bool (*SeMacOpenVpnPollHook)(
	const uint8_t *packet_data,
	size_t packet_size,
	const char *src_ip,
	uint16_t src_port,
	uint8_t *out_reply_buf,
	size_t reply_buf_capacity,
	size_t *out_reply_size,
	void *user_data);

bool SeMacSetOpenVpnPollHook(SeMacOpenVpnPollHook hook, void *user_data);

typedef bool (*SeMacTlsVerifyCallback)(
	const uint8_t *cert_der,
	size_t cert_der_len,
	const uint8_t cert_sha1[SE_MAC_SHA1_SIZE],
	const char *expected_hostname,
	bool ca_verified,
	void *user_data);

typedef struct SeMacWpcCallOptions {
	uint32_t timeout_connect_ms;
	uint32_t timeout_comm_ms;
	size_t max_recv_size;
	const char *ca_cert_pem;
	const uint8_t *pinned_sha1_hashes;
	size_t pinned_sha1_count;
	const char *sni_override;
	const char *additional_header_name;
	const char *additional_header_value;
	SeMacTlsVerifyCallback verify_cb;
	void *verify_user_data;
} SeMacWpcCallOptions;

SeMacPack *SeMacWpcCall(
	const char *url,
	const char *function_name,
	const SeMacPack *req_pack,
	const SeMacWpcCallOptions *options,
	uint32_t *out_error_code);

#ifdef __cplusplus
}
#endif

#endif /* SE_MACOS_H */

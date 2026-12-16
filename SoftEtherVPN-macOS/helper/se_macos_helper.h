/*
 * Copyright (c) 2026 SoftEtherVPN Project.
 * Licensed under the Apache License, Version 2.0.
 */

#ifndef SE_MACOS_HELPER_H
#define SE_MACOS_HELPER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SE_HELPER_IPC_MAGIC           0x53454D48U /* "SEMH" */
#define SE_HELPER_IPC_VERSION         1U
#define SE_HELPER_DEFAULT_SOCKET_PATH "/var/run/org.softether.macos.helper.sock"
#define SE_HELPER_PF_ANCHOR           "com.apple/softether.relay"
#define SE_HELPER_DNS_SERVICE_KEY     "State:/Network/Service/com.softether.macos.vpn/DNS"
#define SE_HELPER_MAX_PAYLOAD         4096U

#define SE_HELPER_PROTO_TCP           6U
#define SE_HELPER_PROTO_UDP           17U

typedef enum SeHelperCommand {
	SE_HELPER_CMD_PING = 1,
	SE_HELPER_CMD_OPEN_UTUN = 2,
	SE_HELPER_CMD_APPLY_ROUTES = 3,
	SE_HELPER_CMD_CLEAR_ROUTES = 4,
	SE_HELPER_CMD_ENABLE_PORT_FWD = 5,
	SE_HELPER_CMD_DISABLE_PORT_FWD = 6
} SeHelperCommand;

typedef enum SeHelperStatus {
	SE_HELPER_STATUS_OK = 0,
	SE_HELPER_STATUS_INVALID_ARG = 1,
	SE_HELPER_STATUS_FORBIDDEN = 2,
	SE_HELPER_STATUS_EXEC_FAILED = 3,
	SE_HELPER_STATUS_INTERNAL_ERR = 4
} SeHelperStatus;

typedef struct SeHelperMessageHeader {
	uint32_t magic;
	uint16_t version;
	uint16_t cmd;
	uint32_t status;
	uint32_t payload_len;
} SeHelperMessageHeader;

typedef struct SeHelperPingResponse {
	uint32_t version;
	uint32_t helper_pid;
	uint32_t helper_euid;
	uint32_t peer_uid;
} SeHelperPingResponse;

typedef struct SeHelperOpenUtunResponse {
	char ifname[16];
} SeHelperOpenUtunResponse;

typedef struct SeHelperRouteConfig {
	char ifname[16];
	char local_ipv4[46];
	char netmask_ipv4[46];
	char gateway_ipv4[46];
	char vpn_server_ipv4[46];
	char dns1_ipv4[46];
	char dns2_ipv4[46];
	uint32_t mtu;
	uint8_t set_default_route;
	uint8_t has_ipv6;
	uint8_t ipv6_prefix_len;
	uint8_t reserved;
	char local_ipv6[64];
	char gateway_ipv6[64];
	char dns_ipv6[64];
} SeHelperRouteConfig;

typedef struct SeHelperPortForwardRequest {
	char ext_ifname[16];
	uint8_t enable_tcp_443;
	uint8_t enable_ipsec_udp;
	uint16_t local_tcp_port;
	uint16_t local_ike_port;
	uint16_t local_natt_port;
} SeHelperPortForwardRequest;

bool SeHelperValidateIfName(const char *ifname, bool require_utun);
bool SeHelperValidateIpRoute(const SeHelperRouteConfig *cfg);
bool SeHelperValidateSingleForwardRule(const char *ext_ifname, uint32_t proto, uint16_t ext_port, uint16_t local_port);
bool SeHelperValidatePortForward(const SeHelperPortForwardRequest *req);
bool SeHelperFormatPfAnchorRules(const SeHelperPortForwardRequest *req, char *out_buf, size_t out_buf_size);

bool SeHelperIsPeerAuthorized(uid_t peer_uid, uid_t allowed_uid);
bool SeHelperWriteMessage(int sock_fd, const SeHelperMessageHeader *hdr, const void *payload, int pass_fd);
bool SeHelperReadMessage(int sock_fd, SeHelperMessageHeader *out_hdr, void *out_payload, size_t *inout_payload_len, int *out_fd);
bool SeHelperProcessOneClientRequest(int client_fd, uid_t peer_uid, bool dry_run);

#ifdef __cplusplus
}
#endif

#endif /* SE_MACOS_HELPER_H */

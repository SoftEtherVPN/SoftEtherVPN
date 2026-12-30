#include <unistd.h>
#include "Mayaqua/Mayaqua.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Object.h"
#include "Mayaqua/FileIO.h"
#include "Mayaqua/Str.h"
#include "Mayaqua/Internat.h"
#include "Mayaqua/Table.h"
#include "Mayaqua/Network.h"
#include "Mayaqua/Encrypt.h"
#include "Mayaqua/Kernel.h"
#include "Mayaqua/Cfg.h"
#include "Cedar/Cedar.h"
#include "Cedar/Account.h"
#include "Cedar/Connection.h"
#include "Cedar/Session.h"
#include "Cedar/Client.h"
#include "Cedar/VLanAndroid.h"
#include "se_cfg.h"
#include "CedarAdapter.h"
#include "SessionOwner.h"

extern int SeAwgLoadMemory(char *json);
extern void SeAwgStop(int server);
static CEDAR *core;
static VLAN_ANDROID *nic;
static int tun = -1;
static bool loaded, use6;

void SEIOSClose(void)
{
    if (loaded) SeAwgStop(0);
    loaded = false;
    if (nic) {
        VLanAndroidAbortDhcp(nic);
        if (nic->Session) {
            StopSession(nic->Session);
            ReleaseSession(nic->Session);
            nic->Session = NULL;
        }
        if (nic->Account) CiFreeAccount(nic->Account);
        nic->Account = NULL;
        VLanAndroidFree(nic);
        nic = NULL;
    }
    if (tun >= 0) close(tun);
    tun = -1;
    // Keep the process-wide Cedar runtime for subsequent provider starts.
}

int SEIOSOpen(const char *cfg, const char *profile, const char *hamcore)
{
    static char *argv[] = {"softether-ios", NULL};
    ACCOUNT *account = NULL;
    SE_NETCFG net;
    if (!cfg || !profile || !hamcore || nic || loaded) return 0;
    if (!core) {
        SetHamcorePath((char *)hamcore);
        InitMayaqua(false, false, 1, argv);
        InitCedar();
        core = NewCedar(NULL, NULL);
        if (!core) {
            FreeCedar();
            FreeMayaqua();
            return 0;
        }
    }
    if (!SeCfgLoadAccount(cfg, &account, &net)) return 0;
    CLIENT_OPTION *opt = account->ClientOption;
    if (!opt || !account->ClientAuth || !net.use_v4 ||
        UniStrCmpi(opt->AccountName, L"SE-Obfuscated") != 0 ||
        !account->CheckServerCert || !account->ServerCert ||
        opt->ProxyType != PROXY_DIRECT || !IsEmptyStr(opt->HintStr) ||
        IsEmptyStr(opt->Hostname) || !opt->Port || IsEmptyStr(opt->HubName) ||
        !SeAwgLoadMemory((char *)profile)) {
        CiFreeAccount(account);
        return 0;
    }
    loaded = true;
    nic = VLanAndroidNew(core, (net.mac_valid && !net.random_mac) ? net.mac : NULL);
    if (!nic) {
        CiFreeAccount(account);
        SEIOSClose();
        return 0;
    }
    nic->Account = account;
    VLanAndroidSetIPv4Enabled(nic, true);
    if (!net.dhcp)
        VLanAndroidSetStaticIPv4(nic, &net.ip, &net.mask, &net.gw, &net.dns1, &net.dns2);
    use6 = net.use_v6;
    VLanAndroidSetIPv6Enabled(nic, use6);
    if (use6 && net.v6_static)
        VLanAndroidSetStaticIPv6(nic, &net.v6ip, &net.s6_mask, &net.s6_gw, &net.s6_dns);
    StrCpy(opt->DeviceName, sizeof(opt->DeviceName), "SoftEther iOS");
    opt->NumRetry = 0;
    opt->MaxConnection = 1;
    opt->NoUdpAcceleration = true;
    opt->UseEncrypt = true;
    SESSION *session = NewClientSessionEx(core, opt, account->ClientAuth,
        VLanAndroidGetPacketAdapter(nic), account);
    if (!session) {
        SEIOSClose();
        return 0;
    }
    nic->Session = session;
    AddRef(session->ref);
    if (!VLanAndroidStart(nic)) {
        SEIOSClose();
        return 0;
    }
    return 1;
}

int SEIOSPoll(char *address, char *mask, char *dns, char *ip6, char *network6, int *prefix6, int default4)
{
    IP ip, subnet, gateway, dns1, dns2, server;
    UINT lease;
    if (!nic || !nic->Session || VLanAndroidIsError(nic) ||
        nic->Session->Halt || nic->Session->ForceStopFlag) return -1;
    if (!VLanAndroidIsConfigReady(nic) ||
        !VLanAndroidGetIPv4Config(nic, &ip, &subnet, &gateway, &dns1, &dns2, &lease, &server))
        return 0;
    if (IsZeroIP(&ip) || IsZeroIP(&subnet)) return -1;
    dns[0] = ip6[0] = network6[0] = 0;
    *prefix6 = 0;
    if (default4) {
        if (IsZeroIP(&gateway)) return -1;
        if (IsZeroIP(&dns1) && IsZeroIP(&dns2)) return -1;
        IPToStr(dns, 16, IsZeroIP(&dns1) ? &dns2 : &dns1);
    }
    if (use6) {
        IP addr6, prefix, mask6;
        if (!VLanAndroidGetIPv6Config(nic, &addr6, &prefix, &mask6, NULL, NULL, NULL, NULL)
            || IsZeroIP(&addr6)) return 0;
        *prefix6 = (int)SubnetMaskToInt6(&mask6);
        if (*prefix6 < 1 || *prefix6 > 128) return -1;
        IPToStr6(ip6, 64, &addr6);
        IPToStr6(network6, 64, &prefix);
    }
    IPToStr(address, 16, &ip);
    IPToStr(mask, 16, &subnet);
    return 1;
}

int SEIOSAttach(void)
{
    int flow = -1;
    if (SEAttachPacketChannel(nic, &tun, &flow) != 0) return -1;
    return flow;
}

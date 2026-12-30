#ifndef SE_SESSION_OWNER_H
#define SE_SESSION_OWNER_H
#include "PacketChannel.h"
// One provider, one serialized session. Poll returns -1, 0 (waiting), 1 (ready).
int SEIOSOpen(const char *cfg, const char *profile, const char *hamcore);
// Output buffer sizes: IPv4 fields 16 bytes, IPv6 fields 64 bytes.
int SEIOSPoll(char *address, char *mask, char *dns, char *ip6, char *network6, int *prefix6, int default4);
int SEIOSAttach(void);
void SEIOSClose(void);
#endif

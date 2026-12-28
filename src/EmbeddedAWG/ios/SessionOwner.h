#ifndef SE_SESSION_OWNER_H
#define SE_SESSION_OWNER_H
#include "PacketChannel.h"
// One provider, one serialized session. Poll returns -1, 0 (waiting), 1 (ready).
int SEIOSOpen(const char *cfg, const char *profile, const char *hamcore);
int SEIOSPoll(char *address, char *mask);
int SEIOSAttach(void);
void SEIOSClose(void);
#endif

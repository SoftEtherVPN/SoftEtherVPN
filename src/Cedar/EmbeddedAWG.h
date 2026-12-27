#ifndef SE_EMBEDDED_AWG_H
#define SE_EMBEDDED_AWG_H
#ifdef SE_EMBEDDED_AWG
#include "Listener.h"
#define LISTENER_AWG 7
int SeAwgStart(void);
void SeAwgStop(int server);
SOCK *SeAwgDial(char *host, IP *source, UINT port);
SOCK *SeAwgNext(void);
void SeAwgListen(LISTENER *listener);
#endif
#endif

#ifdef SE_EMBEDDED_AWG
#include "Cedar.h"
#include "EmbeddedAWG.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Object.h"
#include "Mayaqua/Str.h"

// The linked Go runtime owns the UDP bind and all network-facing packets.
// Cedar retains its native TLS socket API using an internal connected pair.
typedef unsigned long long SE_STREAM;
extern SE_STREAM SeAwgOpen(char *, char *, unsigned int);
extern SE_STREAM SeAwgAccept(char *, unsigned int *);
extern unsigned int SeAwgIO(SE_STREAM, void *, unsigned int, int);
extern void SeAwgClose(SE_STREAM);
typedef struct {
	SOCK *pair;
	SE_STREAM stream;
	bool send;
} SE_PUMP;

static void SeAwgPump(THREAD *thread, void *arg)
{
	SE_PUMP p = *(SE_PUMP *)arg;
	UCHAR *buf = Malloc(32768);
	NoticeThreadInit(thread);
	for (;;)
	{
		UINT n;
		if (p.send)
		{
			n = Recv(p.pair, buf, 32768, false);
			if (n == 0 || n > 32768 || SeAwgIO(p.stream, buf, n, 1) != n) break;
		}
		else
		{
			n = SeAwgIO(p.stream, buf, 32768, 0);
			if (n == 0 || !SendAll(p.pair, buf, n, false)) break;
		}
	}
	SeAwgClose(p.stream);
	Disconnect(p.pair);
	ReleaseSock(p.pair);
	Free(buf);
}

static SOCK *SeAwgAttach(SE_STREAM id, char *peer, UINT port, bool server)
{
	SOCK *app, *transport;
	UINT i;
	if (!id) return NULL;
	if (!NewTcpPair(&app, &transport))
	{
		SeAwgClose(id);
		return NULL;
	}
	app->ServerMode = server;
	StrToIP(&app->RemoteIP, peer);
	app->RemotePort = port;
	StrCpy(app->UnderlayProtocol, sizeof(app->UnderlayProtocol), "AmneziaWG 3.1");
	for (i = 0; i < 2; i++)
	{
		THREAD *t;
		SE_PUMP p;
		p.pair = transport;
		p.stream = id;
		p.send = (i == 0);
		AddRef(transport->ref);
		t = NewThread(SeAwgPump, &p);
		WaitThreadInit(t);
		ReleaseThread(t);
	}
	ReleaseSock(transport);
	return app;
}

SOCK *SeAwgDial(char *host, IP *source, UINT port)
{
	char local[64];
	SOCK *s;
	IPToStr(local, sizeof(local), source);
	s = SeAwgAttach(SeAwgOpen(host, local, port), host, port, false);
	if (s != NULL) CopyIP(&s->LocalIP, source);
	return s;
}

SOCK *SeAwgNext(void)
{
	char peer[16] = {0};
	UINT port = 0;
	SE_STREAM id = SeAwgAccept(peer, &port);
	return SeAwgAttach(id, peer, port, true);
}

void SeAwgListen(LISTENER *r)
{
	r->Status = LISTENER_STATUS_LISTENING;
	while (!r->Halt)
	{
		SOCK *s = SeAwgNext();
		if (s)
		{
			if (!r->Halt) TCPAccepted(r, s);
			else Disconnect(s);
			ReleaseSock(s);
		}
	}
	SeAwgStop(1);
}
#endif

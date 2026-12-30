// Exercise both sides of Cedar's native socket adapter with ephemeral CI profiles.
#include "Cedar/Cedar.h"
#include "Cedar/EmbeddedAWG.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Mayaqua.h"
#include "Mayaqua/Str.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
	IP local;
	SOCK *client = NULL, *server = NULL;
	char message[] = "Cedar over embedded AWG";
	char reply[sizeof(message)];
	int ret = 1;
	UINT i;
	InitProcessCallOnce();
	InitMayaqua(false, false, argc, argv);
	InitCedar();
	if (!SeAwgStart()) goto done;
	StrToIP(&local, "10.77.0.2");
	client = SeAwgDial("10.77.0.1", &local, 443);
	if (!client) goto done;
	for (i = 0; i < 10 && !server; i++) server = SeAwgNext();
	if (!server) goto done;
	SetTimeout(server, 5000);
	SetTimeout(client, 5000);
	if (!SendAll(client, message, sizeof(message), false)) goto done;
	if (!RecvAll(server, reply, sizeof(reply), false)) goto done;
	if (memcmp(message, reply, sizeof(message))) goto done;
	if (!SendAll(server, message, sizeof(message), false)) goto done;
	memset(reply, 0, sizeof(reply));
	if (!RecvAll(client, reply, sizeof(reply), false)) goto done;
	if (memcmp(message, reply, sizeof(message))) goto done;
	puts("Cedar socket round trip succeeded");
	ret = 0;
done:
	if (client) { Disconnect(client); ReleaseSock(client); }
	if (server) { Disconnect(server); ReleaseSock(server); }
	SeAwgStop(0);
	SeAwgStop(1);
	FreeCedar();
	FreeMayaqua();
	return ret;
}

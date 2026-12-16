#include "Mayaqua/Mayaqua.h"
#include "Cedar/Cedar.h"

#include <stdio.h>

int main(int argc, char **argv)
{
	MayaquaMinimalMode();
	InitMayaqua(false, false, argc, argv);
	InitCedar();

	char ver[64];
	GetCedarVersion(ver, sizeof(ver));
	printf("SoftEther macOS smoke OK: %s (ver=%u)\n", ver, GetCedarVersionNumber());

	FreeCedar();
	FreeMayaqua();
	return 0;
}

#include "PacketChannel.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    uint8_t v4[20] = {0x45, 0, 0, 20}, v6[40] = {0x60};
    uint8_t data[SE_PACKET_LIMIT + 1], large[SE_PACKET_LIMIT + 2] = {0x45};
    int a, b, family;
    assert(SEChannelOpen(&a, &a) == -EINVAL);
    assert(SEChannelOpen(&a, &b) == 0);
    assert(fcntl(a, F_GETFL) & O_NONBLOCK);
    assert(fcntl(b, F_GETFD) & FD_CLOEXEC);
    assert(SEChannelReceive(b, data, sizeof data, &family) == 0);
    assert(SEChannelSend(b, v4, sizeof v4, AF_INET6) == 0);
    assert(SEChannelSend(b, v4, sizeof v4 - 1, AF_INET) == 0);
    assert(SEChannelSend(b, v4, sizeof v4, AF_INET) == 1);
    assert(SEChannelSend(b, v6, sizeof v6, AF_INET6) == 1);
    assert(read(a, data, sizeof data) == 20 && !memcmp(data, v4, 20));
    assert(read(a, data, sizeof data) == 40 && !memcmp(data, v6, 40));
    assert(write(a, large, sizeof large) == sizeof large);
    assert(write(a, v6, sizeof v6) == sizeof v6);
    assert(write(a, v4, sizeof v4) == sizeof v4);
    assert(SEChannelReceive(b, data, sizeof data, &family) == -EBADMSG);
    assert(SEChannelReceive(b, data, sizeof data, &family) == 40 && family == AF_INET6);
    assert(SEChannelReceive(b, data, sizeof data, &family) == 20 && family == AF_INET);
    for (int i = 0; i < 100000; ++i) {
        int result = SEChannelSend(b, v4, sizeof v4, AF_INET);
        if (!result) break;
        assert(result == 1 && i < 99999);
    }
    close(a);
    close(b);
    assert(SEChannelReceive(b, data, sizeof data, &family) == -EBADF);
    return 0;
}

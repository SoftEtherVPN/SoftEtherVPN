#include "PacketChannel.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

int SEChannelOpen(int *cedar, int *flow)
{
    int pair[2];
    if (!cedar || !flow || cedar == flow) return -EINVAL;
    *cedar = *flow = -1;
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0) return -errno;
    for (int i = 0; i < 2; i++) {
        int flags = fcntl(pair[i], F_GETFL);
        if (flags < 0 || fcntl(pair[i], F_SETFL, flags | O_NONBLOCK) < 0 ||
            fcntl(pair[i], F_SETFD, FD_CLOEXEC) < 0) {
            int error = errno;
            close(pair[0]);
            close(pair[1]);
            return -error;
        }
    }
    *cedar = pair[0];
    *flow = pair[1];
    return 0;
}

static int packet_family(const uint8_t *p, size_t n)
{
    if (!p || n < 20 || n > SE_PACKET_LIMIT) return 0;
    if (p[0] >> 4 == 4) {
        size_t header = (p[0] & 15) * 4;
        if (header >= 20 && header <= n && n == (size_t)p[2]*256 + p[3])
            return AF_INET;
    }
    if (p[0] >> 4 == 6 && n >= 40 && n == 40 + (size_t)p[4]*256 + p[5])
        return AF_INET6;
    return 0;
}

int SEChannelSend(int fd, const uint8_t *packet, size_t size, int family)
{
    if (!family || packet_family(packet, size) != family) return 0;
    ssize_t n;
    do { n = send(fd, packet, size, 0); } while (n < 0 && errno == EINTR);
    if (n >= 0) return (size_t)n == size ? 1 : -EIO;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) return 0;
    return -errno;
}

int SEChannelReceive(int fd, uint8_t *packet, size_t capacity, int *family)
{
    if (!packet || !family || capacity < SE_PACKET_LIMIT + 1) return -EINVAL;
    struct iovec vec = { packet, SE_PACKET_LIMIT + 1 };
    struct msghdr msg = {0};
    msg.msg_iov = &vec;
    msg.msg_iovlen = 1;
    ssize_t n;
    do { n = recvmsg(fd, &msg, 0); } while (n < 0 && errno == EINTR);
    if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -errno;
    if ((msg.msg_flags & MSG_TRUNC) || !(*family = packet_family(packet, (size_t)n)))
        return -EBADMSG;
    return (int)n;
}

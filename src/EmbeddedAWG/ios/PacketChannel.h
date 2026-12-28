#ifndef SE_PACKET_CHANNEL_H
#define SE_PACKET_CHANNEL_H
#include <stddef.h>
#include <stdint.h>

enum { SE_PACKET_LIMIT = 2048 };
// Returns 0 on success. Both descriptors belong to the caller.
int SEChannelOpen(int *cedar, int *flow);
// 1 = sent, 0 = dropped, negative = fatal errno.
int SEChannelSend(int fd, const uint8_t *packet, size_t size, int family);
// Positive = bytes received, 0 = drained, negative = errno.
// EBADMSG indicates a discarded datagram.
int SEChannelReceive(int fd, uint8_t *packet, size_t capacity, int *family);
#endif

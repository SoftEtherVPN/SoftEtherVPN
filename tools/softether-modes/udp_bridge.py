"""IPv4 SOCKS5 UDP associations scoped to the loopback TCP session."""
import asyncio
import errno
import ipaddress
import socket
import struct
import time


# Apply the distinction from SoftEther #2315 and #2284 to datagrams.
# A route change may lose one packet without invalidating the socket.
_PACKET_ERRORS = frozenset({
    errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL,
    errno.EMSGSIZE, errno.ENOBUFS, errno.EAGAIN, errno.EWOULDBLOCK,
})


# Winsock may return WSA codes instead of the corresponding POSIX errno.
_WSA_PACKET_ERRORS = frozenset({10035, 10040, 10049, 10051, 10055, 10065})


async def send_packet(loop, sock, payload, address):
    for attempt in range(2):
        try:
            return await loop.sock_sendto(sock, payload, address) == len(payload)
        except InterruptedError:
            if attempt:
                return False
            await asyncio.sleep(0)
        except OSError as exc:
            if (exc.errno not in _PACKET_ERRORS
                    and exc.errno not in _WSA_PACKET_ERRORS
                    and getattr(exc, 'winerror', None) not in _WSA_PACKET_ERRORS):
                raise
            return False


async def associate(reader, writer, subnet, request, create_socket):
    loop = asyncio.get_running_loop()
    client_ip = writer.get_extra_info('peername')[0]
    host = socket.inet_ntoa(request[:4])
    if host not in ('0.0.0.0', client_ip) or client_ip != '127.0.0.1':
        writer.write(bytes([5,2,0,1])+bytes(6))
        return
    port = int.from_bytes(request[4:], 'big')
    client = (client_ip,port) if port else None
    targets = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as local, create_socket() as remote:
        local.bind(('127.0.0.1',0))
        local.setblocking(False)
        remote.setblocking(False)
        writer.write(bytes([5,0,0,1,127,0,0,1])+struct.pack('!H',local.getsockname()[1]))
        await writer.drain()

        async def send():
            nonlocal client
            while True:
                data, peer = await loop.sock_recvfrom(local,65535)
                if peer[0] != client_ip or (client and peer != client):
                    continue
                if len(data) < 10 or data[:4] != bytes([0,0,0,1]):
                    continue
                ip = ipaddress.IPv4Address(data[4:8])
                dest = (str(ip),int.from_bytes(data[8:10],'big'))
                if ip not in subnet or not dest[1]:
                    continue
                if not await send_packet(loop, remote, data[10:], dest):
                    continue
                # A failed first send must not claim an unspecified client port.
                client = peer
                if len(targets) >= 128 and dest not in targets:
                    del targets[min(targets,key=targets.get)]
                targets[dest] = time.monotonic()

        async def receive():
            while True:
                data, peer = await loop.sock_recvfrom(remote,65535)
                if not client or peer not in targets or time.monotonic()-targets[peer] > 60:
                    continue
                if len(data) <= 65497:
                    header = bytes([0,0,0,1])+socket.inet_aton(peer[0])+struct.pack('!H',peer[1])
                    await send_packet(loop, local, header + data, client)

        async with asyncio.TaskGroup() as group:
            sending = group.create_task(send())
            receiving = group.create_task(receive())
            await reader.read(1)
            sending.cancel()
            receiving.cancel()


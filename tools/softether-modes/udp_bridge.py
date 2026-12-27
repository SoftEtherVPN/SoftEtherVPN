"""IPv4 SOCKS5 UDP associations scoped to the loopback TCP session."""
import asyncio
import ipaddress
import socket
import struct
import time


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
                client = peer
                if len(targets) >= 128 and dest not in targets:
                    del targets[min(targets,key=targets.get)]
                targets[dest] = time.monotonic()
                await loop.sock_sendto(remote,data[10:],dest)

        async def receive():
            while True:
                data, peer = await loop.sock_recvfrom(remote,65535)
                if not client or peer not in targets or time.monotonic()-targets[peer] > 60:
                    continue
                if len(data) <= 65497:
                    header = bytes([0,0,0,1])+socket.inet_aton(peer[0])+struct.pack('!H',peer[1])
                    await loop.sock_sendto(local,header+data,client)

        async with asyncio.TaskGroup() as group:
            sending = group.create_task(send())
            receiving = group.create_task(receive())
            await reader.read(1)
            sending.cancel()
            receiving.cancel()

import asyncio
import ipaddress
import unittest
from local_bridge import handle


class Bridge(unittest.IsolatedAsyncioTestCase):
    async def test_forward_and_refuse(self):
        async def echo(r,w):
            w.write(await r.readexactly(4))
            await w.drain()
            w.close()

        async with await asyncio.start_server(echo,'127.0.0.1',0) as backend:
            async def dial(host, port):
                self.assertEqual((host,port), ('10.20.1.1',443))
                return await asyncio.open_connection(*backend.sockets[0].getsockname())

            net = ipaddress.ip_network('10.20.0.0/16')
            async with await asyncio.start_server(
                    lambda r,w: handle(r,w,net,dial),'127.0.0.1',0) as proxy:
                for addr, expected in [('10.20.1.1',0),('10.21.1.1',2)]:
                    async with asyncio.timeout(4):
                        r,w = await asyncio.open_connection(*proxy.sockets[0].getsockname())
                        w.write(bytes([5,1,0,5,1,0,1])+ipaddress.ip_address(addr).packed+bytes([1,187]))
                        self.assertEqual(await r.readexactly(2),bytes([5,0]))
                        self.assertEqual((await r.readexactly(10))[1],expected)
                        if not expected:
                            w.write(b'ping')
                            self.assertEqual(await r.readexactly(4),b'ping')
                        w.close()
                        await w.wait_closed()

    async def test_udp_association(self):
        import socket
        import struct
        def udp():
            sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            sock.bind(('127.0.0.1',0))
            sock.setblocking(False)
            return sock
        net = ipaddress.ip_network('127.0.0.1/32')
        loop = asyncio.get_running_loop()
        async with asyncio.timeout(4), await asyncio.start_server(
                lambda r,w: handle(r,w,net,None,udp),'127.0.0.1',0) as proxy:
            with udp() as client, udp() as server, udp() as stranger:
                r,w = await asyncio.open_connection(*proxy.sockets[0].getsockname())
                w.write(bytes([5,1,0,5,3,0,1])+bytes(6))
                self.assertEqual(await r.readexactly(2),bytes([5,0]))
                reply = await r.readexactly(10)
                bound = ('127.0.0.1',int.from_bytes(reply[-2:],'big'))
                header = bytes([0,0,0,1,127,0,0,1])+struct.pack('!H',server.getsockname()[1])
                await loop.sock_sendto(client,bytes([0,0,1])+header[3:]+b'fragment',bound)
                await loop.sock_sendto(client,header+b'ping',bound)
                data, origin = await loop.sock_recvfrom(server,100)
                self.assertEqual(data,b'ping')
                await loop.sock_sendto(stranger,b'bad',origin)
                await loop.sock_sendto(server,b'pong',origin)
                self.assertEqual((await loop.sock_recvfrom(client,100))[0],header+b'pong')
                w.close()
                await w.wait_closed()

    async def test_capacity_released_on_cancel(self):
        from unittest.mock import Mock
        from local_bridge import limited_handler
        accept = limited_handler(None, None, None, limit=1)
        first = asyncio.create_task(accept(asyncio.StreamReader(), Mock()))
        await asyncio.sleep(0)
        rejected = Mock()
        await accept(asyncio.StreamReader(), rejected)
        rejected.close.assert_called_once()
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        reader = asyncio.StreamReader()
        reader.feed_data(bytes([5, 1, 2]))
        writer = Mock()
        await accept(reader, writer)
        writer.write.assert_called_once_with(bytes([5, 255]))

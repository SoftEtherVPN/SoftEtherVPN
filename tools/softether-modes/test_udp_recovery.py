import asyncio
import errno
import ipaddress
import socket
import unittest
from unittest.mock import AsyncMock, Mock, patch

from udp_bridge import associate, send_packet


class DatagramRecovery(unittest.IsolatedAsyncioTestCase):
    async def test_interrupt_and_fatal_error(self):
        loop = AsyncMock()
        loop.sock_sendto.side_effect = [InterruptedError(), 3, InterruptedError(),
                                        InterruptedError(), OSError(errno.EBADF, 'closed')]
        args = (loop, object(), b'abc', ('127.0.0.1', 1234))
        self.assertTrue(await send_packet(*args))
        self.assertFalse(await send_packet(*args))
        with self.assertRaises(OSError):
            await send_packet(*args)
        self.assertEqual(loop.sock_sendto.await_count, 5)

    async def test_packet_errors_do_not_retry(self):
        for code in (errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EMSGSIZE,
                     errno.ENOBUFS, 10051, 10065):
            with self.subTest(code=code):
                loop = AsyncMock()
                loop.sock_sendto.side_effect = OSError(code, 'packet dropped')
                self.assertFalse(await send_packet(loop, object(), b'x', ('127.0.0.1', 42)))
                loop.sock_sendto.assert_awaited_once()

    async def test_route_recovers_in_same_association(self):
        await self.check_recovery(False)

    async def test_reopened_client_after_failed_first_packet(self):
        await self.check_recovery(True)

    async def check_recovery(self, reopen):
        loop = asyncio.get_running_loop()
        original = loop.sock_sendto
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock())
        writer.get_extra_info = lambda key: ('127.0.0.1', 1234)
        ready = asyncio.Event()
        writer.drain.side_effect = ready.set

        def udp():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(('127.0.0.1', 0))
            sock.setblocking(False)
            return sock

        async def route(sock, data, dest):
            if data == b'lost':
                raise OSError(errno.ENETUNREACH, 'temporary route loss')
            return await original(sock, data, dest)

        with udp() as first, udp() as client, udp() as server, patch.object(loop, 'sock_sendto', route):
            task = asyncio.create_task(associate(
                reader, writer, ipaddress.ip_network('127.0.0.1/32'), bytes(6), udp))
            try:
                async with asyncio.timeout(4):
                    await ready.wait()
                    reply = writer.write.call_args.args[0]
                    bound = ('127.0.0.1', int.from_bytes(reply[-2:], 'big'))
                    header = bytes([0, 0, 0, 1, 127, 0, 0, 1])
                    header += server.getsockname()[1].to_bytes(2, 'big')
                    await original(first if reopen else client, header + b'lost', bound)
                    await original(client, header + b'next', bound)
                    data, origin = await loop.sock_recvfrom(server, 100)
                    self.assertEqual(data, b'next')
                    await original(server, b'ack', origin)
                    data, _ = await loop.sock_recvfrom(client, 100)
                    self.assertEqual(data, header + b'ack')
            finally:
                reader.feed_eof()
                await asyncio.wait_for(task, 2)

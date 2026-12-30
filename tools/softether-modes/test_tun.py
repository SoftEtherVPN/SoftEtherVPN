import socket
import threading
import unittest
from unittest.mock import patch
import modes
import tun


class Frontend(unittest.TestCase):
    def test_command(self):
        args = tun.command('zeptun.exe', '10.0.0.2', '10.0.0.1', '172.20.0.0/16')
        self.assertIn('10.0.0.1:1080', args)
        self.assertEqual(args[-2:], ['--route', '172.20.0.0/16'])

    def test_invalid(self):
        for route in ['0.0.0.0/0', '10.0.0.1/32', '10.0.0.2/32', '::/0', '8.8.8.8/32']:
            with self.assertRaises(ValueError):
                tun.command('x', '10.0.0.2', '10.0.0.1', route)

    def test_proxy(self):
        for reply, source, success in [(0, '127.0.0.1', True), (255, '127.0.0.1', False),
                                       (0, '127.0.0.2', False)]:
            with socket.socket() as server:
                server.bind(('127.0.0.1', 0))
                server.listen()
                def answer():
                    with server.accept()[0] as c:
                        if c.makefile('rb').read(3) == bytes([5,1,0]):
                            c.sendall(bytes([5, reply]))
                thread = threading.Thread(target=answer)
                thread.start()
                try:
                    if success:
                        tun.check_path(source, *server.getsockname())
                    else:
                        with self.assertRaises(ConnectionError):
                            tun.check_path(source, *server.getsockname())
                finally:
                    thread.join(4)
                    self.assertFalse(thread.is_alive())

    def test_loss(self):
        from unittest.mock import Mock
        child = Mock()
        child.poll.return_value = None
        stop = Mock()
        stop.is_set.return_value = False
        stop.wait.return_value = False
        import pathlib
        with patch.object(tun, 'os') as system, patch.object(pathlib.Path, 'is_file', return_value=True), \
                patch.object(tun, 'check_path', side_effect=[None, ConnectionError()]), \
                patch('subprocess.CREATE_NEW_PROCESS_GROUP', 1, create=True), \
                patch('signal.CTRL_BREAK_EVENT', 1, create=True), \
                patch('subprocess.Popen', return_value=child):
            system.name = 'nt'
            with self.assertRaises(ConnectionError):
                tun.run(str(pathlib.Path('zeptun.exe').absolute()), '10.0.0.2',
                        '10.0.0.1', '172.20.0.0/16', stop=stop)
            child.send_signal.assert_called_once()

    def test_stop_before_and_during_check(self):
        for early in (True, False):
            stop = threading.Event()
            if early:
                stop.set()
            with patch('subprocess.Popen') as launch:
                tun.supervise([], stop, stop.set)
                launch.assert_not_called()

import unittest
from unittest.mock import Mock, patch, call
from modes import select


@patch('modes.time.sleep')
class Modes(unittest.TestCase):
    def test_confirm(self, sleep):
        run = Mock(side_effect=[b'', b'waiting', b'Underlay|AmneziaWG 3.1'])
        self.assertEqual(select('Adaptive', run, True), 'Obfuscated')
        self.assertEqual(run.call_count, 3)

    def test_no_silent_fallback(self, sleep):
        for mode, consent in [('Obfuscated', True), ('Adaptive', False)]:
            run = Mock(return_value=b'Account|SE-Obfuscated')
            with self.assertRaises(ConnectionError):
                select(mode, run, consent, 1)
            self.assertEqual(run.call_args, call('AccountDisconnect','SE-Obfuscated'))
            self.assertNotIn(call('AccountConnect','SE-Standard'),run.call_args_list)

    def test_fallback(self, sleep):
        run = Mock(return_value=b'')
        self.assertEqual(select('Adaptive', run, True, 1),'Standard')
        self.assertEqual(run.call_args_list[-2:], [call('AccountDisconnect','SE-Obfuscated'),
                                                  call('AccountConnect','SE-Standard')])

    def test_status_error(self, sleep):
        run = Mock(side_effect=[b'', OSError(), b''])
        with self.assertRaises(OSError):
            select('Adaptive', run, True)
        self.assertEqual(run.call_args, call('AccountDisconnect','SE-Obfuscated'))

    def test_explicit_consent_only(self, sleep):
        run = Mock(return_value=b'')
        with self.assertRaises(ConnectionError):
            select('Adaptive', run, 'false', 1)
        self.assertNotIn(call('AccountConnect', 'SE-Standard'), run.call_args_list)

    def test_panel_output(self, sleep):
        from modes import connection_message
        self.assertIn('Obfuscated', connection_message(0, b'Selected Obfuscated\r\n'))
        for code in (0, 1):
            with self.assertRaises(RuntimeError) as err:
                connection_message(code, b'Selected Standard\nprivate-data')
            self.assertNotIn('private-data', str(err.exception))

    def test_cancel_during_confirmation(self, sleep):
        import threading
        stop = threading.Event()
        def invoke(action, account):
            if action == 'AccountConnect':
                stop.set()
            return b'waiting'
        run = Mock(side_effect=invoke)
        with self.assertRaises(InterruptedError):
            select('Adaptive', run, True, stop=stop)
        self.assertEqual(run.call_args_list, [call('AccountConnect', 'SE-Obfuscated'),
                                              call('AccountDisconnect', 'SE-Obfuscated')])

    def test_cancel_before_fallback(self, sleep):
        import threading
        stop = threading.Event()
        def invoke(action, account):
            if action == 'AccountDisconnect':
                stop.set()
        run = Mock(side_effect=invoke)
        with self.assertRaises(InterruptedError):
            select('Adaptive', run, True, retries=0, stop=stop)
        self.assertEqual(run.call_count, 2)

    def test_command_timeout_cleanup(self, sleep):
        import subprocess
        run = Mock(side_effect=[subprocess.TimeoutExpired('vpncmd', 8), b''])
        with self.assertRaises(subprocess.TimeoutExpired):
            select('Adaptive', run, True)
        self.assertEqual(run.call_args_list, [call('AccountConnect', 'SE-Obfuscated'),
                                              call('AccountDisconnect', 'SE-Obfuscated')])

    def test_failed_disconnect_blocks_fallback(self, sleep):
        run = Mock(side_effect=[b'', b'waiting', OSError()])
        with self.assertRaises(OSError):
            select('Adaptive', run, True, retries=1)
        self.assertEqual(run.call_count, 3)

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

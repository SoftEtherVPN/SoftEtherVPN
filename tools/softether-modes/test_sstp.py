import unittest
from unittest.mock import patch
from sstp import Profile, parse, existing, install


class Links(unittest.TestCase):
    def test_roundtrip(self):
        for host in ['vpn.example.org','192.0.2.1','2001:db8::1','مثال.test']:
            p = Profile(host, 8443, 'کاربر@HUB +#%', 'خانه ۱')
            self.assertEqual(parse(p.link()), p)

    def test_defaults(self):
        self.assertEqual(parse('SSTP://VPN.Example.org/'), Profile('vpn.example.org'))

    def test_invalid(self):
        for bad in ['https://x', 'sstp://a:p@host', 'sstp://a%3Ap@host', 'sstp://host:0',
                    'sstp://host:65536','sstp://host:', 'sstp://a@b@c', 'sstp://host?pass=p',
                    'sstp://host/a', 'sstp://[::1]x', 'sstp://host#%0a', 'sstp://host#%ff',
                    'sstp://host#%zz','sstp://host#%E2%80%AE','sstp://a\nb', 'sstp://127.1']:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse(bad)

    @patch('sstp.windows', return_value='"vpn.example.org"')
    def test_windows(self, call):
        p = existing('Office')
        self.assertEqual(p.link(), 'sstp://vpn.example.org:443#Office')
        install(p)
        self.assertEqual(call.call_args.args[1:], ('Office','vpn.example.org'))
        with self.assertRaises(ValueError):
            install(Profile('vpn.example.org', 8443, name='Office'))
        self.assertEqual(call.call_count, 2)

    def test_strict_profile_types(self):
        for port in (True, 443.0, '443', None):
            with self.assertRaises(ValueError):
                Profile('vpn.example', port)
        for link in (None, b'sstp://example.org'):
            with self.assertRaises(ValueError):
                parse(link)

    def test_idna_identity(self):
        for host in ('faß.example', 'ｖｐｎ.example', 'vpn。example', 'xn--a.example'):
            with self.assertRaises(ValueError):
                Profile(host)
        self.assertEqual(parse('sstp://bücher.example').host, 'xn--bcher-kva.example')

    def test_export_limit(self):
        with self.assertRaises(ValueError):
            Profile('vpn.example', username='😀' * 256).link()

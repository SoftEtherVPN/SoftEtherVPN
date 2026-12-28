"""SoftEther account selector. All AWG network I/O lives inside Cedar."""
import argparse
from pathlib import Path
import subprocess
import time

MODES = ('Standard', 'Performance', 'Obfuscated', 'Adaptive')


def connection_message(code, output):
    if not code:
        for mode in ('Standard', 'Performance', 'Obfuscated'):
            if output.strip() == ('Selected ' + mode).encode():
                return 'Selected ' + mode + ' — verify session in Client Manager'
    raise RuntimeError('Connection not confirmed. Check Client Manager.')


async def pump(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


def select(mode, invoke, allow_direct=False, retries=20):
    if mode not in MODES:
        raise ValueError('Unknown mode')
    if mode in ('Standard', 'Performance'):
        invoke('AccountConnect', 'SE-' + mode)
        return mode
    account = 'SE-Obfuscated'
    invoke('AccountConnect', account)
    try:
        for _ in range(retries):
            time.sleep(1)
            report = invoke('AccountStatusGet', account)
            if any(row.partition(b'|')[2].strip() == b'AmneziaWG 3.1'
                   for row in report.splitlines()):
                return 'Obfuscated'
    except BaseException:
        invoke('AccountDisconnect', account)
        raise
    invoke('AccountDisconnect', account)
    if mode == 'Adaptive' and allow_direct is True:
        invoke('AccountConnect', 'SE-Standard')
        return 'Standard'
    raise ConnectionError('No confirmed embedded AWG session. No direct fallback.')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=MODES)
    parser.add_argument('--allow-direct', action='store_true')
    parser.add_argument('--vpncmd', type=Path, required=True)
    args = parser.parse_args()
    if not args.vpncmd.is_absolute() or not args.vpncmd.is_file():
        parser.error('Supply absolute vpncmd executable path')

    def invoke(action, account):
        result = subprocess.run([str(args.vpncmd), 'localhost', '/CLIENT', '/CMD', action, account],
                                capture_output=True, timeout=8, check=True)
        return result.stdout
    print('Selected', select(args.mode, invoke, args.allow_direct))


if __name__ == '__main__':
    main()

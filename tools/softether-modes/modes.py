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


def select(mode, invoke, allow_direct=False, retries=20, stop=None):
    if mode not in MODES:
        raise ValueError('Unknown mode')
    def cancelled():
        if stop is not None and stop.is_set():
            raise InterruptedError('Connection cancelled')

    def connect(account):
        cancelled()
        try:
            invoke('AccountConnect', account)
        except subprocess.TimeoutExpired:
            # The service may already have accepted the timed-out request.
            invoke('AccountDisconnect', account)
            raise

    if mode in ('Standard', 'Performance'):
        connect('SE-' + mode)
        return mode
    account = 'SE-Obfuscated'
    connect(account)
    try:
        for _ in range(retries):
            if stop is None:
                time.sleep(1)
            else:
                stop.wait(1)
                cancelled()
            report = invoke('AccountStatusGet', account)
            cancelled()
            if any(row.partition(b'|')[2].strip() == b'AmneziaWG 3.1'
                   for row in report.splitlines()):
                return 'Obfuscated'
    except BaseException:
        invoke('AccountDisconnect', account)
        raise
    invoke('AccountDisconnect', account)
    if mode == 'Adaptive' and allow_direct is True:
        connect('SE-Standard')
        return 'Standard'
    raise ConnectionError('No confirmed embedded AWG session. No direct fallback.')


def run_client(mode, vpncmd, allow_direct=False, stop=None):
    if not vpncmd.is_absolute() or not vpncmd.is_file():
        raise ValueError('Supply absolute vpncmd executable path')

    def invoke(action, account):
        result = subprocess.run([str(vpncmd), 'localhost', '/CLIENT', '/CMD', action, account],
                                capture_output=True, timeout=8, check=True)
        return result.stdout
    return select(mode, invoke, allow_direct, stop=stop)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=MODES)
    parser.add_argument('--allow-direct', action='store_true')
    parser.add_argument('--vpncmd', type=Path, required=True)
    args = parser.parse_args()
    try:
        print('Selected', run_client(args.mode, args.vpncmd, args.allow_direct))
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()

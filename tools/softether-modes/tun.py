"""Optional Zeptun frontend for an established SoftEther virtual LAN."""
import asyncio
import ipaddress
from local_bridge import run_local
import os
import pathlib
import socket
import subprocess
import threading

PRIVATE = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))


def private(value):
    ip = ipaddress.IPv4Address(value)
    if not any(ip in block for block in PRIVATE):
        raise ValueError('Expected RFC1918 IPv4 address')
    return ip


def command(exe, source, proxy, subnet, port=1080):
    src, dst = private(source), private(proxy)
    route = ipaddress.IPv4Network(subnet)
    if not any(route.subnet_of(block) for block in PRIVATE):
        raise ValueError('Only private split routes are supported')
    if src == dst or src in route or dst in route or not 1 <= port <= 65535:
        raise ValueError('Invalid endpoint or recursive route')
    return [str(exe), 'run', '--tun', 'SE-Zeptun', '--mtu', '1400',
            '--socks5', f'{dst}:{port}', '--auto-route', '--route', str(route)]


def check_path(source, proxy, port):
    with socket.create_connection((proxy, port), timeout=3) as sock:
        if sock.getsockname()[0] != source:
            raise ConnectionError('SOCKS route does not use the specified SoftEther IP')
        sock.sendall(bytes([5, 1, 0]))
        with sock.makefile('rb') as reply:
            if reply.read(2) != bytes([5, 0]):
                raise ConnectionError('Expected SOCKS5 with no authentication inside the hub')


def run(exe, source, proxy, subnet, port=1080, stop=None, index=None):
    stop = stop or threading.Event()
    if proxy:
        args = command(exe, source, proxy, subnet, port)
    else:
        route = ipaddress.IPv4Network(subnet)
        if not any(route.subnet_of(b) for b in PRIVATE) or private(source) in route:
            raise ValueError('Choose a private destination outside the client subnet')
    path = pathlib.Path(exe)
    if os.name != 'nt' or not path.is_absolute() or not path.is_file():
        raise ValueError('Select the full Windows zeptun.exe path')
    if not path.with_name('wintun.dll').is_file():
        raise FileNotFoundError('Missing wintun.dll beside Zeptun')
    if not proxy:
        def launch(local_port, check):
            args = [str(path), 'run', '--tun', 'SE-Zeptun', '--mtu', '1400',
                    '--socks5', f'127.0.0.1:{local_port}', '--auto-route', '--route', str(route)]
            supervise(args, stop, check)
        return asyncio.run(run_local(source, int(index or 0), route, launch, stop))
    supervise(args, stop, lambda: check_path(source, proxy, port))


def supervise(args, stop, check):
    if stop.is_set():
        return
    check()
    if stop.is_set():
        return
    child = subprocess.Popen(args, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    try:
        while child.poll() is None:
            if stop.wait(3):
                return
            if child.poll() is None:
                check()
        if child.returncode:
            raise RuntimeError(f'Zeptun exited with {child.returncode}')
    finally:
        if child.poll() is None:
            import signal
            try:
                child.send_signal(signal.CTRL_BREAK_EVENT)
                child.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                child.terminate()
                child.wait(timeout=5)

"""Portable endpoint links for the fork's Windows SSTP panel."""
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import unicodedata
from urllib.parse import quote, unquote, urlsplit


def clean(text, maximum):
    if (not isinstance(text, str) or len(text) > maximum or text != text.strip() or
            any(unicodedata.category(c).startswith('C') for c in text)):
        raise ValueError('Invalid text length, whitespace or control character')
    return text


def host_name(host):
    host = clean(host, 253)
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    # Accept only DNS names that survive conversion without changing identity.
    original = unicodedata.normalize('NFC', host).lower()
    host = host.encode('idna').decode('ascii').lower()
    for source, label in zip(original.split('.'), host.split('.'), strict=True):
        decoded = label.encode('ascii').decode('idna')
        if not source.isascii() and decoded != source:
            raise ValueError('Ambiguous international server name')
    if len(host) > 253 or not re.search('[a-z]', host.split('.')[-1]) or not all(
            re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
            for label in host.split('.')):
        raise ValueError('Invalid server address')
    return host


@dataclass(frozen=True)
class Profile:
    host: str
    port: int = 443
    username: str = ''
    name: str = ''

    def __post_init__(self):
        if not isinstance(self.host, str) or '%' in self.host:
            raise ValueError('Scoped or escaped host not supported')
        object.__setattr__(self, 'host', host_name(self.host))
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError('Invalid TCP port')
        if ':' in clean(self.username, 256):
            raise ValueError('Do not include a password')
        if any(c in clean(self.name, 128) for c in '\\/:*?"<>|[]'):
            raise ValueError('Invalid Windows profile name')

    def link(self):
        host = f'[{self.host}]' if ':' in self.host else self.host
        user = quote(self.username, safe='') + '@' if self.username else ''
        label = '#' + quote(self.name, safe='') if self.name else ''
        return clean(f'sstp://{user}{host}:{self.port}{label}', 2048)


def parse(link):
    clean(link, 2048)
    if (any(c.isspace() for c in link) or '?' in link or '\\' in link or
            re.search('%(?![0-9a-fA-F]{2})', link) or link.count('#') > 1):
        raise ValueError('Malformed SSTP link')
    u = urlsplit(link)
    if (u.scheme != 'sstp' or u.path not in ('', '/') or not u.hostname or
            u.password is not None or u.netloc.count('@') > 1 or u.username == ''):
        raise ValueError('Expected sstp://[username@]host[:port][#name] without password')
    address = u.netloc.rsplit('@', 1)[-1]
    if not re.fullmatch(r'(?:\[[0-9a-fA-F:.]+\]|[^\[\]:]+)(?::[0-9]{1,5})?', address):
        raise ValueError('Invalid server or port')
    return Profile(u.hostname, 443 if u.port is None else u.port,
                   unquote(u.username or '', errors='strict'), unquote(u.fragment, errors='strict'))


# Fixed PowerShell source. Profile data is passed as environment values, never code.
READ = """
$p = Get-VpnConnection -Name $env:SE_LABEL -ErrorAction Stop
if ($p.TunnelType -ne 'Sstp' -or $p.Name -ne $env:SE_LABEL) { throw 'Expected SSTP' }
$p.ServerAddress | ConvertTo-Json -Compress
"""
CREATE = """
Add-VpnConnection -Name $env:SE_LABEL -ServerAddress $env:SE_HOST -TunnelType Sstp -AuthenticationMethod MSChapv2 -EncryptionLevel Required -SplitTunneling -ErrorAction Stop
"""


def windows(script, name, host=''):
    if os.name != 'nt':
        raise OSError('Windows VPN profiles require Windows')
    exe = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    proc = subprocess.run([str(exe), '-NoProfile', '-NonInteractive', '-Command',
                           "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script],
                          env=dict(os.environ, SE_LABEL=name, SE_HOST=host),
                          capture_output=True, timeout=30)
    if proc.returncode:
        raise RuntimeError('Windows VPN operation failed. Check the name, profile type and permissions.')
    return proc.stdout.decode('utf-8-sig').strip()


def existing(name):
    if not name:
        raise ValueError('Enter an existing per-user SSTP profile name')
    Profile('example.org', name=name)
    return Profile(json.loads(windows(READ, name)), name=name)


def install(profile):
    if profile.port != 443 or not profile.name:
        raise ValueError('Windows import requires a profile name and TCP port 443')
    windows(CREATE, profile.name, profile.host)


def dialog(parent):
    import tkinter as tk
    from tkinter import ttk, messagebox
    win = tk.Toplevel(parent)
    win.title('SSTP • Windows VPN')
    frame = ttk.Frame(win, padding=16)
    frame.pack(fill='both', expand=True)
    frame.columnconfigure(1, weight=1)
    fields = []
    for i, label in enumerate(('Server', 'TCP port', 'Username hint', 'Profile name', 'sstp:// link')):
        var = tk.StringVar(value='443' if i == 1 else '')
        fields.append(var)
        ttk.Label(frame, text=label).grid(row=i, column=0, sticky='w')
        ttk.Entry(frame, textvariable=var, width=54).grid(row=i, column=1, sticky='ew', pady=3)
    host, port, user, name, link = fields

    def action(kind):
        try:
            if kind in ('Import link', 'Read Windows profile'):
                p = parse(link.get()) if kind == 'Import link' else existing(name.get())
                for field, value in zip(fields, (p.host, p.port, p.username, p.name, p.link())):
                    field.set(value)
                return
            p = Profile(host.get(), int(port.get()), user.get(), name.get())
            link.set(p.link())
            if kind == 'Copy link':
                win.clipboard_clear()
                win.clipboard_append(p.link())
            elif kind == 'Create Windows profile' and messagebox.askyesno(
                    'Create split-tunnel SSTP profile?',
                    f'{p.name}\nServer: {p.host}:{p.port}\nUsername hint: {p.username}\n'
                    'Use Windows VPN settings to connect. No credentials will be saved here.', parent=win):
                install(p)
                messagebox.showinfo('Created', 'Open Windows VPN settings to connect.', parent=win)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
            messagebox.showerror('SSTP', str(e), parent=win)

    for i, kind in enumerate(('Import link', 'Export link', 'Copy link', 'Read Windows profile',
                              'Create Windows profile')):
        ttk.Button(frame, text=kind, command=lambda k=kind: action(k)).grid(
            row=5+i//2, column=i%2, sticky='ew', pady=3)
    ttk.Label(frame, text='Links are public text. No passwords. SSTP is separate from AWG.').grid(
        row=8, columnspan=2, pady=6)

"""Run from a Windows console with Python 3.11+."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import tkinter as tk
from tkinter import ttk
from modes import MODES, connection_message, run_client
import tun
import sstp
import threading


def connect(mode, fields, stop):
    # Run in the panel worker. Killing a helper on a second timer can skip
    # AccountDisconnect while the service keeps the account active.
    try:
        selected = run_client(mode, Path(fields['vpncmd.exe']),
                              mode == 'Adaptive' and fields['Allow direct'] is True, stop)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RuntimeError('Connection not confirmed. Check the vpncmd path and Client Manager.') from None
    return connection_message(0, ('Selected ' + selected).encode())


def main():
    window = tk.Tk()
    window.title('SoftEther • Connection profiles')
    body = ttk.Frame(window, padding=18)
    body.pack(fill='both', expand=True)
    body.columnconfigure(1, weight=1)
    mode = tk.StringVar(value=MODES[0])
    ttk.Label(body, text='Connection mode').grid(row=0, column=0, sticky='w')
    ttk.Combobox(body, values=MODES, textvariable=mode, state='readonly').grid(row=0, column=1, sticky='ew')
    entries = {}
    def field(row, name, default=''):
        ttk.Label(body, text=name).grid(row=row, column=0, sticky='w', padx=4)
        entries[name] = tk.StringVar(value=default)
        ttk.Entry(body, textvariable=entries[name], width=52).grid(row=row, column=1, sticky='ew', pady=3)
    field(1, 'vpncmd.exe', r'C:\Program Files\SoftEther VPN Client\vpncmd.exe')
    ttk.Label(body, text='Protected mode requires an embedded AWG 3.1 build of VPN Client.').grid(row=2, columnspan=2)
    entries['Allow direct'] = tk.BooleanVar(value=False)
    ttk.Checkbutton(body, text='Adaptive: allow direct fallback if AWG fails', variable=entries['Allow direct']).grid(row=6, columnspan=2)
    ttk.Separator(body).grid(row=8, columnspan=2, sticky='ew', pady=10)
    ttk.Label(body, text='Optional Zeptun • Start only after verifying the VPN session').grid(row=9, columnspan=2)
    field(10, 'zeptun.exe')
    field(11, 'SoftEther client IP')
    field(12, 'Hub SOCKS5 IP')
    field(13, 'SOCKS5 port', '1080')
    field(14, 'Private destination CIDR')
    status = tk.StringVar(value='Ready')
    stop = threading.Event()
    pool = ThreadPoolExecutor(max_workers=1)
    def start(use_tun):
        values = {k: (v.get() if k == 'Allow direct' else v.get().strip()) for k,v in entries.items()}
        stop.clear()
        for b in (vpn, engine):
            b.configure(state='disabled')
        if use_tun:
            cancel.configure(state='normal')
            task = pool.submit(lambda: tun.run(values['zeptun.exe'], values['SoftEther client IP'],
                                values['Hub SOCKS5 IP'], values['Private destination CIDR'],
                                int(values['SOCKS5 port']), stop, values['VPN interface index']))
        else:
            task = pool.submit(connect, mode.get(), values, stop)
        status.set('Monitoring Zeptun and SOCKS path…' if use_tun else 'Requesting connection…')
        def poll():
            if not task.done():
                window.after(200, poll)
                return
            try:
                status.set(task.result() or 'Zeptun stopped')
            except Exception as exc:
                status.set(str(exc))
            for b in (vpn, engine):
                b.configure(state='normal')
            cancel.configure(state='disabled')
        poll()
    vpn = ttk.Button(body, text='Connect VPN', command=lambda: start(False))
    vpn.grid(row=7, columnspan=2, pady=6)
    engine = ttk.Button(body, text='Start Zeptun', command=lambda: start(True))
    engine.grid(row=15, column=0)
    cancel = ttk.Button(body, text='Stop Zeptun', state='disabled', command=stop.set)
    cancel.grid(row=15, column=1)
    ttk.Label(body, textvariable=status, wraplength=460).grid(row=16, columnspan=2, pady=10)
    ttk.Button(body, text="SSTP • Import / Export", command=lambda: sstp.dialog(window)).grid(row=17, columnspan=2)
    field(19, 'VPN interface index')
    ttk.Label(body, text='For local TCP/UDP, leave Hub SOCKS5 IP blank and enter the interface index.').grid(row=20, columnspan=2)
    window.protocol('WM_DELETE_WINDOW', lambda: (stop.set(), window.destroy()))
    window.mainloop()
    pool.shutdown()


if __name__ == '__main__':
    main()

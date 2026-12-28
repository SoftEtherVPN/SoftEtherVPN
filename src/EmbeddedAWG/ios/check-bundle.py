"""Verify the assembled iOS app and packet extension before running it."""
from pathlib import Path
import plistlib
import sys


def info(bundle):
    with (bundle / 'Info.plist').open('rb') as handle:
        metadata = plistlib.load(handle)
    executable = metadata['CFBundleExecutable']
    if not executable or Path(executable).name != executable or not (bundle / executable).is_file():
        raise ValueError(f'Missing executable in {bundle.name}')
    return metadata


def verify(app, platform):
    parent = info(app)
    extension = app / 'PlugIns' / 'Tunnel.appex'
    child = info(extension)
    if child['CFBundleIdentifier'] != parent['CFBundleIdentifier'] + '.Tunnel':
        raise ValueError('Provider identifier does not match the host')
    for key in ('CFBundleVersion', 'CFBundleShortVersionString'):
        if parent[key] != child[key]:
            raise ValueError(f'Mismatched {key}')
    for item in (parent, child):
        if item['DTPlatformName'] != platform:
            raise ValueError('Unexpected SDK platform')
    config = child['NSExtension']
    if (config['NSExtensionPointIdentifier'] != 'com.apple.networkextension.packet-tunnel'
            or config['NSExtensionPrincipalClass'] != 'Tunnel.PacketTunnelProvider'):
        raise ValueError('Invalid packet tunnel registration')
    archive = extension / 'hamcore.se2'
    if not archive.is_file() or archive.stat().st_size == 0:
        raise ValueError('Missing hamcore in extension')
    return parent['CFBundleIdentifier']


if __name__ == '__main__':
    print(verify(Path(sys.argv[1]), sys.argv[2]))

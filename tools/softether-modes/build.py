"""Configure and compile a local fork checkout. No install or service changes."""
import os
from pathlib import Path
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parents[2]
    output = root / 'build' / 'modes-release'
    args = ['cmake', '-S', str(root), '-B', str(output), '-DCMAKE_BUILD_TYPE=Release']
    args.extend(['-DSE_EMBEDDED_AWG=ON', '-DSE_AWG_DIR=' + str(root / 'awg-src')])
    if os.name == 'nt':
        toolchain = Path(os.environ['VCPKG_ROOT']) / 'scripts/buildsystems/vcpkg.cmake'
        if not toolchain.is_file():
            raise SystemExit('Set VCPKG_ROOT to a bootstrapped vcpkg checkout')
        args.extend(['-G', 'Visual Studio 17 2022', '-A', 'x64', '-DVCPKG_TARGET_TRIPLET=x64-windows-static',
                     '-DCMAKE_TOOLCHAIN_FILE=' + str(toolchain)])
    for command in [['git', 'submodule', 'update', '--init', '--recursive'],
                    args, ['cmake', '--build', str(output), '--config', 'Release', '--parallel', '2']]:
        if '--plan' in sys.argv:
            print(command)
        else:
            subprocess.run(command, cwd=root, check=True)


if __name__ == '__main__':
    main()

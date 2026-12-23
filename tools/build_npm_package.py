"""Build the akdbx npm package folder around the release wheels.

    python tools/build_npm_package.py dist build/npm

The output folder gets the files of ``npm/``, the wheel of every platform under ``wheels/``, a
``wheels/wheels.json`` that names the wheel and its SHA-256 for each platform of Node.js, the LICENSE, and the
version of the workspace. ``npm pack ./build/npm`` then makes the tarball. A release needs every wheel;
``--partial`` takes the wheels that are there, to test the package on one computer.
"""

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

from build_wheel import ROOT, wheel_name, workspace_version

# `${process.platform}-${process.arch}`, and the platform tags in the order of preference.
PLATFORMS = {
    'darwin-arm64': ('macosx_11_0_arm64',),
    'darwin-x64': ('macosx_11_0_x86_64',),
    'linux-arm64': ('manylinux_2_17_aarch64', 'linux_aarch64'),
    'linux-x64': ('manylinux_2_17_x86_64', 'linux_x86_64'),
    'win32-x64': ('win_amd64',),
}


def build(wheels, output, partial=False):
    version = workspace_version()
    chosen = {}
    for key, tags in PLATFORMS.items():
        # A wheel that was built against this computer's own C library is not for a release.
        names = [wheel_name(version, tag) for tag in (tags if partial else tags[:1])]
        found = [Path(wheels) / name for name in names if (Path(wheels) / name).is_file()]
        if found:
            chosen[key] = found[0]
        elif not partial:
            raise SystemExit(f'{Path(wheels) / names[0]} is missing')
    if not chosen:
        raise SystemExit(f'{wheels} has no akdbx {version} wheel')
    output = Path(output)
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise SystemExit(f'{output} must be a new or empty folder')
    shutil.copytree(ROOT / 'npm', output, dirs_exist_ok=True)
    shutil.copyfile(ROOT / 'LICENSE', output / 'LICENSE')
    package_file = output / 'package.json'
    package = json.loads(package_file.read_text(encoding='utf-8'))
    package['version'] = version
    package_file.write_text(json.dumps(package, indent=2) + '\n', encoding='utf-8', newline='\n')
    folder = output / 'wheels'
    folder.mkdir()
    record = {'version': version, 'wheels': {}}
    for key, wheel in chosen.items():
        shutil.copyfile(wheel, folder / wheel.name)
        digest = hashlib.sha256((folder / wheel.name).read_bytes()).hexdigest()
        record['wheels'][key] = {'file': wheel.name, 'sha256': digest}
    (folder / 'wheels.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8', newline='\n')
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('wheels', help='the folder with the release wheels')
    parser.add_argument('output')
    parser.add_argument('--partial', action='store_true', help='do not require the wheel of every platform')
    args = parser.parse_args(argv)
    print(json.dumps(build(args.wheels, args.output, args.partial)))


if __name__ == '__main__':
    sys.exit(main())

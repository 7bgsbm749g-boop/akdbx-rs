"""Pack built akdbx programs into the wheel of one platform.

    python tools/build_wheel.py target/release manylinux_2_17_x86_64 dist

The wheel holds complete programs and the agent skill, so nothing of it needs Python to run: pip, pipx and uv
only unpack it, and the npm package and ``akdbx isolate`` unpack it themselves. The same input files always give
the same bytes. ``linux_x86_64`` and ``linux_aarch64`` are for programs built against this computer's own C
library; a release uses the five other names.
"""

import argparse
import base64
import hashlib
import json
import re
import struct
import sys
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = ('akdbx', 'akdbx-browser-import', 'akdbx-extension-host')
RELEASE_PLATFORMS = ('manylinux_2_17_x86_64', 'manylinux_2_17_aarch64', 'macosx_11_0_arm64', 'macosx_11_0_x86_64',
                     'win_amd64')
PLATFORMS = (*RELEASE_PLATFORMS, 'linux_x86_64', 'linux_aarch64')
SKILL = 'skills/akdbx'
SKILL_FILES = ('SKILL.md', 'agents/*.yaml', 'references/*.md')
BUNDLED_LICENSE = 'crates/akdbx/assets/import_assets/jsQR.LICENSE'
TIME = (2020, 1, 1, 0, 0, 0)

METADATA = """\
Metadata-Version: 2.4
Name: akdbx
Version: {version}
Summary: A secret-withholding KeePass autofill broker for local agents
License-Expression: MIT
{licenses}
Project-URL: Homepage, https://github.com/7bgsbm749g-boop/akdbx-rs
Project-URL: Repository, https://github.com/7bgsbm749g-boop/akdbx-rs
Project-URL: Issues, https://github.com/7bgsbm749g-boop/akdbx-rs/issues
"""
WHEEL = """\
Wheel-Version: 1.0
Generator: akdbx build_wheel.py
Root-Is-Purelib: false
Tag: py3-none-{platform}
"""


def workspace_version(root=ROOT):
    with open(root / 'Cargo.toml', 'rb') as stream:
        version = tomllib.load(stream)['workspace']['package']['version']
    if not re.fullmatch(r'\d+\.\d+\.\d+', version):
        raise SystemExit(f'the workspace version {version!r} is not X.Y.Z')
    return version


def wheel_name(version, platform):
    return f'akdbx-{version}-py3-none-{platform}.whl'


def kind(data):
    """The system and processor that a program file is for."""
    if data[:6] == b'\x7fELF\x02\x01':
        return 'linux', {62: 'x86_64', 183: 'aarch64'}.get(struct.unpack_from('<H', data, 18)[0])
    if data[:4] == b'\xcf\xfa\xed\xfe':
        return 'macosx', {0x01000007: 'x86_64', 0x0100000c: 'arm64'}.get(struct.unpack_from('<I', data, 4)[0])
    if data[:2] == b'MZ':
        header = struct.unpack_from('<I', data, 60)[0]
        return 'win', {0x8664: 'amd64'}.get(struct.unpack_from('<H', data, header + 4)[0])
    return None, None


def check_program(path, data, platform):
    """Refuse a program of another platform, or one that needs a newer C library than the tag promises."""
    system, machine = kind(data)
    if system is None or not platform.replace('many', '').startswith(system) or not platform.endswith(f'_{machine}'):
        raise SystemExit(f'{path} is not a program for {platform}')
    if platform.startswith('manylinux_2_'):
        allowed = int(platform.split('_')[2])
        newest = max((int(minor) for minor in re.findall(rb'GLIBC_2\.(\d+)', data)), default=0)
        if newest > allowed:
            raise SystemExit(f'{path} needs glibc 2.{newest}, newer than the 2.{allowed} of {platform}')


def build(programs, platform, output, notices=None, root=ROOT):
    """Write the wheel into the folder ``output`` and return its path."""
    version = workspace_version(root)
    suffix = '.exe' if platform == 'win_amd64' else ''
    data, info = f'akdbx-{version}.data', f'akdbx-{version}.dist-info'
    files = {}
    for name in PROGRAMS:
        path = Path(programs) / (name + suffix)
        if not path.is_file():
            raise SystemExit(f'{path} is missing: run `cargo build --release -p akdbx -p akdbx-launchers`')
        content = path.read_bytes()
        check_program(path, content, platform)
        files[f'{data}/scripts/{name}{suffix}'] = content
    for pattern in SKILL_FILES:
        found = sorted((root / SKILL).glob(pattern))
        if not found:
            raise SystemExit(f'no file matches {SKILL}/{pattern}')
        for path in found:
            files[f'{data}/data/share/akdbx/{path.relative_to(root).as_posix()}'] = path.read_bytes()
    licenses = {'LICENSE': root / 'LICENSE', 'jsQR.LICENSE': root / BUNDLED_LICENSE}
    if notices:
        licenses['THIRD-PARTY.txt'] = Path(notices)
    for name, path in licenses.items():
        files[f'{info}/licenses/{name}'] = path.read_bytes()
    lines = '\n'.join(f'License-File: {name}' for name in sorted(licenses))
    files[f'{info}/METADATA'] = METADATA.format(version=version, licenses=lines).encode()
    files[f'{info}/WHEEL'] = WHEEL.format(platform=platform).encode()
    record = []
    for name in sorted(files):
        digest = base64.urlsafe_b64encode(hashlib.sha256(files[name]).digest()).rstrip(b'=').decode()
        record.append(f'{name},sha256={digest},{len(files[name])}\n')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    wheel = output / wheel_name(version, platform)
    with zipfile.ZipFile(wheel, 'w') as archive:
        # RECORD is last, as installers expect the metadata at the end of the file.
        for name in [*sorted(files), f'{info}/RECORD']:
            entry = zipfile.ZipInfo(name, TIME)
            entry.create_system = 3
            entry.external_attr = (0o100755 if '/scripts/' in name else 0o100644) << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            content = files.get(name) or ''.join([*record, f'{info}/RECORD,,\n']).encode()
            archive.writestr(entry, content, compresslevel=9)
    return wheel


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('programs', help='the folder with the built programs')
    parser.add_argument('platform', choices=PLATFORMS)
    parser.add_argument('output', help='the folder for the wheel')
    parser.add_argument('--notices', help='the license texts of the crates in the programs (third_party_notices.py)')
    args = parser.parse_args(argv)
    wheel = build(args.programs, args.platform, args.output, args.notices)
    print(json.dumps({'file': str(wheel), 'sha256': hashlib.sha256(wheel.read_bytes()).hexdigest()}))


if __name__ == '__main__':
    sys.exit(main())

"""Print the license texts of the crates that are part of the akdbx programs for one target.

    python tools/third_party_notices.py x86_64-unknown-linux-gnu > notices.txt

The licenses of these crates ask for their text with every copy of a program. Build and test dependencies are not
part of the programs. Needs cargo, and the crates in its cache (`cargo fetch --locked`).
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# The relay server is a separate program that no package contains.
PACKAGED = {'akdbx', 'akdbx-launchers'}
TEXT = re.compile(r'(licen[cs]e|copying|notice|unlicense)', re.I)


def packages(target):
    """The crates of the programs: everything that a packaged member reaches over normal dependencies."""
    done = subprocess.run(['cargo', 'metadata', '--format-version=1', '--locked', '--filter-platform', target],
                          cwd=ROOT, stdout=subprocess.PIPE, check=True)
    data = json.loads(done.stdout)
    nodes = {node['id']: node for node in data['resolve']['nodes']}
    members = set(data['workspace_members'])
    waiting = [package['id'] for package in data['packages'] if package['id'] in members and package['name'] in PACKAGED]
    reached = set(waiting)
    while waiting:
        for dependency in nodes[waiting.pop()]['deps']:
            normal = any(kind['kind'] is None for kind in dependency['dep_kinds'])
            if normal and dependency['pkg'] not in reached:
                reached.add(dependency['pkg'])
                waiting.append(dependency['pkg'])
    found = [package for package in data['packages'] if package['id'] in reached - members]
    return sorted(found, key=lambda package: (package['name'], package['version']))


def main(argv):
    if len(argv) != 1:
        raise SystemExit(__doc__)
    sections, missing = [], []
    for package in packages(argv[0]):
        folder = Path(package['manifest_path']).parent
        texts = [path for path in sorted(folder.iterdir()) if path.is_file() and TEXT.match(path.name)]
        title = f'{package["name"]} {package["version"]} ({package["license"] or "see the text"})'
        if not texts:
            missing.append(title)
        parts = [path.read_text(encoding='utf-8', errors='replace').strip() for path in texts]
        source = package['repository'] or f'https://crates.io/crates/{package["name"]}'
        sections.append('\n\n'.join([f'{"=" * 78}\n{title}\n{source}', *parts]))
    sys.stdout.reconfigure(encoding='utf-8', newline='\n')
    print('The akdbx programs contain these crates.\n')
    print('\n\n'.join(sections))
    for title in missing:
        print(f'no license text in the crate: {title}', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

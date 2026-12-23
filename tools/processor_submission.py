"""Check a signed card processor list submission, and bump the version for its release.

Run from the base branch's checkout only, never from the pull request's code:

  python tools/processor_submission.py check --base BASE.json --head HEAD.json --submitters FILE
      Exit 0 and print {"action", "origin", "signer"} when the head list is the
      base list plus exactly one signed record that a trusted key made, with
      every rule of docs/card-processors.md; exit 1 with the reason otherwise.
  python tools/processor_submission.py branch --pull PULL.json --start LINE --base LINE --head LINE
      Exit 0 when GitHub's compare of the pull request (base...head) shows that
      its own change touches only the list file, and the list file's
      `git ls-tree` line is the same regular file where the branch starts and
      at the base commit (so the merged list is the head's list), and a regular
      file at the head; exit 1 otherwise.
  python tools/processor_submission.py bump
      Raise the patch version in Cargo.toml and Cargo.lock; print the new version.

`check` compiles and runs crates/akdbx/examples/check_processor_submission.rs,
so akdbx and this check apply the same rules.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIST = 'crates/akdbx/assets/card_processors.json'


class Refused(ValueError):
    pass


def bump(root: Path = ROOT) -> str:
    manifest, lock = root / 'Cargo.toml', root / 'Cargo.lock'
    text = manifest.read_text(encoding='utf-8')
    found = re.search(r'^version = "([0-9]+)\.([0-9]+)\.([0-9]+)"$', text, re.M)
    if found is None:
        raise SystemExit('Cargo.toml has no version')
    old = '.'.join(found.groups())
    new = f'{found[1]}.{found[2]}.{int(found[3]) + 1}'
    # The packages of this workspace are the ones without a source.
    own = re.compile(rf'(\[\[package\]\]\nname = "akdbx[a-z-]*"\nversion = )"{re.escape(old)}"(?=\n(?!source))')
    locked, count = own.subn(rf'\g<1>"{new}"', lock.read_text(encoding='utf-8'))
    if count == 0:
        raise SystemExit('the versions of Cargo.toml and Cargo.lock differ')
    manifest.write_text(text.replace(f'version = "{old}"', f'version = "{new}"', 1), encoding='utf-8', newline='\n')
    lock.write_text(locked, encoding='utf-8', newline='\n')
    return new


def _entry(line: str) -> tuple:
    """(mode, type, object) of the list file from its `git ls-tree` line."""
    meta, _, path = line.strip('\n').partition('\t')
    parts = meta.split(' ')
    if path != LIST or len(parts) != 3:
        raise Refused(f'{LIST} is missing')
    return tuple(parts)


def branch(pull: dict, start: str, base: str, head: str) -> None:
    """Refuse a pull request whose own change is more than the list, or whose list changed on the base."""
    files = [(f['filename'], f['status'], f.get('previous_filename')) for f in pull['files']]
    if files != [(LIST, 'modified', None)]:
        raise Refused(f'a submission changes only {LIST}: {files}')
    start, base, head = _entry(start), _entry(base), _entry(head)
    if start != base:
        raise Refused('the list changed on the default branch since this branch started; update the branch')
    if base[:2] != ('100644', 'blob') or head[:2] != ('100644', 'blob'):
        raise Refused('the list must stay a regular file')


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    checked = sub.add_parser('check')
    checked.add_argument('--base', type=Path, required=True)
    checked.add_argument('--head', type=Path, required=True)
    checked.add_argument('--submitters', type=Path, required=True)
    compared = sub.add_parser('branch')
    compared.add_argument('--pull', type=Path, required=True)
    for name in ('start', 'base', 'head'):
        compared.add_argument('--' + name, required=True, help='the list file\'s `git ls-tree` line at that commit')
    sub.add_parser('bump')
    args = parser.parse_args(argv)
    if args.command == 'bump':
        print(bump())
        return 0
    if args.command == 'branch':
        try:
            branch(json.loads(args.pull.read_text(encoding='utf-8')), args.start, args.base, args.head)
        except (Refused, OSError, ValueError, KeyError, TypeError) as exc:
            print(f'submission refused: {exc}', file=sys.stderr)
            return 1
        return 0
    files = [str(path.resolve()) for path in (args.base, args.head, args.submitters)]
    return subprocess.run(['cargo', 'run', '--quiet', '--locked', '-p', 'akdbx', '--example',
                           'check_processor_submission', '--', *files], cwd=ROOT, check=False).returncode


if __name__ == '__main__':
    raise SystemExit(main())

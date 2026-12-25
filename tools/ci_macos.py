"""Whether the code under test changes something specific to macOS.

GitHub's macOS runners are scarce, so the macOS jobs of the Tests workflow run
only when this prints true. A release always builds the macOS programs. The change counts when it touches:
- a file in crates with "macos" in its name;
- a line that names macOS or Darwin in crates, Cargo.toml or the install check.

The change is, for a tag, everything since the previous version tag; for a pull
request, its test merge against the base branch; for a branch push, the pushed
commits. Without an earlier version tag to compare with, the macOS jobs run.

Usage: python tools/ci_macos.py  (in a full checkout; GITHUB_REF and BEFORE set)
Prints `macos=true|false` and, with GITHUB_OUTPUT, writes it there.
"""
from __future__ import annotations

import os
import re
import subprocess

FILE = re.compile(r'crates/(.*/)?[^/]*macos.*')
LINE = re.compile(r'[+-].*(macos|darwin)', re.IGNORECASE)
LINES_IN = ('crates', 'Cargo.toml', 'tools/check_install.sh')


def git(*args: str, check: bool = True) -> str:
    return subprocess.run(['git', *args], capture_output=True, text=True, encoding='utf-8', errors='replace',
                          check=check).stdout


def base(ref: str, before: str) -> str | None:
    """The commit to compare HEAD with, or None if a tag has no earlier version tag."""
    if ref.startswith('refs/tags/'):
        return git('describe', '--tags', '--abbrev=0', '--match', 'v[0-9]*', 'HEAD^', check=False).strip() or None
    if before and git('rev-parse', '--quiet', '--verify', f'{before}^{{commit}}', check=False):
        return before
    return 'HEAD^'


def changed(since: str) -> bool:
    if any(FILE.fullmatch(name) for name in git('diff', '--name-only', '--no-renames', since, 'HEAD').splitlines()):
        return True
    diff = git('diff', '--unified=0', '--no-renames', since, 'HEAD', '--', *LINES_IN)
    return any(LINE.match(line) and not line.startswith(('+++ ', '--- ')) for line in diff.splitlines())


def main() -> int:
    since = base(os.environ.get('GITHUB_REF', ''), os.environ.get('BEFORE', ''))
    result = f'macos={"true" if since is None or changed(since) else "false"}'
    print(f'{result} (compared with {since})')
    if output := os.environ.get('GITHUB_OUTPUT'):
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write(result + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

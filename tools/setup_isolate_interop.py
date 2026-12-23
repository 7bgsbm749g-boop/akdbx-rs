#!/usr/bin/env python3
"""Run sequences of `isolate` and `setup` commands with this implementation and another one, and compare them.

Both run on the same scripted computer: a synthetic root and home in a temporary folder, with the fake system tools of
the other implementation's tests. The first implementation runs a sequence, the folder is made again, and the second
one runs the same sequence. Compared after each command: the exit status, the printed text and JSON, the commands that
ran, and every file with its mode, content and access lists. Nothing runs as root and no service or account changes.
PYTHONPATH names the other implementation's `src` and `tests` folders.
"""
import argparse
import difflib
import json
import multiprocessing
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import setup_isolate_cases  # noqa: E402
from setup_isolate_cases import Crash  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / 'target/debug/examples/setup_isolate'


class Program:
    """The process of this implementation; a scripted computer answers its questions."""

    def __init__(self):
        # A home of its own: nothing that a command names by mistake is in the home of the person who runs this tool.
        environment = {'PATH': '/usr/bin:/bin', 'HOME': str(Path('../no-home').resolve())}
        self.process = subprocess.Popen([PROGRAM], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=environment)

    def send(self, value):
        self.process.stdin.write(json.dumps(value) + '\n')
        self.process.stdin.flush()

    def run(self, job, computer):
        output = {'out': '', 'err': ''}
        self.send(job)
        while True:
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError(f'the program stopped (status {self.process.wait()}) at {job}')
            value = json.loads(line)
            if 'code' in value:
                return value['code'], output['out'], output['err']
            if 'ask' in value:
                self.send(getattr(computer, 'ask_' + value['ask'])(*value['arguments']))
            else:
                for name, text in value.items():
                    output[name] += text


def shown(value):
    return value if isinstance(value, str) else json.dumps(value, indent=1, default=str).replace('\\n', '\n')


def differences(expected, actual):
    """A readable text of what differs between two results."""
    parts = []
    for key in expected:
        left, right = expected[key], actual[key]
        if left == right:
            continue
        if isinstance(left, dict) and isinstance(right, dict):
            left, right = ({k: v for k, v in one.items() if other.get(k) != v} for one, other in [(left, right), (right, left)])
        lines = difflib.unified_diff(shown(left).splitlines(), shown(right).splitlines(), 'expected', 'found', '', '', 2, '')
        parts.append(f'--- {key}\n' + '\n'.join(lines))
    return '\n'.join(parts)


def compare(cases, scenario, program, folder, crashed):
    """Run one sequence with both implementations. Return the number of commands and the first difference."""
    results = []
    for own in (False, True):
        # The folder itself stays: it is the current folder of both processes, for relative paths.
        for path in folder.iterdir():
            shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
        computer = cases.Computer(folder, scenario)
        results.append([])
        for step in scenario['steps'][:len(results[0]) if own else None]:
            computer.prepare(step)
            try:
                results[-1].append(computer.command(step, program if own else None))
            except Crash as crash:
                crashed.append(str(crash))
                break
    for index, (expected, actual) in enumerate(zip(*results, strict=True)):
        if expected != actual:
            return index + 1, f'command {index + 1}: {scenario["steps"][index]["words"]}\n{differences(expected, actual)}'
    return len(results[0]), None


def work(task):
    kind, seed, first, count, seconds = task
    # The scripted computers change the modules of the other implementation: each kind has a process of its own.
    cases = setup_isolate_cases.load(kind)
    os.umask(0o022)
    until, commands, failures, crashed = time.monotonic() + seconds, 0, [], []
    with tempfile.TemporaryDirectory(prefix='akdbx-interop-') as base:
        os.chmod(base, 0o700)
        folder = Path(base).resolve() / 'computer'
        folder.mkdir(mode=0o700)
        os.chdir(folder)
        program = Program()
        done = 0
        for number in range(first, first + count):
            if time.monotonic() > until:
                break
            scenario = cases.scenario(random.Random(f'{kind} {seed} {number}'))
            ran, problem = compare(cases, scenario, program, folder, crashed)
            done, commands = done + 1, commands + ran
            if problem:
                failures.append((kind, number, problem))
        codes = cases.outcomes()
        program.process.stdin.close()
        program.process.wait()
        os.chdir(ROOT)
    return kind, done, commands, failures, {**codes, **({'crash': len(crashed)} if crashed else {})}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kind', action='append', choices=['isolate-linux', 'isolate-macos', 'setup'])
    parser.add_argument('--count', type=int, default=600, help='sequences of each kind')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--only', type=int, help='one sequence of a kind')
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--seconds', type=float, default=60, help='each process starts no sequence after this time')
    parser.add_argument('--show', type=int, default=3, help='differences to print')
    options = parser.parse_args()
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-j', '3', '-p', 'akdbx', '--example', 'setup_isolate'], cwd=ROOT, check=True)
    kinds = options.kind or ['isolate-linux', 'isolate-macos', 'setup']
    if options.only is not None:
        tasks = [(kind, options.seed, options.only, 1, options.seconds) for kind in kinds]
    else:
        size = -(-options.count // options.jobs)
        tasks = [(kind, options.seed, first, size, options.seconds / len(kinds))
                 for kind in kinds for first in range(0, options.count, size)]
    totals, failures = {}, []
    with multiprocessing.get_context('spawn').Pool(options.jobs, maxtasksperchild=1) as pool:
        for kind, done, commands, problems, codes in pool.imap_unordered(work, tasks, 1):
            total = totals.setdefault(kind, [0, 0, 0, {}])
            total[0], total[1], total[2] = total[0] + done, total[1] + commands, total[2] + len(problems)
            for code, count in codes.items():
                total[3][code] = total[3].get(code, 0) + count
            failures += problems
    for kind, number, problem in sorted(failures)[:options.show]:
        print(f'===== {kind} sequence {number}\n{problem}\n')
    for kind, (done, commands, wrong, codes) in totals.items():
        print(f'{kind}: {done} sequences, {commands} commands (exit statuses {dict(sorted(codes.items(), key=str))}), {wrong} differences')
    return bool(failures)


if __name__ == '__main__':
    sys.exit(main())

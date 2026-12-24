"""Compare every help text, and the reading of random command lines, with the Python release of akdbx.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src python tools/cli_interop.py [--count N] [--seed N]
"""
import argparse
import difflib
import contextlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for name in [name for name in os.environ if name.startswith(('AKDBX', 'XDG', 'FORCE_COLOR'))]:
    del os.environ[name]
os.environ['NO_COLOR'] = '1'

from akdbx import cli  # noqa: E402


def shown(value):
    if isinstance(value, Path):
        return {'path': str(value)}
    if isinstance(value, float):
        text = repr(value)
        return {'float': {'nan': 'NaN'}.get(text, text)}
    return [shown(item) for item in value] if isinstance(value, (list, tuple)) else value


PARSER = cli.parser()


def without_interpreter(parser):
    """The `isolate` help of a program that needs no Python: the reference text with only that part changed."""
    def replaced(text, *parts):
        for old, new in parts:
            assert old in text, old
            text = text.replace(old, new)
        return text
    parser.description = replaced(
        parser.description,
        (' with a Python whose files only root can change (--python)', ''),
        (' with a Python for all users (--python)', ''))
    option = next(action for action in parser._actions if '--python' in action.option_strings)
    option.help = 'accepted for older scripts, and has no effect: akdbx is a program that needs no Python'


without_interpreter(next(action for action in PARSER._actions
                         if isinstance(action, argparse._SubParsersAction))._name_parser_map['isolate'])


def reference(words):
    output, error = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
        try:
            values = vars(PARSER.parse_args(words))
        except SystemExit as stop:
            return {'status': stop.code or 0, 'output': output.getvalue(), 'error': error.getvalue()}
    return {'values': {key: shown(value) for key, value in values.items()}}


def commands(parser, path=()):
    yield path, parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, command in action._name_parser_map.items():
                yield from commands(command, (*path, name))


WORDS = ['x', '', '5', '-5', '0x1f', '007', ' 3 ', '1_000', '--', '-', '-h', 'a b', '--unknown', '--unknown=1', '-x', 'é\n', "it's", '1.5', 'nan',
         '~/x', './a//b/../c/', '99999999999', 'name,tel', 'name,name', '//x']


def value(chance, action):
    if action.choices and chance.random() < .8:
        return chance.choice(list(action.choices))
    kind = getattr(action.type, '__name__', None)
    good = {'int': ['5', '-3'], 'minutes': ['7'], 'Path': ['/a/b'], 'field_list': ['name, tel'], '_name': ['iphone-1'], 'timeout_seconds': ['60'],
            'float': ['1.5'], '<lambda>': ['0x2A']}.get(kind, ['text', 'https://example.com'])
    return chance.choice(good if chance.random() < .8 else WORDS)


def line(chance, path, parser):
    words = []
    for action in parser._actions:
        if isinstance(action, (argparse._HelpAction, argparse._VersionAction, argparse._SubParsersAction)):
            continue
        if not (action.required or chance.random() < .3) or chance.random() < .06:
            continue
        if not action.option_strings:
            words.append([value(chance, action) for _ in range(chance.choice([1, 1, 1, 2]) if action.nargs else 1)])
            continue
        option = chance.choice(action.option_strings)
        if option.startswith('--') and chance.random() < .2:
            option = option[:chance.randrange(3, len(option) + 1)]
        if action.nargs == 0:
            words.append([option] if chance.random() < .97 else [option + '=1'])
        elif chance.random() < .5:
            words.append([option + '=' + value(chance, action)])
        else:
            words.append([option] + ([value(chance, action)] if chance.random() < .97 else []))
    chance.shuffle(words)
    words = [word for part in words for word in part]
    if chance.random() < .15:
        words.insert(chance.randrange(len(words) + 1), chance.choice(WORDS))
    before = chance.choice([[], [], [], ['--socket', 'a/s'], ['--broker-uid', '1'], ['--broker-uid', 'x'], ['--unlock-origin=https://a']])
    return [*before, *path, *words]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--count', type=int, default=20000)
    parser.add_argument('--seed', type=int, default=1)
    options = parser.parse_args()
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-p', 'akdbx', '--example', 'cli_args'], cwd=ROOT, check=True)
    chance = random.Random(options.seed)
    found = list(commands(PARSER))
    helps = [[*path, '--help'] for path, _ in found]
    lines = [line(chance, *chance.choice(found)) for _ in range(options.count)]
    failures = 0
    for columns, cases in [(20, helps), (60, helps), (80, helps), (100, helps), (173, helps), (80, lines)]:
        os.environ['COLUMNS'] = str(columns)
        output = subprocess.run([ROOT / 'target/debug/examples/cli_args'], input='\n'.join(map(json.dumps, cases)) + '\n',
                                capture_output=True, text=True, check=True)
        for words, answer in zip(cases, output.stdout.splitlines(), strict=True):
            expected, actual = reference(words), json.loads(answer)
            if expected != actual:
                failures += 1
                if failures <= 6:
                    print(columns, words)
                    for key in expected.keys() | actual.keys():
                        left, right = expected.get(key), actual.get(key)
                        if isinstance(left, dict) and isinstance(right, dict):
                            left, right = ({k: v for k, v in one.items() if k not in other or other[k] != v} for one, other in [(left, right), (right, left)])
                        if left != right:
                            if isinstance(left, str) and isinstance(right, str):
                                print(*difflib.unified_diff(left.splitlines(), right.splitlines(), 'expected', 'found', '', '', 1),
                                      sep='\n')
                            else:
                                print('  expected', left, '\n  found', right)
    print(f'{len(found)} commands, {5 * len(helps)} help texts, {len(lines)} command lines, {failures} differences')
    return failures != 0


if __name__ == '__main__':
    sys.exit(main())

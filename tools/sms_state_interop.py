#!/usr/bin/env python3
"""Compare how both implementations read and change the state file of SMS sources.

Run it with the Python implementation on PYTHONPATH; a TMPDIR in memory makes it fast:
    python tools/sms_state_interop.py target/debug/examples/sms_state [rounds] [seed]
"""
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

from akdbx import sms


def python_step(path, command):
    try:
        inbox = sms.SmsInbox(path)
    except ValueError as exc:
        return [str(exc), None]
    try:
        kind, *rest = command
        answer = (inbox.add_source(*rest, replace=kind == 'rotate') if kind in {'add', 'rotate'} else
                  inbox.remove_source(*rest) if kind == 'remove' else
                  inbox.receive(rest[0], '', rest[1]).title() if kind == 'receive' else None)
    except sms.SmsError as exc:
        answer = str(exc)
    return [answer, [{k: v for k, v in row.items() if k != 'last_result'} for row in inbox.list_sources()]]


def other_step(program, path, command):
    result = subprocess.run([program, path], input=json.dumps(command) + '\n', capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def states(program, rng, rounds):
    """Change one file with both implementations in turn; each must read what the other wrote."""
    failures = 0
    names = ['a', 'b-1', 'iphone', 'x' * 32, 'x' * 33, 'Bad', '-a', '', 'a\n', '\xe9'] + [f's{i}' for i in range(18)]
    with tempfile.TemporaryDirectory() as scratch:
        for number in range(rounds):
            path = Path(scratch) / str(number) / 'sms.json'
            tokens = ['A' * 43]
            for _ in range(24):
                kind = rng.choice(['add', 'add', 'add', 'rotate', 'remove', 'receive', 'receive', 'list'])
                command = [kind]
                if kind in {'add', 'rotate'}:
                    command += [rng.choice(names), rng.choice([*sms.KINDS, 'shortcut', 'other'])]
                elif kind == 'remove':
                    command.append(rng.choice(names))
                elif kind == 'receive':
                    command += [rng.choice(tokens), 'Your code is 482913']
                if rng.random() < .04 and path.exists():
                    data = json.loads(path.read_text())
                    change = rng.randrange(5)
                    if change == 0:
                        data['extra'] = {'z': [1, 2.5, None], 'a': '\xe9\x7f'}
                    elif change == 1:
                        data['version'] = rng.choice([1.0, True, 2, '1'])
                    elif change == 2 and data['sources']:
                        data['sources'][0]['note'] = 'kept'
                    elif change == 3 and data['sources']:
                        data['sources'].append(data['sources'][0])
                    elif data['sources']:
                        del data['sources'][-1][rng.choice(list(data['sources'][-1]))]
                    path.write_text(json.dumps(data))
                first = rng.random() < .5
                answer = python_step(path, command) if first else other_step(program, path, command)
                if kind in {'add', 'rotate'} and isinstance(answer[0], str) and sms.TOKEN.fullmatch(answer[0]):
                    tokens.append(answer[0])
                seen = python_step(path, ['list'])
                other = other_step(program, path, ['list'])
                raw = path.read_text() if path.exists() else None
                saved = answer[0] is True or isinstance(answer[0], str) and sms.TOKEN.fullmatch(answer[0])
                if other != seen or answer[1] is not None and answer[1] != seen[1] and kind != 'receive' or (
                        saved and raw is not None and json.dumps(json.loads(raw), sort_keys=True) != raw):
                    failures += 1
                    print('state', command, first, answer, seen, other, raw)
    print(f'{24 * rounds} changes of state files, {failures} differences')
    return failures


def refusals(program, rng, rounds):
    """The same change on two copies of a file gives the same answer and the same file, except for tokens."""
    failures = 0
    base = dict(name='iphone', kind='shortcut', token_sha256='0' * 64, created='2026-01-01T00:00:00Z')
    values = [None, 1, 1.0, True, 2, '', 'iphone', 'b', 'x' * 33, [], {}, 'shortcut', '0' * 64, '2026-01-01T00:00:00Z']
    with tempfile.TemporaryDirectory() as scratch:
        for number in range(rounds):
            rows = [dict(base, name=name) for name in rng.sample(['iphone', 'b', 'c', 'd'], rng.randrange(1, 4))]
            state = dict(version=1, sources=rows * rng.choice([1, 1, 1, 7]))
            for _ in range(rng.randrange(3)):
                place = rng.choice([state, *rows])
                key = rng.choice([*place, 'last_received'])
                if rng.random() < .3:
                    place.pop(key, None)
                else:
                    place[key] = rng.choice(values)
            command = rng.choice([['list'], ['remove', 'iphone'], ['remove', 'b'], ['add', 'b', 'twilio'], ['rotate', 'iphone', 'webhook']])
            results = []
            for index in range(2):
                path = Path(scratch) / f'{number}-{index}' / 'sms.json'
                path.parent.mkdir(0o700)
                path.touch(0o600)
                path.write_text(json.dumps(state))
                answer = python_step(path, command) if index else other_step(program, path, command)
                text = path.read_text()
                if isinstance(answer[0], str) and sms.TOKEN.fullmatch(answer[0]):
                    text = text.replace(sms._hash(answer[0]), 'HASH')
                    answer[0] = 'TOKEN'
                # The second can change between the two runs.
                results.append(json.dumps([answer, text]).replace(sms._iso(sms.time.time()), 'NOW').replace(sms._iso(sms.time.time() - 1), 'NOW'))
            if results[0] != results[1]:
                failures += 1
                print('refusal', state, command, *results, sep='\n   ')
    print(f'{rounds} unusual state files, {failures} differences')
    return failures


def main():
    program, rounds, seed = sys.argv[1], int((sys.argv + [20])[2]), int((sys.argv + ['', 1])[3] or 1)
    rng = random.Random(seed)
    return states(program, rng, rounds) + refusals(program, rng, 20 * rounds) != 0


sys.exit(main())

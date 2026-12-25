#!/usr/bin/env python3
"""Run the same commands with this implementation and another one, against one scripted broker.

The broker answers `ping` with a set of capabilities and every other request with one scripted answer (or the next
one of a list): a good receipt, or one with a random change. Output, error text, exit status and the request that the broker got must
be equal. PYTHONPATH names the other implementation.
"""
import argparse
import contextlib
import copy
import functools
import io
import json
import os
import random
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from akdbx import cli
from akdbx.protocol import receive_message, send_message

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = 'https://unlock.test:9443'
sys.path.insert(0, str(Path(__file__).parent))
from cli_run_cases import CAPABILITIES, CASES  # noqa: E402
from cli_run_field_cases import FIELD_CAPABILITIES, FIELD_CASES  # noqa: E402

CAPABILITIES = {**CAPABILITIES, **FIELD_CAPABILITIES}
CASES = [*CASES, *FIELD_CASES]

# The parser is the same for each command, and it takes most of the time to build.
cli.parser = functools.cache(cli.parser)


class Broker:
    """One request, one answer; it keeps the requests."""

    def __init__(self, folder):
        self.path = folder / 'akdbx.sock'
        self.capabilities, self.answer, self.requests, self.sent = {}, {}, [], 0
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.path))
        os.chmod(self.path, 0o600)
        self.listener.listen(8)
        threading.Thread(target=self.serve, daemon=True).start()

    def start(self):
        self.requests, self.sent = [], 0

    def serve(self):
        while True:
            connection, _ = self.listener.accept()
            with connection:
                try:
                    request = receive_message(connection)
                    if request == {'action': 'ping'} and self.capabilities is not None:
                        answer = self.capabilities
                    else:
                        self.requests.append(request)
                        answer = self.answer
                        if isinstance(answer, list):
                            answer = answer[self.sent] if self.sent < len(answer) else None
                            self.sent += 1
                    if answer is None:
                        continue  # The connection closes without an answer.
                    if callable(answer):
                        answer = answer(request)
                    send_message(connection, answer)
                except Exception:  # A command that refused the answer can be gone.
                    continue


def changed(chance, value):
    """The value with one random change somewhere."""
    value = copy.deepcopy(value)
    places = []

    def walk(item):
        if isinstance(item, dict):
            for key in item:
                places.append((item, key))
                walk(item[key])
        elif isinstance(item, list):
            for index in range(len(item)):
                places.append((item, index))
                walk(item[index])
    walk(value)
    if not places or chance.random() < .1:
        value[chance.choice(['extra', 'unlock_url', 'private_url', 'locked', 'error', 'unlock_origin', 'version'])] = \
            chance.choice([1, True, 'text', None, 'https://unlock.test:9443/?token=a', 'https://other.test/?token=a',
                           ORIGIN, [], {}])
        return value
    holder, key = chance.choice(places)
    old = holder[key]
    if isinstance(holder, dict) and chance.random() < .25:
        del holder[key]
    else:
        holder[key] = chance.choice([
            None, True, False, 0, 1, 2, -1, 1.0, 31, 'text', '', [], {}, [old], str(old), old + 'x' if isinstance(old, str) else 7,
            old.upper() if isinstance(old, str) else 'x', 'https://unlock.test:9443/?token=a', 'http://unlock.test:9443/?token=a',
            'https://unlock.test:9443/write?token=a&b=c', 'https://user@unlock.test:9443/?token=a'])
    return value


def changed_capabilities(chance, capabilities, words):
    """The capabilities with one random change, more often in one that the command's name points to."""
    parts = [part.rstrip('s')[:6] for word in words[:2] for part in word.split('-') if len(part) > 2]
    named = {key: value for key, value in capabilities.items() if any(part in key for part in parts)}
    if not named or chance.random() < .4:
        return changed(chance, capabilities)
    rest = {key: value for key, value in capabilities.items() if key not in named}
    return {**rest, **changed(chance, named)}


def changed_input(chance, data):
    """The input with one random change."""
    place = chance.randrange(len(data) + 1)
    piece = chance.choice([b'', b'\n', b'\r\n', b'\x00', b'\xff', b'\xef\xbb\xbf', b'\xc2\x85', b'\xe2\x80\xa8', b'\t', b'\x7f', b'x' * 32768])
    return chance.choice([piece, piece + data, data + piece, data[:place] + piece + data[place:], data + data])


def run_reference(words, data):
    out, err = io.StringIO(), io.StringIO()
    sys.stdin = io.TextIOWrapper(io.BytesIO(data))
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            status = cli.main(words)
        except SystemExit as stop:
            status = stop.code
            if isinstance(status, str):  # A text goes to standard error, and the status is 1.
                err.write(status + '\n')
                status = 1
        except Exception as error:
            return 'crash', type(error).__name__, ''
    # A process ends with the low byte of a negative status.
    return status % 256 if isinstance(status, int) else status, out.getvalue(), err.getvalue()


def run_other(words, data):
    result = subprocess.run([ROOT / 'target/debug/akdbx', *words], capture_output=True, input=data)
    return result.returncode, result.stdout.decode(), result.stderr.decode()


def copy_settings(source, target):
    """Give a home folder the settings of another one: both programs start with the same files."""
    for name in ('.config', '.local'):
        shutil.rmtree(target / name, ignore_errors=True)
        if (source / name).exists():
            shutil.copytree(source / name, target / name, symlinks=True)


def place_relay(home, exists):
    """Give the relay an empty private folder below this temporary home, or none."""
    relay = home / '.local/state/akdbx/relay'
    shutil.rmtree(relay, ignore_errors=True)
    if exists:
        for part in (*reversed(relay.parents[:3]), relay):
            part.mkdir(mode=0o700, exist_ok=True)


def comparable(requests):
    """The requests without the values that differ in each run."""
    result = []
    for request in requests:
        request = dict(request)
        if 'start_deadline' in request:
            request['start_deadline'] = type(request['start_deadline']).__name__
        # `--recent` counts back from the present; `--since` in the cases is a small number.
        if isinstance(request.get('since'), float) and request['since'] > 1e9:
            request['since'] = 'recent'
        result.append(request)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--count', type=int, default=2000)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--only', help='only commands that match this expression')
    parser.add_argument('--jobs', type=int, default=1, help='split the commands over this many processes')
    parser.add_argument('--show-refused', action='store_true', help='print the unchanged cases that do not succeed')
    options = parser.parse_args()
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-p', 'akdbx', '--bin', 'akdbx'], cwd=ROOT, check=True)
    if options.jobs > 1:
        words = [sys.executable, __file__, '--count', str(-(-options.count // options.jobs)), *(['--only', options.only] if options.only else [])]
        parts = [subprocess.Popen([*words, '--seed', str(options.seed * 1000 + part)]) for part in range(options.jobs)]
        return any([part.wait() for part in parts])
    for name in list(os.environ):
        if name.startswith('AKDBX_') or name in ('AGENT_DESKTOP_SLOT', 'XDG_CONFIG_HOME', 'XDG_STATE_HOME'):
            del os.environ[name]
    os.environ['COLUMNS'] = '100'
    chance = random.Random(options.seed)
    failures = crashes = 0
    seen = {}
    with tempfile.TemporaryDirectory(dir=os.environ.get('XDG_RUNTIME_DIR')) as folder:
        folder = Path(folder)
        os.environ['HOME'] = str(folder)
        # No command of a case may reach GitHub.
        programs = folder / 'programs'
        programs.mkdir()
        (programs / 'gh').write_text('#!/bin/sh\necho refused >&2\nexit 1\n')
        (programs / 'gh').chmod(0o700)
        os.environ['PATH'] = f'{programs}:/usr/bin:/bin'
        webhook = folder / 'webhook'
        webhook.write_text('https://hooks.test/abc\n')
        webhook.chmod(0o600)
        secret, link = folder / 'secret', folder / 'link'
        secret.write_text('from-a-file\n')
        link.symlink_to(secret)
        places = {'WEBHOOK': str(webhook), 'SECRET': str(secret), 'LINK': str(link)}
        broker = Broker(folder)
        before = folder / 'before'
        before.mkdir()
        cases = [case for case in CASES if options.only is None or re.search(options.only, case[0][0])]
        for index in range(options.count):
            words, answer, *data = cases[index] if index < len(cases) else chance.choice(cases)
            words = [places.get(word, word) for word in words]
            data = data[0] if data else b''
            path = broker.path
            answer = json.loads(json.dumps(answer).replace('ORIGIN', ORIGIN))
            capabilities = {**CAPABILITIES, 'unlock_origin': ORIGIN}
            if index >= len(cases):
                kind = chance.random()
                if data and chance.random() < .3:
                    data = changed_input(chance, data)
                if kind < .45 and isinstance(answer, list):
                    place = chance.randrange(len(answer))
                    answer = [*answer[:place], changed(chance, answer[place]), *answer[place + 1:]]
                elif kind < .45:
                    answer = changed(chance, answer)
                elif kind < .75:
                    capabilities = changed_capabilities(chance, capabilities, words)
                elif kind < .8:
                    answer = {'ok': False, 'error': 'vault locked', 'unlock_url': ORIGIN + '/?token=abc'}
                elif kind < .83:
                    answer = None
                elif kind < .85:
                    capabilities = None
                elif kind < .87:
                    path = folder / 'none.sock'
                if chance.random() < .2 and len(words) > 1:
                    del words[chance.randrange(1, len(words))]
            broker.capabilities, broker.answer = capabilities, answer
            # The account comes first: an administrator's file on this computer can name another one.
            line = ['--broker-uid', str(os.getuid()), '--socket', str(path), '--unlock-origin', ORIGIN, *words]
            # `relay disable --forget` removes this folder, so both programs must start with it, or both without it.
            place_relay(folder, chance.random() < .7)
            copy_settings(folder, before)
            broker.start()
            expected = run_reference(line, data)
            wanted = comparable(broker.requests)
            copy_settings(before, folder)
            broker.start()
            found = run_other(line, data)
            got = comparable(broker.requests)
            seen[expected[0]] = seen.get(expected[0], 0) + 1
            if index < len(cases) and expected[0] != 0 and options.show_refused:
                print('refused', words, expected)
            if expected[0] == 'crash':
                crashes += 1  # Only a status that is no success can stand for an unhandled error.
                same = found[0] != 0 and 'panicked' not in found[2]
                # A search only counts the entries for a hint, and prints an answer of another shape as it is.
                same |= words[:1] == ['search'] and not isinstance((answer or {}).get('entries'), list)
            else:
                # The random operation of a merge differs in each run.
                same = [re.sub('[0-9a-f]{32}', 'ID', str(part)) for part in expected] == \
                    [re.sub('[0-9a-f]{32}', 'ID', str(part)) for part in found] and \
                    re.sub('[0-9a-f]{32}', 'ID', json.dumps(wanted, sort_keys=True)) == \
                    re.sub('[0-9a-f]{32}', 'ID', json.dumps(got, sort_keys=True))
            if not same:
                failures += 1
                if failures <= 8:
                    print(words, '\n  answer', answer, '\n  expected', expected, wanted, '\n  found', found, got)
                    if capabilities != {**CAPABILITIES, 'unlock_origin': ORIGIN}:
                        print('  capabilities', {key: (capabilities or {}).get(key) for key in {**CAPABILITIES, **(capabilities or {})}
                                                 if (capabilities or {}).get(key) != CAPABILITIES.get(key)})
    print(f'{options.count} commands, statuses {seen}, {crashes} unhandled errors in the other implementation, {failures} differences')
    return failures != 0


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""Run sequences of `relay` and `codename` commands with this implementation and another one.

Each implementation has its own folders. The relay is the synthetic one of the other implementation's tests, on
127.0.0.1; every relay URL leads there. A scripted broker answers, or none runs. Between the commands the relay
refuses calls, moves the broker or sends short certificates, files are damaged, and another process holds the lock.
PYTHONPATH names the other implementation and its tests folder.
"""
import argparse
import contextlib
import dataclasses
import datetime
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

from akdbx import broker_name, cli, client_trust, codename_cli, relay, relay_cli
from akdbx.cli import request
from relay_fakes import FakeRelay

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).parent))
from cli_run_cases import RELAY_STATE, SHOWN  # noqa: E402
from cli_run_interop import ORIGIN, Broker, changed  # noqa: E402

PROGRAM = ROOT / 'target/debug/examples/cli_own_account'
IDENTIFIER = re.compile(r'\b[a-z2-7]{12}(?=\.akdbx\.link)')
TIME = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ')
NAMES = ['Laptop', 'VPS (Hetzner)', 'Bu\u0308ro', 'two  spaces', '', ' x ', 'evil\u202eexe', '\U0001f5a5\ufe0f Desktop', 'x' * 40, 'x' * 41]
REFUSALS = [(429, 'rate_limited', 2), (429, 'rate_limited', 0), (429, 'rate_limited', 4000), (503, 'issuance_paused', None),
            (503, 'registrations_paused', 200), (502, 'acme_failed', None), (401, 'unauthorized', None), (500, 'strange', None)]


class Side:
    """One implementation with its folders."""

    def __init__(self, folder):
        self.folder, self.relay, self.names = folder, folder / 'relay', folder / 'names'
        folder.mkdir(mode=0o700)
        self.seen, self.times = {}, []

    def comparable(self, text):
        """The text with the same names for its folders and for each registration."""
        self.times += [datetime.datetime.fromisoformat(time) for time in TIME.findall(text)]
        text = TIME.sub('TIME', text.replace(str(self.folder), 'FOLDER'))
        return IDENTIFIER.sub(lambda found: self.seen.setdefault(found[0], f'NAME{len(self.seen)}'), text)

    def files(self):
        """Every file with its mode, and the open values of the saved registrations."""
        found = {}
        for path in sorted(self.folder.rglob('*')):
            value = oct(path.lstat().st_mode)
            if path.suffix == '.json' and path.lstat().st_mode & 0o400:
                try:
                    saved = json.loads(path.read_bytes())
                    saved.pop('secret', None), saved.pop('broker_id', None)
                    value += self.comparable(json.dumps(saved))
                except (ValueError, AttributeError):
                    value += path.read_bytes().hex()
            found[str(path.relative_to(self.folder))] = value
        return found


def run_reference(side, fake, words):
    out, err = io.StringIO(), io.StringIO()

    def send(payload):
        return request(args.socket, payload, broker_uid=os.getuid(), expected_unlock_origin=args.unlock_origin or 'https://localhost:9443')

    def endpoint(url):
        return dataclasses.replace(fake.endpoint(url), port=fake.control_port)

    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(client_trust, 'load', lambda uid=None: None):
        try:
            args = cli.parser().parse_args(words)
            args.unlock_origin_explicit = args.unlock_origin is not None
            if args.command == 'codename':
                status = codename_cli.run(args, send, store=broker_name.CodenameStore(side.names))
            else:
                status = relay_cli.run(args, lambda: send({'action': 'relay-status'}), store=relay.RelayStore(side.relay),
                                       endpoint_factory=endpoint, sleep=lambda time: print('wait', float(time), file=sys.stderr))
        except SystemExit as stop:
            status = stop.code
        except Exception as error:
            return 'crash', type(error).__name__, str(error)
    return status, out.getvalue(), err.getvalue()


def run_other(side, fake, authority, words):
    result = subprocess.run([PROGRAM, authority, str(fake.control_port), side.relay, side.names, *words], capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr


def damages(chance):
    """One change of the files of a side."""
    def chmod(name, mode):
        return lambda side: (side.folder / name).exists() and (side.folder / name).chmod(mode)

    def write(name, text):
        def change(side):
            path = side.folder / name
            if path.parent.exists() and (not path.exists() or path.is_file()):
                path.touch(0o600)
                path.write_text(text)
        return change

    def edit(name, key, value):
        def change(side):
            path = side.folder / name
            with contextlib.suppress(ValueError, OSError):
                path.write_text(json.dumps({**json.loads(path.read_text()), key: value}))
        return change

    def copy(source, target):
        def change(side):
            if (side.folder / source).is_file():
                shutil.copy2(side.folder / source, side.folder / target)
        return change
    relay_file = chance.choice(['relay/relay.json', 'relay/tls.pem', 'relay/rotate.json'])
    return chance.choice([
        chmod(relay_file, 0o644), chmod(relay_file, 0o600), chmod('relay', 0o755), chmod('relay', 0o700),
        write(relay_file, 'junk'), write(relay_file, '{}'), copy('relay/relay.json', 'relay/rotate.json'),
        lambda side: (side.folder / relay_file).unlink(missing_ok=True),
        edit('relay/relay.json', chance.choice(['enabled', 'public_port', 'version', 'origin']), chance.choice([True, False, 443, 1, 'x'])),
        write('names/codename.json', chance.choice(['junk', '{"version": 1, "codename": "Saved"}', '{"version": 2, "codename": "x"}'])),
        chmod('names/codename.json', 0o644), chmod('names', 0o755), chmod('names', 0o700)])


def move(chance, fake):
    """What the relay says about a broker."""
    port, url = chance.choice([443, 8443, 9443]), chance.choice([None, fake.url, 'https://relay.other.test', 'x'])
    status = chance.choice([200] * 6 + [500, 404])
    return lambda name: (status, {'protocol': 1, 'name': name, 'public_port': port, **({} if url is None else {'relay_url': url})})


def command(chance, fake):
    words = chance.choice([
        ['relay', 'enable', '--relay', fake.url], ['relay', 'enable', '--relay', fake.url], ['relay', 'enable', '--relay', fake.url],
        ['relay', 'enable', '--relay', chance.choice(['x', 'http://relay.akdbx.link', 'https://relay.other.test', 'https://relay.akdbx.link'])],
        ['relay', 'status'], ['relay', 'status'], ['relay', 'status'], ['relay', 'rotate'], ['relay', 'rotate'], ['relay', 'disable'],
        ['relay', 'disable', '--forget'], ['codename', 'show'], ['codename', 'clear'],
        ['codename', 'set', chance.choice(NAMES)], ['codename', 'set', chance.choice(NAMES)]])
    return [*(['--unlock-origin', ORIGIN] if chance.random() < .3 else []), *words]


def broker_answer(chance, words):
    good = RELAY_STATE if 'relay' in words else {**SHOWN, **chance.choice([{}, {'ok': False, 'invalid': True, 'error': 'refused'}, {'codename_protocol': None}])}
    good = chance.choice([good, good, {**good, 'relay': None}, {'ok': False, 'error': 'vault locked'}, None])
    return changed(chance, good) if good is not None and chance.random() < .5 else good


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--count', type=int, default=400)
    parser.add_argument('--seed', type=int, default=1)
    options = parser.parse_args()
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-p', 'akdbx', '--example', 'cli_own_account'], cwd=ROOT, check=True)
    os.environ['COLUMNS'] = '100'
    chance = random.Random(options.seed)
    failures, crashes, seen = 0, {}, {}
    with tempfile.TemporaryDirectory(dir=os.environ.get('XDG_RUNTIME_DIR')) as folder:
        folder = Path(folder)
        os.environ.update(HOME=str(folder), XDG_STATE_HOME=str(folder / 'state'))
        fake = FakeRelay(folder)
        authority = folder / 'authority.pem'
        authority.write_bytes(fake.control_ca.pem)
        broker = Broker(folder)
        broker.capabilities = None
        for index in range(options.count):
            if index % 12 == 0:
                sides = Side(folder / f'a{index}'), Side(folder / f'b{index}')
                history = []
            if chance.random() < .2:
                damage = damages(chance)
                history.append(damage.__qualname__)
                for side in sides:
                    damage(side)
            words = command(chance, fake)
            broker.answer = broker_answer(chance, words)
            path = broker.path if chance.random() < .7 else folder / 'none.sock'
            line = ['--socket', str(path), *words]
            register = [chance.choice(REFUSALS) for _ in range(chance.choice([0, 0, 0, 1, 2]))]
            certificate = [chance.choice(REFUSALS) for _ in range(chance.choice([0, 0, 0, 1, 2]))]
            fake.broker_answer = chance.choice([None, move(chance, fake), move(chance, fake)])
            days = chance.choice([(-1, 90), (-1, 90), (-1, 90), (-80, 5), (-90, -1)])
            fake.validity = [datetime.timedelta(days=value) for value in days]
            busy = chance.random() < .1
            results = []
            for side, run in zip(sides, (run_reference, lambda side, fake, words: run_other(side, fake, authority, words))):
                fake.register_errors, fake.certificate_errors = list(register), list(certificate)
                broker.start()
                held = None
                if busy:
                    with contextlib.suppress(Exception):
                        held = relay.RelayStore(side.relay).lock()
                calls = fake.register_calls, len(fake.csrs)
                result = run(side, fake, line)
                if held is not None:
                    held.release()
                calls = fake.register_calls - calls[0], len(fake.csrs) - calls[1]
                results.append(([side.comparable(str(part)) for part in result], calls, broker.requests, side.files()))
            history.append(words)
            (expected, *wanted), (found, *got) = results
            seen[expected[0]] = seen.get(expected[0], 0) + 1
            if expected[0] == 'crash':
                crashes[expected[1]] = crashes.get(expected[1], 0) + 1
                same = found[0] != '0' and 'panicked' not in found[2]
                sides = Side(folder / f'c{index}'), Side(folder / f'd{index}')  # The files can differ after it.
            else:
                same = expected == found and wanted == got
            late = [abs(first - second) for first, second in zip(*(side.times for side in sides))]
            same = same and len(sides[0].times) == len(sides[1].times) and all(time < datetime.timedelta(minutes=2) for time in late)
            for side in sides:
                side.times = []
            if not same:
                failures += 1
                if failures <= 6:
                    print(history, broker.answer, '\n  expected', expected, wanted, '\n  found', found, got)
                sides = Side(folder / f'e{index}'), Side(folder / f'f{index}')
        fake.stop()
    print(f'{options.count} commands, statuses {seen}, unhandled errors in the other implementation {crashes}, {failures} differences')
    return failures != 0


if __name__ == '__main__':
    sys.exit(main())

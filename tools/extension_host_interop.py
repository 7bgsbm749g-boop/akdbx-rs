#!/usr/bin/env python3
"""Run the native messaging host of both implementations between a scripted browser and a scripted broker, and compare
every byte that each of them sends. Then take over an installation of the other implementation.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src python tools/extension_host_interop.py [--count N] [--seed N]

Each session has its own socket in a temporary folder and a home folder there. Every key and message is made up.
"""
import argparse
import base64
import collections
import concurrent.futures
import contextlib
import json
import os
import random
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from akdbx import extension_host, extension_route
from akdbx.protocol import MAX_MESSAGE

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = ROOT / 'target/debug/akdbx'
HOSTS = {'one': [sys.executable, '-I', '-c', extension_host.BOOTSTRAP, extension_host.package_root()],
         'two': [str(PROGRAM), 'extension-host-program']}
TIME = 10


def frame(data, size=None):
    data = data if isinstance(data, bytes) else data.encode()
    return struct.pack('<I', len(data) if size is None else size) + data


class Stream:
    """The bytes that come out at one end, one message at a time."""

    def __init__(self, handle, order):
        self.handle, self.order = handle, order

    def exactly(self, size):
        data, end = b'', time.monotonic() + TIME
        while len(data) < size:
            if not select.select([self.handle], [], [], max(0, end - time.monotonic()))[0]:
                return data + b' (nothing more)'
            try:
                piece = os.read(self.handle, size - len(data))
            except ConnectionError:
                piece = b''
            if not piece:
                return data + b' (end)'
            data += piece
        return data

    def message(self):
        head = self.exactly(4)
        if len(head) != 4:
            return head.decode('latin1')
        return (head + self.exactly(struct.unpack(self.order + 'I', head)[0])).decode('latin1')


def session(name, folder, case):
    """What the browser and the broker received, in the order of the steps, and the status of the host."""
    folder = folder / name
    folder.mkdir(mode=0o700)
    endpoint, log = folder / 'broker.sock', []
    listener = socket.socket(socket.AF_UNIX)
    if case['listens']:
        listener.bind(str(endpoint))
        endpoint.chmod(0o600)
        listener.listen()
        listener.settimeout(TIME)
    kept = {'HOME': str(folder), 'PATH': '/usr/bin:/bin', 'XDG_RUNTIME_DIR': str(folder)}
    words = [word.replace('SOCKET', str(endpoint)) for word in case['words']]
    host = subprocess.Popen([*HOSTS[name], *words], env=kept, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    browser, broker, connection = Stream(host.stdout.fileno(), '<'), None, None
    try:
        for step, value in case['steps']:
            if step == 'browser':
                # A host that refused the session can be gone already.
                with contextlib.suppress(BrokenPipeError):
                    host.stdin.write(value)
                    host.stdin.flush()
            elif step == 'end':
                with contextlib.suppress(BrokenPipeError):
                    host.stdin.close()
            elif step == 'accept':
                connection = listener.accept()[0]
                broker = Stream(connection.fileno(), '>')
            elif step == 'broker':
                try:
                    connection.sendall(value)
                except ConnectionError:
                    log.append('no connection')
            elif step == 'close':
                connection.close()
            else:
                log.append([step, (browser if step == 'read browser' else broker).message()])
        log.append(['status', host.wait(TIME)])
        log.append(['rest', browser.message()])
    except (OSError, subprocess.TimeoutExpired) as error:
        log.append(type(error).__name__)
    finally:
        host.kill()
        host.wait()
        for handle in (listener, connection, host.stdout, host.stdin):
            try:
                handle and handle.close()
            except OSError:
                pass
    return log


VALUES = [None, True, False, 0, 1, -1, 1.5, 1e300, 2 ** 63, 2 ** 53 + 1, '', 'text', 'é\u2028\U0001f600"\\\n\x7f', [], {}, [1, [2, {'a': None}]], {'b': {'a': 1}}]


def key(chance):
    return base64.urlsafe_b64encode(b'\x04' + chance.randbytes(64)).decode().rstrip('=')


def message(chance, kind):
    value = {'type': kind, 'id': chance.choice(['r1', 7, 'é']), **{chance.choice(['result', 'op', 'payload', 'ä', 'x y']): chance.choice(VALUES)
                                                                    for _ in range(chance.randrange(4))}}
    if chance.random() < .1:
        value['payload'] = 'x' * chance.choice([1000, 70_000, MAX_MESSAGE - 200])
    return value


def encoded(chance, value, twice=True):
    """The same value as another program may write it."""
    pick = chance.random()
    text = json.dumps(value, ensure_ascii=pick < .5, separators=(',', ':') if pick < .7 else (', ', ' : '))
    return text if pick < .95 or not twice or not text.endswith('}') else text[:-1] + ',"type":"reply"}'


def random_case(chance):
    browser = chance.choice(extension_route.BROWSERS)
    is_firefox = browser == 'firefox'
    caller = ['/path/of/manifest.json', extension_route.FIREFOX_EXTENSION_ID] if is_firefox else [extension_route.EXTENSION_ORIGIN]
    words = ['--browser', browser, '--socket', 'SOCKET', *caller]
    if chance.random() < .1:
        words = chance.choice([
            words[:-1], [*words, '--parent-window=0'], ['--parent-window=0', *words], ['--browser=' + browser, *words[2:]], ['--socket=SOCKET', *words[:2], *caller],
            [*words[:4], 'chrome-extension://other/'], words[2:], [*words[:1], 'safari', *words[2:]], [*words, 'more'], [*words[:4], *reversed(caller)],
            ['--browser', 'firefox', *words[2:]], [*words[:4], '', '']])
    steps, note = [], 'session'
    read, tell = (lambda who: steps.append((f'read {who}', None))), (lambda who, data: steps.append((who, data)))
    if chance.random() < .15:
        request = {'type': 'hardware-key', 'id': 5, 'challenge': 'ab' * 32}
        if chance.random() < .7:
            request.update(chance.choice([{'id': -1}, {'id': 2 ** 31}, {'id': '5'}, {'id': True}, {'id': 5.0}, {'challenge': ''}, {'challenge': 'AB'}, {'challenge': 'abc'},
                                          {'challenge': 'ab' * 64}, {'challenge': 'ab' * 65}, {'challenge': 'zz'}, {'challenge': 5}, {'other': 1}]))
        tell('browser', frame(encoded(chance, request)))
        read('browser')
        return {'words': words, 'listens': chance.random() < .5, 'steps': steps, 'note': 'hardware key'}
    hello = {'type': 'hello', 'protocol': 1, 'public_key': key(chance)}
    if chance.random() < .7:
        hello['version'] = chance.choice(['0.26.0.1', '0.20.0', '1.2.3.65535'])
    if chance.random() < .2:
        hello['stale'] = True
    if chance.random() < .3:
        note = 'odd hello'
        hello.update(chance.choice([
            {'stale': False}, {'stale': 1}, {'protocol': True}, {'protocol': 1.0}, {'protocol': 2}, {'type': 'reply'}, {'type': None}, {'extra': 1}, {'public_key': 'x'},
            {'public_key': hello['public_key'] + '='}, {'public_key': hello['public_key'] + '\n'}, {'public_key': None}, {'version': ''}, {'version': '1.2.3.65536'},
            {'version': None}, {'version': '01.2.3'}, {'version': '1.2.3\n'}, {'version': '1.2.3.4.5'}, {'version': 'é'}, {'public_key': 'A' * 87}]))
    text, pick = encoded(chance, hello, twice=note != 'session'), chance.random()
    if pick < .1:
        note = 'odd frame'
        data = chance.choice([frame(''), frame('[]'), frame('5'), frame(b'\xff'), frame(text[:-1]), frame('', 2 ** 32 - 1), frame('', MAX_MESSAGE + 1), frame(text + ' '), frame('\ufeff' + text),
                              frame('{"a":NaN}'), frame(text + 'x'), frame('[' * 5000)])
        tell('browser', data)
    elif pick < .17:
        note = 'cut frame'
        tell('browser', frame(text)[:chance.choice([0, 1, 3, 4, 10, -1])])
        steps.append(('end', None))
    else:
        tell('browser', frame(text))
    listens = chance.random() < .93
    valid = note == 'session' and words[-1 if is_firefox else 4:][:1] == caller[-1:] and words[:4] == ['--browser', browser, '--socket', 'SOCKET']
    if not valid or not listens:
        # Some of these are sessions too. Without a next message they end.
        if ('end', None) not in steps:
            steps.append(('end', None))
        read('browser')
        return {'words': words, 'listens': listens, 'steps': steps, 'note': note if listens else 'no broker'}
    steps.append(('accept', None))
    read('broker')
    for _ in range(chance.randrange(6)):
        if chance.random() < .5:
            data = encoded(chance, message(chance, chance.choice(['attached', 'state', 'call', 'response', 'error'])))
            tell('broker', struct.pack('>I', len(data.encode())) + data.encode())
            read('browser')
        else:
            tell('browser', frame(encoded(chance, message(chance, chance.choice(['reply', 'request'])))))
            read('broker')
    end = chance.random()
    if end < .2:
        steps.append(('end', None))
    elif end < .4:
        steps.append(('close', None))
        read('browser')
        return {'words': words, 'listens': True, 'steps': steps, 'note': note}
    elif end < .7:
        tell('browser', chance.choice([frame('{}'), frame('{"type":"hello"}'), frame('{"type":["reply"]}'), frame('[]'), frame('x'), frame('', MAX_MESSAGE + 1), frame('', 0), frame(b'{"type":"reply","x":"\xff"}')]))
        note = 'bad message of the browser'
    else:
        data = chance.choice([b'{}', b'{"type":"hello"}', b'[]', b'x', b'', b'{"type":"state","x":"\xff"}', b'{"type":null}'])
        tell('broker', struct.pack('>I', len(data)) + data)
        note = 'bad message of the broker'
    read('browser')
    read('broker')
    return {'words': words, 'listens': True, 'steps': steps, 'note': note}


def compare(number, chance, folder):
    case = random_case(chance)
    scratch = folder / str(number)
    scratch.mkdir(mode=0o700)
    one, two = (session(name, scratch, case) for name in HOSTS)
    ends = f'status {one[-2][1]}' if isinstance(one[-1], list) and one[-2][0] == 'status' else str(one[-1])
    return case, one, two, f'{case["note"]}, {ends}'


def take_over(folder):
    """An update to this implementation finds the launchers of the other one, and replaces or removes them."""
    home = folder / 'home'
    home.mkdir(mode=0o700)
    environment = {'HOME': str(home), 'PATH': '/usr/bin:/bin'}
    source = Path(extension_host.__file__).parent.parent

    def run(words, status=0):
        result = subprocess.run(words, env=environment, capture_output=True, text=True, cwd=folder)
        assert result.returncode == status, (words, result)
        return json.loads(result.stdout)

    other = [sys.executable, '-c', f'import sys; sys.path.insert(0, {str(source)!r}); from akdbx.cli import main; sys.exit(main())']
    checks = 0
    for socket_words in ([], ['--socket', f"{home}/it's a socket"]):
        for browser in extension_route.BROWSERS:
            package = ['--firefox-package', 'native'] if browser == 'firefox' else []
            first = run([*other, *socket_words, 'extension', 'install', '--browser', browser, *package])
            launcher, manifest = Path(first['launcher']), Path(first['manifest'])
            before = manifest.read_bytes()
            assert run([PROGRAM, 'extension', 'info'])['browsers'][browser]['launcher_state'] == 'stale'
            refreshed = run([PROGRAM, 'extension', 'refresh'])['refreshed']
            assert refreshed == [{'browser': browser, 'launcher': str(launcher)}], refreshed
            text = launcher.read_text()
            assert str(PROGRAM) in text and 'python' not in text and ('socket' in text) == bool(socket_words), text
            assert manifest.read_bytes() == before
            assert run([PROGRAM, 'extension', 'info'])['browsers'][browser]['launcher_state'] == 'current'
            assert run([*other, 'extension', 'info'])['browsers'][browser]['launcher_state'] == 'foreign'
            launcher.unlink()
            run([*other, *socket_words, 'extension', 'install', '--browser', browser, *package])
            run([PROGRAM, *socket_words, 'extension', 'install', '--browser', browser, *package])
            assert launcher.read_text() == text and manifest.read_bytes() == before
            launcher.unlink()
            run([*other, *socket_words, 'extension', 'install', '--browser', browser, *package])
            assert run([PROGRAM, 'extension', 'uninstall', '--browser', browser])['removed'] == ['manifest', 'launcher']
            assert not launcher.exists() and not manifest.exists()
            checks += 1
    return checks


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--count', type=int, default=400)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--jobs', type=int, default=8)
    options = parser.parse_args()
    chance, seen, failures, steps = random.Random(options.seed), collections.Counter(), 0, 0
    with tempfile.TemporaryDirectory() as folder, concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        folder = Path(folder).resolve()
        takes = pool.submit(take_over, folder)
        jobs = [pool.submit(compare, number, random.Random(chance.getrandbits(64)), folder) for number in range(options.count)]
        for job in jobs:
            case, one, two, note = job.result()
            seen[note] += 1
            steps += len(one)
            if one != two:
                failures += 1
                if failures <= 5:
                    print('DIFFERENT', note, str(case)[:900], f'\n  {str(one)[-900:]}\n  {str(two)[-900:]}')
        print(f'{takes.result()} installations of the other implementation were taken over')
    for note, times in sorted(seen.items()):
        print(f'{times:5} {note}')
    print(f'{options.count} sessions with {steps} answers, {failures} differences')
    return failures != 0


if __name__ == '__main__':
    sys.exit(main())

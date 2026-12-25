#!/usr/bin/env python3
"""Measure how long the operations of two akdbx programs take, for example this one and the Python release.

    REGULAR_VENV/bin/python tools/speed.py --regular REGULAR_VENV/bin/akdbx --new target/release/akdbx \
        --part commands [--shard 1/3] --output results/commands-1.json
    python tools/speed.py --report results

Run it with the Python of an environment that has the Python release: the scripted broker and the synthetic vaults
come from there. Each repeat measures both programs, one directly after the other, and the first one changes each
time. Another load on the computer then hits both. Every vault, home folder, socket and browser profile is synthetic
and temporary.

Parts: commands (each command with a broker that answers at once), local (commands without a broker), broker (requests
to a real broker, `--entries N`), unlock (vaults with several key derivations, with the master password and with a
simulated security key; no other program saves the vault between two touches), browser and extension (fills in a real
Chromium browser), resources (start, memory, idle load).
"""
import argparse
import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests/e2e')]
SIDES = ('regular', 'new')
PASSWORD = 'synthetic master password'
SETUP_TOKEN = re.compile('data-token="([^"]+)"')
CHALLENGE = re.compile('data-challenge="([^"]+)"')
GROUPED = {'approver', 'codename', 'relay', 'fill-session', 'android', 'ssh', 'processors', 'site-access', 'extension'}


class Results:
    """The times of each operation in milliseconds, and what could not be measured."""

    def __init__(self, part):
        self.part, self.times, self.values, self.skipped = part, {}, {}, {}

    def add(self, name, side, seconds):
        self.times.setdefault(name, {one: [] for one in SIDES})[side].append(seconds * 1000)

    def value(self, name, side, number, unit):
        self.values.setdefault(name, {'unit': unit})[side] = number

    def save(self, path):
        text = json.dumps({'part': self.part, 'times': self.times, 'values': self.values, 'skipped': self.skipped,
                           'load': os.getloadavg() if hasattr(os, 'getloadavg') else None})
        Path(path).write_text(text)


def turns(count):
    """The order of the two programs in each repeat."""
    for index in range(count):
        yield index, SIDES if index % 2 == 0 else SIDES[::-1]


def timed(call, /, *arguments, **options):
    start = time.perf_counter()
    answer = call(*arguments, **options)
    return time.perf_counter() - start, answer


def run(program, words, environment, data=b''):
    """The time from the start of the process to its end, its status and its output."""
    with tempfile.TemporaryFile() as given, tempfile.TemporaryFile() as out:
        given.write(data)
        given.seek(0)
        start = time.perf_counter()
        status = subprocess.Popen([program, *map(str, words)], stdin=given, stdout=out, stderr=subprocess.STDOUT,
                                  env=environment).wait()
        seconds = time.perf_counter() - start
        out.seek(0)
        return seconds, status, out.read().decode(errors='replace')


def environment(home):
    """The variables of a session with every folder of the user in one temporary home folder."""
    found = {'HOME': str(home), 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'COLUMNS': '100', 'PYTHONIOENCODING': 'utf-8',
             'XDG_RUNTIME_DIR': str(home / 'run'), 'TMPDIR': str(home / 'tmp'), 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    for name in ('run', 'tmp'):
        (home / name).mkdir(mode=0o700, exist_ok=True, parents=True)
    return found


def make_homes(folder):
    homes = {side: folder / side for side in SIDES}
    for home in homes.values():
        home.mkdir(mode=0o700)
    return homes


# ----- commands -----

def command_name(words):
    return ' '.join(words[:2] if words[0] in GROUPED else words[:1])


def measure_commands(options, results, folder):
    from cli_run_interop import CAPABILITIES, CASES, ORIGIN, Broker
    home = folder / 'home'
    home.mkdir(mode=0o700)
    variables = environment(home)
    broker = Broker(folder)
    for name, text in {'webhook': 'https://hooks.test/abc\n', 'secret': 'from-a-file\n'}.items():
        (folder / name).write_text(text)
        (folder / name).chmod(0o600)
    places = {'WEBHOOK': str(folder / 'webhook'), 'SECRET': str(folder / 'secret'), 'LINK': str(folder / 'secret')}
    names = {}
    for case in CASES:
        names.setdefault(command_name(case[0]), []).append(case)
    shard, shards = map(int, options.shard.split('/'))
    broker.capabilities = {**CAPABILITIES, 'unlock_origin': ORIGIN}
    for name in list(names)[shard - 1::shards]:
        for words, answer, *data in names[name]:
            broker.answer = json.loads(json.dumps(answer).replace('ORIGIN', ORIGIN)) if not callable(answer) else answer
            line = ['--broker-uid', os.getuid(), '--socket', broker.path, '--unlock-origin', ORIGIN,
                    *[places.get(word, word) for word in words]]

            def once(side):
                broker.start()
                return run(getattr(options, side), line, variables, data[0] if data else b'')
            tries = {side: once(side) for side in SIDES}
            if all(done[1] == 0 for done in tries.values()):
                break
        else:
            results.skipped[name] = 'no scripted case succeeds: ' + str({side: done[2][-160:] for side, done in tries.items()})
            continue
        for _, order in turns(options.repeats or 9):
            for side in order:
                seconds, status, output = once(side)
                assert status == 0, (side, line, output)
                results.add(name, side, seconds)


# ----- commands without a broker -----

def browser_profile(place):
    import cli_local_interop
    cli_local_interop.make_profile(place)


def measure_local(options, results, folder):
    from akdbx import site_access_server
    from cli_local_interop import serve
    homes = make_homes(folder)
    variables = {}
    for side, home in homes.items():
        url = serve(site_access_server.make_server(str(folder / f'{side}.sqlite3'), ('127.0.0.1', 0)))
        variables[side] = {**environment(home), 'AKDBX_SITE_ACCESS_URL': url, 'GIT_CONFIG_GLOBAL': str(home / 'gitconfig')}
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-keyout', str(home / 'key.pem'), '-out',
                        str(home / 'certificate.pem')], check=True, capture_output=True)
        (home / 'key.pem').chmod(0o600)
        shutil.copyfile(ROOT / 'tests/e2e/vault.kdbx', home / 'vault.kdbx')
        (home / 'vault.kdbx').chmod(0o600)

    def remove(*names):
        def action(home):
            for name in names:
                shutil.rmtree(home / name, ignore_errors=True)
                with contextlib.suppress(OSError):
                    (home / name).unlink()
        return action
    steps = [
        ('--version', ['--version'], None), ('--help', ['--help'], None), ('fill --help', ['fill', '--help'], None),
        ('extension info', ['extension', 'info'], None),
        ('extension build', ['extension', 'build', '--output', 'HOME/extension'], remove('extension')),
        ('extension pack', ['extension', 'pack', '--output', 'HOME/extension.zip'], remove('extension.zip')),
        ('extension install', ['extension', 'install', '--browser', 'chrome', '--manifest-dir', 'HOME/hosts'], None),
        ('extension refresh', ['extension', 'refresh'], None),
        ('extension uninstall', ['extension', 'uninstall', '--browser', 'chrome', '--manifest-dir', 'HOME/hosts'], None),
        ('setup --dry-run', ['setup', '--yes', '--dry-run', '--json', '--vault', 'HOME/vault.kdbx', '--tls-cert',
                             'HOME/certificate.pem', '--tls-key', 'HOME/key.pem', '--access', 'local'], None),
        ('site-access template', ['site-access', 'template'], None),
        ('site-access schema', ['site-access', 'schema'], None),
        ('site-access contribute', ['site-access', 'contribute', 'always'], None),
        ('site-access key', ['site-access', 'key'], None),
        ('site-access default-setup', ['site-access', 'default-setup'], None),
        ('site-access lookup', ['site-access', 'lookup', 'example.com', '--action', 'sign_in'], None),
        ('site-access reset', ['site-access', 'reset', '--profile', 'HOME/chrome', '--force-unlocked', 'npmjs.com'], browser_profile),
    ]
    refused = set()
    for index, order in turns((options.repeats or 9) + 1):
        for name, words, prepare in steps:
            if name in refused:
                continue
            for side in order:
                home = homes[side]
                if prepare:
                    prepare(home)
                seconds, status, output = run(getattr(options, side), [word.replace('HOME', str(home)) for word in words],
                                              variables[side])
                if status != 0:
                    results.skipped[name] = f'{side}: status {status}: {output[-300:]}'
                    refused.add(name)
                elif index:  # The first round fills the caches of the computer.
                    results.add(name, side, seconds)
    for name in refused:
        results.times.pop(name, None)


# ----- a real broker -----

def make_vault(path, entries, kdf):
    """A vault of this many logins, with one card and one identity."""
    from kdbx_interop import KDFS
    from pykeepass import PyKeePass
    from construct import Container
    vault = PyKeePass(str(ROOT / 'tests/e2e/vault.kdbx'), password=PASSWORD)
    parameters = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    kind, *numbers = kdf
    parameters['$UUID'].value = KDFS[kind]
    if kind == 'aes':
        for name in ('I', 'M', 'P', 'V'):
            parameters.pop(name, None)
        parameters['R'] = Container(type=0x05, key='R', value=numbers[0], next_byte=0x42)
    else:
        parameters['I'].value, parameters['M'].value, parameters['P'].value = numbers[0], numbers[1] << 20, numbers[2]
    items = list(parameters.values())
    for item in items:
        item.next_byte = 0x42
    items[-1].next_byte = 0
    groups = [vault.add_group(vault.root_group, f'Group {number}') for number in range(10)]
    for number in range(entries):
        entry = vault.add_entry(groups[number % 10], f'Site {number}', f'user{number}@example.test', f'synthetic {number}',
                                url=f'https://site{number}.example.test/login', notes='A note of usual length. ' * 3)
        if number % 5 == 0:
            entry.save_history()
    card = vault.add_entry(groups[0], 'Visa', '', '')
    card.set_custom_property('akdbx.card', 'v1')
    for key, value in {'name': 'Synthetic Holder', 'number': '4111111111111111', 'month': '09', 'year': '2099', 'csc': '123'}.items():
        card.set_custom_property('akdbx.card.' + key, value, protect=True)
    person = vault.add_entry(groups[0], 'Shipping', '', '')
    person.set_custom_property('akdbx.identity', 'v1')
    for key, value in {'given-name': 'Alex', 'address-line1': '1 Example Street', 'email': 'alex@example.test'}.items():
        person.set_custom_property('akdbx.identity.' + key, value, protect=True)
    # A deletion needs the recycle bin that this makes.
    vault.trash_entry(vault.add_entry(vault.root_group, 'Old', 'old', 'synthetic'))
    vault.save(str(path))
    path.chmod(0o600)


def b64u(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')


class SecurityKey:
    """A simulated security key with one credential for `localhost`."""

    def __init__(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.credential, self.prf, self.count = os.urandom(32), os.urandom(32), 0
        self.public = self.private.public_key().public_bytes(serialization.Encoding.DER,
                                                             serialization.PublicFormat.SubjectPublicKeyInfo)

    def answer(self, challenge, origin):
        """The form fields that the page sends after a touch."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        self.count += 1
        client = json.dumps({'type': 'webauthn.get', 'challenge': challenge, 'origin': origin, 'crossOrigin': False}).encode()
        auth = hashlib.sha256(b'localhost').digest() + bytes([5]) + struct.pack('>I', self.count)
        signature = self.private.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {'quick_credential': b64u(self.credential), 'quick_prf': b64u(self.prf), 'quick_client': b64u(client),
                'quick_auth': b64u(auth), 'quick_signature': b64u(signature)}


class Broker:
    """A running broker of one program with its own copy of a vault."""

    def __init__(self, program, folder, vault, *words):
        self.program, self.folder, self.words = program, folder, words
        folder.mkdir(mode=0o700)
        self.variables = environment(folder)
        self.vault = folder / 'vault.kdbx'
        shutil.copyfile(vault, self.vault)
        self.vault.chmod(0o600)
        self.certificate, self.key = folder / 'certificate.pem', folder / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-keyout', str(self.key), '-out',
                        str(self.certificate)], check=True, capture_output=True)
        self.key.chmod(0o600)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            self.origin = f'https://localhost:{probe.getsockname()[1]}'
        self.socket, self.last_save = folder / 'run/broker.sock', 0
        self.context = ssl.create_default_context(cafile=self.certificate)
        self.start()

    def start(self):
        """Start the program; the time until it answers a request."""
        self.log = open(self.folder / 'broker.log', 'ab')
        start = time.perf_counter()
        self.process = subprocess.Popen(
            [self.program, '--socket', self.socket, '--broker-uid', str(os.getuid()), '--unlock-origin', self.origin, 'serve',
             self.vault, '--tls-cert', self.certificate, '--tls-key', self.key, *self.words],
            env=self.variables, stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log)
        try:
            while True:
                try:
                    self.ask(action='ping')
                    self.started = time.perf_counter() - start
                    return self.started
                except (OSError, struct.error):
                    if self.process.poll() is not None or time.perf_counter() - start > 60:
                        raise SystemExit('the broker does not start: ' + (self.folder / 'broker.log').read_text()) from None
                    time.sleep(0.001)
        except BaseException:
            self.process.kill()
            self.process.wait()
            self.log.close()
            raise

    def stop(self):
        if self.log.closed:  # It has ended.
            return 0.0
        # A wait with a time limit looks only now and then, so another thread keeps the limit.
        limit = threading.Timer(30, self.process.kill)
        limit.start()
        start = time.perf_counter()
        self.process.terminate()
        self.process.wait()
        seconds = time.perf_counter() - start
        limit.cancel()
        self.log.close()
        if self.process.returncode == -signal.SIGKILL:
            raise SystemExit('the broker did not stop')
        return seconds

    def ask(self, **request):
        """One request and its answer."""
        data = json.dumps(request).encode()
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(120)
            connection.connect(str(self.socket))
            connection.sendall(struct.pack('!I', len(data)) + data)
            with connection.makefile('rb') as stream:
                size, = struct.unpack('!I', stream.read(4))
                return json.loads(stream.read(size))

    def good(self, **request):
        answer = self.ask(**request)
        assert answer.get('ok'), (self.program, request, answer)
        return answer

    def open(self, url, values=None):
        """A private page, or the answer to its form."""
        data = None if values is None else urlencode(values).encode()
        headers = {'Origin': self.origin, 'Sec-Fetch-Site': 'same-origin'} if data else {}
        request = urllib.request.Request(url, data, headers)
        with urllib.request.urlopen(request, timeout=120, context=self.context) as answer:
            return answer.read().decode()

    def unlock(self):
        """Send the master password; the time until the page says that the vault is open."""
        url = self.good(action='ping')['unlock_url']
        self.open(url)
        seconds, _ = timed(self.open, url, {'password': PASSWORD})
        assert not self.good(action='ping')['locked'], 'the vault is still locked'
        return seconds

    def set_up(self, key):
        """Unlock with the master password and set a security key up on the page that follows."""
        url = self.good(action='ping')['unlock_url']
        self.open(url)
        token = SETUP_TOKEN.search(self.open(url, {'password': PASSWORD}))[1]
        page = self.open(f'{self.origin}/quick-unlock?token={token}', {
            'action': 'setup', 'token': token, 'credential': b64u(key.credential), 'prf': b64u(key.prf),
            'public_key': b64u(key.public), 'alg': '-7'})
        assert 'Security key set up' in page, page

    def touch(self, key):
        """Unlock with the security key; the time until the page says that the vault is open."""
        url = self.good(action='ping')['unlock_url']
        challenge = CHALLENGE.search(self.open(url))[1]
        values = key.answer(challenge, self.origin)
        seconds, _ = timed(self.open, url, values)
        assert not self.good(action='ping')['locked'], 'the vault is still locked'
        return seconds

    def memory(self, name):
        """`VmRSS` with the pages of files, which processes share and the system can drop; `RssAnon` without them."""
        text = Path(f'/proc/{self.process.pid}/status').read_text()
        return int(re.search(rf'{name}:\s+(\d+)', text)[1]) / 1024

    def load(self):
        """The processor time of the broker so far, in seconds."""
        # The clock of another process, as `clock_getcpuclockid` names it. It counts the threads that ended too.
        return time.clock_gettime(~self.process.pid << 3 | 2)


def token(url):
    return urlsplit(url).query.partition('=')[2]


@contextlib.contextmanager
def running(options, start):
    """A broker for each side. All that started are stopped, also when another one does not start or stop."""
    with contextlib.ExitStack() as last:
        brokers = {}
        for side in SIDES:
            brokers[side] = start(getattr(options, side), side)
            last.callback(brokers[side].stop)
        yield brokers


def measure_broker(options, results, folder):
    """Requests to an open broker. A save writes the vault file and proves the written file."""
    make_vault(folder / 'vault.kdbx', options.entries, ('argon2d', 10, 64, 2))
    label = f' ({options.entries} entries)'
    with running(options, lambda program, side: Broker(program, folder / side, folder / 'vault.kdbx', '--ssh-agent')) as brokers:
        for broker in brokers.values():
            broker.unlock()
        middle = f'Site {options.entries // 2}'

        def entry(broker, query=middle):
            return broker.good(action='search', query=query)['entries'][0]

        def request(name, fast=True, **words):
            """A request that changes nothing."""
            for _, order in turns((options.repeats or 9) * (20 if fast else 1)):
                for side in order:
                    seconds, answer = timed(brokers[side].ask, **words)
                    if not answer.get('ok'):
                        results.skipped[name] = f'{side}: {answer}'
                        results.times.pop(name + label, None)
                        return
                    results.add(name + label, side, seconds)
        request('status', action='ping')
        request('search: one login', action='search', query=middle)
        request('search: many logins', action='search', query='user')
        request('search: nothing found', action='search', query='absent')
        request('search cards', action='search-cards', query='Visa', card_protocol=1)
        request('search identities', action='search-identities', query='Shipping', identity_protocol=1)
        request('list SSH keys', action='ssh-list')
        request('list card processors', action='processor-list')

        def each(name, prepare, repeats=None, save=False):
            """Time the call that `prepare` returns for a broker."""
            for index, order in turns(repeats or options.repeats or 9):
                for side in order:
                    broker = brokers[side]
                    call = prepare(broker, index)
                    if save:  # Two saves in one second would wait for the next second.
                        time.sleep(max(0, broker.last_save + 1.1 - time.time()))
                    seconds, answer = timed(call)
                    if save:
                        broker.last_save = time.time()
                    if isinstance(answer, dict) and not answer.get('ok'):
                        results.skipped[name] = f'{side}: {answer}'
                        results.times.pop(name + label, None)
                        return
                    results.add(name + label, side, seconds)

        def asks(**words):
            return lambda broker, index: lambda: broker.ask(**words)
        # A broker opens at most 64 save pages in a few minutes.
        each('open a save page', asks(action='create-entry'), 15)
        each('generate a password for a new login', asks(action='generate-entry', metadata={
            'title': 'New', 'username': 'x', 'url': 'https://new.example.test', 'group': ''}), 15)
        each('show a private page (HTTPS)', lambda broker, index: (
            lambda url: lambda: broker.open(url))(broker.good(action='create-entry')['private_url']), 15)

        saves = options.repeats or 7
        def handled(**words):
            return lambda broker, index: (lambda handle: lambda: broker.ask(handle=handle, **{
                key: value(index) if callable(value) else value for key, value in words.items()}))(entry(broker)['handle'])
        each('save: secret from the command line', lambda broker, index: lambda: broker.ask(
            action='save-secret', secret_save_protocol=1, secret='synthetic', metadata={
                'title': f'Saved {index}', 'username': f'x{index}', 'url': 'https://saved.example.test', 'group': ''}), saves, True)
        each('save: edit an entry', handled(action='edit-entry', entry_edit_protocol=1,
                                            changes=lambda index: {'username': f'changed{index}'}), saves, True)
        each('save: add an address', handled(action='add-url', additional_urls_protocol=1,
                                             url=lambda index: f'https://more{index}.example.test'), saves, True)
        each('save: move an entry', handled(action='move-entry', entry_organize_protocol=1,
                                            to_group=lambda index: f'Group {1 + index % 2}'), saves, True)
        each('save: new group', lambda broker, index: lambda: broker.ask(
            action='create-group', group_create_protocol=1, parent='', name=f'Fresh {index}'), saves, True)
        each('save: sign-in with another account', lambda broker, index: lambda: broker.ask(
            action='create-sso-entry', auth_method='google', metadata={
                'title': f'Other {index}', 'username': f'x{index}', 'url': 'https://sso.example.test', 'group': ''}), saves, True)
        each('save: new SSH key', lambda broker, index: lambda: broker.ask(
            action='ssh-generate', ssh_key_protocol=1, key_type='ed25519', title=f'Key {index}', group=''), saves, True)
        each('save: delete an entry', lambda broker, index: (lambda handle: lambda: broker.ask(
            action='delete-entry', entry_organize_protocol=1, handle=handle))(entry(broker, f'Saved {index}')['handle']), saves, True)

        def page(broker, index):
            url = broker.good(action='create-entry')['private_url']
            text = broker.open(url)
            hidden = dict(re.findall(r'<input type="?hidden"? name="?(\w+)"? value="([^"]*)"', text))
            return lambda: broker.open(url, {**hidden, 'title': f'Page {index}', 'username': f'x{index}', 'password': 'synthetic',
                                             'url': 'https://page.example.test', 'group': ''}) and {'ok': True}
        each('save: login from the private page', page, saves, True)
        for side, broker in brokers.items():
            if not broker.good(action='search', query=f'Page {saves - 1}')['entries']:
                results.skipped['save: login from the private page'] = f'{side}: not saved'
                results.times.pop('save: login from the private page' + label, None)
        measure_agent(options, results, brokers, label)
        measure_merge(options, results, brokers, folder, label, each)
        each('lock', asks(action='lock'), 1)
        for _, order in turns(saves):
            for side in order:
                time.sleep(0.3)  # The work after an unlock has ended.
                if not brokers[side].good(action='ping')['locked']:
                    results.add('lock' + label, side, timed(brokers[side].good, action='lock')[0])
                results.add('unlock' + label, side, brokers[side].unlock())


def measure_agent(options, results, brokers, label):
    """The SSH agent signs with a key that the broker made."""
    def text(data):
        return struct.pack('>I', len(data)) + data

    def talk(path, message):
        with socket.socket(socket.AF_UNIX) as connection:
            connection.connect(path)
            connection.sendall(text(message))
            with connection.makefile('rb') as stream:
                return stream.read(struct.unpack('>I', stream.read(4))[0])
    paths, blobs = {}, {}
    for side, broker in brokers.items():
        [paths[side]] = [str(path) for path in (broker.folder / 'run').iterdir() if 'ssh' in path.name and path.is_socket()]
        found = talk(paths[side], b'\x0b')
        size, = struct.unpack('>I', found[5:9])
        blobs[side] = found[9:9 + size]
    for name, message, kind in (('SSH agent: list keys', lambda side: b'\x0b', 12),
                                ('SSH agent: sign', lambda side: b'\x0d' + text(blobs[side]) + text(b'x' * 200) + bytes(4), 14)):
        for _, order in turns(100):
            for side in order:
                seconds, answer = timed(talk, paths[side], message(side))
                assert answer[0] == kind, (side, name, answer[:1])
                results.add(name + label, side, seconds)


def measure_merge(options, results, brokers, folder, label, each):
    """Bring the changes of another copy of the vault into this one."""
    from pykeepass import PyKeePass
    sources = {}
    for side, broker in brokers.items():
        sources[side] = []
        vault = PyKeePass(str(broker.vault), password=PASSWORD)
        for index in range(3):
            vault.add_entry(vault.root_group, f'Merged {index}', f'x{index}', 'synthetic', url='https://merged.example.test')
            sources[side].append(broker.folder / f'other-{index}.kdbx')
            vault.save(str(sources[side][-1]))
            sources[side][-1].chmod(0o600)

    def merge(program):
        return lambda broker, index: lambda: dict(zip(('ok', 'error'), (lambda done: (done[1] == 0, done[2]))(run(
            broker.program, ['--socket', broker.socket, '--broker-uid', os.getuid(), '--unlock-origin', broker.origin, program,
                             sources['new' if broker is brokers['new'] else 'regular'][index]], broker.variables))))
    each('merge another copy (command)', merge('merge'), 3, True)


# ----- unlock -----

KDF_KINDS = {'Argon2d 64 MiB, 10 passes, 2 lanes': ('argon2d', 10, 64, 2), 'Argon2id 64 MiB, 10 passes, 2 lanes': ('argon2id', 10, 64, 2),
             'Argon2d 1 GiB, 1 pass, 4 lanes': ('argon2d', 1, 1024, 4), 'AES, 6 million rounds': ('aes', 6_000_000)}


def measure_unlock(options, results, folder):
    for number, (name, kdf) in enumerate(KDF_KINDS.items()):
        make_vault(folder / f'{number}.kdbx', 20, kdf)
        with running(options, lambda program, side: Broker(program, folder / f'{side}-{number}', folder / f'{number}.kdbx')) as brokers:
            for _, order in turns(options.repeats or 7):
                for side in order:
                    results.add(f'unlock: {name}', side, brokers[side].unlock())
                    brokers[side].good(action='lock')
            keys = {side: SecurityKey() for side in brokers}
            for side, broker in brokers.items():
                broker.set_up(keys[side])
                broker.good(action='lock')
            for _, order in turns(options.repeats or 7):
                for side in order:
                    results.add(f'unlock with a security key: {name}', side, brokers[side].touch(keys[side]))
                    brokers[side].good(action='lock')


# ----- start, memory and idle load -----

def installed_size(program):
    program = Path(program).resolve()
    folder = Path(sys.prefix) if program.is_relative_to(Path(sys.prefix).resolve()) else None
    if folder is None:
        return program.stat().st_size / 2 ** 20
    skip = {'pip'}  # It comes with every environment.
    packages = next(folder.glob('lib/python*/site-packages'))
    return sum(path.stat().st_size for path in packages.rglob('*') if path.is_file() and not path.is_symlink()
               and not path.relative_to(packages).parts[0].split('-')[0] in skip) / 2 ** 20


def measure_resources(options, results, folder):
    make_vault(folder / 'vault.kdbx', 1000, ('argon2d', 10, 64, 2))
    with running(options, lambda program, side: Broker(program, folder / side, folder / 'vault.kdbx')) as brokers:
        for index, order in turns(options.repeats or 9):
            for side in order:
                results.add('broker stops', side, brokers[side].stop())
                results.add('broker starts and answers', side, brokers[side].start())
        for side, broker in brokers.items():
            time.sleep(1)
            results.value('memory: broker, locked', side, broker.memory('VmRSS'), 'MB')
            results.value('memory without files: broker, locked', side, broker.memory('RssAnon'), 'MB')
            broker.unlock()
        for side, broker in brokers.items():
            for _ in range(20):
                broker.good(action='search', query='user')
            results.value('memory: broker, open vault with 1000 entries', side, broker.memory('VmRSS'), 'MB')
            results.value('memory without files: broker, open vault', side, broker.memory('RssAnon'), 'MB')
            results.value('memory: highest during the unlock', side, broker.memory('VmHWM'), 'MB')
        before = {side: broker.load() for side, broker in brokers.items()}
        time.sleep(20)
        for side, broker in brokers.items():
            results.value('processor time of an idle broker in 20 s', side, (broker.load() - before[side]) * 1000, 'ms')
    for side in SIDES:
        results.value('size of the installed files', side, installed_size(getattr(options, side)), 'MB')
        if Path('/usr/bin/time').exists():
            done = subprocess.run(['/usr/bin/time', '-f', '%M', getattr(options, side), '--version'], capture_output=True, text=True)
            results.value('memory: one command', side, int(done.stderr.split()[-1]) / 1024, 'MB')


# ----- a real browser -----

@contextlib.contextmanager
def labs(options, **words):
    """One lab for each program: a broker, a site and a headless browser."""
    from lab import Lab
    found = {}
    try:
        for side in SIDES:
            os.environ['AKDBX_PROGRAM'] = str(getattr(options, side))
            found[side] = Lab(**words)
            found[side].unlock()
        yield found
    finally:
        for lab in found.values():
            lab.close()


class Fills:
    """Timed commands of one lab."""

    def __init__(self, results, side, program, lab):
        self.results, self.side, self.program, self.lab, self.keep = results, side, program, lab, True

    def time(self, name, *words, **options):
        os.environ['AKDBX_PROGRAM'] = str(self.program)
        seconds, answer = timed(self.lab.akdbx, *words, **options)
        if self.keep:
            self.results.add(name, self.side, seconds)
        return answer

    def handle(self, text, command='search'):
        os.environ['AKDBX_PROGRAM'] = str(self.program)
        return self.lab.handle(text, command)

    def where(self, selector):
        page = self.lab.page
        return ['--page-id', page.target, '--frame-id', page.frame, '--selector', selector, '--top-url', page.run('location.href')]

    def pin(self, path, selector, *words, focus=None, name='pin a login field', command='pin-password-target'):
        from lab import SITE
        self.lab.page.open(SITE + path)
        self.lab.page.focus(focus or selector)
        return self.time(name, command, *self.where(selector), *words)['target']


def login_round(fills):
    """What an agent does for one sign-in, without the time of the page itself."""
    from lab import PASSWORD as secret
    from lab import USERNAME
    spent = []

    def step(name, *words):
        start = time.perf_counter()
        answer = fills.time(name, *words)
        spent.append(time.perf_counter() - start)
        return answer
    from lab import SITE
    page = fills.lab.page
    page.open(SITE + '/login')
    page.focus('#username')
    handle = step('search (browser running)', 'search', 'Example login')['entries'][0]['handle']
    step('list the frames of a page', 'list-password-frames', '--page-id', page.target, '--top-url', SITE + '/login')
    target = step('pin a login (two fields)', 'pin-password-target', *fills.where('#password'), '--mode', 'login',
                  '--username-selector', '#username')['target']
    step('fill a login (two fields)', 'fill', handle, '--mode', 'login', '--target', target)
    assert page.values() == {'username': USERNAME, 'password': secret}
    if fills.keep:
        fills.results.add('whole sign-in: search, list, pin and fill', fills.side, sum(spent))


def browser_round(fills, index):
    from lab import SITE
    page = fills.lab.page
    login_round(fills)
    target = fills.pin('/login', '#password')
    fills.time('fill a password', 'fill', fills.handle('Example login'), '--mode', 'password', '--target', target)
    page.focus('#password')
    fills.time('capture the shape of a page', 'capture-page-shape', *fills.where('#password'), '--frame-url', SITE + '/login',
               '--kind', 'identity', '--field', 'email')
    page.open(SITE + '/card')
    page.focus('#number')
    target = fills.time('pin a card field', 'pin-card-target', *fills.where('#number'), '--field', 'cc-number', '--frame-url',
                        SITE + '/card')['target']
    fills.time('fill a card field', 'fill-card', fills.handle('Synthetic card', 'search-cards'), '--field', 'cc-number',
               '--target', target)
    page.open(SITE + '/address')
    page.focus('#email')
    target = fills.time('pin an identity field', 'pin-identity-target', *fills.where('#email'), '--field', 'email', '--frame-url',
                        SITE + '/address')['target']
    fills.time('fill an identity field', 'fill-identity', fills.handle('Synthetic person', 'search-identities'), '--field',
               'email', '--target', target)
    while 30 - time.time() % 30 < 9:  # A code that ends soon is refused.
        time.sleep(0.5)
    target = fills.pin('/code', '#code', '--mode', 'totp', name='pin a code field')
    fills.time('fill a one-time code', 'fill-totp', fills.handle('Example login'), '--target-url', SITE + '/code', '--target', target)
    target = fills.pin('/secret', '#secret', '--mode', 'read', name='pin a shown secret')
    fills.time('capture a shown secret (saves)', 'capture-secret', '--target', target, '--field', 'client_secret', '--title',
               f'Shown {index}', '--username', f'service{index}', '--url', SITE + '/', '--group', 'Web', '--new')
    words = ['--title', f'Generated {index}', '--username', f'new{index}', '--url', SITE + '/', '--group', 'Web']
    answer = fills.time('generate a password (browser running)', 'generate-entry', *words)
    page.open(SITE + '/signup')
    for selector, kind in (('#new', 'password'), ('#again', 'confirmation')):
        page.focus(selector)
        target = fills.time('pin a new-password field', 'pin-password-target', *fills.where(selector))['target']
        fills.time('fill a generated password', 'fill-generated', answer['fill_handles'][kind], '--target-url', SITE + '/signup',
                   '--target', target)
    fills.time('keep the generated password (saves)', 'commit-password', '--site-accepted', answer['write_handle'])


def measure_browser(options, results, folder):
    from test_private_pages import CARD
    del folder
    with labs(options) as found:
        both = {}
        for side, lab in found.items():
            os.environ['AKDBX_PROGRAM'] = str(getattr(options, side))
            both[side] = Fills(results, side, getattr(options, side), lab)
            lab.private_page(lab.akdbx('create-card', '--title', 'Synthetic card', '--group', 'Cards'),
                             {**CARD, 'input[name=confirmed]': True})
            lab.private_page(lab.akdbx('create-identity', '--title', 'Synthetic person', '--group', 'People'), {
                '#given-name': 'Alex', '#email': 'alex@example.test', 'input[name=confirmed]': True})
        for index, order in turns((options.repeats or 9) + 1):
            for side in order:
                both[side].keep = index > 0
                browser_round(both[side], index)


def measure_extension(options, results, folder):
    """Fills through the browser extension, and the start of its native host."""
    from lab import PASSWORD as secret
    from lab import SITE
    from test_extension import Extension
    del folder
    with labs(options, extension=True) as found:
        both = {}
        for side, lab in found.items():
            os.environ['AKDBX_PROGRAM'] = str(getattr(options, side))

            class Paired(Extension):
                pass
            Paired.lab = lab
            Paired.worker = Paired.find_worker()
            Paired.pair()
            both[side] = Fills(results, side, getattr(options, side), lab)
        for index, order in turns((options.repeats or 15) + 1):
            for side in order:
                fills = both[side]
                fills.keep = index > 0
                page = fills.lab.page
                page.open(SITE + '/login')
                shown = fills.time('extension: list the frames of a page', 'list-password-frames', '--route', 'extension', '--top-url',
                                   SITE + '/login')
                page.focus('#password')
                target = fills.time('extension: pin a login field', 'pin-password-target', '--route', 'extension', '--page-id',
                                    shown['page_id'], '--frame-id', shown['main_frame_id'], '--top-url', SITE + '/login',
                                    '--selector', '#password')['target']
                fills.time('extension: fill a password', 'fill', fills.handle('Example login'), '--mode', 'password', '--target', target)
                assert page.values() == {'password': secret}


# ----- report -----

def report(folder):
    """One table of all result files in a folder."""
    print(f'{"operation":62} {"regular":>11} {"new":>11} {"faster":>8}   {"middle half of the repeats, regular | new":s}')
    for path in sorted(Path(folder).glob('*.json')):
        found = json.loads(path.read_text())
        print(f'--- {path.stem}, load {found["load"][0]:.1f}' if found['load'] else f'--- {path.stem}')
        for name, times in found['times'].items():
            middle = [statistics.median(times[side]) for side in SIDES]
            spread = [statistics.quantiles(times[side], n=4) if len(times[side]) > 2 else [min(times[side])] * 3 for side in SIDES]
            print(f'{name:62} {middle[0]:8.2f} ms {middle[1]:8.2f} ms {middle[0] / middle[1]:7.1f}x   '
                  + ' | '.join(f'{one[0]:.2f}-{one[2]:.2f}' for one in spread) + f'  n={len(times["new"])}')
        for name, value in found['values'].items():
            print(f'{name:62} {value["regular"]:8.1f} {value["unit"]} {value["new"]:8.1f} {value["unit"]}')
        for name, reason in found['skipped'].items():
            print(f'NOT MEASURED {name}: {reason[:300]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--regular', type=os.path.abspath)
    parser.add_argument('--new', type=os.path.abspath)
    parser.add_argument('--part', choices=['commands', 'local', 'broker', 'unlock', 'resources', 'browser', 'extension'])
    parser.add_argument('--shard', default='1/1', help='only every Nth command, for example 2/3')
    parser.add_argument('--entries', type=int, default=1000)
    parser.add_argument('--repeats', type=int)
    parser.add_argument('--output')
    parser.add_argument('--report', metavar='FOLDER')
    options = parser.parse_args()
    if options.report:
        return report(options.report)
    for name in list(os.environ):
        if name.startswith('AKDBX_') and 'TEST' not in name or name in ('AGENT_DESKTOP_SLOT', 'XDG_CONFIG_HOME', 'XDG_STATE_HOME'):
            del os.environ[name]
    results = Results(options.part)
    with tempfile.TemporaryDirectory(prefix='akdbx-speed-', dir=os.environ.get('XDG_RUNTIME_DIR')) as folder:
        try:
            globals()['measure_' + options.part](options, results, Path(folder))
        finally:
            results.save(options.output)


if __name__ == '__main__':
    main()

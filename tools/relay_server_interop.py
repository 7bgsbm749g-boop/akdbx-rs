#!/usr/bin/env python3
"""Compare the relay server with the Python release of akdbx-relay.

    PYTHONPATH=PATH_TO_AKDBX_RELAY python tools/relay_server_interop.py [--program FILE] [--reference FILE] [--seed N] [PART...]

PATH_TO_AKDBX_RELAY is the source folder with akdbx_relay and its tests, and the interpreter has akdbx-relay
installed. Both servers run as separate processes on 127.0.0.1 with temporary states, synthetic brokers, and a
fake ACME server and DNS service. Every part sends the same input to both and compares what comes back.
"""
import argparse
import base64
import concurrent.futures
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import random
import re
import select
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from unittest import mock

from akdbx_relay import __version__ as REFERENCE_VERSION
from akdbx_relay import app
from akdbx_relay.store import Store
from akdbx_relay.tlspeek import ClientHelloError, NeedMoreData, parse_client_hello
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from tests.fakes import FakeACME, FakeCloudflare
from tests.helpers import CONTROL_CA, client_hello, csr_pem, make_csr, write_control_cert

ROOT = Path(__file__).resolve().parent.parent
HOST = 'relay.akdbx.link'
WORKERS = 12
NAMES = ('reference', 'new')
BROKERS = [(f'{letter * 11}a', f'{letter * 43}') for letter in 'abcdefghijklmnopqrstuvwxyz']
LARGE = {name: '100000' for name in ('CONN_RATE_PER_IP', 'CONN_BURST_PER_IP', 'CONTROL_CONN_RATE_PER_IP', 'CONTROL_CONN_BURST_PER_IP',
                                     'MAX_HANDSHAKES_PER_IP', 'MAX_STREAMS_PER_IP', 'MAX_CONTROL_CONNECTIONS_PER_IP', 'REGISTRATIONS_PER_IP_DAY',
                                     'CERT_BUDGET', 'CERT_HARD_LIMIT', 'CERTS_PER_BROKER_WEEK', 'MAX_STREAMS_TOTAL', 'MAX_STREAMS_PER_BROKER')}
QUIET = {'WS_PING_INTERVAL': '600', 'CONTROL_PING_INTERVAL': '600', 'CONTROL_PONG_TIMEOUT': '600'}
CLIENT = CONTROL_CA.client_context()
UPGRADE = ('Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n'
           'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n')
TRACES = []


def prefixed(settings):
    return {f'AKDBX_RELAY_{name}': value for name, value in settings.items()}


class Server:
    """One of the two programs."""

    def __init__(self, program, folder, settings, managed=False, services=None):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)
        number, self.log_path = 0, None
        while self.log_path is None or self.log_path.exists():
            self.log_path = folder.parent / f'{folder.name}-{number}.log'
            number += 1
        values = {'PUBLIC_HOSTS': '127.0.0.1', 'PUBLIC_PORT': '0', 'HEALTH_PORT': '0', 'DNS_PROPAGATION_SECONDS': '0',
                  'STATE_PATH': str(folder / 'relay.sqlite3'), 'ACME_ACCOUNT_KEY_FILE': str(folder / 'acme-account.pem'), 'LOG_LEVEL': 'DEBUG'}
        if not managed:
            chain, key = write_control_cert(folder.parent / (folder.name + '-tls'))
            values |= {'CONTROL_CERT_FILE': chain, 'CONTROL_KEY_FILE': key}
        if services:
            acme, dns = services
            values |= {'ACME_DIRECTORY': acme.base + '/directory', 'CLOUDFLARE_API': dns.api, 'CLOUDFLARE_API_TOKEN': dns.token,
                       'CLOUDFLARE_ZONE_ID': dns.zone_id}
        environment = {key: value for key, value in os.environ.items() if not key.startswith('AKDBX_RELAY_')}
        with open(self.log_path, 'ab') as log:
            self.process = subprocess.Popen([program], env=environment | prefixed(values | settings), stderr=log, stdout=log)
        self.wait('listening: public')
        self.wait(', health ')
        self.port, self.health = (int(port) for port in re.search(r'public 127.0.0.1 port (\d+) .* port (\d+)', self.log()).groups())

    def log(self):
        return self.log_path.read_text(errors='replace')

    def wait(self, text, count=1, limit=15):
        end = time.monotonic() + limit
        while self.log().count(text) < count:
            if self.process.poll() is not None or time.monotonic() > end:
                raise SystemExit(f'no {text!r} from {self.process.args}:\n{self.log()[-3000:]}')
            time.sleep(0.01)

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        return self.process.wait(15)

    def tcp(self):
        connection = socket.create_connection(('127.0.0.1', self.port), 15)
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return connection

    def tls(self, context=CLIENT):
        return context.wrap_socket(self.tcp(), server_hostname=HOST, suppress_ragged_eofs=True)

    def websocket(self, secret, path):
        """An upgraded connection, or the refusal."""
        connection = self.tls()
        connection.sendall(f'GET {path} HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer {secret}\r\n{UPGRADE}\r\n'.encode())
        head = b''
        while not head.endswith(b'\r\n\r\n'):
            byte = connection.recv(1)
            if not byte:
                return None
            head += byte
        if b' 101 ' not in head.split(b'\r\n')[0]:
            return None
        return connection


class Pair:
    """Both programs with equal states and settings."""

    def __init__(self, options, folder, settings=None, services=False, managed=False):
        settings = LARGE | QUIET | (settings or {})
        self.services = []
        folder.mkdir(parents=True)
        seed = folder / 'seed.sqlite3'
        store = Store(str(seed))
        for broker, secret in BROKERS:
            store.add_broker(broker, hashlib.sha256(secret.encode()).hexdigest(), 'interop')
        store.db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        store.close()

        def start(name):
            state = folder / name
            state.mkdir(mode=0o700)
            shutil.copy(seed, state / 'relay.sqlite3')
            both = None
            if services:
                dns = FakeCloudflare().start()
                both = (FakeACME(dns).start(), dns)
            return both, Server(getattr(options, name), state, settings, managed, both)

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            started = list(pool.map(start, NAMES))
        self.services = [services for services, _ in started]
        self.servers = [server for _, server in started]

    def both(self, action):
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            return list(pool.map(action, self.servers))

    def stop(self):
        statuses = self.both(Server.stop)
        for services in filter(None, self.services):
            for service in services:
                service.stop()
        return statuses


class Report:
    def __init__(self):
        self.counts, self.differences, self.explained, self.lock = {}, [], {}, threading.Lock()

    def compare(self, part, case, results, same=None, known=None):
        """`known` is a reason for a difference that is meant to be there, with the test that finds it."""
        first, second = results
        equal = same(first, second) if same else first == second
        reason = known[0] if known and not equal and known[1](first, second) else None
        with self.lock:
            self.counts[part] = self.counts.get(part, 0) + 1
            if reason:
                self.explained[part, reason] = self.explained.get((part, reason), 0) + 1
            elif not equal:
                self.differences.append((part, case, first, second))


def read_all(connection, limit=15):
    data = bytearray()
    connection.settimeout(limit)
    try:
        while part := connection.recv(65536):
            data += part
    except TimeoutError:
        return bytes(data) + b'<still open>'
    except OSError:
        # The end of a connection after a mistake may be a reset, before or after the last bytes arrived.
        pass
    return bytes(data)


def send_split(connection, data, cuts):
    """Send in parts. The server may close before the end."""
    start = 0
    with contextlib.suppress(OSError):
        for cut in [*sorted(set(cuts)), len(data)]:
            if data[start:cut]:
                connection.sendall(data[start:cut])
                time.sleep(0.002)
            start = cut


def where(first, second, path=''):
    """The first place where two results differ."""
    if type(first) is type(second) and isinstance(first, (list, tuple, dict)) and len(first) == len(second):
        if isinstance(first, dict) and first.keys() != second.keys():
            return path, sorted(first), sorted(second)
        for key in first if isinstance(first, dict) else range(len(first)):
            if first[key] != second[key]:
                return where(first[key], second[key], f'{path}[{key!r}]')
    return path, first, second


def answer_of(raw):
    """The status, the headers and the body, without what is random."""
    head, _, body = raw.partition(b'\r\n\r\n')
    text = head.decode('latin-1')
    lines = text.split('\r\n')
    try:
        value = json.loads(body)
    except ValueError:
        return lines, body
    if isinstance(value, dict):
        if 'secret' in value:
            value |= {'secret': len(value['secret']), 'broker_id': len(value['broker_id']), 'name': len(value['name'])}
        if 'certificate' in value:
            leaf = x509.load_pem_x509_certificate(value['certificate'].encode())
            names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            value |= {'certificate': [names, value['certificate'].count('BEGIN CERTIFICATE')],
                      'not_after': value['not_after'] == leaf.not_valid_after_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}
            lines = [line for line in lines if not line.startswith('Content-Length')]
        if 'version' in value:
            value['version'] = 'VERSION' if value['version'] in TRACES else value['version']
    # The order of the keys is part of the bytes, and is not a promise. It is compared apart.
    return lines, value


def same_answer(first, second):
    if first == second:
        return True
    waits = []
    for lines, value in (first, second):
        if not isinstance(value, dict) or 'retry_after' not in value:
            return False
        waits.append(value['retry_after'])
        if f"Retry-After: {value['retry_after']}" not in lines:
            return False
    strip = [([line for line in lines if not line.startswith(('Retry-After', 'Content-Length'))], value | {'retry_after': 0})
             for lines, value in (first, second)]
    return strip[0] == strip[1] and abs(waits[0] - waits[1]) <= 3


# Settings

NUMBERS = ['', '0', '-1', '1', ' 7 ', '1_000', '1__0', '_1', '+3', '1e3', '0x10', '\u0663', '1.5', '.5', '5.', 'inf', '-inf', 'infinity', '1e400',
           '99999999999999999999', '65535', '65536', '65537', 'x', '1 2', '2', '511', '512', '0.09', '0.1', '0.99', '1.0', '4.9', '5', '\u00a05', '1\x000']
TEXTS = {
    'DOMAIN': ['', 'a.example', 'A.Example', 'example', 'a..b', '-a.b', 'a_b.c', ' a.b ', 'a.b.', 'x' * 64 + '.b', 'x' * 63 + '.b', '\u00e4.b', 'a.1'],
    'CONTROL_HOSTNAME': ['', 'c.example', 'C.Example.', 'x', 'abcdefghijkl.akdbx.link', 'abcdefghijkl.other.link', 'relay.akdbx.link', 'a b.c'],
    'PUBLIC_HOSTS': ['', ',', '0.0.0.0', '::', ' a , b ,', 'localhost'],
    'PUBLIC_EXTRA_LISTEN': ['', '127.0.0.1:443', '[::1]:443', '::1:443', '127.0.0.1', '127.0.0.1:0', '127.0.0.1:65536', 'x:1', '[::1]', '127.0.0.1:1,,[::]:2 ',
                            '1.2.3:4', '01.2.3.4:5', '[fe80::1%lo]:5', '127.0.0.1: 5', '127.0.0.1:+5', "'a':1", '[1.2.3.4]:5', '[::1:5'],
    'HEALTH_HOST': ['', '127.0.0.1', '127.9.9.9', '::1', '0.0.0.0', 'localhost', '10.0.0.1', '::ffff:127.0.0.1', '[::1]', '127.0.0.01'],
    'CONTROL_CERT_FILE': ['', '/x'], 'CONTROL_KEY_FILE': ['', '/x'], 'ACME_DIRECTORY': ['', 'staging', 'production', 'STAGING', 'http://127.0.0.1:1/d'],
    'CONTROL_HOST': ['', '1'], 'CONTROL_PORT': [''], 'TRUSTED_PROXY_IPS': ['x'], 'LOG_LEVEL': ['', 'debug', 'nonsense', 'WARNING', '10'],
    'CLOUDFLARE_API_TOKEN': ['x', ' '], 'CLOUDFLARE_ZONE_ID': ['x'], 'ACME_EMAIL': ['a@b.c'], 'STATE_PATH': ['', 'x'],
}
NUMERIC = ['PUBLIC_PORT', 'ADVERTISED_PORT', 'HEALTH_PORT', 'ACME_TIMEOUT', 'DNS_PROPAGATION_SECONDS', 'CERTIFICATE_DEADLINE', 'CERT_BUDGET', 'CERT_HARD_LIMIT',
           'CERTS_PER_BROKER_WEEK', 'MAX_CONCURRENT_ISSUANCE', 'REGISTRATIONS_PER_IP_DAY', 'MAX_STREAMS_PER_BROKER', 'MAX_STREAMS_TOTAL',
           'MAX_PENDING_HANDSHAKES', 'MAX_HANDSHAKES_PER_IP', 'MAX_STREAMS_PER_IP', 'MAX_CONTROL_CONNECTIONS', 'MAX_CONTROL_CONNECTIONS_PER_IP',
           'CONN_RATE_PER_IP', 'CONN_BURST_PER_IP', 'CONTROL_CONN_RATE_PER_IP', 'CONTROL_CONN_BURST_PER_IP', 'CLIENT_HELLO_TIMEOUT',
           'CLIENT_HELLO_MAX_BYTES', 'STREAM_OPEN_TIMEOUT', 'STREAM_FIRST_BYTE_TIMEOUT', 'STREAM_IDLE_TIMEOUT', 'CONTROL_PING_INTERVAL',
           'CONTROL_PONG_TIMEOUT', 'WS_PING_INTERVAL']


def reference_command(arguments, environment):
    """The reference program in this process, which is much faster than a start for each case."""
    output, errors = io.StringIO(), io.StringIO()
    with (mock.patch.dict(os.environ, environment, clear=True), mock.patch.object(sys, 'argv', ['akdbx-relay']),
          contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors)):
        try:
            status = app.main(arguments)
        except SystemExit as exc:
            status = exc.code or 0
    return status, output.getvalue(), errors.getvalue()


def settings_part(options, folder, report, rng):
    base = {key: value for key, value in os.environ.items() if not key.startswith('AKDBX_RELAY_')} | {'COLUMNS': '200'}
    folder.mkdir()
    cases = [([], {})]
    cases += [([], {name: value}) for name in NUMERIC for value in NUMBERS if '\0' not in value]
    cases += [([], {name: value}) for name, values in TEXTS.items() for value in values]
    names = NUMERIC + list(TEXTS)
    for _ in range(300):
        chosen = rng.sample(names, rng.randint(2, 5))
        cases.append(([], {name: rng.choice([v for v in TEXTS.get(name, NUMBERS) if '\0' not in v]) for name in chosen}))
    files = ['', '# x\n', 'AKDBX_RELAY_DOMAIN=a.b\n', "AKDBX_RELAY_DOMAIN = 'a.b' \r\n", 'AKDBX_RELAY_DOMAIN="a.b\n', 'export AKDBX_RELAY_DOMAIN=a.b',
             'AKDBX_RELAY_DOMAIN=""', "AKDBX_RELAY_DOMAIN='", '\ufeffAKDBX_RELAY_DOMAIN=a.b', 'AKDBX_RELAY_DOMAIN=a.b\nAKDBX_RELAY_DOMAIN=c.d',
             'AKDBX_RELAY_DOMAIN=a.b # x', 'nothing\nAKDBX_RELAY_CERT_BUDGET=x', 'AKDBX_RELAY_DOMAIN="a.b"\x0bAKDBX_RELAY_CERT_BUDGET=x']
    for number, text in enumerate(files):
        path = folder / f'{number}.env'
        path.write_bytes(text.encode())
        cases += [(['--env-file', str(path)], {}), ([f'--env-file={path}'], {'DOMAIN': 'e.f'})]
    lines = [['--version'], ['--vers'], ['--nope'], ['x'], ['--env-file'], ['--version=1'], ['--check-config=x'], ['-x'], ['--', 'x'], ['--env-file', '-x']]
    for arguments, settings in cases:
        environment = base | prefixed(settings)
        results = [reference_command(['--check-config', *arguments], environment)]
        done = subprocess.run([options.new, '--check-config', *arguments], env=environment, capture_output=True, text=True)
        results.append((done.returncode, done.stdout, done.stderr))
        values = ''.join(settings.values())
        known = ('digits other than 0-9 are refused, and a number stops at 64 bits', lambda *_: '\u0663' in values or '9' * 20 in values)
        report.compare('settings', (arguments, settings), results, known=known)
    for arguments in lines:
        results = [reference_command(arguments, base)]
        done = subprocess.run([options.new, *arguments], env=base, capture_output=True, text=True)
        results.append((done.returncode, done.stdout.replace(TRACES[1], REFERENCE_VERSION), done.stderr))
        report.compare('command line', arguments, results)


# The API

def requests(rng):
    """Request heads and bodies: good ones, listed mistakes, and random changes of both."""
    secret = 'a' * 43
    good = f'Authorization: Bearer {secret}'
    register = json.dumps({'protocol': 1}).encode()

    def post(path, body, *headers, length=None):
        return '\r\n'.join([f'POST {path} HTTP/1.1', f'Host: {HOST}', *headers, f'Content-Length: {len(body) if length is None else length}', '', '']).encode() + body

    def get(path, *headers, method='GET', version='HTTP/1.1'):
        return '\r\n'.join([f'{method} {path} {version}', f'Host: {HOST}', *headers, '', '']).encode()

    def chunked(body, *headers):
        return '\r\n'.join(['POST /api/v1/register HTTP/1.1', *headers, 'Transfer-Encoding: chunked', '', '']).encode() + body

    api = '/api/v1/'
    zero = '0' * 32
    cases = [get(api + 'health'), get(api + 'health', method='HEAD'), get(api + 'health', method='POST'), get(api + 'health', version='HTTP/1.0'),
             get(api + 'health', version='HTTP/2.0'), get(api + 'health', version='http/1.1'), get(api + 'health?x=1'), get(api + 'health#x'), get(api + 'health/'),
             get('http://x' + api + 'health'), get('*'), get('/'), get('//api/v1/health'), get(api + 'Health'), get('/api/v1/%68ealth'),
             get(api + 'broker'), get(api + 'broker', good), get(api + 'broker', good, method='HEAD'), get(api + 'broker', good, method='DELETE'),
             get(api + 'connect'), get(api + 'connect', good), get(api + 'connect', good, 'Upgrade: websocket'), get(api + 'connect', good, 'Upgrade: h2c'),
             get(api + 'connect', good, method='POST'), get(api + 'stream/' + zero, good), get(api + 'stream/' + zero), get(api + 'stream/', good), get(api + 'stream', good),
             get(api + 'stream/' + 'G' * 32, good), get(api + 'stream/' + zero + '/x', good), get(api + 'stream/' + zero, good, method='POST'),
             get(api + 'register'), get(api + 'certificate'), get(api + 'nothing'), get(api), get('/api/v2/health')]
    for value in (f'bearer {secret}', f'BEARER {secret}', f'Bearer  {secret}', f'Bearer {secret} ', f'Bearer\t{secret}', f'Bearer {secret[1:]}', 'Bearer ' + 'x' * 19,
                  'Bearer ' + 'x' * 20, 'Bearer ' + 'x' * 128, 'Bearer ' + 'x' * 129, f'Basic {secret}', secret, 'Bearer', '', f'Bearer {secret[:-1]}\u00e9',
                  f'Bearer {secret}=', f'Bearer {secret},{secret}'):
        cases.append(get(api + 'broker', 'Authorization: ' + value))
    cases += [get(api + 'broker', good, good), get(api + 'broker', good, 'authorization: x'), get(api + 'health', 'Host: y'), get(api + 'health', 'X: 1', 'X: 2'),
              get(api + 'health', ' folded'), get(api + 'health', 'X : 1'), get(api + 'health', 'X'), get(api + 'health', ': x'), get(api + 'health', 'X\t: 1'),
              get(api + 'health', 'X:1'), get(api + 'health', 'X: \x01'), get(api + 'health', 'X: a\nb'), get(api + 'health', '\u00e9: a'),
              get(api + 'health', *[f'X{n}: 1' for n in range(99)]), get(api + 'health', *[f'X{n}: 1' for n in range(100)]),
              get(api + 'health', *[f'X{n}: 1' for n in range(101)]),
              get(api + 'health', 'Content-Length: 0'), get(api + 'health', 'Content-Length: 1') + b'x', get(api + 'health', 'Transfer-Encoding: chunked') + b'0\r\n\r\n',
              get(api + 'broker', good, 'Content-Length: 3') + b'abc', get(api + 'health', 'Expect: 100-continue'),
              b'\r\n' + get(api + 'health'), b'NONSENSE\r\n\r\n', b'\r\n\r\n', b'GET  /api/v1/health HTTP/1.1\r\n\r\n', b'GET /api/v1/health\r\n\r\n',
              b'GET /api/v1/health HTTP/1.1\n\n\r\n\r\n', bytes(range(256)) + b'\r\n\r\n', b'\x16\x03\x01\r\n\r\n']
    for size in (16000, 16382, 16383, 16384, 16385, 16386, 16400, 20000, 60000):
        head = get(api + 'health', 'X: ')
        cases.append(head.replace(b'X: ', b'X: ' + b'a' * (size - len(head))))
    for body in (register, b'{"protocol":1,"client":"x"}', b'{"protocol": 1.0}', b'{"protocol": true}', b'{"protocol": "1"}', b'{"protocol": 1e0}', b'{"protocol": 2}',
                 b'{"protocol": null}', b'{}', b'', b'[]', b'1', b'null', b'{nope', b'{"protocol": 1,}', b'{"protocol": 1} x', b' {"protocol": 1}\n', b'\xef\xbb\xbf{"protocol": 1}',
                 b'{"protocol": 1, "protocol": 2}', b'{"protocol": 2, "protocol": 1}', b'{"protocol": 1, "client": null}', b'{"protocol": 1, "client": 5}', b'{"protocol": 1, "client": ""}',
                 b'\xff', '{"protocol": 1, "client": "\u00e9\u4e2d"}'.encode(), b'{"protocol": 1, "client": "\\u00e9"}', b'{"protocol": 1, "client": "\\n"}', b'{"protocol": 1, "client": "\\ud800"}',
                 b'{"protocol": 1, "client": "\\ud83d\\ude00"}', json.dumps({'protocol': 1, 'client': 'x' * 64}).encode(), json.dumps({'protocol': 1, 'client': 'x' * 65}).encode(),
                 json.dumps({'protocol': 1, 'client': '\u4e2d' * 64}, ensure_ascii=False).encode(), json.dumps({'protocol': 1, 'client': '\U0001f600' * 64}).encode(),
                 b'{"protocol": NaN}', b'{"protocol": 1, "x": Infinity}', b'{"protocol": 01}', b'{"protocol": 1, "x": "\t"}', b'{"protocol": 1, "x": [[[[]]]]}', b'{"protocol": -1}',
                 b'{"protocol": 10e-1}', b'{"protocol": 1' + b' ' * 4081 + b'}', b'{"protocol": 1' + b' ' * 4082 + b'}', b'x' * 5000, b'{"protocol":1,"x":' + b'9' * 4000 + b'}',
                 b'{"protocol":1,"x":' + b'[' * 900 + b']' * 900 + b'}', '{"protocol": 1}'.encode('utf-16'), b"{'protocol': 1}", b'{"protocol": 1, "x": "\\x"}', b'{"proto\\u0063ol": 1}'):
        cases.append(post(api + 'register', body))
        cases.append(chunked(b'%x\r\n%s\r\n0\r\n\r\n' % (len(body), body) if body else b'0\r\n\r\n'))
    cases += [post(api + 'register', register, length=value) for value in ('015', '+15', '1_5', ' 15', '15 ', '-1', '', 'x', '4097', '99999999999999999999999', '\u0661\u0665', '0', '14', '15, 15')]
    cases += [post(api + 'register', register, 'Content-Length: 15'), post(api + 'register', register, 'Transfer-Encoding: chunked'), post(api + 'register', register, 'Expect: 100-continue'),
              post(api + 'register', register, 'Transfer-Encoding: identity'), post(api + 'certificate', b'', good), post(api + 'connect', b'', good),
              f'POST {api}register HTTP/1.1\r\nHost: x\r\n\r\n'.encode() + register]
    cases += [chunked(body) for body in (
        b'f;x=y\r\n%s\r\n0\r\n\r\n' % register, b'F\r\n%s\r\n0\r\n\r\n' % register, b'0f\r\n%s\r\n0\r\n\r\n' % register, b'f\r\n%s\r\n0\r\nX: y\r\n\r\n' % register,
        b'8\r\n%s\r\n7\r\n%s\r\n0\r\n\r\n' % (register[:8], register[8:]), b'f\n%s\r\n0\r\n\r\n' % register, b'f\r\n%s0\r\n\r\n' % register, b'x\r\n', b'-1\r\n\r\n', b'\r\n\r\n',
        b'1001\r\n' + b' ' * 4097 + b'\r\n0\r\n\r\n', b'ffffffffffffffffff\r\n', b' f \r\n%s\r\n0\r\n\r\n' % register, b'0x5\r\nabcde\r\n0\r\n\r\n', b'1_0\r\n' + b' ' * 16 + b'\r\n0\r\n\r\n',
        b'f' + b';' + b'x' * 2000 + b'\r\n%s\r\n0\r\n\r\n' % register, b'f\r\n%s\r\n0\r\n' % register + b'X: y\r\n' * 50 + b'\r\n')]
    cases += [chunked(b'f\r\n%s\r\n0\r\n\r\n' % register, 'Transfer-Encoding: x'), chunked(b'f\r\n%s\r\n0\r\n\r\n' % register, 'Content-Length: 15'),
              chunked(b'', ).replace(b'chunked', b'gzip, chunked') + b'0\r\n\r\n', chunked(b'').replace(b'chunked', b'Chunked') + b'f\r\n%s\r\n0\r\n\r\n' % register]
    for header in ('Upgrade: websocket', 'Connection: close', 'Connection: keep-alive, Upgrade', 'Sec-WebSocket-Version: 12', 'Sec-WebSocket-Version: 8', 'Sec-WebSocket-Key: x', 'Origin: https://x',
                   'Sec-WebSocket-Protocol: a, b', 'Sec-WebSocket-Extensions: permessage-deflate', 'Content-Length: 5', 'Content-Length: 0', 'X: ' + 'y' * 8100,
                   'X: ' + 'y' * 8300, 'Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==', 'X: \x01', 'Transfer-Encoding: x'):
        lines = UPGRADE.rstrip('\r\n').split('\r\n')
        name = header.split(':')[0]
        kept = [line for line in lines if not line.startswith(name + ':')]
        cases += [get(api + 'connect', good, *kept, header), get(api + 'connect', good, *lines, header), get(api + 'connect', good, *kept)]
    cases += [get(api + 'connect', good, UPGRADE.rstrip()).replace(b'websocket', b'WebSocket'), get(api + 'connect', UPGRADE.rstrip()),
              get(api + 'connect', good, UPGRADE.rstrip(), version='HTTP/1.0'), get(api + 'connect', good, UPGRADE.rstrip()).replace(b'==', b'='),
              get(api + 'connect', good, UPGRADE.rstrip()).replace(b'==', b' == '), get(api + 'connect', good, UPGRADE.rstrip()).replace(b'dGhl', b'dG l')]
    return cases


def changed(rng, data):
    """A few random changes that keep the end of the head, so that no side waits for more."""
    data = bytearray(data)
    for _ in range(rng.randint(1, 3)):
        data = data or bytearray(b'x')
        at = rng.randrange(max(len(data) - 4, 1))
        choice = rng.random()
        if choice < 0.4:
            data[at] = rng.choice(b' \t:/?.,;="{}[]\\\x00\x7f\xe9aZ09\n\r')
        elif choice < 0.7:
            del data[at:at + rng.randint(1, 6)]
        else:
            data[at:at] = rng.choice([b' ', b':', b'\r\n', b'\n', b'\xff', b'a' * 40, b'0', b'\r\nX: y'])
    return bytes(data)


def end_early(case):
    """Whether the server may wait for more of this request."""
    head, separator, body = case.partition(b'\r\n\r\n')
    return not separator


def ask(server, data, cuts=(), context=CLIENT):
    with server.tls(context) as connection:
        send_split(connection, data, cuts)
        if b' 101 ' in (first := head_of(connection)).split(b'\r\n')[0]:
            return answer_of(first)
        return answer_of(first + read_all(connection))


def head_of(connection, limit=45):
    connection.settimeout(limit)
    data = b''
    with contextlib.suppress(OSError):
        while b'\r\n\r\n' not in data:
            part = connection.recv(65536)
            if not part:
                break
            data += part
    return data


def api_part(options, folder, report, rng):
    pair = Pair(options, folder)
    cases = requests(rng)
    jobs = [('api', case, [rng.randrange(len(case)) for _ in range(rng.choice((0, 0, 1, 4)))]) for case in cases]
    bodies = [case for case in cases if len(case) < 3000]
    for _ in range(options.count):
        case = changed(rng, rng.choice(bodies))
        if not end_early(case):
            jobs.append(('api, random', case, [rng.randrange(len(case)) for _ in range(rng.choice((0, 1, 3)))]))

    def run(job):
        part, case, cuts = job
        report.compare(part, case, pair.both(lambda server: ask(server, case, cuts)), same_answer)

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        list(pool.map(run, jobs))
    for path in ('health', 'register', 'broker', 'connect', 'x'):
        for method in ('GET', 'POST', 'HEAD'):
            data = f'{method} /api/v1/{path} HTTP/1.1\r\nHost: x\r\n\r\n'.encode()

            def plain(server):
                with socket.create_connection(('127.0.0.1', server.health), 10) as connection:
                    connection.sendall(data)
                    return answer_of(read_all(connection))

            report.compare('health port', (method, path), pair.both(plain))
    tables(report, 'api, state', pair)
    pair.stop()


def clients_part(options, folder, report, rng):
    """The names of programs in registrations: every border between characters that print and others."""
    pair = Pair(options, folder)
    runs = []
    for point in range(0x110000):
        kind = chr(point).isprintable()
        if point in range(0xd800, 0xe000):
            continue
        if not runs or runs[-1][0] != kind:
            runs.append([kind, point, point])
        runs[-1][2] = point
    points = {point for _, first, last in runs for point in (first, (first + last) // 2, last)}

    def run(point):
        body = json.dumps({'protocol': 1, 'client': chr(point)}).encode()
        data = b'POST /api/v1/register HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s' % (len(body), body)
        new = ask(pair.servers[1], data)
        known = ('characters of a newer Unicode version print', lambda *_: unicodedata.category(chr(point)) == 'Cn')
        report.compare('client names', hex(point), (201 if chr(point).isprintable() else 400, int(new[0][0].split()[1])), known=known)

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        list(pool.map(run, sorted(points)))
    pair.stop()


# Certificates

def requests_for(name, rng):
    curve = ec.generate_private_key(ec.SECP256R1())
    rsa_keys = {bits: rsa.generate_private_key(65537, bits) for bits in (1024, 2047, 2048, 2560, 3072, 4096)}
    other = 'bbbbbbbbbbbb.akdbx.link'
    common = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])

    def build(key=curve, subject=x509.Name([]), names=(name,), extensions=(), algorithm=hashes.SHA256(), padding=None, attributes=()):
        builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
        if names is not None:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) if isinstance(n, str) else n for n in names]), False)
        for extension, critical in extensions:
            builder = builder.add_extension(extension, critical)
        for oid, value in attributes:
            builder = builder.add_attribute(oid, value)
        return builder.sign(key, algorithm, rsa_padding=padding)

    usage = dict.fromkeys(['digital_signature', 'content_commitment', 'key_encipherment', 'data_encipherment', 'key_agreement', 'key_cert_sign', 'crl_sign',
                           'encipher_only', 'decipher_only'], False)
    from cryptography.hazmat.primitives.asymmetric import padding as pads
    made = {
        'good': build(), 'common name': build(subject=common), 'upper': build(names=(name.upper(),)), 'no names': build(names=None), 'two names': build(names=(name, other)),
        'same twice': build(names=(name, name)), 'other': build(names=(other,)), 'wildcard': build(names=('*.akdbx.link',)), 'dot': build(names=(name + '.',)),
        'address': build(names=(x509.IPAddress(__import__('ipaddress').ip_address('192.0.2.1')),)), 'mail': build(names=(x509.RFC822Name('a@b.c'),)),
        'wrong common name': build(subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, other)])),
        'upper common name': build(subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name.upper())])),
        'organization': build(subject=x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'x')])),
        'two common names': build(subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)] * 2)),
        'authority': build(extensions=[(x509.BasicConstraints(True, None), True)]), 'no authority': build(extensions=[(x509.BasicConstraints(False, None), True)]),
        'usage': build(extensions=[(x509.KeyUsage(**usage | {'digital_signature': True}), True)]), 'sign usage': build(extensions=[(x509.KeyUsage(**usage | {'key_cert_sign': True}), True)]),
        'purpose': build(extensions=[(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)]),
        'client purpose': build(extensions=[(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)]),
        'must staple': build(extensions=[(x509.TLSFeature([x509.TLSFeatureType.status_request]), False)]),
        'key identifier': build(extensions=[(x509.SubjectKeyIdentifier.from_public_key(curve.public_key()), False)]),
        'password': build(attributes=[(x509.oid.AttributeOID.CHALLENGE_PASSWORD, b'x')]),
        'P-384': build(key=ec.generate_private_key(ec.SECP384R1())), 'P-521': build(key=ec.generate_private_key(ec.SECP521R1())), 'K-256': build(key=ec.generate_private_key(ec.SECP256K1())),
        'Ed25519': build(key=ed25519.Ed25519PrivateKey.generate(), algorithm=None), 'SHA-384': build(algorithm=hashes.SHA384()), 'SHA-512': build(algorithm=hashes.SHA512()),
        'RSA SHA-512': build(key=rsa_keys[2048], algorithm=hashes.SHA512()), 'P-256 SHA-224': build(algorithm=hashes.SHA224()),
        'RSA PSS': build(key=rsa_keys[2048], padding=pads.PSS(pads.MGF1(hashes.SHA256()), 32)),
        **{f'RSA {bits}': build(key=key) for bits, key in rsa_keys.items()},
    }
    texts = {key: csr_pem(value) for key, value in made.items()}
    good = texts['good']
    der = made['good'].public_bytes(serialization.Encoding.DER)
    texts |= {'text before': 'x\n' + good, 'text after': good + 'x', 'returns': good.replace('\n', '\r\n'), 'twice': good + good, 'empty': '', 'junk': 'junk', 'spaces': ' ' + good,
              'new label': good.replace('CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST'), 'one line': good.replace('\n', ''), 'no end': good[:-30], 'accent': good + '\u00e9',
              'large': good + ' ' * 20000, 'certificate': CONTROL_CA.pem.decode(), 'number': 5, 'null': None, 'list': [good], 'zero': good.replace('MI', '\0I', 1),
              'cut': pem_text(der[:-1]), 'more': pem_text(der + b'\0')}
    for number in range(40):
        data = bytearray(der)
        data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        texts[f'changed {number}'] = pem_text(bytes(data))
    return texts


def pem_text(der):
    body = base64.encodebytes(der).decode()
    return f'-----BEGIN CERTIFICATE REQUEST-----\n{body}-----END CERTIFICATE REQUEST-----\n'


def certificate_part(options, folder, report, rng):
    pair = Pair(options, folder, services=True)
    jobs = []
    for (broker, secret), group in zip(BROKERS, range(8)):
        texts = list(requests_for(f'{broker}.akdbx.link', rng).items())
        # Every broker sends a part, and the first sends all. One broker can have one order at a time.
        jobs.append((secret, texts if group == 0 else rng.sample(texts, 14)))

    def run(job):
        secret, texts = job
        for name, text in texts:
            body = json.dumps({'csr': text}).encode()
            data = f'POST /api/v1/certificate HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer {secret}\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body
            results = pair.both(lambda server: ask(server, data))
            if name.startswith('changed'):
                # The checks run in another order, so a request with a fault may get the text of another check.
                report.compare('certificate requests, changed', name, [(lines[0], value.get('error')) for lines, value in results])
                continue
            reasons = {'RSA PSS': 'this kind of signature is refused', 'upper': 'the order has the name in lower case', 'upper common name': 'the order has the name in lower case'}
            known = (reasons.get(name), lambda *_: name in reasons)
            report.compare('certificate requests', name, results, same_answer, known)

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(run, jobs))
    secret = BROKERS[20][1]
    body = json.dumps({'csr': csr_pem(make_csr(f'{BROKERS[20][0]}.akdbx.link'))}).encode()
    data = f'POST /api/v1/certificate HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer {secret}\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body

    def set_all(service, name, value):
        for services in pair.services:
            setattr(services[service], name, value)

    for case, service, name, value, usual in (('rate limit', 0, 'rate_limited', True, False), ('failed check', 0, 'fail_validation', True, False),
                                              ('failed removal', 1, 'fail_delete', True, False), ('wrong token', 1, 'token', 'other', 'cf-test-token'),
                                              ('lost account', 0, 'accounts', {}, None), ('new account', None, None, None, None), ('good again', None, None, None, None)):
        if case == 'lost account':
            for acme, _ in pair.services:
                acme.accounts = {}
        elif service is not None:
            set_all(service, name, value)
        report.compare('certificate failures', case, pair.both(lambda server: ask(server, data)), same_answer)
        if usual is not None:
            set_all(service, name, usual)
    report.compare('certificate failures', 'accounts', [acme.new_account_calls for acme, _ in pair.services])
    payloads = [[[key for key, value in (json.loads(data) if data else {}).items() if value != []] for data in acme.seen_payloads]
                for acme, _ in pair.services]
    report.compare('certificate failures', 'kinds of ACME messages', [{json.dumps(sorted(p)) for p in all_of} for all_of in payloads])
    report.compare('certificate failures', 'records left', [len(dns.records) for _, dns in pair.services])
    report.compare('certificate failures', 'records', [sorted({(r['type'], r['comment'], r.get('ttl')) for r in dns.created}, key=str) for _, dns in pair.services])
    # The explained cases above add rows on one side, so only the kinds of rows are compared.
    kinds = [(schema, modes, {table: set(found) for table, found in rows.items()}) for schema, modes, rows in (dump(server.folder / 'relay.sqlite3') for server in pair.servers)]
    report.compare('certificates, state', 'database', kinds)
    pair.stop()


# ClientHello

def hellos(rng):
    name = f'{BROKERS[0][0]}.akdbx.link'

    def tlv(size, data):
        return len(data).to_bytes(size, 'big') + data

    def sni(*entries):
        return b'\0\0' + tlv(2, tlv(2, b''.join(bytes([kind]) + tlv(2, value) for kind, value in entries)))

    def hello(extensions, body=b'', version=b'\3\3', extra=b''):
        content = version + bytes(32) + tlv(1, b'') + tlv(2, b'\x13\1') + tlv(1, b'\0') + (tlv(2, extensions) if extensions is not None else b'') + extra
        return b'\1' + tlv(3, content) + body

    def records(message, *sizes, version=b'\3\1', kind=22):
        parts, start = [], 0
        for size in [*sizes, len(message)]:
            if message[start:start + size]:
                parts.append(bytes([kind]) + version + tlv(2, message[start:start + size]))
            start += size
        return b''.join(parts)

    def of(value):
        return records(hello(sni((0, value))))

    real = client_hello(name)
    raw = name.encode()
    cases = [real, client_hello(name, tls13=False), client_hello(None), client_hello(name.upper()), client_hello('zzzzzzzzzzzz.akdbx.link'), client_hello('www.akdbx.link'),
             client_hello('x.' + name), client_hello('akdbx.link'), client_hello('example.com'), client_hello(HOST + '.evil.com'), real + b'\x17\x03\x03\0\5hello', real + bytes(40000)]
    cases += [of(value) for value in (raw, raw + b'.', raw + b'..', b'.' + raw, raw.upper(), b'', b'.', raw + b'\0', raw + b'\n', b'a' * 64 + b'.akdbx.link', b'bad_label.akdbx.link', '\u00e4.akdbx.link'.encode(),
                                      b'\xff.link', b' ' + raw, b'aaaaaaaaaaa1.akdbx.link', b'aaaaaaaaaaa8.akdbx.link', b'aaaaaaaaaaa.akdbx.link', b'192.0.2.1', b'*.akdbx.link', b'a' * 300)]
    message = hello(sni((0, raw)))
    cases += [records(message, *sizes) for sizes in ([1], [3], [4], [4, 1], [1] * 7, [1] * 15, [1] * 16, [10] * 9, [40, 40])]
    cases += [records(message, version=version) for version in (b'\3\0', b'\3\3', b'\3\4', b'\3\xff', b'\2\0', b'\4\0')]
    cases += [records(message, kind=kind) for kind in (20, 21, 23, 24)]
    cases += [records(hello(sni((0, raw)), version=v)) for v in (b'\3\0', b'\2\0', b'\3\4')]
    cases += [records(hello(None)), records(hello(b'')), records(hello(sni())), records(hello(sni((1, b'x')))), records(hello(sni((1, b'x'), (0, raw)))), records(hello(sni((0, raw), (0, b'b.c')))),
              records(hello(sni((0, raw)) + sni((0, raw)))), records(hello(b'\0\5\0\1x' + sni((0, raw)))), records(hello(sni((0, raw)) + b'\0\5\0\2x')), records(hello(sni((0, raw)) + b'\0')),
              records(hello(sni((0, raw)), extra=b'\0')), records(hello(sni((0, raw)), body=b'more')), records(hello(b'\0\0\0\0')), records(hello(b'\0\0\0\2\0\0')),
              records(b'\2' + message[1:]), records(b''), b'\x16\3\1\0\0', b'\x16\3\1\x40\1' + bytes(100), b'\x16\3\1\x40\0' + message + bytes(16384 - len(message)),
              records(hello(sni((0, raw)) + b'\0\x15' + tlv(2, bytes(16000)))), records(hello(sni((0, raw)) + b'\0\x15' + tlv(2, bytes(17000))), 9000),
              records(hello(sni((0, raw)) + b'\0\x15' + tlv(2, bytes(16384 - len(message) - 9)))), records(hello(sni((0, raw)) + b'\0\x15' + tlv(2, bytes(16384 - len(message) - 8)))),
              b'', b'\x16', b'GET / HTTP/1.1\r\n\r\n', b'\x80\x2e\1\3\1', bytes(5), b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', b'\x16\3\1\0\4\1\xff\xff\xff', real[:-1], real[:5], real[:60]]
    return [real, message], cases


def hello_part(options, folder, report, rng):
    pair = Pair(options, folder, {'STREAM_OPEN_TIMEOUT': '3', 'CLIENT_HELLO_TIMEOUT': '4'})
    (real, message), cases = hellos(rng)
    seeds = [real, cases[1], cases[27], cases[29]]
    for _ in range(options.count):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 4)):
            at, choice = rng.randrange(len(data)), rng.random()
            if choice < 0.6:
                data[at] = rng.randrange(256)
            elif choice < 0.8:
                del data[at:at + rng.randint(1, 8)]
            else:
                data[at:at] = rng.randbytes(rng.randint(1, 8))
            data = data or bytearray(b'\x16')
        cases.append(bytes(data))
    jobs = [(case, [rng.randrange(len(case)) for _ in range(rng.choice((0, 0, 1, 5)))] if case else []) for case in cases]
    # One control channel for each worker, all of the same name: a stream belongs to the phone that waits for it.
    channel_lock = [threading.Lock(), threading.Lock()]
    channels = pair.both(lambda server: server.websocket(BROKERS[0][1], '/api/v1/connect'))
    time.sleep(0.3)

    def see(index, case, cuts):
        server = pair.servers[index]
        with contextlib.suppress(ClientHelloError):
            try:
                if parse_client_hello(case) == HOST:
                    return 'control'
            except NeedMoreData:
                pass
        with channel_lock[index], server.tcp() as phone:
            send_split(phone, case, cuts)
            with contextlib.suppress(OSError):
                try:
                    parse_client_hello(case)
                except NeedMoreData:
                    phone.shutdown(socket.SHUT_WR)
                except ClientHelloError:
                    pass
            while True:
                ready, _, _ = select.select([phone, channels[index]], [], [], 8)
                if channels[index] in ready:
                    text = read_frame(channels[index])[1]
                    stream = server.websocket(BROKERS[0][1], '/api/v1/stream/' + json.loads(text)['stream'])
                    if stream is None:
                        return 'stream gone'
                    with stream:
                        data = b''
                        while len(data) < len(case):
                            data += read_frame(stream)[1]
                        return 'stream', data == case
                if phone in ready:
                    return 'closed', read_all(phone)
                return 'nothing'

    def run(job):
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda index: see(index, *job), (0, 1)))
        report.compare('ClientHello', job[0], results)

    for job in jobs:
        run(job)
    pair.stop()


# WebSockets

def exactly(connection, size):
    data = b''
    while len(data) < size:
        part = connection.recv(size - len(data))
        if not part:
            raise EOFError
        data += part
    return data


def read_frame(connection):
    first, length = exactly(connection, 2)
    if length == 126:
        length = int.from_bytes(exactly(connection, 2), 'big')
    elif length == 127:
        length = int.from_bytes(exactly(connection, 8), 'big')
    return first, exactly(connection, length)


def frame(first, payload, mask=b'\x11\x22\x33\x44', length=None):
    size = len(payload) if length is None else length
    bit = 0x80 if mask else 0
    head = bytes([first, bit | size]) if size < 126 else bytes([first, bit | 126]) + struct.pack('>H', size) if size < 65536 else bytes([first, bit | 127]) + struct.pack('>Q', size)
    if mask:
        payload = bytes(byte ^ mask[at % 4] for at, byte in enumerate(payload))
    return head + (mask or b'') + payload


def close_frame(code=1000, reason=b''):
    return frame(0x88, struct.pack('>H', code) + reason)


def control_scripts(rng, count):
    text = lambda value: frame(0x81, value.encode() if isinstance(value, str) else value)
    ping = text('{"type":"ping"}')
    pieces = [ping, ping, text('{"type":"pong"}'), text('{}'), text('[]'), text('1'), text('null'), text('"x"'), text('{"type":["ping"]}'), text('{"type":"open"}'), frame(0x89, b''), frame(0x89, b'abc'),
              frame(0x89, bytes(125)), frame(0x8a, b'x'), frame(1, b'{"type":') + frame(0x80, b'"ping"}'), frame(1, b'{"type":') + frame(0x89, b'q') + frame(0x80, b'"ping"}'), text('{"type":"ping","type":"x"}'),
              text(' {"type" : "ping"} '), text('{"type":"\\u0070ing"}'), frame(1, b'') + frame(0, b'') + frame(0x80, b'{"type":"ping"}'), text('{"type":"ping"}' + ' ' * 4000)]
    ends = [close_frame(), close_frame(1001, b'bye'), close_frame(4321, b'x' * 123), frame(0x88, b''), frame(0x88, b'x'), close_frame(1005), close_frame(1006), close_frame(999), close_frame(1004), close_frame(5000),
            close_frame(2999), close_frame(3000), close_frame(1000, b'\xff'), close_frame(1012), close_frame(1015), text('{'), text(''), text('nope'), text('{"type":"ping"} x'), text(b'\xff'), text('NaN'), frame(0x82, b'x'),
            frame(0x82, b''), frame(2, b'x'), frame(0x81, b'{}', mask=None), frame(0x89, b'', mask=None), frame(0x80, b'x'), frame(0, b'x'), frame(1, b'{') + frame(0x81, b'}'), frame(1, b'{') + frame(0x82, b'}'), frame(0x83, b''),
            frame(0x8b, b''), frame(0xc1, b'{}'), frame(0xa1, b'{}'), frame(0x91, b'{}'), frame(9, b''), frame(0x89, bytes(126)), frame(0x88, bytes(126)), text('{}' + ' ' * 4094), text('{}' + ' ' * 4095), text(' ' * 5000),
            frame(1, b' ' * 4000) + frame(0x80, b' ' * 97), frame(0x81, b'', length=1 << 63), frame(0x81, b'', length=1 << 40), b'\x81\xfe\0\5' + b'\1\2\3\4' + b'\0' * 5, b'\x81\xff' + bytes(7) + b'\5' + b'\1\2\3\4' + b'\0' * 5,
            frame(1, b'\xe2\x82') + frame(0x80, b'\xac'), frame(1, b'\xe2') + frame(0x80, b'x'), text('{"type":"ping"}'[:-1])]
    whole = [[end] for end in ends] + [[ping, end] for end in ends] + [[close_frame(), ping], [close_frame(), close_frame(1001)], [text('{'), ping]]
    for _ in range(count):
        whole.append([rng.choice(pieces) for _ in range(rng.randint(0, 6))] + [rng.choice(ends)])
    broken = []
    for _ in range(count // 2):
        changed = [bytearray(rng.choice(pieces + ends)) for _ in range(rng.randint(1, 4))]
        piece = rng.choice(changed)
        piece[rng.randrange(len(piece))] ^= 1 << rng.randrange(8)
        broken.append([bytes(piece) for piece in changed])
    return whole, broken


def frames_until_close(connection, patience=1.2):
    """The frames up to a close frame. A pause means that the server waits for more."""
    connection.settimeout(patience)
    seen = []
    try:
        while True:
            first, payload = read_frame(connection)
            seen.append((first, payload))
            if first == 0x88:
                connection.sendall(frame(0x88, payload[:2]))
                connection.settimeout(3)
                rest = connection.recv(1)
                seen.append('end' if not rest else 'more')
                return seen
    except TimeoutError:
        return [*seen, 'waits']
    except (EOFError, OSError):
        return [*seen, 'end']


def websocket_part(options, folder, report, rng):
    pair = Pair(options, folder)
    whole, broken = control_scripts(rng, options.count // 2)
    free, lock = list(BROKERS), threading.Lock()

    def run(job):
        pieces, apart = job
        with lock:
            broker = free.pop()

        def see(server):
            with server.websocket(broker[1], '/api/v1/connect') as connection:
                with contextlib.suppress(OSError):
                    for piece in pieces if apart else [b''.join(pieces)]:
                        connection.sendall(piece)
                        time.sleep(0.015)
                return frames_until_close(connection)

        if apart:
            known = ('after its closing frame the relay waits for that of the broker, not for any frame', lambda first, second: first[:-1] == second[:-1] and first[-2][0] == 0x88)
            # On a busy computer two frames can still arrive together, so a difference must repeat.
            for _ in range(3):
                results = pair.both(see)
                if results[0] == results[1]:
                    break
            report.compare('control channel, frame after frame', pieces, results, known=known)
        else:
            # The reference reads a whole packet before it answers the first message in it.
            known = ('frames in one packet are answered in their order, and the first fault counts',
                     lambda *found: all(items[-2][0] == 0x88 for items in found if items[-1] != 'waits') and found[0] != found[1])
            report.compare('control channel, all in one packet', pieces, pair.both(see), known=known)
        with lock:
            free.append(broker)

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        list(pool.map(run, [(script, True) for script in whole] + [(script, False) for script in whole + broken]))
    pair.stop()


def stream_scripts(rng, count):
    data = [frame(0x82, rng.randbytes(size)) for size in (0, 1, 5, 125, 126, 1000, 65535, 65536)]
    pieces = data + data[:6] + [frame(2, b'ab') + frame(0x80, b'cd'), frame(2, b'') + frame(0x89, b'q') + frame(0, b'x') + frame(0x80, b''), frame(0x89, b'ping'), frame(0x8a, b'')]
    ends = [close_frame(), close_frame(1001, b'bye'), close_frame(1011, b'no'), close_frame(4000), frame(0x88, b''), frame(0x88, b'x'), close_frame(1005), frame(0x81, b'text'), frame(0x81, b'\xff'), frame(1, b'x'),
            frame(0x82, b'x', mask=None), frame(0x80, b'x'), frame(0x83, b''), frame(0xc2, b'x'), frame(9, b''), frame(0x89, bytes(126)), frame(2, b'x') + frame(0x82, b'y'),
            frame(0x82, bytes(262144)) + close_frame(), frame(0x82, bytes(262145)), frame(0x82, b'', length=1 << 40), frame(2, bytes(200000)) + frame(0x80, bytes(70000))]
    scripts = ends + [data[2] + end for end in ends]
    for _ in range(count):
        scripts.append(b''.join(rng.choice(pieces) for _ in range(rng.randint(0, 5))) + rng.choice(ends))
    return scripts


def merged(frames):
    """Binary messages as one row of bytes: how they are cut is not a promise."""
    result = []
    for item in frames:
        if isinstance(item, tuple) and item[0] in (0x82, 2, 0x80, 0):
            if result and isinstance(result[-1], bytearray):
                result[-1] += item[1]
            else:
                result.append(bytearray(item[1]))
        else:
            result.append(item)
    return [item if not isinstance(item, bytearray) else (len(item), hashlib.sha256(item).hexdigest()) for item in result]


def stream_part(options, folder, report, rng):
    pair = Pair(options, folder)
    scripts = stream_scripts(rng, options.count // 4)
    jobs = [(script, [rng.randrange(len(script)) for _ in range(rng.choice((0, 0, 1, 4)))], rng.randbytes(rng.choice((0, 0, 10, 3000)))) for script in scripts]
    brokers = BROKERS[:WORKERS]
    channels = [[server.websocket(secret, '/api/v1/connect') for _, secret in brokers] for server in pair.servers]
    time.sleep(0.3)
    free, lock = list(range(len(brokers))), threading.Lock()

    def run(job):
        script, cuts, upload = job
        with lock:
            place = free.pop()
        broker, secret = brokers[place]

        def see(index):
            server = pair.servers[index]
            with server.tcp() as phone:
                phone.sendall(client_hello(f'{broker}.akdbx.link'))
                stream = server.websocket(secret, '/api/v1/stream/' + json.loads(read_frame(channels[index][place])[1])['stream'])
                with stream:
                    received = []
                    reader = threading.Thread(target=lambda: received.append(read_all(phone)))
                    reader.start()
                    hello = read_frame(stream)[1]
                    phone.sendall(upload)
                    got = b''
                    while len(got) < len(upload):
                        got += read_frame(stream)[1]
                    send_split(stream, script, cuts)
                    frames = merged(frames_until_close(stream, 2))
                reader.join()
                return len(hello) > 100 and got == upload, frames, received[0]

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            known = ('the parts of a message are passed on before its end', lambda first, second: first[:2] == second[:2] and second[2].startswith(first[2]) and first[1][-2][0] == 0x88)
            report.compare('stream frames', script[:200], list(pool.map(see, (0, 1))), known=known)
        with lock:
            free.append(place)

    with concurrent.futures.ThreadPoolExecutor(WORKERS // 2) as pool:
        list(pool.map(run, jobs))
    pair.stop()


# Limits and times

def timed(action):
    started = time.monotonic()
    result = action()
    return result, time.monotonic() - started


def same_time(first, second):
    return first[0] == second[0] and abs(first[1] - second[1]) < 0.45


# The reference closes the connection of the phone up to two seconds after the stream has ended.
SOONER = ('the phone is closed at once when its stream ends', lambda first, second: first[0] == second[0] and 0 < first[1] - second[1] < 2.3)


def times_part(options, folder, report, rng):
    """What ends a silent connection, and when."""
    short = {'CLIENT_HELLO_TIMEOUT': '0.7', 'STREAM_OPEN_TIMEOUT': '1.2', 'STREAM_FIRST_BYTE_TIMEOUT': '1.6', 'STREAM_IDLE_TIMEOUT': '2.2',
             'CONTROL_PING_INTERVAL': '0.9', 'CONTROL_PONG_TIMEOUT': '2.5', 'WS_PING_INTERVAL': '600'}
    pair = Pair(options, folder, short)
    broker, secret = BROKERS[0]
    name = f'{broker}.akdbx.link'

    def head(text):
        def see(server):
            with server.tls() as connection:
                connection.sendall(text)
                return answer_of(read_all(connection, 40))
        return see

    def hello(data):
        def see(server):
            with server.tcp() as phone:
                phone.sendall(data)
                return read_all(phone)
        return see

    def silent_channel(server):
        with server.websocket(BROKERS[1][1], '/api/v1/connect') as channel:
            return frames_until_close(channel, 10)

    def answering_channel(server):
        with server.websocket(BROKERS[2][1], '/api/v1/connect') as channel:
            seen = []
            for _ in range(4):
                seen.append(read_frame(channel))
                channel.sendall(frame(0x81, b'{"type":"pong"}'))
            return seen + frames_until_close(channel, 10)

    def pings_only(server):
        # The pings of WebSocket do not count as an answer.
        with server.websocket(BROKERS[3][1], '/api/v1/connect') as channel:
            for _ in range(3):
                channel.sendall(frame(0x89, b'x'))
                time.sleep(0.5)
            return [item for item in frames_until_close(channel, 10) if item != (0x8a, b'x')]

    def no_stream(server):
        with server.websocket(BROKERS[4][1], '/api/v1/connect') as channel, server.tcp() as phone:
            time.sleep(0.2)
            phone.sendall(client_hello(f'{BROKERS[4][0]}.akdbx.link'))
            opened = json.loads(read_frame(channel)[1])
            end = read_all(phone)
            late = server.websocket(BROKERS[4][1], '/api/v1/stream/' + opened['stream'])
            return sorted(opened), opened['type'], len(opened['stream']), end, late

    def stream(place, exchange):
        def see(server):
            with server.websocket(BROKERS[place][1], '/api/v1/connect') as channel, server.tcp() as phone:
                time.sleep(0.2)
                phone.sendall(client_hello(f'{BROKERS[place][0]}.akdbx.link'))
                stream_id = json.loads(read_frame(channel)[1])['stream']
                with server.websocket(BROKERS[place][1], '/api/v1/stream/' + stream_id) as socket_:
                    read_frame(socket_)
                    exchange(phone, socket_)
                    return merged(frames_until_close(socket_, 10)), read_all(phone)
        return see

    def nothing(phone, stream_):
        pass

    def phone_talks(phone, stream_):
        for _ in range(3):
            time.sleep(0.4)
            phone.sendall(b'x')

    def broker_answers(phone, stream_):
        stream_.sendall(frame(0x82, b'x'))

    def both_talk(phone, stream_):
        for _ in range(4):
            stream_.sendall(frame(0x82, b'x'))
            phone.sendall(b'y')
            time.sleep(0.8)

    def phone_ends(phone, stream_):
        stream_.sendall(frame(0x82, b'x'))
        time.sleep(0.2)
        phone.shutdown(socket.SHUT_WR)

    partial = b'GET /api/v1/health HTTP/1.1\r\nX'
    post = f'POST /api/v1/register HTTP/1.1\r\nHost: x\r\n'.encode()
    cases = {'half a head': head(partial), 'no head': head(b''), 'half a body': head(post + b'Content-Length: 50\r\n\r\nabc'),
             'half a chunk': head(post + b'Transfer-Encoding: chunked\r\n\r\n5\r\nab'),
             'no ClientHello': hello(b''), 'half a ClientHello': hello(client_hello(name)[:50]), 'half a TLS handshake': hello(client_hello(HOST)[:-2]), 'silent channel': silent_channel,
             'answering channel': answering_channel, 'pings only': pings_only, 'no stream': no_stream, 'silent stream': stream(5, nothing), 'phone talks': stream(6, phone_talks),
             'broker answers': stream(7, broker_answers), 'both talk': stream(8, both_talk), 'phone ends': stream(9, phone_ends)}

    def run(item):
        case, see = item
        report.compare('times', case, pair.both(lambda server: timed(lambda: see(server))), same_time, SOONER if 'stream' in case or 'phone' in case or 'talk' in case or 'answers' in case else None)

    with concurrent.futures.ThreadPoolExecutor(len(cases)) as pool:
        list(pool.map(run, cases.items()))
    pair.stop()


def limits_part(options, folder, report, rng):
    def dropped(server, data=b''):
        with server.tcp() as connection:
            with contextlib.suppress(OSError):
                connection.sendall(data)
            return read_all(connection, 0.6)

    def health(server):
        try:
            with server.tls() as connection:
                connection.sendall(b'GET /api/v1/health HTTP/1.1\r\n\r\n')
                return answer_of(read_all(connection))[0][0]
        except OSError:
            return 'refused'

    def register(server, body=b'{"protocol": 1}'):
        return ask(server, b'POST /api/v1/register HTTP/1.1\r\nContent-Length: %d\r\n\r\n%s' % (len(body), body))

    def held(count, data=b''):
        def see(server):
            connections = []
            for _ in range(count):
                connections.append(server.tcp())
                if data:
                    connections[-1].sendall(data)
                time.sleep(0.05)
            alive = [connection for connection in connections if not select.select([connection], [], [], 0.2)[0]]
            result = len(alive), dropped(server, client_hello('example.com')), health(server)
            for connection in connections:
                connection.close()
            time.sleep(0.3)
            return result, health(server)
        return see

    def streams(count, places):
        def see(server):
            channels = [server.websocket(BROKERS[place][1], '/api/v1/connect') for place in places]
            time.sleep(0.2)
            phones = []
            for number in range(count):
                phone = server.tcp()
                phone.sendall(client_hello(f'{BROKERS[places[number % len(places)]][0]}.akdbx.link'))
                phones.append(phone)
                time.sleep(0.05)
            alive = [not select.select([phone], [], [], 0.05)[0] for phone in phones]
            opened = [sum(1 for _ in iter(lambda: select.select([channel], [], [], 0.1)[0] and read_frame(channel), [])) for channel in channels]
            for connection in phones + channels:
                connection.close()
            return alive, opened
        return see

    def controls(count):
        def see(server):
            results = []
            connections = []
            for _ in range(count):
                try:
                    connections.append(server.tls())
                    results.append('open')
                except OSError:
                    results.append('refused')
            for connection in connections:
                connection.close()
            time.sleep(0.2)
            return results, health(server)
        return see

    def replaced(server):
        first = server.websocket(BROKERS[0][1], '/api/v1/connect')
        time.sleep(0.1)
        with server.websocket(BROKERS[0][1], '/api/v1/connect') as second:
            return frames_until_close(first, 3), frames_until_close(second, 0.5)

    def registrations(server):
        return [register(server), register(server, b'{"protocol": 1, "client": 5}'), register(server), register(server), register(server, b'{'), register(server, b'{}')]

    def budget(server):
        return [register(server), register(server), register(server), answer_of_health(server)]

    def answer_of_health(server):
        return ask(server, b'GET /api/v1/health HTTP/1.1\r\n\r\n')

    slow = {'CLIENT_HELLO_TIMEOUT': '20'}
    rates = {'CONN_RATE_PER_IP': '0.1', 'CONN_BURST_PER_IP': '4', 'CONTROL_CONN_RATE_PER_IP': '0.1', 'CONTROL_CONN_BURST_PER_IP': '3'}
    cases = [('handshakes per address', slow | {'MAX_HANDSHAKES_PER_IP': '3'}, held(5)), ('handshakes in total', slow | {'MAX_PENDING_HANDSHAKES': '3'}, held(5)),
             ('rate without a name', slow | rates, lambda server: held(9)(server)[0][0]),
             ('rate of the control name', rates, lambda server: [health(server) for _ in range(6)]),
             ('rate of other names', rates, lambda server: [dropped(server, client_hello('example.com')) for _ in range(6)] + [health(server)]),
             ('streams per broker', {'MAX_STREAMS_PER_BROKER': '2'}, streams(4, [0])), ('streams per broker, two brokers', {'MAX_STREAMS_PER_BROKER': '2'}, streams(6, [0, 1])),
             ('streams in total', {'MAX_STREAMS_TOTAL': '3'}, streams(6, [0, 1])), ('streams per address', {'MAX_STREAMS_PER_IP': '3'}, streams(6, [0, 1])),
             ('control connections per address', {'MAX_CONTROL_CONNECTIONS_PER_IP': '3'}, controls(5)), ('control connections in total', {'MAX_CONTROL_CONNECTIONS': '3'}, controls(5)),
             ('replaced channel', {}, replaced), ('registrations per address', {'REGISTRATIONS_PER_IP_DAY': '2'}, registrations),
             ('registration budget', {'CERT_BUDGET': str(len(BROKERS) + 2)}, budget)]

    def run(item):
        number, (case, settings, see) = item
        pair = Pair(options, folder / str(number), settings)

        def equal(first, second):
            return first == second or (isinstance(first, list) and len(first) == len(second) and
                                       all(a == b or isinstance(a, tuple) and same_answer(a, b) for a, b in zip(first, second)))
        report.compare('limits', case, pair.both(see), equal)
        pair.stop()

    folder.mkdir()
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        list(pool.map(run, enumerate(cases)))


# The state

def dump(path):
    """The schema, and the rows without what is random: the type of each value, and values that must be equal."""
    with contextlib.closing(sqlite3.connect(path)) as db:
        schema = db.execute('SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name').fetchall()
        modes = [db.execute(f'PRAGMA {name}').fetchone() for name in ('journal_mode', 'user_version', 'application_id', 'page_size', 'encoding', 'auto_vacuum')]
        rows = {}
        for table, column in (('brokers', 'client'), ('certificates', 'broker_id'), ('acme_txt_markers', 'name'), ('meta', 'key')):
            names = [name for _, name, *_ in db.execute(f'PRAGMA table_info({table})')]
            types = ', '.join(f'typeof({name})' for name in names)
            shown = {'brokers': 'client, has_certificate, length(secret_hash), length(id)', 'certificates': 'first_time', 'acme_txt_markers': 'length(name)', 'meta': 'substr(key, 1, 17)'}
            rows[table] = sorted(db.execute(f'SELECT {types}, {shown[table]} FROM {table}').fetchall(), key=str)
        return schema, modes, rows


def tables(report, part, pair):
    report.compare(part, 'database', [dump(server.folder / 'relay.sqlite3') for server in pair.servers])


def files(folder):
    skipped = ('-wal', '-shm')
    return {path.name: oct(stat.S_IMODE(path.stat().st_mode)) for path in sorted(folder.iterdir()) if not path.name.endswith(skipped)}


def state_part(options, folder, report, rng):
    """One server goes on with the state of the other, in both directions."""
    settings = LARGE | QUIET

    def certificate(server, name, secret):
        body = json.dumps({'csr': csr_pem(make_csr(name))}).encode()
        context = ssl.create_default_context(cadata=server.services[0].ca.pem.decode())
        data = f'POST /api/v1/certificate HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {secret}\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body
        lines, value = ask(server, data, context=context)
        if value.get('certificate', [[]])[0] == [name]:
            value['certificate'][0] = 'the name of the broker'
        return lines, value

    def plain(server, data):
        return ask(server, data, context=ssl.create_default_context(cadata=server.services[0].ca.pem.decode()))

    def raw(server, data):
        with server.tls(ssl.create_default_context(cadata=server.services[0].ca.pem.decode())) as connection:
            connection.sendall(data)
            return json.loads(read_all(connection).partition(b'\r\n\r\n')[2])

    def start(program, state, services):
        server = Server(program, state, settings, managed=True, services=services)
        server.services = services
        return server

    def info(server, secret):
        found = plain(server, f'GET /api/v1/broker HTTP/1.1\r\nAuthorization: Bearer {secret}\r\n\r\n'.encode())
        return found[0], {key: value for key, value in found[1].items() if key not in ('public_port', 'relay_url')}

    def run(order):
        programs = [getattr(options, name) for name in order]
        dns = FakeCloudflare().start()
        services = (FakeACME(dns).start(), dns)
        base = folder / '-'.join(order)
        state = base / 'state'
        steps = []
        first = start(programs[0], state, services)
        first.wait('installed a control certificate')
        body = b'{"protocol": 1, "client": "akdbx \\u4e2d"}'
        brokers = [raw(first, b'POST /api/v1/register HTTP/1.1\r\nContent-Length: %d\r\n\r\n%s' % (len(body), body)) for _ in range(3)]
        steps.append(certificate(first, brokers[0]['name'], brokers[0]['secret']))
        # A record that the first server cannot remove is left to the second.
        dns.fail_delete = True
        steps.append(certificate(first, brokers[1]['name'], brokers[1]['secret']))
        first.wait('could not remove an ACME TXT record')
        dns.fail_delete = False
        steps.append(('left', len(dns.records)))
        steps.append(('exit', first.stop()))
        steps.append(('files', files(state), dump(state / 'relay.sqlite3')))
        key, chain = ((state / name).read_bytes() for name in ('control-key.pem', 'control-chain.pem'))
        accounts = services[0].new_account_calls
        for number, program in enumerate((programs[1], programs[0])):
            orders = len(services[0].orders)
            server = start(program, state, services)
            for broker in brokers:
                found = info(server, broker['secret'])
                steps.append((found[0], found[1]['name'] == broker['name']))
            steps.append(('records', len(dns.records), 'orders', len(services[0].orders) - orders))
            for broker in brokers[number:number + 2]:
                steps.append(certificate(server, broker['name'], broker['secret']))
            steps.append(('exit', server.stop(), files(state), dump(state / 'relay.sqlite3')))
            steps.append(('same key', (state / 'control-key.pem').read_bytes() == key, (state / 'control-chain.pem').read_bytes() == chain,
                          'accounts', services[0].new_account_calls - accounts, len(services[0].accounts)))
        for service in services:
            service.stop()
        return steps

    folder.mkdir()
    orders = [('reference', 'reference'), ('reference', 'new'), ('new', 'reference'), ('new', 'new')]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        results = list(pool.map(run, orders))
    for order, steps in zip(orders[1:], results[1:]):
        for number, (expected, found) in enumerate(zip(results[0], steps, strict=True)):
            report.compare('state of the other server', (order, number), (expected, found))
    # A state from an older version, and files that a start must refuse or repair.
    old = folder / 'old.sqlite3'
    with contextlib.closing(sqlite3.connect(old)) as db:
        db.executescript("CREATE TABLE acme_txt (record_id TEXT PRIMARY KEY, created_at REAL NOT NULL); INSERT INTO acme_txt VALUES ('r1', 5.0), ('r2', 6.5);")
    dumps = []
    for name in NAMES:
        state = folder / f'old-{name}'
        state.mkdir(mode=0o700)
        shutil.copy(old, state / 'relay.sqlite3')
        server = Server(getattr(options, name), state, settings)
        server.stop()
        dumps.append(dump(state / 'relay.sqlite3'))
    report.compare('state of the other server', 'an old table', dumps)


def logs_part(options, folder, report, rng):
    """The log lines of the same requests, without what is random."""
    pair = Pair(options, folder, {'CONTROL_PONG_TIMEOUT': '0.6', 'CONTROL_PING_INTERVAL': '0.2'}, services=True)
    broker, secret = BROKERS[0]
    body = json.dumps({'csr': csr_pem(make_csr(f'{broker}.akdbx.link'))}).encode()

    def see(server):
        ask(server, b'POST /api/v1/register HTTP/1.1\r\nContent-Length: 15\r\n\r\n{"protocol": 1}')
        for _ in range(2):
            ask(server, f'POST /api/v1/certificate HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {secret}\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body)
        with server.websocket(secret, '/api/v1/connect') as channel:
            frames_until_close(channel, 3)
        server.stop()
        text = server.log()
        for private in (secret, broker, body[100:140].decode(), 'cf-test-token'):
            if private in text:
                return f'the log has {private}'
        lines = [line for line in text.splitlines() if not re.match(r'(DEBUG|INFO) (asyncio|acme|urllib3|websockets|httpx)', line)]
        return [re.sub(r'port \d+|relay \d+\.\d+\.\d+', 'N', line) for line in lines]

    report.compare('log lines', 'one run', pair.both(see))
    for services in pair.services:
        for service in services:
            service.stop()


PARTS = {'settings': settings_part, 'api': api_part, 'clients': clients_part, 'certificates': certificate_part, 'hello': hello_part, 'websocket': websocket_part,
         'stream': stream_part, 'times': times_part, 'limits': limits_part, 'state': state_part, 'logs': logs_part}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--program', dest='new', default=str(ROOT / 'target/release/akdbx-relay'))
    parser.add_argument('--reference', default=str(Path(sys.executable).parent / 'akdbx-relay'))
    parser.add_argument('--seed', type=int, default=random.randrange(1 << 32))
    parser.add_argument('--count', type=int, default=400, help='random cases for each part')
    parser.add_argument('--show', type=int, default=12, help='differences to print')
    parser.add_argument('parts', nargs='*', choices=[[], *PARTS], help='only these parts')
    options = parser.parse_args()
    version = subprocess.run([options.new, '--version'], capture_output=True, text=True, check=True).stdout.split()[1]
    TRACES.extend([REFERENCE_VERSION, version])
    report = Report()
    print('seed', options.seed, flush=True)
    with tempfile.TemporaryDirectory() as temporary:
        for name in options.parts or PARTS:
            started = time.monotonic()
            PARTS[name](options, Path(temporary) / name, report, random.Random(f'{options.seed} {name}'))
            print(f'{name}: {time.monotonic() - started:.1f} s', flush=True)
    for part, count in report.counts.items():
        print(f'{part}: {count} cases, {sum(1 for found in report.differences if found[0] == part)} different')
    for (part, reason), count in report.explained.items():
        print(f'{part}: {count} explained: {reason}')
    for part, case, first, second in report.differences[:options.show]:
        place, first, second = where(first, second)
        print(f'\n{part}: {str(case)[:300]}\n  at {place or 'the top'}\n  reference: {str(first)[:300]}\n  new:       {str(second)[:300]}')
    return bool(report.differences)


if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Send the same requests to both site-access servers on local ports, and compare every byte of the answers.

At the end the servers change databases, so that each reads what the other wrote. Run it with the Python
implementation and this folder on the path:
    python tools/site_access_server_interop.py target/debug/examples/site_access_server [records] [seed]
"""
import collections
import datetime
import json
import random
import re
import socket
import subprocess
import sys
import tempfile
import time
import warnings
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import site_access_interop as inputs
from akdbx import __version__
from akdbx import site_access as schema
from akdbx import site_access_server as server


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


class Servers:
    def __init__(self, program, folder):
        self.commands = [[sys.executable, '-m', 'akdbx.site_access_server'], [program]]
        self.paths = [folder / 'one.sqlite3', folder / 'two.sqlite3']
        self.log = open(folder / 'log', 'wb')
        self.failures = self.requests = 0
        self.statuses = collections.Counter()
        self.start()

    def start(self):
        self.ports = [free_port(), free_port()]
        self.running = [subprocess.Popen([*command, '--db', str(path), '--listen', f'127.0.0.1:{port}'], stderr=self.log)
                        for command, path, port in zip(self.commands, self.paths, self.ports, strict=True)]
        for port in self.ports:
            for _ in range(200):
                try:
                    socket.create_connection(('127.0.0.1', port), 1).close()
                    break
                except OSError:
                    time.sleep(.05)

    def stop(self):
        for process in self.running:
            process.terminate()
            process.wait()

    def swap(self):
        self.stop()
        self.paths.reverse()
        self.start()

    def send(self, data):
        """The two answers to one request, without the time and the version."""
        streams = [socket.create_connection(('127.0.0.1', port), 20) for port in self.ports]
        answers = []
        for stream in streams:
            try:
                stream.sendall(data)
                stream.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        for stream in streams:
            answer = b''
            try:
                while part := stream.recv(65536):
                    answer += part
            except OSError:  # The server closed the connection with data unread.
                pass
            stream.close()
            answers.append(answer)
        python, other = (re.sub(rb'\r\nDate: [A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT\r\n', b'\r\nDate\r\n', a)
                         for a in answers)
        # The two versions can differ, and the length of the body with them.
        if b'"version"' in python:
            python, other = (re.sub(rb'\\?"version\\?": \\?"[0-9.]+\\?"|Content-Length: \d+', b'', a) for a in (python, other))
        self.requests += 1
        self.statuses[python[9:12].decode('ascii', 'replace') if python.startswith(b'HTTP/') else 'bare' if python else 'none'] += 1
        if python != other:
            self.failures += 1
            if self.failures <= 10:
                at = next((i for i, (a, b) in enumerate(zip(python, other)) if a != b), min(len(python), len(other)))
                print(data[:300], '\n  python:', python[max(0, at - 80):at + 200], '\n  other: ', other[max(0, at - 80):at + 200])
        return python

    def post(self, path, body, address, method='POST'):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        head = f'{method} {path} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {address}\r\nContent-Length: {len(data)}\r\n\r\n'
        return self.send(head.encode() + data)

    def get(self, path, address):
        return self.send(f'GET {path} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {address}\r\n\r\n'.encode())


class Address:
    """A new client address after a number of requests, so that the limits do not stop the comparison."""

    def __init__(self, uses):
        self.uses, self.count = uses, 0

    def __str__(self):
        self.count += 1
        return f'10.0.{self.uses}.{self.count // self.uses}'


def sign(key, payload, domain):
    public = key.public_key().public_bytes_raw()
    signature = key.sign(domain + schema.canonical_json(payload))
    return {'payload': payload, 'public_key': schema.b64(public), 'signature': schema.b64(signature)}


def payload(rng, name, value):
    return {'v': 1, name: value, 'nonce': rng.randbytes(16).hex(), 'submitted_at': int(time.time())}


SITES = ['example.com', 'npmjs.com', 'shop.co.uk']


def near(rng, base):
    """A setup close to the base, so that setups repeat."""
    setup = json.loads(json.dumps(base))
    for group, name, values in rng.sample([
            ('automation', 'devtools_port', ['open', 'closed']), ('network', 'ip_type', ['residential', 'datacentre', 'datacenter']),
            ('browser', 'major_version', [150, 151]), ('behaviour', 'navigation', ['direct_url', 'home_then_click']),
            ('browser', 'launch_flags', [[], ['no_sandbox']])], 2):
        if group in setup and name in setup[group]:
            old, setup[group][name] = setup[group][name], rng.choice(values)
            try:
                schema.validate_setup(setup, partial=True)
            except schema.RecordError:
                setup[group][name] = old
    return setup


def stored(rng, bases):
    today = datetime.datetime.now(datetime.timezone.utc).date()
    while True:
        record = inputs.record(rng, near(rng, rng.choice(bases)))
        if 'date' in record and record['date'] in ('2026-07-28', '2024-01-01'):
            record['date'] = str(today - datetime.timedelta(days=rng.randrange(6)))
        if record.get('site') == 'example.com':
            record['site'] = rng.choice(SITES)
        if rng.random() < .6 and isinstance(record.get('outcome'), dict) and isinstance(record.get('check'), dict):
            record['check'] = {**record['check'], 'challenge': 'none', 'message': 'none'}
            record['outcome'] = {'result': 'passed', 'task_completed': rng.choice(['yes', 'no']), 'task_blocker': 'none'}
        try:
            schema.validate_record(record)
        except schema.RecordError:
            if rng.random() < .9:
                continue
        return record


def records(servers, rng, count, bases):
    keys = [Ed25519PrivateKey.from_private_bytes(rng.randbytes(32)) for _ in range(8)]
    writer = Address(40)
    sent = []
    for number in range(count):
        key = keys[number % 8]
        body = sign(key, payload(rng, 'record', stored(rng, bases)), server.SIGNATURE_DOMAIN)
        answer = servers.post('/v1/attempts', body, writer)
        if found := re.search(rb'"record_id": "([0-9a-f]{16})"', answer):
            sent.append((key, found[1].decode()))
        if number % 9 == 0:
            servers.post('/v1/attempts', body, writer)
        if number % 7 == 0:
            again = payload(rng, 'record', body['payload']['record'])
            servers.post('/v1/attempts', sign(key, again, server.SIGNATURE_DOMAIN), writer)
        if number % 10 == 0 and sent:
            key, name = rng.choice(sent)
            for ids in ([name], [name], [name, '0' * 16], [], [name, name], ['x'], 'x', [name.upper()], [name] * 21):
                servers.post('/v1/withdraw', sign(key, payload(rng, 'withdraw', ids), server.WITHDRAW_DOMAIN), writer)
    # Damaged requests.
    good = payload(rng, 'record', stored(rng, bases))
    for change in [{'v': 1.0}, {'v': True}, {'v': 2}, {'v': '1'}, {'nonce': 'x' * 32}, {'nonce': 'A' * 32}, {'nonce': '0' * 32 + '\n'},
                   {'nonce': 5}, {'submitted_at': 1.5}, {'submitted_at': True}, {'submitted_at': 0}, {'submitted_at': -5},
                   {'submitted_at': float(int(time.time()))}, {'submitted_at': int(time.time()) - 700},
                   {'submitted_at': int(time.time()) + 700}, {'extra': 1}, {'record': None}]:
        for domain in (server.SIGNATURE_DOMAIN, server.WITHDRAW_DOMAIN):
            body = sign(keys[0], {**good, 'nonce': rng.randbytes(16).hex(), **change}, domain)
            servers.post('/v1/attempts', body, writer)
            servers.post('/v1/withdraw', body, writer)
    for change in [{'signature': 'x'}, {'signature': schema.b64(bytes(64))}, {'public_key': schema.b64(bytes(32))}, {'public_key': 5},
                   {'payload': 1}, {'more': 1}]:
        body = {**sign(keys[0], good, server.SIGNATURE_DOMAIN), **change}
        servers.post('/v1/attempts', body, writer)
        servers.post('/v1/withdraw', body, writer)
    for number in range(8):  # New installs of one client.
        key = Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))
        record = {**stored(rng, bases), 'site': SITES[0]}
        servers.post('/v1/attempts', sign(key, payload(rng, 'record', record), server.SIGNATURE_DOMAIN), '10.9.9.9')


def lookups(servers, rng, bases):
    reader = Address(200)
    for site in [*SITES, 'none.com', 'www.npmjs.com', 'https://npmjs.com/x', 'co.uk', '', 'b%C3%BCcher.de', 'b%FCcher.de', '%', 'a%2']:
        for tail in ['', '?action=sign_in', '?action=sign_up&attempts=5', '?action=checkout&attempts=50', '?action=sign_in&attempts=51',
                     '?action=sign_in&attempts=-1', '?action=sign_in&attempts=', '?action=sign_in&action=sign_up', '?action=x',
                     '?action=sign_in&action=', '/?action=sign%5Fin', '?action=sign_in&attempts=%D9%A3', '?attempts=2&action=sign_in&x',
                     '?action=sign_in&attempts=3&attempts=2', '?action=sign_in&attempts=' + '9' * 40, '?action=sign_in#x', '?action=sign_in+']:
            servers.get('/v1/sites/' + site + tail, reader)
    for path in ['/', '//', '/healthz', '/healthz/', '/v1/schema', '/v1/stats', '/v1/sites', '/v1/sites?limit=1', '/v1/sites?limit=0',
                 '/v1/sites?limit=x', '/v1/sites?limit=99999999999999999999999', '/v1/sites?vendor=datadome', '/v1/sites?vendor=x',
                 '/v1/sites?vendor=', '/mcp', '/x', '/v1/lookup', '*', 'http://host/healthz', 'http://[bad/healthz', '///healthz',
                 '/v1/sites/', '/healthz?a=%zz', '/healthz;x', '/v1//stats', 'x:y', '/<b>&']:
        for method in ['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'TRACE', "O'<x>", 'get']:
            servers.send(f'{method} {path} HTTP/1.1\r\nX-Forwarded-For: {reader}\r\n\r\n'.encode())
    defaults = [None, {}, *bases, *(near(rng, base) for base in bases for _ in range(4)), *(inputs.good_setup(rng, True) for _ in range(6)),
                *(inputs.setup(rng, True) for _ in range(6)), [], 'x', 0, False]
    for default in defaults:
        for site in SITES:
            for action in schema.ACTIONS:
                body = {'site': site, 'action': action, 'default_setup': default, 'attempts': rng.choice([0, 0, 2, 50])}
                servers.post('/v1/lookup', body, reader)
        arguments = {'site': SITES[0], 'action': 'sign_in', 'default_setup': default}
        servers.post('/mcp', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                              'params': {'name': 'lookup_site', 'arguments': arguments}}, reader)
    odd = [None, True, False, 0, 0.0, 1, 1.5, '', 'x', [], [1], {}, {'a': 1}]
    for value in odd:
        servers.post('/v1/lookup', value, reader)
        for name in ('site', 'action', 'default_setup', 'attempts', 'other'):
            servers.post('/v1/lookup', {'site': 'npmjs.com', 'action': 'sign_in', name: value}, reader)
        for message in [value, {'jsonrpc': '2.0', 'method': value, 'id': 1}, {'jsonrpc': value, 'method': 'ping', 'id': 1},
                        {'jsonrpc': '2.0', 'method': 'ping', 'id': value}, *(
                            {'jsonrpc': '2.0', 'method': method, 'id': 'a', 'params': value} for method in ('initialize', 'tools/call')),
                        *({'jsonrpc': '2.0', 'method': 'tools/call', 'id': 1, 'params': {'name': name, 'arguments': value}} for name in
                          ('lookup_site', 'list_sites', 'get_schema', 'get_stats', "it's", 'x\n')),
                        *({'jsonrpc': '2.0', 'method': 'tools/call', 'id': 1, 'params': {'name': 'list_sites', 'arguments': {name: value}}}
                          for name in ('vendor', 'limit', 'site'))]:
            servers.post('/mcp', message, reader)
    for message in [{'method': 'ping', 'jsonrpc': '2.0'}, {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'},
                    {'jsonrpc': '2.0', 'id': 2, 'method': 'no\tne'},
                    *({'jsonrpc': '2.0', 'id': 2, 'method': 'initialize', 'params': {'protocolVersion': version}}
                      for version in [*server.MCP_PROTOCOLS, '2020-01-01', None, 5])]:
        servers.post('/mcp', message, reader)
    for body in [b'{', b'\xef\xbb\xbf{"site": "npmjs.com", "action": "sign_in"}', b'\xff', b'{"action": 1, "action": 2}',
                 b'{"site": "npmjs.com", "x": {"action": 1, "b": "\\"", "\\u0061ction" : 2}}', b'[{"action": 1}, {"action": 1}]',
                 b'{"site": "npmjs.com", "action": "sign_in", "site": "example.com"}', b'{"a": ["action", "action"], "action": "action"}',
                 b' {"site":"npmjs.com","action":"sign_in"}\n ', b'{"site":"npmjs.com","action":"sign_in"} x', b'"action"', b'1 2',
                 b'{"site":"npmjs.com","action":"sign_in","attempts":1e0}', b'x' * 65537, b' ' * 65534 + b'{}']:
        servers.post('/v1/lookup', body, reader)
        servers.post('/mcp', body, reader)


def raw_requests(servers):
    """Requests with unusual lines and headers."""
    body = b'{"site":"npmjs.com","action":"sign_in"}'
    size = str(len(body)).encode()
    lines = [b'GET /healthz', b'GET /mcp', b'GET /v1/stats/x', b'POST /healthz', b'GET', b'', b'\r\n', b'GET / HTTP/2.0', b'GET / HTTP/1.x', b'GET / http/1.0',
             b'GET / HTTP/1', b'GET / HTTP/1.1.1', b'GET / HTTP/0.9', b'HEAD / HTTP/0.9', b'GET / x HTTP/1.0', b'GET / HTTP/1.99999999999',
             b'GET / HTTP/01.0', b'GET /healthz\xa0HTTP/1.0', b'  GET   /healthz   HTTP/1.0  ', b'GET /\xe9 HTTP/1.0', b'F\xe9\x81 / HTTP/1.0',
             b'GET /' + b'a' * 65500 + b' HTTP/1.0', b'GET /' + b'a' * 65600 + b' HTTP/1.0', b'GET /healthz?' + b'a' * 3000 + b' HTTP/1.0']
    for line in lines:
        servers.send(line + b'\r\n\r\n')
        servers.send(line + b'\n\n')
        servers.send(line)
    post = b'POST /v1/lookup HTTP/1.0\r\n'
    for head in [b'Content-Length: ' + size, b'content-length:' + size, b'CONTENT-LENGTH: \t+' + size + b' ', b'Content-Length: 3_9', b'Content-Length: _39',
                 b'Content-Length: 39x', b'Content-Length: -1', b'Content-Length: 0', b'Content-Length:', b'Content-Length: 999999999999999999999999',
                 b'Content-Length: ' + b'9' * 5000, b'Content-Length: 65537', b'Content-Length: 38', b'Content-Length: 65536',
                 b'Content-Length : ' + size, b' Content-Length: ' + size, b'X: a\r\n Content-Length: ' + size, b'X: a\rContent-Length: ' + size,
                 b'X: a\nContent-Length: ' + size, b'bad line\r\nContent-Length: ' + size, b': x\r\nContent-Length: ' + size,
                 b'From me\r\nContent-Length: ' + size, b'X: 1\r\nFrom me\r\nContent-Length: ' + size, b'Content-Length:\r\n ' + size,
                 b'Content-Length: ' + size + b'\r\nContent-Length: 5', b'Content-Length: 3\r\n 9', b'X\xe9: a\r\nContent-Length: ' + size,
                 b'X\x01: a\r\nContent-Length: ' + size, b'Transfer-Encoding: chunked\r\nContent-Length: ' + size, b'Transfer-Encoding:\r\nContent-Length: ' + size,
                 b'X: y\r\n' * 98 + b'Content-Length: ' + size, b'X: y\r\n' * 99 + b'Content-Length: ' + size, b'X: y\r\n' * 100 + b'Content-Length: ' + size,
                 b'X: ' + b'a' * 65531 + b'\r\nContent-Length: ' + size, b'X: ' + b'a' * 65600 + b'\r\nContent-Length: ' + size]:
        servers.send(post + head + b'\r\n\r\n' + body)
    # The limit counts per forwarded address.
    for address in [b'10.1.1.1', b' 10.1.1.1 , 10.1.1.2', b'\xa010.1.1.1', b',x', b'']:
        for _ in range(3 if address != b'10.1.1.1' else 238):
            servers.send(b'GET /healthz HTTP/1.0\r\nx-forwarded-for: ' + address + b'\r\n\r\n')


def main():
    warnings.simplefilter('ignore')
    program = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    bases = [inputs.good_setup(rng) for _ in range(3)]
    with tempfile.TemporaryDirectory() as folder:
        servers = Servers(program, Path(folder))
        try:
            records(servers, rng, count, bases)
            lookups(servers, rng, bases)
            raw_requests(servers)
            servers.swap()
            records(servers, rng, count // 4, bases)
            lookups(servers, rng, bases)
        finally:
            servers.stop()
    print('answers:', dict(sorted(servers.statuses.items())))
    print(f'{servers.requests} requests, {servers.failures} differences (reference version {__version__})')
    return servers.failures != 0


if __name__ == '__main__':
    sys.exit(main())

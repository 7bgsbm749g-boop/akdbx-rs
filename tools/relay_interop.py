#!/usr/bin/env python3
"""Compare the relay, identity, codename and trust file code of both implementations.

Run it with the Python implementation and its tests folder on PYTHONPATH:
    python tools/relay_interop.py [count] [seed]
It uses synthetic values, temporary folders and a relay on 127.0.0.1 only.
"""
import datetime
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unicodedata
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from akdbx import broker_identity, broker_name, client_trust, local_https, relay
from relay_fakes import CA, FakeRelay, now, phone_request

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = ROOT / 'target' / 'debug' / 'examples' / 'relay_values'
HOSTS = ['relay.akdbx.link', 'Relay.AKDBX.Link', 'localhost', 'LOCALHOST', '127.0.0.1', '127.1', '192.0.2.1', '1.2.3.4.5', '[::1]', '[2001:DB8::1]',
         '[1.2.3.4]', '[::ffff:1.2.3.4]', 'node.ts.net', 'node', 'a..b', 'a.b.', '-a.b.c', 'a-.b.c', 'a_b.c.d', 'bücher.example.de', 'xn--bcher-kva.example.de',
         'a' * 63 + '.b.c', 'a' * 64 + '.b.c', '.'.join(['a' * 60] * 4) + '.example', '.'.join(['a' * 60] * 4) + '.example12', '', 'İ.b.c', 'K.b.c', 'a b.c.d']
SCHEMES = ['https://'] * 8 + ['http://', 'HTTPS://', '//', '', 'https:/', ' https://', 'https:', 'ftp://']
PORTS = ['', '', '', ':443', ':8443', ':9443', ':1023', ':1024', ':65535', ':65536', ':0', ':', ':x', ':٣', ':0443', ':-1']
USERS = [''] * 12 + ['u@', 'u:p@', '@']
RESTS = ['', '', '', '/', '//', '/a', '?', '?q', '#', '#f', '/?', ' ', '\n', '\\']
LETTERS = ('aZé١Ⅷ ٠ß€!-_"\\\u0301\u0308\u20e3\ufe0f\ufe0e\u200b\u200d\u202e\u2028\u00a0\u3000\t\n\x00\x1c\u2800\u3164\u034f\u17b4\u180b\u180f\ufe00\U0001f5a5\U0001d159\U000e0100'
           '\u094d\u0915\u0e34\u1100\u1161\u11a8가\u115f\u0344\u212b\ufb1d\ue000\U0010ffff')


def error_of(function, *args):
    try:
        return function(*args)
    except Exception as exc:
        return {'error': str(exc)}


def endpoint(url):
    try:
        found = relay.Endpoint.parse(url)
    except ValueError:
        return None
    return [found.url, found.host, found.port, found.domain]


def local(value, port):
    result = error_of(local_https.local_origin, value, port)
    # The text of a failed urlsplit is not one of the module's own.
    if isinstance(result, dict) and 'unlock origin' not in result['error']:
        return {'error': 'unlock origin must be an HTTPS origin without path, query or credentials'}
    return list(result) if isinstance(result, tuple) else result


def validity(start, end):
    zone = datetime.timezone.utc
    info = relay.CertificateInfo(datetime.datetime.fromtimestamp(start, zone), datetime.datetime.fromtimestamp(end, zone))
    return [info.renew_at.timestamp(), [list(item) for item in info.as_dict().items()]]


def trust(text):
    descriptor = os.memfd_create('trust')
    os.write(descriptor, text.encode())
    os.lseek(descriptor, 0, os.SEEK_SET)
    with mock.patch.object(client_trust, 'path_for', lambda uid: Path('/etc/x.json')), \
            mock.patch.object(client_trust, '_open_root_owned', lambda path: descriptor):
        found = error_of(client_trust.load, 1000)
    return found if 'error' in found else [found['broker_uid'], str(found['socket']), found['unlock_origin'],
                                          str(found['capture_socket'])]


EXPECTED = {
    'endpoint': endpoint, 'local': local, 'validity': validity, 'trust': trust, 'wait': relay.wait_text,
    'origin': lambda value: error_of(broker_identity.canonical_origin, value),
    'codename': lambda value: error_of(broker_name.check, value),
    'file': broker_identity.file_name,
    'pipe': lambda pipe, default: broker_identity.file_name(pipe, windows=True, default_pipe=default),
    'verify': lambda message, key: error_of(broker_identity.verify_message, message, key),
}


def ask(calls):
    text = ''.join(json.dumps(call) + '\n' for call in calls)
    output = subprocess.run([PROGRAM], input=text, capture_output=True, text=True, check=True).stdout
    return [json.loads(line) for line in output.splitlines()]


def address(rng):
    value = ''.join(rng.choice(part) for part in (SCHEMES, USERS, HOSTS, PORTS, RESTS))
    if rng.random() < .1:
        place = rng.randrange(len(value) + 1)
        value = value[:place] + rng.choice(LETTERS) + value[place + rng.randrange(2):]
    return value


def messages(rng, count):
    """Identity messages, most of them with one change."""
    fixture = json.loads((Path(sys.modules['relay_fakes'].__file__).parent / 'origin_statement_fixture.json').read_text())
    good = [value for value in fixture.values() if isinstance(value, dict)]
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    values = [None, True, 0, 1, 1.0, 2, 2 ** 53 - 1, 2 ** 53, -1, '', 'x', [], {}, 'https://localhost', 'https://localhost:443', '1']
    for _ in range(count):
        message = json.loads(json.dumps(rng.choice(good)))
        kind = rng.randrange(6)
        target = message if rng.random() < .5 else message['statement']
        name = rng.choice(list(target))
        if kind == 1:
            target[name] = rng.choice(values)
        elif kind == 2:
            del target[name]
        elif kind == 3:
            target['extra'] = 1
        elif kind in (4, 5) and isinstance(target[name], str):
            # Also the last letter, which holds bits of no byte.
            place = rng.choice([-1, rng.randrange(len(target[name]))]) % len(target[name])
            target[name] = target[name][:place] + rng.choice(alphabet) + target[name][place + 1:]
        yield ['verify', message, rng.choice([None, fixture['first']['public_key']])]


def trust_files(rng, count):
    good = {'version': 1, 'broker_uid': 990, 'socket': '/run/akdbx-a/akdbx.sock'}
    values = [None, True, 0, 1, 1.0, 2, -1, 1000, 1001, 2 ** 32 - 1, '', 'x', [], '/', '/a', '/a/', '/a/..', '/a/.', '/a//b/./c', '/a\0b', '/u', '/run/agentic-kdbx.sock']
    for _ in range(count):
        value = dict(good)
        for _ in range(rng.randrange(3)):
            name = rng.choice(['version', 'broker_uid', 'socket', 'capture_socket', 'unlock_origin', 'unlock_origin', 'extra'])
            value[name] = address(rng) if name == 'unlock_origin' and rng.random() < .9 else rng.choice(values)
        yield ['trust', rng.choice(['', '', '', '', '', '', '{', '\ufeff', ' ']) + json.dumps(value)]


def paths(root):
    (root / 'real' / 'deep').mkdir(parents=True)
    for name, target in {'link': 'real', 'far': str(root / 'real' / 'deep'), 'chain': 'link/deep', 'loop': 'loop', 'a': 'b', 'b': 'a/x',
                         'up': '../' + root.name + '/link', 'dangling': 'missing/part', 'dot': './real/.'}.items():
        (root / name).symlink_to(target)
    for first in ('link', 'far', 'chain', 'loop', 'a', 'b', 'up', 'dangling', 'dot', 'real', 'none', '.', '..', ''):
        for rest in ('', '/', '/s', '/../s', '/../../s', '/deep/../s', '//./s', '/loop/s', '/../chain/s', '/../loop/../s'):
            yield ['file', f'{root}/{first}{rest}']
    yield from (['file', name] for name in ('s', './s', '../s', '/', '//s', '/..'))


def compare(rng, count, folder):
    calls = [['endpoint', address(rng)] for _ in range(count)]
    calls += [['local', address(rng), rng.choice([None, 9443, 1024, 1023, 65535, 65536, 0, -1])] for _ in range(count)]
    calls += [['origin', address(rng)] for _ in range(count)]
    calls += [['codename', ''.join(rng.choice(LETTERS) if rng.random() < .8 else chr(rng.choice([rng.randrange(0x20, 0xd800), rng.randrange(0xe000, 0x20000)]))
                                   for _ in range(rng.choice([0, 1, 2, 3, 3, 4, 41])))] for _ in range(count)]
    calls += [['wait', seconds] for seconds in [0, .5, 1, 89.99, 90, 5399, 5400, 48 * 3600 - 1, 48 * 3600, *(rng.random() * 10 ** rng.randrange(7) for _ in range(500))]]
    calls += [['wait', seconds] for seconds in range(0, 200000, 30)]
    calls += [['validity', start, start + rng.randrange(1, 10 ** 8)] for start in (rng.randrange(2 * 10 ** 9) for _ in range(500))]
    calls += [['pipe', pipe, default] for pipe in ('\\\\.\\pipe\\akdbx-É', '\\\\.\\pipe\\AKDBX-é', 'x') for default in ('\\\\.\\pipe\\akdbx-é', 'X')]
    calls += [*messages(rng, count), *trust_files(rng, count), *paths(folder)]
    differences, accepted = {}, {}
    for call, actual in zip(calls, ask(calls), strict=True):
        name, *args = call
        if name == 'codename' and any(unicodedata.category(c) == 'Cn' for c in args[0]):
            continue  # Each side has the character table of its own Unicode version.
        expected = EXPECTED[name](*args)
        accepted[name] = accepted.get(name, 0) + (expected is not None and not (isinstance(expected, dict) and 'error' in expected))
        if actual != expected:
            differences[name] = differences.get(name, 0) + 1
            if differences[name] <= 8:
                print(f'{ascii(call)[:300]}\n   {ascii(actual)[:300]}\n   {ascii(expected)[:300]}')
    print(f'{len(calls)} values ({", ".join(f"{name}: {number} valid" for name, number in accepted.items())}), '
          f'{sum(differences.values())} differences')
    return sum(differences.values())


def check(what, value):
    if not value:
        raise SystemExit('failed: ' + what)


def saved_files(folder):
    """Each side reads, signs and changes the files that the other one saved."""
    folder.mkdir(mode=0o700)
    name = 'identity-test.json'
    store = broker_identity.IdentityStore(folder, name)
    first = store.announce('https://localhost:9443')
    for turn, origin in enumerate(['https://localhost:9443', 'https://a.example', 'https://[::1]:9443', 'https://b.example']):
        [[changed, message, hardware, channel]] = ask([['announce', str(folder), name, origin]])
        check('the sequence', message['statement']['seq'] == turn * 2 + 1 and changed == (turn > 0))
        check('the statement', broker_identity.verify_message(message, first.public_key) == message['statement'])
        check('its text', list(message['statement']) == list(first.statement))
        own = store.announce(origin)
        check('the saved file', not own.changed and own.message()['statement'] == message['statement'])
        saved = store.path.read_bytes()
        store._save(own._private_key, own.origin, own.seq)
        check('the bytes of the file', store.path.read_bytes() == saved)
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), broker_identity._unb64url(first.public_key))
        wanted = own.sign_hardware('0aff', 1234.5)['statement']
        check('the hardware statement', json.dumps(hardware['statement']) == json.dumps(wanted))
        channel_text = {'type': 'akdbx-channel', 'v': 1, 'key_id': own.key_id, 'broker_key': broker_identity.b64url(b'\4' * 65),
                        'extension_key': broker_identity.b64url(b'\5' * 65)}
        for signature, statement in ((hardware['signature'], wanted), (channel, channel_text)):
            raw = broker_identity._unb64url(signature)
            der = broker_identity_signature(raw)
            key.verify(der, broker_identity.canonical_bytes(statement), ec.ECDSA(hashes.SHA256()))
        store.announce(f'https://python-{turn}.example')
    names = broker_name.CodenameStore(folder)
    for text in ('Laptop', 'Bu\u0308ro \U0001f5a5\ufe0f "x\\y"', 'é' * 40, 'two  spaces', ' '):
        ours = broker_name.apply('set', text, names)
        saved = names.path.read_bytes() if ours['ok'] else None
        names.clear()
        [theirs] = ask([['rename', str(folder), 'set', text]])
        check('the codename answer', json.dumps(ours) == json.dumps(theirs))
        check('the codename file', not ours['ok'] or names.path.read_bytes() == saved)
    check('the codename', ask([['rename', str(folder), 'clear', None]]) == [broker_name.apply('show', None, names)])


def broker_identity_signature(raw):
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    return encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))


def signing_requests():
    names = ['abcdefghijkl.akdbx.link', 'a.b', '.'.join(['a' * 60] * 4) + '.example']
    for name, [key_text, request] in zip(names, ask([['request', name] for name in names]), strict=True):
        key = serialization.load_pem_private_key(key_text.encode(), None)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        check('the key text', pem.decode() == key_text)
        found = x509.load_pem_x509_csr(request.encode())
        with mock.patch.object(ec, 'generate_private_key', lambda curve: key):
            _, wanted = relay.new_key_and_csr(name)
        wanted = x509.load_pem_x509_csr(wanted.encode())
        check('the signed part of the request', found.tbs_certrequest_bytes == wanted.tbs_certrequest_bytes)
        check('the signature of the request', found.is_signature_valid)
        check('the form of the request', len(request.splitlines()[1]) == 64 and request.endswith('\n'))


def relayed(folder):
    """A broker of the other implementation with the relay of the tests."""
    fake = FakeRelay(folder)
    authority = folder / 'authority.pem'
    authority.write_bytes(fake.control_ca.pem)
    store = relay.RelayStore(folder / 'relay')
    config, _, created = relay.enable(store, fake.endpoint(), endpoint_factory=fake.endpoint)
    check('the registration', created)
    broker = subprocess.Popen([PROGRAM, 'serve', fake.url, authority, store.directory], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def command(text):
        broker.stdin.write(text + '\n')
        broker.stdin.flush()
        return broker.stdout.readline().strip()

    try:
        created, status = json.loads(broker.stdout.readline())
        check('the saved registration', not created and status['origin'] == config.origin and fake.register_calls == 1)
        info = store.certificate(config.name)
        check('the status', status == {'connected': True, 'name': config.name, 'origin': config.origin, **info.as_dict()})
        phone = fake.acme_ca.client_context()
        bodies = [os.urandom(size) for size in (0, 1, 125, 126, 65535, 65536, 300000)]
        for body in bodies:
            answer = phone_request(fake.public_port, config.name, phone, 'POST', '/x', body=body)
            check('a page answer', answer[:2] == (200, body + b'POST /x HTTP/1.1'))
        old = store.read_tls()
        check('the next renewal check', float(command('renew')) == 60)
        check('a renewed certificate', store.read_tls() != old and store.certificate(config.name) is not None)
        leaf = x509.load_pem_x509_certificates(store.read_tls()[store.read_tls().index(b'-----BEGIN CERT'):])[0]
        peer = phone_request(fake.public_port, config.name, phone)[2]
        check('the served certificate', x509.load_der_x509_certificate(peer) == leaf)
        fake.ping_control()
        name = command('rotate')
        check('the rotation', store.load().name == name != config.name and store.load_rotation() is None)
        check('its certificate', store.certificate(name) is not None and len(fake.csrs) == 3)
        saved = store.config_path.read_bytes()
        store.save(store.load())
        check('the bytes of relay.json', store.config_path.read_bytes() == saved)
        rotation = relay.rotate(store, endpoint_factory=fake.endpoint)
        info = rotation.certificate
        ours = rotation.config
        [read] = ask([['relay', str(store.directory)]])
        check('the files of the last rotation', read == [ours.relay, ours.name, ours.broker_id, ours.public_port, True, ours.origin,
                                                         [int(info.not_before.timestamp()), int(info.not_after.timestamp())]])
        _, errors = broker.communicate('stop\n', timeout=20)
        check('the log', errors.splitlines()[0] == f'akdbx relay: connected; the private pages are at {config.origin}')
        check('no secret in the log', config.secret not in errors and ours.secret not in errors)
        check('a clean end', broker.returncode == 0)
        check('the pong', {'type': 'pong'} in fake.control_messages)
        return len(bodies) + 1
    finally:
        broker.kill()
        fake.stop()


def certificates(folder, rng):
    """Certificates with unusual names, keys and texts in tls.pem."""
    store = relay.RelayStore(folder / 'chains')
    name = 'abcdefghijkl.akdbx.link'
    store.save(relay.RelayConfig('https://relay.akdbx.link', name, name[:12], 443, True, 'A' * 43))
    authority = CA('chains')
    key = ec.generate_private_key(ec.SECP256R1())
    other = ec.generate_private_key(ec.SECP256R1())
    text = lambda value: value.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    dns, address_name = x509.DNSName, x509.IPAddress
    import ipaddress
    names = [[dns(name)], [dns(name), dns(name)], [dns('x' + name)], [dns(name), address_name(ipaddress.ip_address('127.0.0.1'))],
             [address_name(ipaddress.ip_address('127.0.0.1'))], [dns(name), x509.RFC822Name('a@b.c')], [dns(name.upper())], None]
    cases = 0
    for items in names:
        for holder in (key, other):
            for start, end in ((-10, 80), (-80, -10), (10, 20)):
                builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                           .issuer_name(authority.cert.subject).public_key(holder.public_key()).serial_number(rng.randrange(1, 2 ** 120))
                           .not_valid_before(now() + datetime.timedelta(days=start)).not_valid_after(now() + datetime.timedelta(days=end)))
                if items:
                    builder = builder.add_extension(x509.SubjectAlternativeName(items), critical=rng.random() < .5)
                leaf = builder.sign(authority.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
                for data in (text(key) + leaf, text(key) + leaf + authority.pem, text(key) + authority.pem + leaf, leaf + text(key), text(key),
                             text(key) + b'x\n' + leaf.replace(b'\n', b'\r\n') + b'junk', text(key) + leaf * 8, text(key) + leaf * 9,
                             text(key) + leaf[:200] + leaf[210:], b'', b'junk' + text(key) + leaf):
                    store.save_tls(data)
                    info = store.certificate(name)
                    info = info and [int(info.not_before.timestamp()), int(info.not_after.timestamp())]
                    [read] = ask([['relay', str(store.directory)]])
                    if read[-1] != info:
                        raise SystemExit(f'failed: a certificate: {read[-1]} != {info}\n{items}\n{data.decode()}')
                    cases += 1
    return cases


def main():
    count, seed = int((sys.argv + [4000])[1]), int((sys.argv + ['', 1])[2] or 1)
    subprocess.run(['cargo', 'build', '-q', '-j', '4', '-p', 'akdbx', '--example', 'relay_values'], cwd=ROOT, check=True)
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder).resolve()
        (folder / 'paths').mkdir()
        differences = compare(rng, count, folder / 'paths')
        signing_requests()
        saved_files(folder / 'state')
        print('saved identities, codenames, keys and signing requests agree')
        print(f'{certificates(folder, rng)} certificate files agree')
        print(f'{relayed(folder)} requests through the relay, a renewal and rotations agree')
    return differences != 0


if __name__ == '__main__':
    sys.exit(main())

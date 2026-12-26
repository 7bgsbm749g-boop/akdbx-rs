"""Send the same requests to the private pages of this broker and of the Python release of akdbx, and compare the
status, the headers and the body of each answer, and the saved vaults.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src:PATH_TO_PYTHON_AKDBX/tests python tools/pages_interop.py [--seed N] [--rounds N] [--steps N]
        [--slow] [--phones]

Each round takes a random kind of broker: on a Unix socket or over HTTPS, locked or open, with or without a key file,
a codename, a hardware key and an identity. Extensions attach to it and pair. `--slow` adds the connections that wait
for a deadline, and `--phones` sends mostly the requests of paired phones, over HTTPS. Every vault, key
and certificate here is synthetic.
"""
import argparse
import base64
import collections
import concurrent.futures
import functools
import hashlib
import html
import json
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
HOST = 'node.example'
FORM = 'application/x-www-form-urlencoded'
RANDOM = re.compile(r'(?<![A-Za-z0-9_+-])(?:[0-9a-f]{96}|[0-9a-f]{64}|[0-9a-f]{32}|[0-9a-f]{6}(?=-[1-9])|[A-Za-z0-9_-]{86}|[A-Za-z0-9_-]{43})'
                    r'(?![A-Za-z0-9_+/=]|-(?![1-9]))')
LABEL = re.compile(r'(?:<#|%3C%23)(\d+)(?:>|%3E)')
TOTP = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
KEYFILE = b'<?xml version="1.0"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>' + base64.b64encode(
    bytes(range(32))) + b'</Data></Key></KeyFile>'


def export(*names):
    """The text in the QR code of an app that exports its accounts."""
    def field(number, data):
        return bytes([number << 3 | 2, len(data)]) + data
    accounts = [field(1, field(1, b'12345678901234567890') + field(2, name.encode()) + field(3, b'Iss&uer') + bytes([0x20, 1, 0x28, 1, 0x30, 2]))
                for name in names]
    data = b''.join(accounts) + bytes([0x10, 1, 0x18, 1, 0x20, 0])
    return 'otpauth-migration://offline?' + urlencode({'data': base64.b64encode(data).decode()})


def b64u(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')


class Authenticator:
    """A synthetic security key: the same credential and secret for both brokers."""

    def __init__(self, chance):
        self.private = ec.derive_private_key(chance.randrange(1, 2 ** 255), ec.SECP256R1())
        self.credential, self.prf, self.count = chance.randbytes(chance.choice([16, 32, 64])), chance.randbytes(32), 0
        self.public = self.private.public_key().public_bytes(serialization.Encoding.DER,
                                                             serialization.PublicFormat.SubjectPublicKeyInfo)

    def assertion(self, challenge, origin='https://' + HOST, flags=5):
        self.count += 1
        client = json.dumps({'type': 'webauthn.get', 'challenge': challenge, 'origin': origin, 'crossOrigin': False}).encode()
        auth = hashlib.sha256(HOST.encode()).digest() + bytes([flags]) + struct.pack('>I', self.count // 2 + 1)
        signature = self.private.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return b64u(client), b64u(auth), b64u(signature)


def read_form(form):
    """What the Python release reads from a form."""
    from akdbx.web_unlock import parse_unlock_body
    try:
        values = parse_unlock_body({'Content-Type': form['type']}, base64.b64decode(form['raw']))
    except ValueError:
        return 'malformed'
    return [[name, [['file' if isinstance(value, bytes) else 'text',
                     base64.b64encode(value if isinstance(value, bytes) else value.encode()).decode()] for value in found]]
            for name, found in values.items()]


def random_forms(chance, count=1500):
    """Forms with a few random changes, so that most of them are nearly right."""
    pieces = [b'\r\n', b'--', b'XbX', b'"', b';', b'=', b'&', b'%', b'%4', b'%C3%A9', b'%ff', b'+', b'\xc3\xa9', b'\xff', b'\0', b' ', b'\t',
              b'\n', b'\r', b':', b'\r\n\r\n', b'\r\n--XbX', b'\r\n--XbX\r\n', b'\r\n--XbX--', b'\x85', '\u2028'.encode(), 'K'.encode()]
    kinds = ['multipart/form-data; boundary=XbX'] * 6 + [
        'multipart/form-data; boundary="XbX"', 'Multipart/Form-Data ; Boundary=XbX', 'multipart/form-data; x="a;boundary=b"; boundary=XbX', 'multipart/form-data',
        'multipart/form-data; boundary=<XbX>', 'multipart/form-data; boundary="X\\bX"', 'multipart/form-data; boundary= XbX ', 'multipart/form-data;boundary=XbX;boundary=Y',
        'multipart/form-data; boundary="XbX', 'multipart/form-data; boundary=X bX', 'multipart/form-data; boundary', 'multipart/form-data; boundary=XbX;', 'multipart/form-data; ;boundary=XbX']
    for _ in range(count):
        fields = [(chance.choice(['password', 'a', '', 'kéy']), chance.choice(['', 'x', 'é &=+%', b'', b'\0\xff\r\n--Xb'])) for _ in range(chance.randrange(1, 4))]
        if chance.random() < .6:
            kind, data = chance.choice(kinds), multipart(fields)
        else:
            kind, data = chance.choice([FORM, '', 'x']), urlencode([(name, value) for name, value in fields if isinstance(value, str)]).encode()
        for _ in range(chance.choice([0, 1, 1, 2, 3])):
            at, size = chance.randrange(len(data) + 1), chance.choice([0, 0, 1, 1, 2, 5, 20])
            data = data[:at] + (chance.choice(pieces) if chance.random() < .7 else b'') + data[at + size:]
        yield {'type': kind, 'raw': base64.b64encode(data).decode()}


class Reference:
    """The Python release."""

    def __init__(self, setup):
        from akdbx import android_attestation, hardware_key, processor_list
        from akdbx.broker import Broker, open_vault_with_password
        from akdbx.broker_identity import IdentityStore
        from akdbx.local_https import start_local_unlock_server
        from akdbx.web_unlock import start_unlock_server
        hardware_key.available = lambda: setup['hardware']
        processor_list.trusted_keys.__defaults__ = (setup['submitters'],)
        self.setup, self.times, folder = setup, [1000.0, setup['wall']], Path(setup['folder'])
        clock, wall = lambda: self.times[0], lambda: self.times[1]
        self.open = lambda: open_vault_with_password(
            Path(setup['database']), setup['password'], Path(setup['open_keyfile']) if setup['open_keyfile'] else None)
        self.broker = broker = Broker(self.open() if setup['open'] else None, None, clock=clock, wall_clock=wall,
                                      notification_state_path=folder / 'state/notifications.json',
                                      sms_sources_path=folder / 'state/sms.json')
        broker.fill_approvals.clock = wall
        # The phones of this round have keys from a synthetic attestation root.
        broker.mobile.attest = functools.partial(android_attestation.describe, roots={setup['attestation']['root']},
                                                 apps={name: bytes.fromhex(digest) for name, digest in setup['attestation']['apps']})
        if setup['identity']:
            broker.extension.identity = IdentityStore(Path(setup['identity']), 'identity.json').announce(setup['base'])
        self.extensions = []
        keyfile = Path(setup['keyfile']) if setup['keyfile'] else None
        if setup['certificate']:
            self.server, self.url = start_local_unlock_server(
                broker, Path(setup['database']), keyfile, setup['base'], setup['certificate'], setup['private_key'],
                local_port=setup['port'], capture_socket=folder / 'run/capture')
        else:
            self.server, self.url = start_unlock_server(broker, Path(setup['database']), keyfile, folder / 'run/pages', setup['base'])
        broker.unlock_link.quick.clock, broker.unlock_link.results._clock = wall, clock

    def __call__(self, call):
        from akdbx.persistence import SaveError
        from akdbx.protocol import receive_message
        from akdbx.writes import WriteError
        broker, do = self.broker, call['do']
        if do == 'request':
            return broker.dispatch(call['request'], delivery_ready=lambda: True)
        if do == 'clock':
            self.times[0] += call['seconds']
            self.times[1] += call['seconds']
            # Each server also does this twice a second, at its own time.
            with broker._vault_lock:
                broker.writes._prune()
            return {}
        if do == 'app':
            try:
                with broker._vault_lock:
                    return broker.writes.stage_app(call['request'], {key: call[key] for key in ('package', 'signer', 'label')})
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'other'}
        if do == 'attach':
            own, host = socket.socketpair()
            self.extensions.append(own)
            threading.Thread(target=broker.extension.attach, args=(host, call['request']), daemon=True).start()
            state = receive_message(own, deadline=time.monotonic() + 20)
            return {key: state.get(key) for key in ('paired', 'pairing')}
        if do == 'forms':
            return [read_form(form) for form in call['forms']]
        if do == 'unlock':
            return broker.unlock(self.open())
        if do == 'lock':
            broker.lock()
            return {}
        self.server.shutdown()
        self.server.server_close()
        return {'base': broker.writes.public_base}

    def close(self):
        pass


class Port:
    def __init__(self, tool, setup):
        self.setup = setup
        self.process = subprocess.Popen([tool, json.dumps(setup)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.url = json.loads(self.process.stdout.readline())['url']

    def __call__(self, call):
        self.process.stdin.write(json.dumps(call) + '\n')
        self.process.stdin.flush()
        return json.loads(self.process.stdout.readline())

    def close(self):
        self.process.stdin.close()
        assert self.process.wait(20) == 0


def connect(setup, capture=False):
    if setup['certificate'] and not capture:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        plain = socket.create_connection(('127.0.0.1', setup['port']), 30)
        return context.wrap_socket(plain, server_hostname=HOST)
    client = socket.socket(socket.AF_UNIX)
    client.settimeout(30)
    client.connect(str(Path(setup['folder']) / ('run/capture' if capture else 'run/pages')))
    return client


def exchange(setup, data, *, capture=False, cut=False, pause=None):
    """Send bytes and read the whole answer. `cut` ends the sending side, and `pause` sends the last byte late."""
    client = connect(setup, capture)
    answer = b''
    try:
        client.sendall(data)
        if cut:
            client.shutdown(socket.SHUT_WR) if not isinstance(client, ssl.SSLSocket) else client.unwrap()
        while piece := client.recv(65536):
            answer += piece
    except (ConnectionError, ssl.SSLError, OSError):
        pass
    finally:
        client.close()
    return answer


class Pair:
    """Two brokers, with a label for each random value that both gave at the same place."""

    def __init__(self, sides, salt):
        self.sides, self.values, self.labels, self.salt = sides, [], [{}, {}], salt
        self.pool = concurrent.futures.ThreadPoolExecutor(2)

    def show(self, side, value):
        if isinstance(value, dict):
            return {key: self.show(side, item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.show(side, item) for item in value]
        if isinstance(value, str):
            return LABEL.sub(lambda match: self.values[int(match[1])][side], value)
        return value

    def agree(self, expected, found, about):
        """The common text of both answers, with labels in place of the random values."""
        pieces, left, right = [], RANDOM.split(expected), RANDOM.split(found)
        tokens = list(zip(RANDOM.findall(expected), RANDOM.findall(found)))
        if left != right:
            place = next((at for at, (one, two) in enumerate(zip(left, right)) if one != two), min(len(left), len(right)) - 1)
            raise AssertionError(f'{about}\n--- expected\n{shorten(left[place], right[place])}\n--- found\n{shorten(right[place], left[place])}')
        for text, values in zip(left, [*tokens, None]):
            pieces.append(text)
            if values is not None:
                is_salt = text.endswith(('data-hardware-challenge="', 'name="challenge" value="'))
                pieces.append(values[0] if values[0] == values[1] else self.label(values, about, is_salt))
        return ''.join(pieces)

    def label(self, values, about, is_salt=False):
        known = [labels.get(value) for labels, value in zip(self.labels, values)]
        if is_salt:
            # The challenge for a hardware key is the salt of the vault. Only the Python release changes it at a save.
            assert values[1] == self.salt, f'{about}\nthe challenge is not the salt of the vault: {values[1]}'
            known = [known[0], known[0]]
        assert known[0] == known[1], f'{about}\na random value came back at another place: {known}'
        if known[0] is None:
            known[0] = len(self.values)
            self.values.append(values)
            for labels, value in zip(self.labels, values):
                labels[value] = known[0]
        return f'<#{known[0]}>'

    def __call__(self, call):
        answers = [json.dumps(side(self.show(number, call)), sort_keys=True) for number, side in enumerate(self.sides)]
        return json.loads(self.agree(*answers, call))

    def build(self, side, method, target, headers, body, length=None, version=' HTTP/1.1', raw=None):
        show = lambda text: self.show(side, text(lambda label: self.show(side, label)) if callable(text) else text)
        if raw is not None:
            return show(raw).encode('latin1')
        body = body if isinstance(body, bytes) else show(body).encode()
        lines = [f'{method} {show(target)}{version}']
        lines += [f'{name}: {show(value)}' for name, value in headers]
        if length is not None or method == 'POST':
            lines.append(f'Content-Length: {len(body) if length is None else length}')
        return '\r\n'.join([*lines, '', '']).encode('latin1') + body

    def http(self, method, target, headers=(), body='', *, capture=False, cut=False, about=None, change=None, **options):
        """The common answer of both. `change` replaces the parts of one side's answer that are different each time."""
        about = about or f'{method} {target} {dict(headers)} {body if isinstance(body, (str, bytes)) else "..."} {options} cut={cut}'
        jobs = [self.pool.submit(exchange, side.setup, self.build(number, method, target, headers, body, **options), capture=capture, cut=cut)
                for number, side in enumerate(self.sides)]
        answers = [job.result() for job in jobs]
        if change:
            answers = [change(side, answer) for side, answer in enumerate(answers)]
        return self.compare(answers, about)

    def compare(self, answers, about):
        policies, texts = [], []
        for answer in answers:
            text = answer.decode('utf-8', 'surrogateescape')
            head, _, body = text.partition('\r\n\r\n')
            head = re.sub(r'\nDate: [A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} [\d:]{8} GMT', '\nDate: <date>', head)
            # One signs with the computer's clock and the other with the broker's. Equal statements can also get equal
            # signatures from one of them only.
            body = re.sub('(&quot;issued&quot;:)[0-9]{10},', r'\1<time>,', body)
            body = re.sub('(data-hardware-proof="[^"]*?signature&quot;:&quot;)[A-Za-z0-9_-]{86}', r'\1<signature>', body)
            policies.append(re.findall('(?m)^Content-Security-Policy: .*', head))
            texts.append(re.sub('(?m)^Content-Security-Policy: .*', 'Content-Security-Policy: <policy>', head) + '\r\n\r\n' + body)
        assert policies[0] == policies[1], f'{about}\n{policies}'
        # A shown control character before a token is no part of the token.
        texts = [re.sub(r'(\\x[0-9a-f]{2})', r'\1 ', text) for text in texts]
        return self.agree(*texts, about)


def shorten(text, other):
    """The part of a long text around its first difference."""
    at = next((number for number, (one, two) in enumerate(zip(text, other)) if one != two), min(len(text), len(other)))
    return ascii(text[max(0, at - 200):at + 300])


def status(answer):
    return answer.split('\r\n', 1)[0].removeprefix('HTTP/1.0 ') or 'nothing'


def title(answer):
    found = re.search('<title>(.*?)</title>', answer)
    return found[1] if found else answer.partition('\r\n\r\n')[2][:60]


def multipart(fields, boundary='XbX'):
    """A form as a browser sends it with a file field."""
    parts = b''
    for name, value in fields:
        head = f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"'.encode()
        if isinstance(value, bytes):
            head += b'; filename="key"\r\nContent-Type: application/octet-stream'
        parts += head + b'\r\n\r\n' + (value if isinstance(value, bytes) else value.encode()) + b'\r\n'
    return parts + f'--{boundary}--\r\n'.encode()


class Phone:
    """A synthetic phone with one key for both brokers, and the website that its passkeys are for."""

    DOMAIN = b'akdbx-android-v1\0'
    # What each body of this app also has.
    MORE = {}

    def __init__(self, certificate, hardware):
        self.hardware, self.tls_key = hardware, b''
        if certificate:
            made = x509.load_pem_x509_certificate(Path(certificate).read_bytes())
            self.tls_key = spki(made.public_key())
        self.known = [{}, {}]
        self.renew()

    def renew(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        public = spki(self.private.public_key())
        self.public, self.code = b64u(public), hashlib.sha256(self.DOMAIN + self.tls_key + public).hexdigest()[:32]
        self.challenge = hashlib.sha256(self.DOMAIN + self.tls_key).digest()
        # The requests that got a list, with the references of the list, and the passkeys as labels.
        self.lists, self.passkeys, self.last, self.is_paired = [], [], None, False

    def signed(self, request, private=None):
        """A signed body for each side."""
        def body(show):
            message = show(json.dumps(request) if isinstance(request, dict) else request)
            signature = (private or self.private).sign(self.DOMAIN + message.encode(), ec.ECDSA(hashes.SHA256()))
            return json.dumps({'public': self.public, **self.MORE, 'message': message, 'signature': b64u(signature)})
        return body

    def change(self, client, side, answer):
        """Check a passkey answer as the website does, and take its random values out."""
        head, _, body = answer.partition(b'\r\n\r\n')
        try:
            reply = json.loads(body)
            credential, response = reply['credential'], reply['credential']['response']
        except (ValueError, KeyError, TypeError):
            return answer
        assert int(re.search(rb'Content-Length: (\d+)', head)[1]) == len(body)
        decode = lambda text: base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
        auth, identity = decode(response['authenticatorData']), credential['id']
        if 'publicKey' in response:
            public = serialization.load_der_public_key(decode(response['publicKey']))
            numbers = public.public_numbers()
            assert auth[55:87] == decode(identity) and auth[97:129] == numbers.x.to_bytes(32) and auth[132:] == numbers.y.to_bytes(32)
            made = decode(response['attestationObject'])
            assert made.endswith(auth)
            self.known[side][identity] = public
            response.update(publicKey='<key>', authenticatorData=[auth[:55].hex(), auth[87:97].hex(), auth[129:132].hex()],
                            attestationObject=made[:-len(auth)].hex())
        else:
            data = decode(response['clientDataJSON']) if response['clientDataJSON'] else client
            digest = client if response['clientDataJSON'] == '' else hashlib.sha256(data).digest()
            if identity in self.known[side]:
                self.known[side][identity].verify(decode(response['signature']), auth + digest, ec.ECDSA(hashes.SHA256()))
            response['signature'] = '<signature>'
        return re.sub(rb'Content-Length: \d+', b'Content-Length: <length>', head) + b'\r\n\r\n' + json.dumps(reply).encode()


class Remote(Phone):
    """A synthetic phone with AKDBX Remote."""

    DOMAIN = b'akdbx-android-remote-v1\0'
    MORE = {'remote': True}

    def renew(self):
        super().renew()
        # The session, the requests of the command line, and the ones with a screen or a list of apps.
        self.session, self.asked, self.shown = 'x', ['0' * 32], []

    def change(self, client, side, answer):
        return answer


def spki(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class Round:
    """Random visits to the pages of one pair of brokers. Most of them make sense, because they use earlier answers."""

    def __init__(self, chance, pair, setup, seeded, seen, phone, phones):
        self.phone, self.phones = phone, phones
        self.remote = Remote(setup['certificate'], phone.hardware)
        self.chance, self.pair, self.setup, self.seeded, self.seen = chance, pair, setup, seeded, seen
        self.key, self.stranger = Authenticator(chance), Authenticator(chance)
        self.pages, self.used, self.entries, self.setup_tokens, self.requests = [], [], [], [], []
        self.extensions = []
        self.unlock = '/?token=x'
        self.https = bool(setup['certificate'])
        self.sms_token = None

    # ----- the parts of a request -----

    def headers(self, content=None, origin=False):
        chance, base = self.chance, self.setup['base']
        odd = chance.random() < .04
        headers = [('Host', chance.choice(['other.example', HOST + ':1', '']) if odd and self.https else HOST)]
        if not self.https and not (odd and chance.random() < .5):
            headers.append(('Tailscale-User-Login', 'ann@example.test' if chance.random() < .97 else '<b>&"x'))
        if origin and chance.random() < .97 or odd:
            headers.append(('Origin', base if chance.random() < .95 else chance.choice(
                ['https://evil.example', base + '/', base + '/x', 'null', '', base.upper(), base + ':443'])))
        if content is not None:
            headers.append(('Content-Type', content if chance.random() < .98 else chance.choice(
                ['text/plain', FORM + '; charset=utf-8', FORM.upper(), ' ', 'multipart/form-data; boundary="XbX"', 'multipart/form-data'])))
        if chance.random() < .02:
            headers.append(chance.choice([('Host', 'other.example'), ('Origin', base), ('X-Akdbx-Result', 'a' * 32)]))
        return headers

    def visit(self, method, target, body='', content=FORM, **options):
        chance = self.chance
        headers = self.headers(content if method == 'POST' else None, origin=method == 'POST')
        named = None
        if method == 'POST' and chance.random() < .5:
            named = f'{chance.getrandbits(128):032x}' if chance.random() < .95 else chance.choice(['x', 'A' * 32, *self.requests[-1:]])
            headers.append(('X-Akdbx-Request', named))
        if method == 'POST' and chance.random() < .03:
            options['length'] = chance.choice(['0', '-1', 'x', '1_0', ' 12', '99999999', '', '+3', '5'])
            options['cut'] = True
        answer = self.pair.http(method, target, headers, body, **options)
        # The scripts name the parts of every kind of form.
        answer = re.sub('(?s)<script.*?</script>', '', answer)
        route = target.split('?')[0]
        self.note(f'{method} {re.sub("<#.*", "TOKEN", route)}', answer)
        if named:
            self.requests.append(named)
            if chance.random() < .6:
                asked = [header for header in headers if header[0] in ('Host', 'Tailscale-User-Login')]
                other = target if chance.random() < .9 else self.unlock
                result = self.pair.http('GET', other, [*asked, ('X-Akdbx-Result', named if chance.random() < .95 else 'f' * 32)])
                self.note('ask again', result, state=re.search('(?m)^X-Akdbx-Result: .*', result))
        return answer

    def note(self, name, answer, state=None):
        saved = re.search('data-save-result="([a-z]+)"', answer)
        about = (f' {state[0]}' if state else '') + (f' ({saved[1]})' if saved else '')
        self.seen[f'{name}: {status(answer)}, {title(answer)}{about}'] += 1

    def request(self, request):
        return self.pair({'do': 'request', 'request': request})

    def stage(self, request):
        answer = self.request(request)
        if 'private_url' in answer:
            self.pages.append((answer['private_url'].removeprefix(self.setup['base']), request))
        return answer

    # ----- the credentials of a page -----

    def credentials(self, page):
        """The fields that unlock or approve on this page."""
        chance = self.chance
        password = self.setup['password'] if chance.random() < .8 else chance.choice(['wrong', '', 'é', 'x' * 300])
        pick = chance.random()
        challenge = re.search('data-quick-credentials="(.*?)" data-rp="(.*?)" data-challenge="(.*?)"', page)
        if challenge and pick < .5:
            return self.quick(challenge[3])
        if 'name="keyfile"' in page and (self.setup['password'] is None or pick > .85) or pick > .97:
            fields = [('password', '' if self.setup['password'] is None else password),
                      ('keyfile', KEYFILE if chance.random() < .8 else chance.choice([b'', b'other key', bytes(70)]))]
            if chance.random() < .2:
                fields += chance.choice([[('hardware', 'on')], [('hardware', 'on'), ('hardware_route', 'browser'), ('challenge', '00' * 32), ('response', 'ab' * 20)],
                                         [('hardware', 'off')], [('response', 'ab' * 20)], [('response', 'zz')], [('hardware_route', 'x')], [('other', '1')]])
            return fields
        return [('password', password or '')] if chance.random() < .97 else [('password', 'a'), ('password', 'b')]

    def quick(self, challenge):
        chance = self.chance
        key = self.key if chance.random() < .8 else self.stranger
        prf = key.prf if chance.random() < .95 else bytes(32)
        origin = self.setup['base'] if chance.random() < .95 else 'https://evil.example'
        flags = 5 if chance.random() < .9 else 1

        def fields(show):
            client, auth, signature = key.assertion(show(challenge), origin, flags)
            return [('quick_credential', b64u(key.credential)), ('quick_prf', b64u(prf)), ('quick_client', client),
                    ('quick_auth', auth), ('quick_signature', signature)]
        return fields

    def encode(self, fields, extra=()):
        """The body and its type. Fields that need the values of one side are made for each side."""
        if callable(fields):
            return (lambda show: urlencode([*extra, *fields(show)])), FORM
        fields = [*extra, *fields]
        if any(isinstance(value, bytes) for _, value in fields) or self.chance.random() < .1:
            body = multipart(fields)
            if self.chance.random() < .1:
                body = self.chance.choice([body[:-2], body[:-5], b'x' + body, body.replace(b'XbX', b'XcX'), body.replace(b'form-data', b'file', 1),
                                           body + b'x', body.replace(b'\r\n\r\n', b'\r\nX-Other: 1\r\n\r\n', 1)])
            return body, 'multipart/form-data; boundary=XbX'
        body = urlencode(fields)
        if self.chance.random() < .06:
            body = self.chance.choice([body + '%', body + '&', body + '&x', body + '&=', body.replace('=', '', 1), body + '%ff', body + '&extra=1', '&' + body])
        return body, FORM

    # ----- the visits -----

    def visit_unlock(self):
        chance = self.chance
        target = self.unlock if chance.random() < .93 else chance.choice([self.unlock + 'x', '/', '/?token=', '/other' + self.unlock[1:], self.unlock + '&token=x'])
        page = self.visit('GET', target)
        if chance.random() < .2:
            return
        extra = [('show_key_setup', 'on')] if 'show_key_setup' in page and chance.random() < .5 or chance.random() < .02 else []
        fields = self.credentials(page)
        answer = self.visit('POST', target, *self.encode(fields, extra))
        if callable(fields):
            self.seen[f'unlock by a security key: {status(answer)}'] += 1
        self.read_unlocked(answer)

    def read_unlocked(self, page):
        found = re.findall('data-token="(<#\\d+>)"(?: data-rp="[^"]*")?(?: data-salt="([^"]*)")?', page)
        if found:
            self.setup_tokens = [token for token, _ in found][:1]

    def visit_quick(self):
        chance = self.chance
        token = self.setup_tokens.pop() if self.setup_tokens and chance.random() < .95 else 'x' * 43
        key = self.key if chance.random() < .7 else self.stranger
        action = chance.choice(['setup'] * 8 + ['forget', 'forget-one', 'forget-all', 'hide', 'show', 'other'])
        fields = [('action', action), ('token', token)]
        if action == 'setup' or chance.random() < .03:
            fields += [('credential', b64u(key.credential)), ('prf', b64u(key.prf)), ('public_key', b64u(key.public)),
                       ('alg', '-7' if chance.random() < .9 else chance.choice(['-8', '7', 'x']))]
            if chance.random() < .1:
                fields.pop(chance.randrange(len(fields)))
        elif action == 'forget-one':
            fields.append(('credential', b64u(key.credential) if chance.random() < .9 else 'A'))
        target = '/quick-unlock' + chance.choice([f'?token={token}'] * 4 + ['', '?token=y', '?token=' + token + '&x=1', '?', '?&'])
        answer = self.visit('POST' if chance.random() < .97 else 'GET', target, urlencode(fields))
        self.read_unlocked(answer)
        if action == 'setup' and status(answer) == '200 OK' and chance.random() < .6:
            # The unlock page then offers the key.
            self.pair({'do': 'lock'})
            self.refresh()
            self.visit_unlock()

    def find(self, query=''):
        answer = self.request({'action': 'search', 'query': query})
        self.entries = answer.get('entries') or self.entries

    def entry(self):
        if not self.entries or self.chance.random() < .5:
            self.find()
        if not self.entries:
            return {'handle': 'f' * 64, 'metadata': {}}
        found = self.chance.choice(self.entries)
        return {'handle': found['handle'], 'metadata': {key: found[key] for key in ('title', 'username', 'url', 'group')}}

    def label(self, kind):
        action, protocol = {'card': ('search-cards', 'card_protocol'), 'identity': ('search-identities', 'identity_protocol')}[kind]
        found = self.request({'action': action, protocol: 1}).get('entries')
        if not found:
            return {'handle': 'f' * 64, 'metadata': {'title': 'a', 'group': ''}}
        found = self.chance.choice(found)
        return {'handle': found['handle'], 'metadata': {'title': found['title'], 'group': found['group']}}

    def open_page(self):
        """Ask for a new page as an agent does."""
        chance, pick = self.chance, self.chance.choice
        entry, number = self.entry(), chance.randrange(1000)
        minutes = pick([{}, {}, {'valid_minutes': 1}])
        if pick(range(9)) == 0:
            answer = self.pair({'do': 'app', 'request': {'action': 'android-request-app-approval', 'device': 'd', 'handle': entry['handle'],
                                                         'android_protocol': 1, 'android_app_approval_protocol': 1},
                                'package': 'com.example.app', 'signer': pick(['AB', 'C1']) * 32, 'label': pick(['', 'App <b>', 'Bank'])})
            if 'private_url' in answer:
                self.pages.append((answer['private_url'].removeprefix(self.setup['base']), {'action': 'app'}))
            return
        self.stage(pick([
            {'action': 'create-entry', **minutes},
            {'action': 'create-entry', 'metadata': {'title': f'New <{number}>', 'username': 'u', 'url': f'https://n{number}.example', 'group': ''}, **minutes},
            {'action': 'update-password', **entry, **minutes},
            {'action': 'setup-totp', **entry, 'replace': True}, {'action': 'setup-totp', **entry, **minutes}, {'action': 'setup-totp', **entry},
            {'action': 'create-card', 'card_protocol': 1, 'metadata': {'title': f'Card {number}', 'group': pick(['', 'Work'])}, **minutes},
            {'action': 'update-card', 'card_protocol': 1, **self.label('card')},
            {'action': 'create-identity', 'identity_protocol': 1, 'metadata': {'title': f'Me {number}', 'group': pick(['', 'Work'])},
             **pick([{}, {'fields': ['tel']}, {'fields': ['bday', 'email']}])},
            {'action': 'update-identity', 'identity_protocol': 1, **self.label('identity'), 'fields': pick([['tel'], ['email', 'country']])},
            {'action': 'request-cross-site-url', 'handle': entry['handle'], 'url': pick(['https://other.test', 'https://third.example']),
             'cross_site_url_protocol': 1, **minutes},
            {'action': 'request-processor-approval', 'origin': pick(['https://pay.processor.test', 'https://api.pay.test:8443', 'https://frames.other.co.uk']),
             'shop': 'https://shop.example/x', 'card_processor_approval_protocol': 1},
            {'action': 'request-processor-submission', 'origin': pick(['https://js.stripe.com', 'https://pay.processor.test']),
             'remove': pick([True, False]), 'card_processor_submission_protocol': 1},
        ]))

    def visit_page(self):
        """Look at a page of an agent's request and send its form."""
        chance = self.chance
        if self.pages and chance.random() < .95:
            target, request = self.pages[-1] if chance.random() < .8 else chance.choice(self.pages)
        elif self.used:
            target, request = chance.choice(self.used)
        else:
            return self.open_page()
        if chance.random() < .03:
            target = chance.choice([target + 'x', target.split('?')[0], target.replace('?', '?a=b&'), '/card?' + target.split('?')[1]])
        page = self.visit('GET', target)
        if chance.random() < .2:
            return None
        if chance.random() < .04:
            self.pair({'do': 'clock', 'seconds': chance.choice([61, 301])})
        if 'data-unlock-form' in page or 'name="decision"' in page:
            body = self.decision(page)
        elif '/totp?' in target and chance.random() < .6:
            return self.visit_import(target.replace('/totp?', '/totp/import?'), request)
        else:
            body = self.encode(self.values(page, request))
        answer = self.visit('POST', target, *body)
        if 'data-save-result="rejected"' not in answer and (target, request) in self.pages:
            self.pages.remove((target, request))
            self.used.append((target, request))
        return None

    def decision(self, page):
        chance = self.chance
        if chance.random() < .25:
            return self.encode([], [('decision', chance.choice(['decline', 'decline', 'decline', 'other']))])
        extra = [('decision', 'approve')]
        if 'name="send"' in page and chance.random() < .5 or chance.random() < .02:
            extra.append(('send', 'yes'))
        return self.encode(self.credentials(page), extra)

    def values(self, page, request):
        """What a person types into the fields that the page shows."""
        chance, pick = self.chance, self.chance.choice
        fields = []
        wrong = chance.random() < .4
        often = lambda good, *others: pick(others) if wrong and chance.random() < .3 else good
        for name in re.findall('<(?:input|select) [^>]*name="([a-z0-9-]+)"', page):
            value = {'password': often('typed é', 'other', ''), 'confirmation': 'typed é', 'confirmed': 'yes',
                     'title': often(f'Title {chance.randrange(9999)}', 'Chosen', '', 'a\tb'), 'username': 'someone', 'url': often(f'https://typed{chance.randrange(99)}.example', '', 'bad url'),
                     'group': often('Work', '', 'Missing'), 'setup': often(pick([TOTP, f'otpauth://totp/Site:ann?secret={TOTP}&digits=8']), 'bad!'),
                     'name': 'Synthetic Holder', 'number': often(pick(['4111111111111111', '4111 1111 1111 1111']), '4111111111111112'),
                     'month': often('09', '13'), 'year': '2099', 'csc': often(pick(['', '123']), '12'), 'tel': often('+49 30 000000', ''),
                     'email': 'a@example.test', 'bday': often('2001-02-03', 'x'), 'country': often('NZ', 'nz', 'NZL')}.get(name, 'Text & "more"')
            fields.append((name, value))
        if chance.random() < .06 and fields:
            pick([lambda: fields.pop(chance.randrange(len(fields))), lambda: fields.append(('extra', '1')), lambda: fields.append(pick(fields)),
                  lambda: fields.append(('group', 'x' * 100_000)), lambda: fields.append(('group', 'x' * 17_000)), fields.clear])()
        return fields

    def visit_import(self, target, request):
        chance, pick = self.chance, self.chance.choice
        token = target.split('?')[1]
        if '400 Bad' in self.visit('GET', target) and chance.random() < .8:
            return
        if chance.random() < .3:
            for route in ('/totp/assets/jsQR.js', '/totp/assets/import.js'):
                self.visit('GET', f'{route}?{token}')
        uri = lambda name: f'otpauth://totp/{quote(name)}?secret={TOTP}&issuer=Iss%26uer'
        payloads = pick([[uri('ann')], [export('ann', 'bob <b>')], [export('ann', 'bob <b>')], [export('a')], [TOTP], [uri('ann')],
                         pick([['bad'], [uri('ann')] * 2, [], 'x', {}, [1], [export('a', 'a')]])])
        capture = not self.https or chance.random() < .7
        site = request.get('metadata', {}).get('url') or 'https://example.com'
        if chance.random() < .4 and capture:
            message = {'payloads': payloads if chance.random() < .3 else [uri('ann')], 'source_url': site if chance.random() < .8 else pick(['https://example.com/setup', 'https://evil.example', '', 5])}
            if chance.random() < .1:
                message['x'] = 1
            headers = [('Host', 'localhost'), ('Content-Type', pick(['application/json'] * 9 + ['text/json']))]
            if chance.random() < .1:
                headers.append(pick([('Origin', self.setup['base']), ('Tailscale-User-Login', 'x')]))
            route = '/totp/capture?' + token if chance.random() < .95 else pick(['/totp/capture', '/totp/import?' + token, '/x'])
            method = pick(['POST'] * 12 + ['GET', 'HEAD', 'PUT'])
            answer = self.pair.http(method, route, headers, json.dumps(message), capture=self.https)
            self.note(f'capture {method}', answer)
        else:
            self.visit('POST', target, urlencode({'payloads': json.dumps(payloads)}))
        review = target.replace('import', 'review')
        page = self.visit('GET', pick([review, target]))
        nonce = re.search('name="nonce" value="(.*?)"', page)
        for _ in range(2):
            fields = [('choice', '0' if chance.random() < .75 else pick(['1', '1', '7', 'x', '9' * 30, '9' * 4301, '٣', '00'])), ('nonce', nonce[1] if nonce and chance.random() < .95 else pick(['x', 'é'])),
                      ('confirmed', 'yes' if chance.random() < .9 else 'no')]
            self.visit('POST', review, *self.encode(fields))

    def visit_sms(self):
        chance, pick = self.chance, self.chance.choice
        kind = pick(['shortcut', 'twilio', 'webhook'])
        name = pick(['phone', 'work'])
        answer = self.request(pick([{'action': 'sms-add-source', 'sms_protocol': 1, 'name': name, 'kind': kind, 'replace': True},
                                    {'action': 'sms-add-source', 'sms_protocol': 1, 'name': name, 'kind': kind},
                                    {'action': 'sms-test-page', 'sms_protocol': 1, 'name': name}]))
        if 'private_url' in answer:
            target = answer['private_url'].removeprefix(self.setup['base'])
            agents = ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) Version/26.0 Safari', 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) CriOS/120',
                      'iPhone OS 16_2 like', 'Mozilla/5.0 (Windows NT 10.0)', 'iPad Version/27.1', 'iPhone']
            page = self.pair.http('GET', target, [*self.headers(), ('User-Agent', pick(agents))])
            self.note('GET /sms/setup', page)
            found = re.search('data-copy="' + re.escape(self.setup['base']) + '/sms/in/(.*?)"', page)
            self.sms_token = found[1] if found else self.sms_token
            wait = target.replace('setup', 'setup/wait') + pick(['&after=now', '&after=now', '&after=', '&after=x', '', '&after=9999999999', '&after=0&test=bad'])
            self.visit('GET', wait)
        if self.sms_token:
            for _ in range(2):
                text = pick(['Your test code is 482913', 'Your OTP is 482913', 'hello', '', 5, ['Your code is 111222'], ['a', 'b'], None])
                fields = {pick(['text', 'body', 'Body', 'message', 'content', 'other']): text, pick(['from', 'From', 'sender']): pick(['+15550100', ['x'], 5])}
                if chance.random() < .5:
                    body, content = json.dumps(pick([fields] * 8 + [[], 'x'])), pick(['application/json', 'Application/JSON; charset=utf-8'])
                else:
                    body, content = urlencode(fields, doseq=True), FORM
                body = body if chance.random() < .95 else pick([body + '%ff', body[:-1], body + '&x', '{' * 30, ''])
                headers = [header for header in self.headers(content) if header[0] != 'Origin' or chance.random() < .1]
                token = self.sms_token if chance.random() < .95 else 'x' * 43
                self.note('POST /sms/in/', self.pair.http(pick(['POST'] * 15 + ['GET']), '/sms/in/' + token, headers, body))
            if 'private_url' in answer:
                self.visit('GET', target.replace('setup', 'setup/wait') + '&after=0&test=code')

    def visit_pairing(self, target):
        """Look at a page that asks for the vault credentials, and send its form until one is accepted."""
        chance, pick = self.chance, self.chance.choice
        if chance.random() < .05:
            target = pick([target + 'x', target.split('?')[0], target + '&token=x', target.replace('?', '?a=b&')])
        page = self.visit('GET', target)
        for _ in range(pick([0, 1, 2, 2])):
            if 'data-unlock-form' not in page:
                break
            if chance.random() < .04:
                self.pair({'do': pick(['lock', 'unlock'])} if chance.random() < .7 else {'do': 'clock', 'seconds': 601})
            confirmed = [('confirmed', 'yes')] if chance.random() < .97 else pick([[], [('confirmed', 'no')], [('confirmed', 'yes')] * 2])
            fields = self.credentials(page)
            page = self.visit('POST', target, *self.encode(fields, confirmed))
            if callable(fields):
                self.seen[f'a pairing page by a security key: {status(page)}'] += 1
        return page

    def visit_extension(self):
        """Pair the key of a browser extension. A key can attach again."""
        chance, pick = self.chance, self.chance.choice
        if self.extensions and (chance.random() < .5 or len(self.extensions) > 6):
            info = pick(self.extensions)
        else:
            point = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            info = self.pair({'do': 'attach', 'request': {
                'action': 'extension-attach', 'extension_protocol': 1, 'extension_id': 'jjoamaejjkldcjcpgncoomoaagdfimhg',
                'browser': pick(['chrome', 'firefox', 'helium']), 'public_key': b64u(point)}})
            self.seen[f'attached: {"with" if (info["pairing"] or {}).get("url") else "without"} a page'] += 1
            self.extensions.append(info)
        shown = (self.request({'action': 'ping'}).get('extension_pairing') or [{}])[-1] if chance.random() < .5 else info['pairing'] or {}
        target = shown.get('url', self.setup['base'] + '/extension/pair?token=x')
        self.visit_pairing(target.removeprefix(self.setup['base']))

    def visit_approver(self):
        chance, pick = self.chance, self.chance.choice
        if chance.random() < .4:
            answer = self.request({'action': pick(['approver-enroll'] * 4 + ['approver-remove'])})
            if 'private_url' not in answer:
                return
            page = self.visit_pairing(answer['private_url'].removeprefix(self.setup['base']))
            found = re.search('data-token="(.*?)"', str(page))
            token = found[1] if found and chance.random() < .95 else 'x'
            key = self.key if chance.random() < .8 else self.stranger
            fields = [('token', token), ('credential', b64u(key.credential)), ('public_key', b64u(key.public)), ('alg', '-7')]
            if chance.random() < .1:
                fields[chance.randrange(4)] = pick([('alg', '-8'), ('credential', '='), ('x', '1')])
            self.visit('POST' if chance.random() < .97 else 'GET', f'/approver/setup?token={token}', *self.encode(fields))
            return
        handles = [self.entry()['handle'] for _ in range(pick([1, 1, 3]))]
        answer = self.request({'action': 'approve', 'handles': handles, 'minutes': pick([1, 60]), 'label': pick(['', 'Task <b>'])})
        if 'private_url' not in answer and chance.random() < .8:
            return
        target = answer.get('private_url', '/approve?token=x').removeprefix(self.setup['base'])
        page = self.visit('GET', target)
        challenge = re.search('data-challenge="(.*?)"', page)
        token = target.split('token=')[1]
        for _ in range(pick([1, 2])):
            key, wrong = self.key if chance.random() < .7 else self.stranger, chance.random() < .1

            def body(show, key=key, wrong=wrong):
                client, auth, signature = key.assertion(show(challenge[1] if challenge else 'x'))
                return urlencode({'token': token if not wrong else 'other', 'credential': b64u(key.credential), 'client': client, 'auth': auth, 'signature': signature})
            self.visit('POST', target, body)

    def confirm(self, target):
        """Look at the page of a pairing link and send its form."""
        chance = self.chance
        if chance.random() < .04:
            target = chance.choice([target + 'x', target.split('?')[0], target + '&a=b', target.replace('?', '?a=b&'), target + '&token=x'])
        page = self.visit('GET', target)
        if chance.random() < .05:
            self.change_state()
        extra = [('confirmed', 'yes')] if chance.random() < .95 else chance.choice([[], [('confirmed', 'no')], [('confirmed', 'yes')] * 2])
        return self.visit('POST', target, *self.encode(self.credentials(page), extra))

    # ----- the phone -----

    def control_phone(self):
        """Requests of the command line about the phone. A new link goes to its page."""
        chance, pick, phone = self.chance, self.chance.choice, self.phone
        from akdbx.mobile import short_code
        short = short_code(phone.code)
        device = pick([phone.code] * 4 + [short] * 3 + ['ab' * 16, 'ABCD-EFGH', phone.code.upper(), 'x', None, 5, short.lower()])
        action = pick(['android-pair'] * 6 + ['android-pairing-status'] * 3 + ['android-unpair'])
        request = {'action': action, 'device': device}
        if chance.random() < .06:
            del request['device']
        if chance.random() < .3:
            request['passwords'] = pick([True, True, False, 1, None])
        if chance.random() < .3:
            request['register'] = pick([True, True, False, 'yes'])
        sites = ['https://example.com', 'example.com', 'login.example.com/', 'bank.co.uk', 'EXAMPLE.com']
        if chance.random() < .25:
            request['sites'] = pick([chance.sample(sites, pick([1, 2, 3])), chance.sample(sites, 1), [], pick([
                ['http://example.com'], ['a b'], 'example.com', None, [5], ['example.com?x'], ['https://example.com/login'], ['x.test'] * 33,
                ['example.com:8443'], ['https://u@example.com'], ['192.0.2.7'], ['bücher.example'], ['']])])
        if chance.random() < .25:
            groups = ['Work', '/Home/', 'Work/Deep', 'Ünï "q"', 'Work/']
            request['groups'] = pick([chance.sample(groups, pick([1, 2, 3])), chance.sample(groups, 1), [], pick([
                ['Twin'], ['Missing'], ['Recycle Bin'], [''], ['/'], [5], 'Work', ['x' * 257], ['Work', 'Missing']])])
        answer = self.request(request)
        about = answer.get('error', f'paired={answer.get("paired")} pending={answer.get("pending")}' if 'paired' in answer else 'ok')
        self.seen[f'{action}: {about}'] += 1
        if 'pairing_url' in answer:
            if chance.random() < .06:
                self.request({'action': 'android-pair', 'device': phone.code})
            page = self.confirm(answer['pairing_url'].removeprefix(self.setup['base']))
            if status(page) == '200 OK' and self.https and chance.random() < .9:
                self.attest_phone()

    def send_phone(self, body, name, client=None, headers=()):
        chance, pick = self.chance, self.chance.choice
        all_headers = [('Host', HOST), ('Content-Type', 'application/json'), *headers]
        options, target = {}, '/android/v1'
        if chance.random() < .03:
            all_headers += pick([[('Origin', self.setup['base'])], [('Transfer-Encoding', 'chunked')], [('Content-Type', 'application/json')], [('Host', 'x')]])
        elif chance.random() < .02:
            all_headers[1] = ('Content-Type', pick(['application/json; charset=utf-8', FORM, 'Application/json']))
        elif chance.random() < .02:
            options = {'length': pick(['0', '-1', 'x', '99999999', ' 12', '5']), 'cut': True}
        elif chance.random() < .02:
            target = pick(['/android/v1?', '/android/v1?token=x', '/android/v1/', '/android/v1#x', '/android'])
        if not self.https:
            all_headers.append(('Tailscale-User-Login', 'ann'))
        change = functools.partial(self.phone.change, client)
        if len(body(str) if callable(body) else body) > 96 * 1024:
            # Neither broker reads a large body that it refuses, so the refusal can get lost with the connection.
            change = lambda side, answer: answer if answer.startswith(b'HTTP/1.0 200') else b'HTTP/1.0 403 Forbidden\r\n\r\n'
        answer = self.pair.http(pick(['POST'] * 60 + ['GET', 'PUT', 'HEAD']), target, all_headers, body, change=change, **options)
        _, _, text = answer.partition('\r\n\r\n')
        try:
            reply = json.loads(text)
        except ValueError:
            reply = {}
        result = 'choices' if reply.get('choices') else 'no choice' if 'choices' in reply else '+'.join(reply) if reply.get('ok') else reply.get('error', 'refused')
        self.seen[f'phone {name}: {status(answer)}, {result}'] += 1
        return reply

    def call_phone(self, request, name, client=None):
        """Get a challenge and send a signed request. A few of them are damaged."""
        chance, pick, phone = self.chance, self.chance.choice, self.phone
        reply = self.send_phone(json.dumps({'public': phone.public, **phone.MORE}), 'challenge')
        nonce = reply.get('nonce', 'x' * 43)
        phone.is_paired = 'nonce' in reply
        request = {**request, 'nonce': nonce}
        if chance.random() < .03:
            request = pick([{**request, 'nonce': pick([None, 5, 'x'])}, {key: value for key, value in request.items() if key != pick(['nonce', 'kind', 'origin'])},
                            {**request, 'kind': pick(['x', None, 5])}, {**request, 'origin': pick([None, 5, '', 'https://example.com/', 'HTTPS://example.com'])},
                            {**request, 'selection': pick([5, '', 'x' * 96, None, 'é' * 40])}, {**request, 'extra': pick([1.5, None, [1], {'é': '\n'}, 10 ** 30])}])
        body = phone.signed(request, None if chance.random() < .98 else ec.generate_private_key(ec.SECP256R1()))
        if chance.random() < .03:
            good, damage = body, pick(['message', 'signature', 'public', 'type', 'json', 'extra'])

            def body(show):
                data = json.loads(good(show))
                if damage == 'json':
                    return json.dumps(data)[:-1]
                if damage == 'type':
                    data['message'] = json.loads(data['message'])
                elif damage == 'extra':
                    data['more'] = 1
                else:
                    data[damage] = data[damage][:-4] + 'AAAA'
                return json.dumps(data)
        phone.last = body
        return self.send_phone(body, name, client)

    def attest_phone(self):
        chance, phone = self.chance, self.phone
        wrong = chance.random() < .2
        values, key, challenge = {}, phone.private, phone.challenge
        if wrong:
            values = chance.choice([{}, {}, {'user': False, 'timeout': None}, {'level': 0}, {'timeout': 3600}, {'no_auth': True}, {'purposes': (0,)}, {'package': 'org.example.other'}])
            key = key if values else chance.choice([key, ec.generate_private_key(ec.SECP256R1())])
            challenge = challenge if values or key is not phone.private else b'other'
        chain = [b64u(part) for part in phone.hardware.chain(key, challenge, **values)]
        if wrong and chance.random() < .3:
            chain = chance.choice([chain[:1], chain[::-1], ['AAAA'] * 17, 'AAAA', [], [chain[0], 5], ['*', *chain], None, ['AAAA', *chain]])
        self.call_phone({'kind': 'status', 'attestation': chain}, 'attestation')

    def passkey_request(self, kind):
        """A request for a passkey, with the hash that the website's client data has."""
        chance, pick, phone = self.chance, self.chance.choice, self.phone
        text = lambda size: b64u(chance.randbytes(size))
        rp = pick(['example.com'] * 8 + ['login.example.com', 'bank.co.uk', 'com', 'Example.com', 'other.example', ''])
        origin = pick(['https://login.example.com', 'https://login.example.com', 'https://example.com', 'https://example.com:8443', 'https://evil.example',
                       *['android:apk-key-hash:' + 'Aa0_-' * 8 + 'xyz'] * 4])
        challenge = text(32 if chance.random() < .95 else 8)
        if kind == 'create':
            options = {'rp': {'id': rp, 'name': 'Site'}, 'user': {'id': text(16), 'name': pick(['ann', 'ünï', 'ann']), 'displayName': 'Ann'}, 'challenge': challenge,
                       'pubKeyCredParams': [{'type': 'public-key', 'alg': pick([-7] * 9 + [-8])}]}
            if chance.random() < .3:
                options['excludeCredentials'] = [{'type': 'public-key', 'id': pick([text(32), *phone.passkeys])}]
            if chance.random() < .2:
                options['authenticatorSelection'] = {'authenticatorAttachment': pick(['platform', 'cross-platform', 'x']), 'residentKey': 'required'}
        else:
            options = {'rpId': rp, 'challenge': challenge, 'userVerification': pick(['required', 'preferred'])}
            if chance.random() < .4:
                options['allowCredentials'] = [{'type': 'public-key', 'id': item} for item in chance.sample([text(32), *phone.passkeys], 1)]
        if chance.random() < .04:
            options.pop(pick(list(options)))
        elif chance.random() < .04:
            options[pick(list(options))] = pick([None, 5, 'x', [], {}, [5]])
        request = {'kind': kind, 'origin': origin, 'options': json.dumps(options)}
        client = None
        if (chance.random() < .97) == origin.startswith('https'):
            client = hashlib.sha256(challenge.encode()).digest()
            request['hash'] = b64u(client) if chance.random() < .97 else pick(['', 'x', b64u(b'x'), None])
        if chance.random() < .2:
            request['app'] = 'org.example.app'
        return request, client

    def visit_remote(self):
        """The command line and the phone of a session of AKDBX Remote."""
        own, self.phone = self.phone, self.remote
        try:
            self.step_remote()
        finally:
            self.phone = own

    def step_remote(self):
        chance, pick, phone = self.chance, self.chance.choice, self.phone
        value = chance.random()
        call = lambda kind, **more: self.call_phone({'kind': kind, 'session': phone.session, **more}, kind)
        if not phone.is_paired and value < .8:
            # Sometimes the approval is for the other app.
            answer = self.request({'action': pick(['android-remote-pair'] * 9 + ['android-pair']), 'device': phone.code,
                                   **pick([{}, {}, {'passwords': True, 'sites': ['x']}])})
            if 'pairing_url' in answer:
                target = answer['pairing_url'].removeprefix(self.setup['base'])
                self.visit('GET', target)
                self.visit('POST', target, *self.encode(self.credentials(''), [('confirmed', 'yes')]))
                phone.session = call('remote-start', whole=pick([True, True, False, 1])).get('session', 'x')
        elif value < .03:
            self.request({'action': pick(['android-unpair', 'android-pairing-status']), 'device': phone.code})
        elif value < .06:
            self.pair({'do': 'clock', 'seconds': pick([1, 29, 30, 31, 61, 3601])})
        elif value < .1:
            phone.session = call('remote-start', whole=pick([True, True, True, False, None])).get('session', phone.session)
        elif value < .12:
            call(pick(['remote-stop', 'status', 'password', 'remote-start ']), origin='https://example.com')
        elif value < .14:
            self.send_phone(json.dumps({'public': phone.public, **pick([{}, {'remote': 1}, {'remote': False}, {'remote': True, 'announce': True},
                                                                        {'remote': True, 'x': 1}])}), 'odd body')
        elif value < .3:
            self.read_remote(pick([None, None, *phone.asked[-3:], 5, 'x']))
        else:
            self.act_remote(call)

    def act_remote(self, call):
        """A new request of the command line, and what the phone does with it."""
        chance, pick, phone = self.chance, self.chance.choice, self.phone
        ref, text = pick(['0a1b2c-1', '0a1b2c-300']), pick(['', 'Hello', '-é"\n中', '中' * 4000])
        op, more = pick([
            ('view', {}), ('view', {}), ('view', {}), ('apps', {}), ('apps', {}), ('home', {}), ('back', {}), ('open', {'value': 'org.example.maps'}),
            ('scroll', {'value': pick(['forward', 'back']), 'ref': ref}), ('tap', {'ref': ref}), ('enter', {'ref': ref, 'value': 'anyway'}),
            ('type', {'ref': ref, 'text': text}), ('add', {'ref': ref, 'text': text, 'value': pick([None, 'anyway'])})])
        if chance.random() < .15:
            more = {**more, pick(['value', 'ref', 'text']): pick([None, 5, '', 'x', 'anyway', '0a1b2c-0', '0A1b2c-1', '0a1b2c-1000', '中' * 4001, 'a b', []])}
        answer = self.request({'action': 'android-remote', 'device': phone.code, 'op': op if chance.random() < .97 else pick(['press', None, 5]), **more})
        self.seen[f'remote {op}: {answer.get("error", "ok")[:60]}'] += 1
        key = answer.get('id', phone.asked[-1])
        phone.asked.append(key)
        if chance.random() < .9:
            call('remote-next')
        if chance.random() < .9:
            sent = {'view': {'screen': self.screen()}, 'apps': {'apps': self.apps()}}.get(op, {})
            result = pick(['performed'] * 8 + ['unseen', 'unavailable', 'paused', 'protected', 'pending', 'x', None])
            for _ in range(pick([1, 1, 1, 2])):
                call('remote-result', id=key if chance.random() < .95 else pick(phone.asked), result=result, **sent)
            self.read_remote(key)
            if sent:
                parts = 1
                for part in range(20):
                    if part >= parts or chance.random() < .05:
                        break
                    asked = part if chance.random() < .95 else pick([-1, 99, None, '0', 1.0, True])
                    answer = self.request({'action': 'android-remote', 'device': phone.code, 'op': 'screen', 'value': key, 'part': asked})
                    self.seen[f'remote screen: {answer.get("error", "ok")}'] += 1
                    parts = answer.get('parts', 0)

    def read_remote(self, key):
        answer = self.request({'action': 'android-remote', 'device': self.phone.code, 'op': 'status', 'value': key})
        self.seen[f'remote status: {answer.get("error", answer.get("state", answer.get("online")))}'] += 1

    def apps(self):
        chance, pick = self.chance, self.chance.choice
        apps = [{'package': f'org.example.app{number}', 'name': pick(['Maps', 'é"中', '中' * 100]), 'more': 1} for number in range(pick([0, 1, 2, 300, 1000]))]
        return self.odd(apps, [None, {}, [{}], [5], 'x', [{'package': 'a b', 'name': 'x'}], [{'package': 'a', 'name': 'x' * 101}], [{'package': 'a', 'name': 5}],
                               [{'package': 'a', 'name': 'x'}] * 1001])

    def screen(self):
        chance, pick = self.chance, self.chance.choice
        element = lambda: {'text': pick(['', 'Next', 'é"\n中', 'x' * 200]), 'box': [chance.randrange(4097) for _ in range(4)],
                           **{name: chance.random() < .5 for name in ('tap', 'scroll', 'type', 'empty', 'cut')}}
        elements = [element() for _ in range(pick([0, 1, 5, 300]))]
        if elements and chance.random() < .3:
            wrong = {'text': [None, 5, 'x' * 201, 'x' * 4001, 'é' * 4000], 'box': [None, [], [0, 0, 1], [0, 0, 1, 4097], [0, 0, 1, -1], [0, 0, 1, 1.0], [0, 0, 1, True], 'abcd'],
                     'tap': [None, 0, 'x'], 'type': [1, None], 'cut': [None, 1]}
            name = pick(list(wrong))
            elements[-1] = {**elements[-1], name: pick(wrong[name])}
        screen = {'app': 'org.example.mail', 'width': pick([1, 720, 4096]), 'height': 1600, 'truncated': chance.random() < .5, 'elements': elements, 'more': 1,
                  'image': base64.b64encode(b'\xff\xd8\xff' + chance.randbytes(pick([0, 100, 200_000]))).decode()}
        if chance.random() < .2:
            wrong = {'app': [None, 'a b', '', 'x' * 256], 'width': [0, 4097, 720.0, '720', None, True], 'truncated': [None, 1], 'elements': [None, 5, [{}], [element()] * 301],
                     'image': [None, 5, '', '?', 'AAAA', '/9j/', '/9j/A', '/9j/\n', '/9j/é', base64.b64encode(b'\xff\xd8\xff' + bytes(512 * 1024)).decode()]}
            name = pick(list(wrong))
            screen[name] = pick(wrong[name])
            if chance.random() < .2:
                del screen[name]
        return self.odd(screen, [None, [], 5, {}])

    def odd(self, value, others):
        """Mostly the value."""
        return value if self.chance.random() < .85 else self.chance.choice(others)

    def visit_phone(self):
        chance, pick, phone = self.chance, self.chance.choice, self.phone
        if self.https and chance.random() < .3:
            return self.visit_remote()
        value = chance.random()
        if self.https and not phone.is_paired and value < .8:
            limits = pick([{}, {}, {}, {'groups': ['Work']}, {'groups': ['Home', 'Work/Deep']}, {'sites': ['example.com']}, {'passwords': False}, {'register': False}])
            answer = self.request({'action': 'android-pair', 'device': phone.code, **limits})
            if 'pairing_url' in answer:
                page = self.visit('POST', answer['pairing_url'].removeprefix(self.setup['base']), *self.encode(self.credentials(''), [('confirmed', 'yes')]))
                if status(page) == '200 OK':
                    self.attest_phone()
        elif value < .06 or not self.https:
            self.control_phone()
            if not self.https and chance.random() < .3:
                self.send_phone(json.dumps({'public': phone.public, 'announce': True}), 'announcement')
        elif value < .10:
            if chance.random() < .1:
                phone.renew()
            announce = pick([True] * 8 + [False, 1, 'yes', None])
            self.send_phone(json.dumps({'public': phone.public, 'announce': announce}), 'announcement')
        elif value < .13:
            body = pick(['', '[]', '5', 'null', '{}', '{"public": 5}', '{"public": "AAAA"}', '\ufeff{}', 'x' * 100_000, '{"public": "%s"' % phone.public,
                         json.dumps({'public': phone.public + '='}), json.dumps({'public': phone.public, 'x': 1}), json.dumps({'public': 'A' * 122}),
                         json.dumps({'public': 'A' * 122, 'announce': True}), f'{{"public": "x", "public": "{phone.public}"}}'])
            self.send_phone(body, 'odd body')
        elif value < .15 and phone.last:
            self.send_phone(phone.last, 'repeated request')
        elif value < .19:
            self.attest_phone() if chance.random() < .3 else self.call_phone({'kind': 'status'}, 'status')
        elif value < .195:
            self.change_state()
        elif value < .22:
            self.pair({'do': 'clock', 'seconds': pick([59, 61, 119, 121, 1799])})
        elif value < .4:
            request, client = self.passkey_request('create')
            reply = self.call_phone(request, 'create', client)
            if 'credential' in reply:
                phone.passkeys.append(reply['credential']['id'])
            if chance.random() < .2:
                self.call_phone(request, 'create again', client)
        else:
            if phone.lists and chance.random() < .15:
                request, client, choices = pick(phone.lists)
                kind = request['kind']
            else:
                kind, client = pick(['get', 'get', 'password', 'password', 'totp']), None
                if kind == 'get':
                    request, client = self.passkey_request('get')
                else:
                    request = {'kind': kind, 'origin': pick(['https://login.example.com', 'https://example.com', 'https://example.com', 'https://bank.co.uk',
                                                             'https://example.com:8443', 'https://192.0.2.7', 'https://xn--bcher-kva.example', 'https://evil.example', 'http://example.com',
                                                             'https://example.com/', 'https://EXAMPLE.com'])}
                choices = self.call_phone(request, f'{kind} list', client).get('choices')
                if choices:
                    phone.lists.append((request, client, choices))
            for _ in range(pick([0, 1, 1, 1, 2])):
                if choices:
                    chosen = pick(choices)['selection']
                    if chance.random() < .05:
                        chosen = pick([chosen + 'x', 'f' * 96, chosen.upper()])
                    changed = {**request, 'selection': chosen}
                    if chance.random() < .05:
                        changed['origin'] = 'https://other.example.com'
                    self.call_phone(changed, f'{kind} delivery', client)

    def visit_odd(self):
        """Requests that no page sends."""
        chance, pick = self.chance, self.chance.choice
        base, target = self.setup['base'], pick([self.unlock, *[page for page, _ in self.pages[-2:]], '/.well-known/akdbx-identity', '/card', '/x', '//x//y', '/%ff', '/?token=%ff'])
        host = [('Host', HOST)] + ([] if self.https else [('Tailscale-User-Login', 'ann')])
        if chance.random() < .3:
            origins = [[], [('Origin', base)], [('Origin', 'chrome-extension://jjoamaejjkldcjcpgncoomoaagdfimhg')], [('Origin', 'https://evil.example')], [('Origin', base)] * 2]
            method = pick(['GET', 'GET', 'POST', 'HEAD', 'PUT'])
            headers = [*(host if chance.random() < .9 else []), *pick(origins)]
            answer = self.pair.http(method, '/.well-known/akdbx-identity', headers)
            self.note(f'{method} identity', answer)
        elif chance.random() < .4:
            method = pick(['HEAD', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'TRACE', 'get', "a'b", 'CONNECT'])
            self.note(f'method {method}', self.pair.http(method, target, host))
        else:
            line = '\r\n'.join(f'{name}: {value}' for name, value in host)
            raw = pick(['GET\r\n\r\n', '\r\n\r\n', f'GET {target}\r\n\r\n', f'POST {target}\r\n\r\n', f'GET {target} HTTP/2.0\r\n\r\n', f'GET {target} HTTP/x\r\n\r\n',
                        f'GET {target} HTTP/0.9\r\n{line}\r\n\r\n', f'GET {target} x HTTP/1.1\r\n\r\n', 'GET /' + 'x' * 66000 + ' HTTP/1.1\r\n\r\n',
                        f'GET {target} HTTP/1.1\r\nX: ' + 'y' * 66000 + '\r\n\r\n', f'GET {target} HTTP/1.1\r\n' + 'X: y\r\n' * 120 + '\r\n',
                        f'GET {target} HTTP/1.1\r\n{line}\r\nbroken line\r\nX-Akdbx-Result: {"a" * 32}\r\n\r\n', f'GET {target} HTTP/1.1\r\n{line}\r\n folded\r\n\r\n',
                        f'GET http://[x/ HTTP/1.1\r\n{line}\r\n\r\n', f'GET {target} HTTP/1.0\n{line}\n\n'.replace('\r', ''), f'GET\x0b{target} HTTP/1.1\r\n{line}\r\n\r\n',
                        f'GET {target} HTTP/1.1\r\n{line}\r\nX-Akdbx-Result: a\r\nX-Akdbx-Result: b\r\n\r\n'])
            answer = self.pair.http('RAW', target, raw=raw, cut=not self.https, about=raw[:300])
            self.note('raw request', answer)

    def visit_mutated(self):
        """A request with a few random changes. Only the Unix socket shows the end of what the client sends."""
        chance, pick = self.chance, self.chance.choice
        target = pick([self.unlock, *[page for page, _ in self.pages[-1:]], '/.well-known/akdbx-identity', '/quick-unlock?token=x', '/totp/import?token=x', '/sms/in/x'])
        body = pick(['', 'decision=other', 'x=1&y=2'])
        base = self.setup['base']
        lines = [f'{pick(["GET", "POST"])} {target} HTTP/1.1', f'Host: {HOST}', 'Tailscale-User-Login: ann', f'Origin: {base}', f'Content-Type: {FORM}', f'Content-Length: {len(body)}']
        lines += pick([[], [], ['X-Akdbx-Result: ' + 'a' * 32], ['X-Akdbx-Request: ' + 'b' * 32], [f'Origin: {base}'], ['Content-Length: 7']])
        raw = '\r\n'.join([*lines, '', body])
        pieces = ['\r\n', '\n', '\r', '\0', ' ', '\t', ':', '\x0b', '\x0c', '\x1c', '\x85', '\xa0', '\xe9', '?', '#', '//', '%', '&', '=', ';', 'HTTP/1.1', '1', '-', '_', ' \r\n x', '[', ']', '@', "'", '"', '\\']
        for _ in range(pick([1, 1, 2, 3])):
            at, size = chance.randrange(len(raw) + 1), pick([0, 0, 0, 1, 1, 3, 12])
            raw = raw[:at] + (pick(pieces) if chance.random() < .8 else '') + raw[at + size:]
        self.note('changed request', self.pair.http('RAW', target, raw=raw, cut=True, about=ascii(raw)))

    def change_state(self):
        """Lock, unlock, wait or get a new link."""
        pick = self.chance.choice
        do = pick(['clock', 'clock', 'lock', 'unlock', 'unlock', 'link', 'link', 'cancel'])
        if do == 'link':
            answer = self.request({'action': 'new-unlock-link', 'user_confirmed': True})
        elif do == 'cancel':
            answer = self.request({'action': 'write-status', 'write_handle': 'x'})
        elif do == 'clock':
            answer = self.pair({'do': do, 'seconds': pick([1, 1, 1, 30, 301, 700])})
        else:
            answer = self.pair({'do': do})
        self.seen[f'{do}: {answer if not isinstance(answer, dict) else answer.get("error", "ok")}'] += 1

    def refresh(self):
        """Read the address of the unlock page, which a locked answer names."""
        address = self.request({'action': 'search', 'query': ''})
        if 'unlock_url' in address:
            self.unlock = address['unlock_url'].removeprefix(self.setup['base'])
        return address.get('error') == 'vault locked', 'unlock_blocked' in address

    def step(self):
        locked, blocked = self.refresh()
        if blocked and self.chance.random() < .5:
            self.request({'action': 'new-unlock-link', 'user_confirmed': True})
        value = self.chance.random()
        if self.phones and not (locked and value < .9):
            return self.visit_phone()
        if value > .94:
            return self.visit_phone()
        if value < .06:
            self.change_state()
        elif value < .14:
            if self.https or self.chance.random() < .4:
                self.visit_odd()
            else:
                for _ in range(8):
                    self.visit_mutated()
        elif self.setup_tokens and value < .5:
            self.visit_quick()
        elif locked and value < .85:
            self.visit_unlock()
        elif value < .2:
            self.visit_unlock()
        elif value < .3:
            self.visit_sms()
        elif value < .42:
            self.visit_approver()
        elif value < .5:
            self.visit_extension()
        elif value < .63 or not self.pages:
            self.open_page()
        else:
            self.visit_page()


def certificate(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, HOST)])
    now = datetime.now(timezone.utc)
    made = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2)).sign(key, hashes.SHA256()))
    files = folder / 'certificate.pem', folder / 'key.pem'
    files[0].write_bytes(made.public_bytes(serialization.Encoding.PEM))
    files[1].touch(0o600)
    files[1].write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return [str(file) for file in files]


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def slow_connections(pair, unlock, https):
    """Connections that wait for a deadline or end early. They run at the same time, a few at once."""
    login = [] if https else [('Tailscale-User-Login', 'ann')]
    headers = [('Host', HOST), *login, ('Content-Type', FORM)]
    named = 'c' * 32
    cases = {
        'no request': b'',
        'a cut request line': b'GET / HT',
        'cut headers': b'GET / HTTP/1.1\r\nHost: no',
        'no body': dict(headers=headers, body='', length=20),
        'a short body': dict(headers=[*headers, ('X-Akdbx-Request', named)], body='password=', length=20),
    }

    def run(side, name, case, cut):
        if isinstance(case, dict):
            case = pair.build(side, 'POST', unlock, **case)
        return exchange(pair.sides[side].setup, case, cut=cut)

    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        for cut in (True, False):
            jobs = {name: [pool.submit(run, side, name, case, cut) for side in (0, 1)] for name, case in cases.items()
                    if not (cut and https)}
            for name, pairs in jobs.items():
                answer = pair.compare([job.result() for job in pairs], f'{name} cut={cut}')
                print(f'  {name}, {"cut" if cut else "slow"}: {status(answer)}')
    result = pair.http('GET', unlock, [('Host', HOST), *login, ('X-Akdbx-Result', named)])
    print('  the page asks again:', re.search('(?m)^X-Akdbx-Result: (.*)', result)[1].strip())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--rounds', type=int, default=6)
    parser.add_argument('--steps', type=int, default=60)
    parser.add_argument('--slow', action='store_true', help='add the connections that wait for a deadline')
    parser.add_argument('--phones', action='store_true', help='send mostly the requests of paired phones')
    options = parser.parse_args()
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-p', 'akdbx', '--example', 'page_server', '-j', '3'], cwd=ROOT, check=True)
    tool = ROOT / 'target/debug/examples/page_server'
    seen = collections.Counter()
    for seed in range(options.seed, options.seed + options.rounds):
        with tempfile.TemporaryDirectory() as scratch:
            run_round(seed, Path(scratch), tool, options, seen)
    for name, count in sorted(seen.items()):
        print(f'{count:6} {name}')
    print(f'{sum(seen.values())} answers and {options.rounds} saved vaults agree')


def run_round(seed, scratch, tool, options, seen):
    # The Python release finds its state folder from the environment, so set that before the import.
    home = scratch / 'home'
    home.mkdir(mode=0o700)
    for name in [name for name in os.environ if name.startswith('XDG_')]:
        del os.environ[name]
    os.environ['HOME'] = str(home)
    import broker_interop
    from akdbx import broker_identity, broker_name, persistence, unlock_keys
    chance = random.Random(seed)
    folders = scratch / 'left', scratch / 'right'
    for folder in folders:
        folder.mkdir(mode=0o700)
        (folder / 'state').mkdir(mode=0o700)
        (folder / 'run').mkdir(mode=0o700)
    seeded = broker_interop.Seeded(chance)
    database = folders[0] / 'vault.kdbx'
    wall = broker_interop.build(database, chance, seeded)
    password, keyfile = broker_interop.PASSWORD, scratch / 'key.keyx'
    keyfile.write_bytes(KEYFILE)
    keyfile.chmod(0o600)
    by_key = chance.random() < .3
    if by_key:
        vault = persistence.open_encrypted(database.read_bytes(), password)
        vault.password, vault.keyfile = None, str(keyfile)
        vault.save(str(database))
        password = None
    shutil.copy2(database, folders[1] / 'vault.kdbx')
    names = broker_name.default_directory()
    if chance.random() < .5:
        broker_name.apply('set', chance.choice(['Büro <b>', 'Home & "Office"']))
    pem = certificate(scratch) if chance.random() < .5 or options.phones else None
    has_identity = chance.random() < .6
    configured = by_key and chance.random() < .4
    common = {'password': password, 'keyfile': str(keyfile) if configured else None, 'open_keyfile': str(keyfile) if by_key else None,
              'open': chance.random() < .6, 'wall': wall, 'base': 'https://' + HOST, 'certificate': pem and pem[0], 'private_key': pem and pem[1],
              'names': str(names), 'hardware': chance.random() < .5, 'submitters': seeded.submitters,
              'identity': str(scratch / 'identity') if has_identity else None}
    from test_android_attestation import Phone as Hardware
    hardware = Hardware()
    common['attestation'] = {'root': next(iter(hardware.roots)), 'apps': [[name, digest.hex()] for name, digest in hardware.apps.items()]}
    if has_identity:
        broker_identity.IdentityStore(scratch / 'identity', 'identity.json').announce(common['base'])
    setups = [{**common, 'folder': str(folder), 'database': str(folder / 'vault.kdbx'), 'port': free_port()} for folder in folders]
    print(f'seed {seed}:', {key: bool(common[key]) for key in ('open', 'password', 'keyfile', 'certificate', 'identity', 'hardware')}, flush=True)
    sides = Reference(setups[0]), Port(tool, setups[1])
    pair = Pair(sides, unlock_keys.read_challenge(database).hex())
    pair.agree(sides[0].url, sides[1].url, 'the address')
    round_ = Round(chance, pair, common, seeded, seen, Phone(common['certificate'], hardware), options.phones)
    round_.unlock = pair.agree(sides[0].url, sides[1].url, 'the address').removeprefix(common['base'])
    for step in range(options.steps):
        try:
            round_.step()
        except AssertionError as error:
            sys.exit(f'seed {seed}, step {step}: {error}')
    if options.slow:
        slow_connections(pair, round_.unlock, round_.https)
    forms = list(random_forms(chance))
    for form, *read in zip(forms, *(side({'do': 'forms', 'forms': forms}) for side in sides), strict=True):
        if read[0] != read[1]:
            sys.exit(f'seed {seed}: {form["type"]} {base64.b64decode(form["raw"])}: {read}')
        seen['a random form: ' + ('refused' if read[0] == 'malformed' else 'read')] += 1
    pair({'do': 'stop'})
    sides[1].close()
    dumps = []
    for folder in folders:
        data = (folder / 'vault.kdbx').read_bytes()
        if by_key:
            # The text of a vault is read with its password.
            vault = persistence.open_encrypted(data, None, keyfile=str(keyfile))
            vault.password, vault.keyfile = broker_interop.PASSWORD, None
            vault.save(str(folder / 'readable.kdbx'))
        else:
            (folder / 'readable.kdbx').write_bytes(data)
        dumps.append(broker_interop.dump(folder / 'readable.kdbx'))
    for expected, found in zip(*dumps, strict=True):
        assert expected == found, f'seed {seed}: the vaults differ\n{expected}\n{found}'


if __name__ == '__main__':
    main()

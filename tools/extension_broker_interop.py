#!/usr/bin/env python3
"""Drive this broker and the Python release of akdbx with one scripted browser extension each.

Both get the same random pins, fills, reads, popup requests and passkey calls. The tool compares every answer, every
message that reaches the extension (with its sealed part opened), the fill log and the saved vaults. The WebAuthn
answers have random keys: a relying party's checks take their place.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src python tools/extension_broker_interop.py target/debug/examples/extension_broker [rounds] [seed] [steps]

Every vault, key and page here is synthetic.
"""
import base64
import copy
import hashlib
import io
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fido2.webauthn import AttestationObject, AuthenticatorData
from pykeepass import PyKeePass

from akdbx import extension_host, extension_route as route, passkeys, processor_list
from akdbx.broker import Broker, open_vault_with_password
from akdbx.protocol import receive_message, send_message

import broker_interop
import kdbx_interop

PASSWORD = 'synthetic master'
OTP = 'otpauth://totp/Synthetic:ann?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Synthetic'
SHOP, LOGIN, KEYS = 'https://shop.example.com/checkout', 'https://www.example.com/login', 'https://dashboard.example.com/keys'
STRIPE = 'https://js.stripe.com/v3/elements-inner-card-' + 'c' * 32 + '.html'
FRAMES = {'SAME': 'https://shop.example.com/pay', 'SITE': 'https://auth.example.com/login?code=1', 'EVIL': 'https://evil.example.net/x',
          'STRIPE': STRIPE, 'LISTED': 'https://pay.processor.test/card', 'PLAIN': 'http://www.example.com/x'}
TOPS = {3: LOGIN, 4: KEYS, 5: SHOP, 6: 'https://github.io/x', 7: 'https://login.example.com/settings'}
TABS = {tab: [('TOP', url, None)] + [(name, frame, 'TOP') for name, frame in FRAMES.items()] + [('DEEP', STRIPE, 'SAME')] for tab, url in TOPS.items()}
JUNK = [None, True, 0, 1, 2, '', 'x', [], {}, 'https://a.test/', 'cdp', 1.0]


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


# ----- the vault -----
def build(path):
    vault = kdbx_interop.vault_4('aes256', 'aes')
    for entry in vault.entries:
        vault.delete_entry(entry)
    root = vault.root_group
    web = vault.add_group(root, 'Web')
    logins = [('Login', LOGIN), ('Auth', FRAMES['SITE']), ('Shop', SHOP), ('Keys', KEYS), ('Evil', FRAMES['EVIL']), ('Site', TOPS[7]),
              ('Second', TOPS[7]), ('Plain', 'http://www.example.com/'), ('Suffix', TOPS[6])]
    for number, (title, url) in enumerate(logins):
        entry = vault.add_entry(web if number % 2 else root, title, f'user {number}', f'password {number} é"', url=url)
        if number % 3 == 0:
            entry.otp = OTP
    vault.find_entries(title='Second', first=True).set_custom_property('KP2A_URL', 'https://login.example.com')
    only = vault.add_entry(web, 'Passkey only', 'ann', '', url=TOPS[7])
    only.set_custom_property('akdbx.passwordless', 'v1')
    only.set_custom_property('akdbx.auth-method', 'passkey')
    for title, changes in (('Card', {}), ('Old card', dict(year='2020')), ('Bad card', dict(number='4111111111111112'))):
        entry = vault.add_entry(root, title, '', '')
        entry.set_custom_property('akdbx.card', 'v1')
        for key, value in dict(broker_interop.CARD, **changes).items():
            entry.set_custom_property('akdbx.card.' + key, value, protect=True)
    for title, count in (('Home', None), ('Short', 3)):
        entry = vault.add_entry(root, title, '', '')
        entry.set_custom_property('akdbx.identity', 'v1')
        for key, value in list(broker_interop.IDENTITY.items())[:count]:
            entry.set_custom_property('akdbx.identity.' + key, value, protect=True)
    entry = vault.add_entry(root, processor_list.LIST_TITLE, '', '', notes=processor_list.OLD_HEADER_LINE + '\nhttps://pay.processor.test')
    entry.set_custom_property(processor_list.LIST_MARKER, 'v1')
    vault._password = vault.password = PASSWORD
    buffer = io.BytesIO()
    vault.save(buffer)
    path.write_bytes(buffer.getvalue())
    path.chmod(0o600)
    return float(int(max(entry.mtime for entry in vault.entries).timestamp()) + 86500)


# ----- the scripted extension -----
class Browser:
    """One attached extension. `model` says how it behaves; both sides share it."""

    def __init__(self, side, model, key, browser, version, stale):
        self.side, self.model, self.version, self.key = side, model, version, key
        self.public = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.pins, self.made, self.log, self.answers, self.changed = {}, 0, [], {}, threading.Condition()
        self.first, self.count, self.keys = None, 0, {}
        request = dict(action='extension-attach', extension_protocol=1, extension_id=route.EXTENSION_ID, browser=browser, public_key=b64(self.public))
        if version is not None:
            request['extension_version'] = version
        if stale:
            request['extension_stale'] = True
        self.socket = side.connect(request)
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()
        self.wait(lambda: self.first)
        self.id = self.first.get('channel')

    def wait(self, ready):
        with self.changed:
            found = self.changed.wait_for(ready, 60)
        assert found, 'no message from the broker'
        return found

    def read(self):
        try:
            while True:
                message = receive_message(self.socket)
                if message['type'] == 'call':
                    number, op = message.pop('id'), message.pop('op')
                    del message['type']
                    try:
                        answer = self.answer(op, message)
                    except Exception as error:
                        self.log.append(('failed', op, repr(error)))
                        answer = dict(ok=False)
                    send_message(self.socket, dict(type='reply', id=number, result=answer))
                    continue
                with self.changed:
                    if message['type'] == 'response':
                        self.answers[message['id']] = message['result']
                    elif self.first is None:
                        self.first = message
                        self.broker_key = unb64(message.get('broker_public_key', ''))
                    self.changed.notify_all()
        except Exception:
            pass

    def cipher(self, purpose):
        if purpose not in self.keys:
            bound = b'/' + self.version.encode() if self.version and route.version_parts(self.version) >= (0, 4, 0) else b''
            shared = self.key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), self.broker_key))
            info = purpose + bound + self.public + self.broker_key
            self.keys[purpose] = AESGCM(HKDF(hashes.SHA256(), 32, salt=bytes(32), info=info).derive(shared))
        return self.keys[purpose]

    def open(self, sealed, context):
        return json.loads(self.cipher(route.HKDF_INFO).decrypt(unb64(sealed['iv']), unb64(sealed['data']), context.encode()))

    def seal(self, payload, context):
        nonce = os.urandom(12)
        return dict(iv=b64(nonce), data=b64(self.cipher(route.CAPTURE_INFO).encrypt(nonce, json.dumps(payload).encode(), context.encode())))

    def chain(self, tab, document):
        documents, found = {name: (name, url, parent) for name, url, parent in TABS.get(tab, [])}, []
        while document in documents:
            name, url, document = documents[document]
            found.insert(0, dict(document_id=name, url=url))
        if self.model.get('digest') and len(found) > 1:
            url = found[-1]['url']
            found[-1].update(url='/'.join(url.split('/')[:3]), url_sha256=hashlib.sha256(url.encode()).hexdigest())
        return found

    def answer(self, op, payload):
        shown = dict(payload)
        if 'sealed' in shown:
            context = op if op == 'namecheap-page' else f'{op}:{payload["pin_id"]}'
            shown['sealed'] = self.open(shown['sealed'], context)
        self.log.append((op, shown))
        if op in self.model.get('answers', {}):
            return self.model['answers'][op]
        if op == 'frames':
            tabs = [dict(tab_id=tab, frames=[dict(document_id=name, parent_document_id=parent, url=url, visible_fields=dict(password=1, text=1))
                                             for name, url, parent in documents])
                    for tab, documents in TABS.items() if documents[0][1] == payload['top_url'] and payload['tab_id'] in (None, tab)]
            return dict(ok=True, tabs=tabs)
        if op in ('pin', 'explain'):
            chain = self.chain(payload['tab_id'], payload['document_id'])
            if not chain or chain[0]['url'] != payload['top_url']:
                return dict(ok=False)
            if op == 'explain':
                return dict(ok=True, reasons=['field-hidden'], chain=chain)
            self.made += 1
            pin = f'{self.made:032x}'
            self.pins[pin] = payload
            return {**dict(ok=True, pin_id=pin, chain=chain), **self.model.get('pinned', {})}
        if op in ('fill', 'read'):
            if self.pins.pop(payload['pin_id'], None) is None:
                return dict(state='refused')
            if op == 'fill':
                return dict(state=self.model.get('fill', 'filled'))
            facts = {key: payload[key] for key in ('tab_id', 'document_id', 'chain', 'pin_id')}
            return dict(state='read', sealed=self.seal(dict(value=self.model.get('secret', OTP), facts=facts), 'capture:' + payload['pin_id']))
        if op == 'check-totp':
            return dict(ok=True)
        if op == 'release':
            self.pins.pop(payload['pin_id'], None)
        return dict(ok=op == 'release')

    def begin(self, request):
        self.count += 1
        number = f'p{self.count}'
        send_message(self.socket, dict(request, type='request', id=number))
        return number

    def end(self, number):
        return self.wait(lambda: self.answers.pop(number, None))

    def ask(self, request):
        return self.end(self.begin(request))


# ----- the two brokers -----
class Side:
    def __init__(self, database, wall, call):
        self.database, self.start, self.call = database, wall, call
        self.browsers, self.names, self.numbers, self.known = [], [], {}, []

    def learn(self, match):
        text = match[0]
        if text not in self.numbers:
            self.numbers[text] = len(self.names)
            self.names.append(text)
        return f'<{self.numbers[text]}>'

    def hide(self, value):
        """Name the random parts by the order of their appearance."""
        if isinstance(value, dict):
            return {key: self.hide(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.hide(item) for item in value]
        if not isinstance(value, str):
            return value
        for number, browser in enumerate(self.browsers):
            if browser.id:
                value = re.sub(rf'\b{browser.id}\b', f'@{number}', value)
        value = re.sub(r'(?<=token=)[\w-]{43}', self.learn, value)
        return re.sub(r'\b(?:[0-9a-f]{64}|[0-9a-f]{32}|[0-9a-f]{16})\b', self.learn, value)

    def show(self, value):
        if isinstance(value, dict):
            if set(value) == {'credential'}:
                return {'$b64': b64(self.known[value['credential']][0])}
            return {key: self.show(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.show(item) for item in value]
        if isinstance(value, str):
            value = re.sub(r'^@(\d+)\.', lambda match: self.browsers[int(match[1])].id + '.', value)
            return re.sub(r'<(\d+)>', lambda match: self.names[int(match[1])], value)
        return value

    def request(self, request):
        return self.hide(self.call(dict(do='request', request=self.show(request))))

    def website(self, credential, challenge, origin, rp_id):
        """Check a credential as the website does, and return what does not depend on the random key."""
        response = credential['response']
        client = json.loads(unb64(response['clientDataJSON']))
        create = 'attestationObject' in response
        assert client == dict(type='webauthn.create' if create else 'webauthn.get', challenge=challenge, origin=origin, crossOrigin=False)
        data = AuthenticatorData(unb64(response['authenticatorData']))
        assert data.rp_id_hash == hashlib.sha256(rp_id.encode()).digest() and credential['id'] == credential['rawId']
        if create:
            attestation = AttestationObject(unb64(response['attestationObject']))
            assert attestation.fmt == 'none' and attestation.auth_data == data
            made = data.credential_data
            spki = serialization.load_der_public_key(unb64(response['publicKey']))
            assert spki.public_numbers().x.to_bytes(32, 'big') == made.public_key[-2] and made.credential_id == unb64(credential['id'])
            self.known.append((made.credential_id, made.public_key))
            number = len(self.known) - 1
        else:
            number, key = next((number, key) for number, (name, key) in enumerate(self.known) if name == unb64(credential['id']))
            key.verify(unb64(response['authenticatorData']) + hashlib.sha256(unb64(response['clientDataJSON'])).digest(), unb64(response['signature']))
        kept = {name: value for name, value in credential.items() if name not in ('id', 'rawId', 'response')}
        return [number, int(data.flags), data.counter, response.get('userHandle'), response.get('transports'), sorted(response), kept]

    def popup(self, browser, request, context=None, website=None, wait=None):
        """Send a request of the extension, and open the sealed part of its answer. A `sealed` one is sealed first."""
        browser, request = self.browsers[browser], self.show(request)
        if isinstance(request.get('sealed'), dict) and 'context' in request['sealed']:
            payload = request['sealed']['payload']
            if 'text' in payload:
                payload = dict(payload, value=json.dumps(payload['text']))
                del payload['text']
            request['sealed'] = browser.seal(payload, request['sealed']['context'])
        if wait is not None:
            # The window waits first; then the person decides.
            number = browser.begin(self.show(wait))
            time.sleep(.03)
            return [self.popup_answer(browser, browser.ask(request), None, None), self.popup_answer(browser, browser.end(number), context, website)]
        return self.popup_answer(browser, browser.ask(request), context, website)

    def popup_answer(self, browser, answer, context, website):
        if 'sealed' in answer and context:
            opened = browser.open(answer['sealed'], self.show(context))
            if website and 'response' in opened['values']:
                opened['values'] = self.website(opened['values'], *website)
            answer = dict(answer, sealed=opened)
        for name in ('channel', 'broker_public_key'):
            answer.pop(name, None)
        return self.hide(answer)

    def logs(self):
        # A release has no reply that a caller waits for: an answer on the same connection comes after it.
        for browser in self.browsers:
            browser.ask(dict(op='state'))
        found = [self.hide(browser.log) for browser in self.browsers]
        for browser in self.browsers:
            browser.log = []
        return found

    def saved(self):
        vault = PyKeePass(str(self.database), password=PASSWORD)
        names = {b64(name): f'credential {number}' for number, (name, _) in enumerate(self.known)}

        def state(entry):
            fields = {}
            for item in entry._element.findall('String'):
                key, value = item.find('Key').text, item.find('Value')
                text = value.text or ''
                if key == passkeys.PENDING_FIELD:
                    record = json.loads(text)
                    serialization.load_pem_private_key(record['private_key_pem'].encode(), None)
                    text = [list(record), record['v'], names[record['credential_id']], record['rp_id'], record['username'], record['user_handle']]
                elif key == passkeys.PRIVATE_KEY:
                    serialization.load_pem_private_key(text.encode(), None)
                    text = [len(line) for line in text.split('\n')]
                fields[key] = names.get(text, text) if isinstance(text, str) else text, value.get('Protected')
            # A new account has the time of the computer, which is not the same on both sides.
            changed = str(entry.mtime) if entry.mtime.timestamp() >= self.start else 'the real clock'
            return [entry.title, entry.path[:-1], fields, entry.tags, changed, len(entry.history)]
        return [state(entry) for entry in vault.entries]


class Python(Side):
    def __init__(self, database, wall):
        times = [1000.0, wall]
        broker = Broker(open_vault_with_password(database, PASSWORD), None, clock=lambda: times[0], wall_clock=lambda: times[1],
                        sms_sources_path=database.with_suffix('.sources'))
        broker.writes.public_base = 'https://node.example:9443'
        source = broker.sms.add_source('phone', 'shortcut')
        self.broker = broker

        def call(command):
            do = command['do']
            if do == 'request':
                return broker.dispatch(command['request'])
            if do == 'clock':
                times[0] += command['seconds']
                times[1] += command['seconds']
            elif do == 'approve':
                return broker.extension.approve(command['token'])
            elif do == 'text':
                broker.sms.receive(source, command['sender'], command['text'])
            else:
                broker.lock()
            return {}
        super().__init__(database, wall, call)

    def connect(self, request):
        ours, theirs = socket.socketpair()
        threading.Thread(target=self.broker.extension.attach, args=(theirs, request), daemon=True).start()
        return ours


class Rust(Side):
    def __init__(self, tool, database, wall):
        self.process = subprocess.Popen([tool, database, PASSWORD, repr(wall)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        super().__init__(database, wall, self.tell)

    def tell(self, command):
        self.process.stdin.write(json.dumps(command) + '\n')
        self.process.stdin.flush()
        return json.loads(self.process.stdout.readline())

    def connect(self, request):
        path = str(self.database.with_suffix(f'.{len(self.browsers)}'))
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(path)
            listener.listen()
            self.tell(dict(do='attach', socket=path, request=request))
            return listener.accept()[0]


# ----- the scenario -----
def difference(python, rust, place=''):
    """The first part that is not equal."""
    if isinstance(python, dict) and isinstance(rust, dict) and set(python) == set(rust):
        return next(difference(python[key], rust[key], f'{place}.{key}') for key in python if python[key] != rust[key])
    if isinstance(python, (list, tuple)) and isinstance(rust, (list, tuple)) and len(python) == len(rust):
        return next(difference(one, two, f'{place}[{number}]') for number, (one, two) in enumerate(zip(python, rust)) if one != two)
    return f'at {place or "the top"}\n  python {json.dumps(python)[:1500]}\n  rust   {json.dumps(rust)[:1500]}'


class Scenario:
    def __init__(self, chance, sides, model):
        self.chance, self.sides, self.model = chance, sides, model
        self.pins, self.lists, self.windows, self.armed, self.restores, self.count, self.outcomes = [], [], [], [], [], 0, Counter()
        self.errors = Counter()

    def both(self, name, act):
        """Do one step on both sides, and compare the answers and what the extensions got."""
        found = [act(side) for side in self.sides]
        logs = [side.logs() for side in self.sides]
        self.count += 1
        assert found[0] == found[1], f'{name}: {difference(*found)}\n  {json.dumps(found[0])[:1500]}'
        assert logs[0] == logs[1], f'{name} calls: {difference(*logs)}\n  {json.dumps(logs[0])[:1500]}'
        failed = [item for log in logs[0] for item in log if item[0] == 'failed']
        assert not failed, failed
        answer = found[0][-1] if isinstance(found[0], list) and found[0] and isinstance(found[0][-1], dict) else found[0]
        if isinstance(answer, dict):
            self.outcomes[name, 'ok' if answer.get('ok') else 'refused'] += 1
            self.errors[name, str(answer.get('error') or answer.get('state'))] += 1
        return found[0]

    def request(self, request):
        return self.both(request['action'], lambda side: side.request(copy.deepcopy(request)))

    def popup(self, request, *more, browser=0, **named):
        return self.both(str(request['op']), lambda side: side.popup(browser, copy.deepcopy(request), *more, **named))

    def clock(self, seconds):
        self.both('clock', lambda side: side.call(dict(do='clock', seconds=seconds)))

    def spoil(self, request, rate=.12, keep=('action', 'op')):
        """Sometimes a wrong, missing or additional part."""
        chance = self.chance
        if chance.random() < rate:
            name = chance.choice([key for key in request if key not in keep])
            kind = chance.random()
            if kind < .3:
                del request[name]
            elif kind < .45:
                request['more'] = 1
            else:
                request[name] = chance.choice(JUNK)
        return request

    def browser(self):
        return self.chance.choices([0, 1, 2], [16, 2, 1])[0]

    def place(self, tabs=(3, 4, 5, 6, 7), top=.5):
        tab = self.chance.choice(tabs)
        document = 'TOP' if self.chance.random() < top else self.chance.choice([*FRAMES, 'DEEP', 'GONE'])
        return tab, document

    def behave(self):
        """How the extension behaves in the next step."""
        chance, model = self.chance, self.model
        model.clear()
        if chance.random() < .2:
            model['fill'] = chance.choice(['refused', 'lost', None])
        if chance.random() < .06:
            model['pinned'] = chance.choice([dict(more=1), dict(pin_id='x'), dict(chain=[]), dict(owner_origin='https://pay.processor.test')])
        if chance.random() < .08:
            reasons = ['no-focus', 'field-hidden', 'tab-url', 'field-focus', 'timeout', 'X', 7, None]
            answer = chance.choice([dict(ok=False, reason=reason) for reason in reasons] + [dict(ok=False, error='busy'), dict(ok=True), {}])
            model['answers'] = {chance.choice(['pin', 'pin', 'frames', 'check-totp', 'fill', 'read', 'explain']): answer}
        if chance.random() < .1:
            model['digest'] = True
        model['secret'] = chance.choice([OTP, OTP, OTP, 'JBSWY3DPEHPK3PXP', 'not a key', '', 'otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=8'])

    def entry(self, title=None):
        found = self.request(dict(action='search', query=title or self.chance.choice(['Login', 'Auth', 'Shop', 'Keys', 'Site', 'Second', 'Passkey only', 'Evil'])))
        return self.chance.choice(found['entries']) if found.get('entries') else None

    def take(self, kinds):
        """One of the open pins, mostly of the fitting kind."""
        for _ in range(4):
            fitting = [pin for pin in self.pins if pin[0] in kinds]
            if fitting:
                break
            (self.pin_element if 'card' in kinds else self.pin_password)()
        pins = fitting if fitting and self.chance.random() < .93 else self.pins
        if not pins:
            return None, {}, 'f' * 64
        # An old pin has ended.
        pin = pins[-1] if self.chance.random() < .8 else self.chance.choice(pins)
        if self.chance.random() < .95:
            self.pins.remove(pin)
        return pin

    # ----- pins and fills of an agent
    def frames(self):
        request = dict(action='list-password-frames', password_protocol=1, frame_protocol=1, top_url=TOPS[self.place()[0]], route='extension')
        if self.chance.random() < .6:
            request['page_id'] = f'@{self.browser()}.{self.chance.choice(list(TOPS))}'
        self.request(self.spoil(request))

    def pin_password(self):
        chance = self.chance
        mode = chance.choice(['username', 'password', 'login', 'totp', 'read', 'read'])
        tab, document = self.place((4, 4, 4, 3), .95) if mode == 'read' else self.place((3, 4, 7), .7)
        request = dict(action='pin-password-target', password_protocol=1, page_id=f'@{self.browser()}.{tab}', frame_id=document, top_url=TOPS[tab],
                       selector=chance.choice(['#a', 'input[name="x"]', '#secret:empty']), mode=mode, route='extension')
        if mode == 'read':
            request['capture_protocol'] = 1
            if chance.random() < .9:
                request['selector'] = '#secret'
            if chance.random() < .3:
                request['read_kind'] = 'qr'
        elif mode == 'login':
            request['username_selector'] = '#user'
        elif mode == 'password' and chance.random() < .4:
            request['password_purpose'] = chance.choice(['current-password', 'new-password', 'x'])
            if chance.random() < .5:
                request['allow_autocomplete_off'] = True
        if document != 'TOP' and mode != 'read' and chance.random() < .9:
            frame = FRAMES.get(document, STRIPE)
            request.update(frame_protocol=1, frame_origin='/'.join((frame if chance.random() < .9 else LOGIN).split('/')[:3]))
        if chance.random() < .1:
            request['explain'] = True
        answer = self.request(self.spoil(request))
        if 'target' in answer:
            self.pins.append((mode, request, answer['target']))

    def fill_password(self):
        chance = self.chance
        kind, request, target = self.take(('username', 'password', 'login', 'totp'))
        titles = {LOGIN: 'Login', KEYS: 'Keys', TOPS[7]: 'Site'}
        title = 'Auth' if request.get('frame_id') == 'SITE' else titles.get(request.get('top_url'))
        entry = self.entry(title if chance.random() < .85 else None)
        if entry is None:
            return
        fill = dict(action='fill', handle=entry['handle'], target=target, target_protocol=1)
        if kind == 'totp':
            url = FRAMES['SITE'] if request['frame_id'] == 'SITE' else request['top_url']
            fill.update(action='fill-totp', target_url=url if chance.random() < .9 else LOGIN)
        else:
            fill['mode'] = kind if kind and chance.random() < .93 else chance.choice(['username', 'password', 'login', 'x'])
        self.request(self.spoil(fill, .08))

    def capture(self):
        _, request, target = self.take(('read',))
        entry = self.entry('Keys' if self.chance.random() < .85 else None)
        if entry is None:
            return
        metadata = {key: entry.get(key) for key in ('title', 'username', 'url', 'group')}
        capture = dict(action='capture-totp', totp_capture_protocol=1, handle=entry['handle'], metadata=metadata, target=target)
        if 'read_kind' in request:
            capture['read_kind'] = 'qr'
        self.request(self.spoil(capture, .08))

    def capture_secret(self):
        """Save a shown secret in an entry or in a new record."""
        chance = self.chance
        _, request, target = self.take(('read',))
        capture = dict(action='capture-secret', capture_protocol=1, target=target, field=chance.choice(['client_secret'] * 8 + ['api_key', 'Password', '1x']))
        if chance.random() < .4:
            capture.update(create=True, metadata=dict(title=f'Record {chance.randrange(9)}', username='key', url=chance.choice([KEYS, KEYS, KEYS, LOGIN]), group='Web'))
        else:
            entry = self.entry('Keys' if chance.random() < .85 else None)
            if entry is None:
                return
            capture.update(handle=entry['handle'], metadata={key: entry.get(key) for key in ('title', 'username', 'url', 'group')})
            if chance.random() < .6:
                capture['replace'] = True
        self.clock(1)
        self.request(self.spoil(capture, .08))

    def pin_element(self):
        chance, (tab, document) = self.chance, self.place((5, 5, 3))
        kind = chance.choice(['card', 'identity', 'code'])
        field = chance.choice(dict(card=['cc-number', 'cc-csc', 'cc-exp', 'cc-name', 'cc-type'], code=['one-time-code'],
                                   identity=['given-name', 'name', 'email', 'tel', 'tel', 'tel-national', 'bday', 'bday-day', 'postal-code', 'country'])[kind])
        field = chance.choice(['x', 'webhook-url', 'cc-type']) if chance.random() < .06 else field
        request = {'action': f'pin-{kind}-target', ('sms' if kind == 'code' else kind) + '_protocol': 1, 'page_id': f'@{self.browser()}.{tab}',
                   'frame_id': document, 'top_url': TOPS[tab], 'selector': '#field', 'field': field, 'route': 'extension'}
        frame = TOPS[tab] if document == 'TOP' else FRAMES.get(document, STRIPE)
        if kind == 'code' or chance.random() < .5:
            request['frame_url'] = frame
        if kind != 'code' and chance.random() < .2:
            request.update(field_purpose=field, allow_autocomplete_off=chance.random() < .8)
        if kind == 'identity' and field == 'tel' and chance.random() < .6:
            request.update(phone_digit=chance.choice([1, 2, 4, 5, 0]), of_last=chance.choice([4, 4, 2]))
        if kind == 'identity' and chance.random() < .2:
            request.update(address_processor=True, frame_url_sha256=hashlib.sha256(frame.encode()).hexdigest())
        if kind == 'card' and 'frame_url' not in request and chance.random() < .4:
            request['checkout_frame'] = 'visible'
        answer = self.request(self.spoil(request))
        if 'target' in answer:
            self.pins.append((kind, request, answer['target']))

    def fill_element(self):
        chance = self.chance
        kind, request, target = self.take(('card', 'identity', 'code'))
        if kind == 'code':
            texts = self.request(dict(action='sms-wait', sms_protocol=1)).get('messages') or [dict(id='x')]
            fill = dict(action='fill-sms-code', sms_protocol=1, message=chance.choice(texts)['id'], target=target, target_protocol=1)
        else:
            kind = kind if kind in ('card', 'identity') else 'card'
            search = dict(action='search-cards' if kind == 'card' else 'search-identities', query='', **{kind + '_protocol': 1})
            entries = self.request(search).get('entries')
            if not entries:
                return
            entry = entries[0] if chance.random() < .7 else chance.choice(entries)
            fill = {'action': f'fill-{kind}', kind + '_protocol': 1, 'handle': entry['handle'], 'target': target,
                    'field': request.get('field', 'cc-number') if chance.random() < .93 else 'name'}
            if request.get('field') == 'cc-exp':
                fill['format'] = chance.choice(['MM/YY', 'YYYY-MM', 'x'])
            if kind == 'identity' and chance.random() < .3:
                fill['notify_page'] = True
        self.request(self.spoil(fill, .08))

    # ----- the popup of a person
    def list(self):
        chance = self.chance
        kind = chance.choice(['login', 'totp', 'card', 'identity'] * 4 + ['x'])
        tab, document = self.place((5,) if kind in ('card', 'identity') else (3, 4, 7), .75)
        chain = self.sides[0].browsers[0].chain(tab, document) or [dict(document_id=document, url=SHOP)]
        request = dict(op='match', tab_id=tab, document_id=document, top_url=TOPS[tab], chain=chain, kind=kind)
        if kind == 'totp':
            request['probe_id'] = '0' * 32
        browser = self.browser()
        answer = self.popup(self.spoil(request), 'match', browser=browser)
        for row in answer.get('sealed', {}).get('values', {}).get('entries', []):
            self.lists.append((browser, kind, request, row))

    def release(self):
        chance = self.chance
        if not self.lists or chance.random() < .6:
            self.list()
        if not self.lists:
            return
        browser, kind, request, row = self.lists.pop(-1 if chance.random() < .7 else chance.randrange(len(self.lists)))
        roles = dict(login=['username', 'password'], totp=['totp'], card=['cc-number', 'cc-exp', 'cc-csc', 'cc-name', 'cc-exp-month'],
                     identity=['given-name', 'email', 'tel', 'tel-national', 'bday', 'country', 'address-line3'])[kind]
        chosen = chance.sample(roles, chance.randrange(1, len(roles) + 1))
        if chance.random() < .06:
            chosen.append(chance.choice(['username', 'x', chosen[0], 1, []]))
        formats = {'cc-exp': chance.choice(['MM/YY', 'MMYYYY', 'x'])} if 'cc-exp' in chosen and chance.random() < .6 else {}
        message = {key: value for key, value in request.items() if key in ('tab_id', 'document_id', 'top_url', 'chain')}
        message.update(op='release', handle=row['handle'], roles=chosen, formats=formats)
        # Another browser cannot use the row.
        browser = browser if chance.random() < .95 else self.browser()
        answer = self.popup(self.spoil(message, .08), 'release:' + row['handle'], browser=browser)
        token = answer.get('sealed', {}).get('values', {}).get('restore')
        if token:
            self.restores.append((browser, token))

    def restore(self):
        browser, token = self.restores.pop() if self.restores else (0, 'f' * 64)
        if self.chance.random() < .2:
            self.clock(31)
        self.popup(self.spoil(dict(op='restore', token=token), .1), browser=browser if self.chance.random() < .9 else 1)

    def text(self):
        text = self.chance.choice(['G-482913 is your Google verification code.', 'Your code is 1234', 'Hello', 'Use 777 888 to sign in to example.com'])
        self.both('text', lambda side: side.call(dict(do='text', sender='Synthetic', text=text)))
        self.clock(1)

    def state(self):
        self.popup(dict(op=self.chance.choice(['state'] * 5 + ['x', 7, [], None])), browser=self.browser())
        # This broker has no answer yet for the parts that it does not have.
        known = self.sides[1].request(dict(action='ping'))
        self.both('ping', lambda side: {key: value for key, value in side.request(dict(action='ping')).items() if key in known})

    # ----- passkeys
    def options(self, kind, rp_id):
        chance, known = self.chance, len(self.sides[0].known)
        challenge = b64(chance.randbytes(chance.choice([32] * 12 + [8])))
        names = [dict(type='public-key', id=dict(credential=chance.randrange(known)) if known and chance.random() < .8 else {'$b64': 'AQEB'})
                 for _ in range(chance.choice([0, 0, 1, 3]))]
        if kind == 'get':
            options = dict(rpId=rp_id, challenge={'$b64': challenge}, allowCredentials=names)
        else:
            options = dict(rp=dict(id=rp_id, name=chance.choice(['Synthetic RP', '', 'x' * 256])), pubKeyCredParams=[dict(type='public-key', alg=chance.choice([-7] * 9 + [-257]))],
                           user=dict(id={'$b64': b64(b'user')}, name=chance.choice(['ann', 'bob é', ''])), challenge={'$b64': challenge},
                           excludeCredentials=names if chance.random() < .4 else [])
            if chance.random() < .2:
                options['authenticatorSelection'] = dict(authenticatorAttachment=chance.choice(['cross-platform', 'cross-platform', 'platform', []]))
        if rp_id is None:
            del (options if kind == 'get' else options['rp'])['rpId' if kind == 'get' else 'id']
        return options, challenge

    def rp_id(self):
        return self.chance.choices(['example.com', 'login.example.com', None, 'evil.example.net', 'com'], [10, 3, 2, 1, 1])[0]

    def pin_passkey(self):
        chance = self.chance
        entry = self.entry(chance.choice(['Site', 'Site', 'Site', 'Second', 'Passkey only', 'Login']))
        if entry is None:
            return
        self.clock(1)
        tab, document = 7 if chance.random() < .95 else 3, 'TOP' if chance.random() < .95 else 'SAME'
        mode = chance.choice(['create', 'get'])
        metadata = {key: entry.get(key) for key in ('title', 'username', 'url', 'group')}
        browser = self.browser()
        request = dict(action='pin-passkey', passkey_protocol=1, route='extension', page_id=f'@{browser}.{tab}', frame_id=document, top_url=TOPS[tab],
                       mode=mode, handle=entry['handle'], metadata=metadata)
        if chance.random() < .3:
            request['rp_id'] = self.rp_id() or 'x'
        answer = self.request(self.spoil(request))
        if 'target' not in answer:
            return
        pins = [side.browsers[browser] for side in self.sides]
        pin = f'{pins[0].made:032x}'
        assert pins[0].made == pins[1].made
        self.armed.append((browser, pin, mode, tab, document, answer['target'], request.get('rp_id')))

    def passkey(self):
        chance = self.chance
        if not self.armed:
            return self.pin_passkey()
        browser, pin, mode, tab, document, target, wanted = self.armed.pop(chance.randrange(len(self.armed)))
        if chance.random() < .1:
            note = dict(op='passkey-note', pin_id=pin, reason=chance.choice(['untrusted', 'seal', 'no-reply', 'x', None]))
            self.popup(self.spoil(note), browser=browser)
            return self.result(target)
        kind = mode if chance.random() < .95 else 'get'
        rp_id = wanted if wanted and chance.random() < .9 else self.rp_id()
        options, challenge = self.options(kind, rp_id)
        url = TOPS[tab] if chance.random() < .95 else 'https://evil.example.net/'
        facts = self.spoil(dict(tab_id=tab, document_id=document, pin_id=pin, kind=kind, url=url), .06)
        payload = dict(text=dict(kind=kind, options=options), facts=facts)
        self.clock(1)
        request = self.spoil(dict(op='passkey', pin_id=pin, sealed=dict(payload=payload, context='passkey-request:' + pin)), .05)
        origin = '/'.join(TOPS[tab].split('/')[:3])
        rp = rp_id or origin[8:]
        self.popup(request, 'passkey:' + pin, (challenge, origin, rp), browser=browser if chance.random() < .95 else 1)
        self.result(target)

    def result(self, target):
        self.request(self.spoil(dict(action='passkey-result', passkey_protocol=1, target=target, timeout=0), .05))

    def commit(self):
        entry = self.entry(self.chance.choice(['Site', 'Site', 'Second', 'Passkey only']))
        if entry is None:
            return
        # Without a later second, the save is refused after a real second.
        if self.chance.random() < .98:
            self.clock(1)
        metadata = {key: entry.get(key) for key in ('title', 'username', 'url', 'group')}
        request = dict(action='commit-passkey', passkey_protocol=1, handle=entry['handle'], metadata=metadata,
                       decision=self.chance.choice(['site-accepted', 'site-accepted', 'site-accepted', 'discard']))
        if self.chance.random() < .4:
            request['replace'] = True
        self.request(self.spoil(request, .08))

    def window(self):
        chance = self.chance
        kind, rp_id, browser = chance.choice(['create', 'get', 'get']), self.rp_id(), self.browser()
        options, challenge = self.options(kind, rp_id)
        url = chance.choice([TOPS[7]] * 9 + ['https://new.example.com/join', 'http://login.example.com/', 'x'])
        facts = self.spoil(dict(tab_id=chance.choice([7, 8]), document_id='TOP', kind=kind, url=url), .06)
        payload = dict(text=dict(kind=kind, options=options), facts=facts)

        def offer(side):
            """The number of the request names the context of its answer."""
            scripted = side.browsers[browser]
            shown = side.show(copy.deepcopy(payload))
            sealed = scripted.seal(dict(value=json.dumps(shown['text']), facts=shown['facts']), 'passkey-offer')
            answer = scripted.ask(dict(op='passkey-offer', sealed=sealed))
            return side.popup_answer(scripted, answer, 'passkey-offer:' + str(answer.get('request_id')), None)
        answer = self.both('passkey-offer', offer)
        number = answer.get('request_id')
        if number is None:
            return
        shown = self.popup(self.spoil(dict(op='passkey-window-details', request_id=number), .04), 'passkey-details:' + number, browser=browser)
        rows = shown.get('sealed', {}).get('values', {}).get('candidates', [])
        self.clock(1)
        if chance.random() < .05:
            self.clock(100)
        choice = dict(choice=chance.choice(['cancel', 'fallback', 'cancel', 'fallback', 'x', []])) if not rows or chance.random() < .2 else \
            dict(choice='use', index=chance.randrange(len(rows)) if chance.random() < .95 else chance.choice([-1, 99, '0', None]))
        decide = dict(op='passkey-decide', request_id=number, sealed=dict(payload=dict(value=choice, facts=dict(request_id=number)), context='passkey-decide:' + number))
        origin = 'https://' + url.split('/')[2] if '/' in url else ''
        website = (challenge, origin, rp_id or origin[8:])
        wait = dict(op='passkey-window-wait', request_id=number)
        if choice['choice'] in ['use', 'fallback'] and choice.get('index', 0) in range(len(rows) or 1) and chance.random() < .4:
            self.popup(decide, 'passkey-window:' + number, website, browser=browser, wait=wait)
        else:
            self.popup(self.spoil(decide, .04), browser=browser)
            # Without a decision, the wait ends only at its limit.
            cancel = dict(payload=dict(value=dict(choice='cancel'), facts=dict(request_id=number)), context='passkey-decide:' + number)
            self.popup(dict(op='passkey-decide', request_id=number, sealed=cancel), browser=browser)
            self.popup(wait, 'passkey-window:' + number, website, browser=browser)

    def run(self, steps):
        weights = {self.frames: 2, self.pin_password: 8, self.fill_password: 7, self.capture: 2, self.capture_secret: 4, self.pin_element: 10, self.fill_element: 9, self.list: 4,
                   self.release: 9, self.restore: 1, self.text: 2, self.state: 1, self.pin_passkey: 4, self.passkey: 5, self.commit: 3, self.window: 6}
        for _ in range(steps):
            step = self.chance.choices(list(weights), list(weights.values()))[0]
            self.behave()
            step()
            if self.chance.random() < .04:
                self.clock(self.chance.choice([5, 29, 31, 61]))
        self.both('log', lambda side: side.request(dict(action='fill-log')))
        self.both('vault', lambda side: side.saved())
        self.both('lock', lambda side: side.call(dict(do='lock')))
        for step in (self.state, self.list, self.window, self.pin_password, self.pin_element, self.state):
            step()


def play(tool, folder, seed, steps):
    chance = random.Random(seed)
    first, second = folder / 'python.kdbx', folder / 'rust.kdbx'
    wall = build(first)
    shutil.copy(first, second)
    second.chmod(0o600)
    sides, model = [Python(first, wall), Rust(tool, second, wall)], {}
    built = extension_host.built_version()
    kinds = [('helium', built, False), ('firefox', chance.choice(['0.3.0', '0.12.0', '0.20.1', '0.23.0', built, None]), False),
             ('chrome', chance.choice([built, route.EXTENSION_VERSION + '.1', '0.32.0', '99.0.0']), chance.random() < .3)]
    scenario = Scenario(chance, sides, model)
    try:
        for number, kind in enumerate(kinds):
            key = ec.generate_private_key(ec.SECP256R1())
            for side in sides:
                side.browsers.append(Browser(side, model, key, *kind))

            def attached(side):
                first = dict(side.browsers[number].first)
                return side.hide({key: value for key, value in first.items() if key not in ('channel', 'broker_public_key')})
            answer = scenario.both('attached', attached)
            if number < 2 or chance.random() < .8:
                token = re.search('<[0-9]+>', answer['pairing']['url'])[0]
                assert scenario.both('approve', lambda side: side.call(dict(do='approve', token=side.show(token)))) is True
        scenario.run(steps)
    finally:
        for side in sides:
            for browser in side.browsers:
                # Without this, a thread that reads keeps the connection open.
                browser.socket.shutdown(socket.SHUT_RDWR)
                browser.socket.close()
        sides[1].process.stdin.close()
        sides[1].process.wait(30)
    return scenario


def main():
    tool, rounds, seed, steps = sys.argv[1], *(int((sys.argv[place:] or [default])[0]) for place, default in ((2, 20), (3, 1), (4, 150)))
    total, outcomes, errors, wrong = 0, Counter(), Counter(), 0
    for number in range(seed, seed + rounds):
        with tempfile.TemporaryDirectory() as folder:
            try:
                scenario = play(tool, Path(folder), number, steps)
            except AssertionError as error:
                wrong += 1
                print(f'seed {number}: {error}')
                if wrong > 4:
                    break
                continue
            total += scenario.count
            outcomes.update(scenario.outcomes)
            errors.update(scenario.errors)
    names = sorted({name for name, _ in outcomes})
    print(', '.join(f'{name} {outcomes[name, "ok"]}+{outcomes[name, "refused"]}' for name in names))
    if os.environ.get('ERRORS'):
        print('\n'.join(f'{count} {name}: {error}' for (name, error), count in sorted(errors.items())))
    print(f'{total} equal steps in {rounds} rounds (accepted+refused above), {wrong} rounds with a difference')
    sys.exit(bool(wrong))


if __name__ == '__main__':
    main()

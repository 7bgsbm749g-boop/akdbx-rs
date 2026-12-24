#!/usr/bin/env python3
"""Compare the browser extension's rules, sealed messages and passkey encodings of both implementations.

Run it with the Python implementation on PYTHONPATH:
    python tools/extension_interop.py target/debug/examples/extension_values [count] [seed]

`count` is the number of random calls of each kind. Every key here is made for the run.
"""
import base64
import copy
import hashlib
import json
import random
import subprocess
import sys
import threading
from collections import Counter

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fido2.cose import CoseKey
from fido2.server import Fido2Server
from fido2.webauthn import (AttestedCredentialData, PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity)

from akdbx import extension_host, extension_route as route, passkeys

HOSTS = ['www.example.com', 'login.example.com', 'example.com', 'pay.example.com', 'evil.example.net', 'js.stripe.com', 'm.stripe.com',
         'www.bank.co.uk', 'bank.co.uk', 'co.uk', 'user.github.io', 'github.io', '127.0.0.1', '192.0.2.7', '[::1]', 'localhost',
         'pay.processor.test', 'other.processor.test', 'xn--bcher-kva.example', 'www.computop-paygate.com', 'EXAMPLE.com', 'bücher.example']
SITES = [host for host in HOSTS if host not in ('EXAMPLE.com', 'bücher.example')]
RESTS = ['', '/', '/login', '/pay?x=1#f', '/v3/elements-inner-card-' + 'a' * 32 + '.html', '?q', '/' + 'x' * 4100, '/a b', '/\x00']
APPROVED = [[], [], ['https://pay.processor.test'], ['https://pay.processor.test', 'https://js.stripe.com:8443'], ['https://user.github.io']]
VERSIONS = ['0.3.9', '0.4.0', '0.32.4', '0.32.3', '0.32.5', '0.32.6', '1.0.0', '00.1.2', '0.1', '0.1.2.3.4', '0.123456.1', '99999.99999.99999.999999999',
            '99999.99999.99999.9999999999', '0.4.0.0', '0.4.0.01', '٠.4.0', ' 0.4.0', '0.4.0\n', '', '-1.0.0', '+1.0.0', '0.32.4.65535']
JUNK = [None, True, False, 0, 1, -7, -7.0, 1.5, '', 'x', 'public-key', [], ['x'], {}, {'$b64': 'AAAA'}, {'$b64': 'A'}, {'$b64': 'AA=='},
        {'$b64': 'A' * 30, 'x': 1}, {'$b64': 'AB'}, {'$b64': 5}]


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def plain(value):
    return value if value is None or isinstance(value, (str, int, float, bool)) else json.loads(json.dumps(value))


def attempt(function, *args):
    try:
        return {'ok': plain(function(*args))}
    except route.ExtensionError:
        return 'refused'
    except passkeys.Refusal as error:
        return [error.name, error.reason]
    except Exception:
        return 'failed'


def pem(key, form=serialization.PrivateFormat.PKCS8, locked=False):
    lock = serialization.BestAvailableEncryption(b'x') if locked else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, form, lock).decode()


def point(key):
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


# ----- the calls of each kind: a generator gives (call, expected answer or a check) -----
class Calls:
    def __init__(self, seed):
        self.chance = random.Random(seed)
        self.keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(6)]
        self.signers = [*self.keys, ed25519.Ed25519PrivateKey.generate(), rsa.generate_private_key(65537, 2048)]
        traditional = serialization.PrivateFormat.TraditionalOpenSSL
        good = [pem(key) for key in self.signers] + [pem(self.keys[0], traditional), pem(self.signers[-1], traditional)]
        wrapped = good[0].replace('\n', '\r\n')
        self.pems = good + [wrapped, 'text before\n' + good[1], good[0] + good[1]]
        self.bad = [pem(ec.generate_private_key(ec.SECP384R1())), pem(ec.generate_private_key(ec.SECP256K1())),
                    pem(dsa.generate_private_key(2048)), pem(self.keys[0], locked=True), good[0].replace('PRIVATE', 'PUBLIC'), '', 'x',
                    good[0][:-40], good[0].replace('M', '!', 1)]

    def url(self):
        chance = self.chance
        scheme = chance.choice(['https://'] * 14 + ['http://', 'HTTPS://', 'about:', ''])
        user = chance.choice([''] * 14 + ['user@'])
        port = chance.choice([''] * 9 + [':443', ':8443', ':bad', ':0'])
        return scheme + user + chance.choice(HOSTS) + port + chance.choice(RESTS)

    def origin(self):
        return 'https://' + self.chance.choice(SITES) + self.chance.choice(['', '', '', ':8443'])

    def version(self):
        chance = self.chance
        if chance.random() < .4:
            return '.'.join(str(chance.choice([0, 0, 1, 4, 31, 32, 33, 10 ** chance.randrange(10)])) for _ in range(chance.choice([3, 4])))
        return chance.choice(VERSIONS + [None, extension_host.built_version()])

    def versions(self):
        version, stale = self.version(), self.chance.random() < .2
        valid = version is None or route.valid_extension_version(version)
        expected = [route.version_status(version, stale), plain(version and route.version_parts(version))] if valid else None
        return ['version', version, stale], expected

    def reason(self):
        words = sorted(route.REFUSAL_WORDS)
        if self.chance.random() < .4:
            reason = self.chance.choice(sorted(route.EXTENSION_REASONS | set(passkeys.REASONS)))
        else:
            reason = '-'.join(self.chance.choice(words + ['X', '']) for _ in range(self.chance.randrange(1, 4)))
        return ['reason', reason], [reason if reason in route.EXTENSION_REASONS else None, passkeys.describe(reason)]

    def public_key(self):
        raw = bytearray(point(self.chance.choice(self.keys)))
        if self.chance.random() < .5:
            raw[self.chance.choice([0, 1, 40, 64])] ^= self.chance.choice([1, 2, 128])
        text = b64(raw[:self.chance.choice([65] * 8 + [64, 33])])
        text = self.chance.choice([text] * 6 + [text + '=', text[:-1] + '!', text[:-1] + 'B', ' ' + text])
        return ['public key', text], attempt(route.public_key_bytes, text) != 'refused'

    def pairing(self):
        digest = self.chance.randbytes(32)
        return ['pairing', b64(digest)], route.pairing_code(digest)

    def chain(self):
        chance = self.chance
        depth = chance.choice([1, 1, 2, 2, 2, 3, 4, 9, 10])
        same = self.url() if chance.random() < .7 else None
        hops = [dict(document_id=f'D{n}', url=same if same and chance.random() < .6 else self.url()) for n in range(depth)]
        if chance.random() < .35 and depth > 1:
            hops[-1].update(url=self.origin(), url_sha256='0' * chance.choice([64] * 6 + [63]))
        message = dict(tab_id=chance.choice([0, 1, 7, 2 ** 31 - 1]), document_id=hops[-1]['document_id'], top_url=hops[0]['url'], chain=hops)
        if chance.random() < .25:
            broken = copy.deepcopy(message)
            place = chance.choice([broken, broken['chain'][0], broken['chain'][-1]])
            name = chance.choice(list(place))
            if chance.random() < .2:
                del place[name]
            elif chance.random() < .2:
                place['more'] = 1
            else:
                place[name] = chance.choice([None, True, '', 1.0, -1, 2 ** 31, 'D 1', 'D' * 65, [], {}, 'https://a.test/', 'é'])
            message = broken
        discover, approved = chance.random() < .5, chance.choice(APPROVED)

        def expected():
            tab, document, _, chain = route._facts(message, discover_checkout=discover)
            return [tab, document, chain, dict(
                login=attempt(route.login_origin, chain),
                card=attempt(lambda: route.card_route(chain, approved) or True),
                address=attempt(lambda: route.address_route(chain, approved) or True),
                identity=attempt(lambda: route.identity_route(chain) or True),
                reasons=[route.route_reason(kind, chain, approved) for kind in ('card', 'identity', 'code')])]
        return ['chain', message, discover, approved], attempt(expected)

    def owner(self):
        owner = self.origin() if self.chance.random() < .8 else self.url()
        frame = self.url() if self.chance.random() < .7 else owner + '/x'
        return ['owner', owner, frame], route.owner_on_site(owner, frame)

    def value(self, deep=2):
        chance = self.chance
        if deep and chance.random() < .4:
            items = [self.value(deep - 1) for _ in range(chance.randrange(4))]
            return items if chance.random() < .5 else {f'k{n}é"\\': item for n, item in enumerate(items)}
        return chance.choice([None, True, 0, -5, 2 ** 40, 1.5, 'a', 'é\n\x7f\u2028"\\', '\U0001f511', 'x' * 700])

    def channel(self):
        """Both sides seal, and each opens the other's message with the keys of its own derivation."""
        chance = self.chance
        own, other = chance.sample(self.keys, 2)
        version = chance.choice([None, '0.3.9', '0.3.9.7', '0.4.0', '0.31.0.99', extension_host.built_version()])
        values = {name: self.value(0) if chance.random() < .3 else 'text é"' for name in ('username', 'password')[:chance.randrange(3)]}
        facts, context = self.value(), chance.choice(['match', 'fill:' + 'a' * 32, 'é'])
        # The channel of the other implementation, with the broker's key given.
        generate, ec.generate_private_key = ec.generate_private_key, lambda curve: own
        try:
            channel = route.Channel(None, None, 'chrome', point(other), version)
        finally:
            ec.generate_private_key = generate
        shared, bound = other.exchange(ec.ECDH(), own.public_key()), b'/' + version.encode() if channel.supports_capture() else b''
        keys = {purpose: HKDF(hashes.SHA256(), 32, salt=bytes(32), info=purpose + bound + point(other) + point(own)).derive(shared)
                for purpose in (route.HKDF_INFO, route.CAPTURE_INFO)}
        message = chance.choice([{'value': self.value(), 'facts': facts}] * 4 + [['a'], 'text', None])
        purpose = route.CAPTURE_INFO if chance.random() < .85 else route.HKDF_INFO
        nonce = chance.randbytes(12)
        data = AESGCM(keys[purpose]).encrypt(nonce, json.dumps(message, ensure_ascii=chance.random() < .5).encode(), context.encode())
        sealed = dict(iv=b64(nonce), data=b64(data))
        if chance.random() < .2:
            sealed[chance.choice(['iv', 'data', 'more'])] = chance.choice(['', 'AAAA', None, 7, b64(data[:-1]), 'A' * 50000])
        opened_as = context if chance.random() < .9 else 'other'

        def check(answer):
            own_sealed, opened = answer
            plain_text = AESGCM(keys[route.HKDF_INFO]).decrypt(unb64(own_sealed['iv']), unb64(own_sealed['data']), context.encode())
            assert len(unb64(own_sealed['iv'])) == 12 and set(own_sealed) == {'iv', 'data'}
            assert plain_text == json.dumps(dict(values=values, facts=facts), separators=(',', ':')).encode()
            wanted = channel.open(sealed, opened_as)
            assert opened == wanted, (opened, wanted, message)
        return ['channel', pem(own), b64(point(other)), version, values, facts, context, sealed, opened_as], check

    def rp_id(self, origin=None):
        host = (origin or self.origin()).split('//')[1].split(':8443')[0]
        parts = host.split('.')
        return self.chance.choice([host] * 3 + ['.'.join(parts[n:]) for n in range(len(parts))] + [host.upper(), 'x' + host, '.' + host, host + '.',
                                                                                                 '', 'é', 'evil.example.net', 'a' * 254, host[1:]])

    def rp(self):
        origin = self.origin()
        rp_id = self.rp_id(origin)
        # The broker gives a serialized origin.
        origin = route._origin(origin)
        return ['rp', rp_id, origin], passkeys.rp_id_valid(rp_id, origin)

    def options(self):
        chance, origin = self.chance, route._origin(self.origin())
        kind = chance.choice(['create', 'create', 'get'])
        data = lambda low, high: {'$b64': b64(chance.randbytes(chance.randrange(low, high)))}
        known = lambda: [dict(type=chance.choice(['public-key'] * 4 + ['other', None]), id=data(0, 40), transports=['usb'])
                         for _ in range(chance.choice([0, 1, 3, 64, 65]))]
        rp_id = passkeys.origin_host(origin) if chance.random() < .7 else self.rp_id(origin)
        if kind == 'get':
            options = dict(rpId=rp_id, challenge=data(14, 40), allowCredentials=known(), userVerification='required')
        else:
            options = dict(rp=dict(id=rp_id, name='Synthetic é'), user=dict(id=data(0, 66), name=chance.choice(['ann', '', 'é' * 256, 'x' * 257]),
                                                                            displayName='Ann'),
                           challenge=data(14, 40), excludeCredentials=known(), extensions=dict(credProps=chance.choice([True, False, 1])),
                           pubKeyCredParams=[dict(type='public-key', alg=chance.choice([-7, -7, -7.0, -8, -257, True])) for _ in range(chance.choice([0, 1, 2, 2, 33]))],
                           authenticatorSelection=dict(authenticatorAttachment=chance.choice(['platform', 'cross-platform', 'x', None, [], 7])))
        for _ in range(chance.choice([0, 0, 0, 1, 1, 2])):
            place = chance.choice([options, options, *[item for item in options.values() if isinstance(item, dict)]])
            if place:
                name = chance.choice(list(place))
                if chance.random() < .3:
                    del place[name]
                else:
                    place[name] = copy.deepcopy(chance.choice(JUNK))
        text = json.dumps(dict(kind=kind, options=options), ensure_ascii=chance.random() < .5)
        if chance.random() < .06:
            text = chance.choice([text[:-1], text + ' ', '[]', '1', json.dumps(dict(kind='other', options={})), json.dumps(dict(kind=kind)),
                                  json.dumps(dict(kind=kind, options=[])), json.dumps(dict(kind=kind, options=options, more=1))])

        def expected():
            # As the broker reads the text before it parses the options.
            try:
                request = json.loads(text)
            except ValueError:
                raise passkeys.Refusal('invalid request', 'TypeError') from None
            if not isinstance(request, dict) or set(request) != {'kind', 'options'} or request['kind'] != kind or not isinstance(request['options'], dict):
                raise passkeys.Refusal('invalid request', 'TypeError')
            found = (passkeys.parse_get if kind == 'get' else passkeys.parse_create)(request['options'], origin)
            found['challenge'] = b64(found['challenge'])
            for name in {'allow', 'exclude'} & set(found):
                found[name] = [b64(item) for item in found[name]]
            return found
        expected = attempt(expected)
        return ['options', kind, text, origin], expected['ok'] and expected if isinstance(expected, dict) else expected

    def register(self):
        chance = self.chance
        origin, key, name = route._origin(self.origin()), chance.choice(self.keys), chance.randbytes(chance.choice([1, 16, 32, 32, 200, 300]))
        rp_id, challenge = passkeys.origin_host(origin), chance.randbytes(chance.choice([16, 32, 100]))
        attachment, props, backed_up = chance.choice(['platform', 'cross-platform']), chance.random() < .5, chance.random() < .5
        expected = passkeys.registration(rp_id, origin, challenge, attachment=attachment, cred_props=props, key=key, credential_id=name,
                                         backed_up=backed_up)
        return ['register', rp_id, origin, b64(challenge), attachment, props, backed_up, pem(key), b64(name)], plain(expected)

    def relying_party(self):
        """A website's library checks a registration, and a sign-in with any kind of key."""
        chance = self.chance
        origin = 'https://login.example.com'
        server = Fido2Server(PublicKeyCredentialRpEntity(name='Synthetic', id='example.com'))
        user = PublicKeyCredentialUserEntity(id=b'user', name='ann', display_name='Ann')
        if chance.random() < .4:
            options, state = server.register_begin(user, user_verification='required')
            challenge = json.loads(json.dumps(dict(options.public_key), default=str))['challenge']

            def check(answer):
                found = server.register_complete(state, answer[0])
                assert found.credential_data.credential_id == name and found.credential_data.aaguid == passkeys.AAGUID and found.counter == 0
            name = chance.randbytes(32)
            return ['register', 'example.com', origin, challenge, 'platform', True, True, pem(chance.choice(self.keys)), b64(name)], check
        signer, name = chance.choice(self.signers), chance.randbytes(32)
        algorithm = -7 if signer in self.keys else -8 if isinstance(signer, ed25519.Ed25519PrivateKey) else -257
        credential = AttestedCredentialData.create(bytes(16), name, CoseKey.for_alg(algorithm).from_cryptography_key(signer.public_key()))
        options, state = server.authenticate_begin([credential], user_verification='required')
        challenge = json.loads(json.dumps(dict(options.public_key), default=str))['challenge']
        wrong = chance.random() < .3

        def check(answer):
            try:
                assert server.authenticate_complete(state, [credential], answer['ok']) == credential and not wrong
            except ValueError:
                assert wrong
        site = chance.choice(['https://evil.example.net', 'https://example.com.evil.test']) if wrong else origin
        return ['sign', 'example.com', site, challenge, b64(name), pem(signer), 'dXNlcg', True, True, None], check

    def sign(self):
        chance = self.chance
        origin, private, hashed = route._origin(self.origin()), chance.choice(self.pems * 2 + self.bad), chance.random() < .3
        challenge, rp_id = chance.randbytes(32), passkeys.origin_host(origin)
        handle, eligible, backed_up = chance.choice(['', 'dXNlcg']), chance.random() < .7, chance.random() < .7
        digest = chance.randbytes(32) if hashed else None
        call = ['sign', rp_id, origin, b64(challenge), 'Y3JlZA', private, handle, eligible, backed_up, digest and b64(digest)]
        expected = attempt(lambda: passkeys.assertion(rp_id, origin, challenge, 'Y3JlZA', private, handle, be=eligible, bs=backed_up, client_hash=digest))

        def check(answer):
            assert (answer == 'failed') == (expected == 'failed'), (private[:60], answer)
            if expected == 'failed':
                return
            found, wanted = answer['ok'], expected['ok']
            message = unb64(wanted['response']['authenticatorData']) + (digest or hashlib.sha256(unb64(wanted['response']['clientDataJSON'])).digest())
            key = serialization.load_pem_private_key(private.encode(), None).public_key()
            signature = unb64(found['response'].pop('signature'))
            if isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            elif isinstance(key, ed25519.Ed25519PublicKey):
                key.verify(signature, message)
            else:
                key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            del wanted['response']['signature']
            assert found == wanted, (found, wanted)
        return call, check


def main():
    tool, count, seed = sys.argv[1], int((sys.argv[2:] or [3000])[0]), int((sys.argv[3:] or [1])[0])
    calls = Calls(seed)
    kinds = dict(version=calls.versions, reason=calls.reason, public_key=calls.public_key, pairing=calls.pairing, chain=calls.chain,
                 owner=calls.owner, channel=calls.channel, rp_id=calls.rp, options=calls.options, registration=calls.register, signature=calls.sign,
                 relying_party=calls.relying_party)
    weights = dict(chain=4, options=4, registration=.5, signature=.5, relying_party=.2)
    work = [('fixed', ['built'], [extension_host.built_version(), route.EXTENSION_VERSION, sorted(route.EXTENSION_REASONS)]),
            ('fixed', ['capabilities'], passkeys.capabilities())]
    for name, make in kinds.items():
        work += [(name, *make()) for _ in range(int(count * weights.get(name, 1)))]
    process = subprocess.Popen([tool], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding='utf-8')
    feed = threading.Thread(target=lambda: (process.stdin.writelines(json.dumps(call) + '\n' for _, call, _ in work), process.stdin.close()))
    feed.start()
    done, outcomes, wrong = Counter(), Counter(), 0
    for (name, call, expected), line in zip(work, process.stdout):
        answer = json.loads(line)
        done[name] += 1
        if name in ('chain', 'options', 'signature'):
            outcomes[name, answer if isinstance(answer, str) else answer[0] if isinstance(answer, list) else 'ok'] += 1
        try:
            if callable(expected):
                expected(answer)
            else:
                assert answer == expected and json.dumps(answer) == json.dumps(expected), 'other answer'
        except Exception as error:
            wrong += 1
            if wrong <= 12:
                shown = '' if callable(expected) else json.dumps(expected)[:700]
                print(f'{name}: {json.dumps(call)[:900]}\n  got    {line[:700].strip()}\n  wanted {shown} {type(error).__name__} {str(error)[:300]}')
    feed.join()
    assert process.wait() == 0 and sum(done.values()) == len(work), 'the tool ended early'
    print(', '.join(f'{name} {number}' for name, number in done.items()))
    print('outcomes', {f'{name}:{outcome}': number for (name, outcome), number in outcomes.items()})
    print(f'{len(work)} answers, {wrong} differences')
    sys.exit(bool(wrong))


if __name__ == '__main__':
    main()

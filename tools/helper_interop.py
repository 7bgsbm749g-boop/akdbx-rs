#!/usr/bin/env python3
"""Compare codes, fill lines, events, security key setups and hardware keys with the Python release of akdbx.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src:PATH_TO_PYTHON_AKDBX/tests python tools/helper_interop.py PART [SEED]

PART is codes, log, events, quick or hardware. Every value here is synthetic, and every file is in a temporary
folder. The hardware part makes a virtual USB key with sudo and /dev/uhid.
"""
import base64
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOW = 1000.0


class Peer:
    """The other implementation: one JSON answer for each JSON request."""

    def __init__(self):
        cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
        subprocess.run([cargo, 'build', '-q', '-p', 'akdbx', '--example', 'helpers', '-j', '4'], cwd=ROOT, check=True)
        self.process = subprocess.Popen([ROOT / 'target/debug/examples/helpers'], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True)
        self.count, self.failures = 0, 0

    def ask(self, op, **fields):
        self.process.stdin.write(json.dumps(dict(op=op, **fields)) + '\n')
        self.process.stdin.flush()
        return json.loads(self.process.stdout.readline())

    def same(self, name, actual, expected, shown=''):
        self.count += 1
        if actual != expected:
            self.failures += 1
            if self.failures <= 15:
                print(f'{name}: {ascii(shown)[:600]}\n   {ascii(actual)[:900]}\n != {ascii(expected)[:900]}')


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def mutate(rng, value, letters):
    for _ in range(rng.choice([0, 0, 1, 1, 2, 4])):
        place = rng.randrange(len(value) + 1)
        value = value[:place] + rng.choice(letters) + value[place + rng.randrange(3):]
    return value


# ----- authenticator codes ---------------------------------------------------------------------------------------
def codes(peer, rng, folder):
    from akdbx.import_totp import parse_import
    from akdbx.totp import TotpError, code_at, configured, parse_setup, read_configuration
    from pykeepass import PyKeePass, create_database
    from totp_vectors import KEY, URI
    times = [0, 29.999, 30, 59, 1111111109, 1111111111, 1234567890, 2000000000.5, 20000000000, 1e19, 2.0**70]
    letters = [*'=&?%:/#+ \t\n\x00\x7f\x1c\u00a0\u2028\u00e9\u0130\u200b\ud7ff08Aa', '%41', '%zz', '%C3%A9', '%ff', '&digits=8',
               '&period=60', '&algorithm=SHA512', ';', '%00', '%3A', '\U0001f511', '&issuer=Example', '//', '==']

    def setup(value, label):
        try:
            config = parse_setup(value, label=label)
        except TotpError as error:
            return {'error': str(error)}
        answers = []
        for time in times:
            try:
                answers.append(code_at(config, time))
            except TotpError as error:
                answers.append({'error': str(error)})
        return {'uri': config.uri(), 'codes': answers}

    def key():
        return base64.b32encode(rng.randbytes(rng.choice([9, 10, 16, 20, 32, 64, 128, 129]))).decode().rstrip('=')

    def uri():
        fields = [('secret', key())]
        for name, values in dict(issuer=['Example', 'A B', '', '\u00e9\u4e2d', 'x~*'], digits=['6', '8', '7'],
                                 algorithm=['SHA1', 'SHA256', 'SHA512', 'MD5'], period=['30', '15', '120', '014', '121']).items():
            if rng.random() < .5:
                fields.append((name, rng.choice(values if rng.random() < .4 else values[:2])))
        rng.shuffle(fields)
        label = rng.choice(['a', 'Example:a', 'A B:\u00e9', '~x/y', '', 'Example%3Aa'])
        return f'otpauth://totp/{urllib.parse.quote(label)}?{urllib.parse.urlencode(fields)}'

    samples = [KEY, URI, KEY.lower(), ' '.join(KEY[i:i + 4] for i in range(0, len(KEY), 4)), KEY + '=', '', ' ']
    samples += [URI + f'&digits={d}&algorithm={a}&period={p}' for d in (6, 8) for a in ('SHA1', 'SHA256', 'SHA512') for p in (15, 30, 60)]
    samples += [mutate(rng, rng.choice([key, uri, uri, lambda: URI])(), letters) for _ in range(5000)]
    for value in samples:
        label = rng.choice(['', 'My label', '\u00e9:x'])
        peer.same('setup', peer.ask('setup', value=value, label=label, times=times), setup(value, label), value)

    def varint(value):
        out = b''
        while True:
            out += bytes([value & 127 | (128 if value > 127 else 0)])
            value >>= 7
            if not value:
                return out

    def field(number, value):
        if isinstance(value, int):
            return varint(number << 3) + varint(value)
        return varint(number << 3 | 2) + varint(len(value)) + value

    def account():
        label = rng.choice(['a', 'b', 'Example:c', '\u00e9', 'x' * 500, str(rng.random())]).encode()
        issuer = rng.choice([b'', b'Example', b'I\xff']) if rng.random() < .3 else b''
        fields = {1: rng.randbytes(rng.choice([20, 20, 10, 9])), 2: label, 3: issuer,
                  4: rng.choice([1, 1, 2, 3, 0]), 5: rng.choice([1, 1, 2, 3]), 6: rng.choice([2] * 9 + [1]), 7: 0}
        items = [field(number, value) for number, value in fields.items() if rng.random() < .97]
        if rng.random() < .2:
            rng.shuffle(items)
        return b''.join(items)

    def batch():
        size = rng.choice([1, 1, 2, 3, 10, 11])
        identity = rng.getrandbits(rng.choice([7, 31, 63, 64]))
        frames = []
        for index in range(size):
            raw = b''.join(field(1, account()) for _ in range(rng.choice([1, 1, 2, 5])))
            raw += field(2, 1) + field(3, size) + field(4, index) + field(5, identity)
            if rng.random() < .1:
                place = rng.randrange(len(raw))
                raw = raw[:place] + rng.randbytes(1) + raw[place + rng.randrange(2):]
            data = urllib.parse.quote(base64.b64encode(raw).decode(), safe='')
            frame = 'otpauth-migration://offline?data=' + data
            frames.append(mutate(rng, frame, letters) if rng.random() < .1 else frame)
        if rng.random() < .3:
            rng.shuffle(frames)
        return frames[:-1] if rng.random() < .05 else frames + frames[:1] if rng.random() < .05 else frames

    accepted = 0
    for payloads in [[], [URI], [KEY], [URI, URI], [''], *(batch() for _ in range(3000))]:
        try:
            expected = [config.uri() for config in parse_import(payloads, label='L')]
            accepted += 1
        except TotpError as error:
            expected = {'error': str(error)}
        peer.same('import', peer.ask('import', payloads=payloads, label='L'), expected, payloads)
    print(f'{accepted} imports accepted')

    vault = create_database(folder / 'v.kdbx', password='synthetic')
    parameters = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    parameters['I'].value, parameters['M'].value = 1, 1 << 20
    values = [None, '', 'x', KEY, URI, URI + ' ', 'otpauth://hotp/a?secret=' + KEY, *(uri() for _ in range(60))]
    for index, value in enumerate(values):
        entry = vault.add_entry(vault.root_group, f'e{index}', 'u', 'p')
        if value is not None:
            entry.otp = value
        else:
            entry.set_custom_property('TOTP Seed', KEY)
    vault.save()
    expected = {}
    for entry in PyKeePass(folder / 'v.kdbx', password='synthetic').entries:
        try:
            result = read_configuration(entry).uri()
        except TotpError as error:
            result = {'error': str(error)}
        expected[entry.title] = [configured(entry), result]
    actual = peer.ask('vault', path=str(folder / 'v.kdbx'), password='synthetic')
    for title, answer in expected.items():
        peer.same('entry', actual.get(title), answer, title)


# ----- the fill log ----------------------------------------------------------------------------------------------
def log(peer, rng, _folder):
    from akdbx.fill_log import LOGGED, FillLog, logged
    texts = ['Site', '', ' a\tb\u2028c ', '\u00e9' * 120, '\u00ad\ue000x', 'https://a.example', 'https://a.example:8443/p?q',
             'http://a.example', 'https://[::1]/', 'https://b\u00fccher.de', 'https://xn--bcher-kva.de/', None, 'https://a b']

    def steps():
        time, out, running, started = NOW, [], 0, 0
        for _ in range(rng.randrange(5, 60)):
            time += rng.choice([0, .0004, .0005, 1.2345678, 60])
            kind = rng.choice(['begin', 'begin', 'record', 'record', 'dispatch'])
            step = dict(do=kind, time=repr(time))
            if kind == 'begin':
                step['request'] = {'action': rng.choice([*sorted(LOGGED), 'sms-add-source', 'search'])}
                for name, values in dict(target_url=texts, mode=['login', 'password', '', 'x' * 50, None], target=[{}],
                                         field=['number', 'a\nb'], fill_session=['$0', '$1', '$2', '$9', 'fs-x', 5]).items():
                    if rng.random() < .4:
                        step['request'][name] = rng.choice(values)
                running += 1
            elif kind == 'record':
                if not running:
                    continue
                running -= 1
                step['request'] = {}
                step['note'] = {name: rng.choice(texts) for name in ('title', 'site') if rng.random() < .5}
                if rng.random() < .2:
                    step['note']['mode'] = rng.choice(['m', '\u00e9 ', ''])
                if rng.random() < .9:
                    step['response'] = {'ok': rng.choice([True, True, True, False])}
                    for name, values in dict(error=['outcome uncertain; look', 'no', 'x unconfirmed', 5], sink=['env', 's' * 90, 1],
                                             delivery=['uncertain', 'x'], filled=[[], ['a', 'b'], 'all', [1], 5, None],
                                             card_delivery=['cdp', 'y' * 61, 4], a_delivery=['ext']).items():
                        if rng.random() < .3:
                            step['response'][name] = rng.choice(values)
            else:
                action = rng.choice(['fill-session-start', 'fill-session-end', 'fill-session-end', 'fill-log', 'other'])
                step['request'] = {'action': action}
                for name, values in dict(label=['Task', 'x' * 80, 'x' * 81, 5, '\t', ''], after=[0, 1, 3, -1, True, 1.0, 10**9],
                                         fill_session=['$0', '$1', '$1', '$2', 'fs-x', None], other=[1]).items():
                    wanted = {'label': 'fill-session-start', 'fill_session': 'fill-session-end'}.get(name)
                    if rng.random() < (.9 if wanted == action else .03 if wanted or name == 'other' else .3):
                        step['request'][name] = rng.choice(values)
                started += action == 'fill-session-start'
            out.append(step)
        return out

    def named(value, sessions):
        text = json.dumps(value)
        for index, session in enumerate(sessions):
            text = text.replace(session, f'${index}')
        value = json.loads(text)
        for answer in value:
            if isinstance(answer, dict) and 'log_id' in answer:
                assert len(answer['log_id']) == 16
                answer['log_id'] = 'log'
        return value

    lines = 0
    for _ in range(1500):
        plan, time = steps(), [NOW]
        fills, sessions, running, answers = FillLog(clock=lambda: time[0]), [], [], []
        for step in plan:
            time[0], request = float(step['time']), dict(step['request'])
            session = request.get('fill_session')
            if isinstance(session, str) and session[:1] == '$':
                index = int(session[1:])
                request['fill_session'] = sessions[index] if index < len(sessions) else ''
            if step['do'] == 'begin':
                name = fills.begin(request)
                answers.append([logged(request), name is not None])
                running.append((request, name))
            elif step['do'] == 'record':
                request, name = running.pop(0)
                fills.record(request['action'], request, step.get('response'), step['note'], name)
            else:
                answers.append(fills.dispatch(request))
                if request['action'] == 'fill-session-start' and answers[-1]['ok']:
                    sessions.append(answers[-1]['fill_session'])
        lines += len(fills.lines)
        actual = peer.ask('log', steps=plan)
        peer.same('log', named(actual['answers'], actual['sessions']), named(answers, sessions), plan)
        # The order of the fields is a part of the answer that a page size depends on.
        peer.same('order', [list(a) for a in actual['answers']], [list(a) for a in answers], plan)
    print(f'{lines} fill lines')


# ----- events ----------------------------------------------------------------------------------------------------
def events(peer, rng, folder):
    from akdbx.card_notifications import CardSaveNotifications
    from akdbx.notifications import UnlockNotifications, validate_webhook_url
    from akdbx.pairing_notifications import PairingNotifications
    from akdbx.sms_notifications import SmsNotifications
    from akdbx.write_notifications import WriteNotifications
    urls = ['https://a.example/x', 'https://b.example:8443/y?z=1', 'HTTPS://A.example/', 'https://a.example/' + 'p' * 4000]
    noise = [*' \n\t@:#?/%\\[]\u00e9\x7f\x00', ':0', ':99999', ':443', '[::1]', 'u@', '#f', 'http:', '%00']

    def valid(url):
        try:
            return validate_webhook_url(url) == url
        except ValueError:
            return False

    for _ in range(6000):
        url = mutate(rng, rng.choice(urls[:3]), noise)
        peer.same('webhook', peer.ask('webhook', url=url), valid(url), url)

    pending = dict(state='pending', expires=NOW + 300)
    options = dict(clock=lambda: NOW, sender=lambda url, payload: None)
    kinds = {
        'unlock': (UnlockNotifications, {}, lambda e, r: e.subscribe(r, unlocked=False)),
        'card': (CardSaveNotifications, dict(expire_handler=lambda h: None), lambda e, r: e.subscribe_save(r, **pending)),
        'write': (WriteNotifications, dict(expire_handler=lambda h: None), lambda e, r: e.subscribe_save(r, **pending)),
        'pairing': (PairingNotifications, {}, lambda e, r: e.subscribe_pairing(r, paired=lambda c: None)),
        'android': (PairingNotifications, {}, lambda e, r: e.subscribe_android(r, paired=False)),
        'sms': (SmsNotifications, {}, lambda e, r: e.subscribe_text(r, received=lambda *a: None))}
    extra = {'unlock': dict(blocked_events=[True, False, 1, None]),
             'card': dict(write_handle=['a' * 64, 'b' * 64, 'A' * 64, 'a' * 63, 5]),
             'pairing': dict(code=['ABCD-2345', 'WXYZ-9876', 'ABCD-1234', 'abcd-2345', None, 5, 'a' * 32]),
             'android': dict(code=['0123456789abcdef' * 2, 'f' * 32, 'F' * 32, 'ABCD-2345', None]),
             'sms': dict(source=['iphone', 'pixel-7', '-x', 'A', 'x' * 33, None, 5], since=[0, 1.5, -1, 2**34, True, None, 'x'],
                         any_text=[True, True, False, 1], sms_protocol=[1, 2])}
    extra['write'] = extra['card']

    def python(kind, path, requests, ids):
        cls, more, subscribe = kinds[kind]
        try:
            manager = cls(state_path=path, **options, **more)
        except Exception:
            return 'refused'
        try:
            answers = []
            for item in requests:
                try:
                    answer = subscribe(manager, dict(item['request']))
                except Exception:
                    answer = 'raised'
                answers.append([answer] + ([manager.status(answer.get('subscription_id'), cancel=True)] if item['cancel'] else []))
            return dict(answers=answers, known=[manager.status(key) for key in ids])
        finally:
            manager.close()

    def rust(kind, path, requests, ids):
        return peer.ask('events', kind=kind, path=str(path), requests=requests, ids=ids)

    def named(*values):
        """The values with each random identifier replaced by the order of its first use."""
        names, out = {}, []

        def walk(value, key=None):
            if isinstance(value, dict):
                return {name: walk(item, name) for name, item in value.items()}
            if isinstance(value, list):
                return [walk(item) for item in value]
            if key in ('subscription_id', 'event_id', 'id') and isinstance(value, str):
                assert len(value) == 32 and value.isalnum(), value
                return names.setdefault(value, f'#{len(names)}')
            return value
        for value in values:
            out.append(json.dumps(walk(value)))  # text: the order of the fields counts too
        return out

    def request(kind):
        fields = {'action': 'subscribe', 'notification_protocol': 1 if rng.random() < .95 else rng.choice([2, True, 1.0, '1', None]),
                  'webhook_url': rng.choice(urls[:3]) if rng.random() < .9 else rng.choice(['http://a/', None, 5, urls[3]])}
        if kind not in ('card', 'write') and rng.random() < .3:
            fields['ttl'] = rng.choice([60, 600, 3600, 59, 3601, True, 60.0, None])
        for name, values in extra[kind].items():
            if rng.random() < (.95 if name in ('write_handle', 'code', 'source') else .3):
                fields[name] = rng.choice(values[:2] if rng.random() < .7 else values)
        if rng.random() < .03:
            fields['other'] = 1
        if rng.random() < .03:
            del fields[rng.choice(sorted(fields))]
        return dict(request=fields, cancel=rng.random() < .15)

    def rows(path):
        return json.loads(path.read_text()) if path.exists() else None

    files = 0
    for number in range(900):
        kind = rng.choice(sorted(kinds))
        paths = [folder / f'{side}{number}' / 'n.json' for side in 'pr']
        requests = [request(kind) for _ in range(rng.randrange(1, 9))]
        results = [run(kind, path, requests, []) for run, path in zip((python, rust), paths)]
        peer.same(kind, named(results[1], rows(paths[1])), named(results[0], rows(paths[0])), requests)
        written = [path.read_bytes() if path.exists() else b'' for path in paths]
        peer.same('size', len(written[1]), len(written[0]), requests)
        if not written[0] or not rows(paths[0]):
            continue
        # Each implementation goes on with a file that the other one, or a damaged one, wrote.
        files += 1
        data = rows(paths[files % 2])
        ids = [row['id'] for row in data]
        if rng.random() < .5:
            row = rng.choice(data)
            name = rng.choice([*row, 'other'])
            row[name] = rng.choice(['', 'x', 'a' * 32, 'A' * 32, 'iphone', 'http://a/', urls[0], 0, 3, 4, -1, True, 1.0, None, [], {}])
            if rng.random() < .3:
                del row[rng.choice(sorted(row))]
            if rng.random() < .1:
                data = data * rng.choice([2, 70])
        for path in paths:
            path.write_text(json.dumps(data))
        results = [run(kind, path, [], ids) for run, path in zip((python, rust), paths)]
        peer.same('restored', named(results[1]), named(results[0]), data)
    print(f'{files} state files went to both')


# ----- security key setups ---------------------------------------------------------------------------------------
def quick(peer, rng, folder):
    from akdbx.notifications import UnlockNotifications
    from akdbx.quick_unlock import BadAssertion, Full, QuickUnlock, QuickUnlockError, unb64u, vault_id
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
    rp, origin = 'node.example', 'https://node.example:9443'
    der = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    keys = [(-7, ec.generate_private_key(ec.SECP256R1())) for _ in range(3)]
    keys += [(-8, ed25519.Ed25519PrivateKey.generate()) for _ in range(3)]
    keys += [(-257, rsa.generate_private_key(65537, bits)) for bits in (2048, 3072, 4096)]
    others = [ec.generate_private_key(ec.SECP384R1()), rsa.generate_private_key(65537, 1024)]
    publics = [key.public_key().public_bytes(*der) for _, key in keys]
    wrong = [key.public_key().public_bytes(*der) for key in others] + [b'', b'x', publics[0][:-1], publics[0] + b'\0']

    def sign(alg, key, data):
        if alg == -7:
            return key.sign(data, ec.ECDSA(hashes.SHA256()))
        return key.sign(data) if alg == -8 else key.sign(data, padding.PKCS1v15(), hashes.SHA256())

    def attempt(function, *args):
        try:
            return function(*args)
        except BadAssertion:
            return 'bad assertion'
        except QuickUnlockError as error:
            return str(error)
        except OSError as error:
            return str(error)
        except ValueError:
            return 'malformed'

    path = folder / 'state' / 'notifications.json'
    managers = {vault: QuickUnlock(UnlockNotifications(state_path=path), vault, clock=lambda: NOW) for vault in ('v1', 'v2')}
    file = path.with_name('notifications.json.quick-unlock')

    def rust(do, vault, **fields):
        return peer.ask('quick', do=do, path=str(path), vault=vault, rp_id=rp, **fields)

    def opened(vault, credential, prf):
        answer = attempt(managers[vault].open, rp, credential, prf)
        return [answer[0], b64u(answer[1]) if answer[1] else None] if isinstance(answer, tuple) else answer

    sites = ['https://node.example:9443/', 'HTTPS://NODE.example:9443', 'https://node.example', 'http://node.example:9443',
             'https://node.example:0', 'https://x:y', 'https://[', '', None, 5]
    passwords = [None, '', 'synthetic', 'q"\\\n\x00\x7f', '\u00e9\u4e2d\U0001f511', 'p' * 5000]
    for number in range(150):
        file.unlink(missing_ok=True)
        saved = []
        for _ in range(rng.randrange(1, 5)):
            index, vault = rng.randrange(len(keys)), rng.choice(['v1', 'v2'])
            alg, public = keys[index][0], publics[index]
            if rng.random() < .1:
                alg, public = rng.choice([-7, -8, -257, -99]), rng.choice(wrong + publics)
            credential, prf, salt = rng.randbytes(rng.choice([1, 16, 64, 1023])), rng.randbytes(32), rng.randbytes(32)
            password, material = rng.choice(passwords), rng.choice([None, b'', b'<KeyFile/>', rng.randbytes(900)])
            before = json.loads(file.read_text())['records'] if file.exists() else []
            if rng.random() < .5:
                try:
                    managers[vault].enroll(rp, credential, prf, salt, public, alg, password, material)
                    result = 'saved'
                except (Full, OSError) as error:
                    result = str(error)
                except ValueError:
                    result = 'invalid'
                check = None
            else:
                result = rust('enroll', vault, credential=b64u(credential), prf=b64u(prf), salt=b64u(salt), public_key=b64u(public),
                              alg=alg, password=password, material=None if material is None else b64u(material))
                check = result
            # The other implementation, on a copy without this setup, gives the same answer.
            after = file.read_bytes() if file.exists() else None
            if check is not None:
                managers[vault].store.save_quick_unlock(before)
                try:
                    managers[vault].enroll(rp, credential, prf, salt, public, alg, password, material)
                    expected = 'saved'
                except ValueError:
                    expected = 'invalid'
                peer.same('enroll', check, expected, (alg, public, password))
                peer.same('record', *(sorted((k, len(v) if k in ('nonce', 'ciphertext') else v) for record in json.loads(text)['records']
                                             for k, v in record.items()) for text in (after or b'{"records": []}', file.read_bytes())))
                if after is not None:
                    file.write_bytes(after)
            if result == 'saved':
                saved.append((index, vault, credential, prf))
        if file.exists() and rng.random() < .2:
            data = json.loads(file.read_text())
            if data['records']:
                record = rng.choice(data['records'])
                name = rng.choice(sorted(record))
                record[name] = rng.choice(['', 'AAAA', 'A' * 11, 'A' * 16, '*', 'v1', rp, None, 2, -7, -8, 5]) if rng.random() < .7 else \
                    (record[name][:-3] + 'AAA' if isinstance(record[name], str) else 0)
                file.write_text(json.dumps(data))
        for vault, manager in managers.items():
            # The page shows no date for a time that is not a number.
            times = [[name, time if isinstance(time, int) else None] for name, time in manager.registrations(rp)]
            facts = [[[c['id'], c['salt']] for c in manager.credentials(rp)], times, manager.stored(), manager.damaged()]
            peer.same('facts', rust('facts', vault), facts)
        for index, vault, credential, prf in saved:
            for secret in (prf, rng.randbytes(32), prf[:31]):
                peer.same('open', rust('open', vault, credential=b64u(credential), prf=b64u(secret)), opened(vault, credential, secret))
            for _ in range(3):
                signer = index if rng.random() < .85 else rng.randrange(len(keys))
                site = origin if rng.random() < .6 else rng.choice(sites)
                page = origin if rng.random() < .8 else 'https://node.example'
                kind = 'webauthn.get' if rng.random() < .9 else rng.choice(['webauthn.create', None])
                cross = rng.choice([False, False, False, None, True, 1])
                shape = rng.choice(['full'] * 12 + ['list', 'none', 'text', 'number', 'other'])
                flags, cut = rng.choice([1, 5, 5, 5, 4, 0]), rng.choice([0] * 9 + [1, 5])
                host = rp if rng.random() < .9 else 'x.example'
                twist = rng.random()
                results = []
                for challenge in (b64u(managers[vault].new_challenge(rp, action='unlock')), rust('challenge', vault)):
                    client = {'type': kind, 'challenge': challenge, 'origin': site, 'crossOrigin': cross}
                    if shape == 'none':
                        del client['challenge']
                    other = {'list': [], 'number': dict(client, challenge=5), 'other': dict(client, challenge='AAAA')}
                    client = json.dumps(other.get(shape, client)).encode() if shape != 'text' else b'{x'
                    authenticator = hashlib.sha256(host.encode()).digest() + bytes([flags]) + struct.pack('>I', 7)
                    authenticator = authenticator[:len(authenticator) - cut]
                    signature = sign(*keys[signer], authenticator + hashlib.sha256(client).digest())
                    if twist < .1:
                        signature = signature[:-1] + bytes([signature[-1] ^ 1])
                    elif twist < .15:
                        signature = signature + b'\0' if twist < .125 else signature[1:]
                    if not results:
                        answer = (rp, page, credential, client, authenticator, signature)
                        results.append(attempt(lambda: managers[vault].verify(*answer, action='unlock')) or 'valid')
                    else:
                        results.append(rust('verify', vault, origin=page, credential=b64u(credential), client=b64u(client),
                                            authenticator=b64u(authenticator), signature=b64u(signature)))
                peer.same('verify', results[1], results[0], (site, page, kind, cross, shape, flags, cut, host, twist))
    assert unb64u('AA', limit=1)

    links = folder / 'links'
    links.mkdir()
    (links / 'real').mkdir()
    (links / 'real' / 'vault').write_text('')
    for name, target in dict(a='real', b='a/vault', c=str(links / 'b'), loop='loop', x='y', y='x', up='../links/real/../a',
                             gone='missing/z', root='/', deep='x/../real').items():
        (links / name).symlink_to(target)
    os.mkdir(os.fsencode(links) + b'/\xff\xfe')
    parts = [b'real', b'vault', b'a', b'b', b'c', b'loop', b'x', b'y', b'up', b'gone', b'root', b'deep', b'..', b'.', b'', b'\xff\xfe',
             'é'.encode(), b'nothing']
    for _ in range(4000):
        name = b'/'.join([os.fsencode(links), *(rng.choice(parts) for _ in range(rng.randrange(1, 7)))])
        peer.same('vault_id', peer.ask('vault_id', path=b64u(name)), vault_id(os.fsdecode(name)), name)


# ----- hardware keys ---------------------------------------------------------------------------------------------
def hardware(peer, rng, _folder):
    from akdbx import hardware_key
    import virtual_hardware_key
    if peer.ask('hardware', challenge=b64u(b'x')) != {'error': 'no hardware key found'} or hardware_key.available():
        raise SystemExit('this computer has a real hardware key; it is not asked')
    for slot, touch in ((2, True), (1, False)):
        secret, challenge = rng.randbytes(20), rng.randbytes(32)
        command = ['sudo', '-n', '/usr/bin/python3', '-I', virtual_hardware_key.__file__, '--uid', str(os.getuid()),
                   '--secret', secret.hex(), '--slot', str(slot)] + (['--touch'] if touch else [])
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as key:
            try:
                assert key.stdout.readline().startswith('/dev/hidraw')
                touched = []
                answers = hardware_key.responses(challenge, on_touch=lambda: touched.append(1))
                expected = dict(answers=[b64u(answer) for answer in answers], complete=answers.complete, touched=len(touched))
                peer.same('hardware', peer.ask('hardware', challenge=b64u(challenge)), expected, (slot, touch))
                assert len(answers) == 1
            finally:
                key.stdin.close()
                key.wait(15)


def main():
    parts = {part.__name__: part for part in (codes, log, events, quick, hardware)}
    part = parts[sys.argv[1]]
    peer, rng = Peer(), random.Random(int((sys.argv + ['', '1'])[2] or 1))
    with tempfile.TemporaryDirectory() as folder:
        os.chmod(folder, 0o700)
        part(peer, rng, Path(folder))
    peer.process.stdin.close()
    peer.process.wait(10)
    print(f'{part.__name__}: {peer.count} comparisons, {peer.failures} differences')
    return peer.failures != 0


sys.exit(main())

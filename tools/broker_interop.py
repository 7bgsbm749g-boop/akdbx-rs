"""Send the same random requests to this broker and to the Python release of akdbx, and compare the answers
and the saved vaults.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src python tools/broker_interop.py [--seed N] [--rounds N] [--steps N]

Every vault here is synthetic.
"""
import argparse
import base64
import collections
import io
import json
import random
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from akdbx import persistence, processor_list, ssh_agent, ssh_keys, versions
from akdbx.broker import Broker, open_vault_with_password
from akdbx.persistence import SaveError
from akdbx.writes import WriteError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

import kdbx_interop as interop

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = 'synthetic master'
SIGNERS = ['AB' * 32, 'C1' * 32]
TOTP = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
PUBLIC_KEY = r'(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256) [A-Za-z0-9+/=]{60,}'
SHOP = 'https://shop.example/checkout?cart=1'


class Seeded:
    """The synthetic keys that a vault has from the start. What comes from them must be the same on both sides."""

    def __init__(self, chance):
        self.keys = [ed25519.Ed25519PrivateKey.from_private_bytes(chance.randbytes(32)) for _ in range(3)]
        self.keys.append(ec.derive_private_key(chance.randrange(1, 2 ** 255), ec.SECP256R1()))
        self.submitters = f'owner namespaces="akdbx-card-processor" {ssh_keys.public_line(self.keys[0])}\n'
        lines = [ssh_keys.public_line(key) for key in self.keys]
        self.known = {*lines, *(ssh_keys.fingerprint(ssh_keys.public_blob(key)) for key in self.keys)}

    def add(self, vault, groups, chance):
        root = vault.root_group
        files = [key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                   serialization.NoEncryption()) for key in self.keys]
        if chance.random() < .7:
            entry = vault.add_entry(root, processor_list.KEY_TITLE, '', '')
            entry.set_custom_property(processor_list.KEY_MARKER, 'v1')
            entry.set_custom_property(processor_list.KEY_PRIVATE, files[0].decode(), protect=True)
        for number in range(chance.choice([0, 0, 1, 2])):
            notes = [processor_list.OLD_HEADER_LINE, *chance.sample(PROCESSORS, 2), 'a note', ''][chance.randrange(2):]
            entry = vault.add_entry(root, processor_list.LIST_TITLE, '', '', notes='\n'.join(notes), force_creation=True)
            entry.set_custom_property(processor_list.LIST_MARKER, 'v1')
        for number, file in enumerate(files):
            entry = vault.add_entry(chance.choice(groups), f'SSH {number}', 'git', '')
            settings = ssh_keys.settings_xml('id')
            if chance.random() < .3:
                word = chance.choice(['<AllowUseOfSshKey>true', '<UseConfirmConstraintWhenAdding>false', '<AttachmentName>id'])
                settings = settings.decode('utf-16').replace(word, word.replace('true', 'false') if 'true' in word else
                                                             word.replace('false', 'true') if 'false' in word else word + 'x').encode('utf-16')
            entry.add_attachment(vault.add_binary(file), 'id')
            entry.add_attachment(vault.add_binary(settings), ssh_keys.SETTINGS_NAME)


PROCESSORS = ['https://pay.example.com', 'https://pay.processor.test', 'https://api.processor.test', 'https://frames.other.co.uk',
              'https://frames.other.co.uk:8443', 'https://js.stripe.com', 'https://co.uk', 'http://pay.example.com', 'https://192.0.2.7',
              'https://pay.example.com/', 'https://Pay.example.com', 'https://shop.example', 'https://x.shop.example']


def build(path, chance, seeded):
    vault = interop.vault_4('aes256', 'argon2d')
    for entry in vault.entries:
        vault.delete_entry(entry)
    root = vault.root_group
    groups = [root]
    for name in ('Work', 'Home', 'Ünï "q"'):
        groups.append(vault.add_group(root, name))
    groups.append(vault.add_group(groups[1], 'Deep'))
    vault.add_group(root, 'Twin'), vault.add_group(root, 'Twin')
    if chance.random() < .8:
        gone = vault.add_entry(root, 'Gone', 'gone', 'gone', url='https://gone.example')
        vault.trash_entry(gone)
        groups.append(vault.recyclebin_group)
    sites = ['https://example.com', 'https://login.example.com/path?q=1', 'https://bank.co.uk', 'http://plain.example',
             'https://192.0.2.7', 'https://xn--bcher-kva.example', '', 'https://user@bad.example', 'not a url',
             'https://example.com:8443/']
    for number in range(14):
        entry = vault.add_entry(chance.choice(groups), f'Entry {number}', chance.choice(['ann', 'bob', 'ann@example.com', '']),
                                f'old {number}', url=chance.choice(sites))
        for key, value in chance.sample([
                ('KP2A_URL', 'https://other.example.com'), ('KP2A_URL_1', 'https://third.example/x'),
                ('KP2A_URL_7', 'androidapp://com.example.app'), ('akdbx.android-app-signer.com.example.app', SIGNERS[0]),
                ('akdbx.passwordless-sso', 'v1'), ('akdbx.passwordless', 'v1'), ('akdbx.auth-method', chance.choice(['google', 'email_code', 'odd'])),
                ('akdbx.card', 'v1'), ('akdbx.identity', 'v1'), ('akdbx.secret-record', 'v1'), ('akdbx.approved-processors', 'v1'),
                ('akdbx.captured-fields', 'API_KEY,otp,Missing'), ('akdbx.pending-otp', 'x'), ('akdbx.pending-passkey', 'x'),
                ('otp', 'otpauth://totp/x?secret=' + TOTP)], chance.choice([0, 0, 0, 1, 1, 2])):
            if key == 'otp':
                entry.otp = value
            else:
                entry.set_custom_property(key, value)
        if chance.random() < .3:
            entry.set_custom_property('API_KEY', 'captured', protect=True)
    seeded.add(vault, groups, chance)
    vault._password = PASSWORD
    vault.password = PASSWORD
    buffer = io.BytesIO()
    vault.save(buffer)
    path.write_bytes(buffer.getvalue())
    path.chmod(0o600)
    return max(entry.mtime for entry in vault.entries).timestamp() + 86400


class Reference:
    """The Python release."""

    def __init__(self, database, wall):
        self.times = [1000.0, wall]
        self.broker = Broker(open_vault_with_password(database, PASSWORD), None, clock=lambda: self.times[0],
                             wall_clock=lambda: self.times[1])
        self.broker.writes.public_base = 'https://node.example:9443'

    def __call__(self, call):
        writes, do = self.broker.writes, call['do']
        if do == 'request':
            return self.broker.dispatch(call['request'])
        if do == 'clock':
            self.times[0] += call['seconds']
            self.times[1] += call['seconds']
            return {}
        if do == 'app':
            try:
                return writes.stage_app(call['request'], {key: call[key] for key in ('package', 'signer', 'label')})
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'other'}
        if do == 'agent':
            return {'reply': base64.b64encode(ssh_agent.answer(self.broker, base64.b64decode(call['message']))).decode()}
        write = writes.by_token(call['token'], call['kind'])
        if write is None:
            return {'no_page': writes.page_state(call['token'], call['kind'])}
        if do == 'submit':
            return writes.submit(write, call['password'], call['confirmation'], call['confirmed'],
                                 destination=call['destination'])
        if do == 'submit-totp':
            return writes.submit_totp(write, call['setup'], call['confirmed'])
        if do == 'approve' and call['kind'] == 'processor':
            return writes.approve_processor(write, send=call['send'])
        if do == 'approve':
            return (writes.approve_cross_site_url if call['kind'] == 'url' else writes.approve_app)(write)
        return writes.decline_approval(write)


class Port:
    def __init__(self, tool, database, wall, submitters):
        self.process = subprocess.Popen([tool, database, PASSWORD, repr(wall), submitters], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True)

    def __call__(self, call):
        self.process.stdin.write(json.dumps(call) + '\n')
        self.process.stdin.flush()
        return json.loads(self.process.stdout.readline())

    def close(self):
        self.process.stdin.close()
        assert self.process.wait() == 0


class Side:
    """One broker, with the random references that it gave: a call names them by their number."""

    def __init__(self, call, known):
        self.send, self.references, self.numbers, self.known = call, [], {}, known

    def learn(self, text):
        if text not in self.numbers:
            self.numbers[text] = len(self.references)
            self.references.append(text)
        return f'<{self.numbers[text]}>'

    def hide(self, value):
        if isinstance(value, dict):
            return {key: self.hide(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.hide(item) for item in value]
        if isinstance(value, str):
            value = re.sub(r'(?<=token=)[\w-]{43}', lambda match: self.learn(match[0]), value)
            new = lambda match: match[0] if match[0] in self.known else self.learn(match[0])
            value = re.sub(PUBLIC_KEY + r'|SHA256:[\w+/]{43}', new, value)
            return re.sub(r'\b[0-9a-f]{64}\b', lambda match: self.learn(match[0]), value)
        return value

    def show(self, value):
        if isinstance(value, dict):
            return {key: self.show(item) for key, item in value.items()}
        if isinstance(value, str):
            return re.sub(r'<(\d+)>', lambda match: self.references[int(match[1])], value)
        return value

    def __call__(self, call):
        answer = self.send(self.show(call))
        reply = base64.b64decode(answer.get('reply', '')) if isinstance(answer, dict) else b''
        if reply[4:5] == bytes([ssh_agent.IDENTITIES_ANSWER]):
            # A generated key is random: show each key as its public line, which `hide` reads.
            keys, offset = [], 9
            while offset < len(reply):
                blob, offset = ssh_agent._string(reply, offset)
                comment, offset = ssh_agent._string(reply, offset)
                keys.append([ssh_keys.line_from_blob(blob), comment.decode()])
            answer = {'identities': keys, 'count': int.from_bytes(reply[5:9])}
        return self.hide(answer)


class Script:
    """Random calls that mostly make sense, because they use the earlier answers."""

    def __init__(self, chance, seeded, focus):
        self.focus = focus
        self.seeded, self.chance, self.entries, self.pages, self.writes, self.used = seeded, chance, [], [], [], []

    def odd(self, value):
        """Sometimes a wrong value."""
        return self.chance.choice([None, 1, True, '', 'x', [], {}, 'a\nb', ' x', '<&>']) if self.chance.random() < .04 else value

    def text(self):
        return self.odd(self.chance.choice(['New', 'Entry 3', 'Zoë 中', 'ann', 'bob', 'https', ' pad', 'x' * 257, 'a/b', 'Same']))

    def url(self):
        return self.odd(self.chance.choice([
            'https://example.com', 'https://example.com/', 'https://new.example.com', 'https://login.example.com/other', 'https://third.example/x',
            'https://other.example.com', 'http://example.com', 'https://bank.co.uk', 'https://www.bank.co.uk', 'https://co.uk',
            'https://192.0.2.7', 'https://192.0.2.8', 'https://EXAMPLE.com:443', 'example.com', 'https://example.com:99999', 'https://bücher.example', '',
            'https://a@example.com', 'https://example.com#x', 'https://[::1]', 'https://example.com:8443', 'https://unrelated.test']))

    def group(self):
        return self.odd(self.chance.choice(['', '', 'Work', 'Home', 'Work/Deep', 'Twin', 'Missing', 'Recycle Bin', 'Ünï "q"', 'work', 'Fresh', 'Work/Fresh']))

    def entry(self):
        if not self.entries:
            return {'handle': 'f' * 64, 'metadata': {'title': 'a', 'username': 'b', 'url': 'https://c.example', 'group': ''}}
        found = self.chance.choice(self.entries[-6:] if self.chance.random() < .9 else self.entries)
        metadata = {key: found[key] for key in ('title', 'username', 'url', 'group')}
        if self.chance.random() < .04:
            metadata[self.chance.choice(list(metadata))] = self.text()
        return {'handle': self.odd(found['handle']), 'metadata': metadata}

    def metadata(self):
        return {'title': self.text(), 'username': self.text(), 'url': self.url(), 'group': self.group()}

    def request(self):
        pick, entry = self.chance.choice, self.entry()
        handle = {'handle': entry['handle']}
        extra = {'valid_minutes': pick([1, 5, 30, 31, 0, '5', 2.0])} if self.chance.random() < .3 else {}
        generation = pick([{}, {}, {'length': pick([16, 15, 128, 129, '20'])}, {'symbols': pick(['', '!!', '-_', 'a', '!' * 33, 'é'])},
                           {'single_field': pick([True, False, 1])}])
        keys = [
            self.processor(extra), self.processor(extra), self.processor(extra), {'action': 'processor-list'}, {'action': 'ssh-list'},
            {'action': pick(['processor-key', 'processor-list', 'ssh-list']), **pick([{}, {}, {}, {'x': 1}])},
            {'action': 'ssh-generate', 'title': self.text(), 'group': self.group(), 'ssh_key_protocol': self.odd(1),
             'key_type': self.odd(pick(['ed25519', 'ed25519', 'ecdsa-p256', 'dsa'])), **pick([{}, {'username': self.text()}])},
        ]
        if self.focus and self.chance.random() < .8:
            recent = {'action': 'write-status', 'write_handle': (self.writes or ['x'])[-1]}
            return pick([*keys, *[self.processor({}) for _ in range(5)], recent, recent, recent])
        return pick([
            {'action': 'search', 'query': self.odd(pick(['', 'Entry', 'ann', 'EXAMPLE', 'ünï', 'androidapp', 'work', 'nothing', 'x' * 501]))},
            {'action': 'create-entry', **extra}, {'action': 'create-entry', 'metadata': self.metadata(), **extra},
            {'action': 'update-password', **entry, **extra}, {'action': 'setup-totp', **entry, **pick([{}, {'replace': True}, {'replace': 1}])},
            {'action': 'generate-password', **entry, **generation}, {'action': 'generate-entry', 'metadata': self.metadata(), **generation},
            {'action': 'add-url', **handle, 'url': self.url(), 'additional_urls_protocol': self.odd(1)},
            {'action': 'remove-url', **handle, 'url': pick([self.url(), *self.used[-4:]]), 'additional_urls_protocol': 1},
            {'action': 'request-cross-site-url', **handle, 'url': self.url(), 'cross_site_url_protocol': self.odd(1), **extra},
            {'action': 'move-entry', **handle, 'to_group': self.group(), 'entry_organize_protocol': self.odd(1)},
            {'action': 'delete-entry', **handle, 'entry_organize_protocol': 1},
            {'action': 'edit-entry', **handle, 'entry_edit_protocol': self.odd(1),
             'changes': {key: self.url() if key == 'url' else self.text() for key in self.chance.sample(['title', 'username', 'url'], pick([0, 1, 1, 2]))},
             **pick([{}, {}, {'auth_method': pick(['google', 'github', 'apple', 'passkey', None])}])},
            {'action': 'create-group', 'parent': self.group(), 'name': pick(['Fresh', self.text()]), 'group_create_protocol': 1},
            {'action': 'save-secret', 'secret_save_protocol': 1, 'secret': self.odd(pick(['s3cret', 'é 中', '\u2028', '\ufeffx', 'a\tb', ' '])),
             **pick([{'metadata': self.metadata()}, entry])},
            {'action': 'create-sso-entry', **self.passwordless(['google', 'github', 'apple', 'email_code'], 'sso_identity_protocol')},
            {'action': 'create-passwordless-entry', **self.passwordless(['email_code', 'passkey', 'google'], 'passwordless_identity_protocol')},
            {'action': pick(['write-status', 'write-status', 'cancel-write']), 'write_handle': self.odd(pick(self.writes or ['x']))},
            {'action': 'commit-password', 'write_handle': pick(self.writes or ['x']), 'site_accepted': self.odd(True)},
            {'action': 'fill-generated', 'handle': pick(self.writes or ['x']), 'target_url': self.url()},
            {'action': 'nonsense'}, {'action': 'ping'},
            *keys,
        ])

    def processor(self, extra):
        origin = self.odd(self.chance.choice(PROCESSORS))
        if self.chance.random() < .6:
            shop = self.odd(self.chance.choice([SHOP, SHOP, SHOP, 'http://shop.example', 'https://co.uk/x', 'https://u@shop.example', 'https://SHOP.example:443']))
            return {'action': 'request-processor-approval', 'origin': origin, 'shop': shop,
                    'card_processor_approval_protocol': self.odd(1), **extra}
        return {'action': 'request-processor-submission', 'origin': origin if origin is not None else '',
                'remove': self.odd(self.chance.random() < .3), 'card_processor_submission_protocol': self.odd(1), **extra}

    def agent(self):
        """A message to the SSH agent. Only an ECDSA signature differs each time, so no message asks for one."""
        blobs = [ssh_keys.public_blob(key) for key in self.seeded.keys[:3]] + [b'', b'x']
        pick, string = self.chance.choice, ssh_keys.ssh_string
        sign = b'\x0d' + string(pick(blobs)) + string(self.chance.randbytes(self.chance.randrange(80))) + bytes([0, 0, 0, pick([0, 2, 4])])
        return pick([b'\x0b', sign, sign, sign, sign + b'x', sign[:-1], sign[:9], b'', b'\x0bx', b'\x11', b'\xff'])

    def passwordless(self, methods, protocol):
        return {'metadata': self.metadata(), 'auth_method': self.odd(self.chance.choice(methods)), **({protocol: 1} if self.chance.random() < .1 else {})}

    def call(self):
        pick, value = self.chance.choice, self.chance.random()
        if value < .06:
            return {'do': 'clock', 'seconds': pick([1, 30, 299, 301, 1000])}
        if value < .1:
            return {'do': 'app', 'request': {'action': 'android-request-app-approval', 'device': 'd', 'handle': self.entry()['handle'],
                                             'android_protocol': 1, 'android_app_approval_protocol': self.odd(1)},
                    'package': pick(['com.example.app', 'com.other', 'bad']), 'signer': pick([*SIGNERS, 'x']), 'label': 'l' * 300}
        if value < .13:
            return {'do': 'agent', 'message': base64.b64encode(self.agent()).decode()}
        if value < .45 and self.pages:
            kind, token = pick(self.pages[-3:])
            call = {'kind': kind, 'token': token}
            if kind == 'processor':
                return {'do': pick(['approve', 'approve', 'approve', 'decline']), 'send': self.chance.random() < .5, **call}
            if kind in {'url', 'app'}:
                return {'do': pick(['approve', 'approve', 'approve', 'decline']), **call}
            if kind == 'totp':
                return {'do': 'submit-totp', 'setup': pick([TOTP, 'bad', f'otpauth://totp/Site:ann?secret={TOTP}&digits=8', '']),
                        'confirmed': self.chance.random() < .9, **call}
            return {'do': 'submit', 'password': 'typed é', **pick([{'confirmation': 'typed é', 'confirmed': True}] * 4 + [
                {'confirmation': None, 'confirmed': None}, {'confirmation': 'no', 'confirmed': True}, {'confirmation': 'typed é', 'confirmed': False}]),
                'destination': {key: item if isinstance(item, str) else '' for key, item in self.metadata().items()}, **call}
        if value < .6:
            return {'do': 'request', 'request': {'action': 'search', 'query': pick(['', '', 'Entry', 'ann'])}}
        return {'do': 'request', 'request': self.request()}

    def read(self, answer):
        if not isinstance(answer, dict) or not answer.get('ok'):
            return
        if 'entries' in answer:
            self.entries = answer['entries']
            for entry in self.entries:
                self.used = [*self.used[-20:], *entry.get('additional_urls', [])]
        if 'write_handle' in answer:
            self.writes.append(answer['write_handle'])
            self.writes.extend(answer.get('fill_handles', {}).values())
        if 'private_url' in answer:
            route, token = re.search(r'/([a-z]+)\?token=(.*)', answer['private_url']).groups()
            self.pages.append(({'write': 'password'}.get(route, route), token))


def dump(path):
    """The vault as text without the random numbers of a save. An identifier becomes its place in the file."""
    vault = persistence.open_encrypted(path.read_bytes(), PASSWORD)
    capsules = {}
    for identity, payload in versions.archives(vault).items():
        capsules[identity] = json.loads(payload)
    for group in vault.root_group.subgroups:
        if versions.is_archive_group(group) if hasattr(versions, 'is_archive_group') else group.uuid == versions.ARCHIVE_UUID:
            group._element.getparent().remove(group._element)
    from lxml import etree
    text = etree.tostring(vault.tree, encoding='unicode')
    records = sorted(json.dumps([item['uuid'], item['group_path'], item['record'], item['format']]) for item in capsules.values())
    names, now = {}, datetime.now(timezone.utc)

    def time(match):
        # New records get the time of the computer.
        value = vault._decode_time(match[0])
        return '<now>' if abs((now - value).total_seconds()) < 600 else match[0]
    text = re.sub(r'(?<=>)[A-Za-z0-9+/]{11}=(?=<)', time, text)
    records = [re.sub(r'(?<=")[A-Za-z0-9+/]{11}=(?=")', time, record) for record in records]
    # The keys that a broker made are random. Every key must open, and its attachments must be the same.
    text = re.sub(r'-----BEGIN OPENSSH PRIVATE KEY-----.*?-----END OPENSSH PRIVATE KEY-----', '<private key>', text, flags=re.S)
    text = re.sub(PUBLIC_KEY, '<public key>', text)
    pool = versions.binary_pool(vault)
    for entry in vault.entries:
        if ssh_keys.is_ssh_key(entry):
            shown = json.dumps(ssh_keys._read_entry(entry, pool).describe())
            settings = ssh_keys._attachments(entry, pool).get(ssh_keys.SETTINGS_NAME, b'')
            records.append(re.sub(PUBLIC_KEY + r'|SHA256:[\w+/]{43}', '<key>', shown) + settings.hex())

    def name(match):
        return names.setdefault(match[0], f'<uuid {len(names)}>')
    text = re.sub(r'[A-Za-z0-9+/]{22}==', name, text)
    records = [re.sub(r'[A-Za-z0-9+/]{22}==', name, record) for record in records]
    records = sorted(re.sub(r'"[0-9a-f]{8}-[0-9a-f-]{27}"', lambda match: names.get(
        base64.b64encode(bytes.fromhex(match[0].strip('"').replace('-', ''))).decode(), '<new>'), record) for record in records)
    return re.sub(r'(<DatabaseName.*?</|<MasterKeyChanged>.*?</|<Generator>.*?</)', '', text).split('<Entry>') + records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--rounds', type=int, default=10)
    parser.add_argument('--steps', type=int, default=150)
    parser.add_argument('--focus', action='store_true', help='mostly card processors and SSH keys')
    options = parser.parse_args()
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-p', 'akdbx', '--example', 'broker_requests'], cwd=ROOT, check=True)
    tool = ROOT / 'target/debug/examples/broker_requests'
    seen = collections.Counter()
    for seed in range(options.seed, options.seed + options.rounds):
        chance = random.Random(seed)
        with tempfile.TemporaryDirectory() as scratch:
            left, right = Path(scratch) / 'left', Path(scratch) / 'right'
            for folder in (left, right):
                folder.mkdir(mode=0o700)
            seeded = Seeded(chance)
            wall = float(int(build(left / 'vault.kdbx', chance, seeded) + 100))
            processor_list.trusted_keys.__defaults__ = (seeded.submitters,)
            shutil.copy2(left / 'vault.kdbx', right / 'vault.kdbx')
            port = Port(tool, right / 'vault.kdbx', wall, seeded.submitters)
            script = Script(chance, seeded, options.focus)
            sides = Side(Reference(left / 'vault.kdbx', wall), seeded.known), Side(port, seeded.known)
            for step in range(options.steps):
                call = script.call()
                expected, found = (json.loads(json.dumps(side(call))) for side in sides)
                if call.get('request', {}).get('action') == 'ping':
                    expected = {key: value for key, value in expected.items() if key in found}
                assert found == expected, f'seed {seed}, step {step}:\n{call}\nexpected {expected}\nfound    {found}'
                script.read(expected)
                action = call['do'] if call['do'] != 'request' else call['request']['action']
                result = expected.get('error', 'ok') if isinstance(expected, dict) else str(expected)
                if isinstance(expected, dict) and 'submission' in expected:
                    result = f'signed submission, {expected["submission"]["action"]}'
                seen[action, result] += 1
            port.close()
            for expected, found in zip(dump(left / 'vault.kdbx'), dump(right / 'vault.kdbx'), strict=True):
                assert expected == found, f'seed {seed}: the vaults differ\n{expected}\n{found}'
    for (action, result), count in sorted(seen.items()):
        print(f'{count:6} {action}: {result}')
    print(f'{sum(seen.values())} answers and {options.rounds} saved vaults agree')


if __name__ == '__main__':
    main()

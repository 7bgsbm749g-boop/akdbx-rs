"""Compare SSH key files, KeeAgent settings, signatures and card processor records with the Python release.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src python tools/ssh_processor_interop.py [--seed N] [--rounds N]

Every key here is synthetic. `openssl` and `ssh-keygen` make some of the key files.
"""
import argparse
import base64
import collections
import json
import random
import re
import shutil
import subprocess
import tempfile
import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path

from akdbx import card_processor, processor_list, processor_records, ssh_keys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ROOT = Path(__file__).resolve().parent.parent
warnings.filterwarnings('ignore')
PASSWORD = 'pässword 1'
WRONG = 'private key could not be opened with the entry password'
UNUSED = {'ECDSA curve is not supported', 'key type is not supported; use Ed25519, ECDSA or RSA'}
b64 = lambda data: base64.b64encode(data).decode()


class Port:
    def __init__(self, tool):
        self.process = subprocess.Popen([tool], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.seen, self.different = collections.Counter(), []

    def __call__(self, **call):
        self.process.stdin.write(json.dumps(call) + '\n')
        self.process.stdin.flush()
        return json.loads(self.process.stdout.readline())

    def same(self, expected, **call):
        found, expected = self(**call), json.loads(json.dumps(expected))
        if found != expected:
            self.different.append(f'{json.dumps(call)}\nexpected {expected}\nfound    {found}')
        self.seen[call['do'], 'refused' if isinstance(expected, dict) and 'error' in expected else 'ok'] += 1
        return found


def load(file, password):
    try:
        key = ssh_keys.load_private_key(file, password)
        return {'line': ssh_keys.public_line(key), 'fingerprint': ssh_keys.fingerprint(ssh_keys.public_blob(key))}
    except ssh_keys.SshKeyError as exc:
        return {'error': str(exc)}
    except Exception:
        return {'error': None}


def openssl(*arguments, data=None):
    done = subprocess.run(['openssl', *arguments], input=data, capture_output=True)
    return done.stdout if done.returncode == 0 else None


def written(key, *how):
    """The key in the formats of the library, plain and encrypted."""
    formats = serialization.PrivateFormat
    files = {}
    for name in ('OpenSSH', 'PKCS8', 'TraditionalOpenSSL'):
        for secret in (None, PASSWORD):
            encryption = serialization.BestAvailableEncryption(secret.encode()) if secret else serialization.NoEncryption()
            if secret and name == 'OpenSSH':
                # Few rounds: the test is about the format.
                encryption = formats.OpenSSH.encryption_builder().kdf_rounds(4).build(secret.encode())
            try:
                files[f'{name} {bool(secret)}'] = key.private_bytes(serialization.Encoding.PEM, getattr(formats, name), encryption)
            except (ValueError, TypeError):
                pass
    return files


def key_files(chance, folder):
    """Key files of every format and algorithm that a person may attach."""
    ec_key = lambda curve: ec.derive_private_key(chance.randrange(1, 2 ** (curve.key_size - 1)), curve)
    keys = {
        'ed25519': ed25519.Ed25519PrivateKey.from_private_bytes(chance.randbytes(32)), 'x25519': x25519.X25519PrivateKey.generate(),
        'p256': ec_key(ec.SECP256R1()), 'p384': ec_key(ec.SECP384R1()), 'p521': ec_key(ec.SECP521R1()),
        'small': ec.derive_private_key(chance.randrange(1, 300), ec.SECP256R1()),
        'k1': ec_key(ec.SECP256K1()), 'p224': ec_key(ec.SECP224R1()), 'brainpool': ec_key(ec.BrainpoolP256R1()),
        'rsa': rsa.generate_private_key(65537, 2048), 'odd rsa': rsa.generate_private_key(3, 2056), 'weak': rsa.generate_private_key(65537, 1024),
        'dsa': dsa.generate_private_key(1024)}
    files = {f'{name} {kind}': file for name, key in keys.items() for kind, file in written(key).items()}
    plain = {name: files[f'{name} PKCS8 False'] for name in ('p256', 'rsa', 'ed25519')}
    secret = ('-passout', 'pass:' + PASSWORD)
    for name, key in plain.items():
        for scheme in ('PBE-SHA1-3DES', 'PBE-MD5-DES', 'PBE-SHA1-DES', 'PBE-SHA1-2DES'):
            files[f'{name} {scheme}'] = openssl('pkcs8', '-topk8', '-v1', scheme, *secret, '-provider', 'legacy', '-provider', 'default', data=key)
        for cipher in ('aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc', 'des3', 'camellia-256-cbc', 'aes-128-ecb'):
            files[f'{name} {cipher}'] = openssl('pkcs8', '-topk8', '-v2', cipher, *secret, data=key)
        for prf in ('hmacWithSHA1', 'hmacWithSHA224', 'hmacWithSHA384', 'hmacWithSHA512', 'hmacWithMD5', 'hmacWithSHA512-256'):
            files[f'{name} {prf}'] = openssl('pkcs8', '-topk8', '-v2', 'aes256', '-v2prf', prf, *secret, data=key)
        files[f'{name} scrypt'] = openssl('pkcs8', '-topk8', '-scrypt', *secret, data=key)
    for cipher in ('aes128', 'aes192', 'aes256', 'des3', 'camellia128'):
        files[f'old p256 {cipher}'] = openssl('ec', '-' + cipher, *secret, data=plain['p256'])
        files[f'old rsa {cipher}'] = openssl('rsa', '-traditional', '-' + cipher, *secret, data=plain['rsa'])
    for algorithm in ('ED448', 'X448', 'ML-DSA-44', 'ML-DSA-65', 'ML-KEM-768', 'SLH-DSA-SHA2-128s', 'RSA-PSS'):
        files[algorithm] = openssl('genpkey', '-algorithm', algorithm)
    for curve in ('P-256', 'P-384', 'P-521', 'P-224', 'secp256k1', 'brainpoolP320r1', 'brainpoolP512r1', 'prime192v1', 'sect233r1',
                  'brainpoolP256t1', 'SM2'):
        for form in ('named_curve', 'explicit'):
            key = openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:' + curve, '-pkeyopt', 'ec_param_enc:' + form)
            if key:
                files[f'{curve} {form}'], files[f'{curve} {form} old'] = key, openssl('ec', data=key)
                files[f'{curve} {form} short'] = openssl('ec', '-no_public', data=key)
                files[f'{curve} {form} compressed'] = openssl('ec', '-conv_form', 'compressed', data=key)
    for kind in ('ed25519', 'ecdsa', 'rsa'):
        for cipher in (None, 'aes256-ctr', 'aes256-cbc', 'aes128-ctr', 'aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com', '3des-cbc'):
            path = Path(folder) / f'{kind} {cipher}'
            made = subprocess.run(['ssh-keygen', '-q', '-t', kind, '-f', path, '-C', 'a comment', '-a', '4', '-N', PASSWORD if cipher else '',
                                   *(['-Z', cipher] if cipher else [])], capture_output=True)
            if made.returncode == 0:
                files[f'ssh-keygen {kind} {cipher}'] = path.read_bytes()
    return {name: file for name, file in files.items() if file}


def damaged(chance, file):
    """A key file with a change of its layout, its text or its binary content."""
    lines = file.split(b'\n')
    whole = chance.random()
    if whole < .5 and b'Proc-Type' not in file:
        body = bytearray(base64.b64decode(b''.join(line for line in lines if b'---' not in line)))
        for _ in range(chance.choice([1, 1, 1, 3])):
            place = chance.randrange(len(body)) if chance.random() < .4 else chance.randrange(min(len(body), 120))
            if chance.random() < .7:
                body[place] = chance.choice([0, 1, 2, 3, 4, 255, body[place] ^ 1, body[place] ^ 128, body[place] + 1 & 255])
            elif chance.random() < .5:
                del body[place]
            else:
                body.insert(place, chance.randrange(256))
        text = base64.b64encode(bytes(body))
        return b'\n'.join([lines[0], *(text[i:i + 64] for i in range(0, len(text), 64)), lines[-2], b''])
    edits = [
        lambda: file.replace(b'\n', b'\r\n'), lambda: b'junk\n' + file, lambda: file + b'junk', lambda: file.strip(), lambda: b'\xff\n' + file,
        lambda: file.replace(b'\n', b'\n!', 1), lambda: file.replace(b'\n', b'\n  ', 1), lambda: file.replace(b'=', b''), lambda: file.replace(b'\n', b'\r'),
        lambda: file.replace(b'\n', b'\nX: y\n\n', 1), lambda: file.replace(b'\n', b'\nX: y\n', 1), lambda: file.replace(b'\n', b'\nProc-Type: x\n\n', 1),
        lambda: b'-----BEGIN X-----\n!!\n-----END X-----\n' + file, lambda: file + b'-----BEGIN X-----\nAAAA\n', lambda: file + file, lambda: file.replace(b'END ', b'END X'),
        lambda: file.replace(b'PRIVATE', b'PUBLIC'), lambda: file.replace(b'-----B', b'------B'), lambda: b' ' + file.replace(b'\n', b'\n '), lambda: file + b'\0',
        lambda: file.replace(b'PKCS', b''), lambda: file[:len(file) // 2], lambda: file.replace(b'A', b'\xc3\xa9', 1), lambda: b'', lambda: b'x' * 70000,
        lambda: file.replace(b'4,ENC', b'3,ENC'), lambda: file.replace(b'DEK-Info: ', b'DEK-Info: X'), lambda: file.replace(b'-CBC,', b'-CBC,00')]
    return chance.choice(edits)()


def rounds(file):
    """The number of rounds that an OpenSSH key file names, or 0."""
    try:
        data = base64.b64decode(b''.join(line for line in file.split(b'\n') if b'---' not in line) + b'===')[15:]
    except ValueError:
        return 0

    def string(data):
        size = int.from_bytes(data[:4])
        return data[4:4 + size], data[4 + size:]
    _, data = string(data)
    _, data = string(data)
    options, _ = string(data)
    _, options = string(options)
    return int.from_bytes(options[:4])


def verify(file, password, data, blob):
    """Check an agent signature with the other library."""
    key = ssh_keys.load_private_key(file, password).public_key()
    algorithm, end = blob[4:4 + int.from_bytes(blob[:4])], 4 + int.from_bytes(blob[:4])
    signature = blob[end + 4:]
    assert len(signature) == int.from_bytes(blob[end:end + 4])
    if isinstance(key, ec.EllipticCurvePublicKey):
        size = int.from_bytes(signature[:4])
        r, s = signature[4:4 + size], signature[8 + size:]
        assert ssh_keys._mpint(int.from_bytes(r)) + ssh_keys._mpint(int.from_bytes(s)) == signature, 'the numbers have the short form'
        digest = {256: hashes.SHA256, 384: hashes.SHA384, 521: hashes.SHA512}[key.curve.key_size]
        key.verify(encode_dss_signature(int.from_bytes(r), int.from_bytes(s)), data, ec.ECDSA(digest()))
    return algorithm


def compare_keys(port, chance, files):
    for name, file in files.items():
        for password in (None, PASSWORD, 'wrong', ''):
            expected = load(file, password)
            port.same(expected, do='load', file=b64(file), password=password)
        if 'line' in (expected := load(file, PASSWORD)):
            key = ssh_keys.load_private_key(file, PASSWORD)
            for flags in (0, 2, 4, 6, 8) if 'ssh-rsa' in expected['line'] else (0, 4):
                data = chance.randbytes(chance.choice([0, 1, 100]))
                call = dict(do='sign', file=b64(file), password=PASSWORD, data=b64(data), flags=flags)
                if 'ecdsa' in expected['line']:
                    found = base64.b64decode(port(**call)['signature'])
                    assert verify(file, PASSWORD, data, found).decode() == expected['line'].split()[0]
                    port.seen['sign', 'checked by the other library'] += 1
                else:
                    port.same({'signature': b64(ssh_keys.sign(key, data, flags))}, **call)
                if 'ed25519' in expected['line']:
                    port.same({'signature': processor_list.sshsig(key, data)}, **{**call, 'do': 'sshsig'})
    for kind in ssh_keys.KEY_TYPES[:2] * 5 + ssh_keys.KEY_TYPES[2:]:
        made = port(do='generate', kind=kind)
        assert load(made['file'].encode(), None)['line'] == made['line']
        key, file = ssh_keys.generate(kind)
        assert made['line'].split()[0] == ssh_keys.key_type(key)
        lengths = lambda text: [len(line) for line in text.split('\n')]
        if kind != 'rsa-4096' and len(made['file']) == len(file):
            assert lengths(made['file']) == lengths(file.decode())
        # The same key has the same file, except for its random check number.
        own = ssh_keys.load_private_key(made['file'].encode(), None).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())
        content = lambda text: base64.b64decode(''.join(text.split('\n')[1:-2]))
        left, right = content(own.decode()), content(made['file'])
        assert len(left) == len(right) and sum(a != b for a, b in zip(left, right)) <= 8
        port.seen['generate', kind] += 1


def compare_damaged(port, chance, files):
    for name, file in chance.choices(list(files.items()), k=1500):
        broken = damaged(chance, file)
        # An unusual number of rounds would take the bcrypt function hours.
        if b'OPENSSH' in file and rounds(broken) > 64:
            continue
        password = chance.choice([None, PASSWORD])
        expected = load(broken, password)
        if expected.get('error') == WRONG and (found := port(do='load', file=b64(broken), password=password)).get('error') in UNUSED:
            # A damaged key of a kind that is refused anyway: its numbers are not checked.
            port.seen['load', 'refused with the reason for the kind of key'] += 1
            continue
        if expected == {'error': None} and b'ENCRYPTED PRIVATE' in broken:
            # The reference stops with an exception of its own at impossible scrypt numbers.
            expected = {'error': WRONG}
        port.same(expected, do='load', file=b64(broken), password=password)


def settings(data):
    try:
        return ssh_keys.parse_settings(data)
    except ssh_keys.SshKeyError as exc:
        return {'error': str(exc)}


def compare_settings(port, chance):
    base = ssh_keys.settings_xml('id_ed25519').decode('utf-16')
    flags = ['AllowUseOfSshKey', 'UseConfirmConstraintWhenAdding', 'UseDestinationConstraintWhenAdding', 'UseLifetimeConstraintWhenAdding', 'AddAtDatabaseOpen']
    encodings = ['utf-16', 'utf-16', 'utf-8', 'utf-8-sig', 'utf-16-le', 'utf-16-be', 'latin-1']
    for name in ('id_rsa', '<&>"\'', 'é 中', ''):
        port.same(b64(ssh_keys.settings_xml(name)), do='settings-file', attachment=name)
    for _ in range(1500):
        text = base
        for _ in range(chance.randrange(4)):
            flag = chance.choice(flags)
            value = chance.choice(['true', 'false', ' TRUE ', '1', '0', '', 'yes', 'ＴＲＵＥ', 'tr<!-- c -->ue', '<b>true</b>', 'true<b/>x', '&#116;rue'])
            if f'<{flag}>' in text and chance.random() < .7:
                text = re.sub(f'<{flag}>.*?</{flag}>', f'<{flag}>{value}</{flag}>', text, flags=re.S)
            else:
                text = text.replace('  <Location>', f'  <{flag}>{value}</{flag}>\n  <Location>')
        for old, new in [
                ('<SelectedType>attachment', chance.choice(['<SelectedType>file', '<SelectedType>', '<SelectedType> attachment'])),
                ('id_ed25519', chance.choice(['', ' a b ', '&lt;x&gt;', '&none;', 'é', '<![CDATA[k&y]]>'])), ('</EntrySettings>', chance.choice(['', '</EntrySettings>x', '</EntrySettings><!-- c -->'])),
                ('<EntrySettings', chance.choice(['<!DOCTYPE EntrySettings><EntrySettings', '<Other', '<EntrySettings xmlns="urn:x"', '<!-- c --><EntrySettings'])),
                ('  <Location>', chance.choice(['  <Location/>\n  <Location>', '  <x:y/>\n  <Location>', '  <xsd:y a="1" a="2"/>\n  <Location>', '  <?p i?><Location>'])),
                ('<?xml version="1.0" encoding="UTF-16"?>\n', chance.choice(['', '\n', ' <?xml version="1.0"?>', '<?xml version="1.0"?>', '<?xml version="1.0" encoding="utf-8"?>', '<?xml version="1.1" encoding="UTF-8" standalone="yes"?>'])),
                ('utf-16', 'utf-8')]:
            if chance.random() < .12:
                text = text.replace(old, new)
        data = text.encode(chance.choice(encodings), 'replace')
        if chance.random() < .05:
            data = data[:chance.randrange(len(data))]
        port.same(settings(data), do='settings', data=b64(data))


def attempt(function, *arguments, **options):
    try:
        return function(*arguments, **options)
    except (processor_records.RecordError, processor_list.ListError) as exc:
        return {'error': str(exc)}


def compare_records(port, chance):
    key = ed25519.Ed25519PrivateKey.from_private_bytes(chance.randbytes(32))
    submitters = f'# a comment\nowner namespaces="akdbx-card-processor" {ssh_keys.public_line(key)}\n'
    origins = ['https://pay.example.com', 'https://pay.processor.test', 'https://a.co.uk', 'https://b.co.uk:8443', 'https://co.uk', 'https://pay.example.com/',
               'https://js.stripe.com', 'https://192.0.2.7', 'https://PAY.example.com', 'http://pay.example.com', 'https://x_y.example.com', '']
    now = datetime(2026, 5, 20, 12, tzinfo=timezone.utc)
    when = lambda: (now - timedelta(days=chance.choice([0, 0, 1, 3, 29, 31]), seconds=chance.choice([0, 1, -300, -900]))).strftime('%Y-%m-%dT%H:%M:%SZ')

    def submission(action, origin, time):
        signature = processor_list.sshsig(key, processor_records.message(action, origin, time))
        return {'action': action, 'origin': origin, 'added' if action == 'add' else 'removed': time, 'signature': signature}

    for _ in range(300):
        action, origin, time = chance.choice(['add', 'remove', 'x', '']), chance.choice(origins), chance.choice([when(), when(), 'x', '2026-01-01T00:00:00Z\n'])
        expected = attempt(processor_records.message, action, origin, time)
        port.same(expected if isinstance(expected, dict) else b64(expected), do='message', action=action, origin=origin, when=time)
    built_in = (ROOT / 'crates/akdbx/assets/card_processors.json').read_text()
    text = built_in
    for step in range(500):
        if step % 25 == 0:
            text = chance.choice([built_in, processor_records.dumps([], [])])
        change = submission(chance.choice(['add', 'remove']), chance.choice(origins[:4]), when())
        if chance.random() < .1:
            # The reference stops with an exception of its own at an origin that is no text.
            field = chance.choice(['action', 'origin', 'signature', 'extra'])
            change[field] = chance.choice(['', 'add', 'x', 'https://co.uk', *([] if field == 'origin' else [1, None])])
        after = attempt(processor_records.apply, text, change)
        port.same(after, do='apply', text=text, submission=change)
        if isinstance(after, dict):
            continue
        port.same(attempt(processor_records.change, text, after), do='change', base=text, head=after)
        port.same(attempt(processor_records.change, after, text), do='change', base=after, head=text)
        if chance.random() < .1:
            expected = attempt(processor_records.check, text, after, chance.choice([submitters, submitters, '']), now)
            who = submitters if not (isinstance(expected, dict) and 'trusted' in expected['error']) else ''
            port.same(expected, do='check', base=text, head=after, submitters=who, now=int(now.timestamp()))
        for _ in range(3):
            edits = [('"version": 1', '"version": ' + chance.choice(['1.0', 'true', '2', '"1"', 'null', '1e0'])), ('"origin"', '"other"'), ('"added"', '"when"'),
                     ('  "removed": []', '  "removed": {}'), ('https://', 'http://'), ('T', ' '), ('{"origin"', ' {"origin"'), (']', ']]'), ('Z"', 'z"'),
                     ('SIGNATURE', 'SIGNATUR'), ('  "origins"', '  "more": 1, "origins"'), ('{"origin": "https://js', '{"signature": 1, "origin": "https://js')]
            old, new = chance.choice(edits)
            broken = text.replace(old, new, chance.choice([1, -1]))
            records = attempt(processor_records.parse, broken)
            port.same(records if isinstance(records, dict) else processor_records.dumps(*records), do='parse', text=broken)
            port.same(attempt(processor_records.change, text, broken), do='change', base=text, head=broken)
        text = after
    line = ssh_keys.public_line(key)
    for options in ['', 'namespaces="akdbx-card-processor" ', 'namespaces="git" ', 'namespaces="git,akdbx-card-processor" ', 'x,namespaces="git" ', 'xnamespaces="git" ',
                    'namespaces="git ', 'cert-authority ', 'namespaces="git",namespaces="akdbx-card-processor" ']:
        for start in ('a ', '#a ', '', ' a\t', 'a@b,c '):
            for end in ('', ' comment', '\u2028x ssh-rsa AAAA', '\rb ssh-rsa BBBB'):
                document = start + options + line + end + '\n\n' + start + 'ssh-rsa'
                port.same(sorted(processor_list.trusted_keys(document)), do='trusted', text=document)
    many = '\n'.join(f'https://p{number}.example.com' for number in range(300))
    blank = '\n' * 1022
    for _ in range(300):
        parts = chance.choices([*origins, 'note', processor_list.OLD_HEADER_LINE, processor_list.add_line(origins[0], origins[1], when()), f' {origins[2]}\u3000x'], k=6)
        notes = ''.join(part + chance.choice(['\n', '\r\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029', '\x1f', ' ', '\n\n']) for part in parts)
        port.same(processor_list.parse_notes(notes), do='notes', text=notes)
    for notes in (many, blank + many, ''):
        port.same(processor_list.parse_notes(notes), do='notes', text=notes)
    urls = [*origins, 'https://a@b.example', 'https://[::1]/x', 'https://[::1]:8443', 'https://SHOP.example:443/a?b#c', 'https://shop.example:0', 'https://shop.example:99999',
            'https://shop.example/\\', 'https://shop.example/ x', 'https://bücher.example', 'https://xn--bcher-kva.example', 'https:shop.example', 'https:///x', 'HTTPS://shop.example',
            'https://shop.example.', 'https://a..b.example', 'https://shop.example:', 'https://-a.example', 'https://localhost', 'https://shop.example/' + 'a' * 4096, 'https://shop.example:443']
    for url in urls:
        port.same([card_processor.processor_origin(url) and url, card_processor.https_origin(url)], do='origin', url=url)
    valid = [url for url in urls if card_processor.processor_origin(url)] + ['https://api.processor.test', 'https://api.processor.test:8443', 'https://c.co.uk']
    for origin in valid:
        for _ in range(8):
            approved = chance.sample(valid, 2)
            expected = [card_processor.approved_covers(origin, approved), processor_list.site_of(origin)]
            port.same(expected, do='covers', origin=origin, approved=approved)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--rounds', type=int, default=1)
    parser.add_argument('--parts', nargs='+', default=['keys', 'damage', 'settings', 'records'])
    parser.add_argument('--show', type=int, default=4, help='how many differences to print')
    options = parser.parse_args()
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-p', 'akdbx', '--example', 'ssh_processors'], cwd=ROOT, check=True)
    port = Port(ROOT / 'target/debug/examples/ssh_processors')
    for seed in range(options.seed, options.seed + options.rounds):
        chance = random.Random(seed)
        with tempfile.TemporaryDirectory() as folder:
            files = key_files(chance, folder) if {'keys', 'damage'} & {*options.parts} else {}
        if 'keys' in options.parts:
            compare_keys(port, chance, files)
        if 'damage' in options.parts:
            compare_damaged(port, chance, files)
        if 'settings' in options.parts:
            compare_settings(port, chance)
        if 'records' in options.parts:
            compare_records(port, chance)
    for (call, result), count in sorted(port.seen.items()):
        print(f'{count:6} {call}: {result}')
    print('\n\n'.join(sorted(port.different, key=len)[:options.show]))
    print(f'{sum(port.seen.values())} answers, {len(port.different)} differences')
    raise SystemExit(bool(port.different))


if __name__ == '__main__':
    main()

"""Compare the Android key attestation check and the device file with the Python release of akdbx.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src python tools/android_attestation_interop.py [COUNT] [SEED]

Every key, certificate and device here is synthetic. COUNT is the number of random chains and device files.
"""
import base64
import collections
import copy
import datetime
import hashlib
import json
import random
import shutil
import subprocess
import sys
import tempfile
import warnings
from pathlib import Path

from akdbx import android_attestation as att
from akdbx.android_lifecycle import unit_name
from akdbx.android_route import AndroidError, load_devices
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent
APP = 'org.akdbx.provider'
DIGEST = hashlib.sha256(b'synthetic signing certificate').digest()
CHALLENGE = b'challenge'


def tlv(first, number, content):
    if number < 31:
        head = bytes([first | number])
    else:
        parts = [number & 0x7f]
        while number := number >> 7:
            parts.append(0x80 | number & 0x7f)
        head = bytes([first | 0x1f, *reversed(parts)])
    size = len(content)
    if size < 0x80:
        return head + bytes([size]) + content
    length = size.to_bytes((size.bit_length() + 7) // 8, 'big')
    return head + bytes([0x80 | len(length)]) + length + content


def integer(value, number=2):
    return tlv(0, number, value.to_bytes(value.bit_length() // 8 + 1, 'big', signed=True))


def octets(value):
    return tlv(0, 4, value)


def sequence(*items):
    return tlv(0x20, 16, b''.join(items))


def set_of(*items):
    return tlv(0x20, 17, b''.join(items))


def tagged(number, inner):
    return tlv(0xa0, number, inner)


def description(rng):
    """A key description that keeps most rules; each run breaks a few of them."""
    pick = lambda usual, *others: usual if rng.random() < .93 else rng.choice(others)
    level = pick(rng.choice((1, 2)), 0, 3, -1, 300)
    trust = [octets(bytes(32)), tlv(0, 1, pick(b'\xff', b'\0', b'\x01', b'', b'\xff\xff')),
             integer(pick(rng.randrange(4), 4, -1, 256), pick(10, 2)), octets(bytes(32))]
    hardware = {1: set_of(*(integer(n) for n in pick((2,), (0,), (2, 3), (), (2, 2)))),
                2: integer(pick(3, 1, 128)), 10: integer(pick(1, 2)),
                504: integer(pick(3, 0, 1, 2, 4, -1, 1 << 32, 0x1ff, -256, (1 << 200) + 1)),
                505: integer(pick(60, 0, 120, 121, -1, 1 << 40, 1 << 90, -(1 << 90))),
                704: sequence(*trust[:pick(4, 0, 2, 3)])}
    if rng.random() < .1:
        hardware.pop(rng.choice(list(hardware)))
    if rng.random() < .05:
        hardware[503] = tlv(0, 5, b'')
    package = lambda: sequence(octets(pick(APP, 'org.example.other', '', 'é').encode()), integer(1))
    digest = lambda: octets(pick(DIGEST, bytes(32), DIGEST[:31], b''))
    names = [package() for _ in range(pick(1, 0, 2))]
    prints = [digest() for _ in range(pick(1, 0, 2))]
    application = octets(pick(sequence(set_of(*names), set_of(*prints)), sequence(set_of(*names)), b'',
                              sequence(set_of(sequence(octets(b'\xff'), integer(1))), set_of(*prints))))
    software = {701: integer(1)}
    (software if rng.random() < .9 else hardware)[709] = application
    if rng.random() < .03:
        software[503] = tlv(0, 5, b'')
    items = lambda found: [tagged(n, item) for n, item in found.items()]
    hard = items(hardware)
    if rng.random() < .03:
        hard.append(rng.choice(hard + [tagged(600, b''), tagged(1 << 28, integer(1)), integer(1)]))
    fields = [integer(300), integer(level, 10), integer(300), integer(pick(level, 0, 1), 10),
              octets(pick(CHALLENGE, b'', b'other')), octets(b''), sequence(*items(software)), sequence(*hard)]
    return sequence(*fields[:pick(8, 7, 0)], *pick((), (integer(1),))) + pick(b'', b'\0', integer(1))


def damage(rng, data):
    data = bytearray(data)
    for _ in range(rng.choice((1, 1, 2, 4))):
        at = rng.randrange(len(data)) if data else 0
        kind = rng.randrange(4)
        if kind == 0 and data:
            data[at] = rng.randrange(256)
        elif kind == 1 and data:
            data[at] ^= 1 << rng.randrange(8)
        elif kind == 2:
            data[at:at] = rng.randbytes(rng.choice((1, 2, 5)))
        else:
            del data[at:at + rng.choice((1, 2, 5, 1 << 20))]
    return bytes(data)


KEYS = {
    'P-256': lambda: ec.generate_private_key(ec.SECP256R1()),
    'P-384': lambda: ec.generate_private_key(ec.SECP384R1()),
    'RSA-2048': lambda: rsa.generate_private_key(65537, 2048),
    'RSA-4096': lambda: rsa.generate_private_key(65537, 4096),
    'Ed25519': ed25519.Ed25519PrivateKey.generate,
    'ML-DSA-87': mldsa.MLDSA87PrivateKey.generate,
}


def name(text):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def certificate(subject, issuer, names, extension=None, digest=None):
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name(names[0])).issuer_name(name(names[1]))
               .public_key(subject.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3650)))
    if extension is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(att.EXTENSION, extension), critical=False)
    if isinstance(issuer, (ed25519.Ed25519PrivateKey, mldsa.MLDSA87PrivateKey)):
        digest = None
    else:
        digest = digest or hashes.SHA256()
    return builder.sign(issuer, digest).public_bytes(serialization.Encoding.DER)


def spki(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def chains(rng, count):
    device, other = KEYS['P-256'](), KEYS['P-256']()
    keys = {kind: make() for kind, make in KEYS.items()}
    plain = {}
    for batch in keys:
        for root in keys:
            digest = rng.choice((hashes.SHA256(), hashes.SHA384()))
            plain[batch, root] = [certificate(keys[batch], keys[root], ('batch', 'root'), digest=digest),
                                  certificate(keys[root], keys[root], ('root', 'root'))]
    kinds = list(plain)
    for n in range(count):
        batch, root = kinds[n % len(kinds)] if n % 3 == 0 else ('P-256', 'P-384')
        extension = description(rng)
        kind = 'signed'
        if rng.random() < .35:
            extension, kind = damage(rng, extension), 'damaged description'
        extension = None if rng.random() < .01 else extension
        names = ('key', 'batch' if rng.random() < .98 else 'other')
        chain = [certificate(device, keys[batch], names, extension), *plain[batch, root]]
        change = rng.random()
        if change < .15:
            at = rng.randrange(3)
            chain[at], kind = damage(rng, chain[at]), 'damaged certificate'
        elif change < .17:
            rng.shuffle(chain)
        elif change < .19:
            chain = chain[:rng.randrange(3)]
        elif change < .21:
            chain = chain + chain[-1:] * rng.choice((1, 5, 6))
        elif change < .23:
            chain[1] = certificate(keys[batch], keys[root], ('batch', 'root'), description(rng))
        yield kind, dict(chain=chain, public=spki(device if rng.random() < .98 else other), challenge=CHALLENGE,
                         root=hashlib.sha256(spki(keys[root if rng.random() < .98 else 'P-256'])).digest(),
                         app=DIGEST, any_app=rng.random() < .1, need_user=rng.random() < .9)


def fixed_chains():
    """The published roots and a real chain, whole and with each single byte of its first certificate changed."""
    folder = ROOT / 'crates/akdbx/tests/fixtures'
    pem = lambda text: x509.load_pem_x509_certificate(text).public_bytes(serialization.Encoding.DER)
    roots = [pem(text.encode()) for text in json.loads((folder / 'android-attestation-roots.json').read_text())]
    mark = b'-----BEGIN CERTIFICATE-----'
    tee = [pem(mark + part) for part in (folder / 'android-attestation-tee.pem').read_bytes().split(mark)[1:]]
    public = att._spki(x509.load_der_x509_certificate(tee[0]))
    digest = lambda der: hashlib.sha256(att._spki(x509.load_der_x509_certificate(der))).digest()
    base = dict(challenge=b'abc', app=DIGEST, any_app=True, need_user=False)
    for root in roots:
        own = att._spki(x509.load_der_x509_certificate(root))
        yield 'published root', dict(base, chain=[root, root], public=own, root=digest(root))
    for change in ({}, dict(need_user=True), dict(any_app=False), dict(challenge=b'abd')):
        yield 'real chain', dict(base, chain=tee, public=public, root=digest(tee[-1])) | change
    for at in range(len(tee[0])):
        first = bytearray(tee[0])
        first[at] ^= 1
        yield 'damaged certificate', dict(base, chain=[bytes(first), *tee[1:]], public=public, root=digest(tee[-1]))


def described(request):
    apps = None if request['any_app'] else {APP: request['app']}
    try:
        return att.describe(request['chain'], request['public'], request['challenge'],
                            roots={request['root'].hex()}, apps=apps, need_user=request['need_user'])
    except att.Refused as exc:
        return str(exc)
    except Exception as exc:
        return exc


DEVICE = {'adb': '/opt/sdk/platform-tools/adb', 'adb_server_port': 5043, 'serial': 'emulator-5584'}
MANAGED = {'avd': 'Pixel_9', 'sdk': '/opt/sdk', 'avd_home': '/home/avd', 'idle_seconds': 300}
VALUES = [None, True, False, 0, 1, 1.0, 80, 1023, 1024, 5043, 5044, 5555, 5584, 5585, 65535, 65536, 120, 119, 3600,
          3601, 1 << 70, '', 'a', '/', '//', '///x', '//x/y', '/a/', '/a//b', '/a/./b', '/a/../b', '/a/b', 'a/b',
          '/é/\U0001f600', '/a\n', '\n', 'emulator-5554', 'emulator-5682', 'emulator-5684', 'emulator-5585',
          'emulator-05584', 'emulator-55841', 'emulator-', 'R5CT1234', 'x' * 64, 'x' * 65, '_a', '-a', '.a', 'a.b-c_d',
          'A', 'é', 'a' * 32, 'a' * 33, 'a' * 250, 'a' * 251, [], {}, [1]]


def device_files(rng, count):
    for _ in range(count):
        devices = {}
        for name_ in rng.sample(['phone', 'tablet', 'a' * 32, '0.x-_', 'Phone', '-a', '', 'é'], rng.choice((1, 1, 2, 3))):
            if name_ not in ('phone', 'tablet', '0.x-_') and rng.random() < .7:
                continue
            device = dict(DEVICE)
            if rng.random() < .5:
                device['managed'] = dict(MANAGED, avd=rng.choice(('Pixel_9', 'other')))
            if rng.random() < .7:
                device.update(serial=f'emulator-{rng.randrange(5554, 5684, 2)}', adb_server_port=rng.randrange(5030, 5060))
            for _ in range(rng.choice((0, 0, 1, 1, 2))):
                managed = device.get('managed')
                target = rng.choice((device, managed)) if isinstance(managed, dict) else device
                key = rng.choice([*target, 'managed', 'other'])
                if rng.random() < .1:
                    target.pop(key, None)
                else:
                    target[key] = rng.choice(VALUES)
            devices[name_] = device
        raw = {'version': rng.choice((1, 1, 1, 1, 1, 1, 1.0, True, 2, '1')), 'devices': devices}
        if rng.random() < .04:
            raw = rng.choice(([], {}, 1, None, {'version': 1}, dict(raw, x=1), {'version': 1, 'devices': []},
                              {'version': 1, 'devices': {f'd{n}': DEVICE for n in range(17)}},
                              {'version': 1, 'devices': {f'd{n}': DEVICE for n in range(16)}}))
        text = json.dumps(raw, ensure_ascii=rng.random() < .5)
        yield text if rng.random() < .97 else rng.choice((text[:-1], text + ' ' * 65536, '', text + 'x'))


def loaded(path):
    try:
        return [[d.name, d.adb, d.port, d.serial, d.managed, unit_name(d)] for d in load_devices(path).values()]
    except AndroidError as exc:
        return exc.message


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(1 << 32)
    rng = random.Random(seed)
    warnings.simplefilter('ignore')  # Damaged certificates give warnings before they are refused.
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-j', '3', '-p', 'akdbx', '--example', 'android_attestations'], cwd=ROOT,
                   check=True)
    tool = ROOT / 'target/debug/examples/android_attestations'
    requests, expected, kinds = [], [], []
    encode = lambda value: ([encode(item) for item in value] if isinstance(value, list) else
                            base64.b64encode(value).decode() if isinstance(value, bytes) else value)
    for kind, request in [*fixed_chains(), *chains(rng, count)]:
        kinds.append(kind)
        requests.append({key: encode(value) for key, value in request.items()})
        expected.append(described(copy.deepcopy(request)))
    with tempfile.TemporaryDirectory() as scratch:
        for number, text in enumerate(device_files(rng, count)):
            path = Path(scratch) / f'{number}.json'
            path.write_text(text, encoding='utf-8')
            path.chmod(0o600)
            kinds.append('device file')
            requests.append({'devices': str(path)})
            expected.append(loaded(path))
        text = ''.join(json.dumps(request) + '\n' for request in requests)
        output = subprocess.run([tool], input=text, capture_output=True, text=True, check=True).stdout
    answers = [json.loads(line) for line in output.splitlines()]
    assert len(answers) == len(requests)
    totals, failures = collections.Counter(), 0
    for kind, request, wanted, answer in zip(kinds, requests, expected, answers):
        if json.dumps(wanted, default=repr) == json.dumps(answer):
            result = 'the same refusal' if isinstance(answer, str) else 'the same result'
        elif isinstance(answer, str) and isinstance(wanted, Exception):
            result = f'refused here, {type(wanted).__name__} there'
        elif isinstance(answer, str) and isinstance(wanted, str) and kind == 'damaged certificate':
            result = f'refused here because "{answer}", there because "{wanted}"'
        else:
            result = 'DIFFERENT'
            failures += 1
            if failures <= 10:
                print('DIFFERENT', kind, repr(wanted), '|', answer, file=sys.stderr)
        totals[kind, result] += 1
    print('seed', seed)
    for (kind, result), number in sorted(totals.items()):
        print(f'{number:6} {kind}: {result}')
    reasons = collections.Counter(a for a, k in zip(answers, kinds) if isinstance(a, str) and k != 'device file')
    print(len(reasons), 'different refusal texts of the attestation check')
    return bool(failures)


if __name__ == '__main__':
    sys.exit(main())

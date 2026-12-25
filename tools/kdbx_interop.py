"""Compare the Rust vault codec with PyKeePass and, when installed, KeePassXC.

Every vault here is synthetic. Run it with a Python that has pykeepass 4.2.0:

    python tools/kdbx_interop.py [--fixtures DIR]

``--fixtures`` also writes the small vaults that the Rust tests open.
"""
import argparse
import base64
import hashlib
import io
import itertools
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from lxml import etree
from pykeepass import PyKeePass
from pykeepass.pykeepass import BLANK_DATABASE_LOCATION, BLANK_DATABASE_PASSWORD

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = 'synthetic p\u00e4ss \U0001f511'
KDFS = {'argon2d': b'\xefcm\xdf\x8c)DK\x91\xf7\xa9\xa4\x03\xe3\n\x0c',
        'argon2id': b'\x9e)\x8b\x19V\xdbGs\xb2=\xfc>\xc6\xf0\xa1\xe6',
        'aes': b'\xc9\xd9\xf3\x9ab\x8aD`\xbft\r\x08\xc1\x8aO\xea'}


def content(vault):
    """Fields that a careless codec would change."""
    group = vault.add_group(vault.root_group, 'Gr\u00fcppe <&> "quoted"')
    entry = vault.add_entry(group, 'Title \u4e2d\u6587', 'user@example.test', 'p<&>"\'\u00e9\U0001f600 end ',
                            url='https://example.test/?a=1&b=2', notes='line 1\nline 2\ttab\r\nline 3', tags=['a', 'b'])
    entry.set_custom_property('protected', 'second \u00df secret', protect=True)
    entry.set_custom_property('blank', '   ')
    entry.set_custom_property('empty protected', '', protect=True)
    entry.save_history()
    entry.password = 'changed'
    entry.add_attachment(vault.add_binary(b'\x00\xff attachment' * 50), 'file \u00e9.bin')
    entry.add_attachment(vault.add_binary(b'', protected=False), 'empty.bin')
    vault.tree.find('Meta').append(etree.fromstring('<FutureSetting kind="x&#10;y"><Inner/>t<!-- kept --></FutureSetting>'))
    for number in range(20):
        vault.add_entry(vault.root_group, f'Entry {number}', f'user{number}', f'password {number}' * (number + 1))


def vault_4(cipher, kdf, version=0x13, compressed=True):
    vault = PyKeePass(BLANK_DATABASE_LOCATION, BLANK_DATABASE_PASSWORD)
    header = vault.kdbx.header.value.dynamic_header
    header.cipher_id.data = cipher
    header.compression_flags.data.compression = compressed
    from construct import Container
    parameters = header.kdf_parameters.data.dict
    parameters['$UUID'].value = KDFS[kdf]
    if kdf == 'aes':
        for name in ('I', 'M', 'P', 'V'):
            parameters.pop(name, None)
        parameters['R'] = Container(type=0x05, key='R', value=1000, next_byte=0x42)
    else:
        parameters['I'].value, parameters['M'].value = 3, 1 << 20
        parameters['P'].value, parameters['V'].value = 2, version
    # The reader stops at the item whose next byte is zero.
    items = list(parameters.values())
    for item in items:
        item.next_byte = 0x42
    items[-1].next_byte = 0
    return vault


def canonical(data):
    """The XML without the KDBX 3.1 header hash, which each save replaces."""
    tree = etree.fromstring(data, etree.XMLParser(remove_blank_text=True))
    for node in tree.findall('Meta/HeaderHash'):
        node.getparent().remove(node)
    return etree.tostring(tree, method='c14n')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--fixtures', type=Path)
    options = parser.parse_args()
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-p', 'akdbx-kdbx', '--example', 'resave'], cwd=ROOT, check=True)
    tool = ROOT / 'target/debug/examples/resave'
    xc = shutil.which('keepassxc-cli')
    checked = 0
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        keyfile = scratch / 'key'
        keyfile.write_bytes(b'any synthetic key file')
        cases = [(c, k, 0x13, z) for c, k, z in itertools.product(('aes256', 'twofish', 'chacha20'), KDFS, (True, False))]
        cases.append(('aes256', 'argon2d', 0x10, True))
        for cipher, kdf, version, compressed in cases:
            for key in (None, keyfile):
                vault = vault_4(cipher, kdf, version, compressed)
                content(vault)
                vault._password, vault._keyfile = PASSWORD, str(key) if key else None
                check(vault, scratch, tool, xc, key, f'4-{cipher}-{kdf}-{version:x}-{compressed}', options.fixtures)
                checked += 1
        if xc:
            for number, (cipher, arguments) in enumerate((('default', []),)):
                path = scratch / f'xc{number}.kdbx'
                subprocess.run([xc, 'db-create', '-q', '-p', '-t', '100', *arguments, str(path)], check=True,
                               input=f'{PASSWORD}\n{PASSWORD}\n'.encode(), capture_output=True)
                vault = PyKeePass(str(path), PASSWORD)
                content(vault)
                check(vault, scratch, tool, xc, None, f'keepassxc-{cipher}', options.fixtures)
                checked += 1
    print(f'{checked} vaults agree' + ('' if xc else ' (KeePassXC not installed)'))


def check(vault, scratch, tool, xc, key, name, fixtures):
    source, xml, output = scratch / 'source.kdbx', scratch / 'xml', scratch / 'output.kdbx'
    buffer = io.BytesIO()
    vault.save(buffer)
    source.write_bytes(buffer.getvalue())
    expected = PyKeePass(str(source), PASSWORD, str(key) if key else None)
    run = lambda password: subprocess.run([tool, source, password, key or '-', xml, output], capture_output=True, text=True)
    wrong = run('wrong')
    assert (wrong.returncode, wrong.stdout) == (1, 'Credentials\n'), (name, wrong)
    result = run(PASSWORD)
    assert result.returncode == 0, (name, result)
    assert xml.read_bytes() == etree.tostring(expected.tree), f'{name}: the XML differs'
    reopened = PyKeePass(str(output), PASSWORD, str(key) if key else None)
    assert canonical(etree.tostring(reopened.tree)) == canonical(etree.tostring(expected.tree)), f'{name}: the saved XML differs'
    assert reopened.binaries == expected.binaries, f'{name}: the attachments differ'
    if vault.version[0] >= 4:
        flags = [[binary.data[:1] for binary in v.payload.inner_header.binary] for v in (reopened, expected)]
        assert flags[0] == flags[1], f'{name}: the attachment flags differ'
    else:
        digest = hashlib.sha256(reopened.kdbx.header.data).digest()
        assert base64.b64decode(reopened.tree.findtext('Meta/HeaderHash')) == digest, f'{name}: wrong header hash'
    first, second = (v.kdbx.header.value.dynamic_header for v in (expected, reopened))
    assert first.master_seed.data != second.master_seed.data and first.encryption_iv.data != second.encryption_iv.data
    # The seed of the key derivation stays: a save does not derive the key again.
    assert expected.database_salt == reopened.database_salt
    if xc:
        command = [xc, 'show', '-q', '-s', '-a', 'Password', *(['-k', str(key)] if key else []), str(output), 'Entry 3']
        shown = subprocess.run(command, input=(PASSWORD + '\n').encode(), capture_output=True)
        assert shown.returncode == 0 and shown.stdout.decode() == 'password 3' * 4 + '\n', (name, shown)
    if fixtures and key is None and name in {'4-aes256-argon2d-13-True', '4-chacha20-argon2id-13-True', '4-twofish-aes-13-False',
                                          'keepassxc-default'}:
        fixtures.mkdir(parents=True, exist_ok=True)
        (fixtures / f'{name}.kdbx').write_bytes(source.read_bytes())
        entry = expected.find_entries(username='user@example.test', first=True)
        (fixtures / f'{name}.json').write_text(json.dumps({
            'password': PASSWORD, 'xml_sha256': hashlib.sha256(etree.tostring(expected.tree)).hexdigest(),
            'entries': len(expected.entries), 'title': entry.title, 'notes': entry.notes,
            'history_password': entry.history[0].password,
            'attachments': [[a.filename, hashlib.sha256(a.data).hexdigest()] for a in entry.attachments]}, indent=1) + '\n')


if __name__ == '__main__':
    sys.exit(main())

"""Compare version capsules and record signatures with the Python release of akdbx.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src python tools/capsule_interop.py

Every vault here is synthetic.
"""
import io
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from akdbx import persistence, versions
from lxml import etree

import kdbx_interop as interop

ROOT = Path(__file__).resolve().parent.parent


def awkward(vault, legacy):
    """Records whose canonical form needs each of its rules."""
    interop.content(vault)
    element = vault.find_entries(username='user@example.test', first=True)._element
    parse = etree.fromstring
    for text in ('<ForegroundColor/>', '<OverrideURL>cmd://x</OverrideURL>', '<IconID>0</IconID>',
                 '<String><Key>Empty custom</Key><Value/></String>',
                 '<String><Value Protected="False">order</Value><Key>Reversed</Key></String>',
                 '<Unknown b="2" a="1"> <x>  </x> t <!-- c --> tail <y xml:space="preserve"> <z/> </y></Unknown>',
                 '<Unknown2>  <a/><!-- only --></Unknown2>'):
        element.append(parse(text))
    if not legacy:
        element.append(parse('<QualityCheck>FALSE</QualityCheck>'))
        element.append(parse('<PreviousParentGroup>AAAAAAAAAAAAAAAAAAAAAQ==</PreviousParentGroup>'))
        element.append(parse('<CustomData><Item><Value>v</Value><Key>k</Key></Item><Item><Key>j</Key><Value/></Item></CustomData>'))
    auto = element.find('AutoType')
    auto.append(parse('<Association><Window>w \u00e9</Window><KeystrokeSequence>{TAB}</KeystrokeSequence></Association>'))
    auto.find('Enabled').text = 'false'
    element.find('Times/Expires').text = 'true'
    icon = 'AAECAwQFBgcICQoLDA0ODw=='
    meta = vault.tree.find('Meta')
    icons = meta.find('CustomIcons')
    icons = etree.SubElement(meta, 'CustomIcons') if icons is None else icons
    icons.append(parse(f'<Icon><UUID>{icon}</UUID><Data>iVBORw0KGgo=</Data></Icon>'))
    element.append(parse(f'<CustomIconUUID>{icon}</CustomIconUUID>'))
    entry = vault.find_entries(username='user@example.test', first=True)
    entry.save_history()
    entry.notes = 'after'
    deep = vault.add_group(entry.group, 'deep')
    vault.add_entry(deep, None, None, '')
    vault.trash_entry(vault.find_entries(title='Entry 7', first=True))


def main():
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    subprocess.run([cargo, 'build', '-q', '-p', 'akdbx', '--example', 'capsules'], cwd=ROOT, check=True)
    tool = ROOT / 'target/debug/examples/capsules'
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        source, output = scratch / 'source.kdbx', scratch / 'output.kdbx'
        legacy = json.loads((ROOT / 'crates/kdbx/tests/fixtures/keepassxc-default.json').read_text())
        vaults = {'KDBX 4': (interop.vault_4('aes256', 'argon2d'), interop.PASSWORD),
                  'KDBX 3.1': (interop.PyKeePass(str(ROOT / 'crates/kdbx/tests/fixtures/keepassxc-default.kdbx'),
                                                 legacy['password']), legacy['password'])}
        for name, (vault, password) in vaults.items():
            for entry in vault.entries:
                vault.delete_entry(entry)
            awkward(vault, name == 'KDBX 3.1')
            vault._password = password
            buffer = io.BytesIO()
            vault.save(buffer)
            source.write_bytes(buffer.getvalue())
            expected = persistence.open_encrypted(buffer.getvalue(), password)
            result = subprocess.run([tool, source, password, output], capture_output=True, text=True)
            assert result.returncode == 0, result.stderr
            found = json.loads(result.stdout)
            ledger = versions.collect([expected], capture=True)
            pool = versions.binary_pool(expected)
            signatures = [versions.entry_signature(item, pool, ignore_location=ignore).decode()
                          for entry in versions.active_entries(expected) for item in [entry, *entry.history]
                          for ignore in (False, True)]
            for left, right in zip(found['signatures'], signatures, strict=True):
                assert left == right, f'{name}: signatures differ\n{left}\n{right}'
            for left, right in zip(found['capsules'], ledger.items(), strict=True):
                assert left == [right[0], right[1].decode()], f'{name}: capsules differ\n{left}\n{right}'
            assert found['live'] == len(list(versions.live_entries(expected)))
            assert found['active'] == len(list(versions.active_entries(expected)))
            if name == 'KDBX 3.1':
                # This format has no place for the archive's marker: both refuse to save it.
                assert versions.ensure(expected, ledger)
                try:
                    persistence.serialize_encrypted(expected)
                except persistence.SaveError as exc:
                    assert result.stderr == str(exc), (result.stderr, str(exc))
                else:
                    raise AssertionError('Python saved the archive')
                print(f'{name}: {len(ledger)} capsules and {len(signatures)} signatures agree, and both refuse the archive')
                continue
            # The Python release accepts the archive that Rust wrote, and finds nothing to add.
            saved = persistence.open_encrypted(output.read_bytes(), password)
            assert versions.archives(saved) == ledger and not versions.ensure(saved, ledger)
            print(f'{name}: {len(ledger)} capsules and {len(signatures)} signatures agree')


if __name__ == '__main__':
    sys.exit(main())

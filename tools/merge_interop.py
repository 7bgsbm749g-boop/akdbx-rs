"""Compare merges and their checks with the Python release of akdbx on random synthetic vaults.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src python tools/merge_interop.py [--cases 800] [--seed 0] [--damage 0.06] [--only CASE]

Every case is a target, a source and a third vault that begin as one vault and then change apart. Both
implementations open the same files. They must agree on the merged XML byte for byte, on the attachments,
on every check, and on each refusal with its exact message and categories.
"""
import argparse
import base64
import collections
import concurrent.futures
import copy
import functools
import gzip
import hashlib
import io
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from lxml import etree
from pykeepass import PyKeePass
from pykeepass.kdbx_parsing.kdbx import KDBX
from pykeepass.pykeepass import BLANK_DATABASE_LOCATION, BLANK_DATABASE_PASSWORD

from akdbx import admission, group_selection, merge, native_merge, persistence, selection, versions

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = 'synthetic format fixture'
START = datetime(2024, 1, 1, tzinfo=timezone.utc)
ZERO = 'AAAAAAAAAAAAAAAAAAAAAA=='
DATA = [b'', b'one', b'two', b'\x00\xff' * 40, b'long ' * 90]
WORDS = ['', 'a', 'b', 'c d', '\u00e9\u4e2d', '<&>"\'', ' x ', 'line 1\nline 2', '\U0001f511']
TAGS = ['', 'a', 'a;b', 'b, a', ' a ;a;', 'c;;d', '\u00e9;z']


def sub(node, tag, text=None, **attributes):
    child = etree.SubElement(node, tag, **attributes)
    child.text = text
    return child


def put(node, tag, text):
    child = node.find(tag)
    child = etree.SubElement(node, tag) if child is None else child
    child.text = text


class Branch:
    """Random changes of one open vault."""

    def __init__(self, data, rng, names):
        self.vault = PyKeePass(io.BytesIO(data), password=PASSWORD)
        self.root = self.vault.tree.getroot()
        self.rng = rng
        self.names = names
        self.legacy = self.vault.version[0] == 3

    def chance(self, value):
        return self.rng.random() < value

    def moment(self):
        """Few different times, so that many are equal."""
        return START + timedelta(days=self.rng.randrange(7))

    def clock(self, moment=None):
        moment = moment or self.moment()
        if not self.legacy:
            return base64.b64encode(int((moment - datetime(1, 1, 1, tzinfo=timezone.utc)).total_seconds())
                                    .to_bytes(8, 'little')).decode()
        text = moment.strftime('%Y-%m-%dT%H:%M:%SZ')
        if self.chance(.04):
            text = moment.astimezone(timezone(timedelta(hours=self.rng.choice([-5, 2])))).isoformat()
        return text

    def word(self):
        return self.rng.choice(WORDS) or None

    def groups(self):
        return self.root.xpath('./Root//Group')

    def entries(self):
        return self.root.xpath('./Root//Entry[not(parent::History)]')

    def meta(self):
        return self.root.find('Meta')

    def identity(self, prefix):
        """New records have one of a few identifiers, so that two branches can add the same one."""
        used = set(self.root.xpath('.//UUID/text()'))
        for _ in range(9):
            text = base64.b64encode(uuid.uuid5(self.names, prefix + str(self.rng.randrange(12))).bytes).decode()
            if text not in used:
                return text
        return base64.b64encode(self.rng.randbytes(16)).decode()

    def times(self, node):
        times = sub(node, 'Times')
        for tag in ('LastModificationTime', 'CreationTime', 'LastAccessTime', 'ExpiryTime'):
            sub(times, tag, self.clock())
        sub(times, 'Expires', self.rng.choice(['False', 'False', 'True']))
        sub(times, 'UsageCount', str(self.rng.randrange(3)))
        sub(times, 'LocationChanged', self.clock())

    def add_group(self):
        group = etree.Element('Group')
        sub(group, 'UUID', self.identity('g'))
        sub(group, 'Name', self.word())
        sub(group, 'Notes', self.word())
        sub(group, 'IconID', self.rng.choice(['48', '0', '1']))
        self.times(group)
        sub(group, 'IsExpanded', 'True')
        if self.chance(.5):
            sub(group, 'DefaultAutoTypeSequence')
            sub(group, 'EnableAutoType', self.rng.choice(['null', 'Null', 'true']))
            sub(group, 'EnableSearching', 'null')
            sub(group, 'LastTopVisibleEntry', ZERO)
        self.rng.choice(self.groups()).append(group)

    def binary(self):
        data = self.rng.choice(DATA)
        if self.legacy:
            container = self.meta().find('Binaries')
            container = sub(self.meta(), 'Binaries') if container is None else container
            number = max([int(node.get('ID')) for node in container] or [-1]) + self.rng.choice([1, 1, 1, 3])
            packed = self.chance(.7)
            sub(container, 'Binary', base64.b64encode(gzip.compress(data) if packed else data).decode(),
                ID=str(number), Compressed=str(packed))
            return number
        from construct import Container
        pool = self.vault.payload.inner_header.binary
        pool.append(Container(type='binary', data=self.rng.choice([b'\x00', b'\x01']) + data))
        return len(pool) - 1

    def attach(self, entry):
        key = self.rng.choice(['a.bin', 'b.bin', '\u00e9.txt'])
        for old in entry.xpath('./Binary[Key=$key]', key=key):
            entry.remove(old)
        node = sub(entry, 'Binary')
        sub(node, 'Key', key)
        sub(node, 'Value', None, Ref=str(self.binary()))

    def field(self, entry, key, value, protected=None):
        for node in entry.findall('String'):
            if node.findtext('Key') == key:
                node.find('Value').text = value
                return
        node = sub(entry, 'String')
        sub(node, 'Key', key)
        attributes = {'Protected': 'True'} if protected or key == 'Password' else {}
        sub(node, 'Value', value, **attributes)

    def add_entry(self):
        entry = etree.Element('Entry')
        sub(entry, 'UUID', self.identity('e'))
        sub(entry, 'IconID', '0')
        for tag in ('ForegroundColor', 'BackgroundColor', 'OverrideURL', 'Tags'):
            if self.chance(.7):
                sub(entry, tag, self.rng.choice(TAGS) or None if tag == 'Tags' else None)
        self.times(entry)
        for key in ('Title', 'UserName', 'Password', 'URL', 'Notes'):
            self.field(entry, key, self.word())
        if self.chance(.3):
            self.attach(entry)
        auto = sub(entry, 'AutoType')
        sub(auto, 'Enabled', 'True')
        sub(auto, 'DataTransferObfuscation', '0')
        if self.chance(.2):
            association = sub(auto, 'Association')
            sub(association, 'Window', self.word())
            sub(association, 'KeystrokeSequence', '{TAB}')
        self.rng.choice(self.groups()).append(entry)
        for _ in range(self.rng.choice([0, 0, 1, 2])):
            self.edit(entry)

    def save_history(self, entry):
        history = entry.find('History')
        history = sub(entry, 'History') if history is None else history
        old = copy.deepcopy(entry)
        old.remove(old.find('History'))
        history.append(old)

    def edit(self, entry=None):
        if entry is None:
            entries = self.entries()
            if not entries:
                return
            entry = self.rng.choice(entries)
        if self.chance(.7):
            self.save_history(entry)
        action = self.rng.randrange(14)
        if action < 6:
            self.field(entry, self.rng.choice(['Title', 'UserName', 'Password', 'URL', 'Notes']), self.word())
        elif action == 6:
            self.field(entry, self.rng.choice(['x', 'y \u00e9']), self.word(), self.chance(.5))
        elif action == 7:
            self.attach(entry)
        elif action == 8:
            put(entry, 'Tags', self.rng.choice(TAGS))
        elif action == 9:
            for node in entry.findall('Binary')[:1]:
                entry.remove(node)
        elif action == 10:
            self.icon(entry)
        elif action == 11 and (not self.legacy or self.chance(.1)):
            self.plugin(entry)
        elif action == 12 and (not self.legacy or self.chance(.1)):
            put(entry, 'QualityCheck', self.rng.choice(['True', 'False', 'FALSE']))
        else:
            put(entry.find('Times'), 'ExpiryTime', self.clock())
            put(entry.find('Times'), 'Expires', self.rng.choice(['True', 'False']))
        if self.chance(.9):
            put(entry.find('Times'), 'LastModificationTime', self.clock())

    def plugin(self, node):
        custom = node.find('CustomData')
        custom = sub(node, 'CustomData') if custom is None else custom
        key = self.rng.choice(['k', 'KnownBad', 'other'])
        for item in custom.xpath('./Item[Key=$key]', key=key):
            custom.remove(item)
        item = sub(custom, 'Item')
        sub(item, 'Key', key)
        sub(item, 'Value', self.rng.choice(['true', 'False', 'v', None]))
        if self.chance(.4):
            sub(item, 'LastModificationTime', self.clock())

    def icon(self, node):
        container = self.meta().find('CustomIcons')
        container = sub(self.meta(), 'CustomIcons') if container is None else container
        name = self.rng.choice('pqr')
        text = base64.b64encode(uuid.uuid5(self.names, name).bytes).decode()
        if not container.xpath('./Icon[UUID=$text]', text=text):
            icon = sub(container, 'Icon')
            sub(icon, 'UUID', text)
            sub(icon, 'Data', base64.b64encode(name.encode()).decode())
            if not self.legacy and self.chance(.4):
                sub(icon, 'Name', name)
                sub(icon, 'LastModificationTime', self.clock())
        put(node, 'CustomIconUUID', self.rng.choice([text, text, ZERO, None]))

    def move(self, tag):
        nodes = [node for node in (self.entries() if tag == 'Entry' else self.groups())
                 if node.getparent().tag == 'Group']
        if not nodes:
            return
        node = self.rng.choice(nodes)
        inside = set(node.iter('Group'))
        places = [group for group in self.groups() if group not in inside]
        previous = node.getparent().findtext('UUID')
        self.rng.choice(places).append(node)
        if self.chance(.9):
            put(node.find('Times'), 'LocationChanged', self.clock())
        if self.chance(.1 if self.legacy else .6):
            put(node, 'PreviousParentGroup', self.rng.choice([previous, previous, ZERO]))

    def tombstone(self, identity):
        container = self.root.find('Root/DeletedObjects')
        container = sub(self.root.find('Root'), 'DeletedObjects') if container is None else container
        for old in container.xpath('./DeletedObject[UUID=$identity]', identity=identity):
            if self.chance(.95):
                container.remove(old)
        node = sub(container, 'DeletedObject')
        sub(node, 'UUID', identity)
        sub(node, 'DeletionTime', self.clock())

    def delete(self):
        nodes = [node for node in self.entries() + self.groups() if node.getparent().tag == 'Group']
        if not nodes:
            return
        node = self.rng.choice(nodes)
        for record in node.xpath('descendant-or-self::*[self::Entry or self::Group][not(parent::History)]'):
            if self.chance(.95):
                self.tombstone(record.findtext('UUID'))
        if self.chance(.85):
            node.getparent().remove(node)

    def recycle(self):
        bins = self.groups()
        text = self.meta().findtext('RecycleBinUUID')
        if text in (None, '', ZERO) or not any(group.findtext('UUID') == text for group in bins):
            put(self.meta(), 'RecycleBinUUID', self.rng.choice(bins).findtext('UUID'))
            put(self.meta(), 'RecycleBinChanged', self.clock())
            return
        target = next(group for group in bins if group.findtext('UUID') == text)
        entries = self.entries()
        if entries:
            entry = self.rng.choice(entries)
            target.append(entry)
            put(entry.find('Times'), 'LocationChanged', self.clock())

    def group(self):
        group = self.rng.choice(self.groups())
        action = self.rng.randrange(9)
        if action < 3:
            put(group, self.rng.choice(['Name', 'Notes']), self.word())
        elif action == 3:
            put(group, 'IconID', self.rng.choice(['0', '5', '48', '69', '']))
        elif action == 4:
            self.icon(group)
        elif action == 5 and not self.legacy:
            put(group, 'Tags', self.rng.choice(TAGS))
        elif action == 6:
            put(group, self.rng.choice(['EnableAutoType', 'EnableSearching']), self.rng.choice(['null', 'true', 'False']))
        elif action == 7 and not self.legacy:
            self.plugin(group)
        else:
            put(group.find('Times'), 'ExpiryTime', self.clock())
        if self.chance(.8):
            put(group.find('Times'), 'LastModificationTime', self.clock())

    def settings(self):
        action = self.rng.randrange(8)
        if action < 2:
            put(self.meta(), 'HistoryMaxItems', self.rng.choice(['0', '1', '2', '-1', ' 3 ', '10']))
        elif action == 2:
            put(self.meta(), 'HistoryMaxSize', self.rng.choice(['0', '40', '120', '300', '-1']))
        elif action == 3:
            put(self.meta(), self.rng.choice(['DatabaseName', 'Generator', 'Color']), self.word())
        else:
            self.dictionary()

    def dictionary(self):
        container = self.meta().find('CustomData')
        container = sub(self.meta(), 'CustomData') if container is None else container
        if self.chance(.1):
            container.clear()
            return
        key = self.rng.choice(['_LAST_MODIFIED', '_LAST_MODIFIED', 'KPXC_RANDOM_SLUG', 'one', 'two', 'three'])
        moment = self.moment()
        value = self.word()
        if key == '_LAST_MODIFIED':
            value = self.rng.choice([self.clock(moment), moment.strftime('%Y-%m-%dT%H:%M:%SZ'),
                                     moment.strftime('%a %b %d %H:%M:%S %Y GMT'),
                                     moment.strftime('%a, %d %b %Y %H:%M:%S +0100'),
                                     moment.strftime('%a %b %d %H:%M:%S %Y'), 'nonsense'])
        for item in container.xpath('./Item[Key=$key]', key=key):
            container.remove(item)
        item = sub(container, 'Item')
        sub(item, 'Key', key)
        sub(item, 'Value', value)
        if self.chance(.2 if key.startswith(('_', 'K')) else .1 if self.legacy else .5):
            sub(item, 'LastModificationTime', self.clock())

    def archive(self):
        """Preserved versions, as an earlier merge leaves them."""
        if not self.legacy:
            try:
                versions.ensure(self.vault, versions.collect([self.vault], capture=True))
            except Exception:
                pass

    def damage(self):
        """A state that no program writes, or that this format cannot have."""
        rng = self.rng
        nodes = [node for node in self.root.find('Root').iter() if node.getparent() is not None and node.tag != 'Group'
                 and node.getparent().tag != 'Root']
        records = self.entries() + self.groups()
        record = rng.choice(records)
        action = rng.randrange(19)
        if action == 0:
            node = rng.choice(nodes)
            node.getparent().remove(node)
        elif action == 1:
            rng.choice(nodes).text = rng.choice([None, 'x', '1', 'True'])
        elif action == 2:
            node = rng.choice(nodes)
            node.addnext(copy.deepcopy(node))
        elif action == 3:
            other = rng.choice(records)
            put(record, 'UUID', other.findtext('UUID'))
        elif action == 4:
            clocks = self.root.xpath('./Root//Times/*')
            rng.choice(clocks).text = rng.choice([None, '', 'x', '2024-01-02', '2024-01-02T03:04:05.5Z',
                                                  '2024-01-02T03:04:05', 'AAAAAAAAAAA=', '//////////8='])
        elif action == 5:
            for clock in self.root.xpath('.//LocationChanged'):
                if self.chance(.5):
                    clock.getparent().remove(clock)
        elif action == 6:
            values = self.root.xpath('.//Binary/Value')
            if values:
                rng.choice(values).set('Ref', rng.choice(['0', '7', '', '+1', '01', 'x']))
        elif action == 7:
            put(self.meta(), 'RecycleBinUUID', rng.choice([None, 'x', 'AAAA', ZERO]))
        elif action == 8:
            rng.choice(nodes).append(etree.Comment(' note '))
        elif action == 9:
            etree.SubElement(rng.choice(records + [self.meta()]), 'Future', kind='x').text = 'y'
        elif action == 10:
            rng.choice(nodes).set('kind', 'x')
        elif action == 11:
            node = rng.choice(nodes)
            node.tail = rng.choice([' ', '\n', 'text'])
        elif action == 12:
            put(record, 'IconID', rng.choice(['x', '00', '-1', '\u0661']))
        elif action == 13:
            custom = self.meta().find('CustomData')
            if custom is not None and len(custom):
                custom.append(copy.deepcopy(custom[0]))
        elif action == 14:
            put(self.meta(), rng.choice(['HistoryMaxItems', 'HistoryMaxSize']), rng.choice([None, 'x', '1_0', '+1', '9' * 30]))
        elif action == 15:
            container = self.root.find('Root/DeletedObjects')
            if container is not None:
                sub(sub(container, 'DeletedObject'), rng.choice(['UUID', 'DeletionTime']), self.clock())
        elif action == 16:
            put(record, 'PreviousParentGroup', rng.choice([None, 'x', ZERO]))
        elif action == 17:
            container = self.root.find('Root/DeletedObjects')
            if container is not None:
                container.getparent().remove(container)
        else:
            put(self.meta(), rng.choice(['MemoryProtection', 'HeaderHash', 'SettingsChanged']), 'x')

    def change(self, count):
        actions = [self.edit] * 9 + [self.add_entry] * 2 + [self.add_group] * 2 + [self.group] * 3 + [
            functools.partial(self.move, 'Entry')] * 4 + [functools.partial(self.move, 'Group')] * 2 + [
            self.delete] * 3 + [self.recycle, self.settings, self.settings]
        for _ in range(count):
            self.rng.choice(actions)()

    def data(self):
        if not self.legacy:
            self.vault.kdbx.header.value.minor_version = self.rng.choice([0, 1])
            buffer = io.BytesIO()
            self.vault.save(buffer)
            return buffer.getvalue()
        # Keep the header: the XML has its hash.
        return KDBX.build(self.vault.kdbx, password=PASSWORD, keyfile=None, transformed_key=None, decrypt=True)


def templates():
    vault = PyKeePass(BLANK_DATABASE_LOCATION, BLANK_DATABASE_PASSWORD)
    parameters = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    parameters['I'].value, parameters['M'].value, parameters['P'].value = 1, 65536, 1
    vault.password = PASSWORD
    buffer = io.BytesIO()
    vault.save(buffer)
    fixture = Path(merge.__file__).resolve().parents[2] / 'tests/fixtures/empty-3.1.kdbx'
    return {4: buffer.getvalue(), 3: fixture.read_bytes()}


def translated(branch, template):
    """The same records in the other format."""
    other = Branch(template, branch.rng, branch.names)
    root = copy.deepcopy(branch.root.find('Root'))
    pool = versions.binary_pool(branch.vault)
    numbers = {}
    for value in root.xpath('.//Binary/Value'):
        number = int(value.get('Ref'))
        if number not in numbers:
            numbers[number] = versions.append_binary(other.vault, pool[number])
        value.set('Ref', str(numbers[number]))
    for clock in root.iter('LastModificationTime', 'CreationTime', 'LastAccessTime', 'ExpiryTime', 'LocationChanged', 'DeletionTime'):
        clock.text = other.clock(datetime.fromisoformat(versions._time(clock.text, branch.vault.version)))
    other.root.replace(other.root.find('Root'), root)
    return other


def build(number, seed, formats, damage):
    rng = random.Random(f'{seed}/{number}')
    names = uuid.UUID(int=rng.getrandbits(128))
    kind = rng.choices(['4', '3', '4-3', '3-4'], [6, 2, 1, 1])[0]
    first = Branch(formats[int(kind[0])], rng, names)
    for _ in range(rng.randrange(1, 4)):
        first.add_group()
    for _ in range(rng.randrange(1, 5)):
        first.add_entry()
    first.change(rng.randrange(4))
    base = first.data()
    # Many admissions need vaults that differ in few places.
    calm = rng.random() < .35
    branches = []
    for place in range(3):
        branch = Branch(base, rng, names)
        if place == 1 and len(kind) > 1:
            branch = translated(branch, formats[int(kind[-1])])
        branch.change(rng.randrange(3) if calm else rng.randrange(8))
        if rng.random() < .1:
            branch.archive()
        # One kind of damage removes the whole root: nothing is left to damage after it.
        while branch.root.find('Root') is not None and rng.random() < damage:
            branch.damage()
        branches.append(branch.data())
    return kind, branches


def answer(operation, value=lambda result: result):
    try:
        return value(operation())
    except Exception as error:
        public = isinstance(error, (merge.MergeError, persistence.SaveError, versions.PreservationError))
        counted = isinstance(error, (selection.SelectionError, admission.AdmissionError, group_selection.GroupSelectionError))
        return {'error': str(error) if public else None, 'diagnostics': error.diagnostics if counted else None}


def passed(operation):
    return answer(operation, lambda _: 'ok')


def contents(vault):
    binaries = []
    if vault.version[0] >= 4:
        binaries = [[bool(item.data[0] & 1), hashlib.sha256(item.data[1:]).hexdigest()]
                    for item in vault.payload.inner_header.binary]
    return {'xml': etree.tostring(vault.tree).decode('ascii'), 'binaries': binaries, 'version': list(vault.version)}


def checks(candidate, originals, cached):
    trusted = {}
    if cached:
        try:
            trusted = {id(originals[0]): versions.archives(originals[0])}
        except Exception:
            pass
    admissions = [answer(lambda: admission.verify(candidate, originals, trusted_archives=trusted, group_verification=verifier),
                         lambda result: [result[0]['retained_capsules'], len(result[1])])
                  for verifier in admission.GROUP_VERIFIERS]
    return {
        'history': passed(lambda: merge.verify_history(candidate, *originals, allow_deletions=False)),
        'history with deletions': passed(lambda: merge.verify_history(candidate, *originals)),
        'recycle bins': passed(lambda: versions.verify_recycle_bins(candidate, originals)),
        'selection': passed(lambda: selection.verify(candidate, originals)),
        'merged selection': passed(lambda: selection.verify(candidate, originals, merged=True)),
        'groups': passed(lambda: group_selection.verify(candidate, originals)),
        'admissions': admissions,
        'capsules': [passed(lambda: versions.verify(candidate, versions.collect(originals, capture=capture)))
                     for capture in (False, True)],
        # A damaged identifier refuses every operation before this.
        'counts': answer(lambda: merge._counts(candidate), lambda counts: counts),
    }


def valid(vault):
    try:
        native_merge.validate(vault)
    except (TypeError, ValueError, IndexError):
        return False
    return True


def expected(images, stage):
    """Every result of one case. All stages get every check in turn: together they take too long."""
    vaults = [persistence.open_encrypted(image, PASSWORD) for image in images]
    stage, cached = stage % 5, stage >= 5
    target, source, third = vaults
    merged = persistence.open_encrypted(images[0], PASSWORD)
    result = {
        'valid': [valid(vault) for vault in vaults],
        'ambiguity': [passed(lambda: merge._check_ambiguity(target, source)),
                      passed(lambda: merge._check_ambiguity(target, source, third, preserve=True))],
        'engine': answer(lambda: native_merge.merge(merged, source)),
    }
    if stage == 0:
        result['unmerged'] = checks(source, [target, third], cached)
    if stage == 1:
        result['same'] = checks(target, [target], cached)
    if isinstance(result['engine'], dict):
        return result, None
    result['merged'] = contents(merged)
    if stage == 4:
        result['checks'] = checks(merged, [target, source], cached)
    second = persistence.open_encrypted(images[0], PASSWORD)
    native_merge.merge(second, source)
    result['again'] = answer(lambda: native_merge.merge(second, source), lambda changed: [changed, contents(second)])
    result['deletions'] = answer(lambda: merge.synchronize_deletions(merged, *vaults))
    if isinstance(result['deletions'], dict):
        return result, None
    result['synchronized'] = contents(merged)
    if stage == 2:
        result['synchronized checks'] = checks(merged, [target, source], cached)
    result['preserved'] = answer(lambda: versions.ensure(merged, versions.collect(vaults, capture=True)))
    if stage == 3:
        result['preserved checks'] = checks(merged, [target, source], cached)
    saved = None
    try:
        saved = persistence.serialize_encrypted(merged)
        result['saved'] = 'ok'
    except Exception as error:
        result['saved'] = {'error': str(error) if isinstance(error, persistence.SaveError) else None}
    return result, saved


LEGACY_BINARY = re.compile(r'(<Binary ID="\d+" Compressed="True">)([^<]*)(</Binary>)')


def without_now(xml):
    """Each implementation writes its own time into a new archive record."""
    now = (datetime.now(timezone.utc) - datetime(1, 1, 1, tzinfo=timezone.utc)).total_seconds()

    def mask(match):
        moment = int.from_bytes(base64.b64decode(match[1]), 'little')
        return '>now<' if abs(now - moment) < 3600 else match[0]
    return re.sub('>([A-Za-z0-9+/]{11}=)<', mask, xml)


def normal(result):
    """Compressed attachments can have different bytes for the same data."""
    def unpack(match):
        return match[1] + hashlib.sha256(gzip.decompress(base64.b64decode(match[2]))).hexdigest() + match[3]
    for value in (result.get('merged'), result.get('synchronized'), *(result['again'][1:] if isinstance(result.get('again'), list) else [])):
        if value:
            value['xml'] = LEGACY_BINARY.sub(unpack, value['xml'])
    # The engine never shows why it failed.
    for key in ('engine', 'again'):
        if isinstance(result.get(key), dict):
            result[key] = 'failed'
    return result


def differences(left, right, place=''):
    if isinstance(left, dict) and isinstance(right, dict):
        for key in sorted(left.keys() | right.keys()):
            yield from differences(left.get(key), right.get(key), f'{place}/{key}')
    elif isinstance(left, list) and isinstance(right, list) and len(left) == len(right):
        for number, pair in enumerate(zip(left, right)):
            yield from differences(*pair, f'{place}/{number}')
    elif left != right:
        if isinstance(left, str) and isinstance(right, str):
            at = next((i for i, pair in enumerate(zip(left, right)) if pair[0] != pair[1]), min(len(left), len(right)))
            left, right = left[max(0, at - 90):at + 130], right[max(0, at - 90):at + 130]
        yield f'{place}\n    Python {left!r}\n    Rust   {right!r}'


def outcomes(result, place='', found=None):
    """Which answers occurred, to show that the cases reach the refusals."""
    found = collections.Counter() if found is None else found
    for key, value in result.items():
        if isinstance(value, dict) and 'error' in value:
            found[f'{key}: {value["error"]} {sorted(value.get("diagnostics") or {})}'] += 1
        elif value in ('ok', 'failed', True, False):
            found[f'{key}: {value}'] += 1
        elif isinstance(value, dict) and 'xml' not in value and key != 'counts':
            outcomes(value, key, found)
        elif isinstance(value, list) and key in ('admissions', 'ambiguity', 'capsules'):
            for number, item in enumerate(value):
                outcomes({f'{key} {number}': 'ok' if isinstance(item, list) else item}, key, found)
    return found


def shard(tool, numbers, seed, damage):
    formats = templates()
    found, failures = collections.Counter(), []
    with tempfile.TemporaryDirectory() as scratch, subprocess.Popen(
            [tool], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        files = [str(Path(scratch) / f'{place}.kdbx') for place in range(3)]
        output = Path(scratch) / 'output.kdbx'
        for number in numbers:
            kind, images = build(number, seed, formats, damage)
            for file, image in zip(files, images):
                Path(file).write_bytes(image)
            process.stdin.write(json.dumps({'files': files, 'password': PASSWORD, 'output': str(output), 'stage': number % 10}) + '\n')
            process.stdin.flush()
            line = process.stdout.readline()
            left, saved = expected(images, number % 10)
            left = normal(json.loads(json.dumps(left)))
            if not line:
                failures.append(f'case {number}: the program ended')
                break
            right = normal(json.loads(line))
            found[f'formats {kind}'] += 1
            found.update(outcomes(left))
            for name in left.keys() & right.keys():
                if isinstance(left[name], dict) and 'error' in (left[name].get('counts') or {}):
                    del left[name]['counts'], right[name]['counts']
            problems = list(differences(left, right))
            if saved is not None and right.get('saved') == 'ok':
                read = [contents(persistence.open_encrypted(image, PASSWORD)) for image in (saved, output.read_bytes())]
                for value in read:
                    # Each save writes the hash of its own header.
                    value['xml'] = without_now(re.sub('<HeaderHash>[^<]*<', '<HeaderHash><', LEGACY_BINARY.sub(r'\1', value['xml'])))
                problems += differences(*read, 'reopened')
            failures += [f'case {number} ({kind}): {problem}' for problem in problems]
        process.stdin.close()
    return found, failures


def date_texts(rng, count):
    """Times in every form that a reader accepts, and texts that are almost a time."""
    texts = []
    for _ in range(count):
        moment = datetime(rng.choice([1, 1900, 1969, 2000, 2024, 9999]), rng.randrange(1, 13), rng.randrange(1, 29),
                          rng.randrange(24), rng.randrange(60), rng.randrange(60), rng.choice([0, 0, 5, 120000, 999999]))
        zone = rng.choice(['', 'Z', '+00:00', '-00:00', '+0100', '-05:30', '+23:59', '+01', '+01:02:03', '+01:02:03.5', '+24:00', 'z'])
        day = rng.choice([moment.strftime('%Y-%m-%d').zfill(10), moment.strftime('%Y%m%d').zfill(8),
                          '%04d-W%02d-%d' % moment.isocalendar(), '%04dW%02d%d' % moment.isocalendar(), '%04d-W%02d' % moment.isocalendar()[:2]])
        clock = rng.choice(['%H:%M:%S', '%H%M%S', '%H:%M', '%H', '%H:%M:%S.%f', '%H:%M:%S,%f', '%H%M%S.%f'])
        text = day + rng.choice(['T', 'T', 'T', ' ', 't', '']) + moment.strftime(clock)[:rng.choice([99, 99, 99, 12, 10])] + zone
        if rng.random() < .3:
            text = rng.choice([moment.strftime('%a, %d %b %Y %H:%M:%S '), moment.strftime('%a %b %d %H:%M:%S %Y '), moment.strftime('%d-%b-%y %H:%M '),
                               moment.strftime('%A, %d-%b-%y %H.%M.%S '), moment.strftime('%d %B %Y %H:%M:%S')]) + rng.choice(
                                   ['GMT', 'EST', 'pdt', '+0100', '-0000', '+0000', '-2359', '2400', 'x', '', '-', '+1_0'])
        if rng.random() < .2:
            text = base64.b64encode(rng.choice([rng.randbytes(8), rng.randrange(1 << 38).to_bytes(8, 'little'), rng.randbytes(7)])).decode()
        if rng.random() < .1:
            text = rng.choice(['', ' ', '-', '+']) + rng.choice(['0', '00', '7', '1_0', '1__0', '_1', '12', '9' * 25, '1\u0661', '\u0967_\U0001d7ff', '\u00b2']) + rng.choice(['', ' ', '\n'])
        if rng.random() < .3 and text:
            at = rng.randrange(len(text))
            text = text[:at] + rng.choice(['', '0', ':', '-', ' ', 'W', '9', '+', '.', ',', '=', text[at] * 2]) + text[at + rng.randrange(2):]
        texts.append(text)
    return texts


def date_answers(text):
    def read(operation):
        try:
            return operation()
        except Exception:
            return None

    def mail():
        date = parsedate_to_datetime(text)
        return int(date.astimezone(timezone.utc).timestamp()) if date.tzinfo else None

    return [read(lambda: versions._time(text, (3, 1))), read(lambda: versions._time(text, (4, 0))), read(mail),
            read(lambda: str(int(text)))]


def check_texts(tool, seed, count=60000):
    texts = date_texts(random.Random(seed), count)
    result = subprocess.run([tool], input=json.dumps({'texts': texts}) + '\n', capture_output=True, text=True, check=True)
    found, failures = json.loads(result.stdout), []
    accepted = [0] * 4
    for text, right in zip(texts, found, strict=True):
        left = date_answers(text)
        accepted = [count + (value is not None) for count, value in zip(accepted, left)]
        if left != right:
            failures.append(f'text {text!r}\n    Python {left!r}\n    Rust   {right!r}')
    print(f'{len(texts)} texts: {accepted} read as an ISO time, a KDBX 4 time, a mail date and a number')
    return failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cases', type=int, default=800)
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--damage', type=float, default=.06, help='the chance of a damaged record in each vault')
    parser.add_argument('--only', type=int)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--outcomes', action='store_true')
    parser.add_argument('--tool', help='a built example, to skip the build')
    options = parser.parse_args()
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    if options.tool is None:
        subprocess.run([cargo, 'build', '-q', '-j', '4', '-p', 'akdbx', '--example', 'merges'], cwd=ROOT, check=True)
    tool = options.tool or str(ROOT / 'target/debug/examples/merges')
    numbers = range(options.cases) if options.only is None else [options.only]
    found, failures = collections.Counter(), []
    with concurrent.futures.ProcessPoolExecutor(options.jobs) as pool:
        if options.only is None:
            failures += pool.submit(check_texts, tool, options.seed).result()
        for part in [pool.submit(shard, tool, numbers[start::options.jobs], options.seed, options.damage) for start in range(options.jobs)]:
            seen, problems = part.result()
            found += seen
            failures += problems
    if options.outcomes:
        for name, count in sorted(found.items()):
            print(f'{count:6} {name}')
    for failure in failures[:25]:
        print(failure)
    print(f'{len(numbers)} cases, {len(failures)} differences')
    return bool(failures)


if __name__ == '__main__':
    sys.exit(main())

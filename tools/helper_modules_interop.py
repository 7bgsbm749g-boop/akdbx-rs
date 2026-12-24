"""Give the LevelDB, profile reset, sink, signing and private import modules of the Python package and of the
crate the same generated work, and compare every answer, request and changed file.

    PYTHONPATH=/path/to/akdbx/src python tools/helper_modules_interop.py [--part NAME] [--seed 1] [--seconds 40]

Everything is synthetic, local and in a temporary folder.
"""
import argparse
import base64
import collections
import contextlib
import grp
import hashlib
import hmac
import io
import json
import os
import pwd
import random
import re
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from unittest import mock

from akdbx import amo_https, browser_import, client_trust, extension_host, firefox_signing, leveldb_raw, profile_reset
from akdbx import secrets_capture, sink_helper

ROOT = Path(__file__).resolve().parent.parent
SEEN = collections.Counter()


def b64(data):
    return base64.b64encode(data).decode()


class Port:
    def __init__(self):
        self.process = subprocess.Popen([ROOT / 'target/debug/examples/helper_modules'], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True)

    def __call__(self, work, **call):
        self.process.stdin.write(json.dumps({'do': work, **call}) + '\n')
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        assert line, f'the program ended at {work}: {str(call)[:2000]}'
        return json.loads(line)


def same(name, expected, found, context=''):
    if expected != found:
        sys.exit(f'{name} differs\nexpected {str(expected)[:3000]}\nfound    {str(found)[:3000]}\n{str(context)[:3000]}')
    SEEN[name] += 1


def mutate(chance, data, most=3):
    data = bytearray(data)
    for _ in range(chance.randint(1, most)):
        where = chance.randrange(len(data) + 1)
        pick = chance.random()
        if pick < .5 and where < len(data):
            data[where] = chance.choice([0, 1, 0x7f, 0x80, 0xff, chance.randrange(256)])
        elif pick < .65:
            data[where:where] = chance.randbytes(chance.randint(1, 4))
        elif pick < .8:
            del data[where:where + chance.randint(1, 4)]
        else:
            del data[where:]
    return bytes(data)


# ---- LevelDB -----------------------------------------------------------

put = leveldb_raw._put_varint


def random_snappy(chance, size):
    """Random elements and what they stand for."""
    out, plain = b'', bytearray()
    while len(plain) < size:
        kind = chance.randrange(4) if plain else 0
        if kind == 0:
            chunk = chance.randbytes(chance.choice([1, 5, 60, 61, 256, 257, 300]))
            length = len(chunk) - 1
            head = bytes([length << 2]) if length < 60 else (bytes([60 << 2, length]) if length < 256
                                                           else bytes([61 << 2]) + struct.pack('<H', length))
            out += head + chunk
            plain += chunk
            continue
        offset = chance.randint(1, min(len(plain), 2047 if kind == 1 else 65535))
        if kind == 1:
            length = chance.randint(4, 11)
            out += bytes([1 | (length - 4) << 2 | offset >> 8 << 5, offset & 255])
        else:
            length = chance.randint(1, 64)
            out += bytes([kind | (length - 1) << 2]) + struct.pack('<H' if kind == 2 else '<I', offset)
        for _ in range(length):
            plain.append(plain[-offset])
    return put(len(plain)) + out, bytes(plain)


def literal_snappy(data):
    out = put(len(data))
    for start in range(0, len(data), 60):
        out += bytes([len(data[start:start + 60]) - 1 << 2]) + data[start:start + 60]
    return out


def block(entries):
    out, last = b'', b''
    for key, value in entries:
        shared = len(os.path.commonprefix([last, key]))
        out += put(shared) + put(len(key) - shared) + put(len(value)) + key[shared:] + value
        last = key
    return out + struct.pack('<II', 0, 1)


def table(chance, records):
    internal = sorted(((key + struct.pack('<Q', seq << 8 | kind), value) for key, seq, kind, value in records),
                      key=lambda item: (item[0][:-8], -int.from_bytes(item[0][-8:], 'little')))
    out, index = b'', []

    def add(raw):
        nonlocal out
        packed = chance.random() < .5
        payload = literal_snappy(raw) if packed else raw
        handle = put(len(out)) + put(len(payload))
        out += payload + bytes([packed]) + bytes(4)
        return handle
    while internal:
        part, internal = internal[:7], internal[7:]
        index.append((part[-1][0], add(block(part))))
    footer = (add(block([])) + add(block(index))).ljust(40, b'\0') + struct.pack('<Q', leveldb_raw.TABLE_MAGIC)
    return out + footer


def random_records(chance):
    keys = [chance.randbytes(chance.choice([0, 1, 8, 30])) for _ in range(6)] + [b'shared-' + bytes([n]) for n in range(65, 70)]
    return [(chance.choice(keys), n, chance.choice([0, 1, 1, 1]), chance.randbytes(chance.choice([0, 3, 200, 9000, 40000]) if chance.random() < .2 else 9))
            for n in range(1, chance.randint(2, 30))]


def log(records, seq=1):
    batches = []
    for start in range(0, len(records), 5):
        part = records[start:start + 5]
        body = b''.join(bytes([kind]) + put(len(key)) + key + (put(len(value)) + value if kind else b'')
                        for key, _, kind, value in part)
        batches.append(struct.pack('<QI', seq + start, len(part)) + body)
    return leveldb_raw._log_file(batches)


def manifest(chance, tables, number, last):
    name = leveldb_raw.BYTEWISE.encode()
    edit = put(1) + put(len(name)) + name + put(2) + put(number) + put(3) + put(number + 1) + put(4) + put(last)
    if chance.random() < .3:
        edit += put(9) + put(chance.randint(0, 9)) + put(5) + put(1) + put(3) + b'abc'
    edits = [edit]
    for table_number in tables:
        edits.append(put(7) + put(0) + put(table_number) + put(100) + put(1) + b'a' + put(1) + b'z')
        if chance.random() < .2:
            edits.append(put(6) + put(0) + put(table_number))
    return leveldb_raw._log_file(edits)


def error_text(error):
    return 'table cut short' if isinstance(error, IndexError) else str(error)


def compare_records(port, path):
    found, error = [], None
    try:
        for record in leveldb_raw.iter_file(path):
            found.append([b64(record.user_key), b64(record.value), str(record.seq), record.live])
    except (leveldb_raw.LevelDBError, IndexError) as problem:
        error = error_text(problem)
    same('records of a file' + (' with damage' if error else ''), {'records': found, 'error': error},
         port('records', path=str(path)), path)


def compare_store(port, folder):
    try:
        read = leveldb_raw.read_manifest(folder)
        expected = [read.comparator, str(read.log_number), str(read.prev_log_number), str(read.next_file),
                    str(read.last_sequence), [str(number) for number in sorted(read.files)]]
    except leveldb_raw.LevelDBError as error:
        expected = {'error': str(error)}
    except ValueError:
        # A NUL in the name of the MANIFEST: the crate says that it is not readable.
        SEEN['stores: only the crate refuses in order'] += 1
        return
    try:
        items = [[b64(key), b64(value)] for key, value in leveldb_raw.live_items(folder).items()]
    except (leveldb_raw.LevelDBError, IndexError) as error:
        items = {'error': error_text(error)}
    same('stores' + (' with damage' if 'error' in (*expected, *items) else ''), {'manifest': expected, 'items': items},
         port('store', path=str(folder)), folder)


def leveldb(port, chance, scratch, number):
    records = random_records(chance)
    files = {'000005.ldb': table(chance, records), '000006.log': log(random_records(chance), 100),
             '000002.log': log(random_records(chance), 200), 'CURRENT': b'MANIFEST-000007\n'}
    files['MANIFEST-000007'] = manifest(chance, [5], 6, 300)
    for name, data in list(files.items()):
        if chance.random() < .3:
            files[name] = mutate(chance, data)
    for name, data in files.items():
        (scratch / name).write_bytes(data)
    for name in ('000005.ldb', '000006.log', '000002.log'):
        compare_records(port, scratch / name)
        (scratch / ('damaged-' + name)).write_bytes(mutate(chance, files[name]))
        compare_records(port, scratch / ('damaged-' + name))
        (scratch / ('damaged-' + name)).unlink()
    compare_store(port, scratch)

    items = {chance.randbytes(chance.randint(0, 9)): chance.randbytes(chance.choice([0, 5, 100, 33000, 70000]))
             for _ in range(chance.randint(0, 12))}
    left, right = scratch / 'left' / 'store', scratch / 'right' / 'store'
    batch, comparator = chance.choice([1, 100, 40000, 1 << 20]), chance.choice(['idb_cmp1', leveldb_raw.BYTEWISE])
    count = leveldb_raw.write_fresh(left, items, comparator=comparator, batch_bytes=batch)
    listed = [[b64(key), b64(value)] for key, value in items.items()]
    same('new stores', count, port('write-store', path=str(right), items=listed, comparator=comparator, batch=batch))
    same('files of new stores', tree(left), tree(right))

    packed, plain = random_snappy(chance, chance.randint(0, 3000))
    assert leveldb_raw.snappy_decompress(packed) == plain
    for data in (packed, mutate(chance, packed), mutate(chance, packed)):
        try:
            expected = b64(leveldb_raw.snappy_decompress(data))
        except leveldb_raw.LevelDBError as error:
            expected = {'error': str(error)}
        same('Snappy blocks', expected, port('snappy', data=b64(data)), data)
    plain = chance.choice([plain, b'', plain[:14], plain[:15], plain[:300]])
    packed = profile_reset.mozlz4_compress(plain)
    for data in (packed, mutate(chance, packed)):
        try:
            plain = profile_reset.mozlz4_decompress(data)
            expected = [b64(plain), b64(profile_reset.mozlz4_compress(plain))]
        except (ValueError, IndexError, struct.error):
            expected = None
        same('LZ4 files', expected, port('lz4', data=b64(data)), data)


# ---- Profile reset -----------------------------------------------------

SITES = ['npmjs.com', 'example.co.uk', 'bücher.example', 'xn--bcher-kva.example', 'NPMJS.com.', 'https://npmjs.com/', '', 'a b', 'com',
         '*.npmjs.com', '.npmjs.com', '1.2.3.4', 'localhost', 'a..b', 'x' * 64 + '.com']
ORIGINS = ['https://www.npmjs.com', 'https://npmjs.com', 'https://notnpmjs.com', 'https://npmjs.com.evil.org', 'https://example.org',
           'https://github.com', 'https://%2enpmjs.com', 'https://geo.captcha-delivery.com', 'https://challenges.cloudflare.com']
WORDS = [*ORIGINS, 'npmjs.com', 'datadome', '_datadome=1', 'cf_clearance', 'NPMJS.COM', 'plain', 'x/npmjs.com?', 'npmjs%2Ecom', '__cf_bm',
         'https%3A%2F%2Fnpmjs.com', 'moc.sjmpn', '7', '8', 'é \u2028', 'ſ', 'KnpmJſ.com']


def tree(folder):
    """Everything below the folder. A database counts by its content."""
    found = {}
    for path in sorted(folder.rglob('*')):
        name, info = path.relative_to(folder).as_posix(), path.lstat()
        if path.is_symlink():
            found[name] = ('link', os.readlink(path))
        elif path.is_dir():
            found[name] = ('folder', info.st_mode & 0o777)
        else:
            data = path.read_bytes()
            if data.startswith(b'SQLite format 3\0'):
                with contextlib.closing(sqlite3.connect(path)) as database:
                    try:
                        data = '\n'.join(database.iterdump())
                    except sqlite3.Error as error:
                        data = str(error)
            found[name] = ('file', info.st_mode & 0o777, data)
    return found


class Profile:
    """A profile folder with every kind of store and random content."""

    def __init__(self, chance, base):
        self.chance, self.base = chance, base

    def word(self):
        return self.chance.choice(WORDS)

    def words(self):
        return ' '.join(self.word() for _ in range(self.chance.randint(1, 3)))

    def maybe(self, likely=.6):
        return self.chance.random() < likely

    def file(self, name, data):
        path = self.base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path

    def raw(self):
        return self.chance.randbytes(5) + self.words().encode(self.chance.choice(['utf-8', 'utf-16-le'])) + self.chance.randbytes(5)

    def sqlite(self, name, schema, rows):
        path = self.base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(sqlite3.connect(path)) as database:
            database.executescript(schema)
            for table_name, row in rows:
                database.execute(f'INSERT INTO {table_name} VALUES ({",".join("?" * len(row))})', row)
            database.commit()

    def store(self, name, items, comparator=leveldb_raw.BYTEWISE):
        path = self.base / name
        leveldb_raw.write_fresh(path, items, comparator=comparator)
        if self.maybe(.3):
            (path / 'LOG').write_text(self.words())
        if self.maybe(.2):
            (path / '000010.log').write_bytes(log([(self.raw(), 1, self.chance.choice([0, 1]), self.raw())], 90))
        if self.maybe(.15):
            (path / 'nested').mkdir()
            (path / 'nested' / 'file').write_bytes(self.raw())
            (path / 'nested' / 'link').symlink_to('file')
        if self.maybe(.05):
            name = self.chance.choice([entry.name for entry in path.iterdir() if entry.is_file()])
            (path / name).write_bytes(mutate(self.chance, (path / name).read_bytes()))

    def json(self, depth=0):
        pick = self.chance.random()
        if depth > 3 or pick < .35:
            return self.chance.choice([self.word(), self.words(), 1, 2.50, -0.0, 1e300, 10 ** 30, True, None, '\ud800'])
        if pick < .7:
            return {self.chance.choice([self.word(), f'k{n}', 'host', 'name']): self.json(depth + 1) for n in range(self.chance.randint(0, 4))}
        return [self.json(depth + 1) for _ in range(self.chance.randint(0, 4))]

    def dom(self, name):
        schema = self.chance.choice([
            'CREATE TABLE ItemTable (key TEXT UNIQUE, value BLOB NOT NULL)',
            'CREATE TABLE OriginDescriptors (id INTEGER PRIMARY KEY, origin TEXT); CREATE TABLE ItemTable (key TEXT, value BLOB)',
            'CREATE TABLE namespace (id INTEGER PRIMARY KEY, name TEXT); CREATE TABLE storage_key (id INTEGER PRIMARY KEY, storage_key TEXT); '
            'CREATE TABLE maps (row_id INTEGER, key TEXT, value BLOB)'])
        rows = []
        for table_name, columns in re.findall(r'CREATE TABLE (\w+) \((.*?)\)(?:;|$)', schema):
            width = len(columns.split(','))
            for n in range(self.chance.randint(1, 5)):
                first = n if 'INTEGER' in columns.split(',')[0] else f'{self.word()}{n}'
                rows.append((table_name, [first, *[self.chance.choice([self.words(), self.raw()]) for _ in range(width - 1)]]))
        self.sqlite(name, schema, rows)

    def table(self, name, table_name, columns='host_key TEXT, name TEXT, value BLOB'):
        width = len(columns.split(','))
        rows = [(table_name, [n if column.strip().startswith('id ') else self.chance.choice([self.words(), self.raw(), self.word(), None, 5])
                              for column in columns.split(',')]) for n in range(self.chance.randint(1, 6))]
        assert width
        extra = ''
        if self.maybe(.3):
            extra = f'; CREATE INDEX "an index" ON {table_name} (name); CREATE TABLE "odd ""name" (name TEXT PRIMARY KEY, x) WITHOUT ROWID'
            rows += [('"odd ""name"', [f'{self.word()}{n}', self.word()]) for n in range(2)]
        self.sqlite(name, f'CREATE TABLE {table_name} ({columns}){extra}', rows)

    def origin(self, joined):
        return joined(self.chance.choice(ORIGINS).removeprefix('https://').replace('%2e', ''))

    def common(self, prefix):
        for n in range(self.chance.randint(0, 5)):
            folder = self.chance.choice(['', 'Odd Folder/', 'Sessions/', 'Extensions/abc/', 'Sync Data/', 'storage/', 'Code Cache/js/'])
            name = self.chance.choice([f'note{n}', f'www.npmjs.com-{n}', '.com.google.Chrome.x1', 'gone.akdbx-new', 'Login Data', 'LOCK', 'places.sqlite', 'x.wasm'])
            with contextlib.suppress(OSError):
                self.file(prefix + folder + name, self.raw())
        if self.maybe(.1):
            (self.base / prefix / 'a link').symlink_to('/nonexistent/npmjs.com')

    def chromium(self, prefix):
        origin = lambda: self.chance.choice(ORIGINS).encode()
        self.file(prefix + 'Preferences', json.dumps({'profile': {'content_settings': {'exceptions': {'cookies': {
            f'{self.word()},*': self.json(2) for _ in range(3)}}}, 'x': self.word()}, 'recent': self.json()}))
        for name in ('Network Persistent State', 'TransportSecurity'):
            if self.maybe():
                data = json.dumps(self.json(), ensure_ascii=self.maybe()).encode('utf-8', 'surrogatepass')
                self.file(prefix + self.chance.choice(['', 'Network/']) + name, mutate(self.chance, data) if self.maybe(.1) else data)
        if self.maybe():
            self.table(prefix + 'Network/Cookies', 'cookies')
        if self.maybe():
            self.table(prefix + 'History', 'urls', 'id INTEGER PRIMARY KEY, url TEXT, name TEXT')
        for name in ('Web Data', 'Login Data', 'Shared Dictionary/db', 'Trust Tokens', 'Favicons', 'DIPS', 'Reporting and NEL'):
            if self.maybe(.3) and not (self.base / prefix / name).exists():
                self.table(prefix + name, 'entries')
        for name in ('LocalStorage', 'SessionStorage'):
            if self.maybe(.4):
                self.dom(prefix + name)
        if self.maybe():
            items = {b'VERSION': b'1'}
            for n in range(self.chance.randint(1, 6)):
                key = self.chance.choice([b'META:' + origin(), b'_' + origin() + b'\0\x01token%d' % n, b'k%d' % n])
                items[key] = self.raw()
            self.store(prefix + 'Local Storage/leveldb', items)
        if self.maybe():
            items = {}
            for n in range(4):
                items[b'namespace-%d-' % n + origin() + b'/'] = self.chance.choice([b'%d' % n, b'x', '²'.encode('latin1')])
                items[b'map-%d-' % n + self.word().encode()] = self.raw()
            self.store(prefix + 'Session Storage', items)
        for n in range(self.chance.randint(0, 2)):
            name = self.origin(lambda host: f'https_{host}_{n}.indexeddb')
            self.store(prefix + f'IndexedDB/{name}.leveldb', {b'\0' + self.raw(): self.raw()}, 'idb_cmp1')
            self.file(prefix + f'IndexedDB/{name}.blob/1/2', self.raw())
        if self.maybe(.5):
            self.store(prefix + 'shared_proto_db', {self.raw(): self.raw() for _ in range(3)})
            self.store(prefix + 'shared_proto_db/metadata', {self.raw(): self.raw()})
        if self.maybe(.5):
            buckets = [[n + 1, self.chance.choice(ORIGINS), 'name'] for n in range(3)]
            self.sqlite(prefix + 'WebStorage/QuotaManager', 'CREATE TABLE buckets (id INTEGER PRIMARY KEY, storage_key TEXT, name TEXT)',
                        [('buckets', row) for row in buckets])
            for n in range(1, 4):
                self.file(prefix + f'WebStorage/{n}/data', self.raw())
        if self.maybe(.5):
            self.store(prefix + 'File System/Origins', {b'ORIGIN:' + origin() + b'%d' % n: self.chance.choice([b'00%d' % n, b'..', b'a/b']) for n in range(3)})
            for n in range(3):
                self.file(prefix + f'File System/00{n}/t/Paths', self.raw())
        for n in range(self.chance.randint(0, 2)):
            self.file(prefix + f'Service Worker/CacheStorage/{n}{"npmjs.com" if self.maybe(.2) else ""}/index.txt', self.raw())
        if self.maybe(.4):
            self.file(prefix + 'Cache/Cache_Data/f_1', self.raw())
        if self.maybe(.1):
            old = self.base / prefix / 'Local Storage'
            old.mkdir(exist_ok=True)
            self.store(prefix + 'Local Storage/leveldb.akdbx-old', {self.raw(): self.raw()})
        self.common(prefix)

    def firefox(self):
        self.file('prefs.js', self.words())
        self.file('compatibility.ini', 'x')
        for name, table_name in [('cookies.sqlite', 'moz_cookies'), ('places.sqlite', 'moz_places'), ('permissions.sqlite', 'moz_perms'),
                                 ('content-prefs.sqlite', 'groups'), ('formhistory.sqlite', 'moz_formhistory'), ('storage.sqlite', 'origin'),
                                 ('webappsstore.sqlite', 'webappsstore2'), ('protections.sqlite', 'events'), ('favicons.sqlite', 'moz_icons')]:
            if self.maybe(.5):
                self.table(name, table_name)
        for n in range(self.chance.randint(0, 3)):
            origin = self.origin(lambda host: f'https+++{host}')
            self.file(f'storage/default/{origin}/ls/data{n}.sqlite', self.raw())
        if self.maybe():
            records = ''.join('\n'.join([self.word(), self.words(), '1', '#']) + self.chance.choice(['\n', '\r\n']) for _ in range(3))
            self.file('serviceworker.txt', '9\n' + records + (self.words() if self.maybe(.3) else ''))
        if self.maybe():
            data = profile_reset.mozlz4_compress(json.dumps(self.json()).encode())
            self.file(self.chance.choice(['sessionstore.jsonlz4', 'storage/x.jsonlz4', 'sessionstore-backups/recovery.jsonlz4', 'search.json.mozlz4']),
                      mutate(self.chance, data) if self.maybe(.2) else data)
        for name in ('SiteSecurityServiceState.txt', 'SiteSecurityServiceState.bin', 'logins.json', 'cache2/entries/A', 'startupCache/x', 'AlternateServices.bin'):
            if self.maybe(.4):
                self.file(name, self.raw())
        self.common('')


def reset(port, chance, scratch, number):
    base, extra = scratch / 'profile', scratch / 'extra'
    base.mkdir()
    extra.mkdir()
    profile = Profile(chance, base)
    kind, folder = chance.choice(['user-data', 'user-data', 'profile', 'firefox', 'firefox']), None
    if kind == 'firefox':
        profile.firefox()
    elif kind == 'profile':
        profile.chromium('')
    else:
        profile.file('Local State', json.dumps(profile.json()))
        profile.chromium('Default/')
        if chance.random() < .25:
            profile.chromium('Profile 1/')
            folder = chance.choice(['Default', 'Profile 1', 'Profile 1', 'Nope', None])
    (extra / 'cache').write_bytes(profile.raw())
    call = {'sites': chance.choice([['npmjs.com'], ['npmjs.com', 'example.org'], ['github.com']]),
            'vendors': chance.choice([None, None, [], ['cloudflare'], ['datadome', 'akamai']]),
            'extras': [str(extra)] if chance.random() < .3 else [], 'folder': folder}
    if chance.random() < .05:
        call['folder'] = 'Default'
    names = {'sites': call['sites'], 'vendors': call['vendors'], 'extra_dirs': [Path(name) for name in call['extras']],
             'profile_directory': call['folder']}
    begin = scratch / 'begin'
    shutil.copytree(base, begin / 'profile', symlinks=True)
    shutil.copytree(extra, begin / 'extra', symlinks=True)
    for mode in ({'scan': True}, {'dry_run': True}, {}):
        results = []
        for side in range(2):
            for name in ('profile', 'extra'):
                shutil.rmtree(scratch / name, ignore_errors=True)
                shutil.copytree(begin / name, scratch / name, symlinks=True)
            if side:
                answer = port('reset', path=str(base), **call, **mode)
                lines, report = answer['lines'], answer['report']
            else:
                records = []
                try:
                    if mode.get('scan'):
                        report = profile_reset.scan_profile(base, **names, emit=records.append)
                    else:
                        report = profile_reset.reset_profile(base, **names, **mode, emit=records.append)
                except ValueError as error:
                    report = {'error': str(error)}
                except OSError as error:
                    report = {'error': type(error).__name__}
                except IndexError:
                    report = {'error': 'IndexError'}
                lines = [json.dumps(record) for record in records]
            # The order of the names of a folder is not the same in two copies.
            results.append(({'lines': sorted(lines), 'report': report}, {name: tree(scratch / name) for name in ('profile', 'extra') if (scratch / name).exists()}))
        (expected, before), (found, after) = results
        if expected['report'] == {'error': 'embedded null byte'}:
            # The package stops at a database whose CURRENT names a file with a null byte; the crate reports it.
            assert any('"LevelDBError"' in line for line in found['lines']), found
            SEEN['profile with a null byte in a file name'] += 1
            continue
        name = 'scan' if mode.get('scan') else 'dry run' if mode else 'reset'
        ending = 'refused' if 'error' in expected['report'] else 'clean' if expected['report']['clean'] else 'not clean'
        for line in set(expected['lines']) ^ set(found['lines']):
            print('only', 'expected' if line in expected['lines'] else 'found', line)
        same(f'profile {name} ({kind}): {ending}', expected, found, call)
        for path in sorted({*before['profile'], *after['profile']}):
            same('files of profiles', before['profile'].get(path), after['profile'].get(path), path)
        same('extra folders', before.get('extra'), after.get('extra'))
        for line in expected['lines']:
            if step := json.loads(line).get('step'):
                SEEN['step ' + step] += 1


def patterns(port, chance, scratch, number):
    sites = [chance.choice(SITES) for _ in range(chance.randint(0, 3))]
    vendors = chance.choice([None, [], ['datadome'], ['nope'], chance.sample(list(profile_reset.VENDOR_PATTERNS), 2)])
    glue = ['', '.', '-', '%', '%2e', '%25', '/', 'a', '_', '\0', '\n', 'İ', ':', '@', '%2', '%2F']
    names = [site.lower().strip('.') for site in SITES if '.' in site] + ['datadome', 'cf_clearance', '_abck']
    texts = [chance.choice(glue) + chance.choice(glue) + chance.choice(names) + chance.choice(glue) + chance.choice(glue) for _ in range(20)]
    texts = [text.upper() if chance.random() < .2 else text for text in texts]
    raw = [chance.randbytes(2) + text.encode(chance.choice(['utf-8', 'utf-16-le', 'utf-16-be'])) + chance.randbytes(2) for text in texts]
    try:
        found = profile_reset.site_patterns(sites, vendors)
        matcher = profile_reset.Matcher(found)
        expected = [matcher.patterns, [matcher.raw(value) for value in raw], [matcher.text(value) for value in texts]]
    except ValueError as error:
        expected = {'error': str(error)}
    same('patterns' + (' refused' if isinstance(expected, dict) else ''), expected,
         port('patterns', sites=sites, vendors=vendors, raw=[b64(value) for value in raw], texts=texts), (sites, vendors, texts))


# ---- Sinks -------------------------------------------------------------

def sinks(port, chance, scratch, number):
    if number == 0:
        same('sink error texts', sorted(secrets_capture.HELPER_ERRORS), sorted(port('sink-errors')))
    pick, user = chance.choice, pwd.getpwuid(os.getuid()).pw_name
    group = grp.getgrgid(os.getgid()).gr_name
    text = lambda: pick(['', 'a', 'A_B', '/bin/x', '/a//b', '/a/../b', '//a/b', '/a/', 'title', 'Akdbx_x', 'TOTP', 'x' * 65, 'x\n', '\0', 'é', 'root', 5, None, [], {}, True, 1.0])
    target = scratch / pick(['env', 'folder/env'])
    good = {'writer': pick(['direct', 'root-helper']), 'field': pick(['api_key', 'K9']), 'entry_origin': pick(['https://a.example', 'https://a.example:8443']),
            'path': str(target), 'key': pick(['API_KEY', 'A', '_x1']), 'owner': user, 'group': group, 'mode': pick(['0600', '0640', '0644', '0700'])}
    if chance.random() < .4:
        good['restart'] = pick([None, {'argv': ['/bin/true', 'x y', 'é']}, {'argv': ['/bin/true'], 'user': pick([user, None]), 'env': {'B': '1', 'A_é' if chance.random() < .1 else 'A': pick(['', 'é', '\n'])}}])

    def spoil(value):
        value = json.loads(json.dumps(value))
        where = value['restart'] if value.get('restart') and chance.random() < .5 else value
        pick([lambda: where.pop(pick(list(where))), lambda: where.update({pick(list(where)): text()}), lambda: where.update({pick(['extra', 'user', 'env', 'argv']): text()}),
              lambda: value.update(mode=pick(['600', '0622', '0400', '0666', '0800', '00600', '0602', '0620', '1600'])),
              lambda: value.update(entry_origin=pick(['http://a', 'https://A.example', 'https://a.example/', 'https://a:0', 'https://a:99999', 'https://a.example\n']))])()
        return value
    name = pick(['-a', 'a-', 'A', '', 'a\n', 'a' * 65]) if chance.random() < .1 else pick(['ok', 'a-b', 'a' * 64])
    sink = good if chance.random() < .6 else spoil(good)
    plain_lines = ['# note', 'OTHER=1', 'API_KEY=old', '  A=2', '', ' ', 'API_KEYS=1']
    file_lines = ['# note', 'OTHER=1', 'API_KEY=old', '  A=2', 'export A=3', 'export  B=3 ', '', ' ', '_x1=', 'A =1', 'cmd x', 'A=a B=c', 'C="q"', 'D=\u2028x', '#A=\\', 'E=1\r', 'API_KEYS=1', '\tF=1\x0b']
    existing = '\n'.join(pick(plain_lines if chance.random() < .95 else file_lines) for _ in range(chance.randint(0, 5))) + pick(['', '\n'])
    existing = existing.encode() if chance.random() < .95 else existing.encode() + b'\xff'
    value = pick(['new-Value_1', 'a+b/c=', 'x' * 4096, 'x' * 4097, '', 'a b', 'a~b', 'é', 'a\n', '%^@,:'])
    key = pick(['API_KEY', 'A', '_x1', 'B'])
    try:
        expected = b64(sink_helper.render(existing, key, value))
    except sink_helper.SinkError as error:
        expected = {'error': str(error)}
    same('sink files' + (' refused' if isinstance(expected, dict) else ''), expected, port('render', existing=b64(existing), key=key, value=value), existing)

    mode, results = pick([0o600, 0o644, 0o640, 0o666, None, 0o600, 0o700]), []
    kind = pick(['file'] * 8 + ['link', 'folder', 'hard link', 'shared folder'])
    for side in range(2):
        for entry in scratch.iterdir():
            shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()
        if target.parent != scratch and kind != 'folder':
            target.parent.mkdir()
        if kind == 'folder':
            target.mkdir(parents=True)
        elif mode is not None:
            target.write_bytes(existing)
            target.chmod(mode)
            if kind == 'link':
                target.rename(scratch / 'real')
                target.symlink_to(scratch / 'real')
            elif kind == 'hard link':
                os.link(target, scratch / 'other')
        if kind == 'shared folder' and target.parent != scratch:
            target.parent.chmod(0o770)
        if side:
            answer = port('sink', name=name, value=sink, write=value)
        else:
            try:
                checked = sink_helper.validate_sink(name, sink)
                answer = {'digest': sink_helper.sink_digest(checked)}
                try:
                    answer['written'] = sink_helper.write_sink(checked, value)
                except sink_helper.SinkError as error:
                    answer['written'] = {'error': str(error)}
            except sink_helper.SinkError as error:
                answer = {'error': str(error)}
        results.append((answer, tree(scratch)))
    written = results[0][0].get('written')
    same('sinks: ' + (results[0][0].get('error') or (written['error'] if isinstance(written, dict) else f'written {written}')), *results, (sink, kind, mode))

    config = {'version': pick([1, 1, 1, 1, 1.0, True, 2, '1']), 'sinks': {**{pick(['ok', 'b', 'c-1']): spoil(good) if chance.random() < .2 else good for _ in range(2)}}}
    if chance.random() < .7:
        config['helper_socket'] = pick(['/run/x/s.sock', '/run/x/s.sock', None, 'x', 5, '/a/', ''])
    if chance.random() < .5:
        config['broker_uids'] = pick([[1000], [], [1, 1, 2 ** 31 - 1], [0], [2 ** 31], [True], [1.0], 5, None, ['1']])
    if chance.random() < .1:
        config[pick(['extra', 'sinks'])] = pick([[], {f'n{n}': good for n in range(33)}, None])
    data = json.dumps(config, ensure_ascii=chance.random() < .5).encode()
    data = mutate(chance, data) if chance.random() < .1 else data
    path = scratch / 'config.json'
    path.write_bytes(data + b' ' * (70000 if chance.random() < .05 else 0))
    path.chmod(0o664 if chance.random() < .05 else 0o644)
    try:
        read = sink_helper.load_config(str(path), {os.getuid()})
        expected = [[[name, sink_helper.sink_digest(item)] for name, item in read['sinks'].items()], read['helper_socket'], sorted(read['broker_uids'])]
    except sink_helper.SinkError as error:
        expected = {'error': str(error)}
    found = port('sink-config', path=str(path), uid=os.getuid())
    same('sink configurations: ' + (expected['error'] if isinstance(expected, dict) else 'read'), expected, found, data)


# ---- Signing -----------------------------------------------------------

ISSUER, SECRET = 'user:123:45', 'a very secret é value'


def archive(chance, files, signed=True, odd=False):
    buffer = io.BytesIO()
    entries = list(files.items())
    if signed:
        entries += [('META-INF/' + name, chance.randbytes(20)) for name in chance.choice([
            ['manifest.mf', 'mozilla.sf', 'mozilla.rsa'], ['cose.manifest', 'cose.sig'], ['manifest.mf', 'mozilla.sf', 'mozilla.rsa', 'cose.manifest', 'cose.sig']])]
    if odd:
        chance.choice([lambda: entries.append(('extra.js', b'x')), lambda: entries.append(('META-INF/x/y', b'')), lambda: entries.append(('META-INF/odd name', b'')),
                       lambda: entries.append(('META-INF/', b'')), lambda: entries.append(entries[0]), lambda: entries.pop(), lambda: entries.pop(0),
                       lambda: entries.__setitem__(0, (entries[0][0], b'other')), lambda: entries.append(('META-INF/fine.txt', b'a'))])()
    with zipfile.ZipFile(buffer, 'w') as output, mock.patch('warnings.warn'):
        for name, data in entries:
            info = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            output.writestr(info, data, chance.choice([zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED]))
        if chance.random() < .1:
            output.comment = b'a comment'
    return buffer.getvalue()


class Service:
    """A service that mostly works. It makes up the answer to each request."""

    def __init__(self, chance, build, base):
        self.chance, self.build, self.base, self.answers = chance, build, base, []
        self.trouble = chance.choice([0, 0, .03, .2])
        self.exists, self.hash = chance.random() < .3, None
        self.data = archive(chance, build.files, odd=chance.random() < .1)

    def __call__(self, request, timeout):
        response = self.answer(request)
        self.answers.append(None if response is None else dict(response, body=b64(response['body'])))
        return response

    def words(self):
        return self.chance.choice(['no', 'x' * 250, f'{ISSUER} and {SECRET}', 'a\x07b\u2028c  d\u200be', ['a', ['b', 5]], {'z': 'last', 'a': 'first', 'url': 'hidden', 'code': 'c'},
                                   {f'k{n}': str(n) for n in range(25)}, 'Version 1.2.3 already exists.', 'was uploaded before and deleted', None, 5, [str(n) for n in range(12)]])

    def answer(self, request):
        chance, reply = self.chance, lambda status, value, location=None: dict(status=status, location=location, body=value if isinstance(value, bytes) else json.dumps(value).encode())
        if chance.random() < self.trouble:
            return chance.choice([None, reply(500, 'x'), reply(429, ''), reply(401, {}), reply(403, {'detail': self.words()}), reply(404, {}), reply(200, b'{bad'), reply(200, []),
                                  reply(200, {}), reply(409, {'detail': self.words()}), reply(400, {'upload': self.words()}), reply(302, '', 'elsewhere'), reply(503, '')])
        url, version = request['url'], self.build.version
        record = {'id': 77, 'version': version, **chance.choice([{}, {'source': None}, {'source': 'https://x/source.zip'}]), 'extra': 1}
        if request['method'] == 'POST':
            return reply(201, {'uuid': chance.choice(['ab' * 16, '01234567-89ab-cdef-0123-456789abcdef', 'ab' * 16, 'AB', 5] if chance.random() < .2 else ['ab' * 16])})
        if request['method'] == 'PUT':
            if chance.random() < .1:
                self.exists = chance.random() < .7
                return reply(409, {'version': [self.words()]})
            self.exists = True
            return reply(200, {'version': record})
        if request['method'] == 'PATCH':
            return reply(200, {}) if chance.random() < .95 else reply(400, {'source': self.words()})
        if '/addons/upload/' in url:
            if chance.random() < .3:
                return reply(200, {'processed': chance.choice([False, None, 1])})
            messages = [{'type': chance.choice(['error', 'warning']), 'message': self.words(), 'file': chance.choice(['a.js', None])} for _ in range(4)]
            return reply(200, {'processed': True, 'valid': chance.random() < .93, 'validation': chance.choice([{'messages': messages}, None, {'messages': 5}, []])})
        if url.endswith('/versions/77/'):
            if chance.random() < .4:
                status = chance.choice(['unreviewed'] * 9 + ['disabled'])
                return reply(200, {**record, 'file': {'status': status}, 'is_disabled': chance.random() < .03})
            self.hash = chance.choice([None, 'sha256:' + hashlib.sha256(self.data).hexdigest(), 'sha256:' + hashlib.sha256(self.data).hexdigest().upper(), 'md5:x', 5, 'sha256:00'])
            address = chance.choice([self.base.replace('/api/v5/', '/files/a.xpi')] * 6 + ['https://cdn.example/a/b?c#d', 'http://cdn.example/x', 'https://u:p@cdn.example/x', '', 'relative', 'https://', 'https://[bad/x'])
            return reply(200, {**record, 'file': {'status': 'public', 'url': address, 'hash': self.hash}})
        if f'/versions/v{version}/' in url:
            return reply(200, record) if self.exists and chance.random() < .5 else reply(404, {})
        if 'filter=all_with_unlisted' in url or 'page=' in url:
            items = [{'id': 5, 'version': '0.1'}, 5] + ([{'id': 77, 'version': version}] if self.exists and chance.random() < .7 else [])
            following = None
            if chance.random() < .4:
                here = self.base + 'addons/x/?page=2'
                following = chance.choice([here, here, here, here.replace('https://', 'HTTPS://'), 'https://evil.example/?page=2', 'https://u@' + here[8:], 5, '', '/x?page=2', here.replace('/api', ':443/api'), 'https://[x/?page=3'])
            return reply(200, {'results': items, 'next': following})
        if chance.random() < .25:
            return reply(chance.choice([301, 302, 307, 303, 308, 304]), '', chance.choice(['next', '/abs/path', '../../up', '//other.example/x', '?query', '#x', 'https://cdn.example/y;p?q', './a/./../b', '', None, 'http://down.example/', 'ftp:x', 'https:x', '../../../../..']))
        return reply(200, self.data)


def plain_request(entry, wall):
    """Without the random parts, after a check of the token."""
    request, timeout = entry
    if request == 'sleep':
        return entry
    request = dict(request)
    if 'token' in request:
        head, claims, signature = request['token'].split('.')
        expected = base64.urlsafe_b64encode(hmac.new(SECRET.encode(), f'{head}.{claims}'.encode(), hashlib.sha256).digest()).rstrip(b'=').decode()
        assert signature == expected
        text = base64.urlsafe_b64decode(claims + '=' * (-len(claims) % 4)).decode()
        values = json.loads(text)
        assert re.fullmatch('[0-9a-f]{32}', values['jti']) and values['exp'] == values['iat'] + 60 and abs(values['iat'] - wall) < 100
        for key in ('jti', 'iat', 'exp'):
            text = text.replace(json.dumps(values[key]), key, 1)
        request['token'] = [head, text]
    if 'body' in request:
        body = base64.b64decode(request['body'])
        request['body'] = re.sub(rb'akdbx-[0-9a-f]{32}', b'BOUNDARY', body).decode('latin1')
        request['content_type'] = re.sub(r'akdbx-[0-9a-f]{32}', 'BOUNDARY', request['content_type'])
    return [request, timeout]


def signing(port, chance, scratch, number):
    files = {name: chance.randbytes(chance.randint(0, 50)) * chance.choice([1, 20]) for name in ('manifest.json', 'a/b.js', 'icon é.png')[:chance.randint(1, 3)]}
    version = chance.choice(['1.2.3', '0.68.1.2'])
    build = firefox_signing.Build(version, files, archive(chance, files, signed=False))
    base = chance.choice([firefox_signing.API_BASE, 'https://127.0.0.1:8443/api/v5/'])
    service, requests, now = Service(chance, build, base), [], [0.0]

    def runner(request, timeout):
        requests.append([json.loads(json.dumps(request)), timeout])
        return service(request, timeout)

    def sleep(seconds):
        requests.append(['sleep', seconds])
        now[0] += seconds
    issuer = chance.choice([ISSUER] * 20 + [''])
    timeout = chance.choice([900.0] * 5 + [60.0, 75.5, 59.0, 21601.0, 100.0])
    error = chance.choice([None] * 20 + ['no such file'])

    def source(version, xpi):
        if error:
            raise ValueError(error)
        return b'source of ' + version.encode()
    output, crashed = io.StringIO(), False
    left, right = scratch / 'side' / 'output', scratch / 'other' / 'output'
    if chance.random() < .1:
        for folder in (left, right):
            folder.mkdir(parents=True)
            (folder / 'signed.xpi').write_bytes(service.data if chance.random() < .5 and folder is left else b'other')
        shutil.copy(left / 'signed.xpi', right / 'signed.xpi')
    with mock.patch.object(firefox_signing, 'source_archive', source), mock.patch.object(firefox_signing.Build, 'current', lambda: build), \
            mock.patch.object(extension_host, 'archive_name', lambda *_, **__: 'signed.xpi'), contextlib.redirect_stdout(output):
        try:
            status = firefox_signing.main(['--output', str(left), '--timeout', str(timeout)], environ={'AMO_JWT_ISSUER': issuer, 'AMO_JWT_SECRET': SECRET},
                                          api_base=base, runner=runner, sleep=sleep, clock=lambda: now[0])
        except ValueError:
            crashed = True
    found = port('sign', responses=service.answers, api_base=base, output=str(right), timeout=timeout, issuer=issuer, secret=SECRET, version=version,
                 files={name: b64(data) for name, data in files.items()}, xpi=b64(build.xpi), source_error=error)
    expected = [plain_request(entry, time.time()) for entry in requests]
    same('signing requests', expected, [plain_request(entry, 1_700_000_000) for entry in found['requests']], service.answers)
    SEEN['single signing requests'] += len(expected)
    if crashed:
        assert found['status'] == 1, found
        SEEN['signing: an address that ends the Python run'] += 1
        return
    result = found['result'].replace(str(right), str(left))
    same(f'signing: {re.sub(r"[0-9.]+|: .*", "", json.loads(output.getvalue()).get("error", "signed"))[:70]}', [status, output.getvalue().strip()], [found['status'], result], service.answers)
    if left.exists() or right.exists():
        same('saved files', tree(left), tree(right))

    for data in (service.data, archive(chance, files, odd=True), mutate(chance, service.data, 1), chance.randbytes(30)):
        file_hash = chance.choice([None, None, 'sha256:' + hashlib.sha256(data).hexdigest(), 'sha256:0', 'x'])
        try:
            firefox_signing.verify(build, data, file_hash)
            expected = True
        except firefox_signing.SigningError as problem:
            expected = {'error': str(problem)}
        found = port('verify', data=b64(data), hash=file_hash, version=version, files={name: b64(value) for name, value in files.items()}, xpi='')
        if expected is True and found is not True:
            # A stricter reader is safe. The other direction is a failure.
            SEEN['checked archives: only the crate refuses'] += 1
            continue
        same('checked archives' + (' refused' if expected is not True else ''), expected, found, b64(data))
    if number % 20 == 0:
        package, xpi = Path(firefox_signing.__file__).parent, build.xpi
        from akdbx import __version__
        left, right = (zipfile.ZipFile(io.BytesIO(data)) for data in (firefox_signing.source_archive(version, xpi), base64.b64decode(
            port('source', package=str(package), number=__version__, version=version, xpi=b64(xpi)))))
        shape = lambda item: [(info.filename, info.date_time, info.compress_type, info.external_attr, info.create_system, item.read(info)) for info in item.infolist()]
        for one, two in zip(shape(left), shape(right), strict=True):
            same('members of source archives', one, two)


# ---- The HTTPS child ---------------------------------------------------

def certificate(folder):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=localhost',
                    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', folder / 'key.pem', '-out', folder / 'cert.pem'],
                   check=True, capture_output=True)
    return folder / 'cert.pem', folder / 'key.pem'


class Server:
    """Answers every connection with the same bytes and keeps what it got."""

    def __init__(self, folder):
        self.cert, key = certificate(folder)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(self.cert, key)
        self.listener = socket.create_server(('127.0.0.1', 0))
        self.port, self.answer, self.got = self.listener.getsockname()[1], b'', []
        self.done = threading.Semaphore(0)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            connection, _ = self.listener.accept()
            data = b''
            with contextlib.suppress(OSError), self.context.wrap_socket(connection, server_side=True) as stream:
                stream.settimeout(5)
                while b'\r\n\r\n' not in data:
                    data += stream.recv(65536) or b'\r\n\r\n'
                length = re.search(rb'(?i)content-length: (\d+)', data)
                while length and len(data) < data.index(b'\r\n\r\n') + 4 + int(length[1]):
                    data += stream.recv(65536)
                stream.sendall(self.answer)
                stream.unwrap()
            self.got.append(data)
            self.done.release()


SERVER = None


def https(port, chance, scratch, number):
    global SERVER
    if SERVER is None:
        folder = Path(tempfile.mkdtemp(dir=scratch.parent))
        SERVER = Server(folder)
    body = chance.randbytes(chance.choice([0, 10, 5000 if number % 20 == 0 else 60]))
    status = chance.choice([200, 201, 302, 404, 500, 204, 304, 100, 999, 99, 1000])
    head = f'HTTP/{chance.choice(["1.1"] * 9 + ["1.0", "2"])} {status} {chance.choice(["OK", "", "Two words"])}'
    headers = chance.sample(['Location: /next', 'location:  https://a.example/x ', 'X: y', 'Location: é', 'Broken', ': x', 'Content-Type: a', 'Location:', ' folded', 'X-Y : 1'], chance.randint(0, 3))
    pick = chance.random()
    if pick < .4:
        headers.append(f'Content-Length: {len(body) + chance.choice([0, 0, 0, 0, 5, -3, 10 ** 8])}')
    elif pick < .75:
        headers.append(chance.choice(['Transfer-Encoding: chunked', 'transfer-encoding: Chunked', 'Transfer-Encoding: gzip, chunked']))
        half = len(body) // 2
        chunks = [body[:half], body[half:]]
        body = b''.join(b'%x%s\r\n%s\r\n' % (len(chunk), chance.choice([b'', b';ext=1', b' ']), chunk) for chunk in chunks if chunk)
        body += chance.choice([b'0\r\n\r\n', b'0\r\nTrailer: 1\r\n\r\n', b'', b'0\r\n', b'zz\r\n', b'-1\r\n'])
    ending = chance.choice(['\r\n', '\r\n', '\r\n', '\n'])
    answer = ending.join([head, *headers, '', '']).encode('latin1') + body
    SERVER.answer = mutate(chance, answer[:200], 1) + answer[200:] if chance.random() < .1 else answer
    host = chance.choice(['127.0.0.1', '127.0.0.1', 'localhost'])
    call = {'method': chance.choice(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] if chance.random() < .1 else ['GET', 'POST']), 'timeout': 5.0, 'ca_file': str(SERVER.cert),
            'url': f'https://{host}:{SERVER.port}{chance.choice(["/a/b?c=d", "", "/", "?x=1", "/a#frag", "/%41;p", "//x"])}'}
    if chance.random() < .05:
        call['url'] = chance.choice(['http://127.0.0.1/', 'https:///x', 'https://u:p@127.0.0.1/', 'nonsense'])
    if chance.random() < .5:
        call['token'] = 'aaa.bbb.ccc'
    if chance.random() < .5:
        call.update(body=b64(chance.randbytes(chance.choice([0, 30, 100000]))), content_type='application/json')
    results = []
    for side in range(2):
        SERVER.got.clear()
        if side:
            found = port('request', **call)
        else:
            try:
                result = amo_https.perform(call)
                found = [result['status'], result['location'], result['body']]
            except Exception as error:
                found = None
                if not isinstance(error, (OSError, ValueError)):
                    SEEN[f'child: {type(error).__name__} in Python'] += 1
        time.sleep(.002)
        for _ in range(500):
            if SERVER.got or not call['url'].startswith('https://127') and not call['url'].startswith('https://local') or call['method'] == 'DELETE':
                break
            time.sleep(.005)
        results.append((found, list(SERVER.got)))
    (expected, sent), (found, received) = results
    same('request bytes', sent, received, call)
    if found and found[1] and expected and expected[1]:
        # The end of a folded line has no meaning.
        expected[1], found[1] = expected[1].replace('\r\n', '\n'), found[1].replace('\r\n', '\n')
    same('HTTP answers' + ('' if expected else ' refused'), expected, found, SERVER.answer)


# ---- Private import ----------------------------------------------------

def imports(port, chance, scratch, number):
    pick, uid = chance.choice, os.getuid()
    scratch.chmod(0o700)
    folder = scratch / 'home' / 'akdbx'
    folder.mkdir(parents=True, mode=0o700)
    folder.parent.chmod(0o700)
    chromium, runtime = 'abcdefghijklmnop' * 2, scratch / 'run'
    runtime.mkdir(mode=0o700)
    browser = pick(['chrome', 'firefox'])
    identity = browser_import.FIREFOX_ID if browser == 'firefox' else chromium
    origin, endpoint = pick(['https://node.example', 'https://node.example:9443', 'https://NODE.example']), runtime / 's.sock'
    config = {'extension_id': identity, 'origin': origin, 'socket': str(endpoint)}
    if chance.random() < .15:
        pick([lambda: config.pop('origin'), lambda: config.update(extra='x'), lambda: config.update(origin=5), lambda: config.update(extension_id=pick(['', 'z' * 32, chromium + '\n'])),
              lambda: config.update(origin=pick(['http://node.example', 'https://node.example/x', 'https://u@node.example', 'https://node.example:x']))])()
    path = folder / 'browser-import.json'
    path.write_text(json.dumps(config))
    path.chmod(pick([0o600] * 9 + [0o640]))
    fine = chance.random() < .5
    token = '?token=abc' if fine else pick(['?token=a%20b', '?token=a%20b', '?token=', '?token=a&token=b', '?token=a&x=1', '', '?token=a#x', '?token', '?token=é'])
    base = origin if fine else pick([origin, origin, origin.lower(), origin + ':443', 'https://other.example', 'http://node.example', 'https://u@node.example', 'https://node.example:bad'])
    message = {'private_url': base + ('/totp' if fine else pick(['/totp', '/totp', '/totp', '/totp', '/other', '/totp/'])) + token, 'source_url': pick(['https://a.example/é', None, 5]),
               'payloads': pick([['otpauth://x'], [], ['é\u2028"\\\x01'], ['x' * 47000], ['x' * 50000]])}
    if chance.random() < .1:
        pick([lambda: message.pop('payloads'), lambda: message.update(more=1), lambda: message.update(private_url=5)])()
    data = json.dumps(message, ensure_ascii=pick([True, False])).encode()
    frame = struct.pack('<I', len(data) + pick([0] * 15 + [1, -1, 10 ** 9])) + data
    caller = pick([identity if browser == 'firefox' else f'chrome-extension://{identity}/'] * 9 + ['x', ''])
    receipt = json.dumps({'ok': True, 'state': 'awaiting-private-confirmation'}, separators=pick([(',', ':'), (', ', ': ')])).encode()
    body = pick([receipt] * 8 + [b'{}', b'{"ok":true}', receipt + b' ' * 1200, receipt[:-1], b''])
    reply = f'HTTP/1.1 {pick([200] * 9 + [201, 403])} OK\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body
    trust = pick([None, None, None, {'uid': uid, 'origin': pick([None, origin]), 'socket': str(endpoint)}, {'uid': uid, 'origin': 'https://trusted.example', 'socket': str(runtime / 'none.sock')},
                  {'uid': uid + 1, 'origin': None, 'socket': str(endpoint)}, {'uid': uid, 'origin': None, 'socket': None}])
    loaded = None if trust is None else {'unlock_origin': trust['origin'], 'capture_socket': Path(trust['socket']) if trust['socket'] else None, 'broker_uid': trust['uid']}
    listener, got = socket.socket(socket.AF_UNIX), []
    # A relative name, because a socket address has little room.
    os.chdir(runtime)
    listener.bind(endpoint.name)
    os.chdir(ROOT)
    endpoint.chmod(0o600)
    listener.listen()

    def serve():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection, contextlib.suppress(OSError):
                connection.settimeout(5)
                request = b''
                while b'\r\n\r\n' not in request:
                    part = connection.recv(65536)
                    if not part:
                        break
                    request += part
                length = re.search(rb'Content-Length: (\d+)', request)
                while length and len(request) < request.index(b'\r\n\r\n') + 4 + int(length[1]):
                    request += connection.recv(65536)
                got.append(request)
                connection.sendall(reply)
    thread = threading.Thread(target=serve)
    thread.start()
    with mock.patch.object(client_trust, 'load', lambda *_: loaded):
        outgoing = io.BytesIO()
        try:
            read = browser_import.load_config(path)
        except Exception:
            read = None
        if read is None:
            expected = None
        else:
            browser_import.native_session(io.BytesIO(frame), outgoing, read, caller)
            expected = b64(outgoing.getvalue())
        sent = list(got)
        got.clear()
        found = port('session', config=str(path), incoming=b64(frame), caller=caller, trusted=trust)
        listener.shutdown(socket.SHUT_RDWR)
        listener.close()
        thread.join()
        same('import configurations' + ('' if read else ' refused'), read is not None, found[0], config)
        if read is not None:
            same('captures ' + ('confirmed' if b'awaiting' in outgoing.getvalue() else 'refused'), expected, found[1], (config, message, caller, reply, trust))
        same('capture requests', [request for request in sent if request], [request for request in got if request])

        program = scratch / pick(['akdbx-browser-import'] * 9 + ['other'])
        program.write_text('')
        program.chmod(pick([0o755] * 9 + [0o644]))
        usual, chosen = scratch / 'usual' / 'hosts', pick([None, None, scratch / 'chosen'])
        options = argparse.Namespace(browser=browser, extension_id=pick([identity] * 8 + [None, 'x']), origin=pick([origin + '/', origin, origin, None, 'http://x', 'https://node.example/a']),
                                     socket=pick([endpoint, endpoint, endpoint, None, runtime / 'none.sock']), manifest_dir=chosen)
        call = {'browser': browser, 'extension_id': options.extension_id, 'origin': options.origin, 'socket': options.socket and str(options.socket),
                'manifest_dir': chosen and str(chosen), 'executable': str(program), 'usual': str(usual), 'config': str(scratch / 'config' / 'akdbx' / 'browser-import.json'), 'trusted': trust}
        present, results = pick(['nothing', 'nothing', 'same', 'other', 'manifest']), []
        for side in range(2):
            for name in ('config', 'usual', 'chosen'):
                shutil.rmtree(scratch / name, ignore_errors=True)
            (scratch / 'config').mkdir(mode=0o700)
            if chosen:
                chosen.mkdir(mode=0o700)
            target = Path(call['config'])
            if present in ('same', 'other'):
                target.parent.mkdir(mode=0o700)
                target.write_text(json.dumps({'extension_id': identity, 'origin': origin, 'socket': str(endpoint) if present == 'same' else '/other'}))
                target.chmod(0o600)
            if present == 'manifest':
                (chosen or usual).mkdir(parents=True, exist_ok=True, mode=0o700)
                ((chosen or usual) / 'org.akdbx.private_import.json').write_text('{}')
            if side:
                found = port('install', **call)
            else:
                with mock.patch.object(browser_import, 'config_path', lambda *_: target), mock.patch.object(extension_host, 'linux_manifest_dir', lambda *_: usual), \
                        mock.patch.object(sys, 'argv', [str(program)]):
                    try:
                        browser_import.install_host(argparse.Namespace(**vars(options)))
                        result = 'installed'
                    except browser_import.InstallError as error:
                        result = f'InstallError: {error}'
                    except (OSError, ValueError, RuntimeError):
                        result = 'refused'
                    matches = browser_import.registration_matches(browser, program, options.origin or '', options.socket or '')
                    found = [result, matches]
            results.append((found, {name: tree(scratch / name) for name in ('config', 'usual', 'chosen') if (scratch / name).exists()}))
        same(f'installations: {re.sub(r"/[^ ]*sock|https:[^ ]*", "...", results[0][0][0])}, matches {results[0][0][1]}', *results, (call, present))
    if number % 20 == 0:
        left, right = scratch / 'extension-1', scratch / 'extension-2'
        browser_import.build_extension(left, browser)
        assert port('extension', path=str(right), browser=browser) is True
        same('browser extensions', tree(left), tree(right))


PARTS = {'leveldb': leveldb, 'reset': reset, 'patterns': patterns, 'sinks': sinks, 'signing': signing, 'https': https, 'imports': imports}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--part', choices=PARTS, action='append')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--seconds', type=float, default=40)
    options = parser.parse_args()
    if options.part is None or len(options.part) > 1:
        cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
        subprocess.run([cargo, 'build', '-q', '-j4', '-p', 'akdbx', '--example', 'helper_modules'], cwd=ROOT, check=True)
        runs = [subprocess.Popen([sys.executable, '-B', __file__, '--part', part, '--seed', str(options.seed), '--seconds', str(options.seconds)])
                for part in options.part or PARTS]
        sys.exit(max([run.wait() for run in runs]))
    part = options.part[0]
    port, end, number = Port(), time.monotonic() + options.seconds, 0
    with tempfile.TemporaryDirectory() as top:
        while time.monotonic() < end:
            chance, scratch = random.Random(f'{part} {options.seed} {number}'), Path(top) / str(number)
            scratch.mkdir(mode=0o700)
            try:
                PARTS[part](port, chance, scratch, number)
            except BaseException:
                print(f'{part}: failed at seed {options.seed}, case {number}', flush=True)
                raise
            shutil.rmtree(scratch, ignore_errors=True)
            number += 1
    print('\n'.join([f'{part}: {number} cases', *(f'{count:7} {name}' for name, count in sorted(SEEN.items()))]), flush=True)


if __name__ == '__main__':
    main()

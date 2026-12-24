"""A scripted Windows computer for `isolate`, and random sequences of its commands. Its files are in memory."""
import base64
import contextlib
import functools
import hashlib
import io
import json
import ntpath
import os
import re
import shlex
import subprocess
import sys
import types
import zipfile
from pathlib import PureWindowsPath
from unittest import mock


def module(name, **values):
    made = types.ModuleType(name)
    vars(made).update(values)
    sys.modules[name] = made


def convert_sid(text):
    """As Windows: a number of a SID has 32 bits, and its text has no leading zeros."""
    parts = text.split('-')
    if any(int(part) > 0xffffffff for part in parts[1:]):
        raise sys.modules['pywintypes'].error()
    return '-'.join([parts[0], *(str(int(part)) for part in parts[1:])])


for missing in ('win32api', 'win32file', 'win32process', 'win32pipe', 'win32event', 'winerror'):
    module(missing, __getattr__=lambda attribute: mock.MagicMock(name=attribute))
module('pywintypes', error=type('error', (Exception,), {}), SECURITY_ATTRIBUTES=types.SimpleNamespace, OVERLAPPED=object)
module('win32con', __getattr__=lambda attribute: 1)
module('ntsecuritycon', __getattr__=lambda attribute: 1)
module('win32security', ConvertStringSidToSid=convert_sid, ConvertSidToStringSid=lambda sid: sid, __getattr__=lambda attribute: 1)

from akdbx import __version__, cli, isolate_cli, windows_sinks  # noqa: E402
from akdbx import isolate_windows as iso  # noqa: E402
from setup_isolate_cases import Crash  # noqa: E402

ORIGIN = 'https://abcdefghijkl.relay.test:8443'
MOVED = 'https://abcdefghijkl.relay.test:8451'
USER, OTHER, ACCOUNT = 'S-1-5-21-1-2-3-1001', 'S-1-5-21-9-9-9-1001', 'S-1-5-21-1-2-3-2000'
SETUP_TASK = 'akdbx-setup: akdbx broker at logon (starts locked; unlock on its private page).'
ALICE = 'C:\\Users\\alice'
SYNC = ALICE + '\\Sync'
ROOT = 'C:\\Program Files\\akdbx'
CWD = 'C:\\work'
WHEELS = 'C:\\wheels\\'
PROGRAMS = ['akdbx-browser-import.exe', 'akdbx-extension-host.exe', 'akdbx.exe']
TAG = 'win_arm64' if os.uname().machine == 'aarch64' else 'win_amd64'
STAMP = re.compile(r'\d{8}T\d{6}Z-[0-9a-f]{6}')
FAILURES = (FileNotFoundError, PermissionError, ValueError, OSError)
PARSER = cli.parser()
CODES = {}
FILES = None


def outcomes():
    return CODES


@functools.cache
def wheel_bytes(version):
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as archive:
        archive.writestr(f'akdbx-{version}.dist-info/METADATA', f'Metadata-Version: 2.1\nName: akdbx\nVersion: {version}\n')
        for program in PROGRAMS:
            archive.writestr(f'akdbx-{version}.data/scripts/{program}', f'program {program} {version}')
    return data.getvalue()


# ----- the files

class Node:
    def __init__(self, name, kind, data=b'', sddl=None):
        self.name, self.kind, self.data = name, kind, data
        self.sddl = sddl or f'O:{USER}D:(A;ID;FA;;;{USER})'
        self.below, self.entries = {}, {}

    def security(self):
        return self.sddl + ''.join(f'({sid};{scope};{mask:x})' for (sid, scope), mask in sorted(self.entries.items()))


def fold(name):
    return ''.join(upper if len(upper := char.upper()) == 1 else char for char in name)


class Files:
    """A drive C: with files, folders and links to folders or files."""

    def __init__(self):
        self.drive = Node('C:', 'folder', sddl='O:BAD:(A;;FA;;;BA)')

    def walk(self, path, links=40):
        """The node of a path after links, and its real path. The last part can be missing: None."""
        path = PureWindowsPath(path)
        if path.drive.upper() != 'C:' or not path.root:
            return None, None
        node, real = self.drive, PureWindowsPath('C:\\')
        for number, part in enumerate(path.parts[1:]):
            node = node.below.get(fold(part)) if node.kind == 'folder' else None
            if node is None:
                return None, None
            if node.kind == 'link':
                rest = path.parts[number + 2:]
                return self.walk(PureWindowsPath(node.data).joinpath(*rest), links - 1) if links else (None, None)
            real /= node.name
        return node, real

    def parent(self, path):
        node, _ = self.walk(PureWindowsPath(path).parent)
        if node is None or node.kind != 'folder':
            raise FileNotFoundError(2, 'No such file or directory', str(path))
        return node

    def entry(self, path):
        """What the name itself is, also a link."""
        path = PureWindowsPath(path)
        if len(path.parts) < 2:
            return self.walk(path)[0]
        folder, _ = self.walk(path.parent)
        return folder.below.get(fold(path.name)) if folder is not None and folder.kind == 'folder' else None

    def follow(self, path, kind=None):
        node, _ = self.walk(path)
        if node is None or kind and node.kind != kind:
            raise FileNotFoundError(2, 'No such file or directory', str(path))
        return node

    def make(self, path, sddl=None):
        path = PureWindowsPath(path)
        if self.entry(path) is None and self.walk(path)[0] is None:
            if len(path.parts) > 1:
                self.make(path.parent, sddl)
            self.parent(path).below[fold(path.name)] = Node(path.name, 'folder', sddl=sddl)

    def write(self, path, data, sddl=None):
        folder, name = self.parent(path), PureWindowsPath(path).name
        found = folder.below.get(fold(name))
        if found is not None and found.kind == 'folder':
            raise PermissionError(13, 'Permission denied', str(path))
        node = Node(found.name if found else name, 'file', data, sddl or folder.sddl)
        folder.below[fold(name)] = node
        return node

    def remove(self, path):
        if self.entry(path) is None:
            raise FileNotFoundError(2, 'No such file or directory', str(path))
        del self.parent(path).below[fold(PureWindowsPath(path).name)]

    def move(self, path, new):
        node, target = self.entry(path), self.entry(new)
        if node is None:
            raise FileNotFoundError(2, 'No such file or directory', str(path))
        if target is not None and 'folder' in (target.kind, node.kind):
            raise PermissionError(13, 'Permission denied', str(new))
        folder, name = self.parent(new), PureWindowsPath(new).name
        self.remove(path)
        node.name = name
        folder.below[fold(name)] = node

    def shown(self, node=None, path='C:', found=None):
        found = {} if found is None else found
        node = node or self.drive
        found[path] = [node.kind, node.data.decode('utf-8', 'backslashreplace') if isinstance(node.data, bytes) else node.data,
                       node.security()]
        for child in node.below.values():
            self.shown(child, f'{path}\\{child.name}', found)
        return found


class Place(PureWindowsPath):
    """A path of the other implementation, on the files in memory."""

    def exists(self):
        return FILES.walk(self)[0] is not None

    def is_dir(self):
        return (node := FILES.walk(self)[0]) is not None and node.kind == 'folder'

    def is_file(self):
        return (node := FILES.walk(self)[0]) is not None and node.kind == 'file'

    def mkdir(self, parents=False, exist_ok=False):
        FILES.make(self, 'O:BAD:(A;ID;FA;;;BA)')

    def write_bytes(self, data):
        FILES.write(self, data)


def absolute(text):
    drive, rest = ntpath.splitdrive(text)
    if not (drive and rest[:1] in ('\\', '/')):
        text = 'C:' + rest if rest[:1] in ('\\', '/') and not drive else ntpath.join(CWD, rest)
    return ntpath.normpath(text)


def remove_tree(path, ignore_errors=True):
    with contextlib.suppress(OSError):
        if FILES.entry(path) is not None and FILES.entry(path).kind == 'folder':
            FILES.remove(path)


def other_wheel_version(path):
    """The version in the wheel. Its file is in memory."""
    node, _ = FILES.walk(path)
    data = node.data if node is not None and node.kind == 'file' else b''
    return wheel_version(io.BytesIO(data))


def prepare_other():
    """Give the other implementation the files in memory in place of the file system."""
    paths = types.SimpleNamespace(**{name: getattr(ntpath, name) for name in ('normpath', 'isabs')}, abspath=absolute,
                                  lexists=lambda path: FILES.entry(path) is not None)
    fake = types.SimpleNamespace(path=paths, environ={}, replace=lambda path, new: NOW.host.rename(path, new))
    isolate_cli.os, isolate_cli.Path = types.SimpleNamespace(path=paths, environ=os.environ), Place
    iso.os, iso.Path = fake, Place
    iso.shutil = types.SimpleNamespace(rmtree=remove_tree)
    iso.tempfile = types.SimpleNamespace(mkdtemp=lambda prefix: FILES.make('C:\\Temp\\x') or 'C:\\Temp\\x')
    iso.time = types.SimpleNamespace(monotonic=lambda: NOW.host.now, sleep=None)
    iso.wheel_version = other_wheel_version
    windows_sinks.Path = PureWindowsPath
    argv = iso.service_argv
    # The one program stands for the interpreter, its options and the folder of the modules.
    iso.service_argv = lambda python, lib, *rest, **more: [f'{lib}\\akdbx.exe', 'windows-service', *argv(python, lib, *rest, **more)[6:]]
    kind = iso.WindowsIsolation
    installed = kind.installed_version

    def check_python(self):
        self.python, self.python_version = Place('C:\\python.exe'), '3.13.1'
        self.installed_with = [str(self.python), self.python_version]

    def installed_version(self):
        # This implementation does not run a program that an ordinary account could change.
        return None if self.host.machine_problem(self.lib) else installed(self)
    kind.check_python, kind.installed_version = check_python, installed_version
    kind.check_from_user = lambda self: self.host.ping(self.user_sid, self.pipe, self.account_sid)


wheel_version = isolate_cli.wheel_version


# ----- the computer

class Handle:
    def __init__(self, path, node):
        self.path, self.node = str(path), node


def failure(kind, text='synthetic'):
    return {'os': OSError, 'denied': PermissionError, 'value': ValueError, 'refused': iso.Refusal}[kind](text)


def counted(method):
    """A change of the computer: it is in the list of calls, and it can fail before or after it happened."""
    @functools.wraps(method)
    def call(self, *arguments, **options):
        shown = [str(value) if isinstance(value, PureWindowsPath) else value.path if isinstance(value, Handle) else
                 value.decode('utf-8', 'backslashreplace') if isinstance(value, bytes) else value
                 for value in [*arguments, *options.values()]]
        shown = ['PASSWORD' if isinstance(value, str) and value.startswith('Aa1!') else value for value in shown]
        self.calls.append([method.__name__, *shown])
        fail = self.step['fail'] if self.step['fail'] and self.step['fail'][0] == len(self.calls) else None
        if fail and not fail[1]:
            raise failure(fail[2])
        result = method(self, *arguments, **options)
        if fail:
            raise failure(fail[2])
        return result
    return call


class Host:
    """The calls of the other implementation's host. This implementation asks the same ones."""

    def __init__(self, scenario):
        self.now, self.calls, self.step = 0.0, [], None
        self.names_of = {USER: 'PC\\alice', OTHER: 'WORK\\alice'}
        self.profiles = {USER: Place(ALICE), OTHER: Place('C:\\Users\\alice.WORK')}
        self.accounts, self.services = {}, {}
        self.task_info = scenario['task'] and dict(scenario['task'])
        self.pipe_names = ['other', 'InitShutdown']
        if self.task_info and self.task_info['running']:
            self.pipe_names.append(f'akdbx-{USER}-1')
        self.problems, self.unsafe, self.closed = set(), set(), set()
        self.starting = []

    # who
    def elevated(self):
        return self.step['elevated']

    def current_user(self):
        return 'PC\\alice'

    def console_user(self):
        return self.step['console']

    def lookup(self, name):
        known = {'pc\\alice': (USER, 1), 'alice': (USER, 1), 'work\\alice': (OTHER, 1), 'administrators': ('S-1-5-32-544', 4),
                 'system': ('S-1-5-18', 5), 'long': ('S-1-5-21-1-2-3-0100', 1), 'group': ('S-1-5-21-1-2-3-513', 2)}
        if name in self.accounts:
            return self.accounts[name]['sid'], 1
        return known.get(name.lower())

    def user_name(self, sid):
        return self.names_of[sid]

    def profile(self, sid):
        return self.profiles.get(sid)

    def is_administrator(self, user):
        return self.step['administrator']

    def uac_always_notify(self):
        return self.step['notify']

    def program_files(self):
        return Place('C:\\Program Files')

    # the account
    def account(self, name):
        found = self.accounts.get(name)
        return found and {'comment': found['comment'], 'sid': found['sid']}

    def new_account(self, name, comment, password=''):
        sid = f'S-1-5-21-1-2-3-{2000 + len(self.accounts)}'
        self.accounts[name] = {'comment': comment, 'sid': sid, 'password': password}
        self.names_of[sid] = 'PC\\' + name

    @counted
    def create_account(self, name, password, comment):
        self.new_account(name, comment, password)

    @counted
    def set_password(self, name, password):
        self.accounts[name]['password'] = password

    @counted
    def grant_service_logon(self, sid):
        pass

    @counted
    def hide_account(self, name):
        pass

    # the service
    def service(self, name):
        found = self.services.get(name)
        return found and {key: found[key] for key in ('command', 'description', 'state', 'account')}

    @counted
    def write_service(self, name, *, display, description, command, account, password):
        assert password == self.accounts[account[2:]]['password']
        state = self.services.get(name, {}).get('state', 1)
        self.services[name] = {'command': command, 'account': account, 'description': description, 'state': state, 'password': password,
                               'display': display}

    @counted
    def set_service_password(self, name, account, password):
        self.services[name]['password'] = password

    def service_state(self, name):
        if name not in self.services:
            raise OSError('there is no such service')
        if self.starting:
            self.services[name]['state'] = self.starting.pop(0)
        return self.services[name]['state']

    @counted
    def start_service(self, name):
        assert self.services[name]['password'] == self.accounts[name]['password']
        self.starting = list(self.step['start'])
        self.services[name]['state'] = 2

    @counted
    def stop_service(self, name):
        if name not in self.services:
            raise OSError('there is no such service')
        self.starting = []
        self.services[name]['state'] = 1

    @counted
    def delete_service(self, name):
        del self.services[name]

    # the task
    def task(self, name):
        return self.task_info and dict(self.task_info)

    def drop_pipes(self):
        self.pipe_names = [name for name in self.pipe_names if not name.startswith('akdbx-')]

    @counted
    def stop_task(self, name):
        self.task_info['running'] = False
        if not self.step['stays']:
            self.drop_pipes()

    @counted
    def enable_task(self, name, enabled):
        self.task_info['enabled'] = enabled

    @counted
    def run_task(self, name):
        self.task_info['running'] = not self.step['stops']

    def pipes(self):
        return list(self.pipe_names)

    # commands
    def run(self, argv, *, timeout=120):
        argv = [str(word) for word in argv]
        if 'install' in argv:
            target, wheel = argv[argv.index('--target') + 1], argv[-1]
            version = ntpath.basename(wheel).split('-')[1]
            FILES.make(target, 'O:BAD:(A;ID;FA;;;BA)')
            for name in PROGRAMS:
                FILES.write(f'{target}\\{name}', f'program {name} {version}'.encode(), 'O:BAD:(A;ID;FA;;;BA)')
            return iso.Completed(0)
        if '/reset' in argv:
            return iso.Completed(0)
        node, _ = FILES.walk(f'{argv[-1]}\\akdbx.exe' if '-c' in argv else argv[0])
        version = node.data.decode().split()[-1]
        if self.step['broken']:
            return iso.Completed(1)
        return iso.Completed(0, version + '\r\n' if '-c' in argv else f'akdbx {version}\r\n')

    def run_as(self, account, password, argv, *, timeout=120):
        assert password == self.accounts[account]['password']
        return self.run_words(account, words_of([str(word) for word in argv]), timeout)

    @counted
    def run_words(self, account, words, timeout):
        sid = self.accounts[account]['sid']
        if sid not in self.profiles:
            self.profiles[sid] = Place(f'C:\\Users\\{account}')
            FILES.make(self.profiles[sid], f'O:{sid}D:P(A;;FA;;;{sid})')
        if words[0] == '--socket':
            return iso.Completed(*self.step['relay'])
        if words[1] == 'relay-origin':
            return iso.Completed(*self.step['saved_origin'])
        return iso.Completed(*self.step['location'])

    @counted
    def ping(self, user, pipe, broker):
        if isinstance(self.step['ping'], str):
            raise failure(self.step['ping'])
        return self.step['ping']

    def sleep(self, seconds):
        self.now += seconds

    def clock(self):
        return self.now

    # files
    def absolute(self, path):
        return absolute(path)

    def exists(self, path):
        return FILES.entry(path) is not None

    def read_file(self, path, limit):
        node, _ = FILES.walk(path)
        return None if node is None or node.kind != 'file' else node.data[:limit + 1]

    def checked(self, path, places):
        if any(fold(str(path)).startswith(fold(place)) for place in places):
            raise PermissionError('it is not private')

    def read_private(self, path, limit=65536):
        self.checked(path, self.closed)
        data = FILES.follow(path, 'file').data
        if len(data) > limit:
            raise ValueError('the file is too large')
        return data

    def read_machine(self, path, limit=65536):
        FILES.follow(path, 'file')
        self.checked(path, self.unsafe)
        return self.read_private(path, limit)

    @counted
    def write_machine(self, path, data):
        FILES.make(PureWindowsPath(path).parent, 'O:BAD:(A;ID;FA;;;BA)')
        FILES.write(path, data if isinstance(data, bytes) else data.encode(), 'O:BAD:(A;ID;FA;;;BA)')

    @counted
    def remove_machine(self, path):
        FILES.remove(path)

    def create_folders(self, path):
        FILES.make(path, 'O:BAD:(A;ID;FA;;;BA)')

    def create_file(self, path, data):
        FILES.write(path, data, 'O:BAD:(A;ID;FA;;;BA)')

    def remove_tree(self, path):
        remove_tree(path)

    @counted
    def rename(self, path, new):
        FILES.move(path, new)

    @counted
    def make_folder(self, path, sddl):
        if FILES.entry(path) is not None:
            raise FileExistsError(17, 'File exists', str(path))
        FILES.parent(path)
        FILES.make(path, sddl)

    @counted
    def copy_file(self, source, target, sddl):
        FILES.write(target, FILES.follow(source, 'file').data, sddl)

    def digest(self, path):
        return hashlib.sha256(FILES.follow(path, 'file').data).digest()

    @counted
    def write_account_file(self, path, data, sid):
        FILES.make(PureWindowsPath(path).parent, 'O:BAD:(A;ID;FA;;;BA)')
        FILES.write(path, data, f'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})')

    def machine_problem(self, path, *, folders=()):
        for place in sorted(self.problems):
            if fold(str(path)).startswith(fold(place)):
                return f'{place} can be changed by an account other than the system and administrators'

    def opened(self, path):
        node, real = FILES.walk(path)
        return None if node is None or fold(str(real)) != fold(str(path)) else Handle(path, node)

    @contextlib.contextmanager
    def exact(self, path, *, write=False, read=False):
        yield self.opened(path)

    def read_handle(self, handle, limit):
        if len(handle.node.data) > limit:
            raise ValueError('the file is too large')
        return handle.node.data

    def is_directory(self, handle):
        return handle.node.kind == 'folder'

    def owner(self, handle):
        owner = handle.node.sddl[2:handle.node.sddl.index('D:')]
        return 'S-1-5-32-544' if owner == 'BA' else owner

    def security(self, handle):
        return handle.node.security()

    @counted
    def set_security(self, handle, sddl):
        handle.node.sddl, handle.node.entries = sddl, {}

    @counted
    def change_entries(self, handle, sid, mask, inherit, *, grant=True):
        entries = handle.node.entries
        if grant:
            entries[sid, inherit] = entries.get((sid, inherit), 0) | mask
        else:
            for key in [key for key in entries if key[0] == sid]:
                del entries[key]

    def has_entry(self, handle, sid, mask, inherit):
        return handle.node.entries.get((sid, inherit), 0) & mask == mask

    def same_file(self, first, second):
        handles = [self.opened(path) for path in (first, second)]
        return None not in handles and handles[0].node is handles[1].node

    def names(self, folder):
        node, _ = FILES.walk(folder)
        if node is None:
            raise FileNotFoundError(2, 'No such file or directory', str(folder))
        if node.kind != 'folder':
            raise OSError('it is not a folder')
        return [node.below[key].name for key in sorted(node.below)]


def hidden(items):
    return {name: {key: value for key, value in item.items() if key != 'password'} for name, item in items.items()}


def words_of(argv):
    """The words of a command of the broker account in the form of this implementation."""
    if argv[0].endswith('\\akdbx.exe'):
        return argv[1:]
    code, rest = argv[4], argv[6:]
    if 'akdbx.cli' in code:
        return rest
    return ['isolated-account', *(['relay-origin'] if 'RelayStore' in code else ['location', *rest])]


HANDLES = {'read_handle', 'is_directory', 'owner', 'security', 'set_security', 'change_entries', 'has_entry'}
WITH_DATA = {'write_machine', 'create_file', 'write_account_file'}


class Computer:
    def __init__(self, folder, scenario):
        global FILES, NOW
        FILES, NOW = Files(), self
        self.host = Host(scenario)
        for path in ('C:\\Windows', 'C:\\Program Files', 'C:\\work', 'C:\\wheels'):
            FILES.make(path, 'O:BAD:(A;ID;FA;;;BA)')
        FILES.make(SYNC + '\\.vault.kdbx.akdbx-merge-0123\\parts')
        for path in ('\\AppData\\Local\\akdbx', '\\chrome', '\\keys\\deep', '\\snapshots'):
            FILES.make(ALICE + path)
        for path in ('C:\\Users\\alice.WORK\\Sync', 'D:\\', 'C:\\data\\own\\Sync'):
            if path[0] == 'C':
                FILES.make(path)
        for path, data in {
                SYNC + '\\vault.kdbx': b'synthetic encrypted vault', SYNC + '\\other.kdbx': b'another vault', SYNC + '\\key': b'synthetic key',
                SYNC + '\\.vault.kdbx.akdbx.lock': b'', SYNC + '\\.VAULT.kdbx.AKDBX-backup-1': b'an earlier vault',
                SYNC + '\\.vault.kdbx.akdbx-merge-0123\\receipt.json': b'{"state": "saved"}',
                SYNC + '\\.vault.kdbx.akdbx-merge-0123\\parts\\one': b'part', SYNC + '\\notes.txt': b'', ALICE + '\\in-profile.kdbx': b'x',
                ALICE + '\\keys\\deep\\key': b'another synthetic key', 'C:\\data\\own\\Sync\\vault.kdbx': b'a vault outside',
                'C:\\data\\own\\Sync\\.vault.kdbx.akdbx-commit-7': b'receipt', 'C:\\root.kdbx': b'x',
                'C:\\Users\\alice.WORK\\Sync\\vault.kdbx': b'the vault of the other alice',
                ALICE + '\\snapshots\\.vault.kdbx.akdbx-merge-9': b'bundle', ALICE + '\\snapshots\\else': b''}.items():
            FILES.write(path, data)
        self.link(ALICE + '\\linked', SYNC)
        self.link(ALICE + '\\link.kdbx', SYNC + '\\vault.kdbx')

    @staticmethod
    def link(path, target):
        FILES.parent(path).below[fold(PureWindowsPath(path).name)] = Node(PureWindowsPath(path).name, 'link', target)

    def prepare(self, step):
        """Change the computer before a command, as the scenario says."""
        self.host.step = step
        for action, *values in step['changes']:
            with contextlib.suppress(OSError, ValueError):  # another file is there, or a damaged record
                getattr(self, 'change_' + action)(*values)

    def account_of(self):
        return next((found for name, found in self.host.accounts.items() if f'({USER}, ' in found['comment']), None)

    def place(self, text):
        found = self.account_of()
        return text.replace('PROFILE', str(self.host.profiles.get(found and found['sid'], 'C:\\nowhere')))

    def change_write(self, path, text):
        path = self.place(path)
        node = FILES.entry(path)
        if node is None or node.kind == 'file':
            FILES.write(path, text.encode(), node and node.sddl)

    def change_make(self, path):
        FILES.make(self.place(path))

    def change_remove(self, path):
        FILES.remove(self.place(path))

    def change_link(self, path, target):
        with contextlib.suppress(OSError):
            FILES.remove(self.place(path))
        self.link(self.place(path), target)

    def change_own(self, path):
        """The broker account saved this file: it is the owner."""
        if node := FILES.entry(self.place(path)):
            node.sddl = f'O:{(self.account_of() or {"sid": OTHER})["sid"]}D:P(A;;FA;;;BA)'

    def change_saved(self, name):
        """The broker saves its copy of the vault, or the vault in place."""
        for path in (self.place('PROFILE\\vault\\vault.kdbx'), SYNC + '\\vault.kdbx'):
            if FILES.walk(path)[0]:
                folder = path.rpartition('\\')[0]
                for path, text in ((path, 'saved '), (f'{folder}\\.vault.kdbx.akdbx-backup-{name}', 'backup '),
                                   (f'{folder}\\.vault.kdbx.akdbx-commit-{name}', 'receipt ')):
                    FILES.write(path, (text + name).encode())
                    self.change_own(path)
                return

    def change_record(self, key, value):
        for node in getattr(FILES.walk(ROOT + '\\isolated')[0], 'below', {}).values():
            record = json.loads(node.data)
            record.pop(key, None)
            if value is not None:
                record[key] = value
            node.data = json.dumps(record).encode()

    def change_installed(self, version):
        for node in getattr(FILES.walk(ROOT)[0], 'below', {}).values():
            program = FILES.walk(f'{ROOT}\\{node.name}\\lib\\akdbx.exe')[0]
            if program:
                program.data = f'program akdbx.exe {version}'.encode()

    def change_task(self, values):
        self.host.task_info = values and {**(self.host.task_info or {'enabled': True, 'running': False, 'user': 'PC\\alice',
                                                                     'description': SETUP_TASK}), **values}

    def change_pipe(self, name):
        self.host.pipe_names.append(name) if name else self.host.drop_pipes()

    def change_service(self, name, values):
        if name in self.host.services:
            if values is None:
                del self.host.services[name]
            else:
                self.host.services[name].update(values)
        elif values is not None:
            self.host.services[name] = {'command': 'x', 'description': 'x', 'state': 4, 'account': 'x', 'password': '', 'display': '', **values}

    def change_account(self, name, comment):
        if comment is None:
            self.host.accounts.pop(name, None)
        elif name in self.host.accounts:
            self.host.accounts[name]['comment'] = comment
        else:
            self.host.new_account(name, comment)

    def change_mark(self, kind, path):
        marks = getattr(self.host, kind)
        marks.symmetric_difference_update({path})

    # ----- the questions of this implementation

    def __getattr__(self, name):
        if not name.startswith('ask_'):
            raise AttributeError(name)
        return functools.partial(self.ask, name[4:])

    def ask(self, name, *arguments):
        try:
            return {'value': plain(self.answer(name, list(arguments)))}
        except iso.Refusal as error:
            return {'error': ['Refusal', str(error)]}
        except FAILURES as error:
            kind = type(error).__name__
            return {'error': [kind if kind in ('FileNotFoundError', 'PermissionError', 'ValueError') else 'OSError', str(error)]}

    def answer(self, name, arguments):
        host = self.host
        if name == 'fetch':
            return self.fetch(*arguments)
        if name == 'exact':
            return host.opened(arguments[0]) is not None
        if name in HANDLES:
            # The file is open: it is there.
            arguments[0] = host.opened(arguments[0])
        if name in WITH_DATA:
            arguments[1] = base64.b64decode(arguments[1])
        if name == 'change_entries':
            return host.change_entries(*arguments[:4], **({} if arguments[4] else {'grant': False}))
        if name == 'write_service':
            return host.write_service(arguments[0], **dict(zip(('display', 'description', 'command', 'account', 'password'), arguments[1:],
                                                               strict=True)))
        if name in ('run', 'run_as'):
            seconds = arguments.pop()
            result = getattr(host, name)(*arguments, timeout=seconds)
            return [result.returncode, result.stdout, result.stderr]
        return getattr(host, name)(*arguments)

    def fetch(self, url, limit):
        problem = self.host.step['fetch_problem']
        if problem == 'refused':
            raise OSError('synthetic')
        data = wheel_bytes(__version__)
        if url.endswith('/SHA256SUMS'):
            digest = hashlib.sha256(data).hexdigest()
            names = [f'akdbx-{__version__}-py3-none-{tag}.whl' for tag in ('any', TAG)]
            return {'no sum': b'', 'wrong sum': ''.join(f'{"0" * 64}  {name}\n' for name in names).encode()}.get(
                problem, (f'{"1" * 64}  another\n' + ''.join(f'{digest} *{name}\n' for name in names)).encode())
        return data

    # ----- one command

    def command(self, step, program):
        host, version = self.host, step['version']
        host.calls = []
        wheel = f'{WHEELS}akdbx-{version}-py3-none-{TAG}.whl'
        FILES.write(wheel, wheel_bytes(version))
        words = ['isolate', *(word.replace('WHEEL', wheel) for word in step['words'])]
        secrets = [found['password'] for found in host.accounts.values()]
        if program:
            code, out, err = program.run({'command': 'isolate-windows', 'words': words}, self)
        else:
            code, out, err = self.reference(words)
        FILES.remove(wheel)
        with contextlib.suppress(OSError):
            FILES.remove('C:\\Temp')
        for name, service in host.services.items():
            # The service must have the password that its account has now.
            service['known'] = service['password'] == host.accounts.get(name, {}).get('password')
        secrets += [found['password'] for found in host.accounts.values()]
        files = FILES.shown()
        kept = out + err + json.dumps(files) + json.dumps([{**service, 'password': ''} for service in host.services.values()])
        assert not any(secret and secret in kept for secret in secrets), 'a password is in the output or in a file'

        def common(text):
            for secret in filter(None, secrets):
                text = text.replace(secret, 'PASSWORD')
            text = STAMP.sub('STAMP', text).replace(f'-py3-none-{TAG}.whl', '-py3-none-any.whl')
            # The interpreter of an installation, and the texts of JSON errors.
            text = re.sub(r'("|\\")(python|installed_with)\1: (null|\\?"[^"]*"|\[[^\]]*\]),?\s*', '', text)
            text = re.sub(r'(are not used|that akdbx accepts) \([^\n]*?\)(?=;|\n|"|$)', r'\1 (…)', text)
            return text.replace('python -m akdbx.windows_sinks', 'akdbx windows-sink-helper')
        if program is None:
            CODES[code] = CODES.get(code, 0) + 1
            problem = re.search(r'akdbx isolate: (.*)|"error": "(.*?)", "changes', out)
            if problem and os.environ.get('SHOW_ERRORS'):
                print('ERROR', common(problem[1] or problem[2])[:150])
        return {'code': code, 'out': common(out), 'err': common(err),
                'calls': [common(shlex.join(map(str, call))) for call in host.calls],
                'files': sorted([common(path), *map(common, values)] for path, values in files.items()),
                'services': hidden(host.services), 'accounts': hidden(host.accounts),
                'task': host.task_info and dict(host.task_info), 'pipes': list(host.pipe_names), 'time': host.now}

    def reference(self, words):
        try:
            args, out = PARSER.parse_args(words), io.StringIO()
        except SystemExit:
            raise ValueError(f'the command line {words}') from None
        crashed = []
        start = iso.type if hasattr(iso, 'type') else type

        def named(error):
            if isinstance(error, (KeyError, TypeError, AttributeError, AssertionError, UnboundLocalError)):
                crashed.append(f'{type(error).__name__}: {error}')
            return types.SimpleNamespace(__name__=type(error).__name__ if type(error) in FAILURES else 'OSError')
        iso.type = named
        try:
            code = iso.run(args, host=self.host, sleep=self.host.sleep, fetch=self.fetch, out=out)
        finally:
            iso.type = start
        if crashed:
            raise Crash(crashed[0])
        return code, out.getvalue(), ''


def plain(value):
    if isinstance(value, bytes):
        return base64.b64encode(value).decode()
    if isinstance(value, PureWindowsPath):
        return str(value)
    return value


prepare_other()


# ----- random sequences

LOCATOR = SYNC + '\\.vault.kdbx.akdbx-admission.json'
SINKS = json.dumps({'version': 1, 'helper_pipe': '\\\\.\\pipe\\akdbx-alice-sinks', 'sinks': {
    'web': {'entry_origin': 'https://b.test', 'field': 'password', 'path': 'C:\\data\\web.env', 'key': 'WEB'},
    'api': {'entry_origin': 'https://a.test', 'field': 'password', 'path': 'C:\\data\\api.env', 'key': 'API'}}})


def saved_answers(chance):
    """What akdbx setup saved for the user."""
    values = {'version': __version__}
    for key, choices in {
        'vault': [SYNC + '\\vault.kdbx', SYNC + '\\vault.kdbx', SYNC + '\\other.kdbx', '~\\Sync\\vault.kdbx', '~/sync/VAULT.kdbx', ''],
        'keyfile': [ALICE + '\\keys\\deep\\key', SYNC + '\\key', ALICE + '\\missing'], 'access': ['local', 'tailscale', 'relay', 'relay'],
        'ssh_agent': [True, False], 'cdp_profile': [ALICE + '\\chrome', '~\\chrome', None], 'browsers': [['chrome'], ['firefox'], []],
    }.items():
        if chance.random() < .4:
            values[key] = chance.choice(choices)
    return json.dumps(values)


def locator(chance):
    folder = chance.choice([ALICE + '\\snapshots'] * 5 + [SYNC + '\\inside', SYNC, 'snapshots', '\\\\server\\share', ALICE + '\\snapshots\\',
                                                          ALICE + '\\..\\alice\\snapshots', ALICE + '\\none', 'C:/Users/alice/snapshots', '\\Users', ALICE.lower() + '\\SNAPSHOTS'])
    return json.dumps({'policy': chance.choice(['snapshot-admission-v1'] * 9 + ['else']), 'snapshot_directory': folder})


def words(chance, number):
    pick = chance.choice
    user = None if chance.random() < .93 else pick(['alice', 'PC\\alice', 'WORK\\alice', 'WORK\\alice', 'nobody', 'Administrators', 'group', 'SYSTEM', 'long'])
    vault = 'C:\\Users\\alice.WORK\\Sync\\vault.kdbx' if user == 'WORK\\alice' else SYNC + '\\vault.kdbx'
    if number and chance.random() < .3 or chance.random() < .01:
        found = ['--undo']
    else:
        found = pick([['--access', 'relay']] + [[]] * 20 + [['--access', 'tailscale'], ['--tailscale-name', 'x'], ['--tailnet-port', '443']]
                     if chance.random() < .15 else [[]])
        found = list(found)
        if chance.random() < (.97 if number < 2 else .4):
            found += ['--vault', pick([vault] * 30 + ['~\\Sync\\vault.kdbx', SYNC + '\\other.kdbx', ALICE + '\\link.kdbx', ALICE + '\\linked\\vault.kdbx',
                                                      SYNC + '\\missing.kdbx', SYNC + '\\..\\Sync\\vault.kdbx', SYNC, ALICE + '\\in-profile.kdbx', 'C:\\root.kdbx',
                                                      vault.upper(), 'c:/users/ALICE/sync/vault.kdbx', 'C:\\data\\own\\Sync\\vault.kdbx',
                                                      'C:\\data\\own\\Sync\\vault.kdbx', '..\\data\\own\\Sync\\vault.kdbx', '~', '\\root.kdbx'])]
        if chance.random() < .2:
            found += pick([['--keyfile', ALICE + '\\keys\\deep\\key'], ['--keyfile', SYNC + '\\key'], ['--keyfile', '~\\KEYS\\deep\\key'], ['--no-keyfile'],
                           ['--keyfile', ALICE + '\\missing'], ['--keyfile', SYNC], ['--keyfile', ALICE + '\\linked\\key'], ['--keyfile', SYNC + '\\KEY']])
        if chance.random() < .5:
            found += ['--vault-place', pick(['keep', 'move'])]
        if chance.random() < .2:
            found += ['--relay-url', pick(['https://relay.test', 'https://other.test/x'])]
        if chance.random() < .25:
            found.append(pick(['--ssh-agent', '--no-ssh-agent']))
        if chance.random() < .25:
            found += pick([['--cdp-profile', ALICE + '\\chrome'], ['--cdp-profile', '~\\chrome'], ['--no-cdp-profile'],
                           ['--cdp-profile', ALICE + '\\a b\\'], ['--cdp-profile', ALICE + '\\missing']])
        if chance.random() < .2:
            found += pick([['--no-secret-sinks'], ['--secret-sinks', ALICE + '\\sinks.json'], ['--secret-sinks', '~\\sinks.json'],
                           ['--secret-sinks', ALICE + '\\none.json']])
        if chance.random() < .5:
            found += ['--wheel', 'WHEEL']
        if chance.random() < .1:
            found += ['--python', 'C:\\python.exe']
    found += ['--user', user] if user else []
    found += ['--dry-run'] if chance.random() < .2 else []
    found += ['--json'] if chance.random() < .4 else []
    return found


def changes(chance, number):
    pick, record = chance.choice, f'{ROOT}\\isolated\\{USER}.json'
    trust = f'{ROOT}\\trust\\client-{USER}.json'
    lib = ROOT + '\\akdbx-alice\\lib'
    options = [
        ['write', SYNC + '\\vault.kdbx', 'a newer vault'], ['remove', SYNC + '\\vault.kdbx'], ['link', SYNC + '\\vault.kdbx', 'C:\\data\\own\\Sync\\vault.kdbx'],
        ['write', trust, '{"broker_sid": 7}'], ['write', trust, '{"broker_sid": 7}'], ['remove', trust], ['write', record, 'damaged'], ['remove', record],
        ['record', 'version', 2], ['record', 'os', 'linux'], ['record', 'restart_pending', True], ['record', 'completed', None],
        ['record', 'cdp_profile', None], ['record', 'applied_routes', None], ['record', 'granted', []], ['record', 'vault_sddl', None],
        ['record', 'task_before', None], ['record', 'account_sid', None], ['record', 'moved', False], ['record', 'vault_place', None],
        ['record', 'given_back', True], ['record', 'account', 'akdbx-Alice!'], ['record', 'account', 'akdbx-renamed'], ['record', 'service_command', 'x'],
        ['record', 'secret_sinks', 'relative.json'], ['record', 'ssh_agent', None], ['record', 'relay_url', 'https://old.test'], ['record', 'trust_before', None],
        ['record', 'python', None], ['record', 'installed_with', None], ['record', 'keyfile', SYNC + '\\key'], ['record', 'origin', None],
        ['saved', '1'], ['saved', '2'], ['saved', '3'], ['saved', '4'], ['own', SYNC + '\\vault.kdbx'], ['own', SYNC + '\\notes.txt'],
        ['own', SYNC + '\\.vault.kdbx.akdbx-merge-0123'], ['installed', '0.0.1'], ['installed', '0.0.1'],
        ['task', None], ['task', {'running': True}], ['task', {'running': False}], ['task', {'enabled': False}], ['task', {'user': 'WORK\\bob'}],
        ['task', {'user': ''}], ['task', {'user': USER}], ['task', {'user': 'ALICE'}], ['task', {'description': 'another'}],
        ['pipe', f'akdbx-{USER}-2'], ['pipe', None], ['pipe', f'akdbx-{OTHER}-2'],
        ['service', 'akdbx-alice', None], ['service', 'akdbx-alice', {'state': 1}], ['service', 'akdbx-alice', {'state': 3}],
        ['service', 'akdbx-alice', {'description': 'x'}], ['service', 'akdbx-alice', {'description': 'x', 'command': 'y'}],
        ['service', 'akdbx-alice-ssh', {}], ['service', 'akdbx-alice-ssh', None],
        ['account', 'akdbx-alice', None], ['account', 'akdbx-alice', 'another account'],
        ['account', 'akdbx-alice', f'akdbx broker of WORK\\alice ({OTHER}, made by akdbx isolate)'],
        ['mark', 'problems', lib], ['mark', 'problems', lib], ['mark', 'problems', ROOT], ['mark', 'unsafe', record], ['mark', 'unsafe', trust],
        ['mark', 'closed', ALICE + '\\AppData'], ['mark', 'closed', ALICE + '\\sinks.json'], ['remove', lib + '\\akdbx.exe'], ['remove', lib],
        ['write', LOCATOR, locator(chance)], ['write', LOCATOR, locator(chance)], ['write', LOCATOR, locator(chance)], ['write', LOCATOR, '[]'],
        ['write', LOCATOR, 'x' * 5000], ['own', ALICE + '\\snapshots\\.vault.kdbx.akdbx-merge-9'], ['link', LOCATOR, SYNC + '\\key'],
        ['write', 'PROFILE\\vault\\left', 'x'], ['make', 'PROFILE\\vault'], ['make', 'PROFILE\\key'], ['remove', 'PROFILE\\vault\\vault.kdbx'],
        ['make', 'PROFILE\\AppData\\Local\\akdbx'], ['write', 'PROFILE\\AppData\\Local\\akdbx\\service.log', 'one\ntwo\nthree\nfour\n\nfive\nsix\n'],
        ['write', SYNC + '\\.vault.kdbx.akdbx-merge-new', 'x'], ['remove', SYNC + '\\.vault.kdbx.akdbx-merge-0123'],
        ['link', SYNC + '\\.vault.kdbx.akdbx-merge-0123', 'C:\\Windows'], ['link', ALICE + '\\keys\\deep\\key', 'C:\\root.kdbx'],
        ['link', SYNC + '\\.vault.kdbx.akdbx-link', 'C:\\Windows'],
        ['write', ALICE + '\\sinks.json', SINKS], ['write', ALICE + '\\sinks.json', SINKS.replace('WEB', 'WEB2')], ['write', ALICE + '\\sinks.json', '{}'],
        ['write', ALICE + '\\sinks.json', '{"version": 1, "helper_pipe": "\\\\\\\\.\\\\pipe\\\\akdbx-x-sinks", "sinks": {}}'],
        ['write', ALICE + '\\sinks.json', SINKS], ['write', ALICE + '\\sinks.json', SINKS],
        ['write', ALICE + '\\AppData\\Local\\akdbx\\setup.json', pick(['[]', '{', saved_answers(chance)])],
    ]
    found = [['write', ALICE + '\\sinks.json', SINKS]] if number == 0 and chance.random() < .8 else []
    if chance.random() < (.5 if number == 0 else .1):
        found.append(['write', ALICE + '\\AppData\\Local\\akdbx\\setup.json', saved_answers(chance)])
    return found + [pick(options) for _ in range(pick([0, 0, 1, 1, 2, 3]) if number else pick([0, 0, 0, 0, 1]))]


def scenario(chance):
    pick, steps = chance.choice, []
    for number in range(chance.randrange(1, 7)):
        relay = pick([{'ok': True, 'changed': True, 'origin': ORIGIN}] * 4 + [{'ok': True, 'changed': False, 'origin': ORIGIN}] * 6
                     + [{'ok': True, 'origin': MOVED}, {'ok': False, 'error': 'synthetic relay error'}, {'ok': True}, {'ok': True, 'origin': 'http://x'}])
        steps.append({
            'words': words(chance, number), 'changes': changes(chance, number), 'elevated': chance.random() > .01,
            'console': pick(['PC\\alice'] * 9 + [None, '']), 'administrator': chance.random() < .2, 'notify': chance.random() < .5,
            'relay': pick([(0, json.dumps({'ok': True, 'changed': False, 'origin': ORIGIN}), '')] * 20 + [(0 if relay.get('ok') else 1, json.dumps(relay), '')] * 15 + [(1, json.dumps(relay), 'Traceback\nsynthetic\n'), (0, '[]', ''), (1, '', '')]),
            'saved_origin': pick([(0, ORIGIN + '\r\n', '')] * 6 + [(0, MOVED + '\n', ''), (0, '\n', ''), (1, '', 'x'), (0, 'http://plain', '')]),
            'location': pick([(0, '\r\n', '')] * 25 + [(0, 'the folder is on a network drive\r\n', ''), (1, '', 'x\nPermissionError: [Errno 13] no\n'), (1, '', '')]),
            'ping': pick([{'ok': True, 'locked': True, 'ssh_agent': True}] * 6 + [{'ok': True, 'locked': True}, None, 'os', 'value', 'refused']),
            'start': pick([[4]] * 20 + [[2, 2, 4], [2, 1], [2] * 302, [1]]), 'stays': chance.random() < .05, 'stops': chance.random() < .1,
            'broken': chance.random() < .03,
            'fail': (chance.randrange(1, 60), chance.random() < .5, pick(['os', 'os', 'denied', 'value', 'refused'])) if chance.random() < .2 else None,
            'fetch_problem': pick([None] * 20 + ['refused', 'no sum', 'wrong sum']),
            'version': pick([__version__] * 5 + ['0.103.0', '0.84.0', '0.83.0', '0.85.0']),
        })
    task = {'enabled': True, 'running': True, 'user': 'PC\\alice', 'description': SETUP_TASK}
    return {'steps': steps, 'task': pick([task] * 6 + [None, {**task, 'running': False}, {**task, 'enabled': False}])}

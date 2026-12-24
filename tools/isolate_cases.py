"""A scripted Linux or macOS computer for `isolate`, and random sequences of its commands."""
import contextlib
import functools
import hashlib
import io
import json
import os
import plistlib
import re
import subprocess
import zipfile
from pathlib import Path

import test_isolate
import test_isolate_macos
from akdbx import __version__, cli, client_trust, isolate_cli, isolate_macos, macos_acl
from setup_isolate_cases import crashes, files_below

VAULT = b'synthetic encrypted vault'
ORIGIN = 'https://node.tailnet.ts.net:9443'
RELAY = 'https://abcdefghijkl.relay.test'
MOVED = 'https://mnopqrstuvwx.relay.test'
ARCH = os.uname().machine
STAMP = re.compile(r'\d{8}T\d{6}Z-[0-9a-f]{6}')
MACOS = False
PARSER = cli.parser()
CODES, ERRORS = {}, {}


def parse(words):
    try:
        return PARSER.parse_args(words)
    except SystemExit:
        raise ValueError(f'the command line {words}') from None


def outcomes():
    return CODES


class Entries(test_isolate_macos.FakeAcl):
    """The access lists of macOS in memory. A file is an open descriptor, or its device and number."""

    @staticmethod
    def key(file):
        if isinstance(file, int):
            info = os.fstat(file)
            return info.st_dev, info.st_ino
        return tuple(file)

    def forget(self, folder):
        """Drop the lists of removed files: a new file can get the number of a removed one."""
        names = {(info.st_dev, info.st_ino) for info in map(Path.lstat, [folder, *folder.rglob('*')])}
        self.files = {key: entries for key, entries in self.files.items() if key in names}

    def readable(self, folder):
        names = {}
        for path in [folder, *sorted(folder.rglob('*'))]:
            info = path.lstat()
            if entries := self.files.get((info.st_dev, info.st_ino)):
                names[str(path)] = [list(entry) for entry in entries]
        return names


@functools.cache
def wheel_bytes(version, programs=('akdbx', 'akdbx-browser-import', 'akdbx-extension-host')):
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as archive:
        archive.writestr(f'akdbx-{version}.dist-info/METADATA', f'Metadata-Version: 2.1\nName: akdbx\nVersion: {version}\n')
        for program in programs:
            archive.writestr(f'akdbx-{version}.data/scripts/{program}', f'program {program} {version}')
    return data.getvalue()


def platform_tag():
    return f'macosx_11_0_{"arm64" if ARCH == "aarch64" else ARCH}' if MACOS else f'manylinux_2_17_{ARCH}'


def choose(macos):
    """Prepare the other implementation for one system, once in a process."""
    global MACOS
    MACOS = macos
    kind = isolate_macos.MacIsolation if macos else isolate_cli.Isolation
    start = isolate_cli.Isolation.__init__

    def as_own_user(self, *args, **options):
        start(self, *args, **options)
        self.root_uid = os.getuid()
    isolate_cli.Isolation.__init__ = as_own_user
    # What concerns only an installation with an interpreter: its checks.
    for name in {isolate_cli.Isolation, kind}:
        name.check_python = lambda self: Path('/usr/bin/python3')
        name.built_with = lambda self, python: True
    isolate_cli.os.fchown = lambda fd, uid, gid: None
    isolate_cli.os.fsync = lambda fd: None
    client_trust._macos_13_or_newer = lambda: True


class Computer:
    def __init__(self, folder, scenario):
        self.folder, self.root, self.home = folder, folder / 'root', folder / 'home'
        self.gave, self.output, self.scenario = [], io.StringIO(), scenario
        sync = self.home / 'Sync'
        sync.mkdir(parents=True)
        for path in (self.home, sync):
            path.chmod(0o755 if MACOS else 0o700)
        self.vault = sync / 'vault.kdbx'
        self.write(self.vault, VAULT)
        self.write(sync / 'other.kdbx', b'another vault')
        self.write(sync / 'key', b'synthetic key')
        self.write(self.home / 'key', b'another synthetic key')
        self.write(sync / '.vault.kdbx.akdbx.lock', b'')
        self.write(sync / '.vault.kdbx.akdbx-merge-0123/receipt.json', b'{"state": "saved"}')
        self.write(sync / '.vault.kdbx.akdbx-backup-1', b'an earlier vault')
        (sync / '.vault.kdbx.akdbx-link').symlink_to('/etc/passwd')
        (self.home / 'link.kdbx').symlink_to(self.vault)
        (self.home / 'linked').symlink_to(sync)
        (self.home / 'chrome').mkdir(mode=0o700)
        self.root.mkdir(mode=0o755)
        for path in (folder, folder.parent):
            for name in os.listxattr(path):
                os.removexattr(path, name)
            path.chmod(0o700)
        self.acl = Entries()
        if MACOS:
            self.paths = isolate_macos.MacPaths(self.root)
            self.users, self.groups = test_isolate_macos.Users(self.home, self.paths), test_isolate_macos.Groups()
            self.runner = test_isolate_macos.Runner(self.users, self.groups, self.paths)
            agents = self.home / 'Library/LaunchAgents'
            test_isolate_macos._agent(agents / 'org.akdbx.broker.plist', 'org.akdbx.broker', Comment='Managed by akdbx setup',
                                      EnvironmentVariables={'HOME': str(self.home)})
            for name in ('entries', 'add', 'remove', 'state', 'put_state'):
                setattr(macos_acl, name, getattr(self.acl, name))
        else:
            self.paths = isolate_cli.Paths(self.root)
            self.users, self.groups = test_isolate.Users(self.home), None
            self.users.paths = self.paths
            self.runner = test_isolate.Runner(self.users, self.paths)
            self.write(self.home / '.config/systemd/user/akdbx.service', b'# akdbx-setup: written by akdbx setup.\n')
        self.runner.relay = {'ok': True, 'enabled': True, 'changed': True, 'origin': RELAY}
        self.systemd, self.fetch_problem = 255, None
        self.program = self.root / 'program'
        self.write(self.program, b'')
        isolate_cli.__file__ = str(self.program)
        self.calls = []

    @staticmethod
    def write(path, data, mode=0o600):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)

    def prepare(self, step):
        """Change the computer before a command, as the scenario says."""
        self.acl.forget(self.folder)
        runner = self.runner
        runner.fail = set(step['fail'])
        runner.status = [None if answer is None else {**test_isolate.STATUS, **answer} for answer in step['status']]
        runner.relay = step['relay']
        self.fetch_problem, self.systemd = step['fetch_problem'], step['systemd']
        self.saved_origin = step['saved_origin']
        self.location = step['location']
        for action, *values in step['changes']:
            with contextlib.suppress(OSError):  # another file is there
                getattr(self, 'change_' + action)(*values)

    def place(self, text):
        return Path(text.replace('ROOT', str(self.root)).replace('HOME', str(self.home)))

    def change_write(self, path, text, mode=0o600):
        path = self.place(path)
        if path.parent.is_dir() and not path.is_dir():
            path.unlink(missing_ok=True)
            self.acl.forget(self.folder)
            self.write(path, self.local(text).encode(), mode)

    def change_make(self, path, mode=0o755):
        self.place(path).mkdir(parents=True, exist_ok=True)
        self.place(path).chmod(mode)

    def change_mode(self, path, mode):
        if self.place(path).exists():
            self.place(path).chmod(mode)

    def change_remove(self, path):
        with contextlib.suppress(OSError):
            self.place(path).unlink()

    def change_append(self, path, text):
        if self.place(path).is_file():
            with open(self.place(path), 'a') as stream:
                stream.write(self.local(text))

    def change_link(self, path, target):
        path = self.place(path)
        if path.parent.is_dir() and not os.path.lexists(path):
            path.symlink_to(self.place(target))

    def change_hard_link(self, path, target):
        if self.place(target).exists() and not os.path.lexists(self.place(path)):
            os.link(self.place(target), self.place(path))

    def change_record(self, key, value):
        """Change one value of the root-owned record."""
        path = self.paths.record(os.getuid())
        if path.is_file():
            record = json.loads(path.read_text())
            record.pop(key, None)
            if value is not None:
                record[key] = value
            path.write_text(json.dumps(record))

    def change_save(self, name):
        """The broker account saves its copy of the vault, or the vault in place."""
        for path in (self.paths.homes / 'alice/vault/vault.kdbx', self.paths.homes / 'alice/home/vault/vault.kdbx', self.vault):
            if path.is_file():
                path.write_text('a vault that the broker saved ' + name)
                backup = path.with_name('.vault.kdbx.akdbx-backup-' + name)
                self.write(backup, b'a backup of the broker')
                return

    def change_installed(self, version):
        for name in ('python', 'akdbx'):
            program = self.paths.install / 'alice/venv/bin' / name
            if program.is_file():
                program.write_text('program akdbx ' + version)

    def change_user_unit(self, values):
        if not MACOS:
            self.runner.user_unit.update(values)

    def change_manager(self, answers):
        self.runner.manager = answers

    def change_environment(self, text):
        self.runner.environment = self.local(text)

    def change_started(self, state):
        self.runner.started = tuple(state)

    def change_process(self, number, command, own):
        if MACOS:
            self.runner.processes.append(f'  {number} {os.getuid() if own else 0} {command}')
        else:
            folder = self.root / f'proc/{number}'
            self.write(folder / 'cmdline', command.replace(' ', '\0').encode() + b'\0', 0o644)
            self.write(folder / 'status', f'Name:\tx\nUid:\t{os.getuid() if own else 0}\t0\t0\t0\n'.encode(), 0o644)

    def change_no_processes(self):
        if MACOS:
            self.runner.processes.clear()
        for path in (self.root / 'proc').glob('*/cmdline'):
            path.write_bytes(b'')

    def change_launchd(self, name, job, present):
        if MACOS and name == 'session':
            self.runner.session = present
        elif MACOS:
            jobs = getattr(self.runner, name)
            (jobs.add if present else jobs.discard)({'agent': test_isolate_macos.AGENT, 'watch': test_isolate_macos.WATCH,
                                                     'daemon': test_isolate_macos.DAEMON}[job])

    def change_entry(self, path, kind, uid, permissions, flags):
        path = self.place(path)
        if MACOS and path.exists():
            info = path.lstat()
            self.acl.files.setdefault((info.st_dev, info.st_ino), []).append(
                macos_acl.Entry(kind, os.getuid() if uid == 'alice' else uid, permissions, flags))

    def local(self, text):
        return text.replace('HOME', str(self.home)).replace('ROOT', str(self.root)).replace('UID', str(os.getuid()))

    # ----- the scripted tools

    def answer(self, argv, timeout, umask=None):
        """Answer a command of either implementation, and keep it in a common form."""
        argv = [str(word) for word in argv]
        place = next((at for at, word in enumerate(argv) if re.search(r'/venv/bin/(python|akdbx)$', word)), None)
        head, words = (argv[:place], argv[place + 1:]) if place is not None else (argv, None)
        if words is None:
            if 'venv' in argv:
                (Path(argv[-1]) / 'bin').mkdir(parents=True, exist_ok=True)
                (Path(argv[-1]) / 'bin/python').write_text('')
                return self.done()
            if argv[0] == '/usr/bin/python3':
                return self.done('3.12.0')
            self.calls.append([*argv, f'({timeout} seconds, umask {umask})'])
            return self.runner(argv, umask=umask)
        python = argv[place].endswith('python')
        if python and words[:2] == ['-I', '-c']:
            script, rest = words[2], words[3:]
            words = (['--version'] if 'akdbx.__version__' in script else ['relay-origin'] if 'RelayStore' in script else
                     ['location', *rest] if 'check_location' in script else ['python-version'])
        elif python and words[:3] == ['-I', '-m', 'pip'] or words[:2] == ['-m', 'pip']:
            words = ['pip', words[-1]]
        elif python:
            assert words[:3] == ['-I', '-m', 'akdbx.cli'], argv
            words = words[3:]
        elif words[0] == 'isolated-account':
            words = words[1:]
        if words[0] == 'python-version':
            return self.done('3.12.0')
        if words[0] == 'pip':
            if words[-1].endswith('.whl'):
                Path(argv[place]).write_text('program akdbx ' + Path(words[-1]).name.split('-')[1])
            return self.done()
        if words == ['--version']:
            version = Path(argv[place]).read_text().split()[-1]
            return self.done(version if python else f'akdbx {version}')
        self.calls.append([*head, 'AKDBX', *words, f'({timeout} seconds, umask {umask})'])
        if any(text in ' '.join(argv) for text in self.runner.fail):
            return self.done('', 1, 'synthetic failure')
        if words[0] == 'relay-origin':
            return self.done(self.saved_origin)
        if words[0] == 'location':
            code, out, err = self.location
            return self.done(out, code, err)
        return self.runner([*head, str(self.paths.install / 'python'), *words])

    @staticmethod
    def done(out='', code=0, err=''):
        return subprocess.CompletedProcess([], code, out, err)

    def fetch(self, url, limit, name):
        if self.fetch_problem == 'refused':
            raise isolate_cli.urllib.error.URLError('synthetic')
        data = wheel_bytes(__version__)
        digest = hashlib.sha256(data).hexdigest()
        if url.endswith('/SHA256SUMS'):
            return {'no sum': b'', 'wrong sum': f'{"0" * 64}  {name}\n'.encode()}.get(
                self.fetch_problem, f'{"1" * 64}  another\n{digest} *{name}\n'.encode())
        return data

    # ----- the questions of this implementation

    def ask_run(self, argv, timeout, umask):
        result = self.answer(argv, timeout, umask)
        return {'status': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}

    def ask_give(self, name, uid, gid):
        self.gave.append([name, uid, gid])

    def ask_user(self, name):
        try:
            user = self.users.getpwnam(name)
        except KeyError:
            return {}
        return {'uid': user.pw_uid, 'gid': user.pw_gid, 'home': user.pw_dir}

    def ask_group(self, name):
        with contextlib.suppress(KeyError):
            return self.groups.getgrnam(name).gr_gid

    def ask_fetch(self, url):
        try:
            return {'value': list(self.fetch(url, 0, f'akdbx-{__version__}-py3-none-{platform_tag()}.whl'))}
        except OSError as error:
            return {'error': str(error)}

    def ask_entries(self, file):
        return [list(entry) for entry in self.acl.entries(file)]

    def ask_add(self, file, *values):
        return self.acl.add(file, *values)

    def ask_remove(self, file, *values):
        return self.acl.remove(file, *values)

    def ask_state(self, file):
        return self.acl.state(file)

    def ask_put_state(self, file, value):
        self.acl.put_state(file, value)

    def ask_write_plist(self, value):
        return plistlib.dumps(value).decode()

    def ask_read_plist(self, data):
        try:
            return {'value': plistlib.loads(bytes(data))}
        except Exception:
            return {}

    # ----- one command

    def command(self, step, program):
        self.calls, self.gave = [], []
        wheel = self.folder / f'akdbx-{step["version"]}-py3-none-{platform_tag() if program else "any"}.whl'
        self.write(wheel, wheel_bytes(step['version']))
        words = ['isolate', *(self.local(word).replace('WHEEL', str(wheel)) for word in step['words'])]
        if program:
            job = {'command': 'isolate', 'words': words, 'macos': MACOS, 'root': str(self.root), 'systemd': self.systemd,
                   'program': str(self.program)}
            code, out, err = program.run(job, self)
        else:
            code, out, err = self.reference(words)
        name = wheel.name
        wheel.unlink()

        def common(text):
            text = STAMP.sub('STAMP', text.replace(name, 'WHEEL').replace(f'akdbx-{__version__}-py3-none-{platform_tag()}.whl', 'WHEEL')
                             .replace(f'akdbx-{__version__}-py3-none-any.whl', 'WHEEL').replace(str(self.folder), 'FOLDER'))
            # The one program stands for the interpreter and its module, in units, launchd jobs and texts.
            text = re.sub(r'(/venv/bin/)python("?) "?-I"? "?-m"? "?akdbx\.cli"?(?= )', r'\1akdbx\2', text)
            text = re.sub(r'(/venv/bin/)python(</string>)\s*<string>-I</string>\s*<string>-m</string>\s*<string>akdbx\.cli</string>',
                          r'\1akdbx\2', text)
            text = text.replace('"@FOLDER/root/opt/akdbx/alice/venv/bin/python"', '"@FOLDER/root/opt/akdbx/alice/venv/bin/akdbx"')
            return text.replace('urlopen error synthetic', 'synthetic')
        if program is None:
            CODES[code] = CODES.get(code, 0) + 1
            problem = re.search(r'akdbx isolate: (.*)|"error": "(.*?)", "changes', out)
            if problem:
                problem = common(problem[1] or problem[2])
                ERRORS[problem] = ERRORS.get(problem, 0) + 1
        files = {common(path): [common(value) for value in values]
                 for path, values in files_below(self.folder, [r'^root/opt/akdbx/alice/(venv|\.venv)']).items()}
        return {'code': code, 'out': common(out), 'err': common(err), 'calls': [common(' '.join(call)) for call in self.calls],
                'gave': sorted(map(str, self.gave)), 'files': files,
                'entries': {STAMP.sub('STAMP', path): entries for path, entries in self.acl.readable(self.folder).items()}}

    def reference(self, words):
        args, out = parse(words), io.StringIO()
        isolate_cli.os.chown = lambda name, uid, gid, dir_fd=None, follow_symlinks=True: (
            dir_fd is not None and self.gave.append([str(name), uid, gid]))
        isolate_cli.systemd_version = lambda: self.systemd
        options = {'groups': self.groups} if MACOS else {}
        if MACOS and not hasattr(isolate_cli, 'plain_state'):
            isolate_cli.plain_state, isolate_cli.plain_put = isolate_cli.vault_state, isolate_cli.put_vault_state
        if MACOS:
            isolate_cli.vault_state = lambda fd, info: {**isolate_cli.plain_state(fd, info), 'macos_acl': self.acl.state(fd)}

            def put(fd, value):
                isolate_cli.plain_put(fd, value)
                if 'macos_acl' in value:
                    self.acl.put_state(fd, value['macos_acl'])
            isolate_cli.put_vault_state = put
        with crashes():
            code = isolate_cli.run(
                args, runner=lambda argv, timeout=120, umask=None: self.answer(argv, timeout, umask), paths=self.paths, users=self.users,
                euid=lambda: 0, which=lambda name, path=None: '/usr/bin/' + name, sleep=lambda seconds: None,
                fetch=lambda url, limit: self.fetch(url, limit, f'akdbx-{__version__}-py3-none-any.whl'), out=out,
                platform='darwin' if MACOS else 'linux', **options)
        return code, out.getvalue(), ''


# ----- random sequences

def answers(chance):
    """What akdbx setup saved for the user."""
    values = {'version': __version__}
    for key, choices in {
        'vault': ['HOME/Sync/vault.kdbx', 'HOME/Sync/vault.kdbx', 'HOME/Sync/other.kdbx', '~/Sync/vault.kdbx', ''],
        'keyfile': ['HOME/key', 'HOME/Sync/key', 'HOME/missing'], 'access': ['local', 'tailscale', 'relay', 'relay', 'tunnel'],
        'tailscale_name': ['saved.tailnet.ts.net', 'not a name'], 'tailnet_port': [443, 8443, 0, '9000', 'x'],
        'ssh_agent': [True, False], 'cdp_profile': ['HOME/chrome', '~/chrome', 'HOME/missing'], 'browsers': [['chrome'], ['firefox'], []],
    }.items():
        if chance.random() < .4:
            values[key] = chance.choice(choices)
    return json.dumps(values)


def words(chance, number):
    pick = chance.choice
    if number > 1 and chance.random() < .3 or chance.random() < .03:
        found = ['--undo']
        if chance.random() < .05:
            found += ['--no-secret-sinks']
    else:
        access = pick([['--access', 'tailscale', '--tailscale-name', 'node.tailnet.ts.net']] * 5 + [['--access', 'relay']] * 5
                      + ([[]] * 12 if number else []) + [[], ['--access', 'tailscale'], ['--access', 'tailscale', '--tailscale-name', 'a b']])
        found = list(access)
        if chance.random() < (.97 if number < 2 else .3):
            found += ['--vault', pick(['HOME/Sync/vault.kdbx'] * 30 + ['~/Sync/vault.kdbx', 'HOME/Sync/other.kdbx', 'HOME/link.kdbx',
                                                                     'HOME/linked/vault.kdbx', 'HOME/Sync/missing.kdbx', 'HOME/Sync/../Sync/vault.kdbx', 'HOME/Sync'])]
        if chance.random() < .3:
            found += pick([['--keyfile', 'HOME/key'], ['--keyfile', 'HOME/Sync/key'], ['--keyfile', '~/key'], ['--no-keyfile'],
                           ['--keyfile', 'HOME/missing'], ['--keyfile', 'HOME/Sync'], ['--keyfile', 'HOME/linked/key']])
        if chance.random() < .5:
            found += ['--vault-place', pick(['keep', 'move'])]
        if chance.random() < .15:
            found += ['--tailnet-port', pick(['443', '8443', '0', '70000', '9443'])]
        if chance.random() < .2:
            found += ['--relay-url', pick(['https://relay.test', 'https://other.test/x'])]
        if chance.random() < .25:
            found.append(pick(['--ssh-agent', '--no-ssh-agent']))
        if chance.random() < .25:
            found += pick([['--cdp-profile', 'HOME/chrome'], ['--cdp-profile', '~/chrome'], ['--no-cdp-profile'],
                           ['--cdp-profile', 'HOME/missing'], ['--cdp-profile', 'HOME/a "b" $c %d']])
        if chance.random() < .01:
            found += pick([['--no-secret-sinks'], ['--secret-sinks', 'HOME/x']])
        if chance.random() < .6:
            found += ['--wheel', 'WHEEL']
        if chance.random() < .1:
            found += ['--python', '/opt/python/bin/python3']
    found = ['--user', pick(['alice'] * 150 + ['root', 'nobody-here']), *found]
    found += ['--dry-run'] if chance.random() < .2 else []
    found += ['--json'] if chance.random() < .4 else []
    return found


def changes(chance, number):
    pick, unit = chance.choice, 'ROOT/etc/systemd/system/akdbx-alice.service'
    trust, record = ('ROOT/private/etc/akdbx', 'ROOT/private/etc/akdbx') if MACOS else ('ROOT/etc/akdbx', 'ROOT/etc/akdbx')
    if MACOS:
        unit = 'ROOT/Library/LaunchDaemons/org.akdbx.alice.plist'
    options = [
        ['write', 'HOME/Sync/vault.kdbx', 'a newer vault'], ['remove', 'HOME/Sync/vault.kdbx'], ['mode', 'HOME/Sync/vault.kdbx', 0o644],
        ['mode', 'HOME/Sync', 0o770], ['mode', 'HOME', 0o711], ['hard_link', 'HOME/Sync/again', 'HOME/Sync/vault.kdbx'],
        ['write', unit, 'another unit'], ['remove', unit], ['append', unit, '\n# changed\n'],
        ['write', trust + '/client-UID.json', '{"broker_uid": 7}'], ['remove', trust + '/client-UID.json'],
        ['write', record + '/isolated-UID.json', 'damaged'], ['remove', record + '/isolated-UID.json'],
        ['mode', record + '/isolated-UID.json', 0o666], ['record', 'version', 2], ['record', 'restart_pending', True],
        ['record', 'completed', None], ['record', 'python', None], ['record', 'cdp_profile', None], ['record', 'applied_routes', None],
        ['record', 'user_unit', None], ['record', 'granted', None], ['record', 'vault_before', None], ['record', 'tailscale_ports', None],
        ['save', '1'], ['save', '2'], ['save', '3'], ['installed', '0.0.1'], ['installed', '0.0.1'],
        ['user_unit', {'UnitFileState': 'enabled-runtime'}], ['user_unit', {'ActiveState': 'inactive', 'MainPID': '0'}],
        ['user_unit', {'UnitFileState': 'disabled', 'ActiveState': 'inactive'}], ['user_unit', {'LoadState': 'not-found'}],
        ['user_unit', {'ActiveState': 'activating'}], ['manager', False], ['manager', True],
        ['environment', 'XDG_CONFIG_HOME=HOME/config\n'], ['environment', 'XDG_CONFIG_HOME="HOME/config"\nLANG=C\n'],
        ['environment', "XDG_CONFIG_HOME=$'HOME/config'\n"], ['environment', ''], ['started', ['failed', 'failed']],
        ['started', ['activating', 'auto-restart']], ['process', 4242, 'akdbx serve /x', True], ['process', 77, 'python3 -m akdbx.cli serve /x', True],
        ['process', 78, '/usr/bin/akdbx serve /x', False], ['process', 79, 'vim serve', True], ['no_processes'],
        ['launchd', 'loaded', 'agent', False], ['launchd', 'loaded', 'agent', True], ['launchd', 'loaded', 'daemon', False],
        ['launchd', 'loaded', 'watch', False], ['launchd', 'stopped', 'agent', True], ['launchd', 'exits', 'daemon', True],
        ['launchd', 'exits', 'daemon', False], ['launchd', 'exits', 'watch', True], ['launchd', 'disabled', 'agent', True], ['launchd', 'session', '', False],
        ['launchd', 'session', '', True], ['entry', 'HOME/Sync', 1, 'alice', 0xFFF, 0], ['entry', 'HOME/Sync', 2, 7, 2, 0],
        ['entry', 'HOME/Sync/vault.kdbx', 1, 7, 6, 0], ['entry', 'HOME', 1, None, 2, 0],
        ['make', 'ROOT/run/akdbx-alice'], ['make', 'ROOT/var/lib/akdbx/alice', 0o700], ['make', 'HOME/config/akdbx'],
        ['link', 'HOME/Sync/.vault.kdbx.akdbx-admission.json', 'HOME/key'],
    ]
    saved = ['write', 'HOME/config/akdbx/setup.json' if chance.random() < .1 else 'HOME/.config/akdbx/setup.json', answers(chance),
             pick([0o600] * 6 + [0o644, 0o666])]
    found = [['make', 'HOME/.config/akdbx', 0o700]] if number == 0 else []
    if chance.random() < (.5 if number == 0 else .15):
        found.append(saved)
    if not number and chance.random() < .05:
        found.append(['make', 'ROOT/etc/akdbx'])
    return found + [pick(options) for _ in range(pick([0, 0, 0, 1, 1, 2]) if number else pick([0, 0, 0, 0, 1]))]


def scenario(chance):
    pick, steps = chance.choice, []
    texts = ['useradd', 'daemon-reload', 'enable akdbx-alice', 'restart akdbx-alice', 'show-environment', 'disable --now', 'relay enable',
             'start akdbx.service', 'show akdbx.service', 'enable akdbx.service', 'location', 'status', 'stop', 'bootstrap', 'bootout',
             'kickstart', 'dscl', 'print-disabled', 'runuser', 'sudo']
    for number in range(chance.randrange(1, 6)):
        ready = pick([{}] * 6 + [{'locked': False, 'writes_available': True}, {'ssh_agent': True, 'ssh_auth_sock': '/run/x/agent'},
                                 {'version': '0.0.2'}, {'relay': {'origin': MOVED}}, {'relay': {'origin': RELAY}}, {'recovery_required': True}])
        before = [pick([None, {'ok': False}, {'restoring': True}]) for _ in range(pick([0, 0, 0, 1, 2]))]
        fail = [pick(texts)] if chance.random() < .15 else []
        steps.append({
            'words': words(chance, number), 'changes': changes(chance, number), 'status': [*before, ready],
            # A status that never comes is a wait of many seconds.
            'fail': [text for text in fail if text not in ('status', 'runuser', 'sudo')],
            'relay': pick([{'ok': True, 'enabled': True, 'changed': True, 'origin': RELAY}] * 8
                          + [{'ok': True, 'origin': MOVED}, {'ok': False, 'error': 'synthetic relay error'}, {'ok': True}]),
            'saved_origin': pick(['', RELAY, MOVED, 'http://plain']), 'systemd': pick([255, 255, 249, 0]),
            'location': pick([(0, '', '')] * 10 + [(0, 'the folder is not writable', ''), (1, '', 'x\nPermissionError: [Errno 13] no'), (1, '', '')]),
            'fetch_problem': pick([None] * 8 + ['refused', 'no sum', 'wrong sum']), 'version': pick([__version__] * 5 + ['0.103.0', '0.102.0']),
        })
    return {'steps': steps}

"""A scripted Linux, macOS or Windows computer for `setup`, and random sequences of its commands."""
import contextlib
import datetime
import functools
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import test_setup
from akdbx import (__version__, browser_import, cli, client_trust, extension_host, launch_agent, relay, setup_cli)
from setup_isolate_cases import crashes, files_below

PARSER = cli.parser()
CODES = {}
RELAY = 'https://k3x7q2mbn5vd.akdbx.link:8443'
MOVED = 'https://k3x7q2mbn5vd.akdbx.link'
NOW = None  # the scripted computer of the running sequence
cli.parser = functools.lru_cache(cli.parser)


def outcomes():
    return CODES


@functools.cache
def certificates():
    """PEM texts: a key, another key, and certificates of the first key."""
    key, other = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    now, name = datetime.datetime.now(datetime.timezone.utc), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'synthetic')])

    def certificate(names, days):
        builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=90))
                   .not_valid_after(now + datetime.timedelta(days=days)))
        if names is not None:
            kinds = [x509.IPAddress(ipaddress.ip_address(name)) if name[0].isdigit() else x509.DNSName(name) for name in names]
            builder = builder.add_extension(x509.SubjectAlternativeName(kinds), critical=False)
        return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    def private(key):
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return {'key': private(key), 'other key': private(other), 'both': certificate(['localhost', '127.0.0.1'], 90),
            'name': certificate(['localhost'], 90), 'address': certificate(['127.0.0.1'], 90), 'none': certificate(None, 90),
            'expired': certificate(['localhost', '127.0.0.1'], -2), 'damaged': b'no PEM'}


class Store:
    """The saved relay registration."""

    def load(self):
        if NOW.relay == 'untrusted':
            raise relay.RelayStoreError('the relay folder is not private')
        return SimpleNamespace(name='k3x7q2mbn5vd', **NOW.relay) if NOW.relay else None

    def certificate(self, name):
        return 'a certificate' if NOW.relay_certificate else None


class Known:
    """A module as another system or installation would show it."""

    def __init__(self, module, **values):
        self.module, self.values = module, values

    def __getattr__(self, name):
        return self.values[name] if name in self.values else getattr(self.module, name)


def install_path(kind, scheme=None):
    if scheme is not None:
        raise KeyError(scheme)
    return str(NOW.prefix / ('bin' if kind == 'scripts' else ''))


def private_folder(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)


def write_private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


def read_private(path, *, limit):
    return path.read_bytes()[:limit + 1] if path.exists() else None


class WindowsStore:
    def __init__(self, vault):
        self.vault = vault

    def check_location(self, keyfile):
        for path in (self.vault, keyfile):
            if path is not None and not path.is_file():
                raise FileNotFoundError(path)
            if path is not None and path.stat().st_mode & 0o077:
                raise PermissionError(f'{path.name} is not private')
        return 'the folder is on a network drive' if 'network' in str(self.vault) else None


def module(name, **values):
    made = ModuleType(name)
    vars(made).update(values)
    sys.modules[name] = made
    return made


relay.RelayStore = Store
relay.default_directory = lambda: Path('/nonexistent')
client_trust.load = lambda *args, **options: None
extension_host.detected_firefox_package = lambda: 'native'
extension_host.windows_registered_manifest = lambda browser: None
extension_host.check_python = lambda *args, **options: None
launch_agent.require_private_acl = lambda fd: None
setup_cli.sysconfig = SimpleNamespace(get_path=install_path)
module('pywintypes', error=type('error', (Exception,), {}))
setup_cli.windows_store = module('akdbx.windows_store', WindowsVaultStore=WindowsStore)
setup_cli.windows_security = module('akdbx.windows_security', read_private_optional=read_private,
                                    ensure_private_directory=private_folder, replace_private=write_private)
os.fsync = lambda fd: None


class Failure:
    """The status request ends with an error of this name."""

    def __init__(self, name):
        self.error = {'FileNotFoundError': FileNotFoundError, 'ConnectionRefusedError': ConnectionRefusedError, 'ValueError': ValueError,
                      'PermissionError': PermissionError, 'TimeoutError': TimeoutError}[name]


class Computer:
    def __init__(self, folder, scenario):
        global NOW
        NOW = self
        self.folder, self.platform = folder, scenario['platform']
        self.home, self.prefix, self.vaults = folder / scenario['home'], folder / 'prefix', folder / 'vaults'
        for name in ('.config', '.local', '.claude', '.codex'):
            private_folder(self.home / name)
        for name in ('bin', 'share/akdbx/skills/akdbx', 'lib/akdbx'):
            private_folder(self.prefix / name)
        self.write(self.prefix / 'share/akdbx/skills/akdbx/SKILL.md', b'skill')
        self.write(folder / 'checkout/skills/akdbx/SKILL.md', b'skill')
        self.write(self.vaults / 'vault.kdbx', b'synthetic encrypted vault')
        self.write(self.vaults / 'other vault $x.kdbx', b'synthetic encrypted vault')
        self.write(self.vaults / 'network.kdbx', b'synthetic encrypted vault')
        self.write(self.vaults / 'vault', b'synthetic encrypted vault')
        self.write(self.vaults / 'key', b'synthetic key')
        (self.vaults / 'link.kdbx').symlink_to(self.vaults / 'vault.kdbx')
        for name, data in certificates().items():
            self.write(folder / 'tls' / (name + '.pem'), data)
        setup_cli.__file__ = str(self.prefix / 'lib/akdbx/setup_cli.py')
        self.runner = test_setup.Runner({'schtasks': self.schtasks, 'launchctl': self.launchctl, 'mkcert': self.mkcert,
                                         'akdbx-browser-import': self.browser_import})
        self.relay, self.relay_certificate, self.task, self.loaded, self.authority = None, True, None, False, False
        system = {'linux': 'linux', 'macos': 'darwin', 'windows': 'linux'}[self.platform]
        for part in (setup_cli, extension_host):
            part.sys = Known(sys, platform=system)

    @staticmethod
    def write(path, data, mode=0o600):
        private_folder(path.parent)
        path.write_bytes(data)
        path.chmod(mode)

    def local(self, text):
        return (text.replace('HOME', str(self.home)).replace('VAULTS', str(self.vaults)).replace('TLS', str(self.folder / 'tls'))
                .replace('BASE', str(self.folder)))

    def prepare(self, step):
        self.environment = {'HOME': str(self.home), 'PATH': '/usr/bin:/bin', 'XDG_RUNTIME_DIR': str(self.folder / 'run'),
                            **{name: self.local(value) for name, value in step['environment'].items()}}
        if self.platform == 'windows':
            self.environment |= {'LOCALAPPDATA': str(self.home / 'Local'), 'ProgramFiles': str(self.home / 'Programs')}
        os.environ.clear()
        os.environ.update(self.environment)
        self.step = step
        self.failing, self.status, self.broker = step['failing'], step['status'], step['broker']
        for action, *values in step['changes']:
            with contextlib.suppress(OSError):  # another file is there
                getattr(self, 'change_' + action)(*values)

    def change_write(self, path, text, mode=0o600):
        path = Path(self.local(path))
        if not path.is_dir() and not path.is_symlink():
            self.write(path, self.local(text).encode(), mode)

    def change_mode(self, path, mode):
        path = Path(self.local(path))
        if path.exists():
            path.chmod(mode)

    def change_make(self, path):
        with contextlib.suppress(OSError):
            private_folder(Path(self.local(path)))

    def change_link(self, path, target):
        path = Path(self.local(path))
        if not os.path.lexists(path):
            private_folder(path.parent)
            path.symlink_to(self.local(target))

    def change_remove(self, path):
        path = Path(self.local(path))
        if path.is_file() or path.is_symlink():
            path.unlink()

    def change_relay(self, value):
        self.relay = value

    def change_certificate(self, present):
        self.relay_certificate = present

    def change_task(self, text):
        self.task = text

    def change_loaded(self, value):
        self.loaded = value

    def change_authority(self, present):
        self.authority = present

    def change_enabled(self, value):
        self.runner.enabled = value

    # ----- the scripted tools

    def done(self, out='', code=0, err=''):
        return subprocess.CompletedProcess([], code, out, err)

    def schtasks(self, argv):
        if '/Query' in argv:
            return self.done(self.task) if self.task else self.done('', 1, 'ERROR: The system cannot find the file specified.')
        if '/Create' in argv:
            self.task = Path(argv[argv.index('/XML') + 1]).read_bytes().decode('utf-16')
        return self.done('SUCCESS')

    def launchctl(self, argv):
        path = self.home / 'Library/LaunchAgents/org.akdbx.broker.plist'
        if argv[1] == 'print':
            shown = {True: f'x = {{\n\tpath = {path}\n}}\n', 'another': 'x = {\n\tpath = /another\n}\n'}.get(self.loaded)
            return self.done(shown) if shown else self.done('', 113, 'Could not find service')
        self.loaded = True
        return self.done()

    def mkcert(self, argv):
        if argv[1] == '-CAROOT':
            root = self.folder / 'authority'
            if self.authority:
                self.write(root / 'rootCA.pem', b'')
            return self.done(f'{root}\n')
        self.write(Path(argv[2]), certificates()['both'], 0o600)
        self.write(Path(argv[4]), certificates()['key'], 0o600)
        return self.done()

    def browser_import(self, argv):
        if argv[1] == 'build-extension':
            Path(argv[2]).mkdir(mode=0o700)
            self.write(Path(argv[2]) / 'manifest.json', b'{}')
        else:
            self.write(browser_import.config_path(), b'{}')
        return self.done()

    def answer(self, argv, timeout, umask):
        argv = [str(word) for word in argv]
        python = str(self.prefix / 'bin/python')
        if argv[0] == str(self.prefix / 'bin/akdbx'):
            argv = [python, '-m', 'akdbx.cli', *argv[1:]]
        self.calls.append([*argv, f'({timeout} seconds, umask {umask})'])
        problem = next((found for part, found in self.failing.items() if part in ' '.join(argv)), None)
        if problem:
            self.runner.calls.append(([], {}))
            return self.done(*problem)
        if argv[0] == python and 'relay' in argv:
            self.relay = {'origin': RELAY, 'enabled': True}
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                return self.runner(argv)
        except Exception as error:  # the end of that program, not of the command that started it
            return self.done('', 1, f'{type(error).__name__}: {error}')

    def which(self, name):
        return f'/usr/bin/{name}' if name in self.step['which'] else None

    def request(self, origin):
        self.asked.append(origin)
        started = any('start' in argv or 'bootstrap' in argv or '/Run' in argv for argv in self.runner.commands())
        answer = self.status.pop(0) if self.status else None if not (started or self.step['running']) else self.broker
        if answer == 'moved':
            self.relay = {'origin': MOVED, 'enabled': True}
            answer = 'ValueError'
        if answer is None:
            answer = 'FileNotFoundError'
        if isinstance(answer, str):
            raise Failure(answer).error('synthetic')
        return dict(answer)

    def line(self):
        if not self.answers:
            raise EOFError
        return self.local(self.answers.pop(0))

    # ----- the questions of this implementation

    def ask_run(self, argv, timeout, umask):
        result = self.answer(argv, timeout, umask)
        return {'status': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}

    def ask_status(self, origin):
        try:
            return {'value': self.request(origin)}
        except (FileNotFoundError, ConnectionRefusedError):
            return {'failed': 'NotRunning'}
        except Exception as error:
            return {'failed': type(error).__name__}

    def ask_which(self, name):
        return self.which(name)

    def ask_line(self):
        try:
            return self.line() + '\n'
        except EOFError:
            return None

    @staticmethod
    def attempt(action, *arguments):
        try:
            value = action(*arguments)
            return {'value': list(value) if isinstance(value, bytes) else value}
        except Exception as error:
            return {'error': str(error)}

    def ask_host_state(self, browser, socket, launcher, manifest):
        where = extension_host.paths(browser)
        if self.platform == 'linux':
            assert [launcher, manifest] == [str(where['launcher']), str(where['manifest'])], (launcher, manifest, where)
        expected = extension_host.expected_launcher(browser, str(self.prefix / 'bin/python'), socket).encode()
        installed = (self.platform != 'windows' and extension_host._read_regular(where['launcher'], extension_host.LAUNCHER_LIMIT) == expected
                     and extension_host._owned_manifest(where['manifest'], where['launcher']))
        return {'launcher': str(where['launcher']), 'manifest': str(where['manifest']), 'installed': installed}

    def ask_extension_built(self, browser, folder):
        try:
            return all((Path(folder) / name).read_bytes() == data for name, data in extension_host.build_files(browser).items())
        except OSError:
            return False

    def ask_extension_archive(self, browser, signed):
        return extension_host.archive_name(browser, signed=signed)

    def ask_saved_relay(self):
        def load():
            config = Store().load()
            return config and {'name': config.name, 'origin': config.origin, 'enabled': config.enabled}
        return self.attempt(load)

    def ask_relay_certificate(self, name):
        return {'value': Store().certificate(name) is not None}

    def ask_capture_config(self):
        return str(browser_import.config_path())

    def ask_capture_matches(self, *values):
        return browser_import.registration_matches(*values)

    def ask_capture_manifest_exists(self, browser):
        return os.path.lexists(extension_host.linux_manifest_dir(browser) / (browser_import.HOST_NAME + '.json'))

    def ask_agent_configuration(self, argv, values):
        return self.attempt(launch_agent.configuration, argv, dict(values))

    def ask_agent_read(self, path):
        return self.attempt(launch_agent.read, Path(path))

    def ask_agent_install(self, path, data, previous):
        return self.attempt(launch_agent.install, Path(path), bytes(data), None if previous is None else bytes(previous))

    def ask_windows_vault(self, vault, keyfile):
        check = setup_cli.Setup.check_vault
        return self.attempt(check, SimpleNamespace(windows=True), Path(vault), None if keyfile is None else Path(keyfile))

    def ask_read_private(self, path, limit):
        return self.attempt(lambda: read_private(Path(path), limit=limit))

    def ask_private_folder(self, path):
        return self.attempt(private_folder, Path(path))

    def ask_replace_private(self, path, data):
        return self.attempt(write_private, Path(path), bytes(data))

    def ask_windows_user(self):
        return None

    # ----- one command

    def command(self, step, program):
        self.calls, self.asked, self.answers = [], [], list(step['answers'] or [])
        self.runner.calls.clear()
        self.status = list(step['status'])
        words = [*map(self.local, step['global']), 'setup', *map(self.local, step['words'])]
        try:
            args = PARSER.parse_args(words)
        except SystemExit:
            raise ValueError(f'the command line {words}') from None
        cli.resolve_unlock_origin(args)
        args.socket_explicit = args.socket is not None
        socket = str(self.folder / 'run/akdbx/akdbx.sock')
        args.socket = args.socket or Path(socket)
        if program:
            job = {'command': 'setup', 'words': words, 'environment': self.environment, 'home': str(self.home),
                   'program': str(self.prefix / 'bin/akdbx'), 'platform': self.platform, 'socket': socket,
                   'origin': args.unlock_origin if args.unlock_origin_explicit else None, 'interactive': step['answers'] is not None}
            code, out, err = program.run(job, self)
        else:
            out, err = io.StringIO(), io.StringIO()
            with crashes(), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = setup_cli.run(args, status=self.request, runner=lambda argv, timeout=120, umask=None: self.answer(argv, timeout, umask),
                                     which=self.which, ask=self.line, interactive=step['answers'] is not None,
                                     executable=str(self.prefix / 'bin/python'), sleep=lambda _: None,
                                     windows=self.platform == 'windows', home=self.home)
            out, err = out.getvalue(), err.getvalue()
            CODES[code] = CODES.get(code, 0) + 1

        def common(text):
            # The one program stands for the interpreter and its module, in units, login jobs, tasks and texts.
            text = re.sub(r'(prefix/bin/)python("?) "?-m"? "?akdbx\.cli"?(?=[ \n]|$)', r'\1akdbx\2', text)
            text = re.sub(r'(prefix/bin/)python(</string>)\s*<string>-m</string>\s*<string>akdbx\.cli</string>', r'\1akdbx\2', text)
            text = re.sub(r'(prefix/bin/)python(</Command>\s*<Arguments>)-m akdbx\.cli ', r'\1akdbx\2windows-background ', text)
            text = text.replace('prefix/bin/python"', 'prefix/bin/akdbx"')
            text = re.sub(r'Python [\d.]+; ', '', text)
            text = re.sub(r'\(JSONDecodeError: [^\n]*?\)(?=\n)', '(JSONDecodeError)', text)
            return re.sub(r'"python": "[\d.]+"', '"python": null', text).replace(str(self.folder), 'FOLDER')
        files = {}
        for path, values in files_below(self.folder, [r'^tls/', r'^authority']).items():
            if path.endswith('.xml') and len(values) > 1:
                values[1] = (self.folder / path).read_bytes().decode('utf-16')
            files[path] = [common(value) for value in values]
        return {'code': code, 'out': common(out), 'err': common(err), 'calls': [common(' '.join(call)) for call in self.calls],
                'asked': self.asked, 'answers left': len(self.answers), 'files': files}


# ----- random sequences

BROWSERS = ['helium', 'chrome', 'edge', 'chromium', 'brave', 'firefox']
FILES = ['VAULTS/vault.kdbx'] * 40 + ['VAULTS/other vault $x.kdbx', 'VAULTS/network.kdbx', 'VAULTS/link.kdbx', 'VAULTS/missing.kdbx', 'VAULTS/vault',
                                     'vaults/vault.kdbx', '~/vault.kdbx', 'VAULTS']
FOLDERS = ['HOME/addon', '~/addon', 'HOME/.local/share/akdbx/extension', 'HOME/.local/share/akdbx/extension-firefox', "HOME/it's an add-on",
           'addon', 'HOME/a/../addon']


def pair(chance):
    if chance.random() < .88:
        return ['--tls-cert', 'TLS/both.pem', '--tls-key', 'TLS/key.pem']
    found = [['--tls-cert', f'TLS/{chance.choice(["both", "name", "address", "none", "expired", "damaged", "missing"])}.pem'],
             ['--tls-key', f'TLS/{chance.choice(["key", "key", "key", "other key", "damaged", "missing"])}.pem']]
    return sum(found if chance.random() < .9 else found[:1], [])


def words(chance, platform, first):
    pick, found = chance.choice, []

    def maybe(share, *options):
        if chance.random() < share:
            found.extend(pick(options))
    if first or chance.random() < .3:
        found += ['--vault', pick(FILES)]
    maybe(.12, ['--keyfile', 'VAULTS/key'], ['--keyfile', 'VAULTS/missing'], ['--no-keyfile'], ['--keyfile', 'VAULTS/vault.kdbx'])
    if first or chance.random() < .3:
        if chance.random() < .85:
            found += pair(chance)
    maybe(.2, ['--create-cert'])
    maybe(.6, *[['--access', kind] for kind in ('local', 'tailscale', 'tailscale', 'relay', 'relay', 'tunnel', 'decrypting')])
    maybe(.4, ['--tailscale-name', 'node.tailnet.ts.net'], ['--tailscale-name', 'node.tailnet.ts.net'], ['--tailscale-name', 'Node.Tailnet.ts.net.'],
          ['--tailscale-name', 'a b'])
    maybe(.15, *[['--tailnet-port', port] for port in ('443', '8443', '10000', '9443', '0', '70000')])
    maybe(.1, *[['--local-port', port] for port in ('9444', '9555', '0', '70000')])
    maybe(.1, ['--relay-url', 'https://relay.test'])
    maybe(.6, ['--start-at-login'], ['--start-at-login'], ['--start-at-login'], ['--no-start-at-login'])
    maybe(.2, ['--ssh-agent'], ['--no-ssh-agent'])
    for _ in range(pick([0, 0, 1, 1, 2])):
        found += ['--browser', pick(BROWSERS)]
    maybe(.05, ['--no-extension'])
    maybe(.2, *[['--extension-dir', folder] for folder in FOLDERS])
    maybe(.03 if platform == 'macos' else .2, ['--cdp-profile', 'HOME/chrome profile'], ['--cdp-profile', '~/cdp'], ['--no-cdp'])
    maybe(.25, ['--capture-host'], ['--capture-host'], ['--no-capture-host'])
    maybe(.15, *[['--capture-browser', name] for name in BROWSERS[:-1]])
    maybe(.2, ['--capture-extension-id', 'a' * 32], ['--capture-extension-id', 'b' * 32])
    maybe(.1, ['--capture-dir', 'HOME/capture'], ['--capture-dir', '~/a "b"'])
    maybe(.3, ['--link-skill'], ['--link-skill'], ['--no-link-skill'])
    maybe(.1, ['--skill-dir', 'HOME/skills'], ['--skill-dir', '~/.claude/skills', '--skill-dir', 'HOME/x/y'])
    maybe(.1, ['--skill-source', 'BASE/checkout/skills/akdbx'], ['--skill-source', 'HOME/missing'])
    for _ in range(pick([0] * 8 + [1, 2])):
        found += ['--skip', pick(setup_cli.STAGES)]
    maybe(.15, ['--dry-run'])
    maybe(.4, ['--json'])
    return found


ANSWERS = [''] * 12 + ['y', 'y', 'yes', 'n', 'no', 'N', 'none', '1', '2', '3', '4', '5', '9', 'relay', 'tailscale', 'LOCAL', 'firefox', 'chrome, firefox',
                       'chrome,opera', 'node.tailnet.ts.net', '9443', '443', 'x', 'VAULTS/vault.kdbx', 'HOME/cdp', 'later', 'a' * 32, ' y ']


def saved(chance):
    """The saved answers of an earlier run, also of an older version."""
    values = {'version': '0.44.0'}
    for key, choices in {
        'vault': ['VAULTS/vault.kdbx', 'VAULTS/missing.kdbx', ''], 'keyfile': ['VAULTS/key'], 'access': ['local', 'relay', 'tailscale', 'other'],
        'tls_cert': ['TLS/both.pem'], 'tls_key': ['TLS/key.pem'], 'tailscale_name': ['saved.tailnet.ts.net'], 'tailnet_port': [443, 8443],
        'local_port': [9555], 'start_at_login': [True, False], 'browsers': [['firefox'], ['chrome'], ['chrome', 'opera'], []],
        'extension_dir': FOLDERS[:4], 'firefox_extension_dir': FOLDERS[:4], 'cdp_profile': ['HOME/cdp'], 'capture_host': [True],
        'capture_browser': ['edge'], 'capture_dir': ['HOME/capture'], 'capture_extension_id': ['c' * 32], 'link_skill': [True, False],
        'skill_dirs': [['HOME/skills'], []], 'ssh_agent': [True, False], 'unknown': [1],
    }.items():
        if chance.random() < .35:
            values[key] = chance.choice(choices)
    return json.dumps(values)


def changes(chance, platform, first):
    pick = chance.choice
    state = 'HOME/Local/akdbx/setup.json' if platform == 'windows' else 'HOME/.config/akdbx/setup.json'
    unit, agent = 'HOME/.config/systemd/user/akdbx.service', 'HOME/Library/LaunchAgents/org.akdbx.broker.plist'
    options = [
        ['write', state, saved(chance)], ['write', state, saved(chance)], ['write', state, saved(chance)], ['write', state, '[]'],
        ['write', state, '{}', 0o644], ['write', state, '"' + 'x' * 70000 + '"'], ['mode', 'HOME/.config/akdbx', 0o777], ['mode', 'HOME', 0o775],
        ['mode', 'HOME/.config/akdbx', 0o700], ['mode', 'HOME', 0o700], ['link', state, '/etc/passwd'], ['remove', state],
        ['mode', 'VAULTS', 0o770], ['mode', 'VAULTS', 0o700], ['mode', 'VAULTS/vault.kdbx', 0o644], ['mode', 'VAULTS/key', 0o640],
        ['mode', 'TLS/key.pem', 0o644], ['write', unit, 'another unit'], ['write', unit, '# akdbx-setup: an earlier one\n'], ['remove', unit],
        ['link', unit, '/dev/null'], ['link', 'HOME/.config/systemd/user/default.target.wants/akdbx.service', '../akdbx.service'],
        ['link', 'HOME/.config/systemd/user/graphical-session.target.wants/akdbx.service', '../akdbx.service'],
        ['write', agent, 'another job'], ['remove', agent], ['mode', agent, 0o666], ['loaded', True], ['loaded', False], ['loaded', 'another'],
        ['task', '<Task><RegistrationInfo><Description>another</Description></RegistrationInfo></Task>'], ['task', None], ['task', 'no XML'],
        ['relay', {'origin': RELAY, 'enabled': True}], ['relay', {'origin': RELAY, 'enabled': True}], ['relay', {'origin': RELAY, 'enabled': False}],
        ['relay', None], ['relay', 'untrusted'], ['certificate', False], ['certificate', True], ['authority', True], ['authority', True], ['enabled', True],
        ['enabled', False], ['link', 'HOME/.claude/skills/akdbx', 'BASE/prefix/share/akdbx/skills/akdbx'], ['link', 'HOME/.claude/skills/akdbx', '/etc'],
        ['make', 'HOME/.codex/skills/akdbx'], ['make', 'HOME/cdp'], ['write', 'HOME/capture/manifest.json', '{}'],
        ['write', 'HOME/addon/manifest.json', json.dumps({'key': extension_host.EXTENSION_KEY})],
        ['write', 'HOME/.local/share/akdbx/extension/manifest.json', json.dumps({'browser_specific_settings': {'gecko': {'id': 'akdbx@akdbx.org'}}})],
        ['write', 'HOME/.local/share/akdbx/extension/manifest.json', '[]'], ['link', 'HOME/addon', 'HOME/addon'],
        ['link', 'HOME/.local/share/akdbx/extension-firefox', 'HOME/addon'], ['write', 'HOME/.config/akdbx/browser-import.json', '{}'],
        ['write', 'HOME/Applications/Firefox.app/Contents/MacOS/firefox', ''], ['write', 'HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', ''],
        ['write', 'HOME/Programs/Mozilla Firefox/firefox.exe', ''], ['write', 'HOME/Local/Google/Chrome/Application/chrome.exe', ''],
        ['write', 'HOME/.local/share/flatpak/exports/bin/org.mozilla.firefox', ''],
    ]
    return [pick(options) for _ in range(pick([0, 1, 1, 2, 3]))]


def environment(chance, platform):
    found = {}
    for name, share, values in [
        ('DISPLAY', .6, [':7']), ('WAYLAND_DISPLAY', .3, ['wayland-1']), ('XDG_SESSION_TYPE', .3, ['wayland', 'x11']),
        ('XAUTHORITY', .2, ['HOME/.Xauthority']), ('XDG_CURRENT_DESKTOP', .2, ['Hyprland']), ('HYPRLAND_INSTANCE_SIGNATURE', .1, ['x']),
        ('XDG_CONFIG_HOME', .05, ['HOME/config', 'relative']), ('XDG_DATA_HOME', .05, ['HOME/data']), ('CHROME_CONFIG_HOME', .05, ['HOME/chrome-config']),
        ('AKDBX_UNLOCK_ORIGIN', .08, ['https://node.tailnet.ts.net:9443', 'https://variable.test/', 'https://localhost:9555', 'http://x', 'nothing']),
        ('AKDBX_LOCK_TIMEOUT', .1 if platform == 'macos' else 0, ['60', '15m', 'x']), ('USERDOMAIN', .5, ['PC']), ('USERNAME', .9, ['alice', 'a & b']),
    ]:
        if chance.random() < share:
            found[name] = chance.choice(values)
    return found


def scenario(chance):
    pick, steps = chance.choice, []
    platform = pick(['linux', 'linux', 'linux', 'macos', 'windows'])
    values = environment(chance, platform)
    for number in range(pick([1, 2, 3, 4])):
        interactive = chance.random() < .35
        found = words(chance, platform, number == 0)
        if not interactive and chance.random() < .97:
            found.append('--yes')
        broker = {'ok': True, 'locked': True, 'version': __version__, 'unlock_url': 'https://localhost:9443/?token=synthetic',
                  'fill_routes': ['cdp', 'extension'], 'default_fill_route': 'extension'}
        broker = pick([broker] * 5 + [{**broker, 'locked': False, 'extension_paired': True}, {**broker, 'unlock_blocked': True},
                                      {'ok': True, 'locked': True, 'relay': {'origin': RELAY}}, 'PermissionError', 'TimeoutError'])
        failing = {}
        if chance.random() < .15:
            failing[pick(['mkcert', 'relay', 'install', 'build', 'enable', 'start', 'daemon-reload', 'schtasks', 'bootstrap', 'build-extension',
                          'install-host', '/Create', '/Run', 'import-environment'])] = pick(
                [('', 1, 'synthetic failure\n'), ('', 3, ''), ('{"ok": false, "error": "a synthetic refusal"}', 1, ''), ('[1]', 1, 'x' * 400)])
        steps.append({
            'global': pick([[]] * 12 + [['--socket', 'BASE/run/own/akdbx.sock'], ['--socket', 'BASE/run/own/agentic-kdbx.sock'],
                                       ['--unlock-origin', 'https://node.tailnet.ts.net:9443'], ['--unlock-origin', 'https://node.tailnet.ts.net'],
                                       ['--unlock-origin', 'http://localhost'], ['--unlock-origin', 'https://localhost:9555/x']]),
            'words': found, 'answers': [pick(ANSWERS) for _ in range(pick([60, 60, 60, 60, 8]))] if interactive else None,
            'changes': changes(chance, platform, number == 0), 'environment': values if chance.random() < .9 else environment(chance, platform),
            'which': [name for name in ['systemctl'] * 8 + ['mkcert'] * 3 + ['tailscale', 'schtasks', 'google-chrome', 'firefox', 'helium-browser', 'brave']
                      if chance.random() < .35],
            'running': chance.random() < .2, 'broker': broker, 'failing': failing,
            'status': pick([[]] * 6 + [[None, None], ['ConnectionRefusedError', 'ValueError'], ['moved'], [None, 'moved'], ['ValueError', 'ValueError']]),
        })
    return {'platform': platform, 'home': pick(['home'] * 5 + ['ho me', "h'o$m%e", 'B\u00fcro']), 'steps': steps}

"""One akdbx program, one browser and one web site, all temporary, for end-to-end tests.

``AKDBX_PROGRAM`` is the program under test (one path, for example ``target/release/akdbx``), and
``AKDBX_TEST_BROWSER`` the Chromium browser. Everything that the program, the browser and the site read or write is
in one new private folder: the vault, the settings, the sockets and the browser profile. Nothing here opens a
display, a user's browser profile or a user's broker. The vault and all values in it are synthetic.
"""
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from devtools import DevTools, DevToolsError, Frame, Page
import pages

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WINDOWS, MACOS = os.name == 'nt', sys.platform == 'darwin'

MASTER_PASSWORD = 'synthetic master password'
USERNAME = 'synthetic.user@example.test'
PASSWORD = 'Synthetic-0nly!$`\\Aa Ω'
TOTP_KEY = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
SITE = 'https://login.example.test'


class Refused(Exception):
    """A command that ended with another status than 0."""

    def __init__(self, status, output, error):
        super().__init__(f'status {status}: {output}{error}')
        self.status, self.output, self.error = status, output, error


def program(name='akdbx'):
    """The program under test, or one of the small programs beside it."""
    end = '.exe' if WINDOWS else ''
    path = Path(os.environ.get('AKDBX_PROGRAM') or ROOT / 'target' / 'release' / f'akdbx{end}').absolute()
    if name != 'akdbx':
        path = path.with_name(name + end)
    if not path.is_file():
        raise SystemExit(f'{path} is missing: build akdbx, or set AKDBX_PROGRAM')
    return str(path)


def browser():
    given = os.environ.get('AKDBX_TEST_BROWSER')
    if given:
        return given
    if WINDOWS:
        candidates = [Path(os.environ[name], 'Google', 'Chrome', 'Application', 'chrome.exe')
                      for name in ('ProgramFiles', 'ProgramFiles(x86)') if name in os.environ]
    elif MACOS:
        candidates = [Path('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')]
    else:
        candidates = [Path(found) for found in map(shutil.which, ('google-chrome', 'chromium')) if found]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise SystemExit('a Chromium browser is necessary: set AKDBX_TEST_BROWSER')


def wait(condition, what, seconds=30):
    end = time.monotonic() + seconds
    while True:
        value = condition()
        if value:
            return value
        if time.monotonic() > end:
            raise AssertionError(f'timed out: {what}')
        time.sleep(0.05)


def free_port():
    import socket
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def private_folder():
    """A new folder for this user only, below folders that no other user can change."""
    parent = os.environ.get('LOCALAPPDATA') if WINDOWS else str(Path.home()) if MACOS else None
    if not WINDOWS:
        return Path(tempfile.mkdtemp(prefix='akdbx-e2e-', dir=parent)).resolve()
    folder = Path(parent).resolve() / f'akdbx-e2e-{secrets.token_hex(8)}'
    make_folder(folder)
    user = f'{os.environ["USERDOMAIN"]}\\{os.environ["USERNAME"]}'
    subprocess.run(['icacls', str(folder), '/inheritance:r', '/grant:r', f'{user}:(OI)(CI)F',
                    '*S-1-5-18:(OI)(CI)F'], check=True, stdout=subprocess.DEVNULL)
    return folder


def make_folder(path):
    """A new folder that is as private as its parent.

    On Windows, Python gives a folder with the mode 0700 an entry for "owner rights", which the program refuses.
    Without a mode the folder inherits the access list of its parent.
    """
    path.mkdir(**({} if WINDOWS else {'mode': 0o700}))


class Site:
    """The pages of every synthetic host name, over TLS on a loopback port."""

    def __init__(self, certificate, key):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                found = pages.page(self.headers.get('Host', ''), urlsplit(self.path).path)
                if found is None:
                    self.send_error(404)
                    return
                kind, body = found
                self.send_response(200)
                self.send_header('Content-Type', kind)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.server.server_port
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        # The handshake belongs to the thread of the connection: a browser opens connections that it does not use.
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True, do_handshake_on_connect=False)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Browser:
    """A headless browser with a new profile. The site's host names lead to the loopback server."""

    def __init__(self, profile, site_port, environment, *, extension=None):
        self.profile = profile
        if extension is not None:
            # The browser starts an unpacked extension again only in developer mode.
            make_folder(profile / 'Default')
            (profile / 'Default' / 'Preferences').write_text(
                json.dumps({'extensions': {'ui': {'developer_mode': True}}}), 'utf-8')
        self.log = open(profile.parent / 'browser.log', 'wb')
        command = [
            browser(), '--headless=new', f'--user-data-dir={profile}', '--remote-debugging-port=0',
            '--no-first-run', '--no-default-browser-check', '--disable-background-networking', '--disable-sync',
            '--disable-component-update', '--disable-gpu', '--no-proxy-server', '--window-size=1100,900',
            '--ignore-certificate-errors',
            '--host-resolver-rules=' + ','.join(f'MAP {host} 127.0.0.1:{site_port}' for host in pages.HOSTS)]
        if MACOS:
            command.append('--use-mock-keychain')
        if not WINDOWS and not MACOS:
            command.append('--disable-dev-shm-usage')
        if os.environ.get('AKDBX_TEST_BROWSER_NO_SANDBOX') == '1':
            command.append('--no-sandbox')
        # Google Chrome ignores the switch; Chrome for Testing, Edge and Chromium load the folder.
        command += (['--disable-extensions'] if extension is None else
                    [f'--load-extension={extension}', f'--disable-extensions-except={extension}',
                     '--disable-features=DisableLoadExtensionCommandLineSwitch'])
        options = {} if WINDOWS else {'umask': 0o077, 'start_new_session': True}
        self.process = subprocess.Popen([*command, 'about:blank'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=self.log, env=environment, **options)
        try:
            self.devtools = wait(self.connect, 'the browser opens its debugging port', 60)
        except AssertionError as error:
            self.process.kill()
            self.process.wait()
            self.log.close()
            raise AssertionError(f'{error}\n{self.messages()}') from None
        target = wait(lambda: [t for t in self.devtools.targets() if t['type'] == 'page'], 'the first tab')[0]
        self.page = Page(self.devtools, target['targetId'])

    def connect(self):
        if self.process.poll() is not None:
            raise AssertionError('the browser ended')
        try:
            port, path = (self.profile / 'DevToolsActivePort').read_text().split('\n')
            return DevTools(int(port), path)
        except (OSError, ValueError):
            return None

    def messages(self):
        return (self.profile.parent / 'browser.log').read_text('utf-8', 'replace')

    def tab(self, url):
        target = self.devtools.call('Target.createTarget', {'url': 'about:blank'})['targetId']
        page = Page(self.devtools, target)
        return page.open(url)

    def close(self):
        try:
            self.devtools.call('Browser.close')
        except (OSError, DevToolsError):
            pass
        try:
            self.process.wait(20)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.devtools.close()
        self.log.close()


class Labs(unittest.TestCase):
    """Test cases that share one lab with an open vault."""

    maxDiff = None
    options = {}

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(**cls.options)
        cls.addClassCleanup(cls.lab.close)
        cls.lab.unlock()

    def setUp(self):
        self.page = self.lab.page

    def refused(self, reason, action, *words, **options):
        """The action is refused, and the answer names the reason."""
        with self.assertRaises(Refused) as caught:
            action(*words, **options)
        self.assertIn(reason, caught.exception.output + caught.exception.error)
        return caught.exception


class Lab:
    """The folder with the vault, and what runs in it."""

    def __init__(self, *, serve=(), extension=False, folder=None):
        self.folder = folder or private_folder()
        self.broker = self.site = self.browser = None
        try:
            self.home = self.folder / 'home'
            make_folder(self.home)
            self.vault = self.folder / 'vault.kdbx'
            shutil.copyfile(HERE / 'vault.kdbx', self.vault)
            self.vault.chmod(0o600)
            self.certificate, self.key = self.folder / 'certificate.pem', self.folder / 'key.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj',
                            '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-keyout',
                            str(self.key), '-out', str(self.certificate)], check=True, capture_output=True)
            self.key.chmod(0o600)
            self.origin = f'https://localhost:{free_port()}'
            self.environment = self.make_environment()
            self.site = Site(self.certificate, self.key)
            profile = self.folder / 'profile'
            make_folder(profile)
            self.serve_arguments = [*serve]
            built = None
            if extension:
                built = self.folder / 'extension'
                self.run('extension', 'build', '--output', built)
                self.run('extension', 'install', '--browser', 'chrome', '--manifest-dir', profile / 'NativeMessagingHosts')
            else:
                # The default route of macOS is the extension.
                self.serve_arguments += ['--password-browser-profile', profile, '--card-browser-profile', profile,
                                         '--default-fill-route', 'cdp']
            self.start()
            self.browser = Browser(profile, self.site.port, self.environment, extension=built)
            self.page = self.browser.page
        except BaseException:
            self.close()
            raise

    def make_environment(self):
        """The variables of the session, with every folder of the user moved into the lab."""
        keep = ('PATH', 'LANG', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT', 'SYSTEMDRIVE', 'USERNAME', 'USERDOMAIN',
                'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'PROGRAMFILES', 'PROGRAMDATA')
        found = {name: value for name, value in os.environ.items() if name.upper() in keep}
        run = self.folder / 'run'
        make_folder(run)
        found.update(HOME=str(self.home), USERPROFILE=str(self.home), XDG_RUNTIME_DIR=str(run), TMPDIR=str(self.folder),
                     TEMP=str(self.folder), TMP=str(self.folder), DBUS_SESSION_BUS_ADDRESS='unix:path=/nonexistent')
        for name in ('config', 'state', 'data', 'cache'):
            found[f'XDG_{name.upper()}_HOME'] = str(self.home / name)
        if WINDOWS:
            # Chrome opens no debugging port when the profile of the user has no local application data.
            for name, part in (('APPDATA', 'Roaming'), ('LOCALAPPDATA', 'Local')):
                folder = self.home / 'AppData' / part
                folder.mkdir(parents=True)
                found[name] = str(folder)
        self.socket = rf'\\.\pipe\akdbx-{self.folder.name}' if WINDOWS else str(run / 'broker.sock')
        found['PYTHONIOENCODING'] = 'utf-8'
        return found

    def command(self, *words):
        # A computer can have a broker in an account of its own, whose settings name that account.
        own = [] if WINDOWS else ['--broker-uid', str(os.getuid())]
        return [program(), '--socket', self.socket, *own, '--unlock-origin', self.origin, *map(str, words)]

    def run(self, *words, given=None):
        done = subprocess.run(self.command(*words), env=self.environment, input=given, capture_output=True,
                              timeout=120, encoding='utf-8', stdin=subprocess.DEVNULL if given is None else None)
        for text in (done.stdout, done.stderr):
            for secret in (MASTER_PASSWORD, PASSWORD, TOTP_KEY):
                assert secret not in text, f'{words[0]} printed a secret'
        if done.returncode != 0:
            raise Refused(done.returncode, done.stdout, done.stderr)
        return done.stdout

    def akdbx(self, *words, **options):
        """The JSON answer of a command."""
        return json.loads(self.run(*words, **options))

    def start(self):
        """Start the broker, which waits locked."""
        self.broker_log = open(self.folder / 'broker.log', 'ab')
        words = ['serve', self.vault, '--tls-cert', self.certificate, '--tls-key', self.key, *self.serve_arguments]
        self.broker = subprocess.Popen(self.command(*words), env=self.environment, stdin=subprocess.DEVNULL,
                                       stdout=self.broker_log, stderr=self.broker_log)

        def ready():
            if self.broker.poll() is not None:
                raise AssertionError('the broker ended: ' + self.log())
            try:
                return self.akdbx('status')
            except Refused as error:
                self.last_error = error
                return None
        try:
            return wait(ready, 'the broker answers')
        except AssertionError:
            raise AssertionError(f'the broker does not answer: {self.last_error}\n{self.log()}') from None

    def log(self):
        return (self.folder / 'broker.log').read_text('utf-8', 'replace')

    def stop(self):
        if self.broker and self.broker.poll() is None:
            self.broker.terminate()
            try:
                self.broker.wait(20)
            except subprocess.TimeoutExpired:
                self.broker.kill()
                self.broker.wait()
                raise AssertionError('the broker did not stop when asked')
            finally:
                self.broker_log.close()

    def unlock(self, password=MASTER_PASSWORD):
        page = self.browser.tab(self.akdbx('status')['unlock_url'])
        page.type('input[type=password]', password)
        page.click('button[type=submit]')
        wait(lambda: not self.akdbx('status')['locked'], 'the vault is open')
        page.close()

    def handle(self, text, command='search'):
        """A new single-use handle of the only entry that the search finds."""
        [entry] = self.akdbx(command, text)['entries']
        return entry['handle']

    def pin(self, path, selector, *words, focus=None, host=SITE):
        """Open a page, put the focus in a field of its main frame, and pin the field. Returns the pin."""
        self.page.open(host + path)
        self.page.focus(focus or selector)
        return self.pin_here(selector, *words)

    def pin_here(self, selector, *words, command='pin-password-target', page=None, frame=None):
        page = page or self.page
        return self.akdbx(command, '--page-id', self.page.target, '--frame-id', frame or page.frame, '--selector',
                          selector, '--top-url', self.page.run('location.href'), *words)['target']

    tests = HERE.parent

    @staticmethod
    def computer_has_a_broker():
        """Whether the administrator named the broker of this user, in a file that every program here obeys."""
        folder = Path('/private/etc/akdbx' if MACOS else '/etc/akdbx')
        return not WINDOWS and (folder / f'client-{os.getuid()}.json').exists()

    def frame(self, origin):
        """The child frame of an origin, in the process of the page or in one of its own."""
        def found():
            for one in self.page.frames():
                if one['url'].startswith(origin):
                    return Frame(self.page, one['id'])
            for one in self.browser.devtools.targets():
                if one['type'] == 'iframe' and one['url'].startswith(origin):
                    return Page(self.browser.devtools, one['targetId'])
        frame = wait(found, f'the frame of {origin}')
        frame.wait('document.readyState === "complete"')
        return frame

    def totp(self, title, *pending):
        """Fill a one-time code in the site's code field. Near the end of a code the program asks to wait."""
        while True:
            target = self.pin('/code', '#code', '--mode', 'totp')
            try:
                self.akdbx('fill-totp', *pending, self.handle(title), '--target-url', SITE + '/code', '--target', target)
                return self.page.values()
            except Refused as error:
                delay = json.loads(error.output or '{}').get('retry_after')
                if not delay:
                    raise
                time.sleep(delay)

    def private_page(self, answer, fields):
        """Fill the form of a private page as the user does, send it, and wait until the vault has the entry."""
        page = self.browser.tab(answer['private_url'])
        for selector, value in fields.items():
            page.wait(f'document.querySelector({json.dumps(selector)}) !== null')
            if value is True:
                page.check(selector)
            elif page.run(f'document.querySelector({json.dumps(selector)}).tagName') == 'SELECT':
                page.run(f'document.querySelector({json.dumps(selector)}).value = {json.dumps(value)}')
            else:
                page.type(selector, value)
        page.click('button[type=submit]')
        try:
            wait(lambda: self.akdbx('write-status', answer['write_handle'])['state'] not in ('pending', 'saving'),
                 'the private page saves')
            return self.akdbx('write-status', answer['write_handle'])
        except AssertionError as error:
            raise AssertionError(f'{error}; the page shows {page.text()!r}') from None
        finally:
            page.close()

    def close(self):
        try:
            self.stop()
        finally:
            for part in (self.browser, self.site):
                if part:
                    part.close()
            for _ in range(50):
                # Processes of the browser can still write into the profile.
                shutil.rmtree(self.folder, ignore_errors=True)
                if not self.folder.exists():
                    break
                time.sleep(0.1)

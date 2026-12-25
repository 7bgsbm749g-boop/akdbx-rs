"""The fill extension: its files, its trust in one broker, and fills through the browser that it runs in.

Google Chrome does not load an extension from the command line. The tests need Chrome for Testing or Chromium.
"""
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from devtools import Page
from lab import MASTER_PASSWORD, PASSWORD, ROOT, SITE, WINDOWS, Labs, program, wait

RECORD = ROOT / 'tests' / 'fill_extension_fingerprint.json'


def fingerprint(folder):
    """SHA-256 over every built file except config.js, with line endings normalised."""
    digest = hashlib.sha256()
    for item in sorted(folder.iterdir(), key=lambda path: path.name):
        if item.name != 'config.js':
            data = item.read_bytes().replace(b'\r\n', b'\n')
            digest.update(item.name.encode() + b'\0' + hashlib.sha256(data).digest())
    return digest.hexdigest()


class ExtensionFiles(unittest.TestCase):
    def test_a_change_of_the_extension_changes_its_version(self):
        """After a change, raise "version" in crates/akdbx/assets/fill_extension/manifest.json (patch for a fix, minor
        for a feature, major for another protocol). Then run this test once with AKDBX_UPDATE_EXTENSION_FINGERPRINT=1
        to write the new record."""
        with tempfile.TemporaryDirectory() as folder:
            built = Path(folder, 'extension')
            subprocess.run([program(), 'extension', 'build', '--output', str(built)], check=True, capture_output=True)
            version = json.loads((built / 'manifest.json').read_text('utf-8'))['version']
            # The fourth number is a stamp of the contents, so a browser sees every other build as a new one.
            current = {'version': '.'.join(version.split('.')[:3]), 'sha256': fingerprint(built)}
        recorded = json.loads(RECORD.read_text('utf-8'))
        if current != recorded and os.environ.get('AKDBX_UPDATE_EXTENSION_FINGERPRINT') == '1':
            number = [tuple(map(int, one['version'].split('.'))) for one in (current, recorded)]
            self.assertGreater(*number, 'raise the version before you write the record')
            RECORD.write_text(json.dumps(current, indent=2) + '\n', 'utf-8')
            return
        self.assertEqual(current, recorded, 'the built extension changed: raise its version and write the record')


@unittest.skipIf(WINDOWS, 'the native host of Windows is registered for the whole user')
class Extension(Labs):
    options = {'extension': True}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.worker = cls.find_worker()
        cls.pair()

    @classmethod
    def find_worker(cls):
        devtools = cls.lab.browser.devtools
        origin = f"chrome-extension://{cls.lab.akdbx('status')['extension_id']}/"

        def found():
            return [one for one in devtools.targets() if one['type'] == 'service_worker' and one['url'].startswith(origin)]
        worker = Page(devtools, wait(found, 'the service worker of the extension')[0]['targetId'])
        wait(lambda: worker.run('typeof popupState') == 'function', 'the service worker runs its script')
        return worker

    @classmethod
    def popup(cls):
        devtools = cls.lab.browser.devtools
        cls.worker.run('chrome.action.openPopup()')

        def found():
            return [one for one in devtools.targets() if one['url'].endswith('/popup.html')]
        popup = Page(devtools, wait(found, 'the popup opens')[0]['targetId'])
        popup.wait('!document.getElementById("status").textContent.startsWith("Checking")')
        return popup

    @classmethod
    def pair(cls):
        """The user confirms the address of the broker in the popup, and pairs on the page of the broker."""
        try:
            wait(lambda: cls.worker.run('popupState()').get('propose_origin'), 'the extension reaches the broker')
        except AssertionError:
            if cls.lab.computer_has_a_broker():
                raise unittest.SkipTest('the administrator of this computer named another broker for browsers') from None
            raise
        before = cls.worker.run('popupState()')
        popup = cls.popup()
        cls.shown = popup.run('[document.getElementById("confirm").hidden, document.getElementById("pairing").hidden,'
                              ' document.getElementById("confirm-origin").textContent]')
        popup.run('document.getElementById("confirm-yes").click()')
        cls.after_script = cls.worker.run('popupState()')
        popup.click('#confirm-yes')
        popup.wait('!document.getElementById("pairing").hidden')
        code = popup.run('document.getElementById("code").textContent')
        popup.run('window.close()')
        state = cls.worker.run('popupState()')
        page = cls.lab.browser.tab(state['pairing_url'])
        cls.codes = (before['code'], code, page.text())
        page.type('#password', MASTER_PASSWORD)
        page.check('input[name=confirmed]')
        page.click('form button:not([type=button])')
        page.wait('document.querySelector("form") === null')
        cls.paired_text = page.text()
        page.close()
        cls.state = state

    def pin(self, path, selector, *words, host=SITE):
        self.page.open(host + path)
        found = self.lab.akdbx('list-password-frames', '--route', 'extension', '--top-url', host + path)
        self.page.focus(selector)
        return self.lab.akdbx('pin-password-target', '--route', 'extension', '--page-id', found['page_id'], '--frame-id',
                              found['main_frame_id'], '--top-url', host + path, '--selector', selector, *words)['target']

    def test_the_user_confirms_the_broker_and_pairs_with_the_master_password(self):
        self.assertEqual(self.shown, [False, True, self.lab.origin])
        self.assertIsNone(self.after_script['origin'], 'a click of a script confirmed the address')
        self.assertEqual(self.state['origin'], self.lab.origin)
        self.assertTrue(self.state['pairing_url'].startswith(self.lab.origin + '/extension/pair?token='))
        before, code, page = self.codes
        self.assertEqual(before, code)
        self.assertEqual(page.count(code), 1)
        self.assertIn('stays paired until the browser or the broker restarts', self.paired_text)
        [browser] = self.lab.akdbx('status')['extension_browsers']
        self.assertTrue(browser['paired'])
        self.assertEqual(browser['version_status'], 'current')

    def test_a_password_fills_through_the_extension_only_on_its_site(self):
        target = self.pin('/login', '#password')
        self.lab.akdbx('fill', self.lab.handle('Example login'), '--mode', 'password', '--target', target)
        self.assertEqual(self.page.values(), {'password': PASSWORD})
        self.refused('"ok": false', self.lab.akdbx, 'fill', self.lab.handle('Example login'), '--mode', 'password',
                     '--target', target)
        target = self.pin('/login', '#password', host='https://evil.example.net')
        self.refused('"ok": false', self.lab.akdbx, 'fill', self.lab.handle('Example login'), '--mode', 'password',
                     '--target', target)
        self.assertEqual(self.page.values(), {})
        self.refused('"ok": false', self.pin, '/hidden', '#password')

    def test_a_shown_secret_is_read_through_the_extension(self):
        target = self.pin('/secret', '#secret', '--mode', 'read')
        answer = self.lab.akdbx('capture-secret', '--target', target, '--field', 'client_secret', '--title', 'Shown',
                                '--username', 'service', '--url', SITE + '/', '--group', 'Web', '--new')
        self.assertEqual((answer['state'], answer['capture_delivery']), ('saved', 'extension-dom-read-v1'))


if __name__ == '__main__':
    unittest.main()

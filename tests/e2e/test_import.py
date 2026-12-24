"""An authenticator key goes from a picture into the vault: in the private page, and through the browser program."""
import base64
import json
import struct
import subprocess
import unittest

from lab import MACOS, SITE, WINDOWS, Labs, program, wait

EXTENSION = 'chrome-extension://' + 'a' * 32 + '/'


class Import(Labs):
    def prepare(self, title):
        saved = self.lab.private_page(self.lab.akdbx('create-entry'), {
            '#title': title, '#group': 'Web', '#username': title.replace(' ', '-').lower(), '#password': 'synthetic',
            '#url': SITE + '/'})
        self.assertEqual(saved['state'], 'saved')
        [entry] = self.lab.akdbx('search', title)['entries']
        words = [word for name in ('title', 'username', 'url', 'group') for word in ('--' + name, entry[name])]
        return self.lab.akdbx('setup-totp', *words, '--', entry['handle'])

    def confirm(self, title, prepared, page):
        """The user chooses the account that the broker found, and gives a code to the site."""
        page.wait('document.querySelector("input[name=choice]") !== null')
        self.assertIn('synthetic-account', page.text())
        self.assertNotIn('GEZDGNBV', page.run('document.documentElement.outerHTML'))
        page.click('input[name=choice]')
        page.click('input[name=confirmed]')
        page.click('form button:not([type=button])')
        wait(lambda: self.lab.akdbx('write-status', prepared['write_handle'])['state'] == 'saved', 'the key is saved')
        page.close()
        self.assertRegex(self.lab.totp(title)['code'], r'\A[0-9]{6}\Z')

    def test_a_picture_file_in_the_private_page(self):
        prepared = self.prepare('Picture file')
        self.page.open(SITE + '/picture')
        picture = self.lab.folder / 'picture.png'
        picture.write_bytes(base64.b64decode(self.page.call('Page.captureScreenshot')['data']))
        page = self.lab.browser.tab(prepared['private_url'].replace('/totp?', '/totp/import?'))
        root = page.call('DOM.getDocument')['root']['nodeId']
        field = page.call('DOM.querySelector', {'nodeId': root, 'selector': '#images'})['nodeId']
        page.call('DOM.setFileInputFiles', {'nodeId': field, 'files': [str(picture)]})
        page.click('#decode')
        page.wait('document.querySelector("#message").textContent.includes("read privately")')
        page.click('form button:not([type=button])')
        self.confirm('Picture file', prepared, page)

    @unittest.skipIf(WINDOWS, 'the native host of Windows is registered for the whole user')
    def test_the_program_that_the_browser_starts(self):
        socket = self.lab.folder / 'run' / ('u' if MACOS else 'akdbx-unlock.sock')
        done = subprocess.run([program('akdbx-browser-import'), 'install-host', '--browser', 'chrome', '--origin',
                               self.lab.origin, '--socket', str(socket),
                               '--extension-id', 'a' * 32, '--manifest-dir', str(self.lab.folder / 'hosts')],
                              env=self.lab.environment, capture_output=True, encoding='utf-8')
        if done.returncode == 2 and self.lab.computer_has_a_broker():
            self.skipTest('the administrator of this computer named another broker for browsers')
        self.assertEqual(done.returncode, 0, done.stderr)
        [manifest] = [json.loads(path.read_text()) for path in (self.lab.folder / 'hosts').iterdir()]
        self.assertEqual((manifest['type'], manifest['allowed_origins']), ('stdio', [EXTENSION]))
        prepared = self.prepare('Browser program')
        uri = json.loads((self.lab.tests / 'synthetic_qr.json').read_text())['uri']

        def send(caller):
            message = json.dumps({'private_url': prepared['private_url'], 'source_url': SITE + '/picture',
                                  'payloads': [uri]}).encode()
            done = subprocess.run([manifest['path'], caller], input=struct.pack('<I', len(message)) + message,
                                  env=self.lab.environment, capture_output=True, timeout=60, check=True)
            size, = struct.unpack('<I', done.stdout[:4])
            self.assertEqual(len(done.stdout), size + 4)
            return json.loads(done.stdout[4:])
        self.assertFalse(send('chrome-extension://' + 'b' * 32 + '/')['ok'])
        self.assertEqual(send(EXTENSION), {'ok': True, 'state': 'awaiting-private-confirmation'})
        review = prepared['private_url'].replace('/totp?', '/totp/review?')
        self.confirm('Browser program', prepared, self.lab.browser.tab(review))


if __name__ == '__main__':
    unittest.main()

"""Secrets that a site shows once go from the page into the vault."""
import json
import unittest

from lab import SITE, Labs

SHOWN_SECRET = 'synthetic-shown-once-0123456789abcdef'


class Capture(Labs):
    def entry(self, title, search=None):
        [entry] = self.lab.akdbx('search', search or title)['entries']
        words = [word for name in ('title', 'username', 'url', 'group') for word in ('--' + name, entry[name])]
        return entry['handle'], words

    def new_login(self, title):
        saved = self.lab.private_page(self.lab.akdbx('create-entry'), {
            '#title': title, '#group': 'Web', '#username': title.replace(' ', '-').lower(), '#password': 'synthetic',
            '#url': SITE + '/'})
        self.assertEqual(saved['state'], 'saved')

    def code(self, title, *pending):
        self.assertRegex(self.lab.totp(title, *pending)['code'], r'\A[0-9]{6}\Z')

    def enroll(self, title, path, selector, *kind):
        """Read a setup key as the pending one, fill its code in the site's page, and keep it."""
        self.new_login(title)
        target = self.lab.pin(path, selector, '--mode', 'read', *kind)
        handle, words = self.entry(title)
        answer = self.lab.akdbx('capture-totp', '--target', target, *kind, '--handle', handle, *words)
        self.assertEqual((answer['state'], answer['totp_configured']), ('pending', False))
        self.code(title, '--pending')
        handle, words = self.entry(title)
        self.assertEqual(self.lab.akdbx('commit-totp', '--handle', handle, *words, '--site-accepted')['state'], 'saved')
        [entry] = self.lab.akdbx('search', title)['entries']
        self.assertTrue(entry['totp_configured'])
        self.code(title)

    def test_a_setup_key_in_text_gives_codes(self):
        self.enroll('Key in text', '/key', '#key')

    def test_a_setup_key_in_a_picture_gives_codes(self):
        self.enroll('Key in a picture', '/picture', '#picture', '--qr')

    def secret(self, title, target):
        return self.lab.akdbx('capture-secret', '--target', target, '--field', 'client_secret', '--title', title,
                              '--username', 'service', '--url', SITE + '/', '--group', 'Web', '--new')

    def test_a_shown_secret_is_saved_and_never_printed(self):
        answer = self.secret('Shown once', self.lab.pin('/secret', '#secret', '--mode', 'read'))
        self.assertEqual((answer['state'], answer['field'], answer['length']),
                         ('saved', 'client_secret', len(SHOWN_SECRET)))
        self.assertNotIn(SHOWN_SECRET, json.dumps(answer))
        found = self.lab.akdbx('search', 'Shown once')
        self.assertNotIn(SHOWN_SECRET, json.dumps(found))
        self.assertEqual(found['entries'][0]['captured_fields'], ['client_secret'])

    def test_a_changed_secret_is_not_read(self):
        target = self.lab.pin('/secret', '#secret', '--mode', 'read')
        self.page.run('document.querySelector("#secret").textContent = "synthetic-changed-after-the-pin-01234567"')
        self.refused('nothing saved', self.secret, 'Changed', target)
        self.assertEqual(self.lab.akdbx('search', 'Changed')['entries'], [])


if __name__ == '__main__':
    unittest.main()

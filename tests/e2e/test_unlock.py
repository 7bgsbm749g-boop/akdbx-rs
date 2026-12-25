"""The private unlock page, the lock, and a new start of the broker."""
import unittest

from lab import MASTER_PASSWORD, Lab, Labs, Refused


class Unlock(Labs):
    @classmethod
    def setUpClass(cls):
        cls.lab = Lab()
        cls.addClassCleanup(cls.lab.close)

    def setUp(self):
        super().setUp()
        if not self.lab.akdbx('status')['locked']:
            self.lab.akdbx('lock')

    def test_the_page_opens_the_vault_only_with_the_right_password(self):
        status = self.lab.akdbx('status')
        self.assertTrue(status['locked'])
        self.assertTrue(status['unlock_url'].startswith(self.lab.origin + '/'))
        self.refused('locked', self.lab.akdbx, 'search', 'Example')

        page = self.lab.browser.tab(status['unlock_url'])
        self.assertEqual(page.run('document.querySelectorAll("input[type=password]").length'), 1)
        page.type('input[type=password]', 'not the master password')
        page.click('button[type=submit]')
        page.wait('document.body.innerText.includes("Could not unlock the vault")')
        self.assertIn('2 attempts left', page.text())
        self.assertTrue(self.lab.akdbx('status')['locked'])
        self.assertEqual(page.value('input[type=password]'), '')

        page.type('input[type=password]', MASTER_PASSWORD)
        page.click('button[type=submit]')
        page.wait('document.body.innerText.includes("Vault unlocked")')
        self.assertFalse(self.lab.akdbx('status')['locked'])
        self.assertEqual(self.lab.akdbx('search', 'Example')['entries'][0]['title'], 'Example login')
        page.close()

        # The used link opens no second form.
        page = self.lab.browser.tab(status['unlock_url'])
        self.assertEqual(page.run('document.querySelectorAll("input[type=password]").length'), 0)
        page.close()

        self.lab.akdbx('lock')
        self.assertTrue(self.lab.akdbx('status')['locked'])
        self.refused('locked', self.lab.akdbx, 'search', 'Example')
        self.assertNotEqual(self.lab.akdbx('status')['unlock_url'], status['unlock_url'])

    def test_three_wrong_passwords_end_the_link(self):
        link = self.lab.akdbx('status')['unlock_url']
        page = self.lab.browser.tab(link)
        for left in ('2 attempts left', '1 attempt left', None):
            page.type('input[type=password]', 'not the master password')
            page.click('button[type=submit]')
            if left:
                page.wait(f'document.body.innerText.includes("{left}")')
        page.wait('document.querySelector("input[type=password]") === null')
        page.close()
        self.assertTrue(self.lab.akdbx('status')['locked'])

    def test_a_new_start_is_locked_and_forgets_handles(self):
        self.lab.stop()
        self.lab.start()
        self.lab.unlock()
        handle = self.lab.handle('Example login')
        self.lab.stop()
        with self.assertRaises(Refused):
            self.lab.akdbx('status')
        self.lab.start()
        self.assertTrue(self.lab.akdbx('status')['locked'])
        self.lab.unlock()
        target = self.lab.pin('/login', '#password')
        self.refused('"ok": false', self.lab.akdbx, 'fill', handle, '--mode', 'password', '--target', target)
        self.assertEqual(self.page.values(), {})

    def test_a_save_page_from_before_a_lock_saves_nothing(self):
        self.lab.unlock()
        page = self.lab.browser.tab(self.lab.akdbx('create-entry')['private_url'])
        for selector, value in {'#title': 'Too late', '#username': 'late', '#password': 'typed before'}.items():
            page.type(selector, value)
        self.lab.akdbx('lock')
        page.click('button[type=submit]')
        page.wait('document.querySelector("#password") === null || !document.querySelector("#password").value')
        page.close()
        self.lab.unlock()
        self.assertEqual(self.lab.akdbx('search', 'Too late')['entries'], [])


if __name__ == '__main__':
    unittest.main()

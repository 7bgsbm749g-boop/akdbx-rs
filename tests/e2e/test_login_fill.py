"""Saved logins, one-time codes and generated passwords in the pages of a real browser."""
import unittest

from lab import PASSWORD, SITE, USERNAME, Labs


class LoginFill(Labs):
    def events(self):
        return self.page.run('events')

    def test_a_password_fills_only_the_pinned_field(self):
        target = self.lab.pin('/login', '#password')
        answer = self.lab.akdbx('fill', self.lab.handle('Example login'), '--mode', 'password', '--target', target)
        self.assertEqual(answer['filled'], 'password')
        self.assertEqual(self.page.values(), {'password': PASSWORD})
        self.assertEqual(self.events(), ['password'])

    def test_a_login_fills_both_fields(self):
        target = self.lab.pin('/login', '#password', '--mode', 'login', '--username-selector', '#username',
                              focus='#username')
        self.lab.akdbx('fill', self.lab.handle('Example login'), '--mode', 'login', '--target', target)
        self.assertEqual(self.page.values(), {'username': USERNAME, 'password': PASSWORD})

    def test_a_username_fills_alone(self):
        target = self.lab.pin('/login', '#username', '--mode', 'username')
        self.lab.akdbx('fill', self.lab.handle('Example login'), '--mode', 'username', '--target', target)
        self.assertEqual(self.page.values(), {'username': USERNAME})

    def test_pins_and_handles_work_once(self):
        target, handle = self.lab.pin('/login', '#password'), self.lab.handle('Example login')
        self.lab.akdbx('fill', handle, '--mode', 'password', '--target', target)
        self.page.run('document.querySelector("#password").value = ""')
        self.refused('"ok": false', self.lab.akdbx, 'fill', self.lab.handle('Example login'), '--mode', 'password',
                     '--target', target)
        self.page.focus('#password')
        again = self.lab.pin_here('#password')
        self.refused('"ok": false', self.lab.akdbx, 'fill', handle, '--mode', 'password', '--target', again)
        self.assertEqual(self.page.values(), {})

    def test_another_site_gets_nothing(self):
        target = self.lab.pin('/login', '#password', host='https://evil.example.net')
        self.refused('"ok": false', self.lab.akdbx, 'fill', self.lab.handle('Example login'), '--mode', 'password',
                     '--target', target)
        self.assertEqual(self.page.values(), {})

    def test_a_pin_ends_when_the_page_or_the_field_changes(self):
        changes = {
            'another page': 'location.href = "/code"',
            'another field in its place': 'const old = document.querySelector("#password");'
                                          'old.replaceWith(old.cloneNode())',
            'a text field': 'document.querySelector("#password").type = "text"',
            'a hidden field': 'document.querySelector("#password").style.opacity = "0"',
            'another focus': 'document.querySelector("#other").focus()',
        }
        for name, script in changes.items():
            with self.subTest(name):
                target = self.lab.pin('/login', '#password')
                self.page.run(f'(() => {{ {script}; }})()')
                if 'location' in script:
                    self.page.wait('document.querySelector("#code") !== null')
                self.refused('"ok": false', self.lab.akdbx, 'fill', self.lab.handle('Example login'), '--mode',
                             'password', '--target', target)
                self.assertEqual(self.page.values(), {})

    def test_a_pin_names_why_it_is_refused(self):
        self.refused('field-hidden', self.lab.pin, '/hidden', '#password')
        self.page.open(SITE + '/login').focus('#other')
        self.refused('field-focus', self.lab.pin_here, '#password')

    def test_an_additional_address_opens_one_more_origin(self):
        login = 'https://auth.example.test'
        target = self.lab.pin('/login', '#password', host=login)
        self.refused('"ok": false', self.lab.akdbx, 'fill', self.lab.handle('Example login'), '--mode', 'password',
                     '--target', target)
        self.refused('"ok": false', self.lab.akdbx, 'add-url', '--url', 'https://evil.example.net/',
                     self.lab.handle('Example login'))
        self.lab.akdbx('add-url', '--url', login + '/', self.lab.handle('Example login'))
        try:
            target = self.lab.pin('/login', '#password', host=login)
            self.lab.akdbx('fill', self.lab.handle('Example login'), '--mode', 'password', '--target', target)
            self.assertEqual(self.page.values(), {'password': PASSWORD})
        finally:
            self.lab.akdbx('remove-url', '--url', login + '/', self.lab.handle('Example login'))

    def test_a_frame_of_the_same_site_fills_and_a_foreign_frame_does_not(self):
        address = ('--url', 'https://auth.example.test/')
        self.lab.akdbx('add-url', *address, self.lab.handle('Example login'))
        self.addCleanup(lambda: self.lab.akdbx('remove-url', *address, self.lab.handle('Example login')))
        for path, origin, filled in (('/framed', 'https://auth.example.test', True),
                                     ('/foreign', 'https://evil.example.net', False)):
            with self.subTest(origin):
                self.page.open(SITE + path)
                frame = self.lab.frame(origin)
                frame.focus('#password')

                def fill():
                    target = self.lab.pin_here('#password', '--frame-origin', origin, frame=frame.target)
                    return self.lab.akdbx('fill', self.lab.handle('Example login'), '--mode', 'password', '--target',
                                          target)
                if filled:
                    fill()
                    self.assertEqual(frame.values(), {'password': PASSWORD})
                else:
                    self.refused('"ok": false', fill)
                    self.assertEqual(frame.values(), {})

    def test_a_one_time_code_fills_the_code_field(self):
        filled = self.lab.totp('Example login')
        self.assertEqual(list(filled), ['code'])
        self.assertRegex(filled['code'], r'\A[0-9]{6}\Z')

    def test_a_generated_password_fills_both_fields_and_then_replaces_the_saved_one(self):
        words = {'title': 'Generated', 'username': 'generated@example.test', 'url': SITE + '/', 'group': 'Web'}
        words = [word for name, value in words.items() for word in ('--' + name, value)]
        answer = self.lab.akdbx('generate-entry', *words)
        chosen = {}
        for selector, kind in (('#new', 'password'), ('#again', 'confirmation')):
            if selector == '#new':
                self.page.open(SITE + '/signup')
            self.page.focus(selector)
            target = self.lab.pin_here(selector)
            self.lab.akdbx('fill-generated', answer['fill_handles'][kind], '--target-url', SITE + '/signup', '--target',
                           target)
            chosen[selector] = self.page.value(selector)
        self.assertEqual(chosen['#new'], chosen['#again'])
        self.assertGreaterEqual(len(chosen['#new']), 16)
        self.assertEqual(self.lab.akdbx('search', 'Generated')['entries'], [])
        self.lab.akdbx('commit-password', '--site-accepted', answer['write_handle'])

        target = self.lab.pin('/login', '#password')
        self.lab.akdbx('fill', self.lab.handle('Generated'), '--mode', 'password', '--target', target)
        self.assertEqual(self.page.value('#password'), chosen['#new'])


if __name__ == '__main__':
    unittest.main()

"""The private pages where the user saves logins, cards and identities, and what they put into other pages."""
import json
import unittest

from lab import SITE, Labs

CARD = {'#name': 'Synthetic Cardholder', '#number': '4111111111111111', '#month': '09', '#year': '2031', '#csc': '123'}
CARD_FRAME = 'https://js.stripe.com'


class PrivatePages(Labs):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        answer = cls.lab.akdbx('create-card', '--title', 'Synthetic card', '--group', 'Cards')
        cls.saved_card = cls.lab.private_page(answer, {**CARD, 'input[name=confirmed]': True})
        answer = cls.lab.akdbx('create-identity', '--title', 'Synthetic person', '--group', 'People')
        cls.saved_person = cls.lab.private_page(answer, {
            '#given-name': 'Alex', '#address-line1': '1 Example Street', '#postal-code': 'ZZ1 1ZZ',
            '#email': 'alex@example.test', 'input[name=confirmed]': True})

    def test_a_login_from_the_page_is_saved_in_the_chosen_group(self):
        answer = self.lab.akdbx('create-entry')
        self.assertEqual(answer['state'], 'pending')
        self.assertTrue(answer['private_url'].startswith(self.lab.origin + '/'))
        saved = self.lab.private_page(answer, {'#title': 'From the page', '#group': 'Web', '#username': 'page@example.test',
                                               '#password': 'typed "in" the page', '#url': SITE + '/'})
        self.assertEqual(saved['state'], 'saved')
        [entry] = self.lab.akdbx('search', 'From the page')['entries']
        self.assertEqual((entry['group'], entry['username'], entry['url']), ('Web', 'page@example.test', SITE + '/'))
        target = self.lab.pin('/login', '#password')
        self.lab.akdbx('fill', entry['handle'], '--mode', 'password', '--target', target)
        self.assertEqual(self.page.value('#password'), 'typed "in" the page')

    def test_a_saved_page_and_a_cancelled_page_show_no_form_again(self):
        answer = self.lab.akdbx('create-entry')
        self.lab.akdbx('cancel-write', answer['write_handle'])
        page = self.lab.browser.tab(answer['private_url'])
        self.assertIsNone(page.run('document.querySelector("#password")'))
        page.close()

    def test_the_password_can_be_shown_and_hidden(self):
        page = self.lab.browser.tab(self.lab.akdbx('create-entry')['private_url'])
        page.type('#password', 'synthetic')
        kinds = [page.run('document.querySelector("#password").type')]
        for _ in range(2):
            page.click('[aria-controls=password]')
            kinds.append(page.run('document.querySelector("#password").type'))
        self.assertEqual(kinds, ['password', 'text', 'password'])
        page.close()

    def test_the_card_page_shows_an_error_beside_the_field(self):
        answer = self.lab.akdbx('create-card', '--title', 'Wrong card', '--group', 'Cards')
        page = self.lab.browser.tab(answer['private_url'])
        for selector, value in {**CARD, '#number': '4111111111111112'}.items():
            page.type(selector, value)
        page.click('input[name=confirmed]')
        page.click('button[type=submit]')
        page.wait('document.querySelector("#number-error").textContent.trim() !== ""')
        page.close()
        self.assertEqual(self.lab.akdbx('write-status', answer['write_handle'])['state'], 'pending')
        self.assertEqual(self.lab.akdbx('search-cards', 'Wrong card')['entries'], [])

    def test_a_card_fills_the_shop_and_the_frame_of_its_processor(self):
        self.assertEqual(self.saved_card['state'], 'saved')
        found = self.lab.akdbx('search-cards', 'Synthetic card')
        self.assertNotIn(CARD['#number'], json.dumps(found))
        self.assertIn('1111', json.dumps(found))

        def fill(field, target, *words):
            handle = self.lab.handle('Synthetic card', 'search-cards')
            return self.lab.akdbx('fill-card', handle, '--field', field, '--target', target, *words)

        self.page.open(SITE + '/card')
        for selector, field, words in (('#number', 'cc-number', ()), ('#name', 'cc-name', ()), ('#csc', 'cc-csc', ()),
                                       ('#expiry', 'cc-exp', ('--format', 'MM/YY'))):
            self.page.focus(selector)
            fill(field, self.lab.pin_here(selector, '--field', field, '--frame-url', SITE + '/card',
                                          command='pin-card-target'), *words)
        self.assertEqual(self.page.values(), {'number': CARD['#number'], 'name': CARD['#name'], 'csc': '123',
                                              'expiry': '09/31'})

        self.page.open(SITE + '/shop')
        frame = self.lab.frame(CARD_FRAME)
        frame.focus('#n')
        fill('cc-number', self.lab.pin_here('#n', '--field', 'cc-number', '--frame-url', frame.run('location.href'),
                                            command='pin-card-target', frame=frame.target))
        self.assertEqual(frame.values(), {'n': CARD['#number']})

    def test_a_card_goes_to_no_other_field_or_frame(self):
        self.page.open(SITE + '/card')
        for selector in ('#plain', '#name'):
            self.page.focus(selector)
            self.refused('"reason": "token-', self.lab.pin_here, selector, '--field', 'cc-number', '--frame-url',
                         SITE + '/card', command='pin-card-target')
        self.page.open(SITE + '/foreign-card')
        frame = self.lab.frame('https://evil.example.net')
        frame.focus('#number')
        self.refused('card fill not started', self.lab.pin_here, '#number', '--field', 'cc-number', '--frame-url',
                     frame.run('location.href'), command='pin-card-target', frame=frame.target)
        self.assertEqual(frame.values(), {})

    def test_an_identity_fills_the_named_fields(self):
        self.assertEqual(self.saved_person['state'], 'saved')
        self.page.open(SITE + '/address')
        expected = {'given': ('given-name', 'Alex'), 'line1': ('address-line1', '1 Example Street'),
                    'postal': ('postal-code', 'ZZ1 1ZZ'), 'email': ('email', 'alex@example.test')}
        for name, (field, _) in expected.items():
            self.page.focus('#' + name)
            target = self.lab.pin_here('#' + name, '--field', field, '--frame-url', SITE + '/address',
                                       command='pin-identity-target')
            handle = self.lab.handle('Synthetic person', 'search-identities')
            self.lab.akdbx('fill-identity', handle, '--field', field, '--target', target)
        self.assertEqual(self.page.values(), {name: value for name, (_, value) in expected.items()})
        self.page.focus('#email')
        self.refused('token-conflict', self.lab.pin_here, '#email', '--field', 'tel', '--frame-url',
                     SITE + '/address', command='pin-identity-target')


if __name__ == '__main__':
    unittest.main()

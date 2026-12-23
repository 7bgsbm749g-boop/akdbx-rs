"""Every recorded page shape gives the same reason again when its field is pinned in a real browser."""
import json
import re
import unittest

from lab import ROOT, SITE, Labs
from page_shape_render import load, render

COMMANDS = {'card': 'pin-card-target', 'identity': 'pin-identity-target', 'code': 'pin-code-target',
            'username': 'pin-password-target', 'password': 'pin-password-target'}


class PageShapes(Labs):
    def test_every_record_is_free_of_values_and_gives_its_reason(self):
        records = sorted((ROOT / 'tests' / 'page_shapes').glob('*.json'))
        self.assertEqual({load(path)['request']['kind'] for path in records}, set(COMMANDS))
        for path in records:
            with self.subTest(path.name):
                text, record = path.read_text('utf-8'), load(path)
                self.assertNotIn('@', text)
                self.assertNotIn('"value"', text)
                self.assertIsNone(re.search('[0-9]{6,}', text))
                request = record['request']
                kind, selector = request['kind'], request['selector']
                self.page.open(SITE + '/empty')
                self.page.run('document.body.innerHTML = ' + json.dumps(render(record['shape'])))
                if record['shape']['focused']:
                    self.page.focus(selector)
                words = ['--mode', kind] if kind in ('username', 'password') else [
                    '--field', request['field'], '--frame-url', SITE + '/empty']
                if 'field_purpose' in request:
                    words += ['--field-purpose', request['field_purpose']]
                answer = self.refused('"reason"', self.lab.pin_here, selector, *words, command=COMMANDS[kind])
                self.assertEqual(json.loads(answer.output)['reason'], record['reasons'][0])


if __name__ == '__main__':
    unittest.main()

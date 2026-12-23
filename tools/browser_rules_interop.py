#!/usr/bin/env python3
"""Compare the browser pin rules, page scripts and request checks of both implementations.

Run it with the Python implementation on PYTHONPATH:
    python tools/browser_rules_interop.py target/debug/examples/browser_rules [count] [seed]
"""
import argparse
import copy
import itertools
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter

from akdbx import (browser_card, browser_code, browser_identity, browser_password, browser_slots, card_processor,
                   devtools_handoff, field_rules, page_shape, password_frames, processor_records, public_suffix)
from akdbx.target import TargetError

SCRIPTS = {**{name: getattr(browser_password, name) for name in (
    'TOTP_FIELD', 'CAPTURE', 'READ_CAPTURE', 'QR_CAPTURE', 'FOCUS_STATE', 'READ', 'FILL')},
    'READ_SELECTOR': browser_password.READ_SELECTOR.pattern, 'FIELD_RULES': field_rules.FIELD_RULES,
    'DIAGNOSE': field_rules.DIAGNOSE, 'DIGIT_BOXES': field_rules.DIGIT_BOXES, 'STYLE_GUARD': card_processor.STYLE_GUARD,
    'GUARD': card_processor.GUARD, 'PIN_SCRIPT': browser_card.PIN_SCRIPT, 'CODE_PIN_SCRIPT': browser_code.CODE_PIN_SCRIPT,
    'SHAPE_SCRIPT': page_shape.SCRIPT}

HOSTS = ['www.merchant.test', 'pay.merchant.test', 'merchant.test', 'js.stripe.com', 'JS.Stripe.com', 'm.stripe.com',
         'js.stripe.com.', 'js.stripe.com.evil.test', 'www.computop-paygate.com', 'a.github.io', 'b.github.io', 'github.io',
         'shop.co.uk', 'pay.shop.co.uk', 'evil.co.uk', '127.0.0.1', '10.0.0.1', '127.1', '[::1]', '[2001:DB8::1]', 'localhost',
         'pay.processor.test', 'other.processor.test', 'processor.test', 'xn--bcher-kva.example', 'a..b', '-a.test', 'a_b.test',
         'bücher.example', '*.processor.test', 'www.ck', 'x.ck', 'a.x.ck', 'city.kawasaki.jp', 'a.b.kawasaki.jp', '']
SCHEMES = ['https://'] * 12 + ['http://', 'HTTPS://', 'blob:https://', 'about:', 'data:', '//', '', 'https:']
USERS = [''] * 12 + ['user@', 'user:pw@', '@']
PORTS = [''] * 8 + [':443', ':444', ':8443', ':0', ':bad', ':65536', ':', ':0443']
RESTS = ['', '/', '/pay?x=1', '/pay#f', '?q', '#', '/a b', '/\\x', '/\x00', '/é', '/' + 'x' * 4100, '/' + 'x' * 5000]
APPROVED = [[], ['https://pay.processor.test'], ['https://pay.processor.test:8443'], ['https://a.github.io'],
            ['https://pay.shop.co.uk', 'https://pay.processor.test'], ['https://127.0.0.1']]


def refusal(function, *args):
    try:
        value = function(*args)
        return {'ok': sorted(value) if isinstance(value, set) else list(value) if isinstance(value, tuple) else value}
    except Exception as error:
        return {'refused': getattr(error, 'reason', None)}


def plain(function, *args):
    try:
        return function(*args)
    except Exception:
        return None


def relation(kind, address, top, frame, approved):
    request = dict(top_url=top, frame_url=frame, **({'address_processor': True} if address else {}))
    found = browser_card.checkout_relation(kind, request, approved)
    return [found, browser_card.relation_reason(kind, found)]


def records(text):
    try:
        return [[record['origin'] for record in part] for part in processor_records.parse(text)]
    except processor_records.RecordError as error:
        return str(error)


def sanitized(shape):
    shape = copy.deepcopy(shape)
    return [shape] if page_shape.sanitize(shape) else None


def slot_field(option, variable, caps, route):
    os.environ.pop(browser_slots.ENV, None)
    if variable is not None:
        os.environ[browser_slots.ENV] = variable
    fields, message = browser_slots.request_field(argparse.Namespace(browser_slot=option), caps, route)
    return [None if fields is None else fields.get('browser_slot'), message]


def slots(root, names):
    found = browser_slots.BrowserSlots(root)

    def profile(name):
        try:
            return str(found.profile(name))
        except browser_slots.SlotError as error:
            return str(error)
    return [found.names(), str(found.required()), [profile(name) for name in names]]


def port_file(text):
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, 'DevToolsActivePort'), 'w', encoding='utf-8', newline='') as file:
            file.write(text)
        os.chmod(file.name, 0o600)
        return plain(browser_password.endpoint, folder)


class Reached(Exception):
    pass


def reaches(send):
    seen = []

    def connector(profile):
        seen.append(profile)
        raise Reached()
    original, browser_password.CDP = browser_password.CDP, connector
    try:
        send(connector)
    except browser_slots.SlotError as error:
        return str(error)
    except Exception:
        pass
    finally:
        browser_password.CDP = original
    return bool(seen)


class Cards:
    profile, slots = '/nonexistent/profile', None
    approved = staticmethod(lambda: ())

    def __init__(self, connector):
        self.connector = connector


def passwords():
    return browser_password.BrowserPasswords('/nonexistent/profile')


FUNCTIONS = {
    'script': SCRIPTS.get, 'site': public_suffix.registrable_domain,
    'origin': lambda url, limit: card_processor.https_origin(url, limit=limit),
    'secure': lambda url: refusal(browser_card.secure_url, url), 'processor': card_processor.processor_origin,
    'covers': card_processor.approved_covers, 'address': card_processor.address_allowed, 'kind': card_processor.frame_kind,
    'relation': relation, 'card-url': lambda frame: refusal(card_processor.document_url, frame),
    'password-url': lambda frame: refusal(password_frames.document_url, frame),
    'keys': lambda kind, request: refusal(card_processor.checkout_keys, kind, request, browser_card.CardTargetError),
    'digit': lambda request: refusal(browser_identity.digit_spec, request), 'list': records, 'sanitize': sanitized,
    'slot-name': browser_slots.valid_name, 'slot-message': browser_slots.valid_message, 'slot-field': slot_field,
    'slots': slots, 'port-file': port_file,
    'selector': lambda text: len(text) <= browser_password.MAX_READ_SELECTOR
    and browser_password.READ_SELECTOR.fullmatch(text) is not None,
    'pin': lambda request: reaches(lambda _: passwords().pin(request)),
    'frames': lambda request: reaches(lambda _: passwords().frames(request)),
    'shape': lambda request: reaches(lambda connector: page_shape.capture(Cards(connector), request)),
}

ODD = [None, True, False, 0, 1, 1.0, 2, '', '1', 'x', 'x' * 129, 'é' * 4096, 'x' * 4097, [], {}, 'https://a.test/', 'https://a.test',
       'https://a.test:443', 'cc-number', 'tel', 'tel-national', 'bday', 'qr', 'text', 'read', 'login', 'current-password',
       'new-password', 'identity', 'card', 'code', 'a' * 64, 'A' * 64, 'slot1', 'slot0', '#field', 'input[value^="a"]', 8, 9]


class Cases:
    def __init__(self, rng):
        self.rng = rng

    def url(self):
        if self.rng.random() < .6:
            return 'https://' + self.rng.choice(HOSTS) + self.rng.choice(['', '/', '/pay?x=1#f', ':8443/', ':443'])
        return ''.join(self.rng.choice(part) for part in (SCHEMES, USERS, HOSTS, PORTS, RESTS))

    def text(self, pieces, most):
        return ''.join(self.rng.choice(pieces) for _ in range(self.rng.randrange(most + 1)))

    def changed(self, bases, optional):
        """A valid request with a few fields added, removed or replaced."""
        request = dict(self.rng.choice(bases))
        for _ in range(self.rng.choice([0, 0, 1, 1, 2, 3])):
            key = self.rng.choice([*request, *optional]) if request else 'mode'
            if self.rng.random() < .3:
                request.pop(key, None)
            elif key in optional and self.rng.random() < .6:
                request[key] = self.rng.choice(optional[key])
            else:
                request[key] = self.rng.choice(ODD)
        return request

    def frame(self):
        frame = {'url': self.rng.choice([self.url(), 'https://a.test/x#y', 'https://a.test/x', None, 1])}
        if self.rng.random() < .8:
            frame['urlFragment'] = self.rng.choice(['', '#', '#y', '#z', 'y', None, 1])
        if self.rng.random() < .05:
            del frame['url']
        return frame

    def node(self):
        rng = self.rng
        if rng.random() < .1:
            return rng.choice([None, 'target', 'other', 1, [], {}, {'attributes': None}, {'attributes': {}, 'style': []}])
        words = ['a', 'section-', 'cc-number', 'address-line1', 'ADDRESS-LINE1', 'tel', ' ', '\t', '\u00a0', '4', '٣', '²', '@', '-', 'Ⅷ', '12345', 'İ']
        styles = ['none', 'URL(https://a/?t=1)', 'url(x)', '1', 'ur l(', 'İurl(', 3, None]
        names = [*page_shape.ATTRIBUTES, 'value', 'aria-valuenow', 'autocomplete', 'autocomplete', 'maxlength', 'tabindex']
        return {'tag': 'input', 'attributes': {rng.choice(names): rng.choice([self.text(words, 5), '-5', '123456', '-', 7, None])
                                               for _ in range(rng.randrange(6))},
                **({'style': {rng.choice([*page_shape.STYLES, 'color']): rng.choice(styles) for _ in range(4)}} if rng.random() < .7 else {})}

    def shape(self):
        shape = {'matches': 1, 'target': self.node(), 'hit': self.node(), 'ancestors': [self.node() for _ in range(self.rng.randrange(3))],
                 'form': [self.node() for _ in range(self.rng.randrange(3))], 'viewport': [1, 2]}
        for key in list(shape):
            if self.rng.random() < .05:
                shape[key] = self.rng.choice(ODD)
            elif self.rng.random() < .05:
                del shape[key]
        return self.rng.choice([None, [], 1, 'x']) if self.rng.random() < .02 else shape

    def list(self):
        rng = self.rng
        signature = '-----BEGIN SSH SIGNATURE-----\n' + 'A' * rng.choice([39, 40, 100, 4000, 4001]) + '\n-----END SSH SIGNATURE-----'

        def record(stamp):
            made = {'origin': rng.choice(['https://a.test', 'https://b.test', 'https://c.test', 'https://d.test', 'https://A.test'])}
            if stamp == 'removed' or rng.random() < .5:
                made |= {stamp: rng.choice(['2026-01-02T03:04:05Z', '2026-01-02T03:04:06Z', '2026-01-02']), 'signature': signature}
            if rng.random() < .05:
                made[rng.choice(['x', 'added', 'removed', 'signature', 'origin'])] = rng.choice(ODD)
            return made
        document = {'version': 1, 'origins': [record('added') for _ in range(rng.randrange(4))],
                    'removed': [record('removed') for _ in range(rng.randrange(3))]}
        if rng.random() < .1:
            document[rng.choice(['version', 'origins', 'removed', 'x'])] = rng.choice([v for v in ODD if v is not True])
        return json.dumps(document) if rng.random() < .97 else '{'


def hosts():
    """Every rule of the public suffix list, and names one and two labels below it."""
    rules, exceptions = public_suffix._rules()
    for rule in sorted(rules | exceptions):
        for name in ({rule, rule.replace('*', 'x')} if '*' in rule else {rule}):
            yield from (name, 'a.' + name, 'b.a.' + name)


def messages():
    lists = ['slot1', 'slot1, slot12', 'none', 'run akdbx status to list them', 'slot0', 'slot1,slot2', '', 'slot1, ']
    texts = [str(browser_slots.BrowserSlots('/nonexistent').required()), str(browser_slots.BrowserSlots.not_running('slot1')),
             'browser slot unknown: slot3 (slots: none)', 'browser slot invalid: use a slot name such as slot1',
             'browser slot not supported: this broker has no --browser-profile-root; omit --browser-slot',
             'browser slot applies only to the cdp route; omit --browser-slot with --route extension',
             'browser slot window pins need Linux X11', devtools_handoff.MISSING, devtools_handoff.WINDOWS_CDP_REFUSAL,
             devtools_handoff.WINDOWS_MISSING, devtools_handoff.MACOS_MISSING, devtools_handoff.MACOS_UNAVAILABLE,
             devtools_handoff.MACOS_CDP_ONLY, 'other']
    for text in texts:
        yield from (text, text + '\n', ' ' + text, text[:-1], text.replace('.', 'x'), text.replace('slot1', 'slot100'))
        yield from (text.replace('none', names) for names in lists)


def cases(rng, count, root):
    make = Cases(rng)
    yield from (('script', name) for name in SCRIPTS)
    yield from (('site', host) for host in hosts())
    yield from (('slot-message', text) for text in messages())
    yield from (('slot-name', name) for name in [f'slot{n}' for n in range(-1, 101)] + ['slot', 'slot01', 'Slot1', 'slot1\n', 'slot١', ''])
    yield 'slots', root, ['slot1', 'slot2', 'slot3', 'slot5', 'x']
    yield 'slots', root + '/link', ['slot1']
    yield 'slots', root + '/../nonexistent', ['slot1']
    caps = [{}, {'browser_profile_root': '/x'}, {'browser_profile_root': '/x', 'browser_slot_protocol': 1}, {'browser_slot_protocol': 1},
            {'browser_profile_root': 1, 'browser_slot_protocol': 1}, {'browser_profile_root': '/x', 'browser_slot_protocol': True}]
    names = [None, '', 'slot1', 'slot0']
    yield from (('slot-field', *case) for case in itertools.product(names, names, caps, ['cdp', 'extension']))
    ids = dict(page_id='P', frame_id='F', top_url='https://a.test/', selector='#field')
    pin = dict(action='pin-password-target', password_protocol=1, **ids)
    pins = [pin | dict(mode=mode) for mode in ('password', 'username', 'totp')] + [
        pin | dict(mode='login', username_selector='#user'), pin | dict(mode='read', capture_protocol=1),
        pin | dict(mode='password', password_purpose='new-password'), pin | dict(mode='password', frame_protocol=1, frame_origin='https://a.test')]
    pin_fields = dict(password_purpose=['new-password', 'current-password'], allow_autocomplete_off=[True], frame_protocol=[1],
                      frame_origin=['https://a.test'], capture_protocol=[1], read_kind=['qr'], explain=[True], username_selector=['#u'],
                      mode=['read', 'login', 'password', 'totp', 'username'], browser_slot=['slot1'], extra=[1])
    frames = [dict(action='list-password-frames', password_protocol=1, frame_protocol=1, top_url='https://a.test/')]
    capture = dict(action='capture-page-shape', shape_protocol=1, frame_url='https://a.test/', field='cc-number', kind='card', **ids)
    digest = dict(frame_url='https://pay.a.test', frame_url_sha256='a' * 64)
    captures = [capture, capture | digest, capture | dict(kind='identity', field='tel', phone_digit=1, of_last=4),
                capture | dict(kind='identity', field='name', address_processor=True), capture | dict(field_purpose='cc-number'),
                capture | dict(kind='password', field='password'), capture | dict(frame_url='http://a.test/')]
    capture_fields = dict(field_purpose=['cc-number', 'tel', 'name', 'tel-national'], allow_autocomplete_off=[True], phone_digit=[1, 2, 4, 5],
                          of_last=[1, 2, 4, 8, 9], address_processor=[True], frame_url_sha256=['a' * 64], kind=list(page_shape.KINDS),
                          field=['tel', 'bday', 'name', 'tel-national'], browser_slot=['slot1'], extra=[1])
    selectors = ['a', '#a', '.b-c', '*', ' ', '>', ' > ', ':nth-child(2)', ':nth-of-type(10)', ':nth-child(0)', '[a]', ',', '1', ':not(a)', 'é', '\n', 'x' * 500]
    ports = ['1', '9222', '65535', '65536', '0', '01', '\n', '\r\n', '/devtools/browser/', '/devtools/page/', 'a-B9', 'a' * 80, '\n', ' ', '１']
    while count > 0:
        count -= 1
        url, other, approved = make.url(), make.url(), rng.choice(APPROVED)
        kind = rng.choice(['card', 'identity', 'code'])
        origin = card_processor.https_origin(other)
        yield 'origin', url, rng.choice([4096, 262144])
        yield 'secure', url
        yield 'processor', rng.choice([url, card_processor.https_origin(url) or url])
        yield 'address', url, other, approved
        yield 'kind', url, other, approved
        yield 'relation', kind, rng.random() < .3, url, other, approved
        if origin:
            yield 'covers', origin, approved
        yield 'site', rng.choice(['', 'a.', 'b.a.']) + rng.choice(HOSTS)
        yield 'card-url', make.frame()
        yield 'password-url', make.frame()
        request = make.changed(captures, capture_fields)
        # Every caller refuses a frame URL that is no text, before or after this check.
        if isinstance(request.get('frame_url', ''), str):
            yield 'keys', rng.choice(['card', 'identity', 'code', 'password', '']), request
        yield 'digit', make.changed(captures, capture_fields)
        yield 'list', make.list()
        yield 'sanitize', make.shape()
        yield 'selector', make.text(selectors, 6)
        yield 'port-file', rng.choice(ports) + '\n/devtools/browser/' + make.text(ports, 3)
        yield 'pin', make.changed(pins, pin_fields)
        yield 'frames', make.changed(frames, dict(page_id=['P'], browser_slot=['slot1'], extra=[1]))
        yield 'shape', make.changed(captures, capture_fields)


def main():
    program, count, seed = sys.argv[1], int((sys.argv + [3000])[2]), int((sys.argv + ['', 1])[3] or 1)
    with tempfile.TemporaryDirectory() as folder:
        root = os.path.join(os.path.realpath(folder), 'root')
        for name in ('slot10', 'slot2', 'slot1', 'slot0', 'other'):
            os.makedirs(os.path.join(root, name))
        os.symlink(root + '/slot1', root + '/slot5')
        os.symlink(root, root + '/link')
        calls = list(cases(random.Random(seed), count, root))
        output = subprocess.run([program], input='\n'.join(map(json.dumps, calls)) + '\n', capture_output=True, text=True, check=True)
        failures, tested = Counter(), Counter()
        for (name, *args), line in zip(calls, output.stdout.splitlines(), strict=True):
            expected, actual = plain(FUNCTIONS[name], *args), json.loads(line)
            tested[name] += 1
            if name == 'keys' and 'ok' in actual:
                actual['ok'].sort()
            if actual != expected or type(actual) is not type(expected):
                failures[name] += 1
                if failures[name] <= 5:
                    print(name, *(ascii(arg)[:400] for arg in args), f'\n   {ascii(actual)[:300]}\n   {ascii(expected)[:300]}')
        print(', '.join(f'{name}: {number}' for name, number in tested.items()))
        # Both answers of a yes-or-no rule must occur, or the comparison proves little.
        print(f'{len(calls)} calls, {failures.total()} differences')
    return failures.total() != 0


sys.exit(main())

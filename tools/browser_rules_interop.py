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
import socket
import subprocess
import sys
import tempfile
import threading
import types
from collections import Counter

from akdbx import (browser_card, browser_code, browser_identity, browser_password, browser_slots, card_processor,
                   devtools_handoff, field_rules, page_shape, password_frames, processor_records, public_suffix, reasons,
                   runtime)
from akdbx.target import TargetError

SCRIPTS = {**{name: getattr(browser_password, name) for name in (
    'TOTP_FIELD', 'CAPTURE', 'READ_CAPTURE', 'QR_CAPTURE', 'FOCUS_STATE', 'READ', 'FILL')},
    'READ_SELECTOR': browser_password.READ_SELECTOR.pattern, 'FIELD_RULES': field_rules.FIELD_RULES,
    'DIAGNOSE': field_rules.DIAGNOSE, 'DIGIT_BOXES': field_rules.DIGIT_BOXES, 'STYLE_GUARD': card_processor.STYLE_GUARD,
    'GUARD': card_processor.GUARD, 'PIN_SCRIPT': browser_card.PIN_SCRIPT, 'CODE_PIN_SCRIPT': browser_code.CODE_PIN_SCRIPT,
    'POPUP_PIN_SCRIPT': browser_identity.POPUP_PIN_SCRIPT, 'DIGIT_PIN_SCRIPT': browser_identity.DIGIT_PIN_SCRIPT,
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


MANAGERS = {'card': browser_card.BrowserCards, 'identity': browser_identity.BrowserIdentities,
            'code': browser_code.BrowserCodes}


def checkout_pin(kind, request, approved):
    """The refusal of a request, or `reached` when it comes to the browser."""
    def connector(profile):
        raise Reached()
    pins = MANAGERS[kind]('/nonexistent/profile', connector=connector)
    pins.approved = lambda: approved
    try:
        pins.pin(request)
    except Reached:
        return 'reached'
    except browser_slots.SlotError as error:
        return str(error)
    except Exception as error:
        return [getattr(error, 'reason', None), browser_card.pin_failure(error, kind)]


def card_port_file(text):
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, 'DevToolsActivePort'), 'w', encoding='utf-8', newline='') as file:
            file.write(text)
        os.chmod(file.name, 0o600)
        found = plain(browser_card.browser_endpoint, os.path.realpath(folder))
        # The port has no leading zeros in the other implementation.
        return found and re.sub('(?<=127.0.0.1:)0+', '', found)


def served(own, function, *args):
    """Run a function in a broker of the desktop user, or in one that serves another user."""
    runtime._client_uid = os.getuid() + 1000 if own else None
    try:
        return function(*args)
    finally:
        runtime._client_uid = None


def accept(request, count, default):
    fds = list(range(1000, 1000 + count))
    try:
        rest, passed = devtools_handoff.accept(request, fds, default)
    except devtools_handoff.HandoffRefused:
        return ['refused', len(fds)]
    if passed is not None:
        passed._fd = None  # No real descriptor.
    return [rest, passed is not None, len(fds)]


def take_lent(request, copies, default):
    def copy(connection, value):
        if not copies:
            raise OSError()
        return value
    sys.modules['akdbx.windows_rpc'] = types.SimpleNamespace(take_lent_handle=copy)
    fds = []
    try:
        return [devtools_handoff.take_lent(request, None, fds, default), len(fds)]
    except devtools_handoff.HandoffRefused:
        return ['refused', len(fds)]


def own_capabilities(own, *profiles):
    password, card, identity, code = profiles
    of = lambda profile: types.SimpleNamespace(profile=profile)
    return served(own, devtools_handoff.capabilities, types.SimpleNamespace(
        passwords=of(password), card_targets=of(card), identity_targets=of(identity), code_targets=of(code)))


def client_handoff(other, caps, payload, route):
    payload = dict(payload)
    try:
        found = devtools_handoff.client_handoff(os.getuid() + (1000 if other else 0), caps, payload, route)
    except devtools_handoff.Unavailable as error:
        return [str(error), payload]
    if found:
        found['handoff'].close()
    return [bool(found), payload]


def status_rules(caps):
    return [devtools_handoff.own_account(caps), devtools_handoff.broker_refuses_cdp(caps),
            devtools_handoff.broker_refuses_sinks(caps)]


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
    'checkout-pin': checkout_pin, 'card-port-file': card_port_file,
    'failure': lambda started, kind: browser_card.failure(started, kind=kind),
    'pin-failure': lambda reason, kind: browser_card.pin_failure(browser_card.CardTargetError(reason), kind),
    'manager-status': lambda kind, configured: MANAGERS[kind]('/x' if configured else None).capabilities(),
    'accept': accept, 'take-lent': take_lent, 'own-status': own_capabilities, 'status-rules': status_rules,
    'refusal': lambda own, action: served(own, devtools_handoff.refusal, action),
    'restrict': lambda own, caps: served(own, devtools_handoff.restrict, caps),
    'default-route': lambda own, route, configured: served(own, devtools_handoff.windows_default_route, route,
                                                           '/x' if configured else None),
    'client-handoff': client_handoff,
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


def handoffs(rng, root):
    """A request with a passed connection, and what the broker's status and the command line make of it."""
    ids = dict(page_id='P', frame_id='F', top_url='https://a.test/', selector='#field')
    actions = [*sorted(devtools_handoff.ACTIONS) * 3, 'search', 'pin-target', 7]
    paths = ['/devtools/browser/a-B9'] * 6 + ['/devtools/browser/', '/devtools/browser/' + 'a' * 81, '/devtools/page/a',
                                              '/devtools/browser/a\n', '/devtools/browser/é', 1, None]
    request = dict(action=rng.choice(actions), **ids)
    for key, chance, values in [('devtools_path', .85, paths), ('route', .5, ['cdp'] * 8 + ['extension', 'native', None, 1]),
                                ('mode', .5, ['read', 'read', 'password']), ('frame_origin', .4, ['https://a.test', None]),
                                ('devtools_handle', .1, [1, 500])]:
        if rng.random() < chance:
            request[key] = rng.choice(values)
    default = rng.choice(['cdp', 'extension'])
    yield 'accept', request, rng.choice([0, 1, 1, 1, 1, 2]), default
    handle = rng.choice([1, 500, 2**32 - 1, 2**32, 0, -1, True, 1.0, '500', None, 500, 500, 500])
    yield 'take-lent', request | dict(devtools_handle=handle), rng.random() < .8, default
    status = {name: rng.choice([True, False, 1, None, [], ['native', 'window', 'cdp'], ['extension'], 'x']) for name in rng.sample(
        ['native_field_modes', 'target_fill_modes', 'android_fill_modes', 'android_webview_modes', 'native_field_supported',
         'android_devices_configured', 'android_managed_emulators', 'android_generated_password', 'android_pending_totp',
         'target_slot_protocol', 'sms_fill_routes', 'other', 'cdp_handoff_protocol', 'broker_own_account',
         'windows_secret_sink_pipe'], 9)}
    yield 'restrict', rng.random() < .8, status
    yield 'status-rules', status
    profiles = [None, '/a/b', '/a/../c//d/', '/x/', '/']
    yield 'own-status', rng.random() < .8, *(rng.choice(profiles) for _ in range(4))
    caps = dict(cdp_handoff_protocol=rng.choice([1] * 16 + [2, True, None, 1.0]))
    place = root + '/' + rng.choice(['slot1', 'slot1', 'slot1', 'slot2', 'slot5', 'slot10', 'other', 'missing', 'slot2/../slot1'])
    if rng.random() < .4:
        caps['browser_profile_root'] = rng.choice([root, root, root, 'relative', 1, root + '/link'])
    if rng.random() < .8:
        caps['cdp_handoff_profiles'] = rng.choice([{action: rng.choice([place] * 5 + ['x', 1]) for action in actions[:6]}] * 5 + [[], None])
    request.pop('devtools_path', None)
    if rng.random() < .6:
        request['browser_slot'] = rng.choice(['slot1', 'slot2', 'slot5', 'slot7', 'slot0', '../slot1', 1])
    yield 'client-handoff', rng.random() < .9, caps, request, rng.choice(['cdp'] * 9 + ['extension'])


def cases(rng, count, root):
    make = Cases(rng)
    kinds = ['card', 'identity', 'code']
    yield from (('failure', started, kind) for started in (True, False) for kind in kinds)
    yield from (('pin-failure', reason, kind) for reason in [None, 'other', *reasons.REASONS] for kind in kinds)
    yield from (('manager-status', kind, configured) for kind in kinds for configured in (True, False))
    yield from (('refusal', own, action) for own in (True, False)
                for action in ['', 'ping', 'android-pair', *devtools_handoff.REFUSED, *devtools_handoff.ACTIONS])
    yield from (('default-route', *case) for case in itertools.product((True, False), ('cdp', 'extension'), (True, False)))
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
    checkouts = {
        kind: [dict(action=f'pin-{kind}-target', frame_url='https://a.test/', field=field, **{f'{kind}_protocol': 1}, **ids)
               for field in fields]
        for kind, fields in [('card', ['cc-number', 'cc-exp']), ('identity', ['tel', 'bday', 'tel-national']),
                             ('code', ['one-time-code', 'webhook-url'])]}
    checkout_fields = dict(
        field_purpose=['cc-number', 'cc-exp', 'tel', 'tel-national', 'one-time-code'], allow_autocomplete_off=[True],
        phone_digit=[1, 2, 4, 5], of_last=[1, 2, 4, 8, 9], address_processor=[True], frame_url_sha256=['a' * 64],
        field=[*browser_card.FILL_FIELDS, *browser_identity.WEB_FILL_FIELDS, *browser_code.FIELDS], browser_slot=['slot1'],
        extra=[1])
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
        yield 'card-port-file', rng.choice(ports) + rng.choice(['\n', '\r\n', '\r', '\x0b', '\x1c', '\n\n']) + (
            '/devtools/browser/' + make.text(ports, 3))
        request = make.changed(checkouts[kind], checkout_fields)
        if rng.random() < .6:
            request |= dict(top_url=url, frame_url=rng.choice([url, other]))
        yield 'checkout-pin', kind, request, approved
        yield from handoffs(rng, root)


def main():
    program, count, seed = sys.argv[1], int((sys.argv + [3000])[2]), int((sys.argv + ['', 1])[3] or 1)
    with tempfile.TemporaryDirectory() as folder:
        root = os.path.join(os.path.realpath(folder), 'root')
        for name in ('slot10', 'slot2', 'slot1', 'slot0', 'other'):
            os.makedirs(os.path.join(root, name))
        os.symlink(root + '/slot1', root + '/slot5')
        os.symlink(root, root + '/link')
        listener = socket.create_server(('127.0.0.1', 0), backlog=4096)
        port = listener.getsockname()[1]
        # Only an accepted connection proves the owner of a port. The connections stay open to the end.
        accepted = []
        threading.Thread(target=lambda: [accepted.append(listener.accept()) for _ in iter(int, 1)], daemon=True).start()
        with socket.create_server(('127.0.0.1', 0)) as closing:
            free = closing.getsockname()[1]
        for name, text, mode in [('slot1', f'{port}\n/devtools/browser/a-1', 0o600), ('slot2', f'{port}\n/devtools/browser/b', 0o622),
                                 ('slot10', f'{free}\n/devtools/browser/c', 0o600), ('other', f'{port}\r\n/devtools/browser/d\r\n', 0o600)]:
            os.chmod(os.path.join(root, name), 0o700)
            with open(os.path.join(root, name, 'DevToolsActivePort'), 'w', newline='') as file:
                file.write(text)
            os.chmod(file.name, mode)
        os.chmod(root, 0o700)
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

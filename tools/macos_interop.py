#!/usr/bin/env python3
"""Compare the macOS rules of both implementations on generated inputs. It runs on Linux: the calls of the system
libraries have stand-ins, so only the rules around them are compared.

Run it with the Python implementation:
    PYTHONPATH=.../src python tools/macos_interop.py target/debug/examples/macos_values [count] [seed]
"""
import copy
import ctypes
import collections
import json
import plistlib
import random
import subprocess
import sys
import types
from pathlib import Path

STATE = {}


class Node:
    def __init__(self, place):
        self.place = place

    def __eq__(self, other):
        return isinstance(other, Node) and other.place == self.place

    __hash__ = None


def part(node, name):
    return STATE['nodes'][node.place].get(name)


def given(value, absent=-25205):
    """The (error, value) pair of a stored value."""
    if value is None:
        return absent, None
    if isinstance(value, dict):
        if 'error' in value:
            return value['error'], None
        if 'node' in value:
            return 0, Node(value['node'])
    return 0, value


def axvalue(value, kind, _):
    name = {1: 'point', 2: 'size'}[kind]
    return (True, tuple(value[name])) if isinstance(value, dict) and name in value else (False, None)


def element_at(_, x, y, __):
    for place in STATE['screen']:
        if place['at'] == [x, y]:
            return given(place)
    return -25212, None


def children(node):
    error, value = given(part(node, 'children'))
    return error, value if value is None else [Node(place) for place in value]


def set_value(node, _, value):
    data = STATE['nodes'][node.place]
    if 'write' in data:
        return data['write']['error']
    count = min(len(value.encode('utf-16-le')) // 2, data.get('limit', 1 << 30))
    data['text'] = value
    if 'mask' in data:
        data['attributes']['AXValue'] = data['mask'] * count
    else:
        data['attributes']['AXNumberOfCharacters'] = count
    return 0


def text_range(node, _, span, __):
    error, value = given(part(node, 'text'), -25212)
    if value is not None:
        value = value.encode('utf-16-le')[:2 * span[1]].decode('utf-16-le', 'surrogatepass')
    return error, value


def stand_ins():
    services = types.ModuleType('HIServices')
    count = lambda node, *_: (lambda pair: (pair[0], pair[1] and len(pair[1])) if pair[1] != [] else (0, 0))(children(node))
    vars(services).update(
        kAXErrorSuccess=0, kAXErrorFailure=-25200, kAXErrorAttributeUnsupported=-25205, kAXErrorAPIDisabled=-25211,
        kAXErrorNoValue=-25212, kAXErrorParameterizedAttributeUnsupported=-25213, kAXValueCGPointType=1,
        kAXValueCGSizeType=2, kAXValueCFRangeType=4,
        AXUIElementCreateSystemWide=lambda: None, AXUIElementCreateApplication=lambda pid: Node(0),
        AXIsProcessTrusted=lambda: STATE['trusted'], AXUIElementSetMessagingTimeout=lambda *_: 0,
        AXUIElementCopyAttributeValue=lambda node, name, _: given(part(node, 'attributes').get(name)),
        AXUIElementIsAttributeSettable=lambda node, name, _: given((part(node, 'settable') or {}).get(name)),
        AXUIElementCopyParameterizedAttributeNames=lambda node, _: given(part(node, 'parameterized'), -25213),
        AXUIElementGetAttributeValueCount=count,
        AXUIElementCopyAttributeValues=lambda node, _, start, most, __: (0, children(node)[1][start:start + most]),
        AXUIElementGetPid=lambda node, _: (0, part(node, 'pid')), AXUIElementCopyElementAtPosition=element_at,
        AXUIElementSetAttributeValue=set_value, AXValueCreate=lambda _, span: span, AXValueGetValue=axvalue,
        AXUIElementCopyParameterizedAttributeValue=text_range)
    foundation = types.ModuleType('CoreFoundation')
    foundation.CFEqual = lambda left, right: left == right
    sys.modules.update(HIServices=services, CoreFoundation=foundation)


def process_info(pid, _, __, output, size):
    import os
    info = output._obj
    if STATE['identity'] is None:
        return 0
    info.pid, info.uid, info.ruid, info.svuid = pid, os.getuid(), os.getuid(), os.getuid()
    _, info.start_sec, info.start_usec = STATE['identity']
    return size


def process_path(_, output, __):
    output.value = STATE['identity'][0].encode()
    return len(output.value)


stand_ins()
real_library = ctypes.CDLL
ctypes.CDLL = lambda *_, **__: types.SimpleNamespace(proc_pidinfo=lambda: None, proc_pidpath=lambda: None)
from akdbx import launch_agent, macos, macos_acl, macos_fields  # noqa: E402
ctypes.CDLL = real_library
macos_fields._lib = types.SimpleNamespace(proc_pidinfo=process_info, proc_pidpath=process_path)

TEXTS = ['alice', '', 'pássword-🐈', 'e\u0301漢字', 'x' * 9, '🐈' * 4, 'x' * 65537, '🐈' * 32768, '🐈' * 32769]
CODES = [-25200, -25205, -25211, -25212, -25213, -25204, 0]
PROGRAMS = ['/Applications/Example.app/Contents/MacOS/Example'] * 9 + ['/Applications/Arc.app/Contents/MacOS/Arc']


def application(rng):
    window = {'pid': 7, 'children': [], 'attributes': {'AXRole': 'AXWindow', 'AXMinimized': False}}
    nodes, screen, parents = [{'pid': 7, 'attributes': {
        'AXRole': 'AXApplication', 'AXFrontmost': True, 'AXFocusedWindow': {'node': 1}}}, window], [], [1]
    fields = []
    for _ in range(rng.randrange(1, 9)):
        place, parent = len(nodes), rng.choice(parents)
        nodes[parent]['children'].append(place)
        attributes = {'AXParent': {'node': parent}, 'AXPosition': {'point': [10, 100 * place]},
                      'AXSize': {'size': [100, 20]}}
        node = {'pid': 7, 'children': [], 'attributes': attributes}
        nodes.append(node)
        kind = rng.choice(['group', 'group', 'image', 'plain', 'plain', 'search', 'secure', 'secure', 'area', 'shown', 'shown'])
        if kind == 'group':
            parents.append(place)
            attributes['AXRole'] = 'AXGroup'
            if rng.random() < .5:
                node['parameterized'] = ['AXOther']
            continue
        attributes['AXRole'] = {'image': 'AXImage', 'area': 'AXTextArea', 'shown': 'AXTextArea'}.get(kind, 'AXTextField')
        if kind == 'image':
            continue
        fields.append(place)
        screen.append({'at': [60, 100 * place + 10], 'node': place})
        node['settable'] = {'AXValue': kind != 'shown', 'AXSelectedText': False}
        node['text'] = rng.choice(TEXTS[:6])
        size = len(node['text'].encode('utf-16-le')) // 2
        if kind == 'secure':
            node['mask'] = rng.choice(['\uf79a', '\u200b', '\uf79a', 'x'])
            attributes.update(AXSubrole='AXSecureTextField', AXValue=node['mask'] * size)
        else:
            attributes['AXNumberOfCharacters'] = size
        if kind == 'search':
            attributes['AXSubrole'] = 'AXSearchField'
        if kind != 'shown':
            attributes['AXEnabled'] = True
        if rng.random() < .1:
            node['limit'] = 8
        if rng.random() < .05:
            node['write'] = {'error': rng.choice(CODES[:6])}
    if fields:
        nodes[0]['attributes']['AXFocusedUIElement'] = {'node': rng.choice(fields)}
    return {'trusted': True, 'identity': [rng.choice(PROGRAMS), 5, 6], 'nodes': nodes, 'screen': screen}


def change(rng, app):
    """One change of the application as a JSON pointer and a value."""
    kind = rng.randrange(12)
    if kind == 0:
        return rng.choice([('/trusted', False), ('/identity', None), ('/identity', [PROGRAMS[0], 5, 7]),
                           ('/identity', ['/x/Safari', 5, 6])])
    place = rng.randrange(len(app['nodes']))
    node = app['nodes'][place]
    if kind == 1:
        return f'/nodes/{place}/pid', 8
    if kind == 2 and isinstance(node.get('children'), list):
        return f'/nodes/{place}/children', rng.choice([[], node['children'][1:], {'error': rng.choice(CODES)}])
    if kind == 3 and 'parameterized' in node:
        return f'/nodes/{place}/parameterized', rng.choice([['AXConvertRelativeFrame'], {'error': rng.choice(CODES)}])
    if kind == 4 and 'settable' in node:
        name = rng.choice(['AXValue', 'AXSelectedText'])
        return f'/nodes/{place}/settable/{name}', rng.choice([True, False, {'error': rng.choice(CODES)}])
    if kind == 5 and 'text' in node:
        return f'/nodes/{place}/text', rng.choice(TEXTS[:6] + [{'error': rng.choice(CODES)}])
    if kind == 6 and app['screen']:
        spot = rng.randrange(len(app['screen']))
        return f'/screen/{spot}', {'at': app['screen'][spot]['at'], **rng.choice(
            [{'node': 1}, {'error': rng.choice(CODES)}])}
    name = rng.choice(list(node['attributes']))
    values = {'AXRole': ['AXTextField', 'AXTextArea', 'AXGroup', 'AXWebArea', 'AXHTMLContent', 'AXWindow'],
              'AXSubrole': ['AXSecureTextField', 'AXSearchField', 'AXOther'], 'AXNumberOfCharacters': [0, 3, -1, 65537, {'x': 1}],
              'AXSize': [{'size': [0, 5]}, {'size': [5, -1]}, {'point': [1, 1]}], 'AXValue': ['\uf79a\u200b', 'x', 5],
              'AXEnabled': [False, 0, 1, '', {'x': 1}], 'AXMinimized': [True, 1, 0], 'AXFrontmost': [False, 0, 1],
              'AXPosition': [{'point': [0, 0]}, {'size': [1, 1]}]}
    others = [{'node': rng.randrange(len(app['nodes']))}] if name in ('AXParent', 'AXFocusedWindow', 'AXFocusedUIElement') else []
    return f'/nodes/{place}/attributes/{name}', rng.choice(values.get(name, others) + [{'error': rng.choice(CODES)}])


def put(app, pointer, value):
    parts = pointer.split('/')[1:]
    for name in parts[:-1]:
        app = app[int(name) if isinstance(app, list) else name]
    app[int(parts[-1]) if isinstance(app, list) else parts[-1]] = value


def scenario(rng):
    app = application(rng)
    if rng.random() < .3:
        put(app, *change(rng, app))
    steps = [['scan']]
    count = sum(1 for node in app['nodes'] if 'settable' in node)
    steps += [['describe', index] for index in range(count)]
    for _ in range(rng.randrange(1, 7)):
        index = rng.randrange(max(count, 1))
        some = sorted({index, rng.randrange(max(count, 1))})
        steps.append(rng.choice([
            ['set', *change(rng, app)], ['describe', index], ['focus', some], ['check', some, index],
            ['check', [index], index], ['prepare', index, rng.choice(TEXTS)], ['write', index, rng.choice(TEXTS[:6])],
            ['write', index, rng.choice(TEXTS[:6])], ['read', index], ['scan']]))
    return {'app': app, 'steps': steps}


def run(case, seen):
    STATE.clear()
    STATE.update(copy.deepcopy(case['app']))
    session, known, results = None, {}, []
    for kind, *step in case['steps']:
        if kind == 'set':
            put(STATE, *copy.deepcopy(step))
            continue
        try:
            if kind == 'scan':
                session, known = None, {}
                session = macos_fields.scan(7)[0]
                results.append([len(session.controls)])
                seen['scan'] += 1
                continue
            indices = step[0] if isinstance(step[0], list) else step[:1]
            if session is None or any(index >= len(session.controls) for index in indices):
                results.append(None)
                continue
            if kind == 'check':
                if any(index not in known for index in indices):
                    results.append(None)
                    continue
                session.check(indices, tuple(known[index] for index in indices), step[1])
                results.append([])
            elif kind == 'describe':
                known[indices[0]] = session.describe(indices[0])
                results.append(list(known[indices[0]]))
            elif kind == 'focus':
                results.append([session.focus(indices)])
            elif kind == 'prepare':
                session.prepare(*step)
                results.append([])
            elif kind == 'write':
                session.write(*step, lambda: None)
                results.append([])
            else:
                results.append([session.read(indices[0])])
            seen[kind] += 1
        except macos_fields.AccessibilityRequired:
            results.append('accessibility')
        except Exception:
            # A text with half of a character stops the Python with another error, which its caller also refuses.
            results.append('unavailable')
    return results + [[node.get('text') for node in STATE['nodes']]]


def job(rng):
    text = lambda: ''.join(rng.choice('ab/ é🐈<>&"\'\t\n\r\x01' if rng.random() < .2 else 'ab/ é<&') for _ in range(rng.randrange(9)))
    return {'arguments': [text() for _ in range(rng.randrange(5))], 'environment': {text(): text() for _ in range(rng.randrange(4))}}


def configuration(case):
    try:
        data = launch_agent.configuration(case['arguments'], case['environment'])
    except ValueError as error:
        return str(error)
    return [data.decode(), plistlib.loads(data)]


def access(rng):
    bits = lambda count, some: sum(1 << rng.randrange(1, count) for _ in range(rng.randrange(some)))
    entry = lambda: [rng.choice([1, 1, 1, 2, 2, 0, 3]), rng.choice([None, 0, 450, 501]),
                     rng.choice([macos_acl.PASS, macos_acl.LIST, macos_acl.FILE, bits(21, 4)]), rng.choice([0, 0, 16, bits(9, 3)])]
    return {'entries': [entry() for _ in range(rng.randrange(4))], 'owners': [501, 450][:rng.randrange(3)]}


def verdict(case):
    entries = [macos_acl.Entry(*entry) for entry in case['entries']]
    found = macos_acl.outsider(entries, case['owners'])
    macos_acl.entries = lambda fd: entries
    try:
        macos_acl.require_read_only(0)
        read_only = True
    except PermissionError:
        read_only = False
    return [None if found is None else entries.index(found), read_only]


def program(rng):
    names = ['Safari', 'safari beta', 'Google Chrome', 'Arc', 'Archive', 'zen', 'Zendesk', 'Firefox Developer Edition', 'x', 'TOR BROWSER',
             'Opera GX', 'Example']
    name = lambda: rng.choice(names) + rng.choice(['.app', '.APP', '', '', '.appx', '.app.app'])
    return {'program': '/' + '/'.join(name() for _ in range(rng.randrange(1, 4)))}


def is_browser(case):
    STATE.clear()
    STATE['identity'] = [case['program'], 1, 1]
    try:
        macos_fields.identity(7)
        return False
    except macos_fields.TargetError:
        return True


def main():
    executable, count, seed = sys.argv[1], int((sys.argv + [20000])[2]), int((sys.argv + ['', 1])[3] or 1)
    rng, seen = random.Random(seed), collections.Counter()
    kinds = [('application', scenario, lambda case: run(case, seen)), ('launchd job', job, configuration),
             ('access list', access, verdict), ('program', program, is_browser),
             ('socket', lambda rng: {'socket': '/r/' + rng.choice(['s', 'u', 'U', 'akdbx.sock', 'ü', 'u.sock'])},
              lambda case: str(macos.macos_page_socket(Path(case['socket']))))]
    cases = [(name, make(rng), expect) for index in range(count) for name, make, expect in [kinds[index % 8 if index % 8 < 5 else 0]]]
    data = '\n'.join(json.dumps(case) for _, case, _ in cases) + '\n'
    output = subprocess.run([executable], input=data, stdout=subprocess.PIPE, text=True, check=True)
    totals, failures = collections.Counter(), collections.Counter()
    for (name, case, expect), line in zip(cases, output.stdout.splitlines(), strict=True):
        wanted, found = expect(case), json.loads(line)
        totals[name] += 1
        if wanted != found:
            failures[name] += 1
            if sum(failures.values()) <= 5:
                print(name, ascii(case)[:3000], f'\n   {ascii(found)[:600]}\n!= {ascii(wanted)[:600]}')
    print(f'{dict(totals)}, steps that succeeded {dict(seen)}, {sum(failures.values())} differences {dict(failures)}')
    return bool(failures)


sys.exit(main())

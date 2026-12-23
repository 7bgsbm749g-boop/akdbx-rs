"""Compare the texts and decisions for Windows with the Python release of akdbx, on any system.

    PYTHONPATH=PATH_TO_PYTHON_AKDBX/src python tools/windows_rules_interop.py [COUNT] [SEED]

The Python modules import pywin32, so this script gives them stand-ins that record the text of a security descriptor
or return a made-up one. COUNT is the number of random cases of each kind. All names and accounts are synthetic.
"""
import base64
import collections
import contextlib
import json
import random
import subprocess
import sys
import types
import warnings
from pathlib import Path, PureWindowsPath
from unittest import mock

warnings.simplefilter('ignore', DeprecationWarning)
ROOT = Path(__file__).resolve().parent.parent
COUNT = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
OWN, CLIENT = 'S-1-5-21-11-22-33-1001', 'S-1-5-21-11-22-33-1002'


class SystemFailure(Exception):
    winerror = 0


def module(name, **values):
    result = types.ModuleType(name)
    result.__dict__.update(values)
    sys.modules[name] = result
    return result


for name in ('win32api', 'win32file', 'win32process', 'win32pipe', 'win32event', 'winerror'):
    module(name, __getattr__=lambda attribute: mock.MagicMock(name=attribute))
module('pywintypes', error=SystemFailure, SECURITY_ATTRIBUTES=types.SimpleNamespace, OVERLAPPED=object)
module('win32con', INHERIT_ONLY_ACE=8, SYNCHRONIZE=0x100000, __getattr__=lambda name: 1)
module('ntsecuritycon', __getattr__=lambda name: 1)


class Descriptor:
    def __init__(self, text='', owner=None, entries=None):
        self.text, self.owner, self.entries = text, owner, entries

    def GetSecurityDescriptorDacl(self):
        return None if self.entries is None and not self.text else self

    def GetSecurityDescriptorOwner(self):
        return self.owner

    def GetAceCount(self):
        return len(self.entries)

    def GetAce(self, index):
        kind, flags, mask, sid = self.entries[index]
        return (kind, flags), mask, sid


texts = []


def convert(text, revision):
    texts.append(text)
    return Descriptor(text)


def convert_sid(text):
    """As Windows: a number of a SID has 32 bits, and its text has no leading zeros."""
    parts = text.split('-')
    if any(int(part) > 0xffffffff for part in parts[1:]):
        raise SystemFailure()
    return '-'.join([parts[0], *(str(int(part)) for part in parts[1:])])


current = Descriptor()
security_api = module(
    'win32security', ConvertStringSecurityDescriptorToSecurityDescriptor=convert, ConvertStringSidToSid=convert_sid,
    ConvertSidToStringSid=lambda sid: sid, GetSecurityInfo=lambda *_: current, SetSecurityInfo=lambda *_: None,
    ConvertSecurityDescriptorToStringSecurityDescriptor=lambda descriptor, *_: descriptor.text,
    ACCESS_ALLOWED_ACE_TYPE=0, ACCESS_DENIED_ACE_TYPE=1, SDDL_REVISION_1=1, SE_KERNEL_OBJECT=6, SE_FILE_OBJECT=1,
    OWNER_SECURITY_INFORMATION=1, DACL_SECURITY_INFORMATION=4, PROTECTED_DACL_SECURITY_INFORMATION=0x80000000)

from akdbx import broker_identity, client_trust, runtime, secrets_capture  # noqa: E402
from akdbx import sink_helper as sinks  # noqa: E402
from akdbx import windows_rpc as rpc  # noqa: E402
from akdbx import windows_security as security  # noqa: E402
from akdbx import windows_sinks  # noqa: E402
from akdbx import windows_store  # noqa: E402

security.current_identity = lambda: (OWN, 3)
rpc.current_identity = lambda: (OWN, 3)
windows_sinks.Path = PureWindowsPath
serving = [None]
runtime.client_sid = lambda: serving[0]


def shown(call):
    try:
        return {'ok': call()}
    except Exception as exc:
        return {'error': str(exc)}


def recorded(call):
    texts.clear()
    call()
    return texts[-1]


def agent_pipe(name):
    return rpc.pipe_name(rpc.pipe_name(name) + '-ssh')


def lent(call):
    global current
    current = Descriptor(call['list'])
    try:
        with security.lend_handles(call['sid']):
            return texts[-1]
    except PermissionError:
        return None


@contextlib.contextmanager
def served(client):
    serving[0] = client
    try:
        yield
    finally:
        serving[0] = None


def checked(call, check):
    global current
    current = Descriptor(owner=call['owner'], entries=call['entries'])
    with served(call.get('client')):
        def run():
            check()
            return True
        return shown(run)


def parsed_sinks(call):
    config = windows_sinks.parse_config(base64.b64decode(call['data']))
    return {'pipe': config['helper_pipe'], 'sinks': {name: sinks.sink_digest(sink)
                                                     for name, sink in config['sinks'].items()}}


def sink_file(call):
    before, written = base64.b64decode(call['data']), []
    quiet = contextlib.nullcontext
    stand_in = types.SimpleNamespace(
        trusted_directory=lambda path: quiet(), checked_handle=lambda path, **options: quiet(),
        read_private_optional=lambda path, limit: before,
        replace_private=lambda path, data, replace_existing: written.append(data))
    with mock.patch.object(windows_sinks, 'security', stand_in):
        windows_sinks.write({'path': 'C:\\app\\x.env', 'key': call['key']}, call['value'])
    return base64.b64encode(written[0] if written else before).decode()


def trust(call):
    with (mock.patch.object(security, 'read_machine_file', lambda path, limit: base64.b64decode(call['data'])),
          mock.patch.object(client_trust, 'windows_path', lambda: call['path'])):
        content = client_trust._load_windows()
    return [content['broker_sid'], str(content['socket']), str(content['capture_socket']), content['unlock_origin']]


def private(call):
    with served(call['client']):
        return recorded(lambda: security.private_attributes(directory=call['folder'], shared=bool(call['client'])))


ANSWERS = {
    'pipe': lambda call: shown(lambda: rpc.pipe_name(call['name'])),
    'capture-name': lambda call: shown(lambda: rpc.pipe_name(call['name'], capture=True)),
    'capture-pipe': lambda call: shown(lambda: str(rpc.capture_pipe(call['name']))),
    'agent-pipe': lambda call: shown(lambda: agent_pipe(call['name'])),
    'default-pipe': lambda call: str(rpc.default_pipe()),
    'fold': lambda call: windows_store.fold_name(call['name']),
    'identity': lambda call: broker_identity.file_name(call['name'], windows=True, default_pipe=call['default']),
    'private': private,
    'pipe-list': lambda call: recorded(lambda: security.pipe_attributes(call['client'], call['access'])),
    'guard': lambda call: recorded(lambda: security._guard_dacl(call['sid'], call['system'], call['user'])),
    'lent': lent,
    'check': lambda call: checked(call, lambda: vault_check(call)),
    'machine': lambda call: checked(call, lambda: security.check_machine_acl(None, ancestor=call['ancestor'])),
    'changeable': lambda call: checked(call, lambda: None) and changeable(call),
    'path': lambda call: shown(lambda: bool(windows_sinks.local_path(call['path']))),
    'sinks': lambda call: shown(lambda: parsed_sinks(call)),
    'sink-file': lambda call: shown(lambda: sink_file(call)),
    'trust': lambda call: shown(lambda: trust(call)),
}


def vault_check(call):
    with security.vault_files():
        security.check_acl(None, private=call['private'])


def changeable(call):
    with served(call['client']):
        return security.client_can_change(None)


def pick(*items):
    return random.choice(items)


def some(alphabet, low, high):
    return ''.join(random.choices(alphabet, k=random.randint(low, high)))


def pipe():
    name = some('abcXYZ019-', 1, 12) + pick('', '', '-ssh', '-capture', '-sinks')
    if random.random() < .15:
        name = 'a' * random.randint(145, 172) + pick('', '-capture')
    if random.random() < .15:
        name += pick('_', '\n', '.', ' ', 'é', '\\', '/')
    return pick(*['\\\\.\\pipe\\akdbx-'] * 9, '\\\\x\\pipe\\akdbx-', '\\\\.\\PIPE\\akdbx-', '\\\\.\\pipe\\other-',
                'akdbx-', '\\\\?\\pipe\\akdbx-') + name


def sid():
    return pick(OWN, CLIENT, 'S-1-5-18', 'S-1-5-32-544', security.TRUSTED_INSTALLER, 'S-1-1-0', 'S-1-5-11',
                'S-1-5-32-545')


def entries():
    if random.random() < .05:
        return None
    mask = lambda: pick(0x1F01FF, 0x1200A9, 0x100, 0x4, 0x2, 0x10000, 0x10000000, 0x40000000, 0x80000000, 0x116,  # noqa: E731
                        1 << random.randrange(32), random.getrandbits(32))
    return [[pick(0, 0, 0, 0, 0, 1, 5), pick(0, 0, 3, 8, 11, 16, 27), mask(), sid()]
            for _ in range(random.randint(0, 4))]


def windows_file():
    parts = [some('abAB01 .é', 1, 5) if random.random() < .7 else
             pick('CON', 'nul', 'Com1', 'COM0', 'lpt¹', 'COM10', 'aux.txt', 'conin$', 'CONOUT$.x', 'PRN .a', '..', '.', '',
                  'a:b', 'a?', 'a/b', 'a\x01', 'x.env', 'LPT9.env', 'CLOCK$', 'con.', 'a\x7f') for _ in range(random.randint(0, 3))]
    return pick(*['C:\\'] * 8, 'z:\\', 'C:', '\\\\h\\s\\', '1:\\', 'é:\\', '\\') + '\\'.join(parts)


def encoded(value):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=random.random() < .5)
    form = pick('utf-8', 'utf-8', 'utf-8', 'utf-8-sig', 'utf-16', 'utf-16-le', 'utf-16-be', 'utf-32', 'utf-32-le',
                'utf-32-be', 'latin-1')
    data = text.encode(form, errors='replace')
    if random.random() < .05:
        data = data[:random.randint(0, len(data))]
    return base64.b64encode(data).decode()


def origin():
    return pick('https://a.example', 'https://a.example:9443', 'https://a.example/', 'http://a.example', 'https://a.example/x',
                'https://u@a.example', '', 'https://a.example?x', None, 5, 'https://[::1]:8443', 'https://A.example:0')


def damaged(value, extra):
    """Change one place of an object now and then."""
    if random.random() < .5:
        key = pick(*value, 'more')
        if random.random() < .3:
            value.pop(key, None)
        else:
            value[key] = extra()
    return value


def junk():
    return pick(None, True, 1, 1.0, 2, '', 'x', [], {}, [1], pipe(), windows_file(), origin())


def sink_text():
    spec = lambda: damaged(dict(  # noqa: E731
        entry_origin=pick('https://a.example', 'https://a.example:9443', 'http://a.example', 'https://A.example'),
        field=pick('client_secret', 'secret:api_key', 'password', 'api-key', 'totp', 'x' * 80),
        path=pick('C:\\app\\x.env', windows_file()), key=pick('KEY', 'A_1', '1A', 'a-b', 'k' * 200)), junk)
    config = dict(version=pick(1, 1, 1, 1, 1, True, 1.0, 2),
                  helper_pipe=pick(*['\\\\.\\pipe\\akdbx-ann-sinks'] * 5, pipe()),
                  sinks={pick('app', 'App_1', 'a-b', 'x' * 65, 'é', '') + str(n): spec()
                         for n in range(pick(0, 1, 1, 2, 33))})
    text = json.dumps(damaged(config, junk) if random.random() < .3 else config, ensure_ascii=random.random() < .5)
    return base64.b64encode(pick(*[text.encode()] * 12, text.encode('utf-16'), text.encode('utf-8-sig'), text.encode()[:-1])).decode()


def sink_content():
    lines = [pick('A=1', 'KEY=old', 'KEY=', '# note', '', 'export KEY=x', 'B="q"', 'KEY =1', 'é=1', "C='", 'D=\\')
             for _ in range(random.randint(0, 4))]
    end = pick('\n', '\r\n')
    text = end.join(lines) + pick(end, '')
    if random.random() < .15:
        text += pick('\r', '\n', '\r\n', '\r\r\n', '\0', 'x\n')
    return base64.b64encode(pick(*[text.encode()] * 9, text.encode('latin-1') + b'\xff')).decode()


def trust_text():
    broker = pick(*[CLIENT] * 6, OWN, 'S-1-5-21-1-2-3', 'S-1-5-21-01-2-3-4', 'S-1-5-21-1-4294967296-3-4', 'S-1-5-18',
                  'S-1-5-21-1-2-3-4294967295', 'S-1-5-21-1-2-3-4\n', 'S-1-5-21-1-2-3-٤')
    value = dict(version=pick(1, 1, 1, 1, 1.0, True, 2, '1'), broker_sid=broker, pipe=pick('\\\\.\\pipe\\akdbx-iso', pipe()))
    if random.random() < .6:
        value['unlock_origin'] = origin()
    return encoded(damaged(value, junk) if random.random() < .3 else value) if random.random() < .97 else encoded(pick('[]', 'x', '1', '{'))


def calls():
    letters = 'aZß\u0131\u017f\u01c5\ufb01\u1e9e\u00b5\u0149\u1f80é9.\U00010428\u03c2\u212a'
    makers = {
        'pipe': lambda: dict(name=pipe()),
        'capture-name': lambda: dict(name=pipe()),
        'capture-pipe': lambda: dict(name=pipe()),
        'agent-pipe': lambda: dict(name=pipe()),
        'fold': lambda: dict(name=pick(some(letters, 0, 8), chr(random.choice([random.randrange(0xd800), random.randrange(0xe000, 0x110000)])))),
        'identity': lambda: dict(name=(name := pipe()), default=pick(name, name.upper(), pipe())),
        'check': lambda: dict(sid=OWN, owner=sid(), entries=entries(), client=pick(None, CLIENT), private=pick(True, False)),
        'machine': lambda: dict(owner=sid(), entries=entries(), ancestor=pick(True, False)),
        'changeable': lambda: dict(owner=sid(), entries=entries(), client=CLIENT),
        'path': lambda: dict(path=windows_file()),
        'sinks': lambda: dict(data=sink_text()),
        'sink-file': lambda: dict(data=sink_content(), key='KEY', value=pick('v1', 'two words', '', 'x' * 300, 'a"b')),
        'trust': lambda: dict(path='C:\\Program Files\\akdbx\\trust\\client.json', sid=OWN, data=trust_text()),
        'lent': lambda: dict(sid=CLIENT, list=pick('', 'D:', 'D:(A;;FA;;;SY)', 'D:NO_ACCESS_CONTROL', 'O:SYD:', 'D:P(A;;1;;;WD)')),
    }
    for kind, make in makers.items():
        for _ in range(COUNT):
            yield dict(ask=kind, **make())
    yield dict(ask='default-pipe', sid=OWN, session=3)
    for client in (None, CLIENT):
        for folder in (True, False):
            yield dict(ask='private', sid=OWN, folder=folder, client=client)
        for access in (security.PIPE_CLIENT_ACCESS, security.AGENT_CLIENT_ACCESS):
            yield dict(ask='pipe-list', sid=OWN, client=client, access=access)
    yield dict(ask='guard', sid=OWN, system=security.PROCESS_ALL_ACCESS, user=security.PROCESS_BROKER_PEER)
    yield dict(ask='guard', sid=OWN, system=security.THREAD_ALL_ACCESS, user=security.THREAD_BROKER_PEER)


def main():
    asked = list(calls())
    program = ROOT / 'target' / 'debug' / 'examples' / 'windows_rules'
    run = subprocess.run([program], input='\n'.join(map(json.dumps, asked)), stdout=subprocess.PIPE, text=True, check=True)
    answers = [json.loads(line) for line in run.stdout.splitlines()]
    assert len(answers) == len(asked)
    kinds, different = collections.Counter(), collections.Counter()
    for call, answer in zip(asked, answers):
        expected = ANSWERS[call['ask']](call)
        kind = call['ask'] + (' refused' if isinstance(expected, dict) and 'error' in expected else '')
        kinds[kind] += 1
        if expected != answer:
            different[call['ask']] += 1
            if different[call['ask']] <= 3:
                data = base64.b64decode(call['data']) if 'data' in call else ''
                print('DIFFERENT', call, data, '\n  expected', expected, '\n  answer  ', answer)
    print(json.dumps(dict(cases=len(asked), different=dict(different), kinds=kinds), indent=1))
    return bool(different)


if __name__ == '__main__':
    raise SystemExit(main())

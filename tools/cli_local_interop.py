#!/usr/bin/env python3
"""Run the commands that change files or call other programs with both implementations, each in a home folder of its own.

Each part takes random steps. After each step the output, the error text, the status and the files must be equal.
Everything is local: the site-access service is a server on a loopback port, and `adb`, `gh`, `systemctl` and the SDK
tools are scripts in a temporary folder that is the only entry of PATH. PYTHONPATH names the other implementation.
    python tools/cli_local_interop.py extension|site-access|android|ssh|processor [--count N] [--seed N]
"""
import argparse
import base64
import http.server
import json
import os
import random
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

import cli_run_interop as interop
import site_access_interop as records
from akdbx import extension_host, extension_route, processor_list, processor_records, site_access, site_access_server
from akdbx.ssh_keys import generate, public_line

SHELL_TOOLS = ('sh', 'cat', 'mkdir', 'touch', 'git', 'ssh-keygen', 'true', 'false', 'env', 'grep', 'sort', 'head')


class Side:
    """One implementation with its home folder."""

    def __init__(self, folder, name, run):
        self.name, self.run_words = name, run
        self.home = folder / name
        self.home.mkdir(mode=0o700)
        self.variables = {}

    def run(self, words, data=b''):
        words = [str(self.home) + word[4:] if word.startswith('HOME') else word for word in words]
        kept = dict(os.environ)
        os.environ.update({'HOME': str(self.home), 'AKDBX_ANDROID_DEVICES': str(self.home / 'config/devices.json'), **self.variables})
        try:
            status, out, err = self.run_words(words, data)
        finally:
            os.environ.clear()
            os.environ.update(kept)
        return status, self.plain(out), self.plain(err)

    def plain(self, text):
        return text.replace(str(self.home), 'HOME')

    def files(self, *names):
        """The text and the mode of each file."""
        result = {}
        for name in names:
            path = self.home / name
            if path.is_dir():
                result.update(self.files(*(f'{name}/{child.name}' for child in sorted(path.iterdir()))))
            elif path.exists():
                result[name] = [oct(stat.S_IMODE(path.stat().st_mode)), self.plain(path.read_text(errors='replace'))]
        return result


class Check:
    def __init__(self, folder):
        self.sides = [Side(folder, 'one', interop.run_reference), Side(folder, 'two', interop.run_other)]
        self.failures = self.crashes = self.count = 0
        self.statuses, self.texts = {}, {}

    def step(self, words, data=b'', files=(), clean=lambda text: text, note=None, refusal=None):
        results = [side.run(words, data) for side in self.sides]
        kept = [side.files(*files) for side in self.sides]
        self.count += 1
        status = results[0][0]
        self.statuses[status] = self.statuses.get(status, 0) + 1
        text = re.sub(r'[0-9]+', 'N', (results[0][1] + results[0][2])[:110].replace('\n', ' '))
        self.texts[text] = self.texts.get(text, 0) + 1
        if status == 'crash':
            self.crashes += 1
            self.texts[f'crash {results[0][1]} {words[:3]}'] = self.texts.get(f'crash {results[0][1]} {words[:3]}', 0) + 1
            same = results[1][0] != 0 and 'panicked' not in results[1][2]
        else:
            same = clean(json.dumps(results[0])) == clean(json.dumps(results[1])) and clean(json.dumps(kept[0])) == clean(json.dumps(kept[1]))
        if not same and refusal and results[1][0] == 1 and '"ok": false' in results[1][1]:
            # One side gives a general error, or finds another fault of a malformed submission first.
            same = refusal in results[1][1] or refusal in results[0][2] or results[0][0] == 1 and 'invalid submission' in results[1][1]
        if not same:
            self.failures += 1
            if self.failures <= 6:
                print('DIFFERENT', words, note or '', *(f'\n  {clean(str(value))[:1500]}' for value in (*results, *(kept if kept[0] != kept[1] else ()))))
        return results


# ----- site-access -----

class Scripted(http.server.BaseHTTPRequestHandler):
    """Answers with the next odd reply for the side whose turn it is."""
    reply = (200, b'{}')
    protocol_version = 'HTTP/1.1'

    def do_POST(self):
        self.rfile.read(int(self.headers['Content-Length']))
        status, body = self.reply
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def serve(server):
    # A log on standard error would go into the output of the implementation that runs in this process.
    server.RequestHandlerClass = type('Quiet', (server.RequestHandlerClass,), {'log_message': lambda *_: None})
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f'http://127.0.0.1:{server.server_address[1]}'


def make_profile(home):
    folder = home / 'chrome/Default'
    shutil.rmtree(home / 'chrome', ignore_errors=True)
    folder.mkdir(parents=True)
    with sqlite3.connect(folder / 'Cookies') as database:
        database.execute('CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)')
        database.executemany('INSERT INTO cookies VALUES (?, ?, ?)', [
            ('.npmjs.com', 'session', 'x'), ('.github.com', 'datadome', 'y'), ('.example.org', 'keep', 'z')])
    database.close()


def check_site_access(check, chance, folder, count):
    services = [serve(site_access_server.make_server(str(folder / f'{side.name}.sqlite3'), ('127.0.0.1', 0))) for side in check.sides]
    odd = serve(http.server.ThreadingHTTPServer(('127.0.0.1', 0), Scripted))
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        closed = f'http://127.0.0.1:{probe.getsockname()[1]}'
    good = [records.good_setup(chance) for _ in range(6)]
    sites = ['example.com', 'npmjs.com', 'https://www.example.com/signup?x=1', 'co.uk', 'x.github.io']
    sent = [[], []]

    def place(name, text):
        for side in check.sides:
            (side.home / name).write_bytes(text if isinstance(text, bytes) else text.encode())

    def make_record():
        valid = chance.random() < .8
        while True:
            item = records.record(chance, chance.choice(good))
            if not valid:
                break
            today = datetime.now(timezone.utc).strftime('%Y-%m-%d')
            item.update(schema=2, date=today, client={'akdbx': '0.102.6'}, site=chance.choice(sites[:3]),
                        sign_in={'route': 'direct', 'provider': 'none', 'provider_session': 'not_applicable'})
            try:
                site_access.validate_record(item)
                break
            except site_access.RecordError:
                continue
        for name in ('schema', 'date', 'client'):
            if chance.random() < .1:
                item.pop(name, None)
        return item

    def clean(text):
        text = re.sub(r'"install(\\*)": \\*"[0-9a-f]{16}', 'INSTALL', re.sub(r'127\.0\.0\.1:\d+', 'SERVICE', text))
        text = re.sub(r'(site-access\.json: )[^"\\]*', r'\1REASON', text)
        # The texts for an answer that is not JSON differ.
        text = re.sub(r'(service unreachable: )(Expecting|Extra data|Unterminated|Invalid|the answer is not JSON)[^"\\]*', r'\1NOT JSON', text)
        text = re.sub(r'(?<=fingerprint)(\W+)[0-9a-f]{16}', r'\1KEY', text)
        text = re.sub(r'\b[0-9a-f]{16}\b', 'RECORD', text)
        return re.sub(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d', 'TIME', text)

    odd_answers = [
        (200, b''), (200, b'[]'), (200, b'x'), (200, b'{"site": "example.com", "action": "sign_in", "setups": []}'),
        (200, b'{"site": "example.com", "action": "sign_in", "setups": [1], "x": "\\u00e9"}'), (200, b'{"site": "other.com", "action": "sign_in"}'),
        (200, b'{"withdrawn": [], "records": []}'), (200, b'{"withdrawn": ["%s"], "records": [{"b": 1, "a": 2}]}' % (b'0' * 16)),
        (400, b'{"error": "refused"}'), (400, b'{"error": ["a", 1]}'), (404, b'x'), (429, b''), (500, b'{"error": "broken"}'), (503, b'<html>'),
        (200, b'{"added": true, "record_id": "x", "setup_id": null, "note": "n"}'), (302, b'{}'), (204, b'')]
    config, key = '.config/akdbx/site-access.json', '.config/akdbx/site-access-key.pem'

    def step(words, data=b''):
        for side in check.sides:
            (side.home / 'saved').unlink(missing_ok=True)
        return check.step(['site-access', *words], data, [config, 'saved'], clean)

    for index in range(count):
        for side, service in zip(check.sides, services, strict=True):
            kind = index % 10
            side.variables['AKDBX_SITE_ACCESS_URL'] = odd if kind in (3, 7) else closed if kind == 5 else service
        Scripted.reply = chance.choice(odd_answers)
        kind = chance.randrange(16)
        action = chance.choice(['sign_in', 'sign_up', 'checkout'])
        if index % 40 == 39 and all((side.home / key).exists() for side in check.sides):
            # Each implementation goes on with the key of the other one.
            texts = [(side.home / key).read_bytes() for side in check.sides]
            for side, text in zip(check.sides, reversed(texts), strict=True):
                (side.home / key).write_bytes(text)
        if kind == 0:
            step(['contribute', *chance.choice([[], ['ask'], ['always'], ['never'], ['always'], ['always']])])
        elif kind == 1:
            setup = chance.choice([records.setup(chance, True), records.good_setup(chance, True), chance.choice(good)])
            place('setup', chance.choice([json.dumps(setup), json.dumps(setup, indent=1), '', '[1]\n{}', 'x\n{', b'\xff{}']))
            step(['default-setup', *chance.choice([[], ['--clear'], ['--set', 'HOME/setup'], ['--set', 'HOME/setup'], ['--set', 'HOME/none']])])
        elif kind == 2:
            step([chance.choice(['template', 'schema', 'key'])])
        elif kind in (3, 4, 5, 6):
            place('setup', json.dumps(records.good_setup(chance, True)))
            words = ['lookup', '--action', action, *chance.choice([[], [], ['--attempts', '2'], ['--default-setup', 'HOME/setup']])]
            step([*words, chance.choice(sites)])
        elif kind in (7, 8, 9, 10, 11):
            items = [make_record() for _ in range(chance.choice([1, 1, 2, 3]))]
            text = '\n'.join(json.dumps(item) for item in items) + chance.choice(['', '\n', '\n\n'])
            if chance.random() < .1:
                text = chance.choice(['', ' ', text + 'x', '\ufeff' + text, 'null', '"x"', '[]'])
            place('records', text)
            source = chance.choice(['-', 'HOME/records', 'HOME/records'])
            results = step(['submit', *chance.choice([[], ['--check'], ['--user-approved'], ['--user-approved'], ['--user-approved']]), source],
                           text.encode() if source == '-' else b'')
            for ids, (_, out, _) in zip(sent, results, strict=True):
                ids.extend(re.findall(r'"record_id": "([0-9a-f]{16})"', out))
        elif kind in (12, 13):
            words = ['withdraw', *chance.choice([[], ['--save', 'HOME/saved'], ['--save', 'HOME/records'], ['--save', 'HOME/records/x']])]
            many = chance.choice([1, 1, 2, 60])
            ids = chance.choice([['0' * 16] * many, ['0' * 15, "it's"], [f'{n:016x}' for n in range(many)], None, None, None])
            if ids is None and all(sent):
                places = [chance.randrange(len(sent[0])) for _ in range(min(many, 3))]
                # The identifiers of a record differ when the keys do, so each side takes its own.
                for side, own in zip(check.sides, sent, strict=True):
                    side.variables['IDS'] = ' '.join(own[place] for place in places)
                for number in range(len(places)):
                    words.append(f'ID{number}')
                originals = [side.run_words for side in check.sides]
                for side, original in zip(check.sides, originals, strict=True):
                    own = side.variables['IDS'].split()
                    side.run_words = lambda items, data, own=own, original=original: original(
                        [own[int(item[2:])] if re.fullmatch(r'ID\d', item) else item for item in items], data)
                step(words)
                for side, original in zip(check.sides, originals, strict=True):
                    side.run_words = original
            else:
                step([*words, *(ids or ['0' * 16])])
        elif kind == 14:
            for side in check.sides:
                make_profile(side.home)
            step(['reset', '--profile', chance.choice(['HOME/chrome', 'HOME/chrome', 'HOME/none', 'HOME/records']), '--force-unlocked',
                  *chance.choice([[], ['--dry-run']]), *chance.choice([[], ['--no-vendors'], ['--vendor', 'datadome'], ['--vendor', 'x']]),
                  *chance.choice([[], ['--extra-dir', 'HOME/extra']]), *chance.choice([[], ['--profile-directory', 'Default']]),
                  *(['--'] if chance.random() < .1 else []), chance.choice(sites)])
        else:
            broken = chance.choice(['{', '[]', '{"contribute": 5}', '{"service": "http://other.test"}', '{"service": 5, "contribute": "x"}', 'null'])
            kept = [(side.home / config).read_bytes() if (side.home / config).exists() else None for side in check.sides]
            for side in check.sides:
                (side.home / config).parent.mkdir(parents=True, exist_ok=True)
                (side.home / config).write_text(broken)
                side.variables.pop('AKDBX_SITE_ACCESS_URL')
            # The default service is never reached: these steps stop before a request.
            step(chance.choice([['contribute'], ['key'], ['template'], ['default-setup'], ['withdraw', 'x'], ['lookup', '--action', action, 'co.uk']]))
            for side, text in zip(check.sides, kept, strict=True):
                (side.home / config).write_bytes(text) if text is not None else (side.home / config).unlink()


# ----- android -----

ADB = '''#!/bin/sh
echo "$@ port=$ANDROID_ADB_SERVER_PORT adb=$ADB_TRACE" >> "$HOME/adb.log"
case "$*" in
  *get-state) [ -e "$HOME/offline" ] && echo offline || echo device;;
  *"settings put"*) [ ! -e "$HOME/no-put" ];;
  *"settings get"*) [ -e "$HOME/no-get" ] && echo null || echo 0;;
esac
'''
SDKMANAGER = '''#!/bin/sh
echo "sdkmanager $@" >> "$HOME/sdk.log"
[ -e "$HOME/no-install" ] && exit 1
root=${1#--sdk_root=}
[ -e "$HOME/no-image" ] && exit 0
mkdir -p "$root/system-images/android-35/google_apis_playstore/x86_64" "$root/emulator" "$root/platform-tools"
touch "$root/system-images/android-35/google_apis_playstore/x86_64/system.img"
cat "$HOME/../programs/true.sh" > "$root/emulator/emulator"; cat "$HOME/../programs/true.sh" > "$root/platform-tools/adb"
chmod 700 "$root/emulator/emulator" "$root/platform-tools/adb"
'''
AVDMANAGER = '''#!/bin/sh
echo "avdmanager $@ home=$ANDROID_HOME avd=$ANDROID_AVD_HOME input=$(cat)" >> "$HOME/sdk.log"
[ -e "$HOME/no-avd" ] && exit 1
for path; do :; done
mkdir -p "$path"; printf 'a=1\\nPlayStore.enabled = no\\nb=2' > "$path/config.ini"; touch "${path%.avd}.ini"
'''


def script(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o700)


def check_android(check, chance, folder, count):
    programs = folder / 'programs'
    script(programs / 'adb', ADB)
    script(programs / 'true.sh', '#!/bin/sh\n')
    script(programs / 'systemctl', '#!/bin/sh\n[ ! -e "$HOME/no-systemd" ]\n')
    (programs / 'chmod').symlink_to(shutil.which('chmod', path='/usr/bin:/bin'))
    listener = socket.create_server(('127.0.0.1', 0), backlog=64)

    def accept():
        kept = []
        while True:
            # The owner of the port is read from the open connection.
            kept = [*kept[-20:], listener.accept()[0]]
    threading.Thread(target=accept, daemon=True).start()
    port = listener.getsockname()[1]
    files = ['config', 'adb.log', 'sdk.log', 'out', 'avd']
    names = ['phone', 'tablet', 'a.b', 'Bad', '']

    def clean(text):
        # The arguments of the created AVD hold the path of the home folder.
        return text.replace(str(check.sides[0].home), 'HOME').replace(str(check.sides[1].home), 'HOME')

    for _ in range(count):
        if chance.random() < .12:
            for side in check.sides:
                shutil.rmtree(side.home)
                side.home.mkdir(mode=0o700)
        flags = {name for name in ('offline', 'no-put', 'no-get', 'no-install', 'no-image', 'no-avd', 'no-systemd') if chance.random() < .06}
        sdk = chance.random()
        odd_config = chance.random()
        for side in check.sides:
            for name in ('offline', 'no-put', 'no-get', 'no-install', 'no-image', 'no-avd', 'no-systemd'):
                (side.home / name).touch() if name in flags else (side.home / name).unlink(missing_ok=True)
            tools = side.home / 'sdk/cmdline-tools/latest/bin'
            if sdk < .1:
                shutil.rmtree(side.home / 'sdk', ignore_errors=True)
            else:
                script(tools / 'sdkmanager', SDKMANAGER)
                script(tools / 'avdmanager', AVDMANAGER) if sdk > .15 else (tools / 'avdmanager').unlink(missing_ok=True)
            config = side.home / 'config'
            if odd_config < .02:
                config.mkdir(exist_ok=True)
                (config / 'devices.json').write_text(['{', '{"version": 1, "devices": {"x": 1}}', '[]'][int(odd_config * 150)])
                (config / 'devices.json').chmod(0o600)
            elif odd_config < .04 and config.exists():
                config.chmod(0o777)
            elif config.exists():
                config.chmod(0o700)
            if odd_config < .7 and (config / 'devices.json').exists():
                try:
                    json.loads((config / 'devices.json').read_text())['devices'].values()
                except (ValueError, KeyError, TypeError):
                    (config / 'devices.json').unlink() if odd_config > .02 else None
        name = chance.choice(names[:3] if chance.random() < .9 else names) or 'many'
        if name == 'many':
            name += str(chance.randrange(30))
        kind = chance.random()
        sdk_words = ['--sdk', chance.choice(['HOME/sdk', 'HOME/none/../sdk'])]
        if kind < .5:
            words = ['setup', '--device', name, '--attach', chance.choice(['SER1', 'SER1', '127.0.0.1:5555', 'emulator-5584', 'bad serial', '']),
                     '--adb-port', str(chance.choice([port, port, port, port, 80, 70000, 1024])),
                     *chance.choice([[], [], ['--adb', '/nonexistent/adb'], sdk_words])]
        elif kind < .8:
            words = ['setup', '--device', name, *chance.choice([['--create'], ['--create'], ['--manage-avd', chance.choice(['phone', 'other', '-x'])]]),
                     *sdk_words, '--avd-home', 'HOME/avd', *chance.choice([[], [], ['--emulator-port', chance.choice(['5586', '5583', '5684', '5042'])],
                                                                           ['--idle-seconds', chance.choice(['120', '100', '3601'])],
                                                                           ['--adb-port', '5584'], ['--adb', 'HOME/adb']])]
        elif kind < .85:
            words = ['setup', '--device', name]
        elif kind < .9:
            devices = check.sides[0].home / 'config/devices.json'
            managed = devices.exists() and '"managed"' in devices.read_text()
            words = ['wake', '--device', 'none' if managed else name]
        else:
            devices = check.sides[0].home / 'config/devices.json'
            managed = devices.exists() and '"managed"' in devices.read_text()
            words = ['run', '--device', 'none' if managed else name, *chance.choice([['--'], []]), *chance.choice([
                ['sh', '-c', 'env | grep -E "^(ANDROID|ADB|PATH)" | sort > "$HOME/out"; exit 3'], ['false'], ['nonexistent'], [],
                ['sh', '-c', 'kill -9 $$']])]
        os.environ['ADB_TRACE'] = 'x'
        check.step(['android', *words], files=files, clean=clean)


# ----- the commands that need the broker and other programs -----

class Brokered:
    """Puts the options for the scripted broker before each command."""

    def __init__(self, check, folder):
        self.check, self.broker = check, interop.Broker(folder)

    def step(self, words, **options):
        self.broker.start()
        line = ['--broker-uid', str(os.getuid()), '--socket', str(self.broker.path), '--unlock-origin', interop.ORIGIN, *words]
        return self.check.step(line, **options)


def check_ssh(check, chance, folder, count):
    broker = Brokered(check, folder)
    keys = [{'title': f'key {n}', 'group': 'SSH', 'username': 'me', 'fingerprint': f'SHA256:{n}', 'public_key': f'ssh-ed25519 AAAA{n}', 'agent': n != 2,
             'reason': 'disabled'} for n in range(3)]

    def reset():
        for side in check.sides:
            shutil.rmtree(side.home)
            (side.home / 'repo').mkdir(parents=True)
            subprocess.run(['git', 'init', '-q', str(side.home / 'repo')], check=True, env={**os.environ, 'HOME': str(side.home)})
    reset()
    files = ['.config', '.local', '.gitconfig', 'repo/.git/config']
    for _ in range(count):
        if chance.random() < .15:
            reset()
        change = chance.random()
        for side in check.sides:
            config = side.home / '.gitconfig'
            if change < .1:
                config.write_text('[user]\n\temail = me@site.test\n')
            elif change < .15:
                config.write_text('[gpg "ssh"]\n\tallowedSignersFile = ~/signers\n')
            elif change < .2:
                config.write_text('[includeIf "gitdir:~/x/"]\n\tpath = y\n')
            elif change < .23:
                config.write_text('[broken\n')
            elif change < .26:
                for path in (side.home / '.config').rglob('git-ssh-sign*'):
                    path.write_text('mine\n')
        listed = [*keys[:chance.choice([0, 1, 1, 1, 2, 3])], *chance.choice([[], [], [], keys[:1]])]
        answers = chance.choice([{'ok': True, 'keys': listed}] * 8 + [{'ok': False, 'error': 'refused'}, {'ok': False}, {'ok': True}])
        broker.broker.capabilities = {**interop.CAPABILITIES, 'unlock_origin': interop.ORIGIN, 'locked': chance.random() < .05,
                                      'ssh_auth_sock': chance.choice(['/run/a/agent', "/run/it's/agent"])}
        broker.broker.answer = answers
        words = ['ssh', 'git-setup', '--key', chance.choice(['SHA256:0', 'SHA256:0', 'SHA256:0', 'key 1', 'key 2', 'none']),
                 *chance.choice([['--repo', 'HOME/repo'], ['--repo', 'HOME/repo'], ['--global'], ['--repo', 'HOME']]),
                 *chance.choice([[], ['--email', 'a@b.test'], ['--email', '']]), *chance.choice([[], ['--no-sign-commits'], ['--sign-tags']])]
        broker.step(words, files=files)


GH = '''#!/bin/sh
echo "$@" >> "$HOME/gh.log"
case "$*" in *"--input -"*) cat >> "$HOME/gh.log"; echo >> "$HOME/gh.log";; esac
[ -e "$HOME/answers/fail" ] && case "$*" in *"$(cat "$HOME/answers/fail")"*) echo first >&2; echo "gh: not found (HTTP 404)" >&2; exit 1;; esac
case "$*" in
  *contents*PUT*|*PUT*contents*) echo '{}';;
  *contents*) cat "$HOME/answers/contents";;
  *forks*) echo '{"full_name": "me/repo", "default_branch": "main"}';;
  *pulls*) cat "$HOME/answers/pull";;
  *heads*) cat "$HOME/answers/head";;
  *git/refs*) ;;
  *) cat "$HOME/answers/repository";;
esac
'''


def check_processor(check, chance, folder, count):
    script(folder / 'programs/gh', GH)
    broker = Brokered(check, folder)
    key, _ = generate('ed25519')
    assert public_line(key)
    listed, new = 'https://pay.listed.test', 'https://pay.processor.test'

    def record(action, origin, when):
        signature = processor_list.sshsig(key, processor_records.message(action, origin, when))
        return {'action': action, 'origin': origin, 'added' if action == 'add' else 'removed': when, 'signature': signature}
    base = processor_records.dumps([{'origin': listed}], [])
    good = {'repository': {'default_branch': 'main', 'permissions': {'push': True}}, 'head': {'object': {'sha': 'a' * 40}},
            'contents': {'content': base64.encodebytes(base.encode()).decode(), 'sha': 'b' * 40},
            'pull': {'html_url': 'https://github.example.test/pull/1'}}

    def clean(text):
        text = re.sub(r'(processor/[a-z]+-[a-z.]+-\d{4}-\d\d-\d\d-)[0-9a-f]{6}', r'\1RANDOM', text)
        # Each repository keeps the list in its own folder.
        return re.sub(r'contents/(src/akdbx|crates/akdbx/assets)/', 'contents/', text)

    for _ in range(count):
        answers = {name: json.dumps(value) for name, value in good.items()}
        changes = None
        if chance.random() < .3:
            answers['repository'] = json.dumps({'default_branch': 'main'})
        if chance.random() < .2:
            name = chance.choice(list(answers))
            changes = answers[name] = chance.choice(['', '{}', '[]', 'x', json.dumps(interop.changed(chance, good[name]))])
        failing = chance.choice(['forks', 'contents', 'pulls', 'git/refs', 'repos/']) if chance.random() < .15 else None
        for side in check.sides:
            (side.home / 'answers').mkdir(exist_ok=True)
            (side.home / 'gh.log').unlink(missing_ok=True)
            for name, text in answers.items():
                (side.home / 'answers' / name).write_text(text)
            (side.home / 'answers/fail').unlink(missing_ok=True)
            if failing:
                (side.home / 'answers/fail').write_text(failing)
        submission = chance.choice([record('add', new, '2026-07-08T12:00:00Z'), record('remove', listed, '2026-07-08T12:00:00Z'),
                                    record('add', listed, '2026-07-08T12:00:00Z')])
        if chance.random() < .2:
            submission = interop.changed(chance, submission)
        broker.broker.capabilities = {**interop.CAPABILITIES, 'unlock_origin': interop.ORIGIN}
        broker.broker.answer = {'ok': True, 'submission': submission}
        # The log goes line by line: the order of the names in a request has no meaning.
        broker.step(['processors', 'open-pr', 'a' * 64, *chance.choice([['--repo', 'owner/repo']] * 5 + [['--repo', 'x'], []])],
                    files=['gh.log'], clean=clean, note=[changes, failing],
                    refusal='pull request not opened' if changes else 'request failed; response withheld')


# ----- extension -----

def plain_extension(text):
    """The text without the program of a launcher and its folder. JSON inside of JSON has more escapes."""
    text = re.sub(r"exec (?:(?!--browser).)*--browser ", 'exec HOST --browser ', text)
    return re.sub(r'(akdbx_source[\\]*": [\\]*")[^"\\]*', r'\1SOURCE', text)


def moved_launcher(side, name):
    """Make a launcher name a program that is in another folder. An update of akdbx leaves such a launcher."""
    path = side.home / name
    text = path.read_text(errors='ignore')
    program = extension_host.package_root() if side.name == 'one' else str(interop.ROOT / 'target/debug/akdbx')
    path.write_text(text.replace(program, '/gone/akdbx'))


def check_extension(check, chance, folder, count):
    """Builds and archives of the extension, and the launchers and manifests of the native host in every state."""
    extension_host.check_python = lambda *arguments: None  # The other program has no interpreter to check.
    script(folder / 'programs/gdbus', '#!/bin/sh\ncat "$HOME/portal" 2>/dev/null\n')
    browsers = list(extension_route.BROWSERS)
    data, config, outputs = '.local/share/akdbx/extension-host', '.config', 'out'
    manifests = {'firefox': '.mozilla/native-messaging-hosts', **{
        name: f'{config}/{part}/NativeMessagingHosts' for name, part in extension_host.LINUX_DIRS.items() if name != 'firefox'}}
    own = extension_route.HOST_NAME + '.json'
    clean = plain_extension
    for side in check.sides:
        (side.home / outputs).mkdir()
    origins = ['https://node.example:9443', 'https://node.example', 'https://Node.Example:443/', 'https://node.example:0443', 'https://[::1]:9443',
               'https://node.example//', 'https://node.example/x', 'http://node.example', 'https://user@node.example', 'https://node.example?x', '',
               'https://b\u00fccher.example', 'https://node.example:99999', 'https://127.0.0.1:9443', 'https://node.example:', 'node.example',
               'https://node.example.', 'https://node_x.example', 'https://node.example:80', 'https://xn--bcher-kva.example', 'https://a b.example']
    for _ in range(count):
        browser, value = chance.choice(browsers), chance.random()
        launcher = f'{data}/{browser}.sh'
        folders = [f'{manifests[browser]}/{own}', f'profile/{own}']
        manifest = chance.choice(folders)
        if value < .3:
            # What another program, an update or the user did to the files.
            kind = chance.choice(['text', 'remove', 'moved', 'link', 'folder', 'other', 'swap', 'broken', 'large', 'portal', 'variable', 'program'])
            name = chance.choice([launcher, manifest])
            home_variable = chance.choice(['CHROME_CONFIG_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME'])
            place, foreign = chance.choice(['HOME/elsewhere', 'HOME/' + config, '']), chance.choice([b'#!/bin/sh\n', b'{}', b'[]', b'\xff', b''])
            shift = chance.random()
            for side in check.sides:
                path = side.home / name
                if kind == 'variable':
                    side.variables = {} if shift < .5 else {home_variable: place.replace('HOME', str(side.home))}
                    continue
                if kind == 'portal':
                    text = '' if shift < .4 else '<interface name="org.freedesktop.NativeMessagingProxy">' if shift < .7 else \
                        '<interface name="org.freedesktop.portal.WebExtensions">'
                    (side.home / 'portal').write_text(text)
                    continue
                if kind == 'program':
                    continue
                there = path.is_file() and not path.is_symlink()
                if kind == 'moved':
                    if there and name == launcher:
                        moved_launcher(side, name)
                    continue
                if kind in ('swap', 'broken', 'large'):
                    if there and not (kind == 'large' and name == manifest):
                        text = path.read_text(errors='ignore')
                        text = {'swap': text.replace(f'--browser {browser}', '--browser other').replace('stdio', 'x'),
                                'broken': text[:-1] if shift < .5 else text + ' ', 'large': text + ' ' * 70_000}[kind]
                        path.write_text(text)
                    continue
                if path.is_symlink() or path.is_file():
                    path.unlink()
                elif path.is_dir():
                    path.rmdir()
                if kind != 'remove':
                    path.parent.mkdir(parents=True, exist_ok=True)
                if kind in ('text', 'other'):
                    path.write_bytes(foreign)
                elif kind == 'link':
                    path.symlink_to(side.home / 'target')
                elif kind == 'folder':
                    path.mkdir()
            if kind == 'program':
                # Firefox as each kind of package, or none.
                firefox = folder / 'programs/firefox'
                firefox.unlink(missing_ok=True)
                if shift < .4:
                    script(firefox, chance.choice(['#!/bin/sh\n', '#!/bin/sh\nexec /snap/bin/firefox "$@"\n']))
            continue
        files = [data, *{*map(os.path.dirname, folders)}, 'elsewhere']
        if value < .5:
            words = ['extension', 'install', '--browser', browser]
            if chance.random() < .4:
                words += ['--manifest-dir', 'HOME/profile']
            if chance.random() < .15 or browser == 'firefox' and chance.random() < .5:
                words += ['--firefox-package', chance.choice(['native', 'snap', 'flatpak'])]
            if chance.random() < .4:
                words = ['--socket', chance.choice(['HOME/run/broker.sock', "HOME/it's/a b.sock", 'HOME/$x`y"z']), *words]
            if chance.random() < .1:
                words = [*words, chance.choice(['--browser', '--other', '--firefox-package']), 'safari']
            check.step(words, files=files, clean=clean)
        elif value < .6:
            words = ['extension', 'uninstall', '--browser', browser] + (['--manifest-dir', 'HOME/profile'] if chance.random() < .4 else [])
            check.step(words, files=files, clean=clean)
        elif value < .7:
            words = ['extension', 'refresh']
            if chance.random() < .3:
                words = ['--socket', 'HOME/run/new broker.sock', *words]
            check.step(words, files=files, clean=clean)
        elif value < .78:
            check.step(['extension', 'info'], clean=clean)
        else:
            action, kind = chance.choice(['build', 'pack']), chance.random()
            name = f'{outputs}/{chance.choice("abc")}' + chance.choice(['', '.zip', '/deep/x', '/' + action])
            foreign = chance.choice([b'{}', b'', json.dumps({'key': extension_host.EXTENSION_KEY}).encode(), b'[1]', b'\xff'])
            for side in check.sides:
                path = side.home / name
                if kind < .15 and path.is_dir() and (path / 'manifest.json').exists():
                    (path / 'manifest.json').write_bytes(foreign)
                    (path / 'options.html').write_text('old')
                elif kind < .3 and path.is_file():
                    path.write_bytes(path.read_bytes()[:-1])
                elif kind < .35 and not path.exists() and path.parent.is_dir():
                    path.mkdir()
            words = ['extension', action, '--output', f'HOME/{name}'] + (['--browser', browser] if chance.random() < .8 else [])
            if chance.random() < .7:
                words = ['--unlock-origin', chance.choice(origins), *words]
            check.step(words, files=[outputs], clean=clean)
            if chance.random() < .2:
                for side in check.sides:
                    shutil.rmtree(side.home / outputs)
                    (side.home / outputs).mkdir()


PARTS = {'extension': check_extension, 'site-access': check_site_access, 'android': check_android, 'ssh': check_ssh, 'processor': check_processor}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('part', choices=PARTS)
    parser.add_argument('--count', type=int, default=300)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--show-texts', action='store_true', help='count the first words of the outputs')
    options = parser.parse_args()
    for name in list(os.environ):
        if name.startswith(('AKDBX_', 'XDG_', 'GIT_', 'ANDROID_', 'ADB_', 'JAVA_')) or name == 'AGENT_DESKTOP_SLOT':
            del os.environ[name]
    os.environ.update(COLUMNS='100', GIT_CONFIG_NOSYSTEM='1')
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder).resolve()
        programs = folder / 'programs'
        programs.mkdir()
        for name in SHELL_TOOLS:
            (programs / name).symlink_to(shutil.which(name, path='/usr/bin:/bin'))
        os.environ['PATH'] = str(programs)
        check = Check(folder)
        PARTS[options.part](check, random.Random(options.seed), folder, options.count)
    if options.show_texts:
        for text, times in sorted(check.texts.items(), key=lambda item: -item[1]):
            print(f'{times:5} {text}')
    print(f'{options.part}: {check.count} commands, statuses {check.statuses}, {check.crashes} unhandled errors in the other '
          f'implementation, {check.failures} differences')
    return check.failures != 0


if __name__ == '__main__':
    sys.exit(main())

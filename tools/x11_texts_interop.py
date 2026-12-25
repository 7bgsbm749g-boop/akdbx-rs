#!/usr/bin/env python3
"""Compare how both implementations read Xauthority files and display names, on generated inputs.

Run it with the Python implementation's libraries:
    python tools/x11_texts_interop.py target/debug/examples/x11_texts [count] [seed]
"""
import contextlib
import io
import json
import random
import struct
import subprocess
import sys
import tempfile

from Xlib import error, xauth
from Xlib.support.unix_connect import get_display

NAMES = [b'MIT-MAGIC-COOKIE-1', b'MIT-MAGIC-COOKIE-1', b'MIT-MAGIC-COOKIE-1', b'XDM-AUTHORIZATION-1', b'']
HOSTS = [b'host', b'other', b'', b'\x7f\x00\x00\x01']
NUMBERS = [b'', b'0', b'7', b'07', b'101', b'x']


def cookie_file(rng):
    data = b''
    for index in range(rng.randrange(6)):
        fields = [rng.choice(HOSTS), rng.choice(NUMBERS), rng.choice(NAMES), bytes([index]) * rng.choice([0, 1, 16])]
        data += struct.pack('>H', rng.choice([0, 256, 256, 65535]))
        data += b''.join(struct.pack('>H', len(field)) + field for field in fields)
    if data and rng.random() < .3:
        data = data[:rng.randrange(len(data))]
    if data and rng.random() < .2:
        place = rng.randrange(len(data))
        data = data[:place] + bytes([rng.randrange(256)]) + data[place + 1:]
    return data


def cookie(data, family, address, display):
    with tempfile.NamedTemporaryFile() as file, contextlib.redirect_stdout(io.StringIO()):
        file.write(data)
        file.flush()
        try:
            return list(xauth.Xauthority(file.name).get_best_auth(family, address, display)[1])
        except (error.XauthError, error.XNoAuthError):
            return None


def display_name(rng):
    parts = [['', '', 'tcp/', 'unix/', 'udp/', '/'], ['', '', 'unix', 'localhost', 'a.b-c_d', '::1', '1:2', 'a b', 'é'],
             [':', ':', ':', ':', '', '::'], ['0', '7', '101', '007', '', 'x', '-1', '٣'], ['', '', '.0', '.2', '.', '.x', '.1.2']]
    return ''.join(rng.choice(part) for part in parts)


def display(name):
    try:
        _, protocol, host, number, screen = get_display(name)
        return [protocol, host, number, screen]
    except error.DisplayNameError:
        return None


def main():
    program, count, seed = sys.argv[1], int((sys.argv + [20000])[2]), int((sys.argv + ['', 1])[3] or 1)
    rng = random.Random(seed)
    cases, expected = [], []
    for index in range(count):
        if index % 2:
            # An empty name means the environment's display to the Python library.
            cases.append(display_name(rng) or ':')
            expected.append(display(cases[-1]))
        else:
            case = cookie_file(rng), rng.choice([0, 256]), rng.choice(HOSTS), rng.choice([0, 7, 101])
            cases.append([list(case[0]), case[1], list(case[2]), case[3]])
            expected.append(cookie(*case))
    output = subprocess.run([program], input='\n'.join(map(json.dumps, cases)) + '\n', capture_output=True, text=True, check=True)
    actual = [json.loads(line) for line in output.stdout.splitlines()]
    different = [item for item in zip(cases, actual, expected, strict=True) if item[1] != item[2]]
    for case, found, wanted in different[:10]:
        print(ascii(case), f'\n   {found} != {wanted}')
    print(f'{count} texts ({sum(item is not None for item in expected)} accepted), {len(different)} differences')
    return len(different) != 0


sys.exit(main())

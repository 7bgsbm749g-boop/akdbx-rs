#!/usr/bin/env python3
"""Compare how both implementations read site addresses and text, on generated inputs.

Run it with the Python implementation on PYTHONPATH:
    python tools/site_url_interop.py target/release/examples/site_urls [count] [seed]
"""
import json
import random
import subprocess
import sys
import unicodedata

from akdbx.password_frames import canonical_origin
from akdbx.target import TargetError
from akdbx.totp import https_origin
from akdbx.writes import normalize_site_url, site_origin

HOSTS = ['example.com', 'EXAMPLE.com', 'www.example.co.uk', 'bücher.de', 'faß.test', 'fass.test', 'xn--bcher-kva.de',
         'xn--', 'xn---foo', 'xn--a', 'a_b.local', 'localhost', '127.0.0.1', '127.1', '0x7f.1', '010.0.0.1', '1.2.3.256',
         '[::1]', '[2001:DB8::1]', '[fe80::1%25eth0]', '[fe80::1%eth0]', '[v1.x]', '[1.2.3.4]', '[::ffff:1.2.3.4]',
         '[::1.2.3.4]', '[1::2:3:4:5:6:7:8]', 'ex℀mple.com', 'ｅｘ.com', 'a..b', '.a', 'a.', 'a..', '٣.com', 'क्\u200dष.in',
         'क\u200dष.in', 'ب\u200cب.com', 'a\u200cb.com', 'xn--ab-n1t.com', '☃.net', '例え.テスト', '例え。テスト', 'ẞ.de', 'İ.com', 'ΑΣ.gr',
         'a' * 63 + '.com', 'a' * 64 + '.com', 'é' * 60 + '.fr', '%41.com', 'a b.com', '-a-.com', '*.x.com', '\u00ad.com', 'a\u00adb.com']
SCHEMES = ['https://', 'http://', 'HTTPS://', 'ftp://', '//', '', 'javascript:', 'https:', 'https:/', ' https://', '1http://', 'a+b://']
PORTS = ['', ':', ':443', ':80', ':0', ':8443', ':65535', ':65536', ':٣', ':08', ':-1', ':4 4', ':00000000000443']
USERS = ['', '', '', '', '', 'u@', 'u:p@', '@', 'a@b@']
RESTS = ['', '/', '/a/b', '?q=1', '#f', '/?', '/#', '/a%20b', '/é?ü#ß', '/a\\b', '\\x', '/a b', '/<>"{}|^`', '/%zz', '/://x']
NOISE = '\t\n\r \x00\x1f\u00a0[]@:/?#%.\\\u200b\u2028é٣Ⅷ'


def attempt(function, *args):
    try:
        return function(*args)
    except (ValueError, TargetError):
        return None


def as_list(origin):
    return None if origin is None else [origin[0] == 'https', origin[1], origin[2]]


def main():
    program, count, seed = sys.argv[1], int((sys.argv + [20000])[2]), int((sys.argv + ['', 1])[3] or 1)
    rng = random.Random(seed)
    cases = [scheme + host + port + rest for scheme in SCHEMES for host in HOSTS for port in PORTS[:6] for rest in RESTS[:4]]
    while len(cases) < count:
        case = ''.join(rng.choice(part) for part in (SCHEMES, USERS, HOSTS, PORTS, RESTS))
        for _ in range(rng.choice([0, 0, 1, 2])):
            place = rng.randrange(len(case) + 1)
            letter = rng.choice(NOISE) if rng.random() < .8 else chr(rng.randrange(0x20, 0xd7ff))
            case = case[:place] + letter + case[place + rng.randrange(2):]
        cases.append(case)
    output = subprocess.run([program], input='\n'.join(map(json.dumps, cases)) + '\n', capture_output=True, text=True, check=True)
    failures = 0
    for case, line in zip(cases, output.stdout.splitlines(), strict=True):
        expected = [as_list(attempt(site_origin, case)), as_list(attempt(https_origin, case)),
                    attempt(canonical_origin, case) is not None, attempt(normalize_site_url, case),
                    case.casefold(), case.strip(), [int(unicodedata.category(c).startswith('C')) for c in case]]
        actual = json.loads(line)
        # Each side has the character table of its own Unicode version.
        unassigned = [int(unicodedata.category(c) == 'Cn') for c in case]
        actual[-1] = [value or new for value, new in zip(actual[-1], unassigned, strict=True)]
        if actual != expected:
            failures += 1
            if failures <= 15:
                print(ascii(case), *(f'\n   {ascii(a)} != {ascii(e)}' for a, e in zip(actual, expected) if a != e))
    print(f'{len(cases)} addresses, {failures} differences')
    return failures != 0


sys.exit(main())

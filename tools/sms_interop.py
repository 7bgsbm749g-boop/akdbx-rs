#!/usr/bin/env python3
"""Compare how both implementations read phone texts: code, reason, preview and sender.

Run it with the Python implementation on PYTHONPATH:
    python tools/sms_interop.py target/debug/examples/sms_texts PATH_TO_PYTHON_AKDBX/tests [count] [seed]

The texts are every string of its SMS tests, the products that those tests generate, `count` mutations of all
of these, and every character of Python's Unicode version that is no CJK or Hangul letter, in five places.
"""
import ast
import itertools
import json
import random
import subprocess
import sys
import unicodedata
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from akdbx import sms

WORKERS = 4
SPACES = ['\t', '\n', '\r\n', '\r', '\x0b', '\x0c', '\x1c', '\x1f', '\x85', '\xa0', '\u1680', '\u2003', '\u2028',
          '\u202f', '\u3000', '  ', '\n\n']
HIDDEN = ['\u200b', '\u200d', '\xad', '\u202e', '\u202d', '\u200e', '\ufeff', '\u2060', '\x00', '\x07', '\x7f', '\ue000',
          '\u0301', '\u20e3', '\ufe0f', '\U000e0041']
DIGITS = [0x660, 0x6F0, 0x966, 0xFF10, 0x1D7CE, 0x104A0, 0x2080, 0x2460, 0x2160, 0x3021]
PIECES = ['code', 'Code', 'CODE', 'OTP', 'TAN', 'tan', 'smsTAN', 'sms-tan', 'mTAN', 'PIN', 'pin', 'pins', 'password', 'Passwort', 'token',
          'ZIP', 'postcode', 'zip-code', 'one-time', 'one time', 'log in', '2FA', '3-D', '2-step', 'is', 'IS', 'ist', 'est', 'è', 'é', 'É',
          'it is', "it's", "It\u2019s", 'your', 'Use', 'Enter', 'verify', 'with', 'for', 'card ending', 'to', 'STOP', 'expires at', 'valid till',
          'minutes', 'min', 'digits', 'not', 'never', 'and', 'or', ':', '-', '\u2013', '=', '.', ',', ';', '|', '!', '(', ')', '[', ']', '<#>',
          '\xa9', '(c)', 'copyright', '2026', '1845', '4321', '482913', '482 913', '482-913', '4829 1354', '1234 567', '12 34 56', '123',
          '10min', '5m', '+15550100', '\xa325.00', '99%', '#482913', 'G-482913', 'Code:482913', 'OTP482913', '482913.Do', 'ABCD-482913',
          'https://x.test/a', 'x.test', 'a@b.test', 'HXKQWP', 'MapleRiver', 'AB12CD', 'hxkqwp', 'verificac\u0131on', 'S\u0130GN IN',
          'c\xf3digo', 'co\u0301digo', 'Best\xe4tigung', 'pr\xfcfen', 'PR\xdcFUNG', '\u043a\u043e\u0434', '\u9a8c\u8bc1\u7801', '\u8ba4\u8bc1\uff1a',
          '\u30b3\u30fc\u30c9', '\uc778\uc99d\ubc88\ud638', '\u05e7\u05d5\u05d3', '\u0631\u0645\u0632', '\u0915\u094b\u0921', '\u1c80\u1c81', '\ufb01n',
          '\u01c5', '\u2167', '\xbd', '\u2122', '\U0001f512', 'stra\xdfe', '\xb4', '`', '^', "'", '\u2019', '\u2010', '&', "''", '--', '\u2026']


def strings(folder):
    for path in sorted(folder.glob('test_sms*.py')):
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                yield node.value.replace('{C}', '482913').replace('{V}', 'HXKQWP').replace('{D}', '4321')


def products(folder, rng):
    sys.path[:0] = [str(folder)]
    import test_sms_reading as tests
    for name, values in vars(tests).items():
        if name.isupper() and isinstance(values, list) and values and isinstance(values[0], tuple):
            yield from (value for row in values for value in row if isinstance(value, str))
    for chance, texts in ((1, tests.value_texts()), (.04, tests.label_texts()), (.012, tests.generated(tests.DECOYS, tests.PHRASES + tests.BARE_PHRASES)),
                          (.04, tests.generated(tests.CODE_DECOYS, tests.PHRASES))):
        yield from (text for text, _ in texts if rng.random() < chance)
    for statement, sentence in itertools.product(tests.STATEMENTS, tests.SECOND_SENTENCES):
        yield statement.format(C='482913') + rng.choice(' \n') + sentence
    pool = tests.GLUE + list('abcXYZ 0123456789 \n\t') + ['code', ' is ', 'OTP', ' 482913 ', ' 4321 ', 'Use ', ' to ']
    for _ in range(20000):
        yield ''.join(rng.choice(pool) for _ in range(rng.randint(1, 40)))
    for _ in range(20000):
        secret = ''.join(rng.choice('abcdefXYZ') for _ in range(rng.randint(9, 45)))
        left, right = (''.join(rng.choice(tests.GLUE + list('abcDEF')) for _ in range(rng.randint(0, 6))) for _ in 'lr')
        words = [rng.choice(tests.WORDS) for _ in range(rng.randint(0, 5))]
        words.insert(rng.randint(0, len(words)), left + secret + right)
        words.insert(rng.randint(0, len(words)), str(rng.randint(1000, 99999999)))
        yield ' '.join(words)
    yield from (text[:length] for text in (('is ' * 680) + ' code', 'code code is ' * 170, '4821 9934 ' * 220, 'it is x ' * 280, 'a' * 3000,
                                           '\U0001f600' * 400 + ' code 482913', 'word ' * 120 + 'your code is 482913 ' + 'tail ' * 60)
                for length in (2047, 2048, 2049, 1000))


def mutated(text, rng, characters):
    for _ in range(rng.choice([1, 1, 2, 3, 6])):
        place = rng.randrange(len(text) + 1)
        end = min(len(text), place + rng.randrange(4))
        choice = rng.randrange(12)
        if choice == 0:
            text = text[:place] + rng.choice(SPACES) + text[place:]
        elif choice == 1:
            text = text[:place] + rng.choice(HIDDEN) + text[place:]
        elif choice == 2:
            text = text[:place] + rng.choice(characters) + text[end:]
        elif choice == 3:
            text = text[:place] + text[end:]
        elif choice == 4:
            zero = rng.choice(DIGITS)
            text = ''.join(chr(zero + int(c)) if c in '0123456789' and rng.random() < .8 else c for c in text)
        elif choice == 5:
            text = text.replace(' ', rng.choice(SPACES), rng.randrange(1, 4))
        elif choice == 6:
            text = rng.choice([str.upper, str.lower, str.title, str.swapcase])(text)
        elif choice == 7:
            words = text.split(' ')
            rng.shuffle(words)
            text = ' '.join(words)
        elif choice == 8:
            text = unicodedata.normalize(rng.choice(['NFD', 'NFKC']), text)
        elif choice == 9 and len(text) < 300:
            text = ' '.join([text] * rng.randrange(2, 12))
        else:
            words = text.split(' ')
            words.insert(rng.randrange(len(words) + 1), rng.choice(PIECES))
            text = ' '.join(words)
    return text


def expected(texts):
    rows = []
    for text in texts:
        reading = sms.read(text)
        if text.strip() and len(text) <= sms.MAX_TEXT:
            assert sms._read(text) == reading  # a fault of the reader would hide a difference
        rows.append([reading.code, reading.result, reading.preview, sms.clean_sender(text, reading.code), sms.clean_sender(text, '482913')])
    return rows


def actual(program, texts):
    lines = '\n'.join(map(json.dumps, texts)) + '\n'
    output = subprocess.run([program], input=lines, capture_output=True, text=True, check=True).stdout
    return [json.loads(line) for line in output.splitlines()]


def main():
    program, folder, count, seed = sys.argv[1], Path(sys.argv[2]), int((sys.argv + [60000])[3]), int((sys.argv + ['', 1])[4] or 1)
    rng = random.Random(seed)
    failures = 0
    assigned = [chr(c) for c in range(0x110000) if unicodedata.category(chr(c)) not in {'Cn', 'Cs', 'Co'}]
    characters = [c for c in assigned if not unicodedata.name(c, '').startswith(('CJK UNIFIED', 'HANGUL SYLLABLE', 'CJK COMPAT'))]
    base = [*strings(folder), *products(folder, rng)]
    texts = [*base, *(mutated(rng.choice(base), rng, characters) for _ in range(count))]
    texts += [' '.join(rng.choice(PIECES) for _ in range(rng.randint(1, 14))) for _ in range(count)]
    texts += [f'x{c} {c}y 12{c}34 code{c}4829 tok{c}en pin{c}' for c in characters]
    # Characters that only a newer Unicode version defines read differently by design.
    texts = [text for text in dict.fromkeys(texts) if not any(unicodedata.category(c) in {'Cn', 'Cs'} for c in text)]
    parts = [texts[start::4 * WORKERS] for start in range(4 * WORKERS)]
    codes = 0
    with ProcessPoolExecutor(WORKERS) as pool:
        pairs = zip(parts, pool.map(expected, parts), pool.map(actual, [program] * len(parts), parts), strict=True)
        for part, python, rust in pairs:
            for text, wanted, given in zip(part, python, rust, strict=True):
                codes += wanted[0] is not None
                if wanted != given:
                    failures += 1
                    if failures <= 15:
                        print(ascii(text), *(f'\n   {ascii(a)} != {ascii(b)}' for a, b in zip(given, wanted) if a != b))
    print(f'{len(texts)} texts, {codes} with a code, {failures} differences')
    return failures != 0


if __name__ == '__main__':
    sys.exit(main())

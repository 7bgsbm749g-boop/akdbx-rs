#!/usr/bin/env python3
"""Compare how both implementations check, name and compare site-access records.

Run it with the Python implementation on PYTHONPATH:
    python tools/site_access_interop.py target/debug/examples/site_access records|sites|characters [count] [seed]
"""
import copy
import datetime
import json
import random
import subprocess
import sys
import unicodedata

from akdbx import site_access as schema

TODAY = datetime.date(2026, 7, 28)


def attempt(call, *args, **kwargs):
    try:
        return call(*args, **kwargs)
    except schema.RecordError as error:
        return {'error': str(error)}


def python_answer(question):
    kind, value, *rest = question
    if kind == 'schema':
        return schema.schema_description()
    if kind == 'site':
        return [attempt(schema.normalize_site, value), attempt(schema.public_site, value)]
    if kind == 'record':
        return attempt(schema.validate_record, value, today=TODAY, schemas=tuple(rest[0]))
    if kind == 'setup':
        return attempt(schema.validate_setup, value, partial=rest[0])
    if kind == 'key':
        return [attempt(lambda: schema.b64(schema.unb64(value, size))) for size in (32, 64)]
    base = rest[0]
    changes, not_compared = schema.compare(value, base or {})
    layers = schema.layers_added(value, base)
    return [changes, not_compared, layers, schema.skips_no_devtools(value, base), schema.layer_cost(layers),
            schema.lowers_security(value, base), schema.setup_key(value),
            schema.canonical_json(schema.environment(value)).decode()]


ODD = [None, True, False, 0, 1, 2, -1, 1.0, 2.0, 3.5, 10 ** 12, '', 'x', 'unknown', 'none', 'yes', [], ['x'], {}, {'a': 1},
       [None], ['unknown', 'unknown'], "it's", 'say "no"', '\'"', '\n\t\\\x7f\xa0\xad\u200b\ue000\U0001f600\U000e0001', 'é']


def setup_value(rng, group, name, rule, odd):
    if rng.random() < odd:
        return copy.deepcopy(rng.choice(ODD))
    if (group, name) in schema.LIST_FIELDS:
        low = 0 if (group, name) in schema.EMPTY_ALLOWED else 1
        return rng.sample(list(rule), rng.randint(low, min(3, len(rule))))
    if isinstance(rule, tuple):
        return rng.choice(rule)
    text = getattr(rule, 'describe', '')
    if text.startswith('integer'):
        low, high = text.split()[1].split('..')
        return rng.choice([int(low), int(high), rng.randint(int(low), int(high)), rng.randint(int(low) - 1, int(high) + 1)])
    if rng.random() < .9:
        return rng.choice([value for value in ('1920x1080', 'en-GB', 'es-419', 'Asia/Calcutta', 'UTC') if rule(value)])
    return rng.choice(['1920x1080', '99x100', '0100x100', '1920x1080\n', '99999x99999', '100000x100', 'unknown', 'en-GB', 'en',
                       'zh-Hant', 'es-419', 'EN-gb', 'en-gb', 'eng-GB', 'Europe/London', 'Asia/Calcutta', 'UTC', 'Etc/GMT+5',
                       'GB', 'Europe/london', *rng.sample(sorted(schema.time_zones()), 3)])


def setup(rng, partial=False, odd=.01):
    result = {}
    for group, fields in schema.SETUP_FIELDS.items():
        if partial and rng.random() < .3:
            continue
        result[group] = {name: setup_value(rng, group, name, rule, odd) for name, rule in fields.items()
                         if not (partial and rng.random() < .3)}
        if rng.random() < .01:
            result[group][rng.choice(['zeta', "it's", 'alpha'])] = 1
        if rng.random() < .01 and result[group]:
            result[group].pop(rng.choice(list(result[group])))
        if rng.random() < .005:
            result[group] = copy.deepcopy(rng.choice(ODD))
    if rng.random() < .02:
        result[rng.choice(['zeta', 'alpha'])] = {}
    return result


def good_setup(rng, partial=False):
    while True:
        try:
            return schema.validate_setup(setup(rng, partial, 0), partial=partial)
        except schema.RecordError:
            pass


def record(rng, good):
    kinds = {
        'schema': [2], 'site': ['example.com'], 'action': schema.ACTIONS, 'date': ['2026-07-28', '2024-01-01'],
        'client': [{'akdbx': '0.1.2'}, {'akdbx': '999.999.9999'}],
    }
    result = {name: rng.choice(values) for name, values in kinds.items()}
    result['check'] = {'vendors': rng.sample(list(schema.VENDORS), rng.randint(0, 3)), 'challenge': rng.choice(schema.CHALLENGES),
                       'message': rng.choice(list(schema.MESSAGES)), 'stage': rng.choice(schema.STAGES)}
    result['outcome'] = {'result': rng.choice(list(schema.RESULTS)), 'task_completed': rng.choice(schema.TRISTATE),
                         'task_blocker': rng.choice(['none', *schema.TASK_BLOCKERS])}
    result['sign_in'] = rng.choice([
        {'route': 'direct', 'provider': 'none', 'provider_session': 'not_applicable'},
        {'route': rng.choice(list(schema.SIGN_IN_ROUTES)), 'provider': rng.choice(schema.PROVIDERS),
         'provider_session': rng.choice(list(schema.PROVIDER_SESSIONS))}])
    result['setup'] = good if rng.random() < .8 else setup(rng)
    if rng.random() < .15:
        result['schema'] = rng.choice([1, 1, 1, 1.0, True, 2.0, 3, '2', None])
        if rng.random() < .8:
            del result['sign_in']
    if rng.random() < .1:
        result['date'] = rng.choice(['2026-07-29', '2026-07-30', '2023-12-31', '0000-01-01', '2026-02-30', '2024-02-29',
                                     '2026-7-28', '٢026-07-28', '2026-07-28\n', '9999-12-31', *ODD])
    if rng.random() < .1:
        result['client'] = rng.choice([{'akdbx': '1.2'}, {'akdbx': '1.2.3\n'}, {'akdbx': '1.2.٣'}, {'akdbx': '1.2.3', 'x': 1},
                                       {'akdbx': '1234.1.1'}, {'akdbx': '1.2.3.4'}, *ODD])
    if rng.random() < .1:
        result['site'] = rng.choice(['www.example.co.uk', 'x.github.io', 'co.uk', 'a.name', *ODD])
    for group in ('check', 'outcome', 'sign_in'):
        if group in result and rng.random() < .06:
            result[group][rng.choice([*result[group], 'zz'])] = copy.deepcopy(rng.choice(ODD))
        if group in result and rng.random() < .02:
            result[group] = copy.deepcopy(rng.choice(ODD))
    if rng.random() < .03:
        result.pop(rng.choice(list(result)))
    if rng.random() < .03:
        result[rng.choice(['notes', "it's", 'a'])] = 'x'
    items = list(result.items())
    rng.shuffle(items)
    return dict(items)


def record_questions(rng, count, _seed):
    yield ['schema', None]
    for value in ODD:
        yield ['record', value, [1, 2]]
        yield ['setup', value, True]
        yield ['setup', value, False]
        yield ['key', value]
    for size in [0, 31, 32, 33, 63, 64, 65, 150, 151]:
        text = schema.b64(rng.randbytes(size))
        for value in [text, text + '\n', text[:-1], text + '=', ' ' + text, text.replace('A', '-')]:
            yield ['key', value]
    for _ in range(count):
        good = good_setup(rng)
        yield ['record', record(rng, good), rng.choice([[1, 2], [1, 2], [2]])]
        partial = rng.random() < .5
        yield ['setup', setup(rng, partial), partial]
        base = rng.choice([None, good_setup(rng), good_setup(rng, True), copy.deepcopy(good)])
        if base and rng.random() < .5:
            # Close to the setup, so that single differences count.
            base = {**good, **{group: {**good[group], **values} for group, values in list(base.items())[:2]}}
        yield ['compare', good, base]


def site_questions(rng, count, _seed):
    rules = [line.split()[0] for line in (schema_rules()) if line.strip() and not line.startswith('//')]
    for rule in rules:
        name = rule.lstrip('!').replace('*', 'wild')
        for text in (name, 'site.' + name, 'www.my-site.' + name):
            yield ['site', text]
    parts = ['example', 'com', 'co.uk', 'github.io', 'xn--', 'xn--bcher-kva', 'bücher', 'ß', 'ς', '日本', 'дом', 'שלום', 'بيت', '-', '--',
             '.', '..', '。', '/', '?', '#', '@', ':', '443', 'https://', 'a+b.c-d://', '1://', ' ', '\t', 'A', 'É', '\u200d', '\u200c',
             'l·l', '·', '\u0375α', 'א׳', 'ア・', '・', '٣', '۳', '3', '\u0301', 'e\u0301', 'क्\u200dष', 'name', 'a' * 32, 'b' * 31, 'c' * 63,
             'x-y-z-w-v', '①', 'ﬁ', '\xad', '\u2060', '…', 'K', 'İ', 'xn--a', 'xn--zca', 'xn--ls8h', '😀', '_', '%', '\x00', 'a\u0323\u0307']
    for _ in range(count):
        text = ''.join(rng.choice(parts) for _ in range(rng.randint(1, 5)))
        yield ['site', rng.choice([text, text + '.com', text + '.example.com', 'www.' + text + '.co.uk'])]


def schema_rules():
    from importlib import resources
    for folder in resources.files('akdbx').iterdir():
        if folder.is_file() and folder.name == 'public_suffix_list.dat':
            return folder.read_text('utf-8').splitlines()
        if folder.is_dir():
            for file in folder.iterdir():
                if file.name == 'public_suffix_list.dat':
                    return file.read_text('utf-8').splitlines()
    raise SystemExit('no public suffix list')


def character_questions(_rng, parts, part):
    """Every character that Python's Unicode data knows, alone and beside a letter and a digit.

    `count` is the number of parts to split the characters into, and `seed` the part to compare.
    """
    for code in range(part, 0x110000, parts):
        char = chr(code)
        if unicodedata.category(char) in {'Cn', 'Cs', 'Co'} or 0xac10 <= code < 0xd7a0 or 0x4e10 <= code < 0x9ff0 \
                or 0x20010 <= code < 0x2a6d0 or 0x2a700 <= code < 0x33470:
            continue
        for text in (char, f'a{char}b', f'א{char}', f'{char}1'):
            yield ['site', text + '.com']


def main():
    program, kind = sys.argv[1:3]
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 5000
    seed = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    make = {'records': record_questions, 'sites': site_questions, 'characters': character_questions}[kind]
    questions = list(make(random.Random(seed), count, seed))
    lines = ''.join(json.dumps(question) + '\n' for question in questions)
    answers = subprocess.run([program], input=lines, capture_output=True, text=True, check=True).stdout.splitlines()
    assert len(answers) == len(questions), (len(answers), len(questions))
    failures = errors = 0
    for question, other in zip(questions, answers, strict=True):
        expected = json.dumps(python_answer(question))
        errors += '"error"' in expected
        if expected != other:
            failures += 1
            if failures <= 12:
                print(json.dumps(question)[:600], '\n  python:', expected[:500], '\n  other: ', other[:500])
    print(f'{kind}: {len(questions)} questions ({errors} with a refusal), {failures} differences')
    return failures != 0


if __name__ == '__main__':
    sys.exit(main())

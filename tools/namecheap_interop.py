#!/usr/bin/env python3
"""Compare how both implementations read replies of the Namecheap API. Nothing is sent to any server.

Run it with the Python implementation on PYTHONPATH:
    python tools/namecheap_interop.py target/debug/examples/namecheap_reply [count] [seed]
"""
import http.client
import io
import json
import random
import subprocess
import sys

from akdbx import namecheap

GOOD = b'''<?xml version="1.0" encoding="UTF-8"?>
<ApiResponse xmlns="http://api.namecheap.com/xml.response" Status="OK">
<Errors/><RequestedCommand>namecheap.domains.getList</RequestedCommand>
<CommandResponse Type="namecheap.domains.getList">
<DomainGetListResult><Domain Name="synthetic.invalid" Note="a &amp; b"/></DomainGetListResult>
<Paging><TotalItems>12</TotalItems><CurrentPage>1</CurrentPage></Paging></CommandResponse></ApiResponse>'''
PREFIXED = GOOD.replace(b'</', b'</n:').replace(b'<', b'<n:').replace(b'<n:/n:', b'</n:').replace(b'<n:?', b'<?').replace(
    b'xmlns=', b'xmlns:n=')
PARTS = [b'<', b'>', b'/', b'"', b"'", b' ', b'\n', b'\r', b'\t', b'&', b';', b'&#49;', b'&#x32;', b'&lt;', b'&nbsp;', b'&#0;', b'1', b'0',
         b'\xef\xbb\xbf', b'\xc3\xa9', b'\xff', b'\0', b'<!--x-->', b'<![CDATA[1]]>', b'<!DOCTYPE a>', b'<?x y?>', b'<?x?>', b'<?xml version="1.0"?>',
         b'xmlns=""', b'xmlns:p="q"', b'p:', b'xml:lang="a"', b'x:y="1"', b'<Error/>', b'<Error xmlns=""/>', b'<TotalItems>3</TotalItems>',
         b'<Paging></Paging>', b'<Paging><TotalItems/></Paging>', b'<DomainGetListResult/>', b' Status="OK"', b' Status="ERROR"', b'OK', b'n:',
         b'<CommandResponse/>', b'<RequestedCommand>x</RequestedCommand>', b'<Error Number="12"/>', b' Number="1010101"', b'L', b'l', b'\xe2\x80\x83', b'\x0b', b']]>', b'=', b':', b'\xef\xbf\xbe']


class Socket:
    """A connection whose server has already sent its reply."""

    def __init__(self, reply):
        self.reply, self.sent = reply, b''

    def makefile(self, _mode):
        return io.BytesIO(self.reply)

    def sendall(self, data):
        self.sent += data

    def close(self):
        pass


def python_answer(reply):
    connection = http.client.HTTPConnection('api.namecheap.com')
    connection.sock = server = Socket(reply)
    connection.default_port = 80
    connection.request('POST', '/xml.response', 'ApiUser=a&PageSize=10', {'Content-Type': 'application/x-www-form-urlencoded'})
    try:
        response = connection.getresponse()
        if response.status != 200:
            raise namecheap.ApiFailure('api-http-status', response.status)
        total = namecheap._total(response.read(namecheap.MAX_BODY + 1))
    except namecheap.ApiFailure as exc:
        total = exc.result
    except (OSError, http.client.HTTPException):
        total = {'reason': 'api-network'}
    return [server.sent.decode(), total]


def mutated(rng, data):
    data = bytearray(data)
    for _ in range(rng.choice([1, 1, 1, 2, 3])):
        at = rng.randrange(len(data) + 1)
        kind = rng.randrange(4)
        if kind == 0:
            data[at:at] = rng.choice(PARTS)
        elif kind == 1:
            data[at:at + rng.choice([1, 1, 2, 5, 20])] = b''
        elif kind == 2:
            data[at:at + 1] = rng.choice(PARTS)
        else:
            # Before or after a tag, where a part has a meaning.
            places = [i for i, c in enumerate(data) if c in b'<>'] or [0]
            at = rng.choice(places) + rng.randrange(2)
            data[at:at] = rng.choice(PARTS)
    return bytes(data)


def chunked(rng, body):
    out = b''
    while body:
        size = rng.randint(1, max(1, len(body)))
        out += rng.choice(['{:x}', '{:X}', '0{:x}', '{:x};a=b', '{:x} ']).format(size).encode() + b'\r\n' + body[:size] + b'\r\n'
        body = body[size:]
    return out + rng.choice([b'0\r\n\r\n', b'0\r\nX: y\r\n\r\n', b'', b'0\r\n', b'z\r\n'])


def reply(rng):
    body = rng.choice([GOOD, GOOD, PREFIXED])
    if rng.random() < .8:
        body = mutated(rng, body)
    if rng.random() < .03:
        body += b' ' * (namecheap.MAX_BODY - len(body) + rng.choice([-1, 0, 1, 50]))
    status = rng.choice([b'HTTP/1.1 200 OK'] * 12 + [b'HTTP/1.0 200', b'HTTP/1.1 302 Found', b'HTTP/1.1 500 x', b'HTTP/2 200 OK', b'HTTP/1.1', b'',
                                                     b'HTTP/1.1  200  OK', b'x 200 OK', b'HTTP/1.1 100 Continue\r\nX: y\r\n\r\nHTTP/1.1 200 OK',
                                                     b'HTTP/1.1 204 No', b'HTTP/1.1 2000 x', b'HTTP/0.9 200 OK'])
    size = str(len(body)).encode()
    head, data = rng.choice([(b'Content-Length: ' + size, body)] * 6 + [
        (b'X: y', body), (b'Transfer-Encoding: chunked', chunked(rng, body)), (b'transfer-encoding: Chunked\r\nContent-Length: 5', chunked(rng, body)),
        (b'Content-Length: 5', body), (b'Content-Length: x', body), (b'Content-Length: -3', body), (b'Content-Length: ' + size + b'0', body),
        (b'Connection: close', body), (b'Transfer-Encoding: gzip\r\nContent-Length: ' + size, body), (b'X: y\r\n' * 100, body),
        (b'Content-Length: 0', body), (b'Content-Length:\r\n ' + size, body)])
    return status + b'\r\n' + head + b'\r\n\r\n' + data


def main():
    program = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    replies = [reply(rng) for _ in range(count)]
    lines = ''.join(json.dumps(data.decode('latin-1')) + '\n' for data in replies)
    answers = subprocess.run([program], input=lines, capture_output=True, text=True, check=True).stdout.splitlines()
    failures = totals = 0
    for data, other in zip(replies, answers, strict=True):
        expected = python_answer(data)
        totals += isinstance(expected[1], int)
        if expected != json.loads(other):
            failures += 1
            if failures <= 10:
                print(data[:1200], '\n  python:', expected[1], '\n  other: ', other[-90:])
    print(f'{count} replies ({totals} with a total), {failures} differences')
    return failures != 0


if __name__ == '__main__':
    sys.exit(main())

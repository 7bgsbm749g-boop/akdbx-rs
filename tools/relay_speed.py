#!/usr/bin/env python3
"""Measure the relay server beside the Python release of akdbx-relay.

    PYTHONPATH=PATH_TO_AKDBX_RELAY python tools/relay_speed.py [--program FILE] [--reference FILE] [--repeats N] [--output FILE]

PATH_TO_AKDBX_RELAY is the source folder with akdbx_relay and its tests, and the interpreter has akdbx-relay
installed. Everything runs on 127.0.0.1 with temporary states and synthetic brokers. Each repeat starts and measures
both servers, one directly after the other, and the first one changes each time.

The phones and the brokers are processes of this program: they are the same for both servers, and they need more
processor time than the new server. So the rates of the new server are lower limits, while the processor time is that
of the server alone.
"""
import argparse
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import signal
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

from akdbx_relay.store import Store
from tests.helpers import CONTROL_CA, client_hello, write_control_cert

ROOT = Path(__file__).resolve().parent.parent
HOST = 'relay.akdbx.link'
SIDES = ('reference', 'new')
MIB = 1 << 20
PART = 65536
PAGE = 4096
PROCESSES = 8
IDLE = (0, 100, 1000)
BROKERS = [(f'{number:012d}'.translate(str.maketrans('0189', 'abcd')), f'{number:043d}') for number in range(max(IDLE))]
SETTINGS = {name: '1000000' for name in ('CONN_RATE_PER_IP', 'CONN_BURST_PER_IP', 'CONTROL_CONN_RATE_PER_IP', 'CONTROL_CONN_BURST_PER_IP', 'MAX_HANDSHAKES_PER_IP',
                                         'MAX_PENDING_HANDSHAKES', 'MAX_STREAMS_PER_IP', 'MAX_STREAMS_TOTAL', 'MAX_STREAMS_PER_BROKER', 'MAX_CONTROL_CONNECTIONS',
                                         'MAX_CONTROL_CONNECTIONS_PER_IP')}
WAYS = multiprocessing.get_context('fork')


class Server:
    def __init__(self, program, folder):
        store = Store(str(folder / 'relay.sqlite3'))
        store.db.execute('BEGIN')
        for broker, secret in BROKERS:
            store.add_broker(broker, hashlib.sha256(secret.encode()).hexdigest(), 'speed')
        store.db.execute('COMMIT')
        store.close()
        chain, key = write_control_cert(folder)
        values = SETTINGS | {'PUBLIC_HOSTS': '127.0.0.1', 'PUBLIC_PORT': '0', 'HEALTH_HOST': '', 'STATE_PATH': str(folder / 'relay.sqlite3'), 'CONTROL_CERT_FILE': chain,
                             'CONTROL_KEY_FILE': key}
        environment = {name: value for name, value in os.environ.items() if not name.startswith('AKDBX_RELAY_')}
        self.process = subprocess.Popen([program], env=environment | {f'AKDBX_RELAY_{name}': value for name, value in values.items()}, stderr=subprocess.PIPE, text=True)
        for line in self.process.stderr:
            if 'listening: public' in line:
                self.port = int(line.split('port ')[1].split()[0])
                break
        threading.Thread(target=self.process.stderr.read, daemon=True).start()

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        self.process.wait()

    def memory(self):
        """The memory that is in use now, in MiB."""
        status = Path(f'/proc/{self.process.pid}/status').read_text()
        return int(status.split('VmRSS:')[1].split()[0]) / 1024

    def processor(self):
        """The seconds of processor time until now."""
        fields = Path(f'/proc/{self.process.pid}/stat').read_text().rpartition(')')[2].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')


# The broker

class Broker:
    """The control channel and the streams of one broker. Its phones say what they want behind their ClientHello."""

    def __init__(self, port, number):
        self.port, (self.name, self.secret) = port, BROKERS[number]
        self.tls, self.session = CONTROL_CA.client_context(), None

    def websocket(self, path):
        tcp = socket.create_connection(('127.0.0.1', self.port))
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        connection = self.tls.wrap_socket(tcp, server_hostname=HOST, session=self.session)
        connection.sendall(f'GET {path} HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer {self.secret}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                           'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n'.encode())
        head = b''
        while b'\r\n\r\n' not in head:
            part = connection.recv(PART)
            if not part:
                raise ConnectionError(head)
            head += part
        self.session = connection.session
        assert b' 101 ' in head.split(b'\r\n')[0], head
        return connection, head.partition(b'\r\n\r\n')[2]

    def serve(self, ready):
        control, data = self.websocket('/api/v1/connect')
        ready.set()
        while part := control.recv(PART):
            data += part
            while len(data) >= 2 and len(data) >= 2 + data[1]:
                message, data = json.loads(data[2:2 + data[1]]), data[2 + data[1]:]
                if message['type'] == 'open':
                    threading.Thread(target=self.stream, args=(message['stream'],), daemon=True).start()
                else:
                    control.sendall(frame(b'{"type":"pong"}', 0x81))

    def stream(self, stream_id):
        connection, data = self.websocket('/api/v1/stream/' + stream_id)
        with connection:
            while MARK not in data or len(data.partition(MARK)[2]) < 9:
                data += connection.recv(PART)
            way, size = struct.unpack('>BQ', data.partition(MARK)[2][:9])
            if way == 0:
                whole = frame(bytes(PART))
                for _ in range(size // PART):
                    connection.sendall(whole)
                if size % PART:
                    connection.sendall(frame(bytes(size % PART)))
            else:
                got, buffer = 0, bytearray(4 * PART)
                while got < size:
                    got += connection.recv_into(buffer)
                connection.sendall(frame(b'done'))
            connection.sendall(frame(struct.pack('>H', 1000), 0x88))
            while connection.recv(PART):
                pass


MARK = b'the phone wants:'


def frame(payload, first=0x82):
    """A message with a mask of zeros, so that the bytes stay as they are."""
    size = len(payload)
    head = bytes([first, 0x80 | size]) if size < 126 else bytes([first, 0xfe]) + struct.pack('>H', size) if size < 65536 else bytes([first, 0xff]) + struct.pack('>Q', size)
    return head + bytes(4) + payload


def start_brokers(port, numbers):
    def run(number, ready):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        Broker(port, number).serve(ready)

    started = []
    for number in numbers:
        ready = WAYS.Event()
        process = WAYS.Process(target=run, args=(number, ready), daemon=True)
        process.start()
        started.append((process, ready))
    for _, ready in started:
        assert ready.wait(20)
    time.sleep(0.1)
    return [process for process, _ in started]


# The phones

def ask(port, hello, way, size, until_end=False):
    """One stream. Gives the times of the first byte, the last byte, and the end of the connection."""
    began = time.perf_counter()
    with socket.create_connection(('127.0.0.1', port)) as phone:
        phone.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        phone.sendall(hello + MARK + struct.pack('>BQ', way, size))
        if way == 1:
            whole = bytes(16 * PART)
            for _ in range(size // len(whole)):
                phone.sendall(whole)
        expected = size if way == 0 else 4
        got, first, buffer = 0, None, bytearray(4 * PART)
        while got < expected:
            count = phone.recv_into(buffer)
            if not count:
                raise ConnectionError(f'{got} of {expected} bytes')
            first = first or time.perf_counter() - began
            got += count
        last = time.perf_counter() - began
        if until_end:
            while phone.recv(PART):
                pass
        return first, last, time.perf_counter() - began


def in_processes(work, count):
    """Run the same work in processes at one time. Gives the results and the time from the common start."""
    barrier, results = WAYS.Barrier(count + 1), WAYS.Queue()

    def run(number):
        barrier.wait()
        results.put(work(number))

    processes = [WAYS.Process(target=run, args=(number,), daemon=True) for number in range(count)]
    for process in processes:
        process.start()
    barrier.wait()
    began = time.perf_counter()
    found = [results.get(timeout=60) for _ in processes]
    return found, time.perf_counter() - began


def measure(program, options):
    found = {}
    with tempfile.TemporaryDirectory() as folder:
        server = Server(program, Path(folder))
        try:
            time.sleep(0.3)
            memory(server, found)
            hellos = [client_hello(f'{name}.akdbx.link') for name, _ in BROKERS[:PROCESSES]]
            brokers = start_brokers(server.port, range(PROCESSES))
            pages(server, hellos, found, options)
            streams(server, hellos, found, options)
            for broker in brokers:
                broker.terminate()
        finally:
            server.stop()
    return found


def memory(server, found):
    """Idle brokers in one process, after the server has nothing left to do."""
    held = []
    for count in IDLE:
        while len(held) < count:
            held.append(Broker(server.port, len(held)).websocket('/api/v1/connect')[0])
        time.sleep(0.5)
        found[f'memory with {count} idle brokers (MiB)'] = server.memory()
    for connection in held:
        connection.close()
    time.sleep(0.3)


def pages(server, hellos, found, options):
    for _ in range(5):
        ask(server.port, hellos[0], 0, PAGE)
    times = [ask(server.port, hellos[0], 0, PAGE) for _ in range(options.pages)]
    found['small page: first byte (ms)'] = statistics.median(time[0] for time in times) * 1000
    found['small page: last byte (ms)'] = statistics.median(time[1] for time in times) * 1000
    found['small page: end of the connection (ms)'] = ask(server.port, hellos[0], 0, PAGE, True)[2] * 1000

    def many(number):
        end, count = time.perf_counter() + options.seconds, 0
        while time.perf_counter() < end:
            ask(server.port, hellos[number], 0, PAGE)
            count += 1
        return count

    before = server.processor()
    counts, seconds = in_processes(many, PROCESSES)
    found['small pages per second, 8 phones at one time'] = sum(counts) / seconds
    found['processor time for one small page (ms)'] = (server.processor() - before) / sum(counts) * 1000


def streams(server, hellos, found, options):
    for name, way in (('to the phone', 0), ('to the broker', 1)):
        size, before = options.size * MIB, server.processor()
        _, last, _ = ask(server.port, hellos[0], way, size)
        found[f'one stream {name} (MiB/s)'] = options.size / last
        found[f'processor time for one GiB {name} (s)'] = (server.processor() - before) * 1024 / options.size

    def eight(number):
        threads = [threading.Thread(target=ask, args=(server.port, hellos[number], 0, options.size * MIB // 32)) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    _, seconds = in_processes(eight, PROCESSES)
    found['64 streams to the phone (MiB/s)'] = options.size * 2 / seconds
    found['memory after all streams (MiB)'] = server.memory()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--program', dest='new', default=str(ROOT / 'target/release/akdbx-relay'))
    parser.add_argument('--reference', default=str(Path(sys.executable).parent / 'akdbx-relay'))
    parser.add_argument('--repeats', type=int, default=4)
    parser.add_argument('--pages', type=int, default=60, help='small pages one after the other')
    parser.add_argument('--seconds', type=float, default=1.0, help='for the small pages at one time')
    parser.add_argument('--size', type=int, default=256, help='MiB of one stream')
    parser.add_argument('--output', help='write all values to this JSON file')
    options = parser.parse_args()
    runs = {side: [] for side in SIDES}
    for repeat in range(options.repeats):
        for side in SIDES if repeat % 2 == 0 else SIDES[::-1]:
            runs[side].append(measure(getattr(options, side), options))
    if options.output:
        Path(options.output).write_text(json.dumps(runs, indent=1))
    print(f'medians of {options.repeats} repeats\n\n| | reference | new |\n|---|---:|---:|')
    for name in runs['new'][0]:
        values = [statistics.median(run[name] for run in runs[side]) for side in SIDES]
        print(f'| {name} | ' + ' | '.join(f'{value:.0f}' if value >= 100 else f'{value:.2f}' for value in values) + ' |')


if __name__ == '__main__':
    main()

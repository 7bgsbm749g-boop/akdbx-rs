"""A small DevTools client with the standard library only. The tests use it to prepare and look at their own pages.

Every value that a test expects in a page gets there through the program under test, never through this client.
"""
import base64
import json
import os
import socket
import struct
import threading
import time


class WebSocket:
    """The text messages of a loopback WebSocket."""

    def __init__(self, port, path):
        self.socket = socket.create_connection(('127.0.0.1', port), timeout=20)
        key = base64.b64encode(os.urandom(16)).decode()
        self.socket.sendall((f'GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n'
                             f'Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n')
                            .encode())
        self.stream = self.socket.makefile('rb')
        status = self.stream.readline()
        while self.stream.readline() not in (b'\r\n', b''):
            pass
        if b' 101 ' not in status:
            raise ConnectionError(f'the browser refused the connection: {status!r}')

    def _send(self, kind, data):
        mask = os.urandom(4)
        size = len(data)
        length = (bytes([128 | size]) if size < 126 else b'\xfe' + struct.pack('>H', size) if size < 65536
                  else b'\xff' + struct.pack('>Q', size))
        masked = (int.from_bytes(data, 'big') ^ int.from_bytes((mask * (size // 4 + 1))[:size], 'big')
                  ).to_bytes(size, 'big')
        self.socket.sendall(bytes([128 | kind]) + length + mask + masked)

    def send(self, text):
        self._send(1, text.encode())

    def _read(self, size):
        data = self.stream.read(size)
        if data is None or len(data) < size:
            raise ConnectionError('the browser closed the connection')
        return data

    def receive(self):
        message = b''
        while True:
            first, size = self._read(2)
            size &= 127
            if size > 125:
                size = struct.unpack('>H', self._read(2))[0] if size == 126 else struct.unpack('>Q', self._read(8))[0]
            data = self._read(size)
            kind = first & 15
            if kind == 8:
                raise ConnectionError('the browser closed the connection')
            if kind == 9:
                self._send(10, data)
            elif kind < 8:
                message += data
                if first & 128:
                    return message.decode()

    def close(self):
        self.socket.close()


class DevToolsError(Exception):
    pass


class DevTools:
    """Commands to one browser, over its debugging port."""

    def __init__(self, port, path):
        self.connection = WebSocket(port, path)
        self.connection.socket.settimeout(60)
        self.last = 0
        self.lock = threading.Lock()

    def call(self, method, parameters=None, session=None):
        with self.lock:
            self.last += 1
            request = {'id': self.last, 'method': method, 'params': parameters or {}}
            if session:
                request['sessionId'] = session
            self.connection.send(json.dumps(request))
            while True:
                answer = json.loads(self.connection.receive())
                if answer.get('id') == self.last:
                    if 'error' in answer:
                        raise DevToolsError(answer['error'].get('message'))
                    return answer['result']

    def targets(self):
        return self.call('Target.getTargets')['targetInfos']

    def attach(self, target):
        return self.call('Target.attachToTarget', {'targetId': target, 'flatten': True})['sessionId']

    def close(self):
        self.connection.close()


class Page:
    """One tab, or one frame that has a process of its own."""

    def __init__(self, devtools, target):
        self.devtools, self.target = devtools, target
        self.session = devtools.attach(target)

    def call(self, method, parameters=None):
        return self.devtools.call(method, parameters, self.session)

    def run(self, script):
        """The value of an expression. A promise is awaited."""
        answer = self.call('Runtime.evaluate', {'expression': script, 'returnByValue': True, 'awaitPromise': True,
                                                'userGesture': True, **self.world()})
        if 'exceptionDetails' in answer:
            details = answer['exceptionDetails']
            raise DevToolsError(details.get('exception', {}).get('description') or details['text'])
        return answer['result'].get('value')

    def world(self):
        """Where scripts run: the page's own world."""
        return {}

    def wait(self, script, seconds=20):
        """Wait until the expression is true. A page that is just loading counts as false."""
        end = time.monotonic() + seconds
        while True:
            try:
                value = self.run(script)
                if value:
                    return value
            except DevToolsError:
                pass
            if time.monotonic() > end:
                raise AssertionError(f'the page did not reach {script!r}; it shows {self.text()!r}')
            time.sleep(0.05)

    def text(self):
        try:
            return self.run('document.body.innerText')
        except DevToolsError as error:
            return str(error)

    def open(self, url):
        self.call('Page.navigate', {'url': url})
        self.wait(f'location.href === {json.dumps(url)} && document.readyState === "complete"')
        return self

    @property
    def frame(self):
        """The ID of the main frame, as agents read it from their own browser tools."""
        return self.call('Page.getFrameTree')['frameTree']['frame']['id']

    def frames(self):
        found, waiting = [], [self.call('Page.getFrameTree')['frameTree']]
        while waiting:
            tree = waiting.pop(0)
            found.append(tree['frame'])
            waiting += tree.get('childFrames', [])
        return found

    def focus(self, selector):
        self.show()
        self.run(f'document.querySelector({json.dumps(selector)}).focus()')
        self.wait(f'document.hasFocus() && document.activeElement.matches({json.dumps(selector)})')

    def show(self):
        """Make this tab the front one. A frame is in front with its page."""
        try:
            self.call('Page.bringToFront')
        except DevToolsError:
            pass

    def value(self, selector):
        return self.run(f'document.querySelector({json.dumps(selector)}).value')

    def values(self):
        return self.run("Object.fromEntries(Array.from(document.querySelectorAll('input, select'), "
                        "e => [e.id, e.value]).filter(pair => pair[1]))")

    def click(self, selector):
        """A real click, so the page sees a user's gesture."""
        self.show()
        x, y = self.wait(f'(() => {{ const e = document.querySelector({json.dumps(selector)}); if (!e) return null;'
                         "e.scrollIntoView({block: 'center'}); const r = e.getBoundingClientRect();"
                         'return r.width && r.height ? [r.x + r.width / 2, r.y + r.height / 2] : null; })()')
        for kind in ('mousePressed', 'mouseReleased'):
            self.call('Input.dispatchMouseEvent', {'type': kind, 'x': x, 'y': y, 'button': 'left', 'clickCount': 1})

    def check(self, selector):
        """Set a checkbox or a choice. The browser can drop a click that comes just after a page loads."""
        for _ in range(5):
            self.click(selector)
            if self.run(f'document.querySelector({json.dumps(selector)}).checked'):
                return
        raise AssertionError(f'{selector} takes no click')

    def type(self, selector, text):
        self.focus(selector)
        self.run(f'document.querySelector({json.dumps(selector)}).select?.()')
        self.call('Input.insertText', {'text': text})

    def close(self):
        self.devtools.call('Target.closeTarget', {'targetId': self.target})


class Frame(Page):
    """A child frame in the process of its page. Its scripts run in a world of their own, beside the frame's."""

    def __init__(self, page, frame):
        self.devtools, self.session, self.target = page.devtools, page.session, frame

    def world(self):
        return {'contextId': self.call('Page.createIsolatedWorld', {'frameId': self.target})['executionContextId']}

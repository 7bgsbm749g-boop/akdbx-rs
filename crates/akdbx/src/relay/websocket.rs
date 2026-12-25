//! The client side of a WebSocket, with every limit checked before a payload is read.

use super::api::Endpoint;
use super::tls::{NetError, TlsSocket};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tungstenite::handshake::{client::generate_key, derive_accept_key};
use tungstenite::protocol::frame::coding::{CloseCode, Data, OpCode};
use tungstenite::protocol::frame::{CloseFrame, Frame};
use zeroize::Zeroizing;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A message has at most this many fragments.
pub const MAX_FRAGMENTS: usize = 256;
/// The most that is read before the upgrade is accepted: status line, headers and any error body.
pub const UPGRADE_RESPONSE_LIMIT: usize = 64 * 1024;
const CONTROL_LIMIT: u64 = 125;
const READ: usize = 16384;

/// Why a WebSocket failed. The text names the failure for the log and never holds received content.
#[derive(Debug)]
pub enum SocketError {
    /// The connection or its TLS handshake failed.
    Net(NetError),
    /// The relay answered the upgrade with this status.
    Status(u16),
    BadHandshake,
    UpgradeTooLarge,
    Closed,
    TimedOut,
    Protocol,
    /// A message over the limits.
    MessageTooLarge,
    /// The relay closed the connection or broke the relay's own protocol.
    Ended,
    Thread,
}

impl fmt::Display for SocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SocketError::Net(error) => error.name(),
            SocketError::Status(status) => return write!(f, "WebSocketBadStatusException {status}"),
            SocketError::BadHandshake => "WebSocketException",
            SocketError::UpgradeTooLarge => "UpgradeTooLarge",
            SocketError::Closed => "WebSocketConnectionClosedException",
            SocketError::TimedOut => "WebSocketTimeoutException",
            SocketError::Protocol => "WebSocketProtocolException",
            SocketError::MessageTooLarge => "MessageTooLarge",
            SocketError::Ended => "ConnectionError",
            SocketError::Thread => "RuntimeError",
        })
    }
}

impl std::error::Error for SocketError {}

impl From<NetError> for SocketError {
    fn from(error: NetError) -> Self {
        match error {
            NetError::TimedOut => SocketError::TimedOut,
            error => SocketError::Net(error),
        }
    }
}

pub type Result<T> = std::result::Result<T, SocketError>;

/// One received message.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Close,
}

/// The connection below a WebSocket.
pub trait Transport: Send + Sync {
    /// Some bytes, or 0 at the end.
    fn recv(&self, buffer: &mut [u8]) -> std::result::Result<usize, NetError>;
    /// All of the bytes, never mixed with those of another call.
    fn send(&self, data: &[u8]) -> std::result::Result<(), NetError>;
}

impl Transport for TlsSocket {
    fn recv(&self, buffer: &mut [u8]) -> std::result::Result<usize, NetError> {
        TlsSocket::recv(self, buffer)
    }

    fn send(&self, data: &[u8]) -> std::result::Result<(), NetError> {
        TlsSocket::send(self, data)
    }
}

/// An open WebSocket. One thread receives; any thread sends.
pub struct WebSocket<T: Transport = TlsSocket> {
    pub socket: Arc<T>,
}

/// Reads the answer to an upgrade, at most [`UPGRADE_RESPONSE_LIMIT`] bytes of it.
struct Upgrade<'a, T: Transport> {
    socket: &'a T,
    left: usize,
}

impl<T: Transport> Upgrade<'_, T> {
    fn recv(&mut self, buffer: &mut [u8]) -> Result<usize> {
        if self.left == 0 {
            return Err(SocketError::UpgradeTooLarge);
        }
        let size = buffer.len().min(self.left);
        let count = self.socket.recv(&mut buffer[..size])?;
        self.left -= count;
        if count == 0 { Err(SocketError::Closed) } else { Ok(count) }
    }

    /// One line. Byte by byte, because the first frame can follow the headers at once.
    fn line(&mut self) -> Result<String> {
        let mut line = Vec::new();
        while line.last() != Some(&b'\n') {
            let mut byte = [0];
            self.recv(&mut byte)?;
            line.push(byte[0]);
        }
        let line = String::from_utf8(line).map_err(|_| SocketError::BadHandshake)?;
        Ok(line.trim().to_owned())
    }

    fn skip(&mut self, mut size: u64) -> Result<()> {
        let mut buffer = [0; READ];
        while size > 0 {
            let part = size.min(READ as u64) as usize;
            size -= self.recv(&mut buffer[..part])? as u64;
        }
        Ok(())
    }

    /// Accept only a valid `101` answer for `key`.
    ///
    /// A redirect is not followed: it would send the bearer secret on another connection, and let the relay
    /// make this broker connect to its local network.
    fn accept(&mut self, key: &str) -> Result<()> {
        let status = self.line()?;
        let status = status.split(' ').nth(1).and_then(|status| status.parse::<u16>().ok());
        let status = status.ok_or(SocketError::BadHandshake)?;
        let mut headers = Vec::new();
        loop {
            let line = self.line()?;
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').ok_or(SocketError::BadHandshake)?;
            headers.push((name.to_ascii_lowercase(), value.trim().to_ascii_lowercase()));
        }
        let header = |name: &str| headers.iter().rev().find(|header| header.0 == name).map(|h| h.1.as_str());
        match status {
            101 => {}
            301 | 302 | 303 | 307 | 308 => return Err(SocketError::Ended),
            status => {
                if let Some(length) = header("content-length").filter(|length| !length.is_empty()) {
                    self.skip(length.parse().map_err(|_| SocketError::BadHandshake)?)?;
                }
                return Err(SocketError::Status(status));
            }
        }
        let has = |name: &str, wanted: &str| {
            header(name).is_some_and(|value| value.split(',').any(|item| item.trim() == wanted))
        };
        let accepted =
            header("sec-websocket-accept") == Some(&derive_accept_key(key.as_bytes()).to_lowercase());
        if has("upgrade", "websocket") && has("connection", "upgrade") && accepted {
            Ok(())
        } else {
            Err(SocketError::BadHandshake)
        }
    }
}

/// Connect to the relay and switch to a WebSocket. `timeout` then limits each read and write.
pub fn open(endpoint: &Endpoint, path: &str, secret: &str, timeout: Duration) -> Result<WebSocket> {
    let socket = endpoint.open_socket(CONNECT_TIMEOUT).map_err(SocketError::Net)?;
    let upgraded = upgrade(&socket, endpoint.authority(), path, secret)
        .and_then(|()| socket.set_timeout(timeout).map_err(SocketError::Net));
    match upgraded {
        Ok(()) => Ok(WebSocket { socket: Arc::new(socket) }),
        Err(error) => {
            socket.abort();
            Err(error)
        }
    }
}

fn upgrade(socket: &impl Transport, host: &str, path: &str, secret: &str) -> Result<()> {
    let key = generate_key();
    let mut request = Zeroizing::new(String::with_capacity(1024));
    for part in [
        "GET ",
        path,
        " HTTP/1.1\r\nUpgrade: websocket\r\nHost: ",
        host,
        "\r\nSec-WebSocket-Key: ",
        &key,
        "\r\nSec-WebSocket-Version: 13\r\nConnection: Upgrade\r\nAuthorization: Bearer ",
        secret,
        "\r\n\r\n",
    ] {
        request.push_str(part);
    }
    socket.send(request.as_bytes())?;
    Upgrade { socket, left: UPGRADE_RESPONSE_LIMIT }.accept(&key)
}

impl<T: Transport> WebSocket<T> {
    fn send(&self, mut frame: Frame) -> Result<()> {
        frame.header_mut().mask = Some(crate::random::bytes());
        let mut data = Vec::with_capacity(frame.len());
        frame.format(&mut data).map_err(|_| SocketError::Protocol)?;
        Ok(self.socket.send(&data)?)
    }

    pub fn send_text(&self, text: &'static str) -> Result<()> {
        self.send(Frame::message(text.as_bytes(), OpCode::Data(Data::Text), true))
    }

    pub fn send_binary(&self, data: Vec<u8>) -> Result<()> {
        self.send(Frame::message(data, OpCode::Data(Data::Binary), true))
    }

    pub fn send_close(&self) -> Result<()> {
        self.send(Frame::close(Some(CloseFrame { code: CloseCode::Normal, reason: "".into() })))
    }

    /// Append `size` bytes to `output`. It grows with what arrives, not with what a header declares.
    fn read(&self, size: usize, output: &mut Vec<u8>) -> Result<()> {
        let end = output.len() + size;
        while output.len() < end {
            let start = output.len();
            output.resize(start + (end - start).min(READ), 0);
            let count = self.socket.recv(&mut output[start..])?;
            output.truncate(start + count);
            if count == 0 {
                return Err(SocketError::Closed);
            }
        }
        Ok(())
    }

    fn read_array<const N: usize>(&self) -> Result<[u8; N]> {
        let mut data = Vec::with_capacity(N);
        self.read(N, &mut data)?;
        data.try_into().map_err(|_| SocketError::Closed)
    }

    /// The next message, or a close. Pings are answered and pongs skipped.
    ///
    /// The size and the number of fragments are checked from each frame's header: a message over `limit` bytes
    /// or over the fragment limit, or an oversize control frame, fails before its payload is read.
    pub fn receive(&self, limit: usize) -> Result<Received> {
        let mut message: Option<(Data, Vec<u8>)> = None;
        let mut fragments = 0;
        loop {
            let [first, second] = self.read_array()?;
            let length = match second & 0x7f {
                126 => u64::from(u16::from_be_bytes(self.read_array()?)),
                127 => u64::from_be_bytes(self.read_array()?),
                length => u64::from(length),
            };
            let (last, opcode) = (first & 0x80 != 0, first & 0x0f);
            if opcode >= 8 {
                if length > CONTROL_LIMIT {
                    return Err(SocketError::MessageTooLarge);
                }
            } else {
                fragments += 1;
                let size = message.as_ref().map_or(0, |message| message.1.len()) as u64;
                if fragments > MAX_FRAGMENTS || size.saturating_add(length) > limit as u64 {
                    return Err(SocketError::MessageTooLarge);
                }
            }
            let mask: Option<[u8; 4]> = if second & 0x80 != 0 { Some(self.read_array()?) } else { None };
            let mut control = Vec::new();
            let payload = match (opcode, &mut message) {
                (0..8, Some((_, data))) => data,
                _ => &mut control,
            };
            let start = payload.len();
            self.read(length as usize, payload)?;
            if let Some(mask) = mask {
                payload[start..].iter_mut().zip(mask.iter().cycle()).for_each(|(byte, mask)| *byte ^= mask);
            }
            if first & 0x70 != 0 {
                return Err(SocketError::Protocol);
            }
            match opcode {
                0 if message.is_some() => {}
                1 if message.is_none() => message = Some((Data::Text, control)),
                2 if message.is_none() => message = Some((Data::Binary, control)),
                8 => {
                    if !valid_close(&control) {
                        return Err(SocketError::Protocol);
                    }
                    let _ = self.send_close();
                    return Ok(Received::Close);
                }
                9 if last => {
                    self.send(Frame::pong(control))?;
                    continue;
                }
                10 => continue,
                _ => return Err(SocketError::Protocol),
            }
            if last && let Some((kind, data)) = message.take() {
                return Ok(if matches!(kind, Data::Text) {
                    Received::Text(data)
                } else {
                    Received::Binary(data)
                });
            }
        }
    }
}

fn valid_close(payload: &[u8]) -> bool {
    match payload {
        [] => true,
        [_] => false,
        [high, low, ..] => {
            matches!(u16::from_be_bytes([*high, *low]), 1000..=1003 | 1005..=1015 | 3000..5000)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fakes::frame_header as header;
    use super::*;
    use parking_lot::Mutex;
    use std::collections::VecDeque;

    /// The relay's bytes, and what the client sent.
    #[derive(Default)]
    struct Tape {
        incoming: Mutex<VecDeque<u8>>,
        sent: Mutex<Vec<u8>>,
    }

    impl Transport for Tape {
        fn recv(&self, buffer: &mut [u8]) -> std::result::Result<usize, NetError> {
            let mut incoming = self.incoming.lock();
            if incoming.is_empty() {
                return Err(NetError::TimedOut);
            }
            // Short reads: a frame arrives in parts.
            let count = buffer.len().min(incoming.len()).min(1000);
            for (byte, value) in buffer.iter_mut().zip(incoming.drain(..count)) {
                *byte = value;
            }
            Ok(count)
        }

        fn send(&self, data: &[u8]) -> std::result::Result<(), NetError> {
            self.sent.lock().extend_from_slice(data);
            Ok(())
        }
    }

    fn receive(data: &[u8], limit: usize) -> (String, Vec<u8>, usize) {
        let ws = WebSocket { socket: Arc::new(Tape::default()) };
        ws.socket.incoming.lock().extend(data);
        let result = match ws.receive(limit) {
            Ok(Received::Text(data)) => format!("text {}", data.len()),
            Ok(Received::Binary(data)) => format!("binary {}", data.len()),
            Ok(Received::Close) => "close".to_owned(),
            Err(error) => error.to_string(),
        };
        let sent = ws.socket.sent.lock().clone();
        (result, sent, ws.socket.incoming.lock().len())
    }

    #[test]
    fn messages_up_to_the_limits_are_read_and_larger_ones_are_not() {
        for limit in [4096, 256 * 1024] {
            let piece = vec![b'a'; limit / MAX_FRAGMENTS];
            // A ping between messages is answered, not returned.
            let mut data = [header(9, 9, true), b"keepalive".to_vec()].concat();
            for index in 0..MAX_FRAGMENTS {
                let opcode = if index == 0 { 2 } else { 0 };
                data.extend(header(opcode, piece.len() as u64, index == MAX_FRAGMENTS - 1));
                data.extend(&piece);
            }
            let (result, sent, left) = receive(&data, limit);
            assert_eq!((result, left), (format!("binary {limit}"), 0));
            let mask = &sent[2..6];
            assert_eq!(sent[..2], [0x8a, 0x80 | 9]);
            let text: Vec<u8> = sent[6..].iter().zip(mask.iter().cycle()).map(|(a, b)| a ^ b).collect();
            assert_eq!(text, b"keepalive");
            // One byte more is refused from the header alone.
            assert_eq!(receive(&header(2, limit as u64 + 1, true), limit).0, "MessageTooLarge");
            let empty = [header(2, 0, false), header(0, 0, false).repeat(MAX_FRAGMENTS)].concat();
            assert_eq!(receive(&empty, limit).0, "MessageTooLarge");
            assert_eq!(receive(&header(9, 126, true), limit).0, "MessageTooLarge");
            assert_eq!(receive(&header(2, u64::MAX, true), limit).0, "MessageTooLarge");
        }
    }

    #[test]
    fn frames_that_break_the_protocol_end_the_connection() {
        let frame = |opcode, payload: &[u8], last| {
            [header(opcode, payload.len() as u64, last), payload.to_vec()].concat()
        };
        let protocol = "WebSocketProtocolException";
        for (data, expected) in [
            (frame(1, b"hello", true), "text 5"),
            ([vec![0x82, 0x81, 1, 2, 3, 4], vec![b'x' ^ 1]].concat(), "binary 1"),
            (frame(10, b"x", true), "WebSocketTimeoutException"),
            (frame(0, b"x", true), protocol),
            ([frame(1, b"x", false), frame(2, b"y", true)].concat(), protocol),
            (frame(3, b"x", true), protocol),
            (frame(11, b"x", true), protocol),
            (frame(9, b"x", false), protocol),
            (vec![0xc1, 1, b'x'], protocol),
            (frame(8, b"", true), "close"),
            (frame(8, &1001u16.to_be_bytes(), true), "close"),
            (frame(8, &4000u16.to_be_bytes(), true), "close"),
            (frame(8, &1004u16.to_be_bytes(), true), protocol),
            (frame(8, &5000u16.to_be_bytes(), true), protocol),
            (frame(8, b"x", true), protocol),
        ] {
            let (result, sent, _) = receive(&data, 4096);
            assert_eq!(result, expected, "{data:?}");
            assert_eq!(sent.first() == Some(&0x88), expected == "close");
        }
        let (result, ..) =
            receive(&[frame(1, b"a", false), frame(9, b"", true), frame(0, b"b", true)].concat(), 2);
        assert_eq!(result, "text 2");
    }

    #[test]
    fn only_a_valid_switch_answer_is_accepted() {
        let accept = derive_accept_key(b"key");
        let answer = |status: &str, headers: &str| format!("HTTP/1.1 {status}\r\n{headers}\r\n");
        let good = format!(
            "Upgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
        );
        let result = |text: String| {
            let tape = Tape::default();
            tape.incoming.lock().extend(text.as_bytes());
            let result = Upgrade { socket: &tape, left: UPGRADE_RESPONSE_LIMIT }.accept("key");
            result.map_or_else(|error| error.to_string(), |()| "ok".to_owned())
        };
        assert_eq!(result(answer("101 Switching Protocols", &good)), "ok");
        assert_eq!(result(answer("101", &good.replace(&accept, "x"))), "WebSocketException");
        assert_eq!(result(answer("101", "")), "WebSocketException");
        assert_eq!(result(answer("101", "no colon\r\n")), "WebSocketException");
        assert_eq!(result("nonsense\r\n\r\n".into()), "WebSocketException");
        assert_eq!(result(answer("302 Found", "Location: ws://127.0.0.1:1\r\n")), "ConnectionError");
        assert_eq!(
            result(answer("401 No", "Content-Length: 2\r\n") + "{}"),
            "WebSocketBadStatusException 401"
        );
        assert_eq!(result(answer("401 No", "")), "WebSocketBadStatusException 401");
        assert_eq!(result(answer("503 No", "Content-Length: x\r\n")), "WebSocketException");
        assert_eq!(
            result(answer("503 No", "Content-Length: 1073741824\r\n") + &"x".repeat(100_000)),
            "UpgradeTooLarge"
        );
    }
}

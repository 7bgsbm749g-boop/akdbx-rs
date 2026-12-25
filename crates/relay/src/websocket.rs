//! The server side of a WebSocket after its handshake.
//!
//! The payload of a binary message is given out as it arrives, so the relay never holds a whole message. Texts are
//! only used on the control channel, where they are short.

use crate::http::{Connection, finish};
use std::future::poll_fn;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout_at};

/// Most fragments of one message. Real clients send one frame for each message.
const MAX_FRAGMENTS: usize = 256;
/// The longest payload of a control frame.
const MAX_CONTROL: u64 = 125;
/// For a whole close: the closing frame, the peer's answer, and everything that waits in front of it.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// While more than this waits for a peer that does not read, nothing is read from it, so that its pings cannot fill
/// the memory with pongs.
const MAX_BACKLOG: usize = 16 * 1024;
/// The longest header of a frame from the relay.
pub const MAX_HEADER: usize = 10;

const CONTINUATION: u8 = 0;
const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

/// A close code and its reason.
pub type Closing = (u16, String);

fn fault<T>(code: u16, reason: impl Into<String>) -> Result<T, Closing> {
    Err((code, reason.into()))
}

#[derive(Debug, PartialEq)]
enum Event {
    /// A part of a binary message, at this place of the input, and whether the message ends with it.
    Binary(Range<usize>, bool),
    Text(String),
    Ping(Vec<u8>),
    Close(Vec<u8>),
}

struct Frame {
    opcode: u8,
    last: bool,
    left: u64,
    mask: [u8; 4],
}

/// Takes the frames of a client apart.
struct Decoder {
    /// The longest message.
    max: usize,
    /// The part of a frame header that has arrived.
    header: [u8; 14],
    have: usize,
    /// The frame whose payload is arriving.
    frame: Option<Frame>,
    /// The payload of a control frame.
    control: Vec<u8>,
    /// The length of the finished frames of a message that is not complete, and their number.
    message: Option<(usize, usize)>,
    /// A text message that is not complete. `None` during a binary message.
    text: Option<Vec<u8>>,
    /// The code in the client's closing frame.
    peer_code: Option<u16>,
}

impl Decoder {
    fn new(max: usize) -> Self {
        let (header, control) = ([0; 14], Vec::new());
        Decoder { max, header, have: 0, frame: None, control, message: None, text: None, peer_code: None }
    }

    /// The next event in `data` after `at`, which moves on. `None` when more data is needed. The payload is
    /// unmasked in place.
    fn next(&mut self, data: &mut [u8], at: &mut usize) -> Result<Option<Event>, Closing> {
        loop {
            let Some(frame) = &mut self.frame else {
                let Some(&byte) = data.get(*at) else { return Ok(None) };
                *at += 1;
                self.header[self.have] = byte;
                self.have += 1;
                if let Some(frame) = self.read_header()? {
                    self.start(frame);
                }
                continue;
            };
            let length = frame.left.min((data.len() - *at) as u64) as usize;
            let range = *at..*at + length;
            let part = &mut data[range.clone()];
            unmask(part, frame.mask);
            frame.mask.rotate_left(length % 4);
            frame.left -= length as u64;
            *at += length;
            let (done, last, opcode) = (frame.left == 0, frame.last, frame.opcode);
            if done {
                self.frame = None;
            } else if length == 0 {
                return Ok(None);
            }
            if opcode >= CLOSE {
                self.control.extend_from_slice(part);
                if done {
                    let payload = std::mem::take(&mut self.control);
                    match opcode {
                        CLOSE => return self.close(payload).map(Some),
                        PING => return Ok(Some(Event::Ping(payload))),
                        _ => {}
                    }
                }
                continue;
            }
            match &mut self.text {
                None => {
                    self.message = self.message.filter(|_| !(done && last));
                    return Ok(Some(Event::Binary(range, done && last)));
                }
                Some(text) => text.extend_from_slice(part),
            }
            if done && last {
                self.message = None;
                let text = String::from_utf8(self.text.take().unwrap_or_default());
                return text.map(|text| Some(Event::Text(text))).or_else(|_| fault(1007, "invalid UTF-8"));
            }
        }
    }

    /// The frame that starts with the header, when the header is complete.
    fn read_header(&self) -> Result<Option<Frame>, Closing> {
        let &[first, second, ref rest @ ..] = &self.header[..self.have] else { return Ok(None) };
        let (opcode, last) = (first & 15, first & 0x80 != 0);
        if !matches!(opcode, CONTINUATION | TEXT | BINARY | CLOSE | PING | PONG) {
            return fault(1002, "invalid opcode");
        }
        if second & 0x80 == 0 {
            return fault(1002, "incorrect masking");
        }
        let (short, extended) = match second & 127 {
            126 => (0, 2),
            127 => (0, 8),
            short => (short, 0),
        };
        let Some((extended, mask)) = rest.split_at_checked(extended) else { return Ok(None) };
        let left = extended.iter().fold(u64::from(short), |number, &byte| number << 8 | u64::from(byte));
        let (size, fragments) = self.message.unwrap_or_default();
        if left > (self.max - size) as u64 {
            let after = self.message.map(|_| format!("after reading {size} bytes ")).unwrap_or_default();
            let limit = self.max;
            return fault(1009, format!("frame with {left} bytes {after}exceeds limit of {limit} bytes"));
        }
        if first & 0x70 != 0 {
            return fault(1002, "reserved bits must be 0");
        }
        match opcode {
            CLOSE | PING | PONG if left > MAX_CONTROL => return fault(1002, "control frame too long"),
            CLOSE | PING | PONG if !last => return fault(1002, "fragmented control frame"),
            TEXT | BINARY if self.message.is_some() => return fault(1002, "expected a continuation frame"),
            CONTINUATION if self.message.is_none() => return fault(1002, "unexpected continuation frame"),
            CONTINUATION if fragments == MAX_FRAGMENTS => return fault(1009, "too many fragments"),
            _ => {}
        }
        Ok(mask.try_into().ok().map(|mask| Frame { opcode, last, left, mask }))
    }

    fn start(&mut self, frame: Frame) {
        if frame.opcode < CLOSE {
            let (size, fragments) = self.message.unwrap_or_default();
            // The check of the header has compared the length with the limit.
            self.message = Some((size + frame.left as usize, fragments + 1));
        }
        match frame.opcode {
            TEXT => self.text = Some(Vec::new()),
            BINARY => self.text = None,
            _ => {}
        }
        self.have = 0;
        self.frame = Some(frame);
    }

    /// Check the payload of a closing frame.
    fn close(&mut self, payload: Vec<u8>) -> Result<Event, Closing> {
        match payload[..] {
            [] => {}
            [_] => return fault(1002, "close frame too short"),
            [high, low, ref reason @ ..] => {
                if let Err(error) = std::str::from_utf8(reason) {
                    let at = error.valid_up_to();
                    let kind = match (error.error_len(), reason[at]) {
                        (None, _) => "unexpected end of data",
                        (_, 0xc2..=0xf4) => "invalid continuation byte",
                        _ => "invalid start byte",
                    };
                    return fault(1007, format!("{kind} at position {at}"));
                }
                let code = u16::from_be_bytes([high, low]);
                if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999) {
                    return fault(1002, "invalid status code");
                }
                self.peer_code = Some(code);
            }
        }
        if self.message.is_some() {
            return fault(1002, "incomplete fragmented message");
        }
        Ok(Event::Close(payload))
    }
}

fn unmask(data: &mut [u8], mask: [u8; 4]) {
    let (words, rest) = data.as_chunks_mut::<4>();
    let whole = u32::from_ne_bytes(mask);
    for word in words {
        *word = (u32::from_ne_bytes(*word) ^ whole).to_ne_bytes();
    }
    for (byte, mask) in rest.iter_mut().zip(mask) {
        *byte ^= mask;
    }
}

/// Write the header of a frame into the end of the space in front of its payload. Gives the header's length.
fn write_header(space: &mut [u8; MAX_HEADER], opcode: u8, length: usize) -> usize {
    let size = match length {
        0..=125 => 2,
        126..=0xffff => 4,
        _ => 10,
    };
    let header = &mut space[MAX_HEADER - size..];
    header[0] = 0x80 | opcode;
    match size {
        2 => header[1] = length as u8,
        4 => {
            header[1] = 126;
            header[2..].copy_from_slice(&(length as u16).to_be_bytes());
        }
        _ => {
            header[1] = 127;
            header[2..].copy_from_slice(&(length as u64).to_be_bytes());
        }
    }
    size
}

/// What the broker sent on the control channel.
#[derive(Debug, PartialEq)]
pub enum Message {
    Text(String),
    Binary,
    /// Nothing more comes: a closing frame, a fault, or the end of the connection.
    End,
}

/// What one read of a stream gave.
#[derive(Debug, PartialEq)]
pub enum Input {
    /// So many bytes of payload are at the start of the buffer, perhaps none.
    Data(usize),
    /// The same, with a text message after them.
    Text(usize),
    /// The same, and nothing more comes.
    End(usize),
}

pub struct WebSocket<S> {
    stream: S,
    decoder: Decoder,
    /// Bytes from the peer that are not decoded.
    input: Vec<u8>,
    /// Bytes for the peer that the connection has not taken, after the first `sent` ones.
    output: Vec<u8>,
    sent: usize,
    /// The connection may hold bytes back until it is flushed.
    unflushed: bool,
    /// A closing frame was sent or queued.
    closing: bool,
    /// Nothing more is read as frames.
    ended: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// `answer` is the answer to the handshake. It is sent together with the first frames.
    pub fn new(connection: Connection<S>, answer: Vec<u8>, max_message: usize) -> Self {
        WebSocket {
            stream: connection.stream,
            decoder: Decoder::new(max_message),
            input: connection.input,
            output: answer,
            sent: 0,
            unflushed: true,
            closing: false,
            ended: false,
        }
    }

    /// The code in the peer's closing frame.
    pub fn peer_code(&self) -> Option<u16> {
        self.decoder.peer_code
    }

    /// Whether more frames may be queued.
    pub fn has_room(&self) -> bool {
        self.output.len() - self.sent <= MAX_BACKLOG
    }

    fn queue(&mut self, opcode: u8, payload: &[u8]) {
        let mut space = [0; MAX_HEADER];
        let size = write_header(&mut space, opcode, payload.len());
        self.output.extend_from_slice(&space[MAX_HEADER - size..]);
        self.output.extend_from_slice(payload);
        self.unflushed = true;
    }

    pub fn queue_text(&mut self, text: &str) {
        self.queue(TEXT, text.as_bytes());
    }

    pub fn queue_binary(&mut self, payload: &[u8]) {
        self.queue(BINARY, payload);
    }

    pub fn queue_ping(&mut self) {
        self.queue(PING, b"");
    }

    fn queue_close(&mut self, code: u16, reason: &str) {
        if !self.closing {
            self.closing = true;
            self.queue(CLOSE, &[&code.to_be_bytes()[..], reason.as_bytes()].concat());
        }
    }

    /// Send what waits. Ready when nothing waits in the relay any more.
    pub fn poll_flush(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        while self.sent < self.output.len() {
            match ready!(Pin::new(&mut self.stream).poll_write(cx, &self.output[self.sent..]))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                count => self.sent += count,
            }
        }
        if self.sent > 0 {
            (self.output, self.sent) = (Vec::new(), 0);
        }
        if self.unflushed {
            ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
            self.unflushed = false;
        }
        Poll::Ready(Ok(()))
    }

    /// Send the payload that starts at `MAX_HEADER` in the buffer as a binary message. Call it only after
    /// `poll_flush` was ready. What the connection does not take at once waits for the next flush.
    pub fn send_binary(&mut self, cx: &mut Context, buffer: &mut [u8]) -> io::Result<()> {
        let Some((space, payload)) = buffer.split_first_chunk_mut::<MAX_HEADER>() else { return Ok(()) };
        let start = MAX_HEADER - write_header(space, BINARY, payload.len());
        let frame = &buffer[start..];
        let count = match Pin::new(&mut self.stream).poll_write(cx, frame) {
            Poll::Ready(count) => count?,
            Poll::Pending => 0,
        };
        self.output.extend_from_slice(&frame[count..]);
        self.unflushed = true;
        Ok(())
    }

    /// Bytes from the peer. 0 is the end.
    fn poll_input(&mut self, cx: &mut Context, buffer: &mut [u8]) -> Poll<usize> {
        if !self.input.is_empty() {
            let count = self.input.len().min(buffer.len());
            buffer[..count].copy_from_slice(&self.input[..count]);
            self.input.drain(..count);
            if self.input.is_empty() {
                self.input = Vec::new();
            }
            return Poll::Ready(count);
        }
        let mut buffer = ReadBuf::new(buffer);
        let read = ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buffer));
        Poll::Ready(if read.is_ok() { buffer.filled().len() } else { 0 })
    }

    /// Answer a fault or a closing frame, after which nothing more is read.
    fn end(&mut self, result: Result<Vec<u8>, Closing>) {
        self.ended = true;
        match result {
            Err((code, reason)) => self.queue_close(code, &reason),
            Ok(_) if self.closing => {}
            Ok(payload) => {
                self.closing = true;
                self.queue(CLOSE, &payload);
            }
        }
    }

    /// Read a part of the binary messages of a stream into the buffer.
    pub fn poll_binary(&mut self, cx: &mut Context, buffer: &mut [u8]) -> Poll<Input> {
        if self.ended || !self.has_room() {
            return if self.ended { Poll::Ready(Input::End(0)) } else { Poll::Pending };
        }
        let count = ready!(self.poll_input(cx, buffer));
        if count == 0 {
            self.ended = true;
            return Poll::Ready(Input::End(0));
        }
        let (mut at, mut length) = (0, 0);
        loop {
            match self.decoder.next(&mut buffer[..count], &mut at) {
                Ok(None) => return Poll::Ready(Input::Data(length)),
                Ok(Some(Event::Binary(range, _))) => {
                    let size = range.len();
                    buffer.copy_within(range, length);
                    length += size;
                }
                Ok(Some(Event::Ping(payload))) => self.queue(PONG, &payload),
                Ok(Some(Event::Text(_))) => return Poll::Ready(Input::Text(length)),
                Ok(Some(Event::Close(payload))) => {
                    self.end(Ok(payload));
                    return Poll::Ready(Input::End(length));
                }
                Err(closing) => {
                    self.end(Err(closing));
                    return Poll::Ready(Input::End(length));
                }
            }
        }
    }

    /// The next message of the control channel. Waiting frames are sent meanwhile.
    pub async fn message(&mut self) -> Message {
        poll_fn(|cx| self.poll_message(cx)).await
    }

    fn poll_message(&mut self, cx: &mut Context) -> Poll<Message> {
        loop {
            if self.ended {
                return Poll::Ready(Message::End);
            }
            let mut input = std::mem::take(&mut self.input);
            let mut at = 0;
            let event = self.decoder.next(&mut input, &mut at);
            if at < input.len() {
                input.drain(..at);
                self.input = input;
            }
            match event {
                Ok(None) => {}
                Ok(Some(Event::Text(text))) => return Poll::Ready(Message::Text(text)),
                Ok(Some(Event::Binary(_, true))) => return Poll::Ready(Message::Binary),
                Ok(Some(Event::Binary(_, false))) => continue,
                Ok(Some(Event::Ping(payload))) => {
                    self.queue(PONG, &payload);
                    continue;
                }
                Ok(Some(Event::Close(payload))) => self.end(Ok(payload)),
                Err(closing) => self.end(Err(closing)),
            }
            if let Poll::Ready(Err(_)) = self.poll_flush(cx) {
                self.ended = true;
            }
            if self.ended {
                continue;
            }
            if !self.has_room() {
                return Poll::Pending;
            }
            let mut buffer = [0; 4096];
            match ready!(self.poll_input(cx, &mut buffer)) {
                0 => self.ended = true,
                count => self.input.extend_from_slice(&buffer[..count]),
            }
        }
    }

    /// Close at the latest after `limit`: send the closing frame, wait for the peer's, and end the connection.
    pub async fn close(mut self, code: u16, reason: &str, limit: Duration) {
        let deadline = Instant::now() + limit;
        if !self.ended {
            self.queue_close(code, reason);
        }
        let handshake = async {
            poll_fn(|cx| self.poll_flush(cx)).await?;
            while !self.ended && self.message().await != Message::End {}
            // A fault after the closing frame needs no answer.
            io::Result::Ok(())
        };
        if matches!(timeout_at(deadline, handshake).await, Ok(Ok(()))) {
            let _ = timeout_at(deadline, finish(self.stream)).await;
        }
    }

    /// Close because of a fault on the relay's side of the protocol, without a wait for the peer's closing frame.
    pub async fn fail(mut self, code: u16, reason: &str) {
        self.queue_close(code, reason);
        self.ended = true;
        self.close(code, reason, CLOSE_TIMEOUT).await;
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    /// A frame as a client sends it.
    pub fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [1, 2, 3, 4];
        let mut data = vec![first];
        match payload.len() {
            length @ 0..=125 => data.push(0x80 | length as u8),
            length @ 126..=0xffff => {
                data.push(0x80 | 126);
                data.extend((length as u16).to_be_bytes());
            }
            length => {
                data.push(0x80 | 127);
                data.extend((length as u64).to_be_bytes());
            }
        }
        data.extend(mask);
        data.extend(payload.iter().enumerate().map(|(at, byte)| byte ^ mask[at % 4]));
        data
    }

    fn socket(max: usize) -> (DuplexStream, WebSocket<DuplexStream>) {
        let (client, server) = duplex(1 << 20);
        (client, WebSocket::new(Connection::new(server), Vec::new(), max))
    }

    /// What a control channel makes of these bytes, and what it sends.
    async fn answer(input: &[u8]) -> (Vec<Message>, Vec<u8>) {
        let (mut client, mut socket) = socket(4096);
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap();
        let mut messages = Vec::new();
        loop {
            match socket.message().await {
                Message::End => break,
                message => messages.push(message),
            }
        }
        socket.close(1000, "", CLOSE_TIMEOUT).await;
        let mut sent = Vec::new();
        client.read_to_end(&mut sent).await.unwrap();
        (messages, sent)
    }

    fn closing(code: u16, reason: &str) -> Vec<u8> {
        let payload = [&code.to_be_bytes()[..], reason.as_bytes()].concat();
        [&[0x88, payload.len() as u8][..], &payload].concat()
    }

    #[tokio::test]
    async fn messages_arrive_in_fragments_between_control_frames() {
        let input = [
            frame(0x81, b"one"),
            frame(1, b"t"),
            frame(0x89, b"hi"),
            frame(0, b"w"),
            frame(0x8a, b"late"),
            frame(0x80, b"o"),
            frame(2, b""),
            frame(0x80, b"x"),
        ]
        .concat();
        let (messages, sent) = answer(&input).await;
        assert_eq!(messages, [Message::Text("one".into()), Message::Text("two".into()), Message::Binary]);
        assert_eq!(sent, [&[0x8a, 2][..], b"hi"].concat());
    }

    #[tokio::test]
    async fn a_closing_frame_is_answered_with_its_payload() {
        let input = [frame(0x88, &closing(1000, "bye")[2..]), frame(0x81, b"late")].concat();
        assert_eq!(answer(&input).await, (vec![], closing(1000, "bye")));
        assert_eq!(answer(&frame(0x88, b"")).await.1, [0x88, 0]);
    }

    #[tokio::test]
    async fn faults_have_a_code_and_a_reason() {
        let close = |payload: &[u8]| frame(0x88, payload);
        for (input, code, reason) in [
            (vec![0x83, 0x80], 1002, "invalid opcode"),
            (vec![0x81, 1, b'x'], 1002, "incorrect masking"),
            (frame(0xc1, b"x"), 1002, "reserved bits must be 0"),
            (frame(0x89, &[0; 126]), 1002, "control frame too long"),
            (frame(9, b""), 1002, "fragmented control frame"),
            ([frame(1, b"a"), frame(0x81, b"b")].concat(), 1002, "expected a continuation frame"),
            (frame(0x80, b"a"), 1002, "unexpected continuation frame"),
            (close(&[3]), 1002, "close frame too short"),
            (close(&[3, 0xed]), 1002, "invalid status code"),
            (close(&[0x13, 0x88]), 1002, "invalid status code"),
            ([frame(1, b"a"), close(&[3, 0xe8])].concat(), 1002, "incomplete fragmented message"),
            (close(b"\x03\xe8ab\xff"), 1007, "invalid start byte at position 2"),
            (close(b"\x03\xe8\xc3("), 1007, "invalid continuation byte at position 0"),
            (close(b"\x03\xe8a\xe2\x82"), 1007, "unexpected end of data at position 1"),
            (frame(0x81, b"\xff"), 1007, "invalid UTF-8"),
            (frame(0x81, &[b'a'; 4097]), 1009, "frame with 4097 bytes exceeds limit of 4096 bytes"),
            (
                [frame(1, &[b'a'; 4000]), frame(0x80, &[b'a'; 97])].concat(),
                1009,
                "frame with 97 bytes after reading 4000 bytes exceeds limit of 4096 bytes",
            ),
            ([frame(1, b""), frame(0, b"").repeat(256)].concat(), 1009, "too many fragments"),
        ] {
            let (messages, sent) = answer(&[frame(0x81, b"good"), input].concat()).await;
            assert_eq!(messages, [Message::Text("good".into())], "{reason}");
            assert_eq!(sent, closing(code, reason), "{reason}");
        }
        let (messages, _) =
            answer(&[frame(1, b"a"), frame(0, b"b").repeat(254), frame(0x80, b"c")].concat()).await;
        assert!(matches!(&messages[..], [Message::Text(text)] if text.len() == 256));
    }

    #[test]
    fn frames_are_the_same_however_the_bytes_are_split() {
        let payload: Vec<u8> = (0..70_000).map(|number| number as u8).collect();
        let input = [frame(2, &payload), frame(0x89, b"ping"), frame(0x80, &payload[..300])].concat();
        for size in [1, 2, 3, 5, 7, 4096, input.len()] {
            let mut decoder = Decoder::new(1 << 18);
            let (mut data, mut ends, mut pings) = (Vec::new(), 0, 0);
            for chunk in input.chunks(size) {
                let (mut chunk, mut at) = (chunk.to_vec(), 0);
                while let Some(event) = decoder.next(&mut chunk, &mut at).unwrap() {
                    match event {
                        Event::Binary(range, end) => {
                            data.extend_from_slice(&chunk[range]);
                            ends += usize::from(end);
                        }
                        Event::Ping(payload) => pings += usize::from(payload == b"ping"),
                        other => panic!("{other:?}"),
                    }
                }
            }
            assert!(data == [&payload[..], &payload[..300]].concat(), "{size}");
            assert_eq!((ends, pings), (1, 1), "{size}");
        }
    }

    #[test]
    fn random_bytes_do_no_harm() {
        for seed in 0..2000_u32 {
            let mut decoder = Decoder::new(300);
            for part in 0..4 {
                let mut data: Vec<u8> = crate::names::random::<40>().to_vec();
                data[0] = if part == 0 { [1, 2, 0x81, 0x88][seed as usize % 4] } else { data[0] };
                data[1] |= 0x80;
                let mut at = 0;
                while let Ok(Some(_)) = decoder.next(&mut data, &mut at) {}
            }
        }
    }

    #[tokio::test]
    async fn long_binary_messages_are_sent_with_their_header() {
        let (mut client, mut socket) = socket(1000);
        for length in [5, 126, 70_000] {
            let mut buffer = vec![7; MAX_HEADER + length];
            poll_fn(|cx| {
                ready!(socket.poll_flush(cx)).unwrap();
                socket.send_binary(cx, &mut buffer).unwrap();
                Poll::Ready(())
            })
            .await;
            poll_fn(|cx| socket.poll_flush(cx)).await.unwrap();
            let header: &[u8] = match length {
                5 => &[0x82, 5],
                126 => &[0x82, 126, 0, 126],
                _ => &[0x82, 127, 0, 0, 0, 0, 0, 1, 0x11, 0x70],
            };
            let mut got = vec![0; header.len() + length];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got[..header.len()], header);
            assert!(got[header.len()..].iter().all(|&byte| byte == 7));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_close_ends_in_time() {
        // The peer reads, but never answers.
        let (client, socket) = socket(1000);
        let started = Instant::now();
        socket.close(1001, "relay shutting down", Duration::from_secs(2)).await;
        assert_eq!(started.elapsed().as_secs(), 2);
        drop(client);
        // The peer does not even read.
        let (client, server) = duplex(3);
        let mut socket = WebSocket::new(Connection::new(server), Vec::new(), 1000);
        socket.queue_text("a long text that does not fit");
        let started = Instant::now();
        socket.close(1000, "", CLOSE_TIMEOUT).await;
        assert_eq!(started.elapsed().as_secs(), 5);
        drop(client);
    }

    #[tokio::test]
    async fn pings_of_a_peer_that_does_not_read_do_not_fill_the_memory() {
        let (mut client, server) = duplex(1000);
        let mut socket = WebSocket::new(Connection::new(server), Vec::new(), 1000);
        let task = tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_millis(300), socket.message()).await;
            socket.output.len()
        });
        let ping = frame(0x89, &[0; 125]);
        let flood = async {
            for _ in 0..5000 {
                if client.write_all(&ping).await.is_err() {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(300), flood).await;
        assert!(task.await.unwrap() < MAX_BACKLOG + 8192);
    }
}

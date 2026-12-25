//! Pass the bytes of one stream between a phone's connection and the broker's WebSocket, unchanged.
//!
//! One task does both directions. A side that does not take bytes stops the reading of the other side, so at most
//! one read of each direction waits in memory.

use crate::http::finish;
use crate::websocket::{CLOSE_TIMEOUT, Input, MAX_HEADER, WebSocket};
use std::cell::RefCell;
use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, sleep_until, timeout};

/// The most that one read takes.
const READ: usize = 64 * 1024;
/// The time for the last bytes of a stream that did not end normally.
const SHORT_FLUSH: Duration = Duration::from_secs(2);

thread_local! {
    static BUFFER: RefCell<Box<[u8]>> = RefCell::new(vec![0; MAX_HEADER + READ].into());
}

#[derive(Clone, Copy)]
pub struct Limits {
    /// Without a byte in either direction.
    pub idle: Duration,
    /// Until the first byte of the broker (the start of its TLS answer). A broker that takes streams and never
    /// answers cannot so hold them for the whole idle time.
    pub first_byte: Duration,
    /// Between WebSocket pings to a silent broker, which keep the connection open in NATs.
    pub ping_interval: Duration,
    pub pong_timeout: Duration,
}

/// Why the splice ended.
#[derive(Debug, PartialEq)]
enum End {
    /// The phone has closed its side.
    Phone,
    /// The broker has closed the stream, or its connection is gone.
    Broker,
    /// The broker sent a text message, which is a protocol error on a stream.
    Text,
    Idle,
    /// The broker did not answer a ping.
    Silent,
    /// A connection is broken.
    Broken,
}

struct Splice<P, S> {
    phone: P,
    broker: WebSocket<S>,
    /// Bytes for the phone that its connection has not taken, after the first `sent` ones.
    waiting: Vec<u8>,
    sent: usize,
    limits: Limits,
    /// The last byte in either direction.
    active: Instant,
    /// The broker has sent a first byte.
    answered: bool,
    /// Something came from the broker since the last look at the ping timer.
    heard: bool,
    /// The next ping, or the end of the wait for an answer to one.
    ping_at: Instant,
    pinged: bool,
}

impl<P: AsyncRead + AsyncWrite + Unpin, S: AsyncRead + AsyncWrite + Unpin> Splice<P, S> {
    fn poll(&mut self, cx: &mut Context) -> Poll<End> {
        if let Poll::Ready(end) = self.poll_to_phone(cx) {
            return Poll::Ready(end);
        }
        self.poll_to_broker(cx)
    }

    fn poll_to_phone(&mut self, cx: &mut Context) -> Poll<End> {
        loop {
            while self.sent < self.waiting.len() {
                match ready!(Pin::new(&mut self.phone).poll_write(cx, &self.waiting[self.sent..])) {
                    Ok(count @ 1..) => self.sent += count,
                    _ => return Poll::Ready(End::Broken),
                }
            }
            if self.sent > 0 {
                (self.waiting, self.sent) = (Vec::new(), 0);
            }
            let end = BUFFER.with_borrow_mut(|buffer| {
                let input = ready!(self.broker.poll_binary(cx, buffer));
                self.heard = true;
                let (Input::Data(length) | Input::Text(length) | Input::End(length)) = input;
                if length > 0 {
                    self.active = Instant::now();
                    self.answered = true;
                    let count = match Pin::new(&mut self.phone).poll_write(cx, &buffer[..length]) {
                        Poll::Ready(Ok(count @ 1..)) => count,
                        Poll::Ready(_) => return Poll::Ready(Some(End::Broken)),
                        Poll::Pending => 0,
                    };
                    self.waiting.extend_from_slice(&buffer[count..length]);
                }
                Poll::Ready(match input {
                    Input::Data(_) => None,
                    Input::Text(_) => Some(End::Text),
                    Input::End(_) => Some(End::Broker),
                })
            });
            if let Some(end) = ready!(end) {
                return Poll::Ready(end);
            }
        }
    }

    fn poll_to_broker(&mut self, cx: &mut Context) -> Poll<End> {
        loop {
            if ready!(self.broker.poll_flush(cx)).is_err() {
                return Poll::Ready(End::Broken);
            }
            let end = BUFFER.with_borrow_mut(|buffer| {
                let mut input = ReadBuf::new(&mut buffer[MAX_HEADER..]);
                let read = ready!(Pin::new(&mut self.phone).poll_read(cx, &mut input));
                let length = input.filled().len();
                Poll::Ready(match read {
                    Err(_) => Some(End::Broken),
                    Ok(()) if length == 0 => Some(End::Phone),
                    Ok(()) => {
                        self.active = Instant::now();
                        let sent = self.broker.send_binary(cx, &mut buffer[..MAX_HEADER + length]);
                        sent.is_err().then_some(End::Broken)
                    }
                })
            });
            if let Some(end) = ready!(end) {
                return Poll::Ready(end);
            }
        }
    }

    /// Look at the timers. Gives the time of the next look.
    fn check_timers(&mut self, started: Instant, now: Instant) -> Result<Instant, End> {
        let idle_at = match self.answered {
            true => self.active + self.limits.idle,
            false => started + self.limits.first_byte.min(self.limits.idle),
        };
        if now >= idle_at {
            return Err(End::Idle);
        }
        // A full buffer for the phone means that the relay itself does not read, so an answer could not be seen.
        let excused = self.heard || !self.waiting.is_empty();
        if self.pinged && self.heard || now >= self.ping_at && excused {
            (self.pinged, self.heard, self.ping_at) = (false, false, now + self.limits.ping_interval);
        } else if now >= self.ping_at {
            if self.pinged {
                return Err(End::Silent);
            }
            (self.pinged, self.ping_at) = (true, now + self.limits.pong_timeout);
            self.broker.queue_ping();
        }
        Ok(idle_at.min(self.ping_at))
    }

    async fn run(&mut self) -> End {
        let started = Instant::now();
        let mut timer = pin!(sleep_until(started));
        poll_fn(|cx| {
            loop {
                if let Poll::Ready(end) = self.poll(cx) {
                    return Poll::Ready(end);
                }
                if !(self.pinged && self.heard) && timer.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                match self.check_timers(started, Instant::now()) {
                    // The loop sends a ping that was queued, and starts the timer.
                    Ok(next) => timer.as_mut().reset(next),
                    Err(end) => return Poll::Ready(end),
                }
            }
        })
        .await
    }
}

/// The phone's side after the end of a stream.
pub struct Rest<P> {
    phone: P,
    waiting: Vec<u8>,
    /// The stream ended normally, so a slow phone may take its time for the last bytes.
    normal: bool,
    stall: Duration,
}

impl<P: AsyncRead + AsyncWrite + Unpin> Rest<P> {
    /// Give the phone the last bytes and close. With `patient`, and after a normal end, that goes on for as long
    /// as bytes move.
    pub async fn finish(mut self, patient: bool) {
        let write = async {
            let mut sent = 0;
            while sent < self.waiting.len() {
                match timeout(self.stall, self.phone.write(&self.waiting[sent..])).await {
                    Ok(Ok(count @ 1..)) => sent += count,
                    _ => return false,
                }
            }
            true
        };
        let written = if self.normal && patient {
            write.await
        } else {
            timeout(SHORT_FLUSH, write).await.unwrap_or(false)
        };
        if written {
            finish(self.phone).await;
        }
    }
}

/// Splice until one side ends. Gives the phone's side with the bytes that it has not taken, and the end of the
/// broker's side, which takes at most a few seconds.
pub async fn splice<P, S>(
    phone: P,
    mut broker: WebSocket<S>,
    hello: Vec<u8>,
    limits: Limits,
) -> (Rest<P>, impl Future<Output = ()>)
where
    P: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    broker.queue_binary(&hello);
    drop(hello);
    let now = Instant::now();
    let mut splice = Splice {
        phone,
        broker,
        waiting: Vec::new(),
        sent: 0,
        limits,
        active: now,
        answered: false,
        heard: false,
        ping_at: now + limits.ping_interval,
        pinged: false,
    };
    let end = splice.run().await;
    let normal = match end {
        End::Phone => true,
        End::Broker => matches!(splice.broker.peer_code(), Some(1000 | 1001)),
        _ => false,
    };
    let mut waiting = splice.waiting;
    waiting.drain(..splice.sent);
    let broker = splice.broker;
    let close = async move {
        match end {
            End::Silent => {
                crate::log::info!("akdbx_relay.ws", "websocket keepalive timeout");
                broker.fail(1011, "keepalive ping timeout").await;
            }
            End::Text => broker.close(1003, "", CLOSE_TIMEOUT).await,
            _ => broker.close(1000, "", CLOSE_TIMEOUT).await,
        }
    };
    (Rest { phone: splice.phone, waiting, normal, stall: limits.idle }, close)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Connection;
    use crate::websocket::tests::frame;
    use tokio::io::{AsyncReadExt, DuplexStream, duplex};

    const LIMITS: Limits = Limits {
        idle: Duration::from_secs(300),
        first_byte: Duration::from_secs(10),
        ping_interval: Duration::from_secs(30),
        pong_timeout: Duration::from_secs(60),
    };

    /// Start a splice between two connections with buffers of this size.
    fn start(size: usize, limits: Limits) -> (DuplexStream, DuplexStream, tokio::task::JoinHandle<()>) {
        let (phone, phone_end) = duplex(size);
        let (broker, broker_end) = duplex(size);
        let task = tokio::spawn(async move {
            let socket = WebSocket::new(Connection::new(broker_end), b"101".to_vec(), 1 << 18);
            let (rest, close) = splice(phone_end, socket, b"hello".to_vec(), limits).await;
            tokio::join!(rest.finish(true), close);
        });
        (phone, broker, task)
    }

    async fn read(stream: &mut DuplexStream, length: usize) -> Vec<u8> {
        let mut data = vec![0; length];
        stream.read_exact(&mut data).await.unwrap();
        data
    }

    async fn rest(stream: &mut DuplexStream) -> Vec<u8> {
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        data
    }

    #[tokio::test(start_paused = true)]
    async fn bytes_pass_in_both_directions_until_the_broker_closes() {
        let (mut phone, mut broker, task) = start(1 << 16, LIMITS);
        assert_eq!(read(&mut broker, 10).await, b"101\x82\x05hello");
        broker
            .write_all(&[frame(0x82, b"server"), frame(2, b" he"), frame(0x80, b"llo")].concat())
            .await
            .unwrap();
        assert_eq!(read(&mut phone, 12).await, b"server hello");
        phone.write_all(b"more").await.unwrap();
        assert_eq!(read(&mut broker, 6).await, b"\x82\x04more");
        broker.write_all(&[frame(0x82, b"end"), frame(0x88, &[3, 0xe8])].concat()).await.unwrap();
        assert_eq!(rest(&mut phone).await, b"end");
        assert_eq!(rest(&mut broker).await, [0x88, 2, 3, 0xe8]);
        drop((phone, broker));
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_of_the_phone_closes_the_stream() {
        let (mut phone, mut broker, task) = start(1 << 16, LIMITS);
        read(&mut broker, 10).await;
        phone.write_all(b"last").await.unwrap();
        phone.shutdown().await.unwrap();
        assert_eq!(read(&mut broker, 10).await, b"\x82\x04last\x88\x02\x03\xe8");
        broker.write_all(&frame(0x88, &[3, 0xe8])).await.unwrap();
        assert_eq!(rest(&mut phone).await, b"");
        drop((phone, broker));
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_text_message_is_a_protocol_error() {
        let (mut phone, mut broker, _task) = start(1 << 16, LIMITS);
        read(&mut broker, 10).await;
        broker.write_all(&frame(0x81, b"text")).await.unwrap();
        assert_eq!(read(&mut broker, 4).await, [0x88, 2, 3, 0xeb]);
        assert_eq!(rest(&mut phone).await, b"");
    }

    #[tokio::test(start_paused = true)]
    async fn silence_ends_the_stream() {
        let (mut phone, mut broker, _task) = start(1 << 16, LIMITS);
        let started = Instant::now();
        read(&mut broker, 10).await;
        assert_eq!(rest(&mut phone).await, b"");
        assert_eq!(started.elapsed().as_secs(), 10);

        let (mut phone, mut broker, _task) = start(1 << 16, LIMITS);
        read(&mut broker, 10).await;
        broker.write_all(&frame(0x82, b"x")).await.unwrap();
        let started = Instant::now();
        read(&mut phone, 1).await;
        let mut pings = 0;
        loop {
            match read(&mut broker, 2).await[..] {
                [0x89, 0] => pings += 1,
                [0x88, 2] => break,
                ref other => panic!("{other:?}"),
            }
            broker.write_all(&frame(0x8a, b"")).await.unwrap();
        }
        assert_eq!((started.elapsed().as_secs(), pings), (300, 8));
    }

    #[tokio::test(start_paused = true)]
    async fn a_broker_that_answers_no_ping_is_dropped() {
        let (mut phone, mut broker, _task) = start(1 << 16, LIMITS);
        read(&mut broker, 10).await;
        broker.write_all(&frame(0x82, b"x")).await.unwrap();
        let started = Instant::now();
        assert_eq!(
            rest(&mut broker).await,
            [&[0x89, 0, 0x88, 24, 3, 0xf3][..], b"keepalive ping timeout"].concat()
        );
        assert_eq!(started.elapsed().as_secs(), 120);
        assert_eq!(rest(&mut phone).await, b"x");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_phone_gets_every_byte_after_the_end() {
        let (mut phone, mut broker, task) = start(100, LIMITS);
        let writer = tokio::spawn(async move {
            read(&mut broker, 10).await;
            let data = [frame(0x82, &[7; 50_000]), frame(0x88, &[3, 0xe8])].concat();
            let _ = broker.write_all(&data).await;
            rest(&mut broker).await
        });
        let mut got = 0;
        while got < 50_000 {
            tokio::time::sleep(Duration::from_secs(4)).await;
            got += read(&mut phone, 100).await.len();
        }
        assert_eq!(rest(&mut phone).await, b"");
        assert_eq!(writer.await.unwrap(), [0x88, 2, 3, 0xe8]);
        drop(phone);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_phone_that_stops_reading_is_dropped() {
        for (code, patient, seconds) in [(1000_u16, true, 300), (1000, false, 2), (1011, true, 2)] {
            let (phone, phone_end) = duplex(10);
            let rest =
                Rest { phone: phone_end, waiting: vec![0; 100], normal: code == 1000, stall: LIMITS.idle };
            let started = Instant::now();
            rest.finish(patient).await;
            assert_eq!(started.elapsed().as_secs(), seconds);
            drop(phone);
        }
    }
}

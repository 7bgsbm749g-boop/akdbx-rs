//! One request and one response per connection: a big-endian length and a JSON object.

use crate::json::{self, Object, Value};
use std::fmt;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

pub const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Debug)]
pub enum ProtocolError {
    /// The peer broke the protocol. The text is fixed and has no content of the message.
    Refused(&'static str),
    Deadline,
    Io(io::Error),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::Refused(message) => f.write_str(message),
            ProtocolError::Deadline => f.write_str("message deadline exceeded"),
            ProtocolError::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<io::Error> for ProtocolError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ProtocolError::Deadline,
            _ => ProtocolError::Io(error),
        }
    }
}

/// A connection whose reads can end at a time.
pub trait Timed {
    fn read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Read bytes. A descriptor that a peer passes with them is closed.
    fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize>
    where
        Self: Read,
    {
        self.read(buffer)
    }
}

/// The result of a new time limit for a socket. macOS refuses the limit (EINVAL) when the other end is closed. No
/// call waits on such a socket, and the bytes that arrived before can still be read, so that is no failure.
#[cfg(unix)]
pub fn time_limit(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        result => result,
    }
}

#[cfg(unix)]
impl Timed for std::os::unix::net::UnixStream {
    fn read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        time_limit(self.set_read_timeout(timeout))
    }

    /// Linux closes passed descriptors when a plain read takes the bytes. macOS gives them to the process also then,
    /// so they are received and closed here.
    #[cfg(not(target_os = "linux"))]
    fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        descriptors::receive(self, buffer, &mut Vec::new()).map(|(size, _)| size)
    }
}

impl Timed for std::net::TcpStream {
    fn read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)
    }
}

/// The bytes of a message. The size check comes before anything is sent.
pub fn frame(value: &Value) -> Result<Vec<u8>, ProtocolError> {
    const HEAD: usize = size_of::<u32>();
    // Room for the usual answers.
    let mut frame = String::with_capacity(16 * 1024);
    frame.push_str(&"\0".repeat(HEAD));
    json::compact_into(value, &mut frame);
    let size = frame.len() - HEAD;
    let mut frame = frame.into_bytes();
    if size > MAX_MESSAGE {
        zeroize::Zeroize::zeroize(&mut frame);
        return Err(ProtocolError::Refused("message too large"));
    }
    frame[..HEAD].copy_from_slice(&(size as u32).to_be_bytes());
    Ok(frame)
}

pub fn send_message(stream: &mut impl Write, value: &Value) -> Result<(), ProtocolError> {
    let frame = zeroize::Zeroizing::new(frame(value)?);
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}

fn read_exact(
    stream: &mut (impl Read + Timed),
    size: usize,
    deadline: Option<Instant>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtocolError> {
    read_with(size, deadline, |buffer, timeout| {
        if timeout.is_some() {
            stream.read_timeout(timeout)?;
        }
        Ok(stream.receive(buffer)?)
    })
}

fn read_with(
    size: usize,
    deadline: Option<Instant>,
    mut read: impl FnMut(&mut [u8], Option<Duration>) -> Result<usize, ProtocolError>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtocolError> {
    let mut data = zeroize::Zeroizing::new(vec![0; size]);
    let mut done = 0;
    while done < size {
        let timeout = match deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(ProtocolError::Deadline);
                }
                Some(left)
            }
            None => None,
        };
        match read(&mut data[done..], timeout) {
            Ok(0) => return Err(ProtocolError::Refused("connection closed")),
            Ok(count) => done += count,
            Err(ProtocolError::Io(error)) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(data)
}

fn size(data: &[u8]) -> Result<usize, ProtocolError> {
    let size = u32::from_be_bytes(data.try_into().expect("four bytes")) as usize;
    if size > MAX_MESSAGE { Err(ProtocolError::Refused("message too large")) } else { Ok(size) }
}

fn object(data: &[u8]) -> Result<Object, ProtocolError> {
    match serde_json::from_slice(data) {
        Ok(Value::Object(object)) => Ok(object),
        Ok(_) => Err(ProtocolError::Refused("request must be an object")),
        Err(_) => Err(ProtocolError::Refused("invalid JSON")),
    }
}

/// One message. A descriptor that a peer passes with it is closed.
pub fn receive_message(
    stream: &mut (impl Read + Timed),
    deadline: Option<Instant>,
) -> Result<Object, ProtocolError> {
    let length = size(&read_exact(stream, 4, deadline)?)?;
    object(&read_exact(stream, length, deadline)?)
}

#[cfg(unix)]
pub use descriptors::{receive_message_with_fds, send_message_with_fds};

#[cfg(unix)]
mod descriptors {
    use super::*;
    use rustix::net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    };
    use std::io::{IoSlice, IoSliceMut};
    use std::mem::MaybeUninit;
    use std::os::fd::{BorrowedFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    /// Room for every descriptor that one message can carry on macOS, so that none stays open unseen.
    const ROOM: usize = 256;

    /// Send a message with descriptors. The receiver gets copies; the caller keeps its own.
    pub fn send_message_with_fds(
        stream: &mut UnixStream,
        value: &Value,
        fds: &[BorrowedFd<'_>],
    ) -> Result<(), ProtocolError> {
        let frame = frame(value)?;
        let mut space = vec![MaybeUninit::uninit(); SendAncillaryMessage::ScmRights(fds).size()];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !control.push(SendAncillaryMessage::ScmRights(fds)) {
            return Err(ProtocolError::Refused("too many descriptors"));
        }
        // The descriptors go with the first bytes; the rest of a partial send follows without them.
        let sent = sendmsg(&*stream, &[IoSlice::new(&frame)], &mut control, SendFlags::empty())
            .map_err(io::Error::from)?;
        stream.write_all(&frame[sent..])?;
        Ok(())
    }

    /// Read bytes and take the descriptors that came with them. The second result is true when a control message was
    /// cut or is of another kind.
    pub(super) fn receive(
        stream: &UnixStream,
        buffer: &mut [u8],
        fds: &mut Vec<OwnedFd>,
    ) -> io::Result<(usize, bool)> {
        let mut space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(ROOM))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        #[cfg(target_os = "linux")]
        let flags = RecvFlags::CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = RecvFlags::empty();
        let result = recvmsg(stream, &mut [IoSliceMut::new(buffer)], &mut control, flags)?;
        let mut unexpected = result.flags.contains(ReturnFlags::CTRUNC);
        for message in control.drain() {
            match message {
                RecvAncillaryMessage::ScmRights(received) => {
                    for fd in received {
                        #[cfg(not(target_os = "linux"))]
                        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
                        fds.push(fd);
                    }
                }
                _ => unexpected = true,
            }
        }
        Ok((result.bytes, unexpected))
    }

    /// One message and at most `max_fds` descriptors. More of them, a cut control message or another kind of
    /// control message refuses the request, and closes every descriptor that came with it.
    pub fn receive_message_with_fds(
        stream: &mut UnixStream,
        deadline: Option<Instant>,
        max_fds: usize,
    ) -> Result<(Object, Vec<OwnedFd>), ProtocolError> {
        let mut fds = Vec::new();
        let mut read = |size| {
            read_with(size, deadline, |buffer, timeout| {
                if timeout.is_some() {
                    Timed::read_timeout(&*stream, timeout)?;
                }
                let (size, refused) = receive(stream, buffer, &mut fds)?;
                if refused || fds.len() > max_fds {
                    return Err(ProtocolError::Refused("passed descriptors refused"));
                }
                Ok(size)
            })
        };
        let length = size(&read(4)?)?;
        let object = object(&read(length)?)?;
        Ok((object, fds))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::json::json;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_message_round_trips_and_bad_ones_are_refused() {
        let (mut left, mut right) = UnixStream::pair().unwrap();
        let value = json!({"action": "ping", "text": "é"});
        send_message(&mut left, &value).unwrap();
        assert_eq!(Value::Object(receive_message(&mut right, None).unwrap()), value);
        assert!(matches!(
            send_message(&mut left, &json!("x".repeat(MAX_MESSAGE))),
            Err(ProtocolError::Refused("message too large"))
        ));
        for (data, error) in [
            (&b"\0\0\0\x02[]"[..], "request must be an object"),
            (b"\0\0\0\x01{", "invalid JSON"),
            (b"\0\x01\0\x01", "message too large"),
        ] {
            let (mut left, mut right) = UnixStream::pair().unwrap();
            left.write_all(data).unwrap();
            assert_eq!(receive_message(&mut right, None).unwrap_err().to_string(), error);
        }
        drop(left);
        assert_eq!(receive_message(&mut right, None).unwrap_err().to_string(), "connection closed");
    }

    #[test]
    fn a_plain_message_closes_a_passed_descriptor() {
        let (mut left, mut right) = UnixStream::pair().unwrap();
        let (probe, kept) = UnixStream::pair().unwrap();
        send_message_with_fds(&mut left, &json!({"a": 1}), &[kept.as_fd()]).unwrap();
        assert_eq!(receive_message(&mut right, None).unwrap()["a"], 1);
        // macOS sets no time limit when the other end is closed.
        probe.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        drop(kept);
        assert_eq!((&probe).read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn a_message_is_read_after_its_sender_closed_the_connection() {
        let value = json!({"a": 1});
        let deadline = Some(Instant::now() + Duration::from_secs(5));
        for takes_descriptors in [false, true] {
            let (mut left, mut right) = UnixStream::pair().unwrap();
            send_message(&mut left, &value).unwrap();
            drop(left);
            let object = if takes_descriptors {
                receive_message_with_fds(&mut right, deadline, 1).unwrap().0
            } else {
                receive_message(&mut right, deadline).unwrap()
            };
            assert_eq!(object["a"], 1);
        }
    }

    #[test]
    fn a_slow_peer_meets_the_deadline() {
        let (mut left, mut right) = UnixStream::pair().unwrap();
        left.write_all(b"\0\0").unwrap();
        let start = Instant::now();
        let result = receive_message(&mut right, Some(start + Duration::from_millis(50)));
        assert!(matches!(result, Err(ProtocolError::Deadline)));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn passed_descriptors_are_counted_and_closed() {
        let value = json!({"a": 1});
        for (sent, accepted) in [(0, true), (1, true), (2, false)] {
            let (mut left, mut right) = UnixStream::pair().unwrap();
            let (probe, kept) = UnixStream::pair().unwrap();
            probe.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            if sent == 0 {
                send_message(&mut left, &value).unwrap();
            } else {
                send_message_with_fds(&mut left, &value, &vec![kept.as_fd(); sent]).unwrap();
            }
            let result = receive_message_with_fds(&mut right, None, 1);
            assert_eq!(
                result.as_ref().is_ok_and(|(object, fds)| object["a"] == 1 && fds.len() == sent),
                accepted
            );
            drop((result, kept));
            // Every copy is closed: the other end sees the end of the stream.
            assert_eq!((&probe).read(&mut [0]).unwrap(), 0);
        }
    }
}

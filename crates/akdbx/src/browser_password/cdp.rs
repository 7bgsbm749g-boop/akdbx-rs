//! One Chrome DevTools connection: a WebSocket to a loopback port whose owner the kernel proved.
//!
//! Every call has a deadline. A call that fails says nothing about why, because the reason can come from a page.

use crate::cdp_peer;
use crate::json::{self, Object, Value, json};
use crate::target_error::TargetError;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Error, Message, Utf8Bytes, WebSocket};
use zeroize::Zeroize;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(200);
/// The most bytes that one message may take in memory, before `Limits::message` refuses it.
const MAX_BYTES: usize = 16 * 1024 * 1024;

pub type Result<T> = std::result::Result<T, TargetError>;

/// One DevTools session with a browser. Dropping it closes the connection.
pub trait Cdp: Send {
    /// Send one command and return its result object. An error reply, a late reply and a broken connection all
    /// refuse. A later call still works after a late reply.
    fn call_within(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        timeout: Duration,
    ) -> Result<Object>;

    fn timeout(&self) -> Duration {
        Duration::from_secs(3)
    }

    fn call(&mut self, method: &str, params: Value, session: Option<&str>) -> Result<Object> {
        self.call_within(method, params, session, self.timeout())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The messages that one call reads before its own reply; the others are events and late replies.
    pub messages: usize,
    /// The characters of one message.
    pub message: usize,
    /// The time of one call that names no other.
    pub timeout: Duration,
}

pub const PASSWORD_LIMITS: Limits =
    Limits { messages: 256, message: 256 * 1024, timeout: Duration::from_secs(3) };

/// A byte stream whose reads and writes can end after a time.
pub trait Stream: Read + Write + Send {
    fn set_timeout(&self, timeout: Duration) -> io::Result<()>;
    /// End the stream in both directions.
    fn shut_down(&self);
}

impl Stream for TcpStream {
    fn set_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))
    }

    fn shut_down(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

/// A socket whose reads and writes stop at a deadline. They then give `WouldBlock`, which leaves the WebSocket
/// usable.
struct Timed<S> {
    socket: S,
    until: Instant,
}

impl<S: Stream> Timed<S> {
    fn run<T>(&mut self, mut work: impl FnMut(&mut S) -> io::Result<T>) -> io::Result<T> {
        loop {
            let left = self.until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::WouldBlock.into());
            }
            self.socket.set_timeout(left)?;
            match work(&mut self.socket) {
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) if error.kind() == ErrorKind::TimedOut => return Err(ErrorKind::WouldBlock.into()),
                result => return result,
            }
        }
    }
}

impl<S: Stream> Read for Timed<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.run(|socket| socket.read(buffer))
    }
}

impl<S: Stream> Write for Timed<S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.run(|socket| socket.write(buffer))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Connect to a loopback port and prove that this user owns its server side. Nothing is written.
pub fn connect(port: u16) -> Result<TcpStream> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let socket =
        TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).map_err(|_| TargetError::Unavailable)?;
    cdp_peer::verify_peer(&socket, None).map_err(|_| TargetError::Unavailable)?;
    let _ = socket.set_nodelay(true);
    Ok(socket)
}

pub struct Connection<S: Stream = TcpStream> {
    socket: WebSocket<Timed<S>>,
    counter: u64,
    limits: Limits,
}

impl<S: Stream> Connection<S> {
    /// The WebSocket handshake on a checked socket. It sends no `Origin` and follows no redirect.
    pub fn open(socket: S, url: &str, limits: Limits) -> Result<Self> {
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_BYTES))
            .max_frame_size(Some(MAX_BYTES))
            .write_buffer_size(0);
        let stream = Timed { socket, until: Instant::now() + CONNECT_TIMEOUT };
        match tungstenite::client::client_with_config(url, stream, Some(config)) {
            Ok((socket, _)) => Ok(Connection { socket, counter: 0, limits }),
            Err(_) => Err(TargetError::Unavailable),
        }
    }

    /// The next message with a body, as text.
    fn receive(&mut self) -> Result<Utf8Bytes> {
        loop {
            let text = match self.socket.read() {
                Ok(Message::Text(text)) => text,
                Ok(Message::Ping(_) | Message::Pong(_)) => continue,
                _ => return Err(TargetError::Unavailable),
            };
            let late = Instant::now() >= self.socket.get_ref().until;
            if late || text.len() > self.limits.message && text.chars().count() > self.limits.message {
                return Err(TargetError::Unavailable);
            }
            return Ok(text);
        }
    }

    /// Send one command and return its ID. Every text of the parameters is overwritten.
    fn send(&mut self, method: &str, params: Value, session: Option<&str>, timeout: Duration) -> Result<u64> {
        self.counter += 1;
        let mut request = json!({"id": self.counter, "method": method});
        request["params"] = params;
        if let Some(session) = session {
            request["sessionId"] = json!(session);
        }
        self.socket.get_mut().until = Instant::now() + timeout;
        let text = json::spaced(&request);
        wipe(&mut request);
        self.socket.send(Message::text(text)).map_err(|_| TargetError::Unavailable)?;
        Ok(self.counter)
    }

    /// Send one command and do not wait for its reply.
    pub fn post(&mut self, method: &str, params: Value, session: &str) -> Result<u64> {
        self.send(method, params, Some(session), self.limits.timeout)
    }

    /// The next message, a reply or an event, that arrives before `until`.
    pub fn next(&mut self, until: Instant) -> Result<Object> {
        self.socket.get_mut().until = until;
        serde_json::from_str(&self.receive()?).map_err(|_| TargetError::Unavailable)
    }
}

impl<S: Stream> Cdp for Connection<S> {
    fn call_within(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        timeout: Duration,
    ) -> Result<Object> {
        self.send(method, params, session, timeout)?;
        for _ in 0..self.limits.messages {
            let text = self.receive()?;
            let Ok(Value::Object(mut response)) = serde_json::from_str(&text) else {
                return Err(TargetError::Unavailable);
            };
            if response.get("id").and_then(Value::as_u64) != Some(self.counter) {
                continue;
            }
            return match response.remove("result") {
                Some(Value::Object(result)) if !response.contains_key("error") => Ok(result),
                _ => Err(TargetError::Unavailable),
            };
        }
        Err(TargetError::Unavailable)
    }

    fn timeout(&self) -> Duration {
        self.limits.timeout
    }
}

impl<S: Stream> Drop for Connection<S> {
    fn drop(&mut self) {
        self.socket.get_mut().until = Instant::now() + CLOSE_TIMEOUT;
        if self.socket.close(None).is_ok() {
            while !matches!(
                self.socket.read(),
                Err(Error::ConnectionClosed | Error::AlreadyClosed | Error::Io(_))
            ) && Instant::now() < self.socket.get_ref().until
            {}
        }
        self.socket.get_ref().socket.shut_down();
    }
}

/// Overwrite every text in a value that can hold a secret.
pub fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(items) => items.values_mut().for_each(wipe),
        _ => {}
    }
}

/// A text of a reply.
pub fn text<'a>(object: &'a Object, key: &str) -> Result<&'a str> {
    object.get(key).and_then(Value::as_str).ok_or(TargetError::Unavailable)
}

/// Take an object out of a reply.
pub fn take_object(mut object: Object, key: &str) -> Result<Object> {
    match object.remove(key) {
        Some(Value::Object(value)) => Ok(value),
        _ => Err(TargetError::Unavailable),
    }
}

/// An ID that the browser gives as a number.
pub fn number(object: &Object, key: &str) -> Result<i64> {
    object.get(key).and_then(Value::as_i64).ok_or(TargetError::Unavailable)
}

pub fn target_info(cdp: &mut dyn Cdp, target: &str) -> Result<Object> {
    take_object(cdp.call("Target.getTargetInfo", json!({"targetId": target}), None)?, "targetInfo")
}

pub fn targets(cdp: &mut dyn Cdp) -> Result<Vec<Object>> {
    let Some(Value::Array(infos)) = cdp.call("Target.getTargets", json!({}), None)?.remove("targetInfos")
    else {
        return Err(TargetError::Unavailable);
    };
    let object = |info| if let Value::Object(info) = info { Ok(info) } else { Err(TargetError::Unavailable) };
    infos.into_iter().map(object).collect()
}

/// Attach to a target and return its session.
pub fn attach(cdp: &mut dyn Cdp, target: &str) -> Result<String> {
    let attached = cdp.call("Target.attachToTarget", json!({"targetId": target, "flatten": true}), None)?;
    Ok(text(&attached, "sessionId")?.to_owned())
}

/// The frame tree of a session: `frame` and `childFrames`.
pub fn frame_tree(cdp: &mut dyn Cdp, session: &str) -> Result<Object> {
    take_object(cdp.call("Page.getFrameTree", json!({}), Some(session))?, "frameTree")
}

/// The main frame of a session.
pub fn main_frame(cdp: &mut dyn Cdp, session: &str) -> Result<Object> {
    take_object(frame_tree(cdp, session)?, "frame")
}

/// Create a world that the page's scripts cannot reach, and return its execution context.
pub fn isolated_world(cdp: &mut dyn Cdp, frame: &str, name: &str, session: &str) -> Result<i64> {
    let world = json!({"frameId": frame, "worldName": name});
    number(&cdp.call("Page.createIsolatedWorld", world, Some(session))?, "executionContextId")
}

/// The object for a DOM node in one execution context.
pub fn resolve_node(cdp: &mut dyn Cdp, node: i64, context: i64, session: &str) -> Result<String> {
    let node = json!({"backendNodeId": node, "executionContextId": context});
    let object = take_object(cdp.call("DOM.resolveNode", node, Some(session))?, "object")?;
    Ok(text(&object, "objectId")?.to_owned())
}

/// The frame element that holds a frame, as a DOM node of the parent's session.
pub fn frame_owner(cdp: &mut dyn Cdp, frame: &str, session: &str) -> Result<i64> {
    number(&cdp.call("DOM.getFrameOwner", json!({"frameId": frame}), Some(session))?, "backendNodeId")
}

/// Call a function on a retained object, and return its result as a value.
pub fn call_on(
    cdp: &mut dyn Cdp,
    object: &str,
    function: &str,
    arguments: Vec<Value>,
    session: &str,
) -> Result<Object> {
    let arguments: Vec<Value> = arguments.into_iter().map(|value| json!({"value": value})).collect();
    let call = json!({"objectId": object, "functionDeclaration": function, "arguments": arguments,
                      "returnByValue": true, "silent": true});
    cdp.call("Runtime.callFunctionOn", call, Some(session))
}

/// The value of a script result; `None` when the script threw or gave none.
pub fn value(result: &Object) -> Option<&Value> {
    if result.contains_key("exceptionDetails") { None } else { result.get("result")?.get("value") }
}

/// The retained object of a script result; `None` when the script threw or gave no object.
pub fn object_id(result: &Object) -> Option<&str> {
    let object = result.get("result").filter(|_| !result.contains_key("exceptionDetails"))?;
    object.get("objectId")?.as_str().filter(|id| !id.is_empty() && object["subtype"] != "null")
}

/// A script expression that calls a function with JSON values.
pub fn invocation(function: &str, arguments: &[Value]) -> String {
    let arguments: Vec<String> = arguments.iter().map(json::spaced).collect();
    format!("({function})({})", arguments.join(","))
}

//! One request to the broker and the checks of its answer.
//!
//! The broker's identity is checked before the request goes out: its socket, its folder and its peer account.
//! An answer is refused when a private link in it leads to another place than the configured unlock origin.

use super::output::{Step, Stop, stop};
use crate::fill_log;
use crate::json::{Object, Value, json};
use crate::percent::decode_query;
use crate::protocol::ProtocolError;
use crate::relay::{os_error_name, os_error_text};
use crate::site_url::{UrlParts, https_origin};
use std::fmt;
use std::io;
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// The unlock origin without a configuration: a broker with its own HTTPS page on this computer.
pub const DEFAULT_UNLOCK_ORIGIN: &str = "https://localhost:9443";
/// Names a fill session for every fill of a task.
pub const SESSION_VARIABLE: &str = "AKDBX_FILL_SESSION";

/// Why a request has no answer that can be used.
#[derive(Debug)]
pub enum RequestError {
    /// No broker listens on the socket.
    NotRunning,
    /// The broker closed the connection while it stopped.
    Closed(io::Error),
    /// The socket, its folder or its peer is not the broker's.
    Permission(String),
    /// The answer breaks the protocol or names an untrusted link.
    Protocol(String),
    /// The configuration of this command is not usable.
    Value(String),
    /// The peer cannot be checked on this system.
    Unavailable(String),
    TimedOut,
    Io(io::Error),
}

impl RequestError {
    /// The connection failed, so the broker can have the request and its answer is lost.
    pub fn is_connection(&self) -> bool {
        matches!(
            self,
            RequestError::NotRunning | RequestError::Closed(_) | RequestError::TimedOut | RequestError::Io(_)
        )
    }

    /// The stable name that an answer of the command line shows for this failure.
    pub fn name(&self) -> &'static str {
        match self {
            RequestError::NotRunning => "ConnectionRefusedError",
            RequestError::Closed(error) | RequestError::Io(error) => os_error_name(error),
            RequestError::Permission(_) => "PermissionError",
            RequestError::Protocol(_) => "ProtocolError",
            RequestError::Value(_) => "ValueError",
            RequestError::Unavailable(_) => "RuntimeError",
            RequestError::TimedOut => "TimeoutError",
        }
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestError::NotRunning => f.write_str("broker is not running"),
            RequestError::Permission(text)
            | RequestError::Protocol(text)
            | RequestError::Value(text)
            | RequestError::Unavailable(text) => f.write_str(text),
            RequestError::TimedOut => f.write_str("timed out"),
            RequestError::Closed(error) | RequestError::Io(error) => f.write_str(&os_error_text(error)),
        }
    }
}

impl std::error::Error for RequestError {}

impl From<io::Error> for RequestError {
    fn from(error: io::Error) -> Self {
        use io::ErrorKind::*;
        match error.kind() {
            NotFound | ConnectionRefused => RequestError::NotRunning,
            ConnectionReset | BrokenPipe => RequestError::Closed(error),
            PermissionDenied => RequestError::Permission(os_error_text(&error)),
            WouldBlock | TimedOut => RequestError::TimedOut,
            _ => RequestError::Io(error),
        }
    }
}

impl From<ProtocolError> for RequestError {
    fn from(error: ProtocolError) -> Self {
        match error {
            ProtocolError::Refused(message) => RequestError::Protocol(message.to_owned()),
            ProtocolError::Deadline => RequestError::TimedOut,
            ProtocolError::Io(error) => error.into(),
        }
    }
}

type Result<T> = std::result::Result<T, RequestError>;

/// Why a command did not get an answer.
#[derive(Debug)]
pub enum Failed {
    /// The message is printed.
    Stop(Stop),
    Request(RequestError),
}

impl Failed {
    /// An answer that does not have the form of the command's receipt.
    pub fn unexpected<T>() -> std::result::Result<T, Failed> {
        Err(Failed::Request(RequestError::Protocol("unexpected broker response".to_owned())))
    }

    /// End the command. `unconfirmed` stands for every failure of the request, without its details.
    pub fn end<T>(self, unconfirmed: &str) -> Step<T> {
        match self {
            Failed::Stop(stop) => Err(stop),
            Failed::Request(_) => stop(unconfirmed),
        }
    }

    /// The same, but a broker that does not run is named: it did not get the request.
    pub fn end_or_not_running<T>(self, unconfirmed: &str) -> Step<T> {
        match self {
            Failed::Request(RequestError::NotRunning) => stop("broker is not running"),
            failed => failed.end(unconfirmed),
        }
    }
}

impl From<Stop> for Failed {
    fn from(stop: Stop) -> Self {
        Failed::Stop(stop)
    }
}

impl From<RequestError> for Failed {
    fn from(error: RequestError) -> Self {
        Failed::Request(error)
    }
}

/// What a request needs beside its payload.
#[derive(Default)]
pub struct Call<'a> {
    /// The time for each read and write, in seconds, in place of the action's own.
    pub timeout: Option<u64>,
    /// Runs once the whole request is ready and the broker is checked, before the first byte goes out.
    pub before_send: Option<&'a mut dyn FnMut()>,
    /// The connected browser socket of a pin, for a broker in its own account. The broker gets a copy, and this
    /// process closes its own right after the send and never uses it.
    pub handoff: Option<TcpStream>,
}

/// Something that answers requests as the broker does.
pub trait Requests {
    fn call(&self, payload: Object, call: Call<'_>) -> Result<Object>;

    fn request(&self, payload: Value) -> Result<Object> {
        let Value::Object(payload) = payload else { unreachable!("a request is an object") };
        self.call(payload, Call::default())
    }

    /// The broker's status, which names its capabilities.
    fn ping(&self) -> Result<Object> {
        self.request(json!({"action": "ping"}))
    }
}

/// The broker on a socket.
#[derive(Debug, Clone)]
pub struct Client {
    pub socket: PathBuf,
    pub broker_uid: u32,
    pub unlock_origin: String,
}

impl Requests for Client {
    fn call(&self, payload: Object, call: Call<'_>) -> Result<Object> {
        let timeout = Duration::from_secs(call.timeout.unwrap_or_else(|| seconds_for(&payload)));
        let response = self.exchange(with_session(payload), timeout, call)?;
        check_response(&response, &self.unlock_origin)?;
        Ok(response)
    }
}

/// The payload with the fill session from the environment, for a request that fills.
fn with_session(mut payload: Object) -> Object {
    let session = std::env::var(SESSION_VARIABLE).unwrap_or_default();
    let session = crate::text::strip(&session);
    if !session.is_empty() && !payload.contains_key("fill_session") && fill_log::logged(&payload) {
        payload.insert("fill_session".into(), session.into());
    }
    payload
}

/// The time for an answer. The broker bounds its own work.
pub fn seconds_for(payload: &Object) -> u64 {
    let has = |name: &str| payload.contains_key(name);
    let text = |name: &str| payload.get(name).and_then(Value::as_str);
    // The time that the broker waits for an event, when it is in the range that the broker accepts.
    let wait = |most: u64| payload.get("timeout").and_then(Value::as_u64).filter(|time| *time <= most);
    match text("action").unwrap_or_default() {
        // A lock waits for an admitted merge to finish.
        "lock" => 490,
        "namecheap-page" | "namecheap-domains" => 25,
        "passkey-result" => wait(60).unwrap_or(0) + 10,
        "commit-passkey" => 240,
        // The broker waits for the extension and then for the vault.
        "pin-passkey" => 35,
        "merge" | "admit"
            if has_true(payload, "refresh_target") || has_true(payload, "preserve_conflicts") =>
        {
            480
        }
        "merge" | "admit" => 240,
        "sms-wait" => wait(300).unwrap_or(0) + 10,
        // These look for the targets of frames in other processes first.
        "pin-card-target"
        | "pin-identity-target"
        | "list-password-frames"
        | "pin-code-target"
        | "sms-add-source" => 15,
        "pin-password-target"
            if has("frame_origin") || text("route") == Some("extension") || text("mode") == Some("read") =>
        {
            15
        }
        "create-sso-entry"
        | "create-passwordless-entry"
        | "add-url"
        | "remove-url"
        | "request-cross-site-url"
        | "move-entry"
        | "delete-entry"
        | "edit-entry"
        | "create-group"
        | "edit-card"
        | "commit-password"
        | "save-secret"
        | "capture-secret"
        | "deliver-secret"
        | "capture-totp"
        | "commit-totp" => 240,
        _ => 5,
    }
}

fn has_true(payload: &Object, name: &str) -> bool {
    payload.get(name) == Some(&Value::Bool(true))
}

/// A request. Its secret, if it has one, is wiped at the end.
struct Wiped(Value);

impl Drop for Wiped {
    fn drop(&mut self) {
        if let Some(Value::String(secret)) = self.0.get_mut("secret") {
            secret.zeroize();
        }
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::protocol::{receive_message, send_message, send_message_with_fds};
    use crate::runtime::{
        RuntimeError, RuntimeFolder, anchored_socket_path, open_runtime_folder, own_uid, peer_uid,
    };
    use rustix::fs::{AtFlags, FileType, statat};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    fn untrusted<T>(message: impl Into<String>) -> Result<T> {
        Err(RequestError::Permission(message.into()))
    }

    /// Open the broker's folder and check the socket in it. Returns the folder and the socket's name.
    pub fn checked_socket(socket: &Path, broker_uid: u32) -> Result<(OwnedFd, String)> {
        let socket = crate::runtime::absolute(socket)?;
        let folder = socket.parent().unwrap_or(Path::new("/"));
        let how = RuntimeFolder { owner: Some(broker_uid), ..Default::default() };
        let (_, folder) = open_runtime_folder(folder, how).map_err(|error| match error {
            RuntimeError::Missing(_) => RequestError::NotRunning,
            RuntimeError::Io(error) => error.into(),
            error => RequestError::Permission(error.to_string()),
        })?;
        let name = socket.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned();
        let info = statat(&folder, name.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)?;
        if FileType::from_raw_mode(info.st_mode) != FileType::Socket {
            return untrusted("broker path is not a Unix socket");
        }
        if info.st_uid != broker_uid {
            return untrusted("socket is not owned by the configured broker UID");
        }
        // A broker in another account opens its socket to the user it serves and checks each peer.
        let (own, mode) = (broker_uid == own_uid(), info.st_mode & 0o7777);
        match mode {
            0o600 => Ok((folder, name)),
            0o666 if !own => Ok((folder, name)),
            _ if own => untrusted("broker socket must have mode 0600"),
            _ => untrusted("broker socket must have mode 0600, or 0666 for a broker in its own account"),
        }
    }

    /// Connect to a socket of the broker and check the account of its peer.
    pub fn connect(socket: &Path, broker_uid: u32, timeout: Option<Duration>) -> Result<UnixStream> {
        let (folder, name) = checked_socket(socket, broker_uid)?;
        let stream = UnixStream::connect(anchored_socket_path(folder.as_fd(), &name)?)?;
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        if peer_uid(&stream)? != broker_uid {
            return untrusted("broker peer UID does not match the configured broker UID");
        }
        Ok(stream)
    }

    impl Client {
        pub(super) fn exchange(&self, payload: Object, timeout: Duration, call: Call<'_>) -> Result<Object> {
            if call.handoff.is_some() && self.broker_uid == own_uid() {
                let message = "a browser connection goes only to a Linux or macOS broker in its own account";
                return Err(RequestError::Value(message.to_owned()));
            }
            let payload = Wiped(Value::Object(payload));
            let mut stream = connect(&self.socket, self.broker_uid, Some(timeout))?;
            drop(Zeroizing::new(crate::protocol::frame(&payload.0)?));
            if let Some(before_send) = call.before_send {
                before_send();
            }
            match call.handoff {
                Some(browser) => send_message_with_fds(&mut stream, &payload.0, &[browser.as_fd()])?,
                None => send_message(&mut stream, &payload.0)?,
            }
            Ok(receive_message(&mut stream, None)?)
        }
    }
}

#[cfg(unix)]
pub use unix::{checked_socket, connect};

#[cfg(windows)]
impl Client {
    fn exchange(&self, payload: Object, timeout: Duration, call: Call<'_>) -> Result<Object> {
        use crate::client_trust;
        use crate::devtools_handoff::HANDLE_FIELD;
        use crate::protocol::{frame, receive_message, send_message};
        use crate::windows::{pipe, process::lend_handles};
        use std::os::windows::io::AsRawSocket;

        // The administrator's file names the account that must own the pipe. Without it, the broker is one of this
        // user and logon session.
        let broker =
            client_trust::broker_sid().map_err(|error| RequestError::Permission(error.to_string()))?;
        if call.handoff.is_some() && broker.is_none() {
            let message = "a browser connection goes only to a broker in its own account";
            return Err(RequestError::Value(message.to_owned()));
        }
        let mut payload = Wiped(Value::Object(payload));
        let name = self.socket.to_str().unwrap_or_default();
        let mut connection = pipe::connect(name, broker.as_deref()).map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => RequestError::Value(error.to_string()),
            _ => error.into(),
        })?;
        connection.set_timeout(Some(timeout));
        if let (Some(browser), Value::Object(payload)) = (&call.handoff, &mut payload.0) {
            payload.insert(HANDLE_FIELD.to_owned(), json!(browser.as_raw_socket()));
        }
        drop(Zeroizing::new(frame(&payload.0)?));
        // The broker copies the socket before it reads the request on, so both handles stay until the answer.
        let _lent = match (&call.handoff, &broker) {
            (Some(_), Some(broker)) => Some(lend_handles(broker)?),
            _ => None,
        };
        if let Some(before_send) = call.before_send {
            before_send();
        }
        send_message(&mut connection, &payload.0)?;
        Ok(receive_message(&mut connection, None)?)
    }
}

// ----- the checks of an answer -----

const BAD_ORIGIN: &str =
    "configured unlock origin must be an HTTPS origin without path, query, or credentials";

/// The host and port of a bare HTTPS origin.
fn identity(origin: &UrlParts) -> Option<(String, u16)> {
    let host = origin.hostname().filter(|host| !host.is_empty())?;
    let bare = origin.scheme == "https"
        && !origin.has_userinfo()
        && matches!(origin.path.as_str(), "" | "/")
        && origin.query.is_empty()
        && origin.fragment.is_empty();
    bare.then_some((host.to_lowercase(), origin.port().ok()?.unwrap_or(443)))
}

/// True when two HTTPS origins name the same host and port.
pub fn same_origin(first: &str, second: &str) -> bool {
    let identity = |origin| UrlParts::parse(origin).ok().and_then(|origin| identity(&origin));
    let first = identity(first);
    first.is_some() && first == identity(second)
}

/// The origin as a browser writes it: in lower case and without the default port. `None` for what is no HTTPS origin.
pub fn browser_origin(origin: &str) -> Option<String> {
    let origin = origin.trim_end_matches('/');
    let is_bare = UrlParts::parse(origin).is_ok_and(|parts| crate::relay::is_bare_origin(&parts));
    is_bare.then(|| https_origin(&format!("{origin}/")).ok()).flatten().map(|origin| origin.to_string())
}

fn invalid<T>(message: &str) -> Result<T> {
    Err(RequestError::Protocol(message.to_owned()))
}

fn parts(url: &str) -> Result<UrlParts> {
    UrlParts::parse(url).map_err(|error| RequestError::Value(error.to_string()))
}

/// Check that a link leads to the configured origin and has one token and nothing else.
pub fn check_unlock_url(url: Option<&Value>, expected: &str) -> Result<()> {
    const INVALID: &str = "invalid unlock URL";
    let Some(url) = url.and_then(Value::as_str) else { return invalid(INVALID) };
    let (expected, link) = (parts(expected)?, parts(url)?);
    if expected.port().is_err() || link.port().is_err() {
        return invalid(INVALID);
    }
    let Some(expected) = identity(&expected) else {
        return Err(RequestError::Value(BAD_ORIGIN.to_owned()));
    };
    let Some(query) = decode_query(&link.query) else { return invalid(INVALID) };
    let place = link.hostname().filter(|host| !host.is_empty()).map(|host| host.to_lowercase());
    let port = link.port().ok().flatten().unwrap_or(443);
    let one_token = matches!(&query[..], [(name, token)] if name == "token" && !token.is_empty());
    if link.scheme != "https"
        || link.has_userinfo()
        || place.map(|host| (host, port)) != Some(expected)
        || !link.fragment.is_empty()
        || !one_token
    {
        return invalid("broker returned an untrusted unlock URL");
    }
    Ok(())
}

const FLAGS: [&str; 14] = [
    "locked",
    "unlock_blocked",
    "unlock_block_saved",
    "writes_available",
    "recovery_required",
    "merge_available",
    "merge_same_credentials_only",
    "merge_refresh_target_supported",
    "merge_preserve_conflicts_supported",
    "admission_supported",
    "sso_identity_supported",
    "passwordless_identity_supported",
    "target_fill_required",
    "totp_supported",
];

/// Check the parts that every answer has in common, and that each link in it is one of this broker's pages.
pub fn check_response(response: &Object, expected: &str) -> Result<()> {
    const INVALID: &str = "invalid broker response";
    // The configuration is checked also when the answer has no link.
    let origin = parts(expected)?;
    if origin.port().is_err() {
        return Err(RequestError::Value("configured unlock origin is invalid".to_owned()));
    }
    if identity(&origin).is_none() {
        return Err(RequestError::Value(BAD_ORIGIN.to_owned()));
    }
    let is_flag = |name: &str| response.get(name).is_none_or(Value::is_boolean);
    if !response.get("ok").is_some_and(Value::is_boolean)
        || !FLAGS.iter().all(|name| is_flag(name))
        || !response.get("version").is_none_or(Value::is_string)
    {
        return invalid(INVALID);
    }
    if !is_flag("totp_import_supported") {
        return invalid("invalid importer capability");
    }
    if response.get("totp_import_protocol").is_some_and(|protocol| protocol.as_i64() != Some(1)) {
        return invalid("unsupported importer protocol");
    }
    if !response.get("error").is_none_or(Value::is_string) {
        return invalid(INVALID);
    }
    for name in ["pairing_url", "private_url", "unlock_url"] {
        if let Some(url) = response.get(name) {
            check_unlock_url(Some(url), expected)?;
        }
    }
    if let Some(origin) = response.get("unlock_origin") {
        // The status of a blocked link has no link, only its origin, which is no secret.
        let Some(origin) = origin.as_str() else { return invalid(INVALID) };
        let bare = parts(origin)?;
        if !bare.path.is_empty() || !bare.query.is_empty() || !bare.fragment.is_empty() {
            return invalid(INVALID);
        }
        check_unlock_url(Some(&json!(format!("{origin}/?token=origin-check"))), expected)?;
    }
    match response.get("extension_pairing") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Array(items)) if items.len() <= 4 => {
            for item in items {
                let Some(item) =
                    item.as_object().filter(|item| crate::json::has_only(item, &["browser", "code", "url"]))
                else {
                    return invalid(INVALID);
                };
                check_unlock_url(item.get("url"), expected)?;
                let url = item.get("url").and_then(Value::as_str).unwrap_or_default();
                if parts(url)?.path != "/extension/pair" {
                    return invalid(INVALID);
                }
            }
            Ok(())
        }
        Some(_) => invalid(INVALID),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://node.example:9443";

    fn check(answer: Value) -> std::result::Result<(), String> {
        check_response(answer.as_object().unwrap(), ORIGIN).map_err(|error| error.to_string())
    }

    #[test]
    fn origins_are_the_same_with_the_same_host_and_port() {
        assert!(same_origin("https://Node.example", "https://node.example:443/"));
        for other in ["https://node.example:444", "http://node.example", "https://node.example/a", "", "node"]
        {
            assert!(!same_origin("https://node.example", other), "{other}");
        }
        assert!(!same_origin("no origin", "no origin"));
    }

    #[test]
    fn a_link_leads_to_the_configured_origin_with_one_token() {
        for name in ["pairing_url", "private_url", "unlock_url"] {
            assert_eq!(check(json!({"ok": true, name: format!("{ORIGIN}/unlock?token=abc")})), Ok(()));
        }
        for link in [
            json!("https://other.example:9443/unlock?token=abc"),
            json!("https://node.example/unlock?token=abc"),
            json!("http://node.example:9443/unlock?token=abc"),
            json!("https://user@node.example:9443/unlock?token=abc"),
            json!(format!("{ORIGIN}/unlock?token=abc#part")),
            json!(format!("{ORIGIN}/unlock?token=")),
            json!(format!("{ORIGIN}/unlock?token=abc&token=def")),
            json!(format!("{ORIGIN}/unlock?token=abc&next=x")),
            json!(format!("{ORIGIN}/unlock")),
            json!(7),
        ] {
            assert!(check(json!({"ok": true, "unlock_url": link})).is_err(), "{link}");
        }
        let link = json!(format!("{ORIGIN}/unlock?token=abc"));
        for origin in ["http://node.example:9443", "https://node.example:9443/page", "https://a@node.example"]
        {
            assert!(check_unlock_url(Some(&link), origin).is_err(), "{origin}");
        }
    }

    #[test]
    fn an_answer_has_typed_common_fields() {
        assert_eq!(check(json!({"ok": false, "error": "no", "locked": true, "version": "1"})), Ok(()));
        for answer in [
            json!({}),
            json!({"ok": 1}),
            json!({"ok": true, "locked": "yes"}),
            json!({"ok": true, "version": 1}),
            json!({"ok": false, "error": null}),
            json!({"ok": true, "totp_import_protocol": 2}),
        ] {
            assert!(check(answer.clone()).is_err(), "{answer}");
        }
    }

    #[test]
    fn long_operations_have_long_time_limits() {
        for (request, seconds) in [
            (json!({"action": "ping"}), 5),
            (json!({"action": "lock"}), 490),
            (json!({"action": "merge"}), 240),
            (json!({"action": "merge", "refresh_target": true}), 480),
            (json!({"action": "sms-wait", "timeout": 120}), 130),
            (json!({"action": "sms-wait", "timeout": 301}), 10),
            (json!({"action": "pin-password-target"}), 5),
            (json!({"action": "pin-password-target", "mode": "read"}), 15),
        ] {
            assert_eq!(seconds_for(request.as_object().unwrap()), seconds, "{request}");
        }
    }
}

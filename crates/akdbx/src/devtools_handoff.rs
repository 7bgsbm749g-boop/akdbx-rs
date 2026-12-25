//! Browser connections for a broker in its own account.
//!
//! Such a broker cannot open the desktop user's Chrome profile, and Chrome's debugging port belongs to that user.
//! So for each browser pin the user's CLI reads the port file of the profile that the broker names, connects to
//! Chrome, checks with the kernel that the user owns the server side, and passes the connected socket with the
//! request. The CLI writes nothing on it, closes its copy right after the send, and never gets a value. The broker
//! does the WebSocket handshake itself and keeps every check of its browser route.
//!
//! The broker takes at most one socket for a request, only from the user that it serves, only with a pin of the
//! browser route, and only when it runs in its own account. It checks the socket again before its first byte.
//! A socket that no pin takes is closed at the end of the request.
//!
//! Windows passes no socket on a pipe. There the CLI lends its handle, and the broker copies it from the process
//! that the kernel names as the pipe's client.

use crate::browser_card::browser_endpoint;
use crate::browser_password::cdp::{self, Result as CdpResult};
use crate::browser_password::endpoint::{Endpoint, LiveBrowser, endpoint};
use crate::browser_slots::{self, own_account as serves_another_user};
use crate::cdp_peer;
use crate::json::{Object, Value, json};
use crate::target_error::TargetError;
use parking_lot::Mutex;
use std::cell::RefCell;
use std::fmt;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
pub type PassedSocket = std::os::fd::OwnedFd;
#[cfg(windows)]
pub type PassedSocket = std::os::windows::io::OwnedSocket;

pub const PROTOCOL: i64 = 1;
/// The request field with the WebSocket path from Chrome's port file. It comes only with a socket.
pub const FIELD: &str = "devtools_path";
/// The request field with the Windows handle of the lent socket in the CLI's process.
pub const HANDLE_FIELD: &str = "devtools_handle";
/// The requests that make a browser pin, or read the page for one.
pub const ACTIONS: [&str; 6] = [
    "pin-password-target",
    "list-password-frames",
    "pin-card-target",
    "pin-identity-target",
    "pin-code-target",
    "capture-page-shape",
];
/// The requests of the card transport. Its stricter profile checks apply to them.
const CARD_ACTIONS: [&str; 4] =
    ["pin-card-target", "pin-identity-target", "pin-code-target", "capture-page-shape"];

pub use browser_slots::{
    MACOS_CDP_ONLY, MACOS_MISSING, MACOS_UNAVAILABLE, MISSING, WINDOWS_CDP_REFUSAL, WINDOWS_MISSING,
};

/// Routes that reach the desktop directly. A broker in its own account refuses them before any work.
pub const WINDOW_REFUSAL: &str =
    "autofill not started: window pins are not available with a broker in its own account";
pub const NATIVE_REFUSAL: &str =
    "autofill not started: native field pins are not available with a broker in its own account";
pub const ANDROID_REFUSAL: &str =
    "autofill not started: Android devices over adb are not available with a broker in its own account";
pub const WINDOWS_SINK_REFUSAL: &str =
    "secret sinks are not yet available with a broker in its own account on Windows";

const OLD_BROKER: &str = if cfg!(windows) {
    "the broker runs in its own account and lacks CDP handoff protocol 1; require broker 0.84.0 or newer on Windows; \
     request not sent"
} else if cfg!(target_os = "macos") {
    "the broker runs in its own account and lacks CDP handoff protocol 1; require broker 0.93.0 or newer on macOS; \
     request not sent"
} else {
    "the broker runs in its own account and lacks CDP handoff protocol 1; require broker 0.77.0 or newer; request \
     not sent"
};
const PROFILE_REFUSAL: &str = if cfg!(windows) {
    "browser connection not made: the CDP profile or its DevToolsActivePort is missing or fails the checks of this \
     user (start Chrome as you with --user-data-dir set to that private profile and --remote-debugging-port=0); \
     request not sent"
} else {
    "browser connection not made: the CDP profile or its DevToolsActivePort is missing or fails the checks of this \
     user (start Chrome with umask 077 and --remote-debugging-port=0); request not sent"
};
const PORT_REFUSAL: &str = "browser connection not made: the DevTools port does not answer, or it is not a port of \
                            this user; request not sent";

fn has_integer(object: &Object, key: &str) -> bool {
    object.get(key).is_some_and(|value| value.is_i64() || value.is_u64())
}

fn is_true(object: &Object, key: &str) -> bool {
    object.get(key) == Some(&Value::Bool(true))
}

// ----- the broker's side

/// A passed socket or path that the broker does not take. The request is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandoffRefused;

impl fmt::Display for HandoffRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("browser connection refused")
    }
}

impl std::error::Error for HandoffRefused {}

/// The fixed refusal of a request that a broker in its own account cannot serve.
///
/// The broker answers it before it looks at the vault: a locked one does not ask for an unlock first.
pub fn refusal(action: &str) -> Option<Value> {
    let (error, delivery) = match action {
        "pin-target" => (WINDOW_REFUSAL, true),
        "list-native-fields" | "pin-native-target" => (NATIVE_REFUSAL, true),
        "android-google-sign-in" => (ANDROID_REFUSAL, true),
        "android-devices" | "android-inspect" | "android-pin" | "android-request-app-approval" => {
            (ANDROID_REFUSAL, false)
        }
        _ => return None,
    };
    let mut answer = json!({"ok": false, "error": error});
    if delivery {
        answer["delivery"] = json!("not-started");
    }
    serves_another_user().then_some(answer)
}

/// The default route of the pins. On Windows and macOS, a broker in its own account without any browser profile
/// (`configured` is false) sends its pins to the extension.
pub fn default_route(route: &str, configured: bool) -> &str {
    let other = cfg!(any(windows, target_os = "macos")) && serves_another_user() && !configured;
    if other && route == "cdp" { "extension" } else { route }
}

/// The broker's status without the routes that a broker in its own account refuses.
///
/// Android's credential provider pairs over HTTPS and does not use adb, so it stays.
pub fn restrict(mut capabilities: Object) -> Object {
    if !serves_another_user() {
        return capabilities;
    }
    for name in ["native_field_modes", "target_fill_modes", "android_fill_modes", "android_webview_modes"] {
        capabilities.insert(name.to_owned(), json!([]));
    }
    for name in [
        "native_field_supported",
        "android_devices_configured",
        "android_managed_emulators",
        "android_generated_password",
        "android_pending_totp",
    ] {
        capabilities.insert(name.to_owned(), json!(false));
    }
    capabilities.shift_remove("target_slot_protocol");
    if let Some(Value::Array(routes)) = capabilities.get_mut("sms_fill_routes") {
        routes.retain(|route| route != "native" && route != "window");
    }
    capabilities
}

/// The profiles of the browser routes. Only a folder has a path to name.
#[derive(Debug, Clone, Default)]
pub struct Profiles<'a> {
    pub password: Option<&'a Path>,
    pub card: Option<&'a Path>,
    pub identity: Option<&'a Path>,
    pub code: Option<&'a Path>,
}

/// The status fields of a broker in its own account: the handoff protocol, and the profile of each pin request.
pub fn capabilities(profiles: &Profiles<'_>) -> Object {
    let mut result = Object::new();
    if !serves_another_user() {
        return result;
    }
    result.insert("cdp_handoff_protocol".to_owned(), json!(PROTOCOL));
    if cfg!(any(windows, target_os = "macos")) {
        result.insert("broker_own_account".to_owned(), json!(true));
    }
    let named: Object = [
        ("pin-password-target", profiles.password),
        ("list-password-frames", profiles.password),
        ("pin-card-target", profiles.card),
        ("capture-page-shape", profiles.card),
        ("pin-identity-target", profiles.identity),
        ("pin-code-target", profiles.code),
    ]
    .into_iter()
    .filter_map(|(action, path)| {
        let path = crate::paths::absolute(path?);
        Some((action.to_owned(), json!(path.to_string_lossy())))
    })
    .collect();
    result.insert("cdp_handoff_profiles".to_owned(), named.into());
    result
}

/// Linux and macOS: only the desktop user that a broker in its own account serves may pass a socket.
#[cfg(unix)]
pub fn accepts_from(peer_uid: u32) -> bool {
    serves_another_user() && peer_uid == crate::runtime::client_uid()
}

/// The route of a pin request.
fn route<'a>(request: &'a Object, default_route: &'a str) -> Option<&'a str> {
    let is = |key: &str, value: &str| request.get(key).is_some_and(|found| found == value);
    // A page shape has no route, and the extension reads only in the top document.
    let reads_in_frame = is("action", "pin-password-target")
        && is("mode", "read")
        && request.contains_key("frame_origin")
        && !request.contains_key("route");
    if is("action", "capture-page-shape") || reads_in_frame {
        return Some("cdp");
    }
    request.get("route").map_or(Some(default_route), Value::as_str)
}

fn takes_connection(request: &Object, default_route: &str) -> bool {
    let action = request.get("action").and_then(Value::as_str);
    action.is_some_and(|action| ACTIONS.contains(&action)) && route(request, default_route) == Some("cdp")
}

fn valid_path(path: &str) -> bool {
    let id = path.strip_prefix("/devtools/browser/").unwrap_or_default();
    (1..=80).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// Take the browser connection of a request: the request without `FIELD`, and the connection.
///
/// `sockets` came with the request. The one that is taken leaves the list, and the others close when the caller
/// drops them. Anything but one socket with a valid path and a pin of the browser route refuses.
pub fn accept(
    mut request: Object,
    sockets: &mut Vec<PassedSocket>,
    default_route: &str,
) -> Result<(Object, Option<PassedDevTools>), HandoffRefused> {
    if request.contains_key(HANDLE_FIELD) {
        // Only `take_lent` takes it.
        return Err(HandoffRefused);
    }
    if sockets.is_empty() && !request.contains_key(FIELD) {
        return Ok((request, None));
    }
    let path = request.get(FIELD).and_then(Value::as_str).filter(|path| valid_path(path));
    let path = path.ok_or(HandoffRefused)?.to_owned();
    if sockets.len() != 1 || !takes_connection(&request, default_route) {
        return Err(HandoffRefused);
    }
    let socket = sockets.pop().ok_or(HandoffRefused)?;
    request.shift_remove(FIELD);
    Ok((request, Some(PassedDevTools::new(socket, path))))
}

/// Windows: copy the socket that the CLI lent with a pin request, and return the request without its handle.
///
/// `copy` gets the handle's value, and copies it as a socket from the process of the pipe's client. The copy joins
/// `sockets` for `accept`.
pub fn take_lent(
    mut request: Object,
    sockets: &mut Vec<PassedSocket>,
    default_route: &str,
    copy: impl FnOnce(u32) -> std::io::Result<PassedSocket>,
) -> Result<Object, HandoffRefused> {
    let Some(handle) = request.shift_remove(HANDLE_FIELD) else { return Ok(request) };
    let handle = handle.as_u64().and_then(|handle| u32::try_from(handle).ok()).filter(|handle| *handle != 0);
    let handle = handle.ok_or(HandoffRefused)?;
    if !request.get(FIELD).is_some_and(Value::is_string) || !takes_connection(&request, default_route) {
        return Err(HandoffRefused);
    }
    sockets.push(copy(handle).map_err(|_| HandoffRefused)?);
    Ok(request)
}

/// The passed socket after every check: a connected TCP socket between two loopback ends whose server side belongs
/// to the desktop user. Nothing is written or read. A refused socket is closed.
fn checked_socket(socket: PassedSocket) -> CdpResult<TcpStream> {
    // Another kind of socket with the ports of a TCP connection would pass the kernel's table of connections.
    #[cfg(target_os = "linux")]
    let is_tcp = matches!(
        rustix::net::sockopt::socket_protocol(&socket),
        Ok(Some(protocol)) if protocol == rustix::net::ipproto::TCP
    );
    #[cfg(target_os = "macos")]
    let is_tcp = rustix::net::sockopt::socket_type(&socket) == Ok(rustix::net::SocketType::STREAM);
    // The check of a lent socket finds its row among the TCP connections, and the CLI checked the owner.
    #[cfg(windows)]
    let is_tcp = true;
    if !is_tcp {
        return Err(TargetError::Unavailable);
    }
    let connection = TcpStream::from(socket);
    #[cfg(unix)]
    cdp_peer::verify_peer(&connection, Some(crate::runtime::client_uid()))
        .map_err(|_| TargetError::Unavailable)?;
    #[cfg(windows)]
    cdp_peer::verify_lent(&connection).map_err(|_| TargetError::Unavailable)?;
    // The mode belongs to the connection and not to one copy of it, so the sender chose it.
    connection.set_nonblocking(false).map_err(|_| TargetError::Unavailable)?;
    Ok(connection)
}

enum Passed {
    Unchecked(PassedSocket),
    Checked(TcpStream),
    Gone,
}

/// One browser connection that came with a pin request. It takes the place of a profile folder for one pin, and it
/// closes when it goes without one.
pub struct PassedDevTools {
    socket: Mutex<Passed>,
    path: String,
}

impl PassedDevTools {
    pub fn new(socket: PassedSocket, path: String) -> Self {
        PassedDevTools { socket: Mutex::new(Passed::Unchecked(socket)), path }
    }

    fn replace(&self, next: Passed) -> Passed {
        std::mem::replace(&mut *self.socket.lock(), next)
    }

    /// Close what no pin took.
    pub fn close(&self) {
        drop(self.replace(Passed::Gone));
    }
}

impl LiveBrowser for PassedDevTools {
    /// The checks run here, just before the handshake. A second use refuses.
    fn endpoint(&self) -> CdpResult<Endpoint> {
        let mut state = self.socket.lock();
        let Passed::Unchecked(_) = *state else { return Err(TargetError::Unavailable) };
        let Passed::Unchecked(socket) = std::mem::replace(&mut *state, Passed::Gone) else {
            return Err(TargetError::Unavailable);
        };
        let connection = checked_socket(socket)?;
        let port = connection.peer_addr().map_err(|_| TargetError::Unavailable)?.port();
        *state = Passed::Checked(connection);
        Ok(Endpoint { port, path: self.path.clone() })
    }

    fn open_socket(&self) -> CdpResult<Option<TcpStream>> {
        match self.replace(Passed::Gone) {
            Passed::Checked(connection) => Ok(Some(connection)),
            _ => Err(TargetError::Unavailable),
        }
    }
}

impl fmt::Debug for PassedDevTools {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PassedDevTools")
    }
}

thread_local! {
    /// The connection of the request that this thread serves.
    static OFFERED: RefCell<Option<Arc<PassedDevTools>>> = const { RefCell::new(None) };
}

/// Serve a request with the browser connection that came with it. Without a pin that takes it, it closes at the
/// end of the request.
pub fn offer<T>(passed: Option<PassedDevTools>, serve: impl FnOnce() -> T) -> T {
    struct Offer(Option<Arc<PassedDevTools>>);
    impl Drop for Offer {
        fn drop(&mut self) {
            if let Some(passed) = OFFERED.replace(self.0.take()) {
                passed.close();
            }
        }
    }
    let _offer = Offer(OFFERED.replace(passed.map(Arc::new)));
    serve()
}

/// The browser connection of the request that this thread serves.
pub fn offered() -> Option<Arc<dyn LiveBrowser>> {
    OFFERED.with_borrow(|passed| passed.clone()).map(|passed| passed as _)
}

// ----- the command line's side

/// There is no browser connection to pass. The text is the refusal to print; nothing was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoConnection(pub &'static str);

impl fmt::Display for NoConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for NoConnection {}

/// The broker of these capabilities runs in its own account.
pub fn own_account(capabilities: &Object) -> bool {
    has_integer(capabilities, "cdp_handoff_protocol") || is_true(capabilities, "broker_own_account")
}

/// The broker runs in its own account and is too old to take a browser connection on this system.
pub fn broker_refuses_cdp(capabilities: &Object) -> bool {
    is_true(capabilities, "broker_own_account") && !has_integer(capabilities, "cdp_handoff_protocol")
}

/// The broker runs in its own account on Windows and is too old to deliver to a secret sink.
pub fn broker_refuses_sinks(capabilities: &Object) -> bool {
    cfg!(windows)
        && is_true(capabilities, "broker_own_account")
        && !is_true(capabilities, "windows_secret_sink_pipe")
}

/// The broker runs in another account, so a browser pin passes a connection.
#[cfg(unix)]
pub fn other_account(broker_uid: Option<u32>) -> bool {
    broker_uid.is_some_and(|uid| uid != crate::runtime::own_uid())
}

/// The broker runs in another account when the administrator's file names one. With a file that cannot be used, the
/// request itself refuses.
#[cfg(windows)]
pub fn other_account(_broker_uid: Option<u32>) -> bool {
    crate::client_trust::broker_sid().is_ok_and(|sid| sid.is_some())
}

/// The Chrome profile for a request: the slot below the broker's root, else the profile that the broker names.
/// Without one, the broker refuses the request with its own message.
fn profile_of(capabilities: &Object, payload: &Object) -> Option<PathBuf> {
    let text = |object: &Object, key: &str| object.get(key).and_then(Value::as_str).map(str::to_owned);
    if let Some(root) = text(capabilities, "browser_profile_root") {
        let slot = text(payload, browser_slots::FIELD).filter(|slot| browser_slots::valid_name(slot))?;
        return Path::new(&root).is_absolute().then(|| Path::new(&root).join(slot));
    }
    let action = payload.get("action").and_then(Value::as_str)?;
    let profile = text(capabilities.get("cdp_handoff_profiles")?.as_object()?, action)?;
    Some(PathBuf::from(profile)).filter(|path| path.is_absolute())
}

/// Connect to the Chrome of a profile as the desktop user. Nothing is written or read.
///
/// The profile checks of the request's transport run as this user. The broker's account may write a folder above
/// the profile through an ACL entry, because an isolated setup gives it the vault's folder. Returns the socket and
/// the WebSocket path.
pub fn connect(
    profile: &Path,
    action: &str,
    broker_uid: Option<u32>,
) -> Result<(TcpStream, String), NoConnection> {
    let read = if CARD_ACTIONS.contains(&action) { browser_endpoint } else { endpoint };
    let found = read(profile, broker_uid.as_slice()).map_err(|_| NoConnection(PROFILE_REFUSAL))?;
    let socket = cdp::connect(found.port).map_err(|_| NoConnection(PORT_REFUSAL))?;
    Ok((socket, found.path))
}

/// The browser connection for one pin request, or `None` when the request needs none.
///
/// With a connection, the payload gets its path and its explicit route.
pub fn client_handoff(
    broker_uid: Option<u32>,
    capabilities: &Object,
    payload: &mut Object,
    route: &str,
) -> Result<Option<TcpStream>, NoConnection> {
    let action = payload.get("action").and_then(Value::as_str).unwrap_or_default().to_owned();
    if !other_account(broker_uid) || !ACTIONS.contains(&action.as_str()) || route != "cdp" {
        return Ok(None);
    }
    if capabilities.get("cdp_handoff_protocol").and_then(Value::as_i64) != Some(PROTOCOL) {
        return Err(NoConnection(OLD_BROKER));
    }
    let Some(profile) = profile_of(capabilities, payload) else { return Ok(None) };
    let (socket, path) = connect(&profile, &action, broker_uid)?;
    if action != "capture-page-shape" && !payload.contains_key("route") {
        payload.insert("route".to_owned(), json!("cdp"));
    }
    payload.insert(FIELD.to_owned(), json!(path));
    Ok(Some(socket))
}

#[cfg(all(test, unix))]
mod tests;

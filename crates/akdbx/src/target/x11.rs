//! Key delivery to one X11 window, with core X11 and the X-Resource extension only.
//!
//! Every event names the pinned window as its destination. A focus change after the last check cannot redirect
//! it to another application. An application may ignore such events or change its own field, so a delivery is
//! never proof that a field received the text.

use super::{Check, Session, Step, Typer, deliver, require};
use crate::browser_slots::{BrowserSlots, SlotError, x11_cookie_file, x11_servers};
use crate::clock::Clock;
use crate::runtime::own_uid;
use crate::target_error::{DeliveryError, TargetError};
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;
use x11rb::connection::{Connection as _, RequestConnection as _};
use x11rb::protocol::Event;
use x11rb::protocol::res::{self, ClientIdMask, ClientIdSpec, ConnectionExt as _};
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ChangeWindowAttributesAux, ConnectionExt as _, EventMask, KEY_PRESS_EVENT,
    KEY_RELEASE_EVENT, KeyButMask, KeyPressEvent, MapState, Window,
};
use x11rb::rust_connection::{DefaultStream, RustConnection};
use x11rb::wrapper::ConnectionExt as _;
use zeroize::{Zeroize, Zeroizing};

/// The X library waits for replies without a time limit. Every connection to a slot display is shut down after
/// this time, so that a frozen server cannot hold a pin; pins and fills finish well before.
pub const SLOT_DEADLINE: Duration = Duration::from_secs(10);

const SOCKETS: &str = "/tmp/.X11-unix/X";
const COOKIE: &[u8] = b"MIT-MAGIC-COOKIE-1";
/// Families of an Xauthority entry.
const INTERNET: u16 = 0;
const LOCAL: u16 = 256;

const TAB: u32 = 0xff09;
/// The deepest window below the pinned one that can have the focus.
const MAX_DEPTH: usize = 64;

type Result<T> = std::result::Result<T, TargetError>;

const UNAVAILABLE: TargetError = TargetError::Unavailable;

/// Every failure of the X library is the same generic refusal.
trait Generic<T> {
    fn generic(self) -> Result<T>;
}

impl<T, E> Generic<T> for std::result::Result<T, E> {
    fn generic(self) -> Result<T> {
        self.map_err(|_| UNAVAILABLE)
    }
}

/// What identifies a pinned window. Every part must stay the same until the end of the delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub pid: u32,
    pub window: Window,
    pub focus: Window,
    pub root: Window,
    pub process: ProcessIdentity,
    pub wm_class: (Vec<u8>, Vec<u8>),
    pub machine: Vec<u8>,
    /// The display of a slot, such as `:101`; `None` is the broker's own display.
    pub display: Option<String>,
}

/// One run of a program: a process ID alone could name another process later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    start: String,
    device: u64,
    inode: u64,
}

/// The identity of a process of this user.
pub fn process_identity(pid: u32) -> Result<ProcessIdentity> {
    let path = PathBuf::from(format!("/proc/{pid}"));
    require(std::fs::metadata(&path).generic()?.uid() == own_uid())?;
    // The program's name can hold spaces and parentheses. The start time is field 22, counted from the first.
    let stat = std::fs::read(path.join("stat")).generic()?;
    let stat = String::from_utf8_lossy(&stat);
    let start = stat.rsplit_once(") ").and_then(|(_, fields)| fields.split_whitespace().nth(19));
    let program = std::fs::metadata(path.join("exe")).generic()?;
    Ok(ProcessIdentity {
        start: start.ok_or(UNAVAILABLE)?.to_owned(),
        device: program.dev(),
        inode: program.ino(),
    })
}

fn hostname() -> io::Result<Vec<u8>> {
    let mut name = std::fs::read("/proc/sys/kernel/hostname")?;
    if name.last() == Some(&b'\n') {
        name.pop();
    }
    Ok(name)
}

/// The cookie of a display in the content of an Xauthority file. Reading stops at a damaged entry.
pub fn find_cookie(data: &[u8], family: u16, address: &[u8], display: u32) -> Option<Zeroizing<Vec<u8>>> {
    fn number(data: &mut &[u8]) -> Option<u16> {
        let (head, rest) = data.split_first_chunk()?;
        *data = rest;
        Some(u16::from_be_bytes(*head))
    }
    fn field<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
        let size = number(data)?.into();
        let (head, rest) = data.split_at_checked(size)?;
        *data = rest;
        Some(head)
    }
    fn entry<'a>(data: &mut &'a [u8]) -> Option<(u16, [&'a [u8]; 4])> {
        Some((number(data)?, [field(data)?, field(data)?, field(data)?, field(data)?]))
    }
    let display = display.to_string();
    let mut rest = data;
    let mut found = None;
    while let Some((of, [host, number, name, cookie])) = entry(&mut rest) {
        // The last entry for exactly this display wins. An entry for any display counts only before others.
        let named = number == display.as_bytes() || number.is_empty() && found.is_none();
        if of == family && host == address && name == COOKIE && named {
            found = Some(cookie);
        }
    }
    found.map(|cookie| Zeroizing::new(cookie.to_vec()))
}

fn cookie_of(file: &Path, family: u16, address: &[u8], display: u32) -> Option<Zeroizing<Vec<u8>>> {
    find_cookie(&Zeroizing::new(std::fs::read(file).ok()?), family, address, display)
}

/// Shuts a socket down at a deadline, which ends every wait on it. Dropping it ends the watch.
struct Watchdog {
    _end: mpsc::Sender<()>,
}

impl Watchdog {
    fn start(stream: &UnixStream, limit: Duration) -> io::Result<Self> {
        let stream = stream.try_clone()?;
        let (end, ended) = mpsc::channel();
        std::thread::Builder::new().name("akdbx-slot-display".into()).spawn(move || {
            if ended.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
                // An error means that the connection is closed already.
                let _ = stream.shutdown(Shutdown::Both);
            }
        })?;
        Ok(Watchdog { _end: end })
    }
}

/// The process at the other end of a Unix socket, when it runs as `user`.
fn peer_of(stream: &UnixStream, user: u32) -> io::Result<u32> {
    let mut peer = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `size` bytes into `peer`, which has that size.
    let result = unsafe {
        let target = (&raw mut peer).cast();
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, target, &raw mut size)
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // The process ID is 0 for a peer that this process cannot see.
    match u32::try_from(peer.pid) {
        Ok(pid) if pid > 0 && peer.uid == user => Ok(pid),
        _ => Err(ErrorKind::PermissionDenied.into()),
    }
}

/// The socket of a local display. The abstract name counts only without a socket file: anybody can take it.
fn local_stream(display: u32) -> io::Result<UnixStream> {
    let path = format!("{SOCKETS}{display}");
    if Path::new(&path).exists() {
        return UnixStream::connect(path);
    }
    UnixStream::connect_addr(&std::os::unix::net::SocketAddr::from_abstract_name(path)?)
}

/// A value of `DISPLAY`: `[PROTOCOL/][HOST]:NUMBER[.SCREEN]`.
#[derive(Debug, PartialEq, Eq)]
pub struct DisplayName<'a> {
    pub protocol: Option<&'a str>,
    pub host: &'a str,
    pub number: u32,
    pub screen: usize,
}

impl<'a> DisplayName<'a> {
    pub fn parse(name: &'a str) -> Option<Self> {
        let (protocol, rest) = match name.split_once('/') {
            Some((protocol @ ("tcp" | "unix"), rest)) => (Some(protocol), rest),
            Some(_) => return None,
            None => (None, name),
        };
        let (host, place) = rest.rsplit_once(':')?;
        let (number, screen) = place.split_once('.').unwrap_or((place, "0"));
        let digits = |text: &str| !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
        let name = |c: u8| c.is_ascii_alphanumeric() || b"-:._".contains(&c);
        if !digits(number) || !digits(screen) || !host.bytes().all(name) {
            return None;
        }
        if protocol == Some("tcp") && host.is_empty() {
            return None;
        }
        Some(DisplayName { protocol, host, number: number.parse().ok()?, screen: screen.parse().ok()? })
    }
}

fn tcp_stream(host: &str, display: u32) -> io::Result<TcpStream> {
    let port = u16::try_from(display).ok().and_then(|display| display.checked_add(6000));
    let port = port.ok_or(ErrorKind::InvalidInput)?;
    if host.is_empty() {
        return TcpStream::connect((Ipv4Addr::LOCALHOST, port));
    }
    let addresses: Vec<_> = (host, port).to_socket_addrs()?.filter(SocketAddr::is_ipv4).collect();
    TcpStream::connect(&addresses[..])
}

/// A connection to an X server, with the number of its screen.
struct Display {
    connection: RustConnection,
    screen: usize,
    _watchdog: Option<Watchdog>,
}

impl Display {
    fn open(display: Option<&str>) -> Result<Self> {
        match display {
            Some(display) => Self::slot(display, SLOT_DEADLINE),
            None => Self::own(&std::env::var("DISPLAY").generic()?),
        }
    }

    fn finish(
        stream: DefaultStream,
        screen: usize,
        cookie: Option<Zeroizing<Vec<u8>>>,
        watchdog: Option<Watchdog>,
    ) -> Result<Self> {
        let (name, data) = cookie.map_or_else(Default::default, |cookie| (COOKIE.to_vec(), cookie.to_vec()));
        let connection = RustConnection::connect_to_stream_with_auth_info(stream, screen, name, data);
        Ok(Display { connection: connection.generic()?, screen, _watchdog: watchdog })
    }

    /// The display of the broker's own session, from the value of `DISPLAY`.
    fn own(name: &str) -> Result<Self> {
        let name = DisplayName::parse(name).ok_or(UNAVAILABLE)?;
        let remote = name.protocol != Some("unix") && !name.host.is_empty() && name.host != "unix";
        let local = || DefaultStream::from_unix_stream(local_stream(name.number)?);
        let network = || DefaultStream::from_tcp_stream(tcp_stream(name.host, name.number)?);
        let connected = if remote {
            network()
        } else {
            local().or_else(|error| {
                if name.protocol.is_none() && name.host.is_empty() { network() } else { Err(error) }
            })
        };
        let (stream, (_, address)) = connected.generic()?;
        let file = std::env::var_os("XAUTHORITY")
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".Xauthority")));
        let cookie = file.and_then(|file| {
            let local = || cookie_of(&file, LOCAL, &hostname().ok()?, name.number);
            if name.protocol != Some("tcp") {
                return local();
            }
            // A forwarded display has a network address, but its cookie is saved as one of this computer.
            let forwarded = address == [127, 0, 0, 1];
            cookie_of(&file, INTERNET, &address, name.number).or_else(|| local().filter(|_| forwarded))
        });
        Self::finish(stream, name.screen, cookie, None)
    }

    /// The display of a slot, such as `:101`, on a Unix socket only.
    ///
    /// The server at the other end must run as this user before it gets any cookie: another user could put a
    /// socket in place after the display stopped. The cookie file is the one that this server process names in
    /// its own arguments.
    fn slot(display: &str, limit: Duration) -> Result<Self> {
        let name = DisplayName::parse(display).ok_or(UNAVAILABLE)?;
        require(name.protocol.is_none() && name.host.is_empty())?;
        let stream = local_stream(name.number).generic()?;
        let server = peer_of(&stream, own_uid()).generic()?;
        let watchdog = Watchdog::start(&stream, limit).generic()?;
        let cookie = match x11_cookie_file(server).generic()? {
            Some(file) => cookie_of(&file, LOCAL, &hostname().generic()?, name.number),
            None => None,
        };
        let (stream, _) = DefaultStream::from_unix_stream(stream).generic()?;
        Self::finish(stream, name.screen, cookie, Some(watchdog))
    }

    fn has_client_ids(&self) -> bool {
        self.connection.extension_information(res::X11_EXTENSION_NAME).is_ok_and(|found| found.is_some())
    }

    /// The process IDs of the clients that own `client`, or of every client for 0.
    fn client_pids(&self, client: u32) -> Result<Vec<Option<u32>>> {
        let mask = ClientIdMask::LOCAL_CLIENT_PID;
        let specs = [ClientIdSpec { client, mask }];
        let reply = self.connection.res_query_client_ids(&specs).generic()?.reply().generic()?;
        let pid = |found: &res::ClientIdValue| match found.value[..] {
            [pid] if found.spec.mask == mask => Some(pid),
            _ => None,
        };
        Ok(reply.ids.iter().map(pid).collect())
    }
}

/// The one display of `servers` where the process is a connected client.
fn locate(servers: &[String], pid: u32, name: &str) -> std::result::Result<String, SlotError> {
    let connected = |server: &&String| {
        Display::open(Some(server)).is_ok_and(|display| {
            display.has_client_ids() && display.client_pids(0).is_ok_and(|pids| pids.contains(&Some(pid)))
        })
    };
    let mut found = servers.iter().filter(connected);
    match (found.next(), found.next()) {
        (Some(server), None) => Ok(server.clone()),
        _ => Err(BrowserSlots::not_running(name)),
    }
}

/// A key of the first layout group, with the shift state that gives the character.
#[derive(Clone, Copy, Default, Zeroize)]
pub struct Key {
    code: u8,
    state: u16,
}

pub struct X11Session {
    display: Display,
    display_name: Option<String>,
    pid: u32,
    window: Window,
    root: Window,
    active: Atom,
    owner: Atom,
    identity: Identity,
}

impl X11Session {
    fn connect(display: Display, pid: u32, window: Window, display_name: Option<&str>) -> Result<Self> {
        let x = &display.connection;
        let root = x.setup().roots.get(display.screen).ok_or(UNAVAILABLE)?.root;
        let atom = |name: &[u8]| x.intern_atom(false, name).generic()?.reply().generic();
        let (active, owner) = (atom(b"_NET_ACTIVE_WINDOW")?.atom, atom(b"_NET_WM_PID")?.atom);
        require(display.has_client_ids())?;
        let version = x.res_query_version(1, 2).generic()?.reply().generic()?;
        require((version.server_major, version.server_minor) >= (1, 2))?;
        let watch = |window, mask| {
            let events = ChangeWindowAttributesAux::new().event_mask(mask);
            x.change_window_attributes(window, &events).generic()?.check().generic()
        };
        watch(root, EventMask::PROPERTY_CHANGE)?;
        watch(window, EventMask::PROPERTY_CHANGE | EventMask::STRUCTURE_NOTIFY)?;
        let display_name = display_name.map(str::to_owned);
        let identity = snapshot(&display, pid, window, root, active, owner, display_name.as_deref())?;
        // The mask replaces the one from above when the window itself has the focus.
        let mut mask = EventMask::FOCUS_CHANGE | EventMask::STRUCTURE_NOTIFY;
        if identity.focus == window {
            mask |= EventMask::PROPERTY_CHANGE;
        }
        watch(identity.focus, mask)?;
        let mut session = X11Session { display, display_name, pid, window, root, active, owner, identity };
        session.check()?;
        Ok(session)
    }
}

/// The only value of a 32-bit property.
fn single(x: &RustConnection, window: Window, property: Atom, kind: AtomEnum) -> Result<u32> {
    let reply = x.get_property(false, window, property, kind, 0, 2).generic()?.reply().generic()?;
    let mut values = reply.value32().ok_or(UNAVAILABLE)?;
    match (values.next(), values.next(), reply.bytes_after) {
        (Some(value), None, 0) => Ok(value),
        _ => Err(UNAVAILABLE),
    }
}

/// A whole text property.
fn text(x: &RustConnection, window: Window, property: AtomEnum) -> Result<Vec<u8>> {
    let length = u32::from(u16::MAX);
    let reply = x.get_property(false, window, property, AtomEnum::STRING, 0, length).generic()?;
    let reply = reply.reply().generic()?;
    require(reply.format == 8 && reply.bytes_after == 0)?;
    Ok(reply.value)
}

/// Check the window, its focus and its owner, and return what identifies them.
fn snapshot(
    display: &Display,
    pid: u32,
    window: Window,
    root: Window,
    active: Atom,
    owner: Atom,
    display_name: Option<&str>,
) -> Result<Identity> {
    let x = &display.connection;
    require(single(x, root, active, AtomEnum::WINDOW)? == window)?;
    require(single(x, window, owner, AtomEnum::CARDINAL)? == pid)?;
    let attributes = x.get_window_attributes(window).generic()?.reply().generic()?;
    require(attributes.map_state == MapState::VIEWABLE)?;
    let class = text(x, window, AtomEnum::WM_CLASS)?;
    let mut parts = class.split(|byte| *byte == 0).map(<[u8]>::to_vec);
    let wm_class =
        parts.next().zip(parts.next()).filter(|(name, class)| !name.is_empty() && !class.is_empty());
    let wm_class = wm_class.ok_or(UNAVAILABLE)?;
    let machine = text(x, window, AtomEnum::WM_CLIENT_MACHINE)?;
    require(machine == hostname().generic()?)?;
    let focus = x.get_input_focus().generic()?.reply().generic()?.focus;
    // 0 is no focus and 1 is the window below the pointer.
    require(focus > 1 && focus != root)?;
    require(display.client_pids(window)? == [Some(pid)] && display.client_pids(focus)? == [Some(pid)])?;
    let mut node = focus;
    let mut depth = 0;
    while node != window {
        depth += 1;
        require(depth < MAX_DEPTH)?;
        let tree = x.query_tree(node).generic()?.reply().generic()?;
        require(tree.root == root && tree.parent != root)?;
        node = tree.parent;
    }
    // A held key or button can start a shortcut or change the text. The keys of others are never released.
    let keys = x.query_keymap().generic()?.reply().generic()?.keys;
    let pointer = x.query_pointer(root).generic()?.reply().generic()?.mask;
    require(keys.iter().all(|byte| *byte == 0) && u16::from(pointer) == 0)?;
    let process = process_identity(pid)?;
    let display = display_name.map(str::to_owned);
    Ok(Identity { pid, window, focus, root, process, wm_class, machine, display })
}

impl Session for X11Session {
    type Identity = Identity;
    type Key = Key;

    fn open(pid: u32, window: u64, display: Option<&str>) -> Result<Self> {
        let window = Window::try_from(window).generic()?;
        Self::connect(Display::open(display)?, pid, window, display)
    }

    fn place(identity: &Identity) -> (u32, u64, Option<&str>) {
        (identity.pid, identity.window.into(), identity.display.as_deref())
    }

    fn identity(&self) -> &Identity {
        &self.identity
    }

    fn check(&mut self) -> Result<()> {
        let display = self.display_name.as_deref();
        let now =
            snapshot(&self.display, self.pid, self.window, self.root, self.active, self.owner, display)?;
        require(now == self.identity)?;
        let x = &self.display.connection;
        x.sync().generic()?;
        // The events show a change that was undone before this check.
        while let Some(event) = x.poll_for_event().generic()? {
            match event {
                Event::FocusOut(_)
                | Event::DestroyNotify(_)
                | Event::UnmapNotify(_)
                | Event::ReparentNotify(_)
                | Event::MappingNotify(_)
                | Event::Error(_) => return Err(UNAVAILABLE),
                Event::PropertyNotify(change) => {
                    let fixed = [AtomEnum::WM_CLIENT_MACHINE.into(), AtomEnum::WM_CLASS.into()];
                    require(change.atom != self.active && change.atom != self.owner)?;
                    require(!fixed.contains(&change.atom))?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Only the first layout group and the Shift state count. A character without such a key is refused, because
    /// a change of the mapping would affect every application.
    fn prepare(&mut self, steps: &[Step<'_>]) -> Result<Zeroizing<Vec<Key>>> {
        let x = &self.display.connection;
        let (first, last) = (x.setup().min_keycode, x.setup().max_keycode);
        let count = last.checked_sub(first).and_then(|count| count.checked_add(1)).ok_or(UNAVAILABLE)?;
        let mapping = x.get_keyboard_mapping(first, count).generic()?.reply().generic()?;
        let mut keys = HashMap::new();
        let width = usize::from(mapping.keysyms_per_keycode).max(1);
        for (code, row) in (first..=last).zip(mapping.keysyms.chunks(width)) {
            for (symbol, state) in row.iter().zip([0, KeyButMask::SHIFT.into()]) {
                if *symbol != 0 {
                    keys.entry(*symbol).or_insert(Key { code, state });
                }
            }
        }
        let size = |step: &Step<'_>| match step {
            Step::Tab => 1,
            Step::Text(text) => text.len(),
        };
        // With its full size from the start, the list never leaves a copy in memory that it freed.
        let mut result = Zeroizing::new(Vec::with_capacity(steps.iter().map(size).sum()));
        for step in steps {
            match step {
                Step::Tab => result.push(*keys.get(&TAB).ok_or(UNAVAILABLE)?),
                Step::Text(text) => {
                    for c in text.chars() {
                        let symbol = if c <= '\u{ff}' { c as u32 } else { 0x0100_0000 | c as u32 };
                        result.push(*keys.get(&symbol).ok_or(UNAVAILABLE)?);
                    }
                }
            }
        }
        Ok(result)
    }

    /// The events have no event mask and do not propagate, so only the client that made the window gets them.
    fn send_pair(&mut self, key: &Key) -> Result<()> {
        let x = &self.display.connection;
        let focus = self.identity.focus;
        let event = |kind| KeyPressEvent {
            response_type: kind,
            detail: key.code,
            sequence: 0,
            time: x11rb::CURRENT_TIME,
            root: self.root,
            event: focus,
            child: x11rb::NONE,
            root_x: 0,
            root_y: 0,
            event_x: 0,
            event_y: 0,
            state: key.state.into(),
            same_screen: true,
        };
        let press = x.send_event(false, focus, EventMask::NO_EVENT, event(KEY_PRESS_EVENT)).generic()?;
        let release = x.send_event(false, focus, EventMask::NO_EVENT, event(KEY_RELEASE_EVENT)).generic()?;
        press.check().generic()?;
        release.check().generic()
    }
}

/// True in a Wayland session, where a window that is not an X11 one is a likely cause of a refusal.
fn wayland_session() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|name| !name.is_empty())
        || std::env::var_os("XDG_SESSION_TYPE").is_some_and(|kind| kind == "wayland")
}

/// Captures and fills X11 windows. It connects only for a request, so a broker without a desktop still starts.
pub struct X11Typer {
    clock: Clock,
    /// The displays where a slot's Chrome can be.
    servers: Box<dyn Fn() -> Vec<String> + Send + Sync>,
}

impl Default for X11Typer {
    fn default() -> Self {
        X11Typer { clock: Clock::monotonic(), servers: Box::new(x11_servers) }
    }
}

impl Typer for X11Typer {
    type Identity = Identity;

    fn capture(&self, pid: u32, window: u64, display: Option<&str>) -> Result<Identity> {
        let mut session = X11Session::open(pid, window, display).map_err(|error| {
            if display.is_none() && wayland_session() { TargetError::WaylandWindow } else { error }
        })?;
        session.check()?;
        Ok(session.identity)
    }

    fn locate(&self, pid: u32, name: &str) -> std::result::Result<String, SlotError> {
        locate(&(self.servers)(), pid, name)
    }

    fn deliver(
        &self,
        identity: &Identity,
        steps: &[Step<'_>],
        ready: Check<'_>,
        guard: Option<Check<'_>>,
    ) -> std::result::Result<(), DeliveryError> {
        let (pid, window, display) = X11Session::place(identity);
        deliver(|| X11Session::open(pid, window, display), identity, steps, ready, guard, &self.clock)
    }
}

#[cfg(test)]
mod tests;

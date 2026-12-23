//! The files, accounts and services of sinks, and the helper process of root.
//!
//! Each path is walked once from the root folder, and all later work uses the descriptors of that walk, so that
//! nobody can exchange a folder or file between a check and its use.

use super::{Config, MAX_CONFIG, MAX_FILE, PROTOCOL, Restart, Result, Sink, SinkError, Writer, refusal};
use super::{HELPER_CONFIG, check_value, is_absolute, parse_config, render, sink_digest};
use crate::json::{self, Object, Value, json};
use crate::{clock, random, runtime};
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, Stat};
use rustix::fs::{fchmod, fchown, flock, fstat, fsync, open, openat, renameat, statat, unlinkat};
use rustix::io::Errno;
use rustix::process::{Gid, Pid, Signal, Uid};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_REQUEST: usize = 16 * 1024;
const RESTART_TIMEOUT: f64 = 60.0;
const LOCK_TIMEOUT: f64 = 15.0;
const RUNUSER: &str = "/usr/sbin/runuser";
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

const TYPE: u32 = 0o170000;
const REGULAR: u32 = 0o100000;
const STICKY: u32 = 0o1000;
const WRITABLE_BY_OTHERS: u32 = 0o022;

const FOLDER: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::RDONLY.union(OFlags::NOFOLLOW).union(OFlags::NONBLOCK).union(OFlags::CLOEXEC);

/// The computer as this module sees it. A test can stand in for the superuser and for other accounts.
pub struct Host {
    pub(super) euid: u32,
    pub(super) user: fn(&str) -> Option<u32>,
    pub(super) group: fn(&str) -> Option<u32>,
    /// True when no access list lets another account use the open file or folder.
    pub(super) private_acl: fn(BorrowedFd<'_>) -> bool,
    pub(super) lock_timeout: f64,
    pub(super) restart_timeout: f64,
}

impl Host {
    pub fn system() -> Self {
        Host {
            euid: runtime::own_uid(),
            user: user_id,
            group: group_id,
            private_acl,
            lock_timeout: LOCK_TIMEOUT,
            restart_timeout: RESTART_TIMEOUT,
        }
    }
}

#[cfg(target_os = "macos")]
fn private_acl(fd: BorrowedFd<'_>) -> bool {
    crate::macos::require_private_acl(fd).is_ok()
}

/// The mode bits decide on Linux: with a POSIX access list, the group bits show the most that an entry grants.
#[cfg(not(target_os = "macos"))]
fn private_acl(_fd: BorrowedFd<'_>) -> bool {
    true
}

/// Call a reentrant lookup of the account database with a buffer that grows until the record fits.
fn look_up(mut call: impl FnMut(&mut [libc::c_char]) -> (libc::c_int, Option<u32>)) -> Option<u32> {
    let mut buffer = vec![0; 1024];
    loop {
        match call(&mut buffer) {
            (libc::ERANGE, _) if buffer.len() < 1 << 20 => buffer.resize(buffer.len() * 2, 0),
            (0, id) => return id,
            _ => return None,
        }
    }
}

fn user_id(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    look_up(|buffer| {
        // SAFETY: all pointers are valid for the call, and the length is the buffer's own. The record is read
        // only when the call says that it filled it, and its number needs no pointer into the buffer.
        unsafe {
            let mut record: libc::passwd = std::mem::zeroed();
            let mut found = std::ptr::null_mut();
            let code =
                libc::getpwnam_r(name.as_ptr(), &mut record, buffer.as_mut_ptr(), buffer.len(), &mut found);
            (code, (!found.is_null()).then_some(record.pw_uid))
        }
    })
}

fn group_id(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    look_up(|buffer| {
        // SAFETY: as in `user_id`.
        unsafe {
            let mut record: libc::group = std::mem::zeroed();
            let mut found = std::ptr::null_mut();
            let code =
                libc::getgrnam_r(name.as_ptr(), &mut record, buffer.as_mut_ptr(), buffer.len(), &mut found);
            (code, (!found.is_null()).then_some(record.gr_gid))
        }
    })
}

#[allow(clippy::unnecessary_cast)] // The field types differ between Linux and macOS.
fn mode(info: &Stat) -> u32 {
    info.st_mode as u32
}

fn is_regular(info: &Stat) -> bool {
    mode(info) & TYPE == REGULAR
}

fn read_up_to(fd: OwnedFd, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::with_capacity(limit + 1));
    File::from(fd).take(limit as u64 + 1).read_to_end(&mut data)?;
    Ok(data)
}

/// The names of an absolute path. The caller checked that there is at least one.
fn names(path: &str) -> (Vec<&str>, &str) {
    let mut names: Vec<&str> = path.trim_matches('/').split('/').collect();
    let last = names.pop().unwrap_or_default();
    (names, last)
}

/// Read a small regular file whose path no untrusted account can change.
fn trusted_file(host: &Host, path: &str, trusted: &[u32]) -> Result<Zeroizing<Vec<u8>>> {
    if !is_absolute(path) {
        return Err(refusal::CONFIG_PATH);
    }
    let unavailable = |_: Errno| refusal::CONFIG_UNAVAILABLE;
    let check_acl = |fd: &OwnedFd| if (host.private_acl)(fd.as_fd()) { Ok(()) } else { Err(refusal::ACL) };
    let owned = |info: &Stat| info.st_uid == 0 || trusted.contains(&info.st_uid);
    let (folders, name) = names(path);
    let mut folder = open("/", FOLDER, Mode::empty()).map_err(unavailable)?;
    for part in folders {
        check_acl(&folder)?;
        let info = fstat(&folder).map_err(unavailable)?;
        // A sticky folder of root, such as /tmp, protects the entries of others.
        let sticky = info.st_uid == 0 && mode(&info) & STICKY != 0;
        if !owned(&info) || mode(&info) & WRITABLE_BY_OTHERS != 0 && !sticky {
            return Err(refusal::CONFIG_FOLDER);
        }
        folder = openat(&folder, part, FOLDER | OFlags::NOFOLLOW, Mode::empty()).map_err(unavailable)?;
    }
    check_acl(&folder)?;
    let info = fstat(&folder).map_err(unavailable)?;
    if !owned(&info) || mode(&info) & WRITABLE_BY_OTHERS != 0 {
        return Err(refusal::CONFIG_FOLDER);
    }
    let file = openat(&folder, name, FILE, Mode::empty()).map_err(unavailable)?;
    drop(folder);
    check_acl(&file)?;
    let info = fstat(&file).map_err(unavailable)?;
    if !is_regular(&info)
        || !trusted.contains(&info.st_uid)
        || mode(&info) & WRITABLE_BY_OTHERS != 0
        || info.st_size as u64 > MAX_CONFIG as u64
    {
        return Err(refusal::CONFIG_UNTRUSTED);
    }
    let data = read_up_to(file, MAX_CONFIG).map_err(|_| refusal::CONFIG_UNAVAILABLE)?;
    if data.len() > MAX_CONFIG { Err(refusal::CONFIG_SIZE) } else { Ok(data) }
}

/// Read the operator's sink file. It must belong to one of the `trusted` accounts.
pub fn load_config(path: &str, trusted: &[u32]) -> Result<Config> {
    parse_config(&trusted_file(&Host::system(), path, trusted)?)
}

/// What shows that a file is still the one that was read.
#[derive(PartialEq, Eq)]
struct Identity(u64, u64, i64, i64, i64);

#[allow(clippy::unnecessary_cast)] // The field types differ between Linux and macOS.
fn identity(info: &Stat) -> Identity {
    Identity(
        info.st_dev as u64,
        info.st_ino as u64,
        info.st_size as i64,
        info.st_mtime as i64,
        info.st_mtime_nsec as i64,
    )
}

/// The sink file before the write. A file that does not exist yet is empty.
struct Existing {
    data: Zeroizing<Vec<u8>>,
    identity: Option<Identity>,
    /// Owner, group and permissions.
    attributes: Option<(u32, u32, u32)>,
}

/// A new file beside the sink file. It goes away unless it takes the sink's name.
struct Staging<'a> {
    folder: BorrowedFd<'a>,
    name: Option<String>,
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        if let Some(name) = &self.name {
            // The write already failed; a file that cannot go away changes nothing in its answer.
            let _ = unlinkat(self.folder, name, AtFlags::empty());
        }
    }
}

fn write_failed(_: impl Into<io::Error>) -> SinkError {
    refusal::WRITE
}

impl Host {
    fn check_acl(&self, fd: BorrowedFd<'_>) -> Result<()> {
        if (self.private_acl)(fd) { Ok(()) } else { Err(refusal::ACL) }
    }

    /// Every folder on the path belongs to root or the sink owner, and no other account can rename entries in
    /// it. A sticky folder of root above the last one, such as /tmp, is allowed; the last one must not be shared.
    fn check_folder(&self, folder: &OwnedFd, owner: u32, last: bool) -> Result<()> {
        let info = fstat(folder).map_err(|_| refusal::FOLDER)?;
        self.check_acl(folder.as_fd())?;
        let sticky = !last && info.st_uid == 0 && mode(&info) & STICKY != 0;
        let shared = mode(&info) & WRITABLE_BY_OTHERS != 0 && !sticky;
        if info.st_uid != 0 && info.st_uid != owner || shared {
            return Err(refusal::FOLDER_OWNER);
        }
        Ok(())
    }

    /// Walk every folder of the path without following a symbolic link. Return the last one and the file name.
    fn open_parent<'a>(&self, path: &'a str, owner: u32) -> Result<(OwnedFd, &'a str)> {
        let (folders, name) = names(path);
        let mut folder = open("/", FOLDER, Mode::empty()).map_err(|_| refusal::FOLDER)?;
        for part in folders {
            self.check_folder(&folder, owner, false)?;
            folder = openat(&folder, part, FOLDER | OFlags::NOFOLLOW, Mode::empty())
                .map_err(|_| refusal::FOLDER)?;
        }
        self.check_folder(&folder, owner, true)?;
        Ok((folder, name))
    }

    /// One writer at a time per folder, across helper processes and the broker, for the whole
    /// read-modify-replace. The wait is short, so that wait, write and restart still end within the time that
    /// the broker waits for a reply.
    fn lock(&self, folder: &OwnedFd) -> Result<()> {
        let deadline = clock::monotonic() + self.lock_timeout;
        loop {
            match flock(folder, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(()),
                Err(Errno::WOULDBLOCK) if clock::monotonic() >= deadline => return Err(refusal::BUSY),
                Err(Errno::WOULDBLOCK) => thread::sleep(Duration::from_millis(50)),
                Err(Errno::INTR) => {}
                Err(error) => return Err(write_failed(error)),
            }
        }
    }

    fn read_existing(&self, folder: &OwnedFd, name: &str, uid: u32) -> Result<Existing> {
        let file = match openat(folder, name, FILE, Mode::empty()) {
            Ok(file) => file,
            Err(Errno::NOENT) => {
                return Ok(Existing { data: Zeroizing::default(), identity: None, attributes: None });
            }
            Err(_) => return Err(refusal::FILE_KIND),
        };
        self.check_acl(file.as_fd())?;
        let info = fstat(&file).map_err(write_failed)?;
        if !is_regular(&info)
            || info.st_nlink != 1
            || info.st_uid != uid
            || info.st_size as u64 > MAX_FILE as u64
        {
            return Err(refusal::FILE_OWNER);
        }
        if mode(&info) & WRITABLE_BY_OTHERS != 0 {
            return Err(refusal::FILE_WRITABLE);
        }
        Ok(Existing {
            data: read_up_to(file, MAX_FILE).map_err(write_failed)?,
            identity: Some(identity(&info)),
            attributes: Some((info.st_uid, info.st_gid, mode(&info) & 0o7777)),
        })
    }

    /// Replace the file by a complete new one with the sink's owner, group and mode, unless somebody changed it.
    fn replace(
        &self,
        folder: &OwnedFd,
        name: &str,
        data: &[u8],
        (uid, gid, permissions): (u32, u32, u32),
        before: Option<Identity>,
    ) -> Result<()> {
        let start: String = name.chars().take(64).collect();
        let staging = format!(".{start}.akdbx-{}.tmp", random::hex(8));
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut cleanup = Staging { folder: folder.as_fd(), name: Some(staging.clone()) };
        let mut file = match openat(folder, &staging, flags, Mode::from_raw_mode(0o600)) {
            Ok(file) => File::from(file),
            Err(error) => {
                // Nothing was made, so a file of this name belongs to somebody else.
                cleanup.name = None;
                return Err(write_failed(error));
            }
        };
        fchown(&file, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(write_failed)?;
        fchmod(&file, Mode::from_raw_mode(permissions as _)).map_err(write_failed)?;
        self.check_acl(file.as_fd())?;
        file.write_all(data).map_err(write_failed)?;
        file.sync_all().map_err(write_failed)?;
        drop(file);
        let current = match statat(folder, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(info) => Some(identity(&info)),
            Err(Errno::NOENT) => None,
            Err(error) => return Err(write_failed(error)),
        };
        if current != before {
            return Err(refusal::FILE_CHANGED);
        }
        renameat(folder, &staging, folder, name).map_err(write_failed)?;
        cleanup.name = None;
        fsync(folder).map_err(write_failed)
    }

    /// Set the sink's key atomically. Return whether the file changed.
    ///
    /// `after` runs while the sink lock is still held, so that a restart sees the value of this delivery and not
    /// of another one at the same time.
    pub fn write_sink(&self, sink: &Sink, value: &str, after: impl FnOnce()) -> Result<bool> {
        check_value(value)?;
        let (Some(uid), Some(gid)) = ((self.user)(&sink.owner), (self.group)(&sink.group)) else {
            return Err(refusal::ACCOUNT_MISSING);
        };
        if self.euid != 0 && uid != self.euid {
            return Err(refusal::DIRECT_OWNER);
        }
        let (folder, name) = self.open_parent(&sink.path, uid)?;
        self.lock(&folder)?;
        let existing = self.read_existing(&folder, name, uid)?;
        let updated = render(&existing.data, &sink.key, value)?;
        if updated.len() > MAX_FILE {
            return Err(refusal::FILE_SIZE);
        }
        // Write as well when only the owner, group or mode differ.
        let wanted = (uid, gid, sink.mode);
        let changed = *updated != *existing.data || existing.attributes != Some(wanted);
        if changed {
            self.replace(&folder, name, &updated, wanted, existing.identity)?;
        }
        after();
        Ok(changed)
    }

    /// The restart command, or `None` without one. This check comes before anything is written.
    pub fn restart_plan(&self, sink: &Sink) -> Result<Option<Vec<String>>> {
        let Some(Restart { argv, user, env }) = &sink.restart else { return Ok(None) };
        if self.euid != 0 {
            if let Some(user) = user
                && (self.user)(user).ok_or(refusal::RESTART_USER)? != self.euid
            {
                return Err(refusal::RESTART_OTHER);
            }
            return Ok(Some(argv.clone()));
        }
        // The helper never runs a restart as root (or another name of UID 0): by default it runs as the sink
        // owner.
        let user = user.as_ref().unwrap_or(&sink.owner);
        if (self.user)(user).ok_or(refusal::RESTART_USER)? == 0 {
            return Err(refusal::RESTART_ROOT);
        }
        // The privileged launcher gets only a fixed PATH; the configured variables apply after runuser changed
        // to the restart account.
        let mut plan: Vec<String> =
            [RUNUSER, "-u", user, "--", "/usr/bin/env", "-i"].map(str::to_owned).into();
        plan.push(format!("PATH={SAFE_PATH}"));
        plan.extend(env.iter().map(|(key, value)| format!("{key}={value}")));
        plan.extend(argv.iter().cloned());
        Ok(Some(plan))
    }

    /// The environment of the restart command itself.
    pub(super) fn restart_environment<'a>(&self, sink: &'a Sink) -> Vec<(&'a str, &'a str)> {
        let mut variables = vec![("PATH", SAFE_PATH)];
        if self.euid != 0
            && let Some(restart) = &sink.restart
        {
            variables.extend(restart.env.iter().map(|(key, value)| (key.as_str(), value.as_str())));
        }
        variables
    }

    /// Run the fixed restart command. Return whether it ended well in time.
    fn restart(&self, sink: &Sink, argv: &[String]) -> bool {
        let Some((program, arguments)) = argv.split_first() else { return false };
        let mut command = Command::new(program);
        command.args(arguments).env_clear().envs(self.restart_environment(sink)).current_dir("/");
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        // SAFETY: between fork and exec the closure makes only system calls, and allocates and locks nothing.
        unsafe {
            command.pre_exec(|| {
                rustix::process::setsid()?;
                close_at_exec();
                Ok(())
            });
        }
        let Ok(mut child) = command.spawn() else { return false };
        let deadline = clock::monotonic() + self.restart_timeout;
        let mut pause = Duration::from_micros(500);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if clock::monotonic() < deadline => thread::sleep(pause),
                _ => break,
            }
            pause = (pause * 2).min(Duration::from_millis(50));
        }
        // Stop the whole process group of the restart before the sink lock is released.
        if let Some(group) = Pid::from_raw(child.id() as i32) {
            let _ = rustix::process::kill_process_group(group, Signal::KILL);
        }
        let _ = child.wait();
        false
    }

    /// Write the value and restart the service. The result says whether the restart worked, or is `None` without
    /// a restart command.
    ///
    /// It never says whether the value was already present: that would let a caller of the helper test a guess.
    pub fn deliver(&self, sink: &Sink, value: &str) -> Result<Option<bool>> {
        let plan = self.restart_plan(sink)?;
        let mut restarted = None;
        self.write_sink(sink, value, || restarted = plan.map(|argv| self.restart(sink, &argv)))?;
        Ok(restarted)
    }
}

/// Keep every descriptor above the standard ones from the new program.
fn close_at_exec() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: the call changes only flags of descriptors.
        let done = unsafe {
            libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_uint)
        };
        if done == 0 {
            return;
        }
    }
    // SAFETY: the call changes only a flag of a descriptor, and fails for a number that is not open.
    (3..4096).for_each(|fd| unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
    });
}

/// Why a request got no receipt.
enum Refusal {
    Sink(SinkError),
    /// The connection or the text of the request failed.
    Other,
}

impl From<SinkError> for Refusal {
    fn from(error: SinkError) -> Self {
        Refusal::Sink(error)
    }
}

impl From<io::Error> for Refusal {
    fn from(_: io::Error) -> Self {
        Refusal::Other
    }
}

fn receive(connection: &mut UnixStream) -> std::result::Result<Object, Refusal> {
    // One allocation for the longest request, so that no smaller copy with the value stays behind.
    let mut data = Zeroizing::new(Vec::with_capacity(MAX_REQUEST + 4096));
    let mut chunk = Zeroizing::new([0; 4096]);
    while !data.contains(&b'\n') {
        let size = match connection.read(&mut *chunk) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if size == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..size]);
        if data.len() > MAX_REQUEST {
            return Err(refusal::REQUEST_SIZE.into());
        }
    }
    let end = data.iter().position(|byte| *byte == b'\n').unwrap_or(data.len());
    let rest = data.get(end + 1..).unwrap_or_default();
    if !rest.iter().all(|byte| byte.is_ascii_whitespace() || *byte == 0x0b) {
        return Err(refusal::REQUEST_REST.into());
    }
    match serde_json::from_slice(&data[..end]) {
        Ok(Value::Object(request)) => Ok(request),
        Ok(_) => Err(refusal::REQUEST.into()),
        Err(_) => Err(Refusal::Other),
    }
}

fn answer_request(
    host: &Host,
    connection: &mut UnixStream,
    config: &Config,
) -> std::result::Result<Option<bool>, Refusal> {
    connection.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    if !config.broker_uids.contains(&runtime::peer_uid(connection)?) {
        return Err(refusal::CALLER.into());
    }
    let mut request = receive(connection)?;
    let value = match request.get_mut("value").map(Value::take) {
        Some(Value::String(value)) => Some(Zeroizing::new(value)),
        _ => None,
    };
    if !json::has_only(&request, &["sink_protocol", "sink", "field", "sink_digest", "value"])
        || request["sink_protocol"].as_u64() != Some(PROTOCOL)
    {
        return Err(refusal::REQUEST.into());
    }
    let sink = request["sink"]
        .as_str()
        .and_then(|name| config.sink(name))
        .filter(|sink| sink.writer == Writer::RootHelper)
        .ok_or(refusal::UNKNOWN)?;
    if request["field"].as_str() != Some(&sink.field) {
        return Err(refusal::FIELD.into());
    }
    if request["sink_digest"].as_str() != Some(&sink_digest(sink)) {
        return Err(refusal::DIGEST.into());
    }
    // A value that is not a text is refused like a text that cannot be written.
    Ok(host.deliver(sink, value.as_ref().map_or("", |value| value.as_str()))?)
}

/// Handle one request on an accepted connection. The reply is only a receipt.
pub fn serve_connection(host: &Host, connection: &mut UnixStream, config: &Config) {
    let reply = match answer_request(host, connection, config) {
        Ok(restarted) => json!({"ok": true, "restarted": restarted}),
        Err(Refusal::Sink(error)) => json::refused(error.0),
        Err(Refusal::Other) => json::refused("sink helper failed; nothing confirmed"),
    };
    send_reply(connection, &reply);
}

/// A caller that went away gets no reply.
fn send_reply(connection: &mut UnixStream, reply: &Value) {
    if connection.set_write_timeout(Some(REQUEST_TIMEOUT)).is_ok() {
        let _ = connection.write_all((json::spaced(reply) + "\n").as_bytes());
    }
}

/// The entry point of a systemd socket unit with `Accept=yes`: the accepted connection is the standard input.
/// Return the exit status.
pub fn main() -> i32 {
    let host = Host::system();
    if host.euid != 0 {
        eprintln!("akdbx secret sink helper must run as root from its socket unit");
        return 2;
    }
    let Ok(connection) = io::stdin().as_fd().try_clone_to_owned() else { return 1 };
    let mut connection = UnixStream::from(connection);
    match load_config(HELPER_CONFIG, &[0]) {
        Ok(config) => {
            serve_connection(&host, &mut connection, &config);
            0
        }
        Err(error) => {
            send_reply(&mut connection, &json::refused(error.0));
            1
        }
    }
}

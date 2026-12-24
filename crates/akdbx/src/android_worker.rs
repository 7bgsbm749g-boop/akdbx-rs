//! The private systemd service process for one managed emulator. It exits when the last lease has been idle.
//!
//! It runs an adb server that listens only on a private unix socket, and one emulator that only this server knows.
#![cfg(target_os = "linux")]

use crate::android_route::{Managed, process};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrAny, SocketFlags, SocketType, bind, socket_with, sockopt};
use rustix::process::{Pid, Signal, getuid, kill_process};
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The hidden command of the program that runs a worker.
pub const COMMAND: &str = "android-worker";

const START_BUDGET: Duration = Duration::from_secs(180);
const STOP_BUDGET: Duration = Duration::from_secs(30);
const END_BUDGET: Duration = Duration::from_secs(1);
const ADB_TIMEOUT: Duration = Duration::from_secs(2);
const SHELL_TIMEOUT: Duration = Duration::from_secs(8);
const SERVER_CHECK: Duration = Duration::from_millis(100);
const BOOT_CHECK: Duration = Duration::from_millis(500);
const HEALTH_CHECK: Duration = Duration::from_secs(2);

/// Why a worker ends early. The journal of its unit shows it.
#[derive(Debug)]
pub enum WorkerError {
    Failed(&'static str),
    Io(io::Error),
    /// The unit stops.
    Stopped,
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorkerError::Failed(message) => f.write_str(message),
            WorkerError::Io(error) => error.fmt(f),
            WorkerError::Stopped => f.write_str("stopped"),
        }
    }
}

impl std::error::Error for WorkerError {}

impl From<io::Error> for WorkerError {
    fn from(error: io::Error) -> Self {
        WorkerError::Io(error)
    }
}

impl From<Errno> for WorkerError {
    fn from(error: Errno) -> Self {
        WorkerError::Io(error.into())
    }
}

type Result<T> = std::result::Result<T, WorkerError>;

/// Becomes readable when the process gets SIGTERM.
struct Stop(UnixStream);

impl Stop {
    /// Wait, or end the worker when the signal arrives first.
    fn wait(&self, time: Duration) -> Result<()> {
        let mut signal = [PollFd::new(&self.0, PollFlags::IN)];
        if ready(&mut signal, time)? { Err(WorkerError::Stopped) } else { Ok(()) }
    }
}

/// Wait until a descriptor has an event. An interruption counts as no event.
fn ready(descriptors: &mut [PollFd<'_>], time: Duration) -> Result<bool> {
    let time = Timespec { tv_sec: time.as_secs() as _, tv_nsec: time.subsec_nanos() as _ };
    match poll(descriptors, Some(&time)) {
        Ok(count) => Ok(count > 0),
        Err(Errno::INTR) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// A child process that ends with this guard: first with SIGTERM, and with SIGKILL when that takes too long.
struct Guarded(Child);

impl Guarded {
    fn start(program: &Path, arguments: &[&str], environment: &[(OsString, OsString)]) -> Result<Self> {
        let mut command = Command::new(program);
        command.args(arguments).env_clear().envs(environment.iter().map(|(name, value)| (name, value)));
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        Ok(Guarded(command.spawn()?))
    }

    fn runs(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }

    fn ends_within(&mut self, time: Duration) -> bool {
        matches!(process::wait_until(&mut self.0, Instant::now() + time), Ok(Some(_)))
    }
}

impl Drop for Guarded {
    fn drop(&mut self) {
        if !self.runs() {
            return;
        }
        let _ = kill_process(Pid::from_child(&self.0), Signal::TERM);
        if !matches!(process::wait_until(&mut self.0, Instant::now() + STOP_BUDGET), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Refuse a port that already has a listener. The listener may reuse an address: a clean shutdown can leave
/// loopback connections that still wait for their end.
fn ensure_free(port: u16) -> io::Result<()> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map(drop)
}

/// The inodes of the sockets that listen on a port, from a table of `/proc/net`.
fn listening_inodes(table: &str, port: u16) -> Vec<String> {
    let inode = |line: &str| {
        let columns: Vec<_> = line.split_whitespace().collect();
        let local = columns.get(1)?.rsplit(':').next()?;
        let listens = *columns.get(3)? == "0A" && u16::from_str_radix(local, 16) == Ok(port);
        listens.then(|| columns.get(9).map(|inode| format!("socket:[{inode}]")))?
    };
    table.lines().skip(1).filter_map(inode).collect()
}

/// Whether the listening socket of a port belongs to the process, checked before anything contacts it.
fn owns_listener(pid: u32, port: u16) -> Result<bool> {
    let mut inodes = Vec::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        match std::fs::read_to_string(table) {
            Ok(table) => inodes.extend(listening_inodes(&table, port)),
            // A kernel without IPv6 has no second table.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))? {
        match std::fs::read_link(entry?.path()) {
            Ok(target)
                if target.to_str().is_some_and(|target| inodes.iter().any(|inode| inode == target)) =>
            {
                return Ok(true);
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    }
    Ok(false)
}

/// Answer each client with one byte, and return when there was no client for the idle time.
fn serve(
    listener: &UnixListener,
    idle: Duration,
    stop: &Stop,
    healthy: &mut dyn FnMut() -> Result<bool>,
) -> Result<()> {
    // Clients only hold the socket. Data, the end or an error releases it.
    let mut clients: Vec<UnixStream> = Vec::new();
    let mut last = Instant::now();
    while healthy()? {
        let left = idle.saturating_sub(last.elapsed());
        let wait = if clients.is_empty() { left.min(HEALTH_CHECK) } else { HEALTH_CHECK };
        let mut events = vec![PollFd::new(&stop.0, PollFlags::IN), PollFd::new(listener, PollFlags::IN)];
        events.extend(clients.iter().map(|client| PollFd::new(client, PollFlags::IN)));
        if !ready(&mut events, wait)? {
            if clients.is_empty() && left.is_zero() {
                return Ok(());
            }
            continue;
        }
        let events: Vec<_> = events.iter().map(|event| !event.revents().is_empty()).collect();
        if events.first() == Some(&true) {
            return Err(WorkerError::Stopped);
        }
        let mut released = events.iter().skip(2);
        clients.retain(|_| released.next() != Some(&true));
        if events.get(1) == Some(&true) {
            let (mut client, _) = listener.accept()?;
            if client.write_all(b"1").is_ok() {
                clients.push(client);
            }
        }
        last = Instant::now();
    }
    Err(WorkerError::Failed("Android emulator or adb exited"))
}

/// Bind a loopback port without listening on it.
fn bind_only(address: SocketAddr) -> rustix::io::Result<OwnedFd> {
    let family = if address.is_ipv4() { AddressFamily::INET } else { AddressFamily::INET6 };
    // No SO_REUSEADDR: with it, another account's socket could bind and listen beside this one.
    let socket = socket_with(family, SocketType::STREAM, SocketFlags::CLOEXEC, None)?;
    bind(&socket, &SocketAddrAny::from(address))?;
    Ok(socket)
}

/// A host without IPv6 loopback, where the emulator's second address cannot connect either.
fn has_no_ipv6(error: Errno) -> bool {
    matches!(error, Errno::AFNOSUPPORT | Errno::ADDRNOTAVAIL)
}

/// Hold the port of the old adb notification on both loopback addresses, without listening.
fn reserve(port: u16) -> Result<Vec<OwnedFd>> {
    let mut held = vec![bind_only((Ipv4Addr::LOCALHOST, port).into())?];
    // The emulator tries [::1] when 127.0.0.1 refuses it.
    match bind_only((Ipv6Addr::LOCALHOST, port).into()) {
        Ok(socket) => held.push(socket),
        Err(error) if has_no_ipv6(error) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(held)
}

/// Connect to the private adb socket, and check that the started server owns it.
fn private_adb(address: &Path, server: &mut Guarded) -> Result<UnixStream> {
    let connection = UnixStream::connect(address)?;
    connection.set_read_timeout(Some(ADB_TIMEOUT))?;
    connection.set_write_timeout(Some(ADB_TIMEOUT))?;
    let peer = sockopt::socket_peercred(&connection)?;
    if peer.pid != Pid::from_child(&server.0) || peer.uid != getuid() || !server.runs() {
        return Err(WorkerError::Failed("private adb server changed"));
    }
    Ok(connection)
}

/// How often the emulator is attached to the adb server again.
#[derive(Clone, Copy)]
struct Repeat {
    booting: Duration,
    serving: Duration,
}

const REPEAT: Repeat = Repeat { booting: Duration::from_secs(3), serving: Duration::from_secs(10) };

/// A running adb server and emulator. The emulator stops first.
struct Device<'a> {
    guest: Guarded,
    server: Guarded,
    adb: &'a str,
    address: PathBuf,
    endpoint: String,
    serial: &'a str,
    /// The emulator's adb port.
    port: u16,
    environment: Vec<(OsString, OsString)>,
}

impl Device<'_> {
    fn runs(&mut self) -> bool {
        self.guest.runs() && self.server.runs()
    }

    fn guest_listens(&mut self) -> Result<bool> {
        if !self.guest.runs() {
            return Ok(false);
        }
        match owns_listener(self.guest.0.id(), self.port) {
            // The kernel hides the descriptors of a process that ends, a moment before the process counts as ended.
            Err(_) if self.guest.ends_within(END_BUDGET) => Ok(false),
            result => result,
        }
    }

    fn shell(&mut self, arguments: &[&str]) -> Result<process::Finished> {
        if !self.guest_listens()? {
            return Err(WorkerError::Failed("private Android transport changed"));
        }
        private_adb(&self.address, &mut self.server)?;
        let mut command = Command::new(self.adb);
        command.args(["-L", &self.endpoint, "-s", self.serial, "shell"]).args(arguments);
        command.env_clear().envs(self.environment.iter().map(|(name, value)| (name, value)));
        Ok(process::run(&mut command, SHELL_TIMEOUT)?)
    }

    /// Attach the emulator to the server. Discovery is off, so nothing else does; adb ignores the request while the
    /// emulator's transport exists.
    fn register(&mut self) -> Result<()> {
        let mut connection = private_adb(&self.address, &mut self.server)?;
        let message = format!("host:emulator:{}", self.port);
        connection.write_all(format!("{:04x}{message}", message.len()).as_bytes())?;
        // adb closes without a reply once it accepts the notification.
        connection.read(&mut [0]).map(drop)?;
        Ok(())
    }

    fn wait_for_boot(&mut self, until: Instant, again: Duration, stop: &Stop) -> Result<()> {
        let mut next = Instant::now();
        while self.runs() && Instant::now() < until {
            if self.guest_listens()? {
                if Instant::now() >= next {
                    self.register()?;
                    next = Instant::now() + again;
                }
                match self.shell(&["getprop", "sys.boot_completed"]) {
                    Ok(boot) if boot.success => {
                        if boot.stdout.trim_ascii() == b"1" {
                            return Ok(());
                        }
                        // The transport is online, so it needs no registration while the guest finishes booting.
                        next = Instant::now() + again;
                    }
                    Err(WorkerError::Io(error)) if is_timeout(&error) => {}
                    Err(error) => return Err(error),
                    Ok(_) => {}
                }
            }
            stop.wait(BOOT_CHECK)?;
        }
        Err(WorkerError::Failed("emulator failed to boot; check KVM, image, AVD and ports"))
    }

    /// Accessibility services must not read password text on this device.
    fn keep_passwords_silent(&mut self) -> Result<()> {
        const UNVERIFIED: WorkerError =
            WorkerError::Failed("could not verify Android password privacy setting");
        let set = self.shell(&["settings", "put", "secure", "speak_password", "0"])?;
        let read = self.shell(&["settings", "get", "secure", "speak_password"])?;
        if set.success && read.stdout.trim_ascii() == b"0" { Ok(()) } else { Err(UNVERIFIED) }
    }

    /// Whether both processes run. A restart of the guest or of its adbd drops the transport, so attach it again.
    fn is_healthy(&mut self, next: &mut Instant, again: Duration) -> Result<bool> {
        if !self.runs() {
            return Ok(false);
        }
        if Instant::now() >= *next {
            if self.guest_listens()? {
                match self.register() {
                    // A slow reply is tried again at the next interval.
                    Err(WorkerError::Io(error)) if is_timeout(&error) => {}
                    result => result?,
                }
            }
            *next = Instant::now() + again;
        }
        Ok(true)
    }
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

/// The arguments of the worker: its folder, the adb program, the reserved port, the serial and the settings.
struct Job<'a> {
    folder: &'a Path,
    adb: &'a str,
    port: u16,
    serial: &'a str,
    managed: &'a Managed,
    idle: Duration,
    repeat: Repeat,
}

fn start_server(job: &Job<'_>, environment: &[(OsString, OsString)], endpoint: &str) -> Result<Guarded> {
    Guarded::start(job.adb.as_ref(), &["-L", endpoint, "nodaemon", "server"], environment)
}

fn wait_for_server(address: &Path, server: &mut Guarded, until: Instant, stop: &Stop) -> Result<()> {
    loop {
        match private_adb(address, server) {
            Err(WorkerError::Io(error))
                if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {}
            result => return result.map(drop),
        }
        if !server.runs() || Instant::now() >= until {
            return Err(WorkerError::Failed("private adb server did not start"));
        }
        stop.wait(SERVER_CHECK)?;
    }
}

fn environment(managed: &Managed, endpoint: &str) -> Vec<(OsString, OsString)> {
    let mut environment = process::environment();
    let settings = [
        ("ANDROID_SDK_ROOT", managed.sdk.as_str()),
        ("ANDROID_AVD_HOME", &managed.avd_home),
        ("ADB_SERVER_SOCKET", endpoint),
        ("ADB_EMU", "0"),
        ("ADB_USB", "0"),
        ("ADB_MDNS", "0"),
        ("ADB_LOCAL_TRANSPORT_MAX_PORT", "0"),
    ];
    environment.extend(settings.map(|(name, value)| (name.into(), value.into())));
    environment
}

fn run(job: &Job<'_>, stop: &Stop) -> Result<()> {
    const INVALID: WorkerError = WorkerError::Failed("invalid managed emulator serial");
    let console: u16 =
        job.serial.strip_prefix("emulator-").and_then(|port| port.parse().ok()).ok_or(INVALID)?;
    let port = console.checked_add(1).ok_or(INVALID)?;
    ensure_free(console)?;
    ensure_free(port)?;
    let address = job.folder.join("adb");
    let endpoint = format!("localfilesystem:{}", address.display());
    let environment = environment(job.managed, &endpoint);
    // The emulator also announces itself to an old TCP port. The port stays reserved without a listener, so the
    // emulator cannot register with another server.
    let _reserved = reserve(job.port)?;
    let mut server = start_server(job, &environment, &endpoint)?;
    let until = Instant::now() + START_BUDGET;
    wait_for_server(&address, &mut server, until, stop)?;
    let mut guest_environment = environment.clone();
    guest_environment.push(("ANDROID_ADB_SERVER_PORT".into(), job.port.to_string().into()));
    let console = console.to_string();
    let arguments = [
        "-avd",
        &job.managed.avd,
        "-port",
        &console,
        "-no-window",
        "-no-audio",
        "-no-boot-anim",
        "-no-snapshot",
        "-gpu",
        "swiftshader",
        "-accel",
        "on",
        "-cores",
        "2",
        "-memory",
        "2048",
        "-feature",
        "-Vulkan",
        "-no-metrics",
    ];
    let emulator = Path::new(&job.managed.sdk).join("emulator").join("emulator");
    let guest = Guarded::start(&emulator, &arguments, &guest_environment)?;
    let mut device =
        Device { guest, server, adb: job.adb, address, endpoint, serial: job.serial, port, environment };
    device.wait_for_boot(until, job.repeat.booting, stop)?;
    device.keep_passwords_silent()?;
    let mut next = Instant::now() + job.repeat.booting;
    let socket = job.folder.join("ready");
    let listener = UnixListener::bind(&socket)?;
    let served = serve(&listener, job.idle, stop, &mut || device.is_healthy(&mut next, job.repeat.serving));
    // No new client may connect while the emulator stops.
    match std::fs::remove_file(&socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => served.and(Err(error.into())),
        _ => served,
    }
}

/// Run a worker with the arguments that follow the command, and return the exit code of the process.
pub fn main(arguments: &[String]) -> i32 {
    match start(arguments) {
        Ok(()) | Err(WorkerError::Stopped) => 0,
        Err(error) => {
            eprintln!("Android worker ended: {error}");
            1
        }
    }
}

fn start(arguments: &[String]) -> Result<()> {
    const USAGE: WorkerError = WorkerError::Failed("invalid worker arguments");
    let (receiver, sender) = UnixStream::pair()?;
    signal_hook::low_level::pipe::register(signal_hook::consts::SIGTERM, sender)?;
    let [folder, adb, port, serial, settings] = arguments else { return Err(USAGE) };
    let settings = serde_json::from_str(settings).ok().and_then(|settings| Managed::parse(&settings));
    let (Ok(port), Some(managed)) = (port.parse(), settings) else { return Err(USAGE) };
    let idle = Duration::from_secs(managed.idle_seconds.into());
    let job = Job { folder: folder.as_ref(), adb, port, serial, managed: &managed, idle, repeat: REPEAT };
    run(&job, &Stop(receiver))
}

#[cfg(test)]
mod tests;

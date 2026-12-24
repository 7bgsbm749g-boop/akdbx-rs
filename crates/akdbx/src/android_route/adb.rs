//! adb for one configured device: its host and shell protocols, and the helper on the device.

use super::devtools::is_devtools_socket;
use super::process::{self, Finished};
use super::{AndroidError, Device, Result, equals, refuse};
use crate::json::{self, Object, Value};
#[cfg(unix)]
use crate::protocol::time_limit;
use crate::random;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const HELPER: &[u8] = include_bytes!("../../assets/android_assets/akdbx-android-helper.dex");
/// SHA-256 of the bundled helper. The device checks it before each run.
pub const HELPER_SHA256: &str = "42cd1479702b207bbf954c64d25d361bae714bd4a528b66cbb3e9def776daec6";
const HELPER_CLASS: &str = "org.akdbx.android.Helper";
const HELPER_PROTOCOL: u64 = 1;
const RESULT_PREFIX: &str = "AKDBX-ANDROID-RESULT ";
const NEED_PREFIX: &str = "AKDBX-ANDROID-NEED ";
const DEVICE_DIR: &str = "/data/local/tmp/akdbx";
/// The exit code of the device command when the helper is not there.
const HELPER_MISSING: u8 = 86;
const MAX_HELPER_OUTPUT: usize = 512 * 1024;
/// The longest part of a line that is kept while the rest of it arrives.
const MAX_PENDING: usize = 4096;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const PUSH_TIMEOUT: Duration = Duration::from_secs(60);

/// The packets of adb's shell protocol.
const SHELL_STDIN: u8 = 0;
const SHELL_STDOUT: u8 = 1;
const SHELL_EXIT: u8 = 3;
const SHELL_CLOSE_STDIN: u8 = 4;

/// Whether the kernel proves that this user owns the server side of a loopback connection.
pub type PeerCheck = Arc<dyn Fn(&TcpStream) -> bool + Send + Sync>;

/// Answers a line in which the helper asks for something: the bytes to write, or `None` to end the input.
pub type Answer<'a> = &'a mut dyn FnMut(&str) -> Result<Option<Zeroizing<Vec<u8>>>>;

/// One request to the helper. It can hold a value to fill, so its texts are overwritten at the end.
pub struct Request(Value);

impl Request {
    pub fn new(request: Value) -> Self {
        Request(request)
    }

    fn line(&self) -> Zeroizing<Vec<u8>> {
        let text = Zeroizing::new(json::compact(&self.0));
        let mut line = Zeroizing::new(Vec::with_capacity(text.len() + 1));
        line.extend_from_slice(text.as_bytes());
        line.push(b'\n');
        line
    }

    #[cfg(test)]
    pub fn value(&self) -> &Value {
        &self.0
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        fn wipe(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Array(items) => items.iter_mut().for_each(wipe),
                Value::Object(items) => items.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}

/// A connection to the adb server whose owner was checked.
pub enum AdbStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl AdbStream {
    /// Give each later read and write this much time.
    pub fn set_timeout(&self, timeout: Duration) -> io::Result<()> {
        let timeout = Some(timeout.max(Duration::from_micros(1)));
        match self {
            AdbStream::Tcp(stream) => {
                stream.set_read_timeout(timeout)?;
                stream.set_write_timeout(timeout)
            }
            #[cfg(unix)]
            AdbStream::Unix(stream) => {
                time_limit(stream.set_read_timeout(timeout))?;
                time_limit(stream.set_write_timeout(timeout))
            }
        }
    }

    /// Ask the server for a service. The connection then belongs to that service.
    fn request(&mut self, service: &str) -> Result<()> {
        self.write_all(format!("{:04x}{service}", service.len()).as_bytes())?;
        let mut status = [0; 4];
        self.fill(&mut status)?;
        if &status != b"OKAY" {
            return refuse("adb refused the request; is the device connected?");
        }
        Ok(())
    }

    fn fill(&mut self, buffer: &mut [u8]) -> Result<()> {
        self.read_exact(buffer).map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => "adb connection closed".into(),
            _ => AndroidError::Failed,
        })
    }

    fn send_packet(&mut self, kind: u8, data: &[u8]) -> Result<()> {
        let size = u32::try_from(data.len()).map_err(|_| AndroidError::Failed)?;
        let mut packet = Zeroizing::new(Vec::with_capacity(data.len() + 5));
        packet.push(kind);
        packet.extend_from_slice(&size.to_le_bytes());
        packet.extend_from_slice(data);
        Ok(self.write_all(&packet)?)
    }

    fn read_packet(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut header = [0; 5];
        self.fill(&mut header)?;
        let [kind, size @ ..] = header;
        let size = u32::from_le_bytes(size) as usize;
        if size > MAX_HELPER_OUTPUT {
            return refuse("adb packet too large");
        }
        let mut data = vec![0; size];
        self.fill(&mut data)?;
        Ok((kind, data))
    }
}

impl Read for AdbStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            AdbStream::Tcp(stream) => stream.read(buffer),
            #[cfg(unix)]
            AdbStream::Unix(stream) => stream.read(buffer),
        }
    }
}

impl Write for AdbStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            AdbStream::Tcp(stream) => stream.write(data),
            #[cfg(unix)]
            AdbStream::Unix(stream) => stream.write(data),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Runs adb for one configured device. No value to fill is ever an argument.
pub struct Adb {
    device: Device,
    verify_peer: PeerCheck,
    /// The private socket of a managed device's adb server.
    #[cfg(unix)]
    socket: PathBuf,
}

impl fmt::Debug for Adb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Adb").field("device", &self.device).finish_non_exhaustive()
    }
}

impl Adb {
    pub fn new(device: Device, verify_peer: PeerCheck) -> Self {
        #[cfg(unix)]
        let socket = crate::android_lifecycle::runtime(&device).1.join("adb");
        Adb {
            device,
            verify_peer,
            #[cfg(unix)]
            socket,
        }
    }

    /// Use the adb socket of another folder.
    #[cfg(all(test, unix))]
    pub(super) fn with_socket(self, socket: PathBuf) -> Self {
        Adb { socket, ..self }
    }

    pub fn device(&self) -> &Device {
        &self.device
    }

    /// The environment for the adb program. Nothing from the caller's environment may redirect adb elsewhere.
    pub fn environment(&self) -> Vec<(OsString, OsString)> {
        let mut environment = process::environment();
        #[cfg(unix)]
        if self.device.managed.is_some() {
            let mut address = OsString::from("localfilesystem:");
            address.push(&self.socket);
            environment.push(("ADB_SERVER_SOCKET".into(), address));
            return environment;
        }
        environment.push(("ANDROID_ADB_SERVER_PORT".into(), self.device.port.to_string().into()));
        environment
    }

    /// True when this user's process listens on the configured adb port.
    ///
    /// Another account could listen on the port while the operator's adb server is down; the connection's peer
    /// check refuses that listener.
    pub fn server_running(&self) -> Result<bool> {
        match self.connect(Duration::from_secs(1)) {
            Ok(_) => Ok(true),
            Err(AndroidError::Failed) => Ok(false),
            Err(refused) => Err(refused),
        }
    }

    pub(crate) fn run(&self, arguments: &[&str]) -> Result<Finished> {
        self.run_within(arguments, COMMAND_TIMEOUT)
    }

    fn run_within(&self, arguments: &[&str], timeout: Duration) -> Result<Finished> {
        if !is_executable(Path::new(&self.device.adb)) {
            return refuse("configured adb executable not found");
        }
        if !self.server_running()? {
            // The adb program would start a server that the operator did not set up.
            return refuse("adb server not running on the configured port");
        }
        let mut command = Command::new(&self.device.adb);
        command.args(["-s", &self.device.serial]).args(arguments).env_clear().envs(self.environment());
        Ok(process::run(&mut command, timeout)?)
    }

    fn install_helper(&self) -> Result<()> {
        if crate::versions::hex(&Sha256::digest(HELPER)) != HELPER_SHA256 {
            return refuse("bundled Android helper does not match this akdbx version");
        }
        let local = LocalCopy::new(HELPER)?;
        let source = local.0.to_str().ok_or(AndroidError::Failed)?;
        let temporary = format!("{DEVICE_DIR}/.helper-{}.dex", random::hex(8));
        let path = helper_path();
        let shell = |command: String| Ok::<_, AndroidError>(self.run(&["shell", &command])?.success);
        let moved = shell(format!("mkdir -p {DEVICE_DIR} && chmod 700 {DEVICE_DIR}"))?
            && self.run_within(&["push", source, &temporary], PUSH_TIMEOUT)?.success
            && shell(format!("chmod 444 {temporary} && mv -f {temporary} {path}"))?;
        if !moved {
            shell(format!("rm -f {temporary}"))?;
            return refuse("could not copy the akdbx helper to the device");
        }
        Ok(())
    }

    /// Connect to the adb server and check, on this very socket, that this user owns the server.
    ///
    /// The kernel names the owner of the other end before any byte goes to the server.
    pub(super) fn connect(&self, timeout: Duration) -> Result<AdbStream> {
        let timeout = timeout.min(CONNECT_TIMEOUT);
        #[cfg(unix)]
        if self.device.managed.is_some() {
            let connection = UnixStream::connect(&self.socket)?;
            if crate::runtime::peer_uid(&connection)? != crate::runtime::own_uid() {
                return refuse("the managed adb server belongs to another account");
            }
            let connection = AdbStream::Unix(connection);
            connection.set_timeout(timeout)?;
            return Ok(connection);
        }
        let connection = AdbStream::Tcp(self.connect_loopback(self.device.port, timeout)?);
        connection.set_timeout(timeout)?;
        Ok(connection)
    }

    pub(super) fn connect_loopback(&self, port: u16, timeout: Duration) -> Result<TcpStream> {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let connection = TcpStream::connect_timeout(&address, timeout)?;
        let _ = connection.set_nodelay(true);
        if !(self.verify_peer)(&connection) {
            return refuse("the adb server port belongs to another account");
        }
        Ok(connection)
    }

    /// Open a socket of the device through the server.
    pub(super) fn open_device_socket(&self, name: &str, timeout: Duration) -> Result<AdbStream> {
        let mut connection = self.connect(timeout)?;
        connection.request(&format!("host:transport:{}", self.device.serial))?;
        connection.request(&format!("localabstract:{name}"))?;
        Ok(connection)
    }

    /// Run a device command over adb's shell protocol, and return its exit code and output.
    ///
    /// The input goes through the same connection that passed the owner check, so another account cannot take over
    /// between check and use.
    fn shell(
        &self,
        command: &str,
        input: &[u8],
        timeout: Duration,
        mut answer: Option<Answer<'_>>,
    ) -> Result<(u8, Vec<u8>)> {
        let until = Instant::now() + timeout;
        let mut connection = self.connect(timeout)?;
        connection.request(&format!("host:transport:{}", self.device.serial))?;
        connection.request(&format!("shell,v2,raw:{command}"))?;
        if !input.is_empty() {
            connection.send_packet(SHELL_STDIN, input)?;
        }
        if answer.is_none() {
            connection.send_packet(SHELL_CLOSE_STDIN, b"")?;
        }
        let (mut output, mut pending) = (Vec::new(), Vec::new());
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return refuse(AndroidError::Failed);
            }
            connection.set_timeout(left)?;
            let (kind, data) = connection.read_packet()?;
            if kind == SHELL_EXIT {
                output.drain(..output.len().saturating_sub(MAX_HELPER_OUTPUT));
                return Ok((data.first().copied().unwrap_or(255), output));
            }
            if kind != SHELL_STDOUT {
                continue;
            }
            output.extend_from_slice(&data);
            if output.len() > 4 * MAX_HELPER_OUTPUT {
                output.drain(..output.len() - MAX_HELPER_OUTPUT);
            }
            let Some(answer) = answer.as_mut() else { continue };
            pending.extend_from_slice(&data);
            while let Some(end) = pending.iter().position(|c| *c == b'\n') {
                let line: Vec<u8> = pending.drain(..=end).collect();
                let Some(need) = line[..end].strip_prefix(NEED_PREFIX.as_bytes()) else { continue };
                match answer(&String::from_utf8_lossy(need))? {
                    Some(reply) => connection.send_packet(SHELL_STDIN, &reply)?,
                    None => connection.send_packet(SHELL_CLOSE_STDIN, b"")?,
                }
            }
            pending.drain(..pending.len().saturating_sub(MAX_PENDING));
        }
    }

    /// Run one helper request. An answer holds no value from the request.
    pub fn helper(
        &self,
        request: &Request,
        install: bool,
        timeout: Duration,
        mut answer: Option<Answer<'_>>,
    ) -> Result<Object> {
        let line = request.line();
        if !Path::new(&self.device.adb).is_file() {
            return refuse("configured adb executable not found");
        }
        let command = helper_command();
        let mut run = || {
            let answer = answer.as_mut().map(|answer| &mut **answer as Answer<'_>);
            self.shell(&command, &line, timeout, answer)
        };
        let (mut code, mut output) = run()?;
        if code == HELPER_MISSING && install {
            // The device command ended before the helper started, so nothing was filled.
            self.install_helper()?;
            (code, output) = run()?;
        }
        if code == HELPER_MISSING {
            return refuse("akdbx helper missing on the device");
        }
        read_result(&String::from_utf8_lossy(&output))
    }

    /// Forward a DevTools socket of the device to a new loopback port; only adbd may reach it.
    pub(super) fn forward_devtools(&self, name: &str) -> Result<u16> {
        if !is_devtools_socket(name) {
            return refuse("invalid DevTools socket name");
        }
        let forwarded = self.run(&["forward", "tcp:0", &format!("localabstract:{name}")])?;
        let text = String::from_utf8_lossy(&forwarded.stdout);
        let digits = Some(text.trim()).filter(|text| text.bytes().all(|c| c.is_ascii_digit()));
        let port = digits.filter(|_| forwarded.success).and_then(|text| text.parse().ok());
        port.filter(|port| *port != 0)
            .ok_or_else(|| "Chrome's DevTools socket is unavailable; is Chrome running?".into())
    }

    pub(super) fn remove_forward(&self, port: u16) {
        // The forward ends with the device's connection at the latest.
        let _ = self.run(&["forward", "--remove", &format!("tcp:{port}")]);
    }
}

fn helper_path() -> String {
    format!("{DEVICE_DIR}/helper-{}.dex", &HELPER_SHA256[..16])
}

/// The device command that checks the helper file and starts it.
fn helper_command() -> String {
    let path = helper_path();
    format!(
        "p={path}; [ \"$(sha256sum \"$p\" 2>/dev/null)\" = \"{HELPER_SHA256}  {path}\" ] || exit {HELPER_MISSING}; \
         CLASSPATH=\"$p\" exec app_process /system/bin {HELPER_CLASS}"
    )
}

/// The one result line of a helper run.
fn read_result(output: &str) -> Result<Object> {
    const NONE: &str = "Android helper gave no answer";
    const LINE_ENDS: [char; 10] =
        ['\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}', '\u{2029}'];
    let mut results = output.split(LINE_ENDS).filter_map(|line| line.strip_prefix(RESULT_PREFIX));
    let (Some(text), None) = (results.next(), results.next()) else { return refuse(NONE) };
    match serde_json::from_str(text) {
        Ok(Value::Object(result)) if equals(result.get("protocol"), HELPER_PROTOCOL) => Ok(result),
        Ok(_) => refuse("Android helper protocol mismatch"),
        Err(_) => refuse(NONE),
    }
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    path.is_file() && rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// A private temporary file for a program that reads only files.
struct LocalCopy(PathBuf);

impl LocalCopy {
    fn new(data: &[u8]) -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!("akdbx-{}.dex", random::hex(16)));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&path)?;
        let copy = LocalCopy(path);
        file.write_all(data)?;
        Ok(copy)
    }
}

impl Drop for LocalCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

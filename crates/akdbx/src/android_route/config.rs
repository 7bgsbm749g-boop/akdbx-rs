//! The operator's private file of devices.

use super::{AndroidError, MANAGED_LINUX_ONLY, Result, equals, is_integer, refuse};
use crate::json::{self, Object, Value, json};
use indexmap::IndexMap;
use std::io;
use std::path::{Path, PathBuf};

pub const CONFIG_ENV: &str = "AKDBX_ANDROID_DEVICES";
const MAX_CONFIG: usize = 64 * 1024;
pub const MAX_DEVICES: usize = 16;
const INVALID_ENTRY: &str = "invalid Android device entry";

/// An emulator that this computer starts and stops itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Managed {
    pub avd: String,
    pub sdk: String,
    pub avd_home: String,
    pub idle_seconds: u32,
}

impl Managed {
    pub fn to_json(&self) -> Value {
        json!({"avd": self.avd, "sdk": self.sdk, "avd_home": self.avd_home, "idle_seconds": self.idle_seconds})
    }

    /// Read the settings; `None` when a field is missing, unknown or invalid.
    pub fn parse(value: &Value) -> Option<Managed> {
        let value = value.as_object()?;
        let text = |key| value.get(key).and_then(Value::as_str);
        let folder = |key| text(key).filter(|path| is_absolute(path)).map(str::to_owned);
        let idle = value.get("idle_seconds").filter(|idle| is_integer(idle)).and_then(Value::as_u64)?;
        if !json::has_only(value, &["avd", "sdk", "avd_home", "idle_seconds"])
            || !(120..=3600).contains(&idle)
        {
            return None;
        }
        Some(Managed {
            avd: text("avd").filter(|name| is_avd_name(name))?.to_owned(),
            sdk: folder("sdk")?,
            avd_home: folder("avd_home")?,
            idle_seconds: idle as u32,
        })
    }
}

/// One configured device: the adb program, the port of its server and the device's serial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    pub adb: String,
    pub port: u16,
    pub serial: String,
    pub managed: Option<Managed>,
}

impl Device {
    /// The console port of a managed emulator; its adb port is the next one.
    fn console(&self) -> Option<u16> {
        self.managed.as_ref()?;
        self.serial.strip_prefix("emulator-")?.parse().ok()
    }

    fn reserved_ports(&self) -> Vec<u16> {
        let mut ports = vec![self.port];
        ports.extend(self.console().into_iter().flat_map(|console| [console, console.saturating_add(1)]));
        ports
    }

    /// Whether a managed emulator would share a port, a serial or an AVD with the other device.
    pub fn conflicts_with(&self, other: &Device) -> bool {
        if self.managed.is_none() && other.managed.is_none() {
            return false;
        }
        let ports = other.reserved_ports();
        let same_avd = match (&self.managed, &other.managed) {
            (Some(own), Some(other)) => (&own.avd_home, &own.avd) == (&other.avd_home, &other.avd),
            _ => false,
        };
        self.reserved_ports().iter().any(|port| ports.contains(port))
            || self.serial == other.serial
            || same_avd
    }
}

fn is_name(text: &str, longest: usize, first: fn(u8) -> bool, rest: fn(u8) -> bool) -> bool {
    let bytes = text.as_bytes();
    bytes.len() <= longest && bytes.first().is_some_and(|c| first(*c)) && bytes.iter().all(|c| rest(*c))
}

pub fn is_device_name(text: &str) -> bool {
    let plain = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    is_name(text, 32, plain, |c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
}

pub fn is_avd_name(text: &str) -> bool {
    let plain = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    is_name(text, 250, plain, |c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

pub fn is_serial(text: &str) -> bool {
    let plain = |c: u8| c.is_ascii_alphanumeric() || b"._:-".contains(&c);
    is_name(text, 64, plain, plain)
}

#[cfg(not(windows))]
fn is_absolute(path: &str) -> bool {
    path.starts_with('/')
}

#[cfg(windows)]
fn is_absolute(path: &str) -> bool {
    Path::new(path).is_absolute()
}

/// An absolute path without `.`, `..` or a repeated separator.
#[cfg(not(windows))]
fn is_plain_path(path: &str) -> bool {
    // Exactly two slashes at the start may name another root, so they are plain; more are not.
    let Some(rest) = path.strip_prefix("//").or_else(|| path.strip_prefix('/')) else { return false };
    rest.is_empty() || rest.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

#[cfg(windows)]
fn is_plain_path(path: &str) -> bool {
    is_absolute(path) && Path::new(path).components().collect::<PathBuf>().as_os_str() == path
}

pub fn default_config_path() -> PathBuf {
    let folder = |name| std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    let home = std::env::home_dir().unwrap_or_default();
    let base = if cfg!(windows) {
        folder("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData").join("Local"))
    } else {
        folder("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"))
    };
    base.join("akdbx").join("android-devices.json")
}

/// The file's bytes through a checked handle; `None` when there is no file.
#[cfg(unix)]
pub(crate) fn read_private_file(path: &Path) -> Result<Option<Vec<u8>>> {
    use crate::runtime::own_uid;
    use rustix::fs::{FileType, Mode, OFlags, fstat, open, openat};
    use rustix::io::Errno;
    use std::io::Read;

    let found = |result: std::result::Result<_, Errno>| match result {
        Err(Errno::NOENT) => Ok(None),
        result => result.map(Some).map_err(io::Error::from),
    };
    let (Some(name), Some(parent)) = (path.file_name(), path.parent()) else {
        return refuse(AndroidError::Failed);
    };
    let parent = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
    // Check the folder, and open the file through the same descriptor.
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let Some(folder) = found(open(parent, flags, Mode::empty()))? else { return Ok(None) };
    let info = fstat(&folder).map_err(io::Error::from)?;
    if ![0, own_uid()].contains(&info.st_uid) || info.st_mode & 0o022 != 0 {
        return refuse("Android device configuration folder is writable by other accounts");
    }
    #[cfg(target_os = "macos")]
    crate::macos::require_private_acl(std::os::fd::AsFd::as_fd(&folder))
        .map_err(|_| "Android device configuration folder grants access to other accounts (macOS ACL)")?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let Some(file) = found(openat(&folder, name, flags, Mode::empty()))? else { return Ok(None) };
    let info = fstat(&file).map_err(io::Error::from)?;
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
        || info.st_uid != own_uid()
        || info.st_mode & 0o022 != 0
    {
        return refuse(
            "Android device configuration must be a regular file owned by the broker user and not writable by others",
        );
    }
    #[cfg(target_os = "macos")]
    {
        if info.st_nlink != 1 {
            return refuse("Android device configuration must not have other hard links");
        }
        crate::macos::require_private_acl(std::os::fd::AsFd::as_fd(&file))
            .map_err(|_| "Android device configuration grants access to other accounts (macOS ACL)")?;
    }
    let mut data = Vec::new();
    std::fs::File::from(file).take(MAX_CONFIG as u64 + 1).read_to_end(&mut data)?;
    Ok(Some(data))
}

/// The owner and access list of the file cannot be checked here, so no file passes.
#[cfg(windows)]
pub(crate) fn read_private_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => refuse("Android device configuration is unsafe or unavailable"),
    }
}

/// Read `{"version": 1, "devices": {NAME: {"adb", "adb_server_port", "serial"}}}`. No file means no devices.
pub fn load_devices(path: Option<&Path>) -> Result<IndexMap<String, Device>> {
    let Some(path) = path else { return Ok(IndexMap::new()) };
    let data = read_private_file(path).map_err(|error| match error {
        AndroidError::Failed => "Android device configuration unavailable".into(),
        refused => refused,
    })?;
    let Some(data) = data else { return Ok(IndexMap::new()) };
    if data.len() > MAX_CONFIG {
        return refuse("Android device configuration is too large");
    }
    let raw: Value =
        serde_json::from_slice(&data).map_err(|_| "Android device configuration is not valid JSON")?;
    let entries = raw
        .as_object()
        .filter(|raw| json::has_only(raw, &["version", "devices"]) && equals(raw.get("version"), 1))
        .and_then(|raw| raw["devices"].as_object())
        .filter(|devices| devices.len() <= MAX_DEVICES)
        .ok_or("unsupported Android device configuration")?;
    let mut devices = IndexMap::new();
    for (name, value) in entries {
        let device = parse_device(name, value.as_object().ok_or(INVALID_ENTRY)?)?;
        if devices.values().any(|other| device.conflicts_with(other)) {
            return refuse("another device uses this managed transport or AVD");
        }
        devices.insert(name.clone(), device);
    }
    Ok(devices)
}

fn parse_device(name: &str, value: &Object) -> Result<Device> {
    const KEYS: [&str; 4] = ["adb", "adb_server_port", "serial", "managed"];
    if !is_device_name(name) || !json::has_only(value, &KEYS[..3]) && !json::has_only(value, &KEYS) {
        return refuse(INVALID_ENTRY);
    }
    let adb = value["adb"].as_str().filter(|adb| is_plain_path(adb)).ok_or(INVALID_ENTRY)?;
    let port = value["adb_server_port"].as_u64().and_then(|port| u16::try_from(port).ok());
    let port = port.filter(|port| *port >= 1024).ok_or(INVALID_ENTRY)?;
    let serial = value["serial"].as_str().filter(|serial| is_serial(serial)).ok_or(INVALID_ENTRY)?;
    let managed = match value.get("managed") {
        None => None,
        Some(settings) => Some(parse_managed(settings, port, serial)?),
    };
    Ok(Device { name: name.to_owned(), adb: adb.to_owned(), port, serial: serial.to_owned(), managed })
}

fn parse_managed(settings: &Value, port: u16, serial: &str) -> Result<Managed> {
    let console = serial
        .strip_prefix("emulator-")
        .filter(|console| console.len() == 4 && console.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|console| console.parse::<u16>().ok());
    let (Some(managed), Some(console)) = (Managed::parse(settings), console) else {
        return refuse("invalid managed Android device settings");
    };
    if console % 2 != 0 || !(5554..=5682).contains(&console) || port == console || port == console + 1 {
        return refuse("invalid managed emulator ports");
    }
    Ok(managed)
}

/// The answer for a managed device on a host that cannot run one.
pub(super) fn managed_unsupported<T>() -> Result<T> {
    refuse(MANAGED_LINUX_ONLY)
}

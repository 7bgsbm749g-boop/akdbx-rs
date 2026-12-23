//! The host on Linux and macOS: its registration files and the request to the broker's socket.

use super::{
    Browser, Config, HOST_NAME, ImportError, MAX_NATIVE_MESSAGE, Result, Trusted, check_private_url,
    host_identity, host_manifest, invalid, is_same_origin, receipt, refuse,
};
use crate::firefox_signing::https::read_response;
use crate::json::{self, Value, json};
use crate::runtime::{
    RuntimeError, RuntimeFolder, absolute, anchored_socket_path, open_runtime_folder, own_uid, peer_uid,
    trusted_user_directory,
};
use crate::secrets_capture::connect;
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, Stat, flock, fstat, openat, statat, unlinkat,
};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// Connect, send, and each slow step of the answer.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the broker may work before it answers; it can wait for the vault.
const WORK_TIMEOUT: Duration = Duration::from_secs(120);
const LAUNCHER: &str = "browser-import-host.sh";
const HOST_PROGRAM: &str = "akdbx-browser-import";
const LARGEST_CONFIG: i64 = 4096;
const LARGEST_REGISTRATION: i64 = 65536;
const LARGEST_RECEIPT: usize = 1024;

impl From<RuntimeError> for ImportError {
    fn from(error: RuntimeError) -> Self {
        match error {
            RuntimeError::Io(error) => ImportError::Io(error),
            error => ImportError::Refused(error.to_string()),
        }
    }
}

impl From<rustix::io::Errno> for ImportError {
    fn from(error: rustix::io::Errno) -> Self {
        ImportError::Io(error.into())
    }
}

fn home() -> PathBuf {
    std::env::home_dir().unwrap_or_else(|| PathBuf::from("/"))
}

/// Where the registration of a browser is saved.
pub fn config_path(browser: Browser) -> PathBuf {
    let name =
        if browser == Browser::Firefox { "browser-import-firefox.json" } else { "browser-import.json" };
    let base = std::env::var_os("XDG_CONFIG_HOME").map_or_else(|| home().join(".config"), PathBuf::from);
    base.join("akdbx").join(name)
}

/// Open an ordinary file of this account without following a link.
fn open_own(folder: BorrowedFd<'_>, name: &str) -> Result<(File, Stat)> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = openat(folder, name, flags, Mode::empty())?;
    let info = fstat(&file)?;
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile || info.st_uid != own_uid() {
        return refuse("unsafe capture registration");
    }
    Ok((file.into(), info))
}

#[allow(clippy::unnecessary_cast)] // The type of the field differs between Linux and macOS.
fn permissions(info: &Stat) -> u32 {
    info.st_mode as u32 & 0o7777
}

fn require_private_acl(_file: &File) -> Result<()> {
    #[cfg(target_os = "macos")]
    crate::macos::require_private_acl(_file.as_fd()).map_err(|_| invalid())?;
    Ok(())
}

fn name_of(path: &Path) -> Result<&str> {
    path.file_name().and_then(|name| name.to_str()).ok_or_else(invalid)
}

fn parent_of(path: &Path) -> Result<&Path> {
    path.parent().ok_or_else(invalid)
}

/// Read a saved registration that only this account can read.
pub fn load_config(path: &Path) -> Result<Config> {
    let (_, folder) = open_runtime_folder(parent_of(path)?, RuntimeFolder::default())?;
    let (file, info) = open_own(folder.as_fd(), name_of(path)?)?;
    if permissions(&info) & 0o077 != 0 || info.st_size > LARGEST_CONFIG {
        return Err(invalid());
    }
    require_private_acl(&file)?;
    let mut data = Vec::new();
    file.take(LARGEST_CONFIG as u64 + 1).read_to_end(&mut data)?;
    Config::parse(&data)
}

/// Open the folder of the broker's socket, and check the socket in it.
fn open_socket_folder(socket: &Path, broker_uid: u32) -> Result<(OwnedFd, String)> {
    let socket = absolute(socket)?;
    let how = RuntimeFolder { owner: Some(broker_uid), ..RuntimeFolder::default() };
    let (_, folder) = open_runtime_folder(parent_of(&socket)?, how)?;
    let name = name_of(&socket)?;
    let info = statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(info.st_mode) != FileType::Socket {
        return refuse("broker path is not a Unix socket");
    }
    if info.st_uid != broker_uid {
        return refuse("socket is not owned by the configured broker UID");
    }
    // A broker in another account opens its socket to the user it serves and checks each peer.
    match permissions(&info) {
        0o600 => {}
        0o666 if broker_uid != own_uid() => {}
        _ if broker_uid == own_uid() => return refuse("broker socket must have mode 0600"),
        _ => return refuse("broker socket must have mode 0600, or 0666 for a broker in its own account"),
    }
    Ok((folder, name.to_owned()))
}

/// Send one message of the extension to the private page of the broker.
///
/// Only the native host calls this. An agent must have no way to do the same.
pub fn capture(message: &Value, config: &Config, trusted: Option<&Trusted>) -> Result<()> {
    let message = message.as_object().filter(|message| message.len() == 3).ok_or_else(invalid)?;
    let field = |key: &str| message.get(key).ok_or_else(invalid);
    let (url, source, payloads) = (field("private_url")?, field("source_url")?, field("payloads")?);
    let (origin, socket) = config.endpoint(trusted);
    let Some(url) = url.as_str() else { return refuse("invalid unlock URL") };
    let parts = check_private_url(url, &origin)?;
    // Other characters could end the request line.
    let is_plain = parts.query.bytes().all(|byte| byte.is_ascii_graphic());
    if parts.path != "/totp" || url.len() > 4096 || !is_plain {
        return Err(invalid());
    }
    // The request goes only to the configured socket, never to an address that a web page chose.
    let mut body = json!({"source_url": source, "payloads": payloads});
    let text = Zeroizing::new(json::compact(&body));
    super::erase(&mut body);
    if text.len() > MAX_NATIVE_MESSAGE {
        return Err(invalid());
    }
    // The broker of an isolated setup runs in its own account.
    let broker_uid = trusted.map_or_else(own_uid, |trusted| trusted.broker_uid);
    let (folder, name) = open_socket_folder(&socket, broker_uid)?;
    let client = connect(&anchored_socket_path(folder.as_fd(), &name)?)?;
    if peer_uid(&client)? != broker_uid {
        return Err(invalid());
    }
    exchange(client, &parts.query, &text)
}

fn exchange(mut client: UnixStream, query: &str, body: &str) -> Result<()> {
    client.set_write_timeout(Some(IO_TIMEOUT))?;
    let head = Zeroizing::new(format!(
        "POST /totp/capture?{query} HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n\
         Content-Type: application/json\r\n\r\n",
        body.len()
    ));
    client.write_all(head.as_bytes())?;
    client.write_all(body.as_bytes())?;
    // The broker answers after its own work: wait as long as it may work, so that a staged capture is confirmed.
    client.set_read_timeout(Some(WORK_TIMEOUT + IO_TIMEOUT))?;
    let response = read_response(&mut BufReader::new(client), LARGEST_RECEIPT).ok_or_else(invalid)?;
    let answer: Value = serde_json::from_slice(&response.body).map_err(|_| invalid())?;
    if response.status == 200 && answer == receipt() { Ok(()) } else { Err(invalid()) }
}

/// How to register the host for one browser.
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    /// Needed for Chromium browsers.
    pub extension_id: Option<String>,
    pub origin: Option<String>,
    /// The capture socket of the broker.
    pub socket: Option<PathBuf>,
    /// The browser's folder for manifests, instead of its usual one.
    pub manifest_dir: Option<PathBuf>,
}

/// Where the host is and where its files go.
#[derive(Debug, Clone)]
pub struct Places<'a> {
    /// The program that the browser starts.
    pub executable: &'a Path,
    /// The usual manifest folder of the browser.
    pub manifest_dir: &'a Path,
    /// See [`config_path`].
    pub config: &'a Path,
}

fn quote_for_shell(text: &str) -> String {
    let is_safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !text.is_empty() && text.chars().all(is_safe) {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r#"'"'"'"#))
    }
}

/// macOS: Finder starts the browser, and so the host, without the environment of the shell that installed it. A
/// launcher restores the folder of the configuration. `None` when none is needed.
fn launcher(executable: &Path, config: &Path) -> Result<Option<(PathBuf, String)>> {
    let folder = absolute(parent_of(config)?)?;
    if !cfg!(target_os = "macos") || folder == absolute(&home().join(".config/akdbx"))? {
        return Ok(None);
    }
    Ok(Some((folder.join(LAUNCHER), launcher_script(executable, parent_of(&folder)?))))
}

fn launcher_script(executable: &Path, config_home: &Path) -> String {
    let quote = |path: &Path| quote_for_shell(&path.to_string_lossy());
    format!("#!/bin/sh\nexport XDG_CONFIG_HOME={}\nexec {} \"$@\"\n", quote(config_home), quote(executable))
}

/// Read a registration file, only if nobody but this user can change it.
fn read_installed(folder: BorrowedFd<'_>, name: &str, executable: bool) -> Result<String> {
    let (mut file, info) = open_own(folder, name)?;
    let mode = permissions(&info);
    if mode & 0o022 != 0 || info.st_size > LARGEST_REGISTRATION || executable && mode & 0o100 == 0 {
        return refuse("unsafe capture registration");
    }
    require_private_acl(&file)?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

/// True when this browser's registration names exactly this host, origin and socket. Without an ID the saved one
/// counts.
pub fn registration_matches(
    browser: Browser,
    places: &Places<'_>,
    origin: &str,
    socket: &Path,
    extension_id: Option<&str>,
) -> bool {
    let check = || -> Result<bool> {
        let config = load_config(places.config)?;
        let (id, key, allowed) = host_identity(browser, Some(extension_id.unwrap_or(&config.extension_id)))?;
        let wanted = Config {
            extension_id: id,
            origin: origin.trim_end_matches('/').to_owned(),
            socket: std::path::absolute(socket)?.to_string_lossy().into_owned(),
        };
        if config != wanted {
            return Ok(false);
        }
        let executable = std::path::absolute(places.executable)?;
        let launcher = launcher(&executable, places.config)?;
        let host = launcher.as_ref().map_or(&executable, |(path, _)| path);
        let folder = trusted_user_directory(places.manifest_dir, false)?;
        let manifest = read_installed(folder.as_fd(), &manifest_name(), false)?;
        let manifest: Value = serde_json::from_str(&manifest).map_err(|_| invalid())?;
        if manifest != host_manifest(host, (key, &allowed)) {
            return Ok(false);
        }
        let Some((_, script)) = launcher else { return Ok(true) };
        let folder = trusted_user_directory(parent_of(places.config)?, false)?;
        Ok(read_installed(folder.as_fd(), LAUNCHER, true)? == script)
    };
    check().unwrap_or(false)
}

fn manifest_name() -> String {
    format!("{HOST_NAME}.json")
}

/// A file that this installation made, so that a failure can remove it.
struct Created<'a> {
    folder: BorrowedFd<'a>,
    name: String,
    info: Stat,
}

impl Created<'_> {
    /// Remove the file, unless another one has its name now.
    fn remove(&self) {
        let same = |info: Stat| (info.st_dev, info.st_ino) == (self.info.st_dev, self.info.st_ino);
        if statat(self.folder, &self.name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(same) {
            // The failure of the installation is what the user needs to know.
            let _ = unlinkat(self.folder, &self.name, AtFlags::empty());
        }
    }
}

/// Write a new file. It is in the list as soon as it exists.
fn create<'a>(
    created: &mut Vec<Created<'a>>,
    folder: BorrowedFd<'a>,
    name: &str,
    mode: u16,
    data: &str,
) -> Result<()> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::from_raw_mode(mode.into());
    let file = openat(folder, name, flags, mode)?;
    created.push(Created { folder, name: name.to_owned(), info: fstat(&file)? });
    if mode.contains(Mode::XUSR) {
        rustix::fs::fchmod(&file, mode)?;
    }
    Ok(File::from(file).write_all(data.as_bytes())?)
}

/// Register the host for a browser. Another registration or file is never replaced.
pub fn install_host(
    browser: Browser,
    options: &InstallOptions,
    places: &Places<'_>,
    trusted: Option<&Trusted>,
) -> Result<()> {
    let install = |message: String| Err(ImportError::Install(message));
    let (id, key, allowed) = host_identity(browser, options.extension_id.as_deref())?;
    // In an isolated setup the trust file decides the capture socket and, if it names one, the origin.
    let trusted_origin =
        trusted.and_then(|trusted| trusted.origin.as_deref()).filter(|origin| !origin.is_empty());
    let trusted_socket = trusted.and_then(|trusted| trusted.capture_socket.as_deref());
    if let (Some(trusted), Some(socket)) = (trusted_socket, &options.socket)
        && absolute(socket)? != trusted
    {
        return install(format!(
            "the isolated setup uses the capture socket {}: omit --socket",
            trusted.display()
        ));
    }
    let origin = options.origin.as_deref().filter(|origin| !origin.is_empty());
    if let (Some(trusted), Some(origin)) = (trusted_origin, origin)
        && !is_same_origin(origin, trusted)
    {
        return install(format!("the isolated setup uses the origin {trusted}: omit --origin"));
    }
    let (Some(origin), Some(socket)) =
        (origin.or(trusted_origin), options.socket.as_deref().or(trusted_socket))
    else {
        return install("--origin and --socket are required".into());
    };
    let base = origin.trim_end_matches('/');
    check_private_url(&format!("{base}/totp?token=configuration-check"), origin)?;
    let executable = std::path::absolute(places.executable)?;
    if executable.file_name().is_none_or(|name| name != HOST_PROGRAM)
        || !executable.is_file()
        || rustix::fs::access(&executable, rustix::fs::Access::EXEC_OK).is_err()
    {
        return refuse("run the installed akdbx-browser-import console script");
    }
    let config = Config {
        extension_id: id,
        origin: base.to_owned(),
        socket: std::path::absolute(socket)?.to_string_lossy().into_owned(),
    };
    let how = RuntimeFolder { create: true, create_ancestors: true, ..RuntimeFolder::default() };
    let (_, folder) = open_runtime_folder(parent_of(places.config)?, how)?;
    // One installation at a time shares a configuration, also while a failed one removes its files.
    flock(&folder, FlockOperation::LockExclusive)?;
    let manifest_dir = options.manifest_dir.as_deref().unwrap_or(places.manifest_dir);
    let how = RuntimeFolder { create_ancestors: options.manifest_dir.is_none(), readable: true, ..how };
    let (_, registration) = open_runtime_folder(manifest_dir, how)?;
    let mut created = Vec::new();
    let result = (|| {
        let name = manifest_name();
        match statat(&registration, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            result => {
                result?;
                return refuse("native manifest already exists");
            }
        }
        match load_config(places.config) {
            Err(error) if is_missing(&error) => {
                let text = json::spaced(&config.json());
                create(&mut created, folder.as_fd(), name_of(places.config)?, 0o600, &text)?;
            }
            existing => {
                if !existing?.serves(&config, trusted) {
                    return refuse("a different private import configuration exists");
                }
            }
        }
        let mut host = executable.clone();
        if let Some((path, script)) = launcher(&executable, places.config)? {
            host = path;
            match read_installed(folder.as_fd(), LAUNCHER, true) {
                Err(error) if is_missing(&error) => {
                    create(&mut created, folder.as_fd(), LAUNCHER, 0o700, &script)?;
                }
                existing => {
                    if existing? != script {
                        return refuse("a different private import launcher exists");
                    }
                }
            }
        }
        let manifest = json::spaced(&host_manifest(&host, (key, &allowed)));
        create(&mut created, registration.as_fd(), &name, 0o600, &manifest)
    })();
    if result.is_err() {
        created.iter().rev().for_each(Created::remove);
    }
    result
}

fn is_missing(error: &ImportError) -> bool {
    matches!(error, ImportError::Io(error) if error.kind() == io::ErrorKind::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_launcher_restores_the_configuration_folder() {
        assert_eq!(
            launcher_script(
                Path::new("/opt/it's here/akdbx-browser-import"),
                Path::new("/home/jo/.settings")
            ),
            "#!/bin/sh\nexport XDG_CONFIG_HOME=/home/jo/.settings\nexec '/opt/it'\"'\"'s here/akdbx-browser-import' \
             \"$@\"\n"
        );
        assert_eq!(quote_for_shell(""), "''");
    }
}

//! The launchd job of the user's own broker, which guided setup writes on macOS.

use crate::json::{Object, Value, json};
use crate::macos_acl::require_private_acl;
use crate::runtime::{RuntimeError, about, own_uid, trusted_user_directory};
use crate::{plist, random};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, linkat, openat, renameat, unlinkat};
use rustix::io::Errno;
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

pub const LABEL: &str = "org.akdbx.broker";
pub const MARKER: &str = "Managed by akdbx setup";
const MAX_SIZE: u64 = 65536;

#[derive(Debug)]
pub enum LaunchAgentError {
    /// The file is not one that setup may replace, or it changed.
    Refused(&'static str),
    Io(io::Error),
}

impl fmt::Display for LaunchAgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LaunchAgentError::Refused(message) => f.write_str(message),
            LaunchAgentError::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for LaunchAgentError {}

impl From<io::Error> for LaunchAgentError {
    fn from(error: io::Error) -> Self {
        LaunchAgentError::Io(error)
    }
}

impl From<Errno> for LaunchAgentError {
    fn from(error: Errno) -> Self {
        LaunchAgentError::Io(error.into())
    }
}

impl From<RuntimeError> for LaunchAgentError {
    fn from(error: RuntimeError) -> Self {
        LaunchAgentError::Io(match error {
            RuntimeError::Io(error) => error,
            error => io::Error::new(io::ErrorKind::PermissionDenied, error.to_string()),
        })
    }
}

type Result<T> = std::result::Result<T, LaunchAgentError>;

fn refuse<T>(message: &'static str) -> Result<T> {
    Err(LaunchAgentError::Refused(message))
}

/// The property list of a job that starts the broker with the user's login session.
pub fn configuration(
    arguments: &[String],
    environment: &Object,
) -> std::result::Result<Vec<u8>, &'static str> {
    plist::dump(&json!({
        "Label": LABEL,
        "Comment": MARKER,
        "RunAtLoad": true,
        "LimitLoadToSessionType": "Aqua",
        "ProgramArguments": arguments,
        "EnvironmentVariables": environment,
        "Umask": 0o077,
    }))
}

fn read_in(folder: BorrowedFd<'_>, name: &OsStr) -> Result<Option<Vec<u8>>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match openat(folder, name, flags, Mode::empty()) {
        Err(Errno::NOENT) => return Ok(None),
        file => file.map_err(about(name))?,
    };
    let info = fstat(&file)?;
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
        || info.st_uid != own_uid()
        || info.st_nlink != 1
        || info.st_mode & 0o022 != 0
        || info.st_size as u64 > MAX_SIZE
    {
        return refuse("unsafe LaunchAgent file");
    }
    require_private_acl(file.as_fd())?;
    let mut data = Vec::new();
    File::from(file).take(MAX_SIZE + 1).read_to_end(&mut data)?;
    let Some(value) = plist::parse(&data) else { return refuse("unrecognized LaunchAgent file") };
    let is = |key: &str, text: &str| value.get(key).and_then(Value::as_str) == Some(text);
    if !is("Label", LABEL) || !is("Comment", MARKER) {
        return refuse("LaunchAgent was not written by akdbx setup");
    }
    Ok(Some(data))
}

fn parts(path: &Path) -> Result<(&Path, &OsStr)> {
    path.parent().zip(path.file_name()).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput).into())
}

/// The bytes of the job that setup wrote, or `None` when there is none. Any other file is refused.
pub fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    let (folder, name) = parts(path)?;
    match trusted_user_directory(folder, false) {
        Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        folder => read_in(folder?.as_fd(), name),
    }
}

/// Put a job in place of the `previous` one that [`read`] returned.
pub fn install(path: &Path, data: &[u8], previous: Option<&[u8]>) -> Result<()> {
    let (folder, name) = parts(path)?;
    let folder = trusted_user_directory(folder, true)?;
    let temporary = format!(".akdbx-{}", random::hex(8));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file = File::from(openat(&folder, &temporary, flags, Mode::from_raw_mode(0o600))?);
    let place = || -> Result<()> {
        file.write_all(data)?;
        drop(file);
        if read_in(folder.as_fd(), name)?.as_deref() != previous {
            return refuse("LaunchAgent changed during setup");
        }
        if previous.is_none() {
            // A link never replaces a file that appeared since the check.
            return Ok(linkat(&folder, &temporary, &folder, name, AtFlags::empty())?);
        }
        Ok(renameat(&folder, &temporary, &folder, name)?)
    };
    let result = place();
    match unlinkat(&folder, &temporary, AtFlags::empty()) {
        Err(error) if error != Errno::NOENT => result.and(Err(error.into())),
        _ => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::private_folder;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn job(program: &str) -> Vec<u8> {
        let environment = json!({"PATH": "/usr/bin:/bin"});
        configuration(&[program.to_owned()], environment.as_object().unwrap()).unwrap()
    }

    #[test]
    fn a_job_is_installed_and_replaced_only_when_it_did_not_change() {
        let (_keep, base) = private_folder();
        let path = base.join("LaunchAgents/org.akdbx.broker.plist");
        assert!(read(&path).unwrap().is_none());
        let (first, second) = (job("/bin/one"), job("/bin/two"));
        install(&path, &first, None).unwrap();
        assert_eq!(read(&path).unwrap().as_ref(), Some(&first));
        for previous in [None, Some(&second[..])] {
            let error = install(&path, &second, previous).unwrap_err();
            assert_eq!(error.to_string(), "LaunchAgent changed during setup");
        }
        install(&path, &second, Some(&first)).unwrap();
        assert_eq!(read(&path).unwrap().as_ref(), Some(&second));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // No temporary file stays, also after a refusal.
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn a_file_of_somebody_else_is_never_read_or_replaced() {
        let (_keep, base) = private_folder();
        let path = base.join("org.akdbx.broker.plist");
        let refusal = || read(&path).unwrap_err().to_string();
        std::fs::write(&path, plist::dump(&json!({"Label": LABEL})).unwrap()).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
        assert_eq!(refusal(), "LaunchAgent was not written by akdbx setup");
        std::fs::write(&path, "no list").unwrap();
        assert_eq!(refusal(), "unrecognized LaunchAgent file");
        std::fs::write(&path, job("/bin/one")).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o620)).unwrap();
        assert_eq!(refusal(), "unsafe LaunchAgent file");
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
        std::fs::hard_link(&path, base.join("second")).unwrap();
        assert_eq!(refusal(), "unsafe LaunchAgent file");
        std::fs::remove_file(&path).unwrap();
        let other = base.join("other");
        std::fs::write(&other, "keep").unwrap();
        symlink(&other, &path).unwrap();
        assert!(matches!(install(&path, b"bad", None), Err(LaunchAgentError::Io(_))));
        assert_eq!(std::fs::read(&other).unwrap(), b"keep");
    }
}

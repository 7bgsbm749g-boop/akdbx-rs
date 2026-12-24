//! macOS: the place of private Unix sockets, and the account at the other end of a connection.

use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
pub use system::{Peer, major_version, peer_credentials, prepare_runtime, socket_path};

/// The socket of the private pages beside a broker socket. Its name has one character, because a socket path has
/// little room, and it differs from the broker's also on a volume that ignores case.
pub fn page_socket(broker_socket: &Path) -> PathBuf {
    let name = broker_socket.file_name().and_then(|name| name.to_str()).map(crate::text::casefold);
    broker_socket.with_file_name(if name.as_deref() == Some("u") { "s" } else { "u" })
}

/// The first number of a system version, such as 14 of `14.6.1`.
#[cfg(any(target_os = "macos", test))]
fn major(version: &str) -> Option<u32> {
    version.split('.').next()?.parse().ok()
}

#[cfg(target_os = "macos")]
mod system {
    use super::*;
    use crate::runtime::{RuntimeError, RuntimeFolder, open_runtime_folder};
    use std::ffi::{OsString, c_void};
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::net::UnixStream;
    use std::ptr::null_mut;

    /// The size of the path in a socket address, with the zero byte at its end.
    const SOCKET_PATH: usize = 104;

    /// The process at the other end of a connection.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Peer {
        pub pid: i32,
        pub uid: u32,
        pub gid: u32,
    }

    /// The process and the effective user and group of a socket peer, from the kernel.
    pub fn peer_credentials(connection: &UnixStream) -> io::Result<Peer> {
        let fd = connection.as_raw_fd();
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: the descriptor is open, and both outputs have room for their numbers.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pid: libc::pid_t = 0;
        let mut size = size_of_val(&pid) as libc::socklen_t;
        // The kernel keeps this number with the connection, so no look-up can meet a process that took it later.
        // SAFETY: `size` is the size of the number behind the pointer.
        let status = unsafe {
            let value = (&raw mut pid).cast::<c_void>();
            libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID, value, &mut size)
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        if pid <= 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Unix peer PID unavailable"));
        }
        Ok(Peer { pid, uid, gid })
    }

    /// The first number of the version of macOS.
    pub fn major_version() -> Option<u32> {
        let mut text = [0_u8; 32];
        let mut size = text.len();
        // SAFETY: `size` is the size of the buffer, and the call sets it to the size that it wrote.
        let status = unsafe {
            let buffer = text.as_mut_ptr().cast();
            libc::sysctlbyname(c"kern.osproductversion".as_ptr(), buffer, &mut size, null_mut(), 0)
        };
        let text = text.get(..size).filter(|_| status == 0)?;
        major(std::str::from_utf8(text).ok()?.trim_end_matches('\0'))
    }

    fn message(error: RuntimeError) -> io::Error {
        match error {
            RuntimeError::Io(error) => error,
            error => io::Error::other(error.to_string()),
        }
    }

    /// The path of a socket in an open folder.
    ///
    /// The system has no paths of descriptors that a socket address can name. The present path of the folder takes
    /// their place: it must lead to the same folder below trusted folders, which only root and the owner can change.
    /// The caller checked the owner of the folder, so this check asks for the same one. The peer of a connection is
    /// checked in addition.
    pub fn socket_path(folder: BorrowedFd<'_>, name: &str) -> io::Result<PathBuf> {
        let path = PathBuf::from(OsString::from_vec(rustix::fs::getpath(folder)?.into_bytes()));
        if !path.is_absolute() {
            let message = "directory descriptor has no absolute path";
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
        }
        let before = rustix::fs::fstat(folder)?;
        let how = RuntimeFolder { owner: Some(before.st_uid), ..RuntimeFolder::default() };
        let (_, check) = open_runtime_folder(&path, how).map_err(message)?;
        let after = rustix::fs::fstat(&check)?;
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "runtime directory changed"));
        }
        let path = path.join(name);
        if path.as_os_str().as_bytes().len() >= SOCKET_PATH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "macOS Unix socket path must be shorter than 104 bytes; choose a shorter --socket path",
            ));
        }
        Ok(path)
    }

    /// Make the folder of a socket, and check that the socket's path is not too long, before anything listens.
    pub fn prepare_runtime(socket: &Path, create_ancestors: bool) -> Result<(), RuntimeError> {
        let (Some(folder), Some(name)) = (socket.parent(), socket.file_name().and_then(|name| name.to_str()))
        else {
            return Err(RuntimeError::Refused("socket name must be a single path component".to_owned()));
        };
        let how = RuntimeFolder { create: true, create_ancestors, ..RuntimeFolder::default() };
        let (_, folder) = open_runtime_folder(folder, how)?;
        socket_path(folder.as_fd(), name)?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::runtime::{anchored_socket_path, own_uid};
        use crate::testing::private_folder;
        use std::os::unix::fs::PermissionsExt;

        #[test]
        fn the_kernel_names_the_peer_process() {
            let (left, _right) = UnixStream::pair().unwrap();
            let gid = rustix::process::getegid().as_raw();
            let own = Peer { pid: std::process::id() as i32, uid: own_uid(), gid };
            assert_eq!(peer_credentials(&left).unwrap(), own);
        }

        #[test]
        fn a_socket_path_checks_the_open_folder_again() {
            let (_keep, base) = private_folder();
            let folder = base.join("r");
            let how = RuntimeFolder { create: true, ..RuntimeFolder::default() };
            let (_, fd) = open_runtime_folder(&folder, how).unwrap();
            assert_eq!(anchored_socket_path(fd.as_fd(), "s").unwrap(), folder.join("s"));
            assert!(anchored_socket_path(fd.as_fd(), "../other").is_err());
            let error = anchored_socket_path(fd.as_fd(), &"s".repeat(100)).unwrap_err();
            assert!(error.to_string().contains("shorter than 104 bytes"), "{error}");
            std::fs::set_permissions(&folder, PermissionsExt::from_mode(0o755)).unwrap();
            let error = anchored_socket_path(fd.as_fd(), "s").unwrap_err();
            assert_eq!(error.to_string(), "runtime directory must have mode 0700");
        }

        #[test]
        fn a_new_home_gets_private_folders() {
            let (_keep, base) = private_folder();
            let socket = base.join("Library/akdbx/run/s");
            assert!(prepare_runtime(&socket, false).is_err());
            prepare_runtime(&socket, true).unwrap();
            for folder in ["Library", "Library/akdbx", "Library/akdbx/run"] {
                let mode = std::fs::metadata(base.join(folder)).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o700);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_number_of_a_version_counts() {
        for (text, number) in [("14.6.1", Some(14)), ("13", Some(13)), ("10.15", Some(10)), ("", None)] {
            assert_eq!(major(text), number);
        }
    }

    #[test]
    fn the_page_socket_never_has_the_name_of_the_broker_socket() {
        for (socket, page) in
            [("/r/s", "/r/u"), ("/r/u", "/r/s"), ("/r/U", "/r/s"), ("/r/akdbx.sock", "/r/u")]
        {
            assert_eq!(page_socket(Path::new(socket)), Path::new(page));
        }
    }
}

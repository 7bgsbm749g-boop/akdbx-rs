//! Private runtime folders, socket lifecycles, and the user that a broker serves.

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

#[cfg(windows)]
mod windows;

#[cfg(unix)]
mod unix {
    #![allow(clippy::unnecessary_cast)] // The field types differ between Linux and macOS.

    use rustix::fs::{
        AtFlags, FlockOperation, Mode, OFlags, Stat, fchmod, flock, fstat, mkdirat, open, openat, statat,
        unlinkat,
    };
    use rustix::io::Errno;
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType};
    use std::fmt;
    use std::io;
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::path::{Component, Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A runtime folder of a broker in its own account: other users may pass through it to the sockets, but
    /// not list or change it. Each socket then checks its peer.
    pub const SHARED_LEAF_MODE: u32 = 0o711;
    const PRIVATE_LEAF_MODE: u32 = 0o700;
    const TYPE: u32 = 0o170000;
    const FOLDER: u32 = 0o040000;
    const REGULAR: u32 = 0o100000;
    const SOCKET: u32 = 0o140000;
    const STICKY: u32 = 0o1000;
    const WRITABLE_BY_OTHERS: u32 = 0o022;

    /// The desktop user that a broker in its own account serves; 0 while there is none, because the
    /// superuser is never one.
    static CLIENT_UID: AtomicU32 = AtomicU32::new(0);

    pub fn own_uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// Serve another user's desktop: this process runs in the broker's own account.
    pub fn set_client_uid(uid: Option<u32>) -> Result<(), &'static str> {
        if uid.is_some_and(|uid| uid == 0 || uid == own_uid()) {
            return Err("the client UID must be another, non-root user (Linux or macOS)");
        }
        CLIENT_UID.store(uid.unwrap_or(0), Ordering::SeqCst);
        Ok(())
    }

    pub fn serves_another_user() -> bool {
        CLIENT_UID.load(Ordering::SeqCst) != 0
    }

    /// The desktop user whose agents, browsers and sessions this broker serves.
    pub fn client_uid() -> u32 {
        match CLIENT_UID.load(Ordering::SeqCst) {
            0 => own_uid(),
            uid => uid,
        }
    }

    /// A socket peer that may use the broker: its own account or the desktop user.
    pub fn peer_allowed(uid: u32) -> bool {
        uid == own_uid() || uid == client_uid()
    }

    /// The desktop user of a broker in its own account must be able to connect.
    pub fn listener_mode() -> u32 {
        if serves_another_user() { 0o666 } else { 0o600 }
    }

    /// The user of a socket peer, from the kernel.
    pub fn peer_uid(connection: &UnixStream) -> io::Result<u32> {
        #[cfg(target_os = "linux")]
        return Ok(rustix::net::sockopt::socket_peercred(connection)?.uid.as_raw());
        #[cfg(target_os = "macos")]
        return crate::macos::peer_credentials(connection).map(|peer| peer.uid);
    }

    #[derive(Debug)]
    pub enum RuntimeError {
        /// A folder above the runtime folder fails the trust check.
        UntrustedAncestor(&'static str, PathBuf),
        Refused(String),
        /// The folder, or one above it, does not exist.
        Missing(String),
        Io(io::Error),
    }

    impl fmt::Display for RuntimeError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                RuntimeError::UntrustedAncestor(message, path) => write!(f, "{message}: {}", path.display()),
                RuntimeError::Refused(message) | RuntimeError::Missing(message) => f.write_str(message),
                RuntimeError::Io(error) => error.fmt(f),
            }
        }
    }

    impl std::error::Error for RuntimeError {}

    impl From<io::Error> for RuntimeError {
        fn from(error: io::Error) -> Self {
            RuntimeError::Io(error)
        }
    }

    impl From<Errno> for RuntimeError {
        fn from(error: Errno) -> Self {
            RuntimeError::Io(error.into())
        }
    }

    fn refused<T>(message: &str) -> Result<T, RuntimeError> {
        Err(RuntimeError::Refused(message.to_owned()))
    }

    /// Why a folder did not open.
    fn unopened(error: Errno, message: String) -> RuntimeError {
        match error {
            Errno::NOENT => RuntimeError::Missing(message),
            _ => RuntimeError::Refused(message),
        }
    }

    fn is(info: &Stat, kind: u32) -> bool {
        info.st_mode as u32 & TYPE == kind
    }

    fn permissions(info: &Stat) -> u32 {
        info.st_mode as u32 & 0o7777
    }

    /// Linux: true when the POSIX ACL of a folder lets only its owner and `writers` change it. With an ACL
    /// the group bits of the mode are the mask, so an entry for one user makes the folder look writable.
    #[cfg(target_os = "linux")]
    pub fn writable_only_by(fd: BorrowedFd<'_>, writers: &[u32]) -> bool {
        if writers.is_empty() {
            return false;
        }
        let (Ok(info), Ok(Some(entries))) = (fstat(fd), crate::posix_acl::read_path_fd(fd)) else {
            return false;
        };
        let mut owners = writers.to_vec();
        owners.push(info.st_uid);
        crate::posix_acl::writable_only_by(&entries, &owners)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn writable_only_by(_fd: BorrowedFd<'_>, _writers: &[u32]) -> bool {
        false
    }

    fn check_ancestor(
        fd: BorrowedFd<'_>,
        path: &Path,
        owner: u32,
        writers: &[u32],
    ) -> Result<(), RuntimeError> {
        let info = fstat(fd)?;
        let untrusted = |message| Err(RuntimeError::UntrustedAncestor(message, path.to_owned()));
        if !is(&info, FOLDER) {
            return untrusted("runtime ancestor is not a directory");
        }
        if info.st_uid != 0 && info.st_uid != owner {
            return untrusted("runtime ancestor has an untrusted owner");
        }
        if crate::macos_acl::require_private_acl(fd).is_err() {
            // A folder above may let one account list and search it; an entry that allows a change refuses.
            crate::macos_acl::require_read_only(fd)?;
        }
        // Another user cannot rename a child it does not own in a sticky folder of root, such as /tmp. In any
        // other writable folder it could replace the whole private folder.
        let sticky = info.st_uid == 0 && info.st_mode as u32 & STICKY != 0;
        if info.st_mode as u32 & WRITABLE_BY_OTHERS != 0 && !sticky && !writable_only_by(fd, writers) {
            return untrusted("runtime ancestor is replaceable by another user");
        }
        Ok(())
    }

    /// An absolute path without `.` and `..`, as text only: it follows no link.
    pub fn absolute(path: &Path) -> io::Result<PathBuf> {
        let path = if path.is_absolute() { path.to_owned() } else { std::env::current_dir()?.join(path) };
        let mut result = PathBuf::from("/");
        for part in path.components() {
            match part {
                Component::Normal(name) => result.push(name),
                Component::ParentDir => {
                    result.pop();
                }
                _ => {}
            }
        }
        Ok(result)
    }

    pub(crate) const FOLDER_FLAGS: OFlags =
        OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

    /// The error of a system call with the name that it was about.
    #[derive(Debug)]
    struct Named(io::Error, String);

    impl fmt::Display for Named {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}: {}", crate::relay::os_error_text(&self.0), crate::args::repr(&self.1))
        }
    }

    impl std::error::Error for Named {}

    /// Add the name of a file or folder to the text of an error.
    pub(crate) fn about(name: &std::ffi::OsStr) -> impl Fn(Errno) -> io::Error {
        move |error| {
            let error = io::Error::from(error);
            io::Error::new(error.kind(), Named(error, name.to_string_lossy().into_owned()))
        }
    }

    /// Open a folder of this user below trusted folders, without following a symbolic link.
    pub fn trusted_user_directory(path: &Path, create_leaf: bool) -> Result<OwnedFd, RuntimeError> {
        let path = absolute(path)?;
        let mut fd = open("/", FOLDER_FLAGS, Mode::empty())?;
        let mut current = PathBuf::from("/");
        for part in path.iter().skip(1) {
            current.push(part);
            if create_leaf && current == path {
                make_folder(fd.as_fd(), part).map_err(about(part))?;
            }
            fd = openat(&fd, part, FOLDER_FLAGS, Mode::empty()).map_err(about(part))?;
            check_ancestor(fd.as_fd(), &current, own_uid(), &[])?;
        }
        if fstat(&fd)?.st_uid != own_uid() {
            return refused("directory belongs to another user");
        }
        Ok(fd)
    }

    fn make_folder(parent: BorrowedFd<'_>, name: &std::ffi::OsStr) -> Result<(), Errno> {
        match mkdirat(parent, name, Mode::from_raw_mode(PRIVATE_LEAF_MODE as _)) {
            Err(Errno::EXIST) => Ok(()),
            result => result,
        }
    }

    /// How to open a private folder. The default opens one of this user that exists.
    #[derive(Clone, Copy, Default)]
    pub struct RuntimeFolder<'a> {
        /// The account that owns the folder; this one by default.
        pub owner: Option<u32>,
        pub create: bool,
        pub create_ancestors: bool,
        /// The folder of the broker's sockets: a broker that serves another user opens it to that user.
        pub listeners: bool,
        /// A folder that others may read, such as a browser's manifest folder; only its owner may write.
        pub readable: bool,
        /// Linux: users that an ACL entry may let write a folder above this one.
        pub writers: &'a [u32],
    }

    /// Create or check a private folder below trusted folders. The descriptor anchors later work to the folder
    /// that was checked, also when somebody changes the path.
    pub fn open_runtime_folder(
        folder: &Path,
        how: RuntimeFolder<'_>,
    ) -> Result<(PathBuf, OwnedFd), RuntimeError> {
        let owner = how.owner.unwrap_or_else(own_uid);
        let foreign = owner != own_uid();
        let shared = how.listeners && serves_another_user();
        let modes: &[u32] = if how.create && shared {
            &[SHARED_LEAF_MODE]
        } else if serves_another_user() || foreign && !how.create {
            // The state files of a broker that serves another user may sit beside its sockets.
            &[PRIVATE_LEAF_MODE, SHARED_LEAF_MODE]
        } else {
            &[PRIVATE_LEAF_MODE]
        };
        let folder = absolute(folder)?;
        let parts: Vec<_> = folder.iter().skip(1).collect();
        let Some((leaf, ancestors)) = parts.split_last() else {
            return refused("runtime directory must not be the filesystem root");
        };
        // A 0711 folder of another account allows search but not read: open each folder only as a path.
        #[cfg(target_os = "linux")]
        let flags = if !how.create && foreign { FOLDER_FLAGS | OFlags::PATH } else { FOLDER_FLAGS };
        // macOS 13 and newer: O_SEARCH is O_EXEC | O_DIRECTORY.
        #[cfg(target_os = "macos")]
        let flags = if !how.create && foreign {
            FOLDER_FLAGS | OFlags::from_bits_retain(0x4000_0000)
        } else {
            FOLDER_FLAGS
        };

        let mut path = PathBuf::from("/");
        let mut fd = open("/", flags, Mode::empty())?;
        check_ancestor(fd.as_fd(), &path, owner, how.writers)?;
        for part in ancestors {
            if how.create && how.create_ancestors {
                make_folder(fd.as_fd(), part)?;
            }
            path.push(part);
            fd = openat(&fd, *part, flags, Mode::empty()).map_err(|error| {
                let message = "unsafe or missing runtime ancestor (including symlinked path)";
                unopened(error, format!("{message}: {}", path.display()))
            })?;
            check_ancestor(fd.as_fd(), &path, owner, how.writers)?;
        }
        if how.create {
            make_folder(fd.as_fd(), leaf)
                .map_err(|_| RuntimeError::Refused("could not create private runtime directory".into()))?;
        }
        let fd = openat(&fd, *leaf, flags, Mode::empty()).map_err(|error| {
            unopened(error, "runtime path must be a real, non-symlinked directory".to_owned())
        })?;
        crate::macos_acl::require_private_acl(fd.as_fd())?;
        let mut info = fstat(&fd)?;
        if info.st_uid != owner {
            return refused("runtime directory is not owned by the broker user");
        }
        if how.create && shared && [PRIVATE_LEAF_MODE, SHARED_LEAF_MODE].contains(&permissions(&info)) {
            fchmod(&fd, Mode::from_raw_mode(SHARED_LEAF_MODE as _))?;
            info = fstat(&fd)?;
        }
        if !how.readable && !modes.contains(&permissions(&info)) {
            let modes: Vec<_> = modes.iter().map(|mode| format!("{mode:04o}")).collect();
            return Err(RuntimeError::Refused(format!(
                "runtime directory must have mode {}",
                modes.join(" or ")
            )));
        }
        if info.st_mode as u32 & WRITABLE_BY_OTHERS != 0 {
            return refused("registration directory is writable by other users");
        }
        Ok((folder, fd))
    }

    /// A path of a socket relative to a folder that was checked.
    pub fn anchored_socket_path(folder: BorrowedFd<'_>, name: &str) -> io::Result<PathBuf> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket name must be a single path component",
            ));
        }
        #[cfg(target_os = "linux")]
        return Ok(PathBuf::from(format!(
            "/proc/self/fd/{}/{name}",
            std::os::fd::AsRawFd::as_raw_fd(&folder)
        )));
        #[cfg(target_os = "macos")]
        return crate::macos::socket_path(folder, name);
    }

    /// Hold the lock of a socket's lifetime. The lock ends with the descriptor.
    pub fn acquire_lifecycle_lock(folder: BorrowedFd<'_>, socket: &str) -> Result<OwnedFd, RuntimeError> {
        let flags = OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let fd = openat(folder, format!(".{socket}.lock"), flags, Mode::from_raw_mode(0o600))?;
        let info = fstat(&fd)?;
        if !is(&info, REGULAR) || info.st_uid != own_uid() || permissions(&info) != 0o600 {
            return refused("unsafe socket lifecycle lock");
        }
        match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(fd),
            Err(Errno::WOULDBLOCK) => refused("socket is already managed by another process"),
            Err(error) => Err(error.into()),
        }
    }

    /// Connect without a wait: a listener whose queue is full would hold the call until a place is free.
    fn probe(path: &Path) -> Result<(), Errno> {
        let socket = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
        rustix::io::ioctl_fionbio(&socket, true)?;
        rustix::net::connect(&socket, &SocketAddrUnix::new(path)?)
    }

    /// Remove a socket that nothing serves. A live or unclear one, or one that changes meanwhile, stays.
    pub fn remove_stale_socket(path: &Path, folder: BorrowedFd<'_>, name: &str) -> Result<(), RuntimeError> {
        let before = match statat(folder, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return Ok(()),
            result => result?,
        };
        if !is(&before, SOCKET) || before.st_uid != own_uid() {
            return Err(RuntimeError::Refused(format!(
                "refusing to replace unsafe socket path: {}",
                path.display()
            )));
        }
        match probe(&anchored_socket_path(folder, name)?) {
            Ok(()) => return refused("socket is already serving a live endpoint"),
            Err(Errno::CONNREFUSED | Errno::NOENT) => {}
            Err(_) => return refused("cannot prove existing socket is stale"),
        }
        let after = match statat(folder, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return Ok(()),
            result => result?,
        };
        let identity = |info: &Stat| (info.st_dev, info.st_ino, info.st_mode, info.st_uid);
        if identity(&after) != identity(&before) {
            return refused("socket changed during stale cleanup");
        }
        Ok(unlinkat(folder, name, AtFlags::empty())?)
    }

    /// The device and inode of a socket that this process made.
    pub fn socket_identity(folder: BorrowedFd<'_>, name: &str) -> io::Result<(u64, u64)> {
        let info = statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)?;
        Ok((info.st_dev as u64, info.st_ino as u64))
    }

    pub fn unlink_socket_if_same(folder: BorrowedFd<'_>, name: &str, identity: (u64, u64)) -> io::Result<()> {
        if socket_identity(folder, name).is_ok_and(|found| found == identity) {
            unlinkat(folder, name, AtFlags::empty())?;
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs::{self, Permissions};
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::os::unix::net::UnixListener;

        const CREATE: RuntimeFolder<'static> = RuntimeFolder {
            owner: None,
            create: true,
            create_ancestors: false,
            listeners: true,
            readable: false,
            writers: &[],
        };

        fn mode(path: &Path, mode: u32) {
            fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
        }

        #[test]
        fn only_a_private_folder_below_trusted_ones_opens() {
            let (_keep, base) = crate::testing::private_folder();
            let path = base.join("run");
            let (found, _) = open_runtime_folder(&path, CREATE).unwrap();
            assert_eq!(found, path);
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o700);
            mode(&path, 0o755);
            let error = open_runtime_folder(&path, RuntimeFolder::default()).unwrap_err();
            assert_eq!(error.to_string(), "runtime directory must have mode 0700");
            assert!(open_runtime_folder(&path, RuntimeFolder { readable: true, ..CREATE }).is_ok());
            mode(&path, 0o700);
            symlink(&path, base.join("link")).unwrap();
            assert!(open_runtime_folder(&base.join("link"), CREATE).is_err());
            assert!(open_runtime_folder(&base.join("link/below"), CREATE).is_err());
            mode(&base, 0o777);
            let error = open_runtime_folder(&path, CREATE).unwrap_err();
            assert!(matches!(error, RuntimeError::UntrustedAncestor(_, found) if found == base));
            mode(&base, 0o700);
            assert!(open_runtime_folder(Path::new("/"), CREATE).is_err());
        }

        #[test]
        fn only_a_stale_socket_is_removed() {
            let (_keep, base) = crate::testing::private_folder();
            let (path, fd) = open_runtime_folder(&base.join("run"), CREATE).unwrap();
            let fd = fd.as_fd();
            let lock = acquire_lifecycle_lock(fd, "s").unwrap();
            assert!(acquire_lifecycle_lock(fd, "s").is_err());
            drop(lock);
            acquire_lifecycle_lock(fd, "s").unwrap();
            let socket = path.join("s");
            let listener = UnixListener::bind(anchored_socket_path(fd, "s").unwrap()).unwrap();
            assert!(remove_stale_socket(&socket, fd, "s").is_err());
            let identity = socket_identity(fd, "s").unwrap();
            drop(listener);
            unlink_socket_if_same(fd, "s", (0, 0)).unwrap();
            assert_eq!(socket_identity(fd, "s").unwrap(), identity);
            remove_stale_socket(&socket, fd, "s").unwrap();
            assert!(!socket.exists());
            fs::write(&socket, "file").unwrap();
            assert!(remove_stale_socket(&socket, fd, "s").is_err());
            assert!(anchored_socket_path(fd, "a/b").is_err());
        }

        #[test]
        fn the_kernel_names_the_peer() {
            let (left, _right) = UnixStream::pair().unwrap();
            assert_eq!(peer_uid(&left).unwrap(), own_uid());
            assert!(peer_allowed(own_uid()) && !peer_allowed(own_uid() + 1));
            assert!(set_client_uid(Some(own_uid())).is_err() && set_client_uid(Some(0)).is_err());
        }
    }
}

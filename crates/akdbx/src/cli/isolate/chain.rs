//! Files of the desktop user and of root, opened part by part without following links.

use super::{Fault, Rights};
use crate::json::{self, Object, Value, json};
use crate::random;
use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

pub const FOLDER: OFlags =
    OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
/// Without waiting, should the name be a pipe.
pub const FILE: OFlags =
    OFlags::RDONLY.union(OFlags::NONBLOCK).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
pub const NEW_FILE: OFlags =
    OFlags::WRONLY.union(OFlags::CREATE).union(OFlags::EXCL).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
/// The size limit of a record, a trust file and the like.
pub const STATE_LIMIT: u64 = 64 * 1024;

type Result<T> = std::result::Result<T, Fault>;

pub fn is_file(info: &Stat) -> bool {
    FileType::from_raw_mode(info.st_mode) == FileType::RegularFile
}

pub fn is_folder(info: &Stat) -> bool {
    FileType::from_raw_mode(info.st_mode) == FileType::Directory
}

/// The permission bits, with the set-ID and sticky bits.
#[allow(clippy::unnecessary_cast)] // The mode has 16 bits on macOS.
pub fn permissions(info: &Stat) -> u32 {
    info.st_mode as u32 & 0o7777
}

/// A system error about a name.
fn about(name: impl AsRef<OsStr>) -> impl FnOnce(Errno) -> Fault {
    move |error| Fault::at(error.into(), name.as_ref())
}

pub struct Opened {
    pub path: PathBuf,
    pub fd: OwnedFd,
    pub info: Stat,
}

/// The open folders of an absolute path and its last part.
pub struct Chain {
    above: Vec<Opened>,
    leaf: Opened,
}

impl Chain {
    pub fn file(path: &Path) -> Result<Chain> {
        Chain::open(path, FILE)
    }

    pub fn folder(path: &Path) -> Result<Chain> {
        Chain::open(path, FOLDER)
    }

    fn open(path: &Path, last: OFlags) -> Result<Chain> {
        let mut parts = path.components();
        if parts.next() != Some(Component::RootDir) || parts.clone().any(|part| part == Component::ParentDir)
        {
            let path = path.display();
            return Err(Fault::Refused(format!(
                "{path}: use an absolute path without \".\" or \"..\" parts"
            )));
        }
        let fd = rustix::fs::openat(CWD, "/", FOLDER, Mode::empty()).map_err(about("/"))?;
        let mut leaf = Opened { path: "/".into(), info: rustix::fs::fstat(&fd)?, fd };
        let mut above = Vec::new();
        let mut parts = parts.peekable();
        while let Some(part) = parts.next() {
            let flags = if parts.peek().is_some() { FOLDER } else { last };
            let fd =
                rustix::fs::openat(&leaf.fd, part.as_os_str(), flags, Mode::empty()).map_err(|error| {
                    if matches!(error, Errno::LOOP | Errno::NOTDIR) {
                        let path = path.display();
                        return Fault::Refused(format!(
                            "{path}: a part of this path is a symbolic link or not a folder"
                        ));
                    }
                    about(part.as_os_str())(error)
                })?;
            let next = Opened { path: leaf.path.join(part), info: rustix::fs::fstat(&fd)?, fd };
            above.push(std::mem::replace(&mut leaf, next));
        }
        Ok(Chain { above, leaf })
    }

    pub fn leaf(&self) -> &Opened {
        &self.leaf
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.leaf.fd.as_fd()
    }

    /// The folder of the last part.
    pub fn parent(&self) -> Result<&Opened> {
        let missing = || Fault::Refused(format!("{} has no folder above it", self.leaf.path.display()));
        self.above.last().ok_or_else(missing)
    }

    /// The folders above the last part, without the root folder and without the last `skip` ones.
    pub fn folders(&self, skip: usize) -> &[Opened] {
        self.above.get(1..self.above.len().saturating_sub(skip)).unwrap_or_default()
    }
}

/// The names in an open folder.
pub fn names(folder: impl AsFd) -> Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(folder)? {
        let name = entry?.file_name().to_bytes().to_vec();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name));
        }
    }
    Ok(names)
}

/// The identity and mode of a name itself, not of the target of a link. `None` when it does not exist.
pub fn look(folder: impl AsFd, name: &OsStr) -> Result<Option<Stat>> {
    match rustix::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(info) => Ok(Some(info)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(about(name)(error)),
    }
}

pub fn open(folder: impl AsFd, name: &OsStr, flags: OFlags) -> Result<OwnedFd> {
    rustix::fs::openat(folder, name, flags, Mode::empty()).map_err(about(name))
}

pub fn make_folder(folder: impl AsFd, name: &OsStr, mode: u32) -> Result<()> {
    rustix::fs::mkdirat(folder, name, Mode::from_raw_mode(mode as _)).map_err(about(name))
}

fn missing(name: &OsStr) -> Fault {
    about(name)(Errno::NOENT)
}

/// Give a name in an open folder, and everything below it, to an account. Links are left alone.
pub fn chown_tree(
    rights: &dyn Rights,
    folder: BorrowedFd<'_>,
    name: &OsStr,
    uid: u32,
    gid: u32,
) -> Result<()> {
    let info = look(folder, name)?.ok_or_else(|| missing(name))?;
    if FileType::from_raw_mode(info.st_mode) == FileType::Symlink {
        return Ok(());
    }
    if (info.st_uid, info.st_gid) != (uid, gid) {
        rights.give_name(folder, name, uid, gid).map_err(|error| Fault::at(error, name))?;
    }
    if is_folder(&info) {
        let folder = open(folder, name, FOLDER)?;
        for child in names(&folder)? {
            chown_tree(rights, folder.as_fd(), &child, uid, gid)?;
        }
    }
    Ok(())
}

/// Remove a name in an open folder with everything below it, without following links.
pub fn remove_tree(folder: BorrowedFd<'_>, name: &OsStr) -> Result<()> {
    let Some(info) = look(folder, name)? else { return Ok(()) };
    let mut flags = AtFlags::empty();
    if is_folder(&info) {
        let inner = open(folder, name, FOLDER)?;
        for child in names(&inner)? {
            remove_tree(inner.as_fd(), &child)?;
        }
        flags = AtFlags::REMOVEDIR;
    }
    rustix::fs::unlinkat(folder, name, flags).map_err(about(name))
}

/// The group, mode and ACL of an open vault file, for [`put_vault_state`]. `acl` holds the POSIX entries, and
/// `macos_acl` the extended ACL of macOS.
pub fn vault_state(rights: &dyn Rights, fd: BorrowedFd<'_>, info: &Stat, macos: bool) -> Result<Object> {
    // A file system without ACLs has none to put back.
    let unsupported = |error: &io::Error| error.kind() == io::ErrorKind::Unsupported;
    let acl = if macos {
        Value::Null
    } else {
        match rights.posix_acl(fd) {
            Ok(entries) => entries.filter(|entries| !entries.is_empty()).map_or(Value::Null, |e| json!(e)),
            Err(error) if error.raw_os_error().is_none() => Value::Null,
            Err(error) => return Err(error.into()),
        }
    };
    let mut state = Object::new();
    state.insert("gid".into(), info.st_gid.into());
    state.insert("mode".into(), permissions(info).into());
    state.insert("acl".into(), acl);
    if macos {
        match rights.acl_state(fd) {
            Ok(acl) => drop(state.insert("macos_acl".into(), acl.into())),
            Err(error) if unsupported(&error) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(state)
}

/// Give an open vault file the group, mode and ACL that [`vault_state`] saw.
pub fn put_vault_state(rights: &dyn Rights, fd: BorrowedFd<'_>, state: &Object, macos: bool) -> Result<()> {
    let damaged = || Fault::other("ValueError", "the record has a damaged vault state");
    let number = |value: &Value| value.as_u64().and_then(|number| u32::try_from(number).ok());
    if let Some(gid) = state.get("gid").filter(|gid| !gid.is_null()) {
        rights.give(fd, None, Some(number(gid).ok_or_else(damaged)?))?;
    }
    let mode = state.get("mode").and_then(number).ok_or_else(damaged)?;
    if macos {
        if let Some(acl) = state.get("macos_acl") {
            rights.put_acl_state(fd, acl.as_str())?;
        }
    } else {
        let entry = |entry: &Value| {
            let [tag, perms, id] = entry.as_array()?.as_slice() else { return None };
            Some((u16::try_from(number(tag)?).ok()?, u16::try_from(number(perms)?).ok()?, number(id)?))
        };
        let entries = match state.get("acl").and_then(Value::as_array) {
            Some(entries) if !entries.is_empty() => {
                Some(entries.iter().map(entry).collect::<Option<Vec<_>>>().ok_or_else(damaged)?)
            }
            _ => None,
        };
        match rights.put_posix_acl(fd, entries.as_deref()) {
            Err(error) if error.kind() != io::ErrorKind::Unsupported => return Err(error.into()),
            _ => {}
        }
    }
    // After the ACL: the group bits of the mode are its mask (or the group entry), as they were.
    Ok(rustix::fs::fchmod(fd, Mode::from_raw_mode(mode as _))?)
}

/// Whose a copy is, and its mode.
#[derive(Clone, Copy)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// Put a new file in place under a name: the whole file or nothing.
///
/// The bytes go to a new private file beside the target; a rename then puts the complete file in place, and replaces
/// an earlier file of that name.
pub fn put_file(
    folder: BorrowedFd<'_>,
    name: &OsStr,
    prefix: &str,
    fill: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    // A short name: a long vault name must not make it too long.
    let temporary = format!("{prefix}{}", random::hex(8));
    let mode = Mode::RUSR | Mode::WUSR;
    let out = rustix::fs::openat(folder, &temporary, NEW_FILE, mode).map_err(about(&temporary))?;
    let result = fill(&mut File::from(out))
        .and_then(|()| rustix::fs::renameat(folder, &temporary, folder, name).map_err(about(name)));
    if result.is_err() {
        // It is gone when only the rename's answer was lost.
        let _ = rustix::fs::unlinkat(folder, &temporary, AtFlags::empty());
    }
    result
}

/// Copy an open regular file to a name in an open folder: the whole file or nothing. With a state the copy gets the
/// group, mode and ACL of the file that it replaces.
pub fn copy_file(
    rights: &dyn Rights,
    source: BorrowedFd<'_>,
    folder: BorrowedFd<'_>,
    name: &OsStr,
    owner: Owner,
    state: Option<(&Object, bool)>,
) -> Result<()> {
    if !is_file(&rustix::fs::fstat(source)?) {
        let name = name.to_string_lossy();
        return Err(Fault::Refused(format!("{name}: the source is not a regular file")));
    }
    let mut source = File::from(source.try_clone_to_owned()?);
    put_file(folder, name, ".akdbx-copy-", |out| {
        source.rewind()?;
        io::copy(&mut source, out)?;
        rights.give(out.as_fd(), Some(owner.uid), Some(owner.gid))?;
        rustix::fs::fchmod(&*out, Mode::from_raw_mode(owner.mode as _))?;
        if let Some((state, macos)) = state {
            put_vault_state(rights, out.as_fd(), state, macos)?;
        }
        Ok(rights.sync(out.as_fd())?)
    })?;
    Ok(rights.sync(folder)?)
}

/// Copy a file or folder between two open folders; the copies belong to an account, and links are left out. Files that
/// exist in the target stay unless `replace` is set.
pub fn copy_tree(
    rights: &dyn Rights,
    source: BorrowedFd<'_>,
    name: &OsStr,
    folder: BorrowedFd<'_>,
    (uid, gid): (u32, u32),
    replace: bool,
) -> Result<()> {
    let info = look(source, name)?.ok_or_else(|| missing(name))?;
    if is_file(&info) {
        if replace || look(folder, name)?.is_none() {
            let file = open(source, name, FILE)?;
            copy_file(rights, file.as_fd(), folder, name, Owner { uid, gid, mode: 0o600 }, None)?;
        }
    } else if is_folder(&info) {
        if look(folder, name)?.is_none() {
            make_folder(folder, name, 0o700)?;
        }
        let source = open(source, name, FOLDER)?;
        let target = open(folder, name, FOLDER)?;
        rights.give(target.as_fd(), Some(uid), Some(gid))?;
        for child in names(&source)? {
            copy_tree(rights, source.as_fd(), &child, target.as_fd(), (uid, gid), replace)?;
        }
    }
    Ok(())
}

pub fn digest(fd: BorrowedFd<'_>) -> Result<[u8; 32]> {
    let mut file = File::from(fd.try_clone_to_owned()?);
    file.rewind()?;
    let mut digest = Sha256::new();
    let mut chunk = vec![0; 1 << 16];
    loop {
        match file.read(&mut chunk)? {
            0 => return Ok(digest.finalize().into()),
            size => digest.update(&chunk[..size]),
        }
    }
}

/// `NAME.before-akdbx-undo-STAMP.kdbx` for a vault that is kept aside. A long name is cut to fit 255 bytes.
pub fn aside_name(vault: &Path, stamp: &str) -> OsString {
    let suffix = vault.extension().map(|suffix| [b".", suffix.as_bytes()].concat()).unwrap_or_default();
    let tail = [format!(".before-akdbx-undo-{stamp}").as_bytes(), &suffix].concat();
    let stem = vault.file_stem().unwrap_or_default().as_bytes();
    let mut stem = &stem[..stem.len().min(255_usize.saturating_sub(tail.len()))];
    // Cut at a whole character.
    if let Err(error) = std::str::from_utf8(stem) {
        stem = &stem[..error.valid_up_to()];
    }
    OsString::from_vec([stem, &tail].concat())
}

/// A time and a random part for a new name that no earlier run used.
pub fn stamp() -> String {
    format!("{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%SZ"), random::hex(3))
}

fn beside(vault_name: &OsStr, rest: &str) -> Vec<u8> {
    [b".", vault_name.as_bytes(), rest.as_bytes()].concat()
}

/// Whether a name is one of akdbx's own files of a vault.
pub fn is_own_file(vault_name: &OsStr, name: &OsStr) -> bool {
    name.as_bytes().starts_with(&beside(vault_name, ".akdbx"))
}

/// The snapshot locator of a vault.
pub fn admission_name(vault_name: &OsStr) -> OsString {
    OsString::from_vec(beside(vault_name, ".akdbx-admission.json"))
}

/// Whether a name is a merge record or the snapshot locator of a vault, which go with a copy of the vault.
pub fn is_recovery_file(vault_name: &OsStr, name: &OsStr) -> bool {
    name.as_bytes().starts_with(&beside(vault_name, ".akdbx-merge-")) || name == admission_name(vault_name)
}

/// Whether a name is an encrypted backup that a save wrote beside a vault.
pub fn is_backup_file(vault_name: &OsStr, name: &OsStr) -> bool {
    name.as_bytes().starts_with(&beside(vault_name, ".akdbx-backup-"))
}

/// The bytes of a small regular file of an account. `None` when it does not exist.
pub fn read_small(path: &Path, uid: u32, whose: &str) -> Result<Option<Vec<u8>>> {
    let chain = match Chain::file(path) {
        Err(error) if error.is_missing() => return Ok(None),
        chain => chain?,
    };
    let info = chain.leaf().info;
    if !is_file(&info) || info.st_uid != uid || info.st_size as u64 > STATE_LIMIT {
        return Err(Fault::Refused(format!("{} is not a small regular file of its {whose}", path.display())));
    }
    let mut data = Vec::new();
    File::from(chain.leaf.fd).take(STATE_LIMIT + 1).read_to_end(&mut data)?;
    Ok(Some(data))
}

/// A small JSON object from a regular file of an account. `None` when it does not exist.
pub fn read_private_json(path: &Path, uid: u32) -> Result<Option<Object>> {
    let Some(data) = read_small(path, uid, "user")? else { return Ok(None) };
    match serde_json::from_slice(&data) {
        Ok(Value::Object(value)) => Ok(Some(value)),
        Ok(_) => Err(Fault::Refused(format!("{} does not hold a JSON object", path.display()))),
        Err(error) => Err(Fault::other("JSONDecodeError", error.to_string())),
    }
}

/// Create a folder and those above it, all readable by everyone.
pub fn make_folders(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o755).create(path).map_err(|error| Fault::at(error, path))
}

/// Write a root-owned file by a private temporary file and a rename.
pub fn write_root_file(rights: &dyn Rights, path: &Path, text: &str, mode: u32) -> Result<()> {
    let folder_path = path.parent().unwrap_or(path);
    make_folders(folder_path)?;
    let folder = rustix::fs::openat(CWD, folder_path, FOLDER, Mode::empty()).map_err(about(folder_path))?;
    let name = path.file_name().unwrap_or_default();
    let temporary = OsString::from_vec([b".", name.as_bytes(), b".tmp"].concat());
    let shown = folder_path.join(&temporary);
    match rustix::fs::unlinkat(&folder, &temporary, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(error) => return Err(about(shown)(error)),
    }
    let private = Mode::RUSR | Mode::WUSR;
    let file = rustix::fs::openat(&folder, &temporary, NEW_FILE, private).map_err(about(&shown))?;
    let mut file = File::from(file);
    file.write_all(text.as_bytes())?;
    rustix::fs::fchmod(&file, Mode::from_raw_mode(mode as _))?;
    rights.sync(file.as_fd())?;
    rustix::fs::renameat(&folder, &temporary, &folder, name).map_err(about(shown))?;
    Ok(rights.sync(folder.as_fd())?)
}

/// The text of a file of root. `None` when it does not exist.
pub fn read_text(path: &Path) -> Result<Option<String>> {
    match std::fs::read(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Fault::at(error, path)),
        Ok(data) => {
            let text = String::from_utf8(data)
                .map_err(|error| Fault::other("UnicodeDecodeError", error.to_string()));
            text.map(Some)
        }
    }
}

/// Whether a path names something, also a link without a target.
pub fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

pub fn indented(value: &Value) -> String {
    json::indented(value, 2) + "\n"
}

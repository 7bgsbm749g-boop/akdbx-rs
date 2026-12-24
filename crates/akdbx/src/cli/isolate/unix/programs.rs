//! The installed programs: in a folder that only root can change.
//!
//! The programs of a wheel go into a new folder beside the target, which a rename then puts in place: an interrupted
//! run leaves the earlier programs or the new ones, never a part of them.

use super::chain::{
    FILE, FOLDER, NEW_FILE, is_file, is_folder, look, make_folder, names, open, permissions, remove_tree,
};
use super::wheel::{self, PROGRAMS, Platform, WHEEL_LIMIT, Wheel};
use super::{Fault, Result, Rights, System, refused};
use crate::random;
use rustix::fs::{CWD, Mode, RenameFlags, Stat};
use rustix::io::Errno;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

/// The start of the name of a folder that an installation makes and moves into place, or moves away.
const TEMPORARY: &str = ".venv-";

/// Open the folder that holds an account's programs. Every folder from the root on must belong to root and be
/// writable by root only: another user could exchange the programs otherwise. `None` when it does not exist and
/// `create` is not set.
fn root_folder(system: &System, path: &Path, create: bool) -> Result<Option<OwnedFd>> {
    let mut fd = rustix::fs::openat(CWD, "/", FOLDER, Mode::empty())?;
    let mut current = PathBuf::from("/");
    let check = |fd: &OwnedFd, current: &Path| -> Result<()> {
        if current.starts_with(&system.paths.root) && !is_roots(system, &rustix::fs::fstat(fd)?) {
            let folder = current.display();
            return refused(format!("{folder} must belong to root and be writable by root only"));
        }
        Ok(())
    };
    check(&fd, &current)?;
    for part in path.components().filter(|part| matches!(part, Component::Normal(_))) {
        let part = part.as_os_str();
        let next = current.join(part);
        let mut made = false;
        if look(&fd, part)?.is_none() {
            if !create {
                return Ok(None);
            }
            make_folder(&fd, part, 0o755)?;
            made = true;
        }
        fd = rustix::fs::openat(&fd, part, FOLDER, Mode::empty()).map_err(|error| match error {
            Errno::LOOP | Errno::NOTDIR => Fault::Refused(format!(
                "{}: a part of this path is a symbolic link or not a folder",
                next.display()
            )),
            error => Fault::at(error.into(), &next),
        })?;
        if made {
            rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o755))?;
        }
        current = next;
        check(&fd, &current)?;
    }
    Ok(Some(fd))
}

fn is_roots(system: &System, info: &Stat) -> bool {
    info.st_uid == system.root_uid && permissions(info) & 0o022 == 0
}

fn parts(venv: &Path) -> (&Path, &OsStr) {
    (venv.parent().unwrap_or(venv), venv.file_name().unwrap_or_default())
}

/// Whether the folder holds a complete installation: only the programs, which root alone can change. A folder that an
/// installation may not replace is refused.
pub fn is_complete(system: &System, venv: &Path) -> Result<bool> {
    let (parent, name) = parts(venv);
    let Some(parent) = root_folder(system, parent, false)? else { return Ok(false) };
    let Some(info) = look(&parent, name)? else { return Ok(false) };
    replaceable(system, venv, &info)?;
    let folder = open(&parent, name, FOLDER)?;
    let bin = match look(&folder, "bin".as_ref())? {
        Some(info) if is_folder(&info) => open(&folder, "bin".as_ref(), FOLDER)?,
        _ => return Ok(false),
    };
    let safe = |fd: &OwnedFd| -> Result<bool> { Ok(is_roots(system, &rustix::fs::fstat(fd)?)) };
    // An environment of another kind holds more than the programs.
    let mut found = names(&bin)?;
    found.sort();
    if !safe(&folder)? || !safe(&bin)? || names(&folder)? != ["bin"] || found != PROGRAMS {
        return Ok(false);
    }
    for program in PROGRAMS {
        let info = look(&bin, program.as_ref())?;
        if !info.is_some_and(|info| is_file(&info) && is_roots(system, &info) && permissions(&info) == 0o755)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn replaceable(system: &System, venv: &Path, info: &Stat) -> Result<()> {
    if is_folder(info) && info.st_uid == system.root_uid {
        return Ok(());
    }
    refused(format!("{} exists and is not a folder of root: remove it, then run this again", venv.display()))
}

/// Put the programs in place of the folder, whatever it holds now.
pub fn install(system: &System, venv: &Path, wheel: &Wheel) -> Result<()> {
    let (folder, name) = parts(venv);
    let missing = || Fault::Refused(format!("{} does not exist", folder.display()));
    let parent = root_folder(system, folder, true)?.ok_or_else(missing)?;
    let parent = parent.as_fd();
    // What an interrupted run left. Only root can make names in this folder.
    for left in
        names(parent)?.iter().filter(|left| left.to_str().is_some_and(|name| name.starts_with(TEMPORARY)))
    {
        remove_tree(parent, left)?;
    }
    let new = format!("{TEMPORARY}new-{}", random::hex(8));
    let new: &OsStr = new.as_ref();
    let result = write_programs(system.rights, parent, new, wheel).and_then(|()| {
        match look(parent, name)? {
            None => rename(parent, new, name)?,
            Some(info) => {
                replaceable(system, venv, &info)?;
                exchange(parent, new, name)?;
            }
        }
        Ok(system.rights.sync(parent)?)
    });
    // The new folder after a failure, else the earlier one.
    let removed = remove_tree(parent, new);
    result.and(removed)
}

fn write_programs(rights: &dyn Rights, parent: BorrowedFd<'_>, name: &OsStr, wheel: &Wheel) -> Result<()> {
    make_folder(parent, name, 0o700)?;
    let folder = open(parent, name, FOLDER)?;
    make_folder(&folder, "bin".as_ref(), 0o700)?;
    let bin = open(&folder, "bin".as_ref(), FOLDER)?;
    let mode = Mode::from_raw_mode(0o755);
    for (program, content) in PROGRAMS.iter().zip(&wheel.programs) {
        let private = Mode::RUSR | Mode::WUSR;
        let file = rustix::fs::openat(&bin, *program, NEW_FILE, private)
            .map_err(|error| Fault::at(error.into(), program))?;
        let mut file = File::from(file);
        file.write_all(content)?;
        rustix::fs::fchmod(&file, mode)?;
        rights.sync(file.as_fd())?;
    }
    for fd in [&bin, &folder] {
        rustix::fs::fchmod(fd, mode)?;
        rights.sync(fd.as_fd())?;
    }
    Ok(())
}

fn rename(parent: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> Result<()> {
    rustix::fs::renameat(parent, from, parent, to).map_err(|error| Fault::at(error.into(), from))
}

/// Give two folders each other's names in one step. A file system that cannot do this gets two renames: a run that is
/// interrupted between them leaves no programs, and the next run installs them again.
fn exchange(parent: BorrowedFd<'_>, new: &OsStr, current: &OsStr) -> Result<()> {
    match rustix::fs::renameat_with(parent, new, parent, current, RenameFlags::EXCHANGE) {
        Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => {}
        result => return result.map_err(|error| Fault::at(error.into(), new)),
    }
    let old = format!("{TEMPORARY}old-{}", random::hex(8));
    let old: &OsStr = old.as_ref();
    rename(parent, current, old)?;
    if let Err(error) = rename(parent, new, current) {
        // The earlier programs stay in use.
        rename(parent, old, current)?;
        return Err(error);
    }
    remove_tree(parent, old)
}

/// Read the wheel that the administrator named.
pub fn read_wheel(path: &Path, platform: Platform) -> Result<Wheel> {
    let shown = path.display().to_string();
    if !path.is_file() {
        return refused(format!("{shown} is not a file"));
    }
    let file = rustix::fs::openat(CWD, path, FILE.difference(rustix::fs::OFlags::NOFOLLOW), Mode::empty());
    let file = File::from(file.map_err(|error| Fault::at(error.into(), path))?);
    let mut data = Vec::new();
    file.take(WHEEL_LIMIT as u64 + 1).read_to_end(&mut data)?;
    wheel::named(&shown, &path.file_name().unwrap_or_default().to_string_lossy(), &data, platform)
}

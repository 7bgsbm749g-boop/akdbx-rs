//! The programs of a release: from its wheel into a folder that only root can change.
//!
//! The wheel holds complete programs, so nothing of it runs during the installation. The programs go into a new folder
//! beside the target, which a rename then puts in place: an interrupted run leaves the earlier programs or the new
//! ones, never a part of them.

use super::chain::{
    FILE, FOLDER, NEW_FILE, is_file, is_folder, look, make_folder, names, open, permissions, remove_tree,
};
use super::{Fault, Rights, System};
use crate::VERSION;
use crate::random;
use crate::versions::sha256_hex;
use crate::zip::Archive;
use rustix::fs::{CWD, Mode, RenameFlags, Stat};
use rustix::io::Errno;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

pub const PROGRAMS: [&str; 3] = ["akdbx", "akdbx-browser-import", "akdbx-extension-host"];
pub const WHEEL_LIMIT: usize = 64 * 1024 * 1024;
const SUMS_LIMIT: usize = 64 * 1024;
const PROGRAM_LIMIT: u64 = 256 * 1024 * 1024;
const RELEASES: &str = "https://github.com/7bgsbm749g-boop/akdbx/releases/download";
const TIMEOUT: Duration = Duration::from_secs(60);
const REDIRECTS: usize = 10;
/// The start of the name of a folder that an installation makes and moves into place, or moves away.
const TEMPORARY: &str = ".venv-";

type Result<T> = std::result::Result<T, Fault>;

fn refused<T>(message: String) -> Result<T> {
    Err(Fault::Refused(message))
}

/// The programs of a wheel, in the order of [`PROGRAMS`].
pub struct Wheel {
    pub version: String,
    programs: Vec<Vec<u8>>,
}

/// The platform of this computer in the name of a release wheel.
pub fn platform_tag(macos: bool) -> String {
    let arch = match std::env::consts::ARCH {
        "aarch64" if macos => "arm64",
        arch => arch,
    };
    if macos { format!("macosx_11_0_{arch}") } else { format!("manylinux_2_17_{arch}") }
}

/// Whether the programs of a wheel with this file name run on this computer.
fn is_for_this_platform(name: &str, macos: bool) -> bool {
    let own = platform_tag(macos);
    let (system, arch) = if macos {
        ("macosx_", &own["macosx_11_0_".len()..])
    } else {
        ("linux_", &own["manylinux_2_17_".len()..])
    };
    let tags = name.strip_suffix(".whl").and_then(|name| name.rsplit('-').next()).unwrap_or_default();
    // A wheel that was built on this computer names only the system.
    tags.split('.').any(|tag| {
        (tag.starts_with(system) || !macos && tag.starts_with("manylinux"))
            && (tag.ends_with(&format!("_{arch}")) || macos && tag.ends_with("_universal2"))
    })
}

/// Read a wheel completely. An error says what is wrong with it.
pub fn read(name: &str, data: &[u8], macos: bool) -> std::result::Result<Wheel, String> {
    if !is_for_this_platform(name, macos) {
        return Err(format!(
            "its name is not that of an akdbx wheel for this computer (akdbx-VERSION-py3-none-{}.whl)",
            platform_tag(macos)
        ));
    }
    let archive = Archive::open(data).ok_or("it is not a valid wheel")?;
    let only = |wanted: &dyn Fn(&str) -> bool| {
        let mut found = archive.entries.iter().filter(|entry| wanted(&entry.name));
        found.next().filter(|_| found.next().is_none())
    };
    let metadata = |name: &str| {
        let folder = name.strip_suffix(".dist-info/METADATA").and_then(|name| name.strip_prefix("akdbx-"));
        folder.is_some_and(|version| !version.is_empty() && !version.contains('/'))
    };
    let text =
        only(&metadata).filter(|entry| entry.size <= PROGRAM_LIMIT).and_then(|entry| archive.read(entry));
    let text = text.ok_or("it has no single METADATA file of akdbx")?;
    let text = String::from_utf8_lossy(&text[..text.len().min(65536)]);
    let version = text.lines().find_map(|line| line.strip_prefix("Version:")?.split_whitespace().next());
    let version = version.ok_or("its METADATA names no version")?.to_owned();
    let program = |name: &&str| {
        let path = format!("akdbx-{version}.data/scripts/{name}");
        let entry = only(&|name| name == path).filter(|entry| (1..=PROGRAM_LIMIT).contains(&entry.size));
        entry.and_then(|entry| archive.read(entry)).ok_or_else(|| format!("it has no usable program {path}"))
    };
    let programs = PROGRAMS.iter().map(program).collect::<std::result::Result<_, _>>()?;
    Ok(Wheel { version, programs })
}

/// The release wheel of this version, checked against the SHA256SUMS of the release.
pub fn release(system: &System) -> Result<Wheel> {
    let name = format!("akdbx-{VERSION}-py3-none-{}.whl", platform_tag(system.macos));
    let sums = (system.fetch)(&format!("{RELEASES}/v{VERSION}/SHA256SUMS"), SUMS_LIMIT)?;
    let sums =
        String::from_utf8(sums).map_err(|error| Fault::other("UnicodeDecodeError", error.to_string()))?;
    let expected = sums.lines().find_map(|line| match line.split_whitespace().collect::<Vec<_>>()[..] {
        [sum, file] if file.trim_start_matches('*') == name => Some(sum),
        _ => None,
    });
    let is_sum = |sum: &&str| sum.len() == 64 && sum.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    let Some(expected) = expected.filter(is_sum) else {
        return refused(format!("the release SHA256SUMS of {VERSION} names no {name}"));
    };
    let data = (system.fetch)(&format!("{RELEASES}/v{VERSION}/{name}"), WHEEL_LIMIT)?;
    if sha256_hex(&data) != expected {
        return refused(format!(
            "the downloaded {name} does not match the release SHA256SUMS; nothing was installed"
        ));
    }
    let wheel = read(&name, &data, system.macos);
    wheel.or_else(|problem| refused(format!("the downloaded {name} cannot be installed: {problem}")))
}

/// Download a file over HTTPS. A redirect can lead to another host, but never to a plain connection.
pub fn fetch(url: &str, limit: usize) -> Result<Vec<u8>> {
    let failed = |problem: String| Fault::other("URLError", format!("cannot download {url}: {problem}"));
    let mut address = url.to_owned();
    for _ in 0..=REDIRECTS {
        let answer = crate::firefox_signing::get(&address, TIMEOUT, limit);
        let answer = answer.ok_or_else(|| failed("no complete answer".to_owned()))?;
        match (answer.status, answer.location) {
            (200, _) => return Ok(answer.body),
            (301 | 302 | 303 | 307 | 308, Some(location)) if location.starts_with("https://") => {
                address = location;
            }
            (status, _) => return Err(failed(format!("HTTP status {status}"))),
        }
    }
    Err(failed("too many redirects".to_owned()))
}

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

/// The bytes of a wheel that the administrator named.
pub fn read_file(path: &Path, macos: bool) -> Result<Wheel> {
    use std::io::Read;
    let shown = path.display();
    if !path.is_file() {
        return refused(format!("{shown} is not a file"));
    }
    let file = rustix::fs::openat(CWD, path, FILE.difference(rustix::fs::OFlags::NOFOLLOW), Mode::empty());
    let file = File::from(file.map_err(|error| Fault::at(error.into(), path))?);
    let mut data = Vec::new();
    file.take(WHEEL_LIMIT as u64 + 1).read_to_end(&mut data)?;
    if data.len() > WHEEL_LIMIT {
        return refused(format!("{shown} is larger than expected"));
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    read(&name, &data, macos).or_else(|problem| refused(format!("{shown} cannot be installed: {problem}")))
}

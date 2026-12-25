//! A browser starts a native messaging host by the path of a program and chooses the arguments itself. The programs
//! of this crate therefore have a path of their own, and each one starts the `akdbx` in its own folder in one role.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs, io};

#[cfg(windows)]
mod windows;

/// Run the `akdbx` next to this program with the role as its first argument, then this program's own arguments.
/// Gives the exit status for this process.
pub fn run(role: &str) -> i32 {
    let failed = |problem: io::Error| {
        eprintln!("akdbx could not be started: {problem}");
        1
    };
    match neighbour() {
        Ok(program) => {
            let mut words = vec![OsString::from(role)];
            words.extend(env::args_os().skip(1));
            start(Command::new(program).args(words)).unwrap_or_else(failed)
        }
        Err(error) => failed(error),
    }
}

/// `akdbx` in the folder of this program's real file. PATH has no say: another user or folder could supply it.
fn neighbour() -> io::Result<PathBuf> {
    let own = plain(fs::canonicalize(env::current_exe()?)?);
    Ok(own.with_file_name(format!("akdbx{}", env::consts::EXE_SUFFIX)))
}

/// A Windows path without its `\\?\` prefix. The started program records its own path in files that `cmd.exe` and
/// browsers read, and these do not accept the prefix.
fn plain(path: PathBuf) -> PathBuf {
    let short = path.to_str().and_then(|text| {
        let rest = text.strip_prefix(r"\\?\")?;
        match rest.strip_prefix(r"UNC\") {
            Some(share) => Some(format!(r"\\{share}")),
            None => Some(rest.to_owned()),
        }
    });
    short.filter(|short| Path::new(short).is_absolute()).map_or(path, PathBuf::from)
}

/// The program takes the place of this process, so signals, the process ID and the status are its own.
#[cfg(unix)]
fn start(command: &mut Command) -> io::Result<i32> {
    use std::os::unix::process::CommandExt;
    Err(command.exec())
}

#[cfg(windows)]
use windows::start;

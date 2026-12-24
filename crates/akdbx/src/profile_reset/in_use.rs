//! Whether a browser has a profile open.

use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};

/// Why a profile counts as open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InUse {
    /// False when a browser only may have it open.
    pub certain: bool,
    pub reason: String,
}

fn certain(reason: String) -> Option<InUse> {
    Some(InUse { certain: true, reason })
}

fn maybe(reason: String) -> Option<InUse> {
    Some(InUse { certain: false, reason })
}

#[cfg(unix)]
fn process_runs(pid: u32) -> bool {
    use rustix::process::{Pid, test_kill_process};
    // Number 0 stands for this process group, which runs.
    let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else { return true };
    test_kill_process(pid) != Err(rustix::io::Errno::SRCH)
}

/// There is no harmless check of a process number here, so it may run.
#[cfg(not(unix))]
fn process_runs(_pid: u32) -> bool {
    true
}

#[cfg(unix)]
fn host_name() -> Option<String> {
    rustix::system::uname().nodename().to_str().ok().map(str::to_owned)
}

#[cfg(not(unix))]
fn host_name() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

/// The profile folder that a command line names.
fn profile_argument(arguments: &[String]) -> impl Iterator<Item = &str> {
    arguments.iter().enumerate().filter_map(|(index, argument)| {
        if let Some(folder) = argument.strip_prefix("--user-data-dir=") {
            return Some(folder);
        }
        if argument == "-profile" || argument == "--profile" {
            return arguments.get(index + 1).map(String::as_str);
        }
        argument.strip_prefix("-profile=").or_else(|| argument.strip_prefix("--profile="))
    })
}

/// Linux: a process that was started with this folder as its profile.
fn process_with(profile: &Path) -> Option<u32> {
    let wanted: Vec<PathBuf> =
        [Some(profile.to_owned()), profile.canonicalize().ok()].into_iter().flatten().collect();
    for item in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = item.file_name().to_str().and_then(|name| name.parse::<u32>().ok()) else { continue };
        if pid == std::process::id() {
            continue;
        }
        let Ok(line) = fs::read(item.path().join("cmdline")) else { continue };
        let line = String::from_utf8_lossy(&line);
        let arguments: Vec<String> = line.split('\0').map(str::to_owned).collect();
        let names_it = |folder: &str| {
            let is_wanted = |path: &Path| wanted.iter().any(|wanted| wanted == path);
            !folder.is_empty()
                && (is_wanted(Path::new(folder.trim_end_matches(['/', '\\'])))
                    || Path::new(folder).canonicalize().is_ok_and(|path| is_wanted(&path)))
        };
        if profile_argument(&arguments).any(names_it) {
            return Some(pid);
        }
    }
    None
}

/// The host and process that a symbolic link names: `host-pid`, or `address:+pid`.
fn lock_holder(target: &str) -> Option<(String, u32)> {
    let pattern = Regex::new(r"\A(.*?)[-:]\+?([0-9]+)\n?\z").expect("a valid pattern");
    let parts = pattern.captures(target)?;
    Some((parts[1].to_owned(), parts[2].parse().ok()?))
}

#[cfg(unix)]
fn check_lock_file(path: &Path, name: &str) -> Option<InUse> {
    use rustix::fs::{FlockOperation, fcntl_lock};
    if name != ".parentlock" {
        // The names of Windows, left behind on this disk.
        return None;
    }
    let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(path) else {
        return maybe(format!("{name} could not be checked"));
    };
    let locked = fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive)
        .and_then(|()| fcntl_lock(&file, FlockOperation::NonBlockingUnlock));
    if locked.is_err() { certain(format!("{name} is locked by a running browser")) } else { None }
}

#[cfg(not(unix))]
fn check_lock_file(path: &Path, name: &str) -> Option<InUse> {
    use std::io::ErrorKind;
    match fs::OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) => None,
        // The browser shares its lock file with nobody.
        Err(error)
            if error.kind() == ErrorKind::PermissionDenied
                || matches!(error.raw_os_error(), Some(32 | 33)) =>
        {
            certain(format!("{name} is held by a running browser"))
        }
        Err(_) => maybe(format!("{name} could not be checked")),
    }
}

/// Why a browser has, or may have, the profile open. `None` when it is free.
///
/// Linux: the process list. Everywhere: the lock files of the browsers. A symbolic link names host and process
/// (Chromium `SingletonLock`, Firefox `lock`); a stale one (a dead process of this host) is ignored. Firefox's
/// `.parentlock` holds a record lock on POSIX systems. On Windows `parent.lock` (Firefox) and `lockfile`
/// (Chromium) cannot be opened while the browser runs.
pub fn profile_in_use(profile: &Path) -> Option<InUse> {
    if let Some(pid) = process_with(profile) {
        return certain(format!("a browser process (pid {pid}) has the profile open"));
    }
    for name in ["SingletonLock", "lock"] {
        let link = profile.join(name);
        if link.symlink_metadata().is_err() {
            continue;
        }
        let holder = fs::read_link(&link).ok().and_then(|target| lock_holder(&target.to_string_lossy()));
        let Some((host, pid)) = holder else { return maybe(format!("{name} exists")) };
        if name != "lock" && host_name().is_none_or(|own| own != host) {
            return maybe(format!("{name} names another host"));
        }
        if process_runs(pid) {
            return certain(format!("{name} names a running process (pid {pid})"));
        }
    }
    [".parentlock", "parent.lock", "lockfile"].into_iter().find_map(|name| {
        let path = profile.join(name);
        if path.is_file() { check_lock_file(&path, name) } else { None }
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testing::private_folder;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    #[test]
    fn links_name_their_holder() {
        assert_eq!(lock_holder("my-host-12"), Some(("my-host".into(), 12)));
        assert_eq!(lock_holder("127.0.1.1:+4242"), Some(("127.0.1.1".into(), 4242)));
        assert_eq!(lock_holder("host"), None);
        assert_eq!(lock_holder("host-"), None);
    }

    #[test]
    fn locks_of_running_browsers_are_found() {
        let (_keep, base) = private_folder();
        assert_eq!(profile_in_use(&base), None);
        let own = std::process::id();
        let host = host_name().unwrap();
        let mut ended = Command::new("true").spawn().unwrap();
        ended.wait().unwrap();
        let running = |name: &str| format!("{name} names a running process (pid {own})");
        for (name, target, wanted) in [
            ("SingletonLock", format!("{host}-{own}"), Some((true, running("SingletonLock")))),
            ("SingletonLock", format!("{host}-{}", ended.id()), None),
            ("SingletonLock", "otherhost-1".into(), Some((false, "SingletonLock names another host".into()))),
            ("SingletonLock", "strange".into(), Some((false, "SingletonLock exists".into()))),
            ("lock", format!("127.0.0.1:+{own}"), Some((true, running("lock")))),
            ("lock", format!("127.0.0.1:+{}", ended.id()), None),
        ] {
            symlink(&target, base.join(name)).unwrap();
            let found = profile_in_use(&base).map(|found| (found.certain, found.reason));
            assert_eq!(found, wanted, "{target}");
            fs::remove_file(base.join(name)).unwrap();
        }
        fs::write(base.join("parent.lock"), "").unwrap();
        fs::write(base.join(".parentlock"), "").unwrap();
        assert_eq!(profile_in_use(&base), None);
    }

    #[test]
    fn a_process_with_the_profile_is_found() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let (_keep, base) = private_folder();
        for argument in
            [format!("--user-data-dir={}/", base.display()), format!("-profile={}", base.display())]
        {
            // The shell keeps the argument and waits for its child.
            let mut process = Command::new("sh")
                .args(["-c", "read line", "sh", &argument])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let start = std::time::Instant::now();
            let mut found = None;
            while found.is_none() && start.elapsed().as_secs() < 10 {
                found = process_with(&base);
            }
            process.kill().unwrap();
            process.wait().unwrap();
            assert_eq!(found, Some(process.id()), "{argument}");
        }
    }
}

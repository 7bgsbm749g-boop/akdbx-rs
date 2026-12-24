//! Paths as a person or a service writes them. None of these functions reads the file system, except for the
//! current folder and a user's home.

#[cfg(unix)]
use crate::users;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// A path without `.` parts, repeated separators and a separator at the end. The empty path is `.`.
#[cfg(unix)]
pub fn clean(value: &OsStr) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let bytes = value.as_bytes();
    // Exactly two separators at the start have a meaning of their own.
    let root: &[u8] = match bytes.iter().take_while(|byte| **byte == b'/').count() {
        0 => b"",
        2 => b"//",
        _ => b"/",
    };
    let parts: Vec<&[u8]> =
        bytes.split(|byte| *byte == b'/').filter(|part| !part.is_empty() && *part != b".").collect();
    let path = [root, &parts.join(&b'/')].concat();
    PathBuf::from(OsStr::from_bytes(if path.is_empty() { b"." } else { &path }))
}

#[cfg(not(unix))]
pub fn clean(value: &OsStr) -> PathBuf {
    let path: PathBuf = Path::new(value).components().collect();
    if path.as_os_str().is_empty() { PathBuf::from(".") } else { path }
}

/// The user's home folder.
#[cfg(unix)]
pub fn home() -> Option<PathBuf> {
    let set = std::env::var_os("HOME").filter(|home| !home.is_empty());
    set.map(PathBuf::from).or_else(|| user_home(None))
}

#[cfg(windows)]
pub fn home() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").filter(|home| !home.is_empty()).map(PathBuf::from)
}

/// The home folder of an account, from the user database; of the own account without a name.
#[cfg(unix)]
pub fn user_home(name: Option<&str>) -> Option<PathBuf> {
    let key = name.map_or(users::Key::Uid(crate::runtime::own_uid()), users::Key::Name);
    users::by(key).map(|user| user.home)
}

/// The home folder of an account: beside the own one, when that has the name of the own account.
#[cfg(windows)]
pub fn user_home(name: Option<&str>) -> Option<PathBuf> {
    let own = home()?;
    let user = std::env::var_os("USERNAME");
    match name {
        Some(name) if user.as_deref() != Some(OsStr::new(name)) => {
            (user.as_deref() == own.file_name()).then(|| own.with_file_name(name))
        }
        _ => Some(own),
    }
}

/// Put the home folder in place of `~` or `~name` at the start of a path. Without one the path stays.
pub fn expand_user(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts = path.components();
    let Some(Component::Normal(first)) = parts.next() else { return path.to_owned() };
    let Some(name) = first.to_str().and_then(|first| first.strip_prefix('~')) else { return path.to_owned() };
    let home = if name.is_empty() { home() } else { user_home(Some(name)) };
    home.map_or_else(|| path.to_owned(), |home| home.join(parts.as_path()))
}

/// The folder of akdbx's own settings of this user.
pub fn config_folder() -> PathBuf {
    let set = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    let home = || home().unwrap_or_else(|| PathBuf::from("~"));
    let base = if cfg!(windows) {
        set("LOCALAPPDATA").unwrap_or_else(|| home().join("AppData/Local"))
    } else {
        set("XDG_CONFIG_HOME").unwrap_or_else(|| home().join(".config"))
    };
    base.join("akdbx")
}

/// The absolute path, with `..` parts resolved by name only. Without a current folder the path stays.
pub fn absolute(path: &Path) -> PathBuf {
    crate::runtime::absolute(path).unwrap_or_else(|_| path.to_owned())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_clean_path_keeps_its_parts_and_its_root() {
        for (given, clean_path) in [
            ("", "."),
            ("./a//b/./c/", "a/b/c"),
            ("/", "/"),
            ("//a", "//a"),
            ("///a/", "/a"),
            ("a/../b", "a/../b"),
        ] {
            assert_eq!(clean(OsStr::new(given)).as_os_str(), clean_path, "{given:?}");
        }
    }

    #[test]
    fn a_tilde_at_the_start_is_a_home_folder() {
        let own = home().unwrap();
        assert_eq!(expand_user(Path::new("~")), own);
        assert_eq!(expand_user(Path::new("~/a/b")), own.join("a/b"));
        assert_eq!(expand_user(Path::new("~root/a")), user_home(Some("root")).unwrap().join("a"));
        for path in ["/~/a", "a/~", "./~", "~no-such-account/a"] {
            assert_eq!(expand_user(Path::new(path)), Path::new(path));
        }
    }
}

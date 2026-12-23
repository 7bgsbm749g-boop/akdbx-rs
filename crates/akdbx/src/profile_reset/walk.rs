//! Which files of a profile a reset looks at, and what each of them belongs to.

use super::{At, Browser, ResetError, name_of};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Ends of the names that a run leaves behind when it is cut short.
pub const TEMPORARY: &str = ".akdbx-reset";
pub const FRESH: &str = ".akdbx-new";
pub const OLD: &str = ".akdbx-old";

/// The user's own data and settings, which no site can read: never changed, never counted against a clean result.
struct Kept {
    files: &'static [&'static str],
    folders: &'static [&'static str],
    prefixes: &'static [&'static str],
    suffixes: &'static [&'static str],
}

const CHROMIUM: Kept = Kept {
    files: &[
        "Login Data",
        "Login Data For Account",
        "Web Data",
        "Account Web Data",
        "Bookmarks",
        "Bookmarks.bak",
        "DownloadMetadata",
        "Local State",
        "Secure Preferences",
        "Shortcuts",
        "Top Sites",
        "Favicons",
        "Current Session",
        "Current Tabs",
        "Last Session",
        "Last Tabs",
    ],
    folders: &[
        "Sessions",
        "Extensions",
        "Local Extension Settings",
        "Sync Extension Settings",
        "Managed Extension Settings",
        "Extension State",
        "Extension Rules",
        "Extension Scripts",
        "Sync Data",
        "Sync App Settings",
    ],
    prefixes: &["Login Data", "Web Data", "Bookmarks", "Favicons", "Top Sites", "Shortcuts"],
    suffixes: &[],
};

const FIREFOX: Kept = Kept {
    files: &[
        "logins.json",
        "logins-backup.json",
        "key4.db",
        "cert9.db",
        "places.sqlite",
        "favicons.sqlite",
        "formhistory.sqlite",
        "autofill-profiles.json",
        "signedInUser.json",
        "prefs.js",
        "user.js",
        "extensions.json",
        "extension-preferences.json",
        "extension-settings.json",
        "handlers.json",
        "containers.json",
        "xulstore.json",
        "storage-sync-v2.sqlite",
        "protections.sqlite",
    ],
    folders: &["bookmarkbackups", "sessionstore-backups", "extensions", "browser-extension-data"],
    prefixes: &[
        "logins",
        "places.sqlite",
        "favicons.sqlite",
        "formhistory.sqlite",
        "key4.db",
        "sessionstore",
    ],
    // Firefox keeps session, search and add-on state compressed.
    suffixes: &[".jsonlz4", ".mozlz4", ".baklz4", ".lz4"],
};

fn parts(path: &Path) -> impl Iterator<Item = &std::ffi::OsStr> {
    path.components().filter(|part| matches!(part, Component::Normal(_))).map(Component::as_os_str)
}

/// Why a path (relative to the profile) is the user's own data, or `None`.
pub fn kept_reason(relative: &Path, browser: Browser) -> Option<String> {
    let kept = match browser {
        Browser::Chromium => &CHROMIUM,
        Browser::Firefox => &FIREFOX,
    };
    let folder = parts(relative).find(|part| kept.folders.iter().any(|name| part == name));
    let name = folder.map(|part| part.to_string_lossy().into_owned()).or_else(|| {
        let name = name_of(relative);
        let is_kept = kept.files.contains(&name.as_str())
            || kept.prefixes.iter().any(|prefix| name.starts_with(prefix))
            || kept.suffixes.iter().any(|suffix| name.ends_with(suffix));
        is_kept.then_some(name)
    })?;
    Some(format!("{name}: user data no site can read"))
}

/// Storage that belongs to one origin.
///
/// Its folder goes when its name or index names a match. A match only in its content is another site that
/// mentions the address, which no check can read: kept.
pub fn origin_owned(relative: &Path, browser: Browser) -> bool {
    let has = |name: &str| parts(relative).any(|part| part == name);
    if browser == Browser::Firefox {
        let mut all = parts(relative);
        return all.next().is_some_and(|first| first == "storage") && all.count() > 1;
    }
    // The index of the sandboxed file systems is cleaned by key.
    if has("File System") && has("Origins") {
        return false;
    }
    // ScriptCache holds the worker scripts of every origin and extension: a site's own script is useless once
    // its registration key is gone, and others only mention it.
    ["IndexedDB", "WebStorage", "File System", "blob_storage", "ScriptCache"].into_iter().any(has)
        && !name_of(relative).starts_with("QuotaManager")
}

/// A store with the origin in each key.
pub fn is_origin_keyed(store: &Path) -> bool {
    parts(store).any(|part| part == "Local Storage" || part == "Session Storage" || part == "Service Worker")
}

pub fn is_indexed_db(path: &Path) -> bool {
    parts(path).any(|part| part == "IndexedDB") || name_of(path).ends_with(".indexeddb.leveldb")
}

/// One folder with the names in it, in the order of the folder.
#[derive(Debug, Default)]
pub struct Folder {
    pub path: PathBuf,
    /// The folders, also symbolic links to folders. The walk goes into those that are still here after the visit,
    /// but never through a link.
    pub folders: Vec<OsString>,
    pub files: Vec<OsString>,
}

fn list(path: &Path) -> io::Result<Folder> {
    let mut folder = Folder { path: path.to_owned(), ..Folder::default() };
    for item in fs::read_dir(path)? {
        let item = item?;
        let is_folder = match item.file_type() {
            Ok(kind) if kind.is_symlink() => item.path().is_dir(),
            kind => kind.is_ok_and(|kind| kind.is_dir()),
        };
        if is_folder { &mut folder.folders } else { &mut folder.files }.push(item.file_name());
    }
    Ok(folder)
}

type Result<T> = std::result::Result<T, ResetError>;

/// Visit a folder and everything below it, each folder before its content. A folder that cannot be read is
/// skipped, or ends the walk when `strict`.
pub fn walk_all(top: &Path, strict: bool, visit: &mut dyn FnMut(&mut Folder) -> Result<()>) -> Result<()> {
    let mut waiting = vec![top.to_owned()];
    while let Some(path) = waiting.pop() {
        let mut folder = match list(&path).at(&path) {
            Ok(folder) => folder,
            Err(error) if strict => return Err(error),
            Err(_) => continue,
        };
        visit(&mut folder)?;
        let below = folder.folders.iter().rev().map(|name| path.join(name));
        waiting.extend(below.filter(|path| !path.is_symlink()));
    }
    Ok(())
}

/// The part of a profile that a reset looks at.
#[derive(Clone)]
pub struct Scope {
    pub profile: PathBuf,
    pub browser: Browser,
    /// The chosen profile folder of a Chromium user-data folder.
    pub chosen: Option<PathBuf>,
}

impl Scope {
    /// The path below the profile, or only the name for a path outside it.
    pub fn relative(&self, path: &Path) -> PathBuf {
        path.strip_prefix(&self.profile).map_or_else(|_| PathBuf::from(name_of(path)), Path::to_owned)
    }

    /// The path for the report.
    pub fn shown(&self, path: &Path) -> String {
        match path.strip_prefix(&self.profile) {
            Ok(relative) if relative.as_os_str().is_empty() => ".".to_owned(),
            Ok(relative) => parts(relative).map(|part| part.to_string_lossy()).collect::<Vec<_>>().join("/"),
            Err(_) => path.to_string_lossy().into_owned(),
        }
    }

    pub fn is_owned(&self, path: &Path) -> bool {
        origin_owned(&self.relative(path), self.browser) || is_indexed_db(path)
    }

    /// The folder to walk whole.
    pub fn root(&self) -> &Path {
        self.chosen.as_deref().unwrap_or(&self.profile)
    }

    /// Visit what may hold traces, without the user's own data.
    ///
    /// A Chromium user-data folder: its root files and the chosen profile folder, never its other root folders
    /// (shipped component lists name vendor domains as rules). Anything else: the whole folder.
    pub fn walk(&self, strict: bool, visit: &mut dyn FnMut(&mut Folder) -> Result<()>) -> Result<()> {
        let is_kept = |name: &OsString, below: &Path| kept_reason(&below.join(name), self.browser).is_some();
        if let Some(chosen) = &self.chosen {
            let mut root = Folder { path: self.profile.clone(), ..Folder::default() };
            root.folders.extend(chosen.file_name().map(ToOwned::to_owned));
            for item in fs::read_dir(&self.profile).at(&self.profile)? {
                let item = item.at(&self.profile)?;
                let is_file = item.file_type().is_ok_and(|kind| kind.is_file());
                if is_file && !is_kept(&item.file_name(), Path::new("")) {
                    root.files.push(item.file_name());
                }
            }
            root.files.sort();
            visit(&mut root)?;
        }
        walk_all(self.root(), strict, &mut |folder| {
            let below = self.relative_folder(&folder.path);
            folder.folders.retain(|name| !is_kept(name, &below));
            folder.files.retain(|name| !is_kept(name, &below));
            visit(folder)
        })
    }

    fn relative_folder(&self, path: &Path) -> PathBuf {
        path.strip_prefix(&self.profile).unwrap_or(Path::new("")).to_owned()
    }

    /// The LevelDB stores in their order.
    pub fn stores(&self, strict: bool) -> Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        self.walk(strict, &mut |folder| {
            let has =
                |wanted: fn(&str) -> bool| folder.files.iter().any(|name| wanted(&name.to_string_lossy()));
            if has(|name| name == "CURRENT") && has(|name| name.starts_with("MANIFEST-")) {
                found.push(folder.path.clone());
            }
            Ok(())
        })?;
        found.sort();
        Ok(found)
    }
}

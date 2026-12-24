//! Paths of Windows as texts. No function here asks the system, so the decisions about paths run on every system.

use std::fmt;

/// A path with `\` between its parts and no `.` parts, repeated separators or separator at the end.
///
/// Two paths are equal when their texts are the same in any capitals. Whether they name the same file is a question for
/// the file system ([`super::host::Host::same_file`]).
#[derive(Clone, Debug)]
pub struct WinPath(String);

impl PartialEq for WinPath {
    fn eq(&self, other: &WinPath) -> bool {
        self.0.to_lowercase() == other.0.to_lowercase()
    }
}

impl fmt::Display for WinPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The drive or the share, the separator after it, and the rest. The text has no `/`.
fn split(text: &str) -> (&str, &str, &str) {
    if let Some(rest) = text.strip_prefix(r"\\") {
        let start = match text.get(..8) {
            Some(start) if start.eq_ignore_ascii_case(r"\\?\UNC\") => 6,
            _ => 0,
        };
        // The drive has two names: `\\server\share`, `\\?\C:` or `\\?\UNC\server\share`.
        let second = rest[start..].find('\\').map(|place| start + place + 1);
        let end = second.and_then(|second| rest[second..].find('\\').map(|place| second + place + 2));
        return end.map_or((text, "", ""), |end| (&text[..end], &text[end..=end], &text[end + 1..]));
    }
    let drive = if text.as_bytes().get(1) == Some(&b':') && text.is_char_boundary(2) { 2 } else { 0 };
    let (drive, rest) = text.split_at(drive);
    rest.strip_prefix('\\').map_or((drive, "", rest), |rest| (drive, "\\", rest))
}

impl WinPath {
    pub fn new(text: &str) -> WinPath {
        let text = text.replace('/', "\\");
        let (drive, root, rest) = split(&text);
        let is_share = drive.starts_with(r"\\") && !drive.ends_with('\\') && drive.matches('\\').count() > 2;
        let root = if root.is_empty() && is_share { "\\" } else { root };
        let parts: Vec<&str> = rest.split('\\').filter(|part| !part.is_empty() && *part != ".").collect();
        let path = [drive, root, &parts.join("\\")].concat();
        WinPath(if path.is_empty() { ".".to_owned() } else { path })
    }

    /// The path with its `..` parts resolved by name only.
    pub fn normal(text: &str) -> WinPath {
        let path = WinPath::new(text);
        let (drive, root, rest) = split(&path.0);
        let mut parts: Vec<&str> = Vec::new();
        for part in rest.split('\\') {
            match (part, parts.last()) {
                ("..", Some(last)) if *last != ".." => {
                    parts.pop();
                }
                ("..", None) if !root.is_empty() => {}
                _ => parts.push(part),
            }
        }
        WinPath::new(&[drive, root, &parts.join("\\")].concat())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The drive or share, with the separator after it.
    pub fn anchor(&self) -> &str {
        let (drive, root, _) = split(&self.0);
        &self.0[..drive.len() + root.len()]
    }

    fn rest(&self) -> &str {
        &self.0[self.anchor().len()..]
    }

    pub fn is_absolute(&self) -> bool {
        let (drive, root, _) = split(&self.0);
        !drive.is_empty() && !root.is_empty()
    }

    /// An absolute path on a drive with a letter.
    pub fn is_on_drive(&self) -> bool {
        self.is_absolute() && !self.0.starts_with('\\')
    }

    /// The last part, empty for a drive.
    pub fn name(&self) -> &str {
        self.rest().rsplit('\\').next().unwrap_or_default()
    }

    /// The folder of the last part; that of a drive is the drive itself.
    pub fn parent(&self) -> WinPath {
        let rest = self.rest();
        let end = rest.rfind('\\').unwrap_or(0);
        WinPath(self.0[..self.anchor().len() + end].to_owned())
    }

    /// A name in this folder.
    pub fn join(&self, name: &str) -> WinPath {
        let separator = if self.0.ends_with(['\\', ':']) { "" } else { "\\" };
        WinPath(format!("{}{separator}{name}", self.0))
    }

    /// Another name in the same folder.
    pub fn with_name(&self, name: &str) -> WinPath {
        self.parent().join(name)
    }

    /// The folders above, from the one below the drive to the nearest one.
    pub fn folders_above(&self) -> Vec<WinPath> {
        let mut folders = Vec::new();
        let mut folder = self.parent();
        while !folder.rest().is_empty() {
            let above = folder.parent();
            folders.push(std::mem::replace(&mut folder, above));
        }
        folders.reverse();
        folders
    }

    /// Whether this path is inside `folder`, by its text.
    pub fn is_below(&self, folder: &WinPath) -> bool {
        folder.rest().is_empty()
            && self.anchor().eq_ignore_ascii_case(folder.anchor())
            && !self.rest().is_empty()
            || self.folders_above().contains(folder)
    }

    pub fn has_parent_part(&self) -> bool {
        self.rest().split('\\').any(|part| part == "..")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_has_one_text() {
        for (given, clean) in [
            ("C:/a//b/./c/", r"C:\a\b\c"),
            (r"C:\", r"C:\"),
            (r"C:\a\..\b", r"C:\a\..\b"),
            ("", "."),
            (r"\\server\share", r"\\server\share\"),
            (r"\\server\share\a\", r"\\server\share\a"),
            (r"\\?\C:\a", r"\\?\C:\a"),
            ("a/b", r"a\b"),
            ("C:a", "C:a"),
        ] {
            assert_eq!(WinPath::new(given).as_str(), clean, "{given}");
        }
        for (given, normal) in [
            (r"C:\a\..\b\.", r"C:\b"),
            (r"C:\..\..\b", r"C:\b"),
            (r"a\..", "."),
            (r"..\a", r"..\a"),
            (r"\\server\share\..\a", r"\\server\share\a"),
        ] {
            assert_eq!(WinPath::normal(given).as_str(), normal, "{given}");
        }
    }

    #[test]
    fn the_parts_of_a_path() {
        let path = WinPath::new(r"C:\Users\alice\Sync\vault.kdbx");
        assert_eq!((path.anchor(), path.name()), (r"C:\", "vault.kdbx"));
        let above: Vec<_> = path.folders_above().iter().map(ToString::to_string).collect();
        assert_eq!(above, [r"C:\Users", r"C:\Users\alice", r"C:\Users\alice\Sync"]);
        assert_eq!(path.with_name("key").as_str(), r"C:\Users\alice\Sync\key");
        let drive = WinPath::new(r"C:\");
        assert_eq!((drive.parent().as_str(), drive.name(), drive.join("a").as_str()), (r"C:\", "", r"C:\a"));
        assert!(
            path.is_below(&WinPath::new(r"c:\USERS")) && path.is_below(&drive) && !drive.is_below(&drive)
        );
        assert!(!path.is_below(&path) && !path.is_below(&WinPath::new(r"C:\User")));
        assert!(path.is_absolute() && path.is_on_drive() && !WinPath::new("C:a").is_absolute());
        let share = WinPath::new(r"\\server\share\a");
        assert!(share.is_absolute() && !share.is_on_drive() && share.anchor() == r"\\server\share\");
        assert!(WinPath::new(r"C:\a\..").has_parent_part() && !WinPath::new(r"C:\a..").has_parent_part());
        assert_eq!(WinPath::new(r"C:\A"), WinPath::new(r"c:\a"));
    }
}

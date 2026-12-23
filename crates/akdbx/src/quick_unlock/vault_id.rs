//! A non-secret name for one vault file.

use crate::versions::sha256_hex;
use std::path::{Path, PathBuf};

/// A name for the file that `database` leads to, so a setup never applies to another vault; empty for none.
pub fn vault_id(database: Option<&Path>) -> String {
    let Some(database) = database else { return String::new() };
    let mut name = sha256_hex(&path_bytes(&real_path(database)));
    name.truncate(32);
    name
}

/// The path as UTF-8. A byte that is not UTF-8 becomes the lone surrogate U+DC00 + byte, in three bytes.
#[cfg(unix)]
fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = Vec::new();
    for chunk in path.as_os_str().as_bytes().utf8_chunks() {
        bytes.extend_from_slice(chunk.valid().as_bytes());
        for byte in chunk.invalid() {
            bytes.extend([0xed, 0xb0 | byte >> 6, 0x80 | byte & 0x3f]);
        }
    }
    bytes
}

#[cfg(windows)]
fn path_bytes(path: &Path) -> Vec<u8> {
    // The encoding of a Windows path in memory: UTF-8 where a lone surrogate takes three bytes.
    path.as_os_str().as_encoded_bytes().to_vec()
}

/// The path without links. Parts that do not exist stay as they are, and so does a link that leads to itself.
#[cfg(unix)]
fn real_path(path: &Path) -> PathBuf {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::Component;

    enum Step {
        Name(OsString),
        Up,
        /// Every part of this link is resolved.
        End(PathBuf),
    }
    fn push(steps: &mut Vec<Step>, path: &Path) {
        steps.extend(path.components().rev().filter_map(|part| match part {
            Component::Normal(name) => Some(Step::Name(name.to_owned())),
            Component::ParentDir => Some(Step::Up),
            _ => None,
        }));
    }

    let root = PathBuf::from("/");
    let mut found =
        if path.is_absolute() { root.clone() } else { std::env::current_dir().unwrap_or(root.clone()) };
    let mut links: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    let mut steps = Vec::new();
    push(&mut steps, path);
    while let Some(step) = steps.pop() {
        let next = match step {
            Step::End(link) => {
                links.insert(link, Some(found.clone()));
                continue;
            }
            Step::Up => {
                found.pop();
                continue;
            }
            Step::Name(name) => found.join(name),
        };
        match (links.get(&next), std::fs::read_link(&next)) {
            (Some(Some(known)), _) => found = known.clone(),
            (None, Ok(target)) => {
                links.insert(next.clone(), None);
                steps.push(Step::End(next));
                if target.is_absolute() {
                    found = root.clone();
                }
                push(&mut steps, &target);
            }
            // A plain name, a name that does not exist, or a link inside itself.
            _ => found = next,
        }
    }
    found
}

#[cfg(windows)]
fn real_path(path: &Path) -> PathBuf {
    let Ok(real) = path.canonicalize().or_else(|_| std::path::absolute(path)) else { return path.into() };
    // `\\?\C:\x` is `C:\x`, and `\\?\UNC\server\share` is `\\server\share`.
    let Some(text) = real.to_str() else { return real };
    match (text.strip_prefix(r"\\?\UNC\"), text.strip_prefix(r"\\?\")) {
        (Some(share), _) => format!(r"\\{share}").into(),
        (None, Some(plain)) => plain.into(),
        _ => real,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testing::private_folder;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_name_belongs_to_one_file_through_every_link() {
        let (_folder, root) = private_folder();
        std::fs::create_dir(root.join("real")).unwrap();
        std::fs::write(root.join("real/vault"), "").unwrap();
        symlink("real/../real", root.join("link")).unwrap();
        symlink(root.join("link/vault"), root.join("absolute")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        for (path, real) in [
            ("real/vault", "real/vault"),
            ("link/vault", "real/vault"),
            ("absolute", "real/vault"),
            ("link/./missing/../other", "real/other"),
            ("loop/x", "loop/x"),
        ] {
            assert_eq!(real_path(&root.join(path)), root.join(real), "{path}");
        }
        assert_eq!(vault_id(None), "");
        assert_ne!(vault_id(Some(Path::new("/a/vault.kdbx"))), vault_id(Some(Path::new("/b/vault.kdbx"))));
        assert_eq!(path_bytes(Path::new(OsStr::from_bytes(b"a\xff\x80"))), b"a\xed\xb3\xbf\xed\xb2\x80");
    }
}

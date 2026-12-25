//! The name that the broker's private pages show: a codename that the user sets, else the computer name.
//!
//! Two brokers serve the same kind of pages from two origins. The pairing, approval and unlock pages name the
//! broker so that the user can see which vault a page opens. The name is page text only: any page can copy it, so
//! it is never a check. The origin and the pairing code stay the checks.
//!
//! The codename is one file in the broker identity folder, with the checks of the identity files, so another
//! account cannot plant a name. Every broker of one account shares it. Pages read it when they are made, so a new
//! codename shows without a restart.

use crate::broker_identity;
use crate::json::{self, Object, Value, json};
use crate::relay::{FolderError, Mark, PrivateFolder, equals, strerror};
use crate::text;
use icu_properties::props::GeneralCategoryGroup;
use parking_lot::Mutex;
use std::path::{Path, PathBuf};

const FILE_NAME: &str = "codename.json";
const FILE_VERSION: u64 = 1;
pub const MAX_LENGTH: usize = 40;
const MAX_FILE: usize = 4096;

/// Letters, numbers, punctuation and symbols. Control, format and separator characters could hide or reorder text.
const VISIBLE: GeneralCategoryGroup = GeneralCategoryGroup::Letter
    .union(GeneralCategoryGroup::Number)
    .union(GeneralCategoryGroup::Punctuation)
    .union(GeneralCategoryGroup::Symbol);

/// Characters that show nothing although their category is visible or a mark: joiners, vowels without a glyph,
/// variation selectors, fillers and blank glyphs.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{034F}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFA0}'
            | '\u{16FE4}'
            | '\u{1D159}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// The normalized codename, or the reason why it is refused.
///
/// A combining mark must follow a visible character, never a space or the start. One emoji presentation selector
/// can follow a visible character, as emoji pickers type it.
pub fn check(value: &str) -> Result<String, String> {
    let name = text::nfc(value);
    let name = text::strip(&name);
    if !(1..=MAX_LENGTH).contains(&name.chars().count()) {
        return Err(format!("the codename must have 1 to {MAX_LENGTH} characters"));
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Previous {
        None,
        Base,
        Mark,
        Selector,
    }
    let mut previous = Previous::None;
    let mut allowed = !name.contains("  ");
    for c in name.chars() {
        let category = text::category(c);
        previous = if matches!(c, '\u{FE0E}' | '\u{FE0F}') && previous == Previous::Base {
            Previous::Selector
        } else if is_invisible(c) {
            allowed = false;
            break;
        } else if GeneralCategoryGroup::Mark.contains(category) && previous != Previous::None {
            Previous::Mark
        } else if c == ' ' {
            Previous::None
        } else if VISIBLE.contains(category) {
            Previous::Base
        } else {
            allowed = false;
            break;
        };
    }
    if allowed {
        Ok(name.to_owned())
    } else {
        Err("the codename may use letters, numbers, punctuation, symbols, accents and single spaces only"
            .to_owned())
    }
}

/// The saved codename of one account.
#[derive(Clone, Debug)]
pub struct CodenameStore {
    /// `None` when the environment does not name the folder.
    folder: Option<PrivateFolder>,
}

impl CodenameStore {
    pub fn new(directory: &Path) -> Self {
        CodenameStore { folder: Some(PrivateFolder::new(directory)) }
    }

    /// The store of this account, in its broker identity folder.
    pub fn of_account() -> Self {
        CodenameStore { folder: broker_identity::default_directory().map(|path| PrivateFolder::new(&path)) }
    }

    fn folder(&self) -> Result<&PrivateFolder, FolderError> {
        let message = "LOCALAPPDATA is not set, so the akdbx state folder is unknown";
        self.folder.as_ref().ok_or_else(|| FolderError::Refused(message.to_owned()))
    }

    pub fn path(&self) -> Option<PathBuf> {
        self.folder.as_ref().map(|folder| folder.path(FILE_NAME))
    }

    /// The saved codename. A file or folder that fails a check is refused.
    ///
    /// The checks and the content of the last read stay valid until the file or its folder changes.
    pub fn load(&self) -> Result<Option<String>, FolderError> {
        static LAST: Mutex<Option<(PathBuf, Mark, Option<String>)>> = Mutex::new(None);
        let folder = self.folder()?;
        let Some(mark) = folder.mark(FILE_NAME) else { return Self::load_from(folder) };
        let path = folder.path(FILE_NAME);
        if let Some((last, state, name)) = &*LAST.lock()
            && (last, state) == (&path, &mark)
        {
            return Ok(name.clone());
        }
        let name = Self::load_from(folder)?;
        // A change during the read is newer than the state from before it.
        if folder.mark(FILE_NAME).as_ref() == Some(&mark) {
            *LAST.lock() = Some((path, mark, name.clone()));
        }
        Ok(name)
    }

    fn load_from(folder: &PrivateFolder) -> Result<Option<String>, FolderError> {
        let Some(data) = folder.read(FILE_NAME)? else { return Ok(None) };
        let parse = || {
            let saved: Value = serde_json::from_slice(&data).ok().filter(|_| data.len() <= MAX_FILE)?;
            let saved = saved.as_object().filter(|saved| saved.len() == 2)?;
            let name = saved.get("codename")?.as_str()?;
            let valid = equals(saved.get("version"), FILE_VERSION) && check(name).ok()? == name;
            valid.then(|| name.to_owned())
        };
        let malformed = || format!("{} is malformed", folder.path(FILE_NAME).display());
        parse().map(Some).ok_or_else(|| FolderError::Refused(malformed()))
    }

    /// Save a name that [`check`] returned.
    fn save(&self, name: &str) -> Result<(), FolderError> {
        let text = json::spaced(&json!({"version": FILE_VERSION, "codename": name})) + "\n";
        self.folder()?.write(FILE_NAME, text.as_bytes())
    }

    fn clear(&self) -> Result<(), FolderError> {
        self.folder()?.remove(&[FILE_NAME])
    }

    /// The codename and any reason why it cannot be read.
    pub fn read(&self) -> (Option<String>, Option<String>) {
        match self.load() {
            Ok(codename) => (codename, None),
            Err(FolderError::Refused(message)) => (None, Some(message)),
            Err(FolderError::Io(error)) => {
                (None, Some(format!("the codename could not be read ({})", strerror(&error))))
            }
        }
    }

    /// The codename when one is set and readable, else the computer name. Page text only.
    pub fn display_name(&self) -> String {
        self.read().0.unwrap_or_else(computer_name)
    }

    /// Non-secret facts for a status answer.
    pub fn status(&self) -> Object {
        self.status_on(&host_name())
    }

    fn status_on(&self, host: &str) -> Object {
        let (codename, error) = self.read();
        let shown = codename.clone().unwrap_or_else(|| page_name(host));
        let mut status = Object::new();
        status.insert("shown".into(), shown.into());
        status.insert("codename".into(), codename.into());
        // The page's text for a computer without a name is not a host name.
        status.insert("computer_name".into(), Some(host).filter(|host| !host.is_empty()).into());
        if let Some(error) = error {
            status.insert("error".into(), error.into());
        }
        status
    }

    /// Do `set`, `clear` or `show` in this process's account. Return the answer for the command line.
    pub fn apply(&self, op: &str, name: Option<&str>) -> Object {
        let failed = |error: String| {
            let mut answer = Object::new();
            answer.insert("ok".into(), false.into());
            answer.insert("error".into(), error.into());
            answer
        };
        // The folder comes first, also for a name that is refused.
        let result = match op {
            "set" => self.folder().and_then(|_| {
                match name.ok_or_else(|| "the codename must be text".to_owned()).and_then(check) {
                    Ok(name) => self.save(&name).map(|()| None),
                    Err(reason) => Ok(Some(reason)),
                }
            }),
            "clear" => self.clear().map(|()| None),
            _ => self.folder().map(|_| None),
        };
        match result {
            Ok(None) => {}
            Ok(Some(reason)) => {
                let mut answer = Object::new();
                answer.insert("ok".into(), false.into());
                answer.insert("invalid".into(), true.into());
                answer.insert("error".into(), reason.into());
                return answer;
            }
            Err(FolderError::Refused(message)) => return failed(message),
            Err(FolderError::Io(error)) => {
                return failed(format!("the codename could not be saved ({})", strerror(&error)));
            }
        }
        let status = self.status();
        let mut answer = Object::new();
        answer.insert("ok".into(), (!status.contains_key("error")).into());
        answer.extend(status);
        answer
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn system_name() -> String {
    rustix::system::uname().nodename().to_str().unwrap_or_default().to_owned()
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn system_name() -> String {
    rustix::system::uname().nodename().to_string_lossy().into_owned()
}

#[cfg(windows)]
fn system_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

fn short_name(name: &str) -> String {
    text::strip(name).split('.').next().unwrap_or_default().chars().take(63).collect()
}

/// The short name of this computer: the part before the first dot. Empty when it has none.
pub fn host_name() -> String {
    short_name(&system_name())
}

fn page_name(host: &str) -> String {
    if host.is_empty() { "the broker computer".to_owned() } else { host.to_owned() }
}

/// The computer name for page text, never for a check. The caller escapes it.
pub fn computer_name() -> String {
    page_name(&host_name())
}

/// The name between Unicode isolates, for plain text that holds it inside a sentence.
pub fn isolated(name: &str) -> String {
    format!("\u{2068}{name}\u{2069}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::private_folder;

    #[test]
    fn a_codename_is_normalized() {
        for (given, saved) in
            [("Laptop", "Laptop"), ("  VPS (Hetzner)  ", "VPS (Hetzner)"), ("Bu\u{308}ro", "B\u{fc}ro")]
        {
            assert_eq!(check(given).as_deref(), Ok(saved));
        }
        for name in [
            "B\u{fc}ro-PC #2",
            "\u{938}\u{930}\u{94d}\u{935}\u{930}",
            "\u{e40}\u{e0b}\u{e34}\u{e23}\u{e4c}\u{e1f}",
            "\u{1000}\u{103c}\u{103d}\u{1031}\u{1038}",
            "\u{5e9}\u{5b8}\u{5bc}\u{5c1}",
            "\u{1f5a5}\u{fe0f} Desktop",
            "\u{2139}\u{fe0f} \u{203c}\u{fe0f} \u{2194}\u{fe0f}",
            "1\u{fe0f}\u{20e3}",
            "\u{101c}\u{103e}\u{102f}\u{1036}\u{1037}",
            "q\u{301}\u{302}\u{303}\u{304}",
            &"x".repeat(MAX_LENGTH),
        ] {
            assert_eq!(check(name).as_deref(), Ok(name));
        }
    }

    #[test]
    fn a_codename_that_could_hide_or_reorder_text_is_refused() {
        for name in [
            "",
            "   ",
            &"x".repeat(MAX_LENGTH + 1),
            "two  spaces",
            "tab\there",
            "line\nbreak",
            "evil\u{202e}exe",
            "zero\u{200b}width",
            "\u{301}x",
            "a \u{301}",
            "a\u{2028}b",
            "zwj\u{200d}name",
            "a\u{34f}b",
            "Lap\u{2800}top",
            "\u{3164}x",
            "a\u{17b4}",
            "b\u{1d159}c",
            "\u{fe0f}x",
            "\u{2601}\u{fe0f}\u{fe0f}",
            "\u{2601}\u{301}\u{fe0f}",
            "1 \u{20e3}",
        ] {
            assert!(check(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn the_codename_replaces_the_computer_name() {
        let (_folder, path) = private_folder();
        let store = CodenameStore::new(&path.join("broker-identity"));
        assert_eq!(store.display_name(), computer_name());
        let answer = store.apply("set", Some(" Laptop "));
        assert_eq!((&answer["ok"], &answer["codename"]), (&json!(true), &json!("Laptop")));
        assert_eq!(answer.keys().collect::<Vec<_>>(), ["ok", "shown", "codename", "computer_name"]);
        let saved = std::fs::read_to_string(store.path().unwrap()).unwrap();
        assert_eq!(saved, "{\"version\": 1, \"codename\": \"Laptop\"}\n");
        assert_eq!(store.display_name(), "Laptop");
        let invalid = store.apply("set", Some("two  spaces"));
        assert_eq!((&invalid["ok"], &invalid["invalid"]), (&json!(false), &json!(true)));
        assert_eq!(store.apply("set", None)["error"], "the codename must be text");
        assert_eq!(store.apply("show", None)["shown"], "Laptop");
        assert_eq!(store.apply("clear", None)["codename"], Value::Null);
        assert_eq!(store.apply("clear", None)["ok"], true);
        assert_eq!(
            Value::from(store.status_on("")),
            json!({"shown": "the broker computer", "codename": null, "computer_name": null})
        );
        assert_eq!(isolated("x"), "\u{2068}x\u{2069}");
    }

    #[test]
    fn a_file_that_fails_a_check_is_not_shown() {
        let (_folder, path) = private_folder();
        let store = CodenameStore::new(&path.join("broker-identity"));
        store.apply("set", Some("Laptop"));
        for bad in [
            json!({"version": 1, "codename": "evil\u{202e}exe"}),
            json!({"version": 1, "codename": " x"}),
            json!({"version": 2, "codename": "x"}),
            json!({"version": 1, "codename": "x", "more": 1}),
            json!({"version": 1, "codename": 7}),
            json!([]),
        ] {
            std::fs::write(store.path().unwrap(), bad.to_string()).unwrap();
            let status = store.status_on("build-box");
            assert_eq!((&status["shown"], &status["codename"]), (&json!("build-box"), &Value::Null));
            assert!(status["error"].as_str().unwrap().ends_with("codename.json is malformed"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let folder = path.join("broker-identity");
            store.apply("set", Some("Laptop"));
            std::fs::set_permissions(&folder, PermissionsExt::from_mode(0o777)).unwrap();
            assert_eq!(store.apply("show", None)["ok"], false);
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_name_that_was_read_before_is_checked_again_after_each_change() {
        use std::os::unix::fs::PermissionsExt;
        let (_folder, path) = private_folder();
        let folder = path.join("broker-identity");
        let store = CodenameStore::new(&folder);
        let file = store.path().unwrap();
        let mode =
            |path: &Path, mode| std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        // Long enough for a state that is kept.
        let read = || {
            std::thread::sleep(std::time::Duration::from_millis(60));
            assert_eq!(store.read(), store.read());
            store.read()
        };
        let name = |name: &str| (Some(name.to_owned()), None);
        assert_eq!(read(), (None, None));
        store.apply("set", Some("Laptop"));
        assert_eq!(store.read(), name("Laptop"));
        assert_eq!(read(), name("Laptop"));
        // The same size and the same file.
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text.replace("Laptop", "Tablet")).unwrap();
        assert_eq!(store.read(), name("Tablet"));
        assert_eq!(read(), name("Tablet"));
        let modes = [(&path, 0o777, 0o700), (&folder, 0o777, 0o700), (&file, 0o644, 0o600)];
        for (path, unsafe_mode, safe_mode) in modes {
            mode(path, unsafe_mode);
            assert!(store.read().1.is_some() && read().1.is_some());
            mode(path, safe_mode);
            assert_eq!(store.read(), name("Tablet"));
            assert_eq!(read(), name("Tablet"));
        }
        let moved = path.with_extension("moved");
        std::fs::rename(&path, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &path).unwrap();
        assert!(store.read().1.is_some() && read().1.is_some());
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&moved, &path).unwrap();
        assert_eq!(read(), name("Tablet"));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(store.read(), (None, None));
        assert_eq!(read(), (None, None));
        store.apply("set", Some("Laptop"));
        assert_eq!(store.read(), name("Laptop"));
    }

    #[test]
    fn a_computer_name_ends_at_the_first_dot() {
        assert_eq!(short_name(" box.example.test\n"), "box");
        assert_eq!(short_name(&"é".repeat(70)), "é".repeat(63));
        assert_eq!(short_name(""), "");
        assert!(!host_name().contains(['.', '\n']));
    }
}

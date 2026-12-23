//! Agent desktop browser slots: one profile root that the operator selects, and one Chrome for each slot.
//!
//! Each slot is a private Chrome user-data folder `<root>/<slot>/`. A pin request names a slot; the broker never
//! takes a path from a request. The name selects only a direct child of the root, and the profile checks then
//! apply to that exact folder. A pin keeps the browser connection that it was made with, so a pin of one slot can
//! never deliver into another.
//!
//! A broker in its own account cannot read the slot folders: the desktop user's CLI connects to the slot's Chrome
//! and passes the connection. The broker then checks only the slot name, and the CLI checks the profile.

use crate::browser_password::cdp::Result as CdpResult;
use crate::browser_password::endpoint::{Endpoint, LiveBrowser, Profile, endpoint};
use crate::json::{Object, Value, json};
use crate::target_error::TargetError;
use regex::Regex;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

pub const PROTOCOL: i64 = 1;
pub const FIELD: &str = "browser_slot";
const MAX_SLOTS: usize = 99;

/// The variable that the agent desktop sets for its agents.
pub const ENV: &str = "AGENT_DESKTOP_SLOT";
pub const ROOT_ENV: &str = "AKDBX_BROWSER_PROFILE_ROOT";
/// The help text of `--browser-slot SLOT`.
pub const HELP: &str = "agent desktop slot whose Chrome holds the page (cdp route), for example slot2; default: \
                        $AGENT_DESKTOP_SLOT. Required when the broker runs with --browser-profile-root";

/// A broker in its own account got a CDP pin without the connection that the CLI passes.
pub const MISSING: &str = "browser connection missing: a broker in its own account gets the Chrome connection from \
                           the akdbx CLI 0.77.0 or newer of the desktop user; pin again with that CLI";
pub const WINDOWS_MISSING: &str = "browser connection missing: a broker in its own account on Windows gets the \
                                   Chrome connection from the akdbx CLI 0.84.0 or newer of the desktop user; pin \
                                   again with that CLI";
pub const MACOS_MISSING: &str = "browser connection missing: a broker in its own account on macOS gets the Chrome \
                                 connection from the akdbx CLI 0.93.0 or newer of the desktop user; pin again with \
                                 that CLI";
/// Refusals of older brokers in their own account, which take no browser connection.
pub const MACOS_UNAVAILABLE: &str = "browser connection missing: CDP pins are not yet available with a broker in \
                                     its own account on macOS; pin with --route extension";
pub const MACOS_CDP_ONLY: &str = "browser connection missing: capture-page-shape and reads in a child frame need \
                                  CDP, which is not yet available with a broker in its own account on macOS";
pub const WINDOWS_CDP_REFUSAL: &str = "autofill not started: CDP pins are not yet available with a broker in its \
                                       own account on Windows";

const INVALID: &str = "browser slot invalid: use a slot name such as slot1";
const UNSUPPORTED: &str =
    "browser slot not supported: this broker has no --browser-profile-root; omit --browser-slot";
const EXTENSION: &str =
    "browser slot applies only to the cdp route; omit --browser-slot with --route extension";
const NEEDS_X11: &str = "browser slot window pins need Linux X11";
/// A broker that cannot read the slot root sends its user to the CLI's own list.
const LISTED_BY_STATUS: &str = "run akdbx status to list them";

/// A refused slot request. The message is safe to return to a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotError(pub String);

impl fmt::Display for SlotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SlotError {}

/// Why a pin of a browser request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    Slot(SlotError),
    Target(TargetError),
}

impl From<SlotError> for PinError {
    fn from(error: SlotError) -> Self {
        PinError::Slot(error)
    }
}

impl From<TargetError> for PinError {
    fn from(error: TargetError) -> Self {
        PinError::Target(error)
    }
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PinError::Slot(error) => error.fmt(f),
            PinError::Target(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PinError {}

fn refused<T>(message: &str) -> Result<T, SlotError> {
    Err(SlotError(message.to_owned()))
}

pub fn valid_name(name: &str) -> bool {
    match name.strip_prefix("slot").map(str::as_bytes) {
        Some([b'1'..=b'9']) | Some([b'1'..=b'9', b'0'..=b'9']) => true,
        _ => false,
    }
}

/// True for the exact text of one slot refusal, so the CLI can print it and no other broker text.
pub fn valid_message(message: &str) -> bool {
    static MESSAGES: LazyLock<Regex> = LazyLock::new(|| {
        let slot = "slot[1-9][0-9]?";
        let list = format!("(?:{slot}(?:, {slot})*|none|{LISTED_BY_STATUS})");
        let fixed = [
            INVALID,
            UNSUPPORTED,
            EXTENSION,
            NEEDS_X11,
            MISSING,
            WINDOWS_CDP_REFUSAL,
            WINDOWS_MISSING,
            MACOS_MISSING,
            MACOS_UNAVAILABLE,
            MACOS_CDP_ONLY,
        ]
        .map(regex::escape)
        .join("|");
        let required = regex::escape(&required_message("LIST")).replace("LIST", &list);
        let running = regex::escape(&not_running_message("SLOT")).replace("SLOT", slot);
        let pattern =
            format!(r"\A(?:{fixed}|{required}|{running}|browser slot unknown: {slot} \(slots: {list}\))\z");
        Regex::new(&pattern).expect("a fixed pattern")
    });
    MESSAGES.is_match(message)
}

fn required_message(list: &str) -> String {
    format!(
        "browser slot required: this broker fills the Chrome of one agent desktop slot; pass --browser-slot SLOT \
         or set AGENT_DESKTOP_SLOT (slots: {list})"
    )
}

fn not_running_message(name: &str) -> String {
    format!(
        "browser slot not running: {name} has no verified Chrome on a local X display; start the slot and pin again"
    )
}

fn real_folder(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|info| info.is_dir())
}

/// True when this broker runs in its own account, apart from the desktop user that it serves.
fn own_account() -> bool {
    #[cfg(unix)]
    return crate::runtime::serves_another_user();
    #[cfg(not(unix))]
    return false;
}

/// The profile root. It works with names only; every other profile check is where the profile is used.
#[derive(Debug, Clone)]
pub struct BrowserSlots {
    pub root: PathBuf,
}

impl BrowserSlots {
    pub fn new(root: &Path) -> std::io::Result<Self> {
        #[cfg(unix)]
        let root = crate::runtime::absolute(root)?;
        #[cfg(not(unix))]
        let root = std::path::absolute(root)?;
        Ok(BrowserSlots { root })
    }

    /// The slot folders in the order of their numbers. A symbolic link is no slot.
    pub fn names(&self) -> Vec<String> {
        if !real_folder(&self.root) {
            return Vec::new();
        }
        let list = || -> std::io::Result<Vec<String>> {
            let mut found = Vec::new();
            for entry in std::fs::read_dir(&self.root)? {
                let entry = entry?;
                if let Some(name) = entry.file_name().to_str().filter(|name| valid_name(name))
                    && entry.file_type().is_ok_and(|kind| kind.is_dir())
                {
                    found.push(name.to_owned());
                }
            }
            // Numbers have no leading zero, so the shorter name has the smaller one.
            found.sort_by(|a, b| (a.len(), a).cmp(&(b.len(), b)));
            found.truncate(MAX_SLOTS);
            Ok(found)
        };
        list().unwrap_or_default()
    }

    /// The slots whose port file passes the checks of `endpoint`. No browser gets a connection.
    pub fn live(&self, endpoint: impl Fn(&Path) -> CdpResult<Endpoint>) -> Vec<String> {
        self.names().into_iter().filter(|name| endpoint(&self.root.join(name)).is_ok()).collect()
    }

    fn listing(&self) -> String {
        let names = self.names();
        match names.is_empty() {
            true if own_account() => LISTED_BY_STATUS.to_owned(),
            true => "none".to_owned(),
            false => names.join(", "),
        }
    }

    pub fn profile(&self, name: &str) -> Result<PathBuf, SlotError> {
        if !valid_name(name) {
            return refused(INVALID);
        }
        let path = self.root.join(name);
        if !real_folder(&path) {
            return Err(SlotError(format!("browser slot unknown: {name} (slots: {})", self.listing())));
        }
        Ok(path)
    }

    pub fn required(&self) -> SlotError {
        SlotError(required_message(&self.listing()))
    }

    pub fn not_running(name: &str) -> SlotError {
        SlotError(not_running_message(name))
    }

    /// The process ID of the Chrome that runs this slot's profile, checked from that process itself.
    ///
    /// Chrome's profile lock (`SingletonLock`, a link to `HOST-PID`) names the browser process. That process must
    /// belong to this user and this computer, and must run with exactly this profile folder. Chrome writes its
    /// command line again as its process title, with spaces between the arguments, so the argument must match
    /// whole, with a space or the end after it.
    #[cfg(target_os = "linux")]
    pub fn chrome(&self, name: &str) -> Result<u32, SlotError> {
        let path = self.profile(name)?;
        chrome_of(&path).ok_or_else(|| Self::not_running(name))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn chrome(&self, name: &str) -> Result<u32, SlotError> {
        self.profile(name)?;
        if cfg!(windows) { refused(NEEDS_X11) } else { Err(Self::not_running(name)) }
    }
}

#[cfg(target_os = "linux")]
fn chrome_of(profile: &Path) -> Option<u32> {
    use std::os::unix::ffi::OsStrExt;

    let lock = std::fs::read_link(profile.join("SingletonLock")).ok()?;
    let (host, pid) = lock.to_str()?.rsplit_once('-')?;
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    if host != name.trim_end_matches('\n') || !pid.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let pid: u32 = pid.parse().ok().filter(|pid| *pid > 1)?;
    let title = own_command_line(pid).ok()?;
    let title = title.strip_suffix(b"\0").unwrap_or(&title);
    let end = title.iter().rposition(|byte| *byte != 0).map_or(0, |last| last + 1);
    let mut line = vec![b' '];
    line.extend(title[..end].iter().map(|byte| if *byte == 0 { b' ' } else { *byte }));
    line.push(b' ');
    let runs = |profile: &Path| {
        let argument = [b" --user-data-dir=".as_slice(), profile.as_os_str().as_bytes(), b" "].concat();
        line.windows(argument.len()).any(|part| part == argument)
    };
    (runs(profile) || std::fs::canonicalize(profile).is_ok_and(|real| runs(&real))).then_some(pid)
}

/// The arguments of a process of this user, each with a NUL after it.
#[cfg(target_os = "linux")]
fn own_command_line(pid: u32) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;

    let process = PathBuf::from(format!("/proc/{pid}"));
    if std::fs::metadata(&process)?.uid() != crate::runtime::own_uid() {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    std::fs::read(process.join("cmdline"))
}

/// The local X displays of this user: `:N` for each socket `/tmp/.X11-unix/XN` that this user owns.
#[cfg(target_os = "linux")]
pub fn x11_servers() -> Vec<String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let mut found: Vec<u32> = Vec::new();
    let Ok(entries) = std::fs::read_dir("/tmp/.X11-unix") else { return Vec::new() };
    for entry in entries {
        let Ok(entry) = entry else { return Vec::new() };
        let name = entry.file_name();
        let Some(number) = name.to_str().and_then(|name| name.strip_prefix('X')) else { continue };
        if !(1..=5).contains(&number.len()) || !number.bytes().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(info) = entry.metadata() else { return Vec::new() };
        if info.file_type().is_socket() && info.uid() == crate::runtime::own_uid() {
            found.extend(number.parse::<u32>().ok());
        }
    }
    found.sort_unstable();
    found.into_iter().map(|number| format!(":{number}")).collect()
}

/// The `-auth FILE` of this user's X server process, or `None` when it has no such argument.
///
/// It refuses a process of another user and an unsafe file: the path must be absolute and name a regular file of
/// this user that others cannot write.
#[cfg(target_os = "linux")]
pub fn x11_cookie_file(server: u32) -> std::io::Result<Option<PathBuf>> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let line = own_command_line(server)?;
    let mut arguments = line.split(|byte| *byte == 0).skip_while(|argument| *argument != b"-auth");
    if arguments.next().is_none() {
        return Ok(None);
    }
    let path = PathBuf::from(OsStr::from_bytes(arguments.next().unwrap_or_default()));
    let info = std::fs::symlink_metadata(&path)?;
    let owned = info.uid() == crate::runtime::own_uid() && info.mode() & 0o022 == 0;
    if path.is_absolute() && info.is_file() && owned {
        Ok(Some(path))
    } else {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

/// The browser of one request, and the request without its slot field.
#[derive(Debug)]
pub struct Selected {
    pub request: Object,
    pub profile: Option<Profile>,
    pub slot: Option<String>,
}

/// Select the browser of one CDP pin.
///
/// With a root, a request must name a slot: the broker never guesses. Without one, a slot request is refused and
/// the single profile is used. `passed` is the connection that the CLI passed with this request to a broker in
/// its own account; there it takes the profile's place.
pub fn select(
    request: &Object,
    profile: Option<&Profile>,
    slots: Option<&BrowserSlots>,
    passed: Option<Arc<dyn LiveBrowser>>,
) -> Result<Selected, SlotError> {
    let mut request = request.clone();
    let taken = || match passed {
        Some(passed) => Ok(Profile::Live(passed)),
        None if cfg!(windows) => refused(WINDOWS_MISSING),
        None if cfg!(target_os = "macos") => refused(MACOS_MISSING),
        None => refused(MISSING),
    };
    let Some(name) = request.shift_remove(FIELD) else {
        if let Some(slots) = slots {
            return Err(slots.required());
        }
        let profile = match profile {
            Some(_) if own_account() => Some(taken()?),
            profile => profile.cloned(),
        };
        return Ok(Selected { request, profile, slot: None });
    };
    let Some(name) = name.as_str().filter(|name| valid_name(name)) else { return refused(INVALID) };
    let Some(slots) = slots else { return refused(UNSUPPORTED) };
    // The CLI found and checked the slot's profile for a broker in its own account.
    let profile = if own_account() { taken()? } else { Profile::Folder(slots.profile(name)?) };
    Ok(Selected { request, profile: Some(profile), slot: Some(name.to_owned()) })
}

/// The extension route is paired to one browser, so a slot never selects it.
pub fn refuse_extension(request: &Object) -> Result<(), SlotError> {
    if request.contains_key(FIELD) { refused(EXTENSION) } else { Ok(()) }
}

/// The slot fields of the broker's status.
pub fn status(slots: Option<&BrowserSlots>, endpoint: impl Fn(&Path) -> CdpResult<Endpoint>) -> Object {
    let mut result = Object::new();
    if let Some(slots) = slots {
        result.insert("browser_profile_root".into(), json!(slots.root.to_string_lossy()));
        result.insert("browser_slots".into(), json!(slots.names()));
        if !own_account() {
            result.insert("browser_slots_live".into(), json!(slots.live(endpoint)));
        }
    }
    result
}

/// The slots as this user sees them, for the status of a broker in its own account.
///
/// Such a broker cannot read the desktop user's slot folders, so its own list is empty. The CLI lists the root
/// that the broker names, and checks each port file as a pin would.
pub fn client_status(capabilities: &Object, broker_uid: Option<u32>) -> Object {
    let root = capabilities.get("browser_profile_root").and_then(Value::as_str).map(Path::new);
    let Some(root) =
        root.filter(|root| root.is_absolute() && has_integer(capabilities, "cdp_handoff_protocol"))
    else {
        return Object::new();
    };
    let Ok(slots) = BrowserSlots::new(root) else { return Object::new() };
    let live = slots.live(|path| endpoint(path, broker_uid.as_slice()));
    Object::from_iter([
        ("browser_slots".to_owned(), json!(slots.names())),
        ("browser_slots_live".to_owned(), json!(live)),
    ])
}

fn has_integer(object: &Object, key: &str) -> bool {
    object.get(key).is_some_and(|value| value.is_i64() || value.is_u64())
}

/// The slot that a command names: its option, else the desktop's variable.
pub fn chosen(option: Option<&str>) -> Option<String> {
    let variable = || std::env::var(ENV).ok().filter(|name| !name.is_empty());
    option.map(str::to_owned).or_else(variable)
}

/// The slot field to add to a pin request. The error is a refusal to print before anything is sent.
///
/// `option` is the value of `--browser-slot` and `variable` the desktop's variable. Only the option is an error on
/// the extension route or with a broker that has one profile: the variable is set in every shell of an agent
/// desktop.
pub fn request_field(
    option: Option<&str>,
    variable: Option<&str>,
    capabilities: &Object,
    route: &str,
) -> Result<Option<String>, String> {
    let Some(name) = option.or(variable.filter(|name| !name.is_empty())) else { return Ok(None) };
    if route == "extension" {
        return if option.is_some() { Err(format!("{EXTENSION}; request not sent")) } else { Ok(None) };
    }
    if option.is_none() && !capabilities.get("browser_profile_root").is_some_and(Value::is_string) {
        return Ok(None);
    }
    if !valid_name(name) {
        let source = if option.is_some() { "--browser-slot" } else { ENV };
        return Err(format!("{source} is not a slot name such as slot1; request not sent"));
    }
    if capabilities.get("browser_slot_protocol").and_then(Value::as_i64) != Some(PROTOCOL) {
        return Err(
            "broker lacks browser slot protocol 1; require broker 0.30.0 or newer; request not sent".into()
        );
    }
    Ok(Some(name.to_owned()))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::testing::private_folder;
    use std::os::unix::fs::symlink;

    fn root() -> (tempfile::TempDir, BrowserSlots) {
        let (keep, folder) = private_folder();
        for name in ["slot1", "slot10", "slot2", "slot0", "notaslot"] {
            std::fs::create_dir(folder.join(name)).unwrap();
        }
        symlink(folder.join("slot1"), folder.join("slot5")).unwrap();
        std::fs::write(folder.join("slot6"), "").unwrap();
        (keep, BrowserSlots::new(&folder).unwrap())
    }

    fn request(value: Value) -> Object {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn slots_are_real_folders_in_the_order_of_their_numbers() {
        let (_keep, slots) = root();
        assert_eq!(slots.names(), ["slot1", "slot2", "slot10"]);
        let link = slots.root.join("root");
        symlink(&slots.root, &link).unwrap();
        assert!(BrowserSlots::new(&link).unwrap().names().is_empty());
        let live = slots.live(|path| {
            if path.ends_with("slot2") {
                Ok(Endpoint { port: 1, path: String::new() })
            } else {
                Err(TargetError::Unavailable)
            }
        });
        assert_eq!(live, ["slot2"]);
        let shown = status(Some(&slots), |_| Err(TargetError::Unavailable));
        assert_eq!(shown["browser_slots"], json!(["slot1", "slot2", "slot10"]));
        assert_eq!(shown["browser_slots_live"], json!([]));
        assert!(status(None, |_| Err(TargetError::Unavailable)).is_empty());
    }

    #[test]
    fn every_refusal_is_a_known_message() {
        let (_keep, slots) = root();
        let single = Profile::Folder("/synthetic".into());
        let refusal = |name: Value, slots: Option<&BrowserSlots>| {
            let error =
                select(&request(json!({"browser_slot": name})), Some(&single), slots, None).unwrap_err();
            assert!(valid_message(&error.0), "{error}");
            error.0
        };
        for name in [
            json!("slot0"),
            json!("slot100"),
            json!("../slot1"),
            json!("slot1/../slot2"),
            json!("slot1\n"),
            json!(1),
        ] {
            assert_eq!(refusal(name.clone(), Some(&slots)), INVALID);
            assert_eq!(refusal(name, None), INVALID);
        }
        let unknown = "browser slot unknown: slot5 (slots: slot1, slot2, slot10)";
        assert_eq!(refusal(json!("slot5"), Some(&slots)), unknown);
        assert_eq!(refusal(json!("slot1"), None), UNSUPPORTED);
        let missing = select(&request(json!({})), None, Some(&slots), None).unwrap_err();
        assert!(valid_message(&missing.0) && missing.0.ends_with("(slots: slot1, slot2, slot10)"));
        let extension = refuse_extension(&request(json!({"browser_slot": "slot1"}))).unwrap_err();
        assert!(valid_message(&extension.0) && refuse_extension(&request(json!({}))).is_ok());
        assert!(valid_message(&BrowserSlots::not_running("slot7").0) && !valid_message("other"));
    }

    #[test]
    fn a_request_selects_its_slot_or_the_one_profile() {
        let (_keep, slots) = root();
        let named = request(json!({"action": "x", "browser_slot": "slot2"}));
        let selected = select(&named, None, Some(&slots), None).unwrap();
        assert_eq!(selected.request, request(json!({"action": "x"})));
        assert_eq!(selected.slot.as_deref(), Some("slot2"));
        assert!(matches!(selected.profile, Some(Profile::Folder(path)) if path == slots.root.join("slot2")));
        let single = Profile::Folder("/synthetic".into());
        let selected = select(&request(json!({})), Some(&single), None, None).unwrap();
        assert!(selected.slot.is_none() && matches!(selected.profile, Some(Profile::Folder(_))));
    }

    #[test]
    fn the_slot_browser_is_a_process_of_this_user_with_this_profile() {
        let (_keep, slots) = root();
        let refused = Err(BrowserSlots::not_running("slot1"));
        assert_eq!(slots.chrome("slot1"), refused);
        let profile = slots.root.join("slot1");
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        let lock = |owner: String| {
            let _ = std::fs::remove_file(profile.join("SingletonLock"));
            symlink(owner, profile.join("SingletonLock")).unwrap();
        };
        let mut start = |argument: String| {
            std::process::Command::new("sh")
                .args(["-c", "read x; exit", "sh", &argument])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        for (argument, works) in [
            (format!("--user-data-dir={}", profile.display()), true),
            (format!("--user-data-dir={}0", profile.display()), false),
            (format!("x--user-data-dir={}", profile.display()), false),
        ] {
            let mut process = start(argument);
            lock(format!("{}-{}", host.trim_end(), process.id()));
            // The new process has its own arguments only after its exec.
            let title = format!("/proc/{}/cmdline", process.id());
            while !std::fs::read_to_string(&title).unwrap().contains("--user-data-dir") {
                std::thread::yield_now();
            }
            assert_eq!(slots.chrome("slot1") == Ok(process.id()), works);
            lock(format!("other-host-{}", process.id()));
            assert_eq!(slots.chrome("slot1"), refused);
            drop(process.stdin.take());
            process.wait().unwrap();
        }
        lock(format!("{}-1", host.trim_end()));
        assert_eq!(slots.chrome("slot1"), refused);
        assert!(slots.chrome("slot3").unwrap_err().0.starts_with("browser slot unknown"));
    }

    #[test]
    fn a_display_cookie_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_keep, folder) = private_folder();
        let file = folder.join("cookie");
        std::fs::write(&file, "").unwrap();
        let cookie = |arguments: &[&str]| {
            let mut process = std::process::Command::new("sh")
                .args(["-c", "read x; exit", "server"])
                .args(arguments)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let title = format!("/proc/{}/cmdline", process.id());
            while !std::fs::read_to_string(&title).unwrap().contains("server") {
                std::thread::yield_now();
            }
            let found = x11_cookie_file(process.id());
            drop(process.stdin.take());
            process.wait().unwrap();
            found
        };
        let path = file.to_str().unwrap();
        for (mode, works) in [(0o600, true), (0o644, true), (0o620, false)] {
            std::fs::set_permissions(&file, PermissionsExt::from_mode(mode)).unwrap();
            assert_eq!(cookie(&["-auth", path]).ok(), works.then(|| Some(file.clone())));
        }
        assert_eq!(cookie(&["-other"]).unwrap(), None);
        assert!(cookie(&["-auth"]).is_err() && cookie(&["-auth", "relative"]).is_err());
        assert!(x11_cookie_file(1).is_err() || crate::runtime::own_uid() == 0);
    }

    #[test]
    fn only_an_explicit_slot_is_an_error_for_a_single_profile() {
        let single = request(json!({}));
        let slotted = request(json!({"browser_profile_root": "/x", "browser_slot_protocol": 1}));
        let field =
            |option, variable, capabilities, route| request_field(option, variable, capabilities, route);
        assert_eq!(field(Some("slot4"), Some("slot2"), &slotted, "cdp"), Ok(Some("slot4".into())));
        assert_eq!(field(None, Some("slot2"), &slotted, "cdp"), Ok(Some("slot2".into())));
        assert_eq!(field(None, Some("slot2"), &single, "cdp"), Ok(None));
        assert_eq!(field(None, Some("slot2"), &slotted, "extension"), Ok(None));
        for (option, capabilities, route) in [
            (Some("slot2"), &single, "cdp"),
            (Some("slot0"), &slotted, "cdp"),
            (Some("slot2"), &slotted, "extension"),
        ] {
            assert!(field(option, None, capabilities, route).unwrap_err().ends_with("; request not sent"));
        }
    }
}

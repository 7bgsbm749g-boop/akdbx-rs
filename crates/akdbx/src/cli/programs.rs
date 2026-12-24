//! The programs that this executable also is.
//!
//! Services, browsers and akdbx itself start them with a fixed first word. They are no commands for users: no
//! parser shows them, and they read their arguments themselves.

use crate::{extension_host, firefox_signing, site_access_server};
use std::ffi::OsString;

/// The native host of the private import. The program `akdbx-browser-import` starts it.
const BROWSER_IMPORT: &str = "browser-import-program";
/// The step of a release that has Mozilla sign the add-on.
const SIGNING: &str = "firefox-signing-program";
/// The child that makes one request to the add-on service.
pub const SIGNING_REQUEST: &str = "firefox-signing-request";
/// The server of the shared site-access database.
const SITE_ACCESS_SERVER: &str = "site-access-server";
/// The root helper that writes a captured secret to its file. A systemd socket unit starts it.
#[cfg(unix)]
const SECRET_SINK_HELPER: &str = "secret-sink-helper";

/// Run the program that the first word names, and return its exit status. `None`: the words are a command line.
pub fn run(words: &[OsString]) -> Option<i32> {
    let (name, arguments) = words.split_first()?;
    // These take their arguments as the system gives them.
    #[cfg(unix)]
    if name == super::isolate::account::COMMAND {
        return Some(super::isolate::account::main(arguments));
    }
    #[cfg(windows)]
    if let Some(status) = crate::windows::run_part(words) {
        return Some(status);
    }
    let program: fn(&[String]) -> i32 = match name.to_str()? {
        #[cfg(target_os = "linux")]
        crate::android_worker::COMMAND => crate::android_worker::main,
        #[cfg(target_os = "macos")]
        crate::macos_lock_helper::COMMAND => |_| crate::macos_lock_helper::run(),
        SITE_ACCESS_SERVER => site_access_server::main,
        extension_host::launcher::PROGRAM => super::extension::host_main,
        BROWSER_IMPORT => super::extension::import_main,
        SIGNING => firefox_signing::release_main,
        SIGNING_REQUEST => |_| firefox_signing::child_main(),
        #[cfg(unix)]
        SECRET_SINK_HELPER => |_| crate::sink_helper::main(),
        _ => return None,
    };
    let arguments: Option<Vec<String>> =
        arguments.iter().map(|argument| argument.to_str().map(str::to_owned)).collect();
    Some(arguments.map_or_else(
        || {
            super::output::warn("the arguments must be UTF-8 text");
            2
        },
        |arguments| program(&arguments),
    ))
}

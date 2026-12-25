//! The browser of the checkout transport: stricter checks of the profile folder and its port file, and shorter
//! limits of the connection, than password pins have.

use crate::browser_password::cdp::{Cdp, Limits, Result};
use crate::browser_password::endpoint::{Endpoint, Profile, open};
#[cfg(unix)]
use crate::target_error::TargetError;
use std::path::Path;
use std::time::Duration;

pub const CARD_LIMITS: Limits =
    Limits { messages: 128, message: 1024 * 1024, timeout: Duration::from_secs(2) };

/// Connect to the browser of a checkout pin.
pub fn connect(profile: &Profile) -> Result<Box<dyn Cdp>> {
    open(profile, browser_endpoint, CARD_LIMITS)
}

/// The endpoint of a private profile folder. The profile comes from the broker's configuration, never from a
/// request.
///
/// `writers`: the users that an ACL entry may let write a folder above the profile, such as a broker in its own
/// account that serves a vault there.
#[cfg(unix)]
pub fn browser_endpoint(profile: &Path, writers: &[u32]) -> Result<Endpoint> {
    use crate::browser_password::endpoint::read_port_file;
    use crate::runtime::{RuntimeFolder, open_runtime_folder};
    use std::os::fd::AsFd;

    let how = RuntimeFolder { writers, ..Default::default() };
    let (_, folder) = open_runtime_folder(profile, how).map_err(|_| TargetError::Unavailable)?;
    let data = read_port_file(folder.as_fd(), true)?;
    parse_port_file(&data).ok_or(TargetError::Unavailable)
}

/// Windows has one rule for the profile of every pin.
#[cfg(windows)]
pub fn browser_endpoint(profile: &Path, writers: &[u32]) -> Result<Endpoint> {
    crate::browser_password::endpoint::endpoint(profile, writers)
}

/// Exactly two lines: a port and the path of the browser's own WebSocket.
pub fn parse_port_file(data: &str) -> Option<Endpoint> {
    let lines = data.replace("\r\n", "\n");
    let lines = lines.strip_suffix(is_line_end).unwrap_or(&lines);
    let (port, path) = lines.split_once(is_line_end)?;
    let id = path.strip_prefix("/devtools/browser/")?;
    let digits = (1..=5).contains(&port.len()) && port.bytes().all(|c| c.is_ascii_digit());
    let known = (1..=80).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
    let port = port.parse().ok().filter(|port| digits && *port != 0)?;
    known.then(|| Endpoint { port, path: path.to_owned() })
}

/// The ASCII characters that end a line of a text.
fn is_line_end(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e')
}

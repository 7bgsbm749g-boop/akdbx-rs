//! The browser extension as a way to fill: broker, native messaging host, extension, page.
//!
//! This route lets the user's everyday browser stay free of a remote debugging port, which would give every process
//! of the same user full control of that profile. It is not a way to hide automation from a website.
//!
//! Two callers use it. An agent pins an element of a page and fills it as on the debugging route: a pin is good for
//! one use within 30 seconds, and no receipt has a value. The user clicks in the extension's popup, which shows
//! metadata only and fills after a choice.
//!
//! * The native host is a process of the same user that the browser starts for the fixed extension ID. It relays
//!   bounded JSON messages and keeps nothing.
//! * A connection receives values only after **pairing**. The extension keeps its key pair in the memory of the
//!   browser, and the broker keeps a hash of the public key for its own lifetime. The user approves a new key on the
//!   broker's private page with the master password, after a check that both sides show the same code.
//! * Every value is **sealed** for the paired extension and bound to the pin or selection that it answers. The sealed
//!   message has the tab, document, frame chain and kind that the broker authorized, and the extension fills only
//!   when they equal what the browser says. A host that changes messages gets ciphertext and no redirection.
//! * The identity of a frame comes from the browser and never from page content. The frame policies are those of the
//!   debugging route (`facts`).
//! * A captured secret comes back sealed under a second key, and the broker's signed origin statement tells the
//!   extension which broker key may receive it.
//!
//! Lock order: a component's own lock, then `ExtensionHub::paired`, then the hub's state. The state is a short lock:
//! nothing waits for the vault, the unlock link, a connection or another component while it is held.

mod channel;
mod delivery;
pub mod facts;
mod frames;
mod hub;
mod pages;
mod pairing;
mod pins;
mod popup;
pub mod refusals;
mod routed;
pub mod seal;
#[cfg(test)]
pub(crate) mod tests;
pub mod versions;

#[cfg(windows)]
pub use channel::PipeHost;
#[cfg(unix)]
pub use channel::SocketHost;
pub use channel::{Channel, HostConnection};
pub use hub::{Digest, ExtensionHub};
pub use pages::ExtensionRoutes;
pub use pairing::pairing_code;
pub use pins::{ExtensionPin, PinKind};
pub(crate) use pins::{Needs, PinCall};
pub use refusals::ExtensionError;
pub use routed::{RoutedPin, RoutedTargets, Routes};
pub use versions::{EXTENSION_VERSION, built_version, version_status};

use versions::{FIREFOX_QR, QR, Version};

pub const EXTENSION_ID: &str = "jjoamaejjkldcjcpgncoomoaagdfimhg";
pub const EXTENSION_ORIGIN: &str = "chrome-extension://jjoamaejjkldcjcpgncoomoaagdfimhg/";
pub const FIREFOX_EXTENSION_ID: &str = "akdbx@akdbx.org";
pub const HOST_NAME: &str = "org.akdbx.extension";
pub const PROTOCOL: i64 = 1;
pub const DELIVERY: &str = "extension-dom-v1";
pub const CAPTURE_PROTOCOL: i64 = 1;
pub const CAPTURE_DELIVERY: &str = "extension-dom-read-v1";
/// The browsers with a native host, Chromium browsers first.
pub const BROWSERS: [&str; 6] = crate::notifications::pairing::BROWSERS;

/// The seconds that a pin lives.
pub const TTL: f64 = 30.0;
/// The seconds that a selection of the popup lives.
pub const MATCH_TTL: f64 = 60.0;
/// A pending pairing link lasts one hour: people often open a setup link well after the agent gives it. A pairing
/// still needs the master password, and a restart of the broker or the browser ends it.
pub const PAIRING_TTL: f64 = 3600.0;
/// A texted code that never reached the field can go back to the inbox for this time.
pub const RESTORE_TTL: f64 = 30.0;
pub const MAX_CHANNELS: usize = 4;
pub const MAX_PINS: usize = 16;
pub const MAX_MATCH_HANDLES: usize = 64;
pub const MAX_PAIRINGS: usize = 8;
pub const MAX_RESTORES: usize = 16;
const MAX_FRAMES: usize = 64;
const MAX_TABS: usize = 4;
const MAX_ENTRIES: usize = 20;
/// The size of the encoded entries before they are sealed. It leaves room for Base64 and the facts in a message.
const MATCH_BUDGET: usize = 36 * 1024;
const MAX_POPUP_REQUESTS: usize = 4;
const MAX_POPUP_TEXTS: usize = 8;
/// A value of 4096 characters of 3 bytes and its chain, sealed and encoded, fits with room. A message of the host
/// has at most 64 KiB.
const MAX_CAPTURE_SEALED: usize = 48 * 1024;
const ALREADY_CLOSED: &str = "connection closed";

/// How a fill reaches the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillRoute {
    Cdp,
    Extension,
}

impl FillRoute {
    pub const ALL: [FillRoute; 2] = [FillRoute::Cdp, FillRoute::Extension];
    pub const INVALID: &str = "default fill route must be cdp or extension";

    pub fn name(self) -> &'static str {
        match self {
            FillRoute::Cdp => "cdp",
            FillRoute::Extension => "extension",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|route| route.name() == name)
    }
}

impl Default for FillRoute {
    /// On macOS a browser of the user has no debugging port that the broker can check.
    fn default() -> Self {
        if cfg!(target_os = "macos") { FillRoute::Extension } else { FillRoute::Cdp }
    }
}

/// The first version whose read pins decode a QR code in this browser.
fn qr_version(browser: &str) -> Option<Version> {
    BROWSERS.contains(&browser).then_some(if browser == "firefox" { FIREFOX_QR } else { QR })
}

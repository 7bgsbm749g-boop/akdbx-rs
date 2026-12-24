//! The versions of the fill extension: what each one can do, and which build a browser runs.
//!
//! The extension has a version of its own, `MAJOR.MINOR.PATCH`. A build adds a fourth part from its contents, and a
//! loaded extension reports all four parts. An older extension never gets a request that it does not know.

use crate::json::Value;
use std::sync::LazyLock;

pub type Version = (u32, u32, u32);

/// The first version that reads secrets and holds the owners of child frames.
pub const CAPTURE: Version = (0, 4, 0);
/// Identity pins with an explicit field purpose.
pub const FIELD_PURPOSE: Version = (0, 7, 0);
/// Identity fills that also tell the page's scripts.
pub const NOTIFY_PAGE: Version = (0, 9, 0);
pub const TOTP: Version = (0, 10, 0);
/// The toolbar popup fills authenticator codes.
pub const POPUP_TOTP: Version = (0, 12, 0);
/// Verification-code pins, for texted codes and webhook addresses.
pub const CODE: Version = (0, 13, 0);
/// Read pins that decode a QR code in the page.
pub const QR: Version = (0, 14, 0);
/// The first Firefox build that decodes only from an origin-clean canvas. A content script with access to all sites
/// could read a tainted one there.
pub const FIREFOX_QR: Version = (0, 14, 2);
/// The toolbar popup offers texted codes for a focused one-time-code field.
pub const POPUP_SMS: Version = (0, 15, 0);
/// Card pins with an explicit field purpose, and expiry lists made of ARIA roles.
pub const CARD_PURPOSE: Version = (0, 18, 0);
/// Pins of one box of a split phone-digit challenge.
pub const PHONE_DIGIT: Version = (0, 20, 0);
/// Read pins that focus their element themselves.
pub const READ_FOCUS: Version = (0, 25, 0);
/// Codes for a field whose pattern has a whole-code digit branch.
pub const TOTP_ALTERNATION: Version = (0, 25, 1);
/// Password and read pins that name a page without focus.
pub const FOCUS_REFUSAL: Version = (0, 26, 0);
/// Card pins in a frame of another origin, found from the browser's own frame chain.
pub const CARD_FRAME: Version = (0, 27, 0);
/// The checks of a password pin without the pin.
pub const EXPLAIN: Version = (0, 28, 0);
/// Card and address pins with the digest of a long frame address, and addresses in a processor's frame.
pub const CHECKOUT_FRAME: Version = (0, 30, 0);
/// National phone numbers.
pub const TEL_NATIONAL: Version = (0, 30, 3);
pub const BDAY: Version = (0, 32, 0);
/// The API page of Namecheap.
pub const NAMECHEAP: Version = (0, 32, 4);
/// The check of the form for an IP address.
pub const NAMECHEAP_IP: Version = (0, 32, 5);

const LONGEST: usize = 23;

/// The version in the packaged manifest.
pub static EXTENSION_VERSION: LazyLock<String> = LazyLock::new(|| {
    let manifest: Value = serde_json::from_str(include_str!("../../assets/fill_extension/manifest.json"))
        .expect("the packaged manifest is JSON");
    manifest["version"].as_str().expect("the packaged manifest has a version").to_owned()
});

/// The fourth part of the version: the first 16 bits of the hash over the files of the built extension.
/// `tools/extension_interop.py` checks it, and a changed asset needs a new number.
const BUILD: u16 = 11;

static BUILT_VERSION: LazyLock<String> = LazyLock::new(|| format!("{}.{BUILD}", *EXTENSION_VERSION));

/// The version that an extension built by this program reports.
pub fn built_version() -> &'static str {
    &BUILT_VERSION
}

/// The parts of a reported version: three numbers of at most five digits, and maybe a build of at most nine.
fn parse(version: &str) -> Option<Version> {
    let number = |part: &str, longest: usize| -> Option<u32> {
        let plain = (1..=longest).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
        if plain && (part == "0" || !part.starts_with('0')) { part.parse().ok() } else { None }
    };
    let parts: Vec<&str> = version.split('.').collect();
    if version.len() > LONGEST || !(3..=4).contains(&parts.len()) {
        return None;
    }
    if let Some(build) = parts.get(3) {
        number(build, 9)?;
    }
    Some((number(parts[0], 5)?, number(parts[1], 5)?, number(parts[2], 5)?))
}

pub fn valid_extension_version(version: &str) -> bool {
    parse(version).is_some()
}

/// The three parts that order versions. The build does not.
pub fn version_parts(version: &str) -> Option<Version> {
    parse(version)
}

pub fn text((major, minor, patch): Version) -> String {
    format!("{major}.{minor}.{patch}")
}

/// How a loaded extension compares with the one that this program ships.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Current,
    /// Also an extension that reports no version.
    Outdated,
    Newer,
    /// The worker found a newer build on disk and runs the old one: a restart or a reload fixes it.
    Stale,
    /// The same version with other contents than this program builds.
    Mismatch,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::Current => "current",
            Status::Outdated => "outdated",
            Status::Newer => "newer",
            Status::Stale => "stale",
            Status::Mismatch => "mismatch",
        }
    }
}

pub fn version_status(version: Option<&str>, stale: bool) -> Status {
    let Some(version) = version else { return Status::Outdated };
    if stale {
        return Status::Stale;
    }
    let (loaded, shipped) = (parse(version), parse(&EXTENSION_VERSION));
    if loaded == shipped {
        return if version == built_version() { Status::Current } else { Status::Mismatch };
    }
    if loaded < shipped { Status::Outdated } else { Status::Newer }
}

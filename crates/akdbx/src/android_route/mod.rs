//! Fill one verified field on a configured Android device.
//!
//! The broker speaks adb's host and shell protocols itself, on a loopback connection to the operator's adb server
//! whose owner it checks, and starts a small helper on the device with `app_process` as the adb shell user. A value
//! travels only on that connection's standard input to the helper, or (web pages) over a DevTools connection proven
//! to be the app's. It is never an adb or shell argument, never on the clipboard, and never in a response, an error
//! message or a log.
//!
//! - App fields and Google account sign-in: the helper finds the exact field through the platform's accessibility
//!   API (UiAutomation), checks the app, its signing certificate, task and field again, empties the field, sets the
//!   value (ACTION_SET_TEXT) and confirms that the field holds it.
//! - Chrome tabs and Custom Tabs: Chrome's accessibility tree can be stale, so the broker reads the page through
//!   Chrome's DevTools socket (adb forwards it to a loopback port only until the broker connects). Any app could
//!   hold that socket's name, so before a value moves the field is emptied and focused, the helper types a random
//!   check string as key events that Android delivers only to windows of Chrome's app user (after it checks that
//!   Chrome is focused in the pinned task and its own address bar shows the pinned host), and the broker reads the
//!   pinned element's text and compares it with that string itself. The broker then sets the value on that element
//!   over the same, now proven, connection.
//!
//! The site that a pin may receive a credential for is one of:
//!
//! - the page in Chrome (com.android.chrome, signed by Google): the exact origin of the one visible, focused tab,
//!   whose host must match Chrome's address bar;
//! - Google's account sign-in in Google Play services: <https://accounts.google.com>, for an email pin and for the
//!   one-run sign-in (consumer accounts only);
//! - a native field of any other app, when the agent names a site whose Digital Asset Links share its credentials
//!   with that app's package and current signing certificate;
//! - a sign-in page in a web view inside another app: prove first, otherwise approve once. When the app turned on
//!   web contents debugging, the broker reads the page through that web view's DevTools socket and proves the
//!   connection as for Chrome (typed keys that only the pinned app's windows receive), so the page's exact origin
//!   decides. Otherwise the user approves, on a private page with the master password, that this one app (package
//!   and signing certificate) may receive one login; the fill then goes through the accessibility helper. Both
//!   serve sign-in modes only.

pub mod adb;
mod answers;
mod asset_links;
mod config;
mod delivery;
pub mod devtools;
mod pins;
pub(crate) mod process;
mod services;
mod sign_in;
mod webview;

pub use adb::{Adb, AdbStream, PeerCheck};
pub use asset_links::{Fetch, asset_link_allows};
#[cfg(unix)]
pub(crate) use config::read_private_file;
pub use config::{
    CONFIG_ENV, Device, MAX_DEVICES, Managed, default_config_path, is_avd_name, is_device_name, is_serial,
    load_devices,
};
pub use delivery::Checks;
pub use devtools::{Handshake, PageConnection, PageScripts};
pub use pins::{AndroidPin, AndroidTargets, FocusedApp, Services};
pub use services::services;
pub use sign_in::{CodeSource, SignIn, SignInError};
pub use webview::WEBVIEW_NOT_LINKED;

use crate::json::{Object, Value, json};
use crate::site_url::{self, Origin};
use crate::target_error::TargetError;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::time::Duration;

pub const PROTOCOL: u64 = 1;
pub const DELIVERY: &str = "android-accessibility-set-text-v1";
/// A value set on the exact page element over a DevTools connection that typed key events (which only Chrome's
/// windows receive) proved to be Chrome's.
pub const CHROME_DELIVERY: &str = "android-chrome-verified-dom-v1";
/// The same proof and delivery in a web view of another app, over its DevTools socket.
pub const WEBVIEW_DELIVERY: &str = "android-webview-verified-dom-v1";
pub const READ_DELIVERY: &str = "android-chrome-verified-read-v1";
pub const WEBVIEW_PROTOCOL: u64 = 1;
/// A web view can show more than one page; the operator chooses one with `--page`.
pub const WEBVIEW_PAGES_PROTOCOL: u64 = 1;
/// The time in which a pin must be used, in seconds.
pub const PIN_TTL: f64 = 30.0;

/// The CLI's reply budget for a fill that can reach an Android pin. The fill-start deadline stays 4 seconds; a fill
/// that started runs the helper's typed check, which can take 5 to 10 seconds right after a cold boot of an emulator.
/// A single-field fill is bounded by about 4 seconds, `HELPER_TIMEOUT` and 9 seconds.
pub const FILL_REPLY_TIMEOUT: Duration = Duration::from_secs(60);
pub const HELPER_TIMEOUT: Duration = Duration::from_secs(25);

const CHROME_PACKAGE: &str = "com.android.chrome";
const GMS_PACKAGE: &str = "com.google.android.gms";
const APP_SCHEME: &str = "androidapp";

pub const GMAIL_ONLY: &str = "google-sign-in fills the password only for a @gmail.com or @googlemail.com account: \
                              another domain can send the sign-in to its own company page, whose site akdbx cannot \
                              read; no value sent";
pub const ORIGIN_MISMATCH: &str =
    "autofill not started: the pinned Android app or page is not this entry's site; no value sent";
pub const MANAGED_LINUX_ONLY: &str = "managed Android emulators require a Linux host with systemd --user and KVM; \
                                      on this host run the emulator or device yourself and register it as attached";
const SPEAK_PASSWORD_REFUSAL: &str = "device lets accessibility services read password text; on the device run \
                                      \"settings put secure speak_password 0\" (adb shell), then pin again";
const GOOGLE_SECRETS_REFUSAL: &str = "Google sign-in takes the password and code only through \
                                      \"akdbx android google-sign-in\"; pin only the email here";
const MALFORMED: &str = "Android helper answer malformed";

/// Why a request to a device did not work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AndroidError {
    /// A refusal whose message is fixed text or helper text with no secret.
    Refused(Cow<'static, str>),
    /// The device, its connection or its page failed. The caller answers with a text of its own.
    Failed,
}

pub type Result<T> = std::result::Result<T, AndroidError>;

impl AndroidError {
    /// The text of a refusal, for the answer.
    pub fn message(&self) -> Option<&str> {
        match self {
            AndroidError::Refused(message) => Some(message),
            AndroidError::Failed => None,
        }
    }
}

impl fmt::Display for AndroidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message().unwrap_or("Android device unavailable"))
    }
}

impl std::error::Error for AndroidError {}

impl From<&'static str> for AndroidError {
    fn from(message: &'static str) -> Self {
        AndroidError::Refused(Cow::Borrowed(message))
    }
}

impl From<String> for AndroidError {
    fn from(message: String) -> Self {
        AndroidError::Refused(Cow::Owned(message))
    }
}

impl From<TargetError> for AndroidError {
    fn from(_: TargetError) -> Self {
        AndroidError::Failed
    }
}

impl From<io::Error> for AndroidError {
    fn from(_: io::Error) -> Self {
        AndroidError::Failed
    }
}

fn refuse<T>(message: impl Into<AndroidError>) -> Result<T> {
    Err(message.into())
}

/// The selected entry may not fill the pinned app or page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AndroidMismatch;

/// What a pin's field takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Login,
    Username,
    Password,
    Totp,
    Sms,
    Card,
    Identity,
    Read,
}

impl Mode {
    pub const ALL: [Mode; 8] = [
        Mode::Login,
        Mode::Username,
        Mode::Password,
        Mode::Totp,
        Mode::Sms,
        Mode::Card,
        Mode::Identity,
        Mode::Read,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Login => "login",
            Mode::Username => "username",
            Mode::Password => "password",
            Mode::Totp => "totp",
            Mode::Sms => "sms",
            Mode::Card => "card",
            Mode::Identity => "identity",
            Mode::Read => "read",
        }
    }

    pub fn parse(name: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|mode| mode.name() == name)
    }

    /// The values of a sign-in: the only ones that a web view inside another app takes.
    fn signs_in(self) -> bool {
        matches!(self, Mode::Login | Mode::Username | Mode::Password | Mode::Totp)
    }
}

/// How the site of a pin was decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Chrome,
    WebView,
    AppApproval,
    AssetLinks,
    GoogleSignIn,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Chrome => "chrome",
            Source::WebView => "webview",
            Source::AppApproval => "app-approval",
            Source::AssetLinks => "asset-links",
            Source::GoogleSignIn => "google-sign-in",
        }
    }

    pub fn delivery(self) -> &'static str {
        match self {
            Source::Chrome => CHROME_DELIVERY,
            Source::WebView => WEBVIEW_DELIVERY,
            _ => DELIVERY,
        }
    }
}

/// Why the app of a web view may show the site of its page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppProof {
    /// The site's Digital Asset Links name the app.
    AssetLinks,
    /// The login must also approve this exact app.
    Approval,
}

impl AppProof {
    pub fn name(self) -> &'static str {
        match self {
            AppProof::AssetLinks => "asset-links",
            AppProof::Approval => "approval",
        }
    }
}

/// What may fill a pin: a login of an exact web origin, or a login that approves an exact app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Site {
    Web(Origin),
    App { package: String, signer: String },
}

impl Site {
    /// The web origin, unless the pin is for an app.
    pub fn origin(&self) -> Option<&Origin> {
        match self {
            Site::Web(origin) => Some(origin),
            Site::App { .. } => None,
        }
    }
}

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Site::Web(origin) => origin.fmt(f),
            Site::App { package, .. } => write!(f, "{APP_SCHEME}://{package}"),
        }
    }
}

/// The origin of Google's account sign-in.
pub fn google_sign_in_origin() -> Origin {
    Origin { secure: true, host: "accounts.google.com".into(), port: 443 }
}

/// The Android fields of the broker's capabilities.
pub fn capabilities(configured: bool) -> Object {
    let modes =
        |keep: fn(&Mode) -> bool| -> Vec<_> { Mode::ALL.into_iter().filter(keep).map(Mode::name).collect() };
    let fields = json!({
        "android_fill_protocol": PROTOCOL,
        "android_fill_delivery": DELIVERY,
        "android_chrome_delivery": CHROME_DELIVERY,
        "android_generated_password": true,
        "android_pending_totp": true,
        "android_read_delivery": READ_DELIVERY,
        "android_fill_modes": modes(|_| true),
        "android_devices_configured": configured,
        "android_webview_protocol": WEBVIEW_PROTOCOL,
        "android_webview_delivery": WEBVIEW_DELIVERY,
        "android_webview_modes": modes(|mode| mode.signs_in()),
        "android_webview_pages": WEBVIEW_PAGES_PROTOCOL,
        // Attached devices work on every broker host; managed emulators need systemd and KVM.
        "android_managed_emulators": cfg!(target_os = "linux"),
    });
    if let Value::Object(fields) = fields { fields } else { Object::new() }
}

/// The time that a fill's reply may take, when the broker has Android devices.
///
/// A pin token does not show its route. With a shorter budget the CLI would stop waiting during a started Android
/// fill: the broker then refuses before the value (its caller left), but the CLI can only report a lost connection.
pub fn fill_reply_timeout(capabilities: &Object) -> Option<Duration> {
    (capabilities.get("android_devices_configured") == Some(&json!(true))).then_some(FILL_REPLY_TIMEOUT)
}

/// A number that equals `wanted`, also when it is written as `1.0` or `true`.
fn equals(value: Option<&Value>, wanted: u64) -> bool {
    match value {
        Some(Value::Number(number)) => number.as_f64() == Some(wanted as f64),
        Some(Value::Bool(flag)) => u64::from(*flag) == wanted,
        _ => false,
    }
}

/// True when the object has a key that is not in the list.
fn has_other_keys(object: &Object, keys: &[&str]) -> bool {
    object.keys().any(|key| !keys.contains(&key.as_str()))
}

/// A JSON integer. A number with a decimal point is not one.
fn is_integer(value: &Value) -> bool {
    value.is_i64() || value.is_u64()
}

/// At most 200 characters of a text from a page or device.
fn clip(text: &str) -> &str {
    crate::text::truncate(text, 200)
}

/// The origin of an HTTPS page.
fn origin_of(url: &str) -> Option<Origin> {
    site_url::https_origin(url).ok()
}

/// Whether Chrome's address bar shows the host of an origin, and its port when it is not the default.
///
/// Chrome hides a leading `www.`. The DevTools origin stays the exact origin.
fn authority_matches(authority: &str, origin: &Origin) -> bool {
    // Chrome shows an IPv6 address in brackets.
    let host = if origin.host.contains(':') { format!("[{}]", origin.host) } else { origin.host.clone() };
    let mut hosts = BTreeSet::new();
    if let Some(short) = host.strip_prefix("www.").filter(|short| !short.is_empty()) {
        hosts.insert(short.to_owned());
    }
    hosts.insert(host);
    // Chrome shows an internationalized host in Unicode; DevTools gives its ASCII form.
    let shown: Vec<_> = hosts
        .iter()
        .filter(|host| host.contains("xn--"))
        .filter_map(|host| match idna::domain_to_unicode(host) {
            (shown, Ok(())) => Some(shown),
            _ => None,
        })
        .collect();
    hosts.extend(shown);
    hosts.iter().any(|host| {
        origin.port == 443 && authority == host
            || authority.strip_prefix(host.as_str()).and_then(|rest| rest.strip_prefix(':'))
                == Some(&origin.port.to_string())
    })
}

#[cfg(test)]
mod tests;

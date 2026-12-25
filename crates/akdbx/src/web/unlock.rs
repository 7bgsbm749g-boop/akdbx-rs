//! The unlock page.

use super::credentials::{Credentials, Problem, QUICK_FIELDS, Refusal, page_credentials};
use super::exchange::Exchange;
use super::form::{Form, Malformed, body_limit};
use super::key_fields::{
    Challenge, KeyChoice, Note, SHOW_SETUP, keys_section, quick_button, quick_setup_section, setup_option,
};
use super::portal::{error_line, password_field};
use super::{Response, Site};
use crate::broker::link::{Attempt, LinkStatus, UnlockLink};
use crate::hardware_key::TOUCH_TIMEOUT;
use crate::page_html::escape;
use std::time::Duration;

pub(crate) const OPEN_FAILED: &str = "Could not open the vault. This attempt did not count toward the link's limit. \
                                      Check that the database file is available, then try again.";
const BLOCKED: &str = "<p>This unlock link is blocked after three failed authentication attempts. It can no longer \
                       unlock the vault.</p><p>Ask your agent for a new unlock link. If you did not make these \
                       attempts, tell your agent. Someone else may have used a private link.</p>";
const READY: &str = "<p>The broker is ready. You may close this page.</p>";

/// The time for the touch of a hardware key of this computer.
pub(crate) const TOUCH_TIME: Duration = TOUCH_TIMEOUT.saturating_add(Duration::from_secs(20));

/// An attempt that ends with its request. After a result the end changes nothing.
pub(crate) struct Reserved<'a> {
    link: &'a UnlockLink,
    pub(crate) attempt: Attempt,
}

impl<'a> Reserved<'a> {
    pub(crate) fn new(link: &'a UnlockLink) -> Option<Self> {
        link.reserve_attempt().map(|attempt| Reserved { link, attempt })
    }
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        self.link.cancel_attempt(self.attempt);
    }
}

/// What the page shows besides an empty form.
#[derive(Clone, Copy, Default)]
struct Shown {
    keys: KeyChoice,
    /// The box that asks for the security key setup is selected.
    setup: bool,
}

fn invalid() -> Response {
    Response::page(404, "Not found", "<p>This unlock request is invalid.</p>")
}

fn blocked() -> Response {
    Response::page(403, "Unlock link blocked", BLOCKED)
}

fn bad_request() -> Response {
    Response::page(400, "Invalid request", "<p>The request was rejected.</p>")
}

/// The answer to a request that cannot try a password.
fn status_page(status: LinkStatus) -> Option<Response> {
    match status {
        LinkStatus::Invalid => Some(invalid()),
        LinkStatus::Blocked => Some(blocked()),
        LinkStatus::Unlocked => Some(Response::page(200, "Vault unlocked", READY)),
        LinkStatus::Ready => None,
    }
}

/// The page after this request unlocked the vault, never the page of an old link. `setup` offers the setup of a
/// security key; without it no setup token exists.
pub(super) fn unlocked_page(site: &Site, link: &UnlockLink, status: u16, setup: Option<&Note>) -> Response {
    let setup = setup.map_or_else(String::new, |note| quick_setup_section(link, &site.display_name(), note));
    Response::page(status, "Vault unlocked", &format!("{READY}{setup}"))
}

fn quick_form(link: &UnlockLink, action: &str) -> String {
    let button = quick_button(link, action, "Unlock with a security key", true);
    if button.is_empty() {
        return button;
    }
    format!(
        r#"<form data-unlock-form data-quick-form method="post" action="{action}" autocomplete="off">{button}</form><p class="setup-note quick-or">Or unlock with the master password:</p>"#
    )
}

/// The form for this request. Its token is always the one that authorized the request: a caller with an old link
/// must not see the new one.
fn unlock_page(exchange: &Exchange<'_>, status: u16, token: &str, error: &str, shown: Shown) -> Response {
    let (site, link) = (exchange.site, exchange.link);
    let action = format!("?token={}", escape(token));
    let keys = keys_section(site, link, shown.keys, Challenge::File);
    let encoding = if keys.is_empty() { "" } else { r#" enctype="multipart/form-data""# };
    let computer =
        format!("Unlock the vault on <strong><bdi>{}</bdi></strong>", escape(&site.display_name()));
    let line = match exchange.identity().filter(|_| site.local_origin.is_none()) {
        Some(login) => format!("{computer} as <strong>{}</strong>.", escape(&login)),
        None => format!("{computer}."),
    };
    let body = format!(
        r#"{}<p>{line}</p>{}<form data-unlock-form method="post" action="{action}"{encoding} autocomplete="off">{}{keys}{}<button type="submit" class="portal-submit unlock-submit" data-idle-label="Unlock vault" data-busy-label="Unlocking…"><span class="button-label">Unlock vault</span><span class="portal-progress unlock-progress" role="progressbar" aria-label="Unlocking" hidden></span></button></form><p id="unlock-status" class="portal-status unlock-status" role="status" aria-live="polite"></p>"#,
        error_line(error),
        quick_form(link, &action),
        password_field(true, true),
        setup_option(link, shown.setup),
    );
    Response::page(status, "Unlock vault", &body)
}

pub(super) fn show(exchange: &Exchange<'_>) -> Response {
    if exchange.identity().is_none() {
        return invalid();
    }
    let token = exchange.token();
    status_page(exchange.link.request_status(exchange.broker, &token))
        .unwrap_or_else(|| unlock_page(exchange, 200, &token, "", Shown::default()))
}

/// The credentials of a form, and whether it asks for the security key setup after this unlock.
fn read_credentials(exchange: &Exchange<'_>, raw: &[u8]) -> Result<(Credentials, bool), Malformed> {
    let mut form = Form::read(exchange.request.header("Content-Type"), raw)?;
    let setup = form.take_text(SHOW_SETUP)?;
    if setup
        .as_ref()
        .is_some_and(|setup| setup.as_str() != "on" || QUICK_FIELDS.iter().any(|name| form.has(name)))
    {
        return Err(Malformed);
    }
    Ok((page_credentials(&form, exchange.link.keyfile.is_some())?, setup.is_some()))
}

/// Try to unlock the vault. `None` when the time of the request was over before the slow work began.
pub(super) fn answer(exchange: &mut Exchange<'_>) -> Option<Response> {
    let (site, broker, link, request) = (exchange.site, exchange.broker, exchange.link, exchange.request);
    if exchange.identity().is_none() {
        return Some(invalid());
    }
    let token = exchange.token();
    if let Some(page) = status_page(link.request_status(broker, &token)) {
        return Some(page);
    }
    let length = request.content_length().and_then(|length| usize::try_from(length).ok()).unwrap_or(0);
    if !(1..=body_limit(request)).contains(&length) {
        return Some(bad_request());
    }
    let raw = exchange.read_body(length).ok()?;
    if exchange.expired() {
        return None;
    }
    if raw.len() != length {
        return Some(bad_request());
    }
    // Read the form before the attempt is counted: a malformed or empty one is no attempt.
    let Ok((credentials, setup)) = read_credentials(exchange, &raw) else { return Some(bad_request()) };
    drop(raw);
    let shown = Shown { setup, ..Shown::default() };
    let Some(reserved) = Reserved::new(link) else {
        // Every attempt that this link has left runs already.
        return Some(if link.is_blocked() {
            blocked()
        } else {
            let error = "Another unlock attempt is in progress. Wait for its result.";
            unlock_page(exchange, 429, &token, error, shown)
        });
    };
    if exchange.expired() {
        return None;
    }
    let _unlocks = link.lock_unlocks();
    // The wait for another key derivation can use up the time of this request. Never begin slow work for a client
    // that is gone.
    if exchange.expired() {
        return None;
    }
    if let Some(page) = status_page(link.attempt_status(broker, reserved.attempt, &token)) {
        return Some(page);
    }
    let opened = match &credentials {
        Credentials::Quick(answer) => answer.open(link, &site.parts.opener, &format!("?token={token}")),
        Credentials::Password(password, keys) => {
            if keys.as_ref().is_some_and(|keys| keys.broker_key) {
                exchange.extend(TOUCH_TIME);
            }
            let password = password.as_ref().map(|password| password.as_str());
            (site.parts.opener)(&link.database, password, link.keyfile.as_deref(), keys.as_ref())
                .map_err(Refusal::from)
        }
    };
    match opened {
        Ok(vault) => {
            broker.unlock(vault);
            link.record_success(reserved.attempt);
            // Only an unlock with the master password gets a setup token: a held key never adds more keys. A
            // hidden setup shows only when the form of this unlock asked for it.
            let offers =
                !matches!(credentials, Credentials::Quick(_)) && (setup || !link.quick.offer_hidden());
            Some(unlocked_page(site, link, 200, offers.then_some(&Note::None)))
        }
        Err(refusal) => Some(refused(exchange, &reserved, &token, credentials, &refusal, shown)),
    }
}

/// The page after an attempt that did not open the vault. Only wrong credentials count.
fn refused(
    exchange: &Exchange<'_>,
    reserved: &Reserved<'_>,
    token: &str,
    credentials: Credentials,
    refusal: &Refusal,
    shown: Shown,
) -> Response {
    let link = exchange.link;
    let (is_quick, keys) = match &credentials {
        Credentials::Quick(_) => (true, None),
        Credentials::Password(_, keys) => (false, keys.as_ref()),
    };
    // The key of the user's own computer comes first after the broker's key gave nothing usable, and stays first
    // after a try that brought its responses.
    let browser_first = refusal.prefers_browser(keys) || keys.is_some_and(|keys| !keys.responses.is_empty());
    let has_keys = keys.is_some();
    drop(credentials);
    let problem = refusal.problem(&exchange.site.display_name());
    if problem.is_some() {
        link.cancel_attempt(reserved.attempt);
    }
    match problem {
        Some(Problem::Quick(message)) => {
            let error = format!("{message}. This attempt did not count toward the link's limit.");
            unlock_page(exchange, 409, token, &error, Shown::default())
        }
        Some(Problem::HardwareKey(message)) => {
            let keys = KeyChoice { open: true, browser_first };
            unlock_page(exchange, 409, token, &message, Shown { keys, ..shown })
        }
        // An error of the store says nothing about the password.
        Some(Problem::Other) => unlock_page(exchange, 503, token, OPEN_FAILED, shown),
        None => {
            if link.record_failure(exchange.broker, reserved.attempt) || link.is_blocked() {
                return blocked();
            }
            let left = match link.remaining() {
                1 => "1 attempt left for this link; another failure blocks it.".to_owned(),
                left => format!("{left} attempts left for this link."),
            };
            let problem = if is_quick {
                "The security key did not unlock the vault."
            } else if has_keys {
                "Could not unlock the vault. Check your master password, key file and hardware key, and try again."
            } else {
                "Could not unlock the vault. Check your master password and try again."
            };
            let keys = KeyChoice { open: has_keys, browser_first };
            unlock_page(exchange, 401, token, &format!("{problem} {left}"), Shown { keys, ..shown })
        }
    }
}

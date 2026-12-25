//! The page of a pairing link: it shows what the user approves, and asks for the vault credentials.
//!
//! The browser extension, a phone and the passkey of the fill approvals share this page, so they share the check. A
//! locked broker unlocks with the same entry. An open one compares the credentials with its own and keeps none of them.
//! A failed attempt counts toward the limit of the present unlock link: a blocked link refuses the master password here
//! too, and a block or a new link ends every pairing link from before it. Only wrong credentials count, and not a
//! malformed form or an error of the vault store.

use super::approvals::{check_held, opens_by_keys, read_form};
use super::credentials::{Credentials, Problem, page_credentials};
use super::exchange::Exchange;
use super::form::{Form, Malformed};
use super::key_fields::{Challenge, KeyChoice, keys_section, quick_button};
use super::portal::{error_line, password_field, submit_button};
use super::unlock::{OPEN_FAILED, Reserved, TOUCH_TIME};
use super::{Response, Site};
use crate::broker::Broker;
use crate::broker::link::{LinkStatus, UnlockLink};
use crate::fill_approvals::{APPROVER_ROUTE, Approved};
use crate::page_html::escape;
use akdbx_kdbx::Vault;

/// The longest token that a component is asked about.
pub(crate) const LONGEST_TOKEN: usize = 128;
const BLOCKED: &str = "<p>Authentication attempts are blocked after three failures. Ask your agent for a new unlock \
                       link, then open the pairing page again. If you did not make these attempts, tell your agent: \
                       someone else has the link.</p>";

/// The texts of one kind of pairing page. None of them needs an escape.
pub(crate) struct Texts {
    pub title: &'static str,
    /// The page of a link that is over.
    pub gone: &'static str,
    pub confirm: &'static str,
    pub submit: &'static str,
    /// The button while the form is sent.
    pub busy: &'static str,
    /// The line below the form while it is sent, and after a lost reply.
    pub wait: &'static str,
    pub unconfirmed: &'static str,
    pub passkey: &'static str,
    /// How to start again after a refusal.
    pub again: &'static str,
}

/// The component that a pairing link belongs to.
pub(crate) trait Pairing {
    fn texts(&self) -> &'static Texts;

    /// Whether the link still works. This runs with the locks of the unlock link held.
    fn is_live(&self, token: &str) -> bool;

    /// What the user has to check, as ready markup. `None` for a link that is over.
    fn prompt(&self, token: &str) -> Option<String>;

    /// The page of a link that ended while its form waited for the credential check.
    fn ended(&self) -> &'static str {
        self.texts().gone
    }

    /// The page of a link that ended during the credential check.
    fn expired(&self) -> &'static str {
        self.texts().gone
    }

    /// The credentials are right: do what the link is for, once.
    fn approve(&self, token: &str) -> Approved;
}

/// The passkey of the fill approvals.
pub(super) struct Approver<'a>(pub &'a Broker);

impl Pairing for Approver<'_> {
    fn texts(&self) -> &'static Texts {
        &Texts {
            title: "Fill approval passkey",
            gone: "<p>This link has expired or is invalid. Run <code>akdbx approver enroll</code> (or \
                   <code>remove</code>) again for a new ten-minute link.</p>",
            confirm: "I asked for this change",
            submit: "Continue",
            busy: "Checking…",
            wait: "Checking vault credentials…",
            unconfirmed: "Not confirmed. Run the akdbx approver command again.",
            passkey: "Continue with a passkey",
            again: "Run the akdbx approver command again.",
        }
    }

    fn is_live(&self, token: &str) -> bool {
        self.0.fill_approvals.issued(APPROVER_ROUTE, token)
    }

    fn prompt(&self, token: &str) -> Option<String> {
        let change = self.0.fill_approvals.pairing_code(token)?;
        Some(format!("<p>Continue only if you asked to {}.</p>", escape(change)))
    }

    fn approve(&self, token: &str) -> Approved {
        self.0.fill_approvals.approve(self.0.writes.public_base().as_deref(), token)
    }
}

/// One request for the page of a live link.
struct Visit<'a> {
    site: &'a Site,
    broker: &'a Broker,
    link: &'a UnlockLink,
    pairing: &'a dyn Pairing,
    token: String,
    /// The address of the form, which a security key signs.
    action: String,
    /// What the user has to check. A link never changes what it asks for.
    prompt: String,
}

impl Visit<'_> {
    fn page(&self, status: u16, title: &str, body: &str) -> Response {
        self.site.named_page(status, title, body)
    }

    fn own(&self, status: u16, body: &str) -> Response {
        self.page(status, self.pairing.texts().title, body)
    }

    fn form(&self, status: u16, error: &str, choice: KeyChoice) -> Response {
        let texts = self.pairing.texts();
        let open = self.broker.vault();
        let vault = open.as_deref().map(|open| &*open.vault);
        let unlock = if vault.is_none() { "<p>The vault is locked: this also unlocks it.</p>" } else { "" };
        let keys = if opens_by_keys(vault) {
            // An open vault is checked in memory, so its challenge counts and not the one of the file.
            let challenge = vault.map_or(Challenge::File, |vault| Challenge::Open(vault.challenge()));
            keys_section(self.site, self.link, choice, challenge)
        } else {
            String::new()
        };
        let encoding = if keys.is_empty() { "" } else { r#" enctype="multipart/form-data""# };
        let quick = quick_button(self.link, &self.action, texts.passkey, false);
        let body = format!(
            r#"{}{}{unlock}<form data-unlock-form data-wait-text="{}" data-unconfirmed-text="{}" method="post" action="{}"{encoding} autocomplete="off"><label><input type="checkbox" name="confirmed" value="yes" required>{}</label>{quick}{}{keys}{}</form><p id="unlock-status" class="portal-status unlock-status" role="status" aria-live="polite"></p>"#,
            error_line(error),
            self.prompt,
            texts.wait,
            texts.unconfirmed,
            self.action,
            texts.confirm,
            password_field(quick.is_empty(), true),
            submit_button(texts.submit, texts.busy),
        );
        self.own(status, &body)
    }
}

fn gone(pairing: &dyn Pairing, body: &str) -> Response {
    Response::page(404, pairing.texts().title, body)
}

fn read_credentials(exchange: &mut Exchange<'_>) -> Result<Credentials, Malformed> {
    let raw = read_form(exchange)?.ok_or(Malformed)?;
    let mut form = Form::read(exchange.request.header("Content-Type"), &raw)?;
    if form.take_text("confirmed")?.is_none_or(|confirmed| confirmed.as_str() != "yes") {
        return Err(Malformed);
    }
    let credentials = page_credentials(&form, exchange.link.keyfile.is_some())?;
    let open = exchange.broker.vault();
    if matches!(credentials, Credentials::Password(None, _))
        && !opens_by_keys(open.as_deref().map(|open| &*open.vault))
    {
        // The open vault has a master password, so that decides.
        return Err(Malformed);
    }
    Ok(credentials)
}

/// Answer a request for the page of a pairing link.
pub(crate) fn answer(exchange: &mut Exchange<'_>, pairing: &dyn Pairing) -> Option<Response> {
    let (broker, link) = (exchange.broker, exchange.link);
    let token = exchange.token();
    let (Some(_), Some(prompt)) = (exchange.identity(), pairing.prompt(&token)) else {
        return Some(gone(pairing, pairing.texts().gone));
    };
    let action = format!("{}?token={}", exchange.request.path(), escape(&token));
    let visit = Visit { site: exchange.site, broker, link, pairing, token, action, prompt };
    let blocked = || Some(visit.own(403, BLOCKED));
    if link.is_blocked() {
        return blocked();
    }
    if exchange.is_get() {
        return Some(visit.form(200, "", KeyChoice::default()));
    }
    let Ok(credentials) = read_credentials(exchange) else {
        return Some(visit.own(400, "<p>Request rejected.</p>"));
    };
    if exchange.expired() {
        return None;
    }
    let Some(reserved) = Reserved::new(link) else {
        let error = "Another authentication attempt is in progress. Wait for its result.";
        return if link.is_blocked() {
            blocked()
        } else {
            Some(visit.form(429, error, KeyChoice::default()))
        };
    };
    {
        let _unlocks = link.lock_unlocks();
        if exchange.expired() {
            return None;
        }
        // The link or the block can have changed while this attempt waited.
        match link.pairing_status(reserved.attempt, || pairing.is_live(&visit.token)) {
            LinkStatus::Ready => {}
            LinkStatus::Blocked => return blocked(),
            _ => return Some(gone(pairing, pairing.ended())),
        }
        if let Some(refusal) = check(exchange, &visit, &reserved, credentials) {
            return Some(refusal);
        }
    }
    let texts = pairing.texts();
    Some(match pairing.approve(&visit.token) {
        Approved::Gone => gone(pairing, pairing.expired()),
        Approved::Failed(error) => {
            visit.own(409, &format!("<p>Not approved: {}. {}</p>", escape(error), texts.again))
        }
        Approved::Page { title, body } => visit.page(200, title, &body),
    })
}

/// Check the credentials, and open a locked vault with them. `None` when they are right.
fn check(
    exchange: &Exchange<'_>,
    visit: &Visit<'_>,
    reserved: &Reserved<'_>,
    credentials: Credentials,
) -> Option<Response> {
    let (broker, link) = (visit.broker, visit.link);
    let open = broker.vault();
    let vault: Option<&Vault> = open.as_deref().map(|open| &*open.vault);
    let by_keys = opens_by_keys(vault);
    let checked = match (vault, &credentials) {
        (Some(vault), _) => check_held(exchange, vault, &credentials, &visit.action),
        (None, Credentials::Quick(answer)) => {
            answer.open(link, &visit.site.parts.opener, &visit.action).map(|vault| {
                broker.unlock(vault);
                true
            })
        }
        (None, Credentials::Password(password, keys)) => {
            if keys.as_ref().is_some_and(|keys| keys.broker_key) {
                exchange.extend(TOUCH_TIME);
            }
            let password = password.as_ref().map(|password| password.as_str());
            let opened =
                (visit.site.parts.opener)(&link.database, password, link.keyfile.as_deref(), keys.as_ref());
            opened.map_err(Into::into).map(|vault| {
                broker.unlock(vault);
                true
            })
        }
    };
    let (is_quick, keys) = match &credentials {
        Credentials::Quick(_) => (true, None),
        Credentials::Password(_, keys) => (false, keys.as_ref()),
    };
    // After a try with the key of the user's own computer that way stays selected.
    let from_browser = keys.is_some_and(|keys| !keys.responses.is_empty());
    let has_keys = keys.is_some() && by_keys;
    let refusal = match checked {
        Ok(true) => {
            if vault.is_none() {
                link.record_success(reserved.attempt);
            }
            return None;
        }
        Ok(false) => None,
        Err(refusal) => Some(refusal),
    };
    let prefers_browser = refusal.as_ref().is_some_and(|refusal| refusal.prefers_browser(keys));
    drop(credentials);
    let problem = refusal.and_then(|refusal| refusal.problem(&visit.site.display_name()));
    if problem.is_some() {
        link.cancel_attempt(reserved.attempt);
    }
    Some(match problem {
        Some(Problem::Quick(message)) => visit.form(409, &format!("{message}."), KeyChoice::default()),
        Some(Problem::HardwareKey(message)) => {
            let choice = KeyChoice { open: true, browser_first: prefers_browser || from_browser };
            visit.form(409, &message, choice)
        }
        Some(Problem::Other) => visit.form(503, OPEN_FAILED, KeyChoice::default()),
        None if link.record_failure(broker, reserved.attempt) || link.is_blocked() => visit.own(403, BLOCKED),
        None => {
            let error = if is_quick {
                "The security key could not be verified."
            } else if has_keys {
                "Could not unlock the vault. Check the master password, key file and hardware key."
            } else {
                "The master password is not correct."
            };
            visit.form(401, error, KeyChoice { open: has_keys, browser_first: from_browser })
        }
    })
}

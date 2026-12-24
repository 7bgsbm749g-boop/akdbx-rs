//! The approval pages: the one place where the user widens what the broker trusts.
//!
//! An agent stages a request, and the page shows in plain words what would widen. Decline takes one click. Approve
//! also needs the vault credentials: the agent holds the address of this page, so a click alone could come from
//! the agent, and the agent never knows the master password. A wrong password counts toward the failed attempts of
//! the unlock link, and a block or a new link ends every approval page from before it.

use super::credentials::{Credentials, Problem, Refusal, page_credentials};
use super::exchange::Exchange;
use super::form::{Bytes, Form, Malformed, URLENCODED, body_limit, is_multipart};
use super::key_fields::{Challenge, KeyChoice, keys_section, quick_button};
use super::portal::{error_line, password_field, submit_button};
use super::response::outcome;
use super::save::expiry_note;
use super::unlock::{Reserved, TOUCH_TIME};
use super::{Response, Site};
use crate::broker::Broker;
use crate::broker::link::{LinkStatus, UnlockLink};
use crate::json::{Value, refused};
use crate::page_html::escape;
use crate::processor_list::is_trusted;
use crate::processor_records;
use crate::site_url::UrlParts;
use crate::totp::https_origin;
use crate::unlock_keys::held_keys_match;
use crate::writes::{Kind, State, Write};
use akdbx_kdbx::Vault;
use subtle::ConstantTimeEq;

const LINK_ENDED: &str = "unlock link blocked or replaced; start again";
const EXPIRED: &str = "This page has expired or is no longer valid. Ask the agent for a new approval page.";
const BLOCKED: &str = "<p>Authentication attempts are blocked after three failures. Ask your agent for a new unlock \
                       link, then for a new approval page. If you did not make these attempts, tell your agent: \
                       someone else has the link.</p>";
const UNCONFIRMED: &str =
    "The result is not confirmed. Ask the agent to check the result before it tries again.";
const SEND_BOX: &str = concat!(
    r#"<p><label><input type="checkbox" name="send" value="yes"> Also send it to akdbx's built-in list</label></p>"#,
    r#"<p class="hint">The broker signs a public pull request with only this address, the date and your "#,
    "signature, never the shop. Trusted users only.</p>"
);

/// The approval page of a path.
pub(super) fn kind(path: &str) -> Option<Kind> {
    Some(match path {
        "/url" => Kind::Url,
        "/processor" => Kind::Processor,
        "/app" => Kind::App,
        _ => return None,
    })
}

fn not_confirmed(error: &str) -> String {
    format!(
        "The request was not approved ({error}). Ask the agent to check the result before it tries again."
    )
}

fn result(state: &str, message: &str, alert: bool) -> String {
    outcome(state, &[message.to_owned()], alert)
}

/// The rows of a definition list. A strong value is bold.
fn rows(items: &[(&str, &str, bool)]) -> String {
    let row = |(label, value, strong): &(&str, &str, bool)| {
        let (open, close) = if *strong { ("<strong>", "</strong>") } else { ("", "") };
        format!("<dt>{}</dt><dd>{open}{}{close}</dd>", escape(label), escape(value))
    };
    format!("<dl>{}</dl>", items.iter().map(row).collect::<String>())
}

/// In quotes, so that no folder name reads as the top level.
fn group(name: &str) -> String {
    if name.is_empty() { "Top level (no folder)".to_owned() } else { format!("“{name}”") }
}

/// The facts of one staged request.
struct Page<'a>(&'a Write);

impl Page<'_> {
    fn fact(&self, name: &str) -> &str {
        self.0.values.get(name).map_or("", String::as_str)
    }

    fn title(&self) -> &'static str {
        default_title(self.0.kind, self.fact("mode"))
    }

    /// The origin that the approval is about.
    fn origin(&self) -> &str {
        let url = self.0.url.as_deref().unwrap_or_default();
        if self.0.kind == Kind::Processor {
            self.fact("origin")
        } else {
            url.strip_suffix('/').unwrap_or(url)
        }
    }

    /// The registrable domain of a payment processor, for its company name.
    fn site(&self) -> String {
        processor_records::site_of(self.origin()).unwrap_or_else(|| self.origin().to_owned())
    }

    /// An origin with a port covers only itself.
    fn covers_site(&self) -> bool {
        UrlParts::parse(self.origin()).is_ok_and(|parts| parts.port() == Ok(None))
    }

    fn app(&self) -> (&str, &str, &str) {
        self.0.app.as_ref().map_or(("", "", ""), |app| {
            let name = if app.label.is_empty() { &app.package } else { &app.label };
            (name, &app.package, &app.signer)
        })
    }

    fn body(&self) -> String {
        match self.0.kind {
            Kind::Url => self.url_body(),
            Kind::Processor => self.processor_body(),
            _ => self.app_body(),
        }
    }

    fn url_body(&self) -> String {
        let (origin, group) = (self.origin(), group(self.fact("group")));
        let shown = escape(origin);
        if self.fact("url").is_empty() {
            // A login that was saved without a website gets its first one.
            let rows = rows(&[
                ("Entry", self.fact("title"), false),
                ("Username", self.fact("username"), false),
                ("Saved website", "None yet", false),
                ("Group", &group, false),
                ("Website", origin, true),
            ]);
            return format!(
                "<p>An agent asks to set the website of one saved login.</p>{rows}<p>If you approve, the broker \
                 saves <strong>{shown}</strong> as this login's website and can fill the login there. Approve only \
                 if this website belongs to the same account. You can change it later in KeePassXC.</p>"
            );
        }
        let rows = rows(&[
            ("Entry", self.fact("title"), false),
            ("Username", self.fact("username"), false),
            ("Saved website", self.fact("url"), false),
            ("Group", &group, false),
            ("New website", origin, true),
        ]);
        format!(
            "<p>An agent asks to use one saved login on another website.</p>{rows}<p>If you approve, the broker can \
             fill this login on <strong>{shown}</strong> too, as it does on the saved website. Approve only if this \
             website belongs to the same account. You can remove it later in KeePassXC (Additional URLs).</p>"
        )
    }

    fn processor_body(&self) -> String {
        let (name, address) = (self.site(), self.origin());
        let (site, origin) = (escape(&name), escape(address));
        let mode = self.fact("mode");
        if mode == "approve" {
            let shop = format!("{} (as the agent reports)", self.fact("shop"));
            let rows = rows(&[
                ("Payment processor", &name, true),
                ("Exact address", address, false),
                ("Where the agent met it", &shop, false),
            ]);
            let range = if self.covers_site() {
                format!(
                    "in frames from every HTTPS address of <strong>{site}</strong> on the standard port (this one: \
                     <strong>{origin}</strong>) on any shop, for every card. "
                )
            } else {
                format!(
                    "in frames from <strong>{origin}</strong> only (the company <strong>{site}</strong>) on any \
                     shop, for every card. "
                )
            };
            return format!(
                "<p>An agent asks to let card details go to a payment processor's card form.</p>{rows}<p>If you \
                 approve, the broker may fill card fields (and checkout address fields when an agent asks for them) \
                 {range}Each fill still goes only to the checkout page that the agent verified. Approve only if you \
                 know that this company takes card payments for shops. You can remove it later in KeePassXC: the \
                 entry “akdbx: approved payment processors”, one line per address; to withdraw a site, delete every \
                 line of that site.</p>"
            );
        }
        let rows = rows(&[("Payment processor", &name, true), ("Exact address", address, false)]);
        let what = if mode == "send-add" {
            "add this address to akdbx's built-in list, for all users. It ships in the next release"
        } else {
            "remove this address from akdbx's built-in list. It ships at once, in a release of its own"
        };
        format!(
            "<p>An agent asks to send a signed request to akdbx's public repository.</p>{rows}<p>If you approve, the \
             broker signs the request with your submission key: only the address, the date and your signature, never \
             a shop or anything about a purchase. The agent then opens a public pull request to {what} once its \
             checks pass.</p>"
        )
    }

    fn app_body(&self) -> String {
        let (name, package, signer) = self.app();
        let mut fingerprint = String::new();
        for (at, digit) in signer.chars().enumerate() {
            if at > 0 && at % 2 == 0 {
                fingerprint.push(':');
            }
            fingerprint.push(digit);
        }
        let rows = rows(&[
            ("App", name, true),
            ("Package", package, false),
            ("Signing key (SHA-256)", &fingerprint, false),
            ("Login", self.fact("title"), false),
            ("Username", self.fact("username"), false),
            ("Saved website", self.fact("url"), false),
            ("Group", &group(self.fact("group")), false),
        ]);
        let package = escape(package);
        format!(
            "<p>An agent asks to let one Android app receive one saved login.</p>{rows}<p>If you approve, the broker \
             can fill this login into sign-in pages that this app shows inside itself (its web view), on the Android \
             devices that use this broker. <strong>The app can read what goes into its own web view, the same as if \
             you typed it there.</strong> Approve only if you trust this app with this account. You can remove it \
             later in KeePassXC: the additional URL androidapp://{package} and the field \
             akdbx.android-app-signer.{package}.</p>"
        )
    }

    fn approve(&self, broker: &Broker, send: bool) -> Value {
        let (writes, handle) = (&broker.writes, self.0.handle.as_str());
        match self.0.kind {
            Kind::Url => writes.approve_cross_site_url(broker, handle),
            Kind::Processor => writes.approve_processor(broker, handle, send),
            Kind::App => writes.approve_app(broker, handle),
            _ => refused(""),
        }
    }

    fn approved(&self) -> String {
        match self.0.kind {
            Kind::Url => format!(
                "Approved. The broker can now fill this login on {}. You may close this page.",
                self.origin()
            ),
            Kind::Processor if self.fact("mode") != "approve" => {
                "Approved and signed. The agent opens the pull request now. You may close this page."
                    .to_owned()
            }
            Kind::Processor => {
                let place = if self.covers_site() {
                    format!("{} addresses", self.site())
                } else {
                    self.origin().to_owned()
                };
                format!(
                    "Approved. The broker can now fill card fields in frames from {place}. You may close this page."
                )
            }
            _ => format!(
                "Approved. The broker can now fill this login in {}. You may close this page.",
                self.app().0
            ),
        }
    }
}

fn default_title(kind: Kind, mode: &str) -> &'static str {
    match (kind, mode) {
        (Kind::Url, _) => "Approve another website",
        (Kind::Processor, "send-add") => "Submit a payment processor to the built-in list",
        (Kind::Processor, "send-remove") => "Request removal from the built-in processor list",
        (Kind::Processor, _) => "Approve a payment processor",
        _ => "Approve an Android app",
    }
}

/// An open vault without a master password: its key file or hardware key decides.
pub(crate) fn opens_by_keys(vault: Option<&Vault>) -> bool {
    vault.and_then(Vault::password).is_none_or(str::is_empty)
}

/// Check credentials against the open vault. An error is no failed attempt.
pub(crate) fn check_held(
    exchange: &Exchange<'_>,
    vault: &Vault,
    credentials: &Credentials,
    action: &str,
) -> Result<bool, Refusal> {
    let link = exchange.link;
    let (password, keys) = match credentials {
        Credentials::Quick(answer) => return answer.check(link, vault, action).map(|()| true),
        Credentials::Password(password, keys) => (password.as_ref().map(|text| text.as_str()), keys.as_ref()),
    };
    if opens_by_keys(Some(vault)) {
        if keys.is_some_and(|keys| keys.broker_key) {
            exchange.extend(TOUCH_TIME);
        }
        return Ok(held_keys_match(vault, password, keys, link.keyfile.as_deref())?);
    }
    let held = vault.password().unwrap_or_default();
    Ok(password.is_some_and(|password| password.as_bytes().ct_eq(held.as_bytes()).into()))
}

/// The pending request of a token. The caller holds the vault lock.
fn current(broker: &Broker, link: &UnlockLink, token: &str, kind: Kind) -> Option<Write> {
    let write = broker.writes.by_token(broker, token, kind)?;
    if write.link_generation != link.generation() {
        // A block or a new unlock link came after the agent staged it.
        broker.writes.fail(broker, &write.handle, LINK_ENDED);
        return None;
    }
    Some(write)
}

/// One request for an approval page.
struct Visit<'a> {
    site: &'a Site,
    broker: &'a Broker,
    link: &'a UnlockLink,
    kind: Kind,
    route: &'a str,
    token: String,
}

impl Visit<'_> {
    fn current(&self) -> Option<Write> {
        current(self.broker, self.link, &self.token, self.kind)
    }

    /// Why the page ended. The caller holds the vault lock. `named`: the token matched a request before.
    fn gone(&self, named: bool) -> Response {
        let (mut state, error) = self.broker.writes.page_state(self.broker, &self.token, self.kind);
        let message = match (state, error.as_deref()) {
            ("failed", Some(LINK_ENDED)) => {
                state = "expired";
                "This page ended when the unlock link was blocked or replaced. Nothing was changed. Ask the agent \
                 for a new approval page."
                    .to_owned()
            }
            ("failed", Some(error)) if !error.is_empty() => not_confirmed(error),
            ("saved", _) => "This request was already approved. You may close this page.".to_owned(),
            ("cancelled", _) => "This request was declined or cancelled. Nothing was changed.".to_owned(),
            ("stale", _) => {
                "The vault changed after this page opened, so nothing was changed. Ask the agent for a \
                             new approval page."
                    .to_owned()
            }
            ("failed", _) => {
                "The change could not be confirmed. Ask the agent to check the result before it tries \
                              again."
                    .to_owned()
            }
            _ => EXPIRED.to_owned(),
        };
        let is_saved = state == "saved";
        let title = if is_saved { "Success" } else { "Not available" };
        self.page(404, title, &result(state, &message, !is_saved), named)
    }

    fn page(&self, status: u16, title: &str, body: &str, named: bool) -> Response {
        if named { self.site.named_page(status, title, body) } else { Response::page(status, title, body) }
    }

    fn form(&self, page: &Page<'_>, offers_send: bool, status: u16, error: &str) -> Response {
        let open = self.broker.vault();
        let vault = open.as_deref().map(|open| &*open.vault);
        let action = format!("{}?token={}", self.route, escape(&self.token));
        let keys = if opens_by_keys(vault) {
            let challenge = Challenge::Open(vault.and_then(Vault::challenge));
            keys_section(self.site, self.link, KeyChoice::default(), challenge)
        } else {
            String::new()
        };
        let encoding = if keys.is_empty() { "" } else { r#" enctype="multipart/form-data""# };
        let wait = match self.kind {
            Kind::Url => "Saving the website. Please wait.",
            _ => "Saving your approval. Please wait.",
        };
        let form = format!(
            r#"<form data-unlock-form data-wait-text="{wait}" data-unconfirmed-text="{UNCONFIRMED}" method="post" action="{action}" autocomplete="off""#
        );
        let quick = quick_button(self.link, &action, "Approve with a passkey", false);
        let body = format!(
            r#"{}{}{}{form}{encoding}><input type="hidden" name="decision" value="approve">{}{quick}{}{keys}{}</form>{form}><input type="hidden" name="decision" value="decline">{}</form><p id="unlock-status" class="portal-status unlock-status" role="status" aria-live="polite"></p>"#,
            error_line(error),
            expiry_note(page.0, ""),
            page.body(),
            if offers_send { SEND_BOX } else { "" },
            password_field(quick.is_empty(), keys.is_empty()),
            submit_button("Approve", "Approving…"),
            submit_button("Decline", "Declining…"),
        );
        self.page(status, page.title(), &body, true)
    }
}

/// What the user chose on the page.
enum Decision {
    Decline,
    Approve { send: bool, credentials: Credentials },
}

fn read_decision(
    exchange: &Exchange<'_>,
    raw: Option<&Bytes>,
    offers_send: bool,
) -> Result<Decision, Malformed> {
    let mut form = Form::read(exchange.request.header("Content-Type"), raw.ok_or(Malformed)?)?;
    let decision = form.take_text("decision")?;
    match decision.as_ref().map(|decision| decision.as_str()) {
        Some("decline") if form.is_empty() => Ok(Decision::Decline),
        Some("approve") => {
            let send = form.take_text("send")?;
            if send.as_ref().is_some_and(|send| send.as_str() != "yes" || !offers_send) {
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
            Ok(Decision::Approve { send: send.is_some(), credentials })
        }
        _ => Err(Malformed),
    }
}

/// Read the form of a POST from the page's own origin. An error is a form that did not arrive whole, and `None`
/// one whose headers are refused.
pub(super) fn read_form(exchange: &mut Exchange<'_>) -> Result<Option<Bytes>, Malformed> {
    let request = exchange.request;
    let base = exchange.broker.writes.public_base();
    let own = https_origin(base.as_deref()).ok();
    if own.is_none() || exchange.origin().and_then(|sender| https_origin(Some(sender)).ok()) != own {
        return Ok(None);
    }
    let length = request.content_length().and_then(|length| usize::try_from(length).ok()).unwrap_or(0);
    let is_form = request.content_type() == URLENCODED || is_multipart(request.header("Content-Type"));
    if !is_form || !(1..=body_limit(request)).contains(&length) {
        return Ok(None);
    }
    match exchange.read_body(length) {
        Ok(raw) if raw.len() == length => Ok(Some(raw)),
        _ => Err(Malformed),
    }
}

/// True when the vault holds a submission key that this release trusts.
fn is_trusted_user(broker: &Broker) -> bool {
    broker.vault().is_some_and(|open| is_trusted(&open.vault, *broker.writes.submitters.read()))
}

pub(super) fn answer(exchange: &mut Exchange<'_>) -> Option<Response> {
    let (broker, link) = (exchange.broker, exchange.link);
    let route = exchange.request.path();
    let kind = kind(route)?;
    let visit = Visit { site: exchange.site, broker, link, kind, route, token: exchange.token() };
    if exchange.identity().is_none() {
        return Some(Response::page(404, "Not found", "<p>Invalid approval request.</p>"));
    }
    // The whole form comes in before any wait for the vault: the deadline of the connection is for the sender. A
    // form that did not arrive whole gets no work.
    let mut raw = None;
    if exchange.is_post() {
        let read = read_form(exchange);
        if exchange.expired() {
            return None;
        }
        match read {
            Ok(form) => raw = form,
            Err(Malformed) => {
                return Some(Response::page(400, "Invalid request", "<p>Request rejected.</p>"));
            }
        }
    }
    let (staged, offers_send) = {
        let _vault = broker.lock_vault();
        let Some(write) = visit.current() else { return Some(visit.gone(false)) };
        // Only the page of a trusted user offers to send a processor to the built-in list.
        let is_new = kind == Kind::Processor && Page(&write).fact("mode") == "approve";
        let offers_send = is_new && is_trusted_user(broker);
        (write, offers_send)
    };
    let page = Page(&staged);
    let form = |status, error: &str| Some(visit.form(&page, offers_send, status, error));
    let blocked = || Some(visit.page(403, page.title(), BLOCKED, true));
    if link.is_blocked() {
        return blocked();
    }
    if exchange.is_get() {
        return form(200, "");
    }
    let Ok(decision) = read_decision(exchange, raw.as_ref(), offers_send) else {
        return Some(visit.page(400, "Invalid request", "<p>Request rejected.</p>", true));
    };
    drop(raw);
    if exchange.expired() {
        return None;
    }
    let (send, credentials) = match decision {
        Decision::Approve { send, credentials } => (send, credentials),
        Decision::Decline => {
            let _vault = broker.lock_vault();
            let Some(write) = visit.current() else { return Some(visit.gone(true)) };
            broker.writes.decline_approval(broker, &write.handle);
            let text = "Declined. Nothing was changed. You may close this page.";
            return Some(visit.page(200, "Declined", &result("cancelled", text, false), true));
        }
    };
    let Some(reserved) = Reserved::new(link) else {
        return if link.is_blocked() {
            blocked()
        } else {
            form(429, "Another authentication attempt is in progress. Wait for its result.")
        };
    };
    {
        let _unlocks = link.lock_unlocks();
        if exchange.expired() {
            return None;
        }
        // A block, a new link, a lock or the end of its time may have ended the page while its form came in. That
        // is no failed attempt.
        let is_authorized = || {
            broker.vault().is_some()
                && broker.writes.state_of(&staged.handle) == Some(State::Pending)
                && staged.link_generation == link.generation()
                && staged.expires > broker.clock.now()
        };
        let status = link.pairing_status(reserved.attempt, is_authorized);
        let open = broker.vault().filter(|_| status == LinkStatus::Ready);
        let Some(open) = open else {
            link.cancel_attempt(reserved.attempt);
            if status == LinkStatus::Blocked {
                return blocked();
            }
            let _vault = broker.lock_vault();
            // This fails a page that a block or a new link ended.
            visit.current();
            return Some(visit.gone(true));
        };
        let action = format!("{route}?token={}", escape(&visit.token));
        let checked = check_held(exchange, &open.vault, &credentials, &action);
        let failed = match &credentials {
            Credentials::Quick(_) => "The security key could not be verified.",
            Credentials::Password(_, Some(_)) => "Check the master password, key file and hardware key.",
            Credentials::Password(_, None) => "The master password is not correct.",
        };
        drop(credentials);
        let problem = match &checked {
            Ok(_) => None,
            Err(refusal) => refusal.problem(&visit.site.display_name()),
        };
        if problem.is_some() {
            link.cancel_attempt(reserved.attempt);
        }
        match problem {
            Some(Problem::Quick(message)) => return form(409, &format!("{message}.")),
            Some(Problem::HardwareKey(message)) => return form(409, &message),
            Some(Problem::Other) => return form(503, "The keys could not be checked. Try again."),
            None if matches!(checked, Ok(true)) => {}
            None => {
                if link.record_failure(broker, reserved.attempt) || link.is_blocked() {
                    // The block ends the approval pages now, so a waiting agent hears at once.
                    let _vault = broker.lock_vault();
                    broker.writes.end_old_pages(broker, link.generation(), LINK_ENDED);
                    return blocked();
                }
                return form(401, failed);
            }
        }
    }
    let _vault = broker.lock_vault();
    if exchange.expired() {
        return None;
    }
    let Some(write) = visit.current() else { return Some(visit.gone(true)) };
    let approved = broker.session.run(
        true,
        |answer: &Option<Value>| answer.as_ref().is_some_and(|answer| answer["ok"] == true),
        || Some(Page(&write).approve(broker, send)),
        || None,
    );
    Some(match approved {
        None => visit.page(404, "Not available", &result("expired", EXPIRED, true), true),
        Some(answer) if answer["ok"] == true => {
            visit.page(200, "Success", &result("saved", &page.approved(), false), true)
        }
        Some(answer) => {
            let error = not_confirmed(answer["error"].as_str().unwrap_or_default());
            visit.page(409, "Failure", &result("failed", &error, true), true)
        }
    })
}

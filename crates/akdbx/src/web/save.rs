//! The save pages: a password, an authenticator key, a card or an identity.

use super::Response;
use super::exchange::Exchange;
use super::form::{Bytes, Form, MAX_BODY, Malformed, Rules, URLENCODED, parse_form, parse_pairs};
use super::portal::{Field, submit_button};
use super::response::outcome;
use crate::cards::Card;
use crate::entries::{Fields, METADATA, group_paths};
use crate::identities::{FIELD_LIMIT, SAVE_FIELDS, Values};
use crate::json::Value;
use crate::page_html::escape;
use crate::writes::{EXPIRED_CARD, FAILED_CARD, Kind, STALE_CARD, State, Write, time_text};
use akdbx_kdbx::Vault;
use zeroize::Zeroizing;

/// Room for the titles, groups and other metadata of a form, percent-encoded.
const METADATA_ROOM: usize = 48 * 1024;
const TOO_LONG: &str = "The entered details are too long. Shorten them and try again.";
/// The broker cannot read the form: nothing was saved, and the page still works.
const REJECTED: &str = "The request was rejected, so nothing was saved. Try again.";
const CARD_FIELDS: [(&str, &str, &str, usize, bool); 5] = [
    ("name", "Cardholder name", "text", 128, true),
    ("number", "Card number", "password", 32, true),
    ("month", "Expiry month (MM)", "text", 2, true),
    ("year", "Expiry year (YYYY)", "text", 4, true),
    ("csc", "Security code (optional)", "password", 4, false),
];

/// The save page of a path.
pub(super) fn kind(path: &str) -> Option<Kind> {
    Some(match path {
        "/write" => Kind::Password,
        "/totp" => Kind::Totp,
        "/card" => Kind::Card,
        "/identity" => Kind::Identity,
        _ => return None,
    })
}

fn subject(kind: Kind) -> &'static str {
    match kind {
        Kind::Card => "Card",
        Kind::Identity => "Identity",
        Kind::Totp => "Authenticator",
        _ => "Password",
    }
}

fn group_label(path: &str) -> &str {
    if path.is_empty() { "Top level (no folder)" } else { path }
}

// ----- the results -----

/// How a save ended. `state` tells the page script whether the form is still open.
struct Outcome {
    status: u16,
    state: &'static str,
    lines: Vec<String>,
}

impl Outcome {
    fn new(status: u16, state: &'static str, line: impl Into<String>) -> Self {
        Outcome { status, state, lines: vec![line.into()] }
    }

    /// Why the token of a page opens no form any more.
    fn gone(kind: Kind, state: &'static str, error: Option<String>) -> Self {
        let kind_name = subject(kind).to_lowercase();
        let line = match (state, error) {
            ("saved", _) if kind == Kind::Card => {
                "This card was already saved. You may close this page.".to_owned()
            }
            ("cancelled", _) if kind == Kind::Card => {
                "This card page was cancelled. Ask for a new card page.".to_owned()
            }
            ("stale", _) if kind == Kind::Card => STALE_CARD.to_owned(),
            ("failed", _) if kind == Kind::Card => FAILED_CARD.to_owned(),
            _ if kind == Kind::Card => EXPIRED_CARD.to_owned(),
            ("saved", _) => format!("This {kind_name} was already saved to vault. You may close this page."),
            ("cancelled", _) => "This page was cancelled. Ask for a new save page.".to_owned(),
            ("stale", _) => {
                "The vault changed after this page opened, so nothing was saved. Ask for a new save \
                             page."
                    .to_owned()
            }
            ("failed", Some(error)) if !error.is_empty() => error,
            ("failed", _) => {
                "The save could not be confirmed. Ask for the save status before you try again.".to_owned()
            }
            _ => "This page has expired or is no longer valid. Ask for a new save page.".to_owned(),
        };
        Outcome::new(404, state, line)
    }

    fn expired(kind: Kind) -> Self {
        Outcome::gone(kind, "expired", None)
    }

    fn page(&self) -> Response {
        // The texts name the vault and not the program. An earlier save that this page made is a success too.
        let lines: Vec<String> = self.lines.iter().map(|line| line.replace("AKDBX", "vault")).collect();
        let is_saved = self.state == "saved";
        let title = if is_saved { "Success" } else { "Failure" };
        Response::page(self.status, title, &outcome(self.state, &lines, !is_saved))
    }
}

/// The result of a save. `is_pending`: a mistake that the user can correct leaves the page open.
fn saved(kind: Kind, answer: &Value, is_pending: bool) -> Outcome {
    let text = |key: &str| answer[key].as_str().unwrap_or_default();
    if answer["ok"] == true {
        let mut outcome =
            Outcome::new(200, "saved", format!("{} saved to vault. You may close this page.", subject(kind)));
        if matches!(kind, Kind::Card | Kind::Identity) {
            outcome.lines.push(format!("Saved as “{}” in {}.", text("title"), group_label(text("group"))));
        }
        return outcome;
    }
    let state = match text("reason") {
        "expired" => "expired",
        "stale" => "stale",
        "rejected" => "rejected",
        "" if is_pending => "rejected",
        _ => "failed",
    };
    Outcome::new(if state == "expired" { 404 } else { 409 }, state, text("error"))
}

// ----- the forms -----

/// The shared save form: a busy bar while it saves, then a final state. `attributes` goes before the method.
fn save_form(action: &str, inner: &str, label: &str, busy: &str, attributes: &str, autofill: bool) -> String {
    let autocomplete = if autofill { "on" } else { "off" };
    format!(
        r#"<form {attributes}data-save-form method="post" action="{action}" autocomplete="{autocomplete}">{inner}{}</form><p id="save-status" class="portal-status" role="status" aria-live="polite"></p>"#,
        submit_button(label, busy)
    )
}

fn confirm_box(text: &str) -> String {
    format!(r#"<label><input type="checkbox" name="confirmed" value="yes" required>{text}</label>"#)
}

/// When a page stops working. The page script shows the time in the user's own time zone. Minutes are cut, never
/// rounded up.
pub(super) fn expiry_note(write: &Write, after: &str) -> String {
    let Some(time) = write.expires_at else { return String::new() };
    let stamp = time_text(time);
    let clock = stamp.get(11..16).unwrap_or_default();
    format!(
        r#"<p class="page-expiry" id="page-expiry">This page works until <time datetime="{stamp}" data-local-time>{clock} UTC</time>. It stops sooner if the vault locks.{after}</p>"#
    )
}

fn group_options<'a>(groups: impl IntoIterator<Item = &'a str>, chosen: &str) -> String {
    let option = |path: &str| {
        let selected = if path == chosen { " selected" } else { "" };
        format!(r#"<option value="{}"{selected}>{}</option>"#, escape(path), escape(group_label(path)))
    };
    groups.into_iter().map(option).collect()
}

fn destination(values: &Fields) -> String {
    let row =
        |(key, value): (&String, &String)| format!("<dt>{}</dt><dd>{}</dd>", escape(key), escape(value));
    format!("<dl>{}</dl>", values.iter().map(row).collect::<String>())
}

/// The new-entry page: where the entry is kept comes first and looks calm, the account below.
///
/// The group is not `required`: the top level has the empty value, which HTML reads as "nothing chosen". The
/// broker checks it.
fn entry_fields(groups: &[String]) -> String {
    let options = group_options(groups.iter().map(String::as_str), "");
    let text = |label, name| Field { maxlength: Some(4096), ..Field::text(label, name) };
    let title = Field { quiet: true, ..text("Title", "title") }.html();
    let username = Field { autocomplete: "username", ..text("Username", "username") }.html();
    let password = Field { autocomplete: "current-password", ..Field::secret("Password", "password") }.html();
    let url = Field { inputmode: Some("url"), required: false, ..text("Site URL (optional)", "url") }.html();
    format!(
        r#"<div class="field-set">{title}<div class="field field-quiet"><label for="group">Group</label><select id="group" name="group">{options}</select></div></div>{username}{password}{url}"#
    )
}

/// The title and the group are not secret and can be changed here; an updated card keeps its group. The values of
/// a saved card are never shown.
fn card_form(write: &Write, action: &str, vault: &Vault) -> String {
    let is_update = write.uuid.is_some();
    let current = write.values["group"].as_str();
    let title = Field {
        maxlength: Some(4096),
        value: Some(&write.values["title"]),
        describedby: Some("title-hint"),
        note: r#"<p class="field-hint" id="title-hint">The name you and the agent see when choosing this card.</p>"#,
        ..Field::text("Title", "title")
    }
    .html();
    let choices = if is_update {
        group_options([current], current)
    } else {
        group_options(group_paths(vault, false).iter().map(String::as_str), current)
    };
    let (control, hint, label, intro) = if is_update {
        (
            "disabled",
            "The vault folder this card is saved in. An updated card stays in its folder.",
            "Update card",
            "<p>You are updating a saved card. Enter its current details.</p>",
        )
    } else {
        (
            r#"name="group""#,
            "The vault folder this card is saved in.",
            "Save card",
            "<p>Check the title and group, then enter the card details.</p>",
        )
    };
    let mut inner = format!(
        r#"{title}<div class="field"><label for="group">Group</label><select id="group" {control} aria-describedby="group-hint">{choices}</select><p class="field-hint" id="group-hint">{hint}</p></div>"#
    );
    for (key, label, kind, limit, required) in CARD_FIELDS {
        let mut note = format!(r#"<p class="field-error" id="{key}-error" hidden></p>"#);
        let mut described = format!("{key}-error");
        if key == "number" {
            // Only the detected brand is shown, never the number.
            note.insert_str(0, r#"<p class="field-hint" id="card-brand" aria-live="polite"></p>"#);
            described.push_str(" card-brand");
        }
        let field = Field {
            kind,
            maxlength: Some(limit),
            required,
            inputmode: (key != "name").then_some("numeric"),
            describedby: Some(&described),
            note: &note,
            ..Field::secret(label, key)
        };
        inner.push_str(&field.html());
    }
    inner.push_str(&confirm_box("I confirm this card and destination"));
    format!("{intro}{}", save_form(action, &inner, label, "Saving card…", "data-card-form ", false))
}

/// Only the fields that the agent asked for. Saved values are never shown.
fn identity_form(write: &Write, action: &str) -> String {
    let title = Field {
        maxlength: Some(4096),
        value: Some(&write.values["title"]),
        required: false,
        describedby: Some("title-hint"),
        note: r#"<p class="field-hint" id="title-hint">The name you and the agent see when choosing this identity. Leave it empty to keep the current title.</p>"#,
        ..Field::text("Title", "title")
    }
    .html();
    let is_single = write.fields.len() == 1;
    let field = |key: &String| {
        let label = SAVE_FIELDS.iter().find(|(name, _)| name == key).map_or("", |(_, label)| label);
        let is_date = key == "bday";
        Field {
            kind: if is_date { "date" } else { "text" },
            maxlength: (!is_date).then_some(FIELD_LIMIT),
            required: is_single,
            ..Field::secret(label, key)
        }
        .html()
    };
    let fields: String = write.fields.iter().map(field).collect();
    let mut hint = if is_single {
        "Enter the detail you want to save."
    } else {
        "Enter only the details you want to save."
    }
    .to_owned();
    if write.uuid.is_some() {
        hint.insert_str(0, "You are updating a saved identity. Saved values are not shown. ");
        hint.push_str(if is_single { "" } else { " A field you leave empty keeps its saved value." });
    }
    let label = if write.uuid.is_some() { "Update identity" } else { "Save identity" };
    let inner =
        format!("{title}<p>{hint}</p>{fields}{}", confirm_box("I confirm this identity and destination"));
    format!(
        "<dl><dt>Group</dt><dd>{}</dd></dl>{}",
        escape(group_label(&write.values["group"])),
        save_form(action, &inner, label, "Saving identity…", "", false)
    )
}

fn totp_form(write: &Write, action: &str) -> String {
    let replacement =
        if write.replaces_totp() { "<p>This replaces the saved authenticator key.</p>" } else { "" };
    let setup =
        Field { maxlength: Some(4096), ..Field::secret("Setup key or otpauth TOTP URI", "setup") }.html();
    let inner = setup + &confirm_box("I confirm this account and authenticator key");
    format!(
        r#"{}<p>Import the setup key or otpauth URI for this account. This saves the authenticator in your vault without changing the website. Keep a separate recovery method.</p>{replacement}{}<p><a href="/totp/import?token={}">Import QR images / Google export, or review a browser capture</a></p>"#,
        destination(&write.values),
        save_form(action, &inner, "Save authenticator", "Saving authenticator…", "", false),
        escape(&write.token)
    )
}

fn password_form(write: &Write, action: &str) -> String {
    let field = |label, name| Field { autocomplete: "new-password", ..Field::secret(label, name) }.html();
    let inner = field("Chosen password", "password")
        + &field("Repeat password", "confirmation")
        + &confirm_box("I confirm this destination and password update");
    format!(
        "{}<p>Save only after the website has accepted this password. This changes only the copy in your \
         vault.</p>{}",
        destination(&write.values),
        save_form(action, &inner, "Save password", "Saving password…", "", false)
    )
}

fn form_page(write: &Write, route: &str, vault: &Vault) -> Response {
    let action = format!("{route}?token={}", escape(&write.token));
    let is_update = write.uuid.is_some();
    let (title, body) = match write.kind {
        Kind::Card => (if is_update { "Update card" } else { "Save card" }, card_form(write, &action, vault)),
        Kind::Identity => {
            (if is_update { "Update identity" } else { "Save identity" }, identity_form(write, &action))
        }
        Kind::Totp => ("Confirm authenticator", totp_form(write, &action)),
        _ if write.needs_destination() => {
            // The password manager of the phone may fill this page.
            let fields = entry_fields(&group_paths(vault, true));
            let form = save_form(&action, &fields, "Save entry", "Saving entry…", "", true);
            // This page keeps its lifetime but does not show it.
            let body = format!("<p>Enter the account details and choose where to keep them.</p>{form}");
            return Response::page(200, "New Credential", &body);
        }
        _ => ("Confirm password", password_form(write, &action)),
    };
    let note = expiry_note(write, " After that, ask for a new save page.");
    Response::page(200, title, &(note + &body))
}

// ----- the saves -----

fn body_limit(kind: Kind) -> usize {
    // A character can take four percent-encoded UTF-8 bytes, and a card's title and group have 4096 bytes each.
    if matches!(kind, Kind::Identity | Kind::Card) { METADATA_ROOM } else { MAX_BODY }
}

/// Read the form of a page, and check that it has exactly the fields that the page shows.
fn read_values(write: &Write, raw: &[u8]) -> Result<Form, Malformed> {
    let has = |form: &Form, names: &[&str]| names.iter().all(|name| form.has(name));
    let form = if write.needs_destination() {
        const FIELDS: [&str; 7] =
            ["password", "confirmation", "confirmed", "title", "username", "url", "group"];
        if raw.iter().filter(|byte| **byte == b'&').count() >= FIELDS.len() {
            return Err(Malformed);
        }
        parse_form(raw, true)
            .and_then(|form| if form.is_within(&FIELDS) { Ok(form) } else { Err(Malformed) })?
    } else {
        parse_pairs(raw, Rules { strict: true, keep_blank: true, lossy: false })?
    };
    let is_known = match write.kind {
        Kind::Totp => form.is_within(&["setup", "confirmed"]),
        Kind::Card => {
            let needed = ["name", "number", "month", "year", "csc", "confirmed"];
            has(&form, &needed) && form.is_within(&[&needed[..], &["title", "group"]].concat())
        }
        Kind::Identity => {
            let mut names: Vec<&str> = write.fields.iter().map(String::as_str).collect();
            names.push("confirmed");
            let has_needed = has(&form, &names);
            names.push("title");
            has_needed && form.is_within(&names)
        }
        _ => true,
    };
    if is_known && form.has_single_values() { Ok(form) } else { Err(Malformed) }
}

fn submit(exchange: &Exchange<'_>, write: &Write, form: &Form) -> Value {
    let (broker, handle) = (exchange.broker, write.handle.as_str());
    let writes = &broker.writes;
    let is_confirmed = form.text("confirmed") == Some("yes");
    let secret = |name: &str| Zeroizing::new(form.text(name).unwrap_or_default().to_owned());
    match write.kind {
        Kind::Card => {
            let card = Card {
                name: secret("name"),
                number: secret("number"),
                month: secret("month"),
                year: secret("year"),
                csc: secret("csc"),
            };
            writes.save_card(broker, handle, &card, is_confirmed, form.text("title"), form.text("group"))
        }
        Kind::Identity => {
            let values: Values = write.fields.iter().map(|key| (key.clone(), secret(key))).collect();
            writes.save_identity(broker, handle, &values, is_confirmed, form.text("title"))
        }
        Kind::Totp => {
            writes.submit_totp(broker, handle, form.text("setup").unwrap_or_default(), is_confirmed)
        }
        _ => {
            let is_new = write.needs_destination();
            let destination = is_new.then(|| {
                let value = |key: &str| form.text(key).map(|text| (key.to_owned(), text.to_owned()));
                METADATA.into_iter().filter_map(value).collect::<Fields>()
            });
            // The new-entry page asks for the password once, and its button is the confirmation. An explicit "no"
            // is still refused.
            let confirmed = (!is_new || form.has("confirmed")).then_some(is_confirmed);
            let confirmation = form.text("confirmation").or((!is_new).then_some(""));
            let password = form.text("password").unwrap_or_default();
            writes.submit(broker, handle, password, confirmation, confirmed, destination)
        }
    }
}

/// The form of a POST, read before any wait for the vault.
enum Received {
    /// The headers do not allow a form.
    Refused,
    Cut,
    Whole(Bytes),
}

fn receive(exchange: &mut Exchange<'_>, kind: Kind) -> Received {
    let request = exchange.request;
    let largest = body_limit(kind) + METADATA_ROOM;
    let length = request.content_length().and_then(|length| usize::try_from(length).ok()).unwrap_or(0);
    if request.content_type() != URLENCODED || !(1..=largest).contains(&length) {
        return Received::Refused;
    }
    match exchange.read_body(length) {
        Ok(raw) if raw.len() == length => Received::Whole(raw),
        _ => Received::Cut,
    }
}

pub(super) fn answer(exchange: &mut Exchange<'_>) -> Option<Response> {
    let (broker, request) = (exchange.broker, exchange.request);
    let kind = kind(request.path())?;
    if exchange.identity().is_none() {
        return Some(Response::page(404, "Not found", "<p>Invalid password request.</p>"));
    }
    let is_get = exchange.is_get();
    // The deadline of the connection is for the sender, and a stalled one must not hold up fills. So the whole form
    // comes in without the vault lock. A form that did not arrive whole gets no work.
    let raw = if is_get { Received::Refused } else { receive(exchange, kind) };
    if !is_get && exchange.expired() {
        return None;
    }
    let rejected = |line: &str| Some(Outcome::new(400, "rejected", line).page());
    if matches!(raw, Received::Cut) {
        return rejected(REJECTED);
    }
    let token = exchange.token();
    let gone = || {
        let (state, error) = broker.writes.page_state(broker, &token, kind);
        Outcome::gone(kind, state, error)
    };
    let write = {
        let _vault = broker.lock_vault();
        let Some(write) = broker.writes.by_token(broker, &token, kind) else {
            return Some(if is_get && kind != Kind::Card {
                Response::page(404, "Not found", "<p>Invalid or expired password request.</p>")
            } else {
                // The page script shows on its button why the page saves no more.
                gone().page()
            });
        };
        if is_get {
            let open = broker.vault()?;
            return Some(form_page(&write, request.path(), &open.vault));
        }
        write
    };
    let limit = body_limit(kind) + if write.needs_destination() { METADATA_ROOM } else { 0 };
    let length = request.content_length();
    if length.is_some_and(|length| usize::try_from(length).is_ok_and(|length| length > limit)) {
        // Too much text can be corrected on the open page.
        return rejected(TOO_LONG);
    }
    let Received::Whole(raw) = raw else { return rejected(REJECTED) };
    if exchange.expired() {
        return None;
    }
    let Ok(form) = read_values(&write, &raw) else { return rejected(REJECTED) };
    drop(raw);
    let _vault = broker.lock_vault();
    // The write can have ended while the form came in.
    let live = broker.writes.by_token(broker, &token, kind);
    let is_expired = exchange.expired();
    let Some(write) = live else {
        return Some(if is_expired { Outcome::expired(kind) } else { gone() }.page());
    };
    if is_expired {
        // Nothing was saved and the page still works. Without an answer the page asks, and hears that no work ran.
        return None;
    }
    let result = broker.session.run(
        true,
        |answer: &Option<Value>| answer.as_ref().is_some_and(|answer| answer["ok"] == true),
        || Some(submit(exchange, &write, &form)),
        || None,
    );
    Some(match result {
        None => Outcome::expired(kind).page(),
        Some(answer) => {
            let is_pending = broker.writes.state_of(&write.handle) == Some(State::Pending);
            saved(kind, &answer, is_pending).page()
        }
    })
}

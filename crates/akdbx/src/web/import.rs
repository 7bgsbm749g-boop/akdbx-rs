//! The pages that import an authenticator, and the setups that the browser's native host captured.
//!
//! No answer holds a key or a reason: the messages of decoders can repeat what was submitted.

use super::exchange::Exchange;
use super::form::{Bytes, Malformed, Rules, URLENCODED, parse_pairs};
use super::portal::Field;
use super::{Request, Response};
use crate::broker::Broker;
use crate::json::{Value, json};
use crate::page_html::escape;
use crate::protocol::{Timed, receive_message, send_message};
use crate::site_url::UrlParts;
use crate::totp::https_origin;
use crate::writes::{Kind, Write};
use std::io::Read;
use std::time::Instant;
use zeroize::Zeroizing;

pub(super) const CAPTURE_ROUTE: &str = "/totp/capture";
const IMPORT_ROUTE: &str = "/totp/import";
const REVIEW_ROUTE: &str = "/totp/review";
const DECODER_ROUTE: &str = "/totp/assets/jsQR.js";
const SCRIPT_ROUTE: &str = "/totp/assets/import.js";
pub(super) const ROUTES: [&str; 5] = [IMPORT_ROUTE, REVIEW_ROUTE, CAPTURE_ROUTE, DECODER_ROUTE, SCRIPT_ROUTE];
const DECODER: &str = include_str!("../../assets/import_assets/jsQR.js");
const SCRIPT: &str = include_str!("../../assets/import_assets/import.js");
const MAX_BODY: usize = 64 * 1024;
const LONGEST_TOKEN: usize = 128;
/// The most digits of a number that the form can give.
const LONGEST_CHOICE: usize = 4300;
const RECEIPT: &str = r#"{"ok":true,"state":"awaiting-private-confirmation"}"#;

fn page(status: u16, body: &str) -> Response {
    Response::page(status, "Private authenticator import", body).for_import()
}

pub(super) fn answer(exchange: &mut Exchange<'_>) -> Response {
    respond(exchange).unwrap_or_else(|Malformed| {
        page(
            400,
            "<p>Import rejected, expired or unavailable. Use a complete supported export and a fresh request.</p>",
        )
    })
}

fn require(condition: bool) -> Result<(), Malformed> {
    if condition { Ok(()) } else { Err(Malformed) }
}

/// The one parameter of the address.
fn token(request: &Request) -> Result<String, Malformed> {
    let rules = Rules { strict: true, keep_blank: false, lossy: true };
    let query = parse_pairs(request.url.query.as_bytes(), rules)?;
    require(query.is_exactly(&["token"]))?;
    let token = query.text("token").ok_or(Malformed)?;
    require(token.chars().count() <= LONGEST_TOKEN)?;
    Ok(token.to_owned())
}

#[cfg(unix)]
fn is_own_peer(exchange: &Exchange<'_>) -> bool {
    exchange.peer_uid().is_some_and(crate::runtime::peer_allowed)
}

#[cfg(not(unix))]
fn is_own_peer(_exchange: &Exchange<'_>) -> bool {
    false
}

/// The native host of the browser comes over a local socket. It never pretends to be a user of the pages.
fn check_native(exchange: &Exchange<'_>) -> Result<(), Malformed> {
    let absent = |name| exchange.request.headers(name).is_empty();
    require(is_own_peer(exchange) && exchange.is_post() && absent("Origin") && absent("Tailscale-User-Login"))
}

fn check_page(exchange: &Exchange<'_>) -> Result<(), Malformed> {
    require(exchange.identity().is_some())?;
    if exchange.is_post() {
        let sender = exchange.origin().ok_or(Malformed)?;
        let parts = UrlParts::parse(sender).map_err(|_| Malformed)?;
        require(
            matches!(parts.path.as_str(), "" | "/") && parts.query.is_empty() && parts.fragment.is_empty(),
        )?;
        let base = exchange.broker.writes.public_base();
        let own = https_origin(base.as_deref()).map_err(|_| Malformed)?;
        require(https_origin(Some(sender)).map_err(|_| Malformed)? == own)?;
    }
    Ok(())
}

fn respond(exchange: &mut Exchange<'_>) -> Result<Response, Malformed> {
    let (broker, request) = (exchange.broker, exchange.request);
    let route = request.path();
    let token = token(request)?;
    let is_native = route == CAPTURE_ROUTE;
    if is_native { check_native(exchange) } else { check_page(exchange) }?;
    let raw = if exchange.is_post() {
        // The whole form comes in before any wait for the vault: the deadline of the connection is for the sender.
        require(request.content_type() == if is_native { "application/json" } else { URLENCODED })?;
        let raw = exchange.read_form(MAX_BODY).ok_or(Malformed)?;
        require(!exchange.expired())?;
        Some(raw)
    } else {
        None
    };
    {
        let _vault = broker.lock_vault();
        let write = broker.writes.by_token(broker, &token, Kind::Totp).ok_or(Malformed)?;
        require(broker.writes.available(broker, false))?;
        if exchange.is_get() {
            return match route {
                DECODER_ROUTE | SCRIPT_ROUTE => {
                    let script = if route == DECODER_ROUTE { DECODER } else { SCRIPT };
                    Ok(Response::new(200, "application/javascript", script).for_import())
                }
                IMPORT_ROUTE if write.import_candidates.is_empty() => Ok(import_page(&token)),
                _ => Ok(review_page(&write, &token)),
            };
        }
    }
    let raw = raw.ok_or(Malformed)?;
    if is_native {
        let capture = Capture::read(&serde_json::from_slice(&raw).map_err(|_| Malformed)?, None)?;
        let _vault = broker.lock_vault();
        require(!exchange.expired())?;
        capture.stage(broker, &token)?;
        return Ok(Response::new(200, "application/json", RECEIPT));
    }
    submit(exchange, route, &token, &raw)
}

/// Take the decoded codes of the import page, or the account that the user chose from them.
fn submit(exchange: &Exchange<'_>, route: &str, token: &str, raw: &Bytes) -> Result<Response, Malformed> {
    let broker = exchange.broker;
    let writes = &broker.writes;
    let form = parse_pairs(raw, Rules { strict: true, keep_blank: false, lossy: true })?;
    require(form.has_single_values())?;
    let _vault = broker.lock_vault();
    let write = writes.by_token(broker, token, Kind::Totp).ok_or(Malformed)?;
    require(!exchange.expired())?;
    let text = |name| form.text(name).ok_or(Malformed);
    match route {
        IMPORT_ROUTE => {
            require(form.is_exactly(&["payloads"]))?;
            let payloads: Zeroizing<Vec<String>> =
                Zeroizing::new(serde_json::from_str(text("payloads")?).map_err(|_| Malformed)?);
            let payloads: Vec<&str> = payloads.iter().map(String::as_str).collect();
            writes.stage_totp_import(broker, &write.handle, &payloads, "").map_err(|_| Malformed)?;
            let write = writes.by_token(broker, token, Kind::Totp).ok_or(Malformed)?;
            Ok(review_page(&write, token))
        }
        REVIEW_ROUTE => {
            let choice = text("choice")?;
            require(form.is_exactly(&["choice", "nonce", "confirmed"]))?;
            require(choice.bytes().all(|digit| digit.is_ascii_digit()))?;
            let (nonce, is_confirmed) = (text("nonce")?, text("confirmed")? == "yes");
            let is_saved = broker.session.run(
                true,
                |is_saved| *is_saved == Ok(true),
                || {
                    require(choice.len() <= LONGEST_CHOICE)?;
                    require(write.import_candidates.is_empty() || nonce.is_ascii())?;
                    let choice = choice.parse().ok();
                    let answer =
                        writes.confirm_totp_import(broker, &write.handle, choice, nonce, is_confirmed);
                    Ok(answer["ok"] == true)
                },
                || Ok(false),
            )?;
            let page = if is_saved {
                Response::page(
                    200,
                    "Success",
                    "<p>Authenticator saved to vault. You may close this page.</p><p>Website acceptance is not \
                     confirmed by this save.</p>",
                )
            } else {
                Response::page(409, "Failure", "<p>Import not saved. Check status before starting again.</p>")
            };
            Ok(page.for_import())
        }
        _ => Err(Malformed),
    }
}

fn import_page(token: &str) -> Response {
    let suffix = format!("?token={}", escape(token));
    let manual = Field {
        maxlength: Some(8192),
        required: false,
        submitted: false,
        ..Field::secret("Or setup key / URI", "manual")
    }
    .html();
    page(
        200,
        &format!(
            r#"<p>Copy an existing key. This does not reset the website or remove phone codes.</p><p>Select QR images (up to 8 files, 4 MiB each, 4096 pixels per side), or enter a setup key/URI. Google multi-part exports need every part. Images are decoded on this device; only decoded data is submitted.</p><form method="post" action="/totp/import{suffix}" autocomplete="off"><label>QR images <input id="images" type="file" accept="image/png,image/jpeg,image/webp" multiple></label><label>Or take a QR photo <input id="camera" type="file" accept="image/*" capture="environment"></label>{manual}<input id="payloads" name="payloads" type="hidden"><p id="message" role="status"></p><button id="decode" type="button">Read QR images</button><button>Review accounts</button></form><script src="/totp/assets/jsQR.js{suffix}"></script><script src="/totp/assets/import.js{suffix}"></script>"#
        ),
    )
}

fn review_page(write: &Write, token: &str) -> Response {
    if write.import_candidates.is_empty() {
        return page(409, "<p>No captured import. Open the import page first.</p>");
    }
    let row =
        |(key, value): (&String, &String)| format!("<dt>{}</dt><dd>{}</dd>", escape(key), escape(value));
    let destination: String = write.values.iter().map(row).collect();
    let mut options = String::new();
    for (index, account) in write.import_candidates.iter().enumerate() {
        options.push_str(&format!(
            r#"<label><input type="radio" name="choice" value="{index}" required>{}</label>"#,
            escape(&format!("{} — {}", account.issuer, account.label))
        ));
    }
    let warning = if write.replaces_totp() {
        "<p>This explicitly replaces the saved key in this vault entry.</p>"
    } else {
        ""
    };
    page(
        200,
        &format!(
            r#"<dl>{destination}</dl><p>Source: {}</p>{warning}<p>Choose exactly one account for this destination. Labels are supplied by the import and do not prove account ownership. Other imported accounts will be discarded. Your phone setup is not changed.</p><form method="post" action="/totp/review?token={}">{options}<input type="hidden" name="nonce" value="{}"><label><input type="checkbox" name="confirmed" value="yes" required>I confirm this account and vault destination</label><button>Save selected authenticator</button></form>"#,
            escape(&write.import_source),
            escape(token),
            escape(write.import_nonce.as_deref().unwrap_or_default())
        ),
    )
}

/// One setup that the browser captured from a named HTTPS page.
struct Capture {
    source: String,
    payload: Zeroizing<String>,
}

impl Capture {
    /// `kind`: the type that the message must name. Without one it must have none.
    fn read(message: &Value, kind: Option<&str>) -> Result<Self, Malformed> {
        let message = message.as_object().ok_or(Malformed)?;
        let names: &[&str] = if kind.is_some() {
            &["payloads", "source_url", "type", "token"]
        } else {
            &["payloads", "source_url"]
        };
        require(message.len() == names.len() && names.iter().all(|name| message.contains_key(*name)))?;
        require(kind.is_none_or(|kind| message["type"] == kind))?;
        let source = message["source_url"].as_str().filter(|source| !source.is_empty()).ok_or(Malformed)?;
        let [Value::String(payload)] = message["payloads"].as_array().ok_or(Malformed)?.as_slice() else {
            return Err(Malformed);
        };
        require(payload.starts_with("otpauth://totp/"))?;
        Ok(Capture { source: source.to_owned(), payload: Zeroizing::new(payload.clone()) })
    }

    /// Keep the setup until the user confirms it on the page. The caller holds the vault lock.
    fn stage(&self, broker: &Broker, token: &str) -> Result<(), Malformed> {
        let write = broker.writes.by_token(broker, token, Kind::Totp).ok_or(Malformed)?;
        let staged = broker.writes.stage_totp_import(broker, &write.handle, &[&self.payload], &self.source);
        staged.map_err(|_| Malformed)
    }
}

/// Answer one request of the browser's native host on the Windows capture pipe.
///
/// The pipe is apart from the agents' endpoint and takes one type of message. The caller has checked that the peer
/// runs as this user in this session. The answer is the fixed receipt or a fixed failure.
pub fn serve_capture_connection(
    connection: &mut (impl Read + std::io::Write + Timed),
    broker: &Broker,
    deadline: Instant,
) {
    let mut stage = || {
        let message = Value::Object(receive_message(connection, Some(deadline)).map_err(|_| Malformed)?);
        let capture = Capture::read(&message, Some("totp-capture"))?;
        let token = message["token"].as_str().ok_or(Malformed)?;
        require((1..=LONGEST_TOKEN).contains(&token.chars().count()))?;
        let _vault = broker.lock_vault();
        require(broker.writes.available(broker, false) && Instant::now() <= deadline)?;
        capture.stage(broker, token)
    };
    let answer = match stage() {
        Ok(()) => json!({"ok": true, "state": "awaiting-private-confirmation"}),
        Err(Malformed) => json!({"ok": false}),
    };
    let _ = send_message(connection, &answer);
    let _ = connection.flush();
}

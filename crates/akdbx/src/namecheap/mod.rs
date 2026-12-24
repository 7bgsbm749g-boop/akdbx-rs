//! The API Access pages of Namecheap, and a client of its API that returns only the number of domains.

mod reply;
#[cfg(test)]
mod tests;

use std::net::Ipv4Addr;

pub use reply::exchange;
use rustls::ClientConfig;
use zeroize::Zeroizing;

use crate::broker::Broker;
use crate::entries::{allowed_origins, captured_fields};
use crate::json::{self, Object, Value, json};
use crate::site_url::https_origin;

pub const ORIGIN: &str = "https://ap.www.namecheap.com";
pub const DASHBOARD: &str = "https://ap.www.namecheap.com/settings/tools/apiaccess/";
/// The pages with the controls. The first two show the API key.
pub const PAGES: [&str; 4] = [
    DASHBOARD,
    "https://ap.www.namecheap.com/settings/tools/apiaccess",
    "https://ap.www.namecheap.com/settings/tools/apiaccess/whitelisted-ips",
    "https://ap.www.namecheap.com/settings/tools/apiaccess/whitelisted-ips/",
];
/// The pages that show the API key.
pub const KEY_PAGES: &[&str] = PAGES.split_at(2).0;
/// The protected field of an entry with the captured API key.
pub const FIELD: &str = "namecheap_api_key";
/// The protected field with the user name that the key belongs to.
pub const OWNER: &str = "akdbx.namecheap-user";
const COMMAND: &str = "namecheap.domains.getList";
pub const COMMANDS: [&str; 2] = ["namecheap-page", "namecheap-domains"];
const ROLES: &[&str] = &["edit", "add_ip", "ip", "description", "password", "save"];
const PAGE_REASONS: &[&str] = &["page-inactive", "page-reload", "page-unavailable"];
const KEY_REASONS: &[&str] = &[
    "key-label-missing",
    "key-label-ambiguous",
    "key-layout",
    "key-ambiguous",
    "key-input-unfocused",
    "key-offscreen",
    "key-pin-refused",
    "key-field-layout",
];
const IP_REASONS: &[&str] = &[
    "ip-panel-ambiguous",
    "ip-dialog-unsupported",
    "ip-dialog-hidden",
    "ip-dialog-frame",
    "ip-dialog-obscured",
    "ip-overlay-unrecognized",
    "ip-controls-ambiguous",
    "ip-controls-unavailable",
    "ip-controls-obscured",
    "ip-form-unrecognized",
    "ip-layout",
    "ip-panel-missing",
];

/// Why a request for the domains failed. The first two mean that nothing was sent to Namecheap.
const API_REASONS: &[&str] = &[
    "api-not-sent",
    "api-login",
    "api-timeout",
    "api-network",
    "api-http-status",
    "api-error",
    "api-reply-format",
    "api-reply-command",
    "api-reply-total",
];

/// The one number that a reason can carry: its name and its limit.
fn number_of(reason: &str) -> Option<(&'static str, u64)> {
    match reason {
        "api-http-status" => Some(("http_status", 1000)),
        "api-error" => Some(("error_number", 1_000_000_000)),
        _ => None,
    }
}

/// A failed request for the domains: a fixed reason and at most one number, never text from the reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiFailure {
    pub reason: &'static str,
    pub number: Option<u64>,
}

impl ApiFailure {
    pub const fn new(reason: &'static str) -> ApiFailure {
        ApiFailure { reason, number: None }
    }

    /// The fields for the answer.
    pub fn fields(self) -> Object {
        let mut fields = Object::new();
        fields.insert("reason".to_owned(), json!(self.reason));
        if let (Some((name, _)), Some(number)) = (number_of(self.reason), self.number) {
            fields.insert(name.to_owned(), json!(number));
        }
        fields
    }
}

/// True for the fields of an [`ApiFailure`].
fn is_api_failure(fields: &Object) -> bool {
    let reason = fields.get("reason").and_then(Value::as_str).filter(|reason| API_REASONS.contains(reason));
    let Some(reason) = reason else { return false };
    let number = number_of(reason);
    fields.iter().filter(|(name, _)| *name != "reason").all(|(name, value)| {
        number.is_some_and(|(own, limit)| name == own && value.as_u64().is_some_and(|value| value < limit))
    })
}

/// A page diagnosis that the caller may see.
fn is_known_reason(reason: &Value, pin: bool) -> bool {
    let own = if pin { KEY_REASONS } else { IP_REASONS };
    reason.as_str().is_some_and(|reason| PAGE_REASONS.contains(&reason) || own.contains(&reason))
}

pub fn is_key(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_user(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn ip(value: Option<&Value>) -> Option<Ipv4Addr> {
    value?.as_str()?.parse().ok()
}

/// Why the extension made no pin for the API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinError {
    /// The page has no focus or is hidden.
    PageInactive,
    /// The page has no element that matches.
    Refused,
    Other,
}

/// The paired browser extension, for the pages of [`PAGES`].
pub trait Extension {
    /// Make a read pin for the API key: the answer for the caller.
    fn pin_namecheap(&self, request: &Object) -> Result<Value, PinError>;

    /// The visible controls of the page or the reason why there are none, as the extension sent them. `None`
    /// when the extension gave no checked answer.
    fn namecheap_controls(&self, request: &Object) -> Option<Value>;
}

/// Connect to the API and send the form: the number of domains, or why it is unknown.
type Call<'a> = &'a dyn Fn(ClientConfig, &str) -> Result<u64, ApiFailure>;

/// The API user and key of the entry, when the request, the entry's site and the key's owner are right.
fn credential(broker: &Broker, request: &Object) -> Result<(String, Zeroizing<String>), ApiFailure> {
    let _vault = broker.lock_vault();
    let found = broker.resolve(request.get("handle")).map_err(|_| NOT_SENT)?;
    if !json::has_only(request, &["action", "client_ip", "handle"]) || ip(request.get("client_ip")).is_none()
    {
        return Err(NOT_SENT);
    }
    let (vault, entry) = (found.vault(), found.entry);
    let login = || {
        let user = entry.username(vault)?;
        let origin = https_origin(ORIGIN).ok()?;
        if !allowed_origins(vault, entry).contains(&origin)
            || !is_user(user)
            || !entry.is_protected(vault, OWNER)
            || entry.field(vault, OWNER) != Some(user)
            || !captured_fields(vault, entry).iter().any(|field| field == FIELD)
        {
            return None;
        }
        let key = entry.field(vault, FIELD).filter(|key| is_key(key))?;
        Some((user.to_owned(), Zeroizing::new(key.to_owned())))
    };
    login().ok_or(ApiFailure::new("api-login"))
}

const NOT_SENT: ApiFailure = ApiFailure::new("api-not-sent");

/// The answer after the form went out. An error means that nothing was sent.
fn domains(
    broker: &Broker,
    request: &Object,
    ready: &dyn Fn() -> bool,
    call: Call,
) -> Result<Value, ApiFailure> {
    let (user, key) = credential(broker, request)?;
    let ip = ip(request.get("client_ip")).ok_or(NOT_SENT)?;
    let config = reply::tls().filter(|_| ready()).ok_or(NOT_SENT)?;
    // No character of these values needs an escape in a form.
    let form = Zeroizing::new(format!(
        "ApiUser={user}&ApiKey={}&UserName={user}&Command={COMMAND}&ClientIp={ip}&PageSize=10",
        *key
    ));
    Ok(match call(config, &form) {
        Ok(total) => json!({"ok": true, "total": total}),
        Err(failure) => with_failure(
            json!({"ok": false, "error": "Namecheap request unconfirmed", "delivery": "uncertain"}),
            failure,
        ),
    })
}

fn with_failure(mut answer: Value, failure: ApiFailure) -> Value {
    if let Value::Object(answer) = &mut answer {
        answer.extend(failure.fields());
    }
    answer
}

/// True for the controls of a page: each with its place in the window, in CSS pixels.
fn are_valid_controls(data: &Object) -> bool {
    let place = |value: &Value| value.as_i64().is_some_and(|place| (0..=32767).contains(&place));
    let control = |(role, control): (&String, &Value)| {
        ROLES.contains(&role.as_str())
            && control.as_object().is_some_and(|control| {
                json::has_only(control, &["x", "y", "focused"])
                    && control["focused"].is_boolean()
                    && place(&control["x"])
                    && place(&control["y"])
            })
    };
    json::has_only(data, &["controls", "ip_listed", "ip_entered"])
        && data["ip_listed"].is_boolean()
        && data["ip_entered"].is_boolean()
        && data["controls"].as_object().is_some_and(|controls| controls.iter().all(control))
}

fn page(extension: &dyn Extension, request: &Object, ready: &dyn Fn() -> bool) -> Option<Value> {
    let url = request.get("top_url").and_then(Value::as_str).filter(|url| PAGES.contains(url))?;
    if !ready() {
        return None;
    }
    let has = |last: &str| json::has_only(request, &["action", "page_id", "frame_id", "top_url", last]);
    let pin = has("pin_key") && request["pin_key"] == true;
    if pin && KEY_PAGES.contains(&url) {
        match extension.pin_namecheap(request) {
            Ok(answer) => return Some(answer),
            Err(PinError::PageInactive) => return Some(json!({"ok": false, "reason": "page-inactive"})),
            // Only a failed match in the page warrants a fresh, sealed layout check.
            Err(PinError::Refused) if ready() => {}
            Err(_) => return None,
        }
    } else if !has("client_ip") || ip(request.get("client_ip")).is_none() {
        return None;
    }
    let Value::Object(data) = extension.namecheap_controls(request)? else { return None };
    if !pin && are_valid_controls(&data) {
        let mut answer = Object::new();
        answer.insert("ok".to_owned(), json!(true));
        answer.extend(data);
        return Some(Value::Object(answer));
    }
    let known = json::has_only(&data, &["reason"]) && is_known_reason(&data["reason"], pin);
    known.then(|| json!({"ok": false, "reason": data["reason"]}))
}

/// The answer to one of [`COMMANDS`]. A failure has a fixed text: its details could hold the form or the reply.
pub fn dispatch(
    broker: &Broker,
    extension: &dyn Extension,
    request: &Object,
    ready: &dyn Fn() -> bool,
) -> Value {
    if request.get("action").is_some_and(|action| action == "namecheap-domains") {
        return domains_answer(broker, request, ready, &reply::call);
    }
    page(extension, request, ready).unwrap_or_else(|| json!({"ok": false, "reason": "page-unavailable"}))
}

fn domains_answer(broker: &Broker, request: &Object, ready: &dyn Fn() -> bool, call: Call) -> Value {
    domains(broker, request, ready, call).unwrap_or_else(|failure| {
        with_failure(json::refused("Namecheap request refused or unavailable"), failure)
    })
}

/// A command of the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Pin the existing API key, or inspect the controls for this client IP.
    Page {
        page_id: String,
        frame_id: String,
        top_url: String,
        client_ip: Option<String>,
    },
    Domains {
        handle: String,
        client_ip: String,
    },
}

impl Command {
    fn request(&self) -> Object {
        let request = match self {
            Command::Page { page_id, frame_id, top_url, client_ip } => {
                let mut request = json!({
                    "action": "namecheap-page",
                    "page_id": page_id,
                    "frame_id": frame_id,
                    "top_url": top_url,
                });
                match client_ip {
                    None => request["pin_key"] = json!(true),
                    Some(ip) => request["client_ip"] = json!(ip),
                }
                request
            }
            Command::Domains { handle, client_ip } => {
                json!({"action": "namecheap-domains", "handle": handle, "client_ip": client_ip})
            }
        };
        if let Value::Object(request) = request { request } else { Object::new() }
    }
}

/// What the answer to a pin of the API key must say.
#[derive(Debug, Clone, Copy)]
pub struct PinReceipt<'a> {
    pub delivery: &'a str,
    pub seconds: i64,
}

/// Send a command to the broker. Returns the line to print and the exit code: an unexpected answer is withheld.
///
/// `refusals` are the answers of the broker that refuse a fill before it starts.
pub fn run(
    command: &Command,
    refusals: &[Value],
    receipt: PinReceipt,
    request: impl FnOnce(Object) -> Option<Value>,
) -> (String, i32) {
    let answer = request(command.request());
    let known = answer.and_then(|answer| {
        let refusal = refusals.contains(&answer);
        let Value::Object(mut result) = answer else { return None };
        let pin = matches!(command, Command::Page { client_ip: None, .. });
        let reason = matches!(command, Command::Page { .. })
            && json::has_only(&result, &["ok", "reason"])
            && result["ok"] == false
            && is_known_reason(&result["reason"], pin);
        if refusal || reason {
            return Some((Value::Object(result), 1));
        }
        if matches!(command, Command::Domains { .. }) && result.get("ok")? == false {
            result.retain(|name, _| !["ok", "error", "delivery"].contains(&name.as_str()));
            return is_api_failure(&result).then(|| {
                result.shift_insert(0, "ok".to_owned(), json!(false));
                (Value::Object(result), 1)
            });
        }
        if result.shift_remove("ok")? != true {
            return None;
        }
        let valid = match command {
            Command::Domains { .. } => {
                let total = |total: &Value| total.as_u64().is_some_and(|total| total < 1_000_000_000);
                json::has_only(&result, &["total"]) && total(&result["total"])
            }
            Command::Page { client_ip: None, .. } => {
                let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
                let token = |token: &str| token.len() == 64 && token.bytes().all(hex);
                json::has_only(&result, &["target", "target_delivery", "expires_in"])
                    && result["target_delivery"] == receipt.delivery
                    && result["expires_in"] == receipt.seconds
                    && result["target"].as_str().is_some_and(token)
            }
            Command::Page { .. } => are_valid_controls(&result),
        };
        valid.then(|| {
            result.shift_insert(0, "ok".to_owned(), json!(true));
            (Value::Object(result), 0)
        })
    });
    let (answer, code) = known.unwrap_or_else(|| {
        (json::refused("Namecheap request unconfirmed; check status and fresh handles or page IDs"), 1)
    });
    (json::spaced(&answer), code)
}

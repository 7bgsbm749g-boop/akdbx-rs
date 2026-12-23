//! The passkey pages of the fill approvals.
//!
//! `/approver/setup` saves the approval passkey that the page made after the master password. `/approve` names the
//! entries of one approval, and the passkey's signature over the one-time challenge of the page approves them. The
//! script of the pages posts both forms.

use super::Response;
use super::exchange::Exchange;
use super::form::{Form, Malformed, URLENCODED, parse_form};
use super::quick::algorithm;
use crate::broker::Broker;
use crate::fill_approvals::{APPROVE_ROUTE, EnrollError, GONE, SETUP_ROUTE};
use crate::json;
use crate::page_html::escape;
use crate::quick_unlock::{Assertion, MAX_CREDENTIAL_ID, unb64u};
use crate::totp::https_origin;
use crate::versions::live_entries;
use akdbx_kdbx::{Entry, Vault};
use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

const MAX_BODY: usize = 12 * 1024;
const REJECTED: &str = "<p>The request was rejected.</p>";
const PRIVATE_KEY: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
const RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";

pub(super) fn serves(path: &str) -> bool {
    matches!(path, SETUP_ROUTE | APPROVE_ROUTE)
}

fn title(route: &str) -> &'static str {
    if route == APPROVE_ROUTE { "Approve fills" } else { "Set up the approval passkey" }
}

/// The approval that waits, with its entries and the button for the passkey.
fn approval_page(exchange: &Exchange<'_>, token: &str) -> Response {
    let rp_id = exchange.link.rp_id();
    let page = rp_id.as_deref().and_then(|rp_id| exchange.broker.fill_approvals.page(token, rp_id));
    let (Some(rp_id), Some(page)) = (rp_id, page) else {
        let text = "<p>This approval link was used or has expired. Ask the agent for a new one.</p>";
        return Response::page(404, title(APPROVE_ROUTE), text);
    };
    if page.credentials.is_empty() {
        let text = "<p>No approval passkey is set up for this address. Set one up with <code>akdbx approver \
                    enroll</code>.</p>";
        return exchange.site.named_page(409, title(APPROVE_ROUTE), text);
    }
    let mut rows = String::new();
    for entry in &page.entries {
        rows.push_str(&format!(
            r#"<li style="white-space: pre-wrap">{} <strong>{}</strong>"#,
            entry.kind,
            escape(&entry.title)
        ));
        if !entry.group.is_empty() {
            rows.push_str(&format!(", group <code>{}</code>", escape(&entry.group)));
        }
        if !entry.detail.is_empty() {
            rows.push_str(&format!(", {}", escape(&entry.detail)));
        }
        rows.push_str("</li>");
    }
    let label = if page.label.is_empty() {
        String::new()
    } else {
        format!(" for the task <strong>{}</strong>", escape(&page.label))
    };
    let body = format!(
        r#"<p>An agent asks for your approval to fill these entries{label}. The approval lasts {} minutes. Approve only a task that you asked for.</p><ul>{rows}</ul><p><button type="button" data-fill-approve data-action="{APPROVE_ROUTE}" data-token="{}" data-rp="{}" data-challenge="{}" data-credentials="{}">Approve with your passkey</button></p><p id="approval-status" class="portal-status" role="status" aria-live="polite"></p>"#,
        page.minutes,
        escape(token),
        escape(&rp_id),
        page.challenge,
        escape(&json::spaced(&page.credentials.into())),
    );
    exchange.site.named_page(200, title(APPROVE_ROUTE), &body)
}

/// The signed answer of a passkey.
struct Answer {
    client_data: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
}

/// The form of a page script from this origin, with its credential, and the answer for an approval.
fn read_form(exchange: &mut Exchange<'_>, route: &str) -> Result<(Form, Vec<u8>, Option<Answer>), Malformed> {
    let request = exchange.request;
    let origin = |value: Option<&str>| https_origin(value).map_err(|_| Malformed);
    let own = exchange.link.origin();
    let sender = exchange.origin().ok_or(Malformed)?;
    if origin(Some(sender))? != origin(own.as_deref())? || request.content_type() != URLENCODED {
        return Err(Malformed);
    }
    let form = parse_form(&exchange.read_form(MAX_BODY).ok_or(Malformed)?, false)?;
    let names: &[&str] = if route == APPROVE_ROUTE {
        &["token", "credential", "client", "auth", "signature"]
    } else {
        &["token", "credential", "public_key", "alg"]
    };
    if !form.is_exactly(names) {
        return Err(Malformed);
    }
    // The page script names the token in the address too. It must be the same one.
    if !request.has_only_token(form.text("token").unwrap_or_default()) {
        return Err(Malformed);
    }
    let data = |name, limit| form.text(name).and_then(|text| unb64u(text, limit)).ok_or(Malformed);
    let credential = data("credential", MAX_CREDENTIAL_ID)?;
    let answer = if route == APPROVE_ROUTE {
        Some(Answer {
            client_data: data("client", 4096)?,
            authenticator_data: data("auth", 4096)?,
            signature: data("signature", 1024)?,
        })
    } else {
        None
    };
    Ok((form, credential, answer))
}

/// The credential ID of an entry's passkey, in KeePassXC's form. StrongBox names the field differently.
fn passkey_id(vault: &Vault, entry: Entry) -> Option<Vec<u8>> {
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone),
    );
    let field = |key| entry.field(vault, key).filter(|value| !value.is_empty());
    let id = field("KPEX_PASSKEY_GENERATED_USER_ID").or_else(|| field("KPEX_PASSKEY_CREDENTIAL_ID"))?;
    field(PRIVATE_KEY)?;
    field(RELYING_PARTY)?;
    LENIENT.decode(id).ok()
}

pub(super) fn answer(exchange: &mut Exchange<'_>) -> Option<Response> {
    let (site, broker, link) = (exchange.site, exchange.broker, exchange.link);
    let route = exchange.request.path();
    let token = exchange.token();
    let page = |status, body: &str| Some(Response::page(status, title(route), body));
    let named = |status, body: &str| Some(site.named_page(status, title(route), body));
    if exchange.identity().is_none() || exchange.is_get() && route != APPROVE_ROUTE {
        return page(404, "<p>Not found.</p>");
    }
    if exchange.is_get() {
        return Some(approval_page(exchange, &token));
    }
    let Ok((form, credential, answer)) = read_form(exchange, route) else { return page(400, REJECTED) };
    let Some(rp_id) = link.rp_id() else {
        return page(409, "<p>A passkey needs a broker address with a host name.</p>");
    };
    if let Some(answer) = answer {
        let answer = Assertion {
            credential: &credential,
            client_data: &answer.client_data,
            authenticator_data: &answer.authenticator_data,
            signature: &answer.signature,
        };
        let origin = link.origin().unwrap_or_default();
        return match broker.fill_approvals.grant(&token, &rp_id, &origin, &answer) {
            Ok(()) => {
                named(200, "<p>Approved. The agent can fill these entries now. You may close this page.</p>")
            }
            // The page of an approval that still waits names the broker also after a refused answer.
            Err(error) => {
                let body = format!("<p>Not approved: {}.</p>", escape(error));
                if error == GONE { page(409, &body) } else { named(409, &body) }
            }
        };
    }
    // The setup checks the passkeys of the open vault, so the vault stays open until it ends.
    let _unlocks = link.lock_unlocks();
    let Some(open) = broker.vault() else {
        return page(409, "<p>The vault is locked. Run <code>akdbx approver enroll</code> again.</p>");
    };
    if !broker.fill_approvals.take_setup(&token, &rp_id) {
        return page(
            403,
            "<p>This setup link was used or has expired. Run <code>akdbx approver enroll</code> again.</p>",
        );
    }
    match enroll(broker, &open.vault, &rp_id, &credential, &form) {
        Ok(()) => named(
            200,
            "<p>Approval passkey set up. From now on, a fill of an entry that was not filled in the last 30 days \
             needs your approval, after 3 new entries in a day.</p>",
        ),
        Err(EnrollError::Io(_)) => named(
            503,
            "<p>The approval passkey could not be saved. Run <code>akdbx approver enroll</code> again.</p>",
        ),
        Err(error) => {
            let reason = match error {
                EnrollError::Refused(reason) => reason,
                _ => "unsupported security key algorithm".to_owned(),
            };
            let reason = escape(&reason);
            named(409, &format!("<p>Not set up: {reason}. Run <code>akdbx approver enroll</code> again.</p>"))
        }
    }
}

fn enroll(
    broker: &Broker,
    vault: &Vault,
    rp_id: &str,
    credential: &[u8],
    form: &Form,
) -> Result<(), EnrollError> {
    let is_in_vault = live_entries(vault)
        .into_iter()
        .filter_map(|entry| passkey_id(vault, entry))
        .any(|held| held == credential);
    let public_key = form
        .text("public_key")
        .and_then(|text| unb64u(text, 4096))
        .ok_or_else(|| EnrollError::Refused("invalid base64url".to_owned()))?;
    let alg = algorithm(form.text("alg").unwrap_or_default());
    broker.fill_approvals.enroll(rp_id, credential, &public_key, alg, is_in_vault)
}

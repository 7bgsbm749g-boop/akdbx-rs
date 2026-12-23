//! Named reasons for the checks that run before the broker reads a secret.
//!
//! A pin refusal names its cause with one stable code from this table. Every code describes page or frame
//! state that the agent can already see; none is chosen after the broker resolves an entry, so no code
//! depends on a secret. Checks that do depend on the secret stay generic. Add a code here only for a check
//! that runs before any entry is read.

use crate::json::{Object, Value, json};

pub const PROTOCOL: i64 = 1;

pub const REASONS: &[(&str, &str)] = &[
    ("page-focus", "the page does not have focus (bring the browser window to the front and show the tab)"),
    ("page-insecure", "the page is not a secure (HTTPS) page"),
    ("page-changed", "the page address is not the one in the request (read the page again)"),
    (
        "frame-changed",
        "the frame is not the one in the request, or the frame tree changed (read the frames again)",
    ),
    ("frame-cross-site", "a frame between the page and the field is on another site"),
    (
        "frame-not-processor",
        "the card frame is on another site that is not a listed payment processor (`akdbx processors approve` asks the user to approve it)",
    ),
    ("frame-owner", "the frame's element on its parent page is hidden, covered or changed"),
    ("selector-none", "the selector matches no element"),
    ("selector-many", "the selector matches more than one element"),
    (
        "field-kind",
        "the element cannot take this detail (for example, a password needs a masked password input)",
    ),
    ("field-disabled", "the field is disabled, read-only or inert"),
    ("field-hidden", "the field is hidden (display, visibility, opacity, size or clip)"),
    ("field-offscreen", "the field is outside the visible part of the page (scroll it into view)"),
    ("field-covered", "another element covers the field"),
    (
        "field-style",
        "a transform, clip, filter, mask or blend on the field or an element around it changes how it is drawn",
    ),
    (
        "field-shadow",
        "the field is drawn inside a closed shadow root, so the broker cannot check how it is drawn",
    ),
    ("field-focus", "the field does not have the keyboard focus (click the field first)"),
    ("field-form", "the username and password fields are not in one form"),
    (
        "field-place",
        "the box is not the one for this digit, or the page shows another number of boxes (check --phone-digit and --of-last)",
    ),
    ("token-conflict", "the field's autocomplete token names another detail"),
    (
        "token-missing",
        "the field has no autocomplete token for this detail; check the field on the page, then name its purpose (a username field takes no purpose)",
    ),
    (
        "token-off",
        "the field says autocomplete=off; check the field on the page, then name its purpose and allow autocomplete=off",
    ),
];

pub const OLD_BROKER: &str = "broker lacks named pin reasons and --explain; require broker 0.67.0 or newer";

/// The help text of `--explain`.
pub const EXPLAIN_HELP: &str = "run every check before the secret, arm nothing, and list each failed check by its \
                                reason code (broker pin_explain_protocol 1)";

pub fn message(code: &str) -> Option<&'static str> {
    REASONS.iter().find(|reason| reason.0 == code).map(|reason| reason.1)
}

/// The code that a page script reported, or `None` for anything that is not in the table.
pub fn code(value: &Value) -> Option<&'static str> {
    let value = value.as_str()?;
    REASONS.iter().find(|reason| reason.0 == value).map(|reason| reason.0)
}

/// The broker's answer for one named pin refusal; nothing has been typed. `reason` is a code of the table.
pub fn refusal(reason: &str, kind: &str) -> Value {
    let message = message(reason).expect("a reason of the table");
    json!({"ok": false, "error": format!("{kind} not started: {message}; pin again"), "reason": reason,
           "delivery": "not-started"})
}

/// A named pin refusal for `kind` exactly as the broker builds it.
pub fn valid_refusal(response: &Value, kind: &str) -> bool {
    code(&response["reason"]).is_some_and(|reason| *response == refusal(reason, kind))
}

/// An `--explain` answer: every failed check, in order, with nothing armed.
pub fn explained<'a>(reasons: impl IntoIterator<Item = &'a str>) -> Value {
    let mut found: Vec<&str> = Vec::new();
    for reason in reasons {
        if message(reason).is_some() && !found.contains(&reason) {
            found.push(reason);
        }
    }
    let messages: Vec<_> = found.iter().filter_map(|reason| message(reason)).collect();
    json!({"ok": true, "explain": true, "pinned": false, "reasons": found, "messages": messages})
}

pub fn capabilities() -> Value {
    json!({"pin_reason_protocol": PROTOCOL, "pin_explain_protocol": PROTOCOL})
}

pub fn supported(capabilities: &Object) -> bool {
    capabilities.get("pin_explain_protocol").and_then(Value::as_i64) == Some(PROTOCOL)
}

/// An `--explain` answer with known codes only and nothing pinned.
pub fn valid_explained(response: &Value) -> bool {
    let Some(found) = response["reasons"].as_array() else { return false };
    let codes: Vec<&str> = found.iter().filter_map(code).collect();
    let messages: Vec<_> = codes.iter().filter_map(|reason| message(reason)).collect();
    codes.len() == found.len()
        && found.len() <= REASONS.len()
        && *response
            == json!({"ok": true, "explain": true, "pinned": false, "reasons": codes, "messages": messages})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_recognized_only_as_built() {
        let mut answer = refusal("page-focus", "autofill");
        assert!(valid_refusal(&answer, "autofill") && !valid_refusal(&answer, "card fill"));
        answer["extra"] = json!(1);
        assert!(!valid_refusal(&answer, "autofill"));
        let mut answer = explained(["field-focus", "other", "page-focus", "field-focus"]);
        assert_eq!(answer["reasons"], json!(["field-focus", "page-focus"]));
        assert!(valid_explained(&answer));
        answer["pinned"] = json!(true);
        assert!(!valid_explained(&answer));
    }
}

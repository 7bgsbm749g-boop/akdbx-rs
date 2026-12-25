//! Delivery of an SMS verification code, or of a source's webhook URL, into a page.
//!
//! It uses the card transport and its hit-tested guards with a pin script of its own: one focused, visible,
//! enabled plain input with any autocomplete value. The browser extension has the same script, so both routes
//! apply the same rules.

use crate::browser_card::{BrowserFields, FieldKind, PinRequest};
use crate::card_processor::{CheckoutKind, PIN_SCRIPT};
use crate::field_rules::replace_once;
use crate::json::{Object, Value, json};
use crate::native_fields;
use std::sync::LazyLock;

pub const DELIVERY: &str = "cdp-code-element-v1";
pub const FIELDS: [&str; 2] = ["one-time-code", "webhook-url"];
/// The arguments of the pin script after its four texts: only `code` is true.
pub const PIN_EXTRA: [bool; 5] = [false, false, false, false, true];

pub static CODE_PIN_SCRIPT: LazyLock<String> = LazyLock::new(|| {
    [
        (
            "(selector, field, frameURL, topURL, crossOrigin=false, identity=false, purpose=false, allowOff=false, shadowRootOf=null) => {",
            "(selector, field, frameURL, topURL, crossOrigin=false, identity=false, purpose=false, allowOff=false, code=false, shadowRootOf=null) => {",
        ),
        (
            "  if (!input && !select && !textarea && !aria && !segment) return null;\n",
            "  if (!input && !select && !textarea && !aria && !segment) return null;\n  if (code && !input) return null;\n",
        ),
        // The shared rule for a code: its element type, and any autocomplete value.
        (
            "  const kind = identity ? 'identity' : 'card';",
            "  const kind = code ? 'code' : identity ? 'identity' : 'card';",
        ),
        (
            "    if (identity && (!doc.hasFocus() || !focused() || (select && el.multiple))) return false;",
            "    if ((identity || code) && (!doc.hasFocus() || doc.activeElement !== el || (select && el.multiple))) return false;",
        ),
    ]
    .iter()
    .fold(PIN_SCRIPT.clone(), |script, (old, new)| replace_once(&script, old, new))
});

/// The code fields of the broker's capabilities. `configured` says whether a browser profile is set, and
/// `native` whether the system's own fields can take a code. The extension route is always there: another field
/// tells whether an extension is paired now.
pub fn capabilities(configured: bool, native: bool) -> Object {
    let mut routes = vec!["extension"];
    if configured {
        routes.insert(0, "cdp");
    }
    if native {
        routes.push("native");
    }
    if cfg!(any(target_os = "linux", windows)) {
        routes.push("window");
    }
    Object::from_iter([
        ("code_protocol".to_owned(), json!(1)),
        ("code_browser_configured".to_owned(), json!(configured)),
        ("sms_fill_routes".to_owned(), json!(routes)),
        ("code_delivery".to_owned(), json!(DELIVERY)),
    ])
}

/// A verification code, or the webhook address of a message source.
#[derive(Debug)]
pub struct CodeFields;

impl FieldKind for CodeFields {
    const KIND: CheckoutKind = CheckoutKind::Code;
    const DELIVERY: &'static str = DELIVERY;

    fn takes(field: &str) -> bool {
        FIELDS.contains(&field)
    }

    fn script(_request: &PinRequest) -> (&'static str, Vec<Value>) {
        (&CODE_PIN_SCRIPT, PIN_EXTRA.map(Value::from).to_vec())
    }

    fn capabilities(configured: bool) -> Object {
        capabilities(configured, native_fields::supported())
    }
}

pub type BrowserCodes = BrowserFields<CodeFields>;

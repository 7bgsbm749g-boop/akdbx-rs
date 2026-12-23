//! Identity details through the card transport.
//!
//! An identity field needs the focus, and its frame needs the top page's own origin or the user's explicit choice
//! of a payment processor. Three scripts come from the one pin script: the pin itself, the address fields of the
//! toolbar popup, and one box of a split phone number.

use crate::browser_card::{BrowserFields, FieldKind, PinRequest};
use crate::card_processor::{CheckoutKind, PHONE_DIGIT_BOXES, PIN_SCRIPT};
use crate::field_rules::{BDAY_FIELDS, IDENTITY_FIELDS, replace_once};
use crate::json::{Object, Value, json};
use std::sync::LazyLock;

pub const DELIVERY: &str = "cdp-identity-element-v1";

/// The focus check of the pin script. Each variant has another one.
const FOCUS_CHECK: &str =
    "    if (identity && (!doc.hasFocus() || !focused() || (select && el.multiple))) return false;";

fn derived(changes: &[(&str, &str)]) -> String {
    changes.iter().fold(PIN_SCRIPT.clone(), |script, (old, new)| replace_once(&script, old, new))
}

/// The pin script for the address fields of the toolbar popup.
///
/// It has every rule of the identity pin except two. The popup holds the focus while the user chooses and fills
/// the partners of the focused field, so the extension checks the focused field itself. And the popup names each
/// field by the element that it kept, so its selector only finds that element at the pin: a node that the page
/// adds above a field during the fill does not refuse it.
pub static POPUP_PIN_SCRIPT: LazyLock<String> = LazyLock::new(|| {
    derived(&[
        (FOCUS_CHECK, "    if (identity && select && el.multiple) return false;"),
        (
            "        document.querySelectorAll(selector).length !== 1 || document.querySelector(selector) !== el ||\n",
            "",
        ),
    ])
});

/// The pin script for one box of a page that asks for the last digits of a phone number, one box for each digit.
///
/// Its `digit` argument is the place of the box from 0 and the number of boxes. The nearest ancestor with another
/// such box must have exactly that many, with the pinned one at its place. Any autocomplete value is accepted,
/// because such boxes rarely have one. The script gets all of the last digits and writes only its own. It first
/// refuses when a box that cannot be edited shows another digit than the saved one: the page then asks about
/// another number. After the write the page may move the focus to the next box.
pub static DIGIT_PIN_SCRIPT: LazyLock<String> = LazyLock::new(|| {
    let element_check = "  if (!input && !select && !textarea && !aria && !segment) return null;\n";
    let rules = include_str!("../assets/page_scripts/phone_digit_rules.js")
        .replace("__MIN_BOXES__", &PHONE_DIGIT_BOXES.start().to_string())
        .replace("__MAX_BOXES__", &PHONE_DIGIT_BOXES.end().to_string());
    derived(&[
        (
            "(selector, field, frameURL, topURL, crossOrigin=false, identity=false, purpose=false, allowOff=false, shadowRootOf=null) => {",
            "(selector, field, frameURL, topURL, crossOrigin=false, identity=false, purpose=false, allowOff=false, shadowRootOf=null, digit=null) => {",
        ),
        (element_check, &format!("{element_check}{rules}")),
        ("  if (wrong) return null;\n", "  if (wrong && !digit) return null;\n"),
        (
            "        (aria && ariaList() !== listId) ||\n",
            "        (aria && ariaList() !== listId) ||\n        !digitPlace() ||\n",
        ),
        (
            FOCUS_CHECK,
            "    if (identity && !digitWritten && (!doc.hasFocus() || doc.activeElement !== el || (select && el.multiple))) return false;",
        ),
        (
            "    if ((input || textarea) && el.maxLength >= 0 && value.length > el.maxLength) return 'refused';",
            "    value = digitOf(value);\n    if (value === null) return 'refused';\n    if ((input || textarea) && el.maxLength >= 0 && value.length > el.maxLength) return 'refused';",
        ),
        (
            "      setter.call(el, actual);\n    }\n",
            "      setter.call(el, actual);\n    }\n    digitWritten = true;\n",
        ),
    ])
});

/// The details of a person: a name, an address, a phone number, an email address, a birth date.
#[derive(Debug)]
pub struct IdentityFields;

impl FieldKind for IdentityFields {
    const KIND: CheckoutKind = CheckoutKind::Identity;
    const DELIVERY: &'static str = DELIVERY;

    fn takes(field: &str) -> bool {
        IDENTITY_FIELDS.contains(&field) || BDAY_FIELDS.contains(&field) || field == "tel-national"
    }

    fn script(request: &PinRequest) -> (&'static str, Vec<Value>) {
        let purpose = request.purpose.as_ref().map_or(json!(false), |purpose| json!(purpose));
        let mut arguments = vec![json!(false), json!(true), purpose, json!(request.allow_autocomplete_off)];
        let Some((index, count)) = request.digit else { return (&PIN_SCRIPT, arguments) };
        arguments.extend([Value::Null, json!({"index": index, "count": count})]);
        (&DIGIT_PIN_SCRIPT, arguments)
    }

    fn capabilities(configured: bool) -> Object {
        Object::from_iter([
            ("identity_protocol".to_owned(), json!(1)),
            ("identity_browser_configured".to_owned(), json!(configured)),
            ("identity_delivery".to_owned(), json!(DELIVERY)),
        ])
    }
}

pub type BrowserIdentities = BrowserFields<IdentityFields>;

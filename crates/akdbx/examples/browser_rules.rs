//! Read JSON lists `[function, argument...]`, one per line, and print the answer of each browser rule as JSON.

use akdbx::browser_card::{self, BrowserFields, CardFields, FieldKind};
use akdbx::browser_code::CodeFields;
use akdbx::browser_identity::{self, IdentityFields};
use akdbx::browser_password::cdp::Cdp;
use akdbx::browser_password::endpoint::{Connector, Profile, parse_port_file};
use akdbx::browser_password::{self as password, BrowserPasswords};
use akdbx::browser_slots::{self, BrowserSlots, PinError};
use akdbx::card_processor::{self as cards, CheckoutKind};
use akdbx::clock::Clock;
use akdbx::devtools_handoff as handoff;
use akdbx::field_targets::{FieldTargets, PinContext};
use akdbx::json::{Object, Value, json, spaced};
use akdbx::page_shape::{self, ShapeSource};
use akdbx::target_error::TargetError;
use akdbx::{browser_code, field_rules, password_frames, public_suffix};
use std::io::{BufRead, stdin};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn text(value: &Value) -> &str {
    value.as_str().expect("a text")
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().expect("a list").iter().map(|item| text(item).to_owned()).collect()
}

fn object(value: &Value) -> &Object {
    value.as_object().expect("an object")
}

/// A refusal as its reason, or as "refused" when it has none.
fn answer<T: Into<Value>>(result: Result<T, TargetError>) -> Value {
    match result {
        Ok(value) => json!({ "ok": value.into() }),
        Err(error) => json!({"refused": error.reason()}),
    }
}

fn script(name: &str) -> &'static str {
    match name {
        "TOTP_FIELD" => password::TOTP_FIELD,
        "CAPTURE" => &password::CAPTURE,
        "READ_CAPTURE" => password::READ_CAPTURE,
        "QR_CAPTURE" => password::QR_CAPTURE,
        "FOCUS_STATE" => password::FOCUS_STATE,
        "READ" => password::READ,
        "FILL" => password::FILL,
        "READ_SELECTOR" => &password::READ_SELECTOR,
        "FIELD_RULES" => &field_rules::FIELD_RULES,
        "DIAGNOSE" => &field_rules::DIAGNOSE,
        "DIGIT_BOXES" => field_rules::DIGIT_BOXES,
        "STYLE_GUARD" => cards::STYLE_GUARD,
        "GUARD" => &cards::GUARD,
        "PIN_SCRIPT" => &cards::PIN_SCRIPT,
        "CODE_PIN_SCRIPT" => &browser_code::CODE_PIN_SCRIPT,
        "POPUP_PIN_SCRIPT" => &browser_identity::POPUP_PIN_SCRIPT,
        "DIGIT_PIN_SCRIPT" => &browser_identity::DIGIT_PIN_SCRIPT,
        "SHAPE_SCRIPT" => &page_shape::SCRIPT,
        _ => panic!("no such script"),
    }
}

/// Whether a request reaches the browser, or its slot refusal.
fn reaches(send: impl FnOnce(Connector) -> Result<Value, PinError>) -> Value {
    let reached = Arc::new(AtomicBool::new(false));
    let seen = reached.clone();
    let connector: Connector = Box::new(move |_: &Profile| -> Result<Box<dyn Cdp>, TargetError> {
        seen.store(true, Ordering::SeqCst);
        Err(TargetError::Unavailable)
    });
    match send(connector) {
        Err(PinError::Slot(error)) => json!(error.0),
        _ => json!(reached.load(Ordering::SeqCst)),
    }
}

fn manager<K: FieldKind>(configured: bool, connector: Connector) -> BrowserFields<K> {
    let profile = configured.then(|| Profile::Folder(PathBuf::from("/nonexistent/profile")));
    BrowserFields::with_connector(profile, None, Clock::monotonic(), connector)
}

/// The refusal of a pin request, or `reached` when it comes to the browser.
fn checkout_pin<K: FieldKind>(request: &Object, approved: &[String]) -> Value {
    let reached = Arc::new(AtomicBool::new(false));
    let seen = reached.clone();
    let fields = manager::<K>(
        true,
        Box::new(move |_| {
            seen.store(true, Ordering::SeqCst);
            Err(TargetError::Unavailable)
        }),
    );
    let context = PinContext { approved: &|| approved.to_vec(), passed: None };
    match fields.pin(request, context) {
        _ if reached.load(Ordering::SeqCst) => json!("reached"),
        Ok(_) => json!("pinned"),
        Err(PinError::Slot(error)) => json!(error.0),
        Err(PinError::Target(error)) => json!([error.reason(), browser_card::pin_failure(error, K::KIND)]),
    }
}

fn manager_status<K: FieldKind>(configured: bool) -> Value {
    manager::<K>(configured, Box::new(|_| Err(TargetError::Unavailable))).capabilities().into()
}

/// The functions for a connection that comes with a request. They run in a broker of this user, or in one that
/// serves another user.
#[cfg(unix)]
fn handoff_rule(call: &[Value]) -> Value {
    use akdbx::runtime::{own_uid, set_client_uid};

    let serve = |own: &Value| set_client_uid((*own == true).then(|| own_uid() + 1000)).expect("a user");
    let sockets = |count: u64| {
        let open = |_| std::fs::File::open("/dev/null").expect("a file").into();
        (0..count).map(open).collect::<Vec<handoff::PassedSocket>>()
    };
    let default_route = || text(&call[3]);
    match text(&call[0]) {
        "accept" => {
            let mut sockets = sockets(call[2].as_u64().expect("a number"));
            match handoff::accept(object(&call[1]).clone(), &mut sockets, default_route()) {
                Ok((rest, passed)) => json!([rest, passed.is_some(), sockets.len()]),
                Err(_) => json!(["refused", sockets.len()]),
            }
        }
        "take-lent" => {
            let mut taken = Vec::new();
            let copy = |_| match call[2] == true {
                true => Ok(sockets(1).remove(0)),
                false => Err(std::io::ErrorKind::NotFound.into()),
            };
            match handoff::take_lent(object(&call[1]).clone(), &mut taken, default_route(), copy) {
                Ok(rest) => json!([rest, taken.len()]),
                Err(_) => json!(["refused", taken.len()]),
            }
        }
        "own-status" => {
            serve(&call[1]);
            let profile = |index: usize| call[index].as_str().map(std::path::Path::new);
            let [password, card, identity, code] = [2, 3, 4, 5].map(profile);
            handoff::capabilities(&handoff::Profiles { password, card, identity, code }).into()
        }
        "refusal" => {
            serve(&call[1]);
            json!(handoff::refusal(text(&call[2])))
        }
        "restrict" => {
            serve(&call[1]);
            handoff::restrict(object(&call[2]).clone()).into()
        }
        "default-route" => {
            serve(&call[1]);
            json!(handoff::default_route(text(&call[2]), call[3] == true))
        }
        "client-handoff" => {
            let uid = own_uid() + if call[1] == true { 1000 } else { 0 };
            let mut payload = object(&call[3]).clone();
            match handoff::client_handoff(Some(uid), object(&call[2]), &mut payload, text(&call[4])) {
                Ok(found) => json!([found.is_some(), payload]),
                Err(error) => json!([error.0, payload]),
            }
        }
        _ => panic!("no such function"),
    }
}

#[cfg(not(unix))]
fn handoff_rule(_call: &[Value]) -> Value {
    panic!("no such function")
}

fn run(call: &[Value]) -> Value {
    let profile = Some(Profile::Folder(PathBuf::from("/nonexistent/profile")));
    let passwords =
        |connector| BrowserPasswords::with_connector(profile.clone(), None, Clock::monotonic(), connector);
    match text(&call[0]) {
        "script" => json!(script(text(&call[1]))),
        "site" => json!(public_suffix::registrable_domain(text(&call[1]))),
        "origin" => json!(cards::https_origin(text(&call[1]), call[2].as_u64().expect("a limit") as usize)),
        "secure" => answer(cards::secure_url(text(&call[1])).map(|(host, port)| json!([host, port]))),
        "processor" => json!(cards::processor_origin(text(&call[1]))),
        "covers" => json!(cards::approved_covers(text(&call[1]), &texts(&call[2]))),
        "address" => json!(cards::address_allowed(text(&call[1]), text(&call[2]), &texts(&call[3]))),
        "kind" => {
            let relation = cards::frame_kind(text(&call[1]), text(&call[2]), &texts(&call[3]));
            json!(relation.map(|relation| relation.name()))
        }
        "relation" => {
            let kind = CheckoutKind::parse(text(&call[1])).expect("a kind");
            let relation = cards::checkout_relation(
                kind,
                call[2] == true,
                text(&call[3]),
                text(&call[4]),
                &texts(&call[5]),
            );
            json!([relation.map(|relation| relation.name()), cards::relation_reason(kind, relation)])
        }
        "card-url" => answer(cards::document_url(object(&call[1]))),
        "password-url" => answer(password_frames::document_url(object(&call[1]))),
        "keys" => answer(cards::checkout_keys(text(&call[1]), object(&call[2]))),
        "digit" => answer(
            cards::digit_spec(object(&call[1]))
                .map(|spec| spec.map_or(Value::Null, |(index, count)| json!([index, count]))),
        ),
        "list" => match cards::parse_list(text(&call[1])) {
            Ok(list) => {
                let origins = |records: &[cards::ProcessorRecord]| {
                    records.iter().map(|record| record.origin.clone()).collect::<Vec<_>>()
                };
                json!([origins(&list.origins), origins(&list.removed)])
            }
            Err(error) => json!(error.to_string()),
        },
        "sanitize" => {
            let mut shape = call[1].clone();
            if page_shape::sanitize(&mut shape) { json!([shape]) } else { Value::Null }
        }
        "slot-name" => json!(browser_slots::valid_name(text(&call[1]))),
        "slot-message" => json!(browser_slots::valid_message(text(&call[1]))),
        "slot-field" => {
            let field = browser_slots::request_field(
                call[1].as_str(),
                call[2].as_str(),
                object(&call[3]),
                text(&call[4]),
            );
            match field {
                Ok(name) => json!([name, null]),
                Err(message) => json!([null, message]),
            }
        }
        "slots" => {
            let slots = BrowserSlots::new(&PathBuf::from(text(&call[1]))).expect("a root");
            let profiles: Vec<String> = texts(&call[2])
                .iter()
                .map(|name| {
                    slots.profile(name).map_or_else(|error| error.0, |path| path.display().to_string())
                })
                .collect();
            json!([slots.names(), slots.required().0, profiles])
        }
        "selector" => json!(password::valid_read_selector(text(&call[1]))),
        "port-file" => json!(parse_port_file(text(&call[1])).map(|endpoint| endpoint.to_string())),
        "pin" => reaches(|connector| passwords(connector).pin(object(&call[1]), None)),
        "frames" => reaches(|connector| passwords(connector).frames(object(&call[1]), None)),
        "shape" => reaches(|connector| {
            let source = ShapeSource {
                profile: profile.as_ref(),
                slots: None,
                connector: &connector,
                approved: &Vec::new,
            };
            page_shape::capture(&source, object(&call[1]), None)
        }),
        "checkout-pin" => {
            let (request, approved) = (object(&call[2]), texts(&call[3]));
            match text(&call[1]) {
                "card" => checkout_pin::<CardFields>(request, &approved),
                "identity" => checkout_pin::<IdentityFields>(request, &approved),
                _ => checkout_pin::<CodeFields>(request, &approved),
            }
        }
        "manager-status" => match text(&call[1]) {
            "card" => manager_status::<CardFields>(call[2] == true),
            "identity" => manager_status::<IdentityFields>(call[2] == true),
            _ => manager_status::<CodeFields>(call[2] == true),
        },
        "card-port-file" => {
            json!(browser_card::parse_port_file(text(&call[1])).map(|endpoint| endpoint.to_string()))
        }
        "failure" => browser_card::failure(call[1] == true, text(&call[2])),
        "pin-failure" => {
            let kind = CheckoutKind::parse(text(&call[2])).expect("a kind");
            browser_card::pin_failure(TargetError::named(call[1].as_str()), kind)
        }
        "status-rules" => {
            let status = object(&call[1]);
            json!([
                handoff::own_account(status),
                handoff::broker_refuses_cdp(status),
                handoff::broker_refuses_sinks(status)
            ])
        }
        _ => {
            let answer = handoff_rule(call);
            #[cfg(unix)]
            akdbx::runtime::set_client_uid(None).expect("no user");
            answer
        }
    }
}

fn main() {
    for line in stdin().lock().lines() {
        let call: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        println!("{}", spaced(&run(call.as_array().expect("a list"))));
    }
}

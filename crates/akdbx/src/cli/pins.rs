//! What the commands for one page field share: the route, the browser slot and the connection of a pin, and the
//! times of a fill.

use super::output::{Step, refuse};
use super::receipt::{Fields, is_hex};
use super::request::{Call, Failed, Requests};
use crate::args::Matches;
use crate::json::{Object, Value};
use crate::page_url::UrlOptions;
use crate::{android_route, browser_slots, clock, devtools_handoff};
use std::net::TcpStream;

pub const EXTENSION_DELIVERY: &str = "extension-dom-v1";
/// The seconds in which a pin must be used.
pub const LIFETIME: i64 = 30;
/// The time in which the broker must start a fill, in seconds.
const FILL_START: f64 = 4.0;
/// A fallback of the broker that is neither of the known routes.
const OTHER_ROUTE: &str = "other";

/// The time on the shared monotonic clock after which the broker refuses to start.
pub fn start_deadline() -> Value {
    (clock::monotonic() + FILL_START).into()
}

/// The longest wait for the answer of a fill, in seconds. A pin does not tell its route, and a fill on an Android
/// device takes longer than another.
pub fn fill_timeout(broker: &Object) -> Option<u64> {
    android_route::fill_reply_timeout(broker).map(|time| time.as_secs())
}

/// The broker fills fields of native apps.
pub fn fills_native_fields(broker: &Object) -> bool {
    broker.number("native_field_protocol") == Some(1) && broker.is_true("native_field_supported")
}

/// The broker fills this kind of detail on an Android device.
pub fn fills_android(broker: &Object, mode: &str) -> bool {
    broker.is_true("android_devices_configured") && broker.lists("android_fill_modes", mode)
}

/// The route of a pin: the option, else the broker's default one.
pub fn route<'a>(args: &'a Matches, broker: &'a Object) -> &'a str {
    if let Some(route) = args.text("route") {
        return route;
    }
    default_route(broker)
}

/// The broker's default route.
pub fn default_route(broker: &Object) -> &str {
    match broker.field("default_fill_route") {
        None | Some(Value::Null | Value::Bool(false)) => "cdp",
        Some(Value::String(route)) if route.is_empty() => "cdp",
        Some(Value::String(route)) => route,
        Some(_) => OTHER_ROUTE,
    }
}

/// Refuse a pin of a card or an identity that this route or broker cannot take. `end` closes each refusal.
pub fn check_route(args: &Matches, broker: &Object, route: &str, end: &str) -> Step<()> {
    if route == "extension" && broker.number("extension_protocol") != Some(1) {
        return refuse(format!("broker lacks extension route protocol 1; {end}"));
    }
    if route == "cdp" && args.word("frame_url").is_empty() {
        return refuse(format!("--frame-url or --frame-url-file is required on the cdp route; {end}"));
    }
    Ok(())
}

/// Copy the options that are set into the request, under their own names.
pub fn copy(args: &Matches, names: &[&str], payload: &mut Object) {
    for name in names {
        if let Some(value) = args.text(name) {
            payload.insert((*name).to_owned(), value.into());
        }
    }
}

/// The options of a pin in a checkout: the purpose of the field, its frame and the route.
pub fn add_checkout(args: &Matches, payload: &mut Object) {
    let digest = args.text("frame_url_sha256").map(str::to_owned);
    UrlOptions { frame_url_sha256: digest, ..Default::default() }
        .checkout_options(args.flag("address_processor"), payload);
    copy(args, &["route", "field_purpose"], payload);
    if args.flag("allow_autocomplete_off") {
        payload.insert("allow_autocomplete_off".into(), true.into());
    }
}

/// Name the agent desktop slot of a pin.
pub fn choose_slot(args: &Matches, broker: &Object, route: &str, payload: &mut Object) -> Step<()> {
    let variable = std::env::var(browser_slots::ENV).ok();
    match browser_slots::request_field(args.text("browser_slot"), variable.as_deref(), broker, route) {
        Ok(Some(slot)) => payload.insert(browser_slots::FIELD.into(), slot.into()),
        Ok(None) => None,
        Err(refusal) => return refuse(refusal),
    };
    Ok(())
}

/// The account of the broker. A UID outside the system's range matches no account.
pub fn broker_uid(args: &Matches) -> Option<u32> {
    args.int("broker_uid").map(|uid| uid.try_into().unwrap_or(u32::MAX))
}

/// The connection to Chrome that a pin passes to a broker in its own account.
pub fn connection(
    args: &Matches,
    broker: &Object,
    route: &str,
    payload: &mut Object,
) -> Step<Option<TcpStream>> {
    match devtools_handoff::client_handoff(broker_uid(args), broker, payload, route) {
        Ok(connection) => Ok(connection),
        Err(error) => refuse(error.to_string()),
    }
}

/// Send a pin on `route`.
pub fn send_pin(
    args: &Matches,
    broker: &dyn Requests,
    capabilities: &Object,
    route: &str,
    mut payload: Object,
) -> Result<Object, Failed> {
    let handoff = connection(args, capabilities, route, &mut payload)?;
    Ok(broker.call(payload, Call { handoff, ..Default::default() })?)
}

/// Send a fill.
pub fn send_fill(broker: &dyn Requests, capabilities: &Object, payload: Object) -> Result<Object, Failed> {
    Ok(broker.call(payload, Call { timeout: fill_timeout(capabilities), ..Default::default() })?)
}

/// The delivery that a pin on this route promises.
pub fn delivery<'a>(route: &str, browser: &'a str) -> &'a str {
    if route == "extension" { EXTENSION_DELIVERY } else { browser }
}

/// The token of a pin or an entry.
pub fn is_token(response: &Object, name: &str) -> bool {
    response.string(name).is_some_and(|token| is_hex(token, 64))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::scripted::{self, Sent};
    use super::super::{android, card, general, identity, sms};
    use super::*;
    use crate::browser_password::fake::{DevTools, PATH};
    use crate::json::json;
    use crate::testing::private_folder;

    type Run = fn(&Matches, &dyn Requests) -> Step<i32>;

    fn status() -> Value {
        json!({"ok": true, "locked": false, "default_fill_route": "cdp", "password_frame_protocol": 1,
               "password_frame_policy": crate::password_frames::POLICY,
               "password_fill_protocol": 1, "password_fill_delivery": crate::browser_password::DELIVERY,
               "password_browser_configured": true, "target_fill_protocol": 1, "target_fill_required": true, "totp_protocol": 1, "totp_supported": true,
               "target_fill_delivery": crate::target_error::DELIVERY,
               "cards_supported": true, "card_protocol": 1, "card_browser_configured": true,
               "card_delivery": crate::browser_card::DELIVERY,
               "identity_protocol": 1, "identity_browser_configured": true,
               "identity_delivery": "cdp-identity-element-v1",
               "sms_protocol": 1, "sms_fill_routes": ["cdp"], "code_browser_configured": true,
               "android_fill_protocol": 1, "android_fill_delivery": crate::android_route::DELIVERY})
    }

    fn sent(run: Run, uid: u32, extra: Value, words: &str) -> Vec<Sent> {
        let mut status = status();
        status.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        scripted::sent(run, uid, status, &words.split(' ').collect::<Vec<_>>())
    }

    #[test]
    fn the_pin_of_a_card_identity_or_code_passes_the_browser_connection() {
        let (_keep, profile) = private_folder();
        let chrome = DevTools::new(|mut connection| {
            let _ = std::io::copy(&mut connection, &mut std::io::sink());
        });
        chrome.publish(&profile);
        let page = "--page-id P --frame-id F --top-url https://site.test/a --frame-url https://site.test/a \
                    --selector #field";
        let cases: [(Run, &str, &str); 3] = [
            (card::run, "pin-card-target", " --field cc-number"),
            (identity::run, "pin-identity-target", " --field tel"),
            (sms::run, "pin-code-target", ""),
        ];
        let own = crate::runtime::own_uid();
        for (run, command, end) in cases {
            let extra = json!({"cdp_handoff_protocol": 1, "cdp_handoff_profiles": {command: profile}});
            let words = format!("{command} {page}{end}");
            let other = sent(run, own + 1000, extra.clone(), &words);
            let [request] = &other[..] else { panic!("{command}: {} requests", other.len()) };
            assert_eq!(request.port, Some(chrome.port), "{command}");
            assert!(
                request.payload["devtools_path"] == PATH && request.payload["route"] == "cdp",
                "{command}"
            );
            // A broker of this user connects to the browser itself.
            let same = sent(run, own, extra, &words);
            assert!(same.len() == 1 && same[0].port.is_none(), "{command}");
            assert!(same[0].payload.get("devtools_path").is_none(), "{command}");
        }
    }

    #[test]
    fn a_fill_waits_for_a_started_android_fill_when_a_device_is_configured() {
        let (entry, target, message) = ("a".repeat(64), "b".repeat(64), "d".repeat(32));
        let site = "--target-url https://site.test/";
        let cases: [(Run, String); 6] = [
            (general::run, format!("fill-generated {site} --target {target} -- {entry}")),
            (general::run, format!("fill {entry} --mode password --target {target}")),
            (general::run, format!("fill-totp {entry} --target {target} {site}")),
            (card::run, format!("fill-card {entry} --target {target} --field cc-name")),
            (identity::run, format!("fill-identity {entry} --target {target} --field email")),
            (sms::run, format!("fill-sms-code {message} --target {target} {site}")),
        ];
        let own = crate::runtime::own_uid();
        for (run, words) in cases {
            for (configured, timeout) in [(true, Some(60)), (false, None)] {
                let extra = json!({"android_devices_configured": configured,
                                   "android_fill_modes": ["login", "totp", "card", "identity", "sms"]});
                let sent = sent(run, own, extra, &words);
                let timeouts: Vec<_> = sent.iter().map(|request| request.timeout).collect();
                assert_eq!(timeouts, [timeout], "{words}");
            }
        }
    }

    #[test]
    fn an_android_fill_has_the_time_of_its_helper() {
        let (entry, target) = ("a".repeat(64), "b".repeat(64));
        for (words, timeout) in [
            (format!("android fill {entry} --target {target} --mode password"), 60),
            (format!("android fill-totp {entry} --target {target}"), 60),
            (format!("android google-sign-in {entry} --device phone"), 150),
            ("android devices".to_owned(), 180),
            ("android inspect --device phone".to_owned(), 60),
        ] {
            let sent = sent(android::run, crate::runtime::own_uid(), json!({}), &words);
            assert_eq!(
                sent.iter().map(|request| request.timeout).collect::<Vec<_>>(),
                [Some(timeout)],
                "{words}"
            );
        }
    }
}

//! Native controls: list and pin them. Only opaque identifiers and flags are printed.

use super::output::Stop;
use super::output::{Step, answer, answer_line, refuse};
use super::receipt::{Fields, has_at_most, is_hex};
use super::request::{Failed, Requests};
use crate::args::Matches;
use crate::devtools_handoff;
use crate::json::{Object, Value, has_only, json};
use crate::native_fields::{ACCESSIBILITY_ERROR, DELIVERY, PROTOCOL, TTL};
use crate::target_error;

const LIST: &str = "list-native-fields";
const OWN_ACCOUNT: &str =
    "autofill not started: native field pins are not available with a broker in its own account";

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    match exchange(args, broker) {
        Ok(response) => Ok(answer(&Value::Object(response))),
        Err(failed) => failed.end("native target operation unconfirmed; check the app and use fresh IDs"),
    }
}

fn exchange(args: &Matches, broker: &dyn Requests) -> Result<Object, Failed> {
    let command = args.word("command");
    let capabilities = broker.ping()?;
    if !capabilities.has_protocol("native_field_protocol", PROTOCOL)
        || !capabilities.is_true("native_field_supported")
        || capabilities.string("native_field_delivery") != Some(DELIVERY)
    {
        if devtools_handoff::own_account(&capabilities) {
            // Such a broker has no native route, and a newer release does not change that.
            let refusal = json!({"ok": false, "error": OWN_ACCOUNT, "delivery": "not-started"});
            return Err(Stop(answer_line(&refusal)).into());
        }
        refuse("broker lacks native field protocol 1; request not sent")?;
    }
    let mut payload = json!({"action": command, "native_protocol": PROTOCOL});
    if command == LIST {
        payload["pid"] = args.int("pid").into();
    } else {
        let mode = args.word("mode");
        if mode == "code" && !names_code(capabilities.get("native_field_modes"))? {
            refuse("broker lacks native SMS code mode; request not sent")?;
        }
        let (username, field) = (args.int("username_control"), args.text("field"));
        if username.is_some() != (mode == "login") || field.is_some() != ["card", "identity"].contains(&mode)
        {
            return Failed::unexpected();
        }
        payload["window"] = args.word("window").into();
        payload["control"] = args.int("control").into();
        payload["mode"] = mode.into();
        payload["service_url"] = args.word("service_url").into();
        if let Some(username) = username {
            payload["username_control"] = username.into();
        }
        if let Some(field) = field {
            payload["field"] = field.into();
        }
    }
    let response = broker.request(payload)?;
    let valid = if !response.succeeded() {
        is_refusal(&response)
    } else if command == LIST {
        is_list(&response, args.int("pid"))
    } else {
        is_pin(&response)
    };
    if valid { Ok(response) } else { Failed::unexpected() }
}

/// Whether the broker's modes, in any form that can hold a name, have the one for SMS codes.
fn names_code(modes: Option<&Value>) -> Result<bool, Failed> {
    match modes {
        None => Ok(false),
        Some(Value::Array(modes)) => Ok(modes.iter().any(|mode| mode == "code")),
        Some(Value::String(modes)) => Ok(modes.contains("code")),
        Some(Value::Object(modes)) => Ok(modes.contains_key("code")),
        Some(_) => Failed::unexpected(),
    }
}

fn is_refusal(response: &Object) -> bool {
    let error = response.get("error");
    let unavailable = target_error::failure(false);
    let known = [OWN_ACCOUNT, ACCESSIBILITY_ERROR, "vault locked"];
    response.is_false("ok")
        && error
            .is_some_and(|error| *error == unavailable["error"] || known.iter().any(|known| error == known))
        && has_at_most(response, &["ok", "error", "delivery", "unlock_url", "unlock_blocked"])
        && response.get("delivery").is_none_or(|delivery| delivery == "not-started")
}

fn has_lifetime(response: &Object) -> bool {
    response.number("expires_in") == Some(TTL as i64)
}

fn is_token(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|token| is_hex(token, 64))
}

fn is_pin(response: &Object) -> bool {
    has_only(response, &["ok", "target", "expires_in", "target_delivery"])
        && is_token(response.get("target"))
        && has_lifetime(response)
        && response.string("target_delivery") == Some(DELIVERY)
}

fn is_list(response: &Object, pid: Option<i64>) -> bool {
    has_only(response, &["ok", "pid", "windows", "expires_in"])
        && response.number("pid") == pid
        && has_lifetime(response)
        && response
            .items("windows")
            .is_some_and(|windows| (1..=8).contains(&windows.len()) && windows.iter().all(is_window))
}

/// A window with its controls in order, of which exactly one has the focus.
fn is_window(window: &Value) -> bool {
    let Some(window) = window.as_object().filter(|window| has_only(window, &["window", "controls"])) else {
        return false;
    };
    let is_control = |(index, control): (usize, &Value)| {
        control.as_object().is_some_and(|control| {
            has_only(control, &["control", "password", "readonly", "focused"])
                && control.number("control") == i64::try_from(index).ok()
                && ["password", "readonly", "focused"].iter().all(|flag| control[*flag].is_boolean())
        })
    };
    is_token(window.get("window"))
        && window.items("controls").is_some_and(|controls| {
            (1..=128).contains(&controls.len())
                && controls.iter().enumerate().all(is_control)
                && controls.iter().filter(|control| control["focused"] == true).count() == 1
        })
}

//! `android`: pair a phone, set up a device, and fill a verified field on it.
//!
//! No command takes a secret as an argument, and the fills print only a receipt.

pub mod remote;

use super::android_setup;
use super::lifetime;
use super::output::{Step, answer, answer_line, refuse, stop};
use super::pins::{is_token, start_deadline};
use super::receipt::{Fields, has_at_most, is_hex, is_metadata};
use super::request::{Call, Requests};
use crate::android_lifecycle::{Lease, hold, unit_name};
use crate::android_route::{
    Adb, AndroidError, CHROME_DELIVERY, DELIVERY, Device, FILL_REPLY_TIMEOUT, Mode, PROTOCOL, PeerCheck,
    WEBVIEW_DELIVERY, WEBVIEW_PAGES_PROTOCOL, load_devices,
};
use crate::args::Matches;
use crate::cdp_peer::is_own_adb;
use crate::identities::{BDAY_FIELDS, supports_tel_national};
use crate::json::{Object, Value, has_only, json};
use crate::mobile::code as device_code;
use crate::notifications::pairing::is_device;
use crate::relay::equals;
use crate::site_url::UrlParts;
use crate::text::truncate;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

const APP_APPROVAL_PROTOCOL: i64 = 1;
const DELIVERIES: [&str; 3] = [DELIVERY, CHROME_DELIVERY, WEBVIEW_DELIVERY];
const FILLS: [&str; 3] = ["fill", "fill-totp", "google-sign-in"];
/// The longest error text that is shown, in characters.
const MAX_ERROR: usize = 300;
/// How a refusal of a fill starts. Another text could hold a part of the value.
const FILL_ERRORS: [&str; 15] = [
    "autofill not started",
    "autofill outcome uncertain",
    "autofill failed",
    "vault locked",
    "identity record",
    "card record",
    "passwordless record",
    "captured secret record",
    "save outcome uncertain",
    "request failed",
    "mode must",
    "unknown or expired handle",
    "invalid handle",
    "fill budget reached",
    "the fill budget state cannot be read",
];

type Outcome<T> = Result<T, AndroidError>;

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let result = match args.word("android_command") {
        "pair" | "unpair" | "pairing-status" => pairing(args, broker).map(|reply| Ok(answer_line(&reply))),
        "remote" => remote::run(args, broker).map(|reply| Ok(answer_line(&reply))),
        "remote-pair" => remote::pair(args, broker).map(|reply| Ok(answer_line(&reply))),
        "setup" => android_setup::setup(args).map(|reply| Ok(answer_line(&reply))),
        "wake" | "run" => keep_awake(args).map(Ok),
        _ => return on_device(args, broker),
    };
    result.unwrap_or_else(refused)
}

fn refused<T>(error: AndroidError) -> Step<T> {
    refuse(error.message().unwrap_or("local Android setup or lifecycle command failed"))
}

/// The owner check of an adb server's port.
pub fn peer_check() -> PeerCheck {
    Arc::new(is_own_adb)
}

// ----- pairing -----

fn pairing(args: &Matches, broker: &dyn Requests) -> Outcome<Value> {
    let code = device_code::parse(args.word("code"))
        .ok_or("use the device code shown by AKDBX, such as ABCD-EFGH")?;
    let command = args.word("android_command");
    // Any failure of the request has the same generic text.
    let request = |payload: Value| broker.request(payload).map_err(|_| AndroidError::Failed);
    if command == "pairing-status" {
        let status = request(json!({"action": "android-pairing-status", "device": code}))?;
        return check_status(status, &code);
    }
    let (sites, groups) = (args.texts("site"), args.texts("group"));
    let (hosts, paths) = device_code::limits(&sites, &groups)?;
    let mut payload = json!({"action": format!("android-{command}"), "device": code,
                             "register": args.flag("register"), "passwords": args.flag("passwords")});
    let mut limits = Vec::new();
    for (name, given, expected) in [("sites", sites, hosts), ("groups", groups, paths)] {
        if !given.is_empty() {
            payload[name] = json!(given);
            limits.push((name, json!(expected)));
        }
    }
    let result = request(payload)?;
    let short = !is_device(&code);
    if let Some(error) = result.string("error").filter(|_| result.is_false("ok")) {
        if short && error.contains("32 hexadecimal") {
            return Err("this broker takes only the 32-digit device code; update akdbx on the broker".into());
        }
        return Err(truncate(error, MAX_ERROR).to_owned().into());
    }
    if result.succeeded() && limits.iter().any(|(name, expected)| result.field(name) != Some(expected)) {
        // A broker before 0.90.0 ignores the limits: the phone would get every site and group.
        return Err("this broker cannot limit a phone to sites or groups; update akdbx on the broker".into());
    }
    let failed = "Android pairing request failed. Check the broker HTTPS listener and unlock block.";
    let device = result.string("device").filter(|device| is_device(device) && result.succeeded());
    // A short code comes back with the device hash that the broker found for it.
    let device = device.filter(|device| match short {
        true => {
            result.string("code") == Some(&code) && device_code::short_code(device).as_ref() == Some(&code)
        }
        false => *device == code,
    });
    let mut reply = json!({"ok": true, "device": device.ok_or(failed)?});
    if short {
        reply["code"] = code.into();
    }
    if command == "pair" {
        let url = result.string("pairing_url").filter(|url| is_pairing_url(url)).ok_or(failed)?;
        reply["pairing_url"] = url.into();
        for (name, value) in limits {
            reply[name] = value;
        }
    }
    Ok(reply)
}

fn is_pairing_url(url: &str) -> bool {
    let parts = url.strip_prefix("https://").and_then(|rest| rest.split_once("/android/pair?token="));
    parts.is_some_and(|(host, token)| {
        let host_byte = |byte: u8| byte.is_ascii_alphanumeric() || b".[]:-".contains(&byte);
        !host.is_empty() && host.bytes().all(host_byte) && is_page_token(token)
    })
}

fn is_page_token(token: &str) -> bool {
    token.len() == 43 && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn check_status(status: Object, code: &str) -> Outcome<Value> {
    if !is_device(code) && status.is_false("ok") {
        let error = "could not resolve the short code. Use Show full code on the phone or update the broker.";
        return Err(error.into());
    }
    const FLAGS: [&str; 4] = ["paired", "pending", "register", "passwords"];
    let device = status.string("device").filter(|device| is_device(device));
    let same = device
        .is_some_and(|device| device == code || device_code::short_code(device).as_deref() == Some(code));
    if !same
        || !status.succeeded()
        || !has_only(&status, &["paired", "pending", "register", "passwords", "ok", "device"])
        || !FLAGS.iter().all(|name| status[*name].is_boolean())
    {
        return Err("broker did not confirm Android pairing status; update the broker and CLI".into());
    }
    Ok(status.into())
}

// ----- the power of a managed device -----

/// The device of this name in the local configuration.
fn local_device(args: &Matches) -> Outcome<Option<Device>> {
    Ok(load_devices(Some(&android_setup::config_path()))?.shift_remove(args.word("device")))
}

/// `wake`, and `run` for as long as its program runs.
fn keep_awake(args: &Matches) -> Outcome<i32> {
    let device = local_device(args)?.ok_or("device is not registered in the local Android configuration")?;
    let wake = args.word("android_command") == "wake";
    if wake && device.managed.is_none() {
        return Err("attached devices remain under operator control".into());
    }
    let words = args.texts("argv");
    let words = words.strip_prefix(&["--"]).unwrap_or(&words);
    let adb = Adb::new(device.clone(), peer_check());
    if wake {
        let _lease = hold(&device)?;
        return Ok(answer_line(&json!({"ok": true, "device": device.name, "power_state": "awake"})));
    }
    let [program, arguments @ ..] = words else {
        return Err("android run requires a program after --".into());
    };
    if device.managed.is_none() && !adb.server_running()? {
        return Err("adb server not running on the configured port".into());
    }
    let _lease = hold(&device)?;
    let environment = adb.environment();
    let mut folders = Path::new(&device.adb).parent().unwrap_or(Path::new("")).as_os_str().to_owned();
    folders.push(if cfg!(windows) { ";" } else { ":" });
    if let Some((_, path)) = environment.iter().find(|(name, _)| name == "PATH") {
        folders.push(path);
    }
    let status = Command::new(program)
        .args(arguments)
        .env_clear()
        .envs(environment)
        .env("ANDROID_SERIAL", &device.serial)
        .env("PATH", folders)
        .status()?;
    Ok(super::external::status(status))
}

// ----- requests to the broker about a device -----

/// Why no request was made or no answer is shown.
enum Failure {
    /// The text says why nothing was sent.
    Refused(AndroidError),
    /// The broker or this computer failed.
    Broken,
}

impl From<&'static str> for Failure {
    fn from(error: &'static str) -> Self {
        Failure::Refused(error.into())
    }
}

impl From<AndroidError> for Failure {
    fn from(error: AndroidError) -> Self {
        match error {
            AndroidError::Failed => Failure::Broken,
            refused => Failure::Refused(refused),
        }
    }
}

fn on_device(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let command = args.word("android_command");
    let (payload, _lease) = match prepare(args, broker) {
        Ok(ready) => ready,
        Err(Failure::Refused(error)) => return refused(error),
        Err(Failure::Broken) => return refuse("Android preparation failed; request not sent"),
    };
    // A fill that has started can take the whole time of the helper on the device.
    let timeout = match command {
        "devices" => 180,
        "google-sign-in" => 150,
        "fill" | "fill-totp" => FILL_REPLY_TIMEOUT.as_secs(),
        _ => 60,
    };
    let mut response = broker.call(payload, Call { timeout: Some(timeout), ..Default::default() }).ok();
    if let Some(response) = response.as_mut().filter(|response| command == "inspect" && response.succeeded())
    {
        // Older brokers put the whole address of the page in.
        response.shift_remove("page_url");
    }
    match response.filter(|response| is_valid(command, response)) {
        Some(response) => Ok(answer(&response.into())),
        None if FILLS.contains(&command) => {
            stop("autofill outcome unconfirmed: broker response rejected; do not retry automatically")
        }
        None => stop("Android request failed; response withheld"),
    }
}

/// The request, and the lease that keeps a managed device awake until its answer.
fn prepare(args: &Matches, broker: &dyn Requests) -> Result<(Object, Option<Lease>), Failure> {
    let command = args.word("android_command");
    let capabilities = broker.ping().map_err(|_| Failure::Broken)?;
    if !capabilities.has_protocol("android_fill_protocol", PROTOCOL as i64)
        || capabilities.string("android_fill_delivery") != Some(DELIVERY)
    {
        return Err("broker lacks Android fill protocol 1; update akdbx; request not sent".into());
    }
    let purpose = args.text("purpose").filter(|_| command == "pin");
    if purpose == Some("tel-national") && !supports_tel_national(&capabilities) {
        return Err("broker lacks tel-national identity protocol 1; request not sent".into());
    }
    if purpose.is_some_and(|purpose| BDAY_FIELDS.contains(&purpose)) {
        return Err("birth date fields require a desktop browser; request not sent".into());
    }
    let lease = wake_managed(args, &capabilities)?;
    if args.flag("pending") && !capabilities.is_true("android_pending_totp") {
        return Err("broker lacks pending Android authenticator delivery; request not sent".into());
    }
    if command == "approve-app" {
        if capabilities.number("android_app_approval_protocol") != Some(APP_APPROVAL_PROTOCOL) {
            let error = "broker lacks Android app approval protocol 1; require broker 0.64.0 or newer; \
                         request not sent";
            return Err(error.into());
        }
        if let Some(refusal) = lifetime::refusal(args, &capabilities) {
            return Err(Failure::Refused(refusal.into()));
        }
    }
    let Value::Object(mut payload) = request(args, &capabilities)? else { return Err(Failure::Broken) };
    if command == "approve-app" {
        lifetime::add(args, &mut payload);
    }
    Ok((payload, lease))
}

/// Boot a managed device before the short time in which a fill must start. The pin and its fill fit in the
/// shortest idle period.
fn wake_managed(args: &Matches, capabilities: &Object) -> Result<Option<Lease>, Failure> {
    let managed = match capabilities.field("android_managed_devices") {
        None => return Ok(None),
        Some(Value::Object(devices)) => args.text("device").and_then(|name| devices.get(name)),
        Some(_) => return Err(Failure::Broken),
    };
    let Some(managed) = managed.filter(|managed| is_filled(managed)) else { return Ok(None) };
    if args.word("android_command") != "inspect" && capabilities.field("locked").is_some_and(is_filled) {
        return Ok(None);
    }
    let unit = managed.as_object().ok_or(Failure::Broken)?.string("unit");
    let device = local_device(args)?;
    let device = device.filter(|device| device.managed.is_some() && Some(unit_name(device).as_str()) == unit);
    let device =
        device.ok_or("use the broker host and its AKDBX_ANDROID_DEVICES file for managed Android")?;
    Ok(Some(hold(&device)?))
}

/// A value that says something.
fn is_filled(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::Object(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::String(value) => !value.is_empty(),
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::Bool(true) => true,
    }
}

/// The web page of a view with several, when the broker can choose one.
fn page<'a>(args: &'a Matches, capabilities: &Object) -> Result<Option<&'a str>, Failure> {
    let Some(page) = args.text("page") else { return Ok(None) };
    if capabilities.number("android_webview_pages") != Some(WEBVIEW_PAGES_PROTOCOL as i64) {
        let error = "broker lacks Android web-view page selection (--page); require broker 0.86.2 or newer; \
                     request not sent";
        return Err(error.into());
    }
    if !is_hex(page, 16) {
        return Err("--page is a page value from android inspect".into());
    }
    Ok(Some(page))
}

fn request(args: &Matches, capabilities: &Object) -> Result<Value, Failure> {
    let (device, handle) = (args.text("device"), args.text("handle"));
    let command = args.word("android_command");
    Ok(match command {
        "devices" => json!({"action": "android-devices"}),
        "inspect" => {
            let mut payload = json!({"action": "android-inspect", "device": device});
            if let Some(page) = page(args, capabilities)? {
                payload["page"] = page.into();
            }
            payload
        }
        "pin" => {
            let mode = args.word("mode");
            if args.is_set("username_field") != (mode == "login") {
                return Err(
                    "--username-field is required in login mode and only there; request not sent".into()
                );
            }
            let mut payload = json!({"action": "android-pin", "android_protocol": PROTOCOL, "device": device,
                                     "mode": mode, "field": args.word("field")});
            for name in ["username_field", "purpose", "app_site"] {
                if let Some(value) = args.text(name) {
                    payload[name] = value.into();
                }
            }
            if let Some(page) = page(args, capabilities)? {
                payload["page"] = page.into();
            }
            payload
        }
        "approve-app" => json!({"action": "android-request-app-approval", "android_protocol": PROTOCOL,
                                "device": device, "handle": handle,
                                "android_app_approval_protocol": APP_APPROVAL_PROTOCOL}),
        "google-sign-in" => json!({"action": "android-google-sign-in", "android_protocol": PROTOCOL,
                                   "device": device, "handle": handle, "code": args.flag("code"),
                                   "start_deadline": start_deadline()}),
        _ => {
            let mut payload = json!({"action": command, "handle": handle, "target": args.word("target"),
                                     "target_protocol": 1, "start_deadline": start_deadline()});
            if args.flag("pending") {
                payload["pending"] = true.into();
            }
            if command == "fill" {
                payload["mode"] = args.word("mode").into();
            }
            payload
        }
    })
}

// ----- the checks of an answer -----

/// One line of 1 to 300 characters.
fn is_short(value: Option<&Value>) -> bool {
    let text = value.and_then(Value::as_str);
    text.is_some_and(|text| !text.is_empty() && text.chars().count() <= MAX_ERROR && !text.contains('\n'))
}

fn is_fill_error(error: &str) -> bool {
    FILL_ERRORS.iter().any(|start| error.starts_with(start))
}

fn is_valid(command: &str, response: &Object) -> bool {
    if response.is_false("ok") {
        const FIELDS: [&str; 6] = ["ok", "error", "delivery", "retry_after", "unlock_url", "unlock_blocked"];
        if !has_at_most(response, &FIELDS) || !is_short(response.field("error")) {
            return false;
        }
        let delivery = response.field("delivery");
        if !FILLS.contains(&command) {
            return delivery.is_none();
        }
        return response.string("error").is_some_and(is_fill_error)
            && delivery.is_none_or(|delivery| delivery == "not-started" || delivery == "uncertain");
    }
    if !response.succeeded() {
        return false;
    }
    let delivered = |name: &str| response.string(name).is_some_and(|name| DELIVERIES.contains(&name));
    let mode = |name: &str| response.string(name).and_then(Mode::parse).is_some();
    match command {
        "devices" => has_only(response, &["ok", "devices"]) && response.items("devices").is_some(),
        "inspect" => is_inspection(response),
        "pin" => {
            // The pin of a page in a web view also says how the app is trusted.
            let proof: &[&str] = match response.string("app_proof") {
                Some("asset-links") => &["app_proof"],
                Some("approval") => &["app_proof", "site_note"],
                _ => &[],
            };
            const FIELDS: [&str; 8] = [
                "ok",
                "target",
                "expires_in",
                "android_delivery",
                "mode",
                "origin",
                "site_source",
                "package",
            ];
            has_only(response, &[&FIELDS, proof].concat())
                && (proof.is_empty() || response["site_source"] == "webview")
                && (proof.len() < 2 || is_short(response.field("site_note")))
                && is_token(response, "target")
                && delivered("android_delivery")
                && equals(response.field("expires_in"), super::pins::LIFETIME as u64)
                && mode("mode")
                && is_short(response.field("origin"))
                && is_short(response.field("package"))
        }
        "approve-app" => is_approval(response),
        "google-sign-in" => {
            const STEPS: [&str; 4] = ["email", "password", "code", "submit"];
            let step =
                |value: &Value, steps: &[&str]| value.as_str().is_some_and(|step| steps.contains(&step));
            let filled = response.items("filled");
            let stopped = response.field("stopped_at");
            has_at_most(response, &["ok", "filled", "target_delivery", "stopped_at"])
                && response.string("target_delivery") == Some(DELIVERY)
                && filled.is_some_and(|filled| filled.iter().all(|value| step(value, &STEPS[..3])))
                && stopped.is_none_or(|value| step(value, &STEPS))
        }
        _ => {
            has_only(response, &["ok", "filled", "target_delivery"])
                && delivered("target_delivery")
                && mode("filled")
        }
    }
}

fn is_inspection(response: &Object) -> bool {
    const FIELDS: [&str; 8] =
        ["ok", "device", "app", "speak_password", "site", "site_note", "fields", "pages"];
    // Several focused web pages: the fields of one are read with `inspect --page`, so the list stays small.
    let is_page = |page: &Value| {
        page.as_object().is_some_and(|page| {
            has_only(page, &["page", "origin"])
                && page.string("page").is_some_and(|key| is_hex(key, 16))
                && is_short(page.field("origin"))
        })
    };
    has_at_most(response, &FIELDS)
        && match response.field("pages") {
            None | Some(Value::Null) => true,
            Some(Value::Array(pages)) => pages.iter().all(is_page),
            Some(_) => false,
        }
}

/// The answer for a new private page that names one app and one login.
fn is_approval(response: &Object) -> bool {
    const FIELDS: [&str; 8] =
        ["ok", "state", "write_handle", "private_url", "expires_in", "expires_at", "metadata", "app"];
    let page = response.string("private_url").and_then(|url| UrlParts::parse(url).ok());
    let app = response.field("app").and_then(Value::as_object);
    has_only(response, &FIELDS)
        && response.string("state") == Some("pending")
        && is_token(response, "write_handle")
        && page.is_some_and(|page| {
            page.scheme == "https"
                && page.path == "/app"
                && page.query.strip_prefix("token=").is_some_and(is_page_token)
        })
        && response["expires_in"].as_number().is_some_and(|seconds| !seconds.is_f64())
        && response.string("expires_at").is_some()
        && is_metadata(response.field("metadata"))
        && app.is_some_and(|app| {
            let signer = |byte: u8| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte);
            has_only(app, &["package", "signer"])
                && is_short(app.field("package"))
                && app.string("signer").is_some_and(|key| key.len() == 64 && key.bytes().all(signer))
        })
}

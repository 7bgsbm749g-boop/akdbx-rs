//! The commands that send one request about the vault, a pin or a fill.

use super::files::read_webhook_url;
use super::lifetime;
use super::output::{Step, answer, refuse, stop, warn};
use super::receipt::{Fields, has_at_most, is_hex, is_metadata, link_path};
use super::request::{Call, RequestError, Requests};
use crate::args::Matches;
use crate::browser_password::DELIVERY as PASSWORD_DELIVERY;
use crate::json::{Object, Value, has_only, json};
use crate::native_fields::DELIVERY as NATIVE_DELIVERY;
use crate::target_error::DELIVERY as WINDOW_DELIVERY;
use crate::writes::{BLANK_ENTRY_MINUTES, BLANK_ENTRY_PROTOCOL};
use crate::{browser_slots, clock, devtools_handoff, page_shape, password_frames, paths, reasons};
use std::cell::{Cell, OnceCell};
use std::net::TcpStream;
use uuid::Uuid;

pub const METADATA: [&str; 4] = ["title", "username", "url", "group"];
const EXTENSION_DELIVERY: &str = "extension-dom-v1";
const ANDROID_DELIVERIES: [&str; 3] = [
    "android-accessibility-set-text-v1",
    "android-chrome-verified-dom-v1",
    "android-webview-verified-dom-v1",
];
const CROSS_SITE_ACTION: &str = "request-cross-site-url";
const CROSS_SITE_APPROVAL: &str = "private-page-master-password-v1";
/// The time in which the broker must start a fill, in seconds.
const FILL_START: f64 = 4.0;
/// The time for the answer of a fill that can go to an Android device, in seconds.
const ANDROID_REPLY: u64 = 60;
const GROUP_TAGS: &str = "keepassium-2.5.171-sequence-v1";
const GROUP_SELECTION: &str = "keepassxc-2.7.10-selection-v1";

struct Command<'a> {
    name: &'a str,
    args: &'a Matches,
    broker: &'a dyn Requests,
    /// The broker's status, asked for once.
    capabilities: OnceCell<Object>,
    sent: Cell<bool>,
}

/// Why a command did not get an answer.
enum Failed {
    /// The message is printed.
    Stop(super::output::Stop),
    Request(RequestError),
}

impl From<super::output::Stop> for Failed {
    fn from(stop: super::output::Stop) -> Self {
        Failed::Stop(stop)
    }
}

impl From<RequestError> for Failed {
    fn from(error: RequestError) -> Self {
        Failed::Request(error)
    }
}

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let name = args.word("command");
    let command = Command { name, args, broker, capabilities: OnceCell::new(), sent: Cell::new(false) };
    let mut payload = command.payload()?;
    let mut response = match command.exchange(&mut payload) {
        Ok(response) => response,
        Err(Failed::Stop(stop)) => return Err(stop),
        Err(Failed::Request(error)) => return stop(&command.failure(&error, &payload)),
    };
    if let Some(message) = command.unusable(&payload, &mut response) {
        return stop(&message);
    }
    command.complete(&payload, &mut response);
    Ok(answer(&Value::Object(response)))
}

fn text(value: Option<&str>) -> Value {
    value.map_or(Value::Null, Value::from)
}

fn object(value: Value) -> Object {
    match value {
        Value::Object(object) => object,
        _ => unreachable!("built as an object"),
    }
}

impl Command<'_> {
    fn is(&self, names: &[&str]) -> bool {
        names.contains(&self.name)
    }

    /// A new site address of another site needs the user's approval on a private page.
    fn cross_site(&self) -> bool {
        self.name == "add-url" && self.args.flag("cross_site")
    }

    fn changes_url(&self) -> bool {
        self.is(&["add-url", "remove-url"]) && !self.cross_site()
    }

    fn moves_entry(&self) -> bool {
        self.is(&["move-entry", "delete-entry"])
    }

    fn edits_entry(&self) -> bool {
        self.is(&["edit-entry", "create-group"])
    }

    /// `SSO` or `passwordless`, for a command that saves an entry without a password.
    fn identity(&self) -> Option<&'static str> {
        match self.name {
            "create-sso-entry" => Some("SSO"),
            "create-passwordless-entry" => Some("passwordless"),
            _ => None,
        }
    }

    fn fills(&self) -> bool {
        self.is(&["fill", "fill-generated", "fill-totp"])
    }

    fn merges(&self) -> bool {
        self.is(&["merge", "admit"])
    }

    /// The user types the title, name and address on the private page.
    fn blank_entry(&self) -> bool {
        self.name == "create-entry" && !self.args.is_set("title")
    }

    fn capabilities(&self) -> Result<&Object, RequestError> {
        if let Some(capabilities) = self.capabilities.get() {
            return Ok(capabilities);
        }
        let capabilities = self.broker.ping()?;
        Ok(self.capabilities.get_or_init(|| capabilities))
    }

    // ----- the request -----

    fn payload(&self) -> Step<Object> {
        let args = self.args;
        let action = if self.name == "status" { "ping" } else { self.name };
        let mut payload = object(json!({"action": action}));
        let mut add = |fields: Value| payload.extend(object(fields));
        match self.name {
            "unlock-subscription-status" | "unsubscribe-unlock" => {
                add(json!({"subscription_id": args.word("subscription_id")}));
            }
            "new-unlock-link" => add(json!({"user_confirmed": args.flag("user_confirmed")})),
            "pin-password-target" => add(self.password_pin()?),
            "capture-page-shape" => add(self.page_shape()?),
            "list-password-frames" => {
                add(json!({"password_protocol": 1, "frame_protocol": 1, "top_url": args.word("top_url")}));
                for name in ["page_id", "route"] {
                    if let Some(value) = args.text(name) {
                        add(json!({name: value}));
                    }
                }
            }
            "pin-target" => {
                add(json!({"pid": args.int("pid"), "window": args.int("window"), "target_protocol": 1}))
            }
            "search" => add(json!({"query": args.word("query")})),
            "merge" | "admit" => {
                let merge = self.merge()?;
                // Known before the request goes out, so that a lost answer needs no new merge.
                warn(&format!("Merge operation: {}", merge["operation_id"].as_str().unwrap_or_default()));
                add(merge);
            }
            "merge-status" => add(json!({"operation_id": args.word("operation_id")})),
            "create-entry"
            | "generate-entry"
            | "create-sso-entry"
            | "create-passwordless-entry"
            | "update-password"
            | "generate-password"
            | "setup-totp" => add(self.save()),
            "add-url" if self.cross_site() => {
                add(
                    json!({"action": CROSS_SITE_ACTION, "handle": args.word("handle"), "url": args.word("url"),
                    "cross_site_url_protocol": 1}),
                );
                lifetime::add(args, &mut payload);
            }
            "add-url" | "remove-url" => {
                if args.is_set("valid_minutes") {
                    return refuse("--valid-minutes needs --cross-site; change not sent");
                }
                add(json!({"handle": args.word("handle"), "url": args.word("url"),
                    "additional_urls_protocol": 1}));
            }
            "move-entry" | "delete-entry" => {
                add(json!({"handle": args.word("handle"), "entry_organize_protocol": 1}));
                if self.name == "move-entry" {
                    add(json!({"to_group": args.word("to_group")}));
                }
            }
            "edit-entry" => {
                let given = |name: &&str| args.text(name).map(|value| ((*name).to_owned(), value.into()));
                let changes: Object = ["title", "username", "url"].iter().filter_map(given).collect();
                let method = args.text("auth_method");
                if changes.is_empty() && method.is_none() {
                    return refuse("give --title, --username, --url or --auth-method; change not sent");
                }
                add(json!({"handle": args.word("handle"), "changes": changes, "entry_edit_protocol": 1}));
                if let Some(method) = method {
                    add(json!({"auth_method": method}));
                }
            }
            "create-group" => add(json!({"parent": args.word("parent"), "name": args.word("name"),
                "group_create_protocol": 1})),
            "write-status" | "cancel-write" | "commit-password" => {
                add(json!({"write_handle": args.word("write_handle")}));
                if self.name == "commit-password" {
                    add(json!({"site_accepted": args.flag("site_accepted")}));
                }
            }
            "fill-generated" | "fill-totp" => {
                add(json!({"handle": args.word("handle"), "target_url": args.word("target_url")}));
                if args.flag("pending") {
                    add(json!({"pending": true}));
                }
            }
            "fill" => add(json!({"handle": args.word("handle"), "mode": args.word("mode")})),
            _ => {}
        }
        if self.fills() {
            add_all(&mut payload, json!({"target": args.word("target"), "target_protocol": 1}));
        }
        Ok(payload)
    }

    fn password_pin(&self) -> Step<Value> {
        let args = self.args;
        let mode = args.word("mode");
        let username = args.text("username_selector");
        let purpose = args.text("password_purpose");
        if mode == "login" && username.is_none_or(str::is_empty) {
            return stop("--mode login requires --username-selector");
        }
        if mode != "login" && username.is_some() {
            return stop("--username-selector is only valid with --mode login");
        }
        if purpose.is_some() && mode != "password" {
            return stop("--password-purpose requires --mode password");
        }
        if args.flag("allow_autocomplete_off") && (mode != "password" || purpose.is_none()) {
            return stop("--allow-autocomplete-off requires --mode password and --password-purpose");
        }
        if args.flag("qr") && mode != "read" {
            return stop("--qr requires --mode read");
        }
        if args.flag("explain") && mode == "read" {
            return stop("--explain checks a fill pin; a read pin's own checks read the value it shows");
        }
        let mut pin = json!({"password_protocol": 1, "page_id": args.word("page_id"),
            "frame_id": args.word("frame_id"), "top_url": args.word("top_url"),
            "selector": args.word("selector"), "mode": mode});
        if args.flag("explain") {
            pin["explain"] = json!(true);
        }
        if mode == "read" {
            pin["capture_protocol"] = json!(1);
        }
        if args.flag("qr") {
            pin["read_kind"] = json!("qr");
        }
        if let Some(username) = username {
            pin["username_selector"] = json!(username);
        }
        if let Some(purpose) = purpose {
            pin["password_purpose"] = json!(purpose);
        }
        if args.flag("allow_autocomplete_off") {
            pin["allow_autocomplete_off"] = json!(true);
        }
        if let Some(origin) = args.text("frame_origin") {
            pin["frame_protocol"] = json!(1);
            pin["frame_origin"] = json!(origin);
        }
        if let Some(route) = args.text("route") {
            pin["route"] = json!(route);
        }
        Ok(pin)
    }

    fn page_shape(&self) -> Step<Value> {
        let args = self.args;
        let mut shape = json!({"shape_protocol": 1, "page_id": args.word("page_id"),
            "frame_id": args.word("frame_id"), "top_url": args.word("top_url"),
            "frame_url": text(args.text("frame_url")), "selector": args.word("selector"),
            "kind": args.word("kind"), "field": text(args.text("field"))});
        if args.flag("address_processor") {
            shape["address_processor"] = json!(true);
        }
        if let Some(digest) = args.text("frame_url_sha256") {
            shape["frame_url_sha256"] = json!(digest);
        }
        let purpose = args.text("field_purpose");
        if let Some(purpose) = purpose {
            shape["field_purpose"] = json!(purpose);
        }
        if args.flag("allow_autocomplete_off") {
            if purpose.is_none() {
                return stop("--allow-autocomplete-off needs --field-purpose");
            }
            shape["allow_autocomplete_off"] = json!(true);
        }
        match (args.int("phone_digit"), args.int("of_last")) {
            (None, None) => {}
            (Some(digit), Some(of_last))
                if args.word("kind") == "identity" && args.word("field") == "tel" && purpose.is_none() =>
            {
                shape["phone_digit"] = json!(digit);
                shape["of_last"] = json!(of_last);
            }
            _ => {
                return stop(
                    "--phone-digit and --of-last go together, with --kind identity --field tel and no \
                     --field-purpose",
                );
            }
        }
        Ok(shape)
    }

    fn merge(&self) -> Step<Value> {
        let args = self.args;
        let path = |name| {
            let path = args.path(name).unwrap_or(std::path::Path::new(""));
            paths::absolute(&paths::expand_user(path)).to_string_lossy().into_owned()
        };
        let operation = args.text("operation_id").filter(|id| !id.is_empty()).map(str::to_owned);
        let operation = operation.unwrap_or_else(|| Uuid::new_v4().simple().to_string());
        let mut merge =
            json!({"source": path("source"), "check": args.flag("check"), "operation_id": operation});
        if self.name == "admit" {
            merge["policy"] = json!(args.word("policy"));
            merge["verification"] = json!("native-containment-v1");
            merge["group_protocol"] = json!(2);
            merge["group_verification"] = json!(args.word("group_verification"));
            merge["snapshot_directory"] = json!(path("snapshot_dir"));
            if let Some(digest) = args.text("if_match") {
                merge["if_match"] = json!(digest);
            }
        }
        if args.flag("refresh_target") {
            merge["refresh_target"] = json!(true);
        }
        if args.flag("preserve_conflicts") {
            merge["preserve_conflicts"] = json!(true);
            merge["active_verification"] = json!("semantic-v1");
        }
        if !is_hex(&operation, 32) {
            return stop("operation ID must be 32 lowercase hexadecimal characters");
        }
        Ok(merge)
    }

    /// The fields of a new or changed entry. No secret is among them.
    fn save(&self) -> Value {
        let args = self.args;
        let mut save = Object::new();
        if !self.blank_entry() {
            let metadata: Object =
                METADATA.iter().map(|name| ((*name).to_owned(), text(args.text(name)))).collect();
            save.insert("metadata".into(), metadata.into());
        }
        if self.is(&["update-password", "generate-password", "setup-totp"]) {
            save.insert("handle".into(), args.word("handle").into());
        }
        if self.is(&["generate-password", "generate-entry"]) {
            save.insert("length".into(), args.int("length").into());
            save.insert("symbols".into(), text(args.text("symbols")));
            if args.flag("single_field") {
                // An older broker never gets the option, because it does not report it.
                save.insert("single_field".into(), true.into());
            }
        }
        if self.identity().is_some() {
            save.insert("auth_method".into(), args.word("auth_method").into());
        }
        if self.name == "setup-totp" {
            save.insert("replace".into(), args.flag("replace").into());
        }
        if self.is(&["create-entry", "update-password"]) {
            lifetime::add(args, &mut save);
        }
        save.into()
    }

    // ----- the capabilities that a request needs -----

    fn exchange(&self, payload: &mut Object) -> Result<Object, Failed> {
        self.check_broker(payload)?;
        #[cfg(target_os = "linux")]
        if self.name == "lock" && devtools_handoff::other_account(self.broker_uid()) {
            return Ok(super::restart::lock(self.broker, payload)?);
        }
        let handoff = self.browser_connection(payload)?;
        let mut mark_sent = || self.sent.set(true);
        let mut call = Call { before_send: Some(&mut mark_sent), handoff, ..Default::default() };
        if self.fills() {
            // The checks before do not use up the short time to start.
            payload.insert("start_deadline".into(), (clock::monotonic() + FILL_START).into());
            // A pin does not tell its route, and a fill on an Android device takes longer than another.
            call.timeout =
                self.capabilities()?.is_true("android_devices_configured").then_some(ANDROID_REPLY);
        }
        Ok(self.broker.call(payload.clone(), call)?)
    }

    fn broker_uid(&self) -> Option<u32> {
        // A UID outside the system's range matches no account.
        self.args.int("broker_uid").map(|uid| uid.try_into().unwrap_or(u32::MAX))
    }

    /// The connection to Chrome that a browser pin passes to a broker in its own account.
    fn browser_connection(&self, payload: &mut Object) -> Result<Option<TcpStream>, Failed> {
        let uid = self.broker_uid();
        if !devtools_handoff::ACTIONS.contains(&self.name) || !devtools_handoff::other_account(uid) {
            return Ok(None);
        }
        let broker = self.capabilities()?;
        let route = match self.name {
            "capture-page-shape" => "cdp",
            "pin-password-target" if self.args.word("mode") == "read" => self.read_route(broker),
            _ => self.pin_route(broker),
        };
        match devtools_handoff::client_handoff(uid, broker, payload, route) {
            Ok(connection) => Ok(connection),
            Err(error) => Ok(refuse(error.to_string())?),
        }
    }

    fn check_broker(&self, payload: &mut Object) -> Result<(), Failed> {
        let args = self.args;
        match self.name {
            "subscribe-unlock" => self.subscribe(payload)?,
            "new-unlock-link" => {
                let broker = self.capabilities()?;
                if !broker.has_protocol("unlock_link_protocol", 1) {
                    refuse(
                        "broker lacks unlock link protocol 1; require broker 0.25.0 or newer; request not sent",
                    )?;
                }
                if !broker.is_true("unlock_blocked") {
                    refuse("the current unlock link is not blocked; no link created; request not sent")?;
                }
                // The status request compared this origin with the configured one. Without it this command cannot
                // compare them before the broker replaces the link.
                if broker.string("unlock_origin").is_none() {
                    refuse("broker did not report its unlock origin; no link created; request not sent")?;
                }
            }
            "setup-totp" | "fill-totp" => {
                let broker = self.capabilities()?;
                if !broker.has_protocol("totp_protocol", 1) || !broker.is_true("totp_supported") {
                    refuse(
                        "broker lacks TOTP protocol 1; require broker 0.10.0 or newer; TOTP request not sent",
                    )?;
                }
                if args.flag("pending") && broker.number("totp_capture_protocol") != Some(1) {
                    refuse(
                        "broker lacks authenticator capture protocol 1; require broker 0.35.0 or newer; TOTP \
                         request not sent",
                    )?;
                }
            }
            _ => {}
        }
        if self.blank_entry()
            && !self.capabilities()?.has_protocol("blank_entry_protocol", BLANK_ENTRY_PROTOCOL)
        {
            refuse("broker lacks blank entry protocol 1; request not sent")?;
        }
        if self.is(&["create-entry", "update-password"]) && args.is_set("valid_minutes") {
            let broker = self.capabilities()?;
            let refusal = lifetime::refusal(args, broker);
            if refusal.is_some() || !broker.succeeded() {
                let refusal = refusal.unwrap_or_else(|| "broker did not answer".to_owned());
                refuse(format!("{refusal}; request not sent"))?;
            }
        }
        if self.name == "generate-entry" && !self.capabilities()?.has_protocol("generated_entry_protocol", 1)
        {
            refuse("broker lacks generated entry protocol 1; generation not sent")?;
        }
        if args.flag("single_field") {
            let broker = self.capabilities()?;
            if !broker.succeeded() || !broker.is_true("generated_single_field") {
                refuse(
                    "broker lacks generated single-field support; require broker 0.31.0 or newer; generation not \
                     sent",
                )?;
            }
        }
        // An older broker accepts any field name and can return a label with a date in it.
        let birth_date = ["bday", "bday-day", "bday-month", "bday-year"].contains(&args.word("field"));
        if self.name == "capture-page-shape" && birth_date {
            let broker = self.capabilities()?;
            if !broker.has_protocol("identity_bday_protocol", 1) {
                refuse("broker lacks birth date identity protocol 1; capture not sent")?;
            }
        }
        if self.name == "list-password-frames"
            || self.name == "pin-password-target" && args.is_set("frame_origin")
        {
            let broker = self.capabilities()?;
            if !broker.has_protocol("password_frame_protocol", 1)
                || broker.string("password_frame_policy") != Some(password_frames::POLICY)
            {
                refuse(
                    "broker lacks password frame protocol 1; require broker 0.16.0 or newer; frame request not sent",
                )?;
            }
        }
        self.choose_slot(payload)?;
        if args.text("route") == Some("extension") {
            let broker = self.capabilities()?;
            if !broker.has_protocol("extension_protocol", 1)
                || broker.string("extension_delivery") != Some(EXTENSION_DELIVERY)
            {
                refuse(
                    "broker lacks extension route protocol 1; require broker 0.21.0 or newer; request not sent",
                )?;
            }
        }
        if self.fills() || self.is(&["pin-password-target", "pin-target"]) {
            self.check_target()?;
        }
        self.check_changes()?;
        if self.merges() {
            self.check_merge()?;
        }
        Ok(())
    }

    fn subscribe(&self, payload: &mut Object) -> Result<(), Failed> {
        let broker = self.capabilities()?;
        if !broker.has_protocol("unlock_notifications_protocol", 1)
            || !broker.is_true("unlock_notifications_supported")
        {
            refuse(
                "broker lacks unlock notification protocol 1; require broker 0.11.0 or newer; subscription not \
                 sent",
            )?;
        }
        let ttl = self.args.int("ttl");
        if ttl == Some(0) && !broker.is_true("unlock_notifications_until_unlock") {
            refuse("broker lacks an until-unlock subscription; subscription not sent")?;
        }
        let Some(url) = self.args.path("webhook_url_file").and_then(read_webhook_url) else {
            return Ok(stop("could not read private webhook URL file; subscription not sent")?);
        };
        add_all(payload, json!({"webhook_url": url, "ttl": ttl, "notification_protocol": 1}));
        if self.args.flag("blocked_events") && broker.is_true("unlock_notifications_blocked_event") {
            // Only on request: a receiver that ends its trigger on any event must get only the unlock. An older
            // broker keeps its subscription for the unlock alone.
            add_all(payload, json!({"blocked_events": true}));
        }
        Ok(())
    }

    /// Name the agent desktop slot. A window pin takes one only from the option, because a window can also be a
    /// native app on the broker's own display.
    fn choose_slot(&self, payload: &mut Object) -> Result<(), Failed> {
        let option = self.args.text("browser_slot");
        let named = match self.name {
            "list-password-frames" | "pin-password-target" | "capture-page-shape" => {
                browser_slots::chosen(option).is_some()
            }
            "pin-target" => option.is_some(),
            _ => false,
        };
        if !named {
            return Ok(());
        }
        let broker = self.capabilities()?;
        let route = match self.name {
            "pin-target" | "capture-page-shape" => "cdp",
            "pin-password-target" if self.args.word("mode") == "read" => self.read_route(broker),
            _ => self.args.text("route").or(broker.string("default_fill_route")).unwrap_or("cdp"),
        };
        let variable = std::env::var(browser_slots::ENV).ok();
        let slot = match browser_slots::request_field(option, variable.as_deref(), broker, route) {
            Ok(slot) => slot,
            Err(refusal) => return Ok(refuse(refusal)?),
        };
        let Some(slot) = slot else { return Ok(()) };
        if self.name == "pin-target" {
            if devtools_handoff::own_account(broker) {
                refuse(devtools_handoff::WINDOW_REFUSAL)?;
            }
            if broker.number("target_slot_protocol") != Some(1) {
                refuse(
                    "broker lacks slot window pins (target_slot_protocol 1); require broker 0.35.3 or newer; \
                     request not sent",
                )?;
            }
        }
        payload.insert(browser_slots::FIELD.into(), slot.into());
        Ok(())
    }

    /// The route of a read pin: the option, else the default one. An older broker reads only over CDP, and the
    /// extension reads only in the top document.
    fn read_route(&self, broker: &Object) -> &'static str {
        match self.args.text("route") {
            Some("extension") => "extension",
            Some(_) => "cdp",
            None if self.args.is_set("frame_origin") => "cdp",
            None if broker.string("default_fill_route") == Some("extension")
                && reads_in_extension(broker) =>
            {
                "extension"
            }
            None => "cdp",
        }
    }

    /// The route of a pin that fills.
    fn pin_route(&self, broker: &Object) -> &'static str {
        let route = self.args.text("route").or(broker.string("default_fill_route"));
        if route == Some("extension") { "extension" } else { "cdp" }
    }

    fn check_target(&self) -> Result<(), Failed> {
        let args = self.args;
        let broker = self.capabilities()?;
        let mode = args.word("mode");
        let pin = self.name == "pin-password-target";
        let reads = pin && mode == "read";
        let by_extension = if reads {
            self.read_route(broker) == "extension"
        } else if pin {
            self.pin_route(broker) == "extension"
        } else {
            broker.is_true("extension_paired")
        };
        if pin || self.name == "fill-generated" || self.name == "fill" && mode != "username" {
            if !broker.has_protocol("password_fill_protocol", 1)
                || broker.string("password_fill_delivery") != Some(PASSWORD_DELIVERY)
            {
                refuse("broker lacks DOM password delivery; target request not sent")?;
            }
            if cfg!(windows) && !by_extension && self.lacks_password_browser(broker) {
                refuse(
                    "broker has no password browser profile (password_browser_configured is false); the operator \
                     starts it with --password-browser-profile; target request not sent",
                )?;
            }
        }
        if pin {
            self.check_password_pin(broker, by_extension)?;
        } else if !broker.has_protocol("target_fill_protocol", 1)
            || !broker.is_true("target_fill_required")
            || broker.string("target_fill_delivery") != Some(WINDOW_DELIVERY)
        {
            refuse(
                "broker lacks target fill protocol 1; require broker 0.9.0 or newer; target request not sent",
            )?;
        }
        Ok(())
    }

    /// Windows: the broker cannot deliver a password to a page, a device or a native field.
    fn lacks_password_browser(&self, broker: &Object) -> bool {
        let refuses_cdp = devtools_handoff::broker_refuses_cdp(broker);
        let android = self.name == "fill-generated"
            && broker.is_true("android_generated_password")
            && broker.is_true("android_devices_configured");
        let native = self.is(&["fill", "fill-generated"]) && fills_native_fields(broker);
        broker.is_false("password_browser_configured") && !refuses_cdp && !android && !native
    }

    fn check_password_pin(&self, broker: &Object, by_extension: bool) -> Result<(), Failed> {
        let args = self.args;
        let lacks = |name: &str| broker.number(name) != Some(1);
        if args.word("mode") == "totp" {
            if lacks("browser_totp_protocol") {
                refuse("broker lacks browser TOTP protocol 1; target request not sent")?;
            }
            if by_extension && lacks("extension_totp_protocol") {
                refuse("broker lacks extension TOTP protocol 1; target request not sent")?;
            }
        }
        if args.is_set("password_purpose") && lacks("password_purpose_protocol") {
            refuse("broker lacks explicit password purpose protocol 1; target request not sent")?;
        }
        if args.word("mode") == "read" {
            if lacks("secret_capture_protocol")
                || broker.string("secret_capture_delivery") != Some("chromium-dom-read-v1")
            {
                refuse(
                    "broker lacks secret capture protocol 1; require broker 0.20.0 or newer; target request not \
                     sent",
                )?;
            }
            if args.text("route") == Some("extension") && !reads_in_extension(broker) {
                refuse(
                    "broker lacks extension secret capture protocol 1; require broker 0.32.0 or newer; target \
                     request not sent",
                )?;
            }
            if args.flag("qr") && lacks("totp_qr_capture_protocol") {
                refuse(
                    "broker lacks authenticator QR capture protocol 1 (totp_qr_capture_protocol); update the \
                     broker; target request not sent",
                )?;
            }
        }
        if args.flag("explain") && !reasons::supported(broker) {
            refuse(format!("{}; target request not sent", reasons::OLD_BROKER))?;
        }
        if args.flag("allow_autocomplete_off") && lacks("password_autocomplete_off_protocol") {
            refuse("broker lacks explicit autocomplete off protocol 1; target request not sent")?;
        }
        Ok(())
    }

    /// The capabilities for a save without a private page.
    fn check_changes(&self) -> Result<(), Failed> {
        let args = self.args;
        if let Some(kind) = self.identity() {
            let broker = self.capabilities()?;
            let method = args.word("auth_method");
            let prefix = kind.to_lowercase();
            let methods = broker.items(&format!("{prefix}_auth_methods"));
            let known = methods.is_some_and(|methods| methods.iter().all(Value::is_string))
                && broker.lists(&format!("{prefix}_auth_methods"), method);
            if !known
                || !broker.has_protocol(&format!("{prefix}_identity_protocol"), 1)
                || !broker.is_true(&format!("{prefix}_identity_supported"))
            {
                let minimum = match (kind, method) {
                    ("SSO", "apple") => "0.61.9",
                    ("SSO", _) => "0.8.1",
                    (_, "passkey") => "0.96.0",
                    _ => "0.9.1",
                };
                refuse(format!(
                    "broker lacks {kind} identity protocol 1 for the requested method; require broker {minimum} or \
                     newer; {kind} creation not sent"
                ))?;
            }
        }
        if self.cross_site() {
            let broker = self.capabilities()?;
            if !broker.has_protocol("cross_site_url_protocol", 1)
                || broker.string("cross_site_url_approval") != Some(CROSS_SITE_APPROVAL)
            {
                refuse(
                    "broker lacks cross-site URL protocol 1; require broker 0.62.0 or newer; request not sent",
                )?;
            }
            if let Some(refusal) = lifetime::refusal(args, broker) {
                refuse(format!("{refusal}; request not sent"))?;
            }
        }
        if self.changes_url() {
            let broker = self.capabilities()?;
            if !broker.has_protocol("additional_urls_protocol", 1)
                || broker.string("additional_urls_policy") != Some("kp2a-exact-origin-v1")
            {
                refuse(
                    "broker lacks additional URL protocol 1; require broker 0.18.0 or newer; change not sent",
                )?;
            }
        }
        if self.moves_entry() && !self.capabilities()?.has_protocol("entry_organize_protocol", 1) {
            refuse(
                "broker lacks entry organize protocol 1; require broker 0.38.0 or newer; change not sent",
            )?;
        }
        if self.edits_entry() {
            let broker = self.capabilities()?;
            let edit = self.name == "edit-entry";
            if !broker.has_protocol(if edit { "entry_edit_protocol" } else { "group_create_protocol" }, 1) {
                refuse(format!(
                    "broker lacks {} protocol 1; require broker 0.39.0 or newer; change not sent",
                    self.name
                ))?;
            }
            if let Some(method) = args.text("auth_method").filter(|_| edit)
                && (broker.number("sso_auth_method_edit_protocol") != Some(1)
                    || !broker.lists("sso_auth_methods", method))
            {
                refuse(
                    "broker lacks SSO method edits for the requested method; require broker 0.61.9 or newer; \
                     change not sent",
                )?;
            }
        }
        Ok(())
    }

    fn check_merge(&self) -> Result<(), Failed> {
        let args = self.args;
        if cfg!(windows) {
            let broker = self.capabilities()?;
            // A locked broker still gets the request: its answer has the private link and how to continue.
            if broker.is_false("locked") && broker.is_false("merge_available") {
                refuse(
                    "merge unavailable (merge_available is false); unlock a safe writable vault and resolve any \
                     pending recovery before merging",
                )?;
            }
        }
        if self.name == "admit" {
            let broker = self.capabilities()?;
            let is = |name, value| broker.string(name) == Some(value);
            if !broker.has_protocol("admission_protocol", 1)
                || !broker.is_true("admission_supported")
                || !is("admission_policy", "snapshot-admission-v1")
                || !is("admission_verification", "native-containment-v1")
                || !is("admission_group_verification", "group-semantic-v1")
                || broker.number("admission_group_protocol") != Some(2)
                || !broker.lists("admission_group_verifiers", args.word("group_verification"))
                || !is("admission_group_tags", GROUP_TAGS)
                || !is("admission_group_selection", GROUP_SELECTION)
                || !is("admission_group_diagnostics", "group-categories-v1")
            {
                refuse(
                    "broker lacks exact requested group verification protocol 2; require broker 0.8.0 with the \
                     selected profile; admission not sent",
                )?;
            }
            return Ok(());
        }
        let (refresh, preserve) = (args.flag("refresh_target"), args.flag("preserve_conflicts"));
        if refresh || preserve {
            let broker = self.capabilities()?;
            if !broker.succeeded() || refresh && !broker.is_true("merge_refresh_target_supported") {
                refuse(
                    "broker does not support --refresh-target; require broker 0.4.0 or newer; merge not sent",
                )?;
            }
            if preserve
                && !(broker.is_true("merge_preserve_conflicts_supported")
                    && broker.string("merge_preservation_policy") == Some("capsule-v1")
                    && broker.string("merge_active_verification") == Some("semantic-v1"))
            {
                refuse(
                    "broker does not support --preserve-conflicts capsule-v1/semantic-v1; require broker 0.6.0 or \
                     newer; merge not sent",
                )?;
            }
        }
        Ok(())
    }

    // ----- a request without a usable answer -----

    fn failure(&self, error: &RequestError, payload: &Object) -> String {
        let operation = payload.string("operation_id").unwrap_or_default();
        if matches!(error, RequestError::NotRunning) {
            return "broker is not running".to_owned();
        }
        if (self.fills() || self.name == "commit-password") && !self.sent.get() {
            return self.not_sent(error);
        }
        // The connection broke after the request, or the answer broke the protocol.
        let lost = error.is_connection();
        let commit = "check write-status before any retry; do not reset the site again";
        match self.name {
            "fill" | "fill-generated" | "fill-totp" if lost => {
                "autofill outcome uncertain: connection lost after request; do not retry automatically".into()
            }
            "fill" | "fill-generated" | "fill-totp" => {
                "autofill outcome unconfirmed: broker response rejected; do not retry automatically".into()
            }
            "commit-password" if lost => format!("save outcome uncertain: {commit}"),
            "commit-password" => format!("save outcome unconfirmed: broker response rejected; {commit}"),
            "merge" | "admit" => format!(
                "merge outcome {}; use merge-status {operation}; do not retry with a new ID",
                if lost { "uncertain" } else { "unconfirmed: broker response rejected" }
            )
            .replacen("uncertain; use", "uncertain: use", 1),
            _ if self.cross_site() && lost => "cross-site URL request outcome uncertain: nothing is saved without \
                 the user's approval; search before a new request"
                .into(),
            _ if self.cross_site() => {
                "cross-site URL request outcome unconfirmed: broker response rejected; search before any retry".into()
            }
            _ if self.changes_url() && lost => {
                "additional URL save outcome uncertain: search to check the entry before any retry".into()
            }
            _ if self.changes_url() => {
                "additional URL save outcome unconfirmed: broker response rejected; search before any retry".into()
            }
            _ if (self.moves_entry() || self.edits_entry()) && lost => {
                "entry change outcome uncertain: search to check the entry before any retry".into()
            }
            _ if self.moves_entry() || self.edits_entry() => {
                "entry change outcome unconfirmed: broker response rejected; search before any retry".into()
            }
            _ => match self.identity() {
                Some(kind) if lost => format!(
                    "{kind} save outcome uncertain: check status and search before any retry; do not create another \
                     record automatically"
                ),
                Some(kind) => format!(
                    "{kind} save outcome unconfirmed: broker response rejected; check status and search before any \
                     retry"
                ),
                None if lost => "broker request failed".into(),
                None => format!("refusing untrusted broker response: {error}"),
            },
        }
    }

    /// The request did not go out. Only fixed text describes why.
    fn not_sent(&self, error: &RequestError) -> String {
        let reason = match error {
            RequestError::Permission(_) => "broker socket or peer identity check failed",
            RequestError::Protocol(_) | RequestError::Value(_) => {
                "broker capability or response validation failed"
            }
            RequestError::Unavailable(_) => "broker peer verification unavailable",
            _ => "broker connection or capability check failed",
        };
        if self.name == "commit-password" {
            return format!(
                "save not started: {reason}; request not sent; check write-status before any retry; do not reset \
                 the site again"
            );
        }
        format!("autofill not started: {reason}; request not sent")
    }

    // ----- the answer -----

    /// Why the answer is not the receipt of this command.
    fn unusable(&self, payload: &Object, response: &mut Object) -> Option<String> {
        let args = self.args;
        if self.is(&["setup-totp", "fill-totp"]) && !self.is_totp_receipt(response) {
            let operation =
                if self.name == "setup-totp" && response.succeeded() && has_at_most(response, &TOTP_SETUP) {
                    "setup"
                } else {
                    "operation"
                };
            return Some(format!(
                "TOTP {operation} outcome unconfirmed: receipt rejected; inspect status before any retry"
            ));
        }
        if !response.succeeded() {
            return None;
        }
        let retry = "search before any retry";
        match self.name {
            "create-entry" if self.blank_entry() && !self.is_blank_receipt(response) => {
                Some("blank entry receipt rejected: unexpected broker response".into())
            }
            "generate-entry" | "generate-password" if !self.is_generated_receipt(response) => Some(
                // The staged write expires unused; a fill of the wrong number of fields must not start.
                "generated password receipt rejected: unexpected fill references; do not fill; the staged write \
                 expires unused"
                    .into(),
            ),
            "capture-page-shape" if !is_shape(response) => {
                Some("page shape rejected: unexpected broker response".into())
            }
            "list-password-frames" if !is_frame_list(response) => {
                Some("frame list rejected: unexpected broker response".into())
            }
            "pin-password-target" if args.flag("explain") => {
                let valid = reasons::valid_explained(&Value::Object(response.clone()));
                (!valid).then(|| "explain outcome unconfirmed: unexpected broker response".into())
            }
            "pin-password-target" if !self.is_password_pin(response) => {
                Some("password pin outcome unconfirmed: receipt rejected".into())
            }
            "pin-target" | "fill" | "fill-generated" | "fill-totp"
                if !self.is_target_receipt(payload, response) =>
            {
                Some("target operation outcome unconfirmed: receipt rejected; do not retry automatically".into())
            }
            "new-unlock-link"
                if !has_only(response, &["ok", "unlock_url", "locked"])
                    || !response["locked"].is_boolean() =>
            {
                Some(
                    "new unlock link rejected: unexpected broker response; do not retry automatically".into(),
                )
            }
            "add-url" if self.cross_site() && !self.is_cross_site_receipt(response) => Some(format!(
                "cross-site URL request receipt rejected: unexpected broker response; {retry}"
            )),
            "add-url" | "remove-url" if self.changes_url() && !self.is_url_receipt(response) => {
                Some(format!("additional URL save outcome unconfirmed: receipt rejected; {retry}"))
            }
            "move-entry" | "delete-entry" if !self.is_move_receipt(response) => {
                Some(format!("entry move outcome unconfirmed: receipt rejected; {retry}"))
            }
            "edit-entry" if !self.is_edit_receipt(payload, response) => {
                Some(format!("entry edit outcome unconfirmed: receipt rejected; {retry}"))
            }
            "create-group" if !self.is_group_receipt(response) => {
                Some(format!("group creation outcome unconfirmed: receipt rejected; {retry}"))
            }
            "create-sso-entry" | "create-passwordless-entry" => {
                let valid = response.string("state") == Some("saved")
                    && response.is_true("passwordless")
                    && response.string("auth_method") == args.text("auth_method")
                    && response.get("metadata") == payload.get("metadata");
                let kind = self.identity().unwrap_or_default();
                (!valid).then(|| {
                    format!("{kind} save outcome unconfirmed: receipt rejected; check status and {retry}")
                })
            }
            "admit" if !self.is_admission_receipt(payload, response) => Some(format!(
                "admission outcome unconfirmed: result policy rejected; use merge-status {}",
                payload.string("operation_id").unwrap_or_default()
            )),
            _ => None,
        }
    }

    fn is_blank_receipt(&self, response: &Object) -> bool {
        lifetime::is_receipt(self.args, response, BLANK_ENTRY_MINUTES)
            && response.string("state") == Some("pending")
            && response.string("write_handle").is_some_and(|handle| !handle.is_empty())
            && link_path(response, "private_url").as_deref() == Some("/write")
    }

    fn is_totp_receipt(&self, response: &Object) -> bool {
        let setup = self.name == "setup-totp";
        let allowed: &[&str] = match (response.succeeded(), setup) {
            (true, true) => &TOTP_SETUP,
            (true, false) => &["ok", "filled", "target_delivery"],
            (false, _) => &["ok", "error", "retry_after", "unlock_url", "unlock_blocked", "delivery"],
        };
        let delivery = response
            .get("delivery")
            .is_none_or(|delivery| !setup && matches!(delivery.as_str(), Some("not-started" | "uncertain")));
        let retry = response
            .get("retry_after")
            .is_none_or(|time| time.as_i64().is_some_and(|time| (1..=120).contains(&time)));
        has_at_most(response, allowed)
            && delivery
            && retry
            && (!setup
                || !response.succeeded()
                || response.string("state") == Some("pending")
                    && response.string("write_handle").is_some_and(|handle| !handle.is_empty())
                    && link_path(response, "private_url").as_deref() == Some("/totp"))
    }

    /// One reference for each field to fill, each good for one fill.
    fn is_generated_receipt(&self, response: &Object) -> bool {
        let single = self.args.flag("single_field");
        let modes: &[&str] = if single { &["password"] } else { &["password", "confirmation"] };
        let Some(references) = response.get("fill_handles").and_then(Value::as_object) else { return false };
        let texts: Vec<_> =
            references.values().filter_map(Value::as_str).filter(|text| !text.is_empty()).collect();
        has_only(references, modes)
            && texts.len() == modes.len()
            && (single || texts[0] != texts[1])
            && response.get("single_field").map_or(Some(false), Value::as_bool) == Some(single)
            && response.string("write_handle").is_some_and(|handle| !handle.is_empty())
    }

    fn is_password_pin(&self, response: &Object) -> bool {
        let Some(broker) = self.capabilities.get() else { return false };
        let reads = self.args.word("mode") == "read";
        let route = if reads { self.read_route(broker) } else { self.pin_route(broker) };
        let delivery = if route == "extension" { EXTENSION_DELIVERY } else { PASSWORD_DELIVERY };
        has_only(response, &["ok", "target", "expires_in", "target_delivery"])
            && is_pin(response)
            && response.string("target_delivery") == Some(delivery)
    }

    fn is_target_receipt(&self, payload: &Object, response: &Object) -> bool {
        let args = self.args;
        let Some(delivery) = response.string("target_delivery") else { return false };
        if self.name == "pin-target" {
            return delivery == WINDOW_DELIVERY
                && is_pin(response)
                && response.number("pid") == args.int("pid")
                && response.number("window") == args.int("window")
                && response.get(browser_slots::FIELD).filter(|slot| !slot.is_null())
                    == payload.get(browser_slots::FIELD);
        }
        let filled = match self.name {
            "fill" => args.word("mode"),
            "fill-totp" => "totp",
            _ => "password",
        };
        let password =
            self.name == "fill-generated" || self.name == "fill" && args.word("mode") != "username";
        let broker = self.capabilities.get();
        let expected = match delivery {
            PASSWORD_DELIVERY | EXTENSION_DELIVERY => true,
            NATIVE_DELIVERY if broker.is_some_and(fills_native_fields) => true,
            _ if ANDROID_DELIVERIES.contains(&delivery)
                && self.name == "fill-generated"
                && broker.is_some_and(|broker| broker.is_true("android_generated_password")) =>
            {
                true
            }
            _ => !password && delivery == WINDOW_DELIVERY,
        };
        expected && response.string("filled") == Some(filled)
    }

    /// A page where the user approves exactly the address that was asked for.
    fn is_cross_site_receipt(&self, response: &Object) -> bool {
        let mut rest = response.clone();
        rest.shift_remove("url");
        rest.shift_remove("metadata");
        lifetime::is_page_receipt(self.args, &rest)
            && !lifetime::is_plain_receipt(&rest)
            && response.string("state") == Some("pending")
            && response.string("write_handle").is_some_and(|handle| is_hex(handle, 64))
            && response.string("private_url").is_some_and(is_approval_link)
            && response.string("url") == Some(self.normal_url().as_str())
            && is_metadata(response.get("metadata"))
    }

    /// The address that was asked for, with one `/` at its end.
    fn normal_url(&self) -> String {
        format!("{}/", self.args.word("url").trim_end_matches('/'))
    }

    fn is_url_receipt(&self, response: &Object) -> bool {
        let added = self.name == "add-url";
        let url = self.normal_url();
        let urls = response.items("additional_urls");
        let listed = response.lists("additional_urls", url.trim_end_matches('/'));
        has_only(response, &["ok", "state", "metadata", "additional_urls", "changed", "url"])
            && response.string("state") == Some("saved")
            && response.string("changed") == Some(if added { "added" } else { "removed" })
            && response.string("url") == Some(url.as_str())
            && urls.is_some_and(|urls| urls.iter().all(Value::is_string))
            && listed == added
    }

    fn is_move_receipt(&self, response: &Object) -> bool {
        let moved = self.name == "move-entry";
        has_only(response, &["ok", "state", "changed", "metadata", "group"])
            && response.string("state") == Some("saved")
            && response.string("changed") == Some(if moved { "moved" } else { "deleted" })
            && is_metadata(response.get("metadata"))
            && response.string("group").is_some_and(|group| !moved || group == self.args.word("to_group"))
    }

    fn is_edit_receipt(&self, payload: &Object, response: &Object) -> bool {
        let method = self.args.text("auth_method");
        let mut names = vec!["ok", "state", "changed", "previous", "metadata"];
        if method.is_some() {
            names.extend(["previous_auth_method", "auth_method"]);
        }
        let previous = response.string("previous_auth_method");
        let changes = payload.get("changes").and_then(Value::as_object);
        has_only(response, &names)
            && method.is_none_or(|method| {
                response.string("auth_method") == Some(method)
                    && previous.is_some_and(|previous| ["google", "github", "apple"].contains(&previous))
            })
            && response.string("state") == Some("saved")
            && response.string("changed") == Some("edited")
            && is_metadata(response.get("previous"))
            && is_metadata(response.get("metadata"))
            && changes.is_some_and(|changes| {
                changes.iter().all(|(name, value)| response["metadata"].get(name) == Some(value))
            })
    }

    fn is_group_receipt(&self, response: &Object) -> bool {
        let (parent, name) = (self.args.word("parent"), self.args.word("name"));
        let group = if parent.is_empty() { name.to_owned() } else { format!("{parent}/{name}") };
        has_only(response, &["ok", "state", "changed", "group"])
            && response.string("state") == Some("saved")
            && response.string("changed") == Some("created")
            && response.string("group") == Some(group.as_str())
    }

    fn is_admission_receipt(&self, payload: &Object, response: &Object) -> bool {
        let args = self.args;
        let is = |name, value| response.string(name) == Some(value);
        let verification = args.word("group_verification");
        let tags = if verification == "group-semantic-v1" { "raw-v1" } else { GROUP_TAGS };
        let selection =
            if verification == "native-group-selection-v1" { GROUP_SELECTION } else { "strict-v1" };
        is("mode", "admission")
            && is("policy", "snapshot-admission-v1")
            && is("verification", "native-containment-v1")
            && response.is_true("exact_bytes")
            && is("group_verification", verification)
            && response.number("group_protocol") == Some(2)
            && is("group_tag_verification", tags)
            && is("group_selection", selection)
            && response.get("operation_id") == payload.get("operation_id")
            && response.get("check") == Some(&Value::Bool(args.flag("check")))
            && response.string("state").is_some_and(|state| {
                if args.flag("check") { state == "checked" } else { ["saved", "unchanged"].contains(&state) }
            })
    }

    /// Add what the caller needs to go on.
    fn complete(&self, payload: &Object, response: &mut Object) {
        if self.merges() && response.string("error") == Some("vault locked") {
            let blocked = response.get("unlock_blocked").is_some_and(|blocked| blocked == true);
            let continuation = if blocked {
                "The unlock link is blocked: follow the skill before any new-unlock-link, then repeat the same \
                 command, policy and operation ID."
            } else {
                "Open unlock_url privately, then repeat the same command, policy and operation ID."
            };
            response.insert("continuation".into(), continuation.into());
            response.insert("operation_id".into(), payload["operation_id"].clone());
        }
        if self.name == "status" && response.succeeded() {
            // A broker in its own account cannot read the slot folders of this user, so this command lists them.
            let uid = self.args.int("broker_uid").and_then(|uid| uid.try_into().ok());
            response.extend(browser_slots::client_status(response, uid));
        }
        let found = response.items("entries").map_or(0, Vec::len);
        if self.name == "search" && response.succeeded() && found > 0 {
            // The decision stands before the handles, also when the list is long.
            let mut guided = Object::new();
            if found > 1 {
                guided.insert(
                    "account_check".into(),
                    "Multiple matches. Search order has no priority. Match the site and account to the task \
                     before filling. If still ambiguous, ask which account. Never try each login."
                        .into(),
                );
            }
            guided.insert(
                "handle_use".into(),
                "Use a fresh search handle per fill. After pairing, unlocking or waiting, search again, verify \
                 the same account and pin the field again."
                    .into(),
            );
            guided.append(response);
            *response = guided;
        }
    }
}

const TOTP_SETUP: [&str; 4] = ["ok", "write_handle", "private_url", "state"];

fn add_all(payload: &mut Object, fields: Value) {
    payload.extend(object(fields));
}

fn reads_in_extension(broker: &Object) -> bool {
    broker.number("extension_capture_protocol") == Some(1)
        && broker.string("extension_capture_delivery") == Some("extension-dom-read-v1")
}

fn fills_native_fields(broker: &Object) -> bool {
    broker.number("native_field_protocol") == Some(1) && broker.is_true("native_field_supported")
}

/// The token of a pin and its lifetime.
fn is_pin(response: &Object) -> bool {
    response.string("target").is_some_and(|target| is_hex(target, 64))
        && response.number("expires_in") == Some(30)
}

/// `https://.../url?token=` with a token of 43 URL-safe characters.
fn is_approval_link(url: &str) -> bool {
    let Ok(url) = crate::site_url::UrlParts::parse(url) else { return false };
    let safe = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    url.scheme == "https"
        && url.path == "/url"
        && url.query.strip_prefix("token=").is_some_and(|token| token.len() == 43 && token.bytes().all(safe))
}

/// Filter a page shape, and check that the answer holds only known reasons.
fn is_shape(response: &mut Object) -> bool {
    has_only(response, &["ok", "shape", "reasons", "frame_origin", "top_origin"])
        && page_shape::sanitize(&mut response["shape"])
        && response
            .items("reasons")
            .is_some_and(|found| found.iter().all(|reason| reasons::code(reason).is_some()))
}

/// The fixed form of a frame list, which has no value of any field.
fn is_frame_list(response: &Object) -> bool {
    let short = |value: Option<&Value>, limit| {
        let value = value.and_then(Value::as_str);
        value.is_some_and(|value| !value.is_empty() && value.chars().count() <= limit)
    };
    let extension = response.string("route") == Some("extension");
    let mut names = vec!["ok", "page_id", "main_frame_id", "frame_policy", "frames", "truncated"];
    if extension {
        names.push("route");
    }
    let count = |value: &Value, most| value.as_i64().is_some_and(|value| (0..=most).contains(&value));
    let is_frame = |frame: &Value| {
        let mut names = vec!["frame_id", "parent_frame_id", "depth", "origin", "eligible", "visible_fields"];
        if !extension {
            names.push("out_of_process");
        }
        let Some(frame) = frame.as_object().filter(|frame| has_only(frame, &names)) else { return false };
        let fields = &frame["visible_fields"];
        short(frame.get("frame_id"), 128)
            && (frame["parent_frame_id"].is_null() || short(frame.get("parent_frame_id"), 128))
            && count(&frame["depth"], 64)
            && short(frame.get("origin"), 512)
            && (extension || frame["out_of_process"].is_boolean())
            && frame["eligible"].is_boolean()
            && (fields.is_null()
                || fields.as_object().is_some_and(|fields| {
                    has_only(fields, &["password", "text"]) && fields.values().all(|value| count(value, 512))
                }))
    };
    has_only(response, &names)
        && short(response.get("page_id"), 128)
        && short(response.get("main_frame_id"), 128)
        && response.string("frame_policy") == Some(password_frames::POLICY)
        && response["truncated"].is_boolean()
        && response.items("frames").is_some_and(|frames| frames.len() <= 64 && frames.iter().all(is_frame))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::browser_password::fake::{DevTools, PATH, TOP};
    use crate::testing::private_folder;
    use std::cell::RefCell;
    use std::path::Path;

    /// A broker that gives its status and refuses every other request.
    struct Scripted {
        status: Object,
        requests: RefCell<Vec<(Object, Option<u16>)>>,
    }

    impl Requests for Scripted {
        fn call(&self, payload: Object, call: Call<'_>) -> Result<Object, RequestError> {
            if payload["action"] == "ping" {
                return Ok(self.status.clone());
            }
            let port = call.handoff.map(|socket| socket.peer_addr().unwrap().port());
            self.requests.borrow_mut().push((payload, port));
            Ok(object(json!({"ok": false, "error": devtools_handoff::MISSING})))
        }
    }

    fn sent(uid: u32, status: Value, words: &[&str]) -> Vec<(Object, Option<u16>)> {
        let uid = uid.to_string();
        let line = ["--broker-uid", &uid].into_iter().chain(words.iter().copied());
        let args = crate::cli::commands::parser().parse(line.map(Into::into)).unwrap();
        let broker = Scripted { status: object(status), requests: RefCell::default() };
        let _ = run(&args, &broker);
        broker.requests.into_inner()
    }

    fn status(profile: &Path) -> Value {
        let profile = profile.to_str().unwrap();
        json!({"ok": true, "password_frame_protocol": 1, "password_frame_policy": password_frames::POLICY,
               "default_fill_route": "cdp", "cdp_handoff_protocol": 1,
               "cdp_handoff_profiles": {"list-password-frames": profile}})
    }

    #[test]
    fn a_broker_in_another_account_gets_a_browser_connection() {
        let (_keep, profile) = private_folder();
        let chrome = DevTools::new(|mut connection| {
            let _ = std::io::copy(&mut connection, &mut std::io::sink());
        });
        chrome.publish(&profile);
        let own = crate::runtime::own_uid();
        let words = ["list-password-frames", "--top-url", TOP];
        let plain = json!({"action": "list-password-frames", "password_protocol": 1, "frame_protocol": 1,
                           "top_url": TOP});
        let found = sent(own + 1000, status(&profile), &words);
        let mut expected = plain.clone();
        expected.as_object_mut().unwrap().extend(object(json!({"route": "cdp", "devtools_path": PATH})));
        assert_eq!(found, [(object(expected), Some(chrome.port))]);
        // A broker of this user connects to the browser itself.
        assert_eq!(sent(own, status(&profile), &words), [(object(plain), None)]);
        // Without a safe profile, nothing goes out.
        assert_eq!(sent(own + 1000, status(&profile.join("missing")), &words), []);
        assert_eq!(*chrome.accepted.lock(), 1);
    }

    #[test]
    fn a_lock_goes_to_a_broker_in_another_account() {
        let found = sent(crate::runtime::own_uid() + 1000, json!({"ok": true}), &["lock"]);
        assert_eq!(found, [(object(json!({"action": "lock"})), None)]);
    }
}

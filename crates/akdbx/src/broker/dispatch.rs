//! One request in, one answer out. No answer holds a secret, and no backend error text reaches a caller.

use super::link::UnlockLink;
use super::{Broker, NOTE};
use crate::android_route;
use crate::broker_name::CodenameStore;
use crate::browser_password::endpoint::{Profile, endpoint};
use crate::browser_slots::{self, PinError};
use crate::devtools_handoff::{Profiles, offered};
use crate::extension_route::FillRoute;
use crate::failure::{Failure, Outcome};
use crate::field_targets::FieldTargets;
use crate::fill_approvals;
use crate::fill_log::{self, Note};
use crate::json::{Object, Value, json, refused};
use crate::merge;
use crate::native_fields::{ACCESSIBILITY_ERROR, FieldError};
use crate::notifications::pairing::is_device;
use crate::notifications::{self, StateError};
use crate::target_error::{self, TargetError};
use crate::writes::{self, App, Kind, Writes};
use crate::{
    browser_password, cards, devtools_handoff, identities, mobile, namecheap, page_shape, passkey_window,
    passkeys, password_frames, processor_list, reasons, selection, sms, ssh_keys, totp, totp_capture,
};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::Path;
use std::sync::LazyLock;

/// The seconds that a fill may wait for its start.
pub const FILL_START_TIMEOUT: f64 = 4.0;
pub const UNLOCK_LINK_MAX_FAILURES: u32 = 3;
const UNLOCK_LINK_PROTOCOL: i64 = 1;

/// Whether the caller still waits, asked just before a secret leaves the vault. `None` for a request that
/// comes from the broker itself.
pub type Ready<'a> = Option<&'a (dyn Fn() -> bool + 'a)>;

/// Requests that do not restart the idle timer: an open wait is no use of the vault.
const PASSIVE: [&str; 5] =
    ["write-status", "sms-wait", "sms-subscription-status", "passkey-result", "ssh-list"];

fn starts_fill(request: &Object, action: &str) -> bool {
    match action {
        "fill" | "fill-generated" | "fill-totp" | "fill-card" | "fill-identity" | "capture-secret"
        | "capture-totp" | "fill-sms-code" => true,
        "sms-add-source" => request.contains_key("target"),
        _ => false,
    }
}

/// Parts of a status that are the same for as long as the program runs. A part is made once.
fn lasting<const N: usize>(parts: [Value; N]) -> Object {
    parts
        .into_iter()
        .filter_map(|part| if let Value::Object(part) = part { Some(part) } else { None })
        .flatten()
        .collect()
}

static ENTRY_PARTS: LazyLock<Object> = LazyLock::new(|| {
    lasting([
        Value::Object(page_shape::capabilities()),
        identities::capabilities(),
        writes::page_lifetime_capabilities(),
        writes::sso_capabilities(),
        writes::passwordless_capabilities(),
        writes::additional_urls_capabilities(),
        writes::cross_site_url_capabilities(),
        processor_list::capabilities(),
        reasons::capabilities(),
        writes::app_approval_capabilities(),
        writes::entry_organize_capabilities(),
        writes::entry_edit_capabilities(),
        cards::edit_capabilities(),
        writes::secret_save_capabilities(),
        target_error::capabilities(),
    ])
});

static NOTICE_PARTS: LazyLock<Object> = LazyLock::new(|| {
    lasting([
        totp::capabilities(),
        notifications::capabilities(),
        notifications::card::capabilities(),
        notifications::write::capabilities(),
        notifications::pairing::capabilities(),
        notifications::sms::capabilities(),
    ])
});

static PASSKEY_PARTS: LazyLock<Object> = LazyLock::new(|| {
    lasting([totp_capture::capabilities(), passkeys::capabilities(), passkey_window::capabilities()])
});

static FILL_PARTS: LazyLock<Object> =
    LazyLock::new(|| lasting([fill_log::capabilities(), fill_approvals::capabilities()]));

type WriteAction = fn(&Writes, &Broker, &Object) -> Outcome<Value>;

/// The operations of the write store, with the message for a failure without a text of its own.
fn write_action(action: &str) -> Option<(WriteAction, &'static str)> {
    Some(match action {
        "edit-entry" => (Writes::edit_entry, "vault change failed; vault update not confirmed"),
        "create-group" => (Writes::create_group, "vault change failed; vault update not confirmed"),
        "move-entry" | "delete-entry" => {
            (Writes::organize_entry, "entry move failed; vault update not confirmed")
        }
        "add-url" | "remove-url" => {
            (Writes::change_additional_url, "additional URL save failed; vault update not confirmed")
        }
        "request-cross-site-url" => {
            (Writes::stage_cross_site_url, "cross-site URL request failed; nothing was staged")
        }
        "request-processor-approval" => {
            (Writes::stage_processor, "card processor request failed; nothing was staged")
        }
        "request-processor-submission" => {
            (Writes::stage_processor_submission, "card processor request failed; nothing was staged")
        }
        "processor-list" => (Writes::processor_list, "card processor list unavailable"),
        "processor-key" => (Writes::processor_key, "card processor list unavailable"),
        "save-secret" => (Writes::save_secret, "secret save failed; vault update not confirmed"),
        "create-sso-entry" => (Writes::create_sso, "passwordless save failed; vault update not confirmed"),
        "create-passwordless-entry" => {
            (Writes::create_passwordless, "passwordless save failed; vault update not confirmed")
        }
        "create-entry" | "update-password" | "generate-password" | "generate-entry" | "setup-totp" => {
            (Writes::begin, "password operation failed")
        }
        "write-status" => {
            (|writes, broker, request| Ok(writes.status(broker, request.get("write_handle"), false)), "")
        }
        "cancel-write" => {
            (|writes, broker, request| Ok(writes.status(broker, request.get("write_handle"), true)), "")
        }
        "commit-password" => (Writes::commit_generated, "password operation failed"),
        _ => return None,
    })
}

/// A request of a subscription. The answer to a state folder that cannot be trusted is generic.
fn subscription(answer: Result<Value, StateError>) -> Value {
    answer.unwrap_or_else(|_| refused("request failed"))
}

fn as_object(answer: Value) -> selection::Result<Object> {
    answer.as_object().cloned().ok_or_else(selection::Refusal::failed)
}

fn text<'a>(request: &'a Object, key: &str) -> Option<&'a str> {
    request.get(key).and_then(Value::as_str)
}

/// The answer of an Android request that reads no secret.
fn android(answer: android_route::Result<Object>, other: impl FnOnce() -> Value) -> Value {
    match answer {
        Ok(answer) => Value::Object(answer),
        Err(error) => error.message().map_or_else(other, refused),
    }
}

/// The answer of a pin request. A check that ran before any secret can name its reason.
fn pinned(answer: Result<Value, PinError>) -> Value {
    match answer {
        Ok(answer) => answer,
        Err(PinError::Slot(error)) => refused(error.0),
        Err(PinError::Target(error)) => {
            error.reason().map_or_else(|| target_error::failure(false), target_error::refusal)
        }
    }
}

/// The note of the fill around this one. It comes back at the end, also after a panic.
struct OuterNote(Option<Note>);

impl Drop for OuterNote {
    fn drop(&mut self) {
        NOTE.set(self.0.take());
    }
}

impl Broker {
    pub fn dispatch(&self, request: &Object, ready: Ready) -> Value {
        let answer = self.answer(request, ready);
        self.wake_sweeper();
        answer
    }

    fn answer(&self, request: &Object, ready: Ready) -> Value {
        let action = text(request, "action").unwrap_or("");
        if request.contains_key(devtools_handoff::FIELD)
            || request.contains_key(devtools_handoff::HANDLE_FIELD)
        {
            // Only the socket takes these fields, with a passed connection, and removes them.
            return refused("request failed");
        }
        if fill_log::COMMANDS.contains(&action) {
            return self.fill_log.dispatch(request);
        }
        if !fill_log::logged(request) {
            return self.dispatch_request(action, request, ready);
        }
        // A fill: the log gets one line if a secret was, or may have been, delivered.
        let session = self.fill_log.begin(request);
        let mut request = request.clone();
        request.remove("fill_session");
        let outer = OuterNote(NOTE.replace(Some(Note::default())));
        // Above the fill budget the fill is refused before its handle or pin is used up.
        let (hold, refusal) = match self.fill_approvals.hold(action, self.peek(request.get("handle"))) {
            Ok(hold) => (hold, None),
            Err(refusal) => (None, Some(refusal)),
        };
        let run = || refusal.unwrap_or_else(|| self.dispatch_request(action, &request, ready));
        // The log and the budget must learn of the end of a fill whatever way it ends.
        let answer = catch_unwind(AssertUnwindSafe(run));
        self.fill_approvals.settle(hold, answer.as_ref().is_ok_and(fill_log::delivered));
        let note = NOTE.take().unwrap_or_default();
        drop(outer);
        self.fill_log.record(action, &request, answer.as_ref().ok(), &note, session.as_deref());
        answer.unwrap_or_else(|panic| resume_unwind(panic))
    }

    /// The requests that need no open vault, then the ones that do.
    fn dispatch_request(&self, action: &str, request: &Object, ready: Ready) -> Value {
        if let Some(refusal) = devtools_handoff::refusal(action) {
            return refusal;
        }
        let id = text(request, "subscription_id");
        match action {
            "ping" => self.ping(),
            "relay-status" => self.relay_status(),
            "lock" => {
                if request.len() != 1 {
                    return refused("invalid lock request");
                }
                self.lock();
                json!({"ok": true, "locked": true})
            }
            "new-unlock-link" => self.new_unlock_link(request),
            "subscribe-unlock" => self.subscribe_unlock(request),
            "unlock-subscription-status" => subscription(self.unlock_notifications.status(id, false)),
            "unsubscribe-unlock" => subscription(self.unlock_notifications.status(id, true)),
            "subscribe-card-save" => self.subscribe_save(request, true),
            "card-save-subscription-status" => subscription(self.card_save_notifications.status(id, false)),
            "unsubscribe-card-save" => subscription(self.card_save_notifications.status(id, true)),
            "subscribe-write" => self.subscribe_save(request, false),
            "write-subscription-status" => subscription(self.write_notifications.status(id, false)),
            "unsubscribe-write" => subscription(self.write_notifications.status(id, true)),
            "subscribe-pairing" => subscription(if text(request, "code").is_some_and(is_device) {
                self.mobile.subscribe_paired(self, request)
            } else {
                self.extension.subscribe_paired(&self.pairing_notifications, request)
            }),
            "pairing-subscription-status" => subscription(self.pairing_notifications.status(id, false)),
            "unsubscribe-pairing" => subscription(self.pairing_notifications.status(id, true)),
            "codename" => codename(request),
            "merge-status" => {
                Value::Object(self.merges.exclusive(|| self.merges.status(request.get("operation_id"))))
            }
            "list-password-frames" => self.list_password_frames(request),
            "capture-page-shape" => self.capture_page_shape(request),
            "android-devices" => {
                android(self.android.list_devices(request), || refused("Android device unavailable"))
            }
            "android-inspect" => {
                android(self.android.inspect(request), || refused("Android device unavailable"))
            }
            _ if mobile::CONTROL.contains(&action) => self.mobile.control(self, action, request),
            _ if fill_approvals::CONTROL.contains(&action) => self.fill_approvals.control(self, request),
            _ => self.session.run(
                !PASSIVE.contains(&action),
                |answer: &Value| answer["ok"] == true,
                || self.operate(action, request, ready),
                || self.locked_answer(),
            ),
        }
    }

    /// The answer when the vault cannot be used now.
    fn unusable(&self) -> Option<Value> {
        if self.locked() {
            return Some(self.locked_answer());
        }
        self.recovery_required().then(|| refused("save outcome uncertain; restart and unlock"))
    }

    /// The requests that use the open vault.
    fn operate(&self, action: &str, request: &Object, ready: Ready) -> Value {
        let mut request = request.clone();
        if ready.is_none() && starts_fill(&request, action) && !request.contains_key("start_deadline") {
            request.insert("start_deadline".into(), json!(self.clock.now() + FILL_START_TIMEOUT));
        }
        // A lock ends the waits for something that is still to come.
        let waits = matches!(action, "sms-wait" | "passkey-result");
        if matches!(action, "merge" | "admit") {
            let run = || self.unusable().map_or_else(|| self.merges.begin(&request), as_object);
            return Value::Object(self.merges.exclusive(run));
        }
        let connected = || !(waits && self.session.is_closing()) && ready.is_none_or(|ready| ready());
        if let Some(answer) = self.unusable() {
            return answer;
        }
        if let Some((run, other)) = write_action(action) {
            let _vault = self.lock_vault();
            return run(&self.writes, self, &request).unwrap_or_else(|error| error.answer(other));
        }
        match action {
            "search" => {
                let _vault = self.lock_vault();
                self.search(&request)
            }
            "fill" | "fill-totp" => {
                let _vault = self.lock_vault();
                self.fill_entry(&request, &connected)
            }
            "fill-generated" => {
                let _vault = self.lock_vault();
                let filled = self.writes.fill(self, &request, &connected);
                filled.unwrap_or_else(|error: Failure| error.answer("password operation failed"))
            }
            "pin-password-target" => self.pin_password(&request),
            "pin-target" => {
                let _vault = self.lock_vault();
                self.pin_window(&request)
            }
            "list-native-fields" => native_answer(self.native.discover(&request)),
            "pin-native-target" => native_answer(self.native.pin(&request)),
            "android-pin" => android(self.android.pin(&request), || target_error::failure(false)),
            "android-google-sign-in" => self.android_google_sign_in(&request, &connected),
            "android-request-app-approval" => {
                let _vault = self.lock_vault();
                self.request_app_approval(&request)
            }
            "capture-totp" => {
                let _vault = self.lock_vault();
                totp_capture::capture(self, &request, &connected)
            }
            _ if namecheap::COMMANDS.contains(&action) => {
                namecheap::dispatch(self, &*self.extension, &request, &connected)
            }
            "capture-secret" | "deliver-secret" => self.secrets.dispatch(self, &request, &connected),
            "commit-totp" => {
                let _vault = self.lock_vault();
                totp_capture::commit(self, &request)
            }
            "pin-passkey" => {
                let _vault = self.lock_vault();
                match browser_slots::refuse_extension(&request) {
                    Ok(()) => self.passkeys.pin(self, &request),
                    Err(error) => refused(error.0),
                }
            }
            // This waits for the page, so it holds no lock of the vault.
            "passkey-result" => {
                let open = || connected() && !self.session.state().closing;
                self.passkeys.result(self, &request, &open)
            }
            "commit-passkey" => {
                let _vault = self.lock_vault();
                self.passkeys.commit(self, &request)
            }
            _ if cards::COMMANDS.contains(&action) => {
                let _vault = self.lock_vault();
                self.cards.dispatch(self, &request, &connected)
            }
            _ if identities::COMMANDS.contains(&action) => {
                let _vault = self.lock_vault();
                self.identities.dispatch(self, &request, &connected)
            }
            "ssh-list" => self.ssh.list(self, &request),
            "ssh-generate" => {
                let _vault = self.lock_vault();
                self.ssh.generate(self, &request)
            }
            _ if sms::COMMANDS.contains(&action) => {
                sms::dispatch(self, &request, &connected).unwrap_or_else(|_| refused("request failed"))
            }
            _ => refused("unknown action"),
        }
    }

    pub(crate) fn locked_answer(&self) -> Value {
        if !self.locked() {
            return refused("vault busy at lock boundary; retry after the current operation");
        }
        let mut answer = refused("vault locked");
        self.add_unlock_fields(&mut answer);
        answer
    }

    /// What an answer of a locked broker may say about unlocking: never the address of a blocked link.
    pub fn add_unlock_fields(&self, answer: &mut Value) {
        if self.unlock_blocked() {
            answer["unlock_blocked"] = json!(true);
        } else if let Some(url) = self.unlock_url().filter(|url| !url.is_empty()) {
            answer["unlock_url"] = json!(url);
        }
    }

    // ----- the unlock link and the subscriptions -----

    /// The broker cannot verify the user. The agent must ask first whether the failed attempts were the user's
    /// own, and whether they want a new link.
    fn new_unlock_link(&self, request: &Object) -> Value {
        if request.len() != 2 || request.get("user_confirmed") != Some(&Value::Bool(true)) {
            return refused(
                "new unlock link needs user_confirmed: true after the user confirms; no link created",
            );
        }
        let Some(link) = self.link() else {
            return refused("this broker has no private unlock page; no link created");
        };
        match link.new_link(self) {
            Ok(Some(url)) => json!({"ok": true, "unlock_url": url, "locked": self.locked()}),
            Ok(None) => refused("the current unlock link is not blocked; no link created"),
            // The link stays blocked until the change is saved.
            Err(_) => {
                let mut answer = refused(
                    "the unlock block could not be cleared in its private saved state; the link stays blocked; \
                     no link created; check the broker's state folder, then ask again",
                );
                answer["unlock_blocked"] = json!(true);
                answer
            }
        }
    }

    fn subscribe_unlock(&self, request: &Object) -> Value {
        // Under the state lock, as an unlock and a block: the subscription gets the event, or this receipt tells
        // of it.
        let state = self.state.lock();
        let open = state.vault.is_some();
        let mut receipt = subscription(self.unlock_notifications.subscribe(request, open, None, None));
        if receipt["ok"] == true && !open && self.unlock_blocked() {
            receipt["unlock_blocked"] = json!(true);
        }
        receipt
    }

    /// Wait for the result of one private save page.
    fn subscribe_save(&self, request: &Object, card: bool) -> Value {
        let _vault = self.lock_vault();
        let handle = request.get("write_handle");
        let write = self.writes.get(self, handle);
        // A generated password has no page to wait for.
        let write = write.filter(|write| if card { write.kind == Kind::Card } else { write.private_page });
        let status = write.as_ref().map(|_| self.writes.status(self, handle, false));
        let (Some(write), Some(state)) = (write, status.as_ref().and_then(|status| status["state"].as_str()))
        else {
            return refused(if card {
                "unknown or expired card write"
            } else {
                "unknown or expired private write"
            });
        };
        subscription(if card {
            self.card_save_notifications.subscribe_save(request, state, write.expires)
        } else {
            self.write_notifications.subscribe_save(request, state, write.expires)
        })
    }

    // ----- pins -----

    /// The route of a request in a browser, which leaves the request. `None` for an unknown one.
    pub(crate) fn route(&self, request: &mut Object) -> Option<FillRoute> {
        match request.shift_remove("route") {
            // The extension reads only in the top document.
            None if request.get("mode").is_some_and(|mode| mode == "read")
                && request.contains_key("frame_origin") =>
            {
                Some(FillRoute::Cdp)
            }
            None => Some(self.extension.default_route),
            Some(route) => route.as_str().and_then(FillRoute::parse),
        }
    }

    fn pin_password(&self, request: &Object) -> Value {
        let mut request = request.clone();
        let pin = match self.route(&mut request) {
            None => return target_error::failure(false),
            Some(FillRoute::Cdp) => self.passwords.pin(&request, offered()),
            Some(FillRoute::Extension) => {
                browser_slots::refuse_extension(&request).map_err(Into::into).and_then(|()| {
                    request.insert("route".to_owned(), json!(FillRoute::Extension.name()));
                    let read = request.get("mode").is_some_and(|mode| mode == "read");
                    let hub = &self.extension;
                    Ok(if read { hub.pin_read(&request) } else { hub.pin_password(&request) }?)
                })
            }
        };
        pinned(pin)
    }

    fn pin_window(&self, request: &Object) -> Value {
        match self.windows.pin(request) {
            Err(PinError::Target(TargetError::WaylandWindow)) => json!({
                "ok": false, "delivery": "not-started",
                "error": "autofill not started: no verified active XWayland window on the broker display; window \
                          pins need X-Resource 1.2 and _NET_ACTIVE_WINDOW. Native Wayland has no window-directed \
                          keyboard input; use list-native-fields for supported native apps",
            }),
            Err(PinError::Target(_)) => target_error::failure(false),
            answer => pinned(answer),
        }
    }

    /// Find the frames of a page. This reads no vault, credential or pin.
    fn list_password_frames(&self, request: &Object) -> Value {
        const UNAVAILABLE: &str = "frame list unavailable: page missing, ambiguous, changed or unsupported";
        let mut request = request.clone();
        let frames = match self.route(&mut request) {
            None => return refused(UNAVAILABLE),
            Some(FillRoute::Cdp) => self.passwords.frames(&request, offered()),
            Some(FillRoute::Extension) => {
                browser_slots::refuse_extension(&request).map_err(Into::into).and_then(|()| {
                    request.insert("route".to_owned(), json!(FillRoute::Extension.name()));
                    Ok(self.extension.frames(&request)?)
                })
            }
        };
        match frames {
            Ok(answer) => answer,
            Err(PinError::Slot(error)) => refused(error.0),
            Err(PinError::Target(_)) => refused(UNAVAILABLE),
        }
    }

    /// The structure of one field for a test. This reads no vault, value or pin.
    fn capture_page_shape(&self, request: &Object) -> Value {
        let approved = || self.approved_processors();
        page_shape::capture(&self.card_targets.cdp.shape_source(&approved), request, offered())
            .unwrap_or_else(|error| {
                refused(match error {
                    PinError::Slot(error) => error.0,
                    PinError::Target(_) => {
                        "page shape not captured: target unavailable, changed or unsupported".to_owned()
                    }
                })
            })
    }

    fn request_app_approval(&self, request: &Object) -> Value {
        const FAILED: &str = "app approval request failed; nothing was staged";
        let app = match self.android.focused_app(request) {
            Ok(app) => app,
            Err(error) => return refused(error.message().unwrap_or(FAILED)),
        };
        let app = App { package: app.package, signer: app.signer, label: app.label };
        self.writes.stage_app(self, request, app).unwrap_or_else(|error| error.answer(FAILED))
    }

    fn relay_fields(&self) -> Value {
        self.relay.get().map_or_else(|| json!({}), |relay| json!({"relay": relay.status()}))
    }

    /// The state of the relay, and the origin of the running private pages. This never has a private address.
    fn relay_status(&self) -> Value {
        let mut answer = json!({"ok": true, "version": crate::VERSION});
        if let Value::Object(relay) = self.relay_fields() {
            for (name, value) in relay {
                answer[name] = value;
            }
        }
        if let Some(origin) = self.link().and_then(UnlockLink::origin) {
            answer["active_origin"] = json!(origin);
        }
        answer
    }

    fn ping(&self) -> Value {
        let mut answer = Object::with_capacity(256);
        let mut add = |more: Value| {
            if let Value::Object(more) = more {
                answer.extend(more);
            }
        };
        add(json!({"ok": true}));
        // Read before `locked`: a restore opens the vault before it clears this, so no answer is locked and final
        // while the vault can still open.
        if self.is_restoring() {
            add(json!({"restoring": true}));
        }
        let sources = self.lock_events.states().into_iter();
        let sources: Object = sources.map(|(name, state)| (name.to_owned(), json!(state.as_str()))).collect();
        add(json!({"version": crate::VERSION, "lock_timeout_seconds": self.session.timeout,
                   "lock_event_sources": sources}));
        add(self.extension.capabilities(self));
        add(Value::Object(self.card_targets.capabilities()));
        add(Value::Object(self.identity_targets.capabilities()));
        add(Value::Object(self.code_targets.capabilities()));
        add(Value::Object(ENTRY_PARTS.clone()));
        add(self.native.capabilities());
        add(Value::Object(NOTICE_PARTS.clone()));
        add(self.secrets.capabilities());
        add(Value::Object(self.android.capabilities()));
        add(Value::Object(PASSKEY_PARTS.clone()));
        add(json!({
            "browser_totp_protocol": 1,
            "password_fill_protocol": browser_password::PROTOCOL,
            "pin_focus_refusal_protocol": target_error::FOCUS_REFUSAL_PROTOCOL,
            "password_purpose_protocol": 1,
            "password_autocomplete_off_protocol": 1,
            "password_frame_protocol": password_frames::PROTOCOL,
            "password_frame_policy": password_frames::POLICY,
            "password_fill_delivery": browser_password::DELIVERY,
            "password_browser_configured": self.passwords.configured(),
            "browser_slot_protocol": browser_slots::PROTOCOL,
        }));
        add(Value::Object(devtools_handoff::capabilities(&Profiles {
            password: self.passwords.profile.as_ref().and_then(Profile::folder),
            card: self.card_targets.cdp.profile.as_ref().and_then(Profile::folder),
            identity: self.identity_targets.cdp.profile.as_ref().and_then(Profile::folder),
            code: self.code_targets.cdp.profile.as_ref().and_then(Profile::folder),
        })));
        add(Value::Object(FILL_PARTS.clone()));
        let live = |profile: &Path| endpoint(profile, &[]);
        add(Value::Object(browser_slots::status(self.passwords.slots.as_ref(), live)));
        add(Value::Object(self.sms.capabilities()));
        let saving = self.writes.public_base().is_some() && !self.recovery_required();
        let ready = self
            .vault()
            .and_then(|open| open.store.clone())
            .map(|store| store.ready(saving))
            .unwrap_or_default();
        add(Value::Object(merge::capabilities(ready.merge)));
        add(ssh_keys::capabilities());
        add(self.ssh.agent_capabilities());
        add(writes::generated_capabilities());
        add(json!({
            "blank_entry_protocol": writes::BLANK_ENTRY_PROTOCOL,
            "writes_available": ready.save,
            "recovery_required": self.recovery_required(),
            "unlock_link_protocol": UNLOCK_LINK_PROTOCOL,
            "unlock_link_max_failures": UNLOCK_LINK_MAX_FAILURES,
            "locked": self.locked(),
        }));
        add(self.relay_fields());
        if self.writes.public_base().is_some() {
            // A broker that serves private pages names itself on them.
            add(json!({"broker_name": CodenameStore::of_account().status()}));
        }
        let mut link = json!({});
        if self.unlock_blocked() {
            // No address, but the origin, which holds no secret: a caller checks it against its own settings
            // before it asks for a new link.
            link["unlock_blocked"] = json!(true);
            if let Some(origin) = self.link().and_then(|link| link.origin()) {
                link["unlock_origin"] = json!(origin);
            }
            if self.link().is_some_and(|link| !link.is_block_saved()) {
                // The block holds only until this broker stops.
                link["unlock_block_saved"] = json!(false);
            }
        } else if self.locked() {
            self.add_unlock_fields(&mut link);
        }
        add(link);
        Value::Object(devtools_handoff::restrict(answer))
    }
}

/// Show, set or clear the broker's name on its private pages. The broker's own account holds the file, also when it
/// is not the account of the caller. The name is only a text for a page and never a check.
fn codename(request: &Object) -> Value {
    let operation = text(request, "op");
    let known = operation.is_some_and(|operation| ["show", "set", "clear"].contains(&operation));
    let mut answer = if !writes::has_keys(request, &["action"], &["op", "name"])
        || !known
        || request.contains_key("name") != (operation == Some("set"))
    {
        refused("invalid codename request")
    } else {
        Value::Object(CodenameStore::of_account().apply(operation.unwrap_or_default(), text(request, "name")))
    };
    answer["codename_protocol"] = json!(1);
    answer
}

fn native_answer(answer: Result<Value, FieldError>) -> Value {
    match answer {
        Ok(answer) => answer,
        Err(FieldError::AccessibilityRequired) => {
            json!({"ok": false, "error": ACCESSIBILITY_ERROR, "delivery": "not-started"})
        }
        Err(_) => target_error::failure(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Bench, share_with_writers};

    #[test]
    fn a_status_tells_whether_a_merge_and_a_save_can_start() {
        let bench = Bench::new();
        let ready = || {
            let status = bench.ask(json!({"action": "ping"}));
            (status["merge_available"].clone(), status["writes_available"].clone())
        };
        assert_eq!(ready(), (json!(true), json!(true)));
        // Without a page for approvals nothing is saved, but a merge needs none.
        let base = bench.broker.writes.public_base();
        bench.broker.writes.set_public_base(None);
        assert_eq!(ready(), (json!(true), json!(false)));
        bench.broker.writes.set_public_base(base);
        // A merge takes the change of another program; a save refuses to replace it.
        let same = bench.path.with_file_name("same");
        std::fs::copy(&bench.path, &same).unwrap();
        std::fs::rename(&same, &bench.path).unwrap();
        assert_eq!(ready(), (json!(true), json!(false)));
        let bench = Bench::new();
        share_with_writers(bench.path.parent().unwrap());
        let status = bench.ask(json!({"action": "ping"}));
        assert_eq!((&status["merge_available"], &status["writes_available"]), (&json!(false), &json!(false)));
        bench.broker.lock();
        let status = bench.ask(json!({"action": "ping"}));
        assert_eq!((&status["merge_available"], &status["writes_available"]), (&json!(false), &json!(false)));
    }

    #[test]
    fn a_failed_request_leaves_no_note_for_the_next_one() {
        let failed = catch_unwind(|| {
            let _outer = OuterNote(NOTE.replace(Some(Note::default())));
            panic!("an expected failure");
        });
        assert!(failed.is_err() && NOTE.take().is_none());
    }

    #[test]
    #[cfg(unix)]
    fn a_short_change_of_a_folder_does_not_block_later_saves() {
        use crate::testing::private_folder;
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;
        use std::time::{Duration, Instant};
        let mode =
            |path: &Path, mode| std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        let bench = Bench::new();
        let folder = bench.path.parent().unwrap();
        let (_external, external) = private_folder();
        let write = |path: &Path, value: Value| {
            std::fs::write(path, value.to_string()).unwrap();
            mode(path, 0o600);
        };
        let place = json!({"policy": "snapshot-admission-v1", "snapshot_directory": external});
        write(&folder.join(".vault.kdbx.akdbx-admission.json"), place);
        // The receipts of merges that came to their end.
        for (folder, digit) in [(folder, "a"), (folder, "b"), (&external, "c"), (&external, "d")] {
            let operation = digit.repeat(32);
            let bundle = folder.join(format!(".vault.kdbx.akdbx-merge-{operation}"));
            std::fs::create_dir(&bundle).unwrap();
            mode(&bundle, 0o700);
            write(&bundle.join("receipt.json"), json!({"operation_id": operation, "state": "saved"}));
        }
        let ask = || bench.ask(json!({"action": "ping"}));
        assert_eq!(ask()["writes_available"], json!(true));
        let start = Instant::now();
        (0..20).for_each(|_| _ = ask());
        let usual = start.elapsed() / 20;
        let end = Instant::now() + Duration::from_secs(3);
        let changes =
            [(folder, 0o600), (&external, 0o600), (folder, 0o400), (&external, 0o755), (folder, 0o300)];
        for round in (0..900).take_while(|_| Instant::now() < end) {
            let (changed, short) = changes[round as usize % changes.len()];
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let start = Instant::now();
                    while start.elapsed() < (usual * (round % 97)) / 80 {
                        std::hint::spin_loop();
                    }
                    mode(changed, short);
                    std::thread::sleep(usual / 5);
                    mode(changed, 0o700);
                });
                ask();
            });
            assert_eq!(ask()["writes_available"], json!(true), "{round}");
        }
    }
}

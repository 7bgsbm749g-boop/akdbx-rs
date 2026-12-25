//! The fill of a login, a username, a password or a one-time code into one pinned target.

use super::dispatch::FILL_START_TIMEOUT;
use super::{Broker, EntryRef, Source};
use crate::android_route::{self, AndroidPin, Checks, Mode as AndroidMode, SignIn, SignInError};
use crate::browser_password::{self, Mode as PageMode, PasswordPin};
use crate::entries::{
    additional_origins, allowed_apps, allowed_origins, is_card, is_identity, is_secret_record,
    passwordless_method,
};
use crate::extension_route::{self, ExtensionPin, PinKind};
use crate::failure::{Failure, Outcome, refuse};
use crate::field_pin::FieldPin;
use crate::json::{Object, Value, json, refused};
use crate::native_fields::{self, NativePin};
use crate::site_url::Origin;
use crate::target::{Step, WindowPin};
use crate::target_error::{self, DeliveryError, TargetError};
use crate::totp::{self, Configuration, MIN_VALIDITY, code_at};
use crate::totp_capture::read_pending;
use crate::writes::has_keys;
use std::time::Duration;
use zeroize::Zeroizing;

const EXPIRED: &str = "autofill not started: request expired";
const NOT_STARTED: DeliveryError = DeliveryError { started: false };
/// The seconds before the end of a code's time in which nothing is typed any more.
const CODE_MARGIN: f64 = 2.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Login,
    Username,
    Password,
    Totp,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Login => "login",
            Mode::Username => "username",
            Mode::Password => "password",
            Mode::Totp => "totp",
        }
    }

    fn page(self) -> PageMode {
        match self {
            Mode::Login => PageMode::Login,
            Mode::Username => PageMode::Username,
            Mode::Password => PageMode::Password,
            Mode::Totp => PageMode::Totp,
        }
    }

    fn android(self) -> AndroidMode {
        match self {
            Mode::Login => AndroidMode::Login,
            Mode::Username => AndroidMode::Username,
            Mode::Password => AndroidMode::Password,
            Mode::Totp => AndroidMode::Totp,
        }
    }

    fn needs_password(self) -> bool {
        matches!(self, Mode::Login | Mode::Password)
    }
}

enum Target<'a> {
    Field(FieldPin),
    Window(Box<dyn WindowPin + 'a>),
}

/// Why nothing was filled, or why the result is not sure.
enum Stop {
    /// A finished answer.
    Answer(Value),
    Delivery(DeliveryError),
}

impl From<DeliveryError> for Stop {
    fn from(error: DeliveryError) -> Self {
        Stop::Delivery(error)
    }
}

impl From<&str> for Stop {
    fn from(message: &str) -> Self {
        Stop::Answer(refused(message))
    }
}

impl Stop {
    fn answer(self) -> Value {
        match self {
            Stop::Answer(answer) => answer,
            Stop::Delivery(error) => target_error::failure(error.started),
        }
    }
}

/// The request fields that every kind of fill checks before it reads a credential.
struct Order {
    mode: Mode,
    start_deadline: f64,
    pending: bool,
    target_url: Option<Value>,
}

/// The seconds in which a one-time code counts.
#[derive(Clone, Copy)]
struct Validity {
    from: f64,
    until: f64,
}

/// The texts of one fill. They are complete and checked before anything reaches the target.
struct Credential {
    username: Zeroizing<String>,
    /// The password, or the one-time code.
    password: Zeroizing<String>,
    origins: Vec<Origin>,
    /// The site that a one-time code goes to; `None` when the pin proved it.
    site: Option<Origin>,
    validity: Option<Validity>,
}

/// Read the deadline of a request: a finite number.
fn start_deadline(request: &Object) -> Outcome<f64> {
    let deadline =
        request.get("start_deadline").and_then(Value::as_f64).filter(|deadline| deadline.is_finite());
    deadline.ok_or(Failure::from("autofill not started: invalid deadline"))
}

fn text(value: Option<&str>) -> Zeroizing<String> {
    Zeroizing::new(value.unwrap_or_default().to_owned())
}

fn totp_refusal(error: totp::TotpError) -> Stop {
    Stop::Answer(refused(format!("autofill not started: {error}")))
}

impl Source {
    fn origins(&self) -> Vec<Origin> {
        match self {
            Source::Entry(entry) => allowed_origins(entry.vault(), entry.entry),
            Source::Generated { origin, .. } => vec![origin.clone()],
        }
    }

    fn apps(&self) -> Vec<(String, String)> {
        match self {
            Source::Entry(entry) => allowed_apps(entry.vault(), entry.entry),
            Source::Generated { .. } => Vec::new(),
        }
    }

    fn username(&self) -> Zeroizing<String> {
        match self {
            Source::Entry(entry) => text(entry.entry.username(entry.vault())),
            Source::Generated { .. } => text(None),
        }
    }

    fn password(&self) -> Zeroizing<String> {
        match self {
            Source::Entry(entry) => text(entry.entry.password(entry.vault())),
            Source::Generated { password, .. } => password.clone(),
        }
    }

    /// Refuse a record that has no credential of this kind.
    fn check_kind(&self, mode: Mode) -> Result<(), Stop> {
        let Source::Entry(entry) = self else { return Ok(()) };
        let (vault, item) = (entry.vault(), entry.entry);
        if is_identity(vault, item) {
            return Err("identity record requires identity fill; no keys sent".into());
        }
        if is_card(vault, item) {
            return Err("card record requires card fill; no keys sent".into());
        }
        if mode.needs_password() && passwordless_method(vault, item).is_some() {
            return Err("passwordless record has no separate password; no keys sent".into());
        }
        if mode.needs_password() && is_secret_record(vault, item) {
            return Err("captured secret record has no site password; no keys sent".into());
        }
        Ok(())
    }
}

impl Broker {
    /// Answer `fill` and `fill-totp`. The caller holds the vault lock.
    pub(super) fn fill_entry(&self, request: &Object, ready: &dyn Fn() -> bool) -> Value {
        match self.resolve(request.get("handle")) {
            Ok(entry) => self.fill(Source::Entry(entry), request, ready),
            Err(error) => error.answer("autofill failed"),
        }
    }

    /// Fill one credential into the pinned target of a request.
    pub fn fill(&self, source: Source, request: &Object, ready: &dyn Fn() -> bool) -> Value {
        // The pin is spent, also when the request is refused.
        let target = match self.take_target(request) {
            Ok(target) => target,
            Err(_) => return target_error::failure(false),
        };
        let order = match read_order(request) {
            Ok(Some(order)) => order,
            Ok(None) => return target_error::failure(false),
            Err(error) => return error.answer("autofill failed"),
        };
        // No error text of a route reaches the answer: it could hold the text that was typed.
        self.deliver(&source, target, &order, ready).unwrap_or_else(Stop::answer)
    }

    fn take_target(&self, request: &Object) -> Result<Target<'_>, TargetError> {
        let is_totp = request.get("action").and_then(Value::as_str) == Some("fill-totp");
        let token = request.get("target");
        let pin = match token {
            Some(Value::String(name)) => {
                let native = self.native.take(name, Some(if is_totp { "totp" } else { "password" }));
                match native.map_err(|_| TargetError::Unavailable)? {
                    Some(pin) => Some(FieldPin::Native(pin)),
                    None => match self.android.take(name)? {
                        Some(pin) => Some(FieldPin::Android(Box::new(pin))),
                        None => match self.extension.take(name, PinKind::Password)? {
                            Some(pin) => Some(FieldPin::Extension(Box::new(pin))),
                            None => {
                                self.passwords.consume(name).ok().map(|pin| FieldPin::Page(Box::new(pin)))
                            }
                        },
                    },
                }
            }
            _ => None,
        };
        let Some(pin) = pin else { return Ok(Target::Window(self.windows.take(request)?)) };
        if request.get("target_protocol").and_then(Value::as_i64) != Some(1) {
            return Err(TargetError::Unavailable);
        }
        Ok(Target::Field(pin))
    }

    fn deliver(
        &self,
        source: &Source,
        target: Target<'_>,
        order: &Order,
        ready: &dyn Fn() -> bool,
    ) -> Result<Value, Stop> {
        let (mode, deadline) = (order.mode, order.start_deadline);
        let remaining = (deadline - self.clock.now()).min(FILL_START_TIMEOUT);
        let waits = Duration::try_from_secs_f64(remaining).ok().filter(|wait| !wait.is_zero());
        // One delivery at a time. Requests that nobody waits for any more stop here, before any credential is read.
        let _keyboard =
            waits.and_then(|wait| self.keyboard_lock.try_lock_for(wait)).ok_or(Stop::from(EXPIRED))?;
        self.check_start(deadline, ready)?;
        source.check_kind(mode)?;
        // Keys to a window cannot prove which field gets them, so they never carry a password.
        if mode.needs_password() && matches!(target, Target::Window(_)) {
            return Err(NOT_STARTED.into());
        }
        let credential = self.credential(source, &target, order)?;
        // Every check runs again here, just before the first value goes out.
        self.check_start(deadline, ready)?;
        let valid = || self.is_valid(credential.validity);
        if !valid() {
            return Err("autofill not started: authenticator clock changed or code expired".into());
        }
        let delivery = match target {
            Target::Field(FieldPin::Native(pin)) => {
                self.fill_native(&pin, &credential, order, ready)?;
                native_fields::DELIVERY
            }
            Target::Field(FieldPin::Android(pin)) => {
                let delivery = pin.delivery();
                self.fill_android(*pin, &credential, order, ready)?;
                delivery
            }
            Target::Field(FieldPin::Extension(pin)) => {
                self.fill_extension(&pin, &credential, order, ready)?;
                extension_route::DELIVERY
            }
            Target::Field(FieldPin::Page(mut pin)) => {
                self.fill_page(&mut pin, &credential, order, ready)?;
                browser_password::DELIVERY
            }
            Target::Window(pin) => {
                self.fill_window(&*pin, &credential, order, ready)?;
                target_error::DELIVERY
            }
        };
        Ok(json!({"ok": true, "filled": mode.name(), "target_delivery": delivery}))
    }

    fn check_start(&self, deadline: f64, ready: &dyn Fn() -> bool) -> Result<(), Stop> {
        if self.clock.now() >= deadline {
            return Err(EXPIRED.into());
        }
        if !ready() {
            return Err("autofill not started: caller disconnected".into());
        }
        Ok(())
    }

    fn is_valid(&self, validity: Option<Validity>) -> bool {
        let now = self.wall_clock.now();
        validity.is_none_or(|valid| valid.from <= now && now < valid.until - CODE_MARGIN)
    }

    /// Read and check every value of the fill.
    fn credential(&self, source: &Source, target: &Target<'_>, order: &Order) -> Result<Credential, Stop> {
        let mode = order.mode;
        let origins = source.origins();
        match target {
            Target::Field(FieldPin::Page(pin)) if pin.mode() != mode.page() => return Err(NOT_STARTED.into()),
            Target::Field(FieldPin::Extension(pin)) if pin.mode != mode.name() => {
                return Err(NOT_STARTED.into());
            }
            Target::Field(FieldPin::Android(pin)) => {
                // The pin proved its site, so the entry must name it and the request must not.
                if order.target_url.is_some() {
                    return Err(NOT_STARTED.into());
                }
                if pin.check_entry(&origins, &source.apps()).is_err() {
                    return Err(Stop::Answer(origin_mismatch()));
                }
            }
            _ => {}
        }
        let mut credential =
            Credential { username: text(None), password: text(None), origins, site: None, validity: None };
        if mode == Mode::Totp {
            let Source::Entry(entry) = source else { return Err(NOT_STARTED.into()) };
            credential.site = code_site(entry, target, order)?;
            self.read_code(entry, order, &mut credential)?;
            return Ok(credential);
        }
        if mode != Mode::Password {
            credential.username = source.username();
        }
        if mode.needs_password() {
            credential.password = source.password();
        }
        self.check_credential_text(&[&credential.username, &credential.password])
            .map_err(|_| Stop::from("autofill failed"))?;
        Ok(credential)
    }

    fn read_code(&self, entry: &EntryRef, order: &Order, credential: &mut Credential) -> Result<(), Stop> {
        let (vault, item) = (entry.vault(), entry.entry);
        let configuration =
            if order.pending { read_pending(vault, item) } else { totp::read_configuration(vault, item) };
        let configuration = configuration.map_err(totp_refusal)?;
        let now = self.wall_clock.now();
        credential.password = code_at(&configuration, now).map_err(totp_refusal)?;
        let period = f64::from(configuration.period);
        let from = (now / period).floor() * period;
        let until = from + period;
        if until - now < f64::from(MIN_VALIDITY) {
            let error = "autofill not started: TOTP code near expiry; wait and use fresh handles";
            return Err(Stop::Answer(
                json!({"ok": false, "error": error, "retry_after": (until - now).ceil() as i64}),
            ));
        }
        credential.validity = Some(Validity { from, until });
        Ok(())
    }

    // ----- the routes -----

    fn fill_native(
        &self,
        pin: &NativePin,
        credential: &Credential,
        order: &Order,
        ready: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        let deadline = order.start_deadline;
        let ready = || self.clock.now() < deadline && ready() && self.is_valid(credential.validity);
        let (username, password): (&str, &str) = match order.mode {
            // The route takes a code in the place of the username.
            Mode::Totp => (&credential.password, ""),
            _ => (&credential.username, &credential.password),
        };
        let origins = match &credential.site {
            Some(site) => std::slice::from_ref(site),
            None => &credential.origins[..],
        };
        let mode = order.mode.name();
        Ok(self.native.deliver_password(pin, mode, username, password, origins, &ready, deadline)?)
    }

    fn fill_android(
        &self,
        pin: AndroidPin,
        credential: &Credential,
        order: &Order,
        ready: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        let values: &[&str] = match order.mode {
            Mode::Login => &[&credential.username, &credential.password],
            Mode::Username => &[&credential.username],
            Mode::Password | Mode::Totp => &[&credential.password],
        };
        let valid = || self.is_valid(credential.validity);
        let starts = || self.clock.now() < order.start_deadline && ready() && valid();
        let checks = Checks { ready: &starts, connected: ready, valid: &valid };
        self.android.deliver(pin, order.mode.android(), values, &checks)?;
        // A clock that changed during the delivery makes the result uncertain.
        if valid() { Ok(()) } else { Err(DeliveryError { started: true }.into()) }
    }

    /// The latest start of a fill in a page. The page's own clock then stops a late write of a code.
    fn page_deadline(&self, credential: &Credential, order: &Order) -> f64 {
        credential.validity.map_or(order.start_deadline, |valid| {
            let left = valid.until - self.wall_clock.now() - CODE_MARGIN;
            order.start_deadline.min(self.clock.now() + left)
        })
    }

    fn fill_extension(
        &self,
        pin: &ExtensionPin,
        credential: &Credential,
        order: &Order,
        ready: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        let deadline = self.page_deadline(credential, order);
        let ready = || self.clock.now() < deadline && ready() && self.is_valid(credential.validity);
        let (username, password) = (&credential.username, &credential.password);
        let mode = order.mode.name();
        self.extension.deliver_password(
            pin,
            mode,
            username,
            password,
            &credential.origins,
            &ready,
            deadline,
        )?;
        if order.mode == Mode::Totp && !ready() {
            return Err(DeliveryError { started: true }.into());
        }
        Ok(())
    }

    fn fill_page(
        &self,
        pin: &mut PasswordPin,
        credential: &Credential,
        order: &Order,
        ready: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        let deadline = self.page_deadline(credential, order);
        let ready = || self.clock.now() < deadline && ready() && self.is_valid(credential.validity);
        let (username, password) = (&credential.username, &credential.password);
        let mode = order.mode.page();
        self.passwords.deliver(pin, mode, username, password, &credential.origins, &ready, deadline)?;
        if order.mode == Mode::Totp && !ready() {
            return Err(DeliveryError { started: true }.into());
        }
        Ok(())
    }

    fn fill_window(
        &self,
        pin: &dyn WindowPin,
        credential: &Credential,
        order: &Order,
        ready: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        let valid = || self.is_valid(credential.validity);
        let ready = || self.clock.now() < order.start_deadline && ready() && valid();
        if order.mode == Mode::Totp {
            pin.deliver(&[Step::Text(&credential.password)], &ready, Some(&valid))?;
            return if valid() { Ok(()) } else { Err(DeliveryError { started: true }.into()) };
        }
        Ok(pin.deliver(&[Step::Text(&credential.username)], &ready, None)?)
    }

    // ----- Google's account sign-in on an Android device -----

    /// Fill a Google entry into the account sign-in of an Android device in one run.
    pub(super) fn android_google_sign_in(&self, request: &Object, ready: &dyn Fn() -> bool) -> Value {
        let allowed = ["android_protocol", "device", "handle", "code", "start_deadline"];
        let with_code = request.get("code").map_or(Some(false), Value::as_bool);
        let protocol = request.get("android_protocol").and_then(Value::as_i64) == Some(1);
        let (Some(with_code), true) = (with_code, has_keys(request, &["action"], &allowed) && protocol)
        else {
            return target_error::failure(false);
        };
        let start = || -> Outcome<_> { Ok((self.resolve(request.get("handle"))?, start_deadline(request)?)) };
        match start() {
            Ok((entry, deadline)) => self
                .sign_in_to_google(request, &entry, with_code, deadline, ready)
                .unwrap_or_else(Stop::answer),
            Err(error) => error.answer("autofill failed"),
        }
    }

    fn sign_in_to_google(
        &self,
        request: &Object,
        entry: &EntryRef,
        with_code: bool,
        deadline: f64,
        ready: &dyn Fn() -> bool,
    ) -> Result<Value, Stop> {
        let not_started = |error: &str| {
            let error = format!("autofill not started: {error}");
            Stop::Answer(json!({"ok": false, "error": error, "delivery": "not-started"}))
        };
        let remaining = (deadline - self.clock.now()).min(FILL_START_TIMEOUT);
        let waits = Duration::try_from_secs_f64(remaining).ok().filter(|wait| !wait.is_zero());
        let _keyboard =
            waits.and_then(|wait| self.keyboard_lock.try_lock_for(wait)).ok_or(Stop::from(EXPIRED))?;
        if self.clock.now() >= deadline || !ready() {
            return Err(EXPIRED.into());
        }
        let (vault, item) = (entry.vault(), entry.entry);
        if is_identity(vault, item)
            || is_card(vault, item)
            || passwordless_method(vault, item).is_some()
            || is_secret_record(vault, item)
        {
            return Err(not_started("Google sign-in needs a login entry; no value sent"));
        }
        if !allowed_origins(vault, item).contains(&android_route::google_sign_in_origin()) {
            return Err(Stop::Answer(origin_mismatch()));
        }
        let (username, password) = (text(item.username(vault)), text(item.password(vault)));
        self.check_credential_text(&[&username, &password]).map_err(|_| Stop::from("autofill failed"))?;
        if username.is_empty() || password.is_empty() {
            return Err(not_started("the entry has no username or password; no value sent"));
        }
        // The sign-in of a consumer account never moves to another site. Any other domain can send it to a page of
        // a company, which the broker cannot read.
        let account = crate::text::strip(&username).to_lowercase();
        if !["gmail.com", "googlemail.com"].contains(&account.rsplit('@').next().unwrap_or_default()) {
            return Err(not_started(android_route::GMAIL_ONLY));
        }
        let configuration = with_code.then(|| totp::read_configuration(vault, item)).transpose();
        let configuration = configuration.map_err(totp_refusal)?;
        let code = || configuration.as_ref().and_then(|configuration| self.fresh_code(configuration));
        let values = SignIn {
            email: &username,
            password: &password,
            code: configuration.is_some().then_some(&code as _),
        };
        let ready = || self.clock.now() < deadline && ready();
        match self.android.google_sign_in(request, values, &ready) {
            Ok(receipt) => Ok(Value::Object(receipt)),
            Err(SignInError::Delivery(error)) => Err(error.into()),
            Err(SignInError::Android(error)) => Err(match error.message() {
                Some(message) => not_started(message),
                None => "autofill failed".into(),
            }),
        }
    }

    /// The code of this moment. It is asked for only when its field is ready, so a period that is nearly over is
    /// waited out.
    fn fresh_code(&self, configuration: &Configuration) -> Option<Zeroizing<String>> {
        let now = self.wall_clock.now();
        let period = f64::from(configuration.period);
        let left = ((now / period).floor() + 1.0) * period - now;
        if left < f64::from(MIN_VALIDITY) {
            std::thread::sleep(Duration::try_from_secs_f64(left + 0.2).ok()?);
        }
        code_at(configuration, self.wall_clock.now()).ok()
    }
}

fn origin_mismatch() -> Value {
    json!({"ok": false, "error": android_route::ORIGIN_MISMATCH, "delivery": "not-started"})
}

/// Check the fields of a fill request. `None` stands for a request that this target cannot serve.
fn read_order(request: &Object) -> Outcome<Option<Order>> {
    let is_totp = request.get("action").and_then(Value::as_str) == Some("fill-totp");
    let common = ["action", "handle", "start_deadline", "target", "target_protocol"];
    let more: &[&str] = if is_totp { &["target_url", "pending"] } else { &["mode"] };
    let pending = request.get("pending");
    let known = request.keys().all(|key| common.contains(&key.as_str()) || more.contains(&key.as_str()));
    if !known || pending.is_some_and(|pending| *pending != Value::Bool(true)) {
        return Ok(None);
    }
    let mode = match request.get("mode").map_or(Some("login"), Value::as_str) {
        _ if is_totp => Mode::Totp,
        Some("login") => Mode::Login,
        Some("username") => Mode::Username,
        Some("password") => Mode::Password,
        _ => return refuse("mode must be login, username, or password"),
    };
    Ok(Some(Order {
        mode,
        start_deadline: start_deadline(request)?,
        pending: pending.is_some(),
        target_url: request.get("target_url").cloned(),
    }))
}

/// The site that a code goes to: the entry's own address or one of its exact other addresses, and the page of the
/// pin. An Android pin proved its site before.
fn code_site(entry: &EntryRef, target: &Target<'_>, order: &Order) -> Result<Option<Origin>, Stop> {
    if matches!(target, Target::Field(FieldPin::Android(_))) {
        return Ok(None);
    }
    let (vault, item) = (entry.vault(), entry.entry);
    let named = order.target_url.as_ref().and_then(Value::as_str);
    let site = totp::https_origin(named).map_err(totp_refusal)?;
    if !additional_origins(vault, item).contains(&site)
        && totp::https_origin(item.url(vault)).map_err(totp_refusal)? != site
    {
        return Err("autofill not started: TOTP target site mismatch".into());
    }
    let page = match target {
        Target::Field(FieldPin::Page(pin)) => Some(pin.url()),
        Target::Field(FieldPin::Extension(pin)) => Some(pin.frame_url()),
        _ => None,
    };
    if let Some(page) = page
        && (named != Some(page) || !totp::https_origin(named).is_ok_and(|origin| origin == site))
    {
        return Err(NOT_STARTED.into());
    }
    Ok(Some(site))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{OpenVault, Settings};
    use crate::clock::Clock;
    use crate::target::{Check, WindowRoute};
    use akdbx_kdbx::{Cipher, Kdf, NewEntry, Vault};
    use parking_lot::Mutex;
    use std::sync::Arc;

    type Typed = Arc<Mutex<Vec<String>>>;

    /// Windows that write down what they get. The pin `gone` is not known.
    struct Desk(Typed);

    struct Window<'a>(&'a Desk);

    impl WindowPin for Window<'_> {
        fn deliver(
            &self,
            steps: &[Step<'_>],
            ready: Check<'_>,
            guard: Option<Check<'_>>,
        ) -> Result<(), DeliveryError> {
            if !ready() || !guard.is_none_or(|guard| guard()) {
                return Err(NOT_STARTED);
            }
            for step in steps {
                self.0.0.lock().push(match step {
                    Step::Text(text) => (*text).to_owned(),
                    Step::Tab => "<tab>".to_owned(),
                });
            }
            Ok(())
        }
    }

    impl WindowRoute for Desk {
        fn pin(&self, _request: &Object) -> Result<Value, crate::browser_slots::PinError> {
            Err(TargetError::WaylandWindow.into())
        }

        fn take(&self, request: &Object) -> Result<Box<dyn WindowPin + '_>, TargetError> {
            if request.get("target") == Some(&json!("gone")) {
                return Err(TargetError::Unavailable);
            }
            Ok(Box::new(Window(self)))
        }

        fn clear(&self) {}
    }

    struct Lab {
        broker: Arc<Broker>,
        typed: Typed,
        wall: Arc<Mutex<f64>>,
    }

    const URL: &str = "https://example.com/login";
    /// The key of RFC 6238, in Base32.
    const KEY: &str = "otpauth://totp/user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn lab() -> Lab {
        let mut vault = Vault::create(Some("p"), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap();
        let root = vault.root_group().unwrap();
        let fields = NewEntry {
            title: "Site",
            username: "user",
            password: "test-password",
            url: Some(URL),
            otp: Some(KEY),
            ..NewEntry::default()
        };
        vault.add_entry(root, fields);
        let typed = Typed::default();
        let wall = Arc::new(Mutex::new(60.0));
        let clock = wall.clone();
        let broker = Broker::start(Settings {
            vault: Some(OpenVault { vault: vault.into(), store: None }),
            wall_clock: Clock::new(move || *clock.lock()),
            windows: Some(Box::new(Desk(typed.clone()))),
            ..Settings::default()
        });
        Lab { broker: broker.unwrap(), typed, wall }
    }

    impl Lab {
        fn ask(&self, request: Value) -> Value {
            self.broker.dispatch(request.as_object().unwrap(), Some(&|| true))
        }

        /// Fill with a new handle.
        fn fill(&self, more: Value) -> Value {
            let found = self.ask(json!({"action": "search", "query": "site"}));
            let mut request = json!({"action": "fill", "target": "window", "target_protocol": 1,
                                     "start_deadline": self.broker.clock.now() + 4.0});
            request["handle"] = found["entries"][0]["handle"].clone();
            for (key, value) in more.as_object().unwrap() {
                request[key] = value.clone();
            }
            self.ask(request)
        }
    }

    #[test]
    fn a_window_gets_a_username_and_never_a_password() {
        let lab = lab();
        let filled = lab.fill(json!({"mode": "username"}));
        assert_eq!(
            filled,
            json!({"ok": true, "filled": "username", "target_delivery": target_error::DELIVERY})
        );
        assert_eq!(*lab.typed.lock(), ["user"]);
        for mode in ["login", "password"] {
            assert_eq!(lab.fill(json!({"mode": mode})), target_error::failure(false));
        }
        assert_eq!(lab.fill(json!({"mode": "username", "target": "gone"})), target_error::failure(false));
        assert_eq!(lab.fill(json!({"mode": "username", "more": 1})), target_error::failure(false));
        assert_eq!(lab.fill(json!({"mode": "all"}))["error"], "mode must be login, username, or password");
        assert_eq!(
            lab.fill(json!({"start_deadline": "soon"}))["error"],
            "autofill not started: invalid deadline"
        );
        assert_eq!(lab.fill(json!({"mode": "username", "start_deadline": 1.0}))["error"], EXPIRED);
        assert_eq!(lab.typed.lock().len(), 1);
        // The log has the one fill, without its text.
        let log = lab.ask(json!({"action": "fill-log"}));
        assert_eq!(log["lines"].as_array().map(Vec::len), Some(1), "{log}");
        assert!(!log.to_string().contains("\"user\""));
    }

    #[test]
    fn a_code_needs_its_site_and_enough_time() {
        let lab = lab();
        let code = |more: Value| {
            let mut request = json!({"action": "fill-totp", "target_url": URL});
            for (key, value) in more.as_object().unwrap() {
                request[key] = value.clone();
            }
            lab.fill(request)
        };
        assert_eq!(code(json!({}))["filled"], "totp");
        assert_eq!(*lab.typed.lock(), ["359152"]);
        let other = code(json!({"target_url": "https://other.example"}));
        assert_eq!(other["error"], "autofill not started: TOTP target site mismatch");
        let missing = code(json!({"pending": true}));
        assert!(missing["error"].as_str().unwrap().contains("no pending captured authenticator"));
        *lab.wall.lock() = 84.5;
        let late = code(json!({}));
        assert_eq!((&late["ok"], &late["retry_after"]), (&json!(false), &json!(6)));
        assert_eq!(lab.typed.lock().len(), 1);
    }

    #[test]
    fn a_google_sign_in_can_leave_out_its_code() {
        let lab = lab();
        let sign_in = |more: Value| {
            let found = lab.ask(json!({"action": "search", "query": "site"}));
            let mut request = json!({"action": "android-google-sign-in", "android_protocol": 1, "device": "d",
                                     "handle": found["entries"][0]["handle"],
                                     "start_deadline": lab.broker.clock.now() + 4.0});
            for (key, value) in more.as_object().unwrap() {
                request[key] = value.clone();
            }
            lab.ask(request)
        };
        assert_eq!(sign_in(json!({})), origin_mismatch());
        assert_eq!(sign_in(json!({"code": true})), origin_mismatch());
        for more in [json!({"code": 1}), json!({"more": 1}), json!({"android_protocol": 2})] {
            assert_eq!(sign_in(more), target_error::failure(false));
        }
    }

    #[test]
    fn a_wayland_session_gets_its_own_text() {
        let answer = lab().ask(json!({"action": "pin-target"}));
        assert!(answer["error"].as_str().unwrap().contains("XWayland"));
    }
}

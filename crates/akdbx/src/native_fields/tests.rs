use super::*;
use parking_lot::Mutex;
use std::sync::Arc;

const SITE: &str = "https://example.test/";
const FIELDS: FillFields =
    FillFields { card: &["cc-name", "cc-number"], identity: &["address-line1", "address-level2", "email"] };

/// What a fake application shows and records.
struct App {
    facts: Vec<Facts>,
    focused: usize,
    closed: bool,
    values: Vec<(usize, String)>,
    /// Applied to the application after a write.
    refocus: Option<usize>,
    refuse_values: bool,
}

type Shared = Arc<Mutex<App>>;
type Hook = Box<dyn Fn() + Send>;

/// A fake session. Its hooks run while the application would answer.
struct Session {
    app: Shared,
    before_write: Option<Hook>,
    before_describe: Option<Hook>,
}

fn facts(masked: bool, readonly: bool) -> Facts {
    Facts { masked, readonly, multiline: false, detail: String::new() }
}

fn app(focused: usize) -> Shared {
    let facts = vec![facts(false, false), facts(true, false), facts(false, true), facts(false, false)];
    let values = Vec::new();
    Arc::new(Mutex::new(App { facts, focused, closed: false, values, refocus: None, refuse_values: false }))
}

impl FieldSession for Session {
    fn count(&self) -> usize {
        self.app.lock().facts.len()
    }

    fn describe(&self, index: usize) -> Result<Facts> {
        if let Some(hook) = &self.before_describe {
            hook();
        }
        Ok(self.app.lock().facts[index].clone())
    }

    fn focus(&self, indices: &[usize]) -> Result<usize> {
        let focused = self.app.lock().focused;
        require(indices.contains(&focused))?;
        Ok(focused)
    }

    fn prepare(&self, _index: usize, _value: &str) -> Result<()> {
        require(!self.app.lock().refuse_values)
    }

    fn write(&self, index: usize, value: &str, before_write: &dyn Fn() -> Result<f64>) -> Result<()> {
        if let Some(hook) = &self.before_write {
            hook();
        }
        assert!(before_write()? > 0.0);
        let mut app = self.app.lock();
        app.values.push((index, value.to_owned()));
        app.focused = app.refocus.unwrap_or(app.focused);
        Ok(())
    }

    fn read(&self, index: usize) -> Result<Zeroizing<String>> {
        assert_eq!(index, 2);
        Ok(Zeroizing::new("synthetic-key-only".to_owned()))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.app.lock().closed = true;
    }
}

struct Lab {
    fields: Arc<NativeFields>,
    app: Shared,
    now: Arc<Mutex<f64>>,
}

fn lab_with(app: Shared, session: impl Fn(Shared) -> Session + Send + Sync + 'static) -> Lab {
    let now = Arc::new(Mutex::new(10.0));
    let clock = Clock::new({
        let now = now.clone();
        move || *now.lock()
    });
    let shared = app.clone();
    let scan: Scan = Box::new(move |_| Ok(vec![Box::new(session(shared.clone()))]));
    Lab { fields: Arc::new(NativeFields::with_scan(scan, clock, FIELDS)), app, now }
}

fn plain(app: Shared) -> Session {
    Session { app, before_write: None, before_describe: None }
}

fn object(value: Value) -> Object {
    value.as_object().cloned().unwrap()
}

fn listing() -> Object {
    object(json!({"action": "list-native-fields", "native_protocol": 1, "pid": 123}))
}

fn request(window: &Value, mode: &str, control: usize) -> Object {
    object(json!({"action": "pin-native-target", "native_protocol": 1, "window": window, "control": control,
                  "mode": mode, "service_url": SITE}))
}

fn origins(url: &str) -> [Origin; 1] {
    [https_origin(url).unwrap()]
}

const YES: &dyn Fn() -> bool = &|| true;

impl Lab {
    fn window(&self) -> Value {
        self.fields.discover(&listing()).unwrap()["windows"][0]["window"].clone()
    }

    /// List the window with the first field of the mode focused, then pin it.
    fn pinned(&self, mode: &str, field: Option<&str>) -> NativePin {
        let control = match mode {
            "read" => 2,
            "password" | "login" => 1,
            _ => 0,
        };
        self.app.lock().focused = if mode == "login" { 0 } else { control };
        let mut request = request(&self.window(), mode, control);
        self.app.lock().focused = control;
        if mode == "login" {
            request.insert("username_control".into(), json!(0));
        }
        if let Some(field) = field {
            request.insert("field".into(), json!(field));
        }
        let receipt = self.fields.pin(&request).unwrap();
        assert_eq!(receipt["target_delivery"], DELIVERY);
        self.fields.take(receipt["target"].as_str().unwrap(), None).unwrap().unwrap()
    }

    fn deliver(&self, pin: &NativePin, ready: &dyn Fn() -> bool) -> std::result::Result<(), DeliveryError> {
        let origins = origins(SITE);
        self.fields.deliver_password(
            pin,
            pin.mode,
            "invented-user",
            "invented-password",
            &origins,
            ready,
            14.0,
        )
    }

    fn values(&self) -> Vec<(usize, String)> {
        self.app.lock().values.clone()
    }
}

#[test]
fn only_the_named_controls_get_their_value() {
    for (mode, expected) in [
        ("password", vec![(1, "invented-password")]),
        ("username", vec![(0, "invented-user")]),
        ("totp", vec![(0, "invented-user")]),
        ("login", vec![(0, "invented-user"), (1, "invented-password")]),
    ] {
        let lab = lab_with(app(0), plain);
        let pin = lab.pinned(mode, None);
        assert_eq!(pin.kind, if mode == "totp" { "totp" } else { "password" });
        lab.deliver(&pin, YES).unwrap();
        let values = lab.values();
        assert_eq!(
            values.iter().map(|(index, value)| (*index, value.as_str())).collect::<Vec<_>>(),
            expected
        );
        assert!(!lab.app.lock().closed);
        drop(pin);
        assert!(lab.app.lock().closed);
    }
}

#[test]
fn another_origin_or_mode_never_starts() {
    let lab = lab_with(app(0), plain);
    let pin = lab.pinned("password", None);
    let other = origins("https://other.test/");
    let refused = Err(DeliveryError { started: false });
    assert_eq!(lab.fields.deliver_password(&pin, "password", "", "x", &other, YES, 14.0), refused);
    assert_eq!(lab.fields.deliver_password(&pin, "username", "x", "", &origins(SITE), YES, 14.0), refused);
    assert!(lab.values().is_empty());
}

#[test]
fn a_changed_target_never_starts() {
    let changes: [fn(&Lab); 5] = [
        |lab| lab.app.lock().focused = 0,
        |lab| lab.app.lock().facts[1] = facts(false, false),
        |lab| lab.app.lock().facts[1] = facts(true, true),
        |lab| lab.app.lock().refuse_values = true,
        |lab| *lab.now.lock() = 15.0,
    ];
    for change in changes {
        let lab = lab_with(app(0), plain);
        let pin = lab.pinned("password", None);
        change(&lab);
        assert_eq!(lab.deliver(&pin, YES), Err(DeliveryError { started: false }));
        assert!(lab.values().is_empty());
    }
    let lab = lab_with(app(0), plain);
    let pin = lab.pinned("password", None);
    assert_eq!(lab.deliver(&pin, &|| false), Err(DeliveryError { started: false }));
    assert!(lab.values().is_empty());
}

#[test]
fn half_a_login_is_uncertain_and_goes_nowhere_else() {
    let lab = lab_with(app(0), plain);
    let pin = lab.pinned("login", None);
    lab.app.lock().refocus = Some(2);
    assert_eq!(lab.deliver(&pin, YES), Err(DeliveryError { started: true }));
    assert_eq!(lab.values(), [(0, "invented-user".to_owned())]);
}

/// The time, the caller and the focus are checked again after the platform is ready to write.
#[test]
fn a_change_directly_before_the_write_never_starts() {
    for change in 0..3 {
        let hook = Arc::new(Mutex::new(None::<Hook>));
        let lab = lab_with(app(0), {
            let hook = hook.clone();
            move |app| {
                let hook = hook.clone();
                let run = move || hook.lock().as_ref().map_or((), |hook| hook());
                Session { app, before_write: Some(Box::new(run)), before_describe: None }
            }
        });
        let pin = lab.pinned("password", None);
        let ready = Arc::new(Mutex::new(true));
        let (app, now, waits) = (lab.app.clone(), lab.now.clone(), ready.clone());
        *hook.lock() = Some(Box::new(move || match change {
            0 => *now.lock() = 15.0,
            1 => *waits.lock() = false,
            _ => app.lock().focused = 0,
        }));
        assert_eq!(lab.deliver(&pin, &|| *ready.lock()), Err(DeliveryError { started: false }));
        assert!(lab.values().is_empty());
    }
}

#[test]
fn cards_addresses_and_codes_answer_with_their_own_receipt() {
    for (mode, field) in [("card", "cc-number"), ("identity", "address-line1"), ("code", "one-time-code")] {
        let lab = lab_with(app(0), plain);
        let pin = lab.pinned(mode, (mode != "code").then_some(field));
        let wrong = lab.fields.fill(&pin, "x", "other", YES, Some(14.0), false);
        let error = format!("{mode} fill not started: target unavailable, changed or unsupported; pin again");
        assert_eq!(wrong, json!({"ok": false, "delivery": "not-started", "error": error}));
        let mut expected = json!({"ok": true, "filled": field});
        expected[format!("{mode}_delivery")] = json!(DELIVERY);
        assert_eq!(lab.fields.fill(&pin, "synthetic-value", field, YES, None, false), expected);
        assert_eq!(lab.values(), [(0, "synthetic-value".to_owned())]);
        lab.app.lock().refocus = Some(1);
        let error = format!("{mode} fill outcome uncertain; do not retry automatically");
        let uncertain = lab.fields.fill(&pin, "synthetic-value", field, YES, None, false);
        assert_eq!(uncertain, json!({"ok": false, "delivery": "uncertain", "error": error}));
    }
}

#[test]
fn an_address_keeps_joiners_and_refuses_a_page_notice() {
    let lab = lab_with(app(0), plain);
    let pin = lab.pinned("identity", Some("address-level2"));
    let refused = lab.fields.fill(&pin, "x", "address-level2", YES, Some(14.0), true);
    assert_eq!(refused["error"], NOTIFY_PAGE_REFUSED);
    assert!(lab.values().is_empty());
    assert_eq!(lab.fields.fill(&pin, "Shah\u{200c}r", "address-level2", YES, Some(14.0), false)["ok"], true);
    for (value, multiline, identity, valid) in [
        ("a\nb", false, true, false),
        ("a\nb", true, true, true),
        ("a\u{200d}b", false, false, false),
        ("a\u{200d}b", false, true, true),
        ("a\tb", true, true, false),
        ("pässword ✓", false, false, true),
    ] {
        assert_eq!(valid_text(value, multiline, identity), valid, "{value:?}");
    }
    assert!(
        valid_text(&"é".repeat(MAX_TEXT), false, false)
            && !valid_text(&"a".repeat(MAX_TEXT + 1), false, false)
    );
}

#[test]
fn a_read_needs_a_control_that_stays_readonly() {
    let lab = lab_with(app(2), plain);
    let pin = lab.pinned("read", None);
    let value = lab.fields.read(&pin, &origins(SITE), YES, 14.0).unwrap();
    assert_eq!(value.as_str(), "synthetic-key-only");
    assert!(lab.fields.read(&pin, &origins("https://other.test/"), YES, 14.0).is_err());
    lab.app.lock().facts[2] = facts(false, false);
    assert!(lab.fields.read(&pin, &origins(SITE), YES, 14.0).is_err());
    let lab = lab_with(app(0), plain);
    let pin = lab.pinned("password", None);
    assert!(lab.fields.read(&pin, &origins(SITE), YES, 14.0).is_err());
}

#[test]
fn a_listing_has_no_names_and_no_values() {
    let lab = lab_with(app(1), plain);
    let answer = lab.fields.discover(&listing()).unwrap();
    let row = |control, password, readonly, focused| json!({"control": control, "password": password, "readonly": readonly, "focused": focused});
    let controls = json!([
        row(0, false, false, false),
        row(1, true, false, true),
        row(2, false, true, false),
        row(3, false, false, false)
    ]);
    let window = answer["windows"][0]["window"].clone();
    let windows = json!([{"window": window, "controls": controls}]);
    assert_eq!(answer, json!({"ok": true, "pid": 123, "windows": windows, "expires_in": 30}));
    lab.fields.close();
    assert!(lab.app.lock().closed);
    assert!(lab.fields.pin(&request(&window, "password", 1)).is_err());
}

#[test]
fn a_wrong_control_or_field_is_refused_and_closes_the_window() {
    for (mode, control, focused, field) in [
        ("password", 0, 0, None),
        ("username", 1, 1, None),
        ("username", 2, 2, None),
        ("read", 1, 1, None),
        ("read", 0, 0, None),
        ("card", 0, 0, Some("not-a-card-field")),
        ("identity", 0, 0, Some("tel-national")),
        ("card", 0, 0, None),
        ("password", 1, 1, Some("cc-number")),
        ("password", 1, 0, None),
        ("password", 9, 1, None),
        ("other", 1, 1, None),
    ] {
        let lab = lab_with(app(focused), plain);
        let mut request = request(&lab.window(), mode, control);
        if let Some(field) = field {
            request.insert("field".into(), json!(field));
        }
        assert_eq!(lab.fields.pin(&request), Err(UNAVAILABLE), "{mode} {control}");
        assert!(lab.app.lock().closed && lab.fields.state.lock().used() == 0);
    }
    for (key, value) in [
        ("native_protocol", json!(true)),
        ("native_protocol", json!(2)),
        ("native_protocol", json!(1.0)),
        ("control", json!(true)),
        ("control", json!(-1)),
        ("service_url", json!("http://example.test/")),
        ("service_url", json!(null)),
        ("extra", json!(1)),
    ] {
        let lab = lab_with(app(1), plain);
        let mut request = request(&lab.window(), "password", 1);
        request.insert(key.into(), value);
        assert!(lab.fields.pin(&request).is_err(), "{key}");
        let mut listing = listing();
        if !["control", "service_url"].contains(&key) {
            listing.insert(key.into(), request[key].clone());
            assert!(lab.fields.discover(&listing).is_err(), "{key}");
        }
    }
    let lab = lab_with(app(1), plain);
    for pid in [json!(0), json!(-1), json!(true), json!("1"), json!(1u64 << 40)] {
        let mut listing = listing();
        listing.insert("pid".into(), pid);
        assert!(lab.fields.discover(&listing).is_err());
    }
}

/// The focus names the username field when the window is listed, and the password field when it is pinned.
#[test]
fn a_login_needs_both_focus_changes() {
    for (listed, username) in [(3, 0), (1, 1), (0, 0)] {
        let lab = lab_with(app(listed), plain);
        let mut request = request(&lab.window(), "login", 1);
        request.insert("username_control".into(), json!(username));
        // The focus stays at the username field in the last case.
        lab.app.lock().focused = if listed == 0 { 0 } else { 1 };
        assert!(lab.fields.pin(&request).is_err());
        assert!(lab.app.lock().closed);
    }
}

#[test]
fn a_pin_is_used_once_for_its_kind_and_in_time() {
    let arm = |lab: &Lab| {
        let receipt = lab.fields.pin(&request(&lab.window(), "password", 1)).unwrap();
        receipt["target"].as_str().unwrap().to_owned()
    };
    let lab = lab_with(app(1), plain);
    let target = arm(&lab);
    assert!(lab.fields.take(&target, Some("card")).is_err());
    assert!(lab.app.lock().closed && lab.fields.take(&target, None).unwrap().is_none());
    let target = arm(&lab);
    assert!(lab.fields.take(&target, Some("password")).unwrap().is_some());
    assert!(lab.fields.take(&target, Some("password")).unwrap().is_none());
    let lab = lab_with(app(1), plain);
    let target = arm(&lab);
    *lab.now.lock() += 31.0;
    assert!(lab.fields.take(&target, None).unwrap().is_none() && lab.app.lock().closed);
    let window = lab.window();
    *lab.now.lock() += 31.0;
    assert!(lab.fields.pin(&request(&window, "password", 1)).is_err());
}

#[test]
fn views_and_pins_share_one_limit() {
    let lab = lab_with(app(1), plain);
    let windows: Vec<_> = (0..MAX_PINS).map(|_| lab.window()).collect();
    assert!(lab.fields.discover(&listing()).is_err());
    lab.fields.pin(&request(&windows[0], "password", 1)).unwrap();
    assert!(lab.fields.discover(&listing()).is_err());
    assert_eq!(lab.fields.state.lock().used(), MAX_PINS);
}

/// A slow application delays only its own request.
#[test]
fn the_application_answers_without_the_lock() {
    let fields = Arc::new(Mutex::new(None::<Arc<NativeFields>>));
    let taken = Arc::new(Mutex::new(0));
    let lab = lab_with(app(1), {
        let (fields, taken) = (fields.clone(), taken.clone());
        move |app| {
            let (fields, taken) = (fields.clone(), taken.clone());
            let other_request = move || {
                let fields = fields.lock().clone().unwrap();
                let (done, finished) = std::sync::mpsc::channel();
                std::thread::spawn(move || done.send(fields.take("unknown", None).unwrap().is_none()));
                assert!(finished.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
                *taken.lock() += 1;
            };
            Session { app, before_write: None, before_describe: Some(Box::new(other_request)) }
        }
    });
    *fields.lock() = Some(lab.fields.clone());
    lab.fields.discover(&listing()).unwrap();
    assert_eq!(*taken.lock(), 4);
    *fields.lock() = None;
}

#[test]
fn capabilities_name_the_modes() {
    let lab = lab_with(app(1), plain);
    let value = lab.fields.capabilities();
    assert_eq!(value["native_field_modes"], json!(MODES));
    assert_eq!(value["native_field_supported"], true);
}

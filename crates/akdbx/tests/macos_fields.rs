//! Fills and reads of a real AppKit window through the accessibility service.
//!
//! It needs a desktop session that no person uses, a C compiler, and the Accessibility permission for the test
//! program, so it runs only with `AKDBX_TEST_APPKIT=1`. All data is synthetic.
#![cfg(target_os = "macos")]

use akdbx::clock::{Clock, monotonic};
use akdbx::json::{Object, Value, json};
use akdbx::macos_fields;
use akdbx::native_fields::{FillFields, NativeFields, NativePin};
use akdbx::site_url::{Origin, https_origin};
use akdbx::target_error::DeliveryError;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const SITE: &str = "https://example.test/";
const FIELDS: FillFields = FillFields { card: &["cc-number", "cc-csc"], identity: &["address-line1"] };
const YES: &dyn Fn() -> bool = &|| true;
const PLAIN: usize = 0;
const SECURE: usize = 1;
const READ_ONLY: usize = 2;

/// Only one window can be in front.
static DESKTOP: Mutex<()> = Mutex::new(());

fn wait<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Lab {
    fields: NativeFields,
    process: Child,
    path: PathBuf,
    _folder: tempfile::TempDir,
    _desktop: MutexGuard<'static, ()>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn build(folder: &Path, name: &str) -> PathBuf {
    let program = folder.join(name);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/native_labs/appkit.m");
    let mut compiler = Command::new("clang");
    compiler.args(["-fobjc-arc", "-framework", "Cocoa", "-framework", "WebKit"]);
    assert!(compiler.arg(source).arg("-o").arg(&program).status().unwrap().success());
    program
}

fn start(name: &str) -> Option<Lab> {
    if std::env::var("AKDBX_TEST_APPKIT").as_deref() != Ok("1") {
        eprintln!("skipped: AKDBX_TEST_APPKIT is not 1");
        return None;
    }
    assert!(macos_fields::accessibility_granted(), "the test program lacks the Accessibility permission");
    let desktop = DESKTOP.lock().unwrap_or_else(PoisonError::into_inner);
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().to_owned();
    let process = Command::new(build(&path, name)).arg(&path).spawn().unwrap();
    let fields = NativeFields::new(Clock::monotonic(), FIELDS);
    Some(Lab { fields, process, path, _folder: folder, _desktop: desktop })
}

fn object(value: &Value) -> Object {
    value.as_object().cloned().unwrap()
}

fn origins() -> [Origin; 1] {
    [https_origin(SITE).unwrap()]
}

impl Lab {
    /// Change the application, and return the texts of its plain and its secure field.
    fn command(&self, command: &str) -> [String; 2] {
        let path = |name| self.path.join(name);
        let _ = std::fs::remove_file(path("result"));
        std::fs::write(path("pending"), command).unwrap();
        std::fs::rename(path("pending"), path("command")).unwrap();
        let result = wait("the application's answer", || std::fs::read_to_string(path("result")).ok());
        serde_json::from_str(&result).unwrap()
    }

    fn list(&self) -> Option<Value> {
        let request = json!({"action": "list-native-fields", "native_protocol": 1, "pid": self.process.id()});
        self.fields.discover(&object(&request)).ok().map(|answer| answer["windows"][0].clone())
    }

    /// Focus a field and list the window. Returns it with the place of the focused control.
    fn window(&self, focus: usize) -> (Value, usize) {
        self.command(&format!("focus{focus}"));
        let window = wait("the listing", || self.list());
        let focused = window["controls"].as_array().unwrap().iter().position(|row| row["focused"] == true);
        (window, focused.unwrap())
    }

    fn try_pin(&self, window: &Value, mode: &str, control: usize, more: Value) -> Option<NativePin> {
        let mut request = object(&json!({
            "action": "pin-native-target", "native_protocol": 1, "window": window["window"], "control": control,
            "mode": mode, "service_url": SITE}));
        request.extend(object(&more));
        let receipt = self.fields.pin(&request).ok()?;
        self.fields.take(receipt["target"].as_str().unwrap(), None).unwrap()
    }

    fn pin(&self, focus: usize, mode: &str, more: Value) -> NativePin {
        let (window, control) = self.window(focus);
        self.try_pin(&window, mode, control, more).unwrap()
    }

    fn deliver(&self, pin: &NativePin, user: &str, password: &str) -> Result<(), DeliveryError> {
        self.fields.deliver_password(pin, pin.mode, user, password, &origins(), YES, monotonic() + 4.0)
    }
}

const NOT_STARTED: Result<(), DeliveryError> = Err(DeliveryError { started: false });
const UNCERTAIN: Result<(), DeliveryError> = Err(DeliveryError { started: true });

#[test]
fn every_kind_of_field_is_filled_or_read() {
    let Some(lab) = start("AppKitLab") else { return };
    assert_eq!(lab.fields.capabilities()["native_field_accessibility_granted"], true);
    lab.deliver(&lab.pin(PLAIN, "username", json!({})), "invented-user", "").unwrap();
    assert_eq!(lab.command("inspect")[0], "invented-user");
    for (mode, field, value) in
        [("card", "cc-number", "4111111111111111"), ("identity", "address-line1", "Example Street")]
    {
        let pin = lab.pin(PLAIN, mode, json!({"field": field}));
        assert_eq!(lab.fields.fill(&pin, value, field, YES, None, false)["ok"], true);
        assert_eq!(lab.command("inspect")[0], value);
    }
    let pin = lab.pin(PLAIN, "code", json!({}));
    assert_eq!(lab.fields.fill(&pin, "012345", "one-time-code", YES, None, false)["ok"], true);
    assert_eq!(lab.command("inspect")[0], "012345");
    let pin = lab.pin(READ_ONLY, "read", json!({}));
    let value = lab.fields.read(&pin, &origins(), YES, monotonic() + 4.0).unwrap();
    assert_eq!(value.as_str(), "invented-read-🐈");
}

#[test]
fn a_secure_field_is_proved_by_the_length_of_its_mask() {
    let Some(lab) = start("AppKitLab") else { return };
    let long = "p".repeat(512);
    for value in ["invented-password", "invented-pássword-✓🐈", "e\u{301}漢字かな", "•x•", &long]
    {
        lab.deliver(&lab.pin(SECURE, "password", json!({})), "", value).unwrap();
        assert_eq!(lab.command("inspect"), ["", value]);
    }
    lab.command("no-bullets");
    lab.deliver(&lab.pin(SECURE, "password", json!({})), "", "without-bullets").unwrap();
    assert_eq!(lab.command("inspect")[1], "without-bullets");
    for value in ["x".repeat(65537), "🐈".repeat(32769)] {
        assert_eq!(lab.deliver(&lab.pin(SECURE, "password", json!({})), "", &value), NOT_STARTED);
    }
    // The field takes the write and then holds less than the password.
    lab.command("truncate");
    let pin = lab.pin(SECURE, "password", json!({}));
    assert_eq!(lab.deliver(&pin, "", "invented-long-password"), UNCERTAIN);
    assert_eq!(lab.command("inspect")[1], "invented");
}

#[test]
fn a_login_needs_its_fields_and_focus_unchanged() {
    let Some(lab) = start("AppKitLab") else { return };
    let login = || {
        let (window, username) = lab.window(PLAIN);
        let rows = window["controls"].as_array().unwrap();
        let password = rows.iter().position(|row| row["password"] == true).unwrap();
        lab.command("focus1");
        lab.try_pin(&window, "login", password, json!({"username_control": username})).unwrap()
    };
    lab.deliver(&login(), "invented-user", "invented-pássword-✓🐈").unwrap();
    assert_eq!(lab.command("inspect"), ["invented-user", "invented-pássword-✓🐈"]);
    let pin = login();
    lab.command("focus0");
    assert_eq!(lab.deliver(&pin, "other", "must-not-arrive"), NOT_STARTED);
    let pin = lab.pin(PLAIN, "username", json!({}));
    lab.command("replace");
    assert_eq!(lab.deliver(&pin, "other", ""), NOT_STARTED);
    let (window, control) = lab.window(SECURE);
    assert!(lab.try_pin(&window, "username", control, json!({})).is_none());
}

#[test]
fn a_web_view_refuses_the_whole_window() {
    let Some(lab) = start("AppKitLab") else { return };
    let pins = [(); 2].map(|()| lab.pin(PLAIN, "username", json!({})));
    // The first state has no page yet, so the group of the web view shows no web content.
    for (pin, state) in pins.iter().zip(["web", "load"]) {
        lab.command(state);
        assert!(lab.list().is_none());
        assert_eq!(lab.deliver(pin, "fixture-user", ""), NOT_STARTED);
        assert_eq!(lab.command("inspect")[0], "");
    }
}

#[test]
fn the_program_of_a_browser_is_refused() {
    let Some(lab) = start("Google Chrome") else { return };
    lab.command("focus0");
    assert!(lab.list().is_none());
}

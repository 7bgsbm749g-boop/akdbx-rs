//! Fills and reads of a real GTK window through AT-SPI.
//!
//! Each test runs again as a child in a D-Bus session, X server and home folder of its own, so nothing here can
//! reach an application or a desktop of the user.

#![cfg(target_os = "linux")]

use akdbx::clock::{Clock, monotonic};
use akdbx::json::{Object, Value, json};
use akdbx::linux_fields;
use akdbx::native_fields::{FillFields, NativeFields, NativePin};
use akdbx::site_url::{Origin, https_origin};
use akdbx::target::x11::X11Typer;
use akdbx::target::{Step, Typer};
use akdbx::target_error::DeliveryError;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const INSIDE: &str = "AKDBX_TEST_NATIVE_FOLDER";
const SITE: &str = "https://example.test/";
const FIELDS: FillFields = FillFields { card: &["cc-number"], identity: &["address-line1"] };
const YES: &dyn Fn() -> bool = &|| true;

fn installed(program: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|folder| folder.join(program).is_file())
}

/// Run the named test again inside a session of its own, or run `test` when this is that child.
fn isolated(name: &str, test: impl FnOnce(&Path)) {
    if let Some(folder) = std::env::var_os(INSIDE) {
        return test(Path::new(&folder));
    }
    let missing: Vec<_> = ["dbus-run-session", "Xvfb", "openbox", "python3"]
        .into_iter()
        .filter(|program| !installed(program))
        .collect();
    if !missing.is_empty() {
        assert_ne!(std::env::var("AKDBX_TEST_NATIVE_LINUX").as_deref(), Ok("1"), "missing: {missing:?}");
        eprintln!("skipped: {missing:?} not installed");
        return;
    }
    let folder = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut command = Command::new("dbus-run-session");
    command.arg("--").arg(std::env::current_exe().unwrap()).args([name, "--exact", "--nocapture"]);
    for variable in [
        "DBUS_SESSION_BUS_ADDRESS",
        "AT_SPI_BUS_ADDRESS",
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "XDG_SESSION_TYPE",
    ] {
        command.env_remove(variable);
    }
    for variable in ["HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"] {
        command.env(variable, folder.path());
    }
    let status = command.env(INSIDE, folder.path()).stdin(Stdio::null()).status().unwrap();
    assert!(status.success());
}

fn wait<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// A child that ends with the test.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: the process is a child that nobody waited for yet, so the ID is still its own.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let _ = self.0.wait();
    }
}

/// A GTK window on an X server of its own, in reverse order of its shutdown.
struct Lab {
    fields: NativeFields,
    application: Process,
    folder: PathBuf,
    _manager: Process,
    _server: Process,
}

impl Lab {
    fn start(folder: &Path) -> Self {
        let quiet = |command: &mut Command| {
            command.stdin(Stdio::null()).stderr(Stdio::null());
        };
        let mut command = Command::new("Xvfb");
        command.args(["-displayfd", "1", "-screen", "0", "800x600x24", "-nolisten", "tcp"]);
        quiet(&mut command);
        let mut server = Process(command.stdout(Stdio::piped()).spawn().unwrap());
        let mut number = String::new();
        BufReader::new(server.0.stdout.take().unwrap()).read_line(&mut number).unwrap();
        let display = format!(":{}", number.trim().parse::<u32>().expect("a display"));
        // SAFETY: this child process runs one test, and no other thread of it reads the environment now.
        unsafe { std::env::set_var("DISPLAY", &display) };

        let started = folder.join("openbox-ready");
        let mut command = Command::new("openbox");
        command.args(["--startup", &format!("touch {}", started.display())]);
        quiet(&mut command);
        let manager = Process(command.stdout(Stdio::null()).spawn().unwrap());
        wait("the window manager", || started.exists().then_some(()));

        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/native_labs/gtk.py");
        let mut command = Command::new("python3");
        command.arg(script).arg(folder).stdin(Stdio::null()).stdout(Stdio::null());
        command.envs([("GDK_BACKEND", "x11"), ("GTK_MODULES", "atk-bridge"), ("NO_AT_BRIDGE", "0")]);
        let application = Process(command.spawn().unwrap());
        wait("the application", || folder.join("ready").exists().then_some(()));
        let fields = NativeFields::new(Clock::monotonic(), FIELDS);
        Lab { fields, application, folder: folder.to_owned(), _manager: manager, _server: server }
    }

    fn pid(&self) -> u32 {
        self.application.0.id()
    }

    /// Change the application, and return the texts of its entries.
    fn command(&self, command: Value) -> Vec<String> {
        let path = |name| self.folder.join(name);
        let _ = std::fs::remove_file(path("result.json"));
        std::fs::write(path("command.tmp"), command.to_string()).unwrap();
        std::fs::rename(path("command.tmp"), path("command.json")).unwrap();
        let result = wait("the application's answer", || std::fs::read_to_string(path("result.json")).ok());
        serde_json::from_str(&result).unwrap()
    }

    /// Focus an entry and list the window. The registry learns of a new window and focus a little later.
    fn window(&self, focus: usize) -> Value {
        self.command(json!({"focus": focus}));
        let request = json!({"action": "list-native-fields", "native_protocol": 1, "pid": self.pid()});
        wait("the listing", || {
            let answer = self.fields.discover(&object(&request)).ok()?;
            assert!(!answer.to_string().contains("invented"));
            let window = answer["windows"][0].clone();
            (window["controls"][focus]["focused"] == true).then_some(window)
        })
    }

    fn pin(&self, window: &Value, mode: &str, control: usize, more: Value) -> NativePin {
        let mut request = object(&json!({
            "action": "pin-native-target", "native_protocol": 1, "window": window["window"], "control": control,
            "mode": mode, "service_url": SITE}));
        request.extend(object(&more));
        let receipt = self.fields.pin(&request).unwrap();
        self.fields.take(receipt["target"].as_str().unwrap(), None).unwrap().unwrap()
    }
}

fn object(value: &Value) -> Object {
    value.as_object().cloned().unwrap()
}

fn origins() -> [Origin; 1] {
    [https_origin(SITE).unwrap()]
}

#[test]
fn a_login_is_filled_and_a_shown_key_is_read() {
    isolated("a_login_is_filled_and_a_shown_key_is_read", |folder| {
        let lab = Lab::start(folder);
        let window = lab.window(0);
        let row = |control: usize| json!({"control": control, "password": control == 1, "readonly": control == 2, "focused": control == 0});
        assert_eq!(window["controls"], json!([row(0), row(1), row(2), row(3)]));
        lab.command(json!({"focus": 1}));
        let pin = lab.pin(&window, "login", 1, json!({"username_control": 0}));
        let (user, password) = ("invented-user", "invented-pássword-✓");
        let deadline = monotonic() + 4.0;
        lab.fields.deliver_password(&pin, "login", user, password, &origins(), YES, deadline).unwrap();
        drop(pin);
        assert_eq!(lab.command(json!({})), [user, password, "invented-capture-key", ""]);

        let pin = lab.pin(&lab.window(2), "read", 2, json!({}));
        let value = lab.fields.read(&pin, &origins(), YES, monotonic() + 4.0).unwrap();
        assert_eq!(value.as_str(), "invented-capture-key");

        let pin = lab.pin(&lab.window(3), "card", 3, json!({"field": "cc-number"}));
        let answer = lab.fields.fill(&pin, "4111111111111111", "cc-number", YES, None, false);
        assert_eq!(answer, json!({"ok": true, "filled": "cc-number", "card_delivery": "native-field-v1"}));
        assert_eq!(lab.command(json!({}))[3], "4111111111111111");
    });
}

#[test]
fn a_field_that_shows_its_text_gets_no_password() {
    isolated("a_field_that_shows_its_text_gets_no_password", |folder| {
        let lab = Lab::start(folder);
        let deliver = |pin: &NativePin| {
            let deadline = monotonic() + 4.0;
            lab.fields.deliver_password(pin, "password", "", "must-not-arrive", &origins(), YES, deadline)
        };
        let refused = Err(DeliveryError { started: false });
        let pin = lab.pin(&lab.window(1), "password", 1, json!({}));
        lab.command(json!({"mask": false}));
        assert_eq!(deliver(&pin), refused);
        lab.command(json!({"mask": true}));
        let pin = lab.pin(&lab.window(1), "password", 1, json!({}));
        lab.command(json!({"focus": 0}));
        assert_eq!(deliver(&pin), refused);
        assert_eq!(lab.command(json!({}))[1], "");
    });
}

#[test]
fn a_window_pin_types_into_the_active_gtk_entry() {
    isolated("a_window_pin_types_into_the_active_gtk_entry", |folder| {
        let lab = Lab::start(folder);
        lab.command(json!({"focus": 0}));
        let window: u64 = std::fs::read_to_string(folder.join("xid")).unwrap().parse().unwrap();
        let typer = X11Typer::default();
        // GTK moves the focus from the new window to a window of its own a little later, which ends earlier pins.
        let pin = wait("the window pin", || {
            typer.capture(lab.pid(), window, None).ok().filter(|pin| u64::from(pin.focus) != window)
        });
        typer.deliver(&pin, &[Step::Text("Invented-User_1")], YES, None).unwrap();
        // The server has every key now, and the application reads them in its own time.
        wait("the typed text", || (lab.command(json!({}))[0] == "Invented-User_1").then_some(()));
    });
}

/// The library reports success for a second start after a failed one, and then ends the process.
#[test]
fn a_missing_accessibility_bus_refuses_every_time() {
    const NAME: &str = "a_missing_accessibility_bus_refuses_every_time";
    if std::env::var_os(INSIDE).is_some() {
        assert!((0..2).all(|_| linux_fields::scan(std::process::id()).is_err()));
        return;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args([NAME, "--exact"])
        .env(INSIDE, "")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/akdbx-accessibility-bus")
        .env_remove("AT_SPI_BUS_ADDRESS")
        .env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "")
        .status()
        .unwrap();
    assert!(status.success());
}
